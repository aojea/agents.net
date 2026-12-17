package tun2connect

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// x/net's h2 SERVER only advertises ENABLE_CONNECT_PROTOCOL under
// GODEBUG=http2xconnect=1 (golang/go#71128), read once at init -- so
// re-exec the test binary with it set. Only Go servers need this; the
// client side keys off peer settings and works against any dataplane
// that advertises extended CONNECT.
func TestMain(m *testing.M) {
	godebug := os.Getenv("GODEBUG")
	if !strings.Contains(godebug, "http2xconnect=1") {
		if godebug != "" {
			godebug += ","
		}
		env := append(os.Environ(), "GODEBUG="+godebug+"http2xconnect=1")
		exe, err := os.Executable()
		if err == nil {
			syscall.Exec(exe, os.Args, env)
		}
		// Exec only returns on failure; fall through and let the
		// extended CONNECT tests fail loudly.
	}
	os.Exit(m.Run())
}

// h2TestBoundary is an in-process multiplexed boundary: CONNECT streams
// echo, extended CONNECT streams echo capsules, evil.example is refused.
type h2TestBoundary struct {
	mu        sync.Mutex
	dialCount int
	targets   []string
	sandboxID string
	udpPaths  []string
}

type h2FlushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw h2FlushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err == nil {
		fw.f.Flush()
	}
	return n, err
}

func (b *h2TestBoundary) handler(w http.ResponseWriter, r *http.Request) {
	f := w.(http.Flusher)
	b.mu.Lock()
	b.sandboxID = r.Header.Get("Sandbox-Id")
	b.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/dns-query" {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q, err := p.Question()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var resp []byte
		if q.Name.String() == "api.example.test." {
			resp, err = buildDNSResponse(hdr, q, dnsmessage.RCodeSuccess, netip.MustParseAddr("93.184.216.34"), true, time.Minute)
		} else {
			resp, err = buildDNSResponse(hdr, q, dnsmessage.RCodeNameError, netip.Addr{}, false, time.Minute)
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", dohMediaType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
		return
	}
	if proto := r.Header.Get(":protocol"); proto == "connect-udp" {
		b.mu.Lock()
		b.udpPaths = append(b.udpPaths, r.URL.Path)
		b.mu.Unlock()
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		f.Flush()
		cs := NewCapsuleStream(struct {
			io.Reader
			io.Writer
		}{r.Body, h2FlushWriter{w, f}})
		for {
			p, err := cs.ReadDatagram()
			if err != nil {
				return
			}
			if cs.WriteDatagram(p) != nil {
				return
			}
		}
	}
	if r.Host == "evil.example:443" {
		w.Header().Set("Proxy-Status", "boundary; error=http_request_denied; reason=not-on-allowlist")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	b.mu.Lock()
	b.targets = append(b.targets, r.Host)
	b.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	f.Flush()
	io.Copy(h2FlushWriter{w, f}, r.Body) // echo
}

func (b *h2TestBoundary) dial(ctx context.Context) (net.Conn, error) {
	b.mu.Lock()
	b.dialCount++
	b.mu.Unlock()
	client, server := net.Pipe()
	h2s := &http2.Server{}
	go h2s.ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(b.handler)})
	return client, nil
}

func TestH2DialTCPEchoAndMultiplexing(t *testing.T) {
	b := &h2TestBoundary{}
	c := &BoundaryClientH2{DialBoundary: b.dial, Header: http.Header{"Sandbox-Id": []string{"agent-h2"}}}

	// Two concurrent flows must share ONE boundary connection.
	var conns []net.Conn
	for i := 0; i < 2; i++ {
		conn, err := c.DialTCP(context.Background(), "api.example", 443)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	for i, conn := range conns {
		msg := []byte{byte('a' + i), 'i', 'n', 'g'}
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != string(msg) {
			t.Fatalf("echo = %q, want %q", buf, msg)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dialCount != 1 {
		t.Fatalf("boundary dialed %d times, want 1 multiplexed session", b.dialCount)
	}
	if b.sandboxID != "agent-h2" {
		t.Fatalf("Sandbox-Id = %q, not forwarded", b.sandboxID)
	}
}

func TestH2DialTCPRefusalIsDialError(t *testing.T) {
	b := &h2TestBoundary{}
	c := &BoundaryClientH2{DialBoundary: b.dial}
	_, err := c.DialTCP(context.Background(), "evil.example", 443)
	var de *DialError
	if !errors.As(err, &de) {
		t.Fatalf("want *DialError, got %v", err)
	}
	if de.StatusCode != http.StatusForbidden || de.Reason != "not-on-allowlist" {
		t.Fatalf("refusal not preserved: %+v", de)
	}
}

func TestH2DialUDPExtendedConnectEcho(t *testing.T) {
	b := &h2TestBoundary{}
	c := &BoundaryClientH2{DialBoundary: b.dial}
	sess, err := c.DialUDP(context.Background(), "stun.example", 3478)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.WriteDatagram([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	p, err := sess.ReadDatagram()
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != "probe" {
		t.Fatalf("echo = %q", p)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.udpPaths) != 1 || b.udpPaths[0] != "/.well-known/masque/udp/stun.example/3478/" {
		t.Fatalf("connect-udp path = %v", b.udpPaths)
	}
}

// TestEngineDNSThenConnectEndToEnd is the whole contract in one flow,
// with nothing pre-seeded: the guest learns the destination only through
// a wire DNS query, dials the invented answer, and the boundary receives
// an assembled CONNECT carrying the original NAME.
func TestEngineDNSThenConnectEndToEnd(t *testing.T) {
	b := &h2TestBoundary{}
	n := newTestNetWithDialer(t, &BoundaryClientH2{DialBoundary: b.dial})

	// 1. Resolve over the wire, exactly as a guest stack would.
	raddr := fullAddr(netip.MustParseAddr("10.0.0.1"), 53)
	dnsConn, err := gonet.DialUDP(n.guest, nil, &raddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	if _, err := dnsConn.Write(buildQuery(t, "svc.example.test.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	dnsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	nn, err := dnsConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	if _, err := p.Start(buf[:nn]); err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil || len(answers) != 1 {
		t.Fatalf("want 1 A answer, got %v (err %v)", answers, err)
	}
	resolved := netip.AddrFrom4(answers[0].Body.(*dnsmessage.AResource).A)

	// 2. Dial the invented address; 3. the boundary must see the name.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(resolved, 8443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.targets) != 1 || b.targets[0] != "svc.example.test:8443" {
		t.Fatalf("boundary saw %v, want CONNECT svc.example.test:8443 assembled from the DNS answer %v", b.targets, resolved)
	}
}

// TestEngineOverH2Boundary is the full stack on the v2 wire: guest gVisor
// stack -> engine -> one h2 session -> boundary, name preserved.
func TestEngineOverH2Boundary(t *testing.T) {
	b := &h2TestBoundary{}
	n := newTestNetWithDialer(t, &BoundaryClientH2{DialBoundary: b.dial})
	addr, err := n.dns.Resolve4("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range 2 {
		conn, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(addr, 443), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "ping" {
			t.Fatalf("echo = %q", buf)
		}
		conn.Close()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.targets) != 2 || b.targets[0] != "api.example.test:443" {
		t.Fatalf("boundary saw %v, want the NAME api.example.test", b.targets)
	}
	if b.dialCount != 1 {
		t.Fatalf("boundary dialed %d times, want 1 multiplexed session", b.dialCount)
	}
}

func TestH2QueryDoHMultiplexed(t *testing.T) {
	b := &h2TestBoundary{}
	c := &BoundaryClientH2{DialBoundary: b.dial, Header: http.Header{"Sandbox-Id": []string{"agent-h2-doh"}}}
	vdns := NewVirtualDNS()
	doh := NewDoHVirtualDNS(vdns, c.QueryDoH)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Allowed name returns a rewritten synthetic IP.
	raw, err := doh.HandleQueryContext(ctx, buildQuery(t, "api.example.test.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("DoH allowed query: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed reply rcode=%v err=%v", hdr.RCode, err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil || len(answers) != 1 {
		t.Fatalf("answers=%v err=%v", answers, err)
	}
	gotIP := netip.AddrFrom4(answers[0].Body.(*dnsmessage.AResource).A)
	if !vdns.InSyntheticPool(gotIP) {
		t.Fatalf("expected synthetic IP, got %s", gotIP)
	}

	// Disallowed name returns NXDOMAIN over the same H2 session.
	rawNX, err := doh.HandleQueryContext(ctx, buildQuery(t, "missing.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("DoH NXDOMAIN query: %v", err)
	}
	var p2 dnsmessage.Parser
	hdr2, err := p2.Start(rawNX)
	if err != nil || hdr2.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("want NXDOMAIN, got rcode=%v err=%v", hdr2.RCode, err)
	}

	// Subsequent TCP CONNECT shares the exact same HTTP/2 session.
	conn, err := c.DialTCP(ctx, "api.example.test", 443)
	if err != nil {
		t.Fatalf("DialTCP after DoH: %v", err)
	}
	_ = conn.Close()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dialCount != 1 {
		t.Fatalf("boundary dialed %d times, want 1 shared HTTP/2 session across DoH and CONNECT", b.dialCount)
	}
}

func TestBufPipe(t *testing.T) {
	t.Run("wrap-around and half-close drain", func(t *testing.T) {
		p := newBufPipe(64)
		want := make([]byte, 4096)
		for i := range want {
			want[i] = byte(i*31 + 7)
		}
		errCh := make(chan error, 1)
		go func() {
			for off := 0; off < len(want); off += 37 {
				end := min(off+37, len(want))
				if _, err := p.Write(want[off:end]); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- p.CloseWrite()
		}()
		got, err := io.ReadAll(p)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("Write: %v", werr)
		}
		if string(got) != string(want) {
			t.Fatalf("mismatch: got %d bytes, want %d bytes", len(got), len(want))
		}
	})

	t.Run("reader Close unblocks blocked Write", func(t *testing.T) {
		p := newBufPipe(16)
		done := make(chan error, 1)
		go func() {
			_, err := p.Write(make([]byte, 64))
			done <- err
		}()
		time.Sleep(10 * time.Millisecond)
		_ = p.Close()
		select {
		case err := <-done:
			if err != io.ErrClosedPipe {
				t.Fatalf("Write err = %v, want io.ErrClosedPipe", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Write stayed blocked after Close")
		}
	})
}
