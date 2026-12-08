package tun2connect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// recordingDialer answers TCP dials with an echoing pipe and UDP dials
// with an echoing datagram session, recording every requested name.
type recordingDialer struct {
	mu     sync.Mutex
	dials  []string
	refuse bool
}

func (d *recordingDialer) record(kind, name string, port uint16) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dials = append(d.dials, fmt.Sprintf("%s/%s:%d", kind, name, port))
	return !d.refuse
}

func (d *recordingDialer) DialTCP(ctx context.Context, name string, port uint16) (net.Conn, error) {
	if !d.record("tcp", name, port) {
		return nil, &DialError{StatusCode: 403, Status: "403 Forbidden"}
	}
	c, s := net.Pipe()
	go func() {
		io.Copy(s, s)
		s.Close()
	}()
	return c, nil
}

type echoDatagramConn struct {
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (c *echoDatagramConn) WriteDatagram(p []byte) error {
	cp := append([]byte(nil), p...)
	select {
	case c.ch <- cp:
		return nil
	case <-c.closed:
		return net.ErrClosed
	}
}

func (c *echoDatagramConn) ReadDatagram() ([]byte, error) {
	select {
	case p := <-c.ch:
		return p, nil
	case <-c.closed:
		return nil, net.ErrClosed
	}
}

func (c *echoDatagramConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (d *recordingDialer) DialUDP(ctx context.Context, name string, port uint16) (DatagramConn, error) {
	if !d.record("udp", name, port) {
		return nil, &DialError{StatusCode: 403, Status: "403 Forbidden"}
	}
	return &echoDatagramConn{ch: make(chan []byte, 16), closed: make(chan struct{})}, nil
}

// pump shuttles packets between the two halves of the virtual wire.
func pump(ctx context.Context, src, dst *channel.Endpoint) {
	for {
		pkt := src.ReadContext(ctx)
		if pkt == nil {
			return
		}
		proto := pkt.NetworkProtocolNumber
		view := stack.PayloadSince(pkt.NetworkHeader())
		pkt.DecRef()
		if view == nil {
			continue
		}
		np := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(view.AsSlice()),
		})
		dst.InjectInbound(proto, np)
		np.DecRef()
	}
}

type testNet struct {
	eng    *Engine
	dns    *VirtualDNS
	dialer *recordingDialer
	guest  *stack.Stack
}

func newTestNet(t *testing.T) *testNet {
	t.Helper()
	return newTestNetWithLiteralIPs(t, false)
}

func newTestNetWithLiteralIPs(t *testing.T, allowLiteralIPs bool) *testNet {
	t.Helper()
	dialer := &recordingDialer{}
	n := newTestNetWithDialerAndLiteralIPs(t, dialer, allowLiteralIPs)
	n.dialer = dialer
	return n
}

// newTestNetWithDialer wires a guest gVisor stack to the engine through
// channel endpoints, with any Dialer behind the engine.
func newTestNetWithDialer(t *testing.T, dialer Dialer) *testNet {
	t.Helper()
	return newTestNetWithDialerAndLiteralIPs(t, dialer, false)
}

func newTestNetWithDialerAndLiteralIPs(t *testing.T, dialer Dialer, allowLiteralIPs bool) *testNet {
	t.Helper()
	engEP := channel.New(512, 1500, "")
	guestEP := channel.New(512, 1500, "")

	dns := NewVirtualDNS()
	eng, err := New(Config{
		Device:          engEP,
		Dialer:          dialer,
		DNS:             dns,
		EnableUDP:       true,
		DialTimeout:     5 * time.Second,
		UDPIdleTimeout:  2 * time.Second,
		AllowLiteralIPs: allowLiteralIPs,
	})
	if err != nil {
		t.Fatal(err)
	}

	guest := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := guest.CreateNIC(1, guestEP); err != nil {
		t.Fatalf("guest NIC: %s", err)
	}
	if err := guest.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("guest address: %s", err)
	}
	guest.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	go pump(ctx, guestEP, engEP)
	go pump(ctx, engEP, guestEP)
	t.Cleanup(func() {
		cancel()
		eng.Close()
		guest.Close()
		guest.Wait()
	})
	return &testNet{eng: eng, dns: dns, guest: guest}
}

func fullAddr(a netip.Addr, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: port}
}

func TestEngineTCPEchoCarriesName(t *testing.T) {
	n := newTestNet(t)
	addr, err := n.dns.Resolve4("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(addr, 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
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
	n.dialer.mu.Lock()
	defer n.dialer.mu.Unlock()
	if len(n.dialer.dials) != 1 || n.dialer.dials[0] != "tcp/api.example.test:443" {
		t.Fatalf("boundary saw %v, want the NAME api.example.test", n.dialer.dials)
	}
}

func TestEngineIPLiteralUsesBoundary(t *testing.T) {
	for _, test := range []struct {
		address string
		refuse  bool
	}{
		{"203.0.113.10", false},
		{"100.64.9.9", false},
		{"203.0.113.10", true},
	} {
		t.Run(fmt.Sprintf("%s/refuse=%v", test.address, test.refuse), func(t *testing.T) {
			network := newTestNetWithLiteralIPs(t, true)
			network.dialer.refuse = test.refuse
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := gonet.DialContextTCP(ctx, network.guest,
				fullAddr(netip.MustParseAddr(test.address), 443), ipv4.ProtocolNumber)
			if test.refuse {
				if err == nil {
					conn.Close()
					t.Fatal("boundary denial must fail the guest connection")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err := conn.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				response := make([]byte, 4)
				if _, err := io.ReadFull(conn, response); err != nil || string(response) != "ping" {
					t.Fatalf("echo = %q, err = %v", response, err)
				}
			}
			network.dialer.mu.Lock()
			defer network.dialer.mu.Unlock()
			expected := "tcp/" + test.address + ":443"
			if len(network.dialer.dials) != 1 || network.dialer.dials[0] != expected {
				t.Fatalf("boundary saw %v, want %s", network.dialer.dials, expected)
			}
		})
	}
}

func TestEngineUDPIPLiteralUsesBoundary(t *testing.T) {
	network := newTestNetWithLiteralIPs(t, true)
	destination := fullAddr(netip.MustParseAddr("203.0.113.10"), 3478)
	conn, err := gonet.DialUDP(network.guest, nil, &destination, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 32)
	count, err := conn.Read(response)
	if err != nil || string(response[:count]) != "probe" {
		t.Fatalf("UDP echo = %q, err = %v", response[:count], err)
	}
	network.dialer.mu.Lock()
	defer network.dialer.mu.Unlock()
	if len(network.dialer.dials) != 1 || network.dialer.dials[0] != "udp/203.0.113.10:3478" {
		t.Fatalf("boundary saw %v", network.dialer.dials)
	}
}

func TestEngineUnmappedSyntheticAddressFailsClosed(t *testing.T) {
	network := newTestNet(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unallocated synthetic IPv4 address must fail closed locally without dialing the boundary.
	conn, err := gonet.DialContextTCP(ctx, network.guest,
		fullAddr(netip.MustParseAddr("198.18.9.9"), 443), ipv4.ProtocolNumber)
	if err == nil {
		conn.Close()
		t.Fatal("unmapped synthetic IPv4 dial succeeded")
	}

	// Unallocated synthetic IPv4 UDP must also never reach the boundary.
	udpDest := fullAddr(netip.MustParseAddr("198.18.9.9"), 3478)
	udpConn, err := gonet.DialUDP(network.guest, nil, &udpDest, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := udpConn.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := udpConn.Read(buf); err == nil {
		t.Fatal("unmapped synthetic UDP dial unexpectedly echoed")
	}

	// Forwarder directly rejects unmapped synthetic IPv6 addresses too.
	if _, err := network.eng.forwarder.DialTCP(ctx, netip.MustParseAddrPort("[100::9]:443")); !errors.Is(err, ErrUnknownSyntheticAddress) {
		t.Fatalf("DialTCP([100::9]:443) = %v, want ErrUnknownSyntheticAddress", err)
	}

	network.dialer.mu.Lock()
	defer network.dialer.mu.Unlock()
	if len(network.dialer.dials) != 0 {
		t.Fatalf("unmapped synthetic addresses must fail closed locally, but boundary saw %v", network.dialer.dials)
	}
}

func TestEngineBoundaryRefusalBecomesConnectError(t *testing.T) {
	n := newTestNet(t)
	n.dialer.refuse = true
	addr, err := n.dns.Resolve4("evil.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(addr, 443), ipv4.ProtocolNumber); err == nil {
		t.Fatal("a 403 from the boundary must surface as a failed connect")
	}
}

func TestEngineCloseCancelsBoundaryHandshake(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})
	boundary := fakeBoundary(func(req *http.Request, reader *bufio.Reader, conn net.Conn) {
		close(started)
		io.Copy(io.Discard, reader)
		close(finished)
	})
	network := newTestNetWithDialerAndLiteralIPs(t, boundary, true)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialDone := make(chan error, 1)
	go func() {
		conn, err := gonet.DialContextTCP(ctx, network.guest,
			fullAddr(netip.MustParseAddr("203.0.113.10"), 443), ipv4.ProtocolNumber)
		if conn != nil {
			conn.Close()
		}
		dialDone <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("CONNECT did not start")
	}
	closed := make(chan struct{})
	go func() { network.eng.Close(); close(closed) }()
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("engine did not cancel pending boundary handshake")
	}
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("boundary connection survived engine close")
	}
	if err := <-dialDone; err == nil {
		t.Fatal("guest connection succeeded during shutdown")
	}
}

func TestEngineUDPEchoCarriesName(t *testing.T) {
	n := newTestNet(t)
	addr, err := n.dns.Resolve4("stun.example.test")
	if err != nil {
		t.Fatal(err)
	}
	raddr := fullAddr(addr, 3478)
	conn, err := gonet.DialUDP(n.guest, nil, &raddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	nn, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:nn]) != "probe" {
		t.Fatalf("echo = %q", buf[:nn])
	}
	n.dialer.mu.Lock()
	defer n.dialer.mu.Unlock()
	if len(n.dialer.dials) != 1 || n.dialer.dials[0] != "udp/stun.example.test:3478" {
		t.Fatalf("boundary saw %v, want the NAME stun.example.test", n.dialer.dials)
	}
}

func TestEngineAnswersDNSLocally(t *testing.T) {
	n := newTestNet(t)
	// Any destination works: port 53 is always intercepted, never tunneled.
	raddr := fullAddr(netip.MustParseAddr("10.0.0.1"), 53)
	conn, err := gonet.DialUDP(n.guest, nil, &raddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildQuery(t, "model.example.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	nn, err := conn.Read(buf)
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
	if err != nil {
		t.Fatal(err)
	}
	if len(answers) != 1 {
		t.Fatalf("want 1 answer, got %d", len(answers))
	}
	got := netip.AddrFrom4(answers[0].Body.(*dnsmessage.AResource).A)
	if name, ok := n.dns.Reverse(got); !ok || name != "model.example" {
		t.Fatalf("virtual answer %v does not reverse to model.example (got %q, %v)", got, name, ok)
	}
	if len(n.dialer.dials) != 0 {
		t.Fatalf("DNS must never reach the boundary, saw %v", n.dialer.dials)
	}
}

func TestForwarderTCPRelayCancellation(t *testing.T) {
	guest, application := net.Pipe()
	upstream, boundary := net.Pipe()
	defer application.Close()
	defer boundary.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		new(Forwarder).RelayTCP(ctx, guest, upstream)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop both TCP relay directions")
	}
}

func TestForwarderUDPRelayBoundaryClose(t *testing.T) {
	guest, application := net.Pipe()
	defer application.Close()
	session := &echoDatagramConn{ch: make(chan []byte), closed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		new(Forwarder).RelayUDP(context.Background(), guest, session)
		close(done)
	}()
	session.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("boundary close did not stop the guest UDP read")
	}
}

func TestEngineDefaultDeniesLiteralIPsAndDirectDNS(t *testing.T) {
	n := newTestNet(t) // default AllowLiteralIPs: false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Default AllowLiteralIPs=false blocks ClusterIP, cloud metadata, and external DNS locally.
	for _, target := range []string{"10.96.0.1:443", "169.254.169.254:80", "8.8.8.8:53"} {
		ap := netip.MustParseAddrPort(target)
		if _, err := n.eng.forwarder.DialTCP(ctx, ap); !errors.Is(err, ErrLiteralIPDenied) {
			t.Fatalf("Forwarder.DialTCP(%s) = %v, want ErrLiteralIPDenied", target, err)
		}
		conn, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(ap.Addr(), ap.Port()), ipv4.ProtocolNumber)
		if err == nil {
			conn.Close()
			t.Fatalf("guest TCP dial to literal %s unexpectedly succeeded", target)
		}
	}
	if _, err := n.eng.forwarder.DialUDP(ctx, netip.MustParseAddrPort("10.96.0.1:443")); !errors.Is(err, ErrLiteralIPDenied) {
		t.Fatalf("Forwarder.DialUDP(10.96.0.1:443) = %v, want ErrLiteralIPDenied", err)
	}

	// 2. Direct TCP/53, TCP/853, and UDP/853 are blocked locally even for resolved synthetic names.
	synIP, err := n.dns.Resolve4("dns.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{53, 853} {
		if _, err := n.eng.forwarder.DialTCP(ctx, netip.AddrPortFrom(synIP, port)); !errors.Is(err, ErrDirectDNSDenied) {
			t.Fatalf("Forwarder.DialTCP(synthetic:%d) = %v, want ErrDirectDNSDenied", port, err)
		}
		conn, err := gonet.DialContextTCP(ctx, n.guest, fullAddr(synIP, port), ipv4.ProtocolNumber)
		if err == nil {
			conn.Close()
			t.Fatalf("guest TCP/%d to synthetic IP unexpectedly succeeded", port)
		}
	}
	if _, err := n.eng.forwarder.DialUDP(ctx, netip.AddrPortFrom(synIP, 853)); !errors.Is(err, ErrDirectDNSDenied) {
		t.Fatalf("Forwarder.DialUDP(synthetic:853) = %v, want ErrDirectDNSDenied", err)
	}
	udp853 := fullAddr(synIP, 853)
	udpConn, err := gonet.DialUDP(n.guest, nil, &udp853, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := udpConn.Write([]byte("doq-probe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	if _, err := udpConn.Read(buf); err == nil {
		t.Fatal("guest UDP/853 unexpectedly reached boundary")
	}

	// 3. Even with AllowLiteralIPs=true, direct TCP/53 and TCP/UDP 853 remain denied locally.
	fwdAllow := &Forwarder{Dialer: n.dialer, DNS: n.dns, AllowLiteralIPs: true}
	for _, ap := range []netip.AddrPort{
		netip.MustParseAddrPort("8.8.8.8:53"),
		netip.MustParseAddrPort("8.8.8.8:853"),
	} {
		if _, err := fwdAllow.DialTCP(ctx, ap); !errors.Is(err, ErrDirectDNSDenied) {
			t.Fatalf("AllowLiteralIPs Forwarder.DialTCP(%s) = %v, want ErrDirectDNSDenied", ap, err)
		}
		if _, err := fwdAllow.DialUDP(ctx, ap); !errors.Is(err, ErrDirectDNSDenied) {
			t.Fatalf("AllowLiteralIPs Forwarder.DialUDP(%s) = %v, want ErrDirectDNSDenied", ap, err)
		}
	}

	n.dialer.mu.Lock()
	defer n.dialer.mu.Unlock()
	if len(n.dialer.dials) != 0 {
		t.Fatalf("blocked literal IP / direct DNS dials reached PEP: %v", n.dialer.dials)
	}
}

type blockingDNSHandler struct {
	gotDeadline chan bool
	canceled    chan error
}

func (h *blockingDNSHandler) HandleQueryContext(ctx context.Context, _ []byte) ([]byte, error) {
	_, hasDeadline := ctx.Deadline()
	h.gotDeadline <- hasDeadline
	<-ctx.Done()
	h.canceled <- ctx.Err()
	return nil, ctx.Err()
}

func TestForwarderServeDNSAppliesDialTimeout(t *testing.T) {
	handler := &blockingDNSHandler{
		gotDeadline: make(chan bool, 1),
		canceled:    make(chan error, 1),
	}
	f := &Forwarder{
		DNSHandler:  handler,
		DialTimeout: 50 * time.Millisecond,
	}
	client, server := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.ServeDNS(ctx, server)
	}()

	if _, err := client.Write(buildQuery(t, "slow.example.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	select {
	case hasDeadline := <-handler.gotDeadline:
		if !hasDeadline {
			t.Fatal("ServeDNS did not attach a deadline via dialContext")
		}
	case <-time.After(time.Second):
		t.Fatal("handler never invoked")
	}
	select {
	case err := <-handler.canceled:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("handler ctx err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ServeDNS did not time out blocked HandleQueryContext")
	}
	cancel()
	<-done
}
