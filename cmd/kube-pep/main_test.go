package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"

	"github.com/aojea/agents.net/pkg/tun2connect"
)

func TestMain(tests *testing.M) {
	godebug := os.Getenv("GODEBUG")
	if !strings.Contains(godebug, "http2xconnect=1") {
		executable, err := os.Executable()
		if err == nil {
			syscall.Exec(executable, os.Args, append(os.Environ(), "GODEBUG="+godebug+",http2xconnect=1"))
		}
	}
	os.Exit(tests.Run())
}

func boundaryClient(t *testing.T, protocol string) tun2connect.Dialer {
	t.Helper()
	dial := func(ctx context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		if protocol == "h1" {
			go serve(server)
		} else {
			go new(http2.Server).ServeConn(server, &http2.ServeConnOpts{Handler: serveH2(newSession(""))})
		}
		t.Cleanup(func() { client.Close(); server.Close() })
		return client, nil
	}
	if protocol == "h2" {
		return &tun2connect.BoundaryClientH2{DialBoundary: dial}
	}
	return &tun2connect.BoundaryClient{DialBoundary: dial}
}

func setResolver(t *testing.T, lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)) {
	t.Helper()
	previous := lookupNetIP
	t.Cleanup(func() { lookupNetIP = previous })
	lookupNetIP = lookup
}

// captureAudit redirects audit records to a buffer for the test.
func captureAudit(t *testing.T) *bytes.Buffer {
	t.Helper()
	auditMu.Lock()
	previous := auditOut
	buffer := &bytes.Buffer{}
	auditOut = buffer
	auditMu.Unlock()
	t.Cleanup(func() { auditMu.Lock(); auditOut = previous; auditMu.Unlock() })
	return buffer
}

func TestBoundaryTLSConfig(t *testing.T) {
	for _, test := range []struct{ name, cert, key, ca, san string }{
		{"CA-without-TLS", "", "", "ca.pem", ""},
		{"SAN-without-TLS", "", "", "", "client.example"},
		{"certificate-only", "cert.pem", "", "", ""},
		{"key-only", "", "key.pem", "", ""},
		{"CA-and-key-only", "", "key.pem", "ca.pem", ""},
		{"missing-files", "missing.pem", "missing.key", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if config, err := boundaryTLSConfig(test.cert, test.key, test.ca, test.san, false); err == nil || config != nil {
				t.Fatalf("invalid TLS config accepted: %v, %v", config, err)
			}
		})
	}
	if config, err := boundaryTLSConfig("", "", "", "", false); err != nil || config != nil {
		t.Fatalf("explicit local plaintext config: %v, %v", config, err)
	}
	certPath, keyPath := testTLSFiles(t)
	if _, err := boundaryTLSConfig(certPath, keyPath, "", "client.example", false); err == nil {
		t.Fatal("-tls-allowed-client-san without -tls-client-ca accepted")
	}
	if _, err := boundaryTLSConfig(certPath, keyPath, certPath, " , ", false); err == nil {
		t.Fatal("empty comma-only -tls-allowed-client-san accepted")
	}
	for _, useH2 := range []bool{false, true} {
		for _, clientCA := range []string{"", certPath} {
			config, err := boundaryTLSConfig(certPath, keyPath, clientCA, "", useH2)
			if err != nil {
				t.Fatal(err)
			}
			if config.MinVersion < tls.VersionTLS12 || len(config.Certificates) != 1 || config.GetConfigForClient == nil {
				t.Fatal("missing TLS minimum, certificate, or hot-reload hook")
			}
			wantProtos := []string{"http/1.1"}
			if useH2 {
				wantProtos = []string{"h2", "http/1.1"}
			}
			if !slices.Equal(config.NextProtos, wantProtos) {
				t.Fatalf("useH2=%v NextProtos=%v, want %v", useH2, config.NextProtos, wantProtos)
			}
			if !slices.Equal(config.CipherSuites, aeadTLS12CipherSuites()) {
				t.Fatalf("CipherSuites=%v, want AEAD-only TLS 1.2 suites", config.CipherSuites)
			}
			if clientCA != "" && (config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil) {
				t.Fatal("client CA must require verified client certificates")
			}
		}
	}
	if _, err := boundaryTLSConfig(certPath, keyPath, keyPath, "", false); err == nil {
		t.Fatal("non-certificate client CA accepted")
	}
	if _, err := boundaryTLSConfig(certPath, certPath, "", "", false); err == nil {
		t.Fatal("invalid private key accepted")
	}
}

func testTLSFiles(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boundary-test"},
		DNSNames: []string{"boundary"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: certificate},
		keyPath:  {Type: "PRIVATE KEY", Bytes: privateKey},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func TestTunnelPayloadDoesNotGrantAuthority(t *testing.T) {
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32"}`, `,"features":{"h2":true}`))
	for _, protocol := range []string{"h1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			upstream, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			var connections atomic.Int32
			go func() {
				for {
					conn, err := upstream.Accept()
					if err != nil {
						return
					}
					connections.Add(1)
					go func() { defer conn.Close(); io.Copy(conn, conn) }()
				}
			}()
			client := boundaryClient(t, protocol)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, "127.0.0.1", uint16(upstream.Addr().(*net.TCPAddr).Port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			payload := "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\nSandbox-Id: forged-admin\r\nAuthorization: Bearer guest-value\r\n\r\n\x00opaque-data"
			if _, err := io.WriteString(conn, payload); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, response); err != nil || string(response) != payload {
				t.Fatalf("tunnel content was not passed unchanged: %q, %v", response, err)
			}
			_, err = client.DialTCP(ctx, "192.0.2.1", 443)
			var denial *tun2connect.DialError
			if !errors.As(err, &denial) || denial.StatusCode != http.StatusForbidden {
				t.Fatalf("payload changed boundary authorization: %v", err)
			}
			if connections.Load() != 1 {
				t.Fatalf("unexpected upstream connections: %d", connections.Load())
			}
		})
	}
}

// TestHostnameDialsCheckedAddress sends a hostname CONNECT and checks the
// boundary dials the resolved address it checked rather than the name.
func TestHostnameDialsCheckedAddress(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	var connections atomic.Int32
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	port := uint16(upstream.Addr().(*net.TCPAddr).Port)
	setResolver(t, func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	for _, protocol := range []string{"h1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			client := boundaryClient(t, protocol)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			// Loopback is not public: without an exception the resolved address is denied.
			setPolicy(t, policyJSON(`{"name":"echo.example"},{"name":"rebound.example"}`, `,"features":{"h2":true}`))
			_, err := client.DialTCP(ctx, "rebound.example", port)
			var refusal *tun2connect.DialError
			if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusForbidden || refusal.Reason != "resolved-address-denied" {
				t.Fatalf("allowed name resolving to loopback must be denied: %v", err)
			}
			if connections.Load() != 0 {
				t.Fatal("denied name produced an upstream connection")
			}
			setPolicy(t, policyJSON(`{"name":"echo.example"},{"name":"rebound.example"}`, `,"features":{"h2":true},"resolved_addresses":[{"cidr":"127.0.0.1/32"}]`))
			conn, err := client.DialTCP(ctx, "echo.example", port)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if _, err := conn.Write([]byte("named")); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 5)
			if _, err := io.ReadFull(conn, response); err != nil || string(response) != "named" {
				t.Fatalf("echo = %q, err = %v", response, err)
			}
			connections.Store(0)
		})
	}
}

func TestRequestHeadDeadline(t *testing.T) {
	previous := headTimeout.Load()
	t.Cleanup(func() { headTimeout.Store(previous) })
	headTimeout.Store(50 * time.Millisecond)
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() { defer close(done); serve(server) }()
	// A client that never completes the request head must not hold the
	// handler indefinitely; net.Pipe honors deadlines.
	client.SetDeadline(time.Now().Add(time.Second))
	io.WriteString(client, "CONNECT ")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stalled request head kept the handler alive")
	}
}

func TestLiteralTCPThroughBoundary(t *testing.T) {
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32"},{"cidr":"::1/128"}`, `,"features":{"h2":true}`))
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			upstream, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			go func() {
				for {
					conn, err := upstream.Accept()
					if err != nil {
						return
					}
					go func() { defer conn.Close(); io.Copy(conn, conn) }()
				}
			}()
			for _, protocol := range []string{"h1", "h2"} {
				t.Run(protocol, func(t *testing.T) {
					client := boundaryClient(t, protocol)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					conn, err := client.DialTCP(ctx, host, uint16(upstream.Addr().(*net.TCPAddr).Port))
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					if _, err := conn.Write([]byte("literal")); err != nil {
						t.Fatal(err)
					}
					response := make([]byte, 7)
					if _, err := io.ReadFull(conn, response); err != nil || string(response) != "literal" {
						t.Fatalf("echo = %q, err = %v", response, err)
					}
					_, err = client.DialTCP(ctx, "192.0.2.1", 443)
					var refusal *tun2connect.DialError
					if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusForbidden {
						t.Fatalf("unlisted IP should be denied: %v", err)
					}
				})
			}
		})
	}
}

func TestLiteralUDPThroughBoundary(t *testing.T) {
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32","transports":["tcp","udp"]},{"cidr":"::1/128","transports":["tcp","udp"]}`, `,"features":{"udp":true,"h2":true}`))
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			upstream, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			go func() {
				buffer := make([]byte, 128)
				for {
					count, peer, err := upstream.ReadFrom(buffer)
					if err != nil {
						return
					}
					upstream.WriteTo(buffer[:count], peer)
				}
			}()
			for _, protocol := range []string{"h1", "h2"} {
				t.Run(protocol, func(t *testing.T) {
					client := boundaryClient(t, protocol)
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					session, err := client.DialUDP(ctx, host, uint16(upstream.LocalAddr().(*net.UDPAddr).Port))
					if err != nil {
						t.Fatal(err)
					}
					defer session.Close()
					stop := context.AfterFunc(ctx, func() { session.Close() })
					defer stop()
					if err := session.WriteDatagram([]byte("literal")); err != nil {
						t.Fatal(err)
					}
					response, err := session.ReadDatagram()
					if err != nil || string(response) != "literal" {
						t.Fatalf("UDP echo = %q, err = %v", response, err)
					}
					_, err = client.DialUDP(ctx, "192.0.2.1", 3478)
					var refusal *tun2connect.DialError
					if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusForbidden {
						t.Fatalf("unlisted UDP IP should be denied: %v", err)
					}
				})
			}
		})
	}
}

// echoListener returns a TCP echo server and a counter of accepted connections.
func echoListener(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var connections atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	return ln, &connections
}

// TestAuditRecordsAreStructured checks that each decision is one JSON
// object carrying the listener-bound identity and that guest-controlled
// text cannot break the record apart.
func TestAuditRecordsAreStructured(t *testing.T) {
	previousListener, previousPolicy := listenerName, current.Load()
	t.Cleanup(func() { listenerName = previousListener; current.Store(previousPolicy) })
	listenerName = "unix:///run/a.sock"
	p, err := loadDescriptor([]byte(`{"agents_net_policy":1,"version":"v7","sandbox":"sandbox-a","default":"deny","rules":[{"id":"loop","cidr":"127.0.0.1/32"}]}`), "gen-3")
	if err != nil {
		t.Fatal(err)
	}
	current.Store(p)
	output := captureAudit(t)
	upstream, _ := echoListener(t)
	port := uint16(upstream.Addr().(*net.TCPAddr).Port)
	client := boundaryClient(t, "h1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// Commas, semicolons, and equals signs are legal in an HTTP authority
	// and would split or spoof fields in a space- or comma-delimited log;
	// they are not hostname characters, so the request is malformed.
	// Quotes and control characters are rejected by the HTTP parser and
	// never reach the record.
	hostile := "evil,decision=allow;address=203.0.113.1.example"
	if _, err := client.DialTCP(ctx, hostile, 443); err == nil {
		t.Fatal("hostile name was allowed")
	}
	// Records are written when the decision is made; the allow record may
	// still be in flight when DialTCP returns, so wait briefly.
	var lines []string
	for range 50 {
		lines = strings.Split(strings.TrimSpace(output.String()), "\n")
		if len(lines) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(lines) != 2 {
		t.Fatalf("want 2 records, got %d: %q", len(lines), output.String())
	}
	var records []auditRecord
	for _, line := range lines {
		var record auditRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("record is not one JSON object: %q: %v", line, err)
		}
		if record.Sandbox != "sandbox-a" || record.Policy != "v7" || record.Generation != "gen-3" || record.Listener != "unix:///run/a.sock" || record.Wire != "h1" || record.Transport != "tcp" || record.Time == "" {
			t.Fatalf("missing listener-bound fields: %+v", record)
		}
		records = append(records, record)
	}
	if records[0].Decision != "allow" || records[0].Rule != "loop" || records[0].Address != upstream.Addr().String() || records[0].Destination != net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))) {
		t.Fatalf("allow record: %+v", records[0])
	}
	if records[1].Decision != "block" || records[1].Reason != "malformed-target" || records[1].Destination != hostile+":443" {
		t.Fatalf("block record did not preserve the hostile destination as data: %+v", records[1])
	}
}

// TestConnectionBudget checks that connections over -max-connections are
// refused with 503 before their request head is read and that a slot is
// released when its connection ends.
func TestConnectionBudget(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "b.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveListener(ln, false, 1, 1)
	captureAudit(t)

	first, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := http.ReadResponse(bufio.NewReader(second), nil)
	if err != nil || response.StatusCode != http.StatusServiceUnavailable || tun2connect.ProxyStatusReason(response.Header) != "busy" {
		t.Fatalf("second connection: %v, %v", response, err)
	}
	first.Close()
	// The slot is released asynchronously; retry until a third connection
	// is served (405 for a non-CONNECT request proves it reached serve).
	deadline := time.Now().Add(5 * time.Second)
	for {
		third, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		third.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(third, "GET / HTTP/1.1\r\nHost: boundary\r\n\r\n")
		response, err := http.ReadResponse(bufio.NewReader(third), nil)
		third.Close()
		if err == nil && response.StatusCode == http.StatusMethodNotAllowed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot never released: %v, %v", response, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestIdleTunnelIsClosed checks that a tunnel with no traffic in either
// direction is closed after -idle-timeout on both wires, while an active
// tunnel survives.
func TestIdleTunnelIsClosed(t *testing.T) {
	previous := idleTimeout.Load()
	t.Cleanup(func() { idleTimeout.Store(previous) })
	idleTimeout.Store(100 * time.Millisecond)
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32"}`, `,"features":{"h2":true}`))
	upstream, _ := echoListener(t)
	port := uint16(upstream.Addr().(*net.TCPAddr).Port)
	for _, protocol := range []string{"h1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			client := boundaryClient(t, protocol)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, "127.0.0.1", port)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			buffer := make([]byte, 1)
			// Traffic every 40ms keeps a 100ms idle tunnel open.
			for range 5 {
				if _, err := conn.Write([]byte("k")); err != nil {
					t.Fatal(err)
				}
				conn.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := io.ReadFull(conn, buffer); err != nil {
					t.Fatalf("active tunnel was closed: %v", err)
				}
				time.Sleep(40 * time.Millisecond)
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			start := time.Now()
			if _, err := conn.Read(buffer); err == nil {
				t.Fatal("idle tunnel delivered data")
			} else if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("idle tunnel still open after %s", time.Since(start))
			}
		})
	}
}

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	pool    *x509.CertPool
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &testCA{cert: parsed, key: key, certPEM: certPEM, pool: pool}
}

func (ca *testCA) issueCert(t *testing.T, tmpl *x509.Certificate) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM, keyPEM
}

func writeFileWithNewStamp(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestClientSANPinning(t *testing.T) {
	ca := newTestCA(t, "pin-ca")
	_, srvCertPEM, srvKeyPEM := ca.issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(10),
		DNSNames:     []string{"boundary"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	dir := t.TempDir()
	certPath := filepath.Join(dir, "srv.crt")
	keyPath := filepath.Join(dir, "srv.key")
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(certPath, srvCertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, srvKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, ca.certPEM, 0600); err != nil {
		t.Fatal(err)
	}

	mustURI := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	allowed := "spiffe://cluster.local/ns/kube-system/sa/dra-agent, node-agent.cluster.local, cn-only-client"
	srvTLS, err := boundaryTLSConfig(certPath, keyPath, caPath, allowed, true)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = io.WriteString(tc, "ok")
				}
			}()
		}
	}()

	cases := []struct {
		name    string
		tmpl    *x509.Certificate
		wantErr bool
	}{
		{
			name: "allowed SPIFFE URI SAN",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(101),
				URIs:         []*url.URL{mustURI("spiffe://cluster.local/ns/kube-system/sa/dra-agent")},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
		},
		{
			name: "disallowed SPIFFE URI SAN",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(102),
				URIs:         []*url.URL{mustURI("spiffe://cluster.local/ns/default/sa/rogue")},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
			wantErr: true,
		},
		{
			name: "allowed DNS SAN case-insensitive",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(103),
				DNSNames:     []string{"NODE-AGENT.CLUSTER.LOCAL"},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
		},
		{
			name: "disallowed DNS SAN does not fall back to allowed CN",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(104),
				Subject:      pkix.Name{CommonName: "cn-only-client"},
				DNSNames:     []string{"rogue.cluster.local"},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
			wantErr: true,
		},
		{
			name: "CN fallback allowed when SANs absent",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(105),
				Subject:      pkix.Name{CommonName: "cn-only-client"},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
		},
		{
			name: "CN fallback cannot spoof URI SAN allowlist entry",
			tmpl: &x509.Certificate{
				SerialNumber: big.NewInt(106),
				Subject:      pkix.Name{CommonName: "spiffe://cluster.local/ns/kube-system/sa/dra-agent"},
				NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientCert, _, _ := ca.issueCert(t, tc.tmpl)
			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				RootCAs:      ca.pool,
				Certificates: []tls.Certificate{clientCert},
				ServerName:   "boundary",
			})
			if err == nil {
				defer conn.Close()
				buf := make([]byte, 2)
				_, err = io.ReadFull(conn, buf)
			}
			if tc.wantErr && err == nil {
				t.Fatal("unauthorized client SAN was accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("authorized client SAN was rejected: %v", err)
			}
		})
	}
}

func TestBoundaryTLSHotReload(t *testing.T) {
	ca1 := newTestCA(t, "ca-1")
	ca2 := newTestCA(t, "ca-2")

	_, srv1PEM, srv1KeyPEM := ca1.issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(11),
		DNSNames:     []string{"boundary"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	_, srv2PEM, srv2KeyPEM := ca1.issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(22),
		DNSNames:     []string{"boundary"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	client1, _, _ := ca1.issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(31),
		DNSNames:     []string{"node-agent"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	client2, _, _ := ca2.issueCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(32),
		DNSNames:     []string{"node-agent"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	dir := t.TempDir()
	certPath := filepath.Join(dir, "srv.crt")
	keyPath := filepath.Join(dir, "srv.key")
	caPath := filepath.Join(dir, "ca.crt")
	t0 := time.Now().Add(-10 * time.Second)
	writeFileWithNewStamp(t, certPath, srv1PEM, t0)
	writeFileWithNewStamp(t, keyPath, srv1KeyPEM, t0)
	writeFileWithNewStamp(t, caPath, ca1.certPEM, t0)

	srvTLS, err := boundaryTLSConfig(certPath, keyPath, caPath, "node-agent", false)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					_, _ = io.WriteString(tc, "ok")
				}
			}()
		}
	}()

	dialAndCheck := func(client tls.Certificate) (*big.Int, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs:      ca1.pool,
			Certificates: []tls.Certificate{client},
			ServerName:   "boundary",
		})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
		return conn.ConnectionState().PeerCertificates[0].SerialNumber, nil
	}

	// 1. Initial cert serial=11 and CA1 client works; CA2 client rejected.
	if serial, err := dialAndCheck(client1); err != nil || serial.Cmp(big.NewInt(11)) != 0 {
		t.Fatalf("initial handshake: serial=%v err=%v", serial, err)
	}
	if _, err := dialAndCheck(client2); err == nil {
		t.Fatal("client2 accepted before CA rotation")
	}

	// 2. Rotate server cert (serial=22) and ClientCA (ca2) on disk.
	t1 := t0.Add(5 * time.Second)
	writeFileWithNewStamp(t, certPath, srv2PEM, t1)
	writeFileWithNewStamp(t, keyPath, srv2KeyPEM, t1)
	writeFileWithNewStamp(t, caPath, ca2.certPEM, t1)

	// 3. Concurrent handshakes after rotation see serial=22, accept client2, reject client1.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serial, err := dialAndCheck(client2)
			if err != nil || serial.Cmp(big.NewInt(22)) != 0 {
				t.Errorf("post-rotation client2: serial=%v err=%v", serial, err)
			}
		}()
	}
	wg.Wait()
	if _, err := dialAndCheck(client1); err == nil {
		t.Fatal("old CA1 client1 accepted after CA rotation")
	}
}

func TestPolicyFeaturesH2Enforcement(t *testing.T) {
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32"}`, `,"features":{"h2":false,"udp":true,"doh":true}`))
	output := captureAudit(t)
	handler := serveH2(newSession("spiffe://cluster.local/ns/default/sa/agent"))

	// CONNECT over H2 must be rejected with 403 h2-disabled.
	req := httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:443", nil)
	req.Host = "127.0.0.1:443"
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden || tun2connect.ProxyStatusReason(rec.Header()) != "h2-disabled" {
		t.Fatalf("h2 CONNECT with h2=false: %d %q", rec.Code, tun2connect.ProxyStatusReason(rec.Header()))
	}

	// DoH over H2 must also be rejected with 403 h2-disabled.
	dohReq := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(buildDoHTestQuery(t, "api.example.", dnsmessage.TypeA)))
	dohReq.Header.Set("Content-Type", dohMediaType)
	dohRec := httptest.NewRecorder()
	handler(dohRec, dohReq)
	if dohRec.Code != http.StatusForbidden || tun2connect.ProxyStatusReason(dohRec.Header()) != "h2-disabled" {
		t.Fatalf("h2 DoH with h2=false: %d %q", dohRec.Code, tun2connect.ProxyStatusReason(dohRec.Header()))
	}
	if !strings.Contains(output.String(), `"reason":"h2-disabled"`) {
		t.Fatalf("audit missing h2-disabled: %s", output.String())
	}
}

func TestAttestedIdentityAuditAndNamespaceEnforcement(t *testing.T) {
	upstream, _ := echoListener(t)
	port := strconv.Itoa(upstream.Addr().(*net.TCPAddr).Port)
	setResolver(t, func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	setPolicy(t, policyJSON(
		`{"id":"loop","cidr":"127.0.0.1/32","ports":[`+port+`]},{"id":"api","name":"api.example"}`,
		`,"allowed_namespaces":["agents","sandbox-ns"],"features":{"h2":true,"doh":true}`,
	))

	t.Run("H1 audited and allowed", func(t *testing.T) {
		output := captureAudit(t)
		raw := "CONNECT 127.0.0.1:" + port + " HTTP/1.1\r\n" +
			"Host: 127.0.0.1:" + port + "\r\n" +
			"Agents-Net-Principal: k8s://agents/default/pod-a\r\n" +
			"Agents-Net-Generation: gen-42\r\n" +
			"Agents-Net-Attributes: ns=\"agents\", pod=\"pod-a\"\r\n\r\nafter-head"
		status, reason, echoed := rawRequest(t, raw)
		if status != http.StatusOK || reason != "" || !echoed {
			t.Fatalf("H1 allowed namespace: status=%d reason=%q echoed=%v", status, reason, echoed)
		}
		var rec auditRecord
		if err := json.Unmarshal([]byte(strings.TrimSpace(output.String())), &rec); err != nil {
			t.Fatalf("unmarshal audit %q: %v", output.String(), err)
		}
		if rec.Principal != "k8s://agents/default/pod-a" || rec.AttestedGeneration != "gen-42" || rec.Attributes != `ns="agents", pod="pod-a"` {
			t.Fatalf("audit record missing attested identity fields: %+v", rec)
		}
	})

	t.Run("H2 namespace matrix", func(t *testing.T) {
		handler := serveH2(newSession("peer-1"))
		cases := []struct {
			name       string
			headers    http.Header
			wantStatus int
			wantReason string
		}{
			{
				name: "matching principal and attributes",
				headers: http.Header{
					"Agents-Net-Principal":  {"k8s://agents/default/pod-1"},
					"Agents-Net-Generation": {"sb-1"},
					"Agents-Net-Attributes": {`node="n1", ns="agents", pod="pod-1"`},
				},
				wantStatus: http.StatusOK,
			},
			{
				name:       "principal only allowed",
				headers:    http.Header{"Agents-Net-Principal": {"k8s://sandbox-ns/pod-2"}},
				wantStatus: http.StatusOK,
			},
			{
				name:       "attributes only allowed",
				headers:    http.Header{"Agents-Net-Attributes": {`ns="sandbox-ns", pod="pod-2"`}},
				wantStatus: http.StatusOK,
			},
			{
				name:       "missing headers denied",
				headers:    http.Header{},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "disallowed namespace denied",
				headers:    http.Header{"Agents-Net-Principal": {"k8s://kube-system/default/pod-1"}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name: "disagreeing headers denied",
				headers: http.Header{
					"Agents-Net-Principal":  {"k8s://agents/default/pod-1"},
					"Agents-Net-Attributes": {`ns="other", pod="pod-1"`},
				},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "malformed principal without slash denied",
				headers:    http.Header{"Agents-Net-Principal": {"k8s://pod-uid-only"}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "duplicate principal header denied",
				headers:    http.Header{"Agents-Net-Principal": {"k8s://agents/pod-1", "k8s://evil/pod-2"}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "spoofed ns inside quoted custom attribute denied",
				headers:    http.Header{"Agents-Net-Attributes": {`note="x, ns=\"agents\""`}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "duplicate ns key in attributes denied",
				headers:    http.Header{"Agents-Net-Attributes": {`ns="agents", ns="evil"`}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name:       "unquoted ns token in attributes denied",
				headers:    http.Header{"Agents-Net-Attributes": {`ns=agents`}},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
			{
				name: "malformed attributes fails even with valid principal",
				headers: http.Header{
					"Agents-Net-Principal":  {"k8s://agents/pod-1"},
					"Agents-Net-Attributes": {`ns="unterminated`},
				},
				wantStatus: http.StatusForbidden,
				wantReason: "namespace-not-allowed",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				output := captureAudit(t)
				req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(buildDoHTestQuery(t, "api.example.", dnsmessage.TypeA)))
				req.Header.Set("Content-Type", dohMediaType)
				for k, vs := range tc.headers {
					for _, v := range vs {
						req.Header.Add(k, v)
					}
				}
				rec := httptest.NewRecorder()
				handler(rec, req)
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (reason=%q)", rec.Code, tc.wantStatus, tun2connect.ProxyStatusReason(rec.Header()))
				}
				if tc.wantReason != "" && tun2connect.ProxyStatusReason(rec.Header()) != tc.wantReason {
					t.Fatalf("reason = %q, want %q", tun2connect.ProxyStatusReason(rec.Header()), tc.wantReason)
				}
				var auditRec auditRecord
				if err := json.Unmarshal([]byte(strings.TrimSpace(output.String())), &auditRec); err != nil {
					t.Fatalf("unmarshal audit %q: %v", output.String(), err)
				}
				if p := tc.headers.Get("Agents-Net-Principal"); p != "" && len(tc.headers.Values("Agents-Net-Principal")) == 1 && auditRec.Principal != p {
					t.Fatalf("audit principal = %q, want %q", auditRec.Principal, p)
				}
			})
		}
	})
}

func TestDialAuthorizedCancellationAndCandidateCap(t *testing.T) {
	addrs := make([]netip.Addr, 12)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
	}

	// Candidate cap: at most 8 addresses are dialed even when #9 would succeed.
	var attempts int
	conn, err := dialAuthorizedWith(context.Background(), func(ctx context.Context, network, addr string) (net.Conn, error) {
		attempts++
		if attempts == 9 {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		return nil, errors.New("refused")
	}, "tcp", addrs, "443")
	if conn != nil || err == nil {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("dial beyond candidate cap succeeded: conn=%v err=%v", conn, err)
	}
	if attempts != maxDialCandidates {
		t.Fatalf("attempts = %d, want %d", attempts, maxDialCandidates)
	}

	// Canceled context aborts immediately without dialing further candidates.
	ctx, cancel := context.WithCancel(context.Background())
	attempts = 0
	_, err = dialAuthorizedWith(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
		attempts++
		cancel()
		return nil, ctx.Err()
	}, "tcp", addrs, "443")
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("canceled dial: attempts=%d err=%v, want 1 and context.Canceled", attempts, err)
	}
}

func TestServeH2HostAndMasqueAndDoHH1Smuggling(t *testing.T) {
	setPolicy(t, policyJSON(`{"cidr":"127.0.0.1/32","transports":["tcp","udp"]},{"cidr":"2001:db8::/64","transports":["udp"]}`, `,"features":{"h2":true,"udp":true,"doh":true}`))
	captureAudit(t)

	// 1. serveH2 rejects invalid Host header on CONNECT.
	handler := serveH2(newSession("peer"))
	for _, badHost := range []string{"user@127.0.0.1:443", "127.0.0.1:443/path", "bad host:443"} {
		req := httptest.NewRequest(http.MethodConnect, "http://boundary", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusBadRequest || tun2connect.ProxyStatusReason(rec.Header()) != "malformed-target" {
			t.Errorf("H2 bad host %q: got %d %q, want 400 malformed-target", badHost, rec.Code, tun2connect.ProxyStatusReason(rec.Header()))
		}
	}

	// 2. masqueTarget single-decode prevents double-decoding (%253A) and requires exact prefix + single trailing slash.
	if host, port, ok := masqueTarget("/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/"); !ok || host != "2001:db8::1" || port != "53" {
		t.Fatalf("single-encoded IPv6 failed: host=%q port=%q ok=%v", host, port, ok)
	}
	if host, _, ok := masqueTarget("/.well-known/masque/udp/2001%253Adb8%253A%253A1/53/"); ok && host == "2001:db8::1" {
		t.Fatalf("double-encoded IPv6 was decoded twice: %q", host)
	}
	for _, badPath := range []string{
		"/.well-known/masque/udp/127.0.0.1/53",
		"/.well-known/masque/udp/127.0.0.1/53//",
		"//.well-known/masque/udp/127.0.0.1/53/",
		"/.well-known/masque/udp/127.0.0.1/53/?q=1",
		"/.well-known/masque/udp/127.0.0.1/53/#f",
		"/.well-known/masque/udp/evil.com%2F53/443/",
		"/.well-known/masque/udp/127.0.0.1/%35%33/",
	} {
		if host, port, ok := masqueTarget(badPath); ok {
			t.Errorf("masqueTarget(%q) unexpectedly accepted: %q:%q", badPath, host, port)
		}
	}

	// 3. H2 connect-udp rejects missing Capsule-Protocol and double-encoded IPv6.
	reqNoCap := httptest.NewRequest(http.MethodConnect, "http://boundary/.well-known/masque/udp/127.0.0.1/53/", nil)
	reqNoCap.Header.Set(":protocol", "connect-udp")
	recNoCap := httptest.NewRecorder()
	handler(recNoCap, reqNoCap)
	if recNoCap.Code != http.StatusBadRequest || tun2connect.ProxyStatusReason(recNoCap.Header()) != "missing-capsule-protocol" {
		t.Fatalf("H2 connect-udp without Capsule-Protocol: %d %q", recNoCap.Code, tun2connect.ProxyStatusReason(recNoCap.Header()))
	}

	reqDbl := httptest.NewRequest(http.MethodConnect, "http://boundary/.well-known/masque/udp/2001%253Adb8%253A%253A1/53/", nil)
	reqDbl.Header.Set(":protocol", "connect-udp")
	reqDbl.Header.Set("Capsule-Protocol", "?1")
	recDbl := httptest.NewRecorder()
	handler(recDbl, reqDbl)
	if recDbl.Code != http.StatusBadRequest {
		t.Fatalf("H2 connect-udp double-encoded IPv6: status=%d reason=%q, want 400", recDbl.Code, tun2connect.ProxyStatusReason(recDbl.Header()))
	}

	// 4. H1 DoH rejects duplicate Content-Length and Transfer-Encoding.
	dohBody := string(buildDoHTestQuery(t, "api.example.", dnsmessage.TypeA))
	for _, tc := range []struct {
		name   string
		raw    string
		reason string
	}{
		{
			name:   "duplicate Content-Length",
			raw:    "POST /dns-query HTTP/1.1\r\nHost: boundary\r\nContent-Type: application/dns-message\r\nContent-Length: " + strconv.Itoa(len(dohBody)) + "\r\nContent-Length: " + strconv.Itoa(len(dohBody)) + "\r\n\r\n" + dohBody,
			reason: "malformed-doh-length",
		},
		{
			name:   "Transfer-Encoding chunked",
			raw:    "POST /dns-query HTTP/1.1\r\nHost: boundary\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nContent-Length: " + strconv.Itoa(len(dohBody)) + "\r\n\r\n" + dohBody,
			reason: "unsupported-transfer-encoding",
		},
		{
			name:   "signed Content-Length",
			raw:    "POST /dns-query HTTP/1.1\r\nHost: boundary\r\nContent-Type: application/dns-message\r\nContent-Length: +" + strconv.Itoa(len(dohBody)) + "\r\n\r\n" + dohBody,
			reason: "malformed-doh-length",
		},
		{
			name:   "empty Host header on H1 CONNECT",
			raw:    "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: \r\n\r\n",
			reason: "missing-host",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, reason, _ := rawRequest(t, tc.raw)
			if status != http.StatusBadRequest || reason != tc.reason {
				t.Fatalf("got %d %q, want 400 %q", status, reason, tc.reason)
			}
		})
	}

	env := withGoDebug([]string{"PATH=/usr/bin", "GODEBUG=netdns=go"}, "http2xconnect=1")
	godebugCount := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "GODEBUG=") {
			godebugCount++
			if kv != "GODEBUG=netdns=go,http2xconnect=1" {
				t.Fatalf("withGoDebug produced %q, want GODEBUG=netdns=go,http2xconnect=1", kv)
			}
		}
	}
	if godebugCount != 1 {
		t.Fatalf("withGoDebug produced %d GODEBUG entries, want 1", godebugCount)
	}
}
