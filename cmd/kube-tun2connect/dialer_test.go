package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aojea/agents.net/pkg/tun2connect"
)

func TestBoundaryDialerSchemes(t *testing.T) {
	tests := []struct {
		proxy   string
		wantErr bool
	}{
		{"unix:///tmp/test.sock", false},
		{"tcp://127.0.0.1:8080", false},
		{"vsock://2:10050", false},
		{"http://127.0.0.1:8080", true},
		{"vsock://invalid", true},
		{"://invalid-url", true},
	}

	for _, tt := range tests {
		dial, err := boundaryDialer(tt.proxy)
		if (err != nil) != tt.wantErr {
			t.Errorf("boundaryDialer(%q) error = %v, wantErr %v", tt.proxy, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && dial == nil {
			t.Errorf("boundaryDialer(%q) returned nil dialer without error", tt.proxy)
		}
	}
}

func TestDialVSOCKInvalidAddresses(t *testing.T) {
	badAddrs := []string{
		"only-port",
		"not-a-number:1000",
		"2:not-a-number",
		"1:2:3",
	}

	for _, addr := range badAddrs {
		_, err := dialVSOCK(context.Background(), addr)
		if err == nil {
			t.Errorf("dialVSOCK(%q) expected error, got nil", addr)
		}
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialVSOCK(cancelled, "2:10050"); !errors.Is(err, context.Canceled) {
		t.Errorf("dialVSOCK(cancelled) = %v, want context.Canceled", err)
	}
}

// TestIngressOnlyReachesPinnedPort runs the ingress handshake against two
// loopback listeners and checks that only the pinned one is reachable,
// whatever port the caller names, and that refusals carry Proxy-Status.
func TestIngressOnlyReachesPinnedPort(t *testing.T) {
	listen := func(banner string) uint16 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				io.WriteString(conn, banner)
				conn.Close()
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	pinned, other := listen("pinned\n"), listen("other\n")
	socket := filepath.Join(t.TempDir(), "ingress.sock")
	ln, err := listenIngress(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if info, err := os.Stat(socket); err != nil {
		t.Fatalf("stat ingress socket: %v", err)
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("ingress socket mode = %04o, want 0600", perm)
	}
	pinnedPorts := &portSet{}
	pinnedPorts.add(pinned)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveIngress(ctx, ln, pinnedPorts, false)
	}()
	defer func() {
		cancel()
		_ = ln.Close()
		<-done
	}()

	handshake := func(head string) (status int, reason, rest string) {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, head)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%q: %v", head, err)
		}
		remaining, _ := io.ReadAll(br)
		return resp.StatusCode, tun2connect.ProxyStatusReason(resp.Header), string(remaining)
	}
	connect := func(port uint16) string {
		return fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", port, port)
	}
	if status, reason, rest := handshake(connect(pinned)); status != 200 || reason != "" || rest != "pinned\n" {
		t.Fatalf("pinned port: %d %q %q", status, reason, rest)
	}
	for _, test := range []struct {
		name, head string
		status     int
		reason     string
	}{
		{"other listening port", connect(other), 403, "port-not-permitted"},
		{"unlistened port", connect(22), 403, "port-not-permitted"},
		{"non-loopback target", fmt.Sprintf("CONNECT 10.0.0.1:%d HTTP/1.1\r\nHost: 10.0.0.1:%d\r\n\r\n", pinned, pinned), 400, "malformed-target"},
		{"localhost name", fmt.Sprintf("CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n", pinned, pinned), 400, "malformed-target"},
		{"other loopback address", fmt.Sprintf("CONNECT 127.0.0.2:%d HTTP/1.1\r\nHost: 127.0.0.2:%d\r\n\r\n", pinned, pinned), 400, "malformed-target"},
		{"IPv6 loopback, pinned port, no listener", fmt.Sprintf("CONNECT [::1]:%d HTTP/1.1\r\nHost: [::1]:%d\r\n\r\n", pinned, pinned), 502, "dial-failed"},
		{"folded header", fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n continued\r\n\r\n", pinned, pinned), 400, "malformed-header"},
		{"Host names another port", fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", pinned, other), 400, "authority-mismatch"},
		{"missing Host", fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n", pinned), 400, "missing-host"},
		{"GET", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 405, "connect-only"},
		{"textual handshake", fmt.Sprintf("CONNECT %d\n", pinned), 400, "malformed-request-line"},
		{"HTTP/2.0", fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/2.0\r\nHost: 127.0.0.1:%d\r\n\r\n", pinned, pinned), 505, "unsupported-version"},
	} {
		if status, reason, rest := handshake(test.head); status != test.status || reason != test.reason || rest != "" {
			t.Errorf("%s: got %d %q %q, want %d %q", test.name, status, reason, rest, test.status, test.reason)
		}
	}
}

type osErrClosedListener struct {
	net.Listener
}

func (l osErrClosedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil && errors.Is(err, net.ErrClosed) {
		// Mimic mdlayher/vsock returning os.ErrClosed rather than net.ErrClosed.
		return nil, os.ErrClosed
	}
	return c, err
}

func TestServeIngressExitsPromptlyOnOsErrClosedAndActiveTunnel(t *testing.T) {
	// Long-lived backend listener that holds connections open until peer closes.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	port := uint16(backendLn.Addr().(*net.TCPAddr).Port)
	pinned := &portSet{}
	pinned.add(port)

	socket := filepath.Join(t.TempDir(), "vsock-sim.sock")
	rawLn, err := listenIngress(socket)
	if err != nil {
		t.Fatal(err)
	}
	ln := osErrClosedListener{Listener: rawLn}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveIngress(ctx, ln, pinned, false)
	}()

	// Open an active CONNECT tunnel that stays idle.
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(conn, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", port, port)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = (%+v, %v), want 200", resp, err)
	}

	// Cancel ctx: serveIngress must close active tunnels and exit immediately even
	// when ln.Accept() returns os.ErrClosed instead of net.ErrClosed.
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveIngress did not exit promptly after context cancellation")
	}
}
