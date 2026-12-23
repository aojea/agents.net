// Copyright 2026 The Kubernetes Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package hosttun

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/internal/testutils"
	"github.com/aojea/agents.net/pkg/socketat"
	"github.com/aojea/agents.net/pkg/tun2connect"
)

const (
	externalBYOSArg       = "--external-byos-test-worker"
	serveSocketTestArg    = "--serve-socket-test-worker"
	seccompProbeHelperArg = "--seccomp-probe-test-worker"
)

func TestMain(m *testing.M) {
	if IsWorkerEnv() {
		if err := RunWorker(); err != nil {
			fmt.Fprintf(os.Stderr, "host-tun worker exited with error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if slices.Contains(os.Args[1:], externalBYOSArg) {
		if err := runExternalBYOSTestWorker(); err != nil {
			fmt.Fprintf(os.Stderr, "external BYOS test worker exited with error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if idx := slices.Index(os.Args[1:], serveSocketTestArg); idx >= 0 {
		sockPath := ""
		if idx+2 < len(os.Args) {
			sockPath = os.Args[idx+2]
		}
		if err := ServeSocket(context.Background(), sockPath); err != nil {
			fmt.Fprintf(os.Stderr, "serve-socket test worker exited with error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if slices.Contains(os.Args[1:], seccompProbeHelperArg) {
		if err := runSeccompProbeHelper(); err != nil {
			fmt.Fprintf(os.Stderr, "seccomp probe helper failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runSeccompProbeHelper() error {
	if err := hardenWorkerProcess(); err != nil {
		return fmt.Errorf("hardenWorkerProcess: %w", err)
	}
	// AF_UNIX sockets and socketpairs MUST remain allowed.
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("expected AF_UNIX socket to succeed, got: %w", err)
	}
	_ = unix.Close(fd)
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("expected AF_UNIX socketpair to succeed, got: %w", err)
	}
	_ = unix.Close(sp[0])
	_ = unix.Close(sp[1])

	// Non-AF_UNIX address families MUST fail with EPERM.
	blocked := []struct {
		name   string
		domain int
		typ    int
	}{
		{"AF_INET", unix.AF_INET, unix.SOCK_STREAM},
		{"AF_INET6", unix.AF_INET6, unix.SOCK_STREAM},
		{"AF_NETLINK", unix.AF_NETLINK, unix.SOCK_RAW},
		{"AF_PACKET", unix.AF_PACKET, unix.SOCK_RAW},
	}
	for _, tc := range blocked {
		sfd, err := unix.Socket(tc.domain, tc.typ|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(sfd)
			return fmt.Errorf("socket(%s) unexpectedly succeeded under seccomp filter", tc.name)
		}
		if !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("socket(%s) err = %v, want EPERM", tc.name, err)
		}
	}

	// io_uring_setup(2) MUST fail with EPERM before reaching the syscall handler.
	if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0); errno != unix.EPERM {
		return fmt.Errorf("io_uring_setup err = %v, want EPERM", errno)
	}
	return nil
}

// runExternalBYOSTestWorker implements a minimal external worker binary speaking
// the AGENTS_NET_CTRL_FD JSON+SCM_RIGHTS protocol. It asserts that Manager
// stripped ambient parent environment variables before execve, hardens itself,
// and handles add/remove with a custom stack identifier.
func runExternalBYOSTestWorker() error {
	if os.Getenv("AGENTS_NET_TEST_SECRET_ENV") != "" {
		return errors.New("parent environment leaked into external BYOS worker")
	}
	if os.Getenv(EnvWorkerMode) != "" {
		return errors.New("EnvWorkerMode unexpectedly set for external BYOS worker")
	}
	if err := hardenWorkerProcess(); err != nil {
		return err
	}
	ctrlFD, err := strconv.Atoi(os.Getenv(EnvCtrlFD))
	if err != nil || ctrlFD < 3 {
		return fmt.Errorf("unexpected %s=%q", EnvCtrlFD, os.Getenv(EnvCtrlFD))
	}
	if err := unix.SetNonblock(ctrlFD, true); err != nil {
		return err
	}
	ctrlFile := os.NewFile(uintptr(ctrlFD), "byos-ctrl")
	defer func() { _ = ctrlFile.Close() }()

	w := &builtinWorker{pods: make(map[string]*workerPod)}
	defer w.closeAll()

	for {
		payload, fds, err := recvMsgWithFDs(ctrlFile, maxControlMsgBytes, 4)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		resp := w.handleRequest(payload, fds)
		if resp.OK {
			resp.Stack = "custom-byos-test"
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		if err := sendMsgWithFDs(ctrlFile, raw); err != nil {
			return err
		}
	}
}

func TestIDMappedInProc(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "single")
	full := filepath.Join(dir, "full")
	offset := filepath.Join(dir, "offset")
	bad := filepath.Join(dir, "bad")

	_ = os.WriteFile(single, []byte("         0       1000          1\n"), 0o600)
	_ = os.WriteFile(full, []byte("         0          0 4294967295\n"), 0o600)
	_ = os.WriteFile(offset, []byte("     65534     165534          1\n"), 0o600)
	_ = os.WriteFile(bad, []byte("not valid\n0 0 nope\n"), 0o600)

	if idMappedInProc(single, DefaultWorkerUID) {
		t.Error("single-UID map unexpectedly reported 65534 mapped")
	}
	if !idMappedInProc(single, 0) {
		t.Error("single-UID map failed to report UID 0 mapped")
	}
	if !idMappedInProc(full, DefaultWorkerUID) {
		t.Error("full map failed to report 65534 mapped")
	}
	if !idMappedInProc(offset, DefaultWorkerUID) {
		t.Error("offset map failed to report 65534 mapped")
	}
	if idMappedInProc(offset, DefaultWorkerUID+1) {
		t.Error("offset map unexpectedly reported 65535 mapped")
	}
	if idMappedInProc(bad, DefaultWorkerUID) {
		t.Error("malformed map unexpectedly reported 65534 mapped")
	}
	if idMappedInProc(filepath.Join(dir, "missing"), DefaultWorkerUID) {
		t.Error("missing file unexpectedly reported 65534 mapped")
	}
}

func TestAttachValidation(t *testing.T) {
	mgr := NewManager(ManagerConfig{Isolation: IsolationShared})
	defer func() { _ = mgr.Close() }()

	if _, err := mgr.Attach(AttachConfig{TunFD: -1}); err == nil {
		t.Fatal("Attach with empty PodID unexpectedly succeeded")
	}
	if _, err := mgr.Attach(AttachConfig{PodID: "p1", TunFD: -1, EgressSocketPath: "/tmp/x"}); err == nil {
		t.Fatal("Attach with invalid TunFD unexpectedly succeeded")
	}

	// Pass a valid pipe FD so Attach closes it on validation error.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = w.Close() }()
	dupFD, err := unix.FcntlInt(r.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("F_DUPFD_CLOEXEC: %v", err)
	}
	_ = r.Close()

	if _, err := mgr.Attach(AttachConfig{PodID: "p1", TunFD: dupFD}); err == nil {
		t.Fatal("Attach without ServeEgress or EgressSocketPath unexpectedly succeeded")
	}
	if err := unix.Close(dupFD); !errors.Is(err, unix.EBADF) {
		t.Errorf("expected Attach validation failure to close TunFD, got close err=%v", err)
	}

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := mgr.Attach(AttachConfig{PodID: "p2", TunFD: 0, EgressSocketPath: "/tmp/x"}); err == nil {
		t.Fatal("Attach on closed manager unexpectedly succeeded")
	}
}

func createNamedPodNetNS(t *testing.T, prefix string) string {
	t.Helper()
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	name := fmt.Sprintf("%s-%x", prefix, rnd)

	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	ns, createErr := netns.NewNamed(name)
	restoreErr := netns.Set(orig)
	_ = orig.Close()
	runtime.UnlockOSThread()
	if restoreErr != nil {
		t.Fatalf("restore netns: %v", restoreErr)
	}
	if createErr != nil {
		t.Fatalf("create named netns %s: %v", name, createErr)
	}
	t.Cleanup(func() {
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
	})
	return filepath.Join("/run/netns", name)
}

func openPersistentTunInNS(netnsPath string) (int, error) {
	tunFD := -1
	err := socketat.DoAtNSPath(netnsPath, func() error {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open /dev/net/tun: %w", err)
		}
		cleanup := true
		defer func() {
			if cleanup {
				_ = unix.Close(fd)
			}
		}()

		ifr, err := unix.NewIfreq("tun0")
		if err != nil {
			return err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			return fmt.Errorf("TUNSETIFF: %w", err)
		}
		if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
			return fmt.Errorf("TUNSETPERSIST: %w", err)
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			return err
		}

		handle, err := netlink.NewHandle()
		if err != nil {
			return err
		}
		defer handle.Close()

		if lo, err := handle.LinkByName("lo"); err == nil {
			if err := handle.LinkSetUp(lo); err != nil {
				return err
			}
		}
		link, err := handle.LinkByName("tun0")
		if err != nil {
			return err
		}
		if err := handle.LinkSetMTU(link, 1500); err != nil {
			return err
		}
		v4Addr, err := netlink.ParseAddr(fmt.Sprintf("%s/%d", tun2connect.DefaultGuestAddr4, tun2connect.DefaultPool4Bits))
		if err != nil {
			return err
		}
		if err := handle.AddrReplace(link, v4Addr); err != nil {
			return err
		}
		if err := handle.LinkSetUp(link); err != nil {
			return err
		}
		v4Default := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		}
		if err := handle.RouteReplace(v4Default); err != nil {
			return err
		}
		cleanup = false
		tunFD = fd
		return nil
	})
	if err != nil {
		return -1, err
	}
	return tunFD, nil
}

// serveMockCONNECT handles a parent-brokered HTTP/1.1 CONNECT stream directly
// in memory (no Unix socket file on disk) and responds with an HTTP 200 payload
// echoing label + CONNECT authority + inner HTTP path.
func serveMockCONNECT(label string) func(net.Conn) error {
	return func(conn net.Conn) error {
		go func() {
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil || req.Method != http.MethodConnect {
				return
			}
			target := req.Host
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			innerReq, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			body := fmt.Sprintf("%s:%s:%s", label, target, innerReq.URL.Path)
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		}()
		return nil
	}
}

func probePodHTTP(t *testing.T, podNSPath, host, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return socketat.DialAtPath(podNSPath, "udp4", tun2connect.DefaultResolverAddr+":53", 3*time.Second)
		},
	}
	ips, err := resolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) != 1 {
		t.Fatalf("LookupNetIP(%s) = (%v, %v)", host, ips, err)
	}
	syntheticPool := netip.MustParsePrefix("198.18.0.0/15")
	if !syntheticPool.Contains(ips[0]) {
		t.Fatalf("resolved IP %s not in 198.18.0.0/15", ips[0])
	}

	conn, err := socketat.DialAtPath(podNSPath, "tcp4", net.JoinHostPort(ips[0].String(), "8080"), 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s (%s): %v", host, ips[0], err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(%s): %v", host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(raw)
}

func assertWorkerHardened(t *testing.T, workerPID int) string {
	t.Helper()
	if workerPID <= 0 {
		t.Fatalf("expected positive worker PID, got %d", workerPID)
	}
	statusBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", workerPID))
	if err != nil {
		t.Fatalf("read /proc/%d/status: %v", workerPID, err)
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(statusBytes), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for _, capKey := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if got := fields[capKey]; got != "0000000000000000" {
			t.Errorf("worker PID %d %s = %q, want 0000000000000000", workerPID, capKey, got)
		}
	}
	if got := fields["NoNewPrivs"]; got != "1" {
		t.Errorf("worker PID %d NoNewPrivs = %q, want 1", workerPID, got)
	}
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		if got := fields["Seccomp"]; got != "2" {
			t.Errorf("worker PID %d Seccomp = %q, want 2 (filter mode)", workerPID, got)
		}
	}

	parentNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("readlink /proc/self/ns/net: %v", err)
	}
	workerNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", workerPID))
	if err != nil {
		t.Fatalf("readlink /proc/%d/ns/net: %v", workerPID, err)
	}
	if workerNS == parentNS {
		t.Errorf("worker PID %d shares parent network namespace %s", workerPID, parentNS)
	}
	return workerNS
}

func assertParentHoldsNoTunFD(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd: %v", err)
	}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil {
			continue
		}
		if strings.Contains(target, "/dev/net/tun") {
			t.Fatalf("parent process still holds open TUN descriptor fd %s -> %s", e.Name(), target)
		}
	}
}

func TestWorkerPrivilegeSeparationSharedMode(t *testing.T) {
	testutils.Run(t, func(t *testing.T) {
		ns1 := createNamedPodNetNS(t, "ht-shared-1")
		ns2 := createNamedPodNetNS(t, "ht-shared-2")

		mgr := NewManager(ManagerConfig{Isolation: IsolationShared})
		defer func() { _ = mgr.Close() }()

		fd1, err := openPersistentTunInNS(ns1)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns1): %v", err)
		}
		c1, err := mgr.Attach(AttachConfig{
			PodID:       "pod-shared-1",
			TunFD:       fd1,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("pod1"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns1) },
		})
		if err != nil {
			t.Fatalf("Attach pod-shared-1: %v", err)
		}
		defer func() { _ = c1.Close() }()

		fd2, err := openPersistentTunInNS(ns2)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns2): %v", err)
		}
		c2, err := mgr.Attach(AttachConfig{
			PodID:       "pod-shared-2",
			TunFD:       fd2,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("pod2"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns2) },
		})
		if err != nil {
			t.Fatalf("Attach pod-shared-2: %v", err)
		}
		defer func() { _ = c2.Close() }()

		pid1 := mgr.WorkerPID("pod-shared-1")
		pid2 := mgr.WorkerPID("pod-shared-2")
		if pid1 <= 0 || pid1 != pid2 {
			t.Fatalf("shared mode expected identical worker PIDs, got pid1=%d pid2=%d", pid1, pid2)
		}
		assertWorkerHardened(t, pid1)
		assertParentHoldsNoTunFD(t)

		if got := probePodHTTP(t, ns1, "alpha.example", "/p1"); got != "pod1:alpha.example:8080:/p1" {
			t.Fatalf("pod1 response = %q, want pod1:alpha.example:8080:/p1", got)
		}
		if got := probePodHTTP(t, ns2, "beta.example", "/p2"); got != "pod2:beta.example:8080:/p2" {
			t.Fatalf("pod2 response = %q, want pod2:beta.example:8080:/p2", got)
		}

		// Simulate an abrupt worker crash and verify both Pods recover automatically
		// onto a fresh shared worker PID without recreating either Pod netns.
		if err := syscall.Kill(pid1, syscall.SIGKILL); err != nil {
			t.Fatalf("SIGKILL worker %d: %v", pid1, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		var recovered1, recovered2 int
		for time.Now().Before(deadline) {
			recovered1 = mgr.WorkerPID("pod-shared-1")
			recovered2 = mgr.WorkerPID("pod-shared-2")
			if recovered1 > 0 && recovered1 != pid1 && recovered1 == recovered2 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if recovered1 <= 0 || recovered1 == pid1 || recovered1 != recovered2 {
			t.Fatalf("worker did not recover both Pods cleanly: old=%d new1=%d new2=%d", pid1, recovered1, recovered2)
		}
		assertWorkerHardened(t, recovered1)
		assertParentHoldsNoTunFD(t)

		if got := probePodHTTP(t, ns1, "alpha.example", "/recovered-1"); got != "pod1:alpha.example:8080:/recovered-1" {
			t.Fatalf("pod1 post-recovery response = %q", got)
		}
		if got := probePodHTTP(t, ns2, "beta.example", "/recovered-2"); got != "pod2:beta.example:8080:/recovered-2" {
			t.Fatalf("pod2 post-recovery response = %q", got)
		}
	}, syscall.CLONE_NEWNET, syscall.CLONE_NEWNS)
}

func TestWorkerPrivilegeSeparationPerPodMode(t *testing.T) {
	testutils.Run(t, func(t *testing.T) {
		ns1 := createNamedPodNetNS(t, "ht-perpod-1")
		ns2 := createNamedPodNetNS(t, "ht-perpod-2")

		mgr := NewManager(ManagerConfig{Isolation: IsolationPerPod})
		defer func() { _ = mgr.Close() }()

		fd1, err := openPersistentTunInNS(ns1)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns1): %v", err)
		}
		c1, err := mgr.Attach(AttachConfig{
			PodID:       "pod-iso-1",
			TunFD:       fd1,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("iso1"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns1) },
		})
		if err != nil {
			t.Fatalf("Attach pod-iso-1: %v", err)
		}

		fd2, err := openPersistentTunInNS(ns2)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns2): %v", err)
		}
		c2, err := mgr.Attach(AttachConfig{
			PodID:       "pod-iso-2",
			TunFD:       fd2,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("iso2"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns2) },
		})
		if err != nil {
			t.Fatalf("Attach pod-iso-2: %v", err)
		}
		defer func() { _ = c2.Close() }()

		pid1 := mgr.WorkerPID("pod-iso-1")
		pid2 := mgr.WorkerPID("pod-iso-2")
		if pid1 <= 0 || pid2 <= 0 || pid1 == pid2 {
			t.Fatalf("per-pod mode expected distinct worker PIDs, got pid1=%d pid2=%d", pid1, pid2)
		}
		netns1 := assertWorkerHardened(t, pid1)
		netns2 := assertWorkerHardened(t, pid2)
		if netns1 == netns2 {
			t.Fatalf("per-pod workers unexpectedly share netns %s", netns1)
		}
		assertParentHoldsNoTunFD(t)

		if got := probePodHTTP(t, ns1, "one.example", "/a"); got != "iso1:one.example:8080:/a" {
			t.Fatalf("pod-iso-1 response = %q", got)
		}
		if got := probePodHTTP(t, ns2, "two.example", "/b"); got != "iso2:two.example:8080:/b" {
			t.Fatalf("pod-iso-2 response = %q", got)
		}

		// Detaching Pod 1 must terminate only Worker 1; Pod 2's worker must stay untouched.
		if err := c1.Close(); err != nil {
			t.Fatalf("close pod-iso-1: %v", err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(pid1, 0); errors.Is(err, syscall.ESRCH) {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if err := syscall.Kill(pid1, 0); !errors.Is(err, syscall.ESRCH) {
			t.Fatalf("per-pod worker %d still alive after detach (err=%v)", pid1, err)
		}
		if mgr.WorkerPID("pod-iso-2") != pid2 {
			t.Fatalf("pod-iso-2 worker PID changed unexpectedly: got %d want %d", mgr.WorkerPID("pod-iso-2"), pid2)
		}
		if got := probePodHTTP(t, ns2, "two.example", "/still-up"); got != "iso2:two.example:8080:/still-up" {
			t.Fatalf("pod-iso-2 response after pod-iso-1 detach = %q", got)
		}
	}, syscall.CLONE_NEWNET, syscall.CLONE_NEWNS)
}

func TestExternalBYOSWorkerBin(t *testing.T) {
	testutils.Run(t, func(t *testing.T) {
		t.Setenv("AGENTS_NET_TEST_SECRET_ENV", "must-not-leak")
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}

		ns := createNamedPodNetNS(t, "ht-byos")
		mgr := NewManager(ManagerConfig{
			Isolation:  IsolationShared,
			WorkerBin:  exe,
			WorkerArgs: []string{externalBYOSArg},
		})
		defer func() { _ = mgr.Close() }()

		fd, err := openPersistentTunInNS(ns)
		if err != nil {
			t.Fatalf("openPersistentTunInNS: %v", err)
		}
		closer, err := mgr.Attach(AttachConfig{
			PodID:       "pod-byos-1",
			TunFD:       fd,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("byos"),
		})
		if err != nil {
			t.Fatalf("Attach external BYOS worker: %v", err)
		}
		defer func() { _ = closer.Close() }()

		assertWorkerHardened(t, mgr.WorkerPID("pod-byos-1"))
		assertParentHoldsNoTunFD(t)

		if got := probePodHTTP(t, ns, "custom.stack.example", "/byos-ok"); got != "byos:custom.stack.example:8080:/byos-ok" {
			t.Fatalf("external BYOS worker response = %q, want byos:custom.stack.example:8080:/byos-ok", got)
		}
	}, syscall.CLONE_NEWNET, syscall.CLONE_NEWNS)
}

func TestSeccompBlocksNonUnixSockets(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("seccomp BPF filter not configured for %s", runtime.GOARCH)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, seccompProbeHelperArg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seccomp probe helper failed: %v\n%s", err, out)
	}
}

func TestWorkerSocketTwoContainerReconnect(t *testing.T) {
	testutils.Run(t, func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		sockPath := filepath.Join(t.TempDir(), "worker.sock")

		startStackServer := func() *exec.Cmd {
			cmd := exec.Command(exe, serveSocketTestArg, sockPath)
			cmd.Stdout = os.Stderr
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("start ServeSocket subprocess: %v", err)
			}
			return cmd
		}

		// Start companion stack process #1 (simulating Container 2 agents-net-stack).
		srv1 := startStackServer()
		defer func() {
			if srv1.Process != nil {
				_ = srv1.Process.Kill()
				_ = srv1.Wait()
			}
		}()

		ns1 := createNamedPodNetNS(t, "ht-sock-1")
		ns2 := createNamedPodNetNS(t, "ht-sock-2")

		mgr := NewManager(ManagerConfig{WorkerSocket: sockPath})
		defer func() { _ = mgr.Close() }()

		fd1, err := openPersistentTunInNS(ns1)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns1): %v", err)
		}
		c1, err := mgr.Attach(AttachConfig{
			PodID:       "pod-sock-1",
			TunFD:       fd1,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("sock1"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns1) },
		})
		if err != nil {
			t.Fatalf("Attach pod-sock-1: %v", err)
		}
		defer func() { _ = c1.Close() }()

		fd2, err := openPersistentTunInNS(ns2)
		if err != nil {
			t.Fatalf("openPersistentTunInNS(ns2): %v", err)
		}
		c2, err := mgr.Attach(AttachConfig{
			PodID:       "pod-sock-2",
			TunFD:       fd2,
			MTU:         1500,
			ServeEgress: serveMockCONNECT("sock2"),
			ReopenTun:   func() (int, error) { return openPersistentTunInNS(ns2) },
		})
		if err != nil {
			t.Fatalf("Attach pod-sock-2: %v", err)
		}
		defer func() { _ = c2.Close() }()

		pid1 := mgr.WorkerPID("pod-sock-1")
		if pid1 != srv1.Process.Pid || mgr.WorkerPID("pod-sock-2") != pid1 {
			t.Fatalf("SO_PEERCRED worker PID mismatch: pod1=%d pod2=%d server=%d", pid1, mgr.WorkerPID("pod-sock-2"), srv1.Process.Pid)
		}
		assertParentHoldsNoTunFD(t)

		// Verify companion stack process has zero caps, NoNewPrivs=1, and Seccomp=2.
		statusRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid1))
		if err != nil {
			t.Fatalf("read /proc/%d/status: %v", pid1, err)
		}
		statusText := string(statusRaw)
		if !strings.Contains(statusText, "CapEff:\t0000000000000000") ||
			!strings.Contains(statusText, "NoNewPrivs:\t1") ||
			((runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") && !strings.Contains(statusText, "Seccomp:\t2")) {
			t.Fatalf("companion stack process PID %d not hardened:\n%s", pid1, statusText)
		}

		if got := probePodHTTP(t, ns1, "svc1.example", "/initial"); got != "sock1:svc1.example:8080:/initial" {
			t.Fatalf("pod-sock-1 initial response = %q", got)
		}
		if got := probePodHTTP(t, ns2, "svc2.example", "/initial"); got != "sock2:svc2.example:8080:/initial" {
			t.Fatalf("pod-sock-2 initial response = %q", got)
		}

		// Simulate abrupt Container 2 crash (SIGKILL), then restart a fresh server
		// at the same socket path after a short delay (simulating kubelet restart).
		if err := srv1.Process.Kill(); err != nil {
			t.Fatalf("SIGKILL stack server 1: %v", err)
		}
		_ = srv1.Wait()
		time.Sleep(150 * time.Millisecond)

		srv2 := startStackServer()
		defer func() {
			if srv2.Process != nil {
				_ = srv2.Process.Kill()
				_ = srv2.Wait()
			}
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if mgr.WorkerPID("pod-sock-1") == srv2.Process.Pid && mgr.WorkerPID("pod-sock-2") == srv2.Process.Pid {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if mgr.WorkerPID("pod-sock-1") != srv2.Process.Pid || mgr.WorkerPID("pod-sock-2") != srv2.Process.Pid {
			t.Fatalf("Manager did not reconnect both Pods to restarted stack server: got (%d, %d) want %d",
				mgr.WorkerPID("pod-sock-1"), mgr.WorkerPID("pod-sock-2"), srv2.Process.Pid)
		}
		assertParentHoldsNoTunFD(t)

		if got := probePodHTTP(t, ns1, "svc1.example", "/reconnected"); got != "sock1:svc1.example:8080:/reconnected" {
			t.Fatalf("pod-sock-1 post-reconnect response = %q", got)
		}
		if got := probePodHTTP(t, ns2, "svc2.example", "/reconnected"); got != "sock2:svc2.example:8080:/reconnected" {
			t.Fatalf("pod-sock-2 post-reconnect response = %q", got)
		}
	}, syscall.CLONE_NEWNET, syscall.CLONE_NEWNS)
}

func TestHostTunTAPModeAndDialInbound(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair(AF_UNIX, SOCK_DGRAM): %v", err)
	}
	guestFD, tapFD := fds[0], fds[1]
	defer func() { _ = unix.Close(guestFD) }()

	// Emulate a microVM guest Ethernet NIC on guestFD.
	guestEP, err := fdbased.New(&fdbased.Options{
		FDs:            []int{guestFD},
		MTU:            1500,
		Address:        tcpip.LinkAddress("\x02\x61\x67\x6e\x74\x09"),
		EthernetHeader: true,
	})
	if err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest fdbased.New: %v", err)
	}
	guest := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer func() {
		guest.Close()
		guest.Wait()
	}()
	if err := guest.CreateNIC(1, guestEP); err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest CreateNIC: %v", err)
	}
	guestIP := netip.MustParseAddr(tun2connect.DefaultGuestAddr4)
	gwIP := netip.MustParseAddr(tun2connect.DefaultResolverAddr)
	if err := guest.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(guestIP.As4()),
			PrefixLen: tun2connect.DefaultPool4Bits,
		},
	}, stack.AddressProperties{}); err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest AddProtocolAddress: %v", err)
	}
	guest.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		Gateway:     tcpip.AddrFrom4(gwIP.As4()),
		NIC:         1,
	}})

	guestLn, err := gonet.ListenTCP(guest, tcpip.FullAddress{NIC: 1, Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest ListenTCP: %v", err)
	}
	defer func() { _ = guestLn.Close() }()
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, "tap-inbound-worker-ok")
			}(c)
		}
	}()

	exe, err := os.Executable()
	if err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("os.Executable: %v", err)
	}
	sockPath := filepath.Join(t.TempDir(), "worker.sock")
	srvCmd := exec.Command(exe, serveSocketTestArg, sockPath)
	srvCmd.Stdout = os.Stderr
	srvCmd.Stderr = os.Stderr
	if err := srvCmd.Start(); err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("start ServeSocket subprocess: %v", err)
	}
	defer func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
			_ = srvCmd.Wait()
		}
	}()

	mgr := NewManager(ManagerConfig{WorkerSocket: sockPath})
	defer func() { _ = mgr.Close() }()

	h, err := mgr.Attach(AttachConfig{
		PodID:           "vm-tap-1",
		TunFD:           tapFD,
		MTU:             1500,
		EnableUDP:       true,
		AllowLiteralIPs: true,
		LinkMode:        LinkModeTAP,
		ServeEgress:     serveMockCONNECT("tap-egress"),
	})
	if err != nil {
		t.Fatalf("Attach(LinkModeTAP): %v", err)
	}
	defer func() { _ = h.Close() }()

	// 1. Outbound TCP from L2 guest through hardened worker -> mock egress server.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	outConn, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4([4]byte{10, 99, 0, 1}),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest outbound TCP over L2 TAP worker: %v", err)
	}
	_, _ = fmt.Fprintf(outConn, "GET /tap-out HTTP/1.1\r\nHost: 10.99.0.1\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(outConn), nil)
	if err != nil {
		_ = outConn.Close()
		t.Fatalf("read outbound response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = outConn.Close()
	if string(body) != "tap-egress:10.99.0.1:8080:/tap-out" {
		t.Fatalf("outbound body = %q, want tap-egress:10.99.0.1:8080:/tap-out", string(body))
	}

	// 2. Inbound TCP from parent Manager.DialInbound -> hardened worker -> L2 guest :8080.
	inConn, err := mgr.DialInbound(ctx, "vm-tap-1", guestIP, 8080)
	if err != nil {
		t.Fatalf("Manager.DialInbound: %v", err)
	}
	defer func() { _ = inConn.Close() }()
	inBody, err := io.ReadAll(inConn)
	if err != nil {
		t.Fatalf("read inbound body: %v", err)
	}
	if string(inBody) != "tap-inbound-worker-ok" {
		t.Fatalf("inbound body = %q, want tap-inbound-worker-ok", string(inBody))
	}
}

func evalSeccompBPF(t *testing.T, filter []unix.SockFilter, arch, nr uint32, arg0 uint64) uint32 {
	t.Helper()
	var data [64]byte
	putU32 := func(off int, v uint32) {
		data[off] = byte(v)
		data[off+1] = byte(v >> 8)
		data[off+2] = byte(v >> 16)
		data[off+3] = byte(v >> 24)
	}
	putU32(0, nr)
	putU32(4, arch)
	putU32(16, uint32(arg0))
	putU32(20, uint32(arg0>>32))

	var acc uint32
	for pc := 0; pc < len(filter); {
		ins := filter[pc]
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			off := int(ins.K)
			acc = uint32(data[off]) | uint32(data[off+1])<<8 | uint32(data[off+2])<<16 | uint32(data[off+3])<<24
			pc++
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if acc == ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if acc >= ins.K {
				pc += 1 + int(ins.Jt)
			} else {
				pc += 1 + int(ins.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		default:
			t.Fatalf("unexpected BPF instruction code %#x at pc %d", ins.Code, pc)
		}
	}
	t.Fatal("BPF program fell off end without RET")
	return 0
}

func TestSeccompBPFFilterValidationAndFailClosedArch(t *testing.T) {
	const (
		allow = uint32(unix.SECCOMP_RET_ALLOW)
		deny  = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	)

	// Unsupported architectures must fail closed instead of silently skipping seccomp.
	for _, badArch := range []string{"386", "riscv64", "ppc64le", ""} {
		if _, err := buildUnixOnlySocketSeccompFilter(badArch); err == nil {
			t.Fatalf("buildUnixOnlySocketSeccompFilter(%q) succeeded, want error", badArch)
		}
	}

	arches := []struct {
		goarch          string
		auditArch       uint32
		sysSocket       uint32
		sysSocketpair   uint32
		sysIoUringSetup uint32
	}{
		{"amd64", unix.AUDIT_ARCH_X86_64, 41, 53, 425},
		{"arm64", unix.AUDIT_ARCH_AARCH64, 198, 199, 425},
	}
	for _, a := range arches {
		filter, err := buildUnixOnlySocketSeccompFilter(a.goarch)
		if err != nil {
			t.Fatalf("buildUnixOnlySocketSeccompFilter(%s): %v", a.goarch, err)
		}
		if a.goarch == runtime.GOARCH {
			if a.sysSocket != uint32(unix.SYS_SOCKET) || a.sysSocketpair != uint32(unix.SYS_SOCKETPAIR) || a.sysIoUringSetup != uint32(unix.SYS_IO_URING_SETUP) {
				t.Fatalf("syscall constants for %s do not match x/sys/unix", a.goarch)
			}
		}

		cases := []struct {
			name string
			arch uint32
			nr   uint32
			arg0 uint64
			want uint32
		}{
			{"allow-socket-unix", a.auditArch, a.sysSocket, unix.AF_UNIX, allow},
			{"allow-socketpair-unix", a.auditArch, a.sysSocketpair, unix.AF_UNIX, allow},
			{"allow-ordinary-syscall", a.auditArch, 0, 0, allow},
			{"deny-socket-inet", a.auditArch, a.sysSocket, unix.AF_INET, deny},
			{"deny-socket-inet6", a.auditArch, a.sysSocket, unix.AF_INET6, deny},
			{"deny-socket-netlink", a.auditArch, a.sysSocket, unix.AF_NETLINK, deny},
			{"deny-socket-high32-spoof", a.auditArch, a.sysSocket, uint64(unix.AF_UNIX) | (1 << 32), deny},
			{"deny-socketpair-inet", a.auditArch, a.sysSocketpair, unix.AF_INET, deny},
			{"deny-io-uring-setup", a.auditArch, a.sysIoUringSetup, 1, deny},
			{"deny-compat-arch", unix.AUDIT_ARCH_I386, a.sysSocket, unix.AF_UNIX, deny},
		}
		if a.goarch == "amd64" {
			cases = append(cases,
				struct {
					name string
					arch uint32
					nr   uint32
					arg0 uint64
					want uint32
				}{"deny-x32-socket", a.auditArch, 0x40000029, unix.AF_INET, deny},
				struct {
					name string
					arch uint32
					nr   uint32
					arg0 uint64
					want uint32
				}{"deny-x32-socketpair", a.auditArch, 0x40000035, unix.AF_INET, deny},
				struct {
					name string
					arch uint32
					nr   uint32
					arg0 uint64
					want uint32
				}{"deny-x32-io-uring", a.auditArch, 0x400001a9, 1, deny},
			)
		}
		for _, tc := range cases {
			if got := evalSeccompBPF(t, filter, tc.arch, tc.nr, tc.arg0); got != tc.want {
				t.Errorf("%s/%s: got action %#x, want %#x", a.goarch, tc.name, got, tc.want)
			}
		}
	}
}

func TestPostListenSeccompFilterValidation(t *testing.T) {
	const (
		allow = uint32(unix.SECCOMP_RET_ALLOW)
		deny  = uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	)

	for _, badArch := range []string{"386", "riscv64", ""} {
		if _, err := buildPostListenSeccompFilter(badArch); err == nil {
			t.Fatalf("buildPostListenSeccompFilter(%q) succeeded, want error", badArch)
		}
	}

	arches := []struct {
		goarch    string
		auditArch uint32
		deniedNRs []uint32
		allowedNR uint32
	}{
		{
			goarch:    "amd64",
			auditArch: unix.AUDIT_ARCH_X86_64,
			deniedNRs: []uint32{41, 42, 49, 53, 59, 62, 101, 310, 311, 322, 425, 434, 438, 0x40000000, 0x40000029},
			allowedNR: 0, // read
		},
		{
			goarch:    "arm64",
			auditArch: unix.AUDIT_ARCH_AARCH64,
			deniedNRs: []uint32{117, 129, 198, 199, 200, 203, 221, 270, 271, 281, 425, 434, 438},
			allowedNR: 63, // read
		},
	}
	for _, a := range arches {
		filter, err := buildPostListenSeccompFilter(a.goarch)
		if err != nil {
			t.Fatalf("buildPostListenSeccompFilter(%s): %v", a.goarch, err)
		}
		for _, nr := range a.deniedNRs {
			if got := evalSeccompBPF(t, filter, a.auditArch, nr, unix.AF_UNIX); got != deny {
				t.Errorf("%s nr=%#x: got %#x, want deny %#x", a.goarch, nr, got, deny)
			}
		}
		if got := evalSeccompBPF(t, filter, a.auditArch, a.allowedNR, 0); got != allow {
			t.Errorf("%s allowedNR=%d: got %#x, want allow %#x", a.goarch, a.allowedNR, got, allow)
		}
		if got := evalSeccompBPF(t, filter, unix.AUDIT_ARCH_I386, a.allowedNR, 0); got != deny {
			t.Errorf("%s compat arch: got %#x, want deny %#x", a.goarch, got, deny)
		}
	}
}

func newGuestTAPStack(t *testing.T) (*stack.Stack, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair(AF_UNIX, SOCK_DGRAM): %v", err)
	}
	guestFD, tapFD := fds[0], fds[1]
	t.Cleanup(func() { _ = unix.Close(guestFD) })

	guestEP, err := fdbased.New(&fdbased.Options{
		FDs:            []int{guestFD},
		MTU:            1500,
		Address:        tcpip.LinkAddress("\x02\x61\x67\x6e\x74\x11"),
		EthernetHeader: true,
	})
	if err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest fdbased.New: %v", err)
	}
	guest := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(func() {
		guest.Close()
		guest.Wait()
	})
	if err := guest.CreateNIC(1, guestEP); err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest CreateNIC: %v", err)
	}
	guestIP := netip.MustParseAddr(tun2connect.DefaultGuestAddr4)
	gwIP := netip.MustParseAddr(tun2connect.DefaultResolverAddr)
	if err := guest.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(guestIP.As4()),
			PrefixLen: tun2connect.DefaultPool4Bits,
		},
	}, stack.AddressProperties{}); err != nil {
		_ = unix.Close(tapFD)
		t.Fatalf("guest AddProtocolAddress: %v", err)
	}
	guest.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		Gateway:     tcpip.AddrFrom4(gwIP.As4()),
		NIC:         1,
	}})
	return guest, tapFD
}

func resolveAOnGuestStack(t *testing.T, guest *stack.Stack, fqdn string) netip.Addr {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		t.Fatalf("NewName(%q): %v", fqdn, err)
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish DNS query: %v", err)
	}

	gwIP := netip.MustParseAddr(tun2connect.DefaultResolverAddr)
	conn, err := gonet.DialUDP(guest, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(gwIP.As4()),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialUDP resolver: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("write DNS query: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read DNS reply: %v", err)
	}
	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		t.Fatalf("parse DNS reply: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions: %v", err)
	}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			t.Fatalf("DNS reply for %q contained no A record", fqdn)
		}
		if err != nil {
			t.Fatalf("AnswerHeader: %v", err)
		}
		if ah.Type == dnsmessage.TypeA {
			rec, err := p.AResource()
			if err != nil {
				t.Fatalf("AResource: %v", err)
			}
			return netip.AddrFrom4(rec.A)
		}
		if err := p.SkipAnswer(); err != nil {
			t.Fatalf("SkipAnswer: %v", err)
		}
	}
}

func startTestStackServer(t *testing.T) (string, *exec.Cmd) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	sockPath := filepath.Join(t.TempDir(), "worker.sock")
	cmd := exec.Command(exe, serveSocketTestArg, sockPath)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ServeSocket subprocess: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return sockPath, cmd
}

func TestHostTunOpFlushDNS(t *testing.T) {
	guest, tapFD := newGuestTAPStack(t)
	sockPath, _ := startTestStackServer(t)

	mgr := NewManager(ManagerConfig{WorkerSocket: sockPath})
	defer func() { _ = mgr.Close() }()

	if err := mgr.FlushDNS(""); err == nil {
		t.Fatal("FlushDNS(\"\") unexpectedly succeeded")
	}
	if err := mgr.FlushDNS("missing-pod"); err == nil {
		t.Fatal("FlushDNS(missing-pod) unexpectedly succeeded")
	}

	const podUID = types.UID("pod-flush-dns")
	h, err := mgr.Attach(AttachConfig{
		PodID:       string(podUID),
		TunFD:       tapFD,
		MTU:         1500,
		LinkMode:    LinkModeTAP,
		ServeEgress: serveMockCONNECT("flush"),
	})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer func() { _ = h.Close() }()

	// 1. Resolve alpha.example -> synthetic ip1 and connect cleanly.
	ip1 := resolveAOnGuestStack(t, guest, "alpha.example.")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c1, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4(ip1.As4()),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("pre-flush dial %s: %v", ip1, err)
	}
	_, _ = fmt.Fprintf(c1, "GET /before HTTP/1.1\r\nHost: alpha.example\r\nConnection: close\r\n\r\n")
	resp1, err := http.ReadResponse(bufio.NewReader(c1), nil)
	if err != nil {
		_ = c1.Close()
		t.Fatalf("pre-flush ReadResponse: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	_ = c1.Close()
	if string(body1) != "flush:alpha.example:8080:/before" {
		t.Fatalf("pre-flush body = %q, want flush:alpha.example:8080:/before", string(body1))
	}

	// 2. OpFlushDNS clears the synthetic mapping inside kube-netstack.
	if err := mgr.FlushDNS(podUID); err != nil {
		t.Fatalf("FlushDNS: %v", err)
	}

	// 3. Dialing the stale synthetic IP without re-resolving must fail closed.
	failCtx, failCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer failCancel()
	if staleConn, err := gonet.DialContextTCP(failCtx, guest, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4(ip1.As4()),
		Port: 8080,
	}, ipv4.ProtocolNumber); err == nil {
		_ = staleConn.Close()
		t.Fatalf("dial to flushed synthetic IP %s unexpectedly succeeded", ip1)
	}

	// 4. Re-resolving allocates a fresh non-quarantined synthetic IP that connects cleanly.
	ip2 := resolveAOnGuestStack(t, guest, "alpha.example.")
	if ip2 == ip1 {
		t.Fatalf("expected post-flush resolution to quarantine %s and allocate a fresh IP", ip1)
	}
	c2, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4(ip2.As4()),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("post-flush dial %s: %v", ip2, err)
	}
	_, _ = fmt.Fprintf(c2, "GET /after HTTP/1.1\r\nHost: alpha.example\r\nConnection: close\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(c2), nil)
	if err != nil {
		_ = c2.Close()
		t.Fatalf("post-flush ReadResponse: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	_ = c2.Close()
	if string(body2) != "flush:alpha.example:8080:/after" {
		t.Fatalf("post-flush body = %q, want flush:alpha.example:8080:/after", string(body2))
	}

	// 5. Verify DoHVirtualDNS flush path directly in builtinWorker.
	vdns := tun2connect.NewVirtualDNS()
	doh := tun2connect.NewDoHVirtualDNS(vdns, nil)
	dohIP, err := vdns.Resolve4("doh-cached.example")
	if err != nil {
		t.Fatalf("Resolve4: %v", err)
	}
	bw := &builtinWorker{
		pods: map[string]*workerPod{
			"pod-doh-flush": {vdns: vdns, dnsHandler: doh},
		},
	}
	if err := bw.flushPodDNS("pod-doh-flush"); err != nil {
		t.Fatalf("flushPodDNS DoH: %v", err)
	}
	if _, ok := vdns.Reverse(dohIP); ok {
		t.Fatalf("expected DoHVirtualDNS.Flush to clear synthetic mapping %s", dohIP)
	}
}

func TestHostTunAllowLiteralIPsAndIdleTimeoutPropagation(t *testing.T) {
	sockPath, _ := startTestStackServer(t)
	mgr := NewManager(ManagerConfig{WorkerSocket: sockPath})
	defer func() { _ = mgr.Close() }()

	// 1. Default AllowLiteralIPs=false fails closed locally without calling ServeEgress.
	guestDenied, tapDenied := newGuestTAPStack(t)
	var deniedEgressCalls atomic.Int32
	baseServe := serveMockCONNECT("lit-ip")
	hDenied, err := mgr.Attach(AttachConfig{
		PodID:              "pod-lit-denied",
		TunFD:              tapDenied,
		MTU:                1500,
		IdleTimeoutSeconds: 45,
		LinkMode:           LinkModeTAP,
		ServeEgress: func(c net.Conn) error {
			deniedEgressCalls.Add(1)
			return baseServe(c)
		},
	})
	if err != nil {
		t.Fatalf("Attach denied: %v", err)
	}
	defer func() { _ = hDenied.Close() }()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if c, err := gonet.DialContextTCP(ctx, guestDenied, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4([4]byte{10, 99, 0, 1}),
		Port: 8080,
	}, ipv4.ProtocolNumber); err == nil {
		_ = c.Close()
		t.Fatal("literal IP TCP dial unexpectedly succeeded with default AllowLiteralIPs=false")
	}
	if got := deniedEgressCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ServeEgress calls when AllowLiteralIPs=false, got %d", got)
	}

	// 2. AllowLiteralIPs=true propagates through OpAdd into tun2connect.Config.
	guestAllowed, tapAllowed := newGuestTAPStack(t)
	hAllowed, err := mgr.Attach(AttachConfig{
		PodID:              "pod-lit-allowed",
		TunFD:              tapAllowed,
		MTU:                1500,
		AllowLiteralIPs:    true,
		IdleTimeoutSeconds: 120,
		LinkMode:           LinkModeTAP,
		ServeEgress:        serveMockCONNECT("lit-ok"),
	})
	if err != nil {
		t.Fatalf("Attach allowed: %v", err)
	}
	defer func() { _ = hAllowed.Close() }()

	c, err := gonet.DialContextTCP(ctx, guestAllowed, tcpip.FullAddress{
		Addr: tcpip.AddrFrom4([4]byte{10, 99, 0, 1}),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("literal IP TCP dial with AllowLiteralIPs=true failed: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintf(c, "GET /ok HTTP/1.1\r\nHost: 10.99.0.1\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "lit-ok:10.99.0.1:8080:/ok" {
		t.Fatalf("body = %q, want lit-ok:10.99.0.1:8080:/ok", string(body))
	}

	// 3. Verify ControlRequest JSON serialization of AllowLiteralIPs and IdleTimeoutSeconds.
	req := buildAddRequest(AttachConfig{
		PodID:              "pod-wire",
		AllowLiteralIPs:    true,
		IdleTimeoutSeconds: 77,
	})
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal ControlRequest: %v", err)
	}
	var decoded ControlRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ControlRequest: %v", err)
	}
	if !decoded.AllowLiteralIPs || decoded.IdleTimeoutSeconds != 77 {
		t.Fatalf("decoded ControlRequest = %+v, want AllowLiteralIPs=true IdleTimeoutSeconds=77", decoded)
	}
}

func TestWatchSocketSetDeadlineAndStopNoDeadlockOnHungWorker(t *testing.T) {
	// Helper starting a SOCK_SEQPACKET listener that accepts a connection,
	// reads one request (signaling receivedCh), and intentionally hangs without replying.
	startHungServer := func(t *testing.T) (string, <-chan struct{}, func()) {
		t.Helper()
		sockPath := filepath.Join(t.TempDir(), "hung.sock")
		lnFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		if err := unix.Bind(lnFD, &unix.SockaddrUnix{Name: sockPath}); err != nil {
			_ = unix.Close(lnFD)
			t.Fatalf("bind: %v", err)
		}
		if err := unix.Listen(lnFD, 4); err != nil {
			_ = unix.Close(lnFD)
			t.Fatalf("listen: %v", err)
		}
		lnFile := os.NewFile(uintptr(lnFD), "hung-listen")
		receivedCh := make(chan struct{}, 1)
		stopCh := make(chan struct{})
		doneCh := make(chan struct{})

		go func() {
			defer close(doneCh)
			connFD, err := acceptSeqPacket(lnFile)
			if err != nil {
				return
			}
			connFile := os.NewFile(uintptr(connFD), "hung-conn")
			defer func() { _ = connFile.Close() }()
			_, fds, err := recvMsgWithFDs(connFile, maxControlMsgBytes, 4)
			closeFDs(fds)
			if err != nil {
				return
			}
			select {
			case receivedCh <- struct{}{}:
			default:
			}
			// Intentionally hang without sending a ControlResponse until cleanup.
			<-stopCh
		}()

		cleanup := func() {
			close(stopCh)
			_ = lnFile.Close()
			<-doneCh
		}
		return sockPath, receivedCh, cleanup
	}

	makeDummyTunFD := func(t *testing.T) int {
		t.Helper()
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		_ = unix.Close(fds[0])
		return fds[1]
	}

	// 1. SetDeadline MUST remain active (watchSocket never called ctrlParent.Fd()):
	// a hung worker must time out promptly with os.ErrDeadlineExceeded.
	t.Run("SetDeadlineHonoredOnHungWorker", func(t *testing.T) {
		sockPath, _, cleanup := startHungServer(t)
		defer cleanup()

		mgr := NewManager(ManagerConfig{
			WorkerSocket:   sockPath,
			ControlTimeout: 150 * time.Millisecond,
		})
		defer func() { _ = mgr.Close() }()

		start := time.Now()
		_, err := mgr.Attach(AttachConfig{
			PodID:       "pod-hung-timeout",
			TunFD:       makeDummyTunFD(t),
			ServeEgress: serveMockCONNECT("hung"),
		})
		elapsed := time.Since(start)
		if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Attach against hung worker err = %v, want os.ErrDeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("hung Attach took %v, want prompt ControlTimeout (~150ms)", elapsed)
		}
	})

	// 2. Manager.Close() / workerProcess.stop() MUST NOT deadlock when a call()
	// is blocked inside recvMsgWithFDs holding callMu against a hung worker.
	t.Run("CloseUnblocksInFlightCallWithoutDeadlock", func(t *testing.T) {
		sockPath, receivedCh, cleanup := startHungServer(t)
		defer cleanup()

		mgr := NewManager(ManagerConfig{
			WorkerSocket:   sockPath,
			ControlTimeout: 15 * time.Second,
		})

		attachErrCh := make(chan error, 1)
		go func() {
			_, err := mgr.Attach(AttachConfig{
				PodID:       "pod-hung-close",
				TunFD:       makeDummyTunFD(t),
				ServeEgress: serveMockCONNECT("hung"),
			})
			attachErrCh <- err
		}()

		select {
		case <-receivedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for hung worker to receive OpAdd")
		}

		// Close() must immediately unblock the in-flight call() and return without deadlocking.
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- mgr.Close()
		}()

		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Manager.Close deadlocked while call() was blocked on hung worker")
		}

		select {
		case err := <-attachErrCh:
			if err == nil {
				t.Fatal("Attach against hung worker unexpectedly succeeded after Close")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("in-flight Attach did not unblock after Manager.Close")
		}
	})
}

func TestDialSeqPacketRejectsSymlinkAndNonSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "ht-dial-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	realSock := filepath.Join(dir, "real.sock")
	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer func() { _ = unix.Close(lfd) }()
	if err := unix.Bind(lfd, &unix.SockaddrUnix{Name: realSock}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := unix.Listen(lfd, 4); err != nil {
		t.Fatalf("listen: %v", err)
	}

	linkSock := filepath.Join(dir, "link.sock")
	if err := os.Symlink(realSock, linkSock); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if fd, err := dialSeqPacket(linkSock); err == nil {
		_ = unix.Close(fd)
		t.Fatal("dialSeqPacket followed symlink, want rejection")
	}

	regFile := filepath.Join(dir, "regular")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if fd, err := dialSeqPacket(regFile); err == nil {
		_ = unix.Close(fd)
		t.Fatal("dialSeqPacket accepted regular file, want rejection")
	}

	fd, err := dialSeqPacket(realSock)
	if err != nil {
		t.Fatalf("dialSeqPacket(realSock): %v", err)
	}
	_ = unix.Close(fd)
}

func TestWorkerProtocolDesyncRejectsMismatchedID(t *testing.T) {
	dir, err := os.MkdirTemp("", "ht-desync-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "desync.sock")
	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer func() { _ = unix.Close(lfd) }()
	if err := unix.Bind(lfd, &unix.SockaddrUnix{Name: sockPath}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := unix.Listen(lfd, 4); err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		cfd, _, err := unix.Accept4(lfd, unix.SOCK_CLOEXEC)
		if err != nil {
			return
		}
		defer func() { _ = unix.Close(cfd) }()
		f := os.NewFile(uintptr(cfd), "desync-peer")
		defer func() { _ = f.Close() }()
		_, fds, err := recvMsgWithFDs(f, maxControlMsgBytes, 2)
		closeFDs(fds)
		if err != nil {
			return
		}
		// Reply with a mismatched response ID to simulate protocol desync.
		raw, _ := json.Marshal(ControlResponse{ID: 999, OK: true})
		_ = sendMsgWithFDs(f, raw)
	}()

	mgr := NewManager(ManagerConfig{
		WorkerSocket:   sockPath,
		ControlTimeout: 2 * time.Second,
	})
	defer func() { _ = mgr.Close() }()

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	_ = unix.Close(fds[0])

	_, err = mgr.Attach(AttachConfig{
		PodID:       "pod-desync",
		TunFD:       fds[1],
		ServeEgress: serveMockCONNECT("desync"),
	})
	if err == nil || !strings.Contains(err.Error(), "desync") {
		t.Fatalf("Attach with mismatched response ID = %v, want desync error", err)
	}
}
