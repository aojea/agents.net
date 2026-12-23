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

// Package socketat creates sockets and net.Listeners inside a target Linux
// network namespace without leaking namespace state across Go goroutines,
// following the mechanism from https://github.com/aojea/socketat.
package socketat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ErrHostNetNS is returned when a target network namespace resolves to the
// caller's own (host) network namespace.
var ErrHostNetNS = errors.New("target network namespace matches host network namespace")

// ListenAtPath opens netnsPath and binds a net.Listener inside that network
// namespace. Accepted connections remain confined to the target namespace while
// Accept and I/O run safely on ordinary host goroutines.
func ListenAtPath(netnsPath, network, address string) (net.Listener, error) {
	f, err := os.Open(netnsPath)
	if err != nil {
		return nil, fmt.Errorf("open network namespace %q: %w", netnsPath, err)
	}
	defer func() { _ = f.Close() }()
	return ListenAt(int(f.Fd()), network, address)
}

// ListenAt binds a net.Listener inside the network namespace referenced by nsFD.
// Address must use a literal IP:port (such as 127.0.0.1:15001) so Listen executes
// synchronously on the locked OS thread without triggering async DNS resolution.
func ListenAt(nsFD int, network, address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil {
		return nil, fmt.Errorf("socketat.ListenAt requires literal IP:port, got %q", address)
	}
	var ln net.Listener
	err = DoAtNS(nsFD, func() error {
		var lerr error
		ln, lerr = net.Listen(network, address)
		return lerr
	})
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		return nil, err
	}
	return ln, nil
}

// DialAtPath opens netnsPath, verifies it is a non-host Linux network namespace,
// and dials address inside that network namespace without holding a locked OS
// thread across the TCP handshake.
func DialAtPath(netnsPath, network, address string, timeout time.Duration) (net.Conn, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return DialAtNonHostPathContext(ctx, netnsPath, 0, 0, network, address)
}

// DialAtNonHostPathContext opens netnsPath with O_NONBLOCK, verifies it is a
// non-host Linux nsfs descriptor (and matches expectedDev/expectedIno when
// non-zero), creates a non-blocking socket inside that netns, and completes
// connect() off the locked OS thread honoring ctx cancellation and deadlines.
func DialAtNonHostPathContext(ctx context.Context, netnsPath string, expectedDev, expectedIno uint64, network, address string) (net.Conn, error) {
	fd, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open network namespace %q: %w", netnsPath, err)
	}
	defer func() { _ = unix.Close(fd) }()

	dev, ino, err := verifyNonHostNetNSFDStat(fd)
	if err != nil {
		return nil, fmt.Errorf("verify network namespace %q: %w", netnsPath, err)
	}
	if (expectedDev != 0 || expectedIno != 0) && (dev != expectedDev || ino != expectedIno) {
		return nil, fmt.Errorf("network namespace %q identity changed (got dev=%d ino=%d, want dev=%d ino=%d)", netnsPath, dev, ino, expectedDev, expectedIno)
	}
	return DialAtContext(ctx, fd, network, address)
}

// DialAt dials a literal IP:port inside the network namespace referenced by nsFD.
// The returned net.Conn stays bound to the target namespace while I/O runs on
// ordinary host goroutines.
func DialAt(nsFD int, network, address string, timeout time.Duration) (net.Conn, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return DialAtContext(ctx, nsFD, network, address)
}

// DialAtContext dials a literal IP:port inside the network namespace referenced
// by nsFD. Only socket creation executes on the locked OS thread; the TCP
// handshake executes on an unlocked goroutine using Go's netpoller and honors ctx.
func DialAtContext(ctx context.Context, nsFD int, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("socketat.DialAt requires literal IP:port, got %q", address)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("socketat.DialAt requires literal IP:port, got %q", address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socketat.DialAt invalid port in %q", address)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// For TCP, create only the non-blocking socket inside DoAtNS so a slow or
	// stalled SYN handshake never pins a dedicated OS thread.
	switch network {
	case "tcp", "tcp4", "tcp6":
		return dialTCPAtContext(ctx, nsFD, network, ip, port)
	}

	var conn net.Conn
	err = DoAtNS(nsFD, func() error {
		d := net.Dialer{FallbackDelay: -1}
		var derr error
		conn, derr = d.DialContext(ctx, network, address)
		return derr
	})
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	return conn, nil
}

func dialTCPAtContext(ctx context.Context, nsFD int, network string, ip netip.Addr, port int) (net.Conn, error) {
	ip = ip.Unmap()
	var (
		domain int
		sa     unix.Sockaddr
	)
	switch {
	case ip.Is4() && network != "tcp6":
		domain = unix.AF_INET
		sa = &unix.SockaddrInet4{Port: port, Addr: ip.As4()}
	case ip.Is6() && network != "tcp4":
		domain = unix.AF_INET6
		sa = &unix.SockaddrInet6{Port: port, Addr: ip.As16()}
	default:
		return nil, fmt.Errorf("address %s incompatible with network %q", ip, network)
	}

	sockFD := -1
	if err := DoAtNS(nsFD, func() error {
		fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			return fmt.Errorf("socket in target netns: %w", err)
		}
		sockFD = fd
		return nil
	}); err != nil {
		if sockFD >= 0 {
			_ = unix.Close(sockFD)
		}
		return nil, err
	}

	// Initiate non-blocking connect on the socket (bound to target sk_net) off
	// the locked OS thread BEFORE registering with Go's netpoller via os.NewFile.
	connectErr := unix.Connect(sockFD, sa)
	if connectErr != nil && !errors.Is(connectErr, syscall.EINPROGRESS) {
		_ = unix.Close(sockFD)
		return nil, connectErr
	}

	f := os.NewFile(uintptr(sockFD), "socketat-tcp")
	if f == nil {
		_ = unix.Close(sockFD)
		return nil, errors.New("wrap target netns socket")
	}
	defer func() { _ = f.Close() }()

	if errors.Is(connectErr, syscall.EINPROGRESS) {
		if deadline, ok := ctx.Deadline(); ok {
			if err := f.SetWriteDeadline(deadline); err != nil {
				return nil, err
			}
		}
		stopCancel := context.AfterFunc(ctx, func() {
			_ = f.SetWriteDeadline(time.Now())
		})
		defer stopCancel()

		raw, err := f.SyscallConn()
		if err != nil {
			return nil, err
		}
		var soErr int
		var sockErr error
		ctrlErr := raw.Write(func(fd uintptr) bool {
			soErr, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
			if sockErr != nil || soErr != 0 {
				return true
			}
			_, peerErr := unix.Getpeername(int(fd))
			if peerErr == nil {
				return true
			}
			if errors.Is(peerErr, syscall.ENOTCONN) {
				return false
			}
			sockErr = peerErr
			return true
		})
		stopCancel()
		if ctrlErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, ctrlErr
		}
		if sockErr != nil {
			return nil, sockErr
		}
		if soErr != 0 {
			return nil, syscall.Errno(soErr)
		}
		_ = f.SetWriteDeadline(time.Time{})
	}

	conn, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("wrap connected socket: %w", err)
	}
	return conn, nil
}

// VerifyNonHostNetNSFD validates that nsFD refers to a Linux nsfs descriptor
// distinct from this process's own network namespace (/proc/self/ns/net).
func VerifyNonHostNetNSFD(nsFD int) error {
	_, _, err := verifyNonHostNetNSFDStat(nsFD)
	return err
}

func verifyNonHostNetNSFDStat(nsFD int) (uint64, uint64, error) {
	if nsFD < 0 {
		return 0, 0, fmt.Errorf("invalid network namespace file descriptor %d", nsFD)
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(nsFD, &sfs); err != nil {
		return 0, 0, fmt.Errorf("statfs target netns fd: %w", err)
	}
	if uint64(sfs.Type) != unix.NSFS_MAGIC {
		return 0, 0, fmt.Errorf("target fd is not a Linux namespace (fs magic 0x%x, want 0x%x)", uint64(sfs.Type), uint64(unix.NSFS_MAGIC))
	}
	var targetSt, hostSt unix.Stat_t
	if err := unix.Fstat(nsFD, &targetSt); err != nil {
		return 0, 0, fmt.Errorf("fstat target netns fd: %w", err)
	}
	if err := unix.Stat("/proc/self/ns/net", &hostSt); err != nil {
		return 0, 0, fmt.Errorf("stat host netns /proc/self/ns/net: %w", err)
	}
	if targetSt.Dev == hostSt.Dev && targetSt.Ino == hostSt.Ino {
		return 0, 0, ErrHostNetNS
	}
	return targetSt.Dev, targetSt.Ino, nil
}

// StatNonHostNSPath opens nsPath once, verifies it is a non-host Linux nsfs
// descriptor, and returns its (dev, ino) identity for pinning across calls.
func StatNonHostNSPath(nsPath string) (uint64, uint64, error) {
	fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("open network namespace %q: %w", nsPath, err)
	}
	defer func() { _ = unix.Close(fd) }()
	dev, ino, err := verifyNonHostNetNSFDStat(fd)
	if err != nil {
		return 0, 0, fmt.Errorf("verify network namespace %q: %w", nsPath, err)
	}
	return dev, ino, nil
}

// DoAtNonHostNSPath opens nsPath once, verifies via VerifyNonHostNetNSFD that
// the opened descriptor is a non-host Linux namespace, and executes fn inside
// that network namespace using the same verified descriptor.
func DoAtNonHostNSPath(nsPath string, fn func() error) error {
	fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open network namespace %q: %w", nsPath, err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := VerifyNonHostNetNSFD(fd); err != nil {
		return fmt.Errorf("verify network namespace %q: %w", nsPath, err)
	}
	return DoAtNS(fd, fn)
}

// DoAtNSPath opens netnsPath and executes fn synchronously on a locked OS thread
// inside that network namespace. fn must not spawn goroutines that rely on the
// target namespace because spawned goroutines may schedule onto other OS threads.
func DoAtNSPath(netnsPath string, fn func() error) error {
	f, err := os.Open(netnsPath)
	if err != nil {
		return fmt.Errorf("open network namespace %q: %w", netnsPath, err)
	}
	defer func() { _ = f.Close() }()
	return DoAtNS(int(f.Fd()), fn)
}

// DoAtNS executes fn synchronously inside the network namespace referenced by nsFD
// on a dedicated goroutine locked to an OS thread, restoring the thread's original
// network namespace before unlocking. If restoring the original namespace fails or
// fn panics while entered, the goroutine exits without calling UnlockOSThread so
// the Go runtime terminates the tainted OS thread instead of returning it to the pool.
func DoAtNS(nsFD int, fn func() error) error {
	type result struct {
		err      error
		panicked bool
		panicVal any
	}
	resCh := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		entered := false
		restored := false
		var res result
		defer func() {
			if r := recover(); r != nil {
				res.panicked = true
				res.panicVal = r
			}
			// Only unlock and return this OS thread to the Go runtime pool if it is
			// guaranteed to be in its original network namespace.
			if !entered || restored {
				runtime.UnlockOSThread()
			}
			resCh <- res
		}()

		originPath := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
		originFile, err := os.Open(originPath)
		if err != nil {
			res.err = fmt.Errorf("open current thread netns %q: %w", originPath, err)
			return
		}
		defer func() { _ = originFile.Close() }()

		if err := unix.Setns(nsFD, unix.CLONE_NEWNET); err != nil {
			res.err = fmt.Errorf("enter target netns: %w", err)
			return
		}
		entered = true

		fnErr := fn()
		if restoreErr := unix.Setns(int(originFile.Fd()), unix.CLONE_NEWNET); restoreErr != nil {
			if fnErr != nil {
				res.err = fmt.Errorf("%w (also failed restoring original netns: %v)", fnErr, restoreErr)
			} else {
				res.err = fmt.Errorf("restore original netns: %w", restoreErr)
			}
			return
		}
		restored = true
		res.err = fnErr
	}()

	res := <-resCh
	if res.panicked {
		panic(res.panicVal)
	}
	return res.err
}
