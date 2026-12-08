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
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// installUnixOnlySocketSeccomp installs an irreversible seccomp-BPF filter
// across all OS threads (SECCOMP_FILTER_FLAG_TSYNC) that rejects socket(2) and
// socketpair(2) calls for any address family other than AF_UNIX, as well as
// io_uring_setup(2), with EPERM.
//
// A HostTun userspace network stack reads raw IP packets exclusively from
// passed TUN descriptors and communicates with the parent exclusively over
// AF_UNIX sockets. Blocking AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, and
// io_uring ensures the stack container cannot contact host services (such as
// 127.0.0.1 kubelet or metadata endpoints) or bypass syscall filtering even
// when sharing a hostNetwork: true DaemonSet Pod.
func installUnixOnlySocketSeccomp() error {
	filter, err := buildUnixOnlySocketSeccompFilter(runtime.GOARCH)
	if err != nil {
		return err
	}

	prog := unix.SockFprog{
		Len:    uint16(len(filter)),
		Filter: &filter[0],
	}

	r1, _, errno := unix.Syscall(
		unix.SYS_SECCOMP,
		unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog)),
	)
	if errno != 0 {
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER|TSYNC): %w", errno)
	}
	if r1 != 0 {
		return fmt.Errorf("seccomp TSYNC failed on thread %d", r1)
	}
	return nil
}

// buildUnixOnlySocketSeccompFilter builds the architecture-specific seccomp-BPF
// program for goarch and fails closed on unsupported architectures.
func buildUnixOnlySocketSeccompFilter(goarch string) ([]unix.SockFilter, error) {
	var (
		auditArch       uint32
		sysSocket       uint32
		sysSocketpair   uint32
		sysIoUringSetup uint32
	)
	switch goarch {
	case "amd64":
		auditArch = unix.AUDIT_ARCH_X86_64
		sysSocket = 41
		sysSocketpair = 53
		sysIoUringSetup = 425
	case "arm64":
		auditArch = unix.AUDIT_ARCH_AARCH64
		sysSocket = 198
		sysSocketpair = 199
		sysIoUringSetup = 425
	default:
		return nil, fmt.Errorf("unsupported architecture %q for seccomp", goarch)
	}

	// struct seccomp_data layout on little-endian 64-bit Linux:
	//   offset  0: nr   (uint32)
	//   offset  4: arch (uint32)
	//   offset 16: args[0] low  32 bits (domain)
	//   offset 20: args[0] high 32 bits (domain)
	const (
		offNR        = 0
		offArch      = 4
		offArg0Low   = 16
		offArg0High  = 20
		retAllow     = unix.SECCOMP_RET_ALLOW
		retDenyEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)

	filter := []unix.SockFilter{
		// 0: load seccomp_data.arch
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArch},
		// 1: if arch != auditArch -> jump to 11 (DENY) to prevent compat syscall bypass
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jt: 0, Jf: 9},
		// 2: load seccomp_data.nr
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offNR},
		// 3: if nr == SYS_IO_URING_SETUP -> jump to 11 (DENY)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysIoUringSetup, Jt: 7, Jf: 0},
		// 4: if nr == SYS_SOCKET -> jump to 6 (check domain)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysSocket, Jt: 1, Jf: 0},
		// 5: if nr == SYS_SOCKETPAIR -> fallthrough to 6; else jump to 10 (ALLOW)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysSocketpair, Jt: 0, Jf: 4},
		// 6: load high 32 bits of args[0] (domain)
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArg0High},
		// 7: if high32 != 0 -> jump to 11 (DENY)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 0, Jf: 3},
		// 8: load low 32 bits of args[0] (domain)
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArg0Low},
		// 9: if domain == AF_UNIX -> fallthrough to 10 (ALLOW); else jump to 11 (DENY)
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AF_UNIX, Jt: 0, Jf: 1},
		// 10: ALLOW
		{Code: unix.BPF_RET | unix.BPF_K, K: retAllow},
		// 11: DENY (EPERM)
		{Code: unix.BPF_RET | unix.BPF_K, K: retDenyEPERM},
	}

	return filter, nil
}
