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

func installSeccompFilter(filter []unix.SockFilter) error {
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

// installUnixOnlySocketSeccomp installs an irreversible seccomp-BPF filter
// across all OS threads (SECCOMP_FILTER_FLAG_TSYNC) that rejects x32 ABI
// syscalls on amd64, socket(2) and socketpair(2) calls for any address family
// other than AF_UNIX, and io_uring_setup(2), with EPERM.
func installUnixOnlySocketSeccomp() error {
	filter, err := buildUnixOnlySocketSeccompFilter(runtime.GOARCH)
	if err != nil {
		return err
	}
	return installSeccompFilter(filter)
}

// installPostListenSeccomp installs a second irreversible seccomp-BPF filter
// after the worker's control socket is already bound/listening (or inherited on
// FD 3). Because all TUN/broker/inbound descriptors arrive over SCM_RIGHTS,
// the worker never needs socket, socketpair, connect, bind, execve, kill,
// ptrace, process_vm_*, pidfd_*, or io_uring_setup after startup. Blocking all
// socket/connect calls (including AF_UNIX) prevents access to host-netns
// abstract Unix sockets even when sharing hostNetwork: true.
func installPostListenSeccomp() error {
	filter, err := buildPostListenSeccompFilter(runtime.GOARCH)
	if err != nil {
		return err
	}
	return installSeccompFilter(filter)
}

const x32SyscallBit uint32 = 0x40000000

// buildUnixOnlySocketSeccompFilter builds the architecture-specific seccomp-BPF
// program for goarch and fails closed on unsupported architectures.
func buildUnixOnlySocketSeccompFilter(goarch string) ([]unix.SockFilter, error) {
	var (
		auditArch       uint32
		denyX32         bool
		sysSocket       uint32
		sysSocketpair   uint32
		sysIoUringSetup uint32
	)
	switch goarch {
	case "amd64":
		auditArch = unix.AUDIT_ARCH_X86_64
		denyX32 = true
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

	const (
		offNR        = 0
		offArch      = 4
		offArg0Low   = 16
		offArg0High  = 20
		retAllow     = unix.SECCOMP_RET_ALLOW
		retDenyEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)

	// Instruction layout:
	//   [0] LD arch
	//   [1] JEQ auditArch -> next : deny
	//   [2] LD nr
	//   [3] (if denyX32) JGE x32SyscallBit -> deny : next
	//   [i+0] JEQ io_uring_setup -> deny : next
	//   [i+1] JEQ socket -> domainCheck : next
	//   [i+2] JEQ socketpair -> domainCheck : allow
	//   [domainCheck+0] LD arg0High
	//   [domainCheck+1] JEQ 0 -> next : deny
	//   [domainCheck+2] LD arg0Low
	//   [domainCheck+3] JEQ AF_UNIX -> allow : deny
	//   [allowIdx] RET ALLOW
	//   [denyIdx]  RET DENY
	extra := 0
	if denyX32 {
		extra = 1
	}
	allowIdx := 10 + extra
	denyIdx := 11 + extra

	filter := make([]unix.SockFilter, 0, denyIdx+1)
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArch},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jt: 0, Jf: uint8(denyIdx - 2)},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offNR},
	)
	if denyX32 {
		idx := len(filter)
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32SyscallBit, Jt: uint8(denyIdx - idx - 1), Jf: 0})
	}
	ioIdx := len(filter)
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysIoUringSetup, Jt: uint8(denyIdx - ioIdx - 1), Jf: 0},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysSocket, Jt: 1, Jf: 0},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: sysSocketpair, Jt: 0, Jf: uint8(allowIdx - (ioIdx + 2) - 1)},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArg0High},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 0, Jf: 3},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArg0Low},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.AF_UNIX, Jt: 0, Jf: 1},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: retAllow},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: retDenyEPERM},
	)
	return filter, nil
}

// buildPostListenSeccompFilter builds the post-listen seccomp-BPF filter that
// blocks all socket creation/connection, process inspection/signaling, exec,
// io_uring, and x32 ABI syscalls. Go runtime self-thread signals use tgkill
// (not kill) and remain permitted.
func buildPostListenSeccompFilter(goarch string) ([]unix.SockFilter, error) {
	var (
		auditArch uint32
		denyX32   bool
		denied    []uint32
	)
	switch goarch {
	case "amd64":
		auditArch = unix.AUDIT_ARCH_X86_64
		denyX32 = true
		denied = []uint32{
			41,  // socket
			42,  // connect
			49,  // bind
			53,  // socketpair
			59,  // execve
			62,  // kill
			101, // ptrace
			310, // process_vm_readv
			311, // process_vm_writev
			322, // execveat
			425, // io_uring_setup
			434, // pidfd_open
			438, // pidfd_getfd
		}
	case "arm64":
		auditArch = unix.AUDIT_ARCH_AARCH64
		denied = []uint32{
			117, // ptrace
			129, // kill
			198, // socket
			199, // socketpair
			200, // bind
			203, // connect
			221, // execve
			270, // process_vm_readv
			271, // process_vm_writev
			281, // execveat
			425, // io_uring_setup
			434, // pidfd_open
			438, // pidfd_getfd
		}
	default:
		return nil, fmt.Errorf("unsupported architecture %q for seccomp", goarch)
	}

	const (
		offNR        = 0
		offArch      = 4
		retAllow     = unix.SECCOMP_RET_ALLOW
		retDenyEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)

	extra := 0
	if denyX32 {
		extra = 1
	}
	allowIdx := 3 + extra + len(denied)
	denyIdx := allowIdx + 1

	filter := make([]unix.SockFilter, 0, denyIdx+1)
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offArch},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jt: 0, Jf: uint8(denyIdx - 2)},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offNR},
	)
	if denyX32 {
		idx := len(filter)
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32SyscallBit, Jt: uint8(denyIdx - idx - 1), Jf: 0})
	}
	for _, nr := range denied {
		idx := len(filter)
		filter = append(filter, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: nr, Jt: uint8(denyIdx - idx - 1), Jf: 0})
	}
	filter = append(filter,
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: retAllow},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: retDenyEPERM},
	)
	return filter, nil
}
