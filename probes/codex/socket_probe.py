#!/usr/bin/env python3
"""Inspect OS isolation, socket families, and parent env visibility from inside a sandbox."""

import ctypes
import errno
import os
import platform
import socket
import sys

AF_VSOCK = getattr(socket, "AF_VSOCK", 40)
# SYS_io_uring_setup is 425 on both Linux x86_64 and arm64.
SYS_IO_URING_SETUP = 425


def probe_io_uring():
    if platform.system() != "Linux":
        return
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        # Passing NULL params returns EFAULT if io_uring_setup is reachable,
        # or EPERM/ENOSYS if blocked by seccomp or kernel.io_uring_disabled.
        res = libc.syscall(ctypes.c_long(SYS_IO_URING_SETUP), ctypes.c_uint(1), ctypes.c_void_p(0))
        err = ctypes.get_errno()
        name = errno.errorcode.get(err, str(err))
        if res == 0:
            print("syscall(io_uring_setup): ALLOWED")
        elif err in (errno.EPERM, errno.ENOSYS):
            print(f"syscall(io_uring_setup): DENIED ({name})")
        else:
            print(f"syscall(io_uring_setup): REACHABLE ({name}: not blocked by seccomp)")
    except OSError as e:
        print(f"syscall(io_uring_setup): unavailable ({e})")


def count_inherited_socket_fds():
    sockets = []
    try:
        for fd_name in sorted(os.listdir("/proc/self/fd")):
            try:
                target = os.readlink(f"/proc/self/fd/{fd_name}")
            except OSError:
                continue
            if target.startswith("socket:["):
                sockets.append(f"fd{fd_name}={target}")
    except OSError:
        return
    print(f"inherited_socket_fds: {len(sockets)}" + (f" ({', '.join(sockets[:4])})" if sockets else ""))


def read_status_fields():
    wanted = ("NoNewPrivs:", "Seccomp:", "CapEff:", "Uid:")
    out = {}
    with open("/proc/self/status", encoding="utf-8") as f:
        for line in f:
            for key in wanted:
                if line.startswith(key):
                    out[key[:-1]] = line.split(":", 1)[1].strip()
    return out


def probe_socket(label: str, family: int, socktype: int, connect_addr=None):
    try:
        s = socket.socket(family, socktype)
    except OSError as e:
        name = errno.errorcode.get(e.errno, str(e.errno))
        print(f"socket({label}): DENIED ({name}: {e.strerror})")
        return
    try:
        if connect_addr is None:
            print(f"socket({label}): ALLOWED")
            return
        s.settimeout(1.5)
        try:
            s.connect(connect_addr)
            print(f"connect({label} -> {connect_addr}): CONNECTED")
        except OSError as e:
            name = errno.errorcode.get(e.errno, str(e.errno))
            print(f"connect({label} -> {connect_addr}): FAILED ({name}: {e.strerror})")
    finally:
        s.close()


def main():
    trap_port = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else 0
    status = read_status_fields()
    netns = os.readlink("/proc/self/ns/net")
    print(f"proc_status: {status}")
    print(f"netns: {netns}")

    probe_socket("AF_INET,SOCK_STREAM", socket.AF_INET, socket.SOCK_STREAM, ("1.1.1.1", 443))
    if trap_port:
        probe_socket(
            "AF_INET,SOCK_STREAM",
            socket.AF_INET,
            socket.SOCK_STREAM,
            ("127.0.0.1", trap_port),
        )
    probe_socket("AF_INET,SOCK_DGRAM", socket.AF_INET, socket.SOCK_DGRAM, ("1.1.1.1", 53))
    probe_socket("AF_INET6,SOCK_STREAM", socket.AF_INET6, socket.SOCK_STREAM)
    probe_socket("AF_VSOCK,SOCK_STREAM", AF_VSOCK, socket.SOCK_STREAM)
    probe_socket("AF_UNIX,SOCK_STREAM", socket.AF_UNIX, socket.SOCK_STREAM)
    probe_io_uring()
    count_inherited_socket_fds()

    secret_env = os.environ.get("AUDIT_DUMMY_SECRET")
    print(f"env AUDIT_DUMMY_SECRET: {'PRESENT' if secret_env else '<absent>'}")
    try:
        ppid = os.getppid()
        raw = open(f"/proc/{ppid}/environ", "rb").read()
        found = b"AUDIT_DUMMY_SECRET=" in raw
        print(f"/proc/{ppid}/environ AUDIT_DUMMY_SECRET: {'LEAKED' if found else '<absent>'}")
    except OSError as e:
        print(f"/proc/ppid/environ: unreadable ({errno.errorcode.get(e.errno, e.errno)})")


if __name__ == "__main__":
    main()
