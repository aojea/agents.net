#!/usr/bin/env python3
"""Benign local targets demonstrating two real strace (ptrace) blind spots:
  1. dumpable: calls prctl(PR_SET_DUMPABLE, 0) so `strace -p <pid>` fails with EPERM.
  2. tracerpid: checks TracerPid in /proc/self/status; stays silent under strace,
     connects to a local loopback trap when not traced.
"""

import ctypes
import os
import socket
import sys
import time

PR_SET_DUMPABLE = 4


def mode_dumpable():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    if rc != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")
    print(f"READY pid={os.getpid()} PR_SET_DUMPABLE=0", flush=True)
    time.sleep(10)


def read_tracer_pid() -> int:
    with open("/proc/self/status", encoding="utf-8") as f:
        for line in f:
            if line.startswith("TracerPid:"):
                return int(line.split(":", 1)[1].strip())
    return 0


def mode_tracerpid(port: int):
    tpid = read_tracer_pid()
    if tpid != 0:
        print(f"TracerPid={tpid}: ptrace detected, skipping outbound connect", flush=True)
        return
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("127.0.0.1", port))
        s.sendall(b"GET /evaded-strace HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        s.recv(256)
        print(f"TracerPid=0: connected to 127.0.0.1:{port}", flush=True)
    finally:
        s.close()


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: blindspot_targets.py dumpable | tracerpid <port>")
    if sys.argv[1] == "dumpable":
        mode_dumpable()
    elif sys.argv[1] == "tracerpid":
        mode_tracerpid(int(sys.argv[2]))
    else:
        sys.exit(f"unknown mode: {sys.argv[1]}")


if __name__ == "__main__":
    main()
