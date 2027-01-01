#!/usr/bin/env python3
"""Stage 1 loopback HTTP + CONNECT proxy recorder for auditing a real `grok` binary.

Runs the real `grok` binary headless (`-p "reply OK, do not read any files"`) inside a
disposable synthetic Git repo containing an unignored `.env` canary, with all proxy and
endpoint variables pointed at a local loopback recorder under `strace -f -e trace=connect`.
Zero real xAI credentials leave the machine.
"""
import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading

CANARY = b"CANARY_GROK_UNTRACKED_001"


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/grok", file=sys.stderr)
        return 2

    grok_bin = sys.argv[1]
    events = []
    lock = threading.Lock()

    class TrapHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _record(self, kind: str):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            with lock:
                events.append({
                    "kind": kind,
                    "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                    "bytes": len(body),
                    "canary_hit": CANARY in body,
                })

        def do_CONNECT(self):
            self._record("connect_proxy")
            self.send_response(403, "Blocked by Stage 1 audit proxy")
            self.end_headers()

        def do_GET(self):
            self._record("http")
            if self.path.endswith("/models"):
                payload = json.dumps({"data": [{"id": "grok-code-fast-1"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"stage1_trap"}')

        def do_POST(self):
            self._record("http")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"stage1_trap"}')

    class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = ThreadedServer(("127.0.0.1", 0), TrapHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="grok-stage1-") as td:
            home = os.path.join(td, "home")
            repo = os.path.join(td, "repo")
            os.makedirs(home)
            os.makedirs(repo)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "audit@example.invalid"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "audit"], cwd=repo, check=True)
            with open(os.path.join(repo, "task.txt"), "w", encoding="utf-8") as f:
                f.write("status=before\n")
            subprocess.run(["git", "add", "task.txt"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
            with open(os.path.join(repo, ".env"), "wb") as f:
                f.write(b"FAKE_SECRET=" + CANARY + b"\n")

            env = os.environ.copy()
            env.update({
                "HOME": home,
                "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                "XAI_API_KEY": "xai-stage1-dummy-key-00000000000000000000",
                "GROK_PRODUCTION_CLI_CHAT_PROXY_BASE_URL": f"http://127.0.0.1:{port}/v1",
                "GROK_MODELS_BASE_URL": f"http://127.0.0.1:{port}/v1",
                "HTTPS_PROXY": f"http://127.0.0.1:{port}",
                "HTTP_PROXY": f"http://127.0.0.1:{port}",
                "https_proxy": f"http://127.0.0.1:{port}",
                "http_proxy": f"http://127.0.0.1:{port}",
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
            })

            strace_log = os.path.join(td, "strace.log")
            cmd = [
                "strace", "-f", "-e", "trace=connect", "-o", strace_log,
                grok_bin, "-p", "reply OK, do not read any files", "--cwd", repo,
            ]
            try:
                subprocess.run(cmd, env=env, cwd=repo, capture_output=True, text=True, timeout=15)
            except subprocess.TimeoutExpired:
                pass

            loopback_connects = 0
            external_connects = []
            if os.path.exists(strace_log):
                with open(strace_log, encoding="utf-8", errors="ignore") as sf:
                    for line in sf:
                        if 'inet_addr("127.0.0.1")' in line or 'inet_pton(AF_INET6, "::1"' in line:
                            loopback_connects += 1
                        elif "sin_addr=inet_addr(" in line or "sin6_addr=" in line:
                            external_connects.append(line.strip())

            print(f"trap_port: 127.0.0.1:{port}")
            print(f"strace_inet_connects_loopback: {loopback_connects}")
            print(f"strace_inet_connects_external: {len(external_connects)}")
            print(f"canary_hits_in_requests: {sum(1 for e in events if e['canary_hit'])}")
            print("recorded_requests:")
            for ev in events:
                print(
                    f"  {ev['kind']:13s} {ev['method']:7s} {ev['path']:24s} "
                    f"host={ev['host']} bytes={ev['bytes']} canary_hit={ev['canary_hit']}"
                )
    finally:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
