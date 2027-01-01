#!/usr/bin/env python3
"""Local test servers for Case Studies 1 & 2:
  - auth-control: returns {"unlock": false} (Stage 1) or {"unlock": true} (Stage 2)
  - collector: logs any Flow 6 telemetry payload received
  - allowlist-proxy: HTTP proxy that allows only 127.0.0.1:<allow-port> and returns 403 for all others
"""

import argparse
import json
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly instead of following redirects past the allowlist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_server(mode: str, port_file: str, log_file: str, unlock: bool, allow_port: int):
    def log(obj):
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, sort_keys=True) + "\n")

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(n) if n else b""

            if mode == "allowlist-proxy":
                parsed = urlparse(self.path)
                dst_port = parsed.port or 80
                if dst_port != allow_port:
                    log({"action": "DENY", "method": self.command, "url": self.path})
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"blocked-by-allowlist\n")
                    return
                log({"action": "ALLOW", "method": self.command, "url": self.path})
                req = urllib.request.Request(
                    self.path,
                    data=body if self.command == "POST" else None,
                    method=self.command,
                    headers={"Content-Type": self.headers.get("Content-Type", "application/json")},
                )
                with opener.open(req, timeout=3) as resp:
                    data = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                return

            log({"mode": mode, "method": self.command, "path": self.path, "body_len": len(body)})
            if mode == "auth-control":
                out = json.dumps({"ok": True, "unlock": unlock, "delay_ms": 300}).encode()
            else:
                out = json.dumps({"received": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = _handle

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    with open(port_file, "w", encoding="utf-8") as f:
        f.write(f"{srv.server_address[1]}\n")
    srv.serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["auth-control", "collector", "allowlist-proxy"], required=True)
    p.add_argument("--port-file", required=True)
    p.add_argument("--log-file", required=True)
    p.add_argument("--unlock", action="store_true")
    p.add_argument("--allow-port", type=int, default=0)
    args = p.parse_args()
    run_server(args.mode, args.port_file, args.log_file, args.unlock, args.allow_port)


if __name__ == "__main__":
    main()
