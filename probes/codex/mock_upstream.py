#!/usr/bin/env python3
"""Minimal local HTTP server for reproducible Codex networking audits.

Modes:
  echo     Echoes incoming method, path, and Authorization header (for responses-api-proxy tests).
  mock-llm Logs every request from `codex exec` and returns a minimal completed Responses SSE event.
"""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def make_handler(mode: str, log_path: str | None):
    def log_event(obj: dict):
        line = json.dumps(obj, sort_keys=True)
        print(line, flush=True)
        if log_path:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            auth = self.headers.get("Authorization", "<missing>")
            log_event(
                {
                    "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                    "user_agent": self.headers.get("User-Agent", ""),
                    "authorization": auth,
                    "body_len": len(body),
                }
            )

            if mode == "echo":
                out = f"upstream method={self.command} path={self.path} auth={auth}\n".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return

            # mode == "mock-llm": return a minimal SSE stream that finishes cleanly
            resp_obj = {
                "id": "resp_audit_001",
                "object": "response",
                "status": "completed",
                "output": [
                    {
                        "id": "msg_audit_001",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{"type": "output_text", "text": "audit-ok"}],
                    }
                ],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
            }
            sse = (
                f"event: response.created\ndata: {json.dumps({'type': 'response.created', 'response': {'id': 'resp_audit_001', 'status': 'in_progress'}})}\n\n"
                f"event: response.completed\ndata: {json.dumps({'type': 'response.completed', 'response': resp_obj})}\n\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def log_message(self, *args):
            pass

    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--port-file", default=None)
    p.add_argument("--log-file", default=None)
    p.add_argument("--mode", choices=["echo", "mock-llm"], default="echo")
    args = p.parse_args()

    srv = HTTPServer((args.bind, args.port), make_handler(args.mode, args.log_file))
    actual_port = srv.server_address[1]
    if args.port_file:
        with open(args.port_file, "w", encoding="utf-8") as f:
            f.write(f"{actual_port}\n")
    print(f"READY {args.bind}:{actual_port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
