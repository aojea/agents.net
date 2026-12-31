#!/usr/bin/env python3
"""Minimal local OpenAI-compatible Chat Completions / Responses mock server for OpenCode audits."""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def make_handler(log_path: str | None):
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
            log_event(
                {
                    "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                    "user_agent": self.headers.get("User-Agent", ""),
                    "authorization": self.headers.get("Authorization", "<missing>"),
                    "body_len": len(body),
                }
            )
            want_stream = b'"stream":true' in body or b'"stream": true' in body
            if want_stream:
                chunk1 = {
                    "id": "chatcmpl-audit-1",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": "audit-model",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": "audit-ok"},
                            "finish_reason": None,
                        }
                    ],
                }
                chunk2 = {
                    "id": "chatcmpl-audit-1",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": "audit-model",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }
                payload = (
                    f"data: {json.dumps(chunk1)}\n\n"
                    f"data: {json.dumps(chunk2)}\n\n"
                    "data: [DONE]\n\n"
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            resp = {
                "id": "chatcmpl-audit-1",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "audit-model",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "audit-ok"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
            payload = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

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
    args = p.parse_args()

    srv = HTTPServer((args.bind, args.port), make_handler(args.log_file))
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
