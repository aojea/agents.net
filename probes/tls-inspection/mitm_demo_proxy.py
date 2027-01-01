#!/usr/bin/env python3
"""Minimal local HTTPS server and MITM CONNECT proxy for Lab 5 TLS demos.

Modes:
  upstream    TLS 1.3 HTTPS server returning JSON with echoed request path & Authorization.
  mitm-proxy  HTTP CONNECT proxy that terminates TLS with a test CA-signed cert, logs
              the decrypted HTTP request line and headers, and forwards upstream over TLS.
"""

import argparse
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


def run_upstream(cert: str, key: str, port_file: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = json.dumps(
                {
                    "tls_version": self.connection.version(),
                    "cipher": self.connection.cipher()[0],
                    "path": self.path,
                    "authorization": self.headers.get("Authorization", "<missing>"),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    with open(port_file, "w", encoding="utf-8") as f:
        f.write(f"{srv.server_address[1]}\n")
    srv.serve_forever()


def run_mitm_proxy(mitm_cert: str, mitm_key: str, upstream_ca: str, port_file: str, log_file: str):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(certfile=mitm_cert, keyfile=mitm_key)

    client_ctx = ssl.create_default_context(cafile=upstream_ca)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    def handle_client(conn: socket.socket):
        try:
            raw = b""
            while b"\r\n\r\n" not in raw and len(raw) < 8192:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            first_line = raw.split(b"\r\n", 1)[0].decode("latin-1")
            parts = first_line.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            host, port_s = parts[1].rsplit(":", 1)
            port = int(port_s)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

            # Terminate client TLS using our MITM CA-signed certificate.
            tls_client = server_ctx.wrap_socket(conn, server_side=True)
            req = tls_client.recv(16384)
            req_text = req.decode("latin-1", errors="replace")
            head = req_text.split("\r\n\r\n", 1)[0]
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps({"connect": parts[1], "decrypted_headers": head.splitlines()}) + "\n")

            # Force Connection: close upstream so the upstream closes cleanly after one response.
            if b"\r\nConnection:" not in req and b"\r\nconnection:" not in req:
                req = req.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n", 1)

            # Re-encrypt and forward to the real upstream TLS server.
            with socket.create_connection((host, port), timeout=5) as raw_up:
                with client_ctx.wrap_socket(raw_up, server_hostname=host) as tls_up:
                    tls_up.sendall(req)
                    resp = b""
                    while True:
                        chunk = tls_up.recv(8192)
                        if not chunk:
                            break
                        resp += chunk
            tls_client.sendall(resp)
            try:
                tls_client.unwrap()
            except OSError:
                pass
            tls_client.close()
        except Exception as e:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps({"mitm_error": str(e)}) + "\n")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    with open(port_file, "w", encoding="utf-8") as f:
        f.write(f"{listener.getsockname()[1]}\n")
    while True:
        c, _ = listener.accept()
        threading.Thread(target=handle_client, args=(c,), daemon=True).start()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["upstream", "mitm-proxy"], required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--upstream-ca", default=None)
    p.add_argument("--port-file", required=True)
    p.add_argument("--log-file", default="/dev/null")
    args = p.parse_args()
    if args.mode == "upstream":
        run_upstream(args.cert, args.key, args.port_file)
    else:
        run_mitm_proxy(args.cert, args.key, args.upstream_ca, args.port_file, args.log_file)


if __name__ == "__main__":
    main()
