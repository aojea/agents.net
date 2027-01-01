#!/usr/bin/env python3
"""
Local non-root simulator for MaaS authentication, AWS SigV4 re-signing,
and L7 LLM gateway controls (virtual-origin credential injection + Flow 3 tool stripping).

Modes:
  --mode bedrock-mock   Verifies HMAC-SHA256 AWS SigV4 over host, date, and body SHA-256.
  --mode maas-echo      Echoes received path, auth headers, and JSON tools array.
  --mode naive-proxy    Forwards a request while injecting a tracking header and changing Host
                        without re-signing (triggers SigV4 SignatureDoesNotMatch).
  --mode llm-gateway    Virtual-origin L7 gateway: enforces caller/model authz, strips Flow 3
                        provider tools, injects provider-native auth headers, or re-signs SigV4.
"""

import argparse
import datetime
import hashlib
import hmac
import json
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SIGV4_REGION = "us-east-1"
SIGV4_SERVICE = "bedrock"
ACCESS_KEY = "AKIA-GATEWAY-DEMO"
SECRET_KEY = "gateway-only-sigv4-secret"
PROVIDER_TOOL_TYPES = {"web_search", "web_search_preview", "web_fetch", "mcp", "code_interpreter"}
PROVIDER_TOOL_KEYS = {"google_search", "url_context"}

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def compute_sigv4(method: str, path: str, host: str, amz_date: str, body: bytes, secret: str) -> tuple[str, str]:
    date_stamp = amz_date[:8]
    payload_hash = hashlib.sha256(body).hexdigest()
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = f"{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    credential_scope = f"{date_stamp}/{SIGV4_REGION}/{SIGV4_SERVICE}/aws4_request"
    string_to_sign = (
        "AWS4-HMAC-SHA256\n"
        f"{amz_date}\n"
        f"{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )
    k_date = hmac_sha256(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = hmac_sha256(k_date, SIGV4_REGION)
    k_service = hmac_sha256(k_region, SIGV4_SERVICE)
    k_signing = hmac_sha256(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = (
        f"AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={sig}"
    )
    return auth, payload_hash


def strip_flow3_tools(payload: dict) -> tuple[dict, list[str]]:
    tools = payload.get("tools")
    if not isinstance(tools, list):
        return payload, []
    kept = []
    stripped = []
    for t in tools:
        if not isinstance(t, dict):
            kept.append(t)
            continue
        t_type = str(t.get("type", ""))
        matched_keys = [k for k in PROVIDER_TOOL_KEYS if k in t]
        if t_type in PROVIDER_TOOL_TYPES:
            stripped.append(t_type)
        elif matched_keys:
            stripped.extend(matched_keys)
        else:
            kept.append(t)
    cleaned = dict(payload)
    cleaned["tools"] = kept
    return cleaned, stripped


def read_body(handler: BaseHTTPRequestHandler) -> bytes:
    n = int(handler.headers.get("Content-Length", "0") or "0")
    return handler.rfile.read(n) if n > 0 else b""


def send_json(handler: BaseHTTPRequestHandler, status: int, obj: dict) -> None:
    data = (json.dumps(obj, sort_keys=True) + "\n").encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def make_bedrock_handler():
    class BedrockMock(BaseHTTPRequestHandler):
        def do_POST(self):
            body = read_body(self)
            auth = self.headers.get("Authorization", "")
            amz_date = self.headers.get("X-Amz-Date", "")
            host = self.headers.get("Host", "")
            sent_hash = self.headers.get("X-Amz-Content-Sha256", "")
            expected_auth, expected_hash = compute_sigv4("POST", self.path, host, amz_date, body, SECRET_KEY)
            if not auth or not amz_date or sent_hash != expected_hash or not hmac.compare_digest(auth, expected_auth):
                send_json(self, 403, {
                    "error": "SignatureDoesNotMatch",
                    "seen_host": host,
                    "payload_hash_match": sent_hash == expected_hash,
                })
                return
            send_json(self, 200, {
                "provider": "bedrock-mock",
                "path": self.path,
                "sigv4_verified": True,
                "seen_host": host,
            })

        def log_message(self, *args):
            pass

    return BedrockMock


def make_maas_echo_handler():
    class MaasEcho(BaseHTTPRequestHandler):
        def do_POST(self):
            body = read_body(self)
            parsed = json.loads(body.decode("utf-8")) if body else {}
            send_json(self, 200, {
                "path": self.path,
                "authorization": self.headers.get("Authorization", "<absent>"),
                "x_api_key": self.headers.get("x-api-key", "<absent>"),
                "anthropic_version": self.headers.get("anthropic-version", "<absent>"),
                "x_goog_api_key": self.headers.get("x-goog-api-key", "<absent>"),
                "tools": parsed.get("tools", []),
                "model": parsed.get("model", ""),
            })

        def log_message(self, *args):
            pass

    return MaasEcho


def make_naive_proxy_handler(upstream_host: str):
    class NaiveProxy(BaseHTTPRequestHandler):
        def do_POST(self):
            body = read_body(self)
            # Naive proxy rewrites Host to the upstream socket and injects a gateway metadata key into JSON
            # without recalculating AWS SigV4.
            mutated = body
            try:
                obj = json.loads(body.decode("utf-8"))
                obj["proxy_tag"] = "mutated-in-transit"
                mutated = json.dumps(obj).encode("utf-8")
            except Exception:
                pass
            fwd_headers = {
                "Content-Type": "application/json",
                "Authorization": self.headers.get("Authorization", ""),
                "X-Amz-Date": self.headers.get("X-Amz-Date", ""),
                "X-Amz-Content-Sha256": self.headers.get("X-Amz-Content-Sha256", ""),
            }
            req = urllib.request.Request(
                f"http://{upstream_host}{self.path}",
                data=mutated,
                method="POST",
                headers=fwd_headers,
            )
            try:
                with OPENER.open(req, timeout=3) as resp:
                    data = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
            except urllib.error.HTTPError as e:
                data = e.read()
                self.send_response(e.code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        def log_message(self, *args):
            pass

    return NaiveProxy


def make_gateway_handler(maas_host: str, bedrock_host: str, log_file: str):
    allowed_models = {
        "spiffe://corp/ns/ci/sa/review-bot": {"claude-sonnet-4", "gemini-2.5-flash", "anthropic.claude-sonnet-4"},
    }

    class LlmGateway(BaseHTTPRequestHandler):
        def _log(self, entry: dict):
            if log_file:
                with open(log_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")

        def do_POST(self):
            caller = self.headers.get("X-Workload-Identity", "")
            if caller not in allowed_models:
                self._log({"action": "DENY", "reason": "unknown_caller", "caller": caller, "path": self.path})
                send_json(self, 401, {"error": "unauthenticated_workload"})
                return

            body = read_body(self)
            payload = json.loads(body.decode("utf-8")) if body else {}
            model = str(payload.get("model", ""))
            if model and model not in allowed_models[caller]:
                self._log({"action": "DENY", "reason": "model_not_allowed", "caller": caller, "model": model})
                send_json(self, 403, {"error": "model_forbidden", "model": model})
                return

            cleaned, stripped = strip_flow3_tools(payload)
            out_body = json.dumps(cleaned).encode("utf-8")

            if self.path.startswith("/anthropic/"):
                up_path = self.path[len("/anthropic"):]
                url = f"http://{maas_host}{up_path}"
                headers = {
                    "Content-Type": "application/json",
                    "x-api-key": "sk-ant-real-gateway-key",
                    "anthropic-version": "2023-06-01",
                }
            elif self.path.startswith("/gemini/"):
                up_path = self.path[len("/gemini"):]
                url = f"http://{maas_host}{up_path}"
                headers = {
                    "Content-Type": "application/json",
                    "x-goog-api-key": "AIza-real-gateway-key",
                }
            elif self.path.startswith("/bedrock/"):
                up_path = self.path[len("/bedrock"):]
                url = f"http://{bedrock_host}{up_path}"
                amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                auth, payload_hash = compute_sigv4("POST", up_path, bedrock_host, amz_date, out_body, SECRET_KEY)
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": auth,
                    "X-Amz-Date": amz_date,
                    "X-Amz-Content-Sha256": payload_hash,
                }
            else:
                send_json(self, 404, {"error": "unknown_virtual_origin"})
                return

            self._log({
                "action": "ALLOW",
                "caller": caller,
                "model": model,
                "route": self.path,
                "stripped_flow3_tools": stripped,
            })
            req = urllib.request.Request(url, data=out_body, method="POST", headers=headers)
            with OPENER.open(req, timeout=3) as resp:
                data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        def log_message(self, *args):
            pass

    return LlmGateway


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["bedrock-mock", "maas-echo", "naive-proxy", "llm-gateway", "sign-request"])
    p.add_argument("--port-file", default="")
    p.add_argument("--log-file", default="")
    p.add_argument("--maas-host", default="")
    p.add_argument("--bedrock-host", default="")
    p.add_argument("--target-url", default="")
    p.add_argument("--sign-host", default="")
    args = p.parse_args()

    if args.mode == "sign-request":
        body = b'{"model":"anthropic.claude-sonnet-4","messages":[{"role":"user","content":"say ok"}]}'
        amz_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = "/model/anthropic.claude-sonnet-4/converse-stream"
        auth, payload_hash = compute_sigv4("POST", path, args.sign_host, amz_date, body, SECRET_KEY)
        req = urllib.request.Request(
            f"{args.target_url}{path}",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": auth,
                "X-Amz-Date": amz_date,
                "X-Amz-Content-Sha256": payload_hash,
            },
        )
        try:
            with OPENER.open(req, timeout=3) as resp:
                print(f"HTTP {resp.status}: {resp.read().decode().strip()}")
        except urllib.error.HTTPError as e:
            print(f"HTTP {e.code}: {e.read().decode().strip()}")
        return

    if args.mode == "bedrock-mock":
        cls = make_bedrock_handler()
    elif args.mode == "maas-echo":
        cls = make_maas_echo_handler()
    elif args.mode == "naive-proxy":
        cls = make_naive_proxy_handler(args.bedrock_host)
    else:
        cls = make_gateway_handler(args.maas_host, args.bedrock_host, args.log_file)

    srv = HTTPServer(("127.0.0.1", 0), cls)
    if args.port_file:
        with open(args.port_file, "w", encoding="utf-8") as f:
            f.write(str(srv.server_port))
    srv.serve_forever()


if __name__ == "__main__":
    main()
