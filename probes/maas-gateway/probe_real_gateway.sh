#!/usr/bin/env bash
# Runs the real open-source `agentgateway` binary (v1.9.0) locally as a virtual-origin
# reverse proxy in front of REAL production MaaS endpoints over verified TLS 1.3:
#   - api.openai.com:443
#   - api.anthropic.com:443
#   - generativelanguage.googleapis.com:443
#   - bedrock-runtime.us-east-1.amazonaws.com:443
#
# Zero mocks, zero simulators, zero root privileges, zero MITM CA inside the client.
# Downloads the pinned agentgateway v1.9.0 binary into ${XDG_CACHE_HOME:-$HOME/.cache}/agents-net
# (never into the repo) and verifies its SHA-256 digest before execution unless
# AGENTGATEWAY_BIN is provided.
set -euo pipefail

for bin in curl sha256sum python3 ss; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGW_VERSION="v1.9.0"
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64)
    AGW_ASSET="agentgateway-linux-amd64"
    AGW_SHA256="7116cbf0095f142ed3c614aea80fb6738c917097038282fc30b0e30654d7c72c"
    ;;
  aarch64|arm64)
    AGW_ASSET="agentgateway-linux-arm64"
    AGW_SHA256="7eeb2ae5cd373e01a01decff8372191011cecbde9134b63325a43246b6a42a8a"
    ;;
  *)
    echo "unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

if [[ -n "${AGENTGATEWAY_BIN:-}" ]]; then
  BIN="$(readlink -f "${AGENTGATEWAY_BIN}")"
else
  CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/agents-net/agentgateway-${AGW_VERSION}"
  BIN="${CACHE_DIR}/${AGW_ASSET}"
  if [[ ! -x "${BIN}" ]]; then
    mkdir -p "${CACHE_DIR}"
    URL="https://github.com/agentgateway/agentgateway/releases/download/${AGW_VERSION}/${AGW_ASSET}"
    echo "Downloading ${URL} -> ${BIN}" >&2
    curl -fsSL -o "${BIN}.tmp" "${URL}"
    TMP_SHA256="$(sha256sum "${BIN}.tmp" | awk '{print $1}')"
    if [[ "${TMP_SHA256}" != "${AGW_SHA256}" ]]; then
      rm -f "${BIN}.tmp"
      echo "SHA-256 mismatch for downloaded ${AGW_ASSET}: expected ${AGW_SHA256}, got ${TMP_SHA256}" >&2
      exit 1
    fi
    chmod +x "${BIN}.tmp"
    mv "${BIN}.tmp" "${BIN}"
  fi
  ACTUAL_SHA256="$(sha256sum "${BIN}" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA256}" != "${AGW_SHA256}" ]]; then
    echo "SHA-256 mismatch for ${BIN}: expected ${AGW_SHA256}, got ${ACTUAL_SHA256}" >&2
    exit 1
  fi
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/probe-real-gateway.XXXXXX")"
AGW_PID=""
cleanup() {
  if [[ -n "${AGW_PID}" ]]; then
    kill "${AGW_PID}" 2>/dev/null || true
    wait "${AGW_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

# Pick a free ephemeral port on loopback so this never collides with local services.
PORT="${GATEWAY_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}"
sed "s/^  *port: 18080$/- port: ${PORT}/; s/^- port: 18080$/- port: ${PORT}/" \
  "${SCRIPT_DIR}/agentgateway.yaml" > "${WORKDIR}/gateway.yaml"

echo "=== 0. Binary provenance and config validation ==="
echo "binary: ${BIN}"
sha256sum "${BIN}"
"${BIN}" --version
"${BIN}" --validate-only -f "${WORKDIR}/gateway.yaml"

"${BIN}" -f "${WORKDIR}/gateway.yaml" >"${WORKDIR}/agw.log" 2>&1 &
AGW_PID=$!

READY=0
for _ in $(seq 1 50); do
  if ss -tln 2>/dev/null | grep -q ":${PORT} "; then
    READY=1
    break
  fi
  sleep 0.1
done
if [[ "${READY}" -ne 1 ]]; then
  echo "agentgateway failed to bind 127.0.0.1:${PORT}" >&2
  cat "${WORKDIR}/agw.log" >&2
  exit 1
fi
echo "listening: http://127.0.0.1:${PORT}"

echo
echo "=== 1. Unauthenticated caller (no Bearer token) -> gateway rejects locally ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' | grep -E '^(HTTP/|authentication failed)'

echo
echo "=== 2. Forbidden model (gpt-5-pro) -> gateway CEL rule rejects locally ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5-pro","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' | grep -E '^(HTTP/|authorization failed)'

echo
echo "=== 3. Flow 3 tools (web_fetch, web_fetch_20250910, mcp_servers) & /batches -> blocked locally ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"tools":[{"type":"web_fetch"}],"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' | grep -E '^(HTTP/|authorization failed)'
echo -n "dated web_fetch_20250910 -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}],"messages":[{"role":"user","content":"hi"}]}'
echo -n "top-level mcp_servers -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"mcp_servers":[{"type":"url","url":"https://mcp.example"}],"messages":[{"role":"user","content":"hi"}]}'
echo -n "alternate /v1/messages/batches -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages/batches" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{}'

echo
echo "=== 4. Anthropic virtual origin -> real api.anthropic.com:443 sees injected x-api-key ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/anthropic/v1/messages" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"tools":[{"type":"custom","name":"git_diff"}],"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' | grep -iE '^(HTTP/|server:|request-id:|\{)'

echo
echo "=== 5a. Gemini Flow 3 (google_search & camelCase urlContext) -> blocked locally ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"parts":[{"text":"hi"}]}],"tools":[{"google_search":{}}]}' \
  | tr -d '\r' | grep -E '^(HTTP/|authorization failed)'
echo -n "camelCase urlContext -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"contents":[{"parts":[{"text":"hi"}]}],"tools":[{"urlContext":{}}]}'

echo
echo "=== 5b. Gemini virtual origin -> real generativelanguage.googleapis.com:443 echoes injected x-goog-api-key ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"parts":[{"text":"hi"}]}]}' \
  | tr -d '\r' | grep -iE '^(HTTP/|server:|.*"reason"|.*"detail")'

echo
echo "=== 6. Bedrock virtual origin -> real bedrock-runtime.us-east-1.amazonaws.com:443 receives gateway SigV4 ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/bedrock/model/anthropic.claude-sonnet-4-5-v1:0/converse-stream" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":[{"text":"hi"}]}]}' \
  | tr -d '\r' | grep -iE '^(HTTP/|x-amzn-errortype:|\{)'

echo
echo "=== 6b. OpenAI Flow 3 (web_search, store!=false, /files) & virtual origin -> real api.openai.com:443 ==="
echo -n "store=true -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/openai/v1/responses" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","store":true,"input":"hi"}'
echo -n "web_search tool -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/openai/v1/responses" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","store":false,"tools":[{"type":"web_search"}],"input":"hi"}'
echo -n "alternate /v1/files -> HTTP "
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:${PORT}/openai/v1/files" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{}'
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/openai/v1/responses" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","store":false,"tools":[{"type":"function","name":"git_diff"}],"input":"hi"}' \
  | tr -d '\r' | grep -iE '^(HTTP/|server:|x-request-id:|.*"message"|.*"code")'

echo
echo "=== 7. Real agentgateway access log (local 0ms denials vs real TLS upstreams) ==="
grep -E 'request gateway=' "${WORKDIR}/agw.log" | sed -E 's/^[^ ]+\t//'

for expected in \
  "endpoint=api.openai.com:443" \
  "endpoint=api.anthropic.com:443" \
  "endpoint=generativelanguage.googleapis.com:443" \
  "endpoint=bedrock-runtime.us-east-1.amazonaws.com:443"; do
  if ! grep -q "${expected}" "${WORKDIR}/agw.log"; then
    echo "ERROR: expected live upstream ${expected} not found in agentgateway access log" >&2
    exit 1
  fi
done
