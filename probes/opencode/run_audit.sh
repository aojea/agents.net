#!/usr/bin/env bash
# Reproducible live networking audit for OpenCode CLI / Server / ACP.
# Usage:
#   OPENCODE_BIN=/path/to/opencode bash probes/opencode/run_audit.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCODE_BIN="${OPENCODE_BIN:-$(command -v opencode 2>/dev/null || true)}"
if [[ -z "${OPENCODE_BIN}" || ! -x "${OPENCODE_BIN}" ]]; then
  echo "error: set OPENCODE_BIN=/path/to/opencode" >&2
  exit 2
fi
OPENCODE_BIN="$(readlink -f "${OPENCODE_BIN}")"

pick_free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/opencode-net-audit.XXXXXX")"
MOCK_PID=""
SRV_PID=""
SRV_AUTH_PID=""
cleanup() {
  for p in "${SRV_PID}" "${SRV_AUTH_PID}" "${MOCK_PID}"; do
    [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true
  done
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

export XDG_CONFIG_HOME="${WORKDIR}/config"
export XDG_DATA_HOME="${WORKDIR}/data"
export XDG_CACHE_HOME="${WORKDIR}/cache"
export XDG_STATE_HOME="${WORKDIR}/state"
mkdir -p "${XDG_CONFIG_HOME}/opencode" "${XDG_DATA_HOME}" "${XDG_CACHE_HOME}" "${XDG_STATE_HOME}" "${WORKDIR}/proj"

echo "=== 0. Binary manifest ==="
echo "kernel: $(uname -srm)"
echo "opencode_version: $("${OPENCODE_BIN}" --version)"
sha256sum "${OPENCODE_BIN}" | awk '{print "opencode_sha256: " $1}'

echo
echo "=== 1. opencode serve default bind, auto-generated auth, and CORS ==="
SERVE_PORT="$(pick_free_port)"
"${OPENCODE_BIN}" serve --port "${SERVE_PORT}" --print-logs > "${WORKDIR}/serve.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do
  if curl --noproxy '*' -sS --max-time 1 "http://127.0.0.1:${SERVE_PORT}/global/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

echo "--- serve startup log (auto-generated password) ---"
head -n 5 "${WORKDIR}/serve.log" || true

echo "--- listening socket (ss -tlnp) ---"
ss -tlnp 2>/dev/null | grep "${SERVE_PORT}" || true

echo "--- GET /api/v2/health and /doc without credentials ---"
curl --noproxy '*' -sS -i --max-time 3 "http://127.0.0.1:${SERVE_PORT}/api/v2/health" | head -n 12 || true
echo
curl --noproxy '*' -sS -i --max-time 3 "http://127.0.0.1:${SERVE_PORT}/doc" | head -n 8 || true
echo
echo "--- opencode api probe against server with auto-generated password ---"
"${OPENCODE_BIN}" api --server "http://127.0.0.1:${SERVE_PORT}" GET /global/health 2>&1 | head -n 10 || true
"${OPENCODE_BIN}" api --server "http://127.0.0.1:${SERVE_PORT}" GET /config 2>&1 | head -n 10 || true

echo "--- CORS check: Origin https://evil.example ---"
curl --noproxy '*' -sS -i -H "Origin: https://evil.example" "http://127.0.0.1:${SERVE_PORT}/api/v2/health" | grep -iE '^(HTTP/|access-control|vary)' || true

echo "--- CORS check: Origin http://localhost:3000 ---"
curl --noproxy '*' -sS -i -H "Origin: http://localhost:3000" "http://127.0.0.1:${SERVE_PORT}/api/v2/health" | grep -iE '^(HTTP/|access-control|vary)' || true

kill "${SRV_PID}" 2>/dev/null || true
wait "${SRV_PID}" 2>/dev/null || true
SRV_PID=""

echo
echo "=== 2. opencode serve with OPENCODE_PASSWORD ==="
SERVE_AUTH_PORT="$(pick_free_port)"
OPENCODE_PASSWORD="audit-password-123" \
  "${OPENCODE_BIN}" serve --port "${SERVE_AUTH_PORT}" > "${WORKDIR}/serve_auth.log" 2>&1 &
SRV_AUTH_PID=$!
for _ in $(seq 1 50); do
  if ss -tln 2>/dev/null | grep -q ":${SERVE_AUTH_PORT} "; then
    break
  fi
  sleep 0.2
done
sleep 0.5
echo "--- without Basic Auth (/api/v2/health & /doc) ---"
curl --noproxy '*' -sS -o /dev/null -w "/api/v2/health HTTP %{http_code}\n" "http://127.0.0.1:${SERVE_AUTH_PORT}/api/v2/health"
curl --noproxy '*' -sS -o /dev/null -w "/doc HTTP %{http_code}\n" "http://127.0.0.1:${SERVE_AUTH_PORT}/doc"
echo "--- with Basic Auth (opencode:audit-password-123) ---"
curl --noproxy '*' -sS -u "opencode:audit-password-123" -o /dev/null -w "/api/v2/health HTTP %{http_code}\n" "http://127.0.0.1:${SERVE_AUTH_PORT}/api/v2/health"
curl --noproxy '*' -sS -u "opencode:audit-password-123" -o /dev/null -w "/doc HTTP %{http_code}\n" "http://127.0.0.1:${SERVE_AUTH_PORT}/doc"

kill "${SRV_AUTH_PID}" 2>/dev/null || true
wait "${SRV_AUTH_PID}" 2>/dev/null || true
SRV_AUTH_PID=""

echo
echo "=== 3. opencode run --standalone pointed at local mock provider under strace ==="
python3 "${SCRIPT_DIR}/mock_openai.py" --port-file "${WORKDIR}/mock.port" --log-file "${WORKDIR}/mock.log" > "${WORKDIR}/mock.out" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 40); do
  [[ -s "${WORKDIR}/mock.port" ]] && break
  sleep 0.1
done
MOCK_PORT="$(cat "${WORKDIR}/mock.port")"

cat > "${XDG_CONFIG_HOME}/opencode/opencode.json" <<JSON
{
  "\$schema": "https://opencode.ai/config.json",
  "provider": {
    "localaudit": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Local Audit",
      "options": {
        "baseURL": "http://127.0.0.1:${MOCK_PORT}/v1",
        "apiKey": "dummy-audit-key"
      },
      "models": {
        "audit-model": {
          "name": "Audit Model"
        }
      }
    }
  },
  "model": "localaudit/audit-model",
  "autoupdate": false
}
JSON

(
  cd "${WORKDIR}/proj"
  timeout 25 strace -f -s 160 -e trace=network -o "${WORKDIR}/run.strace" \
    "${OPENCODE_BIN}" run --standalone --model "localaudit/audit-model" "say ok" > "${WORKDIR}/run.out" 2>&1 || true
)

echo "--- mock provider requests received ---"
cat "${WORKDIR}/mock.log" 2>/dev/null || echo "<none>"
echo "--- opencode run stdout (first 20 lines) ---"
head -n 20 "${WORKDIR}/run.out" || true
echo "--- unique remote TCP/UDP connect targets from strace ---"
grep -oE 'connect\([0-9]+, \{sa_family=AF_INET6?, sin6?_port=htons\([0-9]+\), (sin_addr=inet_addr\("[^"]+"\)|.*inet_pton\(AF_INET6, "[^"]+")' "${WORKDIR}/run.strace" \
  | sort -u | head -n 40 || true
echo "--- DNS queries (port 53 or getaddrinfo hints in logs) ---"
grep -E 'htons\(53\)' "${WORKDIR}/run.strace" | head -n 10 || true

echo
echo "=== 4. opencode acp stdio JSON-RPC initialize handshake ==="
ACP_REQ='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{},"clientInfo":{"name":"audit","version":"0.1"}}}'
(printf '%s\n' "${ACP_REQ}"; sleep 3) | timeout 6 "${OPENCODE_BIN}" acp 2>"${WORKDIR}/acp.err" | head -n 5 || true
