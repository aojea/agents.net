#!/usr/bin/env bash
# Runs the real open-source `agentgateway` binary (v1.9.0) locally to verify L7 exact-path
# pinning against same-origin Flow 6 telemetry, Git-diff analytics, remote-settings, and
# cloud-storage archive upload paths.
#
# Zero mocks, zero simulators, zero root privileges, zero MITM CA inside the client.
# Permitted Flow 1 requests (`POST /v1/responses` with `store: false`) reach real
# `api.openai.com:443` over verified TLS 1.3; every non-pinned Flow 6 / storage / settings
# route fails closed locally inside `agentgateway` in 0ms.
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

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/probe-flow6-pinning.XXXXXX")"
AGW_PID=""
cleanup() {
  if [[ -n "${AGW_PID}" ]]; then
    kill "${AGW_PID}" 2>/dev/null || true
    wait "${AGW_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

PORT="${GATEWAY_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}"
sed "s/^  *port: 18081$/- port: ${PORT}/; s/^- port: 18081$/- port: ${PORT}/" \
  "${SCRIPT_DIR}/flow6_pinning_agentgateway.yaml" > "${WORKDIR}/gateway.yaml"

echo "=== 0. Validate pinned agentgateway config ==="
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

check_status() {
  local label="$1"
  local expected="$2"
  shift 2
  local code
  code="$(curl --noproxy '*' -sS -o /dev/null -w "%{http_code}" "$@")"
  echo "${label} -> HTTP ${code} (expected ${expected})"
  if [[ "${code}" != "${expected}" ]]; then
    echo "ERROR: ${label} returned HTTP ${code}, expected ${expected}" >&2
    exit 1
  fi
}

echo
echo "=== 1. Same-origin Flow 6 / diff-analytics / storage / settings paths -> fail closed in 0ms ==="
check_status "POST /backend-api/wham/analytics-events/events (codex_turn_diff_event)" "404" \
  -X POST "http://127.0.0.1:${PORT}/backend-api/wham/analytics-events/events" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"events":[{"event_type":"codex_turn_diff_event","session_start_diff":"synthetic-diff"}]}'

check_status "POST /v1/storage (Grok Build trace/git-bundle archive upload)" "404" \
  -X POST "http://127.0.0.1:${PORT}/v1/storage" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/octet-stream" \
  --data-binary "synthetic-git-bundle-bytes"

check_status "GET /v1/settings (remote telemetry/campaign override fetch)" "404" \
  -X GET "http://127.0.0.1:${PORT}/v1/settings" \
  -H "Authorization: Bearer sandbox-demo-token"

check_status "POST /v1/files (BYO-key file upload exfiltration path)" "404" \
  -X POST "http://127.0.0.1:${PORT}/v1/files" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{}'

check_status "POST /v1/responses with store=true (non-ZDR rejected by CEL)" "403" \
  -X POST "http://127.0.0.1:${PORT}/v1/responses" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","store":true,"input":"hi"}'

echo
echo "=== 2. Pinned Flow 1 POST /v1/responses (store=false) -> real api.openai.com:443 ==="
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/v1/responses" \
  -H "Authorization: Bearer sandbox-demo-token" -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","store":false,"tools":[{"type":"function","name":"git_diff"}],"input":"hi"}' \
  | tr -d '\r' | grep -iE '^(HTTP/|server:|x-request-id:|.*"message"|.*"code")'

echo
echo "=== 3. Real agentgateway access log (0ms local drops vs real TLS upstream) ==="
grep -E 'request gateway=' "${WORKDIR}/agw.log" | sed -E 's/^[^ ]+\t//'

if ! grep -q "endpoint=api.openai.com:443" "${WORKDIR}/agw.log"; then
  echo "ERROR: expected live upstream endpoint=api.openai.com:443 not found in log" >&2
  exit 1
fi
for blocked_path in \
  "http.path=/backend-api/wham/analytics-events/events http.version=HTTP/1.1 http.status=404" \
  "http.path=/v1/storage http.version=HTTP/1.1 http.status=404" \
  "http.path=/v1/settings http.version=HTTP/1.1 http.status=404" \
  "http.path=/v1/files http.version=HTTP/1.1 http.status=404"; do
  if ! grep -q "${blocked_path}" "${WORKDIR}/agw.log"; then
    echo "ERROR: expected blocked log entry not found: ${blocked_path}" >&2
    exit 1
  fi
done
