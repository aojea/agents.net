#!/usr/bin/env bash
# Stage 2 live authenticated validation against real Google Gemini API
# (`generativelanguage.googleapis.com`) and real `agentgateway v1.9.0`.
#
# Proves with zero mocks or simulators:
#   1. Real HTTP/2 200 OK SSE streaming + TLS 1.3 NSS Key Log capture (`SSLKEYLOGFILE`)
#   2. Real Flow 3 cloud egress (`url_context`): Google's cloud fetches an external URL
#      while local `strace -f` records zero DNS or TCP connections to that target host
#   3. Real service-scoped API key enforcement (`aiplatform.googleapis.com` returns 403
#      API_KEY_SERVICE_BLOCKED when reusing a Gemini-only key)
#   4. Real `agentgateway v1.9.0` virtual origin: blocks Flow 3 `url_context` locally in
#      0ms (`403 Authorization`) and streams real `200 OK` SSE from Google while the client
#      holds only `Authorization: Bearer sandbox-demo-token` and trusts zero MITM CAs.
#
# Usage:
#   GEMINI_API_KEY_FILE=~/agents.net.key bash probes/maas-gateway/probe_stage2_gemini.sh
#   # or:
#   GEMINI_API_KEY=... bash probes/maas-gateway/probe_stage2_gemini.sh
#
# Never prints or logs the API key. Cleans up all temporary files on exit.
set -euo pipefail

for bin in curl jq strace ss sha256sum python3; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -n "${GEMINI_API_KEY_FILE:-}" ]]; then
  KEY="$(tr -d '\r\n' < "${GEMINI_API_KEY_FILE}")"
elif [[ -n "${GEMINI_API_KEY:-}" ]]; then
  KEY="${GEMINI_API_KEY}"
else
  echo "Set GEMINI_API_KEY_FILE=/path/to/key or GEMINI_API_KEY=... to run Stage 2." >&2
  exit 2
fi

MODEL="${GEMINI_MODEL:-gemini-2.5-flash-lite}"
FLOW3_TARGET_URL="${FLOW3_TARGET_URL:-https://aojea.github.io/agents.net/}"
PORT="${GATEWAY_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}"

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
  AGW_BIN="$(readlink -f "${AGENTGATEWAY_BIN}")"
else
  CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/agents-net/agentgateway-${AGW_VERSION}"
  AGW_BIN="${CACHE_DIR}/${AGW_ASSET}"
  if [[ ! -x "${AGW_BIN}" ]]; then
    mkdir -p "${CACHE_DIR}"
    curl -fsSL -o "${AGW_BIN}.tmp" \
      "https://github.com/agentgateway/agentgateway/releases/download/${AGW_VERSION}/${AGW_ASSET}"
    TMP_SHA256="$(sha256sum "${AGW_BIN}.tmp" | awk '{print $1}')"
    if [[ "${TMP_SHA256}" != "${AGW_SHA256}" ]]; then
      rm -f "${AGW_BIN}.tmp"
      echo "SHA-256 mismatch for downloaded ${AGW_ASSET}" >&2
      exit 1
    fi
    chmod +x "${AGW_BIN}.tmp"
    mv "${AGW_BIN}.tmp" "${AGW_BIN}"
  fi
  ACTUAL_SHA256="$(sha256sum "${AGW_BIN}" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA256}" != "${AGW_SHA256}" ]]; then
    echo "SHA-256 mismatch for ${AGW_BIN}" >&2
    exit 1
  fi
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/stage2-gemini.XXXXXX")"
chmod 700 "${WORKDIR}"
AGW_PID=""
cleanup() {
  if [[ -n "${AGW_PID}" ]]; then
    kill "${AGW_PID}" 2>/dev/null || true
    wait "${AGW_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

redact() {
  sed "s|${KEY}|<REDACTED>|g"
}

echo "=== 1. Stage 2 Live HTTP/2 200 OK SSE + TLS 1.3 Keylog (${MODEL}) ==="
KEYLOG_ENV=(SSLKEYLOGFILE="${WORKDIR}/gemini.keys")
env "${KEYLOG_ENV[@]}" curl --noproxy '' -sS -m 30 -D "${WORKDIR}/h1.txt" \
  -X POST "https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:streamGenerateContent?alt=sse" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: ${KEY}" \
  -d '{"contents":[{"role":"user","parts":[{"text":"Reply with exactly two words: stage2 ok"}]}]}' \
  > "${WORKDIR}/b1.txt"

if [[ ! -s "${WORKDIR}/gemini.keys" ]]; then
  PRELOAD_SRC="${REPO_ROOT}/probes/tls-inspection/openssl_keylog_preload.c"
  if command -v cc >/dev/null 2>&1 && [[ -f "${PRELOAD_SRC}" ]]; then
    cc -shared -fPIC -O2 -Wall -Wextra -Werror \
      -o "${WORKDIR}/openssl_keylog_preload.so" "${PRELOAD_SRC}" -ldl
    KEYLOG_ENV+=(LD_PRELOAD="${WORKDIR}/openssl_keylog_preload.so")
    env "${KEYLOG_ENV[@]}" curl --noproxy '' -sS -m 30 -D "${WORKDIR}/h1.txt" \
      -X POST "https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:streamGenerateContent?alt=sse" \
      -H "Content-Type: application/json" \
      -H "x-goog-api-key: ${KEY}" \
      -d '{"contents":[{"role":"user","parts":[{"text":"Reply with exactly two words: stage2 ok"}]}]}' \
      > "${WORKDIR}/b1.txt"
  fi
fi

tr -d '\r' < "${WORKDIR}/h1.txt" | grep -iE '^(HTTP/|content-type:|alt-svc:|server:)'
grep '^data:' "${WORKDIR}/b1.txt" | head -n 3 | sed 's/^data: //' \
  | jq -c '{text: .candidates[0].content.parts[0].text, modelVersion: .modelVersion, totalTokenCount: .usageMetadata.totalTokenCount}'
echo "tls13_keylog_labels:"
if [[ -s "${WORKDIR}/gemini.keys" ]]; then
  awk '{print "  " $1}' "${WORKDIR}/gemini.keys" | sort | uniq -c
else
  echo "  (unavailable: curl lacks native SSLKEYLOGFILE and cc fallback did not run)"
fi

echo
echo "=== 2. Stage 2 Live Flow 3 Proof (url_context under strace -f) ==="
strace -f -s 160 -e trace=connect,sendto -o "${WORKDIR}/flow3.strace" \
  curl --noproxy '' -sS -m 30 -D "${WORKDIR}/h2.txt" \
  -X POST "https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: ${KEY}" \
  -d "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"Fetch ${FLOW3_TARGET_URL} and quote the exact page headline in one short sentence.\"}]}],\"tools\":[{\"url_context\":{}}]}" \
  > "${WORKDIR}/b2.txt"

tr -d '\r' < "${WORKDIR}/h2.txt" | head -n 1
jq -c '{text: .candidates[0].content.parts[0].text, urlContextMetadata: .candidates[0].urlContextMetadata}' "${WORKDIR}/b2.txt"
echo "--- unique local connect() targets from curl strace ---"
grep -oE 'connect\([0-9]+, \{sa_family=AF_INET6?, sin6?_port=htons\([0-9]+\), (sin_addr=inet_addr\("[^"]+"\)|.*inet_pton\(AF_INET6, "[^"]+")' "${WORKDIR}/flow3.strace" | sort -u || true
TARGET_HOST="$(printf '%s' "${FLOW3_TARGET_URL}" | sed -E 's#^https?://([^/]+).*#\1#')"
echo "local_strace_matches_for_${TARGET_HOST}: $(grep -ci "${TARGET_HOST}" "${WORKDIR}/flow3.strace" || true)"

echo
echo "=== 3. Stage 2 Service-Scope Authorization (reusing Gemini key on Vertex AI) ==="
curl --noproxy '' -sS -m 15 -D "${WORKDIR}/h_scope.txt" \
  -X POST "https://us-central1-aiplatform.googleapis.com/v1/projects/${GCP_PROJECT:-example-project}/locations/us-central1/publishers/google/models/${MODEL}:generateContent" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: ${KEY}" \
  -d '{"contents":[{"role":"user","parts":[{"text":"say ok"}]}]}' \
  > "${WORKDIR}/b_scope.txt"
tr -d '\r' < "${WORKDIR}/h_scope.txt" | head -n 1
jq -c '{code: .error.code, status: .error.status, reason: .error.details[0].reason, message: .error.message}' "${WORKDIR}/b_scope.txt" | redact

echo
echo "=== 4. Stage 2 Live agentgateway ${AGW_VERSION} Virtual Origin (0ms Flow 3 block + 200 OK SSE) ==="
cat > "${WORKDIR}/agw-stage2.yaml" <<YAML
config:
  adminAddr: 127.0.0.1:0
  readinessAddr: 127.0.0.1:0
  statsAddr: 127.0.0.1:0
binds:
- port: ${PORT}
  listeners:
  - protocol: HTTP
    routes:
    - name: gemini-stage2-virtual-origin
      matches:
      - path:
          pathPrefix: /gemini/
        method: POST
      policies:
        apiKey:
          mode: strict
          keys:
          - key: sandbox-demo-token
            metadata:
              workload: spiffe://corp/ns/ci/sa/review-bot
        authorization:
          # Allowlist exact model path + client functionDeclarations / function_declarations keys so
          # both snake_case (url_context, google_search) and proto3 camelCase (urlContext,
          # googleSearch, codeExecution, fileSearch) and batch/files endpoints are blocked.
          rules:
          - |
            apiKey.workload == "spiffe://corp/ns/ci/sa/review-bot" &&
            request.path.matches("^/gemini/v1beta/models/${MODEL}:(generateContent|streamGenerateContent)$") &&
            (!has(json(request.body).tools) ||
             json(request.body).tools.all(t, t.all(k, k in ["functionDeclarations", "function_declarations"])))
        urlRewrite:
          authority:
            full: generativelanguage.googleapis.com
          path:
            prefix: /
        requestHeaderModifier:
          remove:
          - authorization
          set:
            x-goog-api-key: "${KEY}"
      backends:
      - host: generativelanguage.googleapis.com:443
        policies:
          backendTLS:
            hostname: generativelanguage.googleapis.com
YAML
chmod 600 "${WORKDIR}/agw-stage2.yaml"

"${AGW_BIN}" -f "${WORKDIR}/agw-stage2.yaml" > "${WORKDIR}/agw.log" 2>&1 &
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
  redact < "${WORKDIR}/agw.log" >&2
  exit 1
fi

echo "--- 4a. Flow 3 url_context through agentgateway -> blocked locally in 0ms ---"
curl --noproxy '*' -sS -i -X POST "http://127.0.0.1:${PORT}/gemini/v1beta/models/${MODEL}:generateContent" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"fetch ${FLOW3_TARGET_URL}\"}]}],\"tools\":[{\"url_context\":{}}]}" \
  | tr -d '\r' | grep -E '^(HTTP/|authorization failed)'

echo "--- 4b. Normal prompt with dummy Bearer token -> real 200 OK SSE from Google ---"
curl --noproxy '*' -sS -m 30 -D "${WORKDIR}/h4.txt" -X POST \
  "http://127.0.0.1:${PORT}/gemini/v1beta/models/${MODEL}:streamGenerateContent?alt=sse" \
  -H "Authorization: Bearer sandbox-demo-token" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"role":"user","parts":[{"text":"Reply with exactly two words: gateway ok"}]}]}' \
  > "${WORKDIR}/b4.txt"
tr -d '\r' < "${WORKDIR}/h4.txt" | grep -iE '^(HTTP/|content-type:|server:)'
grep '^data:' "${WORKDIR}/b4.txt" | head -n 3 | sed 's/^data: //' \
  | jq -c '{text: .candidates[0].content.parts[0].text, modelVersion: .modelVersion}'

echo "--- 4c. Real agentgateway access log ---"
grep -E 'request gateway=' "${WORKDIR}/agw.log" | sed -E 's/^[^ ]+\t//' | redact
