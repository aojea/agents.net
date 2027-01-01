#!/usr/bin/env bash
# Zero-credential Stage 1 live wire probe against real production MaaS endpoints.
# Proves provider differences directly on the wire using real `curl` over TLS 1.3:
#   1. OpenAI Responses API (`Authorization: Bearer`, `alt-svc: h3`)
#   2. Anthropic Messages API (`x-api-key` vs `Authorization: Bearer` vs `anthropic-version`)
#   3. Google Gemini Developer API (`x-goog-api-key`) vs Google Vertex AI (OAuth2 Bearer)
#   4. AWS Bedrock ConverseStream (missing auth vs Bearer vs real `curl --aws-sigv4` + scope check)
#   5. Non-MITM TLS 1.3 NSS Key Log capture (`SSLKEYLOGFILE`, with Lab 5 LD_PRELOAD fallback)
#
# Optional: pass a keylog path as $1 to keep the captured NSS Key Log for tshark/Wireshark.
# Example with tcpdump:
#   sudo tcpdump -i any -w /tmp/maas.pcap 'tcp port 443' &
#   bash probes/maas-gateway/probe_real_maas.sh /tmp/maas.keys
#   tshark -r /tmp/maas.pcap -o tls.keylog_file:/tmp/maas.keys -Y http2
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/probe-real-maas.XXXXXX")"
KEEP_KEYLOG=0
if [[ $# -ge 1 && -n "$1" ]]; then
  KEYLOG_FILE="$1"
  KEEP_KEYLOG=1
  (umask 077; : > "${KEYLOG_FILE}")
else
  KEYLOG_FILE="${WORKDIR}/maas.keys"
fi

cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

CURL_ENV=(SSLKEYLOGFILE="${KEYLOG_FILE}")

# Verify whether system curl writes SSLKEYLOGFILE natively; if not, compile Lab 5's
# generic OpenSSL LD_PRELOAD keylogger so non-MITM TLS 1.3 keylogging still works.
KEYLOG_MODE="native SSLKEYLOGFILE"
env "${CURL_ENV[@]}" curl --noproxy '' -sS -m 10 -o /dev/null https://api.openai.com/v1/responses || true
if [[ ! -s "${KEYLOG_FILE}" ]]; then
  PRELOAD_SRC="${REPO_ROOT}/probes/tls-inspection/openssl_keylog_preload.c"
  if command -v cc >/dev/null 2>&1 && [[ -f "${PRELOAD_SRC}" ]]; then
    cc -shared -fPIC -O2 -Wall -Wextra -Werror \
      -o "${WORKDIR}/openssl_keylog_preload.so" "${PRELOAD_SRC}" -ldl
    CURL_ENV+=(LD_PRELOAD="${WORKDIR}/openssl_keylog_preload.so")
    KEYLOG_MODE="LD_PRELOAD openssl_keylog_preload.so"
  else
    KEYLOG_MODE="unavailable (curl lacks SSLKEYLOGFILE and cc not found)"
  fi
fi
: > "${KEYLOG_FILE}"

run_curl() {
  env "${CURL_ENV[@]}" curl --noproxy '' -sS -m 15 "$@"
}

echo "=== Environment ==="
curl --version | head -n 2
echo "keylog_mode: ${KEYLOG_MODE}"

echo
echo "=== 1. OpenAI Responses API (https://api.openai.com/v1/responses) ==="
run_curl -i -X POST https://api.openai.com/v1/responses \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5","input":"hi"}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|www-authenticate:|alt-svc:|openai-version:|server:|    "(message|type)":)'

echo
echo "=== 2. Anthropic Messages API (https://api.anthropic.com/v1/messages) ==="
echo "--- 2a. No auth header ---"
run_curl -i -X POST https://api.anthropic.com/v1/messages \
  -H "Content-Type: application/json" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|server:|\{)'

echo "--- 2b. Authorization: Bearer dummy ---"
run_curl -i -X POST https://api.anthropic.com/v1/messages \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer dummy" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|\{)'

echo "--- 2c. x-api-key: dummy (without anthropic-version) ---"
run_curl -i -X POST https://api.anthropic.com/v1/messages \
  -H "Content-Type: application/json" \
  -H "x-api-key: dummy" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|\{)'

echo "--- 2d. x-api-key: dummy + anthropic-version: 2023-06-01 ---"
run_curl -i -X POST https://api.anthropic.com/v1/messages \
  -H "Content-Type: application/json" \
  -H "x-api-key: dummy" \
  -H "anthropic-version: 2023-06-01" \
  -d '{"model":"claude-sonnet-4-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|\{)'

echo
echo "=== 3. Google Gemini Developer API vs Google Vertex AI ==="
echo "--- 3a. Gemini Developer API (no auth) ---"
run_curl -i -X POST "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"parts":[{"text":"hi"}]}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|content-type:|server:|.*"status"|.*"reason"|.*"detail")'

echo "--- 3b. Gemini Developer API (x-goog-api-key: dummy) ---"
run_curl -i -X POST "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: dummy" \
  -d '{"contents":[{"parts":[{"text":"hi"}]}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|content-type:|.*"status"|.*"reason"|.*"detail")'

echo "--- 3c. Google Vertex AI (no auth) ---"
run_curl -i -X POST "https://us-central1-aiplatform.googleapis.com/v1/projects/test/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent" \
  -H "Content-Type: application/json" \
  -d '{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|www-authenticate:|.*"status"|.*"reason"|.*"message")'

echo "--- 3d. Google Vertex AI (x-goog-api-key: dummy -> explicitly rejected) ---"
run_curl -i -X POST "https://us-central1-aiplatform.googleapis.com/v1/projects/test/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent" \
  -H "Content-Type: application/json" \
  -H "x-goog-api-key: dummy" \
  -d '{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}' \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|www-authenticate:|.*"status"|.*"message")'

echo
echo "=== 4. AWS Bedrock Runtime (bedrock-runtime.us-east-1.amazonaws.com) ==="
BEDROCK_URL="https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-sonnet-4/converse-stream"
BEDROCK_BODY='{"messages":[{"role":"user","content":[{"text":"hi"}]}]}'

echo "--- 4a. No auth header ---"
run_curl -i -X POST "${BEDROCK_URL}" \
  -H "Content-Type: application/json" \
  -d "${BEDROCK_BODY}" \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|x-amzn-errortype:|\{)'

echo "--- 4b. Authorization: Bearer dummy ---"
run_curl -i -X POST "${BEDROCK_URL}" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer dummy" \
  -d "${BEDROCK_BODY}" \
  | tr -d '\r' \
  | grep -iE '^(HTTP/|x-amzn-errortype:|\{)'

if curl --help all 2>/dev/null | grep -q -- '--aws-sigv4'; then
  BODY_SHA256="$(printf '%s' "${BEDROCK_BODY}" | sha256sum | awk '{print $1}')"
  # AWS documentation example dummy credentials (never valid in IAM).
  AWS_EXAMPLE_USER="AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

  echo "--- 4c. Real curl --aws-sigv4 (service=bedrock, AWS doc example key) ---"
  run_curl -v -X POST "${BEDROCK_URL}" \
    --aws-sigv4 "aws:amz:us-east-1:bedrock" \
    --user "${AWS_EXAMPLE_USER}" \
    -H "Content-Type: application/json" \
    -H "X-Amz-Content-Sha256: ${BODY_SHA256}" \
    -d "${BEDROCK_BODY}" 2>&1 \
    | tr -d '\r' \
    | grep -v '^\{ \[.*bytes data\]' \
    | grep -iE '^(> POST |> Host:|> Authorization:|> X-Amz-|< HTTP/|< x-amzn-errortype:|\{)'

  echo "--- 4d. Real curl --aws-sigv4 signed for wrong service (service=s3) ---"
  run_curl -i -X POST "${BEDROCK_URL}" \
    --aws-sigv4 "aws:amz:us-east-1:s3" \
    --user "${AWS_EXAMPLE_USER}" \
    -H "Content-Type: application/json" \
    -H "X-Amz-Content-Sha256: ${BODY_SHA256}" \
    -d "${BEDROCK_BODY}" \
    | tr -d '\r' \
    | grep -iE '^(HTTP/|x-amzn-errortype:|\{)'
else
  echo "curl --aws-sigv4 not supported by $(curl --version | head -n 1); upgrade to curl >= 7.75.0"
fi

echo
echo "=== 5. Captured TLS 1.3 NSS Key Log summary ==="
if [[ -s "${KEYLOG_FILE}" ]]; then
  echo "keylog_lines=$(wc -l < "${KEYLOG_FILE}")"
  awk '{counts[$1]++} END {for (k in counts) printf "  %s: %d\n", k, counts[k]}' "${KEYLOG_FILE}" | sort
  if [[ "${KEEP_KEYLOG}" -eq 1 ]]; then
    echo "saved_keylog: ${KEYLOG_FILE}"
  fi
else
  echo "keylog_lines=0"
fi
