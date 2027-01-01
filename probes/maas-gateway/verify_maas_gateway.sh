#!/usr/bin/env bash
# Empirically validate:
#   1. AWS SigV4 request signing breaks (403 SignatureDoesNotMatch) when a naive proxy mutates
#      Host or body bytes, and succeeds when an L7 gateway re-signs out of process.
#   2. A virtual-origin LLM gateway enforces workload/model authorization, strips Flow 3
#      provider-side tools (web_search, web_fetch, url_context), and translates provider-native
#      auth headers (x-api-key, x-goog-api-key, AWS SigV4) with zero TLS MITM.
# No root required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/maas-gateway.XXXXXX")"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "${p}" 2>/dev/null || true
  done
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

wait_port() {
  local pf="$1"
  for _ in $(seq 1 40); do
    [[ -s "${pf}" ]] && cat "${pf}" && return 0
    sleep 0.1
  done
  echo "timed out waiting for ${pf}" >&2
  return 1
}

python3 "${SCRIPT_DIR}/gateway_demo.py" --mode bedrock-mock --port-file "${WORKDIR}/bedrock.port" &
PIDS+=($!)
python3 "${SCRIPT_DIR}/gateway_demo.py" --mode maas-echo --port-file "${WORKDIR}/maas.port" &
PIDS+=($!)
BEDROCK_PORT="$(wait_port "${WORKDIR}/bedrock.port")"
MAAS_PORT="$(wait_port "${WORKDIR}/maas.port")"

python3 "${SCRIPT_DIR}/gateway_demo.py" --mode naive-proxy \
  --bedrock-host "127.0.0.1:${BEDROCK_PORT}" --port-file "${WORKDIR}/naive.port" &
PIDS+=($!)
NAIVE_PORT="$(wait_port "${WORKDIR}/naive.port")"

touch "${WORKDIR}/gw.log"
python3 "${SCRIPT_DIR}/gateway_demo.py" --mode llm-gateway \
  --maas-host "127.0.0.1:${MAAS_PORT}" \
  --bedrock-host "127.0.0.1:${BEDROCK_PORT}" \
  --port-file "${WORKDIR}/gw.port" \
  --log-file "${WORKDIR}/gw.log" &
PIDS+=($!)
GW_PORT="$(wait_port "${WORKDIR}/gw.port")"

echo "=== 1. AWS SigV4 direct vs naive modifying proxy ==="
echo -n "direct_sigv4: "
python3 "${SCRIPT_DIR}/gateway_demo.py" --mode sign-request \
  --target-url "http://127.0.0.1:${BEDROCK_PORT}" \
  --sign-host "127.0.0.1:${BEDROCK_PORT}"

echo -n "naive_proxy_sigv4: "
python3 "${SCRIPT_DIR}/gateway_demo.py" --mode sign-request \
  --target-url "http://127.0.0.1:${NAIVE_PORT}" \
  --sign-host "127.0.0.1:${NAIVE_PORT}"

echo
echo "=== 2. Virtual-origin LLM gateway: AuthZ + Flow 3 strip + provider-native auth ==="
echo -n "unauthorized_model: "
curl --noproxy '*' -sS -X POST \
  -H "X-Workload-Identity: spiffe://corp/ns/ci/sa/review-bot" \
  -H "Authorization: Bearer dummy-sandbox-token" \
  -d '{"model":"gpt-5-pro","tools":[]}' \
  "http://127.0.0.1:${GW_PORT}/anthropic/v1/messages"

echo -n "anthropic_virtual_origin: "
curl --noproxy '*' -sS -X POST \
  -H "X-Workload-Identity: spiffe://corp/ns/ci/sa/review-bot" \
  -H "Authorization: Bearer dummy-sandbox-token" \
  -d '{"model":"claude-sonnet-4","tools":[{"type":"web_fetch"},{"type":"function","name":"git_diff"}]}' \
  "http://127.0.0.1:${GW_PORT}/anthropic/v1/messages"

echo -n "gemini_virtual_origin: "
curl --noproxy '*' -sS -X POST \
  -H "X-Workload-Identity: spiffe://corp/ns/ci/sa/review-bot" \
  -H "Authorization: Bearer dummy-sandbox-token" \
  -d '{"model":"gemini-2.5-flash","tools":[{"google_search":{}},{"url_context":{}},{"function_declarations":[{"name":"read_file"}]}]}' \
  "http://127.0.0.1:${GW_PORT}/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent"

echo -n "bedrock_gateway_resigned: "
curl --noproxy '*' -sS -X POST \
  -H "X-Workload-Identity: spiffe://corp/ns/ci/sa/review-bot" \
  -H "Authorization: Bearer dummy-sandbox-token" \
  -d '{"model":"anthropic.claude-sonnet-4","messages":[{"role":"user","content":"say ok"}]}' \
  "http://127.0.0.1:${GW_PORT}/bedrock/model/anthropic.claude-sonnet-4/converse-stream"

echo
echo "=== 3. Gateway audit log ==="
cat "${WORKDIR}/gw.log"
