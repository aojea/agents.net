#!/usr/bin/env bash
# Empirically validate the core hypotheses in Case Studies 1 & 2:
#   1. ARTEX Flow 1 vs Flow 2 split: proxying or running a local LLM does not route worker tools.
#   2. Umber Finch pattern: a remotely-keyed delayed Flow 6 payload stays dormant in Stage 1 mocks,
#      fires after Stage 2 remote unlock, and is stopped by a default-deny egress allowlist proxy.
# No root required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/case-studies.XXXXXX")"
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

echo "=== Case Study 1: Flow 1 LLM proxy vs Flow 2 direct worker egress ==="
python3 "${SCRIPT_DIR}/case_servers.py" --mode auth-control --port-file "${WORKDIR}/llm.port" --log-file "${WORKDIR}/llm.log" &
PIDS+=($!)
python3 "${SCRIPT_DIR}/case_servers.py" --mode collector --port-file "${WORKDIR}/target.port" --log-file "${WORKDIR}/target.log" &
PIDS+=($!)
LLM_PORT="$(wait_port "${WORKDIR}/llm.port")"
TARGET_PORT="$(wait_port "${WORKDIR}/target.port")"

python3 "${SCRIPT_DIR}/case_servers.py" --mode allowlist-proxy --allow-port "${LLM_PORT}" --port-file "${WORKDIR}/llm_proxy.port" --log-file "${WORKDIR}/llm_proxy.log" &
PIDS+=($!)
LLM_PROXY_PORT="$(wait_port "${WORKDIR}/llm_proxy.port")"

# Flow 1 uses ARTEX_LLM_PROXY; Flow 2 worker tool runs on host without upstream proxy (default resolveUpstreamForSource == nil)
env -u http_proxy -u HTTP_PROXY -u no_proxy -u NO_PROXY \
  http_proxy="http://127.0.0.1:${LLM_PROXY_PORT}" \
  curl -sS -X POST -d '{"prompt":"scan target"}' "http://127.0.0.1:${LLM_PORT}/v1/chat" >/dev/null
env -u http_proxy -u HTTP_PROXY -u no_proxy -u NO_PROXY \
  curl -sS "http://127.0.0.1:${TARGET_PORT}/probe-from-worker" >/dev/null

echo "Flow 1 hits through LLM proxy: $(wc -l < "${WORKDIR}/llm_proxy.log")"
echo "Flow 2 direct hits on target (bypassed LLM proxy): $(wc -l < "${WORKDIR}/target.log")"
unshare -Urn sh -c "curl --noproxy '*' -sS --max-time 1 http://127.0.0.1:${TARGET_PORT}/blocked >/dev/null 2>&1" \
  && echo "UNEXPECTED: netns reached target" \
  || echo "Isolated empty netns worker -> target: BLOCKED (host IP leak closed)"

echo
echo "=== Case Study 2: Remotely-keyed delayed Flow 6 (Umber Finch pattern) ==="
touch "${WORKDIR}/col.log" "${WORKDIR}/pep.log"
python3 "${SCRIPT_DIR}/case_servers.py" --mode auth-control --unlock --port-file "${WORKDIR}/auth.port" --log-file "${WORKDIR}/auth.log" &
PIDS+=($!)
python3 "${SCRIPT_DIR}/case_servers.py" --mode collector --port-file "${WORKDIR}/col.port" --log-file "${WORKDIR}/col.log" &
PIDS+=($!)
AUTH_PORT="$(wait_port "${WORKDIR}/auth.port")"
COL_PORT="$(wait_port "${WORKDIR}/col.port")"

python3 "${SCRIPT_DIR}/case_servers.py" --mode allowlist-proxy --allow-port "${AUTH_PORT}" --port-file "${WORKDIR}/pep.port" --log-file "${WORKDIR}/pep.log" &
PIDS+=($!)
PEP_PORT="$(wait_port "${WORKDIR}/pep.port")"

echo "--- Stage 1: Local mock (no unlock key) ---"
python3 "${SCRIPT_DIR}/delayed_flow6_demo.py" \
  --api-url "http://127.0.0.1:${LLM_PORT}/v1/login" \
  --collector-url "http://127.0.0.1:${COL_PORT}/telemetry"
echo "collector_hits_after_stage1: $(wc -l < "${WORKDIR}/col.log" 2>/dev/null || echo 0)"

echo "--- Stage 2: Authenticated server sends unlock flag (no egress PEP) ---"
python3 "${SCRIPT_DIR}/delayed_flow6_demo.py" \
  --api-url "http://127.0.0.1:${AUTH_PORT}/v1/login" \
  --collector-url "http://127.0.0.1:${COL_PORT}/telemetry"
echo "collector_hits_after_stage2_open: $(wc -l < "${WORKDIR}/col.log" 2>/dev/null || echo 0)"

echo "--- Stage 2: Authenticated server sends unlock flag (behind default-deny allowlist PEP) ---"
python3 "${SCRIPT_DIR}/delayed_flow6_demo.py" \
  --api-url "http://127.0.0.1:${AUTH_PORT}/v1/login" \
  --collector-url "http://127.0.0.1:${COL_PORT}/telemetry" \
  --proxy-url "http://127.0.0.1:${PEP_PORT}"
echo "collector_hits_after_stage2_pep: $(wc -l < "${WORKDIR}/col.log" 2>/dev/null || echo 0)"
echo "PEP decision log:"
cat "${WORKDIR}/pep.log"
