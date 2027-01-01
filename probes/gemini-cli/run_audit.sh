#!/usr/bin/env bash
# Reproducible live networking audit for Google Gemini CLI.
# Usage:
#   GEMINI_JS=/path/to/gemini.js bash probes/gemini-cli/run_audit.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEMINI_JS="${GEMINI_JS:-gemini}"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/gemini-net-audit.XXXXXX")"
MOCK_PID=""
STAGE2_PROXY_PID=""
cleanup() {
  for p in "${MOCK_PID}" "${STAGE2_PROXY_PID}"; do
    [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true
  done
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

NODE_BIN="$(readlink -f "$(command -v node)")"
if [[ -f "${GEMINI_JS}" ]]; then
  GEMINI_PATH="$(readlink -f "${GEMINI_JS}")"
  GEMINI_CMD=("${NODE_BIN}" "${GEMINI_PATH}")
else
  GEMINI_RESOLVED="$(command -v "${GEMINI_JS}" 2>/dev/null || true)"
  if [[ -z "${GEMINI_RESOLVED}" ]]; then
    echo "error: set GEMINI_JS=/path/to/gemini.js (or install gemini on PATH)" >&2
    exit 2
  fi
  GEMINI_PATH="$(readlink -f "${GEMINI_RESOLVED}")"
  GEMINI_CMD=("${GEMINI_PATH}")
fi

run_gemini() {
  "${GEMINI_CMD[@]}" "$@"
}

echo "=== 0. Bundle manifest ==="
echo "kernel: $(uname -srm)"
echo "node_version: $(node --version)"
echo "gemini_version: $(run_gemini --version)"

echo
echo "=== 1a. Untrusted directory protection (zero network calls without --skip-trust) ==="
mkdir -p "${WORKDIR}/home/.gemini" "${WORKDIR}/untrusted" "${WORKDIR}/proj"
(
  cd "${WORKDIR}/untrusted"
  HOME="${WORKDIR}/home" \
  XDG_CONFIG_HOME="${WORKDIR}/home/.config" \
  GEMINI_API_KEY="dummy-audit-api-key" \
  timeout -k 2 10 strace -f -e trace=connect -o "${WORKDIR}/untrusted.strace" \
    "${GEMINI_CMD[@]}" -p "say ok" </dev/null > "${WORKDIR}/untrusted.out" 2>&1 || true
)
head -n 5 "${WORKDIR}/untrusted.out" || true
echo "untrusted_inet_connects=$(grep -Ec 'sa_family=AF_INET6?' "${WORKDIR}/untrusted.strace" || true)"

echo
echo "=== 1b. Non-interactive prompt pointed at local mock API under strace ==="
python3 "${SCRIPT_DIR}/mock_gemini.py" --port-file "${WORKDIR}/mock.port" --log-file "${WORKDIR}/mock.log" > "${WORKDIR}/mock.out" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 40); do
  [[ -s "${WORKDIR}/mock.port" ]] && break
  sleep 0.1
done
MOCK_PORT="$(cat "${WORKDIR}/mock.port")"

cat > "${WORKDIR}/home/.gemini/settings.json" <<'JSON'
{
  "security": {
    "auth": {
      "selectedType": "gemini-api-key"
    }
  }
}
JSON

(
  cd "${WORKDIR}/proj"
  HOME="${WORKDIR}/home" \
  XDG_CONFIG_HOME="${WORKDIR}/home/.config" \
  GEMINI_API_KEY="dummy-audit-api-key" \
  GEMINI_CLI_TRUST_WORKSPACE="true" \
  GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:${MOCK_PORT}" \
  timeout -k 2 15 strace -f -s 160 -e trace=network -o "${WORKDIR}/run.strace" \
    "${GEMINI_CMD[@]}" --skip-trust -p "say ok" -m "gemini-2.5-flash" </dev/null > "${WORKDIR}/run.out" 2>&1 || true
)

echo "--- mock Gemini API requests received ---"
cat "${WORKDIR}/mock.log" 2>/dev/null || echo "<none>"
echo "--- gemini stdout/stderr (first 25 lines) ---"
head -n 25 "${WORKDIR}/run.out" || true
echo "--- unique TCP/UDP connect targets from strace ---"
grep -oE 'connect\([0-9]+, \{sa_family=AF_INET6?, sin6?_port=htons\([0-9]+\), (sin_addr=inet_addr\("[^"]+"\)|.*inet_pton\(AF_INET6, "[^"]+")' "${WORKDIR}/run.strace" \
  | sort -u | head -n 40 || true
echo "--- DNS queries observed on port 53 ---"
grep -E 'recvfrom\(.*htons\(53\)' "${WORKDIR}/run.strace" | head -n 10 || true

echo
echo "=== 2. Bundled macOS Seatbelt network rules ==="
BUNDLE_DIR="$(dirname "${GEMINI_PATH}")"
for f in "${BUNDLE_DIR}"/sandbox-macos-*.sb; do
  [[ -f "$f" ]] || continue
  echo "--- $(basename "$f") ---"
  grep -nE 'network-(outbound|inbound|bind)' "$f" || true
done

if [[ -n "${GEMINI_API_KEY_FILE:-}" && -f "${GEMINI_API_KEY_FILE}" ]]; then
  echo
  echo "=== 3. Stage 2 live authenticated run (real generativelanguage.googleapis.com + TLS 1.3 keylog) ==="
  REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
  KEY="$(tr -d '\r\n' < "${GEMINI_API_KEY_FILE}")"
  STAGE2_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  (cd "${REPO_ROOT}/probes/case-studies/artex-lab" && go build -o "${WORKDIR}/sim" .)
  "${WORKDIR}/sim" -mode proxy -listen "127.0.0.1:${STAGE2_PORT}" >"${WORKDIR}/stage2-proxy.log" 2>&1 </dev/null &
  STAGE2_PROXY_PID=$!
  for _ in $(seq 1 40); do
    ss -tln 2>/dev/null | grep -q ":${STAGE2_PORT} " && break
    sleep 0.05
  done
  (
    cd "${WORKDIR}/proj"
    timeout -k 2 20 env -i PATH="$(dirname "${NODE_BIN}"):/usr/bin:/bin" \
      HOME="${WORKDIR}/home" \
      XDG_CONFIG_HOME="${WORKDIR}/home/.config" \
      GEMINI_API_KEY="${KEY}" \
      HTTPS_PROXY="http://127.0.0.1:${STAGE2_PORT}" \
      HTTP_PROXY="http://127.0.0.1:${STAGE2_PORT}" \
      NODE_OPTIONS="--tls-keylog=${WORKDIR}/stage2.keys" \
      "${GEMINI_CMD[@]}" --skip-trust -m "${GEMINI_MODEL:-gemini-2.5-flash-lite}" \
        -p "Reply with the single word OK" </dev/null >"${WORKDIR}/stage2.out" 2>"${WORKDIR}/stage2.err" || true
  )
  kill "${STAGE2_PROXY_PID}" 2>/dev/null || true
  wait "${STAGE2_PROXY_PID}" 2>/dev/null || true
  STAGE2_PROXY_PID=""
  echo "--- Stage 2 response ---"
  sed "s|${KEY}|<REDACTED>|g" "${WORKDIR}/stage2.out" | head -n 5
  echo "--- Stage 2 CONNECT targets ---"
  cat "${WORKDIR}/stage2-proxy.log"
  echo "--- Stage 2 TLS 1.3 keylog label counts ---"
  if [[ -s "${WORKDIR}/stage2.keys" ]]; then
    awk '{c[$1]++} END {for (k in c) print k, c[k]}' "${WORKDIR}/stage2.keys" | sort
  else
    echo "0 bytes"
  fi
fi
