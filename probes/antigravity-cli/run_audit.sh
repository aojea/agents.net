#!/usr/bin/env bash
# Black-box Stage 1 network audit of the public Antigravity CLI (`agy`) binary.
# Runs entirely in an isolated temporary HOME and workdir (never reads ~/.gemini).
# No root required.
#
# Usage:
#   AGY_BIN=/path/to/agy bash probes/antigravity-cli/run_audit.sh
set -euo pipefail

AGY_BIN="${AGY_BIN:-$(command -v agy 2>/dev/null || true)}"
if [[ -z "${AGY_BIN}" || ! -x "${AGY_BIN}" ]]; then
  echo "error: set AGY_BIN=/path/to/agy (public installer: https://antigravity.google/cli/install.sh)" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/agy-audit.XXXXXX")"
mkdir -p "${WORKDIR}/home" "${WORKDIR}/work"
PROXY_PID=""
cleanup() {
  [[ -n "${PROXY_PID}" ]] && kill "${PROXY_PID}" 2>/dev/null || true
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "=== 1. Binary version, ELF/TLS classification (elfscan) ==="
env -i PATH=/usr/bin:/bin HOME="${WORKDIR}/home" "${AGY_BIN}" --version
(cd "${REPO_ROOT}/probes/tls-inspection/elfscan" && go run . "${AGY_BIN}")

echo
echo "=== 2. Cold unauthenticated startup through local CONNECT proxy + SSLKEYLOGFILE ==="
(cd "${REPO_ROOT}/probes/case-studies/artex-lab" && go build -o "${WORKDIR}/sim" .)
"${WORKDIR}/sim" -mode proxy -listen 127.0.0.1:18899 >"${WORKDIR}/proxy.log" 2>&1 &
PROXY_PID=$!
sleep 0.4

(cd "${WORKDIR}/work" && timeout 10 strace -f -e trace=network,execve -s 160 -o "${WORKDIR}/proxy.strace" \
  env -i PATH=/usr/bin:/bin \
    HOME="${WORKDIR}/home" \
    XDG_CONFIG_HOME="${WORKDIR}/home/.config" \
    XDG_CACHE_HOME="${WORKDIR}/home/.cache" \
    HTTPS_PROXY="http://127.0.0.1:18899" \
    HTTP_PROXY="http://127.0.0.1:18899" \
    SSLKEYLOGFILE="${WORKDIR}/agy.keys" \
    "${AGY_BIN}" --no-server -p "say ok" >"${WORKDIR}/out.txt" 2>"${WORKDIR}/err.txt" || true)
sleep 0.6
kill "${PROXY_PID}" 2>/dev/null || true
PROXY_PID=""

echo "--- agy stderr ---"
head -n 5 "${WORKDIR}/err.txt"
echo "--- local CONNECT proxy log (exact outbound hostnames before login) ---"
cat "${WORKDIR}/proxy.log"
echo "--- direct non-proxy TCP/443 connects during HTTPS_PROXY run ---"
DIRECT_443=$(grep -c 'sin_port=htons(443)' "${WORKDIR}/proxy.strace" || true)
echo "direct_443_connects=${DIRECT_443}"
echo "--- background updater child execve ---"
grep 'bg-updater' "${WORKDIR}/proxy.strace" | head -n 2 || true
echo "--- SSLKEYLOGFILE bytes written ---"
if [[ -s "${WORKDIR}/agy.keys" ]]; then
  wc -c < "${WORKDIR}/agy.keys"
else
  echo "0 (SSLKEYLOGFILE ignored)"
fi

echo
echo "=== 3. Empty network namespace (unshare -Urn) and --hub bind address ==="
(cd "${WORKDIR}/work" && timeout 4 unshare -Urn strace -f -e trace=bind,listen -s 120 -o "${WORKDIR}/hub.strace" \
  env -i PATH=/usr/bin:/bin HOME="${WORKDIR}/home" \
    "${AGY_BIN}" --hub --hub-port 4400 >/dev/null 2>&1 || true)
grep -E 'bind\(.*htons\(4400\)|listen\(' "${WORKDIR}/hub.strace" | head -n 6 || true
