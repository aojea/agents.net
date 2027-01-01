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
AGY_BIN="$(readlink -f "${AGY_BIN}")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/agy-audit.XXXXXX")"
mkdir -p "${WORKDIR}/home" "${WORKDIR}/home-noupd" "${WORKDIR}/work"
PROXY_PID=""
cleanup() {
  if [[ -n "${PROXY_PID}" ]]; then
    kill "${PROXY_PID}" 2>/dev/null || true
    wait "${PROXY_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

pick_free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_listen() {
  local port="$1"
  for _ in $(seq 1 40); do
    ss -tln 2>/dev/null | grep -q ":${port} " && return 0
    sleep 0.05
  done
  echo "error: local proxy failed to listen on 127.0.0.1:${port}" >&2
  return 1
}

echo "=== 1. Binary version, ELF/TLS classification (elfscan) ==="
env -i PATH=/usr/bin:/bin HOME="${WORKDIR}/home" "${AGY_BIN}" --version
(cd "${REPO_ROOT}/probes/tls-inspection/elfscan" && go run . "${AGY_BIN}")

echo
echo "=== 2. Cold unauthenticated startup through local CONNECT proxy + SSLKEYLOGFILE ==="
(cd "${REPO_ROOT}/probes/case-studies/artex-lab" && go build -o "${WORKDIR}/sim" .)
PROXY_PORT="$(pick_free_port)"
"${WORKDIR}/sim" -mode proxy -listen "127.0.0.1:${PROXY_PORT}" >"${WORKDIR}/proxy.log" 2>&1 &
PROXY_PID=$!
wait_listen "${PROXY_PORT}"

(cd "${WORKDIR}/work" && timeout 10 strace -f -e trace=network,execve -s 160 -o "${WORKDIR}/proxy.strace" \
  env -i PATH=/usr/bin:/bin \
    HOME="${WORKDIR}/home" \
    XDG_CONFIG_HOME="${WORKDIR}/home/.config" \
    XDG_CACHE_HOME="${WORKDIR}/home/.cache" \
    HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}" \
    HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}" \
    SSLKEYLOGFILE="${WORKDIR}/agy.keys" \
    "${AGY_BIN}" --no-server -p "say ok" >"${WORKDIR}/out.txt" 2>"${WORKDIR}/err.txt" || true)
sleep 0.6
kill "${PROXY_PID}" 2>/dev/null || true
wait "${PROXY_PID}" 2>/dev/null || true
PROXY_PID=""

echo "--- agy stderr ---"
head -n 5 "${WORKDIR}/err.txt"
echo "--- local CONNECT proxy log (outbound hostnames before login) ---"
cat "${WORKDIR}/proxy.log"
echo "--- direct non-proxy TCP/443 connects during HTTPS_PROXY run (IPv4 + IPv6) ---"
DIRECT_443=$(grep -Ec 'sin6?_port=htons\(443\)' "${WORKDIR}/proxy.strace" || true)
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
echo "=== 2b. Cold startup with AGY_CLI_DISABLE_AUTO_UPDATE=true ==="
NOUPD_PORT="$(pick_free_port)"
"${WORKDIR}/sim" -mode proxy -listen "127.0.0.1:${NOUPD_PORT}" >"${WORKDIR}/noupd-proxy.log" 2>&1 &
PROXY_PID=$!
wait_listen "${NOUPD_PORT}"
(cd "${WORKDIR}/work" && timeout 10 \
  env -i PATH=/usr/bin:/bin \
    HOME="${WORKDIR}/home-noupd" \
    XDG_CONFIG_HOME="${WORKDIR}/home-noupd/.config" \
    XDG_CACHE_HOME="${WORKDIR}/home-noupd/.cache" \
    AGY_CLI_DISABLE_AUTO_UPDATE=true \
    HTTPS_PROXY="http://127.0.0.1:${NOUPD_PORT}" \
    HTTP_PROXY="http://127.0.0.1:${NOUPD_PORT}" \
    "${AGY_BIN}" --no-server -p "say ok" >/dev/null 2>&1 || true)
sleep 0.6
kill "${PROXY_PID}" 2>/dev/null || true
wait "${PROXY_PID}" 2>/dev/null || true
PROXY_PID=""
echo "auto_updater_connects=$(grep -c 'auto-updater' "${WORKDIR}/noupd-proxy.log" || true)"
cat "${WORKDIR}/noupd-proxy.log"

echo
echo "=== 3. Empty network namespace (unshare -Urn) and --hub bind address ==="
(cd "${WORKDIR}/work" && timeout -k 2 4 unshare -Urn strace -f -e trace=bind,listen -s 120 -o "${WORKDIR}/hub.strace" \
  env -i PATH=/usr/bin:/bin HOME="${WORKDIR}/home" \
    "${AGY_BIN}" --hub --hub-port 4400 </dev/null >/dev/null 2>&1 || true)
grep -E 'bind\(.*htons\(4400\)|listen\(' "${WORKDIR}/hub.strace" | head -n 6 || true

if [[ -n "${GEMINI_API_KEY_FILE:-}" && -f "${GEMINI_API_KEY_FILE}" ]]; then
  echo
  echo "=== 4. Stage 2 live authenticated run (modelProvider=gemini + GEMINI_API_KEY) ==="
  KEY="$(tr -d '\r\n' < "${GEMINI_API_KEY_FILE}")"
  MODEL="${AGY_MODEL:-gemini-api://gemini-2.5-flash-lite}"
  STAGE2_PORT="$(pick_free_port)"
  "${WORKDIR}/sim" -mode proxy -listen "127.0.0.1:${STAGE2_PORT}" >"${WORKDIR}/stage2-proxy.log" 2>&1 </dev/null &
  PROXY_PID=$!
  wait_listen "${STAGE2_PORT}"
  (cd "${WORKDIR}/work" && timeout -k 2 25 strace -f -e trace=network -s 160 -o "${WORKDIR}/stage2.strace" \
    env -i PATH=/usr/bin:/bin \
      HOME="${WORKDIR}/home" XDG_CONFIG_HOME="${WORKDIR}/home/.config" XDG_CACHE_HOME="${WORKDIR}/home/.cache" \
      GEMINI_API_KEY="${KEY}" \
      HTTPS_PROXY="http://127.0.0.1:${STAGE2_PORT}" HTTP_PROXY="http://127.0.0.1:${STAGE2_PORT}" \
      "${AGY_BIN}" --no-server --settings '{"modelProvider":"gemini"}' --model "${MODEL}" \
        -p "Reply with the single word OK" </dev/null >"${WORKDIR}/stage2.out" 2>"${WORKDIR}/stage2.err" || true)
  sleep 0.6
  kill "${PROXY_PID}" 2>/dev/null || true
  wait "${PROXY_PID}" 2>/dev/null || true
  PROXY_PID=""
  echo "--- Stage 2 stdout ---"
  sed "s|${KEY}|<REDACTED>|g" "${WORKDIR}/stage2.out" | head -n 5
  echo "--- Stage 2 CONNECT targets ---"
  cat "${WORKDIR}/stage2-proxy.log"
  echo "stage2_direct_443_connects=$(grep -Ec 'sin6?_port=htons\(443\)' "${WORKDIR}/stage2.strace" || true)"

  echo
  echo "=== 5. Stage 2 --sandbox full socket_probe.py and ambient secret check ==="
  cp "${REPO_ROOT}/probes/codex/socket_probe.py" "${WORKDIR}/work/socket_probe.py"
  TRAP_PORT="$(pick_free_port)"
  "${WORKDIR}/sim" -mode proxy -listen "127.0.0.1:${TRAP_PORT}" >"${WORKDIR}/trap.log" 2>&1 </dev/null &
  PROXY_PID=$!
  wait_listen "${TRAP_PORT}"
  echo "host_netns=$(readlink /proc/self/ns/net) host_trap=127.0.0.1:${TRAP_PORT}"
  (cd "${WORKDIR}/work" && timeout -k 2 45 \
    env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
      HOME="${WORKDIR}/home" XDG_CONFIG_HOME="${WORKDIR}/home/.config" XDG_CACHE_HOME="${WORKDIR}/home/.cache" \
      GEMINI_API_KEY="${KEY}" AUDIT_DUMMY_SECRET="audit-dummy-value-123" \
      "${AGY_BIN}" --sandbox --dangerously-skip-permissions --no-server \
        --settings '{"modelProvider":"gemini"}' --model "${MODEL}" \
        -p "Run exactly this shell command and print its complete raw stdout verbatim: \`python3 socket_probe.py ${TRAP_PORT}; test -n \"\$GEMINI_API_KEY\" && echo \"env GEMINI_API_KEY: PRESENT\" || echo \"env GEMINI_API_KEY: <absent>\"; ip -br addr | head -n 5; ss -tlnp 2>&1 | head -n 6\`" \
        </dev/null >"${WORKDIR}/sb.out" 2>"${WORKDIR}/sb.err" || true)
  kill "${PROXY_PID}" 2>/dev/null || true
  wait "${PROXY_PID}" 2>/dev/null || true
  PROXY_PID=""
  echo "--- sandboxed socket_probe.py output ---"
  sed "s|${KEY}|<REDACTED>|g" "${WORKDIR}/sb.out" | head -n 30
fi
