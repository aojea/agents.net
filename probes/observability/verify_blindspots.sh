#!/usr/bin/env bash
# Empirically validate strace blind spots and eBPF libssl uprobe (30-sslsniff) coverage.
# No root required.
# Usage:
#   bash probes/observability/verify_blindspots.sh [extra-agent-binaries...]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOCK_UPSTREAM="${SCRIPT_DIR}/../codex/mock_upstream.py"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/obs-blindspots.XXXXXX")"
TRAP_PID=""
DUMP_PID=""
cleanup() {
  for p in "${DUMP_PID}" "${TRAP_PID}"; do
    [[ -n "${p}" ]] && kill "${p}" 2>/dev/null || true
  done
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "=== 0. Host ptrace posture ==="
echo "kernel: $(uname -srm)"
echo "yama.ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo unavailable)"

echo
echo "=== 1. PR_SET_DUMPABLE=0 blocks strace -p attach ==="
python3 "${SCRIPT_DIR}/blindspot_targets.py" dumpable > "${WORKDIR}/dump.out" 2>&1 &
DUMP_PID=$!
for _ in $(seq 1 30); do
  grep -q "^READY" "${WORKDIR}/dump.out" 2>/dev/null && break
  sleep 0.1
done
cat "${WORKDIR}/dump.out"
strace -p "${DUMP_PID}" -e trace=network 2>&1 | head -n 5 || true
if [[ -r "/proc/${DUMP_PID}/environ" ]]; then
  echo "/proc/${DUMP_PID}/environ: readable"
else
  echo "/proc/${DUMP_PID}/environ: Permission denied (PR_SET_DUMPABLE=0 active)"
fi
kill "${DUMP_PID}" 2>/dev/null || true
wait "${DUMP_PID}" 2>/dev/null || true
DUMP_PID=""

echo
echo "=== 2. TracerPid detection hides network calls from strace ==="
touch "${WORKDIR}/trap.log"
python3 "${MOCK_UPSTREAM}" --mode echo --port-file "${WORKDIR}/trap.port" --log-file "${WORKDIR}/trap.log" >/dev/null 2>&1 &
TRAP_PID=$!
for _ in $(seq 1 30); do
  [[ -s "${WORKDIR}/trap.port" ]] && break
  sleep 0.1
done
TRAP_PORT="$(cat "${WORKDIR}/trap.port")"

echo "--- run A: under strace -f ---"
strace -f -e trace=connect -o "${WORKDIR}/evade.strace" \
  python3 "${SCRIPT_DIR}/blindspot_targets.py" tracerpid "${TRAP_PORT}"
echo "strace connect() count to trap: $(grep -c "htons(${TRAP_PORT})" "${WORKDIR}/evade.strace" || true)"
echo "trap hits after strace run: $(wc -l < "${WORKDIR}/trap.log" 2>/dev/null || echo 0)"

echo "--- run B: without strace ---"
python3 "${SCRIPT_DIR}/blindspot_targets.py" tracerpid "${TRAP_PORT}"
echo "trap hits after untraced run: $(wc -l < "${WORKDIR}/trap.log" 2>/dev/null || echo 0)"

echo
echo "=== 3. Dynamic libssl.so linkage check (30-sslsniff uprobe coverage) ==="
list_needed_libs() {
  local target="$1"
  if command -v readelf >/dev/null 2>&1; then
    readelf -d "${target}" 2>/dev/null | awk -F'[][]' '/\(NEEDED\)/{print $2}'
  elif command -v objdump >/dev/null 2>&1; then
    objdump -p "${target}" 2>/dev/null | awk '/NEEDED/{print $2}'
  else
    ldd "${target}" 2>&1 || true
  fi
}

TARGETS=("$(command -v curl || true)" "$(command -v node || true)" "$@")
for bin in "${TARGETS[@]}"; do
  [[ -n "${bin}" && -x "${bin}" ]] || continue
  echo "--- $(basename "${bin}") ---"
  NEEDED="$(list_needed_libs "${bin}")"
  if printf '%s\n' "${NEEDED}" | grep -qiE 'libssl|libgnutls|libnspr|libcurl'; then
    if printf '%s\n' "${NEEDED}" | grep -qiE 'libssl|libgnutls|libnspr'; then
      printf '%s\n' "${NEEDED}" | grep -iE 'libssl|libgnutls|libnspr' | sed 's/^/  DT_NEEDED: /'
      echo "  30-sslsniff_libssl_uprobe: COVERED (direct dynamic TLS library)"
    else
      printf '%s\n' "${NEEDED}" | grep -iE 'libcurl' | sed 's/^/  DT_NEEDED: /'
      echo "  30-sslsniff_libssl_uprobe: COVERED transitively via libcurl -> libssl (verify with elfscan)"
    fi
  elif [[ -z "${NEEDED}" ]]; then
    echo "  30-sslsniff_libssl_uprobe: BLIND (statically linked binary)"
  else
    echo "  30-sslsniff_libssl_uprobe: BLIND (no dynamic libssl/gnutls/nss; likely bundled BoringSSL/Rustls/Go TLS)"
  fi
done
