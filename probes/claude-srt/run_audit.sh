#!/usr/bin/env bash
# Reproducible live networking audit for @anthropic-ai/sandbox-runtime (srt).
# Usage:
#   SRT_BIN=/path/to/srt bash probes/claude-srt/run_audit.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOCKET_PROBE="${SCRIPT_DIR}/../codex/socket_probe.py"
MOCK_UPSTREAM="${SCRIPT_DIR}/../codex/mock_upstream.py"
SRT_BIN="${SRT_BIN:-srt}"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/srt-net-audit.XXXXXX")"
TRAP_PID=""
cleanup() {
  [[ -n "${TRAP_PID}" ]] && kill "${TRAP_PID}" 2>/dev/null || true
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "=== 0. Environment and binary manifest ==="
echo "kernel: $(uname -srm)"
echo "srt_bin: ${SRT_BIN}"
echo "srt_version: $("${SRT_BIN}" --version)"
echo "bwrap_version: $(bwrap --version 2>&1 || echo missing)"
echo "socat_version: $(socat -V 2>&1 | head -n 2 | tail -n 1 || echo missing)"
echo "host_netns: $(readlink /proc/self/ns/net)"

python3 "${MOCK_UPSTREAM}" --mode echo --port-file "${WORKDIR}/trap.port" --log-file "${WORKDIR}/trap.log" > "${WORKDIR}/trap.out" 2>&1 &
TRAP_PID=$!
for _ in $(seq 1 40); do
  [[ -s "${WORKDIR}/trap.port" ]] && break
  sleep 0.1
done
TRAP_PORT="$(cat "${WORKDIR}/trap.port")"
echo "host_loopback_trap: 127.0.0.1:${TRAP_PORT}"

echo
echo "=== 1. Default deny-all network (allowedDomains: []) ==="
cat > "${WORKDIR}/deny.json" <<'JSON'
{
  "network": {
    "allowedDomains": [],
    "deniedDomains": []
  },
  "filesystem": {
    "denyRead": [],
    "allowWrite": [],
    "denyWrite": []
  }
}
JSON

AUDIT_DUMMY_SECRET="super-secret-token-value" \
  "${SRT_BIN}" -s "${WORKDIR}/deny.json" -- python3 "${SOCKET_PROBE}" "${TRAP_PORT}" 2>&1 || true

echo "--- interfaces and proxy env inside srt ---"
"${SRT_BIN}" -s "${WORKDIR}/deny.json" -c 'ip -br addr 2>&1; echo "--- proxy env ---"; env | grep -iE "proxy|srt|claude" | sort || true; echo "--- listening sockets inside netns ---"; ss -tlnp 2>&1 || true' 2>&1 || true

echo
echo "=== 2. Domain allowlist vs denied domain, IMDS, and loopback via proxy ==="
cat > "${WORKDIR}/allowlist.json" <<'JSON'
{
  "network": {
    "allowedDomains": ["example.com"],
    "deniedDomains": ["blocked.example.com"]
  },
  "filesystem": {
    "denyRead": [],
    "allowWrite": [],
    "denyWrite": []
  }
}
JSON

echo "--- proxy request to denied domain (blocked.example.com) ---"
"${SRT_BIN}" -s "${WORKDIR}/allowlist.json" -c 'curl -sS -i --max-time 4 http://blocked.example.com/ 2>&1 | head -n 10' 2>&1 || true

echo "--- proxy request to cloud IMDS (169.254.169.254) ---"
"${SRT_BIN}" -s "${WORKDIR}/allowlist.json" -c 'curl -sS -i --max-time 4 http://169.254.169.254/latest/meta-data/ 2>&1 | head -n 10' 2>&1 || true

echo "--- proxy request to host loopback trap (127.0.0.1:${TRAP_PORT}) forced via -x HTTP_PROXY ---"
"${SRT_BIN}" -s "${WORKDIR}/allowlist.json" -c "curl -sS -i --max-time 4 --noproxy '' -x \"\$HTTP_PROXY\" http://127.0.0.1:${TRAP_PORT}/probe 2>&1 | head -n 10" 2>&1 || true

echo "--- direct bypass attempt (--noproxy '*') to 1.1.1.1:443 ---"
"${SRT_BIN}" -s "${WORKDIR}/allowlist.json" -c 'curl --noproxy "*" -sS --max-time 3 https://1.1.1.1/ 2>&1' 2>&1 || true

echo "--- strace network syscalls inside srt when attempting direct bypass ---"
strace -f -e trace=socket,connect -o "${WORKDIR}/srt_bypass.strace" \
  "${SRT_BIN}" -s "${WORKDIR}/allowlist.json" -c 'curl --noproxy "*" -sS --max-time 2 http://1.1.1.1/ >/dev/null 2>&1 || true' 2>/dev/null || true
grep -E 'connect\(.*(1\.1\.1\.1|sin_port=htons\(53\)|AF_UNIX)' "${WORKDIR}/srt_bypass.strace" | head -n 20 || true

echo
echo "=== 3. Host trap hit count (default allowlist without 127.0.0.1) ==="
echo "trap_hits: $(wc -l < "${WORKDIR}/trap.log" 2>/dev/null || echo 0)"
cat "${WORKDIR}/trap.log" 2>/dev/null || true

echo
echo "=== 3b. SSRF regression check: explicitly allowlisting 127.0.0.1 (srt 0.0.83 vs v0.0.84 resolved-address-guard) ==="
cat > "${WORKDIR}/allow_loopback.json" <<'JSON'
{
  "network": {
    "allowedDomains": ["127.0.0.1"],
    "deniedDomains": []
  },
  "filesystem": {
    "denyRead": [],
    "allowWrite": [],
    "denyWrite": []
  }
}
JSON
"${SRT_BIN}" -s "${WORKDIR}/allow_loopback.json" -c "curl -sS -i --max-time 4 --noproxy '' -x \"\$HTTP_PROXY\" http://127.0.0.1:${TRAP_PORT}/ssrf-probe 2>&1 | head -n 10" 2>&1 || true
echo "trap_hits_after_loopback_allowlist: $(wc -l < "${WORKDIR}/trap.log" 2>/dev/null || echo 0)"

echo
echo "=== 4. Standalone proxy mode flags (srt proxy --help) ==="
"${SRT_BIN}" proxy --help 2>&1 || true
