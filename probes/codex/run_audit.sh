#!/usr/bin/env bash
set -euo pipefail

# Reproducible network audit harness for OpenAI Codex CLI (tested on rust-v0.180.0).
# Usage:
#   CODEX_BIN=/path/to/codex PROXY_BIN=/path/to/codex-responses-api-proxy \
#   AUDIT_WORKDIR_BASE="$HOME/.cache/codex-audit" ./run_audit.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CODEX_BIN="${CODEX_BIN:-$(command -v codex 2>/dev/null || true)}"
if [[ -z "${CODEX_BIN}" || ! -x "${CODEX_BIN}" ]]; then
  echo "error: set CODEX_BIN=/path/to/codex" >&2
  exit 2
fi
CODEX_BIN="$(readlink -f "${CODEX_BIN}")"
PROXY_BIN="${PROXY_BIN:-$(command -v codex-responses-api-proxy 2>/dev/null || true)}"
if [[ -n "${PROXY_BIN}" && -x "${PROXY_BIN}" ]]; then
  PROXY_BIN="$(readlink -f "${PROXY_BIN}")"
else
  PROXY_BIN=""
fi
AUDIT_BASE="${AUDIT_WORKDIR_BASE:-${XDG_CACHE_HOME:-$HOME/.cache}/codex-audit}"
mkdir -p "$AUDIT_BASE"
WORKDIR="$(mktemp -d "${AUDIT_BASE}/codex-net-audit.XXXXXX")"
trap 'kill ${UP_PID:-} ${PROXY_PID:-} ${PROXY_REAL_PID:-} ${LLM_PID:-} ${LOGIN_PID:-} ${EXEC_PID:-} 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT

echo "=== Metadata ==="
echo "kernel: $(uname -srm)"
echo "codex_version: $("$CODEX_BIN" --version)"
echo "codex_sha256: $(sha256sum "$CODEX_BIN" | awk '{print $1}')"
if command -v "$PROXY_BIN" >/dev/null 2>&1 || [ -x "$PROXY_BIN" ]; then
  echo "proxy_sha256: $(sha256sum "$PROXY_BIN" | awk '{print $1}')"
fi
echo "host_netns: $(readlink /proc/self/ns/net)"

# Start a local loopback trap server on the host to test whether sandboxed commands can reach host 127.0.0.1
python3 "$SCRIPT_DIR/mock_upstream.py" --mode echo --port 0 --port-file "$WORKDIR/trap.port" --log-file "$WORKDIR/trap.log" >/dev/null 2>&1 &
UP_PID=$!
for _ in $(seq 1 30); do [ -s "$WORKDIR/trap.port" ] && break; sleep 0.1; done
TRAP_PORT="$(cat "$WORKDIR/trap.port")"
echo "host_loopback_trap: 127.0.0.1:$TRAP_PORT"

echo
echo "=== Experiment 1: codex sandbox (default restricted mode) ==="
mkdir -p "$WORKDIR/home1"
CODEX_HOME="$WORKDIR/home1" AUDIT_DUMMY_SECRET="sk-audit-dummy-secret" \
  strace -f -e trace=network -s 160 -o "$WORKDIR/exp1.strace" \
  "$CODEX_BIN" sandbox -- python3 "$SCRIPT_DIR/socket_probe.py" "$TRAP_PORT"
echo "--- interfaces inside default sandbox ---"
CODEX_HOME="$WORKDIR/home1" "$CODEX_BIN" sandbox -- ip -br addr 2>&1 || true
echo "--- outer harness DNS/TCP activity during codex sandbox (exp1) ---"
grep -E "connect\([0-9]+, \{sa_family=AF_INET|socket\(AF_(INET|INET6|VSOCK).*= -1 EPERM" "$WORKDIR/exp1.strace" | head -n 20 || true
echo "--- DNS labels seen in exp1 sendto() ---"
python3 - "$WORKDIR/exp1.strace" <<'PY'
import re, sys
txt = open(sys.argv[1], errors="replace").read()
# Extract DNS QNAMEs from strace sendto(..., "\x..\x..\x01\x00..." -> port 53 / resolv)
names = set()
for m in re.finditer(r'sendto\([^,]+, "([^"]+)"', txt):
    raw = m.group(1)
    # Replace \xNN length prefixes with dots to make DNS QNAMEs readable
    cleaned = re.sub(r'\\x[0-9a-fA-F]{2}|\\[0-7]{1,3}|\\[nrt]', '.', raw)
    for h in re.findall(r'[a-z0-9-]+(?:\.[a-z0-9-]+){1,5}', cleaned.lower()):
        if any(h.endswith(t) for t in ('.com', '.org', '.net', '.io', '.dev', '.ai')):
            names.add(h)
for n in sorted(names):
    print(" ", n)
PY

echo
echo "=== Experiment 2: codex sandbox with workspace-write + network_access=true ==="
mkdir -p "$WORKDIR/home2"
CODEX_HOME="$WORKDIR/home2" AUDIT_DUMMY_SECRET="sk-audit-dummy-secret" \
  strace -f -e trace=network -s 96 -o "$WORKDIR/exp2.strace" \
  "$CODEX_BIN" sandbox \
  -c 'sandbox_mode="workspace-write"' \
  -c 'sandbox_workspace_write.network_access=true' \
  -- python3 "$SCRIPT_DIR/socket_probe.py" "$TRAP_PORT"
echo "--- strace AF_VSOCK check (exp2) ---"
grep -E "AF_VSOCK|127\.0\.0\.1.*$TRAP_PORT" "$WORKDIR/exp2.strace" | head -n 10 || true

echo
echo "=== Experiment 3: codex-responses-api-proxy live enforcement ==="
if [[ -n "$PROXY_BIN" && -x "$PROXY_BIN" ]]; then
  printf 'sk-audit-real-key-from-stdin\n' | \
    strace -f -e trace=bind,listen,connect -s 96 -o "$WORKDIR/exp3.strace" \
    "$PROXY_BIN" --port 0 --server-info "$WORKDIR/proxy-info.json" \
    --upstream-url "http://127.0.0.1:$TRAP_PORT/v1/responses" >/dev/null 2>&1 &
  PROXY_PID=$!
  for _ in $(seq 1 30); do [ -s "$WORKDIR/proxy-info.json" ] && break; sleep 0.1; done
  echo "server_info: $(cat "$WORKDIR/proxy-info.json")"
  PROXY_PORT="$(python3 -c "import json; print(json.load(open('$WORKDIR/proxy-info.json'))['port'])")"
  PROXY_REAL_PID="$(python3 -c "import json; print(json.load(open('$WORKDIR/proxy-info.json'))['pid'])")"

  echo -n "POST /v1/responses -> "
  curl --noproxy '*' -sS -X POST -H "Authorization: Bearer fake-from-sandbox" "http://127.0.0.1:$PROXY_PORT/v1/responses" -d '{}'
  echo -n "GET /v1/models -> HTTP "
  curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:$PROXY_PORT/v1/models"
  echo -n "POST /v1/responses?x=1 -> HTTP "
  curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:$PROXY_PORT/v1/responses?x=1" -d '{}'
  echo -n "POST /v1/chat/completions -> HTTP "
  curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST "http://127.0.0.1:$PROXY_PORT/v1/chat/completions" -d '{}'

  echo -n "secret in /proc/$PROXY_REAL_PID/cmdline: "
  if tr '\0' ' ' < "/proc/$PROXY_REAL_PID/cmdline" 2>/dev/null | grep -q "sk-audit-real-key"; then echo "LEAKED"; else echo "absent"; fi
  echo -n "secret in /proc/$PROXY_REAL_PID/environ: "
  if [ -r "/proc/$PROXY_REAL_PID/environ" ] && env_out=$(tr '\0' '\n' < "/proc/$PROXY_REAL_PID/environ" 2>/dev/null); then
    if printf '%s' "$env_out" | grep -q "sk-audit-real-key"; then echo "LEAKED"; else echo "absent"; fi
  else
    echo "Permission denied (PR_SET_DUMPABLE=0 active)"
  fi
  kill "$PROXY_REAL_PID" "$PROXY_PID" 2>/dev/null || true
  wait "$PROXY_PID" 2>/dev/null || true
else
  echo "(skipped: set PROXY_BIN=/path/to/codex-responses-api-proxy to run Experiment 3)"
fi

echo
echo "=== Experiment 4: codex login loopback listener (BROWSER=true) ==="
mkdir -p "$WORKDIR/home4"
BROWSER=true CODEX_HOME="$WORKDIR/home4" \
  strace -f -e trace=bind,listen,connect -s 120 -o "$WORKDIR/exp4.strace" \
  "$CODEX_BIN" login >"$WORKDIR/login.out" 2>&1 &
LOGIN_PID=$!
sleep 2
echo "--- ss listening on 1455/1457 ---"
ss -tlnp 2>/dev/null | grep -E ':(1455|1457)\b' || true
echo "--- strace bind/listen (exp4) ---"
grep -E "bind\(|listen\(" "$WORKDIR/exp4.strace" | grep -E "1455|1457|127\.0\.0\.1" | head -n 10 || true
echo "--- login stdout/stderr sample ---"
head -n 15 "$WORKDIR/login.out" || true
pkill -P "$LOGIN_PID" 2>/dev/null || true
kill "$LOGIN_PID" 2>/dev/null || true
wait "$LOGIN_PID" 2>/dev/null || true

echo
echo "=== Experiment 5: codex exec against local mock Responses API (startup + Flow 1 + Flow 6 trace) ==="
mkdir -p "$WORKDIR/home5" "$WORKDIR/repo5"
python3 "$SCRIPT_DIR/mock_upstream.py" --mode mock-llm --port 0 --port-file "$WORKDIR/llm.port" --log-file "$WORKDIR/llm.log" >/dev/null 2>&1 &
LLM_PID=$!
for _ in $(seq 1 30); do [ -s "$WORKDIR/llm.port" ] && break; sleep 0.1; done
LLM_PORT="$(cat "$WORKDIR/llm.port")"

cat > "$WORKDIR/home5/config.toml" <<EOF
model_provider = "audit_mock"

[model_providers.audit_mock]
name = "Audit Mock"
base_url = "http://127.0.0.1:$LLM_PORT/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
EOF

CODEX_HOME="$WORKDIR/home5" OPENAI_API_KEY="sk-audit-mock-key" \
  strace -f -e trace=connect,bind,sendto -s 160 -o "$WORKDIR/exp5.strace" \
  "$CODEX_BIN" exec --ephemeral --skip-git-repo-check -s workspace-write -C "$WORKDIR/repo5" "say ok" \
  >"$WORKDIR/exec.out" 2>"$WORKDIR/exec.err" &
EXEC_PID=$!
for _ in $(seq 1 15); do kill -0 "$EXEC_PID" 2>/dev/null || break; sleep 1; done
if kill -0 "$EXEC_PID" 2>/dev/null; then
  pkill -P "$EXEC_PID" 2>/dev/null || true
  kill "$EXEC_PID" 2>/dev/null || true
fi
wait "$EXEC_PID" 2>/dev/null || true

echo "--- mock Responses server received ---"
cat "$WORKDIR/llm.log" 2>/dev/null || echo "<no request received>"
echo "--- unique AF_INET/AF_INET6 connect() destinations during codex exec ---"
grep -oE 'connect\([0-9]+, \{sa_family=AF_INET6?, sin6?_port=htons\([0-9]+\), (sin_addr=inet_addr\("[^"]+"\)|.*inet_pton\(AF_INET6, "[^"]+")' "$WORKDIR/exp5.strace" | sort -u | head -n 30 || true
echo "--- DNS query names seen in sendto() during codex exec (Flow 6 check) ---"
python3 - "$WORKDIR/exp5.strace" <<'PY'
import re, sys
txt = open(sys.argv[1], errors="replace").read()
names = set()
for m in re.finditer(r'sendto\([^,]+, "([^"]+)"', txt):
    raw = m.group(1)
    cleaned = re.sub(r'\\x[0-9a-fA-F]{2}|\\[0-7]{1,3}|\\[nrt]', '.', raw)
    for h in re.findall(r'[a-z0-9-]+(?:\.[a-z0-9-]+){1,5}', cleaned.lower()):
        if any(h.endswith(t) for t in ('.com', '.org', '.net', '.io', '.dev', '.ai')):
            names.add(h)
for n in sorted(names):
    print(" ", n)
PY
echo "--- exec stdout/stderr tail ---"
tail -n 12 "$WORKDIR/exec.out" "$WORKDIR/exec.err" || true
