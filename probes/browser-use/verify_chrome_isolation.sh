#!/usr/bin/env bash
# Real headless Chromium / Chrome for Testing network isolation probe
# (no root and no internet traffic required).
#
# Compares --remote-debugging-port=9222 against --remote-debugging-pipe plus
# hardened Chromium flags inside an empty Linux network namespace (unshare -Urn)
# under strace and ss.
set -euo pipefail

CHROME_BIN="${CHROME_BIN:-}"
if [ -z "$CHROME_BIN" ]; then
  # Prefer unbranded Chromium or Playwright's Chrome for Testing first, because
  # enterprise-managed google-chrome installs often disable --remote-debugging-port.
  for cand in chromium chromium-browser; do
    if command -v "$cand" >/dev/null 2>&1; then
      CHROME_BIN="$(command -v "$cand")"
      break
    fi
  done
fi
if [ -z "$CHROME_BIN" ]; then
  # Pick the newest cached Playwright Chromium binary if installed.
  shopt -s nullglob
  pw_cands=("$HOME"/.cache/ms-playwright/chromium-*/chrome-linux64/chrome)
  shopt -u nullglob
  if [ "${#pw_cands[@]}" -gt 0 ]; then
    CHROME_BIN="${pw_cands[${#pw_cands[@]}-1]}"
  fi
fi
if [ -z "$CHROME_BIN" ] && command -v google-chrome >/dev/null 2>&1; then
  CHROME_BIN="$(command -v google-chrome)"
fi

if [ -z "$CHROME_BIN" ] || [ ! -x "$CHROME_BIN" ]; then
  echo "ERROR: chromium, Playwright Chrome for Testing, or google-chrome not found (set CHROME_BIN=/path/to/chrome)" >&2
  exit 1
fi

for tool in unshare strace ip ss curl timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not found on PATH" >&2
    exit 1
  fi
done

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/chrome-net-probe.XXXXXX")"
cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== 1. Browser version and empty netns baseline ==="
"$CHROME_BIN" --version
echo "empty_netns: $(unshare -Urn ip -br addr)"

echo ""
echo "=== 2. --remote-debugging-port=9222 inside unshare -Urn ==="
timeout -k 2 10 unshare -Urnpf bash -c '
  set -euo pipefail
  ip link set lo up
  mkdir -p "$1/home1" "$1/p1"
  env -i PATH=/usr/bin:/bin HOME="$1/home1" \
    strace -f -e trace=bind,listen,connect -s 120 -o "$1/cdp.strace" \
    "$2" --headless --no-sandbox --disable-gpu --no-first-run \
      --user-data-dir="$1/p1" --remote-debugging-port=9222 about:blank \
      >"$1/p1.out" 2>"$1/p1.err" &
  CPID=$!
  for _ in $(seq 1 40); do
    if curl -sS --noproxy "*" --max-time 1 http://127.0.0.1:9222/json/version >"$1/cdp_version.json" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  ss -tlnp >"$1/cdp_ss.txt" 2>&1 || true
  pkill -P "$CPID" 2>/dev/null || true
  kill "$CPID" 2>/dev/null || true
  wait "$CPID" 2>/dev/null || true
' _ "$WORKDIR" "$CHROME_BIN" || true

echo "--- ss -tlnp (TCP listeners inside netns) ---"
cat "$WORKDIR/cdp_ss.txt"
echo "--- Unauthenticated GET http://127.0.0.1:9222/json/version ---"
if [ -s "$WORKDIR/cdp_version.json" ]; then
  grep -E '"Browser"|"Protocol-Version"|"webSocketDebuggerUrl"' "$WORKDIR/cdp_version.json" || cat "$WORKDIR/cdp_version.json"
else
  echo "(port 9222 did not open; if using enterprise google-chrome, managed policy may block remote debugging)"
fi
echo "--- strace bind on :9222 ---"
grep -m 3 -E 'htons\(9222\)' "$WORKDIR/cdp.strace" || echo "(none)"
echo "--- strace background UDP/443 and UDP/53 probes ---"
grep -m 5 -E 'sin6?_port=htons\((53|443)\)' "$WORKDIR/cdp.strace" || echo "(none)"

echo ""
echo "=== 3. --remote-debugging-pipe + hardened flags inside unshare -Urn ==="
timeout -k 2 8 unshare -Urnpf bash -c '
  set -euo pipefail
  ip link set lo up
  mkdir -p "$1/home2" "$1/p2"
  exec 3< <(sleep 4) 4>/dev/null
  env -i PATH=/usr/bin:/bin HOME="$1/home2" \
    strace -f -e trace=bind,listen,connect -s 120 -o "$1/pipe.strace" \
    "$2" --headless --no-sandbox --disable-gpu --no-first-run \
      --user-data-dir="$1/p2" \
      --remote-debugging-pipe \
      --proxy-server="http://127.0.0.1:3128" \
      --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" \
      --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
      about:blank >"$1/p2.out" 2>"$1/p2.err" &
  CPID=$!
  sleep 2
  ss -tlnp >"$1/pipe_ss.txt" 2>&1 || true
  if curl -sS --noproxy "*" --max-time 1 http://127.0.0.1:9222/json/version >/dev/null 2>&1; then
    echo "cdp_port_9222=OPEN" >"$1/pipe_probe.txt"
  else
    echo "cdp_port_9222=CLOSED (ECONNREFUSED)" >"$1/pipe_probe.txt"
  fi
  pkill -P "$CPID" 2>/dev/null || true
  kill "$CPID" 2>/dev/null || true
  wait "$CPID" 2>/dev/null || true
' _ "$WORKDIR" "$CHROME_BIN" || true

echo "--- ss -tlnp (TCP listeners inside netns) ---"
cat "$WORKDIR/pipe_ss.txt"
cat "$WORKDIR/pipe_probe.txt" 2>/dev/null || true
echo "port_9222_binds=$(grep -Ec 'htons\(9222\)' "$WORKDIR/pipe.strace" || true)"
echo "udp53_connects=$(grep -Ec 'sin6?_port=htons\(53\)' "$WORKDIR/pipe.strace" || true)"
echo "--- strace remaining non-proxy connect probes (blocked by empty netns) ---"
grep -m 5 -E 'sin6?_port=htons\((53|443)\)' "$WORKDIR/pipe.strace" || echo "(none)"
