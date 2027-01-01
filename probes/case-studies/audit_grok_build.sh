#!/usr/bin/env bash
# Reproducible real-binary audit of SpaceXAI / xAI's shipped Linux `grok` CLI (v1.0.122).
#
# Zero xAI credentials, zero mocks, zero root privileges.
# Downloads the official Linux x86_64 release binary from https://x.ai/cli into
# ${XDG_CACHE_HOME:-$HOME/.cache}/agents-net (unless GROK_BIN is provided), verifies its
# SHA-256 digest, runs `elfscan`, checks compiled-in strings against the public OSS mirror
# (xai-org/grok-build), and captures real Stage 1 wire requests under strace + HTTPS_PROXY.
set -euo pipefail

for bin in curl sha256sum strings strace python3 go; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GROK_VERSION="1.0.122"
GROK_SHA256="a13cf78925562bfd98517f272675d735f6881b4983ca40862bc89dee8f9e87f3"

if [[ -n "${GROK_BIN:-}" ]]; then
  BIN="$(readlink -f "${GROK_BIN}")"
else
  ARCH="$(uname -m)"
  if [[ "${ARCH}" != "x86_64" && "${ARCH}" != "amd64" ]]; then
    echo "default pinned SHA-256 is for linux-x86_64; pass GROK_BIN=/path/to/grok on ${ARCH}" >&2
    exit 1
  fi
  CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/agents-net/grok-${GROK_VERSION}"
  BIN="${CACHE_DIR}/grok-${GROK_VERSION}"
  if [[ ! -x "${BIN}" ]]; then
    mkdir -p "${CACHE_DIR}"
    URL="https://x.ai/cli/grok-${GROK_VERSION}-linux-x86_64"
    echo "Downloading official grok ${GROK_VERSION} (linux-x86_64)..." >&2
    if command -v zstd >/dev/null 2>&1 && curl -fsSL --head "${URL}.zst" >/dev/null 2>&1; then
      curl -fsSL "${URL}.zst" | zstd -q -dc > "${BIN}.tmp"
    elif curl -fsSL --head "${URL}.gz" >/dev/null 2>&1; then
      curl -fsSL "${URL}.gz" | gzip -dc > "${BIN}.tmp"
    else
      curl -fsSL -o "${BIN}.tmp" "${URL}"
    fi
    TMP_SHA256="$(sha256sum "${BIN}.tmp" | awk '{print $1}')"
    if [[ "${TMP_SHA256}" != "${GROK_SHA256}" ]]; then
      rm -f "${BIN}.tmp"
      echo "SHA-256 mismatch: expected ${GROK_SHA256}, got ${TMP_SHA256}" >&2
      exit 1
    fi
    chmod +x "${BIN}.tmp"
    mv "${BIN}.tmp" "${BIN}"
  fi
  ACTUAL_SHA256="$(sha256sum "${BIN}" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA256}" != "${GROK_SHA256}" ]]; then
    echo "SHA-256 mismatch for ${BIN}: expected ${GROK_SHA256}, got ${ACTUAL_SHA256}" >&2
    exit 1
  fi
fi

echo "=== 1. Shipped grok binary provenance and historical v0.2.93 check ==="
"${BIN}" --version
echo "sha256: $(sha256sum "${BIN}" | awk '{print $1}')"
echo -n "HEAD https://x.ai/cli/grok-0.2.93-linux-x86_64.zst -> HTTP "
curl -sSL -o /dev/null -w "%{http_code}\n" --head "https://x.ai/cli/grok-0.2.93-linux-x86_64.zst" || true

echo
echo "=== 2. ELF / TLS inspection (elfscan) ==="
(cd "${REPO_ROOT}/probes/tls-inspection/elfscan" && go run . "${BIN}")

echo
echo "=== 3. Compiled-in trace/storage strings (shipped binary vs OSS mirror stubs) ==="
for token in \
  "grok-code-session-traces" \
  "https://www.googleapis.com/auth/devstorage.full_control" \
  "after_session_state.tar.gz" \
  "grok-trace-reconstructed" \
  "https://cli-chat-proxy.grok.com/v1" \
  "https://api.mixpanel.com" \
  "auth-diagnostics/"; do
  count="$(strings "${BIN}" | grep -Fc "${token}" || true)"
  printf "  %-58s hits=%s\n" "${token}" "${count}"
done

echo
echo "=== 4. Live Stage 1 capture (strace + HTTPS_PROXY + .env canary) ==="
python3 "${SCRIPT_DIR}/grok_stage1_trap.py" "${BIN}"
