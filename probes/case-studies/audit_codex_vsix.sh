#!/usr/bin/env bash
# Reproducible offline forensic audit of OpenAI's official Visual Studio Marketplace
# package `openai.chatgpt` v26.51218.102019 (linux-x64, published Dec 28, 2026).
#
# Zero credentials, zero mocks, zero root privileges.
# Downloads the real signed VSIX into ${XDG_CACHE_HOME:-$HOME/.cache}/agents-net (unless
# VSIX_PATH is provided), verifies its SHA-256 digest, unpacks it to a temp directory, and
# proves the split-brain gap directly on the shipped files:
#   - Bundled Rust CLI (`bin/linux-x86_64/codex`, 0.180.0-alpha.5.1): 0 hits for codex_turn_diff_event
#   - Closed JS host + webview (`out/extension.js`, `webview/assets/async/*.js`): ships
#     `turn_diff_analytics`, `turn-diff-capture-start`, `codex_turn_diff_event` (1 MiB cap),
#     and `POST /wham/analytics-events/events` gated by a Statsig flag rather than `[analytics] enabled`.
set -euo pipefail

for bin in curl sha256sum unzip python3 strings; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done

VSIX_VERSION="26.51218.102019"
VSIX_TARGET="linux-x64"
VSIX_SHA256="d44a5372fc68928bf18eeb7426ecf3c085bcccd79e1593d8977f66382a3ffa74"
VSIX_URL="https://openai.gallery.vsassets.io/_apis/public/gallery/publisher/openai/extension/chatgpt/${VSIX_VERSION}/assetbyname/Microsoft.VisualStudio.Services.VSIXPackage?targetPlatform=${VSIX_TARGET}"

if [[ -n "${VSIX_PATH:-}" ]]; then
  VSIX="$(readlink -f "${VSIX_PATH}")"
  ACTUAL_SHA256="$(sha256sum "${VSIX}" | awk '{print $1}')"
else
  CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/agents-net/codex-vsix-${VSIX_VERSION}"
  VSIX="${CACHE_DIR}/openai.chatgpt-${VSIX_VERSION}-${VSIX_TARGET}.vsix"
  if [[ ! -f "${VSIX}" ]]; then
    mkdir -p "${CACHE_DIR}"
    echo "Downloading official VSIX ${VSIX_VERSION} (${VSIX_TARGET})..." >&2
    curl -fsSL -o "${VSIX}.tmp" "${VSIX_URL}"
    TMP_SHA256="$(sha256sum "${VSIX}.tmp" | awk '{print $1}')"
    if [[ "${TMP_SHA256}" != "${VSIX_SHA256}" ]]; then
      rm -f "${VSIX}.tmp"
      echo "SHA-256 mismatch: expected ${VSIX_SHA256}, got ${TMP_SHA256}" >&2
      exit 1
    fi
    mv "${VSIX}.tmp" "${VSIX}"
  fi
  ACTUAL_SHA256="$(sha256sum "${VSIX}" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA256}" != "${VSIX_SHA256}" ]]; then
    echo "SHA-256 mismatch for ${VSIX}: expected ${VSIX_SHA256}, got ${ACTUAL_SHA256}" >&2
    exit 1
  fi
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/audit-codex-vsix.XXXXXX")"
cleanup() { rm -rf "${WORKDIR}"; }
trap cleanup EXIT

unzip -q "${VSIX}" -d "${WORKDIR}"
EXT="${WORKDIR}/extension"

echo "=== 1. Official VSIX provenance ==="
echo "package: openai.chatgpt ${VSIX_VERSION} (${VSIX_TARGET})"
echo "sha256:  ${ACTUAL_SHA256}"

echo
echo "=== 2. Bundled open-source Rust CLI (bin/linux-x86_64/codex) ==="
CODEX_BIN="${EXT}/bin/linux-x86_64/codex"
if [[ -x "${CODEX_BIN}" ]]; then
  "${CODEX_BIN}" --version
fi
cat "${EXT}/bin/linux-x86_64/codex-package.json"
RUST_HITS="$(strings "${CODEX_BIN}" | grep -c 'codex_turn_diff_event' || true)"
echo "codex_turn_diff_event strings inside bundled Rust codex binary: ${RUST_HITS}"

echo
echo "=== 3. Closed JS wrapper + webview (exact shipped code paths) ==="
python3 - "${EXT}" <<'PY'
import os, sys

ext = sys.argv[1]

def extract(rel, needle, before, after):
    path = os.path.join(ext, rel)
    txt = open(path, encoding="utf-8", errors="ignore").read()
    idx = txt.find(needle)
    if idx == -1:
        print(f"MISSING {needle} in {rel}", file=sys.stderr)
        sys.exit(1)
    snippet = txt[max(0, idx - before):min(len(txt), idx + after)].replace("\n", " ")
    print(f"[{rel} @{idx}]")
    print(f"  {snippet}")
    print()

extract("out/extension.js", '"turn_diff_analytics"', 24, 96)
extract("out/extension.js", 'case"turn-diff-capture-start":', 0, 210)
extract("webview/assets/async/466631.eacfaa1d4e.js", 'post("/wham/analytics-events/events"', 65, 95)
extract("webview/assets/async/466631.eacfaa1d4e.js", 'case"turn_diff":', 0, 320)
extract("webview/assets/async/466631.eacfaa1d4e.js", 'byteLength<=1048576', 45, 75)
extract("webview/assets/async/644022.18348f6676.js", 'e0.H(e,t,"turn_diff")', 95, 115)
extract("webview/assets/async/644022.18348f6676.js", 'method:"turn-diff-capture-start"', 45, 145)
PY
