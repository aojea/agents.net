#!/usr/bin/env bash
# End-to-end local multi-container simulation proving:
#   1. Flow 1 (LLM proxy -> 10.89.10.20) vs Flow 2 direct worker leak (10.89.10.10)
#   2. DraugrTector-style S3 TLS-abort trap on trap.target.lab triggering norma's
#      proxy-less retry -> fake-target logs S3_UNMASKED proxy_ip=10.89.10.20 real_ip=10.89.10.10
#   3. L3 confinement (Docker internal: true network) blocking BOTH leaks at the kernel
#      routing table even when running the identical buggy agent binary.
#
# Uses a FROM scratch static Go binary (no external pulls, no internet access).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/artex-lab.XXXXXX")"
PROJECT="artexlab$$"
ENGINE="${CONTAINER_ENGINE:-docker}"

cleanup() {
  "${ENGINE}" compose -p "${PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" --profile run down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "=== 0. Build static Go simulator (CGO_ENABLED=0) and FROM scratch container image ==="
(cd "${SCRIPT_DIR}" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "${WORKDIR}/sim" .)
cp "${SCRIPT_DIR}/Dockerfile" "${WORKDIR}/Dockerfile"
if [[ "${ENGINE}" == "docker" ]]; then
  "${ENGINE}" build --load -q -t artex-lab-sim:local "${WORKDIR}" >/dev/null
else
  "${ENGINE}" build -q -t artex-lab-sim:local "${WORKDIR}" >/dev/null
fi

echo "=== 1. Start fake-target (10.89.10.30) and dual-homed egress-proxy (10.89.10.20 / 10.89.20.20) ==="
"${ENGINE}" compose -p "${PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" up -d fake-target egress-proxy >/dev/null
sleep 1

echo
echo "=== 2. Run unconfined-agent (10.89.10.10 on wan_sim with HTTPS_PROXY env var only) ==="
"${ENGINE}" compose -p "${PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" run --rm --no-deps unconfined-agent

echo
echo "=== 3. Run confined-agent (10.89.20.10 on internal: true confined_net, same binary) ==="
"${ENGINE}" compose -p "${PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" run --rm --no-deps confined-agent

echo
echo "=== 4. Server-side logs observed by fake-target (10.89.10.30) ==="
"${ENGINE}" compose -p "${PROJECT}" -f "${SCRIPT_DIR}/docker-compose.yml" logs --no-log-prefix fake-target
