#!/usr/bin/env bash
# Reproducible live CLI and offline policy audit for OpenShell.
# Usage:
#   OPENSHELL_BIN=/path/to/openshell bash probes/openshell/run_audit.sh
set -euo pipefail

OPENSHELL_BIN="${OPENSHELL_BIN:-openshell}"
OPENSHELL_BIN="$(command -v "${OPENSHELL_BIN}")"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/openshell-net-audit.XXXXXX")"
cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

export XDG_CONFIG_HOME="${WORKDIR}/config"
export XDG_DATA_HOME="${WORKDIR}/data"
export XDG_CACHE_HOME="${WORKDIR}/cache"
mkdir -p "${XDG_CONFIG_HOME}" "${XDG_DATA_HOME}" "${XDG_CACHE_HOME}"

echo "=== 0. Binary manifest ==="
echo "kernel: $(uname -srm)"
echo "openshell_version: $("${OPENSHELL_BIN}" --version)"
sha256sum "${OPENSHELL_BIN}" | awk '{print "openshell_sha256: " $1}'

echo
echo "=== 1. Offline policy lint (strict binary + L7 HTTP rule) under strace ==="
cat > "${WORKDIR}/strict-policy.yaml" <<'YAML'
version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /usr
    - /lib
  read_write:
    - /sandbox
    - /tmp
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
network_policies:
  github_api:
    name: github-readonly
    endpoints:
      - host: api.github.com
        port: 443
        protocol: rest
        enforcement: enforce
        rules:
          - allow:
              method: GET
              path: /repos/**
    binaries:
      - path: /usr/bin/curl
YAML

strace -f -e trace=network -o "${WORKDIR}/lint.strace" \
  "${OPENSHELL_BIN}" policy lint "${WORKDIR}/strict-policy.yaml" 2>&1 || true
echo "--- network connects during policy lint ---"
grep -E 'connect\(.*AF_INET' "${WORKDIR}/lint.strace" | head -n 10 || echo "<zero AF_INET connects>"

echo
echo "=== 2. Offline policy lint edge cases (URL in host vs invalid tls value) ==="
cat > "${WORKDIR}/url-in-host.yaml" <<'YAML'
version: 1
network_policies:
  broken:
    name: broken
    endpoints:
      - host: "https://api.github.com/extra"
        port: 443
YAML
echo "--- host containing full URL (https://api.github.com/extra) ---"
"${OPENSHELL_BIN}" policy lint "${WORKDIR}/url-in-host.yaml" 2>&1 || true

cat > "${WORKDIR}/bad-tls.yaml" <<'YAML'
version: 1
network_policies:
  broken_tls:
    name: broken-tls
    endpoints:
      - host: api.github.com
        port: 443
        tls: terminate
YAML
echo "--- explicit tls: terminate (rejected because TLS termination is automatic) ---"
"${OPENSHELL_BIN}" policy lint "${WORKDIR}/bad-tls.yaml" 2>&1 || true

echo
echo "=== 3. Gateway client transport check (openshell status -> local loopback listener) ==="
strace -f -e trace=network -o "${WORKDIR}/status.strace" \
  "${OPENSHELL_BIN}" --gateway-endpoint "https://127.0.0.1:19443" status 2>&1 || true
echo "--- unique AF_INET/AF_INET6 connects during openshell status ---"
grep -oE 'connect\([0-9]+, \{sa_family=AF_INET6?, sin6?_port=htons\([0-9]+\), (sin_addr=inet_addr\("[^"]+"\)|.*inet_pton\(AF_INET6, "[^"]+")' "${WORKDIR}/status.strace" \
  | sort -u | head -n 20 || true
