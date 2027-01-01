#!/usr/bin/env bash
# Live verification of official A2A v1.0 (a2aproject/a2a-go/v2) + Eclipse Biscuit v2
# (eclipse-biscuit/biscuit-go/v2):
#   1. Runs unit tests with -race
#   2. Resolves a JWS-signed /.well-known/agent-card.json over TLS 1.3
#   3. Exercises offline Biscuit attenuation, tamper rejection, and expiry over live A2A JSON-RPC
#   4. Verifies a2a-go/v2 dial-time push notification webhook SSRF guard (IMDS + loopback trap)
#   5. Builds a stripped Go binary and classifies it with probes/tls-inspection/elfscan
#
# No root and no external credentials required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/a2a-biscuit.XXXXXX")"
trap 'rm -rf "${WORKDIR}"' EXIT

echo "=== 0. Unit tests (go test -race) ==="
(cd "${SCRIPT_DIR}" && go test -race -count=1 ./...)

echo
(cd "${SCRIPT_DIR}" && go run . -keylog "${WORKDIR}/a2a-tls13.keys")

echo
echo "=== 5. Stripped Go binary ELF/TLS inspection (elfscan) ==="
(cd "${SCRIPT_DIR}" && go build -ldflags="-s -w" -o "${WORKDIR}/a2a-biscuit-stripped" .)
(cd "${REPO_ROOT}/probes/tls-inspection/elfscan" && go run . "${WORKDIR}/a2a-biscuit-stripped")
