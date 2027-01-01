#!/usr/bin/env bash
# Reproducible local validation of:
#   1. Non-MITM TLS 1.3 keylog capture (Node.js --tls-keylog with untouched server cert)
#   2. Stripped Go binary (-ldflags="-s -w") .gopclntab uprobe offset resolution for go_tls_keylog.bt
#   3. MITM CA proxy contrast: fails verification without trusting the MITM CA, decrypts once trusted.
# No root required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/tls-inspect.XXXXXX")"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "${p}" 2>/dev/null || true
  done
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

wait_port() {
  local pf="$1"
  for _ in $(seq 1 40); do
    [[ -s "${pf}" ]] && cat "${pf}" && return 0
    sleep 0.1
  done
  echo "timed out waiting for ${pf}" >&2
  return 1
}

gen_ca_and_leaf() {
  local prefix="$1" cn="$2"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "${WORKDIR}/${prefix}-ca.key" -out "${WORKDIR}/${prefix}-ca.crt" \
    -days 1 -subj "/CN=${cn}-CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  cat > "${WORKDIR}/${prefix}-ext.cnf" <<'CNF'
subjectAltName = DNS:localhost, IP:127.0.0.1
extendedKeyUsage = serverAuth
CNF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "${WORKDIR}/${prefix}-srv.key" -out "${WORKDIR}/${prefix}-srv.csr" \
    -subj "/CN=localhost" >/dev/null 2>&1
  openssl x509 -req -in "${WORKDIR}/${prefix}-srv.csr" \
    -CA "${WORKDIR}/${prefix}-ca.crt" -CAkey "${WORKDIR}/${prefix}-ca.key" -CAcreateserial \
    -out "${WORKDIR}/${prefix}-srv.crt" -days 1 -extfile "${WORKDIR}/${prefix}-ext.cnf" >/dev/null 2>&1
}

echo "=== 0. Generate real TLS 1.3 upstream cert and separate MITM CA ==="
gen_ca_and_leaf "up" "RealUpstream"
gen_ca_and_leaf "mitm" "AuditMitmProxy"

python3 "${SCRIPT_DIR}/mitm_demo_proxy.py" --mode upstream \
  --cert "${WORKDIR}/up-srv.crt" --key "${WORKDIR}/up-srv.key" \
  --port-file "${WORKDIR}/up.port" &
PIDS+=($!)
UP_PORT="$(wait_port "${WORKDIR}/up.port")"
echo "upstream_tls13: https://localhost:${UP_PORT}"

echo
echo "=== 1. Non-MITM TLS 1.3 inspection via keylog (Node.js --tls-keylog) ==="
NODE_EXTRA_CA_CERTS="${WORKDIR}/up-ca.crt" \
NODE_OPTIONS="--tls-keylog=${WORKDIR}/node.keys" \
  node -e "
    fetch('https://localhost:${UP_PORT}/v1/responses', {headers:{Authorization:'Bearer demo-keylog-token'}})
      .then(r => r.text()).then(t => console.log('node_response:', t));
  "
echo "--- captured TLS 1.3 NSS Key Log labels ---"
awk '{print $1, "client_random_hex_len=" length($2), "secret_hex_len=" length($3)}' "${WORKDIR}/node.keys"

echo
echo "=== 2. Stripped Go binary (-ldflags='-s -w') eBPF keylogger offset resolution ==="
mkdir -p "${WORKDIR}/gocli"
cat > "${WORKDIR}/gocli/main.go" <<'GO'
package main
import ("crypto/tls"; "fmt"; "net/http"; "os")
func main() {
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get(os.Args[1])
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	resp.Body.Close()
	fmt.Println("go_client_status:", resp.StatusCode)
}
GO
(cd "${WORKDIR}/gocli" && go mod init gocli >/dev/null 2>&1 && go build -ldflags="-s -w" -o "${WORKDIR}/stripped-go-agent" .)
go run "${SCRIPT_DIR}/find_go_uprobe_offset.go" "${WORKDIR}/stripped-go-agent"

echo
echo "=== 3. MITM CA proxy contrast (fail without CA trust vs decrypt once trusted) ==="
touch "${WORKDIR}/mitm.log"
python3 "${SCRIPT_DIR}/mitm_demo_proxy.py" --mode mitm-proxy \
  --cert "${WORKDIR}/mitm-srv.crt" --key "${WORKDIR}/mitm-srv.key" \
  --upstream-ca "${WORKDIR}/up-ca.crt" \
  --port-file "${WORKDIR}/mitm.port" --log-file "${WORKDIR}/mitm.log" &
PIDS+=($!)
MITM_PORT="$(wait_port "${WORKDIR}/mitm.port")"

echo "--- A: curl through MITM proxy WITHOUT trusting mitm-ca.crt ---"
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u no_proxy -u NO_PROXY \
  https_proxy="http://127.0.0.1:${MITM_PORT}" \
  curl -sS --cacert "${WORKDIR}/up-ca.crt" -H "Authorization: Bearer demo-mitm-token" \
    "https://localhost:${UP_PORT}/v1/models" 2>&1 || true

echo "--- B: curl through MITM proxy AFTER trusting mitm-ca.crt ---"
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u no_proxy -u NO_PROXY \
  https_proxy="http://127.0.0.1:${MITM_PORT}" \
  curl -sS --cacert "${WORKDIR}/mitm-ca.crt" -H "Authorization: Bearer demo-mitm-token" \
    "https://localhost:${UP_PORT}/v1/models"
echo
echo "--- MITM proxy decrypted log ---"
cat "${WORKDIR}/mitm.log"
