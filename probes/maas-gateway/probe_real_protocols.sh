#!/usr/bin/env bash
# Zero-credential live discovery probe against real public production endpoints:
#   1. Remote MCP OAuth 2.1 discovery (RFC 9728 Protected Resource Metadata +
#      RFC 8414 Authorization Server Metadata) on Stripe, Linear, and GitHub Copilot
#   2. Live UCP merchant manifest (`/.well-known/ucp`) + live UCP-over-MCP handshake
#      on a public Shopify UCP merchant (`https://www.allbirds.com/.well-known/ucp`)
set -euo pipefail

for bin in curl jq; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done

UCP_RESP_HDR=""
cleanup() {
  [[ -n "${UCP_RESP_HDR}" ]] && rm -f "${UCP_RESP_HDR}"
}
trap cleanup EXIT

INIT_BODY='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"agents-net-probe","version":"0.1"}}}'

# RFC 8414 Section 3: insert /.well-known/oauth-authorization-server between origin and path.
rfc8414_url() {
  local issuer="${1%/}"
  local scheme_host path
  scheme_host="$(printf '%s' "${issuer}" | sed -E 's#^(https?://[^/]+).*#\1#')"
  path="${issuer#"${scheme_host}"}"
  if [[ -n "${path}" ]]; then
    printf '%s/.well-known/oauth-authorization-server%s\n' "${scheme_host}" "${path}"
  else
    printf '%s/.well-known/oauth-authorization-server\n' "${scheme_host}"
  fi
}

probe_mcp() {
  local name="$1"
  local url="$2"
  local hdrs status www_auth rm_url prm as_url as_meta_url

  echo "--- MCP: ${name} (${url}) ---"
  hdrs="$(curl --noproxy '' -sS -m 15 -D - -o /dev/null -X POST "${url}" \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "${INIT_BODY}" | tr -d '\r')"

  status="$(printf '%s\n' "${hdrs}" | head -n 1)"
  www_auth="$(printf '%s\n' "${hdrs}" | grep -i '^www-authenticate:' | head -n 1 || true)"
  echo "challenge_status: ${status}"
  echo "${www_auth}"

  rm_url="$(printf '%s\n' "${www_auth}" | sed -nE 's/.*resource_metadata="([^"]+)".*/\1/p')"
  if [[ -z "${rm_url}" ]]; then
    echo "no resource_metadata URL found in WWW-Authenticate"
    return 0
  fi

  echo "protected_resource_url: ${rm_url}"
  prm="$(curl --noproxy '' -fsS -m 15 "${rm_url}")"
  printf '%s\n' "${prm}" | jq -c '{resource, authorization_servers, scopes_supported, bearer_methods_supported}'

  as_url="$(printf '%s\n' "${prm}" | jq -r '.authorization_servers[0] // empty')"
  if [[ -n "${as_url}" ]]; then
    as_meta_url="$(rfc8414_url "${as_url}")"
    echo "auth_server_metadata_url: ${as_meta_url}"
    curl --noproxy '' -fsS -m 15 "${as_meta_url}" \
      | jq -c '{issuer, authorization_endpoint, token_endpoint, registration_endpoint, code_challenge_methods_supported, client_id_metadata_document_supported, authorization_response_iss_parameter_supported}'
  fi
  echo
}

echo "=== 1. Live Remote MCP OAuth 2.1 Discovery (RFC 9728 + RFC 8414) ==="
probe_mcp "Stripe" "https://mcp.stripe.com"
probe_mcp "Linear" "https://mcp.linear.app/mcp"
probe_mcp "GitHub Copilot" "https://api.githubcopilot.com/mcp/"

echo "=== 2. Live UCP Merchant Discovery (/.well-known/ucp) ==="
UCP_URL="https://www.allbirds.com/.well-known/ucp"
echo "ucp_profile_url: ${UCP_URL}"
UCP_JSON="$(curl --noproxy '' -fsS -m 15 "${UCP_URL}")"
printf '%s\n' "${UCP_JSON}" | jq '{
  version: .ucp.version,
  shopping_services: [.ucp.services["dev.ucp.shopping"][] | {transport, endpoint}],
  capabilities: (.ucp.capabilities | keys),
  identity_linking: .ucp.capabilities["dev.ucp.common.identity_linking"][0].config.providers,
  payment_handlers: (.ucp.payment_handlers | keys)
}'

UCP_MCP_ENDPOINT="$(printf '%s\n' "${UCP_JSON}" | jq -r '.ucp.services["dev.ucp.shopping"][] | select(.transport=="mcp") | .endpoint' | head -n 1)"
if [[ -n "${UCP_MCP_ENDPOINT}" ]]; then
  echo
  echo "=== 3. Live UCP-over-MCP Handshake (${UCP_MCP_ENDPOINT}) ==="
  UCP_RESP_HDR="$(mktemp)"
  UCP_RESP_BODY="$(curl --noproxy '' -sS -m 15 -D "${UCP_RESP_HDR}" -X POST "${UCP_MCP_ENDPOINT}" \
    -H "Content-Type: application/json" \
    -d "${INIT_BODY}")"
  tr -d '\r' < "${UCP_RESP_HDR}" | grep -iE '^(HTTP/|x-shopify-ucp-mcp-api-version:|link:)'
  rm -f "${UCP_RESP_HDR}"
  printf '%s\n' "${UCP_RESP_BODY}" | jq -c '{protocolVersion: .result.protocolVersion, serverInfo: .result.serverInfo, capabilities: (.result.capabilities | keys)}'
fi
