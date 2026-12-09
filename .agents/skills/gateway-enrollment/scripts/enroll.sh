#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ( $1 != request && $1 != status ) ]]; then
  printf 'Usage: bash %s {request|status}\n' "$0" >&2
  exit 2
fi

: "${GATEWAY_URL:?Set the operator-provided HTTPS workload origin}"
: "${GATEWAY_TLS_CA:?Set the gateway server trust bundle path}"
: "${GATEWAY_TLS_CERT:?Set this workload certificate path}"
: "${GATEWAY_TLS_KEY:?Set this workload private key path}"
origin='^https://([a-zA-Z0-9][a-zA-Z0-9.-]*|\[[0-9a-fA-F:]+\])(:[0-9]{1,5})?/?$'
if [[ ! $GATEWAY_URL =~ $origin ]]; then
  printf 'GATEWAY_URL must be an HTTPS origin without credentials, path, query or fragment.\n' >&2
  exit 2
fi
for file in "$GATEWAY_TLS_CA" "$GATEWAY_TLS_CERT" "$GATEWAY_TLS_KEY"; do
  if [[ ! -f $file || ! -r $file ]]; then
    printf 'One or more required TLS files are missing or unreadable.\n' >&2
    exit 2
  fi
done

args=()
alias=''
if [[ $1 == request ]]; then
  : "${GATEWAY_AGENT_ALIAS:?Set the operator-provided workload alias}"
  alias=$GATEWAY_AGENT_ALIAS
  payload=$(jq -cn --arg agent "$alias" '{agent: $agent}')
  args=(--header 'Content-Type: application/json' --data-binary "$payload")
fi

# Do not load curl configuration, use a proxy, follow redirects, or log TLS keys.
unset SSLKEYLOGFILE
reply=$(curl --disable --silent --show-error --noproxy '*' --globoff --proto '=https' \
  --connect-timeout 5 --max-time 15 --max-filesize 16384 \
  --cacert "$GATEWAY_TLS_CA" --cert "$GATEWAY_TLS_CERT" --key "$GATEWAY_TLS_KEY" \
  --write-out $'\n%{http_code}' "${args[@]}" "${GATEWAY_URL%/}/v1/workload/enrollment")
status=${reply##*$'\n'}
if [[ $status != 200 && ! ( $1 == request && $status == 201 ) ]]; then
  printf 'Gateway enrollment returned HTTP %s.\n' "$status" >&2
  exit 1
fi
printf '%s\n' "${reply%$'\n'*}" | jq -es --arg alias "$alias" '
  if length == 1 and (.[0] | type == "object"
    and (.agent | type == "string" and length > 0)
    and ($alias == "" or .agent == $alias)
    and (.fingerprint | type == "string" and test("^[0-9a-f]{64}$"))
    and (.state | . == "pending" or . == "active" or . == "expired" or . == "revoked"))
  then .[0] | {agent, fingerprint, state}
  else error("unexpected enrollment receipt") end
'
