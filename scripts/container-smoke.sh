#!/usr/bin/env bash
# Exercise an already-built image with disposable networks and a synthetic key.
set -euo pipefail

if [[ $# != 2 || ( $1 != docker && $1 != podman ) || $2 == -* ]]; then
  printf 'Usage: bash %s {docker|podman} LOCAL_IMAGE\n' "$0" >&2
  exit 2
fi
engine=$1
image=$2
for command in "$engine" jq openssl getent; do command -v "$command" >/dev/null; done
"$engine" image inspect "$image" >/dev/null
upstream_ip=$(getent ahostsv4 api.github.com. | awk 'NR == 1 { print $1 }')
[[ $upstream_ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]

name="agent-gateway-smoke-$(openssl rand -hex 8)"
agents="$name-agents"
uplink="$name-uplink"
probe="$name-probe"
created_agents=0 created_uplink=0 created_gateway=0 created_probe=0
cleanup() {
  local rc=$?
  set +e
  if (( created_probe )); then "$engine" rm -f "$probe" >/dev/null || rc=1; fi
  if (( created_gateway )); then "$engine" rm -f "$name" >/dev/null || rc=1; fi
  if (( created_uplink )); then "$engine" network rm "$uplink" >/dev/null || rc=1; fi
  if (( created_agents )); then "$engine" network rm "$agents" >/dev/null || rc=1; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

bridge_options=()
if [[ $engine == docker ]]; then
  bridge_options=(--opt com.docker.network.bridge.gateway_mode_ipv4=isolated)
fi
"$engine" network create --internal "${bridge_options[@]}" "$agents" >/dev/null
created_agents=1
"$engine" network create "$uplink" >/dev/null
created_uplink=1
GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
# Only the gateway joins both networks; the admin listener stays on container loopback.
GATEWAY_ADMIN_KEY=$GATEWAY_ADMIN_KEY "$engine" create --pull=never --name "$name" \
  --network "$agents" --network "$uplink" --init --read-only --cap-drop ALL \
  --security-opt no-new-privileges --env GATEWAY_ADMIN_KEY \
  --add-host "api.github.com.:$upstream_ip" \
  --env GATEWAY_ADMIN_BIND=127.0.0.1:8081 --env GATEWAY_AGENT_BIND=0.0.0.0:8080 \
  "$image" >/dev/null
created_gateway=1
"$engine" start "$name" >/dev/null
"$engine" create --pull=never --name "$probe" --network "$agents" \
  --init --read-only --cap-drop ALL --security-opt no-new-privileges \
  "$image" sleep 300 >/dev/null
created_probe=1
"$engine" start "$probe" >/dev/null

admin_curl() {
  printf 'Authorization: Bearer %s\n' "$GATEWAY_ADMIN_KEY" |
    "$engine" exec -i "$name" curl --noproxy '*' --max-time 8 --silent --show-error -H @- "$@"
}
agent_curl() {
  "$engine" exec -i "$probe" curl --noproxy '*' --max-time 8 --silent --show-error "$@"
}

admin=http://127.0.0.1:8081
api="http://$name:8080/v1/proxy"
ready=0
for attempt in {1..15}; do
  if admin_curl --fail --output /dev/null "$admin/console" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.2
done
if (( ! ready )); then
  printf 'Gateway operator listener did not start.\n' >&2
  exit 1
fi
issued=$(admin_curl --fail --json '{"agent":"demo-reader","routes":["rust-repo"],"ttl_seconds":120}' "$admin/v1/keys")
key=$(jq -er '.key' <<<"$issued")
id=$(jq -er '.id' <<<"$issued")
unset issued

response=$(printf 'Authorization: Bearer %s\n' "$key" | agent_curl --fail -H @- "$api/rust-repo")
jq -e '.full_name == "rust-lang/rust"' >/dev/null <<<"$response"
printf 'Allowed request reached GitHub through the gateway.\n'

status=$(printf 'Authorization: Bearer %s\n' "$key" |
  agent_curl -H @- --output /dev/null --write-out '%{http_code}' "$api/tokio-repo")
[[ $status == 403 ]]
printf 'Out-of-scope route denied (403).\n'

# Check for an actual failed TCP connection, not just a failed HTTP response.
no_connect() {
  local result rc=0
  result=$(agent_curl --connect-timeout 2 --output /dev/null \
    --write-out '%{http_code} %{time_connect}' "$1" 2>/dev/null) || rc=$?
  [[ ( $rc == 7 || $rc == 28 ) && $result == '000 0.000000' ]]
}
no_connect "http://$name:8081/console"
no_connect "https://$upstream_ip/"
printf 'Agent could not connect to the admin listener or a public IPv4 address.\n'

admin_curl --fail --output /dev/null -X DELETE "$admin/v1/keys/$id"
status=$(printf 'Authorization: Bearer %s\n' "$key" |
  agent_curl -H @- --output /dev/null --write-out '%{http_code}' "$api/rust-repo")
[[ $status == 401 ]]
printf 'Revoked key rejected (401).\n'
