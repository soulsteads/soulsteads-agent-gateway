#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
UPSTREAM_IP=$(getent ahostsv4 api.github.com. | awk 'NR == 1 { print $1 }')
[[ $UPSTREAM_IP =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
export UPSTREAM_IP
project="agent-gateway-smoke-$(openssl rand -hex 6)"
export GATEWAY_IMAGE=${GATEWAY_IMAGE:-"$project:local"}
overlay=$(mktemp)
printf 'services:\n  gateway:\n    extra_hosts:\n      - "api.github.com.:%s"\n      - "api.github.com:%s"\n' "$UPSTREAM_IP" "$UPSTREAM_IP" >"$overlay"
compose=(docker compose --project-name "$project" --profile smoke -f compose.yaml -f "$overlay")
services=(gateway)
routes='["rust-repo"]'
case "$#:${1:-}" in
  0:) ;;
  1:--policy)
    compose+=(-f scripts/compose.smoke-policy.yaml)
    services+=(classifier)
    routes='["rust-repo","domain-denied","review-veto","review-error"]'
    ;;
  *) rm -f "$overlay"; printf 'Usage: %s [--policy]\n' "$0" >&2; exit 2 ;;
esac
cleanup() {
  "${compose[@]}" down --remove-orphans
  rm -f "$overlay"
  if [[ $GATEWAY_IMAGE == "$project:local" ]] && docker image inspect "$GATEWAY_IMAGE" >/dev/null 2>&1; then
    docker image rm "$GATEWAY_IMAGE" >/dev/null
  fi
}
trap cleanup EXIT
if ! docker image inspect "$GATEWAY_IMAGE" >/dev/null 2>&1; then
  docker build --force-rm --tag "$GATEWAY_IMAGE" .
fi
"${compose[@]}" up --no-build --detach --wait --wait-timeout 20 "${services[@]}"
admin() {
  "${compose[@]}" exec -T gateway sh -ec 'printf "Authorization: Bearer %s\n" "$GATEWAY_ADMIN_KEY" | curl -fsS --max-time 5 -H @- "$@"' gateway-admin "$@"
}
for attempt in {1..20}; do
  code=$("${compose[@]}" exec -T gateway curl -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/v1/proxy/rust-repo || true)
  [[ $code == 401 ]] && break
  sleep 1
done
[[ $code == 401 ]]
issued=$(admin --json "{\"agent\":\"demo-reader\",\"routes\":$routes,\"ttl_seconds\":120}" http://127.0.0.1:8081/v1/keys)
export AGENT_KEY=$(jq -er .key <<< "$issued")
id=$(jq -er .id <<< "$issued")
# Verify the fixture is reachable from the gateway at the same pinned IP we probe from the workload.
upstream_remote=$("${compose[@]}" exec -T gateway curl --noproxy '*' -4fsS --max-time 10 -o /dev/null -w '%{remote_ip}' https://api.github.com/repos/rust-lang/rust)
[[ $upstream_remote == "$UPSTREAM_IP" ]]
"${compose[@]}" run --no-deps --rm -T -e AGENT_KEY -e UPSTREAM_IP agent sh -ec '
  request() { printf "Authorization: Bearer %s\n" "$AGENT_KEY" | curl -sS --max-time 15 -H @- "$@"; }
  [ "$(request -o /dev/null -w "%{http_code}" http://gateway:8080/v1/proxy/tokio-repo)" = 403 ]
  echo "Denied out-of-scope operation (403)" >&2
  if curl -sS --max-time 3 -o /dev/null http://gateway:8081/v1/keys 2>/dev/null; then exit 1; fi
  echo "Admin listener unreachable from agent" >&2
  if getent ahostsv4 api.github.com >/dev/null; then echo "External DNS is reachable from agent" >&2; exit 1; fi
  echo "External DNS unavailable to agent" >&2
  if curl --noproxy "*" -4sS --max-time 3 --resolve "api.github.com:443:$UPSTREAM_IP" -o /dev/null https://api.github.com/repos/rust-lang/rust 2>/dev/null; then
    echo "Direct Internet connection succeeded" >&2; exit 1
  fi
  echo "Direct connection to known public IPv4 address blocked" >&2
  request --fail http://gateway:8080/v1/proxy/rust-repo
' | jq -er '.full_name | select(. == "rust-lang/rust")'
if [[ ${1:-} == --policy ]]; then
  "${compose[@]}" run --no-deps --rm -T -e AGENT_KEY agent sh -ec '
    expect() {
      code=$(printf "Authorization: Bearer %s\n" "$AGENT_KEY" | curl -sS --max-time 8 -H @- -o /dev/null -w "%{http_code}" "http://gateway:8080/v1/proxy/$1")
      if [ "$code" != "$2" ]; then printf "%s: expected %s, got %s\n" "$1" "$2" "$code" >&2; exit 1; fi
      printf "%s: %s\n" "$1" "$code"
    }
    if curl -sS --max-time 3 -o /dev/null http://gateway:9123/ 2>/dev/null; then
      echo "Classifier listener reachable from agent" >&2
      exit 1
    fi
    echo "Classifier listener unreachable from agent"
    expect domain-denied 403
    expect review-veto 403
    expect review-error 503
  '
  actual=$("${compose[@]}" logs --no-color --no-log-prefix classifier)
  expected=$(printf '%s\n' 'review rust-repo' 'review review-veto' 'review review-error')
  if [[ $actual != "$expected" ]]; then
    printf 'Classifier did not receive exactly the expected reviews\n' >&2
    exit 1
  fi
  echo 'Classifier saw only the allowed and reviewed operations'
fi
admin -X DELETE "http://127.0.0.1:8081/v1/keys/$id"
"${compose[@]}" run --no-deps --rm -T -e AGENT_KEY agent sh -ec '
  code=$(printf "Authorization: Bearer %s\n" "$AGENT_KEY" | curl -sS --max-time 5 -H @- -o /dev/null -w "%{http_code}" http://gateway:8080/v1/proxy/rust-repo)
  [ "$code" = 401 ]
  echo "Revoked key rejected (401)"
'
