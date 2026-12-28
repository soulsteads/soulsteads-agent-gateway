#!/usr/bin/env bash
# Smoke-test a local image without an upstream, host ports, or real credentials.
set -euo pipefail

if [[ $# != 1 || $1 == -* ]]; then
  printf 'Usage: bash %s LOCAL_IMAGE\n' "$0" >&2
  exit 2
fi
image=$1
name="agent-gateway-package-$(openssl rand -hex 8)"
export GATEWAY_ADMIN_KEY
GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
container=$(docker create --pull=never --name "$name" --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --env GATEWAY_ADMIN_KEY "$image")
unset GATEWAY_ADMIN_KEY
cleanup() {
  local rc=$?
  docker rm -f "$container" >/dev/null || rc=1
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker start "$container" >/dev/null
request() {
  docker exec "$container" curl --noproxy '*' --silent --show-error --max-time 2 "$@"
}
ready=0
for _ in {1..25}; do
  if request --fail --output /dev/null http://127.0.0.1:8081/console 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.2
done
if (( ! ready )); then
  printf 'Packaged gateway did not serve the operator console.\n' >&2
  docker logs "$container" >&2
  exit 1
fi

status() { request --output /dev/null --write-out '%{http_code}' "$1"; }
assert_status() {
  local expected=$1 actual
  actual=$(status "$2")
  if [[ $actual != "$expected" ]]; then
    printf 'Expected HTTP %s from %s; got %s.\n' "$expected" "$2" "$actual" >&2
    return 1
  fi
}
assert_status 401 http://127.0.0.1:8080/v1/proxy/rust-repo
assert_status 404 http://127.0.0.1:8080/console
docker exec "$container" sh -ec '
  test -x /usr/local/bin/restricted-network
  test -r /usr/share/doc/soulsteads-agent-gateway/LICENSE
  test -r /usr/share/doc/soulsteads-agent-gateway/NOTICE
'
printf 'Packaged gateway served the console and kept workload access closed with no network.\n'
