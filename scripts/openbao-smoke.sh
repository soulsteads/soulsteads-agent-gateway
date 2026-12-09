#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

engine=${CONTAINER_ENGINE:-docker}
image=${OPENBAO_FIXTURE_IMAGE:-docker.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9}
umask 077
tmp=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then "$engine" rm -f "$container" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# The leaf and its trust anchor are generated just for this disposable server.
openssl req -x509 -newkey rsa:2048 -noenc -keyout "$tmp/tls.key" -out "$tmp/tls.pem" \
  -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
  -addext basicConstraints=critical,CA:FALSE >/dev/null 2>&1
cat > "$tmp/server.hcl" <<'HCL'
disable_mlock = true
api_addr = "https://127.0.0.1:8200"
storage "inmem" {}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/fixture/tls.pem"
  tls_key_file = "/fixture/tls.key"
}
HCL
user_namespace=()
if [[ "${engine##*/}" == podman ]]; then user_namespace=(--userns keep-id); fi
container=$("$engine" run -d --entrypoint bao --cap-drop ALL \
  "${user_namespace[@]}" --user "$(id -u):$(id -g)" --publish 127.0.0.1::8200 --volume "$tmp:/fixture:ro" "$image" server -config=/fixture/server.hcl)
endpoint="https://$("$engine" port "$container" 8200/tcp)"
bao() {
  curl --silent --show-error --cacert "$tmp/tls.pem" --connect-timeout 1 --max-time 5 "$@"
}
ready=0
for _ in {1..30}; do
  if bao "$endpoint/v1/sys/health" --output "$tmp/health" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then "$engine" logs "$container" >&2; exit 1; fi

bao --fail -X PUT -H 'Content-Type: application/json' \
  --data '{"secret_shares":1,"secret_threshold":1}' "$endpoint/v1/sys/init" > "$tmp/init"
python3 - "$tmp" <<'PY'
import json
import pathlib
import sys
directory = pathlib.Path(sys.argv[1])
init = json.loads((directory / "init").read_text())
(directory / "unseal").write_text(json.dumps({"key": init["keys_base64"][0]}))
(directory / "root-header").write_text("X-Vault-Token: " + init["root_token"] + "\n")
PY
bao --fail -X PUT -H 'Content-Type: application/json' --data-binary "@$tmp/unseal" \
  "$endpoint/v1/sys/unseal" > /dev/null
root() {
  bao --fail -H "@$tmp/root-header" -H 'Content-Type: application/json' "$@"
}
root -X POST --data '{"type":"kv","options":{"version":"2"}}' "$endpoint/v1/sys/mounts/secret" > /dev/null
for role in reader writer; do
  python3 - "$role" > "$tmp/policy.json" <<'PY'
import json
import sys
paths = ["api/service", "oauth/client", "web/account", "totp/account"]
capabilities = '["read"]' if sys.argv[1] == "reader" else '["create", "update"]'
policy = "\n".join('path "secret/data/' + path + '" { capabilities = ' + capabilities + " }" for path in paths)
print(json.dumps({"policy": policy}))
PY
  root -X PUT --data-binary "@$tmp/policy.json" "$endpoint/v1/sys/policies/acl/fixture-$role" > /dev/null
  root -X POST --data "{\"policies\":[\"fixture-$role\"],\"no_default_policy\":true,\"ttl\":\"10m\"}" \
    "$endpoint/v1/auth/token/create" | python3 -c 'import json,sys; print(json.load(sys.stdin)["auth"]["client_token"])' > "$tmp/$role"
done

# A write by the gateway's scoped reader must fail before the fixture uses it.
printf 'X-Vault-Token: %s\n' "$(cat "$tmp/reader")" > "$tmp/reader-header"
status=$(bao -o /dev/null -w '%{http_code}' -X POST -H "@$tmp/reader-header" \
  -H 'Content-Type: application/json' --data '{"data":{"record":{}}}' "$endpoint/v1/secret/data/api/service")
[[ "$status" == 403 ]]

GATEWAY_PROVIDER_FIXTURE_BAO_ADDR="$endpoint" \
GATEWAY_PROVIDER_FIXTURE_BAO_CA="$tmp/tls.pem" \
GATEWAY_PROVIDER_FIXTURE_BAO_READER_FILE="$tmp/reader" \
GATEWAY_PROVIDER_FIXTURE_BAO_WRITER_FILE="$tmp/writer" \
cargo test --locked provider_fixture
