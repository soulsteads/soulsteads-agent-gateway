#!/usr/bin/env bash
# Rehearse a verified upgrade and backup-based rollback with a disposable database.
set -euo pipefail

if [[ $# != 3 ]]; then
    printf 'Usage: %s PRIOR_BUNDLE CANDIDATE_BUNDLE TRUSTED_PUBLIC_KEY\n' "$0" >&2
    exit 2
fi

previous=$1 candidate=$2 trusted_key=$3
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
drill=$(mktemp -d)
name="gateway-release-drill-$$"
cleanup() {
    local status=$?
    trap - EXIT
    if docker container inspect "$name" >/dev/null 2>&1; then
        if ((status)); then
            docker logs "$name" >&2 || true
        fi
        docker rm --force "$name" >/dev/null || status=1
    fi
    rm -rf -- "$drill"
    exit "$status"
}
trap cleanup EXIT
umask 077

"$script_dir/release.sh" load "$previous" "$trusted_key"
"$script_dir/release.sh" load "$candidate" "$trusted_key"
old_image=$(jq -er .image "$previous/release.json")
new_image=$(jq -er .image "$candidate/release.json")
old_id=$(jq -er .image_id "$previous/release.json")
new_id=$(jq -er .image_id "$candidate/release.json")
[[ "$old_image" != "$new_image" && "$old_id" != "$new_id" ]] || {
    printf 'Supply different prior and candidate images with unique release tags.\n' >&2
    exit 1
}

mkdir "$drill/tampered"
cp --reflink=auto -- "$candidate/"{image.tar,release.json,dependencies.sbom.cdx.json,image.sbom.cdx.json,dependencies.scan.json,image.scan.json,SHA256SUMS,SHA256SUMS.sig} "$drill/tampered/"
printf '\n' >>"$drill/tampered/release.json"
if "$script_dir/release.sh" load "$drill/tampered" "$trusted_key" >"$drill/tampered-metadata.log" 2>&1; then
    printf 'The release loader accepted changed release metadata.\n' >&2
    exit 1
fi
cp -- "$candidate/release.json" "$drill/tampered/release.json"
printf X >>"$drill/tampered/image.tar"
if "$script_dir/release.sh" load "$drill/tampered" "$trusted_key" >"$drill/tampered-image.log" 2>&1; then
    printf 'The release loader accepted a changed image archive.\n' >&2
    exit 1
fi
printf 'Verified signature, manifest and artifacts. Tampered metadata and archive were rejected.\n'

mkdir "$drill/state" "$drill/backup" "$drill/restored"
bootstrap=$(openssl rand -hex 32)
password=$(openssl rand -hex 24)
credentials=$(jq -nc --arg password "$password" '{username:"release-owner",password:$password}')

control() {
    local path=$1
    shift
    docker exec -i "$name" curl --noproxy '*' --max-time 4 -sS "$@" "http://127.0.0.1:8081$path"
}

authenticated() {
    local token=$1
    shift
    printf 'Authorization: Bearer %s\n' "$token" | control "$@" -H @-
}

start() {
    local image=$1 state=$2
    docker run --detach --name "$name" --network none --cap-drop ALL --security-opt no-new-privileges \
        --read-only --pull never --user "$(id -u):$(id -g)" \
        --mount "type=bind,src=$state,dst=/run/state" \
        --env "GATEWAY_ADMIN_KEY=$bootstrap" --env GATEWAY_OPERATOR_DB=/run/state/operator.sqlite3 "$image" >/dev/null
    local remaining
    for ((remaining = 30; remaining > 0; remaining--)); do
        if control /v1/auth/status --fail >/dev/null 2>&1; then return; fi
        sleep .2
    done
    printf 'Gateway failed to become ready for %s\n' "$image" >&2
    exit 1
}

stop() {
    docker stop --time 5 "$name" >/dev/null
    docker rm "$name" >/dev/null
}

login() {
    control /v1/auth/login --fail --json "$credentials" | jq -er .token
}

rules() {
    authenticated "$1" /v1/rules --fail | jq -e --argjson expected "$2" '.revision == $expected' >/dev/null
}

write_rules() {
    local token=$1 revision=$2 mode=$3
    local data
    data=$(jq -nc --argjson revision "$revision" --arg mode "$mode" \
        '{revision:$revision,default:{mode:$mode,rules:[]},agents:{}}')
    authenticated "$token" /v1/rules --fail -X PUT --json "$data" |
        jq -e --argjson revision "$((revision + 1))" '.revision == $revision' >/dev/null
}

start "$old_image" "$drill/state"
prior_token=$(authenticated "$bootstrap" /v1/auth/setup --fail --json "$credentials" | jq -er .token)
write_rules "$prior_token" 0 denylist
prior_request=$(authenticated "$prior_token" '/v1/audit?limit=50' --fail |
    jq -er '.events[] | select(.action == "PUT /v1/rules" and .status == 200) | .request_id')
stop
cp -p -- "$drill/state/operator.sqlite3" "$drill/backup/"

start "$new_image" "$drill/state"
status=$(authenticated "$prior_token" /v1/rules -o /dev/null -w '%{http_code}')
[[ "$status" = 401 ]]
new_token=$(login)
rules "$new_token" 1
authenticated "$new_token" '/v1/audit?limit=100' --fail |
    jq -e --arg request "$prior_request" 'any(.events[]; .request_id == $request and .status == 200)' >/dev/null
write_rules "$new_token" 1 allowlist
rules "$new_token" 2
stop
printf 'Upgrade preserved owner access, request rules and prior audit evidence.\n'

cp -p -- "$drill/backup/operator.sqlite3" "$drill/restored/"
start "$old_image" "$drill/restored"
rollback_token=$(login)
rules "$rollback_token" 1
authenticated "$rollback_token" '/v1/audit?limit=100' --fail |
    jq -e --arg request "$prior_request" 'any(.events[]; .request_id == $request and .status == 200)' >/dev/null
stop
printf 'Rollback started the verified prior image with the pre-upgrade database snapshot.\n'
