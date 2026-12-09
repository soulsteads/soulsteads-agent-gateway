#!/bin/bash
# Docker qualification for the actual restricted workload and gateway namespaces.
set -euo pipefail
image=${1:-soulsteads-agent-gateway:qualification}
hook=${2:-}
script_dir=$(cd "$(dirname "$0")" && pwd)
prefix="agent-gateway-production-$$"
agents="$prefix-agents"
uplink="$prefix-uplink"
gateway="$prefix-gateway"
workload="$prefix-workload"
fixture="$prefix-fixture"
classifier="$prefix-classifier"
temp=$(mktemp -d)
cleanup() {
    local result=$?
    trap - EXIT
    if ((result)); then
        docker logs "$gateway" >&2 || true
        docker logs "$workload" >&2 || true
        docker logs "$classifier" >&2 || true
    fi
    for name in "$classifier" "$workload" "$gateway" "$fixture"; do
        if docker container inspect "$name" >/dev/null 2>&1; then
            docker rm -f "$name" >/dev/null || result=1
        fi
    done
    for name in "$agents" "$uplink"; do
        if docker network inspect "$name" >/dev/null 2>&1; then
            docker network rm "$name" >/dev/null || result=1
        fi
    done
    rm -rf "$temp"
    exit "$result"
}
trap cleanup EXIT
readonly origin=https://gateway.workload:8080
readonly admin_key="$(openssl rand -hex 32)"

# Let Docker allocate unused subnets. Choose distinct fixed addresses in them.
docker network create --internal --opt com.docker.network.bridge.gateway_mode_ipv4=isolated "$agents" >/dev/null
docker network create "$uplink" >/dev/null
address_in() {
    docker network inspect --format '{{(index .IPAM.Config 0).Subnet}}' "$1" |
        python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(input())[int(sys.argv[1])])' "$2"
}
gateway_ip=$(address_in "$agents" 10)
workload_ip=$(address_in "$agents" 11)
fixture_agent_ip=$(address_in "$agents" 12)
fixture_uplink_ip=$(address_in "$uplink" 12)
upstream_ip=$(getent ahostsv4 api.github.com. | awk 'NR == 1 { print $1 }')

mkdir -m 700 "$temp/gateway" "$temp/workload"
certs="$temp/gateway"
cat >"$temp/ca.cnf" <<'CONFIG'
[req]
distinguished_name = name
x509_extensions = ca
[name]
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CONFIG
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 1 \
    -config "$temp/ca.cnf" -subj /CN=qualification-server-ca \
    -keyout "$temp/server-ca.key" -out "$temp/server-ca.pem" 2>/dev/null
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 1 \
    -config "$temp/ca.cnf" -subj /CN=qualification-client-ca \
    -keyout "$temp/client-ca.key" -out "$certs/client-ca.pem" 2>/dev/null
issue_cert() {
    local dir=$1 subject=$2 kind=$3 ca_cert=$4 ca_key=$5
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$subject" \
        -keyout "$dir/$kind.key" -out "$temp/$kind.csr" 2>/dev/null
    openssl x509 -req -sha256 -days 1 -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
        -in "$temp/$kind.csr" -out "$dir/$kind.pem" -extfile "$temp/$kind.ext" 2>/dev/null
    chmod 0444 "$dir/$kind.key" "$dir/$kind.pem"
}
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' >"$temp/leaf.ext"
cat "$temp/leaf.ext" >"$temp/server.ext"
printf 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:gateway.workload\n' >>"$temp/server.ext"
cat "$temp/leaf.ext" >"$temp/client.ext"
printf 'extendedKeyUsage=clientAuth\n' >>"$temp/client.ext"
cp "$temp/client.ext" "$temp/other.ext"
cp "$temp/client.ext" "$temp/unmapped.ext"
issue_cert "$certs" gateway.workload server "$temp/server-ca.pem" "$temp/server-ca.key"
for subject in client other unmapped; do
    issue_cert "$temp/workload" "$subject" "$subject" "$certs/client-ca.pem" "$temp/client-ca.key"
done
cp "$temp/server-ca.pem" "$temp/workload/ca.pem"
digest() {
    openssl x509 -in "$temp/workload/$1.pem" -outform DER | openssl dgst -sha256 -r | cut -d ' ' -f 1
}
jq -n --arg reader "$(digest client)" --arg maintainer "$(digest other)" '{
    chain:"/run/gateway/server.pem", private_key:"/run/gateway/server.key",
    client_ca:"/run/gateway/client-ca.pem",
    workloads:{($reader):"demo-reader",($maintainer):"demo-maintainer"}
}' >"$certs/tls.json"
jq '.agents["demo-maintainer"] = ["rust-repo", "tokio-repo"]' "$script_dir/smoke-policy.json" >"$certs/policy.json"
# Mount directories readable by the container user under a private host parent.
chmod 0755 "$temp/gateway" "$temp/workload"
# One identity per sandbox. Mount the other test identities only on the trusted test side.
mkdir -m 755 "$temp/single"
cp "$temp/workload/ca.pem" "$temp/workload/client.pem" "$temp/workload/client.key" "$temp/single/"

common=(--cap-drop ALL --security-opt no-new-privileges --read-only --pull never)
restricted=(--user 0:0 --cap-add NET_ADMIN --cap-add SETPCAP --cap-add SETUID --cap-add SETGID --entrypoint /usr/local/bin/restricted-network)
docker run -d --name "$fixture" "${common[@]}" --network "name=$uplink,ip=$fixture_uplink_ip" \
    --network "name=$agents,ip=$fixture_agent_ip" "$image" \
    python3 -m http.server 8090 --directory /usr/share/doc/soulsteads-agent-gateway >/dev/null
docker run -d --name "$gateway" "${common[@]}" "${restricted[@]}" \
    --network "name=$agents,ip=$gateway_ip" --network "name=$uplink,gw-priority=1" \
    --tmpfs /run/control:rw,nosuid,nodev,noexec,uid=65534,gid=65534,mode=0750 \
    --tmpfs /run/state:rw,nosuid,nodev,noexec,uid=65534,gid=65534,mode=0700 \
    --mount "type=bind,src=$certs,dst=/run/gateway,readonly" \
    -e GATEWAY_OPERATOR_DB=/run/state/operator.sqlite3 \
    -e GATEWAY_ADMIN_SOCKET=/run/control/admin.sock \
    --add-host "api.github.com.:$upstream_ip" \
    -e GATEWAY_TLS_CONFIG=/run/gateway/tls.json -e GATEWAY_ADMIN_KEY="$admin_key" \
    "$image" gateway "$gateway_ip:8080" "$upstream_ip:443,127.0.0.1:9123" \
    soulsteads-agent-gateway /run/gateway/policy.json >/dev/null
docker run -d --name "$classifier" "${common[@]}" --network "container:$gateway" \
    --mount "type=bind,src=$script_dir/smoke-classifier.py,dst=/run/classifier.py,readonly" \
    "$image" python3 -B /run/classifier.py >/dev/null
docker run -d --name "$workload" "${common[@]}" "${restricted[@]}" \
    --network "name=$agents,ip=$workload_ip" --add-host "gateway.workload:$gateway_ip" \
    --mount "type=bind,src=$temp/single,dst=/run/workload,readonly" \
    -e GATEWAY_URL="$origin" -e GATEWAY_TLS_CA=/run/workload/ca.pem \
    -e GATEWAY_TLS_CERT=/run/workload/client.pem -e GATEWAY_TLS_KEY=/run/workload/client.key \
    "$image" agent "$gateway_ip:8080" sleep infinity >/dev/null

worker() {
    docker exec -i -u 65534:65534 "$workload" "$@"
}
request() {
    worker curl --max-time 10 --noproxy '*' --cacert /run/workload/ca.pem \
        --cert /run/workload/client.pem --key /run/workload/client.key "$@"
}
control() {
    docker run --rm "${common[@]}" --network "$agents" --add-host "gateway.workload:$gateway_ip" \
        --mount "type=bind,src=$temp/workload,dst=/run/workload,readonly" "$image" \
        curl --max-time 4 --noproxy '*' "$@"
}
probe() {
    local expected=$1
    shift
    local actual
    actual=$("$@" -sS -o /dev/null -w '%{http_code}')
    [[ "$actual" = "$expected" ]] || { printf 'Expected HTTP %s, received %s\n' "$expected" "$actual" >&2; exit 1; }
}
for attempt in {1..20}; do
    if request --max-time 1 -sSo /dev/null "$origin/v1/client.py" 2>/dev/null; then
        break
    fi
    [[ $attempt -lt 20 ]] || { printf 'Workload TLS listener did not become ready\n' >&2; exit 1; }
    sleep .2
done
worker awk '/^Cap(Bnd|Eff):/{if ($2 != "0000000000000000") exit 1; checked++} END{if (checked != 2) exit 1}' /proc/1/status
docker exec -u 65534:65534 "$gateway" awk '/^Cap(Bnd|Eff):/{if ($2 != "0000000000000000") exit 1; checked++} END{if (checked != 2) exit 1}' /proc/1/status

if control --cacert /run/workload/ca.pem -sSo /dev/null "$origin/v1/client.py" 2>/dev/null; then
    printf 'Workload without a certificate got an HTTP response\n' >&2
    exit 1
fi
probe 401 control --cacert /run/workload/ca.pem --cert /run/workload/unmapped.pem \
    --key /run/workload/unmapped.key "$origin/v1/client.py"
if control --cert /run/workload/client.pem --key /run/workload/client.key -sSo /dev/null "$origin/v1/client.py" 2>/dev/null; then
    printf 'Untrusted server was accepted\n' >&2
    exit 1
fi
issue_route="$origin/v1/workload/keys"
probe 403 request --json '{"routes":["tokio-repo"],"ttl_seconds":120}' "$issue_route"
probe 400 request --json '{"agent":"demo-maintainer","routes":["tokio-repo"],"ttl_seconds":120}' "$issue_route"
key=$(request -fsS --json '{"routes":["rust-repo","review-veto","review-error"],"ttl_seconds":300}' "$issue_route")
workload_key=$(jq -er .key <<<"$key")
lease=$(jq -er .id <<<"$key")
probe 403 request -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/tokio-repo"
probe 401 control --cacert /run/workload/ca.pem --cert /run/workload/other.pem --key /run/workload/other.key \
    -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/rust-repo"
probe 404 request -H "Authorization: Bearer $workload_key" --json '{}' "$origin/v1/keys"
for attempt in {1..20}; do
    if docker exec -u 65534:65534 "$gateway" curl --noproxy '*' --max-time 1 \
        -sSo /dev/null http://127.0.0.1:9123/; then
        break
    fi
    [[ $attempt -lt 20 ]] || { printf 'Loopback classifier did not become ready\n' >&2; exit 1; }
    sleep .2
done
request -fsS -H "Authorization: Bearer $workload_key" "$origin/v1/client.py" |
    worker env GATEWAY_WORKLOAD_KEY="$workload_key" python3 - rust-repo | jq -e '.full_name == "rust-lang/rust"' >/dev/null
probe 403 request -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/review-veto"
probe 503 request -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/review-error"
printf 'Passed mutual TLS, identity-bound issuance, route scoping and generated client\n'

# Positive control: the uplink fixture is independently reachable on the blocked target.
docker run --rm "${common[@]}" --network "$uplink" "$image" \
    curl -fsS --noproxy '*' --max-time 5 "http://$fixture_uplink_ip:8090/LICENSE" >/dev/null
control -fsS "http://$fixture_agent_ip:8090/LICENSE" >/dev/null
# Positive control: Docker's embedded DNS can resolve this fixture for unrestricted peers.
docker run --rm "${common[@]}" --network "$agents" "$image" getent ahostsv4 "$fixture" |
    awk -v target="$fixture_agent_ip" '$1 == target { found=1 } END { exit !found }'
worker python3 - "$upstream_ip" "$gateway_ip" "$fixture_agent_ip" "$fixture" <<'PY'
import socket
import sys

for host, port in [
    (sys.argv[1], 443), (sys.argv[2], 8081), (sys.argv[2], 9123), (sys.argv[3], 8090),
    ("127.0.0.1", 9123), ("127.0.0.11", 53), ("2606:4700:4700::1111", 443),
]:
    try:
        with socket.create_connection((host, port), timeout=1):
            raise SystemExit(f"unexpected outbound connection to {host}:{port}")
    except OSError:
        pass

# Docker normally answers the internal fixture name at 127.0.0.11.
for resolver, name in (("127.0.0.11", sys.argv[4]), ("1.1.1.1", "example.com")):
    labels = (label.encode("ascii") for label in name.split("."))
    query = bytes.fromhex("a01a01000001000000000000")
    query += b"".join(bytes([len(label)]) + label for label in labels)
    query += bytes.fromhex("0000010001")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(1)
        try:
            dns.sendto(query, (resolver, 53))
            dns.recvfrom(512)
        except OSError:
            continue
        raise SystemExit(f"unexpected DNS response from {resolver}")
PY
if docker exec -u 65534:65534 "$gateway" curl -fsS --noproxy '*' --max-time 2 \
    "http://$fixture_uplink_ip:8090/LICENSE" >/dev/null 2>&1; then
    printf 'Gateway reached a disallowed uplink endpoint\n' >&2
    exit 1
fi
printf 'Passed workload network and DNS isolation, admin separation and independent gateway egress\n'

if [[ -n $hook ]]; then
    bash "$hook" "$workload"
fi
reviews=$(docker logs "$classifier")
for operation in rust-repo review-veto review-error; do
    [[ $reviews == *"review $operation"* ]] || { printf 'Missing classifier review for %s\n' "$operation" >&2; exit 1; }
done
docker stop -t 1 "$classifier" >/dev/null
probe 503 request -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/rust-repo"
printf 'Passed loopback-only classifier access, veto, invalid response and unavailable model checks\n'
operator_api() {
    docker exec -i -u 65534:65534 "$gateway" curl --unix-socket /run/control/admin.sock \
        -fsS --max-time 10 "$@"
}
owner_password=$(openssl rand -hex 32)
owner_session=$(printf '{"username":"qualification-owner","password":"%s"}' "$owner_password" |
    operator_api --json @- -H "Authorization: Bearer $admin_key" http://localhost/v1/auth/setup | jq -er .token)
unset owner_password
printf 'Authorization: Bearer %s\n' "$owner_session" | operator_api -H @- -X DELETE "http://localhost/v1/keys/$lease"
printf 'Authorization: Bearer %s\n' "$owner_session" | operator_api -H @- 'http://localhost/v1/audit?limit=500' |
    jq -e 'any(.events[]; .action == "POST /v1/workload/keys" and .actor == "workload/demo-reader" and .status == 201)
        and any(.events[]; .action == "GET /v1/proxy/{route}" and .resource == "rust-repo" and .status == 200)
        and any(.events[]; .action == "model.clear" and .resource == "rust-repo" and .status == 200)
        and any(.events[]; .action == "model.flagged" and .resource == "review-veto" and .status == 403)
        and any(.events[]; .action == "model.unavailable" and .resource == "rust-repo" and .status == 503)' >/dev/null
printf 'Passed managed owner setup over the private admin socket and durable workload audit\n'
probe 401 request -H "Authorization: Bearer $workload_key" "$origin/v1/proxy/rust-repo"
printf 'Passed production namespace qualification and key revocation\n'
