#!/bin/bash
# This entrypoint runs before any gateway or workload code in a new network namespace.
set -euo pipefail

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

endpoint() {
    local field
    [[ $1 =~ ^((0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})):([1-9][0-9]{0,4})$ ]] ||
        die 'Expected an IPv4 address and TCP port'
    address=${BASH_REMATCH[1]}
    port=${BASH_REMATCH[6]}
    for field in "${BASH_REMATCH[@]:2:4}"; do
        [[ $field -le 255 ]] || die 'Invalid IPv4 address'
    done
    [[ $port -le 65535 ]] || die 'Invalid TCP port'
}

[[ $# -ge 3 ]] || die 'Usage: restricted-network agent <gateway-ip:port> <command ...> or restricted-network gateway <ingress-ip:port> <egress-ip:port,...> <command ...>'
mode=$1
endpoint "$2"
inbound=()
outbound=()
shift 2
case "$mode" in
    agent)
        outbound+=("ip daddr $address tcp dport $port accept")
        ;;
    gateway)
        [[ -s ${GATEWAY_TLS_CONFIG:-} ]] || die 'Gateway TLS configuration is required'
        export GATEWAY_PRODUCTION=1
        export GATEWAY_AGENT_BIND=$address:$port GATEWAY_ADMIN_BIND=127.0.0.1:8081
        inbound+=("ip daddr $address tcp dport $port accept")
        IFS=, read -r -a pins <<<"$1"
        shift
        for pin in "${pins[@]}"; do
            endpoint "$pin"
            if [[ $address = 127.0.0.1 ]]; then
                inbound+=("iifname \"lo\" ip daddr 127.0.0.1 tcp dport $port accept")
                outbound+=("oifname \"lo\" ip daddr 127.0.0.1 tcp dport $port accept")
            else
                outbound+=("ip daddr $address tcp dport $port accept")
            fi
        done
        ;;
    *)
        die 'Unknown network restriction mode'
        ;;
esac
[[ $# -ge 1 ]] || die 'A process command is required'

# The inet table covers IPv4 and IPv6. OUTPUT is evaluated before Docker's
# resolver DNAT so the embedded resolver cannot be queried, even by address.
{
    cat <<NFT
table inet gateway_boundary {
    chain incoming {
        type filter hook input priority filter; policy drop;
        ct state established accept
NFT
    printf '        %s\n' "${inbound[@]}"
    cat <<NFT
    }
    chain outgoing {
        type filter hook output priority -150; policy drop;
        ct state established accept
NFT
    printf '        %s\n' "${outbound[@]}"
    cat <<NFT
    }
    chain forwarding {
        type filter hook forward priority filter; policy drop;
    }
}
NFT
} | nft -f -

# Closing the bounding set also prevents regaining capabilities via exec.
exec setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
    --ambient-caps=-all --bounding-set=-all --no-new-privs -- "$@"
