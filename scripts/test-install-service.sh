#!/usr/bin/env bash
# Unit lifecycle checks run in disposable trees. --live adds a unique transient user-manager fixture.
set -euo pipefail
umask 077

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ $# -lt 1 || $# -gt 2 || ( $# = 2 && $2 != --live ) ]]; then
    printf 'Usage: %s GATEWAY_BINARY [--live]\n' "$0" >&2
    exit 2
fi
candidate=$(realpath -- "$1")
[[ -x $candidate ]]
work=$(mktemp -d)
live_name=""
live_state=""
cleanup() {
    if [[ -n $live_name ]]; then
        systemctl --user stop "$live_name" 2>/dev/null || true
        systemctl --user disable --runtime "$live_name" 2>/dev/null || true
        systemctl --user daemon-reload
    fi
    if [[ -n $live_state && -d $live_state ]]; then
        find "$live_state" -depth -delete
    fi
    find "$work" -depth -delete
}
trap cleanup EXIT
# shellcheck source=scripts/install-service.sh
source "$script_dir/install-service.sh"

# Capture the actual scope templates before replacing the path and manager hooks.
scope=--user
# shellcheck disable=SC2218 # Use the installer implementation before replacing it with the fixture.
configure_scope
[[ $admin_port = 8081 && $agent_port = 8080 && $unit_binary = %h/.soulsteads/bin/* && $config_dir = "$HOME/.soulsteads/gateway" && $unit_config = %h/.soulsteads/gateway ]]
render_unit >"$work/user-template"
grep -Fxq 'LoadCredential=gateway.json:%h/.soulsteads/gateway/gateway.json' "$work/user-template"
grep -Fxq 'ExecStart="%h/.soulsteads/bin/soulsteads-agent-gateway" "%d/gateway.json"' "$work/user-template"
scope=--system
unit_config=/etc/soulsteads/gateway
unit_binary=/usr/local/libexec/$service/$service
admin_port=9081
agent_port=9080
render_unit >"$work/system-template"
grep -Fxq 'DynamicUser=yes' "$work/system-template"
grep -Fxq 'LoadCredential=gateway.json:/etc/soulsteads/gateway/gateway.json' "$work/system-template"
grep -Fxq 'Environment=GATEWAY_AGENT_BIND=127.0.0.1:9080' "$work/system-template"

configure_scope() {
    suite_dir="$work/$scope"
    config_dir="$suite_dir/config"
    unit_config="$config_dir"
    unit_dir="$work/$scope/units"
    bin_dir="$work/$scope/bin"
    unit_binary="$bin_dir/$service"
    admin_port=8081
    agent_port=8080
    if [[ $scope = --system ]]; then
        admin_port=9081
        agent_port=9080
    fi
    manager=(fixture_manager "$scope")
}

fixture_manager() {
    local fixture=$1
    shift
    printf '%s %s\n' "$fixture" "$*" >>"$work/systemctl.log"
    if [[ $1 = is-active ]]; then
        [[ -f $work/$fixture/running ]]
    elif [[ $1 = restart && -f $work/$fixture/fail-restart ]]; then
        rm -- "$work/$fixture/fail-restart"
        return 1
    elif [[ $1 = enable || $1 = restart ]]; then
        touch "$work/$fixture/running"
    elif [[ $1 = disable ]]; then
        rm -- "$work/$fixture/running"
    fi
}

# No privileged operations: fixture ownership stands in for the administrator.
# An existing restrictive ancestor fails closed, before creating Gateway files.
mkdir -m 0700 "$work/--system"
if (manage --system install "$candidate" >"$work/restricted-suite" 2>&1); then
    printf 'Installer unexpectedly accepted a shared root without sibling traversal.\n' >&2
    exit 1
fi
grep -Fq 'does not permit non-root service traversal' "$work/restricted-suite"
[[ $(stat -c %a "$work/--system") = 700 && ! -e $work/--system/config ]]
chmod 0777 "$work/--system"
if (manage --system install "$candidate" >"$work/writable-suite" 2>&1); then
    printf 'Installer unexpectedly accepted a writable shared root.\n' >&2
    exit 1
fi
grep -Fq 'Unsafe writable Soulsteads directory' "$work/writable-suite"
[[ $(stat -c %a "$work/--system") = 777 && ! -e $work/--system/config ]]
rmdir "$work/--system"

for fixture in --user --system; do
    config="$work/$fixture/config"
    if (manage "$fixture" install "$candidate" >"$work/no-policy" 2>&1); then
        printf 'Installer unexpectedly accepted missing Gateway policy.\n' >&2
        exit 1
    fi
    grep -Fq 'Save your Gateway policy' "$work/no-policy"
    [[ ! -e $config/bootstrap-key && ! -e $work/$fixture/running ]]
    if [[ $fixture = --system ]]; then
        # Gateway-first provisioning must let another service identity traverse
        # this ancestor to its own private directory. Evaluate POSIX mode bits
        # for a distinct non-root uid/gid (no sudo, root or real /etc writes).
        [[ $(stat -c %a "$work/$fixture") = 711 ]]
        [[ $(stat -c %a "$config") = 700 ]]
        sibling="$work/$fixture/router"
        mkdir -m 0700 "$sibling"
        printf 'sibling fixture policy\n' >"$sibling/config.yaml"
        chmod 0600 "$sibling/config.yaml"
        root_mode=$(stat -c %a "$work/$fixture")
        sibling_mode=$(stat -c %a "$sibling")
        sibling_file_mode=$(stat -c %a "$sibling/config.yaml")
        gateway_mode=$(stat -c %a "$config")
        # Sibling is owner of its own product directory, but not of the
        # suite ancestor or Gateway. Group/other traverse, not list/write.
        (( (8#$root_mode & 0077) == 0011 ))
        (( (8#$sibling_mode & 0700) == 0700 && (8#$sibling_file_mode & 0400) == 0400 ))
        (( (8#$gateway_mode & 0077) == 0 ))
        grep -Fxq 'sibling fixture policy' "$sibling/config.yaml"
    else
        [[ $(stat -c %a "$work/$fixture") = 700 ]]
    fi
    # Supply a policy explicitly; the example is test-only.
    install -m 0600 "$script_dir/../gateway.example.json" "$config/gateway.json"
    cp "$config/gateway.json" "$work/supplied-policy"
    if [[ $fixture = --user || $fixture = --system ]]; then
        mkdir -p -m 0700 "$work/$fixture/bin"
        printf 'unrelated command' >"$work/$fixture/bin/$service"
        chmod 0700 "$work/$fixture/bin/$service"
        if (manage "$fixture" install "$candidate" >/dev/null 2>&1); then
            printf 'Installer unexpectedly replaced an existing CLI.\n' >&2
            exit 1
        fi
        [[ $(cat "$work/$fixture/bin/$service") = 'unrelated command' ]]
        rm -- "$work/$fixture/bin/$service"
    fi
    (manage "$fixture" install "$candidate" >"$work/onboarding")
    cmp "$config/gateway.json" "$work/supplied-policy"
    unit="$work/$fixture/units/$service.service"
    binary="$work/$fixture/bin/$service"
    [[ $(stat -c %a "$config") = 700 && $(stat -c %a "$config/bootstrap-key") = 600 ]]
    grep -Eq '^[a-f0-9]{64}$' "$config/bootstrap-key"
    if grep -Fq -f "$config/bootstrap-key" "$work/onboarding"; then
        printf 'Installer printed the bootstrap credential.\n' >&2
        exit 1
    fi
    grep -Fq '/console' "$work/onboarding"
    grep -Fq 'confirm your agent’s assigned operations' "$work/onboarding"
    grep -Fq 'GATEWAY_ADMIN_KEY_FILE=%d/bootstrap-key' "$unit"
    grep -Fq 'RuntimeDirectoryMode=0700' "$unit"
    cp -- "$config/bootstrap-key" "$work/key-before"
    printf '\n' >>"$config/gateway.json"
    cp -- "$config/gateway.json" "$work/policy-before"
    touch "$config/state-sentinel"
    (manage "$fixture" install "$candidate" >/dev/null)
    cmp -- "$config/bootstrap-key" "$work/key-before"
    cmp -- "$config/gateway.json" "$work/policy-before"
    [[ -f $config/state-sentinel ]]
    if grep -Fq -- "$fixture restart" "$work/systemctl.log"; then
        printf 'An unchanged install restarted the service.\n' >&2
        exit 1
    fi

    # A distinct executable is sufficient for the mock lifecycle. It is never run.
    cp -- "$candidate" "$work/updated"
    printf '\n' >>"$work/updated"
    chmod 0755 "$work/updated"
    (manage "$fixture" update "$work/updated" >/dev/null)
    cmp -- "$binary" "$work/updated"
    cmp -- "$config/bootstrap-key" "$work/key-before"
    cmp -- "$config/gateway.json" "$work/policy-before"
    grep -Fq -- "$fixture restart $service.service" "$work/systemctl.log"
    touch "$work/$fixture/fail-restart"
    if (manage "$fixture" update "$candidate" >/dev/null 2>&1); then
        printf 'A failed restart was reported as a successful update.\n' >&2
        exit 1
    fi
    cmp -- "$binary" "$work/updated"
    cmp -- "$config/bootstrap-key" "$work/key-before"
    cmp -- "$config/gateway.json" "$work/policy-before"
    systemd-analyze verify --man=no --generators=no "$unit"

    (manage "$fixture" uninstall >/dev/null)
    [[ ! -e $unit && -f $config/state-sentinel ]]
    if [[ $fixture = --system ]]; then
        [[ ! -e $binary ]]
    else
        cmp -- "$binary" "$work/updated"
        # Shared user commands survive service uninstall; use the same existing binary.
        cp -- "$binary" "$work/reinstall"
    fi
    cmp -- "$config/bootstrap-key" "$work/key-before"
    cmp -- "$config/gateway.json" "$work/policy-before"
    if [[ $fixture = --user ]]; then
        (manage "$fixture" install "$work/reinstall" >/dev/null)
    else
        (manage "$fixture" install "$candidate" >/dev/null)
    fi
    cmp -- "$config/bootstrap-key" "$work/key-before"
    cmp -- "$config/gateway.json" "$work/policy-before"
    if [[ $fixture = --system ]]; then
        [[ $(stat -c %a "$work/$fixture") = 711 ]]
        [[ $(stat -c %a "$sibling") = 700 && $(stat -c %a "$sibling/config.yaml") = 600 ]]
        grep -Fxq 'sibling fixture policy' "$sibling/config.yaml"
        # A pre-existing traversal-capable mode is preserved as well.
        chmod 0755 "$work/$fixture"
        (manage "$fixture" install "$candidate" >/dev/null)
        [[ $(stat -c %a "$work/$fixture") = 755 ]]
        # An administrator's later restricted mode does not prevent removal.
        chmod 0700 "$work/$fixture"
        (manage "$fixture" uninstall >/dev/null)
        [[ $(stat -c %a "$work/$fixture") = 700 && ! -e $unit ]]
        grep -Fxq 'sibling fixture policy' "$sibling/config.yaml"
    fi
    printf 'Verified %s install, idempotence, update, uninstall, reinstall and unit syntax.\n' "$fixture"
done
if cmp -s "$work/--user/config/bootstrap-key" "$work/--system/config/bootstrap-key"; then
    printf 'The scopes reused the same bootstrap credential.\n' >&2
    exit 1
fi

if [[ ${2:-} = --live ]]; then
    # Run an instance of the rendered user unit with unique state and runtime directories.
    # A runtime link and isolated unit name avoid installed service changes.
    fixture_service="soulsteads-service-test-${work##*.}"
    live_name="$fixture_service.service"
    unit="$work/$live_name"
    live_state="${XDG_STATE_HOME:-$HOME/.local/state}/$fixture_service"
    scope=--user
    unit_binary=$candidate
    admin_port=0
    agent_port=0
    auto_config="$work/--user/config"
    unit_config=$auto_config
    render_unit |
        sed -e "s|%S/$service/|%S/$fixture_service/|g" -e "s|%t/$service/|%t/$fixture_service/|g" \
            -e "s|Directory=$service\$|Directory=$fixture_service|" -e "s|WorkingDirectory=%S/$service\$|WorkingDirectory=%S/$fixture_service|" >"$unit"
    systemctl --user link --runtime "$unit"
    systemctl --user start "$live_name"
    socket="$XDG_RUNTIME_DIR/$fixture_service/admin.sock"
    ready=false
    for ((remaining = 30; remaining > 0; remaining--)); do
        if [[ -S $socket ]] && curl --silent --fail --max-time 1 --unix-socket "$socket" http://localhost/v1/auth/status |
            jq -e '.mode == "setup"' >/dev/null; then
            ready=true
            break
        fi
        sleep .2
    done
    if [[ $ready = false ]]; then
        journalctl --user -u "$live_name" --no-pager -n 20 >&2
        exit 1
    fi
    password=$(openssl rand -hex 24)
    credentials=$(jq -nc --arg password "$password" '{username:"service-fixture",password:$password}')
    owner=$(
        printf 'Authorization: Bearer %s\n' "$(cat -- "$auto_config/bootstrap-key")" |
            curl --silent --fail --max-time 5 --unix-socket "$socket" -H @- --json "$credentials"                 http://localhost/v1/auth/setup | jq -er .token
    )
    printf 'Authorization: Bearer %s\n' "$owner" |
        curl --silent --fail --max-time 5 --unix-socket "$socket" -H @- http://localhost/v1/console/inventory |
        jq -e 'any(.routes[]; .name == "rust-repo")' >/dev/null
    api_address=$(journalctl --user -u "$live_name" --no-pager -o cat |
        sed -n 's/.*agent=\(127\.0\.0\.1:[0-9][0-9]*\).*/\1/p' | tail -n 1)
    [[ -n $api_address ]]
    demo_key=$(
        printf 'Authorization: Bearer %s\n' "$owner" |
            curl --silent --fail --max-time 5 --unix-socket "$socket" -H @- \
                --json '{"agent":"demo-reader","routes":["rust-repo"],"ttl_seconds":120}' \
                http://localhost/v1/keys | jq -er .key
    )
    printf 'Authorization: Bearer %s\n' "$demo_key" |
        curl --silent --fail --max-time 15 -H @- "http://$api_address/v1/proxy/rust-repo" |
        jq -e '.full_name == "rust-lang/rust"' >/dev/null
    printf 'Ran a disposable user-manager gateway through owner bootstrap, the private socket and an approved live GitHub demo read.\n'
fi
