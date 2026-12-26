#!/usr/bin/env bash
# Install the configured Gateway as a regular systemd unit.
set -euo pipefail
umask 077

service=soulsteads-agent-gateway
marker="# Installed by Soulsteads Agent Gateway's install-service.sh"

usage() {
    cat >&2 <<'USAGE'
Install the Soulsteads Agent Gateway service to give agents scoped access to external tools.

Usage: install-service.sh --user|--system install|update [BINARY]
       install-service.sh --user|--system uninstall

--user manages your own systemd instance. Run --system as root (for example via sudo).
Pass the installed Gateway binary, or put it on PATH. Save your private policy before installing.
Uninstall removes the managed unit (and system-service copy). Shared user commands, configuration and state are preserved.
Documentation: https://github.com/soulsteads/soulsteads-agent-gateway/blob/main/docs/service.md
USAGE
    exit 2
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

# The scope determines the files and ports. The two demo scopes can run together.
configure_scope() {
    if [[ $scope = --user ]]; then
        [[ $EUID != 0 ]] || fail "Run --user as the intended unprivileged user."
        local config_home=${XDG_CONFIG_HOME:-$HOME/.config}
        suite_dir="$HOME/.soulsteads"
        config_dir="$suite_dir/gateway"
        unit_config="%h/.soulsteads/gateway"
        unit_dir="$config_home/systemd/user"
        bin_dir="$suite_dir/bin"
        unit_binary="%h/.soulsteads/bin/$service"
        admin_port=8081
        agent_port=8080
        manager=(systemctl --user)
    else
        [[ $EUID = 0 ]] || fail "Run --system with sudo or as root."
        suite_dir="/etc/soulsteads"
        config_dir="$suite_dir/gateway"
        unit_config="$config_dir"
        unit_dir=/etc/systemd/system
        bin_dir="/usr/local/libexec/$service"
        unit_binary="$bin_dir/$service"
        admin_port=9081
        agent_port=9080
        manager=(systemctl)
    fi
    [[ $config_dir = /* && $unit_dir = /* && $bin_dir = /* ]] ||
        fail "Configuration, unit and executable directories must use absolute paths."
}

render_unit() {
    printf '%s\n' "$marker"
    cat <<UNIT
[Unit]
Description=Soulsteads Agent Gateway
After=network.target

[Service]
Type=exec
ExecStart="$unit_binary" "%d/gateway.json"
LoadCredential=bootstrap-key:$unit_config/bootstrap-key
LoadCredential=gateway.json:$unit_config/gateway.json
Environment=GATEWAY_ADMIN_KEY_FILE=%d/bootstrap-key
Environment=GATEWAY_OPERATOR_DB=%S/$service/operator.sqlite3
Environment=GATEWAY_ADMIN_SOCKET=%t/$service/admin.sock
Environment=GATEWAY_ADMIN_BIND=127.0.0.1:$admin_port
Environment=GATEWAY_AGENT_BIND=127.0.0.1:$agent_port
Environment=GATEWAY_PRODUCTION=0
Environment=NO_COLOR=1
UnsetEnvironment=GATEWAY_ADMIN_KEY GATEWAY_TLS_CONFIG GATEWAY_OPERATOR_SSO_CONFIG GATEWAY_OPERATOR_SSO_KEY GATEWAY_OPERATOR_SSO_KEY_FILE
WorkingDirectory=%S/$service
StateDirectory=$service
StateDirectoryMode=0700
RuntimeDirectory=$service
RuntimeDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Restart=on-failure
RestartSec=2s
UNIT
    if [[ $scope = --system ]]; then
        cat <<'UNIT'
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
UNIT
    fi
    printf '\n[Install]\n'
    if [[ $scope = --user ]]; then
        printf 'WantedBy=default.target\n'
    else
        printf 'WantedBy=multi-user.target\n'
    fi
}

resolve_binary() {
    local supplied=${1:-} found
    if [[ -n $supplied ]]; then
        printf '%s\n' "$supplied"
    elif found=$(command -v "$service"); then
        printf '%s\n' "$found"
    else
        fail "Install the released Gateway first, then pass its executable or put it on PATH."
    fi
}

secure_suite_dir() {
    local directory=$1 shared_system=${2:-false} mode create_mode=0700
    [[ $shared_system != true ]] || create_mode=0711
    [[ ! -L $directory ]] || fail "Unsafe Soulsteads directory: $directory."
    if [[ ! -e $directory ]]; then
        mkdir -m "$create_mode" -- "$directory"
    fi
    [[ -d $directory && ! -L $directory && -O $directory ]] ||
        fail "Unsafe Soulsteads directory: $directory."
    mode=$(stat -c %a -- "$directory")
    (( (8#$mode & 0022) == 0 )) ||
        fail "Unsafe writable Soulsteads directory: $directory."
    if [[ $shared_system = true ]] && (( (8#$mode & 0011) != 0011 )); then
        fail "Existing shared system directory $directory does not permit non-root service traversal. Ask the administrator to review its contents and deliberately provision root-owned mode 0711 (or an existing non-writable mode granting group/other traversal); keep product directories private. No permissions were changed."
    fi
}

secure_file() {
    local path=$1
    [[ -f $path && ! -L $path && -O $path ]] || fail "Expected an owned regular file at $path."
}

make_config() {
    [[ -e $config_dir/gateway.json || -L $config_dir/gateway.json ]] ||
        fail "Save your Gateway policy to $config_dir/gateway.json before installing the service."
    secure_file "$config_dir/gateway.json"
    chmod 0600 -- "$config_dir/gateway.json"

    if [[ -e $config_dir/bootstrap-key || -L $config_dir/bootstrap-key ]]; then
        secure_file "$config_dir/bootstrap-key"
        chmod 0600 -- "$config_dir/bootstrap-key"
    else
        local key_tmp
        key_tmp=$(mktemp -- "$config_dir/.bootstrap.XXXXXXXX")
        if ! openssl rand -hex 32 >"$key_tmp"; then
            rm -- "$key_tmp"
            fail "Could not generate a bootstrap credential."
        fi
        mv -T -- "$key_tmp" "$config_dir/bootstrap-key"
    fi
}

show_next_steps() {
    local manager_name="systemctl --user" key_command="cat"
    if [[ $scope = --system ]]; then
        manager_name="sudo systemctl"
        key_command="sudo cat"
    fi
    printf '\nOpen http://127.0.0.1:%s/console on this host.\n' "$admin_port"
    printf 'If the console asks for first-time setup, retrieve the key privately with:\n  %s -- %q\n' \
        "$key_command" "$config_dir/bootstrap-key"
    printf 'Create your owner, then confirm your agent’s assigned operations before issuing a workload key.\n'
    printf 'Service status: %s status %s.service\n' "$manager_name" "$service"
    printf 'Policy: %s/gateway.json\n' "$config_dir"
    printf 'The starter listens only on loopback. For teams and isolated workloads, see docs/service.md and docs/containers.md.\n'
}

activate_unit() {
    local reload=$1 restart=$2
    if [[ $reload = true ]]; then
        "${manager[@]}" daemon-reload || return
    fi
    "${manager[@]}" enable --now "$service.service" || return
    if [[ $restart = true ]]; then
        "${manager[@]}" restart "$service.service"
    fi
}

restore_file() {
    local target=$1 previous=$2
    if [[ -e $previous ]]; then
        mv -T -- "$previous" "$target"
    elif [[ -e $target ]]; then
        rm -- "$target"
    fi
}

manage() {
    [[ $# -ge 2 && $# -le 3 ]] || usage
    scope=$1
    case "$scope" in --user|--system) ;; *) usage ;; esac
    local action=$2
    case "$action" in install|update) ;; uninstall) [[ $# = 2 ]] || usage ;; *) usage ;; esac

    configure_scope
    local unit="$unit_dir/$service.service" binary="$bin_dir/$service"
    local lock_fd
    "${manager[@]}" show --property=Version --value >/dev/null ||
        fail "The selected systemd manager is unavailable."
    if [[ -e $unit || -L $unit ]]; then
        secure_file "$unit"
        head -n 1 -- "$unit" | grep -Fxq -- "$marker" ||
            fail "Refusing to replace or remove the unmanaged unit at $unit."
        grep -Fxq -- "ExecStart=\"$unit_binary\" \"%d/gateway.json\"" "$unit" &&
            grep -Fxq -- "LoadCredential=gateway.json:$unit_config/gateway.json" "$unit" ||
            fail "Refusing to modify a unit that uses another installation layout."
    fi
    if [[ $action = uninstall && ! -f $unit ]]; then
        printf 'No managed unit is installed. Configuration and state remain.\n'
        return
    fi
    if [[ $action = update && ! -f $unit ]]; then
        fail "Install the service before updating it."
    fi

    [[ ! -L $config_dir ]] || fail "Configuration directory must not be a symbolic link."
    # A system suite ancestor is shared by independent service identities.
    # Only a fresh ancestor gets traverse-only permissions; never broaden an
    # existing directory. Uninstall must remain possible on a restricted host.
    if [[ $scope = --system && $action != uninstall ]]; then
        secure_suite_dir "$suite_dir" true
    else
        secure_suite_dir "$suite_dir"
    fi
    mkdir -p -- "$config_dir"
    [[ -O $config_dir ]] || fail "Configuration directory must be owned by the installer."
    chmod 0700 -- "$config_dir"
    [[ ! -L $config_dir/.install.lock ]] || fail "Invalid installer lock."
    exec {lock_fd}>"$config_dir/.install.lock"
    flock -x "$lock_fd"

    if [[ $action = uninstall ]]; then
        "${manager[@]}" disable --now "$service.service"
        rm -- "$unit"
        if [[ $scope = --system && ( -e $binary || -L $binary ) ]]; then
            secure_file "$binary"
            rm -- "$binary"
        fi
        "${manager[@]}" daemon-reload
        printf 'Service uninstalled. Configuration, bootstrap credential and state were preserved.\n'
        return
    fi

    local input unit_stage binary_stage unit_changed=false binary_changed=false restart=false
    input=$(resolve_binary "${3:-}")
    [[ -f $input && -x $input ]] || fail "The gateway executable is missing or not executable: $input"
    if [[ $scope = --user ]]; then
        secure_suite_dir "$bin_dir"
    fi
    if [[ -e $binary || -L $binary ]]; then
        secure_file "$binary"
        if [[ $action != update ]]; then
            cmp -s -- "$input" "$binary" && [[ -x $binary ]] ||
                fail "Refusing to overwrite $binary; select an identical installed CLI or explicitly update the managed service."
        fi
    fi
    make_config
    mkdir -p -- "$unit_dir"
    if [[ $scope = --system ]]; then
        [[ ! -L $bin_dir ]] || fail "Executable directory must not be a symbolic link."
        install -d -m 0755 -- "$bin_dir"
    else
        secure_suite_dir "$bin_dir"
    fi
    if [[ -e $binary || -L $binary ]]; then
        secure_file "$binary"
    fi
    unit_stage=$(mktemp -- "$unit_dir/.gateway-unit.XXXXXXXX")
    binary_stage=$(mktemp -- "$bin_dir/.gateway-binary.XXXXXXXX")
    local cleanup old_unit="$unit_stage.previous" old_binary="$binary_stage.previous"
    # shellcheck disable=SC2016 # The staged filenames are escaped for the deferred trap.
    printf -v cleanup 'for stage in %q %q %q %q; do [[ ! -e "$stage" ]] || rm -- "$stage"; done' \
        "$unit_stage" "$binary_stage" "$old_unit" "$old_binary"
    # shellcheck disable=SC2064 # Capture the escaped file paths before leaving this function.
    trap "$cleanup" EXIT
    render_unit >"$unit_stage"
    chmod 0644 -- "$unit_stage"
    install -m 0755 -- "$input" "$binary_stage"

    cmp -s -- "$unit_stage" "$unit" || unit_changed=true
    cmp -s -- "$binary_stage" "$binary" || binary_changed=true
    if [[ $unit_changed = true || $binary_changed = true ]]; then
        if "${manager[@]}" is-active --quiet "$service.service"; then
            restart=true
        fi
    fi
    if [[ $binary_changed = true ]]; then
        if [[ -f $binary ]]; then
            ln -- "$binary" "$old_binary"
        fi
        if [[ $action = install ]]; then
            ln -T -- "$binary_stage" "$binary" ||
                fail "Refusing to overwrite $binary."
        else
            mv -T -- "$binary_stage" "$binary"
        fi
    fi
    if [[ $unit_changed = true ]]; then
        if [[ -f $unit ]]; then
            ln -- "$unit" "$old_unit"
        fi
        mv -T -- "$unit_stage" "$unit"
    fi
    if ! activate_unit "$unit_changed" "$restart"; then
        if [[ $unit_changed = true && ! -e $old_unit ]]; then
            "${manager[@]}" disable --now "$service.service" || true
        fi
        if [[ $binary_changed = true ]]; then
            restore_file "$binary" "$old_binary"
        fi
        if [[ $unit_changed = true ]]; then
            restore_file "$unit" "$old_unit"
            "${manager[@]}" daemon-reload || true
        fi
        if [[ $restart = true ]]; then
            "${manager[@]}" restart "$service.service" || true
        fi
        fail "Systemd did not activate the service. Previous managed files and persistent state were preserved."
    fi
    for stage in "$unit_stage" "$binary_stage" "$old_unit" "$old_binary"; do
        [[ ! -e $stage ]] || rm -- "$stage"
    done
    trap - EXIT
    show_next_steps
}

if [[ ${BASH_SOURCE[0]} = "$0" ]]; then
    manage "$@"
fi
