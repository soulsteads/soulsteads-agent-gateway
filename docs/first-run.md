# Install Agent Gateway

[Back to all guides](guide.md)

Install Gateway and give an agent permission to perform one operation.
Run the [standard installer](../README.md#install-gateway) as your normal user,
then save a policy and start the console. These steps work with v0.3.1.

- [Define an operation](#define-what-your-agent-may-do).
- [Start the user service](#start-your-user-service) or [run in a terminal](#run-in-the-foreground).
- [Create your account](#make-it-yours).

## Define what your agent may do

Before starting, save your policy as `gateway.json` in your private Gateway directory:

- Linux and macOS: `~/.soulsteads/gateway/`.

1. Create the shared `~/.soulsteads/` and Gateway directories privately (mode 0700) and the policy file with mode 0600.
2. Define at least one operation under `routes`, giving it a name, fixed `method` and fixed `url`.
3. Define at least one agent under `agents`. List that operation only under the agent allowed to use it.
4. Start with a read your agent actually needs. Only add provider credentials if required, following the [credential guide](provider-custody.md); never paste credentials into the operation URL.

The [policy reference](gateway-reference.md#run-locally) shows the format.

## Start your user service

On Linux with a systemd user session or on macOS, use the installed CLI
from your login session. After a Homebrew install, use the command name
without the directory prefix.

```bash
"$HOME/.soulsteads/bin/soulsteads-agent-gateway" service install --start
```

If the default ports 8080 and 8081 are busy, check whether Gateway is already
running before starting another instance.

## Make it yours

1. Create your username and password in the browser window that opens. If it
   doesn't open, use the private `~/.soulsteads/gateway/open-setup.html` file
   on the same computer within 15 minutes. Keep it private.
2. For an existing account, sign in at the [local console](http://127.0.0.1:8081/console).
   If you chose manual setup or are using the foreground command below, use
   the bootstrap file only when prompted.
3. In **Dashboard**, check that the agent has only the operations you assigned.
   Then [issue a workload key](operator-console.md) when you're ready to connect it.

## Stop or restart

| Host | Stop | Restart |
| --- | --- | --- |
| Linux | `systemctl --user stop soulsteads-agent-gateway.service` | `systemctl --user restart soulsteads-agent-gateway.service` |
| macOS | `launchctl bootout "gui/$(id -u)/org.soulsteads.agent-gateway"` | `launchctl kickstart -k "gui/$(id -u)/org.soulsteads.agent-gateway"` (loaded service) |

After macOS bootout, rerun only the `launchctl bootstrap` command to start again. Your policy, key and operator database are preserved. See [service maintenance](service.md#maintain-the-service) for data locations and uninstall.


## Run in the foreground

If your machine has no user-service manager, use the same installed binary, policy, and private state in a terminal. Do not run the foreground process at the same time as the service. Press **Ctrl+C** to stop it.

```bash
(
  set -eu
  export PATH="$HOME/.soulsteads/bin:$PATH"
  gateway=$(command -v soulsteads-agent-gateway) || {
    printf 'Install Agent Gateway first, or set gateway to the unpacked executable.\n' >&2
    exit 1
  }
  umask 077
  config="$HOME/.soulsteads/gateway"
  state="${XDG_STATE_HOME:-$HOME/.local/state}/soulsteads-agent-gateway"
  if [[ $(uname -s) = Darwin ]]; then
    state="$config"
  fi
  mkdir -p -- "$config" "$state"
  if [[ ! -f "$config/gateway.json" || -L "$config/gateway.json" || ! -O "$config/gateway.json" ]]; then
    printf 'Save your Gateway policy in an owned regular file at %s/gateway.json before starting.\n' "$config" >&2
    exit 1
  fi
  if [[ ! -e "$config/bootstrap-key" ]]; then
    key_tmp=$(mktemp "$config/.bootstrap.XXXXXXXX")
    trap 'rm -f -- "$key_tmp"' EXIT
    openssl rand -hex 32 >"$key_tmp"
    ln -- "$key_tmp" "$config/bootstrap-key"
    rm -f -- "$key_tmp"
    trap - EXIT
  fi

  printf 'Console after startup: http://127.0.0.1:8081/console\n'
  printf 'One-time bootstrap key file: %s/bootstrap-key\n' "$config"
  printf 'Press Ctrl+C here to stop.\n'
  exec env -i PATH="$PATH" HOME="$HOME" \
    GATEWAY_ADMIN_BIND=127.0.0.1:8081 GATEWAY_AGENT_BIND=127.0.0.1:8080 \
    GATEWAY_ADMIN_KEY_FILE="$config/bootstrap-key" \
    GATEWAY_OPERATOR_DB="$state/operator.sqlite3" \
    "$gateway" "$config/gateway.json"
)
```
