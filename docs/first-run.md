# Install Agent Gateway

[Back to all guides](guide.md)

**Goal:** start one private Gateway and give one agent just the operation you want it to use. The installer defaults to the latest stable GitHub release. This walkthrough uses v0.3.1, including its first-owner setup. See [qualification results](qualification.md) for the separate limits of managed deployments and source previews.

1. [Define one operation](#define-what-your-agent-may-do).
2. [Start the private service](#start-your-user-service), or use the [foreground alternative](#run-in-the-foreground).
3. [Enroll the owner and check the agent's scope](#make-it-yours).
[Install the released Gateway](../README.md#install-gateway) with Bash, Homebrew, or a [native package](native-releases.md). Then add your policy and register Gateway under your own account. No checkout or `sudo` is needed for a released binary. To select the version in this guide or build official main locally, use the same Bash entry point ending in `| bash -s -- --version v0.3.1` or `| bash -s -- --source`. Source builds require Git, Python 3 for source verification, the supported Rust toolchain and native build prerequisites.

To try a published prerelease, use its exact tag with `--version`. If builds for other platforms are still pending, the installer needs `jq` to verify GitHub release metadata and install only the available, verified archive for your host. The default remains the latest stable release.

## Define what your agent may do

Before starting, save your policy as `gateway.json` in your private Gateway directory:

- Linux and macOS: `~/.soulsteads/gateway/`.

1. Create the shared `~/.soulsteads/` and Gateway directories privately (mode 0700) and the policy file with mode 0600.
2. Define at least one operation under `routes`, giving it a name, fixed `method` and fixed `url`.
3. Define at least one agent under `agents`. List that operation only under the agent allowed to use it.
4. Start with a read your agent actually needs. Only add provider credentials if required, following the [credential guide](provider-custody.md); never paste credentials into the operation URL.

The [policy reference](gateway-reference.md#run-locally) shows the format.

## Start your user service

Use the binary from either Bash or Homebrew. Run these commands in a logged-in session on the machine where you installed Gateway.

**Linux (systemd user session) or macOS (LaunchAgent, Python 3)**

```bash
export PATH="$HOME/.soulsteads/bin:$PATH"
soulsteads-agent-gateway service install --start
```

This command uses the installer included in Gateway v0.3.1, not a separately fetched script. On a fresh local installation it opens the private owner-setup page in your browser when a graphical session is available. This explicitly starts the user service; on Linux it also enables the service at login.

The new defaults apply to fresh installs; no legacy files are migrated. The service uses your existing policy and publishes a loopback-only console. If port 8080 or 8081 is already in use, check whether a Gateway is already running. Don't stop a different service to free a port. If you want to run Gateway without registering a service, see the [foreground command](#run-in-the-foreground).

## Make it yours

1. In the browser opened by setup, choose a username and password and select **Create account**. When the protected local setup page opens, no enrollment code is required.
2. If no browser opens, open the private `~/.soulsteads/gateway/open-setup.html` file on the Gateway computer. It expires after 15 minutes. For an already enrolled owner, sign in at [the local Gateway console](http://127.0.0.1:8081/console) with your existing username and password.
3. In the Dashboard, select your agent and verify you see only the operations you assigned. Then [issue a workload key](operator-console.md) for that agent when you're ready to connect it.

For a remote or headless installation, or if the local setup launcher expires, the private one-time enrollment code remains available. To require manual enrollment from the start, use `soulsteads-agent-gateway service install --start --require-setup-code`. Read the code privately from `~/.soulsteads/gateway/bootstrap-key`; never send it to another person or publish it.

No sample operations, provider credentials, or agent keys are installed by default. The console only listens on this machine; see [deployment options](containers.md) for remote or isolated workloads.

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
