# Install a Gateway service

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Choose the user-service path for the local host that already has a Gateway policy. Starting a service and deploying remotely isolated workloads are separate operations.

**On this page:** [macOS LaunchAgent](#macos-launchagent) · [Linux systemd](#linux-systemd) · [Start the service](#start-the-service) · [Optional developer policy check](#optional-developer-policy-check) · [Maintain the service](#maintain-the-service) · [Prepare a team deployment](#prepare-a-team-deployment)

Use the [released install guide](first-run.md) for the normal no-checkout user-service setup. New paths are used for fresh installations only; no previous files are migrated. Both installers require your own policy and leave existing configuration and operator state intact.

## macOS LaunchAgent

From a source checkout, build and install the binary at a stable path, then
prepare and load a loopback-only per-user service from a logged-in session. Save your policy to `~/.soulsteads/gateway/gateway.json` first (directory mode 0700, file mode 0600).

```sh
cargo install --locked --path . --root "$HOME/.soulsteads"
export PATH="$HOME/.soulsteads/bin:$PATH"
python3 scripts/install-launch-agent.py "$(command -v soulsteads-agent-gateway)" --start
launchctl print "gui/$(id -u)/org.soulsteads.agent-gateway"
```

On a fresh local install, the launcher opens a browser to create your owner
username and password. Reopen the private `~/.soulsteads/gateway/open-setup.html`
file on that Mac if the window is not visible. Use `--require-setup-code` for
manual enrollment, and omit `--start` to stage the unit for later activation.
For an existing installation, open <http://127.0.0.1:8081/console>.
The bootstrap key, policy and operator
database live under `~/.soulsteads/gateway`. The
database's adjacent `.lock` file coordinates the Gateway and offline recovery
processes. Keep it with the database while either process is running. The
installer preserves an existing policy and credential and refuses to overwrite
a LaunchAgent. To stop the service, use
`launchctl bootout "gui/$(id -u)/org.soulsteads.agent-gateway"`.

## Linux systemd

The installer starts the configured gateway with a local operator console. It does not add sample operations. It installs a private bootstrap credential and stores operator accounts, policy revisions, and audit history in SQLite. Choose a user service for an individual trial. Use a system service when a machine administrator should manage its lifetime and files.

## Start the service

Run from the checkout on Linux with systemd 247 or newer, Bash, OpenSSL, and the standard Linux file utilities. The user installer needs a running user manager. If you have a verified executable, pass its path. Otherwise it looks for the installed command on PATH. Save your own policy in the configuration directory before installing.

```sh
scripts/install-service.sh --user install
```

The current Gateway CLI also manages the user service directly:

```sh
soulsteads-agent-gateway service install
soulsteads-agent-gateway service enable
soulsteads-agent-gateway service start
soulsteads-agent-gateway service status --json
```

Pass `--start` to the installation command to start the service during
installation. Use `service stop` and `service restart` to control the listener,
and `service disable` to turn off start at login. `service uninstall --yes`
removes the user service definition and preserves the private Gateway policy
and data. On macOS these commands manage the user LaunchAgent.

On a fresh user install, create your owner username and password in the browser
opened by setup. If needed, open `~/.soulsteads/gateway/open-setup.html` on that
computer. The launcher expires after 15 minutes. For manual enrollment, run
`scripts/install-service.sh --require-setup-code --user install` and use the code
from the host.

For a machine-managed installation, first save your private policy at `/etc/soulsteads/gateway/gateway.json`. On a new host the shared `/etc/soulsteads/` ancestor must be root-owned and traversal-only (mode 0711), so non-root sibling services can access their own authorized configuration without listing the shared directory. The Gateway product directory remains mode 0700, and its policy and bootstrap credential remain mode 0600. If provisioning the policy before the installer, create a missing shared ancestor with mode 0711 and the Gateway directory with mode 0700. Do not change an existing shared directory automatically; an administrator must review its contents and deliberately arrange safe traversal if it currently blocks sibling accounts. Existing non-writable modes granting group and other traversal are preserved. Run the script with administrator privileges and pass the absolute path to a trusted executable. If building from source, build it separately as your normal user.

```sh
sudo scripts/install-service.sh --system install /absolute/path/to/soulsteads-agent-gateway
```

| | User service | System service |
|---|---|---|
| Console | http://127.0.0.1:8081/console | http://127.0.0.1:9081/console |
| Demo workload | http://127.0.0.1:8080 | http://127.0.0.1:9080 |
| Executable | `~/.soulsteads/bin/soulsteads-agent-gateway` | `/usr/local/libexec/soulsteads-agent-gateway/soulsteads-agent-gateway` |
| Config and bootstrap key | `$HOME/.soulsteads/gateway/` | `/etc/soulsteads/gateway/` |
| State | `${XDG_STATE_HOME:-$HOME/.local/state}/soulsteads-agent-gateway/` | `/var/lib/soulsteads-agent-gateway/` |
| Private admin socket | `$XDG_RUNTIME_DIR/soulsteads-agent-gateway/admin.sock` | `/run/soulsteads-agent-gateway/admin.sock` |

The two modes use separate configuration, credentials, state and ports. The system unit uses an isolated service identity with systemd-managed state and runtime permissions. Both modes bind to loopback. The systemd unit loads the bootstrap secret from a credential file. The installer prints the path and leaves the key out of its output.

In a Linux graphical session, the [native desktop source-build preview](../gui/README.md)
opens the running console with `soulsteads-agent-gateway app` in the same executable.
The normal headless source build prints browser guidance without launching a separate
helper. Earlier published CLI builds still use an independently installed desktop
companion. Native macOS integration remains unqualified; use the browser there. It resolves the port from
`--port PORT`, then `~/.soulsteads/gateway/desktop.port`, then pending setup
or the local admin listener configured with `GATEWAY_ADMIN_BIND`. Pass
`--port 9081` for the system service. The app opens a pending private launcher
when it matches the selected port. To select a launcher explicitly, add
`--open-setup` with the absolute path printed by the installer.

Use a private terminal to retrieve the bootstrap key when the console asks for the one-time enrollment code to create the first owner.

```sh
# User service
cat -- "$HOME/.soulsteads/gateway/bootstrap-key"

# System service
sudo cat -- /etc/soulsteads/gateway/bootstrap-key
```

After you create the owner, sign in with the owner account. The bootstrap key applies only to first-time setup. A later installer run keeps the key and the existing account database.

<a name="complete-a-first-request"></a>

## Optional developer policy check

Only for a test installation that explicitly uses the example GitHub policy: open **Workload keys**, select **demo-reader** and **rust-repo**, issue a key, and copy it. In a Bash terminal, enter the key at the hidden prompt. Set the port to `9080` for the system service.

```sh
gateway_port=8080
read -r -s -p 'Workload key: ' gateway_workload_key
printf '\n'
printf 'Authorization: Bearer %s\n' "$gateway_workload_key" |
  curl --fail --silent --show-error --header @- \
    "http://127.0.0.1:${gateway_port}/v1/proxy/rust-repo"
unset gateway_workload_key
```

A successful response describes the public `rust-lang/rust` repository. The machine running the gateway needs DNS and HTTPS access to the GitHub API.

## Maintain the service

- Repeat installation with an identical executable to restore the installer-managed files. A different shared user CLI is not overwritten by install. Use explicit update for a managed service. An unchanged executable and unit keep running without a restart.
- Use `scripts/install-service.sh --user update /absolute/path/to/verified-binary` to replace the executable. For the system service use `sudo scripts/install-service.sh --system update /absolute/path/to/verified-binary`. Updates restart a running service when its executable or unit changes. If systemd reports a failed activation, the installer restores the earlier managed files. Renew workload keys and sign in again after a restart.
- Edit `gateway.json` in the configuration directory and restart the unit to load static changes. Use the operator console for live policy revisions.
- Inspect a user service with `systemctl --user status soulsteads-agent-gateway.service` and `journalctl --user -u soulsteads-agent-gateway.service`. For a system service use `sudo systemctl status soulsteads-agent-gateway.service` and `sudo journalctl -u soulsteads-agent-gateway.service`.
- A user service follows the user manager’s lifetime. If local policy permits running after logout and at boot, enable lingering for the owning account with `loginctl enable-linger "$USER"`.
- Run `scripts/install-service.sh --user uninstall` or `sudo scripts/install-service.sh --system uninstall`. This stops and disables the unit. A system uninstall removes its managed service executable; a user uninstall retains the shared CLI in `~/.soulsteads/bin/`. Configuration, the bootstrap file, and persistent state stay in place for a reinstall. Back up the database before rolling back or moving to a different host. [Encrypted backup and recovery](recovery.md)

## Prepare a team deployment

The installer sets up a local service using your policy. Keep the operator listener on loopback and use the private socket with an explicitly trusted ingress. Keep workloads in an independently restricted network namespace, configure a dedicated workload CA and mTLS listener, and assign each workload only its required routes. Use scoped custody and managed operator authentication before enabling production. [Restricted deployment](containers.md#restricted-docker-deployment) · [Operator SSO](operator-console.md#operator-sso)

Use a systemd drop-in for deployment-specific changes. The local unit clears inherited TLS and SSO variables so installation consistently opens the local console. A deliberate deployment override can clear the unit’s `UnsetEnvironment` list and specify the exact TLS and SSO inputs. Keep the bootstrap secret in a systemd credential file. Confirm filesystem permissions and service sandbox access for CA bundles, plugin sockets, and other trusted dependencies in the final deployment.

Run `scripts/test-install-service.sh target/debug/soulsteads-agent-gateway` after building to check both lifecycle scripts and unit syntax without touching installed services. Add `--live` with an available user manager and GitHub HTTPS access to verify startup, bootstrap, the private admin socket, and the first demo read using a unique disposable unit.
