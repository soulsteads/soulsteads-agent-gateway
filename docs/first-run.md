# Install Agent Gateway

[Install the released Gateway](../README.md#install-gateway) with Bash, Homebrew, or a [native package](native-releases.md). The startup commands below use Bash and OpenSSL. They keep your policy and operator accounts on disk and do not install a background service.

## Define what your agent may do

Before starting, save your policy as `${XDG_CONFIG_HOME:-$HOME/.config}/soulsteads-agent-gateway/gateway.json`. Gateway requires at least one operation and one agent. In `routes`, give the operation a name and its fixed `method` and `url`. In `agents`, list the operation name under the agent allowed to use it. The [policy reference](gateway-reference.md#run-locally) shows the format. Start with a read your agent actually needs. Only add provider credentials if your operation requires them, using the [credential guide](provider-custody.md); don't paste credentials into the operation URL.

## Start your Gateway

Run this in a terminal on the machine that will host Gateway. If you unpacked a native archive, use its executable's absolute path for `gateway` below.

```bash
(
  set -eu
  export PATH="$HOME/.local/bin:$PATH"
  gateway=$(command -v soulsteads-agent-gateway) || {
    printf 'Install Agent Gateway first, or set gateway to the unpacked executable.\n' >&2
    exit 1
  }
  umask 077
  config="${XDG_CONFIG_HOME:-$HOME/.config}/soulsteads-agent-gateway"
  state="${XDG_STATE_HOME:-$HOME/.local/state}/soulsteads-agent-gateway"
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

If port 8080 or 8081 is already in use, check whether you already have a Gateway running. Don't stop a different service just to free a port.

## Make it yours

1. Open [your local Gateway console](http://127.0.0.1:8081/console). On first start, open the printed **bootstrap key file** privately and paste its contents into **Bootstrap key**.
2. Choose a username and password and select **Create owner**. Later sign-ins use that username and password, not the bootstrap key.
3. In the Dashboard, select your agent and verify you see only the operations you assigned. Then [issue a workload key](operator-console.md) for that agent when you're ready to connect it.

No sample operations, provider credentials, or agent keys are installed by default. The console only listens on this machine; see [deployment options](containers.md) for remote or isolated workloads.

## Stop or restart

Press **Ctrl+C** to stop Gateway. Run the same startup commands to restart. They preserve your policy, bootstrap key, and operator database. If you want it to start in the background, see the [service guide](service.md).
