# Try Agent Gateway locally

Install a released Gateway with the [shared Bash installer](https://github.com/soulsteads/soulsteads/blob/main/RELEASES.md#bash-installer) (choose `gateway`) or the [native package guide](native-releases.md). You don't need a checkout, a background service, or a provider account. This demo uses Bash, curl, and OpenSSL, and listens only on your computer.

## Start the console

If you unpacked a release without installing it, set `gateway` below to its absolute executable path instead.

```bash
(
  set -eu
  export PATH="$HOME/.local/bin:$PATH"
  gateway=$(command -v soulsteads-agent-gateway) || {
    printf 'Install Agent Gateway first, or set gateway to the unpacked executable.\n' >&2
    exit 1
  }
  umask 077
  demo=$(mktemp -d "${TMPDIR:-/tmp}/soulsteads-gateway.XXXXXX")
  curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/v0.2.0/gateway.example.json \
    -o "$demo/gateway.json"
  openssl rand -hex 32 >"$demo/bootstrap-key"

  printf 'Console after startup: http://127.0.0.1:8081/console\n'
  printf 'One-time bootstrap key file: %s/bootstrap-key\n' "$demo"
  printf 'Press Ctrl+C here to stop.\n'
  exec env -i PATH="$PATH" HOME="$HOME" \
    GATEWAY_ADMIN_BIND=127.0.0.1:8081 GATEWAY_AGENT_BIND=127.0.0.1:8080 \
    GATEWAY_ADMIN_KEY_FILE="$demo/bootstrap-key" \
    GATEWAY_OPERATOR_DB="$demo/operator.sqlite3" \
    "$gateway" "$demo/gateway.json"
)
```

If you see an address-in-use error, stop the demo and free ports 8080 and 8081 before trying again. Do not turn off an existing Gateway just to try the demo.

## Create an owner and see what it can do

1. Once Gateway is listening, open [the local console](http://127.0.0.1:8081/console). Open the printed **bootstrap key file** locally and paste its contents into **Bootstrap key**. Do not share the key.
2. Choose a username and password and select **Create owner**. For later sign-ins, use that username and password, not the bootstrap key.
3. On **Dashboard**, find `demo-reader` and its `rust-repo` operation. This demo gives that workload one fixed, read-only operation; seeing it listed confirms the console loaded the policy. No request to GitHub is made by inspecting the policy.

If you want to try sending the read, follow the [first request](service.md#complete-a-first-request) section. It uses the same ports and requires outbound HTTPS to GitHub. The workload key you issue there is separate from the one-time bootstrap key.

## Stop or keep it running

Press **Ctrl+C** in the terminal that started Gateway. The demo files stay in the printed temporary directory; remove that directory after stopping if you don't need it. The [service guide](service.md) is the separate, optional next step for a Gateway you want to keep running.
