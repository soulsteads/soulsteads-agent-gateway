# Bitwarden credential plugin

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use the optional plugin if a scoped operation needs a credential held in Bitwarden or a compatible Vaultwarden server. It is not required for a Gateway deployment.

**On this page:** [Set up the vault and service](#set-up-the-vault-and-service) · [Rotate and verify](#rotate-and-verify)

The gateway can retrieve a bound credential from Bitwarden or a Bitwarden CLI-compatible Vaultwarden server over a private Unix socket. The plugin runs under a dedicated service identity with access to an organization collection that contains only the items intended for the gateway. The gateway receives the selected field for dispatch, and the workload receives the route's contracted response.

## Set up the vault and service

1. Create a dedicated vault account for the plugin and give it read access to the designated organization collection. Record the organization, collection and item UUIDs. Use a login item or a custom field for the credential. Add a custom text field named `gateway_expires_at` with the credential's expiration as Unix time in seconds.
2. Install the official Bitwarden CLI on the plugin host and use a private `BITWARDENCLI_APPDATA_DIR` owned by the plugin service. Configure the exact HTTPS vault origin under that identity with `bw config server https://vault.example.com`. Use the deployment's trusted TLS CA for the CLI, including `NODE_EXTRA_CA_CERTS` for private PKI. [Bitwarden CLI](https://bitwarden.com/help/cli/)
3. Sign in and unlock under the same service identity. For API key login, provide `BW_CLIENTID` and `BW_CLIENTSECRET` through the service's private credential mechanism during setup, then run `bw login --apikey`. Keep the setup terminal and service process outside the workload environment. Remove the API key variables before starting the plugin.
4. Place the unlocked session in a regular file owned by the service with mode `0600`. The service rereads that file on each request. Use a private session directory and an atomic replacement when unlocking again.

Run the following as the plugin service identity in an interactive terminal. Set `session_file` to the chosen absolute path before running it. The CLI prompts separately for unlock when needed.

```bash
(
  set -eu
  umask 077
  temporary_session=$(mktemp "${session_file}.XXXXXX")
  trap 'unlink "$temporary_session"' EXIT
  bw unlock --raw > "$temporary_session"
  test -s "$temporary_session"
  mv -f -- "$temporary_session" "$session_file"
  trap - EXIT
)
```

The socket parent must be owned by the plugin service and writable only by that service. When the gateway runs under a different identity, use a directory with mode `2750` and set its group to a dedicated shared group. The plugin sets socket mode `0660`. Give access to the gateway service only, and keep the socket out of workload containers and mounts.

Create a plugin configuration file with a distinct alias for each binding. Replace the example field and UUIDs with your own.

```json
{
  "server": "https://vault.example.com",
  "records": {
    "status-token": {
      "host": "api.example.com",
      "routes": ["account-status"],
      "organization_id": "00000000-0000-0000-0000-000000000001",
      "collection_id": "00000000-0000-0000-0000-000000000002",
      "item_id": "00000000-0000-0000-0000-000000000003",
      "field": "custom:service_token"
    }
  }
}
```

Use `login.password` to resolve the login password. For HTTP Basic, set `"include_username": true` and make sure the item contains a login username. Keep the setting absent or false for bearer and API key credentials.

Start the plugin under its service identity with the configured CLI profile.

```bash
plugins/bitwarden/bitwarden \
  --bw /usr/local/bin/bw \
  --config /etc/soulsteads/bitwarden.json \
  --session-file /var/lib/soulsteads-vault/session \
  --socket /run/soulsteads-vault/bitwarden.sock
```

Configure and reference a named credential in the gateway. In a managed deployment, sign in as an owner and enable the route under **Providers → Credential autofill**. The route must use a response contract.

```json
{
  "credentials": {
    "status-token": {
      "host": "api.example.com",
      "auth": {
        "kind": "bitwarden",
        "socket": "/run/soulsteads-vault/bitwarden.sock",
        "record": "status-token",
        "inject": {"kind": "bearer"}
      }
    }
  },
  "routes": {
    "account-status": {
      "method": "GET",
      "url": "https://api.example.com/v1/status",
      "credential": "status-token",
      "data_policy": {"response": {"ok": [true]}}
    }
  },
  "agents": {
    "status-worker": ["account-status"]
  }
}
```

## Rotate and verify

Update the credential and `gateway_expires_at` in the same vault item. The plugin checks the CLI's vault origin and unlocked state, requires a fresh successful sync, then looks up the exact item and verifies organization, collection and expiry. The new value takes effect on the next lookup. A locked or expired session, failed sync, moved or deleted item, expired field, malformed response or time limit blocks upstream dispatch. For session rotation, unlock again and atomically replace the session file. Restart the plugin to apply configuration or CLI profile changes.

The service removes its socket on orderly termination. If a forced stop leaves the path behind, verify that no plugin is using it before removing it and restarting the service.

Run the synthetic command and socket regression tests locally:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s plugins/bitwarden -v
```
