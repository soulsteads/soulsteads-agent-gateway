# Policy plugins

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use a policy plugin when a named route needs an additional local review. The host configures the socket and verdict contract; a plugin does not give a workload arbitrary access.

**On this page:** [Wire protocol](#wire-protocol)

An operator can attach a local service to a route's request or response review. Plugins run in their own processes. The gateway connects to a configured Unix socket and checks a versioned verdict. This supports deployment freezes, organization-specific rules and local decision services without rebuilding the gateway.

```json
{
  "plugins": {
    "change-freeze": {
      "socket": "/run/policy/change-freeze.sock",
      "timeout_ms": 1000
    }
  },
  "routes": {
    "change": {
      "method": "PATCH",
      "url": "https://records.example.com/v1/status",
      "plugins": {"request": ["change-freeze"]},
      "data_policy": {"request": {"state": ["closed"]}, "response": {"ok": [true]}}
    }
  },
  "agents": {"records-agent": ["change"]}
}
```

Run the included change-freeze plugin under a dedicated service identity. Place its socket in an operator-controlled directory, let the gateway connect using the socket group, and give the plugin read access to the freeze file's directory. Mount the socket directory read-only in the gateway. Keep the plugin process outside workload and provider credential mounts. A network namespace without an uplink is sufficient for this plugin.

```sh
python3 examples/change_freeze_plugin.py \
  --socket /run/policy/change-freeze.sock --freeze-file /etc/gateway-policy/change-freeze
```

Create the freeze file to reject new mutations and remove it to resume them. An existing in-flight request can finish. Restart the example service with a fresh socket path after an unclean shutdown.

## Wire protocol

Each review uses one JSON `POST /v1/review` over the Unix socket. The following example is a complete metadata-only request.

```json
{"version":1,"stage":"request","agent":"records-agent","operation":"change","method":"PATCH"}
```

The other stage is `response`. Set `include_data: true` on the named plugin to receive an additional `data` property containing the contract-validated JSON value. The route must then have a contract for every direction in which that plugin is bound. Credentials, headers, provider URLs and approval identifiers stay in the gateway.

Return HTTP 200 with `Content-Type: application/json` and exactly one verdict.

```json
{"version":1,"decision":"allow"}
```

Use `deny` to veto. The gateway evaluates plugins in listed order. A request veto returns 403 before provider dispatch. A response veto returns 502 with an empty body after the upstream has been contacted. A missing socket, timeout, malformed or oversized reply, unsupported version, redirect or other failure returns 503. Reconcile an uncertain mutation with its provider before retrying.

The default deadline is one second per plugin. Configure 50–5,000 milliseconds and up to eight distinct plugins per stage. Plugins cannot add destinations, issue credentials, grant approvals, alter requests, replace responses or undo a provider operation. Request hooks run after applicable approval checks and model review, before credential injection. Response hooks run after typed projection and response contracts.

Set a plugin’s optional `release` identifier to pin its reported version. Send the same identifier in the JSON reply’s `release` field. A mismatch blocks the request. The audit event records the version associated with each decision. The example accepts `--release`.
