# Gateway configuration and API reference

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use this reference when writing or reviewing a policy or integrating an authenticated workload. Start with a narrow fixed operation. Check the corresponding request/response contract and the approval boundary before allowing it.

**On this page:** [Deploy the managed gateway](#deploy-the-managed-gateway) · [Run in a container](#run-in-a-container) · [Run locally](#run-locally) · [OpenBao KV v2](#openbao-kv-v2) · [Named upstream credentials](#named-upstream-credentials) · [Generate a scoped agent client](#generate-a-scoped-agent-client) · [Operator web console](#operator-web-console) · [Per-agent execution modes](#per-agent-execution-modes) · [Operator approval](#operator-approval) · [Optional domain policy](#optional-domain-policy) · [Deterministic data controls](#deterministic-data-controls) · [Typed operations and limits](#typed-operations-and-limits) · [Optional decision model](#optional-decision-model) · [Verify network isolation](#verify-network-isolation) · [Mutation receipts](#mutation-receipts)

Soulsteads gives an isolated agent short-lived access to named API operations. The gateway holds provider credentials, checks the workload identity and scope, and applies operator approval, deterministic contracts and optional local review before dispatch.

An operator defines each operation as a name, an HTTP method, a fixed HTTPS URL, and optionally an environment variable containing an upstream bearer token. The agent calls `GET /v1/proxy/rust-repo` (or another permitted operation) using its gateway key. The gateway does not accept an agent-supplied host, port, path suffix, query string, or `CONNECT` tunnel. **Use the gateway as an API base URL, not as `curl -x` or `HTTPS_PROXY`.**

## Deploy the managed gateway

Run one gateway per private operator database. Set `GATEWAY_PRODUCTION=1` to require managed accounts, mutual TLS on the workload listener and scoped managed custody for authenticated routes. Keep the database and its backups on persistent operator-controlled storage. The production container entrypoint applies independent workload and gateway network restrictions.

- Provision the workload certificate authority, certificate mappings, network policy and private admin ingress. [Container deployment](containers.md#restricted-docker-deployment)
- Bootstrap the owner, configure operator SSO, review approvals, validate policy changes and export audit events. [Operator console](operator-console.md)
- Provision narrowly scoped API secrets and enroll OAuth or Fixture Portal accounts through the trusted operator plane. [Provider custody](provider-custody.md)
- Set up optional Gmail, Facebook Page and Instagram read connectors with per-account workload grants. [Connected accounts](connected-accounts.md)
- Extend route policy with versioned request and response hooks. [Plugin protocol and example](plugins.md)
- Build and verify signed image bundles, then rehearse upgrades and backup-based rollback. [Signed releases and rollback](releases.md)

See the [MVP qualification record](qualification.md) for the live Pi run, browser review and provider tests.

The commands below also support a local demonstration with the loopback listeners and ephemeral bearer keys.

## Run in a container

Build the same `Dockerfile` with Docker or Podman. See [container setup and smoke testing](containers.md) for the build commands, isolated agent network, and loopback-only admin setup.

## Run locally

For first-owner setup, operator accounts, and editable agent request rules, see [the operator console guide](operator-console.md).

Install Rust, `curl`, `jq` and `openssl`. For the sample `rust-repo` route, the
Gateway host needs DNS and direct IPv4 HTTPS access to `api.github.com`.
Gateway ignores environment HTTP proxies. A successful shell request through
a corporate proxy only confirms connectivity through that proxy.

```sh
export GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
cargo run --locked -- gateway.example.json
```

Use the same `GATEWAY_ADMIN_KEY` in the terminal running these commands. Keep it out of the agent environment. These examples pipe Authorization headers into `curl` rather than placing them in command arguments.

```sh
issued=$(printf 'Authorization: Bearer %s\n' "$GATEWAY_ADMIN_KEY" |
  curl -fsS -H @- --json '{"agent":"demo-reader","routes":["rust-repo"],"ttl_seconds":120}' \
    http://127.0.0.1:8081/v1/keys)
AGENT_KEY=$(printf '%s' "$issued" | jq -er .key)
KEY_ID=$(printf '%s' "$issued" | jq -er .id)
unset issued

printf 'Authorization: Bearer %s\n' "$AGENT_KEY" |
  curl -fsS -H @- http://127.0.0.1:8080/v1/proxy/rust-repo | jq .full_name

# Use the admin key to revoke. To rotate, issue a replacement first.
printf 'Authorization: Bearer %s\n' "$GATEWAY_ADMIN_KEY" |
  curl -fsS -H @- -X DELETE "http://127.0.0.1:8081/v1/keys/$KEY_ID"
unset AGENT_KEY KEY_ID
```

Expect `"rust-lang/rust"` from the workload request. If `curl` reports HTTP 504
and `jq` shows nothing, the upstream request timed out. Run the revocation
and cleanup commands above even if the example failed. Check the host's DNS
and permitted outbound connectivity with your network administrator before
retrying. On a proxy-only network, use an approved test host with direct
access. Changing the workload key cannot fix a connection timeout.

- Keys can only narrow an agent's configured routes. They last 1–3,600 seconds, are returned once, and are stored as hashes in memory. Restart invalidates every key. Revocation denies requests not yet admitted for upstream dispatch; it does not cancel requests already in flight.
- The admin listener defaults to `127.0.0.1:8081` and rejects non-loopback binds. The agent listener defaults to `127.0.0.1:8080`; override with `GATEWAY_AGENT_BIND` only in a controlled network. Loopback is not an identity boundary between local processes; don't run untrusted agents in the gateway's network namespace.
- For an authenticated upstream, add `"bearer_env": "PROVIDER_API_KEY"` to a route and supply that variable to the gateway only. Requests are constructed afresh, without client cookies or arbitrary headers. The gateway sends its configured provider token only to the configured target. It does not follow redirects or use environment HTTP proxies.
- Use routes for trusted, narrow API operations. Configure request and response contracts to validate permitted fields. Review the side effects of each upstream API before enabling it.
- HTTPS upstreams must resolve to public IPv4 addresses. IPv6 upstream connections are not supported. DNS is checked at connection time, but DNS and application checks aren't a substitute for network egress rules. The gateway buffers bounded requests and responses.

## OpenBao KV v2

Set `openbao` at the top level. [Provider custody](provider-custody.md) covers named managed API credentials with live rotation, OAuth enrollment, and the Fixture Portal broker. A direct KV v2 reference remains available for existing bearer routes.

```json
{
  "openbao": {
    "address": "https://bao.example.net:8200",
    "mount": "gateway",
    "ca_pem_file": "/etc/agent-gateway/openbao-ca.pem"
  },
  "routes": {
    "check-records": {
      "method": "GET",
      "url": "https://api.example.com/v1/status",
      "openbao_credential": { "path": "provider/records", "field": "token" },
      "data_policy": { "response": { "ok": [true, false] } }
    }
  },
  "agents": { "records-reader": ["check-records"] }
}
```

Set `GATEWAY_OPENBAO_TOKEN` for the gateway process only. Use a scoped, non-root service token with `read` on exactly the KV v2 data paths named by routes (for example, `gateway/data/provider/records`), not a token that can list or write secrets. The optional PEM file selects a private CA for the OpenBao client; otherwise standard certificate validation applies. Plain HTTP, redirects, and environment proxy use are not supported for OpenBao.

An OpenBao route must have a response contract and cannot combine credential modes.

| Condition | Behavior |
| --- | --- |
| Authorized route passes review | Reads latest KV value; does not cache it. |
| Missing, invalid, deleted or inaccessible value | Returns `503`; no upstream dispatch. |
| KV value updated | No restart required. |
| Service token or gateway configuration changed | Restart required today. |
| Generated agent client | Never receives the OpenBao token, secret path or secret value. |

Managed API, OAuth, web session and TOTP records use distinct namespaces documented in the provider custody guide.

## Named upstream credentials

Define a credential once and reference its alias from an approved route. The example below uses an API key header. Store the value in the gateway's environment, not in the JSON or in the agent process.

```json
{
  "credentials": {
    "records-api": {
      "host": "api.example.com",
      "auth": { "kind": "api_key", "header": "x-api-key", "key_env": "GATEWAY_UPSTREAM_RECORDS_KEY" }
    }
  },
  "routes": {
    "check-records": {
      "method": "GET",
      "url": "https://api.example.com/v1/status",
      "credential": "records-api",
      "data_policy": { "response": { "ok": [true, false] } }
    }
  },
  "agents": { "records-reader": ["check-records"] }
}
```

- The alias is bound to one exact HTTPS hostname. It cannot be attached to a sibling domain or override the route destination. Names in secret references must start with `GATEWAY_UPSTREAM_`; supply only the configured variables to the gateway. API key headers are limited to `x-api-key`, `api-key`, and `x-auth-token`.
- Other supported definitions are `{"kind":"bearer","token_env":"GATEWAY_UPSTREAM_TOKEN"}` and `{"kind":"basic","username_env":"GATEWAY_UPSTREAM_USER","password_env":"GATEWAY_UPSTREAM_PASSWORD"}`. Basic is for endpoints that already support HTTP Basic authentication; it does not log in to a website or manage a session.
- Named credentials require a deterministic response contract. Do not put secrets in allowed response values. The gateway injects credentials only on the outbound request and drops unapproved provider responses. It does not forward the agent's auth or cookie headers, follow redirects, or disclose credential values through generated clients. Legacy `bearer_env` remains compatible but cannot be combined with a named credential.
- Values are loaded at startup. Rotate by changing the gateway's secret environment and restarting the process; this also invalidates in-memory agent keys and approvals. For live rotation and per-record expiry, configure the managed OpenBao credential type.

## Generate a scoped agent client

Download the Python client from the **agent** listener with an active workload key. Use a trusted gateway origin. The client contains only the operation names, methods, and approval requirements allowed by that key and the domain policy. It does not contain the key, provider destinations, upstream credentials, or policy values.

```sh
# GATEWAY_WORKLOAD_KEY is delivered to the workload separately.
export GATEWAY_WORKLOAD_KEY
printf 'Authorization: Bearer %s\n' "$GATEWAY_WORKLOAD_KEY" |
  curl -fsS -H @- http://127.0.0.1:8080/v1/client.py -o soulsteads-client.py
python3 soulsteads-client.py --list
python3 soulsteads-client.py rust-repo
```

The generated client uses only the Python standard library. It reads JSON from stdin with `--json-stdin`; if the gateway returns an approval receipt, it prints the ID as JSON and exits with status `2`. Once an operator approves, resubmit the exact request with `--approval <id>`. It never follows redirects, uses environment proxies, or automatically retries. For a separate host, pass a trusted HTTPS origin with `--gateway`; `--isolated-http` is only for trusted private sandbox networks like the Compose example. The downloaded client is a snapshot, not a permission grant: the gateway checks key validity, current scope, and policies on every call.

## Operator web console

Open `http://127.0.0.1:8081/console` for local setup or use the operator HTTPS origin behind trusted ingress. An owner manages accounts, provider enrollment and revisioned policy. Operators review exact requests, make one-time approval decisions, and issue and revoke workload keys. Viewers see effective route controls. Managed deployments persist operator state, policy history and payload-free audit events in SQLite. The production ingress can use `GATEWAY_ADMIN_SOCKET` to reach the admin plane over a private Unix socket.

The local demonstration supports a shared admin key when `GATEWAY_OPERATOR_DB` is omitted. Use managed mode to qualify enterprise workflows. [Setup, roles, SSO and policy rollback](operator-console.md)

## Per-agent execution modes

The `agents` allowlist still defines which operations an agent can be granted. Use the optional `agent_modes` map to set how each allowed operation runs for a specific agent:

```json
"agent_modes": {
  "backfill-worker": { "check-records": "auto", "update-records": "approval" },
  "reporting-agent": { "check-records": "approval", "update-records": "deny" }
}
```

- **`deny`:** The gateway will not issue the agent a key scoped to that operation, and it rejects attempts to use it.
- **`approval`:** The agent must obtain one-time operator approval, even if the route does not require it by default.
- **`auto`:** Runs eligible inputs without a human approval step. Posting plugins restrict this to exact preapproved text. It still requires a valid, scoped workload key and must pass domain policy, data contracts, and any configured model review. There is no global auto switch. An explicit auto override requires a response contract and, for non-GET operations, a request contract. It cannot enable `DELETE` or override a route with `"approval": "required"`.

Missing entries preserve the existing route defaults. Overrides cannot grant operations outside the `agents` allowlist. The generated client shows whether that workload key needs approval for an operation, and the console shows each eligible operation's mode when issuing a key. Restart the gateway to apply changes. Only enable auto for operations whose effects and allowed inputs you understand.

## Operator approval

Non-GET routes require an operator's approval by default. A route can explicitly set `"approval": "required"` (including GET routes with side effects or sensitive results) or `"approval": "off"` (only for actions that are safe to run unattended). A method name is not a guarantee that an upstream action is safe.

1. The agent sends the normal request. If the other deterministic checks pass, the gateway returns `428` with an `approval_id`. It does not contact the upstream or model at this stage.
2. On the loopback admin listener, an operator uses `GET /v1/approvals/{id}` to review the exact destination, method, agent, and JSON body. `POST` to the same path approves it; `DELETE` rejects it. All three require the admin bearer key. Preview bodies may contain confidential data. Review them only on a trusted operator connection, not in a shared log or chat.
3. The agent resends the exact request and key with `Gateway-Approval: <approval_id>`. The grant is bound to the original key, route, method, destination, and exact payload bytes. Opted-in model review still applies. The gateway consumes the grant once at dispatch; concurrent or later retries cannot reuse it. If delivery fails after admission, check the upstream outcome before requesting a new approval. The gateway makes no exactly-once promise about an upstream API.

Approval requests expire after two minutes or when the agent key expires, whichever comes first, and disappear on key revocation or gateway restart. The gateway keeps previews in bounded process memory, not in logs or on disk; it drops the preview body when the operator approves it. Requests on an approval-gated route are limited to 16 KiB. In managed mode the audit journal associates each approval decision with its operator session.

## Optional domain policy

Set a top-level `domains` block to restrict the fixed upstream hostnames that routes may use:

```json
"domains": {
  "allow": ["api.github.com", "*.example.net"],
  "deny": ["uploads.example.net"]
}
```

- You can set either list, both, or neither. If `allow` is absent, any otherwise valid configured route may pass the domain check. An explicit empty `allow: []` blocks every route. A `deny` match always wins, and omitting `deny` or setting it to `[]` adds no blocks.
- Matching ignores case. `example.net` matches only that hostname. `*.example.net` matches subdomains at any depth, but not `example.net` itself. Use ASCII DNS names (punycode for internationalized names), not URLs, ports, IP addresses, or trailing dots.
- A blocked route returns `403` even with a valid scoped key. The gateway checks the hostname in the configured URL before calling the model or contacting the upstream. The policy does not grant access to unconfigured routes, match DNS aliases, or replace the public-IP check. The local decision-model endpoint is separate from upstream domain filtering. Restart the gateway to apply changes.

## Deterministic data controls

For a tightly scoped API, set `data_policy` on the route. The request and response contracts are independent. For example, a route could allow only two named actions and require a fixed-shaped success response:

```json
"data_policy": {
  "request": { "action": ["pause", "resume"], "dry_run": [true] },
  "response": { "accepted": [true, false] }
}
```

- Each protected direction accepts up to 16 KiB of JSON. Objects must contain exactly the configured fields, with unique names at every level. Scalar fields use enumerated strings, integers or booleans. Nest fields with `{"object":{"ok":[true]}}`. Bound an array with `{"array":{"items":["pause","resume"],"max_items":4}}`. Contract nesting is limited to eight levels. A directional `{}` permits only an empty object. GET supports response contracts, and mutations support both directions.
- The gateway rejects a request outside its contract with `422` before creating an approval, consulting a model, or contacting the provider. Malformed JSON, a wrong content type, and an oversized request get their normal request errors. The gateway serializes accepted contract data in a fixed order instead of forwarding the original JSON formatting. An approval preview and model review therefore see the same canonical request that would be sent upstream.
- If a protected response is outside its contract, has the wrong content type, is too large, or comes with a non-success status, the gateway returns `502` without the provider body. A response block does not undo the provider action. Check the upstream outcome before retrying a mutation.
- A contract is an allowlist, not general-purpose PII detection. Do not place secrets in allowed values. Routes without contracts remain unchanged, and an allowed value or operation can still be sensitive in context. Keep separate workload network isolation, route permissions, and operator approval for consequential actions.

## Typed operations and limits

[Posting plugins](posting.md) and [Stripe Checkout](wallet.md) supply their own deterministic request and response contracts. A posting route in automatic mode sends only exact preapproved messages. The generated client reports `approval_conditional` when other messages can enter review. A wallet route requires operator approval and a stable operation ID. Its generated client reports `operation_id_required`. Only an owner can retrieve the resulting checkout link.

The `github_issue_state` adapter accepts a typed `PATCH` to one configured GitHub issue, validates its `state` parameter and returns the selected issue number and state. Restrict the allowed values in both directions. This configuration permits closing issue 42 and requires approval by default.

```json
{
  "method": "PATCH",
  "url": "https://api.github.com/repos/your-org/your-repo/issues/42",
  "adapter": "github_issue_state",
  "credential": "github-issues",
  "data_policy": {"request": {"state": ["closed"]}, "response": {"number": [42], "state": ["closed"]}}
}
```

Each agent defaults to eight concurrent route calls, 120 calls per minute and 64 live keys. Configure individual bounds with `"agent_limits":{"records-agent":{"max_concurrent":2,"requests_per_minute":30,"max_keys":4}}`. Rate and concurrency limits span keys for the same agent. A rejected attempt returns 429. Key grants, pending approvals and rate windows reset on restart. Sessions and enrolled provider grants also expire on restart. Durable policy and audit evidence survive.

## Optional decision model

For a network model, OpenAI or Azure, see [Block PII with the Decisions API](#block-pii-with-the-decisions-api).

Omit `decision_model`, route `review`, and `agent_reviews` to run without a model. To review a route, add the top-level `decision_model` block and a `review` block on that route. For example:

```json
{
  "decision_model": {
    "endpoint": "http://127.0.0.1:11434/v1/chat/completions",
    "model": "your-local-instruct-model",
    "timeout_ms": 2000
  },
  "routes": {
    "create-record": {
      "method": "POST",
      "url": "https://api.example.com/v1/records",
      "bearer_env": "RECORDS_API_KEY",
      "review": { "deny_on": ["destructive", "pii", "confidential"] }
    }
  },
  "agents": { "records-agent": ["create-record"] }
}
```

For an additional veto on a single automatically executed operation, set `agent_reviews` alongside `agent_modes`:

```json
{
  "agent_modes": { "records-agent": { "create-record": "auto" } },
  "agent_reviews": {
    "records-agent": { "create-record": { "deny_on": ["confidential"] } }
  }
}
```

The selected route must belong to the agent and qualify for automatic execution. Give mutations both request and response contracts. When both review entries apply, the gateway makes one call per review stage and blocks the union of the categories configured for the route and the agent. The route-level veto also applies to other agents and to approved requests. The operator console shows effective review for each operation.

For a model server that accepts Qwen's chat template option, set `"disable_thinking":true` in `decision_model` to request a direct JSON verdict within the completion limit. Run `scripts/local-model-smoke.sh` to check this path against `qwen38` on `http://127.0.0.1:8000/v1`. The smoke test runs through the automatic gateway route and confirms that only the benign synthetic request reaches a disposable upstream. Override the model name or full chat-completions endpoint with `GATEWAY_LOCAL_DECISION_MODEL_NAME` or `GATEWAY_LOCAL_DECISION_MODEL_ENDPOINT`.

- The model is a veto, not an authorization source. The gateway first validates the workload key, route, method, and body. It blocks a flagged `deny_on` category or an uncertain verdict with `403`; timeout, overload, failure, and malformed replies produce `503`. It checks the workload key again before sending the request upstream. Unreviewed routes do not call the model.
- Reviewed requests accept at most 16 KiB of body. Oversized bodies are rejected with `413`, not silently truncated. This is a best-effort check: an LLM can miss PII, misread an API's side effects, or be manipulated by content in the request. Keep fixed route policies and deterministic rules for operations or data that must never leave. This checks outbound requests, not upstream responses.

### Block PII with the Decisions API

**Choose who can see the data first.** Each reviewer receives the route, method, fixed destination and validated JSON body, including any personal information left after local screening. A hosted reviewer sees that data even when it blocks the send. Gateway keeps workload and upstream credentials out of the review and logs verdicts without the input or response text.

For a local check without a model, add `"screening": {"pii": "block"}` to a route. Send a synthetic email address in a field the route accepts. Expect HTTP 403 before any model or destination call. Omit screening to keep existing behavior. File screening applies to all agents on that route and cannot be overridden in [Decision models](operator-console.md#decision-models).

### Choose trusted reviewers

For a private HTTPS classifier and an optional OpenAI second opinion, configure the Gateway service environment and restart it.

```sh
export GATEWAY_DECISION_LOCAL_ENDPOINT=https://review.example.net/v1/decisions
export GATEWAY_DECISION_LOCAL_CA_FILE=/etc/soulsteads/review-ca.pem
export GATEWAY_DECISION_API_ENDPOINT=https://api.openai.com/v1/decisions
export GATEWAY_DECISION_API_KEY_FILE=/etc/soulsteads/openai-key
```

The `LOCAL` binding is an operator declaration of trust. Gateway does not check network ownership or what the service does with the data. Verify isolation and disable retention and external forwarding. Loopback reviewers also count as local. The existing `API` binding counts as external, even for a private hostname. Each binding accepts one exact HTTPS URL. Use separate endpoints, lowercase hostnames and no default port, credentials, query or fragment. Set the corresponding `_KEY_FILE` or `_KEY` if required. Omit `_CA_FILE` for publicly trusted certificates. Keys stay out of the console and history. Gateway sends each key only to its bound endpoint and never follows redirects.

| Classifier | Endpoint | Model and authentication |
| --- | --- | --- |
| Same network namespace | `http://127.0.0.1:8000/v1/decisions` | Local model ID, no key |
| Private HTTPS service | `https://review.example.net/v1/decisions` | Local model ID, optional bearer key |
| [OpenAI](https://developers.openai.com/api/docs/guides/decisions) | `https://api.openai.com/v1/decisions` | `gpt-6-luna`, bearer key |
| [Azure OpenAI](https://learn.microsoft.com/azure/foundry/openai/how-to/decisions) | `https://your-resource.openai.azure.com/openai/v1/decisions` | Your deployment name, `api-key` header |

A local JSON-mode Chat Completions server can use `/v1/chat/completions` on loopback or bound HTTPS. Omit thresholds and custom questions for that protocol. Plain HTTP requires an explicit port on `127.0.0.1` or `[::1]` and needs no server binding. In Docker this is the container's own network namespace.

### Configure local and hosted review

In this initial configuration, both routes run a local scan and private Decisions review. Only `send-message` can continue to OpenAI. For a single private reviewer, move the contents of `local_first` to `decision_model` in place of the external model and omit the external binding. For an existing operator database, edit the active model in the console.

```json
{
  "decision_model": {
    "endpoint": "https://api.openai.com/v1/decisions",
    "model": "gpt-6-luna",
    "threshold_percent": 50,
    "thresholds": { "pii": 30 },
    "local_first": {
      "endpoint": "https://review.example.net/v1/decisions",
      "model": "local-review"
    }
  },
  "routes": {
    "send-message": {
      "method": "POST",
      "url": "https://api.example.com/v1/messages",
      "review": { "deny_on": ["pii"] },
      "screening": { "pii": "block" }
    },
    "send-report": {
      "method": "POST",
      "url": "https://api.example.com/v1/reports",
      "review": { "deny_on": ["pii"] },
      "screening": {
        "local_only": true,
        "pii": "block",
        "questions": [{
          "name": "embargo",
          "instructions": "Does the report contain an unreleased announcement?",
          "threshold_percent": 40,
          "action": "approval"
        }]
      }
    }
  },
  "agents": { "support-agent": ["send-message", "send-report"] }
}
```

`local_only` restricts classifier access. It neither enables review by itself nor changes the destination. Gateway rejects a reviewed local-only route without a trusted classifier. On two-stage requests, a local PII flag always stops external review. Other configured vetoes apply at both stages. Failure or uncertainty at either stage stops dispatch. There is no fallback to the external reviewer.

### Choose what happens on a match

The optional local scan checks JSON keys and values for email addresses, groups of nine or more digits such as phone and payment numbers, and fields such as `ssn`, `tax_id`, `passport`, `iban` and `cvv`. It can miss personal information and flag ordinary order IDs. Screened bodies are limited to 16 KiB.

| Action | Effect |
| --- | --- |
| `block` | Return 403 without proceeding to the next stage. |
| `redact` | Local scan only. Replace each matching scalar in full with the string `[REDACTED]` before model review and dispatch. Block sensitive keys and nested identifier fields. Reject with 422 if the edited body fails the request contract. |
| `approval` | Require a one-use approval for the exact input and screening revision. A 428 response starts the usual approval flow. The approver can see the body. Approved data can reach reviewers and the destination. |
| `audit` | Record the detection and continue through the remaining checks with the value intact. |

Each Decisions stage asks about `destructive`, `pii`, `confidential` and `uncertain` in order. Overrides in `thresholds` replace `threshold_percent` (default 50) for individual risks. Thresholds are inclusive whole percentages from 1 to 100. Uncertainty always blocks at 50% or above. Missing, refused, mismatched or invalid answers stop dispatch with 503.

Custom questions enable review for every agent using the route. Only the route's final Decisions reviewer receives them, so a hosted service may already have seen the data when a question triggers approval or a block. Use up to 12 unique names of 1–64 lowercase letters, digits, hyphens or underscores. Avoid the four built-in names. Keep instructions within 512 bytes and exclude sensitive examples. A block takes priority over approval, then audit. No action overrides a mandatory approval or veto. Test with representative synthetic data before rollout.

## Verify network isolation

```sh
cargo test --locked
bash scripts/smoke.sh
bash scripts/smoke.sh --policy
```

The smoke test requires Docker with Compose and support for isolated bridge networks, plus `jq`, `openssl`, and public GitHub API reachability. It builds the image and runs a disposable Compose project. Only the gateway has an uplink; the agent is on an internal IPv4 bridge and no host ports are published. The script checks that the agent can't use the admin listener, resolve the public API directly, or connect to its known public IPv4 address. It checks that the allowed operation works through the gateway, an out-of-scope operation yields `403`, and a revoked key yields `401`. Neither the Docker socket nor host volumes are mounted in the workload.

The `--policy` run repeats those checks with the domain policy and decision-model protocol enabled. It checks that the classifier is unreachable from the agent, that a domain deny overrides an allow without calling the classifier, that a configured risk returns `403`, and that an invalid classifier response returns `503`. A test-only Python container shares the gateway's network namespace and serves fixed responses on loopback; it is not part of the default Compose setup. This test verifies gateway behavior, not a model's classification accuracy.

For the managed boundary checks, build the image and run `scripts/production-smoke.sh`. The deployed Docker namespace enforces fixed gateway-only workload access and a separately pinned gateway uplink. Supply the Pi qualification hook to exercise the generated client with a real model-driven agent. [Qualification commands](containers.md)

## Mutation receipts

Supply a stable `Gateway-Operation-ID` for a logical mutation. Use 16–64 letters, digits, underscores, or hyphens. The generated Python client accepts `--operation-id`. Production automatic mutations require this ID. An approved mutation can use its approval ID. Providers that support the `Idempotency-Key` header can opt in with `"provider_idempotency_key": true` on the route.

The gateway binds the ID to the agent, route, method, destination and exact input. Concurrent submissions can dispatch once. A repeat returns HTTP 409 and the recorded outcome when its binding matches. The gateway marks interrupted or ambiguous outcomes as uncertain. In **Operation receipts**, consult the provider’s record, choose the confirmed outcome and attach an evidence reference. Resolving a receipt keeps the ID reserved. Start a new operation only when its intended effect is appropriate.

### Apply hard monetary limits

For an existing typed payment POST with mandatory approvals, set a spending budget inside the route's `consequential` controls. Start with a synthetic provider. The following route fragment permits one-time USD payments of 60 or 80 cents to the named fixture and caps the account at one dollar per UTC day.

```json
{
  "method": "POST",
  "url": "https://example.com/pay",
  "data_policy": {
    "request": {"amount_minor":[60,80],"currency":["USD"],"payee":["fixture"],"recurring":[false]},
    "response": {"ok":[true]}
  },
  "consequential": {
    "account": "fixture",
    "operation_daily_limit": 5,
    "account_daily_limit": 5,
    "spending": {"currency":"USD","per_payment":80,"daily":100,"payees":["fixture"]}
  }
}
```

Use integer minor units and exact, operator-defined payee aliases. Provide all four request fields. Both request and response contracts are required. A malformed shape is rejected. A disallowed payee, currency, recurrence or amount is refused before review. The gateway checks the daily balance at dispatch, even after two approvals. An approved second 60-cent payment would return 429 without reaching the provider.

Keep all routes for one account on the same account identifier, currency and daily budget. The daily spend reservation commits in the same database transaction as the receipt. Failed or uncertain delivery and subsequent reconciliation never restore spending capacity that day. Recovery with a preserved database carries forward the greater recorded spend. Currency disagreement for the same account and day stops recovery.

Recurring payments are disabled by default. Only opt in with `allow_recurring` if the provider independently controls future charges. The gateway accounts only for the submitted amount. It cannot enforce later debits outside the gateway. A model veto can add restrictions, and a model result cannot change the arithmetic.
