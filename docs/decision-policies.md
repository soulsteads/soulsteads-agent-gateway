# Reuse a decision policy

As an owner, open **Decision models**. Select a route and under **Reusable policies** enter an ID, choose all agents or a granted agent, and select **Block credentials**. Attach the rule. Switch routes and attach the same ID with **Existing policy**. Preview the affected operations, confirm, test any enabled models and apply. Reload to see saved bindings. Use revision history for rollback.

The local credential check blocks common secret field names, bearer patterns and private key markers in outgoing JSON. It can miss other formats or flag examples. A match stops the send before any model call. It does not inspect credentials injected by the gateway.

## Edit the library

Open **Policy draft (JSON)**. Each binding names exactly one route or destination class and optionally one agent. Remove bindings before deleting a definition. To pin a destination, use its exact method and URL from the owner API. This example applies to an existing route named `send`.

```json
{
  "policies": [{
    "id": "public-post",
    "direction": "outbound",
    "block_credentials": true,
    "screening": {"pii": "block", "local_only": true}
  }],
  "destinations": [{
    "class": "public", "route": "send", "method": "POST",
    "url": "https://api.example.com/messages"
  }],
  "bindings": [{"policy": "public-post", "class": "public"}]
}
```

An unclassified route receives no class-specific rule. Pin every sensitive route or attach its policy directly. A changed pinned target makes the configuration invalid. Bindings only apply within existing grants and add to fixed restrictions. The system evaluates matching IDs once. A block wins. Conflicting PII redaction and approval rules require an explicit choice. Local-only restrictions apply to the entire operation. A compiled operation can have up to 12 uniquely named questions.

The **Sensitive documents** and **Message commitments** templates use a local Decisions model. Adjust the generic questions and thresholds before applying. The message template requires exactly `audience`, `subject` and `body` as strings in an existing operation. Its default audience is `support`. Only use this on an operation where the named audience determines the real recipient. No provider access is added. Subject and body limits are 256 and 8192 bytes. Attachments and additional fields are rejected. Send synthetic examples first.

A question's first threshold and optional `bands` are inclusive. Each successive threshold and action must increase. For example the templates audit at 30%, request one-time approval at 55% and block at 85%. These are example settings, not calibrated probabilities. Mandatory approvals and vetoes always apply.

## Preview from the command line

Use a trusted operator terminal with an authenticated owner curl config in `OWNER_CURL_CONFIG` and the admin origin in `ADMIN_URL`. Save the example as `library.json` after adapting its route and target. Keep the temporary files private.

```sh
umask 077
base="$ADMIN_URL/v1/decision-model"
owner() { curl -fsS --config "$OWNER_CURL_CONFIG" "$@"; }
owner "$base" | jq --slurpfile lib library.json '.settings | .library = $lib[0]' > draft.json
owner --json @draft.json "$base/preview" > preview.json
jq '.operations' preview.json
```

This replaces the draft library. Check for removals. After reviewing every recipient, run `owner --json @draft.json "$base/test"` if a model is enabled and verify that it passes. To confirm that exact draft within ten minutes, run the following command.

```sh
jq -r '"Gateway-Review-Consent: " + .consent_token' preview.json |
  owner -X PUT -H @- --json @draft.json "$base"
```

Expect the next revision. If the settings changed, reload and preview again.

## Screen read results

Select a contracted GET or connected read, attach **Screen incoming instructions** and preview the local reviewer. This requires a trusted local Decisions model. The policy uses `"direction":"inbound"` and one or more block or audit questions. The gateway checks only the bounded result after projection, contract validation and response plugins. A block withholds the response with 403. An uncertain, invalid or unavailable required verdict also withholds it. An audit match allows delivery. This cannot undo a provider action. No mutation response, raw provider headers or binary data is eligible.

Use synthetic examples, including an ordinary instruction manual, to measure false positives and missed detections. For MCP pages, see [browser page screening](browser.md#screen-browser-pages).

## Compare a candidate

Select **Compare PII blocks in shadow mode**. This adds a `shadow` policy for one candidate per operation. It checks admitted, already screened request bytes in memory. Open **Review activity** to compare what passed or received approval with what the candidate would have done. The latest 200 comparisons live in memory until restart. Denied requests are excluded.

A shadow policy accepts a PII scan or questions. Questions require a trusted local Decisions reviewer and an existing live review on the request. A separate client and two background slots isolate candidate checks. Larger bodies, saturation or ineligible traffic show as skipped. A 750 ms deadline or malformed answer yields unavailable. Neither counts as a clear finding. The underlying local model service may still share compute resources. No second provider request or new approval is created.

Set `"sample_percent": 10` on the shadow policy to randomly select about one in ten admitted requests. The default is 100. Unselected requests leave no comparison. Activity counts skipped and unavailable checks separately. **Mark false positive** and **Undo false positive** annotate the selected candidate detection only. Feedback expires with the comparison and has no effect on live totals, policy or enforcement.

To promote a candidate, remove `sample_percent`, change its direction to `outbound`, set `screening.local_only` if needed and repeat preview, consent and testing. Check the reviewer list carefully. The promoted policy can change where requests go for review.

## Limit a key to an operator task

Attach **Check against assigned task** to the intended operations and apply the policy. In **Workload keys**, choose only the routes required for this task, enter a short purpose under **Operator task** and issue a short-lived key. For the authenticated operator API, supply the same values to `POST /v1/keys`.

```json
{
  "agent": "researcher",
  "routes": ["flight-search"],
  "ttl_seconds": 300,
  "task": "Compare flight prices. Do not book a ticket."
}
```

Each selected operation must have an intent question or task event. Omit booking from the grant even if the agent usually has that permission. The purpose is immutable for this key, limited to 1024 bytes and kept in memory. The key ID identifies the task. Inventory shows its task status without the purpose. Revoke it using the normal key controls. A policy revision invalidates the task. Restart, revocation and expiry end the grant. An agent cannot assign its own task. Workload-issued and temporary browser keys cannot run task-required operations.

Only the trusted local Decisions model sees task text, the operation name and the screened proposal. Separate outbound model review can still see the proposal. Use a fixed local-only route when the proposal must stay private. Scope enforcement comes first. A clear result never grants additional operations.

### Watch a read followed by a transfer

Add the following two definitions to the library, binding the first to a sensitive read and the second to a transfer. Start with `observe_export` to journal a finding. Change to `export` to require one-use approval for transfers after a successful sensitive read. Issue a new task key after applying changes.

```json
[
  {"id":"read-contacts","direction":"intent","event":"sensitive_read"},
  {"id":"export-report","direction":"intent","event":"observe_export"}
]
```

The sequence rule remembers only whether the gateway released a successful sensitive read during this grant. It does not prove a transfer contains that data. Event-only rules do not need a model. Calls using one task key are serialized by rejecting overlapping requests with 409. Separate keys are separate tasks. Do not give a workload concurrent independent grants if it must stay within a single task.

## Send selected questions to a specialist

Enable a classifier. In **Policy draft (JSON)**, adapt the example below to an existing route and a trusted local Decisions API. The specialist receives the operation name and HTTP method. The existing route and agent rules still apply, including any separate body review.

```json
{
  "profiles": [{
    "id": "scope",
    "reviewer": {"endpoint": "http://127.0.0.1:8090/v1/decisions", "model": "scope", "timeout_ms": 900},
    "input": "operation",
    "concurrency": 2
  }],
  "policies": [{
    "id": "confirm-deletion",
    "direction": "outbound",
    "specialist": "scope",
    "screening": {"questions": [{
      "name": "deletion", "instructions": "Does the proposed operation delete data?",
      "threshold_percent": 40, "action": "approval"
    }]}
  }],
  "bindings": [{"route": "send", "policy": "confirm-deletion"}]
}
```

Choose `operation`, `body` (the screened request text) or `both`. The request also includes a specialist marker and the policy questions. It omits the destination URL, injected credentials and earlier verdicts. Check every recipient in Preview. Confirm, run the synthetic probes for all models and apply. Probe inputs are synthetic examples, independent of the live input selection.

For a network deployment, set `GATEWAY_DECISION_SPECIALISTS=scope` on the gateway and bind `GATEWAY_DECISION_SPECIALIST_SCOPE_ENDPOINT` to the exact trusted HTTPS URL. Use the same URL in the profile. Set the corresponding `_KEY_FILE` or `_KEY` and optional `_CA_FILE` on the server. Use comma-separated IDs with letters, digits and underscores for multiple bindings. Keep hosted OpenAI review in the separately authorized primary stage.

Up to four profiles run once each in binding order before general outbound review. Each has 1–8 concurrent requests and a timeout of 100–5000 ms. The specialists share a five-second deadline per send. A veto, invalid answer or unavailable required reviewer stops the send. No automatic fallback is attempted. Activity identifies each stage by profile ID.

**Payment commitments** adds a local question about fees, penalties and recurring obligations. Review its example thresholds. Enforce payment limits separately with spending controls. A model cannot authorize spending beyond a hard limit.
