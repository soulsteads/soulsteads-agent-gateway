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
