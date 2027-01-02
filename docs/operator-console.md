# Manage users and request rules

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use the private console to enroll an owner, grant named operations, review requests or suspend access. The operator plane is separate from the workload listener; neither an operator session nor a policy draft is a workload credential.

**On this page:** [Initial setup](#initial-setup) · [Operator roles](#operator-roles) · [Agent rules](#agent-rules) · [Decision models](#decision-models) · [Operator SSO](#operator-sso) · [Emergency identity suspension](#emergency-identity-suspension) · [Agent-requested workload enrollment](#agent-requested-workload-enrollment) · [Agent browsers](#agent-browsers) · [Consequential operations](#consequential-operations) · [Provider enrollment and audit](#provider-enrollment-and-audit) · [Read the policy dashboard](#read-the-policy-dashboard) · [Browser qualification](#browser-qualification)

## Initial setup

Run the gateway with an explicit operator database in a private, persistent directory. For a local test as your current user:

```sh
umask 077
mkdir -p "$HOME/.local/state/soulsteads-agent-gateway"
export GATEWAY_OPERATOR_DB="$HOME/.local/state/soulsteads-agent-gateway/operator.sqlite3"
export GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
cargo run --locked -- gateway.example.json
```

Open `http://127.0.0.1:8081/console` from a trusted operator browser. The initial setup form asks for the one-time enrollment code (the bootstrap key), then a username and new password. The first account is the owner. The bootstrap key is not a session or a recovery password; it cannot sign in, call normal operator APIs, or create a second owner through setup. Keep the operator listener on loopback. Use an authenticated tunnel or separately configured trusted TLS termination if you need remote access; do not expose operator port 8081 to agents or the Internet.

In a container, mount a dedicated writable state directory and set `GATEWAY_OPERATOR_DB` to a path inside that mount. The directory and existing database must be accessible only to the gateway's mapped UID/GID (`65534:65534` inside the standard image). Rootless Podman needs ownership in its user namespace, not necessarily host UID `65534`. Leave the rest of the runtime filesystem read-only. Back up the database from a stopped gateway or with SQLite's backup tooling. Run one instance per database. Do not remove the database variable to recover access: omitting it intentionally selects the legacy operator-key mode with no managed rules.

## Optional decision timeout storage

Once the owner configures a decision model, **Decision models → Settings
storage** can save a local SQLite copy or connect to a shared PostgreSQL
scope. Gateway shares the decision model timeout (100–5000 milliseconds).
Each installation keeps its own classifier endpoint, model ID, router
credential, review rules, routes, and agent grants. A restored timeout
must pass Gateway's synthetic classifier checks before it becomes active.

The local copy lives in the private directory containing
`GATEWAY_OPERATOR_DB` (mode 0700). Operator accounts, audit data, and
decision revisions continue to live in the operator database. A managed
owner can use the same review from the host's loopback terminal. Provide
`--owner NAME` for a hidden password prompt, or supply that owner's
managed session as `GATEWAY_OPERATOR_TOKEN`.

```sh
soulsteads-agent-gateway storage --owner owner status
soulsteads-agent-gateway storage --owner owner sqlite
soulsteads-agent-gateway storage --owner owner postgres
```

Use a dedicated settings database with verified TLS and SCRAM channel
binding. The dedicated database and public schema must revoke public
access. Give `soulsteads_gateway_settings_owner` only connection access
and ownership of `soulsteads_gateway_settings`. Enter the same scope on
each installation. The review shows the actual host, database, role, and
changes before you confirm.

For noninteractive use, supply the owner password through
`--owner-password-file` (mode 0600). A private PostgreSQL connection
profile can be passed with `postgres --profile /private/settings.json
--scope team`. Run with `--json` or `--preview` for a receipt and repeat
with `--confirm REVIEW` to apply. The CLI uses `GATEWAY_ADMIN_BIND` or
`http://127.0.0.1:8081` by default and accepts an explicit loopback
`--url`.

After local edits, use **Review sync** or `storage sync` to reconcile
copies. If they disagree, review **Use stored copy** or **Publish local
copy** to select the source. **Switch to SQLite** works while the shared
PostgreSQL server is unreachable. The saved timeout stays active.

## Operator roles

| Role | Allowed work |
| --- | --- |
| Owner | Manage accounts and rules, enroll providers and export audit evidence. Also has operator privileges. |
| Operator | Issue/revoke workload keys and review, accept or reject approval requests. Cannot administer accounts or change rules. |
| Viewer | Read console inventory and rules. Cannot issue keys, edit rules, view approval request bodies or manage users. |

At least one owner must stay enabled. Keep a second separately controlled owner to avoid an unrecoverable lockout.

The regular browser console holds the Gateway session token in tab memory. A
reload requires a new sign-in. The SSO ingress maintains its own session cookie.

When you sign in with a local account in the Linux Gateway app, its private
profile stores a short-lived HttpOnly session cookie for the admin port.
Reopening the same port restores the session until its original 12-hour
expiry. Restarting the Gateway service ends that session. Signing out
revokes it and clears the cookie before the app shows the sign-in form.
If Gateway cannot confirm sign-out, try again when the service is available.

Disabling an account, changing its role, or resetting its password invalidates
existing sessions for that account. Log out or lock the console when leaving
it unattended. The database keeps salted Argon2id password verifiers. Session
tokens and workload keys stay in service memory.

### Change your local password

If you signed in with a local username and password, select **Change password** beside **Sign out**. Enter your current password and confirm the new one. This is available to Owners, Operators, and Viewers for their own enabled, unsuspended account only. A successful change signs you out of all your Gateway sessions, including the one you used to make the change. Sign in again with the new password. It does not change your role or affect workload keys. SSO users change their password with their identity provider; legacy admin keys do not have this control. If you cannot sign in or do not know the current password, ask an Owner to reset it.

For API clients, send `POST /v1/auth/password` on the operator listener with your local session bearer token and a JSON object containing only `current_password` and `new_password`. Use 12–1024 UTF-8 bytes and no CR or LF in the new password so it works in the browser sign-in field.

| Result | Next step |
| --- | --- |
| `204 No Content` | Obtain a new session with `POST /v1/auth/login`. |
| `401` | The session is invalid or stale. Sign in again. |
| `403` | The current password is wrong or the session is ineligible. |
| `429` | Password changes are rate-limited per account and bounded in parallel. Wait and try again. |

The response and audit records contain no passwords, verifiers or bearer tokens.

## Agent rules

The Rules page edits the optional default rule set and optional per-agent rule sets. Both apply when configured. Rules never grant access to a new destination: the operation must first be a named route assigned to the agent and included in its workload key. The route still has its fixed HTTP method and URL. Host allow/deny settings, approval requirements, model vetoes, and data contracts remain separate gates.

Each rule has an action (`allow` or `deny`), a method selection, and optional host and path regular expressions. Leaving the method selection empty matches any configured method. Blank regex fields match any host or path; if specified, each regex must match the entire field. Matching uses the configured, canonical DNS host and URL path, excluding the query string. Use Rust regex syntax, not JavaScript lookaround or backreferences. For example, a host pattern `api[.]example[.]com` and a path pattern `/v1/items(/[0-9]+)?` can match an existing read operation.

- **Allowlist:** At least one allow rule must match. An empty allowlist blocks all requests for its scope.
- **Denylist:** Unmatched operations remain eligible within the existing route and key scope. Any matching deny blocks.
- **Deny wins:** Neither rule order nor an agent-level allow can override a matching deny or an unmet allowlist at another scope.

Select **Validate draft** to run server-side compilation and preview changes in request-rule decisions for configured agent operations. Apply checks the revision again before writing. The gateway retains saved revisions across restarts. Owners can load a prior revision from **Revision history**, validate it against the current gateway configuration, and apply it as a new revision. Revision 0 represents the initial empty policy. New rules apply to already-issued keys and the generated Python client, but cannot undo a request already sent upstream. If a concurrent owner saves first, reload the newer revision before editing again.

## Decision models

Owners can open **Decision models** to choose a classifier and configure model vetoes per agent and operation. An eligible operation that would normally need approval can use automatic mode with a model review. This requires a request contract for mutations, a response contract, and at least one veto category. Existing mandatory approval, DELETE restrictions, agent scope, request rules, destination policy, and deterministic contracts still apply. Configured route vetoes apply alongside agent vetoes. Uncertain or flagged results block the request. An unavailable, malformed, or timed-out classifier also blocks dispatch.

**Active classifier** shows the model and revision in use. Edit **Classifier draft** to prepare a different model or router connection. Switching between connection types keeps each type’s draft endpoint and model or entrypoint while the editor is open.

To screen an automatic operation for PII, enable **Use a decision model** and select **Decisions API**. Enter the endpoint, model ID (deployment name for Azure) and a timeout between 100 and 5,000 milliseconds. Select the agent and check **Personal information** for the operation. The default threshold blocks a PII probability of 50% or higher. Lower it to block more requests. For all agents and approved requests, put `"review": {"deny_on": ["pii"]}` on the route.

**Each classifier sees the validated body, including any personal information left after redaction.** Configure [server-side endpoint bindings](gateway-reference.md#choose-trusted-reviewers) before selecting an HTTPS reviewer. To use both a private model and a hosted reviewer, enter the hosted reviewer in the draft, select **Check locally before external review** and enter the private model. Leave a risk threshold blank to use the stage default.

For a local Chat Completions server, choose **OpenAI-compatible Chat Completions**. For example, use `http://127.0.0.1:8000/v1/chat/completions` with model `qwen38` and **Disable thinking for compatible models** enabled.

Under **Route screening**, choose a route. These settings apply to all agents, including approved requests. File-defined controls are read-only. Use **Local classifiers only** to keep that route off the hosted reviewer. **Local PII scan** works even without a model. Choose [what happens on a match](gateway-reference.md#choose-what-happens-on-a-match). Only the local scan can redact values. Each custom question requires a Decisions reviewer and sends its instructions to that route's final reviewer.

1. Select **Preview changes**. Check the affected agent operations and the model endpoints that could receive their bodies. Confirm the change when prompted.
2. Select **Run synthetic test** when using a model. Check the public read and three built-in veto tests for each stage. These probes contact the candidate classifiers with synthetic inputs. Test custom questions and redaction separately with non-sensitive examples.
3. Select **Apply settings**. If you edit the draft, preview and test it again.

Open **Review activity** to see detection rate, mean latency and recent outcomes. Each scan and model call counts separately. Owners can mark or unmark a detection as a false positive. These annotations have no effect on enforcement. The window holds the latest 200 journaled checks in memory, resets on restart and excludes request bodies, answers and matching values.

Changes apply to already-issued keys. If a revision changes after review begins but before dispatch, the request must be retried. The audit log records the revision and backend identity used for each verdict.

The operator database stores the initial file settings as revision 0 and persists each applied revision. **Revision history** loads earlier settings as a rollback draft. Preview and retest the draft, then apply it as a new revision. The owner endpoints are `GET/PUT /v1/decision-model`, `POST /v1/decision-model/preview`, `POST /v1/decision-model/test`, `GET /v1/decision-model/history[/{revision}]`, and `POST /v1/decision-model/rollback/{revision}`. Rollback takes `{"expected_revision": <active revision>}`.

In the settings document, `route_screening` maps editable route names to screening rules. When preview returns a `consent_token`, send it in `Gateway-Review-Consent` on apply or rollback. Only the latest issued token is valid, for ten minutes, for the same owner, draft and revision. A missing or stale confirmation returns 412. For activity use `GET /v1/decision-model/analytics`. To update a detection use `PUT` on the same path with its `request_id`, `stage` and a boolean `false_positive`.

See [Reusable decision policies](decision-policies.md) to attach the same disclosure and approval rules to multiple operations.

### Semantic Router preview

Use an entrypoint configured to select risk outcomes through the router's decision algorithm. Choose **Semantic Router preview** and enter the entrypoint, exact router configuration hash, and the mapping from router selections to clear, uncertain, or one or more veto categories. A two-choice policy can map a known-safe selection to clear and the other selection to all three veto categories. Configure the router to use its local decision model for this entrypoint. A preview that selects a general-purpose language-model backend under an unrelated routing policy does not establish a risk verdict.

Run the gateway and router in a shared trusted network namespace so the gateway can reach the router over loopback. Set `GATEWAY_DECISION_ROUTER_ENDPOINT` to the router's exact `http://127.0.0.1:<port>/api/v1/routing/preview` or IPv6 loopback URL. Supply its token through `GATEWAY_DECISION_ROUTER_TOKEN_FILE` or `GATEWAY_DECISION_ROUTER_TOKEN`. The token stays outside browser settings and revision history and is sent only to that bound preview endpoint. Restart the gateway after rotating its token. The gateway distinguishes explicit decision selections from fallback responses and checks the pinned configuration hash on every review. After a router configuration change, preview and test the new hash before applying it.

## Operator SSO

Run an OIDC ingress such as OAuth2 Proxy behind Nginx on the operator network. Configure the identity provider to require your operator authentication policies and register the callback `https://console.example.com/oauth2/callback`. Keep gateway and OAuth2 Proxy listeners on loopback. Complete initial owner setup through the trusted loopback console before enabling normal SSO use.

Create an operator-controlled JSON file and set `GATEWAY_OPERATOR_SSO_CONFIG` to its path. The issuer string must match the issuer configured in the ingress. Map the stable OIDC `sub` values of authorized operators to gateway roles.

```json
{
  "issuer": "https://idp.example.com/tenant",
  "subjects": {
    "00u-operator-subject": "operator",
    "00u-auditor-subject": "viewer",
    "00u-security-owner-subject": "owner"
  }
}
```

Set `GATEWAY_OPERATOR_SSO_KEY` to a dedicated secret generated with `openssl rand -hex 32`. The gateway and Nginx use the same secret solely for assertions on `POST /v1/auth/sso`. Keep it in gateway secret configuration and in a private Nginx configuration file. Use the sample Nginx virtual host after supplying TLS, the actual issuer, and the private key. It authenticates the console through OAuth2 Proxy and replaces the identity assertion headers on the SSO endpoint. The local admin listener must remain inaccessible from the operator network and from workloads. [Nginx configuration example](operator-sso.nginx.conf)

Configure OAuth2 Proxy 7.12 or newer with the client secret and cookie secret supplied through its normal secret environment configuration. The OIDC provider's default user claim is `sub`.

```sh
oauth2-proxy \
  --http-address=127.0.0.1:4180 \
  --provider=oidc \
  --oidc-issuer-url=https://idp.example.com/tenant \
  --client-id=soulsteads-operator-console \
  --redirect-url=https://console.example.com/oauth2/callback \
  --email-domain=example.com \
  --code-challenge-method=S256 \
  --insecure-oidc-skip-nonce=false \
  --cookie-secure=true \
  --cookie-samesite=lax \
  --cookie-expire=1h \
  --cookie-name=__Host-soulsteads-operator \
  --set-xauthrequest=true \
  --reverse-proxy=true \
  --upstream=static://202
```

Open the HTTPS console through the ingress and select **Sign in with SSO**. The gateway records SSO users as `sso:<subject>` and issues sessions that expire after one hour. Sign out revokes the gateway session. Follow the identity provider’s sign-out procedure to end the separate ingress session. A local owner can still sign in through trusted loopback for recovery.

On Unix, replace the subject map atomically and send `SIGHUP` to the gateway process. To rotate the proxy assertion key live, start with `GATEWAY_OPERATOR_SSO_KEY_FILE` in place of `GATEWAY_OPERATOR_SSO_KEY`. Keep the key file private to the trusted runtime. Replace the key file atomically, reload the gateway with `SIGHUP`, and reload Nginx with the matching key. New SSO sign-ins may fail until both services have loaded the same key. A validated change ends existing gateway SSO sessions and invalidates their votes on pending two-person approvals. Neither an unchanged reload nor a rejected configuration ends sessions. To move to a different issuer, use a separate trust group and revalidate operator mappings and grants before cutover.

## Emergency identity suspension

Owners can expand **Emergency identity suspension** on **Workload keys**. Operators and owners can inspect unexpired keys and see their issuer, routes and suspension state.

| Suspend | Effect |
| --- | --- |
| Workload | Blocks new keys for that identity and requests using existing keys. |
| Operator | Ends their sessions, blocks new sessions and blocks requests using keys that operator issued. |

A suspension invalidates pending approvals associated with the workload, its issuing operator or that operator's votes. The last enabled local owner is protected from suspension. Owners can still revoke individual keys while an identity is suspended.

Suspensions persist in the operator database. Resume restores eligibility for unexpired keys and requires suspended operators to sign in again. Revoke a key to keep it unusable after an identity resumes. These controls start at the gateway's admission boundary, so an already dispatched operation can still complete.

The operator API accepts `PUT /v1/identities/workload/{agent}` and `PUT /v1/identities/operator/{username}` with `{"suspended":true}`. Use `false` to resume. Encode the identity as one URL path segment. For SSO accounts use `sso:<subject>`.

## Agent-requested workload enrollment

Set `"enrollment_enabled": true` in the configuration named by `GATEWAY_TLS_CONFIG` to accept requests on the workload mTLS listener. Enrollment requires `GATEWAY_OPERATOR_DB`. Use the instance's existing trusted client CA to issue a client-auth certificate and provide the workload with its certificate, private key, and the gateway's server CA. The private key stays with the workload. Existing static `workloads` mappings continue to work. A fingerprint already in that map cannot request enrollment.

The workload presents its certificate and requests an existing agent alias. The [gateway-enrollment skill](../.agents/skills/gateway-enrollment/SKILL.md) can submit that request and check its status. Codex discovers it under `.agents/skills`; `.claude/skills` and `.codex/skills` link to the same directory. Provision the certificate, the private key path, and the gateway server trust bundle before asking the agent to use the skill.

```sh
curl -fsS --cacert "$GATEWAY_TLS_CA" --cert "$GATEWAY_TLS_CERT" --key "$GATEWAY_TLS_KEY"   -H 'Content-Type: application/json' -d '{"agent":"worker"}'   "${GATEWAY_URL%/}/v1/workload/enrollment"
```

The gateway computes SHA-256 over the leaf certificate's DER encoding from the authenticated connection. The owner obtains the same leaf certificate independently through the issuing authority or an authenticated workload owner and computes its fingerprint. Enter the resulting 64 hexadecimal characters in **Workload keys → Workload enrollment → Review enrollment**. Approving binds the exact certificate to the requested alias. An agent can poll its own request with `GET /v1/workload/enrollment` over the same certificate.

```sh
openssl x509 -in independently-obtained-workload.pem -outform DER | openssl dgst -sha256 -r
```

Before approval the certificate can access its enrollment request only. After approval, it can request a short-lived key from `POST /v1/workload/keys` with `{"routes":["read"],"ttl_seconds":300}`. That key is scoped to eligible configured operations for the alias, returned over mTLS, and usable only with the same enrolled leaf. Source policy, approvals, and suspension still apply.

Pending requests expire after 24 hours. The workload can resubmit for the same alias with the same certificate. The gateway limits enrollment traffic and keeps enrollment records across restarts, including revoked fingerprints. **Revoke enrollment** removes the binding and its in-memory keys. A revoked certificate cannot enroll again. Provision a new CA-issued certificate to replace it. Turning off enrollment blocks enrolled leaves from workload access while preserving their recorded state. TLS configuration rejects a static mapping for a fingerprint already recorded by enrollment.

Owner endpoints are `GET /v1/workload-enrollments` and `POST /v1/workload-enrollments/{fingerprint}/approve` or `/revoke`. Both mutations require the listed `revision`. Approval also requires `verified_fingerprint` from the independent certificate check.

## Agent browsers

Owners can review [browser permissions](browser.md#set-up-a-personal-browser) under **Access → Agent browsers**. Expand a configured browser to inspect its pages, link directories, search pattern, publication destinations and payload contracts. For a pending request, verify the certificate fingerprint independently before approving. Use **View access → Revoke access** to stop future browser calls. **Providers → Credential autofill** separately controls the enrolled vault operations.

## Consequential operations

Add `consequential` to a mutating route in the gateway configuration to require two distinct managed operator identities and enforce an operation cap and a shared account cap. Assign each approver one controlled account. A second session for the same account cannot supply a second vote. The required approvals and quotas appear in the route inventory, the effective workflow view, and policy previews for affected routes.

```json
"consequential": {
  "account": "billing-primary",
  "operation_daily_limit": 5,
  "account_daily_limit": 10
}
```

Use the same account alias and account limit for every designated route that uses the same upstream account. Each named operation has its own operation limit. Gateway instances use their own database and quotas, so route all occurrences that must share a budget through the same instance. Use these controls with the managed operator database.

Both votes apply to one exact request, one key, and the current request and decision policy revisions. A new revision requires a fresh approval. The gateway checks both approvers and charges the quota at dispatch admission. The counter resets by UTC day and survives a restart. An admitted call counts even if the upstream fails to confirm its outcome. A request refused because the quota is exhausted returns HTTP 429. Approval requests and session state are short-lived in memory and must be recreated after restart.

## Provider enrollment and audit

The **Providers** section shows named OAuth connections and web accounts configured for the gateway. For OAuth, open the provider authorization link, complete consent, and refresh enrollments in the console. For web accounts, provision the test account in the configured secret authority before enrollment. The gateway checks that provisioning before activation. Owners can revoke OAuth connections or disable enrolled web accounts from the same section.

Under **Providers → Credential autofill**, owners can see configured vault-backed operations and their destination host, authentication type, and status. Autofill starts disabled for each operation. Select **Enable autofill** to let the gateway attach the configured vault credential after the operation passes its other controls. Select **Disable autofill** to block further credential use for that operation. The setting survives a restart. Select **Refresh autofill** to reload the current state. If another owner changes the operation while it is open, the console reloads its configuration before it can be changed again.

The **Audit log** lists request intents and outcomes, correlating them by request ID. Open or reload the log to see the newest events; use **Load more events** to inspect older pages. The owner’s JSON Lines export still includes the complete journal in ascending event ID order. Treat exported operator and workload identities as internal records. A status of 0 records intent. If the matching outcome is absent, reconcile the request before retrying it.

Keep agent runtimes on an isolated network as described in [container setup](containers.md).

## Read the policy dashboard

The dashboard counts configured workloads, destinations and operations. Its access chart counts each assignment of an operation to a workload. The same operation can have different decisions for two workloads. The protection bars show how many configured operations use each control. Use **Rule explorer** to filter by workload and decision. Expand a row for the exact destination, model or operator review, quotas, and response controls. The dashboard shows policy configuration. A connector can also require enrollment, valid credentials and an available upstream before it can execute.

For a connected-account operation, **Connection access** shows the separate grant requirement. Owners see how many grants they have saved for the selected workload and operation and can choose **Manage in Connections** to change them. A saved grant does not override a blocked route or replace a workload key. **Saved connection grants unavailable** means the console could not read them, not that no grants exist.

## Browser qualification

A fast DOM regression uses the shipped console HTML and scripts against synthetic same-origin API responses: run `npm ci --ignore-scripts` and `npm test` in `scripts/console-tests/`. This exercises editor and UI state transitions, but does not qualify the Rust server or a browser's real layout.

The Chromium smoke test starts a gateway on disposable loopback ports, uses a temporary database, simulates trusted ingress assertions, and writes desktop and mobile screenshots. Use a Node.js version with `node:sqlite`, install Playwright and axe-core in a temporary directory, and use a local Chromium binary.

```sh
qa_dir=$(mktemp -d)
npm install --prefix "$qa_dir" playwright axe-core
cargo build --locked
NODE_PATH="$qa_dir/node_modules" PLAYWRIGHT_CHROMIUM_EXECUTABLE="$(command -v chromium)" \
  node scripts/console-browser-smoke.cjs target/debug/soulsteads-agent-gateway "$qa_dir/screenshots"
```

The test writes `console-desktop.png` and `console-policy-mobile.png` to the screenshot directory you pass above.

Managed requests return a generated `X-Request-ID`. Use it to match the operator or workload request to its intent, any model or plugin verdicts, and its final HTTP status in the audit export. The gateway records verdict labels and plugin aliases. Prompts, plugin data and credential values stay outside the audit journal.
