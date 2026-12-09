# Plan

## POC

Container builds share one Dockerfile across Docker and Podman. See [container setup](docs/containers.md) for the dual-network deployment and packaged-image checks.

- Prove opaque, time-limited credentials with per-agent operation grants, rotation by replacement, and revocation.
- Forward to fixed HTTPS destinations and inject provider credentials only inside the gateway. Optionally restrict configured destinations with a gateway-wide domain allowlist and denylist.
- Prove both sides of the network boundary: a sandboxed client cannot directly reach the Internet and can call exactly its allowed gateway operations.
- Add opt-in request review by a local model. A reviewed route denies configured risk categories and fails closed if the model cannot decide.

## MVP acceptance gates

- Managed operator console: one-time owner setup, role-separated sessions and user management, and revisioned default/per-agent request rules. Qualify first login and restart with a disposable database; check new rules against an already-issued workload key and confirm denied requests never reach the upstream. See [operator console setup](docs/operator-console.md).

- **Agent execution modes:** configure deny, human approval, or automatic execution per agent and operation without broadening the route allowlist. Automatic overrides require deterministic contracts and never override explicit mandatory approval or permit DELETE.

- **Operator approval:** mutations default to approval. Prove pending, denial, exact body/key binding, expiry/revocation, and concurrent single-use consumption at the gateway boundary. No provider request on denial.
- **Data protection:** the gateway supports opt-in, closed JSON contracts with enumerated field values on both request and response. Keep local classification as another veto. Extend the controls for integrations that need richer payloads, and prove with planted secrets in both directions and fixtures that exercise prompt injection, oversized bodies, and policy failure. The gateway cannot infer every harmful side effect or guarantee that arbitrary text is safe.
- **Credential custody:** named, host-bound API credentials support bearer, fixed API-key headers, and HTTP Basic using gateway-only environment references and mandatory response contracts. Choose an operator-approved secret authority for managed custody. Keep distinct API, OAuth, web session, and TOTP enrollment references out of agent config. The gateway should apply credentials to approved destinations, not expose them to agents or generated clients. Prove rotation, expiry, audience and scope restrictions, and no secrets in logs or transcripts.
- **OAuth:** use provider-supported flows following RFC 9700. Pin issuer, audience, scopes, and endpoints; exercise expiry, refresh, revocation, callback validation, and denial paths against a fixture before using a real account.
- **Web and TOTP:** qualify one named site adapter and one enrolled test account. Keep cookies, forms, TOTP seeds, and generated codes inside the trusted broker. Permit only explicitly configured actions and origins; fail closed when a site's workflow changes. Do not introduce a generic authenticated browser or raw code export as part of the MVP.
- **Operator console:** provide approval review, workload key lifecycle, and effective route views first. Enterprise acceptance also requires operator SSO, role separation, durable and exportable audit evidence, accessible keyboard/mobile flows, and policy editing with validation and rollback. Add provider enrollment screens only after the credential and operator trust boundaries are settled.
- **Agent integration:** the gateway generates a Python client scoped to an active workload key, with no embedded credentials or provider destinations. Ship additional client and tool manifests as needed. Treat generated code as untrusted and execute it only within the egress-isolated workload boundary.

## Before production

- Test the actual agent runtime sandbox with deny-by-default egress, controlled DNS, and isolated workload networks. Qualify gateway-side egress policy independently of application DNS checks.
- Add authenticated TLS ingress and integrate key issuance with workload identity. Keep the admin plane out of the workload network.
- Move upstream keys into a secret provider. Add per-agent limits and a durable, payload-free audit trail. Decide whether grants need persistence or should continue to die on restart.
- Add typed adapters for APIs that need parameter-level permissions. Treat generic forwarding or `CONNECT` as separate scope, not as an extension of authenticated API routing.

## Priorities after the single-instance MVP

The managed gateway now includes agent-requested mTLS enrollment, revisioned decision models, per-route Bitwarden autofill, durable receipts, quota and approval controls, and single-instance operational recovery. See the [operator guide](docs/operator-console.md), [vault authentication methods](docs/vault-autofill.md), and [qualification record](docs/qualification.md).

### Certificate-only workload authentication

Today an enrolled client certificate establishes workload identity, and an expiring bearer key narrows which operations a run can use. Enrollment does not issue a certificate or grant provider access.

- Evaluate an opt-in certificate-only mode first. Derive the workload identity from the verified TLS peer and look up grants server-side. Keep named routes, approval requirements, data controls, and audit attribution unchanged. Leave certificate-plus-key mode available where a run needs narrower temporary permissions than its workload.
- Use a unique private key per workload and short-lived certificates from an operator-controlled issuer. Compare the existing leaf-fingerprint model with stable workload identities from a trusted issuer, such as SPIFFE/SPIRE, before choosing how renewal should preserve enrollment. Do not accept arbitrary certificate names as identity or give agents signing authority.
- Prove renewal, workload suspension, certificate expiry and revocation, including when a connection is already open. An unapproved, revoked, or wrongly scoped workload must never gain access. Keep upstream provider credentials in the gateway.

### Connected accounts across providers

- Add a **Connections** page. An authorized operator selects a provider, completes its consent flow, then chooses the account or asset to connect. Show each connection by provider and account name so an operator can distinguish two Pages or profiles on the same service. Show the connected account, granted permissions, and which agents may use it. Support reconnect and disconnect. Keep operator sign-in and mailbox consent independent.

Each provider connector declares its supported account types, operations, required permissions and token lifecycle. Show an operation as available only when the app has the required provider access, the account has consented and the operator has granted that agent access to the selected asset. Keep credentials in the trusted broker. Existing request and response policy plugins can review those operations.

#### Google and Gmail

- Add a trusted provider adapter for account enrollment and token refresh. Google's authorization and token endpoints use different origins, while the MVP OAuth adapter requires one issuer origin and rotating refresh tokens. Pin Google's documented endpoints, bind the callback to the initiating operator and browser session, and validate one-time state and PKCE. Bind each connection to the verified Google issuer and account subject. Keep durable refresh grants in OpenBao with narrowly scoped write access and preserve the existing grant when a successful refresh omits a new refresh token. [Google web-server OAuth flow](https://developers.google.com/identity/protocols/oauth2/web-server)
- Start with a typed **list inbox metadata** operation using `gmail.metadata`. Return a bounded list of message references and explicitly selected headers. Bind each workload grant to one connection and operation. Treat header text as untrusted, and keep it out of audit logs. Add reading bodies or sending mail as separate capabilities with incremental consent. For sending, require approval of the exact account, recipients and message. Review Google's verification and data-handling requirements for the deployment before rollout. [Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes)
- Qualify with two disposable accounts. Prove that one account's workload cannot read the other's inbox, declined consent creates no usable grant, a restart preserves an authorized connection, and disconnect blocks already-issued workload keys from using it. Exercise expired tokens and revoked consent, then verify a metadata read with a designated Google test mailbox before listing the connector as supported.

#### Social connectors

| Connector | First account and operation to qualify |
| --- | --- |
| Facebook | Let an operator choose one Page they manage. Start by reading that Page’s name and identifier. Request Page publishing permissions only when enabling a publishing operation. [Facebook Pages API](https://developers.facebook.com/docs/pages-api/) |
| Instagram | Use Instagram Login for a professional account (business or creator). Start by reading its profile and listing a bounded set of its media. Add publishing as a separate capability. [Instagram API with Instagram Login](https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/) |
| LinkedIn | Let a member authorize a post using Share on LinkedIn and `w_member_social`. Qualify organization posting separately with the required Community Management product access and organization role. [Member sharing](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin) · [Community Management](https://learn.microsoft.com/en-us/linkedin/marketing/community-management/community-management-overview) |

For publishing, show the provider, exact destination account or Page, audience where supported, final text and media in the approval preview. Bind the approval to that content and destination. Qualify each connector with designated test assets. Verify that switching the asset invalidates an approval, loss of a provider role blocks the operation, and disconnecting one account leaves other connections usable.

### Gateway-managed sign-in with Bitwarden

The MVP implements browserless Basic, bearer and API key injection, client credentials, session cookies, and bounded same-origin HTML forms. Interactive browser sign-in is a separate future integration.

For a vendor that requires a password form, an operator enrolls a named site adapter, its approved sign-in origins, a dedicated account, and the permitted actions. The gateway's private browser broker resolves the username and password through the `bitwarden` credential plugin immediately before sign-in. The agent calls a named operation such as reading invoice status. Its response contains only the fields defined by that operation.

- Bind each credential to its organization, collection, item, account, and approved sign-in origin. Validate the top-level origin, frame origin, and form submission destination before filling either field. Pin any supported identity-provider redirects in the adapter and stop if the workflow changes.
- Isolate browser sessions by workload trust group, vendor, and account. Keep passwords, session cookies, authentication headers, browser profiles, and the sign-in page inside the broker. Disable agent access to browser controls, screenshots, traces, and raw HTML. Protect any persisted session with the same custody controls as a provider grant.
- Support operator-assisted sign-in for MFA, passkeys, CAPTCHA, and new consent prompts when the vendor requires them. Expire or invalidate the session on disconnect, credential rotation, account suspension, or provider revocation. Apply approval and audit rules to the requested business action independently of sign-in.
- Qualify a single read-only operation with a designated test account. Verify the result and use planted credentials to check agent responses, generated clients, telemetry, and audit exports. Exercise changed form targets, cross-account attempts, expired sessions, rotation, and human challenges. Record the approved vendor, account class, and operation before enabling it in production.

### Deployment follow-up

- Qualify the specific vendor accounts, operations, app scopes and permitted data fields for each production deployment. The connected-account read adapters have synthetic provider coverage. LinkedIn, social publishing, and interactive browser sign-in remain future work.
- Provision and exercise the independent archive, signed and encrypted backups, workload CA, release-signing custody, egress policy and alert delivery in the intended environment. [Audit operations](docs/audit-operations.md) · [Recovery](docs/recovery.md) · [Releases](docs/releases.md)
- Rehearse recovery against the required recovery time and acceptable data loss. Continuous multi-replica availability would require a different state and coordination design from the MVP’s single managed SQLite instance.
- Add provider-specific status lookups when an upstream supports them. The current receipt journal supports operator reconciliation against an external evidence reference.
