# MVP qualification

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

## GitHub Actions checks

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests targeting `main`, on pushes to `main`, and on manual dispatch. It has two checks:

- **Rust and fixtures** checks formatting, runs locked Rust tests and Clippy with warnings denied, builds the gateway, and runs the Bitwarden, installer, audit, and recovery checks with disposable state.
- **Container smoke** builds the image and runs `bash scripts/package-smoke.sh soulsteads-agent-gateway:ci`. It starts the packaged gateway with no network or host ports, checks the operator console, and verifies that the workload listener rejects unauthenticated access and does not serve the console.

These checks don't use production credentials or publish artifacts. The live provider, local model, and restricted deployment checks below are separate. Once both check names have reported successfully on a pull request, require them on `main` using the repository ruleset.

## MVP release checks

The release was exercised on Linux with a single managed gateway, disposable operator databases, Docker workload isolation and a live GitHub read. Pi 1.8.0 ran inside the workload namespace. Local inference used the model ID `qwen38`.

| Gate | Observed behavior | Repeat the check |
| --- | --- | --- |
| Workload isolation and ingress | The mapped certificate obtained a scoped key. A second workload identity could not use it. Direct IPv4, IPv6, DNS, peer services, classifier and admin access failed. A separate positive control reached the uplink fixture that the gateway firewall blocked. | `bash scripts/production-smoke.sh IMAGE scripts/qualified-pi.sh` |
| Real agent | Pi called its gateway tool, executed the generated Python client and returned the live value `rust-lang/rust`. The harness checked the transcript for bearer keys and private PEM keys. | Same Pi qualification command |
| Execution modes and approvals | Denied routes stayed outside the agent grant. A mandatory approval and DELETE rejected auto overrides. Concurrent use of an approved receipt produced one upstream request. Altered bytes, another key, denial, revocation and expiry prevented dispatch. | `cargo test --locked` |
| Automatic model review | A live model allowed one benign action. The route-level destructive rule and agent-specific confidentiality rule each vetoed a request. The fixture suite exercised uncertain, invalid, unavailable and late responses. | `bash scripts/local-model-smoke.sh` and `cargo test --locked` |
| Contracts and typed operations | Request and response fixtures exercised planted secrets, prompt injection, oversized bodies, duplicate names, nested objects and bounded arrays. The GitHub issue adapter checked permitted state and issue number against a disposable upstream. | `cargo test --locked production::` |
| Provider custody | A real HTTPS OpenBao KV v2 instance restricted the gateway to read access. The OAuth provider fixture exercised PKCE, callback binding, consent denial, refresh, revocation, expiry, audience and scope. An enrolled Fixture Portal test account exercised session and TOTP custody and rejected a changed workflow. The test checked generated client, inventory, audit and application logs for planted secrets. | `bash scripts/openbao-smoke.sh` |
| Operator access and policy | First setup, role restrictions, scoped key lifecycle, approvals, validation, rollback, restart and audit export passed. A separate local signed-OIDC test exercised Nginx and OAuth2 Proxy in front of the gateway. | `cargo test --locked` and the Chromium command in the operator guide |
| Browser usability | Chromium exercised keyboard approval review, desktop and 320 px mobile layouts, viewer restrictions and automated accessibility checks. | [Browser test and screenshots](operator-console.md) |
| Policy plugins | A separately running Python freeze plugin blocked mutations before dispatch. A response hook received validated fields only. Invalid, oversized, late or missing plugin replies failed closed. | `cargo test --locked plugin` |
| Packaging | The legacy demo and policy-enabled Compose smokes passed. Docker and rootless Podman ran the packaged image checks. | `bash scripts/smoke.sh`, `bash scripts/smoke.sh --policy` and `bash scripts/container-smoke.sh ENGINE IMAGE` |

## Managed gateway qualification

| Capability | Observed result |
| --- | --- |
| Agent-requested enrollment | A CA-trusted leaf requested a configured workload alias over mTLS. Owner approval required fingerprint confirmation. The test exercised scoped key issuance, persistence, revocation and rejection of an untrusted leaf. |
| Credential custody | The official Bitwarden CLI retrieved a synthetic token from a disposable Vaultwarden organization and collection. The gateway injected it into an HTTPS provider request, then separately used an enrolled login for HTTP Basic and a browserless password form with a private session cookie. Rotation took effect on the next request, and expiry blocked dispatch. Gateway fixtures exercised Basic, bearer, API key, session cookie, client credentials and form login, including rejection of a changed form action or cookie path. |
| Model configuration | Chromium exercised preview, four synthetic probes, apply and rollback. Real local Qwen and a separately configured Vela risk-policy preview each admitted a benign request and vetoed the configured risk cases. |
| Operator controls | The dashboard and rule explorer passed desktop and 320 px mobile checks for real inventory counts, workload/decision filters, drill-down, queue navigation and accessibility. Browser tests also exercised owner-only vault enablement, stale edits, persistence after restart and disabling. Automated accessibility checks passed on the tested views. |
| Provider accounts | HTTPS fixtures exercised Gmail, Facebook Page and Instagram professional reads, per-account permissions and disconnect. Production vendor-account qualification requires designated accounts and app registrations. |
| Durable operations | Concurrent retries performed one upstream mutation. Reusing its ID with a changed input failed. Two distinct approvers, operation and account budgets, and identity suspension were exercised. |
| Operational recovery | Signed encrypted backup and restore, interrupted-operation reconciliation, archive acknowledgement loss, retention, SSH host key change detection, and signed-release tamper detection were exercised with disposable keys and stores. |

The model smoke requires the configured local inference server. The OpenBao check starts and removes its own TLS fixture. GitHub qualification requires outbound HTTPS from the gateway. Use the production command with the deployment site's certificate mappings and egress policy when qualifying that environment.

Operator accounts, policy and model revisions, workload enrollments, autofill enablement, connected-account metadata, operation receipts and audit events persist in SQLite. Connected-account refresh grants persist in OpenBao. Short-lived workload keys, operator sessions and pending approvals expire on restart. The original in-memory OAuth and Fixture Portal enrollments require re-enrollment after restart. Provider account qualification used synthetic credentials. Production owners supply their own PKI, IdP, OpenBao policies, approved origins and provider registrations. [Deployment](containers.md) · [Provider custody](provider-custody.md)
