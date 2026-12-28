# Multiuser Gateway: tenant metadata without shared action authority

**Status: design and qualification plan only.** Gateway current source supports
several operator accounts and workloads in one trust group. It does not
currently provide a shared, independently administered tenant control plane.
Do not change gateway configuration, credential custody or dispatch permissions
to implement this design. The SQLite-backed deployment remains unchanged. This is a current-source
assessment, not a new release capability or deployment instruction.

## Current trust boundary

This assessment is based on Gateway main
[c4a38165](https://github.com/soulsteads/soulsteads-agent-gateway/commit/c4a3816523004b8c7384f8bc25ce2580c8f627a1).

| Boundary | What the current source establishes |
| --- | --- |
| Trust group and database | One active gateway owns one private SQLite operator database. The store uses a process lock, private file mode, an in-process mutex, FULL synchronous journaling and foreign keys. Rules and decision revisions, suspensions, enrollments, audit and receipts are local to that instance. See [operator store](../src/operators.rs) and [trust group recovery](recovery.md). |
| Human accounts | Owner, Operator and Viewer are instance roles. Owners manage global accounts and rules; operators issue/revoke workload keys and review approvals; viewers read inventory without request bodies. These roles are not tenant roles. Local passwords use Argon2id verifiers, managed sessions live in memory, and the last enabled local owner is protected. SSO maps trusted issuer subjects to roles. See [operator console](operator-console.md). |
| Workload and machine identity | An authenticated leaf certificate is checked against the gateway's own configured or enrolled binding to an agent alias. Enrollment is owner-reviewed and revision-bound; the key is short-lived, restricted to assigned operations and bound to the enrolled leaf. The private key remains with the workload. A leaf binding is not proof of a person's machine ownership or tenant membership. See [TLS](../src/agent_tls.rs), [enrollment](../src/workload_enrollment.rs) and [request admission](../src/main.rs). |
| Action authority | The named operation fixes the HTTP method, HTTPS destination and contracts. Workload, key, mode, rules, approval, review, suspension, quotas and current credential policy all independently constrain admission. A listing, role label, or proposed grant is not permission to dispatch. See [Gateway reference](gateway-reference.md). |
| Credential custody | Production requires managed credential custody and mTLS, with exact destination and record binding. OpenBao provides provider secrets and persisted connected-account refresh grants; other OAuth/fixture activations are process-local. Clients and audit never receive provider tokens. See [provider custody](provider-custody.md) and [connected accounts](connected-accounts.md). |
| Connected-account ownership | Inventory selects records for the initiating owner, and account consent is separately bound to the provider identity. Dispatch additionally requires an explicit connection ID/agent/operation grant plus all route and workload controls. The owner column is not a tenant boundary and the agent alias is still instance-scoped. See [connections repository](../src/connections.rs). |
| Approval and recovery | Keys, operator sessions and pending approvals are short-lived in memory. Exact consequential action votes and durable quota admission are scoped to the instance. Mutation receipt uniqueness is currently agent plus operation ID; quota uniqueness is day plus account and operation. Uncertain operations cannot replay and restoration holds workload access until independently reviewed. See [approvals](../src/approval.rs), [governance](../src/governance.rs), [operation receipts](../src/operations.rs). |

The current-source default configuration path is
`~/.soulsteads/gateway/gateway.json` for ordinary user invocation. The
[service guide](service.md) describes the separate system configuration
at `/etc/soulsteads/gateway/gateway.json`; explicit configuration paths
remain supported. Configuration placement is not a new database or tenant
boundary.

The present deployment contract uses separate databases, trust roots,
workload networks, administration ingress, credential custody permissions and
backups for separate trust groups. Keep that boundary. Neither a shared
PostgreSQL server nor another tenant column makes different trust groups safe
inside one live gateway process. A tenant administration role must not
implicitly become a Gateway Owner, control a trust root, or gain the ability
to issue keys or approve actions.

## Storage boundary

The cross-product direction is SQLite by default for fresh local
installations, with PostgreSQL an explicit option when qualified. Gateway
already ships bundled SQLite. Its [Cargo manifest](../Cargo.toml) does not
provide a PostgreSQL storage driver.

Treat the following three categories differently:

| Category | Future storage decision |
| --- | --- |
| Non-authoritative inventory | A separate repository may hold immutable tenant IDs, membership IDs and explicit read roles; deployment IDs and a deliberately non-sensitive display label; machine-reference IDs, bounded status enums and observation time. These are privacy-scoped metadata, not execution authority. No mechanism may infer a tenant from an untrusted label, alias, URL or body. |
| Sensitive control-plane records | Current operator accounts/verifiers and IdP mappings, policy revisions, grants, certificate fingerprints, connection owner/subject and account names, destination or credential-reference metadata, suspension state, quotas, audit and mutation receipts remain in the existing trust-group store. Future migration requires a separate design and semantic qualification, including tenant-bound identity, uniqueness, scope checks and complete audit/recovery behavior. Even identifiers and references can be sensitive. Do not mirror them wholesale. |
| Secret or capability-bearing material | Provider credentials, OpenBao service token, private keys, refresh/access tokens, cookies, raw workload keys, operator session tokens, approval payloads and authorization callback material are excluded from tenant metadata. The current connection intent table temporarily stores the PKCE verifier alongside hashed session/browser bindings and expiry; it must not be treated as harmless inventory simply because it lives in SQLite. Leave the existing authority, life cycle and backup protections unchanged. |

A shared inventory database is not a credential store and must not possess
the gateway's service token, admin credential, workload private key, or a raw
database path enabling it to query private operator state. A metadata service
must have no access to gateway listeners, provider endpoints or secret
authorities for its first qualification. Infra/database administrator trust
still matters: OS administrators and database administrators with raw
storage access are not isolated by application tenant roles.

## First implementation pilot (future, not part of this change)

Start with a **read-only tenant inventory storage repository**, not a new
Gateway endpoint. Use isolated synthetic fixtures with two tenants, two
separate trust groups, two machines per group and duplicate display labels.
The separate [#56 inert metadata reference](https://github.com/soulsteads/soulsteads-agent-gateway/pull/56)
is a draft test-only in-memory view model. It is not the SQLite repository,
actual login, database isolation or a Gateway integration described here.
Only synthetic metadata is inserted by fixture setup. The repository must
not read or attach existing gateway databases, publish changes back to them,
or connect to external providers.

The fixture read model is limited to `tenant_id`, `deployment_id`,
`machine_ref_id`, a bounded opaque display label, a coarse status
(`unknown`, `available`, `unavailable`) and observation time. These
statuses are fixture observations, not proof of operation readiness or
account authentication. The server resolves an authenticated subject's
current tenant membership and inventory-read role; an actor-supplied tenant
value alone conveys no authority. Use stable IDs and tenant-qualified
foreign keys/uniqueness. All list, lookup and count queries take an explicit
verified tenant context; the repository must not offer an unscoped listing
to ordinary actors. Return the same not-found behavior for foreign and
unknown IDs, without reflecting foreign names.

Use local SQLite in a new private path first, with the same repository
contract as any future PostgreSQL opt-in. A PostgreSQL implementation is a
separate dependency and qualification change, using its own restricted
metadata role, no gateway runtime DSN, no automatic fallback, and no
assumption that using a remote database enables distributed gateway
execution. A pilot may check a fixed synthetic snapshot, but it does not
implement production collector wiring, login/invitations, policy evaluation,
credential enrollment, key issuance, approvals or dispatch.

## Pass/fail acceptance for the pilot

The following cases apply to the actual repository APIs (later to the
exact authenticated UI/API integration), not merely to SQL examples. Use
disposable fixture data. Record exact candidate, backend, request context,
response, before/after fixture inventory and counters showing zero gateway
administration or provider calls.

| Case | Pass criteria |
| --- | --- |
| Own tenant list and lookup | Authorized inventory reader sees only its two machines and own deployment ID; counts and item details match fixture, not another tenant. |
| Foreign IDs and duplicate labels | With a valid tenant A membership, look up tenant B's machine/deployment ID and substitute its tenant identifier. Foreign/unknown IDs are indistinguishable; duplicate labels never select another tenant's item. |
| No membership or revoked membership | Unauthorized subject cannot list/count/read. Revocation or removal between repeated requests denies the next read even with a previously valid session; no stale cache grants access. |
| Role and identity confusion | Tenant viewer cannot gain Gateway Owner/Operator privileges; agent aliases, user names, machine labels and provider IDs cannot substitute for authenticated membership or leaf identity. |
| Scope on every view | List, single-item, count, filter, search and pagination return tenant-qualified data only; cursor from another tenant cannot disclose its rows, count or existence. |
| Strict output and logging | Plant synthetic sentinel credentials, callback material and private account labels outside the metadata repository. No sentinels, policy dumps, route destinations, credential references or other tenant data appear in any response, error or audit/log output. |
| No operational side effects | Reads and refusals produce zero calls to gateway admin/workload endpoints, secret authorities or providers, and do not mutate gateway configuration, policies, approvals, keys, quotas or receipts. The repository has no dispatcher dependency. |
| Database unavailable or invalid | No default tenant/global result, no silent backend switch, no new empty database opened in place of a missing existing store; truthful error without connection secrets. |
| Fresh SQLite and explicit PostgreSQL | Same contract tests pass on both real storage backends when separately implemented; a new local default needs no PostgreSQL daemon, and explicit PostgreSQL credentials cannot reach operational data. |
| Restart and correlated backup | Repeat reads after restart/restore using disposable metadata stores, compare tenant-qualified inventory and test refusal of stale or misbound identity. No restored metadata can regenerate a key, approve a request or release a recovery hold. |

## Gates before expanding authority

An eventual authenticated production inventory integration needs reviewed
membership admission, invitation expiration, last-owner handling, revocation
and role-scoped views. Only after that separate gate may an operator consider
tenanted policy metadata. Dispatch remains in the per-trust-group gateway
unless a new qualification proves all the existing admission boundaries.
Preserve operation receipt uniqueness and no-replay across any storage
change, including uncertain outcomes, quota concurrency, recovery holds, CA
trust, independent ingress, credential scope and audit continuity.

Existing regression fixtures include
[workload TLS](../src/agent_tls.rs),
[operator management](../src/management_tests.rs),
[connected-account isolation](../src/connection_tests.rs),
[mutation receipts](../src/operation_tests.rs),
[production restrictions](../src/production_tests.rs) and
[recovery drill](../scripts/recovery-drill.py). They should remain green
during any future implementation. They qualify their present scope; they do
not establish a shared tenant database or PostgreSQL execution mode.

No pilot code or test execution against a tenant repository is contained in
this design. SQLite remains the current Gateway backend; PostgreSQL support
and shared multi-tenant action authority are explicitly unimplemented.
