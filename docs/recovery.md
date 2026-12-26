# Back up and restore a trust group

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

**Goal:** restore one trust group without silently restoring stale access or replaying uncertain provider actions. Keep workload ingress held until an owner reconciles the operation journal and every required access category.

**On this page:** [Encrypt a snapshot](#encrypt-a-snapshot) · [Restore with mutations held](#restore-with-mutations-held) · [Reconcile and release the hold](#reconcile-and-release-the-hold)

Each gateway owns one private operator database. Use separate database paths, trust roots, workload bridges, administration ingress, and credential custody permissions for separate trust groups. Back up and restore each group independently. The backup covers SQLite accounts, policy and decision revisions, active suspension state, local audit entries, mutation receipts, and provider connection references. Preserve the matching versioned gateway configuration and separately back up each credential authority and remote audit receiver according to their procedures.

## Encrypt a snapshot

Use Python 3 and GnuPG on a trusted host. Configure a trusted OpenPGP signer and backup recipient. The online SQLite backup API captures a consistent snapshot while the gateway runs. The script stages the plaintext in a temporary private directory beside the output and publishes an encrypted, signed file. Choose an operator-controlled directory on protected storage. Keep decryption and signing capability separate from the routine gateway process.

```sh
scripts/recovery.py snapshot /srv/gateway/state/operator.sqlite /srv/gateway-backups/team-a-current.gpg \
  --scope team-a --recipient "$BACKUP_RECIPIENT_FINGERPRINT" --signer "$BACKUP_SIGNER_FINGERPRINT"
```

The encrypted snapshot records the trust group, stable gateway database identity, and capture time. Retain the expected signing fingerprint independently of the snapshot. Verify your ability to decrypt and restore periodically using isolated credentials and workloads.

## Restore with mutations held

Stop the affected gateway. Preserve its latest database even if you intend to restore an earlier version. Restore into a new private path and point the trusted gateway service at it. Supply the latest stopped database when it is available.

```sh
scripts/recovery.py restore /srv/gateway-backups/team-a-current.gpg /srv/gateway/recovered/operator.sqlite \
  --scope team-a --signer "$BACKUP_SIGNER_FINGERPRINT" \
  --preserved-database /srv/gateway/state/operator.sqlite
```

The restore validates signature, group and SQLite integrity before publishing the new file. It refuses an existing output path or a preserved database that belongs to a different gateway, and verifies that the preserved database is no longer open by the gateway.

| Recover from the authoritative newer database | What happens |
| --- | --- |
| Mutation receipt IDs issued after the snapshot | Enter the restored journal as uncertain. |
| Audit rows, quota usage and emergency suspensions | Supply newer state for reconciliation. |
| Workload access | Reads, writes, generated client downloads and upstream credential resolution remain blocked until owner reconciliation. |
| Trusted admin ingress | Operator management and reconciliation remain available. |

When the newer database is unavailable, omit `--preserved-database` and account for every possible post-snapshot mutation from independent audit exports, workload operation IDs and provider evidence. Review post-snapshot state against the authoritative configuration and identity sources while the operator and workload networks remain disconnected. Start the restored gateway with trusted local admin access only, such as its private Unix socket. Keep the SSO proxy disconnected during recovery. A restore starts a new process and discards pre-restore operator sessions, workload keys, approval receipts, and SSO browser authorization cached by the gateway. Revoke stale ingress sessions separately, rotate any compromised assertions or credentials, and issue fresh workload keys after the review.

Review these categories before opening workload ingress. Record a stable evidence reference for each review, including categories absent from the deployment:

- **Operators:** current accounts, roles and suspensions against the IdP and local recovery records.
- **Rules:** effective request rules and model decision configuration.
- **Workloads:** enrolled leaves, CA trust and grants, including revocations after the snapshot.
- **Autofill and custody:** policy, permissions, destination bindings and credential references.
- **Vendor connections:** account scopes, grants and revocations against the provider and credential authority.

Retire stale sessions and scopes before opening workload ingress. For replicated audit streams, verify the restored audit tip and checkpoint against the receiver. A stale or conflicting sequence requires incident reconciliation and restoration from current evidence, or a separately authorized new stream. Keep workload ingress paused until the audit path is healthy.

## Reconcile and release the hold

Use the private admin ingress. Authentication requires a managed operator session. Import and release actions require an owner.

1. Read `GET /v1/operations/recovery` for the hold state and counts. List uncertain receipts with `GET /v1/operations?state=uncertain`.
2. For each uncertain receipt, confirm the result against the provider. Post `{"applied":true,"evidence":"INCIDENT-123/provider-receipt-456"}` to `/v1/operations/{agent}/{id}/resolution`. Use `false` if the provider confirms there was no effect. Evidence values are bounded reference IDs. Keep sensitive provider records at the referenced source.
3. For an operation missing from the restored journal, import the original workload identity, operation ID, and route. Post to `/v1/operations/recovery/import` with `{"agent":"worker","id":"original-operation-id","route":"operation","applied":true,"evidence":"INCIDENT-123/provider-receipt-789"}`. Imported IDs stay reserved even when the original request body is unavailable.
4. When all post-snapshot operations are accounted for and access reviews are complete, post the following document to `/v1/operations/recovery/release`. Supply the exact imported count and case evidence. A value of zero requires evidence that no post-snapshot receipts are missing. Release requires all five review references and an exact count, with no unresolved operations. Consequential routes also require preserved quota usage or the start of the next UTC day.

```json
{
  "imported": 2,
  "evidence": "INCIDENT-123/coverage-review",
  "access_review": {
    "policy": "INCIDENT-123/current-policy",
    "users": "INCIDENT-123/operator-review",
    "workloads": "INCIDENT-123/enrolled-leaves-and-grants",
    "autofill": "INCIDENT-123/autofill-permissions",
    "vendor_grants": "INCIDENT-123/vendor-grants"
  }
}
```

The typed `github_issue_state` operation returns an issue number and state, not an authoritative operation-specific provider receipt. Reading the issue's current state cannot establish whether the original request succeeded, whether it had no effect, or whether another actor changed it. Do not infer a resolution from the current state or replay the original operation. Leave the result uncertain until independent evidence identifies that operation and its outcome. A provider-backed lookup would need a stable, authoritative operation reference and must preserve the distinction between confirmed effect, confirmed no effect, and unknown.

Known operation IDs cannot dispatch again. If the provider confirmed no effect and the operator approves a new attempt, issue a new operation ID after evaluating the current policies. Unresolved coverage requires keeping the hold in place.

Run `scripts/recovery-drill.py target/debug/soulsteads-agent-gateway` with a locally built binary, GnuPG, and a host that resolves `localhost.localdomain` to loopback. The gateway rejects this destination before opening an upstream connection. It uses disposable keys and databases, rejects altered and cross-group backups, checks the isolation of operator and workload authorization and the block on reads before release, and verifies that post-snapshot receipt IDs cannot dispatch again after recovery release. The workload TLS integration test uses two concurrent gateway listeners with separate roots, proves that neither accepts the other group’s client certificate, verifies that keys stay instance-scoped, and exercises CA and leaf rotation on an open connection. The container test checks the restricted workload namespace and independent gateway egress. [Container qualification](qualification.md)
