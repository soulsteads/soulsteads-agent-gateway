# Release and rollback

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use this maintainer procedure for a signed local container bundle and a deliberate rollback rehearsal. Native binary and Debian releases use the separate guide linked below.

**On this page:** [Build and verify](#build-and-verify) · [Rehearse the upgrade and rollback](#rehearse-the-upgrade-and-rollback)

This procedure produces a signed local OCI image bundle. Follow the separate
[native release and install guide](native-releases.md) for GitHub archive and
Debian qualification.

Use a trusted Linux build machine with Docker, Trivy, OpenSSL, Python 3, and jq. Run `cargo test --locked` and the applicable [qualification checks](qualification.md) before promoting a build. Build from a clean checkout and use a versioned image tag. Give the deployment operator an independently authenticated copy of the signing public key. Keep the private key outside the source checkout and deployment host.

## Build and verify

```sh
scripts/release.sh build soulsteads-agent-gateway:0.1.0 /srv/releases/gateway-0.1.0 /run/signing/gateway.pem
scripts/release.sh verify /srv/releases/gateway-0.1.0 /etc/gateway/release-signing-public.pem
scripts/release.sh load /srv/releases/gateway-0.1.0 /etc/gateway/release-signing-public.pem
```

The build refreshes the runtime base and applies available Debian package upgrades. Trivy scans the locked Cargo dependency inventory and the exported Docker image. The bundle contains both vulnerability reports, CycloneDX SBOMs for both inventories, and metadata with the source revision, image ID, and scanner version. The SHA-256 manifest covers every payload file. The signature authenticates the manifest with the release key.

A build fails for high or critical dependency findings or for any critical image finding or a fixable high image finding. The signed image report includes unfixed high findings for release review. Evaluate their applicability to the intended deployment before promotion. The scan uses the current Trivy vulnerability database by default. An offline rehearsal can set `RELEASE_OFFLINE=1` and `TRIVY_CACHE_DIR` to use a previously downloaded database. Set `RELEASE_ALLOW_DIRTY=1` only for rehearsal bundles. Their signed metadata marks them as dirty.

Verification checks the detached signature against the operator's trusted public key, then validates the complete file list, checksums, and the tag and image ID inside the archive. The loader verifies a private copy before calling Docker. It refuses to replace a local tag that already refers to a different image.

## Rehearse the upgrade and rollback

```sh
scripts/release-drill.sh /srv/releases/gateway-prior /srv/releases/gateway-candidate /etc/gateway/release-signing-public.pem
```

The drill verifies both signed releases, rejects tampered metadata and image archives, and uses containers with no external network. It creates a disposable owner, policy revision, and audit record on the prior image. After the upgrade it checks that the owner can sign in again, the saved policy and audit survived, and a new policy revision can be written. It then starts the verified prior release from a pre-upgrade database backup and checks the restored policy and evidence. It avoids using production credentials and data.

Before production rollout, take a consistent, encrypted copy of the private operator database. Use the backup and recovery procedure for managed mutation receipts. [Encrypted backup and recovery](recovery.md)

Record the exact deployed image ID and preserve the versioned configuration and related trust and custody references. At cutover, stop the prior gateway before the candidate opens its database. Verify startup, operator access, policy preview, and the configured workload admission boundaries. Workloads need fresh keys after a process restart.

For rollback, pause new writes and preserve the candidate database and audit evidence before starting the verified prior image. Run it against a copy of the compatible pre-upgrade database, with the prior configuration and matching trust and custody references. Provider actions during the upgrade are external side effects. Reconcile them with the preserved candidate evidence and provider state before resuming mutations. Restore the current suspension and policy decisions before reopening workload access.
