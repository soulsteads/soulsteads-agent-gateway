# Set up and verify Agent Gateway

[Back to the project overview](../README.md)

## What you can do

| Capability | What it gives you |
| --- | --- |
| Scoped workload access | An agent requests enrollment using its workload certificate. An owner verifies its fingerprint and grants access to named operations. Restrict network egress independently so the workload must use the gateway. Revoke a key or suspend an identity from the console. |
| Human and automatic decisions | Choose deny, approval, or automatic execution per operation. For sensitive changes, require two distinct approvers and enforce daily budgets. Optionally review automatic requests with a local decision model. |
| Vault-backed authentication | Enable Bitwarden or Vaultwarden autofill for a specific operation. Use HTTP Basic, an API key, bearer token, session cookie, OAuth client credentials, or a supported website sign-in form. Passwords and cookies stay on the gateway side. |
| Request and response controls | Pin the destination and method, constrain the request, and project provider responses into approved fields. Extend either direction with a policy plugin running on a private Unix socket. |
| Operator visibility | Inspect effective permissions, preview and roll back policy changes, and trace an action across model review, approval, and dispatch. Durable mutation receipts help an operator reconcile an interrupted call before retrying. |

## Try it

On a Linux machine with systemd, Git and Rust, start a gateway for your user. The installer builds the binary if needed, creates local credentials, and starts the service.

```sh
git clone https://github.com/soulsteads/soulsteads-agent-gateway.git
cd soulsteads-agent-gateway
./scripts/install-service.sh --user install
```

Open the console URL printed by the installer, create your owner account, and use the **Policy dashboard** to inspect the sample workload’s operations. **Workload keys** is where you enroll an agent or issue its scoped access. For a machine-wide service, use `sudo ./scripts/install-service.sh --system install`. [Service setup, update and removal](../docs/service.md)

On macOS, use the [per-user launchd setup](../docs/service.md#macos-launchagent).

### Native package candidate status

A PR/manual build-only workflow qualifies native Linux x86-64 and macOS arm64 archives by building with the locked Rust dependencies, checking the archive inventory and checksums, and running the extracted CLI under a disposable home. It does not upload or publish artifacts, install a service, or alter the signed container release path. The candidate archive includes the project `LICENSE` and `NOTICE`; third-party binary redistribution notices have not been independently cleared. **Native archives are not approved for public redistribution, and release remains held pending that notice review.**

To build and smoke a local native candidate, run `cargo build --locked --release` followed by `bash scripts/native-package.sh target/release/soulsteads-agent-gateway /path/to/output`. This is qualification only, not a release installer.

To verify **network isolation**, run the disposable Docker Compose smoke test. It performs a live GitHub read through the gateway and checks that the isolated workload cannot reach GitHub directly.

```sh
bash scripts/smoke.sh
```

For a production workload, follow the [restricted deployment guide](../docs/containers.md#restricted-docker-deployment) and review the [qualification results](../docs/qualification.md). Installing the gateway service alone leaves workload networking under your existing configuration.
