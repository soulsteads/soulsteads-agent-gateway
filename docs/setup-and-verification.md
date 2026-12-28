# Set up and verify Agent Gateway

[Back to the project overview](../README.md)

Start with [first run](first-run.md) to configure one local operation. When that works, use [the complete guide index](guide.md) to choose your credential, authorization and deployment paths. Verify a named operation before relying on any provider integration.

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

<a name="native-package-candidate-status"></a>

### Native packages

The native workflow qualifies Linux x86-64 and ARM64 and macOS Intel and
Apple silicon. It runs on pull requests and can be dispatched manually against
an exact main commit. Each runner checks the extracted executable. Linux
runners also install and run their respective Debian package. The collector
verifies checksums, architecture, notices, and the common source provenance
before retaining the aggregate in GitHub Actions.

Use the [native release and install guide](../docs/native-releases.md) to choose
an archive, check the Linux runtime requirements, and install the CLI. The
native payload contains the project's license, notices, locked dependency
licenses and corresponding MPL source locations. Hosted artifacts are
qualification evidence. Public availability is recorded on the repository's
GitHub Releases page after separate release staging.

Build and smoke a local candidate on the target operating system and architecture.

From the repository root, `./build.sh` builds the locked release profile and
reuses Cargo's incremental cache. It does not install anything by default. To
copy the binary into a directory you explicitly choose, run
`./build.sh --install-dir /path/to/bin` (requires Python 3). A different existing
binary is not silently overwritten. `./build.sh --help` lists the options.

```sh
./build.sh
bash scripts/native-package.sh target/release/soulsteads-agent-gateway /path/to/output
```

To verify **network isolation**, run the disposable Docker Compose smoke test. It performs a live GitHub read through the gateway and checks that the isolated workload cannot reach GitHub directly.

```sh
bash scripts/smoke.sh
```

For a production workload, follow the [restricted deployment guide](../docs/containers.md#restricted-docker-deployment) and review the [qualification results](../docs/qualification.md). Installing the gateway service alone leaves workload networking under your existing configuration.
