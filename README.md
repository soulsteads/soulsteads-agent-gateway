# Soulsteads Agent Gateway

![Agent Gateway — Decide what gets through.](assets/masthead.svg)

**[Quick start](#try-it) · [Deployment](docs/containers.md) · [Operator guide](docs/operator-console.md) · [Qualification results](docs/qualification.md) · [All guides](docs/guide.md)**

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![GitHub Actions checks](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Keep agents off the public internet.** Soulsteads lets an isolated agent use an external service through specific operations you approve. In the restricted deployment, the workload’s network rules allow it to reach the gateway and block direct internet egress, including public DNS. The gateway opens its own HTTPS connection to the configured vendor destination.

**Agents never receive the vendor’s API key.** Each agent gets a short-lived gateway key scoped to its permitted operations. Provider keys, passwords, and session cookies stay inside the trusted gateway and credential service. An operator can revoke one agent without rotating a shared provider key.

For example, a release agent can check a build automatically and request a production promotion that needs two approvers. It cannot open an arbitrary URL, contact the build service directly, or take the vendor credential to another machine.

Use **Gateway** when an agent needs controlled access to an outside service, such as checking a build. Use [Model Router](https://github.com/soulsteads/soulsteads-model-router) when an application needs one endpoint for the model servers you already run. Gateway is not a model server or a general-purpose web proxy.

See [how to read the policy dashboard](docs/operator-console.md#read-the-policy-dashboard) to inspect workload decisions, protection coverage, and the rules behind each operation.

[![An isolated agent requests an action. Gateway policy allows it automatically, waits for human approval, or denies it. The gateway uses the provider key for permitted calls; the agent never receives it.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-you-can-control"></a>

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

Open the console URL printed by the installer, create your owner account, and use the **Policy dashboard** to inspect the sample workload’s operations. **Workload keys** is where you enroll an agent or issue its scoped access. For a machine-wide service, use `sudo ./scripts/install-service.sh --system install`. [Service setup, update and removal](docs/service.md)

On macOS, use the [per-user launchd setup](docs/service.md#macos-launchagent).

### Native packages

The native workflow qualifies Linux x86-64 and ARM64 and macOS Intel and
Apple silicon. It runs on pull requests and can be dispatched manually against
an exact main commit. Each runner checks the extracted executable. Linux
runners also install and run their respective Debian package. The collector
verifies checksums, architecture, notices, and the common source provenance
before retaining the aggregate in GitHub Actions.

Use the [native release and install guide](docs/native-releases.md) to choose
an archive, check the Linux runtime requirements, and install the CLI. The
native payload contains the project's license, notices, locked dependency
licenses and corresponding MPL source locations. Hosted artifacts are
qualification evidence. Public availability is recorded on the repository's
GitHub Releases page after separate release staging.

Build and smoke a local candidate on the target operating system and architecture.

```sh
cargo build --locked --release
bash scripts/native-package.sh target/release/soulsteads-agent-gateway /path/to/output
```

To verify **network isolation**, run the disposable Docker Compose smoke test. It performs a live GitHub read through the gateway and checks that the isolated workload cannot reach GitHub directly.

```sh
bash scripts/smoke.sh
```

For a production workload, follow the [restricted deployment guide](docs/containers.md#restricted-docker-deployment) and review the [qualification results](docs/qualification.md). Installing the gateway service alone leaves workload networking under your existing configuration.

## Guides

- **Give an agent access:** [Request enrollment](.agents/skills/gateway-enrollment/SKILL.md) and [review access in the operator console](docs/operator-console.md).
- **Try the agent browser:** Run the [fixed-site Gateway Browser preview](docs/browser.md) in an isolated test environment.
- **Connect an external service:** [Set up provider credentials or OAuth](docs/provider-custody.md), [browse supported read connectors](docs/connected-accounts.md), or [set up vault autofill](docs/vault-autofill.md) with the [Bitwarden plugin](docs/bitwarden-plugin.md).
- **Configure policy:** [Read the configuration and API reference](docs/gateway-reference.md) or [extend policy with plugins](docs/plugins.md).
- **Operate the gateway:** [Export audit records and set alerts](docs/audit-operations.md), [back up and recover](docs/recovery.md), or [upgrade and roll back](docs/releases.md).

Licensed under [Apache 2.0](LICENSE). [Project attribution](NOTICE)
