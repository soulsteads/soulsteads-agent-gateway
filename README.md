# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

![Agent Gateway — Decide what gets through.](assets/masthead.svg)

**[Quick start](#install-gateway) · [Deployment](docs/containers.md) · [Operator guide](docs/operator-console.md) · [Qualification results](docs/qualification.md) · [All guides](docs/guide.md)**

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![GitHub Actions checks](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Give agents permission to act, not access to your accounts.**

Agent Gateway is a self-hosted way to control the outside service actions your agents can take. Let a routine build-status check run automatically, require human approval for a production promotion, or deny an action altogether. Provider credentials stay on the Gateway side, and you can revoke one agent’s access without changing everyone’s vendor key.

## Gateway in action

In this synthetic demo, the release agent’s build-status check is allowed automatically. Expanding the production promotion rule shows that it needs two distinct operators. The demo inspects policy without running either operation. [Learn to read the dashboard](docs/operator-console.md#read-the-policy-dashboard).

![Gateway’s Rule explorer shows automatic access for the build-status rule and a two-operator approval requirement for the production promotion rule.](assets/gateway-policy-dashboard.gif)

<details>
<summary>View the static dashboard screenshot</summary>

![Gateway’s desktop policy dashboard for a demo release agent, showing allowed, approval-required, and denied operations.](assets/gateway-policy-dashboard.jpg)

</details>

## What you can do

- **Grant the action, not the account.** Give each agent access to specific operations, not a shared login.
- **Stay in the loop on sensitive changes.** Require human approval where it matters and inspect what was allowed, denied, or sent.
- **Keep isolated agents isolated.** Configure the workload’s network separately to block direct internet access. Installing Gateway alone does not change that network or replace host isolation.

[![An isolated agent requests an action. Gateway policy allows it automatically, waits for human approval, or denies it. The gateway uses the provider key for permitted calls; the agent never receives it.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

### What this looks like in practice

**Let a release agent watch a build without giving it the keys to production.** Allow build-status checks to run automatically. When the agent requests a production promotion, require two people to approve it. Requests for actions outside the policy are denied, and you can see each decision in the console.

**Turn off access for one agent without interrupting the rest.** Give each worker its own Gateway key. If a temporary worker finishes its job, revoke just that worker’s access. Other workers keep using their own keys, and you don’t need to rotate the provider’s credentials just to retire that worker.

**Return only what the agent needs.** If a job only needs a build’s status, an operator can configure the response to expose that field instead of handing over the full provider response.

*Part of [Soulsteads team agent infrastructure](https://github.com/soulsteads/soulsteads). Gateway can be deployed independently.*

Gateway controls outside service actions; [Model Router](https://github.com/soulsteads/soulsteads-model-router) routes requests to model servers. Neither requires the other.

<a name="try-it"></a>

## Install Gateway

**Bash**

**Linux compatibility** (x86_64)

- **Tested:** Debian 13, Arch Linux and Fedora 45. The Bash installer installed v0.2.0; the v0.3.0 archive was separately verified and its CLI version checked on all three.
- **Requirements:** v0.3.0 needs glibc 2.39 or newer. Use Bash, curl, trusted CA certificates, tar/gzip and standard utilities (diffutils for repeat installs). Provider connections and optional services are configured separately.
- **Omarchy:** Expected to work because it's Arch-based; not directly tested.

```bash
curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash
```

**Homebrew** (with the [Soulsteads tap](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Both install the released CLI without cloning the repo. Next, [set up your policy, install the user service, and create an owner account](docs/first-run.md). Your configuration and accounts stay on disk across restarts.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Access controls and smoke checks](docs/setup-and-verification.md) · [Native packages](docs/native-releases.md) · [Contributing](CONTRIBUTING.md)

## Guides

- [Use Agent Manager for managed sign-in](docs/manager-sign-in.md).
- [Give an agent web search and page extraction](docs/web-research.md).
- **Give an agent access:** [Request enrollment](.agents/skills/gateway-enrollment/SKILL.md) and [review access in the operator console](docs/operator-console.md).
- **Try the agent browser:** Set up [personal browsers with search and publication controls](docs/browser.md#set-up-a-personal-browser), try a [fixed site](docs/browser.md#configure-the-test-deployment), or let an agent [inspect an offline Agent Computer workspace page](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Connect an external service:** [Set up provider credentials or OAuth](docs/provider-custody.md), [browse supported read connectors](docs/connected-accounts.md), or [set up vault autofill](docs/vault-autofill.md) with the [Bitwarden plugin](docs/bitwarden-plugin.md).
- [Control posts and comments on eight services](docs/posting.md) or [approve a purchase with Stripe Checkout](docs/wallet.md).
- **Configure policy:** [Read the configuration and API reference](docs/gateway-reference.md) or [extend policy with plugins](docs/plugins.md).
- **Operate the gateway:** [Export audit records and set alerts](docs/audit-operations.md), [back up and recover](docs/recovery.md), or [upgrade and roll back](docs/releases.md).

Licensed under [Apache 2.0](LICENSE). [Project attribution](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->

### Running without the operator console

Gateway enables its operator console by default. Pass `--no-web-ui` before or
after the configuration path, or set `SOULSTEADS_WEB_UI=false` (or `0`), to
disable console pages and local browser setup while retaining the admin and agent
APIs. `true` or `1` enables the default; invalid values are rejected. The flag
takes precedence over the environment. OAuth callback endpoints remain available
for integrations that use them.
