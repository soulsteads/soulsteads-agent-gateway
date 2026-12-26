# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

本文为简体中文译本；英文 README 为权威版本。界面及链接文档可能仅提供英文。

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway——决定哪些操作可以通过。](assets/masthead.svg)

**[快速开始](#install-gateway) · [部署](docs/containers.md) · [运维指南](docs/operator-console.md) · [验证结果](docs/qualification.md) · [全部指南](docs/guide.md)**

[![许可证：Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![GitHub Actions 检查](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**授予智能体操作权限，而非账号访问权。**

Agent Gateway 是一种自托管方案，用于控制智能体可以对外部服务执行哪些操作。您可以让常规构建状态检查自动运行，要求发布到生产环境前获得人工审批，或完全拒绝某项操作。提供商凭据保留在 Gateway 一侧，您可以撤销单个智能体的访问权限，而无需为所有人更换提供商密钥。

<a name="gateway-in-action"></a>

## Gateway 实际运行效果

查看工作负载可以执行哪些操作，以及哪些操作需要人工审批。这个桌面视图展示了演示网关中发布智能体的策略，其中发布到生产环境需要两名操作员批准。 [了解如何阅读仪表板](docs/operator-console.md#read-the-policy-dashboard).

![演示发布智能体的 Gateway 桌面策略仪表板，展示允许、需要审批和被拒绝的操作。](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## 可以做什么

- **授权操作，而非账号。** 为每个智能体授予特定操作的访问权限，而不是共享登录账号。
- **掌握敏感变更。** 在重要环节要求人工审批，并检查哪些操作获准、被拒绝或已发送。
- **保持隔离智能体的隔离状态。** 单独配置工作负载网络，阻止直接访问互联网。仅安装 Gateway 不会改变该网络，也不能替代主机隔离。

[![隔离的智能体请求执行操作。Gateway 策略自动允许、等待人工审批或拒绝请求。网关使用提供商密钥执行获准的调用；智能体从未获得该密钥。](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### 实际使用场景

**让发布智能体监控构建，而不向它提供生产环境密钥。** 允许自动运行构建状态检查。当智能体请求发布到生产环境时，要求两名人员批准。策略范围外的操作请求会被拒绝，您可以在控制台查看每项决定。

**关闭单个智能体的访问权限，而不影响其他智能体。** 为每个工作智能体分配独立的 Gateway 密钥。如果临时工作智能体完成任务，只撤销它的访问权限即可。其他工作智能体继续使用各自的密钥，无需仅为停用一个工作智能体而轮换提供商凭据。

**仅返回智能体所需的数据。** 如果任务只需要构建状态，操作员可以配置响应，仅公开该字段，而不将提供商的完整响应交给智能体。

*属于 [Soulsteads 团队智能体基础设施](https://github.com/soulsteads/soulsteads)。Gateway 可以独立部署。*

Gateway 控制外部服务操作； [Model Router](https://github.com/soulsteads/soulsteads-model-router) 负责将请求路由到模型服务器。两者互不依赖。

<a name="try-it"></a>

<a name="install-gateway"></a>

## 安装 Gateway

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (使用 [Soulsteads tap](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

两种方式均可安装已发布的 CLI，无需克隆仓库。下一步，请 [配置策略、安装用户服务并创建所有者账号](docs/first-run.md). 重启后，配置和账号仍保留在磁盘上。

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[访问控制与冒烟测试](docs/setup-and-verification.md) · [原生安装包](docs/native-releases.md) · [贡献指南](CONTRIBUTING.md)

<a name="guides"></a>

## 指南

- **授予智能体访问权限：** [请求注册](.agents/skills/gateway-enrollment/SKILL.md) 并 [在操作员控制台中审核访问权限](docs/operator-console.md).
- **试用智能体浏览器：** 试用 [固定站点浏览器](docs/browser.md) ，或者让智能体 [查看离线的 Agent Computer 工作区页面](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **连接外部服务：** [配置提供商凭据或 OAuth](docs/provider-custody.md), [浏览受支持的只读连接器](docs/connected-accounts.md), 或者 [配置保险库自动填充](docs/vault-autofill.md) ，使用 [Bitwarden 插件](docs/bitwarden-plugin.md).
- **配置策略：** [阅读配置和 API 参考](docs/gateway-reference.md) 或 [通过插件扩展策略](docs/plugins.md).
- **运维网关：** [导出审计记录并设置告警](docs/audit-operations.md), [备份和恢复](docs/recovery.md), 或 [升级及回滚](docs/releases.md).

根据以下许可证授权： [Apache 2.0](LICENSE). [项目署名](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
