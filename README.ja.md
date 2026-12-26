# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

日本語訳です。英語版 README が正式な参照元です。画面表示やリンク先のガイドは英語のみの場合があります。

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway — 通過を許可する操作を決める。](assets/masthead.svg)

**[クイックスタート](#install-gateway) · [デプロイ](docs/containers.md) · [運用担当者向けガイド](docs/operator-console.md) · [検証結果](docs/qualification.md) · [すべてのガイド](docs/guide.md)**

[![ライセンス：Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![GitHub Actions のチェック](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**エージェントには操作する権限を与え、アカウントへのアクセス権は渡さない。**

Agent Gateway は、エージェントが外部サービスで実行できる操作を制御するセルフホスト型の仕組みです。日常的なビルド状態の確認を自動実行させたり、本番環境への昇格には人による承認を求めたり、操作そのものを拒否したりできます。プロバイダーの認証情報は Gateway 側に保持され、全員のベンダーキーを変更せずに特定のエージェントのアクセス権を取り消せます。

<a name="gateway-in-action"></a>

## Gateway の動作例

ワークロードが実行できる操作と、人間の承認が必要な箇所を確認できます。このデスクトップ画面は、デモ用ゲートウェイのリリースエージェントに適用されるポリシーを示しており、2 人の運用担当者の承認が必要な本番環境への昇格も含まれています。 [ダッシュボードの見方](docs/operator-console.md#read-the-policy-dashboard).

![デモ用リリースエージェントの Gateway デスクトップ・ポリシーダッシュボード。許可、承認が必要、拒否された操作を表示。](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## できること

- **アカウントではなく操作を許可する。** 共有ログインではなく、特定の操作へのアクセス権をエージェントごとに付与します。
- **機密性の高い変更を把握する。** 重要な操作には人的承認を要求し、許可、拒否、送信された内容を確認できます。
- **隔離されたエージェントの隔離を維持する。** インターネットへの直接アクセスを遮断するには、ワークロードのネットワークを別途設定してください。Gateway のインストールだけでは、そのネットワークは変更されません。また、ホストによる隔離の代わりにもなりません。

[![隔離されたエージェントが操作を要求します。Gateway のポリシーにより、自動許可、人的承認待ち、拒否のいずれかとなります。ゲートウェイは許可された呼び出しにプロバイダーのキーを使い、エージェントにはキーを渡しません。](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### 具体的な利用例

**本番環境のキーを渡さずに、リリースエージェントへビルドを監視させる。** ビルドのステータス確認を自動で実行できるようにします。エージェントが本番環境への昇格を要求した場合は、2 人の承認を必須にします。ポリシー外の操作は拒否され、コンソールで各判断を確認できます。

**他のエージェントを止めずに、特定のエージェントだけアクセスを無効にする。** 各ワーカーに専用の Gateway キーを付与します。一時的なワーカーが作業を終えたら、そのワーカーだけアクセスを取り消します。他のワーカーはそれぞれのキーを引き続き利用でき、ワーカー 1 つを退役させるためだけにプロバイダーの認証情報をローテーションする必要はありません。

**エージェントに必要な情報だけ返す。** 作業に必要なのがビルドのステータスだけであれば、運用担当者はプロバイダーの応答全体ではなく、そのフィールドだけを公開するよう応答を設定できます。

*[Soulsteads のチーム向けエージェント基盤](https://github.com/soulsteads/soulsteads) の一部です。Gateway は独立してデプロイできます。*

Gateway は外部サービスへの操作を制御します。一方、 [Model Router](https://github.com/soulsteads/soulsteads-model-router) はモデルサーバーへのリクエストをルーティングします。どちらも相手を必要としません。

<a name="try-it"></a>

<a name="install-gateway"></a>

## Gateway のインストール

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (使用する tap： [Soulsteads tap](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

どちらもリポジトリを複製せずに公開済み CLI をインストールします。次の手順に進みます： [ポリシーの設定、ユーザーサービスのインストール、オーナーアカウントの作成](docs/first-run.md). 設定とアカウントは再起動後もディスクに残ります。

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[アクセス制御とスモークテスト](docs/setup-and-verification.md) · [ネイティブパッケージ](docs/native-releases.md) · [コントリビューション](CONTRIBUTING.md)

<a name="guides"></a>

## ガイド

- **エージェントにアクセス権を付与する：** [登録を申請する](.agents/skills/gateway-enrollment/SKILL.md) 、続いて [運用コンソールでアクセスを確認する](docs/operator-console.md).
- **エージェントブラウザを試す：** 次を試す： [固定サイトブラウザ](docs/browser.md) 、またはエージェントに次を行わせる： [オフラインの Agent Computer ワークスペースページを確認する](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **外部サービスを接続する：** [プロバイダーの認証情報や OAuth を設定する](docs/provider-custody.md), [対応する読み取り用コネクターを確認する](docs/connected-accounts.md), 、または [Vault の自動入力を設定する](docs/vault-autofill.md) 、使用プラグイン： [Bitwarden プラグイン](docs/bitwarden-plugin.md).
- **ポリシーを設定する：** [構成と API のリファレンスを読む](docs/gateway-reference.md) 、または [プラグインでポリシーを拡張する](docs/plugins.md).
- **ゲートウェイを運用する：** [監査記録をエクスポートしてアラートを設定する](docs/audit-operations.md), [バックアップと復旧](docs/recovery.md), 、または [アップグレードとロールバック](docs/releases.md).

ライセンス： [Apache 2.0](LICENSE). [プロジェクトの帰属表示](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
