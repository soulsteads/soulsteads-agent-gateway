# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

Tradução para português do Brasil. O README em inglês é a referência canônica; a interface e os guias vinculados podem estar disponíveis apenas em inglês.

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway — decida o que pode passar.](assets/masthead.svg)

**[Início rápido](#install-gateway) · [Implantação](docs/containers.md) · [Guia do operador](docs/operator-console.md) · [Resultados de qualificação](docs/qualification.md) · [Todos os guias](docs/guide.md)**

[![Licença: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Verificações do GitHub Actions](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Conceda aos agentes permissão para agir, não acesso às suas contas.**

Agent Gateway é uma solução auto-hospedada para controlar as ações que seus agentes podem executar em serviços externos. Permita que uma consulta rotineira de status de build seja feita automaticamente, exija aprovação humana para uma promoção para produção ou negue uma ação por completo. As credenciais do provedor permanecem no Gateway, e você pode revogar o acesso de um agente sem trocar a chave do fornecedor para todos.

<a name="gateway-in-action"></a>

## Gateway em ação

Veja quais operações uma carga de trabalho pode executar e onde uma pessoa precisa aprovar. Esta visão do painel no desktop mostra a política de um agente de lançamento em um gateway de demonstração, incluindo uma promoção para produção que exige dois operadores. [Aprenda a interpretar o painel](docs/operator-console.md#read-the-policy-dashboard).

![Painel de políticas do Gateway no desktop para um agente de lançamento de demonstração, mostrando operações permitidas, que exigem aprovação e negadas.](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## O que você pode fazer

- **Conceda acesso à ação, não à conta.** Dê a cada agente acesso a operações específicas, não a um login compartilhado.
- **Acompanhe alterações sensíveis.** Exija aprovação humana onde ela for importante e examine o que foi permitido, negado ou enviado.
- **Mantenha os agentes isolados em seu ambiente.** Configure separadamente a rede da carga de trabalho para bloquear o acesso direto à Internet. Instalar o Gateway por si só não modifica essa rede nem substitui o isolamento do host.

[![Um agente isolado solicita uma ação. A política do Gateway a permite automaticamente, aguarda a aprovação humana ou a nega. O gateway usa a chave do provedor nas chamadas permitidas; o agente nunca a recebe.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### Como funciona na prática

**Deixe um agente de lançamento monitorar uma compilação sem entregar a ele as chaves de produção.** Permita consultas automáticas ao status da compilação. Quando o agente solicitar uma promoção para produção, exija a aprovação de duas pessoas. Solicitações de ações fora da política são negadas, e você pode ver cada decisão no console.

**Desative o acesso de um agente sem interromper os outros.** Dê a cada trabalhador uma chave própria do Gateway. Quando um trabalhador temporário concluir a tarefa, revogue apenas o acesso dele. Os outros continuam usando suas próprias chaves, e não é necessário trocar as credenciais do provedor apenas para retirar esse trabalhador.

**Retorne apenas o que o agente precisa.** Se uma tarefa precisa somente do status de uma compilação, um operador pode configurar a resposta para expor esse campo em vez de fornecer a resposta completa do provedor.

*Parte da [infraestrutura de agentes para equipes Soulsteads](https://github.com/soulsteads/soulsteads). Gateway pode ser implantado de forma independente.*

O Gateway controla ações em serviços externos; [Model Router](https://github.com/soulsteads/soulsteads-model-router) encaminha solicitações para servidores de modelos. Nenhum depende do outro.

<a name="try-it"></a>

<a name="install-gateway"></a>

## Instalar o Gateway

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (com o [tap da Soulsteads](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Ambos os métodos instalam a CLI publicada sem clonar o repositório. Em seguida, [configure sua política, instale o serviço de usuário e crie uma conta de proprietário](docs/first-run.md). Sua configuração e suas contas permanecem no disco após reinicializações.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Controles de acesso e testes básicos](docs/setup-and-verification.md) · [Pacotes nativos](docs/native-releases.md) · [Contribuir](CONTRIBUTING.md)

<a name="guides"></a>

## Guias

- **Dar acesso a um agente:** [Solicite o cadastro](.agents/skills/gateway-enrollment/SKILL.md) e [revise o acesso no console do operador](docs/operator-console.md).
- **Experimentar o navegador do agente:** Experimente o [navegador de sites fixos](docs/browser.md) ou deixe um agente [inspecionar uma página offline do espaço de trabalho do Agent Computer](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Conectar um serviço externo:** [Configure credenciais do provedor ou OAuth](docs/provider-custody.md), [consulte os conectores de leitura compatíveis](docs/connected-accounts.md), ou [configure o preenchimento automático pelo cofre](docs/vault-autofill.md) com o [plugin Bitwarden](docs/bitwarden-plugin.md).
- **Configurar a política:** [Leia a referência de configuração e API](docs/gateway-reference.md) ou [estenda a política com plugins](docs/plugins.md).
- **Operar o gateway:** [Exporte registros de auditoria e configure alertas](docs/audit-operations.md), [faça backups e recupere dados](docs/recovery.md), ou [atualize e reverta versões](docs/releases.md).

Licenciado sob a [Apache 2.0](LICENSE). [Atribuição do projeto](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
