# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

Traduction française. Le README anglais demeure la référence canonique ; l’interface et les guides liés peuvent n’être disponibles qu’en anglais.

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway — décidez de ce qui peut passer.](assets/masthead.svg)

**[Démarrage rapide](#install-gateway) · [Déploiement](docs/containers.md) · [Guide de l’opérateur](docs/operator-console.md) · [Résultats de qualification](docs/qualification.md) · [Tous les guides](docs/guide.md)**

[![Licence : Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Vérifications GitHub Actions](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Accordez aux agents l’autorisation d’agir, pas l’accès à vos comptes.**

Agent Gateway est une solution auto-hébergée pour contrôler les actions que vos agents peuvent effectuer auprès de services externes. Autorisez une vérification courante du statut d’une compilation à s’exécuter automatiquement, exigez une approbation humaine pour une promotion en production ou refusez complètement une action. Les identifiants du fournisseur restent du côté de Gateway ; vous pouvez révoquer l’accès d’un agent sans changer la clé du fournisseur pour tous.

<a name="gateway-in-action"></a>

## Gateway en action

Voyez les opérations qu’une charge de travail peut exécuter et celles qui nécessitent une approbation humaine. Cette vue sur ordinateur présente la politique d’un agent de publication dans une passerelle de démonstration, dont une promotion en production nécessitant deux opérateurs. [Apprenez à lire le tableau de bord](docs/operator-console.md#read-the-policy-dashboard).

![Tableau de bord des politiques Gateway sur ordinateur pour un agent de publication de démonstration, montrant les opérations autorisées, soumises à approbation et refusées.](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## Ce que vous pouvez faire

- **Autorisez l’action, pas l’accès au compte.** Donnez à chaque agent accès à des opérations précises, pas à un identifiant partagé.
- **Gardez un œil sur les changements sensibles.** Exigez une approbation humaine là où elle est importante et vérifiez ce qui a été autorisé, refusé ou envoyé.
- **Maintenez l’isolation des agents isolés.** Configurez séparément le réseau de la charge de travail pour bloquer l’accès direct à Internet. Installer Gateway seul ne modifie pas ce réseau et ne remplace pas l’isolation de l’hôte.

[![Un agent isolé demande une action. La politique de Gateway l’autorise automatiquement, attend une approbation humaine ou la refuse. La passerelle utilise la clé du fournisseur pour les appels autorisés ; l’agent ne la reçoit jamais.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### Exemples concrets

**Laissez un agent de publication surveiller une compilation sans lui donner les clés de la production.** Autorisez les vérifications automatiques de l’état de compilation. Lorsqu’un agent demande une promotion en production, exigez l’approbation de deux personnes. Les demandes d’actions hors politique sont refusées, et vous pouvez consulter chaque décision dans la console.

**Désactivez l’accès d’un agent sans interrompre les autres.** Donnez à chaque agent de travail sa propre clé Gateway. Lorsqu’un agent temporaire termine sa tâche, révoquez uniquement son accès. Les autres continuent d’utiliser leurs propres clés, et il n’est pas nécessaire de renouveler les identifiants du fournisseur pour retirer cet agent.

**Renvoyez uniquement ce dont l’agent a besoin.** Si un travail nécessite seulement l’état d’une compilation, un opérateur peut configurer la réponse pour ne divulguer que ce champ au lieu de transmettre la réponse intégrale du fournisseur.

*Fait partie de l’[infrastructure Soulsteads pour les équipes d’agents](https://github.com/soulsteads/soulsteads). Gateway peut être déployé indépendamment.*

Gateway contrôle les actions auprès des services externes ; [Model Router](https://github.com/soulsteads/soulsteads-model-router) achemine les demandes vers les serveurs de modèles. Aucun des deux ne dépend de l’autre.

<a name="try-it"></a>

<a name="install-gateway"></a>

## Installer Gateway

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (avec le [tap Soulsteads](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Les deux méthodes installent la CLI publiée sans cloner le dépôt. Ensuite, [configurez votre politique, installez le service utilisateur et créez un compte propriétaire](docs/first-run.md). Votre configuration et vos comptes restent enregistrés sur le disque après redémarrage.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Contrôles d’accès et tests de bon fonctionnement](docs/setup-and-verification.md) · [Paquets natifs](docs/native-releases.md) · [Contribuer](CONTRIBUTING.md)

<a name="guides"></a>

## Guides

- **Donner accès à un agent :** [Demandez l’inscription](.agents/skills/gateway-enrollment/SKILL.md) et [examinez les accès dans la console de l’opérateur](docs/operator-console.md).
- **Essayer le navigateur de l’agent :** Essayez le [navigateur à sites fixes](docs/browser.md) ou laissez un agent [inspecter une page hors ligne d’un espace de travail Agent Computer](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Connecter un service externe :** [Configurez les identifiants du fournisseur ou OAuth](docs/provider-custody.md), [parcourez les connecteurs de lecture pris en charge](docs/connected-accounts.md), ou [configurez le remplissage automatique depuis le coffre-fort](docs/vault-autofill.md) avec le [plugin Bitwarden](docs/bitwarden-plugin.md).
- **Configurer la politique :** [Lisez la référence de configuration et de l’API](docs/gateway-reference.md) ou [étendez la politique avec des plugins](docs/plugins.md).
- **Exploiter la passerelle :** [Exportez les journaux d’audit et configurez les alertes](docs/audit-operations.md), [sauvegardez et restaurez les données](docs/recovery.md), ou [mettez à niveau et revenez en arrière](docs/releases.md).

Sous licence [Apache 2.0](LICENSE). [Attribution du projet](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
