# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

Deutsche Übersetzung. Maßgeblich ist die englische README; die Benutzeroberfläche und verlinkte Anleitungen können nur auf Englisch verfügbar sein.

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway — entscheide, was durchkommt.](assets/masthead.svg)

**[Schnellstart](#install-gateway) · [Bereitstellung](docs/containers.md) · [Bedienungsanleitung](docs/operator-console.md) · [Qualifikationsergebnisse](docs/qualification.md) · [Alle Anleitungen](docs/guide.md)**

[![Lizenz: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![GitHub Actions-Prüfungen](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Gib Agenten die Erlaubnis zu handeln, nicht den Zugriff auf deine Konten.**

Agent Gateway ist eine selbst gehostete Lösung, mit der du kontrollierst, welche Aktionen deine Agenten bei externen Diensten ausführen dürfen. Lass eine routinemäßige Build-Statusprüfung automatisch ablaufen, verlange für eine Freigabe für die Produktion eine menschliche Genehmigung oder verweigere eine Aktion vollständig. Die Zugangsdaten des Anbieters bleiben beim Gateway, und du kannst einem Agenten den Zugriff entziehen, ohne den Anbieterschlüssel für alle ändern zu müssen.

<a name="gateway-in-action"></a>

## Gateway in Aktion

Sieh, welche Operationen eine Workload ausführen kann und wann ein Mensch zustimmen muss. Diese Desktop-Ansicht zeigt die Richtlinie eines Release-Agenten in einem Demo-Gateway, einschließlich einer Produktionsfreigabe, für die zwei Operatoren erforderlich sind. [Erfahre, wie du das Dashboard liest](docs/operator-console.md#read-the-policy-dashboard).

![Desktop-Richtlinien-Dashboard des Gateway für einen Demo-Release-Agenten mit erlaubten, genehmigungspflichtigen und verweigerten Operationen.](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## Was du damit machen kannst

- **Erlaube die Aktion, nicht den Kontozugriff.** Gib jedem Agenten Zugriff auf bestimmte Operationen statt eines gemeinsam genutzten Logins.
- **Behalte sensible Änderungen im Blick.** Verlange menschliche Genehmigung, wo sie wichtig ist, und prüfe, was erlaubt, verweigert oder gesendet wurde.
- **Lass isolierte Agenten isoliert.** Konfiguriere das Netzwerk der Workload separat, um direkten Internetzugriff zu blockieren. Die Installation von Gateway allein verändert dieses Netzwerk nicht und ersetzt auch keine Host-Isolation.

[![Ein isolierter Agent fordert eine Aktion an. Die Gateway-Richtlinie genehmigt sie automatisch, wartet auf menschliche Freigabe oder verweigert sie. Das Gateway verwendet den Anbieterschlüssel für erlaubte Aufrufe; der Agent erhält ihn nie.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### So sieht das in der Praxis aus

**Lass einen Release-Agenten einen Build überwachen, ohne ihm die Schlüssel zur Produktion zu geben.** Erlaube automatische Build-Statusprüfungen. Wenn der Agent eine Produktionsfreigabe anfordert, müssen zwei Personen zustimmen. Anfragen für Aktionen außerhalb der Richtlinie werden abgelehnt, und du kannst jede Entscheidung in der Konsole nachvollziehen.

**Entziehe einem Agenten den Zugriff, ohne die anderen zu unterbrechen.** Gib jedem Worker einen eigenen Gateway-Schlüssel. Ist ein temporärer Worker fertig, entziehe nur ihm den Zugriff. Die übrigen Worker verwenden weiterhin ihre eigenen Schlüssel, und du musst die Zugangsdaten des Anbieters nicht allein für die Stilllegung dieses Workers rotieren.

**Gib nur zurück, was der Agent benötigt.** Wenn eine Aufgabe nur den Status eines Builds benötigt, kann ein Operator die Antwort so konfigurieren, dass nur dieses Feld statt der vollständigen Anbieterantwort offengelegt wird.

*Teil der [Soulsteads-Infrastruktur für Agententeams](https://github.com/soulsteads/soulsteads). Gateway kann eigenständig bereitgestellt werden.*

Gateway steuert Aktionen bei externen Diensten; [Model Router](https://github.com/soulsteads/soulsteads-model-router) leitet Anfragen an Modellserver weiter. Keines der beiden Tools setzt das andere voraus.

<a name="try-it"></a>

<a name="install-gateway"></a>

## Gateway installieren

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (mit dem [Soulsteads-Tap](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Beide Methoden installieren die veröffentlichte CLI ohne Klonen des Repositorys. Danach [richtest du deine Richtlinie ein, installierst den Benutzerdienst und erstellst ein Eigentümerkonto](docs/first-run.md). Deine Konfiguration und Konten bleiben über Neustarts hinweg auf dem Datenträger erhalten.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Zugriffskontrollen und Smoke-Tests](docs/setup-and-verification.md) · [Native Pakete](docs/native-releases.md) · [Mitwirken](CONTRIBUTING.md)

<a name="guides"></a>

## Anleitungen

- **Einem Agenten Zugriff geben:** [Registrierung anfordern](.agents/skills/gateway-enrollment/SKILL.md) und [Zugriff in der Operator-Konsole prüfen](docs/operator-console.md).
- **Agenten-Browser ausprobieren:** Teste den [Browser für festgelegte Websites](docs/browser.md) oder lass einen Agenten [eine Offline-Arbeitsbereichsseite von Agent Computer untersuchen](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Einen externen Dienst verbinden:** [Anbieter-Zugangsdaten oder OAuth einrichten](docs/provider-custody.md), [unterstützte Lesekonnektoren ansehen](docs/connected-accounts.md), oder [automatisches Ausfüllen aus dem Vault einrichten](docs/vault-autofill.md) mit dem [Bitwarden-Plugin](docs/bitwarden-plugin.md).
- **Richtlinie konfigurieren:** [Konfigurations- und API-Referenz lesen](docs/gateway-reference.md) oder [die Richtlinie durch Plugins erweitern](docs/plugins.md).
- **Gateway betreiben:** [Audit-Datensätze exportieren und Alarme einrichten](docs/audit-operations.md), [sichern und wiederherstellen](docs/recovery.md), oder [aktualisieren und zurückrollen](docs/releases.md).

Lizenziert unter [Apache 2.0](LICENSE). [Projektattribution](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
