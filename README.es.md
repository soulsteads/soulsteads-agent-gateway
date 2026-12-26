# Soulsteads Agent Gateway

🌐 [English](README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [Português (Brasil)](README.pt-BR.md) · [日本語](README.ja.md) · [Deutsch](README.de.md) · [Bahasa Indonesia](README.id.md) · [Русский](README.ru.md) · [Français](README.fr.md)

Traducción al español. El README en inglés es la referencia canónica; la interfaz y las guías enlazadas pueden estar solo en inglés.

<!-- English source: README.md at 55c682bebf94f1a68c326278af118e11cf6c89fa (blob c81d8928b49e8a9e4016c2d311e9c4695648ef20). -->

![Agent Gateway: decide qué puede pasar.](assets/masthead.svg)

**[Inicio rápido](#install-gateway) · [Despliegue](docs/containers.md) · [Guía del operador](docs/operator-console.md) · [Resultados de validación](docs/qualification.md) · [Todas las guías](docs/guide.md)**

[![Licencia: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Comprobaciones de GitHub Actions](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/soulsteads/soulsteads-agent-gateway/actions/workflows/ci.yml)

**Concede a los agentes permiso para actuar, no acceso a tus cuentas.**

Agent Gateway es una solución autoalojada para controlar las acciones que tus agentes pueden realizar en servicios externos. Permite que una comprobación rutinaria del estado de una compilación se ejecute automáticamente, exige aprobación humana para un paso a producción o deniega una acción por completo. Las credenciales del proveedor permanecen en Gateway y puedes revocar el acceso de un agente sin cambiar la clave del proveedor para los demás.

<a name="gateway-in-action"></a>

## Gateway en acción

Consulta qué operaciones puede ejecutar una carga de trabajo y dónde hace falta que una persona autorice. Esta vista de escritorio muestra la política de un agente de lanzamiento en una puerta de enlace de demostración, incluido un paso a producción que requiere dos operadores. [Aprende a interpretar el panel](docs/operator-console.md#read-the-policy-dashboard).

![Panel de políticas de Gateway en el escritorio para un agente de lanzamiento de demostración que muestra las operaciones permitidas, las que requieren aprobación y las denegadas.](assets/gateway-policy-dashboard.jpg)

<a name="what-you-can-do"></a>

## Qué puedes hacer

- **Autoriza la acción, no la cuenta.** Concede a cada agente acceso a operaciones específicas, no a una cuenta compartida.
- **Mantente informado de los cambios sensibles.** Exige aprobación humana donde sea importante y comprueba qué se permitió, denegó o envió.
- **Mantén aislados a los agentes que necesitan aislamiento.** Configura por separado la red de la carga de trabajo para bloquear el acceso directo a Internet. Instalar Gateway por sí solo no modifica esa red ni sustituye el aislamiento del host.

[![Un agente aislado solicita una acción. La política de Gateway la permite automáticamente, espera la aprobación humana o la deniega. La puerta de enlace utiliza la clave del proveedor para las llamadas permitidas; el agente nunca la recibe.](docs/diagrams/gateway-overview.svg)](docs/diagrams/gateway-overview.svg)

<a name="what-this-looks-like-in-practice"></a>

### Cómo funciona en la práctica

**Permite que un agente de lanzamiento supervise una compilación sin darle las claves de producción.** Permite que las comprobaciones de estado de compilación se ejecuten automáticamente. Cuando el agente solicite un paso a producción, exige la aprobación de dos personas. Las solicitudes de acciones fuera de la política se deniegan y puedes ver cada decisión en la consola.

**Desactiva el acceso de un agente sin interrumpir al resto.** Asigna a cada trabajador su propia clave de Gateway. Si un trabajador temporal termina su tarea, revoca solo su acceso. Los demás siguen utilizando sus propias claves y no necesitas rotar las credenciales del proveedor solo para retirar a ese trabajador.

**Devuelve únicamente lo que necesita el agente.** Si una tarea solo necesita el estado de una compilación, un operador puede configurar la respuesta para exponer ese campo en lugar de entregar toda la respuesta del proveedor.

*Parte de la [infraestructura de agentes para equipos de Soulsteads](https://github.com/soulsteads/soulsteads). Gateway puede desplegarse de forma independiente.*

Gateway controla las acciones en servicios externos; [Model Router](https://github.com/soulsteads/soulsteads-model-router) enruta las solicitudes a servidores de modelos. Ninguno necesita al otro.

<a name="try-it"></a>

<a name="install-gateway"></a>

## Instalar Gateway

**Bash**

```bash
(set -o pipefail; curl -fsSL https://raw.githubusercontent.com/soulsteads/soulsteads-agent-gateway/main/install.sh | bash)
```

**Homebrew** (con el [tap de Soulsteads](https://github.com/soulsteads/soulsteads/blob/main/docs/HOMEBREW.md))

```bash
brew install soulsteads/tools/soulsteads-agent-gateway
```

Ambos métodos instalan la CLI publicada sin clonar el repositorio. A continuación, [configura tu política, instala el servicio de usuario y crea una cuenta de propietario](docs/first-run.md). Tu configuración y tus cuentas permanecen en el disco tras los reinicios.

<a name="what-you-can-control"></a><a name="native-package-candidate-status"></a><a name="native-packages"></a>
[Controles de acceso y pruebas básicas](docs/setup-and-verification.md) · [Paquetes nativos](docs/native-releases.md) · [Contribuir](CONTRIBUTING.md)

<a name="guides"></a>

## Guías

- **Dar acceso a un agente:** [Solicita el registro](.agents/skills/gateway-enrollment/SKILL.md) y [revisa el acceso en la consola del operador](docs/operator-console.md).
- **Probar el navegador del agente:** Prueba el [navegador de sitios fijos](docs/browser.md) o deja que un agente pueda [inspeccionar una página sin conexión del espacio de trabajo de Agent Computer](docs/browser.md#inspect-an-agent-computer-workspace-page).
- **Conectar un servicio externo:** [Configura las credenciales del proveedor u OAuth](docs/provider-custody.md), [consulta los conectores de lectura compatibles](docs/connected-accounts.md), o [configura el autocompletado desde la bóveda](docs/vault-autofill.md) con el [plugin de Bitwarden](docs/bitwarden-plugin.md).
- **Configurar la política:** [Lee la referencia de configuración y API](docs/gateway-reference.md) o [amplía la política con plugins](docs/plugins.md).
- **Operar la puerta de enlace:** [Exporta registros de auditoría y configura alertas](docs/audit-operations.md), [haz copias de seguridad y recupera datos](docs/recovery.md), o [actualiza y vuelve a una versión anterior](docs/releases.md).

Distribuido bajo la licencia [Apache 2.0](LICENSE). [Atribución del proyecto](NOTICE)

<!-- Soulsteads project concept and direction: Scott Glover (scottgl@gmail.com). -->
