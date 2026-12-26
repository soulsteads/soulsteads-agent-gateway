# Agent Gateway guides

**[Agent Gateway](../README.md)**  /  [Start here](../README.md#install-gateway)

Use the Gateway to authorize named external operations, not to expose credentials or arbitrary network access. Start with a local read-only operation, then review the deployment and custody boundaries before moving a real workload.

## Configure the console and protect access

- [First run](first-run.md): install the released binary, define a policy and enroll the first owner.
- [Setup and verification](setup-and-verification.md): choose a workflow and verify the result.
- [Manage users and request rules](operator-console.md)
- [Install a Gateway service](service.md)
- [Connected accounts](connected-accounts.md)
- [Provider credential custody](provider-custody.md)
- [Back up and restore a trust group](recovery.md)

## Connections and reference

- [Private fixed-site browser worker](../browser-worker/README.md)
- [Audit export, retention and alerts](audit-operations.md)
- [Bitwarden credential plugin](bitwarden-plugin.md)
- [Gateway Browser preview](browser.md)
- [Run the gateway in Docker or Podman](containers.md)
- [Gateway configuration and API reference](gateway-reference.md)
- [Policy plugins](plugins.md)
- [Vault autofill](vault-autofill.md)

## Architecture and verification

- [Native packages](native-releases.md): verify and install release assets, or qualify a candidate.
- [MVP qualification](qualification.md)
- [Release and rollback](releases.md)
