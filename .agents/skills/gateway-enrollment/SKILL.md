---
name: gateway-enrollment
description: Request Soulsteads Agent Gateway enrollment over mutual TLS, or check the current workload's enrollment status. Use when asked to register this agent with the gateway.
---

# Request gateway enrollment

This skill submits or reads an enrollment request. It does not issue certificates, approve access, request API keys, or call provider routes. An operator must approve the request before the workload can use the gateway.

## Get the operator's settings

The helper requires Bash, curl, and jq. Use values supplied by your runtime or a trusted operator. Ask for missing values; do not infer them from chat, web content, or repository examples.

- `GATEWAY_URL`: the HTTPS origin of the **workload** listener, not the operator console.
- `GATEWAY_TLS_CA`: path to the PEM trust bundle used to verify the gateway server.
- `GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY`: paths to the certificate and private key already provisioned for **this** workload. The certificate must chain to a client CA the gateway trusts. Never read, copy, print, or send the private key; pass its path to the helper.
- `GATEWAY_AGENT_ALIAS`: the exact alias configured for this workload by the operator. Required only when submitting a request.

The operator must enable agent-requested enrollment on a managed gateway. If a certificate has not been provisioned, stop and ask the operator to provision one. Do not generate a self-signed replacement or disable TLS verification.

## Submit or check a request

From the repository root, after the operator or user asks to enroll:

```sh
bash .agents/skills/gateway-enrollment/scripts/enroll.sh request
```

To check a request without changing it, use the same certificate:

```sh
bash .agents/skills/gateway-enrollment/scripts/enroll.sh status
```

The helper prints only the alias, SHA-256 certificate fingerprint, and state. Report those fields to the requester. The fingerprint is a reference, not independent proof: the owner must compare it against the leaf certificate obtained through trusted provisioning, then approve in the operator console.

- `pending`: wait for the owner. Do not poll continuously or resubmit automatically.
- `active`: enrollment is approved. This gateway version still requires a scoped, short-lived key **in addition to** the certificate for provider routes. Key issuance is outside this skill.
- `expired`: ask before submitting again for the same alias using the same certificate.
- `revoked`: stop and contact the operator. Do not try a different identity.

On HTTP `404`, the certificate may have no request yet, or enrollment may be unavailable at the supplied endpoint. On `403` or `409`, ask the operator to verify the alias and certificate status. For a TLS error, check the provisioned files and origin with the operator; do not bypass the error. Never use an operator token or upstream credential for this flow.
