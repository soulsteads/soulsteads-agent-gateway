# Provider credential custody

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use this guide to keep provider credentials on the gateway side while allowing an explicitly authorized workload operation. Choose the record type for the operation you have reviewed.

**On this page:** [Managed API credentials](#managed-api-credentials) · [Provider OAuth](#provider-oauth) · [Fixture Portal web and TOTP adapter](#fixture-portal-web-and-totp-adapter) · [Qualification](#qualification)

Use a dedicated OpenBao KV v2 mount for gateway credentials. The gateway service token needs read access to the exact configured KV data paths. Provision the records with an operator credential that can write to those paths. Keep the service token, OpenBao configuration, and enrollment records on the gateway side of the workload boundary. The operator accepts the authority and its access policy before provisioning real accounts.

The gateway reads managed records over verified HTTPS with redirects and environment proxies disabled. An optional `ca_pem_file` pins trust to a private CA. A missing, expired, malformed, or inaccessible record fails closed. Choose response contracts that enumerate safe values independent of credentials. Provider headers such as `Set-Cookie` are discarded. The generated agent client includes the permitted route names and methods.

## Managed API credentials

Define a named credential and bind it to the exact destination hostname. Put the credential record at `api/records` with field `record` in the configured KV mount.

```json
{
  "openbao": {
    "address": "https://bao.example.net:8200",
    "mount": "gateway",
    "ca_pem_file": "/etc/agent-gateway/openbao-ca.pem"
  },
  "credentials": {
    "records": {
      "host": "records.example.com",
      "auth": {
        "kind": "managed",
        "secret": { "path": "api/records", "field": "record" },
        "inject": { "kind": "api_key", "header": "x-api-key" }
      }
    }
  },
  "routes": {
    "records-status": {
      "method": "GET",
      "url": "https://records.example.com/v1/status",
      "credential": "records",
      "data_policy": { "response": { "ok": [true, false] } }
    }
  },
  "agents": { "records-reader": ["records-status"] }
}
```

The `record` object takes `host`, an array of permitted route aliases in `routes`, `expires_at` as Unix seconds, and the credential `value`. Basic authentication also requires `username`. Supported injection modes are `bearer`, `api_key`, and `basic`. Use lowercase for the record hostname. For rotation, update the record in OpenBao. The next admitted request resolves the current version and verifies the hostname, route alias, and expiry before dispatch.

## Provider OAuth

Configure an OAuth client for the chosen provider. The adapter uses confidential authorization code flow with client secret Basic authentication, S256 PKCE, exact HTTPS redirect URI matching, RFC 9207 issuer binding, and RFC 8707 resource indicators. The provider must support the `form_post` response mode with the issuer origin in the browser's `Origin` header, rotating refresh tokens, token introspection, and token revocation.

Provider configuration is gateway-only. This example is the `oauth_providers` entry and its corresponding route. Add the `openbao` and `agents` settings separately.

```json
{
  "oauth_providers": {
    "records": {
      "issuer": "https://auth.example.com/",
      "authorization_endpoint": "https://auth.example.com/authorize",
      "token_endpoint": "https://auth.example.com/token",
      "introspection_endpoint": "https://auth.example.com/introspect",
      "revocation_endpoint": "https://auth.example.com/revoke",
      "redirect_uri": "https://operators.example.com/v1/providers/oauth/callback/records",
      "audience": "https://records.example.com/",
      "scopes": ["records:read"],
      "client_id": "gateway-records",
      "client_secret": { "path": "oauth/records", "field": "client_secret" }
    }
  },
  "routes": {
    "records-status": {
      "method": "GET",
      "url": "https://records.example.com/v1/status",
      "oauth_provider": "records",
      "data_policy": { "response": { "ok": [true, false] } }
    }
  }
}
```

Store the client secret as a string in the named field. The provider endpoints must be distinct and share the issuer origin. Include the issuer and resource origins in any configured domain allowlist. The resource is the exact HTTPS origin with a trailing slash. A provider account's granted scopes must exactly match the configured set. Tokens must be bearer tokens with an expiry of at most one hour. Introspection must return `active`, `iss`, `aud`, `scope`, `exp`, and `client_id` for the access token. Each admitted request verifies these fields before injecting the token.

Use a managed Owner session to begin enrollment in the operator console. The operator's browser opens the fixed authorization endpoint, and the provider returns consent or denial as a form POST. Terminate HTTPS for the registration URI at operator ingress and forward the exact callback path to the loopback admin listener. The provider callback uses the verified origin, issuer, and one-time state as its checks. Exempt that exact path from an operator session challenge and preserve the provider `Origin` header. Configure proxy and tracing rules to omit callback bodies and authorization URLs. Enrollment expires after five minutes and accepts one valid callback. The console reports the enrollment status without returning access or refresh tokens.

Access and refresh tokens remain in gateway memory. A restart requires re-enrollment. Refresh is serialized and the gateway requires rotated access and refresh tokens. Revoke through the console to disable local use and issue both provider revocations. If the provider revocation fails, local dispatch stays disabled and the operator can retry the revocation while the process is running. Upon loss of gateway memory, revoke any remaining grant directly with the provider.

## Fixture Portal web and TOTP adapter

The sole web workflow is Fixture Portal account status. The fixture account is `enrolled-fixture`. The gateway has no browser or arbitrary form interface. The route requires human approval and the workload sends an empty body to `POST /v1/proxy/web-status`.

```json
{
  "routes": {
    "web-status": {
      "method": "POST",
      "url": "https://portal.example.com/broker/account-status",
      "data_policy": { "response": { "ok": [true] } },
      "web_broker": {
        "adapter": "fixture_portal",
        "origin": "https://portal.example.com/",
        "account": "enrolled-fixture",
        "session": { "path": "web/fixture-portal", "field": "session" },
        "totp": { "path": "totp/fixture-portal", "field": "seed" }
      }
    }
  }
}
```

The trusted fixture account administrator provisions an enrolled session and TOTP seed using separate OpenBao records. The `session` object takes `account`, `cookie`, and `expires_at` as Unix seconds. The cookie field contains only the opaque value of `fixture_portal_session`. The seed field contains the uppercase unpadded Base32 encoding of the RFC 6238 secret. The trusted owner validates and activates the configured account from the operator console. Local activation ends on operator disablement or restart. Revoke the session at the provider and delete the OpenBao records to remove the enrollment at its source.

Each approved operation fetches `GET /broker/challenge` at the configured origin and requires a JSON response with exactly `workflow`, `account`, and `challenge`. The workflow must be `fixture-portal-totp-v1` and the account must match. The broker generates a six-digit SHA-1 TOTP over a 30-second time step and sends the challenge and code in a JSON POST to the configured status path. The status response must satisfy the route contract. A redirect, changed workflow, credential failure, or unexpected response stops the operation. Synchronize the gateway clock with a trusted time source.

## Qualification

Run `cargo test --locked provider_fixture` and `cargo test --locked rfc6238`. The HTTPS fixture issues an ephemeral TLS certificate and runs a KV v2-compatible endpoint, an OAuth provider, API endpoints, and the enrolled Fixture Portal account together. Requests go through the production gateway routers. The fixture exercises managed record rotation and expiry, OAuth callback validation and denial, access expiry and refresh, audience and scope checks, revocation, approval denial without provider contact, web workflow drift, and response filtering. It checks generated clients, audit export, provider inventory, and application logs for planted secrets. The qualification uses synthetic credentials and an in-process fixture service.

Run `scripts/openbao-smoke.sh` to repeat the fixture against disposable OpenBao KV v2 2.7.3 over HTTPS. The script uses Docker by default and supports `CONTAINER_ENGINE=podman`. It initializes an in-memory OpenBao instance, creates separate fixture provider and read-only gateway tokens scoped to the four exact paths, verifies that the reader cannot write, and removes the instance and temporary files when finished. During this run, all gateway credential reads and record rotations use OpenBao instead of the protocol fixture.
