# Vault autofill

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use autofill only for a reviewed named operation where the owner has enrolled the credential binding. It grants neither raw credentials nor arbitrary destination access.

**On this page:** [Website login forms](#website-login-forms)

An owner can enable vault authentication for one named gateway operation under **Providers → Credential autofill**. Each operation starts disabled; the setting persists in the managed SQLite database.

| Change | Required action |
| --- | --- |
| Plugin credential alias | Disable affected operations before modifying the plugin. |
| Bound record, socket, authentication settings, destination or method | Re-enroll the affected operation. |
| Disable autofill | Waits for admitted calls to finish, then prevents future calls. |
| End a vendor session | Revoke the provider-side grant directly if needed. |

Configure the plugin with a dedicated collection and allowlist of records, hosts, and route names. Configure a named gateway credential with `auth.kind` set to `bitwarden` and choose an `inject` object below. The route must have a fixed HTTPS destination and a response contract. Agents call the same named operation for all authentication methods. [Bitwarden and Vaultwarden setup](bitwarden-plugin.md)

| Authentication | Example `inject` setting | Vault record |
| --- | --- | --- |
| HTTP Basic | `{"kind":"basic"}` | Login password with `include_username: true` |
| Bearer | `{"kind":"bearer"}` | Token in password or permitted custom field |
| API key | `{"kind":"api_key","header":"x-api-key"}` | Key in password or permitted custom field |
| Session cookie | `{"kind":"session_cookie","name":"session"}` | Value of the operator-enrolled cookie |
| OAuth client credentials | `{"kind":"client_credentials","token_endpoint":"https://service.example.com/oauth/token","scope":"status.read"}` | Client ID as username and client secret as password |
| Website login form | See example below | Login password with `include_username: true` |

The OAuth adapter uses client-secret Basic, requests the configured scope, checks any returned scope, and obtains a fresh bearer access token for the operation. The token endpoint must share the protected service’s origin. Use the separate connected-account flow for delegated user consent. For session-cookie injection, provision a cookie scoped to the configured hostname, operation and lifetime. Cookie injection can reuse a previously issued session. The website form adapter signs in anew.

## Website login forms

This example authorizes a same-origin, URL-encoded form workflow. Supply this object as the credential’s `inject` setting.

```json
{
  "kind": "login_form",
  "page": "https://service.example.com/login",
  "submit": "https://service.example.com/session",
  "username_field": "email",
  "password_field": "password",
  "csrf_field": "csrf_token",
  "prelogin_cookie": "login_nonce",
  "session_cookie": "session"
}
```

1. The gateway fetches the HTTPS login page and checks the POST destination, encoding, and named fields. Configure `csrf_field` if the form requires a hidden token, and `prelogin_cookie` if it needs a cookie from the login page.
2. It posts the form directly to the enrolled destination. It accepts a fresh host-only Secure session cookie whose path covers the protected operation. A 302 or 303 may supply that cookie. The gateway does not follow the redirect.
3. It uses the cookie for the named operation and releases only the contracted response fields. The form body, CSRF token, vendor headers and per-request cookie jar stay inside the gateway.

A changed form, missing cookie, unsupported challenge, rejected scope or vault failure stops the operation. Qualify each site against a designated test account. Multi-step interactive sign-ins, passkeys, JavaScript challenges, and CAPTCHA require a different provider integration. The gateway runs as an ordinary HTTPS client. No browser, network interception, or vendor impersonation CA is required.
