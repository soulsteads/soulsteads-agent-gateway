# Connected accounts

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use this guide to enroll a provider test account and give a workload a specific read operation. Provider consent, local operator login and workload authorization are separate checks.

**On this page:** [Configure Google and OpenBao](#configure-google-and-openbao) · [Connect and use a mailbox](#connect-and-use-a-mailbox) · [Configure Facebook Pages and Instagram](#configure-facebook-pages-and-instagram) · [Qualification](#qualification)

The Connections page is available to signed-in gateway owners. Gmail inbox metadata, Facebook Page name and ID, and Instagram professional profile and media metadata are opt-in adapters awaiting qualification with designated provider test accounts. Operator authentication and provider consent use separate sessions.

To change a workload's access after connecting an account:

1. Open **Configure access** to read the operation and its limits.
2. Select **Preview grant** or **Preview removal**. The preview displays saved and proposed grants without contacting the provider or changing access.
3. Select **Apply change** to save. If the saved grant changed since preview, refresh and review again.

**Configured** means a grant is saved, not that a particular request will pass. The workload still needs a matching key, and rules and approvals still apply.

## Configure Google and OpenBao

1. Create a Google OAuth **Web application** for the deployment, configure the consent screen and test users, and enable the Gmail API. Register the exact HTTPS redirect URI `https://console.example.com/console/connections/callback`. Use a dedicated OAuth client and request `openid`, `email` and `gmail.metadata`. Google classifies the Gmail metadata scope as restricted. Review verification, publishing status and data handling requirements before deployment. [Google web-server OAuth flow](https://developers.google.com/identity/protocols/oauth2/web-server) · [Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes)
2. Enable managed operators with `GATEWAY_OPERATOR_DB`. Serve the console over HTTPS and preserve the `__Host-gateway-connection` cookie on the provider finish endpoints and Facebook Page selection endpoint. Keep callback query strings out of access logs. The [Nginx example](operator-sso.nginx.conf) shows the required forwarding.
3. Provision the OAuth client secret in the configured KV v2 mount with field `secret` at `connector-clients/google`. Add the following policy to the gateway service token, substituting your KV mount for `secret`. The gateway writes only the generated per-connection grant paths. Disconnect deletes all versions at that path.

```hcl
path "secret/data/connector-clients/google" {
  capabilities = ["read"]
}
path "secret/data/connections/+" {
  capabilities = ["create", "read", "update"]
}
path "secret/metadata/connections/+" {
  capabilities = ["delete"]
}
```

Add the following to the gateway configuration alongside the configured OpenBao mount and any existing routes and agents.

```json
{
  "connections": {
    "google": {
      "client_id": "REPLACE_WITH_GOOGLE_CLIENT_ID",
      "client_secret": {"path": "connector-clients/google", "field": "secret"},
      "redirect_uri": "https://console.example.com/console/connections/callback"
    }
  },
  "routes": {
    "gmail-inbox": {
      "method": "POST",
      "url": "https://gmail.googleapis.com/gmail/v1/users/me/messages",
      "connection_operation": "gmail_inbox_metadata",
      "approval": "off"
    }
  },
  "agents": {
    "inbox-worker": ["gmail-inbox"]
  }
}
```

If you configure a domain allowlist, include `gmail.googleapis.com`. The adapter pins the Google authorization, token, UserInfo and Gmail endpoints by operation. The broker exchanges a one-time code with PKCE, obtains the verified account subject and email from Google's OpenID Connect UserInfo endpoint, and stores only the refresh grant in OpenBao. It requests a fresh access token for each read and preserves the existing refresh grant when Google omits a replacement.

## Connect and use a mailbox

In the operator console, open **Connections**, choose **Connect Gmail**, and open the Google link in the same browser. Select the mailbox in Google's account chooser and approve the scope. Keep the initiating console tab open. Once the account appears, open **Configure access** and grant **List inbox metadata** to the intended workload. The workload also needs a key that grants the configured route. Use the connection ID displayed on the Connections page or returned by `GET /v1/connections`.

```http
POST /v1/proxy/gmail-inbox
Content-Type: application/json

{"connection_id":"REPLACE_WITH_CONNECTION_ID","limit":3,"headers":["From","Subject","Date"]}
```

Choose 1–10 messages and one or more of `From`, `To`, `Subject`, `Date` and `Message-ID`. The response contains message and thread IDs plus selected headers present on each message. Header values are untrusted text, stripped of control characters and capped at 256 characters. Request and response policy plugins can review the typed operation. Explicitly enable payload access only for a trusted plugin that is authorized to receive the selected header data. Gateway audit events retain the route and status without message headers.

**Reconnect** requires the provider to return the same account or Page identifier. **Disconnect** disables the connection and clears the workload grants before deleting the stored secret. If OpenBao is unavailable, use **Retry grant removal** to finish deletion. To revoke consent on Google's side, remove the app from the Google account's third-party connections. A revocation response makes subsequent reads fail closed.

## Configure Facebook Pages and Instagram

In `connections`, add a `facebook` or `instagram` object with `client_id`, `client_secret` and `redirect_uri`, following the Google example. For each provider, add read permission to its exact client secret path in OpenBao. Use dedicated OAuth apps for these read operations. Enrollment rejects grants with extra provider capability scopes. A Meta app that requires additional business configuration for basic reads needs a separate qualification.

| Provider | Setup and consent | Redirect path |
| --- | --- | --- |
| Facebook | Enable Facebook Login and the applicable app access for `pages_show_list`. The adapter exchanges the short-lived user token for a longer-lived token. The console shows up to 200 Pages returned for the manager and asks them to select one Page. Each read verifies that the selected Page still appears among that manager's Pages. Reconnect before the user token expires. [Facebook Pages API](https://developers.facebook.com/docs/pages-api/) | `/console/connections/facebook/callback` |
| Instagram | Enable Instagram Login. The authorizing account must be a professional account, and the app needs `instagram_business_basic`. The adapter exchanges for a long-lived token and refreshes an unexpired token within seven days of expiration on use. Enrollment verifies the app-scoped identity from Business Login, then binds the distinct professional account ID used for media. Each read verifies the professional account ID before listing media. [Instagram Business Login](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-instagram-login/business-login) · [Instagram Get Started](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-instagram-login/get-started) | `/console/connections/instagram/callback` |

Use `POST` with these fixed route URLs and operation names. Set `"approval": "off"` only if your policy permits automatic reads and assign each route to its intended workload. If you use a domain allowlist, include the relevant Graph hostname.

| Operation | Route URL | Request |
| --- | --- | --- |
| `facebook_page_profile` | `https://graph.facebook.com/v25.0/me/accounts` | `{"connection_id":"REPLACE_WITH_CONNECTION_ID"}` |
| `instagram_profile_media` | `https://graph.instagram.com/v25.0/me` | `{"connection_id":"REPLACE_WITH_CONNECTION_ID","limit":3}` |

The Facebook result contains the chosen Page's ID and name. The Instagram result contains the professional account's ID and username and 1–10 requested media references with IDs and media types, with fewer references when fewer are available. The gateway honors only the requested fields. Keep the browser and initiating operator session open through Page selection.

## Qualification

Run `cargo test --locked connections::tests` for the synthetic HTTPS provider and OpenBao fixtures. Before advertising support, use designated provider test accounts and separate workload identities. Confirm that each reads only its own selected account, declining consent yields no connection, a restart retains a completed connection, and disconnect blocks a previously issued workload key. Revoke Gmail consent at Google, remove a managed Page from the Facebook authorizing account, and confirm that subsequent reads fail closed. Verify the displayed account, requested fields, bounded output and payload-free audit against the provider assets.

Publishing and LinkedIn adapters remain to be implemented and qualified. Request Facebook Page publishing access with `pages_manage_posts` and Instagram publishing access with `instagram_business_content_publish` only when enabling those operations. Qualify a LinkedIn member post with Share on LinkedIn and `w_member_social`. Qualify organization posting separately with Community Management access, the organization posting scope and a verified organization role. [Facebook Pages API](https://developers.facebook.com/docs/pages-api/) · [Instagram Login](https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/) · [LinkedIn member sharing](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin) · [LinkedIn Community Management](https://learn.microsoft.com/en-us/linkedin/marketing/community-management/community-management-overview)

For each publishing qualification, approve the provider, immutable destination, supported audience, final text and media. Verify that switching the destination or payload invalidates approval, losing the required provider role blocks publishing, and disconnect removes access to only the designated account.
