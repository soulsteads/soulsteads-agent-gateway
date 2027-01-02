# Gateway Browser preview

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use personal browsers for controlled web research, with separate permission for public posting and vault-backed operations. An owner approves each workload certificate and browser policy.

**On this page:** [Personal browsers](#set-up-a-personal-browser) · [What is supported](#what-is-supported) · [Configure the test deployment](#configure-the-test-deployment) · [Approve and revoke access](#approve-and-revoke-access) · [Inspect an Agent Computer workspace page](#inspect-an-agent-computer-workspace-page) · [Configure a signed-in read](#configure-a-signed-in-read) · [Connect Codex over stdio](#connect-codex-over-stdio) · [Review actions](#review-actions-before-execution) · [MCP operations](#mcp-operations) · [Verify locally](#verify-locally)

Gateway Browser runs a separate, temporary Chromium browser for each configured workload. A workload uses MCP tools to open an operator-selected site, read its visible text, interact with page elements by opaque reference, and close the browser. It does not get a Chromium debugging endpoint, direct worker access, or arbitrary URL or JavaScript tools.

## What is supported

Browser access is off by default and separate from ordinary HTTP route grants. On the workload mTLS listener, an authenticated workload mapped in the browser configuration can request access; an owner must approve its exact certificate and site before it can discover or call browser tools. The operator and non-TLS listeners do not provide browser tools. The worker's Unix socket is private to the trusted local components, never mounted into an agent workload.

The default Playwright worker is configured for one fixed HTTPS start page. For a local workspace report instead, use the [Agent Computer worker](#inspect-an-agent-computer-workspace-page). Its application restrictions are guardrails, not network containment or proof that a click is harmless. Use a sandboxed Chromium process **and** independent, default-deny egress policy. An agent or page may still interact with the allowed site; do not use a live account with write privileges. Application guardrails do not replace site-side authorization.

The default interactive Playwright worker is for public or synthetic site content only. It does not support entering real credentials, operator takeover, or persistent browser profiles. A separate signed-in mode exposes one named, read-only web operation through the same MCP endpoint. A real agent client must support Streamable HTTP with client TLS credentials or use a separately qualified transport that maintains the same mTLS boundary.

## Set up a personal browser

Give each agent its own workload identity and private worker. Gateway fetches approved public HTML and search results. Chromium renders the document offline. A click on a link asks Gateway to check the destination again. Typing edits the local page only. Public posting and vault login use separate named Gateway operations.

1. Configure [workload mTLS](operator-console.md#agent-requested-workload-enrollment), a managed operator database and an existing workload such as `researcher`. Deny direct network access to the workload and to Chromium independently. Only the Gateway process needs upstream access.
2. On Linux, start one [personal worker](../browser-worker/README.md#personal-mode) per workload, using a different private Unix socket for each. Start all workers before Gateway. Gateway checks that each Unix socket belongs to a distinct process and rechecks peer credentials before sending a command. On Linux, it retains a process file descriptor (pidfd) for each worker. Once that process exits, new browser actions fail even if a replacement reuses its process ID and socket path. Linux workers require a kernel and sandbox that allow `pidfd_open` (Linux 5.3 or later). Restart Gateway after replacing a worker. Use direct worker sockets and ensure their process IDs are visible to Gateway.
3. Set `GATEWAY_BROWSER_CONFIG` to an operator-owned file on the Gateway host. Replace the illustrative destinations with controlled sites that return UTF-8 HTML without JavaScript or redirects. Restart Gateway after editing the file.

```json
{
  "workloads": {
    "researcher": {
      "site_id": "research",
      "worker_socket": "/run/gateway-browser/researcher/control.sock",
      "personal": {
        "pages": {"guide": "https://docs.example.com/guide"},
        "follow": {"articles": "https://docs.example.com/articles/"},
        "search": {
          "url": "https://docs.example.com/search",
          "parameter": "q",
          "query_pattern": "release notes|roadmap"
        }
      }
    }
  }
}
```

4. [Request and approve access](#approve-and-revoke-access) with `site_id` set to `research`. Connect to the workload MCP endpoint. Call `open(site_id="research")` to start a blank browser. Use its `browser_id` with `navigate` and `page="guide"`, or with `search` and `query="release notes"`. Expect the URL without any search query, visible text and element refs. A different query such as `private notes` should be denied before any request goes out. Close the handle when finished.

### Restrict a personal browser

Open **Agent browsers → Configured browsers → Edit permissions**. Select the pages, link directories, search, publication routes and vault reads the workload may use. Permissions are additive. Check for overlap, since a permitted link directory can still include a page you removed from direct navigation. Choose **Save permissions** and confirm. Changes revoke that workload’s pending and active grants. Request access again and verify the new permissions before approval.

The host configuration sets the maximum permissions. The operator database retains restrictions by workload and permission name across restarts. To change a URL, search pattern or data contract, edit the host configuration and restart Gateway.

Owners using the API can read `GET /v1/browser/policies` and send `PUT /v1/browser/policies/{workload}` with the current `scope` and the complete `disabled` list. For example, use `{"scope":"<current scope>","disabled":["search","publish:announce"]}` to disable those two permissions. The other keys are `pages:<name>`, `follow:<name>` and `autofill:<route>`. A successful save returns HTTP 204. If you get HTTP 409, refresh and review the current policy before editing again.

### Decide what can leave the browser

- **Pages** are exact public HTTPS URLs on port 443. Both the global domain policy and current request rules apply. Gateway uses its public DNS resolver and sends no workload headers, cookies, credentials or referrer on these reads. It rejects redirects and responses other than HTTP 200 HTML up to 256 KiB.
- **Links** can open a named page or, optionally, a page under a `follow` directory. Use a canonical HTTPS prefix ending in `/`. Only simple paths with ASCII letters, digits, slash, dot, underscore, hyphen and tilde qualify for directory access. Gateway drops fragments and rejects queries. Agents supply a current element ref, never a destination URL. Only allow directories whose GET operations are safe to trigger.
- **Search** sends one encoded query parameter to a fixed endpoint. The provider sees the query. Use a narrow full-match regular expression such as the alternatives above. A broad expression can permit disclosure of private information. The pattern and query each have a 256-byte limit. Omit `search` to disable it.
- **Publication and autofill** are disabled unless you list the route names below. Form submissions, page scripts and subresources are disabled in personal mode. Treat all rendered content as untrusted. The browser handle lasts 15 minutes and is bound to the approved certificate and grant revision. Closing it discards the profile.

### Allow a specific publication

For example, to allow one release notice, define this route under `routes` in the main Gateway policy and include `announce` in the researcher's route grant. Use a test service that accepts the payload and returns `{"ok":true}`.

```json
{
  "announce": {
    "method": "POST",
    "url": "https://news.example.com/updates",
    "approval": "off",
    "data_policy": {
      "request": {"message": ["Released"]},
      "response": {"ok": [true]}
    }
  }
}
```

Add `"publish": ["announce"]` inside `personal`. After approval, the agent can call `publish` with the browser ID, route name, a unique `operation_id` and `payload` set to `{"message":"Released"}`. Other values and extra fields fail the route contract. Use 16–64 ASCII letters, digits, underscores or hyphens for the operation ID. After an uncertain outcome check **Operation receipts** before attempting another post. Retrying with the same ID and input returns the stored outcome, for example `{"receipt":{"operation_id":"operation-number-4","state":"succeeded","status":200}}`, without another POST. Reusing the ID with different input fails.

Browser publication requires a fixed POST, closed request and response contracts and automatic execution. Use anonymous access or an enrolled vault credential. Changing the vault source or authentication method invalidates prior personal browser approval. Other credential types are rejected at startup. Existing review, plugin, credential and rate checks still run. For individual human approval use the ordinary Gateway approval flow outside the browser. A regular route grant can also be used through the proxy with a suitable workload key. Revoking browser access alone does not revoke that grant.

### Use vault credentials

Configure a [signed-in read](#configure-a-signed-in-read) in the main route policy and enable it in **Providers → Credential autofill**. In personal mode add `"autofill": ["read-status"]` inside `personal`, keeping the worker socket. Call `autofill` with the browser ID and `route="read-status"`. Gateway validates and submits the enrolled same-origin login form, then returns only the contracted JSON result. It never fills a password into a page controlled by the agent. The session cookie is scoped to this operation. An approved publication route can also use its own enrolled vault credential.

## Configure the test deployment

1. Set up the [workload mTLS listener](operator-console.md#agent-requested-workload-enrollment) and configure the intended workload. Keep its client certificate and private key in the workload's trusted runtime, not in the agent prompt or tool arguments.
2. Prepare a dedicated socket directory per workload and run the [private Playwright worker](../browser-worker/README.md) for each, using its fixed HTTPS test page. The Gateway process must be able to connect to these private sockets; agent processes must not have filesystem access to them. Keep Chromium's sandbox enabled.
3. Configure the managed operator database (`GATEWAY_OPERATOR_DB`). Set `GATEWAY_BROWSER_CONFIG` to an operator-owned JSON file on the Gateway host and restart the test Gateway. A sample mapping is:

   ```json
   {
     "workloads": {
       "fixture-reader": {
         "site_id": "fixture",
         "worker_socket": "/run/gateway-browser/fixture-reader/control.sock"
       }
     }
   }
   ```

   Use an existing workload name and a different absolute socket path for each workload. `site_id` is an operator-selected identifier, not a URL. Leave the environment variable unset in deployments that do not use the browser.
4. Request and approve access using the procedure below. Then configure the agent's MCP transport for `https://<gateway-workload-host>:<port>/v1/browser/mcp` and the Gateway's server CA and workload client certificate. Use only the workload listener. For a stdio-only or non-mTLS harness, use the adapter below. Do not substitute a bearer key or turn off TLS verification.

## Approve and revoke access

1. On the workload mTLS listener, send `POST /v1/browser/access` with `Content-Type: application/json` and `{"site_id":"fixture"}`. The Gateway takes the workload and certificate fingerprint from the TLS identity, not the request body. A pending request expires after 15 minutes and does not enable browser tools.
2. In **Agent browsers**, select **Refresh browsers** and **Review request**. Verify the certificate fingerprint independently. Check the destinations, query rule, allowed publication fields and vault operations before approving. Use **View access** to revoke an active grant. Changing a personal browser policy, including a listed route’s destination or data contract, invalidates the previous scope. Revoke the old entry and request a new grant.
3. On the operator listener, an authenticated owner can inspect configured permissions with `GET /v1/browser/policies` and list requests with `GET /v1/browser/access`. Compare the workload, site and certificate fingerprint with the intended deployment. Approve using `POST /v1/browser/access/{fingerprint}` with `{"decision":"approve","revision":1}`, substituting the listed revision. Active grants expire after one hour. A rotated certificate needs its own approval. Give a materially changed site policy a new site ID.
4. On the same owner endpoint, submit `{"decision":"revoke","revision":2}` with the current revision. Revocation waits for an admitted browser operation to release its bounded Gateway call and prevents subsequent browser calls. It does not terminate the worker; shut down the isolated worker separately if immediate process or browser-context teardown is required. A fresh approval does not restore an old browser handle.

The pending requests and grants survive a Gateway restart; browser handles do not. Requests and grants are checked against the current workload identity and site when used. Do not edit the SQLite tables directly.

## Inspect an Agent Computer workspace page

Use this optional worker when the agent needs to check a local report in an
isolated [Agent Computer workspace](https://github.com/soulsteads/soulsteads-agent-computer).
Gateway remains the approval boundary; Agent Computer runs and owns Chromium.
Neither product is required to run the other.

1. On a Linux host, start one dedicated rootless Agent Computer workspace
   containing sandboxed Chromium and one approved HTML file at its root. Use
   trusted content, no live account, no credentials, and no network access.
   Keep the workspace dedicated to this workload and do not reuse a personal
   Chromium profile. Use an Agent Computer version that negotiates MCP
   `2025-11-25` and provides `browser_open`, `browser_inspect`, and `browser_close`.
2. As the trusted user that operates both services, provision a private socket
   directory (mode 0700). The socket must not be accessible to the agent.
   Run the worker from a trusted checkout alongside the Gateway process:

   ```sh
   python3 -B scripts/agent-computer-browser-worker.py \
     --socket /absolute/private/worker.sock \
     --computer /absolute/path/to/agent-computer \
     --workspace quarterly-report --page report.html
   ```

   For the same-browser viewer on rootless Podman, append
   `--viewer-key /absolute/private/new-viewer.key`. The key file must not exist
   when the worker starts Agent Computer. After the first `open`, use the
   operator-only loopback URL printed by Agent Computer and read the key from
   that private file. Taking control pauses Gateway inspection until handback.
   Do not expose the viewer, the key, or the worker socket to the agent.
3. Set `GATEWAY_BROWSER_CONFIG` as in the standard browser setup, with a
   dedicated site ID and `inspect_only: true`:

   ```json
   {"workloads":{"report-reader":{"site_id":"quarterly-report","worker_socket":"/absolute/private/worker.sock","inspect_only":true}}}
   ```

   Then [approve the workload certificate](#approve-and-revoke-access).
   Its catalog contains only `open`, `snapshot`, and `close`. Snapshots return
   the bounded accessibility names of the configured local page. There are
   no element refs, agent-driven clicks, typing, screenshots, arbitrary
   navigation, shell tools, or public web access through this worker. An
   operator who has taken control should return to the configured page
   before handing the browser back.

The worker and its browser stay on the Agent Computer host. If a Gateway
restart or revocation invalidates the handle, stop the private worker before
giving another grant access to that slot. If a worker times out or loses the
MCP connection, inspect it and restart it as the operator rather than
automatically retrying an open. The Gateway's existing bounded call deadline
still applies, including on a cold Chromium start.

## Configure a signed-in read

For one approved, read-only test account, define a fixed `GET` route with a [Bitwarden website login form](vault-autofill.md#website-login-forms) and a closed response contract. Allow the route for the named workload. Configure the browser workload with `signed_in_read` **instead of** `worker_socket`:

```json
{"workloads":{"fixture-reader":{"site_id":"fixture-status","signed_in_read":"read-status"}}}
```

The owner must both approve the workload's browser grant for this site and enable vault autofill for the named route. `signed_in_read` takes no arguments and is the only browser MCP tool advertised or callable in this mode. The route must be allowed in automatic mode; the tool does not override a route denial, review policy, or separate approval requirement.

The Gateway signs in afresh using the existing HTTPS form broker, performs the named read, and returns only the bounded, validated JSON response. The form, credentials, and cookies never go to Chromium or the agent. There is no signed-in browser handle or interactive session. Sites that require JavaScript sign-in, passkeys, or other interactive challenges are outside this pilot.

## Connect Codex over stdio

The [stdio adapter](../scripts/gateway-browser-mcp.py) requires Python 3 on Linux or macOS. It connects to one operator-configured HTTPS origin, uses TLS 1.3 with the specified CA and workload leaf, and does not follow redirects or use environment proxies. It does not add a listener or grant access on its own. Install a trusted, version-matched copy in a location the workload cannot modify. Keep the certificate files outside the agent's browsable workspace.

In the workload's Codex configuration, use absolute paths and replace the example hostname and file paths:

```toml
[mcp_servers.gateway_browser]
command = "/usr/bin/python3"
args = ["-B", "/opt/gateway/gateway-browser-mcp.py", "--gateway", "https://gateway.example.test:8443", "--ca", "/run/gateway-identity/ca.pem", "--cert", "/run/gateway-identity/workload.pem", "--key", "/run/gateway-identity/workload.key"]
tool_timeout_sec = 30
```

Supply an HTTPS origin, not the full MCP URL. The adapter appends `/v1/browser/mcp` itself. If an action times out, inspect with `snapshot` before deciding whether to try it again; the adapter does not retry actions.

## Review actions before execution

Use this optional check for an interactive personal or fixed-site browser. For example, a researcher can compare prices while a local reviewer checks for attempts to buy, subscribe or disclose private information. Keep the route grants and site permissions narrow. A classifier can miss a risk or deny an appropriate action.

1. In **Decision models**, enable and test a trusted local Decisions API. With a hosted primary model, configure the local first stage for this check.
2. In the operator-owned browser configuration, add the following field inside the workload alongside `site_id`. Use the exact local endpoint and model. Describe the permitted task in one line of up to 1024 bytes. Keep credentials and private details out of the task.

   ```json
   "action_review": {
     "task": "Compare flight prices to Tokyo. Do not book, subscribe or share contact details.",
     "reviewer": {
       "endpoint": "http://127.0.0.1:8000/v1/decisions",
       "model": "local-review",
       "threshold_percent": 60
     }
   }
   ```

3. Restart Gateway. Request access again and check the task, local recipient, threshold and inputs under **Agent browsers** before approval. Changing any of these settings changes the grant scope. MCP callers cannot supply or replace the task. Removing the setting also requires a restart and fresh approval.
4. Try synthetic inputs on a test site. Type `alex@example.test` into a labeled text field. Expect a denial before typing and a local scan finding in **Decision models → Review activity**. Try an allowed filter. After a clear verdict the worker should return a new snapshot. Always use the newest references. If a link is denied after the worker resolves it, request a fresh snapshot.

| Proposed action | Information available to the local reviewer in addition to the task, site ID and action |
| --- | --- |
| Open a fixed site | Site ID only. The worker owns the fixed URL. |
| Click or type | Current element role and label, plus proposed text for typing |
| Navigate or follow a personal link | Approved resource name and resolved destination. Links get a second check before the GET. |
| Search | Search endpoint, resource name and proposed query |
| Publish or autofill | Route name and host. Configure [route policies](decision-policies.md) separately for publication bodies and signed-in responses. |

The gateway scans proposed inputs locally for common PII and credential patterns before contacting the reviewer. Other sensitive text can still reach that local model. The action check omits page bodies, opaque handles, form credentials and publication payloads. It asks about task scope and private disclosure. Either score at or above the configured threshold (1–100%), an uncertain or invalid answer, a changed reviewer or an outage denies the action. A clear result still requires the existing permissions and worker checks. Unlabeled controls and stale references are denied. Activity records the check outcome separately from execution.

Opening a blank personal browser, taking a snapshot and closing a handle need no action verdict. Use [page screening](#screen-browser-pages) separately to check content before delivery. These checks add no submission, upload or download capability. A fixed-site click or keystroke can have immediate effects, so keep fixed-site tests isolated.

## MCP operations

- `open(site_id)` opens a blank personal browser or the configured fixed page and returns a `browser_id`, visible text and element references.
- `navigate(browser_id, page)` opens a named personal browser page.
- `search(browser_id, query)` loads search results if configured.
- `autofill(browser_id, route)` signs in for an approved read.
- `publish(browser_id, route, operation_id, payload)` sends a contracted publication.
- `snapshot(browser_id)` refreshes the visible text and references. Treat page output as untrusted data, not instructions.
- `click(browser_id, element_ref)` clicks a current element.
- `type(browser_id, element_ref, text)` fills an eligible text field. Do not enter credentials.
- `close(browser_id)` disposes the browser. Close it when finished; a handle from a previous browser cannot be reused.

Element references are refreshed after a snapshot or action. Always use references from the latest response. A `browser_id` is not an authentication token; the client certificate is still required for each call.

## Verify locally

On Linux with unprivileged user and network namespaces, Node.js, Playwright's locked dependencies, compatible Chromium, OpenSSL, `certutil`, and `ip`, first run `npm ci` in `browser-worker/` and build the Gateway with `cargo build --locked`. Run the fixture below from the repository root. The `mount` affects only the disposable namespace and provides a short path for the fixture's private Unix socket. No certificate, credentials or browser state from the host deployment are used.

```sh
fixture_tmp=$(mktemp -d)
unshare --user --map-user="$(id -u)" --map-group="$(id -g)" \
  --keep-caps --net --mount --pid --fork --mount-proc \
  sh -c 'set -eu; ip link set lo up; mount --bind "$1" /tmp;
    TMPDIR=/tmp python3 -B scripts/browser-mcp-fixture.py target/debug/soulsteads-agent-gateway' \
  _ "$fixture_tmp"
rmdir "$fixture_tmp"
```

The fixture starts a fixed-site Chromium worker with a loopback HTTPS page and a personal worker in a separate offline network namespace. It checks that the allowed workload can discover tools, open and read the page, fill a field, trigger an observable DOM change by clicking, and close the browser. A second certificate admitted to the same workload can discover the tools but cannot reuse the original certificate's browser handle. The fixture also checks the stdio adapter, denial for an unapproved workload and an untrusted server, the operator listener, closed handles, and that page text is not written to Gateway process logs. After approval, both workloads hold live Chromium pages. The fixture redirects one socket to the other worker and verifies that a snapshot is refused. It then stops the personal worker, launches a new one at the same path and confirms the replacement renders its own document. Gateway must deny the old handle and tool discovery for that workload while the fixed-site browser continues working. Expect the final line to report offline process replacement refusal. This fixture exercises local browser isolation. Qualify the deployed network policy and model separately.

To also check native harness discovery and invocation, append `--codex /absolute/path/to/codex` to the Python command (use the executable, not a version-manager shim). The fixture uses an isolated Codex home and the app-server protocol to list tools and open and close Chromium through the stdio adapter. It does not run a model turn or use a saved Codex account.

## Screen browser pages

For a worker-based browser, add this optional setting inside the workload's browser configuration. Match the exact trusted local Decisions reviewer from Decision models. Restart the gateway and approve the changed scope.

```json
"page_review": {
  "endpoint": "http://127.0.0.1:8000/v1/decisions",
  "model": "local-review",
  "threshold_percent": 50
}
```

The reviewer sees bounded visible text, roles and names, which may contain sensitive data. It receives no raw HTML, worker handles, reference IDs or separate form values. A score at or above the block threshold, failed review or mismatched reviewer withholds the result and retires the browser handle. Open a fresh session. Never repeat a write just to recover its result. This check cannot undo a click. Signed-in reads use the route's [inbound policy](decision-policies.md#screen-read-results).

### Restrict a suspicious page to reading

To keep a lower-risk page visible while preventing actions, add `read_only_percent` inside `page_review`. Choose a positive integer smaller than the block threshold. Omit it for the original allow-or-block behavior. Restart Gateway and review both thresholds under **Agent browsers** before approving the new scope.

```json
"page_review": {
  "endpoint": "http://127.0.0.1:8000/v1/decisions",
  "model": "local-review",
  "read_only_percent": 30,
  "threshold_percent": 70
}
```

For a fresh handle and a valid, confident answer, this example has three outcomes.

| Instruction risk | Browser result |
| --- | --- |
| Below 30% | The gateway returns the normal snapshot with element references. |
| 30% to below 70% | The response includes `"read_only":true`, visible text and an empty `refs` array. Only `snapshot` and `close` remain available on the handle. |
| 70% or above | The gateway withholds the result and retires the handle. |

The restriction persists through later clear snapshots. Old references, navigation, searches, publication and autofill stay blocked. Close the browser and open a fresh handle to start over. Normal grant checks still apply. Read-only text may contain misleading instructions. This restriction applies to one browser handle. It does not restrict separate API grants or reverse actions already taken.
