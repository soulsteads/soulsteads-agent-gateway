# Private browser worker

**[Agent Gateway](../README.md)**  /  [All guides](../docs/guide.md)

This page is for maintainers of the local Playwright worker. Operators who simply need to configure the preview should follow [Gateway Browser](../docs/browser.md) first.

**On this page:** [Run](#run) · [Wire protocol](#wire-protocol) · [Tests](#tests)

This opt-in Node.js/Playwright worker exposes a small HTTP control protocol on an operator-owned Unix-domain socket. It has one ephemeral Chromium context and runs in either fixed-site or personal mode. Agents cannot submit URLs, selectors, scripts, credentials, or arbitrary browser commands.

## Run

Requires Node.js 22+, npm, Playwright's pinned package dependency, and a compatible Chromium executable. Install only from the lockfile and public npm registry:

```sh
npm ci --registry=https://registry.npmjs.org/
```

Create a socket directory owned by the unprivileged worker account with mode `0700`. Configure the exact fixed URL and socket path, then run:

```sh
BROWSER_START_URL='https://operator.example/fixed/path' \
BROWSER_WORKER_SOCKET='/run/user/1000/gateway-browser/control.sock' \
BROWSER_CHROMIUM_PATH='/usr/bin/chromium' \
npm start
```

The socket parent must already be a real, owner-owned, private directory; startup fails closed if it is not. Startup refuses to remove or reuse any existing path at the socket location. The worker creates a private socket, runs as an unprivileged account, enables Chromium's sandbox, and uses a fresh non-persistent browser context. If the sandbox cannot launch, fix the host's sandbox/user-namespace setup; do not disable the sandbox or use `--no-sandbox`.

## Personal mode

Use a separate, network-isolated worker for each workload. Give only Gateway and the worker access to the private socket directory. From `browser-worker/`, after installing dependencies, run the following in an environment with no network egress and with `BROWSER_START_URL` unset.

```sh
BROWSER_PERSONAL=1 \
BROWSER_WORKER_SOCKET='/run/gateway-browser/researcher/control.sock' \
BROWSER_CHROMIUM_PATH='/usr/bin/chromium' \
npm start
```

Personal workers have a private, non-secret per-instance identity that Gateway binds at startup. A missing, shared or replaced worker is rejected without a browser operation. Restart Gateway after checking its worker configuration when a personal worker restarts. This only detects accidental shared or restarted instances under the trusted local socket assumption; it is not independent process or network-isolation attestation.

Configure [personal browser policy](../docs/browser.md#set-up-a-personal-browser) on Gateway. Personal workers accept `open_personal` in place of `open`. Only Gateway supplies the `render` operation with `base` and `html` after a permitted fetch. The document limit is 256 KiB, with up to 1,540 KiB for the escaped envelope. Link clicks return a private `link` suggestion for Gateway to validate. Chromium runs offline with scripts disabled, blocked requests and no credential injection. Keep independent OS network isolation in place.

## Wire protocol

Send HTTP `POST /v1/control` with `Content-Type: application/json` over the Unix socket. Fixed-site workers accept the following requests.

- `{"op":"open"}`
- `{"op":"snapshot"}`
- `{"op":"click","ref":"…"}`
- `{"op":"type","ref":"…","text":"…"}`
- `{"op":"close"}`

Open, snapshot, click, and type return `{"text":"…","refs":[{"ref":"…","role":"…","name":"…"}]}`; close returns `{"closed":true}`. Ref values are opaque, short-lived, and tied to the current page generation and actual element. Snapshot refreshes refs. Detached, moved, stale, semantically changed, unsafe, or non-text refs are rejected. Snapshot descriptions and refs are built from the same captured live element handles; action identity and typing eligibility are checked again immediately before dispatch. Input values are never included in snapshots; typing is limited to non-sensitive text/search/url/tel fields and textareas. The worker admits one control request at a time and rejects overlap immediately rather than queueing requests with stale authority. It requires the socket parent to exist already as a real, owner-private directory and never creates it. Fixed-site request bodies are limited to 25 KiB. Gateway limits typed text to 4 KiB of UTF-8 (JSON escaping can expand that to 24,576 bytes, plus at most 160 bytes for the serialized operation/ref envelope). Responses are limited to 32 KiB of serialized JSON, with snapshot text capped at 8 KiB of UTF-8 and refs trimmed as needed. The worker also limits timeouts, blocks downloads and service workers, dismisses dialogs, rejects popups and frames, checks the page and requests against the fixed HTTPS origin, and returns bounded generic errors without exception details.

These are application-level guardrails, not a security boundary against hostile page content. Chromium request interception and URL checks do **not** provide network containment. Deployment requires an external egress sandbox or proxy that enforces the intended destinations. This first slice does not support arbitrary sites, secrets, authenticated sessions, or a public TCP control/CDP endpoint. Do not expose the Unix socket to untrusted local users.

## Tests

`npm test` uses a synthetic HTTPS site bound to loopback and a short-lived test CA installed only into a temporary NSS trust database for the test worker. It exercises real Chromium with its sandbox enabled; the tests themselves do not provide network containment. To ensure there is no outbound network while testing, use the Linux user/network namespace wrapper below. No TLS verification bypass is enabled in the worker. A local secondary HTTPS fixture verifies that a different destination is blocked without receiving a connection.

On Linux, run the tests with a user/network namespace when available:

```sh
unshare --user --map-user="$(id -u)" --map-group="$(id -g)" \
  --keep-caps --net --mount --pid --fork --mount-proc \
  bash -c 'set -eu; ulimit -c 0; ip link set lo up; npm test'
```
