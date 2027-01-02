# Give an agent web search and extraction

Use one named route per provider and operation. The workload gets a scoped
gateway key. Provider keys stay on the gateway. No route is enabled by default.

## Try SearXNG

Enable JSON alongside HTML in your SearXNG `settings.yml` and restart it.

```yaml
search:
  formats: [html, json]
```

For an instance listening on the gateway host, merge this example into the
[gateway configuration](gateway-reference.md). Restart the gateway and issue a
workload key for `researcher` with the `search` scope.

```json
{
  "routes": {
    "search": {
      "method": "POST",
      "url": "http://127.0.0.1:18888/search",
      "web": {"provider": "searxng", "operation": "search"},
      "screening": {"pii": "block"},
      "approval": "off"
    }
  },
  "agents": {"researcher": ["search"]}
}
```

With the [generated client](gateway-reference.md) and `GATEWAY_WORKLOAD_KEY`
set, call `POST /v1/proxy/search`.

```sh
printf '%s' '{"query":"Rust programming language","limit":2}' |
  python3 soulsteads-client.py search --json-stdin
```

Expect a JSON `results` array with `title`, `url` and `snippet` per hit. Queries
take 1–256 characters without control characters. The optional `limit` is 1–10
and defaults to 5. It caps returned hits. Providers may retrieve more.
Links and text are untrusted data. Gateway does not open result links.

## Choose a provider

Use the full endpoint in the route's `url`. For authenticated routes, set
`credential` to a named [provider credential](provider-custody.md) bound to
the exact HTTPS origin. Use managed custody in production. All workload requests use POST,
including providers that take GET upstream.

| web.provider | Search endpoint | Extraction endpoint | Credential injection |
|---|---|---|---|
| `searxng` | Self-hosted `/search` | — | None |
| `brave` | https://api.search.brave.com/res/v1/web/search | — | `api_key` with `x-subscription-token` |
| `tavily` | https://api.tavily.com/search | https://api.tavily.com/extract | `bearer` |
| `firecrawl` | https://api.firecrawl.dev/v2/search | https://api.firecrawl.dev/v2/scrape | `bearer` |
| `firecrawl_self_hosted` | Self-hosted `/v2/search` | Self-hosted `/v2/scrape` | Optional `bearer` |
| `exa` | https://api.exa.ai/search | https://api.exa.ai/contents | `api_key` with `x-api-key` |
| `parallel` | https://api.parallel.ai/v1/search | https://api.parallel.ai/v1/extract | `api_key` with `x-api-key` |
| `duckduckgo` | https://html.duckduckgo.com/html/ | — | None |

Use a trusted HTTPS DNS endpoint for private deployments. Only the self-hosted
routes also accept HTTP on 127.0.0.1, which requires no global domain allowlist.
A credentialed self-hosted Firecrawl instance requires an HTTPS DNS name on port 443. DuckDuckGo uses its keyless HTML interface. Challenges and
unrecognized pages fail closed. The gateway never switches providers silently.

## Extract a page

For a local trial, set `GATEWAY_UPSTREAM_TAVILY_KEY` on the gateway and merge
these entries into your configuration. Grant `article` to the agent and key.
For production replace the example bearer configuration with a managed
credential injecting a bearer token.

```json
{
  "credentials": {
    "tavily": {
      "host": "api.tavily.com",
      "auth": {"kind": "bearer", "token_env": "GATEWAY_UPSTREAM_TAVILY_KEY"}
    }
  },
  "routes": {
    "article": {
      "method": "POST",
      "url": "https://api.tavily.com/extract",
      "credential": "tavily",
      "web": {
        "provider": "tavily",
        "operation": "extract",
        "allowed_hosts": ["example.com"]
      },
      "screening": {"pii": "block"},
      "approval": "required"
    }
  }
}
```

Send `{"url":"https://example.com/"}` to `POST /v1/proxy/article`.
Complete the [approval flow](gateway-reference.md) and retry the exact request
with its approval ID. Web operations are reads and reject operation IDs.
Expect `url`, `title`, `content` and `truncated`. Content is capped at 10,000
UTF-8 bytes. Parallel may supply excerpts when full content is unavailable.

The initial page must be HTTPS on port 443 with an exact allowed DNS host,
no credentials, query or fragment. Domain rules apply to the provider and
the requested page. Gateway refuses redirects from provider endpoints.
The provider controls its own DNS, redirects and page fetches. Enforce any
additional egress restrictions at that service.

## Review data disclosure

The selected provider receives the query or URL. SearXNG can forward queries
to upstream engines. Search terms can appear in provider logs. Use approvals
and [decision policies](decision-policies.md) before disclosure and review
projected results on the inbound path. Local PII detection is a safeguard
with limited coverage. These routes supply their own input and output contracts.

A 502 can indicate an upstream failure, disabled SearXNG JSON, a challenge,
an invalid response, a body over 2 MiB or projected JSON over 16 KiB.
Raw provider error bodies are withheld.
