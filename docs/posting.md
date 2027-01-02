# Control where agents can publish

Give a workload a named action for a single destination. The agent submits one text field. Gateway constructs the provider request, holds the credential and returns only `{"posted":true}` on a recognized success. Use separate routes for different projects, accounts, audiences and channels. Restrict workload network access to Gateway and remove alternative write routes for those destinations.

## Set up a route

1. Start with the [example policy](../examples/controlled-actions.json). Copy only the routes, credentials, grants and modes you intend to use into your Gateway configuration. Replace sample identifiers with dedicated test accounts. Keep the service credentials out of the agent environment.
2. Configure a dedicated bearer credential for each route. Jira Cloud also accepts a named Basic credential with the account email and API token. The example uses environment references for local testing. For production use [managed credential custody](provider-custody.md) or [Bitwarden](bitwarden-plugin.md). A compatible OAuth bearer provider can also be bound to the exact posting origin. Existing [read connections](connected-accounts.md) never gain write permissions.
3. Restart Gateway. In the console check the workload's effective access, then issue a short-lived key limited to the selected routes. A key for the example `builder` cannot post to the public feeds or request a purchase. Managed installations use [Agent Manager sign-in](manager-sign-in.md). Standalone installations use their [Gateway operators](operator-console.md).
4. Use the [generated client](gateway-reference.md#generate-a-scoped-agent-client) with the workload key. Request a review in a test project.

```sh
printf '%s' '{"text":"Ready for review."}' |
  python3 soulsteads-client.py github --json-stdin
```

The sample returns an approval ID and exits with status 2. Inspect the destination and complete message under **Approvals**. Reject the request to cancel it. To publish to the test project after approval, repeat the same command with `--approval "$APPROVAL_ID"`. Keep the same key and byte-for-byte input. When using the operator database, pass one stable `--operation-id` on both calls to track a logical mutation. Production requires it for automatic mutations.

## Decide when a message needs review

| Setting | Effect |
| --- | --- |
| Agent omitted from the route grant, or mode `deny` | No access |
| Default POST mode or mode `approval` | Review every permitted message |
| Route `"approval":"required"` | Prevent automatic mode for all agents |
| Mode `auto` and a nonempty `auto_texts` list | Publish an exact match without a vote. Other permitted messages require approval |
| `listed_only: true` | Reject all unlisted messages, even when a reviewer is available |
| `deny_patterns` | Reject matching text before it reaches the queue |
| [Consequential controls](operator-console.md) | Require two distinct operators and enforce operation and account quotas |

Prefer per-agent modes. Route-wide `"approval":"off"` requires preapproved text and uses the same exact-match rule. No template substitution, case folding or whitespace trimming applies to that list. The example permits `Build complete.` automatically on GitHub, queues edited variants and blocks the word `confidential`. Slack permits only the two listed messages.

Set `max_chars` from 1 through the plugin ceiling below. Gateway counts Unicode scalar values and rejects blank messages, most control characters, directional overrides and unexpected fields. Provider length and formatting rules still apply. Up to 64 exact messages and 16 case-insensitive Rust regular expressions of at most 256 bytes each are supported. A conflicting preapproval fails policy loading. Pattern matching cannot detect every spelling or disguised phrase. Use listed-only mode for tightly constrained announcements. Consider provider-specific effects such as mentions, link previews and Markdown.

## Select a posting plugin

All endpoints use HTTPS POST. The [example](../examples/controlled-actions.json) shows the exact paths and required plugin fields. The route owns its request and response contracts. Do not add a generic adapter, `data_policy`, or provider idempotency setting. Domain rules, request rules, model vetoes, [policy plugins](plugins.md) and limits still apply.

| Plugin | Fixed operation | Ceiling |
| --- | --- | ---: |
| `facebook_page` | Publish a message on one numeric Page's Graph v25.0 feed using its Page token | 4096 |
| `instagram_photo` | Create and publish one photo on one Instagram professional account via Instagram Login v25.0. The agent supplies the caption | 2200 |
| `linkedin_post` | Public member post. Configure the person URN and a supported six-digit LinkedIn API version | 3000 |
| `x_post` | Create a post for the X user represented by a write-enabled user token | 280 |
| `jira_comment` | Add a plain text document comment to one Jira Cloud issue | 4096 |
| `github_comment` | Comment on one GitHub issue or pull request | 4096 |
| `slack_message` | Send a message to one channel or private group with Markdown and unfurls disabled | 4000 |
| `mastodon_status` | Publish on mastodon.social with fixed `public`, `unlisted` or `private` visibility | 500 |

Use a trusted, immutable, publicly retrievable JPEG URL for Instagram. The provider fetches the hosted file. Approval covers the URL and caption, so replacing the file at that URL could change the image. Gateway checks both `/media` and `/media_publish` against request rules and rechecks authority before publishing the returned container ID. It attempts publication once. If processing is incomplete or delivery is uncertain, inspect the provider before taking further action.

Use designated provider test assets to verify account ownership, audience, consent, API versions, rendering and revocation before deployment. The repository tests use local HTTPS fixtures. A provider error, timeout or failed response check can leave the external result uncertain. Check [operation receipts](gateway-reference.md#mutation-receipts) and the provider record before retrying.
