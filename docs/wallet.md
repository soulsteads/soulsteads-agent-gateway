# Approve a purchase with Stripe Checkout

A workload can request a quantity of a configured item. An operator reviews the merchant and exact total. Approval allows Gateway to create one hosted Stripe Checkout session. An owner then chooses whether to pay on Stripe. The agent has no card, stored balance, payment link or ability to submit payment.

## Configure a test merchant

1. Use a Stripe Connect platform with permission to create a direct Checkout session on the merchant's connected account. Start in Stripe test mode. Agree on pricing and fulfillment with the merchant. This integration creates an inline one-time line item for a participating merchant. It cannot order from arbitrary online stores or arrange shipping.
2. Set up the [operator database](operator-console.md) with `GATEWAY_OPERATOR_DB` and an owner. Run one Gateway per database. [Managed sign-in](manager-sign-in.md) and standalone operator accounts use the same roles. Keep the platform credential in Gateway. Use restricted permissions and [managed custody](provider-custody.md) in production.
3. Copy the `supplies` route and `purchaser` grant from the [example](../examples/controlled-actions.json). Replace the merchant account and HTTPS return pages. The local example expects a test key in `GATEWAY_UPSTREAM_STRIPE`. For production, replace `bearer_env` with a named managed bearer credential scoped to `api.stripe.com`. Never grant raw Stripe API access or direct network access to the workload.
4. Set the item, integer unit price, maximum quantity and daily limit. This example allows up to two USD 12.50 notebooks per request and USD 25.00 per UTC day. Restart Gateway and issue a key limited to `supplies`.

```json
{
  "merchant": "acct_Example123",
  "item": "Notebook",
  "currency": "usd",
  "unit_amount": 1250,
  "max_quantity": 2,
  "daily_limit": 2500,
  "success_url": "https://shop.example.com/thanks",
  "cancel_url": "https://shop.example.com/cancel"
}
```

All amounts are minor units. Supported currencies are `usd`, `eur`, `gbp`, `aud` and `cad`. Set a maximum quantity of 1–100 and a positive unit amount. The largest order must fit the daily limit, capped at 99,999,999 minor units. Provider minimums also apply. All routes for a merchant and currency share one limit in the same database. Add `consequential` controls to require two distinct reviewers. Automatic mode is unavailable.

## Review a test order

Use the [generated client](gateway-reference.md#generate-a-scoped-agent-client). Generate one operation ID per logical order and keep it throughout the review. The HTTP equivalent is a `Gateway-Operation-ID` header containing 16–64 letters, digits, underscores or hyphens.

```sh
ORDER_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
printf '%s' '{"quantity":2}' |
  python3 soulsteads-client.py supplies --json-stdin --operation-id "$ORDER_ID"
```

1. Expect HTTP 428 with an approval ID. The client exits with status 2. No Stripe request has been sent. Open **Approvals** to check the workload, order ID, item, merchant, currency, quantity, price and total. Reject any incorrect order.
2. After approval, use the original key, operation ID and identical input. Set `APPROVAL_ID` to the returned ID.

```sh
printf '%s' '{"quantity":2}' |
  python3 soulsteads-client.py supplies --json-stdin --operation-id "$ORDER_ID" --approval "$APPROVAL_ID"
```

3. The agent should receive `{"checkout_created":true}`. A successful receipt records session creation only. In **Operation receipts**, select **Successful operations** and **Review checkout** as an owner. Check the summary and choose **Complete payment on Stripe** only if the order is correct. Verify the merchant and total again on Stripe. Use Stripe's test environment for qualification.
4. Verify payment in Stripe before fulfilling an order. Gateway does not process payment webhooks, refunds or fulfillment. A browser returning to the success page is insufficient evidence of payment.

## Understand limits and recovery

Gateway reserves the full amount in the same transaction as the mutation receipt, before contacting Stripe. The budget measures attempted checkout value by UTC creation day. Unpaid, expired, failed and uncertain sessions retain their reservation. This prevents an ambiguous result from freeing the same budget twice. A 429 can indicate a budget or workload limit. Inspect the receipt before any new attempt. A replay of an admitted operation returns HTTP 409 and cannot dispatch a second time.

Gateway requests a 35-minute session and checks the Stripe host, session, amount, currency, reference and expiration before exposing a link. Only an owner can retrieve it from the administration listener at `GET /v1/operations/{agent}/{id}/checkout`. Treat the URL as sensitive. It is kept in process memory, with a maximum of 1,024 active links. A restart discards links while preserving reservations and receipts. Suspending a workload blocks new retrieval. Previously opened or shared links can remain payable until Stripe expires the session. Use Stripe to expire an unwanted session and reconcile uncertain results before requesting a replacement.
