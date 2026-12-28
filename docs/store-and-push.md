# Store, paid packages, push notifications & plugins

`sydia-server` 0.3 adds a complete paid-package pipeline and an in-house push
service that does not depend on Apple's developer programme or APNs. Everything
is opt-in through the `[commerce]` and `[[plugins]]` tables in
`sydia-server.toml`.

## Enabling commerce

```toml
[commerce]
enabled = true
currency = "USD"                          # ISO 4217, 3 uppercase letters
payment_webhook_secret = "…"              # >= 32 chars, HMAC-SHA256 for the payment webhook
# payment_webhook_secret_file = "/etc/sydia/payment-webhook.secret"
allow_simulated_payments = false          # never true on a public server
```

`enabled = true` requires `payment_webhook_secret` (or its `_file` variant)
unless `allow_simulated_payments = true`, which is meant for local development
and tests only (it exposes `POST /store/v1/orders/{id}/simulate-pay`).

State is stored under `<data_dir>/.sydia/commerce/`:

| File | Purpose |
| --- | --- |
| `state.json` (0600) | accounts (token SHA-256 only), orders, entitlements, products, push devices, push message ring buffer (last 500) |
| `receipt.key` (0600) | Ed25519 signing key for entitlement receipts (generated on first start; back it up) |

## Anti-theft model

1. **Server-side pricing only.** Prices live in the commerce state, set by the
   admin (`PUT /api/v1/repos/{repo}/store/products/{name}` with
   `{"price_cents": 299}`). A `.deb` control file can never set a price.
2. **Paid packages leave the public repo.** Setting a price writes
   `<repo>/.sydia/paid.json` and rebuilds indexes: the package is removed from
   `Packages`, `Packages.gz`, `Packages.xz` (both `/…` and named paths), and
   public requests for its `pool/…deb` (on the repo root or `/{repo}/…`) answer
   `404 not_found`. Removing the price restores the package to the public repo.
3. **Licensed downloads require an entitlement.** The only way to fetch a paid
   archive is `GET /store/v1/download/{repo}/{name}/{version}/{architecture}`
   with `Authorization: Bearer <account_token>`. Without a valid token → `401`;
   without a matching entitlement → `403 entitlement_required`.
4. **Accounts.** `POST /store/v1/accounts` creates an anonymous account and
   returns `account_id` + `account_token` (64 hex chars) **once**. Only the
   SHA-256 digest of tokens is stored; comparison is constant-time. Losing the
   token means losing access to purchases — store it in the Keychain.
5. **Orders.** `POST /store/v1/orders` (account token) creates a pending order
   for a product with the server-side price. One entitlement per
   account/repo/product; a second order after purchase answers
   `409 already_owned`.
6. **Payment webhook.** A payment provider adapter (Stripe/PayPal/… – anything
   that can send an HTTP request) calls `POST /store/v1/webhooks/payments`:

   ```http
   POST /store/v1/webhooks/payments
   Content-Type: application/json
   X-Sydia-Signature: sha256=<hex(HMAC-SHA256(payment_webhook_secret, raw_body))>

   {"order_id":"ord_…","provider_txn_id":"txn_…","amount_cents":299}
   ```

   The server checks the signature in constant time, requires `amount_cents`
   to equal the order amount (`422 amount_mismatch` otherwise) and marks the
   order paid idempotently (replays return the same entitlement). Marking paid
   issues the entitlement and receipt and emits plugin events.
7. **Signed receipts.** Each entitlement carries
   `receipt = {"payload": {v, account_id, repo, product, order_id, issued_at}, "signature": "<base64 Ed25519>"}`.
   Signature is over `serde_json::to_vec(&payload)` (compact JSON, field order
   as shown). The public key is at `GET /store/v1/meta` →
   `receipt_public_key` (base64 raw 32-byte Ed25519 key). Clients can verify a
   receipt offline; tampering with the payload or signature fails verification.
8. **Restore.** `GET /store/v1/me/entitlements` returns every entitlement for
   the account (the SDK's "restore purchases" is simply this call with the
   stored account token).

### Development payments

With `allow_simulated_payments = true`, `POST /store/v1/orders/{id}/simulate-pay`
(account token) marks the caller's own order paid and returns
`{"order": …, "entitlement": …}`. With the flag off it answers
`403 forbidden`.

## Store API (`/store/v1`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/meta` | none | `{enabled, currency, receipt_public_key, simulated_payments, webhook_configured}` |
| `GET` | `/repos/{repo}/products` | none | Public catalog of paid products |
| `POST` | `/accounts` | none | Create account → `201 {account_id, account_token}` |
| `GET` | `/me/entitlements` | account | Owned packages with signed receipts |
| `POST` | `/orders` | account | `{repo, product}` → `201 {order}` |
| `GET` | `/orders/{id}` | account | Order status |
| `POST` | `/orders/{id}/simulate-pay` | account | Dev only (flag) |
| `POST` | `/webhooks/payments` | HMAC | Payment provider callback |
| `GET` | `/download/{repo}/{name}/{version}/{architecture}` | account | Licensed `.deb` download |
| `POST` | `/push/devices` | none | Register device (optional `name`, `topics`) → `201 {device_id, push_token, topics}` |
| `PUT` | `/push/devices/topics` | device | Replace topic subscriptions |
| `DELETE` | `/push/devices` | device | Unregister |
| `GET` | `/push/messages?after=<seq>&wait=<0..20>` | device | Poll / long-poll queued notifications |
| `POST` | `/plugins/{name}/push` | plugin token | External backend push API |

Admin endpoints (admin bearer token, under `/api/v1`):

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/repos/{repo}/store/products` | List products |
| `PUT` | `/repos/{repo}/store/products/{name}` | `{"price_cents": N}` → mark paid / update price, rebuild indexes |
| `DELETE` | `/repos/{repo}/store/products/{name}` | Remove price, rebuild indexes |
| `GET` | `/repos/{repo}/store/orders` | All orders for the repo |
| `POST` | `/repos/{repo}/push/notifications` | `{topic?, title, body, data?}` → queue push |

The repository website shows paid packages with a price badge, hides
install/download links for them and never prints the pool path.

## Push service

No APNs, no Apple services: devices hold a `push_token` and poll
`GET /store/v1/push/messages`. `wait` (seconds, clamped to 20) turns the request
into a long poll that returns as soon as a matching message is queued.

- Topics are strings `[A-Za-z0-9][A-Za-z0-9._-]*` (max 128). Devices subscribe
  to topics; the special subscription `*` receives every message. Messages
  with no `topic` (or `topic: "*"`) are broadcasts.
- `send_push` validates title (≤ 120 chars), body (≤ 1000 chars) and optional
  JSON-object `data` (≤ 4096 bytes serialized), rejects control characters
  other than newline/tab, assigns a monotonically increasing `seq` and keeps
  the last 500 messages. Clients track the highest `seq` they processed and
  pass it as `after`.
- The official repository runs a managed push relay per package via plugins.

## Plugins

```toml
[[plugins]]
name = "welcome-push"                     # ^[a-z0-9][a-z0-9-]{0,31}$
repo = "main"
url = "https://backend.example/hooks/sydia"   # optional; https:// (http:// only on loopback)
secret = "…"                              # >= 16 chars, HMAC-SHA256 for outbound webhooks
events = ["order.paid", "entitlement.granted"]  # default: both
push_token = "…"                          # optional, >= 24 chars; inbound push API
topics = ["dev.sydia.welcome", "alerts.*"]      # allowed inbound topics (`*` = any, `suffix.*` prefix)
```

**Outbound webhooks.** For each matching plugin the server POSTs JSON to
`url` (redirects are not followed; up to 3 attempts with 0.3 s / 1.5 s backoff;
failures are logged and never fail the commerce request):

```
X-Sydia-Event: order.paid | entitlement.granted
X-Sydia-Plugin: <name>
X-Sydia-Signature: sha256=<hex(HMAC-SHA256(secret, raw_body))>
```

```json
{"order": {"id": "ord_…", "account_id": "acc_…", "repo": "main", "product": "paidapp",
  "amount_cents": 299, "currency": "USD", "status": "paid", "provider_txn_id": "txn_…",
  "simulated": false, "created_at": "…", "paid_at": "…"},
 "event": "order.paid", "repo": "main", "delivered_at": "…"}
```

`entitlement.granted` carries the entitlement including the signed receipt.
Package owners can host their backend anywhere: the backend receives the event,
verifies `X-Sydia-Signature`, grants its own service access and can send push
notifications through the inbound API.

**Inbound push API.** A plugin with `push_token` and `topics` can call:

```sh
curl -X POST http://127.0.0.1:8787/store/v1/plugins/welcome-push/push \
  -H "Authorization: Bearer $PLUGIN_PUSH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"topic":"dev.sydia.welcome","title":"Update","body":"Version 1.0.1 is out"}'
```

The token is compared in constant time; the topic must match the plugin's
allow-list (`"*"` allows broadcasting, `prefix.*` allows `prefix` and
`prefix.<anything>`). Responses: `201 {"message": {…}}`, `401 unauthorized`,
`403 topic_not_allowed`, `400 invalid_request`. The official server configures
`welcome-push` with topic `dev.sydia.welcome` and no outbound URL (inbound
only).

## Client SDKs

The `sydia-sdk` repository (Objective-C core for old iOS + Swift wrapper)
implements account storage, store purchasing, receipt verification, restore
and push registration/polling on top of these endpoints. Sydia itself is being
wired to the store in the app layer.
