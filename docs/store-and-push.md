# Store, paid packages, push notifications & plugins

`sydia-server` 0.4 adds a complete paid-package pipeline and an in-house push
service that does not depend on Apple's developer programme or APNs. Everything
is opt-in through the `[commerce]` and `[[plugins]]` tables in
`sydia-server.toml`.

## Enabling commerce

```toml
[commerce]
enabled = true
currency = "USD"                          # ISO 4217, 3 uppercase letters
payment_provider = "webhook"              # "webhook" (generic HMAC adapter) or "stripe"
allow_simulated_payments = false          # never true on a public server

# Device binding (App-Store-style download authorization, safe defaults):
max_devices_per_account = 5               # 1..50
require_device_for_download = true        # X-Sydia-Device-Token required for paid downloads

# --- payment_provider = "webhook" (your own payment adapter) ---
payment_webhook_secret = "…"              # >= 32 chars, HMAC-SHA256 for the payment webhook
# payment_webhook_secret_file = "/etc/sydia/payment-webhook.secret"

# --- payment_provider = "stripe" (Stripe Checkout) ---
# stripe_secret_key_file = "/etc/sydia/stripe-secret-key"        # sk_live_… / sk_test_…
# stripe_webhook_secret_file = "/etc/sydia/stripe-webhook.secret" # whsec_…
# checkout_success_url = "https://sydia.dev/store?order={order_id}"
# checkout_cancel_url = "https://sydia.dev/store?cancel={order_id}"
# stripe_api_base = "https://api.stripe.com"                     # override for tests only
```

Secrets can be inline (`*_secret` / `stripe_secret_key`) or read from a file
(`*_secret_file`) so they do not have to live in the main config. Redirect
URLs must be HTTPS (plain HTTP only on loopback); `{order_id}` is replaced with
the order id when Stripe redirects the buyer back.

With `payment_provider = "webhook"`, `enabled = true` requires
`payment_webhook_secret` (or its `_file` variant) unless
`allow_simulated_payments = true`, which is meant for local development and
tests only (it exposes `POST /store/v1/orders/{id}/simulate-pay`). With
`payment_provider = "stripe"`, the Stripe secret key, Stripe webhook signing
secret and both redirect URLs are required.

State is stored under `<data_dir>/.sydia/commerce/`:

| File | Purpose |
| --- | --- |
| `state.json` (0600) | accounts (token + recovery key SHA-256 only), orders, entitlements, products, account-bound devices, push devices, push message ring buffer (last 500) |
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
   The store catalog (`/store/v1/products`) is the only public listing and
   carries latest package metadata (title, synopsis, version, architecture,
   section, size, installed size, sha256, depends).
3. **Licensed downloads require an entitlement and a bound device.** The only
   way to fetch a paid archive is
   `GET /store/v1/download/{repo}/{name}/{version}/{architecture}` with
   `Authorization: Bearer <account_token>`. Without a valid account token →
   `401`; without a matching entitlement → `403 entitlement_required`; without
   a device token bound to that account → `403 device_required` (when
   `require_device_for_download = true`, the default). With a wrong/revoked
   device token → `401`. `require_device_for_download = false` keeps the
   account-token-only behaviour for older clients.
4. **Accounts with single-use recovery.** `POST /store/v1/accounts` creates an
   anonymous account and returns `account_id`, `account_token` (64 hex chars)
   and `recovery_key` (`rec_…`) **once**. Only SHA-256 digests of the token and
   recovery key are stored; comparisons are constant-time. Losing both the
   token and the recovery key means losing access to purchases — store them in
   the Keychain.
5. **Account recovery / restore on a new device.**
   `POST /store/v1/accounts/recover` with `{"recovery_key":"rec_…"}` rotates
   the account token and issues a new recovery key (single use: replaying the
   old key fails with `401`). Devices previously bound to the account remain
   bound.
6. **Device binding and limits.** `POST /store/v1/me/devices` (account token)
   with `{"id":"<stable client device id>","name":"iPhone"}` binds a device and
   returns `device_id` + `device_token` **once** (`201`). Re-binding the same
   `id` rotates its token without consuming another slot; a new device beyond
   `max_devices_per_account` fails with `409 device_limit_reached`.
   `GET /store/v1/me/devices` lists metadata only (no digests);
   `DELETE /store/v1/me/devices/{device_id}` revokes a device and frees its
   slot. Devices enable revocable authorization and raise the bar against
   casual token sharing (a distributed `.deb` is still a plain archive once
   downloaded, as with any jailbreak package).
7. **Orders.** `POST /store/v1/orders` (account token) creates a pending order
   for a product with the server-side price. One entitlement per
   account/repo/product; a second order after purchase answers
   `409 already_owned`.
8. **Payment provider.** Either Stripe Checkout (below) or your own adapter
   that calls the HMAC-authenticated generic webhook. Both require the exact
   amount, are idempotent on replay, issue the entitlement + signed receipt and
   emit plugin webhooks only on the pending → paid transition.
9. **Signed receipts.** Each entitlement carries
   `receipt = {"payload": {v, account_id, repo, product, order_id, issued_at}, "signature": "<base64 Ed25519>"}`.
   Signature is over `serde_json::to_vec(&payload)` (compact JSON, field order
   as shown). The public key is at `GET /store/v1/meta` →
   `receipt_public_key` (base64 raw 32-byte Ed25519 key). Clients can verify a
   receipt offline; tampering with the payload or signature fails verification.
10. **Restore.** `GET /store/v1/me/entitlements` returns every entitlement for
    the account (the SDK's "restore purchases" is simply this call with the
    stored account token).

## Payment providers

### Stripe Checkout (`payment_provider = "stripe"`)

1. `POST /store/v1/orders` creates the pending order and the server calls
   `POST https://api.stripe.com/v1/checkout/sessions` (form-encoded,
   `Idempotency-Key: <order_id>`) with the order id as `client_reference_id`
   and metadata, the exact server price as `unit_amount`/`currency` and
   `success_url`/`cancel_url` from config. The response order includes
   `checkout_url` (the hosted Stripe Checkout page, `https://checkout.stripe.com/…`)
   and `payment_provider: "stripe"`. If Stripe rejects the request the server
   answers `502 payment_provider_error` and discards the pending order, so no
   dead order is left behind.
2. Configure Stripe to send webhooks to
   `POST https://<your-server>/store/v1/webhooks/stripe` with at least
   `checkout.session.completed` and `checkout.session.async_payment_succeeded`.
3. The server verifies `Stripe-Signature` (`t=<unix>,v1=<hex>[,v1=…]`, HMAC-SHA256
   over `"{t}.{raw_body}"` with `stripe_webhook_secret`, 300 s timestamp
   tolerance, constant-time compare), ignores unpaid sessions and unrelated
   event types, rejects wrong currency (`422 currency_mismatch`) and wrong
   amount (`422 amount_mismatch`), and marks the order paid with
   `provider_txn_id` = payment intent (or session) id. Replays are idempotent;
   unknown orders are acknowledged with `{"received":true,"ignored":true}` so
   Stripe does not retry forever. Malformed events → `400`; bad signature → `401
   invalid_signature`; no Stripe configured → `503 stripe_unconfigured`.

### Generic adapter webhook (`payment_provider = "webhook"`)

A payment provider adapter (any service that can send an HTTP request and
holds the webhook secret) calls `POST /store/v1/webhooks/payments`:

```http
POST /store/v1/webhooks/payments
Content-Type: application/json
X-Sydia-Signature: sha256=<hex(HMAC-SHA256(payment_webhook_secret, raw_body))>

{"order_id":"ord_…","provider_txn_id":"txn_…","amount_cents":299}
```

The signature is checked in constant time and `amount_cents` must equal the
order amount.

### Development payments

With `allow_simulated_payments = true`, `POST /store/v1/orders/{id}/simulate-pay`
(account token) marks the caller's own order paid, issues the entitlement and
returns `{"order": …, "entitlement": …}`. With the flag off it answers
`403 forbidden`. Never enable it on a public server.

## Store API (`/store/v1`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/meta` | none | `{enabled, currency, receipt_public_key, simulated_payments, webhook_configured, payment_provider, checkout_configured, device_binding_required, max_devices_per_account}` |
| `GET` | `/products` | none | Public paid catalog across all repos (enriched with package metadata) |
| `GET` | `/repos/{repo}/products` | none | Public paid catalog for one repo (same fields) |
| `POST` | `/accounts` | none | Create account → `201 {account_id, account_token, recovery_key}` |
| `POST` | `/accounts/recover` | recovery key | `{recovery_key}` → new `{account_id, account_token, recovery_key}`; invalidates the old token/key |
| `GET` | `/me/entitlements` | account | Owned packages with signed receipts |
| `GET` | `/me/devices` | account | Bound devices + `max_devices` (metadata only) |
| `POST` | `/me/devices` | account | `{id, name?}` → `201 {device_id, device_token, name}`; `409 device_limit_reached` at the limit |
| `DELETE` | `/me/devices/{device_id}` | account | Revoke a bound device |
| `POST` | `/orders` | account | `{repo, product}` → `201 {order}` (includes `checkout_url` in Stripe mode) |
| `GET` | `/orders/{id}` | account | Order status |
| `POST` | `/orders/{id}/simulate-pay` | account | Dev only (`allow_simulated_payments`) |
| `POST` | `/webhooks/payments` | HMAC header | Generic payment provider callback |
| `POST` | `/webhooks/stripe` | `Stripe-Signature` | Stripe webhook callback |
| `GET` | `/download/{repo}/{name}/{version}/{architecture}` | account + device | Licensed `.deb` download (`X-Sydia-Device-Token` when device binding is required) |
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

The [`sydia-sdk`](https://github.com/stev3fvcks/sydia-sdk) 0.2 repository
(Objective-C core for iOS 12+ + Swift overlay) implements accounts, recovery,
device binding, paid catalog, orders with `checkoutURL`, offline Ed25519
receipt verification, licensed downloads, restore and push registration /
polling on top of these endpoints. The Sydia app 0.3 integrates the SDK with a
Store tab, checkout sheet, Store Account sheet (recovery key + bound devices)
and local notifications for the in-house push service.
