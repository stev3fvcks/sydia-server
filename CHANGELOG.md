# Changelog

All notable changes to `sydia-server` are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-29

### Added

- **Stripe Checkout payment provider** (`commerce.payment_provider = "stripe"`):
  order creation calls the Stripe API with the order id as `Idempotency-Key`
  and returns `checkout_url`; `POST /store/v1/webhooks/stripe` verifies the
  timestamped `Stripe-Signature` (300 s tolerance), ignores unpaid/unrelated
  events, rejects amount/currency mismatches and completes orders
  idempotently. Failed session creation returns `502 payment_provider_error`
  and discards the pending order. Secrets and redirect URLs are validated at
  startup; `stripe_api_base` is overridable for tests.
- **Account recovery**: `POST /store/v1/accounts` now also returns a single-use
  `recovery_key`; `POST /store/v1/accounts/recover` rotates the account token
  and recovery key (old key/token invalidated).
- **Account-bound devices** (default on): `POST/GET /store/v1/me/devices`,
  `DELETE /store/v1/me/devices/{device_id}`; config
  `max_devices_per_account` (default 5) and `require_device_for_download`
  (default true). Licensed downloads require `X-Sydia-Device-Token` belonging
  to the account (`403 device_required` / `401`); re-binding the same device id
  rotates its token without using another slot. Revoking a device frees a slot.
- **All-repo paid catalog** `GET /store/v1/products`; product responses for
  both `/products` and `/repos/{repo}/products` are enriched with latest
  package metadata (`title`, `synopsis`, `version`, `architecture`, `section`,
  `size_bytes`, `installed_size_kib`, `sha256`, `depends`).
- `/store/v1/meta` now reports `payment_provider`, `checkout_configured`,
  `device_binding_required` and `max_devices_per_account`.

### Changed

- Orders carry `checkout_url` and `payment_provider` in Stripe mode; provider
  session ids are stored internally and never serialized.
- Plugin events (`order.paid`, `entitlement.granted`) are emitted only on the
  pending → paid transition, so replayed payment webhooks do not duplicate
  events.
- New `src/stripe.rs` module (Checkout session creation, signature verification,
  event parsing) with unit tests; `tests/commerce.rs` now has 9 end-to-end
  commerce/push/plugin tests including the full Stripe checkout + webhook flow,
  account recovery, device limits and config validation.
- Docs (`docs/store-and-push.md`, README, SECURITY, example config) updated for
  the payment providers, recovery and device-binding model.

## [Unreleased]

## [0.3.0] - 2026-12-29

### Added

- **Paid packages / store** (`[commerce]`, opt-in): server-side product pricing
  (`PUT/DELETE /api/v1/repos/{repo}/store/products/{name}`, admin product and
  order listing), anonymous accounts (`POST /store/v1/accounts`), orders,
  HMAC-SHA256 payment webhooks (`POST /store/v1/webhooks/payments`, exact
  amount check, idempotent), entitlements with Ed25519-signed receipts
  (`GET /store/v1/me/entitlements`, public key in `/store/v1/meta`), and
  entitlement-gated downloads (`GET /store/v1/download/...`). Development-only
  `simulate-pay` behind `allow_simulated_payments`.
- **Anti-theft**: paid package names are excluded from all public `Packages*`
  indexes and their pool files return 404 on the public routes; unpricing
  restores them. Paid packages show a price badge on the website and hide
  install/download links and pool paths.
- **In-house push service** (no APNs): device registration with tokens and
  topic subscriptions, topic updates, unregister, poll/long-poll message
  retrieval (`GET /store/v1/push/messages?after=&wait=`), admin broadcast and
  targeted push (`POST /api/v1/repos/{repo}/push/notifications`), validated
  content and a 500-message ring buffer.
- **Plugins** (`[[plugins]]`): HMAC-signed webhooks (`order.paid`,
  `entitlement.granted`) with bounded retries and no redirects, plus an inbound
  plugin push API (`POST /store/v1/plugins/{name}/push`) with constant-time
  tokens and per-plugin topic allow-lists (`*`, `prefix.*`).
- `docs/store-and-push.md` with the full API, anti-theft model, payment adapter
  and plugin/webhook reference; `tests/commerce.rs` end-to-end coverage.

### Changed

- `sydia-server` config adds `[commerce]` and `[[plugins]]` (unknown keys still
  rejected; secrets validated at startup; commerce refuses to enable without a
  webhook secret or the explicit simulated-payments flag).
- New dependencies: `ed25519-dalek`, `rand_core`, `base64`, `reqwest`
  (rustls-tls, no OpenSSL), axum `query` feature; chrono `serde` feature.

## [0.2.1] - 2026-12-29

### Added

- **One page per package with version history.** The website home page now
  shows a single card per package name (latest version, with an "N versions"
  note) instead of one card per published version. Each card links to
  `GET /packages/{name}`, a dedicated package page with the latest release,
  install/download actions and the full version history (newest first, one
  row per version and architecture, only the latest marked "Latest").
- Non-HTML clients get a JSON summary from `/packages/{name}`
  (`name`, `repository`, `latest`, `versions[]` with version, architecture,
  filename, size, section, description, depends, sha256).
- `/packages/{name}` validates package names (`is_valid_package_name`), returns
  JSON 404 when the website is disabled or the package is unknown, and is
  covered by integration tests (grouping, ordering, escaping, root_repo).

### Changed

- Website stylesheet URL is versioned (`/assets/website.css?v=0.2.1`) so HTTP
  caches pick up the new package-page styles.
- Technical metadata (`Depends`, maintainer, file path, full description) lives
  on the package page behind collapsible "Technical details"; home cards stay
  to title, synopsis, section, size, version count and actions.

### Added

- `root_repo`: name one configured repository to additionally serve it at the
  URL root (`/dists/…`, `/pool/…`, `/sydia-archive-keyring.gpg`), so clients
  use `https://host/` with no `/{repo}/` segment. The named `/{repo}/…` paths
  keep working, `root_repo` must match a configured repo, and root routes
  return JSON 404 when unset (with the same path validation and
  canonicalization as named routes).
- Website copyable source lines, keyring links and `sydia://source` deep links
  omit the `/{repo}` segment for the `root_repo`, and the example config ships
  with `root_repo = "main"`.

### Added

- Repository website links into Sydia with `sydia://` deep links: an
  **Add to Sydia** button per repository (`sydia://source?url=…&suite=…&components=…&label=…`),
  plus **Install with Sydia** (`sydia://queue?install=<name>`) and **View in
  Sydia** (`sydia://package?name=<name>`) on every package card. Query values
  are percent-encoded (`%20`, not `+`).

### Changed

- Redesigned the repository website as a friendly package catalogue: hero with
  brand mark and status pills, package cards with title, version badge,
  synopsis, size and primary actions, and raw metadata (`Depends`, maintainer,
  file path, `Release`/`Packages` links, APT source lines, keyring download)
  moved behind collapsed "Technical details" and "Use this repository with
  APT" panels.

### Fixed

- Maintainer e-mail addresses are no longer printed on the website (display
  name only). Cloudflare Email Address Obfuscation rewrote the address into a
  literal `[email protected]` placeholder whose decoder script was blocked by
  the website CSP; with the address omitted the artefact cannot occur.

## [0.2.0] - 2026-12-29

### Added

- **Repository website at `/`** (opt-in via `[website] enabled = true`):
  server-rendered HTML catalogue of repositories, packages, source lines and
  keyring links for clients sending `Accept: text/html`; a JSON index for all
  other clients. Every value is HTML-escaped, the page has no scripts, forms or
  inline styles, and it is served with its own strict CSP
  (`style-src 'self'`). Disabled by default (JSON 404).
- `[website]` configuration: `enabled`, `title`, `description`, `base_url`
  (validated: single-line text, no control characters, HTTPS or loopback HTTP).
- **Public archive keyring**: when `[signing]` is configured, the binary public
  key for `key_id` is exported with `gpg` and written atomically alongside the
  indexes as `<repo>/sydia-archive-keyring.gpg`, served at
  `/{repo}/sydia-archive-keyring.gpg` (`application/pgp-keys`).
- Signed-mode instructions on the website (`curl` keyring command and
  `deb [signed-by=…]` lines) and keyring links; unsigned mode continues to show
  `trusted=yes` with an explicit warning.
- Integration tests: `tests/signing.rs` (real `gpg`: key generation, signing,
  keyring export, `gpg --verify` of `InRelease` and `Release.gpg`, tamper
  detection, signed website, signed delete/rebuild) and `tests/website.rs`
  (content negotiation, CSP/security headers, hostile control-field escaping,
  keyring 404 when unsigned).
- README: repository website section and a complete GPG signing runbook
  (key generation with `%no-protection`, `GNUPGHOME` under the systemd
  sandbox, client `signed-by` setup, verification).

### Changed

- Security-header middleware now preserves a handler-provided CSP (used by the
  website HTML) instead of overwriting it; all other endpoints keep the strict
  default CSP.
- `Release`/index swap in the store now swaps the public keyring in the same
  critical section and rolls back `dists/` if the keyring cannot be moved.
- Example configuration documents `[signing]` and `[website]`.
- Crate version 0.2.0.

## [0.1.0] - 2026-12-29

First public release.

### Added

- Single-binary APT repository server (`sydia-server`) with a JSON management
  API under `/api/v1` and public APT file serving under `/{repo}/dists/...`
  and `/{repo}/pool/...`.
- TOML configuration with strict validation: repository names
  (`^[a-z0-9][a-z0-9-]{0,31}$`), suites/components/architectures
  (`^[A-Za-z0-9][A-Za-z0-9._-]*$`), duplicate rejection, single-line release
  text checks and unknown-key rejection.
- Fail-closed admin token resolution: `SYDIA_ADMIN_TOKEN` environment variable
  first, then `admin_token_file`; minimum 32 printable ASCII characters;
  SHA-256 digest with constant-time verification; tokens never logged.
- Pure-Rust, strict `.deb` validation: `ar` parser, member allowlist,
  `debian-binary` `2.0` check, exactly one control archive
  (`control.tar.gz` / `control.tar.xz` / `control.tar`) and one data archive
  (`data.tar`, `.gz`, `.xz`, `.bz2`, `.zst`), 8 MiB decompression cap, safe tar
  walking, first-stanza deb822 parsing, package name / Debian version /
  architecture / description validation and MD5/SHA1/SHA256/SHA512 hashing.
- Deterministic APT index generation: per-suite `Release`, per-component and
  per-architecture `Packages`, `Packages.gz` (mtime 0) and `Packages.xz`
  (CRC64), `by-hash/SHA256/` copies, Debian version ordering, forced
  `Filename` / `Size` / digest fields and sanitized client-supplied fields.
- Optional index signing via the system `gpg` binary (`InRelease` clearsign
  and armored detached `Release.gpg`) with fail-closed behaviour and
  `--pinentry-mode error` (no passphrase support).
- Atomic-ish index rebuilds: staged in `.sydia/tmp/`, swapped into `dists/`
  under a per-repository lock; failed publishes/deletes roll back.
- Management API: list/get repositories, list/filter/get packages, publish
  (`PUT` raw `.deb`, optional `X-Sydia-SHA256`), delete and rebuild.
- Security hardening: JSON-only errors with static messages, security headers
  on every response, path-segment validation, canonicalization and
  containment checks, symlink-escape protection, upload size limits,
  `HEAD` support and JSON 404/405 fallbacks.
- Documentation: `README.md`, `docs/repository-layout.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, example config, systemd unit, reverse-proxy snippets
  (Caddy, nginx), `Dockerfile` and GitHub Actions CI workflow.
- Tests: parser fixtures built in Rust, Debian version comparison, index
  generation/round-trips/idempotence, token handling, config validation and
  router-level integration tests for auth, uploads, deletes, traversal,
  oversize bodies and signing fail-closed behaviour.
