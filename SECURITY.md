# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub's [security advisory
form](https://github.com/stev3fvcks/sydia-server/security/advisories/new) for
this repository. Include:

- the affected version (`sydia-server --version`) and platform,
- a minimal reproduction (request, config or archive, if applicable),
- the impact you believe it has.

You can expect an acknowledgement within a few days. Once a fix is released,
we are happy to credit reporters in the advisory and changelog unless you
prefer to stay anonymous. Please give us a reasonable window to ship a fix
before public disclosure.

## Design and threat model

`sydia-server` is meant to sit behind a TLS-terminating reverse proxy and serve
untrusted-in-part input: anyone on the internet can read public APT files,
while only holders of the admin token may upload, delete or rebuild. The
uploaded `.deb` itself is treated as hostile.

### No HTML injection, no reflection

- API and APT endpoints return only JSON or raw APT files — never HTML. The
  **optional repository website** (`[website] enabled = true`, **off by
  default**) is the single endpoint that returns `text/html`, and only to
  clients that send `Accept: text/html`; every other client gets a small JSON
  index at `/`. While disabled, `/` and `/assets/website.css` answer JSON 404.
- Website rendering escapes every dynamic value (`& < > " '` and control
  characters) that comes from configuration, repository metadata or package
  control fields (`Name`, `Description`, `Maintainer`, `Section`, `Depends`).
  The page contains no scripts, no forms, no inline styles and no inline event
  handlers, and loads only the same-origin `/assets/website.css`. Regression
  tests upload a package whose control fields are full of tags, quotes and
  event handlers and assert that no raw markup reaches the page.
- Maintainer e-mail addresses are never rendered: `Name <address>` is reduced
  to `Name` (and address-only maintainers are omitted), so edge e-mail
  obfuscation services cannot inject decoder scripts that the CSP would block.
- The only outbound links on the page are `sydia://` deep links
  (`source`, `queue`, `package`). They are inert navigation hints: Sydia
  validates the repository URL and requires an explicit in-app confirmation
  before anything is added, refreshed, queued or installed.
- Error messages come from a fixed catalogue of static strings. Package names,
  versions, paths, headers, gpg stderr and parser diagnostics are never echoed
  in HTTP responses, so injected markup in an upload or URL cannot be reflected.
- Extractor rejections that would otherwise produce plain-text bodies (path
  percent-decoding, query strings, body limits) are handled explicitly and
  converted to JSON errors.
- Every response carries `x-content-type-options: nosniff`,
  `x-frame-options: DENY`, `content-security-policy`, `referrer-policy:
  no-referrer` and `cross-origin-resource-policy: cross-origin`. API and error
  responses use `cache-control: no-store`; APT files use `no-cache`; the
  stylesheet may be cached for an hour. The default CSP is
  `default-src 'none'; frame-ancestors 'none'`; the website HTML uses
  `default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'` (no `unsafe-inline`, no scripts).
- Request logs contain the method, sanitized path (no query string), status and
  duration. Request bodies, query strings and headers (including
  `Authorization`) are never logged.

### Authentication

- All management endpoints under `/api/v1` require `Authorization: Bearer
  <token>`. The scheme is matched case-insensitively; the credential must be a
  single non-empty token without whitespace.
- The admin token is resolved fail-closed: `SYDIA_ADMIN_TOKEN` first, then
  `admin_token_file`. A missing or empty file, an empty environment value with
  no usable file, or a token shorter than 32 characters aborts startup with a
  non-zero exit status. A non-empty but invalid environment token never falls
  back to the file.
- Tokens must consist of printable ASCII without whitespace, 32–4096 bytes.
- The token is hashed with SHA-256 at startup; only the digest is kept in
  memory and presented tokens are hashed and compared with `subtle`'s
  constant-time equality. Comparison therefore works for arbitrary token
  lengths without leaking content or length through timing.
- Tokens are never logged, and `Debug` output for token types is redacted.
- Unknown `/api/v1/...` routes return a JSON 404 regardless of authentication;
  this reveals nothing beyond route existence.

### Upload limits and resource bounds

- `PUT /api/v1/repos/{repo}/packages` enforces `max_upload_bytes` (default
  128 MiB). A larger `Content-Length` is rejected immediately with `413`, and
  streamed bodies are read with a hard limit that also returns `413`.
- Only `application/vnd.debian.binary-package` and `application/octet-stream`
  are accepted; anything else is `415`.
- The optional `X-Sydia-SHA256` header is checked against the digest of the
  received bytes before any parsing (`422 checksum_mismatch` on mismatch).
- Archive parsing is bounded: at most 32 `ar` members, allowlisted member names
  only, no integer overflow on member sizes, at most 8 MiB of decompressed
  control archive (gzip or xz), at most 1 MiB and 128 fields for the `control`
  file, at most 2048 tar entries with no `..`, absolute or NUL-containing
  paths. The package `data.tar*` member is never decompressed.
- Config files are limited to 1 MiB; token files to 8 KiB.

### Path safety


Root-level APT routes (`/dists/…`, `/pool/…`, `/sydia-archive-keyring.gpg`)
exist only when `root_repo` names a configured repository and reuse the exact
same segment validation and canonicalization checks as the `/{repo}/…` routes
before any filesystem access.

- Public APT files are served only through fixed URL shapes for files the
  server itself generates: `dists/<suite>/Release[.gpg]`, `InRelease`,
  `dists/<suite>/<component>/binary-<arch>/Packages[.gz|.xz]`, `by-hash/SHA256/<64
  lowercase hex>` and pool `.deb` files.
- Every decoded path segment must be non-empty, at most 400 bytes, composed of
  `[A-Za-z0-9_.+~:-]`, and must not start with `.` or be `.`/`..`. This rejects
  traversal, hidden directories (including `.sydia`), slashes, backslashes,
  NUL, percent leftovers, whitespace and non-ASCII bytes before any filesystem
  access. Trailing slashes (directories) are rejected.
- Repositories, suites, components and architectures come from validated
  config; identifiers must match `^[A-Za-z0-9][A-Za-z0-9._-]*$`, which cannot
  produce `.` or `..`.
- After joining the validated relative path to the repository root, the server
  canonicalizes the candidate, requires the result to stay inside the
  canonical repository root, and requires it to be a regular file. Symlinks
  that point outside the repository are therefore not served. Repository roots
  are canonicalized when the store is opened.
- Package identity fields are validated again before building metadata or pool
  paths; metadata records whose identity or stored `Filename` is inconsistent
  are ignored.

### Index integrity, signing and atomic updates

- `.sydia/metadata/*.json` is the source of truth. Indexes are generated only
  from validated metadata whose `.deb` exists on disk.
- Client-supplied `Filename`, `Size`, `MD5sum`, `SHA1`, `SHA256`, `SHA512` and
  `Status` control fields are stripped from stanzas; the server appends its
  own values.
- Package names, versions, architectures, suites, components and the
  `origin`/`label`/`description` copied into `Release` are validated at config
  load or upload time; control files containing NUL or other control
  characters are rejected.
- Mutations (publish, delete, rebuild) are serialized per repository. Each
  rebuild renders the complete `dists/` tree and, when signing is configured,
  the exported public keyring into `.sydia/tmp/`, runs `gpg` there, and only
  then swaps both into place. If the keyring cannot be moved, the `dists/`
  swap is rolled back so indexes and key can never disagree.
- Signing uses the system `gpg` with an argument array (never a shell),
  `--local-user=<key_id>`, `--batch --yes --no-tty --pinentry-mode error` and
  `--digest-algo SHA256`. If `gpg` is missing, the key is locked/unusable or
  exits non-zero, the operation fails with `500 signing_failed`; unsigned
  output is never published while signing is configured, and the previous
  indexes remain in place. `key_id` values starting with `-` are rejected and
  the key is passed as a single `--local-user=` argument.
- When signing is enabled the public keyring for `key_id` is exported with
  `gpg --batch --yes --no-tty --export <key_id>` and stored as
  `<repo>/sydia-archive-keyring.gpg`, served at
  `/{repo}/sydia-archive-keyring.gpg` as `application/pgp-keys` so clients can
  pin it. Export failure is a signing failure (fail closed).
- When signing is not configured, no `InRelease`/`Release.gpg`/keyring is
  generated and stale ones are removed by the next rebuild.
- A failed publish or delete rolls back the stored archive and metadata (or
  restores the removed files) so disk state keeps matching the served indexes.

### Commerce, push and plugins

- **Paid packages are server-priced and server-delivered.** Prices live only in
  the commerce state (admin API); `.deb` control fields cannot set them. Paid
  package names are written to `<repo>/.sydia/paid.json`; index generation
  excludes them and the public pool routes return `404` for their archives.
  The only delivery path is the authenticated `/store/v1/download/...`
  endpoint, which requires an account token with a matching entitlement.
- **Accounts and devices use bearer tokens stored as SHA-256 digests** and
  compared in constant time; tokens are returned once and never logged.
  Accounts also get a single-use recovery key (stored hashed) that rotates the
  account token and recovery key.
- **Paid downloads can require a bound device.** `max_devices_per_account`
  (default 5) caps device bindings; each binding returns a device token once
  (stored hashed) and `X-Sydia-Device-Token` must match a bound device of the
  owning account when `require_device_for_download = true` (default). Devices
  can be listed (metadata only) and revoked. This is revocable authorization,
  not DRM: a downloaded `.deb` can still be copied by its recipient.
- **Payment webhooks are authenticated and idempotent.** The generic adapter
  uses HMAC-SHA256 over the raw body with constant-time comparison. Stripe
  webhooks verify the timestamped `Stripe-Signature` (HMAC-SHA256 over
  `"{t}.{raw_body}"`, 300 s tolerance, constant-time compare) and check amount
  and currency. Without a configured webhook secret commerce refuses to enable
  unless the explicit development-only `allow_simulated_payments` flag is set
  (that flag exposes `/orders/{id}/simulate-pay`; never use it on a public
  server). Stripe secret keys live in config/secret files and are never logged.
  Stripe Checkout creation does not follow redirects and uses the order id as
  `Idempotency-Key`; if session creation fails the pending order is discarded.
- **Receipts are Ed25519-signed** (key in `<data_dir>/.sydia/commerce/receipt.key`,
  mode 0600, generated on first start). Private state files are written 0600
  under a 0700 directory via temp-file + rename.
- **Push content is validated** (lengths, control characters, JSON-object data ≤
  4 KiB); messages are capped at the newest 500. Push delivery is pull-based
  over HTTPS, so there is no inbound connection to devices.
- **Plugins are operator-configured.** Outbound webhook URLs must be HTTPS
  (plain HTTP only for loopback), redirects are not followed, secrets are
  required, retries are bounded and failures never fail the commerce request.
  Inbound plugin push tokens are compared in constant time and limited to the
  plugin's configured topic allow-list (`*` or `prefix.*`).
- Known limit: account tokens are bearer secrets; anyone holding a token can
  download the account's purchased packages. The SDK stores them in the
  Keychain; server-side device limits/revocation lists are future work (orders
  can already be audited via `GET /api/v1/repos/{repo}/store/orders`).

### Transport and deployment assumptions

- The server speaks plain HTTP. **TLS is expected to be terminated by a reverse
  proxy** (Caddy, nginx, ...) and the server should bind loopback
  (`127.0.0.1:8787` by default). Bearer tokens are only as safe as the
  transport; do not send them over plaintext networks.
- The `data_dir` and token file must be writable/readable only by the service
  user. Anyone who can write to `data_dir` or the token file already controls
  the repository.
- No CORS headers are sent; this is not intended for browser-based clients.
- The server does not emit rate limits. Put rate limiting for
  `PUT`/`POST`/`DELETE` and `/api/v1` at the proxy if the service is exposed
  publicly.

## Known limitations

- **In-memory upload buffering:** each upload is buffered up to
  `max_upload_bytes`. Many concurrent large uploads can exhaust memory; a
  modest limit and proxy-level limits are recommended.
- **Key pinning is up to clients:** when signing is configured the server
  serves `InRelease`, `Release.gpg` and the public keyring at
  `/{repo}/sydia-archive-keyring.gpg` (the website prints the `curl` +
  `signed-by` commands). Clients that do not pin the key with `signed-by` or a
  dedicated keyring still need `[trusted=yes]`, which disables APT's signature
  checks. Sydia 0.2 verifies Release checksums over HTTPS and does not yet
  verify OpenPGP signatures in-app.
- **GPG passphrases are unsupported:** the signing key must work without an
  interactive prompt. `gpg` inherits the service environment and uses the
  service user's keyring; protect that keyring like any other signing key.
- **Single-process filesystem state:** there is no cross-process or
  cross-node locking. Do not point two server processes at one `data_dir`, and
  do not edit `dists/` or `.sydia/metadata/` by hand.
- **Brief swap window:** `dists/` is replaced by two renames
  (`dists` → backup, staging → `dists`). For the instant between those two
  renames a concurrent reader may see a missing `dists/` and get a JSON 404;
  it is immediately consistent again. Holding the repository lock prevents
  overlapping writers.
- **`Architecture: all` indexing:** exact-match only; `all` packages are not
  duplicated into device-architecture `Packages` files.
- **No conditional or ranged requests:** no `ETag`, `If-Modified-Since` or
  `Range` support; files are streamed in full.
- **No audit trail:** management actions are logged at `info` level (method,
  path, status) but not persisted to a tamper-evident audit log.
- **Archive coverage:** `.deb` files must use `ar` without extended/GNU long
  member names; control archives must be `control.tar.gz`, `control.tar.xz` or
  `control.tar` (zstd control archives are rejected with `400`). Data archives
  in `tar`, `gz`, `xz`, `bz2` or `zst` form are accepted without inspecting
  their contents.
- **Trusted local `gpg`:** the server executes the `gpg` found on `PATH` as the
  service user. Ensure `PATH` and the keyring are not writable by untrusted
  users.
