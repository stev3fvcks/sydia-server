# sydia-server

*Making the jailbreak community ready for AI and modern open-source software development.*

`sydia-server` is a secure, dependency-light **APT repository server** for modern
jailbreak / Cydia-style repositories. Packages are ordinary Debian `.deb`
archives built for `iphoneos-arm64`, `iphoneos-arm` (or `all`); one static Rust
binary serves the generated APT indexes and pool files over HTTP and exposes a
small JSON management API for publishing packages.

Sydia is part of the **Sydia umbrella project**, which builds modern, open,
security-minded tooling for the jailbreak community. This repository is the
server component.

> **Official instance:** Sydia's own repository runs this server at
> <https://repo.sydia.dev/> (served at the host root with `root_repo = "main"`;
> the built-in repository website is at the same URL and the landing page is
> <https://sydia.dev>). Its management API is at
> `https://repo.sydia.dev/api/v1/…`, behind the admin bearer token and fronted
> by Cloudflare with an encrypted tunnel to the origin — no inbound port is
> exposed for the service. Everything below still applies to a self-hosted
> deployment.


## Highlights

- **One binary, small dependency set** — Rust + axum/tokio; no database, no
  external `dpkg-deb`, no runtime interpreter. The only optional external tool
  is `gpg`, and only when index signing is enabled.
- **Signed repositories with a fetchable keyring.** When `[signing] key_id` is
  set, every rebuild writes `InRelease`, `Release.gpg` and
  `/{repo}/sydia-archive-keyring.gpg` atomically — verified end to end with a
  real `gpg` in `tests/signing.rs`.
- **Paid packages with server-side anti-theft.** `[commerce]` enables the
  store: server-side prices, anonymous accounts with single-use recovery keys,
  orders, either **Stripe Checkout** (`payment_provider = "stripe"`, signed
  webhooks, hosted checkout URL) or HMAC-signed generic payment webhooks,
  entitlements, Ed25519-signed receipts, account-bound device limits/revocation
  and entitlement/device-gated downloads. Paid archives are removed from the
  public indexes and pool routes.
- **In-house push service.** Devices register and long-poll
  `/store/v1/push/...` (no APNs); operators send notifications with the admin
  API, and plugin backends send for their own allow-listed topics.
- **Plugins.** `[[plugins]]` delivers HMAC-signed webhooks (`order.paid`,
  `entitlement.granted`) to external backends and can expose an inbound push
  API token for package-owner backends. See
  [`docs/store-and-push.md`](docs/store-and-push.md).
- **Built-in repository website.** `[website] enabled = true` serves a dark,
  server-rendered catalogue of repositories and packages at `/` to web
  clients, with strict HTML escaping, a script-free CSP and a JSON index for
  everyone else. The official instance lives at <https://repo.sydia.dev/>.
- **Never HTML** — every response is JSON or a raw APT file. Error messages are
  static strings from a fixed catalogue, so user input is never reflected.
- **Strict `.deb` validation** — a hand-written `ar` parser, member allowlist,
  bounded decompression (8 MiB cap) of a gzip/xz/plain control archive, tar
  path safety, deb822 control parsing and strict field validation.
- **Path-traversal resistant** — allowlisted path segments, canonicalization
  and containment checks; hidden directories such as `.sydia/` and symlinks
  escaping the repository are unreachable.
- **Bearer-token management API** — SHA-256 + constant-time comparison,
  32-character minimum, fail-closed resolution, token never logged or kept in
  plaintext in memory after startup.
- **Atomic-ish index rebuilds** — indexes are rendered into `.sydia/tmp/`,
  signed there, and swapped into `dists/` while a per-repository lock is held.
  A failed rebuild or signature never publishes partial output.
- **Reproducible indexes** — `Packages.gz` uses mtime 0, `Packages.xz` uses
  CRC64, and identical inputs produce byte-identical `Packages*` files.
  `by-hash/SHA256/` copies are generated for every `Packages*` variant.

## Quick start

### 1. Build

```sh
cargo build --release
# binary: target/release/sydia-server
```

### 2. Generate an admin token

```sh
openssl rand -hex 32
# 64 hex characters = 32 bytes of entropy
```

Provide it in one of two ways (resolution order):

1. `SYDIA_ADMIN_TOKEN` environment variable, or
2. `admin_token_file` (for example `/etc/sydia/token`, mode `0600`).

The server **fails closed**: no token, an empty file, or a token shorter than
32 characters makes startup exit non-zero with a clear error. A non-empty but
invalid environment token never falls back to the file. Tokens must be
printable ASCII without whitespace.

### 3. Configure

```sh
cp sydia-server.example.toml sydia-server.toml
# edit data_dir, admin_token_file, repos, ...
```

```toml
listen = "127.0.0.1:8787"
data_dir = "/var/lib/sydia"
max_upload_bytes = 134217728
# Token resolution order: env SYDIA_ADMIN_TOKEN, then admin_token_file.
admin_token_file = "/etc/sydia/token"

[[repos]]
name = "main"
origin = "Sydia"
label = "Sydia"
description = "Packages published with Sydia"
suites = ["stable"]
components = ["main"]
architectures = ["iphoneos-arm64", "iphoneos-arm"]

[signing]
# optional: key_id = "KEYID"  (uses the system `gpg` binary; no passphrase support, expects an unlocked agent)
```

### 4. Run

```sh
# with the token file from the config
./target/release/sydia-server --config sydia-server.toml

# or with an environment token
export SYDIA_ADMIN_TOKEN="$(openssl rand -hex 32)"
./target/release/sydia-server --config sydia-server.toml --listen 127.0.0.1:8787
```

On a fresh `data_dir` the server generates empty indexes at startup, so
`GET /main/dists/stable/Release` is immediately valid. Use `RUST_LOG=debug` for
more verbose logs (`info` is the default). Logs contain the method, path (no
query string, no headers, no bodies), status and duration of each request.

### 5. Publish a package

```sh
export SYDIA_TOKEN="$(cat /etc/sydia/token)"
curl -fsS -X PUT \
  -H "Authorization: Bearer $SYDIA_TOKEN" \
  -H "Content-Type: application/vnd.debian.binary-package" \
  --data-binary @demo_1.0-1_iphoneos-arm64.deb \
  http://127.0.0.1:8787/api/v1/repos/main/packages
```

Optional integrity header: send `X-Sydia-SHA256: <64 hex chars>` with the
upload; a mismatch returns `422 checksum_mismatch` and nothing is stored.

### 6. Point a client at it

```text
deb [arch=iphoneos-arm64 trusted=yes] https://repo.example.com/main stable main
```

This server uses the **dists** layout (`dists/<suite>/Release`), not a flat
repository, so `deb [trusted=yes] http(s)://host/main/ ./` is not supported.
See [`docs/repository-layout.md`](docs/repository-layout.md) for client setup,
`Architecture: all` behaviour, `root_repo`, signing and a manual walkthrough.

## Configuration reference

The config file is TOML. Unknown keys are rejected so typos fail at startup.
`--listen <IP:PORT>` overrides `listen`.

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `127.0.0.1:8787` | Socket address to bind. Keep it on loopback and terminate TLS at a reverse proxy. |
| `data_dir` | *(required)* | Directory holding all repositories. Created if missing. |
| `max_upload_bytes` | `134217728` (128 MiB) | Maximum accepted `.deb` upload size; must be `1..=17179869184`. |
| `admin_token_file` | unset | File containing the admin token (used when `SYDIA_ADMIN_TOKEN` is unset or empty). |
| `[[repos]]` | *(at least one)* | One or more repository definitions (below). |
| `root_repo` | unset | Name of one configured repository that is **also** served at the URL root (`/dists/…`, `/pool/…`, `/sydia-archive-keyring.gpg`), so clients use `https://host/` with no `/{repo}/` segment. The `/{repo}/…` paths keep working. Must name a repository in `[[repos]]`. |
| `[signing]` | unset | Optional index signing via `gpg` (below). |
| `[website]` | disabled | Optional repository website at `/` for web clients (below). |
| `[commerce]` | disabled | Paid packages, accounts, orders, receipts and push (`docs/store-and-push.md`). Keys: `enabled`, `currency`, `payment_provider` (`webhook`/`stripe`), `payment_webhook_secret` / `_file`, `stripe_secret_key` / `_file`, `stripe_webhook_secret` / `_file`, `checkout_success_url`, `checkout_cancel_url`, `stripe_api_base`, `max_devices_per_account` (default 5), `require_device_for_download` (default true), `allow_simulated_payments`. |
| `[[plugins]]` | none | Webhook / external-backend plugins: `name`, `repo`, optional `url` + `secret`, `events`, `push_token` + `topics`. See `docs/store-and-push.md`. |

Each `[[repos]]` entry:

| Key | Default | Rules |
| --- | --- | --- |
| `name` | *(required)* | `^[a-z0-9][a-z0-9-]{0,31}$`, unique. Used as the first URL segment. |
| `origin` | repo `name` | Single-line text, 1–200 bytes, no control characters. Written to `Release`. |
| `label` | repo `name` | Same rules as `origin`. |
| `description` | `Packages published with Sydia` | Same rules as `origin`. |
| `suites` | *(required)* | Non-empty list; each `^[A-Za-z0-9][A-Za-z0-9._-]*$`, no duplicates. |
| `components` | *(required)* | Same rules as `suites`. Uploads go to the **first** component. |
| `architectures` | *(required)* | Same rules as `suites`. A package's `Architecture` must be in this list or `all`. |

`[signing]` accepts a single optional `key_id` (the value passed to
`gpg --local-user=<key_id>`; must not be empty and must not start with `-`). An
empty `[signing]` table with `key_id` commented out means unsigned.

`[website]` controls the optional repository website served at `/`:

| Key | Default | Rules |
| --- | --- | --- |
| `enabled` | `false` | Off by default: `/` and `/assets/website.css` answer `404 not_found` (JSON) until enabled. |
| `title` | `Sydia Repository` | Single-line text, 1–200 bytes, no control characters. Escaped in HTML. |
| `description` | unset | Single-line text, 1–200 bytes, no control characters. Escaped in HTML. |
| `base_url` | unset | Public origin used in copyable instructions, e.g. `https://repo.sydia.dev` (no trailing slash; must be `https://`, or `http://` on `localhost`/`127.0.0.1`/`[::1]`). |

All list values are printed into generated index files, so control characters
and line breaks are rejected at startup.

## HTTP API

Every response carries:

```text
x-content-type-options: nosniff
x-frame-options: DENY
content-security-policy: default-src 'none'; frame-ancestors 'none'
referrer-policy: no-referrer
cross-origin-resource-policy: cross-origin
cache-control: no-store            (API and errors)  |  no-cache (APT files)
```

There is no HTML anywhere: errors always use the JSON envelope

```json
{"error":{"code":"snake_case","message":"static human text"}}
```

Unknown paths return `404 not_found`, unsupported methods return
`405 method_not_allowed`, and malformed percent-encoding in a path parameter
returns `400 invalid_path` — all as JSON.

### Public endpoints

| Method | Path | Response |
| --- | --- | --- |
| `GET`, `HEAD` | `/healthz` | `200 {"status":"ok","name":"sydia-server","version":"0.4.0"}` |
| `GET`, `HEAD` | `/` | Repository website (`text/html`) for `Accept: text/html` when `[website] enabled = true`; otherwise a small JSON index (or JSON 404 when disabled) |
| `GET`, `HEAD` | `/assets/website.css` | `text/css; charset=utf-8` — the only website stylesheet (404 when website disabled) |
| `GET`, `HEAD` | `/packages/{name}` | Package page with full version history (`text/html` for `Accept: text/html`), JSON summary for other clients; JSON 404 when the website is disabled or the package is unknown |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/InRelease` | `text/plain; charset=utf-8` (only when signed) |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/Release` | `text/plain; charset=utf-8` |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/Release.gpg` | `application/pgp-signature` (only when signed) |
| `GET`, `HEAD` | `/{repo}/sydia-archive-keyring.gpg` | `application/pgp-keys` (binary public keyring, only when signed) |
| `GET`, `HEAD` | `/dists/{suite}/…`, `/pool/{component}/…`, `/sydia-archive-keyring.gpg` | Same files as `/{root_repo}/…` when `root_repo` is configured; JSON 404 otherwise |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/{component}/binary-{arch}/Packages` | `text/plain; charset=utf-8` |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/{component}/binary-{arch}/Packages.gz` | `application/gzip` |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/{component}/binary-{arch}/Packages.xz` | `application/x-xz` |
| `GET`, `HEAD` | `/{repo}/dists/{suite}/{component}/binary-{arch}/by-hash/SHA256/{64hex}` | `application/octet-stream` |
| `GET`, `HEAD` | `/{repo}/pool/{component}/{prefix}/{name}/{file}.deb` | `application/vnd.debian.binary-package` |

Only files are served — there are no directory listings. Requests for
directories, hidden paths (`.sydia/...`), unknown files or anything outside the
repository return JSON `400 invalid_path` or `404 not_found`. Paid packages are
never listed in `Packages*` and their pool files answer `404` on the public
routes.

### Store & push API (`/store/v1`)

Paid packages, accounts, orders, HMAC-authenticated payment webhooks, signed
entitlement receipts, licensed downloads, the in-house push service and the
plugin push API are documented in
[`docs/store-and-push.md`](docs/store-and-push.md). In short:

| Method | Path | Auth |
| --- | --- | --- |
| `GET` | `/store/v1/meta`, `GET /store/v1/products`, `GET /store/v1/repos/{repo}/products` | public |
| `POST` | `/store/v1/accounts`, `POST /store/v1/accounts/recover` | public (recovery key in body) |
| `POST` | `/store/v1/orders`, `GET /store/v1/orders/{id}`, `GET /store/v1/me/entitlements` | account bearer token |
| `GET`, `POST` | `/store/v1/me/devices`, `DELETE /store/v1/me/devices/{device_id}` | account bearer token (device token returned once on bind) |
| `GET` | `/store/v1/download/{repo}/{name}/{version}/{arch}` | account bearer token + `X-Sydia-Device-Token` (when required) |
| `POST` | `/store/v1/webhooks/payments` | `X-Sydia-Signature: sha256=<HMAC-SHA256>` |
| `POST` | `/store/v1/webhooks/stripe` | `Stripe-Signature` (timestamped HMAC-SHA256) |
| `POST/PUT/DELETE/GET` | `/store/v1/push/devices`, `/store/v1/push/devices/topics`, `/store/v1/push/messages?after=&wait=` | push device bearer token (register is public) |
| `POST` | `/store/v1/plugins/{name}/push` | plugin `push_token` |

Admin endpoints (admin bearer token): `PUT|DELETE /api/v1/repos/{repo}/store/products/{name}`,
`GET /api/v1/repos/{repo}/store/products`, `GET /api/v1/repos/{repo}/store/orders`,
`POST /api/v1/repos/{repo}/push/notifications`.

### Management API (`/api/v1`)

All endpoints require `Authorization: Bearer <token>`. Missing or wrong
credentials return `401 unauthorized`:

```json
{"error":{"code":"unauthorized","message":"Missing or invalid credentials"}}
```

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/repos` | `200 {"repos":[RepoInfo]}` |
| `GET` | `/api/v1/repos/{repo}` | `200 {"repo":RepoInfo}` |
| `GET` | `/api/v1/repos/{repo}/packages[?q=text]` | `200 {"repo":"main","packages":[PackageSummary]}`; optional case-insensitive substring filter on name and description synopsis |
| `GET` | `/api/v1/repos/{repo}/packages/{name}/{version}/{architecture}` | `200 {"package":PackageSummary}` |
| `PUT` | `/api/v1/repos/{repo}/packages` | Upload a raw `.deb`; `201 {"package":PackageSummary}` |
| `DELETE` | `/api/v1/repos/{repo}/packages/{name}/{version}/{architecture}` | `200 {"deleted":{"name","version","architecture"}}` |
| `POST` | `/api/v1/repos/{repo}/rebuild` | `200 {"repo":"main","packages":3,"indexes":["dists/stable/Release", ...]}` |

`RepoInfo`:

```json
{
  "name": "main",
  "origin": "Sydia",
  "label": "Sydia",
  "description": "Packages published with Sydia",
  "components": ["main"],
  "suites": ["stable"],
  "architectures": ["iphoneos-arm64", "iphoneos-arm"],
  "packages": 1
}
```

`PackageSummary` (package lists are sorted by name ascending, then Debian
version descending, then architecture ascending):

```json
{
  "name": "demo",
  "version": "1.0-1",
  "architecture": "iphoneos-arm64",
  "section": "Tweaks",
  "description": "Demo package",
  "maintainer": "Jane <jane@example.com>",
  "sha256": "…64 hex…",
  "size": 606,
  "installed_size": 42,
  "filename": "pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb",
  "depends": "firmware (>= 1.0), mobilesubstrate"
}
```

`section` defaults to `Uncategorized`, `maintainer` and `installed_size` are
`null` when absent, `description` is the first line of `Description`, and
`depends` is the raw `Depends` value or `""`.

#### `PUT /api/v1/repos/{repo}/packages`

- Body: raw `.deb` bytes. `Content-Type` must be
  `application/vnd.debian.binary-package` or `application/octet-stream`
  (parameters such as `; charset=...` are ignored); anything else is
  `415 unsupported_media_type`.
- `X-Sydia-SHA256` is optional. If present it must equal the SHA-256 of the
  uploaded bytes (case-insensitive); otherwise the request fails with
  `422 checksum_mismatch` and the message `Uploaded archive does not match
  X-Sydia-SHA256`.
- Bodies larger than `max_upload_bytes` are rejected with
  `413 payload_too_large` (either from `Content-Length` or while streaming).
- The archive must be a well-formed `ar` archive containing exactly:
  `debian-binary` (content `2.0`) first, one control archive
  (`control.tar.gz`, `control.tar.xz` or `control.tar`) and one data archive
  (`data.tar`, `data.tar.gz`, `data.tar.xz`, `data.tar.bz2`, `data.tar.zst`).
  Any other member — including `control.tar.zst` or signature members such as
  `_gpgorigin` — is rejected. The data archive is never decompressed.
- The control archive is decompressed with an 8 MiB cap, walked with a bounded
  tar reader (no `..` or absolute paths allowed, regular-file `control` or
  `./control` required) and the first deb822 stanza is parsed.
- Required fields: `Package` (`^[a-z0-9][a-z0-9+.-]+$`, lowercase),
  `Version` (`[epoch:]upstream[-revision]` per Debian rules, ASCII only),
  `Architecture` (configured architecture or `all`) and `Description` (non-empty
  synopsis). `Maintainer`, `Section`, `Installed-Size` and `Depends` are
  optional.
- The package is stored in the repository's first component. Client-supplied
  `Filename`, `Size`, `MD5sum`, `SHA1`, `SHA256`, `SHA512` and `Status` fields
  are ignored; the server always computes and appends its own.

| Status | `code` | When |
| --- | --- | --- |
| `201` | — | Published and indexed |
| `400` | `invalid_package` | Malformed archive, disallowed member, invalid control file or field |
| `404` | `not_found` | Unknown repository |
| `409` | `already_exists` | Same `(name, version, architecture)` already published |
| `413` | `payload_too_large` | Body exceeds `max_upload_bytes` |
| `415` | `unsupported_media_type` | Wrong or missing `Content-Type` |
| `422` | `checksum_mismatch` | `X-Sydia-SHA256` does not match the body |
| `422` | `unsupported_architecture` | `Architecture` is not configured for the repository (and is not `all`) |
| `500` | `signing_failed` | Signing is configured but failed; nothing was published |
| `500` | `index_failed` | Index generation failed; nothing was published |
| `500` | `internal_error` | Unexpected server-side failure |

Publishing holds the per-repository lock while it stores the `.deb` and
metadata JSON, rebuilds all indexes and swaps them in. If the rebuild or
signature fails, the new archive and metadata are removed again so the
previously served indexes remain accurate.

#### `DELETE` and `POST /rebuild`

- `DELETE` removes the archive and its metadata record, then rebuilds the
  indexes. If the rebuild fails the files are restored and the error is
  returned. Unknown packages return `404 not_found`.
- `POST .../rebuild` re-scans `.sydia/metadata/`, deletes records whose `.deb`
  is missing, ignores records that are unreadable or inconsistent, and
  regenerates all indexes. `indexes` lists every regenerated file relative to
  the repository root (`dists/<suite>/Release`, optional `InRelease` /
  `Release.gpg`, every `Packages`, `Packages.gz`, `Packages.xz` and
  `by-hash/SHA256/...` file), sorted.

## Index format notes

- **Architectures indexed:** the configured `architectures` in config order,
  followed by any other architecture found in published metadata, sorted.
- **`Packages` stanzas:** the stored control fields in their original order
  (minus client-supplied `Filename`, `Size`, `MD5sum`, `SHA1`, `SHA256`,
  `SHA512`, `Status`), followed by server-computed `Filename`, `Size`,
  `MD5sum`, `SHA1`, `SHA256`, `SHA512`. Multi-line fields keep a single-space
  continuation prefix, and blank lines are written as ` .`.
- **Ordering:** package name ascending (ASCII), version descending using
  dpkg version rules (epoch, then upstream, then revision; `~` sorts before
  everything, digit runs compare numerically, letters sort before non-letters).
- **Architecture matching:** exact. `Architecture: all` packages are indexed
  under `binary-all` only (see the note in
  [`docs/repository-layout.md`](docs/repository-layout.md#architecture-all-packages)).
- **`Packages.gz`** uses gzip level 6 with mtime 0 and OS byte 255;
  **`Packages.xz`** uses xz level 6 with the CRC64 check.
- **`Release`** contains `Origin`, `Label`, `Suite`, `Codename` (= suite),
  `Date` (RFC 2822, UTC), `Architectures`, `Components`, `Description`, then
  `MD5Sum`, `SHA1`, `SHA256` and `SHA512` sections listing every generated
  `Packages`, `Packages.gz` and `Packages.xz` path as `<hex> <bytes> <path>`.
  `by-hash` copies are not listed separately (their names are the digests
  already listed for the canonical files).
- **Signing:** when `[signing] key_id` is set, `Release` is signed with
  `gpg --batch --yes --no-tty --pinentry-mode error --digest-algo SHA256
  --local-user=<key_id> --clearsign` (→ `InRelease`) and with `--armor
  --detach-sign` (→ `Release.gpg`), and the binary public keyring is exported
  with `gpg --batch --yes --no-tty --export <key_id>` to
  `<repo>/sydia-archive-keyring.gpg` (served at
  `/{repo}/sydia-archive-keyring.gpg`). If `gpg` fails or is missing, the
  rebuild fails and nothing is swapped into `dists/`. Without signing,
  `InRelease`, `Release.gpg` and the keyring are never present.

## Repository website

With `[website] enabled = true`, `GET /` serves a server-rendered catalogue of
every configured repository and its packages to web clients:

```toml
[website]
enabled = true
title = "Sydia Repository"
description = "Official Sydia repository"
base_url = "https://repo.sydia.dev"
```

- **Content negotiation.** Only requests whose `Accept` header asks for
  `text/html` receive HTML. Everything else (`curl`, API clients, `*/*`) gets a
  small JSON index: `{"name":"sydia-server","version":…,"website":…,"signed":…,"repos":[…]}`.
- **No HTML injection.** Every dynamic value — config title/description,
  repository fields and package control fields (`Name`, `Description`,
  `Maintainer`, `Depends`, `Section`, …) — goes through a strict escape
  (`& < > " '` plus control characters). The page has no scripts, no forms, no
  inline styles and no inline event handlers; it loads exactly one stylesheet,
  `/assets/website.css`, from the same server. The response CSP is
  `default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'`.
- **Signed instructions.** When `[signing]` is configured the page shows the
  keyring download command and `deb [signed-by=/etc/apt/keyrings/sydia.gpg]`
  lines and links `/{repo}/sydia-archive-keyring.gpg`; otherwise it shows
  `deb [trusted=yes]` lines with a warning that the repository is unsigned.
- **Deep links into Sydia.** Each repository header links
  `sydia://source?url=…&suite=…&components=…&label=…` (Sydia opens its own
  confirmation sheet; nothing is added from the browser) and every package
  card links `sydia://queue?install=<name>` (Install with Sydia) and
  `sydia://package?name=<name>` (View in Sydia). Query values are RFC 3986
  percent-encoded.
- **Root repositories.** When `root_repo` names the displayed repository, the
  copyable source line is `deb [signed-by=…] https://your.host/ stable main`
  (no `/{repo}/` segment), the keyring link is `/sydia-archive-keyring.gpg`,
  and the `sydia://source` link carries the bare `https://your.host` URL.
- **No e-mail addresses on the page.** Maintainers are shown by display name
  only (`Name <user@example.com>` → `Name`), so edge e-mail obfuscation
  features have nothing to rewrite and the page stays clean under the
  script-free CSP.
- **One page per package with version history.** The home page lists each
  package name once (latest version, with an "N versions" note); every card
  links to `/packages/<name>`, which shows the latest release, its actions and
  the complete version history (newest first, one row per version and
  architecture, only the newest marked "Latest"). Non-HTML clients get a JSON
  summary from `/packages/<name>`.
- **Read-only.** The website never accepts input, never exposes the management
  API, never lists directories and never reveals `.sydia/` metadata. Raw
  metadata (dependencies, file paths, sizes, `Release`/`Packages` links) sits
  behind collapsed "Technical details" / "Use this repository with APT"
  panels.

## Reverse proxy and TLS

`sydia-server` speaks plain HTTP and binds `127.0.0.1:8787` by default. **Do
not expose it directly to the internet**; terminate TLS at a reverse proxy and
proxy to the loopback listener. Set the proxy's request-body limit to at least
`max_upload_bytes` (plus a little headroom), and forward the raw request body
unchanged.

No CORS headers are emitted; browsers are not a supported client for the
management API.

### Caddy

```caddyfile
repo.example.com {
    # allow uploads as large as the server accepts (128 MiB default)
    request_body {
        max_size 140MB
    }
    reverse_proxy 127.0.0.1:8787
}
```

Caddy obtains and renews certificates automatically and forwards `HEAD`,
`GET`, `PUT`, `POST` and `DELETE` with the `Authorization` header intact.

### nginx

```nginx
server {
    listen 443 ssl http2;
    server_name repo.example.com;

    ssl_certificate     /etc/letsencrypt/live/repo.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/repo.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;

    # at least max_upload_bytes (128 MiB default)
    client_max_body_size 140m;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_request_buffering on;
        proxy_read_timeout 120s;
    }
}

server {
    listen 80;
    server_name repo.example.com;
    return 301 https://$host$request_uri;
}
```

Both proxies pass the server's own security headers and `Content-Type` values
through unchanged; do not add HTML error pages for API paths if you can avoid
it (the server always answers with JSON, and proxies should preserve that for
HTTP responses they do not generate themselves).

## GPG signing

```toml
[signing]
key_id = "0123456789ABCDEF0123456789ABCDEF01234567"
```

With signing configured, every publish, delete and rebuild produces:

- `dists/<suite>/InRelease` — clearsigned `Release` (SHA-256 digest);
- `dists/<suite>/Release.gpg` — ASCII-armored detached signature of `Release`;
- `<repo>/sydia-archive-keyring.gpg` — the binary public keyring of `key_id`,
  served at `/{repo}/sydia-archive-keyring.gpg` (or `/sydia-archive-keyring.gpg`
  when the repo is the `root_repo`) and linked from the website.

### Creating a signing key

```sh
# GNUPGHOME must be readable (and writable for gpg-agent sockets) by the
# service user. With StateDirectory=sydia and ProtectHome=yes, use
# /var/lib/sydia/gnupg and pass Environment=GNUPGHOME=/var/lib/sydia/gnupg.
install -d -m 700 -o sydia -g sydia /var/lib/sydia/gnupg

runuser -u sydia -- env GNUPGHOME=/var/lib/sydia/gnupg \
  gpg --batch --generate-key <<'EOF'
%no-protection
Key-Type: RSA
Key-Length: 4096
Key-Usage: sign
Name-Real: Sydia Repository Signing Key
Name-Email: repo@sydia.dev
Expire-Date: 0
%commit
EOF

# Fingerprint -> key_id in sydia-server.toml
runuser -u sydia -- env GNUPGHOME=/var/lib/sydia/gnupg gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/{print $10; exit}'
```

`%no-protection` keeps the key usable unattended: `gpg` runs with `--batch --yes
--no-tty --pinentry-mode error`, so a passphrase-protected key would fail closed
instead of prompting. Keep the host and the private keyring protected
accordingly, and back the key up.

### Trusting the repository on clients

```sh
sudo install -d -m 755 /etc/apt/keyrings
curl -fsSL https://repo.example.com/sydia-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/sydia.gpg >/dev/null
sudo chmod 644 /etc/apt/keyrings/sydia.gpg
echo "deb [signed-by=/etc/apt/keyrings/sydia.gpg] https://repo.example.com/ stable main" \
  | sudo tee /etc/apt/sources.list.d/sydia.list
sudo apt update
```

(With `root_repo = "main"` there is no `/main/` segment; on a multi-repo
server without `root_repo`, the URLs are `/main/sydia-archive-keyring.gpg` and
`https://repo.example.com/main/`.)

Verify manually with `gpg --show-keys /etc/apt/keyrings/sydia.gpg` and
`gpg --verify InRelease` after importing the keyring into a clean
`GNUPGHOME`. Sydia itself verifies the `Release` checksums over HTTPS; full
OpenPGP verification inside the app is on its roadmap.

### Operational rules

- Uses the system `gpg` binary found on `PATH`; arguments are passed as an
  array, never through a shell.
- `gpg` needs access to the keyring of the user running `sydia-server`
  (`GNUPGHOME`). When running under systemd with `ProtectHome=yes`, point
  `GNUPGHOME` at a directory the service can read and write (the example unit
  below uses `Environment=GNUPGHOME=/var/lib/sydia/gnupg`, which is already
  inside `ReadWritePaths=/var/lib/sydia`).
- Signing or keyring export failure aborts the publish, delete or rebuild
  request with `500 signing_failed`; previously published indexes remain
  untouched, and unsigned indexes are never published while signing is
  configured.
- Removing signing configuration and rebuilding removes `InRelease`,
  `Release.gpg` and the keyring.
- Tests: `tests/signing.rs` generates a throwaway key in a temporary
  `GNUPGHOME`, signs a repository, verifies `InRelease`, `Release.gpg` and the
  exported keyring with `gpg --verify`, checks that a tampered Release fails
  verification, and exercises the website's signed mode (skipped only when
  `gpg` is not installed).

## systemd unit example

```ini
# /etc/systemd/system/sydia-server.service
[Unit]
Description=Sydia APT repository server
Documentation=https://github.com/stev3fvcks/sydia-server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sydia
Group=sydia
ExecStart=/usr/local/bin/sydia-server --config /etc/sydia/sydia-server.toml
Restart=on-failure
RestartSec=2
# GPG signing home (mode 700, owned by the service user); inside data_dir so
# it stays writable under ProtectSystem=strict.
Environment=GNUPGHOME=/var/lib/sydia/gnupg
ReadWritePaths=/var/lib/sydia

# Token: /etc/sydia/token owned root:sydia mode 0640, referenced by
# admin_token_file in the config. Alternatively use an EnvironmentFile
# (mode 0600) containing SYDIA_ADMIN_TOKEN=... .
StateDirectory=sydia
StateDirectoryMode=0750
WorkingDirectory=/var/lib/sydia

# Hardening (relax only if GPG signing needs access to a keyring path).
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
```

`data_dir` in the config should be `/var/lib/sydia`, matching
`StateDirectory=sydia`. The service binds an unprivileged port (8787), so no
extra capabilities are needed. The unit points `GNUPGHOME` at
`/var/lib/sydia/gnupg` (mode 700, owned by the service user) so signing works
inside the hardened sandbox.

## Docker usage

```sh
docker build -t sydia-server:0.1.0 .

# generate the admin token once and keep it somewhere safe
export SYDIA_ADMIN_TOKEN="$(openssl rand -hex 32)"

docker run -d --name sydia-server \
  -p 127.0.0.1:8787:8787 \
  -v sydia-data:/var/lib/sydia \
  -v "$PWD/sydia-server.toml:/etc/sydia/sydia-server.toml:ro" \
  -e SYDIA_ADMIN_TOKEN \
  sydia-server:0.1.0
```

The image is multi-stage (`rust:1.85-bookworm` builder → `debian:bookworm-slim`
runtime), runs as the non-root user `sydia` (uid/gid 10001), stores data in the
`/var/lib/sydia` volume and expects the config at the path given by `CMD`
(`/etc/sydia/sydia-server.toml`). Override the command to change the listen
address or config path:

```sh
docker run ... sydia-server:0.1.0 --config /etc/sydia/sydia-server.toml --listen 0.0.0.0:8787
```

When the container listens on `0.0.0.0`, publish the port only on loopback
(`-p 127.0.0.1:8787:8787`) or behind your TLS proxy. The runtime image
includes `gnupg` for optional signing; mount a keyring and set `GNUPGHOME` if
you sign inside the container.

`admin_token_file` inside a container is often simpler than an environment
variable: mount a file and set `admin_token_file = "/etc/sydia/token"`.

## Security

See [`SECURITY.md`](SECURITY.md) for the full threat model, reporting process
and known limitations. The short version:

- No HTML is ever generated or returned; errors are JSON with static strings.
- Admin endpoints require a 32+ character bearer token compared in constant
  time via SHA-256 digests; the token is never logged.
- Uploads are capped by `max_upload_bytes`, parsed by a strict archiver that
  never decompresses package data and caps control-archive decompression at
  8 MiB.
- Every path segment must match `[A-Za-z0-9_.+~:-]+` and must not start with
  `.`; the resolved file is canonicalized and required to be a regular file
  inside the canonical repository root.
- Index signing fails closed; TLS is expected to be terminated by a reverse
  proxy.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Source layout:

| Path | Contents |
| --- | --- |
| `src/main.rs` | CLI, tracing, token resolution, server startup and shutdown |
| `src/config.rs` | TOML config model and validation |
| `src/token.rs` | Token resolution, validation, digest and constant-time verify |
| `src/deb.rs` | Strict `ar` + `.deb` + control tar parser |
| `src/deb822.rs` | Control-field parser and serializer |
| `src/version.rs` | Debian version grammar and `dpkg` ordering |
| `src/hashes.rs` | MD5 / SHA1 / SHA256 / SHA512 helpers |
| `src/model.rs` | Package metadata and API summary types |
| `src/index.rs` | `Packages*`, `by-hash` and `Release` generation |
| `src/sign.rs` | `gpg` invocation (clearsign + detached) |
| `src/store.rs` | On-disk layout, publish/delete/rebuild, atomic swaps, locking |
| `src/security.rs` | Path-segment validation and security header list |
| `src/error.rs` | JSON error envelope and static error catalogue |
| `src/api.rs` | `/api/v1` handlers |
| `src/apt.rs` | `/healthz` and public APT file serving |
| `src/server.rs` | Router, auth middleware, headers, logging, fallbacks |
| `src/state.rs` | Shared `AppState` (config, store, token digest) |
| `tests/parser.rs` | `.deb` parser tests with Rust-built fixtures |
| `tests/router.rs` | Router tests via `tower::ServiceExt::oneshot` |
| `docs/repository-layout.md` | On-disk layout, client configuration, signing guide |

Tests build `.deb` fixtures in Rust (`ar` + `tar` + gzip/xz); nothing shells
out to `dpkg-deb`, and no test depends on `gpg` being installed or on process
environment variables.

## Known limitations

- Uploads are buffered in memory up to `max_upload_bytes` per concurrent
  request; pair a generous limit with proxy-level rate limits.
- One repository root per server process; state lives on the local filesystem
  and is not replicated across nodes.
- No range requests, no conditional requests (`ETag` / `If-Modified-Since`),
  no compression on the fly (pre-compressed `Packages.gz`/`Packages.xz` are
  served).
- `Architecture: all` packages are not duplicated into per-architecture
  indexes (exact-match indexing).
- GPG signing has no passphrase support and relies on the system `gpg` binary
  and its keyring.
- Single-process locking: do not run two `sydia-server` processes against the
  same `data_dir`.

## License

Licensed under the **GNU Affero General Public License v3.0 or later**
(`AGPL-3.0-or-later`). See [`LICENSE`](LICENSE).
