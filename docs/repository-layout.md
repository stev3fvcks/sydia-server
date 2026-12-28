# Repository layout and client setup

This note describes what `sydia-server` writes to disk, how that maps to URLs,
and how APT clients (Sileo, Zebra, Cydia, `apt`/`apt-get`) should be pointed at
a repository.

## On-disk layout

Everything for one repository lives under `<data_dir>/<repo>/`:

```text
<data_dir>/<repo>/
├── pool/
│   └── <component>/<first-char-of-name>/<name>/<name>_<version>_<architecture>.deb
├── .sydia/
│   ├── metadata/
│   │   └── <name>__<version>__<architecture>.json   # server-owned package record
│   └── tmp/                                          # scratch space for atomic swaps
├── sydia-archive-keyring.gpg       # public keyring, only when [signing] is configured
└── dists/
    └── <suite>/
        ├── Release
        ├── InRelease          # only when [signing] key_id is configured
        ├── Release.gpg        # only when [signing] key_id is configured
        └── <component>/
            └── binary-<arch>/
                ├── Packages
                ├── Packages.gz
                ├── Packages.xz
                └── by-hash/
                    └── SHA256/<sha256-of-file>
```

* `pool/` holds the uploaded `.deb` files byte-for-byte. The path uses the
  first character of the package name as a fan-out prefix
  (`pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb`).
* `.sydia/metadata/` holds one JSON record per package: the control fields in
  their original order plus the server-computed size, MD5/SHA1/SHA256/SHA512,
  pool filename and component. It is the source of truth for index generation.
* `dists/` is **generated output**. Never edit it by hand; every publish,
  delete and rebuild replaces the whole tree atomically (staged in
  `.sydia/tmp/` and swapped in). `.sydia/` is never reachable over HTTP.
* `sydia-archive-keyring.gpg` is the binary public key exported from `gpg`
  when `[signing] key_id` is set. It is swapped in the same critical section as
  `dists/`, removed again when signing is disabled, and served at
  `/{repo}/sydia-archive-keyring.gpg`.
* New packages are always stored in the repository's first configured
  component. Additional components can be configured and their index files are
  generated (empty unless metadata says otherwise).

## URL mapping

For a repository named `main`:

| File on disk | Public URL |
| --- | --- |
| `dists/stable/Release` | `GET /main/dists/stable/Release` |
| `dists/stable/InRelease` | `GET /main/dists/stable/InRelease` |
| `dists/stable/Release.gpg` | `GET /main/dists/stable/Release.gpg` |
| `dists/stable/main/binary-iphoneos-arm64/Packages` | `GET /main/dists/stable/main/binary-iphoneos-arm64/Packages` |
| `.../Packages.gz`, `.../Packages.xz` | same path with `.gz` / `.xz` |
| `.../by-hash/SHA256/<hex>` | `GET /main/dists/stable/main/binary-iphoneos-arm64/by-hash/SHA256/<hex>` |
| `pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb` | `GET /main/pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb` |
| `sydia-archive-keyring.gpg` | `GET /main/sydia-archive-keyring.gpg` (only when signed) |

When `[website] enabled = true` (off by default), `GET /` returns the
repository website to clients sending `Accept: text/html` and a JSON index to
everyone else; `/assets/website.css?v=<version>` is the only stylesheet it
loads. The home page shows one card per package name (latest version);
`GET /packages/{name}` renders the package page with the full version history
(newest first, one row per version and architecture) as HTML for browsers or a
JSON summary for other clients. Unknown packages and disabled websites answer
JSON 404.

### `root_repo`: serving a repository at the host root

By default a repository is addressed as `https://host/<repo>/…`. Setting
`root_repo = "main"` additionally serves that repository with no `/<repo>/`
segment:

| On disk (`<data_dir>/main/`) | Root URL (`root_repo = "main"`) | Named URL |
| --- | --- | --- |
| `dists/stable/InRelease` | `GET /dists/stable/InRelease` | `GET /main/dists/stable/InRelease` |
| `dists/stable/main/binary-iphoneos-arm64/Packages` | `GET /dists/stable/main/binary-iphoneos-arm64/Packages` | `GET /main/dists/…` |
| `pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb` | `GET /pool/main/d/demo/demo_1.0-1_iphoneos-arm64.deb` | `GET /main/pool/…` |
| `sydia-archive-keyring.gpg` | `GET /sydia-archive-keyring.gpg` | `GET /main/sydia-archive-keyring.gpg` |

Client source line for a signed root repository:

```text
deb [signed-by=/etc/apt/keyrings/sydia.gpg] https://host/ stable main
```

The management API is unchanged (`/api/v1/repos/main/…`). Root-level routes
return JSON 404 when `root_repo` is not configured.

Only those file shapes are served. There are no directory listings, and paths
such as `/main/dists/stable/` or `/main/pool/` are rejected with JSON errors.

## Configuring APT clients (dists layout)

`sydia-server` publishes a **dists** (archive) layout, not a flat repository.
A client source line therefore names the repository, the suite and one or more
components:

```text
deb [trusted=yes] https://repo.example.com/main stable main
```

* `https://repo.example.com/main` — scheme, host, and the repository name.
  APT appends `dists/stable/Release` and then resolves each `Filename:` in
  `Packages` relative to `https://repo.example.com/main/`.
* `stable` — the suite (must be one of the configured `suites`).
* `main` — the component (must be one of the configured `components`).

A **flat** source line such as `deb [trusted=yes] https://repo.example.com/main ./`
does **not** work with this server: a flat repository expects a top-level
`Packages` file, which is never generated. Use the dists form above.

For jailbreak devices, pin the architecture explicitly so APT does not ask for
host architectures such as `amd64`/`arm64`:

```text
deb [arch=iphoneos-arm64 trusted=yes] https://repo.example.com/main stable main
```

Sileo, Zebra and Cydia accept the same `deb [options] url suite component`
format in their Sources / repo URLs. When a GUI asks for separate fields:

| Field | Value |
| --- | --- |
| URL / Repo | `https://repo.example.com/main` |
| Distribution / Suite | `stable` |
| Section / Component | `main` |
| Architectures | `iphoneos-arm64, iphoneos-arm` |

### `Architecture: all` packages

Indexes use **exact** architecture matching: a package with
`Architecture: all` is written only to
`dists/<suite>/<component>/binary-all/Packages`, never duplicated into every
architecture's `Packages` file. If you publish arch-independent packages and
want device clients to see them, add `all` to the repository's `architectures`
list and to the client's architecture list, for example:

```text
deb [arch=iphoneos-arm64,iphoneos-arm,all trusted=yes] https://repo.example.com/main stable main
```

Repositories that only ship device-specific architectures do not need this.

## `[trusted=yes]` versus signed repositories

`[trusted=yes]` disables APT's signature check for the source. It is the
quickest way to get started, and it is the only option while signing is not
configured — the server never writes `InRelease` or `Release.gpg` in that mode.

For anything public or long-lived, sign the indexes:

1. Create a dedicated signing key on the server (or import an existing one):

   ```sh
   # GNUPGHOME must be accessible to the service user; see README "GPG signing".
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
   runuser -u sydia -- env GNUPGHOME=/var/lib/sydia/gnupg \
     gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/{print $10; exit}'
   ```

2. Put the key id (or full fingerprint) in the config and restart:

   ```toml
   [signing]
   key_id = "0123456789ABCDEF0123456789ABCDEF01234567"
   ```

   Signing is performed by the system `gpg` binary with
   `--batch --yes --no-tty --pinentry-mode error --digest-algo SHA256`. There
   is no passphrase support: the key must be usable by gpg-agent without an
   interactive prompt (an unprotected key, as generated above). If `gpg` is
   missing, the key is unusable or signing fails for any reason, the
   publish/rebuild/delete request fails with `500 signing_failed` and the
   previously published indexes stay untouched.

3. The server exports the public keyring itself on every rebuild and serves it
   at `/{repo}/sydia-archive-keyring.gpg`; the website prints the exact client
   commands. On Debian-derived devices:

   ```sh
   sudo install -d -m 755 /etc/apt/keyrings
   curl -fsSL https://repo.example.com/main/sydia-archive-keyring.gpg \
     | sudo tee /etc/apt/keyrings/sydia.gpg >/dev/null
   sudo chmod 644 /etc/apt/keyrings/sydia.gpg

   deb [arch=iphoneos-arm64 signed-by=/etc/apt/keyrings/sydia.gpg] https://repo.example.com/main stable main
   ```

4. Trigger a rebuild (`POST /api/v1/repos/main/rebuild`) or publish a package.
   `InRelease` (cleartext signature), `Release.gpg` (armored detached
   signature) and `sydia-archive-keyring.gpg` are written together and served
   over HTTP. Verify with `gpg --verify` in a clean `GNUPGHOME` that imported
   the fetched keyring.

Removing `[signing] key_id` and rebuilding deletes `InRelease`, `Release.gpg`
and `sydia-archive-keyring.gpg`: stale signatures and keys never survive an
unsigned rebuild.

> Clients using `[trusted=yes]` or a globally trusted keyring do not pin a
> specific key. Pinning the key via `signed-by` (above) or an APT preferences
> file is recommended so other keys in the trusted keyring cannot sign for
> this repository.

## What a client fetches, step by step

1. `GET /main/dists/stable/InRelease` (or `Release` + `Release.gpg`).
2. Reads `Architectures:` and `Components:` and fetches, for each architecture
   the client cares about, `main/binary-<arch>/Packages.xz` (falling back to
   `.gz` or plain `Packages`) relative to `dists/stable/`.
3. Verifies each file's size and SHA-256 (and MD5/SHA1/SHA512) against the
   `SHA256:` / `MD5Sum:` / `SHA1:` / `SHA512:` sections of `Release`.
   `by-hash/SHA256/<hex>` copies are also generated so APT can fetch
   content-addressed variants when it wants to.
4. Downloads `Filename:` values (`pool/...deb`) relative to
   `https://repo.example.com/main/` and verifies them against the stanza's
   `Size` and digest fields.

## Manual publishing walkthrough

```sh
export SYDIA_TOKEN="$(cat /etc/sydia/token)"

# 1. Validate / upload a package (first configured component is used)
sha256sum demo_1.0-1_iphoneos-arm64.deb
curl -fsS -X PUT \
  -H "Authorization: Bearer $SYDIA_TOKEN" \
  -H "Content-Type: application/vnd.debian.binary-package" \
  -H "X-Sydia-SHA256: $(sha256sum demo_1.0-1_iphoneos-arm64.deb | cut -d' ' -f1)" \
  --data-binary @demo_1.0-1_iphoneos-arm64.deb \
  https://repo.example.com/api/v1/repos/main/packages

# 2. Inspect
curl -fsS -H "Authorization: Bearer $SYDIA_TOKEN" \
  https://repo.example.com/api/v1/repos/main/packages

# 3. Fetch what a client sees
curl -fsS https://repo.example.com/main/dists/stable/Release
curl -fsS https://repo.example.com/main/dists/stable/main/binary-iphoneos-arm64/Packages

# 4. Delete a package (indexes are rebuilt)
curl -fsS -X DELETE -H "Authorization: Bearer $SYDIA_TOKEN" \
  https://repo.example.com/api/v1/repos/main/packages/demo/1.0-1/iphoneos-arm64

# 5. Rebuild indexes from metadata; drops records whose .deb is missing
curl -fsS -X POST -H "Authorization: Bearer $SYDIA_TOKEN" \
  https://repo.example.com/api/v1/repos/main/rebuild
```

Older APT versions may not send the `X-Sydia-SHA256` header; it is optional
and only checked when present.
