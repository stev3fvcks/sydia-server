# Changelog

All notable changes to `sydia-server` are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
