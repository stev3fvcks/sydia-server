# Contributing to sydia-server

Thanks for helping improve Sydia's APT repository server. Bug reports, fixes,
tests and documentation improvements are all welcome.

## Ground rules

- Be respectful and constructive. Harassment or discrimination is not
  tolerated.
- **Do not report security vulnerabilities in public issues or pull requests.**
  Follow [`SECURITY.md`](SECURITY.md) instead.
- By contributing, you agree that your contributions are licensed under the
  GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`), the
  same license as this project.
- Keep the security properties intact. See the "Invariants" section below.

## Getting started

You need a recent stable Rust toolchain (1.80+, edition 2021) and `cargo`. A C
compiler is only needed to build the bundled liblzma used by `xz2`, which
`cargo` handles automatically.

```sh
git clone https://github.com/stev3fvcks/sydia-server.git
cd sydia-server
cargo test
cargo run -- --config sydia-server.example.toml
```

For a quick manual run, copy the example config, point `data_dir` and
`admin_token_file` somewhere writable, and export a token:

```sh
cp sydia-server.example.toml sydia-server.toml
export SYDIA_ADMIN_TOKEN="$(openssl rand -hex 32)"
cargo run -- --config sydia-server.toml --listen 127.0.0.1:8787
```

## Required checks

Every change must pass these before review (CI runs the same set on
`ubuntu-latest`):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release --locked
```

- Format with `cargo fmt --all`.
- Clippy warnings are errors; do not add `#[allow(...)]` without a comment
  explaining why.
- New behaviour needs tests. Parser changes belong in `tests/parser.rs`,
  router/API changes in `tests/router.rs`, and pure helpers in unit tests next
  to the code.
- Tests must not depend on the network, on `gpg` being installed, or on
  mutating process environment variables. Build `.deb` fixtures with the
  helpers in `tests/common/mod.rs` (or extend them) instead of shelling out to
  `dpkg-deb`.
- Update `README.md`, `docs/repository-layout.md`, `SECURITY.md` or
  `CHANGELOG.md` when behaviour, configuration keys, API shapes or error codes
  change.

## Invariants to preserve

When changing code, keep these properties true and add a test that would fail
if they regress:

1. **No HTML, ever.** No response may use a `text/html` content type or contain
   HTML. Errors use the JSON envelope with static `code` and `message`
   strings; raw request data (paths, package fields, headers, tool stderr) is
   never reflected.
2. **Static error catalogue.** Add new errors to `src/error.rs` (and
   `DebError::message`) as `&'static str`; do not interpolate input.
3. **JSON rejection handling.** Path, query and body extractors are wrapped so
   axum's plain-text rejections never reach clients. Handlers take
   `Result<Path<...>, PathRejection>` and `RawQuery`; uploads read the body
   manually with `axum::body::to_bytes(body, limit)`.
4. **Every response is hardened.** Security headers are applied by the outer
   middleware in `src/server.rs`; if you add a route or fallback it must still
   flow through `build_router`.
5. **Path segments are validated before filesystem access.** Only
   `[A-Za-z0-9_.+~:-]+` segments not starting with `.` are accepted, and the
   canonicalized target must be a regular file inside the canonical repo root.
6. **Uploads are bounded and strictly parsed.** Never add unbounded reads or
   decompression; control data is capped at 8 MiB, control files at 1 MiB, and
   `data.tar*` is never decompressed.
7. **Fail closed.** Missing/short tokens abort startup. Signing failures abort
   the operation and leave previous indexes untouched. Failed rebuilds roll
   back stored archives/metadata.
8. **Mutations are serialized per repository** and index trees are staged in
   `.sydia/tmp/` before being swapped into `dists/`.
9. **Secrets stay out of logs.** Do not log tokens, `Authorization` headers,
   request bodies or query strings; use the existing `sanitize_for_log` helper
   for paths.

## Code style

- Follow the surrounding code; keep modules focused and error messages static.
- Errors are plain enums with explicit `Display` impls and a static
  `message()` method for anything that can reach a client. Keep client-facing
  messages static.
- Avoid new dependencies unless they are clearly necessary. The project values
  a small, auditable dependency tree. If you add one, pin it in `Cargo.toml`,
  commit the updated `Cargo.lock`, and mention it in the pull request.
- `unsafe` code is not used and should not be introduced without prior
  discussion.
- Documentation, comments and commit messages in English.

## Commit and pull request guidelines

- Keep commits focused and write imperative subject lines ("Add …", "Fix …").
  Body text should explain *why* when it is not obvious.
- Rebase or squash work-in-progress commits before merging when asked.
- In the pull request description, state what changed, how it was tested, and
  any user-visible impact (config, API, on-disk layout, error codes).
- For security-sensitive changes, describe the threat being addressed and the
  regression test that covers it.

## Releases

Maintainers update the version in `Cargo.toml`, add a dated section to
`CHANGELOG.md`, run the full check suite, build the release binary and tag the
release.
