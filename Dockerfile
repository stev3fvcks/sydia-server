# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Build stage: static-ish Rust binary with the bundled liblzma from xz2.
# ---------------------------------------------------------------------------
FROM rust:1.85-bookworm AS builder

WORKDIR /build

# Compile the dependency graph first so source-only changes stay fast.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf '\n' > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
# Rebuild the crate itself (dependencies are already compiled above).
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

# ---------------------------------------------------------------------------
# Runtime stage: Debian slim, non-root user, no build toolchain.
# `gnupg` is only used when [signing] is configured; ca-certificates keeps
# outbound TLS working if you add a signing helper that needs it.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="sydia-server" \
      org.opencontainers.image.description="Secure, dependency-light APT repository server for modern jailbreak/Cydia-style repositories" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates gnupg \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 sydia \
    && useradd --system --uid 10001 --gid sydia --home-dir /var/lib/sydia --shell /usr/sbin/nologin sydia \
    && mkdir -p /var/lib/sydia /etc/sydia \
    && chown -R sydia:sydia /var/lib/sydia /etc/sydia \
    && chmod 0750 /var/lib/sydia /etc/sydia

COPY --from=builder /build/target/release/sydia-server /usr/local/bin/sydia-server
COPY --from=builder /build/sydia-server.example.toml /etc/sydia/sydia-server.example.toml

USER sydia:sydia
WORKDIR /var/lib/sydia
VOLUME ["/var/lib/sydia"]

# The server only speaks HTTP; publish it through a TLS-terminating proxy.
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/sydia-server"]
CMD ["--config", "/etc/sydia/sydia-server.toml"]
