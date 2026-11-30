FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The cache mounts keep downloaded crates and compiled dependencies between local
# builds, so a source or lock-file change rebuilds only what changed. The binary
# leaves the mount in the same step. CI builds outside Docker (Dockerfile.package).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=portless-client-target,target=/src/target,sharing=locked \
    cargo build --release --locked \
  && cp target/release/portless-daemon /portless-daemon

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
LABEL org.opencontainers.image.source="https://github.com/CRBL-Technologies/portless-client"

RUN useradd --system --uid 10001 --home /var/lib/portless portless \
  && mkdir -p /var/lib/portless \
  && chown -R portless:portless /var/lib/portless

USER portless
COPY --from=build /portless-daemon /usr/local/bin/portless-daemon
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=5 CMD ["/usr/local/bin/portless-daemon", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/portless-daemon"]
