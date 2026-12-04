# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Match rust-toolchain.toml and use the same Debian release in both stages.
# Both digests identify image indexes with Linux amd64 and arm64 entries.
FROM docker.io/library/rust:1.97.1@sha256:b1b3c9c0d921d7fa0a6d1f9ec7e4eab87f8c8ec97644c3d791450f131dec813f AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo/config.toml .cargo/config.toml
COPY crates/ crates/
COPY xtask/ xtask/
RUN cargo build --locked --release -p granary-cli -p granary-server

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime
LABEL org.opencontainers.image.source="https://github.com/granaryfs/granary"
COPY --from=build /src/target/release/gran /src/target/release/granary-server /usr/local/bin/
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY README.md LICENSING.md LICENSE-APACHE LICENSE-AGPL /usr/share/doc/granary/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gran"]
CMD ["thresh", "/usr/share/doc/granary/README.md"]

FROM runtime AS demo
USER 0:0
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/granary-demo.sh /usr/local/bin/granary-demo
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/granary-demo"]
CMD []

# Keep builds without --target on the regular runtime image.
FROM runtime AS release
