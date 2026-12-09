FROM docker.io/library/rust:1.98-bookworm AS build
ARG CARGO_BUILD_JOBS=4
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM docker.io/library/debian:trixie-slim
LABEL org.opencontainers.image.licenses="Apache-2.0"
ARG RUNTIME_PACKAGE_REFRESH
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install --no-install-recommends -y ca-certificates curl nftables python3 util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/soulsteads-agent-gateway /usr/local/bin/
COPY scripts/restricted-network.sh /usr/local/bin/restricted-network
COPY gateway.example.json /etc/agent-gateway/gateway.json
COPY LICENSE NOTICE /usr/share/doc/soulsteads-agent-gateway/
USER 65534:65534
CMD ["soulsteads-agent-gateway", "/etc/agent-gateway/gateway.json"]
