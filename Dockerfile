# syntax=docker/dockerfile:1
#
# Final image = static musl binary + nft + ca-certs, nothing else (CADRAGE §11).

FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev gcc make
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
# BuildKit caches to speed up rebuilds. The binary is copied out of the cache to
# /SAS since the /app/target cache is not persisted in the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release && cp target/release/SAS /SAS

FROM alpine:3.20
RUN apk add --no-cache nftables ca-certificates \
    # Remove the busybox `ip` applet: SAS configures networking via netlink only;
    # `nft` must be the only network binary available.
    && rm -f /sbin/ip /usr/sbin/ip
COPY --from=builder /SAS /usr/local/bin/SAS
# Docker healthcheck: /health returns 200 when handshake is fresh and public IP is known.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=4 \
  CMD wget -q -O- http://127.0.0.1:8000/health >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/usr/local/bin/SAS"]
