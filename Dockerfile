# syntax=docker/dockerfile:1
FROM rust:alpine AS builder
ARG FEATURES=""
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY src ./src
# Cargo skips sources older than the cached build, as after a git checkout: touch them.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    find src -type f -exec touch {} + \
    && TARGET="$(rustc -vV | sed -n 's/^host: //p')" \
    && CARGO_PROFILE_RELEASE_STRIP=false \
       cargo build --release --locked --target "$TARGET" --features "$FEATURES" \
    && BINARY="target/$TARGET/release/SAS" \
    && UNDEFINED="$(nm -u "$BINARY")" \
    && { [ -z "$UNDEFINED" ] || { echo "undefined symbols (no libc to provide them):" "$UNDEFINED"; exit 1; }; } \
    && strip -o /SAS "$BINARY"

FROM scratch
COPY --from=builder /SAS /SAS
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=4 \
  CMD ["/SAS", "healthcheck"]
ENTRYPOINT ["/SAS"]
