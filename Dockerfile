# syntax=docker/dockerfile:1

FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS builder
RUN apk add --no-cache build-base musl-dev
WORKDIR /src
COPY . .

ENV RUSTFLAGS="-C target-feature=+crt-static"
ARG TARGETARCH
ARG CARGO_FEATURES="all"
ARG CARGO_PROFILE_RELEASE_LTO="thin"
ARG CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"
RUN --mount=type=cache,id=loadbench-cargo-registry-${TARGETARCH:-default},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=loadbench-cargo-git-${TARGETARCH:-default},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=loadbench-target-${TARGETARCH:-default},target=/src/target,sharing=locked \
    { [ -n "${CARGO_PROFILE_RELEASE_LTO:-}" ] || unset CARGO_PROFILE_RELEASE_LTO; } \
    && { [ -n "${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-}" ] || unset CARGO_PROFILE_RELEASE_CODEGEN_UNITS; } \
    && RUST_TARGET="$(uname -m)-unknown-linux-musl" \
    && if [ "$CARGO_FEATURES" = "all" ]; then \
         cargo build --release --locked --target "$RUST_TARGET" -p loadbench-cli --all-features; \
       elif [ -n "$CARGO_FEATURES" ]; then \
         cargo build --release --locked --target "$RUST_TARGET" -p loadbench-cli --features "$CARGO_FEATURES"; \
       else \
         cargo build --release --locked --target "$RUST_TARGET" -p loadbench-cli; \
       fi \
    && cp "target/$RUST_TARGET/release/loadbench" /usr/local/bin/loadbench \
    && (! ldd /usr/local/bin/loadbench 2>&1 | grep -q '=>') \
    && mkdir -p /data /certs && chown 65532:65532 /data /certs

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=builder /usr/local/bin/loadbench /usr/local/bin/loadbench
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder --chown=65532:65532 /certs /certs
VOLUME ["/data"]
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/loadbench"]
