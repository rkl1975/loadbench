# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM rust:1.100-alpine AS builder
ARG TARGETARCH
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .

RUN case "$TARGETARCH" in \
      amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported arch: $TARGETARCH" && exit 1 ;; \
    esac \
    && rustup target add "$RUST_TARGET" \
    && cargo build --release --target "$RUST_TARGET" -p loadbench-cli \
    && cp "target/$RUST_TARGET/release/loadbench" /usr/local/bin/loadbench

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /usr/local/bin/loadbench /usr/local/bin/loadbench
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/loadbench"]
