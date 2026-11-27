# syntax=docker/dockerfile:1

FROM rust:1.100-alpine AS builder
RUN apk add --no-cache build-base musl-dev
WORKDIR /src
COPY . .

ENV RUSTFLAGS="-C target-feature=+crt-static"
ARG CARGO_FEATURES=""
RUN RUST_TARGET="$(uname -m)-unknown-linux-musl" \
    && if [ -n "$CARGO_FEATURES" ]; then \
         cargo build --release --locked --target "$RUST_TARGET" -p loadbench-cli --features "$CARGO_FEATURES"; \
       else \
         cargo build --release --locked --target "$RUST_TARGET" -p loadbench-cli; \
       fi \
    && cp "target/$RUST_TARGET/release/loadbench" /usr/local/bin/loadbench \
    && (! ldd /usr/local/bin/loadbench 2>&1 | grep -q '=>') \
    && mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /usr/local/bin/loadbench /usr/local/bin/loadbench
COPY --from=builder --chown=65532:65532 /data /data
VOLUME ["/data"]
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/loadbench"]
