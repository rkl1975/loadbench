# syntax=docker/dockerfile:1

FROM rust:1.100-alpine AS builder
RUN apk add --no-cache build-base musl-dev
WORKDIR /src
COPY . .

ARG CARGO_FEATURES=""
RUN if [ -n "$CARGO_FEATURES" ]; then \
      cargo build --release --locked -p loadbench-cli --features "$CARGO_FEATURES"; \
    else \
      cargo build --release --locked -p loadbench-cli; \
    fi \
    && cp target/release/loadbench /usr/local/bin/loadbench

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /usr/local/bin/loadbench /usr/local/bin/loadbench
VOLUME ["/data"]
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/loadbench"]
