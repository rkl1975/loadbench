export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")

default:
    @just --list

clean:
    cargo clean

test-fast:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${EPHEMERAL:-0}" == "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-test-fast.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo test --workspace --lib --all-features

verify:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${KEEP_CACHE:-0}" != "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-verify.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    bin_path="${CARGO_TARGET_DIR:-target}/debug/loadbench"

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --no-default-features -- -D warnings
    cargo clippy --workspace --all-targets --features protocols -- -D warnings
    cargo clippy --workspace --all-targets --features http3 -- -D warnings
    cargo clippy --workspace --all-targets --features telemetry -- -D warnings
    cargo clippy --workspace --all-targets --features scripting -- -D warnings
    cargo clippy --workspace --all-targets --features mcp -- -D warnings
    cargo clippy --workspace --all-targets --features cluster -- -D warnings
    cargo clippy --workspace --all-targets --features llm -- -D warnings
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    rm -f "${bin_path}"
    cargo test --workspace --no-default-features
    rm -f "${bin_path}"
    cargo test --workspace
    rm -f "${bin_path}"
    cargo test --workspace --features protocols
    rm -f "${bin_path}"
    cargo test --workspace --features http3
    rm -f "${bin_path}"
    cargo test --workspace --features telemetry
    rm -f "${bin_path}"
    cargo test --workspace --features scripting
    rm -f "${bin_path}"
    cargo test --workspace --features mcp
    rm -f "${bin_path}"
    cargo test --workspace --features cluster
    rm -f "${bin_path}"
    cargo test --workspace --features llm
    rm -f "${bin_path}"
    cargo test --workspace --all-features
    cargo deny check
