export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")

default:
    @just --list

clean:
    cargo clean

hygiene:
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py

test-fast:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${EPHEMERAL:-0}" == "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-test-fast.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    cargo fmt --all -- --check
    cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    cargo test --workspace --exclude loadbench-operator --lib --all-features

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

    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    cargo fmt --all -- --check
    cargo clippy --workspace --exclude loadbench-operator --all-targets -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --no-default-features -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features protocols -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features http3 -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features telemetry -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features scripting -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features wasm-hooks -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features object-store -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features mcp -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features cluster -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features llm -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features dashboard -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features tui -- -D warnings
    cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    cargo clippy -p loadbench-operator --all-targets -- -D warnings
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --no-default-features
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features protocols
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features http3
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features telemetry
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features scripting
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features wasm-hooks
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features object-store
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features mcp
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features cluster
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features llm
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features dashboard
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --features tui
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --all-features
    rm -f "${bin_path}"
    cargo test -p loadbench-operator
    cargo deny check
    cargo check --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories
