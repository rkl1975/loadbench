export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")
optional_features := "protocols http3 telemetry scripting wasm-hooks object-store mcp cluster llm dashboard tui"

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
    for feat in {{optional_features}}; do
      cargo clippy --workspace --exclude loadbench-operator --all-targets --features "${feat}" -- -D warnings
    done
    cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    cargo clippy -p loadbench-operator --all-targets -- -D warnings
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --no-default-features
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator
    for feat in {{optional_features}}; do
      rm -f "${bin_path}"
      cargo test --workspace --exclude loadbench-operator --features "${feat}"
    done
    rm -f "${bin_path}"
    cargo test --workspace --exclude loadbench-operator --all-features
    rm -f "${bin_path}"
    cargo test -p loadbench-operator
    cargo deny check
    cargo check --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories
