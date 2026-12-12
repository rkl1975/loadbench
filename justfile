export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")
optional_features := "protocols http3 telemetry scripting wasm-hooks object-store mcp cluster llm dashboard tui"

default:
    @just --list

clean:
    cargo clean

hygiene:
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py

sync-crds:
    cargo run -p loadbench-operator -- --print-crd > deploy/operator/crds.json

check-sync:
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
    cargo check --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check

test-operator:
    cargo clippy -p loadbench-operator --all-targets -- -D warnings
    cargo test -p loadbench-operator

test-crate crate:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v cargo-nextest >/dev/null 2>&1; then
      cargo nextest run -p "{{crate}}" --all-features --no-fail-fast
    else
      cargo test -p "{{crate}}" --all-features
    fi

verify-feature feat:
    #!/usr/bin/env bash
    set -euo pipefail
    bin_path="${CARGO_TARGET_DIR:-target}/debug/loadbench"
    cargo clippy --workspace --exclude loadbench-operator --all-targets --features "{{feat}}" -- -D warnings
    # Remove stale debug binary so integration tests recompile with the requested feature set.
    rm -f "${bin_path}"
    if command -v cargo-nextest >/dev/null 2>&1; then
      cargo nextest run --workspace --exclude loadbench-operator --features "{{feat}}" --no-fail-fast
    else
      cargo test --workspace --exclude loadbench-operator --features "{{feat}}"
    fi

test-fast:
    #!/usr/bin/env bash
    set -euo pipefail
    # Default CARGO_INCREMENTAL=0 so rustc-wrapper = "sccache" works out of the box;
    # callers without sccache can opt in with CARGO_INCREMENTAL=1 just test-fast.
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${EPHEMERAL:-0}" == "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-test-fast.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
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
    run_tests() {
      if command -v cargo-nextest >/dev/null 2>&1; then
        cargo nextest run --no-fail-fast "$@"
      else
        cargo test "$@"
      fi
    }

    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
    cargo fmt --all -- --check
    cargo clippy --workspace --exclude loadbench-operator --all-targets --no-default-features -- -D warnings
    for feat in {{optional_features}}; do
      cargo clippy --workspace --exclude loadbench-operator --all-targets --features "${feat}" -- -D warnings
    done
    cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    cargo clippy -p loadbench-operator --all-targets -- -D warnings
    # Remove stale debug binary before each feature-matrix test leg so CLI integration tests
    # always invoke a binary built with that leg's exact feature set (default = []).
    rm -f "${bin_path}"
    run_tests --workspace --exclude loadbench-operator --no-default-features
    for feat in {{optional_features}}; do
      rm -f "${bin_path}"
      run_tests --workspace --exclude loadbench-operator --features "${feat}"
    done
    rm -f "${bin_path}"
    run_tests --workspace --exclude loadbench-operator --all-features
    rm -f "${bin_path}"
    run_tests -p loadbench-operator
    # cargo-nextest does not run doctests; run them explicitly so local verify matches CI.
    if command -v cargo-nextest >/dev/null 2>&1; then
      cargo test --workspace --exclude loadbench-operator --doc --all-features
      cargo test -p loadbench-operator --doc
    fi
    cargo deny check
    cargo check --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check
