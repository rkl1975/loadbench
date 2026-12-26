export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")
default_nextest_threads := `if [ "$(uname -s)" = "Darwin" ]; then cpus=$(sysctl -n hw.ncpu 2>/dev/null || echo 4); ram_gb=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 8589934592) / 1073741824 )); else cpus=$(nproc 2>/dev/null || echo 4); ram_gb=$(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo 2>/dev/null || echo 8); ram_gb=${ram_gb:-8}; fi; cap=$(( ram_gb / 2 )); [ "$cap" -lt 2 ] && cap=2; t=$cpus; [ "$t" -gt "$cap" ] && t=$cap; [ "$t" -gt 8 ] && t=8; printf '%s' "$t"`
export NEXTEST_TEST_THREADS := env("NEXTEST_TEST_THREADS", default_nextest_threads)
export CARGO_PROFILE_DEV_DEBUG := env("CARGO_PROFILE_DEV_DEBUG", "0")
export PROPTEST_CASES := env("PROPTEST_CASES", "64")
export PYTHONDONTWRITEBYTECODE := env("PYTHONDONTWRITEBYTECODE", "1")
optional_features := "protocols http3 telemetry scripting wasm-hooks object-store mcp cluster llm dashboard tui"
slim_nextest_filter := "kind(lib) | (package(loadbench-cli) & kind(bin)) | (package(loadbench-mcp) & test(/^object_store_jail::/)) | (package(loadbench-cluster) & test(/^(cost_cap_tests|wasm_bundle_tests)::/)) | (package(loadbench-cli) & test(/^(cli_auth_wasm_regressions|llm_e2e|mixed_protocols_e2e|m10_contract|v04_e2e::tier2_negative::http|v04_e2e::tier3_pairwise)::|(^v04_e2e::tier4_scenarios::t4_06_slim_vs_full_supply_chain_and_feature_gate_audit_matrix$)/))"

default:
    @just --list

doctor:
    ./scripts/setup-dev.sh

setup *args:
    ./scripts/setup-dev.sh --install {{args}}

clean:
    cargo clean

hygiene:
    #!/usr/bin/env bash
    set -euo pipefail
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
    if command -v gitleaks >/dev/null 2>&1 && git rev-parse --verify origin/main >/dev/null 2>&1; then
      ahead="$(git rev-list --count origin/main..HEAD 2>/dev/null || echo 0)"
      if [[ "${ahead}" -gt 0 ]]; then
        (git diff origin/main..HEAD | grep -E '^\+' | grep -vE '^\+\+\+ ' || true) | gitleaks stdin --no-banner
      fi
    fi

doc-check:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${EPHEMERAL:-0}" == "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-doc-check.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    RUSTDOCFLAGS="-D warnings" cargo doc -q --no-deps --workspace --exclude loadbench-operator --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc -q --no-deps --workspace --exclude loadbench-operator --no-default-features
    RUSTDOCFLAGS="-D warnings" cargo doc -q --no-deps -p loadbench-operator

sync-crds:
    cargo run -p loadbench-operator -- --print-crd > deploy/operator/crds.json

check-sync:
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
    cargo check -q --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check

test-operator:
    cargo clippy -q -p loadbench-operator --all-targets -- -D warnings
    cargo test -q -p loadbench-operator

test-crate crate:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v cargo-nextest >/dev/null 2>&1; then
      nextest_term="${TERM:-xterm-256color}"
      [[ "${nextest_term}" == "dumb" ]] && nextest_term="xterm-256color"
      TERM="${nextest_term}" cargo nextest run --no-fail-fast --show-progress=none -p "{{crate}}" --all-features
    else
      cargo test -q -p "{{crate}}" --all-features
    fi

verify-feature feat:
    #!/usr/bin/env bash
    set -euo pipefail
    bin_path="${CARGO_TARGET_DIR:-target}/debug/loadbench"
    cargo clippy -q --workspace --exclude loadbench-operator --all-targets --features "{{feat}}" -- -D warnings
    # Remove stale debug binary so integration tests recompile with the requested feature set.
    rm -f "${bin_path}"
    if command -v cargo-nextest >/dev/null 2>&1; then
      nextest_term="${TERM:-xterm-256color}"
      [[ "${nextest_term}" == "dumb" ]] && nextest_term="xterm-256color"
      TERM="${nextest_term}" cargo nextest run --no-fail-fast --show-progress=none --workspace --exclude loadbench-operator --features "{{feat}}"
    else
      cargo test -q --workspace --exclude loadbench-operator --features "{{feat}}"
    fi

test-fast:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "${EPHEMERAL:-0}" == "1" ]]; then
      # Ephemeral temp target dir starts cold; keep incremental=0 so sccache hits on deps.
      export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
      if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
        tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-test-fast.XXXXXX")"
        export CARGO_TARGET_DIR="${tmp_target}"
        trap 'rm -rf "${tmp_target}"' EXIT
      fi
    else
      # Persistent local ./target: default to incremental builds (bypassing sccache)
      # for ~2x faster inner-loop edits; opt back into sccache with CARGO_INCREMENTAL=0.
      export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-1}"
      if [[ "${CARGO_INCREMENTAL}" == "1" ]]; then
        export RUSTC_WRAPPER=""
      fi
    fi
    python3 scripts/check-hygiene.py
    python3 scripts/check-site.py
    python3 scripts/lint-invariants.py
    cargo fmt --all -- --check
    cargo clippy -q --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    if command -v cargo-nextest >/dev/null 2>&1; then
      nextest_term="${TERM:-xterm-256color}"
      [[ "${nextest_term}" == "dumb" ]] && nextest_term="xterm-256color"
      TERM="${nextest_term}" cargo nextest run --no-fail-fast --show-progress=none --workspace --exclude loadbench-operator --lib --all-features
    else
      cargo test -q --workspace --exclude loadbench-operator --lib --all-features
    fi

verify:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ -z "${CARGO_BUILD_JOBS:-}" ]]; then
      if [[ "$(uname -s)" == "Darwin" ]]; then
        cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
        ram_gb="$(( $(sysctl -n hw.memsize 2>/dev/null || echo 8589934592) / 1073741824 ))"
      else
        cpus="$(nproc 2>/dev/null || echo 4)"
        ram_gb="$(( $(awk '/MemTotal/ {print int($2 / 1048576)}' /proc/meminfo 2>/dev/null || echo 8) ))"
      fi
      ram_cap="$(( ram_gb / 2 ))"
      (( ram_cap < 2 )) && ram_cap=2
      jobs="${cpus}"
      (( jobs > ram_cap )) && jobs="${ram_cap}"
      export CARGO_BUILD_JOBS="${jobs}"
    fi
    if [[ "${KEEP_CACHE:-0}" != "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-verify.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    bin_path="${CARGO_TARGET_DIR:-target}/debug/loadbench"
    run_tests() {
      if command -v cargo-nextest >/dev/null 2>&1; then
        local nextest_term="${TERM:-xterm-256color}"
        [[ "${nextest_term}" == "dumb" ]] && nextest_term="xterm-256color"
        TERM="${nextest_term}" cargo nextest run --no-fail-fast --show-progress=none "$@"
      else
        cargo test -q "$@"
      fi
    }

    just hygiene
    cargo fmt --all -- --check
    cargo clippy -q --workspace --exclude loadbench-operator --all-targets --no-default-features -- -D warnings
    for feat in {{optional_features}}; do
      cargo clippy -q --workspace --exclude loadbench-operator --all-targets --features "${feat}" -- -D warnings
    done
    cargo clippy -q --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings
    cargo clippy -q -p loadbench-operator --all-targets -- -D warnings
    # Run slim unit tests + fail-closed slim integration tests in `just verify` so combined
    # non-operator nextest wall time stays <= 65s; `just verify-matrix` and CI `mode: full`
    # run the full `--no-default-features` integration suite across all crates.
    rm -f "${bin_path}"
    if command -v cargo-nextest >/dev/null 2>&1; then
      run_tests --workspace --exclude loadbench-operator --no-default-features -E '{{slim_nextest_filter}}'
    else
      run_tests --workspace --exclude loadbench-operator --no-default-features
    fi
    rm -f "${bin_path}"
    run_tests --workspace --exclude loadbench-operator --all-features
    rm -f "${bin_path}"
    run_tests -p loadbench-operator
    # cargo-nextest does not run doctests; run them explicitly so local verify matches CI.
    if command -v cargo-nextest >/dev/null 2>&1; then
      cargo test -q --workspace --exclude loadbench-operator --doc --no-default-features
      cargo test -q --workspace --exclude loadbench-operator --doc --all-features
      cargo test -q -p loadbench-operator --doc
    fi
    just doc-check
    cargo deny check
    cargo check -q --manifest-path fuzz/Cargo.toml --bins --locked
    cargo deny --manifest-path fuzz/Cargo.toml check

verify-matrix:
    #!/usr/bin/env bash
    set -euo pipefail
    export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
    if [[ "${KEEP_CACHE:-0}" != "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
      tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-verify-matrix.XXXXXX")"
      export CARGO_TARGET_DIR="${tmp_target}"
      trap 'rm -rf "${tmp_target}"' EXIT
    fi
    bin_path="${CARGO_TARGET_DIR:-target}/debug/loadbench"
    run_tests() {
      if command -v cargo-nextest >/dev/null 2>&1; then
        local nextest_term="${TERM:-xterm-256color}"
        [[ "${nextest_term}" == "dumb" ]] && nextest_term="xterm-256color"
        TERM="${nextest_term}" cargo nextest run --no-fail-fast --show-progress=none "$@"
      else
        cargo test -q "$@"
      fi
    }

    just verify
    # Run the full `--no-default-features` integration suite here (since `just verify` narrows slim via slim_nextest_filter).
    rm -f "${bin_path}"
    run_tests --workspace --exclude loadbench-operator --no-default-features
    for feat in {{optional_features}}; do
      rm -f "${bin_path}"
      run_tests --workspace --exclude loadbench-operator --features "${feat}"
    done
