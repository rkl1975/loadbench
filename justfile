export RUST_TEST_THREADS := env("RUST_TEST_THREADS", "1")

default:
    @just --list

verify:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --no-default-features -- -D warnings
    cargo clippy --workspace --all-targets --features protocols -- -D warnings
    cargo clippy --workspace --all-targets --features http3 -- -D warnings
    cargo clippy --workspace --all-targets --features telemetry -- -D warnings
    cargo clippy --workspace --all-targets --features scripting -- -D warnings
    cargo clippy --workspace --all-targets --features mcp -- -D warnings
    cargo clippy --workspace --all-targets --features cluster -- -D warnings
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    rm -f target/debug/loadbench
    cargo test --workspace --no-default-features
    rm -f target/debug/loadbench
    cargo test --workspace
    rm -f target/debug/loadbench
    cargo test --workspace --features protocols
    rm -f target/debug/loadbench
    cargo test --workspace --features http3
    rm -f target/debug/loadbench
    cargo test --workspace --features telemetry
    rm -f target/debug/loadbench
    cargo test --workspace --features scripting
    rm -f target/debug/loadbench
    cargo test --workspace --features mcp
    rm -f target/debug/loadbench
    cargo test --workspace --features cluster
    rm -f target/debug/loadbench
    cargo test --workspace --all-features
    cargo deny check
