//! Opaque-box 4-tier E2E test suite for `loadbench` v0.4.0 (Milestone #4).
//!
//! Covers 119 requirement-driven tests across:
//! - Tier 1 (51 tests): Happy-path feature coverage across Areas 1–10
//! - Tier 2 (50 tests): Boundary, corner & negative tests across Areas 1–10
//! - Tier 3 (12 tests): Pairwise cross-feature combinations
//! - Tier 4 (6 tests): Real-world multi-feature end-to-end scenarios
//!
//! Run full matrix:
//! - `RUST_TEST_THREADS=1 cargo test -p loadbench-cli --test v04_e2e_suite` (slim / default)
//! - `RUST_TEST_THREADS=1 cargo test -p loadbench-cli --test v04_e2e_suite --features http3`
//! - `RUST_TEST_THREADS=1 cargo test -p loadbench-cli --test v04_e2e_suite --all-features`

mod v04_e2e;
