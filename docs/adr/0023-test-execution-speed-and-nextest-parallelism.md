# ADR-0023: Test Execution Speed, Nextest Un-Serialization, and Verify Leg Trimming

- **Status:** `Proposed`
- **Date:** 2026-12-20
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0017`, `ADR-0019`
- **Related Issues / PRs:** Epics #420, #424 (Stories #421, #422, #423, #428, #429, #430, #431, #432, #433, #425, Milestone M17 / `v1.0.8`); post-M17 maintainer issue #426 (ordered after M16 #368; `#426` must merge before `v1.0.8` staging/release)
- **Affected Subsystems:** `.config/nextest.toml`, `justfile`, `.github/workflows/ci.yml`, `scripts/check-hygiene.py`, `AGENTS.md`, `crates/loadbench-cli/tests/integration/` (`find_limit_e2e.rs`, `ui_oidc_rbac.rs`, `v04_e2e/tier2_negative/hooks.rs`, `v04_e2e/tier5_adversarial.rs`), `crates/loadbench-cluster/tests/integration/` (`protocols_e2e.rs`, `feeder_shard_tests.rs`, `ceiling_presence_tests.rs`, `control_plane_tests.rs`), `crates/loadbench-core/tests/integration/pacer_control.rs`, `crates/loadbench-core/src/engine/pacer_tests.rs`, `docs/architecture-and-contributing.md`

---

## 1. Context and Problem Statement

After compile-time tuning (`#415`, `#417`, `#419`) cut cold workspace builds nearly 3x, test *execution* became the dominant wall-clock cost in `KEEP_CACHE=1 just verify`. Profiling the full `--workspace --exclude loadbench-operator --all-features` suite on `main` (`d42cc79`, AC power, `NEXTEST_TEST_THREADS=4`, Apple M4 10-core) measured:

1. **Full `--all-features` nextest:** `118.19s` (`118.192s`) wall (`1,674` passed, `1` skipped; summed test duration `234.90s` / `234.897s`, effective parallelism only **`1.99x`**).
2. **Slim `--no-default-features` nextest in `just verify`:** `72.90s` wall (`1,021` passed, `1` skipped), bringing the sum of the two non-operator nextest summaries in `just verify` to **`191.09s`** (`118.192s + 72.90s`).
3. **Hard 1-thread `serial` floor:** `.config/nextest.toml` puts **27 module-wide filters** (`217` tests) in `serial = { max-threads = 1 }`, totaling **`106.76s`** (`106.760s`, `90.3%` of full wall clock). Four of those filters (`pacer`, `bench_harness`, `h3_runner_integration`, `pacer_control`) also carry `threads-required = "num-test-threads"` (`18.57s` / `18.571s` across `32` stop-the-world barrier tests). Meanwhile the remaining `1,457` tests (`128.14s` / `128.137s` summed duration) run in parallel. Note that `test(/pacer/)` is unanchored and matches `pacer_control` in both overrides.
4. **Top verified hotspots:**
   - `loadbench-cli::integration::find_limit_e2e`: `23.37s` (`23.371s`, 4 serial tests; `semaphore_target_converges_on_capacity_and_knee_within_band` = `18.516s`, with the other 3 tests at `4.855s` using `500ms` steps).
   - `loadbench-cluster::integration::protocols_e2e`: `12.60s` (`12.600s`, 10 serial tests; `worker_rejects_mixed_step_target_outside_its_allow_hosts` = `5.038s` hitting `timeout(5s)` on `all_workers_finished`; `distributed_grpc_proto_bundle_inline_and_streamed_without_worker_proto_fs` = `1.776s`; 6 tests in `0.85s`-`1.05s`; 2 shorter cases totaling `0.60s`).
   - `loadbench-core::integration::pacer_control` (`9.83s`, 6 tests) + `loadbench-core::engine::pacer` (`6.81s`, 19 tests) = `16.64s` (`16.641s`, full barriers).
   - `loadbench-cli::integration::ui_oidc_rbac`: `7.37s` (`7.368s`, 6 serial tests; two SSE cookie expiry tests = `3.914s + 3.295s`).
   - `loadbench-cli::integration::v04_e2e`: `61.88s` (`61.875s`) summed across 135 tests in the parallel pool (`t2_a8_03_jump_to_step_infinite_loop_capped_at_64` = `8.051s`, `t5_12` = `4.856s`, `t4_01` = `2.875s`, `t5_17` = `2.807s`; the 3 selected outliers sum to `15.71s` / `15.714s`).
   - `loadbench-cluster::integration::feeder_shard_tests` (`6.33s` / `6.333s`), `ceiling_presence_tests` (`6.20s` / `6.196s`), `control_plane_tests` (`3.70s` / `3.699s`), `mtls_lease` (`1.86s`).
   - `loadbench-cli::integration::replay_e2e` (`5.44s`), `ui_attach_multiprocess` (`3.68s`, zero fixed readiness sleeps), `commands::schedule` (`4.24s`), `commands::cluster` (`2.20s`).
   - `loadbench-core::integration::auth_token_integration` (`2.70s` / `2.696s`, already outside `serial`), `llm_integration` (`2.48s`).

M16 (`ADR-0020`) only extracts inline `#[cfg(test)]` modules into sibling `*_tests.rs` files for file-size cleanliness; it does not reduce test execution time. A separate post-M16 milestone (`M17`) is required to remove unnecessary waits and serialization.

## 2. Decision Drivers

- **Driver 1 (Developer & Agent Velocity / FinOps):** Cut full `--all-features` nextest `Summary` wall time from `118.19s` to `<= 45s` locally on AC power (`NEXTEST_TEST_THREADS=8`) and cut the sum of the two non-operator nextest summaries in `just verify` (`--no-default-features` + `--all-features`) from `191.09s` to `<= 65s`.
- **Driver 2 (Reliability & Zero Flakiness):** Preserve 100% of behavioral, security, authz, mTLS, CO-safety, and rate-limiting assertions; keep isolation strictly on timing-critical tests; and prove parallel safety under normal, slim, oversubscribed (`16` threads), and CPU-loaded stress runs (`--retries 0 --stress-count 3`).
- **Driver 3 (Governance & Protected-Path Hygiene):** Keep M17 autonomous stories strictly off `.factory.toml` protected paths (`justfile`, `.github/workflows/**`, `docs/adr/**`, `scripts/check-hygiene.py`, `scripts/lint-invariants.*`, `.gitleaks.toml`, `.factory.toml`, `SECURITY.md`, `rust-toolchain.toml`, `Dockerfile*`). Execute protected edits, `AGENTS.md` sync, and `ADR-0023` status acceptance in `#426` **before** tagging/staging `v1.0.8` so zero `Proposed` ADRs remain at release time.

## 3. Considered Options

1. **Option 1 (Chosen):** Two-wave M17 milestone (ordered after M16 `#368`) with Option B immediate cluster test starts, plus post-M17 maintainer issue `#426` (merged before `v1.0.8` release):
   - **Option B for cluster tests:** Keep production `MIN_START_LEAD_MS = 500` (`crates/loadbench-cluster/src/coordinator.rs:15`) untouched. Non-scheduling tests in `protocols_e2e.rs`, `feeder_shard_tests.rs`, and `ceiling_presence_tests.rs` may use immediate `try_broadcast_start_run` / `broadcast_start_run` (`start_at_unix_ms: 0`), while retaining **at least one scheduled test per file** (plus `ceiling_presence_tests.rs:685` scheduled fail-closed check).
   - Wave 1 (`F1` `#420`): 9 strictly single-focus stories owning disjoint test files:
     - `#421`: `loadbench-cli` `find_limit_e2e.rs` (`23.37s` -> `<= 12.0s`; respects `4.855s` 3-test floor, `DEFAULT_PROBE_OVERHEAD = 1s`, integer-second `max_duration`, and `+15%` queue buildup).
     - `#428`: `loadbench-cli` `ui_oidc_rbac.rs` (`7.37s` -> `<= 5.0s`; forbids `exp < now + 2` integer-second boundary flake in `ui/auth.rs:29, 74`; `ui_attach_multiprocess.rs` deferred to `#425`).
     - `#429`: `loadbench-cli` `v04_e2e/tier2_negative/hooks.rs` `t2_a8_03` (`8.05s` -> `<= 2.5s`; parallel pool).
     - `#432`: `loadbench-cli` `v04_e2e/tier5_adversarial.rs` `t5_12` + `t5_17` (`7.66s` -> `<= 5.0s`; `t5_17` runs 3 probe modes via `tokio::join!` keeping `--heartbeat-interval 1s` and `< 2500ms`; `t5_12` preserves proportional `3x` lease lower bound; parallel pool).
     - `#422`: `loadbench-cluster` `protocols_e2e.rs` (`12.60s` -> `<= 5.0s`; `run_mixed_cluster` exits early only on `handles.iter().all(JoinHandle::is_finished)` + Option B).
     - `#430`: `loadbench-cluster` `feeder_shard_tests.rs` (`6.33s` -> `<= 3.0s`; Option B + `>= 150ms` negative dwell with `!coord_state.is_run_dispatched()` on missing-idx + `all_workers_finished().await` on unique-row test).
     - `#431`: `loadbench-cluster` `ceiling_presence_tests.rs` (`6.20s` -> `<= 2.5s`; drop `_stream_modern` before shutdown + Option B + `duration_ms >= 100ms` on zero-ceiling tests).
     - `#433`: `loadbench-cluster` `control_plane_tests.rs` (`3.70s` -> `<= 2.5s`; proportionally rescaled `live_scale` count bands + hijack heartbeat `>= 50ms`).
     - `#423`: `loadbench-core` `pacer_control.rs` + `engine/pacer_tests.rs` (`16.64s` -> `<= 8.0s`; proportionally rescaled count/elapsed bands preserving burst detection and error-tail redaction).
     - **Deferrals:** `ui_attach_multiprocess` (`3.68s`, zero fixed readiness sleeps) and the 5 small serial suites (`replay_e2e`, `mtls_lease`, `sharding_rebalance`, `secret_rotation`, `llm_integration`) stay in `#425`'s audit alongside `commands::schedule` and `commands::cluster`. `auth_token_integration` (`2.70s`) already runs outside `serial` and is deferred wait trimming.
   - Wave 2 (`F2` `#424` / `#425`): anchor `test(/pacer/)` to `package(loadbench-core) & test(/^engine::pacer::tests::/)`, audit all `27` module-wide `serial` filters and `4` `num-test-threads` overrides in `.config/nextest.toml` (caps: `<= 20s` serial CPU, `<= 10s` full-barrier CPU), verify every remaining filter term matches `>= 1` test, and pass all 4 stress runs (`8`-thread full, `8`-thread slim, `16`-thread oversubscribed full, and concurrent `cargo build` load).
   - Post-M17 maintainer PR (`#426`, merged before `v1.0.8` staging/release): auto-size `NEXTEST_TEST_THREADS` in `justfile` (CPU-derived, capped at `8`), **measure post-M17 full slim + full summaries first** (keep full `--no-default-features` in `just verify` if already `<= 65s`); if narrowing is still needed, explicitly add a full `--no-default-features` leg to `just verify-matrix`, enumerate every slim fail-closed integration test across all 3 crates (`loadbench-mcp::object_store_jail`, `loadbench-cluster::{cost_cap_tests,wasm_bundle_tests}`, and `loadbench-cli` slim rejection tests including `t4_06_slim_vs_full_supply_chain_and_feature_gate_audit_matrix`), add deterministic `scripts/check-hygiene.py` checks (non-empty `.config/nextest.toml` filter terms + 100% coverage of `#[cfg(not(feature = ...))]` integration tests if narrowed), confirm CI `mode: full` parity (verification-only), sync `AGENTS.md` (lines 32 and 62) and `docs/architecture-and-contributing.md`, and mark `ADR-0023` `Accepted`.
2. **Option 2:** Only raise `NEXTEST_TEST_THREADS` in `justfile` without changing `.config/nextest.toml` or test sleeps.
3. **Option 3:** Refactor every integration test to use simulated clocks (`tokio::time::pause`) and eliminate all real-time tests, including removing `tokio/test-util` from `loadbench-core` `[dev-dependencies]`.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Wait-Trimming + Option B Immediate Cluster Starts (`M17`) + Verified Nextest Un-Serialization (`#425`) + Protected `justfile`/Hygiene Follow-Up (`#426`)**, because it removes the verified `106.76s` 1-thread serial floor and hidden `500ms` lead delays safely without modifying production timing constants or losing slim fail-closed test coverage.

### Consequences

- **Positive:**
  - Targets `<= 45s` full nextest wall time at 8 threads (down from `118.19s` at 4 threads) and `<= 65s` across the two non-operator nextest summaries in `just verify` (down from `191.09s`).
  - All 9 Wave-1 stories own strictly disjoint single-focus files; Wave 2 (`#425`) runs after final timings land with full, slim, oversubscribed, and CPU-loaded stress verification.
  - Preserves 100% of test cases, security assertions, scheduled-path cluster coverage, and full slim integration test coverage in `just verify-matrix` and CI `mode: full` (and keeps it in `just verify` too if post-M17 runtime already fits `<= 65s`).
- **Negative / Trade-offs:**
  - Running safe loopback tests concurrently increases peak local CPU/socket usage slightly; capped via `NEXTEST_TEST_THREADS` (`<= 8`) while keeping `num-test-threads` barriers on microsecond-precision pacer, benchmark, and H3 tests.
  - `v04_e2e` already runs in parallel, so `#429` and `#432` deliver smaller wall-clock gains at 8 threads than serial-floor stories, though they eliminate tail stragglers.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No production code or security boundary changes. Authz, mTLS, SSRF, taint-scrubbing, fail-closed missing-idx, hijack-lease, jump-cap, and ceiling-presence assertions remain intact.
  - **Monthly Cloud / AI Cost Impact:** `$0` infrastructure cost; shorter test runs lower manual CI runtime and agent verification time.

## 5. Pros and Cons of the Options

### Option 1: Wait-Trimming + Option B + Nextest Un-Serialization + Guarded `#426`
- **Good, because** it directly removes the `106.76s` serial floor and avoidable `500ms` waits, keeps realistic production-bounded targets, validates every moved module under 4 stress regimes, and guards slim fail-closed coverage deterministically.
- **Bad, because** it requires sequencing (`M16 -> #368 -> M17 -> #426 -> v1.0.8 release`).

### Option 2: Raise `NEXTEST_TEST_THREADS` Only
- **Good, because** it is a 1-line change.
- **Bad, because** `90.3%` of full wall time (`106.76s`) is pinned inside the 1-thread `serial` group; adding threads only shaves ~10-16s off the parallel pool.

### Option 3: Full Simulated-Clock Rewrite
- **Good, because** it would make all timing tests instantaneous and fully deterministic.
- **Bad, because** subprocess E2E (`find_limit_e2e`, `ui_attach_multiprocess`), QUIC/H3, and real socket tests cannot run under `tokio::time::pause`, making a full rewrite high-risk and out of proportion to the win.

## 6. Verification & Rollback Plan

- **Standardized Wave-1 Measurement Recipe:** Warm the target first (`cargo nextest run -p <pkg> --all-features --no-run`), run on a quiet host (median of 3 runs if noisy; `.factory.toml` sets `max_parallel_stories = 3`, so isolated timing budgets may be maintainer-verified when sibling stories compile concurrently), set `NEXTEST_TEST_THREADS=4 --retries 0 --status-level pass --no-fail-fast`, assert exact selected `PASS` count `N`, and sum only the selected `PASS` durations. Stress-verify every Wave-1 story with `--retries 0 --stress-count 3`, plus `just test-fast` and `python3 scripts/lint-invariants.py`.
- **Wave 2 (`#425`):** Pass all 4 `--retries 0 --stress-count 3` runs (`8`-thread `--all-features`, `8`-thread `--no-default-features`, oversubscribed `16`-thread `--all-features`, and concurrent `cargo build` CPU load with `trap cleanup EXIT`), record before/after `Summary` wall time on Apple M4 10-core (AC power) at both `4` and `8` threads (`<= 45s` at 8 threads, `<= 20s` serial CPU, `<= 10s` full-barrier CPU), verify `cargo nextest list -E '<term>'` is non-empty for every remaining filter term, and pass `check-hygiene.py`, `check-site.py`, `lint-invariants.py`, and `just test-fast`.
- **Maintainer PR (`#426`, before `v1.0.8` staging/release):** Verify `KEEP_CACHE=1 just verify` passes with non-operator nextest summaries (`--no-default-features` + `--all-features`) summing to `<= 65s` (reporting `loadbench-operator` and doctests separately), full slim coverage preserved in `just verify-matrix` and CI `mode: full`, `check-hygiene.py` enforcing non-empty filter terms (and `#[cfg(not(feature = ...))]` slim coverage if narrowed), `AGENTS.md` synced, and `just hygiene` passing with `ADR-0023` status `Accepted`.
- **Rollback / Migration:** All changes are confined to test timings, `.config/nextest.toml` overrides, `scripts/check-hygiene.py`, and `justfile` defaults with zero production or wire-contract impact; any individual module can be restored to `serial` or reverted cleanly via `git revert`.
