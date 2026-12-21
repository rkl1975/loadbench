# ADR-0023: Test Execution Speed, Nextest Un-Serialization, and Verify Leg Trimming

- **Status:** `Proposed`
- **Date:** 2026-12-20
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0017`, `ADR-0019`
- **Related Issues / PRs:** Epics #420, #424 (Stories #421, #422, #423, #428, #429, #430, #431, #425, Milestone M17 / `v1.0.8`); post-M17 maintainer issue #426 (ordered after M16 #368)
- **Affected Subsystems:** `.config/nextest.toml`, `justfile`, `.github/workflows/ci.yml`, `crates/loadbench-cli/tests/integration/` (`find_limit_e2e.rs`, `ui_oidc_rbac.rs`, `ui_attach_multiprocess.rs`, `v04_e2e/tier2_negative/hooks.rs`, `v04_e2e/tier5_adversarial.rs`), `crates/loadbench-cluster/tests/integration/` (`protocols_e2e.rs`, `feeder_shard_tests.rs`, `ceiling_presence_tests.rs`, `control_plane_tests.rs`), `crates/loadbench-core/tests/integration/pacer_control.rs`, `crates/loadbench-core/src/engine/pacer_tests.rs`, `docs/architecture-and-contributing.md`

---

## 1. Context and Problem Statement

After compile-time tuning (`#415`, `#417`, `#419`) cut cold workspace builds nearly 3x, test *execution* became the dominant wall-clock cost in `KEEP_CACHE=1 just verify`. Profiling the full `--workspace --exclude loadbench-operator --all-features` suite on `main` (`d42cc79`, AC power, `NEXTEST_TEST_THREADS=4`, Apple M4 10-core) measured:

1. **Full `--all-features` nextest:** `118.19s` wall (`1,674` passed, `1` skipped; summed test duration `234.90s`, effective parallelism only **`1.99x`**).
2. **Slim `--no-default-features` nextest in `just verify`:** `72.90s` wall (`1,021` passed, `1` skipped), bringing combined test execution in `just verify` to **`191.4s`** (`50%` of the `385s` verify gate).
3. **Hard 1-thread `serial` floor:** `.config/nextest.toml` puts **26 entire test modules** (`217` tests) in `serial = { max-threads = 1 }`, totaling **`106.76s`** (`90.3%` of full wall clock). Four of those modules (`pacer`, `bench_harness`, `h3_runner_integration`, `pacer_control`) also carry `threads-required = "num-test-threads"` (`18.57s` across `32` stop-the-world barrier tests). Meanwhile the remaining `1,457` tests (`128.14s` summed duration) run in parallel (`~32s` at 4 threads, `~16s` at 8 threads).
4. **Top verified hotspots:**
   - `loadbench-cli::integration::find_limit_e2e`: `23.37s` (4 serial tests; `semaphore_target_converges_on_capacity_and_knee_within_band` = `18.52s` with `--step-duration 2s --warmup 500ms --cooldown 300ms --max-probes 14`).
   - `loadbench-cluster::integration::protocols_e2e`: `12.60s` (10 serial tests; `worker_rejects_mixed_step_target_outside_its_allow_hosts` = `5.04s`).
   - `loadbench-core::integration::pacer_control` (`9.83s`, 6 tests) + `loadbench-core::engine::pacer` (`6.81s`, 19 tests) = `16.64s` (full barriers).
   - `loadbench-cli::integration::ui_oidc_rbac`: `7.37s` (6 serial tests; two SSE cookie expiry tests = `3.91s + 3.29s`).
   - `loadbench-cli::integration::v04_e2e`: `61.88s` summed across 135 tests (`t2_a8_03_jump_to_step_infinite_loop_capped_at_64` = `8.05s`, `t5_12` = `4.86s`, `t5_17` = `2.81s`).
   - `loadbench-cluster::integration::feeder_shard_tests` (`6.33s`), `ceiling_presence_tests` (`6.20s`), `control_plane_tests` (`3.70s`), `mtls_lease` (`1.86s`).
   - `loadbench-cli::integration::replay_e2e` (`5.44s`), `ui_attach_multiprocess` (`3.68s`), `commands::schedule` (`4.24s`), `commands::cluster` (`2.20s`).
   - `loadbench-core::integration::auth_token_integration` (`2.70s`; OAuth2 refresh = `2.55s`), `llm_integration` (`2.48s`).

M16 (`ADR-0020`) only extracts inline `#[cfg(test)]` modules into sibling `*_tests.rs` files for file-size cleanliness; it does not reduce test execution time. A separate post-M16 milestone (`M17`) is required to remove unnecessary waits and serialization.

## 2. Decision Drivers

- **Driver 1 (Developer & Agent Velocity / FinOps):** Cut full `--all-features` nextest wall time from `118.19s` to `<= 45s` locally on AC power and cut combined `just verify` test runtime from `191.4s` to `<= 65s`, reducing local iteration time and manual CI runner minutes.
- **Driver 2 (Reliability & Zero Flakiness):** Preserve 100% of behavioral, security, authz, mTLS, CO-safety, and rate-limiting assertions; keep isolation strictly on timing-critical tests and prove parallel safety with `--stress-count 3`.
- **Driver 3 (Governance & Protected-Path Hygiene):** Keep M17 autonomous stories strictly off `.factory.toml` protected paths (`justfile`, `.github/workflows/**`, `docs/adr/**`). Execute `justfile`, CI parity, and `ADR-0023` status acceptance in the dedicated post-M17 maintainer issue (`#426`).

## 3. Considered Options

1. **Option 1 (Chosen):** Two-wave M17 milestone (ordered after M16 `#368`) plus post-M17 maintainer issue `#426`:
   - Wave 1 (`F1` `#420`): 7 single-focus stories tightening multi-second waits and replacing fixed sleeps with readiness polling across strictly disjoint test files:
     - `#421`: `loadbench-cli` `find_limit_e2e.rs` (`23.37s` -> `<= 6s`).
     - `#428`: `loadbench-cli` `ui_oidc_rbac.rs` + `ui_attach_multiprocess.rs` (`11.05s` -> `<= 4s`; `ui_oidc_rbac` `<= 3s`).
     - `#429`: `loadbench-cli` `v04_e2e` tail outliers (`t2_a8_03`, `t5_12`, `t5_17`) in `v04_e2e/tier2_negative/hooks.rs` + `v04_e2e/tier5_adversarial.rs` (`15.72s` -> `<= 6s`; `t2_a8_03` `<= 2.5s`).
     - `#422`: `loadbench-cluster` `protocols_e2e.rs` (`12.60s` -> `<= 5s`).
     - `#430`: `loadbench-cluster` `feeder_shard_tests.rs` (`6.33s` -> `<= 3s`).
     - `#431`: `loadbench-cluster` `ceiling_presence_tests.rs` + `control_plane_tests.rs` (`9.90s` -> `<= 4.5s`).
     - `#423`: `loadbench-core` `pacer_control.rs` + `engine/pacer_tests.rs` (`16.64s` -> `<= 8s`).
     - Lower-ROI suites (`replay_e2e`, `mtls_lease`, `sharding_rebalance`, `secret_rotation`, `auth_token_integration`, `llm_integration`) are excluded from Wave 1 and handled via Wave-2 un-serialization (`#425`).
   - Wave 2 (`F2` `#424` / `#425`): audit all 26 `serial` modules and 4 `num-test-threads` overrides in `.config/nextest.toml`, un-serializing safe ephemeral-port (`127.0.0.1:0`) modules verified under `--stress-count 3`.
   - Post-M17 maintainer PR (`#426`): auto-size `NEXTEST_TEST_THREADS` in `justfile` (CPU-derived, capped at `8`), narrow `just verify`'s `--no-default-features` test leg to `--lib` + slim feature-gate checks (retaining the full slim integration suite in `just verify-matrix` and `.github/workflows/ci.yml` `mode: full`), and mark `ADR-0023` `Accepted`.
2. **Option 2:** Only raise `NEXTEST_TEST_THREADS` in `justfile` without changing `.config/nextest.toml` or test sleeps.
3. **Option 3:** Refactor every integration test to use simulated clocks (`tokio::time::pause`) and eliminate all real-time tests, including removing `tokio/test-util` from `loadbench-core` `[dev-dependencies]`.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Wait-Trimming + Verified Nextest Un-Serialization (`M17`) + Protected `justfile`/CI Follow-Up (`#426`)**, because it directly eliminates the verified `106.76s` 1-thread serial floor and multi-second sleeps with bounded, stress-tested diffs while leaving full slim integration coverage intact in `just verify-matrix` and CI `mode: full`.

### Consequences

- **Positive:**
  - Targets `<= 45s` full nextest wall time (down from `118.19s`) and `<= 65s` combined `just verify` test time (down from `191.4s`).
  - Wave 1 stories (`#421`, `#422`, `#423`, `#428`, `#429`, `#430`, `#431`) own strictly disjoint files for parallel execution; Wave 2 (`#425`) runs after final timings land so stress testing reflects real concurrency.
  - Preserves every test case, security assertion, and full slim integration test coverage (`just verify-matrix` and CI `mode: full`).
- **Negative / Trade-offs:**
  - Running safe loopback tests concurrently increases peak local CPU/socket usage slightly; capped via `NEXTEST_TEST_THREADS` (<= `8`) and still keeps `num-test-threads` full barriers on microsecond-precision pacer, benchmark, and H3 tests.
  - Local `just verify` will no longer rerun slim integration tests that duplicate `--all-features` execution; authors touching feature gates must still run `just verify-feature <feat>` or `just verify-matrix` before releases.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No production code or security boundary changes. Authz, mTLS, SSRF, taint-scrubbing, and ceiling-presence assertions remain intact across all tests.
  - **Monthly Cloud / AI Cost Impact:** `$0` infrastructure cost; shorter test runs lower manual CI runtime and agent verification time.

## 5. Pros and Cons of the Options

### Option 1: Wait-Trimming + Nextest Un-Serialization + `justfile` Trim
- **Good, because** it attacks the measured `106.76s` serial floor directly, validates every moved module with `--stress-count 3`, and keeps protected governance edits cleanly isolated in `#426`.
- **Bad, because** it requires two milestones' sequencing (`M16 -> #368 -> M17 -> #426`) and slightly reduces redundant slim integration reruns in routine local `just verify`.

### Option 2: Raise `NEXTEST_TEST_THREADS` Only
- **Good, because** it is a 1-line change.
- **Bad, because** `90.3%` of full wall time (`106.76s`) is pinned inside the 1-thread `serial` group; adding threads only shaves ~10-16s off the parallel pool.

### Option 3: Full Simulated-Clock Rewrite
- **Good, because** it would make all timing tests instantaneous and fully deterministic.
- **Bad, because** subprocess E2E (`find_limit_e2e`, `ui_attach_multiprocess`), QUIC/H3, and real socket tests cannot run under `tokio::time::pause`, making a full rewrite high-risk and out of proportion to the win.

## 6. Verification & Rollback Plan

- **Verification:**
  - Each Wave 1 story (`#421`, `#422`, `#423`, `#428`, `#429`, `#430`, `#431`) runs `just test-fast`, `python3 scripts/lint-invariants.py`, and `--stress-count 3` on its owned suites.
  - Wave 2 (`#425`) runs `NEXTEST_TEST_THREADS=8 cargo nextest run --workspace --exclude loadbench-operator --all-features --stress-count 3`, `python3 scripts/check-hygiene.py` (nextest binary parity), `python3 scripts/check-site.py`, and `python3 scripts/lint-invariants.py`.
  - Maintainer PR `#426` verifies `KEEP_CACHE=1 just verify` (`<= 65s` combined test runtime), `just verify-matrix` / CI `mode: full` parity, and `just hygiene` with `ADR-0023` status `Accepted`.
- **Rollback / Migration:**
  - All changes are confined to test timings, `.config/nextest.toml` overrides, and `justfile` defaults with zero production or wire-contract impact; any individual module can be restored to `serial` or reverted cleanly via `git revert`.
