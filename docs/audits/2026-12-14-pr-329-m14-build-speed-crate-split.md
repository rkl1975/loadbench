# Handoff Review Report — PR #329 (M14: v1.0.5 - Build Speed, Test Consolidation & Core Crate Split)

## Bi-Directional PR Link Header

- **Reviewed PR:** [rkl1975/loadbench#329](https://github.com/rkl1975/loadbench/pull/329) (`OPEN`, `mergeStateStatus: CLEAN`)
- **Branch:** `feat/m14-v1-0-5-build-speed-test-consolidation-core-crate-split` → `main`
- **Base Commit SHA:** `b7783d67b092dbdcf482a490ed119241e9e37991`
- **Initial Reviewed Head SHA:** `fb4f5fb00c72ca6550658f3308fcbba865b08044`
- **Remediation Head Commit SHA:** `e27d0e2b3929a89439b3ea5cfc2980b8bb9de11a`
- **Linked Milestone:** `M14: v1.0.5 - Build Speed, Test Consolidation & Core Crate Split`
- **Linked Epics & Stories:** [#298](https://github.com/rkl1975/loadbench/issues/298) ([`#300`](https://github.com/rkl1975/loadbench/issues/300)), [#301](https://github.com/rkl1975/loadbench/issues/301) ([`#302`](https://github.com/rkl1975/loadbench/issues/302)), [#307](https://github.com/rkl1975/loadbench/issues/307) ([`#309`](https://github.com/rkl1975/loadbench/issues/309), [`#310`](https://github.com/rkl1975/loadbench/issues/310))
- **Post-Merge Follow-Up Issues:** [#324](https://github.com/rkl1975/loadbench/issues/324) (`.gitleaks.toml` cleanup), [#327](https://github.com/rkl1975/loadbench/issues/327) (`scripts/lint-invariants.py` ratchet promotion + `ADR-0019` acceptance)

---

## Merge Readiness Verdict

**`Ready`** (after Stage 2 remediation at `e27d0e2b` and full Victory Audit).

All 3 Epics and 4 Stories (`#300`, `#302`, `#309`, `#310`) pass 100% of acceptance criteria with **0 Critical**, **0 High**, **0 Medium**, and **0 remaining Low** in-scope findings. Zero protected paths were modified, zero external third-party dependencies were added or bumped, and all public `v1` contracts (`schemas/loadbench-spec.v1.json`, `crates/loadbench-cli/src/exit_codes.rs`, `crates/loadbench-cluster/proto/cluster.proto`) remain invariant.

---

## Feature / Stories / Tasks Traceability Table

| Milestone / Feature | Epic | Story / Issue | Tasks / Sub-Issues | PR(s) | Status | Verification / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| M14: Build Speed, Test Consolidation & Core Crate Split | [#298](https://github.com/rkl1975/loadbench/issues/298) Integration Test Binary Consolidation (`73 -> 8`) | [#300](https://github.com/rkl1975/loadbench/issues/300) Consolidate `cli`, `cluster`, `mcp`, `operator` `tests/*.rs` into `tests/integration/main.rs` | Per-crate `main.rs`, `include_str!` path depth fixes, `.config/nextest.toml` migration | [#329](https://github.com/rkl1975/loadbench/pull/329) | **Pass** | Verified 8 total workspace integration binaries (`6` per-crate + `bench_harness` + `proptest_invariants`); zero dropped tests across `cli` (13 mods), `cluster` (17 + `common`), `mcp` (13 + `common`), `operator` (6); `crates/loadbench-cli/tests/integration/ui_assets.rs:3` and `crates/loadbench-cluster/tests/integration/rpc_authz_matrix.rs:46` updated; [nextest.toml](../../.config/nextest.toml) retains only `binary(bench_harness)`. |
| M14: Build Speed, Test Consolidation & Core Crate Split | [#301](https://github.com/rkl1975/loadbench/issues/301) Layer 0 Leaf Crate Extraction (`loadbench-scripting`) | [#302](https://github.com/rkl1975/loadbench/issues/302) Extract `loadbench-scripting` L0 leaf crate + `loadbench-core` facade | L0 `Cargo.toml`, `pub use loadbench_scripting as scripting`, lockfile sync | [#329](https://github.com/rkl1975/loadbench/pull/329) | **Pass** | [crates/loadbench-scripting/Cargo.toml](../../crates/loadbench-scripting/Cargo.toml) (`publish = false`, `edition.workspace = true`, 0 internal workspace deps); `crates/loadbench-core/src/lib.rs:13-14` facade preserved; `scripting` & `wasm-hooks` features preserved; `Cargo.lock` & `fuzz/Cargo.lock` synced. |
| M14: Build Speed, Test Consolidation & Core Crate Split | [#307](https://github.com/rkl1975/loadbench/issues/307) Layer 2 Importers Extraction & Workspace Layer Guard | [#309](https://github.com/rkl1975/loadbench/issues/309) Extract `loadbench-importers` above `loadbench-core` (`importers/` + `engine/replay.rs`) | L2 `Cargo.toml`, `replay_runner.rs`, rewire `cli`/`mcp`/`fuzz`, docs & lockfiles | [#329](https://github.com/rkl1975/loadbench/pull/329) | **Pass** | [crates/loadbench-importers/Cargo.toml](../../crates/loadbench-importers/Cargo.toml) sits cleanly at L2 above `loadbench-core` (zero `core -> importers` edge); all callers migrated; zero stale `loadbench_core::importers` or `engine::replay` references; lockfiles synced. |
| M14: Build Speed, Test Consolidation & Core Crate Split | [#307](https://github.com/rkl1975/loadbench/issues/307) Layer 2 Importers Extraction & Workspace Layer Guard | [#310](https://github.com/rkl1975/loadbench/issues/310) Add deterministic `workspace_layers` guard + fuzz/release parity + crate map docs | Offline `cargo metadata` L0/L1/L2 test, `deny.toml` parity, `AGENTS.md` & architecture docs | [#329](https://github.com/rkl1975/loadbench/pull/329) | **Pass** | [workspace_layers.rs](../../crates/loadbench-cli/tests/integration/workspace_layers.rs) enforces ADR-0019 L0/L1/L2 acyclic map + `publish = false` + `edition = "2024"` offline; `deny.toml` / `fuzz/deny.toml` in parity; [AGENTS.md](../../AGENTS.md) & [architecture-and-contributing.md](../../docs/architecture-and-contributing.md) updated. |

---

## Scope & Provenance Summary

- **In-scope changes:** 123 files in the initial M14 diff (`b7783d67..fb4f5fb0`: 85 renames, 7 added, 1 deleted, 30 modified) plus 6 files in Stage 2 remediation (`e27d0e2b`).
- **Out-of-scope edits:** None.
- **Protected/immutable files touched:** None (`docs/adr/*`, `scripts/*`, `justfile`, `.factory.toml`, `.github/workflows/*`, `Dockerfile*`, `SECURITY.md`, `rust-toolchain.toml`, `.gitleaks.toml`, `deny.toml`, `fuzz/deny.toml` all untouched).
- **External dependencies:** Zero external third-party crates added, removed, or bumped.
- **Public `v1` contracts:** `schemas/loadbench-spec.v1.json`, `crates/loadbench-cli/src/exit_codes.rs`, and `crates/loadbench-cluster/proto/cluster.proto` are untouched.

---

## Findings & Remediation Status

| # | Severity | Location | Finding | Stage 2 Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Medium** | `AGENTS.md:33`, `crates/loadbench-cli/tests/integration/v04_e2e/tier2_negative/http.rs:895` | Missing pre-merge release benchmark (`./scripts/bench.sh --keep-cache`) and individual-feature `protocols` leg test (`t2_a2_05_partial_protocols_binary_rejects_uncompiled_siblings`). | **Resolved** — Verified full `KEEP_CACHE=1 just verify`, `just verify-feature {protocols,scripting,wasm-hooks}`, explicit `t2_a2_05_partial_protocols_binary_rejects_uncompiled_siblings` pass, slim/full release binary size budgets, and release loopback smoke benchmark on `e27d0e2b`. |
| 2 | **Low** | `crates/loadbench-mcp/Cargo.toml:12`, `crates/loadbench-mcp/tests/integration/sandbox_jail.rs:1052-1082` | `loadbench-mcp`'s production `protocols` feature forwarded `loadbench-importers/protocols` solely for one integration test helper call. | **Resolved (`e27d0e2b`)** — Removed `"loadbench-importers/protocols"` from `crates/loadbench-mcp/Cargo.toml:12` and replaced the `import_proto_path` call in `sandbox_jail.rs` with direct YAML gRPC fixtures preserving all sandbox jail assertions. Verified on both `--no-default-features` (9/9) and `--features protocols` (10/10). |
| 3 | **Low** | `fuzz/Cargo.toml:35-37`, `fuzz/Cargo.lock` | `fuzz/Cargo.toml` set unused `features = ["protocols"]` on `loadbench-importers`. | **Resolved (`e27d0e2b`)** — Dropped `features = ["protocols"]` from `fuzz/Cargo.toml`, refreshed `fuzz/Cargo.lock`, and verified `just check-sync`. |
| 4 | **Low** | `docs/protocols-and-scripting.md:5,106,123` | Listed Rhai as `sync` feature only (manifest enables `["sync", "std", "internals"]`) and omitted standalone `--features wasm-hooks` opt-in. | **Resolved (`e27d0e2b`)** — Updated lines 5, 106, and 123 to match `Cargo.toml:57` and `crates/loadbench-cli/Cargo.toml`. |
| 5 | **Low** | `crates/loadbench-cli/tests/integration/workspace_layers.rs:30,95-103,155,369` | Unused `Clone` derive on `WorkspaceCrate`, self-dep double-reporting (`entry.insert` before self-dep check), `.unwrap_or(0)` fallback in `detect_cycle`, and prefix-only cycle assertion. | **Resolved (`e27d0e2b`)** — Removed unused `Clone`, moved `entry.insert` after self-dep `continue`, replaced `.unwrap_or(0)` with `.expect("visiting node must be present on DFS stack")`, and asserted the exact cycle path in the negative test. |

### Pre-Existing Out-of-Scope Items (Confirmed NOT M14 Regressions)

Verified via `git diff -M origin/main...fb4f5fb0` that these existed identically on `origin/main` prior to M14; deferred to separate follow-up issues per user approval:
- `crates/loadbench-importers/src/replay_runner.rs:490,682,686` (moved from `crates/loadbench-core/src/engine/replay.rs`): error truncation before `Redactor` scrubbing and silent mutex poison skip in `accum_task.lock()`.
- `crates/loadbench-importers/src/openapi.rs:367-373` (moved from `crates/loadbench-core/src/importers/openapi.rs`): unresolved security-scheme `$ref`s silently dropped.

---

## Victory Audit Verification Matrix (`e27d0e2b`)

| Check | Result | Details |
| :--- | :--- | :--- |
| `KEEP_CACHE=1 just verify` | **Pass** | Hygiene (0 errors, `gitleaks` 0 leaks), `rustfmt`, all 14 feature-matrix `clippy -D warnings` legs, slim/full/operator test suites + doctests, `cargo deny check` (root & `fuzz/`), and `fuzz/` `--locked` check all passed. |
| `just verify-feature protocols` | **Pass** | Full `protocols` clippy + test leg passed; named regression `t2_a2_05_partial_protocols_binary_rejects_uncompiled_siblings` explicitly passed. |
| `just verify-feature scripting` | **Pass** | Standalone `scripting` clippy + test leg passed. |
| `just verify-feature wasm-hooks` | **Pass** | Standalone `wasm-hooks` clippy + test leg passed. |
| `RUSTDOCFLAGS="-D rustdoc::broken-intra-doc-links" cargo doc --no-deps -p loadbench-scripting` | **Pass** | Passed for both `--no-default-features` and `--all-features`. |
| Release binary size budgets (`./scripts/bench.sh --keep-cache`) | **Pass** | `loadbench-slim`: `13,899,288` bytes (budget `15,728,640`); `loadbench-full`: `34,739,912` bytes (budget `36,700,160`). |
| Release loopback smoke benchmark (`cargo test --release --locked -p loadbench-core --test bench_harness`) | **Pass** | `loopback_smoke_benchmark_reports_throughput_lag_and_rss` passed (`0.40s`). |
| GitHub Actions (`gh pr checks`) | `no checks reported` | Private repo uses `workflow_dispatch`-only workflows; `mergeStateStatus: CLEAN`. |
