# ADR-0020: Zero-Ratchet Production Rust File Decomposition and Module Boundary Enforcement

- **Status:** `Proposed`
- **Date:** 2026-12-14
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Epics #346, #351, #355 (Milestone M15 / `v1.0.6`); Epics #359, #363 (Milestone M16 / `v1.0.7`); Maintainer cleanup issues #367 (Post-M15 / Pre-M16) and #368 (Post-M16)
- **Affected Subsystems:** `scripts/lint-invariants.py`, `.gitleaks.toml`, `crates/loadbench-core/src/`, `crates/loadbench-importers/src/`, `crates/loadbench-mcp/src/`, `crates/loadbench-scripting/src/`, `crates/loadbench-cluster/src/`, `crates/loadbench-cli/src/`, `crates/loadbench-report/src/`

---

## 1. Context and Problem Statement

`ADR-0018` introduced `DEFAULT_MAX_PROD_RS_LINES = 1000` in `scripts/lint-invariants.py` and decomposed the largest monoliths in `M11`-`M13`. However, 28 production Rust files remain grandfathered in `RATCHETED_PROD_RS_LIMITS`:

1. **10 production-heavy monoliths** exceed `1,000` lines of production code (`1,142` to `2,210` prod lines): `config/types.rs`, `engine/lifecycle.rs`, `engine/pacer.rs`, `transport/pool.rs`, `protocols/grpc.rs`, `protocols/llm.rs`, `feeders/object_store.rs`, `loadbench-mcp/src/tools.rs`, `loadbench-importers/src/replay.rs`, and `loadbench-scripting/src/wasm_hook.rs`.
2. **18 test-inflated files** already contain `457` to `988` lines of production code and exceed `1,000` total lines only because of inline `#[cfg(test)] mod tests` blocks (`279` to `771` test lines each).

Maintaining a 28-entry grandfather table obscures module boundaries, slows targeted edits by humans and coding agents, and requires manual ratchet table updates whenever files move or shrink.

## 2. Decision Drivers

- **Driver 1 (Zero Grandfather Exemptions for Production Files):** Bring every non-test `.rs` file under `crates/*/src/` to `<= 1,000` lines and delete `RATCHETED_PROD_RS_LIMITS` completely once `M16` lands.
- **Driver 2 (Rust 2018-2024 Module Layout & Factory Compatibility):** Split monoliths using `foo.rs` (`<= 150`-line thin index with private `mod <subname>;` declarations and exact `pub use` / `pub(crate) use` re-exports) + `foo/*.rs` submodules (`<= 1,000` lines each), matching existing `loadbench-mcp/src/sandbox.rs`, `loadbench-cluster/src/grpc.rs`, `loadbench-cli/src/tui.rs`, and `loadbench-cluster/src/data_sync.rs`. Because `foo.rs` remains git-tracked, autonomous `/milestone-run` workers never trip the protected `scripts/lint-invariants.py` tracked-file check.
- **Driver 3 (Strict Visibility & Behavior Preservation):** Keep every split purely structural with zero changes to `schemas/loadbench-spec.v1.json`, exit codes, `cluster.proto`, Cargo feature sets, or open bug fixes (`#338`, `#339` stay in dedicated bug-fix PRs). Scope cross-submodule internal helpers strictly to `pub(super)` (never widening private security-critical items to `pub` or `pub(crate)`), and expose test-only items to sibling `*_tests.rs` via `#[cfg(test)] use <submod>::{...};` in `foo.rs`. Keep the existing `*_tests.rs` / `tests.rs` exemption in `scripts/lint-invariants.py` so already-extracted test suites do not require unnecessary churn. Root `Cargo.toml` stays at `version = "1.0.0"` across `M15` and `M16` until a dedicated release PR.

## 3. Considered Options

1. **Option 1 (Chosen):** Two phased milestones (`M15` splits the 10 prod-heavy monoliths using `foo.rs` + `foo/*.rs`; `M16` extracts inline tests from the 18 test-inflated files to sibling `*_tests.rs`), paired with two tracked maintainer cleanup issues (`#367` after `M15` to trim 10 ratchet entries and pre-allowlist `crates/loadbench-core/src/safety/jwt_tests\.rs$` in `.gitleaks.toml`; `#368` after `M16` to delete `RATCHETED_PROD_RS_LIMITS`, remove stale `jwt\.rs$` from `.gitleaks.toml`, and accept this ADR).
2. **Option 2:** Split only the top 10 prod-heavy files and keep the 18 test-inflated files grandfathered in `RATCHETED_PROD_RS_LIMITS`.
3. **Option 3:** Convert split modules to classic `foo/mod.rs` + `foo/*.rs` directory layout, requiring pre-flight `lint-invariants.py` relaxation PRs before each milestone.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Two-Milestone Zero-Ratchet Decomposition (`M15` + `M16`) with `foo.rs` + `foo/*.rs` Layout**, because it eliminates `RATCHETED_PROD_RS_LIMITS` completely, keeps each milestone PR focused and reviewable across all 14 Cargo feature legs, and avoids pre-flight `lint-invariants.py` workarounds.

### Consequences

- **Positive:**
  - Every production `.rs` file under `crates/*/src/` is mechanically enforced at `<= 1,000` lines with zero grandfather exceptions after `M16` and `#368`.
  - Inline unit tests extracted via `#[cfg(test)] #[path = "<stem>_tests.rs"] mod tests;` (preserving `pub(crate) mod tests;` on `safety/jwt.rs` for `safety/oidc_tests.rs`) retain identical child-module privacy without widening item visibility.
  - All 10 stories in `M15` and all 5 stories in `M16` own strictly disjoint files, enabling conflict-free parallel execution.
- **Negative / Trade-offs:**
  - Increases file count inside `crates/*/src/`; mitigated by thin `<= 150`-line `foo.rs` indexes with explicit `pub use` re-exports.
  - Extracting `crates/loadbench-core/src/safety/jwt_tests.rs` moves the synthetic RSA test fixture `RING_TEST_RSA_PKCS8_B64`; handled cleanly by pre-allowlisting `jwt_tests\.rs$` in `.gitleaks.toml` under `#367` before `M16` starts and removing `jwt\.rs$` under `#368`.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No security boundary changes; all redacting `Debug` impls (`"<redacted>"` and preserved `"[REDACTED]"` in `ObjectStoreCredentials`/cluster/MCP), `Redactor` calls, SSRF pins, WASM resource limiters, and OIDC checks remain intact and private (`pub(super)` max for split internals).
  - **Monthly Cloud / AI Cost Impact:** `$0` cloud infrastructure cost; smaller focused files reduce context size and token cost for future code reviews and agent runs.

## 5. Pros and Cons of the Options

### Option 1: Two-Milestone Zero-Ratchet Decomposition (`foo.rs` + `foo/*.rs`)
- **Good, because** eliminates all 28 ratchet entries cleanly, needs zero pre-flight `lint-invariants.py` edits, and keeps diffs strictly mechanical.
- **Bad, because** requires two tiny post-milestone maintainer PRs (`#367`, `#368`) to trim/delete `RATCHETED_PROD_RS_LIMITS` and update `.gitleaks.toml`.

### Option 2: Split Top 10 Only
- **Good, because** fewer total files moved.
- **Bad, because** leaves 18 files in `RATCHETED_PROD_RS_LIMITS` indefinitely.

### Option 3: Classic `foo/mod.rs` Layout
- **Good, because** puts every file inside a single subdirectory.
- **Bad, because** deletes tracked paths in `RATCHETED_PROD_RS_LIMITS` (tripping `sfa` workers unless patched pre-flight) and diverges from `loadbench-mcp/src/sandbox.rs`, `loadbench-cluster/src/grpc.rs`, and `loadbench-cli/src/tui.rs`.

## 6. Verification & Rollback Plan

- **Verification:** Each story runs `just test-fast`, targeted `just test-crate <crate>` / `just verify-feature <feat>`, a slim `--no-default-features` check, `wc -l <index.rs>` (`<= 150`L for M15 indexes), `python3 scripts/lint-invariants.py`, and `RUSTDOCFLAGS="-D rustdoc::broken-intra-doc-links" cargo doc --no-deps -p <crate> --all-features`. Each milestone PR runs `KEEP_CACHE=1 just verify` and `./scripts/bench.sh --keep-cache` before merge.
- **Rollback / Migration:** Because every split preserves existing `pub use` re-exports and `v1` public contracts, any story or milestone PR can be reverted cleanly via `git revert` with zero schema or wire migration.
