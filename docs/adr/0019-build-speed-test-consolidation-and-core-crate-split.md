# ADR-0019: Build Speed, Integration Test Binary Consolidation, and `loadbench-core` Crate Split

- **Status:** `Proposed`
- **Date:** 2026-12-12
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Epics #298, #301, #307 (Milestone M14 / `v1.0.5`)
- **Affected Subsystems:** Root `Cargo.toml`, `justfile`, `.factory.toml`, `.config/nextest.toml`, `crates/loadbench-{core,cli,cluster,mcp,operator}/tests/`, new internal crates `crates/loadbench-{scripting,safety,feeders,telemetry,protocols,importers}`

---

## 1. Context and Problem Statement

Even after `M11`-`M13` decompose monolith files within existing crates, two structural build bottlenecks dominate local `just verify`, `/milestone-run`, and CI wall-clock time:

1. **73 separate integration test binaries linked across 13 feature legs:** `crates/*/tests/*.rs` currently compiles 73 top-level test binaries (`loadbench-core`: 33, `loadbench-cli`: 12, `loadbench-cluster`: 11, `loadbench-mcp`: 10, `loadbench-operator`: 6, `loadbench-report`: 1). Because `just verify` compiles and runs tests across `--no-default-features`, 11 optional features, and `--all-features`, Cargo executes hundreds of redundant link steps on every verification pass.
2. **88k-LOC `loadbench-core` root bottleneck:** `loadbench-core` accounts for 64% of all Rust code in the workspace and sits at the base of the dependency graph. Any change inside `loadbench-core` forces recompilation and relinking of `loadbench-report`, `loadbench-mcp`, `loadbench-cluster`, `loadbench-cli`, and every integration test target.
3. **Local/Factory overhead:** `.factory.toml` invoked `clean_cmd = "just clean"` (`cargo clean`) right before `sfa` removed ephemeral worktrees, and `just test-fast` disabled `CARGO_INCREMENTAL` even on warm local runs.

## 2. Decision Drivers

- **Driver 1 (Verification & Iteration Speed):** Cut redundant link steps by consolidating 73 integration test binaries into 6 per-crate `tests/integration/main.rs` suites, and enable parallel crate compilation + incremental caching by splitting `loadbench-core` along verified dependency boundaries.
- **Driver 2 (`v1.0.x` Backward Compatibility):** Preserve 100% compatibility for `schemas/loadbench-spec.v1.json`, CLI flags/features, exit codes, and `loadbench_core::*` module paths via thin `pub use` facades in `loadbench-core`.
- **Driver 3 (Acyclic Crate Architecture):** Enforce strict workspace layer boundaries mechanically via a `workspace_layers` dependency-graph test so extracted crates never reintroduce cycles.
- **Driver 4 (Zero Merge Conflicts with `M11`-`M13`):** Land low-risk governance/build quick wins immediately before `M11`, and execute test consolidation + crate extraction sequentially in `M14` after `M12` (core decomposition) and `M13` (test renames/splits).

## 3. Considered Options

1. **Option 1 (Chosen):** Immediate quick-win PR (`.factory.toml` drop `clean_cmd`, `Cargo.toml` `resolver = "3"`, warm `CARGO_INCREMENTAL=1` in `test-fast`, `sccache`/`lld` docs), followed by `M14` (`73 -> 6` integration test consolidation + 6-crate `loadbench-core` extraction: `scripting`, `safety`, `feeders`, `telemetry`, `protocols`, `importers` + `workspace_layers` guard).
2. **Option 2:** Consolidate test binaries only, leaving `loadbench-core` at 88k LOC.
3. **Option 3:** Split into 15+ micro-crates immediately before `M12` decomposes `engine/runner.rs`.

## 4. Decision Outcome

**Chosen option:** **Option 1**, because it delivers immediate `/milestone-run` speedups before `M11`, eliminates ~67 redundant link targets per feature leg in `M14` Wave 1-2, and extracts 6 clean internal crates (`publish = false`) after `M12` has already broken up `runner.rs` and `config/mod.rs`.

### Target Workspace Layer Graph (`M14`)

- **Layer 0 (Pure Leaf):** `loadbench-scripting` (0 internal crate deps)
- **Layer 1 (Security & Transport Foundation):** `loadbench-safety` (SSRF, redactor/taint, OIDC, cost policy, secret files)
- **Layer 2 (Subsystems):** `loadbench-feeders`, `loadbench-telemetry`, `loadbench-protocols`
- **Layer 3 (Core Engine & Config):** `loadbench-core` (re-exporting `scripting`, `safety`, `feeders`, `telemetry`, `protocols` via `pub use` facades)
- **Layer 4 (Importers, Reporting, Cluster, MCP, CLI, Operator):** `loadbench-importers`, `loadbench-report`, `loadbench-cluster`, `loadbench-mcp`, `loadbench-cli`, `loadbench-operator`

### Consequences

- **Positive:**
  - Eliminates 67 redundant integration-test link targets across every feature leg in `just verify` and CI.
  - Shrinks `loadbench-core` by ~40k LOC, allowing Cargo to compile leaf crates in parallel and skip recompiling unrelated subsystems on incremental edits.
  - Preserves existing `loadbench_core::*` import paths via `pub use` facades while `workspace_layers` prevents dependency cycles.
- **Negative / Trade-offs:**
  - Adds 6 internal `publish = false` crates to the workspace and requires updating `Dockerfile*`, `fuzz/Cargo.toml`, and `.config/nextest.toml` filter syntax (`binary(...)` -> `test(/^<mod>::/)`).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No runtime security boundary changes; `loadbench-safety` remains pure-Rust (`rustls` + `ring`, `subtle::ConstantTimeEq`) and `cargo deny check` continues to cover all workspace members and `fuzz/`.
  - **Monthly Cloud / AI Cost Impact:** $0 cloud cost; reduces CI runner minutes and local/agent wall-clock time on every PR and `/milestone-run` wave.

## 5. Pros and Cons of the Options

### Option 1: Quick Wins Now + `M14` Test Consolidation & 6-Crate Split
- **Good, because** it captures immediate savings before `M11`, avoids merge conflicts with `M12`/`M13`, and targets the exact verified dependency seams in `loadbench-core`.
- **Bad, because** full crate-split speedups wait until `M14` (after `M12` and `M13`).

### Option 2: Test Consolidation Only
- **Good, because** smaller refactor footprint.
- **Bad, because** `loadbench-core` remains an 88k-LOC compile bottleneck.

### Option 3: 15+ Micro-Crates Before `M12`
- **Good, because** maximum crate granularity.
- **Bad, because** fighting `runner.rs` (11.7k LOC) before `M12` causes heavy churn and conflicts with `M12`/`M13`.

## 6. Verification & Rollback Plan

- **Verification:** `just hygiene`, `sfa config --repo-dir . --base-sha <sha>`, `KEEP_CACHE=1 just verify`, `./scripts/bench.sh --keep-cache`, and the new `workspace_layers` dependency-graph test.
- **Rollback / Migration:** Each crate extraction is an independent story preserving `loadbench_core::*` facades; any story can be reverted via `git revert` without breaking `v1` public contracts.
