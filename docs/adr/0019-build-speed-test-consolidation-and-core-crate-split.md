# ADR-0019: Build Speed, Integration Test Binary Consolidation, and Acyclic Core Crate Extraction

- **Status:** `Accepted`
- **Date:** 2026-12-12
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Epics #298, #301, #307 (Milestone M14 / `v1.0.5`)
- **Affected Subsystems:** Root `Cargo.toml`, `justfile`, `.factory.toml`, `.config/nextest.toml`, `scripts/lint-invariants.py`, `crates/loadbench-{core,cli,cluster,mcp,operator}/tests/`, new internal crates `crates/loadbench-scripting` and `crates/loadbench-importers`

---

## 1. Context and Problem Statement

Even after `M11`-`M13` decompose monolith files within existing crates, two structural build bottlenecks dominate local `just verify`, `/milestone-run`, and CI wall-clock time:

1. **73 separate integration test binaries linked across 13 feature legs:** `crates/*/tests/*.rs` currently compiles 73 top-level test binaries (`loadbench-core`: 33, `loadbench-cli`: 12, `loadbench-cluster`: 11, `loadbench-mcp`: 10, `loadbench-operator`: 6, `loadbench-report`: 1). Because `just verify` compiles and runs tests across `--no-default-features`, 11 optional features, and `--all-features`, Cargo executes hundreds of redundant link steps on every verification pass. Two core targets must stay standalone because protected scripts/workflows invoke them directly: `bench_harness.rs` (`scripts/bench.sh`, `.github/workflows/bench.yml`) and `proptest_invariants.rs` (`.github/workflows/ci.yml`).
2. **Oversized `loadbench-core` root crate (~88k LOC):** Auditing actual `crate::` production imports inside `crates/loadbench-core/src/` shows that `safety`, `feeders`, `telemetry`, and `protocols` currently have bidirectional edges with `config`, `metrics`, `transport`, and `thresholds`, whereas two high-value subsystems are already cleanly acyclic:
   - `scripting/` (~2.6k LOC): zero internal `loadbench-core` dependencies (pure Layer 0 leaf).
   - `importers/` (~9.4k LOC) + `engine/replay.rs` (~1.4k LOC): sits cleanly above `loadbench-core` (Layer 2) once `engine/replay.rs` moves into `loadbench-importers` and callers in `cli`, `mcp`, and `fuzz` import `loadbench_importers::*` directly.
3. **Local/Factory overhead:** `.factory.toml` invoked `clean_cmd = "just clean"` (`cargo clean`) right before `sfa` removed ephemeral worktrees, and `just test-fast` disabled `CARGO_INCREMENTAL` even on warm local runs.

## 2. Decision Drivers

- **Driver 1 (Verification & Iteration Speed):** Cut 65 redundant link targets per feature leg by consolidating 73 integration test binaries into 8 (`6` per-crate suites + standalone `bench_harness` and `proptest_invariants`), while enabling warm incremental `just test-fast` and `resolver = "3"`.
- **Driver 2 (Strict Acyclicity & `v1.0.x` Compatibility):** Extract only verified acyclic crates (`loadbench-scripting` at Layer 0 with a `pub use loadbench_scripting as scripting;` facade in `loadbench-core`, and `loadbench-importers` at Layer 2 above `loadbench-core`), preserving 100% compatibility for `schemas/loadbench-spec.v1.json`, CLI flags/features, and exit codes.
- **Driver 3 (Mechanical Layer Guard):** Enforce workspace layer direction via a deterministic `workspace_layers` dependency-graph test parsing `cargo metadata --no-deps --format-version 1`.
- **Driver 4 (Zero Merge Conflicts with `M11`-`M13`):** Land low-risk governance/build quick wins immediately before `M11`, and gate `M14` on `M12` and `M13` via native GitHub `blocked_by` dependencies.

## 3. Considered Options

1. **Option 1 (Chosen):** Immediate quick-win PR (`.factory.toml` drop `clean_cmd`, `Cargo.toml` `resolver = "3"`, warm `CARGO_INCREMENTAL=1` in `test-fast`, `sccache`/`lld` docs, transitional `lint-invariants.py` destination ratchets), followed by `M14` (`73 -> 8` integration test consolidation + acyclic 2-crate extraction: `loadbench-scripting` L0 + `loadbench-importers` L2 + `workspace_layers` guard).
2. **Option 2:** Extract 6 crates (`scripting`, `safety`, `feeders`, `telemetry`, `protocols`, `importers`) in `M14` by first splitting `config`/`metrics`/`transport`/`thresholds` into a separate foundation crate and extracting `loadbench-engine` above them.
3. **Option 3:** Consolidate test binaries only, leaving `loadbench-core` untouched.

## 4. Decision Outcome

**Chosen option:** **Option 1**, because it eliminates 65 redundant link targets per feature leg without touching protected `scripts/bench.sh` or `.github/workflows/{ci,bench}.yml`, extracts the two cleanly acyclic subsystems (~13.4k LOC out of `loadbench-core`) without destabilizing `config`/`safety`/`transport`, and establishes the `workspace_layers` guard for any future foundation/engine split.

### Target Workspace Layer Graph (`M14`)

- **Layer 0 (Pure Leaf):** `loadbench-scripting` (0 workspace crate deps)
- **Layer 1 (Core Engine & Foundation):** `loadbench-core` (depends on `loadbench-scripting`, re-exporting `pub use loadbench_scripting as scripting;`)
- **Layer 2 (Importers, Reporting, Cluster, MCP, CLI, Operator):** `loadbench-importers` (absorbs `importers/` + `engine/replay.rs`), `loadbench-report`, `loadbench-cluster`, `loadbench-mcp`, `loadbench-cli`, `loadbench-operator`

### Consequences

- **Positive:**
  - Eliminates 65 redundant integration-test link targets across every feature leg in `just verify` and CI while keeping `bench_harness` and `proptest_invariants` compatible with `scripts/bench.sh` and `.github/workflows/ci.yml`.
  - Removes ~13.4k LOC (`scripting`, `importers`, `replay`) from `loadbench-core` with zero cyclic dependencies.
  - `Dockerfile` and `Dockerfile.operator` already use `COPY . .`, so new workspace crates build in containers with zero Dockerfile changes.
- **Negative / Trade-offs:**
  - `loadbench-core` retains `safety`, `feeders`, `telemetry`, and `protocols` until a future milestone designs a Layer 1 foundation vs `loadbench-engine` split.
  - Callers of `loadbench_core::importers::*` and `loadbench_core::engine::replay::*` in `cli`, `mcp`, and `fuzz` migrate to `loadbench_importers::*` (internal `publish = false` crates only; zero external `v1` contract impact).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No runtime security boundary changes; `rustls` + `ring`, `subtle::ConstantTimeEq`, and `cargo deny check` (workspace + `fuzz/`) remain unchanged.
  - **Monthly Cloud / AI Cost Impact:** $0 cloud cost; reduces CI runner minutes and local/agent wall-clock time on every PR and `/milestone-run` wave.

## 5. Pros and Cons of the Options

### Option 1: Quick Wins + `73 -> 8` Consolidation + Acyclic 2-Crate Extraction
- **Good, because** every story is strictly acyclic, small (`S`/`M`), and avoids breaking `bench.sh` or `ci.yml`.
- **Bad, because** defers deeper `safety`/`protocols`/`feeders`/`telemetry` crate extraction to a later ADR.

### Option 2: Full Foundation + Engine Split in `M14`
- **Good, because** achieves maximum crate granularity immediately.
- **Bad, because** requires decoupling `config`/`safety`/`metrics`/`transport` first, creating high churn right after `M12`.

### Option 3: Test Consolidation Only
- **Good, because** minimal code movement.
- **Bad, because** misses easy, zero-cycle `loadbench-scripting` and `loadbench-importers` extractions and leaves no `workspace_layers` guard.

## 6. Verification & Rollback Plan

- **Verification:** `just hygiene` (`check-hygiene.py`, `check-site.py`, `lint-invariants.py`), `sfa config --repo-dir . --base-sha <sha>`, `KEEP_CACHE=1 just verify`, `./scripts/bench.sh --keep-cache`, and the `workspace_layers` dependency-graph test.
- **Rollback / Migration:** Every story can be reverted independently via `git revert` without breaking `v1` public contracts.
