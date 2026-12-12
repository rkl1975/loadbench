# ADR-0018: Agent-Ready Module Layout, Feature-Stub Isolation, and Mechanical Sync Contracts

- **Status:** `Proposed`
- **Date:** 2026-12-12
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Epics #266, #270, #274, #278, #282, #286, #290 (Milestones M11-M13)
- **Affected Subsystems:** Workspace governance (`.factory.toml`, `justfile`, `scripts/lint-invariants.py`, `deny.toml`, `fuzz/`), `loadbench-core`, `loadbench-cli`, `loadbench-cluster`, `loadbench-mcp`, `loadbench-operator`, `loadbench-report`, `docs/`

---

## 1. Context and Problem Statement

A 6-agent independent cross-model codebase review (3x Opus 5.5 + 3x Gemini 4 Neon) identified structural friction that slows down both human engineers and AI coding agents while hiding real security and verification blind spots:

1. **Monolith files with dense inline `#[cfg(feature)]` gates and inline tests:** `crates/loadbench-core/src/engine/runner.rs` (~12k lines, 269+ feature gates), `crates/loadbench-cluster/src/grpc.rs` (~5.7k lines), `crates/loadbench-core/src/config/mod.rs` (~4.7k lines), `crates/loadbench-cli/src/commands/cluster.rs` (~3.5k lines), `crates/loadbench-mcp/src/sandbox.rs` (~2.8k lines), and `crates/loadbench-cli/src/ui/mod.rs` (~2.8k lines) exceed single-read context budgets and force mirrored edits across duplicated dispatch paths (`execute_iteration` vs `run_smoke`).
2. **Hidden sync contracts and live drift:** `fuzz/Cargo.toml` enables zero optional features on `loadbench-mcp` and `loadbench-cluster`, silently compiling stubbed `#[cfg(not(feature = "..."))]` paths in fuzz targets; CI skips `bans` and `sources` on `fuzz/deny.toml`; `loadbench-cluster` still derives `Debug` on several secret-bearing protobuf messages and structs; `loadbench-operator` defaults `--image` to `:1.0.0` (missing the `v` prefix published by `release.yml`); and prose docs drifted from canonical manifests and ADRs.
3. **Verification and onboarding friction:** No root `CLAUDE.md` pointer to `AGENTS.md`, `just test-fast` skips integration tests and `loadbench-operator` with no mid-tier `just test-crate` / `just verify-feature` recipes, and `just verify` does not use `cargo-nextest` locally.

## 2. Decision Drivers

- **Driver 1 (Agent & Developer Efficiency):** Keep production modules compact (`<= 1,000` lines target), `mod.rs` files thin (`<= 150` lines), and unit tests >300 lines in sibling `*_tests.rs` files so targeted reads and edits require minimal context.
- **Driver 2 (Security & Supply-Chain Integrity):** Mechanically enforce pure-Rust bans (`wasmtime`, `jsonwebtoken` in `deny.toml` + `fuzz/deny.toml`), full `cargo deny check` on `fuzz/`, optional features on `fuzz/` targets, redacting `Debug` impls (`"<redacted>"` for all new `Debug` impls), and exhaustive `ClusterService` RPC authz coverage.
- **Driver 3 (`v1.0.x` Backward Compatibility):** Preserve 100% compatibility for `schemas/loadbench-spec.v1.json`, `RunReport` `schema_version: "1.0"`, CLI flags, CLI Cargo features, and exit codes (`0`-`4`, `130`).

## 3. Considered Options

1. **Option 1 (Chosen):** Phased `v1.0.x` patch milestones (`M11` Security/Bugs/Agent Surface -> `M12` Core & CLI Decomposition -> `M13` Cluster/MCP/Test Ergonomics), backed by `.factory.toml` + ratcheted `scripts/lint-invariants.py` and module-level feature-stub isolation.
2. **Option 2:** Prose-only guidelines in `AGENTS.md` without splitting existing monoliths or adding mechanical ratchets.
3. **Option 3:** Single big-bang refactor PR touching all 6 crates at once.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Phased `v1.0.x` Decomposition with Mechanical Ratchets**, because it lands security and fuzzing bug fixes first (`M11`), keeps every refactoring PR small and independently reviewable (`M12`, `M13`), and prevents regression via `scripts/lint-invariants.py`, `scripts/check-hygiene.py`, and `scripts/check-site.py`.

### Consequences

- **Positive:**
  - Every new production Rust file is mechanically capped at `<= 1,000` lines; existing monoliths are ratcheted down as `M12` and `M13` land.
  - Feature-gated subsystems (`runner/hooks.rs`, `runner/telemetry.rs`, `commands/cluster/console.rs`) isolate `#[cfg(feature)]` behind module-level stubs, cutting cross-feature compile failures.
  - `fuzz/` exercises real WASM, telemetry, and protocol paths and enforces `bans` + `sources` in CI.
  - Mid-tier `just` recipes (`test-crate`, `verify-feature`, `test-operator`, `check-sync`) and `cargo-nextest` auto-detection speed up local iteration and align local runs with `.config/nextest.toml`.
- **Negative / Trade-offs:**
  - More small files in `crates/*/src/`; mitigated by thin `mod.rs` indexes with explicit `pub use` re-exports and a compact module map in `AGENTS.md`.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Strengthens mTLS/RBAC assurance via exhaustive `ClusterService` RPC authz tests and closes `Debug` secret-leak surfaces in `loadbench-cluster`.
  - **Monthly Cloud / AI Cost Impact:** $0 cloud infrastructure cost; reduces AI coding-agent token consumption by eliminating 10k-line file reads and doc duplication.

## 5. Pros and Cons of the Options

### Option 1: Phased `v1.0.x` Decomposition with Mechanical Ratchets
- **Good, because** security fixes land immediately, PRs remain small and reviewable, and invariants are enforced by deterministic scripts (<1s).
- **Bad, because** requires updating the ratchet table in `scripts/lint-invariants.py` as monoliths shrink.

### Option 2: Prose-Only Guidelines
- **Good, because** zero refactoring churn.
- **Bad, because** leaves the 12k-line `runner.rs` bottleneck and silent fuzzing/redaction gaps unresolved.

### Option 3: Single Big-Bang Refactor
- **Good, because** finishes in one merge.
- **Bad, because** unreviewable diff size and high merge-conflict / regression risk across 11 Cargo feature legs.

## 6. Verification & Rollback Plan

- **Verification:** `just hygiene` (`check-hygiene.py`, `check-site.py`, `lint-invariants.py`), `KEEP_CACHE=1 just verify` (full feature matrix + operator + `fuzz` check/deny), and `./scripts/bench.sh --keep-cache` on every milestone PR.
- **Rollback / Migration:** Every module split preserves existing `pub use` paths and `v1` public contracts; any individual story PR can be cleanly reverted via `git revert` without schema or wire migration.
