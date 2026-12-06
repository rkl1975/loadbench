# loadbench Agent Instructions

## Architecture & Source of Truth
- Pure-Rust load-testing CLI, engine, MCP server, distributed cluster, and Kubernetes operator workspace (`Cargo.toml`), plus an isolated `fuzz/` workspace (`fuzz/Cargo.toml`, `fuzz/deny.toml`).
- Check `docs/adr/README.md`, `SECURITY.md`, and `docs/yaml-reference.md` before changing architecture, config schemas, wire protocols, or security boundaries.
- **Crate map:** `crates/loadbench-{core,report,mcp,cluster,cli,operator}` (see `Cargo.toml` for workspace edition and members). `loadbench-operator` is excluded from default workspace feature-matrix legs and built/tested separately (`-p loadbench-operator`).
- **Optional CLI features:** `crates/loadbench-cli/Cargo.toml` (`[features]`, `default = []`) uses weak feature forwarding (`loadbench-mcp?/<feat>`, `loadbench-cluster?/<feat>`). Every optional feature must pass clippy and tests individually, under `--no-default-features`, and under `--all-features`.

## Commands & Verification
- **Prerequisites:** Rust (`rustfmt`, `clippy`), `just`, and `cargo-deny` (CI also uses `cargo-nextest`). `protoc` is **not** required: `crates/loadbench-cluster/build.rs` compiles `proto/cluster.proto` via pure-Rust `protox`.
- **Fast iteration:** `just test-fast` (or `EPHEMERAL=1 just test-fast` to build in an auto-cleaned `/tmp` target dir).
- **Full pre-PR gate (run sequentially, never overlap heavy suites):**
  1. `KEEP_CACHE=1 just verify` (`justfile` defaults `RUST_TEST_THREADS=1` and uses an auto-cleaned `/tmp` target dir unless `KEEP_CACHE=1` is set; runs `fmt`, the full feature-matrix clippy and test legs, and `cargo deny check`).
  2. `./scripts/bench.sh --keep-cache` (enforces the slim/full release binary size budgets defined in `scripts/bench.sh` and runs the smoke benchmark).
- **Conditional sync & checks (run when touching those areas):**
  - Operator CRDs (`manifest_tests.rs`): `cargo run -p loadbench-operator -- --print-crd > deploy/operator/crds.json`
  - Site & schema parity (`docs/site/schemas/v1.json == schemas/loadbench-spec.v1.json` and `docs/site/install.sh == install.sh`): `python3 scripts/check-site.py`
  - Fuzz workspace: `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` and `cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories`
  - Workflows & installer: `actionlint`, `shellcheck`, `./scripts/test-install-sh.sh`

## Build & Test Artifact Cleanup
- During iteration, keep the local build cache (`just test-fast`, `KEEP_CACHE=1 just verify`, `./scripts/bench.sh --keep-cache`) so compiles stay fast.
- After final verification passes, clean generated build and test outputs before finishing:
  - Run `just clean` to remove `target/` (and remove `fuzz/target/` if fuzz targets were built).
  - Remove generated `logs/` or temporary test outputs unless the user asked to keep them.
  - Check `git status` to ensure no untracked temporary files remain.

## Development & PR Workflow
- **Tickets first:** Track development work in a GitHub issue (under a milestone for planned releases) before starting implementation, and verify linked issues and milestones close after merge.
- **Branch & PR required:** Never push directly to `main`. Land changes through a branch and Pull Request referencing its ticket(s) (`Closes #<id>`), with `KEEP_CACHE=1 just verify` and `./scripts/bench.sh --keep-cache` passing before merge.
- **Docs in the same PR:** Review and update affected documentation (`README.md`, `docs/`, `docs/adr/`, `schemas/`) as part of the PR.
- **ADRs for architectural changes:** Changes to architecture, schema/wire contracts, security boundaries, or release policy require an ADR (from `docs/adr/0000-adr-template.md`) indexed in `docs/adr/README.md`. Update both the ADR file and `docs/adr/README.md` when status changes; no `Proposed` ADRs may remain at release time.
- **Independent review:** For milestone work, schema/wire-contract changes, or security/RBAC/redaction edits, run a fresh-context independent review (subagent or review pass) before merging rather than self-reviewing in the same context.

## Versioning & Releases
- **SemVer (`MAJOR.MINOR.PATCH`):**
  - **Patch (`x.y.Z`):** Bug fixes, hardening, dependency maintenance, and non-breaking test/doc updates.
  - **Minor (`x.Y.0`):** Backward-compatible features, CLI flags, MCP tools, or additive protobuf/RPC capabilities.
  - **Major (`X.0.0`):** Breaking CLI, exit-code, YAML schema, or wire-protocol changes.
- **Files & tags:** Keep workspace version in root `Cargo.toml` (`[workspace.package]`) and `Cargo.lock` in sync. Release tags use `vMAJOR.MINOR.PATCH`. Only bump the version in the release PR (or milestone-closing PR), not on every intermediate PR.
- **Release pipeline & private-repo CI:** Releases flow through `.github/workflows/stage.yml` -> `release.yml`. Keep all `.github/workflows/*.yml` files `workflow_dispatch`-only while the repo is private, with 40-char commit-SHA Action pins, top-level `permissions: {}`, and `!github.event.repository.private` guards on SLSA/Cosign steps.

## Project Invariants & Gotchas
- **Pure-Rust / zero-C-lib dependencies:** TLS/crypto uses `rustls` + `ring` only. Enforce banned crates in `deny.toml` and keep `fuzz/deny.toml` in sync (`fuzz/deny.toml` adds only the `NCSA` allowance for `libfuzzer-sys`). Also ADR-rejected (not in `deny.toml`): `wasmtime` (`ADR-0008`) and `jsonwebtoken` (`ADR-0015`). Check `Cargo.lock` transitive pins before bumping major dependencies.
- **Runtime redaction vs. `Debug` impls:** Use `Redactor` (`crates/loadbench-core/src/safety/taint.rs`, `[REDACTED]` sentinel) for runtime/output secret scrubbing, scrubbing **before** truncation (`scrub_truncated_str`). Config/authz/operator `Debug` impls intentionally assert `"<redacted>"`; do not break those tests or invent ad-hoc redaction paths.
- **Constant-time comparisons & shared OIDC:** Use `subtle::ConstantTimeEq` for secret/token checks, and reuse `crates/loadbench-core/src/safety/oidc.rs` instead of duplicating JWKS/OIDC helpers in CLI or cluster.
- **gRPC / protobuf safety:** Changes to `proto/cluster.proto` must be additive-only, enforce explicit RBAC (`crates/loadbench-cluster/src/authz.rs`) on every new RPC, and register any new secret-bearing message in `.skip_debug(...)` in `crates/loadbench-cluster/build.rs` with a hand-written redacting `Debug` impl.
- **TLS provider init:** New binary entrypoints or TLS tests must call `loadbench_core::transport::install_rustls_ring_provider()`.
- **Stable `v1` public contracts:** Exit codes (`README.md`) and `schemas/loadbench-spec.v1.json` are stable across `1.x` (additive/backward-compatible changes only). All `examples/*.yaml` must pass `loadbench validate --strict`.
- **Serial tests & proptest regressions:** Add new timing, port, or multiprocess tests to `test-group = "serial"` in `.config/nextest.toml`. Commit any shrunk regressions written to `crates/loadbench-core/proptest-regressions/`.
- **Test fixtures & gitleaks:** Use clearly synthetic, non-secret-shaped strings in tests so `.gitleaks.toml` / gitleaks does not flag fixtures.
