# loadbench Agent Instructions

## Architecture & Source of Truth
- Pure-Rust load-testing CLI, engine, MCP server, distributed cluster, and Kubernetes operator workspace (`Cargo.toml`), plus an isolated `fuzz/` workspace (`fuzz/Cargo.toml`, `fuzz/deny.toml`).
- Check `docs/adr/README.md`, `SECURITY.md`, and `docs/yaml-reference.md` before changing architecture, config schemas, wire protocols, or security boundaries.
- **Crate map:** `crates/loadbench-{scripting,core,importers,report,mcp,cluster,cli,operator}` (see `Cargo.toml` for workspace edition and members; ADR-0019 acyclic layers `L0: loadbench-scripting`, `L1: loadbench-core`, `L2: loadbench-importers, loadbench-report, loadbench-cluster, loadbench-mcp, loadbench-cli, loadbench-operator`, guarded by `workspace_layers`). `loadbench-operator` is a standalone `kube-rs` binary crate excluded from workspace feature-matrix legs (`--exclude loadbench-operator`) to keep the `loadbench` CLI binary budget lean and avoid K8s dependency fan-out on non-operator legs; test it with `just test-operator` (also covered by `just verify`).
- **Optional CLI features:** `crates/loadbench-cli/Cargo.toml` (`[features]`, `default = []`) uses weak feature forwarding (`loadbench-mcp?/<feat>`, `loadbench-cluster?/<feat>`). Every optional feature must pass clippy and tests individually, under `--no-default-features`, and under `--all-features`.

## Canonical Sources
- **Exit codes:** `docs/compatibility-v1.md` and `crates/loadbench-cli/src/exit_codes.rs`
- **CLI features:** `crates/loadbench-cli/Cargo.toml`
- **ADR status:** `docs/adr/README.md`
- **SLSA level & security policy:** `SECURITY.md`
- **Non-canonical (historical/generated):** `docs/audits/`, `docs/site/`, and `docs/roadmap.md`

## Hot-Path Module Map
- `crates/loadbench-core/src/{config,engine,safety,protocols}/` — YAML config/strict validation, execution/pacer/runner, SSRF/taint/OIDC/policy, and gRPC/WS/H3/LLM protocols.
- `crates/loadbench-core/src/{transport,feeders,metrics,thresholds}/` — HTTP/TLS pool & SigV4, feeders/object-store, HdrHistogram metrics, and threshold evaluation.
- `crates/loadbench-scripting/src/` — L0 sandboxed Rhai (`scripting`) and fuel-metered `wasmi` (`wasm-hooks`) hook runtimes (re-exported via `loadbench_core::scripting`).
- `crates/loadbench-core/src/{telemetry,schedule}/` — telemetry exporters and scheduling.
- `crates/loadbench-importers/src/` — L2 OpenAPI/Postman/HAR/cURL/GraphQL/Insomnia/Bruno/proto importers and streaming traffic replay (`replay`, `replay_runner`).
- `crates/loadbench-cluster/{proto/cluster.proto,src/authz.rs,build.rs}` — additive gRPC wire contract, mTLS/OIDC RBAC, and pure-Rust `protox` + `.skip_debug` codegen.
- `crates/loadbench-cli/src/{commands,exit_codes.rs}` — CLI subcommands, feature-gated entrypoints, and stable `v1` exit codes.
- `crates/loadbench-report/src/` & `crates/loadbench-mcp/src/` — reporters/HTML/HAR/dashboard store and MCP sandbox/tool dispatch.
- `crates/loadbench-operator/src/` — standalone `kube-rs` CRD controller and `--print-crd` generator (`deploy/operator/crds.json`).

## Commands & Verification
- **Prerequisites:** Latest stable Rust (`rustfmt`, `clippy`, configured via root `rust-toolchain.toml` with `channel = "stable"` and no forced `components`), `just`, Python 3 (stdlib), `cargo-nextest`, `cargo-deny`, `sccache`, and `gitleaks`. Run `just doctor` to verify tools (or `just setup --yes` on Linux/Cloud VMs). `protoc` is **not** required: `crates/loadbench-cluster/build.rs` compiles `crates/loadbench-cluster/proto/cluster.proto` via pure-Rust `protox`.
- **Fast iteration:** `just test-fast` (or `EPHEMERAL=1 just test-fast` for an auto-cleaned `/tmp` target dir; runs hygiene, `fmt`, `clippy`, and unit tests `--lib` only using `cargo-nextest` when installed, excluding `loadbench-operator`).
- **Mid-tier `just` recipes:** `just test-crate <crate>` (all targets/features for one crate), `just verify-feature <feat>` (clippy + tests for one optional feature, excluding `loadbench-operator`), `just test-operator` (clippy + tests for `loadbench-operator`), `just doc-check` (`RUSTDOCFLAGS="-D warnings"` across full, slim, and operator legs), `just check-sync` (hygiene + `fuzz/` check & `cargo deny`), and `just sync-crds` (regenerates `deploy/operator/crds.json`).
- **Full pre-PR gate (run sequentially, never overlap heavy suites):**
  1. `KEEP_CACHE=1 just verify` (`justfile` auto-sizes `CARGO_BUILD_JOBS` from CPU/RAM when unset, defaults `RUST_TEST_THREADS=1`, `NEXTEST_TEST_THREADS=4`, `CARGO_PROFILE_DEV_DEBUG=0`, `PROPTEST_CASES=64`, and `PYTHONDONTWRITEBYTECODE=1`, and uses an auto-cleaned `/tmp` target dir unless `KEEP_CACHE=1` is set; runs `just hygiene` including branch-diff `gitleaks`, `fmt`, all 14 feature-matrix clippy legs, slim/full/operator test legs + doctests including `--no-default-features --doc`, `just doc-check`, `cargo deny check`, and `fuzz/` target/deny checks; use `KEEP_CACHE=1 just verify-matrix` before releases to also run tests on all 11 individual feature legs).
  2. `./scripts/bench.sh --keep-cache --skip-size-check` for normal PRs that do not touch `Cargo.toml`, `Cargo.lock`, Cargo `[features]`, `Dockerfile*`, `scripts/bench.sh`, or release binary size drivers (runs only the `bench-smoke` thin-LTO `bench_harness` smoke benchmark). Run the full `./scripts/bench.sh --keep-cache` (building fat-LTO slim + full release binaries and enforcing binary size budgets) when touching `Cargo.toml`, `Cargo.lock`, Cargo features, `Dockerfile*`, `scripts/bench.sh`, or release binary size drivers, and on milestone/release PRs.
- **Hygiene & parity (`just hygiene`):** runs `scripts/check-hygiene.py`, `scripts/check-site.py`, `scripts/lint-invariants.py`, and branch-diff `gitleaks` when installed (always run before commits and PRs).
- **Conditional sync & checks (run when touching those areas):**
  - Operator CRDs (`crates/loadbench-operator/tests/integration/manifest_tests.rs`): `just sync-crds`
  - Workflows & installer: `actionlint`, `shellcheck`, `./scripts/test-install-sh.sh`

## Build & Test Artifact Cleanup
- Keep the local build cache during iteration (`just test-fast`, `KEEP_CACHE=1 just verify`, `./scripts/bench.sh --keep-cache [--skip-size-check]`), then run `just clean` (plus remove `fuzz/target/`, generated `logs/`, or temporary outputs) after final verification and confirm `git status` is clean.

## Development & PR Workflow
- **Tickets first:** Track development work in a GitHub issue (under a milestone for planned releases) before starting implementation, and verify linked issues and milestones close after merge.
- **Branch & PR required:** Never push directly to `main`. Land changes through a branch and Pull Request referencing its ticket(s) (`Closes #<id>`), with `KEEP_CACHE=1 just verify` and the required `scripts/bench.sh` gate (`--keep-cache --skip-size-check` for normal PRs; full `--keep-cache` when touching `Cargo.toml`, `Cargo.lock`, Cargo features, `Dockerfile*`, `scripts/bench.sh`, or release binary size drivers, and on milestone/release PRs) passing before merge.
- **Docs in the same PR:** Review and update affected documentation (`README.md`, `docs/`, `docs/adr/`, `schemas/`) as part of the PR.
- **ADRs for architectural changes:** Changes to architecture, schema/wire contracts, security boundaries, or release policy require an ADR (from `docs/adr/0000-adr-template.md`) indexed in `docs/adr/README.md`. Update both the ADR file and `docs/adr/README.md` when status changes; no `Proposed` ADRs may remain at release time.
- **Independent review:** For milestone work, schema/wire-contract changes, or security/RBAC/redaction edits, run a fresh-context independent review (subagent or review pass) before merging rather than self-reviewing in the same context.

## Versioning & Releases
- **SemVer (`MAJOR.MINOR.PATCH`):** **Patch (`x.y.Z`)** for bug fixes/hardening/deps/non-breaking tests or docs; **Minor (`x.Y.0`)** for backward-compatible features/flags/MCP tools/additive protobuf RPCs; **Major (`X.0.0`)** for breaking CLI/exit-code/YAML/wire changes.
- **Files & tags:** Keep workspace version in root `Cargo.toml` (`[workspace.package]`) and `Cargo.lock` in sync. Release tags use `vMAJOR.MINOR.PATCH`. Only bump the version in the release PR (or milestone-closing PR), not on every intermediate PR.
- **Release pipeline & GitHub build safety:** Releases flow through `.github/workflows/stage.yml` -> `.github/workflows/release.yml`. Keep all `.github/workflows/*.yml` files `workflow_dispatch`-only while the repo is private, with 40-char commit-SHA Action pins, top-level `permissions: {}`, and `!github.event.repository.private` guards on SLSA/Cosign steps. **Never trigger GitHub Actions binary, stage, or release workflows (`gh workflow run stage.yml`, `release.yml`, `bench.yml`, etc.) or push release tags (`v*`) without explicit user permission; local builds and tests are permitted when needed.**

## Project Invariants & Gotchas
- **Toolchain, container, and dependency currency:** Keep root `rust-toolchain.toml` on `channel = "stable"` (no forced `components`), never add untested `rust-version` MSRV pins to `Cargo.toml`, pin every `Dockerfile*` base image to a current tag plus multi-arch `@sha256:` digest so Dependabot tracks updates, avoid hardcoded runtime version numbers in active docs, and verify via `python3 scripts/check-hygiene.py`.
- **Pure-Rust / zero-C-lib dependencies:** TLS/crypto uses `rustls` + `ring` only. Enforce banned crates in `deny.toml` and keep `fuzz/deny.toml` in sync (`fuzz/deny.toml` adds only the `NCSA` allowance for `libfuzzer-sys`). Also ADR-rejected (enforced in `deny.toml` and `fuzz/deny.toml`): `wasmtime` (`ADR-0008`) and `jsonwebtoken` (`ADR-0015`). Check `Cargo.lock` transitive pins before bumping major dependencies.
- **Direct dependency scoping:** Keep test-only crates in `[dev-dependencies]` and build-only crates in `[build-dependencies]`. `scripts/check-hygiene.py` enforces a conservative filename/regex ratchet requiring every normal `[dependencies]` entry to have a direct crate reference in scanned non-test source files (`tests.rs`, `*_tests.rs`, and `src/**/tests/` are excluded). It is a guardrail rather than a full Rust parser; generated-code exceptions must be explicit in the script.
- **Runtime redaction vs. `Debug` impls:** Use `Redactor` (`crates/loadbench-core/src/safety/taint.rs`, `[REDACTED]` sentinel) for runtime/output secret scrubbing, scrubbing **before** truncation (`scrub_truncated_str`). For `Debug` impls, use `"<redacted>"` for all new impls (matching config/authz/operator tests); existing `"[REDACTED]"` cluster/MCP `Debug` tests are preserved — do not break those tests or invent ad-hoc redaction paths.
- **Constant-time comparisons & shared OIDC:** Use `loadbench_core::util::crypto::constant_time_eq` for variable-length secrets and `loadbench_core::util::crypto::constant_time_eq_fixed` for pre-hashed fixed-size digests (`subtle` is a direct dependency of `loadbench-core` only), and reuse `crates/loadbench-core/src/safety/oidc.rs` instead of duplicating JWKS/OIDC helpers in CLI or cluster.
- **gRPC / protobuf safety:** Changes to `crates/loadbench-cluster/proto/cluster.proto` must be additive-only, enforce explicit RBAC (`crates/loadbench-cluster/src/authz.rs`) on every new RPC, and register any new secret-bearing message in `.skip_debug(...)` in `crates/loadbench-cluster/build.rs` with a hand-written redacting `Debug` impl.
- **TLS provider init:** New binary entrypoints or TLS tests must call `loadbench_core::transport::install_rustls_ring_provider()`.
- **Stable `v1` public contracts:** Exit codes (`docs/compatibility-v1.md`, `crates/loadbench-cli/src/exit_codes.rs`) and `schemas/loadbench-spec.v1.json` are stable across `1.x` (additive/backward-compatible changes only). All `examples/*.yaml` must pass `loadbench validate --strict`.
- **Serial tests & proptest regressions:** Add new timing, port, or multiprocess tests to `test-group = "serial"` in `.config/nextest.toml`. Commit any shrunk regressions written to `crates/loadbench-core/proptest-regressions/`.
- **Test fixtures & gitleaks:** Use clearly synthetic, non-secret-shaped strings in tests so `.gitleaks.toml` / gitleaks does not flag fixtures.
- **Anti-slop, dead-code, and doc-sync guardrails:** Never add internal backwards-compat wrappers or `#[deprecated]` shims (update all callers and delete the old symbol), never add unconditional `#[allow(dead_code)]` / `unused` suppressions or zero-prod-caller `pub` items in production crates (gate test-only helpers behind `#[cfg(test)]` or use `#[cfg_attr(not(feature = "..."), allow(...))]` for optional features), and sync affected non-ADR docs without volatile test counts (enforced on diffs by `scripts/lint-invariants.py`; run `python3 scripts/lint-invariants.py --impacted-docs` to list mapped docs).
