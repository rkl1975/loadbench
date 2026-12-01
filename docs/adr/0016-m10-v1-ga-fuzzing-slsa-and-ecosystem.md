# ADR-0016: Freeze `v1.0.0` Public Contracts, Add Continuous Fuzzing (`cargo-fuzz`/`proptest`), SLSA Level 3 Attestation, and Launch `loadbench.dev` (`v1.0.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Milestone `#10` (M10 / `v1.0.0`), Epics `#157`, `#160`, `#163`
- **Affected Subsystems:** `schemas/loadbench-spec.v1.json`, `loadbench-report`, `loadbench-cli`, `.github/workflows/` (`ci.yml`, `fuzz.yml`, `release.yml`), `fuzz/` (new isolated crate), `install.sh`, `SECURITY.md`, `docs/site/`

---

## 1. Context and Problem Statement

Before tagging `v1.0.0` GA, `loadbench` must formalize four production guarantees:
1. **Public Contract Stability:** `schemas/loadbench-spec.v1.json` (`version: "1"`), `RunReport` `SCHEMA_VERSION`, NDJSON/JUnit/Markdown outputs, and CLI exit codes (`0`, `1`, `2`, `3`, `130`) must be frozen with a documented additive-only `1.x` compatibility policy and `loadbench validate --strict` hygiene checks.
2. **Parser & Security Boundary Hardening:** YAML/env interpolation, SSRF IPv4/IPv6 tunnel canonicalization (`safety/ssrf.rs`), `.idx`/CSV/JSONL feeders, cluster protobuf/`HdrHistogram` merging, and `wasmi` hook loading need continuous fuzzing (`cargo-fuzz`) and deterministic PR property testing (`proptest`).
3. **Verifiable Supply Chain:** `release.yml` currently builds static `musl` tarballs, GHCR images, and Homebrew formulas via `stage.yml` promotion, but lacks SLSA Level 3 provenance attestations, Sigstore Cosign keyless OIDC signatures, and CycloneDX/SPDX SBOMs.
4. **Canonical Registry & Documentation Site:** `https://loadbench.dev` needs live hosting for `/schemas/v1.json`, `/install.sh`, protocol/operator/auth guides, and reproducible benchmark dashboards.

## 2. Decision Drivers

- **Driver 1 (Supply-Chain Isolation & Zero-C-Lib Release Binary):** `libfuzzer-sys` / `arbitrary` must live in an isolated `fuzz/Cargo.toml` outside the workspace `Cargo.toml` so `cargo deny check` and release `musl` binaries remain 100% pure Rust; `proptest` (`1.6`) must be `dev-dependencies` only.
- **Driver 2 (Security / OIDC Scoping & Continuous SSRF Defense):** `id-token: write` and `attestations: write` in `release.yml` must be scoped strictly to the release job; continuous fuzzing of `safety/ssrf.rs` and `McpSandbox` path canonicalization prevents regressions; `install.sh` must verify `SHA256SUMS.txt` and optionally `cosign verify-blob`.
- **Driver 3 (FinOps / Zero-Cost CI & Static Hosting):** Nightly `fuzz.yml` uses bounded `max_total_time=900` per target on standard `ubuntu-latest` runners, and `loadbench.dev` deploys as a static site (Cloudflare Pages / GitHub Pages) with `$0` compute/database overhead.

## 3. Considered Options

1. **Option 1 (Chosen):** Freeze `v1` schemas/reports/exit codes + `loadbench validate --strict`; add `proptest` in PR `ci.yml` and isolated `fuzz/` nightly `cargo-fuzz` workflow (`fuzz.yml`); add `sigstore/cosign-installer`, `actions/attest-build-provenance` (SLSA L3), and `cargo-cyclonedx` + `syft` SBOMs to `release.yml` + `install.sh` verification; launch static `loadbench.dev` with CI schema-parity and link checks.
2. **Option 2:** Defer fuzzing and SLSA L3 / Cosign signing until post-`v1.0.0`, shipping `v1.0.0` with `SHA256SUMS.txt` only.
3. **Option 3:** Add `libfuzzer-sys` directly to workspace `Cargo.toml` dev-dependencies or host `loadbench.dev` on a dynamic server.

## 4. Decision Outcome

**Chosen option:** **Option 1 — `v1` Contract Freeze, Isolated `cargo-fuzz`/`proptest`, SLSA L3 + Cosign + SBOMs, and Static `loadbench.dev`**, because it gives enterprise adopters cryptographic provenance, continuous parser/SSRF hardening, and an immutable `v1` schema guarantee with zero impact on release binary size or `deny.toml`.

### Consequences

- **Positive:**
  - Users can cryptographically verify every `loadbench` binary and GHCR image via `cosign verify-blob` and `gh attestation verify` against SLSA v1.0 provenance and CycloneDX/SPDX SBOMs.
  - Nightly fuzzing across 5 critical attack surfaces (`fuzz_yaml_spec`, `fuzz_ssrf_ip`, `fuzz_feeder_idx_csv`, `fuzz_cluster_proto`, `fuzz_wasm_hook`) catches panics, OOMs, and SSRF canonicalization edge cases continuously.
  - `loadbench validate --strict` flags insecure production patterns (plaintext HTTP, unpinned remote feeders) before CI runs.
- **Negative / Trade-offs:**
  - `v1` schema freeze requires all future `1.x` features to be strictly additive optional fields; breaking changes must wait for `version: "2"`.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `id-token: write` / `attestations: write` permissions are scoped strictly to the release attestation job. Continuous `fuzz_ssrf_ip` and `McpSandbox` fuzzing harden SSRF and path-traversal defenses.
  - **Monthly Cloud / AI Cost Impact:** `$0` runtime cost; static `loadbench.dev` hosting and bounded `900s` nightly fuzzing runs incur minimal/zero CI overhead.

## 5. Pros and Cons of the Options

### Option 1: Contract Freeze + Isolated `fuzz/` + SLSA L3/Cosign + Static `loadbench.dev`
- **Good, because** it delivers enterprise supply-chain compliance, zero workspace `deny.toml` pollution, and `$0` static docs/schema hosting.
- **Bad, because** `fuzz/Cargo.toml` requires separate dependency updates from the main workspace.

### Option 2: Ship `v1.0.0` with `SHA256SUMS.txt` Only
- **Good, because** `release.yml` requires fewer changes.
- **Bad, because** enterprise security teams increasingly mandate SLSA provenance, SBOMs, and Cosign signatures for `v1.0.0` CI/CD tooling.

### Option 3: Workspace-Embedded `libfuzzer-sys` / Dynamic Docs Site
- **Good, because** a single `Cargo.toml` manages everything.
- **Bad, because** `libfuzzer-sys` introduces C/C++ sanitizer linkage into workspace resolution and a dynamic docs backend adds unnecessary FinOps and security surface.

## 6. Verification & Rollback Plan

- **Verification:**
  - Full `ci.yml` feature matrix (`--no-default-features`, default, individual features, `--all-features`), `cargo deny check`, and `proptest` regression suite green.
  - `v04_e2e_suite.rs` + M8/M9 E2E suites 100% passing; `./scripts/bench.sh` confirming `<= 15 MiB` slim and `<= 30 MiB` full binary budgets.
  - Dry-run `release.yml` verifying `cosign verify-blob`, `gh attestation verify`, `SHA256SUMS.txt`, SBOM artifacts, and `Formula/loadbench.rb`, plus CI link/schema parity check for `loadbench.dev`.
- **Rollback / Migration:**
  - `fuzz.yml` and `loadbench.dev` deployment are decoupled from the `loadbench` binary; if an attestation step fails in `release.yml`, `stage.yml` immutable artifacts remain intact for re-promotion without rebuilding.
