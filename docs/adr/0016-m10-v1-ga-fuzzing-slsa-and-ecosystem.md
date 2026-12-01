# ADR-0016: Freeze `v1.0.0` Public Contracts, Add Continuous Fuzzing (`cargo-fuzz`/`proptest`), SLSA Level 3 Attestation, and Launch `loadbench.dev` (`v1.0.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0004` (`OperatorPolicy` / `SsrfPolicy`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`ClusterService`), `ADR-0007`, `ADR-0009`, `ADR-0010`, `ADR-0013` (`compare` exit codes), `ADR-0015` (`wasmi`)
- **Related Issues / PRs:** Milestone `#10` (M10 / `v1.0.0`), Epics `#157`, `#160`, `#163`
- **Affected Subsystems:** `Cargo.toml` (`exclude = ["fuzz"]`), `schemas/loadbench-spec.v1.json`, `loadbench-report`, `loadbench-cli` (`main.rs`, `commands/run.rs`), `Dockerfile.operator`, `.github/workflows/` (`ci.yml`, `fuzz.yml`, `stage.yml`, `release.yml`, `site.yml`), `fuzz/` (new isolated crate), `install.sh`, `SECURITY.md`, `docs/site/`

---

## 1. Context and Problem Statement

Before tagging `v1.0.0` GA, `loadbench` must formalize four production guarantees:
1. **Public Contract Stability:** `schemas/loadbench-spec.v1.json` (`version: "1"`), `RunReport` `SCHEMA_VERSION`, NDJSON/JUnit/Markdown outputs, and CLI exit codes (`0` pass/`compare` `inconclusive`, `1` threshold/check/feeder-exhausted/`diff`/`compare` regression, `2` circuit-breaker abort/`--max-cost-usd`, `3` config/schema/policy/SSRF/`validate --strict`/unsupported-feature, `4` internal/I/O/cluster error, `130` `SIGINT`/`Ctrl-C`, aligning `commands/run.rs` with `commands/cluster.rs`) must be frozen with a documented additive-only `1.x` compatibility policy and `loadbench validate --strict` hygiene checks (`main.rs`, exiting `3` on warnings).
2. **Parser & Security Boundary Hardening:** YAML/env interpolation, SSRF IPv4/IPv6 tunnel canonicalization (`safety/ssrf.rs`), `.idx`/CSV/JSONL feeders, cluster protobuf/`HdrHistogram` merging, `wasmi` hook loading, and `McpSandbox` path canonicalization need continuous fuzzing (`cargo-fuzz`) and deterministic PR property testing (`proptest`).
3. **Verifiable Supply Chain:** `stage.yml` compiles static `musl` / macOS binaries, `Dockerfile.operator`, and `IMAGE_DIGEST` at exact `GITHUB_SHA`, and `release.yml` promotes them with `SHA256SUMS.txt` and Homebrew formulas, but the pipeline lacks least-privilege per-job `stage.yml` and `release.yml` permissions (`permissions: {}`), tag-agnostic `loadbench-${TARGET}/` inner tarball layout (matching `install.sh` without re-tarring), `Dockerfile.operator` `operator_image_ref` / `operator_image_digest` manifest + Trivy/SLSA L3/Cosign coverage, build-time SLSA Level 3 provenance attestations (`actions/attest-build-provenance` on raw binaries + `${IMAGE_REF}@${IMAGE_DIGEST}` / `${OPERATOR_IMAGE_REF}@${OPERATOR_IMAGE_DIGEST}` in `stage.yml`), CycloneDX/SPDX SBOMs (`cargo-cyclonedx` + `syft` at `GITHUB_SHA`), `resolve`-before-`checkout` ordering (`stage_sha`) + `environment: production` + Sigstore Cosign keyless OIDC signing + `.bundle`/SBOM uploads in `release.yml` (byte-copying `stage-dist/*.tar.gz` without re-tarring or breaking SLSA archive digests), `install.sh` verification of `SHA256SUMS.txt` + `.bundle` (replacing `${archive_name}.sha256` and pinning `REPO="rkl1975/loadbench"` unless `--allow-custom-repo`), 40-char commit-SHA Action pinning, and `SECURITY.md`.
4. **Canonical Registry & Documentation Site:** `https://loadbench.dev` needs live hosting for `/schemas/v1.json`, `/install.sh`, protocol/operator/auth guides, and reproducible benchmark dashboards.

## 2. Decision Drivers

- **Driver 1 (Supply-Chain Isolation & Zero-C-Lib Release Binary):** `libfuzzer-sys` / `arbitrary` must live in an isolated `fuzz/Cargo.toml` with `exclude = ["fuzz"]` in root `Cargo.toml` so `cargo deny check` (`all-features = true`) and release `musl` binaries remain 100% pure Rust; `proptest` (`1.6`) must be `dev-dependencies` only.
- **Driver 2 (Security / OIDC Scoping & Continuous SSRF Defense):** `stage.yml` must pack binaries into tag-agnostic `loadbench-${TARGET}/` directories (matching `install.sh` `${TMP_DIR}/loadbench-${target}/loadbench` so `release.yml` byte-copies `stage-dist/*.tar.gz` -> `prod-dist/*.tar.gz` without re-tarring or breaking SLSA L3 digests), replace workflow-level `permissions:` with `permissions: {}` and per-job scopes (`build`: `contents: read, id-token: write, attestations: write`; `package_container`: `contents: read, packages: write, id-token: write, attestations: write`; `publish_stage`: `contents: write`), and include `Dockerfile.operator` (`operator_image_ref` / `operator_image_digest`) in `stage-manifest.json` + Trivy scan + SLSA L3 (`actions/attest-build-provenance`) + Cosign signing. `release.yml` must set top-level `permissions: {}` with per-job scopes (`promote`: `contents: write, packages: write, id-token: write, attestations: write`; `homebrew`: `contents: read`), resolve `stage-manifest.json` *before* `actions/checkout ref: ${{ steps.resolve.outputs.stage_sha }}`, and gate `promote`/`homebrew` on `environment: production`. All third-party Actions in `ci.yml`/`stage.yml`/`release.yml`/`fuzz.yml`/`site.yml` must be pinned to 40-char commit SHAs (`# vX.Y.Z` + Dependabot); `fuzz.yml` uses `+nightly`, job-scoped `issues: write` (scheduled `main` only), redacted crash issues, `-rss_limit_mb=2048`, ASan, and deduplication across `safety/ssrf.rs`, `McpSandbox`, M9 auth, M6 LLM SSE, and M7 replay; `install.sh` must pin `REPO="rkl1975/loadbench"` (rejecting `LOADBENCH_REPO` overrides unless explicit `--allow-custom-repo` is passed), replace `${archive_name}.sha256` with `SHA256SUMS.txt` + `SHA256SUMS.txt.bundle` (verifying the archive strictly against Cosign-verified `SHA256SUMS.txt`), add `--require-cosign`, and verify `cosign verify-blob` with pinned `--certificate-oidc-issuer https://token.actions.githubusercontent.com` and `--certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'` alongside `gh attestation verify` against `stage.yml` in `SECURITY.md`; `loadbench.dev` must emit **both** Cloudflare Pages `_headers` and `<meta http-equiv="Content-Security-Policy">` CSP.
- **Driver 3 (FinOps / Zero-Cost CI & Static Hosting):** Nightly `fuzz.yml` runs a parallel matrix across all 9 targets with `timeout-minutes: 25`, `actions/cache@v4` (`<= 50 MiB`), `retention-days: 14`, and a `workflow_dispatch` `max_total_time` input (default `900` public / `300` private-safe) on standard `ubuntu-latest` runners (`9 targets × (900s + +nightly ASan compile)` = `~4,860–5,400 min/mo`, assuming `$0` on public-repo runners since it exceeds private-repo quotas); PR `ci.yml` bounds property tests via `PROPTEST_CASES=64` + committed `proptest-regressions/`; and `loadbench.dev` deploys as a static site (Cloudflare Pages / GitHub Pages) with `$0` compute/database overhead and `.github/workflows/site.yml` checking `docs/**`, `README.md`, `SECURITY.md`, `schemas/loadbench-spec.v1.json`, and `install.sh`.

## 3. Considered Options

1. **Option 1 (Chosen):** Freeze `v1` schemas/reports/exit codes (`0`/`1`/`2`/`3`/`4`/`130`) + `loadbench validate --strict` (`main.rs`); add `proptest` (`PROPTEST_CASES=64` + `proptest-regressions/`) in PR `ci.yml` and isolated `fuzz/` (`exclude = ["fuzz"]`) nightly `+nightly` `cargo-fuzz` workflow (`fuzz.yml` parallel matrix across 9 targets with `timeout-minutes: 25`, `actions/cache@v4`, `retention-days: 14`, `-rss_limit_mb=2048`, ASan, `workflow_dispatch` `max_total_time` input, and committed seed corpora); generate `cargo-cyclonedx` + `syft` SBOMs and `actions/attest-build-provenance` (SLSA L3 on raw binaries + `${IMAGE_REF}@${IMAGE_DIGEST}` and `Dockerfile.operator` `operator_image_ref` / `operator_image_digest` + Trivy) at build time in `stage.yml` (tag-agnostic `loadbench-${TARGET}/` tarballs, least-privilege `permissions: {}` + per-job scopes, 40-char SHA-pinned Actions, preserving exact `GITHUB_SHA` / `Cargo.lock` parity), then in `release.yml` (`permissions: {}` with `promote` vs `homebrew: contents: read`) download `stage-manifest.json` in `resolve` before `actions/checkout` at `stage_sha`, gate `promote`/`homebrew` on `environment: production`, run `sigstore/cosign-installer`, sign/attest byte-copied promoted tarballs (without re-tarring) + `SHA256SUMS.txt` + `${IMAGE_REF}@${IMAGE_DIGEST}` + `${OPERATOR_IMAGE_REF}@${OPERATOR_IMAGE_DIGEST}`, upload `*.bundle`/`*.cdx.json`/`*.spdx.json`, update `install.sh` (`loadbench-${target}/loadbench`, `SHA256SUMS.txt` + `.bundle`, `--require-cosign`, `REPO="rkl1975/loadbench"` unless `--allow-custom-repo`, and `release.yml@refs/heads/main` OIDC SAN regex), and create `SECURITY.md`; launch static `loadbench.dev` emitting both Cloudflare `_headers` and `<meta>` CSP and `.github/workflows/site.yml` schema-parity/link checks.
2. **Option 2:** Defer fuzzing and SLSA L3 / Cosign signing until post-`v1.0.0`, shipping `v1.0.0` with `SHA256SUMS.txt` only.
3. **Option 3:** Add `libfuzzer-sys` directly to workspace `Cargo.toml` dev-dependencies or host `loadbench.dev` on a dynamic server.

## 4. Decision Outcome

**Chosen option:** **Option 1 — `v1` Contract Freeze, Isolated `cargo-fuzz`/`proptest`, SLSA L3 + Cosign + SBOMs, and Static `loadbench.dev`**, because it gives enterprise adopters cryptographic provenance, continuous parser/SSRF hardening, and an immutable `v1` schema guarantee with zero impact on release binary size or `deny.toml`.

### Consequences

- **Positive:**
  - Users can cryptographically verify every `loadbench` binary and GHCR image via `cosign verify-blob` and `gh attestation verify` against SLSA v1.0 provenance and CycloneDX/SPDX SBOMs.
  - Nightly fuzzing across 9 critical attack surfaces (`fuzz_yaml_spec`, `fuzz_ssrf_ip`, `fuzz_feeder_idx_csv`, `fuzz_cluster_proto`, `fuzz_wasm_hook`, `fuzz_mcp_sandbox`, `fuzz_auth_jwt_sigv4`, `fuzz_llm_sse`, `fuzz_replay_and_http_auth`) with committed seed corpora catches panics, OOMs, and SSRF/auth/path-canonicalization edge cases continuously.
  - `loadbench validate --strict` (`main.rs`) flags insecure production patterns (plaintext `http://` or `ws://` target/collector URLs, unpinned remote feeders) with exit `3` before CI runs.
- **Negative / Trade-offs:**
  - `v1` schema freeze requires all future `1.x` features to be strictly additive optional fields; breaking changes must wait for `version: "2"`.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `stage.yml` (`build` and `package_container` jobs) holds job-scoped `id-token: write` / `attestations: write` for build-time SLSA L3 attestations, while `release.yml` sets top-level `permissions: {}` and scopes `id-token: write` / `attestations: write` strictly to `promote` (`homebrew` gets `contents: read`). `install.sh` pins `REPO="rkl1975/loadbench"` (unless `--allow-custom-repo`) and verifies `SHA256SUMS.txt` + `.bundle` with `release.yml@refs/heads/main` OIDC SAN pinning (`--require-cosign`). Continuous `fuzz_ssrf_ip` and `McpSandbox` fuzzing harden SSRF and path-traversal defenses.
  - **Monthly Cloud / AI Cost Impact:** `$0` runtime cost; static `loadbench.dev` hosting is `$0` compute, and nightly `fuzz.yml` (`9 targets × (900s + +nightly ASan compile)` = `~4,860–5,400 min/mo`) assumes public-repo runner billing (`$0`) with a `workflow_dispatch` `max_total_time` input for private/ad-hoc bounds.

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
  - `v04_e2e_suite.rs` + M5–M9 E2E suites (`grpc_runner_integration.rs`, `llm_integration.rs`, `find_limit_e2e.rs`, `replay_e2e.rs`, M8/M9 E2E suites) 100% passing; `./scripts/bench.sh` confirming `<= 15 MiB` slim and `<= 30 MiB` full binary budgets; `Cargo.toml` bumped to `1.0.0` (building on `0.4.0` pre-M5 and `0.5.0`–`0.9.0` per milestone) and `ADR-0011`–`0016` transitioned to `Accepted`.
  - Dry-run `release.yml` verifying `cosign verify-blob` (`release.yml@refs/heads/main` SAN regex), `gh attestation verify` (for both `loadbench` and `Dockerfile.operator` `operator_image_digest`), `SHA256SUMS.txt` + `.bundle` via `install.sh --require-cosign` (tag-agnostic `loadbench-${TARGET}/` extraction & `REPO` pinning), SBOM artifacts, and `Formula/loadbench.rb`, plus CI link/schema parity check for `loadbench.dev`.
- **Rollback / Migration:**
  - `fuzz.yml` and `loadbench.dev` deployment are decoupled from the `loadbench` binary; if an attestation step fails in `release.yml`, `stage.yml` immutable artifacts remain intact for re-promotion without rebuilding.
