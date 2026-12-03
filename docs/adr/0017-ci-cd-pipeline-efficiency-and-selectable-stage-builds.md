# ADR-0017: CI/CD Pipeline Efficiency, `cargo-nextest`, Selectable Stage Builds, and Zero-Re-Tar Promotion

- **Status:** `Accepted`
- **Date:** 2026-12-03
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0014`, `ADR-0016`
- **Related Issues / PRs:** `ci/pipeline-efficiency-adr-0017`
- **Affected Subsystems:** `.config/nextest.toml`, `.github/workflows/{ci,stage,release,bench}.yml`, `install.sh`, `docs/architecture-and-contributing.md`, `docs/adr/`

---

## 1. Context and Problem Statement

An API-level timing audit of `rkl1975/loadbench` GitHub Actions runs identified four major sources of unnecessary runner-minute consumption and release fragility:
1. **`ci.yml` (`#47011916931`):** Even after `5aaebd0` reduced the matrix from 12 jobs (`111:35`) to 6 jobs (`34:39` raw / `38m` GitHub-rounded), `ci.yml` still forced global `RUST_TEST_THREADS=1` (serializing `9:33` + `5:06` of tests onto 1 core), ran `no-default-features` (`10:23`) and 6-feature `feature-clippy` (`6:22`) on every run, and spun up separate runners for `Rust (fmt)` (`0:19` for a `0:01` check), `Rust (fmt, clippy, test)` (`0:04`), and Docker-built `EmbarkStudios/cargo-deny-action@v2` (`0:15` build overhead).
2. **`stage.yml` (`#46720546802`):** Unconditionally launched 4 build jobs including two separate `macos-latest` (`10x` billed) runners (`aarch64-apple-darwin` at `5:54` = `59.0` billable min, and `x86_64-apple-darwin` cancelled after `15:01` queue wait, aborting downstream container/release jobs) with `lto = "fat"` / `codegen-units = 1` on macOS, lacked Buildx GHA caching and SBOM generation, and packed tarballs with tag-prefixed inner directories (`loadbench-stage-<sha>-${TARGET}/`) forcing `release.yml` to unpack and re-tar archives.
3. **`release.yml`:** Re-tarred Stage archives under `loadbench-${PROD_TAG}-${TARGET}/` (which would break future `ADR-0016` SLSA L3 archive digests), assumed all 4 targets were always present, and did not re-scan promoted GHCR digests with Trivy before tagging `:latest`.
4. **`bench.yml`:** Restored `Swatinem/rust-cache@v2` into `target/`, but invoked `./scripts/bench.sh` without `--keep-cache`, causing `scripts/bench.sh` to allocate a fresh `mktemp -d` `CARGO_TARGET_DIR` and cold-compile release binaries on every run.

## 2. Decision Drivers

- **Driver 1 (FinOps / Runner-Minute Reduction):** Cut manual CI runs from `34:39` (`38m` rounded) to `~8–11 min` in default `fast` mode, cut default Apple Silicon Stage runs from `~120+` macOS-weighted minutes to `~20–30` weighted minutes, and keep all workflows strictly `workflow_dispatch`-only (`0` automatic billing) while the repository is private (including keeping M10 `ADR-0016` `fuzz.yml` manual while private).
- **Driver 2 (Security / Supply-Chain Integrity):** Preserve `ADR-0001` (`deny.toml` zero-C-lib), `gitleaks` + `cargo deny check`, `ADR-0016` least-privilege separation between `release.yml`'s `promote` and `homebrew` jobs, tag-agnostic `loadbench-${TARGET}/` tarballs for zero-re-tar promotion, Stage SPDX SBOM generation, and zero-rebuild Trivy digest scanning in `release.yml`.
- **Driver 3 (Test Determinism & Release Flexibility):** Parallelize unit/integration tests safely via `cargo-nextest` while keeping `max-threads = 1` exclusively on timing-sensitive pacer/loopback/H3/E2E tests, and allow Stage builds to select OS/architecture targets (defaulting to Apple Silicon `aarch64-apple-darwin`) without breaking `release.yml` or `install.sh`.

## 3. Considered Options

1. **Option 1 (Chosen):** Add `.config/nextest.toml` (`serial` test-group for timing-sensitive tests) + `ci.yml` `mode: fast | full` choice input, fold `fmt` into `rust-all`, and use `taiki-e/install-action@{nextest,cargo-deny}`; add selectable OS/arch booleans + `macos_lto_thin` + single `build_macos` runner + Buildx GHA cache + tag-agnostic `loadbench-${TARGET}/` tarballs + `anchore/sbom-action@v0` SPDX SBOM in `stage.yml`; update `release.yml` for zero-re-tar byte-copy, partial-target Homebrew guard, and zero-rebuild Trivy digest scan (`trivy_digest_scan`); update `install.sh` with tag-agnostic extraction + fallback; pass `--keep-cache` in `bench.yml`.
2. **Option 2:** Keep global `RUST_TEST_THREADS=1`, unconditional 4-target `stage.yml` matrix, and re-tarring in `release.yml`, relying solely on manual `workflow_dispatch` triggers for cost control.
3. **Option 3:** Drop `no-default-features` and `feature-clippy` permanently and remove macOS builds from `stage.yml`.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Selective Manual CI/Stage Modes, `cargo-nextest`, Tag-Agnostic Tarballs, and Zero-Rebuild Release Gates**, because it preserves full pre-release verification (`mode: full` and all 4 Stage targets) while cutting routine manual CI and Stage CPU-minutes by ~70–80% and preparing `stage.yml`/`release.yml` for `ADR-0016` SLSA L3 digests.

### Consequences

- **Positive:**
  - Manual `ci.yml` default (`mode: fast`) drops from `34:39` to an estimated `~8–11 min`, while `mode: full` retains complete `no-default-features` + 6-feature `clippy` coverage.
  - Default `stage.yml` (`build_macos_arm64: true`, `macos_lto_thin: true`) eliminates the queued/cancelled 2nd `10x` macOS runner and halves macOS compile time (`~20–30` weighted min vs `~120+`).
  - Zero-re-tar byte-copy in `release.yml` preserves Stage tarball SHA256/SLSA digests (`ADR-0016`), and `trivy_digest_scan` verifies the exact promoted GHCR digest without rebuilding.
  - `bench.yml --keep-cache` restores `Swatinem/rust-cache@v2` hits (`~8–12 min` saved per bench run).
- **Negative / Trade-offs:**
  - Partial-target Stage releases omit `Formula/loadbench.rb` generation and skip the `homebrew` job in `release.yml` until all 4 targets are built in Stage.
  - `macos_lto_thin` trades maximum fat-LTO binary size/code-gen on macOS for ~2x faster `10x`-billed compiles (Linux `musl` binary budgets remain fat-LTO).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Preserves `gitleaks`, `cargo deny check`, Stage Trivy `CRITICAL,HIGH` gate, Stage SPDX SBOM attachment, Prod zero-rebuild Trivy digest gate, and `ADR-0016` separation between `promote` and `homebrew` (`HOMEBREW_TAP_TOKEN`).
  - **Monthly Cloud / AI Cost Impact:** `0` automatic GitHub Actions minutes (all 4 workflows remain `workflow_dispatch`-only); ~70–80% reduction per manual CI/Stage invocation. Planned `ADR-0016` `fuzz.yml` remains manual while the repository is private.

## 5. Pros and Cons of the Options

### Option 1: Selective Modes + `nextest` + Tag-Agnostic Byte-Copy
- **Good, because** full matrix and full 4-platform + container releases remain 1 click away while everyday iterations are fast and cheap.
- **Bad, because** `stage.yml` `plan` and `release.yml` `prep` carry slightly more conditional logic for partial target sets.

### Option 2: Keep Unconditional Matrix & Re-Tarring
- **Good, because** workflow YAML stays simpler.
- **Bad, because** every manual CI run burns ~38 billed minutes, every Stage run risks macOS `10x` queue cancellations, and re-tarring breaks `ADR-0016` SLSA digests.

### Option 3: Permanently Remove `no-default-features` / macOS Stage Builds
- **Good, because** it minimizes workflow maintenance.
- **Bad, because** feature-gate regressions and Apple Silicon binary distribution would go untested/unbuilt.

## 6. Verification & Rollback Plan

- **Verification:**
  - Validate `.github/workflows/{ci,stage,release,bench}.yml` with Python `yaml.safe_load`, `.config/nextest.toml` with Python `tomllib`, and `install.sh` with `bash -n`.
  - Exercise `ci.yml` (`mode: fast` and `mode: full`), `stage.yml` (default Apple Silicon and full 4-target + container), and `release.yml` (`dry_run: true`) via `workflow_dispatch`.
- **Rollback / Migration:**
  - Revert `.github/workflows/*.yml`, `.config/nextest.toml`, and `install.sh` in a single PR; `install.sh` already supports both `loadbench-${target}/` and legacy `loadbench-${tag}-${target}/` tarball layouts.
