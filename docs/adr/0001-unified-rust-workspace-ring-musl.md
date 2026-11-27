# ADR-0001: Adopt Unified Rust Cargo Workspace with `ring` TLS, Static `musl` Builds, and Single-Pass YAML 1.2 Schema

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #1 (F1), #27 (F7)
- **Affected Subsystems:** `Cargo.toml`, `loadbench-core`, `loadbench-cli`, `loadbench-mcp`, `loadbench-cluster`, `loadbench-report`, `schemas/`

---

## 1. Context and Problem Statement

`loadbench` targets local developer workstations, CI/CD pipelines, and distributed Kubernetes/container clusters across Linux (`x86_64`, `aarch64`) and macOS (`arm64`, `x86_64`). Delivering a zero-compile, single static binary (~10–14 MB for `v0.1` slim `musl`; ~15–22 MB for `v0.2` full) requires eliminating external C/C++ system library dependencies (`openssl-sys`, `libcurl`, `onig`, `aws-lc-sys`) that break static `musl` cross-compilation and bloat container images.

At the same time, `v0.2` introduces heavy optional capabilities (`mcp`, `cluster`, `tui`, `dashboard`, `protocols`, `telemetry`, `scripting`) that must not bloat `v0.1` builds or introduce duplicate workspace dependencies. Finally, declarative `loadbench.yaml` parsing must avoid YAML 1.1/1.2 dual-parser drift (e.g., Norway problem `NO` -> `false`, unquoted octal/sexagesimal coercion) and must work offline in air-gapped CI runners.

## 2. Decision Drivers

- **Driver 1 (FinOps / CI Cost):** Keep binary size small (~10–14 MB slim, ~15–22 MB full) and Cargo feature compilation modular to minimize CI build minutes, container registry storage, and cold-start pull times.
- **Driver 2 (Security / Supply Chain):** Eliminate C/C++ TLS/crypto FFI (`openssl-sys`, `aws-lc-sys`) and network-fetched schemas (`resolve-http` disabled) to reduce CVE surface area and guarantee deterministic offline validation.
- **Driver 3 (Reliability / Portability):** Guarantee reproducible static `musl` builds (`gcr.io/distroless/static-debian12:nonroot`) and single-pass YAML 1.2 parsing with exact span error reporting.

## 3. Considered Options

1. **Option 1 (Chosen):** Unified Cargo workspace with feature-gated `v0.2` crates/modules, `rustls` pinned workspace-wide to `ring` (`default-features = false`), `flate2` `rust_backend`, and single-pass `saphyr` + embedded `jsonschema`.
2. **Option 2:** Separate repositories/binaries for `v0.1` CLI, MCP server, and distributed cluster nodes using `openssl-sys` or `aws-lc-sys`.
3. **Option 3:** Dual YAML 1.1 (`serde_yaml`) + JSON Schema validation with runtime HTTP schema resolution.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Unified Cargo workspace with `ring` TLS, static `musl`, and single-pass `saphyr` YAML 1.2**, because it delivers a single distributable static binary across local, CI, MCP, and cluster modes while enforcing strict pure-Rust supply-chain hygiene via `cargo-deny`.

### Consequences

- **Positive:**
  - Zero external C/C++ system dependencies; static `x86_64`/`aarch64` `musl` binaries build cleanly and run on `distroless/static-debian12:nonroot`.
  - Workspace-wide `rustls` `ring` pinning (`ring::default_provider().install_default()` in `main()`) prevents crypto provider panics when multiple crates pull `rustls`.
  - Single-pass `saphyr` (`MarkedYaml` -> `serde_json::Value` + span map -> `jsonschema` without `resolve-http` -> `serde_json::from_value`) eliminates YAML 1.1/1.2 drift and enables offline `loadbench validate` via `include_str!("../../schemas/loadbench-spec.v1.json")`.
  - Feature-gating `v0.2` (`mcp`, `cluster`, `tui`, `dashboard`, `protocols`, `telemetry`, `scripting`) keeps `v0.1` slim.
- **Negative / Trade-offs:**
  - `ring` lacks FIPS-validated crypto compared to `aws-lc-sys`; mitigated by keeping `rustls` abstracted behind workspace dependency configuration if a future enterprise FIPS build is ever required.
  - `saphyr` requires explicit post-parse `${ENV_VAR}` interpolation and scalar coercion logic on typed fields.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Eliminates `openssl-sys` / `aws-lc-sys` memory-safety exposure and disables remote HTTP `$ref` schema fetching (`resolve-http` off) so untrusted specs cannot trigger SSRF during `validate`.
  - **Monthly Cloud / AI Cost Impact:** `$0` incremental SaaS cost; reduces CI runner minutes and container image transfer/storage via ~10–22 MB static distroless images.

## 5. Pros and Cons of the Options

### Option 1: Unified Cargo Workspace + `ring` + Single-Pass `saphyr`
- **Good, because** a single binary simplifies distribution (`cargo-dist`, Homebrew, `distroless` container) and ensures `loadbench-core` types/safety policies are shared identically across `run`, `mcp`, `coordinator`, and `worker`.
- **Bad, because** workspace `Cargo.toml` feature unification must be tested in CI (`--no-default-features` vs `--all-features`) to prevent accidental feature leakage.

### Option 2: Separate Binaries / `openssl-sys` or `aws-lc-sys`
- **Good, because** each binary has an isolated dependency tree.
- **Bad, because** `openssl-sys` and `aws-lc-sys` require C toolchains (`cmake`, `nasm`, `perl`) that complicate cross-arch `musl` builds and increase CVE churn; separate binaries duplicate safety policy and transport code.

### Option 3: `serde_yaml` (YAML 1.1) + Runtime HTTP Schema Fetch
- **Good, because** `serde_yaml` is familiar to existing Rust projects.
- **Bad, because** `serde_yaml` is unmaintained, uses YAML 1.1 semantics, and runtime HTTP schema fetching breaks air-gapped CI and introduces SSRF risk.

## 6. Verification & Rollback Plan

- **Verification:** `deny.toml` explicitly bans `openssl-sys` and `aws-lc-sys` in CI (`EmbarkStudios/cargo-deny-action@v2`); `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` validate workspace builds; `Dockerfile` + Trivy scan verify static `musl` distroless packaging.
- **Rollback / Migration:** `Cargo.toml` feature flags allow disabling individual `v0.2` crates without affecting `v0.1` core; `schemas/loadbench-spec.v1.json` is versioned (`version: "1"`) for forward-compatible schema evolution.
