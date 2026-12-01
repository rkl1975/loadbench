# ADR-0015: Adopt Enterprise Auth, Distributed `.idx` Range Sharding, and Fuel-Metered `wasmi` Hooks (`v0.9.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0003`, `ADR-0004` (`OperatorPolicy` / `Redactor`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`ClusterService`), `ADR-0007` (`HttpRangeStore` / `LBIDX01\0`), `ADR-0008` (`rhai_hook.rs`), `ADR-0010` (`CompiledFeatures`), `ADR-0011` (`SpecKind::Mixed`)
- **Related Issues / PRs:** Milestone `#9` (M9 / `v0.9.0`), Epics `#145`, `#149`, `#153`
- **Affected Subsystems:** `loadbench-core` (`config/{mod,env,lifecycle}.rs`, `engine/runner.rs`, `transport/`, `feeders/object_store.rs`, `scripting/wasm_hook.rs`, `safety/{policy,taint}.rs`), `loadbench-cluster` (`Cargo.toml`, `proto/cluster.proto`, `data_sync.rs`, `grpc.rs`), `loadbench-cli` (`Cargo.toml`, `commands/mcp.rs`, `ui/mod.rs`), `loadbench-mcp` (`Cargo.toml`, `sandbox.rs`), `schemas/loadbench-spec.v1.json`, `.github/workflows/ci.yml`, `justfile`

---

## 1. Context and Problem Statement

Enterprise adoption of `loadbench` exposes three scaling and extensibility limits in `v0.1`–`v0.8`:
1. **Authentication & Control-Plane RBAC:** `AuthConfig` only supports a single HTTP `StepConfig` refresh flow, `loadbench ui` / `ClusterService` lack OIDC/JWKS SSO and role-based access control (`viewer` / `operator` / `admin`), and `HttpRangeStore` only reads unauthenticated public `s3://`/`gs://`/`az://` URLs.
2. **Multi-GB Distributed Feeder Bottleneck:** `loadbench-cluster` currently streams feeder bundles (`<= 50 MiB`) through the coordinator (`StreamFeederBundle`), creating a memory and egress bottleneck for multi-gigabyte `unique`, `zipf`, and `per_vu` datasets.
3. **Polyglot Request/Response Hooks:** `rhai_hook.rs` (`ADR-0008`) supports Rhai only; teams with existing Rust/Go/TS logic need WebAssembly hooks. Crucially, `ADR-0008` explicitly rejected `wasmtime` due to binary size (~15–20 MiB Cranelift JIT) and `PROT_EXEC` memory mappings in hardened/distroless containers.

## 2. Decision Drivers

- **Driver 1 (Security / Zero-Trust Auth, SSRF & WASM Sandboxing):** OAuth2 token URLs and custom S3 `endpoint_url`s must pass `EffectivePolicy` (`SsrfPolicy`), while OIDC/JWKS URLs use `ssrf_policy_for_idp(&OperatorPolicy, idp_host)` (derived from `--oidc-issuer`/`--jwks-url` or `allow_idp_hosts` rather than overloading target `allow_hosts` or `ui --allow-hosts`, while enforcing `OperatorPolicy.cidrs`). `HttpRangeStore` must strip `Authorization`/`x-amz-*` on cross-origin 3xx redirects and re-sign SigV4/SharedKey per hop. `Redactor` (`safety/taint.rs`) must allow hyphens (`-`) in `match_sensitive_query_param` and scrub `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `x-goog-signature`, `x-goog-credential`, and OAuth2 secrets (alongside existing `sig`). WASM hooks must have zero WASI FS/socket/env/clock access, `16 MiB` memory cap, fuel metering via `OperatorPolicy::max_hook_operations`, and independent `McpSandbox` `--allow-wasm` (default `false` in `commands/mcp.rs`) decoupled from `RHAI_FORBIDDEN_KEYS` with `WorkspaceJail::read_bytes_capped` pre-loading.
- **Driver 2 (FinOps / Zero Coordinator Relay Egress):** Distributed `.idx` (`LBIDX01\0`) byte-range sharding must let workers issue signed HTTP `Range` GETs directly to object storage (`$0` coordinator relay bandwidth).
- **Driver 3 (Zero-C-Lib & `ADR-0008` Compliance):** Must use direct `ring` for SigV4/JWS/JWT/JWKS (avoiding `jsonwebtoken` and `aws-lc-sys`) and pure-Rust `wasmi` interpreter (zero C deps, no `PROT_EXEC` JIT, `~1.5 MiB` overhead within the `<= 30 MiB` full binary budget).

## 3. Considered Options

1. **Option 1 (Chosen):** Add additive target auth strategies (`oauth2_client_credentials`, `ring` `RS256`/`ES256`/`EdDSA` `jwt_assertion`, pure-Rust `ring` `aws_sigv4`, dynamic `rustls::client::ResolvesClientCert` `mtls_client_rotation`; updating `prepare_worker_spec` in `data_sync.rs` to preserve worker `aws_sigv4`/`mtls_client_rotation`) plus OIDC/JWKS (strict `alg` allowlist, `iss`/`aud`/`exp`/`nbf`, `--oidc-role-claim`, separated from worker mTLS+`join_token` auth) + `viewer`/`operator`/`admin` RBAC for `ui`/`ClusterService`; extend `HttpRangeStore` with signed `s3://`/`gs://`/`az://` Range GETs and `FeederShardPlan` / remote `LeaseUniqueBatch` `.idx` sharding; add feature-gated `wasm-hooks` runtime (forwarded across `loadbench-{cli,mcp,cluster}/Cargo.toml`, `schemas/loadbench-spec.v1.json`, `config/{mod,env}.rs`, `ci.yml`, `justfile`) using `wasmi` (`0.40+`) with fuel metering and `StreamWasmBundle`.
2. **Option 2:** Adopt `wasmtime` for WASM hooks and `object_store` / `aws-sdk-rust` crates for S3/GCS/Azure.
3. **Option 3:** Keep coordinator-relayed `StreamFeederBundle` and Rhai-only scripting, delegating enterprise auth to external sidecar proxies.

## 4. Decision Outcome

**Chosen option:** **Option 1 — `ring` Enterprise Auth/RBAC, Direct Worker `.idx` Object-Store Sharding, and `wasmi` Fuel-Metered Hooks**, because it satisfies `ADR-0008` and `deny.toml` zero-C-lib constraints, eliminates coordinator feeder bottlenecks, and keeps static `musl` distroless containers free of `PROT_EXEC`.

### Consequences

- **Positive:**
  - Workers fetch disjoint `.idx` byte/row ranges directly from `s3://`, `gs://`, and `az://` via signed SSRF-pinned `Range` GETs, scaling to multi-GB datasets without coordinator RAM/egress spikes.
  - Direct `ring` SigV4/JWS/JWKS implementation (~250 LOC) avoids pulling `aws-lc-sys` or extra crypto trees.
  - `wasmi` delivers deterministic fuel-metered polyglot hooks with `~1.5 MiB` binary overhead and a restricted ABI mirroring `rhai_hook.rs` (`MAX_STEP_JUMPS_PER_ITERATION = 64`).
- **Negative / Trade-offs:**
  - `wasmi` interpreter execution is slower than Cranelift JIT for heavy CPU loops (appropriate for lightweight request/response header/body hooks bounded by `10_000` fuel units).
  - Direct `ring` SigV4/GCP/Azure signing requires thorough vector testing across cloud providers.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** UI and `ClusterService` enforce `viewer`/`operator`/`admin` RBAC from `ssrf_policy_for_idp`-pinned OIDC/JWKS tokens (`RS256|ES256|EdDSA`, rejecting `alg: none` and `HS256`, verifying `iss`/`aud`/`exp`/`nbf`, separate from worker mTLS+`join_token`). `prepare_worker_spec` preserves worker `aws_sigv4`/`mtls_client_rotation`. `HttpRangeStore` strips auth headers on cross-origin 3xx redirects and re-signs per hop. `Redactor` (`match_sensitive_query_param` allowing `-`) scrubs `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `x-goog-signature`, `x-goog-credential`, `sig`, and OAuth2 secrets (`SecretSetUpdate`). `McpSandbox` enforces `allow_rhai` and `allow_wasm` (`--allow-wasm` default `false` in `commands/mcp.rs`) independently, and pre-loads `.wasm` bytes via `WorkspaceJail::read_bytes_capped`. `.wasm` cluster bundles verify SHA-256 and `CompiledFeatures::wasm_hooks` parity.
  - **Monthly Cloud / AI Cost Impact:** Eliminates coordinator relay egress (`$0` relay bandwidth) for multi-GB feeders and bounds per-request WASM CPU via `wasmi` fuel metering.

## 5. Pros and Cons of the Options

### Option 1: `ring` Auth/RBAC + Direct `.idx` Sharding + `wasmi` (`wasm-hooks`)
- **Good, because** it stays 100% pure Rust (`ring` + `rustls`), avoids `PROT_EXEC` JIT pages, preserves `<= 30 MiB` full binary size, and scales `unique`/`zipf`/`per_vu` feeders horizontally.
- **Bad, because** `wasmi` host ABI bindings and cloud-signing helpers must be maintained in-repo.

### Option 2: `wasmtime` + `aws-sdk-rust`
- **Good, because** `wasmtime` is fast and `aws-sdk-rust` is official.
- **Bad, because** `wasmtime` violates `ADR-0008` (~15–20 MiB bloat + `PROT_EXEC`), and `aws-sdk-rust` pulls `aws-lc-sys` / `aws-lc-rs`, violating `deny.toml`.

### Option 3: Sidecar Auth Proxies + Rhai-Only + Coordinator Relay
- **Good, because** no new auth/sharding/WASM code is required.
- **Bad, because** coordinator `50 MB` gRPC limits block multi-GB distributed datasets and sidecars break single-binary ergonomics.

## 6. Verification & Rollback Plan

- **Verification:**
  - AWS official SigV4 test vectors, JWKS rotation + expired/tampered JWT rejection tests, and `401`/`403` RBAC matrix on `loadbench ui` and `ClusterService`.
  - Multi-worker mocked SSRF-pinned `s3://` `.idx` sharding test verifying zero duplicate rows across 3 workers in `unique`, `zipf`, and `per_vu` modes.
  - `wasmi` fuel-exhaustion, OOM (`> 16 MiB`), infinite-loop trap, and `McpSandbox` rejection tests, plus `cargo deny check` and `./scripts/bench.sh`.
- **Rollback / Migration:**
  - `wasm-hooks` is isolated behind an optional Cargo feature; `auth.refresh_interval` + `auth.step` and `<= 50 MiB` `StreamFeederBundle` remain 100% backwards-compatible.
