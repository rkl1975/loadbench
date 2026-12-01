# ADR-0015: Adopt Enterprise Auth, Distributed `.idx` Range Sharding, and Fuel-Metered `wasmi` Hooks (`v0.9.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0003`, `ADR-0004` (`OperatorPolicy` / `Redactor`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`ClusterService`), `ADR-0007` (`HttpRangeStore` / `LBIDX01\0`), `ADR-0008` (`rhai_hook.rs`), `ADR-0010` (`CompiledFeatures`), `ADR-0011` (`SpecKind::Mixed`)
- **Related Issues / PRs:** Milestone `#9` (M9 / `v0.9.0`), Epics `#145`, `#149`, `#153`
- **Affected Subsystems:** `loadbench-core` (`config/{mod,env,lifecycle}.rs`, `engine/runner.rs`, `transport/{pool,redirect}.rs`, `feeders/object_store.rs`, `scripting/wasm_hook.rs`, `safety/{policy,taint}.rs`), `loadbench-cluster` (`Cargo.toml`, `proto/cluster.proto`, `data_sync.rs`, `grpc.rs`), `loadbench-cli` (`Cargo.toml`, `main.rs`, `commands/{cluster,mcp}.rs`, `ui/mod.rs`), `loadbench-mcp` (`Cargo.toml`, `sandbox.rs`, `tools.rs`), `schemas/loadbench-spec.v1.json`, `.github/workflows/ci.yml`, `justfile`

---

## 1. Context and Problem Statement

Enterprise adoption of `loadbench` exposes three scaling and extensibility limits in `v0.1`–`v0.8`:
1. **Authentication & Control-Plane RBAC:** `AuthConfig` only supports a single HTTP `StepConfig` refresh flow, `loadbench ui` / `ClusterService` lack OIDC/JWKS SSO and role-based access control (`viewer` / `operator` / `admin`), and `HttpRangeStore` only reads unauthenticated public `s3://`/`gs://`/`az://` URLs.
2. **Multi-GB Distributed Feeder Bottleneck:** `loadbench-cluster` currently streams feeder bundles (`<= 50 MiB`) through the coordinator (`StreamFeederBundle`), creating a memory and egress bottleneck for multi-gigabyte `unique`, `zipf`, and `per_vu` datasets.
3. **Polyglot Request/Response Hooks:** `rhai_hook.rs` (`ADR-0008`) supports Rhai only; teams with existing Rust/Go/TS logic need WebAssembly hooks. Crucially, `ADR-0008` explicitly rejected `wasmtime` due to binary size (~15–20 MiB Cranelift JIT) and `PROT_EXEC` memory mappings in hardened/distroless containers.

## 2. Decision Drivers

- **Driver 1 (Security / Zero-Trust Auth, SSRF & WASM Sandboxing):** OAuth2 token URLs and custom S3 `endpoint_url`s must pass `EffectivePolicy` (`SsrfPolicy`), while OIDC/JWKS URLs use `ssrf_policy_for_idp(&OperatorPolicy, idp_hosts)` with `max_redirects: 0` pinning both `--oidc-issuer` and `--jwks-url` hosts (or `OperatorPolicy.allow_idp_hosts`) rather than overloading target `allow_hosts` or `ui --allow-hosts`, while enforcing `OperatorPolicy.cidrs`. OIDC/JWKS validation must enforce `--oidc-audience`, unknown-`kid` refresh cooldown (`>= 60s`) + `256 KiB` body cap, mandatory `exp` (`<= 60s` leeway) + `jwk.kty`/`use`/`alg` binding, `--tls-cert`/`--tls-key` (or explicit `--allow-insecure-http`) on `loadbench ui`, OIDC support in `validate_bind_and_auth`, and `.get_all(...)` duplicate `Host`/`Origin` rejection in `ui/mod.rs`. `transport/redirect.rs` and `HttpRangeStore` must strip all `is_sensitive_header_name(name)` + `x-amz-*`/`x-ms-*` on cross-origin 3xx redirects and strip + re-sign SigV4/SharedKey against `next_uri` on same-origin 3xx redirects. `aws_sigv4` must handle S3 (`x-amz-content-sha256` + single URI encode) vs API Gateway (double URI encode), sign `x-amz-security-token` inside `SignedHeaders` with STS refresh and IMDS gating (`allow_metadata: true`), and execute after `before_request` hooks + `Host` insertion in `TransportPool::prepare_request`. M9 credential structs must implement redacted `Debug` (`"[REDACTED]"`) and `zeroize::ZeroizeOnDrop`; `Redactor` (`safety/taint.rs`) must allow hyphens (`-`) in `match_sensitive_query_param` and scrub `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `x-goog-signature`, `x-goog-credential`, and OAuth2 secrets (alongside existing `sig`). `LeaseUniqueBatch`/`AckUniqueBatch` must bind mTLS `OU=loadbench-worker` + `CN == worker_id`. `McpSandbox` must add all M9 key/cert/SA-credentials keys (`mtls_client_rotation`, `jwt_assertion`, `gs://` SA key, `wasm_path`) to `JAILED_PATH_KEYS` (`read_bytes_capped` into `RunnerOptions`, with MCP-mode reloads routed through `Arc<cap_std::fs::Dir>` or disk polling disallowed). WASM hooks must have zero WASI filesystem, socket, env, or clock/random imports (exposing only explicit `unix_timestamp_ms` matching `rhai_hook.rs`), `StoreLimitsBuilder` (`table_elements(1024).instances(1).tables(2).memories(1)`), `16 MiB` memory cap, `<= 4 MiB` `.wasm` size cap, proportional host-fn fuel (`64 KiB`/CRLF checks) via `OperatorPolicy::max_hook_operations`, and independent `McpSandbox` `--allow-wasm` (default `false` in `commands/mcp.rs`) using **structural** hook value inspection (bare string or `{script|path|rhai}` → Rhai; `{wasm_path|wasm_inline}` → WASM; reject hybrids) across `preflight_yaml_scan`, `scan_json_value_with_ctx`, and `enforce_spec_capabilities`, plus `RunnerOptions::with_allow_wasm` and `with_preloaded_wasm_modules` (forbidding `std::fs::read` in MCP mode).
- **Driver 2 (FinOps / Zero Coordinator Relay Egress):** Distributed `.idx` (`LBIDX01\0`) byte-range sharding must let workers issue signed HTTP `Range` GETs directly to object storage (`$0` coordinator relay bandwidth).
- **Driver 3 (Zero-C-Lib & `ADR-0008` Compliance):** Must use direct `ring` for SigV4/JWS/JWT/JWKS (avoiding `jsonwebtoken` and `aws-lc-sys`) and pure-Rust `wasmi` interpreter (zero C deps, no `PROT_EXEC` JIT, `~1.5 MiB` overhead within the `<= 30 MiB` full binary budget).

## 3. Considered Options

1. **Option 1 (Chosen):** Add additive target auth strategies (`oauth2_client_credentials`, `ring` `RS256`/`ES256`/`EdDSA` `jwt_assertion`, pure-Rust `ring` `aws_sigv4`, dynamic `rustls::client::ResolvesClientCert` `mtls_client_rotation` with pre-swap pair validation, prior `CertifiedKey` retention on reload error, and `SecretSetUpdate` PEM streaming; updating `prepare_worker_spec` in `data_sync.rs` to preserve worker `aws_sigv4`/`mtls_client_rotation`) plus OIDC/JWKS (strict `alg` allowlist, `iss`/`aud`/`exp`/`nbf`, `--oidc-audience`, `--oidc-role-claim`, `kid` cooldown, separated from worker mTLS+`join_token` auth) + `viewer`/`operator`/`admin` RBAC for `ui`/`ClusterService`; extend `HttpRangeStore` with signed `s3://`/`gs://`/`az://` Range GETs and `FeederShardPlan` / remote `LeaseUniqueBatch` `.idx` sharding; add feature-gated `wasm-hooks` runtime (forwarded across `loadbench-{cli,mcp,cluster}/Cargo.toml`, `schemas/loadbench-spec.v1.json`, `config/{mod,env}.rs` splitting `scripting` vs `wasm-hooks` checks, `main.rs` `validate_spec_wasm_hooks`, `grpc.rs` `CompiledFeatures` + `StreamWasmBundle`, `ci.yml`, `justfile`) using `wasmi` (`0.40+`) with fuel metering, `StoreLimitsBuilder`, `<= 4 MiB` `.wasm` cap, and `StreamWasmBundle`.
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
  - **Tenant Isolation / Auth Impact:** UI and `ClusterService` enforce `viewer`/`operator`/`admin` RBAC from `ssrf_policy_for_idp`-pinned (`max_redirects: 0`) OIDC/JWKS tokens (`RS256|ES256|EdDSA`, rejecting `alg: none` and `HS256`, verifying `iss`/`aud`/`exp`/`nbf`/`jwk.kty`, `--oidc-audience`, `kid` cooldown, `ui` TLS + `.get_all` `Host`/`Origin` checks, separate from worker mTLS+`join_token`). `LeaseUniqueBatch`/`AckUniqueBatch` bind mTLS `OU=loadbench-worker` + `CN == worker_id`. `prepare_worker_spec` preserves worker `aws_sigv4`/`mtls_client_rotation` (with `SecretSetUpdate` PEM streaming + pre-swap validation). `transport/redirect.rs` and `HttpRangeStore` strip sensitive headers on cross-origin 3xx redirects and re-sign SigV4 per hop on same-origin redirects. M9 credential structs implement redacted `Debug` and `ZeroizeOnDrop`. `Redactor` (`match_sensitive_query_param` allowing `-`) scrubs `x-amz-security-token`, `x-amz-signature`, `x-amz-credential`, `x-goog-signature`, `x-goog-credential`, `sig`, and OAuth2 secrets (`SecretSetUpdate`). `McpSandbox` enforces `allow_rhai` and `allow_wasm` (`--allow-wasm` default `false` in `commands/mcp.rs`) independently via **structural** hook value inspection (blocking bare-string and `{ path }` Rhai hooks under `--allow-wasm`), jails all M9 key/SA/WASM paths in `JAILED_PATH_KEYS` (`read_bytes_capped` into `RunnerOptions::with_preloaded_wasm_modules`), and `.wasm` cluster bundles (`<= 4 MiB`) verify SHA-256 and `CompiledFeatures::wasm_hooks` parity.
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
  - `wasmi` fuel-exhaustion (including proportional host-function fuel), `StoreLimitsBuilder` table-bomb, OOM (`> 16 MiB`), `> 4 MiB` `.wasm` rejection, infinite-loop trap, and `McpSandbox` structural Rhai-vs-WASM rejection tests (bare-string and `{ path }` under `--allow-wasm`), plus `cargo deny check`, `./scripts/bench.sh`, and milestone `v0.9.0` version/ADR `Accepted`/docs hygiene in the final M9 story.
- **Rollback / Migration:**
  - `wasm-hooks` is isolated behind an optional Cargo feature; `auth.refresh_interval` + `auth.step` and `<= 50 MiB` `StreamFeederBundle` remain 100% backwards-compatible.
