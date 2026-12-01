# `loadbench` Roadmap: M5 (`v0.5.0`) – M10 (`v1.0.0`)

This roadmap defines the engineering plan for **`loadbench`** from `v0.5.0` (M5) through `v1.0.0` GA (M10), building on the `v0.1.0`–`v0.4.0` foundation (`ADR-0001` through `ADR-0010`).

Every milestone preserves `loadbench`'s core invariants:
- **Zero-C-Lib Supply Chain (`deny.toml`):** Pure-Rust `rustls` + `ring` only; `openssl-sys`, `aws-lc-sys`, `reqwest`, `memmap2`, `serde_yaml`, `curl-sys`, `onig_sys`, `libz-sys`, and `libsqlite3-sys` remain banned.
- **Single Non-Bypassable Security Boundary:** All target dials, telemetry/IdP endpoints, and replay traffic flow through `EffectivePolicy` (`operator_policy ∩ spec`), canonical SSRF IP pinning (`ssrf.rs`), `Redactor` secret-taint scrubbing, and `cap-std` MCP sandboxing.
- **Feature-Gated Binary Budgets:** Static `musl` portability with `<= 15 MiB` slim core and `<= 30 MiB` full-feature release binary budgets.
- **100% `v1` Backwards Compatibility:** Existing `version: "1"`, `kind: "http" | "grpc" | "ws" | "sse" | "http3"` specs remain valid across all `1.x` releases.

---

## Milestone Dependency DAG

```mermaid
flowchart LR
    V04["v0.1.0–v0.4.0 Baseline (ADR-0001..0010)"]
    M5["M5 (v0.5.0): Mixed Journeys, gRPC Streaming, GraphQL & Importers (ADR-0011)"]
    M6["M6 (v0.6.0): AI / LLM & Agentic Benchmarking (ADR-0012)"]
    M7["M7 (v0.7.0): find-limit, compare & Traffic Replay (ADR-0013)"]
    M8["M8 (v0.8.0): Live Control Plane, K8s Operator & TUI (ADR-0014)"]
    M9["M9 (v0.9.0): Enterprise Auth, Sharded Feeders & wasmi Hooks (ADR-0015)"]
    M10["M10 (v1.0.0 GA): Schema Freeze, Fuzzing, SLSA L3 & loadbench.dev (ADR-0016)"]

    V04 --> M5
    V04 --> M7
    V04 --> M8
    M5 --> M6
    M5 --> M9
    M6 --> M10
    M7 --> M10
    M8 --> M9
    M8 --> M10
    M9 --> M10
```

---

## Release Summary & ADR Index

| Milestone | Target Version | Focus | Key Deliverables | Tracking (Milestone / Epics) | Proposed ADR |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M5** | `v0.5.0` | **Mixed-Protocol Journeys & gRPC Streaming** | `kind: "mixed"` multi-protocol scenarios with shared `IterationContext`; `DynamicGrpcClient` `server_streaming` / `client_streaming` / `bidi_streaming` + `:ttfm`/`:inter_msg` metrics; `loadbench init --from-graphql`, `--from-proto`, `--from-insomnia`, `--from-bruno`; `graphql-transport-ws` & GraphQL-SSE | Milestone `#5` · `#99`, `#103`, `#107` | [ADR-0011](./adr/0011-m5-mixed-protocol-journeys-and-grpc-streaming.md) |
| **M6** | `v0.6.0` | **AI / LLM & Agentic Benchmarking** | Feature-gated `llm` module (`SpecKind::Llm` / `sse.profile`) built on zero-copy `SseFramer` for TTFT, ITL, TPOT, tok/s, and finish-reason metrics; `agentic_loop` multi-turn `ConversationState` + `tool_calls` dispatch; pre-flight & live `--max-cost-usd` budget circuit breaker | Milestone `#6` · `#111`, `#115`, `#119` | [ADR-0012](./adr/0012-m6-ai-llm-and-agentic-benchmarking.md) |
| **M7** | `v0.7.0` | **Capacity Discovery, Statistical Gates & Replay** | `loadbench find-limit` (AIMD + binary-search max sustainable RPS & knee-of-curve); `loadbench run --repeat N` + `loadbench compare` (MAD outlier trimming, Welch's t-test, Mann-Whitney U, Holm-Bonferroni); `loadbench replay` (HAR/NDJSON/OTLP JSON with `--allow-mutations` gate) | Milestone `#7` · `#122`, `#126`, `#130` | [ADR-0013](./adr/0013-m7-capacity-discovery-regression-gates-and-replay.md) |
| **M8** | `v0.8.0` | **Live Control Plane, K8s Operator & TUI** | `ObserveCluster`, `Pause`/`Resume` RPCs + `coordinator --ui-bind` + `loadbench ui --attach` (mTLS); pure-Rust `loadbench-operator` (`kube-rs` + `rustls/ring`, `LoadTest` & `LoadTestCluster` CRDs); interactive `ratatui` TUI (`+`/`-`/`p`/`Tab`/`x`) | Milestone `#8` · `#134`, `#138`, `#142` | [ADR-0014](./adr/0014-m8-live-control-plane-k8s-operator-and-tui.md) |
| **M9** | `v0.9.0` | **Enterprise Auth, Sharded Feeders & WASM Hooks** | OAuth2 `client_credentials`, `ring` JWT assertions (`RS256`/`ES256`/`EdDSA`), AWS SigV4, mTLS cert rotation, OIDC/JWKS + RBAC (`viewer`/`operator`/`admin`) for UI & cluster; signed `s3://`/`gs://`/`az://` `.idx` byte-range sharding; fuel-metered `wasmi` hooks (`wasm-hooks`) | Milestone `#9` · `#145`, `#149`, `#153` | [ADR-0015](./adr/0015-m9-enterprise-auth-sharded-feeders-and-wasm-hooks.md) |
| **M10** | `v1.0.0` | **GA Schema Freeze, Fuzzing, SLSA L3 & Launch** | Frozen `schemas/loadbench-spec.v1.json` + `RunReport` + exit codes + `validate --strict`; `proptest` in PR CI + nightly `cargo-fuzz` (`fuzz/`); SLSA L3 provenance, Sigstore Cosign keyless OIDC signing & CycloneDX/SPDX SBOMs; `loadbench.dev` launch | Milestone `#10` · `#157`, `#160`, `#163` | [ADR-0016](./adr/0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md) |

---

## Milestone Summaries

### M5 (`v0.5.0`): Mixed-Protocol Journeys, Full gRPC Streaming & Importers
- **Mixed-Protocol Journeys (`kind: "mixed"`):** Allows a single scenario to chain HTTP, HTTP/3, gRPC, WebSocket, and SSE steps while propagating extracted variables (`extract:` `oneOf` `jsonpath` / `header` / `grpc_metadata`, no `regex` to preserve the `<= 15 MiB` slim budget, with auto-tainting on sensitive extractions + `{{var}}` via `TemplateContext`, distinct from `${ENV_VAR}` startup env substitution) across protocol boundaries via `IterationContext`. `ScenarioRunner` lazily initializes only the protocol runtimes referenced by `CompiledStepKind`, and `loadbench-cluster` enforces `CompiledFeatures` parity for every protocol in the spec.
- **Full gRPC Streaming:** Wires `DynamicGrpcClient::server_streaming`, `client_streaming`, and `bidi_streaming` (already implemented in `crates/loadbench-core/src/protocols/grpc.rs`) into `GrpcStepConfig` and `ScenarioRunner`, adding `:ttfm` / `:inter_msg` metrics and `min_messages` / `max_messages` checks.
- **GraphQL & Importers:** Exposes `loadbench init --from-graphql` (SSRF-pinned introspection or SDL file), `--from-proto`, `--from-insomnia`, and `--from-bruno`, plus `graphql-transport-ws` (using scoped `Redactor::taint_and_scrub_auth_json` on `connection_init` string leaves only, never global `scrub_json_with_variants`) and GraphQL-over-SSE subscription helpers and `graphql_no_errors` checks.

### M6 (`v0.6.0`): AI / LLM & Agentic Workload Benchmarking
- **Zero-Copy Streaming Telemetry (`--features llm`):** Extends `SseFramer`'s `poll_frame()` arrival `Instant` with provider chunk decoders (`openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse`, `custom_sse`) to record **TTFT**, **ITL**, **TPOT**, token throughput, and `finish_reason` counts.
- **Agentic Multi-Turn Loops:** Adds `agentic_loop` mode with bounded per-VU `ConversationState` (`messages[]`), `tool_calls` parsing (`max_tool_calls_per_turn`, `<= 64 KiB` argument/result caps, `NON_ALPHANUMERIC` path/query encoding), deterministic mock or SSRF-pinned live HTTP/gRPC/MCP `tool_handlers` (`protocols/mcp_client.rs`, `frame_error_records` framing), and `agent_turns` / `agent_task_success_rate` metrics.
- **Token Cost Guardrails:** Adds YAML-overridable token pricing tables (including `reasoning_per_1m` and fail-closed exit `3` on unknown non-loopback models) and `--max-cost-usd` / `safety.max_estimated_cost_usd` (`AtomicU64` nano-USD 3-phase reservation ledger, cluster worker sharding, aborted-stream `char/4` settlement, `McpArgs --max-cost-usd`), with `McpSandboxConfig::allow_external_llm: false` by default.

### M7 (`v0.7.0`): Capacity Discovery (`find-limit`), Statistical Regression Gates (`compare`) & Traffic Replay
- **Capacity Discovery (`loadbench find-limit`):** Automates AIMD ramp + bracketed binary search over local `ScenarioRunner` (with cluster `find-limit` deferred post-M8) to find **Max Sustainable RPS** and **Knee-of-Curve** (`±15%` convergence band) while respecting `thresholds`, `GeneratorHealth` (`dropped_iterations`, `dispatch_lag_p99_ms`), `OperatorPolicy.max_rps`, `--max-duration`, and `--max-probes` budgets (`CapacityReport` in `RunReport`).
- **Statistical Regression Gates (`loadbench compare` & `--repeat N`):** Extends `loadbench-report/src/diff.rs` and `RunHistoryStore` with multi-run baseline windowing (`--baseline-tag`, `--last-n`), MAD outlier trimming, Welch's t-test, Mann-Whitney U, and Holm-Bonferroni correction (exiting `1` on regression).
- **Traffic Replay (`loadbench replay`):** Replays sanitized HAR 1.2, Nginx/Envoy NDJSON, and OTLP/HTTP trace JSON via streaming `serde_json` (zero `libpcap`), local-only in M7 (exit `3` on `coordinator --spec`), rebasing absolute URLs onto `--target <BASE_URL>` by default (opt-in `--replay-recorded-hosts` + `allow_hosts`), timestamp-paced by `--speed`, stripping auth headers by default, and gating non-idempotent methods behind `--allow-mutations`.

### M8 (`v0.8.0`): Live Control Plane, Kubernetes Operator & Interactive TUI
- **Live Control Plane:** Adds `ObserveCluster` streaming and `Pause`/`Resume` RPCs to `ClusterService` (with mTLS `OU`/`CN` + OIDC RBAC authorization on all control/worker RPCs and server-side `OperatorPolicy.max_rps` clamping on `ScaleRate`), `loadbench coordinator --ui-bind` for embedded `axum` dashboard serving, and `loadbench ui --attach` over mandatory mTLS (`--ca-pin`, gated behind `#[cfg(all(feature = "dashboard", feature = "cluster"))]`).
- **Kubernetes Operator (`loadbench-operator`):** Standalone pure-Rust `kube-rs` (`rustls-tls` + `ring` + `derive`, `k8s-openapi` `v1_32` + `schemars`) controller reconciling `LoadTest` and `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1` with OpenAPI/CEL bounds, warm-pool secret/taint/TLS pool reset, and dedicated Linux `Dockerfile.operator` + `--exclude loadbench-operator` across non-operator `ci.yml`/`justfile` arms) with ephemeral per-run mTLS secrets, immutable `--operator-policy-configmap` on the operator Deployment (never user-writable `LoadTest.spec`), PSS `restricted` + `automountServiceAccountToken: false`, default-deny `NetworkPolicy`, `Lease` leader election, and least-privilege namespaced RBAC (`deployments`, `loadtests`, `loadtestclusters(/status)`).
- **Interactive TUI & Dashboard:** Upgrades `ratatui` TUI with `+`/`-` rate scaling (clamped to `OperatorPolicy.max_rps`), `p` pause/resume, `1`–`4`/`Tab` view switching, and `x` two-keystroke abort, alongside matching Web UI tables and controls.

### M9 (`v0.9.0`): Enterprise Auth, Distributed Feeder Sharding & Sandboxed WASM Hooks
- **Enterprise Auth & RBAC:** Adds OAuth2 `client_credentials`, `ring`-signed JWT assertions (`RS256`/`ES256`/`EdDSA`), pure-Rust AWS SigV4 (S3 `x-amz-content-sha256`/single-encode vs API Gateway double-encode, signed `x-amz-security-token`, STS refresh, IMDS gating, redirect re-signing/stripping), and dynamic `rustls` mTLS client cert rotation (pre-swap pair validation, `SecretSetUpdate` PEM streaming, `cap-std` MCP jailing, `ZeroizeOnDrop` + redacted `Debug`), plus OIDC/JWKS (`TransportPool` + `ssrf_policy_for_idp` pinning `--oidc-issuer`/`--jwks-url` with `max_redirects: 0`, `--oidc-audience`, `kid` refresh cooldown, mandatory `exp`/JWK `kty`, `ui` TLS + duplicate `Host`/`Origin` checks) and `viewer`/`operator`/`admin` RBAC for `ui` and `ClusterService`.
- **Distributed `.idx` Range Sharding:** Adds SigV4/GCP/Azure signing (`cap-std` jailed `gs://` SA keys) to `HttpRangeStore` and `FeederShardPlan` / remote `LeaseUniqueBatch` (`worker_id` peer binding) resolution so workers read disjoint byte/row ranges directly via HTTP `Range` GETs, eliminating the `50 MB` coordinator gRPC feeder relay bottleneck.
- **Sandboxed WASM Hooks (`--features wasm-hooks`):** Adopts pure-Rust `wasmi` (interpreter + deterministic fuel metering including host-function fuel, `StoreLimitsBuilder` table/instance caps, `16 MiB` linear memory cap, `<= 4 MiB` `.wasm` cap, zero WASI filesystem, socket, env, or clock/random imports—exposing only explicit `unix_timestamp_ms` matching `rhai_hook.rs`—and zero `PROT_EXEC` JIT), structural Rhai-vs-WASM hook classification under `--allow-wasm` + `RunnerOptions::with_allow_wasm` / preloaded bytecode map, preserving `ADR-0008` and static `musl` compliance.

### M10 (`v1.0.0`): GA Schema Freeze, Continuous Fuzzing, SLSA L3 & `loadbench.dev`
- **GA Contract Freeze:** Locks `schemas/loadbench-spec.v1.json`, `RunReport` `SCHEMA_VERSION`, and CLI exit codes (`0`/`1`/`2`/`3`/`4`/`130`, with `compare` regression exiting `1` matching `diff` and `SIGINT` exiting `130`), and adds `loadbench validate --strict` (exiting `3` on warnings). (Note: `Cargo.toml` bumps to `0.4.0` before M5, and each milestone's final story owns its `0.5.0`–`0.9.0` version bump, ADR `Accepted` transition, and docs/examples updates.)
- **Continuous Fuzzing & Property Testing:** Runs deterministic `proptest` (`PROPTEST_CASES=64` + `proptest-regressions/`) invariants on every PR in `ci.yml` and nightly `cargo-fuzz` targets (`fuzz/Cargo.toml` excluded from root workspace; `fuzz.yml` parallel matrix with `timeout-minutes: 25`, `actions/cache@v4`, `retention-days: 14`, `-rss_limit_mb=2048`, ASan) covering YAML/env, SSRF IP canonicalization, `.idx`/CSV, cluster protobuf/`HdrHistogram`, `wasmi` hooks, `McpSandbox` path canonicalization, plus `fuzz_auth_jwt_sigv4`, `fuzz_llm_sse`, and `fuzz_replay_and_http_auth`.
- **SLSA L3, Cosign & `loadbench.dev`:** Generates build-time CycloneDX/SPDX SBOMs and `actions/attest-build-provenance` SLSA L3 attestations in `stage.yml` (least-privilege `permissions: {}` + per-job `id-token: write`/`attestations: write`, 40-char SHA-pinned Actions), promotes via `resolve`-before-`checkout` at `stage_sha` with `environment: production` and Sigstore Cosign keyless OIDC signing (`.bundle`) in `release.yml`, adds `install.sh` `--require-cosign` + `SECURITY.md`, and launches `https://loadbench.dev` (emitting both `_headers` and `<meta>` CSP).
