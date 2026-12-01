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
- **Mixed-Protocol Journeys (`kind: "mixed"`):** Allows a single scenario to chain HTTP, HTTP/3, gRPC, WebSocket, and SSE steps while propagating extracted variables (`extract:` + `{{var}}` via `TemplateContext`, distinct from `${ENV_VAR}` startup env substitution) across protocol boundaries via `IterationContext`. `ScenarioRunner` lazily initializes only the protocol runtimes referenced by `CompiledStepKind`, and `loadbench-cluster` enforces `CompiledFeatures` parity for every protocol in the spec.
- **Full gRPC Streaming:** Wires `DynamicGrpcClient::server_streaming`, `client_streaming`, and `bidi_streaming` (already implemented in `crates/loadbench-core/src/protocols/grpc.rs`) into `GrpcStepConfig` and `ScenarioRunner`, adding `:ttfm` / `:inter_msg` metrics and `min_messages` / `max_messages` checks.
- **GraphQL & Importers:** Exposes `loadbench init --from-graphql` (SSRF-pinned introspection or SDL file), `--from-proto`, `--from-insomnia`, and `--from-bruno`, plus `graphql-transport-ws` and GraphQL-over-SSE subscription helpers and `graphql_no_errors` checks.

### M6 (`v0.6.0`): AI / LLM & Agentic Workload Benchmarking
- **Zero-Copy Streaming Telemetry (`--features llm`):** Extends `SseFramer`'s `poll_frame()` arrival `Instant` with provider chunk decoders (`openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse`, `custom_sse`) to record **TTFT**, **ITL**, **TPOT**, token throughput, and `finish_reason` counts.
- **Agentic Multi-Turn Loops:** Adds `agentic_loop` mode with bounded per-VU `ConversationState` (`messages[]`), `tool_calls` parsing, deterministic mock or SSRF-pinned live HTTP/gRPC/MCP `tool_handlers`, and `agent_turns` / `agent_task_success_rate` metrics.
- **Token Cost Guardrails:** Adds YAML-overridable token pricing tables and `--max-cost-usd` / `safety.max_estimated_cost_usd` pre-flight and live circuit breakers, with `McpSandboxConfig::allow_external_llm: false` by default.

### M7 (`v0.7.0`): Capacity Discovery (`find-limit`), Statistical Regression Gates (`compare`) & Traffic Replay
- **Capacity Discovery (`loadbench find-limit`):** Automates AIMD ramp + bracketed binary search over `ScenarioRunner` (and `loadbench-cluster`) to find **Max Sustainable RPS** and **Knee-of-Curve** while respecting `thresholds`, `GeneratorHealth`, `OperatorPolicy.max_rps`, and `--max-probes` budgets.
- **Statistical Regression Gates (`loadbench compare` & `--repeat N`):** Extends `loadbench-report/src/diff.rs` and `RunHistoryStore` with multi-run baseline windowing (`--baseline-tag`, `--last-n`), MAD outlier trimming, Welch's t-test, Mann-Whitney U, and Holm-Bonferroni correction.
- **Traffic Replay (`loadbench replay`):** Replays sanitized HAR 1.2, Nginx/Envoy NDJSON, and OTLP/HTTP trace JSON via streaming `serde_json` (zero `libpcap`), timestamp-paced by `--speed`, stripping auth headers by default, and gating non-idempotent methods behind `--allow-mutations`.

### M8 (`v0.8.0`): Live Control Plane, Kubernetes Operator & Interactive TUI
- **Live Control Plane:** Adds `ObserveCluster` streaming and `Pause`/`Resume` RPCs to `ClusterService`, `loadbench coordinator --ui-bind` for embedded `axum` dashboard serving, and `loadbench ui --attach` over mandatory mTLS (`--ca-pin`).
- **Kubernetes Operator (`loadbench-operator`):** Standalone pure-Rust `kube-rs` (`rustls-tls` + `ring` + `derive`, `k8s-openapi` `v1_32` + `schemars`) controller reconciling `LoadTest` and `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1`) with ephemeral per-run mTLS secrets, immutable `OperatorPolicy` `ConfigMap`s, `Lease` leader election, and least-privilege namespaced RBAC.
- **Interactive TUI & Dashboard:** Upgrades `ratatui` TUI with `+`/`-` rate scaling (clamped to `OperatorPolicy.max_rps`), `p` pause/resume, `1`–`4`/`Tab` view switching, and `x` two-keystroke abort, alongside matching Web UI tables and controls.

### M9 (`v0.9.0`): Enterprise Auth, Distributed Feeder Sharding & Sandboxed WASM Hooks
- **Enterprise Auth & RBAC:** Adds OAuth2 `client_credentials`, `ring`-signed JWT assertions (`RS256`/`ES256`/`EdDSA`), pure-Rust AWS SigV4, and dynamic `rustls` mTLS client cert rotation for targets, plus OIDC/JWKS (`TransportPool` + `ssrf_policy_for_idp`) and `viewer`/`operator`/`admin` RBAC for `ui` and `ClusterService`.
- **Distributed `.idx` Range Sharding:** Adds SigV4/GCP/Azure signing to `HttpRangeStore` and `FeederShardPlan` / remote `LeaseUniqueBatch` resolution so workers read disjoint byte/row ranges directly via HTTP `Range` GETs, eliminating the `50 MB` coordinator gRPC feeder relay bottleneck.
- **Sandboxed WASM Hooks (`--features wasm-hooks`):** Adopts pure-Rust `wasmi` (interpreter + deterministic fuel metering, `16 MiB` linear memory cap, zero WASI FS/net/clock, zero `PROT_EXEC` JIT) instead of `wasmtime`, preserving `ADR-0008` and static `musl` compliance.

### M10 (`v1.0.0`): GA Schema Freeze, Continuous Fuzzing, SLSA L3 & `loadbench.dev`
- **GA Contract Freeze:** Locks `schemas/loadbench-spec.v1.json`, `RunReport` `SCHEMA_VERSION`, and CLI exit codes (`0`/`1`/`2`/`3`/`4`/`130`, with `compare` regression exiting `1` matching `diff` and `SIGINT` exiting `130`), and adds `loadbench validate --strict` (exiting `3` on warnings).
- **Continuous Fuzzing & Property Testing:** Runs deterministic `proptest` invariants on every PR in `ci.yml` and nightly `cargo-fuzz` targets (`fuzz/Cargo.toml` excluded from root workspace) covering YAML/env, SSRF IP canonicalization, `.idx`/CSV, cluster protobuf/`HdrHistogram`, `wasmi` hooks, and `McpSandbox` path canonicalization.
- **SLSA L3, Cosign & `loadbench.dev`:** Generates build-time CycloneDX/SPDX SBOMs and `actions/attest-build-provenance` SLSA L3 attestations in `stage.yml`, promotes with Sigstore Cosign keyless OIDC signing in `release.yml`, adds `install.sh` signature verification + `SECURITY.md`, and launches `https://loadbench.dev`.
