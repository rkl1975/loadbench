# ADR-0011: Support Mixed-Protocol Journeys (`kind: "mixed"`), Full gRPC Streaming, and GraphQL/Importer Expansion (`v0.5.0`)

- **Status:** `Accepted`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0003` (`ProtocolConnector` / `TransportPool`), `ADR-0004` (`EffectivePolicy` / `Redactor`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`loadbench-cluster`), `ADR-0008` (`grpc` / `ws` / `sse`), `ADR-0010` (`SpecKind` / `CompiledFeatures`)
- **Related Issues / PRs:** Milestone `#5` (M5 / `v0.5.0`), Epics `#99`, `#103`, `#107`, PR `#183`
- **Affected Subsystems:** `loadbench-core` (`config/{mod,env,types,lifecycle}.rs`, `engine/{runner,lifecycle}.rs`, `protocols/grpc.rs`, `importers`, `metrics/mod.rs` [`SpecKind::Mixed` in `protocol_series_multiplier`], `safety/taint.rs`), `loadbench-cli` (`main.rs`, `commands/{mod,cluster,init_graphql}.rs` [`pub mod init_graphql;`]), `loadbench-mcp` (`sandbox.rs`), `loadbench-cluster` (`data_sync.rs`, `grpc.rs`), `schemas/loadbench-spec.v1.json`

---

## 1. Context and Problem Statement

`v0.4.0` (`ADR-0010`) wired Dynamic gRPC, WebSockets, SSE, and HTTP/3 into `loadbench.yaml` and `ScenarioRunner`, but three gaps prevent realistic end-to-end multi-protocol workloads:
1. **`Spec.kind` is single-protocol per YAML file** (`http | grpc | ws | sse | http3`), so a user cannot chain an HTTP login (`POST /login` -> extract `token`) into a gRPC or WebSocket subscription step within one `ScenarioRunner` iteration.
2. **`DynamicGrpcClient` already implements `server_streaming`, `client_streaming`, and `bidi_streaming`** (`crates/loadbench-core/src/protocols/grpc.rs`), but `GrpcStepConfig` and `ScenarioRunner` only dispatch `unary_json_outcome`.
3. **`importers/graphql.rs` already exists** (`build_graphql_payload`, `import_graphql`), but `loadbench init` lacks `--from-graphql` (introspection/SDL), `--from-proto`, `--from-insomnia`, and `--from-bruno`, and WebSocket/SSE steps lack GraphQL subscription helpers (`graphql-transport-ws`, `graphql-sse`, `graphql_no_errors`).

All extensions must preserve 100% backwards compatibility with existing `version: "1"` single-protocol specs, enforce `EffectivePolicy` and `MaxRpsLimiter` across mixed steps, and add zero C/C++ dependencies (`deny.toml`).

## 2. Decision Drivers

- **Driver 1 (Backwards Compatibility & Lazy Runtime Init):** Existing `kind: "http" | "grpc" | "ws" | "sse" | "http3"` specs must remain unchanged, and `kind: "mixed"` must lazily initialize only the protocol runtimes actually referenced by `CompiledStepKind` in the scenario.
- **Driver 2 (Single Security & Redaction Boundary):** Per-step `target` overrides in `kind: "mixed"` and `loadbench init --from-graphql <PATH_OR_URL>` introspection queries (`Commands::Init` adding `--allow-loopback`, `--allow-private-cidrs`, `--allow-hosts`, `--tls-ca`, `--header`, `--policy`) must route through `ProtocolConnector` + `EffectivePolicy` (`SsrfPolicy` + `safety.allow_hosts`). `Redactor` (`safety/taint.rs`) must **not** add `is_sensitive_field_name(k)` to global `scrub_json_with_variants` (which would match `"token"` and corrupt M6 numeric `*_tokens` metrics); instead, add a scoped `Redactor::taint_and_scrub_auth_json` for `graphql-transport-ws` `connection_init` / auth JSON payloads that scrubs only **string** leaf values under sensitive keys (never numeric/boolean metrics), plus gRPC `authorization` metadata scrubbing and auto-tainting extracted `header`/`grpc_metadata` values when `extract.secret || is_sensitive_header_name || is_sensitive_field_name`. `McpSandbox` must jail `proto_files` (already in `JAILED_PATH_KEYS`) and `SpecKind::Mixed` gRPC descriptors via `cap-std` whenever `spec.kind == SpecKind::Grpc || (spec.kind == SpecKind::Mixed && spec_has_grpc_steps(spec))`.
- **Driver 3 (Bounded Cardinality & Zero-C-Lib Portability):** `metrics/mod.rs` must compute per-step `protocol_series_multiplier` (`3x` for streaming gRPC: `<step>`, `<step>:ttfm`, `<step>:inter_msg`) across heterogeneous steps, `DynamicGrpcStream` must retain `_in_flight_permit: Option<OwnedSemaphorePermit>` + `last_message_at` (`:inter_msg`), enforce `timeouts.request` over stream drain, and return non-OK `tonic::Status`/trailers via `*_json_outcome` helpers, and all new parsers/importers must be pure Rust.

## 3. Considered Options

1. **Option 1 (Chosen):** Add `SpecKind::Mixed` (`kind: "mixed"`) with `StepConfig::{target, protocol}` (`http | http3`), `metrics/mod.rs` (`SpecKind::Mixed` in `protocol_series_multiplier`, `#100`), `extract:` (`oneOf` `jsonpath`, `header`, `grpc_metadata`—omitting `regex` to protect the `<= 15 MiB` slim binary budget), `{{var}}` `TemplateContext` propagation (`IterationContext`), `GrpcClientPool` keyed by `(slot_id, target_uri)`, lazy protocol runtime initialization, `schemas/loadbench-spec.v1.json` + `config/env.rs` wiring, and `loadbench-cluster` (`data_sync.rs`, `grpc.rs`, `commands/cluster.rs`) `CompiledFeatures` + `ProtoBundle` + `--connections` parity across all referenced protocols; wire `DynamicGrpcClient::{server,client,bidi}_streaming` with `_in_flight_permit`, `*_json_outcome`, `:ttfm`/`:inter_msg` metrics, and `min_messages`/`max_messages` checks; expose `--from-graphql <PATH_OR_URL>` (`commands/mod.rs` declaring `pub mod init_graphql;` + `commands/init_graphql.rs` in `#108`), `--from-proto`, `--from-insomnia`, `--from-bruno`, `graphql-transport-ws`, and `graphql_no_errors`.
2. **Option 2:** Keep `SpecKind` strictly single-protocol and require users to compose multi-protocol journeys via external shell scripts or `RhaiHook` FFI calls.
3. **Option 3:** Rewrite gRPC streaming on a separate client crate or adopt C-backed GraphQL/proto parsers (`libgraphqlparser`, `protobuf-c`).

## 4. Decision Outcome

**Chosen option:** **Option 1 — `SpecKind::Mixed` + Existing `DynamicGrpcClient` Streaming Wiring + Pure-Rust Importers**, because it reuses `DynamicGrpcClient`, `SseFramer`, `WsConnection`, `ProtocolConnector`, `IterationContext`, and `HistogramAggregator` without duplication, keeps single-protocol specs untouched, and maintains zero C-lib dependencies.

### Consequences

- **Positive:**
  - Single-scenario journeys can mix HTTP, HTTP/3, gRPC, WebSocket, and SSE steps while propagating extracted tokens/IDs via `IterationContext`.
  - Unlocks server, client, and bidirectional gRPC streaming metrics (`:ttfm`, `:inter_msg`) and message-count checks (`min_messages`, `max_messages`) using the already-tested `DynamicGrpcClient`.
  - Expands onboarding with `--from-graphql`, `--from-proto`, `--from-insomnia`, and `--from-bruno` while reusing `curl::rewrite_sensitive_header` for `${ENV_VAR}` secret hygiene.
- **Negative / Trade-offs:**
  - `ScenarioCompiler` and `loadbench-cluster::prepare_worker_spec` must inspect all steps in `kind: "mixed"` to determine required `CompiledFeatures` and `ProtoBundle` forwarding.
  - Pre-flight cardinality estimation must sum per-step `protocol_series_multiplier` instead of multiplying by a single `SpecKind` constant.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Per-step `target` overrides in `kind: "mixed"` and `--from-graphql <PATH_OR_URL>` introspection POSTs are validated against `EffectivePolicy` (`SsrfPolicy` + `safety.allow_hosts`). `Redactor::taint_and_scrub_auth_json` scrubs only **string** leaf values under sensitive keys in `connection_init` / auth JSON payloads (preserving global `scrub_json_with_variants` so M6 numeric `*_tokens` metrics are never redacted), alongside gRPC `authorization` metadata scrubbing and auto-tainting of sensitive `header`/`grpc_metadata` extractions. `McpSandbox` jails `proto_files` and `SpecKind::Mixed` gRPC descriptors via `cap-std` `WorkspaceJail` (removing phantom `from_proto`/`graphql_schema` keys unless an MCP `init` tool is added) and continues blocking `hooks` unless `allow_rhai: true`.
  - **Monthly Cloud / AI Cost Impact:** `$0`; `max_messages` and `timeouts.request` caps bound memory and socket lifetimes on streaming gRPC/WS steps, while lazy runtime initialization avoids allocating unused QUIC/gRPC pools.

## 5. Pros and Cons of the Options

### Option 1: `SpecKind::Mixed` + `DynamicGrpcClient` Streaming Wiring + Pure-Rust Importers
- **Good, because** it extends existing `config/types.rs`, `engine/runner.rs`, and `protocols/grpc.rs` with zero C dependencies and full `loadbench-cluster` parity.
- **Good, because** GraphQL SDL parsing can use pure-Rust `apollo-parser` or a minimal in-crate tokenizer within the `<= 30 MiB` full-feature binary budget.
- **Bad, because** mixed-step `ScenarioRunner` initialization and cluster feature-parity checks are slightly more complex than single-`SpecKind` dispatch.

### Option 2: External Shell Composition / Single-Protocol Only
- **Good, because** `SpecKind` stays simple.
- **Bad, because** users cannot share `IterationContext`, `MaxRpsLimiter`, or end-to-end journey latency histograms across HTTP login + gRPC/WS streaming steps.

### Option 3: C-Backed Parsers or Separate Streaming Client
- **Good, because** off-the-shelf C parsers exist.
- **Bad, because** C dependencies violate `deny.toml` and static `musl` portability, and rewriting `DynamicGrpcClient` duplicates working `v0.2`–`v0.4` code.

## 6. Verification & Rollback Plan

- **Verification:**
  - Unit tests for `CompiledStepKind` mixed dispatch, per-step `protocol_series_multiplier`, `extract` `oneOf` schema + auto-tainting, `taint_and_scrub_auth_json` (regression test asserting `prompt_tokens: 1200` survives `Redactor::scrub_json` intact), `graphql-transport-ws` framing, `graphql_no_errors` check, and `--from-graphql` / `--from-proto` / `--from-insomnia` / `--from-bruno` importers.
  - E2E tests against in-process `tonic` streaming servers (`server_streaming`, `client_streaming`, `bidi_streaming`) and `tokio-tungstenite` GraphQL-WS mocks, plus `cargo deny check` and `./scripts/bench.sh` binary size verification (`<= 30 MiB` full), and milestone `v0.5.0` version/ADR `Accepted`/docs hygiene in the final M5 story.
- **Rollback / Migration:**
  - `SpecKind::Mixed` and streaming `mode` fields are additive optional schema extensions (`default: unary`); existing `version: "1"` specs remain unaffected and require no migration.
