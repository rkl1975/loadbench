# ADR-0010: Wire Dynamic gRPC, WebSockets, SSE, HTTP/3, Telemetry Sinks, Rhai Hooks, and Cluster Support into `loadbench.yaml` and `ScenarioRunner` (`v0.4`)

- **Status:** `Accepted`
- **Date:** 2026-11-30
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** `#83–#87`, `#88–#98` (M4 / `v0.4.0`)
- **Affected Subsystems:** `loadbench-core` (`config`, `engine`, `protocols`, `telemetry`, `scripting`, `safety`, `metrics`), `loadbench-cli`, `loadbench-mcp`, `loadbench-cluster`, `loadbench-report`, `schemas/loadbench-spec.v1.json`

---

## 1. Context and Problem Statement

In `v0.2` (`ADR-0008`) and `v0.3` (`ADR-0009`), `loadbench-core` implemented standalone pure-Rust clients and runtimes for Dynamic gRPC (`protocols/grpc.rs`), WebSockets (`protocols/ws.rs`), General SSE (`protocols/sse.rs`), HTTP/3 (`protocols/h3.rs`), Prometheus Remote Write / OTLP/HTTP / `/metrics` exposition (`telemetry/mod.rs`), and sandboxed Rhai hooks (`scripting/rhai_hook.rs`). However, `loadbench.yaml` remained restricted to `SpecKind::Http` (`kind: "http"` only), `ScenarioRunner` only dispatched HTTP/1.1 and HTTP/2 requests, and `loadbench coordinator` lacked `--spec` orchestration across distributed workers.

Wiring these capabilities into the declarative YAML v1 contract, `ScenarioRunner`, `loadbench mcp`, and `loadbench-cluster` must preserve every core `loadbench` invariant:
1. **Backwards compatibility** for existing `version: "1"`, `kind: "http"` specs.
2. **Single non-bypassable security boundary** across target dials, telemetry collectors, `/metrics` scrape endpoints, Rhai scripts, and MCP filesystem access.
3. **Zero-C-lib supply-chain & static `musl` portability** (`rustls` + `ring` only; zero external C/C++ libraries and no SQLite/`libsqlite3-sys`, matching `loadbench-report`'s `RunHistoryStore` JSON index persistence).
4. **Feature-gated slim binaries** with deterministic fail-fast diagnostics when optional Cargo features are disabled.

## 2. Decision Drivers

- **Driver 1 (Backwards Compatibility & Additive Schema):** Existing `version: "1"`, `kind: "http"` YAML specs must continue to validate and execute with zero changes, while extending `schemas/loadbench-spec.v1.json` and `config/env.rs` (`${ENV_VAR}` scalar coercions) additively.
- **Driver 2 (Single Security Boundary & Swarm Hardening):**
  - Target protocol dials must share `EffectivePolicy` (`operator_policy ∩ spec`) and `ScenarioRunner`'s single `MaxRpsLimiter` (`ProtocolConnector::with_ssrf_policy`), blocking IPv6-embedded private/loopback/metadata tunnels (NAT64 `64:ff9b::/96`, local-use NAT64 `64:ff9b:1::/48`, IPv4-compatible `::/96`, SIIT `::ffff:0:0:0/96`, 6to4 `2002::/16`, Teredo `2001:0000::/32`).
  - Telemetry collector URLs (`prometheus_remote_write`, `otlp`) must validate against `ssrf_policy_for_telemetry(&OperatorPolicy)` (built from `operator_policy.cidrs` + `operator_policy.allow_hosts`, never `spec.safety.allow_hosts` — Swarm Note `N1`, deprecating `telemetry::ssrf_policy_from_effective`).
  - Embedded `/metrics` (`MetricsServer::bind_with_auth`) must default to `127.0.0.1:9090`, require `--allow-non-loopback-metrics` for non-loopback binds, use `ring::constant_time::verify_slices_are_equal` for Bearer authentication, and remain disabled by default in MCP (`McpSandboxConfig::allow_metrics_server: false`).
  - `Redactor` must scrub `"x-otlp-key"`, `"proxy-authorization"`, URL userinfo (`scrub_url_userinfo_in_text`), bounded `TelemetryError::CollectorHttpStatus` bodies, and Rhai error diagnostics.
  - `McpSandbox` must reject Rhai keys (`RHAI_FORBIDDEN_KEYS`) pre-env-interpolation, keep `"path"` out of global `JAILED_PATH_KEYS` by context-scoping `hooks.*.path` jailing when `allow_rhai: true` (Swarm Note `N2`), jail `proto_files`/`descriptor_set`/`include_paths` post-env-interpolation via `cap_std::fs` (`CapStdFileResolver` / `load_descriptor_pool_from_cap_handles`), and enforce HTTP/2+3 `:authority` and `Host`/`Origin` parity (`mcp/src/http_auth.rs`).
- **Driver 3 (Feature-Gated Slim Builds & Supply-Chain Hygiene):** Keep `protocols`, `http3`, `telemetry`, and `scripting` optional in `loadbench-core/Cargo.toml` and forwarded in `loadbench-cluster/Cargo.toml` and `loadbench-cli/Cargo.toml`; enforce unconditional `check_spec_features` and `check_value_features` returning 3-field `ConfigError::UnsupportedFeature { feature, capability, path }` (CLI exit code `3`); and keep `deny.toml` free of C/C++ libraries including `libsqlite3-sys` (already avoided via pure-Rust `RunHistoryStore` JSON persistence).

## 3. Considered Options

1. **Option 1 (Chosen):** Extend `SpecKind` (`Http | Grpc | Ws | Sse | Http3`), `Spec` (`grpc`, `telemetry`, `hooks`), `StepConfig` (`grpc`, `ws`, `sse`, `hooks`), and `CheckConfig` (`grpc_status`, `min_events`, `max_events`) in `schemas/loadbench-spec.v1.json` and `config/types.rs`. Dispatch via `CompiledStepKind` in `ScenarioRunner::new_with_feeders_and_options` (`RunnerOptions`, preserving `new` and `new_with_feeders` and adding `with_allow_scripting`) using `ProtocolConnector::with_ssrf_policy`, `DynamicGrpcClient::unary_json_outcome` + `grpc_code_to_status_class`, pooled `H3Client::new`, and `protocol_series_multiplier`. Wire telemetry exporters (`MissedTickBehavior::Skip` + `graceful_stop` final flush + `MetricsServer::bind_with_auth` + `--allow-non-loopback-metrics`), thread-local `RhaiHook`s (`unix_timestamp_ms()`, `1..=10_000` ops capped by `OperatorPolicy::max_hook_operations`, `MAX_STEP_JUMPS_PER_ITERATION = 64`, `validate_spec_rhai_hooks`), `--tls-ca` across `run`/`schedule`/`coordinator`/`worker`, and full `loadbench-cluster` parity (`CompiledFeatures`, `ProtoBundle`/`StreamProtoBundle`, `connections` sharding, `SeriesMetricsDelta`, `prepare_worker_spec`, `CompiledCoordinatorTelemetry`).
2. **Option 2:** Create separate CLI subcommands (`loadbench grpc`, `loadbench ws`, `loadbench sse`) with bespoke per-protocol config schemas outside `loadbench.yaml`.
3. **Option 3:** Compile all protocol/telemetry/scripting features unconditionally into the default binary and adopt C-ABI or SQLite-backed crates (`reqwest`, `quiche`, `libsqlite3-sys`).

## 4. Decision Outcome

**Chosen option:** **Option 1 — Declarative `loadbench.yaml` v1 + `ScenarioRunner` & `loadbench-cluster` Wiring**, because it unifies HTTP/1.1/2, HTTP/3, gRPC, WebSockets, SSE, telemetry sinks, Rhai hooks, and distributed execution under one YAML schema, one `HistogramAggregator`/threshold/report pipeline, and one non-bypassable SSRF/redaction/sandbox boundary while preserving slim default builds and zero-C-lib portability.

### Consequences

- **Positive:**
  - Users benchmark `http`, `grpc`, `ws`, `sse`, and `http3` with identical `phases`, `feeders`, `thresholds`, `safety`, `--baseline` diffs, `--dry-run`, `--smoke`, and `loadbench coordinator --spec` cluster orchestration.
  - `DynamicGrpcClient::unary_json_outcome` preserves non-OK gRPC statuses for `grpc_status` checks and `grpc_code_to_status_class` mapping without misclassifying application statuses as transport failures.
  - `protocol_series_multiplier` (`1x` HTTP/gRPC, `2x` WS/HTTP3 for `:ping`/`:quic_handshake`, `3x` SSE for `:ttfe`/`:inter_event`) keeps pre-flight label cardinality estimates accurate.
  - `loadbench-cluster` enforces `CompiledFeatures` parity at `RegisterWorkerRequest` (`check_and_bind_feature_parity`), distributes `.proto`/descriptor pools via `ProtoBundle`/`StreamProtoBundle` (`<= 1 MiB` inline, `<= 50 MiB` SHA-256-verified streaming), strips `setup`/`teardown`/`auth`/`telemetry` in `prepare_worker_spec` while inlining `hooks.*.path`, merges `SeriesMetricsDelta` losslessly, and exports coordinator telemetry.
  - Pure-Rust `RunHistoryStore` atomic JSON persistence (`history-index.json` + per-run `RunReport` JSON) eliminates any need for `rusqlite`/`libsqlite3-sys`, preserving static `musl` cross-compilation.
- **Negative / Trade-offs:**
  - `ScenarioRunner` and `loadbench-cluster` carry `#[cfg(feature = "...")]` conditional branches and startup feature gates (`check_spec_features`, `check_value_features`).
  - `SpecKind` remains single-protocol per YAML file (HTTP `setup`/`teardown`/`auth.step` remain supported across all `SpecKind`s; mixed-protocol steps within one `scenarios` block are deferred).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Enforces `ssrf_policy_for_telemetry(&OperatorPolicy)` (`N1`), context-scoped `hooks.*.path` jailing + `CapStdFileResolver` + `allow_metrics_server: false` in MCP (`N2`), constant-time Bearer auth (`ring::constant_time::verify_slices_are_equal`) and `--allow-non-loopback-metrics` gating on `/metrics`, single `MaxRpsLimiter` gating via `ProtocolConnector::with_ssrf_policy`, IPv6 tunnel SSRF blocking, `OperatorPolicy::max_hook_operations` capping, `Redactor` secret/userinfo/collector-error scrubbing, `prepare_worker_spec` collector-secret stripping, and `ProtoBundle` SHA-256 + `CompiledFeatures` parity checks.
  - **Monthly Cloud / AI Cost Impact:** `$0`; prevents runaway telemetry push queues (`MissedTickBehavior::Skip`), infinite Rhai loops (`10_000`-op cap, 64-jump cap), and metric cardinality explosions, while keeping slim CLI binaries and containers compact without external database or collector sidecars.

## 5. Pros and Cons of the Options

### Option 1: Declarative `loadbench.yaml` v1 + Feature-Gated `ScenarioRunner` & `loadbench-cluster` Wiring
- **Good, because** every protocol shares `EffectivePolicy`, `Redactor`, `HistogramAggregator`, `thresholds`, `loadbench diff`, `loadbench validate`, `--dry-run`, `--smoke`, MCP sandboxing, and distributed mTLS execution.
- **Good, because** `check_spec_features` and `check_value_features` fail fast with exit code `3` and exact remediation flags (`--features ...` / `--all-features`) when slim builds encounter optional YAML fields.
- **Bad, because** `#[cfg(feature = "...")]` wiring spans `engine/lifecycle.rs`, `engine/runner.rs`, and `loadbench-cluster/src/grpc.rs`, requiring full feature-matrix CI coverage.

### Option 2: Separate Per-Protocol CLI Subcommands & Schemas
- **Good, because** each protocol subcommand has isolated CLI parsing.
- **Bad, because** it fragments `thresholds`, `feeders`, `--policy`, `--baseline`, `loadbench diff`, `loadbench schedule`, `loadbench mcp`, and `loadbench coordinator` across incompatible formats and duplicates SSRF/redaction enforcement.

### Option 3: Unconditional Features & C-ABI / SQLite Dependencies (`reqwest`, `quiche`, `libsqlite3-sys`)
- **Good, because** fewer `#[cfg]` gates are needed in `ScenarioRunner` and relational queries could use SQLite.
- **Bad, because** unconditional `protocols`/`http3`/`telemetry`/`scripting` bloat slim binaries above size budgets, and `libsqlite3-sys` / `reqwest` / C TLS libraries break `deny.toml` zero-C-lib rules and static `musl` builds.

## 6. Verification & Rollback Plan

- **Verification:**
  - `RUST_TEST_THREADS=1 just verify` across `--no-default-features`, default features, individual feature flags (`protocols`, `http3`, `telemetry`, `scripting`), and `--all-features`, plus `cargo deny check` (confirming `rustls` + `ring` only and zero C/C++ libraries including `libsqlite3-sys`).
  - Opaque-box E2E test suite (`crates/loadbench-cli/tests/v04_e2e_suite.rs`, 138 tests across Tiers 1–5) verifying `grpc`, `ws`, `sse`, `http3`, `telemetry`, `hooks`, MCP `WorkspaceJail` / `allow_metrics_server: false`, cluster `ProtoBundle` / `CompiledFeatures` / `series_deltas`, IPv6 tunnel SSRF blocking, and `Redactor` userinfo/header scrubbing.
  - All `examples/*.yaml` specs verified with `loadbench validate` and `loadbench run --dry-run`; `./scripts/bench.sh` confirming slim (`<= 15 MiB`) and full (`<= 30 MiB`) release binary budgets.
- **Rollback / Migration:**
  - Each capability remains isolated behind its optional Cargo feature (`protocols`, `http3`, `telemetry`, `scripting`), and all existing `version: "1"`, `kind: "http"` specs remain 100% backwards-compatible.
