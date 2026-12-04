# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

## Documentation

Read the full documentation in [**`docs/`**](docs/README.md):

- [**Documentation Hub & Architecture**](docs/README.md) — Reading paths by role and system architecture diagram
- [**Getting Started**](docs/getting-started.md) — Installation (`install.sh`, Homebrew, Docker/GHCR, Cargo features), 5-minute quickstart, and CI gates
- [**YAML v1 Reference**](docs/yaml-reference.md) — YAML 1.2 + JSON Schema v1 (`kind: http|grpc|ws|sse|http3|mixed|replay|llm`, `sse.profile` / `sse.llm` / `sse.agentic_loop`, `pricing`, `grpc`, `telemetry`, `hooks`, `phases`, `scenarios`, `replay`, `extract`, `checks`, `feeders`, `${ENV}`, thresholds, `abort_on`)
- [**CLI Reference**](docs/cli-reference.md) — All 15 subcommands (`run`, `schedule`, `validate`, `diff`, `compare`, `find-limit`, `replay`, `init`, `report`, `index`, `mcp`, `certs`, `coordinator`, `worker`, `ui`) & exit codes `0–4`
- [**Protocols & Scripting**](docs/protocols-and-scripting.md) — Declarative HTTP/1.1, HTTP/2, HTTP/3 (QUIC & `Alt-Svc`), Dynamic gRPC, WebSockets, SSE, LLM streaming (`kind: llm`, `sse.profile`) with TTFT/ITL/TPOT telemetry, native `agentic_loop` tool calling, and sandboxed `rhai` hooks
- [**Security & Safety**](docs/security-and-safety.md) — Immutable `--policy`, canonical SSRF IP pinning, `Redactor` secret scrubbing (including LLM provider keys), LLM cost guardrails (`--max-cost-usd`), and `TIME_WAIT` pre-flight
- [**Distributed Cluster**](docs/distributed-cluster.md) — mTLS coordinator/workers (`coordinator --spec`), `loadbench certs` (OU-stamped, `--operators`), live control plane (`Pause`/`Resume`/`ObserveCluster`), Kubernetes operator (`LoadTest` / `LoadTestCluster`), lossless `hdrhistogram` merging, `object_store` Range GETs, Kubernetes & Compose
- [**Integrations**](docs/integrations.md) — MCP server (`--allow-external-llm`, session `--max-cost-usd`), Embedded Web UI (`loadbench ui`), Live interactive TUI (`--tui`, rate/pause/stop keys, `ui --attach`), `loadbench schedule` alerts, Prometheus/OTLP/Grafana, `loadbench-action`
- [**Architecture & Contributing**](docs/architecture-and-contributing.md) — Crate map, internals, `deny.toml` rules, ADRs (`ADR-0001`–`ADR-0016`), benchmarks, release runbook
- [**Roadmap (`v0.5.0`–`v1.0.0`)**](docs/roadmap.md) — M5–M10 milestones, dependency DAG, and Proposed ADRs (`ADR-0011`–`ADR-0016`)
- [**Troubleshooting & FAQ**](docs/troubleshooting.md) — Exit codes, SSRF/loopback, `EADDRNOTAVAIL`, MCP jail, cluster mTLS, and Docker caching

---

## Key Capabilities
- **Core Engine (`v0.1`):** Single-pass YAML 1.2 + embedded JSON Schema (`schemas/loadbench-spec.v1.json`), monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), `hdrhistogram` sharded metrics, immutable operator safety policy (`--policy`), canonical SSRF IP pinning, secret-value taint redaction, CI SLO gates (`0–4` exit codes) & `--baseline` diffing, and `--from-curl` onboarding.
- **Extended Platform (`v0.2`):** Sandboxed MCP server (`loadbench mcp`), `tonic` gRPC Coordinator/Worker cluster mode (`loadbench certs` / `coordinator` / `worker`), Dynamic gRPC (`protox` / `prost-reflect`), WebSockets, General SSE, Prometheus `/metrics` + Remote Write + OTLP telemetry, sandboxed `rhai` scripting, live `ratatui` TUI (`--tui`), offline single-file HTML reports (`loadbench report`), embedded `axum` Web Dashboard (`loadbench ui`), `loadbench init --from-har`, and `loadbench-action`.
- **v0.3 Capabilities (`v0.3.0`):** HTTP/3 over QUIC (`quinn` + `h3` + `rustls`/`ring`, `Alt-Svc` & split handshake/stream timing), OpenAPI 3.x & Postman v2.1 / GraphQL importers (`--from-openapi`, `--from-postman`), persistent `RunHistoryStore` dashboard trends/tagging/baseline pinning, `loadbench schedule` cron runner with SSRF-pinned webhook/Slack/PagerDuty SLO regression alerts, and automated benchmark harness (`scripts/bench.sh`).
- **v0.4 Capabilities (`v0.4.0`):** Declarative `loadbench.yaml` & CLI wiring across all protocols (`kind: grpc | ws | sse | http3` with `grpc_status` and `min_events`/`max_events` checks), declarative `telemetry:` sinks (`prometheus_remote_write`, `otlp`, loopback-default `metrics_server` with constant-time Bearer auth & `--allow-non-loopback-metrics`, `operator_policy`-scoped SSRF), sandboxed Rhai `hooks:` (`before_request` / `after_response`, `unix_timestamp_ms()`, `BranchAction` skip/jump/abort, `OperatorPolicy.max_hook_operations`), `--tls-ca` custom CA bundles, `loadbench coordinator --spec` distributed parity (`CompiledFeatures` check, `ProtoBundle` streaming, `--connections` sharding, `SeriesMetricsDelta` merging, coordinator telemetry export), and hardened MCP `cap-std` `.proto`/hook path jailing.
- **v0.5 Capabilities (`v0.5.0`):** Mixed-protocol journeys (`kind: mixed` with per-step `target` / `protocol` and `header` / `grpc_metadata` extraction), gRPC server/client/bidi streaming steps (`:ttfm` / `:inter_msg`, `min_messages` / `max_messages`), GraphQL subscriptions over `graphql-transport-ws` and SSE with `graphql_no_errors`, and `loadbench init --from-graphql | --from-proto | --from-insomnia | --from-bruno`.
- **v0.6 Capabilities (M6, AI / LLM & agentic benchmarking, `--features llm`):** `kind: llm` and `sse.profile` LLM streaming for `openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse` and `custom_sse` (JSONPath) providers; TTFT / ITL / TPOT, tokens/sec, `finish_reason` and tool-call validity telemetry with `llm_*` thresholds (server `usage`, deterministic `ceil(chars/4)` fallback, no tokenizer crates); `sse.llm` prompt/corpus presets; a native multi-turn `sse.agentic_loop` (bounded per-VU conversation, `mock` / `http` / `grpc` / pure-Rust MCP Streamable-HTTP `tool_handlers`, `agent_turns` / `agent_task_success_rate`); and FinOps guardrails: YAML `pricing`, an exact nano-USD 3-phase cost ledger with `--max-cost-usd` / `safety.max_estimated_cost_usd` (exit `2` on trip, `floor(cap / W)` cluster sharding, MCP session budget), LLM API key redaction (`x-api-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`), credential stripping on cross-origin redirects, and MCP `--allow-external-llm`. Shipped in the `0.7.0` crate version (M6 landed after M7).
- **v0.7 Capabilities (`v0.7.0`):** `loadbench find-limit` capacity discovery (AIMD ramp + binary search to max sustainable RPS and the latency knee, bounded by `max_rps`, `--max-probes`, and `max_duration`), `loadbench run --repeat N --cooldown` + `loadbench compare` statistical regression gates (MAD trimming, Mann-Whitney U / Welch's t-test, Holm-Bonferroni; exit `1` on significant regression, `inconclusive` on too little data), and `loadbench replay` timestamp-paced replay of HAR 1.2, Nginx/Envoy NDJSON, and OTLP JSON with default auth stripping, a mutation gate, `--target` rebasing, and SSRF enforcement (plus MCP `find_limit` and `replay` tools).
- **v0.8 Capabilities (M8, live control plane, Kubernetes operator & interactive TUI):** cluster `Pause` / `Resume` / `ObserveCluster` RPCs with role-separated mTLS authorization (operator certs `OU=loadbench-operator`, worker certs `OU=loadbench-worker`, optional shared pool cert + per-session token); `loadbench certs --operators`; a pause-aware pacer with live rate override; `loadbench coordinator --ui-bind` and `loadbench ui --attach` dashboards (Pause/Resume, worker table, per-step latency, error tail, breaker margins); an interactive `ratatui` TUI (`+`/`-` rate, `p` pause, `x` stop, 4 views; also `coordinator --tui` / `ui --tui --attach`); and the standalone pure-Rust `loadbench-operator` (`LoadTest` / `LoadTestCluster` CRDs in `loadbench.dev/v1alpha1`, warm worker pools, Lease leader election, namespaced RBAC, Pod Security `restricted`, default-deny `NetworkPolicy`). **Upgrade note:** mTLS certificates generated by `v0.7` have no `OU` and are rejected; regenerate them with `loadbench certs` (see [Distributed Cluster](docs/distributed-cluster.md#upgrading-from-v07-regenerate-your-mtls-certificates)).
- **v0.9 Capabilities (`v0.9.0`, enterprise auth, sharded feeders & WASM hooks):** declarative `auth` strategies (`oauth2_client_credentials`, `jwt_assertion` with RFC 7523 `jwt-bearer`, per-request AWS SigV4 with static / env / IMDSv2 / web-identity credentials, and `mtls_client_rotation` with `SIGHUP` reload); OIDC/JWKS `viewer < operator < admin` RBAC for `loadbench ui` and the coordinator (`--oidc-issuer`, `--jwks-url`, `--oidc-audience`, `--oidc-role-claim`, dashboard TLS); authenticated `s3://` / `gs://` / `az://` object-store feeders (`feeders.*.object_store`) and cluster feeder sharding for indexed `unique` / `per_vu` / `zipf` feeders; and sandboxed `wasmi` WASM `before_request` / `after_response` hooks (`--features wasm-hooks`, in `--all-features` only; ABI v1, fuel-metered, `mcp --allow-wasm`, `StreamWasmBundle` to workers). See [YAML Reference](docs/yaml-reference.md), [Protocols & Scripting](docs/protocols-and-scripting.md) and [Security & Safety](docs/security-and-safety.md).

---

## Installation

### Shell Installer (Linux `musl` & macOS)
```bash
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash
```

### Homebrew (Private Tap)
```bash
brew tap rkl1975/tap https://github.com/rkl1975/homebrew-tap.git
brew install loadbench
```

### Docker / GHCR (Static `musl` Distroless)
```bash
docker run --rm -v "$PWD:/data" ghcr.io/rkl1975/loadbench:latest --help
```

### Build from Source (Cargo Feature Flags)
```bash
# Slim core
cargo build --release -p loadbench-cli

# Full build (MCP, Cluster, Protocols, HTTP/3, Telemetry, Scripting, LLM, TUI, Dashboard, Object Store)
cargo build --release -p loadbench-cli --all-features
```

---

## Quick Start

```bash
# 1. Scaffold a spec from cURL, HAR 1.2, OpenAPI 3.x, or Postman v2.1
loadbench init --from-curl "curl -H 'Authorization: Bearer tok' https://staging.example.com/health" -o loadbench.yaml
loadbench init --from-openapi openapi.yaml -o loadbench.yaml
loadbench init --from-postman collection.json -o loadbench.yaml
loadbench init --from-har capture.har -o loadbench.yaml

# 2. Validate against the embedded v1 JSON Schema
loadbench validate loadbench.yaml

# 3. Dry-run (zero target traffic) & 1-VU smoke trace
loadbench run --dry-run loadbench.yaml
loadbench run --smoke loadbench.yaml

# 4. Run & save versioned RunReport JSON, then render an offline HTML report
loadbench run --output-json baseline.json loadbench.yaml
loadbench report baseline.json -o report.html

# 5. Single-command CI baseline regression gate (or standalone via `loadbench diff`)
loadbench run --baseline baseline.json --output-json current.json loadbench.yaml
loadbench diff --baseline baseline.json current.json --format markdown
```

See [`examples/`](examples/) for validated sample configs—including HTTP (`http-basic.yaml`, `ci-baseline-gate.yaml`, `http-extract-feeders.yaml`), Capacity Discovery (`find-limit.yaml`), Traffic Replay (`replay.yaml`), Operator Policy (`operator-policy.yaml`), Dynamic gRPC (`grpc-echo.yaml`, `grpc-streaming.yaml`), WebSockets (`ws-chat.yaml`), SSE (`sse-events.yaml`, `graphql-sse.yaml`), HTTP/3 (`http3-quic.yaml`), Mixed-Protocol Journeys (`mixed-journey.yaml`), LLM & agentic benchmarks against local loopback model servers (`llm-openai-chat.yaml`, `llm-chat.yaml`, `llm-prompt-dataset.yaml`, `llm-agentic-loop.yaml`), Telemetry + Rhai hooks (`telemetry-and-hooks.yaml`), and Kubernetes operator custom resources (`operator-loadtest.yaml`, `operator-loadtestcluster.yaml`)—and [`docs/yaml-reference.md`](docs/yaml-reference.md) for the complete schema reference.

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS. See [`LICENSE`](LICENSE).
