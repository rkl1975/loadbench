# Integrations: MCP, Dashboard, TUI, Schedule Alerts, Telemetry & GitHub Actions

---

## 1. MCP Server (`loadbench mcp`)

Enabled with `--features mcp` ([`crates/loadbench-mcp/`](../crates/loadbench-mcp/)), `loadbench mcp` turns `loadbench` into a tightly sandboxed AI agent tool server over **`stdio`** or **Streamable HTTP** (`--http`).

### Transports & Authentication

- **`stdio` (default for IDE / Desktop agents):** Strict JSON-RPC 2.0 frames on `stdout`; all diagnostic logs go strictly to `stderr`. Ready-to-use template: [`examples/mcp-client-config.json`](../examples/mcp-client-config.json).
- **Streamable HTTP (`--http 127.0.0.1:8080`):** Powered by `rmcp` + `axum` + `tower` with mandatory bearer token (`--bearer-token` / `LOADBENCH_MCP_TOKEN`) or mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`), plus strict HTTP/2 `:authority`, duplicate/desynced `Host`, and `Origin` validation ([`crates/loadbench-mcp/src/http_auth.rs`](../crates/loadbench-mcp/src/http_auth.rs)) returning `401`/`403` before any tool runs. Non-loopback plain-HTTP binds are rejected with exit `3` unless mTLS or explicit `--allow-insecure-http` is configured. Notice `--allow-hosts` on `loadbench mcp` controls allowed HTTP `Host` headers and is **isolated** from workload SSRF `allow_hosts`.

### Sandboxing Guarantees ([`sandbox/`](../crates/loadbench-mcp/src/sandbox/))

- **Symlink-Safe Path Jail (`cap-std`):** Every file/dir path (`feeders.path`, `baseline_path`, certs/keys, multipart files, `grpc.proto_files`, `grpc.descriptor_set` capped at `MAX_JAILED_READ_BYTES = 16 MiB`, and `grpc.include_paths` via `CapStdFileResolver` + `WorkspaceJail::open_dir`) is canonicalized and opened post-env-interpolation inside `--workspace-root`; `../../etc/passwd` or escaping symlinks are rejected. When `--allow-rhai` is set, `hooks.before_request.path` and `hooks.after_response.path` are context-scoped and jailed via `WorkspaceJail` (without breaking `ws.path` or `sse.path`).
- **Explicit Environment Allowlist (`--env-allow`):** Empty by default (`AWS_*`, `GCP_*`, `AZURE_*` ambient credentials are completely inaccessible to MCP specs unless explicitly allowlisted).
- **Capability Restrictions:** `setup`/`teardown`, `rhai` scripting hooks (`--allow-rhai`, `RHAI_FORBIDDEN_KEYS` checked pre-env-interpolation), WASM hooks (`--allow-wasm`), remote `object_store` feeder URIs (`--allow-object-store`), and `telemetry.metrics_server` (`allow_metrics_server: false`) are disabled by default. Telemetry collector endpoints validate against `--policy` / operator CIDRs (`ssrf_policy_for_telemetry`).
- **Untrusted Body Framing & Clamping:** Captured target response snippets (including LLM provider error bodies) and request body snippets (for LLM / `agentic_loop` steps: the conversation with model output and tool results) are wrapped in `<untrusted_response_body>` framing by `frame_error_records`; closing tags inside a payload are escaped case-insensitively (`</Untrusted_Response_Body>` becomes `<\/Untrusted_Response_Body>`). `scale_load` is clamped to `--policy` `max_rps`.
- **Agentic MCP tool servers (`--features llm`):** `agentic_loop` steps can call tools on live MCP servers with `tool_handlers.<name>.mcp` — loadbench acts as an MCP *client* over Streamable HTTP (JSON-RPC 2.0 `initialize` + `tools/call`, JSON or SSE responses) through the run's SSRF policy; `stdio` tool servers are never spawned. See [YAML Reference §6c](./yaml-reference.md#tool_handlers-mock-http-grpc-mcp).
- **Session LLM Cost Budget (`--max-cost-usd`, `--features llm`):** `McpArgs --max-cost-usd` (or a `--policy` `max_estimated_cost_usd`) becomes one session-wide nano-USD ledger in `McpSandbox`. Every `run_test` / `find_limit` call with LLM steps reserves `min(effective cap, remaining budget)` before its runner starts, runs against a ledger capped at that grant, and settles its actual spend (refunding the rest) when it finishes, so repeated or concurrent agent-triggered tests can never spend more than the cap in total. A call made while the budget is spent or fully held by running tests is rejected with `LLM cost budget exhausted`. `run_test` echoes the grant as `llm_budget_nano_usd`.
- **External LLM Endpoints (`--allow-external-llm`, `--features llm`):** `McpSandboxConfig::allow_external_llm` defaults to `false`, so `validate_spec`, `run_test` and `find_limit` reject any spec whose LLM requests (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) dial a non-loopback host (only `canonicalize_ip(ip).is_loopback()` addresses and `localhost` pass; templated URLs fail closed). With `--allow-external-llm`, an operator cost cap (`--max-cost-usd` / `--policy`) and a literal `max_tokens` on every external LLM request are still mandatory; a cap written into the MCP caller's own spec does not count. Under that cap every external model also needs an operator price (`--policy` `pricing` entry for the model, or `"*"`): the caller's spec `pricing` alone is rejected at run start (exit `3`), because a caller could otherwise price every model at `$0`. When a run settles above its session grant (server `usage` above the `char/4` estimate), the full amount is charged to the session budget. Provider credential headers (`authorization`, `x-api-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`) are redacted from every MCP response. See [Security & Safety §1](./security-and-safety.md#llm-credentials--external-llm-endpoints---features-llm).
- **Capacity & Replay Caps (`v0.7.0`):** `find_limit` clamps every probe to the operator `max_rps` and bounds the search by `max_probes` and `min(max_total_duration, --max-duration / policy max_duration)`. `replay` opens its trace through the `cap-std` jail and reads that same handle (never re-opened by path), checks the target and every replayed URL against the operator SSRF policy, clamps to operator `max_rps` and `max_in_flight` (a zero in-flight cap fails closed), defaults `allow_mutations: false`, always strips credentials, and rejects `preserve_auth: true` and `replay_recorded_hosts: true`. `kind: replay` specs submitted to `validate_spec` get the same checks (`replay.source` jailed, both switches rejected); `run_test` and `find_limit` refuse them and point to the `replay` tool.

### M9 Capability Flags: `--allow-wasm` and `--allow-object-store` (`v0.9.0`)

- **`--allow-wasm` (`--features wasm-hooks`, default `false`):**
  - **Independent of `--allow-rhai`:** Enabling `--allow-wasm` permits `{ wasm_path }` and `{ wasm_inline }` hook values while continuing to reject Rhai hooks (`script`, `path`, or bare string shorthand) unless `--allow-rhai` is also set; hybrid values combining Rhai and WASM keys inside a single hook object are always rejected.
  - **Path jailing & zero `std::fs`:** `hooks.*.wasm_path` must resolve to a regular file inside `--workspace-root` (`WorkspaceJail`, `allow_object_store = false`, rejecting symlink escapes and remote URIs) capped at `4 MiB` (`4 * 1024 * 1024` bytes); `wasm_inline` base64 payloads remain capped at `1 MiB` (`1024 * 1024` bytes) decoded. Modules are pre-loaded into `RunnerOptions::with_preloaded_wasm_modules` so the runner never reads from the host filesystem.
  - **Upfront structural validation:** Both `validate_spec` and `run_test` / `find_limit` inspect every module before execution (requiring ABI v1 `before_request` / `after_response` exports and `memory` export when pointer imports are used, rejecting `start` functions, rejecting non-`loadbench` / WASI imports, and enforcing `16 MiB` linear memory and `1024`-element table caps).
- **`--allow-object-store` (`--features object-store`, default `false`):**
  - **Remote feeder URIs:** Permits `s3://`, `gs://`, `az://`, `http://`, and `https://` URIs in `feeders.<name>.path` (rejected when disabled with `ObjectStoreDisabled`, and rejected by `CompiledFeatures` in builds lacking `--features object-store`). Unsupported schemes (`file://`, `ftp://`, `abfs://`, `abfss://`) remain blocked.
  - **SSRF & credential boundaries:** Remote feeder dials and custom `object_store.endpoint_url`s are validated through `SsrfPolicy` (`operator_policy ∩ spec.safety`). `feeders.<name>.object_store.credentials_file` is **never** allowed to be a remote URI and stays strictly jailed inside `--workspace-root` via `WorkspaceJail`. Credential env vars (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, etc.) are filtered through `--env-allow` so ambient host credentials remain invisible unless explicitly allowlisted.

```bash
# Stdio MCP server allowing jailed WASM hooks (no Rhai) and SSRF-pinned S3 feeders
loadbench mcp \
  --workspace-root ./scenarios \
  --policy ./examples/operator-policy.yaml \
  --allow-wasm \
  --allow-object-store \
  --env-allow AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY

# Streamable HTTP MCP server with bearer auth, WASM hooks, and object-store feeders
LOADBENCH_MCP_TOKEN="mcp-secret" loadbench mcp \
  --http 127.0.0.1:8080 \
  --workspace-root ./scenarios \
  --policy ./examples/operator-policy.yaml \
  --allow-wasm \
  --allow-object-store
```

### MCP Tool Reference (9 Tools)

| Tool | Description |
| :--- | :--- |
| `validate_spec` | Validate a `spec_yaml` string against v1 schema, `--policy`, capability toggles (including the `--allow-external-llm` LLM guardrail), and `cap-std` jail |
| `run_test` | Start an async load test in `RunRegistry` and return `{ "run_id": "..." }` |
| `get_live_metrics` | Poll real-time RPS, error counts, and latency stats for an active `run_id` |
| `scale_load` | Dynamically update target RPS for a running `run_id` (clamped by `--policy`) |
| `stop_test` | Gracefully (or hard, via `hard: true`) stop an active `run_id` |
| `get_results` | Retrieve final `RunSummary` JSON + framed untrusted error records for a finished `run_id` |
| `diff_baseline` | Compare a completed `run_id` against a jailed baseline `RunReport` |
| `find_limit` | Run a bounded capacity search on an inline `spec_yaml` (`start_rate`, `max_rate`, `step_duration`, `warmup`, `cooldown`, `precision`, `max_probes`, `max_total_duration`; CLI defaults) and return `{ stop_reason, max_sustainable_rps, capacity, applied_limits }`. Synchronous: returns when the search ends |
| `replay` | Replay a workspace-relative `log_path` (HAR / NDJSON / OTLP JSON, `format` default `auto`) against `target` at `speed` with optional `max_rps`; returns `ReplaySummary` counters plus `applied_limits`. `allow_mutations` defaults to `false`; `preserve_auth` and `replay_recorded_hosts` are always rejected |

---

## 2. Embedded Web Dashboard (`loadbench ui`)

Enabled with `--features dashboard` ([`crates/loadbench-cli/src/ui/`](../crates/loadbench-cli/src/ui/)):

```bash
loadbench ui --bind 127.0.0.1:9090 --runs-dir ~/.loadbench/runs
```

- **Zero-CDN Self-Hosted SPA:** Embedded directly in the binary with SSE live metrics (`GET /api/events`) and persisted historical runs (`GET /api/runs`, `GET /api/trends`).
- **Persistent `RunHistoryStore` ([`store.rs`](../crates/loadbench-report/src/store.rs)):** Pure-Rust atomic JSON index supporting run tagging (`POST /api/runs/{id}/tag`) and baseline pinning (`POST /api/runs/{id}/pin-baseline`).
- **Live Control (`v0.8.0`):** the dashboard now has **Pause / Resume** buttons next to scale and stop (`POST /api/pause`, `POST /api/resume`, `409 no_active_run` when idle), a **worker table** (state, RPS, active VUs, last heartbeat), **per-step latency** (p50/p95/p99/max, errors), a redacted **error tail**, and **breaker margins** (`abort_on` error rate, LLM cost cap, thresholds: current vs limit). `GET /api/session` reports the mode (`local` / `coordinator` / `attach`) and which controls are available.
- **Cluster Dashboards (`v0.8.0`):**
  ```bash
  # Serve the dashboard from the coordinator itself
  loadbench coordinator --listen 0.0.0.0:50051 --ca ./certs/ca.crt --cert ./certs/coordinator.crt --key ./certs/coordinator.key \
    --token "cluster-secret" --spec examples/http-basic.yaml \
    --ui-bind 127.0.0.1:9090 --ui-allow-hosts dash.example.internal --ui-bearer-token "$UI_TOKEN"

  # Or attach a separate dashboard (or TUI) to a running coordinator with an OPERATOR cert
  loadbench ui --attach https://coordinator.example.internal:50051 \
    --ca ./certs/ca.crt --cert ./certs/alice.crt --key ./certs/alice.key --ca-pin "<CA_PIN_SHA256>"
  loadbench ui --attach https://coordinator.example.internal:50051 --tui --ca ./certs/ca.crt --cert ./certs/alice.crt --key ./certs/alice.key --ca-pin "<CA_PIN_SHA256>"
  ```
  Generate the operator cert with `loadbench certs --operators alice` (see [Distributed Cluster](./distributed-cluster.md#upgrading-from-v07-regenerate-your-mtls-certificates)). Known limitation: `recent_errors` (the error tail) is empty for cluster runs.
- **Security Hardening:**
  - Refuses to bind non-loopback addresses without `--bearer-token` / `LOADBENCH_UI_TOKEN` or OIDC (`--oidc-issuer` / `--jwks-url` / `--oidc-audience`), and requires TLS (`--tls-cert` / `--tls-key` for `loadbench ui`; `--ui-tls-cert` / `--ui-tls-key` for `coordinator --ui-bind`) unless `--allow-insecure-http` / `--ui-allow-insecure-http` is passed (exits `3`). The coordinator's UI Host allowlist flag is `--ui-allow-hosts` (not `--allow-hosts`, which is the workload SSRF allowlist).
  - The bearer token is handed to the browser in the URL fragment (`https://host:9090/#token=<TOKEN>`). Fragments are not sent to the server or written to access logs; the page keeps the token in memory, strips it from the address bar, and sends it as `Authorization: Bearer` on `fetch` calls (the SSE stream authenticates separately because `EventSource` cannot set headers).
  - Enforces `Host`/`Origin` validation (`403`) and an ephemeral CSRF token header on all mutating endpoints (`POST /api/scale`, `POST /api/pause`, `POST /api/resume`, `POST /api/stop`, `tag`, `pin-baseline`) even on `127.0.0.1`.

---

## 3. Live Terminal UI (`--tui`)

Enabled with `--features tui` ([`crates/loadbench-cli/src/tui.rs`](../crates/loadbench-cli/src/tui.rs)):

- Displays live RPS + sparkline, `p50`/`p95`/`p99`/`max` latency percentiles, HTTP status class counters (`1xx`–`5xx` + transport errors), and active/open pool connections.
- **Interactive controls (`v0.8.0`):**

  | Key | Action |
  | :--- | :--- |
  | `+` / `=` | Raise the target rate by 10% (at least 1 rps), clamped to the policy `max_rps` |
  | `-` / `_` | Lower the target rate by 10% (at least 1 rps, never below 1 rps) |
  | `p` | Pause / resume arrivals |
  | `1`–`4` / `Tab` | Switch views |
  | `x` | Graceful stop; a second `x` within 2 s forces stop |
  | `q` | Stop and quit (a second press forces exit); the run exits by its results (`0`, `1`, or `2`) |
  | `Ctrl+C` | Interrupt, handled as `SIGINT` (in `run --tui` the first press stops gracefully and a second one hard-stops); the run exits `130` |

  The same TUI drives a local run (`run --tui`), a coordinator (`coordinator --tui`), or an attached cluster (`ui --attach <endpoint> --tui`, operator cert required). In cluster mode it also shows a worker table. Rate changes made in the TUI, dashboard, MCP `scale_load`, or operator are all clamped by the same policy `max_rps`.
- Automatically detects non-TTY (`std::io::IsTerminal`) in CI pipelines and falls back to clean single-line summary output without emitting ANSI control sequences.

---

## 4. Cron Scheduler & Webhook Alerts (`loadbench schedule`)

Run recurring synthetic SLO checks or unattended soak gates using pure-Rust 5-field UTC cron expressions:

```bash
loadbench schedule \
  --cron "*/15 * * * *" \
  --baseline baseline.json \
  --webhook "https://hooks.slack.com/services/..." \
  --alert-format slack \
  --policy examples/operator-policy.yaml \
  examples/ci-baseline-gate.yaml
```

- Pass `--once` to execute a single immediate cycle (great for Kubernetes `CronJob` or CI cron triggers).
- Supports `--alert-format` `generic`, `slack`, and `pagerduty`.
- Webhook dispatches route through a dedicated SSRF-pinned `TransportPool` (`Redactor` scrubs any secrets from alert bodies; denied webhook CIDRs like `169.254.169.254` are blocked unless allowed).

---

## 5. Telemetry & Grafana (`--features telemetry`)

Declaratively wired via top-level `telemetry:` in `loadbench.yaml` across `loadbench run`, `loadbench schedule`, and `loadbench coordinator --spec` (implemented in [`crates/loadbench-core/src/telemetry/`](../crates/loadbench-core/src/telemetry/)), tagged by `scenario`, `step` (including protocol sub-series `:ping`, `:ttfe`, `:inter_event`, `:quic_handshake` via `protocol_series_multiplier`), `status_class`, and `region`:

- **Prometheus Scrape Endpoint (`/metrics`):** `MetricsServer::bind_with_auth` emits text exposition (`0.0.4`), defaults to `127.0.0.1:9090` (non-loopback binds require CLI `--allow-non-loopback-metrics` and warn at startup when `auth_token` is set over plain HTTP), rejects duplicate `Authorization` headers, and verifies optional `auth_token` Bearer headers in constant time via `loadbench_core::util::crypto::constant_time_eq`.
- **Prometheus Remote Write & OTLP Export:** Snappy-compressed (`snap`) Remote Write and OpenTelemetry OTLP/HTTP protobuf (`prost` + `hyper` + `rustls`/`ring`, zero `reqwest`) run on a non-blocking `MissedTickBehavior::Skip` background loop with a bounded `graceful_stop` final flush, `Redactor`-scrubbed error bodies (`"x-otlp-key"` redacted), and collector URLs validated against `ssrf_policy_for_telemetry(&OperatorPolicy)`.
- **Pre-built Grafana Dashboard:** Import [`dashboards/loadbench-grafana.json`](../dashboards/loadbench-grafana.json) for RPS, latency quantiles, status distributions, and generator health (`examples/telemetry-and-hooks.yaml` shows the full YAML block).

---

## 6. GitHub Action (`loadbench-action`)

Implemented in [`action/action.yml`](../action/action.yml) (with `version` defaulting to `"latest"`). The action installs `loadbench` through [`install.sh`](../install.sh), so the binary is checked against the release `SHA256SUMS.txt` (see [`SECURITY.md`](../SECURITY.md)). `require-cosign` defaults to `"false"` (passing `--allow-unsigned` so stock GitHub-hosted runners without `cosign` or unsigned private-repo releases still work; invalid signatures still abort); set `require-cosign: "true"` to pass `--require-cosign` once `cosign` v3.0.0+ is installed on `PATH`:

```yaml
- uses: rkl1975/loadbench/action@v1.0.0
  with:
    spec: examples/ci-baseline-gate.yaml
    policy: examples/operator-policy.yaml
    baseline: baseline.json
    junit-output: junit-diff.xml
    markdown-output: pr-summary.md
    min-samples: "100"
    version: "latest"
```

Outputs `exit-code` (the frozen v1 codes `0`–`4`, or `130` if the run is interrupted by `SIGINT`; see [Getting Started](./getting-started.md#deterministic-exit-codes-frozen-in-v100)), `json-output`, `junit-output`, and `markdown-output` for direct PR comment workflows and test-result annotations. To also fail the job on plaintext non-loopback URLs in the spec, run `loadbench validate --strict` (exit `3` on any warning) in an earlier step.
