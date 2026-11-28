# Integrations: MCP, Dashboard, TUI, Schedule Alerts, Telemetry & GitHub Actions

---

## 1. MCP Server (`loadbench mcp`)

Enabled with `--features mcp` ([`crates/loadbench-mcp/`](../crates/loadbench-mcp/)), `loadbench mcp` turns `loadbench` into a tightly sandboxed AI agent tool server over **`stdio`** or **Streamable HTTP** (`--http`).

### Transports & Authentication

- **`stdio` (default for IDE / Desktop agents):** Strict JSON-RPC 2.0 frames on `stdout`; all diagnostic logs go strictly to `stderr`. Ready-to-use template: [`examples/mcp-client-config.json`](../examples/mcp-client-config.json).
- **Streamable HTTP (`--http 127.0.0.1:8080`):** Powered by `rmcp` + `axum` + `tower` with mandatory bearer token (`--bearer-token` / `LOADBENCH_MCP_TOKEN`) or mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`), plus strict `Host` and `Origin` validation returning `401`/`403` before any tool runs. Notice `--allow-hosts` on `loadbench mcp` controls allowed HTTP `Host` headers and is **isolated** from workload SSRF `allow_hosts`.

### Sandboxing Guarantees ([`sandbox.rs`](../crates/loadbench-mcp/src/sandbox.rs))

- **Symlink-Safe Path Jail (`cap-std`):** Every file path (`feeders.path`, `baseline_path`, certs/keys, multipart files) is canonicalized and opened inside `--workspace-root`; `../../etc/passwd` or escaping symlinks are rejected.
- **Explicit Environment Allowlist (`--env-allow`):** Empty by default (`AWS_*`, `GCP_*`, `AZURE_*` ambient credentials are completely inaccessible to MCP specs unless explicitly allowlisted).
- **Capability Restrictions:** `setup`/`teardown`, `rhai` scripting hooks, and remote `object_store` URIs are disabled by default unless `--allow-setup-teardown`, `--allow-rhai`, or `--allow-object-store` is passed.
- **Untrusted Body Framing & Clamping:** Captured target response snippets are wrapped in `<untrusted_response_body>` framing, and `scale_load` is clamped to `--policy` `max_rps`.

### MCP Tool Reference (7 Tools)

| Tool | Description |
| :--- | :--- |
| `validate_spec` | Validate a `spec_yaml` string against v1 schema, `--policy`, capability toggles, and `cap-std` jail |
| `run_test` | Start an async load test in `RunRegistry` and return `{ "run_id": "..." }` |
| `get_live_metrics` | Poll real-time RPS, error counts, and latency stats for an active `run_id` |
| `scale_load` | Dynamically update target RPS for a running `run_id` (clamped by `--policy`) |
| `stop_test` | Gracefully (or hard, via `hard: true`) stop an active `run_id` |
| `get_results` | Retrieve final `RunSummary` JSON + framed untrusted error records for a finished `run_id` |
| `diff_baseline` | Compare a completed `run_id` against a jailed baseline `RunReport` |

---

## 2. Embedded Web Dashboard (`loadbench ui`)

Enabled with `--features dashboard` ([`crates/loadbench-cli/src/ui/`](../crates/loadbench-cli/src/ui/)):

```bash
loadbench ui --bind 127.0.0.1:9090 --runs-dir ~/.loadbench/runs
```

- **Zero-CDN Self-Hosted SPA:** Embedded via `rust-embed` with SSE live metrics (`GET /api/events`) and persisted historical runs (`GET /api/runs`, `GET /api/trends`).
- **Persistent `RunHistoryStore` ([`store.rs`](../crates/loadbench-report/src/store.rs)):** Pure-Rust atomic JSON index supporting run tagging (`POST /api/runs/{id}/tag`) and baseline pinning (`POST /api/runs/{id}/pin-baseline`).
- **Security Hardening:**
  - Refuses to bind non-loopback addresses without `--bearer-token` / `LOADBENCH_UI_TOKEN` (exits `3`).
  - Enforces `Host`/`Origin` validation (`403`) and an ephemeral CSRF token header on all mutating endpoints (`POST /api/scale`, `POST /api/stop`, `tag`, `pin-baseline`) even on `127.0.0.1`.

---

## 3. Live Terminal UI (`--tui`)

Enabled with `--features tui` ([`crates/loadbench-cli/src/tui.rs`](../crates/loadbench-cli/src/tui.rs)):

- Displays live RPS + sparkline, `p50`/`p95`/`p99`/`max` latency percentiles, HTTP status class counters (`1xx`–`5xx` + transport errors), and active/open pool connections.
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

Implemented as `loadbench-core` Rust library APIs in [`crates/loadbench-core/src/telemetry/mod.rs`](../crates/loadbench-core/src/telemetry/mod.rs) (`MetricsServer`, `RemoteWriteExporter`, `OtlpExporter`, `TelemetrySnapshot`; not yet wired to `loadbench-cli` flags), tagged by `scenario`, `step`, `status_class`, and `region`:

- **Prometheus Scrape Endpoint (`/metrics`):** Text exposition format (`0.0.4`).
- **Prometheus Remote Write:** Snappy-compressed (`snap`) protobuf (`prost`) pushed via `loadbench`'s SSRF-pinned `hyper` client (zero `reqwest`).
- **OTLP Export:** OpenTelemetry protobuf over HTTP (`prost` + `hyper` + `rustls`/`ring`).
- **Pre-built Grafana Dashboard:** Import [`dashboards/loadbench-grafana.json`](../dashboards/loadbench-grafana.json) for RPS, latency quantiles, status distributions, and generator health.

---

## 6. GitHub Action (`loadbench-action@v0.3.0`)

Implemented in [`action/action.yml`](../action/action.yml):

```yaml
- uses: rkl1975/loadbench/action@v0.3.0
  with:
    spec: examples/ci-baseline-gate.yaml
    policy: examples/operator-policy.yaml
    baseline: baseline.json
    junit-output: junit-diff.xml
    markdown-output: pr-summary.md
    min-samples: "100"
    version: "v0.3.0"
```

Outputs `exit-code` (`0–4`), `json-output`, `junit-output`, and `markdown-output` for direct PR comment workflows and test-result annotations.
