# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

## Key Capabilities
- **v0.1 Core Engine:** Single-pass YAML 1.2 + embedded JSON Schema (`schemas/loadbench-spec.v1.json`), monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), `hdrhistogram` sharded metrics, immutable operator safety policy (`--policy`), canonical SSRF IP pinning, secret-value taint redaction, CI SLO gates (`0–4` exit codes) & `--baseline` diffing, and `--from-curl` onboarding.
- **v0.2 Extended Platform:** Sandboxed MCP server (`loadbench mcp`), `tonic` gRPC Coordinator/Worker cluster mode (`loadbench certs` / `coordinator` / `worker`), `.idx` feeder sidecar indexer (`loadbench index` for local and `object_store` CSV/JSONL/NDJSON), live `ratatui` TUI (`--tui`), offline single-file HTML reports (`loadbench report`), embedded `axum` Web Dashboard (`loadbench ui`), `loadbench init --from-har`, plus `loadbench-core` feature modules for Dynamic gRPC/WebSockets/SSE (`protocols`), Prometheus/Remote Write/OTLP (`telemetry`), and `rhai` (`scripting`).
- **v0.3 Automation & Importers:** Scheduled cron runner with SSRF-pinned webhook alerts (`loadbench schedule` supporting `generic`, `slack`, and `pagerduty`), OpenAPI 3.0/3.1 importer (`loadbench init --from-openapi`), Postman v2.1 + GraphQL importer (`loadbench init --from-postman`), persistent `RunHistoryStore` trends/tagging/baseline pinning in `loadbench ui`, `http3` (`quinn`/`h3` over `rustls`/`ring`) core module, `rkl1975/loadbench/action@v0.3.0`, and binary size/throughput benchmark harness (`scripts/bench.sh`, `.github/workflows/bench.yml`).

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

# Local BuildKit build (defaults to fast thin LTO / 16 codegen-units + BuildKit caches)
DOCKER_BUILDKIT=1 docker build -t loadbench:local .

# Release-grade LTO container build (matches GHCR release builds)
DOCKER_BUILDKIT=1 docker build \
  --build-arg CARGO_PROFILE_RELEASE_LTO=fat \
  --build-arg CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
  -t loadbench:release .
```

### Build from Source (Cargo Feature Flags)
```bash
# Slim core (default = []; <= 15 MiB budget: run, schedule, validate, diff, init, report)
cargo build --release -p loadbench-cli

# Full v0.3 build (--all-features; <= 30 MiB budget)
cargo build --release -p loadbench-cli --all-features
```

Available Cargo features on `loadbench-cli` (default is slim `default = []`):
- **CLI subcommands / UI:** `cluster` (`certs`, `coordinator`, `worker`), `mcp` (`mcp`), `dashboard` (`ui`), `object-store` (`index`), `tui` (`run --tui`; falls back to summary output if omitted).
- **`loadbench-core` library modules:** `protocols` (gRPC/WebSocket/SSE), `http3` (`quinn`/`h3` QUIC), `telemetry` (Prometheus `/metrics`, Remote Write, OTLP), `scripting` (`rhai`). Note: `loadbench.yaml` scenarios currently execute `kind: "http"`; library feature modules compile and test independently in `loadbench-core`.

---

## Quick Start

```bash
# 1. Scaffold a spec from cURL, HAR 1.2, OpenAPI 3.x, or Postman v2.1 (+ GraphQL)
loadbench init --from-curl "curl -H 'Authorization: Bearer tok' https://staging.example.com/health" -o loadbench.yaml
loadbench init --from-har capture.har -o loadbench.yaml
loadbench init --from-openapi openapi.yaml -o loadbench.yaml
loadbench init --from-postman collection.json -o loadbench.yaml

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

# 6. Run once or on a 5-field UTC cron schedule with SSRF-pinned webhook alerts
loadbench schedule --once --baseline baseline.json --webhook https://hooks.example.com/alert --alert-format slack loadbench.yaml
loadbench schedule --cron "0 */6 * * *" --baseline baseline.json --min-samples 100 --webhook https://hooks.example.com/alert --alert-format pagerduty loadbench.yaml
```

See [`examples/`](examples/) for ready-to-run specs (`http-basic.yaml`, `http-extract-feeders.yaml`, `ci-baseline-gate.yaml`, `operator-policy.yaml`, and `mcp-client-config.json`).

---

## Safety Policy, SSRF Protection & Exit Codes

- **Immutable Operator Policy (`--policy`):** Specs can never widen `--policy` `allow_hosts`, `max_rps`, `max_in_flight`, or CIDR permissions (`allow_loopback`, `allow_private_cidrs`, `allow_metadata`).
- **Canonical SSRF Pinning:** All HTTP, WebSocket, SSE, gRPC, webhook alert, and `object_store` dials resolve DNS once, canonicalize IPv4-mapped IPv6 addresses, block RFC1918/link-local/metadata/loopback CIDRs by default, and pin the validated IP on every redirect hop.
- **Deterministic Exit Codes:**
  - `0` — Pass (all thresholds and baseline gates met)
  - `1` — Threshold or baseline regression failure
  - `2` — `abort_on` circuit breaker or two-stage `SIGINT`
  - `3` — Invalid config, schema, unresolved `${ENV}`, policy, or pre-flight (`--strict-preflight`) error
  - `4` — Internal or cluster error

---

## Extended Platform Capabilities

- **Scheduled Runs & Webhook Alerts (`loadbench schedule`):** Supports `--once` or 5-field UTC `--cron` expressions, inline `--baseline` + `--min-samples` regression diffing, and SSRF-pinned `--webhook` notifications (`--alert-format generic|slack|pagerduty`).
- **Feeder Sidecar Indexer (`loadbench index`):** Generates `.idx` sidecar row-offset indexes for local files and remote `object_store` URIs (`.csv`, `.jsonl`, `.ndjson`).
- **MCP Server (`loadbench mcp`):** `stdio` (JSON-RPC on `stdout`, logs strictly on `stderr`) and Streamable HTTP (`--http 127.0.0.1:8080` with bearer/mTLS auth and `Host`/`Origin` validation), `cap-std` workspace jail (`--workspace-root`), `--env-allow`, and 7 tools (`validate_spec`, `run_test`, `get_live_metrics`, `get_results`, `scale_load`, `stop_test`, `diff_baseline`).
- **Web Dashboard (`loadbench ui`):** Embedded `axum` + `rust-embed` SPA bound to `127.0.0.1:9090` by default (bearer token required on non-loopback), SSE live metrics (`GET /api/events`), persistent `RunHistoryStore` (`~/.loadbench/runs/history-index.json`), `GET /api/runs`, `GET /api/history`, `GET /api/trends` (`?target=...&tag=...`), and CSRF-protected mutations (`POST /api/runs/{id}/tag`, `POST /api/runs/{id}/pin-baseline`, `POST /api/scale`, `POST /api/stop`).
- **Distributed Cluster (`loadbench certs` / `coordinator` / `worker`):** `tonic` mTLS gRPC with CA-pinned join tokens, RTT-compensated synchronized start, `(worker_id, bucket_seq)` lossless `hdrhistogram` merging, and ready-to-use manifests in [`deploy/k8s/`](deploy/k8s/) and [`deploy/docker-compose.yml`](deploy/docker-compose.yml).
- **GitHub Action (`action/action.yml`):** Use `rkl1975/loadbench/action@v0.3.0` in PR workflows with inputs `spec`, `policy`, `baseline`, `thresholds`, `min-samples`, `junit-output`, `markdown-output`, and `extra-args`.
- **Grafana Dashboard:** Import [`dashboards/loadbench-grafana.json`](dashboards/loadbench-grafana.json) for Prometheus `/metrics`, Remote Write, or OTLP metrics exported by the `telemetry` feature module.
- **Benchmark & Size Budget Harness (`scripts/bench.sh`):** Verifies slim (`<= 15 MiB`) and `--all-features` (`<= 30 MiB`) release binary sizes and runs the `bench_harness` loopback smoke (and optional `--stress`) suite via `.github/workflows/bench.yml`.

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS. See [`LICENSE`](LICENSE).
