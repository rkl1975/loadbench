# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

## Key Capabilities
- **v0.1 Core Engine:** Single-pass YAML 1.2 + embedded JSON Schema (`schemas/loadbench-spec.v1.json`), monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), `hdrhistogram` sharded metrics, immutable operator safety policy (`--policy`), canonical SSRF IP pinning, secret-value taint redaction, CI SLO gates (`0–4` exit codes) & `--baseline` diffing, and `--from-curl` onboarding.
- **v0.2 Extended Platform:** Sandboxed MCP server (`loadbench mcp`), `tonic` gRPC Coordinator/Worker cluster mode (`loadbench certs` / `coordinator` / `worker`), Dynamic gRPC (`protox` / `prost-reflect`), WebSockets, General SSE, Prometheus `/metrics` + Remote Write + OTLP telemetry, sandboxed `rhai` scripting, live `ratatui` TUI (`--tui`), offline single-file HTML reports (`loadbench report`), embedded `axum` Web Dashboard (`loadbench ui`), `loadbench init --from-har`, and `loadbench-action@v1`.

---

## Installation

### Shell Installer (Linux `musl` & macOS)
```bash
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | sh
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
# Slim core (~10-14 MB)
cargo build --release -p loadbench-cli

# Full v0.2 build (MCP, Cluster, Protocols, Telemetry, Scripting, TUI, Dashboard, Object Store)
cargo build --release -p loadbench-cli --all-features
```

---

## Quick Start

```bash
# 1. Scaffold a spec from cURL or HAR 1.2 (secrets are extracted to ${ENV_VAR} placeholders)
loadbench init --from-curl "curl -H 'Authorization: Bearer tok' https://staging.example.com/health" -o loadbench.yaml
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

See [`examples/`](examples/) for ready-to-run specs (`http-basic.yaml`, `http-extract-feeders.yaml`, `ci-baseline-gate.yaml`, `operator-policy.yaml`, and `mcp-client-config.json`).

---

## Safety Policy, SSRF Protection & Exit Codes

- **Immutable Operator Policy (`--policy`):** Specs can never widen `--policy` `allow_hosts`, `max_rps`, `max_in_flight`, or CIDR permissions (`allow_loopback`, `allow_private_cidrs`, `allow_metadata`).
- **Canonical SSRF Pinning:** All HTTP, WebSocket, SSE, gRPC, and `object_store` dials resolve DNS once, canonicalize IPv4-mapped IPv6 addresses, block RFC1918/link-local/metadata/loopback CIDRs by default, and pin the validated IP on every redirect hop.
- **Deterministic Exit Codes:**
  - `0` — Pass (all thresholds and baseline gates met)
  - `1` — Threshold or baseline regression failure
  - `2` — `abort_on` circuit breaker or two-stage `SIGINT`
  - `3` — Invalid config, schema, unresolved `${ENV}`, policy, or pre-flight (`--strict-preflight`) error
  - `4` — Internal or cluster error

---

## v0.2 Capabilities

- **MCP Server (`loadbench mcp`):** `stdio` (JSON-RPC on `stdout`, logs strictly on `stderr`) and Streamable HTTP (`--http 127.0.0.1:8080` with bearer/mTLS auth and `Host`/`Origin` validation), `cap-std` workspace jail (`--workspace-root`), `--env-allow`, and 7 tools (`validate_spec`, `run_test`, `get_live_metrics`, `get_results`, `scale_load`, `stop_test`, `diff_baseline`).
- **Web Dashboard (`loadbench ui`):** Embedded `axum` + `rust-embed` SPA bound to `127.0.0.1:9090` by default (bearer token required on non-loopback) with SSE live metrics (`GET /api/events`), historical trends (`GET /api/runs`), and CSRF-protected controls.
- **Distributed Cluster (`loadbench certs` / `coordinator` / `worker`):** `tonic` mTLS gRPC with CA-pinned join tokens, RTT-compensated synchronized start, `(worker_id, bucket_seq)` lossless `hdrhistogram` merging, and ready-to-use manifests in [`deploy/k8s/`](deploy/k8s/) and [`deploy/docker-compose.yml`](deploy/docker-compose.yml).
- **GitHub Action (`action/action.yml`):** Use `loadbench-action@v1` in PR workflows with `policy`, `baseline`, `junit-output`, and `markdown-output`.
- **Grafana Dashboard:** Import [`dashboards/loadbench-grafana.json`](dashboards/loadbench-grafana.json) for Prometheus `/metrics`, Remote Write, or OTLP telemetry.

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS. See [`LICENSE`](LICENSE).
