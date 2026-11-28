# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

## Documentation

Read the full documentation in [**`docs/`**](docs/README.md):

- [**Documentation Hub & Architecture**](docs/README.md) — Reading paths by role and system architecture diagram
- [**Getting Started**](docs/getting-started.md) — Installation (`install.sh`, Homebrew, Docker/GHCR, Cargo features), 5-minute quickstart, and CI gates
- [**YAML v1 Reference**](docs/yaml-reference.md) — YAML 1.2 + JSON Schema v1 (`phases`, `scenarios`, `extract`, `checks`, `feeders`, `${ENV}`, thresholds, `abort_on`)
- [**CLI Reference**](docs/cli-reference.md) — All 12 subcommands (`run`, `schedule`, `validate`, `diff`, `init`, `report`, `index`, `mcp`, `certs`, `coordinator`, `worker`, `ui`) & exit codes `0–4`
- [**Protocols & Scripting**](docs/protocols-and-scripting.md) — HTTP/1.1, HTTP/2, HTTP/3 (QUIC & `Alt-Svc`), Dynamic gRPC, WebSockets, SSE, and sandboxed `rhai` hooks
- [**Security & Safety**](docs/security-and-safety.md) — Immutable `--policy`, canonical SSRF IP pinning, `Redactor` secret scrubbing, and `TIME_WAIT` pre-flight
- [**Distributed Cluster**](docs/distributed-cluster.md) — mTLS coordinator/workers, `loadbench certs`, lossless `hdrhistogram` merging, `object_store` Range GETs, Kubernetes & Compose
- [**Integrations**](docs/integrations.md) — MCP server, Embedded Web UI (`loadbench ui`), Live TUI (`--tui`), `loadbench schedule` alerts, Prometheus/OTLP/Grafana, `loadbench-action@v0.3.0`
- [**Architecture & Contributing**](docs/architecture-and-contributing.md) — Crate map, internals, `deny.toml` rules, ADRs, benchmarks, release runbook
- [**Troubleshooting & FAQ**](docs/troubleshooting.md) — Exit codes, SSRF/loopback, `EADDRNOTAVAIL`, MCP jail, cluster mTLS, and Docker caching

---

## Key Capabilities
- **Core Engine (`v0.1`):** Single-pass YAML 1.2 + embedded JSON Schema (`schemas/loadbench-spec.v1.json`), monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), `hdrhistogram` sharded metrics, immutable operator safety policy (`--policy`), canonical SSRF IP pinning, secret-value taint redaction, CI SLO gates (`0–4` exit codes) & `--baseline` diffing, and `--from-curl` onboarding.
- **Extended Platform (`v0.2`):** Sandboxed MCP server (`loadbench mcp`), `tonic` gRPC Coordinator/Worker cluster mode (`loadbench certs` / `coordinator` / `worker`), Dynamic gRPC (`protox` / `prost-reflect`), WebSockets, General SSE, Prometheus `/metrics` + Remote Write + OTLP telemetry, sandboxed `rhai` scripting, live `ratatui` TUI (`--tui`), offline single-file HTML reports (`loadbench report`), embedded `axum` Web Dashboard (`loadbench ui`), `loadbench init --from-har`, and `loadbench-action`.
- **v0.3 Capabilities (`v0.3.0`):** HTTP/3 over QUIC (`quinn` + `h3` + `rustls`/`ring`, `Alt-Svc` & split handshake/stream timing), OpenAPI 3.x & Postman v2.1 / GraphQL importers (`--from-openapi`, `--from-postman`), persistent `RunHistoryStore` dashboard trends/tagging/baseline pinning, `loadbench schedule` cron runner with SSRF-pinned webhook/Slack/PagerDuty SLO regression alerts, and automated benchmark harness (`scripts/bench.sh`).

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

# Full build (MCP, Cluster, Protocols, HTTP/3, Telemetry, Scripting, TUI, Dashboard, Object Store)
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

See [`examples/`](examples/) for validated sample configs and [`docs/yaml-reference.md`](docs/yaml-reference.md) for the complete schema reference.

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS. See [`LICENSE`](LICENSE).
