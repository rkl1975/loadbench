# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

## Releases
- **`v0.1`:** Declarative YAML 1.2 + JSON Schema, monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), `hdrhistogram` metrics, immutable SSRF/safety policy, secret-value taint redaction, CI SLO gates & `--baseline` diffing, and `--from-curl` onboarding.
- **`v0.2`:** Built-in MCP server (`loadbench mcp`), `tonic` gRPC Coordinator/Worker cluster mode, Dynamic gRPC, WebSockets, General SSE, Prometheus/OTLP telemetry, sandboxed `rhai` scripting, live `ratatui` TUI, offline HTML reports, embedded `axum` Web Dashboard (`loadbench ui`), and `--from-har`.

## Quick Start

```bash
cargo check
cargo run -p loadbench-cli -- --help
```

## Multi-Arch Container

```bash
docker build -t loadbench:latest .
docker run --rm -v "$PWD:/data" loadbench:latest --help
```

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS.
