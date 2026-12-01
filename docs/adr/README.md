# Architecture Decision Records (ADRs)

## Adding a New ADR

1. Copy [`0000-adr-template.md`](./0000-adr-template.md) to `NNNN-short-kebab-title.md`.
2. Complete every section (including **Security & FinOps Impact** and **Verification & Rollback Plan**).
3. Add the entry to the index table below in the same Pull Request.

## Index

| ADR | Title | Status |
| :--- | :--- | :--- |
| [ADR-0000](./0000-adr-template.md) | MADR Template for Architecture Decisions | Template |
| [ADR-0001](./0001-unified-rust-workspace-ring-musl.md) | Adopt Unified Rust Cargo Workspace with `ring` TLS, Static `musl` Builds, and Single-Pass YAML 1.2 Schema | Accepted |
| [ADR-0002](./0002-monotonic-open-loop-pacer-hdrhistogram.md) | Use Monotonic `Instant` Open-Loop Pacer, Indexed VU Slots, and Sharded `Histogram<u32>` / `Histogram<u64>` Metrics | Accepted |
| [ADR-0003](./0003-instrumented-hyper-transport-no-reqwest.md) | Build Explicit `hyper` 1.x Transport Pool (Reject `reqwest` and `hyper-util` Auto-Pool on Hot Path) | Accepted |
| [ADR-0004](./0004-immutable-safety-policy-ssrf-taint-scrubbing.md) | Enforce Immutable Operator Safety Policy, Canonical SSRF Pinning, and Ephemeral Secret Taint Scrubbing | Accepted |
| [ADR-0005](./0005-sandboxed-mcp-server-architecture.md) | Sandbox Built-In MCP Server (`loadbench mcp`) with `cap-std` Path Jails and Strict Capability Controls | Accepted |
| [ADR-0006](./0006-tonic-grpc-cluster-and-embedded-dashboard.md) | Adopt `tonic` gRPC Distributed Cluster Mode and Embedded `axum` + `rust-embed` Web Dashboard | Accepted |
| [ADR-0007](./0007-safe-pread-feeders-no-memmap2.md) | Use Safe `pread`/Buffered-Reader Feeders and `.idx` Byte-Range Sharding (Reject `memmap2`) | Accepted |
| [ADR-0008](./0008-v02-protocols-ssrf-and-rhai-sandbox.md) | Route `v0.2` Extended Protocols and Telemetry Through SSRF-Pinned Connectors and Sandbox `rhai` (`sync` Only) | Accepted |
| [ADR-0009](./0009-v03-http3-run-history-and-schedule.md) | Adopt Pure-Rust HTTP/3 (`quinn` + `h3`), File-Backed `RunHistoryStore`, and SSRF-Pinned `loadbench schedule` in `v0.3` | Accepted |
| [ADR-0010](./0010-v04-protocol-telemetry-and-scripting-wiring.md) | Wire Dynamic gRPC, WebSockets, SSE, HTTP/3, Telemetry Sinks, Rhai Hooks, and Cluster Support into `loadbench.yaml` and `ScenarioRunner` (`v0.4`) | Accepted |
| [ADR-0016](./0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md) | Freeze `v1.0.0` Public Contracts, Add Continuous Fuzzing (`cargo-fuzz`/`proptest`), SLSA Level 3 Attestation, and Launch `loadbench.dev` (`v1.0.0`) | Proposed |
