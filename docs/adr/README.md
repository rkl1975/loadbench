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
| [ADR-0011](./0011-m5-mixed-protocol-journeys-and-grpc-streaming.md) | Support Mixed-Protocol Journeys (`kind: "mixed"`), Full gRPC Streaming, and GraphQL/Importer Expansion (`v0.5.0`) | Accepted |
| [ADR-0012](./0012-m6-ai-llm-and-agentic-benchmarking.md) | Add Feature-Gated AI / LLM Streaming Telemetry, Agentic Multi-Turn Loops, and Cost Guardrails (`v0.6.0`) | Accepted |
| [ADR-0013](./0013-m7-capacity-discovery-regression-gates-and-replay.md) | Add Automated Capacity Discovery (`find-limit`), Multi-Run Statistical Gates (`compare`), and Pure-Rust Traffic Replay (`v0.7.0`) | Accepted |
| [ADR-0014](./0014-m8-live-control-plane-k8s-operator-and-tui.md) | Unify Live Cluster Control Plane, Pure-Rust Kubernetes Operator (`kube-rs`), and Interactive TUI/Dashboard (`v0.8.0`) | Accepted |
| [ADR-0015](./0015-m9-enterprise-auth-sharded-feeders-and-wasm-hooks.md) | Adopt Enterprise Auth, Distributed `.idx` Range Sharding, and Fuel-Metered `wasmi` Hooks (`v0.9.0`) | Accepted |
| [ADR-0016](./0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md) | Freeze `v1.0.0` Public Contracts, Add Continuous Fuzzing (`cargo-fuzz`/`proptest`), SLSA Level 3 Attestation, and Launch `loadbench.dev` (`v1.0.0`) | Accepted |
| [ADR-0017](./0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md) | CI/CD Pipeline Efficiency, `cargo-nextest`, Selectable Stage Builds, and Zero-Re-Tar Promotion | Accepted |
| [ADR-0018](./0018-agent-ready-module-layout-and-sync-contracts.md) | Agent-Ready Module Layout, Feature-Stub Isolation, and Mechanical Sync Contracts | Accepted |
| [ADR-0019](./0019-build-speed-test-consolidation-and-core-crate-split.md) | Build Speed, Integration Test Binary Consolidation, and `loadbench-core` Crate Split | Accepted |
| [ADR-0020](./0020-zero-ratchet-production-file-decomposition.md) | Zero-Ratchet Production Rust File Decomposition and Module Boundary Enforcement | Accepted |
| [ADR-0021](./0021-operator-image-digest-allowlist.md) | Constrain Operator `spec.image` Overrides to Exact Immutable Digests | Accepted |
| [ADR-0022](./0022-strict-operator-asset-boundary.md) | Strict Operator Asset Boundary for Cluster File Inputs | Proposed |
| [ADR-0023](./0023-test-execution-speed-and-nextest-parallelism.md) | Test Execution Speed, Nextest Un-Serialization, and Verify Leg Trimming | Proposed |
| [ADR-0024](./0024-holistic-module-decomposition-zero-inline-tests-and-shared-utils.md) | Holistic Responsibility-Driven Module Decomposition, Zero Inline Tests, and Shared Utility Primitives | Proposed |
