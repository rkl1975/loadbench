# ADR-0008: Route `v0.2` Extended Protocols and Telemetry Through SSRF-Pinned Connectors and Sandbox `rhai` (`sync` Only)

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #27 (F7), #28 (S7.1a), #37 (S7.1b), #29 (S7.2), #30 (S7.3)
- **Affected Subsystems:** `loadbench-core` (SSRF connector, safety policy), `loadbench-cli`, `loadbench-mcp`, `v0.2` (`protocols`, `telemetry`, `scripting`)

> **v0.3.0 Implementation Note:** In `v0.3.0`, OTLP/HTTP protobuf export is implemented directly using `prost` over `TransportPool` (`crates/loadbench-core/src/telemetry/mod.rs`, without `opentelemetry-otlp`), and `rhai` hooks (`crates/loadbench-core/src/scripting/rhai_hook.rs`) execute synchronously via a thread-local `Engine` with `set_max_operations` (`10_000`) rather than `spawn_blocking`. *(Superseded for YAML/CLI wiring in `v0.4.0` by [ADR-0010](./0010-v04-protocol-telemetry-and-scripting-wiring.md), which wires `grpc`, `ws`, `sse`, `http3`, `telemetry`, and `hooks` into `loadbench.yaml`, `ScenarioRunner`, `loadbench mcp`, and `loadbench-cluster`.)*

---

## 1. Context and Problem Statement

In `v0.2`, `loadbench` adds Dynamic gRPC (`#28`), WebSockets and General SSE (`#37`), Prometheus Remote Write and OTLP telemetry export (`#29`), and `rhai` scripting (`#30`).

Without explicit architectural guardrails, two major risks emerge:
1. **SSRF & `reqwest` Bypasses:** Default `tonic`, `tokio-tungstenite`, `opentelemetry-otlp`, or Prometheus Remote Write clients bypass `loadbench-core`'s canonical IPv4/IPv6 CIDR deny-list and redirect IP pinning, or transitively pull `reqwest` / `aws-lc-rs` into the workspace (breaking `deny.toml` and static `musl` builds).
2. **Scripting & Async Runtime Hazards:** Allowing `rhai` scripts to run unbounded loops, invoke async I/O on Tokio worker threads, access host files/env, or execute via `loadbench mcp` creates DoS, Tokio starvation, and remote code execution risks.

## 2. Decision Drivers

- **Driver 1 (FinOps / Runtime Efficiency):** Keep `rhai` execution synchronous (`sync` feature only) with bounded operation/depth budgets so scripts cannot stall Tokio async executor threads or spike CPU/memory.
- **Driver 2 (Security / SSRF & MCP Isolation):** Route all `v0.2` protocol and telemetry connections through `loadbench-core`'s SSRF-pinned `hyper`/`tokio-rustls` (`ring`) connector, and reject `rhai` scripting in `loadbench mcp` mode by default.
- **Driver 3 (Reliability / Supply Chain):** Eliminate `reqwest` from OTLP/Remote Write (`opentelemetry-otlp` with `tls-ring` + `prost`/`snap` over `loadbench-core` `hyper`) so `cargo deny check` and static `musl` builds remain green.

## 3. Considered Options

1. **Option 1 (Chosen):** Route `tonic`, `tokio-tungstenite`, SSE, Remote Write (`prost` + `snap`), and `opentelemetry-otlp` (`tls-ring`, no `reqwest`) through `loadbench-core` SSRF-pinned connectors, and run `rhai` (`sync` only) with strict op/depth/string limits, disabled in MCP mode.
2. **Option 2:** Use default `tonic`/`tokio-tungstenite`/`reqwest` OTLP transports and unrestricted `rhai` (or `wasmtime`/`mlua`) scripting.
3. **Option 3:** Out-of-process protocol and script plugins over subprocess IPC.

## 4. Decision Outcome

**Chosen option:** **Option 1 — SSRF-pinned `v0.2` protocol/telemetry transports + bounded `rhai` (`sync` only, MCP-disabled)**, because it enforces a single non-bypassable security boundary across HTTP, gRPC, WS, SSE, and telemetry exports while keeping scripting deterministic, pure-Rust, and safe.

### Consequences

- **Positive:**
  - `tonic` (`S7.1a`), `tokio-tungstenite` (`S7.1b`), SSE (`S7.1b`), Prometheus Remote Write (`prost` + `snap` over `loadbench-core` `hyper`), and `opentelemetry-otlp` (`tls-ring`, no `reqwest`) all dial only SSRF-validated pinned IPs and honor `operator_policy ∩ spec` (`allow_hosts`, `max_rps`, timeouts).
  - `rhai` uses `sync` mode only, pre-compiles ASTs at startup, enforces `max_operations`, `max_call_depth`, and `max_string_size` sandbox limits, exposes zero filesystem/network/env host functions, and executes on bounded hook points (`spawn_blocking` if CPU-heavy) without blocking Tokio I/O workers.
  - `loadbench mcp` explicitly rejects specs containing `rhai` scripts (`#21`, `#30`) unless explicitly operator-allowlisted.
- **Negative / Trade-offs:**
  - Wiring custom `hyper`/SSRF-pinned connectors into `tonic`, `tokio-tungstenite`, and `opentelemetry-otlp` requires explicit adapter glue in `loadbench-core`.
  - `rhai` `sync` scripts cannot perform arbitrary async network calls inside script hooks (by design; network calls must be declarative steps).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Closes SSRF pivots via gRPC/WS/SSE/telemetry URLs and prevents AI agents in MCP mode from executing arbitrary `rhai` logic.
  - **Monthly Cloud / AI Cost Impact:** `$0`; prevents runaway telemetry/protocol fan-out and CPU-exhaustion DoS in shared CI runners.

## 5. Pros and Cons of the Options

### Option 1: SSRF-Pinned Connectors + `rhai` (`sync`, Bounded, MCP-Disabled)
- **Good, because** every network egress path and script hook obeys the same `loadbench-core` safety policy and `ring` TLS stack.
- **Bad, because** custom transport adapters for `tonic`/`tokio-tungstenite`/OTLP must be maintained.

### Option 2: Default Transports + Unrestricted `rhai` / `mlua`
- **Good, because** zero adapter code is needed.
- **Bad, because** it reintroduces `reqwest`/C-ABI dependencies, bypasses SSRF pinning, and exposes MCP mode to script-based DoS/escape.

### Option 3: Subprocess IPC Plugins
- **Good, because** OS processes isolate crashes.
- **Bad, because** IPC serialization destroys high-RPS throughput and breaks the single-binary distribution model.

## 6. Verification & Rollback Plan

- **Verification:** Integration tests verifying SSRF/private-CIDR rejection for gRPC, WebSocket, SSE, Remote Write, and OTLP endpoints; `rhai` `max_operations` infinite-loop termination tests; `loadbench mcp` rejection of `rhai` specs; and `cargo deny check` confirming `reqwest` remains absent even with `--all-features`.
- **Rollback / Migration:** All three subsystems are gated behind `v0.2` Cargo features (`protocols`, `telemetry`, `scripting`) and can be disabled independently without impacting `v0.1`.
