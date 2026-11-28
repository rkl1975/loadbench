# Protocols & Sandboxed Scripting

Beyond core **HTTP/1.1 & HTTP/2**, `loadbench` provides zero-C-dependency **HTTP/3 (QUIC)**, **Dynamic gRPC**, **WebSockets**, **General SSE**, and **sandboxed `rhai` scripting**. Every protocol connector routes all DNS resolution, IP canonicalization, CIDR filtering, and `max_rps` throttling through `loadbench-core`'s immutable safety pipeline.

> **v0.3.0 Scope Note:** In `v0.3.0`, HTTP/3 (`--features http3`), Dynamic gRPC / WebSockets / SSE (`--features protocols`), and `rhai` scripting (`--features scripting`) are implemented as **Rust library APIs in `loadbench-core`**. Declarative `loadbench.yaml` v1 specs and `loadbench run` currently support `kind: "http"` only (no `rhai` hook keys in v1 YAML yet).

---

## 1. HTTP/1.1 & HTTP/2 Core Transport (`hyper` 1.x + `rustls`/`ring`)

The default engine builds explicit HTTP/1.1 and HTTP/2 client pools over `hyper` 1.x + `tokio-rustls` pinned exclusively to `ring` (`install_rustls_ring_provider()`):

- **Pool modes:** `PoolMode::PerVu` (isolated connections per VU slot for realistic connection scaling) or `PoolMode::Pooled { h2_connections_per_host }` (shared connection pool).
- **Explicit handshake timings:** Separates DNS lookup, TCP connect, and TLS handshake durations from upstream HTTP service latency (`http_req_service_duration`).
- **Per-VU cookies:** Uses `cookie_store` isolated per VU slot across multi-step scenarios.
- **SSRF-pinned redirects:** Rejects disallowed redirect hops (`127.0.0.1`, `169.254.169.254`, private CIDRs without opt-in) **before** opening a socket, and pins the resolved IP for each hop.

---

## 2. HTTP/3 over QUIC (`--features http3`)

Implemented in [`crates/loadbench-core/src/protocols/h3.rs`](../crates/loadbench-core/src/protocols/h3.rs) using pure-Rust `quinn` (`runtime-tokio` + `rustls-ring`), `h3`, and `h3-quinn`:

- **SSRF-pinned UDP dial:** Resolves DNS via `DnsResolver`, canonicalizes the target IP against `SsrfPolicy` and `EffectivePolicy.allow_hosts`, and enforces `MaxRpsLimiter` (`governor`) + concurrency semaphores before binding UDP sockets.
- **ALPN & `Alt-Svc` support:**
  - Verifies ALPN negotiation (`h3`).
  - `parse_alt_svc` / `parse_alt_svc_headers` / `supports_h3_alt_svc` parse `Alt-Svc` headers (`h3=":443"; ma=86400`, `h3-29=...`).
- **Split QUIC Timing Breakdown:** `H3TimingRecorder` records **QUIC/TLS handshake latency** separately from **H3 stream request latency** into `Histogram<u32>` shards and merges them into `Histogram<u64>` run aggregates (`H3RunSummary`).
- **RAII Connection Hygiene:** `H3ConnectionGuard` ensures bounded graceful shutdown and UDP endpoint cleanup even on cancelled futures or early errors.

---

## 3. Dynamic gRPC (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/grpc.rs`](../crates/loadbench-core/src/protocols/grpc.rs) with **zero `protoc` binary required** at build time or runtime:

- **Schema sources:**
  1. **Local `.proto` files / source strings:** Compiled on the fly via pure-Rust `protox` into `prost-reflect::DescriptorPool`.
  2. **FileDescriptorSet bytes:** Loaded directly via `load_descriptor_pool_from_bytes`.
  3. **gRPC Server Reflection (`v1` with `v1alpha` fallback):** Discovers remote services and message descriptors dynamically via `tonic-reflection`.
- **Dynamic serialization:** `DynamicCodec` encodes JSON payloads into `prost_reflect::DynamicMessage` protobuf frames and decodes protobuf responses back into JSON.
- **Call patterns:** Unary, server-streaming, client-streaming, and bidirectional streaming (`GrpcConfig`, `DynamicGrpcClient`, `GrpcRunSummary`).
- **Security:** `tonic` channels connect exclusively through `ProtocolConnector::dial_pinned` (`safety::ssrf` + `EffectivePolicy`).

---

## 4. WebSockets (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/ws.rs`](../crates/loadbench-core/src/protocols/ws.rs) via `tokio-tungstenite` (`rustls-tls-webpki-roots` / `ring`):

- **Capabilities:** Connection scaling across VUs, configurable `ping`/`pong` keepalive intervals, text/binary frame exchange, and per-frame Round-Trip Time (RTT) recording.
- **Metrics:** Records WebSocket handshake duration and per-message frame RTT into `Histogram<u32>` shards and `Histogram<u64>` run aggregates (`WsRunSummary`).
- **SSRF enforcement:** `ws://` and `wss://` dials resolve and validate target IPs through `ProtocolConnector` before upgrading HTTP.

---

## 5. General Server-Sent Events — SSE (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/sse.rs`](../crates/loadbench-core/src/protocols/sse.rs) as a zero-copy SSE framer directly over `hyper`:

- Sends `Accept-Encoding: identity` so intermediates do not buffer or chunk-compress event streams.
- Timestamps events **at `poll_frame()` arrival** (avoiding post-stream aggregation distortion).
- Captures **TTFE (Time To First Event)**, **inter-event latency**, **event throughput (events/sec)**, and **stream completion counts** (`SseStreamSummary`, `SseFramer`).

---

## 6. Sandboxed `rhai` Scripting (`--features scripting`)

Implemented in [`crates/loadbench-core/src/scripting/rhai_hook.rs`](../crates/loadbench-core/src/scripting/rhai_hook.rs) using pure-Rust `rhai` (`sync` feature only):

- **Deterministic Thread-Local Engine:** One pre-configured `rhai::Engine` per runtime thread with compiled AST hooks.
- **Strict Sandbox:**
  - **Zero filesystem access** (`std::fs` / file modules disabled).
  - **Zero network access** and zero `eval` module.
  - **Execution & structural limits (`RhaiHookConfig` defaults):** `set_max_operations` (`10_000` ops) terminates runaway infinite loops immediately without starving Tokio worker threads, alongside `max_call_levels: 16`, `max_expr_depth: 32`, `max_function_expr_depth: 32`, `max_string_size: 65_536` (`64 KiB`), `max_array_size: 1024`, and `max_map_size: 1024` (with `print`/`debug` silenced).
- **Built-In Request/Response Helpers:**
  - `before_request`: Read/mutate `method`, `path`, `headers`, `body`, and `vars`, and compute pure-Rust `ring` digests/signatures (`hmac_sha256_hex`, `hmac_sha256_base64`, `sha256_hex`, `base64_encode`).
  - `after_response`: Inspect `status`/`body`/`headers`/`vars` and return dynamic `BranchAction` decisions via `skip()`, `jump_to(step)`, `abort(reason)`, or string/map directives.
- **MCP Mode Safety:** `rhai` hooks are **disabled by default** when running via `loadbench mcp` unless explicitly enabled with `--allow-rhai` (which lifts the MCP sandbox preflight check for forward-looking hook keys `rhai`, `hooks`, `before_request`, `after_response`; v1 YAML specs still restrict `kind` to `"http"`).

> See [`crates/loadbench-core/tests/`](../crates/loadbench-core/tests/) (`grpc_integration.rs`, `protocols_integration.rs`, `h3_integration.rs`) for complete end-to-end Rust test examples of each protocol.
