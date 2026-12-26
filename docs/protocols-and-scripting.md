# Protocols & Sandboxed Scripting

Beyond core **HTTP/1.1 & HTTP/2**, `loadbench` provides zero-C-dependency **HTTP/3 (QUIC)**, **Dynamic gRPC**, **WebSockets**, **General SSE**, and **sandboxed `rhai` scripting**. Every protocol connector routes all DNS resolution, IP canonicalization, CIDR filtering, and `max_rps` throttling through `loadbench-core`'s immutable safety pipeline.

> **v0.4.0–v0.5.0 Declarative Wiring:** All protocols (`kind: "http" | "grpc" | "ws" | "sse" | "http3" | "mixed"`, plus M6 `kind: "llm"` / `sse.profile` behind `--features llm`, gRPC streaming, and GraphQL subscriptions) and sandboxed Rhai `hooks:` (`before_request` / `after_response`) are wired directly into `loadbench.yaml`, `ScenarioRunner`, `loadbench validate`, `loadbench run` (including `--dry-run`, `--smoke`, `--tls-ca`), `loadbench schedule`, and `loadbench coordinator --spec`. Each capability remains feature-gated (`protocols`, `http3`, `telemetry`, `scripting`, `wasm-hooks`, `llm`) so slim default builds reject disabled features with exit code `3` (`ConfigError::UnsupportedFeature`). See [ADR-0010](./adr/0010-v04-protocol-telemetry-and-scripting-wiring.md), [ADR-0011](./adr/0011-m5-mixed-protocol-journeys-and-grpc-streaming.md), and [`examples/`](../examples/).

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

- **SSRF-pinned UDP dial & pooled `H3Client`:** `H3Client::new` pools lazy IPv4 (`0.0.0.0:0`) and IPv6 (`[::]:0`) `quinn::Endpoint`s per client instance and routes dials through `ProtocolConnector::with_ssrf_policy` (`EffectivePolicy` + canonical SSRF IP validation) while `ScenarioRunner`'s `MaxRpsLimiter` remains the single RPS gate.
- **Declarative YAML (`kind: "http3"`):** Uses standard HTTP step fields (`get`/`post`/`put`/`patch`/`delete`/`head`, `headers`, `json`, `body`, `extract`, `checks` with `status`/`jsonpath`, `hooks`) with `https://` targets (see [`examples/http3-quic.yaml`](../examples/http3-quic.yaml)). Supports `--dry-run` (no UDP socket bound) and `--smoke` (captures negotiated ALPN and `Alt-Svc`).
- **ALPN & `Alt-Svc` support:**
  - Verifies ALPN negotiation (`h3`).
  - `parse_alt_svc` / `parse_alt_svc_headers` / `supports_h3_alt_svc` parse `Alt-Svc` headers (`h3=":443"; ma=86400`, `h3-29=...`).
- **Split QUIC Timing Breakdown:** `H3TimingRecorder` records **QUIC/TLS handshake latency** (`<step>:quic_handshake` telemetry series, `2x` `protocol_series_multiplier`) separately from **H3 stream request latency** (`<step>`) into `Histogram<u32>` shards and `Histogram<u64>` run aggregates (`service_hist`, `co_hist`, `H3RunSummary`).
- **Early responses (RFC 9114 §4.1.2):** If a server sends a complete response and then aborts reading the request stream (`STOP_SENDING`) before the request body or FIN has been sent, `H3Client::send_request` keeps the response instead of reporting a `send_data`/`stream finish` transport error. The send-side error is reported only when no response can be read.
- **RAII Connection Hygiene:** `H3ConnectionGuard` ensures bounded graceful shutdown and UDP endpoint cleanup even on cancelled futures or early errors.

---

## 3. Dynamic gRPC (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/grpc/`](../crates/loadbench-core/src/protocols/grpc/) with **zero `protoc` binary required** at build time or runtime:

- **Declarative YAML (`kind: "grpc"`):** Configure top-level `grpc:` (`proto_files`, `include_paths`, `descriptor_set`, `reflection: true|false`) and per-step `grpc: { method, metadata, json, calls_per_connection, mode, messages, stream_feeder, send_interval, max_messages }` with `checks:` supporting `grpc_status` (`0..=16`), `min_messages` / `max_messages` (streaming modes), and `jsonpath` (see [`examples/grpc-echo.yaml`](../examples/grpc-echo.yaml) and [`examples/grpc-streaming.yaml`](../examples/grpc-streaming.yaml)). Supports `--dry-run` (compiles local `.proto`/`.binpb` and verifies methods without dialing) and `--smoke` (prints redacted gRPC JSON response).
- **Schema sources:**
  1. **Local `.proto` files / source strings:** Compiled on the fly via pure-Rust `protox` into `prost-reflect::DescriptorPool` (using `cap_std`-backed `CapStdFileResolver` in MCP mode and `ProtoBundle` streaming in cluster mode).
  2. **FileDescriptorSet bytes:** Loaded directly via `load_descriptor_pool_from_bytes` or `load_descriptor_pool_from_cap_handles`.
  3. **gRPC Server Reflection (`v1` with `v1alpha` fallback):** Discovers remote services and message descriptors dynamically via `tonic-reflection`.
- **Dynamic serialization & status mapping:** `DynamicCodec` encodes JSON payloads into `prost_reflect::DynamicMessage` protobuf frames and decodes protobuf responses back into JSON. `ScenarioRunner` calls `DynamicGrpcClient::unary_json_outcome`, preserving non-OK gRPC statuses for `grpc_status` checks and mapping them via `grpc_code_to_status_class` (`0 -> 2xx`, `3|5|6|7|9|11|16 -> 4xx`, others -> `5xx`).
- **Call patterns (`mode`, default `unary`):**
  - `server_streaming` sends `json` once; `client_streaming` and `bidi_streaming` send `messages` (or `json` rendered once per `stream_feeder` row, up to `max_messages` rows, `<= 10_000`), spaced by `send_interval`.
  - `max_messages` stops a server/bidi stream early. `timeouts.request` bounds the **whole** call including the drain; exceeding it yields status `4` (`DeadlineExceeded`) with the messages received so far.
  - Non-OK trailing statuses and trailers are preserved for `grpc_status` checks and `grpc_metadata` extraction. Each open stream holds its `max_in_flight` permit until drained.
  - Checks and JSONPath see a JSON **array** of received messages (first `1_024` retained), or the single reply for `client_streaming`.
  - A feeder named in `stream_feeder` advances per message, not per iteration, so its columns can only be used in that step's `grpc.json` (validation rejects other references).
- **Streaming metrics:** `<step>`, `<step>:ttfm` (time to first message), and `<step>:inter_msg` (`3x` `protocol_series_multiplier`).
- **Security:** `tonic` channels connect exclusively through `ProtocolConnector::with_ssrf_policy` / `dial_pinned` (`safety::ssrf` + `EffectivePolicy`), with `ScenarioRunner`'s `MaxRpsLimiter` as the sole RPS gate.

---

## 4. WebSockets (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/ws.rs`](../crates/loadbench-core/src/protocols/ws.rs) via `tokio-tungstenite` (`rustls-tls-webpki-roots` / `ring`):

- **Declarative YAML (`kind: "ws"`):** Use `ws://` or `wss://` `target` and per-step `ws: { path, headers, send_text | send_binary_base64, frames, ping_interval, send_interval }` with `jsonpath` checks against the last received JSON frame (see [`examples/ws-chat.yaml`](../examples/ws-chat.yaml)).
- **GraphQL subscriptions (`ws.subprotocol: "graphql-transport-ws"`):** Set `graphql: { query, variables, operation_name }`, optional `connection_init`, and `max_events`. The step runs `connection_init` → `connection_ack` → `subscribe` → `next`* → `complete` on a fresh socket, records `<step>`, `<step>:ttfe`, and `<step>:inter_event` (`3x`). Without `max_events`, `timeouts.request` is the observation window: the client sends `complete` when it elapses, and the step succeeds if at least one event arrived. A GraphQL `error` message fails the step. The step exposes an array of `next` payloads to `jsonpath`, `graphql_no_errors`, and `min_events` / `max_events`. String values under sensitive keys in `connection_init` are redacted everywhere.
- **Capabilities:** Connection scaling across VUs, configurable `ping`/`pong` keepalive intervals, text/binary frame exchange, and per-frame Round-Trip Time (RTT) recording (`--dry-run` validates templates; `--smoke` captures frame summary).
- **Metrics:** Records WebSocket frame RTT (`<step>`) into `service_hist` / `co_hist` and Ping/Pong RTT (`<step>:ping`, `2x` `protocol_series_multiplier`) into `HistogramAggregator` (`WsRunSummary`).
- **SSRF enforcement:** `ws://` and `wss://` dials resolve and validate target IPs through `ProtocolConnector::with_ssrf_policy` before upgrading HTTP.

---

## 5. General Server-Sent Events — SSE (`--features protocols`)

Implemented in [`crates/loadbench-core/src/protocols/sse.rs`](../crates/loadbench-core/src/protocols/sse.rs) as a zero-copy SSE framer directly over `hyper`:

- **Declarative YAML (`kind: "sse"`):** Configure per-step `sse: { method: "GET" | "POST", path, headers, json | body, max_events, collect_events }` and `checks:` supporting `status`, `min_events`, `max_events`, and `jsonpath` (see [`examples/sse-events.yaml`](../examples/sse-events.yaml)).
- **GraphQL over SSE (`sse.preset: "graphql-sse"`):** POSTs the `graphql:` operation and ends at `event: complete`, which is not counted as an event (see [`examples/graphql-sse.yaml`](../examples/graphql-sse.yaml)).
- Sends `Accept-Encoding: identity` so intermediates do not buffer or chunk-compress event streams.
- Timestamps events **at `poll_frame()` arrival** (avoiding post-stream aggregation distortion).
- Bounds memory per stream: one event (buffered partial line plus accumulated `data:` lines) is capped at 16 MiB (`MAX_SSE_EVENT_BYTES`; 1 MiB for LLM streams); a larger or never-terminated event fails the stream with a protocol error.
- Captures total stream duration (`<step>`), **TTFE (Time To First Event)** (`<step>:ttfe`), **inter-event latency** (`<step>:inter_event`, `3x` `protocol_series_multiplier`), **event throughput (events/sec)**, and **stream completion counts** (`SseStreamSummary`, `SseFramer`; `--smoke` prints event count + TTFE).

### 5a. LLM Streaming Profiles (`--features llm`)

Implemented in [`crates/loadbench-core/src/protocols/llm/`](../crates/loadbench-core/src/protocols/llm/) on top of the SSE client above. `kind: "llm"` specs and SSE steps with `sse.profile` (`openai_chat | openai_responses | anthropic_messages | gemini_sse | custom_sse`) decode every `data:` payload into content / reasoning / tool-call deltas, `finish_reason`, and `usage` (including cached and reasoning tokens), and timestamp each token-bearing event with its `poll_frame()` arrival `Instant`. Output tokens come from server `usage`, else a deterministic `ceil(chars / 4)` estimate (no `tiktoken-rs` / `bpe-openai` / C tokenizers). Every LLM request goes through one function, `engine::llm_exec::run_llm_call`, which returns an `LlmCallOutcome` and drives the nano-USD cost ledger (reserve before dialing, reconcile `usage`, settle aborted streams by `char/4`; every `agentic_loop` turn is reserved and settled individually; see [YAML Reference §6d](./yaml-reference.md#6d-llm-pricing-and-the-max_estimated_cost_usd-cost-cap---features-llm)). The `sse.llm` preset (`model`, `system_prompt`, `prompt` or `prompt_dataset` from a CSV / JSONL / NDJSON feeder, `max_tokens`, `temperature`, `tools[]` JSON Schemas) renders a valid provider request body per VU iteration ([`feeders/llm_prompt.rs`](../crates/loadbench-core/src/feeders/llm_prompt.rs), [`protocols/llm/request.rs`](../crates/loadbench-core/src/protocols/llm/request.rs)); every call also carries a `ceil(chars / 4)` prompt-token estimate used when the server omits `usage.prompt_tokens`. `sse.agentic_loop` (`openai_chat` / `anthropic_messages`) turns a step into a multi-turn agent task: a bounded per-VU `ConversationState` ([`protocols/llm/conversation.rs`](../crates/loadbench-core/src/protocols/llm/conversation.rs)) continues after each tool-call turn until `finish_reason: stop`, a response without tool calls, or `max_turns` (only `finish_reason: stop` counts as a successful task completion; a non-`stop` response without tool calls ends the task as `ended`), with every request's prompt estimate kept within `max_context_tokens` ([`engine/agentic.rs`](../crates/loadbench-core/src/engine/agentic.rs); every turn goes through `run_llm_call`). Tool calls are dispatched to `agentic_loop.tool_handlers` ([`engine/tool_dispatch.rs`](../crates/loadbench-core/src/engine/tool_dispatch.rs)): `mock` handlers (seeded per-VU `StdRng` latency + static JSON), live `http` handlers (static YAML origin, `{arg}` path/query placeholders encoded with `percent_encoding::NON_ALPHANUMERIC`, JSON-escaped body templates) unary `grpc` handlers (descriptors from the top-level `grpc` block) and `mcp` handlers (pure-Rust MCP Streamable-HTTP JSON-RPC 2.0 `tools/call` client in [`protocols/mcp_client.rs`](../crates/loadbench-core/src/protocols/mcp_client.rs): shared `initialize` session, `application/json` or `text/event-stream` responses read through `SseFramer` until the matching id, results cut to `<= 64 KiB`), all sent through the same SSRF-pinned `ProtocolConnector` / `EffectivePolicy`; `stdio` handlers are rejected. Runs report `agent_turns` and `agent_task_success_rate` in `RunReport.summary.metrics`. The `llm` feature implies `protocols`. See [YAML Reference §6c](./yaml-reference.md#6c-kind-llm-and-sseprofile---features-llm) and [`examples/llm-chat.yaml`](../examples/llm-chat.yaml).

From those arrival instants the run records **TTFT** (first non-empty content/reasoning delta), **ITL** (gaps between token-bearing deltas), **TPOT** (`(e2e - ttft) / (output_tokens - 1)`, only when `output_tokens > 1`), **e2e**, input/output/cached **tokens/sec**, `finish_reason` counts, `llm_rate_limited` (`429`s), and **tool-call argument validity** against the request's `tools` JSON Schemas ([`metrics/llm.rs`](../crates/loadbench-core/src/metrics/llm.rs), [`protocols/llm/tools.rs`](../crates/loadbench-core/src/protocols/llm/tools.rs)). They populate `RunReport.summary.metrics` (`llm_ttft`, `llm_itl`, `llm_tpot`, `llm_tokens_per_sec`, ...), per-step `<step>:llm_ttft` / `<step>:llm_itl` / `<step>:llm_tpot` histogram series, and the `llm_ttft`, `llm_itl`, `llm_tpot`, `llm_tokens_per_sec`, `llm_tool_call_valid_rate` and `llm_rate_limited` thresholds (see [YAML Reference §6c and §7](./yaml-reference.md#llm-telemetry)). See [YAML Reference §6c](./yaml-reference.md#6c-kind-llm-and-sseprofile---features-llm) and [`examples/llm-chat.yaml`](../examples/llm-chat.yaml).

The timing math is regression-tested by [`tests/integration/llm_integration.rs`](../crates/loadbench-core/tests/integration/llm_integration.rs) (`--features llm`): a scripted `hyper` mock LLM server drives every provider profile on a paused `tokio` clock (TTFT/ITL/TPOT within ±2 ms of the scheduled frame delays) and over live loopback TCP through `run_llm_call` and the full runner (within 25 ms), including streamed `tool_calls`, `usage`, and `429` + `Retry-After` handling (rate-limited, `$0`, retried only when `retry_on` lists `429`).

**Credentials and external providers.** Provider keys set in `sse.headers` (`authorization`, `x-api-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`) are redacted from every report, error record and telemetry error, and are dropped if the provider redirects to another origin ([Security & Safety](./security-and-safety.md#llm-credentials--external-llm-endpoints---features-llm)). Under `loadbench mcp`, LLM requests may only dial loopback servers unless the operator passes `--allow-external-llm` together with an operator `--max-cost-usd`. Ready-to-run loopback examples: [`examples/llm-openai-chat.yaml`](../examples/llm-openai-chat.yaml), [`examples/llm-chat.yaml`](../examples/llm-chat.yaml), [`examples/llm-prompt-dataset.yaml`](../examples/llm-prompt-dataset.yaml), [`examples/llm-agentic-loop.yaml`](../examples/llm-agentic-loop.yaml).

---

## 6. Mixed-Protocol Journeys (`kind: "mixed"`)

One scenario can chain HTTP, HTTP/3, gRPC, WebSocket, and SSE steps, passing extracted values through `{{var}}` (see [`examples/mixed-journey.yaml`](../examples/mixed-journey.yaml)):

- Each step defines exactly one HTTP method, `grpc`, `ws`, or `sse` block. HTTP steps pick a transport with `protocol: http | http3`.
- The top-level `target` must be `http(s)://`; `ws` steps inherit it as `ws(s)://`. Any step may override it with `target`, which is checked against `safety.allow_hosts` and the SSRF policy before the run and again at every dial.
- Only the protocol runtimes the steps use are created. gRPC and WebSocket connections are pooled per `(slot, target)` and each gRPC/WS/SSE target has its own TLS session store, so nothing is shared across targets.
- `setup`, `teardown`, and `auth.step` stay plain HTTP against the top-level `target`.
- In cluster runs, a worker's `--connections` share is split evenly across distinct gRPC/WS targets (at least one each), and workers older than v0.5 are refused for specs that use v0.5 fields.
- Label cardinality is budgeted per step. Cluster feature parity, `ProtoBundle` forwarding, and `--connections` sharding apply to whichever protocols are present.

---

## 7. Sandboxed `rhai` Scripting (`--features scripting`)

Implemented in [`crates/loadbench-scripting/src/rhai_hook.rs`](../crates/loadbench-scripting/src/rhai_hook.rs) using pure-Rust `rhai` (`default-features = false`, `features = ["sync", "std", "internals"]`):

- **Declarative YAML (`hooks:`):** Configure `hooks:` at top level and/or per step (step overrides spec) using inline string shorthand, `{ script: "..." }`, or `{ path: "./script.rhai" }`, with optional `max_operations` (`1..=10_000`, also bounded by `OperatorPolicy.max_hook_operations`; see [`examples/telemetry-and-hooks.yaml`](../examples/telemetry-and-hooks.yaml)). `loadbench validate` compiles hooks and verifies static `jump_to` target step names via `validate_spec_rhai_hooks`.
- **Deterministic Thread-Local Engine:** One pre-configured `rhai::Engine` per runtime thread with compiled AST hooks.
- **Strict Sandbox:**
  - **Zero filesystem access** (`std::fs` / file modules disabled).
  - **Zero network access** and zero `eval` module.
  - **Execution & structural limits (`RhaiHookConfig` defaults):** `set_max_operations` (`10_000` ops default, clamped `1..=10_000` with `OperatorPolicy.max_hook_operations`) terminates runaway infinite loops immediately without starving Tokio worker threads, alongside `max_call_levels: 16`, `max_expr_depth: 32`, `max_function_expr_depth: 32`, `max_string_size: 65_536` (`64 KiB`), `max_array_size: 1024`, and `max_map_size: 1024` (with `print`/`debug` silenced). `MAX_STEP_JUMPS_PER_ITERATION = 64` guards against infinite `jump_to` loops.
- **Built-In Request/Response Helpers:**
  - `before_request`: Read/mutate `method`, `path`, `headers` (case-insensitive `header`/`set_header`/`remove_header`), `body`, and `vars`, and compute pure-Rust `ring` digests/timestamps (`hmac_sha256_hex`, `hmac_sha256_base64`, `sha256_hex`, `base64_encode`, `unix_timestamp_ms`).
  - `after_response`: Inspect `status`/`body`/`headers` (case-insensitive `header`)/`vars` and return dynamic `BranchAction` decisions via `skip()`, `jump_to(step)`, `abort(reason)`, or string/map directives.
- **MCP Mode Safety:** `rhai` hooks are **disabled by default** when running via `loadbench mcp` (`ScenarioRunner::with_allow_scripting(false)`) unless explicitly enabled with `--allow-rhai` (which lifts the `RHAI_FORBIDDEN_KEYS` check and jails `hooks.before_request.path` / `hooks.after_response.path` via context-scoped `WorkspaceJail` inside `--workspace-root`).

---

## 8. Sandboxed WASM Hooks (`--features wasm-hooks`, `v0.9.0`)

`before_request` / `after_response` hooks can also be WebAssembly modules, executed by the pure-Rust [`wasmi`](https://crates.io/crates/wasmi) interpreter ([`crates/loadbench-scripting/src/wasm_hook/`](../crates/loadbench-scripting/src/wasm_hook/); [ADR-0015](./adr/0015-m9-enterprise-auth-sharded-feeders-and-wasm-hooks.md)). There is no JIT and no `PROT_EXEC` mapping. The `wasm-hooks` feature is **not** part of the default build and is enabled via `--features wasm-hooks`, `--all-features`, or the full release binary; a spec that uses WASM hooks without it fails fast (exit `3`), the same way `scripting` does.

**YAML.** Each hook value is *either* Rhai (`script` / `path` / string shorthand) *or* WASM (`wasm_path` / `wasm_inline`); a hybrid inside one value is rejected, as is more than one source.

```yaml
hooks:
  max_operations: 5000          # fuel per invocation, 1:1 with max_hook_operations
  before_request:
    wasm_path: "./hooks/sign.wasm"        # <= 4 MiB file
  after_response:
    wasm_inline: "AGFzbQEAAAAB..."        # base64 .wasm, <= 1 MiB decoded
```

See [`examples/wasm-hook.yaml`](../examples/wasm-hook.yaml) and its source [`examples/hooks/add-header.wat`](../examples/hooks/add-header.wat). `loadbench validate` compiles every module (`validate_spec_wasm_hooks`).

**Guest exports (ABI v1).** `before_request: () -> i32` and/or `after_response: () -> i32`. Return `0` = continue (the last `branch_*` directive, if any, is applied); any other value fails the invocation. A module must not declare a `start` function; if it imports any pointer-taking host function it must export its linear memory as `memory`.

**Host imports** (import module `"loadbench"`; strings are `(ptr, len)` UTF-8 ranges in guest memory; getters write to `(out_ptr, out_cap)` and return the full length, writing nothing and returning the needed length when `out_cap` is too small):

| import | signature | hooks |
| :--- | :--- | :--- |
| `req_get_header` | `(name_ptr, name_len, out_ptr, out_cap) -> i32` | `before_request` |
| `req_set_header` | `(name_ptr, name_len, val_ptr, val_len) -> i32` (0 = ok) | `before_request` |
| `remove_header` | `(name_ptr, name_len) -> i32` (0 = removed, -1 = absent) | `before_request` |
| `req_set_body` | `(ptr, len) -> i32` (0 = ok) | `before_request` |
| `resp_status` | `() -> i32` | `after_response` |
| `resp_get_header` | `(name_ptr, name_len, out_ptr, out_cap) -> i32` | `after_response` |
| `get_var` | `(name_ptr, name_len, out_ptr, out_cap) -> i32` | both |
| `set_var` | `(name_ptr, name_len, val_ptr, val_len) -> i32` (0 = ok) | both |
| `hmac_sha256_hex` / `hmac_sha256_base64` | `(key_ptr, key_len, msg_ptr, msg_len, out_ptr, out_cap) -> i32` | both |
| `sha256_hex` | `(msg_ptr, msg_len, out_ptr, out_cap) -> i32` | both |
| `base64_encode` | `(in_ptr, in_len, out_ptr, out_cap) -> i32` | both |
| `unix_timestamp_ms` | `() -> i64` | both |
| `branch_skip` | `() -> i32` (0 = ok) | both |
| `branch_jump` | `(name_ptr, name_len) -> i32` (0 = ok) | both |
| `branch_abort` | `(reason_ptr, reason_len) -> i32` (0 = ok) | both |

Negative return codes: `-1` not found, `-2` invalid UTF-8 / invalid header name or value (CR, LF and NUL are rejected) / negative length / out-of-bounds pointer, `-3` value larger than 64 KiB, `-4` not available in this hook kind, `-5` more than 64 `branch_*` calls (the invocation then fails). Header lookups are ASCII case-insensitive and `req_set_header` replaces an existing header.

**Limits.** Fuel per invocation = `max_operations` (host calls also charge `1 + ceil(input_bytes / 64)` plus `ceil(output_bytes / 64)`); linear memory <= 16 MiB; tables <= 1024 elements; call depth 32; module <= 4 MiB (inline <= 1 MiB). Only `loadbench` imports are allowed (no WASI, filesystem, network, env, clock or random). Every invocation gets a fresh instance, so no state leaks between calls. Exhausting fuel or memory, or trapping, fails the hook call with an error that never contains module bytes.

**Uniform size caps.** Local (`loadbench validate` / `loadbench run`), MCP (`--allow-wasm`), and cluster (`StreamWasmBundle`) runs all enforce the same `4 MiB` (`4 * 1024 * 1024` bytes) cap on `wasm_path` modules and `1 MiB` (`1024 * 1024` bytes) decoded cap on `wasm_inline` base64 modules. Modules larger than `4 MiB` are rejected at pre-flight (`validate_spec_wasm_hooks` / `McpSandbox::validate_spec_yaml`) with exit `3`.

**MCP.** `loadbench mcp` rejects specs with WASM hooks unless `--allow-wasm` is set (default off). `--allow-wasm` does not enable Rhai (`--allow-rhai` is separate), and hybrid values are rejected. With it, `wasm_path` is read strictly through the `WorkspaceJail` (no raw `std::fs`, symlink escapes rejected, `<= 4 MiB`) and each module (path or inline) is structurally inspected before the run: no `start` function, only `loadbench` imports, memory / table limits.

**Cluster.** The coordinator validates every WASM hook up front (`validate_spec_wasm_hooks`, exit `3` on invalid or oversized modules) and ships module bytes to workers by content hash through the `StreamWasmBundle` RPC (SHA-256 verified, `<= 4 MiB` per module streamed in `256 KiB` chunks; `wasm_inline <= 1 MiB` decoded), so workers need no local `.wasm` files and a worker refuses a bundle whose hash does not match. Workers that were built without `wasm-hooks` are refused for specs using WASM hooks (`CompiledFeatures.wasm_hooks`).

**Operator asset boundary.** In operator-managed runs ([ADR-0022](./adr/0022-strict-operator-asset-boundary.md)), `.proto`, Rhai hook, and `.wasm` files must be declared in `LoadTest.spec.assetRefs` as ConfigMap-backed keys projected read-only under `/etc/loadbench/assets/<ref>/` on the coordinator (referenced by logical relative paths like `data/protos/echo.proto`); workers mount no scenario assets and receive inlined scripts or verified bundles. Inline hooks/modules and gRPC reflection remain file-free; see [YAML Reference §4c](./yaml-reference.md#4c-spec-controlled-file-paths-in-operator-mode).

> See [`examples/`](../examples/) and [`crates/loadbench-core/tests/integration/`](../crates/loadbench-core/tests/integration/) (`grpc_integration.rs`, `protocols_integration.rs`, `h3_integration.rs`) for complete example specs and end-to-end Rust tests of each protocol.
