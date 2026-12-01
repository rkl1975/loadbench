# ADR-0012: Add Feature-Gated AI / LLM Streaming Telemetry, Agentic Multi-Turn Loops, and Cost Guardrails (`v0.6.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0001`, `ADR-0003` (`TransportPool`), `ADR-0004` (`OperatorPolicy` / `Redactor`), `ADR-0005` (`McpSandbox`), `ADR-0008` (`SseFramer`), `ADR-0010` (`SpecKind` / `CompiledFeatures`)
- **Related Issues / PRs:** Milestone `#6` (M6 / `v0.6.0`), Epics `#111`, `#115`, `#119`
- **Affected Subsystems:** `loadbench-core` (`config/{mod,env,types}.rs`, `engine`, `protocols/sse.rs`, `feeders`, `safety/{policy,taint}.rs`, `metrics`), `loadbench-cli` (`Cargo.toml`, `commands/{run,mcp}.rs`), `loadbench-mcp` (`Cargo.toml`, `sandbox.rs`), `loadbench-cluster` (`Cargo.toml`, `proto/cluster.proto`), `loadbench-report`, `schemas/loadbench-spec.v1.json`, `.github/workflows/ci.yml`, `justfile`

---

## 1. Context and Problem Statement

Standard HTTP/SSE load metrics (`status`, `e2e` latency, generic `:ttfe`) do not capture the user-perceived performance or unit economics of LLM inference endpoints and agentic workflows:
1. Inference benchmarks require **TTFT** (Time to First Token), **ITL** (Inter-Token Latency), **TPOT** (Time Per Output Token), **tokens/sec** (input, output, cached, reasoning), and **`finish_reason`** distributions.
2. Agentic workloads run multi-turn conversations where an LLM emits `tool_calls`, the client executes tools (mock or live HTTP/gRPC/MCP), appends `tool` results to `messages[]`, and loops until `finish_reason == "stop"` or `max_turns`.
3. Unbounded LLM benchmarking—especially when triggered by an AI coding agent via `loadbench mcp`—risks runaway API spend and credential leakage (`x-api-key`, `anthropic-api-key`, `x-goog-api-key`).

`loadbench` already has a zero-copy `SseFramer` (`protocols/sse.rs`) recording `poll_frame()` arrival `Instant`s. M6 must build LLM telemetry and agentic loops directly on `SseFramer` under a new `llm` Cargo feature with zero C/C++ dependencies (explicitly avoiding `onig_sys` in tokenizers).

## 2. Decision Drivers

- **Driver 1 (FinOps / Cost Guardrail):** Pre-flight and live token-cost estimation (`--max-cost-usd` / `safety.max_estimated_cost_usd` intersected via `min` across `OperatorPolicy`, `OperatorCliOverrides`, `SafetyConfig`, and `EffectivePolicy`, exiting `2` on trip) must pause or abort runs before cumulative spend exceeds budget. Spec `pricing` overrides must not lower rates below built-in/operator floors when `OperatorPolicy` or `McpSandbox` enforces a cost cap, and `McpSandboxConfig::allow_external_llm` must default to `false` across any spec using `SpecKind::Llm`, `sse.profile`, or `agentic_loop` targeting non-loopback hosts (`!canonicalize_ip(ip).is_loopback()`).
- **Driver 2 (Security / Credential & SSRF Isolation):** `Redactor` (`safety/taint.rs`, which already scrubs `x-api-key`) must add `anthropic-api-key`, `x-goog-api-key`, and `openai-organization`; all LLM endpoints (cloud APIs and local vLLM/Ollama) must pass `EffectivePolicy` (`SsrfPolicy` + `allow_hosts`/`allow_loopback`). Live `agentic_loop` `tool_handlers` must forbid `stdio` process spawning, lock URL origin/path templates statically in YAML (validated via `EffectivePolicy` SSRF), and strictly URL-encode / JSON-escape untrusted LLM `tool_calls` scalar arguments.
- **Driver 3 (Measurement Accuracy & Zero-C-Lib Portability):** TTFT, ITL, and TPOT (`(e2e - ttft) / (output_tokens - 1)` guarded on `output_tokens > 1`) must be timestamped at exact `SseFramer::poll_frame()` arrival `Instant` without JSON-buffer jitter, `commands/run.rs` must populate `RunReport.summary.metrics`, and token estimation must use server-reported `usage` + deterministic `char/4` fallback (zero `tiktoken-rs`/`bpe-openai` crates or `onig_sys` in `deny.toml`).

## 3. Considered Options

1. **Option 1 (Chosen):** Add feature-gated `llm` Cargo feature (`depends on protocols`, forwarded across `loadbench-{cli,mcp,cluster}/Cargo.toml`, `CompiledFeatures.llm` in `cluster.proto`, `config/{mod,env}.rs`, `schemas/loadbench-spec.v1.json`, `ci.yml`, and `justfile`) providing `SpecKind::Llm` / `sse.profile` (`openai_chat | openai_responses | anthropic_messages | gemini_sse | custom_sse`) over `SseFramer`, per-VU bounded `ConversationState` for `agentic_loop` tool-call execution (with a pure-Rust Streamable-HTTP JSON-RPC 2.0 `tools/call` MCP client over `TransportPool` + `SsrfPolicy`), YAML-overridable pricing (subject to operator floor) + live `--max-cost-usd` circuit breaker, and server-reported `usage` + deterministic `char/4` fallback.
2. **Option 2:** Shell out to Python (`litellm` / `tiktoken`) or embed `tiktoken-rs` with default `onig_sys` C bindings.
3. **Option 3:** Treat LLM endpoints as generic `kind: "sse"` without token/cost decoding or multi-turn `ConversationState`.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Feature-Gated `llm` Module on `SseFramer` with `ConversationState` and Live Cost Guardrails**, because it delivers sub-millisecond socket-accurate TTFT/ITL/TPOT, supports multi-turn tool-calling benchmarks, enforces strict spend and credential guardrails, and keeps slim default builds untouched.

### Consequences

- **Positive:**
  - Reuses `SseFramer` (`Accept-Encoding: identity`, zero-copy `poll_frame()` `Instant`) for accurate TTFT/ITL/TPOT and `llm_*` SLO threshold gates.
  - Native `agentic_loop` mode tracks per-turn and end-to-end `agent_turns` and `agent_task_success_rate` with bounded `max_context_tokens` / `max_turns` heap usage per `VuSlot`.
  - Pre-flight and live cost accumulator prevents accidental runaway bills against paid inference APIs.
- **Negative / Trade-offs:**
  - Provider SSE payload formats evolve; `custom_sse` JSONPath fallback is required alongside built-in `openai_*`, `anthropic_messages`, and `gemini_sse` decoders.
  - When inference servers omit `usage` chunks and offline BPE is disabled, token counts fall back to chunk count / `char/4` estimation.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `SENSITIVE_HEADERS` in `safety/taint.rs` (which already includes `x-api-key`) adds `anthropic-api-key`, `x-goog-api-key`, and `openai-organization`. LLM targets pass `EffectivePolicy` (`allow_hosts` / `allow_loopback` for local vLLM/Ollama). `McpSandboxConfig::allow_external_llm` defaults to `false` (configured via `commands/mcp.rs` `--allow-external-llm`) and enforces a mandatory `max_estimated_cost_usd` cap (with spec `pricing` floor enforcement) across `SpecKind::Llm`, `sse.profile`, and non-loopback `agentic_loop` specs. Live `tool_handlers` forbid `stdio` spawning and lock URL origin/path templates in YAML.
  - **Monthly Cloud / AI Cost Impact:** `$0` infrastructure cost; live `--max-cost-usd` / `OperatorPolicy.max_estimated_cost_usd` circuit breaker (exit `2`) actively caps external LLM API spend during load tests and CI runs.

## 5. Pros and Cons of the Options

### Option 1: Feature-Gated `llm` Module on `SseFramer`
- **Good, because** it keeps `deny.toml` clean (zero `onig_sys` / C libs), preserves slim binary budgets when `llm` is disabled, and shares `EffectivePolicy`, `Redactor`, and `HistogramAggregator`.
- **Bad, because** built-in provider chunk decoders must be maintained as OpenAI/Anthropic/Gemini SSE schemas evolve.

### Option 2: Python Subprocess or `onig_sys`-Backed Tokenizer
- **Good, because** `tiktoken` is standard.
- **Bad, because** `onig_sys` is banned in `deny.toml` and breaks static `musl` cross-compilation, while Python subprocesses destroy single-binary portability and add millisecond IPC jitter to TTFT/ITL.

### Option 3: Generic `kind: "sse"` Only
- **Good, because** zero new code is needed.
- **Bad, because** users cannot gate CI on TTFT/TPOT/tok/s, benchmark multi-turn tool-call loops, or enforce token-cost caps.

## 6. Verification & Rollback Plan

- **Verification:**
  - Deterministic local mock SSE/LLM `hyper` test server emitting synthetic token deltas, `tool_calls`, `usage`, and `429 Retry-After` backpressure; verify TTFT/ITL/TPOT accuracy within ±2 ms, `agentic_loop` convergence, `Redactor` scrubbing of LLM API keys, `McpSandbox` `allow_external_llm: false` rejection, and `--max-cost-usd` circuit breaking.
  - `cargo deny check` confirming `onig_sys` and all C/C++ crates remain absent from `Cargo.lock`.
- **Rollback / Migration:**
  - Isolated behind the optional `llm` Cargo feature; disabling `llm` removes all LLM code paths with zero impact on `v0.1`–`v0.5` features.
