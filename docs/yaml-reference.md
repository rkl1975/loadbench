# YAML v1 Configuration Reference

`loadbench` parses scenario files with a **single-pass YAML 1.2** parser (`saphyr`, rejecting YAML 1.1 `yes`/`no`/`0777` traps, duplicate keys, alias bombs, and excessive nesting) and validates every document against [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json) before resolving `${ENV}` placeholders or connecting to any network host.

---

## Top-Level Structure

```yaml
version: "1"                          # Required: must be "1"
kind: "http"                          # Required: "http" | "grpc" | "ws" | "sse" | "http3" | "mixed" | "replay" | "llm"
target: "https://staging.example.com" # Required: base URL or ${ENV_VAR} (ws:// or wss:// for kind: ws; https:// for kind: http3)

timeouts: ...                         # Optional connect/tls/request/graceful_stop durations
safety: ...                           # Optional SSRF, max_rps, max_in_flight, abort_on
auth: ...                             # Optional periodic HTTP token refresh step
setup: ...                            # Optional sequential HTTP pre-traffic steps
teardown: ...                         # Optional best-effort HTTP post-traffic steps
grpc: ...                             # Required for kind: grpc, or mixed with grpc steps (proto_files / descriptor_set / reflection)
telemetry: ...                        # Optional prometheus_remote_write, otlp, metrics_server
hooks: ...                            # Optional spec-wide Rhai before_request / after_response hooks
feeders: ...                          # Optional CSV/JSONL data sources
phases: ...                           # Required (minItems: 1) for all kinds except kind: "replay" (forbidden on replay)
scenarios: ...                        # Required (minItems: 1) for all kinds except kind: "replay" (forbidden on replay)
replay: ...                           # Required for kind: "replay" (forbidden on all other kinds; see §6b)
thresholds: ...                       # Optional SLO & baseline regression expressions
```

*(Schema enforces `additionalProperties: false` across all objects — unknown fields fail `loadbench validate` with exact `line:col` spans. Using `grpc`/`ws`/`sse` requires `--features protocols`, `http3` requires `--features http3`, `telemetry` requires `--features telemetry`, and `hooks` requires `--features scripting`, and `kind: llm` / `sse.profile` require `--features llm`; disabled features fail fast with exit `3`.)*

---

## 1. Environment Variables & Template Functions

### `${ENV_VAR}` Resolution & Coercion

- Placeholders must match `[A-Z_][A-Z0-9_]*` (`^\$\{[A-Z_][A-Z0-9_]*\}$` for schema-typed whole-scalar `${ENV}` fields such as durations, ints, numbers, and booleans—including `telemetry.*.timeout`/`interval`, `ws.ping_interval`/`send_interval`, `hooks.max_operations`, `grpc.calls_per_connection`/`max_messages`/`send_interval`, `ws.frames`/`max_events`, `sse.max_events`, `checks[].grpc_status`/`min_events`/`max_events`/`min_messages`/`max_messages`/`graphql_no_errors`, `grpc.reflection`, and `sse.collect_events`—and `${VAR}` inside strings such as `target`, `feeders.*.path`, `grpc.proto_files`/`include_paths`/`descriptor_set`, `hooks.*.path`, `telemetry.*.endpoint`/`bind`/`auth_token`, step paths `get`/`post`/`put`/`patch`/`delete`/`head`/`ws.path`/`sse.path`, `headers`/`metadata`, `body`, `json`, and `thresholds`; invalid/lowercase `${var}` is left literal).
- **Pre-resolution schema check:** `"rate": "${RATE}"` passes schema validation even when `RATE` is unset if `--allow-unresolved-env` is passed to `loadbench validate` (feature-gate checks still run via `check_value_features`).
- **Scalar type coercion:** When `rate: "${RATE}"` resolves at load time, `loadbench` parses `"50"` as integer `50` (not string `"50"`) and validates the resolved value. Error messages **never echo resolved secret values**.

### Built-In Ephemeral Generators & Feeder References

Load-time environment variables use `${ENV_VAR}`, while **runtime** templates inside HTTP step paths (`get`, `post`, `put`, `patch`, `delete`, `head`), `ws.path`/`send_text`/`send_binary_base64`, `sse.path`/`body`/`json`, `grpc.metadata`/`json`/`messages`, `ws.connection_init`/`graphql`, `sse.graphql`, `headers`, `json`, and `body` use `{{...}}` syntax:

| Expression | Output | Notes |
| :--- | :--- | :--- |
| `{{uuid()}}` | Version 4 UUID | Generated per step execution |
| `{{int(min, max)}}` | Uniform random integer in `[min, max]` inclusive | Signed 64-bit bounds (`min <= max`) |
| `{{timestamp()}}` | Current Unix epoch seconds | UTC |
| `{{email()}}` | Random email address | `SafeEmail` via `fake` crate |
| `{{choice(["a", "b"])}}` | Uniform random item from list | Supports single/double-quoted or unquoted items |
| `{{extract_name}}` | Extracted variable from previous step, `setup`, or `auth` | Scoped per iteration or global `ArcSwap` (`setup`/`auth`) |
| `{{feeder_name.column}}` | Column value from a named feeder row | Auto-tainted if column is listed in `sensitive_columns` |

---

## 2. `timeouts` and `safety`

```yaml
timeouts:
  connect: "5s"
  tls: "5s"
  request: "15s"
  graceful_stop: "10s"    # Bounds teardown & in-flight drain on completion, abort_on, or 1st SIGINT

safety:
  allow_hosts:
    - "staging.example.com"
  max_rps: 200
  max_in_flight: 100
  abort_on:
    error_rate: 0.15      # Fraction 0.0..=1.0
    window: "10s"         # Sliding evaluation window
    min_samples: 20       # Will NOT trip before at least 20 requests complete in window
```

> **Security note:** `safety` in the YAML can only **narrow** CLI flags and `--policy` rules; a spec cannot widen `allow_hosts`, `max_rps`, `max_in_flight`, or enable loopback/private/metadata CIDRs. See [Security & Safety](./security-and-safety.md).

---

## 3. Lifecycle: `auth`, `setup`, and `teardown`

```yaml
auth:
  refresh_interval: "10m"   # Background refresh loop updates global ArcSwap variables
  step:
    name: "oauth_token"
    post: "/oauth/token"
    json:
      client_id: "${CLIENT_ID}"
      client_secret: "${CLIENT_SECRET}"
    extract:
      auth_token:
        path: "$.access_token"
        secret: true        # Registers extracted token with Redactor!

setup:
  - name: "verify_ready"
    get: "/health"
    checks:
      - status: 200

teardown:
  - name: "revoke_session"
    delete: "/sessions/current"
```

- `setup` executes sequentially before traffic phases begin.
- `teardown` runs best-effort bounded by `timeouts.graceful_stop` on normal completion, threshold failure, `abort_on` trip, or **first `SIGINT`**. A **second `SIGINT`** forces immediate hard-stop.
- `setup` and `auth` extractions register secrets globally in [`Redactor`](../crates/loadbench-core/src/safety/taint.rs) (`add_global_secret`), whereas per-iteration `scenarios` step extracts and `feeders.*.sensitive_columns` register secrets via `EphemeralTaintGuard`, whenever `secret: true` or the variable name matches `token|jwt|secret|password|key|cookie` (minimum length `6` characters). Resolved `${ENV_VAR}` secrets and literal values (`>= 6` chars) in `telemetry.*.headers` (including `x-otlp-key` and `Authorization`) and `telemetry.metrics_server.auth_token` are also registered in `Redactor`.
- `setup`, `teardown`, and `auth.step` remain standard HTTP steps even when `kind` is `grpc`, `ws`, `sse`, `http3`, or `mixed`.

---

## 4. `feeders`

`feeders` maps arbitrary feeder names to CSV or JSONL files (or remote `object_store` URIs when compiled with `object-store`):

```yaml
feeders:
  users:
    path: "./examples/users.csv"
    mode: "unique"            # shared | unique | per_vu | random | zipf
    on_exhausted: "wrap"      # stop | error | wrap
    sensitive_columns:
      - "api_key"
```

| Field | Options / Default | Behavior |
| :--- | :--- | :--- |
| `path` | *(required)* | Local `.csv`/`.jsonl`/`.ndjson` path or remote HTTP/object-store URI |
| `mode` | `shared` *(default)* | Round-robin single cursor across all VUs |
| | `unique` | Guarantees each row is delivered at most once across VUs (or leased batches in cluster mode) |
| | `per_vu` | Partitions rows deterministically per VU slot (`global_vu_offset` in cluster mode) |
| | `random` / `zipf` | Non-sequential indexed access (supports `.idx` byte-offset sidecars via `loadbench index`) |
| `on_exhausted` | `stop` *(default)*, `wrap`, `error` | Cleanly stop phase early (`stop`), wrap to row 0 (`wrap`), or fail the run with exit code `1` (`error`) |
| `sensitive_columns` | `[]` *(default)* | List of column names whose values are scrubbed from logs, error rings, HTML/JSON reports, and traces |

---

## 5. `phases` (Open-Loop & Closed-Loop Executors)

Each phase requires `name`, `executor`, and `duration` (`^[0-9]+(ms|s|m|h)$` or `${ENV}`).

| Executor | Model | Required / Relevant Parameters |
| :--- | :--- | :--- |
| `constant-arrival-rate` | **Open-loop** | `rate` (iter/sec), `duration`, optional `max_in_flight` (defaults to `max(rate, 64)`) |
| `ramping-arrival-rate` | **Open-loop** | `start_rate`, `end_rate`, `duration`, optional `max_in_flight` (defaults to `max(max(start_rate, end_rate), 64)`) |
| `constant-vus` | **Closed-loop** | `vus`, `duration` |
| `ramping-vus` | **Closed-loop** | `start_vus` (supports `0`), `end_vus`, `duration` |

Optional per-phase flag:
- `record_metrics: true` *(default)* — set `record_metrics: false` for warmup phases; dispatch-time phase stamping excludes warmup requests from steady-state histograms even if in-flight warmup responses finish late.

---

## 6. `scenarios`, `steps`, `extract`, `checks`, and `think_time`

```yaml
scenarios:
  - name: "checkout_flow"
    weight: 80
    on_extract_failure: "abort_iteration" # abort_iteration | continue
    retry_on:
      statuses: [429, 502, 503, 504]
      max_retries: 2
      backoff: "exponential"              # exponential | fixed
    steps:
      - name: "create_cart"
        post: "/api/v1/carts"
        headers:
          Authorization: "Bearer {{auth_token}}"
        json:
          sku: "SKU-42"
        extract:
          cart_id: "$.cart.id"            # Shorthand string JSONPath
          secret_token:
            path: "$.token"               # Object form supports secret: true
            secret: true
        think_time: "uniform(100ms, 500ms)"
        checks:
          - status: 201
          - jsonpath: "$.cart.id"
            min_len: 1
            min_matches: 1
      - name: "get_cart"
        get: "/api/v1/carts/{{cart_id}}"
        checks:
          - status: 200
```

- **Scenario defaults:** `weight` defaults to `1` (if omitted; all-`0` weights fall back to equal selection); `on_extract_failure` defaults to `"abort_iteration"`.
- **Step payload by `kind`:**
  - `kind: "http"` or `kind: "http3"`: Exactly one of `get`, `post`, `put`, `patch`, `delete`, `head` giving the path or URL (plus optional `headers`, `json`, `body`).
  - `kind: "grpc"`: Requires step `grpc: { method, metadata, json, calls_per_connection, mode, messages, stream_feeder, send_interval, max_messages }` (and top-level `grpc: { proto_files, include_paths, descriptor_set, reflection }`; see [`examples/grpc-echo.yaml`](../examples/grpc-echo.yaml)).
  - `kind: "ws"`: Requires step `ws: { path, headers, send_text | send_binary_base64, frames, ping_interval, send_interval, subprotocol, connection_init, graphql, max_events }` (set `subprotocol: "graphql-transport-ws"` with `graphql: { query, variables, operation_name }`; raw-frame fields are disallowed in GraphQL mode; see [`examples/ws-chat.yaml`](../examples/ws-chat.yaml)).
  - `kind: "sse"`: Requires step `sse: { method, path, headers, json | body, max_events, collect_events, preset, graphql }` (`json`/`body` allowed with `method: "POST"` only; `preset: "graphql-sse"` requires `method: "POST"`, `collect_events: true`, and `graphql`; see [`examples/sse-events.yaml`](../examples/sse-events.yaml) and [`examples/graphql-sse.yaml`](../examples/graphql-sse.yaml)).
  - Optional per-step `hooks: { before_request, after_response, max_operations }` overrides spec-wide `hooks` (see [Protocols & Scripting](./protocols-and-scripting.md)).
- **`think_time` formats:** `"250ms"`, `"uniform(100ms, 500ms)"`, `"normal(200ms, 40ms)"`, `"exponential(300ms)"` (or alias `"exp(300ms)"`). Think time is excluded from service-time metrics (`http_req_service_duration`).
- **`kind: "mixed"`:** Each step defines exactly one HTTP method, `grpc`, `ws`, or `sse` block, plus optional `target` (base URL override) and, on HTTP steps, `protocol: "http" | "http3"`. See [`examples/mixed-journey.yaml`](../examples/mixed-journey.yaml).
- **Extract:** A JSONPath string, or exactly one of `{ path }`, `{ header }` (HTTP/WS/SSE response header), or `{ grpc_metadata }` (gRPC metadata or trailer), each with optional `secret`. Header and metadata values are tainted automatically when the variable name or the source key looks sensitive. There is no `regex` extractor.
- **Checks:** Supports `status` (`100..=599`, for `http`, `http3`, `sse`), `grpc_status` (`0..=16`, for `grpc`), `min_events` / `max_events` (`min_events <= max_events`, for `sse` and `ws` subscriptions), `min_messages` / `max_messages` (streaming `grpc`), `graphql_no_errors` (`true` fails on GraphQL `errors`, invalid on `grpc`; `false` is a no-op), and RFC 9535 `jsonpath`, `min_len`, `max_len`, `min_matches`, `max_matches` (note `check.status` does not accept `${ENV}` in the v1 schema; `grpc_status`, `min_events`, `max_events`, `min_messages`, `max_messages`, and `graphql_no_errors` do).
- **Retries (`retry_on`):** `max_retries` defaults to `0`, `backoff` defaults to `"exponential"`. Base backoff is `100ms` and `DEFAULT_MAX_BACKOFF` is `2s`: `exponential` uses full jitter capped at `2s`, `fixed` sleeps `100ms` without jitter, and integer-second `Retry-After` headers are capped at `2s`. Only matching HTTP `statuses` are retried (transport errors are not retried). Attempts count in `http_reqs_total` & `retries_total`; `http_req_failed` and `abort_on` only evaluate the final attempt.

---

## 6a. Top-Level `grpc`, `telemetry`, and `hooks`

```yaml
grpc:
  proto_files: ["./examples/proto/echo.proto"]
  include_paths: ["./examples/proto"]
  # descriptor_set: "./service.binpb"   # Optional pre-compiled FileDescriptorSet
  reflection: false                       # Or true for tonic-reflection v1/v1alpha

telemetry:
  region: "us-east-1"                     # Default: "local"
  metrics_server:
    bind: "127.0.0.1:9090"                # Non-loopback requires --allow-non-loopback-metrics
    auth_token: "${METRICS_SCRAPE_TOKEN}" # Optional Bearer auth (constant-time via ring)
  prometheus_remote_write:
    endpoint: "https://prom.staging.example.com/api/v1/write"
    headers: { Authorization: "Bearer ${PROM_WRITE_TOKEN}" }
    timeout: "10s"
    interval: "10s"
  otlp:
    endpoint: "https://otel.staging.example.com/v1/metrics"
    headers: { x-otlp-key: "${OTLP_API_KEY}" }
    timeout: "10s"
    interval: "10s"

hooks:
  max_operations: 5000                    # 1..=10_000 (also capped by OperatorPolicy.max_hook_operations)
  before_request:
    path: "./examples/hooks/sign-request.rhai"  # String shorthand, { script: ... }, or { path: ... }
  after_response: |
    fn after_response(resp) {
      if resp.status == 429 { return resp.skip(); }
    }
```

> **Telemetry SSRF Note:** Collector URLs (`prometheus_remote_write.endpoint`, `otlp.endpoint`) are validated against `operator_policy.cidrs` and `operator_policy.allow_hosts` (`--policy` / CLI flags), **not** `spec.safety.allow_hosts`. See [`examples/telemetry-and-hooks.yaml`](../examples/telemetry-and-hooks.yaml) and [Security & Safety](./security-and-safety.md).

---

## 6b. `kind: replay`

A `kind: "replay"` spec drives [`loadbench replay --spec`](./cli-reference.md#loadbench-replay) (or the MCP `replay` tool) instead of the scenario engine. It has a `replay:` block and **no** `phases` or `scenarios`. The schema forbids both for this kind, and the `replay:` block is rejected on every other kind. `target`, `safety`, and `timeouts` work as usual. Replay is local-only in M7: `loadbench run` and `loadbench coordinator --spec` reject it with exit `3`.

```yaml
version: "1"
kind: "replay"
target: "https://staging.example.com"   # recorded URLs are rebased onto this base
safety:
  allow_hosts: ["staging.example.com"]
  max_rps: 200
replay:
  source: "./traces/prod-sample.har"    # required; jailed to --workspace-root under MCP
  format: "auto"                        # auto | har | ndjson | otlp
  speed: 2.0                            # 0.001–1000; 2.0 replays twice as fast
  allow_mutations: false                # only GET/HEAD/OPTIONS are sent unless true
  preserve_auth: false                  # strip auth headers / sensitive query params unless true (rejected under MCP)
  replay_recorded_hosts: false          # send to recorded hosts instead of target (needs allow_hosts; rejected under MCP)
```

See [`examples/replay.yaml`](../examples/replay.yaml).

---

## 6c. `kind: llm` and `sse.profile` (`--features llm`)

LLM streaming endpoints are benchmarked with ordinary `sse:` steps plus a provider wire format, `sse.profile`. Two entry points share one execution path:

- **`kind: "llm"`**: every step must be an `sse:` block. `profile` defaults to `openai_chat`, `method` defaults to `POST`, and `sse.preset` is rejected.
- **`sse.profile` on any SSE step**, including SSE steps inside `kind: "mixed"` (and `kind: "sse"`). Steps without `profile` stay plain SSE.

| `profile` | Wire format |
|---|---|
| `openai_chat` | OpenAI-compatible `chat/completions` chunks (also vLLM, Ollama, Azure OpenAI, most gateways); `reasoning_content` / `reasoning` deltas are read as reasoning |
| `openai_responses` | OpenAI `responses` typed events (`response.output_text.delta`, `response.function_call_arguments.delta`, `response.completed`, ...) |
| `anthropic_messages` | Anthropic `messages` events (`message_start`, `content_block_delta` text/thinking/`input_json_delta`, `message_delta`) |
| `gemini_sse` | Gemini `streamGenerateContent?alt=sse` (`candidates[].content.parts[]`, `thought: true` parts, `functionCall`, `usageMetadata`) |
| `custom_sse` | Any JSON `data:` payload, decoded with the JSONPath selectors in `sse.custom` (required for this profile, rejected for every other) |

Each response yields content and reasoning deltas, assembled tool calls, a `finish_reason` normalised to `stop | length | tool_calls | content_filter` (unknown values pass through lower-cased), and `usage` (`prompt_tokens`, `completion_tokens`, `cached_tokens`, `reasoning_tokens`). When the server sends no `usage` (aborted streams, servers without `stream_options.include_usage`), output tokens fall back to a deterministic `ceil(chars / 4)` estimate over the emitted content, reasoning and tool-call text. No tokenizer library is used.

```yaml
version: "1"
kind: "llm"
target: "https://llm.staging.example.com"
phases:
  - { name: "steady", executor: "constant-vus", vus: 2, duration: "30s" }
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          profile: "openai_chat"          # optional under kind: llm
          headers: { authorization: "Bearer ${LLM_API_KEY}" }
          json:
            model: "example-model"
            stream: true
            stream_options: { include_usage: true }
            messages: [{ role: "user", content: "Hello" }]
      - name: "custom"
        sse:
          path: "/generate_stream"
          profile: "custom_sse"
          json: { prompt: "hello" }
          custom:                         # every selector is optional (RFC 9535 JSONPath)
            content: "$.token.text"
            reasoning: "$.thought"
            finish_reason: "$.details.finish_reason"
            prompt_tokens: "$.details.prompt_tokens"
            completion_tokens: "$.details.generated_tokens"
            cached_tokens: "$.details.cached_tokens"
            reasoning_tokens: "$.details.reasoning_tokens"
```

Response events are decoded only for `2xx` responses. A `429` is recorded as rate-limited (with any `Retry-After`, counted in `llm_rate_limited`), its body is not decoded, and it is charged `$0`: it adds no input or output tokens (neither does a request that failed before response headers arrived). LLM steps are **not** retried implicitly: a `429` is retried only when the scenario's `retry_on.statuses` lists `429`, honouring integer-second `Retry-After` capped at `2s` (see §6 `retry_on`); every attempt is a separate LLM call in the telemetry. Cluster workers built without `llm` are refused for these specs. See [`examples/llm-chat.yaml`](../examples/llm-chat.yaml).

#### LLM telemetry

Every LLM step (`kind: llm`, or any step with `sse.profile`) records, from the `poll_frame()` arrival `Instant` of each framed SSE event:

| Metric | Definition |
| :--- | :--- |
| `llm_ttft` | Request start to the first non-empty **content or reasoning** delta (tool-call deltas do not count) |
| `llm_itl` | Gap between consecutive token-bearing deltas (content, reasoning or tool call); deltas framed from one network read give `0` gaps |
| `llm_tpot` | `(e2e - ttft) / (output_tokens - 1)`, recorded only for cleanly completed streams with `output_tokens > 1` (omitted otherwise) |
| `llm_e2e` | Request start to the clean end of the response stream |
| `llm_{input,output,cached}_tokens_per_sec` | Run token totals divided by the LLM activity window (first LLM request start to last LLM response end) |
| `llm_finish_reason:<reason>` | Normalised `finish_reason` counts (`stop`, `length`, `tool_calls`, `content_filter`, ...; at most 16 distinct labels, the rest fold into `other`) |
| `llm_tool_call_valid_rate` | Share of assembled tool calls whose arguments validate against the request's `tools` JSON Schemas |
| `llm_rate_limited` | HTTP `429` responses |

Token counts use server `usage` where reported, else the deterministic `ceil(chars / 4)` estimate (output: emitted content + reasoning + tool-call text; input: the request body; `429`s and pre-header failures count `0`). Latency histograms are recorded only for `2xx` responses in phases that record metrics (not warmup); counters, token totals, `finish_reason`s and tool-call validity count every call.

**Tool-call validation:** the `tools` array of the step's static `json:` (or JSON `body:`) request body is compiled with JSON Schema in any provider shape — OpenAI Chat `function.parameters`, OpenAI Responses `parameters`, Anthropic `input_schema`, Gemini `functionDeclarations[].parameters` / `parametersJsonSchema`. A call is valid when its arguments are complete (not truncated at 64 KiB), parse as JSON (empty means `{}`), and validate against the named tool's schema. Calls to undeclared tools are invalid. Tools declared without a usable schema (or a schema in a provider dialect the validator rejects, such as Gemini's upper-case `OBJECT`) and requests that declare no tools only require a JSON-object argument.

All of these appear in `RunReport.summary.metrics` (see §7 and [`loadbench compare`](./cli-reference.md)), and `loadbench run` prints a one-line `llm:` summary. LLM steps add three per-step series to the label cardinality estimate: `<step>:llm_ttft`, `<step>:llm_itl`, `<step>:llm_tpot` (6 series per step instead of SSE's 3).

---

## 7. Unified Threshold Grammar (`thresholds`)

Grammar: `<metric>{<tag_filter>} <op> <value>` (operators `<`, `<=`, `>`, `>=`, `==`, `!=`).

| Metric | Example | Description |
| :--- | :--- | :--- |
| `http_req_duration` | `http_req_duration{quantile:p95} < 250ms` | Total request duration |
| `http_req_service_duration` | `http_req_service_duration{quantile:p99} < 400ms` | Upstream HTTP service latency excluding client queueing |
| `iteration_co_duration` | `iteration_co_duration{quantile:p95} < 500ms` | Coordinated-omission-corrected multi-step iteration latency |
| `http_req_failed` | `http_req_failed < 0.01` | Failed request ratio (`0.0..=1.0`) |
| `dropped_iterations` | `dropped_iterations == 0` | Scheduled open-loop arrivals dropped because VUs were saturated |
| `policy_throttled_total` | `policy_throttled_total == 0` | Requests shed by `safety.max_rps` / `--policy` |
| `baseline_diff` | `baseline_diff{metric:http_req_duration,quantile:p95} < +15%` | Percentage delta against `--baseline` (`min_samples: 100` by default) |
| `llm_ttft` | `llm_ttft{quantile:p95} < 500ms` | LLM time to first token (`--features llm`, §6c) |
| `llm_itl` | `llm_itl{quantile:p99} < 80ms` | LLM inter-token latency |
| `llm_tpot` | `llm_tpot{quantile:p50} < 40ms` | LLM time per output token |
| `llm_tokens_per_sec` | `llm_tokens_per_sec{type:output} > 50` | LLM token throughput (tokens/sec) |
| `llm_tool_call_valid_rate` | `llm_tool_call_valid_rate >= 0.99` | Share of tool calls with schema-valid arguments (ratio or `%`) |
| `llm_rate_limited` | `llm_rate_limited == 0` | LLM `429` responses |

Supported tag filters per metric:
- `http_req_duration`, `http_req_service_duration`, `iteration_co_duration`: `quantile` (default `p95`) and `scenario:<name>` (for example `http_req_duration{scenario:checkout,quantile:p95} < 300ms`; `step:<name>` is not supported).
- `http_req_failed`: `scenario:<name>`.
- `baseline_diff`: `metric:<name>` and `quantile:<name>`.
- `dropped_iterations`, `policy_throttled_total`: no tags allowed.
- `llm_ttft`, `llm_itl`, `llm_tpot`: `quantile` (default `p95`); the value is a duration (a bare number means milliseconds).
- `llm_tokens_per_sec`: `type:output` (default), `type:input` or `type:cached`; the value is a plain number.
- `llm_tool_call_valid_rate`, `llm_rate_limited`: no tags allowed.
- The `llm_*` thresholds fail closed when the metric has no samples (for example a run with no LLM calls, no completed multi-token stream for `llm_tpot`, or no tool calls for `llm_tool_call_valid_rate`); `llm_rate_limited` is `0` when no LLM calls were made. `baseline_diff{metric:llm_ttft,quantile:p95} < +15%` also works.
