# YAML v1 Configuration Reference

`loadbench` parses scenario files with a **single-pass YAML 1.2** parser (`saphyr`, rejecting YAML 1.1 `yes`/`no`/`0777` traps, duplicate keys, alias bombs, and excessive nesting) and validates every document against [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json) before resolving `${ENV}` placeholders or connecting to any network host.

---

## Top-Level Structure

```yaml
version: "1"                          # Required: must be "1"
kind: "http"                          # Required: currently "http"
target: "https://staging.example.com" # Required: base URL or ${ENV_VAR}

timeouts: ...                         # Optional connect/tls/request/graceful_stop durations
safety: ...                           # Optional SSRF, max_rps, max_in_flight, abort_on
auth: ...                             # Optional periodic token refresh step
setup: ...                            # Optional sequential pre-traffic steps
teardown: ...                         # Optional best-effort post-traffic steps
feeders: ...                          # Optional CSV/JSONL data sources
phases: ...                           # Required (minItems: 1): load schedule phases
scenarios: ...                        # Required (minItems: 1): weighted VU scenarios
thresholds: ...                       # Optional SLO & baseline regression expressions
```

*(Schema enforces `additionalProperties: false` across all objects — unknown fields fail `loadbench validate` with exact `line:col` spans.)*

---

## 1. Environment Variables & Template Functions

### `${ENV_VAR}` Resolution & Coercion

- Placeholders must match `[A-Z_][A-Z0-9_]*` (`^\$\{[A-Z_][A-Z0-9_]*\}$` for schema-typed whole-scalar `${ENV}` fields such as durations, ints, numbers, and booleans, and `${VAR}` inside strings such as `target`, `feeders.*.path`, step method paths `get`/`post`/`put`/`patch`/`delete`/`head`, `headers`, `body`, `json`, and `thresholds`; invalid/lowercase `${var}` is left literal).
- **Pre-resolution schema check:** `"rate": "${RATE}"` passes schema validation even when `RATE` is unset if `--allow-unresolved-env` is passed to `loadbench validate`.
- **Scalar type coercion:** When `rate: "${RATE}"` resolves at load time, `loadbench` parses `"50"` as integer `50` (not string `"50"`) and validates the resolved value. Error messages **never echo resolved secret values**.

### Built-In Ephemeral Generators & Feeder References

Load-time environment variables use `${ENV_VAR}`, while **runtime** templates inside step paths (`get`, `post`, `put`, `patch`, `delete`, `head`), `headers`, `json`, and `body` use `{{...}}` syntax:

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
- `setup` and `auth` extractions register secrets globally in [`Redactor`](../crates/loadbench-core/src/safety/taint.rs) (`add_global_secret`), whereas per-iteration `scenarios` step extracts and `feeders.*.sensitive_columns` register secrets via `EphemeralTaintGuard`, whenever `secret: true` or the variable name matches `token|jwt|secret|password|key|cookie` (minimum length `6` characters).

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
- **Step HTTP methods:** Exactly one of `get`, `post`, `put`, `patch`, `delete`, `head` giving the path or URL.
- **`think_time` formats:** `"250ms"`, `"uniform(100ms, 500ms)"`, `"normal(200ms, 40ms)"`, `"exponential(300ms)"` (or alias `"exp(300ms)"`). Think time is excluded from service-time metrics (`http_req_service_duration`).
- **RFC 9535 JSONPath checks:** Supports `status` (integer `100..=599`; note `check.status` does not accept `${ENV}` in the v1 schema), `jsonpath`, `min_len`, `max_len`, `min_matches`, `max_matches`.
- **Retries (`retry_on`):** `max_retries` defaults to `0`, `backoff` defaults to `"exponential"`. Base backoff is `100ms` and `DEFAULT_MAX_BACKOFF` is `2s`: `exponential` uses full jitter capped at `2s`, `fixed` sleeps `100ms` without jitter, and integer-second `Retry-After` headers are capped at `2s`. Only matching HTTP `statuses` are retried (transport errors are not retried). Attempts count in `http_reqs_total` & `retries_total`; `http_req_failed` and `abort_on` only evaluate the final attempt.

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

Supported tag filters per metric:
- `http_req_duration`, `http_req_service_duration`, `iteration_co_duration`: `quantile` (default `p95`) and `scenario:<name>` (for example `http_req_duration{scenario:checkout,quantile:p95} < 300ms`; `step:<name>` is not supported).
- `http_req_failed`: `scenario:<name>`.
- `baseline_diff`: `metric:<name>` and `quantile:<name>`.
- `dropped_iterations`, `policy_throttled_total`: no tags allowed.
