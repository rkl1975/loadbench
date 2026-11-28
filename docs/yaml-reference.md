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

- Placeholders must match `^\$\{[A-Z_][A-Z0-9_]*\}$` for schema-typed `${ENV}` fields (durations, ints, numbers, booleans), and any `${VAR}` inside strings (`target`, `url`, `headers`, `body`, `json`).
- **Pre-resolution schema check:** `"rate": "${RATE}"` passes schema validation even when `RATE` is unset if `--allow-unresolved-env` is passed to `loadbench validate`.
- **Scalar type coercion:** When `rate: "${RATE}"` resolves at load time, `loadbench` parses `"50"` as integer `50` (not string `"50"`) and validates the resolved value. Error messages **never echo resolved secret values**.

### Built-In Ephemeral Generators & Feeder References

Inside step URLs, headers, JSON bodies, and raw bodies:

| Expression | Output | Notes |
| :--- | :--- | :--- |
| `${RANDOM_UUID}` | Version 4 UUID | Generated per step execution |
| `${RANDOM_INT(min, max)}` | Integer in `[min, max]` | Signed 64-bit bounds |
| `${RANDOM_STRING(len)}` | Alphanumeric string of length `len` | Upper/lower/digits |
| `${NOW_UNIX}` | Current Unix epoch seconds | UTC |
| `${FAKE_EMAIL}` / `${FAKE_NAME}` | Deterministic/random realistic value | Via `fake` crate |
| `${extract_name}` | Extracted variable from previous step or `auth` | Scoped per iteration or global `ArcSwap` for `auth` |
| `${feeder_name.column}` | Column value from a named feeder row | Auto-tainted if column is listed in `sensitive_columns` |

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
- Extracted values with `secret: true` (or inside `auth.step.extract`) are added to [`Redactor`](../crates/loadbench-core/src/safety/taint.rs) via `EphemeralTaintGuard`.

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

| Field | Options | Behavior |
| :--- | :--- | :--- |
| `mode` | `shared` | Round-robin single cursor across all VUs |
| | `unique` | Guarantees each row is delivered at most once across VUs (or leased batches in cluster mode) |
| | `per_vu` | Partitions rows deterministically per VU slot (`global_vu_offset` in cluster mode) |
| | `random` / `zipf` | Non-sequential indexed access (supports `.idx` byte-offset sidecars via `loadbench index`) |
| `on_exhausted` | `wrap`, `stop`, `error` | Wrap to row 0, cleanly stop phase early, or fail the run with exit code `1` |
| `sensitive_columns` | List of column names | Values read from these columns are scrubbed from logs, error rings, HTML/JSON reports, and traces |

---

## 5. `phases` (Open-Loop & Closed-Loop Executors)

Each phase requires `name`, `executor`, and `duration` (`^[0-9]+(ms|s|m|h)$` or `${ENV}`).

| Executor | Model | Required / Relevant Parameters |
| :--- | :--- | :--- |
| `constant-arrival-rate` | **Open-loop** | `rate` (iter/sec), `duration`, optional `max_in_flight` |
| `ramping-arrival-rate` | **Open-loop** | `start_rate`, `end_rate`, `duration`, optional `max_in_flight` |
| `constant-vus` | **Closed-loop** | `vus`, `duration` |
| `ramping-vus` | **Closed-loop** | `start_vus` (supports `0`), `end_vus`, `duration` |

Optional per-phase flag:
- `record_metrics: false` — useful for warmup phases; dispatch-time phase stamping excludes warmup requests from steady-state histograms even if in-flight warmup responses finish late.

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
          Authorization: "Bearer ${auth_token}"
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
        get: "/api/v1/carts/${cart_id}"
        checks:
          - status: 200
```

- **Step HTTP methods:** Exactly one of `get`, `post`, `put`, `patch`, `delete`, `head` giving the path or URL.
- **`think_time` formats:** `"250ms"`, `"uniform(100ms, 500ms)"`, `"normal(200ms, 40ms)"`, `"exponential(300ms)"`. Think time is excluded from service-time metrics (`http_req_service_duration`).
- **RFC 9535 JSONPath checks:** Supports `status`, `jsonpath`, `min_len`, `max_len`, `min_matches`, `max_matches`.
- **Retries (`retry_on`):** Full jitter backoff respects `Retry-After` headers capped at timeout bounds. Attempts count in `http_reqs_total` & `retries_total`; `http_req_failed` only increments if the final attempt fails.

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

Tag filters also accept `scenario:<name>` and `step:<name>` (for example `http_req_duration{scenario:checkout,quantile:p95} < 300ms`).
