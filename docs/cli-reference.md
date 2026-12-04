# CLI Reference

```text
Usage: loadbench <COMMAND>
```

Every subcommand below is verified against `loadbench --help` (`v1.0.0`, built with `--all-features`). Feature-gated commands are noted alongside each command. Exit codes are frozen for `1.x`: see [Exit Codes](#exit-codes) and [v1 Compatibility Guarantee](./compatibility-v1.md).

---

## Subcommands Summary

| Command | Feature Gate | Purpose |
| :--- | :--- | :--- |
| `run` | *(core)* | Execute a `loadbench.yaml` scenario, dry-run, smoke test, or inline baseline gate |
| `schedule` | *(core)* | Run a scenario on a 5-field UTC cron schedule with SSRF-pinned webhook alerts |
| `validate` | *(core)* | Validate YAML 1.2 + embedded v1 JSON Schema and `${ENV}` resolution; `--strict` adds hygiene lints (exit `3` on any warning) |
| `diff` | *(core)* | Compare a saved `RunReport` JSON against a baseline (`markdown`, `json`, `junit`) |
| `compare` | *(core)* | Statistically compare repeat runs against a baseline window (MAD trim, Mann-Whitney U / Welch, Holm-Bonferroni); exit `1` on significant regression |
| `find-limit` | *(core)* | Discover max sustainable RPS and the latency knee with adaptive AIMD + binary-search probes |
| `replay` | *(core)* | Replay recorded HAR 1.2 / NDJSON access-log / OTLP JSON traffic with its original inter-arrival timing (local-only) |
| `init` | *(core)* | Scaffold `loadbench.yaml` from cURL, HAR 1.2, OpenAPI 3.x, Postman v2.1, GraphQL, `.proto`, Insomnia v4, or Bruno |
| `report` | *(core)* | Render a zero-CDN offline single-file HTML report |
| `index` | `object-store` | Generate a `.idx` byte-offset sidecar for local or remote datasets |
| `mcp` | `mcp` | Run the sandboxed Model Context Protocol server (`stdio` or Streamable HTTP) |
| `certs` | `cluster` | Generate CA, coordinator, worker, and (optionally) operator mTLS PEM certificates (OU-stamped) + CA pin |
| `coordinator` | `cluster` | Start a distributed cluster coordinator (`tonic` gRPC + mTLS) |
| `worker` | `cluster` | Join a distributed cluster coordinator as a worker node |
| `ui` | `dashboard` | Launch the embedded web dashboard (SSE live stream & historical trends), or attach it to a running cluster coordinator (`--attach`) |

> The Kubernetes operator is a separate binary, `loadbench-operator` (`loadbench-operator --help`; see [Distributed Cluster §6](./distributed-cluster.md#6-kubernetes-operator-loadbench-operator)), not a `loadbench` subcommand.

---

## `loadbench run`

Execute a `loadbench.yaml` scenario locally.

```text
Usage: loadbench run [OPTIONS] [SPEC]
```

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `[SPEC]` | `loadbench.yaml` | Path to scenario YAML |
| `--dry-run` | `false` | Validate spec, feeders, and templates without sending target traffic |
| `--smoke` | `false` | Run 1 VU for 1 iteration and print the redacted request/response JSON trace |
| `--policy <PATH>` | none | Read-only operator safety policy YAML (`operator_policy ∩ spec`) |
| `--allow-loopback` | `false` | Opt in to `127.0.0.0/8` and `::1` targets |
| `--allow-private-cidrs` | `false` | Opt in to RFC1918 / ULA / CGNAT CIDRs |
| `--allow-hosts <HOSTS>` | none | Comma-separated host allowlist ceiling |
| `--max-rps <N>` | none | Operator RPS ceiling override |
| `--max-in-flight <N>` | none | Operator concurrency ceiling override |
| `--max-cost-usd <USD>` | none | LLM spend cap (`--features llm`), e.g. `5` or `0.25`; converted once to exact nano-USD (`NaN`/`Inf`/`<= 0`/unparseable values are invalid CLI arguments and exit `3`, never `2`). Effective cap is `min(--policy, --max-cost-usd, safety.max_estimated_cost_usd)`. When reached the run stops gracefully with exit `2` and `summary.llm_cost` records the estimate. Shared across `--repeat` runs. See [YAML §6d](./yaml-reference.md#6d-llm-pricing-and-the-max_estimated_cost_usd-cost-cap---features-llm) |
| `--output-json <PATH>` (alias `--output`) | none | Write redacted versioned `RunReport` JSON (`schema_version: "1.0"`) |
| `--baseline <PATH>` | none | Baseline `RunReport` JSON for inline regression gating |
| `--min-samples <N>` | `100` | Minimum sample count before evaluating `baseline_diff` thresholds |
| `--diff-format <FMT>` | `markdown` | Baseline diff output format (`markdown`, `json`, `junit`) |
| `--tui` | `false` | Enable live `ratatui` TUI (automatically enabled on interactive TTYs when built with `tui`; auto-disabled if stdout/stderr is non-TTY). Interactive: `+`/`-` rate, `p` pause/resume, `1`–`4`/`Tab` views, `x` stop, `q` quit, Ctrl+C interrupt (exit `130`) (see [Integrations §3](./integrations.md#3-live-terminal-ui---tui)) |
| `--no-tui` | `false` | Explicitly disable live TUI even on a TTY |
| `--tls-ca <PATH>` | none | Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets |
| `--allow-non-loopback-metrics` | `false` | Allow `telemetry.metrics_server.bind` on non-loopback addresses (exits `3` otherwise) |
| `--repeat <N>` | `1` | Run the scenario `N` times back to back; every run is recorded in `RunReport.repeat_runs` (input for `loadbench compare`). The report summary is taken from the median-p95 run; exit is `130` if `SIGINT` arrived (during a run or a `--cooldown`), else `2` if any run aborted (`abort_on` / cost cap), else `1` if any run failed thresholds. Stops early (with a warning) once the operator `max_duration` is reached |
| `--cooldown <DURATION>` | `0s` | Pause between repeats (e.g. `5s`, `500ms`) |
| `--runs-dir <DIR>` | none | Persist the run report into a `RunHistoryStore` directory |
| `--tag <TAG>` | none | Tag the persisted run (repeatable or comma-separated; requires `--runs-dir`) |

---

## `loadbench schedule`

Run a `loadbench.yaml` scenario on a cron schedule with SSRF-pinned webhook SLO alerts.

```text
Usage: loadbench schedule [OPTIONS] [SPEC]
```

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `[SPEC]` | `loadbench.yaml` | Path to scenario YAML |
| `--cron <CRON>` | none | 5-field UTC cron expression (`"minute hour dom month dow"`; required unless `--once` is set) |
| `--webhook <URL>` | none | SSRF-pinned webhook URL for threshold/baseline/`abort_on` alerts |
| `--alert-format <FMT>` | `generic` | Alert payload format (`generic`, `slack`, `pagerduty`) |
| `--baseline <PATH>` | none | Optional baseline `RunReport` JSON for inline regression checks |
| `--once` | `false` | Execute a single scheduled run immediately and exit. `SIGINT` stops the run gracefully (teardown runs) and exits `130`; in cron mode `SIGINT` during a run or while waiting for the next trigger exits `130` (a genuine interrupt dispatches no webhook alert) |
| `--policy <PATH>` | none | Optional read-only operator safety policy YAML |
| `--allow-loopback` | `false` | Allow loopback targets and loopback webhook endpoints |
| `--allow-private-cidrs` | `false` | Allow private RFC1918 / ULA / CGNAT CIDRs |
| `--allow-hosts <HOSTS>` | none | Override allowed target hosts (comma-separated) |
| `--max-cost-usd <USD>` | none | LLM spend cap per scheduled run (`--features llm`); exact nano-USD, `min`-intersected with `--policy` / spec; a run that reaches it stops gracefully with exit `2` |
| `--min-samples <N>` | `100` | Minimum sample count before evaluating `baseline_diff` thresholds |
| `--tls-ca <PATH>` | none | Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets |
| `--allow-non-loopback-metrics` | `false` | Allow `telemetry.metrics_server.bind` on non-loopback addresses (exits `3` otherwise) |

---

## `loadbench validate`

Validate a YAML 1.2 spec against the embedded v1 JSON Schema.

```text
Usage: loadbench validate [OPTIONS] [SPEC]
```

- `[SPEC]` defaults to `loadbench.yaml`.
- `--allow-unresolved-env` permits `${ENV_VAR}` placeholders to remain unset during offline CI schema checks.
- `--strict` also runs hygiene lints on a valid spec. Each warning goes to stderr on its own line with a rule id and the JSON pointer of the field, and any warning makes the command exit `3` (nothing is printed on stdout). Without `--strict`, `validate` is unchanged: exit `0` when valid, `3` when invalid. `--strict` composes with `--allow-unresolved-env`. The v1 rules are listed in [v1 Compatibility §4](./compatibility-v1.md#4-loadbench-validate---strict):
  - `strict/plaintext-url` — a target, base URL, absolute step URL, `ws.path` / `sse.path`, agentic-loop tool-handler (`http.url`, `grpc.target`, MCP `mcp.url`), auth `token_url`, or telemetry collector `endpoint` uses plaintext `http://`, `ws://`, or `grpc://` to a host that is not loopback (`127.0.0.0/8`, `::1`, IPv4-mapped `::ffff:127.0.0.0/104`, `localhost`, and `localhost.` are exempt);
  - `strict/plaintext-feeder` — a remote feeder `path` or its `object_store.endpoint_url` uses `http://` to a non-loopback host;
  - `strict/deprecated-field` — a deprecated field is used (the v1.0 list is empty).

  A URL whose **host** is still an `${ENV}` placeholder (with `--allow-unresolved-env`) or a `{{template}}` expression is treated as unknown and never warned about. A placeholder only in the userinfo, port, or path does not make the URL unknown: a literal non-loopback host still warns. A host that came, wholly or partly, from a resolved `${ENV}` value is printed as `<redacted>`.

  ```text
  $ loadbench validate --strict loadbench.yaml
  warning[strict/plaintext-url]: /scenarios/0/steps/1/get uses plaintext http:// to non-loopback host plain.example.com
  $ echo $?
  3
  ```
- Also checks Cargo feature availability (`check_spec_features` / `check_value_features` for `object-store`, `protocols`, `http3`, `telemetry`, `scripting`, `wasm-hooks`, and `llm`) and validates Rhai (`validate_spec_rhai_hooks`: `.rhai` path readability/size, AST compilation, and `jump_to` target step names) and WASM (`validate_spec_wasm_hooks`: `.wasm` size `<= 4 MiB` / `wasm_inline <= 1 MiB` decoded, ABI v1 exports/imports, no `start` function) hooks, exiting `3` on disabled features or invalid hooks.

---

## `loadbench diff`

Compare a saved `RunReport` JSON against a baseline.

```text
Usage: loadbench diff [OPTIONS] --baseline <PATH> <CURRENT>
```

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `<CURRENT>` | *(required)* | Current `RunReport` JSON path |
| `--baseline <PATH>` | *(required)* | Baseline `RunReport` JSON path |
| `-t, --threshold <EXPR>` | none | Repeatable threshold expression (e.g. `baseline_diff{metric:http_req_duration,quantile:p95} < +15%`) |
| `--min-samples <N>` | `100` | Minimum sample count guard |
| `--format <FMT>` | `markdown` | `markdown`, `json`, or `junit` |

---

## `loadbench compare`

Gate CI on a **statistically significant** regression across multiple runs instead of a single noisy pair. Samples come from each run's `repeat_runs` (see `run --repeat`), or from the run summary when a run has no repeats.

```text
Usage: loadbench compare [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--runs-dir <DIR>` | none | Run-history directory holding runs persisted by `loadbench run --runs-dir` |
| `--baseline-tag <TAG>` | none | Baseline window: runs carrying this tag (requires `--runs-dir`) |
| `--last-n <N>` | `10` | Use only the most recent `N` baseline runs (deterministic `(timestamp, run_id)` order) |
| `--baseline <PATH>` | none | Explicit baseline `RunReport` JSON (repeatable; combined with the tag window) |
| `--current <PATH>` | none | Current `RunReport` JSON (repeatable) |
| `--current-tag <TAG>` | none | Take the current sample from the most recent runs with this tag (requires `--runs-dir`; never overlaps the baseline window) |
| `--current-last-n <N>` | `1` | Number of most recent `--current-tag` runs |
| `--metric <NAME>` | `http_req_duration` | Metric to compare (repeatable): `http_req_duration`, `error_rate`, `iteration_co_duration` (populated on open-loop `run --repeat` runs), or any named latency metric present in `repeat_runs[].metrics` / `summary.metrics` (for LLM runs: `llm_ttft`, `llm_itl`, `llm_tpot`, `llm_e2e`, `llm_tokens_per_sec`, `llm_tool_call_valid_rate`, ...; see [YAML Reference §6c](./yaml-reference.md#llm-telemetry)) |
| `--quantile <Q>` | `p95` | Quantile to compare (repeatable): `min`, `mean`, `p50`, `p90`, `p95`, `p99`, `max` (or `value` when every `--metric` is `error_rate`) |
| `--test <TEST>` | `mann-whitney` | `mann-whitney` (rank-based, robust to skew) or `welch` (unequal-variance t-test) |
| `--alpha <ALPHA>` | `0.05` | Family-wise significance level, Holm-Bonferroni adjusted across every metric × quantile |
| `--min-effect <PERCENT>` | `5` | Minimum relative change of the medians before a significant difference counts as a regression |
| `--min-samples <N>` | `3` | Minimum samples per group after MAD trimming |
| `--mad-threshold <Z>` | `3.5` | MAD outlier-trim robust z-score |
| `--format <FMT>` | `markdown` | `markdown`, `json`, or `junit` |
| `--output <PATH>` | stdout | Write the rendered report to a file |

**Verdict & exit codes:** `1` when any hypothesis is a regression (Holm-adjusted `p < alpha` **and** effect `> --min-effect` in the worse direction; higher is worse for latency and `error_rate`). `0` with an `inconclusive` warning when a group has fewer than `--min-samples` samples or when, with Mann-Whitney, the smallest attainable p-value cannot beat `alpha / m` (for example 3 vs 3 runs). When both groups have zero spread (for example `error_rate` `[0,0,0]` vs `[0.5,0.5,0.5]`) the outcome is treated as certain (`p = 0` if the values differ, `p = 1` if equal). `error_rate` uses each repeat run's own error rate (v0.7.0+ reports; older reports contribute their summary value). Otherwise `0` (pass). Usage errors exit `3`; unreadable files exit `4`.

```bash
loadbench run loadbench.yaml --repeat 5 --cooldown 10s --runs-dir .loadbench/runs --tag pr-123
loadbench compare --runs-dir .loadbench/runs --baseline-tag main --last-n 10 --current-tag pr-123 --current-last-n 1
```

---

## `loadbench find-limit`

Find the **max sustainable RPS** and the **knee of the latency curve** automatically, using local `ScenarioRunner` probes (cluster `find-limit` is deferred past M8). Each probe runs the spec's scenarios as a constant-arrival-rate step after an unmeasured warmup.

```text
Usage: loadbench find-limit [OPTIONS] [SPEC]
```

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `[SPEC]` | `loadbench.yaml` | Scenario YAML whose `thresholds` define "passing" |
| `--start-rate <RPS>` | `10` | First probe rate |
| `--max-rate <RPS>` | `1000` | Search ceiling (also clamped to the operator `max_rps`) |
| `--step-duration <DUR>` | `10s` | Measured duration of each probe |
| `--warmup <DUR>` | `2s` | Unmeasured warmup before each probe |
| `--cooldown <DUR>` | `2s` | Pause between probes |
| `--precision <F>` | `0.05` | Stop bisecting when `hi - lo <= precision × lo` |
| `--max-probes <N>` | `20` | Hard cap on probe count |
| `--max-total-duration <DUR>` | `10m` | Wall-clock budget (also capped by the operator `max_duration`) |
| `--max-dropped-pct <PCT>` | `1` | Generator-health gate: a probe fails if more than this % of scheduled iterations were dropped |
| `--max-dispatch-lag-ms <MS>` | `50` | Generator-health gate: a probe fails if p99 dispatch lag exceeds this |
| `--policy`, `--allow-loopback`, `--allow-private-cidrs`, `--allow-hosts`, `--max-rps`, `--max-in-flight`, `--max-cost-usd`, `--tls-ca`, `--allow-non-loopback-metrics` | as `run` | Safety policy (`operator_policy ∩ spec`); `--max-cost-usd` is one LLM budget for the whole search (every probe shares it) |
| `--output <PATH>` (alias `--output-json`) | none | Write the `RunReport` JSON with embedded `capacity` |
| `--runs-dir <DIR>` / `--tag <TAG>` | none | Persist into `RunHistoryStore` (`--tag` is repeatable or comma-separated; requires `--runs-dir`) |

**Algorithm:** the ramp doubles the rate while p99 stays within 1.5× of the first passing probe's p99, then switches to additive 25% steps. After the first failing probe it bisects `[last_passing, first_failing]` with cooldown pauses. A probe **fails** if any spec threshold fails, or `dropped_iterations` exceeds `--max-dropped-pct`, or `dispatch_lag_p99_ms` exceeds `--max-dispatch-lag-ms`.

**Cost safety:** every probe rate is clamped to `min(--max-rate, operator max_rps)`; at most `--max-probes` probes run; a probe starts only if it fits the remaining `min(--max-total-duration, operator max_duration)` budget.

**Output:** `RunReport.capacity` holds `max_sustainable_rps`, `knee_rps` / `knee_p99_ms` (Kneedle maximum-curvature point; omitted when the p99 rise is ≤ 15% or there are fewer than 3 distinct rates), `bottleneck` (`target_slo`, `generator_saturation`, or `unknown`), `stop_reason` (`converged`, `max_probes`, `max_duration`, `policy_ceiling`, `search_ceiling`, `failed_at_start`, or `aborted`), and every probe.

**Exit codes:** `0` capacity found, `1` no probe passed (`failed_at_start`, including targets blocked by SSRF policy), `2` circuit-breaker abort (`abort_on` / cost cap), `3` config/usage (including a budget too small for one probe), `4` runtime, `130` interrupted by `SIGINT` (during a probe or a cooldown).

---

## `loadbench replay`

Replay recorded traffic with its original inter-arrival timing (`t_i - t_0`, scaled by `--speed`). Readers stream input (`BufReader` + `serde_json`, no `libpcap`) and work in constant memory. **Local-only in M7:** `loadbench coordinator --spec` rejects `kind: replay` with exit `3`.

```text
Usage: loadbench replay [OPTIONS] [LOG]
```

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `[LOG]` | none | Recorded log file (conflicts with `--spec`) |
| `--spec <PATH>` | none | A `kind: replay` spec (see [YAML reference](./yaml-reference.md#6b-kind-replay)); CLI flags override it |
| `--format <FMT>` | `auto` | `auto`, `har` (HAR 1.2), `ndjson` (Nginx / Envoy JSON access logs), `otlp` (OTLP/HTTP JSON traces) |
| `--target <BASE_URL>` | none | Rebase every recorded URL onto this base (path and query kept, recorded host discarded) |
| `--speed <F>` | `1.0` | Time-scale factor between `0.001` and `1000` (`2.0` replays twice as fast) |
| `--allow-mutations` | `false` | Send mutating methods; by default only `GET`, `HEAD`, and `OPTIONS` are sent and all others are skipped and counted |
| `--preserve-auth` | `false` | Keep credentials; by default every sensitive header (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `x-api-key`, `x-auth-token`, `x-otlp-key`, `anthropic-api-key`, `x-goog-api-key`, `private-token`, `x-csrf-token`, `x-xsrf-token`, all `x-amz-*`, all `x-ms-*`), sensitive query parameter (`access_token`, `api_key`, `X-Amz-Signature`, …), the `_method` override parameter, and URL userinfo is stripped. Method-override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) are always dropped |
| `--replay-recorded-hosts` | `false` | Send to the recorded hosts instead of `--target` (requires an allow-hosts list; exits `3` without one) |
| `--policy`, `--allow-loopback`, `--allow-private-cidrs`, `--allow-hosts`, `--max-rps`, `--max-in-flight`, `--tls-ca` | as `run` | Safety policy; every final URL is checked by `SsrfPolicy`, and requests over the `max_rps` ceiling are shed and counted |
| `--output <PATH>` (alias `--output-json`) | none | Write the `RunReport` JSON |
| `--runs-dir <DIR>` / `--tag <TAG>` | none | Persist into `RunHistoryStore` (`--tag` is repeatable or comma-separated; requires `--runs-dir`) |

Replay counters are reported as `summary.metrics` entries with `unit: "count"`, for example `replay_events_read`, `replay_skipped_mutations`, `replay_stripped_headers`, `replay_stripped_query_params`, and `replay_ssrf_blocked`, plus a one-line stderr summary.

**Exit codes:** `0` OK (including a stop at the operator `max_duration`), `3` usage/config (including `kind: replay` passed to `loadbench run`, `find-limit`, `schedule`, or `coordinator --spec`), `4` runtime / unreadable log, `130` interrupted by `SIGINT`.

```bash
loadbench replay ./prod-sample.har --target https://staging.example.com --speed 2.0 --allow-hosts staging.example.com
```

---

## `loadbench init`

Scaffold a schema-valid `loadbench.yaml` from existing API artifacts, extracting detected secrets into `${ENV_VAR}` placeholders.

```text
Usage: loadbench init [OPTIONS]
```

- `--from-curl <CMD>` — Import a cURL command (supports `-X`, `-H`, `-d`, `--data-raw`, `--data-binary`, `-b`/`--cookie`, `-u`, `-G`).
- `--from-har <PATH>` — Import a HAR 1.2 capture JSON.
- `--from-openapi <PATH>` — Import an OpenAPI 3.0/3.1 YAML or JSON specification.
- `--from-postman <PATH>` — Import a Postman v2.1 collection JSON (including nested folders and GraphQL request bodies).
- `--from-graphql <PATH_OR_URL>` — Scaffold one step per root field from a `.graphql`/`.sdl` file, a saved introspection `.json`, or a live endpoint (`--features protocols`). Schemas must define at least one query field (mutation-only schemas are rejected); mutations are written in a second scenario with `weight: 0` so they never run alongside queries until you raise its weight; subscriptions are noted, not imported.
  - Endpoint flags: `--allow-loopback`, `--allow-private-cidrs`, `--allow-hosts <H,...>`, `--tls-ca <PATH>`, `--header "Name: value"` (repeatable), `--policy <PATH>`. Introspection uses the SSRF-pinned connector and does not follow redirects.
- `--from-proto <PATH>` — Scaffold one step per RPC from a `.proto` file or a directory tree (the directory is the import root, as in a buf module), with payloads synthesized from message descriptors (`--features protocols`; accepts `--header` as metadata).
  - `--proto-include <DIR>` (repeatable) adds import roots, e.g. a module root or a vendored `googleapis` checkout for `google/api/*` imports.
- `--from-insomnia <PATH>` — Import an Insomnia v4 export (JSON or YAML).
- `--from-bruno <DIR>` — Import a Bruno collection directory (symbolic links and `environments/` are ignored).
- `-o, --output <PATH>` — Write generated YAML to file (prints to `stdout` if omitted).

---

## `loadbench report`

Render a self-contained single-file offline HTML report from a `RunReport` JSON.

```text
Usage: loadbench report [OPTIONS] <INPUT>
```

- `<INPUT>` — Path to saved `RunReport` JSON (`results.json`).
- `-o, --output <PATH>` — Output HTML file path (prints to `stdout` when omitted).
- `--baseline <PATH>` — Optional baseline `RunReport` JSON for diff overlays inside the HTML report.

---

## `loadbench index` (`--features object-store`)

Generate a `.idx` line-offset sidecar index for local files or remote object-store URIs (`.csv`, `.jsonl`, `.ndjson`) enabling O(1) `zipf`/`random`/`per_vu` byte-range fetches without full dataset downloads.

```text
Usage: loadbench index [OPTIONS] <INPUT>
```

- `<INPUT>` — Local file path or remote HTTP/object-store URI. Rejects `.gz`/`.zst` remote Range splits with exit `3`.
- `-o, --output <PATH>` — Output `.idx` path (defaults to `<INPUT>.idx` for local files, or `<filename>.idx` in the current working directory for remote URIs).
- `--chunk-size <BYTES>` — Streaming chunk size (default `65536`).
- `--allow-loopback`, `--allow-private-cidrs`, `--allow-hosts <HOSTS>` — Remote Range GET SSRF controls.

---

## `loadbench mcp` (`--features mcp`)

Run the sandboxed Model Context Protocol server (`stdio` by default, or Streamable HTTP with `--http`).

```text
Usage: loadbench mcp [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--http <ADDR>` | none *(stdio)* | Enable Streamable HTTP on `<ADDR>` (e.g. `127.0.0.1:8080`) |
| `--bearer-token <TOKEN>` | `$LOADBENCH_MCP_TOKEN` | Bearer token required for HTTP mode |
| `--allow-hosts <HOST>` | none | Additional allowed `Host` header values for HTTP requests (isolated from workload SSRF `allow_hosts`) |
| `--allow-origins <ORIGIN>` | none | Allowed `Origin` header values for HTTP requests |
| `--tls-cert <PATH>` / `--tls-key <PATH>` | none | Server cert/key PEMs for HTTPS with mandatory mTLS on `--http` (all three of `--tls-cert`, `--tls-key`, and `--tls-client-ca` must be provided together; server-only TLS is rejected with exit `3`) |
| `--tls-client-ca <PATH>` | none | Client CA PEM for mandatory mTLS authentication on `--http` (required whenever `--tls-cert`/`--tls-key` are set) |
| `--workspace-root <PATH>` | `.` | Root directory for symlink-safe `cap-std` file jailing |
| `--policy <PATH>` | none | Operator safety policy YAML |
| `--env-allow <VAR>` | *(empty)* | Comma-separated env vars specs may access (ambient `AWS_*`/`GCP_*`/`AZURE_*` blocked by default) |
| `--allow-loopback`, `--allow-private-cidrs`, `--max-rps`, `--max-in-flight` | restrictive defaults | Workload policy intersection bounds |
| `--max-duration <SECS>` | none | Operator wall-clock ceiling in whole seconds for multi-run tools (`find_limit` budgets, `replay` duration); must be `> 0` and can only narrow a `--policy` `max_duration` |
| `--allow-setup-teardown` | `false` | Explicit opt-in to run `setup`/`teardown` in MCP specs |
| `--allow-rhai` | `false` | Explicit opt-in to allow `rhai` scripting hooks in MCP specs |
| `--allow-wasm` | `false` | Explicit opt-in to allow WASM hooks (`wasm_path` / `wasm_inline`, `--features wasm-hooks`) in MCP specs. Independent of `--allow-rhai`; `wasm_path` is jailed and each module is structurally inspected before the run |
| `--allow-object-store` | `false` | Explicit opt-in to allow remote `object_store` URIs in MCP specs |
| `--max-cost-usd <USD>` | none | Session-wide LLM spend cap (`--features llm`), e.g. `5` or `0.25`; converted once to exact nano-USD (`NaN`/`Inf`/`<= 0` rejected). `min`-intersected with a `--policy` `max_estimated_cost_usd`. Enforced **cumulatively across every `run_test` / `find_limit` call** of the server: each call is granted `min(effective cap, remaining session budget)` and refunds what it did not spend when it finishes; a call made while the budget is spent or fully held by running tests is rejected (`LLM cost budget exhausted`) |
| `--allow-external-llm` | `false` | Allow LLM specs (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) to target non-loopback hosts (`--features llm`). Off by default: only loopback model servers (`127.0.0.0/8`, `::1`, `localhost`) are accepted. Requires an operator cost cap (`--max-cost-usd` or a `--policy` `max_estimated_cost_usd`; the server exits `3` at start-up without one), and every external LLM request must set a literal `max_tokens` and use a model the operator `--policy` prices (exact `pricing` entry or `"*"`; the caller's spec `pricing` alone is rejected with exit `3`). Workload SSRF rules (`--policy` `allow_hosts`, CIDRs) still apply |

> **Note:** In MCP mode, `telemetry.metrics_server` is disabled (`allow_metrics_server: false`), telemetry collector URLs are governed by `--policy` / operator CIDRs (never `spec.safety.allow_hosts`), and `grpc.proto_files`, `grpc.descriptor_set`, `grpc.include_paths`, plus context-scoped `hooks.*.path` (when `--allow-rhai` is enabled) are jailed via `cap-std`.

---

## `loadbench certs`, `coordinator`, and `worker` (`--features cluster`)

### `loadbench certs`

```text
Usage: loadbench certs [OPTIONS]
```

- `--out-dir <DIR>` (default `certs`) — Directory for `ca.crt/key`, `coordinator.crt/key`, `<worker>.crt/key`, `<operator>.crt/key`.
- `--coordinator-san <SANS>` (comma-separated, default `localhost,127.0.0.1`) — SANs (DNS or IP) for coordinator cert. The coordinator certificate is **server-only** (it no longer carries the client-auth usage).
- `--workers <NAMES>` (default `worker-1`) — Comma-separated worker client cert names. Each cert is `OU=loadbench-worker`, `CN=<name>`; the name must equal the worker's `--worker-id`, or be `loadbench-worker-pool` for a shared pool cert (Kubernetes warm pools) that additionally requires the per-session token.
- `--operators <NAMES>` (comma-separated, default none) — Operator client cert names, stamped `OU=loadbench-operator`. Required for the control RPCs (`ObserveCluster`, `ScaleRate`, `Pause`, `Resume`, `Stop`), i.e. for `loadbench ui --attach`, and the Kubernetes operator.
- Cert names are validated: only `[A-Za-z0-9._-]`, no leading dot, no duplicates, and `ca` / `coordinator` are reserved (prevents path traversal and key overwrite).

> **Upgrade note (`v0.7` -> `v0.8`):** under mTLS, certificates without an `OU` (everything generated by `loadbench certs` in `v0.7`) are **rejected** on every RPC with a "regenerate with `loadbench certs`" hint. Re-run `loadbench certs` and redistribute the new files. See [Distributed Cluster](./distributed-cluster.md#upgrading-from-v07-regenerate-your-mtls-certificates).

### `loadbench coordinator`

```text
Usage: loadbench coordinator [OPTIONS]
```

- `--listen <ADDR>` (default `127.0.0.1:50051`), `--ca <CA>`, `--cert <CERT>`, `--key <KEY>`, `--token <TOKEN>` (`$LOADBENCH_JOIN_TOKEN`, supports `ca256:<sha256>:<secret>`)
- `--heartbeat-interval <DUR>` (default `5s`; 3x dead-man lease = `15s`)
- `--on-worker-drop <MODE>` (`abort`, `continue`, or `rebalance`; default `abort`). With `--spec`, `abort` stops the run on the first worker drop and exits `2`; under `continue` / `rebalance` losing every worker mid-run exits `4`. An operator stop (`Stop` RPC, dashboard, TUI `q` / `x`) exits `0`, and `SIGINT` exits `130` (see [Exit Codes](#exit-codes))
- `--ui-bind <ADDR>` — Serve the live dashboard from the coordinator (`--features dashboard`) with Pause/Resume/scale/stop, worker table, per-step latency, error tail, and breaker margins. Binding a non-loopback address **requires** `--ui-bearer-token` (or `LOADBENCH_UI_TOKEN`).
- `--ui-allow-hosts <HOSTS>` — Extra allowed `Host` header values for the coordinator dashboard (distinct from `--allow-hosts`, which is the workload SSRF allowlist).
- `--ui-bearer-token <TOKEN>` (`$LOADBENCH_UI_TOKEN`) — Bearer token protecting the coordinator dashboard (`--ui-bind`). Also `--ui-allow-origins` and `--ui-runs-dir`. The dashboard reads it from the URL fragment (`http://host:port/#token=<TOKEN>`; fragments are never sent to the server or logged) and strips it from the address bar.
- `--oidc-issuer <URL>`, `--jwks-url <URL>`, `--oidc-audience <AUD>`, `--oidc-role-claim <PATH>` (default `roles`) — Enable OIDC bearer RBAC (`viewer < operator < admin`) on the control RPCs and the `--ui-bind` dashboard. The first three are required together; `--jwks-url` is mandatory (no discovery) and must be `https://` unless loopback. Extra IdP hosts come from `--policy` `allow_idp_hosts`. See [Security & Safety](./security-and-safety.md).
- `--ui-tls-cert <PATH>`, `--ui-tls-key <PATH>` — Serve the coordinator dashboard over HTTPS. OIDC or a non-loopback `--ui-bind` requires them unless `--ui-allow-insecure-http` is passed (unsafe).
- `--tui` — Show the interactive TUI on the coordinator (`--features tui`; see [Integrations §3](./integrations.md#3-live-terminal-ui---tui)).
- `--max-bundle-bytes <N>` (default `52428800` / 50 MB)
- `--run-id <ID>`, `--allow-insecure-http` (dev only)
- `--spec <PATH>` — Optional `loadbench.yaml` specification to orchestrate across workers (enforces worker `CompiledFeatures` parity, distributes `ProtoBundle`, exports coordinator telemetry)
- `--policy <PATH>` — Optional read-only operator safety policy YAML path
- `--allow-hosts <ALLOW_HOSTS>` — Override allowed target/telemetry hosts (comma-separated)
- `--allow-loopback` — Allow loopback targets/collectors (`127.0.0.0/8`, `::1`)
- `--allow-private-cidrs` — Allow private RFC1918 / ULA / CGNAT CIDRs
- `--allow-non-loopback-metrics` — Allow `telemetry.metrics_server.bind` on non-loopback addresses
- `--min-workers <N>` (default `1`) — Minimum number of workers required before starting `--spec` pre-flight and dispatch
- `--connections <N>` — Total gRPC/WS connections to shard across workers. Within a worker, a mixed spec splits its share evenly across distinct gRPC/WS targets (at least one connection per target).
- `--tls-ca <PATH>` — Optional PEM-encoded CA certificate bundle to trust for target/collector/reflection TLS
- `--max-cost-usd <USD>` — Cluster-wide LLM spend cap (`--features llm`), exact nano-USD, `min`-intersected with `--policy` and `safety.max_estimated_cost_usd`. Each of the `W` dispatched workers receives `floor(cap / W)` nano-USD in `StartRunCommand.max_estimated_cost_nano_usd`; the coordinator sums worker-reported spend and broadcasts `StopCommand` (exit `2`) when the cluster total reaches the cap or any worker exhausts its shard. See [Distributed Cluster §3](./distributed-cluster.md#3-protocol-feature-parity--pacing-guarantees)

### `loadbench worker`

```text
Usage: loadbench worker [OPTIONS] --connect <URL>
```

- `--connect <URL>` (required), `--ca <CA>`, `--cert <CERT>`, `--key <KEY>`, `--token <TOKEN>` (supports `ca256:<sha256>:<secret>`), `--ca-pin <SHA256>`, `--worker-id <ID>`, `--allow-insecure-http`
- `--policy`, `--max-rps`, `--max-in-flight`, `--allow-hosts`, `--allow-loopback`, `--allow-private-cidrs`, `--tls-ca <PATH>`
- `--max-runs <N>` (`$LOADBENCH_MAX_RUNS`) — Warm-worker mode: keep the process alive and serve up to `N` runs back-to-back, resetting all per-run state (runner, secret store, cookies, cost ledger) between runs, then exit. Used by `LoadTestCluster` pools.
- The join token may also be supplied via `$LOADBENCH_JOIN_TOKEN` instead of `--token` (keeps it out of the process list).
- **Authorization:** worker RPCs require a client cert with `OU=loadbench-worker` and `CN` equal to `--worker-id`, or the shared pool cert (`CN=loadbench-worker-pool`) plus the session token returned by `RegisterWorker`.

---

## `loadbench ui` (`--features dashboard`)

```text
Usage: loadbench ui [OPTIONS]
```

- `--bind <ADDR>` (default `127.0.0.1:9090`) — Binding non-loopback addresses **requires** `--bearer-token` / `LOADBENCH_UI_TOKEN` (exits `3` otherwise).
- `--runs-dir <PATH>` (default `~/.loadbench/runs`) — Directory for `RunHistoryStore` JSON reports and trend history.
- `--bearer-token <TOKEN>` (`$LOADBENCH_UI_TOKEN`), `--allow-hosts`, `--allow-origins`, `--policy`, `--max-rps`, `--max-in-flight`.
- `--tls-cert <PATH>`, `--tls-key <PATH>` — Serve the dashboard over HTTPS (given together). `--allow-insecure-http` explicitly permits plain HTTP with OIDC or a non-loopback bind (unsafe).
- `--oidc-issuer <URL>`, `--jwks-url <URL>`, `--oidc-audience <AUD>`, `--oidc-role-claim <PATH>` (default `roles`) — OIDC bearer RBAC: `viewer` may read, `operator` may use the control `POST` / `DELETE` endpoints, `admin` everything. The first three are required together; `--jwks-url` is mandatory (no discovery) and must be `https://` unless loopback; extra IdP hosts via `--policy` `allow_idp_hosts`. A static `--bearer-token` keeps working as `admin`. `GET /api/session` reports the caller's role and available controls.
- `--attach <ENDPOINT>` — Attach the dashboard to a running cluster coordinator (`https://host:50051`) via `ObserveCluster`, with Pause/Resume/scale/stop through the control RPCs. Requires `--ca`, `--cert` (an **operator** cert from `loadbench certs --operators`), `--key`, and `--ca-pin <SHA256>` (all four are mandatory; exits `3` if any is missing or the credentials are rejected, `4` on transport failure).
- `--tui` — With `--attach`, also run the interactive terminal UI; the web dashboard keeps serving on `--bind`. Quitting the attached TUI with `q` stops the remote run.
- The bearer token reaches the browser through the URL fragment (`#token=`).

---

## Environment Variables & Exit Codes

| Variable | Used By | Purpose |
| :--- | :--- | :--- |
| `LOADBENCH_MCP_TOKEN` | `loadbench mcp --http` | Bearer auth secret when `--bearer-token` is omitted |
| `LOADBENCH_UI_TOKEN` | `loadbench ui`, `loadbench coordinator --ui-bind` | Bearer auth secret when `--bearer-token` / `--ui-bearer-token` is omitted |
| `LOADBENCH_JOIN_TOKEN` | `loadbench coordinator`, `loadbench worker` | Join token when `--token` is omitted |
| `LOADBENCH_MAX_RUNS` | `loadbench worker` | Same as `--max-runs` (warm worker serves `N` runs, then exits) |
| `POD_NAMESPACE` / `POD_NAME` | `loadbench-operator` | Operator namespace / leader-election identity (downward API) |
| `RUST_TEST_THREADS` | `cargo test` | Set to `1` locally to eliminate CPU contention on microsecond timer tests |

### Exit Codes

The exit codes are part of the frozen v1 contract ([v1 Compatibility §3](./compatibility-v1.md#3-cli-exit-codes)) and mean the same on every subcommand (`130` applies to the load-running subcommands; server modes are listed in its row):

| Code | Meaning |
| :--- | :--- |
| `0` | Pass (and `compare` `inconclusive`) |
| `1` | Threshold / check / regression fail: failed thresholds or checks, feeder exhausted (`on_exhausted: error`), `diff` / inline `--baseline` regression, a significant `compare` regression, `find-limit` `failed_at_start` |
| `2` | Run aborted by a safety stop: circuit breaker (`safety.abort_on`), LLM cost cap (`--max-cost-usd` / `max_estimated_cost_usd`), or cluster `--on-worker-drop abort` |
| `3` | Config / Policy / Schema / Preflight error, including `validate --strict` warnings, disabled Cargo features (`object-store`/`protocols`/`http3`/`telemetry`/`scripting`/`wasm-hooks`/`llm`), SSRF-blocked targets (except `find-limit`, where a target blocked by the SSRF policy fails every probe and exits `1` with `failed_at_start`), unpriced non-loopback LLM models, a missing LLM `max_tokens` or a model without an operator price under an operator-policy cost cap, invalid CLI arguments (unknown flags, invalid values such as `--max-cost-usd nan`; clap's own exit `2` is remapped to `3`), non-loopback `metrics_server.bind` without `--allow-non-loopback-metrics`, invalid `--tls-ca` PEMs, invalid Rhai hooks, invalid or runtime-failing WASM hooks (`validate_spec_wasm_hooks`, `RunnerError::WasmHook`, `StreamWasmBundle` bundle errors), and cluster feature-parity mismatches |
| `4` | Internal / I/O / Cluster error |
| `130` | Interrupted by `SIGINT` (Ctrl-C) on every subcommand that runs load: `run`, `schedule`, `find-limit`, `replay`, and `coordinator --spec`, including the Ctrl+C key in the interactive TUI (`q` / `x` are operator stops and exit by the run's results). On `run`, `schedule`, and `find-limit` the first `SIGINT` starts a graceful stop (teardown runs, reports are still written); a second `SIGINT` — or a `SIGINT` that arrives after the run is already stopping (circuit breaker / cost cap / feeder exhaustion / operator `q`/`x` / `find-limit` deadline) — forces a hard stop that skips remaining teardown. The exit code is `130` either way. On `replay` a second `SIGINT` has no extra effect; `coordinator --spec` stops the cluster run on the first `SIGINT` and still runs `teardown`. `SIGINT` wins over a concurrent circuit-breaker or cost-cap trip, which is reported on stderr as `note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)`. Server modes are excluded: `ui`, `worker`, and `coordinator` without `--spec` exit `0` on Ctrl-C (graceful shutdown); `mcp` has no `SIGINT` handler and is killed by the default signal action (shells report `130`) |
