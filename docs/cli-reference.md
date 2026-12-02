# CLI Reference

```text
Usage: loadbench <COMMAND>
```

Every subcommand below is verified against `loadbench --help` (`v0.5.0`, built with `--all-features`). Feature-gated commands are noted alongside each command.

---

## Subcommands Summary

| Command | Feature Gate | Purpose |
| :--- | :--- | :--- |
| `run` | *(core)* | Execute a `loadbench.yaml` scenario, dry-run, smoke test, or inline baseline gate |
| `schedule` | *(core)* | Run a scenario on a 5-field UTC cron schedule with SSRF-pinned webhook alerts |
| `validate` | *(core)* | Validate YAML 1.2 + embedded v1 JSON Schema and `${ENV}` resolution |
| `diff` | *(core)* | Compare a saved `RunReport` JSON against a baseline (`markdown`, `json`, `junit`) |
| `init` | *(core)* | Scaffold `loadbench.yaml` from cURL, HAR 1.2, OpenAPI 3.x, Postman v2.1, GraphQL, `.proto`, Insomnia v4, or Bruno |
| `report` | *(core)* | Render a zero-CDN offline single-file HTML report |
| `index` | `object-store` | Generate a `.idx` byte-offset sidecar for local or remote datasets |
| `mcp` | `mcp` | Run the sandboxed Model Context Protocol server (`stdio` or Streamable HTTP) |
| `certs` | `cluster` | Generate CA, coordinator, and worker mTLS PEM certificates + CA pin |
| `coordinator` | `cluster` | Start a distributed cluster coordinator (`tonic` gRPC + mTLS) |
| `worker` | `cluster` | Join a distributed cluster coordinator as a worker node |
| `ui` | `dashboard` | Launch the embedded web dashboard (SSE live stream & historical trends) |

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
| `--output-json <PATH>` | none | Write redacted versioned `RunReport` JSON (`schema_version: "1.0"`) |
| `--baseline <PATH>` | none | Baseline `RunReport` JSON for inline regression gating |
| `--min-samples <N>` | `100` | Minimum sample count before evaluating `baseline_diff` thresholds |
| `--diff-format <FMT>` | `markdown` | Baseline diff output format (`markdown`, `json`, `junit`) |
| `--tui` | `false` | Enable live `ratatui` TUI (automatically enabled on interactive TTYs when built with `tui`; auto-disabled if stdout/stderr is non-TTY) |
| `--no-tui` | `false` | Explicitly disable live TUI even on a TTY |
| `--tls-ca <PATH>` | none | Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets |
| `--allow-non-loopback-metrics` | `false` | Allow `telemetry.metrics_server.bind` on non-loopback addresses (exits `3` otherwise) |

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
| `--once` | `false` | Execute a single scheduled run immediately and exit |
| `--policy <PATH>` | none | Optional read-only operator safety policy YAML |
| `--allow-loopback` | `false` | Allow loopback targets and loopback webhook endpoints |
| `--allow-private-cidrs` | `false` | Allow private RFC1918 / ULA / CGNAT CIDRs |
| `--allow-hosts <HOSTS>` | none | Override allowed target hosts (comma-separated) |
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
- Also checks Cargo feature availability (`check_spec_features` / `check_value_features` for `protocols`, `http3`, `telemetry`, and `scripting`) and validates Rhai hooks (`validate_spec_rhai_hooks`: `.rhai` path readability/size, AST compilation, and `jump_to` target step names), exiting `3` on disabled features or invalid hooks.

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
| `--allow-setup-teardown` | `false` | Explicit opt-in to run `setup`/`teardown` in MCP specs |
| `--allow-rhai` | `false` | Explicit opt-in to allow `rhai` scripting hooks in MCP specs |
| `--allow-object-store` | `false` | Explicit opt-in to allow remote `object_store` URIs in MCP specs |

> **Note:** In MCP mode, `telemetry.metrics_server` is disabled (`allow_metrics_server: false`), telemetry collector URLs are governed by `--policy` / operator CIDRs (never `spec.safety.allow_hosts`), and `grpc.proto_files`, `grpc.descriptor_set`, `grpc.include_paths`, plus context-scoped `hooks.*.path` (when `--allow-rhai` is enabled) are jailed via `cap-std`.

---

## `loadbench certs`, `coordinator`, and `worker` (`--features cluster`)

### `loadbench certs`

```text
Usage: loadbench certs [OPTIONS]
```

- `--out-dir <DIR>` (default `certs`) — Directory for `ca.crt/key`, `coordinator.crt/key`, `<worker>.crt/key`.
- `--coordinator-san <SANS>` (comma-separated, default `localhost,127.0.0.1`) — SANs (DNS or IP) for coordinator cert.
- `--workers <NAMES>` (default `worker-1`) — Comma-separated worker client cert names.

### `loadbench coordinator`

```text
Usage: loadbench coordinator [OPTIONS]
```

- `--listen <ADDR>` (default `127.0.0.1:50051`), `--ca <CA>`, `--cert <CERT>`, `--key <KEY>`, `--token <TOKEN>`
- `--heartbeat-interval <DUR>` (default `5s`; 3x dead-man lease = `15s`)
- `--on-worker-drop <MODE>` (`abort`, `continue`, or `rebalance`; default `abort`)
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

### `loadbench worker`

```text
Usage: loadbench worker [OPTIONS] --connect <URL>
```

- `--connect <URL>` (required), `--ca <CA>`, `--cert <CERT>`, `--key <KEY>`, `--token <TOKEN>` (supports `ca256:<sha256>:<secret>`), `--ca-pin <SHA256>`, `--worker-id <ID>`, `--allow-insecure-http`
- `--policy`, `--max-rps`, `--max-in-flight`, `--allow-hosts`, `--allow-loopback`, `--allow-private-cidrs`, `--tls-ca <PATH>`

---

## `loadbench ui` (`--features dashboard`)

```text
Usage: loadbench ui [OPTIONS]
```

- `--bind <ADDR>` (default `127.0.0.1:9090`) — Binding non-loopback addresses **requires** `--bearer-token` / `LOADBENCH_UI_TOKEN` (exits `3` otherwise).
- `--runs-dir <PATH>` (default `~/.loadbench/runs`) — Directory for `RunHistoryStore` JSON reports and trend history.
- `--bearer-token <TOKEN>` (`$LOADBENCH_UI_TOKEN`), `--allow-hosts`, `--allow-origins`, `--policy`, `--max-rps`, `--max-in-flight`.

---

## Environment Variables & Exit Codes

| Variable | Used By | Purpose |
| :--- | :--- | :--- |
| `LOADBENCH_MCP_TOKEN` | `loadbench mcp --http` | Bearer auth secret when `--bearer-token` is omitted |
| `LOADBENCH_UI_TOKEN` | `loadbench ui` | Bearer auth secret when `--bearer-token` is omitted |
| `RUST_TEST_THREADS` | `cargo test` | Set to `1` locally to eliminate CPU contention on microsecond timer tests |

**Exit Codes (`0–4`):** `0` Pass, `1` Threshold/Regression fail, `2` `abort_on` or `SIGINT` abort, `3` Config/Policy/Schema/Preflight error (including disabled Cargo features `protocols`/`http3`/`telemetry`/`scripting`, non-loopback `metrics_server.bind` without `--allow-non-loopback-metrics`, invalid `--tls-ca` PEMs, invalid Rhai hooks, and cluster feature-parity mismatches), `4` Internal/Cluster error.
