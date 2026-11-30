# Troubleshooting & FAQ

---

## Exit Codes Quick Lookup

| Code | Diagnosis | How to Fix |
| :--- | :--- | :--- |
| **`1`** | Threshold, feeder exhaustion (`error`), or `--baseline` regression failed | Inspect printed threshold summary / Markdown diff; increase `--min-samples` if sample noise is too high (`< 100`), or fix upstream regression |
| **`2`** | `abort_on` circuit breaker tripped or `SIGINT` received | Check upstream `5xx` errors in `RunReport.errors`; tune `safety.abort_on.min_samples` (default `20`) if early startup blips trip prematurely |
| **`3`** | Invalid YAML, schema error, unset `${ENV}`, disabled Cargo feature (`UnsupportedFeature`), non-loopback `metrics_server.bind` without `--allow-non-loopback-metrics`, invalid `--tls-ca` PEM, invalid Rhai hook, SSRF/`--policy` violation, cluster feature-parity mismatch, unreadable baseline, or invalid CLI arguments | Export missing env vars (or use `--allow-unresolved-env` with `validate`), rebuild with `--features <name>` or `--all-features`, pass `--allow-non-loopback-metrics` for non-loopback `/metrics`, check `line:col` schema errors, or opt in explicitly (e.g. `--allow-loopback`) |
| **`4`** | Internal runtime, I/O, or distributed cluster failure | Check coordinator/worker connectivity, file write permissions, and stderr logs |

---

## Common Issues

### `"SSRF policy blocked <ip>:<port> (...)"` (Loopback / Private IP)

By design, `loadbench` blocks loopback, RFC1918 private, CGNAT, ULA, and cloud metadata (`169.254.169.254`) targets by default (emitting `SSRF policy blocked <ip>:<port> (<reason>)`).
- For local/staging targets: pass `--allow-loopback` or `--allow-private-cidrs` (and ensure any `--policy` YAML also permits them). Note that `--policy` / `worker` policy configuration errors exit `3`, whereas per-request SSRF blocks during `loadbench run` are recorded in `http_req_failed` and the error ring (triggering exit `1` or `2` if thresholds or `abort_on` trip).

### "unresolved environment variable `'${AUTH_TOKEN}'`" after `loadbench init`

`loadbench init --from-*` intentionally replaces detected secrets (`Authorization`, `Cookie`, API keys) with `${ENV_VAR}` placeholders so secrets are never written to YAML files.
- Export the listed variable(s) before `validate` / `run`, or run `loadbench validate --allow-unresolved-env` in offline syntax checks.

### `EADDRNOTAVAIL` or `TIME_WAIT` Pre-Flight Warning

High-RPS benchmarks closing connections frequently can exhaust ephemeral source ports on Linux/macOS (`~60s` `TIME_WAIT`).
- Prefer HTTP keep-alive reuse (`PoolMode::PerVu` default reuses connections).
- Scale load across multiple hosts/workers using [Distributed Cluster Mode](./distributed-cluster.md) (or configure `PreflightConfig` / `TransportConfig.local_ips` when embedding `loadbench-core`).

### `Generator health warning: dropped_iterations > 0` or `worker_cpu_pct > 85%`

When open-loop arrivals outpace available VUs or CPU, `loadbench` drops iterations rather than silently masking queueing delay (Coordinated Omission) and warns in `loadbench diff` / HTML reports.
- Raise `max_in_flight`, reduce step payload overhead, or distribute load across multiple workers using [Distributed Cluster Mode](./distributed-cluster.md).

### `"unsupported feature ... rebuild with '--features ...' or '--all-features'"` (Exit `3`)

Slim default builds exclude optional `protocols` (`grpc`, `ws`, `sse`), `http3`, `telemetry`, and `scripting` (`hooks`) features.
- Rebuild with the requested flag (e.g. `cargo build --release -p loadbench-cli --all-features`) or install an official release binary (which ships with `--all-features`).

### `telemetry.metrics_server.bind` Non-Loopback Rejection (Exit `3`)

Binding `telemetry.metrics_server.bind` to a non-loopback address (such as `0.0.0.0:9090`) exits `3` unless `--allow-non-loopback-metrics` is passed to `loadbench run`, `schedule`, or `coordinator` (and is always blocked in `loadbench mcp` mode).

### MCP Server Rejects My File Path or Blocks `setup` / `rhai` / `metrics_server`

In `loadbench mcp` mode:
- All file and directory paths (`feeders.path`, `baseline_path`, certs, `grpc.proto_files`, `grpc.descriptor_set`, `grpc.include_paths`, and context-scoped `hooks.*.path` when `--allow-rhai` is enabled) must reside inside `--workspace-root` without symlinks escaping the root (`cap-std` jail; `.proto`/`.binpb` reads are capped at `16 MiB`).
- `setup`/`teardown`, `rhai` (`hooks`), and remote `object_store` URIs require explicit `--allow-setup-teardown`, `--allow-rhai`, and `--allow-object-store` CLI opt-ins; `telemetry.metrics_server` is disabled (`allow_metrics_server: false`), and telemetry collector URLs must satisfy `--policy` / operator CIDRs (`spec.safety.allow_hosts` cannot allowlist collectors).
- Env vars referenced in specs require explicit `--env-allow VAR1,VAR2`.

### Web Dashboard (`loadbench ui`) Exits `3` on `0.0.0.0` or Returns `403`

- Binding non-loopback addresses (`0.0.0.0:9090`) **requires** `--bearer-token <SECRET>` or `LOADBENCH_UI_TOKEN`.
- Mutating routes (`POST /api/scale`, `POST /api/stop`, `tag`, `pin-baseline`) require matching `Host`/`Origin` headers plus the session CSRF token even on `127.0.0.1`.

### Cluster Worker Fails TLS, Feature Parity, or `ProtoBundle` Check

- Passing `--token` to an `http://` coordinator fails unless `--allow-insecure-http` is explicitly supplied.
- When connecting to `https://` with self-signed certs generated by `loadbench certs`, mTLS requires `--ca ./certs/ca.crt`, `--cert ./certs/worker-1.crt`, and `--key ./certs/worker-1.key` (plus optional `--ca-pin <CA_PIN_SHA256>`, matching the coordinator's SANs).
- On `loadbench coordinator --spec`, workers must compile the required optional features (`protocols`, `http3`, `scripting`) or `RegisterWorker` rejects them with a feature-parity error (exit `3`); streamed `ProtoBundle` payloads are capped at `50 MiB` (`--max-bundle-bytes`).

### Local `open_loop_10k_iter_per_sec_sharded_accuracy_and_p99_lag` Test Flake

Running full workspace tests in parallel across 10+ CPU cores can introduce OS timer scheduling jitter on microsecond-accuracy pacer tests.
- Run `RUST_TEST_THREADS=1 just verify` locally (this is also configured in CI).

### Slow Local Docker Builds

The [`Dockerfile`](../Dockerfile) now uses BuildKit cache mounts (`# syntax=docker/dockerfile:1`) and supports `CARGO_PROFILE_RELEASE_LTO=thin` + higher `codegen-units` for non-release CI/local builds while keeping `lto = "fat"` + `codegen-units = 1` for tagged releases. Ensure BuildKit is enabled (`DOCKER_BUILDKIT=1`) when building locally, or run native `cargo build --release -p loadbench-cli --all-features` directly on macOS/Linux.
