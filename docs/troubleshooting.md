# Troubleshooting & FAQ

---

## Exit Codes Quick Lookup

The exit codes `0`, `1`, `2`, `3`, `4`, and `130` are frozen for `v1.x` (see the [v1 Compatibility Guarantee](./compatibility-v1.md)). `0` means pass (including a `compare` verdict of `inconclusive`).

| Code | Diagnosis | How to Fix |
| :--- | :--- | :--- |
| **`1`** | Threshold / check, feeder exhaustion (`error`), `--baseline` / `diff` regression, or significant `compare` regression failed | Inspect printed threshold summary / Markdown diff; increase `--min-samples` if sample noise is too high (`< 100`), or fix upstream regression |
| **`2`** | `abort_on` circuit breaker tripped, LLM cost cap (`--max-cost-usd` / `safety.max_estimated_cost_usd`) reached, or a cluster worker dropped under `--on-worker-drop abort` | Check upstream `5xx` errors in `RunReport.errors`; tune `safety.abort_on.min_samples` (default `20`) if early startup blips trip prematurely; for a cost-cap stop inspect `summary.llm_cost` and raise the cap or lower `max_tokens` / VUs; for a worker drop check worker connectivity or use `--on-worker-drop continue` / `rebalance` |
| **`3`** | Invalid YAML, schema error, unset `${ENV}`, disabled Cargo feature (`UnsupportedFeature`, including `object-store` / `wasm-hooks`), non-loopback `metrics_server.bind` without `--allow-non-loopback-metrics`, invalid `--tls-ca` PEM, invalid Rhai or WASM hook, SSRF/`--policy` violation, unpriced non-loopback LLM model, missing LLM `max_tokens` under an operator / MCP cost cap, external LLM target rejected by `loadbench mcp`, cluster feature-parity mismatch, unreadable baseline, pre-flight failure, invalid CLI arguments, or any `loadbench validate --strict` hygiene warning | Export missing env vars (or use `--allow-unresolved-env` with `validate`), rebuild with `--features <name>` or `--all-features`, pass `--allow-non-loopback-metrics` for non-loopback `/metrics`, check `line:col` schema errors, fix each `--strict` warning by its JSON pointer (see [below](#loadbench-validate---strict-exits-3-with-hygiene-warnings)), or opt in explicitly (e.g. `--allow-loopback`, `--allow-wasm`, `--allow-object-store`) |
| **`4`** | Internal runtime, I/O, or distributed cluster failure | Check coordinator/worker connectivity, file write permissions, and stderr logs |
| **`130`** | Interrupted by `SIGINT` / Ctrl-C on a subcommand that runs load (`run`, `schedule`, `find-limit`, `replay`, `coordinator --spec`), including the Ctrl+C key in the interactive TUI | Expected after a manual Ctrl-C (or a CI job cancellation that sends `SIGINT`); see [below](#run-exits-130-after-ctrl-c) |

---

## Common Issues

### Run Exits `130` After Ctrl-C

Since `v1.0.0`, `SIGINT` (Ctrl-C) exits `130` on every subcommand that runs load: `run`, `schedule`, `find-limit`, `replay`, and `coordinator --spec` (it used to exit `2` for `run`, `schedule`, `find-limit`, and `replay`). On `run`, `schedule`, and `find-limit` the first Ctrl-C starts a graceful stop: new iterations stop and in-flight work and `teardown` drain within `timeouts.graceful_stop`. A second Ctrl-C, or a Ctrl-C that arrives after the run is already stopping for another reason (circuit breaker, cost cap, feeder exhaustion, an operator `q` / `x` stop, or the `find-limit` deadline), forces a hard stop that skips the remaining `teardown`. The exit code is `130` either way. On `replay` the first Ctrl-C stops the replay gracefully and a second one has no extra effect. A circuit-breaker (`abort_on`) or cost-cap abort still exits `2`, and feeder exhaustion with `on_exhausted: error` still exits `1`, even though they also stop the run early.
- If Ctrl-C and a breaker or cost-cap trip happen in the same run, the exit code is `130` and stderr shows `note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)`.
- In the interactive TUI (`--tui`) the Ctrl+C key is an interrupt like `SIGINT` and exits `130`. To stop a run and keep its normal verdict (`0`, `1`, or `2`), press `x` or `q` instead.
- Server modes do not use `130`: `ui`, `worker`, and `coordinator` without `--spec` shut down gracefully and exit `0` on Ctrl-C. `loadbench mcp` has no `SIGINT` handler, so Ctrl-C kills it and the shell reports `130`.
- CI scripts that treated `2` as "interrupted" should match `130` instead, and keep `2` for "aborted by a safety breaker".
- Do not use an interrupted run as a `--baseline` or as a `compare` sample.

### `loadbench validate --strict` Exits `3` With Hygiene Warnings

`--strict` prints one warning per line on stderr as `warning[<rule id>]: <JSON pointer> <message>`, and exits `3` if there is at least one warning (plain `validate` still exits `0` for a valid spec). The full field list and exemptions are in the [v1 Compatibility Guarantee](./compatibility-v1.md#4-loadbench-validate---strict). The rules:
- **`strict/plaintext-url`:** a URL using plaintext `http://`, `ws://`, or `grpc://` to a host that is not loopback. Checked fields include, e.g., the spec `target`, per-step `target` overrides and absolute step URLs (`get`, `post`, ...), `ws.path` / `sse.path`, `auth` `token_url` endpoints, agentic-loop tool handlers (`http.url`, `grpc.target`, MCP `mcp.url`), and telemetry collector `endpoint`s. Loopback is exempt: `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, `localhost`, and `localhost.`. Fix: switch to `https://` / `wss://` / `grpcs://`, or point it at a loopback address for local testing.
- **`strict/plaintext-feeder`:** a remote feeder `path`, or its `object_store.endpoint_url` (for example a MinIO endpoint), fetched over `http://` from a non-loopback host. Fix: serve the file or the object-store endpoint over `https://`, use an authenticated `s3://` / `gs://` / `az://` object-store URI with an `https://` endpoint, or copy the file locally. `https://` and object-store feeder URIs are not flagged, because their integrity cannot be checked offline; local feeder files are never flagged.
- **`strict/deprecated-field`:** never reported in `1.0.0` (no `v0.x` aliases exist); deprecations added later in `1.x` will be reported through this rule.
- Only a placeholder in the **host** hides a URL from the lint: a host that is still an unresolved `${ENV}` or a `{{template}}` is skipped, but `http://api.example.com/${PATH}` (placeholder only in the path, port, or userinfo) still warns. A host that came from a resolved `${ENV}` value is printed as `<redacted>`.
- Specs that use `${ENV}` placeholders need `--allow-unresolved-env` (or the variables exported) so `--strict` can get past env resolution. Every `loadbench` spec in [`examples/`](../examples/) passes `loadbench validate --strict`.

### `install.sh` Fails Verification

- **`SHA256SUMS.txt` mismatch:** the archive's SHA-256 does not match its entry in the release's `SHA256SUMS.txt` (or the archive has no entry). Re-run the installer to rule out a truncated download or a caching proxy; if it persists, do not install the binary, and report it as described in [`SECURITY.md`](../SECURITY.md).
- **`cosign` missing, outdated, or `.bundle` missing:** Cosign verification (`cosign` v3.0.0 or later and `SHA256SUMS.txt.bundle`) is required by default (and with explicit `--require-cosign`). Install or upgrade [`cosign`](https://github.com/sigstore/cosign) to v3.0.0 or later before retrying. Releases cut while the repository was private have no `.bundle` files (signing is gated on a public repository). For offline environments, older `cosign`, or unsigned private-repo releases, pass `--allow-unsigned` to intentionally fall back with a warning to HTTPS + `SHA256SUMS.txt` verification.
- **`cosign` older than v3.0.0 with `--allow-unsigned`:** the installer prints `warning: cosign <version> is older than v3.0.0 ...`, skips the signature check, and installs on the checksum-only path. Upgrade `cosign` to v3.0.0 or later to verify signatures.
- **`cosign verify-blob` fails:** the installer only runs cosign v3.0.0 or later; if a newer cosign release is available, upgrade and retry. Otherwise the bundle does not match `SHA256SUMS.txt` or was not issued to this repository's `release.yml` on `refs/heads/main` (`--certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'`, issuer `https://token.actions.githubusercontent.com`). This always aborts the install, even with `--allow-unsigned`. Treat it as a possible tampering signal and verify manually using [`SECURITY.md`](../SECURITY.md).
- **Download timed out (`curl exit 28`):** every installer download is bounded (`--connect-timeout 20`, `--max-time 600`), and a timeout aborts the install instead of skipping a check. Retry on a faster connection, or download the release assets manually and verify them as described in [`SECURITY.md`](../SECURITY.md).
- **`LOADBENCH_REPO` is set:** the installer refuses to download from a repository other than `rkl1975/loadbench` unless you also pass `--allow-custom-repo`. Unset the variable (`unset LOADBENCH_REPO`), or, for a mirror of the official `rkl1975/loadbench` releases, run `LOADBENCH_REPO=<owner>/<repo> bash install.sh --allow-custom-repo`. The Cosign signer identity stays pinned to the official release workflow, so the bundle of a fork that signs its own releases fails Cosign verification; `--allow-custom-repo` is not a way to install fork builds.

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

Slim default builds exclude optional `protocols` (`grpc`, `ws`, `sse`), `http3`, `telemetry`, `scripting` (`hooks`), and `llm` (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) features.
- Rebuild with the requested flag (e.g. `cargo build --release -p loadbench-cli --all-features`) or install an official release binary (which ships with `--all-features`).

### `telemetry.metrics_server.bind` Non-Loopback Rejection (Exit `3`)

Binding `telemetry.metrics_server.bind` to a non-loopback address (such as `0.0.0.0:9090`) exits `3` unless `--allow-non-loopback-metrics` is passed to `loadbench run`, `schedule`, or `coordinator` (and is always blocked in `loadbench mcp` mode).

### MCP Server Rejects My File Path or Blocks `setup` / `rhai` / `metrics_server`

In `loadbench mcp` mode:
- All file and directory paths (`feeders.path`, `baseline_path`, certs, `grpc.proto_files`, `grpc.descriptor_set`, `grpc.include_paths`, and context-scoped `hooks.*.path` when `--allow-rhai` is enabled) must reside inside `--workspace-root` without symlinks escaping the root (`cap-std` jail; `.proto`/`.binpb` reads are capped at `16 MiB`).
- `setup`/`teardown`, `rhai` (`hooks`), and remote `object_store` URIs require explicit `--allow-setup-teardown`, `--allow-rhai`, and `--allow-object-store` CLI opt-ins; `telemetry.metrics_server` is disabled (`allow_metrics_server: false`), and telemetry collector URLs must satisfy `--policy` / operator CIDRs (`spec.safety.allow_hosts` cannot allowlist collectors).
- Env vars referenced in specs require explicit `--env-allow VAR1,VAR2`.

### MCP Server Rejects an LLM Spec ("external LLM endpoints are disabled in MCP mode")

`loadbench mcp` only accepts LLM specs (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) whose requests dial a loopback model server (`127.0.0.1`, `::1`, `localhost`). The error names the step's JSON pointer and host.
- Point the spec at a local server (vLLM, Ollama, llama.cpp) and start the server with `--allow-loopback`, or
- have the operator restart it with `--allow-external-llm --max-cost-usd <USD>` (a `--policy` `max_estimated_cost_usd` also counts; a cap inside the spec does not), and set a literal `max_tokens` on every external LLM request. Templated targets such as `${LLM_BASE_URL}`, and templated `sse.path` values that do not start with `/`, count as external.
- Under that operator cap, `run_test` / `find_limit` also exit `3` with "the operator policy has no `pricing` entry for model ..." until the operator's `--policy` file prices the model (or `"*"`); the caller's spec `pricing` alone cannot price calls against the operator cap.
- `loadbench mcp --allow-external-llm` without any operator cost cap exits `3` at start-up.

### LLM Run Exits `3`: "no pricing for model ... on non-loopback LLM target"

The built-in pricing table is intentionally empty. Add a `pricing:` entry for the model (or `"*"`) with `input_per_1m` / `output_per_1m` (USD per 1M tokens), or have the operator supply `pricing` in `--policy`. Loopback targets need no pricing (`$0`).

### Web Dashboard (`loadbench ui`) Exits `3` on `0.0.0.0` or Returns `403`

- Binding non-loopback addresses (`0.0.0.0:9090`) **requires** `--bearer-token <SECRET>` or `LOADBENCH_UI_TOKEN`.
- Mutating routes (`POST /api/scale`, `POST /api/stop`, `tag`, `pin-baseline`) require matching `Host`/`Origin` headers plus the session CSRF token even on `127.0.0.1`.

### Cluster Worker Fails TLS, Feature Parity, or `ProtoBundle` Check

- Passing `--token` to an `http://` coordinator fails unless `--allow-insecure-http` is explicitly supplied.
- When connecting to `https://` with self-signed certs generated by `loadbench certs`, mTLS requires `--ca ./certs/ca.crt`, `--cert ./certs/worker-1.crt`, and `--key ./certs/worker-1.key` (plus optional `--ca-pin <CA_PIN_SHA256>`, matching the coordinator's SANs).
- On `loadbench coordinator --spec`, workers must compile the required optional features (`protocols`, `http3`, `scripting`, `llm`, `wasm-hooks`, `object-store`) or `RegisterWorker` rejects them with a feature-parity error (exit `3`); streamed `ProtoBundle` payloads are capped at `50 MiB` (`--max-bundle-bytes`).

### Cluster RPC Fails `PermissionDenied` After Upgrading to `v0.8` ("regenerate with `loadbench certs`")

Certificates from `v0.7` have no `OU` and are rejected under mTLS. Re-run `loadbench certs` (add `--operators <name>` for dashboard/TUI/operator control), redistribute the new PEMs and CA pin. Other causes: a worker cert whose `CN` differs from `--worker-id` (use the shared `loadbench-worker-pool` cert plus the session token instead), or a control call (`ui --attach`, `ScaleRate`, `Pause`) made with a worker cert instead of an `OU=loadbench-operator` cert. Valid cert names are `[A-Za-z0-9._-]` and `ca` / `coordinator` are reserved.

### `coordinator --ui-bind` / `ui --attach` Refuses to Start or Shows an Empty Error Tail

- A non-loopback `--ui-bind` requires `--ui-bearer-token` (or `LOADBENCH_UI_TOKEN`) or OIDC (`--oidc-issuer` / `--jwks-url` / `--oidc-audience`), plus TLS (`--ui-tls-cert` / `--ui-tls-key`) unless `--ui-allow-insecure-http` is passed; open token-authenticated dashboards as `https://host:port/#token=<TOKEN>`. Add custom hostnames with `--ui-allow-hosts`.
- `ui --attach` requires `--ca`, an **operator** `--cert` / `--key`, and `--ca-pin <SHA256>` (all four are mandatory; missing any exits `3`).
- In cluster mode the error tail (`recent_errors`) is empty by design (workers do not ship error records), and a long pause is never auto-aborted: use Resume or Stop.

### Kubernetes Operator: `LoadTest` Stuck in `Pending` or `Failed`

- `kubectl describe loadtest <name>` shows the `message`. `Failed` on creation usually means the spec violated the operator policy (`workers` outside `1..=1000`, `workers * 1 rps` above `max_rps`, `workers` above `max_in_flight`, a `policyConfigMapRef` trying to widen the ceiling, or a `spec.image` value that is not an exact operator-approved immutable digest).
- `Pending` with `clusterRef` means another `LoadTest` currently holds the warm pool (`LoadTestCluster` phase `Busy`).
- The CRDs must be applied by a cluster admin first (`kubectl apply -f deploy/operator/crds.json`); the operator's namespaced RBAC cannot create them. The operator policy ConfigMap is immutable: create a new one and update `--operator-policy-configmap` instead of editing it.

### Local `open_loop_10k_iter_per_sec_sharded_accuracy_and_p99_lag` Test Flake

Running full workspace tests in parallel across 10+ CPU cores can introduce OS timer scheduling jitter on microsecond-accuracy pacer tests.
- Run `RUST_TEST_THREADS=1 just verify` locally (this is also configured in CI).

### Slow Local Docker Builds

The [`Dockerfile`](../Dockerfile) now uses BuildKit cache mounts (`# syntax=docker/dockerfile:1`) and supports `CARGO_PROFILE_RELEASE_LTO=thin` + higher `codegen-units` for non-release CI/local builds while keeping `lto = "fat"` + `codegen-units = 1` for tagged releases. Ensure BuildKit is enabled (`DOCKER_BUILDKIT=1`) when building locally, or run native `cargo build --release -p loadbench-cli --all-features` directly on macOS/Linux.

---

## M9 Troubleshooting: WASM Hooks, Object-Store Feeders & Enterprise Auth (`v0.9.0`)

### WASM Hook Validation & Runtime Errors (Exit `3`)

- **Feature disabled (`UnsupportedFeature`):** `wasm-hooks` is **not** in the default slim build. Rebuild with `--features wasm-hooks` (or `--all-features`) or use the official release binary. In cluster mode, every worker must also be compiled with `wasm-hooks` (`CompiledFeatures.wasm_hooks`) or `RegisterWorker` rejects the worker.
- **Module size limit (`4 MiB` `wasm_path`, `1 MiB` `wasm_inline`):** `wasm_path` modules are capped at `4 MiB` (`4 * 1024 * 1024` bytes) uniformly across `loadbench validate`, `loadbench run`, `loadbench mcp --allow-wasm`, and cluster `StreamWasmBundle` (streamed in `256 KiB` SHA-256-verified chunks); decoded `wasm_inline` base64 modules are capped at `1 MiB` (`1024 * 1024` bytes). Strip debug/custom sections (e.g. `wasm-opt -Oz --strip-debug`) if a module exceeds `4 MiB`.
- **ABI v1 / structural rejection (`validate_spec_wasm_hooks` / `WasmModuleRejected`):** Modules must export `before_request: () -> i32` and/or `after_response: () -> i32` returning `0`, export linear `memory` when using pointer-taking host imports, declare **no `start` function**, and import only from the `"loadbench"` host module (no WASI, filesystem, socket, env, or clock/random imports). Linear memory is capped at `16 MiB` and tables at `1024` elements (`<= 2` tables).
- **Fuel exhaustion or host-call error at runtime (`RunnerError::WasmHook` -> exit `3`):** Guest instructions and host calls (`1 + ceil(input/64) + ceil(output/64)` fuel) share `min(OperatorPolicy.max_hook_operations, spec.hooks.max_operations)` (`1..=10_000`). Raise `hooks.max_operations` (within `--policy`), avoid large allocations or >`64 KiB` header/body strings, and ensure headers contain no CR, LF, or NUL bytes.
- **MCP `--allow-wasm` rejections:** `loadbench mcp` rejects WASM hooks unless `--allow-wasm` is set (`WasmDisabled`). `--allow-wasm` does not enable Rhai hooks (`--allow-rhai` is separate), hybrid `{ path, wasm_path }` objects are always rejected, and `wasm_path` must stay inside `--workspace-root` (`WorkspaceJail`).

### Object-Store Feeder, `.idx` Sidecar & SSRF/Auth Errors

- **`--features object-store` / `CompiledFeatures.object_store`:** Specs using `s3://`, `gs://`, `az://`, `http://`, or `https://` feeder URIs or `feeders.*.object_store` fail fast with exit `3` on slim builds compiled without `object-store` (and cluster workers built without `object-store` are rejected for specs that require it).
- **MCP `--allow-object-store`:** Remote feeder URIs in `loadbench mcp` require `--allow-object-store` (`ObjectStoreDisabled`). `credentials_file` must still be a jailed local file inside `--workspace-root`, and host `AWS_*`/`GCP_*`/`AZURE_*` env vars remain hidden unless explicitly listed in `--env-allow`.
- **Credential & `region` rules:** `object_store.credentials` values (other than `source`) must be exact `${ENV_VAR}` placeholders (literal secrets fail validation). `aws_sigv4.region` / `object_store.region` must match `^[A-Za-z0-9-]+$`. `credentials: imds` fails closed unless `--policy` sets `cidrs.allow_metadata: true`.
- **`.idx` sidecar & compression errors:** Remote Range splitting rejects `.gz`/`.zst` datasets with exit `3`. For remote URIs with `?query` or `#fragment`, `loadbench` probes `<path>.idx?query#fragment` (before `?`/`#`); a `404` falls back to Range GET indexing in single-node mode (or fails closed for sharded `unique`/`per_vu` cluster runs, which require a pre-built `.idx` from `loadbench index`), whereas `401`/`403`/`5xx`/TLS/SSRF errors fail immediately rather than falling back silently.

### Cluster mTLS Rotation, AWS SigV4 & OIDC/RBAC Errors

- **`mtls_client_rotation` in cluster & MCP modes:** In cluster runs, the coordinator reads/watches `client_cert` and `client_key` and streams PEM updates over `SecretSet` / `SecretSetUpdate` (workers do not read coordinator host paths). If a rotation hits a torn write on disk, `RotatingClientCert` retains the prior `CertifiedKey` and retries cleanly on the next poll interval or `SIGHUP`. In `loadbench mcp`, `mtls_client_rotation` pre-loads the jailed PEM once at run start and does not watch disk files mid-run.
- **`aws_sigv4` validation & cluster preloading:** `role_arn` and `web_identity_token_file` are only valid when `credentials: web_identity` (rejected otherwise at config validation). In cluster mode, static `aws_sigv4` secrets and `web_identity_token_file` bytes are preloaded on the coordinator and delivered via `SecretSet`; STS `AssumeRoleWithWebIdentity` uses `POST` form bodies so tokens never appear in URLs.
- **OIDC / JWKS (`401` / `403` / exit `3`):** `--oidc-issuer`, `--jwks-url` (mandatory; no OIDC discovery), and `--oidc-audience` must be provided together. Non-loopback `--jwks-url` values must use `https://`, and OIDC on `loadbench ui` / `coordinator --ui-bind` requires TLS (`--tls-cert`/`--tls-key` or `--ui-tls-cert`/`--ui-tls-key`) unless `--allow-insecure-http` / `--ui-allow-insecure-http` is passed. Only `RS256`, `ES256`, and `EdDSA` tokens with `exp` (`<= 60s` leeway) and matching JWK `kty`/`use`/`alg` are accepted (`401` on invalid/expired token, `403` on insufficient role, `400` on duplicate `Host`/`Origin`).
