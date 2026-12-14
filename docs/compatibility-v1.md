# v1 Compatibility Guarantee

`loadbench` `v1.0.0` freezes its public contracts ([ADR-0016](./adr/0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md)). Every `1.x` release keeps them backward compatible: a spec, report consumer, or CI script written against `v1.0.0` keeps working unchanged on any later `1.x`. Breaking changes are only allowed in a new major contract (spec `version: "2"`, `loadbench` `2.0`).

Contract tests enforce these surfaces in CI:

- `crates/loadbench-cli/tests/integration/m10_contract.rs`: spec schema identity, `validate --strict`, the example specs, and the `SIGINT` / circuit-breaker exit codes.
- `crates/loadbench-report/tests/v1_contract.rs`: `RunReport`, NDJSON, JUnit, and Markdown shapes.
- `crates/loadbench-cli/src/exit_codes.rs`: the exit-code table and its precedence rules.

---

## 1. Frozen surfaces

| Surface | Frozen identity | Where |
| :--- | :--- | :--- |
| Spec schema | `$id: https://loadbench.dev/schemas/v1.json`, `version` enum `["1"]` | [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json) (embedded verbatim in the binary) |
| Run report JSON | `RunReport` `schema_version: "1.0"` (`loadbench_report::SCHEMA_VERSION`) | `--output-json`, `--runs-dir`, `diff`, `compare`, `report` |
| NDJSON time series | One JSON object per line with `timestamp_ms`, `timestamp`, `http_reqs`, `http_req_failed`, `rps`, `p50_ms`, `p95_ms`, `p99_ms`, `active_vus`, `dropped_iterations`, `worker_cpu_pct`, `error_snippet` | `loadbench_report::ndjson` |
| JUnit XML | `<?xml version="1.0" encoding="UTF-8"?>` prolog and a `<testsuites name="loadbench…">` root (`loadbench` for run summaries, `loadbench-diff` with a `baseline_diff` suite for diffs, `loadbench-compare` with a `statistical_compare` suite for `compare`) | `diff --format junit`, `run --baseline … --diff-format junit`, `compare --format junit`, `loadbench_report::junit` |
| Markdown | `## Loadbench Run Summary` / `## Loadbench Baseline Diff: PASS\|FAIL` headers | `diff --format markdown` (default), `run --baseline`, `loadbench_report::markdown` |
| CLI exit codes | `0`, `1`, `2`, `3`, `4`, `130` (see [§3](#3-cli-exit-codes)) | every subcommand; `130` on the load-running subcommands (scope: [§3](#3-cli-exit-codes)) |
| `validate --strict` | rule ids `strict/plaintext-url`, `strict/plaintext-feeder`, `strict/deprecated-field`; output format (see [§4](#4-loadbench-validate---strict)) | `loadbench validate --strict` |

`RunReport` readers reject any `schema_version` other than `"1.0"`, so a report written by any `1.x` release is readable by every other `1.x` release.

## 2. The `1.x` policy: additive only

Allowed in a `1.x` minor release:

- New **optional** spec fields (and new `kind` / executor / step values) whose absence keeps today's behavior. Existing specs keep validating with the same verdict.
- New **optional** `RunReport` / NDJSON fields. They are omitted or defaulted when absent, so `1.0` readers keep working, and `schema_version` stays `"1.0"`.
- New subcommands and flags whose defaults keep today's behavior.
- New `validate --strict` rules. `--strict` is an opt-in hygiene gate, so a new rule can make a previously clean spec warn. Plain `validate` never changes its verdict for a spec it accepted.

Not allowed before `2.0` / spec `version: "2"`:

- Removing or renaming a spec field, an enum value, a report key, an NDJSON key, or a CLI flag.
- Changing the type, unit, or meaning of an existing field (for example milliseconds to seconds).
- Making an optional field required, or rejecting a spec that `v1.0.0` accepted (security fixes excepted, see below).
- Changing the meaning of an exit code.

**Security exception:** a fix for a vulnerability (for example an SSRF bypass) may reject a spec or flag that was previously accepted. Such a change is called out in the release notes.

### Deprecation policy

A field, value, or flag that will go away in `2.0` is first **deprecated** in a `1.x` minor:

1. It keeps working with unchanged behavior for the rest of `1.x`.
2. `loadbench validate --strict` warns about it (`strict/deprecated-field`) for **at least one minor release** before `2.0` removes it, naming the release that deprecated it and the replacement.
3. The release notes and this page list it.

**Currently deprecated: none.** `v1.0.0` has no legacy `v0.x` aliases (`serde(alias)`) in the spec, so the deprecation list (`loadbench_core::config::strict::DEPRECATED_FIELDS`) is empty. The lint plumbing is in place and tested.

## 3. CLI exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Pass (also `compare` `inconclusive`) |
| `1` | Threshold / check failure, feeder exhausted (`on_exhausted: error`), `diff` or inline `--baseline` regression, significant `compare` regression, `find-limit` `failed_at_start` |
| `2` | Run aborted by a safety stop: circuit breaker (`safety.abort_on`), LLM cost cap (`--max-cost-usd` / `max_estimated_cost_usd`), cluster `--on-worker-drop abort` |
| `3` | Configuration, schema, policy, SSRF, preflight, unsupported Cargo feature, invalid CLI arguments, or `validate --strict` warnings |
| `4` | Internal, I/O, or cluster error |
| `130` | Interrupted by `SIGINT` / Ctrl-C (`128 + 2`) on every subcommand that runs load: `run`, `schedule`, `find-limit`, `replay`, and `coordinator --spec`, including Ctrl+C pressed in the interactive TUI. Server modes differ (see the rules below) |

Rules:

- **`SIGINT` wins.** If a `SIGINT` arrives during a run that also tripped the circuit breaker or the LLM cost cap, exited because a feeder was exhausted, or failed thresholds, the exit code is `130`. The `RunReport` has no field that records a breaker or cost-cap trip, so when a `2` is superseded `run`, `schedule`, `find-limit`, and `coordinator --spec` print one note on stderr: `note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)`.
- On `run`, `schedule`, and `find-limit` the first `SIGINT` starts a graceful stop: `teardown` runs and `--output-json` / `--runs-dir` reports are still written. A second `SIGINT` — or a `SIGINT` that arrives after the run is already stopping (circuit breaker / cost cap / feeder exhaustion / operator `q`/`x` / `find-limit` deadline) — forces a hard stop that skips remaining teardown. The exit code is `130` either way. `coordinator --spec` stops the cluster run on the first `SIGINT` and still runs `teardown`. On `replay` the first `SIGINT` stops the replay gracefully and a second one has no extra effect.
- `SIGINT` is detected from the run's shutdown signal (`ShutdownSignal::sigint_triggered()`), never from report flags. A circuit-breaker trip therefore stays `2` and feeder exhaustion stays `1`.
- **Interactive TUI (`--tui`):** the TUI reads the keyboard in raw mode, so the Ctrl+C key is handled as a `SIGINT` (in `run --tui` the first press stops gracefully and the second hard-stops) and the run exits `130`. A `kill -INT` sent while the TUI is active is handled the same way. The `q` and `x` keys are operator stops: the run ends and exits by its results (`0`, `1`, or `2`).
- `run --repeat`: `SIGINT` during a run or a `--cooldown` exits `130` without starting the next run.
- `schedule`: `SIGINT` during a run or while waiting for the next cron trigger exits `130`. A genuine interrupt dispatches no webhook alert.
- `find-limit`: `SIGINT` during a probe or a cooldown exits `130` without starting another probe. A circuit-breaker abort of a probe exits `2`.
- `replay`: `SIGINT` exits `130`. A stop at the operator `max_duration` exits `0`.
- `coordinator --spec`: `SIGINT` (also one received while waiting for `--min-workers`, during setup, or as the TUI's Ctrl+C key) exits `130`. An operator stop (`Stop` RPC, dashboard, TUI `q` / `x`) exits `0`, before or after dispatch (the coordinator evaluates no thresholds). Only a circuit-breaker trip, the LLM cost cap, or `--on-worker-drop abort` exits `2`; losing every worker mid-run under `continue` / `rebalance` is a cluster error (`4`).
- Invalid CLI arguments exit `3`. clap's default `2` is remapped, because `2` is reserved for safety aborts.
- **Server modes are outside the `130` rule:** `ui`, `worker`, and `coordinator` without `--spec` treat Ctrl-C as a graceful shutdown and exit `0`. `mcp` installs no `SIGINT` handler, so Ctrl-C kills it with the default signal action (shells report `130`).

The full per-subcommand detail is in the [CLI Reference](./cli-reference.md#exit-codes).

## 4. `loadbench validate --strict`

`--strict` runs hygiene lints on a spec that is already valid. Each warning is printed to **stderr** on its own line:

```text
warning[<rule id>]: <JSON pointer> <message>
```

```text
$ loadbench validate --strict loadbench.yaml
warning[strict/plaintext-url]: /scenarios/0/steps/1/get uses plaintext http:// to non-loopback host plain.example.com
warning[strict/plaintext-feeder]: /feeders/users/path uses plaintext http:// to non-loopback host data.example.com
$ echo $?
3
```

- Any warning makes the command exit `3`, and nothing is printed on stdout. With no warnings it prints `valid: <path>` and exits `0`.
- An invalid spec fails exactly as plain `validate` does (exit `3`, no strict warnings).
- Plain `validate` (without `--strict`) is unchanged: exit `0` when valid, `3` when invalid.
- `--strict` composes with `--allow-unresolved-env`.
- Messages print only the scheme and host, never userinfo, port, path, or query. A host that came, wholly or partly, from a resolved `${ENV}` value is printed as `<redacted>` (matched case-insensitively, including when the variable held the whole URL).
- Control characters in JSON-pointer segments (for example a newline in a feeder name) and invisible Unicode format characters (bidi overrides such as U+202E, zero-width characters, U+2028/U+2029) are printed escaped (`\n`, `\u{202e}`), so each warning stays on one line and reads as written.
- URLs without a placeholder are parsed with the WHATWG URL rules the runtime uses, so the linted host is the host that would be dialled: `http://evil.example\@127.0.0.1/` warns about `evil.example`, extra slashes collapse (`http:///api.example.com` warns about `api.example.com`), and internationalized hosts are reported in punycode (`http://müller.de` warns about `xn--mller-kva.de`). A URL that cannot be parsed at all is not linted by `--strict`.

### Rules

**`strict/plaintext-url`:** an `http://`, `ws://`, or `grpc://` URL whose host is not loopback, in any of these fields:

| Field (JSON pointer) | Kind |
| :--- | :--- |
| `/target` | spec target / base URL |
| `<step>/target` | per-step base URL override |
| `<step>/get`, `post`, `put`, `patch`, `delete`, `head` (absolute URLs only) | step URL |
| `<step>/ws/path`, `<step>/sse/path` (absolute URLs only) | WebSocket / SSE / GraphQL / LLM endpoint |
| `<step>/sse/agentic_loop/tool_handlers/<name>/http/url` | agentic tool-handler endpoint |
| `<step>/sse/agentic_loop/tool_handlers/<name>/grpc/target` | agentic tool-handler gRPC base URL |
| `<step>/sse/agentic_loop/tool_handlers/<name>/mcp/url` | MCP endpoint |
| `/auth/oauth2_client_credentials/token_url`, `/auth/jwt_assertion/token_url` | token endpoint (client credentials and assertions are sent here) |
| `/telemetry/otlp/endpoint`, `/telemetry/prometheus_remote_write/endpoint` | telemetry collector |

`<step>` is any of `/setup/<i>`, `/teardown/<i>`, `/auth/step`, and `/scenarios/<i>/steps/<j>`. A plaintext gRPC target is covered whether it is written as `http://` (h2c) or `grpc://`; a `grpc://` URL is reported as `grpc://`.

**`strict/plaintext-feeder`:** a **remote** feeder fetched over plaintext `http://` to a non-loopback host, in `/feeders/<name>/path` or `/feeders/<name>/object_store/endpoint_url` (for example a MinIO endpoint).

**`strict/deprecated-field`:** a field from the deprecation list is present. The list is empty in `v1.0.0` (see [§2](#deprecation-policy)).

### Exemptions and unknown hosts

- **Loopback is exempt:** `127.0.0.0/8` (for example `127.0.0.5`), `::1` (`[::1]`), IPv4-mapped loopback `::ffff:127.0.0.0/104` (for example `[::ffff:127.0.0.1]`), and `localhost` (case-insensitive, also with a trailing dot: `localhost.`). Local model servers and mocks like the `examples/llm-*.yaml` `http://127.0.0.1:…` targets pass. Only the names `localhost` and `localhost.` are exempt, not `*.localhost` or `localhost.example.com`.
- TLS schemes (`https://`, `wss://`, `grpcs://`), relative paths, local feeder files, and `s3://` / `gs://` / `az://` feeder URIs never warn.
- **Unknown hosts are not warned about.** Only a placeholder in the **host** makes a URL unknown: a host that is still an unresolved `${ENV}` placeholder under `--allow-unresolved-env`, a host that contains a `{{template}}`, or a value whose scheme is itself a placeholder (for example `${TARGET_URL}`). A placeholder only in the userinfo, port, or path does not: `http://${USER}@api.example.com/`, `http://api.example.com:${PORT}/`, and `http://api.example.com/${PATH}` all warn, because the host is a literal non-loopback name. Resolved `${ENV}` values are linted like literals (and redacted in the message).
- Fields not listed above are not linted. This includes request headers and bodies, `telemetry.metrics_server.bind` (a listen address), and the URLs inside recorded `replay` traces (replay sends them to `--target` by default, and every final URL is checked by the SSRF policy).

### Not in v1: remote feeder integrity pinning

ADR-0016 also mentions "unpinned remote feeders". The v1 schema has no field that pins a remote feeder's content (no version, ETag, or SHA-256), and adding one would change the schema in the release that freezes it. So:

- `--strict` does **not** warn about remote `s3://`, `gs://`, `az://`, or `https://` feeders. Their integrity cannot be verified offline.
- `--strict` does **not** check for a local `<path>.idx` sidecar. Local feeders never read one; they build row offsets in memory.
- Integrity pinning for remote feeders (an additive optional `object_store.sha256` field, with an ETag / sidecar check) is planned for **`1.1`**.

## 5. Where the contract lives

- Spec schema: [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json); field reference in the [YAML Reference](./yaml-reference.md).
- CLI flags and exit codes: the [CLI Reference](./cli-reference.md).
- Design record: [ADR-0016](./adr/0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md).
