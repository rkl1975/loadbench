# Security & Safety Architecture

`loadbench` treats untrusted scenario YAML files, feeder datasets, remote HTTP redirects, and AI/MCP invocations as potentially adversarial inputs. Every safety control defaults to **deny** and can only be narrowed by a scenario.

---

## Security Request Pipeline

```mermaid
flowchart TD
    PolicyFile["Read-Only --policy YAML"] --> Intersect["OperatorPolicy ∩ CLI Flags ∩ spec.safety"]
    CLI["CLI Safety Flags"] --> Intersect
    Spec["Untrusted loadbench.yaml"] --> Intersect
    Intersect --> DNS["DNS Lookup (hickory-resolver)"]
    DNS --> Canon["Canonicalize IPv4-mapped IPv6\n(::ffff:127.0.0.1 -> 127.0.0.1)"]
    Canon --> CIDR{"SSRF CIDR Policy\nDefault: Block Loopback, RFC1918,\nCGNAT, ULA, 169.254/16 Metadata"}
    CIDR -- Blocked --> Reject["Block Dial Before Connect\nLog SsrfBlockReason"]
    CIDR -- Allowed --> Limiter["Non-Blocking governor MaxRpsLimiter\n(Wait-Free Burst Shed)"]
    Limiter --> Dial["Pin Validated SocketAddr on Every Dial & Redirect"]
    Dial --> Redact["Redactor + EphemeralTaintGuard\nScrub Logs, Error Ring & Reports"]
```

---

## 1. Immutable Operator Safety Policy (`--policy`)

Operators and CI runners pass a read-only `--policy` file ([`examples/operator-policy.yaml`](../examples/operator-policy.yaml)) alongside any scenario:

```yaml
allow_hosts:
  - "staging.example.com"
  - "*.staging.internal"
max_rps: 200
max_in_flight: 100
max_hook_operations: 5000
allow_idp_hosts:         # extra OIDC/JWKS hosts besides --oidc-issuer / --jwks-url (exact or *.domain)
  - "login.staging.internal"
max_duration: 1800        # whole seconds; caps find-limit budgets, replay and run --repeat (0 rejected)
max_estimated_cost_usd: 25.0   # LLM spend cap in USD (stored as exact nano-USD; NaN/Inf/<= 0 rejected)
pricing:                  # LLM pricing floors, USD per 1M tokens ("*" = any model)
  "*": { input_per_1m: 1.0, output_per_1m: 4.0 }
cidrs:
  allow_loopback: false
  allow_private_cidrs: false
  allow_metadata: false
  allow_proxy_env: false
```

### Intersection Rules ([`safety/policy.rs`](../crates/loadbench-core/src/safety/policy.rs))

- **Strict schema (`#[serde(deny_unknown_fields)]`):** Typos or unknown keys in `--policy` fail immediately with exit `3` (`max_hook_operations: 0` and `max_duration: 0` are also rejected; `max_duration` takes whole seconds, not duration strings).
- **Monotonic narrowing (`operator_policy ∩ cli ∩ spec.safety`):**
  - `max_rps` = `min(policy, cli, spec)` (`0` sheds all traffic).
  - `max_in_flight` = `min(policy, cli, spec)`.
  - `max_hook_operations` = `min(policy, spec.hooks.max_operations).clamp(1, 10_000)` (caps Rhai execution per hook invocation).
  - `max_duration` = `min(policy, cli)` in whole seconds (`loadbench mcp --max-duration`); spec YAML cannot set or widen it. It bounds the `find-limit` total budget (together with `--max-total-duration`; a probe's graceful drain never extends past it), stops a `replay` when it elapses (CLI and MCP), and stops `run --repeat` from starting further repeats.
  - `max_estimated_cost_usd` = `min(policy, --max-cost-usd, spec.safety.max_estimated_cost_usd)`, stored as `Option<u64>` nano-USD (see [LLM cost guardrails](#llm-cost-guardrails---features-llm)).
  - `allow_hosts` = normalized pattern intersection (`EffectivePolicy::is_host_allowed` and `SsrfPolicy::validate_host` share identical semantics: unrestricted when omitted everywhere, pattern-matched when restricted, and fail-closed via `deny_all_hosts` when explicit lists are empty or disjoint).
  - `cidrs.*` = logical `AND` (disjoint `allow_loopback_ports` closes `allow_loopback`; `allow_private_cidrs: true` **never** implies `allow_metadata: true`).
- **Non-blocking `MaxRpsLimiter`:** Uses `governor` wait-free `check()`, immediately shedding excess traffic and incrementing `policy_throttled_total` without distorting latency histograms. Assert `policy_throttled_total == 0` in CI thresholds to catch over-throttled runs.

### Capacity & Replay Guardrails (`v0.7.0`, [ADR-0013](./adr/0013-m7-capacity-discovery-regression-gates-and-replay.md))

- **`find-limit` cost caps:** every probe rate is clamped to `min(--max-rate, max_rps)`; at most `--max-probes` probes run; a probe starts only if it fits the remaining `min(--max-total-duration, max_duration)` budget, so a search can never scale a target past the operator ceiling or run unbounded.
- **`replay` sanitization (default-on):** strips every sensitive header (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `x-api-key`, `x-auth-token`, `x-otlp-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`, `private-token`, `x-csrf-token`, `x-xsrf-token`, every `x-amz-*` including `x-amz-security-token`, and every `x-ms-*`), every sensitive query parameter, the `_method` override parameter, and URL userinfo, unless `--preserve-auth` is passed. Method-override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) are always dropped so a replayed `GET` cannot become a mutation server-side. `--speed` is bounded to `0.001`–`1000`. The same header set is redacted from reports (`taint::is_sensitive_header_name`).
- **`replay` mutation gate:** only `GET`, `HEAD`, and `OPTIONS` are sent by default; every other method is skipped and counted unless `--allow-mutations` is passed.
- **`replay` host rebasing & SSRF:** recorded URLs are rebased onto `--target` (only the path and query are kept, so scheme-relative `//host` cannot escape). `--replay-recorded-hosts` requires an allow-hosts list. Every final URL passes `SsrfPolicy` before DNS and again on resolved addresses.
- **MCP:** the `replay` tool and `kind: replay` specs are jailed to `--workspace-root`, default `allow_mutations: false`, honor the operator `max_in_flight` ceiling (a zero cap fails closed rather than sending traffic), and reject `preserve_auth: true` and `replay_recorded_hosts: true`. `find_limit` is clamped to the operator `max_rps` and `--max-duration`.

### Cluster Control-Plane Authorization & Operator Hardening (`v0.8.0`, [ADR-0014](./adr/0014-m8-live-control-plane-k8s-operator-and-tui.md))

- **Role-separated mTLS:** `loadbench certs` stamps an `OU` on every leaf (`loadbench-worker`, `loadbench-operator`; the coordinator cert is server-only). Control RPCs (`ObserveCluster`, `ScaleRate`, `Pause`, `Resume`, `Stop`) need `OU=loadbench-operator`; worker RPCs need `OU=loadbench-worker` with `CN == worker_id`, or the shared pool cert `CN=loadbench-worker-pool` plus a per-session token (random 32 bytes, bound to the cert fingerprint, constant-time verified, re-checked on every stream message). Certs without an `OU` (`v0.7`) are rejected: regenerate with `loadbench certs`. See [Distributed Cluster](./distributed-cluster.md#role-separated-authorization-mtls).
- **Cert name validation:** names are limited to `[A-Za-z0-9._-]`, no leading dot, no duplicates, `ca` / `coordinator` reserved, so a worker name cannot traverse paths or overwrite the CA/coordinator key.
- **Clamped control:** `ScaleRate`, TUI/dashboard rate changes, and `Pause`/`Resume` honour the operator `--policy`; rates are clamped to `max_rps`, and `NaN`/`inf`/non-positive overrides are rejected.
- **Redacted live telemetry:** the error tail carries only redacted messages (no headers or bodies, truncated to 512 chars); bearer tokens and join tokens have redacted `Debug` output and certificate structs never print key material.
- **Operator (`loadbench-operator`):** namespaced least-privilege `Role`, immutable policy ConfigMap that a `LoadTest` may only narrow, exact operator-approved immutable digests for any `spec.image` override (empty by default), Pod Security `restricted` pods with no ServiceAccount token, default-deny `NetworkPolicy` in the canonical install path, per-run mTLS Secrets, and `Lease` leader election. See [Distributed Cluster §6](./distributed-cluster.md#6-kubernetes-operator-loadbench-operator).
- **Operator scenario file assets (design status):** [ADR-0022](./adr/0022-strict-operator-asset-boundary.md) (`Proposed`) defines the SEC-002 strict asset boundary: explicit additive `LoadTest.spec.assetRefs`, read-only projected ConfigMap/Secret keys under `/etc/loadbench/assets` on the coordinator, capability-based `cap-std` path enforcement rather than string canonicalization, rejection of absolute paths, traversal, symlink escapes, `/proc`, control-plane TLS paths, `file://`, and undeclared paths, zero scenario asset mounts on workers, credential files read only on the coordinator and distributed only through tainted secret channels when worker authentication requires them, local feeder bytes distributed through the authenticated SHA-256-verified bundle channel, and a deterministic lint preventing new direct cluster file reads. This is a design contract, not current enforcement: stock operator pods currently have no auxiliary asset mechanism, so operator scenarios should use inline content, reflection, or remote object storage until implementation lands. Its tenant-isolation claim assumes one security tenant per namespace or external admission policy that verifies the creator is authorized to read each referenced asset object.
- **Dashboard exposure:** `coordinator --ui-bind` and `ui` refuse non-loopback binds without a bearer token; keep them on loopback or behind a TLS-terminating proxy, since the dashboard serves plain HTTP.

### Enterprise Auth, OIDC/RBAC & WASM Hooks (`v0.9.0`, [ADR-0015](./adr/0015-m9-enterprise-auth-sharded-feeders-and-wasm-hooks.md))

- **Auth strategies** (`oauth2_client_credentials`, `jwt_assertion`, `aws_sigv4`, `mtls_client_rotation`; see [YAML Reference §3a](./yaml-reference.md#3a-auth-strategies-v090)): pure-Rust `ring` + `rustls` only. Secret-bearing config structs print `[REDACTED]` in `Debug` and are zeroized on drop. Issued tokens and signed credentials are registered with the `Redactor`; SigV4 `Authorization`, `x-amz-*` and `x-ms-*` headers and presign query parameters are scrubbed (hyphenated and S3 query-parameter names included). Cross-origin redirects strip every auth header, and same-origin SigV4 redirects are re-signed.
- **`mtls_client_rotation` under MCP does not rotate:** `loadbench mcp` pre-loads the client certificate and key once through the `WorkspaceJail` and forbids filesystem reads, so the file watcher and `SIGHUP` reload are disabled for the run. The identity loaded at start is used until the run ends; to pick up a new certificate, start a new run. Rotation works only in non-MCP runs, where the cert/key files are watched (and `SIGHUP` reloads them).
- **IMDS is opt-in:** `aws_sigv4` / S3 feeder `credentials: imds` fails closed unless the effective operator policy sets `cidrs.allow_metadata: true`; `allow_private_cidrs` never implies it.
- **OIDC / JWKS RBAC** for `loadbench ui` and the coordinator (control RPCs and `--ui-bind` dashboard): `--oidc-issuer`, `--jwks-url` (mandatory, **no discovery**), `--oidc-audience`, `--oidc-role-claim` (dotted claim path, default `roles`, string or array). Roles are ordered `viewer < operator < admin`: `viewer` may observe (`ObserveCluster`, dashboard `GET`), `operator` may also control (`ScaleRate`, `Pause`, `Resume`, `Stop`, dashboard `POST` / `DELETE`), and operator mTLS certificates (`OU=loadbench-operator`) and the static bearer token map to `admin`. Worker certificates never authorize control RPCs, even alongside a bearer token. Tokens: `RS256` / `ES256` / `EdDSA` only (`none` and `HS*` rejected); `exp` mandatory (leeway `<= 60s`), `nbf`, `iss` and `aud` checked; the JWK must match the token's `kty` / `use` / `alg`. Missing, invalid or expired tokens return `401` (gRPC `UNAUTHENTICATED`); a valid token with an insufficient role returns `403` (`PERMISSION_DENIED`). Unknown-`kid` JWKS refreshes are rate-limited to one per `>= 60s` and the JWKS body is capped at 256 KiB.
- **IdP fetch policy:** JWKS requests use `max_redirects: 0` and a host allow-list of the issuer host + the JWKS host + `allow_idp_hosts` from the operator `--policy` (exact names or `*.domain`), independent of target `allow_hosts`. A non-loopback `http://` JWKS URL is refused.
- **Dashboard transport:** OIDC (or a non-loopback bind) requires TLS (`--tls-cert` / `--tls-key` for `loadbench ui`; `--ui-tls-cert` / `--ui-tls-key` for `coordinator --ui-bind`) unless `--allow-insecure-http` / `--ui-allow-insecure-http` is passed explicitly. Requests with duplicate `Host` or `Origin` headers are rejected with `400`.
- **WASM hooks** (`--features wasm-hooks`): `wasmi` interpreter, deterministic fuel, `<= 4 MiB` (`4 * 1024 * 1024` bytes) `wasm_path` module cap across local, MCP, and cluster (`StreamWasmBundle`, `256 KiB` chunks), `<= 1 MiB` (`1024 * 1024` bytes) decoded `wasm_inline` base64 cap, 16 MiB linear memory cap, `loadbench`-only imports, and no `start` function. In MCP mode they need `--allow-wasm` (independent of `--allow-rhai`), `wasm_path` is read through the `WorkspaceJail`, and every module is structurally inspected at `validate_spec` and before the run. See [Protocols §8](./protocols-and-scripting.md#8-sandboxed-wasm-hooks---features-wasm-hooks-v090).
- **Object-store credentials:** `feeders.*.object_store.credentials` values must be exact `${ENV}` placeholders (literal secrets are rejected); `credentials_file` is read via `SecretFileSource` (jailed in MCP mode); in cluster mode they are sent to workers in `StartRunCommand.feeder_secrets`, not inside the worker `spec_yaml`.

### LLM Cost Guardrails (`--features llm`)

Every LLM request (`kind: llm`, `sse.profile` / `sse.llm` steps, and every `sse.agentic_loop` turn) passes one choke point (`engine::llm_exec::run_llm_call`) that drives an `AtomicU64` nano-USD 3-phase ledger ([`safety/cost.rs`](../crates/loadbench-core/src/safety/cost.rs)):

1. **Reserve before dialing** `prompt_est * max(input, cached) + max_tokens * max(output, reasoning)`. If settled spend plus the reservation would exceed the cap, nothing is sent and the breaker trips a graceful stop (exit `2`). If the request only fails to fit because of *other in-flight calls'* worst-case reservations, the breaker is **not** tripped: the call waits (2–50 ms backoff) until those calls settle and retries, so concurrent VUs never stop a run while real spend is still far below the cap.
2. **Reconcile** server-reported `usage`, refunding the unused reservation (`$0` only for HTTP `429` or a failure before response headers). A completed `2xx` stream that reports no `completion_tokens` (usage disabled, e.g. `stream_options.include_usage: false`, or a raw body / server without usage) keeps its full output reservation, `max(char/4, max_tokens)` tokens at `max(output, reasoning)`, because hidden reasoning tokens are billed but never streamed.
3. **Settle** aborted / timed-out / cancelled streams from the emitted `char/4` estimate.

The breaker trips at settlement only when **settled** spend reaches a non-zero cap; `$0` (loopback) calls never trip it, so a cluster worker whose `floor(cap / W)` shard is `0` still runs loopback calls.

Fail-closed rules (exit `3` at pre-flight):

- The **built-in pricing table is empty**: a non-loopback LLM target whose model has neither YAML `pricing` nor operator-policy `pricing` is rejected. Loopback targets (local Ollama / vLLM) cost `$0`.
- Under an operator policy (`--policy`) or the MCP sandbox, an active cap requires a literal `max_tokens` on every LLM request; standalone CLI runs reserve `DEFAULT_RESERVATION_MAX_TOKENS = 4096` instead, so an unbounded completion can never bypass the reservation. When a body carries several output-limit fields (`max_tokens`, `max_completion_tokens`, `options.num_predict`, ...) the **largest** is reserved, and a non-integer / negative / templated one makes the limit unbounded (treated as missing), so a small decoy field cannot shrink the reservation.
- Under an operator policy or the MCP sandbox, spec `pricing` is floored field-wise at the operator `pricing` rates, so YAML cannot under-price tokens against an operator cap.
- Under an operator policy or the MCP sandbox **with an active cap**, every non-loopback LLM step needs an operator price: an operator `pricing` entry for its model, or a `"*"` entry. Spec `pricing` alone is rejected (a caller could otherwise price every model at `$0`), and a templated model (`model: "{{m}}"`) only matches the operator `"*"` entry. `loadbench mcp --allow-external-llm --max-cost-usd 2` therefore also needs `--policy` with `pricing`.
- A step is loopback (`$0`) only if its dial URL is: an absolute `sse.path` (scheme matched case-insensitively, as at runtime) wins over the step / spec `target`, a templated `sse.path` that does not start with `/` (it could render into an absolute URL) is never loopback, and any templated URL fails closed. At runtime the choke point re-checks the rendered request URI (after templating and Rhai `before_request` hooks) and refuses a loopback-priced call that would dial a non-loopback host; the refusal is counted as a failed request (transport error, `http_req_failed`, error ring) rather than a cost-cap stop.
- A call that reaches the choke point without a pre-flight pricing rule is refused whenever a cap is active.

The settled estimate is written to `RunReport.summary.llm_cost`. `run --repeat` and `find-limit` share one ledger across repeats / probes. Distributed runs (`loadbench coordinator --max-cost-usd` or a spec / policy cap) run the cost pre-flight on the coordinator (exit `3` before dispatch), forward a coordinator `--policy`'s operator management (strict `max_tokens`) and operator `pricing` floors to every worker (merged with each worker's local `--policy` floors), and shard the cap as `floor(cap / W)` nano-USD per worker and the coordinator broadcasts `StopCommand` (exit `2`) when the cluster-wide settled spend reaches the cap or a worker exhausts its shard ([Distributed Cluster §3](./distributed-cluster.md#3-protocol-feature-parity--pacing-guarantees)). `loadbench mcp --max-cost-usd` is a session-wide budget enforced cumulatively across all `run_test` / `find_limit` calls ([Integrations §1](./integrations.md#1-mcp-server-loadbench-mcp)).

### LLM Credentials & External LLM Endpoints (`--features llm`)

- **Provider keys are always redacted.** `x-api-key` (Anthropic), `anthropic-api-key`, `x-goog-api-key` (Gemini), `openai-organization` and `authorization` are sensitive header names ([`taint::is_sensitive_header_name`](../crates/loadbench-core/src/safety/taint.rs)): their values are replaced with `[REDACTED]` in the error ring, every report format, telemetry exporter errors and MCP responses, and literal values set on LLM `sse.headers` and on `sse.agentic_loop.tool_handlers` (`http.headers`, `grpc.metadata`, `mcp.headers`) are also tainted, so a provider or tool server that echoes the key back in an error body cannot leak it into reports.
- **Untrusted LLM streams are bounded.** One framed SSE event of an LLM stream (buffered partial line plus accumulated `data:` lines) is capped at 1 MiB (`MAX_LLM_SSE_EVENT_BYTES`; plain SSE steps: 16 MiB), so an endless or never-terminated event fails the call (aborted, settled by `char/4`) instead of growing memory; tool-call ids are cut at 256 bytes. Server-supplied `finish_reason` values become report / MCP metric names only if they match `^[a-z0-9_.-]{1,64}$` (else `other`).
- **Cross-origin redirects drop credentials.** When a `3xx` hop changes scheme, host or port, [`transport/redirect.rs`](../crates/loadbench-core/src/transport/redirect.rs) removes **every** header for which `is_sensitive_header_name` holds (`authorization`, `proxy-authorization`, `cookie`, the LLM keys above, `x-auth-token`, `private-token`, every `x-amz-*` / `x-ms-*`, ...). Same-origin hops keep them.
- **MCP sandbox: loopback LLMs only by default.** `McpSandbox` rejects any spec whose LLM requests (`kind: llm`, `sse.profile`, `sse.llm` or `sse.agentic_loop`, in scenarios, `setup`, `teardown` or `auth`) dial a non-loopback host, that is anything except `canonicalize_ip(ip).is_loopback()` addresses (`127.0.0.0/8`, `::1`, IPv4-mapped forms) and `localhost`. The dial URL is an absolute `sse.path`, else the step `target`, else the spec `target`; templated or unparseable URLs count as external (fail closed). External LLM targets are accepted only when the operator starts `loadbench mcp --allow-external-llm` **with** an operator cost cap (`--max-cost-usd` or a `--policy` `max_estimated_cost_usd`; a spec-level `safety.max_estimated_cost_usd` written by the MCP caller does not count) **and** each external LLM request sets a literal `max_tokens`. Violations are semantic validation errors (exit `3` semantics), reported by `validate_spec` and `run_test`. `loadbench mcp --allow-external-llm` without any operator cap refuses to start (exit `3`).

---

## 2. Canonical SSRF IP Pinning ([`safety/ssrf.rs`](../crates/loadbench-core/src/safety/ssrf.rs))

- **Default Denied CIDRs:** Loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast, and broadcast.
- **IPv4-Mapped & Tunneled IPv6 Canonicalization:** Unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`), NAT64 (`64:ff9b::/96`), local-use NAT64 (`64:ff9b:1::/48`), IPv4-compatible IPv6 (`::/96`), SIIT IPv4-translated (`::ffff:0:0:0/96`), 6to4 (`2002::/16`), and Teredo (`2001:0000::/32`) before CIDR evaluation so IPv6 tunnel bypasses fail.
- **Port-scoped loopback (`cidrs.allow_loopback_ports`):** Configured in `--policy` YAML (`CidrPermissions`), allowing local tests to permit only specific ports (e.g. `8080`, `9090`) instead of all localhost services.
- **Proxy Isolation (`cidrs.allow_proxy_env` & `cidrs.allow_metadata`):** `HTTP_PROXY` / `HTTPS_PROXY` environment variables and cloud metadata CIDRs are **ignored/denied by default** unless enabled via `--policy` YAML (`CidrPermissions`), preventing SSRF escapes through corporate proxies.
- **Redirect, Protocol & Telemetry Pinning:** HTTP redirect hops ([`transport/redirect.rs`](../crates/loadbench-core/src/transport/redirect.rs); cross-origin hops also strip every sensitive header), WebSocket upgrades, SSE streams, Dynamic gRPC channels (`ProtocolConnector::with_ssrf_policy`), `quinn` HTTP/3 UDP dials, and `object_store` Range GETs all share the same SSRF validator and pin the exact resolved IP per connection. Telemetry collectors (`prometheus_remote_write`, `otlp`) and `loadbench schedule` alert webhooks validate against `ssrf_policy_for_telemetry(&OperatorPolicy)`—strictly derived from `operator_policy.cidrs` + `operator_policy.allow_hosts`, never `spec.safety.allow_hosts`—while embedded `/metrics` (`MetricsServer::bind_with_auth`) defaults to `127.0.0.1:9090`, requires `--allow-non-loopback-metrics` for non-loopback binds, and verifies optional Bearer tokens in constant time via `ring::constant_time::verify_slices_are_equal`.
- **Agentic tool handlers (`sse.agentic_loop.tool_handlers`, `--features llm`):** tool-call arguments come from the model and are treated as untrusted. `stdio` handlers are rejected (loadbench never spawns tool processes); live `http` / `grpc` handlers have a static `scheme://host[:port]` origin in YAML (placeholders rejected there) and live `mcp` handlers a fully static `http(s)://` Streamable-HTTP endpoint (no placeholders at all; a pure-Rust JSON-RPC 2.0 `tools/call` client in `protocols/mcp_client.rs`, never `rmcp` or `stdio`; raw responses bounded at 256 KiB, flattened results cut to `<= 64 KiB` before they enter the conversation; session headers cannot be overridden from YAML), validated against the run's `EffectivePolicy` SSRF policy before load and re-checked/pinned after DNS on every call through the shared `ProtocolConnector` (which also enforces `max_rps` / `max_in_flight`). `{arg}` placeholders are allowed only in the path and query and are encoded with `percent_encoding::NON_ALPHANUMERIC`; JSON body templates are rendered with `serde_json` (scalar arguments JSON-escaped). Calls per turn are capped by `max_tool_calls_per_turn` (default `8`) and argument / result / rendered-request bodies by `<= 64 KiB`. See [YAML Reference §6c](./yaml-reference.md#tool_handlers-mock-http-grpc-mcp).

---

## 3. Secret-Value Taint Scrubbing ([`safety/taint.rs`](../crates/loadbench-core/src/safety/taint.rs))

Secrets resolved from `${ENV_VAR}`, extracted via `auth` / `extract` (`secret: true`), read from `feeders.*.sensitive_columns`, or propagated in cluster `SecretSet` updates are tracked by `Redactor` and `EphemeralTaintGuard`:

- **Normalized multi-variant matching:** Scrubs raw secrets alongside URL-encoded, JSON-escaped, and base64-encoded variants whenever lengths meet `MIN_TAINT_LEN` (`6` characters). Error bodies and snippets are scrubbed before truncation; upstream stream-truncated payloads use `scrub_truncated_str` (on both `Redactor` and `EphemeralTaintGuard`) to redact crossing matches and discard any unredacted tail that could contain a sliced secret prefix.
- **Sensitive headers, query parameters, URL userinfo & telemetry errors:** Automatically redacts sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-Otlp-Key`, `Anthropic-Api-Key`, `X-Goog-Api-Key`, `OpenAI-Organization`, `Private-Token`, `X-Csrf-Token`, `X-Xsrf-Token`, every `X-Amz-*` / `X-Ms-*`), sensitive query params (`key`, `api_key`, `apikey`, `token`, `access_token`, `id_token`, `refresh_token`, `client_secret`, `password`, `sig`, `signature`, and the SigV4 presign parameters `X-Amz-Signature` / `X-Amz-Credential` / `X-Amz-Security-Token`), URL authority userinfo (`scheme://user[:pass]@host` via `scrub_url_userinfo_in_text`), and extracted variables whose names match `token|jwt|secret|password|key|cookie` to `[REDACTED]`. `TelemetryError::CollectorHttpStatus` bodies and Rhai hook diagnostics are also scrubbed via `Redactor` and bounded before logging.
- **Universal sink coverage:** Applies before storing in `ErrorRingBuffer` (strictly capped at `64` entries), printing `--smoke` traces, rendering HTML/JSON/NDJSON/JUnit/Markdown reports, sending MCP responses (which also frame external response bodies as untrusted data: `get_results` routes every error record through `frame_error_records`, wrapping `response_body_snippet` — target or LLM provider error bodies — and `request_body_snippet` — for LLM / `agentic_loop` steps the conversation, including earlier model output and tool results — in `<untrusted_response_body>` fences whose closing tag is escaped ASCII case-insensitively, so `</Untrusted_Response_Body>` or `</ UNTRUSTED_RESPONSE_BODY>` inside a payload cannot end the fence), and dispatching `schedule` alerts.
- **Auth JSON payloads:** `Redactor::taint_and_scrub_auth_json` scrubs only **string** leaves under sensitive keys of `connection_init` payloads. The global JSON scrub deliberately does not treat field names as sensitive, so numeric metrics such as `prompt_tokens` survive.
- **Header and metadata extraction:** values extracted with `header` / `grpc_metadata` are tainted when marked `secret` or when the variable name or source key looks sensitive.

---

## 4. OS Pre-Flight & `EADDRNOTAVAIL` Diagnostics ([`safety/preflight.rs`](../crates/loadbench-core/src/safety/preflight.rs))

High-churn load tests can exhaust OS file descriptors (`ulimit -n`) or ephemeral TCP source ports (`TIME_WAIT` recycling takes ~60s). `loadbench-core` provides `run_preflight` / `PreflightConfig` (`strict_preflight`, `local_ips`), `TransportConfig.local_ips`, and `classify_transport_error` (library-level APIs not yet exposed as `loadbench run` CLI flags):

- **File descriptor check (`RLIMIT_NOFILE`):** Warns by default (or fails pre-flight when `PreflightConfig.strict_preflight` is enabled) if target concurrency risks exceeding open file limits.
- **`TIME_WAIT` capacity check:** Verifies `conn_churn_rate * 60s <= ephemeral_port_span * target_ips * local_ips.len()`, emitting actionable `local_ips` / HTTP keep-alive guidance when exceeded.
- **`EADDRNOTAVAIL` classification:** Ephemeral port exhaustion on the load generator is classified distinctly from target HTTP/network failures so target SLO error budgets aren't misattributed.

---

## 5. Spec Hygiene Lints & Release Integrity (`v1.0.0`)

- **`loadbench validate --strict`:** an offline hygiene gate for CI. It warns (one line per finding on stderr, with the JSON-pointer path) and exits `3` on plaintext `http://` / `ws://` / `grpc://` target, base, step, auth token, agentic tool-handler, MCP endpoint, or telemetry `endpoint` URLs pointing at non-loopback hosts, and on remote feeder paths or `object_store.endpoint_url`s fetched over plaintext `http://` from non-loopback hosts. Loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, `localhost`, `localhost.`) is exempt, and hosts that came from a resolved `${ENV}` value are printed as `<redacted>`. `--strict` does not replace the runtime controls above: SSRF pinning, `--policy`, and redaction apply whether or not a spec passes it. See the [v1 Compatibility Guarantee](./compatibility-v1.md) for the rule list and how new lints are added in `1.x`.
- **Interrupts are distinguishable from safety aborts:** a circuit breaker (`abort_on`), LLM cost cap, or cluster `--on-worker-drop abort` exits `2`, while `SIGINT` / Ctrl-C exits `130` on every subcommand that runs load (`run`, `schedule`, `find-limit`, `replay`, `coordinator --spec`, including the Ctrl+C key in the interactive TUI), so CI can tell a safety stop from a cancelled job. If both happen in one run, `130` wins and stderr notes the superseded `2`. Server modes (`ui`, `worker`, `coordinator` without `--spec`) exit `0` on Ctrl-C, and `mcp` is killed by the default `SIGINT` action.
- **Verifiable releases:** every release publishes `SHA256SUMS.txt`, CycloneDX/SPDX SBOMs, Sigstore Cosign keyless signatures for the manifest, tarballs, release `install.sh`, and SBOM files (each as a `<file>.bundle` release asset) and for the container image digests (OCI signatures stored in GHCR next to the images), and build provenance attestations for the binaries and images (SLSA Build provenance L2; L3 planned via a reusable workflow). Signing and attestation run only once the repository is public. [`install.sh`](../install.sh) verifies `SHA256SUMS.txt` (and its `.bundle` when `cosign` is installed; `--require-cosign` fails closed) and refuses a `LOADBENCH_REPO` override without `--allow-custom-repo`. Manual `cosign verify-blob` and `gh attestation verify` steps are in [`SECURITY.md`](../SECURITY.md).
- **Continuous fuzzing:** parser and security boundaries (YAML/env interpolation, SSRF IP canonicalization, `.idx`/CSV feeders, cluster protobuf and histogram merging, WASM hook loading, the MCP workspace jail, JWT/SigV4 auth, LLM SSE decoding, and replay readers) are covered by 9 `cargo-fuzz` targets in the isolated [`fuzz/`](../fuzz/) crate plus `proptest` invariants. See [Architecture & Contributing](./architecture-and-contributing.md#fuzzing--property-tests-fuzz--proptest).
