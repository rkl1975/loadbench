# YAML v1 Configuration Reference

`loadbench` parses scenario files with a **single-pass YAML 1.2** parser (`saphyr`, rejecting YAML 1.1 `yes`/`no`/`0777` traps, duplicate keys, alias bombs, and excessive nesting) and validates every document against [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json) before resolving `${ENV}` placeholders or connecting to any network host.

The v1 schema (`$id` `https://loadbench.dev/schemas/v1.json`, `version: "1"`) is frozen as of `v1.0.0`: `1.x` releases only add optional fields, so a spec that validates today keeps validating (see the [v1 Compatibility Guarantee](./compatibility-v1.md)). `loadbench validate --strict` additionally warns, and exits `3`, on plaintext `http://` / `ws://` / `grpc://` target, base, MCP endpoint, or telemetry `endpoint` URLs and plaintext `http://` remote feeder paths that point at non-loopback hosts (loopback `127.0.0.0/8`, `::1`, and `localhost` are exempt).

## Contents

- [Top-Level Structure](#top-level-structure)
- [1. Environment Variables & Template Functions](#1-environment-variables--template-functions)
- [2. `timeouts` and `safety`](#2-timeouts-and-safety)
- [3. Lifecycle: `auth`, `setup`, and `teardown`](#3-lifecycle-auth-setup-and-teardown) ([3a. Auth strategies](#3a-auth-strategies-v090))
- [4. `feeders`](#4-feeders) ([4a. Object-store feeders](#4a-authenticated-object-store-feeders-object_store-v090) · [4b. Cluster sharding](#4b-feeder-sharding-in-cluster-mode-v090))
- [5. `phases` (Open-Loop & Closed-Loop Executors)](#5-phases-open-loop--closed-loop-executors)
- [6. `scenarios`, `steps`, `extract`, `checks`, and `think_time`](#6-scenarios-steps-extract-checks-and-think_time)
- [6a. Top-Level `grpc`, `telemetry`, and `hooks`](#6a-top-level-grpc-telemetry-and-hooks)
- [6b. `kind: replay`](#6b-kind-replay)
- [6c. `kind: llm` and `sse.profile`](#6c-kind-llm-and-sseprofile---features-llm) ([`sse.llm`](#prompt--corpus-presets-ssellm) · [`sse.agentic_loop`](#agentic-multi-turn-loops-sseagentic_loop))
- [6d. LLM `pricing` and `max_estimated_cost_usd`](#6d-llm-pricing-and-the-max_estimated_cost_usd-cost-cap---features-llm)
- [7. Unified Threshold Grammar (`thresholds`)](#7-unified-threshold-grammar-thresholds)

---

## Top-Level Structure

```yaml
version: "1"                          # Required: must be "1"
kind: "http"                          # Required: "http" | "grpc" | "ws" | "sse" | "http3" | "mixed" | "replay" | "llm"
target: "https://staging.example.com" # Required: base URL or ${ENV_VAR} (ws:// or wss:// for kind: ws; https:// for kind: http3)

timeouts: ...                         # Optional connect/tls/request/graceful_stop durations
safety: ...                           # Optional SSRF, max_rps, max_in_flight, abort_on, max_estimated_cost_usd
auth: ...                             # Optional periodic HTTP token refresh step
setup: ...                            # Optional sequential HTTP pre-traffic steps
teardown: ...                         # Optional best-effort HTTP post-traffic steps
grpc: ...                             # Required for kind: grpc, or mixed with grpc steps (proto_files / descriptor_set / reflection)
telemetry: ...                        # Optional prometheus_remote_write, otlp, metrics_server
hooks: ...                            # Optional spec-wide Rhai or WASM (`wasm_path` / `wasm_inline`, `--features wasm-hooks`) before_request / after_response hooks
feeders: ...                          # Optional CSV/JSONL data sources
phases: ...                           # Required (minItems: 1) for all kinds except kind: "replay" (forbidden on replay)
scenarios: ...                        # Required (minItems: 1) for all kinds except kind: "replay" (forbidden on replay)
replay: ...                           # Required for kind: "replay" (forbidden on all other kinds; see §6b)
pricing: ...                          # LLM token prices by model; required for non-loopback LLM targets (see §6d)
thresholds: ...                       # Optional SLO & baseline regression expressions
```

*(Schema enforces `additionalProperties: false` across all objects — unknown fields fail `loadbench validate` with exact `line:col` spans. Remote object-store feeder URIs / `feeders.*.object_store` require `--features object-store`, `grpc`/`ws`/`sse` require `--features protocols`, `http3` requires `--features http3`, `telemetry` requires `--features telemetry`, Rhai `hooks` (`script` / `path` / string) require `--features scripting`, WASM `hooks` (`wasm_path` / `wasm_inline`) require `--features wasm-hooks`, and `kind: llm` / `sse.profile` / `sse.llm` / `sse.agentic_loop` require `--features llm`; disabled features fail fast with exit `3`.)*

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
| `{{email()}}` | Random email address | RFC 2606 `example.{com,org,net}` domain |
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
  max_estimated_cost_usd: 5.0   # LLM spend cap in USD (needs --features llm to matter; see §6d)
```

> **Security note:** `safety` in the YAML can only **narrow** CLI flags and `--policy` rules; a spec cannot widen `allow_hosts`, `max_rps`, `max_in_flight`, `max_estimated_cost_usd`, or enable loopback/private/metadata CIDRs. Omitting `safety.allow_hosts` adds no spec-level host restriction, while a disjoint `operator ∩ cli ∩ spec` intersection fails closed and denies all hosts. See [Security & Safety](./security-and-safety.md).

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

### 3a. Auth strategies (`v0.9.0`)

`auth` is a flat struct. At most **one token strategy** may be set (`step`, `oauth2_client_credentials`, or `jwt_assertion`); `aws_sigv4` and `mtls_client_rotation` combine with any token strategy and with each other. `refresh_interval` is required for `step` and optional otherwise. Token strategies publish the token to a shared variable (default `access_token`, override with `token_var`; a non-empty `[A-Za-z0-9_]` identifier) that steps reference as `{{access_token}}`, and register it with the `Redactor`. Credential fields support `${ENV}` interpolation and are zeroized on drop; `Debug` output prints `[REDACTED]`.

**`oauth2_client_credentials`** — RFC 6749 section 4.4. The token is refreshed at `expires_in * 0.8`.

```yaml
auth:
  oauth2_client_credentials:
    token_url: "https://idp.example.com/oauth2/token"
    client_id: "${OAUTH_CLIENT_ID}"
    client_secret: "${OAUTH_CLIENT_SECRET}"
    scope: "orders.read"                  # optional
    audience: "https://api.example.com"   # optional
    auth_method: "client_secret_post"     # or client_secret_basic (HTTP Basic)
    token_var: "access_token"             # optional
```

**`jwt_assertion`:** signs a JWT with a PEM private key (`ring`; `alg` is `RS256`, `ES256` or `EdDSA`). Keys are PKCS#8 PEM (RSA, EC P-256, Ed25519) or PKCS#1 RSA PEM; SEC1 `BEGIN EC PRIVATE KEY` is rejected with a clear error. With `token_url` the assertion is exchanged through the RFC 7523 `jwt-bearer` grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`); without it the self-signed JWT is used directly as the bearer token. `jti` is random per assertion. When backed by a reloadable `SecretFileSource`, `private_key_path` is re-read on each refresh (SHA-256 change detection, validated before swap, fail-closed on invalid replacements with exponential backoff; `kid` stays fixed across in-place rotation).

```yaml
auth:
  jwt_assertion:
    private_key_path: "./secrets/service-key.pem"   # jailed + pre-loaded in MCP mode
    alg: "ES256"
    kid: "key-1"                                    # optional
    issuer: "loadbench@example.com"
    subject: "loadbench@example.com"                # optional, defaults to issuer
    audience: "https://idp.example.com/oauth2/token"
    ttl: "5m"                                       # 1s..=1h, default 5m
    token_url: "https://idp.example.com/oauth2/token"   # optional (see above)
    scope: "orders.read"                            # optional
```

**`aws_sigv4`** — signs every request to the target with AWS Signature Version 4 (after `before_request` hooks, so all wire headers are covered). `service: "s3"` selects S3 semantics (single URI encode, `x-amz-content-sha256`); every other service uses double URI encoding. Redirects: cross-origin hops strip SigV4 headers, same-origin hops are re-signed.

| `credentials` | Behavior |
| :--- | :--- |
| `static` *(default when `access_key_id` is set)* | `access_key_id`, `secret_access_key`, optional `session_token` (use `${ENV}`) |
| `env` *(default otherwise)* | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` from the process environment |
| `imds` | EC2 IMDSv2 instance-role credentials. **Fails closed** unless the effective operator policy sets `cidrs.allow_metadata: true` (`--policy`) |
| `web_identity` | STS `AssumeRoleWithWebIdentity` (EKS IRSA): `AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`, overridable with `web_identity_token_file` / `role_arn` |

Inline keys with any source other than `static` are rejected. AssumeRole chaining and ECS container credentials are not supported.

```yaml
auth:
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    credentials: "static"
    access_key_id: "${AWS_ACCESS_KEY_ID}"
    secret_access_key: "${AWS_SECRET_ACCESS_KEY}"
```

**`mtls_client_rotation`** — presents a client certificate through a dynamic `rustls` resolver that reloads `client_cert` / `client_key` (PEM) when the files change. The files are polled every `refresh_interval` (default `60s`, must be `> 0`), and on Unix `SIGHUP` forces an immediate reload. Rotation only affects new TLS handshakes; pooled connections are never dropped.

```yaml
auth:
  mtls_client_rotation:
    client_cert: "./certs/client.pem"
    client_key: "./certs/client.key"
    refresh_interval: "60s"
```

In cluster mode `oauth2_client_credentials`, `jwt_assertion` and `step` run on the coordinator (like setup/teardown) and their tokens reach workers through `SecretSet`. `aws_sigv4` and `mtls_client_rotation` execute worker-side, but workers do not read the original key, certificate, or token-file paths: the coordinator reads those files, strips or replaces the paths, and distributes the bytes as preloaded secrets. Target mTLS rotation is watched on the coordinator and propagated through versioned `SecretSet` updates; AWS web-identity token files are currently dispatch-time snapshots for workers. In MCP mode every key / certificate / token file is read through the `WorkspaceJail`. Examples: [`oauth2-client-credentials.yaml`](../examples/oauth2-client-credentials.yaml), [`jwt-assertion.yaml`](../examples/jwt-assertion.yaml), [`aws-sigv4-s3-feeder.yaml`](../examples/aws-sigv4-s3-feeder.yaml).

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
| | `unique` | Guarantees each row is delivered at most once across VUs (through disjoint coordinator-computed shards in cluster mode) |
| | `per_vu` | Partitions rows deterministically per VU slot (`global_vu_offset` in cluster mode) |
| | `random` / `zipf` | Non-sequential indexed access (supports `.idx` byte-offset sidecars via `loadbench index`) |
| `on_exhausted` | `stop` *(default)*, `wrap`, `error` | Cleanly stop phase early (`stop`), wrap to row 0 (`wrap`), or fail the run with exit code `1` (`error`) |
| `sensitive_columns` | `[]` *(default)* | List of column names whose values are scrubbed from logs, error rings, HTML/JSON reports, and traces |
| `object_store` | *(absent = anonymous)* | Authenticated `s3://` / `gs://` / `az://` Range GETs (`--features object-store`, see below) |

Remote HTTP and object-store Range fetches fail closed unless a single-part `206` response carries a valid `Content-Range` whose start matches the request and whose enclosed length matches the response body. Ranges ending beyond the request are rejected. A shorter response is accepted only when it is the valid end-of-object tail; malformed, mismatched, multipart, or non-EOF partial responses are rejected instead of feeding misaligned bytes.

### 4a. Authenticated object-store feeders (`object_store`, `v0.9.0`)

With `--features object-store`, a feeder `path` of `s3://bucket/key`, `gs://bucket/object` or `az://account/container/blob` is fetched with `Range` GETs signed per provider. Without an `object_store` block the request stays anonymous (pre-0.9 behavior). Requests go through the SSRF-pinned transport; cross-origin redirects strip credentials and same-origin S3 redirects are re-signed.

```yaml
feeders:
  users:
    path: "s3://data-bucket/users.csv"
    mode: "unique"
    object_store:
      region: "us-east-1"            # s3 only, default us-east-1
      endpoint_url: "https://minio.internal:9000"   # optional; MinIO / Azurite / GCS emulator
      path_style: true               # default true when endpoint_url is set, else virtual-hosted (s3)
      credentials:
        access_key_id: "${AWS_ACCESS_KEY_ID}"
        secret_access_key: "${AWS_SECRET_ACCESS_KEY}"
        session_token: "${AWS_SESSION_TOKEN}"      # optional
  events:
    path: "gs://data-bucket/events.jsonl"
    object_store:
      credentials_file: "./secrets/gcp-sa.json"   # service-account JSON -> JWT assertion -> OAuth2 token
  orders:
    path: "az://myaccount/container/orders.csv"
    object_store:
      credentials:
        account_key: "${AZURE_STORAGE_KEY}"        # SharedKey; or sas_token: "${AZURE_SAS_TOKEN}"
```

| Scheme | Auth | Default URL |
| :--- | :--- | :--- |
| `s3://` | SigV4 (`service: s3`, single URI encode, `UNSIGNED-PAYLOAD` / empty-body hash for GET). `credentials.source` is `static` (default with `access_key_id`), `env`, `imds` (needs `allow_metadata`) or `web_identity` (token file via `credentials_file`) | virtual-hosted `https://<bucket>.s3.amazonaws.com/<key>`, or path-style `<endpoint_url>/<bucket>/<key>` |
| `gs://` | `Authorization: Bearer` from a service-account JSON in `credentials_file` (`RS256` per GCP's SA format; cached, refreshed at `expires_in * 0.8`, reloaded in place across refreshes when backed by a reloadable `SecretFileSource` with SSRF re-validation and fail-closed backoff; the token endpoint is fetched through the SSRF policy limited to the token URI host, no redirects) or a pre-minted `credentials.access_token` | `https://storage.googleapis.com/<bucket>/<object>` or `endpoint_url` |
| `az://` | SharedKey from `credentials.account_key`, or `credentials.sas_token` (`sv=...&sig=...`) | `https://<account>.blob.core.windows.net/<container>/<blob>` or `endpoint_url` |

Rules: every `credentials` value except `source` must be an exact `${ENV_VAR}` placeholder in the spec (literal secrets are rejected by validation); `credentials_file` is read through `SecretFileSource` (jailed and pre-loaded in MCP mode, never `std::fs`); resolved credentials and signed tokens are registered with the `Redactor` and never appear in error messages. Azure AD / managed identity is not supported. `object_store` on a non-object-store path is rejected. Example: [`aws-sigv4-s3-feeder.yaml`](../examples/aws-sigv4-s3-feeder.yaml).

### 4b. Feeder sharding in cluster mode (`v0.9.0`)

In cluster mode the coordinator shards an **indexed** feeder (remote `<path>.idx` sidecar built with `loadbench index`, or a local file's scanned row offsets) and sends disjoint row assignments in `StartRunCommand`. There is no production coordinator row relay in the spec-driven path:

| `mode` | Cluster behavior |
| :--- | :--- |
| `unique` | **Sharded.** Rows are split into contiguous `[row_start, row_end)` ranges, one per worker; the first `rows % workers` workers get one extra row. A worker consumes only rows in its byte range (`.idx` offsets, so a row is never split). Fewer rows than workers leaves some shards empty; those workers hit `on_exhausted` immediately |
| `per_vu` | **Sharded.** Each worker owns its global VU slice and reads the rows those VUs map to |
| `zipf` | **Sharded.** Every worker reads the full range with a distinct, deterministic seed (base seed mixed with the worker index) |
| `shared` / `random` | **Not sharded.** Every worker opens the full feeder independently |

Remote `unique` and `per_vu` feeders require the implicit `<path>.idx` sidecar for sharding. A remote `zipf` feeder whose sidecar is absent falls back to unsharded full-range sampling on every worker; invalid sidecars or fetch failures still fail. Local indexed feeders scan the local file to build offsets. In non-operator cluster mode, local feeder paths must be readable at the same path on the coordinator and every worker; in operator strict mode (ADR-0022), the coordinator reads local feeder bytes once from `/etc/loadbench/assets/<ref>/`, indexes them before socket bind, and streams verified bytes to workers over `StreamFeederBundle`. Object-store credentials are not placed in the worker `spec_yaml`; they travel in `StartRunCommand.feeder_secrets` so the worker `Redactor` taints them. Workers that lack the `feeder_sharding` capability are refused for specs with sharded feeders. See [Distributed Cluster](./distributed-cluster.md#feeder-sharding-v090).

### 4c. Spec-controlled file paths in operator mode

In operator-managed runs ([ADR-0022](./adr/0022-strict-operator-asset-boundary.md)), `LoadTest.spec.assetRefs` projects explicit namespace-local ConfigMap keys and Secret keys read-only (mode `0440`) under `/etc/loadbench/assets/<ref>/` on the coordinator only. Coordinator and workers always run with `--operator-strict-assets` and matching `--max-bundle-bytes`; strict mode rejects absolute paths, `.`/`..` path components, symlink escapes, `file://`, `/proc`, control-plane TLS paths, tenant-supplied reserved sentinels, and undeclared paths. Workers mount no scenario assets. Credential file inputs must be Secret-backed; hook, WASM, gRPC, and local feeder inputs must be ConfigMap-backed. Local feeder bytes are distributed to ephemeral and warm-pool workers through the hardened SHA-256-verified `StreamFeederBundle` channel. Scenario file fields use logical relative paths such as `data/users.csv`, never the absolute mount path. Every transitively imported `.proto` file must be projected explicitly, and imports resolve by canonical path relative to the selected include root. ConfigMap-backed feeder data is intended for non-sensitive test rows; sensitive datasets belong in object storage with least-privilege credentials. Kubernetes [ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/) and [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/) are individually limited to 1 MiB, so large feeder datasets belong in object storage. Web-identity token files are supported only as externally managed Secret-backed snapshots; stock EKS IRSA service-account-token projection is unsupported. Tenant isolation assumes one security tenant per namespace or external admission policy verifying asset-reference read authorization.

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
    bind: "127.0.0.1:9090"                # Non-loopback requires --allow-non-loopback-metrics (warns if auth_token is set over plain HTTP)
    auth_token: "${METRICS_SCRAPE_TOKEN}" # Optional Bearer auth (constant-time via SHA-256 + subtle; rejects duplicate Authorization headers)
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

> **WASM hooks (`v0.9.0`, `--features wasm-hooks`):** a hook value may instead be `{ wasm_path: "./hook.wasm" }` or `{ wasm_inline: "<base64 .wasm, <= 1 MiB>" }` (never combined with `script` / `path` in the same value). `max_operations` is the fuel budget. ABI, limits and MCP / cluster behavior: [Protocols §8](./protocols-and-scripting.md#8-sandboxed-wasm-hooks---features-wasm-hooks-v090); example: [`wasm-hook.yaml`](../examples/wasm-hook.yaml).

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
pricing:                                  # required for non-loopback targets (§6d)
  example-model: { input_per_1m: 3.0, output_per_1m: 15.0 }
  "*": { input_per_1m: 1.0, output_per_1m: 4.0 }   # any other model (e.g. custom_sse below)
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
            max_tokens: 256
            stream: true
            stream_options: { include_usage: true }
            messages: [{ role: "user", content: "Hello" }]
      - name: "custom"
        sse:
          path: "/generate_stream"
          profile: "custom_sse"
          json: { prompt: "hello", max_new_tokens: 128 }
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
| `llm_tokens_per_sec` | Alias for `llm_output_tokens_per_sec` (`tok/s`) emitted in `RunReport.summary.metrics` (in §7 `thresholds`, defaults to `type:output` and also accepts `type:input` / `type:cached`) |
| `llm_{input,output,cached}_tokens_per_sec` | Run token totals divided by the LLM activity window (first LLM request start to last LLM response end) (`tok/s`) |
| `llm_finish_reason:<reason>` | Normalised `finish_reason` counts (`stop`, `length`, `tool_calls`, `content_filter`, ...; at most 16 distinct labels matching `^[a-z0-9_.-]{1,64}$`, everything else folds into `other`) |
| `llm_tool_call_valid_rate` | Share of assembled tool calls whose arguments validate against the step's `sse.llm.tools[]` (or request-body `tools`) JSON Schemas |
| `llm_rate_limited` | HTTP `429` responses |

Token counts use server `usage` where reported, else the deterministic `ceil(chars / 4)` estimate (output: emitted content + reasoning + tool-call text; input: the request body; `429`s and pre-header failures count `0`). Latency histograms are recorded only for `2xx` responses in phases that record metrics (not warmup); counters, token totals, `finish_reason`s and tool-call validity count every call.

**Tool-call validation:** the step's `sse.llm.tools[]` `parameters` schemas (when the `sse.llm` preset declares tools), else the `tools` array of the step's static `json:` (or JSON `body:`) request body, are compiled with JSON Schema in any provider shape — OpenAI Chat `function.parameters`, OpenAI Responses `parameters`, Anthropic `input_schema`, Gemini `functionDeclarations[].parameters` / `parametersJsonSchema`. A call is valid when its arguments are complete (not truncated at 64 KiB; a streamed tool name longer than 256 bytes is also cut and marks the call invalid), parse as JSON (empty means `{}`), and validate against the named tool's schema. Calls to undeclared tools are invalid. Tools declared without a usable schema (or a schema in a provider dialect the validator rejects, such as Gemini's upper-case `OBJECT`) and requests that declare no tools only require a JSON-object argument.

All of these appear in `RunReport.summary.metrics` (see §7 and [`loadbench compare`](./cli-reference.md)), and `loadbench run` prints a one-line `llm:` summary. LLM steps add three per-step series to the label cardinality estimate: `<step>:llm_ttft`, `<step>:llm_itl`, `<step>:llm_tpot` (6 series per step instead of SSE's 3).

### Prompt / corpus presets (`sse.llm`)

Instead of hand-writing `sse.json`, an LLM step can declare an `sse.llm` block. loadbench then renders a valid provider request body on **every VU iteration**, so prompts drawn from a dataset are always correctly JSON-escaped (quotes, newlines and backslashes in a row cannot break the body, unlike a `{{var}}` placed inside `sse.json`).

| Field | Type | Notes |
|---|---|---|
| `model` | string template | Required for `openai_chat`, `openai_responses`, `anthropic_messages`; rejected for `gemini_sse` (the model is part of `sse.path`, e.g. `/v1beta/models/<model>:streamGenerateContent?alt=sse`). |
| `system_prompt` | string template | Optional. |
| `prompt` | string template | User prompt. Exactly one of `prompt` / `prompt_dataset` is required. |
| `prompt_dataset` | feeder name | Names a `feeders:` entry (CSV, JSONL or NDJSON, any `mode`). Each iteration's row supplies the prompt. Must not be a gRPC `stream_feeder`. |
| `prompt_column` | string | Column of `prompt_dataset` holding the prompt (default `prompt`). CSV headers are checked before the run (exit `3`); JSONL / NDJSON rows missing it fail that iteration. |
| `max_tokens` | integer `1..=4294967295` (or `${ENV}`) | Required for `anthropic_messages`. Sent as `max_tokens` (chat, Anthropic), `max_output_tokens` (Responses) or `generationConfig.maxOutputTokens` (Gemini). |
| `temperature` | number `0.0..=2.0` (or `${ENV}`) | Optional. |
| `tools[]` | `{ name, description?, parameters? }` | Up to 128 function tools. `name` matches `^[A-Za-z0-9_-]{1,64}$` and is unique; `parameters` is a JSON Schema object (`type: object`, default `{type: object, properties: {}}`) and must compile as a JSON Schema. |
| `extra_body` | object | Extra top-level fields (e.g. `top_p`). Fields the preset renders are rejected; `stream_options` (`openai_chat`) and `generationConfig` (`gemini_sse`) are merged key by key. |

`sse.llm` needs an LLM profile (`kind: llm` or `sse.profile`), cannot be combined with `sse.json`, `sse.body`, `sse.preset` or `sse.graphql`, and is not available for `custom_sse` (its wire format is unknown). The rendered bodies are:

| `profile` | Body |
|---|---|
| `openai_chat` | `{model, messages: [system?, user], stream: true, stream_options: {include_usage: true}, max_tokens?, temperature?, tools?: [{type: function, function: {name, description, parameters}}]}` |
| `openai_responses` | `{model, instructions?, input: [user], stream: true, max_output_tokens?, temperature?, tools?: [{type: function, name, description, parameters}]}` |
| `anthropic_messages` | `{model, system?, messages: [user], stream: true, max_tokens, temperature?, tools?: [{name, description, input_schema}]}` |
| `gemini_sse` | `{systemInstruction?: {parts: [{text}]}, contents: [{role: user, parts: [{text}]}], generationConfig?: {maxOutputTokens, temperature}, tools?: [{functionDeclarations: [...]}]}` |

```yaml
feeders:
  prompts: { path: "./prompts.jsonl", mode: "random" }   # {"prompt": "..."} per line
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          headers: { authorization: "Bearer ${LLM_API_KEY}" }
          llm:
            model: "example-model"
            system_prompt: "Answer in one sentence."
            prompt_dataset: "prompts"
            max_tokens: "${LLM_MAX_TOKENS}"
            temperature: 0.2
            tools:
              - name: "get_weather"
                description: "Current weather for a city"
                parameters:
                  type: "object"
                  properties: { city: { type: "string" } }
                  required: ["city"]
```

**Input-token fallback.** For every LLM request (preset-rendered or hand-written `sse.json`) loadbench derives a deterministic prompt estimate from the outgoing body: `ceil(chars / 4)` over the Unicode characters of the prompt-bearing fields (system text, message text, and the compact JSON of `tools`; `role` / `type` values are not counted). It is used whenever the server does not report `usage.prompt_tokens`, mirroring the output-token fallback above. The requested output cap and model are read from the same body. See [`examples/llm-prompt-dataset.yaml`](../examples/llm-prompt-dataset.yaml).


### Agentic multi-turn loops (`sse.agentic_loop`)

An LLM step with `sse.agentic_loop` runs one **agent task** per VU iteration instead of a single request. The first request is the step's normal body (rendered by `sse.llm`, or a JSON `sse.json` / `sse.body` containing a `messages` array). loadbench then keeps a bounded per-VU `ConversationState`:

1. Send the conversation (every turn is a full LLM call through the same code path as a single request, so TTFT/ITL/token telemetry and cost accounting apply per turn).
2. If the model answered with `finish_reason: stop` (Anthropic `end_turn`), the task **completed**.
3. If it requested tool calls, execute at most `max_tool_calls_per_turn` of them, append the assistant turn and the tool results (OpenAI `tool_calls` + `role: tool` messages; Anthropic `tool_use` blocks + one `user` message of `tool_result` blocks), and send again — until `stop` or `max_turns` requests were made.
4. A turn that ends without `stop` and without tool calls (e.g. `length`), a transport error, a non-2xx status, or a conversation that no longer fits `max_context_tokens` ends the task early.

| Field | Default | Range | Meaning |
|---|---|---|---|
| `max_turns` | required | `1..=256` | LLM requests per agent task. |
| `max_context_tokens` | required | `1..=10000000` | Upper bound on the deterministic `ceil(chars / 4)` prompt estimate of **every** request (same estimator as the input-token fallback above). |
| `max_tool_calls_per_turn` | `8` | `1..=64` | Tool calls executed per assistant turn; extra calls are dropped (not executed and not echoed back). |
| `max_tool_argument_bytes` | `65536` | `1..=65536` | Per-call argument text kept in the conversation (truncated on a UTF-8 boundary). |
| `max_tool_result_bytes` | `65536` | `1..=65536` | Per-call tool result appended to the conversation (truncated on a UTF-8 boundary). |

All five accept `${ENV}` placeholders (coerced to integers).

**Context bounding is deterministic.** The system prompt, tools and first user message are pinned. Each assistant turn plus its tool results forms one exchange; when appending an exchange pushes the estimate above `max_context_tokens`, the **oldest** exchanges are dropped first (never the newest, never half an exchange, so every tool result still follows its tool call). If the pinned prefix plus the newest exchange still does not fit — or the very first request is already over budget — no further request is sent and the task ends as `context_exhausted`.

**Profiles.** Tool-call round-tripping is implemented for `openai_chat` and `anthropic_messages`; `agentic_loop` with any other profile fails validation with exit `3`. `sse.preset` / `sse.graphql` cannot be combined with it.

**Tool results.** Without `tool_handlers`, every tool call is answered immediately with the deterministic placeholder `{"tool": "<name>", "status": "ok"}`. Tool-call ids missing from the stream are replaced by `call_<turn>_<index>`; Anthropic `tool_use.input` is the parsed argument object (`{}` when the arguments are not a JSON object).

#### `tool_handlers` (mock, HTTP, gRPC, MCP)

`agentic_loop.tool_handlers` maps a tool name (`^[A-Za-z0-9_-]{1,64}$`, or `"*"` for every tool without its own entry; at most 128 entries) to **exactly one** handler. A call for a tool with no handler (and no `"*"`) is answered with a tool error. Handler failures (bad arguments, missing template arguments, transport errors, timeouts, non-2xx HTTP statuses, non-OK gRPC statuses, MCP JSON-RPC errors or `isError` results) never abort the task: the model receives a tool error result (`is_error: true` for Anthropic) with a short JSON message or the response body, and the run counts it in `tool_calls_failed`. Tool calls run one after another in the order the model emitted them.

| Handler | Fields | Behaviour |
|---|---|---|
| `mock` | `latency` (optional, `think_time` syntax: `20ms`, `uniform(5ms, 50ms)`, `normal(20ms, 5ms)`, `exponential(20ms)`), `result` (any JSON; default `{"tool": "<name>", "status": "ok"}`), `is_error` (bool, default `false`), `seed` (u64, default `0`) | Sleeps for a latency drawn from a per-VU `StdRng` seeded with `seed` and the VU id (so each VU's sample sequence is reproducible), then returns `result` (strings verbatim, other JSON compact). No network I/O. |
| `http` | `url` (required), `method` (`GET` \| `POST` default \| `PUT` \| `PATCH` \| `DELETE`), `headers` (static map), `json` (body template), `timeout` (default: `timeouts.request`, max `300s`) | Sends one request through the run's SSRF-pinned connector. Body: the `json` template if set, else the tool arguments object for `POST` / `PUT` / `PATCH`, none for `GET` / `DELETE` (`json` with `GET` is rejected). The response body (text, at most `max_tool_result_bytes`) is the result; a non-2xx status marks it as an error. |
| `grpc` | `target` (required, origin only), `method` (required, `package.Service/Method`, must be unary), `metadata` (static map), `json` (request message template; default: the tool arguments object), `timeout` | Unary call through the same connector. Descriptors come from the **top-level `grpc` block** (`proto_files`, `descriptor_set` or `reflection: true` against the tool server) — that block is allowed on `kind: llm` specs exactly when a gRPC tool handler exists. The method must exist and be unary at startup when descriptors are local (exit `3` otherwise). The response message as JSON is the result; a non-OK status returns `{"error": <message>, "grpc_status": <code>}` as a tool error. |
| `mcp` | `url` (required, static `http(s)://host[:port]/path` endpoint, no `{arg}` placeholders), `tool` (MCP tool name `^[A-Za-z0-9_.-]{1,128}$`; default: the name the model used, handy with `"*"` — a model-supplied name that does not match that pattern is answered with a tool error and never sent), `headers` (static map; `Accept`, `Content-Type`, `Mcp-Session-Id`, `MCP-Protocol-Version`, `Host`, `Content-Length`, `Connection`, `Transfer-Encoding` are rejected), `json` (`arguments` object template; default: the tool arguments object), `timeout` (per call, including a first `initialize`) | Pure-Rust MCP **Streamable HTTP** client (JSON-RPC 2.0, no `rmcp` client, no `stdio`) over the same SSRF-pinned connector. On first use it sends `initialize` (offering protocol `2025-06-18`) and `notifications/initialized`; the `Mcp-Session-Id` and negotiated `MCP-Protocol-Version` are then sent with every `tools/call` and the session is shared by all VUs of the handler (a `404` re-initializes once). Responses may be `application/json` or `text/event-stream`: SSE events are read only until the response with the request's id arrives (progress notifications and server requests are skipped, the stream is then dropped). Raw response bodies are bounded at 256 KiB; `result.content[]` is flattened (text parts verbatim joined by newlines, other parts as compact JSON, `structuredContent` when `content` is empty) and cut to `max_tool_result_bytes` (`<= 64 KiB`) before it is appended to the conversation. `result.isError: true`, JSON-RPC errors, non-2xx statuses and other content types are tool errors. |
| `stdio` | — | **Always rejected** (schema and semantic validation): loadbench never spawns tool processes. MCP tool servers are reached over Streamable HTTP only (`mcp` handler). |

**URL templates and SSRF.** `http.url` is a static `http(s)://host[:port]` origin followed by a path / query template. `{arg}` placeholders (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`) may appear **only in the path and query**; placeholders, user-info or `${…}` left in the origin, fragments (`#`) and `{{var}}` VU templates are rejected. Each placeholder takes the **top-level** tool argument of that name (strings verbatim, numbers / booleans as text, `null` as empty; objects / arrays, missing arguments or non-object arguments are tool errors and nothing is sent) and is encoded with `percent_encoding::NON_ALPHANUMERIC`, so `/`, `.`, `?`, `#`, `%` and spaces can never change the path, query or host. Because a missing argument is a tool error, list every placeholder argument in the tool's JSON Schema `required` array (e.g. `required: ["query", "limit"]` for `/v1/search/{query}?limit={limit}`); an optional argument the model omits would otherwise fail the call and count in `tool_calls_failed`. Before any load, every tool origin, gRPC `target` and MCP `url` is checked against the run's `EffectivePolicy` SSRF policy (host allowlist plus IP-literal loopback / private / metadata CIDR rules, as for step `target` overrides), and every request is re-checked after DNS and pinned to the validated IP like any other dial. Tool requests also count against `max_rps` / `max_in_flight`. Rendered URLs and request bodies (HTTP bodies, gRPC request messages and MCP `tools/call` arguments) are capped at 64 KiB serialized; a larger rendering is a tool error and nothing is sent. Credential values in `http.headers`, `grpc.metadata` and `mcp.headers` (sensitive names such as `authorization`, `x-api-key`) are registered with the redactor, so a tool server that echoes them never leaks them into error records or reports.

**JSON templates** (`http.json`, `grpc.json`, `mcp.json`) are walked as JSON: a string that is exactly `"{arg}"` is replaced by the argument's JSON value (keeping its type), and `{arg}` inside a longer string is replaced by the scalar's text. The result is serialized by `serde_json`, so quotes, backslashes and control characters in arguments are always JSON-escaped. Other `{…}` text stays literal.

**Caps.** `max_tool_calls_per_turn` (default `8`) bounds the calls executed per turn; argument text is capped at `max_tool_argument_bytes` before dispatch, and HTTP response bodies are read only up to `max_tool_result_bytes` (`<= 64 KiB`) — every result is truncated to that cap before it is appended to the conversation.

`mock.seed`, `mock.is_error` and `http.timeout` / `grpc.timeout` / `mcp.timeout` accept `${ENV}` placeholders (coerced to integer, boolean and duration).

```yaml
          agentic_loop:
            max_turns: 6
            max_context_tokens: 16000
            tool_handlers:
              get_weather:
                mock: { latency: "uniform(5ms, 40ms)", seed: 42, result: { temp_c: 21, sky: "clear" } }
              search_docs:
                http:
                  method: "GET"
                  url: "https://tools.staging.example.com/v1/search/{query}?limit={limit}"
                  headers: { authorization: "Bearer ${TOOLS_API_KEY}" }
                  timeout: "2s"
              create_ticket:
                http:
                  url: "https://tools.staging.example.com/v1/tickets"
                  json: { title: "{title}", priority: "{priority}", source: "agent {title}" }
              lookup_user:
                grpc: { target: "https://users.staging.example.com", method: "acme.users.v1.Users/Get", json: { id: "{user_id}" } }
              lookup_ticket:
                mcp:
                  url: "https://mcp.staging.example.com/mcp"
                  tool: "tickets.get"
                  json: { ticket_id: "{id}" }
                  headers: { authorization: "Bearer ${MCP_TOKEN}" }
              "*":
                mock: { result: { error: "unknown tool" }, is_error: true }
```

**Metrics.** The step's latency sample covers the whole task (all turns and tool execution), its `ttfe` is the first turn's, and `checks` run against the last turn's response. One step request is counted per task; per-turn LLM calls are counted by the LLM telemetry. Run reports (`RunReport.summary.metrics`) gain two entries whenever agent tasks ran:

| Metric | Unit | Meaning |
|---|---|---|
| `agent_turns` | `turns` | Distribution (`min`/`mean`/`p50`/`p90`/`p95`/`p99`/`max`, exact) of LLM requests per finished agent task; `samples` = finished tasks. |
| `agent_task_success_rate` | `ratio` | Tasks that ended with `finish_reason: stop` divided by finished tasks (the value is repeated in every stat field); `samples` = finished tasks. |

The full aggregate (tasks by outcome, `turns_total`, tool calls executed / failed / dropped, truncations, context trims) is also available programmatically as `RunSummary.agentic`. Every turn also lands in the `llm_*` telemetry (run summary and the per-step `<step>:llm_ttft` / `llm_itl` / `llm_tpot` series), so `llm_requests` counts turns, not tasks. Both the `llm_*` and the `agent_*` entries appear in CLI `--output-json` reports and in MCP `diff_baseline` reports; MCP `get_results` returns the underlying `RunSummary` (`llm`, `agentic`, `llm_cost`).

```yaml
      - name: "task"
        sse:
          path: "/v1/chat/completions"
          profile: "openai_chat"
          llm:
            model: "example-model"
            system_prompt: "You are an agent. Use tools when they help."
            prompt_dataset: "tasks"
            max_tokens: 256
            tools:
              - name: "get_weather"
                parameters: { type: "object", properties: { city: { type: "string" } } }
          agentic_loop:
            max_turns: 6
            max_context_tokens: 16000
```

See [`examples/llm-agentic-loop.yaml`](../examples/llm-agentic-loop.yaml).

---

## 6d. LLM `pricing` and the `max_estimated_cost_usd` cost cap (`--features llm`)

Every LLM request (`kind: llm` steps and `sse.profile` steps) is priced and accounted in an exact-integer **nano-USD** ledger (`1 USD = 1_000_000_000`), so budgets never drift through floating-point accumulation. USD values in YAML are converted once at parse time.

```yaml
pricing:                       # USD per 1M tokens, keyed by model name
  example-model:
    input_per_1m: 3.0          # required
    output_per_1m: 15.0        # required
    cached_per_1m: 0.3         # optional; defaults to input_per_1m
    reasoning_per_1m: 15.0     # optional; defaults to output_per_1m
  "*":                         # optional wildcard for any model without an exact entry
    input_per_1m: 1.0
    output_per_1m: 4.0

safety:
  max_estimated_cost_usd: 5.0  # USD; must be > 0 (NaN/Inf/<= 0 rejected at parse time)
```

- **Model resolution:** the request body's `model` field (for `sse.llm` presets: `sse.llm.model`, and the literal `max_tokens` is `sse.llm.max_tokens`), else a Gemini-style `models/<name>:` path segment. Templated values (`{{...}}` / `${...}`) count as unknown and match only `"*"`.
- **The built-in pricing table is empty.** A **non-loopback** LLM target whose model has no YAML `pricing` entry (or operator-policy `pricing` entry) fails pre-flight with exit `3` — unknown models fail closed. Loopback targets (`localhost`, `127.0.0.0/8`, `::1`; local Ollama / vLLM) cost `$0` unless you price them.
- **Operator floors:** under an operator policy (`--policy`) or the MCP sandbox, spec `pricing` is raised field-wise to the operator's `pricing` rates — YAML can never under-price tokens against an operator cap. With an active cap, a non-loopback step also **requires** an operator price for its model (exact entry or operator `"*"`; templated models need the `"*"` entry), else pre-flight fails with exit `3`.
- **Loopback classification:** a step dials an absolute `sse.path` (scheme matched case-insensitively) else its `target`. A templated `sse.path` not starting with `/`, or any templated URL, is never loopback (fail closed), and at runtime a loopback-priced call whose rendered URI (after templating / Rhai hooks) points at a non-loopback host is refused before dialing. That refusal counts as a **failed request** (transport-error status class, `http_req_failed`, an error-ring entry containing `refusing to dial`; an agent task ends as `failed`), not as a cost-cap stop. The `loadbench mcp` `validate_spec` document path (`allow_unresolved_env`) uses the same classification.
- **Cap intersection:** the effective cap is `min(operator policy, --max-cost-usd, safety.max_estimated_cost_usd)`; YAML can only lower it.
- **Every pricing number accepts `${ENV}`** (coerced to a number); so does `safety.max_estimated_cost_usd`.

**3-phase ledger.** For each call the engine:

1. **Reserves** the worst case *before dialing*: `prompt_est * max(input, cached) + max_tokens * max(output, reasoning)`, where `prompt_est = ceil(chars / 4)` of the rendered request body and `max_tokens` is read from the rendered body (`max_tokens`, `max_completion_tokens`, `max_output_tokens`, `generationConfig.maxOutputTokens`, `max_new_tokens`, `parameters.max_new_tokens`, `options.num_predict`). When several of these fields are present the **largest** one is reserved (a server may honour any of them); if any present field is not a non-negative integer (templated, `null`, or a negative "unlimited" sentinel such as `-1`) the limit counts as unbounded, i.e. as missing `max_tokens` (see below). If settled spend plus the reservation would exceed the cap, nothing is sent and the run stops gracefully with **exit `2`**. If the request only fails to fit because of other in-flight calls' outstanding reservations, it waits for them to settle and retries instead (the breaker is not tripped).
2. **Reconciles** the server `usage` (prompt incl. cached, completion incl. reasoning, falling back to the prompt estimate per missing field) and refunds the unused reservation. A completed `2xx` stream that reports no `completion_tokens` keeps its full output reservation (`max(ceil(chars / 4), max_tokens)` tokens at `max(output, reasoning)`): hidden reasoning tokens are billed but never streamed, so they cannot be refunded on an estimate. A `429` or a failure before response headers costs `$0`; any other response (including `4xx`/`5xx` after headers) pays at least for the prompt.
3. **Settles** aborted, timed-out and cancelled streams from the emitted text: prompt plus `ceil(emitted chars / 4)` output tokens at `max(output, reasoning)`.

When settled spend reaches the cap, or settled spend alone cannot fit a new reservation, the cost circuit breaker trips (`$0` calls never trip it): in-flight calls finish (and are settled), no new LLM request is dialed, and the run exits `2`.

**Missing `max_tokens` while a cap is active:** under an operator policy (`--policy`) or the MCP sandbox the run fails pre-flight with exit `3` (every LLM request must carry a literal `max_tokens`); in standalone CLI mode (`--max-cost-usd` / YAML cap only) the call reserves `DEFAULT_RESERVATION_MAX_TOKENS = 4096` output tokens instead.

The JSON report records the estimate under `summary.llm_cost`:

```json
"llm_cost": {
  "estimated_cost_nano_usd": 68000,
  "estimated_cost_usd": 0.000068,
  "max_estimated_cost_nano_usd": 100000,
  "max_estimated_cost_usd": 0.0001,
  "reserved_nano_usd": 0,
  "calls_settled": 4,
  "reservations_denied": 1,
  "budget_exhausted": true
}
```

**`agentic_loop` steps** reserve, reconcile and settle **every turn** separately (each turn's `prompt_est` covers the whole conversation resent on that turn). A turn refused by the ledger ends the agent task as `budget_refused`: it is not counted as a finished or failed task, nor as a failed request, and the run stops gracefully with exit `2`.

`run --repeat N` and `find-limit` share one ledger across every repeat / probe, so the cap is cumulative. Costs are **estimates** from your configured prices and the server-reported (or estimated) token counts, not provider invoices.

**MCP sandbox (`loadbench mcp`).** LLM requests (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`; scenario, `setup`, `teardown` and `auth` steps) whose dial URL — an absolute `sse.path`, else the step `target`, else the spec `target` — is not loopback (`127.0.0.0/8`, `::1`, IPv4-mapped loopback, `localhost`) are rejected with exit-`3` semantics unless the operator started the server with `--allow-external-llm` **and** an operator cost cap (`--max-cost-usd` or `--policy`). Each such request must also carry a literal `max_tokens` (error path `.../sse/json` or `.../sse/llm/max_tokens`). A spec-level `safety.max_estimated_cost_usd` can lower the operator cap but never satisfies this requirement on its own, and templated (`${...}`) targets count as external. Credential headers on LLM steps (`authorization`, `x-api-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`) are always redacted.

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
| `llm_tokens_per_sec` | `llm_tokens_per_sec{type:output} > 50` | LLM token throughput (`tok/s`; `type:output` matches `llm_tokens_per_sec` / `llm_output_tokens_per_sec`) |
| `llm_tool_call_valid_rate` | `llm_tool_call_valid_rate >= 0.99` | Share of tool calls with schema-valid arguments (ratio or `%`) |
| `llm_rate_limited` | `llm_rate_limited == 0` | LLM `429` responses |

Supported tag filters per metric:
- `http_req_duration`, `http_req_service_duration`, `iteration_co_duration`: `quantile` (default `p95`) and `scenario:<name>` (for example `http_req_duration{scenario:checkout,quantile:p95} < 300ms`; `step:<name>` is not supported).
- `http_req_failed`: `scenario:<name>`.
- `baseline_diff`: `metric:<name>` and `quantile:<name>`.
- `dropped_iterations`, `policy_throttled_total`: no tags allowed.
- `llm_ttft`, `llm_itl`, `llm_tpot`: `quantile` (default `p95`); the value is a duration (a bare number means milliseconds).
- `llm_tokens_per_sec`: `type:output` (default — matches `llm_tokens_per_sec` / `llm_output_tokens_per_sec` in `RunReport.summary.metrics`), `type:input` (`llm_input_tokens_per_sec`), or `type:cached` (`llm_cached_tokens_per_sec`); the value is a plain number (evaluated in `tok/s`).
- `llm_tool_call_valid_rate`, `llm_rate_limited`: no tags allowed.
- The `llm_*` thresholds fail closed when the metric has no samples (for example a run with no LLM calls, no completed multi-token stream for `llm_tpot`, or no tool calls for `llm_tool_call_valid_rate`); `llm_rate_limited` is `0` when no LLM calls were made. `baseline_diff{metric:llm_ttft,quantile:p95} < +15%` also works.
