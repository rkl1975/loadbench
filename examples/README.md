# `loadbench` Examples

Validated scenario specs, operator policies, Kubernetes custom resources, MCP client config, and supporting fixtures for [`loadbench`](../README.md). See the [YAML v1 Configuration Reference](../docs/yaml-reference.md) for the full schema.

## Validating Examples

Every bundled `loadbench` scenario spec passes strict v1 validation (`loadbench validate --strict`), using `--allow-unresolved-env` for specs that reference `${ENV}` placeholders:

```bash
# Validate a self-contained spec
loadbench validate --strict examples/http-basic.yaml

# Validate a spec that contains ${ENV} placeholders without setting secrets locally
loadbench validate --strict --allow-unresolved-env examples/http-extract-feeders.yaml

# Validate all scenario specs with a full-featured binary (excluding policy, K8s CR, and MCP client config files)
for spec in examples/*.yaml; do
  case "$(basename "$spec")" in
    operator-*.yaml) continue ;;
  esac
  loadbench validate --strict --allow-unresolved-env "$spec"
done
```

> **Feature flags:** Release binaries ship with `--all-features`. If you build from source with a subset of Cargo features, specs requiring a disabled feature fail fast with exit `3`.

---

## Core (Default Build — No Extra Features Required)

| File | Kind / Type | Notes |
| :--- | :--- | :--- |
| [`http-basic.yaml`](./http-basic.yaml) | `kind: http` | Minimal HTTP load test with phases, checks, and thresholds |
| [`ci-baseline-gate.yaml`](./ci-baseline-gate.yaml) | `kind: http` | CI/CD SLO and `--baseline` regression gate example |
| [`http-extract-feeders.yaml`](./http-extract-feeders.yaml) | `kind: http` | Auth setup, JSONPath extraction, and [`users.csv`](./users.csv) feeder (`${CLIENT_ID}`, `${CLIENT_SECRET}`) |
| [`find-limit.yaml`](./find-limit.yaml) | `kind: http` | Capacity discovery spec for `loadbench find-limit` |
| [`replay.yaml`](./replay.yaml) | `kind: replay` | Timestamp-paced HAR 1.2 traffic replay using [`traces/sample.har`](./traces/sample.har) |
| [`oauth2-client-credentials.yaml`](./oauth2-client-credentials.yaml) | `kind: http` | Declarative `auth.oauth2_client_credentials` token exchange (`${OAUTH_CLIENT_ID}`, `${OAUTH_CLIENT_SECRET}`) |
| [`jwt-assertion.yaml`](./jwt-assertion.yaml) | `kind: http` | RFC 7523 `auth.jwt_assertion` (`jwt-bearer` grant) |
| [`operator-policy.yaml`](./operator-policy.yaml) | Operator policy | Immutable `--policy` safety ceiling file (passed to `--policy`, not `validate`) |

## `--features protocols` (gRPC, WebSockets, SSE, Mixed Journeys)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`grpc-echo.yaml`](./grpc-echo.yaml) | `kind: grpc` | Dynamic unary gRPC using [`proto/echo.proto`](./proto/echo.proto) |
| [`grpc-streaming.yaml`](./grpc-streaming.yaml) | `kind: grpc` | Server/client/bidi gRPC streaming using [`proto/events.proto`](./proto/events.proto) |
| [`ws-chat.yaml`](./ws-chat.yaml) | `kind: ws` | WebSocket framing and event checks |
| [`sse-events.yaml`](./sse-events.yaml) | `kind: sse` | General Server-Sent Events stream checks |
| [`graphql-sse.yaml`](./graphql-sse.yaml) | `kind: sse` | GraphQL subscription over SSE with `graphql_no_errors` (`${AUTH_TOKEN}`) |
| [`mixed-journey.yaml`](./mixed-journey.yaml) | `kind: mixed` | Multi-protocol journey chaining HTTP login into gRPC streaming (`${DEMO_PASSWORD}`) |

## `--features http3` (HTTP/3 over QUIC)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`http3-quic.yaml`](./http3-quic.yaml) | `kind: http3` | HTTP/3 over QUIC with `Alt-Svc` and split handshake/stream metrics |

## `--features llm` (AI / LLM & Agentic Benchmarking; implies `protocols`)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`llm-openai-chat.yaml`](./llm-openai-chat.yaml) | `kind: llm` | OpenAI-compatible chat streaming (`openai_chat`) with TTFT/ITL/TPOT telemetry (`${OPENAI_API_KEY}`) |
| [`llm-chat.yaml`](./llm-chat.yaml) | `kind: llm` | Local loopback LLM chat benchmark with `pricing` and cost cap (`${LLM_API_KEY}`) |
| [`llm-prompt-dataset.yaml`](./llm-prompt-dataset.yaml) | `kind: llm` | Prompt corpus replay using [`llm-prompts.jsonl`](./llm-prompts.jsonl) |
| [`llm-agentic-loop.yaml`](./llm-agentic-loop.yaml) | `kind: llm` | Multi-turn `sse.agentic_loop` with `tool_handlers` and turn/success metrics |

## `--features object-store` (Authenticated Object-Store Feeders)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`aws-sigv4-s3-feeder.yaml`](./aws-sigv4-s3-feeder.yaml) | `kind: http` | Authenticated `s3://` Range-GET feeder (`object_store`) + `auth.aws_sigv4` target signing (`${AWS_ACCESS_KEY_ID}`, `${AWS_SECRET_ACCESS_KEY}`) |

## `--features telemetry` + `--features scripting` (Telemetry Sinks & Rhai Hooks)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`telemetry-and-hooks.yaml`](./telemetry-and-hooks.yaml) | `kind: http` | Prometheus Remote Write, OTLP, metrics server, and Rhai [`hooks/sign-request.rhai`](./hooks/sign-request.rhai) (optional commented-out `${METRICS_SCRAPE_TOKEN}`, `${OTLP_API_KEY}`, `${PROM_WRITE_TOKEN}` placeholders) |

## `--features wasm-hooks` (Sandboxed `wasmi` WASM Hooks)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`wasm-hook.yaml`](./wasm-hook.yaml) | `kind: http` | Fuel-metered `wasmi` `before_request` hook (WAT source in [`hooks/add-header.wat`](./hooks/add-header.wat)) |

## `--features mcp` (MCP Client Configuration)

| File | Type | Notes |
| :--- | :--- | :--- |
| [`mcp-client-config.json`](./mcp-client-config.json) | MCP client config | Sample stdio/HTTP client snippet for `loadbench mcp` (not a `loadbench.yaml` spec) |

## Kubernetes Operator (`loadbench-operator` Standalone Crate)

| File | Kind | Notes |
| :--- | :--- | :--- |
| [`operator-loadtest.yaml`](./operator-loadtest.yaml) | `LoadTest` (`loadbench.dev/v1alpha1`) | Single-run Kubernetes custom resource for `loadbench-operator` |
| [`operator-loadtestcluster.yaml`](./operator-loadtestcluster.yaml) | `LoadTestCluster` (`loadbench.dev/v1alpha1`) | Warm worker pool Kubernetes custom resource for `loadbench-operator` |

## Supporting Fixtures & Assets

- [`users.csv`](./users.csv) — Sample CSV feeder used by [`http-extract-feeders.yaml`](./http-extract-feeders.yaml)
- [`llm-prompts.jsonl`](./llm-prompts.jsonl) — Sample JSONL prompt corpus used by [`llm-prompt-dataset.yaml`](./llm-prompt-dataset.yaml)
- [`hooks/`](./hooks/) — Hook sources ([`sign-request.rhai`](./hooks/sign-request.rhai), [`add-header.wat`](./hooks/add-header.wat))
- [`proto/`](./proto/) — Protobuf schemas ([`echo.proto`](./proto/echo.proto), [`events.proto`](./proto/events.proto))
- [`traces/`](./traces/) — Replay trace fixture ([`sample.har`](./traces/sample.har))
