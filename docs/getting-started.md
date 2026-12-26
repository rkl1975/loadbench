# Getting Started with `loadbench`

This guide covers installing `loadbench`, choosing between slim and full builds, scaffolding your first test from an existing API call or spec, and gating CI merges on latency regressions.

---

## 1. Installation

### Shell Installer (Linux `musl` & macOS)

Installs the latest release archive, verifies it against the release's `SHA256SUMS.txt` manifest and its Cosign signature (`SHA256SUMS.txt.bundle`, required by default with `cosign` v3.0.0+), and places the binary on your `PATH`:

```bash
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash
```

Install a specific version or custom directory, or explicitly opt into checksum-only HTTPS verification when `cosign` or a `.bundle` is unavailable:

```bash
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | \
  bash -s -- --version v1.0.0 --install-dir "$HOME/.local/bin"

# Explicit opt-out: warn and continue with SHA256SUMS.txt only when cosign or .bundle is unavailable
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | \
  bash -s -- --allow-unsigned
```

| Flag / variable | Default | Effect |
| :--- | :--- | :--- |
| `-v`, `--version <TAG>` / `LOADBENCH_VERSION` | `latest` | Release tag to install (`v1.0.0` or `1.0.0`) |
| `-d`, `--install-dir <DIR>` / `LOADBENCH_INSTALL_DIR` | `/usr/local/bin` as root (if writable), else `~/.local/bin` | Destination directory |
| `--require-cosign` | on | Explicitly require `cosign` v3.0.0 or later and a valid `SHA256SUMS.txt.bundle` (default behavior; cannot be combined with `--allow-unsigned`) |
| `--allow-unsigned` | off | Opt out of the default Cosign requirement: warn and continue on HTTPS + `SHA256SUMS.txt` when `cosign` is missing (or older than v3.0.0) or `SHA256SUMS.txt.bundle` is HTTP 404. Invalid signatures and non-404 bundle download errors still abort |
| `--allow-custom-repo` | off | Required to honor `LOADBENCH_REPO=<owner/repo>`, for mirrors of the official `rkl1975/loadbench` releases. The Cosign signer identity stays pinned to the official release workflow, so releases signed by a fork fail verification. Setting `LOADBENCH_REPO` without the flag is an error, so an inherited environment variable cannot silently redirect the download |
| `-h`, `--help` | | Print usage |

**How verification works:**

1. By default (or with `--require-cosign`), the installer checks before downloading that `cosign` v3.0.0 or later is on `PATH` (an older or unidentifiable `cosign` fails closed).
2. It downloads the archive (`loadbench-<tag>-<target>.tar.gz`), `SHA256SUMS.txt`, and `SHA256SUMS.txt.bundle`, then runs `cosign verify-blob` on `SHA256SUMS.txt` pinned to this repository's release workflow (`--certificate-oidc-issuer https://token.actions.githubusercontent.com`, `--certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'`). A missing bundle aborts unless `--allow-unsigned` is passed; a bundle that fails verification always aborts, even with `--allow-unsigned`.
3. The archive's SHA-256 must match its entry in `SHA256SUMS.txt`; any mismatch aborts the install.

Every download uses HTTPS only (redirects included), ignores `~/.curlrc`, and is time-bounded (`--connect-timeout 20`, `--max-time 600`); a timeout or any download error other than a missing (HTTP 404) `.bundle` aborts the install.

To verify a download by hand (or check build provenance with `gh attestation verify`), follow [`SECURITY.md`](../SECURITY.md). Releases cut while the repository was private carry no Cosign bundles or attestations, so pass `--allow-unsigned` only if you intentionally trust those releases via HTTPS + `SHA256SUMS.txt`.

### Homebrew (Private Tap)

```bash
brew tap rkl1975/tap https://github.com/rkl1975/homebrew-tap.git
brew install loadbench
```

> **Note:** Official release tarballs (used by `install.sh` and Homebrew) and GHCR Docker images ship with `--all-features` enabled (all 11 features, including `mcp`, `cluster`, `dashboard`, `http3`, `llm`, and `wasm-hooks`). Building from source with `cargo build --release -p loadbench-cli` (without `--all-features`) produces the slim core binary; see [Build from Source](#build-from-source-cargo-feature-flags) to customize feature flags.

### Docker / GHCR (Multi-Arch Distroless)

The [`Dockerfile`](../Dockerfile) compiles a static `musl` binary with `--all-features` using the digest-pinned `rust:*-alpine` builder and ships it in Debian distroless static `nonroot` (UID `65532`) with `/data` mounted as the working directory:

```bash
docker run --rm -v "$PWD:/data" ghcr.io/rkl1975/loadbench:latest --help
```

### Build from Source (Cargo Feature Flags)

Requires the latest stable Rust toolchain (configured via [`rust-toolchain.toml`](../rust-toolchain.toml), `edition = 2024`). Zero external C/C++ system libraries (such as OpenSSL, zlib, or `protoc`) are needed (a standard C compiler is only required for `ring`'s bundled C/asm; `rustls` + `ring`, `flate2` `rust_backend`, `protox` instead of `protoc`):

```bash
# Slim core binary (YAML v1, HTTP/1.1 & H2, cURL/HAR/OpenAPI/Postman importers, feeders, diff, HTML report)
cargo build --release -p loadbench-cli

# Full binary (adds mcp, cluster, object-store, tui, dashboard, protocols, http3, telemetry, scripting, wasm-hooks, llm)
cargo build --release -p loadbench-cli --all-features
```

| Feature Flag | Capabilities Enabled | CLI Commands Added |
| :--- | :--- | :--- |
| *(default slim)* | HTTP/1.1 & HTTP/2, YAML v1, feeders, importers, HTML/JSON/NDJSON/JUnit reports, diff, statistical comparison, capacity discovery, traffic replay, cron scheduler | `run`, `schedule`, `validate`, `diff`, `compare`, `find-limit`, `replay`, `init`, `report` |
| `mcp` | Sandboxed Model Context Protocol server (`rmcp` + `axum` + `cap-std`) | `mcp` |
| `cluster` | Distributed coordinator/worker (`tonic` mTLS, lossless `hdrhistogram` merging) | `certs`, `coordinator`, `worker` |
| `object-store` | SSRF-pinned HTTP Range GET feeders (anonymous or authenticated `s3://` SigV4, `gs://` Bearer, `az://` SharedKey/SAS via `feeders.*.object_store`), `.idx` hot-row cache and cluster feeder sharding | `index` |
| `protocols` | Dynamic gRPC (`protox`/`prost-reflect`), WebSockets, General SSE | `kind: grpc \| ws \| sse` in `loadbench.yaml` (`validate`, `run`, `schedule`, `coordinator --spec`) |
| `http3` | HTTP/3 over QUIC (`quinn` + `h3` + `rustls`/`ring`) | `kind: http3` in `loadbench.yaml` (`validate`, `run`, `schedule`, `coordinator --spec`) |
| `telemetry` | Prometheus `/metrics` & Remote Write, OTLP/HTTP protobuf | `telemetry:` block in `loadbench.yaml` (`run`, `schedule`, `coordinator --spec`, `--allow-non-loopback-metrics`) |
| `scripting` | Sandboxed `rhai` (`sync`) `before_request` / `after_response` hooks | `hooks:` block in `loadbench.yaml` (`validate`, `run`, `schedule`, `coordinator --spec`) |
| `wasm-hooks` | Sandboxed `wasmi` WASM `before_request` / `after_response` hooks (ABI v1). **Not** in the default build: only included by `--all-features` / the full release binary | `hooks.*.wasm_path` / `wasm_inline` in `loadbench.yaml` (`validate`, `run`, `schedule`, `coordinator --spec`), `mcp --allow-wasm` |
| `llm` | LLM streaming decoders (`openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse`, `custom_sse`) with server `usage` + `ceil(chars/4)` token fallback, TTFT/ITL/TPOT telemetry, `sse.llm` prompt presets, native `sse.agentic_loop` tool calling, and the nano-USD cost ledger; implies `protocols` | `kind: llm`, `sse.profile` / `sse.llm` / `sse.agentic_loop` steps and `pricing:` (`validate`, `run`, `schedule`, `find-limit`, `coordinator --spec`), `--max-cost-usd`, `mcp --allow-external-llm` |
| `tui` | Live `ratatui` terminal UI (`--tui`, auto-disabled on non-TTY) | `run --tui` |
| `dashboard` | Embedded `axum` SPA (`loadbench ui`) + `RunHistoryStore` | `ui` |

---

## 2. 5-Minute Quickstart

### Step 1: Scaffold a Scenario (`loadbench init`)

Generate a schema-valid `loadbench.yaml` from a cURL command, HAR capture, OpenAPI 3.x spec, GraphQL schema, `.proto` file, or Postman, Insomnia, or Bruno collection. Sensitive tokens/headers (`Authorization`, `Cookie`, API keys) are automatically replaced with `${ENV_VAR}` placeholders:

```bash
# From cURL
loadbench init --from-curl \
  "curl -H 'Authorization: Bearer secret123' https://staging.example.com/api/v1/items" \
  -o loadbench.yaml

# Or from OpenAPI 3.x / Postman / HAR
loadbench init --from-openapi openapi.yaml -o loadbench.yaml
loadbench init --from-postman collection.json -o loadbench.yaml
loadbench init --from-har session.har -o loadbench.yaml
loadbench init --from-graphql schema.graphql -o loadbench.yaml
loadbench init --from-proto service.proto -o loadbench.yaml
loadbench init --from-insomnia insomnia.json -o loadbench.yaml
loadbench init --from-bruno ./bruno-collection -o loadbench.yaml
```

### Step 2: Validate Against the Embedded JSON Schema

```bash
# Require all ${ENV_VAR} placeholders to be set in environment
AUTH_TOKEN=secret123 loadbench validate loadbench.yaml

# Or check syntax/schema in CI without secrets exported yet
loadbench validate --allow-unresolved-env loadbench.yaml
```

Valid configs exit `0`; schema or environment errors report `file:line:col: [json_path] message` and exit `3`.

Add `--strict` in CI to also fail (exit `3`) on hygiene warnings. Each warning is printed to stderr on its own line with the JSON-pointer path of the offending field:

```bash
loadbench validate --strict --allow-unresolved-env loadbench.yaml
```

`--strict` flags plaintext `http://` / `ws://` / `grpc://` URLs to non-loopback hosts in the target / base URL, MCP endpoints, and telemetry `endpoint`s, and remote feeders fetched over plaintext `http://` from a non-loopback host. Loopback hosts (`127.0.0.0/8`, `::1`, `localhost`) are exempt, so local model servers and mocks stay clean. Plain `validate` (without `--strict`) is unchanged. The rules and the `1.x` stability promise are described in the [v1 Compatibility Guarantee](./compatibility-v1.md).

### Step 3: Dry-Run and 1-VU Smoke Trace

Never blast a staging environment with an untested template:

```bash
# Resolve env vars and render preview URLs with ZERO network traffic
AUTH_TOKEN=secret123 loadbench run --dry-run loadbench.yaml

# Execute 1 VU for 1 iteration and inspect the redacted JSON trace
AUTH_TOKEN=secret123 loadbench run --smoke loadbench.yaml
```

### Step 4: Execute, Save `RunReport`, and Generate HTML

```bash
# Run the test and write versioned RunReport JSON (schema_version: "1.0")
AUTH_TOKEN=secret123 loadbench run --output-json baseline.json loadbench.yaml

# Render a zero-CDN, offline interactive HTML report
loadbench report baseline.json -o report.html
```

---

## 3. Your First CI Regression Gate

Compare every pull request against `baseline.json` in one command (`loadbench run --baseline`) or offline (`loadbench diff`), or use [`action/action.yml`](../action/action.yml):

```bash
# Single-command CI gate (exits 1 if p95 regresses > +15% with >= 100 samples)
loadbench run \
  --policy examples/operator-policy.yaml \
  --baseline baseline.json \
  --diff-format markdown \
  --output-json current.json \
  examples/ci-baseline-gate.yaml

# Standalone comparison producing JUnit XML for CI test tabs
loadbench diff \
  --baseline baseline.json \
  current.json \
  --threshold "baseline_diff{metric:http_req_duration,quantile:p95} < +15%" \
  --format junit > junit-diff.xml
```

### Deterministic Exit Codes (frozen in `v1.0.0`)

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Pass — run completed and all thresholds / baseline diffs passed (also a `compare` verdict of `inconclusive`) |
| `1` | Failure — SLO threshold / check or `baseline_diff` regression failed, a significant `compare` regression, or `feeder` `on_exhausted: error` |
| `2` | Aborted — `abort_on` circuit breaker tripped, LLM cost cap (`--max-cost-usd` / `safety.max_estimated_cost_usd`) reached, or a cluster worker dropped under `--on-worker-drop abort` (takes precedence over `1`) |
| `3` | Configuration / Input / Policy / Feature-gate error — invalid YAML, JSON Schema violation, missing `${ENV}`, disabled Cargo feature (`object-store`/`protocols`/`http3`/`telemetry`/`scripting`/`wasm-hooks`/`llm`), unpriced non-loopback LLM model, or a missing LLM `max_tokens` or operator price under an operator-policy cost cap, `loadbench mcp --allow-external-llm` without an operator cost cap, invalid `--policy`, non-loopback `metrics_server.bind` without `--allow-non-loopback-metrics`, invalid `--tls-ca`, invalid Rhai or WASM hooks, SSRF/policy rejection, pre-flight failure, invalid CLI arguments, or any `validate --strict` hygiene warning |
| `4` | Runtime / Cluster error — internal execution, I/O, or distributed transport failure |
| `130` | Interrupted — `SIGINT` / Ctrl-C on every subcommand that runs load (`run`, `schedule`, `find-limit`, `replay`, `coordinator --spec`), including the Ctrl+C key in the interactive TUI. On `run`, `schedule`, and `find-limit` the first Ctrl-C drains gracefully (bounded by `timeouts.graceful_stop`) and a second one hard-stops; both exit `130`, distinct from a circuit-breaker abort (`2`). Server modes (`ui`, `worker`, `coordinator` without `--spec`) exit `0` on Ctrl-C; `mcp` is killed by the default `SIGINT` action (shells report `130`) |

These codes are part of the v1 contract and will not change within `1.x` (see the [v1 Compatibility Guarantee](./compatibility-v1.md)).

---

### Multi-Run Statistical Gates, Capacity Discovery & Replay (`v0.7.0`)

```bash
# Gate on a statistically significant regression across repeat runs, not one noisy pair
loadbench run loadbench.yaml --repeat 5 --cooldown 10s --runs-dir .loadbench/runs --tag main
loadbench compare --runs-dir .loadbench/runs --baseline-tag main --last-n 10 --current-tag pr-123

# Find max sustainable RPS and the latency knee (bounded by max_rps, --max-probes, max_duration)
loadbench find-limit examples/find-limit.yaml --policy examples/operator-policy.yaml --output capacity.json

# Replay recorded traffic at 2x speed against staging (auth stripped, mutations skipped)
loadbench replay --spec examples/replay.yaml
```

See the [CLI reference](./cli-reference.md#loadbench-compare) for every flag and exit code.

### Live Control: TUI, Cluster Dashboard & Kubernetes Operator (`v0.8.0`)

```bash
# Interactive TUI: + / - change the rate by 10%, p pauses, x stops, q quits, Ctrl+C interrupts (exit 130)
loadbench run loadbench.yaml --tui

# Cluster with an operator client cert for live control (regenerate any v0.7 certs: they are rejected)
loadbench certs --out-dir ./certs --workers worker-1,worker-2 --operators alice
loadbench ui --attach https://127.0.0.1:50051 --ca ./certs/ca.crt --cert ./certs/alice.crt --key ./certs/alice.key \
  --ca-pin <ca_pin_sha256 printed by loadbench certs>

# Kubernetes: install the operator (CRDs, immutable policy ConfigMap: edit allow_hosts first, RBAC, NetworkPolicy, Deployment),
# create the scenario ConfigMap (`checkout-spec`, key `loadbench.yaml`), and apply the LoadTest
kubectl apply -f deploy/operator/crds.json
kubectl apply -f deploy/operator/policy-configmap.yaml -f deploy/operator/rbac.yaml -f deploy/k8s/networkpolicy.yaml -f deploy/operator/deployment.yaml
kubectl create configmap checkout-spec --from-file=loadbench.yaml=examples/http-basic.yaml
kubectl apply -f examples/operator-loadtest.yaml
```

See [Integrations](./integrations.md#3-live-terminal-ui---tui) and [Distributed Cluster](./distributed-cluster.md#6-kubernetes-operator-loadbench-operator).

### LLM & Agentic Benchmarks (`--features llm`)

```bash
# Benchmark a local OpenAI-compatible model server (vLLM on :8000, Ollama on :11434, ...)
loadbench validate examples/llm-openai-chat.yaml
loadbench run examples/llm-openai-chat.yaml --allow-loopback --output-json llm.json

# Multi-turn agent tasks with tool calls; stop gracefully (exit 2) once $1 of estimated spend is reached
loadbench run examples/llm-agentic-loop.yaml --allow-loopback --max-cost-usd 1
```

Reports gain `llm_ttft`, `llm_itl`, `llm_tpot`, `llm_tokens_per_sec`, `agent_turns` and friends, plus `summary.llm_cost`. A non-loopback model needs a `pricing:` entry (the built-in table is empty), and provider keys (`authorization`, `x-api-key`, `x-goog-api-key`, `openai-organization`) are always redacted. See [Protocols §5a](./protocols-and-scripting.md#5a-llm-streaming-profiles---features-llm) and [LLM cost guardrails](./security-and-safety.md#llm-cost-guardrails---features-llm).

---

## Next Steps

- Author complex multi-step flows and feeders with the [**YAML v1 Reference**](./yaml-reference.md).
- Lock down network access and secrets in [**Security & Safety**](./security-and-safety.md).
- Browse tested sample files in [`examples/`](../examples/).
