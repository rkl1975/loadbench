# `loadbench` (`loadbench.dev`)

Zero-compile, single-binary Rust load testing engine for **Local AI-driven testing**, **CI/CD regression gates**, and **Distributed Clusters**.

**`v1.0.0` (GA)** freezes the public contracts — the `loadbench.yaml` v1 JSON Schema ([`https://loadbench.dev/schemas/v1.json`](schemas/loadbench-spec.v1.json)), the `RunReport` JSON `schema_version: "1.0"`, and the CLI exit codes (`0`, `1`, `2`, `3`, `4`, `130`) — under an additive-only `1.x` policy (see the [**v1 Compatibility Guarantee**](docs/compatibility-v1.md)). Release archives ship with a `SHA256SUMS.txt` manifest and SBOMs; Sigstore Cosign keyless signatures and SLSA Build provenance attestations are produced once the repository is public (releases cut while it is private have neither; see [**`SECURITY.md`**](SECURITY.md)). [`docs/site/`](docs/site/) is the source for [`https://loadbench.dev`](https://loadbench.dev) (guides, the schema registry, and the installer); this repository checks it but does not deploy it.

## Documentation

Read the full documentation in [**`docs/`**](docs/README.md):

- [**Documentation Hub & Architecture**](docs/README.md) — Reading paths by role and system architecture diagram
- [**Getting Started**](docs/getting-started.md) — Installation (`install.sh` with `SHA256SUMS.txt` + Cosign verification, Homebrew, Docker/GHCR, Cargo features), 5-minute quickstart, and CI gates
- [**YAML v1 Reference**](docs/yaml-reference.md) — YAML 1.2 + JSON Schema v1 (`kind: http|grpc|ws|sse|http3|mixed|replay|llm`, `sse.profile` / `sse.llm` / `sse.agentic_loop`, `pricing`, `grpc`, `telemetry`, `hooks`, `phases`, `scenarios`, `replay`, `extract`, `checks`, `feeders`, `${ENV}`, thresholds, `abort_on`)
- [**CLI Reference**](docs/cli-reference.md) — All 15 subcommands (`run`, `schedule`, `validate`, `diff`, `compare`, `find-limit`, `replay`, `init`, `report`, `index`, `mcp`, `certs`, `coordinator`, `worker`, `ui`) & exit codes (`0`–`4`, `130`), including `validate --strict`
- [**v1 Compatibility Guarantee**](docs/compatibility-v1.md) — What `v1.0.0` freezes (spec schema, `RunReport` `1.0`, exit codes), the `1.x` additive-only policy, and the `validate --strict` hygiene rules
- [**Security Policy & Release Verification**](SECURITY.md) — Release verification (`SHA256SUMS.txt` + `cosign verify-blob`, `gh attestation verify`), SBOMs, and the SLSA Build provenance level
- [**Protocols & Scripting**](docs/protocols-and-scripting.md) — Declarative HTTP/1.1, HTTP/2, HTTP/3 (QUIC & `Alt-Svc`), Dynamic gRPC, WebSockets, SSE, LLM streaming (`kind: llm`, `sse.profile`) with TTFT/ITL/TPOT telemetry, native `agentic_loop` tool calling, and sandboxed `rhai` hooks
- [**Security & Safety**](docs/security-and-safety.md) — Immutable `--policy`, canonical SSRF IP pinning, `Redactor` secret scrubbing (including LLM provider keys), LLM cost guardrails (`--max-cost-usd`), and `TIME_WAIT` pre-flight
- [**Distributed Cluster**](docs/distributed-cluster.md) — mTLS coordinator/workers (`coordinator --spec`), `loadbench certs` (OU-stamped, `--operators`), live control plane (`Pause`/`Resume`/`ObserveCluster`), Kubernetes operator (`LoadTest` / `LoadTestCluster`), lossless `hdrhistogram` merging, `object_store` Range GETs, Kubernetes & Compose
- [**Integrations**](docs/integrations.md) — MCP server (`--allow-external-llm`, session `--max-cost-usd`), Embedded Web UI (`loadbench ui`), Live interactive TUI (`--tui`, rate/pause/stop keys, `ui --attach`), `loadbench schedule` alerts, Prometheus/OTLP/Grafana, `loadbench-action`
- [**Architecture & Contributing**](docs/architecture-and-contributing.md) — Crate map, internals, `deny.toml` rules, [ADRs](docs/adr/README.md), fuzzing (`fuzz/`) & `proptest`, benchmarks, release runbook
- [**Roadmap (`v0.5.0`–`v1.0.0`)**](docs/roadmap.md) — Completed M5–M10 historical archive, dependency DAG, and milestone ADRs (`ADR-0011`–`ADR-0016` Accepted)
- [**Handoff Audits**](docs/audits/README.md) — Frozen point-in-time pre-merge audit records for completed milestones (`M5`–`M15`)
- [**Example Specs**](examples/README.md) — Validated sample configs grouped by Cargo feature flag (`loadbench validate --strict`)
- [**Troubleshooting & FAQ**](docs/troubleshooting.md) — Exit codes (including `130` on Ctrl-C), `validate --strict` warnings, `install.sh` verification failures, SSRF/loopback, `EADDRNOTAVAIL`, MCP jail, cluster mTLS, and Docker caching

---

## Key Capabilities
- **Engine & Spec (`v1`):** Single-pass YAML 1.2 + frozen embedded JSON Schema v1 ([`schemas/loadbench-spec.v1.json`](schemas/loadbench-spec.v1.json)), monotonic open-loop & closed-loop HTTP/1.1 & HTTP/2 engine (`hyper` 1.x + `rustls`/`ring`), sharded `hdrhistogram` metrics, `validate --strict` hygiene lints, and importers (`--from-curl`, `--from-har`, `--from-openapi`, `--from-postman`, `--from-graphql`, `--from-proto`, `--from-insomnia`, `--from-bruno`).
- **Protocols & Scripting:** Declarative HTTP/3 over QUIC (`--features http3`), Dynamic gRPC (`protox` / `prost-reflect`, unary and server/client/bidi streaming), WebSockets, GraphQL subscriptions, SSE, mixed-protocol journeys (`kind: mixed`), and sandboxed Rhai (`--features scripting`) & fuel-metered `wasmi` WASM (`--features wasm-hooks`) `before_request` / `after_response` hooks.
- **AI / LLM & Agentic Benchmarking (`--features llm`):** `kind: llm` and `sse.profile` streaming for `openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse`, and `custom_sse` with TTFT / ITL / TPOT telemetry, multi-turn `sse.agentic_loop` with mock / HTTP / gRPC / MCP tool handlers, and nano-USD cost guardrails (`pricing`, `--max-cost-usd`).
- **Capacity Discovery, Replay & CI Gates:** `loadbench find-limit` (AIMD + binary-search max sustainable RPS & latency knee), `loadbench replay` (timestamp-paced HAR/NDJSON/OTLP replay with default auth stripping and mutation gates), `loadbench run --repeat` + `loadbench compare` statistical regression gates (MAD trimming, Welch's t-test, Mann-Whitney U, Holm-Bonferroni), `--baseline` / `diff`, `loadbench schedule` cron alerts, and `loadbench-action`.
- **Security, Enterprise Auth & Feeders:** Immutable `--policy`, canonical SSRF IP pinning, `Redactor` secret-taint scrubbing, declarative `auth` (`oauth2_client_credentials`, RFC 7523 `jwt_assertion`, AWS SigV4, `mtls_client_rotation`), OIDC/JWKS `viewer`/`operator`/`admin` RBAC, and authenticated `s3://` / `gs://` / `az://` object-store feeders (`--features object-store`) with cluster `.idx` range sharding.
- **Distributed Cluster, K8s Operator & Observability:** mTLS `tonic` gRPC coordinator/workers (`--features cluster`) with OU-stamped certs (`loadbench certs --operators`), live `Pause`/`Resume`/`ObserveCluster` control plane, standalone `loadbench-operator` (`LoadTest` / `LoadTestCluster` CRDs), Prometheus/OTLP telemetry (`--features telemetry`), offline HTML reports, embedded Web UI (`--features dashboard`), interactive `ratatui` TUI (`--features tui`), and sandboxed MCP server (`--features mcp`).
- **Verification & Supply Chain:** Isolated `cargo-fuzz` workspace (`fuzz/`, 9 libFuzzer targets) + deterministic `proptest` invariants, `SHA256SUMS.txt` + CycloneDX/SPDX SBOMs, Cosign keyless signatures & SLSA Build provenance (L2; L3 planned), and hardened `install.sh` requiring Cosign by default ([`SECURITY.md`](SECURITY.md)).

---

## Installation

### Shell Installer (Linux `musl` & macOS)
```bash
# Default: fails closed unless SHA256SUMS.txt.bundle verifies with cosign v3.0.0+
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash

# Explicit opt-out: HTTPS + SHA256SUMS.txt only (for missing/old cosign or unsigned private releases)
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash -s -- --allow-unsigned
```

`install.sh` verifies the archive against the release `SHA256SUMS.txt` manifest and, by default (or with `--require-cosign`), verifies that manifest's keyless Sigstore signature in `SHA256SUMS.txt.bundle` (requiring `cosign` v3.0.0+ and pinned to this repository's `release.yml` workflow identity). Pass `--allow-unsigned` to fall back with a warning to checksum-only HTTPS verification when `cosign` or the bundle is unavailable; invalid signatures and non-404 bundle download errors always abort. Setting `LOADBENCH_REPO` is an error unless `--allow-custom-repo` is also passed; that flag is for mirrors of the official releases (the signer identity stays pinned, so fork-signed releases fail Cosign verification). See [Getting Started](docs/getting-started.md#shell-installer-linux-musl--macos) for every flag and [`SECURITY.md`](SECURITY.md) for manual `cosign verify-blob` / `gh attestation verify` steps.

### Homebrew (Private Tap)
```bash
brew tap rkl1975/tap https://github.com/rkl1975/homebrew-tap.git
brew install loadbench
```

### Docker / GHCR (Static `musl` Distroless)
```bash
docker run --rm -v "$PWD:/data" ghcr.io/rkl1975/loadbench:latest --help
```

### Build from Source (Cargo Feature Flags)
```bash
# Slim core
cargo build --release -p loadbench-cli

# Full build (all 11 features: mcp, cluster, object-store, tui, dashboard, protocols, http3, telemetry, scripting, llm, wasm-hooks)
cargo build --release -p loadbench-cli --all-features
```

---

## Quick Start

```bash
# 1. Scaffold a spec from cURL, HAR 1.2, OpenAPI 3.x, or Postman v2.1
loadbench init --from-curl "curl -H 'Authorization: Bearer tok' https://staging.example.com/health" -o loadbench.yaml
loadbench init --from-openapi openapi.yaml -o loadbench.yaml
loadbench init --from-postman collection.json -o loadbench.yaml
loadbench init --from-har capture.har -o loadbench.yaml

# 2. Validate against the embedded v1 JSON Schema (add --strict in CI to fail on plaintext non-loopback URLs, exit 3)
loadbench validate loadbench.yaml
loadbench validate --strict loadbench.yaml

# 3. Dry-run (zero target traffic) & 1-VU smoke trace
loadbench run --dry-run loadbench.yaml
loadbench run --smoke loadbench.yaml

# 4. Run & save versioned RunReport JSON, then render an offline HTML report
loadbench run --output-json baseline.json loadbench.yaml
loadbench report baseline.json -o report.html

# 5. Single-command CI baseline regression gate (or standalone via `loadbench diff`)
loadbench run --baseline baseline.json --output-json current.json loadbench.yaml
loadbench diff --baseline baseline.json current.json --format markdown
```

See [`examples/README.md`](examples/README.md) for the full index of validated sample configs grouped by Cargo feature flag and [`docs/yaml-reference.md`](docs/yaml-reference.md) for the complete schema reference. Every bundled `loadbench` spec passes `loadbench validate --strict` (with `--allow-unresolved-env` for specs that use `${ENV}` placeholders).

---

## Exit Codes (frozen in `v1.0.0`)

| Code | Meaning |
| :--- | :--- |
| `0` | Pass (including `compare` `inconclusive`) |
| `1` | Threshold, check, feeder exhaustion (`on_exhausted: error`), `diff`/`compare` regression, or `find-limit` failure |
| `2` | Safety abort (`abort_on` circuit breaker, LLM cost cap, or cluster `--on-worker-drop abort`) |
| `3` | Config, schema, policy, SSRF, pre-flight, disabled feature, CLI argument, or `validate --strict` error |
| `4` | Internal, I/O, or cluster error |
| `130` | Interrupted by `SIGINT` / Ctrl-C on load-running subcommands |

See the authoritative contract, precedence rules, and server-mode behavior in [v1 Compatibility Guarantee §3](docs/compatibility-v1.md#3-cli-exit-codes) and per-subcommand notes in the [CLI Reference](docs/cli-reference.md#exit-codes).

## License
Available for private and internal corporate use; not for resale or competing hosted SaaS. See [`LICENSE`](LICENSE).
