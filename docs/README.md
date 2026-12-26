# `loadbench` Documentation

Welcome to the official documentation for **`loadbench`** (`https://loadbench.dev`) — a zero-compile, single-binary Rust load testing engine for **local AI-driven testing**, **CI/CD SLO & regression gates**, and **distributed mTLS clusters**.

These docs describe **`v1.0.0` (GA)**. The v1 spec schema, `RunReport` `schema_version: "1.0"`, and exit codes (`0`, `1`, `2`, `3`, `4`, `130`) are frozen for the `1.x` line under an additive-only policy — see the [v1 Compatibility Guarantee](./compatibility-v1.md). Release artifacts can be verified with `SHA256SUMS.txt`, Cosign keyless signatures, and build provenance attestations — see [`SECURITY.md`](../SECURITY.md). Signatures and attestations are produced only once the repository is public; releases cut while it is private carry `SHA256SUMS.txt` and SBOMs only.

---

## Choose Your Path

| If you are a... | Start here | Next |
| :--- | :--- | :--- |
| **Backend / QA Engineer** | [Getting Started](./getting-started.md) | [YAML v1 Reference](./yaml-reference.md), [Protocols & Scripting](./protocols-and-scripting.md) |
| **Platform / DevOps / SRE** | [Security & Safety](./security-and-safety.md) | [Distributed Cluster](./distributed-cluster.md), [Kubernetes operator](./distributed-cluster.md#6-kubernetes-operator-loadbench-operator), [Integrations](./integrations.md) |
| **AI / Agent Developer** | [MCP Server & Integrations](./integrations.md#1-mcp-server-loadbench-mcp) | [Security & Safety](./security-and-safety.md), [CLI Reference](./cli-reference.md) |
| **AI / LLM Platform Engineer** | [LLM streaming & agentic loops](./protocols-and-scripting.md#5a-llm-streaming-profiles---features-llm) (`kind: llm`, `--features llm`) | [YAML v1 Reference](./yaml-reference.md) (`sse.profile`, `sse.llm`, `sse.agentic_loop`, `pricing`), [LLM cost guardrails](./security-and-safety.md#llm-cost-guardrails---features-llm) |
| **Release / Security Engineer** | [Security Policy & Release Verification](../SECURITY.md) | [v1 Compatibility Guarantee](./compatibility-v1.md), [Getting Started: installer verification](./getting-started.md#shell-installer-linux-musl--macos), [Release process](./architecture-and-contributing.md#release-process-githubworkflowsstageyml--githubworkflowsreleaseyml) |
| **Rust Contributor / Maintainer** | [Architecture & Contributing](./architecture-and-contributing.md) | [Fuzzing & property tests](./architecture-and-contributing.md#fuzzing--property-tests-fuzz--proptest), [ADR Index](./adr/README.md), [Troubleshooting](./troubleshooting.md) |

---

## System Architecture

```mermaid
flowchart LR
    CLI["loadbench CLI\nrun | schedule | mcp | ui | cluster"] --> Config["Single-Pass YAML 1.2\nsaphyr + v1 JSON Schema"]
    Config --> Policy["Operator Policy\n--policy intersect spec.safety"]
    CLI --> Feeders["Safe Feeders & Importers\ncURL | HAR | OpenAPI | Postman\nCSV / JSONL / Object Store"]
    Policy --> Engine["Monotonic Pacer + ScenarioRunner\nOpen-loop & Closed-loop VUs"]
    Feeders --> Engine
    Engine --> Transport["SSRF-Pinned Connectors\nhyper HTTP/1.1 & H2 | quinn H3\ntonic gRPC | WS | SSE\nLLM choke point + cost ledger"]
    Transport --> Metrics["Sharded hdrhistogram\n& Redacted Error Ring"]
    Metrics --> Outputs["Reports & Telemetry\nJSON | NDJSON | JUnit | HTML | Diff\nPrometheus | OTLP | TUI | Web UI"]
    Operator["loadbench-operator\nLoadTest | LoadTestCluster CRDs"] -. "mTLS control RPCs\nObserveCluster | Pause | Resume | ScaleRate" .-> CLI
```

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [**Getting Started**](./getting-started.md) | Shell installer (`SHA256SUMS.txt` + default-required Cosign verification, `--allow-unsigned`, `--allow-custom-repo`), Homebrew tap, Docker/GHCR, Cargo feature matrix, 5-minute quickstart, and first CI regression gate |
| [**YAML v1 Reference**](./yaml-reference.md) | Complete YAML 1.2 & embedded JSON Schema v1 reference: `kind` (`http\|grpc\|ws\|sse\|http3\|mixed\|replay\|llm`), `sse.profile` / `sse.llm` / `sse.agentic_loop`, `pricing`, `grpc`, `telemetry`, `hooks`, `phases`, `scenarios`, `replay`, `steps`, `extract`, `checks`, `feeders`, `${ENV}`, thresholds, `abort_on` |
| [**CLI Reference**](./cli-reference.md) | All 15 subcommands (`run`, `schedule`, `validate`, `diff`, `compare`, `find-limit`, `replay`, `init`, `report`, `index`, `mcp`, `certs`, `coordinator`, `worker`, `ui`), `validate --strict`, and exit codes `0`–`4` and `130` |
| [**v1 Compatibility Guarantee**](./compatibility-v1.md) | What `v1.0.0` freezes (spec schema `$id` `https://loadbench.dev/schemas/v1.json`, `RunReport` `schema_version: "1.0"`, exit codes), the `1.x` additive-only change policy, and the `validate --strict` lint rules |
| [**Security Policy & Release Verification**](../SECURITY.md) | Verifying releases (`SHA256SUMS.txt`, `cosign verify-blob` keyless signatures, `gh attestation verify`), CycloneDX/SPDX SBOMs, and the SLSA Build provenance level (L2; L3 planned via a reusable workflow) |
| [**Protocols & Scripting**](./protocols-and-scripting.md) | Declarative YAML + CLI & `loadbench-core` support for HTTP/1.1 & HTTP/2, HTTP/3 (QUIC & `Alt-Svc`), Dynamic gRPC (`protox`/`prost-reflect`), WebSockets, General SSE, LLM streaming (`openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_sse`, `custom_sse`) with TTFT/ITL/TPOT telemetry, native `agentic_loop` tool calling, and sandboxed `rhai` hooks |
| [**Security & Safety**](./security-and-safety.md) | Immutable `--policy`, canonical SSRF IP pinning, redirect validation, `Redactor` secret-taint scrubbing (including LLM provider keys), cross-origin redirect credential stripping, LLM nano-USD cost guardrails, and OS `TIME_WAIT`/`ulimit` pre-flight |
| [**Distributed Cluster**](./distributed-cluster.md) | mTLS coordinator/workers (`coordinator --spec`), `loadbench certs` (`--operators`, OU-stamped certs), role-separated authz, live control plane (`Pause`/`Resume`/`ObserveCluster`), `loadbench-operator` (`LoadTest` / `LoadTestCluster`), 3x dead-man lease, RTT start sync, `N/W` sharding, `floor(cap / W)` LLM cost-cap sharding, lossless `hdrhistogram` merging, K8s & Compose |
| [**Integrations**](./integrations.md) | Sandboxed MCP server (`stdio` / HTTP; `--allow-external-llm`, session `--max-cost-usd`), Embedded Web Dashboard (`loadbench ui`, `coordinator --ui-bind`, `ui --attach`), interactive `ratatui` TUI (`--tui`), `loadbench schedule` alerts, declarative Prometheus/OTLP telemetry, GitHub Action |
| [**Architecture & Contributing**](./architecture-and-contributing.md) | Workspace crate map, monotonic pacer & histogram internals, `deny.toml` rules, `just verify` feature matrix, isolated `cargo-fuzz` workspace (`fuzz/`) & `proptest` invariants, ADR index, benchmarks (`scripts/bench.sh`), release runbook |
| [**Troubleshooting & FAQ**](./troubleshooting.md) | Diagnosing exit codes `0`–`4` and `130` (Ctrl-C), `validate --strict` warnings, `install.sh` checksum / Cosign / `LOADBENCH_REPO` errors, disabled Cargo feature errors, SSRF blocks, `TIME_WAIT`/`EADDRNOTAVAIL`, MCP jail errors, cluster TLS pins, and Docker BuildKit caching |
| [**Roadmap (`v0.5.0`–`v1.0.0`)**](./roadmap.md) | Completed M5–M10 historical archive, dependency DAG, feature summaries, and milestone ADRs (`ADR-0011`–`ADR-0016` Accepted) |
| [**Architecture Decision Records**](./adr/README.md) | MADR records explaining core design trade-offs (see the [ADR Index](./adr/README.md) for current accepted and proposed records) |
| [**Handoff Audit Reports**](./audits/README.md) | Frozen point-in-time pre-merge audit records for completed milestones (`M5`–`M15`) |
| [**Example Specs**](../examples/README.md) | Validated sample specs, operator policies, K8s CRs, and fixtures grouped by Cargo feature flag |
| [**`loadbench.dev` site source**](./site/) | Static, hand-written HTML/CSS for [`https://loadbench.dev`](https://loadbench.dev): install and verification pages, guides, the `/schemas/v1.json` registry (byte-identical to [`schemas/loadbench-spec.v1.json`](../schemas/loadbench-spec.v1.json)), and `/install.sh` (byte-identical to the root [`install.sh`](../install.sh)). This repository is only the source: [`scripts/check-site.py`](../scripts/check-site.py) checks it, and no workflow here deploys it |
