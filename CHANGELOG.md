# Changelog

All notable changes to `loadbench` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - Unreleased

First GA release freezing the `v1` public contracts under an additive-only `1.x` policy (see [`docs/compatibility-v1.md`](docs/compatibility-v1.md)).

### Added
- Frozen `loadbench.yaml` v1 JSON Schema (`https://loadbench.dev/schemas/v1.json`, embedded in `schemas/loadbench-spec.v1.json`).
- Frozen `RunReport` JSON `schema_version: "1.0"` and CLI exit codes (`0`, `1`, `2`, `3`, `4`, `130`).
- Pure-Rust (`rustls` + `ring`) single-binary engine covering HTTP/1.1, HTTP/2, optional HTTP/3 (`http3`), dynamic gRPC, WebSockets, SSE (`protocols`), LLM streaming & `agentic_loop` with nano-USD cost guardrails (`llm`), and sandboxed Rhai (`scripting`) and fuel-metered `wasmi` (`wasm-hooks`) hooks.
- Importers for cURL, HAR 1.2, OpenAPI 3.x, Postman v2.1, GraphQL schemas, `.proto`, Insomnia, and Bruno collections, plus timestamp-paced replay (`loadbench replay`), capacity discovery (`loadbench find-limit`), statistical regression gates (`loadbench run --repeat`, `loadbench compare`), and cron alerts (`loadbench schedule`).
- Enterprise auth (`oauth2_client_credentials`, RFC 7523 `jwt_assertion`, AWS SigV4, `mtls_client_rotation`), OIDC/JWKS RBAC, and authenticated `s3://`, `gs://`, and `az://` object-store feeders (`object-store`).
- Distributed mTLS gRPC coordinator/workers (`cluster`) with live control plane, Kubernetes operator (`loadbench-operator`, `LoadTest` / `LoadTestCluster` CRDs), Prometheus/OTLP telemetry (`telemetry`), offline HTML reports, embedded Web UI (`dashboard`), interactive TUI (`tui`), and sandboxed MCP server (`mcp`).
- Isolated `cargo-fuzz` workspace (9 targets), deterministic `proptest` invariants, `SHA256SUMS.txt` + CycloneDX/SPDX SBOMs, Cosign keyless signing + SLSA Build provenance (L2; L3 planned), and hardened `install.sh` with Cosign verification by default.
- Licensed under Apache License, Version 2.0 with root `NOTICE` and generated `THIRD_PARTY_LICENSES.txt` (including MPL-2.0 Section 3.2 source notice for `smartstring`).
