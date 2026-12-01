# ADR-0014: Unify Live Cluster Control Plane, Pure-Rust Kubernetes Operator (`kube-rs`), and Interactive TUI/Dashboard (`v0.8.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** Milestone `#8` (M8 / `v0.8.0`), Epics `#134`, `#138`, `#142`
- **Affected Subsystems:** `loadbench-cluster` (`proto/cluster.proto`, `grpc.rs`), `loadbench-cli` (`ui/mod.rs`, `ui/assets/`, `tui.rs`), `loadbench-operator` (new crate / `operator` feature), `loadbench-mcp`, `deploy/k8s/`

---

## 1. Context and Problem Statement

In `v0.4.0`, `loadbench-cluster` (`tonic` `0.13` `tls-ring`), `loadbench ui` (`axum` `0.8` + `rust-embed`), and `loadbench --tui` (`ratatui` `0.29` + `crossterm` `0.28`) operate as disconnected surfaces:
1. **`loadbench ui` cannot attach to a running coordinator:** `ui/mod.rs` reads `RunHistoryStore` and an in-process broadcast channel, so distributed cluster runs lack live browser telemetry or `/api/scale` / `/api/pause` / `/api/resume` / `/api/stop` control over gRPC.
2. **Cluster control lacks `PAUSE`/`RESUME` and live telemetry streaming:** `ControlCommand.payload` supports `StartRunCommand`, `ScaleRateCommand`, and `StopCommand`, but not `PauseRunCommand`/`ResumeRunCommand` or a server-streaming `ObserveCluster` RPC.
3. **Kubernetes deployment is manual:** `deploy/k8s/` provides static `Job` manifests only, requiring manual `loadbench certs` provisioning and `kubectl` orchestration.
4. **Terminal UI is read-only:** `tui.rs` supports only `q`/`Ctrl+C` quit without live rate scaling, pause/resume, or per-step/worker/error views.

All M8 additions must preserve `rustls` + `ring` zero-C-lib compliance (`deny.toml`), mandatory mTLS with `ca256:` pinning, and strict `McpSandbox` isolation.

## 2. Decision Drivers

- **Driver 1 (Security / Least-Privilege & mTLS Isolation):** `loadbench ui --attach` must require mTLS (`--ca`, `--cert`, `--key`, `--ca-pin`), non-loopback `--ui-bind` must require `--bearer-token` (`subtle::ConstantTimeEq`), `loadbench-operator` must run with least-privilege namespaced RBAC (never `cluster-admin`) and immutable `OperatorPolicy` `ConfigMap` mounts, and `McpSandbox` must not expose `operator` reconciliation, `ScaleRate`, or `Stop`.
- **Driver 2 (FinOps / Zombie Resource Prevention):** Ephemeral K8s `Job` pods with `ttlSecondsAfterFinished`, owner-referenced `Secret` cleanup, and `3 × heartbeat_interval` dead-man abort prevent orphaned cloud compute and runaway traffic charges.
- **Driver 3 (Zero-C-Lib & Binary Budget):** `kube` (`default-features = false`, `features = ["runtime", "client", "rustls-tls"]`) and `k8s-openapi` must use `rustls` + `ring` only (no `openssl-tls` or `aws-lc-rs`), and `rust-embed` UI asset additions must remain `< 250 KiB`.

## 3. Considered Options

1. **Option 1 (Chosen):** Extend `proto/cluster.proto` with `PauseRunCommand`/`ResumeRunCommand` and `ObserveCluster` (`500ms` merged `LiveMetricsEvent` stream); add `coordinator --ui-bind` and `ui --attach <endpoint>` (mTLS); introduce pure-Rust `loadbench-operator` (`kube-rs` `rustls-tls`) reconciling `LoadTest` and `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1`) with `Lease` leader election; upgrade `tui.rs` with `+`/`-`, `p`, `1`–`4`/`Tab`, and `x` interactive controls.
2. **Option 2:** Write the Kubernetes Operator in Go (`controller-runtime`) as a separate repository/binary and build a separate React/Node control plane.
3. **Option 3:** Keep `loadbench ui` standalone-only and rely on external Prometheus/Grafana dashboards plus manual `kubectl` scripts.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Unified `ClusterService` Live Control Plane, `kube-rs` Operator, and Interactive TUI/Dashboard**, because it reuses `loadbench_cluster::certs` (`rcgen` + `ring`), `axum` + `rust-embed`, `RunHistoryStore`, and `EffectivePolicy` in a single Rust workspace with zero C-lib or Go toolchain fragmentation.

### Consequences

- **Positive:**
  - Operators can observe and control distributed runs live from either `coordinator --ui-bind`, `loadbench ui --attach`, or the interactive `ratatui` TUI, with all rate changes clamped to `OperatorPolicy::max_rps`.
  - `LoadTest` and `LoadTestCluster` CRDs automate ephemeral mTLS CA/cert generation, headless `Service` + `Job` orchestration, status reporting via `ObserveCluster`, and garbage collection.
  - Existing `ui/mod.rs` routes (`/api/runs`, `/api/history`, `/api/trends`, `/api/session`) and non-TTY `should_enable_tui` behavior remain 100% intact.
- **Negative / Trade-offs:**
  - Adding `kube` and `k8s-openapi` increases compile-time dependencies when the `operator` feature/crate is built (isolated from slim `loadbench-cli` builds).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `loadbench ui --attach` enforces mandatory mTLS (`--ca-pin`) and `Host`/`Origin` + CSRF token validation; non-loopback `--ui-bind` enforces `--bearer-token`. `loadbench-operator` uses namespaced RBAC (`jobs`, `services`, `secrets`, `configmaps`, `leases`, `loadtests/status`), mounts `OperatorPolicy` from an immutable `ConfigMap` that `spec` cannot override, and `McpSandbox` continues rejecting cluster/UI control mutations.
  - **Monthly Cloud / AI Cost Impact:** `$0` software cost; `ttlSecondsAfterFinished`, finalizer cleanup, and `3×` dead-man leases prevent orphaned K8s worker pods and zombie load generation.

## 5. Pros and Cons of the Options

### Option 1: Pure-Rust `ClusterService` Control Plane + `kube-rs` Operator + Interactive TUI
- **Good, because** it shares `loadbench_cluster::certs`, `OperatorPolicy`, `Aggregator`, and `rustls` + `ring` across CLI, coordinator, UI, and Kubernetes operator.
- **Bad, because** `loadbench-operator` adds CRD schema maintenance (`loadbench.dev/v1alpha1`) and `kube-rs` controller tests.

### Option 2: Go `controller-runtime` Operator + Separate Web Stack
- **Good, because** Go `controller-runtime` is widely used for K8s operators.
- **Bad, because** it duplicates `rcgen`/`ca256:` cert pinning and `loadbench-spec.v1.json` validation in a second language and breaks unified Rust workspace tooling.

### Option 3: Standalone UI + Manual `kubectl`
- **Good, because** zero new operator or proto code is needed.
- **Bad, because** users cannot pause/scale live distributed runs from the UI/TUI or run declarative GitOps `LoadTest` CRDs.

## 6. Verification & Rollback Plan

- **Verification:**
  - Multi-process integration test: `coordinator --ui-bind` + `ui --attach` SSE stream + `/api/scale` + `/api/pause`/`/api/resume` clamped to `OperatorPolicy`.
  - TUI state-machine unit tests for `+`/`-`/`p`/`1`–`4`/`Tab`/`x` key events without requiring a real PTY.
  - Operator controller unit/mock-API tests (`tower::Service` / `http` mock) verifying CRD finalizer cleanup, `Lease` leader election, and mTLS `Secret` owner references, plus `cargo deny check`.
- **Rollback / Migration:**
  - `loadbench-operator` is an independent crate/feature; static `deploy/k8s/` manifests and standalone `loadbench ui` continue working unchanged.
