# ADR-0014: Unify Live Cluster Control Plane, Pure-Rust Kubernetes Operator (`kube-rs`), and Interactive TUI/Dashboard (`v0.8.0`)

- **Status:** `Proposed`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0002` (`Pacer`), `ADR-0004` (`OperatorPolicy`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`ClusterService` / `ui/mod.rs`), `ADR-0008` (`tui.rs`), `ADR-0009`, `ADR-0010`
- **Related Issues / PRs:** Milestone `#8` (M8 / `v0.8.0`), Epics `#134`, `#138`, `#142`
- **Affected Subsystems:** `loadbench-core` (`engine/{pacer,runner}.rs`), `loadbench-cluster` (`proto/cluster.proto`, `grpc.rs`, `certs.rs`, `merge.rs`), `loadbench-cli` (`Cargo.toml`, `main.rs`, `commands/cluster.rs`, `ui/mod.rs`, `ui/assets/`, `tui.rs`), `crates/loadbench-operator` (standalone binary crate), `loadbench-mcp`, `deploy/k8s/` (including `networkpolicy.yaml`), `Dockerfile.operator`, `justfile`, `.github/workflows/{ci,stage,release}.yml`

---

## 1. Context and Problem Statement

In `v0.4.0`, `loadbench-cluster` (`tonic` `0.13` `tls-ring`), `loadbench ui` (`axum` `0.8` + `rust-embed`), and `loadbench --tui` (`ratatui` `0.29` + `crossterm` `0.28`) operate as disconnected surfaces:
1. **`loadbench ui` cannot attach to a running coordinator:** `ui/mod.rs` reads `RunHistoryStore` and an in-process broadcast channel, so distributed cluster runs lack live browser telemetry or `/api/scale` / `/api/pause` / `/api/resume` / `/api/stop` control over gRPC.
2. **Cluster control lacks `PAUSE`/`RESUME` and live telemetry streaming:** `ControlCommand.payload` supports `StartRunCommand`, `ScaleRateCommand`, and `StopCommand`, but not `PauseRunCommand`/`ResumeRunCommand` or a server-streaming `ObserveCluster` RPC.
3. **Kubernetes deployment is manual:** `deploy/k8s/` provides static `Job` manifests only, requiring manual `loadbench certs` provisioning and `kubectl` orchestration.
4. **Terminal UI is read-only:** `tui.rs` supports only `q`/`Ctrl+C` quit without live rate scaling, pause/resume, or per-step/worker/error views.

All M8 additions must preserve `rustls` + `ring` zero-C-lib compliance (`deny.toml`), mandatory mTLS with `ca256:` pinning, and strict `McpSandbox` isolation.

## 2. Decision Drivers

- **Driver 1 (Security / Least-Privilege & mTLS Isolation):** `ClusterService` (`grpc.rs`) must authenticate and authorize all control/worker RPCs via mTLS `OU`/`CN` bindings (`OU=loadbench-worker` + `CN == worker_id` for `heartbeat`, `stream_metrics`, `stream_*_bundle`, `lease_unique_batch`, `ack_unique_batch`; `OU=loadbench-operator` or OIDC `viewer+`/`operator+` for `observe_cluster`, `scale_rate`, `pause`, `resume`, `stop`), and `ClusterService::scale_rate` must clamp `new_rate_per_sec` server-side to `CoordinatorState.operator_policy.max_rps`. `loadbench ui --attach` must require mTLS (`--ca`, `--cert`, `--key`, `--ca-pin`), non-loopback `--ui-bind` (checked via `canonicalize_ip(self.bind.ip()).is_loopback()`) must require `--bearer-token` (`subtle::ConstantTimeEq`), `loadbench-operator` must run with least-privilege namespaced RBAC (`apps/deployments`, `jobs`, `services`, `secrets`, `configmaps`, `leases`, `loadtests`, `loadtestclusters`, `loadtestclusters/status`—never `cluster-admin`), bind immutable `OperatorPolicy` on the operator Deployment (`--operator-policy-configmap`, never overridable by user-writable `LoadTest.spec.policyConfigMapRef`; any spec ref strictly intersects `operator_policy ∩ crd_policy`), enforce PSS `restricted` + `automountServiceAccountToken: false` + default-deny `deploy/k8s/networkpolicy.yaml` (blocking IMDS `169.254.169.254/32`) + CRD OpenAPI/CEL bounds, wipe `WorkerSecretStore`/`Redactor`/`TransportPool`/`VuCookieJar`/`ProtoBundle`/`WasmBundle` between `LoadTestCluster` warm-pool runs, and `loadbench mcp` does not expose Kubernetes `operator` reconciliation or remote `ClusterService::{ScaleRate, Pause, Resume, Stop}` RPCs (preserving existing local `scale_load` / `stop_test` tools).
- **Driver 2 (FinOps / Zombie Resource Prevention):** Ephemeral K8s `Job` pods with `ttlSecondsAfterFinished`, owner-referenced `Secret` cleanup, and `3 × heartbeat_interval` dead-man abort prevent orphaned cloud compute and runaway traffic charges.
- **Driver 3 (Zero-C-Lib & Binary Budget):** `crates/loadbench-operator` MUST be a standalone binary crate (`src/main.rs` calling `install_rustls_ring_provider()` + `--print-crd`) rather than a `loadbench-cli` feature so `loadbench --all-features` stays `<= 30 MiB` (`--exclude loadbench-operator` across all non-operator `ci.yml`/`justfile` arms and macOS stage builds, with one parallel Linux `operator` CI job and dedicated Linux-only `Dockerfile.operator` in `stage.yml`/`release.yml`). `kube = { version = "0.98", default-features = false, features = ["runtime", "client", "derive", "rustls-tls", "ring"] }`, `k8s-openapi = { version = "0.24", features = ["v1_32", "schemars"] }`, and `schemars = "0.8"` guarantee `rustls` + `ring` only (no `openssl-tls` or `aws-lc-rs`), and `rust-embed` UI asset additions must remain `< 250 KiB`.

## 3. Considered Options

1. **Option 1 (Chosen):** Add core `watch::Sender<PacerControl>` in `engine/{pacer,runner}.rs` (CO-safe `pause`/`resume` shifting `phase_start`/`phase_end` without catch-up bursts, live open-loop arrival-rate scaling clamped to `EffectivePolicy.max_rps`, and extended `LiveMetricsSnapshot` with per-step quantiles, error ring, and breaker margins); extend `proto/cluster.proto` with `PauseRunCommand`/`ResumeRunCommand` and `ObserveCluster` (`500ms` `ClusterMetricsMerger` `LiveMetricsEvent` stream) plus `ClusterService` mTLS `OU`/`CN` + OIDC RBAC authz and server-side `max_rps` clamp; add `coordinator --ui-bind` (gated on `cluster` + `dashboard`, exiting `3` `UnsupportedFeature` if `dashboard` is absent) and `ui --attach <endpoint>` (mTLS, symmetrically gated on `#[cfg(all(feature = "dashboard", feature = "cluster"))]` exiting `3` if `cluster` is absent, plus `--features dashboard` CI coverage); introduce standalone binary crate `crates/loadbench-operator` (`kube-rs` `rustls-tls` + `ring`, `Dockerfile.operator`, `--exclude loadbench-operator` in core CI/`justfile`) reconciling `LoadTest` and `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1` with OpenAPI/CEL bounds, warm-pool secret/taint/TLS pool reset, PSS `restricted`, `NetworkPolicy`, `--operator-policy-configmap`, and `apps/deployments` + `loadtestclusters(/status)` RBAC) with `Lease` leader election; upgrade `tui.rs` (`main.rs`, `commands/cluster.rs`, `ui/mod.rs`) with `+`/`-`, `p`, `1`–`4`/`Tab`, `x` interactive controls, and `coordinator --tui` / `ui --tui --attach` (`#[cfg(all(feature = "tui", feature = "cluster"))]`, or single-node fallback in `run --tui`).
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
  - Adding `kube` and `k8s-openapi` increases compile-time dependencies for the standalone `loadbench-operator` crate (kept completely isolated from slim/full `loadbench-cli` builds).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `ClusterService` enforces mTLS `OU`/`CN` + OIDC RBAC checks on all control/worker RPCs and clamps `ScaleRate` server-side to `OperatorPolicy.max_rps`. `loadbench ui --attach` enforces mandatory mTLS (`--ca-pin`) and `Host`/`Origin` + CSRF token validation; non-loopback `--ui-bind` (via `canonicalize_ip`) enforces `--bearer-token`. `loadbench-operator` uses namespaced RBAC (`apps/deployments`, `jobs`, `services`, `secrets`, `configmaps`, `leases`, `loadtests`, `loadtestclusters`, `loadtestclusters/status`), binds immutable `OperatorPolicy` on the operator Deployment (`--operator-policy-configmap`, never overridable by `LoadTest.spec`), enforces PSS `restricted` + `automountServiceAccountToken: false` + default-deny `NetworkPolicy`, wipes warm-pool worker secrets/taints/TLS pools between runs, and `loadbench mcp` does not expose Kubernetes `operator` reconciliation or remote `ClusterService::{ScaleRate, Pause, Resume, Stop}` RPCs (preserving existing local `scale_load`/`stop_test` tools).
  - **Monthly Cloud / AI Cost Impact:** `$0` software cost; `ttlSecondsAfterFinished`, finalizer cleanup, and `3×` dead-man leases prevent orphaned K8s worker pods and zombie load generation.

## 5. Pros and Cons of the Options

### Option 1: Pure-Rust `ClusterService` Control Plane + `kube-rs` Operator + Interactive TUI
- **Good, because** it shares `loadbench_cluster::certs`, `OperatorPolicy`, `ClusterMetricsMerger` (`merge.rs` / `grpc.rs`), and `rustls` + `ring` across CLI, coordinator, UI, and Kubernetes operator.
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
  - Operator controller unit/mock-API tests (`tower::Service` / `http` mock) verifying CRD finalizer cleanup, `Lease` leader election, `LoadTestCluster` warm-pool secret/TLS reset, PSS `restricted` + `NetworkPolicy` + `--operator-policy-configmap` enforcement, `ClusterService` mTLS `OU`/`CN` authz & `ScaleRate` clamp, and mTLS `Secret` owner references, plus `cargo deny check` and milestone `v0.8.0` version/ADR `Accepted`/docs hygiene in the final M8 story.
- **Rollback / Migration:**
  - `loadbench-operator` is an independent binary crate; static `deploy/k8s/` manifests and standalone `loadbench ui` continue working unchanged.
