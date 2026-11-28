# ADR-0006: Adopt `tonic` gRPC Distributed Cluster Mode and Embedded `axum` + `rust-embed` Web Dashboard

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #23 (F6), #27 (F7), #32 (S7.5), #36 (S6.4)
- **Affected Subsystems:** `loadbench-cluster`, `loadbench-cli`, `loadbench-report`, `loadbench-core`

> **v0.3.0 Implementation Note:** In `v0.3.0`, the primary cluster plaintext flag is `--allow-insecure-http` (with `--insecure-plaintext` kept as a clap alias); remote dataset Range GETs use pure-Rust `HttpRangeStore` in `loadbench-core/src/feeders/object_store.rs` (no `object_store` `*-base` crates); and `loadbench ui` defaults to `$HOME/.loadbench/runs` (falling back to `.loadbench/runs` when `HOME` is unset, override via `--runs-dir`).

---

## 1. Context and Problem Statement

Single-node load generation eventually hits host CPU, NIC, or ephemeral port (`TIME_WAIT`) limits. In `v0.2`, `loadbench` must scale horizontally across Kubernetes `Job` pods or VMs (`loadbench coordinator` + `loadbench worker`) while preserving:
1. Exact global `rate`, `vus`, `max_in_flight`, `safety.max_rps`, and `abort_on` semantics.
2. Lossless percentile aggregation across workers (averaging per-worker `p99` values is mathematically invalid).
3. Safe orphan-worker termination if the coordinator crashes (preventing zombie DDoS against targets).
4. Zero-external-dependency visual observability (`loadbench ui` web dashboard) without requiring Node.js, Grafana, or a SaaS control plane.

## 2. Decision Drivers

- **Driver 1 (FinOps / Zero-SaaS Ops):** Run distributed clusters via a single static binary (`K8s Job` + `Service` or Docker Compose) and embed the Web UI (`rust-embed`) directly in the binary with `~/.loadbench/runs/` local history—$0 external control-plane cost.
- **Driver 2 (Security / Cluster Auth & Dead-Man Switch):** Require mandatory mTLS (`loadbench certs` / CA-pinned join token; refusing `--token` over plaintext unless `--insecure-plaintext`), enforce worker-local `--policy` caps, and auto-abort workers on `3 × heartbeat_interval` (default `5s`) lease expiry.
- **Driver 3 (Reliability / Lossless Merging):** Separate control RPCs from metric streams, compensate for per-worker RTT (`T_lead`), and merge `(worker_id, bucket_seq)`-tagged `hdrhistogram` deltas (`V2DeflateSerializer`) idempotently.

## 3. Considered Options

1. **Option 1 (Chosen):** Single-binary `tonic` (`tls-ring`, `protox` + `tonic-build`) gRPC bidirectional streaming + embedded `axum` / `rust-embed` dashboard (`127.0.0.1` with `Host`/`Origin` + ephemeral session token CSRF protection).
2. **Option 2:** External message broker (Redis/NATS) for worker coordination + separate Node.js/React control plane.
3. **Option 3:** `reqwest` / JSON polling for cluster coordination and histogram aggregation, with unauthenticated localhost UI controls.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Single-binary `tonic` (`tls-ring`) gRPC bidirectional streaming + embedded `axum` / `rust-embed` dashboard**, because it keeps distributed execution, cluster data sharding, and live/historical UI inside the same pure-Rust binary with strong security and exact histogram math.

### Consequences

- **Positive:**
  - **Cluster Coordination & Safety:** Mandatory mTLS, `3 × heartbeat_interval` dead-man lease, dedicated control RPC (preventing metric backpressure from delaying heartbeats/aborts), and `--on-worker-drop` (`abort` | `continue` | `rebalance`).
  - **Accurate Global Execution:** Coordinator partitions `rate`/`vus`/`max_in_flight`/`max_rps` (`N / W` + remainder), measures 3-probe $\text{RTT}_i$ for `T_lead = max(500ms, max_rtt / 2 + 100ms)` synchronized start, and idempotently merges `(worker_id, bucket_seq)` `hdrhistogram` deltas.
  - **Cluster Data & Secrets:** `setup`/`teardown` and `auth.refresh_interval` run once on coordinator and push `SecretSet` updates into worker `arc-swap` taint sets; local feeders `<= 50 MB` stream in `<= 1 MB` gRPC chunks; remote S3/GCS/HTTP datasets use `object_store` (`*-base` routed through `loadbench-core`'s SSRF-enforcing `hyper` connector) with indexless `\n`-aligned Range GETs (`shared`/`unique`) or `.idx` (`loadbench index`) for `zipf`/`random`/`per_vu`, explicitly rejecting compressed `.gz`/`.zst` byte-range splits (exit `3`).
  - **Embedded Web UI (`loadbench ui`):** Served via `axum` + `rust-embed` bound to `127.0.0.1` by default, enforcing `Host`/`Origin` validation and an ephemeral session token on all mutating endpoints (`SCALE_RATE`, `STOP`, clamped to `--policy`) to prevent loopback CSRF/DNS-rebinding (plus bearer auth when exposed beyond loopback), streaming live SSE metrics/controls and storing historical runs in `~/.loadbench/runs/` (or `/data` in Docker).
- **Negative / Trade-offs:**
  - Local files `> 50 MB` without shared/object storage fail pre-flight (exit `3`) to avoid overloading coordinator gRPC memory.
  - Embedding frontend assets via `rust-embed` adds ~1–2 MB to the full `v0.2` binary (mitigated by gating behind the `dashboard` Cargo feature).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Mandatory mTLS + dead-man lease prevents rogue workers and zombie traffic; `SecretSet` propagates taint rules to every worker; `loadbench ui` enforces `Host`/`Origin` + ephemeral session token CSRF protection even on `127.0.0.1` and requires bearer auth when exposed.
  - **Monthly Cloud / AI Cost Impact:** `$0` control-plane SaaS fees; ephemeral K8s `Job` pods terminate cleanly on completion or `3 × heartbeat` lease timeout.

## 5. Pros and Cons of the Options

### Option 1: `tonic` gRPC Cluster + `axum`/`rust-embed` Dashboard
- **Good, because** HTTP/2 bidirectional streams, `rustls` `ring` mTLS, lossless `hdrhistogram` deltas, and an embedded UI ship in one binary.
- **Bad, because** `tonic`/protobuf schemas and lease state machines require disciplined integration testing.

### Option 2: External Broker (Redis/NATS) + Separate React/Node Control Plane
- **Good, because** web UI and messaging use off-the-shelf components.
- **Bad, because** it breaks the zero-dependency single-binary promise and adds operational and cloud infrastructure cost.

### Option 3: `reqwest` / JSON Polling for Cluster & Metrics
- **Good, because** JSON over HTTP is easy to inspect.
- **Bad, because** polling delays `STOP`/`abort_on` signals and serializing histograms as raw JSON blows up network bandwidth compared to `V2DeflateSerializer`.

## 6. Verification & Rollback Plan

- **Verification:** Multi-worker local integration tests for mTLS enforcement, `3 × heartbeat` dead-man abort on simulated coordinator kill, `(worker_id, bucket_seq)` idempotent histogram merging, `<= 1 MB` chunked feeder streaming, `.idx` Range GETs, `.gz`/`.zst` exit `3` rejection, and `loadbench ui` SSE + bearer auth checks.
- **Rollback / Migration:** Both `cluster` and `dashboard` are isolated behind `v0.2` Cargo features; `v0.1` local execution and CI/CD gates remain unaffected.
