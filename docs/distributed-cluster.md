# Distributed Cluster Mode

Feature-gated behind `--features cluster` (`loadbench-cluster`), `loadbench` supports multi-node load generation using a single binary acting as either **`coordinator`** or **`worker`** over `tonic` gRPC with mandatory **mTLS** (`tls-ring`).

---

## Cluster Architecture

```mermaid
sequenceDiagram
    participant C as Coordinator (loadbench coordinator)
    participant W1 as Worker 1 (loadbench worker)
    participant W2 as Worker 2 (loadbench worker)

    C->>C: Run setup + auth.step once -> SecretSet
    W1->>C: Register(ca256:<pin>:<secret>, WorkerPolicy)
    W2->>C: Register(ca256:<pin>:<secret>, WorkerPolicy)
    C-->>W1: 3x RTT Probes -> T_start + Shard (N/W + remainder)
    C-->>W2: 3x RTT Probes -> T_start + Shard (N/W + remainder)
    C->>W1: StreamFeederBundle (<= 1 MB chunks, SHA-256)
    C->>W2: SecretSet + global_vu_offset + UniqueBatchLease
    loop Heartbeat / Metric Interval
        W1->>C: StreamMetrics(worker_id, bucket_seq, HdrHistogram V2Deflate)
        W2->>C: StreamMetrics(worker_id, bucket_seq, HdrHistogram V2Deflate)
        C->>C: Dedup (worker_id, bucket_seq) + Lossless Merge + Global abort_on
    end
    C->>C: Bounded teardown
```

---

## 1. Quick TLS Bootstrap (`loadbench certs`)

Generate a cluster CA, coordinator certificate (with DNS/IP SANs), and per-worker client mTLS certificates in one command (`rcgen`):

```bash
loadbench certs \
  --out-dir ./certs \
  --coordinator-san coordinator.loadbench.svc.cluster.local,127.0.0.1,localhost \
  --workers worker-1,worker-2,worker-3
```

Output includes PEM files (`ca.crt`, `ca.key`, `coordinator.crt`, `coordinator.key`, `worker-*.crt/key`) plus `ca_pin_sha256` for zero-trust first-connect pinning (`ca256:<sha256>:<token>`).

> **Plaintext Guard:** Passing `--token` to an `http://` coordinator URL is rejected immediately unless `--allow-insecure-http` is explicitly set for isolated local development.

---

## 2. Running Coordinator & Workers Locally

```bash
# Terminal 1: Start Coordinator with declarative spec orchestration
loadbench coordinator \
  --listen 0.0.0.0:50051 \
  --ca ./certs/ca.crt \
  --cert ./certs/coordinator.crt \
  --key ./certs/coordinator.key \
  --token "cluster-secret" \
  --on-worker-drop rebalance \
  --min-workers 2 \
  --connections 32 \
  --policy ./examples/operator-policy.yaml \
  --spec ./examples/grpc-echo.yaml

# Terminal 2 & 3: Join Workers
loadbench worker \
  --connect https://127.0.0.1:50051 \
  --ca ./certs/ca.crt \
  --cert ./certs/worker-1.crt \
  --key ./certs/worker-1.key \
  --ca-pin "<CA_PIN_SHA256>" \
  --token "cluster-secret" \
  --worker-id worker-1
```

> **Declarative `--spec` Orchestration (`v0.4.0`):** Passing `--spec <PATH>` (alongside `--policy`, `--allow-hosts`, `--allow-loopback`, `--allow-private-cidrs`, `--allow-non-loopback-metrics`, `--min-workers`, `--connections`, and `--tls-ca` on coordinator/workers) drives `CoordinatorLifecycleOrchestrator` directly from the CLI across all scenario `SpecKind`s (`http`, `grpc`, `ws`, `sse`, `http3`, and from `v0.5.0` `mixed`), `hooks`, and `telemetry`. `kind: replay` (`v0.7.0`) is **local-only** in M7: `coordinator --spec` rejects it with exit `3`, and cluster-wide `find-limit` is deferred past M8 (use `loadbench find-limit` / `loadbench replay` on a single node).

---

## 3. Protocol, Feature-Parity & Pacing Guarantees

- **Compiled Feature Parity (`CompiledFeatures`):** Workers report their compiled Cargo features (`protocols`, `http3`, `telemetry`, `scripting`, `llm`, `m5_spec`) in `RegisterWorkerRequest`. `check_and_bind_feature_parity` enforces atomic pre-flight parity with the active `--spec` so workers missing a required protocol, scripting, `llm` (`kind: llm` or `sse.profile`), or v0.5 (`m5_spec`) capability fail fast (exit `3`) rather than mis-executing work.
- **3x Heartbeat Dead-Man Lease:** Default `--heartbeat-interval` is `5s` (`15s` lease). Workers automatically abort and clean up if coordinator heartbeats expire, preventing orphaned traffic floods during network splits.
- **RTT-Compensated Synchronized Start:** Before traffic begins, the coordinator runs 3 RTT probes per worker and sets $T_{\text{lead}} = \max(500\text{ ms}, \text{max\_rtt}/2 + 100\text{ ms})$ using saturating subtraction so all workers fire at the same wall-clock boundary.
- **Work & Connection Sharding & Rebalancing (`--on-worker-drop`, `--connections`):**
  - Splits `rate`, `vus`, `max_in_flight`, `safety.max_rps`, and `--connections` (`ClusterWorkload.connections` for gRPC/WS pools) evenly across $W$ active workers ($N/W$ with remainder distributed across the lowest indices).
  - When `--connections < W` leaves a surplus worker with `0` gRPC or WebSocket connections (`max_grpc_connections == Some(0)` or `max_ws_connections == Some(0)`), that worker skips phases for any spec requiring `grpc` or `ws` (including `kind: "mixed"`) rather than running partial journeys that would distort metrics.
  - Supports `--on-worker-drop` policies: `abort` (default), `continue`, or `rebalance` (dynamically resharding across surviving workers and pushing updated `ScaleRate` control RPCs).
- **Lossless `hdrhistogram` & Series Delta Merging ([`merge.rs`](../crates/loadbench-cluster/src/merge.rs)):**
  - Workers serialize per-interval `Histogram<u32>` shards and protocol sub-series (`SeriesMetricsDelta` in `MetricsDeltaMsg.series_deltas`) using `V2DeflateSerializer` tagged with `(worker_id, bucket_seq)`.
  - Coordinator deduplicates retried deltas by `(worker_id, bucket_seq)` and merges losslessly into a `Histogram<u64>` run aggregate and coordinator `HistogramAggregator` without double-counting `run_total`.
  - Unacknowledged deltas sit in `BoundedDeltaBuffer` so worker memory stays strictly capped under coordinator backpressure.
- **Distributed LLM Cost Cap (`--max-cost-usd` / `safety.max_estimated_cost_usd`, `--features llm`):**
  - The coordinator computes the global cap as `min(--policy, --max-cost-usd, spec safety.max_estimated_cost_usd)` in exact nano-USD and shards it deterministically: every one of the $W$ planned workers receives $\lfloor cap / W \rfloor$ in `StartRunCommand.max_estimated_cost_nano_usd` (proto field `13`; `shard_cost_cap_nano` in [`data_sync.rs`](../crates/loadbench-cluster/src/data_sync.rs)). Flooring guarantees $W \cdot \lfloor cap / W \rfloor \le cap$, so the workers' local ledgers can never jointly overspend. Each worker applies `min(shard, local --policy cap)` to its own 3-phase cost ledger.
  - The coordinator runs the LLM cost pre-flight (`coordinator_llm_preflight` → `plan_llm_costs`) against its own effective policy before dispatch: an unpriced non-loopback model, or under a coordinator `--policy` cap a missing literal `max_tokens` / a model without an operator price, fails the run with exit `3`. A coordinator `--policy` is forwarded to every worker in `StartRunCommand.llm_operator_managed` (field `14`, the strict operator-managed rules) and `llm_operator_pricing` (field `15`, exact nano-USD operator price floors). Each worker merges them with its local `--policy` (`apply_coordinator_llm_policy`: operator-managed if either is, field-wise max of both price floors per model).
  - Workers report settled spend per telemetry bucket (`MetricsDeltaMsg.llm_cost_nano_usd`, field `18`) and flag an exhausted shard (`llm_budget_exhausted`, field `19`). The coordinator adds deduplicated deltas into a global cumulative total and broadcasts the existing `StopCommand` once, the moment the cluster total reaches the cap or any worker exhausts its shard; the coordinator then exits `2`.
  - `rebalance` / `continue` after a worker drop do not re-shard the budget: surviving workers keep their original shard, so the cap still holds (the dropped worker's unspent share is simply forfeited). A cap smaller than $W$ nano-USD gives every worker `0` (only `$0` loopback calls run).
  - Worker error rings, merged reports and coordinator telemetry go through the same `Redactor`, so LLM provider credentials (`authorization`, `x-api-key`, `anthropic-api-key`, `x-goog-api-key`, `openai-organization`) never leave a worker unredacted, and workers strip them on cross-origin redirects. Cluster runs are CLI runs: the MCP-only `--allow-external-llm` guardrail does not apply, so external LLM targets rely on `pricing`, the cost cap and `allow_hosts`.
- **Global & Partition `abort_on`:** Coordinator evaluates `abort_on` across merged cluster deltas; partitioned workers retain `WorkerLocalAbortFallback` so sustained `5xx` floods still trip safely.
- **Coordinator Telemetry Export (`CompiledCoordinatorTelemetry`):** When `spec.telemetry` is set on a `--spec` run, the coordinator exports aggregated cluster metrics via `RemoteWriteExporter`, `OtlpExporter`, and `MetricsServer::bind_with_auth` using `ssrf_policy_for_telemetry(&operator_policy)`, `MissedTickBehavior::Skip`, and graceful-stop final flush (`--allow-non-loopback-metrics` required for non-loopback `/metrics` binds).

---

## 4. Data Sync, `ProtoBundle`, `SecretSet` & Object-Store Range Feeders

### Coordinator Lifecycle, `ProtoBundle` & Chunked Bundles ([`data_sync.rs`](../crates/loadbench-cluster/src/data_sync.rs))

- `setup`, `teardown`, and `auth.refresh_interval` execute **once** on the coordinator (not multiplied $W$ times across workers). `prepare_worker_spec` strips `setup`, `teardown`, `auth`, and `telemetry` before dispatching specs to workers (never exposing collector credentials to workers) and inlines `hooks.*.path` into `RhaiScriptSource::script`.
- For `kind: grpc`, the coordinator compiles/resolves the `DescriptorPool` once and ships a `ProtoBundle` to workers—inline (`<= 1 MiB`) in `StartRunCommand.proto_bundle` or streamed via `StreamProtoBundle` (`<= 50 MiB`, SHA-256-verified)—so workers need zero local `.proto` files.
- Extracted auth tokens & secrets propagate via `SecretSet` into worker `arc-swap` taint sets (`Redactor` + `SharedVars`).
- Local feeder files $\le 50\text{ MB}$ (`--max-bundle-bytes`) stream to workers in $\le 1\text{ MB}$ SHA-256-verified gRPC chunks. Files $> 50\text{ MB}$ without shared/object storage fail fast with exit `3`.
- **`per_vu` & `unique` Modes:** Coordinator assigns disjoint `global_vu_offset` ranges for `per_vu` feeders and runs `UniqueBatchLeaser` (with crashed-lease quarantine) for zero duplicate row consumption.

### Remote `object_store` Range GETs & `.idx` Sidecars (`--features object-store`)

For massive remote CSV/JSONL datasets ([`object_store.rs`](../crates/loadbench-core/src/feeders/object_store.rs)):

- **Zero `reqwest` SSRF-pinned Range GETs:** Streams `\n`-aligned byte ranges via `TransportPool` + `SsrfPolicy` so UTF-8 lines are never torn across workers.
- **Compressed Split Protection:** Attempting remote byte-range splitting on `.gz` or `.zst` files fails cleanly with exit `3`.
- **`loadbench index` `.idx` Sidecars:** Generates compact byte-offset `.idx` files for `zipf`, `random`, and `per_vu` access backed by a bounded LRU `HotRowCache`:
  ```bash
  loadbench index https://data.staging.internal/users.jsonl -o users.jsonl.idx
  ```

---

## 5. Kubernetes & Docker Compose Deployment

Ready-to-use manifests are checked into the repository:

- **Local Multi-Worker Docker Compose:** [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) (includes a `certs-init` mTLS bootstrap service, `coordinator`, and 2 `worker` services with `restart: on-failure` sharing a `cluster-certs` volume).
- **Kubernetes Manifests:** [`deploy/k8s/`](../deploy/k8s/) — see [`deploy/k8s/README.md`](../deploy/k8s/README.md) for bootstrapping the CA pin Secret/ConfigMap and launching the headless `Service`, coordinator `Job` (with `readinessProbe` + UID `65532` security context), and parallel worker `Job` (`parallelism: 2`, `completions: 2`).
