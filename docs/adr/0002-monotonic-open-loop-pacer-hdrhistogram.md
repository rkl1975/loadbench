# ADR-0002: Use Monotonic `Instant` Open-Loop Pacer, Indexed VU Slots, and Sharded `Histogram<u32>` / `Histogram<u64>` Metrics

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #5 (F2), #13 (F4), #35 (S2.4)
- **Affected Subsystems:** `loadbench-core` (scheduler, metrics, feeders), `loadbench-report`

> **v0.3.0 Implementation Note:** In `v0.3.0`, execution scheduling is implemented directly via `ScenarioRunner` / `PhaseSchedule` (`crates/loadbench-core/src/engine/runner.rs`, `pacer.rs`) rather than a named `Executor` trait.

---

## 1. Context and Problem Statement

Load generators that use closed-loop VU loops or naive `tokio::time::interval` loops suffer from **coordinated omission**: when the target system slows down, the generator slows down its request arrival rate, masking tail latency spikes. Conversely, using a token-bucket rate limiter (`governor`) for open-loop pacing causes bursty coalescing or blocking behavior that distorts arrival schedules, while Tokio's ~1 ms timer wheel coalesces ticks at `>= 5,000` iter/s.

In addition, naive per-VU `Histogram<u64>` allocation causes multi-gigabyte memory blowup at high concurrency (`max_in_flight: 2000+`), and multi-step scenarios risk polluting Step 2+ latency with Step 1 queuing or post-step `think_time`.

## 2. Decision Drivers

- **Driver 1 (FinOps / Compute Efficiency):** Keep generator memory bounded (avoid multi-GB `Histogram<u64>` per-VU allocations) and CPU overhead low so single-node CI runners can sustain `>= 5,000` RPS without needing oversized instances.
- **Driver 2 (Security / Stability):** Prevent unbounded task spawning under target stalls via fixed indexed VU slot pools (`0..max_in_flight`).
- **Driver 3 (Reliability / Measurement Accuracy):** Eliminate coordinated omission, isolate per-step `co_corrected_latency`, bound label cardinality, and ensure deterministic `abort_on` / `retry_on` attribution.

## 3. Considered Options

1. **Option 1 (Chosen):** Custom monotonic `std::time::Instant` scheduler with analytical ramp integration, batch-catch-up + staggered shards at `>= 5,000` iter/s, indexed VU slot pool, and lazy per-runtime-thread `Histogram<u32>` shards (`1µs..=3_600_000_000µs`, sigfig `3`).
2. **Option 2:** Use `governor` rate-limiter as the primary open-loop pacer and spawn a new `tokio::spawn` task per tick.
3. **Option 3:** Per-VU `Histogram<u64>` instances with unbounded dynamic label tags.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Monotonic `Instant` pacer + indexed VU slots + per-thread `Histogram<u32>` shards**, because it provides mathematically accurate open-loop arrival times, bounds memory and concurrency under target stalls, and reserves `governor` strictly for non-blocking `safety.max_rps` ceiling enforcement.

### Consequences

- **Positive:**
  - Exact `t_k` calculation via analytical ramp integration eliminates coordinated omission; `iteration_co_duration = iter_done - t_k` and per-step `co_corrected_latency = service_latency_s + max(0, iter_start - t_k)` isolate Step 2+ from Step 1 and `think_time`.
  - Fixed indexed VU slot pool (`vu_id: 0..max_in_flight`) immediately counts `dropped_iterations` when all slots are busy without spawning unbounded tasks.
  - Requests are stamped `(phase_id, record_metrics)` at **dispatch**; `retry_on` increments `http_reqs_total`/`retries_total` per attempt while evaluating `http_req_failed` and `abort_on` only on the final exhausted outcome.
  - Lazy per-runtime-thread `Histogram<u32>` shards reset after each flush, keeping hot-path memory tiny and supporting lossless `V2DeflateSerializer` (`flate2` `rust_backend`); run-total and coordinator-level aggregates merge into `Histogram<u64>` to prevent `u32` bucket counter overflow on high-volume or long-running tests.
- **Negative / Trade-offs:**
  - Custom scheduler requires careful unit testing of analytical ramp integrals and `>= 5,000` iter/s staggered shard handoffs.
  - Capping histogram range at `1µs..=3_600_000_000µs` (1 hour) requires clamping outliers above 1 hour.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Indexed `vu_id` slots ensure `per_vu` feeders and connection pools remain isolated per slot without unbounded memory growth DoS.
  - **Monthly Cloud / AI Cost Impact:** Reduces load-generator RAM/CPU footprint, allowing standard CI runners instead of high-memory compute nodes.

## 5. Pros and Cons of the Options

### Option 1: Monotonic `Instant` Pacer + Indexed VU Slots + Per-Thread `Histogram<u32>`
- **Good, because** arrival times are deterministic, memory is O(runtime_threads × bounded_labels), and `dropped_iterations` is an explicit SLO metric.
- **Bad, because** it requires implementing custom analytical ramp integration and staggered pacer sharding.

### Option 2: `governor` Pacer + Unbounded `tokio::spawn`
- **Good, because** `governor` is a single crate call.
- **Bad, because** `governor` is a GCRA rate limiter (not an analytical ramp arrival scheduler), and unbounded spawning OOMs the generator when a target hangs.

### Option 3: Per-VU `Histogram<u64>` + Unbounded Labels
- **Good, because** it requires no thread-local sharding.
- **Bad, because** 2,000 VUs × multiple steps × `u64` histograms consumes gigabytes of RAM and risks cardinality explosions.

## 6. Verification & Rollback Plan

- **Verification:** Unit tests for constant/ramping arrival-rate integrals, coordinated-omission latency math (`co_corrected_latency`), `dropped_iterations` slot exhaustion, and `retry_on` / `phase_id` dispatch stamping; self-health check (`worker_cpu > 85%` or `dropped_iterations > 0` warning in `loadbench-report`).
- **Rollback / Migration:** Scheduler is encapsulated behind the `Executor` trait in `loadbench-core`; individual executor behaviors can be patched without changing YAML schema or report formats.
