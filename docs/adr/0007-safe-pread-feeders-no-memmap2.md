# ADR-0007: Use Safe `pread`/Buffered-Reader Feeders and `.idx` Byte-Range Sharding (Reject `memmap2`)

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #13 (F4), #14 (S4.1), #39 (S6.3b)
- **Affected Subsystems:** `loadbench-core` (feeders, safety taint), `loadbench-cluster` (`object_store` Range GETs, `loadbench index`)

> **v0.3.0 Implementation Note:** In `v0.3.0`, remote object-store Range GETs are implemented in pure-Rust `HttpRangeStore` (`crates/loadbench-core/src/feeders/object_store.rs`, without `object_store` `*-base` crates), and feeder access is provided via concrete feeder types (`StreamingFeeder`, `IndexedFeeder`, `HttpRangeStore`) rather than a named `FeederSource` trait.

---

## 1. Context and Problem Statement

Load tests frequently require large CSV, JSONL, or NDJSON datasets (credentials, product IDs, search queries) shared across hundreds of VUs or distributed across cluster workers. Using `memmap2` for zero-copy file reads introduces `unsafe` Rust undefined behavior if an underlying file is concurrently truncated or modified on disk, and can trigger unrecoverable `SIGBUS` process crashes on I/O errors or truncated NFS/container volumes.

At the same time, loading multi-gigabyte datasets into `Vec<String>` in RAM OOMs CI runners, and distributed cluster workers reading remote S3/GCS/HTTP datasets must neither download full multi-GB files onto every worker nor bypass SSRF protections via `object_store`'s default `reqwest` transport.

## 2. Decision Drivers

- **Driver 1 (FinOps / Memory & Bandwidth):** Keep local feeder RAM O(1) for streaming (`shared`/`unique`) and O(lines × 8B) via a compact `Vec<u64>` byte-offset index for random access, while avoiding full-file downloads on cluster workers.
- **Driver 2 (Security / Memory Safety & SSRF):** Ban `memmap2` (`unsafe` UB/`SIGBUS`) in `deny.toml`, route `object_store` (`*-base` crates) through `loadbench-core`'s SSRF-pinned `hyper` connector, and feed `sensitive_columns` values into per-iteration ephemeral taint scrubbing.
- **Driver 3 (Reliability / Determinism):** Guarantee deterministic `on_exhausted: error` exit code `1`, `unique` dynamic batch leasing across cluster workers, and explicit pre-flight rejection (exit `3`) for compressed `.gz`/`.zst` byte-range sharding.

## 3. Considered Options

1. **Option 1 (Chosen):** Safe `pread` / buffered-reader threads with `Vec<u64>` byte-offset index for local files, plus SSRF-pinned `object_store` (`*-base`) `\n`-aligned Range GETs (`shared`/`unique`) and `.idx` (`loadbench index`) + hot-row cache for `zipf`/`random`/`per_vu`.
2. **Option 2:** `memmap2` memory-mapped file I/O for local feeders.
3. **Option 3:** Load entire CSV/JSONL/NDJSON datasets into in-memory `Vec<String>` buffers on startup.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Safe `pread`/buffered-reader feeders + `.idx` byte-range sharding**, because it eliminates `unsafe` `SIGBUS`/UB crashes without sacrificing O(1) streaming or sub-millisecond random/Zipf row lookups, and extends cleanly to distributed `object_store` datasets under `loadbench-core`'s SSRF policy.

### Consequences

- **Positive:**
  - Zero `unsafe` `memmap2` code; `memmap2` is explicitly banned in `deny.toml`.
  - Local `shared` / `unique` feeders stream via buffered reader threads; `random` / `zipf` / `per_vu` feeders build a compact `Vec<u64>` byte-offset index and perform safe positional `pread` (`FileExt::read_at` / `seek`+`read`) lookups.
  - `sensitive_columns` values are registered into the per-iteration ephemeral taint set (and passed to `Redactor`) without bloating global memory.
  - `on_exhausted` (`stop` | `wrap` | `error`, default `stop`) deterministically exits with code `1` on `error`.
  - Remote `object_store` (`*-base` crates, no `reqwest`) supports indexless `\n`-aligned Range GETs for `shared`/`unique`, `.idx` (`loadbench index`) + bounded hot-row cache for `zipf`/`random`/`per_vu`, and rejects `.gz`/`.zst` byte-range sharding at pre-flight (exit `3`).
- **Negative / Trade-offs:**
  - Building `Vec<u64>` or `.idx` requires a single linear pass over the dataset (done once offline via `loadbench index` for remote multi-GB `zipf` datasets).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `sensitive_columns` prevents feeder PII/passwords from leaking into reports or error rings; `object_store` inherits `loadbench-core` SSRF pinning and disables ambient cloud credentials in MCP mode.
  - **Monthly Cloud / AI Cost Impact:** Range GETs and `.idx` avoid downloading full multi-GB datasets per worker, cutting cloud egress and worker RAM requirements.

## 5. Pros and Cons of the Options

### Option 1: Safe `pread` / Buffered Readers + `.idx` Range GETs
- **Good, because** it is 100% safe Rust, memory-bounded, and works identically for local disks and remote object storage.
- **Bad, because** `zipf`/`random` on remote object storage requires pre-generating a `.idx` sidecar via `loadbench index`.

### Option 2: `memmap2`
- **Good, because** the OS page cache handles random offsets transparently.
- **Bad, because** concurrent file modification/truncation causes `unsafe` UB and `SIGBUS` crashes, and it does not work over S3/GCS/HTTP.

### Option 3: Full In-Memory `Vec<String>`
- **Good, because** indexing is trivial.
- **Bad, because** a 4 GB dataset OOMs standard CI runners and worker pods.

## 6. Verification & Rollback Plan

- **Verification:** Unit and integration tests for `pread` index accuracy, `sensitive_columns` ephemeral tainting across all report sinks, `on_exhausted: error` exit code `1`, `loadbench index` `.idx` generation + Range GET hot-row cache, `.gz`/`.zst` exit `3` rejection, and `cargo deny check` confirming `memmap2` is banned.
- **Rollback / Migration:** Feeder storage backends sit behind a `FeederSource` trait in `loadbench-core`; individual modes or `.idx` caching parameters can be tuned without changing YAML spec syntax.
