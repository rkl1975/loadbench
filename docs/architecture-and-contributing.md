# Architecture & Contributing

---

## 1. Workspace Crate Map

`loadbench` is a single Cargo workspace (`edition = "2024"`, `resolver = "2"`, [`Cargo.toml`](../Cargo.toml)):

| Crate | Path | Responsibilities |
| :--- | :--- | :--- |
| **`loadbench-core`** | [`crates/loadbench-core/`](../crates/loadbench-core/) | YAML 1.2 + v1 JSON Schema (`saphyr`, `jsonschema`), env coercion, importers (`curl`, `har`, `openapi`, `postman`, `graphql`), monotonic open/closed pacer, VU slot pool, `ScenarioRunner`, `hyper` pool & redirects, safety policy, canonical SSRF, `Redactor`, pre-flight, feeders + `object_store`, thresholds & `abort_on`, cron `schedule`, `protocols` (gRPC/WS/SSE/`http3`), `telemetry`, `rhai` scripting, benchmark runner |
| **`loadbench-report`** | [`crates/loadbench-report/`](../crates/loadbench-report/) | Versioned `RunReport` JSON (`1.0`), NDJSON time-series, JUnit XML, Markdown diff, zero-CDN offline HTML reports, `diff_reports` (`min_samples`, bootstrap CI, env fingerprint, health warnings), pure-Rust `RunHistoryStore` |
| **`loadbench-mcp`** | [`crates/loadbench-mcp/`](../crates/loadbench-mcp/) | Feature `mcp`: `rmcp` stdio & `axum` Streamable HTTP, bearer/mTLS auth, `Host`/`Origin` validation, `cap-std` workspace jail, `--env-allow`, async `RunRegistry` & 7 tools |
| **`loadbench-cluster`** | [`crates/loadbench-cluster/`](../crates/loadbench-cluster/) | Feature `cluster`: `protox` + `tonic-build` gRPC (`tls-ring` mTLS), CA-pinned join tokens, 3x dead-man lease, RTT start sync, `N/W` sharding, `(worker_id, bucket_seq)` lossless `hdrhistogram` merging, `SecretSet`, chunked bundles, `UniqueBatchLeaser` |
| **`loadbench-cli`** | [`crates/loadbench-cli/`](../crates/loadbench-cli/) | `clap` binary entrypoint (`loadbench`), 12 subcommands, `ratatui` live TUI (`tui`), embedded `axum` + `rust-embed` Web Dashboard (`dashboard`), `install_rustls_ring_provider()` |

---

## 2. Core Engine Internals

- **Monotonic Pacing ([`engine/pacer.rs`](../crates/loadbench-core/src/engine/pacer.rs)):**
  - Uses closed-form analytical inverse-CDF offsets anchored to a single `tokio::time::Instant` deadline (zero drift from accumulated `sleep()` errors).
  - Automatically recommends sharded pacers above `5,000` iter/sec and tracks open-loop VU slots (`VuSlotPool`) cleanly without unbounded task spawning (`dropped_iterations` counted explicitly).
- **Coordinated Omission Separation:** Records both upstream **service latency** (`http_req_service_duration`) and **CO-corrected iteration latency** (`iteration_co_duration`, measuring from scheduled `t_arrival` across multi-step scenarios while excluding `think_time` from service duration).
- **Lazy Sharded Metrics ([`metrics/histogram.rs`](../crates/loadbench-core/src/metrics/histogram.rs)):**
  - Workers record microsecond samples into wait-free thread/task-local `Histogram<u32>` shards and flush deltas across a bounded channel to a `Histogram<u64>` aggregator (preventing integer overflow past `u32::MAX` samples and clamping out-of-range spikes via `histogram_overflow_count`).

---

## 3. Strict Dependency & Hygiene Rules ([`deny.toml`](../deny.toml))

All builds must keep zero external C/C++ cryptographic/compression libraries so cross-compiled static Linux `musl` binaries work everywhere:

- **TLS / Crypto:** Always pin `rustls` to `ring` (`default-features = false`, `features = ["ring", ...]` or `tls-ring`).
- **Banned crates:** `openssl-sys`, `aws-lc-sys`, `reqwest`, `memmap2`, `serde_yaml`, `curl-sys`, `onig_sys`, `libz-sys`.
- **Keep specs out of Git:** Any `*spec*.md` file is gitignored (`git ls-files '*spec*.md'` must remain empty).

---

## 4. Verification, Benchmarks & Releases

### Local Verification (`justfile`)

```bash
# Always run with RUST_TEST_THREADS=1 locally to avoid timer lag flakes
RUST_TEST_THREADS=1 just verify
```

`just verify` executes:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings` (default, `--no-default-features`, and `--all-features`)
3. `cargo test --workspace` and `cargo test --workspace --all-features`
4. `cargo deny check` (`advisories`, `bans`, `licenses`, `sources`)

### Benchmark Suite (`scripts/bench.sh`)

```bash
./scripts/bench.sh               # Builds slim & full release binaries, checks size budgets, runs loopback smoke bench
RUN_STRESS=1 ./scripts/bench.sh  # Includes #[ignore] high-RPS stress harness
```

Also runnable in CI via [`.github/workflows/bench.yml`](../.github/workflows/bench.yml).

### Architecture Decision Records

Accepted design decisions live in [`docs/adr/`](./adr/README.md) (`ADR-0001` through `ADR-0008`). Add a new MADR entry using [`0000-adr-template.md`](./adr/0000-adr-template.md) for any architectural change.

### Release Process ([`.github/workflows/release.yml`](../.github/workflows/release.yml))

1. Bump `[workspace.package].version` in [`Cargo.toml`](../Cargo.toml), run `cargo check --workspace --all-features`, and run `RUST_TEST_THREADS=1 just verify`.
2. Commit and push an annotated tag `vX.Y.Z` (`git tag -a vX.Y.Z -m "Release vX.Y.Z" && git push origin main vX.Y.Z`).
3. GitHub Actions automatically builds `x86_64`/`aarch64` Linux `musl` & macOS archives, generates `SHA256SUMS.txt` + `install.sh` + `v1.json` + `loadbench-spec.v1.json` + `loadbench.rb`, publishes the GitHub Release, pushes multi-arch `ghcr.io/rkl1975/loadbench:vX.Y.Z` + `:latest` container images, and updates `rkl1975/homebrew-tap` (when `HOMEBREW_TAP_TOKEN` secret is set).
