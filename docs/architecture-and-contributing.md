# Architecture & Contributing

---

## 1. Workspace Crate Map

`loadbench` is a single Cargo workspace (`edition = "2024"`, `resolver = "2"`, [`Cargo.toml`](../Cargo.toml)):

| Crate | Path | Responsibilities |
| :--- | :--- | :--- |
| **`loadbench-core`** | [`crates/loadbench-core/`](../crates/loadbench-core/) | YAML 1.2 + v1 JSON Schema (`saphyr`, `jsonschema`), env coercion, importers (`curl`, `har`, `openapi`, `postman`, `graphql`, streaming `replay` readers for HAR / NDJSON / OTLP JSON), monotonic open/closed pacer, `find_limit` AIMD + bisection controller, timestamp-paced `replay` engine, VU slot pool, `ScenarioRunner`, `hyper` pool & redirects (cross-origin hops strip every `is_sensitive_header_name` header), safety policy, canonical SSRF, `Redactor` (incl. LLM provider keys `x-api-key` / `anthropic-api-key` / `x-goog-api-key` / `openai-organization`), pre-flight, feeders + `object_store`, thresholds & `abort_on`, cron `schedule`, `protocols` (gRPC/WS/SSE), `llm` (provider SSE decoders in `protocols/llm.rs`; every LLM request, including each `agentic_loop` turn from `engine/agentic.rs`, flows through `engine/llm_exec.rs::run_llm_call`; `agentic_loop` tool calls go to mock / HTTP / gRPC / MCP `tool_handlers` via `engine/tool_dispatch.rs` with templates validated in `config/tool_handlers.rs`; the MCP Streamable-HTTP client is `protocols/mcp_client.rs`; `run_llm_call` also drives the `safety/cost.rs` nano-USD pricing / `--max-cost-usd` ledger; `safety::llm_dial_targets` classifies every LLM request site as loopback or external for the MCP guardrail), `http3`, `telemetry`, `rhai` scripting, benchmark runner |
| **`loadbench-report`** | [`crates/loadbench-report/`](../crates/loadbench-report/) | Versioned `RunReport` JSON (`1.0`), NDJSON time-series, JUnit XML, Markdown diff, zero-CDN offline HTML reports, `diff_reports` (`min_samples`, bootstrap CI, env fingerprint, health warnings), pure-Rust `stats.rs` (MAD trimming, Welch's t-test, Mann-Whitney U, Holm-Bonferroni; no `statrs`/`nalgebra`), `compare.rs` multi-run regression gate, `capacity.rs` knee-of-curve detection, pure-Rust `RunHistoryStore` with baseline-window queries |
| **`loadbench-mcp`** | [`crates/loadbench-mcp/`](../crates/loadbench-mcp/) | Feature `mcp`: `rmcp` stdio & `axum` Streamable HTTP, bearer/mTLS auth, `Host`/`Origin` validation, `cap-std` workspace jail, `--env-allow`, session LLM cost budget (`--max-cost-usd`), `allow_external_llm` guardrail (`--allow-external-llm`: loopback-only LLM targets by default), untrusted-snippet framing (`frame_error_records`), async `RunRegistry` & 9 tools (including `find_limit` and `replay`) |
| **`loadbench-cluster`** | [`crates/loadbench-cluster/`](../crates/loadbench-cluster/) | Feature `cluster`: `protox` + `tonic-build` gRPC (`tls-ring` mTLS), CA-pinned join tokens, 3x dead-man lease, RTT start sync, `N/W` sharding, `floor(cap / W)` LLM cost-cap shards + coordinator `StopCommand`, `(worker_id, bucket_seq)` lossless `hdrhistogram` merging, `SecretSet`, chunked bundles, `UniqueBatchLeaser` |
| **`loadbench-operator`** | [`crates/loadbench-operator/`](../crates/loadbench-operator/) | Standalone Kubernetes operator binary (`kube-rs` with `rustls`/`ring`, `k8s-openapi` `v1_32`): `LoadTest` / `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1`, `--print-crd`), reconciler, warm-pool controller, `ObserveCluster` status sync, `Lease` leader election, restricted pod security. Not a `loadbench` subcommand and not linked into `loadbench-cli`; excluded from the non-operator CI legs |
| **`loadbench-cli`** | [`crates/loadbench-cli/`](../crates/loadbench-cli/) | `clap` binary entrypoint (`loadbench`), 15 subcommands (including `find-limit`, `compare`, `replay`), `ratatui` live TUI (`tui`), embedded `axum` + `rust-embed` Web Dashboard (`dashboard`), `install_rustls_ring_provider()` |

---

## 2. Core Engine Internals

- **Monotonic Pacing ([`engine/pacer.rs`](../crates/loadbench-core/src/engine/pacer.rs)):**
  - Uses closed-form analytical inverse-CDF offsets anchored to a single `tokio::time::Instant` deadline (zero drift from accumulated `sleep()` errors).
  - Automatically recommends sharded pacers above `5,000` iter/sec and tracks open-loop VU slots (`VuSlotPool`) cleanly without unbounded task spawning (`dropped_iterations` counted explicitly).
- **Coordinated Omission Separation:** Records both upstream **service latency** (`http_req_service_duration`) and **CO-corrected iteration latency** (`iteration_co_duration`, measuring from scheduled `t_arrival` across multi-step scenarios while excluding `think_time` from service duration).
- **Lazy Sharded Metrics ([`metrics/histogram.rs`](../crates/loadbench-core/src/metrics/histogram.rs) & [`metrics/mod.rs`](../crates/loadbench-core/src/metrics/mod.rs)):**
  - Workers record microsecond samples into wait-free thread/task-local `Histogram<u32>` shards and flush deltas across a bounded channel to a `Histogram<u64>` aggregator (preventing integer overflow past `u32::MAX` samples and clamping out-of-range spikes via `overflow_count` in `metrics/histogram.rs`, exposed as `histogram_overflow_count` in `RunReport` and `histogram_overflow_total` in `TelemetrySnapshot`), while `protocol_series_multiplier` accounts for protocol sub-series (`2x` WS/HTTP3, `3x` SSE) in pre-flight cardinality checks.

---

## 3. Strict Dependency & Hygiene Rules ([`deny.toml`](../deny.toml))

All builds must keep zero external C/C++ cryptographic/compression libraries so cross-compiled static Linux `musl` binaries work everywhere:

- **TLS / Crypto:** Always pin `rustls` to `ring` (`default-features = false`, `features = ["ring", ...]` or `tls-ring`).
- **Banned crates:** `openssl-sys`, `aws-lc-sys`, `reqwest`, `memmap2`, `serde_yaml`, `curl-sys`, `onig_sys`, `libz-sys`, and `libsqlite3-sys` (`RunHistoryStore` uses pure-Rust atomic `history-index.json` + per-run `RunReport` JSON persistence specifically to avoid SQLite C dependencies and preserve static `musl` portability; see [ADR-0010](./adr/0010-v04-protocol-telemetry-and-scripting-wiring.md)).
- **Keep specs out of Git:** Any `*spec*.md` file is gitignored (`git ls-files '*spec*.md'` must remain empty).

---

## 4. Verification, Benchmarks & Releases

### Local Verification (`justfile`)

```bash
# Fast edit-test loop (reuses ./target with line-tables-only + opt-level=2 deps)
just test-fast

# Always run final full-matrix verification with RUST_TEST_THREADS=1 locally
RUST_TEST_THREADS=1 just verify

# Clear the workspace target/ cache when finished iterating
just clean
```

- **`just test-fast`** reuses `./target` by default (override with `EPHEMERAL=1`) and runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace --lib --all-features`. `Cargo.toml` tunes `[profile.dev]` (`debug = "line-tables-only"`, `[profile.dev.package."*"] opt-level = 2`) with `CARGO_INCREMENTAL=0` so `./target` stays compact and unit-test loops complete in seconds. Optionally pair with `sccache` (`rustc-wrapper = "sccache"` in `~/.cargo/config.toml` and `SCCACHE_CACHE_SIZE="10G"`) to share compiled dependency artifacts across worktrees and ephemeral runs.
- **`just verify`** uses `CARGO_INCREMENTAL=0` and an ephemeral `CARGO_TARGET_DIR` (automatically deleted on exit via `trap`) so the 9-feature matrix leaves 0 GB behind and never bloats your dev `target/` (override with `KEEP_CACHE=1` or an explicit `CARGO_TARGET_DIR`). It executes:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings` across default, `--no-default-features`, `--features protocols`, `--features http3`, `--features telemetry`, `--features scripting`, `--features mcp`, `--features cluster`, `--features llm`, and `--all-features`
3. `cargo test --workspace` (with `RUST_TEST_THREADS=1` by default and `rm -f "${CARGO_TARGET_DIR:-target}/debug/loadbench"` before each step) across `--no-default-features`, default, `--features protocols`, `--features http3`, `--features telemetry`, `--features scripting`, `--features mcp`, `--features cluster`, `--features llm`, and `--all-features`
4. `cargo deny check` (`advisories`, `bans`, `licenses`, `sources`)

### Benchmark Suite (`scripts/bench.sh`)

```bash
./scripts/bench.sh               # Builds slim & full release binaries in an ephemeral CARGO_TARGET_DIR, checks size budgets, runs loopback smoke bench
./scripts/bench.sh --keep-cache  # Reuse/keep workspace target/ instead of ephemeral cleanup
RUN_STRESS=1 ./scripts/bench.sh  # Includes #[ignore] high-RPS stress harness
```

Also runnable in CI via [`.github/workflows/bench.yml`](../.github/workflows/bench.yml) (which passes `--keep-cache` to reuse `Swatinem/rust-cache@v2`).

### CI Workflow ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml) & [`.config/nextest.toml`](../.config/nextest.toml))

- **Manual-only (`workflow_dispatch`)** with a `mode` selector:
  - `fast` *(default)*: runs `cargo fmt --all -- --check`, `cargo clippy --all-features`, `cargo nextest run --all-features`, doctests, `gitleaks`, and `cargo deny check`.
  - `full`: adds `--no-default-features` (`clippy` + `nextest` + doctests) and the 7-feature `feature-clippy` loop (`protocols`, `http3`, `telemetry`, `scripting`, `mcp`, `cluster`, `llm`).
- The `loadbench-operator` crate is excluded (`--exclude loadbench-operator`) from the non-operator legs and has its own `operator` CI job; `just verify` also runs operator legs and the new serial groups (`pacer_control*`, `control_plane_tests`, `worker_reset_tests`, `ui_attach_multiprocess`).
- [`.config/nextest.toml`](../.config/nextest.toml) parallelizes standard tests while pinning timing-sensitive `pacer`, `commands::schedule::tests`, `bench_harness`, `cluster_tests`, `cluster_multiprocess`, `h3_*`, `find_limit_e2e`, `replay_e2e`, `telemetry_runner_integration`, and `llm_*` tests to `max-threads = 1`.

### Architecture Decision Records

Accepted design decisions live in [`docs/adr/`](./adr/README.md) (`ADR-0001` through `ADR-0013`, and [`ADR-0017`](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md)), with `Proposed` M8–M10 roadmap ADRs in `ADR-0014`–`ADR-0016` (M8 is implemented in `v0.8.0`; its ADR status is maintained separately). Add a new MADR entry using [`0000-adr-template.md`](./adr/0000-adr-template.md) for any architectural change.

### Release Process ([`.github/workflows/stage.yml`](../.github/workflows/stage.yml) & [`.github/workflows/release.yml`](../.github/workflows/release.yml))

`loadbench` uses a **build-once Stage → zero-rebuild Prod promotion** pipeline ([ADR-0017](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md)) so production gets the exact binaries and container digest tested in Stage (and release builds only run when explicitly triggered):

1. Bump `[workspace.package].version` in [`Cargo.toml`](../Cargo.toml), run `cargo check --workspace --all-features`, run `RUST_TEST_THREADS=1 just verify`, and push `main`.
2. **Release to Stage (`workflow_dispatch`):** Run `gh workflow run stage.yml --ref main` (or trigger **Release to Stage** in GitHub Actions). By default it builds Apple Silicon (`aarch64-apple-darwin`) on a single `macos-latest` runner with `macos_lto_thin: true`, with optional toggles for `build_macos_x64`, `build_linux_x64`, `build_linux_arm64`, and `build_container` (which automatically enables both Linux `musl` targets, packages [`Dockerfile.package`](../Dockerfile.package) with Buildx GHA cache, runs Trivy `CRITICAL,HIGH`, pushes `ghcr.io/rkl1975/loadbench:stage` & `:sha-<shortsha>`, and attaches an SPDX SBOM). Archives use tag-agnostic `loadbench-${TARGET}/` directories and publish a `stage-<shortsha>` GitHub pre-release with `stage-manifest.json`.
3. **Promote Stage to Prod (`workflow_dispatch`):** Run `gh workflow run release.yml --ref main -f stage_tag=stage-<shortsha> -f version=vX.Y.Z` to byte-copy the verified Stage tarballs without re-tarring, optionally run a zero-rebuild Trivy digest scan (`trivy_digest_scan: true`), promote the exact GHCR image digest (`:vX.Y.Z` + `:latest`), and update `Formula/loadbench.rb` / Homebrew tap when all 4 targets are present.
