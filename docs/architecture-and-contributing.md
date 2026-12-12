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
| **`loadbench-operator`** | [`crates/loadbench-operator/`](../crates/loadbench-operator/) | Standalone Kubernetes operator binary (`kube-rs` with `rustls`/`ring`, `k8s-openapi` `v1_33`): `LoadTest` / `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1`, `--print-crd`), reconciler, warm-pool controller, `ObserveCluster` status sync, `Lease` leader election, restricted pod security. Not a `loadbench` subcommand and not linked into `loadbench-cli`; excluded from the non-operator CI legs |
| **`loadbench-cli`** | [`crates/loadbench-cli/`](../crates/loadbench-cli/) | `clap` binary entrypoint (`loadbench`), 15 subcommands (including `find-limit`, `compare`, `replay`, and `validate --strict`), the frozen v1 exit-code contract (`0`/`1`/`2`/`3`/`4`, `130` on `SIGINT`), `ratatui` live TUI (`tui`), embedded `axum` + `rust-embed` Web Dashboard (`dashboard`), `install_rustls_ring_provider()`. Its 11 optional Cargo features are `mcp`, `cluster`, `object-store`, `tui`, `dashboard`, `protocols`, `http3`, `telemetry`, `scripting`, `llm` (implies `protocols`), and `wasm-hooks` (default build: none) |
| **`fuzz/`** *(not a workspace member)* | [`fuzz/`](../fuzz/) | Isolated `cargo-fuzz` / libFuzzer crate (root `Cargo.toml` has `exclude = ["fuzz"]`, so `libfuzzer-sys` / `arbitrary` never enter the workspace `Cargo.lock`, `cargo deny check`, or release binaries). See [Fuzzing & Property Tests](#fuzzing--property-tests-fuzz--proptest) |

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

- **`just test-fast`** reuses `./target` with `CARGO_INCREMENTAL=0` by default (required for `rustc-wrapper = "sccache"`; override with `CARGO_INCREMENTAL=1` if not using `sccache`, or `EPHEMERAL=1` for a temp target dir) and runs `scripts/check-hygiene.py`, `scripts/check-site.py`, `scripts/lint-invariants.py`, `cargo fmt --all -- --check`, `cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings`, and `cargo test --workspace --exclude loadbench-operator --lib --all-features`. `Cargo.toml` tunes `[profile.dev]` (`debug = "line-tables-only"`, `[profile.dev.package."*"] opt-level = 2`) so unit-test loops stay fast. Optionally pair with `sccache` (`rustc-wrapper = "sccache"` in `~/.cargo/config.toml` and `SCCACHE_CACHE_SIZE="10G"`) and a faster linker (`lld` on Linux via `-C link-arg=-fuse-ld=lld`, or default Apple `ld` on macOS) to share compiled dependency artifacts across worktrees and ephemeral runs.
- **`just verify`** uses `CARGO_INCREMENTAL=0` and an ephemeral `CARGO_TARGET_DIR` (automatically deleted on exit via `trap`) so the 14-leg feature matrix (default, `--no-default-features`, each of the 11 CLI features individually, and `--all-features`) leaves 0 GB behind and never bloats your dev `target/` (override with `KEEP_CACHE=1` or an explicit `CARGO_TARGET_DIR`). It executes:
1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --exclude loadbench-operator --all-targets -- -D warnings` across default, `--no-default-features`, `--features protocols`, `--features http3`, `--features telemetry`, `--features scripting`, `--features wasm-hooks`, `--features object-store`, `--features mcp`, `--features cluster`, `--features llm`, `--features dashboard`, `--features tui`, and `--all-features`, then `cargo clippy -p loadbench-operator --all-targets -- -D warnings`
3. `cargo test --workspace --exclude loadbench-operator` (with `RUST_TEST_THREADS=1` by default and `rm -f "${CARGO_TARGET_DIR:-target}/debug/loadbench"` before each step) across the same 14 legs (`--no-default-features`, default, the 11 individual features, and `--all-features`), then `cargo test -p loadbench-operator`
4. `cargo deny check` (`advisories`, `bans`, `licenses`, `sources`)

`just verify` covers the workspace only: the isolated `fuzz/` crate is checked separately (see below).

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
  - `full`: adds `--no-default-features` (`clippy` + `nextest` + doctests) and the 11-feature `feature-clippy` loop (`protocols`, `http3`, `telemetry`, `scripting`, `wasm-hooks`, `object-store`, `mcp`, `cluster`, `llm`, `dashboard`, `tui`).
- Property tests (`proptest`, a `[dev-dependencies]`-only crate) run inside the normal test suites; `ci.yml` bounds them with `PROPTEST_CASES=64` so PR runs stay deterministic and fast.
- The `loadbench-operator` crate is excluded (`--exclude loadbench-operator`) from the non-operator legs and has its own `operator` CI job; `just verify` also runs operator legs and the new serial groups (`pacer_control*`, `control_plane_tests`, `worker_reset_tests`, `ui_attach_multiprocess`).
- [`.config/nextest.toml`](../.config/nextest.toml) parallelizes standard tests while pinning timing-sensitive `pacer`, `commands::schedule::tests`, `bench_harness`, `cluster_tests`, `cluster_multiprocess`, `h3_*`, `find_limit_e2e`, `replay_e2e`, `telemetry_runner_integration`, and `llm_*` tests to `max-threads = 1`.

### Fuzzing & Property Tests (`fuzz/` & `proptest`)

- **Isolated `cargo-fuzz` workspace:** [`fuzz/`](../fuzz/) is its own crate, excluded from the main workspace (`exclude = ["fuzz"]` in the root [`Cargo.toml`](../Cargo.toml)). `libfuzzer-sys` and `arbitrary` therefore never appear in workspace dependency resolution, `cargo deny check`, or the release binaries. It depends on `loadbench-core`, `loadbench-cluster`, and `loadbench-mcp` and needs a **nightly** toolchain plus [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (`cargo install cargo-fuzz`).
- **9 libFuzzer targets:** `fuzz_yaml_spec` (YAML + env interpolation + schema), `fuzz_ssrf_ip` (SSRF IP canonicalization), `fuzz_feeder_idx_csv` (`.idx` sidecars and CSV/JSONL feeders), `fuzz_cluster_proto` (cluster protobuf + histogram merging), `fuzz_wasm_hook` (WASM hook loading), `fuzz_mcp_sandbox` (MCP workspace jail), `fuzz_auth_jwt_sigv4` (JWT/JWKS + SigV4), `fuzz_llm_sse` (SSE framing + LLM decoders), and `fuzz_replay_and_http_auth` (replay readers + MCP HTTP auth). Seed corpora are committed alongside the targets.
- **Running locally:**

  ```bash
  # Type-check every fuzz target
  cargo check --manifest-path fuzz/Cargo.toml

  # List targets, then fuzz one for 60 seconds (nightly + cargo-fuzz)
  cargo +nightly fuzz list
  cargo +nightly fuzz run fuzz_ssrf_ip -- -max_total_time=60
  ```

  Keep fuzz inputs and any new corpus files free of real secrets (`.gitleaks.toml` applies to them too).
- **CI:** [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml) runs the 9-target matrix on nightly with a bounded `max_total_time` input. Like every workflow it is `workflow_dispatch`-only while the repository is private; the nightly `schedule:` trigger is documented in the workflow but commented out until the repository is public.
- **Property tests:** deterministic `proptest` invariants live in the workspace test suites (for example under `crates/loadbench-core/tests/`), with failing seeds committed as `proptest-regressions/` files. `proptest` is a `[dev-dependencies]`-only crate and never ships in a binary. `ci.yml` sets `PROPTEST_CASES=64`; raise it locally for a deeper search (for example `PROPTEST_CASES=4096 cargo test -p loadbench-core --test <name>`).

### Architecture Decision Records

Design decisions live in [`docs/adr/`](./adr/README.md). `ADR-0001` through `ADR-0015` and [`ADR-0017`](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md) are `Accepted`; [`ADR-0016`](./adr/0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md) (M10 / `v1.0.0`) remains `Proposed` until the maintainer accepts it after the M10 merge, and `ADR-0017` amends its CI/CD details. ADR files are only edited by the maintainer. Add a new MADR entry using [`0000-adr-template.md`](./adr/0000-adr-template.md) for any architectural change.

### Release Process ([`.github/workflows/stage.yml`](../.github/workflows/stage.yml) & [`.github/workflows/release.yml`](../.github/workflows/release.yml))

`loadbench` uses a **build-once Stage → zero-rebuild Prod promotion** pipeline ([ADR-0017](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md)) so production gets the exact binaries and container digest tested in Stage (and release builds only run when explicitly triggered):

1. Bump `[workspace.package].version` in [`Cargo.toml`](../Cargo.toml) (`1.0.0` for the GA release), run `cargo check --workspace --all-features`, run `RUST_TEST_THREADS=1 just verify`, and push `main`.
2. **Release to Stage (`workflow_dispatch`):** Run `gh workflow run stage.yml --ref main` (or trigger **Release to Stage** in GitHub Actions). By default it builds Apple Silicon (`aarch64-apple-darwin`) on a single `macos-latest` runner with `macos_lto_thin: true`, with optional toggles for `build_macos_x64`, `build_linux_x64`, `build_linux_arm64`, and `build_container` (which automatically enables both Linux `musl` targets, packages [`Dockerfile.package`](../Dockerfile.package) with Buildx GHA cache, runs Trivy `CRITICAL,HIGH`, pushes `ghcr.io/rkl1975/loadbench:stage` & `:sha-<shortsha>`, and attaches an SPDX SBOM). `build_container` also runs the **`package_operator_container`** job: it builds [`Dockerfile.operator`](../Dockerfile.operator), smoke-tests the image (`--print-crd`), scans it with Trivy, pushes the multi-arch `ghcr.io/rkl1975/loadbench-operator` image, generates `loadbench-operator-container.spdx.json`, and records `operator_image_ref` / `operator_image_digest` in `stage-manifest.json`. Archives use tag-agnostic `loadbench-${TARGET}/` directories and publish a `stage-<shortsha>` GitHub pre-release with `SHA256SUMS.txt` and `stage-manifest.json`.
3. **Promote Stage to Prod (`workflow_dispatch`):** Run `gh workflow run release.yml --ref main -f stage_tag=stage-<shortsha> -f version=vX.Y.Z` to byte-copy the verified Stage tarballs without re-tarring, optionally run a zero-rebuild Trivy digest scan (`trivy_digest_scan: true`), promote the exact GHCR image digests for `loadbench` and `loadbench-operator` (`:vX.Y.Z` + `:latest`), and update `Formula/loadbench.rb` / Homebrew tap when all 4 targets are present. A `version` with a `-` suffix (for example `v1.1.0-rc.1`) is published as a pre-release: not marked latest, no `:latest` image tags, and no Homebrew update. The Stage build must come from `main` (`release.yml` rejects a Stage commit that is not on `main`). `promote` and `homebrew` run in the `production` GitHub environment, so configure required reviewers on that environment.
4. **Signing & provenance (`v1.0.0`):** Stage generates CycloneDX/SPDX SBOMs and attaches build provenance attestations (`actions/attest-build-provenance`) to the raw binaries, the tarballs, the SBOMs, and both container image digests; before signing, `release.yml` verifies them (`gh attestation verify` for the exact Stage commit, which must be on `main`); Prod signs `SHA256SUMS.txt`, the tarballs, the release `install.sh`, and the SBOM files with Cosign keyless OIDC (`cosign sign-blob`, one `<file>.bundle` release asset each), and signs both image digests with `cosign sign` (OCI signatures stored in GHCR, not `.bundle` files). The attestation and Cosign steps are gated on `!github.event.repository.private`, so they switch on automatically once the repository is public. This is SLSA Build provenance at L2 (L3 is planned via a reusable workflow). The user-facing verification commands are in [`SECURITY.md`](../SECURITY.md), and `install.sh` verifies `SHA256SUMS.txt` (plus its `.bundle` when `cosign` is available).
5. **Docs site:** [`.github/workflows/site.yml`](../.github/workflows/site.yml) (`workflow_dispatch`-only while private) checks [`docs/site/`](./site/) for schema / installer byte parity, links, and CSP headers before `loadbench.dev` is deployed.
