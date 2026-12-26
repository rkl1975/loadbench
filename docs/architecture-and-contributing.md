# Architecture & Contributing

---

## 1. Workspace Crate Map

`loadbench` is a single Cargo workspace (`edition = "2024"`, `resolver = "3"`, [`Cargo.toml`](../Cargo.toml)) organized into the acyclic [ADR-0019](./adr/0019-build-speed-test-consolidation-and-core-crate-split.md) dependency layers (`L0` → `L1` → `L2`, enforced by the `workspace_layers` integration test):

| Crate | Path | Responsibilities |
| :--- | :--- | :--- |
| **`loadbench-scripting`** | [`crates/loadbench-scripting/`](../crates/loadbench-scripting/) | **Layer 0** pure leaf (zero workspace crate dependencies): sandboxed Rhai (`scripting`) and fuel-metered `wasmi` (`wasm-hooks`) hook runtimes (`before_request` / `after_response` mutation, HMAC-SHA256 signing, dynamic scenario branching), re-exported via `loadbench_core::scripting` |
| **`loadbench-core`** | [`crates/loadbench-core/`](../crates/loadbench-core/) | **Layer 1** core engine & foundation: YAML 1.2 + v1 JSON Schema (`saphyr`, `jsonschema`), env coercion, monotonic open/closed pacer, `find_limit` AIMD + bisection controller, VU slot pool, `ScenarioRunner`, `hyper` pool & redirects (cross-origin hops strip every `is_sensitive_header_name` header), safety policy, canonical SSRF, `Redactor` (incl. LLM provider keys `x-api-key` / `anthropic-api-key` / `x-goog-api-key` / `openai-organization`), pre-flight, feeders + `object_store`, thresholds & `abort_on`, cron `schedule`, `protocols` (gRPC/WS/SSE), `llm` (provider SSE decoders in `protocols/llm/decoder.rs`; every LLM request, including each `agentic_loop` turn from `engine/agentic.rs`, flows through `engine/llm_exec.rs::run_llm_call`; `agentic_loop` tool calls go to mock / HTTP / gRPC / MCP `tool_handlers` via `engine/tool_dispatch.rs` with templates validated in `config/tool_handlers.rs`; the MCP Streamable-HTTP client is `protocols/mcp_client.rs`; `run_llm_call` also drives the `safety/cost.rs` nano-USD pricing / `--max-cost-usd` ledger; `safety::llm_dial_targets` classifies every LLM request site as loopback or external for the MCP guardrail), `http3`, `telemetry`, shared `util` primitives (`crypto`, `datetime`, `net`, `prng`, `text`, `yaml`), `scripting` re-export (`loadbench-scripting`), benchmark runner |
| **`loadbench-importers`** | [`crates/loadbench-importers/`](../crates/loadbench-importers/) | **Layer 2** spec importers (`curl`, `har`, `openapi`, `postman`, `graphql`, `insomnia`, `bruno`, feature-gated `proto`), streaming `replay` readers (HAR / NDJSON / OTLP JSON), and the timestamp-paced `replay_runner` engine |
| **`loadbench-report`** | [`crates/loadbench-report/`](../crates/loadbench-report/) | Versioned `RunReport` JSON (`1.0`), NDJSON time-series, JUnit XML, Markdown diff, zero-CDN offline HTML reports, `diff_reports` (`min_samples`, bootstrap CI, env fingerprint, health warnings), pure-Rust `stats.rs` (MAD trimming, Welch's t-test, Mann-Whitney U, Holm-Bonferroni; no `statrs`/`nalgebra`), `compare.rs` multi-run regression gate, `capacity.rs` knee-of-curve detection, pure-Rust `RunHistoryStore` with baseline-window queries |
| **`loadbench-mcp`** | [`crates/loadbench-mcp/`](../crates/loadbench-mcp/) | Feature `mcp`: `rmcp` stdio & `axum` Streamable HTTP, bearer/mTLS auth, `Host`/`Origin` validation, `cap-std` workspace jail, `--env-allow`, session LLM cost budget (`--max-cost-usd`), `allow_external_llm` guardrail (`--allow-external-llm`: loopback-only LLM targets by default), untrusted-snippet framing (`frame_error_records`), async `RunRegistry` & 9 tools (including `find_limit` and `replay`) |
| **`loadbench-cluster`** | [`crates/loadbench-cluster/`](../crates/loadbench-cluster/) | Feature `cluster`: `protox` + `tonic-build` gRPC (`tls-ring` mTLS), CA-pinned join tokens, 3x dead-man lease, RTT start sync, `N/W` sharding, `floor(cap / W)` LLM cost-cap shards + coordinator `StopCommand`, `(worker_id, bucket_seq)` lossless `hdrhistogram` merging, `SecretSet`, content-verified proto/WASM bundles, feeder shard planning |
| **`loadbench-operator`** | [`crates/loadbench-operator/`](../crates/loadbench-operator/) | Standalone Kubernetes operator binary (`kube-rs` with `rustls`/`ring`, `k8s-openapi` `v1_33`): `LoadTest` / `LoadTestCluster` CRDs (`loadbench.dev/v1alpha1`, `--print-crd`), reconciler, warm-pool controller, `ObserveCluster` status sync, `Lease` leader election, restricted pod security. Not a `loadbench` subcommand and not linked into `loadbench-cli`; excluded from the non-operator CI legs |
| **`loadbench-cli`** | [`crates/loadbench-cli/`](../crates/loadbench-cli/) | `clap` binary entrypoint (`loadbench`), 15 subcommands (including `find-limit`, `compare`, `replay`, and `validate --strict`), the frozen v1 exit-code contract (`0`/`1`/`2`/`3`/`4`, `130` on `SIGINT`), `ratatui` live TUI (`tui`), embedded `axum` Web Dashboard (`dashboard`), `install_rustls_ring_provider()`. Its 11 optional Cargo features are `mcp`, `cluster`, `object-store`, `tui`, `dashboard`, `protocols`, `http3`, `telemetry`, `scripting`, `llm` (implies `protocols`), and `wasm-hooks` (default build: none) |
| **`fuzz/`** *(not a workspace member)* | [`fuzz/`](../fuzz/) | Isolated `cargo-fuzz` / libFuzzer crate (root `Cargo.toml` has `exclude = ["fuzz"]`, so `libfuzzer-sys` / `arbitrary` never enter the workspace `Cargo.lock`, `cargo deny check`, or release binaries). See [Fuzzing & Property Tests](#fuzzing--property-tests-fuzz--proptest) |

---

## 2. Core Engine Internals

- **Monotonic Pacing ([`engine/pacer/`](../crates/loadbench-core/src/engine/pacer/)):**
  - Uses closed-form analytical inverse-CDF offsets anchored to a single `tokio::time::Instant` deadline (zero drift from accumulated `sleep()` errors).
  - Automatically recommends sharded pacers at or above `5,000` iter/sec and tracks open-loop VU slots (`VuSlotPool`) cleanly without unbounded task spawning (`dropped_iterations` counted explicitly).
- **Coordinated Omission Separation:** Records both upstream **service latency** (`http_req_service_duration`) and **CO-corrected iteration latency** (`iteration_co_duration`, measuring from scheduled `t_arrival` across multi-step scenarios while excluding `think_time` from service duration).
- **Lazy Sharded Metrics ([`metrics/histogram.rs`](../crates/loadbench-core/src/metrics/histogram.rs) & [`metrics/mod.rs`](../crates/loadbench-core/src/metrics/mod.rs)):**
  - Workers record microsecond samples into wait-free thread/task-local `Histogram<u32>` shards and flush deltas across a bounded channel to a `Histogram<u64>` aggregator (preventing integer overflow past `u32::MAX` samples and clamping out-of-range spikes via `overflow_count` in `metrics/histogram.rs`, exposed as `histogram_overflow_count` in `RunReport` and `histogram_overflow_total` in `TelemetrySnapshot`), while `protocol_series_multiplier` accounts for protocol sub-series (`2x` WS/HTTP3, `3x` SSE) in pre-flight cardinality checks.

---

## 3. Strict Dependency & Hygiene Rules ([`deny.toml`](../deny.toml))

All builds must keep zero external C/C++ cryptographic/compression libraries so cross-compiled static Linux `musl` binaries work everywhere:

- **TLS / Crypto:** Always pin `rustls` to `ring` (`default-features = false`, `features = ["ring", ...]` or `tls-ring`).
- **Banned crates:** `openssl-sys`, `aws-lc-sys`, `reqwest`, `memmap2`, `serde_yaml`, `curl-sys`, `onig_sys`, `libz-sys`, `libsqlite3-sys`, `wasmtime` ([ADR-0008](./adr/0008-v02-protocols-ssrf-and-rhai-sandbox.md)), and `jsonwebtoken` ([ADR-0015](./adr/0015-m9-enterprise-auth-sharded-feeders-and-wasm-hooks.md)) (`RunHistoryStore` uses pure-Rust atomic `history-index.json` + per-run `RunReport` JSON persistence specifically to avoid SQLite C dependencies and preserve static `musl` portability; see [ADR-0010](./adr/0010-v04-protocol-telemetry-and-scripting-wiring.md)).
- **Direct dependency scoping:** Keep test-only crates in `[dev-dependencies]` and build-only crates in `[build-dependencies]`. `scripts/check-hygiene.py` enforces a conservative filename/regex ratchet requiring every normal `[dependencies]` entry to have a direct crate reference in scanned non-test source files (`tests.rs`, `*_tests.rs`, and `src/**/tests/` are excluded). It is a guardrail rather than a full Rust parser; generated-code exceptions must be explicit in the script.
- **Thin-index modules, external unit tests & shared utilities:** Keep `lib.rs`, `mod.rs`, and parent module files that own non-`#[cfg(test)]` submodules at `<= 150` lines (excluding `main.rs` and leaf files) and production `.rs` files at `<= 600` lines (re-exporting public contracts while delegating implementation to focused submodules per [ADR-0024](./adr/0024-holistic-module-decomposition-zero-inline-tests-and-shared-utils.md), enforced by `scripts/lint-invariants.py`). Keep unit tests out of production `.rs` files in sibling `*_tests.rs` or `tests.rs` modules wired via `#[cfg(test)]` (splitting large suites into topic submodules under `tests/` behind a thin `tests.rs` index, with zero inline `#[cfg(test)] mod tests { ... }` blocks or bare `#[test]` attributes in production source files), and reuse `loadbench_core::util` (`crypto`, `datetime`, `net`, `prng`, `text`, `yaml`) for cross-crate constant-time comparisons, SHA-256/hex, UTC/RFC 3339/RFC 1123 date math, loopback classification, UTF-8 truncation, and YAML-to-JSON conversion.
- **Keep specs out of Git:** Any `*spec*.md` file is gitignored (`git ls-files '*spec*.md'` must remain empty).

---

## 4. Verification, Benchmarks & Releases

### Local Verification (`justfile`)

```bash
# Fast edit-test loop (reuses ./target with incremental builds, debug = 0, targeted dep opt-levels)
just test-fast

# Full pre-PR verification (justfile exports RUST_TEST_THREADS=1 by default;
# KEEP_CACHE=1 reuses ./target instead of an auto-cleaned /tmp target dir)
KEEP_CACHE=1 just verify

# Clear the workspace target/ cache when finished iterating
just clean
```

- **`just test-fast`** reuses `./target` with `CARGO_INCREMENTAL=1` and `RUSTC_WRAPPER=""` by default for fast inner-loop edits (opt back into `sccache` with `CARGO_INCREMENTAL=0`, or use `EPHEMERAL=1` for a cold temp target dir that keeps `CARGO_INCREMENTAL=0` and `sccache` active) and runs `scripts/check-hygiene.py`, `scripts/check-site.py`, `scripts/lint-invariants.py`, `cargo fmt --all -- --check`, `cargo clippy --workspace --exclude loadbench-operator --all-targets --all-features -- -D warnings`, and unit tests `--workspace --exclude loadbench-operator --lib --all-features` via `cargo-nextest` when installed (honoring [`.config/nextest.toml`](../.config/nextest.toml) `serial` rules). `Cargo.toml` tunes `[profile.dev]` (`debug = 0`, `[profile.dev.package."*"] debug = false`, with `opt-level = 2` targeted to `ring`, `hdrhistogram`, and `proptest`, and `opt-level = 1` on `wasmi`) so raw `cargo` invocations share the same build cache as `just` while keeping cold builds and unit-test loops fast. Run `just doctor` (or `just setup --yes` on Linux/Cloud VMs) to check/install `cargo-nextest`, `cargo-deny`, `sccache`, and `gitleaks`.
- **`just verify`** exports `RUST_TEST_THREADS=1`, `CARGO_PROFILE_DEV_DEBUG=0`, `PROPTEST_CASES=64`, and `PYTHONDONTWRITEBYTECODE=1` by default, auto-sizes `NEXTEST_TEST_THREADS` from CPU/RAM (capped at `8`) and `CARGO_BUILD_JOBS` from CPU/RAM when unset, sets `CARGO_INCREMENTAL=0`, and uses an ephemeral `CARGO_TARGET_DIR` (automatically deleted on exit via `trap`) so verification leaves 0 GB behind unless `KEEP_CACHE=1` is set. When `cargo-nextest` is installed, `just verify` runs `cargo nextest run --no-fail-fast --show-progress=none` (honoring [`.config/nextest.toml`](../.config/nextest.toml)) plus explicit doctests (`--doc`); otherwise it falls back to `cargo test` with `RUST_TEST_THREADS=1`. It executes:
  1. `just hygiene` (`scripts/check-hygiene.py`, `scripts/check-site.py`, `scripts/lint-invariants.py`, and branch-diff `gitleaks` when installed) and `cargo fmt --all -- --check`
  2. `cargo clippy --workspace --exclude loadbench-operator --all-targets -- -D warnings` across `--no-default-features`, each of the 11 optional CLI features individually, and `--all-features`, then `cargo clippy -p loadbench-operator --all-targets -- -D warnings`
  3. Test legs on `--no-default-features` (narrowed via `slim_nextest_filter` to `kind(lib)`, `loadbench-cli` bin unit tests, and every slim fail-closed integration test when `cargo-nextest` is installed, guarded by `scripts/check-hygiene.py`), `--all-features`, and `-p loadbench-operator` plus doctests (`--no-default-features --doc`, `--all-features --doc`, and `-p loadbench-operator --doc`; `rm -f "${CARGO_TARGET_DIR:-target}/debug/loadbench"` before each leg so CLI integration tests rebuild with the exact feature set) and `just doc-check` (`RUSTDOCFLAGS="-D warnings"` across full, slim, and `loadbench-operator`). Use `KEEP_CACHE=1 just verify-matrix` before releases (and CI `mode: full`) to run the full `--no-default-features` integration suite plus tests on all 11 individual feature legs.
  4. `cargo deny check` (`advisories`, `bans`, `licenses`, `sources`), `cargo check --manifest-path fuzz/Cargo.toml --bins --locked`, and `cargo deny --manifest-path fuzz/Cargo.toml check`

### Benchmark Suite (`scripts/bench.sh`)

```bash
./scripts/bench.sh                                # Builds slim & full fat-LTO release binaries in an ephemeral CARGO_TARGET_DIR, checks size budgets, runs bench-smoke loopback bench
./scripts/bench.sh --keep-cache                   # Reuse/keep workspace target/ instead of ephemeral cleanup (required for Cargo/feature/Dockerfile/bench.sh/milestone/release PRs)
./scripts/bench.sh --keep-cache --skip-size-check # Skip slim & full release binary builds/size checks; run only the bench-smoke (thin-LTO) bench_harness smoke bench (normal PRs)
RUN_STRESS=1 ./scripts/bench.sh                   # Includes #[ignore] high-RPS stress harness
```

Also runnable in CI via [`.github/workflows/bench.yml`](../.github/workflows/bench.yml) (which passes `--keep-cache` to reuse `Swatinem/rust-cache@v2` and enforces slim/full binary size budgets).

### CI Workflow ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml) & [`.config/nextest.toml`](../.config/nextest.toml))

- **Manual-only (`workflow_dispatch`)** with a `mode` selector:
  - `fast` *(default)*: runs `cargo fmt --all -- --check`, `cargo clippy --all-features`, `cargo nextest run --all-features`, doctests, `cargo doc --no-deps` (`RUSTDOCFLAGS="-D warnings"`), `gitleaks`, and `cargo deny check`.
  - `full`: adds `--no-default-features` (`clippy` + `nextest` + doctests + `cargo doc --no-deps` with `RUSTDOCFLAGS="-D warnings"`) and the 11-feature `feature-clippy` loop (`protocols`, `http3`, `telemetry`, `scripting`, `wasm-hooks`, `object-store`, `mcp`, `cluster`, `llm`, `dashboard`, `tui`).
- Property tests (`proptest`, a `[dev-dependencies]`-only crate) run inside the normal test suites; both `justfile` and `ci.yml` bound them with `PROPTEST_CASES=64` so runs stay deterministic and fast.
- The `loadbench-operator` crate is excluded (`--exclude loadbench-operator`) from the non-operator legs and has its own `operator` CI job (`clippy` + `nextest` + doctests + `cargo doc --no-deps` with `RUSTDOCFLAGS="-D warnings"`); `just verify` also runs the operator clippy, test, and rustdoc legs.
- **Local vs. CI execution & test scheduling:** CI runs `cargo nextest` with [`.config/nextest.toml`](../.config/nextest.toml), which parallelizes standard tests, prioritizes known slow tests early or contention-sensitive measurements late, and uses the narrowest protection for sensitive tests: `test-group = "serial"` as a mutex for selected timing-sensitive tests, fixed `threads-required` weights for heavyweight or contention-sensitive live tests, and `threads-required = "num-test-threads"` only for tests that need run-wide scheduler or reserve-and-release-port isolation. The serial group does not exclude ungrouped tests, so it is not CPU or port isolation by itself. Locally, `just verify` uses `cargo-nextest` with the same configuration when installed and otherwise falls back to `cargo test` with `RUST_TEST_THREADS=1`. Add new timing-, port-, or multiprocess-sensitive tests to the narrowest appropriate override in [`.config/nextest.toml`](../.config/nextest.toml).

### Fuzzing & Property Tests (`fuzz/` & `proptest`)

- **Isolated `cargo-fuzz` workspace:** [`fuzz/`](../fuzz/) is its own crate, excluded from the main workspace (`exclude = ["fuzz"]` in the root [`Cargo.toml`](../Cargo.toml)). `libfuzzer-sys` and `arbitrary` therefore never appear in workspace dependency resolution, `cargo deny check`, or the release binaries. It depends on `loadbench-core`, `loadbench-importers`, `loadbench-cluster`, and `loadbench-mcp` and needs a **nightly** toolchain plus [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (`cargo install cargo-fuzz`).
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

Design decisions live in [`docs/adr/`](./adr/README.md). `ADR-0001` through [`ADR-0024`](./adr/0024-holistic-module-decomposition-zero-inline-tests-and-shared-utils.md) are `Accepted` (with [`ADR-0017`](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md) amending [`ADR-0016`](./adr/0016-m10-v1-ga-fuzzing-slsa-and-ecosystem.md)'s CI/CD details). Any change to architecture, schema/wire contracts, security boundaries, or release policy requires an ADR created from [`0000-adr-template.md`](./adr/0000-adr-template.md) and indexed in [`docs/adr/README.md`](./adr/README.md) in the same Pull Request; update both the ADR file and [`docs/adr/README.md`](./adr/README.md) when status changes (no `Proposed` ADRs may remain at release time). `scripts/lint-invariants.py` also enforces a narrow whole-tree allowlist over direct ambient filesystem calls and path-based `protox` compilation in `loadbench-core` and `loadbench-cluster` production modules (`ADR-0022`).

### Release Process ([`.github/workflows/stage.yml`](../.github/workflows/stage.yml) & [`.github/workflows/release.yml`](../.github/workflows/release.yml))

`loadbench` uses a **build-once Stage → zero-rebuild Prod promotion** pipeline ([ADR-0017](./adr/0017-ci-cd-pipeline-efficiency-and-selectable-stage-builds.md)) so production gets the exact binaries and container digest tested in Stage (and release builds only run when explicitly triggered):

1. On a release branch, bump `[workspace.package].version` in [`Cargo.toml`](../Cargo.toml) (keeping `Cargo.lock` in sync), run `KEEP_CACHE=1 just verify` and `./scripts/bench.sh --keep-cache`, open a Pull Request referencing the release ticket(s), and merge to `main` (never push directly to `main`).
2. **Release to Stage (`workflow_dispatch`):** Run `gh workflow run stage.yml --ref main` (or trigger **Release to Stage** in GitHub Actions). By default it builds Apple Silicon (`aarch64-apple-darwin`) on a single `macos-latest` runner with `macos_lto_thin: true`, with optional toggles for `build_macos_x64`, `build_linux_x64`, `build_linux_arm64`, and `build_container` (which automatically enables both Linux `musl` targets, packages [`Dockerfile.package`](../Dockerfile.package) with Buildx GHA cache, runs Trivy `CRITICAL,HIGH`, pushes `ghcr.io/rkl1975/loadbench:stage` & `:sha-<shortsha>`, and attaches an SPDX SBOM). `build_container` also compiles the static Linux `musl` `loadbench-operator` binaries in `build_linux` and runs the **`package_operator_container`** job: it packages [`Dockerfile.operator.package`](../Dockerfile.operator.package) (while [`Dockerfile.operator`](../Dockerfile.operator) remains for standalone local builds), smoke-tests the image (`--print-crd`), scans it with Trivy, pushes the multi-arch `ghcr.io/rkl1975/loadbench-operator` image, generates `loadbench-operator-container.spdx.json`, and records `operator_image_ref` / `operator_image_digest` in `stage-manifest.json`. Archives use tag-agnostic `loadbench-${TARGET}/` directories and publish a `stage-<shortsha>` GitHub pre-release with `SHA256SUMS.txt` and `stage-manifest.json`.
3. **Promote Stage to Prod (`workflow_dispatch`):** Run `gh workflow run release.yml --ref main -f stage_tag=stage-<shortsha> -f version=vX.Y.Z` to byte-copy the verified Stage tarballs without re-tarring, optionally run a zero-rebuild Trivy digest scan (`trivy_digest_scan: true`), promote the exact GHCR image digests for `loadbench` and `loadbench-operator` (`:vX.Y.Z` + `:latest`), and render `packaging/homebrew/loadbench.rb.tmpl` to `Formula/loadbench.rb` in the Homebrew tap when all 4 targets are present. A `version` with a `-` suffix (for example `v1.1.0-rc.1`) is published as a pre-release: not marked latest, no `:latest` image tags, and no Homebrew update. The Stage build must come from `main` (`release.yml` rejects a Stage commit that is not on `main`). `promote` and `homebrew` run in the `production` GitHub environment, so configure required reviewers on that environment.
4. **Signing & provenance (`v1.0.0`):** Stage generates CycloneDX/SPDX SBOMs and attaches build provenance attestations (`actions/attest-build-provenance`) to the raw binaries, the tarballs, the SBOMs, and both container image digests; before signing, `release.yml` verifies them (`gh attestation verify` for the exact Stage commit, which must be on `main`); Prod signs `SHA256SUMS.txt`, the tarballs, the release `install.sh`, and the SBOM files with Cosign keyless OIDC (`cosign sign-blob`, one `<file>.bundle` release asset each), and signs both image digests with `cosign sign` (OCI signatures stored in GHCR, not `.bundle` files). The attestation and Cosign steps are gated on `!github.event.repository.private`, so they switch on automatically once the repository is public. This is SLSA Build provenance at L2 (L3 is planned via a reusable workflow). The user-facing verification commands are in [`SECURITY.md`](../SECURITY.md), and `install.sh` requires `cosign` v3.0.0+ and `SHA256SUMS.txt.bundle` by default (failing closed unless `--allow-unsigned` is passed).
5. **Docs site:** [`.github/workflows/site.yml`](../.github/workflows/site.yml) (`workflow_dispatch`-only while private) checks [`docs/site/`](./site/) for schema / installer byte parity, links, and CSP headers before `loadbench.dev` is deployed.
