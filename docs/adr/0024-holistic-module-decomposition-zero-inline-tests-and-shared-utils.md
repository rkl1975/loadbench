# ADR-0024: Holistic Responsibility-Driven Module Decomposition, Zero Inline Tests, and Shared Utility Primitives

- **Status:** `Accepted`
- **Date:** 2026-12-25
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0018`, `ADR-0019`, `ADR-0020`
- **Related Issues / PRs:** PR #468; Epics #469, #476 (`M18`), #509, #481, #487, #493, #497 (`M19`), #502 (`M20`); Maintainer issues #507 (post-`M18`), #508 (post-`M20`); subsumes #381
- **Affected Subsystems:** All 8 workspace crates (`loadbench-{scripting,core,importers,report,mcp,cluster,cli,operator}`), root `Cargo.toml` / `Cargo.lock`, `fuzz/Cargo.lock`, `crates/loadbench-{core,importers,cli,cluster,mcp}/Cargo.toml`, `scripts/lint-invariants.py`, `scripts/tests/test_lint_invariants.py`, `AGENTS.md`, `docs/architecture-and-contributing.md`

---

## 1. Context and Problem Statement

`ADR-0018` and `ADR-0020` decomposed production files strictly over `1,000` lines, achieving zero grandfathered entries in `RATCHETED_PROD_RS_LIMITS`. However, a full workspace audit across all 245 production `.rs` files (`95,963` prod lines) revealed three remaining structural issues:

1. **86 production files still contain inline tests (`11,587` test lines):** `loadbench-core` (33), `loadbench-cli` (20), `loadbench-report` (9), `loadbench-importers` (9), `loadbench-operator` (9), `loadbench-cluster` (5), `loadbench-mcp` (1), and `loadbench-scripting` (0). Inline tests blur production reads and inflate files near the `1,000`-line cap. Eight parent files (`config/mod.rs`, `engine/pacer.rs`, `engine/runner/mod.rs`, `feeders/object_store.rs`, `telemetry/prometheus.rs`, `transport/pool.rs`, `importers/replay.rs`, `mcp/tools.rs`) also retain `#[cfg(test)] use` imports.
2. **Sub-1,000-line multi-responsibility modules, fat indexes, and pre-existing lint-invariant debt:** Dozens of files under `1,000` lines combine unrelated domains (for example `config/types/telemetry.rs` mixes replay, telemetry, hooks, and timeouts; `safety/jwt.rs` mixes PEM decoding, signing, OAuth, GCP, JWS, and JWK; `loadbench-cluster/src/lib.rs` holds 590 prod lines (864 total minus 274 inline test lines); `runner/hooks.rs` and `runner/telemetry.rs` embed dual inline `mod imp` active/stub blocks). Moving existing code verbatim triggers 76 pre-existing `check_added_rust_invariants` findings (69 zero-prod-caller `pub` symbols + 7 `#[allow(dead_code/unused*)]` suppressions, overlapping #381). Seven unit-test files also exceed `1,000` lines (`1,007` to `2,481` lines).
3. **Cross-crate duplicated primitives despite crates already in `Cargo.lock`:** Civil-date/RFC 3339/RFC 1123 math is hand-rolled 5 times (`schedule`, `sigv4`, `azure`, `replay/parsers`, `report/json`; `operator/status.rs` is already a 1-line `k8s_openapi::jiff::Timestamp` wrapper), `constant_time_eq` / fixed-array `ct_eq` appears 4 times (`cli/ui/auth.rs`, `cluster/lib.rs`, `cluster/authz.rs`, `mcp/http_auth.rs`), UTF-8 truncation helpers appear across 6 byte-based sites (`cluster/merge.rs` stays char-based to match `observe.rs` and `snapshot.rs`), `sha256_hex` 5 times, `marked_to_json` / `yaml_to_json` 3 times, `escape_json_pointer` 2 times, loopback checks 3 times, `splitmix64` 2 times, and importer naming helpers (`deduplicate_name`, `sanitize_identifier`, `sanitize_env_name`) are copy-pasted across `openapi.rs` and `postman.rs`. Meanwhile `time` (`0.3.55`), `percent-encoding` (`2.3.2`), and `subtle` (`2.6.1`) are already compiled into slim builds, `httpdate` (`1.0.3`) is already in `Cargo.lock` / `fuzz/Cargo.lock` via `hyper/server` (non-slim builds, zero new packages), and `str::floor_char_boundary` is stable on `rustc 1.101.0`. (`rustls-pki-types 1.16.0` is direct in `cli`/`cluster` and `[dev-dependencies]`-only in `loadbench-core`, whose production code uses `rustls::pki_types`.)

## 2. Decision Drivers

- **Driver 1 (Zero Inline Tests & Clean Separation):** Every production `.rs` file under `crates/*/src/` contains zero inline test modules or bare `#[test]` / `#[tokio::test(...)]` functions, using sibling `*_tests.rs` or `foo/tests.rs` / `foo/tests/*.rs` files to preserve child-module privacy and match `lint-invariants.py` / `check-hygiene.py` `/tests/` exclusions.
- **Driver 2 (Zero-Bloat Shared Primitives With Exact Semantic Parity):** Centralize duplicated utilities in `loadbench_core::util` (`datetime`, `crypto`, `text`, `yaml`, `net`, `prng`) and `loadbench_importers::common`, adopting only zero-new-crate dependencies already in `Cargo.lock` (`time`, `httpdate`, `percent-encoding`, `subtle`) plus stdlib `str::floor_char_boundary`. Parameterize differing caller contracts explicitly rather than silently relaxing security or parsing behavior. Keep `ADR-0019` layers unchanged (no new `loadbench-common` crate).
- **Driver 3 (Responsibility-Driven Decomposition & Thin Indexes):** Clear pre-existing dead-code / zero-caller debt first (`F0` #509), split files by responsibility regardless of line count, and cap `lib.rs`, `mod.rs`, and parent `foo.rs` files owning non-`#[cfg(test)]` submodules at `<= 150` lines (excluding `main.rs` and leaf `*_tests.rs` wiring).
- **Driver 4 (Compatibility, Security & Protected Paths):** Preserve 100% compatibility for `v1` public contracts, `pub use` aliases (preserving existing `#[cfg(feature = "...")]` gates for `feeders::object_store_auth` and `protocols::llm_*`, plus `exit_codes::sigint`), redacting `Debug` impls, scrub-before-truncate ordering (fixing 5 truncate-before-scrub sites in `dispatch/{ws,grpc,sse_llm}.rs`, `telemetry/prometheus.rs`, and adding `EphemeralTaintGuard::scrub_truncated_str` for upstream 4 KiB WS/SSE error bodies), `safety/jwt.rs::decode_private_key_pem`'s zeroizing PEM decoder, `.gitleaks.toml` allowlist (`jwt_tests.rs`), `.config/nextest.toml` module filters, `pub(super)` internal visibility, and `.factory.toml` protected-path isolation (ratchet updates land only in maintainer PRs #507 and #508).

## 3. Considered Options

1. **Option 1 (Chosen):** Three sequential milestones (`M18` inline-test extraction + `loadbench_core::util` & zero-bloat crate reuse -> Maintainer issue #507; `M19` `F0` #509 hygiene cleanup + holistic prod decomposition across all 8 crates; `M20` split 7 `>1,000L` unit-test files under `*/tests/` -> Maintainer issue #508).
2. **Option 2:** Introduce a new L0 crate `crates/loadbench-common` and shift `ADR-0019` layer assignments for all 8 existing crates.
3. **Option 3:** Keep hand-rolled pure-Rust helpers inside `loadbench_core::util` without promoting `time` / `httpdate` to direct workspace dependencies, and migrate `safety/jwt.rs` to `rustls::pki_types::pem::PemObject`.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Three-Milestone Holistic Decomposition with `loadbench_core::util`, Explicit Contract Parity, and Existing `Cargo.lock` Crates**, because it eliminates all 86 inline-test files and duplicated primitives first (`M18`), locks in the zero-inline-tests ratchet before refactoring (#507), removes pre-existing `lint-invariants.py` blockers (`F0` #509) before cleanly decomposing all 8 crates without `ADR-0019` layer churn (`M19`), aligns the 7 giant unit-test files under `*/tests/` (`M20`), and enables thin-index `<= 150L` and `600L` prod-file guardrails (#508).

### Consequences

- **Positive:**
  - Removes `11,587` inline test lines from 86 production files (plus 8 parent `#[cfg(test)] use` cleanups) and makes every `lib.rs`, `mod.rs`, and parent `foo.rs` owning non-`#[cfg(test)]` submodules a thin `<= 150L` index.
  - Eliminates duplicated date/time, crypto, truncation, YAML, loopback, PRNG, percent-encoding, and importer naming logic using crates already present in `Cargo.lock` / `fuzz/Cargo.lock` (plus `str::floor_char_boundary`), dropping redundant `saphyr` from `loadbench-importers` and redundant `subtle` from `cli`, `cluster`, and `mcp`.
  - Upgrades `cli/ui/auth.rs` and `mcp/http_auth.rs` to SHA-256 length-hiding `constant_time_eq`, fixes 5 truncate-before-scrub sites plus `telemetry/prometheus.rs:405-407`, adds `EphemeralTaintGuard::scrub_truncated_str` for upstream 4 KiB WS/SSE error bodies, keeps `importers/openapi.rs` fail-closed on duplicate keys with an explicit node/size cap via `util::yaml`, preserves `safety/jwt.rs`'s zeroizing PEM decoder, and keeps `operator/status.rs`'s 1-line `jiff::Timestamp` call and `cluster/merge.rs`'s char-based truncation intact.
  - Preserves `ADR-0019` acyclic layer graph (`loadbench-scripting` remains pure L0 with its own 6-line `sha256_hex`) and leaves `loadbench-report/src/stats.rs`, `schedule/CronExpr`, and `safety/jwt.rs` (`ring`) hand-rolled to avoid `statrs`/`cron`/`jsonwebtoken` bloat or policy violations.
- **Negative / Trade-offs:**
  - More small files across `crates/*/src/`; mitigated by thin indexes, explicit `pub use` re-exports, and updated `AGENTS.md` module map.
  - Two short maintainer governance PRs (#507 post-`M18` as a manual pre-`M19` gate, #508 post-`M20`) are required because `.factory.toml` protects `scripts/lint-invariants.py`, `docs/adr/**`, and `AGENTS.md`.
  - Release tags `v1.0.9`/`v1.0.10`/`v1.0.11` remain deferred until `Proposed` `ADR-0022` and `ADR-0023` are resolved/accepted per `AGENTS.md` (`ADR-0024` accepted in `#508`). Open security issues #396, #397, and #403 should be serialized outside `M19` to avoid merge conflicts.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Strengthens security: SHA-256 pre-hashing removes length-oracle timing leaks in `cli`/`mcp` while avoiding double-hashing `cluster/authz.rs:295`'s `[u8; 32]` token hashes; fail-closed `YamlJsonOptions` preserves duplicate-key rejection and explicit node/size caps across `config/loader.rs`, `safety/policy.rs`, and `importers/openapi.rs`; parameterized `util::net` (`LoopbackOptions`) prevents relaxing `safety/oidc.rs` HTTPS policy; scrub-before-truncate fixes and `EphemeralTaintGuard::scrub_truncated_str` prevent prefix leaks across truncation and upstream 4 KiB WS/SSE slicing boundaries; retaining `safety/jwt.rs::decode_private_key_pem` avoids `PemObject`'s un-zeroized `b64_buf`, raw-line `IllegalSectionStart` errors, and multi-block `ENCRYPTED PRIVATE KEY` skips.
  - **Monthly Cloud / AI Cost Impact:** `$0` cloud cost; crate-scoped worker verification avoids redundant full-workspace builds inside parallel workers, and smaller focused files reduce review and agent token consumption.

## 5. Pros and Cons of the Options

### Option 1: Three Milestones + `F0` Hygiene + `loadbench_core::util` + Existing `Cargo.lock` Crates
- **Good, because** zero new crates, zero `ADR-0019` layer churn, exact contract/security parity across all callers, locks in zero-inline-tests early, and keeps every story `M`-sized and file-disjoint.
- **Bad, because** `loadbench-scripting` retains its single 6-line `sha256_hex` helper and `safety/jwt.rs` retains its 47-line zeroizing PEM decoder.

### Option 2: New L0 `loadbench-common` Crate
- **Good, because** even `loadbench-scripting` shares `sha256_hex`.
- **Bad, because** requires shifting every `ADR-0019` layer assignment, updating `workspace_layers.rs`, and editing every crate manifest for one 6-line helper.

### Option 3: Hand-Rolled `util` + `PemObject` in `safety/jwt.rs`
- **Good, because** zero `Cargo.toml` edits for `time`/`httpdate`.
- **Bad, because** keeps 5 custom calendar implementations and introduces `PemObject` un-zeroized buffers, raw-line error leaks, and multi-block `ENCRYPTED PRIVATE KEY` skips in `safety/jwt.rs`.

## 6. Verification & Rollback Plan

- **Verification:** Each story runs `just test-fast`, crate-scoped `cargo clippy/nextest` checks (avoiding redundant full-workspace `just verify-feature` inside parallel workers), `python3 scripts/lint-invariants.py`, and `cargo doc --no-deps -p <crate>` (with `--all-features` on feature-bearing crates). Stories changing manifests (`#477`, `#479`, `#480`) regenerate both `Cargo.lock` and `fuzz/Cargo.lock` before `cargo check --manifest-path fuzz/Cargo.toml --locked`; `./scripts/bench.sh --keep-cache` runs once in Wave 4 `#480` after final `M18` manifest changes (15 MiB slim / 35 MiB full budgets), and `KEEP_CACHE=1 just verify` runs as `.factory.toml`'s serial integration gate. #507 and #508 add `scripts/tests/test_lint_invariants.py` coverage.
- **Rollback / Migration:** All changes preserve `v1` public contracts and `pub use` paths; any individual story or milestone PR can be reverted cleanly with `git revert`.
