# ADR-0024: Holistic Responsibility-Driven Module Decomposition, Zero Inline Tests, and Shared Utility Primitives

- **Status:** `Proposed`
- **Date:** 2026-12-25
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0018`, `ADR-0019`, `ADR-0020`
- **Related Issues / PRs:** PR #468; Epics #469, #476 (`M18`), #481, #487, #493, #497 (`M19`), #502 (`M20`); Maintainer issues #507 (post-`M18`), #508 (post-`M20`)
- **Affected Subsystems:** All 8 workspace crates (`loadbench-{scripting,core,importers,report,mcp,cluster,cli,operator}`), root `Cargo.toml` / `Cargo.lock`, `crates/loadbench-{core,cli,cluster,mcp}/Cargo.toml`, `scripts/lint-invariants.py`, `scripts/tests/test_lint_invariants.py`, `AGENTS.md`, `docs/architecture-and-contributing.md`

---

## 1. Context and Problem Statement

`ADR-0018` and `ADR-0020` decomposed production files strictly over `1,000` lines, achieving zero grandfathered entries in `RATCHETED_PROD_RS_LIMITS`. However, a full workspace audit across all 245 production `.rs` files (`95,963` prod lines) revealed three remaining structural issues:

1. **86 production files still contain inline tests (`11,587` test lines):** `loadbench-core` (33), `loadbench-cli` (20), `loadbench-report` (9), `loadbench-importers` (9), `loadbench-operator` (9), `loadbench-cluster` (5), `loadbench-mcp` (1), and `loadbench-scripting` (0). Inline tests blur production reads and inflate files near the `1,000`-line cap. Six parent files (`config/mod.rs`, `engine/pacer.rs`, `engine/runner/mod.rs`, `transport/pool.rs`, `importers/replay.rs`, `mcp/tools.rs`) also retain `#[cfg(test)] use` imports.
2. **Sub-1,000-line multi-responsibility modules and fat indexes:** Dozens of files under `1,000` lines combine unrelated domains (for example `config/types/telemetry.rs` mixes replay, telemetry, hooks, and timeouts; `safety/jwt.rs` mixes PEM decoding, signing, OAuth, GCP, JWS, and JWK; `loadbench-cluster/src/lib.rs` holds 692 prod lines; `runner/hooks.rs` and `runner/telemetry.rs` embed dual inline `mod imp` active/stub blocks). Seven unit-test files also exceed `1,000` lines (`1,007` to `2,481` lines).
3. **Cross-crate duplicated primitives despite crates already in `Cargo.lock`:** Civil-date/RFC 3339/RFC 1123 math is hand-rolled 6 times (`schedule`, `sigv4`, `azure`, `replay/parsers`, `operator/status`, `report/json`), `constant_time_eq` is duplicated 4 times (`cli`, `cluster` x2, `mcp`), UTF-8 truncation 7 times, `sha256_hex` 5 times, `marked_to_json` / `yaml_to_json` 3 times, `escape_json_pointer` 2 times, loopback checks 3 times, `splitmix64` 2 times, and importer naming helpers (`deduplicate_name`, `sanitize_identifier`, `sanitize_env_name`) are copy-pasted across `openapi.rs` and `postman.rs`. Meanwhile `time` (`0.3.55`), `httpdate` (`1.0.3`), `percent-encoding` (`2.3.2`), `subtle` (`2.6.1`), and `rustls-pki-types` (`1.16.0`) are already compiled into slim builds via `Cargo.lock`, and `str::floor_char_boundary` is stable on `rustc 1.101.0`.

## 2. Decision Drivers

- **Driver 1 (Zero Inline Tests & Clean Separation):** Every production `.rs` file under `crates/*/src/` contains zero inline test modules or bare `#[test]` functions, using sibling `*_tests.rs` or `foo/tests.rs` / `foo/<submod>_tests.rs` files to preserve child-module privacy.
- **Driver 2 (Zero-Bloat Shared Primitives):** Centralize duplicated utilities in `loadbench_core::util` (`datetime`, `crypto`, `text`, `yaml`, `net`, `prng`) and `loadbench_importers::common`, adopting only zero-new-crate dependencies already in `Cargo.lock` (`time`, `httpdate`, `percent-encoding`, `subtle`, `rustls-pki-types`) plus stdlib `str::floor_char_boundary`. Keep `ADR-0019` layers unchanged (no new `loadbench-common` crate).
- **Driver 3 (Responsibility-Driven Decomposition & Thin Indexes):** Split files by responsibility (Types/Schema/Errors, Parsing/Codec/Templates, Validation/Policy/Authz/Scrubbing, Runtime/I/O/State Machines, Feature-Active vs Stub) regardless of line count, and cap `lib.rs`, `mod.rs`, and parent `foo.rs` indexes at `<= 150` lines.
- **Driver 4 (Compatibility, Security & Protected Paths):** Preserve 100% compatibility for `v1` public contracts, `pub use` re-exports, redacting `Debug` impls, `.gitleaks.toml` allowlist (`jwt_tests.rs`), `.config/nextest.toml` module filters, `pub(super)` internal visibility, and `.factory.toml` protected-path isolation (ratchet updates land only in maintainer PRs).

## 3. Considered Options

1. **Option 1 (Chosen):** Three sequential milestones (`M18` inline-test extraction + `loadbench_core::util` & zero-bloat crate reuse -> Maintainer issue #507; `M19` holistic prod decomposition across all 8 crates; `M20` split 7 `>1,000L` unit-test files -> Maintainer issue #508).
2. **Option 2:** Introduce a new L0 crate `crates/loadbench-common` and shift `ADR-0019` layer assignments for all 8 existing crates.
3. **Option 3:** Keep hand-rolled pure-Rust helpers inside `loadbench_core::util` without promoting `time` / `httpdate` to direct workspace dependencies.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Three-Milestone Holistic Decomposition with `loadbench_core::util` and Existing `Cargo.lock` Crates**, because it eliminates all 86 inline-test files and duplicated primitives first (`M18`), locks in the zero-inline-tests ratchet before refactoring (#507), cleanly decomposes all 8 crates by responsibility without `ADR-0019` layer churn (`M19`), aligns the 7 giant unit-test files (`M20`), and enables thin-index `<= 150L` and `600L` prod-file guardrails (#508).

### Consequences

- **Positive:**
  - Removes `11,587` inline test lines from 86 production files and makes every `lib.rs`, `mod.rs`, and parent `foo.rs` a thin `<= 150L` index.
  - Eliminates duplicated date/time, crypto, truncation, YAML, loopback, PRNG, percent-encoding, and importer naming logic using crates already present in `Cargo.lock` (plus `str::floor_char_boundary`), reducing redundant `subtle` direct dependencies from `cli`, `cluster`, and `mcp`.
  - Preserves `ADR-0019` acyclic layer graph (`loadbench-scripting` remains pure L0 with its own 6-line `sha256_hex`) and leaves `loadbench-report/src/stats.rs`, `schedule/CronExpr`, and `safety/jwt.rs` (`ring`) hand-rolled to avoid `statrs`/`cron`/`jsonwebtoken` bloat or policy violations.
- **Negative / Trade-offs:**
  - More small files across `crates/*/src/`; mitigated by thin indexes, explicit `pub use` re-exports, and updated `AGENTS.md` module map.
  - Two short maintainer governance PRs (#507 post-`M18`, #508 post-`M20`) are required because `.factory.toml` protects `scripts/lint-invariants.py`, `docs/adr/**`, and `AGENTS.md`.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** No security boundary weakening; centralizing `constant_time_eq` via `subtle::ConstantTimeEq` and PEM parsing via `rustls_pki_types::pem::PemObject` reduces bespoke crypto-adjacent code while preserving `Zeroizing<Vec<u8>>`, SEC1/encrypted-key rejections, `Redactor` scrub-before-truncate semantics, and `.gitleaks.toml` path allowlists.
  - **Monthly Cloud / AI Cost Impact:** `$0` cloud cost; smaller focused files reduce review and agent token consumption.

## 5. Pros and Cons of the Options

### Option 1: Three Milestones + `loadbench_core::util` + Existing `Cargo.lock` Crates
- **Good, because** zero new crates, zero `ADR-0019` layer churn, locks in zero-inline-tests early, and keeps every story small and file-disjoint.
- **Bad, because** `loadbench-scripting` retains its single 6-line `sha256_hex` helper rather than sharing `crypto`.

### Option 2: New L0 `loadbench-common` Crate
- **Good, because** even `loadbench-scripting` shares `sha256_hex`.
- **Bad, because** requires shifting every `ADR-0019` layer assignment, updating `workspace_layers.rs`, and editing every crate manifest for one 6-line helper.

### Option 3: Pure-Rust Hand-Rolled `util` Without `time`/`httpdate`
- **Good, because** zero `Cargo.toml` edits.
- **Bad, because** keeps custom civil-date, RFC 3339, and RFC 1123 parsers/formatters even though `time` and `httpdate` are already compiled into slim builds.

## 6. Verification & Rollback Plan

- **Verification:** Each story passes `just test-fast`, targeted `just test-crate <crate>` / slim `--no-default-features` check, `python3 scripts/lint-invariants.py`, and `RUSTDOCFLAGS="-D rustdoc::broken-intra-doc-links" cargo doc --no-deps -p <crate> --all-features`. Stories changing Cargo manifests (`S18.7`, `S18.10`) and every milestone PR run `KEEP_CACHE=1 just verify` and `./scripts/bench.sh --keep-cache` (enforcing 15 MiB slim / 35 MiB full budgets). #507 and #508 add `scripts/tests/test_lint_invariants.py` coverage.
- **Rollback / Migration:** All changes preserve `v1` public contracts and `pub use` paths; any individual story or milestone PR can be reverted cleanly with `git revert`.
