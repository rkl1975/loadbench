# ADR-0009: Adopt Pure-Rust HTTP/3 (`quinn` + `h3`), File-Backed `RunHistoryStore`, and SSRF-Pinned `loadbench schedule` in `v0.3`

- **Status:** `Accepted`
- **Date:** 2026-11-28
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** `#69–#79` (M3 / `v0.3.0`)
- **Affected Subsystems:** `loadbench-core` (`protocols/h3.rs`, `schedule/mod.rs`, `http3` feature), `loadbench-report` (`store.rs`), `loadbench-cli` (`schedule`, `ui`, `http3` feature)

---

## 1. Context and Problem Statement

`v0.3.0` (Milestone 3) expands `loadbench` with three capabilities beyond `v0.2`:
1. **HTTP/3 over QUIC** (including RFC 7838 `Alt-Svc` parsing, ALPN `"h3"`, and split handshake/stream timing).
2. **Persistent Run History & Regression Trends** in the embedded Web Dashboard (`loadbench ui`) for tagging, baseline pinning, and trend comparison across runs.
3. **Scheduled Runs & Alerting (`loadbench schedule`)** for cron-driven recurring tests with Slack, PagerDuty, and generic webhook SLO-regression alerts.

Without explicit architectural constraints, these three additions could violate `loadbench`'s core invariants:
- Pulling C/C++ libraries (`quiche`/BoringSSL or `libsqlite3-sys`) would break `deny.toml` bans and static `musl` cross-compilation.
- Bundling HTTP/3 unconditionally into the default binary would inflate slim CLI builds past the binary size budget.
- Dispatching scheduled alerts or QUIC UDP dials through naive clients (`reqwest` or raw `UdpSocket::connect`) would bypass canonical SSRF CIDR pinning, `EffectivePolicy`, and `Redactor` secret scrubbing.

## 2. Decision Drivers

- **Driver 1 (Supply Chain & Static Builds):** Keep `cargo deny check` green with zero C/C++ external libraries (`rustls` + `ring` only; no BoringSSL, OpenSSL, `reqwest`, or `libsqlite3-sys`) and preserve reproducible static `musl` binaries.
- **Driver 2 (Security / Single SSRF & Redaction Boundary):** Enforce the same `operator_policy ∩ spec` host allowlist, canonical SSRF IP validation, and `Redactor` secret-taint scrubbing on QUIC/UDP dials, persisted `RunHistoryStore` records, and outbound alert webhooks.
- **Driver 3 (Binary Size & Operational Simplicity):** Gate optional HTTP/3 dependencies behind the `http3` Cargo feature to keep the slim default binary compact, and avoid external database or cron daemon dependencies in a single-binary distribution.

## 3. Considered Options

1. **Option 1 (Chosen):**
   - Implement HTTP/3 using pure-Rust `quinn` + `h3` + `h3-quinn` (`rustls-ring` only) behind an optional `http3` feature flag (`crates/loadbench-core/Cargo.toml`, `crates/loadbench-cli/Cargo.toml`, `crates/loadbench-core/src/protocols/h3.rs`), routing UDP sockets through `safety::ssrf` IP validation and `EffectivePolicy`.
   - Store dashboard history in a file-backed `RunHistoryStore` (`crates/loadbench-report/src/store.rs`) using an atomic `history-index.json` plus per-run `RunReport` JSON files scrubbed with `Redactor`.
   - Implement an in-process 5-field cron scheduler and Slack/PagerDuty/generic webhook dispatcher (`crates/loadbench-core/src/schedule/mod.rs`) routed exclusively through `TransportPool` and scrubbed with `Redactor`.
2. **Option 2:**
   - Use `quiche` (BoringSSL) for HTTP/3 unconditionally in default features.
   - Embed SQLite (`rusqlite` / `libsqlite3-sys`) or require Postgres for run history.
   - Shell out to `cron`/`curl` or use `reqwest` for `loadbench schedule` webhook alerts.
3. **Option 3:**
   - Delegate HTTP/3, history persistence, and scheduling entirely to external sidecars/services (`envoy`, Postgres, external CI cron + webhook scripts).

## 4. Decision Outcome

**Chosen option:** **Option 1 — Feature-gated pure-Rust HTTP/3 (`quinn` + `h3`), file-backed `RunHistoryStore`, and SSRF-pinned `loadbench schedule`**, because it satisfies zero-C-lib `musl` portability, enforces one non-bypassable SSRF/redaction boundary, and keeps `loadbench` self-contained in a single binary.

### Consequences

- **Positive:**
  - `quinn` + `h3` + `h3-quinn` (`default-features = false, features = ["runtime-tokio", "rustls-ring"]`) compiles cleanly to static `musl` targets, respects `deny.toml` (`ring` only), and stays out of slim default builds unless `--features http3` / `--all-features` is enabled (validated at `8.99 MB` slim vs. `15.57 MB` full in `./scripts/bench.sh`).
  - QUIC dials enforce `EffectivePolicy` and canonical SSRF validation before binding UDP sockets and record split handshake vs. stream latencies in sharded `hdrhistogram` buckets.
  - `RunHistoryStore` writes atomic `history-index.json` updates and `Redactor`-scrubbed `RunReport` JSON files with zero SQLite/C dependencies or migration machinery.
  - `loadbench schedule` evaluates 5-field cron schedules in-process and sends generic, Slack, or PagerDuty alerts through `TransportPool`, guaranteeing canonical SSRF IP pinning, `operator_policy ∩ spec` compliance, and secret redaction on webhook payloads and error messages.
- **Negative / Trade-offs:**
  - Slim default builds omit HTTP/3 (`http3` feature required); operators needing QUIC must use `--all-features` or `--features http3` (published release binaries include `--all-features`).
  - File-backed `history-index.json` scales well for single-node team dashboards (hundreds to low thousands of runs) rather than multi-writer concurrent SaaS clusters.
  - `loadbench schedule` supports standard 5-field cron expressions (`minute hour dom month dow`) without external timezone databases or distributed leader election.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Prevents SSRF bypasses via QUIC UDP endpoints or malicious webhook alert URLs and guarantees persisted history files never leak credentials (`Redactor`).
  - **Monthly Cloud / AI Cost Impact:** `$0`; eliminates external database/scheduler infrastructure overhead and preserves slim CI build footprints when `http3` is not needed.

## 5. Pros and Cons of the Options

### Option 1: Feature-Gated `quinn`/`h3`, File-Backed `RunHistoryStore`, SSRF-Pinned `schedule`
- **Good, because** every M3 subsystem preserves `deny.toml` (`ring` TLS, zero C libraries), single-binary UX, and a single SSRF/redaction trust boundary.
- **Bad, because** high-concurrency multi-writer dashboards would eventually outgrow a single JSON index file, and `http3` adds compilation weight when enabled.

### Option 2: `quiche` + SQLite (`rusqlite`) + `reqwest`/Shell Webhooks
- **Good, because** it relies on widely used C/FFI libraries.
- **Bad, because** BoringSSL and `libsqlite3-sys` violate `deny.toml` zero-C-lib rules and complicate static `musl` builds, while `reqwest`/`curl` bypass SSRF pinning and `Redactor` guarantees.

### Option 3: External Sidecars and Databases
- **Good, because** persistence and scheduling scale independently.
- **Bad, because** it breaks `loadbench`'s zero-dependency single-binary deployment model for local, CI, and air-gapped environments.

## 6. Verification & Rollback Plan

- **Verification:**
  - `RUST_TEST_THREADS=1 just verify` (`cargo fmt`, `clippy` across default / `--no-default-features` / `--all-features` `-D warnings`, workspace tests including `protocols::h3`, `schedule`, and `loadbench-report::store`, and `cargo deny check`).
  - `./scripts/bench.sh` confirming slim and full binary size budgets remain within limits.
- **Rollback / Migration:**
  - HTTP/3 is isolated behind the `http3` Cargo feature and can be disabled independently without touching HTTP/1.1 or HTTP/2.
  - `RunHistoryStore` reads/writes standard versioned `RunReport` JSON files (`SCHEMA_VERSION`), allowing trivial export or migration to an external store if multi-writer persistence is ever needed in `v0.4+`.
