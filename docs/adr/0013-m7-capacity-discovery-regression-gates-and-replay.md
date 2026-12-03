# ADR-0013: Add Automated Capacity Discovery (`find-limit`), Multi-Run Statistical Gates (`compare`), and Pure-Rust Traffic Replay (`v0.7.0`)

- **Status:** `Accepted`
- **Date:** 2026-12-01
- **Deciders:** Engineering Architecture
- **Extends:** `ADR-0002`, `ADR-0003`, `ADR-0004` (`OperatorPolicy`), `ADR-0005` (`McpSandbox`), `ADR-0006` (`Coordinator`), `ADR-0008`, `ADR-0009` (`RunHistoryStore`)
- **Related Issues / PRs:** Milestone `#7` (M7 / `v0.7.0`), Epics `#122`, `#126`, `#130`, PR `#188`
- **Affected Subsystems:** `loadbench-core` (`config/{env,types,lifecycle}.rs`, `engine/{mod,pacer,lifecycle,runner}.rs`, `metrics/mod.rs`, `safety/policy.rs`), `loadbench-report` (`diff.rs`, `json.rs`, `store.rs`, `stats.rs`), `loadbench-cli` (`commands/{mod,run,mcp,cluster,find_limit,compare,replay}.rs`), `loadbench-mcp` (`sandbox.rs`, `tools.rs`), `schemas/loadbench-spec.v1.json`

---

## 1. Context and Problem Statement

`v0.1`–`v0.4` already provide manual `ramping-arrival-rate` phases, single-pair `loadbench diff` (`loadbench-report/src/diff.rs` with `compute_bootstrap_ci`), `RunHistoryStore` (`store.rs`), and static HAR conversion (`importers/har.rs`). However, three high-value workflows remain manual or statistically brittle:
1. **Capacity Discovery:** Finding a service's max sustainable RPS and knee-of-curve requires iterative manual runs and report inspection.
2. **Noisy CI Regression Gates:** Single-pair `diff` runs are vulnerable to noisy-neighbor CI runners; multi-run baseline windowing (`--last-n`, `--baseline-tag`), outlier trimming, and hypothesis tests with multiple-comparison correction are needed.
3. **Timestamp-Paced Traffic Replay:** `importers/har.rs` generates static scenarios rather than replaying recorded inter-arrival timings from HAR 1.2, Nginx/Envoy NDJSON, or OTLP/HTTP trace JSON.

All three capabilities must extend `ScenarioRunner` and `loadbench-report` without duplicating `diff_reports` and without introducing C dependencies such as `libpcap`.

## 2. Decision Drivers

- **Driver 1 (FinOps / Probe Budget Safety):** `find-limit` must never exceed `EffectivePolicy.max_rps` (`OperatorPolicy.max_rps`) and must bound total probe count (`--max-probes`) and duration (`--max-total-duration`, enforced via `OperatorPolicy.max_duration` and exposed on `McpArgs --max-duration` / `OperatorCliOverrides`) to avoid runaway cloud autoscaling charges.
- **Driver 2 (Security / Mutation & Auth Stripping):** `replay` must strip **all** `is_sensitive_header_name` + `x-amz-*`/`x-ms-*` headers (including `Cookie`, `Authorization`, `Set-Cookie`, `x-api-key`, `x-auth-token`, `proxy-authorization`, `x-amz-security-token`, `anthropic-api-key`, `x-goog-api-key`) and all `is_sensitive_query_param` query parameters by default unless `--preserve-auth` is passed, block non-idempotent methods (`POST`/`PUT`/`PATCH`/`DELETE`) unless `--allow-mutations` is explicitly set, rebase HAR/OTLP absolute URLs onto `--target <BASE_URL>` by default (opt-in `--replay-recorded-hosts` + `allow_hosts`), route all URLs through `SsrfPolicy`, reject `kind: "replay"` on `coordinator --spec` in M7 (exit `3`), and enforce `McpSandbox` (`WorkspaceJail` path jailing + `SpecKind::Replay` YAML and `OperatorPolicy` caps + explicit `find_limit` and `replay` tools in `loadbench-mcp/src/tools.rs` / `sandbox.rs`, where the MCP `replay` tool rejects `preserve_auth: true` and `replay_recorded_hosts: true`).
- **Driver 3 (Statistical Rigor & Zero-C-Lib Portability):** Multi-metric gating must control false positives via MAD outlier trimming, Welch's t-test / Mann-Whitney U, and Holm-Bonferroni correction using in-crate pure-Rust math (`loadbench-report/src/stats.rs`, avoiding `statrs`/`nalgebra` bloat), and traffic replay must use streaming `serde_json`/`BufReader` (zero `libpcap`).

## 3. Considered Options

1. **Option 1 (Chosen):** Add `loadbench find-limit` (AIMD + binary-search outer controller in `engine/mod.rs` + `engine/find_limit.rs` scoped to local `ScenarioRunner` in M7—deferring cluster `find-limit` post-M8—respecting `thresholds` and `GeneratorHealth`), extend `loadbench-report` (`diff.rs`/`store.rs`/`stats.rs`) with `loadbench run --repeat N` and `loadbench compare` (MAD + Welch's t-test + Mann-Whitney U + Holm-Bonferroni), and add `loadbench replay` (local-only in M7, `engine/mod.rs` + `config/lifecycle.rs` + `engine/lifecycle.rs` `SpecKind::Replay` arms, streaming HAR/NDJSON/OTLP JSON with `--target <BASE_URL>` rebasing, `--speed`, `--allow-mutations`, default stripping of all `is_sensitive_header_name` + `x-amz-*`/`x-ms-*` headers and `is_sensitive_query_param` params unless `--preserve-auth`, and MCP `replay` tool rejecting `preserve_auth: true` & `replay_recorded_hosts: true` in `tools.rs`/`sandbox.rs`).
2. **Option 2:** Build a separate `loadbench-compare` binary and use `libpcap` (`pcap` crate) for raw packet capture replay.
3. **Option 3:** Keep only single-pair `loadbench diff` and require users to script `find-limit` loops externally.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Integrated `find-limit`, Extended `loadbench-report` Statistical Gates, and Streaming Pure-Rust `replay`**, because it reuses `RunHistoryStore`, `diff_reports`, `ScenarioRunner`, `MaxRpsLimiter`, and `EffectivePolicy` in a single binary with zero C dependencies.

### Consequences

- **Positive:**
  - `find-limit` automatically identifies **Max Sustainable RPS** and **Knee-of-Curve** (max curvature of `(rate, p99)` within a `±15%` convergence band) using `GeneratorHealth` (`dropped_iterations`, `dispatch_lag_p99_ms`, omitting unpopulated `worker_cpu_pct`) and persists `capacity: Option<CapacityReport>` embedded in `RunReport` (with distributed cluster `find-limit` deferred post-M8 `#135` + `#176`).
  - `loadbench compare` eliminates flaky CI gates by returning exit `0` with an `inconclusive` warning when sample size/power is insufficient, and exit `1` (`ThresholdFail`, matching `loadbench diff` and avoiding collision with `AbortOn = 2`) on statistically significant regressions after Holm-Bonferroni adjustment, reading `--tag`/`--runs-dir` runs persisted by `loadbench run`.
  - `loadbench replay` (`SpecKind::Replay` / `kind: "replay"` in `config/types.rs`, `metrics/mod.rs`, and `schemas/loadbench-spec.v1.json`) preserves relative inter-arrival deltas (`t_i - t_0` scaled by `--speed`, e.g. `[0.4×, 0.75×]` pacing tolerance at `--speed 2.0`) safely without `libpcap` or root/raw-socket privileges, rebasing absolute URLs onto `--target <BASE_URL>` by default and rejecting `coordinator --spec` in M7 with exit `3`.
- **Negative / Trade-offs:**
  - Multi-run `--repeat N` and multi-probe `find-limit` runs take longer wall-clock time than single runs (mitigated by `--cooldown`, `--max-probes`, and `--max-total-duration`).
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** `find-limit` clamps all probe rates to `EffectivePolicy.max_rps`. `replay` strips all `is_sensitive_header_name` + `x-amz-*`/`x-ms-*` headers and `is_sensitive_query_param` params by default unless `--preserve-auth` is passed, gates mutating HTTP methods behind `--allow-mutations` (default `false`), routes every replayed URL through `SsrfPolicy` + `safety.allow_hosts`, jails input log paths via `cap-std` in `McpSandbox`, and rejects `preserve_auth: true` & `replay_recorded_hosts: true` in the MCP `replay` tool (`tools.rs`/`sandbox.rs`).
  - **Monthly Cloud / AI Cost Impact:** `$0` software cost; `--max-probes`, `--max-total-duration`, and `GeneratorHealth` (`dropped_iterations > 1%` or `p99 dispatch_lag > 50 ms`) abort probes early to prevent unnecessary cloud autoscaling spend.

## 5. Pros and Cons of the Options

### Option 1: Integrated `find-limit`, `loadbench-report` `compare`, and Streaming `replay`
- **Good, because** it extends `loadbench-report` (`diff.rs` + `store.rs`) directly, uses in-crate pure-Rust statistical primitives in `loadbench-report/src/stats.rs` (~200 LOC, zero `statrs`/`nalgebra` bloat), and enforces `OperatorPolicy` across every probe and replayed request.
- **Bad, because** `find-limit` probe orchestration adds state-machine complexity around `ScenarioRunner`.

### Option 2: Separate Binary + `libpcap` Replay
- **Good, because** `libpcap` handles raw TCP captures.
- **Bad, because** `libpcap` violates `deny.toml` zero-C-lib rules, breaks static `musl` builds, requires elevated privileges, and cannot easily decrypt TLS payloads.

### Option 3: External Scripts + Single-Pair `diff` Only
- **Good, because** no new CLI subcommands are added.
- **Bad, because** external scripts cannot inspect `GeneratorHealth` dispatch lag or query `RunHistoryStore` windows with Holm-Bonferroni error control.

## 6. Verification & Rollback Plan

- **Verification:**
  - Unit tests for Welch's t-test, Mann-Whitney U, MAD outlier filtering, and Holm-Bonferroni adjustment against known R/SciPy reference vectors.
  - E2E tests: `find-limit` against a synthetic `hyper` server with a deterministic `Semaphore(N)` concurrency knee (`±15%` band); `replay` verifying `--target` host rebasing, `coordinator --spec` exit `3` rejection, `--allow-mutations` blocking, default auth stripping (`is_sensitive_header_name` + `x-amz-*`/`x-ms-*` + `is_sensitive_query_param`), MCP `replay` rejection of `preserve_auth: true` & `replay_recorded_hosts: true`, SSRF blocking, and `--speed 2.0` completing within `[0.4x, 0.75x]` of recorded duration; plus milestone `v0.7.0` version/ADR `Accepted`/docs hygiene in the final M7 story.
- **Rollback / Migration:**
  - `find-limit`, `compare`, `--repeat`, and `replay` are additive CLI subcommands/flags; existing `loadbench run` and `loadbench diff` workflows remain 100% backwards-compatible.
