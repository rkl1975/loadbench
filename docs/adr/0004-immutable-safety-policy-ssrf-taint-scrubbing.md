# ADR-0004: Enforce Immutable Operator Safety Policy, Canonical SSRF Pinning, and Ephemeral Secret Taint Scrubbing

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #9 (F3), #12 (S3.3), #14 (S4.1)
- **Affected Subsystems:** `loadbench-core` (safety policy, SSRF/CIDR validator, secret taint scrubber), `loadbench-cli`, `loadbench-report`, `loadbench-cluster`

> **v0.3.0 Implementation Note:** In the `v0.3.0` CLI, `--allow-loopback` and `--allow-private-cidrs` are boolean flags, while `allow_loopback_ports`, `allow_metadata`, and `allow_proxy_env` are configured via `--policy` YAML (`CidrPermissions` in `crates/loadbench-core/src/safety/policy.rs`).

---

## 1. Context and Problem Statement

Load testing tools can be weaponized—intentionally or via AI-generated YAML specs—to launch DDoS attacks, pivot into internal corporate networks or cloud metadata services (`169.254.169.254`, IPv4-mapped IPv6 `::ffff:169.254.169.254`), or leak credentials (`Authorization`, JWTs, API keys, feeder passwords) into CI logs, JUnit XML, and HTML reports.

Spec-level `safety:` blocks alone are insufficient because an untrusted spec author (or LLM) could raise `max_rps`, add `169.254.0.0/16` to `allow_hosts`, or use HTTP 302 redirects to bypass initial host checks. Furthermore, storing every extracted per-iteration JWT in a global redaction set would cause unbounded memory growth over millions of iterations.

## 2. Decision Drivers

- **Driver 1 (FinOps / Blast-Radius Cap):** Enforce a non-bypassable global `max_rps` ceiling via non-blocking `governor::check()` (shedding excess as `policy_throttled_total`) and `--dry-run`/`--smoke` pre-flight modes to prevent accidental target/cloud cost spikes.
- **Driver 2 (Security / SSRF & Secret Hygiene):** Guarantee `effective_policy = operator_policy ∩ spec`, canonicalize all resolved IPs (`IpAddr::to_canonical()`) before CIDR checks, re-validate every 3xx redirect hop, and scrub secrets before any serialization.
- **Driver 3 (Reliability / Memory Bounds):** Keep secret taint redaction O(1) per iteration via bounded global taint + per-iteration ephemeral taint sets.

## 3. Considered Options

1. **Option 1 (Chosen):** Immutable `--policy` / CLI precedence (`operator_policy ∩ spec`), canonical IPv4/IPv6 CIDR deny-list + per-hop redirect IP pinning, and split global + per-iteration ephemeral taint scrubber.
2. **Option 2:** Spec-only `safety:` configuration with string-based URL/hostname filtering and a global `HashSet<String>` for all extracted secrets.
3. **Option 3:** Static header-name redaction only (`Authorization`, `Cookie`) without value-based taint tracking.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Immutable operator policy intersection + canonical SSRF pinning + split global/ephemeral taint scrubbing**, because it prevents spec-level privilege escalation, closes IPv4-mapped IPv6 and redirect-based SSRF bypasses, and prevents secret leaks without unbounded memory growth.

### Consequences

- **Positive:**
  - CLI flags and read-only `--policy` file always win (`operator_policy ∩ spec`).
  - `IpAddr::to_canonical()` normalizes `::ffff:127.0.0.1` and `::ffff:169.254.169.254` before checking the default-deny CIDR list (loopback, link-local/metadata, RFC1918, ULA, CGNAT, unspecified, multicast/broadcast).
  - Granular opt-in flags (`--allow-loopback[=ports]`, `--allow-private-cidrs`, `--allow-metadata` never implied by private CIDRs); `HTTP(S)_PROXY` env vars ignored by default unless explicitly CIDR-checked.
  - Global taint set covers `${ENV_VAR}` secrets and `setup`/`auth` values (`>= 6` chars + URL/JSON/base64 variants); per-iteration ephemeral taint set scrubs `extract` secrets (`secret: true` or matching `token|jwt|secret|password|key|cookie`) and feeder `sensitive_columns` values only on that iteration's failure capture.
  - All output and error paths (`stderr`, JSON, NDJSON, JUnit XML, Markdown, HTML reports, and the bounded error ring buffer) pass through a single `Redactor` choke-point before serialization.
- **Negative / Trade-offs:**
  - Legitimate local development against `localhost` requires passing `--allow-loopback` explicitly even if `localhost` is in `allow_hosts`.
  - Value-based taint matching on very short secrets (`< 6` chars) is skipped to avoid corrupting normal text; mitigated by header-key redaction.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Prevents SSRF into cloud metadata/IAM endpoints and ensures CI artifacts (`results.json`, `report.html`, `junit.xml`, `stderr`) never leak credentials.
  - **Monthly Cloud / AI Cost Impact:** Prevents runaway RPS or accidental production/metered-API load via `policy ∩ spec` and `--dry-run`/`--smoke`.

## 5. Pros and Cons of the Options

### Option 1: Immutable Operator Policy + Canonical SSRF + Split Taint Scrubber
- **Good, because** it defends against malicious/hallucinated specs, DNS rebinding, IPv6-mapped SSRF, redirect pivots, and memory leaks simultaneously.
- **Bad, because** operators must explicitly pass opt-in flags for local/private test targets.

### Option 2: Spec-Only Safety + Unbounded Global Secret Set
- **Good, because** it requires zero CLI policy flags.
- **Bad, because** a spec can override its own limits, hostname checks fail against DNS rebinding/redirects, and a global secret set OOMs long soak tests.

### Option 3: Header-Name Redaction Only
- **Good, because** implementation is trivial.
- **Bad, because** secrets echoed in JSON error bodies, query strings, or custom headers leak directly into CI logs and reports.

## 6. Verification & Rollback Plan

- **Verification:** Unit tests for `operator_policy ∩ spec` narrowing, `IpAddr::to_canonical()` across IPv4-mapped IPv6/ULA/CGNAT/metadata CIDRs, 3xx redirect hop rejection, and taint scrubbing across raw/URL-encoded/JSON-escaped/base64 forms; `gitleaks` CI check on repo.
- **Rollback / Migration:** Policy flags and CIDR rules are additive and versioned; `--allow-*` flags provide immediate operator escape hatches without code changes.
