# ADR-0005: Sandbox Built-In MCP Server (`loadbench mcp`) with `cap-std` Path Jails and Strict Capability Controls

- **Status:** `Accepted`
- **Date:** 2026-11-27
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #18 (F5), #21 (S5.2)
- **Affected Subsystems:** `loadbench-mcp`, `loadbench-core`, `loadbench-cli`

---

## 1. Context and Problem Statement

In `v0.2`, `loadbench mcp` exposes load-testing capabilities (`validate_spec`, `run_test`, `get_live_metrics`, `get_results`, `scale_load`, `stop_test`, `diff_baseline`) to AI coding agents over `stdio` and Streamable HTTP (`rmcp` + `axum` + `tower`). Granting an LLM agent direct access to a high-throughput network generator and local filesystem introduces severe blast-radius risks:
1. Arbitrary file read/exfiltration via `feeders.path`, `baseline_path`, multipart uploads, or mTLS key/CA paths (including symlink escapes).
2. Secret exfiltration via `${ENV_VAR}` interpolation or ambient cloud credentials.
3. Prompt injection from untrusted target HTTP response bodies returned in error samples.
4. DNS rebinding / CSRF against a local Streamable HTTP MCP endpoint.

## 2. Decision Drivers

- **Driver 1 (FinOps / Compute & Traffic Guardrails):** Clamp `scale_load` and `run_test` parameters to operator `--policy` (`policy ∩ spec`) so AI agents cannot trigger unbounded traffic or cost spikes.
- **Driver 2 (Security / Sandboxing & Auth):** Enforce `cap-std` symlink-safe workspace jails for all file paths, default-deny environment variables (`--env-allow` empty by default), require bearer/mTLS auth + `Host`/`Origin` validation on Streamable HTTP, and disable `setup`/`teardown`, remote `object_store` URIs, and `rhai` scripting by default in MCP mode.
- **Driver 3 (Reliability / Non-Blocking UX):** Use an async `run_id` registry so long-running tests do not block MCP tool calls, while keeping `stdio` logs strictly on `stderr`.

## 3. Considered Options

1. **Option 1 (Chosen):** Feature-gated `loadbench-mcp` (`rmcp` + `axum` + `tower`) with `cap-std` workspace jail, empty default `--env-allow`, operator `--policy` clamping, HTTP auth + `Host`/`Origin` checks, and untrusted response body framing.
2. **Option 2:** Shell-out wrapper around `loadbench run` CLI using `std::fs::canonicalize` path checks.
3. **Option 3:** Unauthenticated localhost Streamable HTTP MCP server with full environment inheritance.

## 4. Decision Outcome

**Chosen option:** **Option 1 — Sandboxed `loadbench-mcp` with `cap-std` and strict capability controls**, because `cap-std` eliminates TOCTOU symlink escapes at the OS-handle level, `policy ∩ spec` and empty `--env-allow` contain AI blast radius, and `axum`/`tower` middleware protects Streamable HTTP from DNS rebinding.

### Consequences

- **Positive:**
  - All file-reading spec paths (`feeders.path`, `baseline_path`, multipart files, mTLS client certs/keys, CA bundles) are opened via `cap-std` under `--workspace-root`.
  - `--env-allow` defaults to **none** in MCP mode; `setup`/`teardown`, remote `object_store` feeder URIs, ambient cloud credentials, and `rhai` scripting are disabled unless explicitly operator-allowlisted.
  - Streamable HTTP (`--http 127.0.0.1:8080`) enforces bearer/mTLS auth and validates `Host` and `Origin` headers.
  - Captured target response bodies are explicitly framed as untrusted external data to mitigate indirect prompt injection.
- **Negative / Trade-offs:**
  - Operators must pass `--workspace-root`, `--policy`, and `--env-allow` when running `loadbench mcp` for specs that need files or secrets.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** Eliminates arbitrary host file read, env-var secret exfiltration, and unauthenticated local HTTP CSRF/DNS-rebinding attacks.
  - **Monthly Cloud / AI Cost Impact:** Prevents AI-agent-driven load amplification and unnecessary LLM token waste via structured async `run_id` polling (`get_live_metrics`) and `policy ∩ spec` caps.

## 5. Pros and Cons of the Options

### Option 1: `rmcp` + `cap-std` + Operator Policy Clamping
- **Good, because** capability-based directory handles (`cap-std`) and in-process `run_id` state management are race-free and enforceable uniformly.
- **Bad, because** `cap-std` requires passing `Dir` handles through feeder and TLS loader abstractions.

### Option 2: CLI Subprocess Wrapper + `std::fs::canonicalize`
- **Good, because** it reuses the CLI directly.
- **Bad, because** `canonicalize` followed by `File::open` is vulnerable to TOCTOU symlink races, and subprocess management complicates live `scale_load` and `get_live_metrics`.

### Option 3: Unauthenticated Localhost MCP + Inherited Env
- **Good, because** zero setup flags are needed.
- **Bad, because** any browser tab or prompt-injected payload can hijack the local MCP server or exfiltrate host environment secrets.

## 6. Verification & Rollback Plan

- **Verification:** Integration tests attempting symlink escape outside `--workspace-root` (must fail), unauthorized `Host`/`Origin` or missing bearer token on Streamable HTTP (must return `401`/`403`), `scale_load` above `--policy` (must clamp/reject), and `--env-allow` isolation.
- **Rollback / Migration:** `loadbench-mcp` is gated behind the `v0.2` `mcp` Cargo feature and disabled in `v0.1` builds; operators can disable MCP entirely at compile time or runtime.
