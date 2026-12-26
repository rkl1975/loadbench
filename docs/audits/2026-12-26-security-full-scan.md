# Security Findings Report: Full Repository Triage (`rkl1975/loadbench`)

- **Repository:** `rkl1975/loadbench`
- **Base Branch / Commit SHA:** `main` @ `0cbd012`
- **Date:** `2026-12-26`
- **Source:** Full-repository hybrid security scan + 4-domain independent live-code triage verification
- **Overall Risk:** `High` (remediated to `Low` upon merge of the remediation PR)
- **Containment Status:** `Not Required`
- **Tracking Tickets:** `#534` through `#561`
- **Document Classification:** `Sanitized (Safe for Repo/PR)`

---

## 1. Executive Summary

A full-repository hybrid security scan and four-domain independent live-code verification were completed on `main` @ `0cbd012`. Zero dependency CVEs, zero advisory waivers, and zero real leaked secrets were found. Triage confirmed **28 actionable findings** (`Critical: 0`, `High: 2`, `Medium: 7`, `Low: 19`), **7 informational / defense-in-depth items** (`INFO-001` through `INFO-007`), **0 already-fixed items** (one raw scan sub-claim was already mitigated at `.github/workflows/release.yml`), and **6 dismissed false positives** (`DISM-001` through `DISM-006`).

All 28 confirmed findings are tracked as flat GitHub issues (`security` + `severity:*`). This remediation PR resolves **10 findings** (`SEC-001` through `SEC-009` plus coupled `SEC-012`) covering every High and Medium finding plus the shared operator warm-pool deletion TOCTOU race. The remaining 18 Low findings (`SEC-010`, `SEC-011`, `SEC-013` through `SEC-028`) and 7 informational deferrals remain open and tracked for follow-up.

---

## 2. Immediate Containment Actions

None required. Zero real credentials, active keys, or unauthenticated public admin endpoints were detected.

---

## 3. Remediated Findings (Fixed in PR)

### SEC-001 (`#534`, High): Operator policy bypass via pre-existing policy ConfigMap and Service `409` adoption
- **Location:** [reconcile.rs](../../crates/loadbench-operator/src/reconcile_loadtest/reconcile.rs), [manifests.rs](../../crates/loadbench-operator/src/reconcile_loadtest/manifests.rs)
- **Fix:** After HTTP `409` on the per-run policy ConfigMap, fetch and fail closed (`PolicyConfigMapConflict`) unless controller `ownerReferences` matches the owning `LoadTest`, `immutable == Some(true)`, and `data["policy.yaml"]` matches the expected effective policy (ConfigMaps are never deleted). After `409` on the coordinator Service, verify ownership, headless `clusterIP: None`, and selector match (requeueing on terminating/handoff `LoadTest` owners, else failing closed with `CoordinatorServiceConflict`). Generated policy ConfigMaps now carry `app.kubernetes.io/managed-by: loadbench-operator`.
- **Regression Check:** Integration tests in [security_regression_tests.rs](../../crates/loadbench-operator/tests/integration/security_regression_tests.rs).

### SEC-002 (`#535`, High): Cross-CR resource collision and lifecycle hijack between `LoadTest` and `LoadTestCluster`
- **Location:** [naming.rs](../../crates/loadbench-operator/src/naming.rs), [secrets.rs](../../crates/loadbench-operator/src/secrets.rs), [cleanup.rs](../../crates/loadbench-operator/src/reconcile_loadtest/cleanup.rs), [reconcile.rs](../../crates/loadbench-operator/src/reconcile_loadtest/reconcile.rs), [warm_pool/reconcile.rs](../../crates/loadbench-operator/src/warm_pool/reconcile.rs)
- **Fix:** Switched child naming to mutually prefix-free leading prefixes (`lt-<name>-*` vs `ltc-<name>-*`) bounded to `<= 63` characters using a SHA-256 suffix when truncating. Added exact controller `ownerReferences` and non-terminating checks in `ensure_mtls_secret` on both `get_opt` hit and `409` re-fetch. Replaced blind deletion in `cleanup.rs` with UID-preconditioned `delete_if_owned`.
- **Regression Check:** Unit tests in [naming_tests.rs](../../crates/loadbench-operator/src/naming_tests.rs) and [secrets_tests.rs](../../crates/loadbench-operator/src/secrets_tests.rs), plus integration tests in [security_regression_tests.rs](../../crates/loadbench-operator/tests/integration/security_regression_tests.rs).

### SEC-003 (`#536`, Medium): `LoadTest.spec.assetRefs` excluded operator-managed Secrets and policy ConfigMaps
- **Location:** [assets.rs](../../crates/loadbench-operator/src/assets.rs), [manifests.rs](../../crates/loadbench-operator/src/reconcile_loadtest/manifests.rs), [reconcile.rs](../../crates/loadbench-operator/src/reconcile_loadtest/reconcile.rs)
- **Fix:** Passed `ctx.config.policy_configmap` into `verify_asset_refs_exist` and rejected any ConfigMap or Secret labeled `app.kubernetes.io/managed-by=loadbench-operator`, `loadbench.dev/loadtest`, or `loadbench.dev/cluster`, any object with `loadbench.dev/` `ownerReferences`, and ConfigMaps matching `operator_policy_cm`. User Secrets named `*-mtls` without operator metadata remain allowed.
- **Regression Check:** Unit tests in [assets_tests.rs](../../crates/loadbench-operator/src/assets_tests.rs) and reconcile test in [security_regression_tests.rs](../../crates/loadbench-operator/tests/integration/security_regression_tests.rs).

### SEC-004 (`#537`, Medium): `loadbench mcp --http` rejects cleartext non-loopback binds without explicit opt-in
- **Location:** [mcp.rs](../../crates/loadbench-cli/src/commands/mcp.rs), [server.rs](../../crates/loadbench-mcp/src/server.rs), [mtls.rs](../../crates/loadbench-mcp/src/http_auth/mtls.rs)
- **Fix:** Added `--allow-insecure-http` (default `false`) and `HttpServerConfig::validate_transport()`, rejecting non-loopback canonicalized IP plain-HTTP binds with exit code `3` / `HttpAuthError::InsecureNonLoopbackBind` unless mTLS or `--allow-insecure-http` is configured.
- **Regression Check:** Unit tests in [mcp_tests.rs](../../crates/loadbench-cli/src/commands/mcp_tests.rs) and [server_tests.rs](../../crates/loadbench-mcp/src/server_tests.rs).

### SEC-005 (`#538`, Medium): Local-use NAT64 (`64:ff9b:1::/48`) subnet and RFC 6052 embedding bypass
- **Location:** [ip_match.rs](../../crates/loadbench-core/src/safety/ssrf/ip_match.rs)
- **Fix:** Removed the narrow `segs[3..6] == [0, 0, 0] && segs[6] != 0` carve-out for `64:ff9b:1::/48`, unconditionally checking the `/96` embedded IPv4 and also checking RFC 6052 `/48`, `/56`, and `/64` embeddings when the `u` octet is `0` and the leading octet is non-zero.
- **Regression Check:** Unit tests in [ssrf_tests.rs](../../crates/loadbench-core/src/safety/ssrf_tests.rs).

### SEC-006 (`#539`, Medium): LLM loopback cost/policy enforcement hardened pre-DNS and post-DNS
- **Location:** [planner.rs](../../crates/loadbench-core/src/safety/cost/planner.rs), [dialer.rs](../../crates/loadbench-core/src/protocols/connector/dialer.rs), [stream.rs](../../crates/loadbench-core/src/protocols/sse/stream.rs), [executor.rs](../../crates/loadbench-core/src/engine/llm_exec/executor.rs)
- **Fix:** Disabled `allow_localhost_subdomains` and `allow_trailing_dot` in `cost::planner::is_loopback_url`, and enforced post-DNS `canonicalize_ip(pinned_addr.ip()).is_loopback()` at dial time before TCP connect whenever `rule.loopback == true` (marking `outcome.policy_refused = true`).
- **Regression Check:** Unit tests in [request_extract.rs](../../crates/loadbench-core/src/safety/cost/tests/request_extract.rs) and static-DNS integration test in [llm_cost_integration.rs](../../crates/loadbench-core/tests/integration/llm_cost_integration.rs).

### SEC-007 (`#540`, Medium): Shared object-store URI validation, pre-DNS check, and MCP validation
- **Location:** [remote_uri.rs](../../crates/loadbench-core/src/feeders/remote_uri.rs), [store.rs](../../crates/loadbench-core/src/feeders/object_store/range_store/store.rs), [store_auth.rs](../../crates/loadbench-core/src/feeders/object_store/auth/store_auth.rs), [validate.rs](../../crates/loadbench-mcp/src/sandbox/spec_validation/validate.rs)
- **Fix:** Extracted always-compiled `resolve_object_uri` and `resolve_object_store_uri` enforcing bucket/account/container allowlists, rejecting `.`/`..` key segments, backslashes, and control characters, and percent-encoding keys/blobs. Added construction-time `validate_url_pre_dns` to the anonymous `HttpRangeStore` branch. Resolved `s3://`, `gs://`, and `az://` feeder URIs in MCP validation (respecting `object_store` config when present) before calling `validate_remote_feeder_url`.
- **Regression Check:** Unit tests in [remote_uri_tests.rs](../../crates/loadbench-core/src/feeders/remote_uri_tests.rs) and [object_store_tests.rs](../../crates/loadbench-core/src/feeders/object_store_tests.rs), plus integration tests in [object_store_jail.rs](../../crates/loadbench-mcp/tests/integration/object_store_jail.rs).

### SEC-008 (`#541`, Medium): Bounded connections and handshake/header timeouts across all four servers
- **Location:** [telemetry/server.rs](../../crates/loadbench-core/src/telemetry/server.rs), [hyper_io.rs](../../crates/loadbench-core/src/transport/pool/client/hyper_io.rs), [mcp/src/server.rs](../../crates/loadbench-mcp/src/server.rs), [oidc.rs](../../crates/loadbench-cli/src/ui/oidc.rs), [ui/server/server.rs](../../crates/loadbench-cli/src/ui/server/server.rs), [grpc/service/server.rs](../../crates/loadbench-cluster/src/grpc/service/server.rs)
- **Fix:** Added `Semaphore` connection caps (`256`), `TokioTimer` + HTTP/1 `header_read_timeout` (`15s`), and TLS handshake timeouts (`10s`) across MCP, `/metrics`, dashboard HTTP/HTTPS, and coordinator gRPC servers. Added transient accept backoff on `/metrics` and tonic `concurrency_limit_per_connection`, HTTP/2 keepalive, and TCP keepalive settings on coordinator gRPC.
- **Regression Check:** Unit tests in [telemetry/tests.rs](../../crates/loadbench-core/src/telemetry/tests.rs), [mcp/src/server_tests.rs](../../crates/loadbench-mcp/src/server_tests.rs), [oidc_tests.rs](../../crates/loadbench-cli/src/ui/oidc_tests.rs), and [grpc/service/server_tests.rs](../../crates/loadbench-cluster/src/grpc/service/server_tests.rs).

### SEC-009 (`#542`, Medium): Composite action `GITHUB_OUTPUT` newline injection and CLI option injection
- **Location:** [action.yml](../../action/action.yml)
- **Fix:** Rejected newline/carriage-return characters in single-line/path inputs, rejected leading `-` in path inputs, required `^[0-9]+$` for `min-samples`, switched to `--flag="${VALUE}"` syntax with trailing `--` before `${RUN_JSON}`, and wrote all `GITHUB_OUTPUT` entries using unique random heredoc delimiters.
- **Regression Check:** Offline harness tests in [test_action_yml.py](../../scripts/tests/test_action_yml.py).

### SEC-012 (`#545`, Low): TOCTOU deletion race for unowned `Pending` `LoadTest` referencing a warm pool
- **Location:** [cleanup.rs](../../crates/loadbench-operator/src/reconcile_loadtest/cleanup.rs)
- **Fix:** Reused UID-preconditioned `delete_if_owned` across both `cleanup` and `release_cluster_if_held`, treating `404`/`409`/`412` as no-op when an object has already been removed or replaced by a new pool owner.
- **Regression Check:** Integration test in [security_regression_tests.rs](../../crates/loadbench-operator/tests/integration/security_regression_tests.rs).

---

## 4. Open Tracked Low Findings (Follow-Up)

- `SEC-010` (`#543`): Composite action remote `install.sh` fallback Cosign verification (re-rated from Medium to Low; standard `uses:` invocations include local `../install.sh`).
- `SEC-011` (`#544`): Terminate dashboard SSE stream (`GET /api/events`) on OIDC token/ticket expiry.
- `SEC-013` (`#546`): Mirror MCP HTTP/2 `:authority` and URI authority validation on dashboard auth.
- `SEC-014` (`#547`): Strip explicit `Host` header on cross-origin HTTP 3xx redirects.
- `SEC-015` (`#548`): Escape opening `<untrusted_response_body` tags and frame MCP error fields.
- `SEC-016` (`#549`): Validate interior `.idx` offsets in `FeederShard::validate_against` and `SidecarIndex::decode`.
- `SEC-017` (`#550`): Replace deprecated `ring::constant_time::verify_slices_are_equal` in `/metrics` and reject duplicate `Authorization` headers.
- `SEC-018` (`#551`): Emit startup warning for plain-HTTP non-loopback `/metrics` with `auth_token`.
- `SEC-019` (`#552`): Trim unused operator RBAC verbs, update `deploy/k8s/README.md` namespace, refine `NetworkPolicy` egress (exclude only `operator`, expand IPv4 metadata `except:`), and harden `deploy/docker-compose.yml`.
- `SEC-020` (`#553`): Add redacting `Debug` impls (`"<redacted>"`) to 13 config/telemetry/CLI structs.
- `SEC-021` (`#554`): Scrub URLs in public `InvalidUri` library errors and document `LOADBENCH_JOIN_TOKEN` on `CoordinatorArgs.token`.
- `SEC-022` (`#555`): Minor taint-registration gaps (OAuth2 Basic, trimmed `credentials_file`, decoded Azure SAS `sig`).
- `SEC-023` (`#556`): Tighten `stage_tag`/`VERSION` regex and place flags before `--` in `gh release download`.
- `SEC-024` (`#557`): Gate `release.yml` `cosign sign-blob` on `inputs.dry_run != true` and drop unused `attestations: write`.
- `SEC-025` (`#558`): CI/supply-chain hardening (`persist-credentials: false`, offline `cargo cyclonedx` + lockfile drift check, `linux/arm64` Trivy scan, `matrix.target` via `env:`).
- `SEC-026` (`#559`): Bound local importer file reads and enforce OpenAPI JSON size cap.
- `SEC-027` (`#560`): Cap remote sidecar line `carry`, bound SSE boundary scan, and harden integer math.
- `SEC-028` (`#561`): Pin `scripts/setup-dev.sh` `cargo-binstall` download with checksum and hardened `curl` flags.

---

## 5. Informational / Defense-in-Depth Deferrals

- `INFO-001`: Reject duplicate `Authorization` headers in MCP `HttpAuthService` (`crates/loadbench-mcp/src/http_auth/layer.rs`).
- `INFO-002`: Fail closed with `Status::internal` on poisoned `session_bindings` mutex (`crates/loadbench-cluster/src/grpc/service/worker_rpcs.rs`, `server.rs`).
- `INFO-003`: Zeroize additional heap secret copies and cluster/operator structs.
- `INFO-004`: Inline secret-pattern scrubber edge cases (`safety/taint/scrubbers.rs`, `loadbench-report/src/html/scrub.rs`).
- `INFO-005`: Add `// SAFETY:` comments to the sole production `unsafe` read adapter in `hyper_io.rs`.
- `INFO-006`: Minor defense-in-depth edges (`imds_sts.rs` role dot-segments, `escape_prom_label` `\r` stripping, `ProtoBundleAssembler`, programmatic local `idx_path` cap, reserved IPv4 CIDRs, randomized atomic temp filenames in `fs_store.rs`).
- `INFO-007`: Optional `.gitleaks.toml` stopword path scoping (`condition = "AND"`) and `yanked = "deny"`. Both `deny.toml` and `fuzz/deny.toml` remain clean with zero advisory waivers.

---

## 6. Dismissed / False Positives

- `DISM-001`: Trivy `aws-access-key-id` hit at `.gitleaks.toml` lines 15-17 (public AWS documentation stopwords).
- `DISM-002`: Working-tree `gitleaks dir` hits on synthetic test and documentation fixtures.
- `DISM-003`: Trivy `DS-0002`/`DS-0026` on distroless `:nonroot` images (UID/GID `65532:65532`; no shell for `HEALTHCHECK`).
- `DISM-004`: Trivy `KSV-*` hits on namespaced operator `Role`, official `ghcr.io` registry, and portable manifests (real excess verbs tracked in `SEC-019`).
- `DISM-005`: Ruff `S101`/`S603`/`S607` hits on `shell=False` hardcoded dev/CI scripts and Python test asserts.
- `DISM-006`: Raw scan sub-claims corrected during verification: `fuzz/deny.toml:3` accurately reflects `.github/workflows/ci.yml:241`; `release.yml:399` already skips GHCR login on private dry runs; `cargo-cyclonedx` v0.5.10 does not support `--locked`.

---

## 7. Historical Coverage Notes

During the initial scan, full-history `gitleaks detect` exceeded the 120s timeout while working-tree `gitleaks dir` completed cleanly with zero real secrets. GitHub code scanning and secret scanning are disabled while the repository is private.
