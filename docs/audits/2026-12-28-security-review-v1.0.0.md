# Full Security Review: v1.0.0

- **Date:** 2026-12-28
- **Commit reviewed:** `f6f37bdb064f31f3de9b4eb78068457e9dfabb96` (`main`, tagged `v1.0.0`)
- **Scope:** All 8 crates (`loadbench-scripting`, `loadbench-core`, `loadbench-importers`, `loadbench-report`, `loadbench-mcp`, `loadbench-cluster`, `loadbench-cli`, `loadbench-operator`), `fuzz/`, `.github/workflows/`, `Dockerfile*`, `deploy/`, `install.sh`, `packaging/`, `action/`
- **Method:** Deterministic sweeps (Pass 1) plus 4 parallel read-only audit lenses (auth/authz, injection/boundaries, secrets/crypto/supply-chain, infra/CI/K8s), each citing `file:line` evidence. Headline findings spot-verified against the tree.
- **Status:** Review only. No code changed, no tickets filed. Historical; re-run after fixes.

## Verdict

**No Critical findings. 1 High, 12 Medium, 23 Low.** The core design is sound: SSRF pinning, scrub-before-truncate, constant-time crypto, digest-pinned release promotion, SHA-pinned Actions, and zero known CVEs. The real risk is **operator/Kubernetes blast radius**: a `LoadTest` author or a stolen operator token can exhaust the cluster or run arbitrary images, and several secret-scrubbing gaps leak credentials into reports and webhook alerts. Fix the High and the Mediums in `SEC-01` through `SEC-12` before relying on v1.0.0 in a multi-tenant cluster.

## Deterministic results

| Check | Result |
|---|---|
| `cargo audit` (499 deps, 1695 advisories) | Clean, 0 vulnerabilities |
| `cargo deny check` | Pass (advisories, bans, licenses, sources); 22 duplicate-version warnings only |
| `gitleaks git` (384 commits, 33.5 MB) | No leaks |
| `trivy fs` HIGH/CRITICAL | 1 hit: `aws-access-key-id` fixture inside `.gitleaks.toml` itself (false positive) |
| GitHub Dependabot alerts | 0 open |
| GitHub CodeQL alerts | 43 open: 42 `rust/cleartext-logging`, 1 `rust/unsafe-deserialization` |

CodeQL `cleartext-logging` is mostly test fixtures and synthetic tokens. Real production hits worth a look: `crates/loadbench-cli/src/commands/certs.rs:40-60`, `crates/loadbench-cli/src/commands/cluster/worker.rs:126`, `crates/loadbench-cluster/src/feeder_shard/probe.rs:106`. The `unsafe-deserialization` hit at `crates/loadbench-cli/src/ui/routes/control.rs:76` is `serde_json::from_slice` on a length-bounded body, so it is a false positive in practice.

## Findings

### High

- **SEC-01. Operator copies CR resource limits verbatim, with no ceiling.**
  `crates/loadbench-operator/src/reconcile_loadtest/manifests.rs:342,403`, `crates/loadbench-operator/src/warm_pool/deployment.rs:1075-1079`, `crates/loadbench-operator/src/crd.rs:691,847`. A `LoadTest`/`LoadTestCluster` author sets `resources.limits` to 1000 CPU / 100 Gi, or omits `resources` (pool falls back to `ResourceRequirements::default()`). Up to 1000 unbounded workers exhaust the node/cluster. No CRD CEL max and no operator-side clamp in `policy.rs` / `validate_loadtest`. **Fix:** CEL max (e.g. 4 CPU / 8 Gi) plus an operator-side clamp that rejects or trims over-limit specs.

### Medium

- **SEC-02. Operator default image is a mutable tag, `IfNotPresent`.**
  `crates/loadbench-operator/src/main.rs:38`, `deploy/operator/deployment.yaml:35-36`. Default is `ghcr.io/rkl1975/loadbench:v{CARGO_PKG_VERSION}`; whoever can push GHCR can replace the tag. Only `spec.image` overrides require a digest allowlist. **Fix:** default to a digest, `imagePullPolicy: Always` or `IfNotPresent` with digest.
- **SEC-03. Operator ServiceAccount can delete any Secret and patch any Deployment.**
  `deploy/operator/rbac.yaml:114-126`. Stolen operator token deletes `lt-*-mtls` (CA, join token, private keys) and patches any Deployment to an arbitrary image with `privileged: true`, bypassing the digest allowlist and Pod Security Standards. Namespaced only. **Fix:** scope verbs, drop `secrets: delete` and `deployments: patch` if unused, set `automountServiceAccountToken: false` where possible.
- **SEC-04. NetworkPolicy allows coordinator egress to any IPv4 on 80/443.**
  `deploy/k8s/networkpolicy.yaml:10-16,76-104`. `ipBlock: 0.0.0.0/0` except three metadata IPs; `loadbench-default-deny` only covers pods with `app.kubernetes.io/name: loadbench`. Unlabelled pods are unrestricted. **Fix:** allowlist target CIDRs, add IPv6 metadata ranges, default-deny on namespace selector.
- **SEC-05. Asset-ref preflight is TOCTOU: checked only in `Pending`.**
  `crates/loadbench-operator/src/reconcile_loadtest/reconcile.rs:183-198`, `crates/loadbench-operator/src/assets.rs:282-364`. A principal with ConfigMap/Secret update rights swaps a referenced object between `verify_asset_refs_exist` and Job creation; the pod mounts whatever exists at start. **Fix:** pin `resourceVersion` and re-check immediately before Job creation (or use an immutable projected snapshot).
- **SEC-06. Any worker can stream/lease/ack bundles for any `run_id`.**
  `crates/loadbench-cluster/src/grpc/service/bundle_rpcs.rs:54,87,117,155`. `StreamProtoBundle`, `StreamWasmBundle`, `LeaseUniqueBatch`, `AckUniqueBatch` check only `authorize_worker`, never `run_id` ownership or registration. A pool worker steals proto/WASM bundles and leases/acks another feeder's batches. **Fix:** bind each worker to its registered `run_id` / `feeder_name`.
- **SEC-07. MCP: bearer token alone passes when both bearer and mTLS are set.**
  `crates/loadbench-mcp/src/http_auth/layer.rs:109-113`. A stolen bearer token works from any host/certificate. **Fix:** require both when both are configured.
- **SEC-08. HTML report scrubber misses common query-param secret names.**
  `crates/loadbench-report/src/html/scrub.rs:35-42`. Fresh-process render of saved `results.json` with an empty `Redactor` leaks `?password=`, `?x-amz-signature=`, `?x-amz-security-token=`, `?client_secret=` verbatim. List covers only `api_key=`, `token=`, `access_token=`, `auth_token=`, `key=`, `sig=`; `crates/loadbench-core/src/safety/taint/classify.rs:35-49` knows more. **Fix:** reuse the classifier list.
- **SEC-09. `Redactor::scrub_json` ignores field names.**
  `crates/loadbench-core/src/safety/taint/scrubbers.rs:380-383`, called by `crates/loadbench-core/src/schedule/alert.rs:127`. Untainted `{"password": "...", "api_key": "..."}` survives into webhook alerts. The field-name check exists only in `scrub_auth_json` (`scrubbers.rs:337-345`). **Fix:** apply `is_sensitive_field_name` in `scrub_json_with_variants`.
- **SEC-10. Secrets of 5 chars or fewer are never tainted.**
  `crates/loadbench-core/src/safety/taint/taint_set.rs:52`, `classify.rs:7` (`MIN_TAINT_LEN = 6`). Short tokens/passwords survive every scrub pass. **Fix:** lower to 1-2 for explicitly registered secrets, or track registered secrets separately from heuristic detection.
- **SEC-11. Secret-file open is a TOCTOU symlink race.**
  `crates/loadbench-core/src/engine/secret_files.rs:233-240`. `metadata()` then `File::open()`, no `O_NOFOLLOW`, no inode/permission check. A local attacker swaps the path to `~/.ssh/id_rsa` between the two calls. `cap-fs` mode is safe; ambient mode is not. **Fix:** `OpenOptions` with `O_NOFOLLOW` and a post-open `fstat` check.
- **SEC-12. YAML caps are checked after parsing.**
  `crates/loadbench-core/src/util/yaml.rs:81-86`, `crates/loadbench-core/src/config/loader/yaml_json.rs:40-45`. `max_depth: 64` / `max_nodes: 16_384` apply in `marked_to_json`, after `MarkedYaml::load_from_str`. A 1 MiB deeply nested or alias-expanded document can overflow the saphyr parser stack or OOM first. **Fix:** pre-scan depth/alias count, or use a parser with native limits.
- **SEC-13. Local feeder indexing reads unbounded lines.**
  `crates/loadbench-core/src/feeders/local/stream.rs:220-230`, `crates/loadbench-core/src/feeders/idx.rs:430-450`, `crates/loadbench-core/src/feeders/object_store/sidecar.rs:230-240,420`. Unbounded `read_until(b'\n')` and `std::fs::read` of `.idx` files; remote paths cap at 1 MiB / 16 MiB, local paths do not. One newline-less line OOMs. **Fix:** same caps on local paths.
- **SEC-14. HAR / Postman / OpenAPI importers bypass the 200-step cap.**
  `crates/loadbench-importers/src/har.rs:118-181`, `crates/loadbench-importers/src/postman/walker.rs:31-67`, `crates/loadbench-importers/src/openapi/parse.rs:53-156`. A 16 MiB trace/spec yields ~100k steps and oversized generated YAML. `collection/builder.rs:35` caps at `MAX_IMPORTED_STEPS: 200`; these importers bypass it. **Fix:** route all importers through the builder cap.

### Low

- **SEC-15.** Reconciled pods: no `serviceAccountName`, `hostNetwork`, `hostPID`, `hostIPC`, `shareProcessNamespace`, `dnsPolicy`, or `ephemeralContainers` hardening (`crates/loadbench-operator/src/podsec.rs:19-62`). Pod escape or `kubectl debug` inherits the `default` SA. `deploy/operator/deployment.yaml:20` is the only `serviceAccountName`.
- **SEC-16.** CI `Swatinem/rust-cache` keyed only on `Cargo.lock` hash + OS, shared across refs (`ci.yml:56-62`, `stage.yml:158-165`); a fork PR with a poisoned `build.rs` can poison a later `main` restore. `taiki-e/install-action` tools unversioned. **Fix:** ref-scoped cache keys, pin tool versions.
- **SEC-17.** MCP bearer token has no minimum length (`crates/loadbench-mcp/src/http_auth/config.rs:84-94`); a 1-char token passes with `--allow-insecure-http`.
- **SEC-18.** `Heartbeat` needs no join token (`crates/loadbench-cluster/src/grpc/service/worker_rpcs.rs:176-183`); any peer keeps a worker alive in `--allow-insecure-http` mode. `is_token_valid` returns `true` when the expected token is `None` (`coordinator/state.rs:549-554`).
- **SEC-19.** OIDC `iat` and `azp` never validated (`crates/loadbench-core/src/safety/oidc/claims.rs:114-165`); a token minted for another client is accepted. Duplicate `Authorization` headers: first wins (`http_auth/layer.rs:111`).
- **SEC-20.** Static-bearer/no-auth SSE ticket has no `Max-Age` or expiry (`crates/loadbench-cli/src/ui/routes/session_sse.rs:1479-1488`, `tickets.rs:75-84`); a leaked `loadbench_sse` cookie authorizes `GET /api/events` forever.
- **SEC-21.** AWS `access_key_id` never tainted (`transport/aws_credentials/provider.rs:205-208`, `feeders/object_store/auth/store_auth.rs:111-120`); IMDSv2 session token never added to the `Redactor` (`imds_sts.rs:150-156`); STS override accepts `http://` (`imds_sts.rs:35`).
- **SEC-22.** `deny.toml` / `fuzz/deny.toml`: `yanked = "warn"`, `multiple-versions = "warn"`; 22 duplicate versions pass CI. Caret ranges plus `channel = "stable"` float on non-`--locked` builds. `apk add` unpinned in Dockerfiles. `install.sh` resolves `curl`, `cosign`, `tar`, `awk`, `sha256sum` from `PATH`, so a fake `cosign` bypasses verification (`install.sh:193,431,453,508`).
- **SEC-23.** SSRF: `spec.target` validated only when `has_host_restrictions()` (`config/semantics/targets.rs:90-115`); reserved/documentation ranges missing (`safety/ssrf/ip_match.rs:77-99`); `--allow-proxy-env` is a dead flag (`safety/ssrf/policy.rs:229-232`, `#[cfg(test)]` only). Runtime `dial_cold` still pins/validates, so these are defense-in-depth.
- **SEC-24.** Local feeder path has no `..`/symlink check and is reopened by path on each wrap pass (`feeders/local/feeder.rs:142,172`, `local/stream.rs:133`); `metadata()`-then-read TOCTOU in `config/loader/yaml_json.rs:22-34` and `engine/runner/hooks/active.rs:95-125`; DNS caches never expire (`transport/dns.rs:53-54,139-170`); Rhai `get_body()`/`set_body()` bypass the 64 KiB cap (`crates/loadbench-scripting/src/rhai_hook/handles.rs:46-48`); Azure signing signs only the first duplicate header (`transport/azure.rs:181-186`).
- **SEC-25.** Unpinned runners (`ubuntu-latest`, `macos-latest`), unversioned `apt` packages and Syft download, mutable `:stage` / 7-char `sha-*` GHCR tags, unscoped `type=gha` cache (`stage.yml:431,490`). All `uses:` are 40-char SHA pinned. `deploy/docker-compose.yml` defaults to a known `JOIN_TOKEN=local-dev-join-token` and only `no-new-privileges:true`.

## Verified clean

- **Crypto:** `util/crypto.rs` constant-time via SHA-256 pre-hash + `subtle::ct_eq`; HMAC-SHA256 only in SigV4 / Azure / GCS (SHA1 only in tests); JWT allowlist `RS256 | ES256 | EdDSA`, `oct` and `none` rejected.
- **Release chain:** HTTPS-only `install.sh`, cosign identity pinned to `release.yml@refs/heads/main`, `v3.0.0+` enforced, digest-based promotion in `release.yml`.
- **Containers:** base images digest-pinned; runtime is `distroless/static-debian13:nonroot`.
- **Config:** strict validation, scrub-before-truncate (`scrub_truncated_str`), `cap-fs` secret-file mode, `Debug` redaction on credentials and auth config.
- **CI:** all Actions pinned to 40-char SHAs, top-level `permissions: {}`, no `pull_request_target`.
- **Fuzzing:** isolated `fuzz/` workspace with its own `deny.toml`.

## Known open issues (not re-scored)

Tracked separately, so not counted above: `#403` / ADR-0022 operator asset-read jail, `#396` OIDC JWKS rotation/cache, `#397` JWT/GCS key rotation, `#392` Cosign installer hardening, `#390`, `#391`, `#394`, `#395` post-quantum tracking, `#445` unused `cookie_store` feature, `#393` unpinned K8s example manifests.

## Remediation priority

1. **Now:** SEC-01 (resource ceiling), SEC-03 (operator RBAC), SEC-02 (digest default).
2. **Next:** SEC-06, SEC-07, SEC-08 to SEC-11 (authz + secret scrubbing), SEC-12 to SEC-14 (input caps).
3. **Then:** SEC-04, SEC-05, SEC-15 to SEC-25.
4. **Verify:** re-run `cargo audit`, `cargo deny`, `gitleaks`, `trivy`, CodeQL, and the 4 lenses; file one GitHub issue per finding with `Closes #<id>` in the fix PR.

## Coverage gaps

- No runtime exploitation testing (no live cluster, no SSRF/DNS-rebinding PoCs, no timing attacks).
- `fuzz/` targets were checked for presence and deny config, not executed for long.
- `docs/site/`, `dashboards/`, and `action/` reviewed only at surface level.
- GitHub alerts checked 2026-12-28; Dependabot showed 0 open at that moment.
