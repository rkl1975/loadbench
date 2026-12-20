# ADR-0021: Constrain Operator `spec.image` Overrides to Exact Immutable Digests

- **Status:** `Accepted`
- **Date:** 2026-12-19
- **Deciders:** Engineering Architecture
- **Related Issues / PRs:** #402
- **Affected Subsystems:** `crates/loadbench-operator`, `deploy/operator`, `deploy/k8s`, `examples/operator-*.yaml`, operator documentation

---

## 1. Context and Problem Statement

`LoadTest` and `LoadTestCluster` are alpha Kubernetes custom resources that carry an optional `spec.image` override. Before this decision, the operator copied that value directly into coordinator Jobs, worker Jobs, and warm-pool Deployments. Because those pods mount loadbench mTLS material and join tokens, a principal able to create or edit these custom resources could select an arbitrary image and execute it in the pod context even when that principal could not create pods directly.

The maintainer decision is to keep `spec.image` for controlled image pinning and rollback workflows, not remove the field. The alpha CRD contract can narrow behavior, but the default operator-controlled `--image` behavior must remain unchanged when `spec.image` is omitted.

## 2. Decision Drivers

- **Driver 1:** Prevent custom-resource writers from bypassing operator control over executable images.
- **Driver 2:** Preserve an explicit, operator-approved mechanism for pinning exact immutable loadbench images.
- **Driver 3:** Enforce the same rule for one-shot Jobs and warm-pool Deployments before any pod is created.
- **Driver 4:** Keep configuration simple enough for the static operator Deployment, without a new admission webhook or runtime service.

## 3. Considered Options

1. **Option 1 (Chosen):** Keep `spec.image`, but accept only exact untagged immutable digest references configured by the operator through repeatable or comma-separated `--allowed-image-digest` arguments.
2. **Option 2:** Remove `spec.image` and always use the operator `--image` value.
3. **Option 3:** Keep free-form `spec.image` and rely on external Kubernetes admission policy.

## 4. Decision Outcome

**Chosen option:** **Option 1 - Exact operator-approved immutable digest allowlist**, because it closes the arbitrary-image execution path while preserving deliberate image pinning under platform-operator control.

`spec.image` must exactly equal one complete allowlist entry in the canonical form `<repository>@sha256:<64 lowercase hex>`. The default empty allowlist denies every override. Mutable tags, repository-only values, malformed references, tag-plus-digest references, unknown digests, digest prefixes, and substring matches are rejected. Repository validation intentionally accepts a conservative lowercase canonical subset of OCI image references so the schema, CLI, and reconciler compare one exact string form.

The CRD schema carries a digest-shape `pattern` as defense in depth. That pattern intentionally validates lowercase digest shape rather than the complete repository grammar, so it is broader than the reconciler's canonical validation. Neither admission-time shape validation nor schema generation is the security boundary: operator reconciliation performs canonical validation and the dynamic exact allowlist check. A rejected `LoadTest` becomes `Failed` with reason `InvalidSpec` before Secrets, Services, Jobs, or pods are created. A rejected `LoadTestCluster` fails reconciliation with a clear error, becomes `Degraded` with that status message before a new pool Deployment is applied, and leaves existing pods untouched. Omitting `spec.image` continues to use the operator-controlled `--image` value unchanged.

### Consequences

- **Positive:**
  - Custom-resource writers can no longer execute arbitrary images in operator-created pod contexts.
  - Platform operators keep an explicit digest-pinning mechanism controlled at the operator Deployment.
  - One-shot and warm-pool execution paths share the same validation helper.
- **Negative / Trade-offs:**
  - Existing custom resources that use mutable tags or unapproved digests fail reconciliation until the platform operator approves an exact immutable digest.
  - Digest updates require editing the operator Deployment and restarting or rolling it, which is intentional because image approval is operator-owned policy.
- **Security & FinOps Impact:**
  - **Tenant Isolation / Auth Impact:** The operator, not the custom-resource author, owns the executable image boundary. Rejected overrides cannot reach pod creation and therefore cannot read mounted certificates, CA pins, or join tokens.
  - **Monthly Cloud / AI Cost Impact:** No new cloud service or runtime dependency is required; expected cost impact is `$0` beyond normal operator reconciliation.

## 5. Pros and Cons of the Options

### Option 1: Exact operator-approved immutable digest allowlist
- **Good, because** it is enforceable inside the existing reconciler, deterministic in offline tests, and preserves controlled image pinning.
- **Bad, because** operators must update the Deployment allowlist when intentionally promoting a new image digest.

### Option 2: Remove `spec.image`
- **Good, because** it provides the smallest override surface.
- **Bad, because** it removes a maintainer-approved use case and is a larger alpha API breakage than required.

### Option 3: External admission policy
- **Good, because** admission webhooks or policy engines can reject invalid custom resources before storage.
- **Bad, because** it adds deployment complexity, is not guaranteed to be installed, and does not remove the need for defense-in-depth validation inside the reconciler.

## 6. Verification & Rollback Plan

- **Verification:** Operator unit and integration tests cover exact approved digests, omitted-image defaults, mutable tags, malformed references, repository-only values, unknown digests, tag-plus-digest forms, one-shot Jobs, warm-pool Deployments, and status behavior before child creation. Manifest tests pin the CRD schema pattern and generated CRD parity. Run `just test-operator`, `just sync-crds`, `KEEP_CACHE=1 just verify`, and the repository benchmark smoke gate before merging.
- **Rollback / Migration:** Roll back the operator controller and CRDs together if necessary. Operators migrating forward must add each approved exact immutable digest with `--allowed-image-digest` in `deploy/operator/deployment.yaml` before applying custom resources that use `spec.image`; resources without `spec.image` require no migration.
