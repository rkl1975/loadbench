# Security Policy

This document covers how to report vulnerabilities in `loadbench` and how to verify that a
release you downloaded was built and published by this repository's pipeline. For the runtime
safety model (SSRF policy, operator `--policy`, redaction, MCP sandboxing), see
[`docs/security-and-safety.md`](docs/security-and-safety.md). For the `v1` stability guarantees
(spec schema, report schema, exit codes), see [`docs/compatibility-v1.md`](docs/compatibility-v1.md).

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` (latest minor/patch) | Yes: security fixes are released as `1.x` patch or minor releases |
| `< 1.0` (`0.x`) | No: upgrade to the latest `1.x` release |

Only the most recent `1.x` release receives fixes. `1.x` releases are backwards compatible (see
[`docs/compatibility-v1.md`](docs/compatibility-v1.md)), so upgrading within `1.x` is the supported
remediation path.

---

## Reporting a Vulnerability

**Do not open a public issue, pull request, or discussion for a suspected vulnerability.**

Report it privately through GitHub Security Advisories:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub private vulnerability reporting).
3. Describe the issue, affected versions, and a minimal reproduction (scenario YAML, CLI flags,
   environment). Use dummy credentials and test hosts only.

The advisory stays private between you and the maintainers while a fix is prepared. You will be
credited in the published advisory unless you ask otherwise. Please allow a reasonable window for
a fix before any public disclosure; coordinated disclosure dates are agreed in the advisory thread.

In scope: the `loadbench` CLI, `loadbench-operator`, the container images, `install.sh`, the
release pipeline (`.github/workflows/`), and the published `v1` JSON schema. Out of scope: load
generated against systems you are not authorised to test (see the safety model in
[`docs/security-and-safety.md`](docs/security-and-safety.md)).

### Automated fuzzing

Once the repository is public, scheduled fuzz runs ([`fuzz.yml`](.github/workflows/fuzz.yml), see
[`fuzz/README.md`](fuzz/README.md)) open **public** GitHub issues for new crashes. Those issues
carry only a crash signature (target name, the crash input's sha256, and a truncated, sanitized
stack trace); the crash input itself is never attached or uploaded. If you find, or suspect, that
a fuzz crash has security impact, do not discuss it in that issue: report it privately as
described above. The maintainers convert such an issue into a private security advisory, or lock
and edit it, before any details are discussed.

---

## Supply-Chain Overview

Every production release is built once by [`stage.yml`](.github/workflows/stage.yml) at an exact
commit (`GITHUB_SHA`) and then promoted unchanged by [`release.yml`](.github/workflows/release.yml):
Stage tarballs are byte-copied (never re-tarred) and container images are re-tagged by digest
(never rebuilt). That keeps every digest recorded at build time valid for the production assets.

| Control | Where | What it covers |
| --- | --- | --- |
| `SHA256SUMS.txt` | Every release (since `v0.3.0`) | SHA-256 of every `loadbench-<tag>-<target>.tar.gz` |
| Cosign keyless blob signatures (`*.bundle` release assets) | `release.yml` | `SHA256SUMS.txt.bundle`, `loadbench-<tag>-<target>.tar.gz.bundle`, `install.sh.bundle`, and one `<sbom>.bundle` per SBOM (`*.cdx.json.bundle`, `*.spdx.json.bundle`) |
| Cosign keyless image signatures | `release.yml` | Both GHCR image digests; stored as OCI signatures next to the images in GHCR (not release assets), checked with `cosign verify` |
| Build provenance attestations | `stage.yml` | Raw `loadbench` binaries, tarballs, SBOMs (`*.cdx.json`, `*.spdx.json`, both container SPDX SBOMs), and the image digests `ghcr.io/rkl1975/loadbench@sha256:…` and `ghcr.io/rkl1975/loadbench-operator@sha256:…` |
| Verify before sign | `release.yml` | `gh attestation verify` checks every tarball, every SBOM and both image digests against `stage.yml` provenance for the exact Stage commit (`--source-digest`) built from `main` (`--source-ref refs/heads/main`) before anything is signed. `install.sh` and `v1.json`, which have no attestation, are byte-compared against the repository files at the Stage commit |
| SBOMs | `stage.yml` (copied to the release) | `loadbench-<target>.cdx.json` (CycloneDX, `cargo-cyclonedx`), `loadbench-<target>.spdx.json` (SPDX, syft), `loadbench-container.spdx.json`, `loadbench-operator-container.spdx.json` |
| Vulnerability gates | `stage.yml` + `release.yml` | Trivy `CRITICAL,HIGH` scan at build time and again on the exact digest before promotion (in a read-only `scan` job) |
| Pinned CI dependencies | `.github/workflows/*.yml`, `action/action.yml` | Every third-party Action pinned to a 40-character commit SHA, kept current by Dependabot (`/` and `/action`) |
| Least privilege | `.github/workflows/*.yml` | `permissions: {}` at workflow level in all six workflows, minimal per-job scopes (see below) |
| Release approval | `release.yml` | `promote` and `homebrew` run in the `production` environment (required reviewers) |
| Main-only releases | `release.yml` | A non-dry-run promotion dispatched from any ref other than `refs/heads/main` fails before any write; the Stage build must come from `main` (its commit must equal or be an ancestor of `main`); `version` must match `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` |
| Pre-releases | `release.yml` | A `version` containing `-` (for example `v1.1.0-rc.1`) is published as a GitHub pre-release: not marked latest, no `:latest` image tags, no Homebrew tap update |

### Workflow permissions

Every workflow (`ci.yml`, `bench.yml`, `fuzz.yml`, `site.yml`, `stage.yml`, `release.yml`) sets
`permissions: {}` at the top level, so a job gets only the scopes it declares:

| Workflow / job | Scopes |
| --- | --- |
| `ci.yml` (all jobs), `bench.yml`, `site.yml`, `fuzz.yml` `fuzz` | `contents: read` |
| `fuzz.yml` `report` | `issues: write` (runs only on a scheduled run of `main`; dormant while `schedule` is disabled) |
| `stage.yml` `plan` | `contents: read` |
| `stage.yml` `build_macos`, `build_linux` | `contents: read`, `id-token: write`, `attestations: write` |
| `stage.yml` `package_container`, `package_operator_container` | `contents: read`, `packages: write`, `id-token: write`, `attestations: write` |
| `stage.yml` `publish_stage` | `contents: write` |
| `release.yml` `resolve` | `contents: read` |
| `release.yml` `scan` (Trivy) | `contents: read`, `packages: read` |
| `release.yml` `promote` | `contents: write`, `packages: write`, `id-token: write`, `attestations: read`[^attestations-read] (environment `production`) |
| `release.yml` `homebrew` | `contents: read` (environment `production`; the tap is pushed with `HOMEBREW_TAP_TOKEN`) |

[^attestations-read]: `release.yml` only reads and verifies build provenance attestations
    (`gh attestation verify`); it creates none.

**Provenance level:** SLSA Build provenance (L2; L3 planned via reusable workflow). Provenance is
generated by `actions/attest-build-provenance` inside `stage.yml` itself. The concrete gaps to L3,
all planned:

- **Build steps share a job with the signing identity.** In the Stage build jobs, `cargo` build
  scripts and proc-macros of every dependency run in the same job that holds `id-token: write` and
  `attestations: write`, so a compromised build dependency could request an OIDC token and attest
  an artifact of its choosing. L3 moves the build into an isolated reusable workflow whose
  attestation step the build cannot influence.
- **GitHub Actions caches feed the build.** `Swatinem/rust-cache` (Cargo registry and `target/`)
  and the Buildx `type=gha` cache are restored into Stage builds. These caches are shared with
  other workflow runs (any run on the same branch, and the default branch's caches from every
  branch) and are not covered by the provenance, so the build is not hermetic. L3 builds without
  shared caches (or with caches scoped to the isolated builder).

> **Activation note.** GitHub artifact attestations, the verify-before-sign check, and Cosign
> keyless signing (which writes to the public Sigstore Rekor transparency log) are gated on the
> repository being public (`if: ${{ !github.event.repository.private }}`). They activate
> automatically once the repository is public. Releases published while the repository was private
> carry `SHA256SUMS.txt` and SBOMs but no `*.bundle` files or attestations; `install.sh` refuses to
> install such releases by default (pass `install.sh --allow-unsigned` to fall back to HTTPS +
> `SHA256SUMS.txt` intentionally).

### Signer identity

All Cosign signatures are keyless (Sigstore OIDC) and must match exactly this identity:

- OIDC issuer: `https://token.actions.githubusercontent.com`
- Certificate identity regexp:
  `'^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'`

`release.yml` refuses non-dry-run promotions dispatched from any other ref, so every production
signature carries this identity. Build provenance attestations are signed by the `stage.yml`
workflow (`rkl1975/loadbench/.github/workflows/stage.yml`).

---

## Verifying a Release

The examples use `v1.0.0` on `x86_64-unknown-linux-musl`; substitute your tag and target
(`aarch64-unknown-linux-musl`, `x86_64-apple-darwin`, `aarch64-apple-darwin`). Install
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) **v3.0.0 or later** (the
release workflow signs with cosign v3; check with `cosign version` and upgrade an older cosign
before suspecting the release) and the [GitHub CLI](https://cli.github.com/) (`gh`).

```bash
TAG=v1.0.0
TARGET=x86_64-unknown-linux-musl
ARCHIVE="loadbench-${TAG}-${TARGET}.tar.gz"
BASE="https://github.com/rkl1975/loadbench/releases/download/${TAG}"
curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/${ARCHIVE}.bundle"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
curl -fsSLO "${BASE}/SHA256SUMS.txt.bundle"
```

### 1. Verify the checksum list signature, then the archive checksum

```bash
cosign verify-blob \
  --bundle SHA256SUMS.txt.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$' \
  SHA256SUMS.txt

# Check the archive against its exact line (use `shasum -a 256 -c -` on macOS).
grep "  ${ARCHIVE}\$" SHA256SUMS.txt | sha256sum -c -
```

### 2. (Optional) Verify the archive signature directly

```bash
cosign verify-blob \
  --bundle "${ARCHIVE}.bundle" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$' \
  "${ARCHIVE}"
```

### 3. (Optional) Verify `install.sh` and the SBOMs

`install.sh` and every SBOM are signed the same way (`<file>.bundle`):

```bash
for FILE in install.sh "loadbench-${TARGET}.cdx.json" "loadbench-${TARGET}.spdx.json"; do
  curl -fsSLO "${BASE}/${FILE}"
  curl -fsSLO "${BASE}/${FILE}.bundle"
  cosign verify-blob \
    --bundle "${FILE}.bundle" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$' \
    "${FILE}"
done
```

### 4. Verify build provenance (archive or extracted binary)

Production tarballs are byte-identical to the Stage tarballs, so the Stage attestation applies to
the downloaded archive and to the binary inside it:

```bash
gh attestation verify "${ARCHIVE}" \
  --repo rkl1975/loadbench \
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml \
  --source-ref refs/heads/main

tar -xzf "${ARCHIVE}"
gh attestation verify "./loadbench-${TARGET}/loadbench" \
  --repo rkl1975/loadbench \
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml \
  --source-ref refs/heads/main
```

The SBOMs (step 6) are attestation subjects too; verify them with the same command.

### 5. Verify container images by digest

Always verify and run images by digest. The digests are recorded in the release's
`stage-manifest.json` (`image_digest`, `operator_image_digest`), or can be resolved with
`docker buildx imagetools inspect ghcr.io/rkl1975/loadbench:${TAG}`. Image signatures are OCI
signatures stored in GHCR next to the image (there is no `.bundle` release asset for images), so
use `cosign verify` (not `verify-blob`):

```bash
DIGEST=sha256:<image_digest from stage-manifest.json>

cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$' \
  "ghcr.io/rkl1975/loadbench@${DIGEST}"

gh attestation verify "oci://ghcr.io/rkl1975/loadbench@${DIGEST}" \
  --repo rkl1975/loadbench \
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml \
  --source-ref refs/heads/main
```

Use the same commands with `ghcr.io/rkl1975/loadbench-operator@<operator_image_digest>` for the
Kubernetes operator image.

### 6. Inspect the SBOMs

Each release carries:

- `loadbench-<target>.cdx.json`: CycloneDX SBOM of the resolved `--all-features` Cargo dependency
  graph for that target (`cargo-cyclonedx`).
- `loadbench-<target>.spdx.json`: SPDX SBOM of the packaged binary directory (syft).
- `loadbench-container.spdx.json` / `loadbench-operator-container.spdx.json`: SPDX SBOMs of the
  GHCR images (syft).

Each SBOM has a Cosign `.bundle` (see step 3) and a build provenance attestation (see step 4).

Feed them to your SBOM tooling (for example `grype sbom:loadbench-x86_64-unknown-linux-musl.cdx.json`)
or archive them with your deployment records.

---

## `install.sh` Verification Behaviour

[`install.sh`](install.sh) always:

- downloads from the pinned repository `rkl1975/loadbench`. Setting `LOADBENCH_REPO` is a hard error
  unless you also pass `--allow-custom-repo`, which is meant for **mirrors of the official
  `rkl1975/loadbench` releases**. The Cosign signer identity stays pinned to the official
  `release.yml` on `main` either way, so releases signed by a fork fail verification;
- uses HTTPS only (redirects included), ignores `~/.curlrc`, and bounds every download
  (`--connect-timeout 20 --max-time 600`; a timeout aborts the install);
- accepts only release tags matching `^v?[0-9A-Za-z._+-]+$` (no `/`, no `..`);
- requires `SHA256SUMS.txt` and checks the archive against its exact line (by file name);
- requires `cosign` **v3.0.0 or later** and `SHA256SUMS.txt.bundle` **by default** (and with
  explicit `--require-cosign`): it verifies `SHA256SUMS.txt` with `cosign verify-blob` and the
  signer identity above. A missing `cosign` binary, an installed `cosign` older than v3.0.0 (or
  whose `cosign version` cannot be read), or a missing (404) bundle aborts the install before the
  archive is trusted. A failed signature verification always aborts (even with `--allow-unsigned`)
  and suggests upgrading cosign;
- treats only HTTP 404 as "bundle not published"; any other download error (DNS, TLS, timeout,
  HTTP 403/5xx) aborts even with `--allow-unsigned`, instead of silently skipping the signature
  check;
- refuses an archive whose `loadbench` binary (or its directory) is a symbolic link.

Pass `--allow-unsigned` to explicitly opt out of the Cosign requirement (for offline installs,
older `cosign`, or unsigned releases cut while the repository was private): a missing/outdated
`cosign` binary or a missing (404) bundle prints a warning and continues on the HTTPS +
`SHA256SUMS.txt` trust path. `--allow-unsigned` and `--require-cosign` cannot be combined, and
invalid signatures or non-404 bundle download errors still abort:

```bash
# Default (fail-closed: requires cosign v3.0.0+ and SHA256SUMS.txt.bundle)
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash

# Explicit opt-out for checksum-only HTTPS verification (warns instead of aborting)
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh \
  | bash -s -- --allow-unsigned
```

`install.sh` honours a test-only `LOADBENCH_INSTALL_TEST_BASE_URL` that accepts only local
`file://` URLs and is used by `scripts/test-install-sh.sh`; it changes neither the repository pin
nor the signer identity.

---

## Post-Quantum Readiness

### Release Signing & Attestation Trust Chain

The release trust chain flows in three stages:

1. **Stage build & attestation (`.github/workflows/stage.yml`):** builds binaries, archives, CycloneDX/SPDX SBOMs, and multi-arch GHCR images, and records GitHub artifact attestations (`actions/attest-build-provenance`, SLSA Build provenance L2; L3 planned via an isolated reusable workflow) for CLI binaries, tarballs, SBOMs, and both container image digests (note: the raw `loadbench-operator` binary is not separately attested; its container image digest and SPDX SBOM are).
2. **Verify before sign (`.github/workflows/release.yml`):** checks every Stage tarball, SBOM, and image digest with `gh attestation verify`, pinned to `--source-digest` (the exact Stage commit), `--source-ref refs/heads/main`, and `--deny-self-hosted-runners`.
3. **Keyless signing (`.github/workflows/release.yml`):** signs release tarballs, `SHA256SUMS.txt`, `install.sh`, and SBOMs (`*.cdx.json`, `*.spdx.json`) as `*.bundle` assets, and signs GHCR image digests as OCI signatures stored in GHCR via keyless Sigstore Cosign. (`stage-manifest.json`, `v1.json`, `loadbench-spec.v1.json`, `loadbench.rb`, and `*.sha256` do not receive separate `.bundle` files.)

- **Private-repository posture:** attestation, verify-before-sign, and Cosign signing steps are gated on `!github.event.repository.private` because GitHub artifact attestations are unavailable on private personal-account repositories and Cosign writes to the public Rekor log. Dry runs (`dry_run: true`) skip Cosign signing so non-`main` test dispatches never write permanent entries to Rekor. Private releases skip attestations and signing while still publishing `SHA256SUMS.txt`, SBOMs, and promoted GHCR images.
- **Current PQ posture:** GitHub OIDC, Sigstore Fulcio/Rekor, and Cosign currently use classical signatures (ECDSA / Ed25519 / RSA). **SHA-256 checksums (`SHA256SUMS.txt`) and `@sha256:` image digest pins provide content integrity (128-bit PQ preimage/second-preimage resistance against Grover's algorithm; ~85-bit asymptotic quantum collision resistance under BHT), not a post-quantum signing or provenance guarantee.**
- **`install.sh` forward compatibility:** [`install.sh`](install.sh) pins only the OIDC issuer (`https://token.actions.githubusercontent.com`) and the full repository-qualified workflow identity regexp (`^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$`), and invokes `cosign verify-blob --bundle` (Sigstore protobuf bundle format) without hardcoding classical signature algorithms. When Sigstore and Cosign adopt PQ or hybrid Fulcio/Rekor bundles, installer compatibility requires updating `COSIGN_MIN_VERSION` and `release.yml`'s `cosign-release` pin (plus `sigstore/cosign-installer`, CLI flags, or `GitVersion:` parsing if a future Cosign major version changes them) while keeping the issuer and identity pins intact.
- **Migration trigger & upstream tracking:** track Sigstore ([`sigstore/cosign`](https://github.com/sigstore/cosign), [`sigstore/architecture-docs`](https://github.com/sigstore/architecture-docs)) and GitHub Artifact Attestations ([`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance)) together. Migrate once Fulcio, Rekor, GitHub attestations, and `cosign` reach GA for end-to-end PQ or hybrid signing and verification (and update this policy and `install.sh` in the same PR).

For runtime cluster mTLS PKI and OIDC/JWT identity and assertion readiness, see [Security & Safety §6: Post-Quantum Readiness & Migration Triggers](docs/security-and-safety.md#6-post-quantum-readiness--migration-triggers).

---

## Maintainer Setup

These repository settings are required for the controls above and are not managed by the
workflows themselves:

1. **`production` environment with required reviewers.** Settings → Environments → **New
   environment** → `production` → enable **Required reviewers** and add at least one maintainer.
   Optionally restrict **Deployment branches and tags** to `main`; note that this also blocks
   `release.yml` dry runs dispatched from any other branch, because `promote` runs in `production`
   for dry runs too. `release.yml`'s `promote` job (dry runs included) and `homebrew` job each
   wait for this approval. `HOMEBREW_TAP_TOKEN` can be stored as an environment secret of
   `production` so only approved runs can read it.
2. **Dispatch `stage.yml` from `main`.** `release.yml` verifies the Stage provenance with
   `--source-ref refs/heads/main`, and its `resolve` job fails unless the Stage commit equals or is
   an ancestor of `main`. A Stage build dispatched from a feature branch can be used for a dry run
   only after its commit is on `main`; for a production release, stage from `main`.
3. **Dispatch `release.yml` from `main`.** Cosign signatures embed the workflow ref; `install.sh`
   and the commands above only accept `release.yml@refs/heads/main`. `release.yml` fails a
   non-dry-run promotion dispatched from any other ref in the first step of its `resolve` job
   (before any approval or write) and again in the first step of `promote`, and self-verifies
   its signatures after signing.
4. **Pre-releases.** A `version` with a `-` suffix (for example `v1.1.0-rc.1`) is published as a
   GitHub pre-release: `make_latest` is false (so `releases/latest/download/install.sh` keeps
   serving the last stable release), no `:latest` image tags are pushed, and the `homebrew` job is
   skipped.
5. **Private vulnerability reporting.** Settings → Code security → enable **Private vulnerability
   reporting** so the **Report a vulnerability** button is available once the repository is
   public.
6. **Making the repository public** activates attestations and Cosign signing automatically.
   Making the repository public does **not** automatically change the visibility of pre-existing
   GHCR packages (`ghcr.io/rkl1975/loadbench`, `ghcr.io/rkl1975/loadbench-operator`) or
   `rkl1975/homebrew-tap`; switch those to public in their respective settings before announcing a
   release.
   Stage builds made while the repository was private have **no attestations**, so the
   verify-before-sign step cannot pass for them: after going public, run a new `stage.yml` build
   from `main` before promoting, then a `release.yml` dry run (`dry_run: true`) to confirm the
   verify-before-sign attestation checks before the first signed production release (dry runs skip
   Cosign signing so non-`main` refs never write to Rekor).
