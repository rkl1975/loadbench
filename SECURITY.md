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
| Build provenance attestations | `stage.yml` | Raw `loadbench` binaries, tarballs, `ghcr.io/rkl1975/loadbench@sha256:…`, `ghcr.io/rkl1975/loadbench-operator@sha256:…` |
| Verify before sign | `release.yml` | `gh attestation verify` checks every tarball and both image digests against `stage.yml` provenance for the exact Stage commit (`--source-digest`) before anything is signed |
| SBOMs | `stage.yml` (copied to the release) | `loadbench-<target>.cdx.json` (CycloneDX, `cargo-cyclonedx`), `loadbench-<target>.spdx.json` (SPDX, syft), `loadbench-container.spdx.json`, `loadbench-operator-container.spdx.json` |
| Vulnerability gates | `stage.yml` + `release.yml` | Trivy `CRITICAL,HIGH` scan at build time and again on the exact digest before promotion (in a read-only `scan` job) |
| Pinned CI dependencies | `.github/workflows/*.yml`, `action/action.yml` | Every third-party Action pinned to a 40-character commit SHA, kept current by Dependabot (`/` and `/action`) |
| Least privilege | `.github/workflows/*.yml` | `permissions: {}` at workflow level in all six workflows, minimal per-job scopes (see below) |
| Release approval | `release.yml` | `promote` and `homebrew` run in the `production` environment (required reviewers) |
| Main-only releases | `release.yml` | A non-dry-run promotion dispatched from any ref other than `refs/heads/main` fails before any write; `version` must match `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` |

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
| `release.yml` `promote` | `contents: write`, `packages: write`, `id-token: write`, `attestations: write` (environment `production`) |
| `release.yml` `homebrew` | `contents: read` (environment `production`; the tap is pushed with `HOMEBREW_TAP_TOKEN`) |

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
> carry `SHA256SUMS.txt` and SBOMs but no `*.bundle` files or attestations; `install.sh` warns about
> the missing bundle, and `install.sh --require-cosign` refuses to install such releases.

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
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (v3.x recommended; **v2.4.0
is the minimum** that can verify the `*.bundle` files: older versions fail verification, so
upgrade cosign before suspecting the release) and the [GitHub CLI](https://cli.github.com/) (`gh`).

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
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml

tar -xzf "${ARCHIVE}"
gh attestation verify "./loadbench-${TARGET}/loadbench" \
  --repo rkl1975/loadbench \
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml
```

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
  --signer-workflow rkl1975/loadbench/.github/workflows/stage.yml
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

Each SBOM has a Cosign `.bundle` (see step 3).

Feed them to your SBOM tooling (for example `grype sbom:loadbench-x86_64-unknown-linux-musl.cdx.json`)
or archive them with your deployment records.

---

## `install.sh` Verification Behaviour

[`install.sh`](install.sh) always:

- downloads from the pinned repository `rkl1975/loadbench`. Setting `LOADBENCH_REPO` is a hard error
  unless you also pass `--allow-custom-repo`, which is meant for **mirrors of the official
  `rkl1975/loadbench` releases**. The Cosign signer identity stays pinned to the official
  `release.yml` on `main` either way, so releases signed by a fork fail verification;
- uses HTTPS only (redirects included) and ignores `~/.curlrc`;
- accepts only release tags matching `^v?[0-9A-Za-z._+-]+$` (no `/`, no `..`);
- requires `SHA256SUMS.txt` and checks the archive against its exact line (by file name);
- verifies `SHA256SUMS.txt` with `cosign verify-blob` and the signer identity above when `cosign`
  is installed and `SHA256SUMS.txt.bundle` is published. A failed verification always aborts, and
  the error suggests upgrading cosign (v2.4.0 minimum, v3.x recommended);
- treats only HTTP 404 as "bundle not published"; any other download error (DNS, TLS, timeout,
  HTTP 403/5xx) aborts instead of silently skipping the signature check;
- refuses an archive whose `loadbench` binary (or its directory) is a symbolic link.

Without `--require-cosign`, a missing `cosign` binary or a missing (404) bundle prints a warning and
the install continues on the HTTPS-only trust path. With `--require-cosign`, either condition
aborts:

```bash
curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh \
  | bash -s -- --require-cosign
```

`install.sh` honours a test-only `LOADBENCH_INSTALL_TEST_BASE_URL` that accepts only local
`file://` URLs and is used by `scripts/test-install-sh.sh`; it changes neither the repository pin
nor the signer identity.

---

## Maintainer Setup

These repository settings are required for the controls above and are not managed by the
workflows themselves:

1. **`production` environment with required reviewers.** Settings → Environments → **New
   environment** → `production` → enable **Required reviewers** and add at least one maintainer.
   Optionally restrict **Deployment branches and tags** to `main`. `release.yml`'s `promote` job (dry runs
   included) and `homebrew` job each wait for this approval. `HOMEBREW_TAP_TOKEN` can be
   stored as an environment secret of `production` so only approved runs can read it.
2. **Dispatch `release.yml` from `main`.** Cosign signatures embed the workflow ref; `install.sh`
   and the commands above only accept `release.yml@refs/heads/main`. `release.yml` fails a
   non-dry-run promotion dispatched from any other ref in the first step of its `resolve` job
   (before any approval or write) and again in the first step of `promote`, and self-verifies
   its signatures after signing.
3. **Private vulnerability reporting.** Settings → Code security → enable **Private vulnerability
   reporting** so the **Report a vulnerability** button is available once the repository is
   public.
4. **Making the repository public** activates attestations and Cosign signing automatically; run a
   `stage.yml` build followed by a `release.yml` dry run (`dry_run: true`) to confirm the signing
   and attestation steps before the first signed production release.
