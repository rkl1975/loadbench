#!/usr/bin/env bash
set -euo pipefail

# loadbench installer script
# Usage:
#   curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash
#   curl -fsSL ... | bash -s -- --version v1.0.0 --install-dir ~/.local/bin
#   curl -fsSL ... | bash -s -- --allow-unsigned
#
# Verification (see SECURITY.md):
#   1. SHA256SUMS.txt is required. The archive must match its exact line in SHA256SUMS.txt.
#   2. Cosign keyless signature verification of SHA256SUMS.txt against SHA256SUMS.txt.bundle
#      is REQUIRED BY DEFAULT (signer pinned to release.yml@refs/heads/main). cosign v3.0.0 or
#      later is required: a missing cosign binary, an installed cosign older than v3.0.0 (or
#      whose version cannot be determined), or a missing SHA256SUMS.txt.bundle aborts the install
#      before trusting the archive.
#   3. --allow-unsigned opts out of the signature requirement when cosign is missing/too old or
#      a release has no SHA256SUMS.txt.bundle (for example offline installs or releases cut while
#      the repository was private), falling back with a warning to HTTPS + SHA256SUMS.txt. A
#      failed signature verification STILL aborts the install. --require-cosign explicitly names
#      the default fail-closed behavior and cannot be combined with --allow-unsigned.
#   4. Only an HTTP 404 means "SHA256SUMS.txt.bundle is not published"; any other download error
#      (DNS, TLS, timeouts, HTTP 5xx, ...) aborts the install, even with --allow-unsigned.
#
# Hardening: every curl call ignores ~/.curlrc (-q) and is restricted to HTTPS, redirects
# included (--proto '=https' --proto-redir '=https'), and is bounded in time
# (--connect-timeout 20 --max-time 600; a timeout is curl exit 28). Release tags must match
# ^v?[0-9A-Za-z._+-]+$ (no '/', no '..'), and an archive whose binary is a symbolic link is
# rejected.
#
# The download repository is pinned to rkl1975/loadbench. LOADBENCH_REPO is only honoured
# together with --allow-custom-repo, which is meant for mirrors of the official rkl1975/loadbench
# releases: the cosign signer identity stays pinned to the official release workflow, so releases
# signed by a fork fail verification.
#
# Test-only: LOADBENCH_INSTALL_TEST_BASE_URL=file:///abs/dir replaces
# https://github.com/<repo>/releases/download with a local directory so scripts/test-install-sh.sh
# can run fully offline. Only file:// URLs are accepted (curl is then restricted to file://), a
# missing file (curl exit 37) stands in for HTTP 404, --version must be explicit, and neither the
# repository pin nor the cosign identity changes.

readonly OFFICIAL_REPO="rkl1975/loadbench"
readonly COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
readonly COSIGN_IDENTITY_REGEXP='^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'
# Oldest cosign that is trusted to verify the release bundles (MAJOR.MINOR.PATCH).
readonly COSIGN_MIN_VERSION="3.0.0"
# curl time bounds (seconds) for every download.
readonly CURL_CONNECT_TIMEOUT=20
readonly CURL_MAX_TIME=600

REPO="${OFFICIAL_REPO}"
VERSION="${LOADBENCH_VERSION:-latest}"
INSTALL_DIR="${LOADBENCH_INSTALL_DIR:-}"
ALLOW_CUSTOM_REPO="false"
REQUIRE_COSIGN="true"
EXPLICIT_REQUIRE_COSIGN="false"
ALLOW_UNSIGNED="false"
TMP_DIR=""

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<EOF
Usage: install.sh [OPTIONS]

Installs the loadbench binary from the official GitHub releases of ${OFFICIAL_REPO}.

Options:
  -v, --version <TAG>       Release tag to install (default: latest)
  -d, --install-dir <DIR>   Destination directory (default: ~/.local/bin or /usr/local/bin)
      --require-cosign      Require Cosign verification of SHA256SUMS.txt (default;
                            keyless signature by ${OFFICIAL_REPO} release.yml on main)
      --allow-unsigned      Allow checksum-only HTTPS fallback when cosign is missing,
                            older than v${COSIGN_MIN_VERSION}, or SHA256SUMS.txt.bundle
                            is not published (HTTP 404); invalid signatures and other
                            download errors still abort
      --allow-custom-repo   Allow LOADBENCH_REPO=<owner/repo> to override the download
                            repository, for mirrors of the official ${OFFICIAL_REPO}
                            releases (the cosign signer identity stays pinned to the
                            official release workflow, so fork-signed releases fail)
  -h, --help                Show this help message

Environment:
  LOADBENCH_VERSION         Same as --version
  LOADBENCH_INSTALL_DIR     Same as --install-dir
  LOADBENCH_REPO            Download repository; rejected unless --allow-custom-repo is passed

Verification:
  The archive is always checked against its exact line in SHA256SUMS.txt (required).
  By default (or with --require-cosign), SHA256SUMS.txt must also verify with cosign verify-blob
  (cosign v${COSIGN_MIN_VERSION} or later) against SHA256SUMS.txt.bundle: a missing cosign
  binary, a cosign older than v${COSIGN_MIN_VERSION} (or unknown version), or a missing bundle
  aborts the install. Pass --allow-unsigned to permit a checksum-only HTTPS fallback with a
  warning when cosign or the bundle is unavailable. A failed signature verification always aborts,
  even with --allow-unsigned. Only HTTP 404 counts as "bundle not published"; other download
  errors (including timeouts: --connect-timeout ${CURL_CONNECT_TIMEOUT}, --max-time ${CURL_MAX_TIME}) abort.
EOF
}

die() {
  echo "error: $*" >&2
  exit 1
}

warn() {
  echo "warning: $*" >&2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -v|--version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    -d|--install-dir)
      [ "$#" -ge 2 ] || die "--install-dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --require-cosign)
      EXPLICIT_REQUIRE_COSIGN="true"
      REQUIRE_COSIGN="true"
      shift
      ;;
    --allow-unsigned)
      ALLOW_UNSIGNED="true"
      REQUIRE_COSIGN="false"
      shift
      ;;
    --allow-custom-repo)
      ALLOW_CUSTOM_REPO="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "${EXPLICIT_REQUIRE_COSIGN}" = "true" ] && [ "${ALLOW_UNSIGNED}" = "true" ]; then
  die "--require-cosign and --allow-unsigned cannot be used together"
fi

if [ -n "${LOADBENCH_REPO+set}" ]; then
  if [ "${ALLOW_CUSTOM_REPO}" != "true" ]; then
    die "LOADBENCH_REPO is set ('${LOADBENCH_REPO}') but the download repository is pinned to ${OFFICIAL_REPO}.
  Unset LOADBENCH_REPO, or pass --allow-custom-repo to install from a mirror on purpose."
  fi
  case "${LOADBENCH_REPO}" in
    */*/*|*[!A-Za-z0-9._/-]*|*..*|/*|*/|"")
      die "LOADBENCH_REPO must have the form <owner>/<repo> (got '${LOADBENCH_REPO}')"
      ;;
    */*) ;;
    *)
      die "LOADBENCH_REPO must have the form <owner>/<repo> (got '${LOADBENCH_REPO}')"
      ;;
  esac
  REPO="${LOADBENCH_REPO}"
  if [ "${REPO}" != "${OFFICIAL_REPO}" ]; then
    warn "installing from custom repository ${REPO} (--allow-custom-repo): it must mirror the official ${OFFICIAL_REPO} releases; cosign signatures must still come from ${OFFICIAL_REPO}'s release workflow"
  fi
fi

TEST_BASE_URL="${LOADBENCH_INSTALL_TEST_BASE_URL:-}"
if [ -n "${TEST_BASE_URL}" ]; then
  case "${TEST_BASE_URL}" in
    file:///*) ;;
    *) die "LOADBENCH_INSTALL_TEST_BASE_URL is test-only and must be an absolute file:// URL" ;;
  esac
  warn "TEST MODE: downloading release assets from ${TEST_BASE_URL} (LOADBENCH_INSTALL_TEST_BASE_URL)"
fi

# Hardened curl: -q (must come first) ignores ~/.curlrc; only HTTPS is allowed, for redirects too;
# connection and total time are bounded. In test mode the only allowed protocol is file://.
if [ -n "${TEST_BASE_URL}" ]; then
  CURL_PROTO="=file"
else
  CURL_PROTO="=https"
fi

curl_get() {
  curl -q --proto "${CURL_PROTO}" --proto-redir "${CURL_PROTO}" \
    --connect-timeout "${CURL_CONNECT_TIMEOUT}" --max-time "${CURL_MAX_TIME}" "$@"
}

# Prints the installed cosign version as MAJOR.MINOR.PATCH (pre-release/build suffix dropped), or
# nothing when it cannot be determined. `cosign version` prints a "GitVersion:  vX.Y.Z" line.
cosign_version() {
  { cosign version 2>&1 || true; } | awk '
    /^[[:space:]]*GitVersion:/ && !found {
      v = $2
      sub(/^v/, "", v)
      if (match(v, /^[0-9]+\.[0-9]+\.[0-9]+/)) { print substr(v, 1, RLENGTH); found = 1 }
    }
  '
}

# version_at_least <X.Y.Z> <MIN.MIN.MIN>: numeric comparison, true when $1 >= $2.
version_at_least() {
  local i have_part min_part
  local -a have min
  IFS=. read -r -a have <<< "$1"
  IFS=. read -r -a min <<< "$2"
  for i in 0 1 2; do
    have_part=$((10#${have[i]:-0}))
    min_part=$((10#${min[i]:-0}))
    if [ "${have_part}" -gt "${min_part}" ]; then return 0; fi
    if [ "${have_part}" -lt "${min_part}" ]; then return 1; fi
  done
  return 0
}

# Release tags: optional leading v, then [0-9A-Za-z._+-] only (no '/', no '..').
validate_tag() {
  local tag="$1" re='^v?[0-9A-Za-z._+-]+$'
  if [[ ! "${tag}" =~ ${re} ]]; then
    echo "error: invalid release tag '${tag}' (expected ^v?[0-9A-Za-z._+-]+\$)" >&2
    return 1
  fi
  case "${tag}" in
    *..*)
      echo "error: invalid release tag '${tag}' (must not contain '..')" >&2
      return 1
      ;;
  esac
}

detect_os() {
  local uname_s
  uname_s="$(uname -s)"
  case "${uname_s}" in
    Linux)  echo "unknown-linux-musl" ;;
    Darwin) echo "apple-darwin" ;;
    *)
      echo "error: unsupported OS '${uname_s}' (supported: Linux, Darwin)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  local uname_m
  uname_m="$(uname -m)"
  case "${uname_m}" in
    x86_64|amd64)  echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *)
      echo "error: unsupported architecture '${uname_m}' (supported: x86_64, aarch64)" >&2
      exit 1
      ;;
  esac
}

resolve_version() {
  local requested="$1" normalized
  if [ -n "${requested}" ] && [ "${requested}" != "latest" ]; then
    case "${requested}" in
      v*) normalized="${requested}" ;;
      *)  normalized="v${requested}" ;;
    esac
    validate_tag "${normalized}" || exit 1
    echo "${normalized}"
    return 0
  fi

  if [ -n "${TEST_BASE_URL}" ]; then
    echo "error: --version is required with LOADBENCH_INSTALL_TEST_BASE_URL" >&2
    exit 1
  fi

  local latest_url="https://github.com/${REPO}/releases/latest"
  local effective_url lower_effective lower_prefix tag
  effective_url="$(curl_get -fsSLI -o /dev/null -w '%{url_effective}' "${latest_url}")" \
    || { echo "error: failed to resolve latest release from ${latest_url}" >&2; exit 1; }
  lower_effective="$(printf '%s' "${effective_url}" | tr '[:upper:]' '[:lower:]')"
  lower_prefix="$(printf 'https://github.com/%s/releases/tag/' "${REPO}" | tr '[:upper:]' '[:lower:]')"
  case "${lower_effective}" in
    "${lower_prefix}"*) tag="${effective_url:${#lower_prefix}}" ;;
    *)
      echo "error: failed to resolve latest release tag from ${latest_url}" >&2
      exit 1
      ;;
  esac
  tag="${tag%%\?*}"
  tag="${tag%%#*}"
  tag="${tag%/}"
  if [ -z "${tag}" ]; then
    echo "error: failed to resolve latest release tag from ${latest_url}" >&2
    exit 1
  fi
  validate_tag "${tag}" || exit 1
  echo "${tag}"
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is installed; cannot verify checksum" >&2
    exit 1
  fi
}

# Prints the expected sha256 for exactly <name> from a sha256sum-format file
# ("<hex>  <name>" or "<hex> *<name>"). Fails unless exactly one distinct hash matches.
expected_sha256_for() {
  local sums_file="$1" name="$2" matches count
  matches="$(awk -v name="${name}" '
    { sub(/\r$/, "") }
    NF == 2 && ($2 == name || $2 == "*" name) { print tolower($1) }
  ' "${sums_file}" | sort -u)"
  count="$(printf '%s' "${matches}" | grep -c . || true)"
  if [ "${count}" -eq 0 ]; then
    echo "error: SHA256SUMS.txt has no entry for ${name}" >&2
    return 1
  fi
  if [ "${count}" -ne 1 ]; then
    echo "error: SHA256SUMS.txt has conflicting entries for ${name}" >&2
    return 1
  fi
  case "${matches}" in
    *[!0-9a-f]*)
      echo "error: malformed SHA256SUMS.txt entry for ${name}" >&2
      return 1
      ;;
  esac
  if [ "${#matches}" -ne 64 ]; then
    echo "error: malformed SHA256SUMS.txt entry for ${name}" >&2
    return 1
  fi
  echo "${matches}"
}

choose_install_dir() {
  if [ -n "${INSTALL_DIR}" ]; then
    echo "${INSTALL_DIR}"
    return 0
  fi

  if [ "$(id -u)" -eq 0 ] && [ -w "/usr/local/bin" ]; then
    echo "/usr/local/bin"
  else
    echo "${HOME}/.local/bin"
  fi
}

# Downloads an optional asset. Returns 0 when downloaded and 2 when the asset is not published:
# HTTP 404 only (or, in file:// test mode, curl exit 37 "couldn't read file"). Any other failure
# (DNS, TLS, timeouts, HTTP 403/5xx, ...) aborts, so a network or server fault is never mistaken
# for "not published".
download_optional() {
  local url="$1" out="$2" rc=0 code=""
  if [ -n "${TEST_BASE_URL}" ]; then
    curl_get -fsSL "${url}" -o "${out}" || rc=$?
    case "${rc}" in
      0) return 0 ;;
      37)
        rm -f "${out}"
        return 2
        ;;
      *)
        rm -f "${out}"
        die "failed to download ${url} (curl exit ${rc})"
        ;;
    esac
  fi
  code="$(curl_get -sSL -w '%{http_code}' "${url}" -o "${out}")" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    rm -f "${out}"
    die "failed to download ${url} (curl exit ${rc})"
  fi
  case "${code}" in
    200) return 0 ;;
    404)
      rm -f "${out}"
      return 2
      ;;
    *)
      rm -f "${out}"
      die "failed to download ${url} (HTTP ${code})"
      ;;
  esac
}

# have_cosign: "true" (usable), "missing" (not on PATH) or "too-old:<version or 'unknown'>".
verify_sums_signature() {
  local sums="$1" bundle="$2" bundle_url="$3" have_cosign="$4" bundle_rc=0

  download_optional "${bundle_url}" "${bundle}" || bundle_rc=$?

  if [ "${bundle_rc}" -ne 0 ]; then
    if [ "${REQUIRE_COSIGN}" = "true" ]; then
      die "no cosign signature bundle (SHA256SUMS.txt.bundle) published at ${bundle_url}.
  Releases cut while the repository was private carry no Cosign bundles. Install a signed
  release, or pass --allow-unsigned to intentionally fall back to HTTPS + SHA256SUMS.txt only."
    fi
    warn "no cosign signature bundle (SHA256SUMS.txt.bundle) for this release; proceeding because --allow-unsigned was passed (SHA256SUMS.txt is trusted via HTTPS only)"
    return 0
  fi

  case "${have_cosign}" in
    true) ;;
    too-old:*)
      # Default/--require-cosign mode with an unusable cosign was already rejected before download.
      warn "cosign ${have_cosign#too-old:} is older than v${COSIGN_MIN_VERSION} (or its version is unknown); proceeding because --allow-unsigned was passed and SHA256SUMS.txt signature was NOT verified. Upgrade cosign to v${COSIGN_MIN_VERSION} or later (see SECURITY.md)"
      return 0
      ;;
    *)
      # Default/--require-cosign mode without cosign was already rejected before download.
      warn "cosign is not installed; proceeding because --allow-unsigned was passed and SHA256SUMS.txt signature was NOT verified. Install cosign v${COSIGN_MIN_VERSION} or later (see SECURITY.md)"
      return 0
      ;;
  esac

  echo "Verifying SHA256SUMS.txt signature with cosign..."
  if ! cosign verify-blob \
    --bundle "${bundle}" \
    --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER}" \
    --certificate-identity-regexp "${COSIGN_IDENTITY_REGEXP}" \
    "${sums}"; then
    die "cosign signature verification of SHA256SUMS.txt FAILED; refusing to install.
  Treat this as a possible tampering signal. If the release is genuine, your cosign may not read
  this bundle format: upgrade cosign (v${COSIGN_MIN_VERSION} or later is required; latest
  recommended) and retry, or verify manually (see SECURITY.md)."
  fi
  echo "Signature verified (signer: ${OFFICIAL_REPO} release.yml@refs/heads/main)."
}

main() {
  if ! command -v curl >/dev/null 2>&1; then
    die "curl is required"
  fi
  if ! command -v tar >/dev/null 2>&1; then
    die "tar is required"
  fi

  local have_cosign="missing" cosign_ver=""
  if command -v cosign >/dev/null 2>&1; then
    cosign_ver="$(cosign_version)"
    if [ -n "${cosign_ver}" ] && version_at_least "${cosign_ver}" "${COSIGN_MIN_VERSION}"; then
      have_cosign="true"
    else
      have_cosign="too-old:${cosign_ver:-unknown}"
      if [ "${REQUIRE_COSIGN}" = "true" ]; then
        die "cosign verification is required by default, but the installed cosign (version ${cosign_ver:-unknown}) is older than v${COSIGN_MIN_VERSION} or its version cannot be determined. Upgrade cosign (https://docs.sigstore.dev/cosign/system_config/installation/), or pass --allow-unsigned to intentionally fall back to HTTPS + SHA256SUMS.txt only."
      fi
    fi
  elif [ "${REQUIRE_COSIGN}" = "true" ]; then
    die "cosign verification is required by default, but cosign is not installed (v${COSIGN_MIN_VERSION} or later is required). Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/), or pass --allow-unsigned to intentionally fall back to HTTPS + SHA256SUMS.txt only."
  fi

  local os arch target tag dest_dir
  os="$(detect_os)"
  arch="$(detect_arch)"
  target="${arch}-${os}"
  tag="$(resolve_version "${VERSION}")"
  dest_dir="$(choose_install_dir)"

  local archive_name="loadbench-${tag}-${target}.tar.gz"
  local base_url="https://github.com/${REPO}/releases/download/${tag}"
  if [ -n "${TEST_BASE_URL}" ]; then
    base_url="${TEST_BASE_URL%/}/${tag}"
  fi
  local archive_url="${base_url}/${archive_name}"
  local sums_url="${base_url}/SHA256SUMS.txt"
  local bundle_url="${base_url}/SHA256SUMS.txt.bundle"

  TMP_DIR="$(mktemp -d)"
  local sums_file="${TMP_DIR}/SHA256SUMS.txt"

  echo "Downloading loadbench ${tag} (${target})..."
  curl_get -fsSL "${archive_url}" -o "${TMP_DIR}/${archive_name}" \
    || die "failed to download ${archive_url}"
  curl_get -fsSL "${sums_url}" -o "${sums_file}" \
    || die "failed to download required checksum file ${sums_url}"

  verify_sums_signature "${sums_file}" "${sums_file}.bundle" "${bundle_url}" "${have_cosign}"

  local expected_sha actual_sha
  expected_sha="$(expected_sha256_for "${sums_file}" "${archive_name}")" || exit 1
  actual_sha="$(compute_sha256 "${TMP_DIR}/${archive_name}")"

  if [ "${expected_sha}" != "${actual_sha}" ]; then
    echo "error: SHA256 checksum mismatch for ${archive_name}" >&2
    echo "  expected: ${expected_sha}" >&2
    echo "  actual:   ${actual_sha}" >&2
    exit 1
  fi
  echo "Checksum verified against SHA256SUMS.txt (${actual_sha})."

  local extract_dir="${TMP_DIR}/extract"
  mkdir -p "${extract_dir}"
  tar -xzf "${TMP_DIR}/${archive_name}" -C "${extract_dir}"
  # Tag-agnostic layout first, then the legacy loadbench-<tag>-<target>/ layout. A symlinked
  # directory or binary is rejected instead of followed.
  local extracted_bin="" candidate_dir
  for candidate_dir in "${extract_dir}/loadbench-${target}" "${extract_dir}/loadbench-${tag}-${target}"; do
    if [ -L "${candidate_dir}" ] || [ -L "${candidate_dir}/loadbench" ]; then
      die "refusing to install: ${candidate_dir#"${extract_dir}/"}/loadbench in the archive is a symbolic link"
    fi
    if [ -f "${candidate_dir}/loadbench" ]; then
      extracted_bin="${candidate_dir}/loadbench"
      break
    fi
  done
  if [ -z "${extracted_bin}" ]; then
    die "binary not found in archive for ${target}"
  fi

  mkdir -p "${dest_dir}"
  install -m 0755 "${extracted_bin}" "${dest_dir}/loadbench"

  echo "Installed loadbench to ${dest_dir}/loadbench"
  case ":${PATH:-}:" in
    *":${dest_dir}:"*) ;;
    *)
      echo "Note: ${dest_dir} is not in your PATH. Add it with:"
      echo "  export PATH=\"${dest_dir}:\$PATH\""
      ;;
  esac
}

main "$@"
