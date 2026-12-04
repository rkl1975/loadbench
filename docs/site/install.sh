#!/usr/bin/env bash
set -euo pipefail

# loadbench installer script
# Usage:
#   curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash
#   curl -fsSL ... | bash -s -- --version v1.0.0 --install-dir ~/.local/bin
#   curl -fsSL ... | bash -s -- --require-cosign
#
# Verification (see SECURITY.md):
#   1. SHA256SUMS.txt is required. The archive must match its exact line in SHA256SUMS.txt.
#   2. If `cosign` is installed and SHA256SUMS.txt.bundle is published, SHA256SUMS.txt is verified
#      with `cosign verify-blob` against the pinned release.yml@refs/heads/main signer identity.
#      A failed signature verification always aborts the install.
#   3. --require-cosign makes the signature mandatory: a missing cosign binary or a missing
#      SHA256SUMS.txt.bundle aborts the install instead of printing a warning.
#
# The download repository is pinned to rkl1975/loadbench. LOADBENCH_REPO is only honoured
# together with --allow-custom-repo (e.g. for a mirror of the official releases); the cosign
# signer identity stays pinned to the official repository either way.
#
# Test-only: LOADBENCH_INSTALL_TEST_BASE_URL=file:///abs/dir replaces
# https://github.com/<repo>/releases/download with a local directory so scripts/test-install-sh.sh
# can run fully offline. Only file:// URLs are accepted, --version must be explicit, and neither the
# repository pin nor the cosign identity changes.

readonly OFFICIAL_REPO="rkl1975/loadbench"
readonly COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
readonly COSIGN_IDENTITY_REGEXP='^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'

REPO="${OFFICIAL_REPO}"
VERSION="${LOADBENCH_VERSION:-latest}"
INSTALL_DIR="${LOADBENCH_INSTALL_DIR:-}"
ALLOW_CUSTOM_REPO="false"
REQUIRE_COSIGN="false"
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
      --require-cosign      Fail unless SHA256SUMS.txt is verified with cosign (keyless
                            signature by ${OFFICIAL_REPO} release.yml on main)
      --allow-custom-repo   Allow LOADBENCH_REPO=<owner/repo> to override the download
                            repository (the cosign signer identity stays pinned)
  -h, --help                Show this help message

Environment:
  LOADBENCH_VERSION         Same as --version
  LOADBENCH_INSTALL_DIR     Same as --install-dir
  LOADBENCH_REPO            Download repository; rejected unless --allow-custom-repo is passed

Verification:
  The archive is always checked against its exact line in SHA256SUMS.txt (required).
  If cosign is installed and SHA256SUMS.txt.bundle exists, SHA256SUMS.txt is verified with
  cosign verify-blob; a failed verification always aborts. Without --require-cosign a missing
  cosign binary or bundle prints a warning; with it, the install aborts.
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
      REQUIRE_COSIGN="true"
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
    warn "installing from custom repository ${REPO} (--allow-custom-repo); cosign signatures must still come from ${OFFICIAL_REPO}"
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
  local requested="$1"
  if [ -n "${requested}" ] && [ "${requested}" != "latest" ]; then
    case "${requested}" in
      v*) echo "${requested}" ;;
      *)  echo "v${requested}" ;;
    esac
    return 0
  fi

  if [ -n "${TEST_BASE_URL}" ]; then
    echo "error: --version is required with LOADBENCH_INSTALL_TEST_BASE_URL" >&2
    exit 1
  fi

  local api_url="https://api.github.com/repos/${REPO}/releases/latest"
  local api_json tag
  api_json="$(curl -fsSL "${api_url}")"
  tag="$(printf '%s\n' "${api_json}" | awk '
    /"tag_name"[[:space:]]*:/ && !found {
      sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "")
      sub(/".*/, "")
      print
      found=1
    }
  ')"
  if [ -z "${tag}" ]; then
    echo "error: failed to resolve latest release tag from ${api_url}" >&2
    exit 1
  fi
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

# Downloads an optional asset. Returns 0 when downloaded, 2 when the asset does not exist
# (HTTP >= 400, or a missing file:// path in test mode), and aborts on any other failure
# (DNS, TLS, timeouts) so a network fault is never mistaken for "not published".
download_optional() {
  local url="$1" out="$2" rc=0
  curl -fsSL "${url}" -o "${out}" || rc=$?
  case "${rc}" in
    0) return 0 ;;
    22|37)
      rm -f "${out}"
      return 2
      ;;
    *) die "failed to download ${url} (curl exit ${rc})" ;;
  esac
}

verify_sums_signature() {
  local sums="$1" bundle="$2" bundle_url="$3" have_cosign="$4" bundle_rc=0

  download_optional "${bundle_url}" "${bundle}" || bundle_rc=$?

  if [ "${bundle_rc}" -ne 0 ]; then
    if [ "${REQUIRE_COSIGN}" = "true" ]; then
      die "--require-cosign: no signature bundle published at ${bundle_url}"
    fi
    warn "no cosign signature bundle (SHA256SUMS.txt.bundle) for this release; SHA256SUMS.txt is trusted via HTTPS only"
    return 0
  fi

  if [ "${have_cosign}" != "true" ]; then
    # --require-cosign without cosign was already rejected before any download.
    warn "cosign is not installed; SHA256SUMS.txt signature NOT verified. Install cosign or pass --require-cosign (see SECURITY.md)"
    return 0
  fi

  echo "Verifying SHA256SUMS.txt signature with cosign..."
  if ! cosign verify-blob \
    --bundle "${bundle}" \
    --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER}" \
    --certificate-identity-regexp "${COSIGN_IDENTITY_REGEXP}" \
    "${sums}"; then
    die "cosign signature verification of SHA256SUMS.txt FAILED; refusing to install"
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

  local have_cosign="false"
  if command -v cosign >/dev/null 2>&1; then
    have_cosign="true"
  elif [ "${REQUIRE_COSIGN}" = "true" ]; then
    die "--require-cosign was passed but cosign is not installed (see https://docs.sigstore.dev/cosign/system_config/installation/)"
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
  curl -fsSL "${archive_url}" -o "${TMP_DIR}/${archive_name}" \
    || die "failed to download ${archive_url}"
  curl -fsSL "${sums_url}" -o "${sums_file}" \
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

  tar -xzf "${TMP_DIR}/${archive_name}" -C "${TMP_DIR}"
  local extracted_bin="${TMP_DIR}/loadbench-${target}/loadbench"
  if [ ! -f "${extracted_bin}" ]; then
    extracted_bin="${TMP_DIR}/loadbench-${tag}-${target}/loadbench"
  fi
  if [ ! -f "${extracted_bin}" ]; then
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
