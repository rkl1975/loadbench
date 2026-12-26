#!/usr/bin/env bash
# Offline regression tests for install.sh (no network access required).
#
# Builds fake releases under a temp dir and points install.sh at them, two ways:
#   * through the test-only LOADBENCH_INSTALL_TEST_BASE_URL=file://... hook (real curl, file://);
#   * through a fake `curl` on PATH that serves the same files for the real
#     https://github.com/... release and redirect URLs, so the production HTTPS code
#     path (HTTP status handling, curl hardening flags, latest-tag resolution) runs offline too.
# The repository pin (LOADBENCH_REPO rejection) and the cosign signer identity are exercised
# unchanged; cosign itself is replaced by a stub that reports a configurable `cosign version`
# (FAKE_COSIGN_VERSION, default v3.1.5) and records its verify-blob arguments, and removed from
# PATH for the "cosign not installed" cases.
#
# Usage: scripts/test-install-sh.sh
#        INSTALL_BASH=/bin/bash scripts/test-install-sh.sh   # run install.sh under another bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT}/install.sh"
INSTALL_BASH="${INSTALL_BASH:-bash}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PASS=0
FAIL=0
TAG="v9.9.9-test"
EXPECTED_ISSUER="https://token.actions.githubusercontent.com"
EXPECTED_IDENTITY='^https://github\.com/rkl1975/loadbench/\.github/workflows/release\.yml@refs/heads/main$'

case "$(uname -s)" in
  Linux) OS="unknown-linux-musl" ;;
  Darwin) OS="apple-darwin" ;;
  *) echo "unsupported OS for this test" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "unsupported arch for this test" >&2; exit 1 ;;
esac
TARGET="${ARCH}-${OS}"
ARCHIVE="loadbench-${TAG}-${TARGET}.tar.gz"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# PATH without any cosign binary.
NOCOSIGN_PATH=""
IFS=':' read -r -a PATH_DIRS <<< "${PATH}"
for dir in "${PATH_DIRS[@]}"; do
  [ -n "${dir}" ] || continue
  [ -x "${dir}/cosign" ] && continue
  NOCOSIGN_PATH="${NOCOSIGN_PATH:+${NOCOSIGN_PATH}:}${dir}"
done

# Stub cosign. `cosign version` prints a release-utils style banner with a
# "GitVersion:    <FAKE_COSIGN_VERSION>" line (v3.1.5 when unset; an empty value stays empty) and
# is not logged; any other call records its argv (one per line) in FAKE_COSIGN_LOG and exits with
# FAKE_COSIGN_RC.
FAKE_COSIGN_DIR="${WORK}/fake-cosign"
mkdir -p "${FAKE_COSIGN_DIR}"
cat > "${FAKE_COSIGN_DIR}/cosign" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "version" ]; then
  printf '  ______   ______\ncosign: A tool for Container Signing, Verification and Storage in an OCI registry.\n\n'
  printf 'GitVersion:    %s\nGitCommit:     0000000\nGitTreeState:  clean\n' "${FAKE_COSIGN_VERSION-v3.1.5}"
  exit 0
fi
printf '%s\n' "$@" > "${FAKE_COSIGN_LOG:?}"
exit "${FAKE_COSIGN_RC:-0}"
EOF
chmod +x "${FAKE_COSIGN_DIR}/cosign"
COSIGN_PATH="${FAKE_COSIGN_DIR}:${NOCOSIGN_PATH}"

# Stub curl for the HTTPS code path. Appends its argv (one call per line) to FAKE_CURL_LOG and
# serves https://github.com/<owner>/<repo>/releases/download/<tag>/<name> from
# ${FAKE_CURL_ROOT}/<tag>/<name> and the latest-release redirect from ${FAKE_CURL_ROOT}/latest_tag.
# Missing files answer HTTP 404. FAKE_CURL_CODE_FOR=<name> + FAKE_CURL_CODE=<code> answers that
# asset with another HTTP status; FAKE_CURL_RC_FOR=<name> + FAKE_CURL_RC=<n> fails it with curl
# exit <n> (DNS/TLS/timeout stand-in).
FAKE_CURL_DIR="${WORK}/fake-curl"
mkdir -p "${FAKE_CURL_DIR}"
cat > "${FAKE_CURL_DIR}/curl" <<'CURL_STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_CURL_LOG:?}"
fail=false out="" wfmt="" url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2; continue ;;
    -w) wfmt="$2"; shift 2; continue ;;
    --proto|--proto-redir|--connect-timeout|--max-time) shift 2; continue ;;
    --*) ;;
    -*f*) fail=true ;;
    *://*) url="$1" ;;
  esac
  shift
done
case "${url}" in
  https://github.com/*/releases/latest)
    name="latest_tag"
    src="${FAKE_CURL_ROOT:?}/latest_tag"
    if [ ! -f "${src}" ]; then
      echo "curl: (22) The requested URL returned error: 404" >&2
      exit 22
    fi
    if [ -n "${wfmt}" ]; then
      tag="$(cat "${src}")"
      printf 'https://github.com/rkl1975/loadbench/releases/tag/%s' "${tag}"
    fi
    exit 0
    ;;
  https://github.com/*/releases/download/*)
    rest="${url#https://github.com/*/releases/download/}"
    name="${rest##*/}"
    src="${FAKE_CURL_ROOT:?}/${rest}"
    ;;
  *)
    echo "curl: (6) fake curl: unexpected URL ${url}" >&2
    exit 6
    ;;
esac
if [ "${name}" = "${FAKE_CURL_RC_FOR:-}" ]; then
  echo "curl: (${FAKE_CURL_RC:?}) simulated network failure" >&2
  exit "${FAKE_CURL_RC}"
fi
code=200
if [ "${name}" = "${FAKE_CURL_CODE_FOR:-}" ]; then
  code="${FAKE_CURL_CODE:?}"
elif [ ! -f "${src}" ]; then
  code=404
fi
if [ "${code}" != "200" ] && [ "${fail}" = "true" ]; then
  if [ -n "${wfmt}" ]; then printf '%s' "${code}"; fi
  echo "curl: (22) The requested URL returned error: ${code}" >&2
  exit 22
fi
if [ "${code}" = "200" ]; then body="${src}"; else body=""; fi
if [ -n "${out}" ] && [ "${out}" != "-" ]; then
  if [ -n "${body}" ]; then cp "${body}" "${out}"; else printf 'error %s\n' "${code}" > "${out}"; fi
else
  if [ -n "${body}" ]; then cat "${body}"; else printf 'error %s\n' "${code}"; fi
fi
if [ -n "${wfmt}" ]; then printf '%s' "${code}"; fi
exit 0
CURL_STUB
chmod +x "${FAKE_CURL_DIR}/curl"
HTTPS_PATH="${FAKE_CURL_DIR}:${NOCOSIGN_PATH}"
HTTPS_COSIGN_PATH="${FAKE_CURL_DIR}:${FAKE_COSIGN_DIR}:${NOCOSIGN_PATH}"

# make_release <name> <layout: new|legacy|symlink-bin|symlink-dir> -> prints file:// base URL
make_release() {
  local name="$1" layout="$2" rel src inner
  rel="${WORK}/rel-${name}"
  src="${WORK}/src-${name}"
  mkdir -p "${rel}/${TAG}" "${src}"
  if [ "${layout}" = "legacy" ]; then
    inner="loadbench-${TAG}-${TARGET}"
  else
    inner="loadbench-${TARGET}"
  fi
  case "${layout}" in
    symlink-bin)
      # loadbench-<target>/loadbench -> /bin/sh
      mkdir -p "${src}/${inner}"
      ln -s /bin/sh "${src}/${inner}/loadbench"
      tar -czf "${rel}/${TAG}/${ARCHIVE}" -C "${src}" "${inner}"
      ;;
    symlink-dir)
      # loadbench-<target> -> real/ (which holds a regular loadbench file)
      mkdir -p "${src}/real"
      printf '#!/bin/sh\necho "fake loadbench %s"\n' "${name}" > "${src}/real/loadbench"
      chmod +x "${src}/real/loadbench"
      ln -s real "${src}/${inner}"
      tar -czf "${rel}/${TAG}/${ARCHIVE}" -C "${src}" real "${inner}"
      ;;
    *)
      mkdir -p "${src}/${inner}"
      printf '#!/bin/sh\necho "fake loadbench %s"\n' "${name}" > "${src}/${inner}/loadbench"
      chmod +x "${src}/${inner}/loadbench"
      tar -czf "${rel}/${TAG}/${ARCHIVE}" -C "${src}" "${inner}"
      ;;
  esac
  # Decoy entries first: the installer must match the exact file name, not the first line.
  {
    printf '%064d  loadbench-%s-other-target.tar.gz\n' 0 "${TAG}"
    printf '%064d  x%s\n' 1 "${ARCHIVE}"
    printf '%s  %s\n' "$(sha256_of "${rel}/${TAG}/${ARCHIVE}")" "${ARCHIVE}"
  } > "${rel}/${TAG}/SHA256SUMS.txt"
  echo "file://${rel}"
}

LAST_OUT=""
LAST_RC=0
# run_install <case-dir> <path> [env assignments...] -- [install.sh args...]
run_install() {
  local case_dir="$1" path="$2"
  shift 2
  local envs=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
    envs+=("$1")
    shift
  done
  [ "$#" -gt 0 ] && shift
  mkdir -p "${case_dir}/home"
  LAST_RC=0
  LAST_OUT="$(env -i HOME="${case_dir}/home" PATH="${path}" \
    FAKE_COSIGN_LOG="${case_dir}/cosign.log" \
    FAKE_CURL_LOG="${case_dir}/curl.log" \
    ${envs[@]+"${envs[@]}"} \
    "${INSTALL_BASH}" "${INSTALL_SH}" "$@" 2>&1)" || LAST_RC=$?
}

check() {
  local desc="$1" cond="$2"
  if [ "${cond}" = "true" ]; then
    PASS=$((PASS + 1))
    echo "ok   - ${desc}"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL - ${desc}"
    echo "       rc=${LAST_RC}"
    printf '%s\n' "${LAST_OUT}" | sed 's/^/       | /'
  fi
}

rc_is() { [ "${LAST_RC}" -eq "$1" ] && echo true || echo false; }
out_has() { printf '%s' "${LAST_OUT}" | grep -Fq -- "$1" && echo true || echo false; }
installed() { [ -x "$1/bin/loadbench" ] && echo true || echo false; }
not_installed() { [ ! -e "$1/bin/loadbench" ] && echo true || echo false; }
log_has_line() { [ -f "$1/cosign.log" ] && grep -Fxq -- "$2" "$1/cosign.log" && echo true || echo false; }
cosign_not_run() { [ ! -e "$1/cosign.log" ] && echo true || echo false; }
# Every fake-curl call started with the hardening flags (-q first, HTTPS-only incl. redirects)
# and the time bounds.
curl_hardened() {
  [ -s "$1/curl.log" ] \
    && ! grep -vq -- '^-q --proto =https --proto-redir =https --connect-timeout 20 --max-time 600 ' "$1/curl.log" \
    && echo true || echo false
}

n=0
next_case() {
  n=$((n + 1))
  CASE="${WORK}/case-${n}"
  mkdir -p "${CASE}"
}

# ---------------------------------------------------------------------------------------------
next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --help
check "--help exits 0" "$(rc_is 0)"
check "--help documents --require-cosign" "$(out_has "--require-cosign")"
check "--help documents --allow-unsigned" "$(out_has "--allow-unsigned")"
check "--help documents default Cosign requirement" "$(out_has "By default (or with --require-cosign)")"
check "--help documents --allow-custom-repo" "$(out_has "--allow-custom-repo")"
check "--help scopes --allow-custom-repo to mirrors of the official releases" "$(out_has "for mirrors of the official rkl1975/loadbench")"
check "--help states the minimum cosign version" "$(out_has "cosign v3.0.0 or later")"
check "--help states the curl time bounds" "$(out_has "--connect-timeout 20, --max-time 600")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --bogus
check "unknown argument is rejected" "$(rc_is 1)"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --require-cosign --allow-unsigned --version "${TAG}"
check "--require-cosign + --allow-unsigned conflict fails" "$(rc_is 1)"
check "--require-cosign + --allow-unsigned conflict explained" "$(out_has "cannot be used together")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --allow-unsigned --require-cosign --version "${TAG}"
check "--allow-unsigned + --require-cosign conflict fails" "$(rc_is 1)"
check "--allow-unsigned + --require-cosign conflict explained" "$(out_has "cannot be used together")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_REPO=evil/loadbench -- --version "${TAG}"
check "LOADBENCH_REPO without --allow-custom-repo is a hard error" "$(rc_is 1)"
check "LOADBENCH_REPO rejection explains --allow-custom-repo" "$(out_has "--allow-custom-repo")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_REPO= -- --version "${TAG}"
check "empty-but-set LOADBENCH_REPO without the flag is a hard error" "$(rc_is 1)"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_REPO='a/b/c' -- --allow-custom-repo --version "${TAG}"
check "malformed LOADBENCH_REPO is rejected even with --allow-custom-repo" "$(rc_is 1)"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --version "${TAG}"
check "default mode without cosign installed fails" "$(rc_is 1)"
check "default mode failure names cosign" "$(out_has "cosign is not installed")"
check "default mode failure suggests --allow-unsigned" "$(out_has "--allow-unsigned")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --require-cosign --version "${TAG}"
check "--require-cosign without cosign installed fails" "$(rc_is 1)"
check "--require-cosign failure names cosign" "$(out_has "cosign is not installed")"
check "--require-cosign failure suggests --allow-unsigned" "$(out_has "--allow-unsigned")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL=https://example.invalid/x -- --version "${TAG}"
check "test base URL must be file://" "$(rc_is 1)"

# Release tag validation happens before any download.
for bad_tag in "../../etc" "v1/2" "v1..2" "v1 2" "v1;id" "$(printf 'v1\nv2')"; do
  next_case
  run_install "${CASE}" "${NOCOSIGN_PATH}" -- --allow-unsigned --version "${bad_tag}" --install-dir "${CASE}/bin"
  check "invalid --version $(printf '%q' "${bad_tag}") is rejected" "$(rc_is 1)"
  check "invalid --version $(printf '%q' "${bad_tag}") is reported" "$(out_has "invalid release tag")"
done

next_case
BASE="$(make_release happy new)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --allow-unsigned --install-dir "${CASE}/bin"
check "test base URL requires an explicit --version" "$(rc_is 1)"

# ---------------------------------------------------------------------------------------------
# Checksum & archive hardening tests (explicit --allow-unsigned for unsigned fixtures).
next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "--allow-unsigned (no cosign, no bundle) installs" "$(rc_is 0)"
check "--allow-unsigned binary is executable" "$(installed "${CASE}")"
check "--allow-unsigned warns about the missing bundle" "$(out_has "no cosign signature bundle")"
check "--allow-unsigned warning names the opt-out flag" "$(out_has "--allow-unsigned")"
check "checksum matched the exact SHA256SUMS.txt line (decoys first)" "$(out_has "Checksum verified against SHA256SUMS.txt")"
if [ -x "${CASE}/bin/loadbench" ]; then
  check "installed binary is the archive payload" "$( [ "$("${CASE}/bin/loadbench")" = "fake loadbench happy" ] && echo true || echo false)"
fi

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --allow-unsigned --version "${TAG#v}" --install-dir "${CASE}/bin"
check "--version without the leading v is normalized and installs" "$(rc_is 0)"

next_case
mkdir -p "${CASE}/home"
printf 'range = 999999-1000000\n' > "${CASE}/home/.curlrc"
control_rc=0
HOME="${CASE}/home" curl -fsSL "${BASE}/${TAG}/SHA256SUMS.txt" -o /dev/null 2>/dev/null || control_rc=$?
check "control: a ~/.curlrc range breaks plain curl" "$( [ "${control_rc}" -ne 0 ] && echo true || echo false)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "a HOME .curlrc is ignored (curl -q)" "$(rc_is 0)"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" LOADBENCH_REPO=rkl1975/loadbench -- --allow-unsigned --allow-custom-repo --version "${TAG}" --install-dir "${CASE}/bin"
check "LOADBENCH_REPO with --allow-custom-repo is accepted" "$(rc_is 0)"

next_case
BASE_LEGACY="$(make_release legacy legacy)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_LEGACY}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "legacy loadbench-<tag>-<target>/ archive layout still installs" "$(rc_is 0)"
check "legacy layout binary installed" "$(installed "${CASE}")"

next_case
BASE_SYMBIN="$(make_release symbin symlink-bin)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SYMBIN}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "symlinked binary in the archive is rejected" "$(rc_is 1)"
check "symlinked binary rejection is reported" "$(out_has "is a symbolic link")"
check "symlinked binary installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_SYMDIR="$(make_release symdir symlink-dir)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SYMDIR}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "symlinked binary directory in the archive is rejected" "$(rc_is 1)"
check "symlinked directory installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_BAD="$(make_release mismatch new)"
printf 'tamper' >> "${BASE_BAD#file://}/${TAG}/${ARCHIVE}"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_BAD}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "checksum mismatch fails" "$(rc_is 1)"
check "checksum mismatch reported" "$(out_has "SHA256 checksum mismatch")"
check "checksum mismatch installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_NOSUMS="$(make_release nosums new)"
rm "${BASE_NOSUMS#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_NOSUMS}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "missing SHA256SUMS.txt fails" "$(rc_is 1)"
check "missing SHA256SUMS.txt installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_NOLINE="$(make_release noline new)"
grep -v " ${ARCHIVE}\$" "${BASE_NOLINE#file://}/${TAG}/SHA256SUMS.txt" > "${WORK}/sums.tmp"
mv "${WORK}/sums.tmp" "${BASE_NOLINE#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_NOLINE}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "SHA256SUMS.txt without an entry for the archive fails" "$(rc_is 1)"
check "missing entry reported" "$(out_has "has no entry for ${ARCHIVE}")"

next_case
BASE_DUP="$(make_release dup new)"
printf '%064d  %s\n' 7 "${ARCHIVE}" >> "${BASE_DUP#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_DUP}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "conflicting SHA256SUMS.txt entries fail" "$(rc_is 1)"

# ---------------------------------------------------------------------------------------------
BASE_SIGNED="$(make_release signed new)"
printf 'fake-bundle\n' > "${BASE_SIGNED#file://}/${TAG}/SHA256SUMS.txt.bundle"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "default mode + cosign + bundle installs when verification passes" "$(rc_is 0)"
check "default mode invokes cosign verify-blob" "$(log_has_line "${CASE}" "verify-blob")"
check "default mode pins OIDC issuer" "$(log_has_line "${CASE}" "${EXPECTED_ISSUER}")"
check "default mode pins certificate identity regexp" "$(log_has_line "${CASE}" "${EXPECTED_IDENTITY}")"
check "default mode passes --certificate-identity-regexp" "$(log_has_line "${CASE}" "--certificate-identity-regexp")"
check "default mode passes --bundle" "$(log_has_line "${CASE}" "--bundle")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
check "cosign + bundle + --require-cosign installs when verification passes" "$(rc_is 0)"
check "cosign invoked as verify-blob" "$(log_has_line "${CASE}" "verify-blob")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=0 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "--allow-unsigned still verifies when cosign and bundle are present" "$(rc_is 0)"
check "--allow-unsigned invokes cosign verify-blob when available" "$(log_has_line "${CASE}" "verify-blob")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=1 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "failed cosign verification aborts in default mode" "$(rc_is 1)"
check "failed cosign verification installs nothing" "$(not_installed "${CASE}")"
check "failed cosign verification suggests upgrading cosign (>= v3.0.0)" "$(out_has "v3.0.0 or later is required")"
check "failed cosign verification is flagged as a possible tampering signal" "$(out_has "possible tampering signal")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=1 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "failed cosign verification STILL aborts with --allow-unsigned" "$(rc_is 1)"
check "failed cosign verification with --allow-unsigned installs nothing" "$(not_installed "${CASE}")"
check "failed cosign verification with --allow-unsigned flags tampering" "$(out_has "possible tampering signal")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" LOADBENCH_REPO=someone/mirror FAKE_COSIGN_RC=0 -- --allow-custom-repo --version "${TAG}" --install-dir "${CASE}/bin"
check "custom repo keeps the pinned cosign identity" "$(log_has_line "${CASE}" "${EXPECTED_IDENTITY}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "default mode with a missing bundle fails" "$(rc_is 1)"
check "default mode missing bundle suggests --allow-unsigned" "$(out_has "--allow-unsigned")"
check "default mode missing bundle installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
check "--require-cosign with a missing bundle fails" "$(rc_is 1)"
check "--require-cosign missing bundle installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" FAKE_COSIGN_RC=0 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "cosign installed + missing bundle + --allow-unsigned warns and installs" "$(rc_is 0)"
check "missing bundle warning printed" "$(out_has "no cosign signature bundle")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "bundle present but cosign missing + --allow-unsigned warns and installs" "$(rc_is 0)"
check "cosign-missing warning printed" "$(out_has "cosign is not installed")"

# Minimum cosign version (v3.0.0): older or unidentifiable cosign fails by default and warns
# only with --allow-unsigned.
for old_ver in v2.4.1 v2.99.99 v1.13.6; do
  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${old_ver}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
  check "cosign ${old_ver} (< v3.0.0) in default mode fails" "$(rc_is 1)"
  check "cosign ${old_ver} default failure names the minimum" "$(out_has "is older than v3.0.0")"
  check "cosign ${old_ver} default failure suggests --allow-unsigned" "$(out_has "--allow-unsigned")"
  check "cosign ${old_ver} default failure installs nothing" "$(not_installed "${CASE}")"
  check "cosign ${old_ver} default failure never runs verify-blob" "$(cosign_not_run "${CASE}")"

  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${old_ver}" FAKE_COSIGN_RC=0 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
  check "cosign ${old_ver} (< v3.0.0) with --allow-unsigned warns and installs" "$(rc_is 0)"
  check "cosign ${old_ver} is reported as too old" "$(out_has "cosign ${old_ver#v} is older than v3.0.0")"
  check "cosign ${old_ver} is not used for verification" "$(cosign_not_run "${CASE}")"

  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${old_ver}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
  check "cosign ${old_ver} + --require-cosign fails" "$(rc_is 1)"
  check "cosign ${old_ver} + --require-cosign names the minimum" "$(out_has "is older than v3.0.0")"
  check "cosign ${old_ver} + --require-cosign installs nothing" "$(not_installed "${CASE}")"
  check "cosign ${old_ver} + --require-cosign never runs verify-blob" "$(cosign_not_run "${CASE}")"
done

for bad_ver in devel "(devel)" ""; do
  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${bad_ver}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
  check "unidentifiable cosign version '${bad_ver}' in default mode fails" "$(rc_is 1)"
  check "unidentifiable cosign version '${bad_ver}' default mode is reported as unknown" "$(out_has "(version unknown)")"
  check "unidentifiable cosign version '${bad_ver}' default mode suggests --allow-unsigned" "$(out_has "--allow-unsigned")"

  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${bad_ver}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
  check "unidentifiable cosign version '${bad_ver}' + --require-cosign fails" "$(rc_is 1)"
  check "unidentifiable cosign version '${bad_ver}' is reported as unknown" "$(out_has "(version unknown)")"

  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${bad_ver}" FAKE_COSIGN_RC=0 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
  check "unidentifiable cosign version '${bad_ver}' with --allow-unsigned warns and installs" "$(rc_is 0)"
  check "unidentifiable cosign version '${bad_ver}' is not used for verification" "$(cosign_not_run "${CASE}")"
done

for ok_ver in v3.0.0 3.0.1 v3.1.5 v10.0.0 v3.0.0-rc.1; do
  next_case
  run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_VERSION="${ok_ver}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
  check "cosign ${ok_ver} (>= v3.0.0) in default mode verifies and installs" "$(rc_is 0)"
  check "cosign ${ok_ver} is used as verify-blob" "$(log_has_line "${CASE}" "verify-blob")"
done

# ---------------------------------------------------------------------------------------------
# Production HTTPS code path (fake curl on PATH; no LOADBENCH_INSTALL_TEST_BASE_URL).
ROOT_HAPPY="${BASE#file://}"
ROOT_SIGNED="${BASE_SIGNED#file://}"

next_case
run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "https: default mode without cosign fails before any download" "$(rc_is 1)"
check "https: default mode without cosign makes no curl call" "$( [ ! -e "${CASE}/curl.log" ] && echo true || echo false)"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "https: default mode with bundle 404 fails" "$(rc_is 1)"
check "https: default mode with bundle 404 installs nothing" "$(not_installed "${CASE}")"
check "https: default mode with bundle 404 suggests --allow-unsigned" "$(out_has "--allow-unsigned")"

next_case
run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "https: --allow-unsigned (bundle 404) installs" "$(rc_is 0)"
check "https: HTTP 404 bundle means 'not published' (warning)" "$(out_has "no cosign signature bundle")"
check "https: no TEST MODE banner on the production path" "$( [ "$(out_has "TEST MODE")" = false ] && echo true || echo false)"
check "https: every curl call uses -q --proto =https --proto-redir =https + time bounds" "$(curl_hardened "${CASE}")"

for code in 500 403 401; do
  next_case
  run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" FAKE_CURL_CODE_FOR=SHA256SUMS.txt.bundle FAKE_CURL_CODE="${code}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
  check "https: bundle HTTP ${code} aborts even with --allow-unsigned" "$(rc_is 1)"
  check "https: bundle HTTP ${code} is reported" "$(out_has "(HTTP ${code})")"
  check "https: bundle HTTP ${code} installs nothing" "$(not_installed "${CASE}")"
done

for rc in 6 7 28 35; do
  next_case
  run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" FAKE_CURL_RC_FOR=SHA256SUMS.txt.bundle FAKE_CURL_RC="${rc}" -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
  check "https: bundle curl exit ${rc} (network/TLS) aborts even with --allow-unsigned" "$(rc_is 1)"
  check "https: bundle curl exit ${rc} is reported" "$(out_has "curl exit ${rc}")"
  check "https: bundle curl exit ${rc} installs nothing" "$(not_installed "${CASE}")"
done

next_case
run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" FAKE_CURL_CODE_FOR=SHA256SUMS.txt FAKE_CURL_CODE=404 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "https: missing SHA256SUMS.txt (404) fails" "$(rc_is 1)"
check "https: missing SHA256SUMS.txt installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_SIGNED}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "https: signed release installs in default mode" "$(rc_is 0)"
check "https: cosign invoked as verify-blob" "$(log_has_line "${CASE}" "verify-blob")"
check "https: signed path also uses hardened curl" "$(curl_hardened "${CASE}")"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_SIGNED}" FAKE_COSIGN_RC=1 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "https: failed cosign verification aborts even with --allow-unsigned" "$(rc_is 1)"
check "https: failed cosign verification installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_SIGNED}" FAKE_COSIGN_VERSION=v2.4.1 FAKE_COSIGN_RC=0 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "https: cosign v2.4.1 with --allow-unsigned warns and installs" "$(rc_is 0)"
check "https: cosign v2.4.1 is not used for verification" "$(cosign_not_run "${CASE}")"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_SIGNED}" FAKE_COSIGN_VERSION=v2.4.1 FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "https: cosign v2.4.1 in default mode fails" "$(rc_is 1)"
check "https: cosign v2.4.1 in default mode fails before any download" "$( [ ! -e "${CASE}/curl.log" ] && echo true || echo false)"

next_case
run_install "${CASE}" "${HTTPS_COSIGN_PATH}" FAKE_CURL_ROOT="${ROOT_SIGNED}" FAKE_COSIGN_VERSION=v2.4.1 FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
check "https: cosign v2.4.1 + --require-cosign fails" "$(rc_is 1)"
check "https: cosign v2.4.1 + --require-cosign fails before any download" "$( [ ! -e "${CASE}/curl.log" ] && echo true || echo false)"

next_case
run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_HAPPY}" FAKE_CURL_RC_FOR="${ARCHIVE}" FAKE_CURL_RC=28 -- --allow-unsigned --version "${TAG}" --install-dir "${CASE}/bin"
check "https: archive download timeout (curl exit 28) aborts" "$(rc_is 1)"
check "https: archive download timeout installs nothing" "$(not_installed "${CASE}")"

# Latest-release resolution through the (fake) GitHub redirect URL, including tag validation.
ROOT_LATEST="${WORK}/rel-latest-root"
cp -R "${ROOT_HAPPY}" "${ROOT_LATEST}"
printf '%s' "${TAG}" > "${ROOT_LATEST}/latest_tag"

next_case
run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_LATEST}" -- --allow-unsigned --install-dir "${CASE}/bin"
check "https: latest resolves through the redirect URL and installs" "$(rc_is 0)"
check "https: latest install is the archive payload" "$(installed "${CASE}")"
check "https: redirect lookup uses hardened curl" "$(curl_hardened "${CASE}")"

for bad_tag in "../../evil" "v1/2" "v1..2"; do
  ROOT_BADLATEST="${WORK}/rel-badlatest-${n}"
  mkdir -p "${ROOT_BADLATEST}"
  printf '%s' "${bad_tag}" > "${ROOT_BADLATEST}/latest_tag"
  next_case
  run_install "${CASE}" "${HTTPS_PATH}" FAKE_CURL_ROOT="${ROOT_BADLATEST}" -- --allow-unsigned --install-dir "${CASE}/bin"
  check "https: latest tag '${bad_tag}' from the redirect URL is rejected" "$(rc_is 1)"
  check "https: latest tag '${bad_tag}' is reported" "$(out_has "invalid release tag")"
done

echo
echo "install.sh tests: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
