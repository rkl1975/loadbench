#!/usr/bin/env bash
# Offline regression tests for install.sh (no network access required).
#
# Builds fake releases under a temp dir and points install.sh at them through the test-only
# LOADBENCH_INSTALL_TEST_BASE_URL=file://... hook. The repository pin (LOADBENCH_REPO rejection)
# and the cosign signer identity are exercised unchanged; cosign itself is replaced by a stub
# that records its arguments, and removed from PATH for the "cosign not installed" cases.
#
# Usage: scripts/test-install-sh.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT}/install.sh"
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

# Stub cosign: records its argv (one per line) and exits with FAKE_COSIGN_RC.
FAKE_COSIGN_DIR="${WORK}/fake-cosign"
mkdir -p "${FAKE_COSIGN_DIR}"
cat > "${FAKE_COSIGN_DIR}/cosign" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "${FAKE_COSIGN_LOG:?}"
exit "${FAKE_COSIGN_RC:-0}"
EOF
chmod +x "${FAKE_COSIGN_DIR}/cosign"
COSIGN_PATH="${FAKE_COSIGN_DIR}:${NOCOSIGN_PATH}"

# make_release <name> <layout: new|legacy> -> prints file:// base URL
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
  mkdir -p "${src}/${inner}"
  printf '#!/bin/sh\necho "fake loadbench %s"\n' "${name}" > "${src}/${inner}/loadbench"
  chmod +x "${src}/${inner}/loadbench"
  tar -czf "${rel}/${TAG}/${ARCHIVE}" -C "${src}" "${inner}"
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
    ${envs[@]+"${envs[@]}"} \
    bash "${INSTALL_SH}" "$@" 2>&1)" || LAST_RC=$?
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
check "--help documents --allow-custom-repo" "$(out_has "--allow-custom-repo")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --bogus
check "unknown argument is rejected" "$(rc_is 1)"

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
run_install "${CASE}" "${NOCOSIGN_PATH}" -- --require-cosign --version "${TAG}"
check "--require-cosign without cosign installed fails" "$(rc_is 1)"
check "--require-cosign failure names cosign" "$(out_has "cosign is not installed")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL=https://example.invalid/x -- --version "${TAG}"
check "test base URL must be file://" "$(rc_is 1)"

next_case
BASE="$(make_release happy new)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --install-dir "${CASE}/bin"
check "test base URL requires an explicit --version" "$(rc_is 1)"

# ---------------------------------------------------------------------------------------------
next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "happy path (no cosign, no bundle) installs" "$(rc_is 0)"
check "happy path binary is executable" "$(installed "${CASE}")"
check "happy path warns about the missing bundle" "$(out_has "no cosign signature bundle")"
check "checksum matched the exact SHA256SUMS.txt line (decoys first)" "$(out_has "Checksum verified against SHA256SUMS.txt")"
if [ -x "${CASE}/bin/loadbench" ]; then
  check "installed binary is the archive payload" "$( [ "$("${CASE}/bin/loadbench")" = "fake loadbench happy" ] && echo true || echo false)"
fi

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" LOADBENCH_REPO=rkl1975/loadbench -- --allow-custom-repo --version "${TAG}" --install-dir "${CASE}/bin"
check "LOADBENCH_REPO with --allow-custom-repo is accepted" "$(rc_is 0)"

next_case
BASE_LEGACY="$(make_release legacy legacy)"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_LEGACY}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "legacy loadbench-<tag>-<target>/ archive layout still installs" "$(rc_is 0)"
check "legacy layout binary installed" "$(installed "${CASE}")"

next_case
BASE_BAD="$(make_release mismatch new)"
printf 'tamper' >> "${BASE_BAD#file://}/${TAG}/${ARCHIVE}"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_BAD}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "checksum mismatch fails" "$(rc_is 1)"
check "checksum mismatch reported" "$(out_has "SHA256 checksum mismatch")"
check "checksum mismatch installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_NOSUMS="$(make_release nosums new)"
rm "${BASE_NOSUMS#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_NOSUMS}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "missing SHA256SUMS.txt fails" "$(rc_is 1)"
check "missing SHA256SUMS.txt installs nothing" "$(not_installed "${CASE}")"

next_case
BASE_NOLINE="$(make_release noline new)"
grep -v " ${ARCHIVE}\$" "${BASE_NOLINE#file://}/${TAG}/SHA256SUMS.txt" > "${WORK}/sums.tmp"
mv "${WORK}/sums.tmp" "${BASE_NOLINE#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_NOLINE}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "SHA256SUMS.txt without an entry for the archive fails" "$(rc_is 1)"
check "missing entry reported" "$(out_has "has no entry for ${ARCHIVE}")"

next_case
BASE_DUP="$(make_release dup new)"
printf '%064d  %s\n' 7 "${ARCHIVE}" >> "${BASE_DUP#file://}/${TAG}/SHA256SUMS.txt"
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_DUP}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "conflicting SHA256SUMS.txt entries fail" "$(rc_is 1)"

# ---------------------------------------------------------------------------------------------
BASE_SIGNED="$(make_release signed new)"
printf 'fake-bundle\n' > "${BASE_SIGNED#file://}/${TAG}/SHA256SUMS.txt.bundle"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
check "cosign + bundle + --require-cosign installs when verification passes" "$(rc_is 0)"
check "cosign invoked as verify-blob" "$(log_has_line "${CASE}" "verify-blob")"
check "cosign pinned OIDC issuer" "$(log_has_line "${CASE}" "${EXPECTED_ISSUER}")"
check "cosign pinned certificate identity regexp" "$(log_has_line "${CASE}" "${EXPECTED_IDENTITY}")"
check "cosign given --certificate-identity-regexp" "$(log_has_line "${CASE}" "--certificate-identity-regexp")"
check "cosign given --bundle" "$(log_has_line "${CASE}" "--bundle")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" FAKE_COSIGN_RC=1 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "failed cosign verification always fails (no --require-cosign)" "$(rc_is 1)"
check "failed cosign verification installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" LOADBENCH_REPO=someone/mirror FAKE_COSIGN_RC=0 -- --allow-custom-repo --version "${TAG}" --install-dir "${CASE}/bin"
check "custom repo keeps the pinned cosign identity" "$(log_has_line "${CASE}" "${EXPECTED_IDENTITY}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" FAKE_COSIGN_RC=0 -- --require-cosign --version "${TAG}" --install-dir "${CASE}/bin"
check "--require-cosign with a missing bundle fails" "$(rc_is 1)"
check "--require-cosign missing bundle installs nothing" "$(not_installed "${CASE}")"

next_case
run_install "${CASE}" "${COSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE}" FAKE_COSIGN_RC=0 -- --version "${TAG}" --install-dir "${CASE}/bin"
check "cosign installed + missing bundle warns and installs" "$(rc_is 0)"
check "missing bundle warning printed" "$(out_has "no cosign signature bundle")"

next_case
run_install "${CASE}" "${NOCOSIGN_PATH}" LOADBENCH_INSTALL_TEST_BASE_URL="${BASE_SIGNED}" -- --version "${TAG}" --install-dir "${CASE}/bin"
check "bundle present but cosign missing warns and installs" "$(rc_is 0)"
check "cosign-missing warning printed" "$(out_has "cosign is not installed")"

echo
echo "install.sh tests: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
