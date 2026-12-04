#!/usr/bin/env bash
set -euo pipefail

# loadbench installer script
# Usage:
#   curl -fsSL https://github.com/rkl1975/loadbench/releases/latest/download/install.sh | bash
#   curl -fsSL ... | bash -s -- --version v0.2.0 --install-dir ~/.local/bin

REPO="${LOADBENCH_REPO:-rkl1975/loadbench}"
VERSION="${LOADBENCH_VERSION:-latest}"
INSTALL_DIR="${LOADBENCH_INSTALL_DIR:-}"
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

Options:
  -v, --version <TAG>       Release tag to install (default: latest)
  -d, --install-dir <DIR>   Destination directory (default: ~/.local/bin or /usr/local/bin)
  -h, --help                Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -v|--version)
      [ "$#" -ge 2 ] || { echo "error: --version requires a value" >&2; exit 1; }
      VERSION="$2"
      shift 2
      ;;
    -d|--install-dir)
      [ "$#" -ge 2 ] || { echo "error: --install-dir requires a value" >&2; exit 1; }
      INSTALL_DIR="$2"
      shift 2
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

main() {
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required" >&2
    exit 1
  fi
  if ! command -v tar >/dev/null 2>&1; then
    echo "error: tar is required" >&2
    exit 1
  fi

  local os arch target tag dest_dir
  os="$(detect_os)"
  arch="$(detect_arch)"
  target="${arch}-${os}"
  tag="$(resolve_version "${VERSION}")"
  dest_dir="$(choose_install_dir)"

  local archive_name="loadbench-${tag}-${target}.tar.gz"
  local base_url="https://github.com/${REPO}/releases/download/${tag}"
  local archive_url="${base_url}/${archive_name}"
  local checksum_url="${base_url}/${archive_name}.sha256"

  TMP_DIR="$(mktemp -d)"

  echo "Downloading loadbench ${tag} (${target})..."
  curl -fsSL "${archive_url}" -o "${TMP_DIR}/${archive_name}"
  curl -fsSL "${checksum_url}" -o "${TMP_DIR}/${archive_name}.sha256"

  local expected_sha actual_sha
  expected_sha="$(awk 'NR==1 {print $1}' "${TMP_DIR}/${archive_name}.sha256")"
  if [ -z "${expected_sha}" ]; then
    echo "error: empty checksum file downloaded from ${checksum_url}" >&2
    exit 1
  fi
  actual_sha="$(compute_sha256 "${TMP_DIR}/${archive_name}")"

  if [ "${expected_sha}" != "${actual_sha}" ]; then
    echo "error: SHA256 checksum mismatch for ${archive_name}" >&2
    echo "  expected: ${expected_sha}" >&2
    echo "  actual:   ${actual_sha}" >&2
    exit 1
  fi
  echo "Checksum verified (${actual_sha})."

  tar -xzf "${TMP_DIR}/${archive_name}" -C "${TMP_DIR}"
  local extracted_bin="${TMP_DIR}/loadbench-${target}/loadbench"
  if [ ! -f "${extracted_bin}" ]; then
    extracted_bin="${TMP_DIR}/loadbench-${tag}-${target}/loadbench"
  fi
  if [ ! -f "${extracted_bin}" ]; then
    echo "error: binary not found in archive for ${target}" >&2
    exit 1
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
