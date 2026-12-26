#!/usr/bin/env bash
set -euo pipefail

# Dev & Cloud VM environment doctor/bootstrap for loadbench.
# Usage:
#   ./scripts/setup-dev.sh                  # Read-only check (just doctor)
#   ./scripts/setup-dev.sh --install        # Install missing tools (prompts on macOS)
#   ./scripts/setup-dev.sh --install --yes  # Non-interactive install (Cloud VM / CI bootstrap)

INSTALL=0
ASSUME_YES=0
for arg in "$@"; do
  case "${arg}" in
    --install) INSTALL=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help)
      sed -n '3,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
MISSING_REQUIRED=()
MISSING_OPTIONAL=()

have() {
  command -v "$1" >/dev/null 2>&1
}

check_tool() {
  local name="$1"
  local cmd="$2"
  local tier="$3"
  if have "${cmd}"; then
    printf "ok   %-16s (%s)\n" "${name}" "$(command -v "${cmd}")"
  else
    printf "miss %-16s [%s]\n" "${name}" "${tier}"
    if [[ "${tier}" == "required" ]]; then
      MISSING_REQUIRED+=("${name}")
    else
      MISSING_OPTIONAL+=("${name}")
    fi
  fi
}

echo "=== loadbench dev environment (${OS}/${ARCH}) ==="
check_tool "rustc" "rustc" "required"
check_tool "cargo" "cargo" "required"
check_tool "just" "just" "required"
check_tool "python3" "python3" "required"
check_tool "cargo-nextest" "cargo-nextest" "required"
check_tool "cargo-deny" "cargo-deny" "required"
check_tool "sccache" "sccache" "required"
check_tool "gitleaks" "gitleaks" "required"
check_tool "actionlint" "actionlint" "optional"
check_tool "shellcheck" "shellcheck" "optional"
if [[ "${OS}" == "Linux" ]]; then
  if have mold; then
    printf "ok   %-16s (%s)\n" "fast-linker" "$(command -v mold)"
  elif have lld || have ld.lld; then
    printf "ok   %-16s (%s)\n" "fast-linker" "$(command -v lld || command -v ld.lld)"
  else
    printf "miss %-16s [optional]\n" "lld/mold"
    MISSING_OPTIONAL+=("lld")
  fi
fi

# Check rustfmt & clippy components
if have cargo; then
  if cargo fmt --version >/dev/null 2>&1; then
    printf "ok   %-16s\n" "rustfmt"
  else
    printf "miss %-16s [required]\n" "rustfmt"
    MISSING_REQUIRED+=("rustfmt")
  fi
  if cargo clippy --version >/dev/null 2>&1; then
    printf "ok   %-16s\n" "clippy"
  else
    printf "miss %-16s [required]\n" "clippy"
    MISSING_REQUIRED+=("clippy")
  fi
fi

# Check ~/.cargo/config.toml best practices
CARGO_CFG="${HOME}/.cargo/config.toml"
echo ""
echo "=== Cargo config (${CARGO_CFG}) ==="
if [[ -f "${CARGO_CFG}" ]]; then
  if grep -Eq 'rustc-wrapper\s*=\s*"sccache"' "${CARGO_CFG}"; then
    echo "ok   rustc-wrapper = \"sccache\""
  else
    echo "warn rustc-wrapper = \"sccache\" not configured"
  fi
  if grep -Eq 'incremental\s*=\s*false' "${CARGO_CFG}"; then
    echo "ok   incremental = false (prevents sccache misses)"
  else
    echo "warn incremental = false not configured (sccache will miss on incremental builds)"
  fi
  if grep -Eq '^\s*target-dir\s*=' "${CARGO_CFG}"; then
    echo "warn global target-dir is set; remove it when running parallel worktrees to avoid Cargo lock contention"
  fi
else
  echo "warn ${CARGO_CFG} not found (recommended: rustc-wrapper = \"sccache\" and incremental = false)"
fi

if [[ "${INSTALL}" -eq 0 ]]; then
  echo ""
  if [[ "${#MISSING_REQUIRED[@]}" -eq 0 ]]; then
    echo "All required tools are installed."
    exit 0
  fi
  echo "Missing required tools: ${MISSING_REQUIRED[*]}"
  if [[ "${OS}" == "Darwin" ]]; then
    echo "Run: ./scripts/setup-dev.sh --install  (or brew install ${MISSING_REQUIRED[*]})"
  else
    echo "Run: ./scripts/setup-dev.sh --install --yes"
  fi
  exit 1
fi

# Install mode
echo ""
echo "=== Installing missing tools ==="

if [[ "${OS}" == "Darwin" ]]; then
  if ! have brew; then
    echo "Homebrew is required for macOS auto-install. Install from https://brew.sh" >&2
    exit 1
  fi
  BREW_PKGS=()
  for t in "${MISSING_REQUIRED[@]}"; do
    case "${t}" in
      just|cargo-nextest|cargo-deny|sccache|gitleaks) BREW_PKGS+=("${t}") ;;
      rustfmt|clippy) rustup component add "${t}" ;;
      rustc|cargo|python3) echo "Please install ${t} manually (rustup / python3)." >&2 ;;
    esac
  done
  if [[ "${#BREW_PKGS[@]}" -gt 0 ]]; then
    if [[ "${ASSUME_YES}" -eq 0 ]]; then
      echo "About to run: brew install ${BREW_PKGS[*]}"
      read -r -p "Proceed? [y/N] " reply
      [[ "${reply}" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }
    fi
    brew install "${BREW_PKGS[@]}"
  fi
elif [[ "${OS}" == "Linux" ]]; then
  for t in "${MISSING_REQUIRED[@]}"; do
    case "${t}" in
      rustfmt|clippy) rustup component add "${t}" ;;
    esac
  done

  # Ensure cargo-binstall via pinned, SHA-256-verified release archive (avoids unpinned pipe-to-shell).
  if ! have cargo-binstall; then
    BINSTALL_VERSION="v1.31.0"
    case "${ARCH}" in
      x86_64|amd64)
        BINSTALL_ARCHIVE="cargo-binstall-x86_64-unknown-linux-musl.tgz"
        BINSTALL_SHA256="de50c507b1af1c336d4d2f509af572a432a635d5555168d9990648a537ad4e1a"
        ;;
      aarch64|arm64)
        BINSTALL_ARCHIVE="cargo-binstall-aarch64-unknown-linux-musl.tgz"
        BINSTALL_SHA256="73c7779ddadec62e9186622613e2ac6c3afa5501b7dfbbefe06c095e053a54b9"
        ;;
      riscv64)
        BINSTALL_ARCHIVE="cargo-binstall-riscv64gc-unknown-linux-musl.tgz"
        BINSTALL_SHA256="224686ed5dc9740b05531d5ab9462ea5b2338ac9be54fab43392b817f3f198d6"
        ;;
      *)
        echo "Unsupported Linux architecture for pinned cargo-binstall download: ${ARCH}" >&2
        exit 1
        ;;
    esac
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR}"' EXIT
    BINSTALL_URL="https://github.com/cargo-bins/cargo-binstall/releases/download/${BINSTALL_VERSION}/${BINSTALL_ARCHIVE}"
    curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 20 --max-time 600 \
      -o "${TMP_DIR}/${BINSTALL_ARCHIVE}" \
      "${BINSTALL_URL}"
    printf '%s  %s\n' "${BINSTALL_SHA256}" "${TMP_DIR}/${BINSTALL_ARCHIVE}" | sha256sum -c -
    tar -xzf "${TMP_DIR}/${BINSTALL_ARCHIVE}" -C "${TMP_DIR}"
    if [[ ! -f "${TMP_DIR}/cargo-binstall" || -L "${TMP_DIR}/cargo-binstall" ]]; then
      echo "cargo-binstall archive did not contain a regular non-symlink binary" >&2
      exit 1
    fi
    BIN_DIR="${CARGO_HOME:-${HOME}/.cargo}/bin"
    mkdir -p "${BIN_DIR}"
    install -m 0755 "${TMP_DIR}/cargo-binstall" "${BIN_DIR}/cargo-binstall"
  fi

  BINSTALL_PKGS=()
  for t in "${MISSING_REQUIRED[@]}"; do
    case "${t}" in
      just|cargo-nextest|cargo-deny|sccache) BINSTALL_PKGS+=("${t}") ;;
    esac
  done
  if [[ "${#BINSTALL_PKGS[@]}" -gt 0 ]]; then
    cargo binstall -y "${BINSTALL_PKGS[@]}"
  fi

  if ! have gitleaks && have apt-get; then
    echo "Note: install gitleaks from https://github.com/gitleaks/gitleaks/releases if not in apt."
  fi
  if ! have mold && ! have lld && ! have ld.lld && have apt-get && [[ "$(id -u)" -eq 0 || -n "$(command -v sudo || true)" ]]; then
    SUDO=""
    [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"
    if ${SUDO} apt-get update -qq; then
      ${SUDO} apt-get install -y -qq lld || true
    fi
  fi
fi

# Configure ~/.cargo/config.toml if missing and sccache is installed
if have sccache && [[ ! -f "${CARGO_CFG}" ]]; then
  mkdir -p "${HOME}/.cargo"
  cat > "${CARGO_CFG}" <<'EOF'
[build]
rustc-wrapper = "sccache"
incremental = false
EOF
  echo "Wrote ${CARGO_CFG} with sccache + incremental = false."
fi

echo "Setup complete. Re-run './scripts/setup-dev.sh' to verify."
