#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

TARGET="${TARGET:-}"
SLIM_BUDGET_BYTES="${SLIM_BUDGET_BYTES:-15728640}"
FULL_BUDGET_BYTES="${FULL_BUDGET_BYTES:-31457280}"
RUN_STRESS="${RUN_STRESS:-0}"
SKIP_BUILD="${SKIP_BUILD:-0}"
KEEP_CACHE="${KEEP_CACHE:-0}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stress)
      RUN_STRESS=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --keep-cache)
      KEEP_CACHE=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

file_size_bytes() {
  local path="$1"
  if stat --version >/dev/null 2>&1; then
    stat -c %s "${path}"
  else
    stat -f %z "${path}"
  fi
}

check_budget() {
  local label="$1"
  local bin_path="$2"
  local budget="$3"
  local size
  size="$(file_size_bytes "${bin_path}")"
  echo "${label}: ${size} bytes (budget: ${budget} bytes) [${bin_path}]"
  if (( size > budget )); then
    echo "ERROR: ${label} binary size (${size} bytes) exceeds budget (${budget} bytes)" >&2
    exit 1
  fi
}

if [[ "${SKIP_BUILD}" != "1" && "${KEEP_CACHE}" != "1" && -z "${CARGO_TARGET_DIR:-}" ]]; then
  tmp_target="$(mktemp -d "${TMPDIR:-/tmp}/loadbench-bench.XXXXXX")"
  export CARGO_TARGET_DIR="${tmp_target}"
  export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
  trap 'rm -rf "${tmp_target}"' EXIT
fi

target_args=()
target_root="${CARGO_TARGET_DIR:-target}"
target_dir="${target_root}/release"
if [[ -n "${TARGET}" ]]; then
  target_args+=(--target "${TARGET}")
  target_dir="${target_root}/${TARGET}/release"
fi

if [[ "${SKIP_BUILD}" != "1" ]]; then
  echo "Building slim release binary..."
  cargo build --release --locked --bin loadbench ${target_args[@]+"${target_args[@]}"}
  check_budget "loadbench-slim" "${target_dir}/loadbench" "${SLIM_BUDGET_BYTES}"

  echo "Building full-features release binary..."
  cargo build --release --locked --bin loadbench --all-features ${target_args[@]+"${target_args[@]}"}
  check_budget "loadbench-full" "${target_dir}/loadbench" "${FULL_BUDGET_BYTES}"
fi

echo "Running loopback smoke benchmark..."
cargo test --release --locked -p loadbench-core --test bench_harness -- --nocapture

if [[ "${RUN_STRESS}" == "1" ]]; then
  echo "Running high-RPS loopback stress benchmark..."
  cargo test --release --locked -p loadbench-core --test bench_harness -- --ignored --nocapture
fi
