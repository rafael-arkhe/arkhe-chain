#!/usr/bin/env bash
# Reproducible build script for lean-llm-agi AGIKernel (Lean 4 v4.32.0).
# Produces libllm__agi_AGIKernel.{so,dylib}, bundles libleanshared.{so,dylib},
# and emits SHA256SUMS for pre-dlopen integrity verification by arkhe-agi-lean-bridge.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR}/dist}"
EXPECTED_TOOLCHAIN="v4.32.0"

cd "${SCRIPT_DIR}"

# 1. Verify pinned source hashes against build-manifest.json
python3 - <<'PY'
import hashlib, json, sys
from pathlib import Path

manifest = json.loads(Path("build-manifest.json").read_text(encoding="utf-8"))
for rel, meta in manifest["sources"].items():
    p = Path(rel)
    if not p.is_file():
        sys.exit(f"missing manifest source: {rel}")
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    if actual != meta["sha256"]:
        sys.exit(f"source hash mismatch for {rel}: expected {meta['sha256']}, got {actual}")
print("ok: lean-llm-agi source hashes match build-manifest.json")
PY

# 2. Verify pinned Lean 4 toolchain
LEAN_VER="$(lean --version)"
EXPECTED_VERSION="${EXPECTED_TOOLCHAIN#v}"
if [[ "${LEAN_VER}" != *"version ${EXPECTED_VERSION}"* ]]; then
  echo "error: expected Lean ${EXPECTED_TOOLCHAIN}, found: ${LEAN_VER}" >&2
  exit 1
fi

# 3. Deterministic build of AGIKernel shared library
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765497600}"
lake build AGIKernel

case "$(uname -s)" in
  Darwin) EXT="dylib" ;;
  *) EXT="so" ;;
esac

KERNEL_LIB=".lake/build/lib/libllm__agi_AGIKernel.${EXT}"
if [ ! -f "${KERNEL_LIB}" ] && [ -f ".lake/build/lib/libllm__agi__chain_AGIKernel.${EXT}" ]; then
  KERNEL_LIB=".lake/build/lib/libllm__agi__chain_AGIKernel.${EXT}"
fi
PARAMS_LIB=".lake/build/lib/libllm__agi_AGIKernelParams.${EXT}"
if [ ! -f "${PARAMS_LIB}" ] && [ -f ".lake/build/lib/libllm__agi__chain_AGIKernelParams.${EXT}" ]; then
  PARAMS_LIB=".lake/build/lib/libllm__agi__chain_AGIKernelParams.${EXT}"
fi
LEAN_LIBDIR="$(lean --print-libdir)"
LEAN_SHARED="${LEAN_LIBDIR}/libleanshared.${EXT}"

if [ ! -f "${KERNEL_LIB}" ]; then
  echo "error: expected artifact missing: ${KERNEL_LIB}" >&2
  exit 1
fi
if [ ! -f "${LEAN_SHARED}" ]; then
  echo "error: expected Lean runtime library missing: ${LEAN_SHARED}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
cp -f "${KERNEL_LIB}" "${OUT_DIR}/libllm__agi_AGIKernel.${EXT}"
cp -f "${LEAN_SHARED}" "${OUT_DIR}/libleanshared.${EXT}"
if [ -f "${PARAMS_LIB}" ]; then
  cp -f "${PARAMS_LIB}" "${OUT_DIR}/libllm__agi_AGIKernelParams.${EXT}"
fi

(
  cd "${OUT_DIR}"
  sha256sum "libllm__agi_AGIKernel.${EXT}" "libleanshared.${EXT}" \
    $( [ -f "libllm__agi_AGIKernelParams.${EXT}" ] && echo "libllm__agi_AGIKernelParams.${EXT}" ) \
    > SHA256SUMS
)

KERNEL_SHA256="$(awk '/libllm__agi_AGIKernel\./ {print $1}' "${OUT_DIR}/SHA256SUMS")"
echo "Built AGIKernel artifact in ${OUT_DIR}"
echo "ARKHE_AGI_KERNEL_LIB=${OUT_DIR}/libllm__agi_AGIKernel.${EXT}"
echo "ARKHE_AGI_KERNEL_SHA256=${KERNEL_SHA256}"
echo "ARKHE_LEAN_LIBDIR=${OUT_DIR}"
