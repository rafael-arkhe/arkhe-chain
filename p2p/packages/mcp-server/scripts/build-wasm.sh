#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../../.." && pwd)"
OUT_DIR="${1:-${PKG_DIR}/wasm}"

if [[ -n "${ARKHE_MMR_CRATE_DIR:-}" ]]; then
  CRATE_DIR="${ARKHE_MMR_CRATE_DIR}"
elif [[ -f "${REPO_ROOT}/crates/arkhe-mmr/Cargo.toml" ]]; then
  CRATE_DIR="${REPO_ROOT}/crates/arkhe-mmr"
elif [[ -f "${REPO_ROOT}/../arkhe/safe-core-monorepo/crates/arkhe-mmr/Cargo.toml" ]]; then
  CRATE_DIR="$(cd "${REPO_ROOT}/../arkhe/safe-core-monorepo/crates/arkhe-mmr" && pwd)"
else
  echo "Erro: crate arkhe-mmr não encontrado. Defina ARKHE_MMR_CRATE_DIR ou mantenha ../arkhe clonado ao lado de arkhe-chain." >&2
  exit 1
fi

WORKSPACE_ROOT="$(cargo metadata --no-deps --format-version 1 --manifest-path "${CRATE_DIR}/Cargo.toml" | node -e 'const fs = require("fs"); const m = JSON.parse(fs.readFileSync(0, "utf8")); console.log(m.workspace_root);')"
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 --manifest-path "${CRATE_DIR}/Cargo.toml" | node -e 'const fs = require("fs"); const m = JSON.parse(fs.readFileSync(0, "utf8")); console.log(m.target_directory);')"

EXPECTED_WASM_BINDGEN_VERSION="$(awk '
  $0 == "name = \"wasm-bindgen\"" { found = 1; next }
  found && /^version = / { gsub(/"/, "", $3); print $3; exit }
' "${WORKSPACE_ROOT}/Cargo.lock" 2>/dev/null || true)"
EXPECTED_WASM_BINDGEN_VERSION="${EXPECTED_WASM_BINDGEN_VERSION:-0.2.130}"

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "Erro: wasm-bindgen-cli ${EXPECTED_WASM_BINDGEN_VERSION} não encontrado no PATH." >&2
  echo "Instale com: cargo install wasm-bindgen-cli --version ${EXPECTED_WASM_BINDGEN_VERSION} --locked" >&2
  exit 1
fi

ACTUAL_VERSION="$(wasm-bindgen --version | awk '{print $2}')"
if [[ "${ACTUAL_VERSION}" != "${EXPECTED_WASM_BINDGEN_VERSION}" ]]; then
  echo "Erro: versão incompatível de wasm-bindgen-cli: encontrado '${ACTUAL_VERSION}', esperado '${EXPECTED_WASM_BINDGEN_VERSION}'." >&2
  echo "Instale a versão fixada: cargo install wasm-bindgen-cli --version ${EXPECTED_WASM_BINDGEN_VERSION} --locked --force" >&2
  exit 1
fi

CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
REMAP_FLAGS="--remap-path-prefix=${WORKSPACE_ROOT}=/workspace --remap-path-prefix=${REPO_ROOT}=/workspace --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${HOME}=/home"

RUSTFLAGS="${REMAP_FLAGS}${RUSTFLAGS:+ ${RUSTFLAGS}}" \
  cargo build \
    --locked \
    --manifest-path "${CRATE_DIR}/Cargo.toml" \
    --target wasm32-unknown-unknown \
    --features wasm \
    --release

mkdir -p "${OUT_DIR}"
wasm-bindgen \
  --target nodejs \
  --out-dir "${OUT_DIR}" \
  "${TARGET_DIR}/wasm32-unknown-unknown/release/arkhe_mmr.wasm"
