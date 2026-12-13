#!/usr/bin/env bash
# Reproducible build and verification script for the `arkhe-zkvm-guest` RISC Zero ELF.
#
# Uses the pinned `risc0` Rust toolchain (`r0.1.97.0`, target `riscv32im-risc0-zkvm-elf`)
# with deterministic path remapping matching `scripts/build-spdx-zk-guest.sh`.
# Builds twice into isolated target directories, confirms identical SHA-256 hashes,
# compares against the committed ELF (or writes it when `--update` is passed),
# and verifies the pinned RISC Zero `image_id`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GUEST_DIR="${REPO_ROOT}/p2p/crates/common/arkhe-zkvm-guest"
COMMITTED_ELF="${GUEST_DIR}/elf/arkhe-zkvm-guest.elf"
IMAGE_ID_PIN_FILE="${GUEST_DIR}/elf/image_id.hex"
TOOLCHAIN="${RISC0_RUST_TOOLCHAIN:-risc0}"
UPDATE_MODE=0

if [[ "${1:-}" == "--update" ]]; then
  UPDATE_MODE=1
fi

if [[ ! -f "${GUEST_DIR}/Cargo.toml" ]]; then
  echo "Erro: manifesto arkhe-zkvm-guest não encontrado em ${GUEST_DIR}" >&2
  exit 1
fi

if ! rustup toolchain list | grep -q "^${TOOLCHAIN}"; then
  echo "Erro: toolchain rustup '${TOOLCHAIN}' não encontrado." >&2
  echo "Instale o toolchain RISC Zero fixado r0.1.97.0 (SHA-256: 100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53) e vincule com: rustup toolchain link risc0 <dir>" >&2
  exit 1
fi

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTC_SYSROOT="$(rustc "+${TOOLCHAIN}" --print sysroot)"

RUSTFLAGS_SEP=$'\x1f'
ENCODED_RUSTFLAGS=""
append_flag() {
  if [[ -n "$ENCODED_RUSTFLAGS" ]]; then
    ENCODED_RUSTFLAGS="${ENCODED_RUSTFLAGS}${RUSTFLAGS_SEP}$1"
  else
    ENCODED_RUSTFLAGS="$1"
  fi
}

append_flag "-C"
append_flag "passes=lower-atomic"
append_flag "-C"
append_flag "link-arg=-Ttext=0x00200800"
append_flag "-C"
append_flag "link-arg=--fatal-warnings"
append_flag "-C"
append_flag "panic=abort"
append_flag "--cfg"
append_flag 'getrandom_backend="custom"'
append_flag "--remap-path-prefix=${REPO_ROOT}=/arkhe-src"
append_flag "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo-home"
append_flag "--remap-path-prefix=${RUSTC_SYSROOT}=/rustc-sysroot"

LOCK_FLAG=()
if [[ -f "${GUEST_DIR}/Cargo.lock" ]]; then
  LOCK_FLAG=(--locked)
fi

TMP_BUILD_1="$(mktemp -d)"
TMP_BUILD_2="$(mktemp -d)"
trap 'rm -rf "${TMP_BUILD_1}" "${TMP_BUILD_2}"' EXIT

build_once() {
  local target_dir="$1"
  CARGO_INCREMENTAL=0 \
  SOURCE_DATE_EPOCH=1704067200 \
  RISC0_FEATURE_bigint2="" \
  CARGO_TARGET_DIR="${target_dir}" \
  CARGO_ENCODED_RUSTFLAGS="${ENCODED_RUSTFLAGS}" \
  cargo "+${TOOLCHAIN}" build \
    --manifest-path "${GUEST_DIR}/Cargo.toml" \
    --target riscv32im-risc0-zkvm-elf \
    --release \
    --bin arkhe-zkvm-guest \
    "${LOCK_FLAG[@]}" >/dev/null
  sha256sum "${target_dir}/riscv32im-risc0-zkvm-elf/release/arkhe-zkvm-guest" | awk '{print $1}'
}

HASH_1="$(build_once "${TMP_BUILD_1}")"
HASH_2="$(build_once "${TMP_BUILD_2}")"

if [[ "${HASH_1}" != "${HASH_2}" ]]; then
  echo "Erro: compilação do ELF riscv32im-risc0-zkvm-elf não determinística (${HASH_1} != ${HASH_2})" >&2
  exit 1
fi

BUILT_ELF="${TMP_BUILD_1}/riscv32im-risc0-zkvm-elf/release/arkhe-zkvm-guest"

if [[ "${UPDATE_MODE}" -eq 1 ]]; then
  mkdir -p "$(dirname "${COMMITTED_ELF}")"
  cp "${BUILT_ELF}" "${COMMITTED_ELF}"
  echo "ELF determinístico atualizado em ${COMMITTED_ELF}: sha256=${HASH_1}"
  exit 0
fi

if [[ ! -f "${COMMITTED_ELF}" ]]; then
  echo "Erro: ELF fixado ausente em ${COMMITTED_ELF}. Execute com --update para gerá-lo." >&2
  exit 1
fi

if ! cmp -s "${COMMITTED_ELF}" "${BUILT_ELF}"; then
  COMMITTED_HASH="$(sha256sum "${COMMITTED_ELF}" | awk '{print $1}')"
  echo "Erro: ELF reconstruído (${HASH_1}) diverge do artefato fixado (${COMMITTED_HASH}) em ${COMMITTED_ELF}" >&2
  exit 1
fi

if [[ ! -f "${IMAGE_ID_PIN_FILE}" ]]; then
  echo "Erro: arquivo de image_id fixado ausente em ${IMAGE_ID_PIN_FILE}" >&2
  exit 1
fi

PINNED_IMAGE_ID="$(tr -d '[:space:]' < "${IMAGE_ID_PIN_FILE}")"
if [[ ! "${PINNED_IMAGE_ID}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Erro: image_id fixado inválido em ${IMAGE_ID_PIN_FILE}: '${PINNED_IMAGE_ID}'" >&2
  exit 1
fi

if [[ "${SKIP_IMAGE_ID_CHECK:-0}" != "1" ]]; then
  (
    cd "${REPO_ROOT}"
    cargo test --locked -p zkvm-prover --no-default-features --lib guest::tests::pinned_guest_image_id_matches_committed_elf -- --exact >/dev/null
  )
fi

ELF_BYTES="$(wc -c < "${COMMITTED_ELF}" | tr -d ' ')"
echo "ELF riscv32im-risc0-zkvm-elf determinístico verificado (arkhe-zkvm-guest): bytes=${ELF_BYTES} sha256=${HASH_1} image_id=${PINNED_IMAGE_ID}"
