#!/usr/bin/env bash
# Reproducible build & verification script for the Arkhe P2P RISC Zero guest ELF.
#
# Uses the pinned `risc0` Rust toolchain (`r0.1.97.0`, target `riscv32im-risc0-zkvm-elf`)
# with deterministic path remapping to verify:
#   1. Bit-for-bit reproducibility across two clean builds.
#   2. Bit-for-bit equality with the committed `elf/arkhe-zkvm-guest.elf`.
#   3. Pinned RISC Zero `image_id` conformance via `arkhe-zkvm-prover`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GUEST_DIR="${SCRIPT_DIR}/../crates/common/arkhe-zkvm-guest"
COMMITTED_ELF="${GUEST_DIR}/elf/arkhe-zkvm-guest.elf"
TOOLCHAIN="${RISC0_RUST_TOOLCHAIN:-risc0}"

if [[ ! -f "${GUEST_DIR}/Cargo.toml" ]]; then
  echo "Erro: manifesto arkhe-zkvm-guest não encontrado em ${GUEST_DIR}" >&2
  exit 1
fi

if [[ ! -f "${COMMITTED_ELF}" ]]; then
  echo "Erro: ELF versionado não encontrado em ${COMMITTED_ELF}" >&2
  exit 1
fi

if ! rustup toolchain list | grep -q "^${TOOLCHAIN}"; then
  echo "Erro: toolchain rustup '${TOOLCHAIN}' (RISC Zero r0.1.97.0, target riscv32im-risc0-zkvm-elf) não encontrado." >&2
  echo "Instale o toolchain pinado RISC Zero r0.1.97.0 e vincule com: rustup toolchain link risc0 <dir>" >&2
  exit 1
fi

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTC_SYSROOT="$(rustc "+${TOOLCHAIN}" --print sysroot)"

TMP_BUILD_1="$(mktemp -d)"
TMP_BUILD_2="$(mktemp -d)"
trap 'rm -rf "${TMP_BUILD_1}" "${TMP_BUILD_2}" 2>/dev/null || true' EXIT

build_once() {
  local work_dir="$1"
  local src_copy="${work_dir}/guest"
  local target_dir="${work_dir}/target"
  mkdir -p "${src_copy}" "${target_dir}"
  cp "${GUEST_DIR}/Cargo.toml" "${src_copy}/"
  if [[ -f "${GUEST_DIR}/Cargo.lock" ]]; then
    cp "${GUEST_DIR}/Cargo.lock" "${src_copy}/"
  fi
  cp -R "${GUEST_DIR}/src" "${src_copy}/src"

  local rustflags_sep=$'\x1f'
  local encoded_rustflags=""
  append_flag() {
    if [[ -n "${encoded_rustflags}" ]]; then
      encoded_rustflags="${encoded_rustflags}${rustflags_sep}$1"
    else
      encoded_rustflags="$1"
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
  append_flag "--remap-path-prefix=${src_copy}=/arkhe-src"
  append_flag "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo-home"
  append_flag "--remap-path-prefix=${RUSTC_SYSROOT}=/rustc-sysroot"

  local lock_flag=()
  if [[ -f "${src_copy}/Cargo.lock" ]]; then
    lock_flag=(--locked)
  fi

  (
    cd "${src_copy}"
    CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    SOURCE_DATE_EPOCH=1704067200 \
    RISC0_FEATURE_bigint2="" \
    CARGO_ENCODED_RUSTFLAGS="${encoded_rustflags}" \
    cargo "+${TOOLCHAIN}" build \
      --manifest-path "${src_copy}/Cargo.toml" \
      --target riscv32im-risc0-zkvm-elf \
      --target-dir "${target_dir}" \
      --features risc0-guest \
      --release \
      "${lock_flag[@]}" >&2
  )

  local elf_path="${target_dir}/riscv32im-risc0-zkvm-elf/release/arkhe-zkvm-guest"
  if [[ ! -f "${elf_path}" ]]; then
    echo "Erro: ELF riscv32im-risc0-zkvm-elf não gerado em ${elf_path}" >&2
    exit 1
  fi
  if command -v file >/dev/null 2>&1; then
    local file_info
    file_info="$(file "${elf_path}")"
    if [[ "${file_info}" != *"ELF 32-bit"* || "${file_info}" != *"RISC-V"* ]]; then
      echo "Erro: binário gerado não é ELF 32-bit RISC-V (${file_info})" >&2
      exit 1
    fi
  fi
  sha256sum "${elf_path}" | awk '{print $1}'
}

HASH_1="$(build_once "${TMP_BUILD_1}")"
HASH_2="$(build_once "${TMP_BUILD_2}")"

if [[ "${HASH_1}" != "${HASH_2}" ]]; then
  echo "Erro: compilação do ELF RISC Zero arkhe-zkvm-guest não determinística (${HASH_1} != ${HASH_2})" >&2
  exit 1
fi

BUILT_ELF="${TMP_BUILD_2}/target/riscv32im-risc0-zkvm-elf/release/arkhe-zkvm-guest"
COMMITTED_HASH="$(sha256sum "${COMMITTED_ELF}" | awk '{print $1}')"

if ! cmp -s "${BUILT_ELF}" "${COMMITTED_ELF}"; then
  echo "Erro: ELF compilado (${HASH_2}) diverge bit-a-bit do ELF versionado em ${COMMITTED_ELF} (${COMMITTED_HASH})" >&2
  exit 1
fi

# Valida conformidade de PINNED_GUEST_IMAGE_ID e seletor 0xe71e6620 via arkhe-zkvm-prover.
PROVER_FEATURES=()
if [[ "${ARKHE_VERIFY_LOCAL_PROVER:-0}" == "1" ]]; then
  PROVER_FEATURES=(--features local-prover)
fi

cargo test \
  --manifest-path "${REPO_ROOT}/prover/Cargo.toml" \
  --locked \
  -p arkhe-zkvm-prover \
  "${PROVER_FEATURES[@]}" \
  --test prover_integration \
  risc0_guest_matches_arkhe_zk_verifier_selector_and_claim_digest >&2

echo "ELF RISC Zero determinístico verificado (arkhe-zkvm-guest, toolchain=${TOOLCHAIN}, target=riscv32im-risc0-zkvm-elf): sha256=${HASH_1} (bit-a-bit igual a elf/arkhe-zkvm-guest.elf)"
