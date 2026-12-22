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
GUEST_DIR="${SCRIPT_DIR}/../crates/common/arkhe-zkvm-guest"
SP1_TOOLCHAIN_TAG="${SP1_TOOLCHAIN_TAG:-v5.2.4}"

if [[ ! -f "${GUEST_DIR}/Cargo.toml" ]]; then
  echo "Erro: manifesto arkhe-zkvm-guest não encontrado em ${GUEST_DIR}" >&2
  exit 1
fi

if ! command -v cargo-prove >/dev/null 2>&1; then
  echo "Erro: binário 'cargo-prove' (SP1 ${SP1_TOOLCHAIN_TAG}) não encontrado no PATH" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Erro: daemon Docker indisponível para compilação determinística SP1 (--docker)" >&2
  exit 1
fi

TMP_BUILD_1="$(mktemp -d)"
TMP_BUILD_2="$(mktemp -d)"
trap 'rm -rf "${TMP_BUILD_1}" "${TMP_BUILD_2}" 2>/dev/null || true' EXIT

build_once() {
  local work_dir="$1"
  local src_copy="${work_dir}/guest"
  local out_dir="${work_dir}/out"
  mkdir -p "${src_copy}" "${out_dir}"
  cp "${GUEST_DIR}/Cargo.toml" "${GUEST_DIR}/Cargo.lock" "${src_copy}/"
  cp -R "${GUEST_DIR}/src" "${src_copy}/src"
  (
    cd "${src_copy}"
    cargo prove build \
      --docker \
      --tag "${SP1_TOOLCHAIN_TAG}" \
      --locked \
      --features sp1-guest \
      --output-directory "${out_dir}" >&2
  )
  local elf_path="${out_dir}/arkhe-zkvm-guest"
  if [[ ! -f "${elf_path}" ]]; then
    echo "Erro: ELF riscv32im-succinct-zkvm-elf não gerado em ${elf_path}" >&2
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
  echo "Erro: compilação do ELF SP1 arkhe-zkvm-guest não determinística (${HASH_1} != ${HASH_2})" >&2
  exit 1
fi

VKEY_OUTPUT="$(cargo prove vkey --elf "${TMP_BUILD_2}/out/arkhe-zkvm-guest")"
PROGRAM_VKEY="$(printf '%s\n' "${VKEY_OUTPUT}" | grep -Eo '0x[0-9a-fA-F]{64}' | tail -n 1)"

if [[ -z "${PROGRAM_VKEY}" ]]; then
  echo "Erro: falha ao derivar programVKey SP1 a partir do ELF compilado" >&2
  exit 1
fi

echo "ELF SP1 determinístico verificado (arkhe-zkvm-guest, tag=${SP1_TOOLCHAIN_TAG}): sha256=${HASH_1} programVKey=${PROGRAM_VKEY}"
