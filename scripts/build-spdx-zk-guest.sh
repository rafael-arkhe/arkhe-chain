#!/usr/bin/env bash
# Reproducible build script for the `arkhe/spdx23-obligations/v2-zk` RISC Zero guest ELF.
#
# Uses the pinned `risc0` Rust toolchain (`r0.1.97.0`, target `riscv32im-risc0-zkvm-elf`)
# with deterministic path remapping so CI and operators can independently reproduce
# the exact guest ELF and verify `guest_image_id()`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUEST_DIR="$REPO_ROOT/verification/spdx-zk-guest"
OUT_ELF="${1:-$GUEST_DIR/elf/spdx-zk-guest.elf}"
TOOLCHAIN="${RISC0_RUST_TOOLCHAIN:-risc0}"

if ! rustup toolchain list | grep -q "^${TOOLCHAIN}"; then
  echo "error: rustup toolchain '${TOOLCHAIN}' not found." >&2
  echo "Install pinned RISC Zero toolchain r0.1.97.0 (SHA-256: 100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53) and link with: rustup toolchain link risc0 <dir>" >&2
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
if [[ -f "$GUEST_DIR/Cargo.lock" || -f "$REPO_ROOT/Cargo.lock" ]]; then
  LOCK_FLAG=(--locked)
fi

mkdir -p "$(dirname "$OUT_ELF")"

TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"

CARGO_INCREMENTAL=0 \
CARGO_PROFILE_RELEASE_LTO=true \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
SOURCE_DATE_EPOCH=1704067200 \
RISC0_FEATURE_bigint2="" \
CARGO_ENCODED_RUSTFLAGS="$ENCODED_RUSTFLAGS" \
cargo "+${TOOLCHAIN}" build \
  --manifest-path "$GUEST_DIR/Cargo.toml" \
  --target riscv32im-risc0-zkvm-elf \
  --target-dir "$TARGET_DIR" \
  --features zkvm-guest \
  --release \
  "${LOCK_FLAG[@]}"

BUILT_ELF="$TARGET_DIR/riscv32im-risc0-zkvm-elf/release/arkhe-spdx-zk-guest"
cp "$BUILT_ELF" "$OUT_ELF"
ELF_SHA256="$(sha256sum "$OUT_ELF" | awk '{print $1}')"
ELF_BYTES="$(wc -c < "$OUT_ELF" | tr -d ' ')"
echo "Built reproducible SPDX zkVM guest ELF: $OUT_ELF (${ELF_BYTES} bytes, sha256=${ELF_SHA256})"
