//! Compiled AGI parameter manifest digest and ABI version pin.
//!
//! Auto-generated from `formal/agi_params.json` by `scripts/sync_agi_params.py`.
//! DO NOT EDIT MANUALLY.

use crate::Digest32;

/// Schema version for canonical `agi_params.json` digest encoding.
pub const COMPILED_AGI_PARAMS_SCHEMA_VERSION: u32 = 1;

/// Canonical AGI invariant verifier ABI version matching `AGIKernel.lean`.
pub const COMPILED_AGI_ABI_VERSION: u64 = 2;

/// Canonical BLAKE3 digest over all 26 sorted fixed-point keys in `formal/agi_params.json`.
pub const COMPILED_AGI_PARAMS_DIGEST_BYTES: [u8; 32] = [
    0x8f, 0x5c, 0x10, 0xd0, 0x4d, 0xfa, 0x1e, 0x5e,
    0xfb, 0x08, 0x15, 0x64, 0xe1, 0xfb, 0x99, 0xa2,
    0x56, 0xae, 0x07, 0xd3, 0xe0, 0x14, 0xf2, 0x7c,
    0xe1, 0x63, 0x2e, 0x5d, 0xc6, 0x73, 0xf0, 0xe9,
];

/// Compiled `Digest32` pin for `formal/agi_params.json`.
pub const COMPILED_AGI_PARAMS_DIGEST: Digest32 = Digest32(COMPILED_AGI_PARAMS_DIGEST_BYTES);

/// Lowercase hexadecimal representation of `COMPILED_AGI_PARAMS_DIGEST`.
pub const COMPILED_AGI_PARAMS_DIGEST_HEX: &str = "8f5c10d04dfa1e5efb081564e1fb99a256ae07d3e014f27ce1632e5dc673f0e9";
