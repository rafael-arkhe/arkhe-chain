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
    0xc5, 0xc1, 0x3c, 0xdd, 0xf2, 0xc3, 0x11, 0x02,
    0x1f, 0x67, 0x62, 0xf6, 0x10, 0xd2, 0x74, 0xe9,
    0x56, 0x21, 0x67, 0xd3, 0x34, 0xef, 0x39, 0x7a,
    0xe7, 0xba, 0x0b, 0xb7, 0x75, 0xbe, 0xaf, 0xa3,
];

/// Compiled `Digest32` pin for `formal/agi_params.json`.
pub const COMPILED_AGI_PARAMS_DIGEST: Digest32 = Digest32(COMPILED_AGI_PARAMS_DIGEST_BYTES);

/// Lowercase hexadecimal representation of `COMPILED_AGI_PARAMS_DIGEST`.
pub const COMPILED_AGI_PARAMS_DIGEST_HEX: &str = "c5c13cddf2c311021f6762f610d274e9562167d334ef397ae7ba0bb775beafa3";
