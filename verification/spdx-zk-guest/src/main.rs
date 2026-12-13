//! RISC Zero zkVM guest program for `arkhe/spdx23-obligations/v2-zk`.
//!
//! Reads the private `SpdxZkGuestInput` witness from the host, enforces strict
//! size bounds (512 KiB SBOM, 16 MiB artifact), verifies the governance Ed25519
//! signature over `SignedLicensePolicyRegistry`, verifies the SBOM issuer
//! Ed25519 signature over `sbom_digest`, evaluates the SPDX-2.3 document via
//! `arkhe_spdx_eval::evaluate_spdx_document`, and commits ONLY the public
//! cryptographic commitments (`ZkSpdxPublicInputs`) to the zkVM journal.

use arkhe_spdx_eval::{execute_spdx_zk_guest, SpdxZkGuestInput};
use risc0_zkvm::guest::env;

const MAX_GUEST_INPUT_BYTES: usize = 21 * 1024 * 1024;

fn main() {
    let mut len_bytes = [0u8; 4];
    env::read_slice(&mut len_bytes);
    let len = u32::from_le_bytes(len_bytes) as usize;
    assert!(
        len <= MAX_GUEST_INPUT_BYTES,
        "SPDX ZK guest input frame exceeds strict size cap"
    );
    let mut raw_input = vec![0u8; len];
    env::read_slice(&mut raw_input);
    let guest_input: SpdxZkGuestInput =
        serde_json::from_slice(&raw_input).expect("failed to decode SpdxZkGuestInput");
    let public_inputs =
        execute_spdx_zk_guest(&guest_input).expect("SPDX-2.3 ZK compliance verification failed");
    let journal_bytes =
        postcard::to_allocvec(&public_inputs).expect("failed to encode ZkSpdxPublicInputs");
    env::commit_slice(&journal_bytes);
}
