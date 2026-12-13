//! RISC Zero zkVM guest program for `arkhe/spdx23-obligations/v2-zk`.
//!
//! Reads the private `SpdxZkGuestInput` witness from the host, enforces strict
//! size bounds (512 KiB SBOM, 16 MiB artifact), verifies the governance Ed25519
//! signature over `SignedLicensePolicyRegistry`, verifies the SBOM issuer
//! Ed25519 signature over `sbom_digest`, evaluates the SPDX-2.3 document via
//! `arkhe_spdx_eval::evaluate_spdx_document`, and commits ONLY the public
//! cryptographic commitments (`ZkSpdxPublicInputs`) to the zkVM journal.

use arkhe_spdx_eval::{execute_spdx_zk_guest, SpdxZkGuestInput};

const MAX_GUEST_INPUT_BYTES: usize = 17 * 1024 * 1024;

#[cfg(feature = "zkvm-guest")]
fn main() {
    use risc0_zkvm::guest::env;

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
        postcard::from_bytes(&raw_input).expect("failed to decode SpdxZkGuestInput");
    let public_inputs =
        execute_spdx_zk_guest(&guest_input).expect("SPDX-2.3 ZK compliance verification failed");
    let journal_bytes =
        postcard::to_allocvec(&public_inputs).expect("failed to encode ZkSpdxPublicInputs");
    env::commit_slice(&journal_bytes);
}

#[cfg(not(feature = "zkvm-guest"))]
fn main() {
    use std::io::{self, Read, Write};

    let mut raw_input = Vec::new();
    io::stdin()
        .read_to_end(&mut raw_input)
        .expect("failed to read SPDX ZK guest input from stdin");
    assert!(
        raw_input.len() <= MAX_GUEST_INPUT_BYTES,
        "SPDX ZK guest input frame exceeds strict size cap"
    );
    let guest_input: SpdxZkGuestInput =
        postcard::from_bytes(&raw_input).expect("failed to decode SpdxZkGuestInput");
    let public_inputs =
        execute_spdx_zk_guest(&guest_input).expect("SPDX-2.3 ZK compliance verification failed");
    let journal_bytes =
        postcard::to_allocvec(&public_inputs).expect("failed to encode ZkSpdxPublicInputs");
    io::stdout()
        .write_all(&journal_bytes)
        .expect("failed to write ZkSpdxPublicInputs to stdout");
}
