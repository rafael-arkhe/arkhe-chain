//! RISC Zero zkVM guest program for Arkhe P2P settlement, BFT quorum, and inference verification.
//!
//! Reads a length-prefixed CBOR `GuestRequest` frame from the RISC Zero host via
//! `risc0_zkvm::guest::env::read_slice`, enforces `MAX_GUEST_INPUT_BYTES`, verifies the
//! cryptographic witness, and commits the ABI-encoded `SettlementPublicValues`,
//! `BftQuorumPublicValues`, or `InferencePublicValues` to the zkVM journal via
//! `risc0_zkvm::guest::env::commit_slice`.

#[cfg(target_os = "zkvm")]
fn main() {
    use arkhe_zkvm_guest::{decode_and_execute_guest_frame, MAX_GUEST_INPUT_BYTES};
    use risc0_zkvm::guest::env;

    let mut len_bytes = [0u8; 4];
    env::read_slice(&mut len_bytes);
    let len = u32::from_le_bytes(len_bytes) as usize;
    assert!(
        len > 0 && len <= MAX_GUEST_INPUT_BYTES,
        "arkhe-zkvm-guest input frame exceeds strict size cap"
    );

    let mut raw_input = vec![0u8; len];
    env::read_slice(&mut raw_input);

    let public_values_abi = decode_and_execute_guest_frame(&raw_input)
        .expect("arkhe-zkvm-guest cryptographic verification failed");
    env::commit_slice(&public_values_abi);
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    panic!(
        "arkhe-zkvm-guest binary must be compiled for target riscv32im-risc0-zkvm-elf using the pinned risc0 toolchain"
    );
}
