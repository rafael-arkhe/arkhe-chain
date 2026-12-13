//! RISC Zero zkVM guest program for Arkhe P2P settlement, BFT quorum, and inference verification.
//!
//! Reads a length-prefixed CBOR `GuestRequest` from the host via `risc0_zkvm::guest::env::read_slice`,
//! verifies the cryptographic payload using `arkhe_zkvm_guest::execute_guest_request`, and commits
//! the canonical Solidity ABI-encoded `publicValues` to the zkVM journal via `env::commit_slice`.

#[cfg(target_os = "zkvm")]
const MAX_GUEST_INPUT_BYTES: usize = 8 * 1024 * 1024;

#[cfg(target_os = "zkvm")]
fn main() {
    use arkhe_zkvm_guest::{execute_guest_request, GuestRequest};
    use risc0_zkvm::guest::env::{commit_slice, read_slice};

    let mut len_bytes = [0u8; 4];
    read_slice(&mut len_bytes);
    let len = u32::from_le_bytes(len_bytes) as usize;
    assert!(
        len <= MAX_GUEST_INPUT_BYTES,
        "Entrada do guest zkVM excede o limite máximo de tamanho"
    );

    let mut raw_input = vec![0u8; len];
    read_slice(&mut raw_input);

    let request: GuestRequest = ciborium::from_reader(raw_input.as_slice())
        .expect("Falha ao decodificar requisição CBOR do guest zkVM");

    let public_values_abi =
        execute_guest_request(&request).expect("Falha na verificação criptográfica do guest zkVM");

    commit_slice(&public_values_abi);
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    eprintln!(
        "arkhe-zkvm-guest é um binário RISC Zero zkVM; compile com --target riscv32im-risc0-zkvm-elf usando o toolchain +risc0."
    );
    std::process::exit(1);
}
