//! Programa guest RISC Zero 3.1.0 (`riscv32im-risc0-zkvm-elf`) do `arkhe-zkvm-guest`.
//!
//! Lê o frame CBOR prefixado por comprimento (`u32` little-endian, limitado a 8 MiB),
//! executa a verificação criptográfica determinística via `execute_guest_request` e
//! compromete os valores públicos ABI-codificados no journal RISC Zero.

#![cfg_attr(target_os = "zkvm", no_main)]

use arkhe_zkvm_guest::{execute_guest_request, GuestRequest};

/// Tamanho máximo do payload CBOR aceito pelo guest (8 MiB, alinhado a `arkhe-zkvm-prover`).
const MAX_GUEST_INPUT_BYTES: usize = 8 * 1024 * 1024;

#[cfg(target_os = "zkvm")]
risc0_zkvm::guest::entry!(main);

#[cfg(target_os = "zkvm")]
fn main() {
    use risc0_zkvm::guest::env;

    let mut len_bytes = [0u8; 4];
    env::read_slice(&mut len_bytes);
    let len = u32::from_le_bytes(len_bytes) as usize;
    assert!(
        len <= MAX_GUEST_INPUT_BYTES,
        "Entrada CBOR do guest zkVM excede o limite de 8 MiB"
    );

    let mut stdin_bytes = vec![0u8; len];
    env::read_slice(&mut stdin_bytes);

    let request: GuestRequest = ciborium::from_reader(stdin_bytes.as_slice())
        .expect("Erro ao decodificar requisição CBOR do guest zkVM");

    let public_values_abi =
        execute_guest_request(&request).expect("Falha na verificação criptográfica do guest zkVM");

    env::commit_slice(&public_values_abi);
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    use std::io::{self, Read, Write};

    let mut len_bytes = [0u8; 4];
    io::stdin()
        .read_exact(&mut len_bytes)
        .expect("Erro ao ler prefixo de comprimento da entrada CBOR");
    let len = u32::from_le_bytes(len_bytes) as usize;
    assert!(
        len <= MAX_GUEST_INPUT_BYTES,
        "Entrada CBOR do guest zkVM excede o limite de 8 MiB"
    );

    let mut stdin_bytes = vec![0u8; len];
    io::stdin()
        .read_exact(&mut stdin_bytes)
        .expect("Erro ao ler payload CBOR da entrada padrão");

    let request: GuestRequest = ciborium::from_reader(stdin_bytes.as_slice())
        .expect("Erro ao decodificar requisição CBOR do guest zkVM");

    let public_values_abi =
        execute_guest_request(&request).expect("Falha na verificação criptográfica do guest zkVM");

    io::stdout()
        .write_all(&public_values_abi)
        .expect("Erro ao gravar journal ABI na saída padrão");
}
