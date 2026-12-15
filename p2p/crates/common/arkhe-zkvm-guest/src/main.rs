#![no_main]
sp1_zkvm::entrypoint!(main);

use arkhe_zkvm_guest::{execute_guest_request, GuestRequest};

pub fn main() {
    let stdin_bytes = sp1_zkvm::io::read_vec();

    let request: GuestRequest = ciborium::from_reader(stdin_bytes.as_slice())
        .expect("Erro ao decodificar requisição CBOR do guest zkVM");

    let public_values_abi =
        execute_guest_request(&request).expect("Falha na verificação criptográfica do guest zkVM");

    sp1_zkvm::io::commit_slice(&public_values_abi);
}
