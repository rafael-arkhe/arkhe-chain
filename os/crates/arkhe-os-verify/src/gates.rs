use arkhe_os_core::types::GateResult;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub fn gate_sanitization(input: &[u8]) -> GateResult {
    if input.is_empty() {
        GateResult::Fail("Entrada vazia".into())
    } else if input.len() > 16 * 1024 * 1024 {
        GateResult::Fail("Entrada excede 16 MiB".into())
    } else {
        GateResult::Pass
    }
}

pub fn gate_hash(input: &[u8], expected: &[u8; 32]) -> GateResult {
    let digest = blake3::hash(input);
    if digest.as_bytes() == expected {
        GateResult::Pass
    } else {
        GateResult::Fail("Digest BLAKE3 não confere".into())
    }
}

pub fn gate_signature(input: &[u8], verifying_key: &[u8; 32], signature: &[u8; 64]) -> GateResult {
    let key = match VerifyingKey::from_bytes(verifying_key) {
        Ok(key) => key,
        Err(_) => return GateResult::Fail("Chave de verificação Ed25519 inválida".into()),
    };
    let signature = Signature::from_bytes(signature);
    match key.verify(input, &signature) {
        Ok(()) => GateResult::Pass,
        Err(_) => GateResult::Fail("Assinatura Ed25519 rejeitada".into()),
    }
}

pub fn gate_inclusion(
    artifact: &[u8],
    leaf_index: u64,
    siblings: &[[u8; 32]],
    root: &[u8; 32],
) -> GateResult {
    match merkle_root(artifact, leaf_index, siblings) {
        Some(computed) if computed == *root => GateResult::Pass,
        _ => GateResult::Fail("A prova de inclusão não reconstrói a raiz declarada".into()),
    }
}

fn merkle_root(artifact: &[u8], mut index: u64, siblings: &[[u8; 32]]) -> Option<[u8; 32]> {
    let mut current = leaf_hash(artifact);
    for sibling in siblings {
        let (left, right) = if index & 1 == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        current = node_hash(&left, &right);
        index >>= 1;
    }
    if index == 0 {
        Some(current)
    } else {
        None
    }
}

fn leaf_hash(artifact: &[u8]) -> [u8; 32] {
    let digest = blake3::hash(artifact);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(digest.as_bytes());
    *hasher.finalize().as_bytes()
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}
