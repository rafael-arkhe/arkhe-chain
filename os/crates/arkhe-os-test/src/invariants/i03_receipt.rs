//! I-03 — Recibo AFiR: Every paid inference produces a signed occurrence receipt.
//! Falsificador: Assinar com chave errada ou reusar nonce => Recibo rejeitado fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::HashSet;

/// Perfil AFiR (384 bytes ou payload estruturado canônico)
#[derive(Debug, Clone)]
pub struct AfirReceipt {
    pub nonce: u64,
    pub client_pubkey: [u8; 32],
    pub worker_pubkey: [u8; 32],
    pub model_cid: String,
    pub prompt_hash: [u8; 32],
    pub output_hash: [u8; 32],
    pub signature: [u8; 64],
}

impl AfirReceipt {
    pub fn message_bytes(
        nonce: u64,
        client: &[u8; 32],
        worker: &[u8; 32],
        model_cid: &str,
        p_hash: &[u8; 32],
        o_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-afir-receipt-v1:");
        hasher.update(&nonce.to_be_bytes());
        hasher.update(client);
        hasher.update(worker);
        hasher.update(model_cid.as_bytes());
        hasher.update(p_hash);
        hasher.update(o_hash);
        hasher.finalize().as_bytes().to_vec()
    }
}

pub struct ReceiptValidator {
    seen_nonces: HashSet<u64>,
}

impl ReceiptValidator {
    pub fn new() -> Self {
        Self {
            seen_nonces: HashSet::new(),
        }
    }

    pub fn validate(&mut self, receipt: &AfirReceipt) -> Result<(), &'static str> {
        // 1. Checagem de replay de nonce
        if self.seen_nonces.contains(&receipt.nonce) {
            return Err("Nonce repetido detectado (replay attack)");
        }

        // 2. Verificação de assinatura
        let msg = AfirReceipt::message_bytes(
            receipt.nonce,
            &receipt.client_pubkey,
            &receipt.worker_pubkey,
            &receipt.model_cid,
            &receipt.prompt_hash,
            &receipt.output_hash,
        );

        let vk = VerifyingKey::from_bytes(&receipt.worker_pubkey)
            .map_err(|_| "Chave pública do worker inválida")?;
        let sig = Signature::from_bytes(&receipt.signature);

        vk.verify(&msg, &sig)
            .map_err(|_| "Assinatura inválida no recibo AFiR")?;

        self.seen_nonces.insert(receipt.nonce);
        Ok(())
    }
}

impl Default for ReceiptValidator {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_test_i03() -> FalsifierResult {
    let seed1 = [42u8; 32];
    let signing_key = SigningKey::from_bytes(&seed1);
    let worker_pubkey = signing_key.verifying_key().to_bytes();
    let client_pubkey = [1u8; 32];
    let model_cid = "bafk-model-7b".to_string();
    let prompt_hash = [2u8; 32];
    let output_hash = [3u8; 32];
    let nonce = 1001u64;

    let msg = AfirReceipt::message_bytes(
        nonce,
        &client_pubkey,
        &worker_pubkey,
        &model_cid,
        &prompt_hash,
        &output_hash,
    );
    let sig = signing_key.sign(&msg);

    let valid_receipt = AfirReceipt {
        nonce,
        client_pubkey,
        worker_pubkey,
        model_cid: model_cid.clone(),
        prompt_hash,
        output_hash,
        signature: sig.to_bytes(),
    };

    let mut validator = ReceiptValidator::new();
    let valid_ok = validator.validate(&valid_receipt).is_ok();

    // Falsificador 1: Reusar o mesmo nonce (replay attack)
    let f1_nonce_rejected = validator.validate(&valid_receipt).is_err();

    // Falsificador 2: Assinatura adulterada / chave errada
    let seed2 = [99u8; 32];
    let wrong_signing_key = SigningKey::from_bytes(&seed2);
    let bad_sig = wrong_signing_key.sign(&msg);
    let bad_receipt = AfirReceipt {
        nonce: 1002,
        signature: bad_sig.to_bytes(),
        ..valid_receipt.clone()
    };
    let f2_sig_rejected = validator.validate(&bad_receipt).is_err();

    FalsifierResult::evaluate(
        InvariantId::I03,
        valid_ok,
        f1_nonce_rejected && f2_sig_rejected,
        "Recibo com nonce duplicado ou assinatura forjada é rejeitado fail-closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i03_falsifier() {
        let res = run_test_i03();
        assert!(res.passed);
    }
}
