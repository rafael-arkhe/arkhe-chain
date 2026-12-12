//! Módulo de validação de vetores golden para testes criptográficos.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenAfirVector {
    pub version: u8,
    pub profile: u8,
    pub policy_id_hex: String,
    pub model_fp_hex: String,
    pub chunk_cid: String,
    pub input_hash_hex: String,
    pub output_hash_hex: String,
    pub session_nonce_hex: String,
    pub timestamp: u64,
    pub expected_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenMmrVector {
    pub leaf_count: usize,
    pub leaves_hex: Vec<String>,
    pub expected_append_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenCheckpointVector {
    pub version: u8,
    pub device_id_hex: String,
    pub mmr_size: u64,
    pub prev_ckpt_hex: String,
    pub attestation_status: String,
    pub expected_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenFraudVector {
    pub attack_type: String,
    pub tampered_chunk_index: usize,
    pub expected_rejection: bool,
}

pub fn load_golden_afir() -> GoldenAfirVector {
    let content = include_str!("../vectors/afir/golden_receipt.json");
    serde_json::from_str(content).expect("JSON de vetor golden AFiR válido")
}

pub fn load_golden_mmr() -> GoldenMmrVector {
    let content = include_str!("../vectors/mmr/mmr_consistency.json");
    serde_json::from_str(content).expect("JSON de vetor golden MMR válido")
}

pub fn load_golden_checkpoint() -> GoldenCheckpointVector {
    let content = include_str!("../vectors/checkpoint/golden_checkpoint.json");
    serde_json::from_str(content).expect("JSON de vetor golden Checkpoint válido")
}

pub fn load_golden_fraud() -> GoldenFraudVector {
    let content = include_str!("../vectors/fraud/tampered_chunk_proof.json");
    serde_json::from_str(content).expect("JSON de vetor golden Fraud válido")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_all_golden_vectors() {
        let afir = load_golden_afir();
        assert_eq!(afir.version, 1);
        assert!(afir.expected_valid);

        let mmr = load_golden_mmr();
        assert_eq!(mmr.leaf_count, 4);
        assert!(mmr.expected_append_only);

        let ckpt = load_golden_checkpoint();
        assert_eq!(ckpt.version, 1);
        assert!(ckpt.expected_valid);

        let fraud = load_golden_fraud();
        assert!(fraud.expected_rejection);
    }
}
