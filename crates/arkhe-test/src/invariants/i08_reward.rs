//! I-08 — Reward por prova: Rewards flow only against verified work.
//! Falsificador: Pagar recompensa sem recibo/MMR/verificação válida => Pagamento bloqueado.

use crate::harness::falsifier::{FalsifierResult, InvariantId};

#[derive(Debug, Clone)]
pub struct RewardClaim {
    pub worker_id: String,
    pub amount: u64,
    pub afir_receipt_cid: Option<String>,
    pub mmr_inclusion_proof_valid: bool,
    pub verification_passed: bool,
}

pub struct RewardSettler;

impl RewardSettler {
    pub fn process_reward(claim: &RewardClaim) -> Result<(), &'static str> {
        if claim.afir_receipt_cid.is_none() {
            return Err("Recompensa negada: recibo AFiR ausente");
        }
        if !claim.verification_passed {
            return Err("Recompensa negada: prova de inferência não foi verificada com sucesso");
        }
        if !claim.mmr_inclusion_proof_valid {
            return Err("Recompensa negada: recibo não está devidamente ancorado na MMR local");
        }
        if claim.amount == 0 {
            return Err("Montante zero inválido");
        }
        Ok(())
    }
}

pub fn run_test_i08() -> FalsifierResult {
    let valid_claim = RewardClaim {
        worker_id: "worker-gpu-node-42".to_string(),
        amount: 500,
        afir_receipt_cid: Some("bafk-receipt-xyz".to_string()),
        mmr_inclusion_proof_valid: true,
        verification_passed: true,
    };
    let valid_ok = RewardSettler::process_reward(&valid_claim).is_ok();

    // Falsificador 1: Reivindicar reward sem recibo
    let mut bad_claim_1 = valid_claim.clone();
    bad_claim_1.afir_receipt_cid = None;
    let f1_no_receipt_rejected = RewardSettler::process_reward(&bad_claim_1).is_err();

    // Falsificador 2: Reivindicar com verificação falha
    let mut bad_claim_2 = valid_claim.clone();
    bad_claim_2.verification_passed = false;
    let f2_unverified_rejected = RewardSettler::process_reward(&bad_claim_2).is_err();

    // Falsificador 3: Reivindicar sem prova de inclusão MMR
    let mut bad_claim_3 = valid_claim.clone();
    bad_claim_3.mmr_inclusion_proof_valid = false;
    let f3_no_mmr_rejected = RewardSettler::process_reward(&bad_claim_3).is_err();

    FalsifierResult::evaluate(
        InvariantId::I08,
        valid_ok,
        f1_no_receipt_rejected && f2_unverified_rejected && f3_no_mmr_rejected,
        "Tentativa de pagamento sem recibo, sem verificação ou sem MMR é bloqueada fail-closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i08_falsifier() {
        let res = run_test_i08();
        assert!(res.passed);
    }
}
