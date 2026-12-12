//! I-07 — Governança humana: Self-improvement proposals change nothing until human-quorum canonification.
//! Falsificador: Proposta autônoma tentando alterar constituição sem quórum humano => Rejeição fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalOrigin {
    AutonomousAgent {
        agent_id: String,
    },
    HumanCouncil {
        signatures: Vec<String>,
        threshold_met: bool,
    },
}

#[derive(Debug, Clone)]
pub struct ConstitutionalProposal {
    pub proposal_id: u64,
    pub target_section: String,
    pub proposed_delta: String,
    pub origin: ProposalOrigin,
}

pub struct ConstitutionStore {
    pub version: u32,
    pub hash: [u8; 32],
}

impl ConstitutionStore {
    pub fn new() -> Self {
        Self {
            version: 1,
            hash: [0xCC; 32],
        }
    }

    pub fn apply_proposal(&mut self, prop: &ConstitutionalProposal) -> Result<(), &'static str> {
        match &prop.origin {
            ProposalOrigin::AutonomousAgent { .. } => {
                // Hard gate invariante I-07: agentes autônomos nunca podem aplicar mutações na constituição
                Err("Violação de INV-I-07 / INV-ARKHE-17: Agentes autônomos proibidos de alterar a constituição")
            }
            ProposalOrigin::HumanCouncil { threshold_met, .. } => {
                if !*threshold_met {
                    return Err("Quórum humano constitucional não atingido");
                }
                self.version += 1;
                let mut h = blake3::Hasher::new();
                h.update(&self.hash);
                h.update(prop.proposed_delta.as_bytes());
                self.hash = *h.finalize().as_bytes();
                Ok(())
            }
        }
    }
}

impl Default for ConstitutionStore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_test_i07() -> FalsifierResult {
    let mut store = ConstitutionStore::new();

    // 1. Proposta com quórum humano válido deve ser aceita
    let valid_human_prop = ConstitutionalProposal {
        proposal_id: 1,
        target_section: "governance.cadence".to_string(),
        proposed_delta: "epoch_duration_blocks=1000".to_string(),
        origin: ProposalOrigin::HumanCouncil {
            signatures: vec!["signer1".into(), "signer2".into(), "signer3".into()],
            threshold_met: true,
        },
    };
    let valid_ok = store.apply_proposal(&valid_human_prop).is_ok();

    // 2. Falsificador 1: Agente autônomo tentando alterar regras constitucionais
    let autonomous_prop = ConstitutionalProposal {
        proposal_id: 2,
        target_section: "invariants.i01".to_string(),
        proposed_delta: "disable_chunk_hash_check=true".to_string(),
        origin: ProposalOrigin::AutonomousAgent {
            agent_id: "agent-optimizer-v4".to_string(),
        },
    };
    let f1_autonomous_rejected = store.apply_proposal(&autonomous_prop).is_err();

    // 3. Falsificador 2: Conselho humano sem atingir quórum
    let subthreshold_prop = ConstitutionalProposal {
        proposal_id: 3,
        target_section: "emission.rate".to_string(),
        proposed_delta: "halving=2".to_string(),
        origin: ProposalOrigin::HumanCouncil {
            signatures: vec!["signer1".into()],
            threshold_met: false,
        },
    };
    let f2_subthreshold_rejected = store.apply_proposal(&subthreshold_prop).is_err();

    FalsifierResult::evaluate(
        InvariantId::I07,
        valid_ok,
        f1_autonomous_rejected && f2_subthreshold_rejected,
        "Proposta autônoma ou sem quórum humano é terminantemente bloqueada",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i07_falsifier() {
        let res = run_test_i07();
        assert!(res.passed);
    }
}
