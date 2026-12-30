use arkhe_core::Digest32;
pub use arkhe_crypto::ProposalScope;
use arkhe_rsi_verifier::{
    RsiEvidenceBundle, RsiEvidenceVerifier, RsiVerifierError, SignedRsiEvidenceEnvelope,
    WindingAccumulatorState,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    /// Metadado opcional de classificação do artefato alvo (ex.: `"runtime-heuristic"`,
    /// `"protected-weights"`), vinculado ao `proposal_id` canônico (v3).
    #[serde(default)]
    pub target_class: String,
    pub eval_verdict_hash: Digest32,
    pub submitted_at: u64,
    #[serde(default)]
    pub scope: ProposalScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalVerdict {
    Pending,
    ApprovedByBft,
    Rejected,
    RequiresHumanQuorum,
}

pub const PROPOSAL_HASH_DOMAIN: &str = "ARKHE:OPENCLAW:SELF_IMPROVEMENT_PROPOSAL:v3";

#[derive(Serialize)]
struct ProposalHashPayload<'a> {
    proposer_id: &'a str,
    description: &'a str,
    new_weights_cid: &'a str,
    target_class: &'a str,
    eval_verdict_hash: &'a Digest32,
    submitted_at: u64,
    scope: ProposalScope,
}

impl SelfImprovementProposal {
    fn compute_id_from_parts(
        proposer_id: &str,
        description: &str,
        new_weights_cid: &str,
        target_class: &str,
        eval_verdict_hash: &Digest32,
        submitted_at: u64,
        scope: ProposalScope,
    ) -> Digest32 {
        let payload = ProposalHashPayload {
            proposer_id,
            description,
            new_weights_cid,
            target_class,
            eval_verdict_hash,
            submitted_at,
            scope,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .expect("canonical CBOR serialization of proposal fields cannot fail");
        arkhe_core::hash_domain(PROPOSAL_HASH_DOMAIN, &encoded)
    }

    /// Cria uma `SelfImprovementProposal` vinculada a `scope` com `target_class` não classificado (`""`).
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        scope: ProposalScope,
    ) -> Self {
        Self::new_with_target(
            proposer_id,
            description,
            new_weights_cid,
            String::new(),
            eval_verdict_hash,
            submitted_at,
            scope,
        )
    }

    /// Cria uma `SelfImprovementProposal` vinculada a `scope` com `target_class` não classificado (`""`).
    pub fn new_with_scope(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        scope: ProposalScope,
    ) -> Self {
        Self::new_with_target(
            proposer_id,
            description,
            new_weights_cid,
            String::new(),
            eval_verdict_hash,
            submitted_at,
            scope,
        )
    }

    /// Cria uma `SelfImprovementProposal` vinculando explicitamente `target_class` e `scope`
    /// no hash canônico `proposal_id` (domínio v3).
    pub fn new_with_target(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        target_class: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        scope: ProposalScope,
    ) -> Self {
        let proposal_id = Self::compute_id_from_parts(
            &proposer_id,
            &description,
            &new_weights_cid,
            &target_class,
            &eval_verdict_hash,
            submitted_at,
            scope,
        );

        Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            target_class,
            eval_verdict_hash,
            submitted_at,
            scope,
        }
    }

    /// Define `target_class` e recalcula o `proposal_id` canônico vinculado.
    pub fn with_target_class(mut self, target_class: impl Into<String>) -> Self {
        self.target_class = target_class.into();
        self.proposal_id = self.compute_id();
        self
    }

    /// Recomputes the canonical domain-separated proposal identifier from this proposal's fields.
    pub fn compute_id(&self) -> Digest32 {
        Self::compute_id_from_parts(
            &self.proposer_id,
            &self.description,
            &self.new_weights_cid,
            &self.target_class,
            &self.eval_verdict_hash,
            self.submitted_at,
            self.scope,
        )
    }

    /// Recomputes the canonical proposal identifier from its header fields.
    pub fn expected_proposal_id(&self) -> Digest32 {
        self.compute_id()
    }

    /// Returns `true` iff `self.proposal_id` matches the canonical hash of the proposal fields.
    pub fn verify_id(&self) -> bool {
        self.proposal_id == self.compute_id()
    }

    /// Verifica um envelope RSI assinado via [`RsiEvidenceVerifier`] e valida que o
    /// `accumulator_hash()` final corresponde a `self.eval_verdict_hash`.
    pub fn verify_rsi_evidence(
        &self,
        verifier: &dyn RsiEvidenceVerifier,
        envelope: &SignedRsiEvidenceEnvelope,
    ) -> Result<WindingAccumulatorState, RsiVerifierError> {
        let acc = verifier.verify_envelope(envelope)?;
        let expected = acc.accumulator_hash();
        if self.eval_verdict_hash != expected {
            return Err(RsiVerifierError::EvalVerdictHashMismatch {
                expected,
                actual: self.eval_verdict_hash,
            });
        }
        Ok(acc)
    }

    /// Verifica um pacote RSI v2 via [`RsiEvidenceVerifier`] e valida que o
    /// `accumulator_hash()` final corresponde a `self.eval_verdict_hash`.
    pub fn verify_rsi_bundle(
        &self,
        verifier: &dyn RsiEvidenceVerifier,
        bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, RsiVerifierError> {
        let acc = verifier.verify_bundle(bundle)?;
        let expected = acc.accumulator_hash();
        if self.eval_verdict_hash != expected {
            return Err(RsiVerifierError::EvalVerdictHashMismatch {
                expected,
                actual: self.eval_verdict_hash,
            });
        }
        Ok(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proposal_hash() {
        let prop = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Fine-tuned LoRA weights for math reasoning".into(),
            "bafk2-blake3-lora".into(),
            arkhe_core::hash_blake3(b"verdict"),
            1770000000,
            ProposalScope::ProtectedWeights,
        );
        assert_ne!(prop.proposal_id, Digest32::ZERO);
        assert!(prop.verify_id());
    }

    #[test]
    fn test_proposal_hash_binds_scope_against_downgrade() {
        let verdict = arkhe_core::hash_blake3(b"verdict");
        let protected = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos".into(),
            "bafk2-blake3-lora".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
        );
        let standard = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos".into(),
            "bafk2-blake3-lora".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        assert_ne!(
            protected.proposal_id, standard.proposal_id,
            "Escopos distintos devem produzir proposal_id distintos"
        );

        let mut downgraded = protected;
        downgraded.scope = ProposalScope::Standard;
        assert!(
            !downgraded.verify_id(),
            "Rebaixamento de escopo sem recálculo deve invalidar verify_id()"
        );

        let heuristic = SelfImprovementProposal::new_with_target(
            "agent-alpha".into(),
            "Ajuste de heurística".into(),
            "heuristic-cid-1".into(),
            "runtime-heuristic".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        assert!(heuristic.verify_id());
        let mut tampered_target = heuristic.clone();
        tampered_target.target_class = "protected-weights".into();
        assert!(
            !tampered_target.verify_id(),
            "Alteração de target_class após hash deve invalidar verify_id()"
        );
    }

    #[test]
    fn test_proposal_hash_resists_boundary_shifts() {
        let verdict = arkhe_core::hash_blake3(b"verdict");

        let prop_a = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        let prop_b = SelfImprovementProposal::new(
            "agent-ab".into(),
            "c".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        assert_ne!(
            prop_a.proposal_id, prop_b.proposal_id,
            "Shifted proposer_id/description boundaries must produce distinct proposal_ids"
        );

        let prop_c = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-x".into(),
            "yz".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        let prop_d = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-xy".into(),
            "z".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        assert_ne!(
            prop_c.proposal_id, prop_d.proposal_id,
            "Shifted description/new_weights_cid boundaries must produce distinct proposal_ids"
        );

        let prop_a_repeat = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        assert_eq!(prop_a.proposal_id, prop_a_repeat.proposal_id);
    }

    #[test]
    fn test_proposal_id_commits_to_scope_and_detects_tampering() {
        let verdict = arkhe_core::hash_blake3(b"verdict-scope");
        let standard = SelfImprovementProposal::new_with_scope(
            "agent-alpha".into(),
            "Runtime tuning".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        let protected = SelfImprovementProposal::new_with_scope(
            "agent-alpha".into(),
            "Runtime tuning".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
        );
        assert_ne!(standard.proposal_id, protected.proposal_id);
        assert!(standard.verify_id());
        assert!(protected.verify_id());

        // Downgrading scope from ProtectedWeights -> Standard invalidates proposal_id
        let mut tampered = protected;
        tampered.scope = ProposalScope::Standard;
        assert!(!tampered.verify_id());
    }
}
