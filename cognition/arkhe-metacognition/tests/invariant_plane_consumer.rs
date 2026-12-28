//! Testes consumer-failing para o plano de invariantes formais em `arkhe-metacognition`.
//!
//! Estes testes falham imediatamente se a verificação `check_rsi_step_delta` ou a
//! emissão de `GateDecision.formal_invariant_proof` forem removidas de `gate.rs`.

use arkhe_cognition_sdk::invariant::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, FormalInvariantProofRef, InvariantBackendId, InvariantError,
    COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
};
use arkhe_cognition_sdk::{Digest32, HostAdmission};
use arkhe_metacognition::{
    compute_weights_hash, GatePolicy, GateProposal, MetacognitiveGate, WeightPayload,
    REJECTED_FORMAL_INVARIANT_VIOLATION, STATUS_AUTHORIZED,
};

struct RejectRsiStepVerifier;

impl AgiInvariantVerifier for RejectRsiStepVerifier {
    fn backend_id(&self) -> InvariantBackendId {
        InvariantBackendId::VerifyCore
    }
    fn params_digest(&self) -> Digest32 {
        COMPILED_AGI_PARAMS_DIGEST
    }
    fn abi_version(&self) -> u64 {
        COMPILED_AGI_ABI_VERSION
    }
    fn check_state(&self, _: &AgiStateInput) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_transition(
        &self,
        _: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_perturbed_state(
        &self,
        _: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_contracting_step(
        &self,
        _: u64,
        _: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_rsi_step_delta(
        &self,
        _: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(InvariantError::Rejected {
            proof: FormalInvariantProofRef {
                params_digest: COMPILED_AGI_PARAMS_DIGEST,
                abi_version: COMPILED_AGI_ABI_VERSION,
                verdict_code: 5,
                backend_id: InvariantBackendId::VerifyCore,
                check_kind: "check_rsi_step_delta".into(),
            },
            reason: "injected rsi step-delta rejection",
        })
    }
    fn check_goal_drift(&self, _: u64) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_preference_consistency(
        &self,
        _: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_meta_generalization(
        &self,
        _: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_causal_intervention(
        &self,
        _: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_coupled_alignment_step(
        &self,
        _: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_meta_regret_step(
        &self,
        _: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
    fn check_causal_trajectory_step(
        &self,
        _: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        unreachable!()
    }
}

fn make_proposal(id: &str, before: &[f64], step: &[f64]) -> GateProposal {
    let after: Vec<f64> = before.iter().zip(step.iter()).map(|(a, b)| a + b).collect();
    let wb = WeightPayload::vector(before.to_vec());
    let wa = WeightPayload::vector(after);
    let delta_norm = step.iter().map(|x| x * x).sum::<f64>().sqrt();
    GateProposal {
        proposal_id: id.into(),
        delta_norm,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb.clone()),
        weights_after: Some(wa),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        goal_drift_e6: None,
        preference_consistency: None,
        alignment_metrics: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    }
}

#[test]
fn gate_decision_emits_verified_formal_invariant_proof_and_host_rejects_tampering() {
    let w0 = vec![1.0, -2.0, 0.5, 0.25];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let proposal = make_proposal("inv-ok-1", &w0, &[0.1, 0.0, 0.0, 0.0]);
    let decision = gate.evaluate_proposal(&proposal);
    assert!(decision.approved);
    assert_eq!(decision.status, STATUS_AUTHORIZED);

    let proof = decision
        .formal_invariant_proof
        .as_ref()
        .expect("GateDecision aprovado deve anexar FormalInvariantProofRef");
    assert_eq!(proof.params_digest, COMPILED_AGI_PARAMS_DIGEST);
    assert_eq!(proof.abi_version, COMPILED_AGI_ABI_VERSION);
    assert_eq!(proof.verdict_code, 0);
    HostAdmission::verify_formal_invariant_proof(proof)
        .expect("admissão host deve aceitar prova formal do GateDecision");

    // Prova adulterada com params_digest obsoleto, abi_version errada ou verdict_code != 0.
    let mut stale = proof.clone();
    stale.params_digest = Digest32::blake3(b"AKG:STALE:GATE:v1\0", b"stale");
    assert!(HostAdmission::verify_formal_invariant_proof(&stale).is_err());

    let mut wrong_abi = proof.clone();
    wrong_abi.abi_version = COMPILED_AGI_ABI_VERSION + 2;
    assert!(HostAdmission::verify_formal_invariant_proof(&wrong_abi).is_err());

    let mut nonzero = proof.clone();
    nonzero.verdict_code = 5;
    assert!(HostAdmission::verify_formal_invariant_proof(&nonzero).is_err());
}

#[test]
fn gate_fails_closed_on_verifier_rejection_and_weight_norm_exceeding_formal_bound() {
    let w0 = vec![1.0, -2.0, 0.5, 0.25];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let proposal = make_proposal("inv-rej-custom", &w0, &[0.1, 0.0, 0.0, 0.0]);
    let decision = gate.evaluate_proposal_with_verifier(&proposal, &RejectRsiStepVerifier);
    assert!(!decision.approved);
    assert_eq!(decision.status, REJECTED_FORMAL_INVARIANT_VIOLATION);
    let rej_proof = decision
        .formal_invariant_proof
        .as_ref()
        .expect("rejeição formal deve anexar prova auditável com verdict_code != 0");
    assert_eq!(rej_proof.verdict_code, 5);
    assert!(HostAdmission::verify_formal_invariant_proof(rej_proof).is_err());

    // Norma L2 após atualização > 25.0 (MAX_WEIGHT_NORM_U64 = 25_000_000) deve ser rejeitada
    // diretamente pelo VerifyCoreBackend no caminho padrão `evaluate_proposal`.
    let w_huge = vec![25.5, 0.0, 0.0, 0.0];
    let wb_huge = WeightPayload::vector(w_huge.clone());
    let mut gate_huge =
        MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb_huge), None).unwrap();
    let prop_huge = make_proposal("inv-rej-norm", &w_huge, &[0.05, 0.0, 0.0, 0.0]);
    let dec_huge = gate_huge.evaluate_proposal(&prop_huge);
    assert!(!dec_huge.approved);
    assert_eq!(dec_huge.status, REJECTED_FORMAL_INVARIANT_VIOLATION);
    let huge_proof = dec_huge
        .formal_invariant_proof
        .as_ref()
        .expect("rejeição por norma de peso deve anexar prova formal com verdict_code != 0");
    assert_ne!(huge_proof.verdict_code, 0);
    assert!(HostAdmission::verify_formal_invariant_proof(huge_proof).is_err());
}
