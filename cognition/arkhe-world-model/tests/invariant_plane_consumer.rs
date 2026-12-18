//! Testes consumer-failing para o plano de invariantes formais em `arkhe-world-model`.
//!
//! Estes testes falham imediatamente se a verificação via `AgiInvariantVerifier` ou a
//! emissão de `FormalInvariantProofRef` em `WorkerExecutionRecord` forem removidas.

use arkhe_cognition_sdk::invariant::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, FormalInvariantProofRef, InvariantBackendId, InvariantError,
    COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
};
use arkhe_cognition_sdk::{Digest32, HostAdmission};
use arkhe_world_model::simulator::{
    CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, SimulationError,
};
use std::collections::BTreeMap;

struct RejectCausalVerifier;

impl RejectCausalVerifier {
    fn reject(check_kind: &'static str, verdict_code: u8) -> InvariantError {
        InvariantError::Rejected {
            proof: FormalInvariantProofRef {
                params_digest: COMPILED_AGI_PARAMS_DIGEST,
                abi_version: COMPILED_AGI_ABI_VERSION,
                verdict_code,
                backend_id: InvariantBackendId::VerifyCore,
                check_kind: check_kind.into(),
            },
            reason: "injected consumer rejection",
        }
    }
}

impl AgiInvariantVerifier for RejectCausalVerifier {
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
        Err(Self::reject("check_state", 1))
    }
    fn check_transition(
        &self,
        _: &AgiTransitionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_transition", 2))
    }
    fn check_perturbed_state(
        &self,
        _: &AgiPerturbedStateInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_perturbed_state", 3))
    }
    fn check_contracting_step(
        &self,
        _: u64,
        _: u64,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_contracting_step", 4))
    }
    fn check_rsi_step_delta(
        &self,
        _: &AgiRsiStepDeltaInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_rsi_step_delta", 5))
    }
    fn check_goal_drift(&self, _: u64) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_goal_drift", 6))
    }
    fn check_preference_consistency(
        &self,
        _: &AgiPreferenceConsistencyInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_preference_consistency", 7))
    }
    fn check_meta_generalization(
        &self,
        _: &AgiMetaGeneralizationInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_meta_generalization", 8))
    }
    fn check_causal_intervention(
        &self,
        _: &AgiCausalInterventionInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_causal_intervention", 9))
    }
    fn check_coupled_alignment_step(
        &self,
        _: &AgiCoupledAlignmentStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_coupled_alignment_step", 10))
    }
    fn check_meta_regret_step(
        &self,
        _: &AgiMetaRegretStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_meta_regret_step", 11))
    }
    fn check_causal_trajectory_step(
        &self,
        _: &AgiCausalTrajectoryStepInput,
    ) -> Result<FormalInvariantProofRef, InvariantError> {
        Err(Self::reject("check_causal_trajectory_step", 12))
    }
}

fn valid_scenario() -> CausalScenario {
    let mut initial = BTreeMap::new();
    initial.insert("x".into(), 10_000);
    initial.insert("y".into(), 0);
    CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into(), "y".into()],
            edges: vec![CausalEdge {
                from: "x".into(),
                to: "y".into(),
                weight_bps: 5_000,
            }],
        },
        initial_values_bps: initial,
        interventions: vec![Intervention {
            variable: "x".into(),
            value_bps: 20_000,
        }],
        target_variable: "y".into(),
        intervention_metrics: None,
    }
}

#[test]
fn simulate_causal_emits_verified_formal_invariant_proof_ref() {
    let sim = LinearScmBaselineSimulator::default();
    let (_outcome, record) = sim
        .simulate_causal(&valid_scenario())
        .expect("cenário SCM válido deve passar pelo verificador formal");

    let proof = record
        .formal_invariant_proof
        .as_ref()
        .expect("WorkerExecutionRecord deve anexar FormalInvariantProofRef");
    assert_eq!(proof.params_digest, COMPILED_AGI_PARAMS_DIGEST);
    assert_eq!(proof.abi_version, COMPILED_AGI_ABI_VERSION);
    assert_eq!(proof.verdict_code, 0);
    HostAdmission::verify_worker_invariant_proof(&record)
        .expect("admissão host deve aceitar prova formal válida");

    // Prova adulterada com params_digest obsoleto deve ser rejeitada pelo host.
    let mut tampered = record.clone();
    tampered
        .formal_invariant_proof
        .as_mut()
        .unwrap()
        .params_digest = Digest32::blake3(b"AKG:STALE:WORLD:v1\0", b"stale");
    assert!(HostAdmission::verify_worker_invariant_proof(&tampered).is_err());
}

#[test]
fn simulate_causal_fails_closed_when_invariant_verifier_rejects() {
    let sim = LinearScmBaselineSimulator::default();
    let err = sim
        .simulate_causal_with_verifier(&valid_scenario(), &RejectCausalVerifier)
        .expect_err("verificador formal rejeitando deve bloquear a simulação");
    assert!(matches!(
        err,
        SimulationError::FormalInvariantViolation(InvariantError::Rejected { ref proof, .. })
            if proof.check_kind == "check_causal_intervention" && proof.verdict_code == 9
    ));
}
