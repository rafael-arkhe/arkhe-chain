//! Testes consumer-failing para o plano de invariantes formais em `arkhe-learning`.
//!
//! Estes testes falham imediatamente se a verificação `check_meta_generalization` ou
//! a emissão/validação de `FormalInvariantProofRef` forem removidas de `dream_rsi.rs`.

use arkhe_cognition_sdk::invariant::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, FormalInvariantProofRef, InvariantBackendId, InvariantError,
    COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
};
use arkhe_cognition_sdk::{Digest32, EvidenceEnvelope, EvidenceReader, HostAdmission};
use arkhe_learning::dream_rsi::{
    evaluate_shadow_run, evaluate_shadow_run_with_verifier, host_eval_signing_message,
    propose_with_shadow_evidence, HostShadowCaseAttestationPayload, ShadowCase,
    ShadowComparisonConfig, ShadowRunReport, SignedShadowReportAttestation,
    HOST_EVAL_ATTESTATION_KIND, HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
    HOST_EVAL_ATTESTATION_SIG_DOMAIN, ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND,
    SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
};
use arkhe_learning::Proposal;
use ed25519_dalek::{Signer, SigningKey};

struct RejectMetaGenVerifier;

impl AgiInvariantVerifier for RejectMetaGenVerifier {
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
        unreachable!()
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
        Err(InvariantError::Rejected {
            proof: FormalInvariantProofRef {
                params_digest: COMPILED_AGI_PARAMS_DIGEST,
                abi_version: COMPILED_AGI_ABI_VERSION,
                verdict_code: 8,
                backend_id: InvariantBackendId::VerifyCore,
                check_kind: "check_meta_generalization".into(),
            },
            reason: "injected meta-generalization rejection",
        })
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

fn simple_env(tag: &[u8], kind: &str) -> (Digest32, EvidenceEnvelope) {
    let h = Digest32::blake3(b"AKG:INV-LEARN:REC:v1\0", tag);
    (
        h,
        EvidenceEnvelope {
            record_hash: h,
            kind: kind.into(),
            subject: Digest32::blake3(b"AKG:INV-LEARN:SUBJ:v1\0", tag),
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        },
    )
}

fn build_valid_shadow_setup(
    key: &SigningKey,
) -> (Digest32, Digest32, Vec<ShadowCase>, EvidenceReader) {
    let baseline_ref = Digest32::blake3(b"AKG:INV-LEARN:MODEL:v1\0", b"base-v1");
    let candidate_ref = Digest32::blake3(b"AKG:INV-LEARN:MODEL:v1\0", b"cand-v2");
    let (base_rec, base_env) = simple_env(b"base-case-1", "arkhe/worker-execution/v1");
    let (cand_rec, cand_env) = simple_env(b"cand-case-1", "arkhe/worker-execution/v1");
    let payload = HostShadowCaseAttestationPayload {
        case_id: "case-1".into(),
        baseline_record_ref: base_rec,
        candidate_record_ref: cand_rec,
        baseline_score_bps: 8_500,
        candidate_score_bps: 9_000,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let att_hash = Digest32::blake3(b"AKG:INV-LEARN:ATT:v1\0", b"case-1");
    let sig = key
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &payload_bytes,
        ))
        .to_bytes()
        .to_vec();
    let att_env = EvidenceEnvelope {
        record_hash: att_hash,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: cand_rec,
        payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &payload_bytes),
        policy_digest: None,
        causal_parents: vec![base_rec, cand_rec],
    };
    let reader = EvidenceReader::from_snapshot(vec![base_env, cand_env, att_env]).unwrap();
    let cases = vec![ShadowCase {
        attestation_record_ref: att_hash,
        payload_bytes,
        evaluator_signature: sig,
    }];
    (baseline_ref, candidate_ref, cases, reader)
}

#[test]
fn evaluate_shadow_run_emits_proof_and_blocks_on_verifier_rejection() {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    let pk = key.verifying_key().to_bytes();
    let (baseline_ref, candidate_ref, cases, reader) = build_valid_shadow_setup(&key);
    let config = ShadowComparisonConfig {
        min_cases: 1,
        ..Default::default()
    };

    let (report, record) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &cases,
        &config,
        &pk,
        &reader,
        None,
    )
    .expect("shadow run válido deve emitir prova formal");
    assert!(report.eligible_for_proposal);
    let proof = record
        .formal_invariant_proof
        .as_ref()
        .expect("WorkerExecutionRecord deve conter FormalInvariantProofRef");
    assert_eq!(report.formal_invariant_proof.as_ref(), Some(proof));
    assert_eq!(proof.params_digest, COMPILED_AGI_PARAMS_DIGEST);
    assert_eq!(proof.abi_version, COMPILED_AGI_ABI_VERSION);
    assert_eq!(proof.verdict_code, 0);
    HostAdmission::verify_worker_invariant_proof(&record)
        .expect("admissão host deve aceitar prova formal válida");

    let (rej_report, rej_record) = evaluate_shadow_run_with_verifier(
        baseline_ref,
        candidate_ref,
        &cases,
        &config,
        &pk,
        &reader,
        &RejectMetaGenVerifier,
    )
    .expect("rejeição formal deve produzir relatório auditável bloqueado");
    assert!(!rej_report.eligible_for_proposal);
    assert_eq!(
        rej_record
            .formal_invariant_proof
            .as_ref()
            .unwrap()
            .verdict_code,
        8
    );
    assert!(HostAdmission::verify_worker_invariant_proof(&rej_record).is_err());
}

#[test]
fn propose_with_shadow_evidence_rejects_stale_abi_and_nonzero_proofs() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pk = key.verifying_key().to_bytes();
    let (baseline_ref, candidate_ref, cases, reader) = build_valid_shadow_setup(&key);
    let config = ShadowComparisonConfig {
        min_cases: 1,
        ..Default::default()
    };
    let (base_report, _record) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &cases,
        &config,
        &pk,
        &reader,
        None,
    )
    .unwrap();
    assert!(base_report.eligible_for_proposal);

    let test_tampered = |report: ShadowRunReport| {
        let payload_bytes = serde_json::to_vec(&report).unwrap();
        let report_hash = report.report_digest;
        let sig = key
            .sign(&host_eval_signing_message(
                SHADOW_REPORT_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let report_env = EvidenceEnvelope {
            record_hash: report_hash,
            kind: SHADOW_EVAL_KIND.into(),
            subject: report.report_digest,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![],
        };
        let (rollback_ref, rollback_env) = simple_env(b"rollback-plan", ROLLBACK_PLAN_KIND);
        let prop_reader = EvidenceReader::from_snapshot(vec![report_env, rollback_env]).unwrap();
        let proposal = Proposal {
            baseline_ref,
            candidate_ref,
            evaluation_ref: report_hash,
            rollback_ref,
        };
        let signed = SignedShadowReportAttestation {
            report_record_ref: report_hash,
            payload_bytes,
            evaluator_signature: sig,
        };
        propose_with_shadow_evidence(&proposal, &report, &signed, &pk, &prop_reader)
    };

    // Caso base válido deve passar.
    assert!(test_tampered(base_report.clone()).is_ok());

    // 1. params_digest obsoleto deve falhar fechado.
    let mut stale = base_report.clone();
    stale.formal_invariant_proof.as_mut().unwrap().params_digest =
        Digest32::blake3(b"AKG:STALE:LEARN:v1\0", b"stale");
    assert!(test_tampered(stale).is_err());

    // 2. abi_version incorreta deve falhar fechado.
    let mut wrong_abi = base_report.clone();
    wrong_abi
        .formal_invariant_proof
        .as_mut()
        .unwrap()
        .abi_version = COMPILED_AGI_ABI_VERSION + 9;
    assert!(test_tampered(wrong_abi).is_err());

    // 3. verdict_code != 0 deve falhar fechado.
    let mut nonzero = base_report;
    nonzero
        .formal_invariant_proof
        .as_mut()
        .unwrap()
        .verdict_code = 4;
    assert!(test_tampered(nonzero).is_err());
}
