//! Testes de integração fail-closed para [`StrictConstitutionalGate`].
//!
//! Valida:
//! - Emissão de [`ConstitutionalAuthorizationReceipt`] real cobrindo os 18 invariantes;
//! - Rejeição fail-closed quando provas do kernel estão ausentes (`StrictKernelProofs::unverified()`);
//! - Rejeição de replay de `operation_id` (`INV-ARKHE-07`);
//! - Rejeição de época expirada ou futura fora da janela (`INV-ARKHE-10`);
//! - Ignorar tags `arkhe:constitutional:*` em `WorkIntent.context`;
//! - Integração com [`CapabilityChecker`] externo (aprovação e recusa fail-closed).

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_core::{
    enforcement::CONSTITUTIONAL_SIGNAL_PREFIX,
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, VerificationOutcome, CONSTITUTIONAL_MANIFEST_SHA256,
    CONSTITUTIONAL_MANIFEST_VERSION,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    AuthorizationDecision, CapabilityChecker, ContainmentGate, DenyReason, GateDecision,
    StrictConstitutionalGate, StrictKernelProofs,
};
use async_trait::async_trait;

struct AllowPolicy;

impl PolicyResolver for AllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["worker-mod".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

struct StaticCapabilityChecker(bool);

#[async_trait]
impl CapabilityChecker for StaticCapabilityChecker {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        if self.0 {
            GateDecision::Allow {
                action: action.to_string(),
            }
        } else {
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            }
        }
    }
}

fn fixture(
    request_key: &[u8],
    claimed_created_at: i64,
    extra_context: Vec<ContextEntry>,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    AgiAuthorizationMetrics,
) {
    let policy = PolicyBinding {
        policy_id: "strict-const-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:STRICT:POLICY", b"strict-const-policy"),
    };
    let source = Digest32::blake3(b"TEST:STRICT:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:STRICT:PARAMS", b"params-1");
    let target = Digest32::blake3(b"TEST:STRICT:TARGET", b"target-1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: "exec-strict-1".into(),
    };
    let worker_hash = worker.digest();

    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker_hash,
        },
    ];
    context.extend(extra_context);

    let intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::Publish,
        target,
        parameters_digest: params,
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(request_key),
        claimed_created_at,
    };

    let mut map = HashMap::new();
    map.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![],
        },
    );

    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);
    (intent, worker, policy, MapEvidence(map), metrics)
}

fn strict_gate(
    allow_capability: bool,
    max_epoch_window: i64,
) -> StrictConstitutionalGate<AllowPolicy> {
    let base = ContainmentGate::with_agi_gate_and_capability_checker(
        AllowPolicy,
        AgiGateBinding::embedded_wasm(),
        Arc::new(StaticCapabilityChecker(allow_capability)),
    );
    StrictConstitutionalGate::new(base, max_epoch_window)
}

#[tokio::test]
async fn strict_gate_approves_with_real_18_invariant_receipt() {
    let gate = strict_gate(true, 60);
    let (intent, worker, policy, evidence, metrics) = fixture(b"req-strict-ok", 1_000, vec![]);
    let proofs = StrictKernelProofs::from_verified_admission(&intent, &worker);

    let receipt = gate
        .authorize_and_attest(
            &intent, &worker, &policy, &evidence, &metrics, 1_030, &proofs,
        )
        .await
        .expect("valid request with kernel proofs must produce a real receipt");

    assert_eq!(receipt.manifest_version, CONSTITUTIONAL_MANIFEST_VERSION);
    assert_eq!(receipt.manifest_sha256, CONSTITUTIONAL_MANIFEST_SHA256);
    assert!(receipt.is_complete_pass());
    assert_eq!(receipt.evaluations.len(), ArkheInvariant::ALL.len());
    assert!(receipt
        .evaluations
        .iter()
        .all(|e| e.outcome == VerificationOutcome::Pass));
}

#[tokio::test]
async fn strict_gate_rejects_missing_kernel_proofs_fail_closed() {
    let gate = strict_gate(true, 60);
    let (intent, worker, policy, evidence, metrics) =
        fixture(b"req-strict-unverified", 1_000, vec![]);
    let proofs = StrictKernelProofs::unverified();

    let err = gate
        .authorize_and_attest(
            &intent, &worker, &policy, &evidence, &metrics, 1_010, &proofs,
        )
        .await
        .expect_err("unverified kernel proofs must fail closed");

    match err {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("FAIL_CLOSED"),
                "expected FAIL_CLOSED rejection, got: {reason}"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn strict_gate_rejects_replayed_operation_id_inv_arkhe_07() {
    let gate = strict_gate(true, 60);
    let (intent, worker, policy, evidence, metrics) = fixture(b"req-strict-replay", 1_000, vec![]);
    let proofs = StrictKernelProofs::from_verified_admission(&intent, &worker);

    gate.authorize_and_attest(
        &intent, &worker, &policy, &evidence, &metrics, 1_010, &proofs,
    )
    .await
    .expect("first submission should pass");

    let replay_err = gate
        .authorize_and_attest(
            &intent, &worker, &policy, &evidence, &metrics, 1_015, &proofs,
        )
        .await
        .expect_err("replayed operation_id must be rejected by INV-ARKHE-07");

    match replay_err {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-07"),
                "expected INV-ARKHE-07 replay rejection, got: {reason}"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn strict_gate_rejects_stale_and_future_epochs_inv_arkhe_10() {
    let gate = strict_gate(true, 60);

    // Stale epoch: now - claimed_created_at = 61 > 60.
    let (stale_intent, worker, policy, evidence, metrics) =
        fixture(b"req-strict-stale", 1_000, vec![]);
    let proofs = StrictKernelProofs::from_verified_admission(&stale_intent, &worker);
    let stale_err = gate
        .authorize_and_attest(
            &stale_intent,
            &worker,
            &policy,
            &evidence,
            &metrics,
            1_061,
            &proofs,
        )
        .await
        .expect_err("stale epoch must be rejected by INV-ARKHE-10");
    match stale_err {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "expected INV-ARKHE-10 stale rejection, got: {reason}"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }

    // Future epoch: claimed_created_at > now.
    let (future_intent, worker2, policy2, evidence2, metrics2) =
        fixture(b"req-strict-future", 2_000, vec![]);
    let proofs2 = StrictKernelProofs::from_verified_admission(&future_intent, &worker2);
    let future_err = gate
        .authorize_and_attest(
            &future_intent,
            &worker2,
            &policy2,
            &evidence2,
            &metrics2,
            1_500,
            &proofs2,
        )
        .await
        .expect_err("future epoch must be rejected by INV-ARKHE-10");
    match future_err {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "expected INV-ARKHE-10 future rejection, got: {reason}"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}

#[tokio::test]
async fn strict_gate_ignores_caller_constitutional_context_tags() {
    let gate = strict_gate(true, 60);
    let spoofed_tag = ContextEntry {
        kind: ContextKind::Named(format!("{CONSTITUTIONAL_SIGNAL_PREFIX}replay_detected")),
        hash: Digest32::blake3(b"TEST:TAG", b"spoofed"),
    };
    let (intent, worker, policy, evidence, metrics) =
        fixture(b"req-strict-ignore-tags", 1_000, vec![spoofed_tag]);
    let proofs = StrictKernelProofs::from_verified_admission(&intent, &worker);

    // Must derive signals strictly from kernel proofs and ignore caller context tags.
    let receipt = gate
        .authorize_and_attest(
            &intent, &worker, &policy, &evidence, &metrics, 1_010, &proofs,
        )
        .await
        .expect("StrictConstitutionalGate must ignore arkhe:constitutional:* context tags");
    assert!(receipt.is_complete_pass());
}

#[tokio::test]
async fn strict_gate_fails_closed_when_external_capability_checker_denies() {
    let gate = strict_gate(false, 60);
    let (intent, worker, policy, evidence, metrics) = fixture(b"req-strict-no-cap", 1_000, vec![]);
    let proofs = StrictKernelProofs::from_verified_admission(&intent, &worker);

    let err = gate
        .authorize_and_attest(
            &intent, &worker, &policy, &evidence, &metrics, 1_010, &proofs,
        )
        .await
        .expect_err("denied external capability must fail closed");

    match err {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("capability gate denied"),
                "expected capability denial, got: {reason}"
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }
}
