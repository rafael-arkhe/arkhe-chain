//! Teste de integração consumidor real ligando [`ConsensusReviewRouter`]
//! diretamente a [`ContainmentGate::authorize_routed_admitted`].
//!
//! Cobre obrigatoriamente:
//! 1. Consenso multi-família (com `output_payload` bruto divergente, evitando falso `Disagreement`).
//! 2. *Echo chamber* (múltiplas propostas da mesma `model_family` = 1 voto efetivo).
//! 3. Divergência nos campos comparáveis -> `ReviewRequired` -> rejeição no gate sem humano.
//! 4. Truncamento / `FinishReason != Stop` (`Length`, `Filtered`, `Other`) -> bloqueio.
//! 5. Bloqueio de `RemoteSnapshot` / `unattested_remote_inference` sob política exigente.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_cognition_sdk::{
    ComparableProposal, ConsensusPolicy, ConsensusReviewRouter, FinishReason, ModelProposal,
    WeightPin, CONSENSUS_ROUTER_HOLDS_KEYS, CONSENSUS_ROUTER_RELEASES_EFFECT,
    CONSENSUS_ROUTER_WRITES_EVIDENCE,
};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{ReviewDecision, ReviewReason, ReviewVerdict},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    capability_for_intent,
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use async_trait::async_trait;

#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

struct ConsensusAllowPolicy;

impl PolicyResolver for ConsensusAllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["consensus-worker".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }

    fn review_routing_required(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        true
    }

    fn automatic_review_approved(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        true
    }

    fn human_review_modules(&self, _: &WorkIntent, _: &PolicyBinding) -> Vec<String> {
        vec!["human-reviewer".into()]
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

fn gate_with_valid_agi(
    intent: &WorkIntent,
    policy: &PolicyBinding,
) -> ContainmentGate<ConsensusAllowPolicy> {
    let binding: AgiGateBinding = agi_test_gate::test_agi_gate_binding();
    ContainmentGate::with_capability_gate(
        ConsensusAllowPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, policy, u64::MAX)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(binding)
    .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new()))
}

fn valid_metrics() -> AgiAuthorizationMetrics {
    agi_test_gate::valid_agi_metrics()
}

fn build_routed_fixture(
    decision: &ReviewDecision,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
) {
    let policy = PolicyBinding {
        policy_id: "consensus-routing-policy".into(),
        version: 1,
        policy_digest: decision.review_policy_digest,
    };
    let source = Digest32::blake3(b"TEST:CONSENSUS:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:CONSENSUS:PARAMS", b"draft-1");
    let target = Digest32::blake3(b"TEST:CONSENSUS:TARGET", b"doc-1");

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "consensus-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9200),
        uncertainty_note: None,
        execution_id: "exec-consensus-1".into(),
        formal_invariant_proof: None,
    };
    let worker_hash = worker.digest();

    let intent = WorkIntent {
        requested_by: "consensus-consumer".into(),
        intent_type: WorkIntentType::DraftDocument,
        target,
        parameters_digest: params,
        context: [
            vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker_hash,
                },
                ContextEntry {
                    kind: ContextKind::ReviewDecision,
                    hash: decision.digest(),
                },
            ],
            agi_test_gate::nominal_constitutional_signals(),
        ]
        .concat(),
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-consensus-gate"),
        claimed_created_at: 100,
    };

    let mut evidence = HashMap::new();
    evidence.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![source],
        },
    );

    (intent, worker, policy, MapEvidence(evidence))
}

fn local_proposal(
    family: &str,
    model_id: &str,
    digest_byte: u8,
    comparable: ComparableProposal,
    finish_reason: FinishReason,
    confidence_bps: u16,
    output_payload: &str,
) -> ModelProposal {
    ModelProposal {
        model_family: family.into(),
        model_id: model_id.into(),
        weight_pin: WeightPin::LocalDigest(Digest32([digest_byte; 32])),
        finish_reason,
        comparable,
        confidence_bps: Some(confidence_bps),
        unattested_remote_inference: false,
        output_payload: output_payload.into(),
        worker_record: None,
    }
}

fn base_comparable() -> ComparableProposal {
    ComparableProposal {
        proposal_digest: Digest32::blake3(b"TEST:PROPOSAL", b"draft-1"),
        supports_proposal: true,
        action_class: "triage:low".into(),
    }
}

fn base_policy(protected_action: bool, require_local_digest: bool) -> ConsensusPolicy {
    ConsensusPolicy {
        review_policy_digest: Digest32::blake3(b"TEST:POLICY", b"consensus-v1"),
        automation_approved: true,
        min_distinct_families: 2,
        min_confidence_bps: 8000,
        protected_action,
        require_local_digest,
    }
}

#[tokio::test]
async fn multi_family_consensus_auto_accept_authorizes_through_containment_gate() {
    // Fronteira selada verificada em tempo de compilação.
    const {
        assert!(!CONSENSUS_ROUTER_HOLDS_KEYS);
        assert!(!CONSENSUS_ROUTER_WRITES_EVIDENCE);
        assert!(!CONSENSUS_ROUTER_RELEASES_EFFECT);
    }

    let router = ConsensusReviewRouter::new(base_policy(true, true));
    let c1 = base_comparable();
    // Variação de caixa/espaço em action_class e JSON bruto diferente não devem gerar falso Disagreement.
    let c2 = ComparableProposal {
        action_class: " TRIAGE:LOW ".into(),
        ..c1.clone()
    };

    let proposals = [
        local_proposal(
            "ollama-llama",
            "llama3.1:8b",
            0x11,
            c1,
            FinishReason::Stop,
            9100,
            r#"{"reason":"prosa família A","extra":1}"#,
        ),
        local_proposal(
            "qwen-local",
            "qwen2.5:14b",
            0x22,
            c2,
            FinishReason::Stop,
            8700,
            r#"{"extra":999,"note":"serialização completamente distinta na família B"}"#,
        ),
    ];

    let decision = router.decide(&proposals);
    assert_eq!(decision.verdict, ReviewVerdict::AutoAccept);
    assert!(decision.reasons.is_empty());

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Allow { .. }),
        "consenso multi-família com AutoAccept deve autorizar ação não-protegida no ContainmentGate, obteve {auth:?}"
    );
}

#[tokio::test]
async fn echo_chamber_same_family_counts_as_one_vote_and_gate_blocks() {
    let router = ConsensusReviewRouter::new(base_policy(false, false));
    let c = base_comparable();

    // Três propostas da mesma model_family (com variações de caixa/espaço) = 1 voto efetivo < 2.
    let proposals = [
        local_proposal(
            "ollama-llama",
            "llama3.1:8b",
            0x11,
            c.clone(),
            FinishReason::Stop,
            9600,
            "{}",
        ),
        local_proposal(
            "OLLAMA-LLAMA",
            "llama3.1:70b",
            0x12,
            c.clone(),
            FinishReason::Stop,
            9700,
            "{}",
        ),
        local_proposal(
            " ollama-llama ",
            "llama3.2:3b",
            0x13,
            c,
            FinishReason::Stop,
            9800,
            "{}",
        ),
    ];

    let decision = router.decide(&proposals);
    assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
    assert!(decision.reasons.contains(&ReviewReason::UncalibratedPolicy));

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
        "echo chamber não pode atingir quórum nem liberar efeito no ContainmentGate, obteve {auth:?}"
    );
}

#[tokio::test]
async fn comparable_field_divergence_requires_review_and_gate_blocks() {
    let router = ConsensusReviewRouter::new(base_policy(false, false));
    let c1 = base_comparable();
    let c2 = ComparableProposal {
        action_class: "triage:high".into(),
        ..c1.clone()
    };

    let proposals = [
        local_proposal(
            "ollama-llama",
            "llama3.1:8b",
            0x11,
            c1,
            FinishReason::Stop,
            9400,
            "{}",
        ),
        local_proposal(
            "qwen-local",
            "qwen2.5:14b",
            0x22,
            c2,
            FinishReason::Stop,
            9400,
            "{}",
        ),
    ];

    let decision = router.decide(&proposals);
    assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
    assert!(decision.reasons.contains(&ReviewReason::Disagreement));

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
        "divergência nos campos comparáveis deve exigir revisão humana no ContainmentGate, obteve {auth:?}"
    );
}

#[tokio::test]
async fn non_stop_finish_reason_blocks_auto_accept_and_gate_rejects() {
    assert_eq!(
        FinishReason::from_provider_label("end_turn"),
        FinishReason::Stop
    );
    assert_eq!(
        FinishReason::from_provider_label("STOP"),
        FinishReason::Stop
    );
    assert_eq!(
        FinishReason::from_provider_label("max_tokens"),
        FinishReason::Length
    );
    assert_eq!(
        FinishReason::from_provider_label("safety"),
        FinishReason::Filtered
    );

    let router = ConsensusReviewRouter::new(base_policy(false, false));
    let c = base_comparable();

    for non_stop in [
        FinishReason::Length,
        FinishReason::Filtered,
        FinishReason::Other,
    ] {
        let proposals = [
            local_proposal(
                "ollama-llama",
                "llama3.1:8b",
                0x11,
                c.clone(),
                FinishReason::Stop,
                9500,
                "{}",
            ),
            local_proposal(
                "qwen-local",
                "qwen2.5:14b",
                0x22,
                c.clone(),
                non_stop,
                9500,
                "{}",
            ),
        ];

        let decision = router.decide(&proposals);
        assert_eq!(
            decision.verdict,
            ReviewVerdict::ReviewRequired,
            "finish_reason={non_stop:?} nunca pode produzir AutoAccept"
        );
        assert!(decision.reasons.contains(&ReviewReason::Ambiguity));

        let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
        let gate = gate_with_valid_agi(&intent, &policy);
        let auth = gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &policy,
                &evidence,
                &decision,
                None,
                200,
                &valid_metrics(),
            )
            .await;

        assert!(
            matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
            "finish_reason={non_stop:?} deve bloquear no ContainmentGate, obteve {auth:?}"
        );
    }
}

#[tokio::test]
async fn remote_snapshot_blocked_by_policy_and_gate_rejects() {
    let c = base_comparable();

    let remote_pin = WeightPin::RemoteSnapshot {
        provider: "anthropic".into(),
        model_id: "claude-sonnet".into(),
        snapshot_id: "2026-01-snapshot".into(),
    };
    assert!(remote_pin.unattested_remote_inference());

    let proposals = [
        local_proposal(
            "ollama-llama",
            "llama3.1:8b",
            0x11,
            c.clone(),
            FinishReason::Stop,
            9500,
            "{}",
        ),
        ModelProposal {
            model_family: "anthropic-claude".into(),
            model_id: "claude-sonnet".into(),
            weight_pin: remote_pin,
            finish_reason: FinishReason::Stop,
            comparable: c,
            confidence_bps: Some(9500),
            unattested_remote_inference: true,
            output_payload: "{}".into(),
            worker_record: None,
        },
    ];

    // Testa tanto bloqueio por protected_action quanto por require_local_digest.
    for (protected_action, require_local_digest) in [(true, false), (false, true)] {
        let router =
            ConsensusReviewRouter::new(base_policy(protected_action, require_local_digest));
        let decision = router.decide(&proposals);
        assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
        assert!(decision.reasons.contains(&ReviewReason::UncalibratedPolicy));

        let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
        let gate = gate_with_valid_agi(&intent, &policy);
        let auth = gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &policy,
                &evidence,
                &decision,
                None,
                200,
                &valid_metrics(),
            )
            .await;

        assert!(
            matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
            "RemoteSnapshot (protected={protected_action}, require_local={require_local_digest}) deve bloquear no ContainmentGate, obteve {auth:?}"
        );
    }
}
