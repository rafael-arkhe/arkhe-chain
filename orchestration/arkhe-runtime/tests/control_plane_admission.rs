use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{
        HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
        ReviewVerdict,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_kernel::host_telemetry::{
    HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
};
use arkhe_runtime::control_plane::{
    router, ControlPlaneAdmission, ControlPlaneEndpoint, EnqueuedDispatch,
    InMemoryBrokerDispatchEnqueue, PolicyStatements, ProtectedAdmissionRequest,
};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

struct MemoryEvidence {
    records: HashMap<Digest32, EvidenceEnvelope>,
}

#[async_trait]
impl EvidenceReader for MemoryEvidence {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.records.get(&record_hash).cloned())
    }
}

fn build_fixture(
    signer: &SigningKey,
    sign_bundle: bool,
    version: u64,
    include_human_review: bool,
) -> (ProtectedAdmissionRequest, Arc<MemoryEvidence>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let statements = PolicyStatements {
        allowed_intents: vec![WorkIntentType::Publish],
        allowed_modules: vec!["arkhe-analyzer".into()],
        allowed_operations: vec![CognitiveOperation::Decide],
        review_routing_required: true,
        human_review_modules: vec!["arkhe-human-review".into()],
        automatic_review_approved: false,
        allowed_channels: vec!["Network".into()],
    };
    let payload = PolicyPayload {
        policy_id: "prod-protected-v1".into(),
        statements: serde_json::to_value(statements).unwrap(),
    };
    let bundle = if sign_bundle {
        sign_policy_bundle(
            payload,
            version,
            1,
            "arkhe-governance-authority",
            "gov-key-1",
            now - 60,
            now + 3600,
            signer,
        )
    } else {
        SignedPolicyBundle {
            payload,
            version,
            min_version: 1,
            issuer: "arkhe-governance-authority".into(),
            key_id: "gov-key-1".into(),
            issued_at: now - 60,
            expires_at: now + 3600,
            signature: None,
        }
    };

    let source_hash = Digest32::blake3(b"test-source", b"source-report-1");
    let params_hash = Digest32::blake3(b"test-params", b"publish-payload-1");

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "arkhe-analyzer".into(),
        module_version: "1.0.0".into(),
        input_digest: source_hash,
        output_digest: params_hash,
        evidence_refs: vec![source_hash],
        confidence_bps: Some(9500),
        uncertainty_note: None,
        execution_id: "exec-1".into(),
        formal_invariant_proof: None,
    };
    let worker_digest = worker.digest();

    let decision = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![ReviewReason::HighImpact],
        review_policy_digest: bundle.payload_digest(),
    };

    // Build intent first to compute operation_id (operation_id does not depend on context).
    let base_intent = WorkIntent {
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"test-target", b"prod-api"),
        parameters_digest: params_hash,
        requested_by: "agent-prod".into(),
        request_identity: RequestIdentity::new(b"req-001"),
        context: vec![],
        context_refs: vec![source_hash],
        claimed_created_at: now,
    };

    let review_record = HumanReviewRecord {
        verdict: HumanVerdict::Approve,
        reviewer: "alice@arkhe.example".into(),
        requested_by: "agent-prod".into(),
        operation_id: base_intent.operation_id(),
        parameters_digest: params_hash,
        analysis_digest: worker_digest,
        policy_digest: bundle.payload_digest(),
        routing_digest: decision.digest(),
        reviewed_at: now - 10,
        expires_at: now + 1800,
    };
    let human_attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "arkhe-human-review".into(),
        module_version: "1.0.0".into(),
        input_digest: worker_digest,
        output_digest: review_record.digest(),
        evidence_refs: vec![worker_digest],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "review-1".into(),
        formal_invariant_proof: None,
    };
    let human_att_digest = human_attestation.digest();

    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source_hash,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker_digest,
        },
        ContextEntry {
            kind: ContextKind::ReviewDecision,
            hash: decision.digest(),
        },
    ];
    if include_human_review {
        context.push(ContextEntry {
            kind: ContextKind::HumanReview,
            hash: human_att_digest,
        });
    }

    let intent = WorkIntent {
        context,
        ..base_intent
    };
    let telemetry_attestation = SignedHostTelemetryBundle::sign(
        HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 960_000,
            next_utility_e6: 910_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(1_000),
            rsi_step_delta: Some(HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 200_000,
                loss_after_e6: 180_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 50_000,
            }),
            issued_at: now - 5,
        },
        signer,
    )
    .expect("sign host telemetry");

    let mut records = HashMap::new();
    records.insert(
        worker_digest,
        EvidenceEnvelope {
            record_hash: worker_digest,
            kind: "WorkerExecutionRecord".into(),
            subject: source_hash,
            payload_digest: worker_digest,
            policy_digest: Some(bundle.payload_digest()),
            causal_parents: vec![source_hash],
        },
    );
    records.insert(
        human_att_digest,
        EvidenceEnvelope {
            record_hash: human_att_digest,
            kind: "WorkerExecutionRecord".into(),
            subject: worker_digest,
            payload_digest: human_att_digest,
            policy_digest: Some(bundle.payload_digest()),
            causal_parents: vec![worker_digest],
        },
    );

    let req = ProtectedAdmissionRequest {
        policy_bundle: bundle,
        intent,
        worker_record: worker,
        review_decision: decision,
        human_review: include_human_review.then_some(HumanReviewEvidence {
            review: review_record,
            attestation: human_attestation,
        }),
        telemetry_attestation: Some(telemetry_attestation),
        action: "publish".into(),
        scope: "prod-api".into(),
        required_channels: vec!["Network".into()],
        payload: json!({"target": "prod-api", "artifact": "release-1"}),
        closed_mandate: None,
        authenticated_nonce: None,
    };
    (req, Arc::new(MemoryEvidence { records }))
}

#[tokio::test]
async fn control_plane_admits_signed_policy_and_enqueues_fenced_job() {
    let signer = SigningKey::from_bytes(&[42u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store.insert_signing("gov-key-1", &signer).unwrap();

    let (req, evidence) = build_fixture(&signer, true, 2, true);
    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let app = router(Arc::new(ControlPlaneEndpoint {
        admission: ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store,
            min_policy_version: 2,
            evidence,
            queue: queue.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
        },
        token: "0123456789abcdef0123456789abcdef".into(),
        actor: "agent-prod".into(),
    }));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/dispatch/admit")
                .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let enqueued: EnqueuedDispatch = serde_json::from_slice(&body).unwrap();
    assert_eq!(enqueued.state, "READY");
    assert_eq!(enqueued.fence, 0);
    assert_eq!(queue.list_jobs().len(), 1);

    // Query status endpoint
    let status_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/dispatch/{}", enqueued.operation_id))
                .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn control_plane_rejects_unsigned_rolled_back_or_unreviewed_requests() {
    let signer = SigningKey::from_bytes(&[42u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store.insert_signing("gov-key-1", &signer).unwrap();

    // 1. Unsigned bundle rejected
    let (unsigned_req, evidence) = build_fixture(&signer, false, 2, true);
    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let admission = ControlPlaneAdmission {
        tenant_id: "tenant-prod".into(),
        trust_store: trust_store.clone(),
        min_policy_version: 2,
        evidence,
        queue: queue.clone(),
        telemetry_verifying_key: Some(signer.verifying_key()),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(admission
        .admit_protected_work(&unsigned_req, now)
        .await
        .is_err());
    assert!(queue.list_jobs().is_empty());

    // 2. Rolled-back policy version rejected
    let (rollback_req, evidence2) = build_fixture(&signer, true, 1, true);
    let admission2 = ControlPlaneAdmission {
        tenant_id: "tenant-prod".into(),
        trust_store: trust_store.clone(),
        min_policy_version: 2,
        evidence: evidence2,
        queue: queue.clone(),
        telemetry_verifying_key: Some(signer.verifying_key()),
    };
    assert!(admission2
        .admit_protected_work(&rollback_req, now)
        .await
        .is_err());
    assert!(queue.list_jobs().is_empty());

    // 3. Missing human review rejected by ContainmentGate::authorize_routed_admitted
    let (unreviewed_req, evidence3) = build_fixture(&signer, true, 2, false);
    let admission3 = ControlPlaneAdmission {
        tenant_id: "tenant-prod".into(),
        trust_store,
        min_policy_version: 2,
        evidence: evidence3,
        queue: queue.clone(),
        telemetry_verifying_key: Some(signer.verifying_key()),
    };
    assert!(admission3
        .admit_protected_work(&unreviewed_req, now)
        .await
        .is_err());
    assert!(queue.list_jobs().is_empty());
}
