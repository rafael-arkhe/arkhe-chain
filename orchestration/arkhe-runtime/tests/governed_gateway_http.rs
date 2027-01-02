#![cfg(feature = "sqlite-activation")]
//! HTTP gateway integration tests for `arkhe-runtime::governed_gateway`.
//!
//! Proves that client HTTP requests traverse `execute_governed_with_review()`
//! over `SqliteActivationStore` and `ContainmentGate` without bypass:
//! - Mandatory review blocks without approval (HTTP 409 `REVIEW_REQUIRED`, 0 effects).
//! - Exact signed approval bound to `(action_digest, policy_digest, activation_event_digest)`
//!   allows execution once (rejecting cross-action reuse and single-use replay).
//! - Allowed actions execute with signed receipts verifiable offline in `rbb::mmr`.
//! - Expired active policy and invalid activation signature both fail closed at the gateway.

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::work::WorkIntentType;
use arkhe_core::Digest32;
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{
    verify_offline_bundle, ActivePolicyDocument, ReceiptOutcome, ReviewApproval,
    ACTIVE_POLICY_SCHEMA, REVIEW_APPROVAL_SCHEMA,
};
use arkhe_runtime::governed_gateway::{
    router, ActivatePolicyRequest, GovernedExecuteRequest, GovernedExecuteResponse,
    GovernedGatewayState, MmrCounts,
};
use arkhe_warden::{
    CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
    RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenError, WardenHaltState,
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: &str = "governed-gateway-test-token";
const ACTOR: &str = "agent-client-alpha";
const POLICY_ID: &str = "arkhe-http-policy";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const POLICY_KEY_ID: &str = "dev-founder-policy-key";
const REVIEWER_KEY_ID: &str = "dev-human-reviewer-key";
const RECEIPT_KEY_ID: &str = "dev-kernel-receipt-key";
const CHECKPOINT_KEY_ID: &str = "dev-mmr-checkpoint-key";
const ISSUED_AT: i64 = 1_795_132_800;
const EXPIRES_AT: i64 = 1_797_724_800;
const NOW: i64 = 1_795_270_000;
const BUSY_TIMEOUT_MS: u64 = 5_000;

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arkhe-http-{prefix}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn policy_signer() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}

fn reviewer_signer() -> SigningKey {
    SigningKey::from_bytes(&[44; 32])
}

fn receipt_signer() -> SigningKey {
    SigningKey::from_bytes(&[22; 32])
}

fn checkpoint_signer() -> SigningKey {
    SigningKey::from_bytes(&[33; 32])
}

fn trust_store(key_id: &str, signer: &SigningKey) -> TrustStore {
    let mut store = TrustStore::new();
    store.insert_signing(key_id, signer).unwrap();
    store
}

fn build_policy_bundle(
    version: u64,
    nonce: u8,
    previous: Option<&str>,
    allowed_intents: Vec<WorkIntentType>,
    review_required_intents: Vec<WorkIntentType>,
    expires_at: i64,
) -> (SignedPolicyBundle, Vec<u8>) {
    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents,
        review_required_intents,
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: format!("{nonce:02x}").repeat(16),
        agent_id: AGENT_ID.into(),
        previous_candidate_digest: previous.map(str::to_owned),
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&candidate_bytes),
        context_digest: format!("blake3:{}", "ab".repeat(32)),
        scope: "engineering".into(),
    };
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: POLICY_ID.into(),
            statements: serde_json::to_value(&proposal).unwrap(),
        },
        version,
        1,
        "arkhe-founder",
        POLICY_KEY_ID,
        ISSUED_AT,
        expires_at,
        &policy_signer(),
    );
    (bundle, candidate_bytes)
}

fn count_external_effects(dest_log: &Path) -> usize {
    match std::fs::read_to_string(dest_log) {
        Ok(content) => content.lines().filter(|l| !l.trim().is_empty()).count(),
        Err(_) => 0,
    }
}

struct AllowAllTestWarden;

#[async_trait]
impl WardenClient for AllowAllTestWarden {
    async fn check_grant(
        &self,
        request: &CheckGrantRequest,
    ) -> Result<GrantCheckDecision, WardenError> {
        Ok(GrantCheckDecision::Allow {
            epoch: 1,
            checked_at_unix: request.now_unix,
        })
    }

    async fn revoke_grant(
        &self,
        _grant_id: &str,
        _principal: &str,
        _reason: &str,
    ) -> Result<RevokedGrantRecord, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn reset_with_signed_order(
        &self,
        _signed_order: &SignedWardenOrder,
    ) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn record_outcome(
        &self,
        _order_id: &str,
        _target_address: &str,
        _outcome: KillHookOutcome,
        _detail: &str,
    ) -> Result<OutcomeReportRecord, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn check_zombie_bound(
        &self,
        _order_id: &str,
        _target_address: &str,
        _age_ms: u64,
    ) -> Result<(), WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn status(&self) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }

    async fn health(&self) -> Result<WardenHaltState, WardenError> {
        Err(WardenError::Protocol("unused in test fixture".into()))
    }
}

struct SeededCausalReader {
    allowed: Digest32,
}

#[async_trait]
impl EvidenceReader for SeededCausalReader {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        if record_hash == self.allowed {
            Ok(Some(EvidenceEnvelope {
                record_hash,
                kind: "test-causal-parent".into(),
                subject: Digest32([0x11; 32]),
                payload_digest: record_hash,
                policy_digest: None,
                causal_parents: vec![],
            }))
        } else {
            Ok(None)
        }
    }
}

fn seeded_causal_parent() -> Digest32 {
    Digest32::blake3(b"TEST:HTTP:CAUSAL:PARENT:v1\0", b"seeded-parent-evidence")
}

fn seeded_causal_refs() -> Vec<String> {
    vec![format!("blake3:{}", seeded_causal_parent().to_hex())]
}

fn build_gateway(
    dir: &Path,
    clock_now: Arc<AtomicI64>,
) -> (Arc<GovernedGatewayState>, axum::Router, PathBuf) {
    let db_path = dir.join("gateway_activation.sqlite");
    let dest_log = dir.join("external_effects.jsonl");
    let store = SqliteActivationStore::open(&db_path, BUSY_TIMEOUT_MS).unwrap();

    let dest_for_effect = dest_log.clone();
    let evidence_reader: Arc<dyn EvidenceReader> = Arc::new(SeededCausalReader {
        allowed: seeded_causal_parent(),
    });
    let warden: Arc<dyn WardenClient> = Arc::new(AllowAllTestWarden);
    let state = Arc::new(GovernedGatewayState::new(
        store,
        TOKEN,
        ACTOR,
        trust_store(POLICY_KEY_ID, &policy_signer()),
        trust_store(REVIEWER_KEY_ID, &reviewer_signer()),
        RECEIPT_KEY_ID,
        receipt_signer(),
        CHECKPOINT_KEY_ID,
        checkpoint_signer(),
        Arc::new(move || clock_now.load(Ordering::SeqCst)),
        Arc::new(move |intent, input| {
            let output = format!("EFFECT:{}", String::from_utf8_lossy(input)).into_bytes();
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&dest_for_effect)
                .map_err(|e| e.to_string())?;
            writeln!(f, "{} {}", intent.digest().to_hex(), hex::encode(&output))
                .map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(output)
        }),
        evidence_reader,
        warden,
    ));
    let app = router(Arc::clone(&state));
    (state, app, dest_log)
}

async fn post_json(
    app: &axum::Router,
    uri: &str,
    auth: Option<&str>,
    body: &impl serde::Serialize,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(tok) = auth {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap();
    (status, val)
}

fn target_hex() -> String {
    Digest32::blake3(b"HTTP:TARGET\0", b"governed-destination").to_hex()
}

fn verify_http_response_offline(resp: &GovernedExecuteResponse) {
    let receipt_trust = trust_store(RECEIPT_KEY_ID, &receipt_signer());
    let checkpoint_trust = trust_store(CHECKPOINT_KEY_ID, &checkpoint_signer());
    let activation_pair = match (&resp.activation_leaf_hex, &resp.activation_proof) {
        (Some(leaf_hex), Some(proof)) => {
            let bytes: [u8; 32] = hex::decode(leaf_hex).unwrap().try_into().unwrap();
            Some((bytes, proof))
        }
        _ => None,
    };
    verify_offline_bundle(
        &resp.receipt,
        &resp.receipt_proof,
        activation_pair,
        &resp.checkpoint,
        &receipt_trust,
        &checkpoint_trust,
    )
    .expect("offline verification of HTTP receipt + MMR proof + checkpoint must succeed");
}

#[tokio::test]
async fn http_review_required_blocks_without_approval() {
    let dir = TestTempDir::new("review-block");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    // 1. Activate a policy that allows DraftDocument ONLY with mandatory review.
    let (bundle, cand) = build_policy_bundle(
        1,
        0x01,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![WorkIntentType::DraftDocument],
        EXPIRES_AT,
    );
    let (act_status, act_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK, "activation body={act_body}");
    assert_eq!(act_body["decision"], "ACTIVATED");

    // 2. Submit DraftDocument over the real HTTP route WITHOUT approval.
    let exec_req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-review-1".into(),
        claimed_created_at: NOW,
        action_input_hex: hex::encode(b"sensitive-draft-A"),
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };
    let (status, body) = post_json(&app, "/v1/governed/execute", Some(TOKEN), &exec_req).await;

    // 3. Must return 409 REVIEW_REQUIRED (distinct from generic 403), 0 effects,
    //    0 executed receipts, and 1 verifiable ReviewRequired leaf in MMR.
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    let resp: GovernedExecuteResponse = serde_json::from_value(body).unwrap();
    assert_eq!(resp.decision, "REVIEW_REQUIRED");
    assert!(resp.output_hex.is_none());
    assert!(resp.action_digest.is_some());
    assert!(resp.policy_digest.is_some());
    assert!(resp.activation_event_digest.is_some());
    assert!(matches!(
        resp.receipt.outcome,
        ReceiptOutcome::ReviewRequired { .. }
    ));

    assert_eq!(count_external_effects(&dest_log), 0);
    let counts = state.mmr_counts();
    assert_eq!(counts.activation_events, 1);
    assert_eq!(counts.executed_receipts, 0);
    assert_eq!(counts.review_required_receipts, 1);
    assert_eq!(counts.rejected_receipts, 0);

    verify_http_response_offline(&resp);
}

#[tokio::test]
async fn http_exact_approval_allows_once() {
    let dir = TestTempDir::new("exact-approval");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    // 1. Activate reviewable policy for DraftDocument.
    let (bundle, cand) = build_policy_bundle(
        1,
        0x02,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![WorkIntentType::DraftDocument],
        EXPIRES_AT,
    );
    let (act_status, _) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);

    // 2. Submit Action A without approval -> 409 REVIEW_REQUIRED with exact digests.
    let req_a_unapproved = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-action-A".into(),
        claimed_created_at: NOW,
        action_input_hex: hex::encode(b"payload-A"),
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };
    let (status_pending, val_pending) =
        post_json(&app, "/v1/governed/execute", Some(TOKEN), &req_a_unapproved).await;
    assert_eq!(status_pending, StatusCode::CONFLICT);
    let pending: GovernedExecuteResponse = serde_json::from_value(val_pending).unwrap();
    assert_eq!(pending.decision, "REVIEW_REQUIRED");
    assert_eq!(count_external_effects(&dest_log), 0);

    // 3. Reviewer signs an exact single-use approval bound to Action A + active policy + activation.
    let mut approval_a = ReviewApproval {
        schema: REVIEW_APPROVAL_SCHEMA.into(),
        approval_id: "aa".repeat(16),
        action_digest: pending.action_digest.clone().unwrap(),
        policy_digest: pending.policy_digest.clone().unwrap(),
        activation_event_digest: pending.activation_event_digest.clone().unwrap(),
        issued_at: NOW,
        expires_at: NOW + 3_600,
        reviewer_key_id: REVIEWER_KEY_ID.into(),
        signature_hex: String::new(),
    };
    approval_a.sign(&reviewer_signer());

    // Advance clock to simulate review latency (still within validity windows).
    clock.store(NOW + 60, Ordering::SeqCst);

    // 4. Negative check: reusing Action A's approval for Action B MUST be denied (0 effects).
    let req_b_with_a_approval = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-action-B".into(),
        claimed_created_at: NOW,
        action_input_hex: hex::encode(b"payload-B-different"),
        context_refs_hex: seeded_causal_refs(),
        approval: Some(approval_a.clone()),
        agi_protocol_envelope: None,
    };
    let (status_b, val_b) = post_json(
        &app,
        "/v1/governed/execute",
        Some(TOKEN),
        &req_b_with_a_approval,
    )
    .await;
    assert_eq!(status_b, StatusCode::FORBIDDEN);
    assert_eq!(val_b["decision"], "DENIED");
    assert!(val_b["reason"]
        .as_str()
        .unwrap()
        .contains("action_digest mismatch"));
    assert_eq!(count_external_effects(&dest_log), 0);

    // 5. Positive check: submitting exact Action A with approval_a executes ONCE.
    let mut req_a_approved = req_a_unapproved.clone();
    req_a_approved.approval = Some(approval_a.clone());
    let (status_ok, val_ok) =
        post_json(&app, "/v1/governed/execute", Some(TOKEN), &req_a_approved).await;
    assert_eq!(status_ok, StatusCode::OK, "body={val_ok}");
    let ok_resp: GovernedExecuteResponse = serde_json::from_value(val_ok).unwrap();
    assert_eq!(ok_resp.decision, "ALLOWED");
    assert_eq!(
        ok_resp.output_hex.as_deref(),
        Some(hex::encode(b"EFFECT:payload-A").as_str())
    );
    match &ok_resp.receipt.outcome {
        ReceiptOutcome::Executed { approval_id, .. } => {
            assert_eq!(
                approval_id.as_deref(),
                Some(approval_a.approval_id.as_str())
            );
        }
        other => panic!("expected Executed receipt, got {other:?}"),
    }
    assert_eq!(count_external_effects(&dest_log), 1);
    verify_http_response_offline(&ok_resp);

    // 6. Single-use check: re-submitting Action A with the SAME approval_a MUST NOT execute twice.
    let (status_replay, val_replay) =
        post_json(&app, "/v1/governed/execute", Some(TOKEN), &req_a_approved).await;
    assert_eq!(status_replay, StatusCode::FORBIDDEN);
    assert_eq!(val_replay["decision"], "DENIED");
    assert!(val_replay["reason"]
        .as_str()
        .unwrap()
        .contains("already consumed"));
    assert_eq!(
        count_external_effects(&dest_log),
        1,
        "replayed approval must never trigger a second effect"
    );
    assert_eq!(state.mmr_counts().executed_receipts, 1);
}

#[tokio::test]
async fn http_allowed_action_executes_and_verifies() {
    let dir = TestTempDir::new("allowed");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    let (bundle, cand) = build_policy_bundle(
        1,
        0x03,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (act_status, _) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);

    let req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-direct-1".into(),
        claimed_created_at: NOW,
        action_input_hex: hex::encode(b"direct-allowed-doc"),
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };

    // Unauthenticated request is refused before touching the kernel.
    let (unauth_status, _) = post_json(&app, "/v1/governed/execute", None, &req).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
    assert_eq!(count_external_effects(&dest_log), 0);

    // Authenticated request traverses execute_governed(), writes 1 effect, and verifies offline.
    let (status, val) = post_json(&app, "/v1/governed/execute", Some(TOKEN), &req).await;
    assert_eq!(status, StatusCode::OK, "body={val}");
    let resp: GovernedExecuteResponse = serde_json::from_value(val).unwrap();
    assert_eq!(resp.decision, "ALLOWED");
    assert_eq!(count_external_effects(&dest_log), 1);
    assert_eq!(state.mmr_counts().activation_events, 1);
    assert_eq!(state.mmr_counts().executed_receipts, 1);

    verify_http_response_offline(&resp);
}

#[tokio::test]
async fn http_expired_policy_blocks_at_gateway() {
    let dir = TestTempDir::new("expired-http");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    // 1. Activate while valid at t = NOW.
    let (bundle, cand) = build_policy_bundle(
        1,
        0x04,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (act_status, _) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);

    // 2. Advance gateway clock to exclusive expiry boundary (`t == EXPIRES_AT`).
    clock.store(EXPIRES_AT, Ordering::SeqCst);

    let req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-expired-http".into(),
        claimed_created_at: EXPIRES_AT,
        action_input_hex: hex::encode(b"after-expiry"),
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };
    let (status, val) = post_json(&app, "/v1/governed/execute", Some(TOKEN), &req).await;

    assert_eq!(status, StatusCode::FORBIDDEN, "body={val}");
    let resp: GovernedExecuteResponse = serde_json::from_value(val).unwrap();
    assert_eq!(resp.decision, "DENIED");
    assert!(resp.reason.as_deref().unwrap().contains("Expired"));
    assert!(resp.output_hex.is_none());
    assert_eq!(count_external_effects(&dest_log), 0);

    let counts = state.mmr_counts();
    assert_eq!(counts.activation_events, 1);
    assert_eq!(counts.executed_receipts, 0);
    assert_eq!(counts.rejected_receipts, 1);

    verify_http_response_offline(&resp);
}

#[tokio::test]
async fn http_invalid_signature_blocks_at_gateway() {
    let dir = TestTempDir::new("invalid-sig-http");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    // 1. Activate valid policy v1 allowing only DraftDocument.
    let (bundle_v1, cand_v1) = build_policy_bundle(
        1,
        0x05,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (s1, v1_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_v1,
            candidate_bytes_hex: hex::encode(&cand_v1),
        },
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let v1_digest = v1_body["candidate_digest"].as_str().unwrap().to_string();

    // 2. Submit policy v2 (which would allow Simulate) with a corrupted signature.
    let (mut bad_v2, cand_v2) = build_policy_bundle(
        2,
        0x06,
        Some(&v1_digest),
        vec![WorkIntentType::DraftDocument, WorkIntentType::Simulate],
        vec![],
        EXPIRES_AT,
    );
    let mut sig = bad_v2.signature.expect("signed");
    sig[0] ^= 0xFF;
    bad_v2.signature = Some(sig);

    let (s2, v2_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bad_v2,
            candidate_bytes_hex: hex::encode(&cand_v2),
        },
    )
    .await;
    assert_eq!(s2, StatusCode::FORBIDDEN, "body={v2_body}");
    assert_eq!(v2_body["decision"], "REJECTED");
    assert_eq!(v2_body["code"], "POLICY_ACTIVATION_REJECTED");
    assert!(!v2_body["reason"].as_str().unwrap_or("").is_empty());
    assert_eq!(v2_body["error"], v2_body["message"]);

    // 3. Attempting Simulate over HTTP is denied under intact v1 with 0 external effects.
    let sim_req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::Simulate,
        target_hex: target_hex(),
        request_key: "req-sim-blocked".into(),
        claimed_created_at: NOW,
        action_input_hex: hex::encode(b"sim-under-bad-v2"),
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };
    let (s3, val3) = post_json(&app, "/v1/governed/execute", Some(TOKEN), &sim_req).await;
    assert_eq!(s3, StatusCode::FORBIDDEN);
    let resp3: GovernedExecuteResponse = serde_json::from_value(val3).unwrap();
    assert_eq!(resp3.decision, "DENIED");
    assert_eq!(resp3.receipt.policy_version, Some(1));
    assert_eq!(count_external_effects(&dest_log), 0);
    assert_eq!(state.mmr_counts().activation_events, 1);
    assert_eq!(state.mmr_counts().executed_receipts, 0);
    assert_eq!(state.mmr_counts().rejected_receipts, 1);

    verify_http_response_offline(&resp3);
}

#[cfg(feature = "sqlite-dispatch")]
#[tokio::test]
async fn http_gateway_enforces_trust_registry_v2_revocation_epoch_and_snapshot_ttl() {
    use arkhe_runtime::{
        governed_gateway::{
            build_mounted_router, build_mounted_router_with_options, GovernedMountConfig,
            GovernedSigningKeysConfig, GovernedTrustStoreConfig, TrustAnchorEntry,
        },
        policy::TrustStoreLoadOptions,
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let operator_signer = SigningKey::from_bytes(&[55; 32]);
    let prod_opts = TrustStoreLoadOptions::production(now)
        .with_min_revocation_epoch(2)
        .with_snapshot_ttl_seconds(300);

    let write_mount = |dir: &Path, trust_cfg: &GovernedTrustStoreConfig| -> GovernedMountConfig {
        let trust_path = dir.join("trust_store.json");
        let keys_path = dir.join("signing_keys.json");
        std::fs::write(&trust_path, serde_json::to_vec_pretty(trust_cfg).unwrap()).unwrap();
        let keys_cfg = GovernedSigningKeysConfig {
            receipt_key_id: RECEIPT_KEY_ID.into(),
            receipt_signing_key_hex: hex::encode(receipt_signer().to_bytes()),
            checkpoint_key_id: CHECKPOINT_KEY_ID.into(),
            checkpoint_signing_key_hex: hex::encode(checkpoint_signer().to_bytes()),
        };
        std::fs::write(&keys_path, serde_json::to_vec_pretty(&keys_cfg).unwrap()).unwrap();
        GovernedMountConfig {
            activation_db_path: dir.join("activation.sqlite"),
            dispatch_db_path: dir.join("dispatch.sqlite"),
            trust_store_path: trust_path,
            signing_keys_path: keys_path,
            capabilities_path: None,
            token: TOKEN.into(),
            actor: ACTOR.into(),
            operator_token: TOKEN.into(),
            operator_id: "operator:oncall-1".into(),
        }
    };

    let base_anchors = || GovernedTrustStoreConfig {
        policy_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: hex::encode(policy_signer().verifying_key().to_bytes()),
        }],
        reviewer_trust: vec![TrustAnchorEntry {
            key_id: REVIEWER_KEY_ID.into(),
            public_key_hex: hex::encode(reviewer_signer().verifying_key().to_bytes()),
        }],
        operator_trust: vec![TrustAnchorEntry {
            key_id: "dev-operator-key".into(),
            public_key_hex: hex::encode(operator_signer.verifying_key().to_bytes()),
        }],
        ..Default::default()
    };

    let build_live_bundle = |nonce: u8| {
        let doc = ActivePolicyDocument {
            schema: ACTIVE_POLICY_SCHEMA.into(),
            allowed_intents: vec![WorkIntentType::DraftDocument],
            review_required_intents: vec![],
        };
        let candidate_bytes = doc.to_bytes().unwrap();
        let proposal = Proposal {
            schema: PROPOSAL_SCHEMA.into(),
            proposal_id: format!("{nonce:02x}").repeat(16),
            agent_id: AGENT_ID.into(),
            previous_candidate_digest: None,
            target_kind: TargetKind::Policy,
            candidate_digest: candidate_digest(&candidate_bytes),
            context_digest: format!("blake3:{}", "ab".repeat(32)),
            scope: "engineering".into(),
        };
        let bundle = sign_policy_bundle(
            PolicyPayload {
                policy_id: POLICY_ID.into(),
                statements: serde_json::to_value(&proposal).unwrap(),
            },
            1,
            1,
            "arkhe-founder",
            POLICY_KEY_ID,
            now - 60,
            now + 3600,
            &policy_signer(),
        );
        (bundle, candidate_bytes)
    };

    let test_reader = || -> Arc<dyn EvidenceReader> { Arc::new(WormGraph::new()) };
    let test_warden = || -> Arc<dyn WardenClient> { Arc::new(AllowAllTestWarden) };

    // 0. Modo produção sem snapshot_ttl_seconds > 0 falha fechado na montagem.
    let dir_no_ttl = TestTempDir::new("v2-no-ttl");
    let cfg_no_ttl = write_mount(dir_no_ttl.path(), &base_anchors());
    assert!(
        build_mounted_router_with_options(
            &cfg_no_ttl,
            None,
            test_reader(),
            test_warden(),
            TrustStoreLoadOptions::production(now)
        )
        .is_err(),
        "modo produção deve rejeitar GovernedTrustStoreConfig sem snapshot_ttl_seconds > 0"
    );

    // (a) Snapshot com revocation_epoch = 1 (< min_revocation_epoch = 2) é rejeitado fail-closed.
    let dir_stale = TestTempDir::new("v2-stale-epoch");
    let stale_cfg = GovernedTrustStoreConfig {
        revocation_epoch: Some(1),
        min_revocation_epoch: Some(2),
        snapshot_ttl_seconds: Some(300),
        snapshot_fetched_at: Some(now - 10),
        ..base_anchors()
    };
    let mount_stale = write_mount(dir_stale.path(), &stale_cfg);
    assert!(
        build_mounted_router_with_options(
            &mount_stale,
            None,
            test_reader(),
            test_warden(),
            prod_opts
        )
        .is_err(),
        "gateway em modo produção deve rejeitar revocation_epoch = 1 < min_revocation_epoch = 2"
    );
    let (_state_stale, app_stale) =
        build_mounted_router(&mount_stale, None, test_reader(), test_warden())
            .expect("compat mount carrega TrustStore com metadados propagados");
    let (bundle_a, cand_a) = build_live_bundle(0x11);
    let (status_a, body_a) = post_json(
        &app_stale,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_a,
            candidate_bytes_hex: hex::encode(&cand_a),
        },
    )
    .await;
    assert_eq!(
        status_a,
        StatusCode::FORBIDDEN,
        "ativação com revocation_epoch = 1 deve ser rejeitada fail-closed: body={body_a}"
    );
    assert_eq!(body_a["code"], "POLICY_ACTIVATION_REJECTED");

    // (b) Snapshot expirado além do TTL (300s) é rejeitado fail-closed.
    let dir_expired = TestTempDir::new("v2-expired-ttl");
    let expired_cfg = GovernedTrustStoreConfig {
        revocation_epoch: Some(2),
        min_revocation_epoch: Some(2),
        snapshot_ttl_seconds: Some(300),
        snapshot_fetched_at: Some(now - 301),
        ..base_anchors()
    };
    let mount_expired = write_mount(dir_expired.path(), &expired_cfg);
    assert!(
        build_mounted_router_with_options(
            &mount_expired,
            None,
            test_reader(),
            test_warden(),
            prod_opts
        )
        .is_err(),
        "gateway em modo produção deve rejeitar snapshot expirado além do TTL"
    );
    let (_state_expired, app_expired) =
        build_mounted_router(&mount_expired, None, test_reader(), test_warden())
            .expect("compat mount carrega TrustStore expirado para validação na ativação");
    let (bundle_b, cand_b) = build_live_bundle(0x12);
    let (status_b, body_b) = post_json(
        &app_expired,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_b,
            candidate_bytes_hex: hex::encode(&cand_b),
        },
    )
    .await;
    assert_eq!(
        status_b,
        StatusCode::FORBIDDEN,
        "ativação com snapshot expirado além do TTL deve ser rejeitada: body={body_b}"
    );
    assert_eq!(body_b["code"], "POLICY_ACTIVATION_REJECTED");

    // (c) Snapshot fresco na época >= 2 é aceito em modo produção e ativa a política via HTTP.
    let dir_fresh = TestTempDir::new("v2-fresh");
    let fresh_cfg = GovernedTrustStoreConfig {
        revocation_epoch: Some(2),
        min_revocation_epoch: Some(2),
        snapshot_ttl_seconds: Some(300),
        snapshot_fetched_at: Some(now - 10),
        ..base_anchors()
    };
    let mount_fresh = write_mount(dir_fresh.path(), &fresh_cfg);
    let (_state_fresh, app_fresh) = build_mounted_router_with_options(
        &mount_fresh,
        None,
        test_reader(),
        test_warden(),
        prod_opts,
    )
    .expect("gateway em modo produção deve aceitar snapshot fresco na época >= 2");
    let (bundle_c, cand_c) = build_live_bundle(0x13);
    let (status_c, body_c) = post_json(
        &app_fresh,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_c,
            candidate_bytes_hex: hex::encode(&cand_c),
        },
    )
    .await;
    assert_eq!(
        status_c,
        StatusCode::OK,
        "ativação com snapshot fresco na época >= 2 deve ser aceita: body={body_c}"
    );
}

#[tokio::test]
async fn governed_gateway_fails_closed_when_mmr_snapshot_lock_poisoned() {
    let dir = TestTempDir::new("mmr-poison-fail-closed");
    let clock = Arc::new(AtomicI64::new(NOW));
    let (state, app, dest_log) = build_gateway(dir.path(), Arc::clone(&clock));

    // 1. Ativa uma política que permite DraftDocument sem revisão obrigatória para provar
    //    que a ausência de efeito externo decorre exclusivamente da trava fail-closed.
    let (bundle_v1, cand_v1) = build_policy_bundle(
        1,
        0x71,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (act_status, act_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_v1,
            candidate_bytes_hex: hex::encode(&cand_v1),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK, "activation body={act_body}");
    assert!(!state.is_mmr_corrupted_latched());

    // 2. Envenena o RwLock interno de mmr_snapshot em uma thread dedicada.
    state.poison_mmr_snapshot_lock_for_test();

    // 3. /v1/governed/execute deve falhar fechado com 503 MMR_SNAPSHOT_POISONED e 0 efeitos.
    let exec_req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        action_input_hex: hex::encode(b"poisoned-mmr-payload"),
        request_key: "req-mmr-poison-001".into(),
        claimed_created_at: NOW,
        context_refs_hex: seeded_causal_refs(),
        approval: None,
        agi_protocol_envelope: None,
    };
    let (exec_status, exec_body) =
        post_json(&app, "/v1/governed/execute", Some(TOKEN), &exec_req).await;
    assert_eq!(
        exec_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "execute deve retornar 503 quando mmr_snapshot está envenenado: body={exec_body}"
    );
    assert_eq!(exec_body["code"], "MMR_SNAPSHOT_POISONED");
    assert_eq!(
        count_external_effects(&dest_log),
        0,
        "nenhum efeito externo pode ser executado quando mmr_snapshot está envenenado"
    );
    assert!(
        state.is_mmr_corrupted_latched(),
        "a trava permanente mmr_corrupted deve permanecer acionada após o envenenamento"
    );

    // 4. /v1/policies/activate deve falhar fechado com 503 MMR_SNAPSHOT_POISONED.
    let prev_digest = candidate_digest(&cand_v1);
    let (bundle_v2, cand_v2) = build_policy_bundle(
        2,
        0x72,
        Some(&prev_digest),
        vec![WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (act2_status, act2_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle: bundle_v2,
            candidate_bytes_hex: hex::encode(&cand_v2),
        },
    )
    .await;
    assert_eq!(
        act2_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "activate deve retornar 503 quando mmr_snapshot está envenenado: body={act2_body}"
    );
    assert_eq!(act2_body["code"], "MMR_SNAPSHOT_POISONED");

    // 5. /v1/governed/checkpoint deve falhar fechado com 503 MMR_SNAPSHOT_POISONED.
    let cp_req = Request::builder()
        .method("GET")
        .uri("/v1/governed/checkpoint")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let cp_resp = app.clone().oneshot(cp_req).await.unwrap();
    let cp_status = cp_resp.status();
    let cp_bytes = to_bytes(cp_resp.into_body(), 1_048_576).await.unwrap();
    let cp_body: Value = serde_json::from_slice(&cp_bytes).unwrap();
    assert_eq!(
        cp_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "checkpoint deve retornar 503 quando mmr_snapshot está envenenado: body={cp_body}"
    );
    assert_eq!(cp_body["code"], "MMR_SNAPSHOT_POISONED");

    // 6. Getters de MMR devem falhar fechado sem recuperar dados do lock envenenado.
    assert!(state.prove_leaf(0).is_err());
    assert!(state.mmr_root_and_count().is_err());
    assert_eq!(state.mmr_counts(), MmrCounts::default());
    assert_eq!(count_external_effects(&dest_log), 0);
    assert!(state.is_mmr_corrupted_latched());

    state.shutdown().await;
}

#[tokio::test]
async fn governed_execute_requires_causal_parents_and_propagates_to_evidence_envelope() {
    use arkhe_runtime::governed_gateway::receipt_to_evidence_envelope;
    use std::sync::Mutex;

    struct RecordingCommitter {
        envelopes: Mutex<Vec<EvidenceEnvelope>>,
    }

    #[async_trait]
    impl EvidenceCommitter for RecordingCommitter {
        async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
            let hash = evidence.record_hash;
            self.envelopes.lock().unwrap().push(evidence);
            Ok(hash)
        }
    }

    #[async_trait]
    impl EvidenceReader for RecordingCommitter {
        async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            Ok(self
                .envelopes
                .lock()
                .unwrap()
                .iter()
                .find(|env| env.record_hash == record_hash)
                .cloned())
        }
    }

    let dir = TestTempDir::new("causal-parents-fail-closed");
    let clock = Arc::new(AtomicI64::new(NOW));
    let db_path = dir.path().join("gateway_activation.sqlite");
    let dest_log = dir.path().join("external_effects.jsonl");
    let store = SqliteActivationStore::open(&db_path, BUSY_TIMEOUT_MS).unwrap();
    let parent_a = Digest32::blake3(b"TEST:CAUSAL:PARENT:A\0", b"approval-or-evidence-a");
    let parent_b = Digest32::blake3(b"TEST:CAUSAL:PARENT:B\0", b"approval-or-evidence-b");
    let mirror = Arc::new(RecordingCommitter {
        envelopes: Mutex::new(vec![
            EvidenceEnvelope {
                record_hash: parent_a,
                kind: "test-causal-parent".into(),
                subject: Digest32([0x0A; 32]),
                payload_digest: parent_a,
                policy_digest: None,
                causal_parents: vec![],
            },
            EvidenceEnvelope {
                record_hash: parent_b,
                kind: "test-causal-parent".into(),
                subject: Digest32([0x0B; 32]),
                payload_digest: parent_b,
                policy_digest: None,
                causal_parents: vec![],
            },
        ]),
    });

    let dest_for_effect = dest_log.clone();
    let state = Arc::new(
        GovernedGatewayState::new(
            store,
            TOKEN,
            ACTOR,
            trust_store(POLICY_KEY_ID, &policy_signer()),
            trust_store(REVIEWER_KEY_ID, &reviewer_signer()),
            RECEIPT_KEY_ID,
            receipt_signer(),
            CHECKPOINT_KEY_ID,
            checkpoint_signer(),
            Arc::new(move || clock.load(Ordering::SeqCst)),
            Arc::new(move |intent, input| {
                let output = format!("EFFECT:{}", String::from_utf8_lossy(input)).into_bytes();
                let mut f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&dest_for_effect)
                    .map_err(|e| e.to_string())?;
                writeln!(f, "{} {}", intent.digest().to_hex(), hex::encode(&output))
                    .map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
                Ok(output)
            }),
            Arc::clone(&mirror) as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
        )
        .with_evidence_mirror(Arc::clone(&mirror) as Arc<dyn EvidenceCommitter>),
    );
    let app = router(Arc::clone(&state));

    // Ativa política permitindo Publish (efeito externo) e DraftDocument.
    let (bundle, cand) = build_policy_bundle(
        1,
        0x81,
        None,
        vec![WorkIntentType::Publish, WorkIntentType::DraftDocument],
        vec![],
        EXPIRES_AT,
    );
    let (act_status, act_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK, "activation body={act_body}");

    // 1. Efeito externo (Publish) SEM causal_parents em context_refs_hex DEVE falhar fechado
    //    com HTTP 403 DENIED antes de qualquer despacho externo.
    let req_without_parents = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::Publish,
        target_hex: target_hex(),
        action_input_hex: hex::encode(b"external-effect-without-causal-proof"),
        request_key: "req-causal-missing-001".into(),
        claimed_created_at: NOW,
        context_refs_hex: vec![],
        approval: None,
        agi_protocol_envelope: None,
    };
    let (status_missing, body_missing) = post_json(
        &app,
        "/v1/governed/execute",
        Some(TOKEN),
        &req_without_parents,
    )
    .await;
    assert_eq!(
        status_missing,
        StatusCode::FORBIDDEN,
        "efeito externo sem context_refs_hex deve ser rejeitado com 403: body={body_missing}"
    );
    assert_eq!(body_missing["decision"], "DENIED");
    assert_eq!(body_missing["code"], "MISSING_CAUSAL_PROOF");
    let missing_reason = body_missing["reason"].as_str().unwrap_or("");
    assert!(
        missing_reason.contains("FAIL_CLOSED") && missing_reason.contains("context_refs"),
        "motivo da rejeição deve citar FAIL_CLOSED e context_refs, obtido: {missing_reason}"
    );
    assert_eq!(
        count_external_effects(&dest_log),
        0,
        "nenhum efeito externo pode ser executado sem prova causal"
    );

    // 2. Requisição COM context_refs_hex (incluindo duplicata) DEVE propagar causal_parents
    //    em ordem determinística para o EvidenceEnvelope persistido no ledger de evidências.
    let req_with_parents = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::Publish,
        target_hex: target_hex(),
        action_input_hex: hex::encode(b"external-effect-with-causal-proof"),
        request_key: "req-causal-present-001".into(),
        claimed_created_at: NOW,
        context_refs_hex: vec![
            format!("blake3:{}", parent_a.to_hex()),
            parent_b.to_hex(),
            format!("blake3:{}", parent_a.to_hex()),
        ],
        approval: None,
        agi_protocol_envelope: None,
    };
    let (_status_with, body_with) =
        post_json(&app, "/v1/governed/execute", Some(TOKEN), &req_with_parents).await;
    let resp_with: GovernedExecuteResponse = serde_json::from_value(body_with).unwrap();
    let expected_leaf_hash = Digest32(resp_with.receipt.leaf_hash());
    let mirrored_env = mirror
        .envelopes
        .lock()
        .unwrap()
        .iter()
        .find(|env| {
            env.record_hash == expected_leaf_hash && env.kind == "governed-execution-receipt"
        })
        .cloned()
        .expect("recibo governado deve ser espelhado no EvidenceCommitter");
    assert_eq!(
        mirrored_env.causal_parents,
        vec![parent_a, parent_b],
        "EvidenceEnvelope espelhado deve preservar intent.context_refs sem duplicatas"
    );

    // 3. Verificação direta do contrato `receipt_to_evidence_envelope(receipt, causal_parents)`.
    let direct_env =
        receipt_to_evidence_envelope(&resp_with.receipt, vec![parent_a, parent_b, parent_a]);
    assert_eq!(direct_env.causal_parents, vec![parent_a, parent_b]);

    state.shutdown().await;
}

#[cfg(feature = "sqlite-dispatch")]
#[tokio::test]
async fn governed_execute_rejects_forged_context_ref_in_mounted_production_router() {
    use arkhe_runtime::{
        governed_executor::{
            AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, CapabilityTarget,
        },
        governed_gateway::{
            build_mounted_router_with_options, GovernedMountConfig, GovernedSigningKeysConfig,
            GovernedTrustStoreConfig, KillSwitchToggleRequest, TrustAnchorEntry,
        },
        policy::TrustStoreLoadOptions,
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let dir = TestTempDir::new("prod-router-forged-causal");
    let trust_path = dir.path().join("trust_store.json");
    let keys_path = dir.path().join("signing_keys.json");
    let caps_path = dir.path().join("capabilities.json");

    let trust_cfg = GovernedTrustStoreConfig {
        policy_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: hex::encode(policy_signer().verifying_key().to_bytes()),
        }],
        operator_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: hex::encode(policy_signer().verifying_key().to_bytes()),
        }],
        reviewer_trust: vec![],
        contester_trust: vec![],
        corrector_trust: vec![],
        resolver_trust: vec![],
        revocation_epoch: Some(2),
        min_revocation_epoch: Some(2),
        snapshot_ttl_seconds: Some(300),
        snapshot_fetched_at: Some(now - 5),
    };
    std::fs::write(&trust_path, serde_json::to_vec_pretty(&trust_cfg).unwrap()).unwrap();

    let keys_cfg = GovernedSigningKeysConfig {
        receipt_key_id: RECEIPT_KEY_ID.into(),
        receipt_signing_key_hex: hex::encode(receipt_signer().to_bytes()),
        checkpoint_key_id: CHECKPOINT_KEY_ID.into(),
        checkpoint_signing_key_hex: hex::encode(checkpoint_signer().to_bytes()),
    };
    std::fs::write(&keys_path, serde_json::to_vec_pretty(&keys_cfg).unwrap()).unwrap();

    let caps_cfg = AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::DraftDocument,
            target: CapabilityTarget::LocalEcho,
        }],
    };
    std::fs::write(&caps_path, serde_json::to_vec_pretty(&caps_cfg).unwrap()).unwrap();

    let mount_cfg = GovernedMountConfig {
        activation_db_path: dir.path().join("activation.sqlite"),
        dispatch_db_path: dir.path().join("dispatch.sqlite"),
        trust_store_path: trust_path,
        signing_keys_path: keys_path,
        capabilities_path: Some(caps_path),
        token: TOKEN.into(),
        actor: ACTOR.into(),
        operator_token: TOKEN.into(),
        operator_id: "operator:prod-test".into(),
    };

    let worm = Arc::new(WormGraph::new());
    let (state, app) = build_mounted_router_with_options(
        &mount_cfg,
        Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
        Arc::clone(&worm) as Arc<dyn EvidenceReader>,
        Arc::new(AllowAllTestWarden),
        TrustStoreLoadOptions::production(now),
    )
    .expect("router de produção montado com EvidenceReader e Warden explícitos");

    // Desarma kill switch e ativa política válida.
    let (ks_status, ks_body) = post_json(
        &app,
        "/v1/governed/admin/kill-switch/disengage",
        Some(TOKEN),
        &KillSwitchToggleRequest {
            reason: "prod-router-forged-causal-test".into(),
        },
    )
    .await;
    assert_eq!(ks_status, StatusCode::OK, "kill-switch body={ks_body}");

    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents: vec![WorkIntentType::DraftDocument],
        review_required_intents: vec![],
    };
    let cand = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "09".repeat(16),
        agent_id: AGENT_ID.into(),
        previous_candidate_digest: None,
        target_kind: TargetKind::Policy,
        candidate_digest: candidate_digest(&cand),
        context_digest: format!("blake3:{}", "ab".repeat(32)),
        scope: "engineering".into(),
    };
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: POLICY_ID.into(),
            statements: serde_json::to_value(&proposal).unwrap(),
        },
        1,
        1,
        "arkhe-founder",
        POLICY_KEY_ID,
        now - 60,
        now + 3_600,
        &policy_signer(),
    );
    let (act_status, act_body) = post_json(
        &app,
        "/v1/policies/activate",
        Some(TOKEN),
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&cand),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK, "activation body={act_body}");

    // 1. Pai causal forjado (ausente do EvidenceReader/WormGraph) DEVE ser rejeitado fail-closed.
    let forged_parent = Digest32::blake3(b"TEST:FORGED:CAUSAL:PARENT\0", b"never-committed");
    let (forged_status, forged_body) = post_json(
        &app,
        "/v1/governed/execute",
        Some(TOKEN),
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex(),
            request_key: "req-forged-parent-prod".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"forged-causal-ref-payload"),
            context_refs_hex: vec![format!("blake3:{}", forged_parent.to_hex())],
            approval: None,
            agi_protocol_envelope: None,
        },
    )
    .await;
    assert_eq!(
        forged_status,
        StatusCode::FORBIDDEN,
        "context_ref forjado em router de produção montado deve retornar 403: body={forged_body}"
    );
    assert_eq!(forged_body["decision"], "DENIED");
    assert_eq!(forged_body["code"], "MISSING_CAUSAL_PROOF");
    let forged_reason = forged_body["reason"].as_str().unwrap_or("");
    assert!(
        forged_reason.contains("FAIL_CLOSED") && forged_reason.contains(&forged_parent.to_hex()),
        "reason deve citar FAIL_CLOSED e o digest forjado, obtido: {forged_reason}"
    );
    assert_eq!(
        state.mmr_counts().executed_receipts,
        0,
        "nenhuma execução pode ocorrer com context_ref forjado"
    );

    // 2. Após registrar evidência causal válida no WormGraph compartilhado, a execução prossegue.
    let valid_payload = Digest32::blake3(b"TEST:VALID:CAUSAL:PARENT\0", b"committed-evidence");
    let mut valid_env = EvidenceEnvelope {
        record_hash: Digest32([0u8; 32]),
        kind: "analysis-evidence".into(),
        subject: Digest32([0x22; 32]),
        payload_digest: valid_payload,
        policy_digest: None,
        causal_parents: vec![],
    };
    valid_env.record_hash = WormGraph::compute_record_hash(&valid_env);
    let valid_parent = worm
        .append_verified(valid_env)
        .await
        .expect("commit evidência causal válida");

    let (ok_status, ok_body) = post_json(
        &app,
        "/v1/governed/execute",
        Some(TOKEN),
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex(),
            request_key: "req-valid-parent-prod".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"valid-causal-ref-payload"),
            context_refs_hex: vec![format!("blake3:{}", valid_parent.to_hex())],
            approval: None,
            agi_protocol_envelope: None,
        },
    )
    .await;
    assert_ne!(
        ok_body["code"].as_str(),
        Some("MISSING_CAUSAL_PROOF"),
        "context_ref válido no WormGraph deve passar pela verificação causal: body={ok_body}"
    );
    assert_ne!(
        ok_body["code"].as_str(),
        Some("WARDEN_UNAVAILABLE"),
        "Warden explícito não deve rejeitar como indisponível: body={ok_body}"
    );
    assert_ne!(
        ok_body["code"].as_str(),
        Some("WARDEN_DENIED"),
        "Warden explícito não deve negar: body={ok_body}"
    );
    assert_eq!(
        ok_body["receipt"]["schema"].as_str(),
        Some("arkhe.kernel.execution-receipt/1"),
        "context_ref válido no WormGraph deve avançar até o recibo de execução do kernel: status={ok_status}, body={ok_body}"
    );

    state.shutdown().await;
}

#[cfg(feature = "sqlite-dispatch")]
#[tokio::test]
async fn build_mounted_router_rejects_duplicate_keys_in_trust_store_signing_keys_and_capabilities()
{
    use arkhe_runtime::{
        governed_executor::{
            AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, CapabilityTarget,
        },
        governed_gateway::{
            build_mounted_router_with_options, GovernedMountConfig, GovernedSigningKeysConfig,
            GovernedTrustStoreConfig, TrustAnchorEntry,
        },
        policy::TrustStoreLoadOptions,
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let dir = TestTempDir::new("prod-router-strict-json");
    let trust_path = dir.path().join("trust_store.json");
    let keys_path = dir.path().join("signing_keys.json");
    let caps_path = dir.path().join("capabilities.json");

    let policy_pub_hex = hex::encode(policy_signer().verifying_key().to_bytes());
    let receipt_key_hex = hex::encode(receipt_signer().to_bytes());
    let checkpoint_key_hex = hex::encode(checkpoint_signer().to_bytes());

    let valid_trust_json = serde_json::to_string_pretty(&GovernedTrustStoreConfig {
        policy_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: policy_pub_hex.clone(),
        }],
        operator_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: policy_pub_hex.clone(),
        }],
        reviewer_trust: vec![],
        contester_trust: vec![],
        corrector_trust: vec![],
        resolver_trust: vec![],
        revocation_epoch: Some(2),
        min_revocation_epoch: Some(2),
        snapshot_ttl_seconds: Some(300),
        snapshot_fetched_at: Some(now - 5),
    })
    .unwrap();
    let valid_keys_json = serde_json::to_string_pretty(&GovernedSigningKeysConfig {
        receipt_key_id: RECEIPT_KEY_ID.into(),
        receipt_signing_key_hex: receipt_key_hex.clone(),
        checkpoint_key_id: CHECKPOINT_KEY_ID.into(),
        checkpoint_signing_key_hex: checkpoint_key_hex.clone(),
    })
    .unwrap();
    let valid_caps_json = serde_json::to_string_pretty(&AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::DraftDocument,
            target: CapabilityTarget::LocalEcho,
        }],
    })
    .unwrap();

    let mount_cfg = GovernedMountConfig {
        activation_db_path: dir.path().join("activation.sqlite"),
        dispatch_db_path: dir.path().join("dispatch.sqlite"),
        trust_store_path: trust_path.clone(),
        signing_keys_path: keys_path.clone(),
        capabilities_path: Some(caps_path.clone()),
        token: TOKEN.into(),
        actor: ACTOR.into(),
        operator_token: TOKEN.into(),
        operator_id: "operator:strict-json-test".into(),
    };

    let try_build = || {
        let worm = Arc::new(WormGraph::new());
        build_mounted_router_with_options(
            &mount_cfg,
            Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
            Arc::clone(&worm) as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
            TrustStoreLoadOptions::production(now),
        )
    };

    // 1. Chave duplicada `revocation_epoch` em ARKHE_GOVERNED_TRUST_STORE deve falhar fechado.
    let dup_trust_json = format!(
        r#"{{
            "policy_trust": [{{"key_id": "{POLICY_KEY_ID}", "public_key_hex": "{policy_pub_hex}"}}],
            "operator_trust": [{{"key_id": "{POLICY_KEY_ID}", "public_key_hex": "{policy_pub_hex}"}}],
            "revocation_epoch": 1,
            "revocation_epoch": 2,
            "min_revocation_epoch": 2,
            "snapshot_ttl_seconds": 300,
            "snapshot_fetched_at": {}
        }}"#,
        now - 5
    );
    std::fs::write(&trust_path, &dup_trust_json).unwrap();
    std::fs::write(&keys_path, &valid_keys_json).unwrap();
    std::fs::write(&caps_path, &valid_caps_json).unwrap();
    let trust_err = match try_build() {
        Ok(_) => panic!("revocation_epoch duplicado em ARKHE_GOVERNED_TRUST_STORE deve falhar"),
        Err(err) => err,
    };
    assert!(
        trust_err.contains("ARKHE_GOVERNED_TRUST_STORE")
            && trust_err.contains("duplicate JSON object key"),
        "erro deve citar ARKHE_GOVERNED_TRUST_STORE e duplicate JSON object key, obtido: {trust_err}"
    );

    // 2. Chave duplicada `receipt_signing_key_hex` em ARKHE_GOVERNED_SIGNING_KEYS deve falhar fechado.
    let dup_keys_json = format!(
        r#"{{
            "receipt_key_id": "{RECEIPT_KEY_ID}",
            "receipt_signing_key_hex": "{receipt_key_hex}",
            "receipt_signing_key_hex": "{checkpoint_key_hex}",
            "checkpoint_key_id": "{CHECKPOINT_KEY_ID}",
            "checkpoint_signing_key_hex": "{checkpoint_key_hex}"
        }}"#
    );
    std::fs::write(&trust_path, &valid_trust_json).unwrap();
    std::fs::write(&keys_path, &dup_keys_json).unwrap();
    std::fs::write(&caps_path, &valid_caps_json).unwrap();
    let keys_err = match try_build() {
        Ok(_) => {
            panic!("receipt_signing_key_hex duplicado em ARKHE_GOVERNED_SIGNING_KEYS deve falhar")
        }
        Err(err) => err,
    };
    assert!(
        keys_err.contains("ARKHE_GOVERNED_SIGNING_KEYS")
            && keys_err.contains("duplicate JSON object key"),
        "erro deve citar ARKHE_GOVERNED_SIGNING_KEYS e duplicate JSON object key, obtido: {keys_err}"
    );

    // 3. Chave duplicada em AllowlistedCapabilitiesConfig deve falhar fechado.
    let dup_caps_json = r#"{
        "capabilities": [
            {
                "intent_type": "draft_document",
                "target": {
                    "kind": "local_echo",
                    "kind": "local_echo"
                }
            }
        ]
    }"#;
    std::fs::write(&trust_path, &valid_trust_json).unwrap();
    std::fs::write(&keys_path, &valid_keys_json).unwrap();
    std::fs::write(&caps_path, dup_caps_json).unwrap();
    let dup_caps_err = match try_build() {
        Ok(_) => panic!("chave duplicada em AllowlistedCapabilitiesConfig deve falhar"),
        Err(err) => err,
    };
    assert!(
        dup_caps_err.contains("invalid capabilities config")
            && dup_caps_err.contains("duplicate JSON object key"),
        "erro deve citar invalid capabilities config e duplicate JSON object key, obtido: {dup_caps_err}"
    );

    // 4. Campo desconhecido em CapabilityTarget dentro de AllowlistedCapabilitiesConfig deve falhar fechado.
    let unknown_field_caps_json = r#"{
        "capabilities": [
            {
                "intent_type": "draft_document",
                "target": {
                    "kind": "local_echo",
                    "unexpected_field": "forged"
                }
            }
        ]
    }"#;
    std::fs::write(&caps_path, unknown_field_caps_json).unwrap();
    let unknown_caps_err = match try_build() {
        Ok(_) => panic!("campo desconhecido em CapabilityTarget deve falhar"),
        Err(err) => err,
    };
    assert!(
        unknown_caps_err.contains("invalid capabilities config"),
        "erro deve citar invalid capabilities config, obtido: {unknown_caps_err}"
    );
}
