#![cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::work::{RequestIdentity, WorkIntent, WorkIntentType};
use arkhe_core::{CanonicalEncode, Digest32};
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_governance::DevPolicyResolver;
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{
    ActivePolicyDocument, ReceiptOutcome, ACTIVE_POLICY_SCHEMA,
};
use arkhe_runtime::authenticated_dispatch;
use arkhe_runtime::governed_executor::{
    AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, AllowlistedCapabilityExecutor,
    CapabilityTarget,
};
use arkhe_runtime::governed_gateway::{
    build_mounted_router, build_router_from_env, replay_pending_mirrors, router,
    ActivatePolicyRequest, GovernedExecuteRequest, GovernedExecuteResponse, GovernedGatewayState,
    GovernedMountConfig, GovernedSigningKeysConfig, GovernedTrustStoreConfig,
    KillSwitchToggleRequest, ReconcileUncertainRequest, ReconciliationVerdictOutcome,
    SignedReconciliationVerdict, TrustAnchorEntry, DISPATCH_RECONCILIATION_SCHEMA,
};
use arkhe_warden::{
    CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
    RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenError, WardenHaltState,
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const TOKEN: &str = "mounted-governed-gateway-test-token-32bytes";
const OPERATOR_TOKEN: &str = "mounted-governed-operator-token-32bytes";
const ACTOR: &str = "single-node-actor";
const POLICY_ID: &str = "arkhe-mounted-policy";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const POLICY_KEY_ID: &str = "founder-policy-key";
const REVIEWER_KEY_ID: &str = "human-reviewer-key";
const OPERATOR_KEY_ID: &str = "oncall-operator-key";
const RECEIPT_KEY_ID: &str = "kernel-receipt-key";
const CHECKPOINT_KEY_ID: &str = "mmr-checkpoint-key";
const BUSY_TIMEOUT_MS: u64 = 5_000;

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-gov-mount-{prefix}-{}-{n}",
            std::process::id()
        ));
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
    SigningKey::from_bytes(&[22; 32])
}

fn operator_signer() -> SigningKey {
    SigningKey::from_bytes(&[33; 32])
}

fn receipt_signer() -> SigningKey {
    SigningKey::from_bytes(&[44; 32])
}

fn checkpoint_signer() -> SigningKey {
    SigningKey::from_bytes(&[55; 32])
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
    now: i64,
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
        scope: "single-node".into(),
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
        now - 60,
        now + 86_400,
        &policy_signer(),
    );
    (bundle, candidate_bytes)
}

fn target_hex() -> String {
    Digest32::blake3(b"TEST:MOUNT:TARGET\0", b"destination-1").to_hex()
}

async fn request_json(
    app: &Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = auth {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap();
    (status, val)
}

/// Fault-injecting `EvidenceCommitter` wrapping `WormGraph` to simulate `PgWormGraph` outages.
struct FaultyWormGraph {
    inner: Arc<WormGraph>,
    fail_writes: AtomicBool,
}

impl FaultyWormGraph {
    fn new() -> Self {
        Self {
            inner: Arc::new(WormGraph::new()),
            fail_writes: AtomicBool::new(false),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }
}

#[async_trait]
impl EvidenceCommitter for FaultyWormGraph {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err("simulated PgWormGraph outage".into());
        }
        self.inner.append_verified(evidence).await
    }
}

fn write_mount_files(
    dir: &Path,
    capabilities: &AllowlistedCapabilitiesConfig,
) -> GovernedMountConfig {
    let trust_path = dir.join("trust_store.json");
    let keys_path = dir.join("signing_keys.json");
    let caps_path = dir.join("capabilities.json");

    let trust_cfg = GovernedTrustStoreConfig {
        policy_trust: vec![TrustAnchorEntry {
            key_id: POLICY_KEY_ID.into(),
            public_key_hex: hex::encode(policy_signer().verifying_key().to_bytes()),
        }],
        reviewer_trust: vec![TrustAnchorEntry {
            key_id: REVIEWER_KEY_ID.into(),
            public_key_hex: hex::encode(reviewer_signer().verifying_key().to_bytes()),
        }],
        operator_trust: vec![TrustAnchorEntry {
            key_id: OPERATOR_KEY_ID.into(),
            public_key_hex: hex::encode(operator_signer().verifying_key().to_bytes()),
        }],
        contester_trust: vec![],
        corrector_trust: vec![],
        resolver_trust: vec![],
        ..Default::default()
    };
    std::fs::write(&trust_path, serde_json::to_vec_pretty(&trust_cfg).unwrap()).unwrap();

    let keys_cfg = GovernedSigningKeysConfig {
        receipt_key_id: RECEIPT_KEY_ID.into(),
        receipt_signing_key_hex: hex::encode(receipt_signer().to_bytes()),
        checkpoint_key_id: CHECKPOINT_KEY_ID.into(),
        checkpoint_signing_key_hex: hex::encode(checkpoint_signer().to_bytes()),
    };
    std::fs::write(&keys_path, serde_json::to_vec_pretty(&keys_cfg).unwrap()).unwrap();

    std::fs::write(&caps_path, serde_json::to_vec_pretty(capabilities).unwrap()).unwrap();

    GovernedMountConfig {
        activation_db_path: dir.join("activation.sqlite"),
        dispatch_db_path: dir.join("dispatch.sqlite"),
        trust_store_path: trust_path,
        signing_keys_path: keys_path,
        capabilities_path: Some(caps_path),
        token: TOKEN.into(),
        actor: ACTOR.into(),
        operator_token: OPERATOR_TOKEN.into(),
        operator_id: "operator:oncall-1".into(),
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

async fn seed_causal_parent(worm: &WormGraph, label: &[u8]) -> Vec<String> {
    let payload_digest = Digest32::blake3(b"TEST:MOUNT:CAUSAL:PARENT:v1\0", label);
    let mut env = EvidenceEnvelope {
        record_hash: Digest32([0u8; 32]),
        kind: "test-causal-parent".into(),
        subject: Digest32([0x11; 32]),
        payload_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    env.record_hash = WormGraph::compute_record_hash(&env);
    let parent = worm
        .append_verified(env)
        .await
        .expect("seed causal parent in WormGraph");
    vec![format!("blake3:{}", parent.to_hex())]
}

#[tokio::test]
async fn startup_mounting_refuses_when_halted_then_executes_and_mirrors_after_activation() {
    // Verify build_router_from_env returns Ok(None) when unset.
    for key in [
        "ARKHE_GOVERNED_ACTIVATION_DB",
        "ARKHE_GOVERNED_DISPATCH_DB",
        "ARKHE_GOVERNED_TRUST_STORE",
        "ARKHE_GOVERNED_SIGNING_KEYS",
    ] {
        std::env::remove_var(key);
    }
    let env_reader: Arc<dyn EvidenceReader> = Arc::new(WormGraph::new());
    assert!(
        build_router_from_env(TOKEN, ACTOR, None, Arc::clone(&env_reader))
            .unwrap()
            .is_none()
    );

    // Partial configuration must fail closed.
    std::env::set_var("ARKHE_GOVERNED_ACTIVATION_DB", "/tmp/only-one.sqlite");
    assert!(build_router_from_env(TOKEN, ACTOR, None, env_reader).is_err());
    std::env::remove_var("ARKHE_GOVERNED_ACTIVATION_DB");

    // Full configuration mounts halted gateway with PgWormGraph mirror.
    let dir = TestTempDir::new("startup-lifecycle");
    let caps = AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::DraftDocument,
            target: CapabilityTarget::LocalEcho,
        }],
    };
    let cfg = write_mount_files(dir.path(), &caps);
    let worm = Arc::new(WormGraph::new());
    let causal_refs = seed_causal_parent(&worm, b"startup-lifecycle").await;
    let (state, app) = build_mounted_router(
        &cfg,
        Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
        Arc::clone(&worm) as Arc<dyn EvidenceReader>,
        Arc::new(AllowAllTestWarden),
    )
    .unwrap();

    // 1. Starts fail-closed (kill switch engaged).
    assert!(state.is_kill_switch_engaged().unwrap());

    // Unauthenticated operator call is rejected.
    let (ks_unauth, _) =
        request_json(&app, "GET", "/v1/governed/admin/kill-switch", None, None).await;
    assert_eq!(ks_unauth, StatusCode::UNAUTHORIZED);

    // Authenticated operator inspects kill switch.
    let (ks_status, ks_body) = request_json(
        &app,
        "GET",
        "/v1/governed/admin/kill-switch",
        Some(OPERATOR_TOKEN),
        None,
    )
    .await;
    assert_eq!(ks_status, StatusCode::OK);
    assert_eq!(ks_body["kill_switch"]["engaged"], Value::Bool(true));

    // 2. Execution attempt while halted is refused with signed Rejected receipt & mirrored envelope.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let exec_req = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-while-halted".into(),
        claimed_created_at: now,
        action_input_hex: hex::encode(b"hello-halted"),
        context_refs_hex: causal_refs.clone(),
        approval: None,
    };
    let (halted_status, halted_val) = request_json(
        &app,
        "POST",
        "/v1/governed/execute",
        Some(TOKEN),
        Some(&serde_json::to_value(&exec_req).unwrap()),
    )
    .await;
    assert_eq!(halted_status, StatusCode::FORBIDDEN);
    assert_eq!(halted_val["decision"], "HALTED");
    let halted_resp: GovernedExecuteResponse = serde_json::from_value(halted_val).unwrap();
    assert!(matches!(
        halted_resp.receipt.outcome,
        ReceiptOutcome::Rejected { .. }
    ));
    let halted_env = worm
        .get(Digest32(halted_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .expect("halted rejection receipt must be mirrored in WormGraph");
    assert_eq!(halted_env.kind, "governed-execution-receipt");

    // 3. Operator disengages kill switch and uploads signed policy allowing protected Publish intent.
    let (disengage_status, disengage_body) = request_json(
        &app,
        "POST",
        "/v1/governed/admin/kill-switch/disengage",
        Some(OPERATOR_TOKEN),
        Some(
            &serde_json::to_value(&KillSwitchToggleRequest {
                reason: "single-node go-live".into(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(disengage_status, StatusCode::OK);
    assert_eq!(disengage_body["engaged"], Value::Bool(false));
    assert!(!state.is_kill_switch_engaged().unwrap());

    let (bundle, cand) = build_policy_bundle(
        1,
        0x01,
        None,
        vec![WorkIntentType::DraftDocument],
        vec![],
        now,
    );
    let (act_status, act_body) = request_json(
        &app,
        "POST",
        "/v1/policies/activate",
        Some(TOKEN),
        Some(
            &serde_json::to_value(&ActivatePolicyRequest {
                bundle,
                candidate_bytes_hex: hex::encode(&cand),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);
    assert_eq!(act_body["decision"], "ACTIVATED");

    // 4. Protected Publish intent now executes with signed receipt + checkpoint mirrored in WormGraph.
    let exec_req_ok = GovernedExecuteRequest {
        policy_id: POLICY_ID.into(),
        intent_type: WorkIntentType::DraftDocument,
        target_hex: target_hex(),
        request_key: "req-after-activate".into(),
        claimed_created_at: now,
        action_input_hex: hex::encode(b"protected-payload"),
        context_refs_hex: causal_refs,
        approval: None,
    };
    let (ok_status, ok_val) = request_json(
        &app,
        "POST",
        "/v1/governed/execute",
        Some(TOKEN),
        Some(&serde_json::to_value(&exec_req_ok).unwrap()),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "unexpected response: {ok_val}");
    assert_eq!(ok_val["decision"], "ALLOWED");
    let ok_resp: GovernedExecuteResponse = serde_json::from_value(ok_val).unwrap();
    assert!(matches!(
        ok_resp.receipt.outcome,
        ReceiptOutcome::Executed { .. }
    ));

    let receipt_env = worm
        .get(Digest32(ok_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .expect("executed receipt must be mirrored in WormGraph");
    assert_eq!(receipt_env.kind, "governed-execution-receipt");

    let cp_env = worm
        .get(ok_resp.checkpoint.object_digest())
        .await
        .unwrap()
        .expect("checkpoint must be mirrored in WormGraph");
    assert_eq!(cp_env.kind, "governed-mmr-checkpoint");
    assert_eq!(cp_env.causal_parents, vec![receipt_env.record_hash]);
}

#[tokio::test]
async fn mirroring_covers_all_outcomes_and_replays_after_outage_without_reexecuting() {
    let dir = TestTempDir::new("mirror-replay");
    let clock_val = Arc::new(AtomicI64::new(1_795_270_000));
    let effect_calls = Arc::new(AtomicUsize::new(0));
    let mirror = Arc::new(FaultyWormGraph::new());
    let causal_refs = seed_causal_parent(&mirror.inner, b"mirror-replay").await;

    let store =
        SqliteActivationStore::open(&dir.path().join("act.sqlite"), BUSY_TIMEOUT_MS).unwrap();
    let calls_clone = Arc::clone(&effect_calls);
    let clock_clone = Arc::clone(&clock_val);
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
            Arc::new(move || clock_clone.load(Ordering::SeqCst)),
            Arc::new(move |_intent, input| {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                Ok(format!("RAN:{}", String::from_utf8_lossy(input)).into_bytes())
            }),
            Arc::clone(&mirror.inner) as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
        )
        .with_evidence_mirror(mirror.clone()),
    );
    let app = router(Arc::clone(&state));

    let now = clock_val.load(Ordering::SeqCst);
    let (bundle, cand) = build_policy_bundle(
        1,
        0x02,
        None,
        vec![WorkIntentType::DraftDocument, WorkIntentType::Simulate],
        vec![WorkIntentType::Simulate],
        now,
    );
    let (s, _) = request_json(
        &app,
        "POST",
        "/v1/policies/activate",
        Some(TOKEN),
        Some(
            &serde_json::to_value(&ActivatePolicyRequest {
                bundle,
                candidate_bytes_hex: hex::encode(&cand),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 1. ReviewRequired outcome is mirrored.
    let (rev_s, rev_v) = request_json(
        &app,
        "POST",
        "/v1/governed/execute",
        Some(TOKEN),
        Some(
            &serde_json::to_value(&GovernedExecuteRequest {
                policy_id: POLICY_ID.into(),
                intent_type: WorkIntentType::Simulate,
                target_hex: target_hex(),
                request_key: "req-review".into(),
                claimed_created_at: now,
                action_input_hex: hex::encode(b"needs-review"),
                context_refs_hex: causal_refs.clone(),
                approval: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(rev_s, StatusCode::CONFLICT);
    let rev_resp: GovernedExecuteResponse = serde_json::from_value(rev_v).unwrap();
    assert!(mirror
        .inner
        .get(Digest32(rev_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .is_some());

    // 2. Rejected outcome (disallowed intent) is mirrored.
    let (rej_s, rej_v) = request_json(
        &app,
        "POST",
        "/v1/governed/execute",
        Some(TOKEN),
        Some(
            &serde_json::to_value(&GovernedExecuteRequest {
                policy_id: POLICY_ID.into(),
                intent_type: WorkIntentType::ApproveExpense,
                target_hex: target_hex(),
                request_key: "req-rejected".into(),
                claimed_created_at: now,
                action_input_hex: hex::encode(b"denied"),
                context_refs_hex: causal_refs.clone(),
                approval: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(rej_s, StatusCode::FORBIDDEN);
    let rej_resp: GovernedExecuteResponse = serde_json::from_value(rej_v).unwrap();
    assert!(mirror
        .inner
        .get(Digest32(rej_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .is_some());

    // 3. Simulate PgWormGraph outage during Executed outcome: local SQLite retains receipt,
    //    execution succeeds once, and async replay delivers to WormGraph without re-executing.
    mirror.set_fail(true);
    let (ok_s, ok_v) = request_json(
        &app,
        "POST",
        "/v1/governed/execute",
        Some(TOKEN),
        Some(
            &serde_json::to_value(&GovernedExecuteRequest {
                policy_id: POLICY_ID.into(),
                intent_type: WorkIntentType::DraftDocument,
                target_hex: target_hex(),
                request_key: "req-outage".into(),
                claimed_created_at: now,
                action_input_hex: hex::encode(b"exec-during-outage"),
                context_refs_hex: causal_refs.clone(),
                approval: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ok_s, StatusCode::OK);
    let ok_resp: GovernedExecuteResponse = serde_json::from_value(ok_v).unwrap();
    assert_eq!(effect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_mirror_count().unwrap(), 2);
    assert!(mirror
        .inner
        .get(Digest32(ok_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .is_none());

    // Recover PgWormGraph and replay asynchronously.
    mirror.set_fail(false);
    let summary = replay_pending_mirrors(&state).await.unwrap();
    assert_eq!(summary.mirrored, 2);
    assert_eq!(summary.failed, 0);
    assert_eq!(state.pending_mirror_count().unwrap(), 0);
    assert_eq!(
        effect_calls.load(Ordering::SeqCst),
        1,
        "mirror replay must NEVER re-execute external effect"
    );
    assert!(mirror
        .inner
        .get(Digest32(ok_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .is_some());
    assert!(mirror
        .inner
        .get(ok_resp.checkpoint.object_digest())
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn uncertain_dispatch_persists_across_restart_and_resolves_via_signed_admin_api() {
    let dir = TestTempDir::new("uncertain-reconcile");
    let act_db = dir.path().join("act.sqlite");
    let disp_db = dir.path().join("disp.sqlite");
    let worm = Arc::new(WormGraph::new());
    let causal_refs = seed_causal_parent(&worm, b"uncertain-reconcile").await;
    let now: i64 = 1_795_270_000;
    let effect_calls = Arc::new(AtomicUsize::new(0));

    let make_gateway = |fail_effect: bool, calls: Arc<AtomicUsize>| {
        let store = SqliteActivationStore::open(&act_db, BUSY_TIMEOUT_MS).unwrap();
        let broker_ctx = arkhe_verify_core::policy::Context {
            policy: arkhe_verify_core::policy::Policy {
                policy_id: "test".into(),
                max_amount_cents: 0,
                allowed: std::collections::BTreeSet::new(),
            },
            principal_keys: std::collections::BTreeMap::new(),
            worker_keys: std::collections::BTreeMap::new(),
            audience: "test".into(),
            now: 0,
        };
        let broker = authenticated_dispatch::open(
            DevPolicyResolver,
            broker_ctx,
            &disp_db,
            AllowlistedCapabilityExecutor::new(AllowlistedCapabilitiesConfig::default()).unwrap(),
        )
        .unwrap();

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
                Arc::new(move || now),
                Arc::new(move |_intent, input| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if fail_effect {
                        Err("upstream provider timeout".into())
                    } else {
                        Ok(input.to_vec())
                    }
                }),
                Arc::clone(&worm) as Arc<dyn EvidenceReader>,
                Arc::new(AllowAllTestWarden),
            )
            .with_operator_trust(trust_store(OPERATOR_KEY_ID, &operator_signer()))
            .with_operator_credentials(OPERATOR_TOKEN, "operator:oncall-1")
            .with_evidence_mirror(worm.clone())
            .with_dispatch_broker(broker),
        );
        let app = router(Arc::clone(&state));
        (state, app)
    };

    // Phase 1: Boot gateway, disengage kill switch, activate policy, trigger two timeouts -> UNCERTAIN.
    {
        let (_state, app) = make_gateway(true, Arc::clone(&effect_calls));
        let (s, _) = request_json(
            &app,
            "POST",
            "/v1/governed/admin/kill-switch/disengage",
            Some(OPERATOR_TOKEN),
            Some(&json!({ "reason": "start" })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let (bundle, cand) = build_policy_bundle(
            1,
            0x03,
            None,
            vec![WorkIntentType::DraftDocument],
            vec![],
            now,
        );
        let (s, _) = request_json(
            &app,
            "POST",
            "/v1/policies/activate",
            Some(TOKEN),
            Some(
                &serde_json::to_value(&ActivatePolicyRequest {
                    bundle,
                    candidate_bytes_hex: hex::encode(&cand),
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // First timeout leaves op-1 UNCERTAIN.
        let req1 = GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex(),
            request_key: "timeout-op-1".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"payload-1"),
            context_refs_hex: causal_refs.clone(),
            approval: None,
        };
        let (s1, v1) = request_json(
            &app,
            "POST",
            "/v1/governed/execute",
            Some(TOKEN),
            Some(&serde_json::to_value(&req1).unwrap()),
        )
        .await;
        assert_eq!(s1, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(v1["decision"], "UNCERTAIN");
        assert_eq!(effect_calls.load(Ordering::SeqCst), 1);

        // Automatic retry is rejected with 409 CONFLICT and 0 additional external calls!
        let (retry_s, retry_v) = request_json(
            &app,
            "POST",
            "/v1/governed/execute",
            Some(TOKEN),
            Some(&serde_json::to_value(&req1).unwrap()),
        )
        .await;
        assert_eq!(retry_s, StatusCode::CONFLICT);
        assert_eq!(retry_v["decision"], "UNCERTAIN");
        assert_eq!(effect_calls.load(Ordering::SeqCst), 1);

        // Second timeout leaves op-2 UNCERTAIN.
        let req2 = GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex(),
            request_key: "timeout-op-2".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"payload-2"),
            context_refs_hex: causal_refs.clone(),
            approval: None,
        };
        let (s2, _) = request_json(
            &app,
            "POST",
            "/v1/governed/execute",
            Some(TOKEN),
            Some(&serde_json::to_value(&req2).unwrap()),
        )
        .await;
        assert_eq!(s2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(effect_calls.load(Ordering::SeqCst), 2);
    }

    // Phase 2: Restart gateway against the same SQLite WAL files and reconcile via admin API.
    {
        let (_state, app) = make_gateway(false, Arc::clone(&effect_calls));
        let (list_s, list_v) = request_json(
            &app,
            "GET",
            "/v1/governed/admin/reconciliations/uncertain",
            Some(OPERATOR_TOKEN),
            None,
        )
        .await;
        assert_eq!(list_s, StatusCode::OK);
        let rows = list_v["uncertain"].as_array().unwrap();
        assert_eq!(rows.len(), 2);

        let row0 = &rows[0];
        let row1 = &rows[1];

        // Untrusted signer is rejected with 403 FORBIDDEN.
        let mut bad_verdict = SignedReconciliationVerdict {
            schema: DISPATCH_RECONCILIATION_SCHEMA.into(),
            caller: row0["caller"].as_str().unwrap().into(),
            operation_hex: row0["operation_hex"].as_str().unwrap().into(),
            binding_hex: row0["binding_hex"].as_str().unwrap().into(),
            outcome: ReconciliationVerdictOutcome::Completed {
                external_reference: "ext-tx-99".into(),
                output_hex: hex::encode(b"verified-output"),
            },
            reconciled_at: now + 10,
            operator_key_id: OPERATOR_KEY_ID.into(),
            signature_hex: String::new(),
        };
        bad_verdict.sign(&SigningKey::from_bytes(&[99; 32]));
        let (bad_s, _) = request_json(
            &app,
            "POST",
            "/v1/governed/admin/reconciliations/resolve",
            Some(OPERATOR_TOKEN),
            Some(
                &serde_json::to_value(&ReconcileUncertainRequest {
                    verdict: bad_verdict,
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(bad_s, StatusCode::FORBIDDEN);

        // Signed Completed verdict closes row0 and mirrors evidence into WormGraph.
        let mut ok_verdict = SignedReconciliationVerdict {
            schema: DISPATCH_RECONCILIATION_SCHEMA.into(),
            caller: row0["caller"].as_str().unwrap().into(),
            operation_hex: row0["operation_hex"].as_str().unwrap().into(),
            binding_hex: row0["binding_hex"].as_str().unwrap().into(),
            outcome: ReconciliationVerdictOutcome::Completed {
                external_reference: "ext-tx-100".into(),
                output_hex: hex::encode(b"verified-output"),
            },
            reconciled_at: now + 11,
            operator_key_id: OPERATOR_KEY_ID.into(),
            signature_hex: String::new(),
        };
        ok_verdict.sign(&operator_signer());
        let expected_digest = ok_verdict.object_digest();
        let (ok_s, ok_v) = request_json(
            &app,
            "POST",
            "/v1/governed/admin/reconciliations/resolve",
            Some(OPERATOR_TOKEN),
            Some(
                &serde_json::to_value(&ReconcileUncertainRequest {
                    verdict: ok_verdict,
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(ok_s, StatusCode::OK);
        assert_eq!(ok_v["decision"], "RECONCILED");
        assert_eq!(ok_v["verdict_digest"], expected_digest.to_hex());
        assert!(worm.get(expected_digest).await.unwrap().is_some());

        // Signed Failed verdict closes row1.
        let mut fail_verdict = SignedReconciliationVerdict {
            schema: DISPATCH_RECONCILIATION_SCHEMA.into(),
            caller: row1["caller"].as_str().unwrap().into(),
            operation_hex: row1["operation_hex"].as_str().unwrap().into(),
            binding_hex: row1["binding_hex"].as_str().unwrap().into(),
            outcome: ReconciliationVerdictOutcome::Failed {
                reason: "confirmed absent at provider".into(),
            },
            reconciled_at: now + 12,
            operator_key_id: OPERATOR_KEY_ID.into(),
            signature_hex: String::new(),
        };
        fail_verdict.sign(&operator_signer());
        let (fail_s, _) = request_json(
            &app,
            "POST",
            "/v1/governed/admin/reconciliations/resolve",
            Some(OPERATOR_TOKEN),
            Some(
                &serde_json::to_value(&ReconcileUncertainRequest {
                    verdict: fail_verdict,
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(fail_s, StatusCode::OK);

        // No UNCERTAIN rows remain.
        let (_, list_after) = request_json(
            &app,
            "GET",
            "/v1/governed/admin/reconciliations/uncertain",
            Some(OPERATOR_TOKEN),
            None,
        )
        .await;
        assert!(list_after["uncertain"].as_array().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlisted_executor_enforces_allowlist_and_passes_operation_id_idempotency_key() {
    use arkhe_runtime::governed_executor::MAX_HTTP_RESPONSE_BYTES;
    use axum::http::header;
    use axum::routing::any;
    use std::collections::HashMap;
    use tracing::Instrument;

    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-governed-test", "info").await;
        })
        .await;

    // Fail-closed allowlist URL validation: reject non-loopback http://, link-local, metadata, userinfo,
    // control chars, leading/trailing whitespace, malformed URLs, and non-HTTP(S) schemes.
    for forbidden_url in [
        "http://webhook.example/dispatch",
        "http://localhost.evil.com/dispatch",
        "http://127.0.0.1.evil.com/dispatch",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/dispatch",
        "https://[::ffff:169.254.169.254]/dispatch",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@webhook.example/dispatch",
        "ftp://webhook.example/dispatch",
        "https://",
        "https://webhook.example/dispatch\r\nX-Injected: 1",
        " https://webhook.example/dispatch",
    ] {
        let bad_cfg = AllowlistedCapabilitiesConfig {
            capabilities: vec![AllowlistedCapabilityEntry {
                intent_type: WorkIntentType::Publish,
                target: CapabilityTarget::HttpWebhook {
                    url: forbidden_url.into(),
                    timeout_ms: 5_000,
                    authorization_header: None,
                },
            }],
        };
        assert!(
            bad_cfg.validate().is_err(),
            "AllowlistedCapabilitiesConfig::validate must reject {forbidden_url}"
        );
        assert!(
            AllowlistedCapabilityExecutor::new(bad_cfg).is_err(),
            "AllowlistedCapabilityExecutor::new must reject {forbidden_url}"
        );
    }

    let observed_headers: Arc<
        Mutex<
            Vec<(
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
                Value,
            )>,
        >,
    > = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_headers);
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let redirect_leaked_auth = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_target_hits);
    let leaked_clone = Arc::clone(&redirect_leaked_auth);

    let mock_app = Router::new()
        .route(
            "/dispatch",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let observed = Arc::clone(&observed_clone);
                async move {
                    let idem = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let op_hdr = headers
                        .get("x-arkhe-operation-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let traceparent = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let tracestate = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    observed
                        .lock()
                        .unwrap()
                        .push((idem, op_hdr, traceparent, tracestate, body));
                    (StatusCode::OK, "provider-accepted")
                }
            }),
        )
        .route(
            "/redirect-302",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-307",
            post(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (StatusCode::OK, "leaked")
                }
            }),
        )
        .route(
            "/oversized",
            post(|| async { (StatusCode::OK, vec![b'A'; MAX_HTTP_RESPONSE_BYTES + 1]) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let cfg = AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::Publish,
            target: CapabilityTarget::HttpWebhook {
                url: format!("http://{addr}/dispatch"),
                timeout_ms: 5_000,
                authorization_header: Some("Bearer upstream-secret".into()),
            },
        }],
    };
    let executor = AllowlistedCapabilityExecutor::new(cfg).unwrap();

    let verified_metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 850_000,
                capability_e6: 800_000,
            },
            prev_violations: 0,
            next: arkhe_agi_lean_bridge::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 850_000,
                capability_e6: 850_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };

    // Unallowlisted intent is rejected with 0 upstream calls.
    let denied_intent = WorkIntent {
        requested_by: ACTOR.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32([1; 32]),
        parameters_digest: Digest32([2; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-denied"),
        claimed_created_at: 1_795_270_000,
    };
    let err = executor
        .execute_with_agi_metrics(&denied_intent, b"payload", &verified_metrics)
        .unwrap_err();
    assert!(err.contains("not in host allowlist"));
    assert!(observed_headers.lock().unwrap().is_empty());

    // Calling execute_with_input without explicit AGI metrics fails closed.
    let fail_closed_err = executor
        .execute_with_input(&denied_intent, b"payload")
        .unwrap_err();
    assert!(fail_closed_err.contains("FAIL_CLOSED"));

    // Allowlisted intent sends deterministic intent.operation_id() idempotency key upstream.
    let allowed_intent = WorkIntent {
        requested_by: ACTOR.into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([3; 32]),
        parameters_digest: Digest32([4; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-allowed"),
        claimed_created_at: 1_795_270_000,
    };
    let expected_op_id = allowed_intent.operation_id().to_hex();
    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    incoming_trace.insert(
        "tracestate".to_string(),
        "arkhe=governed-executor".to_string(),
    );

    let sync_span = tracing::info_span!("test.governed_executor.dispatch_sync");
    arkhe_telemetry::restore_parent(&sync_span, &incoming_trace);
    let out = sync_span
        .in_scope(|| {
            executor.execute_with_agi_metrics(&allowed_intent, b"hello-webhook", &verified_metrics)
        })
        .unwrap();
    assert_eq!(out, b"provider-accepted");

    let async_span = tracing::info_span!("test.governed_executor.dispatch_async");
    arkhe_telemetry::restore_parent(&async_span, &incoming_trace);
    let out_async = executor
        .execute_with_agi_metrics_async(&allowed_intent, b"hello-webhook-async", &verified_metrics)
        .instrument(async_span)
        .await
        .unwrap();
    assert_eq!(out_async, b"provider-accepted");

    let captured = observed_headers.lock().unwrap();
    assert_eq!(captured.len(), 2);
    for (idx, row) in captured.iter().enumerate() {
        assert_eq!(row.0.as_deref(), Some(expected_op_id.as_str()));
        assert_eq!(row.1.as_deref(), Some(expected_op_id.as_str()));
        let tp = row.2.as_deref().unwrap_or_else(|| {
            panic!("webhook dispatch #{idx} deve propagar cabeçalho W3C traceparent")
        });
        let parts: Vec<&str> = tp.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "traceparent W3C deve ter 4 segmentos, obtido: {tp}"
        );
        assert_eq!(parts[0], "00");
        assert_eq!(
            parts[1], parent_trace_id,
            "traceparent recebido deve preservar o trace_id pai, obtido: {tp}"
        );
        assert_eq!(parts[2].len(), 16);
        assert_eq!(parts[3].len(), 2);
        assert_eq!(
            row.3.as_deref(),
            Some("arkhe=governed-executor"),
            "webhook dispatch #{idx} deve propagar cabeçalho W3C tracestate"
        );
        assert_eq!(row.4["operation_id"], expected_op_id);
    }

    // HTTP 302 and 307 redirects must fail closed without following or leaking Authorization (sync + async).
    for (route, expected_code) in [("/redirect-302", "302"), ("/redirect-307", "307")] {
        let redirect_executor = AllowlistedCapabilityExecutor::new(AllowlistedCapabilitiesConfig {
            capabilities: vec![AllowlistedCapabilityEntry {
                intent_type: WorkIntentType::Publish,
                target: CapabilityTarget::HttpWebhook {
                    url: format!("http://{addr}{route}"),
                    timeout_ms: 5_000,
                    authorization_header: Some("Bearer upstream-secret".into()),
                },
            }],
        })
        .unwrap();
        let async_redir_err = redirect_executor
            .execute_with_agi_metrics_async(&allowed_intent, b"redir-async", &verified_metrics)
            .await
            .unwrap_err();
        assert!(
            async_redir_err.contains(expected_code)
                || async_redir_err.to_lowercase().contains("redirect"),
            "expected async webhook {expected_code} redirect rejection, got: {async_redir_err}"
        );
        let sync_redir_err = redirect_executor
            .execute_with_agi_metrics(&allowed_intent, b"redir-sync", &verified_metrics)
            .unwrap_err();
        assert!(
            sync_redir_err.contains(expected_code)
                || sync_redir_err.to_lowercase().contains("redirect"),
            "expected sync webhook {expected_code} redirect rejection, got: {sync_redir_err}"
        );
    }
    assert_eq!(
        redirect_target_hits.load(Ordering::SeqCst),
        0,
        "webhook HTTP redirect target must never be requested"
    );
    assert!(
        !redirect_leaked_auth.load(Ordering::SeqCst),
        "webhook Authorization header must never be sent to redirect target"
    );

    // Oversized response (> 2 MiB, exact +1 byte boundary) must fail closed (sync + async).
    assert_eq!(MAX_HTTP_RESPONSE_BYTES, 2 * 1024 * 1024);
    let oversized_executor = AllowlistedCapabilityExecutor::new(AllowlistedCapabilitiesConfig {
        capabilities: vec![AllowlistedCapabilityEntry {
            intent_type: WorkIntentType::Publish,
            target: CapabilityTarget::HttpWebhook {
                url: format!("http://{addr}/oversized"),
                timeout_ms: 5_000,
                authorization_header: Some("Bearer upstream-secret".into()),
            },
        }],
    })
    .unwrap();
    let async_over_err = oversized_executor
        .execute_with_agi_metrics_async(&allowed_intent, b"over-async", &verified_metrics)
        .await
        .unwrap_err();
    assert!(
        async_over_err.to_lowercase().contains("exceed")
            || async_over_err.to_lowercase().contains("limit")
            || async_over_err.to_lowercase().contains("large"),
        "expected async webhook oversized body rejection, got: {async_over_err}"
    );
    let sync_over_err = oversized_executor
        .execute_with_agi_metrics(&allowed_intent, b"over-sync", &verified_metrics)
        .unwrap_err();
    assert!(
        sync_over_err.to_lowercase().contains("exceed")
            || sync_over_err.to_lowercase().contains("limit")
            || sync_over_err.to_lowercase().contains("large"),
        "expected sync webhook oversized body rejection, got: {sync_over_err}"
    );

    server.abort();
}

#[tokio::test]
async fn reconcile_dispatch_records_non_empty_causal_parents_in_mirror_envelope() {
    let dir = TestTempDir::new("reconcile-causal-parents");
    let act_db = dir.path().join("act.sqlite");
    let disp_db = dir.path().join("disp.sqlite");
    let worm = Arc::new(WormGraph::new());
    let now: i64 = 1_795_270_000;

    // Semeia o envelope causal da operação no WormGraph e um slot UNCERTAIN correspondente
    // no SqliteDispatchJournal para exercitar reconcile_dispatch ponta a ponta.
    let mut op_env = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "governed-dispatch-operation".into(),
        subject: Digest32::blake3(b"TEST:RECONCILE:SUBJECT\0", b"reconcile-causal-op-1"),
        payload_digest: Digest32::blake3(b"TEST:RECONCILE:OP\0", b"reconcile-causal-op-1"),
        policy_digest: None,
        causal_parents: vec![],
    };
    op_env.record_hash = WormGraph::compute_record_hash(&op_env);
    let seeded_operation = worm
        .append_verified(op_env)
        .await
        .expect("seed operation envelope in WormGraph");
    let seeded_binding =
        Digest32::blake3(b"TEST:RECONCILE:BINDING\0", b"reconcile-causal-binding-1");
    {
        let mut journal =
            arkhe_kernel::broker_sqlite::SqliteDispatchJournal::open(&disp_db).unwrap();
        let _ = arkhe_kernel::broker::DispatchJournal::reserve(
            &mut journal,
            "caller:reconcile-causal-test",
            seeded_operation,
            seeded_binding,
        )
        .unwrap();
    }

    let store = SqliteActivationStore::open(&act_db, BUSY_TIMEOUT_MS).unwrap();
    let broker_ctx = arkhe_verify_core::policy::Context {
        policy: arkhe_verify_core::policy::Policy {
            policy_id: "test".into(),
            max_amount_cents: 0,
            allowed: std::collections::BTreeSet::new(),
        },
        principal_keys: std::collections::BTreeMap::new(),
        worker_keys: std::collections::BTreeMap::new(),
        audience: "test".into(),
        now: 0,
    };
    let broker = authenticated_dispatch::open(
        DevPolicyResolver,
        broker_ctx,
        &disp_db,
        AllowlistedCapabilityExecutor::new(AllowlistedCapabilitiesConfig::default()).unwrap(),
    )
    .unwrap();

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
            Arc::new(move || now),
            Arc::new(|_intent, _input| Err("upstream provider timeout".into())),
            Arc::clone(&worm) as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
        )
        .with_operator_trust(trust_store(OPERATOR_KEY_ID, &operator_signer()))
        .with_operator_credentials(OPERATOR_TOKEN, "operator:oncall-1")
        .with_evidence_mirror(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>)
        .with_dispatch_broker(broker),
    );
    let app = router(Arc::clone(&state));

    let (list_s, list_v) = request_json(
        &app,
        "GET",
        "/v1/governed/admin/reconciliations/uncertain",
        Some(OPERATOR_TOKEN),
        None,
    )
    .await;
    assert_eq!(list_s, StatusCode::OK);
    let row = &list_v["uncertain"].as_array().unwrap()[0];
    let operation_hex = row["operation_hex"].as_str().unwrap().to_string();
    let expected_operation_bytes: [u8; 32] = hex::decode(&operation_hex)
        .unwrap()
        .try_into()
        .expect("operation_hex must be 32 bytes");
    let expected_operation = Digest32(expected_operation_bytes);

    let mut verdict = SignedReconciliationVerdict {
        schema: DISPATCH_RECONCILIATION_SCHEMA.into(),
        caller: row["caller"].as_str().unwrap().into(),
        operation_hex: operation_hex.clone(),
        binding_hex: row["binding_hex"].as_str().unwrap().into(),
        outcome: ReconciliationVerdictOutcome::Completed {
            external_reference: "ext-tx-causal-1".into(),
            output_hex: hex::encode(b"verified-causal-output"),
        },
        reconciled_at: now + 15,
        operator_key_id: OPERATOR_KEY_ID.into(),
        signature_hex: String::new(),
    };
    verdict.sign(&operator_signer());
    let expected_digest = verdict.object_digest();

    let (rec_s, rec_v) = request_json(
        &app,
        "POST",
        "/v1/governed/admin/reconciliations/resolve",
        Some(OPERATOR_TOKEN),
        Some(&serde_json::to_value(&ReconcileUncertainRequest { verdict }).unwrap()),
    )
    .await;
    assert_eq!(rec_s, StatusCode::OK, "reconcile body={rec_v}");
    assert_eq!(rec_v["decision"], "RECONCILED");

    let expected_env = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "governed-dispatch-reconciliation".into(),
        subject: expected_operation,
        payload_digest: expected_digest,
        policy_digest: None,
        causal_parents: vec![expected_operation],
    };
    let expected_env_hash = WormGraph::compute_record_hash(&expected_env);
    let env = worm
        .get(expected_env_hash)
        .await
        .unwrap()
        .expect("envelope de reconciliação deve ser espelhado no WormGraph");
    assert_eq!(env.kind, "governed-dispatch-reconciliation");
    assert_eq!(env.subject, expected_operation);
    assert!(
        !env.causal_parents.is_empty(),
        "reconcile_dispatch deve registrar causal_parents não vazio no envelope espelhado"
    );
    assert_eq!(
        env.causal_parents,
        vec![expected_operation],
        "causal_parents deve referenciar o digest da operação reconciliada"
    );

    state.shutdown().await;
}
