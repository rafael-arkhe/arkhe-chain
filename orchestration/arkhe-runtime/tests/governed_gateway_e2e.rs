#![cfg(feature = "sqlite-activation")]
//! Testes de integração E2E para o `GovernedGateway` síncrono validando:
//! - Verificação unificada `Warden W1` via IPC real (`UnixSocketWardenClient`) em modo *fail-closed*
//!   (ausência de Warden, revogação `W2` e halt `W3` bloqueiam antes de `(state.async_effect)`).
//! - Exigência de prova causal (`context_refs` não vazio e verificado no store de evidências)
//!   antes de invocar `(state.async_effect)`.
//! - Propagação de `context_refs` para `EvidenceEnvelope::causal_parents` no espelho de evidências.

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::work::WorkIntentType;
use arkhe_core::Digest32;
use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{ActivePolicyDocument, ACTIVE_POLICY_SCHEMA};
use arkhe_runtime::governed_gateway::{
    receipt_to_evidence_envelope, router, ActivatePolicyRequest, GovernedExecuteRequest,
    GovernedExecuteResponse, GovernedGatewayState,
};
use arkhe_warden::{
    canonical_grant_id, serve_unix_socket as serve_warden_unix_socket, AuthorityRole,
    InitialWardenMode, ResetLatchOrder, UnixSocketWardenClient, WardenClient, WardenEngine,
    WardenPeerPolicy, WARDEN_GLOBAL_ADDRESS,
};
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tower::ServiceExt;

const TOKEN: &str = "governed-gateway-e2e-token";
const ACTOR: &str = "agent-governed-e2e";
const POLICY_ID: &str = "arkhe-governed-e2e-policy";
const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const POLICY_KEY_ID: &str = "e2e-policy-key";
const REVIEWER_KEY_ID: &str = "e2e-reviewer-key";
const RECEIPT_KEY_ID: &str = "e2e-receipt-key";
const CHECKPOINT_KEY_ID: &str = "e2e-checkpoint-key";
const ISSUED_AT: i64 = 1_795_132_800;
const EXPIRES_AT: i64 = 1_797_724_800;
const NOW: i64 = 1_795_270_000;
const BUSY_TIMEOUT_MS: u64 = 5_000;

#[derive(Default)]
struct InMemoryEvidenceStore {
    envelopes: Mutex<HashMap<Digest32, EvidenceEnvelope>>,
}

#[async_trait]
impl EvidenceCommitter for InMemoryEvidenceStore {
    async fn append_verified(&self, envelope: EvidenceEnvelope) -> Result<Digest32, String> {
        let mut guard = self.envelopes.lock().unwrap();
        for parent in &envelope.causal_parents {
            if !guard.contains_key(parent) {
                return Err(format!(
                    "causal parent blake3:{} missing from evidence store",
                    parent.to_hex()
                ));
            }
        }
        let hash = envelope.record_hash;
        guard.insert(hash, envelope);
        Ok(hash)
    }
}

#[async_trait]
impl EvidenceReader for InMemoryEvidenceStore {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.envelopes.lock().unwrap().get(&record_hash).cloned())
    }
}

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arkhe-gov-e2e-{prefix}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("criar diretório temporário");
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

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").expect("ler /proc/self/status");
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff.parse::<u32>().expect("converter UID efetivo");
                }
            }
        }
        panic!("UID efetivo não encontrado");
    }
    #[cfg(not(target_os = "linux"))]
    {
        1000
    }
}

async fn wait_for_socket(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("socket Unix não ficou disponível em {}", path.display());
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

fn build_policy_bundle(allowed_intents: Vec<WorkIntentType>) -> (SignedPolicyBundle, Vec<u8>) {
    let doc = ActivePolicyDocument {
        schema: ACTIVE_POLICY_SCHEMA.into(),
        allowed_intents,
        review_required_intents: vec![],
    };
    let candidate_bytes = doc.to_bytes().unwrap();
    let proposal = Proposal {
        schema: PROPOSAL_SCHEMA.into(),
        proposal_id: "01".repeat(16),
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
        ISSUED_AT,
        EXPIRES_AT,
        &policy_signer(),
    );
    (bundle, candidate_bytes)
}

async fn post_json(
    app: &axum::Router,
    uri: &str,
    body: &impl serde::Serialize,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::Null);
    (status, json)
}

#[tokio::test]
async fn governed_gateway_blocks_external_effect_on_warden_deny_or_missing_causal_proof() {
    let dir = TestTempDir::new("warden-causal");
    let uid = current_uid();

    // 1. Sobe daemon real `arkhe-warden` em socket Unix restrito (`SO_PEERCRED`).
    let warden_db = dir.path().join("warden.sqlite");
    let warden_sock = dir.path().join("warden.sock");
    let safety_officer_sk = SigningKey::from_bytes(&[0xC2u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "key-safety-officer-e2e".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    let warden_policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let warden_engine = Arc::new(
        WardenEngine::open_with_mode(&warden_db, warden_policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (warden_tx, warden_rx) = watch::channel(false);
    let warden_sock_clone = warden_sock.clone();
    let warden_task = tokio::spawn(async move {
        serve_warden_unix_socket(&warden_sock_clone, warden_engine, warden_rx).await
    });
    wait_for_socket(&warden_sock).await;

    let warden_client = Arc::new(UnixSocketWardenClient::new(
        warden_sock.clone(),
        Duration::from_secs(2),
    ));

    // 2. Store de evidências compartilhado como espelho (`EvidenceCommitter`) e leitor (`EvidenceReader`)
    //    com uma evidência causal pré-existente válida.
    let worm = Arc::new(InMemoryEvidenceStore::default());
    let payload_digest = Digest32::blake3(b"TEST:CAUSAL:PARENT:v1\0", b"approved-analysis-01");
    let causal_parent = Digest32::blake3(b"TEST:CAUSAL:RECORD:v1\0", b"approved-analysis-01");
    let causal_env = EvidenceEnvelope {
        record_hash: causal_parent,
        kind: "analysis-evidence".into(),
        subject: Digest32([0x11; 32]),
        payload_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    worm.append_verified(causal_env)
        .await
        .expect("gravar evidência causal inicial no store de evidências");

    let (bundle, candidate_bytes) =
        build_policy_bundle(vec![WorkIntentType::DraftDocument, WorkIntentType::Publish]);
    let target_hex = "aa".repeat(32);

    // Caso A: GovernedGatewayState com socket Warden inacessível -> falha fechado (503 WARDEN_UNAVAILABLE, 0 efeitos).
    let effect_calls_no_warden = Arc::new(AtomicUsize::new(0));
    let calls_a = Arc::clone(&effect_calls_no_warden);
    let store_a =
        SqliteActivationStore::open(&dir.path().join("act-a.sqlite"), BUSY_TIMEOUT_MS).unwrap();
    let unreachable_warden = Arc::new(UnixSocketWardenClient::new(
        dir.path().join("missing-warden.sock"),
        Duration::from_secs(1),
    ));
    let state_no_warden = Arc::new(
        GovernedGatewayState::new(
            store_a,
            TOKEN,
            ACTOR,
            trust_store(POLICY_KEY_ID, &policy_signer()),
            trust_store(REVIEWER_KEY_ID, &reviewer_signer()),
            RECEIPT_KEY_ID,
            receipt_signer(),
            CHECKPOINT_KEY_ID,
            checkpoint_signer(),
            Arc::new(|| NOW),
            Arc::new(move |_intent, _input| {
                calls_a.fetch_add(1, Ordering::SeqCst);
                Ok(b"SHOULD-NOT-RUN".to_vec())
            }),
            worm.clone(),
            unreachable_warden,
        )
        .with_evidence_mirror(worm.clone()),
    );
    let app_no_warden = router(Arc::clone(&state_no_warden));
    let (act_status, _) = post_json(
        &app_no_warden,
        "/v1/policies/activate",
        &ActivatePolicyRequest {
            bundle: bundle.clone(),
            candidate_bytes_hex: hex::encode(&candidate_bytes),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);

    let (status_no_warden, body_no_warden) = post_json(
        &app_no_warden,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex.clone(),
            request_key: "req-no-warden".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-a"),
            context_refs_hex: vec![format!("blake3:{}", causal_parent.to_hex())],
            approval: None,
        },
    )
    .await;
    assert_eq!(
        status_no_warden,
        StatusCode::SERVICE_UNAVAILABLE,
        "sem Warden deve falhar fechado: {body_no_warden}"
    );
    assert_eq!(body_no_warden["code"], "WARDEN_UNAVAILABLE");
    assert_eq!(effect_calls_no_warden.load(Ordering::SeqCst), 0);
    state_no_warden.shutdown().await;

    // Monta GovernedGatewayState COM UnixSocketWardenClient real + WormGraph mirror & reader.
    let effect_calls = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::clone(&effect_calls);
    let store_b =
        SqliteActivationStore::open(&dir.path().join("act-b.sqlite"), BUSY_TIMEOUT_MS).unwrap();
    let state = Arc::new(
        GovernedGatewayState::new(
            store_b,
            TOKEN,
            ACTOR,
            trust_store(POLICY_KEY_ID, &policy_signer()),
            trust_store(REVIEWER_KEY_ID, &reviewer_signer()),
            RECEIPT_KEY_ID,
            receipt_signer(),
            CHECKPOINT_KEY_ID,
            checkpoint_signer(),
            Arc::new(|| NOW),
            Arc::new(move |_intent, input| {
                calls_b.fetch_add(1, Ordering::SeqCst);
                Ok(format!("EFFECT:{}", String::from_utf8_lossy(input)).into_bytes())
            }),
            worm.clone(),
            warden_client.clone(),
        )
        .with_evidence_mirror(worm.clone()),
    );
    let app = router(Arc::clone(&state));
    let (act_status, _) = post_json(
        &app,
        "/v1/policies/activate",
        &ActivatePolicyRequest {
            bundle,
            candidate_bytes_hex: hex::encode(&candidate_bytes),
        },
    )
    .await;
    assert_eq!(act_status, StatusCode::OK);

    // Caso B: Warden nega W1 (W2 revoke_grant em `Publish`) -> 403 WARDEN_DENIED, 0 efeitos.
    let revoked_grant_id = canonical_grant_id(ACTOR, "Publish", POLICY_ID);
    warden_client
        .revoke_grant(&revoked_grant_id, ACTOR, "revoga-publish-governed-e2e")
        .await
        .unwrap();
    let (status_revoked, body_revoked) = post_json(
        &app,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::Publish,
            target_hex: target_hex.clone(),
            request_key: "req-warden-revoked".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-revoked"),
            context_refs_hex: vec![format!("blake3:{}", causal_parent.to_hex())],
            approval: None,
        },
    )
    .await;
    assert_eq!(
        status_revoked,
        StatusCode::FORBIDDEN,
        "concessão revogada no Warden deve retornar 403: {body_revoked}"
    );
    assert_eq!(body_revoked["code"], "WARDEN_DENIED");
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);

    // Caso C: Warden em halt (W3 engage_halt) -> bloqueia até `DraftDocument` (403 WARDEN_DENIED, 0 efeitos).
    warden_client
        .engage_halt("halt-governed-e2e")
        .await
        .unwrap();
    let (status_halted, body_halted) = post_json(
        &app,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex.clone(),
            request_key: "req-warden-halted".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-halted"),
            context_refs_hex: vec![format!("blake3:{}", causal_parent.to_hex())],
            approval: None,
        },
    )
    .await;
    assert_eq!(
        status_halted,
        StatusCode::FORBIDDEN,
        "Warden em halt deve bloquear execução: {body_halted}"
    );
    assert_eq!(body_halted["code"], "WARDEN_DENIED");
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);

    // W4: autoridade não-operadora (`SafetyOfficer`) assina ordem de reset do halt
    // (mantendo `Publish` revogado e liberando `DraftDocument`).
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let reset_order = ResetLatchOrder {
        order_id: "ord-governed-e2e-reset".into(),
        issuer: "key-safety-officer-e2e".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset-governed-e2e".into(),
        issued_at,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    warden_client
        .reset_with_signed_order(&reset_order)
        .await
        .unwrap();

    // Caso D: Warden permite, mas `context_refs_hex` vazio -> 403 MISSING_CAUSAL_PROOF, 0 efeitos.
    let (status_no_causal, body_no_causal) = post_json(
        &app,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex.clone(),
            request_key: "req-no-causal".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-no-causal"),
            context_refs_hex: vec![],
            approval: None,
        },
    )
    .await;
    assert_eq!(
        status_no_causal,
        StatusCode::FORBIDDEN,
        "context_refs vazio deve falhar fechado antes de async_effect: {body_no_causal}"
    );
    assert_eq!(body_no_causal["code"], "MISSING_CAUSAL_PROOF");
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);

    // Caso E: Warden permite, mas `context_refs_hex` referencia digest ausente do WormGraph -> 403 MISSING_CAUSAL_PROOF, 0 efeitos.
    let unknown_parent = Digest32::blake3(b"TEST:UNKNOWN:PARENT\0", b"missing-evidence");
    let (status_unknown_causal, body_unknown_causal) = post_json(
        &app,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex: target_hex.clone(),
            request_key: "req-unknown-causal".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-unknown-causal"),
            context_refs_hex: vec![format!("blake3:{}", unknown_parent.to_hex())],
            approval: None,
        },
    )
    .await;
    assert_eq!(
        status_unknown_causal,
        StatusCode::FORBIDDEN,
        "pai causal desconhecido deve falhar fechado: {body_unknown_causal}"
    );
    assert_eq!(body_unknown_causal["code"], "MISSING_CAUSAL_PROOF");
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);

    // Caso F: Warden permite (`W1 Allow`) + prova causal válida presente no WormGraph ->
    //         atravessa ambos os portões (Warden W1 e prova causal), emite recibo assinado e
    //         propaga `context_refs` para `EvidenceEnvelope::causal_parents` no espelho WormGraph!
    let (_status_ok, body_ok) = post_json(
        &app,
        "/v1/governed/execute",
        &GovernedExecuteRequest {
            policy_id: POLICY_ID.into(),
            intent_type: WorkIntentType::DraftDocument,
            target_hex,
            request_key: "req-valid-causal".into(),
            claimed_created_at: NOW,
            action_input_hex: hex::encode(b"payload-ok"),
            context_refs_hex: vec![format!("blake3:{}", causal_parent.to_hex())],
            approval: None,
        },
    )
    .await;
    assert_ne!(
        body_ok.get("code").and_then(Value::as_str),
        Some("WARDEN_UNAVAILABLE"),
        "Warden configurado e acessível não deve bloquear: {body_ok}"
    );
    assert_ne!(
        body_ok.get("code").and_then(Value::as_str),
        Some("WARDEN_DENIED"),
        "Warden Allow não deve bloquear: {body_ok}"
    );
    assert_ne!(
        body_ok.get("code").and_then(Value::as_str),
        Some("MISSING_CAUSAL_PROOF"),
        "prova causal válida no WormGraph não deve bloquear: {body_ok}"
    );

    let ok_resp: GovernedExecuteResponse = serde_json::from_value(body_ok).unwrap();
    let mirrored_receipt = worm
        .get(Digest32(ok_resp.receipt.leaf_hash()))
        .await
        .unwrap()
        .expect("recibo deve ser espelhado no WormGraph após atravessar Warden W1 e prova causal");
    assert_eq!(mirrored_receipt.kind, "governed-execution-receipt");
    assert_eq!(
        mirrored_receipt.causal_parents,
        vec![causal_parent],
        "context_refs deve ser propagado para causal_parents no espelho de evidências"
    );

    // Deduplicação determinística em `receipt_to_evidence_envelope`.
    let dedup_env =
        receipt_to_evidence_envelope(&ok_resp.receipt, vec![causal_parent, causal_parent]);
    assert_eq!(dedup_env.causal_parents, vec![causal_parent]);

    state.shutdown().await;
    let _ = warden_tx.send(true);
    warden_task.await.unwrap().unwrap();
}
