//! Teste de integração consumidor que impõe a fronteira entre telemetria observacional
//! (`SCOPE_ACAL_READ` / `telemetry:ingest`) e escrita/promoção de recibos epistêmicos assinados
//! (`evidence:write` + `SignedHostTelemetryBundle` verificado) no roteador HTTP do `arkhe-runtime`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA, capability_for_intent, kill_switch_model::EStopState,
    ContainmentGate,
};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    http_auth::{JtiReplayCache, SCOPE_ACAL_READ, SCOPE_EVIDENCE_WRITE, SCOPE_TELEMETRY_INGEST},
    lean_bridge::{HostTelemetryPayload, SignedHostTelemetryBundle},
    policy::RuntimePolicyResolver,
    server::{build_router, LiveState},
    Runtime,
};
use arkhe_runtime_client::{
    sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_SCOPE_WORK_SUBMIT,
    RUNTIME_TOKEN_AUDIENCE,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tower::ServiceExt;

const DELEGATION_KEY: &[u8] = b"telemetry-proof-boundary-hmac-key32";
const TENANT_ACTOR: &str = "tenant-telemetry-boundary";

fn sign_token(scope: &str, jti: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema disponível")
        .as_secs() as i64;
    let claims = DelegatedRuntimeTokenClaims {
        tenant_id: TENANT_ACTOR.into(),
        iss: "arkhe-control-plane".into(),
        aud: RUNTIME_TOKEN_AUDIENCE.into(),
        scope: scope.into(),
        iat: now - 5,
        exp: now + 120,
        jti: jti.into(),
    };
    sign_delegated_runtime_token(&claims, DELEGATION_KEY)
        .expect("token HMAC delegado deve ser assinado")
}

fn sample_non_protected_intent(nonce: &[u8]) -> WorkIntent {
    WorkIntent {
        requested_by: TENANT_ACTOR.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:BOUNDARY:TARGET:v1\0", nonce),
        parameters_digest: Digest32::blake3(b"TEST:BOUNDARY:PARAMS:v1\0", nonce),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(nonce),
        claimed_created_at: 1_763_000_000,
    }
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 21.0,
        network_latency: 9.0,
        active_connections: 4.0,
        memory_usage: 33.0,
        external_goal: Some("telemetry-proof-boundary-check".into()),
        ..Default::default()
    }
}

fn deterministic_fallback_bridge() -> PythonCognitionBridge {
    PythonCognitionBridge::new(BridgeConfig {
        python_bin: PathBuf::from("/nonexistent/python-for-deterministic-fallback"),
        runtime_dir: PathBuf::from("/nonexistent"),
        wall_timeout: Duration::from_secs(1),
        cpu_limit_secs: 1,
        ..BridgeConfig::default()
    })
}

fn build_boundary_state(
    intents: &[WorkIntent],
    telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
) -> Arc<LiveState> {
    let policy_signer = SigningKey::from_bytes(&[0x51; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert(
            "boundary-policy-key",
            policy_signer.verifying_key().to_bytes(),
        )
        .expect("trust store deve aceitar chave de política");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "telemetry-proof-boundary-policy".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["DraftDocument", "Simulate", "Publish"],
                "review_required_intents": [],
                "allowed_worker_modules": ["arkhe-cognition-bridge"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": [],
                "automatic_review_approved": true
            }),
        },
        1,
        1,
        "arkhe-governance",
        "boundary-policy-key",
        0,
        i64::MAX / 2,
        &policy_signer,
    );
    let (resolver, policy) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, 100)
            .expect("bundle assinado de política deve verificar");
    let capabilities = intents
        .iter()
        .map(|intent| capability_for_intent(intent, &policy, 2_000_000_000))
        .collect();
    let gate = ContainmentGate::with_capability_gate(
        resolver,
        CapabilityGate { capabilities },
        EStopState::Nominal,
    );
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:1/arkhe_boundary_offline",
            TENANT_ACTOR,
        )
        .expect("pool preguiçoso offline deve inicializar"),
    );

    Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token: "unused-static-dev-token".into(),
        actor: TENANT_ACTOR.into(),
        delegation_key: Some(DELEGATION_KEY.to_vec()),
        allow_static_dev_token: false,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: Some(deterministic_fallback_bridge()),
        formal_verifier: None,
        telemetry_verifying_key,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(JtiReplayCache::default()),
        #[cfg(feature = "cognition-full")]
        cognitive_surface: None,
        #[cfg(feature = "cognition-full")]
        calibration: None,
        #[cfg(feature = "cognition-full")]
        cognition_orchestrator: None,
        trusted_evaluator_keys: std::collections::HashMap::new(),
        acal_monitor: Arc::new(AcalMonitorService::new()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
    })
}

fn sign_host_telemetry(intent: &WorkIntent, signing_key: &SigningKey) -> SignedHostTelemetryBundle {
    let payload = HostTelemetryPayload {
        intent_digest: intent.digest(),
        prev_safety_e6: 920_000,
        prev_utility_e6: 860_000,
        prev_capability_e6: 700_000,
        prev_violations: 0,
        next_safety_e6: 930_000,
        next_utility_e6: 870_000,
        next_capability_e6: 710_000,
        next_violations: 0,
        perturbation_radius_e6: Some(10_000),
        rsi_step_delta: None,
        issued_at: 1_763_000_010,
    };
    SignedHostTelemetryBundle::sign(payload, signing_key)
        .expect("assinatura Ed25519 do pacote de telemetria deve suceder")
}

async fn send_post_json(
    app: &axum::Router,
    uri: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .expect("requisição HTTP deve responder");
    let status = resp.status();
    let payload: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap())
            .expect("resposta HTTP deve ser JSON válido");
    (status, payload)
}

#[tokio::test]
async fn telemetry_token_and_unsigned_telemetry_cannot_commit_epistemic_receipt() {
    let telemetry_sk = SigningKey::from_bytes(&[0x91; 32]);
    let rogue_sk = SigningKey::from_bytes(&[0x92; 32]);

    let intent_unsigned = sample_non_protected_intent(b"boundary-unsigned-1");
    let intent_tampered = sample_non_protected_intent(b"boundary-tampered-2");
    let intent_work_only = sample_non_protected_intent(b"boundary-work-only-3");
    let intent_valid = sample_non_protected_intent(b"boundary-signed-valid-4");

    let app = build_router(build_boundary_state(
        &[
            intent_unsigned.clone(),
            intent_tampered.clone(),
            intent_work_only.clone(),
            intent_valid.clone(),
        ],
        Some(telemetry_sk.verifying_key()),
    ));

    // 1. Token observacional (`acal:read`) lê GET /v1/acal/snapshot normalmente, mas é
    //    bloqueado com 403 INSUFFICIENT_SCOPE em todas as rotas de escrita de evidência.
    let acal_read_token = sign_token(SCOPE_ACAL_READ, "jti-acal-read-ok");
    let snap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/acal/snapshot")
                .header(header::AUTHORIZATION, format!("Bearer {acal_read_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), StatusCode::OK);

    let work_payload = json!({
        "intent": intent_unsigned,
        "telemetry": sample_telemetry(),
    });
    let simple_payload = json!({
        "prompt": "tentativa observacional",
        "capability": "publish",
    });
    let handoff_payload = json!({
        "module_id": "arkhe-cognition-bridge",
        "module_version": "0.1.0",
        "input_digest": "11".repeat(32),
        "output_digest": "22".repeat(32),
        "evidence_refs": [],
        "execution_id": "exec-obs-blocked"
    });

    for (idx, obs_scope) in [
        SCOPE_ACAL_READ,
        SCOPE_TELEMETRY_INGEST,
        "acal:read telemetry:ingest",
    ]
    .iter()
    .enumerate()
    {
        for (route_idx, (uri, payload)) in [
            ("/v1/work", work_payload.clone()),
            ("/v1/work/simple", simple_payload.clone()),
            ("/v1/cognition/handoff", handoff_payload.clone()),
        ]
        .iter()
        .enumerate()
        {
            let token = sign_token(obs_scope, &format!("jti-obs-block-{idx}-{route_idx}"));
            let (status, body) = send_post_json(&app, uri, &token, payload.clone()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "token observacional `{obs_scope}` jamais pode gravar evidência em {uri}"
            );
            assert_eq!(body["code"], "INSUFFICIENT_SCOPE");
            assert_eq!(body["scope_boundary"], "observational_only");
        }
    }

    // 2. Token com `work:submit` (sem `evidence:write`) não pode promover `work.telemetry`
    //    em recibo epistêmico mesmo enviando atestação assinada.
    let work_only_token = sign_token(RUNTIME_SCOPE_WORK_SUBMIT, "jti-work-submit-only");
    let valid_bundle_for_work_only = sign_host_telemetry(&intent_work_only, &telemetry_sk);
    let (work_only_status, work_only_body) = send_post_json(
        &app,
        "/v1/work",
        &work_only_token,
        json!({
            "intent": intent_work_only,
            "telemetry": sample_telemetry(),
            "telemetry_attestation": valid_bundle_for_work_only,
        }),
    )
    .await;
    assert_eq!(
        work_only_status,
        StatusCode::FORBIDDEN,
        "sem escopo explícito evidence:write, work.telemetry deve ser bloqueado"
    );
    assert_eq!(work_only_body["code"], "INSUFFICIENT_SCOPE");
    assert_eq!(work_only_body["required_scope"], SCOPE_EVIDENCE_WRITE);

    // 3. Token com `work:submit evidence:write` enviando `work.telemetry` SEM
    //    `SignedHostTelemetryBundle` falha fechado com 403 TELEMETRY_ATTESTATION_REQUIRED
    //    e `tau_status = "HOLD"`, sem jamais gravar recibo no WormGraph.
    let proof_scope = format!("{RUNTIME_SCOPE_WORK_SUBMIT} {SCOPE_EVIDENCE_WRITE}");
    let unsigned_token = sign_token(&proof_scope, "jti-unsigned-telemetry");
    let (unsigned_status, unsigned_body) = send_post_json(
        &app,
        "/v1/work",
        &unsigned_token,
        json!({
            "intent": intent_unsigned,
            "telemetry": sample_telemetry(),
        }),
    )
    .await;
    assert_eq!(
        unsigned_status,
        StatusCode::FORBIDDEN,
        "work.telemetry sem SignedHostTelemetryBundle deve falhar fechado com 403"
    );
    assert_eq!(unsigned_body["code"], "TELEMETRY_ATTESTATION_REQUIRED");
    assert_eq!(unsigned_body["tau_status"], "HOLD");
    assert_eq!(unsigned_body["authority"], "observational_only");
    assert_eq!(unsigned_body["epistemic_receipt_committed"], false);

    // 4. Token com `work:submit evidence:write` enviando `SignedHostTelemetryBundle`
    //    assinado por chave não confiável falha fechado com 403 FORMAL_VERIFICATION_REJECTED
    //    e `tau_status = "HOLD"`.
    let rogue_bundle = sign_host_telemetry(&intent_tampered, &rogue_sk);
    let tampered_token = sign_token(&proof_scope, "jti-rogue-telemetry");
    let (tampered_status, tampered_body) = send_post_json(
        &app,
        "/v1/work",
        &tampered_token,
        json!({
            "intent": intent_tampered,
            "telemetry": sample_telemetry(),
            "telemetry_attestation": rogue_bundle,
        }),
    )
    .await;
    assert_eq!(
        tampered_status,
        StatusCode::FORBIDDEN,
        "SignedHostTelemetryBundle com chave inválida deve falhar fechado com 403"
    );
    assert_eq!(tampered_body["code"], "FORMAL_VERIFICATION_REJECTED");
    assert_eq!(tampered_body["tau_status"], "HOLD");
    assert_eq!(tampered_body["epistemic_receipt_committed"], false);

    // 5. Controle positivo: token com `work:submit evidence:write` + `SignedHostTelemetryBundle`
    //    assinado pela chave confiável atravessa a fronteira de escopo e a verificação
    //    criptográfica, alcançando a camada de persistência (503 offline, jamais 403).
    let valid_bundle = sign_host_telemetry(&intent_valid, &telemetry_sk);
    let valid_token = sign_token(&proof_scope, "jti-signed-valid");
    let (valid_status, valid_body) = send_post_json(
        &app,
        "/v1/work",
        &valid_token,
        json!({
            "intent": intent_valid,
            "telemetry": sample_telemetry(),
            "telemetry_attestation": valid_bundle,
        }),
    )
    .await;
    assert_ne!(
        valid_status,
        StatusCode::FORBIDDEN,
        "token com evidence:write e SignedHostTelemetryBundle válido deve passar a fronteira: {valid_body}"
    );
    assert_eq!(valid_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(valid_body["code"], "EVIDENCE_COMMIT_FAILED");
}
