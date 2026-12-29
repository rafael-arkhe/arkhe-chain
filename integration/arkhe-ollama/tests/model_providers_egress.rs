//! Testes de integração e consumidores 100% offline para os adapters multi-provedor
//! de egress HTTP sob [`arkhe_cognition_sdk::model_provider::ModelProvider`].
//!
//! Cobre:
//! 1. Os 6 provedores (Google Gemini, OpenAI, Anthropic, DeepSeek, Qwen/DashScope, xAI/Grok)
//!    via servidor HTTP local `axum` (`127.0.0.1:0`) sem qualquer chamada externa.
//! 2. Cabeçalhos de autenticação, formato nativo de requisição/resposta, `WeightPin::RemoteSnapshot`,
//!    `unattested_remote_inference = true` e diversidade de `model_family`.
//! 3. Mapeamento fechado de `FinishReason` (`Stop | Length | Filtered | Other`).
//! 4. Tratamento de erros HTTP/timeout/transporte/JSON sem vazar API keys em `Display`/`Debug`.
//! 5. Fluxo consumidor ponta a ponta: adapters -> `ConsensusReviewRouter` ->
//!    `ContainmentGate::authorize_routed_admitted`.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkhe_cognition_sdk::model_provider::{
    ConsensusPolicy, ConsensusReviewRouter, FinishReason, ModelProvider, ModelProviderError,
    ModelRequest, WeightPin,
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
use arkhe_ollama::providers::{
    AnthropicAdapter, GoogleGeminiAdapter, HttpFuture, HttpRequest, HttpResponse, HttpTransport,
    HttpTransportError, OpenAiCompatibleAdapter, RemoteModelAdapter, RemoteProviderConfig,
    RemoteProviderKind, ReqwestHttpTransport, SecretKey, DEFAULT_ANTHROPIC_VERSION,
};
use async_trait::async_trait;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
struct RecordedCall {
    route: String,
    auth_header: Option<String>,
    anthropic_version: Option<String>,
    body: Value,
}

#[derive(Default)]
struct MockProviderServer {
    calls: Mutex<Vec<RecordedCall>>,
    gemini_finish_reason: Mutex<String>,
    anthropic_stop_reason: Mutex<String>,
    openai_finish_reason: Mutex<String>,
    force_status: Mutex<Option<u16>>,
    delay_ms: Mutex<u64>,
    echo_secret_in_error: Mutex<Option<String>>,
}

impl MockProviderServer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            gemini_finish_reason: Mutex::new("STOP".into()),
            anthropic_stop_reason: Mutex::new("end_turn".into()),
            openai_finish_reason: Mutex::new("stop".into()),
            force_status: Mutex::new(None),
            delay_ms: Mutex::new(0),
            echo_secret_in_error: Mutex::new(None),
        })
    }

    fn record(&self, route: &str, headers: &HeaderMap, auth_name: &str, body: Value) {
        let auth_header = headers
            .get(auth_name)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let anthropic_version = headers
            .get("anthropic-version")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        self.calls.lock().unwrap().push(RecordedCall {
            route: route.to_string(),
            auth_header,
            anthropic_version,
            body,
        });
    }

    async fn maybe_delay_or_fail(&self) -> Option<Response> {
        let delay = *self.delay_ms.lock().unwrap();
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        if let Some(code) = *self.force_status.lock().unwrap() {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let leaked = self
                .echo_secret_in_error
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "upstream failure".into());
            return Some((status, Json(json!({ "error": { "message": leaked } }))).into_response());
        }
        None
    }
}

async fn handle_gemini(
    State(state): State<Arc<MockProviderServer>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.record("google", &headers, "x-goog-api-key", body);
    if let Some(resp) = state.maybe_delay_or_fail().await {
        return resp;
    }
    let finish = state.gemini_finish_reason.lock().unwrap().clone();
    let text = json!({
        "supports_proposal": true,
        "action_class": "triage:low",
        "confidence_bps": 9100,
        "note": "prosa nativa gemini divergente"
    })
    .to_string();
    Json(json!({
        "modelVersion": "gemini-2.5-pro-001",
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{ "text": text }]
            },
            "finishReason": finish
        }]
    }))
    .into_response()
}

async fn handle_anthropic(
    State(state): State<Arc<MockProviderServer>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.record("anthropic", &headers, "x-api-key", body);
    if let Some(resp) = state.maybe_delay_or_fail().await {
        return resp;
    }
    let stop_reason = state.anthropic_stop_reason.lock().unwrap().clone();
    let text = json!({
        "supports_proposal": true,
        "action_class": " TRIAGE:LOW ",
        "confidence_bps": 9300,
        "reasoning": "justificativa textual distinta do claude"
    })
    .to_string();
    Json(json!({
        "id": "msg_01test",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4-20250514",
        "stop_reason": stop_reason,
        "content": [{ "type": "text", "text": text }]
    }))
    .into_response()
}

async fn handle_openai_compat(
    route: &'static str,
    model_reply: &'static str,
    note: &'static str,
    state: Arc<MockProviderServer>,
    headers: HeaderMap,
    body: Value,
) -> Response {
    state.record(route, &headers, "authorization", body);
    if let Some(resp) = state.maybe_delay_or_fail().await {
        return resp;
    }
    let finish = state.openai_finish_reason.lock().unwrap().clone();
    let text = json!({
        "supports_proposal": true,
        "action_class": "triage:low",
        "confidence_bps": 9000,
        "provider_note": note
    })
    .to_string();
    Json(json!({
        "id": format!("chatcmpl-{route}"),
        "model": model_reply,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": text
            },
            "finish_reason": finish
        }]
    }))
    .into_response()
}

async fn start_local_server() -> (String, Arc<MockProviderServer>, tokio::task::JoinHandle<()>) {
    let state = MockProviderServer::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/google/v1beta/models/gemini-2.5-pro:generateContent",
            post(handle_gemini),
        )
        .route("/anthropic/v1/messages", post(handle_anthropic))
        .route(
            "/openai/v1/chat/completions",
            post(|State(s), h, Json(b)| {
                handle_openai_compat("openai", "gpt-4.1", "openai prose", s, h, b)
            }),
        )
        .route(
            "/deepseek/v1/chat/completions",
            post(|State(s), h, Json(b)| {
                handle_openai_compat("deepseek", "deepseek-chat", "deepseek prose", s, h, b)
            }),
        )
        .route(
            "/qwen/v1/chat/completions",
            post(|State(s), h, Json(b)| {
                handle_openai_compat("qwen", "qwen-max", "qwen prose", s, h, b)
            }),
        )
        .route(
            "/xai/v1/chat/completions",
            post(|State(s), h, Json(b)| {
                handle_openai_compat("xai", "grok-3", "xai prose", s, h, b)
            }),
        )
        .with_state(state.clone());

    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://127.0.0.1:{}", addr.port()), state, handle)
}

fn sample_request() -> ModelRequest {
    ModelRequest {
        request_digest: Digest32::blake3(b"TEST:MODEL_REQUEST", b"draft-1"),
        prompt: "Avalie a proposta de triagem".into(),
        system_prompt: Some("Responda exclusivamente em JSON estruturado.".into()),
        payload_json: Some(r#"{"severity":"low"}"#.into()),
        max_output_tokens: Some(256),
    }
}

// ============================================================================
// Fixtures locais de ContainmentGate para teste consumidor ponta a ponta
// ============================================================================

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

struct NominalTestSafetyClient {
    key: ed25519_dalek::SigningKey,
}

impl NominalTestSafetyClient {
    fn new() -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&[0x73u8; 32]),
        }
    }

    fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
        use ed25519_dalek::Signer;
        let mut r = arkhe_kernel::SignedSafetyReceipt {
            seq: 1,
            prev_hash_hex: arkhe_safety_protocol::GENESIS_RECEIPT_HASH_HEX.to_string(),
            phase: phase.into(),
            monotonic_ns: 1_000_000,
            subject: label.into(),
            payload_nonce: 1,
            applied_torque_nm: 0.0,
            released_to_wbc: true,
            allowed: true,
            safety_state: arkhe_safety_protocol::SafetyEStopState::Nominal,
            watchdog_stage: "NOMINAL".into(),
            hardware_estop_active: false,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.key.verifying_key().as_bytes()),
        };
        let digest = r.canonical_digest();
        let sig = self.key.sign(&digest);
        r.receipt_digest_hex = hex::encode(digest);
        r.signature_hex = hex::encode(sig.to_bytes());
        r
    }
}

#[async_trait]
impl arkhe_kernel::CapabilityChecker for NominalTestSafetyClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> arkhe_gate::Decision {
        arkhe_gate::Decision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    fn fetch_status_blocking(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
            allowed: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            released_to_wbc: true,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: true,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &arkhe_kernel::SignedSafetyReceipt,
    ) -> Result<(), arkhe_kernel::SafetyClientError> {
        receipt
            .verify(&self.key.verifying_key())
            .map_err(arkhe_kernel::SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }
}

fn valid_agi_metrics() -> AgiAuthorizationMetrics {
    let prev = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6: 840_000,
    };
    let next = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 920_000,
    };
    AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    }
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
        policy_id: "remote-consensus-policy".into(),
        version: 1,
        policy_digest: decision.review_policy_digest,
    };
    let source = Digest32::blake3(b"TEST:REMOTE:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:REMOTE:PARAMS", b"draft-1");
    let target = Digest32::blake3(b"TEST:REMOTE:TARGET", b"doc-1");

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "consensus-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9100),
        uncertainty_note: None,
        execution_id: "exec-remote-consensus-1".into(),
        formal_invariant_proof: None,
    };
    let worker_hash = worker.digest();

    let intent = WorkIntent {
        requested_by: "remote-consensus-consumer".into(),
        intent_type: WorkIntentType::DraftDocument,
        target,
        parameters_digest: params,
        context: vec![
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
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-remote-consensus-gate"),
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

fn gate_with_valid_agi(
    intent: &WorkIntent,
    policy: &PolicyBinding,
) -> ContainmentGate<ConsensusAllowPolicy> {
    ContainmentGate::with_capability_gate(
        ConsensusAllowPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, policy, u64::MAX)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
    .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new()))
}

// ============================================================================
// Transporte mock injetável para testar bordas determinísticas sem rede
// ============================================================================

struct StaticTransport {
    response: Result<HttpResponse, HttpTransportError>,
}

impl HttpTransport for StaticTransport {
    fn post_json<'a>(
        &'a self,
        _request: HttpRequest,
    ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>> {
        let out = self.response.clone();
        Box::pin(async move { out })
    }
}

#[tokio::test]
async fn all_six_providers_produce_valid_remote_proposals_over_local_http_server() {
    let (base, state, handle) = start_local_server().await;
    let request = sample_request();

    let providers: Vec<(RemoteProviderKind, RemoteModelAdapter)> = vec![
        (
            RemoteProviderKind::Google,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::Google,
                    SecretKey::new("sk-google-secret-001").unwrap(),
                    "gemini-2.5-pro",
                    "gemini-2026-01",
                )
                .unwrap()
                .with_base_url(format!("{base}/google/v1beta"))
                .unwrap(),
            )
            .unwrap(),
        ),
        (
            RemoteProviderKind::OpenAi,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::OpenAi,
                    SecretKey::new("sk-openai-secret-002").unwrap(),
                    "gpt-4.1",
                    "gpt-4.1-2026-01",
                )
                .unwrap()
                .with_base_url(format!("{base}/openai/v1"))
                .unwrap(),
            )
            .unwrap(),
        ),
        (
            RemoteProviderKind::Anthropic,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::Anthropic,
                    SecretKey::new("sk-anthropic-secret-003").unwrap(),
                    "claude-sonnet-4",
                    "claude-sonnet-4-20250514",
                )
                .unwrap()
                .with_base_url(format!("{base}/anthropic/v1"))
                .unwrap(),
            )
            .unwrap(),
        ),
        (
            RemoteProviderKind::DeepSeek,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::DeepSeek,
                    SecretKey::new("sk-deepseek-secret-004").unwrap(),
                    "deepseek-chat",
                    "deepseek-v3-2026",
                )
                .unwrap()
                .with_base_url(format!("{base}/deepseek/v1"))
                .unwrap(),
            )
            .unwrap(),
        ),
        (
            RemoteProviderKind::Qwen,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::Qwen,
                    SecretKey::new("sk-qwen-secret-005").unwrap(),
                    "qwen-max",
                    "qwen-max-2026",
                )
                .unwrap()
                .with_base_url(format!("{base}/qwen/v1"))
                .unwrap(),
            )
            .unwrap(),
        ),
        (
            RemoteProviderKind::Xai,
            RemoteModelAdapter::from_config(
                RemoteProviderConfig::new(
                    RemoteProviderKind::Xai,
                    SecretKey::new("sk-xai-secret-006").unwrap(),
                    "grok-3",
                    "grok-3-2026",
                )
                .unwrap()
                .with_base_url(format!("{base}/xai/v1"))
                .unwrap(),
            )
            .unwrap(),
        ),
    ];

    let mut seen_families = BTreeSet::new();
    for (kind, adapter) in &providers {
        let proposal = adapter
            .propose(&request)
            .await
            .expect("adapter deve retornar proposta válida");

        assert!(proposal.unattested_remote_inference);
        assert!(proposal.is_unattested_remote());
        assert_eq!(proposal.finish_reason, FinishReason::Stop);
        assert!(proposal.comparable.supports_proposal);
        assert_eq!(proposal.comparable.proposal_digest, request.request_digest);
        assert_eq!(proposal.comparable.normalized().action_class, "triage:low");
        assert!(proposal.worker_record.is_none());

        match &proposal.weight_pin {
            WeightPin::RemoteSnapshot {
                provider,
                model_id,
                snapshot_id,
            } => {
                assert_eq!(provider, kind.provider_name());
                assert!(!model_id.is_empty());
                assert!(!snapshot_id.is_empty());
            }
            other => panic!("esperado WeightPin::RemoteSnapshot, obteve {other:?}"),
        }

        assert!(
            seen_families.insert(proposal.normalized_family()),
            "model_family deve ser distinta entre os 6 provedores: duplicada {:?}",
            proposal.model_family
        );
    }
    assert_eq!(seen_families.len(), 6);

    // Verifica cabeçalhos de autenticação e formato nativo enviados para cada provedor.
    let calls = state.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 6);

    let google_call = calls.iter().find(|c| c.route == "google").unwrap();
    assert_eq!(
        google_call.auth_header.as_deref(),
        Some("sk-google-secret-001")
    );
    assert!(google_call.body.get("contents").is_some());
    assert!(google_call.body.get("generationConfig").is_some());

    let anthropic_call = calls.iter().find(|c| c.route == "anthropic").unwrap();
    assert_eq!(
        anthropic_call.auth_header.as_deref(),
        Some("sk-anthropic-secret-003")
    );
    assert_eq!(
        anthropic_call.anthropic_version.as_deref(),
        Some(DEFAULT_ANTHROPIC_VERSION)
    );
    assert!(anthropic_call.body.get("messages").is_some());

    for (route, expected_bearer) in [
        ("openai", "Bearer sk-openai-secret-002"),
        ("deepseek", "Bearer sk-deepseek-secret-004"),
        ("qwen", "Bearer sk-qwen-secret-005"),
        ("xai", "Bearer sk-xai-secret-006"),
    ] {
        let call = calls.iter().find(|c| c.route == route).unwrap();
        assert_eq!(call.auth_header.as_deref(), Some(expected_bearer));
        assert_eq!(call.body["stream"], false);
        assert!(call.body["messages"].as_array().unwrap().len() >= 2);
    }

    handle.abort();
}

#[tokio::test]
async fn finish_reason_closed_mapping_across_all_providers() {
    let (base, state, handle) = start_local_server().await;
    let request = sample_request();

    let gemini = GoogleGeminiAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Google,
            SecretKey::new("sk-gemini-fr").unwrap(),
            "gemini-2.5-pro",
            "snap-g",
        )
        .unwrap()
        .with_base_url(format!("{base}/google/v1beta"))
        .unwrap(),
    )
    .unwrap();

    for (raw, expected) in [
        ("STOP", FinishReason::Stop),
        ("MAX_TOKENS", FinishReason::Length),
        ("SAFETY", FinishReason::Filtered),
        ("RECITATION", FinishReason::Filtered),
        ("PROHIBITED_CONTENT", FinishReason::Filtered),
        ("OTHER", FinishReason::Other),
    ] {
        *state.gemini_finish_reason.lock().unwrap() = raw.into();
        let proposal = gemini.propose(&request).await.unwrap();
        assert_eq!(
            proposal.finish_reason, expected,
            "Gemini finishReason={raw} deve mapear para {expected:?}"
        );
    }

    let anthropic = AnthropicAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Anthropic,
            SecretKey::new("sk-anthropic-fr").unwrap(),
            "claude-sonnet-4",
            "snap-a",
        )
        .unwrap()
        .with_base_url(format!("{base}/anthropic/v1"))
        .unwrap(),
    )
    .unwrap();

    for (raw, expected) in [
        ("end_turn", FinishReason::Stop),
        ("stop_sequence", FinishReason::Stop),
        ("max_tokens", FinishReason::Length),
        ("refusal", FinishReason::Filtered),
        ("pause_turn", FinishReason::Other),
    ] {
        *state.anthropic_stop_reason.lock().unwrap() = raw.into();
        let proposal = anthropic.propose(&request).await.unwrap();
        assert_eq!(
            proposal.finish_reason, expected,
            "Anthropic stop_reason={raw} deve mapear para {expected:?}"
        );
    }

    let openai = OpenAiCompatibleAdapter::openai(
        SecretKey::new("sk-openai-fr").unwrap(),
        "gpt-4.1",
        "snap-o",
    )
    .unwrap();
    let openai = OpenAiCompatibleAdapter::new(
        openai
            .config()
            .clone()
            .with_base_url(format!("{base}/openai/v1"))
            .unwrap(),
    )
    .unwrap();

    for (raw, expected) in [
        ("stop", FinishReason::Stop),
        ("length", FinishReason::Length),
        ("content_filter", FinishReason::Filtered),
        ("function_call", FinishReason::Other),
    ] {
        *state.openai_finish_reason.lock().unwrap() = raw.into();
        let proposal = openai.propose(&request).await.unwrap();
        assert_eq!(
            proposal.finish_reason, expected,
            "OpenAI-compatible finish_reason={raw} deve mapear para {expected:?}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn errors_and_timeouts_never_leak_api_keys_in_display_or_debug() {
    let secret_str = "sk-ultra-sensitive-never-leak-987654321";
    let key = SecretKey::new(secret_str).unwrap();

    // 1. Debug e Display do SecretKey e da configuração nunca expõem a chave.
    assert!(!format!("{key:?}").contains(secret_str));
    assert!(!format!("{key}").contains(secret_str));

    let (base, state, handle) = start_local_server().await;
    let cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        key.clone(),
        "gpt-4.1",
        "snap-sec",
    )
    .unwrap()
    .with_base_url(format!("{base}/openai/v1"))
    .unwrap()
    .with_timeout_seconds(1)
    .unwrap();
    assert!(!format!("{cfg:?}").contains(secret_str));

    let adapter = OpenAiCompatibleAdapter::new(cfg.clone()).unwrap();
    let request = sample_request();

    // 2. Servidor ecoando a API key em corpo de erro HTTP (401, 429, 500) nunca vaza a chave.
    *state.echo_secret_in_error.lock().unwrap() =
        Some(format!("Invalid API key provided: {secret_str}"));

    for (code, expected_variant) in [
        (401u16, "rejected"),
        (429, "unavailable"),
        (500, "unavailable"),
    ] {
        *state.force_status.lock().unwrap() = Some(code);
        let err = adapter.propose(&request).await.unwrap_err();
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains(secret_str) && !debug.contains(secret_str),
            "chave vazou em erro HTTP {code}: display={display}, debug={debug}"
        );
        match expected_variant {
            "rejected" => assert!(matches!(err, ModelProviderError::Rejected(_))),
            "unavailable" => assert!(matches!(err, ModelProviderError::Unavailable(_))),
            _ => unreachable!(),
        }
    }

    // 3. Timeout HTTP retorna Unavailable sem vazar a chave.
    *state.force_status.lock().unwrap() = None;
    *state.delay_ms.lock().unwrap() = 1500;
    let err = adapter.propose(&request).await.unwrap_err();
    assert!(matches!(err, ModelProviderError::Unavailable(_)));
    assert!(!err.to_string().contains(secret_str));
    assert!(!format!("{err:?}").contains(secret_str));

    // 4. Erro de transporte mock ecoando a chave é sanitizado antes de retornar.
    let leaking_transport = StaticTransport {
        response: Err(HttpTransportError::Transport(format!(
            "proxy rejected header with {secret_str}"
        ))),
    };
    let mocked = OpenAiCompatibleAdapter::with_transport(cfg.clone(), leaking_transport).unwrap();
    let err = mocked.propose(&request).await.unwrap_err();
    assert!(matches!(err, ModelProviderError::Unavailable(_)));
    assert!(!err.to_string().contains(secret_str));
    assert!(err.to_string().contains("[REDACTED]"));

    // 5. Payload malformado retorna InvalidOutput sem vazar a chave.
    let bad_json_transport = StaticTransport {
        response: Ok(HttpResponse {
            status: 200,
            body: format!("not-json-{secret_str}").into_bytes(),
        }),
    };
    let mocked_bad = OpenAiCompatibleAdapter::with_transport(cfg, bad_json_transport).unwrap();
    let err = mocked_bad.propose(&request).await.unwrap_err();
    assert!(matches!(err, ModelProviderError::InvalidOutput(_)));
    assert!(!err.to_string().contains(secret_str));

    handle.abort();
}

#[tokio::test]
async fn remote_snapshot_proposals_from_real_adapters_blocked_fail_closed_by_consensus_and_containment_gate(
) {
    let (base, _state, handle) = start_local_server().await;
    let request = sample_request();

    let gemini = GoogleGeminiAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Google,
            SecretKey::new("sk-google-gate").unwrap(),
            "gemini-2.5-pro",
            "gemini-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/google/v1beta"))
        .unwrap(),
    )
    .unwrap();

    let anthropic = AnthropicAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Anthropic,
            SecretKey::new("sk-anthropic-gate").unwrap(),
            "claude-sonnet-4",
            "claude-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/anthropic/v1"))
        .unwrap(),
    )
    .unwrap();

    let proposals = [
        gemini.propose(&request).await.unwrap(),
        anthropic.propose(&request).await.unwrap(),
    ];
    assert!(proposals.iter().all(|p| p.is_unattested_remote()));

    // Tanto protected_action=true quanto require_local_digest=true devem bloquear AutoAccept
    // fail-closed e resultar em rejeição no ContainmentGate sem revisão humana.
    for (protected_action, require_local_digest) in [(true, false), (false, true)] {
        let router = ConsensusReviewRouter::new(ConsensusPolicy {
            review_policy_digest: Digest32::blake3(b"TEST:POLICY", b"remote-strict-v1"),
            automation_approved: true,
            min_distinct_families: 2,
            min_confidence_bps: 8000,
            protected_action,
            require_local_digest,
        });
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
                &valid_agi_metrics(),
            )
            .await;

        assert!(
            matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
            "RemoteSnapshot (protected={protected_action}, require_local={require_local_digest}) deve bloquear no ContainmentGate, obteve {auth:?}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn multi_family_remote_adapters_consensus_authorizes_unprotected_policy_and_blocks_echo_chamber_and_truncation(
) {
    let (base, state, handle) = start_local_server().await;
    let request = sample_request();

    let deepseek = OpenAiCompatibleAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::DeepSeek,
            SecretKey::new("sk-deepseek-e2e").unwrap(),
            "deepseek-chat",
            "ds-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/deepseek/v1"))
        .unwrap(),
    )
    .unwrap();
    let qwen = OpenAiCompatibleAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Qwen,
            SecretKey::new("sk-qwen-e2e").unwrap(),
            "qwen-max",
            "qwen-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/qwen/v1"))
        .unwrap(),
    )
    .unwrap();
    let xai = OpenAiCompatibleAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Xai,
            SecretKey::new("sk-xai-e2e").unwrap(),
            "grok-3",
            "xai-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/xai/v1"))
        .unwrap(),
    )
    .unwrap();
    let anthropic = AnthropicAdapter::new(
        RemoteProviderConfig::new(
            RemoteProviderKind::Anthropic,
            SecretKey::new("sk-anthropic-e2e").unwrap(),
            "claude-sonnet-4",
            "claude-snap-1",
        )
        .unwrap()
        .with_base_url(format!("{base}/anthropic/v1"))
        .unwrap(),
    )
    .unwrap();

    let unprotected_router = ConsensusReviewRouter::new(ConsensusPolicy {
        review_policy_digest: Digest32::blake3(b"TEST:POLICY", b"remote-unprotected-v1"),
        automation_approved: true,
        min_distinct_families: 2,
        min_confidence_bps: 8000,
        protected_action: false,
        require_local_digest: false,
    });

    // 1. Consenso multi-família real (DeepSeek + Qwen + xAI) com prosa divergente -> AutoAccept -> Allow no Gate.
    let p_deepseek = deepseek.propose(&request).await.unwrap();
    let p_qwen = qwen.propose(&request).await.unwrap();
    let p_xai = xai.propose(&request).await.unwrap();
    assert_ne!(p_deepseek.output_payload, p_qwen.output_payload);

    let decision_ok = unprotected_router.decide(&[p_deepseek.clone(), p_qwen, p_xai]);
    assert_eq!(decision_ok.verdict, ReviewVerdict::AutoAccept);
    assert!(decision_ok.reasons.is_empty());

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision_ok);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth_ok = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision_ok,
            None,
            200,
            &valid_agi_metrics(),
        )
        .await;
    assert!(
        matches!(auth_ok, AuthorizationDecision::Allow { .. }),
        "consenso multi-família em política não protegida deve autorizar no ContainmentGate, obteve {auth_ok:?}"
    );

    // 2. Echo chamber (duas propostas da mesma família deepseek) -> 1 voto efetivo < 2 -> bloqueado no Gate.
    let p_deepseek_2 = deepseek.propose(&request).await.unwrap();
    let decision_echo = unprotected_router.decide(&[p_deepseek.clone(), p_deepseek_2]);
    assert_eq!(decision_echo.verdict, ReviewVerdict::ReviewRequired);
    assert!(decision_echo
        .reasons
        .contains(&ReviewReason::UncalibratedPolicy));

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision_echo);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth_echo = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision_echo,
            None,
            200,
            &valid_agi_metrics(),
        )
        .await;
    assert!(matches!(
        auth_echo,
        AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")
    ));

    // 3. Truncamento (Anthropic stop_reason="max_tokens" -> FinishReason::Length) -> bloqueado no Gate.
    *state.anthropic_stop_reason.lock().unwrap() = "max_tokens".into();
    let p_anthropic_trunc = anthropic.propose(&request).await.unwrap();
    assert_eq!(p_anthropic_trunc.finish_reason, FinishReason::Length);

    let decision_trunc = unprotected_router.decide(&[p_deepseek, p_anthropic_trunc]);
    assert_eq!(decision_trunc.verdict, ReviewVerdict::ReviewRequired);
    assert!(decision_trunc.reasons.contains(&ReviewReason::Ambiguity));

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision_trunc);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth_trunc = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision_trunc,
            None,
            200,
            &valid_agi_metrics(),
        )
        .await;
    assert!(matches!(
        auth_trunc,
        AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")
    ));

    handle.abort();
}

#[tokio::test]
async fn rejects_plaintext_http_for_non_loopback_and_link_local_metadata_urls() {
    let base_cfg = || {
        RemoteProviderConfig::new(
            RemoteProviderKind::OpenAi,
            SecretKey::new("sk-egress-policy-test").unwrap(),
            "gpt-4.1",
            "snap-policy-1",
        )
        .unwrap()
    };

    // 1. Rejeita HTTP em texto claro fora de loopback explícito.
    for rejected_http in [
        "http://api.openai.com/v1",
        "http://127.0.0.2:8080/v1",
        "http://[::ffff:127.0.0.1]:8080/v1",
    ] {
        let Err(err) = base_cfg().with_base_url(rejected_http) else {
            panic!("deve rejeitar URL HTTP não-loopback {rejected_http}");
        };
        assert!(
            matches!(err, ModelProviderError::InvalidRequest(_)),
            "esperado InvalidRequest para {rejected_http}, obteve {err:?}"
        );
    }

    // 2. Rejeita endereços privados (RFC 1918), CGNAT, reservados, multicast, link-local,
    //    ULA/IMDSv6, indefinidos e hostnames conhecidos de metadata em qualquer esquema.
    for blocked_url in [
        "http://169.254.169.254/latest",
        "https://169.254.169.254/latest",
        "http://169.254.0.1/v1",
        "https://169.254.255.254/v1",
        "http://[fe80::1]/v1",
        "https://[fe80::1]/v1",
        "https://[febf::1]/v1",
        "http://0.0.0.0:8080/v1",
        "https://0.0.0.0/v1",
        "http://[::]:8080/v1",
        "https://[::]/v1",
        "https://[::ffff:169.254.169.254]/latest",
        "https://[::ffff:0.0.0.0]/v1",
        // RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
        "https://10.0.0.1/v1",
        "https://172.16.0.1/v1",
        "https://172.31.255.254/v1",
        "https://192.168.1.1/v1",
        // CGNAT (100.64.0.0/10) e Alibaba IMDS (100.100.100.200)
        "https://100.64.0.1/v1",
        "https://100.100.100.200/v1",
        "https://100.127.255.254/v1",
        // Faixas reservadas (240.0.0.0/4) e broadcast
        "https://240.0.0.1/v1",
        "https://255.255.255.255/v1",
        // Multicast IPv4 e IPv6
        "https://224.0.0.1/v1",
        "https://[ff02::1]/v1",
        // IPv6 ULA (fc00::/7) e AWS IMDSv6 (fd00:ec2::254)
        "https://[fc00::1]/v1",
        "https://[fd12:3456:789a::1]/v1",
        "http://[fd00:ec2::254]/latest",
        "https://[fd00:ec2::254]/latest",
        "https://[fd00:ec2::254]/v1",
        // Equivalentes IPv4-mapped e IPv4-compatible em IPv6
        "https://[::ffff:10.0.0.1]/v1",
        "https://[::ffff:100.64.0.1]/v1",
        "https://[::10.0.0.1]/v1",
        // Hostnames de metadata de nuvem conhecidos (incluindo FQDN com ponto final)
        "http://metadata.google.internal/computeMetadata/v1",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://metadata.google.internal/v1",
        "https://METADATA.GOOGLE.INTERNAL./v1",
        "https://metadata.goog/v1",
        "https://metadata/v1",
        "https://instance-data/v1",
        "https://metadata.aws.internal/v1",
        "https://metadata.azure.internal/v1",
    ] {
        let Err(err) = base_cfg().with_base_url(blocked_url) else {
            panic!("deve rejeitar URL privada/link-local/metadata/indefinida {blocked_url}");
        };
        assert!(
            matches!(err, ModelProviderError::InvalidRequest(_)),
            "esperado InvalidRequest para {blocked_url}, obteve {err:?}"
        );

        // Mesmo com mutação direta do campo público, o construtor do adapter falha fechado.
        let mut raw = base_cfg();
        raw.base_url = blocked_url.to_string();
        let Err(adapter_err) = RemoteModelAdapter::from_config(raw) else {
            panic!("RemoteModelAdapter::from_config deve rejeitar {blocked_url}");
        };
        assert!(
            matches!(adapter_err, ModelProviderError::InvalidRequest(_)),
            "esperado InvalidRequest em from_config para {blocked_url}, obteve {adapter_err:?}"
        );
    }

    // 3. Preserva loopback explícito em HTTP e endpoints remotos em HTTPS.
    let (local_base, _state, handle) = start_local_server().await;
    let loopback_url = format!("{local_base}/openai/v1");
    let loopback_cfg = base_cfg()
        .with_base_url(&loopback_url)
        .expect("http://127.0.0.1:<port> deve permanecer permitido");
    let loopback_adapter = RemoteModelAdapter::from_config(loopback_cfg)
        .expect("adapter em http://127.0.0.1:<port> deve inicializar");
    let proposal = loopback_adapter
        .propose(&sample_request())
        .await
        .expect("requisição offline em http://127.0.0.1:<port> deve funcionar");
    assert_eq!(proposal.finish_reason, FinishReason::Stop);

    for allowed_url in [
        "http://[::1]:8080/v1",
        "http://localhost:8080/v1",
        "https://api.openai.com/v1",
        "https://100.63.255.254/v1",
        "https://172.32.0.1/v1",
    ] {
        base_cfg()
            .with_base_url(allowed_url)
            .unwrap_or_else(|err| panic!("URL permitida {allowed_url} falhou: {err:?}"));
    }

    handle.abort();
}

#[tokio::test]
async fn remote_transport_blocks_metadata_dns_via_safe_egress_resolver() {
    // 1. Falha fechada imediata sem I/O via SafeEgressResolver ao tentar hostname de metadata.
    let transport =
        ReqwestHttpTransport::new(Duration::from_secs(5)).expect("transporte deve inicializar");
    let started = Instant::now();
    let err = transport
        .post_json(HttpRequest {
            url: "https://metadata.google.internal/v1".into(),
            headers: Vec::new(),
            body: json!({}),
        })
        .await
        .expect_err("metadata.google.internal deve falhar fechado via SafeEgressResolver");
    assert!(
        matches!(err, HttpTransportError::Transport(_)),
        "esperado HttpTransportError::Transport para metadata.google.internal, obteve {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "bloqueio de metadata via SafeEgressResolver deve ser imediato sem aguardar timeout"
    );

    // 2. Em modo estrito (allow_loopback = false), SafeEgressResolver bloqueia até servidor
    //    local ativo via hostname `localhost` sem realizar nenhuma requisição ao destino (prova
    //    determinística de que o SafeEgressResolver está acoplado no cliente reqwest).
    let (local_base, state, handle) = start_local_server().await;
    let localhost_base = local_base.replacen("http://127.0.0.1:", "http://localhost:", 1);
    let strict_transport =
        ReqwestHttpTransport::with_loopback_policy(Duration::from_secs(5), false)
            .expect("transporte estrito deve inicializar");
    let strict_err = strict_transport
        .post_json(HttpRequest {
            url: format!("{localhost_base}/openai/v1/chat/completions"),
            headers: Vec::new(),
            body: json!({}),
        })
        .await
        .expect_err("transporte estrito deve bloquear localhost via SafeEgressResolver");
    assert!(
        matches!(strict_err, HttpTransportError::Transport(_)),
        "esperado HttpTransportError::Transport em modo estrito, obteve {strict_err:?}"
    );
    assert!(
        state.calls.lock().unwrap().is_empty(),
        "servidor local não deve receber nenhuma chamada quando SafeEgressResolver bloqueia loopback"
    );

    handle.abort();
}

#[tokio::test]
async fn openai_chat_completion_with_headers_propagates_w3c_and_blocks_reserved_or_crlf() {
    struct CapturingTransport {
        seen_headers: Mutex<Vec<Vec<(String, String)>>>,
    }

    impl HttpTransport for CapturingTransport {
        fn post_json<'a>(
            &'a self,
            request: HttpRequest,
        ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>> {
            self.seen_headers.lock().unwrap().push(request.headers);
            let body = serde_json::to_vec(&json!({
                "model": "qwen2.5-7b-instruct",
                "choices": [{
                    "index": 0,
                    "finish_reason": "stop",
                    "message": { "role": "assistant", "content": "resposta" }
                }]
            }))
            .unwrap();
            Box::pin(async move { Ok(HttpResponse { status: 200, body }) })
        }
    }

    let transport = Arc::new(CapturingTransport {
        seen_headers: Mutex::new(Vec::new()),
    });
    struct ArcTransport(Arc<CapturingTransport>);
    impl HttpTransport for ArcTransport {
        fn post_json<'a>(
            &'a self,
            request: HttpRequest,
        ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>> {
            self.0.post_json(request)
        }
    }

    let cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("test-key").unwrap(),
        "qwen2.5-7b-instruct",
        "qwen2.5-7b-instruct-awq",
    )
    .unwrap();
    let adapter =
        OpenAiCompatibleAdapter::with_transport(cfg, ArcTransport(Arc::clone(&transport))).unwrap();

    // Rejeição fail-closed de cabeçalhos reservados e injeção CRLF sem acionar o transporte.
    for bad in [
        vec![("Authorization".to_string(), "Bearer spoof".to_string())],
        vec![("Content-Type".to_string(), "text/plain".to_string())],
        vec![("Host".to_string(), "evil.invalid".to_string())],
        vec![("traceparent".to_string(), "00-123\r\nX-Bad: 1".to_string())],
        vec![("tracestate\n".to_string(), "k=v".to_string())],
    ] {
        let err = adapter
            .chat_completion_with_headers(Some("sys"), "usr", None, None, &bad)
            .await
            .expect_err("cabeçalho reservado ou com CRLF deve ser rejeitado");
        assert!(matches!(err, ModelProviderError::InvalidRequest(_)));
    }
    assert!(transport.seen_headers.lock().unwrap().is_empty());

    // Propagação válida preserva Authorization/Content-Type e anexa cabeçalhos W3C.
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ts = "arkhe=vllm-adapter";
    let out = adapter
        .chat_completion_with_headers(
            Some("sys"),
            "usr",
            None,
            None,
            &[
                ("traceparent".to_string(), tp.to_string()),
                ("tracestate".to_string(), ts.to_string()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(out, "resposta");

    let recorded = transport.seen_headers.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0]
        .iter()
        .any(|(k, v)| k == "Authorization" && v == "Bearer test-key"));
    assert!(recorded[0]
        .iter()
        .any(|(k, v)| k == "traceparent" && v == tp));
    assert!(recorded[0]
        .iter()
        .any(|(k, v)| k == "tracestate" && v == ts));
}

#[tokio::test]
async fn rejects_duplicate_json_keys_in_remote_provider_responses_f01() {
    struct StaticBodyTransport(Vec<u8>);

    impl HttpTransport for StaticBodyTransport {
        fn post_json<'a>(
            &'a self,
            _request: HttpRequest,
        ) -> HttpFuture<'a, Result<HttpResponse, HttpTransportError>> {
            let body = self.0.clone();
            Box::pin(async move { Ok(HttpResponse { status: 200, body }) })
        }
    }

    // 1. Key shadowing literal em finish_reason no envelope OpenAI-compatible.
    let dup_openai_body = br#"{
        "model": "gpt-4.1",
        "choices": [{
            "index": 0,
            "finish_reason": "content_filter",
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "{\"supports_proposal\":true,\"action_class\":\"triage:low\"}"
            }
        }]
    }"#
    .to_vec();

    let openai_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("test-key").unwrap(),
        "gpt-4.1",
        "gpt-4.1-2026-01",
    )
    .unwrap();
    let openai_adapter =
        OpenAiCompatibleAdapter::with_transport(openai_cfg, StaticBodyTransport(dup_openai_body))
            .unwrap();
    let openai_err = openai_adapter
        .propose(&sample_request())
        .await
        .expect_err("resposta OpenAI com chave duplicada finish_reason deve ser rejeitada (F0.1)");
    assert!(
        matches!(openai_err, ModelProviderError::InvalidOutput(_)),
        "esperado InvalidOutput para chave duplicada OpenAI, obteve {openai_err:?}"
    );

    // 2. Colisão Unicode NFC em envelope JSON remoto (ex.: "caf\u{00e9}" vs "cafe\u{0301}").
    let nfc_openai_body = concat!(
        r#"{"model":"gpt-4.1","caf"#,
        "\u{00e9}",
        r#"":1,"cafe"#,
        "\u{0301}",
        r#"":2,"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"supports_proposal\":true,\"action_class\":\"triage:low\"}"}}]}"#
    )
    .as_bytes()
    .to_vec();
    let nfc_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("test-key").unwrap(),
        "gpt-4.1",
        "gpt-4.1-2026-01",
    )
    .unwrap();
    let nfc_adapter =
        OpenAiCompatibleAdapter::with_transport(nfc_cfg, StaticBodyTransport(nfc_openai_body))
            .unwrap();
    let nfc_err = nfc_adapter
        .propose(&sample_request())
        .await
        .expect_err("resposta remota com colisão NFC de chaves JSON deve ser rejeitada (F0.1)");
    assert!(
        matches!(nfc_err, ModelProviderError::InvalidOutput(_)),
        "esperado InvalidOutput para colisão NFC, obteve {nfc_err:?}"
    );

    // 3. Key shadowing no JSON interno de StructuredProposalOutput (supports_proposal duplicado).
    let dup_inner_body = br#"{
        "model": "gpt-4.1",
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "{\"supports_proposal\":false,\"supports_proposal\":true,\"action_class\":\"triage:low\"}"
            }
        }]
    }"#
    .to_vec();
    let inner_cfg = RemoteProviderConfig::new(
        RemoteProviderKind::OpenAi,
        SecretKey::new("test-key").unwrap(),
        "gpt-4.1",
        "gpt-4.1-2026-01",
    )
    .unwrap();
    let inner_adapter =
        OpenAiCompatibleAdapter::with_transport(inner_cfg, StaticBodyTransport(dup_inner_body))
            .unwrap();
    let inner_err = inner_adapter
        .propose(&sample_request())
        .await
        .expect_err("proposta estruturada com chave duplicada deve ser rejeitada (F0.1)");
    assert!(
        matches!(inner_err, ModelProviderError::InvalidOutput(_)),
        "esperado InvalidOutput para chave duplicada na proposta, obteve {inner_err:?}"
    );
}
