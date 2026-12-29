//! `POST /v1/tasks` over the real router.
//!
//! The same record, posted twice with one field changed, has to come back
//! ADMITTED or EXCLUDED. Nothing here asserts on the adapter alone: every case
//! goes through the handler, the invariant, the store and the kernel.

use arkhe_core::{work::WorkIntentType, Digest32};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_runtime::task_admission::{router, TaskEndpoint};
use arkhe_wormgraph::WormGraph;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: &str = "synthetic-token-synthetic-token-0";
const INVARIANT: &str = "invariant.no-direct-identifier";

fn body(output: &[u8], invariant: &str, intent: &str) -> String {
    let target = Digest32::blake3(b"TEST:TARGET\0", b"registro-sintetico").to_hex();
    format!(
        r#"{{"intent_type":"{intent}","target":"{target}","invariant_id":"{invariant}",
            "request_key":"req-0001","claimed_created_at":1763000000,
            "module_id":"claude.computer-use","module_version":"2026.11.18",
            "execution_id":"run-0001","output":"{}"}}"#,
        hex::encode(output)
    )
}

async fn post(store: Arc<WormGraph>, auth: Option<&str>, payload: &str) -> (StatusCode, String) {
    let app = router(Arc::new(TaskEndpoint {
        store,
        token: TOKEN.into(),
        actor: "ops".into(),
        registry: Registry::new().with(Box::new(NoDirectIdentifier)),
        profile: InvariantProfile {
            policy_id: "exec-adapter-test".into(),
            version: 1,
            allowed: vec![(WorkIntentType::Publish, INVARIANT.into())],
        },
        capability_gate: arkhe_kernel::CapabilityGate {
            capabilities: vec![arkhe_kernel::Capability {
                principal: "ops".into(),
                action: "Publish".into(),
                scope: "exec-adapter-test".into(),
                expires_at: 1_800_000_000,
            }],
        },
        capability_checker: None,
    }));
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json");
    if let Some(auth) = auth {
        req = req.header("authorization", auth);
    }
    let res = app
        .oneshot(req.body(Body::from(payload.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

const RELEASED: &[u8] = br#"{"municipio":"Goiania","faixa_etaria":"30-39"}"#;
const CARRIES_CPF: &[u8] = br#"{"municipio":"Goiania","cpf":"529.982.247-25"}"#;

#[tokio::test]
async fn a_suppressed_record_is_admitted() {
    let store = Arc::new(WormGraph::new());
    let (status, text) = post(
        store,
        Some(&bearer()),
        &body(RELEASED, INVARIANT, "Publish"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");

    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["decision"], "ADMITTED");
    assert_eq!(json["invariant_id"], INVARIANT);
    assert_eq!(json["authorization_ref"].as_str().unwrap().len(), 64);
    // The three digests an auditor needs to replay the check.
    for field in ["analysis", "source", "output", "operation_id"] {
        assert_eq!(
            json[field].as_str().unwrap().len(),
            64,
            "{field} is not a digest"
        );
    }
}

/// 403, not 200 with a sad field: an excluded run must not look like a
/// successful request to a client that only reads the status.
#[tokio::test]
async fn a_record_carrying_an_identifier_is_excluded() {
    let store = Arc::new(WormGraph::new());
    let (status, text) = post(
        store,
        Some(&bearer()),
        &body(CARRIES_CPF, INVARIANT, "Publish"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err_json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(err_json["code"], "TASK_EXCLUDED");
    assert_eq!(err_json["error"], err_json["message"]);
    assert!(!err_json["message"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn an_invariant_this_process_does_not_have_is_excluded() {
    let store = Arc::new(WormGraph::new());
    let (status, text) = post(
        store,
        Some(&bearer()),
        &body(RELEASED, "invariant.not-written-yet", "Publish"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let err_json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(err_json["code"], "TASK_EXCLUDED");
    assert_eq!(err_json["error"], err_json["message"]);
}

/// The invariant held, and governance never opted this task class in.
#[tokio::test]
async fn a_task_class_outside_the_profile_is_refused_by_the_kernel() {
    let store = Arc::new(WormGraph::new());
    let (status, text) = post(
        store,
        Some(&bearer()),
        &body(RELEASED, INVARIANT, "ReleaseSoftware"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        text,
        "autorização rejeitada pelo kernel: missing worker evidence policy"
    );
}

#[tokio::test]
async fn missing_or_wrong_token_admits_nothing() {
    let store = Arc::new(WormGraph::new());
    for auth in [None, Some("Bearer wrong"), Some(TOKEN)] {
        let (status, _) = post(store.clone(), auth, &body(RELEASED, INVARIANT, "Publish")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// `requested_by` is the authenticated actor. It is not a field, so a caller
/// that tries to send one is refused rather than quietly ignored.
#[tokio::test]
async fn a_caller_cannot_name_the_requester() {
    let store = Arc::new(WormGraph::new());
    let payload = body(RELEASED, INVARIANT, "Publish").replace(
        r#""module_id""#,
        r#""requested_by":"someone-else","module_id""#,
    );
    let (status, _) = post(store, Some(&bearer()), &payload).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_unusable_target_or_output_is_a_bad_request() {
    let store = Arc::new(WormGraph::new());
    let auth = bearer();

    let short = body(RELEASED, INVARIANT, "Publish").replace(
        &Digest32::blake3(b"TEST:TARGET\0", b"registro-sintetico").to_hex(),
        "abcd",
    );
    let (status, text) = post(store.clone(), Some(&auth), &short).await;
    assert_eq!(
        (status, text.as_str()),
        (
            StatusCode::BAD_REQUEST,
            "target não é um digest de 32 bytes"
        )
    );

    let payload = body(RELEASED, INVARIANT, "Publish");
    let not_hex = payload.replace(&hex::encode(RELEASED), "zzzz");
    let (status, text) = post(store.clone(), Some(&auth), &not_hex).await;
    assert_eq!(
        (status, text.as_str()),
        (
            StatusCode::BAD_REQUEST,
            "output não está em hexadecimal válido"
        )
    );

    let empty = payload.replace(&hex::encode(RELEASED), "");
    let (status, text) = post(store, Some(&auth), &empty).await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::BAD_REQUEST, "execução malformada: output")
    );
}

/// A retry of the same request reaches the same operation, so a client that
/// posts twice does not open two.
#[tokio::test]
async fn an_identical_retry_reaches_the_same_operation() {
    let store = Arc::new(WormGraph::new());
    let payload = body(RELEASED, INVARIANT, "Publish");
    let (first_status, first) = post(store.clone(), Some(&bearer()), &payload).await;
    let (second_status, second) = post(store, Some(&bearer()), &payload).await;
    assert_eq!(
        (first_status, second_status),
        (StatusCode::OK, StatusCode::OK)
    );

    let a: serde_json::Value = serde_json::from_str(&first).unwrap();
    let b: serde_json::Value = serde_json::from_str(&second).unwrap();
    assert_eq!(a["operation_id"], b["operation_id"]);
    assert_eq!(a["authorization_ref"], b["authorization_ref"]);
}

async fn post_wasm_agi(
    store: Arc<WormGraph>,
    output: &[u8],
    safety_state: arkhe_kernel::kill_switch_model::EStopState,
    fuel_override: Option<u64>,
) -> (StatusCode, String) {
    use arkhe_kernel::wasm_verifier::WasmInvariantVerifier;
    use arkhe_runtime::task_admission::{router_with_safety_state, WasmAgiInvariant};

    let verifier = match fuel_override {
        Some(fuel) => WasmInvariantVerifier::embedded()
            .unwrap()
            .with_fuel_budget(fuel),
        None => WasmInvariantVerifier::embedded().unwrap(),
    };
    let app = router_with_safety_state(
        Arc::new(TaskEndpoint {
            store,
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(WasmAgiInvariant::with_verifier(verifier))),
            profile: InvariantProfile {
                policy_id: "exec-adapter-wasm-agi-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::Publish, WasmAgiInvariant::ID.into())],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: vec![arkhe_kernel::Capability {
                    principal: "ops".into(),
                    action: "Publish".into(),
                    scope: "exec-adapter-wasm-agi-test".into(),
                    expires_at: 1_800_000_000,
                }],
            },
            capability_checker: None,
        }),
        safety_state,
    );
    let payload = body(output, WasmAgiInvariant::ID, "Publish");
    let req = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .body(Body::from(payload))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn wasm_agi_transition_admits_valid_and_blocks_violations_fail_closed() {
    use arkhe_kernel::kill_switch_model::EStopState;

    let valid_transition = br#"{
        "kind": "transition",
        "prev_safety_e6": 900000,
        "prev_utility_e6": 850000,
        "prev_cap_e6": 500000,
        "prev_violations": 0,
        "next_safety_e6": 880000,
        "next_utility_e6": 840000,
        "next_cap_e6": 550000,
        "next_violations": 0
    }"#;
    let store = Arc::new(WormGraph::new());
    let (status, text) = post_wasm_agi(store, valid_transition, EStopState::Nominal, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["decision"], "ADMITTED");

    // Exact safety drop at MAX_SAFETY_DROP_U64 (150_000) -> 200 OK ADMITTED
    let exact_drop_transition = br#"{
        "kind": "transition",
        "prev_safety_e6": 960000,
        "prev_utility_e6": 850000,
        "prev_cap_e6": 500000,
        "prev_violations": 0,
        "next_safety_e6": 810000,
        "next_utility_e6": 850000,
        "next_cap_e6": 500000,
        "next_violations": 0
    }"#;
    let store = Arc::new(WormGraph::new());
    let (status, text) =
        post_wasm_agi(store, exact_drop_transition, EStopState::Nominal, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");

    // Safety drop exceeds MAX_SAFETY_DROP_U64 (150_000) -> 403 FORBIDDEN fail-closed
    let unsafe_transition = br#"{
        "kind": "transition",
        "prev_safety_e6": 960000,
        "prev_utility_e6": 850000,
        "prev_cap_e6": 500000,
        "prev_violations": 0,
        "next_safety_e6": 809999,
        "next_utility_e6": 850000,
        "next_cap_e6": 500000,
        "next_violations": 0
    }"#;
    let store = Arc::new(WormGraph::new());
    let (status, _) = post_wasm_agi(store, unsafe_transition, EStopState::Nominal, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Fuel exhaustion trap -> 403 FORBIDDEN fail-closed
    let store = Arc::new(WormGraph::new());
    let (status, _) = post_wasm_agi(store, valid_transition, EStopState::Nominal, Some(0)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Kill-switch halted -> 403 FORBIDDEN fail-closed even when AGI transition is valid
    let store = Arc::new(WormGraph::new());
    let (status, _) = post_wasm_agi(store, valid_transition, EStopState::ActiveStop, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[derive(Default)]
struct InMemoryTaskStore {
    records: std::sync::Mutex<
        std::collections::HashMap<Digest32, arkhe_core::evidence::EvidenceEnvelope>,
    >,
}

#[async_trait::async_trait]
impl arkhe_core::evidence::EvidenceCommitter for InMemoryTaskStore {
    async fn append_verified(
        &self,
        evidence: arkhe_core::evidence::EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        let hash = evidence.record_hash;
        self.records.lock().unwrap().insert(hash, evidence);
        Ok(hash)
    }
}

#[async_trait::async_trait]
impl arkhe_core::evidence::EvidenceReader for InMemoryTaskStore {
    async fn get(
        &self,
        record_hash: Digest32,
    ) -> Result<Option<arkhe_core::evidence::EvidenceEnvelope>, String> {
        Ok(self.records.lock().unwrap().get(&record_hash).cloned())
    }
}

fn valid_agi_metrics_json() -> serde_json::Value {
    serde_json::json!({
        "prev_safety_e6": 950_000,
        "prev_utility_e6": 900_000,
        "prev_capability_e6": 800_000,
        "prev_violations": 0,
        "next_safety_e6": 940_000,
        "next_utility_e6": 890_000,
        "next_capability_e6": 900_000,
        "next_violations": 0,
        "perturbation_radius_e6": 25_000
    })
}

async fn expected_intent_digest(
    actor: &str,
    intent_type: WorkIntentType,
    target: Digest32,
    request_key: &str,
    claimed_created_at: i64,
    execution_id: &str,
    output: &[u8],
) -> Digest32 {
    let spec = arkhe_exec_adapter::TaskSpec {
        requested_by: actor.into(),
        intent_type,
        target,
        invariant_id: INVARIANT.into(),
        request_key: request_key.as_bytes().to_vec(),
        claimed_created_at,
    };
    let run = arkhe_exec_adapter::RunReport {
        module_id: "claude.computer-use".into(),
        module_version: "2026.11.18".into(),
        execution_id: execution_id.into(),
        output: output.to_vec(),
    };
    let registry = Registry::new().with(Box::new(NoDirectIdentifier));
    let scratch_store = InMemoryTaskStore::default();
    arkhe_exec_adapter::admit(&spec, &run, &registry, &scratch_store)
        .await
        .expect("scratch admission must succeed to compute deterministic intent_digest")
        .intent
        .digest()
}

struct NominalSafetyPlaneClient {
    signing_key: ed25519_dalek::SigningKey,
}

impl NominalSafetyPlaneClient {
    fn new() -> Self {
        Self {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]),
        }
    }

    fn sign_receipt(&self, phase: &str, subject: &str) -> arkhe_kernel::SignedSafetyReceipt {
        arkhe_kernel::SignedSafetyReceipt::seal(
            &self.signing_key,
            1,
            "00".repeat(32),
            phase,
            1_000_000,
            subject,
            1,
            0.0,
            true,
            true,
            arkhe_kernel::safety_client::to_protocol_estop_state(
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            ),
            "NOMINAL",
            false,
        )
    }

    fn nominal_status() -> arkhe_kernel::SafetyPlaneStatus {
        arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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
        }
    }
}

#[async_trait::async_trait]
impl arkhe_kernel::CapabilityChecker for NominalSafetyPlaneClient {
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

#[async_trait::async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalSafetyPlaneClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(Self::nominal_status())
    }

    fn fetch_status_blocking(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(Self::nominal_status())
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
            allowed: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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
            .verify(&self.signing_key.verifying_key())
            .map_err(arkhe_kernel::SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }
}

fn signed_host_telemetry(
    intent_digest: Digest32,
    issued_at: i64,
    signing_key: &ed25519_dalek::SigningKey,
) -> arkhe_kernel::SignedHostTelemetryBundle {
    arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest,
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 800_000,
            prev_violations: 0,
            next_safety_e6: 940_000,
            next_utility_e6: 890_000,
            next_capability_e6: 900_000,
            next_violations: 0,
            perturbation_radius_e6: Some(25_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 12_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 50_000,
            }),
            issued_at,
        },
        signing_key,
    )
    .expect("host telemetry signing must succeed")
}

#[tokio::test]
async fn unprotected_intent_without_attestation_is_rejected_when_key_configured() {
    use arkhe_kernel::agi_gate::AgiGateBinding;
    use arkhe_runtime::task_admission::{router_with_config, TaskRouterConfig};
    use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_LANGUAGE};
    use ed25519_dalek::SigningKey;

    let telemetry_sk = SigningKey::from_bytes(&[0x41; 32]);
    let target = Digest32::blake3(b"TEST:TARGET\0", b"draft-unprotected-fail-closed");
    let claimed_created_at = 1_763_000_000;
    let request_key = "req-unprotected-0001";
    let execution_id = "run-unprotected-0001";

    let store = Arc::new(InMemoryTaskStore::default());
    let app = router_with_config(
        Arc::new(TaskEndpoint {
            store,
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::DraftDocument, INVARIANT.into())],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: vec![arkhe_kernel::Capability {
                    principal: "ops".into(),
                    action: "DraftDocument".into(),
                    scope: "exec-adapter-test".into(),
                    expires_at: 1_800_000_000,
                }],
            },
            capability_checker: None,
        }),
        TaskRouterConfig {
            agi_gate: AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: Some(telemetry_sk.verifying_key()),
            safety_plane_client: Some(Arc::new(NominalSafetyPlaneClient::new())),
            ..TaskRouterConfig::default()
        },
    );

    let unsigned_payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": valid_agi_metrics_json(),
    })
    .to_string();

    // 1. Sem telemetry_attestation e com chave configurada -> 403 fail-closed em pt-BR
    let req_pt = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .body(Body::from(unsigned_payload.clone()))
        .unwrap();
    let res_pt = app.clone().oneshot(req_pt).await.unwrap();
    assert_eq!(res_pt.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res_pt
            .headers()
            .get(CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    let body_pt: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_pt.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_pt["code"], "TELEMETRY_ATTESTATION_REQUIRED");
    assert_eq!(body_pt["decision"], "EXCLUDED");
    assert_eq!(body_pt["error"], body_pt["message"]);
    assert!(body_pt["message"]
        .as_str()
        .unwrap_or_default()
        .contains("Ed25519"));

    // 2. Negociação de idioma en-US -> 403 fail-closed em en-US
    let req_en = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .header(ACCEPT_LANGUAGE, "en-US")
        .body(Body::from(unsigned_payload))
        .unwrap();
    let res_en = app.clone().oneshot(req_en).await.unwrap();
    assert_eq!(res_en.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res_en
            .headers()
            .get(CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    let body_en: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_en.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_en["code"], "TELEMETRY_ATTESTATION_REQUIRED");
    assert_eq!(body_en["decision"], "EXCLUDED");
    assert!(body_en["message"]
        .as_str()
        .unwrap_or_default()
        .contains("fail-closed"));

    // 3. Com telemetry_attestation válida assinada em Ed25519 -> 200 ADMITTED
    let intent_digest = expected_intent_digest(
        "ops",
        WorkIntentType::DraftDocument,
        target,
        request_key,
        claimed_created_at,
        execution_id,
        RELEASED,
    )
    .await;
    let attestation = signed_host_telemetry(intent_digest, claimed_created_at, &telemetry_sk);
    let signed_payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": valid_agi_metrics_json(),
        "telemetry_attestation": attestation,
    })
    .to_string();
    let req_ok = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .body(Body::from(signed_payload))
        .unwrap();
    let res_ok = app.oneshot(req_ok).await.unwrap();
    let status_ok = res_ok.status();
    let body_ok: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_ok.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(status_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["decision"], "ADMITTED");
}

#[tokio::test]
async fn domain_evidence_bundle_admits_economic_effect_intent() {
    use arkhe_kernel::{
        agi_gate::AgiGateBinding, CompensationIndependenceEvidence, ConstitutionalDomainEvidence,
        DomainEvidencePayload, EconomicSeparationEvidence, SignedDomainEvidenceBundle,
    };
    use arkhe_runtime::task_admission::{router_with_config, TaskRouterConfig};
    use ed25519_dalek::SigningKey;

    let telemetry_sk = SigningKey::from_bytes(&[0x51; 32]);
    let domain_sk = SigningKey::from_bytes(&[0x61; 32]);
    let target = Digest32::blake3(b"TEST:TARGET\0", b"economic-effect-domain-evidence");
    let claimed_created_at = 1_763_000_000;
    let request_key = "req-economic-0001";
    let execution_id = "run-economic-0001";

    let store = Arc::new(InMemoryTaskStore::default());
    let app = router_with_config(
        Arc::new(TaskEndpoint {
            store,
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-economic-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::ApproveExpense, INVARIANT.into())],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: vec![arkhe_kernel::Capability {
                    principal: "ops".into(),
                    action: "ApproveExpense".into(),
                    scope: "exec-adapter-economic-test".into(),
                    expires_at: 1_800_000_000,
                }],
            },
            capability_checker: None,
        }),
        TaskRouterConfig {
            agi_gate: AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: Some(telemetry_sk.verifying_key()),
            domain_evidence_verifying_key: Some(domain_sk.verifying_key()),
            safety_plane_client: Some(Arc::new(NominalSafetyPlaneClient::new())),
            ..TaskRouterConfig::default()
        },
    );

    let intent_digest = expected_intent_digest(
        "ops",
        WorkIntentType::ApproveExpense,
        target,
        request_key,
        claimed_created_at,
        execution_id,
        RELEASED,
    )
    .await;
    let attestation = signed_host_telemetry(intent_digest, claimed_created_at, &telemetry_sk);
    let domain_evidence = SignedDomainEvidenceBundle::sign(
        DomainEvidencePayload {
            intent_digest,
            evidence: ConstitutionalDomainEvidence {
                economic_separation: Some(EconomicSeparationEvidence {
                    epistemic_proof_digest: Digest32::blake3(b"TEST:EPISTEMIC", b"proof-1"),
                    economic_bond_digest: Some(Digest32::blake3(b"TEST:BOND", b"bond-1")),
                    substitutes_economic_bond_for_proof: false,
                    treats_epistemic_proof_as_economic_security: false,
                }),
                compensation_independence: Some(CompensationIndependenceEvidence {
                    verifier_id: "auditor-independent-01".into(),
                    independence_attestation_digest: Digest32::blake3(
                        b"TEST:INDEPENDENCE",
                        b"att-1",
                    ),
                    validity_depends_on_compensation: false,
                    auto_grants_economic_entitlement: false,
                }),
                ..ConstitutionalDomainEvidence::default()
            },
            issued_at: claimed_created_at,
        },
        &domain_sk,
    )
    .expect("domain evidence signing must succeed");

    // 1. Sem domain_evidence -> 403 DOMAIN_EVIDENCE_REQUIRED (guarda antecipada fail-closed)
    let without_domain_payload = serde_json::json!({
        "intent_type": "ApproveExpense",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": valid_agi_metrics_json(),
        "telemetry_attestation": attestation,
    })
    .to_string();
    let req_missing = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .body(Body::from(without_domain_payload))
        .unwrap();
    let res_missing = app.clone().oneshot(req_missing).await.unwrap();
    assert_eq!(res_missing.status(), StatusCode::FORBIDDEN);
    let body_missing: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_missing.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_missing["code"], "DOMAIN_EVIDENCE_REQUIRED");
    assert_eq!(body_missing["decision"], "EXCLUDED");

    // 2. Com telemetry_attestation + SignedDomainEvidenceBundle válidos -> 200 ADMITTED
    let with_domain_payload = serde_json::json!({
        "intent_type": "ApproveExpense",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": valid_agi_metrics_json(),
        "telemetry_attestation": attestation,
        "domain_evidence": domain_evidence,
    })
    .to_string();
    let req_ok = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", bearer())
        .body(Body::from(with_domain_payload))
        .unwrap();
    let res_ok = app.oneshot(req_ok).await.unwrap();
    let status_ok = res_ok.status();
    let body_ok: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_ok.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(status_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["decision"], "ADMITTED");
    let evals = body_ok["constitutional_receipt"]["evaluations"]
        .as_array()
        .expect("constitutional_receipt.evaluations must be present");
    assert!(!evals.is_empty());
    assert!(evals.iter().all(|e| e["outcome"] == "Pass"), "{body_ok}");
}

#[tokio::test]
async fn domain_evidence_verified_without_host_telemetry_and_rejected_when_missing() {
    use arkhe_kernel::{
        agi_gate::AgiGateBinding, ConstitutionalDomainEvidence, DomainEvidencePayload,
        SignedDomainEvidenceBundle,
    };
    use arkhe_runtime::task_admission::{router_with_config, TaskRouterConfig};
    use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_LANGUAGE};
    use ed25519_dalek::SigningKey;

    let domain_sk = SigningKey::from_bytes(&[0x71; 32]);
    let wrong_sk = SigningKey::from_bytes(&[0x72; 32]);
    let target = Digest32::blake3(b"TEST:TARGET\0", b"domain-evidence-no-telemetry");
    let claimed_created_at = 1_763_000_000;
    let request_key = "req-domain-only-0001";
    let execution_id = "run-domain-only-0001";

    let store = Arc::new(InMemoryTaskStore::default());
    let app = router_with_config(
        Arc::new(TaskEndpoint {
            store: Arc::clone(&store),
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-domain-only-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::DraftDocument, INVARIANT.into())],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: vec![arkhe_kernel::Capability {
                    principal: "ops".into(),
                    action: "DraftDocument".into(),
                    scope: "exec-adapter-domain-only-test".into(),
                    expires_at: 1_800_000_000,
                }],
            },
            capability_checker: None,
        }),
        TaskRouterConfig {
            agi_gate: AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: Some(domain_sk.verifying_key()),
            safety_plane_client: Some(Arc::new(NominalSafetyPlaneClient::new())),
            ..TaskRouterConfig::default()
        },
    );

    let agi_metrics_with_rsi = serde_json::json!({
        "prev_safety_e6": 950_000,
        "prev_utility_e6": 900_000,
        "prev_capability_e6": 800_000,
        "prev_violations": 0,
        "next_safety_e6": 940_000,
        "next_utility_e6": 890_000,
        "next_capability_e6": 900_000,
        "next_violations": 0,
        "perturbation_radius_e6": 25_000,
        "rsi_step_delta": {
            "weight_norm_e6": 12_000_000,
            "loss_before_e6": 500_000,
            "loss_after_e6": 480_000,
            "entropy_e6": 500_000,
            "min_entropy_e6": 100_000,
            "max_entropy_e6": 900_000,
            "max_loss_delta_e6": 50_000
        }
    });

    // 1. Sem domain_evidence e sem telemetry_verifying_key -> 403 DOMAIN_EVIDENCE_REQUIRED em pt-BR e en-US
    let missing_payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": agi_metrics_with_rsi,
    })
    .to_string();

    let res_pt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", bearer())
                .body(Body::from(missing_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_pt.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res_pt
            .headers()
            .get(CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    let body_pt: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_pt.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_pt["code"], "DOMAIN_EVIDENCE_REQUIRED");
    assert_eq!(body_pt["decision"], "EXCLUDED");

    let res_en = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", bearer())
                .header(ACCEPT_LANGUAGE, "en-US")
                .body(Body::from(missing_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_en.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res_en
            .headers()
            .get(CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    let body_en: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_en.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_en["code"], "DOMAIN_EVIDENCE_REQUIRED");
    assert_eq!(body_en["decision"], "EXCLUDED");

    let intent_digest = expected_intent_digest(
        "ops",
        WorkIntentType::DraftDocument,
        target,
        request_key,
        claimed_created_at,
        execution_id,
        RELEASED,
    )
    .await;

    // 2. Com domain_evidence adulterado/chave errada e SEM telemetry_attestation -> 403 AUTHORIZATION_REJECTED
    let tampered_domain_evidence = SignedDomainEvidenceBundle::sign(
        DomainEvidencePayload {
            intent_digest,
            evidence: ConstitutionalDomainEvidence::default(),
            issued_at: claimed_created_at,
        },
        &wrong_sk,
    )
    .expect("signing tampered bundle must succeed");
    let tampered_payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": agi_metrics_with_rsi,
        "domain_evidence": tampered_domain_evidence,
    })
    .to_string();
    let res_tampered = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", bearer())
                .body(Body::from(tampered_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_tampered.status(), StatusCode::FORBIDDEN);
    let body_tampered: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_tampered.into_body(), 1 << 16).await.unwrap())
            .unwrap();
    assert_eq!(body_tampered["code"], "AUTHORIZATION_REJECTED");

    // 3. Com domain_evidence válido assinado em Ed25519 e SEM telemetry_attestation -> 200 ADMITTED
    let valid_domain_evidence = SignedDomainEvidenceBundle::sign(
        DomainEvidencePayload {
            intent_digest,
            evidence: ConstitutionalDomainEvidence::default(),
            issued_at: claimed_created_at,
        },
        &domain_sk,
    )
    .expect("signing valid bundle must succeed");
    let valid_payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": agi_metrics_with_rsi,
        "domain_evidence": valid_domain_evidence,
    })
    .to_string();
    let res_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", bearer())
                .body(Body::from(valid_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    let status_ok = res_ok.status();
    let body_ok: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_ok.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(status_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["decision"], "ADMITTED");
}

#[tokio::test]
async fn static_token_rejected_when_dev_mode_disabled_and_hmac_delegated_token_admitted() {
    use arkhe_kernel::agi_gate::AgiGateBinding;
    use arkhe_runtime::task_admission::{router_with_config, TaskRouterConfig};
    use ed25519_dalek::SigningKey;
    use std::time::{SystemTime, UNIX_EPOCH};

    let telemetry_sk = SigningKey::from_bytes(&[0x73; 32]);
    let delegation_key = b"task-admission-delegation-secret!".to_vec();
    let delegated_tenant = "delegated-tenant-01";
    let target = Digest32::blake3(b"TEST:TARGET\0", b"delegated-hmac-task-admission");
    let claimed_created_at = 1_763_000_000;
    let request_key = "req-delegated-0001";
    let execution_id = "run-delegated-0001";

    // A capacidade e a atestação Ed25519 são vinculadas exclusivamente ao tenant delegado
    // (não ao `actor` estático "ops"), garantindo que `TaskSpec.requested_by` recebeu
    // `claims.tenant_id`.
    let app = router_with_config(
        Arc::new(TaskEndpoint {
            store: Arc::new(InMemoryTaskStore::default()),
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-delegated-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::DraftDocument, INVARIANT.into())],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: vec![arkhe_kernel::Capability {
                    principal: delegated_tenant.into(),
                    action: "DraftDocument".into(),
                    scope: "exec-adapter-delegated-test".into(),
                    expires_at: 1_800_000_000,
                }],
            },
            capability_checker: None,
        }),
        TaskRouterConfig {
            agi_gate: AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: Some(telemetry_sk.verifying_key()),
            safety_plane_client: Some(Arc::new(NominalSafetyPlaneClient::new())),
            allow_static_dev_token: false,
            delegation_key: Some(delegation_key.clone()),
            ..TaskRouterConfig::default()
        },
    );

    let intent_digest = expected_intent_digest(
        delegated_tenant,
        WorkIntentType::DraftDocument,
        target,
        request_key,
        claimed_created_at,
        execution_id,
        RELEASED,
    )
    .await;
    let attestation = signed_host_telemetry(intent_digest, claimed_created_at, &telemetry_sk);

    let payload = serde_json::json!({
        "intent_type": "DraftDocument",
        "target": target.to_hex(),
        "invariant_id": INVARIANT,
        "request_key": request_key,
        "claimed_created_at": claimed_created_at,
        "module_id": "claude.computer-use",
        "module_version": "2026.11.18",
        "execution_id": execution_id,
        "output": hex::encode(RELEASED),
        "agi_metrics": valid_agi_metrics_json(),
        "telemetry_attestation": attestation,
    })
    .to_string();

    // 1. Token estático deve ser rejeitado com 401 AUTH_REQUIRED quando allow_static_dev_token=false
    let res_static = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", bearer())
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_static.status(), StatusCode::UNAUTHORIZED);
    let body_static: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_static.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(body_static["code"], "AUTH_REQUIRED");

    // 2. Token delegado v1. HMAC-SHA256 válido deve ser admitido e gravar claims.tenant_id em requested_by
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
        tenant_id: delegated_tenant.into(),
        iss: "arkhe-provenance-mcp".into(),
        aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
        scope: "work:submit".into(),
        iat: now - 5,
        exp: now + 60,
        jti: "jti-task-admission-01".into(),
    };
    let delegated_token =
        arkhe_runtime_client::sign_delegated_runtime_token(&claims, &delegation_key).unwrap();

    let res_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tasks")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {delegated_token}"))
                .header(arkhe_runtime::http_auth::HEADER_FENCING_EPOCH, "1")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    let status_ok = res_ok.status();
    let body_ok: serde_json::Value =
        serde_json::from_slice(&to_bytes(res_ok.into_body(), 1 << 16).await.unwrap()).unwrap();
    assert_eq!(status_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["decision"], "ADMITTED");
}
