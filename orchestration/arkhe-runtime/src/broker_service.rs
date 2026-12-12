//! Dedicated host-side CapabilityBroker HTTP service.
//!
//! Holds provider credentials exclusively inside the trusted host broker process
//! (outside agent sandboxes) and coordinates atomic payment reservations and
//! global kill-switch state through PostgreSQL (`PgDispatchJournal`).
use crate::pg_broker::{PgDispatchJournal, PgGlobalKillSwitchState};
use arkhe_core::{
    evidence::EvidenceReader, work::WorkIntent, worker::WorkerExecutionRecord, Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{
    broker::{CapabilityBroker, CapabilityExecutor},
    ContainmentGate,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Host-isolated payment provider configuration. Agent processes never receive
/// `provider_endpoint` or `provider_api_key` and cannot override them via intent
/// parameters.
#[derive(Clone)]
pub struct HostPaymentConfig {
    pub provider_name: String,
    pub provider_endpoint: Option<String>,
    provider_api_key: String,
}

impl HostPaymentConfig {
    pub fn new(
        provider_name: impl Into<String>,
        provider_endpoint: Option<String>,
        provider_api_key: impl Into<String>,
    ) -> Result<Self, String> {
        let provider_name = provider_name.into();
        let provider_api_key = provider_api_key.into();
        if provider_name.trim().is_empty() {
            return Err("provider_name is required".into());
        }
        if provider_api_key.len() < 16 {
            return Err("provider_api_key must be at least 16 bytes".into());
        }
        if let Some(ep) = &provider_endpoint {
            if !(ep.starts_with("https://") || ep.starts_with("http://127.0.0.1")) {
                return Err(
                    "provider_endpoint must use https:// or loopback http://127.0.0.1".into(),
                );
            }
        }
        Ok(Self {
            provider_name,
            provider_endpoint,
            provider_api_key,
        })
    }

    pub fn from_env() -> Result<Self, String> {
        let provider_name =
            std::env::var("ARKHE_BROKER_PROVIDER_NAME").unwrap_or_else(|_| "ap2-settlement".into());
        let provider_endpoint = std::env::var("ARKHE_BROKER_PROVIDER_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let provider_api_key = std::env::var("ARKHE_BROKER_PROVIDER_API_KEY")
            .map_err(|_| "ARKHE_BROKER_PROVIDER_API_KEY is required".to_owned())?;
        Self::new(provider_name, provider_endpoint, provider_api_key)
    }

    fn credential_fingerprint(&self) -> String {
        Digest32::blake3(
            b"AKG:BROKER:PROVIDER-CRED:v1\0",
            self.provider_api_key.as_bytes(),
        )
        .to_hex()
    }
}

/// Host-side `CapabilityExecutor` for AP2 payments.
/// Never leaks raw provider credentials in receipts or errors.
pub struct HostPaymentExecutor {
    config: HostPaymentConfig,
    client: reqwest::Client,
    handle: tokio::runtime::Handle,
}

impl HostPaymentExecutor {
    pub fn new(config: HostPaymentConfig) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            client,
            handle: tokio::runtime::Handle::current(),
        })
    }

    fn dispatch(&self, intent: &WorkIntent, action_kind: Option<&str>) -> Result<Vec<u8>, String> {
        let payload = json!({
            "provider": self.config.provider_name,
            "operation_id": intent.operation_id().to_hex(),
            "requested_by": intent.requested_by,
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
            "action_kind": action_kind,
        });
        if let Some(endpoint) = &self.config.provider_endpoint {
            let client = self.client.clone();
            let api_key = self.config.provider_api_key.clone();
            let url = endpoint.clone();
            let body = payload.clone();
            let response_bytes = tokio::task::block_in_place(|| {
                self.handle.block_on(async move {
                    let resp = client
                        .post(&url)
                        .bearer_auth(&api_key)
                        .json(&body)
                        .send()
                        .await
                        .map_err(|e| format!("provider dispatch failed: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!("provider rejected dispatch: {}", resp.status()));
                    }
                    resp.bytes()
                        .await
                        .map(|b| b.to_vec())
                        .map_err(|e| format!("provider response read failed: {e}"))
                })
            })?;
            return Ok(response_bytes);
        }
        // Deterministic local host-isolated receipt (never exposes raw API key).
        let receipt = json!({
            "status": "dispatched",
            "provider": self.config.provider_name,
            "credential_fingerprint": self.config.credential_fingerprint(),
            "operation_id": intent.operation_id().to_hex(),
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
            "action_kind": action_kind,
        });
        serde_json::to_vec(&receipt).map_err(|e| e.to_string())
    }
}

impl CapabilityExecutor for HostPaymentExecutor {
    fn execute(&mut self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        self.dispatch(intent, None)
    }

    fn execute_authenticated(
        &mut self,
        intent: &WorkIntent,
        action: &arkhe_verify_core::policy::Action,
    ) -> Result<Vec<u8>, String> {
        self.dispatch(intent, Some(&action.module_id))
    }
}

pub struct BrokerServiceState<R, E, X>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    pub broker: Mutex<CapabilityBroker<R, PgDispatchJournal, X>>,
    pub journal_admin: Arc<PgDispatchJournal>,
    pub evidence: Arc<E>,
    pub policy: PolicyBinding,
    pub api_token: String,
    pub admin_token: String,
}

type ApiError = (StatusCode, String);

fn check_bearer(headers: &HeaderMap, expected_token: &str) -> Result<(), ApiError> {
    let expected = format!("Bearer {expected_token}");
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return Err((StatusCode::UNAUTHORIZED, "autenticação obrigatória".into()));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutePaymentRequest {
    pub intent: WorkIntent,
    pub worker_record: WorkerExecutionRecord,
}

#[derive(Serialize, Deserialize)]
pub struct ExecutePaymentResponse {
    pub operation_id: String,
    pub receipt_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchToggleRequest {
    pub operator: String,
    pub reason: String,
    pub now_ns: i64,
}

async fn broker_health<R, E, X>(
    State(state): State<Arc<BrokerServiceState<R, E, X>>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    check_bearer(&headers, &state.api_token)?;
    let ks = state
        .journal_admin
        .global_kill_switch_state()
        .await
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("falha ao consultar estado do kill switch global: {e}"),
            )
        })?;
    Ok(Json(json!({
        "status": "ok",
        "tenant": state.journal_admin.tenant(),
        "kill_switch_engaged": ks.engaged,
        "kill_switch_epoch": ks.epoch,
    })))
}

async fn execute_payment_handler<R, E, X>(
    State(state): State<Arc<BrokerServiceState<R, E, X>>>,
    headers: HeaderMap,
    Json(req): Json<ExecutePaymentRequest>,
) -> Result<Json<ExecutePaymentResponse>, ApiError>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    check_bearer(&headers, &state.api_token)?;
    let mut broker = state.broker.lock().await;
    let receipt = broker
        .execute_payment(
            &req.intent,
            &req.worker_record,
            &state.policy,
            state.evidence.as_ref(),
        )
        .await
        .map_err(|e| {
            let status = if e.contains("kill_switch") {
                StatusCode::SERVICE_UNAVAILABLE
            } else if e.contains("already consumed")
                || e.contains("manual reconciliation")
                || e.contains("conflict")
            {
                StatusCode::CONFLICT
            } else {
                StatusCode::FORBIDDEN
            };
            (status, format!("falha ao executar pagamento no broker: {e}"))
        })?;
    Ok(Json(ExecutePaymentResponse {
        operation_id: req.intent.operation_id().to_hex(),
        receipt_hex: hex::encode(receipt),
    }))
}

async fn kill_switch_get<R, E, X>(
    State(state): State<Arc<BrokerServiceState<R, E, X>>>,
    headers: HeaderMap,
) -> Result<Json<PgGlobalKillSwitchState>, ApiError>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    check_bearer(&headers, &state.admin_token)?;
    let ks = state
        .journal_admin
        .global_kill_switch_state()
        .await
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("falha ao consultar estado do kill switch global: {e}"),
            )
        })?;
    Ok(Json(ks))
}

async fn kill_switch_engage<R, E, X>(
    State(state): State<Arc<BrokerServiceState<R, E, X>>>,
    headers: HeaderMap,
    Json(req): Json<KillSwitchToggleRequest>,
) -> Result<Json<PgGlobalKillSwitchState>, ApiError>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    check_bearer(&headers, &state.admin_token)?;
    let ks = state
        .journal_admin
        .engage_global_kill_switch(&req.operator, &req.reason, req.now_ns)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("falha ao acionar kill switch global: {e}"),
            )
        })?;
    Ok(Json(ks))
}

async fn kill_switch_disengage<R, E, X>(
    State(state): State<Arc<BrokerServiceState<R, E, X>>>,
    headers: HeaderMap,
    Json(req): Json<KillSwitchToggleRequest>,
) -> Result<Json<PgGlobalKillSwitchState>, ApiError>
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    check_bearer(&headers, &state.admin_token)?;
    let ks = state
        .journal_admin
        .disengage_global_kill_switch(&req.operator, &req.reason, req.now_ns)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("falha ao desativar kill switch global: {e}"),
            )
        })?;
    Ok(Json(ks))
}

pub fn router<R, E, X>(state: Arc<BrokerServiceState<R, E, X>>) -> Router
where
    R: PolicyResolver + Send + Sync + 'static,
    E: EvidenceReader + Send + Sync + 'static,
    X: CapabilityExecutor + Send + 'static,
{
    Router::new()
        .route("/v1/broker/health", get(broker_health::<R, E, X>))
        .route(
            "/v1/broker/payment/execute",
            post(execute_payment_handler::<R, E, X>),
        )
        .route("/v1/broker/kill-switch", get(kill_switch_get::<R, E, X>))
        .route(
            "/v1/broker/kill-switch/engage",
            post(kill_switch_engage::<R, E, X>),
        )
        .route(
            "/v1/broker/kill-switch/disengage",
            post(kill_switch_disengage::<R, E, X>),
        )
        .with_state(state)
        .layer(DefaultBodyLimit::max(262_144))
}

pub fn build_broker<R: PolicyResolver, X: CapabilityExecutor>(
    resolver: R,
    journal: PgDispatchJournal,
    executor: X,
) -> CapabilityBroker<R, PgDispatchJournal, X> {
    CapabilityBroker::new(ContainmentGate::new(resolver), journal, executor)
}
