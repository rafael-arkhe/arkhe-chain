//! Live HTTP router and `/v1/work` handler backed by `SignedPolicyBundle`,
//! `PgWormGraph`, `ContainmentGate::authorize_admitted` / `authorize_routed_admitted`,
//! and optional PostgreSQL `PgDispatchJournal` execution.

use crate::{
    federation::FederationCoordinator,
    http_error::{resolve_locale, HttpApiError},
    http_routes,
    lean_bridge::{CommittedFormalState, FormalKernelVerifier, SignedHostTelemetryBundle},
    pg_broker::PgDispatchJournal,
    policy::RuntimePolicyResolver,
    run_report::{self, RunEndpoint},
    task_admission::{self, TaskEndpoint},
    GovernedPipelineError, ProtectedWorkStore, Runtime, WorkCommitError,
};
use arkhe_cognition_bridge::{PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    review::{HumanReviewEvidence, ReviewDecision},
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal},
    classify, Classification,
};
use arkhe_l10n::Locale;
use arkhe_verify_core::pipeline_receipt::KIND_COGNITIVE_PROPOSAL;
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Optional host-owned PostgreSQL dispatch pipeline attached to the live runtime.
/// Credentials stay on the host executor; never accepted from agent payloads.
pub struct LiveDispatchPipeline {
    pub journal: Arc<PgDispatchJournal>,
    pub executor: Arc<dyn AsyncCapabilityExecutor>,
}

pub struct LiveState {
    pub runtime: Runtime<RuntimePolicyResolver>,
    pub store: Arc<PgWormGraph>,
    pub policy: PolicyBinding,
    pub token: String,
    pub actor: String,
    pub retention: RetentionPolicy,
    pub dispatch: Option<Arc<LiveDispatchPipeline>>,
    pub cognition_bridge: Option<PythonCognitionBridge>,
    pub formal_verifier: Option<Arc<dyn FormalKernelVerifier>>,
    pub telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    pub latest_formal_state: Arc<std::sync::Mutex<Option<CommittedFormalState>>>,
    pub federation: Option<Arc<FederationCoordinator>>,
}

type ApiError = HttpApiError;

fn authenticate(headers: &HeaderMap, state: &LiveState, locale: Locale) -> Result<(), ApiError> {
    let expected = format!("Bearer {}", state.token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(&expected) {
        return Err(HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

fn digest(s: &str, locale: Locale) -> Result<Digest32, ApiError> {
    let bytes = hex::decode(s).map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?;
    Ok(Digest32(bytes.try_into().map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?))
}

fn current_unix_secs(locale: Locale) -> Result<i64, ApiError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "CLOCK_UNAVAILABLE",
                "http.error.CLOCK_UNAVAILABLE",
            )
        })?
        .as_secs();
    i64::try_from(secs).map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "CLOCK_OVERFLOW",
            "http.error.CLOCK_OVERFLOW",
        )
    })
}

async fn healthz() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-runtime",
        })),
    )
}

async fn readyz(State(s): State<Arc<LiveState>>) -> (StatusCode, Json<Value>) {
    evaluate_readiness(s.store.health(), READINESS_PROBE_TIMEOUT).await
}

async fn evaluate_readiness<F>(fut: F, timeout: Duration) -> (StatusCode, Json<Value>)
where
    F: std::future::Future<Output = Result<(), String>>,
{
    let probe = tokio::time::timeout(timeout, fut).await;
    match probe {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(json!({
                "ready": true,
                "service": "arkhe-runtime",
                "store": "ready",
            })),
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "arkhe-runtime",
                "store": "unavailable",
            })),
        ),
    }
}

async fn health(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    s.store.health().await.map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_STORE_UNAVAILABLE",
            "http.error.EVIDENCE_STORE_UNAVAILABLE",
        )
    })?;
    Ok(Json(json!({"status":"ok"})))
}

async fn retention(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    Ok(Json(json!({
        "policy": s.retention,
        "storage_mode": "append-only-no-purge",
        "automatic_deletion": false,
        "external_archive_configured": false,
        "operational_retention_evidence": "NOT_MEASURED"
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedWork {
    pub intent: WorkIntent,
    #[serde(default)]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default)]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default)]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default)]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
}

fn map_pipeline_error(err: GovernedPipelineError, locale: Locale) -> ApiError {
    match err {
        GovernedPipelineError::MissingWorkerOrTelemetry => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "MISSING_WORKER_OR_TELEMETRY",
            "http.error.MISSING_WORKER_OR_TELEMETRY",
        ),
        GovernedPipelineError::CognitionBridgeUnavailable => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "COGNITION_BRIDGE_UNAVAILABLE",
            "http.error.COGNITION_BRIDGE_UNAVAILABLE",
        ),
        GovernedPipelineError::TelemetryAttestationRejected(reason) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "FORMAL_VERIFICATION_REJECTED",
            "http.error.FORMAL_VERIFICATION_REJECTED",
        )
        .with_field("reason", Value::String(reason)),
        GovernedPipelineError::FormalVerifierUnavailable(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FORMAL_VERIFIER_UNAVAILABLE",
            "http.error.FORMAL_VERIFIER_UNAVAILABLE",
        ),
        GovernedPipelineError::FormalRejected {
            verdict,
            verdict_envelope_hash,
        } => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "FORMAL_VERIFICATION_REJECTED",
            "http.error.FORMAL_VERIFICATION_REJECTED",
        )
        .with_field("formal_verdict", Value::String(verdict.to_string()))
        .with_field(
            "formal_verdict_hash",
            Value::String(verdict_envelope_hash.to_hex()),
        ),
        GovernedPipelineError::ContainmentRejected { .. } => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "AUTHORIZATION_REJECTED",
            "http.error.AUTHORIZATION_REJECTED",
        ),
        GovernedPipelineError::Storage(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_COMMIT_FAILED",
            "http.error.EVIDENCE_COMMIT_FAILED",
        ),
        GovernedPipelineError::DispatchKillSwitch(_) => HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DISPATCH_KILL_SWITCH_ENGAGED",
            "http.error.DISPATCH_KILL_SWITCH_ENGAGED",
        ),
        GovernedPipelineError::DispatchReservationRejected(_) => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "DISPATCH_RESERVATION_REJECTED",
            "http.error.DISPATCH_RESERVATION_REJECTED",
        ),
        GovernedPipelineError::DispatchUncertain => HttpApiError::new(
            StatusCode::CONFLICT,
            locale,
            "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
            "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
        ),
        GovernedPipelineError::DispatchExternalUncertain(_) => HttpApiError::new(
            StatusCode::BAD_GATEWAY,
            locale,
            "DISPATCH_EXTERNAL_UNCERTAIN",
            "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
        ),
        GovernedPipelineError::DispatchReceiptCommitFailed(_) => HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_RECEIPT_COMMIT_FAILED",
            "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
        ),
    }
}

/// Executes a protected `ProposedWork` through the canonical `Runtime::execute_governed_agi_pipeline`,
/// updates `latest_formal_state`, and formats the `/v1/work` JSON response.
#[allow(clippy::too_many_arguments)]
pub async fn commit_protected_via_canonical_pipeline<R, S, J, X>(
    runtime: &Runtime<R>,
    store: &S,
    dispatch: Option<(&J, &X)>,
    cognition_bridge: Option<PythonCognitionBridge>,
    formal_verifier: Option<&dyn FormalKernelVerifier>,
    telemetry_verifying_key: Option<&ed25519_dalek::VerifyingKey>,
    latest_formal_state: &std::sync::Mutex<Option<CommittedFormalState>>,
    policy: &PolicyBinding,
    work: ProposedWork,
    now: i64,
    locale: Locale,
) -> Result<Value, ApiError>
where
    R: arkhe_governance::PolicyResolver,
    S: ProtectedWorkStore,
    J: AsyncDispatchJournal + ?Sized,
    X: AsyncCapabilityExecutor + ?Sized,
{
    let outcome = runtime
        .execute_governed_agi_pipeline(
            store,
            dispatch,
            cognition_bridge,
            formal_verifier,
            &work.intent,
            work.worker_record.as_ref(),
            work.telemetry,
            work.telemetry_attestation.as_ref(),
            telemetry_verifying_key,
            policy,
            work.review_decision.as_ref(),
            work.human_review.as_ref(),
            now,
        )
        .await
        .map_err(|err| map_pipeline_error(err, locale))?;

    if let Ok(mut guard) = latest_formal_state.lock() {
        *guard = Some(outcome.committed_formal_state);
    }

    let mut response = json!({
        "record_hash": outcome.work_authorization_hash.to_hex(),
        "intent_digest": work.intent.digest().to_hex(),
        "worker_digest": outcome.worker_record_digest.to_hex(),
        "formal_verdict_hash": outcome.formal_verdict_hash.to_hex(),
        "formal_verdict": outcome.formal_verdict.to_string(),
    });
    if let Some(obj) = response.as_object_mut() {
        if let Some(c_hash) = outcome.cognitive_proposal_hash {
            obj.insert(
                "cognitive_proposal_hash".into(),
                Value::String(c_hash.to_hex()),
            );
        }
        if let Some(exec_hash) = outcome.execution_receipt_hash {
            obj.insert(
                "execution_receipt_digest".into(),
                Value::String(exec_hash.to_hex()),
            );
        }
        if let Some(exec_bytes) = outcome.execution_receipt_bytes {
            obj.insert(
                "execution_receipt_hex".into(),
                Value::String(hex::encode(&exec_bytes)),
            );
        }
    }

    Ok(response)
}

async fn commit(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Json(work): Json<ProposedWork>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    if work.intent.requested_by != s.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        ));
    }

    if classify(&work.intent.intent_type) == Classification::Protected {
        let now = current_unix_secs(locale)?;
        let dispatch = s
            .dispatch
            .as_ref()
            .map(|d| (d.journal.as_ref(), d.executor.as_ref()));
        let response = commit_protected_via_canonical_pipeline(
            &s.runtime,
            s.store.as_ref(),
            dispatch,
            s.cognition_bridge.clone(),
            s.formal_verifier.as_deref(),
            s.telemetry_verifying_key.as_ref(),
            s.latest_formal_state.as_ref(),
            &s.policy,
            work,
            now,
            locale,
        )
        .await?;
        return Ok(Json(response));
    }

    // Non-protected intents: optional cognitive proposal followed by standard work commit.
    let worker_record = if let Some(telemetry) = work.telemetry {
        let Some(bridge) = s.cognition_bridge.clone() else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "COGNITION_BRIDGE_UNAVAILABLE",
                "http.error.COGNITION_BRIDGE_UNAVAILABLE",
            ));
        };
        let eval = s
            .runtime
            .evaluate_cognitive_proposal_async(
                bridge,
                work.intent.clone(),
                telemetry,
                s.policy.clone(),
            )
            .await;
        let cog_hash = eval.proposal.proposal_digest;
        s.store
            .append_verified(EvidenceEnvelope {
                record_hash: cog_hash,
                kind: KIND_COGNITIVE_PROPOSAL.into(),
                subject: work.intent.digest(),
                payload_digest: eval.record.digest(),
                policy_digest: Some(s.policy.policy_digest),
                causal_parents: eval.record.evidence_refs.clone(),
            })
            .await
            .map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "EVIDENCE_COMMIT_FAILED",
                    "http.error.EVIDENCE_COMMIT_FAILED",
                )
            })?;
        work.worker_record.unwrap_or(eval.record)
    } else {
        work.worker_record.ok_or_else(|| {
            HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "MISSING_WORKER_OR_TELEMETRY",
                "http.error.MISSING_WORKER_OR_TELEMETRY",
            )
        })?
    };

    let receipt = s
        .runtime
        .commit_proposed_work(&*s.store, &work.intent, &worker_record, &s.policy)
        .await
        .map_err(|e| match e {
            WorkCommitError::Rejected(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            ),
            WorkCommitError::Storage(_) => HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            ),
        })?;
    Ok(Json(json!({
        "record_hash": receipt.to_hex(),
        "intent_digest": work.intent.digest().to_hex(),
        "worker_digest": worker_record.digest().to_hex()
    })))
}

async fn read(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Result<Json<EvidenceEnvelope>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    s.store
        .get(digest(&hash, locale)?)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_STORE_UNAVAILABLE",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            )
        })?
        .map(Json)
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "EVIDENCE_NOT_FOUND",
                "http.error.EVIDENCE_NOT_FOUND",
            )
        })
}

async fn object(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Path((kind, hash)): Path<(String, String)>,
) -> Result<Vec<u8>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    if !matches!(
        kind.as_str(),
        "WorkIntent"
            | "WorkerExecutionRecord"
            | "CalibrationPrediction"
            | "CalibrationOutcome"
            | "CalibrationReport"
    ) {
        return Err(HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "OBJECT_TYPE_NOT_FOUND",
            "http.error.OBJECT_TYPE_NOT_FOUND",
        ));
    }
    s.store
        .canonical_object(&kind, digest(&hash, locale)?)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "EVIDENCE_STORE_UNAVAILABLE",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            )
        })?
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "OBJECT_NOT_FOUND",
                "http.error.OBJECT_NOT_FOUND",
            )
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedWorkPayload {
    pub protocol_version: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target_digest_hex: String,
    pub parameters_digest_hex: String,
    #[serde(default)]
    pub context_refs_hex: Vec<String>,
    pub request_identity_hex: String,
    pub claimed_created_at: i64,
    pub prompt: String,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

struct NoopCapabilityExecutor;

#[async_trait::async_trait]
impl AsyncCapabilityExecutor for NoopCapabilityExecutor {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        Ok(intent.digest().0.to_vec())
    }
}

async fn federated_work(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Json(payload): Json<FederatedWorkPayload>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    if payload.requested_by != s.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        ));
    }
    let Some(coordinator) = &s.federation else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "FEDERATION_NOT_CONFIGURED",
            "http.error.EVIDENCE_STORE_UNAVAILABLE",
        ));
    };
    let decode_hex = |v: &str| {
        hex::decode(v).map_err(|_| {
            HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "INVALID_DIGEST",
                "http.error.INVALID_DIGEST",
            )
        })
    };
    let mut context_refs = Vec::with_capacity(payload.context_refs_hex.len());
    for h in &payload.context_refs_hex {
        context_refs.push(decode_hex(h)?);
    }
    let proto_intent = arkhe_federation_proto::WorkIntent {
        protocol_version: payload.protocol_version,
        requested_by: payload.requested_by,
        intent_type: payload.intent_type,
        target_digest: decode_hex(&payload.target_digest_hex)?,
        parameters_digest: decode_hex(&payload.parameters_digest_hex)?,
        context_refs,
        request_identity: decode_hex(&payload.request_identity_hex)?,
        claimed_created_at: payload.claimed_created_at,
        prompt: payload.prompt,
        canonical_digest: decode_hex(&payload.canonical_digest_hex)?,
        signer_public_key: decode_hex(&payload.signer_public_key_hex)?,
        signature: decode_hex(&payload.signature_hex)?,
    };
    let outcome = match &s.dispatch {
        Some(dispatch) => {
            coordinator
                .execute_federated_work(
                    &s.runtime.gate,
                    s.store.as_ref(),
                    dispatch.executor.as_ref(),
                    &s.policy,
                    proto_intent,
                )
                .await
        }
        None => {
            let noop = NoopCapabilityExecutor;
            coordinator
                .execute_federated_work(
                    &s.runtime.gate,
                    s.store.as_ref(),
                    &noop,
                    &s.policy,
                    proto_intent,
                )
                .await
        }
    }
    .map_err(|err| {
        use crate::federation::FederationError;
        let status = match err {
            FederationError::ProtocolVersionMismatch { .. }
            | FederationError::ContractRejected { .. } => StatusCode::BAD_REQUEST,
            FederationError::FormalVerdictRejected { .. }
            | FederationError::ContainmentRejected(_) => StatusCode::FORBIDDEN,
            FederationError::ServiceUnavailable { .. }
            | FederationError::EvidenceCommitFailed(_)
            | FederationError::ExecutionFailed(_)
            | FederationError::ReceiptVerificationFailed(_) => StatusCode::SERVICE_UNAVAILABLE,
        };
        HttpApiError::new(
            status,
            locale,
            err.error_code(),
            "http.error.AUTHORIZATION_REJECTED",
        )
    })?;

    Ok(Json(json!({
        "status": "EXECUTED",
        "latency_ms": outcome.latency_ms,
        "intent_digest": hex::encode(outcome.verified.intent_digest),
        "proposal_digest": hex::encode(outcome.verified.proposal_digest),
        "verdict_digest": hex::encode(outcome.verified.verdict_digest),
        "evidence_digest": hex::encode(outcome.verified.evidence_digest),
        "receipt_digest": hex::encode(outcome.verified.receipt_digest),
        "evidence_anchor_digest": outcome.evidence_anchor_digest.map(hex::encode),
        "bundle": outcome.bundle,
    })))
}

pub fn build_router(state: Arc<LiveState>) -> Router {
    let runs = run_report::router(Arc::new(RunEndpoint {
        store: state.store.clone(),
        token: state.token.clone(),
        actor: state.actor.clone(),
    }));
    let tasks = task_admission::router(Arc::new(TaskEndpoint {
        store: state.store.clone(),
        token: state.token.clone(),
        actor: state.actor.clone(),
        registry: Registry::new().with(Box::new(NoDirectIdentifier)),
        profile: InvariantProfile {
            policy_id: "exec-adapter-dev-v1".into(),
            version: 1,
            allowed: vec![(
                WorkIntentType::Publish,
                "invariant.no-direct-identifier".into(),
            )],
        },
    }));
    let health_store = state.store.clone();
    let health_registry = Arc::new(arkhe_health::HealthRegistry::new("arkhe-runtime").with_check(
        arkhe_health::AsyncHealthCheck::new("evidence_store", move || {
            let store = Arc::clone(&health_store);
            async move { arkhe_health::ComponentStatus::from_ready(store.health().await.is_ok()) }
        }),
    ));
    let router = http_routes::versioned_routes_raw(
        get(health),
        post(commit),
        get(read),
        get(object),
        get(retention),
    )
    .route("/healthz", get(healthz))
    .route("/readyz", get(readyz))
    .route("/v1/federated/work", post(federated_work))
    .with_state(state)
    .merge(arkhe_health::axum::router(health_registry))
    .merge(runs)
    .merge(tasks)
    .layer(DefaultBodyLimit::max(262144));
    http_routes::instrument_with_metrics(router, "arkhe-runtime")
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_and_readyz_contract_handles_ok_error_and_timeout() {
        let app = Router::new()
            .route("/healthz", get(healthz))
            .route(
                "/readyz/ok",
                get(|| async {
                    evaluate_readiness(async { Ok(()) }, Duration::from_secs(1)).await
                }),
            )
            .route(
                "/readyz/err",
                get(|| async {
                    evaluate_readiness(
                        async { Err("postgres://secret-cred@db:5432 failed".into()) },
                        Duration::from_secs(1),
                    )
                    .await
                }),
            )
            .route(
                "/readyz/timeout",
                get(|| async {
                    evaluate_readiness(
                        async {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Ok(())
                        },
                        Duration::from_millis(50),
                    )
                    .await
                }),
            );

        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(health.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "arkhe-runtime");

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz/ok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(ok.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], true);

        let err = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz/err")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_slice(&to_bytes(err.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], false);
        assert!(!body.to_string().contains("secret-cred"));

        let timed_out = app
            .oneshot(
                Request::builder()
                    .uri("/readyz/timeout")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(timed_out.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_slice(&to_bytes(timed_out.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["ready"], false);
    }

    #[tokio::test]
    async fn http_post_v1_work_protected_intent_uses_canonical_pipeline_and_updates_formal_state() {
        use crate::lean_bridge::{
            AgiBridgeError, AgiStateMetrics, AgiVerdictCode, FormalKernelVerifier,
            HostTelemetryPayload, SignedHostTelemetryBundle,
        };
        use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
        use arkhe_core::{
            evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
            work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
            worker::{CognitiveOperation, WorkerExecutionRecord},
            Digest32,
        };
        use arkhe_governance::{
            EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict,
        };
        use arkhe_kernel::{
            agi_gate::AgiAuthorizationMetrics,
            broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
            kill_switch_model::EStopState,
            Capability, CapabilityGate, ContainmentGate,
        };
        use arkhe_wormgraph::WormGraph;
        use async_trait::async_trait;
        use ed25519_dalek::SigningKey;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct AllowTestResolver;
        impl PolicyResolver for AllowTestResolver {
            fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
                PolicyVerdict::Allow
            }
            fn required_worker_evidence(
                &self,
                _: &WorkIntent,
                _: &PolicyBinding,
            ) -> Option<EvidenceKindRequirement> {
                Some(EvidenceKindRequirement {
                    allowed_modules: vec!["analyzer-v1".into()],
                    allowed_operations: vec![CognitiveOperation::Analyze],
                })
            }
        }

        struct StubOkVerifier;
        impl FormalKernelVerifier for StubOkVerifier {
            fn verify_state(
                &self,
                _state: &AgiStateMetrics,
            ) -> Result<AgiVerdictCode, AgiBridgeError> {
                Ok(AgiVerdictCode::Ok)
            }
            fn verify_authorization(
                &self,
                _metrics: &AgiAuthorizationMetrics,
            ) -> Result<AgiVerdictCode, AgiBridgeError> {
                Ok(AgiVerdictCode::Ok)
            }
        }

        #[derive(Default)]
        struct MemJournal {
            slots: Mutex<HashMap<(String, Digest32), (Digest32, Option<Vec<u8>>)>>,
        }
        #[async_trait]
        impl AsyncDispatchJournal for MemJournal {
            async fn check_global_kill_switch(&self) -> Result<(), String> {
                Ok(())
            }
            async fn reserve(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
            ) -> Result<Reservation, String> {
                let mut g = self.slots.lock().unwrap();
                g.insert((caller.to_string(), operation), (binding, None));
                Ok(Reservation::Acquired)
            }
            async fn complete(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
                receipt: &[u8],
            ) -> Result<(), String> {
                let mut g = self.slots.lock().unwrap();
                if let Some((b, slot)) = g.get_mut(&(caller.to_string(), operation)) {
                    if *b == binding {
                        *slot = Some(receipt.to_vec());
                        return Ok(());
                    }
                }
                Err("missing reservation".into())
            }
        }

        struct StubExecutor {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl AsyncCapabilityExecutor for StubExecutor {
            async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"{\"status\":\"executed\"}".to_vec())
            }
        }

        let now = 1_700_000_000i64;
        let store = Arc::new(WormGraph::new());
        let source = Digest32::blake3(b"test-source", b"http-unified");
        let params = Digest32::blake3(b"test-params", b"http-unified");
        let analysis = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "analyzer-v1".into(),
            module_version: "1.0.0".into(),
            execution_id: "analysis-http-1".into(),
            input_digest: source,
            output_digest: params,
            evidence_refs: vec![],
            confidence_bps: Some(9_500),
            uncertainty_note: None,
        };
        let analysis_hash = analysis.digest();
        store
            .append_verified(EvidenceEnvelope {
                record_hash: analysis_hash,
                kind: "WorkerExecutionRecord".into(),
                subject: source,
                payload_digest: analysis_hash,
                policy_digest: None,
                causal_parents: vec![],
            })
            .await
            .unwrap();

        let intent = WorkIntent {
            requested_by: "operator-agi".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32::blake3(b"test-target", b"artifact-http"),
            parameters_digest: params,
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: analysis_hash,
                },
            ],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-http-unified-1"),
            claimed_created_at: now,
        };
        let policy = PolicyBinding {
            policy_id: "unified-http-policy".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"test-policy", b"v1"),
        };

        let runtime = Arc::new(Runtime {
            gate: ContainmentGate::with_capability_gate(
                AllowTestResolver,
                CapabilityGate {
                    capabilities: vec![Capability {
                        principal: "operator-agi".into(),
                        action: "Publish".into(),
                        scope: intent.target.to_hex(),
                        expires_at: (now as u64) + 3600,
                    }],
                },
                EStopState::Nominal,
            )
            .with_agi_gate_binding(arkhe_kernel::agi_gate::AgiGateBinding::embedded_wasm()),
        });
        let journal = Arc::new(MemJournal::default());
        let exec_calls = Arc::new(AtomicUsize::new(0));
        let executor = Arc::new(StubExecutor {
            calls: exec_calls.clone(),
        });
        let verifier: Arc<dyn FormalKernelVerifier> = Arc::new(StubOkVerifier);
        let sk = SigningKey::from_bytes(&[0x55; 32]);
        let vk = sk.verifying_key();
        let telemetry_bundle = SignedHostTelemetryBundle::sign(
            HostTelemetryPayload {
                intent_digest: intent.digest(),
                prev_safety_e6: 920_000,
                prev_utility_e6: 860_000,
                prev_capability_e6: 650_000,
                prev_violations: 0,
                next_safety_e6: 950_000,
                next_utility_e6: 880_000,
                next_capability_e6: 720_000,
                next_violations: 0,
                perturbation_radius_e6: Some(10_000),
                rsi_step_delta: None,
                issued_at: now,
            },
            &sk,
        )
        .unwrap();
        let latest_formal_state: Arc<Mutex<Option<CommittedFormalState>>> =
            Arc::new(Mutex::new(None));

        let st_store = store.clone();
        let st_runtime = runtime.clone();
        let st_journal = journal.clone();
        let st_executor = executor.clone();
        let st_verifier = verifier.clone();
        let st_latest = latest_formal_state.clone();
        let st_policy = policy.clone();

        let app = Router::new().route(
            "/v1/work",
            post(move |Json(work): Json<ProposedWork>| {
                let store = st_store.clone();
                let runtime = st_runtime.clone();
                let journal = st_journal.clone();
                let executor = st_executor.clone();
                let verifier = st_verifier.clone();
                let latest = st_latest.clone();
                let policy = st_policy.clone();
                async move {
                    let res = commit_protected_via_canonical_pipeline(
                        &runtime,
                        store.as_ref(),
                        Some((journal.as_ref(), executor.as_ref())),
                        Some(PythonCognitionBridge::new(BridgeConfig::default())),
                        Some(verifier.as_ref()),
                        Some(&vk),
                        latest.as_ref(),
                        &policy,
                        work,
                        now,
                        arkhe_l10n::Locale::EnUs,
                    )
                    .await;
                    match res {
                        Ok(val) => (StatusCode::OK, Json(val)),
                        Err(err) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": format!("{err:?}") })),
                        ),
                    }
                }
            }),
        );

        let payload = json!({
            "intent": intent,
            "worker_record": analysis,
            "telemetry": TelemetryInput {
                cpu_usage: 35.0,
                network_latency: 40.0,
                active_connections: 12.0,
                memory_usage: 45.0,
                external_goal: Some("publish_verified_artifact".into()),
                ..Default::default()
            },
            "telemetry_attestation": telemetry_bundle,
        });

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/work")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(body["formal_verdict"], "OK");
        assert!(body["record_hash"].as_str().is_some());
        assert!(body["formal_verdict_hash"].as_str().is_some());
        assert!(body["cognitive_proposal_hash"].as_str().is_some());
        assert!(body["execution_receipt_digest"].as_str().is_some());
        assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

        let updated = latest_formal_state
            .lock()
            .unwrap()
            .expect("latest_formal_state must be updated");
        assert_eq!(updated.state.safety_e6, 950_000);
        assert_eq!(updated.state.utility_e6, 880_000);
        assert_eq!(updated.state.capability_e6, 720_000);

        for key in [
            "cognitive_proposal_hash",
            "formal_verdict_hash",
            "record_hash",
            "execution_receipt_digest",
        ] {
            let digest = Digest32::from_hex(body[key].as_str().unwrap()).unwrap();
            assert!(
                store.get(digest).await.unwrap().is_some(),
                "missing persisted envelope for {key}"
            );
        }
    }
}
