//! Live HTTP router and `/v1/work` handler backed by `SignedPolicyBundle`,
//! `PgWormGraph`, `ContainmentGate::authorize_admitted` / `authorize_routed_admitted`,
//! and optional PostgreSQL `PgDispatchJournal` execution.

use crate::{
    calibration::HostCalibrationAdapter,
    http_error::{resolve_locale, HttpApiError},
    http_routes,
    pg_broker::PgDispatchJournal,
    policy::RuntimePolicyResolver,
    run_report::{self, RunEndpoint},
    task_admission::{self, TaskEndpoint},
    Runtime, WorkCommitError,
};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{HumanReviewEvidence, ReviewDecision},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    classify, AuthorizationDecision, Classification,
};
use arkhe_l10n::Locale;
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
    time::{SystemTime, UNIX_EPOCH},
};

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
    pub worker_record: WorkerExecutionRecord,
    #[serde(default)]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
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
        let authorization_ref = match s
            .runtime
            .authorize_protected_work(
                s.store.as_ref(),
                &work.intent,
                &work.worker_record,
                &s.policy,
                work.review_decision.as_ref(),
                work.human_review.as_ref(),
                now,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { .. } => {
                return Err(HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "AUTHORIZATION_REJECTED",
                    "http.error.AUTHORIZATION_REJECTED",
                ));
            }
        };

        let mut causal_parents = vec![work.worker_record.digest()];
        if let Some(human) = &work.human_review {
            let h = human.attestation.digest();
            if !causal_parents.contains(&h) {
                causal_parents.push(h);
            }
        }
        let receipt = s
            .store
            .commit_protected_work(
                &work.intent,
                EvidenceEnvelope {
                    record_hash: authorization_ref,
                    kind: "work-authorization".into(),
                    subject: work.intent.digest(),
                    payload_digest: work.worker_record.digest(),
                    policy_digest: Some(s.policy.policy_digest),
                    causal_parents,
                },
            )
            .await
            .map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "EVIDENCE_COMMIT_FAILED",
                    "http.error.EVIDENCE_COMMIT_FAILED",
                )
            })?;

        let mut response = json!({
            "record_hash": receipt.to_hex(),
            "intent_digest": work.intent.digest().to_hex(),
            "worker_digest": work.worker_record.digest().to_hex(),
        });

        if let Some(dispatch) = &s.dispatch {
            dispatch
                .journal
                .check_global_kill_switch()
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::FORBIDDEN,
                        locale,
                        "DISPATCH_KILL_SWITCH_ENGAGED",
                        "http.error.DISPATCH_KILL_SWITCH_ENGAGED",
                    )
                })?;

            let mut binding_bytes = work.intent.parameters_digest.0.to_vec();
            binding_bytes.extend_from_slice(&authorization_ref.0);
            binding_bytes.extend_from_slice(&s.policy.policy_digest.0);
            let binding = Digest32::blake3(b"AKG:RUNTIME:DISPATCH:v1\0", &binding_bytes);
            let op_id = work.intent.operation_id();

            let reservation = dispatch
                .journal
                .reserve(&work.intent.requested_by, op_id, binding)
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::CONFLICT,
                        locale,
                        "DISPATCH_RESERVATION_REJECTED",
                        "http.error.DISPATCH_RESERVATION_REJECTED",
                    )
                })?;

            let exec_receipt = match reservation {
                Reservation::Replay(existing) => existing,
                Reservation::Uncertain => {
                    return Err(HttpApiError::new(
                        StatusCode::CONFLICT,
                        locale,
                        "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                        "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                    ));
                }
                Reservation::Acquired => {
                    let out = dispatch.executor.execute(&work.intent).await.map_err(|_| {
                        HttpApiError::new(
                            StatusCode::BAD_GATEWAY,
                            locale,
                            "DISPATCH_EXTERNAL_UNCERTAIN",
                            "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                        )
                    })?;
                    dispatch
                        .journal
                        .complete(&work.intent.requested_by, op_id, binding, &out)
                        .await
                        .map_err(|_| {
                            HttpApiError::new(
                                StatusCode::SERVICE_UNAVAILABLE,
                                locale,
                                "DISPATCH_RECEIPT_COMMIT_FAILED",
                                "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                            )
                        })?;
                    out
                }
            };
            let exec_receipt_digest =
                Digest32::blake3(b"AKG:RUNTIME:RECEIPT:v1\0", &exec_receipt).to_hex();
            if let Some(obj) = response.as_object_mut() {
                obj.insert(
                    "execution_receipt_digest".into(),
                    Value::String(exec_receipt_digest),
                );
                obj.insert(
                    "execution_receipt_hex".into(),
                    Value::String(hex::encode(&exec_receipt)),
                );
            }
        }

        return Ok(Json(response));
    }

    let receipt = s
        .runtime
        .commit_proposed_work(&*s.store, &work.intent, &work.worker_record, &s.policy)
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
        "worker_digest": work.worker_record.digest().to_hex()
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
    if !matches!(kind.as_str(), "WorkIntent" | "WorkerExecutionRecord") {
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
pub struct IngestPredictionRequest {
    pub cohort_id: String,
    pub prediction_id: String,
    pub predicted_bps: u16,
    pub predicted_at: i64,
}

async fn ingest_prediction(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Json(req): Json<IngestPredictionRequest>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    let adapter = HostCalibrationAdapter::new(s.store.clone());
    let receipt = adapter
        .ingest_prediction(
            &req.cohort_id,
            &req.prediction_id,
            req.predicted_bps,
            req.predicted_at,
        )
        .await
        .map_err(|reason| {
            HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            )
            .with_field("detail", Value::String(reason))
        })?;
    Ok(Json(json!({
        "record_hash": receipt.record_hash.to_hex(),
        "cohort_digest": receipt.cohort.to_hex(),
        "payload_digest": receipt.payload_digest.to_hex(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestOutcomeRequest {
    pub prediction_ref: String,
    pub observed: bool,
    pub resolved_at: i64,
}

async fn ingest_outcome(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Json(req): Json<IngestOutcomeRequest>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    let pred_ref = digest(&req.prediction_ref, locale)?;
    let adapter = HostCalibrationAdapter::new(s.store.clone());
    let receipt = adapter
        .ingest_outcome(pred_ref, req.observed, req.resolved_at)
        .await
        .map_err(|reason| {
            HttpApiError::new(
                StatusCode::BAD_REQUEST,
                locale,
                "EVIDENCE_COMMIT_FAILED",
                "http.error.EVIDENCE_COMMIT_FAILED",
            )
            .with_field("detail", Value::String(reason))
        })?;
    Ok(Json(json!({
        "record_hash": receipt.record_hash.to_hex(),
        "prediction_ref": receipt.prediction_ref.to_hex(),
        "payload_digest": receipt.payload_digest.to_hex(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationAssessRequest {
    pub cohort_id: String,
    pub input_digest: String,
    pub output_digest: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    pub predicted_bps: u16,
    pub minimum_samples: u32,
    #[serde(default)]
    pub intent: Option<WorkIntent>,
}

async fn assess_calibration(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Json(req): Json<CalibrationAssessRequest>,
) -> Result<Json<Value>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    if let Some(ref intent) = req.intent {
        if intent.requested_by != s.actor {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "ACTOR_MISMATCH",
                "http.error.ACTOR_MISMATCH",
            ));
        }
    }
    let input_digest = digest(&req.input_digest, locale)?;
    let output_digest = digest(&req.output_digest, locale)?;
    let mut evidence_refs = Vec::with_capacity(req.evidence_refs.len());
    for raw in &req.evidence_refs {
        evidence_refs.push(digest(raw, locale)?);
    }

    let adapter = HostCalibrationAdapter::new(s.store.clone());
    let (assessment, report, worker_record) = adapter
        .assess_cohort(
            &req.cohort_id,
            input_digest,
            output_digest,
            evidence_refs,
            req.predicted_bps,
            req.minimum_samples,
        )
        .await
        .map_err(|reason| {
            HttpApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field("detail", Value::String(reason))
        })?;

    let intent = req.intent.unwrap_or_else(|| WorkIntent {
        requested_by: s.actor.clone(),
        intent_type: WorkIntentType::Simulate,
        target: input_digest,
        parameters_digest: output_digest,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(worker_record.digest()),
        claimed_created_at: 0,
    });

    let decision = if classify(&intent.intent_type) == Classification::Protected {
        let now = current_unix_secs(locale)?;
        s.runtime
            .authorize_protected_work(
                s.store.as_ref(),
                &intent,
                &worker_record,
                &s.policy,
                None,
                None,
                now,
            )
            .await
    } else {
        s.runtime
            .authorize_proposed_work(&intent, &worker_record, &s.policy)
    };

    let authorization_ref = match decision {
        AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
        AuthorizationDecision::Reject { reason } => {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field("detail", Value::String(reason)));
        }
    };

    Ok(Json(json!({
        "assessment": assessment,
        "report": report,
        "report_digest": report.object_digest().to_hex(),
        "worker_record": worker_record,
        "authorization_ref": authorization_ref.to_hex(),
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
    let calibration = http_routes::calibration_routes(
        post(ingest_prediction),
        post(ingest_outcome),
        post(assess_calibration),
    )
    .with_state(state.clone());
    http_routes::versioned_routes(
        get(health),
        post(commit),
        get(read),
        get(object),
        get(retention),
    )
    .with_state(state)
    .merge(calibration)
    .merge(runs)
    .merge(tasks)
    .layer(DefaultBodyLimit::max(262144))
}
