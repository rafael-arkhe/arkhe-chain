//! Live HTTP router and `/v1/work` handler backed by `SignedPolicyBundle`,
//! `PgWormGraph`, `ContainmentGate::authorize_admitted` / `authorize_routed_admitted`,
//! and optional PostgreSQL `PgDispatchJournal` execution.

use crate::{
    federation::FederationCoordinator,
    http_error::{resolve_locale, HttpApiError},
    http_routes,
    lean_bridge::{
        AgiStateMetrics, CommittedFormalState, FormalKernelVerifier, FormalVerdictRecord,
        SignedHostTelemetryBundle,
    },
    pg_broker::{PgDispatchJournal, PgDispatchSlot},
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
    broker::{
        AsyncCapabilityExecutor, AsyncDispatchJournal, ReconciliationOutcome, Reservation,
        UpstreamStatus,
    },
    classify, AuthorizationDecision, Classification,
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
pub const DEFAULT_MAX_RECONCILIATION_PROBES: usize = 3;

/// Optional host-owned PostgreSQL dispatch pipeline attached to the live runtime.
/// Credentials stay on the host executor; never accepted from agent payloads.
pub struct LiveDispatchPipeline {
    pub journal: Arc<PgDispatchJournal>,
    pub executor: Arc<dyn AsyncCapabilityExecutor>,
}

impl LiveDispatchPipeline {
    /// Bounded crash reconciler for an `UNCERTAIN` dispatch slot.
    /// Never re-executes `executor.execute(...)` without an authenticated upstream
    /// status confirmation.
    pub async fn reconcile_uncertain(
        &self,
        caller: &str,
        operation_id: Digest32,
        binding: Digest32,
        expected_fence: u64,
        max_probes: usize,
    ) -> Result<ReconciliationOutcome, String> {
        reconcile_uncertain_dispatch(
            self.journal.as_ref(),
            self.executor.as_ref(),
            caller,
            operation_id,
            binding,
            expected_fence,
            max_probes,
        )
        .await
    }
}

/// Bounded upstream status reconciler for an `UNCERTAIN` dispatch slot.
///
/// Never calls `executor.execute(...)`. Transitions `UNCERTAIN -> COMPLETED`
/// only when `probe_status` confirms completion with a receipt; otherwise
/// escalates the slot to `RECONCILIATION_REQUIRED` after at most `max_probes`
/// attempts.
pub async fn reconcile_uncertain_dispatch<J: AsyncDispatchJournal + ?Sized>(
    journal: &J,
    executor: &dyn AsyncCapabilityExecutor,
    caller: &str,
    operation_id: Digest32,
    binding: Digest32,
    expected_fence: u64,
    max_probes: usize,
) -> Result<ReconciliationOutcome, String> {
    let attempts = max_probes.max(1);
    let mut last_reason = "upstream status indeterminate".to_string();
    for _ in 0..attempts {
        match executor.probe_status(caller, operation_id, binding).await {
            None => {
                let reason = "executor lacks idempotent status probe".to_string();
                journal
                    .escalate_manual_reconciliation(
                        caller,
                        operation_id,
                        binding,
                        expected_fence,
                        &reason,
                    )
                    .await?;
                return Ok(ReconciliationOutcome::EscalatedToManual { reason });
            }
            Some(Ok(UpstreamStatus::Completed(receipt))) => {
                journal
                    .complete_reconciled(caller, operation_id, binding, expected_fence, &receipt)
                    .await?;
                return Ok(ReconciliationOutcome::Completed(receipt));
            }
            Some(Ok(UpstreamStatus::Indeterminate(reason))) => {
                if !reason.trim().is_empty() {
                    last_reason = reason;
                }
            }
            Some(Err(err)) => {
                if !err.trim().is_empty() {
                    last_reason = format!("upstream probe error: {err}");
                }
            }
        }
    }
    journal
        .escalate_manual_reconciliation(caller, operation_id, binding, expected_fence, &last_reason)
        .await?;
    Ok(ReconciliationOutcome::EscalatedToManual {
        reason: last_reason,
    })
}

async fn execute_or_reconcile_dispatch<J, F, Fut>(
    journal: &J,
    slot_lookup: F,
    executor: &dyn AsyncCapabilityExecutor,
    intent: &WorkIntent,
    op_id: Digest32,
    binding: Digest32,
    locale: Locale,
    max_probes: usize,
) -> Result<Vec<u8>, ApiError>
where
    J: AsyncDispatchJournal + ?Sized,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<PgDispatchSlot>, String>>,
{
    journal.check_global_kill_switch().await.map_err(|_| {
        HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "DISPATCH_KILL_SWITCH_ENGAGED",
            "http.error.DISPATCH_KILL_SWITCH_ENGAGED",
        )
    })?;

    let reservation = journal
        .reserve(&intent.requested_by, op_id, binding)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::CONFLICT,
                locale,
                "DISPATCH_RESERVATION_REJECTED",
                "http.error.DISPATCH_RESERVATION_REJECTED",
            )
        })?;

    match reservation {
        Reservation::Replay(existing) => Ok(existing),
        Reservation::Uncertain => {
            let slot = slot_lookup().await.map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "DISPATCH_RECEIPT_COMMIT_FAILED",
                    "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                )
            })?;
            match slot {
                Some(PgDispatchSlot {
                    status,
                    receipt: Some(receipt),
                    ..
                }) if status == "COMPLETED" => Ok(receipt),
                Some(PgDispatchSlot {
                    status,
                    reconciliation_reason,
                    ..
                }) if status == "RECONCILIATION_REQUIRED" => Err(HttpApiError::new(
                    StatusCode::CONFLICT,
                    locale,
                    "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                    "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                )
                .with_field(
                    "reconciliation_status",
                    Value::String("RECONCILIATION_REQUIRED".into()),
                )
                .with_field(
                    "reconciliation_reason",
                    Value::String(
                        reconciliation_reason
                            .unwrap_or_else(|| "manual reconciliation required".into()),
                    ),
                )),
                Some(PgDispatchSlot { status, fence, .. }) if status == "UNCERTAIN" => {
                    match reconcile_uncertain_dispatch(
                        journal,
                        executor,
                        &intent.requested_by,
                        op_id,
                        binding,
                        fence,
                        max_probes,
                    )
                    .await
                    {
                        Ok(ReconciliationOutcome::Completed(receipt)) => Ok(receipt),
                        Ok(ReconciliationOutcome::EscalatedToManual { reason }) => {
                            Err(HttpApiError::new(
                                StatusCode::CONFLICT,
                                locale,
                                "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            )
                            .with_field(
                                "reconciliation_status",
                                Value::String("RECONCILIATION_REQUIRED".into()),
                            )
                            .with_field("reconciliation_reason", Value::String(reason)))
                        }
                        Err(_) => Err(HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "DISPATCH_RECEIPT_COMMIT_FAILED",
                            "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                        )),
                    }
                }
                _ => Err(HttpApiError::new(
                    StatusCode::CONFLICT,
                    locale,
                    "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                    "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                )),
            }
        }
        Reservation::Acquired => {
            let out = executor.execute(intent).await.map_err(|_| {
                HttpApiError::new(
                    StatusCode::BAD_GATEWAY,
                    locale,
                    "DISPATCH_EXTERNAL_UNCERTAIN",
                    "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                )
            })?;
            journal
                .complete(&intent.requested_by, op_id, binding, &out)
                .await
                .map_err(|_| {
                    HttpApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "DISPATCH_RECEIPT_COMMIT_FAILED",
                        "http.error.DISPATCH_RECEIPT_COMMIT_FAILED",
                    )
                })?;
            Ok(out)
        }
    }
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

#[cfg(test)]
async fn healthz() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-runtime",
        })),
    )
}

#[cfg(test)]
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

    if classify(&work.intent.intent_type) == Classification::Protected {
        let now = current_unix_secs(locale)?;

        // Layer 2: Mandatory host-signed telemetry attestation + Lean 4 FFI verification.
        let Some(attestation) = work.telemetry_attestation.as_ref() else {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "FORMAL_VERIFICATION_REJECTED",
                "http.error.FORMAL_VERIFICATION_REJECTED",
            )
            .with_field(
                "reason",
                Value::String("missing host-signed telemetry and prior-state attestation".into()),
            ));
        };
        let Some(verifying_key) = s.telemetry_verifying_key.as_ref() else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FORMAL_VERIFIER_UNAVAILABLE",
                "http.error.FORMAL_VERIFIER_UNAVAILABLE",
            ));
        };
        let verified_metrics = attestation
            .verify_and_extract(verifying_key, work.intent.digest())
            .map_err(|err| {
                HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "FORMAL_VERIFICATION_REJECTED",
                    "http.error.FORMAL_VERIFICATION_REJECTED",
                )
                .with_field("reason", Value::String(err.to_string()))
            })?;
        let Some(verifier) = &s.formal_verifier else {
            return Err(HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "FORMAL_VERIFIER_UNAVAILABLE",
                "http.error.FORMAL_VERIFIER_UNAVAILABLE",
            ));
        };
        let verdict = verifier
            .verify_authorization(&verified_metrics)
            .map_err(|_| {
                HttpApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "FORMAL_VERIFIER_UNAVAILABLE",
                    "http.error.FORMAL_VERIFIER_UNAVAILABLE",
                )
            })?;
        let state: AgiStateMetrics = verified_metrics.transition.next.into();
        let proposal_ref = cognitive_proposal_hash.unwrap_or_else(|| worker_record.digest());
        let formal_record = FormalVerdictRecord {
            intent_digest: work.intent.digest(),
            proposal_digest: proposal_ref,
            state,
            verdict,
        };
        let f_hash = formal_record.digest();
        let mut f_parents = Vec::new();
        if let Some(c_hash) = cognitive_proposal_hash {
            f_parents.push(c_hash);
        }
        s.store
            .append_verified(EvidenceEnvelope {
                record_hash: f_hash,
                kind: KIND_FORMAL_VERDICT.into(),
                subject: work.intent.digest(),
                payload_digest: f_hash,
                policy_digest: Some(s.policy.policy_digest),
                causal_parents: f_parents,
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
        if !verdict.is_ok() {
            return Err(HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "FORMAL_VERIFICATION_REJECTED",
                "http.error.FORMAL_VERIFICATION_REJECTED",
            )
            .with_field("formal_verdict", Value::String(verdict.to_string()))
            .with_field("formal_verdict_hash", Value::String(f_hash.to_hex())));
        }
        let formal_verdict_hash = Some(f_hash);
        let formal_verdict_str = Some(verdict.to_string());

        // Layer 3: Containment (`Gate::decide` + `ContainmentGate`).
        let authorization_ref = match s
            .runtime
            .authorize_protected_work(
                s.store.as_ref(),
                &work.intent,
                &worker_record,
                &s.policy,
                work.review_decision.as_ref(),
                work.human_review.as_ref(),
                now,
                &verified_metrics,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                let denial_hash = Digest32::blake3(
                    b"AKG:RUNTIME:CONTAINMENT_DENIAL:v1\0",
                    format!("{}:{}", work.intent.digest().to_hex(), reason).as_bytes(),
                );
                let mut denial_parents = Vec::new();
                if let Some(f_hash) = formal_verdict_hash {
                    denial_parents.push(f_hash);
                }
                let _ = s
                    .store
                    .append_verified(EvidenceEnvelope {
                        record_hash: denial_hash,
                        kind: "containment-denial".into(),
                        subject: work.intent.digest(),
                        payload_digest: worker_record.digest(),
                        policy_digest: Some(s.policy.policy_digest),
                        causal_parents: denial_parents,
                    })
                    .await;
                return Err(HttpApiError::new(
                    StatusCode::FORBIDDEN,
                    locale,
                    "AUTHORIZATION_REJECTED",
                    "http.error.AUTHORIZATION_REJECTED",
                ));
            }
        };

        // Layer 4: Provenance commit in PgWormGraph.
        let mut causal_parents = vec![worker_record.digest()];
        if let Some(f_hash) = formal_verdict_hash {
            if !causal_parents.contains(&f_hash) {
                causal_parents.push(f_hash);
            }
        }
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
                    kind: KIND_WORK_AUTHORIZATION.into(),
                    subject: work.intent.digest(),
                    payload_digest: worker_record.digest(),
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

        if let Ok(mut guard) = s.latest_formal_state.lock() {
            *guard = Some(CommittedFormalState {
                state,
                violations: verified_metrics.transition.next_violations,
            });
        }

        let mut response = json!({
            "record_hash": receipt.to_hex(),
            "intent_digest": work.intent.digest().to_hex(),
            "worker_digest": worker_record.digest().to_hex(),
        });
        if let Some(obj) = response.as_object_mut() {
            if let Some(c_hash) = cognitive_proposal_hash {
                obj.insert(
                    "cognitive_proposal_hash".into(),
                    Value::String(c_hash.to_hex()),
                );
            }
            if let Some(f_hash) = formal_verdict_hash {
                obj.insert("formal_verdict_hash".into(), Value::String(f_hash.to_hex()));
            }
            if let Some(v) = formal_verdict_str {
                obj.insert("formal_verdict".into(), Value::String(v));
            }
        }

        // Layer 5: Host-side execution via LiveDispatchPipeline.
        if let Some(dispatch) = &s.dispatch {
            let mut binding_bytes = work.intent.parameters_digest.0.to_vec();
            binding_bytes.extend_from_slice(&authorization_ref.0);
            binding_bytes.extend_from_slice(&s.policy.policy_digest.0);
            let binding = Digest32::blake3(b"AKG:RUNTIME:DISPATCH:v1\0", &binding_bytes);
            let op_id = work.intent.operation_id();

            let exec_receipt = execute_or_reconcile_dispatch(
                dispatch.journal.as_ref(),
                || {
                    dispatch
                        .journal
                        .get_dispatch_slot_async(&work.intent.requested_by, op_id)
                },
                dispatch.executor.as_ref(),
                &work.intent,
                op_id,
                binding,
                locale,
                DEFAULT_MAX_RECONCILIATION_PROBES,
            )
            .await?;
            let exec_receipt_hash =
                Digest32::blake3(EXECUTION_RECEIPT_ENVELOPE_DOMAIN, &exec_receipt);
            s.store
                .append_verified(EvidenceEnvelope {
                    record_hash: exec_receipt_hash,
                    kind: KIND_EXECUTION_RECEIPT.into(),
                    subject: work.intent.digest(),
                    payload_digest: exec_receipt_hash,
                    policy_digest: Some(s.policy.policy_digest),
                    causal_parents: vec![authorization_ref],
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
            let exec_receipt_digest = exec_receipt_hash.to_hex();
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
    let health_registry =
        Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-runtime").with_check(
                arkhe_health::AsyncHealthCheck::new("evidence_store", move || {
                    let store = Arc::clone(&health_store);
                    async move {
                        arkhe_health::ComponentStatus::from_ready(store.health().await.is_ok())
                    }
                }),
            ),
        );
    let router = http_routes::versioned_routes_raw(
        get(health),
        post(commit),
        get(read),
        get(object),
        get(retention),
    )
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
    async fn uncertain_dispatch_reconciles_to_completed_or_escalates_cleanly() {
        use arkhe_core::work::RequestIdentity;
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct MockUncertainJournal {
            slot: Mutex<PgDispatchSlot>,
        }

        #[async_trait::async_trait]
        impl AsyncDispatchJournal for MockUncertainJournal {
            async fn reserve(
                &self,
                _caller: &str,
                _operation: Digest32,
                _binding: Digest32,
            ) -> Result<Reservation, String> {
                let slot = self.slot.lock().unwrap();
                match (slot.status.as_str(), slot.receipt.clone()) {
                    ("COMPLETED", Some(r)) => Ok(Reservation::Replay(r)),
                    ("UNCERTAIN", None) => Ok(Reservation::Uncertain),
                    ("RECONCILIATION_REQUIRED", None) => {
                        Err("dispatch requires manual reconciliation".into())
                    }
                    _ => Err("invalid state".into()),
                }
            }

            async fn complete(
                &self,
                _caller: &str,
                _operation: Digest32,
                _binding: Digest32,
                _receipt: &[u8],
            ) -> Result<(), String> {
                Err("owner mismatch after crash".into())
            }

            async fn complete_reconciled(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
                expected_fence: u64,
                receipt: &[u8],
            ) -> Result<(), String> {
                let mut slot = self.slot.lock().unwrap();
                if slot.caller != caller
                    || slot.operation_id != operation
                    || slot.binding_digest != binding
                    || slot.fence != expected_fence
                    || slot.status != "UNCERTAIN"
                {
                    return Err("fence mismatch".into());
                }
                slot.fence += 1;
                slot.status = "COMPLETED".into();
                slot.receipt = Some(receipt.to_vec());
                slot.reconciliation_reason = None;
                Ok(())
            }

            async fn escalate_manual_reconciliation(
                &self,
                caller: &str,
                operation: Digest32,
                binding: Digest32,
                expected_fence: u64,
                reason: &str,
            ) -> Result<(), String> {
                let mut slot = self.slot.lock().unwrap();
                if slot.caller != caller
                    || slot.operation_id != operation
                    || slot.binding_digest != binding
                    || slot.fence != expected_fence
                    || slot.status != "UNCERTAIN"
                {
                    return Err("fence mismatch".into());
                }
                slot.fence += 1;
                slot.status = "RECONCILIATION_REQUIRED".into();
                slot.reconciliation_reason = Some(reason.to_owned());
                Ok(())
            }
        }

        struct ProbeExecutor {
            exec_calls: AtomicUsize,
            probe_calls: AtomicUsize,
            probe_result: Option<Result<UpstreamStatus, String>>,
        }

        #[async_trait::async_trait]
        impl AsyncCapabilityExecutor for ProbeExecutor {
            async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
                self.exec_calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"should-never-reexecute".to_vec())
            }

            async fn probe_status(
                &self,
                _caller: &str,
                _operation_id: Digest32,
                _binding: Digest32,
            ) -> Option<Result<UpstreamStatus, String>> {
                self.probe_calls.fetch_add(1, Ordering::SeqCst);
                self.probe_result.clone()
            }
        }

        let intent = WorkIntent {
            requested_by: "agent-crash-test".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32([0x11; 32]),
            parameters_digest: Digest32([0x22; 32]),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"crash-reconcile-op"),
            claimed_created_at: 100,
        };
        let op_id = intent.operation_id();
        let binding = Digest32([0x33; 32]);

        // Case 1: Upstream confirms completion -> reconciled receipt returned, fence advances to 2, execute() never called.
        let journal_ok = MockUncertainJournal {
            slot: Mutex::new(PgDispatchSlot {
                caller: intent.requested_by.clone(),
                operation_id: op_id,
                binding_digest: binding,
                fence: 1,
                status: "UNCERTAIN".into(),
                receipt: None,
                reconciliation_reason: None,
            }),
        };
        let exec_ok = ProbeExecutor {
            exec_calls: AtomicUsize::new(0),
            probe_calls: AtomicUsize::new(0),
            probe_result: Some(Ok(UpstreamStatus::Completed(
                b"reconciled-receipt-1".to_vec(),
            ))),
        };
        let receipt = execute_or_reconcile_dispatch(
            &journal_ok,
            || async { Ok(Some(journal_ok.slot.lock().unwrap().clone())) },
            &exec_ok,
            &intent,
            op_id,
            binding,
            Locale::EnUs,
            DEFAULT_MAX_RECONCILIATION_PROBES,
        )
        .await
        .expect("reconciler must complete confirmed uncertain slot");
        assert_eq!(receipt, b"reconciled-receipt-1");
        assert_eq!(exec_ok.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(exec_ok.probe_calls.load(Ordering::SeqCst), 1);
        {
            let slot = journal_ok.slot.lock().unwrap();
            assert_eq!(slot.status, "COMPLETED");
            assert_eq!(slot.fence, 2);
        }

        // Case 2: Upstream remains indeterminate -> bounded probes run, escalates to RECONCILIATION_REQUIRED with fence=2, execute() never called.
        let journal_esc = MockUncertainJournal {
            slot: Mutex::new(PgDispatchSlot {
                caller: intent.requested_by.clone(),
                operation_id: op_id,
                binding_digest: binding,
                fence: 1,
                status: "UNCERTAIN".into(),
                receipt: None,
                reconciliation_reason: None,
            }),
        };
        let exec_esc = ProbeExecutor {
            exec_calls: AtomicUsize::new(0),
            probe_calls: AtomicUsize::new(0),
            probe_result: Some(Ok(UpstreamStatus::Indeterminate(
                "upstream 504 timeout".into(),
            ))),
        };
        let err = execute_or_reconcile_dispatch(
            &journal_esc,
            || async { Ok(Some(journal_esc.slot.lock().unwrap().clone())) },
            &exec_esc,
            &intent,
            op_id,
            binding,
            Locale::EnUs,
            DEFAULT_MAX_RECONCILIATION_PROBES,
        )
        .await
        .expect_err("indeterminate uncertain slot must escalate cleanly");
        assert_eq!(exec_esc.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            exec_esc.probe_calls.load(Ordering::SeqCst),
            DEFAULT_MAX_RECONCILIATION_PROBES
        );
        {
            let slot = journal_esc.slot.lock().unwrap();
            assert_eq!(slot.status, "RECONCILIATION_REQUIRED");
            assert_eq!(slot.fence, 2);
            assert_eq!(
                slot.reconciliation_reason.as_deref(),
                Some("upstream 504 timeout")
            );
        }
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED");
        assert_eq!(body["reconciliation_status"], "RECONCILIATION_REQUIRED");
        assert_eq!(body["reconciliation_reason"], "upstream 504 timeout");
    }
}
