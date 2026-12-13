//! Live HTTP router and `/v1/work` handler backed by `SignedPolicyBundle`,
//! `PgWormGraph`, `ContainmentGate::authorize_admitted` / `authorize_routed_admitted`,
//! and optional PostgreSQL `PgDispatchJournal` execution.

use crate::{
    control_plane::{BrokerDispatchEnqueue, DispatchStatusView, FencedDispatchJob},
    federation::FederationCoordinator,
    http_error::{resolve_locale, HttpApiError},
    http_routes,
    lean_bridge::{
        AgiStateMetrics, CommittedFormalState, FormalKernelVerifier, FormalVerdictRecord,
        SignedHostTelemetryBundle,
    },
    pg_broker::PgDispatchJournal,
    policy::RuntimePolicyResolver,
    run_report::{self, RunEndpoint},
    task_admission::{self, TaskEndpoint},
    Runtime, WorkCommitError,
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
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    classify, AuthorizationDecision, Classification,
};
use arkhe_l10n::Locale;
use arkhe_verify_core::pipeline_receipt::{
    EXECUTION_RECEIPT_ENVELOPE_DOMAIN, KIND_COGNITIVE_PROPOSAL, KIND_EXECUTION_RECEIPT,
    KIND_FORMAL_VERDICT, KIND_WORK_AUTHORIZATION,
};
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

#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Dispatch execution mode for [`LiveDispatchPipeline`].
///
/// - [`LiveDispatchMode::AsyncDaemon`] (production default): enqueues fenced
///   admissions into `broker_admissions` and `broker_daemon_dispatches` using
///   the least-privilege `arkhe_broker_enqueue` role; `arkhe-runtime` holds
///   zero external provider credentials or receipt signing keys.
/// - [`LiveDispatchMode::DualRollout`]: serves legacy synchronous dispatch by
///   default while routing clients presenting `X-Arkhe-Dispatch-Mode: async`
///   or `X-Arkhe-Api-Version: 2` through the unified async daemon queue.
/// - [`LiveDispatchMode::LegacySync`]: deprecated synchronous in-process
///   dispatch retained only for migration compatibility.
pub enum LiveDispatchMode {
    AsyncDaemon {
        tenant_id: String,
        queue: Arc<dyn BrokerDispatchEnqueue>,
    },
    DualRollout {
        tenant_id: String,
        queue: Arc<dyn BrokerDispatchEnqueue>,
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
    },
    LegacySync {
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
    },
}

/// Optional host-owned PostgreSQL dispatch pipeline attached to the live runtime.
/// Credentials stay isolated inside `arkhe-broker-daemon` (never in agent payloads
/// and never in `arkhe-runtime` under `AsyncDaemon` mode).
pub struct LiveDispatchPipeline {
    pub mode: LiveDispatchMode,
}

impl LiveDispatchPipeline {
    pub fn async_daemon(
        tenant_id: impl Into<String>,
        queue: Arc<dyn BrokerDispatchEnqueue>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::AsyncDaemon {
                tenant_id: tenant_id.into(),
                queue,
            },
        }
    }

    pub fn dual_rollout(
        tenant_id: impl Into<String>,
        queue: Arc<dyn BrokerDispatchEnqueue>,
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::DualRollout {
                tenant_id: tenant_id.into(),
                queue,
                journal,
                executor,
            },
        }
    }

    pub fn legacy_sync(
        journal: Arc<PgDispatchJournal>,
        executor: Arc<dyn AsyncCapabilityExecutor>,
    ) -> Self {
        Self {
            mode: LiveDispatchMode::LegacySync { journal, executor },
        }
    }

    pub fn async_queue(&self) -> Option<(&str, &Arc<dyn BrokerDispatchEnqueue>)> {
        match &self.mode {
            LiveDispatchMode::AsyncDaemon { tenant_id, queue }
            | LiveDispatchMode::DualRollout {
                tenant_id, queue, ..
            } => Some((tenant_id.as_str(), queue)),
            LiveDispatchMode::LegacySync { .. } => None,
        }
    }

    fn legacy_executor(&self) -> Option<&Arc<dyn AsyncCapabilityExecutor>> {
        match &self.mode {
            LiveDispatchMode::LegacySync { executor, .. }
            | LiveDispatchMode::DualRollout { executor, .. } => Some(executor),
            LiveDispatchMode::AsyncDaemon { .. } => None,
        }
    }
}

fn wants_async_dispatch(headers: &HeaderMap) -> bool {
    if let Some(mode) = headers
        .get("x-arkhe-dispatch-mode")
        .and_then(|v| v.to_str().ok())
    {
        if mode.trim().eq_ignore_ascii_case("async") {
            return true;
        }
    }
    if let Some(ver) = headers
        .get("x-arkhe-api-version")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = ver.trim();
        if trimmed == "2" || trimmed.starts_with("2.") || trimmed.starts_with("2026-12") {
            return true;
        }
    }
    false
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
async fn readyz(State(s): State<Arc<LiveState>>) -> (StatusCode, Json<Value>) {
    evaluate_readiness(s.store.health(), READINESS_PROBE_TIMEOUT).await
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
    #[serde(default)]
    pub required_channels: Vec<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub closed_mandate_hex: Option<String>,
    #[serde(default)]
    pub authenticated_nonce_hex: Option<String>,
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

    // Layer 1: Optional bounded cognitive proposal via PythonCognitionBridge.
    let mut cognitive_proposal_hash: Option<Digest32> = None;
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
        cognitive_proposal_hash = Some(cog_hash);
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

        // Layer 5: Host-side dispatch via LiveDispatchPipeline.
        if let Some(dispatch) = &s.dispatch {
            let async_target = match &dispatch.mode {
                LiveDispatchMode::AsyncDaemon { tenant_id, queue } => {
                    Some((tenant_id.as_str(), queue))
                }
                LiveDispatchMode::DualRollout {
                    tenant_id, queue, ..
                } if wants_async_dispatch(&headers) => Some((tenant_id.as_str(), queue)),
                _ => None,
            };

            if let Some((tenant_id, queue)) = async_target {
                let closed_mandate = work
                    .closed_mandate_hex
                    .as_deref()
                    .map(|h| digest(h, locale))
                    .transpose()?;
                let authenticated_nonce = work
                    .authenticated_nonce_hex
                    .as_deref()
                    .map(|h| digest(h, locale))
                    .transpose()?;
                let op_id = work.intent.operation_id();
                let action = format!("{:?}", work.intent.intent_type);
                let scope = work.intent.target.to_hex();
                let required_channels = if work.required_channels.is_empty() {
                    vec!["Network".into()]
                } else {
                    work.required_channels.clone()
                };
                let payload = work.payload.clone().unwrap_or_else(|| {
                    json!({
                        "intent_digest": work.intent.digest().to_hex(),
                        "parameters_digest": work.intent.parameters_digest.to_hex(),
                        "target": scope,
                        "claimed_created_at": work.intent.claimed_created_at,
                    })
                });
                let admission_digest = FencedDispatchJob::compute_admission_digest(
                    tenant_id,
                    &work.intent.requested_by,
                    op_id,
                    s.policy.policy_digest,
                    authorization_ref,
                    &action,
                    &scope,
                    &required_channels,
                    &payload,
                );
                let job = FencedDispatchJob {
                    tenant_id: tenant_id.to_owned(),
                    requested_by: work.intent.requested_by.clone(),
                    operation_id: op_id,
                    policy_digest: s.policy.policy_digest,
                    authorization_ref,
                    action,
                    scope,
                    required_channels,
                    payload,
                    admission_digest,
                    closed_mandate,
                    authenticated_nonce,
                };
                let enqueued = queue.enqueue(&job).await.map_err(|err| {
                    if err.contains("already consumed")
                        || err.contains("conflicting")
                        || err.contains("binding missing")
                    {
                        HttpApiError::new(
                            StatusCode::CONFLICT,
                            locale,
                            "DISPATCH_RESERVATION_REJECTED",
                            "http.error.DISPATCH_RESERVATION_REJECTED",
                        )
                        .with_field("reason", Value::String(err))
                    } else {
                        HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "DISPATCH_ENQUEUE_FAILED",
                            "http.error.DISPATCH_ENQUEUE_FAILED",
                        )
                    }
                })?;
                if let Some(obj) = response.as_object_mut() {
                    obj.insert("dispatch_mode".into(), Value::String("async".into()));
                    obj.insert(
                        "operation_id".into(),
                        Value::String(enqueued.operation_id.clone()),
                    );
                    obj.insert("dispatch_state".into(), Value::String(enqueued.state));
                    obj.insert("fence".into(), Value::Number(enqueued.fence.into()));
                    obj.insert(
                        "admission_digest".into(),
                        Value::String(enqueued.admission_digest),
                    );
                    obj.insert(
                        "status_url".into(),
                        Value::String(format!("/v1/work/dispatch/{}", enqueued.operation_id)),
                    );
                }
            } else if let LiveDispatchMode::LegacySync { journal, executor }
            | LiveDispatchMode::DualRollout {
                journal, executor, ..
            } = &dispatch.mode
            {
                journal.check_global_kill_switch().await.map_err(|_| {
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

                let reservation = journal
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
                        let out = executor.execute(&work.intent).await.map_err(|_| {
                            HttpApiError::new(
                                StatusCode::BAD_GATEWAY,
                                locale,
                                "DISPATCH_EXTERNAL_UNCERTAIN",
                                "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                            )
                        })?;
                        journal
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

async fn dispatch_status(
    State(s): State<Arc<LiveState>>,
    headers: HeaderMap,
    Path(op_hex): Path<String>,
) -> Result<Json<DispatchStatusView>, ApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &s, locale)?;
    let op_id = digest(&op_hex, locale)?;
    let Some((_, queue)) = s.dispatch.as_ref().and_then(|d| d.async_queue()) else {
        return Err(HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_QUEUE_UNAVAILABLE",
            "http.error.DISPATCH_QUEUE_UNAVAILABLE",
        ));
    };
    queue
        .status(&s.actor, op_id)
        .await
        .map_err(|_| {
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_QUEUE_UNAVAILABLE",
                "http.error.DISPATCH_QUEUE_UNAVAILABLE",
            )
        })?
        .map(Json)
        .ok_or_else(|| {
            HttpApiError::new(
                StatusCode::NOT_FOUND,
                locale,
                "DISPATCH_NOT_FOUND",
                "http.error.DISPATCH_NOT_FOUND",
            )
        })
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
    let outcome = match s.dispatch.as_ref().and_then(|d| d.legacy_executor()) {
        Some(executor) => {
            coordinator
                .execute_federated_work(
                    &s.runtime.gate,
                    s.store.as_ref(),
                    executor.as_ref(),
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
    .route("/work/dispatch/{operation_id}", get(dispatch_status))
    .route("/v1/work/dispatch/{operation_id}", get(dispatch_status))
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
}
