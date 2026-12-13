//! Control-plane admission service for protected work intents.
//!
//! Security boundary:
//! - Holds ZERO external provider credentials and ZERO broker signing keys.
//! - Verifies every [`SignedPolicyBundle`] with [`SignaturePolicy::Required`]
//!   against an operator-configured [`TrustStore`] (Ed25519 `verify_strict`,
//!   rollback floor, and validity window).
//! - Runs [`ContainmentGate::authorize_routed_admitted`] against admitted
//!   evidence, [`ReviewDecision`], and [`HumanReviewEvidence`].
//! - Writes fenced dispatch jobs into PostgreSQL (`broker_admissions` and
//!   `broker_dispatches`) for asynchronous execution by the isolated broker
//!   daemon under a separate OS UID.

use crate::http_error::{resolve_locale, HttpApiError};
use arkhe_core::{
    canonical::encode_value,
    evidence::EvidenceReader,
    review::{HumanReviewEvidence, ReviewDecision},
    work::{WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{
    policy_bundle::{PolicyBundleError, SignaturePolicy, SignedPolicyBundle, TrustStore},
    EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict,
};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
use arkhe_l10n::Locale;
use async_trait::async_trait;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

/// Declarative statements parsed from a verified [`SignedPolicyBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatements {
    pub allowed_intents: Vec<WorkIntentType>,
    pub allowed_modules: Vec<String>,
    pub allowed_operations: Vec<CognitiveOperation>,
    #[serde(default = "default_true")]
    pub review_routing_required: bool,
    #[serde(default)]
    pub human_review_modules: Vec<String>,
    #[serde(default)]
    pub automatic_review_approved: bool,
    #[serde(default)]
    pub allowed_channels: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// [`PolicyResolver`] backed exclusively by a cryptographically verified
/// [`SignedPolicyBundle`]. Fails closed on any binding mismatch or unlisted
/// intent type.
#[derive(Debug, Clone)]
pub struct SignedBundlePolicyResolver {
    expected_binding: PolicyBinding,
    statements: PolicyStatements,
}

impl SignedBundlePolicyResolver {
    pub fn from_verified_bundle(
        bundle: &SignedPolicyBundle,
        binding: PolicyBinding,
    ) -> Result<Self, String> {
        let statements: PolicyStatements =
            serde_json::from_value(bundle.payload.statements.clone())
                .map_err(|e| format!("invalid signed policy statements: {e}"))?;
        if statements.allowed_intents.is_empty() || statements.allowed_modules.is_empty() {
            return Err("signed policy statements must declare allowed intents and modules".into());
        }
        Ok(Self {
            expected_binding: binding,
            statements,
        })
    }

    pub fn allowed_channels(&self) -> &[String] {
        &self.statements.allowed_channels
    }
}

impl PolicyResolver for SignedBundlePolicyResolver {
    fn review_routing_required(&self, _intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        if *binding != self.expected_binding {
            return true;
        }
        self.statements.review_routing_required
    }

    fn human_review_modules(&self, _intent: &WorkIntent, binding: &PolicyBinding) -> Vec<String> {
        if *binding != self.expected_binding {
            return Vec::new();
        }
        self.statements.human_review_modules.clone()
    }

    fn automatic_review_approved(&self, _intent: &WorkIntent, binding: &PolicyBinding) -> bool {
        if *binding != self.expected_binding {
            return false;
        }
        self.statements.automatic_review_approved
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        if *binding != self.expected_binding {
            return None;
        }
        Some(EvidenceKindRequirement {
            allowed_modules: self.statements.allowed_modules.clone(),
            allowed_operations: self.statements.allowed_operations.clone(),
        })
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        if *binding != self.expected_binding {
            return PolicyVerdict::Deny(
                "policy binding does not match verified signed bundle".into(),
            );
        }
        if self
            .statements
            .allowed_intents
            .contains(&intent.intent_type)
        {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny(format!(
                "intent type {:?} not allowed by signed policy {}",
                intent.intent_type, binding.policy_id
            ))
        }
    }
}

/// Fenced dispatch job enqueued by the control plane for the isolated broker daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencedDispatchJob {
    pub tenant_id: String,
    pub requested_by: String,
    pub operation_id: Digest32,
    pub policy_digest: Digest32,
    pub authorization_ref: Digest32,
    pub action: String,
    pub scope: String,
    pub required_channels: Vec<String>,
    pub payload: Value,
    pub admission_digest: Digest32,
}

impl FencedDispatchJob {
    pub fn compute_admission_digest(
        tenant_id: &str,
        requested_by: &str,
        operation_id: Digest32,
        policy_digest: Digest32,
        authorization_ref: Digest32,
        action: &str,
        scope: &str,
        required_channels: &[String],
        payload: &Value,
    ) -> Digest32 {
        let canonical = encode_value(&json!({
            "tenant_id": tenant_id,
            "requested_by": requested_by,
            "operation_id": operation_id.to_hex(),
            "policy_digest": policy_digest.to_hex(),
            "authorization_ref": authorization_ref.to_hex(),
            "action": action,
            "scope": scope,
            "required_channels": required_channels,
            "payload": payload,
        }));
        Digest32::blake3(b"AKG:BROKER:ADMISSION:v1\0", &canonical)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueuedDispatch {
    pub operation_id: String,
    pub state: String,
    pub fence: i64,
    pub authorization_ref: String,
    pub admission_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchStatusView {
    pub operation_id: String,
    pub state: String,
    pub attempts: i32,
    pub fence: i64,
    pub result: Option<Value>,
}

/// Storage abstraction for enqueuing fenced dispatch jobs from the control plane.
#[async_trait]
pub trait BrokerDispatchEnqueue: Send + Sync {
    async fn enqueue(&self, job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String>;
    async fn status(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<DispatchStatusView>, String>;
}

/// PostgreSQL implementation writing into `broker_admissions` and `broker_dispatches`
/// under the restricted `arkhe_broker_enqueue` role with FORCE RLS tenant context.
pub struct PgBrokerDispatchEnqueue {
    pool: PgPool,
    tenant_id: String,
}

impl PgBrokerDispatchEnqueue {
    pub async fn connect(url: &str, tenant_id: &str) -> Result<Self, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(6)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(url)
            .await
            .map_err(|_| "dispatch database unavailable".to_owned())?;
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| "dispatch role verification failed".to_owned())?;
        if privileged {
            return Err("control plane refuses administrative database credentials".into());
        }
        Ok(Self {
            pool,
            tenant_id: tenant_id.to_owned(),
        })
    }
}

#[async_trait]
impl BrokerDispatchEnqueue for PgBrokerDispatchEnqueue {
    async fn enqueue(&self, job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String> {
        if job.tenant_id != self.tenant_id {
            return Err("job tenant_id mismatch".into());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("dispatch begin failed: {e}"))?;
        sqlx::query("SET LOCAL ROLE arkhe_broker_enqueue")
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("dispatch role switch failed: {e}"))?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant_id)
            .await
            .map_err(|e| e.to_string())?;

        let channels_json =
            serde_json::to_value(&job.required_channels).map_err(|e| e.to_string())?;

        let inserted = sqlx::query(
            "INSERT INTO broker_admissions(
                tenant_id, requested_by, operation_id, policy_digest, authorization_ref,
                action, scope, required_channels, payload, admission_digest
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT (tenant_id, requested_by, operation_id) DO NOTHING",
        )
        .bind(&self.tenant_id)
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.policy_digest.0.as_slice())
        .bind(job.authorization_ref.0.as_slice())
        .bind(&job.action)
        .bind(&job.scope)
        .bind(&channels_json)
        .bind(&job.payload)
        .bind(job.admission_digest.0.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("broker_admissions insert failed: {e}"))?
        .rows_affected();

        if inserted == 0 {
            let existing: Vec<u8> = sqlx::query_scalar(
                "SELECT admission_digest FROM broker_admissions
                 WHERE requested_by = $1 AND operation_id = $2",
            )
            .bind(&job.requested_by)
            .bind(job.operation_id.0.as_slice())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("existing admission lookup failed: {e}"))?;
            if existing.as_slice() != job.admission_digest.0.as_slice() {
                return Err("conflicting dispatch job already admitted for operation_id".into());
            }
        } else {
            sqlx::query(
                "INSERT INTO broker_daemon_dispatches(tenant_id, requested_by, operation_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&self.tenant_id)
            .bind(&job.requested_by)
            .bind(job.operation_id.0.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("broker_daemon_dispatches insert failed: {e}"))?;
        }

        let row = sqlx::query(
            "SELECT state, fence FROM broker_daemon_dispatches
             WHERE requested_by = $1 AND operation_id = $2",
        )
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("dispatch status query failed: {e}"))?;
        let state: String = row.get("state");
        let fence: i64 = row.get("fence");
        tx.commit()
            .await
            .map_err(|e| format!("dispatch commit failed: {e}"))?;

        Ok(EnqueuedDispatch {
            operation_id: job.operation_id.to_hex(),
            state,
            fence,
            authorization_ref: job.authorization_ref.to_hex(),
            admission_digest: job.admission_digest.to_hex(),
        })
    }

    async fn status(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<DispatchStatusView>, String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("dispatch begin failed: {e}"))?;
        sqlx::query("SET LOCAL ROLE arkhe_broker_enqueue")
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("dispatch role switch failed: {e}"))?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let row = sqlx::query(
            "SELECT state, attempts, fence, result FROM broker_daemon_dispatches
             WHERE requested_by = $1 AND operation_id = $2",
        )
        .bind(requested_by)
        .bind(operation_id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("dispatch status query failed: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("dispatch commit failed: {e}"))?;
        Ok(row.map(|r| DispatchStatusView {
            operation_id: operation_id.to_hex(),
            state: r.get("state"),
            attempts: r.get("attempts"),
            fence: r.get("fence"),
            result: r.get("result"),
        }))
    }
}

/// In-memory dispatch queue used for unit/HTTP tests without requiring a live
/// PostgreSQL server.
#[derive(Default)]
pub struct InMemoryBrokerDispatchEnqueue {
    jobs: Mutex<HashMap<(String, Digest32), FencedDispatchJob>>,
}

impl InMemoryBrokerDispatchEnqueue {
    pub fn list_jobs(&self) -> Vec<FencedDispatchJob> {
        self.jobs.lock().unwrap().values().cloned().collect()
    }
}

#[async_trait]
impl BrokerDispatchEnqueue for InMemoryBrokerDispatchEnqueue {
    async fn enqueue(&self, job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String> {
        let mut guard = self.jobs.lock().unwrap();
        let key = (job.requested_by.clone(), job.operation_id);
        if let Some(existing) = guard.get(&key) {
            if existing.admission_digest != job.admission_digest {
                return Err("conflicting dispatch job already admitted for operation_id".into());
            }
        } else {
            guard.insert(key, job.clone());
        }
        Ok(EnqueuedDispatch {
            operation_id: job.operation_id.to_hex(),
            state: "READY".into(),
            fence: 0,
            authorization_ref: job.authorization_ref.to_hex(),
            admission_digest: job.admission_digest.to_hex(),
        })
    }

    async fn status(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<DispatchStatusView>, String> {
        let guard = self.jobs.lock().unwrap();
        Ok(guard
            .get(&(requested_by.to_owned(), operation_id))
            .map(|_| DispatchStatusView {
                operation_id: operation_id.to_hex(),
                state: "READY".into(),
                attempts: 0,
                fence: 0,
                result: None,
            }))
    }
}

/// Request payload submitted to the control-plane admission service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedAdmissionRequest {
    pub policy_bundle: SignedPolicyBundle,
    pub intent: WorkIntent,
    pub worker_record: WorkerExecutionRecord,
    pub review_decision: ReviewDecision,
    #[serde(default)]
    pub human_review: Option<HumanReviewEvidence>,
    #[serde(default)]
    pub telemetry_attestation: Option<crate::lean_bridge::SignedHostTelemetryBundle>,
    pub action: String,
    pub scope: String,
    #[serde(default)]
    pub required_channels: Vec<String>,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Debug, thiserror::Error)]
pub enum ControlPlaneError {
    #[error("policy bundle rejected: {0:?}")]
    PolicyBundle(PolicyBundleError),
    #[error("policy configuration invalid: {0}")]
    PolicyConfig(String),
    #[error("authorization rejected: {0}")]
    AuthorizationRejected(String),
    #[error("dispatch enqueue failed: {0}")]
    EnqueueFailed(String),
}

/// Control-plane admission coordinator. Holds only public verifying keys in
/// `trust_store` and `telemetry_verifying_key`, and never holds provider credentials
/// or broker signing keys.
pub struct ControlPlaneAdmission<E: EvidenceReader, Q: BrokerDispatchEnqueue> {
    pub tenant_id: String,
    pub trust_store: TrustStore,
    pub min_policy_version: u64,
    pub evidence: Arc<E>,
    pub queue: Arc<Q>,
    /// Chave pública Ed25519 imutável para verificar `SignedHostTelemetryBundle`.
    pub telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
}

impl<E: EvidenceReader, Q: BrokerDispatchEnqueue> ControlPlaneAdmission<E, Q> {
    pub async fn admit_protected_work(
        &self,
        req: &ProtectedAdmissionRequest,
        now: i64,
    ) -> Result<EnqueuedDispatch, ControlPlaneError> {
        if req.action.trim().is_empty() || req.scope.trim().is_empty() {
            return Err(ControlPlaneError::AuthorizationRejected(
                "action and scope are required".into(),
            ));
        }
        // 1. Validate SignedPolicyBundle under production posture (SignaturePolicy::Required).
        let binding = req
            .policy_bundle
            .verify(
                &self.trust_store,
                self.min_policy_version,
                SignaturePolicy::Required,
                now,
            )
            .map_err(ControlPlaneError::PolicyBundle)?;

        // 2. Build PolicyResolver from verified bundle statements and check channels.
        let resolver =
            SignedBundlePolicyResolver::from_verified_bundle(&req.policy_bundle, binding.clone())
                .map_err(ControlPlaneError::PolicyConfig)?;
        for ch in &req.required_channels {
            if !resolver.allowed_channels().contains(ch) {
                return Err(ControlPlaneError::AuthorizationRejected(format!(
                    "channel {ch} not permitted by signed policy"
                )));
            }
        }

        // 3. Run ContainmentGate::authorize_routed_admitted_with_host_telemetry against
        //    admitted evidence and cryptographically verified host telemetry (fail-closed
        //    when telemetry attestation or verifying key is absent/invalid).
        let attestation = req.telemetry_attestation.as_ref().ok_or_else(|| {
            ControlPlaneError::AuthorizationRejected(
                "missing host-signed telemetry attestation for Lean 4 formal gate".into(),
            )
        })?;
        let cap_expires = u64::try_from(now).unwrap_or(0).saturating_add(1);
        let mut gate = ContainmentGate::with_capability_gate(
            resolver,
            arkhe_gate::Gate {
                capabilities: vec![arkhe_kernel::capability_for_intent(
                    &req.intent,
                    &binding,
                    cap_expires,
                )],
            },
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        );
        if let Some(vk) = self.telemetry_verifying_key {
            gate = gate.with_telemetry_verifying_key(vk);
        }
        let authorization_ref = match gate
            .authorize_routed_admitted_with_host_telemetry(
                &req.intent,
                &req.worker_record,
                &binding,
                &*self.evidence,
                &req.review_decision,
                req.human_review.as_ref(),
                now,
                attestation,
            )
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(ControlPlaneError::AuthorizationRejected(reason));
            }
        };

        // 4. Write fenced dispatch job to PostgreSQL (never executing effects here).
        let operation_id = req.intent.operation_id();
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            &self.tenant_id,
            &req.intent.requested_by,
            operation_id,
            binding.policy_digest,
            authorization_ref,
            &req.action,
            &req.scope,
            &req.required_channels,
            &req.payload,
        );
        let job = FencedDispatchJob {
            tenant_id: self.tenant_id.clone(),
            requested_by: req.intent.requested_by.clone(),
            operation_id,
            policy_digest: binding.policy_digest,
            authorization_ref,
            action: req.action.clone(),
            scope: req.scope.clone(),
            required_channels: req.required_channels.clone(),
            payload: req.payload.clone(),
            admission_digest,
        };
        self.queue
            .enqueue(&job)
            .await
            .map_err(ControlPlaneError::EnqueueFailed)
    }
}

/// Load a deployment [`TrustStore`] from a JSON object mapping `key_id` -> 64-char hex Ed25519 pubkey.
pub fn load_trust_store_from_json(raw: &str) -> Result<TrustStore, String> {
    let map: HashMap<String, String> =
        serde_json::from_str(raw).map_err(|e| format!("invalid trust store JSON: {e}"))?;
    let mut store = TrustStore::new();
    for (key_id, hex_key) in map {
        let bytes =
            hex::decode(&hex_key).map_err(|e| format!("invalid hex key for {key_id}: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("public key for {key_id} must be 32 bytes"))?;
        store
            .insert(key_id, arr)
            .map_err(|e| format!("trust store anchor rejected: {e:?}"))?;
    }
    Ok(store)
}

/// HTTP endpoint state for the control-plane admission routes.
pub struct ControlPlaneEndpoint<E: EvidenceReader + 'static, Q: BrokerDispatchEnqueue + 'static> {
    pub admission: ControlPlaneAdmission<E, Q>,
    pub token: String,
    pub actor: String,
}

type ApiError = HttpApiError;

fn check_auth(headers: &HeaderMap, expected_token: &str, locale: Locale) -> Result<(), ApiError> {
    let expected = format!("Bearer {expected_token}");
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn admit_handler<E: EvidenceReader + 'static, Q: BrokerDispatchEnqueue + 'static>(
    State(ep): State<Arc<ControlPlaneEndpoint<E, Q>>>,
    headers: HeaderMap,
    Json(req): Json<ProtectedAdmissionRequest>,
) -> Result<Json<EnqueuedDispatch>, ApiError> {
    let locale = resolve_locale(&headers);
    check_auth(&headers, &ep.token, locale)?;
    if req.intent.requested_by != ep.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        ));
    }
    let enqueued = ep
        .admission
        .admit_protected_work(&req, unix_now())
        .await
        .map_err(|e| match e {
            ControlPlaneError::PolicyBundle(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "POLICY_BUNDLE_REJECTED",
                "http.error.POLICY_BUNDLE_REJECTED",
            ),
            ControlPlaneError::PolicyConfig(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "POLICY_CONFIG_INVALID",
                "http.error.POLICY_CONFIG_INVALID",
            ),
            ControlPlaneError::AuthorizationRejected(_) => HttpApiError::new(
                StatusCode::FORBIDDEN,
                locale,
                "AUTHORIZATION_REJECTED",
                "http.error.AUTHORIZATION_REJECTED",
            ),
            ControlPlaneError::EnqueueFailed(_) => HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_ENQUEUE_FAILED",
                "http.error.DISPATCH_ENQUEUE_FAILED",
            ),
        })?;
    Ok(Json(enqueued))
}

async fn status_handler<E: EvidenceReader + 'static, Q: BrokerDispatchEnqueue + 'static>(
    State(ep): State<Arc<ControlPlaneEndpoint<E, Q>>>,
    headers: HeaderMap,
    Path(op_hex): Path<String>,
) -> Result<Json<DispatchStatusView>, ApiError> {
    let locale = resolve_locale(&headers);
    check_auth(&headers, &ep.token, locale)?;
    let raw = hex::decode(&op_hex).map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_DIGEST",
            "http.error.INVALID_DIGEST",
        )
    })?;
    ep.admission
        .queue
        .status(&ep.actor, Digest32(arr))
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

pub fn router<E: EvidenceReader + 'static, Q: BrokerDispatchEnqueue + 'static>(
    endpoint: Arc<ControlPlaneEndpoint<E, Q>>,
) -> Router {
    let app = Router::new()
        .route("/v1/dispatch/admit", post(admit_handler::<E, Q>))
        .route("/v1/dispatch/{operation_id}", get(status_handler::<E, Q>))
        .with_state(endpoint);
    arkhe_observability::instrument_router_at(
        app,
        "/v1/dispatch/metrics",
        "arkhe-control-plane",
        None,
    )
}
