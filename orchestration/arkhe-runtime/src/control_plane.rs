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
use crate::readiness_barrier::is_pending_reconciliation_state;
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
use arkhe_verify_core::pipeline_receipt::EXECUTION_RECEIPT_ENVELOPE_DOMAIN;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_mandate: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_nonce: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agi_protocol_envelope: Option<arkhe_runtime_client::AgiProtocolDispatchEnvelope>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_hex: Option<String>,
    #[serde(default)]
    pub reconciliation_escalated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_reason: Option<String>,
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

    /// Conta entradas pendentes que exigem reconciliação pós-crash
    /// (`UNCERTAIN`, `RECONCILIATION_REQUIRED` ou `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED`).
    ///
    /// A implementação padrão falha de modo fechado (`Err`) para impedir que filas
    /// não instrumentadas liberem `/readyz` sem verificar pendências.
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        Err("barreira de reconciliação pós-crash não implementada pela fila de despacho".into())
    }
}

/// PostgreSQL implementation writing into `broker_admissions` and `broker_dispatches`
/// under the restricted `arkhe_broker_enqueue` role with FORCE RLS tenant context.
pub struct PgBrokerDispatchEnqueue {
    pool: PgPool,
    tenant_id: String,
}

impl PgBrokerDispatchEnqueue {
    /// Configuração canônica do pool compatível com PgBouncer (`poolMode: transaction`).
    pub fn pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(6, std::time::Duration::from_secs(5))
    }

    pub async fn connect(url: &str, tenant_id: &str) -> Result<Self, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let pool = Self::pool_config()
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
    pub async fn from_pool(pool: PgPool, tenant_id: &str) -> Result<Self, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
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

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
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
        let mut persisted_payload = job.payload.clone();
        if let Some(ref envelope) = job.agi_protocol_envelope {
            if let Some(obj) = persisted_payload.as_object_mut() {
                obj.entry("agi_protocol_envelope".to_owned()).or_insert(
                    serde_json::to_value(envelope).map_err(|e| e.to_string())?,
                );
            }
        }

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
        .bind(&persisted_payload)
        .bind(job.admission_digest.0.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("broker_admissions insert failed: {e}"))?
        .rows_affected();

        if inserted == 0 {
            let existing: Vec<u8> = sqlx::query_scalar(
                "SELECT admission_digest FROM broker_admissions
                 WHERE tenant_id = $1 AND requested_by = $2 AND operation_id = $3",
            )
            .bind(&self.tenant_id)
            .bind(&job.requested_by)
            .bind(job.operation_id.0.as_slice())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| format!("existing admission lookup failed: {e}"))?;
            if existing.as_slice() != job.admission_digest.0.as_slice() {
                return Err("conflicting dispatch job already admitted for operation_id".into());
            }
            if let Some(closed) = job.closed_mandate {
                let bound: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM broker_daemon_closed_mandates
                        WHERE tenant_id = $1 AND closed_mandate = $2
                          AND requested_by = $3 AND operation_id = $4
                     )",
                )
                .bind(&self.tenant_id)
                .bind(closed.0.as_slice())
                .bind(&job.requested_by)
                .bind(job.operation_id.0.as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("closed mandate binding lookup failed: {e}"))?;
                if !bound {
                    return Err("closed-mandate consumption binding missing".into());
                }
            }
            if let Some(nonce) = job.authenticated_nonce {
                let bound: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM broker_daemon_authenticated_nonces
                        WHERE tenant_id = $1 AND requested_by = $2
                          AND nonce = $3 AND operation_id = $4
                     )",
                )
                .bind(&self.tenant_id)
                .bind(&job.requested_by)
                .bind(nonce.0.as_slice())
                .bind(job.operation_id.0.as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("authenticated nonce binding lookup failed: {e}"))?;
                if !bound {
                    return Err("authenticated nonce binding missing".into());
                }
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

            if let Some(closed) = job.closed_mandate {
                let consumed = sqlx::query(
                    "INSERT INTO broker_daemon_closed_mandates(
                        tenant_id, closed_mandate, requested_by, operation_id
                     ) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (tenant_id, closed_mandate) DO NOTHING",
                )
                .bind(&self.tenant_id)
                .bind(closed.0.as_slice())
                .bind(&job.requested_by)
                .bind(job.operation_id.0.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("broker_daemon_closed_mandates insert failed: {e}"))?
                .rows_affected();
                if consumed != 1 {
                    return Err("closed mandate already consumed".into());
                }
            }

            if let Some(nonce) = job.authenticated_nonce {
                let consumed = sqlx::query(
                    "INSERT INTO broker_daemon_authenticated_nonces(
                        tenant_id, requested_by, nonce, operation_id
                     ) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (tenant_id, requested_by, nonce) DO NOTHING",
                )
                .bind(&self.tenant_id)
                .bind(&job.requested_by)
                .bind(nonce.0.as_slice())
                .bind(job.operation_id.0.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("broker_daemon_authenticated_nonces insert failed: {e}"))?
                .rows_affected();
                if consumed != 1 {
                    return Err("authenticated nonce already consumed".into());
                }
            }
        }

        let row = sqlx::query(
            "SELECT state, fence FROM broker_daemon_dispatches
             WHERE tenant_id = $1 AND requested_by = $2 AND operation_id = $3",
        )
        .bind(&self.tenant_id)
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
            "SELECT
                 d.state,
                 d.attempts,
                 d.fence,
                 d.result,
                 d.receipt,
                 e.reason AS reconciliation_reason
             FROM broker_daemon_dispatches d
             LEFT JOIN broker_reconciliation_escalations e
               ON e.tenant_id = d.tenant_id
              AND e.requested_by = d.requested_by
              AND e.operation_id = d.operation_id
             WHERE d.tenant_id = $1 AND d.requested_by = $2 AND d.operation_id = $3",
        )
        .bind(&self.tenant_id)
        .bind(requested_by)
        .bind(operation_id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("dispatch status query failed: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("dispatch commit failed: {e}"))?;
        Ok(row.map(|r| {
            let receipt: Option<Vec<u8>> = r.get("receipt");
            let execution_receipt_digest = receipt
                .as_deref()
                .map(|raw| Digest32::blake3(EXECUTION_RECEIPT_ENVELOPE_DOMAIN, raw).to_hex());
            let execution_receipt_hex = receipt.as_deref().map(hex::encode);
            let reconciliation_reason: Option<String> = r.get("reconciliation_reason");
            DispatchStatusView {
                operation_id: operation_id.to_hex(),
                state: r.get("state"),
                attempts: r.get("attempts"),
                fence: r.get("fence"),
                result: r.get("result"),
                execution_receipt_digest,
                execution_receipt_hex,
                reconciliation_escalated: reconciliation_reason.is_some(),
                reconciliation_reason,
            }
        }))
    }

    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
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
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT
             FROM broker_daemon_dispatches
             WHERE tenant_id = $1
               AND state IN (
                   'UNCERTAIN',
                   'RECONCILIATION_REQUIRED',
                   'DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED'
               )",
        )
        .bind(&self.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("reconciliation barrier query failed: {e}"))?;
        tx.commit()
            .await
            .map_err(|e| format!("dispatch commit failed: {e}"))?;
        usize::try_from(count).map_err(|_| {
            format!("contagem negativa inválida de pendências de reconciliação: {count}")
        })
    }
}

/// In-memory dispatch queue used for unit/HTTP tests without requiring a live
/// PostgreSQL server.
#[derive(Default)]
pub struct InMemoryBrokerDispatchEnqueue {
    inner: Mutex<InMemoryEnqueueState>,
}

#[derive(Default)]
struct InMemoryEnqueueState {
    jobs: HashMap<(String, Digest32), FencedDispatchJob>,
    statuses: HashMap<(String, Digest32), DispatchStatusView>,
    closed_mandates: HashMap<Digest32, (String, Digest32)>,
    nonces: HashMap<(String, Digest32), Digest32>,
}

impl InMemoryBrokerDispatchEnqueue {
    pub fn list_jobs(&self) -> Vec<FencedDispatchJob> {
        self.inner.lock().unwrap().jobs.values().cloned().collect()
    }

    /// Update the simulated dispatch status/receipt (for unit/HTTP tests).
    pub fn set_status(
        &self,
        requested_by: &str,
        operation_id: Digest32,
        state: impl Into<String>,
        attempts: i32,
        fence: i64,
        receipt: Option<&[u8]>,
        reconciliation_reason: Option<String>,
    ) {
        let mut guard = self.inner.lock().unwrap();
        let execution_receipt_digest =
            receipt.map(|raw| Digest32::blake3(EXECUTION_RECEIPT_ENVELOPE_DOMAIN, raw).to_hex());
        let execution_receipt_hex = receipt.map(hex::encode);
        guard.statuses.insert(
            (requested_by.to_owned(), operation_id),
            DispatchStatusView {
                operation_id: operation_id.to_hex(),
                state: state.into(),
                attempts,
                fence,
                result: None,
                execution_receipt_digest,
                execution_receipt_hex,
                reconciliation_escalated: reconciliation_reason.is_some(),
                reconciliation_reason,
            },
        );
    }
}

#[async_trait]
impl BrokerDispatchEnqueue for InMemoryBrokerDispatchEnqueue {
    async fn enqueue(&self, job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String> {
        let mut guard = self.inner.lock().unwrap();
        let key = (job.requested_by.clone(), job.operation_id);
        if let Some(existing) = guard.jobs.get(&key) {
            if existing.admission_digest != job.admission_digest {
                return Err("conflicting dispatch job already admitted for operation_id".into());
            }
            if let Some(closed) = job.closed_mandate {
                if guard.closed_mandates.get(&closed) != Some(&key) {
                    return Err("closed-mandate consumption binding missing".into());
                }
            }
            if let Some(nonce) = job.authenticated_nonce {
                if guard.nonces.get(&(job.requested_by.clone(), nonce)) != Some(&job.operation_id) {
                    return Err("authenticated nonce binding missing".into());
                }
            }
        } else {
            if let Some(closed) = job.closed_mandate {
                if guard.closed_mandates.contains_key(&closed) {
                    return Err("closed mandate already consumed".into());
                }
            }
            if let Some(nonce) = job.authenticated_nonce {
                if guard
                    .nonces
                    .contains_key(&(job.requested_by.clone(), nonce))
                {
                    return Err("authenticated nonce already consumed".into());
                }
            }
            if let Some(closed) = job.closed_mandate {
                guard.closed_mandates.insert(closed, key.clone());
            }
            if let Some(nonce) = job.authenticated_nonce {
                guard
                    .nonces
                    .insert((job.requested_by.clone(), nonce), job.operation_id);
            }
            guard.jobs.insert(key.clone(), job.clone());
            guard.statuses.insert(
                key,
                DispatchStatusView {
                    operation_id: job.operation_id.to_hex(),
                    state: "READY".into(),
                    attempts: 0,
                    fence: 0,
                    result: None,
                    execution_receipt_digest: None,
                    execution_receipt_hex: None,
                    reconciliation_escalated: false,
                    reconciliation_reason: None,
                },
            );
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
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .statuses
            .get(&(requested_by.to_owned(), operation_id))
            .cloned())
    }

    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        let guard = self.inner.lock().unwrap();
        let count = guard
            .statuses
            .values()
            .filter(|view| {
                is_pending_reconciliation_state(&view.state)
                    || (view.reconciliation_escalated
                        && !matches!(view.state.trim(), "COMPLETED" | "COMPENSATED" | "Commit"))
            })
            .count();
        Ok(count)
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
    #[serde(default)]
    pub closed_mandate: Option<Digest32>,
    #[serde(default)]
    pub authenticated_nonce: Option<Digest32>,
    #[serde(default)]
    pub agi_protocol_envelope: Option<arkhe_runtime_client::AgiProtocolDispatchEnvelope>,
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
    /// Verificador *fail-closed* de `AgiProtocolDispatchEnvelope` (`P8 -> P7-HLC -> P6`).
    pub agi_protocol_verifier: Arc<dyn arkhe_runtime_client::AgiProtocolVerifier>,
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

        // 3. Run ContainmentGate::authorize_routed_admitted_with_attestation against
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
            closed_mandate: req.closed_mandate,
            authenticated_nonce: req.authenticated_nonce,
            agi_protocol_envelope: req.agi_protocol_envelope.clone(),
        };
        self.queue
            .enqueue(&job)
            .await
            .map_err(ControlPlaneError::EnqueueFailed)
    }
}

/// Carrega um [`TrustStore`] a partir de JSON (mapa plano legado ou Trust Registry v2)
/// aplicando as opções de frescor informadas.
pub fn load_trust_store_from_json_with_options(
    raw: &str,
    options: crate::policy::TrustStoreLoadOptions,
) -> Result<TrustStore, String> {
    crate::policy::parse_trust_store_json_with_options(raw, options)
}

/// Carrega um [`TrustStore`] de implantação delegando ao parser unificado em [`crate::policy`].
pub fn load_trust_store_from_json(raw: &str) -> Result<TrustStore, String> {
    crate::policy::parse_trust_store_json(raw)
}

/// HTTP endpoint state for the control-plane admission routes.
pub struct ControlPlaneEndpoint<E: EvidenceReader + 'static, Q: BrokerDispatchEnqueue + 'static> {
    pub admission: ControlPlaneAdmission<E, Q>,
    pub token: String,
    pub actor: String,
}

type ApiError = HttpApiError;

fn check_auth(headers: &HeaderMap, expected_token: &str, locale: Locale) -> Result<(), ApiError> {
    if !crate::http_auth::verify_bearer_token(headers, expected_token) {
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

#[cfg(test)]
mod auth_tests {
    use super::*;
    use axum::http::header::{HeaderValue, AUTHORIZATION};

    #[test]
    fn check_auth_accepts_valid_and_rejects_invalid_or_empty_expected_tokens() {
        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer cp-secret"));
        assert!(check_auth(&valid_headers, "cp-secret", Locale::PtBr).is_ok());

        let mut wrong_headers = HeaderMap::new();
        wrong_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer cp-wrong!"));
        let err = check_auth(&wrong_headers, "cp-secret", Locale::PtBr)
            .expect_err("wrong bearer token must be rejected");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "AUTH_REQUIRED");

        let mut empty_bearer = HeaderMap::new();
        empty_bearer.insert(AUTHORIZATION, HeaderValue::from_static("Bearer "));
        let err = check_auth(&empty_bearer, "", Locale::PtBr)
            .expect_err("empty expected token must fail closed");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "AUTH_REQUIRED");

        let mut space_bearer = HeaderMap::new();
        space_bearer.insert(AUTHORIZATION, HeaderValue::from_static("Bearer   "));
        let err = check_auth(&space_bearer, "  ", Locale::PtBr)
            .expect_err("whitespace-only expected token must fail closed");
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "AUTH_REQUIRED");
    }

    #[test]
    fn pg_pool_config_disables_statement_cache_for_pgbouncer() {
        let cfg = PgBrokerDispatchEnqueue::pool_config();
        assert_eq!(cfg.statement_cache_capacity, 0);
        let opts = cfg
            .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development)
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgBrokerDispatchEnqueue deve desabilitar statement_cache_capacity para PgBouncer, obtido: {opts:?}"
        );
    }
}
