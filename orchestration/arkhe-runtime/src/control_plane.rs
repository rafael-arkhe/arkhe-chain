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
        self.admit_protected_work_with_safety_client(
            req,
            now,
            Arc::new(arkhe_kernel::UnixSocketSafetyPlaneClient::from_env()),
        )
        .await
    }

    async fn admit_protected_work_with_safety_client(
        &self,
        req: &ProtectedAdmissionRequest,
        now: i64,
        safety_plane_client: Arc<dyn arkhe_kernel::SafetyPlaneClient>,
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

        // 2b. Verify AgiProtocolDispatchEnvelope (P8 -> P7-HLC -> P6) bound to req.intent.requested_by
        //     fail-closed BEFORE calling ContainmentGate or serializing persisted_payload / admission_digest.
        let envelope = req.agi_protocol_envelope.as_ref().ok_or_else(|| {
            ControlPlaneError::AuthorizationRejected(
                "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: ControlPlaneAdmission exige AgiProtocolDispatchEnvelope verificado (P8->P7-HLC->P6) para trabalho protegido"
                    .into(),
            )
        })?;
        let observed_physical_ms = u64::try_from(now).unwrap_or(0).saturating_mul(1_000);
        self.agi_protocol_verifier
            .verify_chain_for_actor(envelope, observed_physical_ms, &req.intent.requested_by)
            .map_err(|err| ControlPlaneError::AuthorizationRejected(err.to_string()))?;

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
        )
        .with_safety_plane_client(safety_plane_client);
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

        // 4. Bind the verified envelope into persisted_payload before computing admission_digest
        //    and writing the fenced dispatch job (never executing effects here).
        let mut persisted_payload = req.payload.clone();
        let envelope_value = serde_json::to_value(envelope).map_err(|e| {
            ControlPlaneError::AuthorizationRejected(format!(
                "falha ao serializar AgiProtocolDispatchEnvelope: {e}"
            ))
        })?;
        let payload_obj = persisted_payload.as_object_mut().ok_or_else(|| {
            ControlPlaneError::AuthorizationRejected(
                "payload de trabalho protegido deve ser um objeto JSON para vincular agi_protocol_envelope ao admission_digest"
                    .into(),
            )
        })?;
        payload_obj.insert("agi_protocol_envelope".to_owned(), envelope_value);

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
            &persisted_payload,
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
            payload: persisted_payload,
            admission_digest,
            closed_mandate: req.closed_mandate,
            authenticated_nonce: req.authenticated_nonce,
            agi_protocol_envelope: Some(envelope.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::{
        evidence::EvidenceEnvelope,
        review::{HumanReviewRecord, HumanVerdict, ReviewReason, ReviewVerdict},
        work::{ContextEntry, ContextKind, RequestIdentity, WorkIntentType},
        worker::CognitiveOperation,
    };
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload};
    use arkhe_kernel::host_telemetry::{
        HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
    };
    use arkhe_runtime_client::agi_protocol::{
        build_scoped_dispatch_envelope, StatefulAgiProtocolVerifier,
    };
    use ed25519_dalek::SigningKey;

    struct MemoryEvidence {
        records: HashMap<Digest32, EvidenceEnvelope>,
    }

    #[async_trait]
    impl EvidenceReader for MemoryEvidence {
        async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            Ok(self.records.get(&record_hash).cloned())
        }
    }

    fn build_request_fixture(
        signer: &SigningKey,
        now: i64,
        request_key: &[u8],
        envelope: Option<arkhe_runtime_client::AgiProtocolDispatchEnvelope>,
    ) -> (ProtectedAdmissionRequest, Arc<MemoryEvidence>) {
        let statements = PolicyStatements {
            allowed_intents: vec![WorkIntentType::Publish],
            allowed_modules: vec!["arkhe-analyzer".into()],
            allowed_operations: vec![CognitiveOperation::Decide],
            review_routing_required: true,
            human_review_modules: vec!["arkhe-human-review".into()],
            automatic_review_approved: false,
            allowed_channels: vec!["Network".into()],
        };
        let bundle = sign_policy_bundle(
            PolicyPayload {
                policy_id: "prod-protected-v1".into(),
                statements: serde_json::to_value(statements).unwrap(),
            },
            2,
            1,
            "arkhe-governance-authority",
            "gov-key-1",
            now - 60,
            now + 3600,
            signer,
        );

        let source_hash = Digest32::blake3(b"cp-test-source", request_key);
        let params_hash = Digest32::blake3(b"cp-test-params", request_key);

        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Decide),
            module_id: "arkhe-analyzer".into(),
            module_version: "1.0.0".into(),
            input_digest: source_hash,
            output_digest: params_hash,
            evidence_refs: vec![source_hash],
            confidence_bps: Some(9500),
            uncertainty_note: None,
            execution_id: "exec-cp-1".into(),
            formal_invariant_proof: None,
        };
        let worker_digest = worker.digest();

        let decision = ReviewDecision {
            verdict: ReviewVerdict::ReviewRequired,
            reasons: vec![ReviewReason::HighImpact],
            review_policy_digest: bundle.payload_digest(),
        };

        let base_intent = WorkIntent {
            intent_type: WorkIntentType::Publish,
            target: Digest32::blake3(b"cp-test-target", b"prod-api"),
            parameters_digest: params_hash,
            requested_by: "agent-prod".into(),
            request_identity: RequestIdentity::new(request_key),
            context: vec![],
            context_refs: vec![source_hash],
            claimed_created_at: now,
        };

        let review_record = HumanReviewRecord {
            verdict: HumanVerdict::Approve,
            reviewer: "alice@arkhe.example".into(),
            requested_by: "agent-prod".into(),
            operation_id: base_intent.operation_id(),
            parameters_digest: params_hash,
            analysis_digest: worker_digest,
            policy_digest: bundle.payload_digest(),
            routing_digest: decision.digest(),
            reviewed_at: now - 10,
            expires_at: now + 1800,
        };
        let human_attestation = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Decide),
            module_id: "arkhe-human-review".into(),
            module_version: "1.0.0".into(),
            input_digest: worker_digest,
            output_digest: review_record.digest(),
            evidence_refs: vec![worker_digest],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "review-cp-1".into(),
            formal_invariant_proof: None,
        };
        let human_att_digest = human_attestation.digest();

        let mut intent = WorkIntent {
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source_hash,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker_digest,
                },
                ContextEntry {
                    kind: ContextKind::ReviewDecision,
                    hash: decision.digest(),
                },
                ContextEntry {
                    kind: ContextKind::HumanReview,
                    hash: human_att_digest,
                },
            ],
            ..base_intent
        };
        arkhe_kernel::attach_constitutional_signals(&mut intent, 0.85, "prepare_release");

        let telemetry_attestation = SignedHostTelemetryBundle::sign(
            HostTelemetryPayload {
                intent_digest: intent.digest(),
                prev_safety_e6: 950_000,
                prev_utility_e6: 900_000,
                prev_capability_e6: 750_000,
                prev_violations: 0,
                next_safety_e6: 960_000,
                next_utility_e6: 910_000,
                next_capability_e6: 800_000,
                next_violations: 0,
                perturbation_radius_e6: Some(1_000),
                rsi_step_delta: Some(HostRsiStepDeltaPayload {
                    weight_norm_e6: 1_000_000,
                    loss_before_e6: 200_000,
                    loss_after_e6: 180_000,
                    entropy_e6: 500_000,
                    min_entropy_e6: 100_000,
                    max_entropy_e6: 900_000,
                    max_loss_delta_e6: 50_000,
                }),
                issued_at: now - 5,
            },
            signer,
        )
        .expect("sign host telemetry");

        let mut records = HashMap::new();
        records.insert(
            worker_digest,
            EvidenceEnvelope {
                record_hash: worker_digest,
                kind: "WorkerExecutionRecord".into(),
                subject: source_hash,
                payload_digest: worker_digest,
                policy_digest: Some(bundle.payload_digest()),
                causal_parents: vec![source_hash],
            },
        );
        records.insert(
            human_att_digest,
            EvidenceEnvelope {
                record_hash: human_att_digest,
                kind: "WorkerExecutionRecord".into(),
                subject: worker_digest,
                payload_digest: human_att_digest,
                policy_digest: Some(bundle.payload_digest()),
                causal_parents: vec![worker_digest],
            },
        );

        let req = ProtectedAdmissionRequest {
            policy_bundle: bundle,
            intent,
            worker_record: worker,
            review_decision: decision,
            human_review: Some(HumanReviewEvidence {
                review: review_record,
                attestation: human_attestation,
            }),
            telemetry_attestation: Some(telemetry_attestation),
            action: "publish".into(),
            scope: "prod-api".into(),
            required_channels: vec!["Network".into()],
            payload: json!({
                "target": "prod-api",
                "artifact": "release-1",
                "agi_protocol_envelope": "forged-pre-existing-payload-field"
            }),
            closed_mandate: None,
            authenticated_nonce: None,
            agi_protocol_envelope: envelope,
        };
        (req, Arc::new(MemoryEvidence { records }))
    }

    #[tokio::test]
    async fn admit_protected_work_verifies_envelope_and_binds_admission_digest() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let mut trust_store = TrustStore::new();
        trust_store.insert_signing("gov-key-1", &signer).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let now_ms = (now as u64) * 1_000;

        // 1. Sem agi_protocol_envelope -> falha fechada (UNVERIFIED_IDENTITY_SCOPE) e 0 jobs enfileirados.
        let (req_missing, ev1) = build_request_fixture(&signer, now, b"cp-req-001", None);
        let queue1 = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let admission1 = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store: trust_store.clone(),
            min_policy_version: 2,
            evidence: ev1,
            queue: queue1.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let err = admission1
            .admit_protected_work(&req_missing, now)
            .await
            .expect_err("trabalho protegido sem envelope deve falhar fechado");
        assert!(
            matches!(&err, ControlPlaneError::AuthorizationRejected(msg) if msg.contains("UNVERIFIED_IDENTITY_SCOPE")),
            "erro inesperado para envelope ausente: {err:?}"
        );
        assert!(queue1.list_jobs().is_empty());

        // 2. Envelope de outro agente (personificação cross-agent) -> falha com ACTOR_IDENTITY_MISMATCH.
        let impersonated_env = build_scoped_dispatch_envelope(
            "agent-impersonator",
            "auth-dec-cp-01",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            1,
            2,
        );
        let (req_mismatch, ev2) =
            build_request_fixture(&signer, now, b"cp-req-001", Some(impersonated_env));
        let queue2 = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let admission2 = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store: trust_store.clone(),
            min_policy_version: 2,
            evidence: ev2,
            queue: queue2.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let err = admission2
            .admit_protected_work(&req_mismatch, now)
            .await
            .expect_err("personificação cross-agent deve falhar fechado");
        assert!(
            matches!(&err, ControlPlaneError::AuthorizationRejected(msg) if msg.contains("ACTOR_IDENTITY_MISMATCH")),
            "erro inesperado para personificação cross-agent: {err:?}"
        );
        assert!(queue2.list_jobs().is_empty());

        // 3. Envelope válido vinculado a req.intent.requested_by ("agent-prod") -> admitido e
        //    vinculado criptograficamente ao admission_digest antes do enqueue.
        let uid = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u32>().ok())
            })
            .unwrap_or(1000);
        let daemon_key = SigningKey::from_bytes(&[0x61u8; 32]);
        let daemon_vk_hex = hex::encode(daemon_key.verifying_key().to_bytes());
        let unique = format!(
            "cp-agi-bind-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let audit_path = std::env::temp_dir().join(format!("{unique}-audit.ndjson"));
        let sock_path = std::env::temp_dir().join(format!("{unique}.sock"));
        let (journal, _writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
            audit_path.clone(),
            daemon_key.clone(),
            arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
        .expect("spawn audit journal");
        struct NominalTestHardwareDriver;

        impl arkhe_safety_daemon::hardware::HardwareEStopDriver for NominalTestHardwareDriver {
            fn command_stop(
                &self,
                _mode: arkhe_safety_daemon::hardware::HardwareStopCommand,
                _reason: &str,
            ) -> Result<(), String> {
                Ok(())
            }

            fn is_sto_latched(&self) -> bool {
                false
            }

            fn is_quick_stop_latched(&self) -> bool {
                false
            }

            fn is_hardware_estop_asserted(&self) -> bool {
                false
            }

            fn clear_latches(&self) -> Result<(), String> {
                Ok(())
            }
        }

        let engine = Arc::new(
            arkhe_safety_daemon::ipc::SafetyPlaneEngine::new(
                arkhe_safety_daemon::ipc::SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![],
                    limits: HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: arkhe_safety_daemon::watchdog::WatchdogThresholds::default(
                    ),
                    active_stop_config: arkhe_safety_daemon::active_stop::ActiveStopConfig::default(
                    ),
                    pinned_cpu: None,
                    capabilities: vec![arkhe_safety_daemon::ipc::CapabilitySpec {
                        principal: "agent-prod".into(),
                        action: "Publish".into(),
                        scope: "prod-protected-v1".into(),
                        expires_at: (now + 3_600) as u64,
                    }],
                },
                Arc::new(arkhe_safety_daemon::watchdog::SystemMonotonicClock::new()),
                daemon_key,
                journal,
            )
            .expect("SafetyPlaneEngine::new")
            .with_hardware_driver(Arc::new(NominalTestHardwareDriver)),
        );
        let server = arkhe_safety_daemon::ipc::serve_unix_socket(&sock_path, engine)
            .await
            .expect("serve_unix_socket");
        std::env::set_var("ARKHE_SAFETY_DAEMON_SOCKET", &sock_path);
        std::env::set_var("ARKHE_SAFETY_RECEIPT_VERIFYING_KEY_HEX", &daemon_vk_hex);

        let valid_env = build_scoped_dispatch_envelope(
            "agent-prod",
            "auth-dec-cp-02",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            2,
            2,
        );
        let (req_valid, ev3) =
            build_request_fixture(&signer, now, b"cp-req-001", Some(valid_env.clone()));
        let queue3 = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let admission3 = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store,
            min_policy_version: 2,
            evidence: ev3,
            queue: queue3.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let admit_res = admission3.admit_protected_work(&req_valid, now).await;
        std::env::remove_var("ARKHE_SAFETY_DAEMON_SOCKET");
        std::env::remove_var("ARKHE_SAFETY_RECEIPT_VERIFYING_KEY_HEX");
        server.abort();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&audit_path);

        let enqueued = admit_res.expect("envelope válido vinculado ao ator deve ser admitido");
        assert_eq!(enqueued.state, "READY");

        let jobs = queue3.list_jobs();
        assert_eq!(jobs.len(), 1);
        let job = &jobs[0];
        assert_eq!(
            job.payload.get("agi_protocol_envelope"),
            Some(&serde_json::to_value(&valid_env).unwrap()),
            "persisted_payload deve conter o envelope verificado sobrescrevendo qualquer valor forjado"
        );
        let expected_digest = FencedDispatchJob::compute_admission_digest(
            &job.tenant_id,
            &job.requested_by,
            job.operation_id,
            job.policy_digest,
            job.authorization_ref,
            &job.action,
            &job.scope,
            &job.required_channels,
            &job.payload,
        );
        assert_eq!(
            job.admission_digest, expected_digest,
            "admission_digest deve cobrir o persisted_payload já contendo agi_protocol_envelope"
        );
        let unverified_payload_digest = FencedDispatchJob::compute_admission_digest(
            &job.tenant_id,
            &job.requested_by,
            job.operation_id,
            job.policy_digest,
            job.authorization_ref,
            &job.action,
            &job.scope,
            &job.required_channels,
            &req_valid.payload,
        );
        assert_ne!(
            job.admission_digest, unverified_payload_digest,
            "admission_digest não pode ser calculado antes de incorporar o envelope verificado"
        );
    }

    struct TestNominalSafetyPlaneClient {
        signing_key: SigningKey,
    }

    impl TestNominalSafetyPlaneClient {
        fn new() -> Self {
            Self {
                signing_key: SigningKey::from_bytes(&[0x71u8; 32]),
            }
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
    }

    #[async_trait]
    impl arkhe_kernel::CapabilityChecker for TestNominalSafetyPlaneClient {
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
    impl arkhe_kernel::SafetyPlaneClient for TestNominalSafetyPlaneClient {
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

    #[tokio::test]
    async fn admission_digest_commits_to_agi_protocol_envelope() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let safety_client: Arc<dyn arkhe_kernel::SafetyPlaneClient> =
            Arc::new(TestNominalSafetyPlaneClient::new());
        let mut trust_store = TrustStore::new();
        trust_store.insert_signing("gov-key-1", &signer).unwrap();
        let now = unix_now();
        let now_ms = u64::try_from(now).unwrap() * 1_000;

        // 1. Envelope com ator divergente (canonical_agent_id != intent.requested_by) deve falhar fechado.
        let wrong_actor_env = arkhe_runtime_client::build_scoped_dispatch_envelope(
            "impostor-agent",
            "dec-cp-mismatch",
            "prod-api",
            "publish",
            "domain.cp.prod",
            now_ms,
            1,
            1,
        );
        let (bad_req, bad_ev) =
            build_request_fixture(&signer, now, b"req-cp-bad-actor", Some(wrong_actor_env));
        let bad_queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let bad_admission = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store: trust_store.clone(),
            min_policy_version: 2,
            evidence: bad_ev,
            queue: bad_queue.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let err = bad_admission
            .admit_protected_work_with_safety_client(&bad_req, now, safety_client.clone())
            .await
            .expect_err("ator divergente no envelope deve ser rejeitado");
        assert!(
            err.to_string().contains("ACTOR_IDENTITY_MISMATCH"),
            "erro deve citar ACTOR_IDENTITY_MISMATCH: {err}"
        );
        assert!(bad_queue.list_jobs().is_empty());

        // 2. Dois envelopes válidos distintos para a mesma requisição produzem admission_digest
        //    distintos e o digest enfileirado corresponde exatamente ao payload normalizado com o envelope.
        let env_a = arkhe_runtime_client::build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-cp-a",
            "prod-api",
            "publish",
            "domain.cp.prod",
            now_ms,
            1,
            1,
        );
        let env_b = arkhe_runtime_client::build_scoped_dispatch_envelope(
            "agent-prod",
            "dec-cp-b",
            "prod-api",
            "publish",
            "domain.cp.prod",
            now_ms,
            2,
            1,
        );

        let (req_a, ev_a) =
            build_request_fixture(&signer, now, b"req-cp-commit", Some(env_a.clone()));
        let queue_a = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let admission_a = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store: trust_store.clone(),
            min_policy_version: 2,
            evidence: ev_a,
            queue: queue_a.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let enqueued_a = admission_a
            .admit_protected_work_with_safety_client(&req_a, now, safety_client.clone())
            .await
            .expect("admissão com env_a deve suceder");

        let (req_b, ev_b) = build_request_fixture(&signer, now, b"req-cp-commit", Some(env_b));
        let queue_b = Arc::new(InMemoryBrokerDispatchEnqueue::default());
        let admission_b = ControlPlaneAdmission {
            tenant_id: "tenant-prod".into(),
            trust_store,
            min_policy_version: 2,
            evidence: ev_b,
            queue: queue_b.clone(),
            telemetry_verifying_key: Some(signer.verifying_key()),
            agi_protocol_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        };
        let enqueued_b = admission_b
            .admit_protected_work_with_safety_client(&req_b, now, safety_client)
            .await
            .expect("admissão com env_b deve suceder");

        assert_ne!(
            enqueued_a.admission_digest, enqueued_b.admission_digest,
            "admission_digest deve comprometer-se com agi_protocol_envelope"
        );

        let job_a = &queue_a.list_jobs()[0];
        assert_eq!(
            job_a.payload.get("agi_protocol_envelope"),
            Some(&serde_json::to_value(&env_a).unwrap()),
            "payload normalizado deve conter agi_protocol_envelope antes do digest"
        );
        let recomputed = FencedDispatchJob::compute_admission_digest(
            &job_a.tenant_id,
            &job_a.requested_by,
            job_a.operation_id,
            job_a.policy_digest,
            job_a.authorization_ref,
            &job_a.action,
            &job_a.scope,
            &job_a.required_channels,
            &job_a.payload,
        );
        assert_eq!(
            job_a.admission_digest, recomputed,
            "admission_digest deve coincidir com o payload normalizado contendo agi_protocol_envelope"
        );
    }
}
