//! Fenced dispatch queue consumer for the isolated broker daemon.
//!
//! Claims leased jobs using `FOR UPDATE SKIP LOCKED` and strictly monotonic
//! fencing tokens modeled on `20261022000016_preview_dispatch.sql` and
//! `20261211000020_broker_dispatch.sql`.

use arkhe_barrier::Channel;
use arkhe_core::Digest32;
use arkhe_runtime_client::{
    AgiProtocolDispatchEnvelope, AgiProtocolError, AgiProtocolRejectionCode,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::{collections::HashMap, sync::Mutex};
use uuid::Uuid;

/// Parse a channel name from a dispatch job into [`arkhe_barrier::Channel`].
pub fn parse_channel(name: &str) -> Result<Channel, String> {
    match name {
        "Network" => Ok(Channel::Network),
        "Filesystem" => Ok(Channel::Filesystem),
        "LocalIpc" => Ok(Channel::LocalIpc),
        "SharedMemory" => Ok(Channel::SharedMemory),
        other => Err(format!("unknown barrier channel: {other}")),
    }
}

/// A leased, fenced dispatch job claimed by the broker daemon.
#[derive(Debug, Clone)]
pub struct LeasedBrokerJob {
    pub tenant_id: String,
    pub requested_by: String,
    pub operation_id: Digest32,
    pub policy_digest: Digest32,
    pub authorization_ref: Digest32,
    pub action: String,
    pub scope: String,
    pub required_channels: Vec<Channel>,
    pub payload: Value,
    pub admission_digest: Digest32,
    pub fence: i64,
    pub attempts: i32,
    pub owner_token: Uuid,
}

impl LeasedBrokerJob {
    /// Extrai e desserializa de forma estrita (`deny_unknown_fields`) o contrato canônico
    /// [`AgiProtocolDispatchEnvelope`] transportado no payload do job cercado.
    pub fn extract_agi_protocol_envelope(
        &self,
    ) -> Result<Option<AgiProtocolDispatchEnvelope>, AgiProtocolError> {
        let Some(raw) = self.payload.get("agi_protocol_envelope") else {
            return Ok(None);
        };
        if raw.is_null() {
            return Ok(None);
        }
        serde_json::from_value::<AgiProtocolDispatchEnvelope>(raw.clone())
            .map(Some)
            .map_err(|err| {
                AgiProtocolError::new(
                    AgiProtocolRejectionCode::UnverifiedIdentityScope,
                    format!(
                        "AgiProtocolDispatchEnvelope malformado no job '{}': {err}",
                        self.operation_id.to_hex()
                    ),
                )
            })
    }
}

/// Terminal or intermediate outcome recorded for a leased job.
#[derive(Debug, Clone)]
pub enum BrokerJobOutcome {
    Succeeded { receipt: Vec<u8>, details: Value },
    Failed { reason: String },
    Uncertain { reason: String },
    Retry { reason: String },
}

/// An `UNCERTAIN` dispatch entry awaiting asynchronous reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncertainJob {
    pub tenant_id: String,
    pub requested_by: String,
    pub operation_id: Digest32,
    pub fence: i64,
    pub action: String,
    pub scope: String,
    pub payload: Value,
}

/// An escalated `manual_reconciliation_requests` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualEscalation {
    pub tenant_id: String,
    pub requested_by: String,
    pub operation_id: Digest32,
    pub fence: i64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSnapshot {
    pub state: String,
    pub fence: i64,
    pub attempts: i32,
    pub receipt: Option<Vec<u8>>,
    pub result: Option<Value>,
}

/// Storage abstraction for claiming, transitioning, and reconciling fenced broker jobs.
#[async_trait]
pub trait BrokerDispatchStore: Send + Sync {
    async fn claim(&self, lease_seconds: i32) -> Result<Option<LeasedBrokerJob>, String>;
    async fn mark_running(&self, job: &LeasedBrokerJob) -> Result<bool, String>;
    async fn finish(
        &self,
        job: &LeasedBrokerJob,
        outcome: BrokerJobOutcome,
    ) -> Result<bool, String>;
    async fn mark_uncertain_recovered(
        &self,
        requested_by: &str,
        operation_id: Digest32,
        fence: i64,
        reason: &str,
    ) -> Result<bool, String>;
    async fn list_uncertain(&self) -> Result<Vec<UncertainJob>, String>;
    async fn list_uncertain_limited(&self, limit: usize) -> Result<Vec<UncertainJob>, String> {
        let mut jobs = self.list_uncertain().await?;
        jobs.truncate(limit);
        Ok(jobs)
    }
    async fn reconcile_succeeded(&self, job: &UncertainJob, receipt: &[u8])
        -> Result<bool, String>;
    async fn reconcile_failed(&self, job: &UncertainJob, reason: &str) -> Result<bool, String>;
    async fn escalate_manual_reconciliation(
        &self,
        job: &UncertainJob,
        reason: &str,
    ) -> Result<(), String>;
    async fn list_manual_escalations(&self) -> Result<Vec<ManualEscalation>, String>;
    async fn snapshot(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<JobSnapshot>, String>;
}

/// Estado durável de uma reserva/liquidação no ledger de exposição AP2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLedgerEntryStatus {
    Reserved,
    Settled,
    Released,
}

impl RiskLedgerEntryStatus {
    fn from_db(raw: &str) -> Result<Self, RiskLedgerError> {
        match raw {
            "RESERVED" => Ok(Self::Reserved),
            "SETTLED" => Ok(Self::Settled),
            "RELEASED" => Ok(Self::Released),
            other => Err(RiskLedgerError::Storage(format!(
                "estado inválido em broker_ap2_risk_ledger: '{other}'"
            ))),
        }
    }
}

/// Registro auditado de reset explícito do circuit-breaker de drawdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrawdownResetAudit {
    pub tenant_id: String,
    pub channel_id: String,
    pub currency: String,
    pub operator_id: String,
    pub reason: String,
    pub reset_at_unix: i64,
    pub previous_drawdown_minor: u64,
}

/// Parâmetros para reserva atômica de exposição acumulada, velocidade e drawdown por canal/moeda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReservationRequest {
    pub tenant_id: String,
    pub requested_by: String,
    pub channel_id: String,
    pub currency: String,
    pub operation_id: Digest32,
    pub amount_minor: u64,
    pub max_cumulative_amount_minor: u64,
    pub max_tx_per_window: u32,
    pub max_drawdown_minor: u64,
    pub window_seconds: u64,
    pub now_unix: i64,
}

/// Resumo retornado após consulta ou reserva no [`PersistentRiskLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskExposureSnapshot {
    pub channel_id: String,
    pub currency: String,
    pub window_start_unix: i64,
    pub window_seconds: u64,
    pub reserved_minor: u64,
    pub settled_minor: u64,
    pub total_exposure_minor: u64,
    pub active_tx_count: u32,
    pub cumulative_drawdown_minor: u64,
    pub drawdown_halted: bool,
}

/// Erro fail-closed ao reservar ou atualizar exposição acumulada no [`PersistentRiskLedger`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RiskLedgerError {
    #[error("FAIL_CLOSED: cumulative spend/velocity ceiling exceeded (teto acumulado) no canal '{channel_id}' ({currency}): atual={current_exposure_minor}, solicitado={requested_minor}, limite={limit_minor}")]
    CumulativeCapExceeded {
        channel_id: String,
        currency: String,
        current_exposure_minor: u64,
        requested_minor: u64,
        limit_minor: u64,
    },
    #[error("FAIL_CLOSED: cumulative spend/velocity ceiling exceeded (velocidade) no canal '{channel_id}' ({currency}): tx_ativas={active_tx_count} >= max_tx_per_window={max_tx_per_window}")]
    VelocityExceeded {
        channel_id: String,
        currency: String,
        active_tx_count: u32,
        max_tx_per_window: u32,
    },
    #[error("FAIL_CLOSED: drawdown circuit-breaker halted channel '{channel_id}' currency '{currency}': {reason} (drawdown={cumulative_drawdown_minor}, limite={max_drawdown_minor})")]
    DrawdownHalted {
        channel_id: String,
        currency: String,
        cumulative_drawdown_minor: u64,
        max_drawdown_minor: u64,
        reason: String,
    },
    #[error("FAIL_CLOSED: requisição inválida para o ledger de risco AP2: {0}")]
    InvalidRequest(String),
    #[error("FAIL_CLOSED: falha de persistência no ledger de risco AP2: {0}")]
    Storage(String),
}

/// Contrato durável do ledger de exposição acumulada, velocidade e circuit-breaker de drawdown
/// por canal/moeda no store do `arkhe-broker-daemon` (mesmo store transacional da fila de reconciliação).
#[async_trait]
pub trait PersistentRiskLedger: Send + Sync {
    /// Reserva atomicamente `amount_minor` na janela ativa para `(tenant_id, channel_id, currency)`.
    ///
    /// - Idempotente para o mesmo `operation_id` já reservado ou liquidado com o mesmo valor.
    /// - Falha fechada com [`RiskLedgerError::DrawdownHalted`] quando o circuit-breaker está aberto
    ///   ou quando `drawdown_atual + amount_minor > max_drawdown_minor`.
    /// - Falha fechada com [`RiskLedgerError::VelocityExceeded`] quando
    ///   `tx_ativas_na_janela >= max_tx_per_window`.
    /// - Falha fechada com [`RiskLedgerError::CumulativeCapExceeded`] quando
    ///   `exposição_ativa + amount_minor > max_cumulative_amount_minor`.
    async fn reserve_exposure(
        &self,
        req: &RiskReservationRequest,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError>;

    /// Promove uma reserva `RESERVED` para `SETTLED` após confirmação do trilho de liquidação.
    async fn settle_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        rail_receipt_id: &str,
    ) -> Result<bool, RiskLedgerError>;

    /// Libera uma reserva `RESERVED` para `RELEASED` somente quando houver confirmação
    /// determinística de que o pagamento não foi executado.
    async fn release_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        reason: &str,
    ) -> Result<bool, RiskLedgerError>;

    /// Consulta a exposição acumulada ativa (`RESERVED + SETTLED`), velocidade e estado de drawdown na janela atual.
    async fn current_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        window_seconds: u64,
        now_unix: i64,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError>;

    /// Executa reset explícito e auditado do circuit-breaker de drawdown para `(tenant_id, channel_id, currency)`.
    async fn reset_drawdown_halt(
        &self,
        audit: &DrawdownResetAudit,
    ) -> Result<DrawdownResetAudit, RiskLedgerError>;

    /// Indica se `(tenant_id, channel_id, currency)` está em quarentena fail-closed por drawdown acumulado.
    async fn is_drawdown_halted(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<bool, RiskLedgerError>;

    /// Retorna o histórico auditado de resets explícitos de drawdown para `(tenant_id, channel_id, currency)`.
    async fn drawdown_reset_audits(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<Vec<DrawdownResetAudit>, RiskLedgerError>;
}

/// Calcula o início determinístico da janela fixa alinhada a `window_seconds`.
pub fn compute_risk_window_start(
    now_unix: i64,
    window_seconds: u64,
) -> Result<i64, RiskLedgerError> {
    if window_seconds == 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "window_seconds deve ser maior que zero".into(),
        ));
    }
    if now_unix < 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "now_unix não pode ser negativo".into(),
        ));
    }
    let window_i64 = i64::try_from(window_seconds)
        .map_err(|_| RiskLedgerError::InvalidRequest("window_seconds excede i64::MAX".into()))?;
    Ok(now_unix - now_unix.rem_euclid(window_i64))
}

fn normalize_currency(currency: &str) -> String {
    currency.trim().to_ascii_uppercase()
}

fn validate_reservation_request(req: &RiskReservationRequest) -> Result<i64, RiskLedgerError> {
    if req.tenant_id.trim().is_empty()
        || req.requested_by.trim().is_empty()
        || req.channel_id.trim().is_empty()
        || req.currency.trim().is_empty()
    {
        return Err(RiskLedgerError::InvalidRequest(
            "tenant_id, requested_by, channel_id e currency são obrigatórios".into(),
        ));
    }
    if req.amount_minor == 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "amount_minor deve ser maior que zero".into(),
        ));
    }
    if req.max_cumulative_amount_minor == 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "max_cumulative_amount_minor deve ser maior que zero".into(),
        ));
    }
    if req.max_tx_per_window == 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "max_tx_per_window deve ser maior que zero".into(),
        ));
    }
    if req.max_drawdown_minor == 0 {
        return Err(RiskLedgerError::InvalidRequest(
            "max_drawdown_minor deve ser maior que zero".into(),
        ));
    }
    compute_risk_window_start(req.now_unix, req.window_seconds)
}

/// PostgreSQL implementation backed by `broker_admissions`, `broker_daemon_dispatches`,
/// `broker_execution_events`, and `broker_reconciliation_escalations` /
/// `manual_reconciliation_requests` under `arkhe_broker_execute` + FORCE RLS.
pub struct PgBrokerDispatchStore {
    pool: PgPool,
    tenant_id: String,
}

impl PgBrokerDispatchStore {
    /// Configuração canônica do pool compatível com PgBouncer (`poolMode: transaction`).
    pub fn pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(8, std::time::Duration::from_secs(5))
    }

    pub async fn connect(url: &str, tenant_id: &str) -> Result<Self, String> {
        if tenant_id.trim().is_empty() {
            return Err("tenant_id is required".into());
        }
        let pool = Self::pool_config()
            .connect(url)
            .await
            .map_err(|_| "broker database unavailable".to_owned())?;
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| "broker role check failed".to_owned())?;
        if privileged {
            return Err("broker daemon refuses administrative database roles".into());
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
        .map_err(|_| "broker role check failed".to_owned())?;
        if privileged {
            return Err("broker daemon refuses administrative database roles".into());
        }
        Ok(Self {
            pool,
            tenant_id: tenant_id.to_owned(),
        })
    }

    async fn begin(&self) -> Result<Transaction<'_, Postgres>, String> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(tx)
    }

    async fn record_event(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        requested_by: &str,
        operation_id: &[u8],
        fence: i64,
        state: &str,
        details: Value,
    ) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO broker_execution_events(
                tenant_id, requested_by, operation_id, event_id, fence, state, details
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&self.tenant_id)
        .bind(requested_by)
        .bind(operation_id)
        .bind(next_execution_event_id())
        .bind(fence)
        .bind(state)
        .bind(details)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

fn next_execution_event_id() -> Uuid {
    Uuid::now_v7()
}

fn db_err(err: sqlx::Error) -> String {
    format!("broker database error: {err}")
}

fn to_digest32(raw: Vec<u8>, label: &str) -> Result<Digest32, String> {
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("invalid 32-byte digest for {label}"))?;
    Ok(Digest32(arr))
}

#[async_trait]
impl BrokerDispatchStore for PgBrokerDispatchStore {
    async fn claim(&self, lease_seconds: i32) -> Result<Option<LeasedBrokerJob>, String> {
        if !(10..=300).contains(&lease_seconds) {
            return Err("lease_seconds must be within 10..=300".into());
        }
        let mut tx = self.begin().await?;

        // Expired RUNNING leases may have dispatched an external effect:
        // transition them to UNCERTAIN (never auto-reclaim!) and batch-record
        // audit events in a single writeable CTE round-trip.
        sqlx::query(
            "WITH expired AS (
                 UPDATE broker_daemon_dispatches
                 SET state = CASE WHEN state = 'RUNNING' THEN 'UNCERTAIN' ELSE 'DEAD' END,
                     owner_token = NULL,
                     lease_until = NULL,
                     result = '\"lease expired\"'::jsonb,
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND state IN ('LEASED', 'RUNNING')
                   AND lease_until <= statement_timestamp()
                   AND (state = 'RUNNING' OR (state = 'LEASED' AND attempts >= 3))
                 RETURNING tenant_id, requested_by, operation_id, fence, state
             )
             INSERT INTO broker_execution_events(
                 tenant_id, requested_by, operation_id, event_id, fence, state, details
             )
             SELECT tenant_id, requested_by, operation_id, gen_random_uuid(), fence, state,
                    '{\"reason\":\"lease expired; requires reconciliation\"}'::jsonb
             FROM expired",
        )
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        // Claim the next eligible job with FOR UPDATE SKIP LOCKED.
        let candidate = sqlx::query(
            "SELECT requested_by, operation_id
             FROM broker_daemon_dispatches
             WHERE tenant_id = arkhe_assert_tenant()
               AND attempts < 3
               AND available_at <= statement_timestamp()
               AND (state IN ('READY', 'RETRY') OR (state = 'LEASED' AND lease_until <= statement_timestamp()))
             ORDER BY available_at, operation_id
             FOR UPDATE SKIP LOCKED
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let Some(row) = candidate else {
            tx.commit().await.map_err(db_err)?;
            return Ok(None);
        };
        let requested_by: String = row.get("requested_by");
        let op_raw: Vec<u8> = row.get("operation_id");
        // uuidv4-allow: security-token (token opaco de lease/fencing não usado como PK B-Tree)
        let owner_token = Uuid::new_v4();

        let leased = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = 'LEASED',
                 attempts = attempts + 1,
                 fence = fence + 1,
                 owner_token = $3,
                 lease_until = clock_timestamp() + make_interval(secs => $4),
                 updated_at = clock_timestamp(),
                 result = NULL
             WHERE requested_by = $1 AND operation_id = $2
             RETURNING fence, attempts",
        )
        .bind(&requested_by)
        .bind(&op_raw)
        .bind(owner_token)
        .bind(f64::from(lease_seconds))
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        let fence: i64 = leased.get("fence");
        let attempts: i32 = leased.get("attempts");

        let adm = sqlx::query(
            "SELECT policy_digest, authorization_ref, action, scope, required_channels, payload, admission_digest
             FROM broker_admissions
             WHERE requested_by = $1 AND operation_id = $2",
        )
        .bind(&requested_by)
        .bind(&op_raw)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        let channel_names: Vec<String> = serde_json::from_value(adm.get("required_channels"))
            .map_err(|e| format!("corrupt required_channels: {e}"))?;
        let mut required_channels = Vec::with_capacity(channel_names.len());
        for name in channel_names {
            required_channels.push(parse_channel(&name)?);
        }

        self.record_event(
            &mut tx,
            &requested_by,
            &op_raw,
            fence,
            "LEASED",
            json!({"attempt": attempts}),
        )
        .await?;

        tx.commit().await.map_err(db_err)?;

        Ok(Some(LeasedBrokerJob {
            tenant_id: self.tenant_id.clone(),
            requested_by,
            operation_id: to_digest32(op_raw, "operation_id")?,
            policy_digest: to_digest32(adm.get("policy_digest"), "policy_digest")?,
            authorization_ref: to_digest32(adm.get("authorization_ref"), "authorization_ref")?,
            action: adm.get("action"),
            scope: adm.get("scope"),
            required_channels,
            payload: adm.get("payload"),
            admission_digest: to_digest32(adm.get("admission_digest"), "admission_digest")?,
            fence,
            attempts,
            owner_token,
        }))
    }

    async fn mark_running(&self, job: &LeasedBrokerJob) -> Result<bool, String> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = 'RUNNING', updated_at = clock_timestamp()
             WHERE requested_by = $1 AND operation_id = $2
               AND owner_token = $3 AND fence = $4
               AND state = 'LEASED' AND lease_until > clock_timestamp()",
        )
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.owner_token)
        .bind(job.fence)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 1 {
            self.record_event(
                &mut tx,
                &job.requested_by,
                job.operation_id.0.as_slice(),
                job.fence,
                "RUNNING",
                json!({"action": job.action, "scope": job.scope}),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(n == 1)
    }

    async fn finish(
        &self,
        job: &LeasedBrokerJob,
        outcome: BrokerJobOutcome,
    ) -> Result<bool, String> {
        let (state, details, receipt, retry) = match outcome {
            BrokerJobOutcome::Succeeded { receipt, details } => {
                ("SUCCEEDED", details, Some(receipt), false)
            }
            BrokerJobOutcome::Failed { reason } => {
                ("FAILED", json!({"reason": reason}), None, false)
            }
            BrokerJobOutcome::Uncertain { reason } => {
                ("UNCERTAIN", json!({"reason": reason}), None, false)
            }
            BrokerJobOutcome::Retry { reason } => (
                if job.attempts >= 3 { "DEAD" } else { "RETRY" },
                json!({"reason": reason}),
                None,
                job.attempts < 3,
            ),
        };
        let delay = if retry {
            f64::from(1 << job.attempts)
        } else {
            0.0
        };
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = $5,
                 owner_token = NULL,
                 lease_until = NULL,
                 available_at = clock_timestamp() + make_interval(secs => $6),
                 result = $7,
                 receipt = $8,
                 updated_at = clock_timestamp()
             WHERE requested_by = $1 AND operation_id = $2
               AND owner_token = $3 AND fence = $4
               AND state IN ('LEASED', 'RUNNING')",
        )
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.owner_token)
        .bind(job.fence)
        .bind(state)
        .bind(delay)
        .bind(&details)
        .bind(receipt.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 1 {
            self.record_event(
                &mut tx,
                &job.requested_by,
                job.operation_id.0.as_slice(),
                job.fence,
                state,
                details,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(n == 1)
    }

    async fn mark_uncertain_recovered(
        &self,
        requested_by: &str,
        operation_id: Digest32,
        fence: i64,
        reason: &str,
    ) -> Result<bool, String> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = 'UNCERTAIN',
                 owner_token = NULL,
                 lease_until = NULL,
                 result = $4,
                 updated_at = clock_timestamp()
             WHERE requested_by = $1 AND operation_id = $2
               AND fence = $3 AND state IN ('LEASED', 'RUNNING')",
        )
        .bind(requested_by)
        .bind(operation_id.0.as_slice())
        .bind(fence)
        .bind(json!({"reason": reason}))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 1 {
            self.record_event(
                &mut tx,
                requested_by,
                operation_id.0.as_slice(),
                fence,
                "UNCERTAIN",
                json!({"reason": reason, "source": "startup_state_recovery"}),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(n == 1)
    }

    async fn list_uncertain(&self) -> Result<Vec<UncertainJob>, String> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query(
            "SELECT d.requested_by, d.operation_id, d.fence, a.action, a.scope, a.payload
             FROM broker_daemon_dispatches d
             JOIN broker_admissions a
               ON a.tenant_id = d.tenant_id
              AND a.requested_by = d.requested_by
              AND a.operation_id = d.operation_id
             LEFT JOIN broker_reconciliation_escalations e
               ON e.tenant_id = d.tenant_id
              AND e.requested_by = d.requested_by
              AND e.operation_id = d.operation_id
             WHERE d.state = 'UNCERTAIN' AND e.operation_id IS NULL
             ORDER BY d.updated_at ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(UncertainJob {
                tenant_id: self.tenant_id.clone(),
                requested_by: row.get("requested_by"),
                operation_id: to_digest32(row.get("operation_id"), "operation_id")?,
                fence: row.get("fence"),
                action: row.get("action"),
                scope: row.get("scope"),
                payload: row.get("payload"),
            });
        }
        Ok(out)
    }

    async fn list_uncertain_limited(&self, limit: usize) -> Result<Vec<UncertainJob>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut tx = self.begin().await?;
        let rows = sqlx::query(
            "SELECT d.requested_by, d.operation_id, d.fence, a.action, a.scope, a.payload
             FROM broker_daemon_dispatches d
             JOIN broker_admissions a
               ON a.tenant_id = d.tenant_id
              AND a.requested_by = d.requested_by
              AND a.operation_id = d.operation_id
             LEFT JOIN broker_reconciliation_escalations e
               ON e.tenant_id = d.tenant_id
              AND e.requested_by = d.requested_by
              AND e.operation_id = d.operation_id
             WHERE d.state = 'UNCERTAIN' AND e.operation_id IS NULL
             ORDER BY d.updated_at ASC
             LIMIT $1",
        )
        .bind(limit_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(UncertainJob {
                tenant_id: self.tenant_id.clone(),
                requested_by: row.get("requested_by"),
                operation_id: to_digest32(row.get("operation_id"), "operation_id")?,
                fence: row.get("fence"),
                action: row.get("action"),
                scope: row.get("scope"),
                payload: row.get("payload"),
            });
        }
        Ok(out)
    }

    async fn reconcile_succeeded(
        &self,
        job: &UncertainJob,
        receipt: &[u8],
    ) -> Result<bool, String> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = 'SUCCEEDED',
                 fence = fence + 1,
                 receipt = $4,
                 result = $5,
                 updated_at = clock_timestamp()
             WHERE requested_by = $1 AND operation_id = $2
               AND fence = $3 AND state = 'UNCERTAIN'",
        )
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.fence)
        .bind(receipt)
        .bind(json!({"reconciled": true, "outcome": "confirmed_completed"}))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 1 {
            let settled_rows = sqlx::query(
                "UPDATE broker_ap2_risk_ledger
                 SET status = 'SETTLED',
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND operation_id = $1
                   AND status = 'RESERVED'
                 RETURNING channel_id, currency",
            )
            .bind(job.operation_id.0.as_slice())
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;

            for row in settled_rows {
                let channel_id: String = row.get("channel_id");
                let currency: String = row.get("currency");
                sqlx::query(
                    "UPDATE broker_ap2_risk_channel_state
                     SET halted = CASE
                             WHEN drawdown_halt_threshold_minor > 0
                                  AND cumulative_drawdown_minor >= drawdown_halt_threshold_minor
                             THEN true
                             ELSE halted
                         END,
                         halt_reason = CASE
                             WHEN drawdown_halt_threshold_minor > 0
                                  AND cumulative_drawdown_minor >= drawdown_halt_threshold_minor
                                  AND halt_reason IS NULL
                             THEN format(
                                 'cumulative drawdown %s reached drawdown_halt_threshold_minor %s',
                                 cumulative_drawdown_minor,
                                 drawdown_halt_threshold_minor
                             )
                             ELSE halt_reason
                         END,
                         updated_at = clock_timestamp()
                     WHERE tenant_id = arkhe_assert_tenant()
                       AND channel_id = $1
                       AND currency = $2",
                )
                .bind(&channel_id)
                .bind(&currency)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }

            self.record_event(
                &mut tx,
                &job.requested_by,
                job.operation_id.0.as_slice(),
                job.fence + 1,
                "SUCCEEDED",
                json!({"reconciled": true}),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(n == 1)
    }

    async fn reconcile_failed(&self, job: &UncertainJob, reason: &str) -> Result<bool, String> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "UPDATE broker_daemon_dispatches
             SET state = 'FAILED',
                 fence = fence + 1,
                 result = $4,
                 updated_at = clock_timestamp()
             WHERE requested_by = $1 AND operation_id = $2
               AND fence = $3 AND state = 'UNCERTAIN'",
        )
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.fence)
        .bind(json!({"reconciled": true, "reason": reason}))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 1 {
            let released_rows = sqlx::query(
                "UPDATE broker_ap2_risk_ledger
                 SET status = 'RELEASED',
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND operation_id = $1
                   AND status = 'RESERVED'
                 RETURNING channel_id, currency, amount_minor",
            )
            .bind(job.operation_id.0.as_slice())
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;

            for row in released_rows {
                let channel_id: String = row.get("channel_id");
                let currency: String = row.get("currency");
                let amount_minor: i64 = row.get("amount_minor");
                sqlx::query(
                    "UPDATE broker_ap2_risk_channel_state
                     SET cumulative_drawdown_minor = GREATEST(0, cumulative_drawdown_minor - $3),
                         updated_at = clock_timestamp()
                     WHERE tenant_id = arkhe_assert_tenant()
                       AND channel_id = $1
                       AND currency = $2",
                )
                .bind(&channel_id)
                .bind(&currency)
                .bind(amount_minor)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }

            self.record_event(
                &mut tx,
                &job.requested_by,
                job.operation_id.0.as_slice(),
                job.fence + 1,
                "FAILED",
                json!({"reconciled": true, "reason": reason}),
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(n == 1)
    }

    async fn escalate_manual_reconciliation(
        &self,
        job: &UncertainJob,
        reason: &str,
    ) -> Result<(), String> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO broker_reconciliation_escalations(
                tenant_id, requested_by, operation_id, fence, reason
             ) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT DO NOTHING",
        )
        .bind(&self.tenant_id)
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(job.fence)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        // Also insert into manual_reconciliation_requests when a corresponding
        // operation_journal entry exists.
        let _ = sqlx::query(
            "INSERT INTO manual_reconciliation_requests(
                tenant_id, requested_by, operation_id, reason
             ) SELECT $1, $2, $3, $4
               WHERE EXISTS (
                 SELECT 1 FROM operation_journal
                 WHERE tenant_id = $1 AND requested_by = $2 AND operation_id = $3
               )
             ON CONFLICT DO NOTHING",
        )
        .bind(&self.tenant_id)
        .bind(&job.requested_by)
        .bind(job.operation_id.0.as_slice())
        .bind(reason)
        .execute(&mut *tx)
        .await;

        self.record_event(
            &mut tx,
            &job.requested_by,
            job.operation_id.0.as_slice(),
            job.fence,
            "ESCALATED_MANUAL_RECONCILIATION",
            json!({"reason": reason}),
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn list_manual_escalations(&self) -> Result<Vec<ManualEscalation>, String> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query(
            "SELECT requested_by, operation_id, fence, reason
             FROM broker_reconciliation_escalations
             ORDER BY created_at ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ManualEscalation {
                tenant_id: self.tenant_id.clone(),
                requested_by: row.get("requested_by"),
                operation_id: to_digest32(row.get("operation_id"), "operation_id")?,
                fence: row.get("fence"),
                reason: row.get("reason"),
            });
        }
        Ok(out)
    }

    async fn snapshot(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<JobSnapshot>, String> {
        let mut tx = self.begin().await?;
        let row = sqlx::query(
            "SELECT state, fence, attempts, receipt, result
             FROM broker_daemon_dispatches
             WHERE requested_by = $1 AND operation_id = $2",
        )
        .bind(requested_by)
        .bind(operation_id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(row.map(|r| JobSnapshot {
            state: r.get("state"),
            fence: r.get("fence"),
            attempts: r.get("attempts"),
            receipt: r.get("receipt"),
            result: r.get("result"),
        }))
    }
}

#[async_trait]
impl PersistentRiskLedger for PgBrokerDispatchStore {
    async fn reserve_exposure(
        &self,
        req: &RiskReservationRequest,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError> {
        let window_start_unix = validate_reservation_request(req)?;
        if req.tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{}' diverge do store do broker '{}'",
                req.tenant_id, self.tenant_id
            )));
        }
        let currency = normalize_currency(&req.currency);
        let amount_i64 = i64::try_from(req.amount_minor)
            .map_err(|_| RiskLedgerError::InvalidRequest("amount_minor excede i64::MAX".into()))?;
        let max_drawdown_i64 = i64::try_from(req.max_drawdown_minor).map_err(|_| {
            RiskLedgerError::InvalidRequest("max_drawdown_minor excede i64::MAX".into())
        })?;
        let window_i64 = i64::try_from(req.window_seconds).map_err(|_| {
            RiskLedgerError::InvalidRequest("window_seconds excede i64::MAX".into())
        })?;

        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;

        // Serializa reservas concorrentes por (tenant_id, channel_id, currency) na mesma transação.
        let lock_key = format!("{}:{}:{}", self.tenant_id, req.channel_id, currency);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        // Garante linha de estado durável de drawdown/halt e bloqueia para atualização.
        sqlx::query(
            "INSERT INTO broker_ap2_risk_channel_state(
                tenant_id, channel_id, currency, cumulative_drawdown_minor, drawdown_halt_threshold_minor, halted
             ) VALUES ($1, $2, $3, 0, $4, false)
             ON CONFLICT (tenant_id, channel_id, currency) DO NOTHING",
        )
        .bind(&self.tenant_id)
        .bind(&req.channel_id)
        .bind(&currency)
        .bind(max_drawdown_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let state_row = sqlx::query(
            "SELECT cumulative_drawdown_minor, halted, halt_reason
             FROM broker_ap2_risk_channel_state
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
             FOR UPDATE",
        )
        .bind(&req.channel_id)
        .bind(&currency)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let current_drawdown_i64: i64 = state_row.get("cumulative_drawdown_minor");
        let mut cumulative_drawdown_minor = u64::try_from(current_drawdown_i64).map_err(|_| {
            RiskLedgerError::Storage("drawdown negativo em broker_ap2_risk_channel_state".into())
        })?;
        let mut drawdown_halted: bool = state_row.get("halted");
        let existing_halt_reason: Option<String> = state_row.get("halt_reason");

        let existing = sqlx::query(
            "SELECT amount_minor, status, window_start_unix
             FROM broker_ap2_risk_ledger
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
               AND operation_id = $3",
        )
        .bind(&req.channel_id)
        .bind(&currency)
        .bind(req.operation_id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let mut target_window_start = window_start_unix;
        if let Some(row) = existing {
            let existing_amount_i64: i64 = row.get("amount_minor");
            let existing_status = RiskLedgerEntryStatus::from_db(row.get("status"))?;
            let existing_window_start: i64 = row.get("window_start_unix");
            if existing_status == RiskLedgerEntryStatus::Released {
                return Err(RiskLedgerError::InvalidRequest(format!(
                    "operation_id {} já foi liberada (RELEASED) e não pode ser reutilizada",
                    req.operation_id.to_hex()
                )));
            }
            if existing_amount_i64 != amount_i64 {
                return Err(RiskLedgerError::InvalidRequest(format!(
                    "operation_id {} já registrada com amount_minor={existing_amount_i64}, divergindo de {}",
                    req.operation_id.to_hex(),
                    req.amount_minor
                )));
            }
            target_window_start = existing_window_start;
        } else {
            if drawdown_halted {
                let reason = existing_halt_reason
                    .unwrap_or_else(|| "drawdown circuit-breaker active".into());
                return Err(RiskLedgerError::DrawdownHalted {
                    channel_id: req.channel_id.clone(),
                    currency,
                    cumulative_drawdown_minor,
                    max_drawdown_minor: req.max_drawdown_minor,
                    reason,
                });
            }

            let projected_drawdown = cumulative_drawdown_minor.checked_add(req.amount_minor);
            if projected_drawdown.is_none_or(|projected| projected > req.max_drawdown_minor) {
                let projected_val = cumulative_drawdown_minor.saturating_add(req.amount_minor);
                let reason = format!(
                    "projected drawdown {projected_val} exceeds drawdown_halt_threshold_minor {}",
                    req.max_drawdown_minor
                );
                sqlx::query(
                    "UPDATE broker_ap2_risk_channel_state
                     SET halted = true,
                         halt_reason = $3,
                         drawdown_halt_threshold_minor = $4,
                         updated_at = clock_timestamp()
                     WHERE tenant_id = arkhe_assert_tenant()
                       AND channel_id = $1
                       AND currency = $2",
                )
                .bind(&req.channel_id)
                .bind(&currency)
                .bind(&reason)
                .bind(max_drawdown_i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
                tx.commit()
                    .await
                    .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
                return Err(RiskLedgerError::DrawdownHalted {
                    channel_id: req.channel_id.clone(),
                    currency,
                    cumulative_drawdown_minor,
                    max_drawdown_minor: req.max_drawdown_minor,
                    reason,
                });
            }
            let projected_drawdown = projected_drawdown.unwrap();
            let projected_drawdown_i64 = i64::try_from(projected_drawdown).map_err(|_| {
                RiskLedgerError::Storage("drawdown acumulado excede i64::MAX".into())
            })?;

            let (reserved_i64, settled_i64, tx_count_i64): (i64, i64, i64) = sqlx::query_as(
                "SELECT
                    COALESCE(SUM(CASE WHEN status = 'RESERVED' THEN amount_minor ELSE 0 END), 0)::bigint,
                    COALESCE(SUM(CASE WHEN status = 'SETTLED' THEN amount_minor ELSE 0 END), 0)::bigint,
                    COUNT(*)::bigint
                 FROM broker_ap2_risk_ledger
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND channel_id = $1
                   AND currency = $2
                   AND window_start_unix = $3
                   AND window_seconds = $4
                   AND status IN ('RESERVED', 'SETTLED')",
            )
            .bind(&req.channel_id)
            .bind(&currency)
            .bind(window_start_unix)
            .bind(window_i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

            let active_tx_count = u32::try_from(tx_count_i64).unwrap_or(u32::MAX);
            if active_tx_count >= req.max_tx_per_window {
                return Err(RiskLedgerError::VelocityExceeded {
                    channel_id: req.channel_id.clone(),
                    currency,
                    active_tx_count,
                    max_tx_per_window: req.max_tx_per_window,
                });
            }

            let reserved_u64 = u64::try_from(reserved_i64).map_err(|_| {
                RiskLedgerError::Storage("soma negativa de reservas no ledger de risco".into())
            })?;
            let settled_u64 = u64::try_from(settled_i64).map_err(|_| {
                RiskLedgerError::Storage("soma negativa de liquidações no ledger de risco".into())
            })?;
            let current_exposure = reserved_u64.checked_add(settled_u64).ok_or_else(|| {
                RiskLedgerError::Storage("overflow de exposição acumulada".into())
            })?;
            let projected = current_exposure.checked_add(req.amount_minor);
            if projected.is_none() || projected.unwrap() > req.max_cumulative_amount_minor {
                return Err(RiskLedgerError::CumulativeCapExceeded {
                    channel_id: req.channel_id.clone(),
                    currency,
                    current_exposure_minor: current_exposure,
                    requested_minor: req.amount_minor,
                    limit_minor: req.max_cumulative_amount_minor,
                });
            }

            sqlx::query(
                "INSERT INTO broker_ap2_risk_ledger(
                    tenant_id, channel_id, currency, operation_id, requested_by,
                    amount_minor, status, window_start_unix, window_seconds
                 ) VALUES ($1, $2, $3, $4, $5, $6, 'RESERVED', $7, $8)",
            )
            .bind(&self.tenant_id)
            .bind(&req.channel_id)
            .bind(&currency)
            .bind(req.operation_id.0.as_slice())
            .bind(&req.requested_by)
            .bind(amount_i64)
            .bind(window_start_unix)
            .bind(window_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

            sqlx::query(
                "UPDATE broker_ap2_risk_channel_state
                 SET cumulative_drawdown_minor = $3,
                     drawdown_halt_threshold_minor = $4,
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND channel_id = $1
                   AND currency = $2",
            )
            .bind(&req.channel_id)
            .bind(&currency)
            .bind(projected_drawdown_i64)
            .bind(max_drawdown_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

            cumulative_drawdown_minor = projected_drawdown;
            drawdown_halted = false;
        }

        let (reserved_i64, settled_i64, tx_count_i64): (i64, i64, i64) = sqlx::query_as(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'RESERVED' THEN amount_minor ELSE 0 END), 0)::bigint,
                COALESCE(SUM(CASE WHEN status = 'SETTLED' THEN amount_minor ELSE 0 END), 0)::bigint,
                COUNT(*)::bigint
             FROM broker_ap2_risk_ledger
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
               AND window_start_unix = $3
               AND window_seconds = $4
               AND status IN ('RESERVED', 'SETTLED')",
        )
        .bind(&req.channel_id)
        .bind(&currency)
        .bind(target_window_start)
        .bind(window_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let reserved_minor = u64::try_from(reserved_i64).unwrap_or(0);
        let settled_minor = u64::try_from(settled_i64).unwrap_or(0);
        let active_tx_count = u32::try_from(tx_count_i64).unwrap_or(u32::MAX);
        Ok(RiskExposureSnapshot {
            channel_id: req.channel_id.clone(),
            currency,
            window_start_unix: target_window_start,
            window_seconds: req.window_seconds,
            reserved_minor,
            settled_minor,
            total_exposure_minor: reserved_minor.saturating_add(settled_minor),
            active_tx_count,
            cumulative_drawdown_minor,
            drawdown_halted,
        })
    }

    async fn settle_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        rail_receipt_id: &str,
    ) -> Result<bool, RiskLedgerError> {
        if tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{tenant_id}' diverge do store do broker '{}'",
                self.tenant_id
            )));
        }
        let currency = normalize_currency(currency);
        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let n = sqlx::query(
            "UPDATE broker_ap2_risk_ledger
             SET status = 'SETTLED',
                 rail_receipt_id = $4,
                 updated_at = clock_timestamp()
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
               AND operation_id = $3
               AND status = 'RESERVED'",
        )
        .bind(channel_id)
        .bind(&currency)
        .bind(operation_id.0.as_slice())
        .bind(rail_receipt_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?
        .rows_affected();
        if n == 1 {
            sqlx::query(
                "UPDATE broker_ap2_risk_channel_state
                 SET halted = CASE
                         WHEN drawdown_halt_threshold_minor > 0
                              AND cumulative_drawdown_minor >= drawdown_halt_threshold_minor
                         THEN true
                         ELSE halted
                     END,
                     halt_reason = CASE
                         WHEN drawdown_halt_threshold_minor > 0
                              AND cumulative_drawdown_minor >= drawdown_halt_threshold_minor
                              AND halt_reason IS NULL
                         THEN format(
                             'cumulative drawdown %s reached drawdown_halt_threshold_minor %s',
                             cumulative_drawdown_minor,
                             drawdown_halt_threshold_minor
                         )
                         ELSE halt_reason
                     END,
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND channel_id = $1
                   AND currency = $2",
            )
            .bind(channel_id)
            .bind(&currency)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        }
        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        Ok(n == 1)
    }

    async fn release_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        _reason: &str,
    ) -> Result<bool, RiskLedgerError> {
        if tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{tenant_id}' diverge do store do broker '{}'",
                self.tenant_id
            )));
        }
        let currency = normalize_currency(currency);
        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let released_rows = if !channel_id.trim().is_empty() && !currency.is_empty() {
            sqlx::query(
                "UPDATE broker_ap2_risk_ledger
                 SET status = 'RELEASED',
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND channel_id = $1
                   AND currency = $2
                   AND operation_id = $3
                   AND status = 'RESERVED'
                 RETURNING channel_id, currency, amount_minor",
            )
            .bind(channel_id)
            .bind(&currency)
            .bind(operation_id.0.as_slice())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?
        } else {
            sqlx::query(
                "UPDATE broker_ap2_risk_ledger
                 SET status = 'RELEASED',
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND operation_id = $1
                   AND status = 'RESERVED'
                 RETURNING channel_id, currency, amount_minor",
            )
            .bind(operation_id.0.as_slice())
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?
        };
        for row in &released_rows {
            let rel_channel: String = row.get("channel_id");
            let rel_currency: String = row.get("currency");
            let amount_minor: i64 = row.get("amount_minor");
            sqlx::query(
                "UPDATE broker_ap2_risk_channel_state
                 SET cumulative_drawdown_minor = GREATEST(0, cumulative_drawdown_minor - $3),
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND channel_id = $1
                   AND currency = $2",
            )
            .bind(&rel_channel)
            .bind(&rel_currency)
            .bind(amount_minor)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        }
        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        Ok(!released_rows.is_empty())
    }

    async fn current_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        window_seconds: u64,
        now_unix: i64,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError> {
        if tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{tenant_id}' diverge do store do broker '{}'",
                self.tenant_id
            )));
        }
        let currency = normalize_currency(currency);
        let window_start_unix = compute_risk_window_start(now_unix, window_seconds)?;
        let window_i64 = i64::try_from(window_seconds).map_err(|_| {
            RiskLedgerError::InvalidRequest("window_seconds excede i64::MAX".into())
        })?;
        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let (reserved_i64, settled_i64, tx_count_i64): (i64, i64, i64) = sqlx::query_as(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'RESERVED' THEN amount_minor ELSE 0 END), 0)::bigint,
                COALESCE(SUM(CASE WHEN status = 'SETTLED' THEN amount_minor ELSE 0 END), 0)::bigint,
                COUNT(*)::bigint
             FROM broker_ap2_risk_ledger
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
               AND window_start_unix = $3
               AND window_seconds = $4
               AND status IN ('RESERVED', 'SETTLED')",
        )
        .bind(channel_id)
        .bind(&currency)
        .bind(window_start_unix)
        .bind(window_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let state_row = sqlx::query(
            "SELECT cumulative_drawdown_minor, halted
             FROM broker_ap2_risk_channel_state
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2",
        )
        .bind(channel_id)
        .bind(&currency)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let reserved_minor = u64::try_from(reserved_i64).unwrap_or(0);
        let settled_minor = u64::try_from(settled_i64).unwrap_or(0);
        let active_tx_count = u32::try_from(tx_count_i64).unwrap_or(u32::MAX);
        let (cumulative_drawdown_minor, drawdown_halted) = match state_row {
            Some(row) => (
                u64::try_from(row.get::<i64, _>("cumulative_drawdown_minor")).unwrap_or(0),
                row.get::<bool, _>("halted"),
            ),
            None => (0, false),
        };
        Ok(RiskExposureSnapshot {
            channel_id: channel_id.to_owned(),
            currency,
            window_start_unix,
            window_seconds,
            reserved_minor,
            settled_minor,
            total_exposure_minor: reserved_minor.saturating_add(settled_minor),
            active_tx_count,
            cumulative_drawdown_minor,
            drawdown_halted,
        })
    }

    async fn reset_drawdown_halt(
        &self,
        audit: &DrawdownResetAudit,
    ) -> Result<DrawdownResetAudit, RiskLedgerError> {
        if audit.tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{}' diverge do store do broker '{}'",
                audit.tenant_id, self.tenant_id
            )));
        }
        let operator = audit.operator_id.trim();
        let reason = audit.reason.trim();
        let currency = normalize_currency(&audit.currency);
        if audit.channel_id.trim().is_empty()
            || currency.is_empty()
            || operator.is_empty()
            || reason.is_empty()
        {
            return Err(RiskLedgerError::InvalidRequest(
                "drawdown quarantine reset requires non-empty channel_id, currency, operator_id and reason".into(),
            ));
        }

        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let lock_key = format!("{}:{}:{}", self.tenant_id, audit.channel_id, currency);
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        sqlx::query(
            "INSERT INTO broker_ap2_risk_channel_state(
                tenant_id, channel_id, currency, cumulative_drawdown_minor, drawdown_halt_threshold_minor, halted
             ) VALUES ($1, $2, $3, 0, 0, false)
             ON CONFLICT (tenant_id, channel_id, currency) DO NOTHING",
        )
        .bind(&self.tenant_id)
        .bind(&audit.channel_id)
        .bind(&currency)
        .execute(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let prev_i64: i64 = sqlx::query_scalar(
            "SELECT cumulative_drawdown_minor
             FROM broker_ap2_risk_channel_state
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
             FOR UPDATE",
        )
        .bind(&audit.channel_id)
        .bind(&currency)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        sqlx::query(
            "UPDATE broker_ap2_risk_channel_state
             SET cumulative_drawdown_minor = 0,
                 halted = false,
                 halt_reason = NULL,
                 updated_at = clock_timestamp()
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2",
        )
        .bind(&audit.channel_id)
        .bind(&currency)
        .execute(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        sqlx::query(
            "INSERT INTO broker_ap2_risk_drawdown_resets(
                tenant_id, channel_id, currency, operator_id, reason, reset_at_unix, previous_drawdown_minor
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&self.tenant_id)
        .bind(&audit.channel_id)
        .bind(&currency)
        .bind(operator)
        .bind(reason)
        .bind(audit.reset_at_unix)
        .bind(prev_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        Ok(DrawdownResetAudit {
            tenant_id: self.tenant_id.clone(),
            channel_id: audit.channel_id.clone(),
            currency,
            operator_id: operator.to_owned(),
            reason: reason.to_owned(),
            reset_at_unix: audit.reset_at_unix,
            previous_drawdown_minor: u64::try_from(prev_i64).unwrap_or(0),
        })
    }

    async fn is_drawdown_halted(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<bool, RiskLedgerError> {
        if tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{tenant_id}' diverge do store do broker '{}'",
                self.tenant_id
            )));
        }
        let currency = normalize_currency(currency);
        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let halted: Option<bool> = sqlx::query_scalar(
            "SELECT halted
             FROM broker_ap2_risk_channel_state
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2",
        )
        .bind(channel_id)
        .bind(&currency)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        Ok(halted.unwrap_or(false))
    }

    async fn drawdown_reset_audits(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<Vec<DrawdownResetAudit>, RiskLedgerError> {
        if tenant_id != self.tenant_id {
            return Err(RiskLedgerError::InvalidRequest(format!(
                "tenant_id '{tenant_id}' diverge do store do broker '{}'",
                self.tenant_id
            )));
        }
        let currency = normalize_currency(currency);
        let mut tx = self.begin().await.map_err(RiskLedgerError::Storage)?;
        let rows = sqlx::query(
            "SELECT operator_id, reason, reset_at_unix, previous_drawdown_minor
             FROM broker_ap2_risk_drawdown_resets
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
             ORDER BY id ASC",
        )
        .bind(channel_id)
        .bind(&currency)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;
        tx.commit()
            .await
            .map_err(|e| RiskLedgerError::Storage(db_err(e)))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DrawdownResetAudit {
                tenant_id: self.tenant_id.clone(),
                channel_id: channel_id.to_owned(),
                currency: currency.clone(),
                operator_id: row.get("operator_id"),
                reason: row.get("reason"),
                reset_at_unix: row.get("reset_at_unix"),
                previous_drawdown_minor: u64::try_from(
                    row.get::<i64, _>("previous_drawdown_minor"),
                )
                .unwrap_or(0),
            });
        }
        Ok(out)
    }
}

/// Deterministic in-memory fenced dispatch store mirroring the exact PostgreSQL
/// state machine (`READY -> LEASED -> RUNNING -> SUCCEEDED/FAILED/UNCERTAIN`,
/// monotonic fencing, and `manual_reconciliation_requests` escalations) for
/// end-to-end integration tests without requiring a live PostgreSQL instance.
#[derive(Default)]
pub struct InMemoryBrokerDispatchStore {
    inner: Mutex<InMemoryInner>,
}

#[derive(Default)]
struct InMemoryInner {
    jobs: HashMap<(String, Digest32), StoredJob>,
    escalations: HashMap<(String, Digest32), ManualEscalation>,
    risk_ledger: HashMap<(String, String, String, Digest32), StoredRiskEntry>,
    risk_channel_states: HashMap<(String, String, String), StoredChannelRiskState>,
    drawdown_reset_audits: HashMap<(String, String, String), Vec<DrawdownResetAudit>>,
}

#[derive(Default, Clone)]
struct StoredChannelRiskState {
    cumulative_drawdown_minor: u64,
    drawdown_halt_threshold_minor: u64,
    halted: bool,
    halt_reason: Option<String>,
}

#[derive(Clone)]
struct StoredRiskEntry {
    tenant_id: String,
    channel_id: String,
    currency: String,
    operation_id: Digest32,
    amount_minor: u64,
    status: RiskLedgerEntryStatus,
    window_start_unix: i64,
    window_seconds: u64,
    rail_receipt_id: Option<String>,
}

#[derive(Clone)]
struct StoredJob {
    tenant_id: String,
    requested_by: String,
    operation_id: Digest32,
    policy_digest: Digest32,
    authorization_ref: Digest32,
    action: String,
    scope: String,
    required_channels: Vec<Channel>,
    payload: Value,
    admission_digest: Digest32,
    state: String,
    fence: i64,
    attempts: i32,
    owner_token: Option<Uuid>,
    receipt: Option<Vec<u8>>,
    result: Option<Value>,
}

impl InMemoryBrokerDispatchStore {
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_ready(
        &self,
        tenant_id: impl Into<String>,
        requested_by: impl Into<String>,
        operation_id: Digest32,
        policy_digest: Digest32,
        authorization_ref: Digest32,
        action: impl Into<String>,
        scope: impl Into<String>,
        required_channels: Vec<Channel>,
        payload: Value,
        admission_digest: Digest32,
    ) {
        let requested_by = requested_by.into();
        let mut guard = self.inner.lock().unwrap();
        guard.jobs.insert(
            (requested_by.clone(), operation_id),
            StoredJob {
                tenant_id: tenant_id.into(),
                requested_by,
                operation_id,
                policy_digest,
                authorization_ref,
                action: action.into(),
                scope: scope.into(),
                required_channels,
                payload,
                admission_digest,
                state: "READY".into(),
                fence: 0,
                attempts: 0,
                owner_token: None,
                receipt: None,
                result: None,
            },
        );
    }

    /// Enfileira diretamente um [`arkhe_runtime::control_plane::FencedDispatchJob`] canônico,
    /// propagando `agi_protocol_envelope` no payload para consumo pelo `BrokerDaemon`.
    pub fn enqueue_fenced_job(
        &self,
        job: &arkhe_runtime::control_plane::FencedDispatchJob,
    ) -> Result<(), String> {
        let mut channels = Vec::with_capacity(job.required_channels.len());
        for name in &job.required_channels {
            channels.push(parse_channel(name)?);
        }
        let mut payload = job.payload.clone();
        if let Some(ref envelope) = job.agi_protocol_envelope {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "agi_protocol_envelope".to_owned(),
                    serde_json::to_value(envelope).map_err(|e| e.to_string())?,
                );
            }
        }
        self.enqueue_ready(
            job.tenant_id.clone(),
            job.requested_by.clone(),
            job.operation_id,
            job.policy_digest,
            job.authorization_ref,
            job.action.clone(),
            job.scope.clone(),
            channels,
            payload,
            job.admission_digest,
        );
        Ok(())
    }
}

#[async_trait]
impl BrokerDispatchStore for InMemoryBrokerDispatchStore {
    async fn claim(&self, lease_seconds: i32) -> Result<Option<LeasedBrokerJob>, String> {
        if !(10..=300).contains(&lease_seconds) {
            return Err("lease_seconds must be within 10..=300".into());
        }
        let mut guard = self.inner.lock().unwrap();
        let key = guard
            .jobs
            .iter()
            .filter(|(_, j)| j.attempts < 3 && matches!(j.state.as_str(), "READY" | "RETRY"))
            .map(|(k, _)| k.clone())
            .next();
        let Some(key) = key else {
            return Ok(None);
        };
        let job = guard.jobs.get_mut(&key).unwrap();
        job.state = "LEASED".into();
        job.attempts += 1;
        job.fence += 1;
        // uuidv4-allow: security-token (token opaco de lease/fencing não usado como PK B-Tree)
        let owner = Uuid::new_v4();
        job.owner_token = Some(owner);
        Ok(Some(LeasedBrokerJob {
            tenant_id: job.tenant_id.clone(),
            requested_by: job.requested_by.clone(),
            operation_id: job.operation_id,
            policy_digest: job.policy_digest,
            authorization_ref: job.authorization_ref,
            action: job.action.clone(),
            scope: job.scope.clone(),
            required_channels: job.required_channels.clone(),
            payload: job.payload.clone(),
            admission_digest: job.admission_digest,
            fence: job.fence,
            attempts: job.attempts,
            owner_token: owner,
        }))
    }

    async fn mark_running(&self, job: &LeasedBrokerJob) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard
            .jobs
            .get_mut(&(job.requested_by.clone(), job.operation_id))
        else {
            return Ok(false);
        };
        if stored.state == "LEASED"
            && stored.fence == job.fence
            && stored.owner_token == Some(job.owner_token)
        {
            stored.state = "RUNNING".into();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn finish(
        &self,
        job: &LeasedBrokerJob,
        outcome: BrokerJobOutcome,
    ) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard
            .jobs
            .get_mut(&(job.requested_by.clone(), job.operation_id))
        else {
            return Ok(false);
        };
        if stored.fence != job.fence
            || stored.owner_token != Some(job.owner_token)
            || !matches!(stored.state.as_str(), "LEASED" | "RUNNING")
        {
            return Ok(false);
        }
        match outcome {
            BrokerJobOutcome::Succeeded { receipt, details } => {
                if stored.state != "RUNNING" {
                    return Ok(false);
                }
                stored.state = "SUCCEEDED".into();
                stored.receipt = Some(receipt);
                stored.result = Some(details);
            }
            BrokerJobOutcome::Failed { reason } => {
                stored.state = "FAILED".into();
                stored.result = Some(json!({"reason": reason}));
            }
            BrokerJobOutcome::Uncertain { reason } => {
                stored.state = "UNCERTAIN".into();
                stored.result = Some(json!({"reason": reason}));
            }
            BrokerJobOutcome::Retry { reason } => {
                if stored.state != "LEASED" {
                    return Ok(false);
                }
                stored.state = if stored.attempts >= 3 {
                    "DEAD".into()
                } else {
                    "RETRY".into()
                };
                stored.result = Some(json!({"reason": reason}));
            }
        }
        stored.owner_token = None;
        Ok(true)
    }

    async fn mark_uncertain_recovered(
        &self,
        requested_by: &str,
        operation_id: Digest32,
        fence: i64,
        reason: &str,
    ) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard.jobs.get_mut(&(requested_by.to_owned(), operation_id)) else {
            return Ok(false);
        };
        if stored.fence == fence && matches!(stored.state.as_str(), "LEASED" | "RUNNING") {
            stored.state = "UNCERTAIN".into();
            stored.owner_token = None;
            stored.result = Some(json!({"reason": reason}));
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn list_uncertain(&self) -> Result<Vec<UncertainJob>, String> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .jobs
            .iter()
            .filter(|(k, j)| j.state == "UNCERTAIN" && !guard.escalations.contains_key(*k))
            .map(|(_, j)| UncertainJob {
                tenant_id: j.tenant_id.clone(),
                requested_by: j.requested_by.clone(),
                operation_id: j.operation_id,
                fence: j.fence,
                action: j.action.clone(),
                scope: j.scope.clone(),
                payload: j.payload.clone(),
            })
            .collect())
    }

    async fn reconcile_succeeded(
        &self,
        job: &UncertainJob,
        receipt: &[u8],
    ) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard
            .jobs
            .get_mut(&(job.requested_by.clone(), job.operation_id))
        else {
            return Ok(false);
        };
        if stored.state == "UNCERTAIN" && stored.fence == job.fence {
            stored.state = "SUCCEEDED".into();
            stored.fence += 1;
            stored.receipt = Some(receipt.to_vec());
            stored.result = Some(json!({"reconciled": true, "outcome": "confirmed_completed"}));
            let mut settled_channels: Vec<(String, String, String)> = Vec::new();
            for entry in guard.risk_ledger.values_mut() {
                if entry.tenant_id == job.tenant_id
                    && entry.operation_id == job.operation_id
                    && entry.status == RiskLedgerEntryStatus::Reserved
                {
                    entry.status = RiskLedgerEntryStatus::Settled;
                    settled_channels.push((
                        entry.tenant_id.clone(),
                        entry.channel_id.clone(),
                        entry.currency.clone(),
                    ));
                }
            }
            for ch_key in settled_channels {
                if let Some(state) = guard.risk_channel_states.get_mut(&ch_key) {
                    if state.drawdown_halt_threshold_minor > 0
                        && state.cumulative_drawdown_minor >= state.drawdown_halt_threshold_minor
                    {
                        state.halted = true;
                        if state.halt_reason.is_none() {
                            state.halt_reason = Some(format!(
                                "cumulative drawdown {} reached drawdown_halt_threshold_minor {}",
                                state.cumulative_drawdown_minor,
                                state.drawdown_halt_threshold_minor
                            ));
                        }
                    }
                }
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn reconcile_failed(&self, job: &UncertainJob, reason: &str) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard
            .jobs
            .get_mut(&(job.requested_by.clone(), job.operation_id))
        else {
            return Ok(false);
        };
        if stored.state == "UNCERTAIN" && stored.fence == job.fence {
            stored.state = "FAILED".into();
            stored.fence += 1;
            stored.result = Some(json!({"reconciled": true, "reason": reason}));
            let mut released_entries: Vec<(String, String, String, u64)> = Vec::new();
            for entry in guard.risk_ledger.values_mut() {
                if entry.tenant_id == job.tenant_id
                    && entry.operation_id == job.operation_id
                    && entry.status == RiskLedgerEntryStatus::Reserved
                {
                    entry.status = RiskLedgerEntryStatus::Released;
                    released_entries.push((
                        entry.tenant_id.clone(),
                        entry.channel_id.clone(),
                        entry.currency.clone(),
                        entry.amount_minor,
                    ));
                }
            }
            for (tenant_id, channel_id, currency, amount_minor) in released_entries {
                if let Some(state) = guard
                    .risk_channel_states
                    .get_mut(&(tenant_id, channel_id, currency))
                {
                    state.cumulative_drawdown_minor =
                        state.cumulative_drawdown_minor.saturating_sub(amount_minor);
                }
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn escalate_manual_reconciliation(
        &self,
        job: &UncertainJob,
        reason: &str,
    ) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap();
        guard
            .escalations
            .entry((job.requested_by.clone(), job.operation_id))
            .or_insert_with(|| ManualEscalation {
                tenant_id: job.tenant_id.clone(),
                requested_by: job.requested_by.clone(),
                operation_id: job.operation_id,
                fence: job.fence,
                reason: reason.to_owned(),
            });
        Ok(())
    }

    async fn list_manual_escalations(&self) -> Result<Vec<ManualEscalation>, String> {
        let guard = self.inner.lock().unwrap();
        Ok(guard.escalations.values().cloned().collect())
    }

    async fn snapshot(
        &self,
        requested_by: &str,
        operation_id: Digest32,
    ) -> Result<Option<JobSnapshot>, String> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .jobs
            .get(&(requested_by.to_owned(), operation_id))
            .map(|j| JobSnapshot {
                state: j.state.clone(),
                fence: j.fence,
                attempts: j.attempts,
                receipt: j.receipt.clone(),
                result: j.result.clone(),
            }))
    }
}

impl InMemoryBrokerDispatchStore {
    fn summarize_risk_window(
        inner: &InMemoryInner,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        window_start_unix: i64,
        window_seconds: u64,
    ) -> RiskExposureSnapshot {
        let mut reserved_minor = 0u64;
        let mut settled_minor = 0u64;
        let mut active_tx_count = 0u32;
        for entry in inner.risk_ledger.values() {
            if entry.tenant_id == tenant_id
                && entry.channel_id == channel_id
                && entry.currency == currency
                && entry.window_start_unix == window_start_unix
                && entry.window_seconds == window_seconds
            {
                match entry.status {
                    RiskLedgerEntryStatus::Reserved => {
                        reserved_minor = reserved_minor.saturating_add(entry.amount_minor);
                        active_tx_count = active_tx_count.saturating_add(1);
                    }
                    RiskLedgerEntryStatus::Settled => {
                        settled_minor = settled_minor.saturating_add(entry.amount_minor);
                        active_tx_count = active_tx_count.saturating_add(1);
                    }
                    RiskLedgerEntryStatus::Released => {}
                }
            }
        }
        let state = inner.risk_channel_states.get(&(
            tenant_id.to_owned(),
            channel_id.to_owned(),
            currency.to_owned(),
        ));
        RiskExposureSnapshot {
            channel_id: channel_id.to_owned(),
            currency: currency.to_owned(),
            window_start_unix,
            window_seconds,
            reserved_minor,
            settled_minor,
            total_exposure_minor: reserved_minor.saturating_add(settled_minor),
            active_tx_count,
            cumulative_drawdown_minor: state.map_or(0, |s| s.cumulative_drawdown_minor),
            drawdown_halted: state.is_some_and(|s| s.halted),
        }
    }
}

#[async_trait]
impl PersistentRiskLedger for InMemoryBrokerDispatchStore {
    async fn reserve_exposure(
        &self,
        req: &RiskReservationRequest,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError> {
        let window_start_unix = validate_reservation_request(req)?;
        let currency = normalize_currency(&req.currency);
        let mut guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        let key = (
            req.tenant_id.clone(),
            req.channel_id.clone(),
            currency.clone(),
            req.operation_id,
        );
        if let Some(existing) = guard.risk_ledger.get(&key) {
            if existing.status == RiskLedgerEntryStatus::Released {
                return Err(RiskLedgerError::InvalidRequest(format!(
                    "operation_id {} já foi liberada (RELEASED) e não pode ser reutilizada",
                    req.operation_id.to_hex()
                )));
            }
            if existing.amount_minor != req.amount_minor {
                return Err(RiskLedgerError::InvalidRequest(format!(
                    "operation_id {} já registrada com amount_minor={}, divergindo de {}",
                    req.operation_id.to_hex(),
                    existing.amount_minor,
                    req.amount_minor
                )));
            }
            let existing_window = existing.window_start_unix;
            let existing_window_secs = existing.window_seconds;
            return Ok(Self::summarize_risk_window(
                &guard,
                &req.tenant_id,
                &req.channel_id,
                &currency,
                existing_window,
                existing_window_secs,
            ));
        }

        let ch_key = (
            req.tenant_id.clone(),
            req.channel_id.clone(),
            currency.clone(),
        );
        {
            let state = guard.risk_channel_states.entry(ch_key.clone()).or_default();
            if state.halted {
                let reason = state
                    .halt_reason
                    .clone()
                    .unwrap_or_else(|| "drawdown circuit-breaker active".into());
                return Err(RiskLedgerError::DrawdownHalted {
                    channel_id: req.channel_id.clone(),
                    currency,
                    cumulative_drawdown_minor: state.cumulative_drawdown_minor,
                    max_drawdown_minor: req.max_drawdown_minor,
                    reason,
                });
            }
            let projected_drawdown = state
                .cumulative_drawdown_minor
                .checked_add(req.amount_minor);
            if projected_drawdown.is_none_or(|projected| projected > req.max_drawdown_minor) {
                let projected_val = state
                    .cumulative_drawdown_minor
                    .saturating_add(req.amount_minor);
                let reason = format!(
                    "projected drawdown {projected_val} exceeds drawdown_halt_threshold_minor {}",
                    req.max_drawdown_minor
                );
                state.halted = true;
                state.halt_reason = Some(reason.clone());
                state.drawdown_halt_threshold_minor = req.max_drawdown_minor;
                return Err(RiskLedgerError::DrawdownHalted {
                    channel_id: req.channel_id.clone(),
                    currency,
                    cumulative_drawdown_minor: state.cumulative_drawdown_minor,
                    max_drawdown_minor: req.max_drawdown_minor,
                    reason,
                });
            }
        }

        let current = Self::summarize_risk_window(
            &guard,
            &req.tenant_id,
            &req.channel_id,
            &currency,
            window_start_unix,
            req.window_seconds,
        );
        if current.active_tx_count >= req.max_tx_per_window {
            return Err(RiskLedgerError::VelocityExceeded {
                channel_id: req.channel_id.clone(),
                currency,
                active_tx_count: current.active_tx_count,
                max_tx_per_window: req.max_tx_per_window,
            });
        }

        let projected = current.total_exposure_minor.checked_add(req.amount_minor);
        if projected.is_none() || projected.unwrap() > req.max_cumulative_amount_minor {
            return Err(RiskLedgerError::CumulativeCapExceeded {
                channel_id: req.channel_id.clone(),
                currency,
                current_exposure_minor: current.total_exposure_minor,
                requested_minor: req.amount_minor,
                limit_minor: req.max_cumulative_amount_minor,
            });
        }

        guard.risk_ledger.insert(
            key,
            StoredRiskEntry {
                tenant_id: req.tenant_id.clone(),
                channel_id: req.channel_id.clone(),
                currency: currency.clone(),
                operation_id: req.operation_id,
                amount_minor: req.amount_minor,
                status: RiskLedgerEntryStatus::Reserved,
                window_start_unix,
                window_seconds: req.window_seconds,
                rail_receipt_id: None,
            },
        );
        let state = guard.risk_channel_states.entry(ch_key).or_default();
        state.cumulative_drawdown_minor = state
            .cumulative_drawdown_minor
            .saturating_add(req.amount_minor);
        state.drawdown_halt_threshold_minor = req.max_drawdown_minor;

        Ok(Self::summarize_risk_window(
            &guard,
            &req.tenant_id,
            &req.channel_id,
            &currency,
            window_start_unix,
            req.window_seconds,
        ))
    }

    async fn settle_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        rail_receipt_id: &str,
    ) -> Result<bool, RiskLedgerError> {
        let currency = normalize_currency(currency);
        let mut guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        let key = (
            tenant_id.to_owned(),
            channel_id.to_owned(),
            currency.clone(),
            operation_id,
        );
        let Some(entry) = guard.risk_ledger.get_mut(&key) else {
            return Ok(false);
        };
        if entry.status == RiskLedgerEntryStatus::Reserved {
            entry.status = RiskLedgerEntryStatus::Settled;
            entry.rail_receipt_id = Some(rail_receipt_id.to_owned());
            if let Some(state) = guard.risk_channel_states.get_mut(&(
                tenant_id.to_owned(),
                channel_id.to_owned(),
                currency,
            )) {
                if state.drawdown_halt_threshold_minor > 0
                    && state.cumulative_drawdown_minor >= state.drawdown_halt_threshold_minor
                {
                    state.halted = true;
                    if state.halt_reason.is_none() {
                        state.halt_reason = Some(format!(
                            "cumulative drawdown {} reached drawdown_halt_threshold_minor {}",
                            state.cumulative_drawdown_minor, state.drawdown_halt_threshold_minor
                        ));
                    }
                }
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn release_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        operation_id: Digest32,
        _reason: &str,
    ) -> Result<bool, RiskLedgerError> {
        let currency = normalize_currency(currency);
        let mut guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        let mut released: Vec<(String, String, u64)> = Vec::new();
        if !channel_id.trim().is_empty() && !currency.is_empty() {
            let key = (
                tenant_id.to_owned(),
                channel_id.to_owned(),
                currency,
                operation_id,
            );
            if let Some(entry) = guard.risk_ledger.get_mut(&key) {
                if entry.status == RiskLedgerEntryStatus::Reserved {
                    entry.status = RiskLedgerEntryStatus::Released;
                    released.push((
                        entry.channel_id.clone(),
                        entry.currency.clone(),
                        entry.amount_minor,
                    ));
                }
            }
        } else {
            for entry in guard.risk_ledger.values_mut() {
                if entry.tenant_id == tenant_id
                    && entry.operation_id == operation_id
                    && entry.status == RiskLedgerEntryStatus::Reserved
                {
                    entry.status = RiskLedgerEntryStatus::Released;
                    released.push((
                        entry.channel_id.clone(),
                        entry.currency.clone(),
                        entry.amount_minor,
                    ));
                }
            }
        }
        for (rel_channel, rel_currency, amount_minor) in &released {
            if let Some(state) = guard.risk_channel_states.get_mut(&(
                tenant_id.to_owned(),
                rel_channel.clone(),
                rel_currency.clone(),
            )) {
                state.cumulative_drawdown_minor = state
                    .cumulative_drawdown_minor
                    .saturating_sub(*amount_minor);
            }
        }
        Ok(!released.is_empty())
    }

    async fn current_exposure(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
        window_seconds: u64,
        now_unix: i64,
    ) -> Result<RiskExposureSnapshot, RiskLedgerError> {
        let currency = normalize_currency(currency);
        let window_start_unix = compute_risk_window_start(now_unix, window_seconds)?;
        let guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        Ok(Self::summarize_risk_window(
            &guard,
            tenant_id,
            channel_id,
            &currency,
            window_start_unix,
            window_seconds,
        ))
    }

    async fn reset_drawdown_halt(
        &self,
        audit: &DrawdownResetAudit,
    ) -> Result<DrawdownResetAudit, RiskLedgerError> {
        let operator = audit.operator_id.trim();
        let reason = audit.reason.trim();
        let currency = normalize_currency(&audit.currency);
        if audit.tenant_id.trim().is_empty()
            || audit.channel_id.trim().is_empty()
            || currency.is_empty()
            || operator.is_empty()
            || reason.is_empty()
        {
            return Err(RiskLedgerError::InvalidRequest(
                "drawdown quarantine reset requires non-empty tenant_id, channel_id, currency, operator_id and reason".into(),
            ));
        }
        let mut guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        let ch_key = (
            audit.tenant_id.clone(),
            audit.channel_id.clone(),
            currency.clone(),
        );
        let state = guard.risk_channel_states.entry(ch_key.clone()).or_default();
        let persisted = DrawdownResetAudit {
            tenant_id: audit.tenant_id.clone(),
            channel_id: audit.channel_id.clone(),
            currency,
            operator_id: operator.to_owned(),
            reason: reason.to_owned(),
            reset_at_unix: audit.reset_at_unix,
            previous_drawdown_minor: state.cumulative_drawdown_minor,
        };
        state.halted = false;
        state.halt_reason = None;
        state.cumulative_drawdown_minor = 0;
        guard
            .drawdown_reset_audits
            .entry(ch_key)
            .or_default()
            .push(persisted.clone());
        Ok(persisted)
    }

    async fn is_drawdown_halted(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<bool, RiskLedgerError> {
        let currency = normalize_currency(currency);
        let guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        Ok(guard
            .risk_channel_states
            .get(&(tenant_id.to_owned(), channel_id.to_owned(), currency))
            .is_some_and(|s| s.halted))
    }

    async fn drawdown_reset_audits(
        &self,
        tenant_id: &str,
        channel_id: &str,
        currency: &str,
    ) -> Result<Vec<DrawdownResetAudit>, RiskLedgerError> {
        let currency = normalize_currency(currency);
        let guard = self.inner.lock().map_err(|_| {
            RiskLedgerError::Storage("mutex do InMemoryBrokerDispatchStore envenenado".into())
        })?;
        Ok(guard
            .drawdown_reset_audits
            .get(&(tenant_id.to_owned(), channel_id.to_owned(), currency))
            .cloned()
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod pgbouncer_pool_tests {
    use super::*;

    #[test]
    fn pg_pool_config_disables_statement_cache_for_pgbouncer() {
        let cfg = PgBrokerDispatchStore::pool_config();
        assert_eq!(cfg.statement_cache_capacity, 0);
        let opts = cfg
            .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development)
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgBrokerDispatchStore deve desabilitar statement_cache_capacity para PgBouncer, obtido: {opts:?}"
        );
    }

    #[test]
    fn execution_event_id_uses_uuid_v7_for_btree_pk() {
        let id = next_execution_event_id();
        assert_eq!(
            id.get_version_num(),
            7,
            "broker_execution_events.event_id deve usar UUIDv7 para evitar fragmentação de B-Tree"
        );
    }
}
