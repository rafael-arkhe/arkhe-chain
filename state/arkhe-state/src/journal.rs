//! Fenced PostgreSQL dispatch journal resume state.
//!
//! Reads operational dispatch slots from `broker_dispatches` under `arkhe_read`
//! and FORCE RLS tenant isolation so interrupted workers recover active fenced
//! state without re-executing committed or uncertain effects.

use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tx(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchStatus {
    Uncertain,
    Completed,
    ReconciliationRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedDispatchRecord {
    pub caller: String,
    pub operation_id: [u8; 32],
    pub binding_digest: [u8; 32],
    pub fence: Tx,
    pub status: DispatchStatus,
    pub has_receipt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalResumeState {
    pub tenant_id: String,
    pub highest_fence: Tx,
    pub active: Vec<FencedDispatchRecord>,
    pub completed_operations: Vec<(String, [u8; 32])>,
}

impl JournalResumeState {
    /// Returns `true` if `(caller, operation_id)` is already `COMPLETED`,
    /// `UNCERTAIN`, or `RECONCILIATION_REQUIRED` and MUST NOT be re-executed
    /// blindly on worker recovery.
    pub fn should_skip_execution(&self, caller: &str, operation_id: &[u8; 32]) -> bool {
        self.active
            .iter()
            .any(|r| r.caller == caller && &r.operation_id == operation_id)
            || self
                .completed_operations
                .iter()
                .any(|(c, op)| c == caller && op == operation_id)
    }

    /// Returns active `UNCERTAIN` dispatches that require bounded upstream
    /// status probing or manual reconciliation.
    pub fn uncertain_dispatches(&self) -> impl Iterator<Item = &FencedDispatchRecord> {
        self.active
            .iter()
            .filter(|r| r.status == DispatchStatus::Uncertain)
    }
}

/// Read active fenced dispatch state for `tenant_id` from PostgreSQL under
/// least-privilege `arkhe_read` and FORCE RLS tenant scoping.
pub async fn load_fenced_journal_state(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<JournalResumeState, String> {
    if tenant_id.trim().is_empty() {
        return Err("tenant_id is required for journal resume".into());
    }
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

    let rows = sqlx::query(
        "SELECT caller, operation_id, binding_digest, fence, status, (receipt IS NOT NULL) AS has_receipt
         FROM broker_dispatches
         WHERE tenant_id = $1
         ORDER BY fence ASC, created_at ASC",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;

    let mut highest_fence = 0u64;
    let mut active = Vec::new();
    let mut completed_operations = Vec::new();

    for row in rows {
        let caller: String = row.try_get("caller").map_err(|e| e.to_string())?;
        let op_bytes: Vec<u8> = row.try_get("operation_id").map_err(|e| e.to_string())?;
        let binding_bytes: Vec<u8> = row.try_get("binding_digest").map_err(|e| e.to_string())?;
        let fence_raw: i64 = row.try_get("fence").map_err(|e| e.to_string())?;
        let status_raw: String = row.try_get("status").map_err(|e| e.to_string())?;
        let has_receipt: bool = row.try_get("has_receipt").map_err(|e| e.to_string())?;

        let operation_id: [u8; 32] = op_bytes
            .try_into()
            .map_err(|_| "operation_id must be 32 bytes".to_string())?;
        let binding_digest: [u8; 32] = binding_bytes
            .try_into()
            .map_err(|_| "binding_digest must be 32 bytes".to_string())?;
        let fence = u64::try_from(fence_raw)
            .map_err(|_| format!("negative dispatch fence: {fence_raw}"))?;
        if fence > highest_fence {
            highest_fence = fence;
        }

        let status = match status_raw.as_str() {
            "UNCERTAIN" => DispatchStatus::Uncertain,
            "COMPLETED" => DispatchStatus::Completed,
            "RECONCILIATION_REQUIRED" => DispatchStatus::ReconciliationRequired,
            other => return Err(format!("unknown broker dispatch status: {other}")),
        };

        if status == DispatchStatus::Completed {
            completed_operations.push((caller, operation_id));
        } else {
            active.push(FencedDispatchRecord {
                caller,
                operation_id,
                binding_digest,
                fence: Tx(fence),
                status,
                has_receipt,
            });
        }
    }

    Ok(JournalResumeState {
        tenant_id: tenant_id.to_string(),
        highest_fence: Tx(highest_fence),
        active,
        completed_operations,
    })
}

pub async fn load_fenced_journal_state_from_url(
    url: &str,
    tenant_id: &str,
) -> Result<JournalResumeState, String> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await
        .map_err(|e| e.to_string())?;
    let result = load_fenced_journal_state(&pool, tenant_id).await;
    pool.close().await;
    result
}
