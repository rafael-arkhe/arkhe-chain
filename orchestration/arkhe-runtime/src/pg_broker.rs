//! Multi-node PostgreSQL implementation of `arkhe_kernel::broker::DispatchJournal`.
//!
//! Uses `arkhe-sql` transaction-local tenant binding (`set_tenant`) with
//! `FORCE ROW LEVEL SECURITY` and the restricted `arkhe_broker` role.
//! Rejects login roles with superuser, bypassrls, createrole, or createdb privileges.
use crate::effect_ledger::{validate_effect_transition, EffectLedgerState};
use crate::readiness_barrier::PostCrashReconciliationSource;
use arkhe_core::Digest32;
use arkhe_kernel::{
    broker::{AsyncDispatchJournal, DispatchJournal, Reservation},
    kill_switch_model::{
        decide_complete, decide_reserve, decide_toggle, evaluate_kill_switch, CompleteOutcome,
        ObservedKillSwitch, ReserveOutcome, SlotState, ToggleOutcome,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::{collections::HashMap, sync::Mutex};
use tokio::runtime::Handle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgInitialKillSwitchMode {
    /// Conservative fail-closed startup: initializes `engaged = 1` until an
    /// authenticated operator explicitly disengages it.
    Halted,
    /// Permissive initial mode (`engaged = 0`) for controlled test fixtures.
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgGlobalKillSwitchState {
    pub engaged: bool,
    pub reason: String,
    pub updated_by: String,
    pub updated_at_ns: i64,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgKillSwitchAuditEntry {
    pub seq: i64,
    pub epoch: u64,
    pub engaged: bool,
    pub operator: String,
    pub reason: String,
    pub updated_at_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgDispatchSlot {
    pub caller: String,
    pub operation_id: Digest32,
    pub binding_digest: Digest32,
    pub fence: u64,
    pub status: String,
    pub receipt: Option<Vec<u8>>,
    pub reconciliation_reason: Option<String>,
}

fn format_kill_switch_error(reason: &str) -> String {
    if reason.trim().is_empty() {
        "kill_switch_engaged".into()
    } else {
        format!("kill_switch_engaged: {reason}")
    }
}

pub struct PgDispatchJournal {
    pool: PgPool,
    tenant: String,
    handle: Handle,
    owners: Mutex<HashMap<(String, Digest32), uuid::Uuid>>,
}

impl PgDispatchJournal {
    /// Configuração canônica do pool compatível com PgBouncer (`poolMode: transaction`).
    pub fn pool_config() -> arkhe_sql::pool::PgPoolConfig {
        arkhe_sql::pool::PgPoolConfig::from_env_or_defaults(8, std::time::Duration::from_secs(5))
    }

    /// Connects to PostgreSQL using a restricted login role (no superuser,
    /// no bypassrls, no createrole, no createdb) and initializes the tenant's
    /// singleton kill-switch row if it does not yet exist.
    pub async fn connect(
        url: &str,
        tenant: &str,
        initial_mode: PgInitialKillSwitchMode,
    ) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let pool = Self::pool_config()
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        Self::from_pool(pool, tenant, initial_mode).await
    }

    /// Wraps an existing pool after verifying role privileges and schema access.
    pub async fn from_pool(
        pool: PgPool,
        tenant: &str,
        initial_mode: PgInitialKillSwitchMode,
    ) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .map_err(|e| e.to_string())?;
        if privileged {
            return Err(
                "broker database role must not have administrative or RLS-bypass privileges".into(),
            );
        }

        let journal = Self {
            pool,
            tenant: tenant.to_owned(),
            handle: Handle::current(),
            owners: Mutex::new(HashMap::new()),
        };
        journal.ensure_kill_switch_initialized(initial_mode).await?;
        Ok(journal)
    }

    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn begin_broker_tx(&self) -> Result<Transaction<'_, Postgres>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_broker")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        Ok(tx)
    }

    async fn ensure_kill_switch_initialized(
        &self,
        initial_mode: PgInitialKillSwitchMode,
    ) -> Result<(), String> {
        let mut tx = self.begin_broker_tx().await?;
        let (engaged, reason, operator) = match initial_mode {
            PgInitialKillSwitchMode::Halted => (true, "initial_conservative_halt", "system:init"),
            PgInitialKillSwitchMode::Open => (false, "", ""),
        };
        let inserted = sqlx::query(
            "INSERT INTO broker_global_kill_switch
               (tenant_id, engaged, reason, updated_by, updated_at_ns, epoch)
             VALUES ($1, $2, $3, $4, 0, 0)
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(engaged)
        .bind(reason)
        .bind(operator)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if inserted.rows_affected() == 1 && initial_mode == PgInitialKillSwitchMode::Halted {
            sqlx::query(
                "INSERT INTO broker_kill_switch_audit
                   (tenant_id, epoch, engaged, operator, reason, updated_at_ns)
                 VALUES ($1, 0, true, 'system:init', 'initial_conservative_halt', 0)",
            )
            .bind(&self.tenant)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn read_observed_kill_switch_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
    ) -> Result<(ObservedKillSwitch, String), String> {
        let row = sqlx::query(
            "SELECT engaged, reason
             FROM broker_global_kill_switch
             WHERE tenant_id = $1
             FOR SHARE",
        )
        .bind(tenant)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let raw = row.as_ref().map(|r| i64::from(r.get::<bool, _>("engaged")));
        let reason = row
            .map(|r| r.get::<String, _>("reason"))
            .unwrap_or_default();
        Ok((evaluate_kill_switch(raw), reason))
    }

    pub async fn check_global_kill_switch_async(&self) -> Result<(), String> {
        let mut tx = self.begin_broker_tx().await?;
        let (observed, reason) = Self::read_observed_kill_switch_tx(&mut tx, &self.tenant).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        match observed {
            ObservedKillSwitch::Disengaged => Ok(()),
            ObservedKillSwitch::Engaged => Err(format_kill_switch_error(&reason)),
            ObservedKillSwitch::Unavailable => {
                Err("kill_switch_state_unavailable: singleton row missing".into())
            }
        }
    }

    pub async fn global_kill_switch_state(&self) -> Result<PgGlobalKillSwitchState, String> {
        let mut tx = self.begin_broker_tx().await?;
        let row = sqlx::query(
            "SELECT engaged, reason, updated_by, updated_at_ns, epoch
             FROM broker_global_kill_switch
             WHERE tenant_id = $1",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let Some(row) = row else {
            return Err("kill_switch_state_unavailable: singleton row missing".into());
        };
        let engaged: bool = row.get("engaged");
        let epoch_raw: i64 = row.get("epoch");
        let epoch = u64::try_from(epoch_raw)
            .map_err(|_| format!("kill_switch_state_corrupted: negative epoch {epoch_raw}"))?;
        Ok(PgGlobalKillSwitchState {
            engaged,
            reason: row.get("reason"),
            updated_by: row.get("updated_by"),
            updated_at_ns: row.get("updated_at_ns"),
            epoch,
        })
    }

    pub async fn kill_switch_audit_log(&self) -> Result<Vec<PgKillSwitchAuditEntry>, String> {
        let mut tx = self.begin_broker_tx().await?;
        let rows = sqlx::query(
            "SELECT epoch, engaged, operator, reason, updated_at_ns
             FROM broker_kill_switch_audit
             WHERE tenant_id = $1
             ORDER BY epoch ASC",
        )
        .bind(&self.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let epoch_raw: i64 = row.get("epoch");
            let engaged: bool = row.get("engaged");
            out.push(PgKillSwitchAuditEntry {
                seq: epoch_raw,
                epoch: u64::try_from(epoch_raw).map_err(|_| {
                    format!("kill_switch_audit_corrupted: negative epoch {epoch_raw}")
                })?,
                engaged,
                operator: row.get("operator"),
                reason: row.get("reason"),
                updated_at_ns: row.get("updated_at_ns"),
            });
        }
        Ok(out)
    }

    async fn set_global_kill_switch(
        &self,
        engaged: bool,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<PgGlobalKillSwitchState, String> {
        if operator.trim().is_empty() {
            return Err("kill_switch_operator_required".into());
        }
        if reason.trim().is_empty() {
            return Err("kill_switch_reason_required".into());
        }
        let mut tx = self.begin_broker_tx().await?;
        let row = sqlx::query(
            "SELECT engaged, epoch
             FROM broker_global_kill_switch
             WHERE tenant_id = $1
             FOR UPDATE",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let observed =
            evaluate_kill_switch(row.as_ref().map(|r| i64::from(r.get::<bool, _>("engaged"))));
        let current_epoch = row
            .as_ref()
            .and_then(|r| u64::try_from(r.get::<i64, _>("epoch")).ok());
        let (next_engaged, next_epoch_u64) = match decide_toggle(
            observed,
            current_epoch,
            engaged,
            !operator.trim().is_empty(),
            !reason.trim().is_empty(),
        ) {
            ToggleOutcome::Applied {
                next_engaged,
                next_epoch,
            } => (next_engaged, next_epoch),
            ToggleOutcome::RejectUnavailable => {
                return Err("kill_switch_state_unavailable: singleton row missing".into());
            }
            ToggleOutcome::RejectEpochOverflow => {
                return Err("kill_switch_epoch_overflow".into());
            }
            ToggleOutcome::RejectMissingMetadata => {
                return Err("kill_switch_metadata_required".into());
            }
        };
        let next_epoch =
            i64::try_from(next_epoch_u64).map_err(|_| "kill_switch_epoch_overflow".to_owned())?;
        let res = sqlx::query(
            "UPDATE broker_global_kill_switch
             SET engaged = $2,
                 reason = $3,
                 updated_by = $4,
                 updated_at_ns = $5,
                 epoch = $6,
                 updated_at = clock_timestamp()
             WHERE tenant_id = $1",
        )
        .bind(&self.tenant)
        .bind(next_engaged)
        .bind(reason)
        .bind(operator)
        .bind(now_ns)
        .bind(next_epoch)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if res.rows_affected() != 1 {
            return Err("kill_switch_state_unavailable: singleton update failed".into());
        }
        sqlx::query(
            "INSERT INTO broker_kill_switch_audit
               (tenant_id, epoch, engaged, operator, reason, updated_at_ns)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&self.tenant)
        .bind(next_epoch)
        .bind(next_engaged)
        .bind(operator)
        .bind(reason)
        .bind(now_ns)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(PgGlobalKillSwitchState {
            engaged: next_engaged,
            reason: reason.to_owned(),
            updated_by: operator.to_owned(),
            updated_at_ns: now_ns,
            epoch: next_epoch_u64,
        })
    }

    pub async fn engage_global_kill_switch(
        &self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<PgGlobalKillSwitchState, String> {
        self.set_global_kill_switch(true, operator, reason, now_ns)
            .await
    }

    pub async fn disengage_global_kill_switch(
        &self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<PgGlobalKillSwitchState, String> {
        self.set_global_kill_switch(false, operator, reason, now_ns)
            .await
    }

    async fn verify_existing_consumption_bindings_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        caller: &str,
        operation: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<(), String> {
        if let Some(closed) = closed {
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                   SELECT 1 FROM broker_closed_mandates
                   WHERE tenant_id = $1 AND closed_mandate = $2 AND caller = $3 AND operation_id = $4
                 )",
            )
            .bind(tenant)
            .bind(&closed.0[..])
            .bind(caller)
            .bind(&operation.0[..])
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
            if !same {
                return Err("closed-mandate consumption binding missing".into());
            }
        }
        if let Some(nonce) = nonce {
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                   SELECT 1 FROM broker_authenticated_nonces
                   WHERE tenant_id = $1 AND caller = $2 AND nonce = $3 AND operation_id = $4
                 )",
            )
            .bind(tenant)
            .bind(caller)
            .bind(&nonce.0[..])
            .bind(&operation.0[..])
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
            if !same {
                return Err("authenticated nonce binding missing".into());
            }
        }
        Ok(())
    }

    async fn reserve_inner_async(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let mut tx = self.begin_broker_tx().await?;
        let (ks, ks_reason) = Self::read_observed_kill_switch_tx(&mut tx, &self.tenant).await?;

        let old = sqlx::query(
            "SELECT binding_digest, status, receipt
             FROM broker_dispatches
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
             FOR UPDATE",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let old_tuple: Option<(Vec<u8>, String, Option<Vec<u8>>)> = old.map(|r| {
            (
                r.get::<Vec<u8>, _>("binding_digest"),
                r.get::<String, _>("status"),
                r.get::<Option<Vec<u8>>, _>("receipt"),
            )
        });

        let slot_state = match &old_tuple {
            None => SlotState::Empty,
            Some((old_binding, status, receipt)) => {
                if old_binding != &binding.0 {
                    SlotState::BindingConflict
                } else {
                    match EffectLedgerState::from_persisted_slot_status(
                        status.as_str(),
                        receipt.is_some(),
                    ) {
                        Ok(EffectLedgerState::Commit) => SlotState::Completed,
                        Ok(EffectLedgerState::Execute) => SlotState::Uncertain {
                            owner_matches: false,
                        },
                        Ok(EffectLedgerState::ReconciliationRequired) => {
                            return Err("dispatch requires manual reconciliation".into());
                        }
                        _ => return Err("invalid persisted broker state".into()),
                    }
                }
            }
        };

        match decide_reserve(ks, slot_state) {
            ReserveOutcome::RejectKillSwitchUnavailable => {
                return Err("kill_switch_state_unavailable: singleton row missing".into());
            }
            ReserveOutcome::RejectKillSwitchEngaged => {
                return Err(format_kill_switch_error(&ks_reason));
            }
            ReserveOutcome::RejectBindingConflict => {
                return Err("broker parameter/policy conflict".into());
            }
            ReserveOutcome::Replay | ReserveOutcome::Uncertain => {
                Self::verify_existing_consumption_bindings_tx(
                    &mut tx,
                    &self.tenant,
                    caller,
                    operation,
                    closed,
                    nonce,
                )
                .await?;
                let result = match old_tuple {
                    Some((_, status, receipt)) => {
                        match EffectLedgerState::from_persisted_slot_status(
                            status.as_str(),
                            receipt.is_some(),
                        ) {
                            Ok(EffectLedgerState::Commit) => Reservation::Replay(
                                receipt
                                    .ok_or_else(|| "invalid persisted broker state".to_string())?,
                            ),
                            Ok(EffectLedgerState::Execute) => Reservation::Uncertain,
                            _ => return Err("invalid persisted broker state".into()),
                        }
                    }
                    None => return Err("invalid persisted broker state".into()),
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                return Ok(result);
            }
            ReserveOutcome::Acquire => {}
        }

        // uuidv4-allow: security-token (token opaco de lease/fencing não usado como PK B-Tree)
        let owner = uuid::Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO broker_dispatches
               (tenant_id, caller, operation_id, binding_digest, owner_token, fence, status)
             VALUES ($1, $2, $3, $4, $5, 1, 'UNCERTAIN')
             ON CONFLICT (tenant_id, caller, operation_id) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(owner)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if inserted.rows_affected() == 0 {
            // Another concurrent broker node inserted the same slot simultaneously.
            // Re-read the committed/locked row and enforce binding + consumption checks.
            let raced = sqlx::query(
                "SELECT binding_digest, status, receipt
                 FROM broker_dispatches
                 WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
                 FOR UPDATE",
            )
            .bind(&self.tenant)
            .bind(caller)
            .bind(&operation.0[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            let old_binding: Vec<u8> = raced.get("binding_digest");
            let status: String = raced.get("status");
            let receipt: Option<Vec<u8>> = raced.get("receipt");
            if old_binding != binding.0 {
                return Err("broker parameter/policy conflict".into());
            }
            Self::verify_existing_consumption_bindings_tx(
                &mut tx,
                &self.tenant,
                caller,
                operation,
                closed,
                nonce,
            )
            .await?;
            let result = match EffectLedgerState::from_persisted_slot_status(
                status.as_str(),
                receipt.is_some(),
            ) {
                Ok(EffectLedgerState::Commit) => Reservation::Replay(
                    receipt.ok_or_else(|| "invalid persisted broker state".to_string())?,
                ),
                Ok(EffectLedgerState::Execute) => Reservation::Uncertain,
                Ok(EffectLedgerState::ReconciliationRequired) => {
                    return Err("dispatch requires manual reconciliation".into());
                }
                _ => return Err("invalid persisted broker state".into()),
            };
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(result);
        }

        if let Some(closed) = closed {
            let res = sqlx::query(
                "INSERT INTO broker_closed_mandates
                   (tenant_id, closed_mandate, caller, operation_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, closed_mandate) DO NOTHING",
            )
            .bind(&self.tenant)
            .bind(&closed.0[..])
            .bind(caller)
            .bind(&operation.0[..])
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if res.rows_affected() != 1 {
                return Err("closed mandate already consumed".into());
            }
        }

        if let Some(nonce) = nonce {
            let res = sqlx::query(
                "INSERT INTO broker_authenticated_nonces
                   (tenant_id, caller, nonce, operation_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, caller, nonce) DO NOTHING",
            )
            .bind(&self.tenant)
            .bind(caller)
            .bind(&nonce.0[..])
            .bind(&operation.0[..])
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if res.rows_affected() != 1 {
                return Err("authenticated nonce already consumed".into());
            }
        }

        tx.commit().await.map_err(|e| e.to_string())?;
        {
            let mut owners = self
                .owners
                .lock()
                .map_err(|_| "dispatch owner lock poisoned".to_string())?;
            owners.insert((caller.to_owned(), operation), owner);
        }
        Ok(Reservation::Acquired)
    }

    pub async fn get_dispatch_slot_async(
        &self,
        caller: &str,
        operation: Digest32,
    ) -> Result<Option<PgDispatchSlot>, String> {
        let mut tx = self.begin_broker_tx().await?;
        let row = sqlx::query(
            "SELECT caller, operation_id, binding_digest, fence, status, receipt, reconciliation_reason
             FROM broker_dispatches
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        row.map(Self::row_to_dispatch_slot).transpose()
    }

    pub async fn list_uncertain_dispatches_async(&self) -> Result<Vec<PgDispatchSlot>, String> {
        let mut tx = self.begin_broker_tx().await?;
        let rows = sqlx::query(
            "SELECT caller, operation_id, binding_digest, fence, status, receipt, reconciliation_reason
             FROM broker_dispatches
             WHERE tenant_id = $1 AND status = 'UNCERTAIN'
             ORDER BY fence ASC, created_at ASC",
        )
        .bind(&self.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        rows.into_iter().map(Self::row_to_dispatch_slot).collect()
    }

    /// Conta slots persistidos em `broker_dispatches` que ainda exigem reconciliação
    /// pós-crash (`UNCERTAIN` ou `RECONCILIATION_REQUIRED`).
    pub async fn count_pending_reconciliation_dispatches_async(&self) -> Result<usize, String> {
        let mut tx = self.begin_broker_tx().await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT
             FROM broker_dispatches
             WHERE tenant_id = $1
               AND status IN ('UNCERTAIN', 'RECONCILIATION_REQUIRED')",
        )
        .bind(&self.tenant)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        usize::try_from(count).map_err(|_| {
            format!("contagem negativa inválida de pendências de reconciliação: {count}")
        })
    }

    fn row_to_dispatch_slot(row: sqlx::postgres::PgRow) -> Result<PgDispatchSlot, String> {
        let op_bytes: Vec<u8> = row.get("operation_id");
        let binding_bytes: Vec<u8> = row.get("binding_digest");
        let fence_raw: i64 = row.get("fence");
        let operation_id = Digest32(
            op_bytes
                .try_into()
                .map_err(|_| "corrupted operation_id in broker_dispatches".to_string())?,
        );
        let binding_digest = Digest32(
            binding_bytes
                .try_into()
                .map_err(|_| "corrupted binding_digest in broker_dispatches".to_string())?,
        );
        let fence = u64::try_from(fence_raw)
            .map_err(|_| format!("corrupted negative fence in broker_dispatches: {fence_raw}"))?;
        let status: String = row.get("status");
        let receipt: Option<Vec<u8>> = row.get("receipt");
        EffectLedgerState::from_persisted_slot_status(status.as_str(), receipt.is_some())
            .map_err(|e| e.to_string())?;
        Ok(PgDispatchSlot {
            caller: row.get("caller"),
            operation_id,
            binding_digest,
            fence,
            status,
            receipt,
            reconciliation_reason: row.get("reconciliation_reason"),
        })
    }

    pub async fn complete_async(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let slot = (caller.to_owned(), operation);
        let owner = {
            let owners = self
                .owners
                .lock()
                .map_err(|_| "dispatch owner lock poisoned".to_string())?;
            *owners
                .get(&slot)
                .ok_or("journal handle does not own reservation")?
        };
        let mut tx = self.begin_broker_tx().await?;
        let ks = Self::read_observed_kill_switch_tx(&mut tx, &self.tenant)
            .await
            .map(|(k, _)| k)
            .unwrap_or(ObservedKillSwitch::Unavailable);
        validate_effect_transition(EffectLedgerState::Execute, EffectLedgerState::Commit)
            .map_err(|e| e.to_string())?;
        let current_slot = SlotState::Uncertain {
            owner_matches: true,
        };
        if decide_complete(ks, current_slot) != CompleteOutcome::CommitCompleted {
            return Err("invalid broker completion transition".into());
        }
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'COMPLETED',
                 receipt = $6,
                 updated_at = clock_timestamp()
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
               AND binding_digest = $4 AND owner_token = $5 AND status = 'UNCERTAIN'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(owner)
        .bind(receipt)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("invalid broker completion transition".into());
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        {
            let mut owners = self
                .owners
                .lock()
                .map_err(|_| "dispatch owner lock poisoned".to_string())?;
            owners.remove(&slot);
        }
        Ok(())
    }

    /// Finalize an `UNCERTAIN` or `RECONCILIATION_REQUIRED` slot using its persisted
    /// monotonic fencing token. Permitted even while the global kill switch is engaged
    /// so operators and crash reconcilers can clear stuck slots safely.
    pub async fn complete_reconciled_async(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        if expected_fence == 0 {
            return Err("expected_fence must be >= 1".into());
        }
        validate_effect_transition(EffectLedgerState::Execute, EffectLedgerState::Commit)
            .map_err(|e| e.to_string())?;
        validate_effect_transition(
            EffectLedgerState::ReconciliationRequired,
            EffectLedgerState::Commit,
        )
        .map_err(|e| e.to_string())?;
        let expected_fence_i64 =
            i64::try_from(expected_fence).map_err(|_| "expected_fence overflow".to_string())?;
        let mut tx = self.begin_broker_tx().await?;
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'COMPLETED',
                 fence = fence + 1,
                 receipt = $6,
                 reconciliation_reason = NULL,
                 updated_at = clock_timestamp()
             WHERE tenant_id = $1
               AND caller = $2
               AND operation_id = $3
               AND binding_digest = $4
               AND fence = $5
               AND status IN ('UNCERTAIN', 'RECONCILIATION_REQUIRED')",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(expected_fence_i64)
        .bind(receipt)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("invalid fenced broker reconciliation transition".into());
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        if let Ok(mut owners) = self.owners.lock() {
            owners.remove(&(caller.to_owned(), operation));
        }
        Ok(())
    }

    /// Escalate an `UNCERTAIN` slot to `RECONCILIATION_REQUIRED` using its persisted
    /// monotonic fencing token. Permitted even while the global kill switch is engaged.
    pub async fn escalate_manual_reconciliation_async(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        if expected_fence == 0 {
            return Err("expected_fence must be >= 1".into());
        }
        if reason.trim().is_empty() {
            return Err("reconciliation reason is required".into());
        }
        validate_effect_transition(
            EffectLedgerState::Execute,
            EffectLedgerState::ReconciliationRequired,
        )
        .map_err(|e| e.to_string())?;
        let expected_fence_i64 =
            i64::try_from(expected_fence).map_err(|_| "expected_fence overflow".to_string())?;
        let mut tx = self.begin_broker_tx().await?;
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'RECONCILIATION_REQUIRED',
                 fence = fence + 1,
                 reconciliation_reason = $6,
                 updated_at = clock_timestamp()
             WHERE tenant_id = $1
               AND caller = $2
               AND operation_id = $3
               AND binding_digest = $4
               AND fence = $5
               AND status = 'UNCERTAIN'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(expected_fence_i64)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("invalid broker manual reconciliation escalation".into());
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        if let Ok(mut owners) = self.owners.lock() {
            owners.remove(&(caller.to_owned(), operation));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl AsyncDispatchJournal for PgDispatchJournal {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        self.check_global_kill_switch_async().await
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner_async(caller, operation, binding, None, None)
            .await
    }

    async fn reserve_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner_async(caller, operation, binding, None, Some(nonce))
            .await
    }

    async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        self.reserve_inner_async(caller, operation, binding, Some(closed_mandate), nonce)
            .await
    }

    async fn reserve_payment_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner_async(
            caller,
            operation,
            binding,
            Some(closed_mandate),
            Some(nonce),
        )
        .await
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        self.complete_async(caller, operation, binding, receipt)
            .await
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        self.complete_reconciled_async(caller, operation, binding, expected_fence, receipt)
            .await
    }

    async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        self.escalate_manual_reconciliation_async(
            caller,
            operation,
            binding,
            expected_fence,
            reason,
        )
        .await
    }
}

impl DispatchJournal for PgDispatchJournal {
    fn check_global_kill_switch(&self) -> Result<(), String> {
        tokio::task::block_in_place(|| self.handle.block_on(self.check_global_kill_switch_async()))
    }

    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.reserve_inner_async(caller, operation, binding, None, None))
        })
    }

    fn reserve_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.reserve_inner_async(caller, operation, binding, None, Some(nonce)))
        })
    }

    fn reserve_payment(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.reserve_inner_async(
                caller,
                operation,
                binding,
                Some(closed_mandate),
                nonce,
            ))
        })
    }

    fn reserve_payment_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.reserve_inner_async(
                caller,
                operation,
                binding,
                Some(closed_mandate),
                Some(nonce),
            ))
        })
    }

    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.complete_async(caller, operation, binding, receipt))
        })
    }

    fn complete_reconciled(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.complete_reconciled_async(
                caller,
                operation,
                binding,
                expected_fence,
                receipt,
            ))
        })
    }

    fn escalate_manual_reconciliation(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        let handle = self.handle.clone();
        tokio::task::block_in_place(|| {
            handle.block_on(self.escalate_manual_reconciliation_async(
                caller,
                operation,
                binding,
                expected_fence,
                reason,
            ))
        })
    }
}

#[async_trait::async_trait]
impl PostCrashReconciliationSource for PgDispatchJournal {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        self.count_pending_reconciliation_dispatches_async().await
    }
}

#[cfg(test)]
mod pgbouncer_pool_tests {
    use super::*;

    #[test]
    fn pg_pool_config_disables_statement_cache_for_pgbouncer() {
        let cfg = PgDispatchJournal::pool_config();
        assert_eq!(cfg.statement_cache_capacity, 0);
        let opts = cfg
            .with_runtime_env(arkhe_sql::pool::RuntimeDbEnv::Development)
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgDispatchJournal deve desabilitar statement_cache_capacity para PgBouncer, obtido: {opts:?}"
        );
    }
}
