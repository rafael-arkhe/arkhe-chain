//! Multi-node PostgreSQL implementation of `arkhe_kernel::broker::DispatchJournal`.
//!
//! Uses `arkhe-sql` transaction-local tenant binding (`set_tenant`) with
//! `FORCE ROW LEVEL SECURITY` and the restricted `arkhe_broker` role.
//! Rejects login roles with superuser, bypassrls, createrole, or createdb privileges.
use arkhe_core::Digest32;
use arkhe_kernel::{
    broker::{AsyncDispatchJournal, DispatchJournal, Reservation},
    kill_switch_model::{
        decide_complete, decide_reserve, decide_toggle, evaluate_kill_switch, CompleteOutcome,
        ObservedKillSwitch, ReserveOutcome, SlotState, ToggleOutcome,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Row, Transaction};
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
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(std::time::Duration::from_secs(5))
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
                    match (status.as_str(), receipt) {
                        ("COMPLETED", Some(_)) => SlotState::Completed,
                        ("UNCERTAIN", None) => SlotState::Uncertain {
                            owner_matches: false,
                        },
                        ("RECONCILIATION_REQUIRED", None) => {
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
                    Some((_, status, Some(receipt))) if status == "COMPLETED" => {
                        Reservation::Replay(receipt)
                    }
                    Some((_, status, None)) if status == "UNCERTAIN" => Reservation::Uncertain,
                    _ => return Err("invalid persisted broker state".into()),
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                return Ok(result);
            }
            ReserveOutcome::Acquire => {}
        }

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
            let result = match (status.as_str(), receipt) {
                ("COMPLETED", Some(r)) => Reservation::Replay(r),
                ("UNCERTAIN", None) => Reservation::Uncertain,
                ("RECONCILIATION_REQUIRED", None) => {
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
        Ok(PgDispatchSlot {
            caller: row.get("caller"),
            operation_id,
            binding_digest,
            fence,
            status: row.get("status"),
            receipt: row.get("receipt"),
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

/// Default bounded query timeout enforced on [`PgCorrelatedAuditSink`] operations so
/// PostgreSQL stalls fail closed promptly instead of hanging federated execution.
pub const DEFAULT_CORRELATED_AUDIT_QUERY_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Durable, tenant-isolated PostgreSQL implementation of
/// [`crate::emergent_aggregator::CorrelatedAuditSink`].
///
/// Uses `arkhe-sql` transaction-local tenant binding (`set_tenant`) with
/// `FORCE ROW LEVEL SECURITY` under the least-privilege `arkhe_append` / `arkhe_read`
/// roles and rejects login roles with `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, or `CREATEDB`.
pub struct PgCorrelatedAuditSink {
    pool: PgPool,
    tenant: String,
    query_timeout: std::time::Duration,
}

impl PgCorrelatedAuditSink {
    /// Connects to PostgreSQL using a restricted login role and verifies schema and
    /// least-privilege role access before serving.
    pub async fn connect(url: &str, tenant: &str) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(DEFAULT_CORRELATED_AUDIT_QUERY_TIMEOUT)
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        Self::from_pool(pool, tenant).await
    }

    /// Wraps an existing [`PgPool`] after rejecting privileged roles and probing
    /// `arkhe_append` / `arkhe_read` access on `federation_correlated_audit_records`.
    pub async fn from_pool(pool: PgPool, tenant: &str) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let privileged: bool = tokio::time::timeout(
            DEFAULT_CORRELATED_AUDIT_QUERY_TIMEOUT,
            sqlx::query_scalar(
                "SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb
                 FROM pg_roles WHERE rolname = current_user",
            )
            .fetch_one(&pool),
        )
        .await
        .map_err(|_| "FAIL_CLOSED: correlated audit role privilege check timed out".to_string())?
        .map_err(|e| e.to_string())?;
        if privileged {
            return Err(
                "correlated audit database role must not have administrative or RLS-bypass privileges"
                    .into(),
            );
        }

        let sink = Self {
            pool,
            tenant: tenant.to_owned(),
            query_timeout: DEFAULT_CORRELATED_AUDIT_QUERY_TIMEOUT,
        };
        for role in ["arkhe_append", "arkhe_read"] {
            let mut tx = sink.begin_audit_tx(role).await?;
            tokio::time::timeout(
                sink.query_timeout,
                sqlx::query(
                    "SELECT logical_clock FROM federation_correlated_audit_records LIMIT 0",
                )
                .execute(&mut *tx),
            )
            .await
            .map_err(|_| {
                format!("FAIL_CLOSED: correlated audit startup probe timed out for role '{role}'")
            })?
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        Ok(sink)
    }

    /// Overrides the bounded query timeout enforced on sink operations.
    #[must_use]
    pub fn with_query_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.query_timeout = timeout;
        self
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn begin_audit_tx(&self, role: &str) -> Result<Transaction<'_, Postgres>, String> {
        let stmt = match role {
            "arkhe_append" => "SET LOCAL ROLE arkhe_append",
            "arkhe_read" => "SET LOCAL ROLE arkhe_read",
            _ => return Err(format!("invalid correlated audit storage role: {role}")),
        };
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query(stmt)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        Ok(tx)
    }

    /// Reads all persisted correlated audit records for the bound tenant in append order.
    pub async fn read_all_records(
        &self,
    ) -> Result<Vec<arkhe_federation_proto::CorrelatedAuditRecord>, String> {
        let timeout = self.query_timeout;
        tokio::time::timeout(timeout, async {
            let mut tx = self.begin_audit_tx("arkhe_read").await?;
            let rows = sqlx::query(
                "SELECT protocol_version, instance_id, region_id, correlation_id,
                        logical_clock, source_component, stage, intent_digest,
                        error_code, payload_digest, prev_hash, canonical_digest,
                        signer_public_key, signature
                 FROM federation_correlated_audit_records
                 WHERE tenant_id = $1
                 ORDER BY seq ASC, logical_clock ASC",
            )
            .bind(&self.tenant)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| format!("failed to read correlated audit records: {e}"))?;
            tx.commit().await.map_err(|e| e.to_string())?;

            let mut records = Vec::with_capacity(rows.len());
            for row in rows {
                let clock_raw: i64 = row.get("logical_clock");
                let logical_clock = u64::try_from(clock_raw).map_err(|_| {
                    format!("FAIL_CLOSED: negative logical_clock {clock_raw} in PostgreSQL")
                })?;
                records.push(arkhe_federation_proto::CorrelatedAuditRecord {
                    protocol_version: row.get("protocol_version"),
                    instance_id: row.get("instance_id"),
                    region_id: row.get("region_id"),
                    correlation_id: row.get("correlation_id"),
                    logical_clock,
                    source_component: row.get("source_component"),
                    stage: row.get("stage"),
                    intent_digest: row.get("intent_digest"),
                    error_code: row.get("error_code"),
                    payload_digest: row.get("payload_digest"),
                    prev_hash: row.get("prev_hash"),
                    canonical_digest: row.get("canonical_digest"),
                    signer_public_key: row.get("signer_public_key"),
                    signature: row.get("signature"),
                });
            }
            Ok(records)
        })
        .await
        .map_err(|_| {
            format!(
                "FAIL_CLOSED: correlated audit read timed out after {}ms",
                timeout.as_millis()
            )
        })?
    }

    /// Exports all tenant audit records as canonical NDJSON lines compatible with
    /// [`crate::emergent_aggregator::verify_correlated_audit_log`].
    pub async fn export_ndjson_string(&self) -> Result<String, String> {
        let records = self.read_all_records().await?;
        let mut out = String::new();
        for record in &records {
            let persisted =
                crate::emergent_aggregator::PersistedCorrelatedAuditLine::from_proto(record);
            let line = serde_json::to_string(&persisted)
                .map_err(|e| format!("failed to serialize correlated audit line: {e}"))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Exports all tenant audit records to an NDJSON file for offline verification via
    /// [`crate::emergent_aggregator::verify_correlated_audit_log`].
    pub async fn export_ndjson_to_path(&self, path: &std::path::Path) -> Result<usize, String> {
        use std::io::Write;

        let records = self.read_all_records().await?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create export directory: {e}"))?;
            }
        }
        let mut file = std::fs::File::create(path)
            .map_err(|e| format!("failed to create export file {}: {e}", path.display()))?;
        for record in &records {
            let persisted =
                crate::emergent_aggregator::PersistedCorrelatedAuditLine::from_proto(record);
            let mut line = serde_json::to_string(&persisted)
                .map_err(|e| format!("failed to serialize correlated audit line: {e}"))?;
            line.push('\n');
            file.write_all(line.as_bytes())
                .map_err(|e| format!("failed to write exported audit line: {e}"))?;
        }
        file.flush()
            .map_err(|e| format!("failed to flush exported audit log: {e}"))?;
        file.sync_data()
            .map_err(|e| format!("failed to sync exported audit log: {e}"))?;
        Ok(records.len())
    }
}

#[async_trait::async_trait]
impl crate::emergent_aggregator::CorrelatedAuditSink for PgCorrelatedAuditSink {
    async fn append_record(
        &self,
        record: arkhe_federation_proto::CorrelatedAuditRecord,
    ) -> Result<(), String> {
        let logical_clock = i64::try_from(record.logical_clock).map_err(|_| {
            format!(
                "FAIL_CLOSED: logical_clock {} exceeds PostgreSQL bigint",
                record.logical_clock
            )
        })?;
        if record.intent_digest.len() != 32
            || record.payload_digest.len() != 32
            || record.prev_hash.len() != 32
            || record.canonical_digest.len() != 32
            || record.signer_public_key.len() != 32
            || record.signature.len() != 64
        {
            return Err(
                "FAIL_CLOSED: malformed correlated audit cryptographic field length".into(),
            );
        }

        let timeout = self.query_timeout;
        tokio::time::timeout(timeout, async {
            let mut tx = self.begin_audit_tx("arkhe_append").await?;
            sqlx::query(
                "INSERT INTO federation_correlated_audit_records (
                    tenant_id, protocol_version, instance_id, region_id, correlation_id,
                    logical_clock, source_component, stage, intent_digest, error_code,
                    payload_digest, prev_hash, canonical_digest, signer_public_key, signature
                 ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9, $10,
                    $11, $12, $13, $14, $15
                 )",
            )
            .bind(&self.tenant)
            .bind(&record.protocol_version)
            .bind(&record.instance_id)
            .bind(&record.region_id)
            .bind(&record.correlation_id)
            .bind(logical_clock)
            .bind(&record.source_component)
            .bind(&record.stage)
            .bind(&record.intent_digest)
            .bind(&record.error_code)
            .bind(&record.payload_digest)
            .bind(&record.prev_hash)
            .bind(&record.canonical_digest)
            .bind(&record.signer_public_key)
            .bind(&record.signature)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("FAIL_CLOSED: failed to persist correlated audit record: {e}"))?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
        .map_err(|_| {
            format!(
                "FAIL_CLOSED: correlated audit append timed out after {}ms",
                timeout.as_millis()
            )
        })?
    }

    async fn latest_tail(&self, instance_id: &str) -> Result<Option<(u64, [u8; 32])>, String> {
        if instance_id.trim().is_empty() {
            return Err("FAIL_CLOSED: instance_id is required for tail recovery".into());
        }
        let timeout = self.query_timeout;
        tokio::time::timeout(timeout, async {
            let mut tx = self.begin_audit_tx("arkhe_read").await?;
            let row = sqlx::query(
                "SELECT logical_clock, canonical_digest
                 FROM federation_correlated_audit_records
                 WHERE tenant_id = $1 AND instance_id = $2
                 ORDER BY logical_clock DESC
                 LIMIT 1",
            )
            .bind(&self.tenant)
            .bind(instance_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| format!("FAIL_CLOSED: failed to query correlated audit tail: {e}"))?;
            tx.commit().await.map_err(|e| e.to_string())?;

            let Some(row) = row else {
                return Ok(None);
            };
            let clock_raw: i64 = row.get("logical_clock");
            let logical_clock = u64::try_from(clock_raw).map_err(|_| {
                format!("FAIL_CLOSED: negative logical_clock {clock_raw} in PostgreSQL")
            })?;
            let digest_bytes: Vec<u8> = row.get("canonical_digest");
            let digest: [u8; 32] = digest_bytes.try_into().map_err(|_| {
                format!(
                    "FAIL_CLOSED: corrupted canonical_digest length for instance '{instance_id}'"
                )
            })?;
            Ok(Some((logical_clock, digest)))
        })
        .await
        .map_err(|_| {
            format!(
                "FAIL_CLOSED: correlated audit tail recovery timed out after {}ms",
                timeout.as_millis()
            )
        })?
    }
}
