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
    owners: Mutex<HashMap<(String, Digest32), String>>,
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
            PgInitialKillSwitchMode::Halted => (1i16, "initial_conservative_halt", "system:init"),
            PgInitialKillSwitchMode::Open => (0i16, "", ""),
        };
        let inserted = sqlx::query(
            "INSERT INTO pg_broker_global_kill_switch
               (tenant_id, id, engaged, reason, updated_by, updated_at_ns, epoch)
             VALUES ($1, 1, $2, $3, $4, 0, 0)
             ON CONFLICT (tenant_id, id) DO NOTHING",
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
                "INSERT INTO pg_broker_kill_switch_audit
                   (tenant_id, epoch, engaged, operator, reason, updated_at_ns)
                 VALUES ($1, 0, 1, 'system:init', 'initial_conservative_halt', 0)",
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
             FROM pg_broker_global_kill_switch
             WHERE tenant_id = $1 AND id = 1
             FOR SHARE",
        )
        .bind(tenant)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let raw = row.as_ref().map(|r| i64::from(r.get::<i16, _>("engaged")));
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
             FROM pg_broker_global_kill_switch
             WHERE tenant_id = $1 AND id = 1",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let Some(row) = row else {
            return Err("kill_switch_state_unavailable: singleton row missing".into());
        };
        let engaged = match row.get::<i16, _>("engaged") {
            0 => false,
            1 => true,
            other => return Err(format!("kill_switch_state_corrupted: {other}")),
        };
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
            "SELECT seq, epoch, engaged, operator, reason, updated_at_ns
             FROM pg_broker_kill_switch_audit
             WHERE tenant_id = $1
             ORDER BY seq ASC",
        )
        .bind(&self.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let epoch_raw: i64 = row.get("epoch");
            let engaged_raw: i16 = row.get("engaged");
            out.push(PgKillSwitchAuditEntry {
                seq: row.get("seq"),
                epoch: u64::try_from(epoch_raw).map_err(|_| {
                    format!("kill_switch_audit_corrupted: negative epoch {epoch_raw}")
                })?,
                engaged: match engaged_raw {
                    0 => false,
                    1 => true,
                    other => return Err(format!("kill_switch_audit_corrupted: {other}")),
                },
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
             FROM pg_broker_global_kill_switch
             WHERE tenant_id = $1 AND id = 1
             FOR UPDATE",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let observed =
            evaluate_kill_switch(row.as_ref().map(|r| i64::from(r.get::<i16, _>("engaged"))));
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
        let engaged_int = i16::from(next_engaged);
        let res = sqlx::query(
            "UPDATE pg_broker_global_kill_switch
             SET engaged = $2, reason = $3, updated_by = $4, updated_at_ns = $5, epoch = $6
             WHERE tenant_id = $1 AND id = 1",
        )
        .bind(&self.tenant)
        .bind(engaged_int)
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
            "INSERT INTO pg_broker_kill_switch_audit
               (tenant_id, epoch, engaged, operator, reason, updated_at_ns)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&self.tenant)
        .bind(next_epoch)
        .bind(engaged_int)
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

    async fn verify_consumption_bindings_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        caller: &str,
        operation: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<(), String> {
        if let Some(closed) = closed {
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                   SELECT 1 FROM broker_closed_consumption
                   WHERE tenant_id = $1 AND closed = $2 AND caller = $3 AND operation = $4
                 )",
            )
            .bind(&self.tenant)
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
                   SELECT 1 FROM broker_authenticated_consumption
                   WHERE tenant_id = $1 AND caller = $2 AND nonce = $3 AND operation = $4
                 )",
            )
            .bind(&self.tenant)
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
            "SELECT binding, status, receipt
             FROM broker_dispatch
             WHERE tenant_id = $1 AND caller = $2 AND operation = $3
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
                r.get::<Vec<u8>, _>("binding"),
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
                self.verify_consumption_bindings_tx(&mut tx, caller, operation, closed, nonce)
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

        let owner = uuid::Uuid::new_v4().to_string();
        let inserted = sqlx::query(
            "INSERT INTO broker_dispatch
               (tenant_id, caller, operation, binding, owner, status)
             VALUES ($1, $2, $3, $4, $5, 'UNCERTAIN')
             ON CONFLICT (tenant_id, caller, operation) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(&owner)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if inserted.rows_affected() == 0 {
            // Another concurrent broker node inserted the same slot simultaneously.
            // Re-read the committed/locked row and verify both binding and single-use
            // closed-mandate / authenticated-nonce consumption bindings before returning.
            let raced = sqlx::query(
                "SELECT binding, status, receipt
                 FROM broker_dispatch
                 WHERE tenant_id = $1 AND caller = $2 AND operation = $3
                 FOR UPDATE",
            )
            .bind(&self.tenant)
            .bind(caller)
            .bind(&operation.0[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            let old_binding: Vec<u8> = raced.get("binding");
            let status: String = raced.get("status");
            let receipt: Option<Vec<u8>> = raced.get("receipt");
            if old_binding != binding.0 {
                return Err("broker parameter/policy conflict".into());
            }
            self.verify_consumption_bindings_tx(&mut tx, caller, operation, closed, nonce)
                .await?;
            let result = match (status.as_str(), receipt) {
                ("COMPLETED", Some(r)) => Reservation::Replay(r),
                ("UNCERTAIN", None) => Reservation::Uncertain,
                _ => return Err("invalid persisted broker state".into()),
            };
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(result);
        }

        if let Some(closed) = closed {
            let res = sqlx::query(
                "INSERT INTO broker_closed_consumption
                   (tenant_id, closed, caller, operation)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, closed) DO NOTHING",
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
                "INSERT INTO broker_authenticated_consumption
                   (tenant_id, caller, nonce, operation)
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
            owners
                .get(&slot)
                .ok_or("journal handle does not own reservation")?
                .clone()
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
            "UPDATE broker_dispatch
             SET status = 'COMPLETED', receipt = $6
             WHERE tenant_id = $1 AND caller = $2 AND operation = $3
               AND binding = $4 AND owner = $5 AND status = 'UNCERTAIN'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(&operation.0[..])
        .bind(&binding.0[..])
        .bind(&owner)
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
}
