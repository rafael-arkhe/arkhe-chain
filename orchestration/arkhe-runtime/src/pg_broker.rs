//! PostgreSQL-backed `DispatchJournal` for `CapabilityBroker`.
//!
//! Runs directly against the primary PostgreSQL stack (`broker_dispatches`,
//! `broker_authenticated_nonces`, `broker_closed_mandates`,
//! `broker_global_kill_switch`, `broker_kill_switch_audit`, and
//! `manual_reconciliation_requests`) under FORCE RLS and least-privilege roles
//! (`arkhe_operations` / `arkhe_read`), without requiring `sqlite-broker`.

use arkhe_core::Digest32;
use arkhe_kernel::{
    broker::{DispatchJournal, Reservation},
    kill_switch_model::{
        decide_complete, decide_reserve, decide_toggle, evaluate_kill_switch, CompleteOutcome,
        ObservedKillSwitch, ReserveOutcome, SlotState, ToggleOutcome,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Row, Transaction};
use std::{collections::HashMap, sync::mpsc, thread, time::Duration};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgGlobalKillSwitchState {
    pub engaged: bool,
    pub reason: String,
    pub updated_by: String,
    pub updated_at_ns: i64,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgUncertainDispatch {
    pub caller: String,
    pub operation_id: Digest32,
    pub binding_digest: Digest32,
    pub fence: u64,
    pub status: String,
}

type ReserveReply = Result<(Reservation, Option<(Uuid, u64)>), String>;

enum JournalCmd {
    CheckKillSwitch {
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    InitKillSwitch {
        engaged: bool,
        reply: mpsc::SyncSender<Result<PgGlobalKillSwitchState, String>>,
    },
    GetKillSwitch {
        reply: mpsc::SyncSender<Result<PgGlobalKillSwitchState, String>>,
    },
    SetKillSwitch {
        engaged: bool,
        operator: String,
        reason: String,
        now_ns: i64,
        reply: mpsc::SyncSender<Result<PgGlobalKillSwitchState, String>>,
    },
    Reserve {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
        reply: mpsc::SyncSender<ReserveReply>,
    },
    Complete {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        owner: Uuid,
        fence: u64,
        receipt: Vec<u8>,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    CompleteReconciled {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: Vec<u8>,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    EscalateManual {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: String,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    OperatorCompleteReconciliation {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: Vec<u8>,
        reply: mpsc::SyncSender<Result<(), String>>,
    },
    ListUncertain {
        reply: mpsc::SyncSender<Result<Vec<PgUncertainDispatch>, String>>,
    },
}

/// Durable, tenant-scoped PostgreSQL `DispatchJournal` adapter.
///
/// Uses a dedicated background Tokio worker thread owning the `PgPool` so the
/// synchronous `DispatchJournal` trait works safely inside any Tokio runtime
/// flavor (including single-threaded `#[tokio::test]`) without panicking.
pub struct PgDispatchJournal {
    tx: Option<mpsc::Sender<JournalCmd>>,
    worker: Option<thread::JoinHandle<()>>,
    owners: HashMap<(String, Digest32), (Uuid, u64)>,
}

impl Drop for PgDispatchJournal {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl PgDispatchJournal {
    /// Connect to PostgreSQL as a non-privileged runtime role with `arkhe_operations`
    /// and `arkhe_read` memberships. Fails closed if the role has administrative
    /// or `BYPASSRLS` privileges.
    pub fn connect(url: &str, tenant: &str) -> Result<Self, String> {
        if tenant.trim().is_empty() {
            return Err("tenant is required".into());
        }
        let url = url.to_string();
        let tenant = tenant.to_string();
        let (cmd_tx, cmd_rx) = mpsc::channel::<JournalCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        let worker = thread::Builder::new()
            .name("arkhe-pg-dispatch-journal".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("failed to start journal runtime: {e}")));
                        return;
                    }
                };
                rt.block_on(async move {
                    let inner = match PgJournalInner::connect(&url, &tenant).await {
                        Ok(inner) => {
                            let _ = ready_tx.send(Ok(()));
                            inner
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                    while let Ok(cmd) = cmd_rx.recv() {
                        match cmd {
                            JournalCmd::CheckKillSwitch { reply } => {
                                let _ = reply.send(inner.check_kill_switch().await);
                            }
                            JournalCmd::InitKillSwitch { engaged, reply } => {
                                let _ = reply.send(inner.init_kill_switch(engaged).await);
                            }
                            JournalCmd::GetKillSwitch { reply } => {
                                let _ = reply.send(inner.get_kill_switch().await);
                            }
                            JournalCmd::SetKillSwitch {
                                engaged,
                                operator,
                                reason,
                                now_ns,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .set_kill_switch(engaged, &operator, &reason, now_ns)
                                        .await,
                                );
                            }
                            JournalCmd::Reserve {
                                caller,
                                operation,
                                binding,
                                closed,
                                nonce,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .reserve(&caller, operation, binding, closed, nonce)
                                        .await,
                                );
                            }
                            JournalCmd::Complete {
                                caller,
                                operation,
                                binding,
                                owner,
                                fence,
                                receipt,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .complete(
                                            &caller, operation, binding, owner, fence, &receipt,
                                        )
                                        .await,
                                );
                            }
                            JournalCmd::CompleteReconciled {
                                caller,
                                operation,
                                binding,
                                expected_fence,
                                receipt,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .complete_reconciled(
                                            &caller,
                                            operation,
                                            binding,
                                            expected_fence,
                                            &receipt,
                                        )
                                        .await,
                                );
                            }
                            JournalCmd::EscalateManual {
                                caller,
                                operation,
                                binding,
                                expected_fence,
                                reason,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .escalate_manual(
                                            &caller,
                                            operation,
                                            binding,
                                            expected_fence,
                                            &reason,
                                        )
                                        .await,
                                );
                            }
                            JournalCmd::OperatorCompleteReconciliation {
                                caller,
                                operation,
                                binding,
                                expected_fence,
                                receipt,
                                reply,
                            } => {
                                let _ = reply.send(
                                    inner
                                        .operator_complete_reconciliation(
                                            &caller,
                                            operation,
                                            binding,
                                            expected_fence,
                                            &receipt,
                                        )
                                        .await,
                                );
                            }
                            JournalCmd::ListUncertain { reply } => {
                                let _ = reply.send(inner.list_uncertain().await);
                            }
                        }
                    }
                    inner.pool.close().await;
                });
            })
            .map_err(|e| format!("failed to spawn journal thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                tx: Some(cmd_tx),
                worker: Some(worker),
                owners: HashMap::new(),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                let _ = worker.join();
                Err("journal worker exited during connect".into())
            }
        }
    }

    fn call<T>(
        &self,
        f: impl FnOnce(mpsc::SyncSender<Result<T, String>>) -> JournalCmd,
    ) -> Result<T, String> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| "pg dispatch journal closed".to_string())?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(f(reply_tx))
            .map_err(|_| "pg dispatch journal worker disconnected".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "pg dispatch journal worker dropped reply".to_string())?
    }

    /// Initialize this tenant's persisted kill switch in conservative halted mode (`engaged = true`).
    /// Idempotent if already initialized.
    pub fn initialize_kill_switch_halted(&self) -> Result<PgGlobalKillSwitchState, String> {
        self.call(|reply| JournalCmd::InitKillSwitch {
            engaged: true,
            reply,
        })
    }

    /// Initialize this tenant's persisted kill switch in open mode (`engaged = false`) for
    /// tests or pre-authorized deployments. Idempotent if already initialized.
    pub fn initialize_kill_switch_open(&self) -> Result<PgGlobalKillSwitchState, String> {
        self.call(|reply| JournalCmd::InitKillSwitch {
            engaged: false,
            reply,
        })
    }

    pub fn global_kill_switch_state(&self) -> Result<PgGlobalKillSwitchState, String> {
        self.call(|reply| JournalCmd::GetKillSwitch { reply })
    }

    pub fn engage_global_kill_switch(
        &self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<PgGlobalKillSwitchState, String> {
        self.call(|reply| JournalCmd::SetKillSwitch {
            engaged: true,
            operator: operator.to_string(),
            reason: reason.to_string(),
            now_ns,
            reply,
        })
    }

    pub fn disengage_global_kill_switch(
        &self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<PgGlobalKillSwitchState, String> {
        self.call(|reply| JournalCmd::SetKillSwitch {
            engaged: false,
            operator: operator.to_string(),
            reason: reason.to_string(),
            now_ns,
            reply,
        })
    }

    pub fn list_uncertain_dispatches(&self) -> Result<Vec<PgUncertainDispatch>, String> {
        self.call(|reply| JournalCmd::ListUncertain { reply })
    }

    /// Explicit operator reconciliation finalizing a `RECONCILIATION_REQUIRED` slot
    /// into `COMPLETED` with an incremented fencing token.
    pub fn operator_complete_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        self.call(|reply| JournalCmd::OperatorCompleteReconciliation {
            caller: caller.to_string(),
            operation,
            binding,
            expected_fence,
            receipt: receipt.to_vec(),
            reply,
        })
    }

    fn reserve_inner(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let (reservation, acquired_owner) = self.call(|reply| JournalCmd::Reserve {
            caller: caller.to_string(),
            operation,
            binding,
            closed,
            nonce,
            reply,
        })?;
        if let Some((owner, fence)) = acquired_owner {
            self.owners
                .insert((caller.to_string(), operation), (owner, fence));
        }
        Ok(reservation)
    }
}

impl DispatchJournal for PgDispatchJournal {
    fn check_global_kill_switch(&self) -> Result<(), String> {
        self.call(|reply| JournalCmd::CheckKillSwitch { reply })
    }

    fn reserve_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, None, Some(nonce))
    }

    fn reserve_payment(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, Some(closed_mandate), None)
    }

    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        self.reserve_inner(caller, operation, binding, None, None)
    }

    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let slot = (caller.to_string(), operation);
        let (owner, fence) = self
            .owners
            .get(&slot)
            .copied()
            .ok_or_else(|| "journal handle does not own reservation".to_string())?;
        self.call(|reply| JournalCmd::Complete {
            caller: caller.to_string(),
            operation,
            binding,
            owner,
            fence,
            receipt: receipt.to_vec(),
            reply,
        })?;
        self.owners.remove(&slot);
        Ok(())
    }

    fn complete_reconciled(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        self.call(|reply| JournalCmd::CompleteReconciled {
            caller: caller.to_string(),
            operation,
            binding,
            expected_fence,
            receipt: receipt.to_vec(),
            reply,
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
        self.call(|reply| JournalCmd::EscalateManual {
            caller: caller.to_string(),
            operation,
            binding,
            expected_fence,
            reason: reason.to_string(),
            reply,
        })
    }
}

struct PgJournalInner {
    pool: PgPool,
    tenant: String,
}

fn format_kill_switch_error(reason: &str) -> String {
    if reason.trim().is_empty() {
        "kill_switch_engaged".into()
    } else {
        format!("kill_switch_engaged: {reason}")
    }
}

impl PgJournalInner {
    async fn connect(url: &str, tenant: &str) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        let privileged: bool = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&pool)
        .await
        .map_err(|e| e.to_string())?;
        if privileged {
            return Err(
                "runtime database role must not have administrative or RLS-bypass privileges"
                    .into(),
            );
        }
        let inner = Self {
            pool,
            tenant: tenant.to_string(),
        };
        for role in ["arkhe_operations", "arkhe_read"] {
            let mut tx = inner.begin(role).await?;
            sqlx::query("SELECT operation_id FROM broker_dispatches LIMIT 0")
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        Ok(inner)
    }

    async fn begin(&self, role: &str) -> Result<Transaction<'_, Postgres>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let stmt = match role {
            "arkhe_operations" => "SET LOCAL ROLE arkhe_operations",
            "arkhe_read" => "SET LOCAL ROLE arkhe_read",
            _ => return Err("invalid storage role".into()),
        };
        sqlx::query(stmt)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        Ok(tx)
    }

    async fn read_observed_kill_switch(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<(ObservedKillSwitch, String), String> {
        let row: Option<(bool, String)> = sqlx::query_as(
            "SELECT engaged, reason FROM broker_global_kill_switch WHERE tenant_id = $1",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let raw = row.as_ref().map(|(e, _)| i64::from(*e));
        let reason = row.map(|(_, r)| r).unwrap_or_default();
        Ok((evaluate_kill_switch(raw), reason))
    }

    async fn check_kill_switch(&self) -> Result<(), String> {
        let mut tx = self.begin("arkhe_read").await?;
        let (ks, reason) = self.read_observed_kill_switch(&mut tx).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        match ks {
            ObservedKillSwitch::Disengaged => Ok(()),
            ObservedKillSwitch::Engaged => Err(format_kill_switch_error(&reason)),
            ObservedKillSwitch::Unavailable => {
                Err("kill_switch_state_unavailable: singleton row missing".into())
            }
        }
    }

    async fn init_kill_switch(&self, engaged: bool) -> Result<PgGlobalKillSwitchState, String> {
        let mut tx = self.begin("arkhe_operations").await?;
        let reason = if engaged {
            "initial_conservative_halt"
        } else {
            "initial_open"
        };
        let inserted = sqlx::query(
            "INSERT INTO broker_global_kill_switch(tenant_id, engaged, reason, updated_by, updated_at_ns, epoch)
             VALUES($1, $2, $3, 'system:init', 0, 0)
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(engaged)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if inserted.rows_affected() == 1 {
            sqlx::query(
                "INSERT INTO broker_kill_switch_audit(tenant_id, epoch, engaged, operator, reason, updated_at_ns)
                 VALUES($1, 0, $2, 'system:init', $3, 0)",
            )
            .bind(&self.tenant)
            .bind(engaged)
            .bind(reason)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        }
        let state = self.fetch_kill_switch_row(&mut tx).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(state)
    }

    async fn fetch_kill_switch_row(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<PgGlobalKillSwitchState, String> {
        let row: Option<(bool, String, String, i64, i64)> = sqlx::query_as(
            "SELECT engaged, reason, updated_by, updated_at_ns, epoch
             FROM broker_global_kill_switch WHERE tenant_id = $1",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let Some((engaged, reason, updated_by, updated_at_ns, epoch)) = row else {
            return Err("kill_switch_state_unavailable: singleton row missing".into());
        };
        let epoch = u64::try_from(epoch)
            .map_err(|_| format!("kill_switch_state_corrupted: negative epoch {epoch}"))?;
        Ok(PgGlobalKillSwitchState {
            engaged,
            reason,
            updated_by,
            updated_at_ns,
            epoch,
        })
    }

    async fn get_kill_switch(&self) -> Result<PgGlobalKillSwitchState, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let state = self.fetch_kill_switch_row(&mut tx).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(state)
    }

    async fn set_kill_switch(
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
        let mut tx = self.begin("arkhe_operations").await?;
        let current: Option<(bool, i64)> = sqlx::query_as(
            "SELECT engaged, epoch FROM broker_global_kill_switch WHERE tenant_id = $1 FOR UPDATE",
        )
        .bind(&self.tenant)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
        let observed = evaluate_kill_switch(current.map(|(e, _)| i64::from(e)));
        let current_epoch = current.and_then(|(_, ep)| u64::try_from(ep).ok());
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
            i64::try_from(next_epoch_u64).map_err(|_| "kill_switch_epoch_overflow".to_string())?;
        let updated = sqlx::query(
            "UPDATE broker_global_kill_switch
             SET engaged = $2, reason = $3, updated_by = $4, updated_at_ns = $5, epoch = $6, updated_at = clock_timestamp()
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
        if updated.rows_affected() != 1 {
            return Err("kill_switch_state_unavailable: singleton update failed".into());
        }
        sqlx::query(
            "INSERT INTO broker_kill_switch_audit(tenant_id, epoch, engaged, operator, reason, updated_at_ns)
             VALUES($1, $2, $3, $4, $5, $6)",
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
            reason: reason.to_string(),
            updated_by: operator.to_string(),
            updated_at_ns: now_ns,
            epoch: next_epoch_u64,
        })
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed: Option<Digest32>,
        nonce: Option<Digest32>,
    ) -> Result<(Reservation, Option<(Uuid, u64)>), String> {
        let mut tx = self.begin("arkhe_operations").await?;
        // Serialize reservations for the same tenant+caller+operation atomically.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!(
                "arkhe:broker:{}:{}:{}",
                self.tenant,
                caller,
                operation.to_hex()
            ))
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        let (ks, ks_reason) = self.read_observed_kill_switch(&mut tx).await?;
        let old: Option<(Vec<u8>, String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT binding_digest, status, receipt
             FROM broker_dispatches
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
             FOR UPDATE",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let slot_state = match &old {
            None => SlotState::Empty,
            Some((old_binding, status, receipt)) => {
                if old_binding != &binding.0 {
                    SlotState::BindingConflict
                } else {
                    match (status.as_str(), receipt) {
                        ("COMPLETED", Some(_)) => SlotState::Completed,
                        ("UNCERTAIN", None) | ("RECONCILIATION_REQUIRED", None) => {
                            SlotState::Uncertain {
                                owner_matches: false,
                            }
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
                if let Some(closed) = closed {
                    let same: bool = sqlx::query_scalar(
                        "SELECT EXISTS(
                            SELECT 1 FROM broker_closed_mandates
                            WHERE tenant_id = $1 AND closed_mandate = $2 AND caller = $3 AND operation_id = $4
                         )",
                    )
                    .bind(&self.tenant)
                    .bind(closed.0.to_vec())
                    .bind(caller)
                    .bind(operation.0.to_vec())
                    .fetch_one(&mut *tx)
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
                    .bind(&self.tenant)
                    .bind(caller)
                    .bind(nonce.0.to_vec())
                    .bind(operation.0.to_vec())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                    if !same {
                        return Err("authenticated nonce binding missing".into());
                    }
                }
                let result = match old {
                    Some((_, status, Some(receipt))) if status == "COMPLETED" => {
                        Reservation::Replay(receipt)
                    }
                    Some((_, status, None))
                        if status == "UNCERTAIN" || status == "RECONCILIATION_REQUIRED" =>
                    {
                        Reservation::Uncertain
                    }
                    _ => return Err("invalid persisted broker state".into()),
                };
                tx.commit().await.map_err(|e| e.to_string())?;
                return Ok((result, None));
            }
            ReserveOutcome::Acquire => {}
        }

        let owner = Uuid::new_v4();
        let fence: i64 = 1;
        sqlx::query(
            "INSERT INTO broker_dispatches(tenant_id, caller, operation_id, binding_digest, owner_token, fence, status)
             VALUES($1, $2, $3, $4, $5, $6, 'UNCERTAIN')",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(owner)
        .bind(fence)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if let Some(closed) = closed {
            sqlx::query(
                "INSERT INTO broker_closed_mandates(tenant_id, closed_mandate, caller, operation_id)
                 VALUES($1, $2, $3, $4)",
            )
            .bind(&self.tenant)
            .bind(closed.0.to_vec())
            .bind(caller)
            .bind(operation.0.to_vec())
            .execute(&mut *tx)
            .await
            .map_err(|_| "closed mandate already consumed".to_string())?;
        }
        if let Some(nonce) = nonce {
            sqlx::query(
                "INSERT INTO broker_authenticated_nonces(tenant_id, caller, nonce, operation_id)
                 VALUES($1, $2, $3, $4)",
            )
            .bind(&self.tenant)
            .bind(caller)
            .bind(nonce.0.to_vec())
            .bind(operation.0.to_vec())
            .execute(&mut *tx)
            .await
            .map_err(|_| "authenticated nonce already consumed".to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok((Reservation::Acquired, Some((owner, 1))))
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        owner: Uuid,
        fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let fence_i64 = i64::try_from(fence).map_err(|_| "fence overflow".to_string())?;
        let mut tx = self.begin("arkhe_operations").await?;
        let ks = self
            .read_observed_kill_switch(&mut tx)
            .await
            .map(|(k, _)| k)
            .unwrap_or(ObservedKillSwitch::Unavailable);
        if decide_complete(
            ks,
            SlotState::Uncertain {
                owner_matches: true,
            },
        ) != CompleteOutcome::CommitCompleted
        {
            return Err("invalid broker completion transition".into());
        }
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'COMPLETED', receipt = $6, updated_at = clock_timestamp()
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
               AND binding_digest = $4 AND owner_token = $5 AND fence = $7
               AND status = 'UNCERTAIN'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(owner)
        .bind(receipt)
        .bind(fence_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("invalid broker completion transition".into());
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let expected_i64 =
            i64::try_from(expected_fence).map_err(|_| "fence overflow".to_string())?;
        let next_fence = expected_i64
            .checked_add(1)
            .ok_or_else(|| "fence overflow".to_string())?;
        let mut tx = self.begin("arkhe_operations").await?;
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'COMPLETED', fence = $5, receipt = $6, reconciliation_reason = NULL, updated_at = clock_timestamp()
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
               AND binding_digest = $4 AND fence = $7 AND status = 'UNCERTAIN'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(next_fence)
        .bind(receipt)
        .bind(expected_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("reconciliation completion failed: stale fence or invalid state".into());
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn escalate_manual(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        if reason.trim().is_empty() {
            return Err("reconciliation reason is required".into());
        }
        let expected_i64 =
            i64::try_from(expected_fence).map_err(|_| "fence overflow".to_string())?;
        let next_fence = expected_i64
            .checked_add(1)
            .ok_or_else(|| "fence overflow".to_string())?;
        let mut tx = self.begin("arkhe_operations").await?;
        let row: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE broker_dispatches
             SET status = 'RECONCILIATION_REQUIRED', fence = $5, reconciliation_reason = $6, updated_at = clock_timestamp()
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
               AND binding_digest = $4 AND fence = $7 AND status = 'UNCERTAIN'
             RETURNING owner_token",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(next_fence)
        .bind(reason)
        .bind(expected_i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        let Some((owner_token,)) = row else {
            return Err(
                "manual reconciliation escalation failed: stale fence or invalid state".into(),
            );
        };
        // Satisfy the existing FK from manual_reconciliation_requests -> operation_journal
        // without altering any published migration.
        sqlx::query(
            "INSERT INTO operation_journal(
                tenant_id, requested_by, operation_id, request_identity, intent_type,
                target_digest, parameters_digest, owner_token, status
             )
             VALUES($1, $2, $3, $3, 'broker-dispatch', $4, $4, $5, 'DISPATCHED')
             ON CONFLICT (tenant_id, requested_by, operation_id) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(owner_token)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        sqlx::query(
            "INSERT INTO manual_reconciliation_requests(tenant_id, requested_by, operation_id, reason)
             VALUES($1, $2, $3, $4)
             ON CONFLICT (tenant_id, requested_by, operation_id) DO NOTHING",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn operator_complete_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let expected_i64 =
            i64::try_from(expected_fence).map_err(|_| "fence overflow".to_string())?;
        let next_fence = expected_i64
            .checked_add(1)
            .ok_or_else(|| "fence overflow".to_string())?;
        let mut tx = self.begin("arkhe_operations").await?;
        let updated = sqlx::query(
            "UPDATE broker_dispatches
             SET status = 'COMPLETED', fence = $5, receipt = $6, reconciliation_reason = NULL, updated_at = clock_timestamp()
             WHERE tenant_id = $1 AND caller = $2 AND operation_id = $3
               AND binding_digest = $4 AND fence = $7 AND status = 'RECONCILIATION_REQUIRED'",
        )
        .bind(&self.tenant)
        .bind(caller)
        .bind(operation.0.to_vec())
        .bind(binding.0.to_vec())
        .bind(next_fence)
        .bind(receipt)
        .bind(expected_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() != 1 {
            return Err("operator reconciliation failed: stale fence or invalid state".into());
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    async fn list_uncertain(&self) -> Result<Vec<PgUncertainDispatch>, String> {
        let mut tx = self.begin("arkhe_read").await?;
        let rows = sqlx::query(
            "SELECT caller, operation_id, binding_digest, fence, status
             FROM broker_dispatches
             WHERE tenant_id = $1 AND status IN ('UNCERTAIN', 'RECONCILIATION_REQUIRED')
             ORDER BY fence ASC, created_at ASC",
        )
        .bind(&self.tenant)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;

        rows.into_iter()
            .map(|row| {
                let caller: String = row.try_get("caller").map_err(|e| e.to_string())?;
                let op: Vec<u8> = row.try_get("operation_id").map_err(|e| e.to_string())?;
                let binding: Vec<u8> = row.try_get("binding_digest").map_err(|e| e.to_string())?;
                let fence: i64 = row.try_get("fence").map_err(|e| e.to_string())?;
                let status: String = row.try_get("status").map_err(|e| e.to_string())?;
                let op_arr: [u8; 32] = op
                    .try_into()
                    .map_err(|_| "operation_id must be 32 bytes".to_string())?;
                let binding_arr: [u8; 32] = binding
                    .try_into()
                    .map_err(|_| "binding_digest must be 32 bytes".to_string())?;
                let fence =
                    u64::try_from(fence).map_err(|_| "negative dispatch fence".to_string())?;
                Ok(PgUncertainDispatch {
                    caller,
                    operation_id: Digest32(op_arr),
                    binding_digest: Digest32(binding_arr),
                    fence,
                    status,
                })
            })
            .collect()
    }
}
