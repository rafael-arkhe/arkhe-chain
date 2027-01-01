//! Global kill switch enforced over a restricted Unix domain socket
//! authenticated by OS peer credentials (`SO_PEERCRED` ->
//! `AuthenticatedOperator::from_os_peer`).
//!
//! Engaging the kill switch persists the state in `SqliteDispatchJournal`,
//! flips the atomic fast-path flag, and immediately invokes
//! `arkhe_barrier::preempt::preempt_target` for every active in-flight target.

use arkhe_barrier::preempt::{
    preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
};
use arkhe_core::Digest32;
use arkhe_kernel::broker_sqlite::{
    AuthenticatedOperator, GlobalKillSwitchState, InitialKillSwitchMode, SqliteDispatchJournal,
};
pub use arkhe_kernel::warden::{
    AuthorityRole, KillHookOutcome, ZombieBoundConfig, ZombieBoundMonitor,
};
use arkhe_kernel::warden::{
    CallToken, CallTokenClaims, KillHookOutcomeReport, OutcomeOrigin, OutcomeReportProducer,
    SignedWardenOrder, WardenCheckAddress, WardenError, WardenOrderKind, WardenStateSnapshot,
    WardenSubsystem, WARDEN_GLOBAL_ADDRESS,
};
use arkhe_safety_transport::{
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig,
    DEFAULT_HARDENED_SOCKET_MODE, DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Notify,
};

/// Teto máximo de bytes aceitos em uma única linha JSON do IPC Unix do kill switch (`INT-10`).
pub const MAX_KILL_SWITCH_IPC_LINE_BYTES: usize = 16_384;

/// Timeout padrão para leitura/escrita de linhas IPC no socket Unix do kill switch.
pub const DEFAULT_KILL_SWITCH_IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Limite padrão de clientes simultâneos atendidos pelo loop UDS do kill switch.
pub const DEFAULT_KILL_SWITCH_MAX_CONCURRENT_CLIENTS: usize = 64;

/// Código de erro fail-closed retornado quando um `Mutex` interno do
/// `KillSwitchController` está envenenado (`PoisonError`).
pub const ERR_KILL_SWITCH_LOCK_POISONED: &str = "kill_switch_lock_poisoned";

async fn read_bounded_ipc_line<R>(
    reader: R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<String>, String>
where
    R: AsyncRead + Unpin,
{
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut buf = Vec::new();
    let read_bytes = tokio::time::timeout(timeout, limited.read_until(b'\n', &mut buf))
        .await
        .map_err(|_| format!("ipc_read_timeout: exceeded {}ms", timeout.as_millis()))?
        .map_err(|e| format!("ipc_read_error: failed to read kill-switch IPC line: {e}"))?;
    if read_bytes == 0 {
        return Ok(None);
    }
    let line_bytes = match buf.strip_suffix(b"\n") {
        Some(stripped) => stripped,
        None => {
            if buf.len() > max_bytes {
                return Err(format!(
                    "ipc_line_too_large: kill-switch IPC line exceeded maximum size of {max_bytes} bytes"
                ));
            }
            buf.as_slice()
        }
    };
    if line_bytes.len() > max_bytes {
        return Err(format!(
            "ipc_line_too_large: kill-switch IPC line exceeded maximum size of {max_bytes} bytes"
        ));
    }
    let line = String::from_utf8(line_bytes.to_vec())
        .map_err(|e| format!("ipc_invalid_utf8: invalid UTF-8 in kill-switch IPC line: {e}"))?;
    Ok(Some(line))
}

async fn write_bounded_ipc_line<W>(
    writer: &mut W,
    out: &[u8],
    timeout: Duration,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        writer.write_all(out).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| format!("ipc_write_timeout: exceeded {}ms", timeout.as_millis()))?
    .map_err(|e| format!("ipc_write_error: failed to write kill-switch IPC line: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum KillSwitchCommand {
    Engage { reason: String },
    Disengage { reason: String },
    Status,
    Health,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchResponse {
    pub ok: bool,
    pub engaged: bool,
    pub operator: Option<String>,
    pub epoch: Option<u64>,
    pub preempted_operations: Vec<String>,
    pub error: Option<String>,
}

type InFlightMap = HashMap<Digest32, (PreemptionTarget, PreemptionPhase)>;

/// Thread-safe global kill-switch controller backed by `SqliteDispatchJournal`,
/// tracking active in-flight executions for immediate preemption, and optionally
/// extending the kill switch with the Warden W1–W4 subsystem without creating a duplicate daemon.
pub struct KillSwitchController {
    journal: Mutex<SqliteDispatchJournal>,
    engaged: AtomicBool,
    in_flight: Mutex<InFlightMap>,
    preempt_notify: Notify,
    warden: Option<Arc<WardenSubsystem>>,
    zombie_bound_monitor: Option<ZombieBoundMonitor>,
}

impl KillSwitchController {
    pub fn open(db_path: &Path, initial_mode: InitialKillSwitchMode) -> Result<Self, String> {
        let journal = SqliteDispatchJournal::open_with_kill_switch_mode(db_path, initial_mode)?;
        let state = journal.global_kill_switch_state()?;
        Ok(Self {
            journal: Mutex::new(journal),
            engaged: AtomicBool::new(state.engaged),
            in_flight: Mutex::new(HashMap::new()),
            preempt_notify: Notify::new(),
            warden: None,
            zombie_bound_monitor: None,
        })
    }

    /// Anexa o subsistema Warden (W1–W4) ao controlador de kill-switch existente,
    /// sem criar um daemon duplicado.
    pub fn with_warden(mut self, warden: Arc<WardenSubsystem>) -> Self {
        self.warden = Some(warden);
        self
    }

    /// Configura o monitor canônico de limite de vida zumbi em milissegundos (`R-I37`:
    /// `w_max_ms + delta_h_ms + epsilon_ms`).
    pub fn with_zombie_bound_monitor(mut self, monitor: ZombieBoundMonitor) -> Self {
        self.zombie_bound_monitor = Some(monitor);
        self
    }

    /// Retorna referência ao subsistema Warden acoplado, quando configurado.
    pub fn warden(&self) -> Option<&Arc<WardenSubsystem>> {
        self.warden.as_ref()
    }

    /// Retorna o monitor de limite de vida zumbi em milissegundos (`R-I37`), quando configurado.
    pub fn zombie_bound_monitor(&self) -> Option<ZombieBoundMonitor> {
        self.zombie_bound_monitor
    }

    /// Processa uma ordem Warden assinada aplicando o contrato canônico W1–W4:
    /// - validação de reset por autoridade não-operador via [`AuthorityRole::can_reset_latch`] (`R-I40`);
    /// - imposição de limite de vida zumbi em ms via [`ZombieBoundMonitor`] (`R-I37`);
    /// - emissão exclusiva dos 7 outcomes canônicos [`KillHookOutcome`] com [`OutcomeOrigin::Warden`] (`R-I38`, `R-I39`).
    pub fn apply_warden_order_with_authority(
        &self,
        order: &SignedWardenOrder,
        authority_role: Option<AuthorityRole>,
        in_flight_age_ms: Option<u64>,
        now_secs: u64,
        driver: &dyn PreemptionDriver,
    ) -> Result<(WardenStateSnapshot, Option<KillHookOutcomeReport>), WardenError> {
        let warden = self
            .warden
            .as_ref()
            .ok_or_else(|| WardenError::MissingCheckAddress {
                address: order.payload.target_address.clone(),
            })?;

        if order.payload.kind == WardenOrderKind::ResetLatch {
            match authority_role {
                Some(role) if !role.can_reset_latch() => {
                    return Err(WardenError::NonOperatorAuthorityRequired { role: Some(role) });
                }
                Some(role) => {
                    if let Some(payload_role) = order.payload.authority_role {
                        if !payload_role.can_reset_latch() {
                            return Err(WardenError::NonOperatorAuthorityRequired {
                                role: Some(payload_role),
                            });
                        }
                        if payload_role != role {
                            return Err(WardenError::InvalidOrderPayload {
                                reason: format!(
                                    "divergência de authority_role no ResetLatch: chamador={role:?}, payload={payload_role:?}"
                                ),
                            });
                        }
                    }
                }
                None => match order.payload.authority_role {
                    Some(role) if role.can_reset_latch() => {}
                    other => {
                        return Err(WardenError::NonOperatorAuthorityRequired { role: other });
                    }
                },
            }
        }

        let started = Instant::now();
        let (validated, snapshot) = warden.process_order(order, now_secs)?;
        let payload = validated.payload();

        if payload.kind != WardenOrderKind::LatchAndRevoke {
            return Ok((snapshot, None));
        }

        let target_address = &payload.target_address;

        let targets: Vec<(Digest32, PreemptionTarget, PreemptionPhase)> = self
            .lock_in_flight()
            .map_err(|_| WardenError::LockPoisoned)?
            .iter()
            .map(|(op, (t, p))| (*op, t.clone(), *p))
            .collect();

        let mut any_unconfirmed = false;
        for (_op, target, phase) in targets {
            let outcome = preempt_target(&target, phase, driver);
            if matches!(
                outcome,
                Preemption::PreemptedUncertain { .. } | Preemption::Failed { .. }
            ) {
                any_unconfirmed = true;
            }
        }

        if let Some(monitor) = self.zombie_bound_monitor {
            let observed_age_ms = in_flight_age_ms.unwrap_or_else(|| {
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
            });
            if let Err(err @ WardenError::ZombieBoundExceeded { age_ms, bound_ms }) =
                monitor.check_age(observed_age_ms)
            {
                let detail = format!(
                    "limite de vida zumbi excedido em W4 ({age_ms}ms > {bound_ms}ms); classificado como UNKNOWN pelo Warden"
                );
                let _ = warden.outcome_producer.record_transition(
                    &payload.order_id,
                    target_address,
                    KillHookOutcome::Unknown,
                    OutcomeOrigin::Warden,
                    now_secs,
                    &detail,
                );
                arkhe_telemetry::record_rpc_duration(
                    "warden_outcome",
                    KillHookOutcome::Unknown.as_str(),
                    started.elapsed(),
                );
                return Err(err);
            }
        }

        let (final_state, detail) = if any_unconfirmed {
            (
                KillHookOutcome::Indeterminate,
                "preempção pós-dispatch ou falha de driver; efeito indeterminado",
            )
        } else {
            (
                KillHookOutcome::Aborted,
                "todos os alvos em voo abortados com confirmação",
            )
        };
        let report = warden.outcome_producer.record_transition(
            &payload.order_id,
            target_address,
            final_state,
            OutcomeOrigin::Warden,
            now_secs,
            detail,
        )?;
        arkhe_telemetry::record_rpc_duration(
            "warden_outcome",
            report.current_state.as_str(),
            started.elapsed(),
        );
        Ok((snapshot, Some(report)))
    }

    /// Registra explicitamente um outcome canônico [`KillHookOutcome`] em W4,
    /// impondo exclusividade de [`KillHookOutcome::Unknown`] para [`OutcomeOrigin::Warden`] (`R-I38`, `R-I39`).
    pub fn record_warden_outcome(
        &self,
        order_id: &str,
        target_address: &str,
        outcome: KillHookOutcome,
        origin: OutcomeOrigin,
        recorded_at: u64,
        detail: &str,
    ) -> Result<KillHookOutcomeReport, WardenError> {
        let warden = self
            .warden
            .as_ref()
            .ok_or_else(|| WardenError::MissingCheckAddress {
                address: target_address.to_string(),
            })?;
        warden.outcome_producer.record_transition(
            order_id,
            target_address,
            outcome,
            origin,
            recorded_at,
            detail,
        )
    }

    /// Consulta pré-tool obrigatória (`R-I26`): exige kill-switch global aberto e consulta
    /// `WardenCheckAddress::check_address` (W3), emitindo `CallToken` Ed25519 de vida curta.
    pub fn check_address(
        &self,
        address: &str,
        grant_id: &str,
        operation_id: &str,
        now_secs: u64,
    ) -> Result<CallToken, WardenError> {
        if let Err(reason) = self.check() {
            return Err(WardenError::AddressLatched {
                address: WARDEN_GLOBAL_ADDRESS.to_string(),
                reason,
            });
        }
        let warden = self
            .warden
            .as_ref()
            .ok_or_else(|| WardenError::MissingCheckAddress {
                address: address.to_string(),
            })?;
        warden
            .check_address
            .check_address(address, grant_id, operation_id, now_secs)
    }

    /// Verificação de `CallToken` no receptor/dispatch (`R-I27`): falha fechado se o kill-switch
    /// global estiver acionado ou se o `CallToken` estiver ausente, inválido, expirado ou reutilizado.
    pub fn verify_call_token(
        &self,
        token: Option<&CallToken>,
        expected_address: &str,
        expected_operation_id: &str,
        now_secs: u64,
    ) -> Result<CallTokenClaims, WardenError> {
        if let Err(reason) = self.check() {
            return Err(WardenError::AddressLatched {
                address: WARDEN_GLOBAL_ADDRESS.to_string(),
                reason,
            });
        }
        let token = token.ok_or(WardenError::MissingCallToken)?;
        let warden = self
            .warden
            .as_ref()
            .ok_or_else(|| WardenError::MissingCheckAddress {
                address: expected_address.to_string(),
            })?;
        warden.check_address.verify_call_token(
            Some(token),
            expected_address,
            expected_operation_id,
            now_secs,
        )
    }

    /// Processa uma ordem Warden assinada (W1 -> W2 -> preempção -> W4 OutcomeReport).
    pub fn apply_warden_order(
        &self,
        order: &SignedWardenOrder,
        now_secs: u64,
        driver: &dyn PreemptionDriver,
    ) -> Result<(WardenStateSnapshot, Option<KillHookOutcomeReport>), WardenError> {
        self.apply_warden_order_with_authority(
            order,
            order.payload.authority_role,
            None,
            now_secs,
            driver,
        )
    }

    fn lock_journal(&self) -> Result<MutexGuard<'_, SqliteDispatchJournal>, String> {
        self.journal.lock().map_err(|_| {
            self.engaged.store(true, Ordering::SeqCst);
            self.preempt_notify.notify_waiters();
            ERR_KILL_SWITCH_LOCK_POISONED.to_owned()
        })
    }

    fn lock_in_flight(&self) -> Result<MutexGuard<'_, InFlightMap>, String> {
        self.in_flight.lock().map_err(|_| {
            self.engaged.store(true, Ordering::SeqCst);
            self.preempt_notify.notify_waiters();
            ERR_KILL_SWITCH_LOCK_POISONED.to_owned()
        })
    }

    /// Fail-closed check invoked before claiming or dispatching work.
    pub fn check(&self) -> Result<(), String> {
        if self.engaged.load(Ordering::SeqCst) {
            return Err("kill_switch_engaged".into());
        }
        let guard = self.lock_journal()?;
        let state = guard.global_kill_switch_state()?;
        if state.engaged {
            self.engaged.store(true, Ordering::SeqCst);
            return Err(format!("kill_switch_engaged: {}", state.reason));
        }
        Ok(())
    }

    pub fn is_engaged(&self) -> bool {
        self.engaged.load(Ordering::SeqCst)
    }

    pub fn state(&self) -> Result<GlobalKillSwitchState, String> {
        if self.in_flight.is_poisoned() {
            self.engaged.store(true, Ordering::SeqCst);
            self.preempt_notify.notify_waiters();
            return Err(ERR_KILL_SWITCH_LOCK_POISONED.to_owned());
        }
        self.lock_journal()?.global_kill_switch_state()
    }

    /// Register an active in-flight target so an emergency stop preempts it.
    pub fn register_in_flight(
        &self,
        operation_id: Digest32,
        target: PreemptionTarget,
        phase: PreemptionPhase,
    ) -> Result<(), String> {
        match self.lock_in_flight() {
            Ok(mut guard) => {
                guard.insert(operation_id, (target, phase));
                Ok(())
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    operation_id = %operation_id.to_hex(),
                    "mutex in_flight do kill switch envenenado em register_in_flight; acionando modo fail-closed"
                );
                Err(err)
            }
        }
    }

    /// Remove a finished operation from the active in-flight registry.
    pub fn unregister_in_flight(&self, operation_id: Digest32) -> Result<(), String> {
        match self.lock_in_flight() {
            Ok(mut guard) => {
                guard.remove(&operation_id);
                Ok(())
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    operation_id = %operation_id.to_hex(),
                    "mutex in_flight do kill switch envenenado em unregister_in_flight; acionando modo fail-closed"
                );
                Err(err)
            }
        }
    }

    /// Wait until a kill-switch engagement triggers preemption.
    pub async fn notified_preempt(&self) {
        if self.is_engaged() {
            return;
        }
        self.preempt_notify.notified().await;
    }

    /// Engage the kill switch as an OS-peer-authenticated operator and preempt
    /// all currently in-flight executions.
    pub fn engage_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        driver: &dyn PreemptionDriver,
    ) -> Result<(GlobalKillSwitchState, Vec<(Digest32, Preemption)>), String> {
        let now_ns = unix_now_ns();
        let mut guard = match self.lock_journal() {
            Ok(guard) => guard,
            Err(err) => {
                if let Ok(in_flight) = self.lock_in_flight() {
                    let targets: Vec<(PreemptionTarget, PreemptionPhase)> =
                        in_flight.values().map(|(t, p)| (t.clone(), *p)).collect();
                    drop(in_flight);
                    for (target, phase) in targets {
                        let _ = preempt_target(&target, phase, driver);
                    }
                }
                return Err(err);
            }
        };
        let state = guard.engage_global_kill_switch_as(operator, reason, now_ns)?;
        drop(guard);
        self.engaged.store(true, Ordering::SeqCst);
        self.preempt_notify.notify_waiters();

        let targets: Vec<(Digest32, PreemptionTarget, PreemptionPhase)> = self
            .lock_in_flight()?
            .iter()
            .map(|(op, (t, p))| (*op, t.clone(), *p))
            .collect();

        let mut outcomes = Vec::with_capacity(targets.len());
        let mut any_unconfirmed = false;
        for (op, target, phase) in targets {
            let outcome = preempt_target(&target, phase, driver);
            if matches!(
                outcome,
                Preemption::PreemptedUncertain { .. } | Preemption::Failed { .. }
            ) {
                any_unconfirmed = true;
            }
            outcomes.push((op, outcome));
        }

        if let Some(warden) = &self.warden {
            let order_id = format!("kill-switch-epoch-{}", state.epoch);
            let now_secs = u64::try_from(now_ns / 1_000_000_000).unwrap_or(0);
            let (final_state, detail) = if any_unconfirmed {
                (
                    KillHookOutcome::Indeterminate,
                    format!(
                        "{reason}: ao menos um alvo pós-dispatch/falho permanece indeterminado"
                    ),
                )
            } else {
                (
                    KillHookOutcome::Aborted,
                    format!("{reason}: preempção global abortada com confirmação"),
                )
            };
            let _ = warden.outcome_producer.record_transition(
                &order_id,
                WARDEN_GLOBAL_ADDRESS,
                final_state,
                OutcomeOrigin::Warden,
                now_secs,
                &detail,
            );
        }

        Ok((state, outcomes))
    }

    /// Disengage the kill switch as an OS-peer-authenticated operator.
    pub fn disengage_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
    ) -> Result<GlobalKillSwitchState, String> {
        let now_ns = unix_now_ns();
        let state = self
            .lock_journal()?
            .disengage_global_kill_switch_as(operator, reason, now_ns)?;
        self.engaged.store(false, Ordering::SeqCst);
        Ok(state)
    }
}

impl arkhe_governance::authority_snapshot::KillSwitchStateProvider for KillSwitchController {
    fn kill_switch_status(
        &self,
    ) -> Result<arkhe_governance::authority_snapshot::KillSwitchStatus, String> {
        let state = self.state()?;
        Ok(arkhe_governance::authority_snapshot::KillSwitchStatus {
            engaged: state.engaged,
            epoch: state.epoch,
        })
    }
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Bind and serve the restricted Unix domain socket for kill-switch and health commands.
/// Authenticates every peer exclusively via Linux `SO_PEERCRED` (`peer_cred()`).
pub async fn serve_unix_socket(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let ctrl_check = Arc::clone(&controller);
    let registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-broker-daemon").with_check(
            arkhe_health::SyncHealthCheck::new("kill_switch", move || ctrl_check.state().is_ok()),
        ),
    );
    serve_unix_socket_with_health_and_watch(
        socket_path,
        allowed_operator_uids,
        controller,
        driver,
        registry,
        shutdown,
    )
    .await
}

/// Bind and serve the restricted Unix domain socket with a custom [`arkhe_health::HealthRegistry`].
pub async fn serve_unix_socket_with_health(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    health_registry: Arc<arkhe_health::HealthRegistry>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let listener = bind_unix_socket(
        socket_path,
        allowed_operator_uids.clone(),
        DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
    )?;
    let handle = tokio::spawn(async move {
        let _keep_tx_alive = _tx;
        run_unix_socket_loop(
            listener,
            allowed_operator_uids,
            controller,
            driver,
            health_registry,
            DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
            rx,
        )
        .await;
    });
    Ok(handle)
}

/// Bind and serve the restricted Unix domain socket with a custom [`arkhe_health::HealthRegistry`]
/// and a `watch::Receiver<bool>` shutdown channel.
pub async fn serve_unix_socket_with_health_and_watch(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    health_registry: Arc<arkhe_health::HealthRegistry>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    serve_unix_socket_with_limits(
        socket_path,
        allowed_operator_uids,
        DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
        controller,
        driver,
        health_registry,
        shutdown,
    )
    .await
}

/// Bind and serve the restricted Unix domain socket with explicit concurrency and IPC timeout limits.
#[allow(clippy::too_many_arguments)]
pub async fn serve_unix_socket_with_limits(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    max_concurrent_connections: usize,
    ipc_timeout: Duration,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    health_registry: Arc<arkhe_health::HealthRegistry>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = bind_unix_socket(
        socket_path,
        allowed_operator_uids.clone(),
        max_concurrent_connections,
        ipc_timeout,
    )?;
    let handle = tokio::spawn(async move {
        run_unix_socket_loop(
            listener,
            allowed_operator_uids,
            controller,
            driver,
            health_registry,
            ipc_timeout,
            shutdown,
        )
        .await;
    });
    Ok(handle)
}

/// Bind and serve the restricted Unix domain socket under an [`arkhe_supervisor::ShutdownToken`],
/// stopping accepts on shutdown and draining active peer connections before returning.
pub async fn serve_unix_socket_with_shutdown(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    shutdown: arkhe_supervisor::ShutdownToken,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let ctrl_check = Arc::clone(&controller);
    let registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-broker-daemon").with_check(
            arkhe_health::SyncHealthCheck::new("kill_switch", move || ctrl_check.state().is_ok()),
        ),
    );
    serve_unix_socket_with_health_and_shutdown(
        socket_path,
        allowed_operator_uids,
        controller,
        driver,
        registry,
        shutdown,
    )
    .await
}

/// Bind and serve the restricted Unix domain socket with a custom [`arkhe_health::HealthRegistry`]
/// and an [`arkhe_supervisor::ShutdownToken`].
pub async fn serve_unix_socket_with_health_and_shutdown(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    health_registry: Arc<arkhe_health::HealthRegistry>,
    shutdown: arkhe_supervisor::ShutdownToken,
) -> Result<tokio::task::JoinHandle<()>, String> {
    serve_unix_socket_with_health_and_watch(
        socket_path,
        allowed_operator_uids,
        controller,
        driver,
        health_registry,
        shutdown.subscribe(),
    )
    .await
}

fn bind_unix_socket(
    socket_path: &Path,
    allowed_operator_uids: Vec<u32>,
    max_concurrent_connections: usize,
    read_timeout: Duration,
) -> Result<HardenedUnixListener, String> {
    HardenedUnixListener::bind(
        socket_path,
        HardenedUnixListenerConfig {
            socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids: allowed_operator_uids,
            max_concurrent_connections,
            read_timeout,
            write_timeout: read_timeout,
        },
    )
    .map_err(|e| {
        format!(
            "failed to bind hardened kill-switch socket {}: {e}",
            socket_path.display()
        )
    })
}

async fn run_unix_socket_loop(
    listener: HardenedUnixListener,
    allowed_operator_uids: Vec<u32>,
    controller: Arc<KillSwitchController>,
    driver: Arc<dyn PreemptionDriver>,
    health_registry: Arc<arkhe_health::HealthRegistry>,
    ipc_timeout: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut peer_tasks = tokio::task::JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        while peer_tasks.try_join_next().is_some() {}
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok(conn) = accepted else {
                    break;
                };
                let allowed = allowed_operator_uids.clone();
                let ctrl = controller.clone();
                let drv = driver.clone();
                let health = health_registry.clone();
                peer_tasks.spawn(async move {
                    let _ = handle_peer(conn, &allowed, &ctrl, &*drv, &health, ipc_timeout).await;
                });
            }
        }
    }
    drop(listener);
    while peer_tasks.join_next().await.is_some() {}
}

fn parse_kill_switch_command(raw: &str) -> Result<KillSwitchCommand, String> {
    let map: serde_json::Map<String, serde_json::Value> =
        arkhe_core::canonical::from_strict_json_slice(raw.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(cmd) = map.get("command").and_then(|v| v.as_str()) {
        if matches!(cmd, "status" | "health") {
            if let Some(extra_key) = map.keys().find(|k| k.as_str() != "command") {
                return Err(format!(
                    "unknown field `{extra_key}`, expected only `command` for `{cmd}`"
                ));
            }
        }
    }
    serde_json::from_value::<KillSwitchCommand>(serde_json::Value::Object(map))
        .map_err(|e| e.to_string())
}

async fn handle_peer(
    conn: HardenedUnixConnection,
    allowed_operator_uids: &[u32],
    controller: &KillSwitchController,
    driver: &dyn PreemptionDriver,
    health_registry: &arkhe_health::HealthRegistry,
    ipc_timeout: Duration,
) -> Result<(), String> {
    let cred = conn.peer_credentials();
    let uid = cred.uid;
    let pid = cred.pid;
    let (reader_half, writer_half, _guard) = conn.into_split();
    handle_peer_io(
        reader_half,
        writer_half,
        uid,
        pid,
        allowed_operator_uids,
        controller,
        driver,
        health_registry,
        ipc_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_io<R, W>(
    reader_half: R,
    mut writer_half: W,
    uid: u32,
    pid: Option<i32>,
    allowed_operator_uids: &[u32],
    controller: &KillSwitchController,
    driver: &dyn PreemptionDriver,
    health_registry: &arkhe_health::HealthRegistry,
    ipc_timeout: Duration,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let start = Instant::now();

    if !allowed_operator_uids.contains(&uid) {
        let elapsed = start.elapsed();
        let status = arkhe_telemetry::rpc_status(false);
        arkhe_telemetry::record_rpc_duration("kill_switch_auth", status, elapsed);
        arkhe_observability::record_rpc_request(
            "arkhe-broker-daemon",
            "kill_switch_auth",
            status,
            elapsed,
        );
        let resp = KillSwitchResponse {
            ok: false,
            engaged: controller.is_engaged(),
            operator: None,
            epoch: None,
            preempted_operations: Vec::new(),
            error: Some(format!("unauthorized_os_peer_uid:{uid}")),
        };
        let mut out = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
        out.push(b'\n');
        let _ = write_bounded_ipc_line(&mut writer_half, &out, ipc_timeout).await;
        return Ok(());
    }

    let operator = AuthenticatedOperator::from_os_peer(uid, pid);
    let line = match read_bounded_ipc_line(reader_half, MAX_KILL_SWITCH_IPC_LINE_BYTES, ipc_timeout)
        .await
    {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(err) => {
            let elapsed = start.elapsed();
            let status = arkhe_telemetry::rpc_status(false);
            arkhe_telemetry::record_rpc_duration("kill_switch_ipc_read", status, elapsed);
            arkhe_observability::record_rpc_request(
                "arkhe-broker-daemon",
                "kill_switch_ipc_read",
                status,
                elapsed,
            );
            if !err.starts_with("ipc_read_timeout") {
                let resp = KillSwitchResponse {
                    ok: false,
                    engaged: controller.is_engaged(),
                    operator: Some(operator.as_str().to_owned()),
                    epoch: None,
                    preempted_operations: Vec::new(),
                    error: Some(err.clone()),
                };
                if let Ok(mut out) = serde_json::to_vec(&resp) {
                    out.push(b'\n');
                    let _ = write_bounded_ipc_line(&mut writer_half, &out, ipc_timeout).await;
                }
            }
            return Err(err);
        }
    };
    let parsed = parse_kill_switch_command(line.trim());
    if matches!(parsed, Ok(KillSwitchCommand::Health)) {
        let report = health_registry.readiness().await;
        let health_resp = arkhe_health::ipc::HealthIpcResponse::from_report(report);
        let elapsed = start.elapsed();
        let status = arkhe_telemetry::rpc_status(health_resp.ready);
        arkhe_telemetry::record_rpc_duration("kill_switch_health", status, elapsed);
        arkhe_observability::record_rpc_request(
            "arkhe-broker-daemon",
            "kill_switch_health",
            status,
            elapsed,
        );
        let mut out = serde_json::to_vec(&health_resp).map_err(|e| e.to_string())?;
        out.push(b'\n');
        write_bounded_ipc_line(&mut writer_half, &out, ipc_timeout).await?;
        return Ok(());
    }
    let rpc_method = match &parsed {
        Ok(KillSwitchCommand::Engage { .. }) => "kill_switch_engage",
        Ok(KillSwitchCommand::Disengage { .. }) => "kill_switch_disengage",
        Ok(KillSwitchCommand::Status) => "kill_switch_status",
        Ok(KillSwitchCommand::Health) => "kill_switch_health",
        Err(_) => "kill_switch_decode",
    };
    let response = match parsed {
        Ok(KillSwitchCommand::Health) => unreachable!(),
        Ok(KillSwitchCommand::Engage { reason }) => {
            match controller.engage_as(&operator, &reason, driver) {
                Ok((state, preempted)) => KillSwitchResponse {
                    ok: true,
                    engaged: state.engaged,
                    operator: Some(state.updated_by),
                    epoch: Some(state.epoch),
                    preempted_operations: preempted
                        .into_iter()
                        .map(|(op, _)| op.to_hex())
                        .collect(),
                    error: None,
                },
                Err(e) => KillSwitchResponse {
                    ok: false,
                    engaged: controller.is_engaged(),
                    operator: Some(operator.as_str().to_owned()),
                    epoch: None,
                    preempted_operations: Vec::new(),
                    error: Some(e),
                },
            }
        }
        Ok(KillSwitchCommand::Disengage { reason }) => {
            match controller.disengage_as(&operator, &reason) {
                Ok(state) => KillSwitchResponse {
                    ok: true,
                    engaged: state.engaged,
                    operator: Some(state.updated_by),
                    epoch: Some(state.epoch),
                    preempted_operations: Vec::new(),
                    error: None,
                },
                Err(e) => KillSwitchResponse {
                    ok: false,
                    engaged: controller.is_engaged(),
                    operator: Some(operator.as_str().to_owned()),
                    epoch: None,
                    preempted_operations: Vec::new(),
                    error: Some(e),
                },
            }
        }
        Ok(KillSwitchCommand::Status) => match controller.state() {
            Ok(state) => KillSwitchResponse {
                ok: true,
                engaged: state.engaged,
                operator: Some(state.updated_by),
                epoch: Some(state.epoch),
                preempted_operations: Vec::new(),
                error: None,
            },
            Err(e) => KillSwitchResponse {
                ok: false,
                engaged: true,
                operator: None,
                epoch: None,
                preempted_operations: Vec::new(),
                error: Some(e),
            },
        },
        Err(e) => KillSwitchResponse {
            ok: false,
            engaged: controller.is_engaged(),
            operator: Some(operator.as_str().to_owned()),
            epoch: None,
            preempted_operations: Vec::new(),
            error: Some(format!("invalid kill-switch command: {e}")),
        },
    };

    let elapsed = start.elapsed();
    let status = arkhe_telemetry::rpc_status(response.ok);
    arkhe_telemetry::record_rpc_duration(rpc_method, status, elapsed);
    arkhe_observability::record_rpc_request("arkhe-broker-daemon", rpc_method, status, elapsed);

    let mut out = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    out.push(b'\n');
    write_bounded_ipc_line(&mut writer_half, &out, ipc_timeout).await?;
    Ok(())
}

/// Client helper to send a command over the restricted Unix domain socket.
pub async fn send_unix_command(
    socket_path: &Path,
    command: &KillSwitchCommand,
) -> Result<KillSwitchResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("failed to connect to kill-switch socket: {e}"))?;
    let mut payload = serde_json::to_vec(command).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;

    let line = read_bounded_ipc_line(
        stream,
        MAX_KILL_SWITCH_IPC_LINE_BYTES,
        DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
    )
    .await?
    .ok_or_else(|| "empty response from kill-switch socket".to_owned())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid response: {e}"))
}

/// Consulta estruturada de saúde (`{"command":"health"}`) sobre o socket Unix autenticado.
pub async fn send_health_probe(
    socket_path: &Path,
) -> Result<arkhe_health::ipc::HealthIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("failed to connect to kill-switch socket: {e}"))?;
    let mut payload = serde_json::to_vec(&KillSwitchCommand::Health).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;

    let line = read_bounded_ipc_line(
        stream,
        MAX_KILL_SWITCH_IPC_LINE_BYTES,
        DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
    )
    .await?
    .ok_or_else(|| "empty health response from kill-switch socket".to_owned())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid health response: {e}"))
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use crate::config::current_effective_uid;
    use arkhe_barrier::preempt::{PreemptionDriver, PreemptionTarget, TerminationResult};
    use arkhe_health::heartbeat::{HeartbeatCheck, HeartbeatLease};

    pub(super) struct DummyPreemptionDriver;

    impl PreemptionDriver for DummyPreemptionDriver {
        fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
            TerminationResult::Terminated
        }
    }

    #[tokio::test]
    async fn unix_socket_health_probe_reports_ready_and_degraded_on_heartbeat_expiry() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-broker-health-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("broker.sock");
        let db_path = dir.join("kill_switch.db");

        let controller =
            Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Open).unwrap());
        let lease = HeartbeatLease::new(Duration::from_millis(60));
        let ctrl_check = Arc::clone(&controller);
        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-broker-daemon")
                .with_check(arkhe_health::SyncHealthCheck::new(
                    "kill_switch",
                    move || ctrl_check.state().is_ok(),
                ))
                .with_check(HeartbeatCheck::new("dispatch_loop", lease.clone())),
        );

        let uid = current_effective_uid().unwrap();
        let handle = serve_unix_socket_with_health(
            &socket_path,
            vec![uid],
            controller,
            Arc::new(DummyPreemptionDriver),
            registry,
        )
        .await
        .unwrap();

        let healthy = send_health_probe(&socket_path).await.unwrap();
        assert!(healthy.alive);
        assert!(healthy.ready);
        assert_eq!(healthy.service, "arkhe-broker-daemon");
        assert_eq!(
            healthy.components.get("kill_switch"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );
        assert_eq!(
            healthy.components.get("dispatch_loop"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );

        tokio::time::sleep(Duration::from_millis(90)).await;
        let degraded = send_health_probe(&socket_path).await.unwrap();
        assert!(degraded.alive);
        assert!(!degraded.ready);
        assert_eq!(
            degraded.components.get("dispatch_loop"),
            Some(&arkhe_health::ComponentStatus::Unavailable)
        );

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kill_switch_ipc_rejects_oversized_line_and_times_out_idle_peer_fail_closed() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-ipc-hardening-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("broker.sock");
        let db_path = dir.join("kill_switch.db");
        let unauth_socket_path = dir.join("broker-unauth.sock");
        let idle_socket_path = dir.join("broker-idle.sock");
        let mock_socket_path = dir.join("mock-oversized.sock");

        let controller =
            Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Open).unwrap());
        let ctrl_check = Arc::clone(&controller);
        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-broker-daemon").with_check(
                arkhe_health::SyncHealthCheck::new("kill_switch", move || {
                    ctrl_check.state().is_ok()
                }),
            ),
        );

        let uid = current_effective_uid().unwrap();

        // 1. Sobe serve_unix_socket_with_health e envia payload > MAX_KILL_SWITCH_IPC_LINE_BYTES sem '\n'.
        let server_handle = serve_unix_socket_with_health(
            &socket_path,
            vec![uid],
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            Arc::clone(&registry),
        )
        .await
        .unwrap();

        {
            let mut stream = UnixStream::connect(&socket_path).await.unwrap();
            let oversized = vec![b'a'; MAX_KILL_SWITCH_IPC_LINE_BYTES + 1024];
            let _ = stream.write_all(&oversized).await;

            let mut resp_line = String::new();
            let mut reader = BufReader::new(stream);
            let read_res =
                tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut resp_line))
                    .await
                    .expect("server must reject oversized line without waiting for newline or OOM")
                    .expect("reading fail-closed rejection response should not fail");

            assert!(
                read_res > 0,
                "expected fail-closed JSON rejection for oversized payload"
            );
            let resp: KillSwitchResponse =
                serde_json::from_str(resp_line.trim()).expect("valid fail-closed JSON response");
            assert!(!resp.ok, "oversized payload must be rejected fail-closed");
            assert!(
                resp.error
                    .as_deref()
                    .unwrap_or_default()
                    .contains("ipc_line_too_large"),
                "expected ipc_line_too_large error, got {:?}",
                resp.error
            );
        }

        // Servidor continua responsivo após rejeição fail-closed.
        let status_after = send_unix_command(&socket_path, &KillSwitchCommand::Status)
            .await
            .expect("server must remain responsive after rejecting oversized line");
        assert!(status_after.ok);
        server_handle.abort();

        // 2. Peer não autorizado deve ser rejeitado via SO_PEERCRED pré-spawn pelo HardenedUnixListener
        //    (conexão encerrada imediatamente em modo fail-closed, sem bytes retornados).
        let unauth_handle = serve_unix_socket_with_health(
            &unauth_socket_path,
            vec![uid.wrapping_add(1)],
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            Arc::clone(&registry),
        )
        .await
        .unwrap();
        {
            let stream = UnixStream::connect(&unauth_socket_path).await.unwrap();
            let mut resp_line = String::new();
            let mut reader = BufReader::new(stream);
            let read_res =
                tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut resp_line))
                    .await
                    .expect("unauthorized peer must be rejected immediately before reading bytes");
            assert!(
                matches!(read_res, Ok(0))
                    || matches!(
                        read_res.as_ref().err().map(std::io::Error::kind),
                        Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                    ),
                "peer não autorizado deve ser encerrado fail-closed pelo HardenedUnixListener, obtido: {read_res:?}"
            );
            assert!(
                resp_line.is_empty(),
                "peer não autorizado não pode receber dados"
            );
        }
        unauth_handle.abort();

        // 3. Peer ocioso (sem enviar '\n') não pode travar shutdown gracioso além do orçamento de timeout.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let idle_handle = serve_unix_socket_with_health_and_watch(
            &idle_socket_path,
            vec![uid],
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            Arc::clone(&registry),
            shutdown_rx,
        )
        .await
        .unwrap();

        let _idle_peer = UnixStream::connect(&idle_socket_path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown_tx.send(true).unwrap();

        tokio::time::timeout(
            DEFAULT_KILL_SWITCH_IPC_TIMEOUT + Duration::from_secs(2),
            idle_handle,
        )
        .await
        .expect("server shutdown must complete within IPC timeout budget even with idle peer")
        .expect("server task should exit cleanly");
        drop(_idle_peer);

        // 4. Listener mock retornando resposta > MAX_KILL_SWITCH_IPC_LINE_BYTES faz send_unix_command e send_health_probe falharem fechados.
        let mock_listener = tokio::net::UnixListener::bind(&mock_socket_path).unwrap();
        let mock_server = tokio::spawn(async move {
            // Conexão 1: resposta gigante para send_unix_command
            if let Ok((mut stream, _)) = mock_listener.accept().await {
                let mut req = String::new();
                let (r, mut w) = stream.split();
                let _ = BufReader::new(r).read_line(&mut req).await;
                let oversized_resp = KillSwitchResponse {
                    ok: true,
                    engaged: false,
                    operator: Some("mock".to_string()),
                    epoch: Some(1),
                    preempted_operations: Vec::new(),
                    error: Some("x".repeat(MAX_KILL_SWITCH_IPC_LINE_BYTES + 1024)),
                };
                let mut out = serde_json::to_vec(&oversized_resp).unwrap();
                out.push(b'\n');
                let _ = w.write_all(&out).await;
            }
            // Conexão 2: resposta gigante para send_health_probe
            if let Ok((mut stream, _)) = mock_listener.accept().await {
                let mut req = String::new();
                let (r, mut w) = stream.split();
                let _ = BufReader::new(r).read_line(&mut req).await;
                let oversized_health = serde_json::json!({
                    "service": "s".repeat(MAX_KILL_SWITCH_IPC_LINE_BYTES + 1024),
                    "alive": true,
                    "ready": true,
                    "components": {}
                });
                let mut out = serde_json::to_vec(&oversized_health).unwrap();
                out.push(b'\n');
                let _ = w.write_all(&out).await;
            }
        });

        let cmd_err = send_unix_command(&mock_socket_path, &KillSwitchCommand::Status)
            .await
            .expect_err("send_unix_command must fail closed on oversized response");
        assert!(
            cmd_err.contains("ipc_line_too_large"),
            "expected ipc_line_too_large from send_unix_command, got: {cmd_err}"
        );

        let health_err = send_health_probe(&mock_socket_path)
            .await
            .expect_err("send_health_probe must fail closed on oversized response");
        assert!(
            health_err.contains("ipc_line_too_large"),
            "expected ipc_line_too_large from send_health_probe, got: {health_err}"
        );

        let _ = mock_server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kill_switch_poisoned_mutex_fails_closed_without_panic_and_degrades_health_probe() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-poisoned-lock-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("broker-poisoned.sock");
        let db_path = dir.join("kill_switch_journal.db");
        let db_path_engage_journal = dir.join("kill_switch_engage_journal.db");
        let db_path_in_flight = dir.join("kill_switch_in_flight.db");
        let db_path_engage_in_flight = dir.join("kill_switch_engage_in_flight.db");

        let controller =
            Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Open).unwrap());
        let uid = current_effective_uid().unwrap();
        let operator = AuthenticatedOperator::from_os_peer(uid, Some(std::process::id() as i32));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let server_handle = serve_unix_socket(
            &socket_path,
            vec![uid],
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            shutdown_rx,
        )
        .await
        .unwrap();

        // Sonda inicial saudável antes do envenenamento do mutex.
        let healthy = send_health_probe(&socket_path).await.unwrap();
        assert!(healthy.alive);
        assert!(healthy.ready);
        assert_eq!(
            healthy.components.get("kill_switch"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );

        // 1. Envenena o mutex `journal` em thread dedicada.
        let poison_ctrl = Arc::clone(&controller);
        let _ = std::thread::spawn(move || {
            let _guard = poison_ctrl.journal.lock().unwrap();
            panic!("envenenamento intencional do mutex journal para teste fail-closed");
        })
        .join();
        assert!(controller.journal.is_poisoned());

        // `check()`, `state()`, `engage_as()` e `disengage_as()` devem falhar fechados com Err explícito e sem panic.
        assert_eq!(
            controller.check().unwrap_err(),
            ERR_KILL_SWITCH_LOCK_POISONED
        );
        assert!(
            controller.is_engaged(),
            "check() deve acionar is_engaged() == true (fail-closed) após mutex envenenado"
        );
        assert_eq!(
            controller.state().unwrap_err(),
            ERR_KILL_SWITCH_LOCK_POISONED
        );
        assert_eq!(
            controller
                .engage_as(
                    &operator,
                    "emergencia_journal_envenenado",
                    &DummyPreemptionDriver,
                )
                .unwrap_err(),
            ERR_KILL_SWITCH_LOCK_POISONED
        );
        assert_eq!(
            controller
                .disengage_as(&operator, "tentativa_desengate_envenenado")
                .unwrap_err(),
            ERR_KILL_SWITCH_LOCK_POISONED
        );
        assert!(
            controller.is_engaged(),
            "kill switch não pode ser desarmado quando mutex journal está envenenado"
        );

        // `send_health_probe` deve degradar (`ready == false`) sem entrar em panic no servidor IPC.
        let degraded = send_health_probe(&socket_path)
            .await
            .expect("send_health_probe não pode falhar nem derrubar o servidor após poison");
        assert!(degraded.alive);
        assert!(
            !degraded.ready,
            "sonda de saúde deve reportar ready == false com mutex do kill switch envenenado"
        );
        assert_eq!(
            degraded.components.get("kill_switch"),
            Some(&arkhe_health::ComponentStatus::Unavailable)
        );

        let status_resp = send_unix_command(&socket_path, &KillSwitchCommand::Status)
            .await
            .expect("comando Status via IPC não deve derrubar o servidor");
        assert!(!status_resp.ok);
        assert!(status_resp.engaged);
        assert_eq!(
            status_resp.error.as_deref(),
            Some(ERR_KILL_SWITCH_LOCK_POISONED)
        );

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;

        // 2. `engage_as()` em controlador recém-envenenado deve acionar `engaged == true` e notificar waiters.
        let ctrl_engage_journal = Arc::new(
            KillSwitchController::open(&db_path_engage_journal, InitialKillSwitchMode::Open)
                .unwrap(),
        );
        let poison_engage_journal = Arc::clone(&ctrl_engage_journal);
        let _ = std::thread::spawn(move || {
            let _guard = poison_engage_journal.journal.lock().unwrap();
            panic!("envenenamento intencional de journal antes de engage_as");
        })
        .join();

        assert!(!ctrl_engage_journal.is_engaged());
        let waiter_ctrl = Arc::clone(&ctrl_engage_journal);
        let waiter = tokio::spawn(async move {
            waiter_ctrl.notified_preempt().await;
        });
        tokio::task::yield_now().await;

        let engage_err = ctrl_engage_journal
            .engage_as(
                &operator,
                "emergencia_journal_envenenado",
                &DummyPreemptionDriver,
            )
            .unwrap_err();
        assert_eq!(engage_err, ERR_KILL_SWITCH_LOCK_POISONED);
        assert!(
            ctrl_engage_journal.is_engaged(),
            "engage_as deve acionar is_engaged() == true mesmo com journal envenenado"
        );
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("engage_as deve notificar waiters de preempção mesmo com mutex envenenado")
            .expect("task waiter deve concluir sem panic");

        // 3. Envenena o mutex `in_flight` em thread dedicada e valida `register_in_flight`, `unregister_in_flight` e `state`.
        let ctrl_in_flight = Arc::new(
            KillSwitchController::open(&db_path_in_flight, InitialKillSwitchMode::Open).unwrap(),
        );
        let poison_in_flight = Arc::clone(&ctrl_in_flight);
        let _ = std::thread::spawn(move || {
            let _guard = poison_in_flight.in_flight.lock().unwrap();
            panic!("envenenamento intencional do mutex in_flight para teste fail-closed");
        })
        .join();
        assert!(ctrl_in_flight.in_flight.is_poisoned());

        assert!(!ctrl_in_flight.is_engaged());
        let op_id = Digest32([0xAB; 32]);
        let reg_err = ctrl_in_flight
            .register_in_flight(
                op_id,
                PreemptionTarget::Custom("job-envenenado".to_owned()),
                PreemptionPhase::PostDispatch,
            )
            .expect_err("register_in_flight() deve retornar Err sem panic quando in_flight estiver envenenado");
        assert_eq!(reg_err, ERR_KILL_SWITCH_LOCK_POISONED);
        assert!(
            ctrl_in_flight.is_engaged(),
            "register_in_flight deve falhar fechado acionando is_engaged() == true sem panic"
        );

        let unreg_err = ctrl_in_flight
            .unregister_in_flight(op_id)
            .expect_err("unregister_in_flight() deve retornar Err sem panic quando in_flight estiver envenenado");
        assert_eq!(unreg_err, ERR_KILL_SWITCH_LOCK_POISONED);
        assert!(
            ctrl_in_flight.is_engaged(),
            "unregister_in_flight deve manter fail-closed sem panic"
        );

        let state_in_flight_err = ctrl_in_flight
            .state()
            .expect_err("state() deve degradar quando in_flight estiver envenenado");
        assert_eq!(state_in_flight_err, ERR_KILL_SWITCH_LOCK_POISONED);

        // 4. Envenena `in_flight` em controlador aberto e valida que `engage_as()` aciona fail-closed e retorna Err.
        let ctrl_engage_if = Arc::new(
            KillSwitchController::open(&db_path_engage_in_flight, InitialKillSwitchMode::Open)
                .unwrap(),
        );
        let poison_engage_if = Arc::clone(&ctrl_engage_if);
        let _ = std::thread::spawn(move || {
            let _guard = poison_engage_if.in_flight.lock().unwrap();
            panic!("envenenamento intencional de in_flight antes de engage_as");
        })
        .join();

        assert!(!ctrl_engage_if.is_engaged());
        let engage_if_err = ctrl_engage_if
            .engage_as(
                &operator,
                "emergencia_in_flight_envenenado",
                &DummyPreemptionDriver,
            )
            .unwrap_err();
        assert_eq!(engage_if_err, ERR_KILL_SWITCH_LOCK_POISONED);
        assert!(
            ctrl_engage_if.is_engaged(),
            "engage_as deve acionar is_engaged() == true mesmo com in_flight envenenado"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_switch_controller_integrates_warden_w1_to_w4_without_duplicate_daemon() {
        use arkhe_kernel::warden::{AuthorityRole, WardenOrderPayload, WARDEN_FREEZE_STATUS};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-warden-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kill_switch_warden.db");

        let issuer_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x72u8; 32]);
        let mut issuers = BTreeMap::new();
        issuers.insert("warden-ops".to_string(), issuer_sk.verifying_key());
        let warden = Arc::new(WardenSubsystem::new(issuers, token_sk));

        let controller = KillSwitchController::open(&db_path, InitialKillSwitchMode::Open)
            .unwrap()
            .with_warden(Arc::clone(&warden));

        let now = 1_700_001_000;
        // R-I26 + R-I27: check_address emite CallToken e verify_call_token consome uma única vez.
        let token = controller
            .check_address("tool:payments.transfer", "grant-1", "op-1", now)
            .expect("check_address deve emitir CallToken válido");
        let claims = controller
            .verify_call_token(Some(&token), "tool:payments.transfer", "op-1", now)
            .expect("primeira verificação de CallToken deve passar");
        assert_eq!(claims.grant_id, "grant-1");

        let replay = controller
            .verify_call_token(Some(&token), "tool:payments.transfer", "op-1", now + 1)
            .expect_err("replay de CallToken deve falhar fechado no KillSwitchController");
        assert!(matches!(replay, WardenError::ReplayedCallToken { .. }));

        // Registra alvo em voo PostDispatch -> LatchAndRevoke deve produzir OutcomeReport UNCONFIRMED.
        let op_id = Digest32([0xCC; 32]);
        controller
            .register_in_flight(
                op_id,
                PreemptionTarget::Custom("job-post-dispatch".into()),
                PreemptionPhase::PostDispatch,
            )
            .unwrap();

        let latch_order = SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: "ord-ks-latch-1".into(),
                issuer: "warden-ops".into(),
                kind: WardenOrderKind::LatchAndRevoke,
                target_address: "tool:payments.transfer".into(),
                revoke_grant_ids: vec!["grant-1".into()],
                reason: "contenção de emergência".into(),
                issued_at: now + 2,
                ttl_secs: 60,
                authority_role: None,
            },
            &issuer_sk,
        )
        .unwrap();
        let (_, report) = controller
            .apply_warden_order(&latch_order, now + 2, &DummyPreemptionDriver)
            .expect("ordem LatchAndRevoke deve ser aplicada");
        let report = report.expect("LatchAndRevoke deve emitir KillHookOutcomeReport W4");
        assert_eq!(report.current_state, KillHookOutcome::Indeterminate);
        assert_eq!(report.freeze_status, WARDEN_FREEZE_STATUS);
        assert_eq!(report.transitions.len(), 1);
        assert_eq!(report.transitions[0].state, KillHookOutcome::Indeterminate);
        assert_eq!(report.transitions[0].origin, OutcomeOrigin::Warden);

        // ResetLatch limpa o latch mas preserva `grant-1` permanentemente revogado (R-I28, R-I40).
        let reset_order = SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: "ord-ks-reset-1".into(),
                issuer: "warden-ops".into(),
                kind: WardenOrderKind::ResetLatch,
                target_address: "tool:payments.transfer".into(),
                revoke_grant_ids: vec![],
                reason: "reset supervisionado".into(),
                issued_at: now + 5,
                ttl_secs: 60,
                authority_role: Some(AuthorityRole::SafetyOfficer),
            },
            &issuer_sk,
        )
        .unwrap();
        controller
            .apply_warden_order(&reset_order, now + 5, &DummyPreemptionDriver)
            .expect("ResetLatch deve limpar o latch");
        assert!(matches!(
            controller.check_address("tool:payments.transfer", "grant-1", "op-2", now + 6),
            Err(WardenError::GrantPermanentlyRevoked { .. })
        ));
        assert!(controller
            .check_address("tool:payments.transfer", "grant-2", "op-3", now + 6)
            .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_switch_controller_integrates_canonical_warden_r_i37_r_i38_r_i39_r_i40() {
        use arkhe_kernel::warden::{
            AuthorityRole, ResetLatchOrder, WardenOrderPayload, ZombieBoundConfig,
            ZombieBoundMonitor, WARDEN_FREEZE_STATUS,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-warden-canonical-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kill_switch_warden_canonical.db");

        let authority_sk = SigningKey::from_bytes(&[0x81u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x83u8; 32]);
        let mut issuers = BTreeMap::new();
        issuers.insert("warden-ops".to_string(), authority_sk.verifying_key());

        let warden = Arc::new(WardenSubsystem::new(issuers, token_sk));
        let zombie_monitor = ZombieBoundMonitor::new(ZombieBoundConfig::new(500, 150, 50));
        assert_eq!(zombie_monitor.config().bound_ms(), 700);

        let controller = KillSwitchController::open(&db_path, InitialKillSwitchMode::Open)
            .unwrap()
            .with_warden(Arc::clone(&warden))
            .with_zombie_bound_monitor(zombie_monitor);
        assert_eq!(controller.zombie_bound_monitor(), Some(zombie_monitor));

        let now = 1_700_002_000;

        // 1. R-I37 + R-I39: LatchAndRevoke excedendo bound_ms (701 > 700) falha fechado com
        // ZombieBoundExceeded e registra KillHookOutcome::Unknown com OutcomeOrigin::Warden.
        let latch_zombie = SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: "ord-broker-zombie-breach".into(),
                issuer: "warden-ops".into(),
                kind: WardenOrderKind::LatchAndRevoke,
                target_address: "tool:payments.transfer".into(),
                revoke_grant_ids: vec!["grant-canonical-revoked".into()],
                reason: "worker excedeu limite zumbi em ms".into(),
                issued_at: now,
                ttl_secs: 60,
                authority_role: None,
            },
            &authority_sk,
        )
        .unwrap();
        let zombie_err = controller
            .apply_warden_order_with_authority(
                &latch_zombie,
                None,
                Some(701),
                now,
                &DummyPreemptionDriver,
            )
            .expect_err("age_ms > w_max_ms + delta_h_ms + epsilon_ms deve falhar fechado (R-I37)");
        assert!(matches!(
            zombie_err,
            WardenError::ZombieBoundExceeded {
                age_ms: 701,
                bound_ms: 700
            }
        ));
        let zombie_report = warden
            .outcome_producer
            .get_report("ord-broker-zombie-breach")
            .unwrap()
            .expect("estouro zumbi deve registrar relatório W4 com Unknown do Warden");
        assert_eq!(zombie_report.current_state, KillHookOutcome::Unknown);
        assert_eq!(zombie_report.transitions[0].origin, OutcomeOrigin::Warden);
        assert_eq!(zombie_report.freeze_status, WARDEN_FREEZE_STATUS);

        // 2. R-I40: ResetLatch por AuthorityRole::Operator DEVE falhar fechado via can_reset_latch().
        let reset_operator = ResetLatchOrder {
            order_id: "ord-broker-reset-operator".into(),
            issuer: "warden-ops".into(),
            target_address: "tool:payments.transfer".into(),
            role: AuthorityRole::Operator,
            reason: "operador tentando limpar latch".into(),
            issued_at: now + 1,
            ttl_secs: 60,
        }
        .sign(&authority_sk)
        .unwrap();
        let denied = controller
            .apply_warden_order_with_authority(
                &reset_operator,
                Some(AuthorityRole::Operator),
                None,
                now + 1,
                &DummyPreemptionDriver,
            )
            .expect_err("ResetLatch por AuthorityRole::Operator deve falhar fechado (R-I40)");
        assert!(matches!(
            denied,
            WardenError::NonOperatorAuthorityRequired {
                role: Some(AuthorityRole::Operator)
            }
        ));

        // 3. R-I40 + R-I28: ResetLatch por SafetyOfficer limpa latch mantendo grant revogado.
        let reset_officer = ResetLatchOrder {
            order_id: "ord-broker-reset-officer".into(),
            issuer: "warden-ops".into(),
            target_address: "tool:payments.transfer".into(),
            role: AuthorityRole::SafetyOfficer,
            reason: "reset supervisionado por SafetyOfficer".into(),
            issued_at: now + 2,
            ttl_secs: 60,
        }
        .sign(&authority_sk)
        .unwrap();
        controller
            .apply_warden_order_with_authority(
                &reset_officer,
                Some(AuthorityRole::SafetyOfficer),
                None,
                now + 2,
                &DummyPreemptionDriver,
            )
            .expect("ResetLatch por SafetyOfficer deve ter sucesso");

        assert!(controller
            .check_address("tool:payments.transfer", "grant-ok", "op-1", now + 3)
            .is_ok());
        assert!(matches!(
            controller.check_address(
                "tool:payments.transfer",
                "grant-canonical-revoked",
                "op-2",
                now + 3
            ),
            Err(WardenError::GrantPermanentlyRevoked { .. })
        ));

        // 4. R-I38 + R-I39: Todos os 7 outcomes canônicos são aceitos; Worker + Unknown é rejeitado.
        assert_eq!(KillHookOutcome::ALL.len(), 7);
        for (idx, outcome) in KillHookOutcome::ALL.into_iter().enumerate() {
            let origin = if outcome == KillHookOutcome::Unknown {
                OutcomeOrigin::Warden
            } else {
                OutcomeOrigin::Worker
            };
            let report = controller
                .record_warden_outcome(
                    &format!("ord-broker-outcome-{idx}"),
                    "tool:payments.transfer",
                    outcome,
                    origin,
                    now + 4 + idx as u64,
                    "registro canônico dos 7 outcomes",
                )
                .expect("outcome canônico com origem autorizada deve ser aceito");
            assert_eq!(report.current_state, outcome);
        }
        let worker_unknown = controller
            .record_warden_outcome(
                "ord-broker-worker-unknown",
                "tool:payments.transfer",
                KillHookOutcome::Unknown,
                OutcomeOrigin::Worker,
                now + 20,
                "worker tentando reportar UNKNOWN",
            )
            .expect_err("Worker reportando Unknown deve falhar fechado (R-I39)");
        assert!(matches!(
            worker_unknown,
            WardenError::WorkerCannotReportUnknown
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::health_tests::DummyPreemptionDriver;
    use super::*;

    #[test]
    fn kill_switch_controller_rejects_operator_reset_r_i40() {
        use arkhe_kernel::warden::{ResetLatchOrder, WardenOrderPayload, WARDEN_FREEZE_STATUS};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-warden-ri40-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("kill_switch_warden_ri40.db");

        let authority_sk = SigningKey::from_bytes(&[0x81u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x83u8; 32]);
        let mut issuers = BTreeMap::new();
        issuers.insert("warden-ops".to_string(), authority_sk.verifying_key());

        let warden = Arc::new(WardenSubsystem::new(issuers, token_sk));
        let zombie_monitor = ZombieBoundMonitor::new(ZombieBoundConfig::new(500, 150, 50));

        let controller = KillSwitchController::open(&db_path, InitialKillSwitchMode::Open)
            .unwrap()
            .with_warden(Arc::clone(&warden))
            .with_zombie_bound_monitor(zombie_monitor);

        let now = 1_700_002_000;

        // 1. LatchAndRevoke com alvo PostDispatch emite outcome canônico Indeterminate (R-I38).
        let op_id = Digest32([0xDD; 32]);
        controller
            .register_in_flight(
                op_id,
                PreemptionTarget::Custom("job-post-dispatch-ri40".into()),
                PreemptionPhase::PostDispatch,
            )
            .unwrap();

        let latch_order = SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: "ord-broker-ri40-latch".into(),
                issuer: "warden-ops".into(),
                kind: WardenOrderKind::LatchAndRevoke,
                target_address: "tool:payments.transfer".into(),
                revoke_grant_ids: vec!["grant-ri40-revoked".into()],
                reason: "contenção para teste R-I40".into(),
                issued_at: now,
                ttl_secs: 60,
                authority_role: None,
            },
            &authority_sk,
        )
        .unwrap();
        let (_, report) = controller
            .apply_warden_order(&latch_order, now, &DummyPreemptionDriver)
            .expect("LatchAndRevoke válida deve aplicar latch e emitir relatório W4");
        let report = report.expect("relatório W4 deve existir");
        assert_eq!(report.current_state, KillHookOutcome::Indeterminate);
        assert_eq!(report.freeze_status, WARDEN_FREEZE_STATUS);

        // 2. R-I40: ResetLatch com AuthorityRole::Operator DEVE ser rejeitado fail-closed.
        let operator_reset = ResetLatchOrder {
            order_id: "ord-broker-ri40-reset-operator".into(),
            issuer: "warden-ops".into(),
            target_address: "tool:payments.transfer".into(),
            role: AuthorityRole::Operator,
            reason: "tentativa de auto-reset pelo operador".into(),
            issued_at: now + 1,
            ttl_secs: 60,
        }
        .sign(&authority_sk)
        .unwrap();
        let err_op = controller
            .apply_warden_order(&operator_reset, now + 1, &DummyPreemptionDriver)
            .expect_err("ResetLatch com AuthorityRole::Operator deve falhar fechado (R-I40)");
        assert!(
            matches!(
                err_op,
                WardenError::NonOperatorAuthorityRequired {
                    role: Some(AuthorityRole::Operator)
                }
            ),
            "esperado NonOperatorAuthorityRequired(Some(Operator)), obtido: {err_op:?}"
        );
        assert!(
            matches!(
                controller.check_address("tool:payments.transfer", "grant-ok", "op-1", now + 1),
                Err(WardenError::AddressLatched { .. })
            ),
            "latch deve permanecer ativo após rejeição de Operator"
        );

        // 3. R-I40: ResetLatch sem authority_role também DEVE falhar fechado.
        let missing_role_reset = SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: "ord-broker-ri40-reset-none".into(),
                issuer: "warden-ops".into(),
                kind: WardenOrderKind::ResetLatch,
                target_address: "tool:payments.transfer".into(),
                revoke_grant_ids: vec![],
                reason: "reset sem papel de autoridade".into(),
                issued_at: now + 2,
                ttl_secs: 60,
                authority_role: None,
            },
            &authority_sk,
        )
        .unwrap();
        let err_none = controller
            .apply_warden_order(&missing_role_reset, now + 2, &DummyPreemptionDriver)
            .expect_err("ResetLatch sem authority_role deve falhar fechado (R-I40)");
        assert!(matches!(
            err_none,
            WardenError::NonOperatorAuthorityRequired { role: None }
        ));

        // 4. R-I40 + R-I28: ResetLatch por SafetyOfficer limpa o latch, mas mantém grant revogado.
        let officer_reset = ResetLatchOrder {
            order_id: "ord-broker-ri40-reset-officer".into(),
            issuer: "warden-ops".into(),
            target_address: "tool:payments.transfer".into(),
            role: AuthorityRole::SafetyOfficer,
            reason: "reset supervisionado por SafetyOfficer".into(),
            issued_at: now + 3,
            ttl_secs: 60,
        }
        .sign(&authority_sk)
        .unwrap();
        controller
            .apply_warden_order(&officer_reset, now + 3, &DummyPreemptionDriver)
            .expect("ResetLatch por SafetyOfficer deve limpar latch (R-I40)");

        assert!(controller
            .check_address("tool:payments.transfer", "grant-ok", "op-2", now + 4)
            .is_ok());
        assert!(matches!(
            controller.check_address(
                "tool:payments.transfer",
                "grant-ri40-revoked",
                "op-3",
                now + 4
            ),
            Err(WardenError::GrantPermanentlyRevoked { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kill_switch_write_timeout_and_f01_duplicate_key_rejected() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-ks-hardened-f01-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ks.db");
        let sock_path = dir.join("ks-sem1.sock");

        let controller = Arc::new(
            KillSwitchController::open(&db_path, InitialKillSwitchMode::Open)
                .expect("abrir KillSwitchController"),
        );
        let uid = crate::config::current_effective_uid().expect("current_effective_uid");
        let registry = Arc::new(arkhe_health::HealthRegistry::new("arkhe-broker-daemon"));
        let driver = DummyPreemptionDriver;

        // 1. Parse F0.1 estrito: rejeita chaves duplicadas e campos desconhecidos.
        for dup_payload in [
            r#"{"command":"status","command":"health"}"#,
            r#"{"command":"engage","reason":"a","reason":"b"}"#,
            r#"{"command":"disengage","reason":"x","reason":"y"}"#,
        ] {
            let err = parse_kill_switch_command(dup_payload)
                .expect_err("chave JSON duplicada deve falhar fechado (F0.1)");
            assert!(
                err.contains("chave JSON duplicada"),
                "esperado erro F0.1 de chave duplicada para {dup_payload}, obtido: {err}"
            );
        }
        for extra_payload in [
            r#"{"command":"status","extra":1}"#,
            r#"{"command":"health","extra":true}"#,
            r#"{"command":"engage","reason":"ok","extra":"nope"}"#,
            r#"{"command":"disengage","reason":"ok","extra":"nope"}"#,
        ] {
            parse_kill_switch_command(extra_payload)
                .expect_err("campo desconhecido deve falhar fechado");
        }

        // 2. Slow-reader em handle_peer_io nos caminhos Health e Status:
        //    tokio::io::duplex(1) com leitor ocioso força bloqueio determinístico em write_all,
        //    comprovando que o timeout de escrita encerra ambos os caminhos sem travar.
        let short_timeout = Duration::from_millis(80);
        for (label, cmd_line) in [
            ("Health", b"{\"command\":\"health\"}\n".as_slice()),
            ("Status", b"{\"command\":\"status\"}\n".as_slice()),
        ] {
            let (mut req_client, req_server) = tokio::io::duplex(256);
            req_client.write_all(cmd_line).await.unwrap();
            req_client.shutdown().await.unwrap();

            let (resp_server, _stalled_reader) = tokio::io::duplex(1);
            let started = Instant::now();
            let err = tokio::time::timeout(
                Duration::from_secs(1),
                handle_peer_io(
                    req_server,
                    resp_server,
                    uid,
                    Some(std::process::id() as i32),
                    &[uid],
                    &controller,
                    &driver,
                    &registry,
                    short_timeout,
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("caminho {label} travou sem timeout de escrita"))
            .expect_err("slow-reader deve disparar timeout de escrita");
            let elapsed = started.elapsed();
            assert!(
                err.contains("ipc_write_timeout"),
                "caminho {label} deve retornar ipc_write_timeout, obtido: {err}"
            );
            assert!(
                elapsed < Duration::from_secs(1),
                "caminho {label} excedeu orçamento de timeout de escrita: {elapsed:?}"
            );
        }

        // 3. Saturação do semáforo pré-spawn (max_concurrent_connections = 1) sobre HardenedUnixListener.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server_handle = serve_unix_socket_with_limits(
            &sock_path,
            vec![uid],
            1,
            Duration::from_millis(150),
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            Arc::clone(&registry),
            shutdown_rx,
        )
        .await
        .expect("iniciar kill-switch endurecido com semáforo=1");

        {
            let mut slow_peer = UnixStream::connect(&sock_path)
                .await
                .expect("conectar peer lento");
            slow_peer
                .write_all(b"{\"command\":")
                .await
                .expect("enviar linha parcial");
            tokio::time::sleep(Duration::from_millis(30)).await;

            let mut overflow_peer = UnixStream::connect(&sock_path)
                .await
                .expect("conectar peer excedente");
            let _ = overflow_peer.write_all(b"{\"command\":\"status\"}\n").await;
            let mut overflow_resp = Vec::new();
            let overflow_res = tokio::time::timeout(
                Duration::from_secs(1),
                overflow_peer.read_to_end(&mut overflow_resp),
            )
            .await
            .expect("peer excedente deve ser rejeitado pelo semáforo sem travar");
            assert!(
                matches!(overflow_res, Ok(0))
                    || matches!(
                        overflow_res.as_ref().err().map(std::io::Error::kind),
                        Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                    ),
                "peer excedente acima do semáforo deve ser encerrado fail-closed, obtido: {overflow_res:?}"
            );
            assert!(overflow_resp.is_empty());

            drop(slow_peer);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Após liberação do semáforo, cliente legítimo recebe resposta normalmente.
        let status_resp = send_unix_command(&sock_path, &KillSwitchCommand::Status)
            .await
            .expect("Status deve responder após liberação do semáforo");
        assert!(status_resp.ok);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_kill_switch_command_rejects_duplicate_keys_and_unknown_fields_fail_closed() {
        // Comandos válidos continuam aceitos.
        assert!(matches!(
            parse_kill_switch_command(r#"{"command":"status"}"#),
            Ok(KillSwitchCommand::Status)
        ));
        assert!(matches!(
            parse_kill_switch_command(r#"{"command":"health"}"#),
            Ok(KillSwitchCommand::Health)
        ));
        assert!(matches!(
            parse_kill_switch_command(r#"{"command":"engage","reason":"incident"}"#),
            Ok(KillSwitchCommand::Engage { .. })
        ));

        // Chaves duplicadas (literais e via escape Unicode) devem ser rejeitadas.
        assert!(
            parse_kill_switch_command(
                r#"{"command":"engage","reason":"safe","reason":"malicious"}"#
            )
            .is_err(),
            "chave duplicada `reason` deve falhar fechado"
        );
        assert!(
            parse_kill_switch_command(r#"{"command":"engage","reason":"x","command":"status"}"#)
                .is_err(),
            "chave duplicada `command` deve falhar fechado"
        );
        assert!(
            parse_kill_switch_command(r#"{"command":"status","com\u006dand":"health"}"#).is_err(),
            "chave duplicada via escape Unicode deve falhar fechado"
        );

        // Campos desconhecidos e bytes residuais devem ser rejeitados.
        assert!(
            parse_kill_switch_command(r#"{"command":"status","extra":1}"#).is_err(),
            "campo desconhecido em status deve falhar fechado"
        );
        assert!(
            parse_kill_switch_command(r#"{"command":"health","extra":1}"#).is_err(),
            "campo desconhecido em health deve falhar fechado"
        );
        assert!(
            parse_kill_switch_command(r#"{"command":"engage","reason":"x","extra":1}"#).is_err(),
            "campo desconhecido em engage deve falhar fechado"
        );
        assert!(
            parse_kill_switch_command(r#"{"command":"status"} trailing"#).is_err(),
            "bytes residuais devem falhar fechado"
        );
    }

    #[tokio::test]
    async fn write_bounded_ipc_line_times_out_fail_closed_on_stalled_peer() {
        let (mut server_stream, _stalled_peer) =
            UnixStream::pair().expect("criar par UnixStream para teste de write timeout");
        let (_reader, mut writer_half) = server_stream.split();
        let large_payload = vec![b'x'; 2 * 1024 * 1024];
        let timeout = Duration::from_millis(100);
        let started = Instant::now();
        let err = write_bounded_ipc_line(&mut writer_half, &large_payload, timeout)
            .await
            .expect_err("write_bounded_ipc_line deve expirar fail-closed em peer lento");
        assert!(
            err.contains("ipc_write_timeout"),
            "erro esperado ipc_write_timeout, obtido: {err}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "timeout deve respeitar a janela configurada"
        );
    }

    #[tokio::test]
    async fn run_unix_socket_loop_enforces_semaphore_concurrency_cap_fail_closed() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-semaphore-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("broker-sem.sock");
        let db_path = dir.join("kill_switch_sem.db");

        let controller =
            Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Open).unwrap());
        let ctrl_check = Arc::clone(&controller);
        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-broker-daemon").with_check(
                arkhe_health::SyncHealthCheck::new("kill_switch", move || {
                    ctrl_check.state().is_ok()
                }),
            ),
        );
        let uid = crate::config::current_effective_uid().unwrap();
        let listener =
            bind_unix_socket(&socket_path, vec![uid], 1, DEFAULT_KILL_SWITCH_IPC_TIMEOUT).unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let loop_handle = tokio::spawn(run_unix_socket_loop(
            listener,
            vec![uid],
            Arc::clone(&controller),
            Arc::new(DummyPreemptionDriver),
            registry,
            DEFAULT_KILL_SWITCH_IPC_TIMEOUT,
            shutdown_rx,
        ));

        // 1. Ocupa o único slot do semáforo com um peer ocioso.
        let holder = UnixStream::connect(&socket_path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 2. Segunda conexão simultânea deve receber EOF imediato (fail-closed).
        let mut overflow = UnixStream::connect(&socket_path).await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(200), overflow.read(&mut buf))
            .await
            .expect("conexão excedente deve encerrar imediatamente")
            .expect("leitura da conexão excedente");
        assert_eq!(n, 0, "semáforo saturado deve fechar conexão excedente");

        // 3. Ao desconectar o holder, o permit é liberado e novos comandos voltam a funcionar.
        drop(holder);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let resp = send_unix_command(&socket_path, &KillSwitchCommand::Status)
            .await
            .expect("após liberação do permit, comando status deve ser atendido");
        assert!(resp.ok);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_handle).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
