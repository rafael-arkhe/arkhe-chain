//! Daemon RT desacoplado (`arkhe-ethercat-daemon`) com laço PDO de 1 kHz em thread
//! dedicada (`clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` e `SCHED_FIFO` fail-closed),
//! servidor IPC sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`),
//! verificação externa de `BarrierQualification`, e supervisão hierárquica de watchdog
//! (`10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized`) delegada ao
//! [`SafetyMcuEtherCatBridge`].

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
#[cfg(not(feature = "sim-test-only"))]
use crate::ipc::IPC_ERR_FAULT_INJECTION_DISABLED;
use crate::ipc::{
    AuthorizationRequest, IpcRequest, IpcResponse, PreemptionSummary, MAX_IPC_FRAME_BYTES,
};
use crate::master::{EtherCatMaster, RtTelemetryState, TelemetrySeqlock, NOMINAL_CYCLE_PERIOD_US};
#[cfg(any(test, feature = "sim-test-only"))]
use crate::ring::InMemoryRedundantRing;
#[cfg(feature = "sim-test-only")]
use crate::ring::RingDomain;
use crate::ring::{
    EtherCrabDualRing, EtherCrabDualRingConfig, EtherCrabHardwareConfig, EtherCrabRedundantRing,
    EtherCrabTransportError, RedundantRingTransport, DEFAULT_PDU_TIMEOUT_US,
};
#[cfg(any(test, feature = "sim-test-only"))]
use crate::safety_mcu::LocalSimMcuAuditSigner;
use crate::safety_mcu::{
    FailClosedMcuAuditSigner, McuAuditSigner, McuAuditSignerError, SafetyMcuBusError,
    SafetyMcuEtherCatBridge,
};
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::Channel;
use arkhe_safety_mcu::{CanFdIntentFrame, McuCommandError};
pub use arkhe_safety_transport::UdsServerLimits;
use arkhe_safety_transport::{
    current_effective_uid, read_strict_json_line_with_timeout, HardenedConnectionGuard,
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig, TransportError,
    DEFAULT_HARDENED_SOCKET_MODE, DEFAULT_UDS_WRITE_TIMEOUT,
};
use ed25519_dalek::VerifyingKey;
use std::cell::UnsafeCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::BufReader as AsyncBufReader;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::watch;

/// Capacidade fixa de slots pré-alocados do pool IPC entre clientes e o laço RT de 1 kHz.
pub const IPC_COMMAND_POOL_SLOTS: usize = 64;
/// Limite máximo de comandos `StepAction` consumidos por tick de 1 ms no laço RT.
pub const MAX_STEP_ACTIONS_PER_TICK: usize = 1;
/// Limite máximo de slots de controle consumidos por tick de 1 ms no laço RT.
pub const MAX_CONTROL_SLOTS_PER_TICK: usize = 8;
/// Limite padrão de clientes IPC simultâneos aceitos pelo servidor UDS do daemon.
pub const DEFAULT_MAX_IPC_CLIENTS: usize =
    arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS;
/// Timeout padrão de ociosidade por conexão IPC em milissegundos.
pub const DEFAULT_IPC_CLIENT_IDLE_TIMEOUT_MS: u64 =
    arkhe_safety_transport::DEFAULT_UDS_IDLE_READ_TIMEOUT.as_millis() as u64;

// Máquina de estados fechada de cada `CommandSlot` (todas as transições concorrentes via CAS):
// - `SLOT_FREE -> SLOT_WRITING`: produtor reivindica slot livre (`CAS AcqRel/Relaxed`).
// - `SLOT_WRITING -> SLOT_PENDING`: produtor publica payload e `is_step_action` (`store Release`).
// - `SLOT_PENDING -> SLOT_PROCESSING`: consumidor único RT reivindica slot (`CAS AcqRel/Relaxed`).
// - `SLOT_PENDING -> SLOT_FREE`: produtor cancela por timeout/fechamento (`CAS AcqRel/Acquire`).
// - `SLOT_PROCESSING -> SLOT_PENDING`: consumidor RT devolve `StepAction` se `max_step_actions`
//   estiver saturado após eventual corrida ABA em `is_step_action` (`CAS Release/Acquire`).
// - `SLOT_PROCESSING -> SLOT_DONE`: consumidor RT publica resposta (`CAS Release/Acquire`).
// - `SLOT_PROCESSING -> SLOT_ABANDONED`: produtor abandona por timeout/fechamento (`CAS AcqRel/Acquire`).
// - `SLOT_ABANDONED -> SLOT_FREE`: consumidor RT recicla exclusivamente via `CAS Release/Relaxed`
//   (sem `dealloc` de `auth_staging` na thread RT; próximo produtor não-RT recicla sob `SLOT_WRITING`).
// - `SLOT_DONE -> SLOT_FREE`: produtor coleta resposta e libera o slot (`CAS`).
const SLOT_FREE: u8 = 0;
const SLOT_WRITING: u8 = 1;
const SLOT_PENDING: u8 = 2;
const SLOT_PROCESSING: u8 = 3;
const SLOT_DONE: u8 = 4;
const SLOT_ABANDONED: u8 = 5;
const PREEMPTION_CAUSE_MAX_BYTES: usize = 128;

// Intencionalmente `Copy` e inline em slots pré-alocados do pool IPC (sem `Box`/heap no laço RT).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum RtCommand {
    None,
    Authorize,
    StepAction {
        frame: CanFdIntentFrame,
        commands: [JointCommand; DOF_COUNT],
    },
    Heartbeat,
    TriggerPreemption {
        mode: SafeStopMode,
    },
    AcknowledgeReconciliation,
    #[cfg(feature = "sim-test-only")]
    InjectCableBreak {
        domain: Option<RingDomain>,
        segment: usize,
    },
    #[cfg(feature = "sim-test-only")]
    RepairCable {
        domain: Option<RingDomain>,
        segment: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum RtErrorCode {
    AuthorizationDenied,
    EnergizeDenied,
    StepRejectedMcu(McuCommandError),
    StepRejectedMaster,
    #[cfg(feature = "sim-test-only")]
    FaultInjectionUnsupported,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RtReply {
    None,
    Authorized(RtTelemetryState),
    Telemetry(RtTelemetryState),
    Preempted {
        requires_reconciliation: bool,
        all_drives_safe: bool,
        uncertain: bool,
    },
    Reconciled,
    #[cfg(any(test, feature = "sim-test-only"))]
    Ok,
    Error(RtErrorCode),
}

impl RtReply {
    pub(crate) fn into_ipc_response(
        self,
        _transport_kind: &str,
        fallback_cause: &str,
    ) -> IpcResponse {
        match self {
            Self::Authorized(state) => IpcResponse::Authorized {
                telemetry: Box::new(state.into_snapshot()),
            },
            Self::Telemetry(state) => IpcResponse::Telemetry {
                telemetry: Box::new(state.into_snapshot()),
            },
            Self::Preempted {
                requires_reconciliation,
                all_drives_safe,
                uncertain,
            } => IpcResponse::Preempted {
                summary: PreemptionSummary {
                    status: if uncertain {
                        "PreemptedUncertain".to_string()
                    } else {
                        "Other".to_string()
                    },
                    requires_reconciliation,
                    all_drives_safe,
                    target_id: "ipc-client-preempt".to_string(),
                    reason: fallback_cause.to_string(),
                },
            },
            Self::Reconciled => IpcResponse::Reconciled,
            #[cfg(any(test, feature = "sim-test-only"))]
            Self::Ok => IpcResponse::Ok,
            Self::Error(code) => match code {
                RtErrorCode::AuthorizationDenied => IpcResponse::Error {
                    code: "authorization_denied".into(),
                    message: "autorização negada pela barreira".into(),
                },
                RtErrorCode::EnergizeDenied => IpcResponse::Error {
                    code: "energize_denied".into(),
                    message: "energização negada pela barreira".into(),
                },
                RtErrorCode::StepRejectedMcu(err) => IpcResponse::Error {
                    code: "unauthorized_step_action".into(),
                    message: format!("safety MCU rejected command: {err:?}"),
                },
                RtErrorCode::StepRejectedMaster => IpcResponse::Error {
                    code: "unauthorized_step_action".into(),
                    message: "passo rejeitado pelo mestre EtherCAT".into(),
                },
                #[cfg(feature = "sim-test-only")]
                RtErrorCode::FaultInjectionUnsupported => IpcResponse::Error {
                    code: "fault_injection_unsupported".into(),
                    message: "injeção ou reparo de cabo indisponível neste transporte".into(),
                },
            },
            Self::None => IpcResponse::Error {
                code: "rt_internal_error".into(),
                message: "slot RT concluído sem resposta".into(),
            },
        }
    }
}

struct CommandSlot {
    state: AtomicU8,
    /// Metadado atômico gravado em `SLOT_WRITING` (`Relaxed`) antes do `Release` de `SLOT_PENDING`
    /// e lido em `drain_bounded` (`Acquire`) após observar `SLOT_PENDING`, evitando leitura
    /// especulativa de `UnsafeCell<RtCommand>`.
    is_step_action: AtomicBool,
    command: UnsafeCell<RtCommand>,
    reply: UnsafeCell<RtReply>,
    auth_staging: UnsafeCell<Option<Box<AuthorizationRequest>>>,
    cause_buf: UnsafeCell<[u8; PREEMPTION_CAUSE_MAX_BYTES]>,
    cause_len: UnsafeCell<usize>,
}

impl CommandSlot {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_FREE),
            is_step_action: AtomicBool::new(false),
            command: UnsafeCell::new(RtCommand::None),
            reply: UnsafeCell::new(RtReply::None),
            auth_staging: UnsafeCell::new(None),
            cause_buf: UnsafeCell::new([0u8; PREEMPTION_CAUSE_MAX_BYTES]),
            cause_len: UnsafeCell::new(0),
        }
    }
}

/// Pool IPC de 64 slots pré-alocados que elimina canais `mpsc` por requisição
/// e garante zero alocações no heap na thread RT de 1 kHz.
pub(crate) struct FixedIpcCommandPool {
    slots: Box<[CommandSlot; IPC_COMMAND_POOL_SLOTS]>,
    alloc_cursor: AtomicUsize,
    total_enqueued: AtomicU64,
    closed: AtomicBool,
}

// SAFETY: O acesso exclusivo aos campos `UnsafeCell` de cada `CommandSlot` é estritamente
// sincronizado pela máquina de estados fechada `state` (`Acquire`/`Release`):
// - Produtor IPC detém acesso exclusivo durante `SLOT_WRITING` e `SLOT_DONE`.
// - Consumidor único RT detém acesso exclusivo durante `SLOT_PROCESSING`, somente após
//   vencer `compare_exchange(SLOT_PENDING, SLOT_PROCESSING)` (e recicla `SLOT_ABANDONED ->
//   SLOT_FREE` exclusivamente via CAS sem descartar `auth_staging`).
// - A inspeção rápida de orçamento de `StepAction` em `SLOT_PENDING` lê apenas `is_step_action`
//   (atômico); se ocorrer corrida ABA após o CAS, o RT devolve o slot via `CAS(SLOT_PROCESSING,
//   SLOT_PENDING)` (ou recicla `SLOT_ABANDONED -> SLOT_FREE` via CAS se o produtor abandonou).
// - Cancelamento/abandono no produtor (`cancel_or_collect_slot`) usa CAS estrito, nunca `swap`
//   incondicional, preservando a consistência da devolução reversível.
unsafe impl Send for FixedIpcCommandPool {}
unsafe impl Sync for FixedIpcCommandPool {}

impl FixedIpcCommandPool {
    pub(crate) fn new() -> Self {
        let slots: Vec<CommandSlot> = (0..IPC_COMMAND_POOL_SLOTS)
            .map(|_| CommandSlot::new())
            .collect();
        let boxed: Box<[CommandSlot; IPC_COMMAND_POOL_SLOTS]> = slots
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| panic!("capacidade fixa do pool IPC incompatível"));
        Self {
            slots: boxed,
            alloc_cursor: AtomicUsize::new(0),
            total_enqueued: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn total_enqueued(&self) -> u64 {
        self.total_enqueued.load(Ordering::Acquire)
    }

    #[cfg(any(test, feature = "sim-test-only"))]
    pub(crate) fn busy_slots(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.state.load(Ordering::Acquire) != SLOT_FREE)
            .count()
    }

    /// Encerra a espera do produtor (por timeout ou fechamento do pool) usando exclusivamente
    /// transições CAS válidas (`SLOT_PENDING -> SLOT_FREE`, `SLOT_DONE -> SLOT_FREE`,
    /// `SLOT_PROCESSING -> SLOT_ABANDONED`), sem nunca deixar `SLOT_DONE` órfão nem tocar
    /// `UnsafeCell` após liberar o slot.
    fn cancel_or_collect_slot(
        slot: &CommandSlot,
        cancel_err: &'static str,
    ) -> Result<RtReply, &'static str> {
        let mut current = slot.state.load(Ordering::Acquire);
        loop {
            match current {
                SLOT_PENDING => {
                    match slot.state.compare_exchange(
                        SLOT_PENDING,
                        SLOT_FREE,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            // `auth_staging` eventual permanece no slot até ser sobrescrito/descartado
                            // pelo próximo produtor não-RT sob `SLOT_WRITING` (ou no `Drop` do pool).
                            return Err(cancel_err);
                        }
                        Err(actual) => current = actual,
                    }
                }
                SLOT_DONE => {
                    // SAFETY: Apenas este produtor pode transicionar `SLOT_DONE -> SLOT_FREE`;
                    // a thread RT já publicou `reply` com `Ordering::Release`.
                    let reply = unsafe { *slot.reply.get() };
                    unsafe {
                        *slot.auth_staging.get() = None;
                    }
                    let res = slot.state.compare_exchange(
                        SLOT_DONE,
                        SLOT_FREE,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    debug_assert!(
                        res.is_ok(),
                        "estado inesperado ao reciclar SLOT_DONE em cancel_or_collect_slot: {res:?}"
                    );
                    return Ok(reply);
                }
                SLOT_PROCESSING => {
                    match slot.state.compare_exchange(
                        SLOT_PROCESSING,
                        SLOT_ABANDONED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Err(cancel_err),
                        Err(actual) => current = actual,
                    }
                }
                _ => {
                    debug_assert!(
                        false,
                        "estado inválido observado pelo produtor em submit_and_wait: {current}"
                    );
                    return Err(cancel_err);
                }
            }
        }
    }

    /// Preenche o slot exclusivo em estado `SLOT_WRITING` e publica `SLOT_PENDING`.
    fn publish_slot_command(
        &self,
        slot: &CommandSlot,
        command: RtCommand,
        auth_payload: Option<Box<AuthorizationRequest>>,
        cause: Option<&str>,
    ) {
        // SAFETY: Este produtor detém propriedade exclusiva do slot no estado `SLOT_WRITING`.
        unsafe {
            *slot.command.get() = command;
            *slot.reply.get() = RtReply::None;
            *slot.auth_staging.get() = auth_payload;
            if let Some(c) = cause {
                let bytes = c.as_bytes();
                let len = bytes.len().min(PREEMPTION_CAUSE_MAX_BYTES);
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    slot.cause_buf.get().cast::<u8>(),
                    len,
                );
                *slot.cause_len.get() = len;
            } else {
                *slot.cause_len.get() = 0;
            }
        }
        slot.is_step_action.store(
            matches!(command, RtCommand::StepAction { .. }),
            Ordering::Relaxed,
        );

        self.total_enqueued.fetch_add(1, Ordering::Relaxed);
        slot.state.store(SLOT_PENDING, Ordering::Release);
    }

    /// Reivindica um slot livre, publica o comando e aguarda a resposta `Copy` do laço RT.
    #[cfg(any(test, feature = "sim-test-only"))]
    pub(crate) fn submit_and_wait(
        &self,
        command: RtCommand,
        auth_payload: Option<Box<AuthorizationRequest>>,
        cause: Option<&str>,
        timeout: Duration,
    ) -> Result<RtReply, &'static str> {
        if self.closed.load(Ordering::Acquire) {
            return Err("daemon_unavailable");
        }
        let deadline = Instant::now() + timeout;
        let slot_idx = self.claim_free_slot(deadline)?;
        let slot = &self.slots[slot_idx];
        self.publish_slot_command(slot, command, auth_payload, cause);

        let mut spins = 0u32;
        loop {
            let st = slot.state.load(Ordering::Acquire);
            if st == SLOT_DONE {
                // SAFETY: RT publicou `reply` com `Ordering::Release` antes de gravar `SLOT_DONE`.
                let reply = unsafe { *slot.reply.get() };
                unsafe {
                    *slot.auth_staging.get() = None;
                }
                let res = slot.state.compare_exchange(
                    SLOT_DONE,
                    SLOT_FREE,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
                debug_assert!(
                    res.is_ok(),
                    "estado inesperado ao reciclar SLOT_DONE no caminho normal: {res:?}"
                );
                return Ok(reply);
            }
            if self.closed.load(Ordering::Acquire) {
                return Self::cancel_or_collect_slot(slot, "daemon_unavailable");
            }
            if Instant::now() >= deadline {
                return Self::cancel_or_collect_slot(slot, "rt_timeout");
            }
            if spins < 64 {
                std::hint::spin_loop();
                spins += 1;
            } else {
                thread::sleep(Duration::from_micros(100));
            }
        }
    }

    /// Versão assíncrona e cancellation-safe de `submit_and_wait` para o runtime
    /// `current_thread` da thread `arkhe-ethercat-ipc`, cedendo ao agendador Tokio
    /// sem bloquear o laço de `accept()` nem criar threads de SO adicionais.
    pub(crate) async fn submit_and_wait_async(
        &self,
        command: RtCommand,
        auth_payload: Option<Box<AuthorizationRequest>>,
        cause: Option<&str>,
        timeout: Duration,
    ) -> Result<RtReply, &'static str> {
        struct AsyncSlotGuard<'a> {
            pool: &'a FixedIpcCommandPool,
            slot_idx: usize,
            active: bool,
        }

        impl Drop for AsyncSlotGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let _ = FixedIpcCommandPool::cancel_or_collect_slot(
                        &self.pool.slots[self.slot_idx],
                        "daemon_unavailable",
                    );
                }
            }
        }

        if self.closed.load(Ordering::Acquire) {
            return Err("daemon_unavailable");
        }
        let deadline = Instant::now() + timeout;
        let slot_idx = self.claim_free_slot_async(deadline).await?;
        self.publish_slot_command(&self.slots[slot_idx], command, auth_payload, cause);

        let mut guard = AsyncSlotGuard {
            pool: self,
            slot_idx,
            active: true,
        };
        let mut yields = 0u32;
        loop {
            let st = self.slots[slot_idx].state.load(Ordering::Acquire);
            if st == SLOT_DONE {
                let slot = &self.slots[slot_idx];
                // SAFETY: RT publicou `reply` com `Ordering::Release` antes de gravar `SLOT_DONE`.
                let reply = unsafe { *slot.reply.get() };
                unsafe {
                    *slot.auth_staging.get() = None;
                }
                let res = slot.state.compare_exchange(
                    SLOT_DONE,
                    SLOT_FREE,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
                debug_assert!(
                    res.is_ok(),
                    "estado inesperado ao reciclar SLOT_DONE no caminho normal assíncrono: {res:?}"
                );
                guard.active = false;
                return Ok(reply);
            }
            if self.closed.load(Ordering::Acquire) {
                guard.active = false;
                return Self::cancel_or_collect_slot(&self.slots[slot_idx], "daemon_unavailable");
            }
            if Instant::now() >= deadline {
                guard.active = false;
                return Self::cancel_or_collect_slot(&self.slots[slot_idx], "rt_timeout");
            }
            if yields < 4 {
                yields += 1;
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    #[cfg(any(test, feature = "sim-test-only"))]
    fn claim_free_slot(&self, deadline: Instant) -> Result<usize, &'static str> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err("daemon_unavailable");
            }
            let start = self.alloc_cursor.fetch_add(1, Ordering::Relaxed) % IPC_COMMAND_POOL_SLOTS;
            for offset in 0..IPC_COMMAND_POOL_SLOTS {
                let idx = (start + offset) % IPC_COMMAND_POOL_SLOTS;
                if self.slots[idx]
                    .state
                    .compare_exchange(SLOT_FREE, SLOT_WRITING, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    return Ok(idx);
                }
            }
            if Instant::now() >= deadline {
                return Err("rt_pool_full");
            }
            thread::sleep(Duration::from_micros(100));
        }
    }

    async fn claim_free_slot_async(&self, deadline: Instant) -> Result<usize, &'static str> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err("daemon_unavailable");
            }
            let start = self.alloc_cursor.fetch_add(1, Ordering::Relaxed) % IPC_COMMAND_POOL_SLOTS;
            for offset in 0..IPC_COMMAND_POOL_SLOTS {
                let idx = (start + offset) % IPC_COMMAND_POOL_SLOTS;
                if self.slots[idx]
                    .state
                    .compare_exchange(SLOT_FREE, SLOT_WRITING, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    return Ok(idx);
                }
            }
            if Instant::now() >= deadline {
                return Err("rt_pool_full");
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Drena de forma limitada (até `max_slots` e até `max_step_actions` comandos `StepAction`)
    /// os slots pendentes a partir de `scan_cursor`, com zero alocações no heap.
    pub(crate) fn drain_bounded<F>(
        &self,
        scan_cursor: &mut usize,
        max_slots: usize,
        max_step_actions: usize,
        mut handler: F,
    ) -> usize
    where
        F: FnMut(RtCommand, Option<&AuthorizationRequest>, &str) -> RtReply,
    {
        let mut processed = 0usize;
        let mut step_actions = 0usize;
        let mut checked = 0usize;

        while checked < IPC_COMMAND_POOL_SLOTS && processed < max_slots {
            let idx = *scan_cursor % IPC_COMMAND_POOL_SLOTS;
            *scan_cursor = (*scan_cursor + 1) % IPC_COMMAND_POOL_SLOTS;
            checked += 1;

            let slot = &self.slots[idx];
            if slot.state.load(Ordering::Acquire) != SLOT_PENDING {
                continue;
            }

            // Verifica se já atingimos o limite de StepAction neste tick usando apenas o metadado
            // atômico `is_step_action` (sem tocar `UnsafeCell<RtCommand>` antes do CAS).
            if slot.is_step_action.load(Ordering::Acquire) && step_actions >= max_step_actions {
                continue;
            }

            if slot
                .state
                .compare_exchange(
                    SLOT_PENDING,
                    SLOT_PROCESSING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                continue;
            }

            // SAFETY: Consumidor único RT detém acesso exclusivo durante `SLOT_PROCESSING`.
            let cmd = unsafe { *slot.command.get() };
            if matches!(cmd, RtCommand::StepAction { .. }) && step_actions >= max_step_actions {
                if let Err(actual) = slot.state.compare_exchange(
                    SLOT_PROCESSING,
                    SLOT_PENDING,
                    Ordering::Release,
                    Ordering::Acquire,
                ) {
                    debug_assert_eq!(
                        actual, SLOT_ABANDONED,
                        "estado inesperado ao devolver StepAction para SLOT_PENDING: {actual}"
                    );
                    // Produtor marcou `SLOT_ABANDONED` por timeout ou fechamento durante a inspeção.
                    let recycled = slot.state.compare_exchange(
                        SLOT_ABANDONED,
                        SLOT_FREE,
                        Ordering::Release,
                        Ordering::Relaxed,
                    );
                    debug_assert!(
                        recycled.is_ok(),
                        "falha ao reciclar SLOT_ABANDONED -> SLOT_FREE via CAS: {recycled:?}"
                    );
                }
                continue;
            }

            // SAFETY: Consumidor único RT detém acesso exclusivo durante `SLOT_PROCESSING`.
            let (auth_ref, cause_str) = unsafe {
                let auth_ref = (*slot.auth_staging.get()).as_deref();
                let len = (*slot.cause_len.get()).min(PREEMPTION_CAUSE_MAX_BYTES);
                let cause_slice =
                    std::slice::from_raw_parts(slot.cause_buf.get().cast::<u8>(), len);
                let cause_str = std::str::from_utf8(cause_slice).unwrap_or("ipc-preempt");
                (auth_ref, cause_str)
            };

            if matches!(cmd, RtCommand::StepAction { .. }) {
                step_actions += 1;
            }

            let reply = handler(cmd, auth_ref, cause_str);

            // SAFETY: Ainda em `SLOT_PROCESSING`; grava resposta antes de publicar `SLOT_DONE`.
            unsafe {
                *slot.reply.get() = reply;
            }

            if let Err(actual) = slot.state.compare_exchange(
                SLOT_PROCESSING,
                SLOT_DONE,
                Ordering::Release,
                Ordering::Acquire,
            ) {
                debug_assert_eq!(
                    actual, SLOT_ABANDONED,
                    "estado inesperado ao publicar SLOT_DONE: {actual}"
                );
                // Cliente abandonou o slot por timeout ou fechamento durante o processamento.
                // Não descartamos `auth_staging` na thread RT (preservando `RT_DEALLOC_COUNT == 0`);
                // o próximo produtor não-RT recicla `auth_staging` sob `SLOT_WRITING` (ou no `Drop`).
                let recycled = slot.state.compare_exchange(
                    SLOT_ABANDONED,
                    SLOT_FREE,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
                debug_assert!(
                    recycled.is_ok(),
                    "falha ao reciclar SLOT_ABANDONED -> SLOT_FREE via CAS: {recycled:?}"
                );
            }

            processed += 1;
        }

        processed
    }
}

/// Fachada de simulação (`sim-test-only`) para estressar timeouts curtos, orçamento de
/// `StepAction` e fechamento concorrente do pool IPC fixo em testes de integração.
#[cfg(feature = "sim-test-only")]
pub struct SimIpcCommandPool {
    inner: FixedIpcCommandPool,
}

#[cfg(feature = "sim-test-only")]
impl Default for SimIpcCommandPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "sim-test-only")]
impl SimIpcCommandPool {
    pub fn new() -> Self {
        Self {
            inner: FixedIpcCommandPool::new(),
        }
    }

    pub fn close(&self) {
        self.inner.close();
    }

    pub fn busy_slots(&self) -> usize {
        self.inner.busy_slots()
    }

    pub fn total_enqueued(&self) -> u64 {
        self.inner.total_enqueued()
    }

    pub fn submit_step_action(
        &self,
        frame: CanFdIntentFrame,
        commands: [JointCommand; DOF_COUNT],
        timeout: Duration,
    ) -> Result<(), &'static str> {
        self.inner
            .submit_and_wait(
                RtCommand::StepAction { frame, commands },
                None,
                None,
                timeout,
            )
            .map(|_| ())
    }

    pub fn submit_heartbeat(&self, timeout: Duration) -> Result<(), &'static str> {
        self.inner
            .submit_and_wait(RtCommand::Heartbeat, None, None, timeout)
            .map(|_| ())
    }

    pub fn submit_authorize(
        &self,
        auth_payload: Box<AuthorizationRequest>,
        timeout: Duration,
    ) -> Result<(), &'static str> {
        self.inner
            .submit_and_wait(RtCommand::Authorize, Some(auth_payload), None, timeout)
            .map(|_| ())
    }

    pub fn drain_bounded<F>(
        &self,
        scan_cursor: &mut usize,
        max_slots: usize,
        max_step_actions: usize,
        mut on_command: F,
    ) -> usize
    where
        F: FnMut(bool),
    {
        self.inner
            .drain_bounded(scan_cursor, max_slots, max_step_actions, |cmd, _, _| {
                on_command(matches!(cmd, RtCommand::StepAction { .. }));
                RtReply::Ok
            })
    }
}

/// Erros de inicialização ou operação do `arkhe-ethercat-daemon`.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("chave verificadora Ed25519 inválida (esperados 32 bytes válidos não nulos)")]
    InvalidVerifyingKey,
    #[error("chave privada Ed25519 do MCU inválida ou ausente (esperados 32 bytes não nulos)")]
    InvalidMcuSigningKey,
    #[error("limites do servidor IPC UDS inválidos: {0}")]
    InvalidIpcLimits(String),
    #[error(
        "modo de simulação indisponível em build de produção (habilite feature `sim-test-only`)"
    )]
    SimulationDisabled,
    #[error("falha no transporte EtherCrab: {0}")]
    Transport(#[from] EtherCrabTransportError),
    #[error("falha ao habilitar escalonamento RT SCHED_FIFO (sched_setscheduler): {0}")]
    RealtimeScheduling(std::io::Error),
    #[error("falha ao vincular socket Unix '{path}': {source}")]
    SocketBind {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao iniciar thread RT do daemon: {0}")]
    ThreadSpawn(std::io::Error),
    #[error("falha no assinador de auditoria do MCU de segurança: {0}")]
    McuAuditSigner(#[from] McuAuditSignerError),
    #[error("falha ao configurar escalonamento SCHED_FIFO na thread '{thread}': {source}")]
    RealtimeSchedulingFailed {
        thread: String,
        #[source]
        source: std::io::Error,
    },
}

/// Identificador canônico de transporte de hardware em anel duplo.
pub const HARDWARE_TRANSPORT_KIND: &str = "ethercrab-dual-ring";

/// Configuração operacional do `arkhe-ethercat-daemon`.
#[derive(Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub expected_peer_uid: Option<u32>,
    pub verifying_key: [u8; 32],
    /// Seed privada Ed25519 (32 bytes não nulos) do MCU de segurança.
    /// Obrigatória em modo produção (`simulate == false`); em simulação (`sim-test-only`),
    /// `None` gera uma chave efêmera por instância.
    pub mcu_signing_key: Option<[u8; 32]>,
    pub watchdog_timeout_ms: u64,
    pub watchdog_active_stop_ms: u64,
    pub watchdog_guided_falling_ms: u64,
    pub watchdog_de_energized_ms: u64,
    pub cycle_period_us: u64,
    pub pdu_timeout_us: u64,
    pub simulate: bool,
    pub upper_primary_interface: String,
    pub upper_secondary_interface: String,
    pub lower_primary_interface: String,
    pub lower_secondary_interface: String,
    pub realtime: bool,
    pub ipc_limits: UdsServerLimits,
    /// Backend explícito de assinatura de auditoria do MCU (HSM/TPM ou proxy de hardware).
    ///
    /// Em modo produção (`simulate = false`), `None` falha fechado via
    /// [`FailClosedMcuAuditSigner`] sem jamais derivar chave estática hardcoded.
    pub mcu_audit_signer: Option<Arc<dyn McuAuditSigner>>,
}

impl std::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("socket_path", &self.socket_path)
            .field("expected_peer_uid", &self.expected_peer_uid)
            .field("verifying_key", &self.verifying_key)
            .field("watchdog_timeout_ms", &self.watchdog_timeout_ms)
            .field("watchdog_active_stop_ms", &self.watchdog_active_stop_ms)
            .field(
                "watchdog_guided_falling_ms",
                &self.watchdog_guided_falling_ms,
            )
            .field("watchdog_de_energized_ms", &self.watchdog_de_energized_ms)
            .field("cycle_period_us", &self.cycle_period_us)
            .field("pdu_timeout_us", &self.pdu_timeout_us)
            .field("simulate", &self.simulate)
            .field("upper_primary_interface", &self.upper_primary_interface)
            .field("upper_secondary_interface", &self.upper_secondary_interface)
            .field("lower_primary_interface", &self.lower_primary_interface)
            .field("lower_secondary_interface", &self.lower_secondary_interface)
            .field("realtime", &self.realtime)
            .field("ipc_limits", &self.ipc_limits)
            .field(
                "mcu_signing_key_configured",
                &self.mcu_signing_key.is_some(),
            )
            .field(
                "mcu_audit_signer_configured",
                &self.mcu_audit_signer.is_some(),
            )
            .finish()
    }
}

impl DaemonConfig {
    /// Limites operacionais fail-closed padrão do servidor IPC UDS do daemon EtherCAT.
    pub fn default_ipc_limits() -> UdsServerLimits {
        UdsServerLimits {
            max_line_bytes: MAX_IPC_FRAME_BYTES,
            ..UdsServerLimits::default()
        }
    }

    /// Injeta um backend explícito [`McuAuditSigner`] (ex.: HSM/TPM ou proxy de hardware).
    pub fn with_mcu_audit_signer(mut self, signer: Arc<dyn McuAuditSigner>) -> Self {
        self.mcu_audit_signer = Some(signer);
        self
    }

    /// Cria configuração padrão de produção (hardware real EtherCrab em grupos duplos 18 + 15 DOF, fail-closed).
    pub fn hardware(
        socket_path: PathBuf,
        upper_primary_interface: String,
        upper_secondary_interface: String,
        lower_primary_interface: String,
        lower_secondary_interface: String,
        verifying_key: [u8; 32],
    ) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
            verifying_key,
            mcu_signing_key: None,
            watchdog_timeout_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: arkhe_safety_core::WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            simulate: false,
            upper_primary_interface,
            upper_secondary_interface,
            lower_primary_interface,
            lower_secondary_interface,
            realtime: true,
            ipc_limits: Self::default_ipc_limits(),
            mcu_audit_signer: None,
        }
    }

    /// Cria configuração explícita de simulação (`--simulate`, inicia desenergizada).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn simulation(socket_path: PathBuf, verifying_key: [u8; 32]) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
            verifying_key,
            mcu_signing_key: None,
            watchdog_timeout_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: arkhe_safety_core::WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            simulate: true,
            upper_primary_interface: String::new(),
            upper_secondary_interface: String::new(),
            lower_primary_interface: String::new(),
            lower_secondary_interface: String::new(),
            realtime: false,
            ipc_limits: Self::default_ipc_limits(),
            mcu_audit_signer: None,
        }
    }
}

struct ClientLinkState {
    client_active: AtomicBool,
    client_disconnected: AtomicBool,
}

impl ClientLinkState {
    fn new() -> Self {
        Self {
            client_active: AtomicBool::new(false),
            client_disconnected: AtomicBool::new(false),
        }
    }

    fn mark_active(&self) {
        self.client_active.store(true, Ordering::Release);
        self.client_disconnected.store(false, Ordering::Release);
    }

    fn mark_disconnected(&self) {
        if self.client_active.swap(false, Ordering::AcqRel) {
            self.client_disconnected.store(true, Ordering::Release);
        }
    }
}

/// Trait interno de suporte a injeção de falha no anel simulado (`sim-test-only` apenas).
trait DaemonTransportOps: RedundantRingTransport + Send + 'static {
    #[cfg(feature = "sim-test-only")]
    fn try_inject_cable_break(
        &mut self,
        _domain: Option<RingDomain>,
        _segment: usize,
    ) -> Result<(), &'static str> {
        Err("injeção de falha de cabo indisponível em transporte de hardware real")
    }

    #[cfg(feature = "sim-test-only")]
    fn try_repair_cable(
        &mut self,
        _domain: Option<RingDomain>,
        _segment: usize,
    ) -> Result<(), &'static str> {
        Err("reparo simulado de cabo indisponível em transporte de hardware real")
    }
}

impl DaemonTransportOps for EtherCrabRedundantRing {}
impl DaemonTransportOps for EtherCrabDualRing {}

#[cfg(any(test, feature = "sim-test-only"))]
impl DaemonTransportOps for InMemoryRedundantRing {
    #[cfg(feature = "sim-test-only")]
    fn try_inject_cable_break(
        &mut self,
        domain: Option<RingDomain>,
        segment: usize,
    ) -> Result<(), &'static str> {
        match domain {
            Some(d) => self.inject_domain_cable_break(d, segment),
            None => self.inject_cable_break(segment),
        }
        Ok(())
    }

    #[cfg(feature = "sim-test-only")]
    fn try_repair_cable(
        &mut self,
        domain: Option<RingDomain>,
        segment: usize,
    ) -> Result<(), &'static str> {
        match domain {
            Some(d) => self.repair_domain_cable(d, segment),
            None => self.repair_cable(segment),
        }
        Ok(())
    }
}

/// Handle de controle de uma instância em execução do `arkhe-ethercat-daemon`.
pub struct EtherCatDaemonHandle {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    ipc_shutdown_tx: watch::Sender<bool>,
    command_pool: Arc<FixedIpcCommandPool>,
    telemetry: Arc<TelemetrySeqlock>,
    rt_os_tid: Arc<AtomicU64>,
    rt_upper_thread: Option<JoinHandle<()>>,
    rt_lower_thread: Option<JoinHandle<()>>,
    ipc_thread: Option<JoinHandle<()>>,
}

fn resolve_mcu_audit_signer(
    config: &DaemonConfig,
    allow_raw_seed_in_seam: bool,
) -> Result<Arc<dyn McuAuditSigner>, DaemonError> {
    if config.mcu_signing_key == Some([0u8; 32]) {
        return Err(DaemonError::InvalidMcuSigningKey);
    }

    if let Some(signer) = config.mcu_audit_signer.clone() {
        if !config.simulate {
            // Fail-closed: valida disponibilidade do assinador HSM/TPM ou proxy de hardware
            // antes de abrir interfaces EtherCAT ou vincular socket IPC.
            signer.verifying_key()?;
        }
        return Ok(signer);
    }

    if config.simulate {
        #[cfg(any(test, feature = "sim-test-only"))]
        {
            let signer = match config.mcu_signing_key {
                Some(seed) => LocalSimMcuAuditSigner::from_seed(seed),
                None => LocalSimMcuAuditSigner::ephemeral_for_simulation(),
            };
            return Ok(Arc::new(signer));
        }
        #[cfg(not(any(test, feature = "sim-test-only")))]
        {
            return Err(DaemonError::SimulationDisabled);
        }
    }

    #[cfg(any(test, feature = "sim-test-only"))]
    if allow_raw_seed_in_seam {
        if let Some(seed) = config.mcu_signing_key {
            return Ok(Arc::new(LocalSimMcuAuditSigner::from_seed(seed)));
        }
    }
    #[cfg(not(any(test, feature = "sim-test-only")))]
    let _ = allow_raw_seed_in_seam;

    let audit_signer: Arc<dyn McuAuditSigner> = Arc::new(FailClosedMcuAuditSigner);
    // Fail-closed: sem backend HSM/TPM ou proxy de hardware injetado em produção,
    // falha fechado imediatamente antes de abrir interfaces EtherCAT ou socket IPC.
    audit_signer.verifying_key()?;
    Ok(audit_signer)
}

impl EtherCatDaemonHandle {
    /// Inicia o daemon com a configuração especificada (hardware real ou simulação explícita em `sim-test-only`).
    pub fn spawn(config: DaemonConfig) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }
        let governance_vk = VerifyingKey::from_bytes(&config.verifying_key)
            .map_err(|_| DaemonError::InvalidVerifyingKey)?;
        config
            .ipc_limits
            .validate()
            .map_err(|err| DaemonError::InvalidIpcLimits(err.to_string()))?;

        if config.simulate {
            #[cfg(any(test, feature = "sim-test-only"))]
            {
                let audit_signer = resolve_mcu_audit_signer(&config, false)?;
                let master = EtherCatMaster::new(InMemoryRedundantRing::new());
                Self::spawn_with_master(config, master, governance_vk, audit_signer)
            }
            #[cfg(not(any(test, feature = "sim-test-only")))]
            {
                let _ = governance_vk;
                Err(DaemonError::SimulationDisabled)
            }
        } else {
            let audit_signer = resolve_mcu_audit_signer(&config, false)?;
            let dual_cfg = EtherCrabDualRingConfig {
                upper: EtherCrabHardwareConfig {
                    primary_interface: config.upper_primary_interface.clone(),
                    secondary_interface: config.upper_secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: config.pdu_timeout_us,
                },
                lower: EtherCrabHardwareConfig {
                    primary_interface: config.lower_primary_interface.clone(),
                    secondary_interface: config.lower_secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: config.pdu_timeout_us,
                },
            };
            let ring = EtherCrabDualRing::connect(dual_cfg)?;
            let master = EtherCatMaster::with_transport_metadata(
                ring,
                EtherCatMaster::<EtherCrabDualRing>::HARDWARE_TRANSPORT_KIND,
                true,
            );
            Self::spawn_with_master(config, master, governance_vk, audit_signer)
        }
    }

    /// Inicia o daemon com um transporte injetado e metadados explícitos (seam para testes).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn spawn_with_hardware_seam(
        config: DaemonConfig,
        ring: InMemoryRedundantRing,
    ) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }
        let governance_vk = VerifyingKey::from_bytes(&config.verifying_key)
            .map_err(|_| DaemonError::InvalidVerifyingKey)?;
        config
            .ipc_limits
            .validate()
            .map_err(|err| DaemonError::InvalidIpcLimits(err.to_string()))?;
        let audit_signer = resolve_mcu_audit_signer(&config, true)?;
        let master = EtherCatMaster::with_transport_metadata(
            ring,
            EtherCatMaster::<EtherCrabDualRing>::HARDWARE_TRANSPORT_KIND,
            true,
        );
        Self::spawn_with_master(config, master, governance_vk, audit_signer)
    }

    fn spawn_with_master<T: DaemonTransportOps>(
        config: DaemonConfig,
        master: EtherCatMaster<T>,
        governance_vk: VerifyingKey,
        audit_signer: Arc<dyn McuAuditSigner>,
    ) -> Result<Self, DaemonError> {
        let ipc_limits = config.ipc_limits;
        ipc_limits
            .validate()
            .map_err(|err| DaemonError::InvalidIpcLimits(err.to_string()))?;

        let allowed_peer_uids = match config.expected_peer_uid {
            Some(uid) => vec![uid],
            None => vec![current_effective_uid()],
        };
        let listener_config = HardenedUnixListenerConfig {
            socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids,
            max_concurrent_connections: ipc_limits.max_concurrent_clients,
            read_timeout: ipc_limits.idle_read_timeout,
            write_timeout: DEFAULT_UDS_WRITE_TIMEOUT,
        };
        listener_config
            .validate()
            .map_err(|err| DaemonError::InvalidIpcLimits(err.to_string()))?;

        let socket_path = config.socket_path.clone();
        let transport_kind: Arc<str> = Arc::from(master.transport_kind());
        let initial_telemetry = master.rt_telemetry_state();
        let bridge = SafetyMcuEtherCatBridge::new(master, audit_signer.as_ref(), governance_vk)
            .map_err(|err| match err {
                SafetyMcuBusError::AuditSigner(signer_err) => {
                    DaemonError::McuAuditSigner(signer_err)
                }
                other => DaemonError::McuAuditSigner(McuAuditSignerError::ProvisioningFailed(
                    other.to_string(),
                )),
            })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let client_link = Arc::new(ClientLinkState::new());
        let command_pool = Arc::new(FixedIpcCommandPool::new());
        let telemetry = Arc::new(TelemetrySeqlock::new(initial_telemetry));
        let rt_os_tid = Arc::new(AtomicU64::new(0));

        // Vincula o socket Unix via `HardenedUnixListener` antes de iniciar as threads RT:
        // garante diretório `0o700`, rejeição anti-symlink/arquivo regular sem remoção indevida,
        // `0o600` e `SO_PEERCRED` dentro do runtime `current_thread` dedicado ao IPC.
        let ipc_shutdown = Arc::clone(&shutdown);
        let ipc_client_link = Arc::clone(&client_link);
        let ipc_command_pool = Arc::clone(&command_pool);
        let ipc_telemetry = Arc::clone(&telemetry);
        let (ipc_shutdown_tx, ipc_shutdown_rx) = watch::channel(false);
        let (ipc_ready_tx, ipc_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let ipc_socket_path = socket_path.clone();
        let ipc_thread = thread::Builder::new()
            .name("arkhe-ethercat-ipc".into())
            .spawn(move || {
                // Runtime `current_thread` dedicado exclusivamente à thread IPC (nunca `multi_thread`,
                // evitando contenção de workers de SO com as threads `SCHED_FIFO` de 1 kHz).
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ipc_ready_tx.send(Err(DaemonError::ThreadSpawn(err)));
                        return;
                    }
                };
                rt.block_on(async move {
                    let hardened_listener =
                        match HardenedUnixListener::bind(&ipc_socket_path, listener_config) {
                            Ok(l) => l,
                            Err(err) => {
                                let _ = ipc_ready_tx.send(Err(DaemonError::SocketBind {
                                    path: ipc_socket_path,
                                    source: std::io::Error::other(err.to_string()),
                                }));
                                return;
                            }
                        };
                    let _ = ipc_ready_tx.send(Ok(()));
                    run_ipc_accept_loop(
                        hardened_listener,
                        ipc_command_pool,
                        ipc_telemetry,
                        transport_kind,
                        ipc_client_link,
                        ipc_shutdown,
                        ipc_shutdown_rx,
                        ipc_limits,
                    )
                    .await;
                });
                rt.shutdown_timeout(Duration::from_millis(200));
            })
            .map_err(DaemonError::ThreadSpawn)?;

        match ipc_ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                shutdown.store(true, Ordering::SeqCst);
                let _ = ipc_shutdown_tx.send(true);
                let _ = ipc_thread.join();
                return Err(err);
            }
            Err(_) => {
                shutdown.store(true, Ordering::SeqCst);
                let _ = ipc_shutdown_tx.send(true);
                let _ = ipc_thread.join();
                return Err(DaemonError::ThreadSpawn(std::io::Error::other(
                    "thread IPC 'arkhe-ethercat-ipc' encerrou antes do handshake de inicialização",
                )));
            }
        }

        let rt_upper_shutdown = Arc::clone(&shutdown);
        let rt_lower_shutdown = Arc::clone(&shutdown);
        let rt_client_link = Arc::clone(&client_link);
        let rt_command_pool = Arc::clone(&command_pool);
        let rt_telemetry = Arc::clone(&telemetry);
        let rt_tid_slot = Arc::clone(&rt_os_tid);
        let verifying_key = config.verifying_key;
        let cycle_period_us = config.cycle_period_us.max(50);
        let cycle_period_ns = cycle_period_us.saturating_mul(1_000);
        let cycle_period = Duration::from_micros(cycle_period_us);
        let realtime = config.realtime;

        let (upper_ready_tx, upper_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let rt_upper_thread = match thread::Builder::new()
            .name("arkhe-ethercat-rt-upper".into())
            .spawn(move || {
                rt_tid_slot.store(current_os_thread_id(), Ordering::Release);
                if realtime {
                    if let Err(err) = enable_realtime_scheduling("arkhe-ethercat-rt-upper") {
                        let _ = upper_ready_tx.send(Err(err));
                        return;
                    }
                }
                let _ = upper_ready_tx.send(Ok(()));
                run_rt_loop(
                    bridge,
                    rt_command_pool,
                    rt_telemetry,
                    rt_client_link,
                    rt_upper_shutdown,
                    verifying_key,
                    cycle_period_ns,
                );
            }) {
            Ok(handle) => handle,
            Err(err) => {
                shutdown.store(true, Ordering::SeqCst);
                let _ = ipc_shutdown_tx.send(true);
                let _ = ipc_thread.join();
                return Err(DaemonError::ThreadSpawn(err));
            }
        };

        let (lower_ready_tx, lower_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let rt_lower_thread = match thread::Builder::new()
            .name("arkhe-ethercat-rt-lower".into())
            .spawn(move || {
                if realtime {
                    if let Err(err) = enable_realtime_scheduling("arkhe-ethercat-rt-lower") {
                        let _ = lower_ready_tx.send(Err(err));
                        return;
                    }
                }
                let _ = lower_ready_tx.send(Ok(()));
                run_rt_lower_companion_loop(rt_lower_shutdown, cycle_period);
            }) {
            Ok(handle) => handle,
            Err(err) => {
                shutdown.store(true, Ordering::SeqCst);
                let _ = ipc_shutdown_tx.send(true);
                let _ = ipc_thread.join();
                let _ = rt_upper_thread.join();
                return Err(DaemonError::ThreadSpawn(err));
            }
        };

        for (label, rx) in [
            ("arkhe-ethercat-rt-upper", upper_ready_rx),
            ("arkhe-ethercat-rt-lower", lower_ready_rx),
        ] {
            match rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    shutdown.store(true, Ordering::SeqCst);
                    let _ = ipc_shutdown_tx.send(true);
                    let _ = ipc_thread.join();
                    let _ = rt_upper_thread.join();
                    let _ = rt_lower_thread.join();
                    return Err(err);
                }
                Err(_) => {
                    shutdown.store(true, Ordering::SeqCst);
                    let _ = ipc_shutdown_tx.send(true);
                    let _ = ipc_thread.join();
                    let _ = rt_upper_thread.join();
                    let _ = rt_lower_thread.join();
                    return Err(DaemonError::ThreadSpawn(std::io::Error::other(format!(
                        "thread RT '{label}' encerrou antes do handshake de inicialização"
                    ))));
                }
            }
        }

        Ok(Self {
            socket_path,
            shutdown,
            ipc_shutdown_tx,
            command_pool,
            telemetry,
            rt_os_tid,
            rt_upper_thread: Some(rt_upper_thread),
            rt_lower_thread: Some(rt_lower_thread),
            ipc_thread: Some(ipc_thread),
        })
    }

    /// Caminho do socket Unix servido por esta instância.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Identificador nativo (`pthread_t`) da thread do laço RT de 1 kHz (usado em validação de zero-alloc).
    pub fn rt_loop_os_tid(&self) -> u64 {
        self.rt_os_tid.load(Ordering::Acquire)
    }

    /// Total de comandos mutantes enfileirados no pool fixo IPC -> RT desde o início do daemon.
    pub fn command_pool_enqueued_count(&self) -> u64 {
        self.command_pool.total_enqueued()
    }

    /// Referência compartilhada ao seqlock lock-free de telemetria publicado pelo laço RT.
    pub fn telemetry_seqlock(&self) -> Arc<TelemetrySeqlock> {
        Arc::clone(&self.telemetry)
    }

    /// Encerra o daemon de forma ordenada, garantindo parada segura dos drives e remoção do socket.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = self.ipc_shutdown_tx.send(true);
        self.command_pool.close();
        if let Some(handle) = self.ipc_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.rt_upper_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.rt_lower_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EtherCatDaemonHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(target_os = "linux")]
fn enable_realtime_scheduling(_thread_name: &str) -> Result<(), DaemonError> {
    // Exige SCHED_FIFO prioridade 80 de forma fail-closed quando `realtime = true`.
    let param = libc::sched_param { sched_priority: 80 };
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc != 0 {
        return Err(DaemonError::RealtimeScheduling(
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn enable_realtime_scheduling(_thread_name: &str) -> Result<(), DaemonError> {
    Err(DaemonError::RealtimeScheduling(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SCHED_FIFO disponível apenas no Linux",
    )))
}

#[cfg(target_os = "linux")]
fn monotonic_now() -> libc::timespec {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts
}

#[cfg(target_os = "linux")]
fn add_ns(mut ts: libc::timespec, delta_ns: u64) -> libc::timespec {
    let add_sec = (delta_ns / 1_000_000_000) as libc::time_t;
    let add_nsec = (delta_ns % 1_000_000_000) as libc::c_long;
    ts.tv_sec += add_sec;
    ts.tv_nsec += add_nsec;
    if ts.tv_nsec >= 1_000_000_000 {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1_000_000_000;
    }
    ts
}

#[cfg(target_os = "linux")]
fn timespec_gt(a: libc::timespec, b: libc::timespec) -> bool {
    a.tv_sec > b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec)
}

#[cfg(target_os = "linux")]
fn sleep_until_monotonic_abstime(target: libc::timespec) {
    loop {
        let rc = unsafe {
            libc::clock_nanosleep(
                libc::CLOCK_MONOTONIC,
                libc::TIMER_ABSTIME,
                &target,
                std::ptr::null_mut(),
            )
        };
        if rc == 0 || rc != libc::EINTR {
            break;
        }
    }
}

#[cfg(unix)]
fn current_os_thread_id() -> u64 {
    unsafe { libc::pthread_self() as u64 }
}

#[cfg(not(unix))]
fn current_os_thread_id() -> u64 {
    0
}
#[cfg(target_os = "linux")]
struct MonotonicClockPacer {
    next_deadline: libc::timespec,
    period_ns: i64,
}

#[cfg(target_os = "linux")]
impl MonotonicClockPacer {
    fn new(period: Duration) -> Self {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
        }
        let period_ns = period.as_nanos().min(i64::MAX as u128) as i64;
        let mut pacer = Self {
            next_deadline: now,
            period_ns,
        };
        pacer.advance();
        pacer
    }

    fn advance(&mut self) {
        let total_ns = self.next_deadline.tv_nsec + self.period_ns;
        self.next_deadline.tv_sec += total_ns / 1_000_000_000;
        self.next_deadline.tv_nsec = total_ns % 1_000_000_000;
    }

    fn wait_next_tick(&mut self) {
        loop {
            let rc = unsafe {
                libc::clock_nanosleep(
                    libc::CLOCK_MONOTONIC,
                    libc::TIMER_ABSTIME,
                    &self.next_deadline,
                    std::ptr::null_mut(),
                )
            };
            if rc != libc::EINTR {
                break;
            }
        }
        self.advance();
    }
}

#[cfg(not(target_os = "linux"))]
struct MonotonicClockPacer {
    next_deadline: Instant,
    period: Duration,
}

#[cfg(not(target_os = "linux"))]
impl MonotonicClockPacer {
    fn new(period: Duration) -> Self {
        Self {
            next_deadline: Instant::now() + period,
            period,
        }
    }

    fn wait_next_tick(&mut self) {
        let now = Instant::now();
        if self.next_deadline > now {
            thread::sleep(self.next_deadline - now);
            self.next_deadline += self.period;
        } else {
            self.next_deadline = now + self.period;
        }
    }
}

fn run_rt_lower_companion_loop(shutdown: Arc<AtomicBool>, cycle_period: Duration) {
    let mut pacer = MonotonicClockPacer::new(cycle_period);
    while !shutdown.load(Ordering::Acquire) {
        pacer.wait_next_tick();
    }
}
#[allow(clippy::too_many_arguments)]
fn run_rt_loop<T: DaemonTransportOps>(
    mut bridge: SafetyMcuEtherCatBridge<T>,
    command_pool: Arc<FixedIpcCommandPool>,
    telemetry: Arc<TelemetrySeqlock>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
    verifying_key: [u8; 32],
    cycle_period_ns: u64,
) {
    #[cfg(target_os = "linux")]
    let mut next_deadline = add_ns(monotonic_now(), cycle_period_ns);
    #[cfg(not(target_os = "linux"))]
    let cycle_period = Duration::from_nanos(cycle_period_ns);
    #[cfg(not(target_os = "linux"))]
    let mut next_deadline = std::time::Instant::now() + cycle_period;

    let mut scan_cursor = 0usize;
    telemetry.publish(bridge.master().rt_telemetry_state());

    while !shutdown.load(Ordering::Acquire) {
        let mut cycle_executed_this_tick = false;

        // 1. Drena comandos mutantes do pool fixo sem bloquear e com orçamento limitado por tick
        //    (no máximo 1 `StepAction` e `MAX_CONTROL_SLOTS_PER_TICK` slots por ciclo de 1 ms).
        command_pool.drain_bounded(
            &mut scan_cursor,
            MAX_CONTROL_SLOTS_PER_TICK,
            MAX_STEP_ACTIONS_PER_TICK,
            |cmd, auth_ref, cause_str| match cmd {
                RtCommand::Authorize => {
                    client_link.mark_active();
                    let Some(payload) = auth_ref else {
                        return RtReply::Error(RtErrorCode::AuthorizationDenied);
                    };
                    match bridge.master_mut().authorize_with_barrier(
                        &payload.effect_id,
                        Channel::LocalIpc,
                        Some(&payload.binding),
                        Some(&payload.qualification),
                        &verifying_key,
                        payload.observed_engine,
                        payload.observed_binary,
                        payload.now,
                    ) {
                        Ok(_) => match bridge.master_mut().request_energize() {
                            Ok(()) => {
                                bridge.reset_after_operator_reconciliation();
                                let _ = bridge.record_client_heartbeat();
                                RtReply::Authorized(bridge.master().rt_telemetry_state())
                            }
                            Err(_) => RtReply::Error(RtErrorCode::EnergizeDenied),
                        },
                        Err(_) => RtReply::Error(RtErrorCode::AuthorizationDenied),
                    }
                }
                RtCommand::StepAction { frame, commands } => {
                    client_link.mark_active();
                    match bridge.execute_decoded_step(&frame, &commands) {
                        Ok(_) => {
                            cycle_executed_this_tick = true;
                            RtReply::Telemetry(bridge.master().rt_telemetry_state())
                        }
                        Err(SafetyMcuBusError::McuRejected(err)) => {
                            RtReply::Error(RtErrorCode::StepRejectedMcu(err))
                        }
                        Err(_) => RtReply::Error(RtErrorCode::StepRejectedMaster),
                    }
                }
                RtCommand::Heartbeat => {
                    client_link.mark_active();
                    let _ = bridge.record_client_heartbeat();
                    RtReply::Telemetry(bridge.master().rt_telemetry_state())
                }
                RtCommand::TriggerPreemption { mode } => {
                    let outcome = bridge.master_mut().trigger_barrier_preemption(
                        "ipc-client-preempt",
                        mode,
                        cause_str,
                    );
                    RtReply::Preempted {
                        requires_reconciliation: outcome.requires_reconciliation(),
                        all_drives_safe: bridge.master().all_drives_safe(),
                        uncertain: matches!(outcome, Preemption::PreemptedUncertain { .. }),
                    }
                }
                RtCommand::AcknowledgeReconciliation => {
                    bridge.master_mut().acknowledge_reconciliation();
                    bridge.reset_after_operator_reconciliation();
                    RtReply::Reconciled
                }
                #[cfg(feature = "sim-test-only")]
                RtCommand::InjectCableBreak { domain, segment } => match bridge
                    .master_mut()
                    .transport_mut()
                    .try_inject_cable_break(domain, segment)
                {
                    Ok(()) => RtReply::Ok,
                    Err(_) => RtReply::Error(RtErrorCode::FaultInjectionUnsupported),
                },
                #[cfg(feature = "sim-test-only")]
                RtCommand::RepairCable { domain, segment } => match bridge
                    .master_mut()
                    .transport_mut()
                    .try_repair_cable(domain, segment)
                {
                    Ok(()) => RtReply::Ok,
                    Err(_) => RtReply::Error(RtErrorCode::FaultInjectionUnsupported),
                },
                RtCommand::None => RtReply::None,
            },
        );

        // 2. Ciclo PDO + supervisão hierárquica de watchdog (10 ms ActiveStop / 500 ms GuidedFalling / 2000 ms DeEnergized)
        //    delegada ao SafetyMcuEtherCatBridge sem saltos diretos para SafeTorqueOff.
        if !cycle_executed_this_tick {
            if bridge.master().barrier().is_energize_permitted() {
                let _ = client_link
                    .client_disconnected
                    .swap(false, Ordering::AcqRel);
                let _ = bridge.step_autonomous_1khz_cycle();
            } else {
                let _ = bridge.master_mut().run_pdo_cycle();
            }
        }

        // 2b. Publica telemetria fixa no seqlock lock-free ao final de cada ciclo PDO de 1 kHz.
        telemetry.publish(bridge.master().rt_telemetry_state());

        // 3. Espera determinística absoluta via clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME).
        #[cfg(target_os = "linux")]
        {
            let now = monotonic_now();
            if timespec_gt(next_deadline, now) {
                sleep_until_monotonic_abstime(next_deadline);
                next_deadline = add_ns(next_deadline, cycle_period_ns);
            } else {
                next_deadline = add_ns(now, cycle_period_ns);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let now = std::time::Instant::now();
            if next_deadline > now {
                thread::sleep(next_deadline - now);
                next_deadline += cycle_period;
            } else {
                next_deadline = now + cycle_period;
            }
        }
    }

    // Parada segura obrigatória ao encerrar o daemon.
    if bridge.master().barrier().is_energize_permitted() {
        bridge.master_mut().trigger_barrier_preemption(
            "daemon-shutdown",
            SafeStopMode::SafeTorqueOff,
            "encerramento do daemon EtherCAT",
        );
    }
    telemetry.publish(bridge.master().rt_telemetry_state());
    command_pool.close();
}

#[allow(clippy::too_many_arguments)]
async fn run_ipc_accept_loop(
    listener: HardenedUnixListener,
    command_pool: Arc<FixedIpcCommandPool>,
    telemetry: Arc<TelemetrySeqlock>,
    transport_kind: Arc<str>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
    ipc_limits: UdsServerLimits,
) {
    loop {
        if shutdown.load(Ordering::Acquire) || *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(conn) => {
                        let pool = Arc::clone(&command_pool);
                        let telem = Arc::clone(&telemetry);
                        let kind = Arc::clone(&transport_kind);
                        let link = Arc::clone(&client_link);
                        let sd = Arc::clone(&shutdown);
                        let sd_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_ipc_client(
                                conn,
                                pool,
                                telem,
                                kind,
                                link,
                                sd,
                                sd_rx,
                                ipc_limits,
                            )
                            .await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ipc_client(
    conn: HardenedUnixConnection,
    command_pool: Arc<FixedIpcCommandPool>,
    telemetry: Arc<TelemetrySeqlock>,
    transport_kind: Arc<str>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
    ipc_limits: UdsServerLimits,
) {
    let (read_half, mut write_half, conn_guard) = conn.into_split();
    let mut reader = AsyncBufReader::new(read_half);
    let mut line = String::new();
    let mut client_authorized_or_stepped = false;

    while !shutdown.load(Ordering::Acquire) && !*shutdown_rx.borrow() {
        let read_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_strict_json_line_with_timeout::<_, IpcRequest>(
                &mut reader,
                &mut line,
                ipc_limits.max_line_bytes,
                conn_guard.read_timeout(),
            ) => res,
        };

        match read_res {
            Ok(None) => {
                // Cliente fechou a conexão ou caiu (EOF).
                break;
            }
            Ok(Some(req)) => {
                if matches!(
                    req,
                    IpcRequest::Authorize { .. }
                        | IpcRequest::StepAction { .. }
                        | IpcRequest::Heartbeat
                ) {
                    client_authorized_or_stepped = true;
                }
                let response =
                    dispatch_request_async(&command_pool, &telemetry, &transport_kind, req).await;
                if write_response_async(&mut write_half, &conn_guard, &response)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(TransportError::LineTooLargeOrUnterminated { max_bytes }) => {
                let err = IpcResponse::Error {
                    code: "frame_too_large".into(),
                    message: format!("quadro IPC excede {max_bytes} bytes"),
                };
                let _ = write_response_async(&mut write_half, &conn_guard, &err).await;
                break;
            }
            Err(TransportError::InvalidJsonLine(reason)) => {
                let err = IpcResponse::Error {
                    code: "invalid_request".into(),
                    message: format!("requisição IPC inválida: {reason}"),
                };
                if write_response_async(&mut write_half, &conn_guard, &err)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(TransportError::ReadTimeout { .. })
            | Err(TransportError::Disconnected(_))
            | Err(_) => {
                // Conexão ociosa colhida fail-closed ou erro de transporte/EOF abrupto.
                break;
            }
        }
    }

    if client_authorized_or_stepped {
        client_link.mark_disconnected();
    }
}

fn map_rt_pool_result(
    res: Result<RtReply, &'static str>,
    transport_kind: &str,
    fallback_cause: &str,
) -> IpcResponse {
    match res {
        Ok(reply) => reply.into_ipc_response(transport_kind, fallback_cause),
        Err("daemon_unavailable") => IpcResponse::Error {
            code: "daemon_unavailable".into(),
            message: "laço RT do daemon encerrado".into(),
        },
        Err("rt_pool_full") => IpcResponse::Error {
            code: "rt_pool_full".into(),
            message: "pool fixo de comandos RT saturado".into(),
        },
        Err(_) => IpcResponse::Error {
            code: "rt_timeout".into(),
            message: "tempo esgotado aguardando resposta do laço RT".into(),
        },
    }
}

async fn dispatch_request_async(
    command_pool: &FixedIpcCommandPool,
    telemetry: &TelemetrySeqlock,
    transport_kind: &str,
    req: IpcRequest,
) -> IpcResponse {
    const RT_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

    match req {
        IpcRequest::GetSnapshot => {
            // Servido diretamente pelo seqlock lock-free sem consumir ciclos da thread RT.
            let state = telemetry.read();
            IpcResponse::Telemetry {
                telemetry: Box::new(state.into_snapshot()),
            }
        }
        IpcRequest::Authorize { payload } => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::Authorize,
                Some(payload),
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        IpcRequest::StepAction { request } => {
            let (frame, commands) = match request.into_mcu_frame_and_commands() {
                Ok(decoded) => decoded,
                Err(message) => {
                    return IpcResponse::Error {
                        code: "unauthorized_step_action".into(),
                        message,
                    };
                }
            };
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::StepAction { frame, commands },
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        IpcRequest::Heartbeat => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::Heartbeat,
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        IpcRequest::TriggerPreemption { cause, mode } => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::TriggerPreemption {
                    mode: mode.unwrap_or(SafeStopMode::QuickStop),
                },
                None,
                Some(&cause),
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        IpcRequest::AcknowledgeReconciliation => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::AcknowledgeReconciliation,
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        #[cfg(feature = "sim-test-only")]
        IpcRequest::InjectCableBreak { domain, segment } => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::InjectCableBreak { domain, segment },
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        #[cfg(feature = "sim-test-only")]
        IpcRequest::RepairCable { domain, segment } => {
            submit_to_rt_pool_async(
                command_pool,
                transport_kind,
                RtCommand::RepairCable { domain, segment },
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
            .await
        }
        #[cfg(not(feature = "sim-test-only"))]
        IpcRequest::InjectCableBreak { .. } | IpcRequest::RepairCable { .. } => {
            IpcResponse::Error {
                code: IPC_ERR_FAULT_INJECTION_DISABLED.into(),
                message: "injeção de falhas desabilitada em build de produção".into(),
            }
        }
        _ => IpcResponse::Error {
            code: "unsupported_request".into(),
            message: "requisição IPC não suportada pelo daemon".into(),
        },
    }
}

async fn submit_to_rt_pool_async(
    command_pool: &FixedIpcCommandPool,
    transport_kind: &str,
    command: RtCommand,
    auth_payload: Option<Box<AuthorizationRequest>>,
    cause: Option<&str>,
    timeout: Duration,
) -> IpcResponse {
    let fallback_cause = cause.unwrap_or("ipc-preempt");
    let res = command_pool
        .submit_and_wait_async(command, auth_payload, cause, timeout)
        .await;
    map_rt_pool_result(res, transport_kind, fallback_cause)
}

#[cfg(all(test, not(feature = "sim-test-only")))]
fn dispatch_request(
    command_pool: &FixedIpcCommandPool,
    telemetry: &TelemetrySeqlock,
    transport_kind: &str,
    req: IpcRequest,
) -> IpcResponse {
    const RT_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

    match req {
        IpcRequest::GetSnapshot => {
            let state = telemetry.read();
            IpcResponse::Telemetry {
                telemetry: Box::new(state.into_snapshot()),
            }
        }
        IpcRequest::Authorize { payload } => submit_to_rt_pool(
            command_pool,
            transport_kind,
            RtCommand::Authorize,
            Some(payload),
            None,
            RT_REPLY_TIMEOUT,
        ),
        IpcRequest::StepAction { request } => {
            let (frame, commands) = match request.into_mcu_frame_and_commands() {
                Ok(decoded) => decoded,
                Err(message) => {
                    return IpcResponse::Error {
                        code: "unauthorized_step_action".into(),
                        message,
                    };
                }
            };
            submit_to_rt_pool(
                command_pool,
                transport_kind,
                RtCommand::StepAction { frame, commands },
                None,
                None,
                RT_REPLY_TIMEOUT,
            )
        }
        IpcRequest::Heartbeat => submit_to_rt_pool(
            command_pool,
            transport_kind,
            RtCommand::Heartbeat,
            None,
            None,
            RT_REPLY_TIMEOUT,
        ),
        IpcRequest::TriggerPreemption { cause, mode } => submit_to_rt_pool(
            command_pool,
            transport_kind,
            RtCommand::TriggerPreemption {
                mode: mode.unwrap_or(SafeStopMode::QuickStop),
            },
            None,
            Some(&cause),
            RT_REPLY_TIMEOUT,
        ),
        IpcRequest::AcknowledgeReconciliation => submit_to_rt_pool(
            command_pool,
            transport_kind,
            RtCommand::AcknowledgeReconciliation,
            None,
            None,
            RT_REPLY_TIMEOUT,
        ),
        IpcRequest::InjectCableBreak { .. } | IpcRequest::RepairCable { .. } => {
            IpcResponse::Error {
                code: IPC_ERR_FAULT_INJECTION_DISABLED.into(),
                message: "injeção de falhas desabilitada em build de produção".into(),
            }
        }
        _ => IpcResponse::Error {
            code: "unsupported_request".into(),
            message: "requisição IPC não suportada pelo daemon".into(),
        },
    }
}

#[cfg(all(test, not(feature = "sim-test-only")))]
fn submit_to_rt_pool(
    command_pool: &FixedIpcCommandPool,
    transport_kind: &str,
    command: RtCommand,
    auth_payload: Option<Box<AuthorizationRequest>>,
    cause: Option<&str>,
    timeout: Duration,
) -> IpcResponse {
    let fallback_cause = cause.unwrap_or("ipc-preempt");
    let res = command_pool.submit_and_wait(command, auth_payload, cause, timeout);
    map_rt_pool_result(res, transport_kind, fallback_cause)
}

async fn write_response_async(
    writer: &mut OwnedWriteHalf,
    conn_guard: &HardenedConnectionGuard,
    response: &IpcResponse,
) -> Result<(), TransportError> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|err| TransportError::InvalidJsonLine(err.to_string()))?;
    bytes.push(b'\n');
    conn_guard.write_line(writer, &bytes).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_safety_mcu::CanFdCommandKind;
    #[cfg(not(feature = "sim-test-only"))]
    use ed25519_dalek::SigningKey;

    #[test]
    fn fixed_ipc_command_pool_reuses_slots_and_caps_step_actions_per_tick() {
        let pool = Arc::new(FixedIpcCommandPool::new());
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: [0x11; 32],
            proceed_token: None,
        };
        let cmds = [JointCommand::default(); DOF_COUNT];

        // Submete 3 StepActions concorrentes em threads separadas
        let mut handles = Vec::new();
        for _ in 0..3 {
            let p = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                p.submit_and_wait(
                    RtCommand::StepAction {
                        frame,
                        commands: cmds,
                    },
                    None,
                    None,
                    Duration::from_secs(2),
                )
            }));
        }

        // Aguarda até os 3 comandos estarem enfileirados
        let deadline = Instant::now() + Duration::from_secs(1);
        while pool.total_enqueued() < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(pool.total_enqueued(), 3);

        // Tick 1: deve consumir NO MÁXIMO 1 StepAction
        let mut cursor = 0usize;
        let drained_t1 = pool.drain_bounded(
            &mut cursor,
            MAX_CONTROL_SLOTS_PER_TICK,
            MAX_STEP_ACTIONS_PER_TICK,
            |cmd, _, _| {
                assert!(matches!(cmd, RtCommand::StepAction { .. }));
                RtReply::Ok
            },
        );
        assert_eq!(drained_t1, 1);

        // Tick 2 e Tick 3 consomem os 2 restantes (1 por tick)
        let drained_t2 = pool.drain_bounded(
            &mut cursor,
            MAX_CONTROL_SLOTS_PER_TICK,
            MAX_STEP_ACTIONS_PER_TICK,
            |_, _, _| RtReply::Ok,
        );
        assert_eq!(drained_t2, 1);

        let drained_t3 = pool.drain_bounded(
            &mut cursor,
            MAX_CONTROL_SLOTS_PER_TICK,
            MAX_STEP_ACTIONS_PER_TICK,
            |_, _, _| RtReply::Ok,
        );
        assert_eq!(drained_t3, 1);

        for h in handles {
            assert!(matches!(h.join().unwrap(), Ok(RtReply::Ok)));
        }

        // Verifica reutilização de slots além da capacidade de 64
        let pool_bg = Arc::clone(&pool);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let rt_sim = thread::spawn(move || {
            let mut c = 0usize;
            while !stop_bg.load(Ordering::Acquire) {
                let n = pool_bg.drain_bounded(
                    &mut c,
                    MAX_CONTROL_SLOTS_PER_TICK,
                    MAX_STEP_ACTIONS_PER_TICK,
                    |_, _, _| RtReply::Reconciled,
                );
                if n == 0 {
                    thread::sleep(Duration::from_micros(50));
                }
            }
        });

        for _ in 0..(IPC_COMMAND_POOL_SLOTS * 2) {
            let reply = pool
                .submit_and_wait(
                    RtCommand::AcknowledgeReconciliation,
                    None,
                    None,
                    Duration::from_secs(2),
                )
                .expect("pool deve reutilizar os 64 slots indefinidamente");
            assert!(matches!(reply, RtReply::Reconciled));
        }

        stop.store(true, Ordering::Release);
        rt_sim.join().unwrap();
        assert_eq!(pool.busy_slots(), 0);
    }

    #[test]
    fn fixed_ipc_command_pool_timeout_and_step_budget_never_leaks_slots() {
        let pool = Arc::new(FixedIpcCommandPool::new());
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: [0x22; 32],
            proceed_token: None,
        };
        let cmds = [JointCommand::default(); DOF_COUNT];

        // Fase 1: consumidor com orçamento de StepAction = 0 força devolução reversível
        // `SLOT_PROCESSING -> SLOT_PENDING` enquanto produtores concorrentes sofrem timeout.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_rt = Arc::clone(&stop);
        let pool_rt = Arc::clone(&pool);
        let rt_thread = thread::spawn(move || {
            let mut cursor = 0usize;
            let mut tick = 0u64;
            while !stop_rt.load(Ordering::Acquire) {
                // Alterna entre orçamento 0 (força devolução de todo StepAction) e orçamento 1.
                let step_budget = if tick.is_multiple_of(3) {
                    0
                } else {
                    MAX_STEP_ACTIONS_PER_TICK
                };
                let _ = pool_rt.drain_bounded(
                    &mut cursor,
                    MAX_CONTROL_SLOTS_PER_TICK,
                    step_budget,
                    |_, _, _| RtReply::Ok,
                );
                tick = tick.wrapping_add(1);
                thread::yield_now();
            }
            // Dreno final para liberar qualquer slot ainda em `SLOT_PROCESSING`/`SLOT_ABANDONED`.
            let _ = pool_rt.drain_bounded(
                &mut cursor,
                IPC_COMMAND_POOL_SLOTS,
                IPC_COMMAND_POOL_SLOTS,
                |_, _, _| RtReply::Ok,
            );
        });

        let mut producers = Vec::new();
        for worker in 0..8usize {
            let p = Arc::clone(&pool);
            producers.push(thread::spawn(move || {
                for iter in 0..120usize {
                    let cmd = if (worker + iter).is_multiple_of(2) {
                        RtCommand::StepAction {
                            frame,
                            commands: cmds,
                        }
                    } else {
                        RtCommand::Heartbeat
                    };
                    let timeout = Duration::from_micros(50 + ((iter % 5) as u64) * 50);
                    match p.submit_and_wait(cmd, None, None, timeout) {
                        Ok(RtReply::Ok) | Err("rt_timeout") => {}
                        other => panic!("resultado inesperado sob contenção de timeout: {other:?}"),
                    }
                }
            }));
        }

        for h in producers {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Release);
        rt_thread.join().unwrap();

        // Todos os 64 slots devem retornar a `SLOT_FREE` (zero vazamento em `SLOT_ABANDONED`).
        for (idx, slot) in pool.slots.iter().enumerate() {
            assert_eq!(
                slot.state.load(Ordering::Acquire),
                SLOT_FREE,
                "slot {idx} vazou após timeouts concorrentes e saturação de orçamento StepAction"
            );
        }

        // Fase 2: reutiliza mais de 2x a capacidade do pool após a contenção.
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_rt = Arc::clone(&stop2);
        let pool2_rt = Arc::clone(&pool);
        let rt_thread2 = thread::spawn(move || {
            let mut cursor = 0usize;
            while !stop2_rt.load(Ordering::Acquire) {
                let n = pool2_rt.drain_bounded(
                    &mut cursor,
                    MAX_CONTROL_SLOTS_PER_TICK,
                    MAX_STEP_ACTIONS_PER_TICK,
                    |_, _, _| RtReply::Reconciled,
                );
                if n == 0 {
                    thread::sleep(Duration::from_micros(50));
                }
            }
        });

        for _ in 0..(IPC_COMMAND_POOL_SLOTS * 2) {
            let reply = pool
                .submit_and_wait(
                    RtCommand::AcknowledgeReconciliation,
                    None,
                    None,
                    Duration::from_secs(2),
                )
                .expect("pool não pode vazar slots após contenção de timeout");
            assert!(matches!(reply, RtReply::Reconciled));
        }

        stop2.store(true, Ordering::Release);
        rt_thread2.join().unwrap();
    }

    #[test]
    fn read_strict_ipc_line_enforces_limit_timeout_and_utf8_without_unbounded_read() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut line = String::new();

            // 1. EOF imediato
            let mut empty = std::io::Cursor::new(Vec::<u8>::new());
            assert!(matches!(
                read_strict_json_line_with_timeout::<_, IpcRequest>(
                    &mut empty,
                    &mut line,
                    64,
                    Duration::from_secs(1),
                )
                .await,
                Ok(None)
            ));

            // 2. Linha válida exatamente no limite `max_bytes` (incluindo '\n')
            let exact = br#"{"op":"heartbeat"}
"#;
            let mut exact_reader = std::io::Cursor::new(exact.as_slice());
            assert!(matches!(
                read_strict_json_line_with_timeout::<_, IpcRequest>(
                    &mut exact_reader,
                    &mut line,
                    exact.len(),
                    Duration::from_secs(1),
                )
                .await,
                Ok(Some(IpcRequest::Heartbeat))
            ));

            // 3. Quadro excedente sem '\n' interrompe leitura em `max_bytes + 1`
            let oversized = vec![b'x'; 64];
            let mut oversized_reader = std::io::Cursor::new(oversized);
            let err = read_strict_json_line_with_timeout::<_, IpcRequest>(
                &mut oversized_reader,
                &mut line,
                16,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err,
                TransportError::LineTooLargeOrUnterminated { max_bytes: 16 }
            );
            assert_eq!(oversized_reader.position(), 17);
            assert!(line.is_empty());

            // 4. UTF-8 inválido dentro do limite falha fechado
            let mut bad_utf8 = std::io::Cursor::new(vec![0xff, 0xfe, b'\n']);
            let err = read_strict_json_line_with_timeout::<_, IpcRequest>(
                &mut bad_utf8,
                &mut line,
                16,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert!(matches!(err, TransportError::Io(_)));
            assert!(line.is_empty());
        });
    }

    #[cfg(not(feature = "sim-test-only"))]
    #[test]
    fn dispatch_request_rejects_cable_fault_injection_without_sim_test_only() {
        use crate::ring::RingDomain;

        let pool = FixedIpcCommandPool::new();
        let initial_telemetry =
            EtherCatMaster::new(InMemoryRedundantRing::new()).rt_telemetry_state();
        let telemetry = TelemetrySeqlock::new(initial_telemetry);

        let break_resp = dispatch_request(
            &pool,
            &telemetry,
            "ethercrab",
            IpcRequest::InjectCableBreak {
                domain: None,
                segment: 1,
            },
        );
        assert!(matches!(
            break_resp,
            IpcResponse::Error { ref code, .. } if code == IPC_ERR_FAULT_INJECTION_DISABLED
        ));

        let repair_resp = dispatch_request(
            &pool,
            &telemetry,
            "ethercrab",
            IpcRequest::RepairCable {
                domain: Some(RingDomain::UpperBody),
                segment: 2,
            },
        );
        assert!(matches!(
            repair_resp,
            IpcResponse::Error { ref code, .. } if code == IPC_ERR_FAULT_INJECTION_DISABLED
        ));
        assert_eq!(
            pool.total_enqueued(),
            0,
            "injeção/reparo de cabo sem sim-test-only deve falhar fechado sem enfileirar no pool RT"
        );
    }

    #[cfg(not(feature = "sim-test-only"))]
    #[test]
    fn production_build_rejects_fault_injection_fail_closed_under_feature_unification() {
        use crate::ipc::decode_ethercat_ipc_json;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;

        let pool = FixedIpcCommandPool::new();

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("prod_feature_unification.sock");
        let signing_key = SigningKey::from_bytes(&[95u8; 32]);
        let verifying_key = signing_key.verifying_key().to_bytes();

        let mut cfg = DaemonConfig::hardware(
            sock.clone(),
            "eth0".into(),
            "eth1".into(),
            "eth2".into(),
            "eth3".into(),
            verifying_key,
        );
        cfg.realtime = false;
        cfg.cycle_period_us = 2_000;

        // 0. Modo produção (`simulate == false`) deve rejeitar fail-closed chave MCU ausente ou toda zero
        //    (nenhuma chave privada estática hardcoded pode ser usada em produção).
        for bad_key in [None, Some([0u8; 32])] {
            let mut missing_key_cfg = cfg.clone();
            missing_key_cfg.mcu_signing_key = bad_key;
            let err = match EtherCatDaemonHandle::spawn_with_hardware_seam(
                missing_key_cfg,
                InMemoryRedundantRing::new(),
            ) {
                Ok(handle) => {
                    handle.shutdown();
                    panic!("produção não pode aceitar chave MCU ausente ou toda zero: {bad_key:?}");
                }
                Err(err) => err,
            };
            match bad_key {
                None => assert!(
                    matches!(
                        err,
                        DaemonError::McuAuditSigner(McuAuditSignerError::BackendUnavailable)
                    ),
                    "esperado DaemonError::McuAuditSigner(BackendUnavailable) para None, obtido {err:?}"
                ),
                Some(_) => assert!(
                    matches!(err, DaemonError::InvalidMcuSigningKey),
                    "esperado DaemonError::InvalidMcuSigningKey para {bad_key:?}, obtido {err:?}"
                ),
            }
        }

        cfg.mcu_signing_key = Some([0x5Au8; 32]);

        let daemon =
            EtherCatDaemonHandle::spawn_with_hardware_seam(cfg, InMemoryRedundantRing::new())
                .expect(
                "daemon com seam de hardware e chave MCU explícita deve iniciar para teste de IPC",
            );
        let telemetry = daemon.telemetry_seqlock();

        let mut client = UnixStream::connect(&sock).unwrap();

        for raw in [
            r#"{"op":"inject_cable_break","segment":18}"#,
            r#"{"op":"repair_cable","segment":18}"#,
        ] {
            let decoded = decode_ethercat_ipc_json::<IpcRequest>(raw);

            // 1. Verificação direta em `dispatch_request` quando `arkhe-ethercat-types/sim-test-only`
            //    está ativo por unificação de features no workspace.
            let expected_code = match decoded {
                Ok(req) => {
                    match dispatch_request(&pool, &telemetry, "ethercrab-dual-group", req) {
                        IpcResponse::Error { code, .. } => {
                            assert_eq!(code, IPC_ERR_FAULT_INJECTION_DISABLED);
                        }
                        other => panic!(
                            "dispatch_request em produção deve rejeitar fail-closed com {IPC_ERR_FAULT_INJECTION_DISABLED}, obtido {other:?}"
                        ),
                    }
                    assert_eq!(
                        pool.total_enqueued(),
                        0,
                        "injeção de falha rejeitada nunca deve ser enfileirada no pool RT"
                    );
                    IPC_ERR_FAULT_INJECTION_DISABLED
                }
                Err(_) => "invalid_request",
            };

            // 2. Verificação ponta a ponta via socket Unix IPC do daemon.
            client.write_all(raw.as_bytes()).unwrap();
            client.write_all(b"\n").unwrap();
            client.flush().unwrap();

            let mut reader = BufReader::new(client.try_clone().unwrap());
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).unwrap();
            let resp: IpcResponse =
                serde_json::from_str(&resp_line).expect("resposta JSON válida do daemon");
            match resp {
                IpcResponse::Error { code, .. } => assert_eq!(code, expected_code),
                other => panic!(
                    "daemon em produção deve rejeitar {raw} com {expected_code}, obtido {other:?}"
                ),
            }
            assert_eq!(
                daemon.command_pool_enqueued_count(),
                0,
                "injeção de falha nunca deve alcançar o laço RT em build de produção"
            );
        }

        daemon.shutdown();
    }
}
