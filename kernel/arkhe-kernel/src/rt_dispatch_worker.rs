//! Pipeline RT single-writer SPSC/MPSC para o [`AuthorizedActionExecutor`].
//!
//! Concentra o acesso ao transporte físico da MCU (`SafetyPlaneClient`) e ao
//! `MmapNonceJournal` em um único worker dedicado alimentado por filas limitadas
//! sem lock em Rust seguro (`#![deny(unsafe_code)]`):
//! - fila **SPSC** dedicada ao laço primário de controle de 1 kHz (prioridade alta);
//! - fila **MPSC** limitada para produtores auxiliares concorrentes.
//!
//! Garante encerramento determinístico com drenagem completa das filas pendentes e
//! transição fail-closed (`BlockedCode::BlockedDependencyUnavailable`) para novas
//! submissões ou em caso de indisponibilidade do worker.

use crate::authorized_action_executor::{
    ActionProposal, ActuatorDispatcher, AuthorizationStore, AuthorizationToken,
    AuthorizedActionExecutor, BlockedCode, DurableNonceJournal, ExecutionDecision,
    SafetyPlaneClient,
};
use arkhe_core::Digest32;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

/// Capacidade padrão da fila SPSC dedicada ao laço de 1 kHz (potência de 2).
pub const DEFAULT_RT_SPSC_CAPACITY: usize = 256;
/// Capacidade padrão da fila MPSC para produtores auxiliares concorrentes (potência de 2).
pub const DEFAULT_RT_MPSC_CAPACITY: usize = 4096;
/// Tamanho máximo padrão de lote drenado por ciclo do worker RT.
pub const DEFAULT_RT_MAX_BATCH_SIZE: usize = 64;
/// Iterações padrão de espera ativa curta (`spin_loop`) antes de estacionar no condvar.
pub const DEFAULT_RT_SPIN_ITERS: u32 = 2048;

/// Configuração do pipeline single-writer RT (`RtDispatchWorker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtDispatchConfig {
    /// Capacidade da fila SPSC (arredondada para potência de 2 >= 2).
    pub spsc_capacity: usize,
    /// Capacidade da fila MPSC (arredondada para potência de 2 >= 2).
    pub mpsc_capacity: usize,
    /// Número máximo de propostas drenadas por lote no worker RT.
    pub max_batch_size: usize,
    /// Iterações de espera ativa curta antes de dormir no condvar (evita jitter CFS).
    pub spin_iters: u32,
}

impl Default for RtDispatchConfig {
    fn default() -> Self {
        Self {
            spsc_capacity: DEFAULT_RT_SPSC_CAPACITY,
            mpsc_capacity: DEFAULT_RT_MPSC_CAPACITY,
            max_batch_size: DEFAULT_RT_MAX_BATCH_SIZE,
            spin_iters: DEFAULT_RT_SPIN_ITERS,
        }
    }
}

impl RtDispatchConfig {
    fn normalized(self) -> Self {
        Self {
            spsc_capacity: self.spsc_capacity.max(2).next_power_of_two(),
            mpsc_capacity: self.mpsc_capacity.max(2).next_power_of_two(),
            max_batch_size: self.max_batch_size.max(1),
            spin_iters: self.spin_iters,
        }
    }
}

/// Requisição enfileirada por produtores para execução no worker RT single-writer.
#[derive(Debug, Clone)]
pub struct RtDispatchRequest {
    pub proposal: ActionProposal,
    pub token: AuthorizationToken,
    pub observed_state_hash: Digest32,
    pub now_ns: i64,
}

impl RtDispatchRequest {
    pub fn new(
        proposal: ActionProposal,
        token: AuthorizationToken,
        observed_state_hash: Digest32,
        now_ns: i64,
    ) -> Self {
        Self {
            proposal,
            token,
            observed_state_hash,
            now_ns,
        }
    }
}

/// Erro fail-closed de submissão às filas limitadas SPSC/MPSC do worker RT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtSubmitError {
    /// A fila limitada atingiu capacidade máxima (backpressure determinístico).
    QueueFull,
    /// O worker RT foi encerrado ou tornou-se indisponível (fail-closed).
    WorkerClosed,
}

impl RtSubmitError {
    /// Converte o erro de submissão em decisão fail-closed (`BlockedDependencyUnavailable`).
    pub fn into_blocked_decision(self) -> ExecutionDecision {
        let reason = match self {
            Self::QueueFull => {
                "fila limitada do worker RT cheia (backpressure fail-closed)".to_owned()
            }
            Self::WorkerClosed => "worker RT encerrado ou indisponível (fail-closed)".to_owned(),
        };
        ExecutionDecision::Blocked {
            code: BlockedCode::BlockedDependencyUnavailable,
            reason,
        }
    }
}

impl fmt::Display for RtSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => f.write_str("fila limitada do worker RT cheia"),
            Self::WorkerClosed => f.write_str("worker RT encerrado ou indisponível"),
        }
    }
}

impl std::error::Error for RtSubmitError {}

/// Slot de resposta oneshot com espera ativa curta + `Condvar` (100% Rust seguro).
pub(crate) struct ResponseSlot {
    ready: AtomicBool,
    value: Mutex<Option<ExecutionDecision>>,
    cv: Condvar,
    spin_iters: u32,
}

impl ResponseSlot {
    fn new(spin_iters: u32) -> Self {
        Self {
            ready: AtomicBool::new(false),
            value: Mutex::new(None),
            cv: Condvar::new(),
            spin_iters,
        }
    }

    pub(crate) fn resolve(&self, decision: ExecutionDecision) {
        if let Ok(mut guard) = self.value.lock() {
            *guard = Some(decision);
        }
        self.ready.store(true, Ordering::Release);
        self.cv.notify_one();
    }

    fn try_take(&self) -> Option<ExecutionDecision> {
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        self.value.lock().ok().and_then(|mut guard| guard.take())
    }

    fn wait(&self) -> ExecutionDecision {
        for _ in 0..self.spin_iters {
            if self.ready.load(Ordering::Acquire) {
                return self.take_or_fail_closed();
            }
            std::hint::spin_loop();
        }
        let Ok(mut guard) = self.value.lock() else {
            return ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: "canal de resposta do worker RT envenenado (fail-closed)".into(),
            };
        };
        while !self.ready.load(Ordering::Acquire) {
            let Ok(next) = self.cv.wait(guard) else {
                return ExecutionDecision::Blocked {
                    code: BlockedCode::BlockedDependencyUnavailable,
                    reason: "condvar de resposta do worker RT envenenado (fail-closed)".into(),
                };
            };
            guard = next;
        }
        guard.take().unwrap_or_else(|| ExecutionDecision::Blocked {
            code: BlockedCode::BlockedDependencyUnavailable,
            reason: "resposta ausente do worker RT (fail-closed)".into(),
        })
    }

    fn take_or_fail_closed(&self) -> ExecutionDecision {
        self.value
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
            .unwrap_or_else(|| ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: "canal de resposta do worker RT indisponível (fail-closed)".into(),
            })
    }
}

/// Ticket de resposta associado a uma proposta enfileirada no worker RT.
pub struct RtDispatchTicket {
    slot: Arc<ResponseSlot>,
}

impl RtDispatchTicket {
    /// Tenta obter a decisão sem bloquear caso o worker RT já tenha concluído o lote.
    pub fn try_recv(&self) -> Option<ExecutionDecision> {
        self.slot.try_take()
    }

    /// Aguarda a decisão determinística do worker RT (fail-closed se indisponível).
    pub fn wait(self) -> ExecutionDecision {
        self.slot.wait()
    }
}

pub(crate) struct DispatchEnvelope {
    pub(crate) request: RtDispatchRequest,
    pub(crate) response: Arc<ResponseSlot>,
}

/// Slot de ring buffer limitado indexado por número de sequência atômico (Vyukov).
struct RingSlot<T> {
    sequence: AtomicUsize,
    // Acesso exclusivo garantido pelo ticket de sequência atômico (sem contenção real).
    data: Mutex<Option<T>>,
}

impl<T> RingSlot<T> {
    fn new(seq: usize) -> Self {
        Self {
            sequence: AtomicUsize::new(seq),
            data: Mutex::new(None),
        }
    }
}

/// Fila circular limitada lock-free SPSC (produtor único -> consumidor único).
pub(crate) struct BoundedSpscRing<T> {
    slots: Box<[RingSlot<T>]>,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<T> BoundedSpscRing<T> {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(2).next_power_of_two();
        let slots = (0..cap)
            .map(RingSlot::new)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn try_push(&self, item: T) -> Result<(), T> {
        let pos = self.head.load(Ordering::Relaxed);
        let slot = &self.slots[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        let diff = seq.wrapping_sub(pos) as isize;
        if diff != 0 {
            return Err(item);
        }
        if let Ok(mut guard) = slot.data.lock() {
            *guard = Some(item);
        } else {
            return Err(item);
        }
        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
        self.head.store(pos.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    #[inline]
    pub(crate) fn try_pop(&self) -> Option<T> {
        let pos = self.tail.load(Ordering::Relaxed);
        let slot = &self.slots[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
        if diff != 0 {
            return None;
        }
        let item = slot.data.lock().ok().and_then(|mut guard| guard.take());
        slot.sequence
            .store(pos.wrapping_add(self.mask + 1), Ordering::Release);
        self.tail.store(pos.wrapping_add(1), Ordering::Relaxed);
        item
    }
}

/// Fila circular limitada lock-free MPSC (múltiplos produtores -> consumidor único).
pub(crate) struct BoundedMpscRing<T> {
    slots: Box<[RingSlot<T>]>,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<T> BoundedMpscRing<T> {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(2).next_power_of_two();
        let slots = (0..cap)
            .map(RingSlot::new)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn try_push(&self, item: T) -> Result<(), T> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        if let Ok(mut guard) = slot.data.lock() {
                            *guard = Some(item);
                        } else {
                            // Restaura sequência para não travar consumidor em caso extremo.
                            slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                            return Err(item);
                        }
                        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return Err(item);
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub(crate) fn try_pop(&self) -> Option<T> {
        let pos = self.tail.load(Ordering::Relaxed);
        let slot = &self.slots[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
        if diff != 0 {
            return None;
        }
        let item = slot.data.lock().ok().and_then(|mut guard| guard.take());
        slot.sequence
            .store(pos.wrapping_add(self.mask + 1), Ordering::Release);
        self.tail.store(pos.wrapping_add(1), Ordering::Relaxed);
        item
    }
}

pub(crate) struct RtDispatchShared {
    pub(crate) spsc: BoundedSpscRing<DispatchEnvelope>,
    pub(crate) mpsc: BoundedMpscRing<DispatchEnvelope>,
    pub(crate) closed: AtomicBool,
    pub(crate) in_flight_producers: AtomicUsize,
    pub(crate) worker_parked: AtomicBool,
    pub(crate) wake_lock: Mutex<()>,
    pub(crate) wake_cv: Condvar,
    pub(crate) spin_iters: u32,
}

impl RtDispatchShared {
    fn new(config: RtDispatchConfig) -> Self {
        Self {
            spsc: BoundedSpscRing::with_capacity(config.spsc_capacity),
            mpsc: BoundedMpscRing::with_capacity(config.mpsc_capacity),
            closed: AtomicBool::new(false),
            in_flight_producers: AtomicUsize::new(0),
            worker_parked: AtomicBool::new(false),
            wake_lock: Mutex::new(()),
            wake_cv: Condvar::new(),
            spin_iters: config.spin_iters,
        }
    }

    #[inline]
    pub(crate) fn wake_worker_if_parked(&self) {
        if self.worker_parked.load(Ordering::Acquire) {
            if let Ok(_guard) = self.wake_lock.lock() {
                self.wake_cv.notify_one();
            }
        }
    }

    pub(crate) fn close_and_wake(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(_guard) = self.wake_lock.lock() {
            self.wake_cv.notify_all();
        }
    }

    fn drain_fail_closed(&self, reason: &str) {
        while let Some(env) = self.spsc.try_pop() {
            env.response.resolve(ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: reason.to_owned(),
            });
        }
        while let Some(env) = self.mpsc.try_pop() {
            env.response.resolve(ExecutionDecision::Blocked {
                code: BlockedCode::BlockedDependencyUnavailable,
                reason: reason.to_owned(),
            });
        }
    }
}

struct InFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> InFlightGuard<'a> {
    #[inline]
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for InFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

/// Produtor exclusivo SPSC (`!Clone`) para o laço primário de controle de 1 kHz.
pub struct RtSpscSender {
    shared: Arc<RtDispatchShared>,
}

impl RtSpscSender {
    /// Tenta enfileirar sem bloqueio na fila SPSC dedicada ao loop de 1 kHz.
    pub fn try_submit(
        &self,
        request: RtDispatchRequest,
    ) -> Result<RtDispatchTicket, RtSubmitError> {
        let _guard = InFlightGuard::enter(&self.shared.in_flight_producers);
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(RtSubmitError::WorkerClosed);
        }
        let slot = Arc::new(ResponseSlot::new(self.shared.spin_iters));
        let envelope = DispatchEnvelope {
            request,
            response: Arc::clone(&slot),
        };
        match self.shared.spsc.try_push(envelope) {
            Ok(()) => {
                self.shared.wake_worker_if_parked();
                Ok(RtDispatchTicket { slot })
            }
            Err(_) => Err(RtSubmitError::QueueFull),
        }
    }

    /// Enfileira na fila SPSC com breve retentativa sob backpressure até espaço disponível.
    pub fn submit(&self, request: RtDispatchRequest) -> Result<RtDispatchTicket, RtSubmitError> {
        let mut req = Some(request);
        loop {
            let current = req.take().expect("requisição presente na retentativa SPSC");
            let _guard = InFlightGuard::enter(&self.shared.in_flight_producers);
            if self.shared.closed.load(Ordering::Acquire) {
                return Err(RtSubmitError::WorkerClosed);
            }
            let slot = Arc::new(ResponseSlot::new(self.shared.spin_iters));
            let envelope = DispatchEnvelope {
                request: current,
                response: Arc::clone(&slot),
            };
            match self.shared.spsc.try_push(envelope) {
                Ok(()) => {
                    self.shared.wake_worker_if_parked();
                    return Ok(RtDispatchTicket { slot });
                }
                Err(returned) => {
                    req = Some(returned.request);
                    drop(_guard);
                    std::hint::spin_loop();
                }
            }
        }
    }

    /// Enfileira na fila SPSC e aguarda a decisão determinística (fail-closed em erro).
    pub fn submit_and_wait(&self, request: RtDispatchRequest) -> ExecutionDecision {
        match self.submit(request) {
            Ok(ticket) => ticket.wait(),
            Err(err) => err.into_blocked_decision(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
}

/// Handle clonável de submissão MPSC para produtores auxiliares concorrentes.
#[derive(Clone)]
pub struct RtDispatchHandle {
    shared: Arc<RtDispatchShared>,
}

impl RtDispatchHandle {
    /// Tenta enfileirar sem bloqueio na fila MPSC limitada do worker RT.
    pub fn try_submit(
        &self,
        request: RtDispatchRequest,
    ) -> Result<RtDispatchTicket, RtSubmitError> {
        let _guard = InFlightGuard::enter(&self.shared.in_flight_producers);
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(RtSubmitError::WorkerClosed);
        }
        let slot = Arc::new(ResponseSlot::new(self.shared.spin_iters));
        let envelope = DispatchEnvelope {
            request,
            response: Arc::clone(&slot),
        };
        match self.shared.mpsc.try_push(envelope) {
            Ok(()) => {
                self.shared.wake_worker_if_parked();
                Ok(RtDispatchTicket { slot })
            }
            Err(_) => Err(RtSubmitError::QueueFull),
        }
    }

    /// Enfileira na fila MPSC limitada com backpressure cooperativo até aceitação ou fechamento.
    pub fn submit(&self, request: RtDispatchRequest) -> Result<RtDispatchTicket, RtSubmitError> {
        let mut req = Some(request);
        loop {
            let current = req.take().expect("requisição presente na retentativa MPSC");
            let _guard = InFlightGuard::enter(&self.shared.in_flight_producers);
            if self.shared.closed.load(Ordering::Acquire) {
                return Err(RtSubmitError::WorkerClosed);
            }
            let slot = Arc::new(ResponseSlot::new(self.shared.spin_iters));
            let envelope = DispatchEnvelope {
                request: current,
                response: Arc::clone(&slot),
            };
            match self.shared.mpsc.try_push(envelope) {
                Ok(()) => {
                    self.shared.wake_worker_if_parked();
                    return Ok(RtDispatchTicket { slot });
                }
                Err(returned) => {
                    req = Some(returned.request);
                    drop(_guard);
                    std::hint::spin_loop();
                }
            }
        }
    }

    /// Enfileira na fila MPSC e aguarda a decisão determinística (fail-closed em erro).
    pub fn submit_and_wait(&self, request: RtDispatchRequest) -> ExecutionDecision {
        match self.submit(request) {
            Ok(ticket) => ticket.wait(),
            Err(err) => err.into_blocked_decision(),
        }
    }

    /// Indica se o canal já foi fechado para novas submissões (fail-closed).
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Sinaliza encerramento fail-closed no canal para rejeitar novas submissões.
    pub fn close(&self) {
        self.shared.close_and_wake();
    }
}

struct WorkerPanicGuard {
    shared: Arc<RtDispatchShared>,
    clean_exit: bool,
}

impl Drop for WorkerPanicGuard {
    fn drop(&mut self) {
        if !self.clean_exit {
            self.shared.close_and_wake();
            self.shared
                .drain_fail_closed("worker RT encerrado inesperadamente (fail-closed)");
        }
    }
}

/// Worker RT dedicado single-writer acoplado a um [`AuthorizedActionExecutor`].
pub struct RtDispatchWorker<
    A: AuthorizationStore + 'static,
    D: ActuatorDispatcher + 'static,
    S: SafetyPlaneClient + 'static,
    J: DurableNonceJournal + 'static,
> {
    executor: Arc<AuthorizedActionExecutor<A, D, S, J>>,
    shared: Arc<RtDispatchShared>,
    spsc_sender: Option<RtSpscSender>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl<
        A: AuthorizationStore + 'static,
        D: ActuatorDispatcher + 'static,
        S: SafetyPlaneClient + 'static,
        J: DurableNonceJournal + 'static,
    > RtDispatchWorker<A, D, S, J>
{
    /// Inicia o worker single-writer RT acoplado ao executor informado.
    pub fn spawn(
        executor: Arc<AuthorizedActionExecutor<A, D, S, J>>,
        config: RtDispatchConfig,
    ) -> Self {
        let config = config.normalized();
        let shared = Arc::new(RtDispatchShared::new(config));
        let worker_shared = Arc::clone(&shared);
        let worker_exec = Arc::clone(&executor);

        let handle = thread::Builder::new()
            .name("arkhe-rt-dispatch-worker".into())
            .spawn(move || {
                let mut panic_guard = WorkerPanicGuard {
                    shared: Arc::clone(&worker_shared),
                    clean_exit: false,
                };
                let mut batch = Vec::with_capacity(config.max_batch_size);
                loop {
                    Self::drain_into_batch(&worker_shared, &mut batch, config.max_batch_size);
                    if !batch.is_empty() {
                        for env in batch.drain(..) {
                            let decision = worker_exec.execute(
                                &env.request.proposal,
                                &env.request.token,
                                env.request.observed_state_hash,
                                env.request.now_ns,
                            );
                            env.response.resolve(decision);
                        }
                        continue;
                    }

                    if worker_shared.closed.load(Ordering::Acquire) {
                        while worker_shared.in_flight_producers.load(Ordering::Acquire) > 0 {
                            std::hint::spin_loop();
                        }
                        Self::drain_into_batch(&worker_shared, &mut batch, config.max_batch_size);
                        if batch.is_empty() {
                            break;
                        }
                        for env in batch.drain(..) {
                            let decision = worker_exec.execute(
                                &env.request.proposal,
                                &env.request.token,
                                env.request.observed_state_hash,
                                env.request.now_ns,
                            );
                            env.response.resolve(decision);
                        }
                        continue;
                    }

                    let mut found_work = false;
                    for _ in 0..config.spin_iters {
                        Self::drain_into_batch(&worker_shared, &mut batch, config.max_batch_size);
                        if !batch.is_empty() || worker_shared.closed.load(Ordering::Acquire) {
                            found_work = true;
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    if found_work {
                        if !batch.is_empty() {
                            for env in batch.drain(..) {
                                let decision = worker_exec.execute(
                                    &env.request.proposal,
                                    &env.request.token,
                                    env.request.observed_state_hash,
                                    env.request.now_ns,
                                );
                                env.response.resolve(decision);
                            }
                        }
                        continue;
                    }

                    worker_shared.worker_parked.store(true, Ordering::Release);
                    if let Ok(guard) = worker_shared.wake_lock.lock() {
                        Self::drain_into_batch(&worker_shared, &mut batch, config.max_batch_size);
                        if batch.is_empty() && !worker_shared.closed.load(Ordering::Acquire) {
                            drop(worker_shared.wake_cv.wait(guard));
                        }
                    }
                    worker_shared.worker_parked.store(false, Ordering::Release);
                }
                panic_guard.clean_exit = true;
            })
            .expect("falha ao iniciar thread do worker RT single-writer");

        Self {
            executor,
            shared: Arc::clone(&shared),
            spsc_sender: Some(RtSpscSender { shared }),
            join_handle: Mutex::new(Some(handle)),
        }
    }

    #[inline]
    fn drain_into_batch(
        shared: &RtDispatchShared,
        batch: &mut Vec<DispatchEnvelope>,
        max_batch_size: usize,
    ) {
        // Prioriza a fila SPSC do loop de controle de 1 kHz antes da fila MPSC auxiliar.
        while batch.len() < max_batch_size {
            if let Some(env) = shared.spsc.try_pop() {
                batch.push(env);
            } else {
                break;
            }
        }
        while batch.len() < max_batch_size {
            if let Some(env) = shared.mpsc.try_pop() {
                batch.push(env);
            } else {
                break;
            }
        }
    }

    /// Extrai o produtor exclusivo SPSC (`!Clone`) para o loop de 1 kHz.
    pub fn take_spsc_sender(&mut self) -> Option<RtSpscSender> {
        self.spsc_sender.take()
    }

    /// Retorna um [`RtDispatchHandle`] clonável para produtores concorrentes (MPSC).
    pub fn handle(&self) -> RtDispatchHandle {
        RtDispatchHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Retorna referência ao [`AuthorizedActionExecutor`] subjacente.
    pub fn executor(&self) -> &Arc<AuthorizedActionExecutor<A, D, S, J>> {
        &self.executor
    }

    /// Submete diretamente via fila MPSC do worker RT.
    pub fn submit(&self, request: RtDispatchRequest) -> Result<RtDispatchTicket, RtSubmitError> {
        self.handle().submit(request)
    }

    /// Submete via fila MPSC e aguarda a decisão determinística.
    pub fn submit_and_wait(&self, request: RtDispatchRequest) -> ExecutionDecision {
        self.handle().submit_and_wait(request)
    }

    /// Encerra o worker de forma fail-closed: bloqueia novas submissões, drena
    /// deterministicamente as filas pendentes, aguarda o encerramento da thread
    /// e sincroniza o [`AuthorizedActionExecutor`].
    pub fn shutdown(&self) -> Result<(), String> {
        self.shared.close_and_wake();
        let join_res = if let Ok(mut guard) = self.join_handle.lock() {
            guard.take().map(|h| h.join())
        } else {
            None
        };
        if let Some(Err(_)) = join_res {
            self.shared
                .drain_fail_closed("worker RT entrou em pânico durante shutdown (fail-closed)");
            let _ = self.executor.shutdown();
            return Err("worker RT entrou em pânico durante encerramento".into());
        }
        self.executor.shutdown()
    }
}

impl<
        A: AuthorizationStore + 'static,
        D: ActuatorDispatcher + 'static,
        S: SafetyPlaneClient + 'static,
        J: DurableNonceJournal + 'static,
    > Drop for RtDispatchWorker<A, D, S, J>
{
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    #[test]
    fn contract_bounded_spsc_and_mpsc_rings_preserve_fifo_and_backpressure() {
        let spsc = BoundedSpscRing::<usize>::with_capacity(4);
        for i in 0..4 {
            assert!(spsc.try_push(i).is_ok());
        }
        assert_eq!(spsc.try_push(99), Err(99));
        for i in 0..4 {
            assert_eq!(spsc.try_pop(), Some(i));
        }
        assert_eq!(spsc.try_pop(), None);

        let mpsc = BoundedMpscRing::<usize>::with_capacity(4);
        for i in 0..4 {
            assert!(mpsc.try_push(i + 10).is_ok());
        }
        assert_eq!(mpsc.try_push(999), Err(999));
        for i in 0..4 {
            assert_eq!(mpsc.try_pop(), Some(i + 10));
        }
        assert_eq!(mpsc.try_pop(), None);
    }

    #[test]
    fn contract_rt_submit_error_maps_to_fail_closed_blocked_decision() {
        assert_eq!(
            RtSubmitError::WorkerClosed
                .into_blocked_decision()
                .blocked_code(),
            Some(BlockedCode::BlockedDependencyUnavailable)
        );
        assert_eq!(
            RtSubmitError::QueueFull
                .into_blocked_decision()
                .blocked_code(),
            Some(BlockedCode::BlockedDependencyUnavailable)
        );
    }

    #[test]
    fn contract_closed_handle_fails_closed_for_spsc_and_mpsc() {
        let shared = Arc::new(RtDispatchShared::new(
            RtDispatchConfig::default().normalized(),
        ));
        let handle = RtDispatchHandle {
            shared: Arc::clone(&shared),
        };
        let spsc = RtSpscSender {
            shared: Arc::clone(&shared),
        };
        handle.close();
        assert!(handle.is_closed());
        assert!(spsc.is_closed());

        let req = RtDispatchRequest::new(
            ActionProposal {
                actuator_id: "left_hip_pitch".into(),
                joint_index: 0,
                proposal_hash: Digest32([1u8; 32]),
                nonce: Digest32([2u8; 32]),
                context_id: Digest32([3u8; 32]),
                requested_torque_nm: 10.0,
                requested_velocity_radps: 1.0,
                requested_position_rad: 0.1,
                payload: Vec::new(),
            },
            AuthorizationToken {
                proposal_hash: Digest32([1u8; 32]),
                state_hash: Digest32([4u8; 32]),
                nonce: Digest32([2u8; 32]),
                context_id: Digest32([3u8; 32]),
                expires_at_ns: i64::MAX,
                signature: [0u8; 64],
            },
            Digest32([4u8; 32]),
            1_000,
        );

        assert_eq!(
            handle.try_submit(req.clone()).err(),
            Some(RtSubmitError::WorkerClosed)
        );
        assert_eq!(
            spsc.try_submit(req.clone()).err(),
            Some(RtSubmitError::WorkerClosed)
        );
        assert_eq!(
            handle.submit_and_wait(req.clone()).blocked_code(),
            Some(BlockedCode::BlockedDependencyUnavailable)
        );
        assert_eq!(
            spsc.submit_and_wait(req).blocked_code(),
            Some(BlockedCode::BlockedDependencyUnavailable)
        );
    }
}
