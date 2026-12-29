//! Camada adaptadora **Warden v4.2 (`warden_v42`)** sobre o [`WardenSubsystem`] v4.0.
//!
//! Preserva integralmente o contrato v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`)
//! em paralelo para consumidores externos legados, adicionando:
//! - [`KillHookOutcomeV42`] com estados explícitos `WorkerUnknown` e `ZombieBoundExceeded`;
//! - [`ZombieBoundMonitor`] para limitar o tempo máximo de permanência em `Stopping`;
//! - [`NonOperatorResetGuard`] para bloquear `ResetLatch` originado fora de operadores autorizados;
//! - Tradução determinística v4.2 -> v4.0 para métricas legadas e espelhamento em `W4`.
//!
//! Fronteira epistêmica: mantém `FREEZE = NOT_AUTHORIZED` (`WARDEN_FREEZE_STATUS`) e preserva
//! a monotonicidade irrevogável de grants revogados (`R-I28`).

use crate::warden::{
    CallToken, KillHookOutcomeV42 as KernelKillHookOutcomeV42, OutcomeOrigin,
    OutcomeReportProducer, SignedWardenOrder, ValidatedWardenOrder, WardenCheckAddress,
    WardenError, WardenOrderKind, WardenStateSnapshot, WardenSubsystem, WARDEN_FREEZE_STATUS,
    WARDEN_GLOBAL_ADDRESS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// Limite padrão (em segundos) para detecção de worker zumbi em `Stopping`.
pub const DEFAULT_ZOMBIE_BOUND_SECS: u64 = 30;

/// Erros tipados *fail-closed* da camada adaptadora `warden_v42`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WardenV42Error {
    #[error(
        "FAIL_CLOSED: worker desconhecido bloqueado pelo adaptador warden_v42 (worker_id='{worker_id}', target='{target_address}')"
    )]
    WorkerUnknownBlocked {
        worker_id: String,
        target_address: String,
    },

    #[error(
        "FAIL_CLOSED: limite de duração zumbi excedido para ordem '{order_id}' (worker_id='{worker_id}', elapsed_secs={elapsed_secs}, bound_secs={bound_secs})"
    )]
    ZombieBoundExceeded {
        order_id: String,
        worker_id: String,
        elapsed_secs: u64,
        bound_secs: u64,
    },

    #[error(
        "FAIL_CLOSED: reset de latch bloqueado para não-operador (issuer='{issuer}', role={role:?})"
    )]
    NonOperatorResetBlocked {
        issuer: String,
        role: ResetCallerRole,
    },

    #[error("FAIL_CLOSED: transição v4.2 inválida ({from:?} -> {to:?})")]
    InvalidV42Transition {
        from: Option<KillHookOutcomeV42>,
        to: KillHookOutcomeV42,
    },

    #[error("FAIL_CLOSED: relatório v4.2 corrompido ou incompleto ({reason})")]
    CorruptedV42Report { reason: String },

    #[error("FAIL_CLOSED: lock interno de warden_v42 envenenado")]
    LockPoisoned,

    #[error("FAIL_CLOSED: erro propagado do WardenSubsystem v4.0: {0}")]
    WardenV40(#[from] WardenError),

    #[error("FAIL_CLOSED: componente warden_v42 ainda não implementado ({component})")]
    NotImplemented { component: &'static str },
}

// ============================================================================
// Estados de Outcome v4.2 (`KillHookOutcomeV42`)
// ============================================================================

/// Estados legados v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) preservados
/// para tradução determinística de métricas e consumidores externos legados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillHookOutcomeState {
    Acknowledged,
    Stopping,
    Stopped,
    Unconfirmed,
}

/// Estados canônicos do ciclo de vida do kill-hook em Warden v4.2.
///
/// Estende o vocabulário v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`)
/// com `WORKER_UNKNOWN` e `ZOMBIE_BOUND_EXCEEDED`, sempre traduzidos de forma
/// determinística e *fail-closed* para `UNCONFIRMED` em consumidores v4.0 legados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillHookOutcomeV42 {
    Acknowledged,
    Stopping,
    Stopped,
    WorkerUnknown,
    ZombieBoundExceeded,
    Unconfirmed,
}

impl KillHookOutcomeV42 {
    /// Indica se o estado representa bloqueio operacional *fail-closed* (não confirmado).
    pub const fn is_blocking(self) -> bool {
        matches!(
            self,
            Self::WorkerUnknown | Self::ZombieBoundExceeded | Self::Unconfirmed
        )
    }

    /// Indica se o estado é terminal na máquina de estados v4.2.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Stopped | Self::WorkerUnknown | Self::ZombieBoundExceeded | Self::Unconfirmed
        )
    }

    /// Rótulo canônico v4.2 para telemetria estruturada.
    pub const fn v42_metric_label(self) -> &'static str {
        match self {
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::Stopping => "STOPPING",
            Self::Stopped => "STOPPED",
            Self::WorkerUnknown => "WORKER_UNKNOWN",
            Self::ZombieBoundExceeded => "ZOMBIE_BOUND_EXCEEDED",
            Self::Unconfirmed => "UNCONFIRMED",
        }
    }

    /// Tradução determinística v4.2 -> v4.0 para métricas e consumidores legados.
    ///
    /// Invariante *fail-closed*: `WorkerUnknown` e `ZombieBoundExceeded` NUNCA podem
    /// ser rebaixados para `Stopped`; ambos traduzem estritamente para `Unconfirmed`.
    pub fn to_legacy_v40(self) -> Result<KillHookOutcomeState, WardenV42Error> {
        Ok(match self {
            Self::Acknowledged => KillHookOutcomeState::Acknowledged,
            Self::Stopping => KillHookOutcomeState::Stopping,
            Self::Stopped => KillHookOutcomeState::Stopped,
            Self::WorkerUnknown | Self::ZombieBoundExceeded | Self::Unconfirmed => {
                KillHookOutcomeState::Unconfirmed
            }
        })
    }

    /// Rótulo legado v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) para métricas.
    pub fn legacy_metric_label(self) -> Result<&'static str, WardenV42Error> {
        let legacy = self.to_legacy_v40()?;
        Ok(legacy_v40_metric_label(legacy))
    }
}

/// Converte um estado v4.0 no rótulo canônico de métrica legada.
pub const fn legacy_v40_metric_label(state: KillHookOutcomeState) -> &'static str {
    match state {
        KillHookOutcomeState::Acknowledged => "ACKNOWLEDGED",
        KillHookOutcomeState::Stopping => "STOPPING",
        KillHookOutcomeState::Stopped => "STOPPED",
        KillHookOutcomeState::Unconfirmed => "UNCONFIRMED",
    }
}

/// Predicado puro de transição válida de estado do kill-hook em v4.2.
pub const fn is_valid_v42_transition(
    from: Option<KillHookOutcomeV42>,
    to: KillHookOutcomeV42,
) -> bool {
    matches!(
        (from, to),
        (
            None,
            KillHookOutcomeV42::Acknowledged | KillHookOutcomeV42::WorkerUnknown
        ) | (
            Some(KillHookOutcomeV42::Acknowledged),
            KillHookOutcomeV42::Stopping
                | KillHookOutcomeV42::WorkerUnknown
                | KillHookOutcomeV42::Unconfirmed
        ) | (
            Some(KillHookOutcomeV42::Stopping),
            KillHookOutcomeV42::Stopped
                | KillHookOutcomeV42::WorkerUnknown
                | KillHookOutcomeV42::ZombieBoundExceeded
                | KillHookOutcomeV42::Unconfirmed
        )
    )
}

/// Evento individual de transição no relatório de outcome v4.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeTransitionV42 {
    pub state: KillHookOutcomeV42,
    pub legacy_v40_state: KillHookOutcomeState,
    pub recorded_at: u64,
    pub detail: String,
}

/// Relatório consolidado de outcome v4.2 preservando o estado v4.0 traduzido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillHookOutcomeReportV42 {
    pub order_id: String,
    pub target_address: String,
    pub worker_id: String,
    pub current_state: KillHookOutcomeV42,
    pub legacy_v40_state: KillHookOutcomeState,
    pub transitions: Vec<OutcomeTransitionV42>,
    pub freeze_status: String,
}

// ============================================================================
// Monitor de Limite Zumbi (`ZombieBoundMonitor`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZombieTrackEntry {
    target_address: String,
    worker_id: String,
    stopping_since: u64,
}

/// Violação detectada pelo [`ZombieBoundMonitor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZombieBoundBreach {
    pub order_id: String,
    pub target_address: String,
    pub worker_id: String,
    pub elapsed_secs: u64,
    pub bound_secs: u64,
}

/// Resultado da avaliação de limite zumbi para uma ordem em andamento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZombieBoundStatus {
    NotTracked,
    WithinBound {
        elapsed_secs: u64,
        remaining_secs: u64,
    },
    Exceeded(ZombieBoundBreach),
}

/// Monitor *fail-closed* que impõe teto de duração para alvos em `Stopping`,
/// impedindo workers zumbis sem confirmação terminal indefinida.
#[derive(Debug)]
pub struct ZombieBoundMonitor {
    max_zombie_secs: u64,
    tracked: Mutex<BTreeMap<String, ZombieTrackEntry>>,
}

impl ZombieBoundMonitor {
    /// Cria monitor com limite máximo em segundos.
    pub fn new(max_zombie_secs: u64) -> Self {
        Self {
            max_zombie_secs,
            tracked: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn max_zombie_secs(&self) -> u64 {
        self.max_zombie_secs
    }

    /// Inicia o rastreamento de uma ordem que entrou em `Stopping`.
    pub fn track_stopping(
        &self,
        order_id: &str,
        target_address: &str,
        worker_id: &str,
        started_at: u64,
    ) -> Result<(), WardenV42Error> {
        if order_id.trim().is_empty()
            || target_address.trim().is_empty()
            || worker_id.trim().is_empty()
        {
            return Err(WardenV42Error::CorruptedV42Report {
                reason:
                    "order_id, target_address e worker_id são obrigatórios no ZombieBoundMonitor"
                        .into(),
            });
        }
        let mut guard = self
            .tracked
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        guard.insert(
            order_id.to_string(),
            ZombieTrackEntry {
                target_address: target_address.to_string(),
                worker_id: worker_id.to_string(),
                stopping_since: started_at,
            },
        );
        Ok(())
    }

    /// Encerra o rastreamento quando a ordem atinge estado terminal confirmado.
    pub fn mark_resolved(&self, order_id: &str) -> Result<(), WardenV42Error> {
        let mut guard = self
            .tracked
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        guard.remove(order_id);
        Ok(())
    }

    /// Avalia se uma ordem rastreada excedeu o limite zumbi em `now_secs`.
    pub fn evaluate(
        &self,
        order_id: &str,
        now_secs: u64,
    ) -> Result<ZombieBoundStatus, WardenV42Error> {
        let guard = self
            .tracked
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        let Some(entry) = guard.get(order_id) else {
            return Ok(ZombieBoundStatus::NotTracked);
        };
        if now_secs < entry.stopping_since {
            return Err(WardenV42Error::CorruptedV42Report {
                reason: format!(
                    "retrocesso de relógio no ZombieBoundMonitor ({now_secs} < {})",
                    entry.stopping_since
                ),
            });
        }
        let elapsed = now_secs - entry.stopping_since;
        if self.max_zombie_secs == 0 || elapsed > self.max_zombie_secs {
            return Ok(ZombieBoundStatus::Exceeded(ZombieBoundBreach {
                order_id: order_id.to_string(),
                target_address: entry.target_address.clone(),
                worker_id: entry.worker_id.clone(),
                elapsed_secs: elapsed,
                bound_secs: self.max_zombie_secs,
            }));
        }
        Ok(ZombieBoundStatus::WithinBound {
            elapsed_secs: elapsed,
            remaining_secs: self.max_zombie_secs - elapsed,
        })
    }

    /// Varre todas as ordens em `Stopping` que excederam `max_zombie_secs` em `now_secs`.
    pub fn sweep_exceeded(&self, now_secs: u64) -> Result<Vec<ZombieBoundBreach>, WardenV42Error> {
        let guard = self
            .tracked
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        let mut breaches = Vec::new();
        for (order_id, entry) in guard.iter() {
            if now_secs < entry.stopping_since {
                return Err(WardenV42Error::CorruptedV42Report {
                    reason: format!(
                        "retrocesso de relógio ao varrer ZombieBoundMonitor ({now_secs} < {})",
                        entry.stopping_since
                    ),
                });
            }
            let elapsed = now_secs - entry.stopping_since;
            if self.max_zombie_secs == 0 || elapsed > self.max_zombie_secs {
                breaches.push(ZombieBoundBreach {
                    order_id: order_id.clone(),
                    target_address: entry.target_address.clone(),
                    worker_id: entry.worker_id.clone(),
                    elapsed_secs: elapsed,
                    bound_secs: self.max_zombie_secs,
                });
            }
        }
        Ok(breaches)
    }

    /// Quantidade de ordens atualmente sob monitoramento de duração zumbi.
    pub fn active_count(&self) -> Result<usize, WardenV42Error> {
        let guard = self
            .tracked
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        Ok(guard.len())
    }
}

// ============================================================================
// Guarda de Reset por Não-Operador (`NonOperatorResetGuard`)
// ============================================================================

/// Papel autenticado do chamador que submete uma ordem Warden ao adaptador v4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResetCallerRole {
    /// Operador humano/OS explicitamente autenticado (ex.: via `SO_PEERCRED` / chave de operador).
    Operator,
    /// Worker de execução (não autorizado a executar `ResetLatch`).
    Worker,
    /// Agente autônomo / runtime (não autorizado a executar `ResetLatch`).
    Agent,
    /// Papel ausente ou desconhecido (falha fechado para `ResetLatch`).
    Unknown,
}

/// Guarda *fail-closed* que bloqueia ordens `ResetLatch` originadas por não-operadores
/// ou emissores fora do conjunto explícito de operadores autorizados.
#[derive(Debug, Clone, Default)]
pub struct NonOperatorResetGuard {
    authorized_operators: BTreeSet<String>,
}

impl NonOperatorResetGuard {
    /// Constrói o guarda a partir da lista de identificadores de operadores autorizados.
    /// Entradas vazias ou somente espaços são ignoradas (*fail-closed*).
    pub fn new<I, S>(operators: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let authorized_operators = operators
            .into_iter()
            .map(Into::into)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            authorized_operators,
        }
    }

    pub fn is_authorized_operator(&self, issuer: &str) -> bool {
        let trimmed = issuer.trim();
        !trimmed.is_empty() && self.authorized_operators.contains(trimmed)
    }

    /// Valida se a ordem pode prosseguir considerando o papel do chamador.
    ///
    /// Ordens de contenção (`LatchAndRevoke`, `RevokeGrant`) permanecem permitidas para
    /// emissores confiáveis em W1; ordens `ResetLatch` exigem simultaneamente
    /// `caller_role == ResetCallerRole::Operator` e `issuer` registrado no guarda.
    pub fn authorize_order(
        &self,
        order: &SignedWardenOrder,
        caller_role: ResetCallerRole,
    ) -> Result<(), WardenV42Error> {
        if order.payload.kind != WardenOrderKind::ResetLatch {
            return Ok(());
        }
        if caller_role != ResetCallerRole::Operator
            || !self.is_authorized_operator(&order.payload.issuer)
        {
            return Err(WardenV42Error::NonOperatorResetBlocked {
                issuer: order.payload.issuer.clone(),
                role: caller_role,
            });
        }
        Ok(())
    }
}

// ============================================================================
// Métricas Legadas v4.0 e Adaptador `WardenV42Adapter`
// ============================================================================

/// Fotografia determinística de contadores de métricas legadas v4.0
/// (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) produzidos pela tradução v4.2 -> v4.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WardenLegacyMetricsSnapshot {
    pub acknowledged: u64,
    pub stopping: u64,
    pub stopped: u64,
    pub unconfirmed: u64,
    pub freeze_status: String,
}

impl Default for WardenLegacyMetricsSnapshot {
    fn default() -> Self {
        Self {
            acknowledged: 0,
            stopping: 0,
            stopped: 0,
            unconfirmed: 0,
            freeze_status: WARDEN_FREEZE_STATUS.to_string(),
        }
    }
}

/// Adaptador v4.2 preservando [`WardenSubsystem`] v4.0 em paralelo.
pub struct WardenV42Adapter {
    inner: Arc<WardenSubsystem>,
    zombie_monitor: Arc<ZombieBoundMonitor>,
    reset_guard: NonOperatorResetGuard,
    known_workers: Mutex<BTreeSet<String>>,
    v42_reports: Mutex<BTreeMap<String, KillHookOutcomeReportV42>>,
    blocked_addresses: Mutex<BTreeMap<String, KillHookOutcomeV42>>,
    legacy_metrics: Mutex<WardenLegacyMetricsSnapshot>,
}

impl WardenV42Adapter {
    pub fn new(
        inner: Arc<WardenSubsystem>,
        zombie_monitor: Arc<ZombieBoundMonitor>,
        reset_guard: NonOperatorResetGuard,
    ) -> Self {
        Self {
            inner,
            zombie_monitor,
            reset_guard,
            known_workers: Mutex::new(BTreeSet::new()),
            v42_reports: Mutex::new(BTreeMap::new()),
            blocked_addresses: Mutex::new(BTreeMap::new()),
            legacy_metrics: Mutex::new(WardenLegacyMetricsSnapshot::default()),
        }
    }

    /// Acesso direto ao [`WardenSubsystem`] v4.0 preservado em paralelo.
    pub fn inner(&self) -> &Arc<WardenSubsystem> {
        &self.inner
    }

    pub fn zombie_monitor(&self) -> &Arc<ZombieBoundMonitor> {
        &self.zombie_monitor
    }

    pub fn reset_guard(&self) -> &NonOperatorResetGuard {
        &self.reset_guard
    }

    pub fn register_worker(&self, worker_id: &str) -> Result<(), WardenV42Error> {
        let trimmed = worker_id.trim();
        if trimmed.is_empty() {
            return Err(WardenV42Error::WorkerUnknownBlocked {
                worker_id: worker_id.to_string(),
                target_address: String::new(),
            });
        }
        let mut guard = self
            .known_workers
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        guard.insert(trimmed.to_string());
        Ok(())
    }

    pub fn unregister_worker(&self, worker_id: &str) -> Result<(), WardenV42Error> {
        let mut guard = self
            .known_workers
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        guard.remove(worker_id.trim());
        Ok(())
    }

    pub fn is_worker_known(&self, worker_id: &str) -> Result<bool, WardenV42Error> {
        let trimmed = worker_id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let guard = self
            .known_workers
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        Ok(guard.contains(trimmed))
    }

    /// Processa uma ordem Warden aplicando [`NonOperatorResetGuard`] antes de W1/W2.
    pub fn process_order_with_role(
        &self,
        order: &SignedWardenOrder,
        caller_role: ResetCallerRole,
        now_secs: u64,
    ) -> Result<(ValidatedWardenOrder, WardenStateSnapshot), WardenV42Error> {
        self.reset_guard.authorize_order(order, caller_role)?;
        let (validated, snapshot) = self.inner.process_order(order, now_secs)?;
        if validated.payload().kind == WardenOrderKind::ResetLatch {
            let mut blocked = self
                .blocked_addresses
                .lock()
                .map_err(|_| WardenV42Error::LockPoisoned)?;
            if validated.payload().target_address == WARDEN_GLOBAL_ADDRESS {
                blocked.clear();
            } else {
                blocked.remove(&validated.payload().target_address);
            }
        }
        Ok((validated, snapshot))
    }

    fn increment_legacy_metric(&self, state: KillHookOutcomeState) -> Result<(), WardenV42Error> {
        let mut metrics = self
            .legacy_metrics
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        match state {
            KillHookOutcomeState::Acknowledged => {
                metrics.acknowledged = metrics.acknowledged.saturating_add(1);
            }
            KillHookOutcomeState::Stopping => {
                metrics.stopping = metrics.stopping.saturating_add(1);
            }
            KillHookOutcomeState::Stopped => {
                metrics.stopped = metrics.stopped.saturating_add(1);
            }
            KillHookOutcomeState::Unconfirmed => {
                metrics.unconfirmed = metrics.unconfirmed.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Registra uma transição de outcome v4.2, aplica tradução determinística v4.2 -> v4.0
    /// e atualiza o produtor v4.0 e as métricas legadas.
    pub fn record_outcome_v42(
        &self,
        order_id: &str,
        target_address: &str,
        worker_id: &str,
        next_state: KillHookOutcomeV42,
        recorded_at: u64,
        detail: &str,
    ) -> Result<KillHookOutcomeReportV42, WardenV42Error> {
        if order_id.trim().is_empty()
            || target_address.trim().is_empty()
            || worker_id.trim().is_empty()
            || detail.trim().is_empty()
        {
            return Err(WardenV42Error::CorruptedV42Report {
                reason: "order_id, target_address, worker_id e detail são obrigatórios".into(),
            });
        }

        // Fail-closed: worker desconhecido NUNCA pode ser promovido a `Stopped`.
        if next_state == KillHookOutcomeV42::Stopped && !self.is_worker_known(worker_id)? {
            return Err(WardenV42Error::WorkerUnknownBlocked {
                worker_id: worker_id.to_string(),
                target_address: target_address.to_string(),
            });
        }

        let legacy_state = next_state.to_legacy_v40()?;

        let mut reports = self
            .v42_reports
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        let current = reports.get(order_id).map(|r| r.current_state);

        if !is_valid_v42_transition(current, next_state) {
            return Err(WardenV42Error::InvalidV42Transition {
                from: current,
                to: next_state,
            });
        }

        if let Some(existing) = reports.get(order_id) {
            if existing.target_address != target_address {
                return Err(WardenV42Error::CorruptedV42Report {
                    reason: format!(
                        "target_address divergente para ordem '{order_id}': esperado '{}', recebido '{target_address}'",
                        existing.target_address
                    ),
                });
            }
            if existing.worker_id != worker_id {
                return Err(WardenV42Error::CorruptedV42Report {
                    reason: format!(
                        "worker_id divergente para ordem '{order_id}': esperado '{}', recebido '{worker_id}'",
                        existing.worker_id
                    ),
                });
            }
            if let Some(last) = existing.transitions.last() {
                if recorded_at < last.recorded_at {
                    return Err(WardenV42Error::CorruptedV42Report {
                        reason: format!(
                            "timestamp não monotônico no relatório v4.2 ({recorded_at} < {})",
                            last.recorded_at
                        ),
                    });
                }
            }
        }

        // Atualiza rastreamento de duração zumbi antes de espelhar no produtor v4.0.
        match next_state {
            KillHookOutcomeV42::Stopping => {
                self.zombie_monitor.track_stopping(
                    order_id,
                    target_address,
                    worker_id,
                    recorded_at,
                )?;
            }
            KillHookOutcomeV42::Stopped
            | KillHookOutcomeV42::WorkerUnknown
            | KillHookOutcomeV42::ZombieBoundExceeded
            | KillHookOutcomeV42::Unconfirmed => {
                self.zombie_monitor.mark_resolved(order_id)?;
            }
            KillHookOutcomeV42::Acknowledged => {}
        }

        // Espelhamento determinístico no produtor W4 do núcleo (`WardenSubsystem::outcome_producer`),
        // respeitando R-I38 (7 outcomes) e R-I39 (`Unknown` exclusivo do `Warden`).
        if current.is_none() && legacy_state == KillHookOutcomeState::Unconfirmed {
            self.increment_legacy_metric(KillHookOutcomeState::Acknowledged)?;
        }
        let (mirrored_state, mirrored_origin) = match next_state {
            KillHookOutcomeV42::Acknowledged => {
                (KernelKillHookOutcomeV42::Partial, OutcomeOrigin::Worker)
            }
            KillHookOutcomeV42::Stopping => (
                KernelKillHookOutcomeV42::Indeterminate,
                OutcomeOrigin::Worker,
            ),
            KillHookOutcomeV42::Stopped => {
                (KernelKillHookOutcomeV42::Undone, OutcomeOrigin::Worker)
            }
            KillHookOutcomeV42::Unconfirmed
                if current == Some(KillHookOutcomeV42::Acknowledged) =>
            {
                (
                    KernelKillHookOutcomeV42::Indeterminate,
                    OutcomeOrigin::Worker,
                )
            }
            KillHookOutcomeV42::WorkerUnknown
            | KillHookOutcomeV42::ZombieBoundExceeded
            | KillHookOutcomeV42::Unconfirmed => {
                (KernelKillHookOutcomeV42::Unknown, OutcomeOrigin::Warden)
            }
        };
        self.inner.outcome_producer.record_transition(
            order_id,
            target_address,
            mirrored_state,
            mirrored_origin,
            recorded_at,
            detail,
        )?;
        self.increment_legacy_metric(legacy_state)?;

        if next_state.is_blocking() {
            let mut blocked = self
                .blocked_addresses
                .lock()
                .map_err(|_| WardenV42Error::LockPoisoned)?;
            blocked.insert(target_address.to_string(), next_state);
        }

        let transition = OutcomeTransitionV42 {
            state: next_state,
            legacy_v40_state: legacy_state,
            recorded_at,
            detail: detail.to_string(),
        };

        let report = match reports.get_mut(order_id) {
            Some(existing) => {
                existing.current_state = next_state;
                existing.legacy_v40_state = legacy_state;
                existing.transitions.push(transition);
                existing.clone()
            }
            None => {
                let created = KillHookOutcomeReportV42 {
                    order_id: order_id.to_string(),
                    target_address: target_address.to_string(),
                    worker_id: worker_id.to_string(),
                    current_state: next_state,
                    legacy_v40_state: legacy_state,
                    transitions: vec![transition],
                    freeze_status: WARDEN_FREEZE_STATUS.to_string(),
                };
                reports.insert(order_id.to_string(), created.clone());
                created
            }
        };

        Ok(report)
    }

    /// Varre [`ZombieBoundMonitor`] e promove ordens excedidas para `ZombieBoundExceeded`
    /// com tradução determinística para `Unconfirmed` no contrato v4.0.
    pub fn enforce_zombie_bounds(
        &self,
        now_secs: u64,
    ) -> Result<Vec<KillHookOutcomeReportV42>, WardenV42Error> {
        let breaches = self.zombie_monitor.sweep_exceeded(now_secs)?;
        let mut promoted = Vec::with_capacity(breaches.len());
        for breach in breaches {
            let detail = format!(
                "limite de duração zumbi excedido para worker '{}' ({}s > {}s)",
                breach.worker_id, breach.elapsed_secs, breach.bound_secs
            );
            let report = self.record_outcome_v42(
                &breach.order_id,
                &breach.target_address,
                &breach.worker_id,
                KillHookOutcomeV42::ZombieBoundExceeded,
                now_secs,
                &detail,
            )?;
            promoted.push(report);
        }
        Ok(promoted)
    }

    /// Consulta pré-tool `check_address` reforçada com bloqueio *fail-closed* para
    /// `WorkerUnknown` e endereços com bloqueio v4.2 ativo.
    pub fn check_address_for_worker(
        &self,
        worker_id: &str,
        address: &str,
        grant_id: &str,
        operation_id: &str,
        now_secs: u64,
    ) -> Result<CallToken, WardenV42Error> {
        if !self.is_worker_known(worker_id)? {
            return Err(WardenV42Error::WorkerUnknownBlocked {
                worker_id: worker_id.to_string(),
                target_address: address.to_string(),
            });
        }

        let active_block = {
            let blocked = self
                .blocked_addresses
                .lock()
                .map_err(|_| WardenV42Error::LockPoisoned)?;
            blocked
                .get(WARDEN_GLOBAL_ADDRESS)
                .copied()
                .or_else(|| blocked.get(address).copied())
        };

        if let Some(state) = active_block {
            match state {
                KillHookOutcomeV42::WorkerUnknown => {
                    return Err(WardenV42Error::WorkerUnknownBlocked {
                        worker_id: worker_id.to_string(),
                        target_address: address.to_string(),
                    });
                }
                KillHookOutcomeV42::ZombieBoundExceeded => {
                    return Err(WardenV42Error::ZombieBoundExceeded {
                        order_id: String::new(),
                        worker_id: worker_id.to_string(),
                        elapsed_secs: self.zombie_monitor.max_zombie_secs(),
                        bound_secs: self.zombie_monitor.max_zombie_secs(),
                    });
                }
                KillHookOutcomeV42::Unconfirmed => {
                    return Err(WardenV42Error::WardenV40(WardenError::AddressLatched {
                        address: address.to_string(),
                        reason: "endereço bloqueado por outcome UNCONFIRMED em warden_v42".into(),
                    }));
                }
                KillHookOutcomeV42::Acknowledged
                | KillHookOutcomeV42::Stopping
                | KillHookOutcomeV42::Stopped => {}
            }
        }

        let token =
            self.inner
                .check_address
                .check_address(address, grant_id, operation_id, now_secs)?;
        Ok(token)
    }

    /// Retorna o relatório v4.2 registrado para `order_id`, se existir.
    pub fn get_report_v42(
        &self,
        order_id: &str,
    ) -> Result<Option<KillHookOutcomeReportV42>, WardenV42Error> {
        let guard = self
            .v42_reports
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        Ok(guard.get(order_id).cloned())
    }

    /// Fotografia determinística dos contadores de métricas legadas v4.0 traduzidas de v4.2.
    pub fn legacy_metrics_snapshot(&self) -> Result<WardenLegacyMetricsSnapshot, WardenV42Error> {
        let guard = self
            .legacy_metrics
            .lock()
            .map_err(|_| WardenV42Error::LockPoisoned)?;
        Ok(guard.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_adapter(max_zombie_secs: u64) -> WardenV42Adapter {
        let op_sk = SigningKey::from_bytes(&[0x91u8; 32]);
        let token_sk = SigningKey::from_bytes(&[0x92u8; 32]);
        let mut issuers = BTreeMap::new();
        issuers.insert("op-1".to_string(), op_sk.verifying_key());
        let inner = Arc::new(WardenSubsystem::new(issuers, token_sk));
        let monitor = Arc::new(ZombieBoundMonitor::new(max_zombie_secs));
        let guard = NonOperatorResetGuard::new(["op-1"]);
        WardenV42Adapter::new(inner, monitor, guard)
    }

    #[test]
    fn unknown_worker_cannot_be_marked_stopped_even_after_stopping() {
        let adapter = test_adapter(15);
        adapter
            .record_outcome_v42(
                "ord-1",
                "tool:demo",
                "worker-unregistered",
                KillHookOutcomeV42::Acknowledged,
                100,
                "ack",
            )
            .unwrap();
        adapter
            .record_outcome_v42(
                "ord-1",
                "tool:demo",
                "worker-unregistered",
                KillHookOutcomeV42::Stopping,
                101,
                "stopping",
            )
            .unwrap();
        let err = adapter
            .record_outcome_v42(
                "ord-1",
                "tool:demo",
                "worker-unregistered",
                KillHookOutcomeV42::Stopped,
                102,
                "stopped",
            )
            .expect_err("worker desconhecido não pode ser marcado como Stopped");
        assert!(matches!(err, WardenV42Error::WorkerUnknownBlocked { .. }));
    }

    #[test]
    fn zombie_bound_monitor_rejects_clock_rollback_fail_closed() {
        let monitor = ZombieBoundMonitor::new(10);
        monitor
            .track_stopping("ord-z", "tool:demo", "worker-1", 500)
            .unwrap();
        let err = monitor
            .evaluate("ord-z", 499)
            .expect_err("retrocesso de relógio deve falhar fechado");
        assert!(matches!(err, WardenV42Error::CorruptedV42Report { .. }));
    }
}
