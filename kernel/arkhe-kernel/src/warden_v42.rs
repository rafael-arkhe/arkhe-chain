//! Tradutor fino e sem estado de telemetria legada v4.0 sobre o subsistema canônico
//! [`crate::warden`] (W1–W4, `R-I37..R-I40`).
//!
//! Toda a governança normativa (`R-I37` limite de vida zumbi em milissegundos,
//! `R-I38` 7 outcomes canônicos de kill-hook, `R-I39` exclusividade de `Unknown` pelo
//! `Warden` e `R-I40` autoridade não-operador para `ResetLatch`) é delegada integralmente
//! ao módulo [`crate::warden`].
//!
//! Este módulo mantém apenas a interface de tradução determinística dos 7 estados
//! canônicos (`KillHookOutcome`) para o vocabulário legado v4.0
//! (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`), preservando a fronteira
//! epistêmica `FREEZE = NOT_AUTHORIZED` (`WARDEN_FREEZE_STATUS`).

pub use crate::warden::{
    AuthorityRole, KillHookOutcome, KillHookOutcomeReport, OutcomeOrigin, ResetLatchOrder,
    WardenError, WardenSubsystem, ZombieBoundConfig, ZombieBoundMonitor, WARDEN_FREEZE_STATUS,
};
use serde::{Deserialize, Serialize};

/// Estados legados v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) preservados
/// apenas para tradução determinística de métricas e consumidores de telemetria legados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KillHookOutcomeState {
    Acknowledged,
    Stopping,
    Stopped,
    Unconfirmed,
}

/// Fotografia determinística de contadores de métricas legadas v4.0
/// (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) produzidos pela tradução
/// dos 7 outcomes canônicos de [`crate::warden`].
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

impl WardenLegacyMetricsSnapshot {
    /// Incrementa o contador legado correspondente ao outcome canônico v4.2 (7 estados).
    pub fn record_outcome(&mut self, outcome: KillHookOutcome) {
        match to_legacy_v40_state(outcome) {
            KillHookOutcomeState::Acknowledged => {
                self.acknowledged = self.acknowledged.saturating_add(1);
            }
            KillHookOutcomeState::Stopping => {
                self.stopping = self.stopping.saturating_add(1);
            }
            KillHookOutcomeState::Stopped => {
                self.stopped = self.stopped.saturating_add(1);
            }
            KillHookOutcomeState::Unconfirmed => {
                self.unconfirmed = self.unconfirmed.saturating_add(1);
            }
        }
    }
}

/// Converte um estado legado v4.0 no rótulo canônico de métrica.
pub const fn legacy_v40_metric_label(state: KillHookOutcomeState) -> &'static str {
    match state {
        KillHookOutcomeState::Acknowledged => "ACKNOWLEDGED",
        KillHookOutcomeState::Stopping => "STOPPING",
        KillHookOutcomeState::Stopped => "STOPPED",
        KillHookOutcomeState::Unconfirmed => "UNCONFIRMED",
    }
}

/// Tradução determinística *fail-closed* dos 7 outcomes canônicos (`R-I38`) para o
/// vocabulário legado v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`).
pub const fn to_legacy_v40_state(_outcome: KillHookOutcome) -> KillHookOutcomeState {
    // Interface fail-closed (Commit 1); implementação completa no Commit 2.
    KillHookOutcomeState::Unconfirmed
}

/// Rótulo legado v4.0 (`ACKNOWLEDGED | STOPPING | STOPPED | UNCONFIRMED`) para telemetria.
pub const fn legacy_metric_label(outcome: KillHookOutcome) -> &'static str {
    legacy_v40_metric_label(to_legacy_v40_state(outcome))
}

/// Adaptador sem estado para tradução de relatórios canônicos de [`crate::warden`]
/// em métricas legadas v4.0.
#[derive(Debug, Default, Clone, Copy)]
pub struct WardenLegacyTelemetryTranslator;

impl WardenLegacyTelemetryTranslator {
    /// Traduz um outcome canônico de 7 estados para o estado legado v4.0.
    pub const fn translate(outcome: KillHookOutcome) -> KillHookOutcomeState {
        to_legacy_v40_state(outcome)
    }

    /// Retorna o rótulo legado v4.0 correspondente ao outcome canônico.
    pub const fn metric_label(outcome: KillHookOutcome) -> &'static str {
        legacy_metric_label(outcome)
    }

    /// Consolida uma coleção de relatórios canônicos W4 em uma fotografia legada v4.0.
    pub fn snapshot_from_reports(
        _reports: &[KillHookOutcomeReport],
    ) -> WardenLegacyMetricsSnapshot {
        // Interface fail-closed (Commit 1); implementação completa no Commit 2.
        WardenLegacyMetricsSnapshot::default()
    }
}
