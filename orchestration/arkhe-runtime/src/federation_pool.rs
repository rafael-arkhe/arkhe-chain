//! Rastreamento de saúde EWMA por hub, circuit-breaker e atualizador em segundo plano
//! de certificados mTLS para clientes persistentes da federação (`arkhe-runtime`).

use arkhe_federation_proto::{HubClientRegistry, MtlsMaterials};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

/// Limite padrão de hubs distintos rastreados simultaneamente no [`EwmaHubHealthTracker`].
pub const DEFAULT_MAX_TRACKED_HUBS: usize = 1_024;

/// Configuração de pontuação EWMA e circuit-breaker por hub regional.
#[derive(Debug, Clone, Copy)]
pub struct HubHealthConfig {
    /// Fator de suavização exponencial (`0 < alpha <= 1`) aplicado às amostras de latência.
    pub ewma_alpha: f64,
    /// Latência inicial atribuída a hubs ainda sem medições (em milissegundos).
    pub initial_latency_ms: f64,
    /// Número de falhas consecutivas necessário para abrir o circuit-breaker do hub.
    pub failure_threshold: u32,
    /// Duração de abertura do circuit-breaker antes de permitir nova tentativa (half-open).
    pub circuit_open_duration: Duration,
    /// Número máximo de hubs distintos rastreados simultaneamente (mínimo `1`).
    pub max_tracked_hubs: usize,
}

impl Default for HubHealthConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            initial_latency_ms: 50.0,
            failure_threshold: 3,
            circuit_open_duration: Duration::from_secs(15),
            max_tracked_hubs: DEFAULT_MAX_TRACKED_HUBS,
        }
    }
}

/// Fotografia imutável da saúde e latência EWMA de um hub regional.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubHealthSnapshot {
    /// Identificador do hub regional.
    pub hub_id: String,
    /// Latência EWMA atual em milissegundos.
    pub ewma_latency_ms: f64,
    /// Contagem atual de falhas consecutivas.
    pub consecutive_failures: u32,
    /// Total acumulado de chamadas bem-sucedidas.
    pub total_successes: u64,
    /// Total acumulado de falhas observadas.
    pub total_failures: u64,
    /// Indica se o circuit-breaker está atualmente aberto para este hub.
    pub circuit_open: bool,
}

/// Interface de rastreamento de saúde EWMA e circuit-breaker por hub regional.
///
/// Semântica **fail-closed**: caso o estado interno de saúde esteja corrompido ou com lock
/// envenenado (`PoisonError`), as consultas (`is_circuit_open`, `snapshot` e `rank_hub_indices`)
/// devem considerar `circuit_open = true`.
pub trait HubHealthTracker: Send + Sync {
    /// Registra uma chamada bem-sucedida ao hub, atualizando a latência EWMA e fechando o circuito.
    fn record_success(&self, hub_id: &str, latency: Duration);

    /// Registra uma falha ou lentidão penalizada no hub, atualizando EWMA e avaliando abertura do circuito.
    fn record_failure(&self, hub_id: &str, latency: Duration);

    /// Informa se o circuit-breaker do hub está aberto no instante atual.
    ///
    /// Deve falhar fechado (`true`) em caso de lock interno envenenado (`PoisonError`).
    fn is_circuit_open(&self, hub_id: &str) -> bool;

    /// Ordena os índices dos hubs candidatos priorizando hubs saudáveis de menor latência EWMA
    /// e desempatando deterministicamente pela ordem original de configuração.
    ///
    /// Em caso de lock interno envenenado (`PoisonError`), todos os hubs são tratados com
    /// `circuit_open = true`, preservando o desempate determinístico pela ordem original.
    fn rank_hub_indices(&self, hub_ids: &[&str]) -> Vec<usize>;

    /// Retorna o snapshot atual de saúde para `hub_id`.
    ///
    /// Em caso de lock interno envenenado (`PoisonError`), retorna `circuit_open = true`.
    fn snapshot(&self, hub_id: &str) -> HubHealthSnapshot;

    /// Retorna snapshots de todos os hubs atualmente rastreados.
    fn all_snapshots(&self) -> Vec<HubHealthSnapshot>;
}

#[derive(Debug, Clone)]
struct HubHealthEntry {
    ewma_latency_ms: f64,
    initialized: bool,
    consecutive_failures: u32,
    total_successes: u64,
    total_failures: u64,
    open_until: Option<Instant>,
}

impl HubHealthEntry {
    fn new(initial_latency_ms: f64) -> Self {
        Self {
            ewma_latency_ms: initial_latency_ms,
            initialized: false,
            consecutive_failures: 0,
            total_successes: 0,
            total_failures: 0,
            open_until: None,
        }
    }

    fn is_open_at(&self, now: Instant) -> bool {
        self.open_until.is_some_and(|until| now < until)
    }

    fn update_ewma(&mut self, alpha: f64, sample_ms: f64) {
        let clamped_sample = sample_ms.max(0.1);
        if !self.initialized {
            self.ewma_latency_ms = clamped_sample;
            self.initialized = true;
        } else {
            self.ewma_latency_ms = alpha * clamped_sample + (1.0 - alpha) * self.ewma_latency_ms;
        }
    }
}

#[derive(Debug, Default)]
struct HubHealthState {
    entries: HashMap<String, HubHealthEntry>,
    insertion_order: VecDeque<String>,
}

impl HubHealthState {
    fn get_or_insert_bounded(
        &mut self,
        hub_id: &str,
        initial_latency_ms: f64,
        max_tracked_hubs: usize,
    ) -> &mut HubHealthEntry {
        if !self.entries.contains_key(hub_id) {
            while self.entries.len() >= max_tracked_hubs {
                if let Some(evicted) = self.insertion_order.pop_front() {
                    self.entries.remove(&evicted);
                } else {
                    break;
                }
            }
            self.insertion_order.push_back(hub_id.to_string());
            self.entries
                .insert(hub_id.to_string(), HubHealthEntry::new(initial_latency_ms));
        }
        self.entries
            .get_mut(hub_id)
            .expect("hub_id must exist after bounded insert")
    }
}

/// Rastreador de saúde de hubs baseado em latência EWMA e circuit-breaker por falhas consecutivas.
pub struct EwmaHubHealthTracker {
    config: HubHealthConfig,
    state: RwLock<HubHealthState>,
}

impl EwmaHubHealthTracker {
    /// Cria um novo rastreador EWMA com a configuração informada.
    #[must_use]
    pub fn new(mut config: HubHealthConfig) -> Self {
        config.ewma_alpha = config.ewma_alpha.clamp(0.01, 1.0);
        config.failure_threshold = config.failure_threshold.max(1);
        config.max_tracked_hubs = config.max_tracked_hubs.max(1);
        if config.initial_latency_ms <= 0.0 || !config.initial_latency_ms.is_finite() {
            config.initial_latency_ms = 50.0;
        }
        Self {
            config,
            state: RwLock::new(HubHealthState::default()),
        }
    }

    /// Envenena o `RwLock` interno em uma thread dedicada apenas para testes de invariante fail-closed.
    #[doc(hidden)]
    pub fn poison_lock_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _g = self.state.write().unwrap();
                    panic!("simulated poison on EwmaHubHealthTracker state");
                })
                .join();
        });
    }
}

impl Default for EwmaHubHealthTracker {
    fn default() -> Self {
        Self::new(HubHealthConfig::default())
    }
}

impl HubHealthTracker for EwmaHubHealthTracker {
    fn record_success(&self, hub_id: &str, latency: Duration) {
        let sample_ms = latency.as_secs_f64() * 1_000.0;
        if let Ok(mut state) = self.state.write() {
            let entry = state.get_or_insert_bounded(
                hub_id,
                self.config.initial_latency_ms,
                self.config.max_tracked_hubs,
            );
            entry.update_ewma(self.config.ewma_alpha, sample_ms);
            entry.consecutive_failures = 0;
            entry.total_successes = entry.total_successes.saturating_add(1);
            entry.open_until = None;
        }
    }

    fn record_failure(&self, hub_id: &str, latency: Duration) {
        let sample_ms = (latency.as_secs_f64() * 1_000.0).max(self.config.initial_latency_ms * 4.0);
        let now = Instant::now();
        if let Ok(mut state) = self.state.write() {
            let entry = state.get_or_insert_bounded(
                hub_id,
                self.config.initial_latency_ms,
                self.config.max_tracked_hubs,
            );
            entry.update_ewma(self.config.ewma_alpha, sample_ms);
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.total_failures = entry.total_failures.saturating_add(1);
            if entry.consecutive_failures >= self.config.failure_threshold {
                entry.open_until = Some(now + self.config.circuit_open_duration);
            }
        }
    }

    fn is_circuit_open(&self, hub_id: &str) -> bool {
        let now = Instant::now();
        self.state
            .read()
            .map(|state| {
                state
                    .entries
                    .get(hub_id)
                    .is_some_and(|entry| entry.is_open_at(now))
            })
            .unwrap_or(true)
    }

    fn rank_hub_indices(&self, hub_ids: &[&str]) -> Vec<usize> {
        let now = Instant::now();
        let guard = self.state.read();
        let mut scored: Vec<(bool, f64, usize)> = hub_ids
            .iter()
            .enumerate()
            .map(|(idx, hub_id)| {
                let (open, score) = match &guard {
                    Ok(state) => state
                        .entries
                        .get(*hub_id)
                        .map(|entry| (entry.is_open_at(now), entry.ewma_latency_ms))
                        .unwrap_or((false, self.config.initial_latency_ms)),
                    Err(_) => (true, self.config.initial_latency_ms),
                };
                (open, score, idx)
            })
            .collect();

        scored.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.total_cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        scored.into_iter().map(|(_, _, idx)| idx).collect()
    }

    fn snapshot(&self, hub_id: &str) -> HubHealthSnapshot {
        let now = Instant::now();
        match self.state.read() {
            Ok(state) => {
                if let Some(entry) = state.entries.get(hub_id) {
                    return HubHealthSnapshot {
                        hub_id: hub_id.to_string(),
                        ewma_latency_ms: entry.ewma_latency_ms,
                        consecutive_failures: entry.consecutive_failures,
                        total_successes: entry.total_successes,
                        total_failures: entry.total_failures,
                        circuit_open: entry.is_open_at(now),
                    };
                }
                HubHealthSnapshot {
                    hub_id: hub_id.to_string(),
                    ewma_latency_ms: self.config.initial_latency_ms,
                    consecutive_failures: 0,
                    total_successes: 0,
                    total_failures: 0,
                    circuit_open: false,
                }
            }
            Err(_) => HubHealthSnapshot {
                hub_id: hub_id.to_string(),
                ewma_latency_ms: self.config.initial_latency_ms,
                consecutive_failures: 0,
                total_successes: 0,
                total_failures: 0,
                circuit_open: true,
            },
        }
    }

    fn all_snapshots(&self) -> Vec<HubHealthSnapshot> {
        let now = Instant::now();
        let Ok(state) = self.state.read() else {
            return Vec::new();
        };
        let mut out: Vec<HubHealthSnapshot> = state
            .entries
            .iter()
            .map(|(hub_id, entry)| HubHealthSnapshot {
                hub_id: hub_id.clone(),
                ewma_latency_ms: entry.ewma_latency_ms,
                consecutive_failures: entry.consecutive_failures,
                total_successes: entry.total_successes,
                total_failures: entry.total_failures,
                circuit_open: entry.is_open_at(now),
            })
            .collect();
        out.sort_by(|a, b| a.hub_id.cmp(&b.hub_id));
        out
    }
}

/// Inicia tarefa em segundo plano que observa rotações de [`MtlsMaterials`] e reconstrói
/// atomicamente os canais persistentes do [`HubClientRegistry`].
pub fn spawn_mtls_refresher(
    registry: Arc<dyn HubClientRegistry>,
    mut rx: tokio::sync::watch::Receiver<MtlsMaterials>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let rotated = rx.borrow_and_update().clone();
            match registry.refresh_materials(rotated).await {
                Ok(rebuilt) => {
                    tracing::info!(
                        rebuilt_channels = rebuilt,
                        generation = registry.materials_generation(),
                        "federation mTLS hub channels refreshed atomically"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "failed to refresh federation mTLS hub channels on certificate rotation"
                    );
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_tracker_preserves_config_order_on_tie_and_prefers_lower_latency() {
        let tracker = EwmaHubHealthTracker::default();
        let hubs = ["hub-0", "hub-1", "hub-2"];

        // Sem medições, desempata deterministicamente pela ordem de configuração.
        assert_eq!(tracker.rank_hub_indices(&hubs), vec![0, 1, 2]);

        tracker.record_success("hub-0", Duration::from_millis(120));
        tracker.record_success("hub-1", Duration::from_millis(8));
        tracker.record_success("hub-2", Duration::from_millis(35));

        assert_eq!(tracker.rank_hub_indices(&hubs), vec![1, 2, 0]);
        assert!(
            tracker.snapshot("hub-1").ewma_latency_ms < tracker.snapshot("hub-0").ewma_latency_ms
        );
    }

    #[test]
    fn circuit_breaker_opens_after_threshold_and_recovers_after_cooldown() {
        let tracker = EwmaHubHealthTracker::new(HubHealthConfig {
            ewma_alpha: 0.5,
            initial_latency_ms: 50.0,
            failure_threshold: 2,
            circuit_open_duration: Duration::from_millis(25),
            ..HubHealthConfig::default()
        });
        let hubs = ["hub-0", "hub-1"];

        tracker.record_failure("hub-0", Duration::from_millis(10));
        assert!(!tracker.is_circuit_open("hub-0"));

        tracker.record_failure("hub-0", Duration::from_millis(10));
        assert!(tracker.is_circuit_open("hub-0"));
        assert_eq!(tracker.rank_hub_indices(&hubs), vec![1, 0]);

        std::thread::sleep(Duration::from_millis(35));
        assert!(!tracker.is_circuit_open("hub-0"));

        tracker.record_success("hub-0", Duration::from_millis(5));
        assert_eq!(tracker.snapshot("hub-0").consecutive_failures, 0);
    }
}
