//! Motor de cache de sondas com execucao periodica concorrente e timeout por sonda.

use crate::probers::{ProbeResult, Prober};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, task::JoinSet};

/// Fotografia em cache do ultimo ciclo de sondagem.
#[derive(Debug, Clone)]
pub struct ProbeSnapshot {
    pub initialized: bool,
    pub shutting_down: bool,
    pub checked_at: i64,
    pub cache_ttl_ms: u64,
    pub results: Vec<ProbeResult>,
}

impl ProbeSnapshot {
    pub fn uninitialized(cache_ttl_ms: u64) -> Self {
        Self {
            initialized: false,
            shutting_down: false,
            checked_at: 0,
            cache_ttl_ms,
            results: Vec::new(),
        }
    }

    pub fn liveness_checks(&self) -> Vec<ProbeResult> {
        self.results
            .iter()
            .filter(|r| r.scope.applies_to_liveness())
            .cloned()
            .collect()
    }

    pub fn readiness_checks(&self) -> Vec<ProbeResult> {
        self.results
            .iter()
            .filter(|r| r.scope.applies_to_readiness())
            .cloned()
            .collect()
    }

    pub fn is_live(&self) -> bool {
        if self.shutting_down {
            // Durante encerramento gracioso, mantem liveness positivo para evitar reinicios falsos.
            return true;
        }
        let checks = self.liveness_checks();
        if checks.is_empty() {
            return true;
        }
        self.initialized && checks.iter().all(|c| c.ok)
    }

    pub fn is_ready(&self) -> bool {
        if self.shutting_down || !self.initialized {
            return false;
        }
        self.readiness_checks().iter().all(|c| c.ok)
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Executa todas as sondas em paralelo respeitando o timeout individual de cada sonda.
pub async fn run_probe_cycle(probers: &[Arc<dyn Prober>], cache_ttl_ms: u64) -> ProbeSnapshot {
    let mut join_set = JoinSet::new();
    for (idx, prober) in probers.iter().cloned().enumerate() {
        join_set.spawn(async move {
            let started = Instant::now();
            let timeout = prober.timeout();
            let outcome = match tokio::time::timeout(timeout, prober.check()).await {
                Ok(res) => res,
                Err(_) => crate::probers::ProbeOutcome::fail(format!(
                    "timeout apos {}ms",
                    timeout.as_millis()
                )),
            };
            let latency_ms = started.elapsed().as_millis() as u64;
            (
                idx,
                ProbeResult {
                    name: prober.name().to_owned(),
                    kind: prober.kind().to_owned(),
                    scope: prober.scope(),
                    ok: outcome.ok,
                    latency_ms,
                    checked_at: unix_now_secs(),
                    detail: outcome.detail,
                },
            )
        });
    }

    let mut indexed: Vec<(usize, ProbeResult)> = Vec::with_capacity(probers.len());
    let mut seen = vec![false; probers.len()];
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            if let Some(slot) = seen.get_mut(item.0) {
                *slot = true;
            }
            indexed.push(item);
        }
    }
    let checked_at = unix_now_secs();
    // Garante falha fechada (fail-closed) caso alguma tarefa de sonda entre em pânico ou seja cancelada.
    for (idx, prober) in probers.iter().enumerate() {
        if !seen[idx] {
            indexed.push((
                idx,
                ProbeResult {
                    name: prober.name().to_owned(),
                    kind: prober.kind().to_owned(),
                    scope: prober.scope(),
                    ok: false,
                    latency_ms: 0,
                    checked_at,
                    detail: "sonda interrompida por falha interna (fail-closed)".to_owned(),
                },
            ));
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);

    ProbeSnapshot {
        initialized: true,
        shutting_down: false,
        checked_at,
        cache_ttl_ms,
        results: indexed.into_iter().map(|(_, r)| r).collect(),
    }
}

/// Inicia a tarefa em segundo plano que atualiza o cache a cada `interval`.
/// Executa um ciclo inicial imediato antes de retornar o receptor.
pub async fn spawn_probe_runner(
    probers: Vec<Arc<dyn Prober>>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> (watch::Receiver<ProbeSnapshot>, tokio::task::JoinHandle<()>) {
    let cache_ttl_ms = interval.as_millis() as u64;
    let initial = run_probe_cycle(&probers, cache_ttl_ms).await;
    let (tx, rx) = watch::channel(initial);

    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consome o tick imediato porque o ciclo inicial ja foi executado.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tx.send_modify(|snap| {
                            snap.shutting_down = true;
                        });
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let snapshot = run_probe_cycle(&probers, cache_ttl_ms).await;
                    let _ = tx.send(snapshot);
                }
            }
        }
    });

    (rx, handle)
}
