//! Worker assíncrono durável de ancoragem externa (Rekor e Bitcoin) para `arkhe-custody`.
//!
//! Recebe novos jobs `(tenant_id, receipt_id)` via canal limitado (`mpsc`), executa varreduras
//! periódicas de recuperação sobre registros pendentes no `CustodyStore` (respeitando `FORCE ROW
//! LEVEL SECURITY`), controla concorrência máxima com `Semaphore`, aplica backoff exponencial em
//! falhas transitórias e drena todas as tarefas em voo de forma limpa no encerramento.

use crate::service::CustodyService;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Mutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

/// Trabalho de ancoragem externa para um recibo já persistido.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AnchorJob {
    pub tenant_id: String,
    pub receipt_id: String,
}

/// Parâmetros operacionais do worker assíncrono de ancoragem externa.
#[derive(Debug, Clone)]
pub struct AnchorWorkerConfig {
    /// Capacidade máxima do canal limitado de enfileiramento de jobs.
    pub channel_capacity: usize,
    /// Número máximo de jobs de ancoragem executados simultaneamente.
    pub max_concurrency: usize,
    /// Intervalo entre varreduras periódicas de registros pendentes no `CustodyStore`.
    pub sweep_interval: Duration,
    /// Quantidade máxima de registros coletados por varredura periódica.
    pub sweep_batch_size: usize,
    /// Número máximo de tentativas por job em caso de falha transitória.
    pub max_retries: u32,
    /// Atraso inicial de backoff exponencial entre tentativas.
    pub initial_backoff: Duration,
    /// Limite superior de backoff entre tentativas.
    pub max_backoff: Duration,
}

impl Default for AnchorWorkerConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 1024,
            max_concurrency: 4,
            sweep_interval: Duration::from_secs(30),
            sweep_batch_size: 64,
            max_retries: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

/// Alça de controle do worker de ancoragem em segundo plano.
pub struct AnchorWorkerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl AnchorWorkerHandle {
    /// Sinaliza encerramento gracioso e aguarda a drenagem completa das tarefas em voo.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.join_handle.await {
            warn!("worker de ancoragem encerrou com erro de join: {err}");
        }
    }
}

/// Worker assíncrono de ancoragem externa (Rekor + Bitcoin).
pub struct AnchorWorker;

impl AnchorWorker {
    /// Cria o canal limitado `(Sender, Receiver)` para enfileiramento de [`AnchorJob`].
    pub fn channel(capacity: usize) -> (mpsc::Sender<AnchorJob>, mpsc::Receiver<AnchorJob>) {
        mpsc::channel(capacity.max(1))
    }

    /// Inicia o loop assíncrono do worker em uma task Tokio dedicada.
    pub fn spawn(
        service: Arc<CustodyService>,
        rx: mpsc::Receiver<AnchorJob>,
        config: AnchorWorkerConfig,
    ) -> AnchorWorkerHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join_handle = tokio::spawn(run_worker_loop(service, rx, shutdown_rx, config));
        AnchorWorkerHandle {
            shutdown_tx,
            join_handle,
        }
    }
}

struct InFlightGuard {
    key: (String, String),
    in_flight: Arc<Mutex<HashSet<(String, String)>>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.in_flight.try_lock() {
            guard.remove(&self.key);
        } else {
            let key = self.key.clone();
            let in_flight = Arc::clone(&self.in_flight);
            tokio::spawn(async move {
                let mut guard = in_flight.lock().await;
                guard.remove(&key);
            });
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

async fn run_worker_loop(
    service: Arc<CustodyService>,
    mut rx: mpsc::Receiver<AnchorJob>,
    mut shutdown_rx: watch::Receiver<bool>,
    config: AnchorWorkerConfig,
) {
    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let in_flight: Arc<Mutex<HashSet<(String, String)>>> = Arc::new(Mutex::new(HashSet::new()));
    let mut active_tasks: JoinSet<()> = JoinSet::new();

    let mut sweep_timer =
        tokio::time::interval(config.sweep_interval.max(Duration::from_millis(10)));
    sweep_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                info!("sinal de encerramento recebido no worker de ancoragem; drenando tarefas em voo");
                break;
            }
            maybe_job = rx.recv() => {
                match maybe_job {
                    Some(job) => {
                        spawn_anchor_job(
                            job,
                            &service,
                            &semaphore,
                            &in_flight,
                            &shutdown_rx,
                            &config,
                            &mut active_tasks,
                        ).await;
                    }
                    None => {
                        debug!("canal de jobs de ancoragem fechado; encerrando loop");
                        break;
                    }
                }
            }
            _ = sweep_timer.tick() => {
                match service.list_unanchored(config.sweep_batch_size).await {
                    Ok(jobs) => {
                        for job in jobs {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            spawn_anchor_job(
                                job,
                                &service,
                                &semaphore,
                                &in_flight,
                                &shutdown_rx,
                                &config,
                                &mut active_tasks,
                            ).await;
                        }
                    }
                    Err(err) => {
                        warn!("varredura de registros não ancorados falhou: {err}");
                    }
                }
            }
            Some(joined) = active_tasks.join_next(), if !active_tasks.is_empty() => {
                if let Err(err) = joined {
                    warn!("tarefa de ancoragem falhou com erro de join: {err}");
                }
            }
        }
    }

    while let Some(joined) = active_tasks.join_next().await {
        if let Err(err) = joined {
            warn!("tarefa de ancoragem falhou durante drenagem: {err}");
        }
    }
    info!("worker de ancoragem drenado com sucesso");
}

async fn spawn_anchor_job(
    job: AnchorJob,
    service: &Arc<CustodyService>,
    semaphore: &Arc<Semaphore>,
    in_flight: &Arc<Mutex<HashSet<(String, String)>>>,
    shutdown_rx: &watch::Receiver<bool>,
    config: &AnchorWorkerConfig,
    active_tasks: &mut JoinSet<()>,
) {
    let key = (job.tenant_id.clone(), job.receipt_id.clone());
    {
        let mut guard = in_flight.lock().await;
        if !guard.insert(key.clone()) {
            return;
        }
    }

    let service = Arc::clone(service);
    let semaphore = Arc::clone(semaphore);
    let in_flight_guard = InFlightGuard {
        key,
        in_flight: Arc::clone(in_flight),
    };
    let mut task_shutdown = shutdown_rx.clone();
    let max_retries = config.max_retries.max(1);
    let initial_backoff = config.initial_backoff;
    let max_backoff = config.max_backoff;

    active_tasks.spawn(async move {
        let _guard = in_flight_guard;
        let permit = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut task_shutdown) => return,
            res = semaphore.acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => return,
            }
        };
        let _permit = permit;

        let mut backoff = initial_backoff;
        for attempt in 1..=max_retries {
            match service
                .anchor_existing(&job.tenant_id, &job.receipt_id)
                .await
            {
                Ok(_) => {
                    debug!(
                        tenant_id = %job.tenant_id,
                        receipt_id = %job.receipt_id,
                        attempt,
                        "ancoragem externa concluída pelo worker"
                    );
                    return;
                }
                Err(err) => {
                    warn!(
                        tenant_id = %job.tenant_id,
                        receipt_id = %job.receipt_id,
                        attempt,
                        max_retries,
                        error = %err,
                        "falha na ancoragem externa; reagendando com backoff"
                    );
                    if attempt == max_retries {
                        if !*task_shutdown.borrow() {
                            let reason = match &err {
                                crate::CustodyError::Rekor(_) => "rekor_rail_exhausted",
                                crate::CustodyError::Bitcoin(_) => "bitcoin_rail_exhausted",
                                crate::CustodyError::Storage(_) => "storage_exhausted",
                                _ => "anchor_retries_exhausted",
                            };
                            if let Err(quarantine_err) = service
                                .mark_compensation_required(
                                    &job.tenant_id,
                                    &job.receipt_id,
                                    "anchor_worker",
                                    reason,
                                )
                                .await
                            {
                                warn!(
                                    tenant_id = %job.tenant_id,
                                    receipt_id = %job.receipt_id,
                                    error = %quarantine_err,
                                    "falha ao persistir quarentena CompensationRequired após esgotar max_retries"
                                );
                            }
                        }
                        return;
                    }
                    if *task_shutdown.borrow() {
                        return;
                    }
                    let sleep_dur = backoff.min(max_backoff);
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut task_shutdown) => return,
                        _ = tokio::time::sleep(sleep_dur) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                }
            }
        }
    });
}
