use crate::replay_store::{PersistentReplayStore, ReplayError};
use arkhe_governance_journal::{
    SlhDsaContingencyEntry, SlhDsaContingencyTrustPolicy, SlhDsaEmergencyRotationParams,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::mpsc::error::{SendTimeoutError, TrySendError};
use tokio::sync::{mpsc, oneshot};

/// Capacidade padrão do canal limitado entre manipuladores HTTP e o ator do diário SQLite.
pub const DEFAULT_JOURNAL_CHANNEL_CAPACITY: usize = 256;

/// Tempo limite padrão de contrapressão (backpressure) ao enfileirar comandos no ator do diário.
pub const DEFAULT_JOURNAL_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(500);

/// Erros retornados pela camada de comunicação com o ator do diário de repetição.
#[derive(Error, Debug)]
pub enum JournalActorError {
    #[error(transparent)]
    Replay(#[from] ReplayError),
    #[error("fila do diário de repetição saturada após tempo limite de contrapressão")]
    QueueFull,
    #[error("ator do diário de repetição indisponível ou encerrado inesperadamente")]
    ActorUnavailable,
}

/// Canal de resposta compatível com chamadores assíncronos (Tokio `oneshot`) e
/// chamadores síncronos (`std::sync::mpsc::SyncSender`).
pub enum ReplySender<T> {
    Async(oneshot::Sender<T>),
    Sync(std_mpsc::SyncSender<T>),
}

impl<T> ReplySender<T> {
    /// Envia o resultado ao chamador, ignorando silenciosamente se o receptor foi descartado.
    pub fn send(self, value: T) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(value);
            }
            Self::Sync(tx) => {
                let _ = tx.send(value);
            }
        }
    }
}

/// Parâmetros de um comando de verificação e registro atômico de evento RSI no diário SQLite.
#[derive(Debug, Clone)]
pub struct RecordGatewayEventRequest {
    pub event_id: String,
    pub final_accumulator_hash: String,
    pub publisher_pubkey: String,
    pub created_at: u64,
    pub chain_id: String,
    pub proposal_id: String,
    pub envelope_hash: Option<String>,
    pub recorded_at: u64,
}

/// Parâmetros de comando para verificação FIPS 205 e persistência atômica de envelope de
/// contingência `SLH-DSA-SHA2-128s` (e eventual rotação emergencial) no diário SQLite WAL.
#[derive(Debug, Clone)]
pub struct VerifyAndRecordSlhDsaContingencyRequest {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub payload: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub fips205_context: Vec<u8>,
    pub quorum_root_commitment: [u8; 32],
    pub recorded_at: u64,
    pub trust_policy: SlhDsaContingencyTrustPolicy,
    pub emergency_rotation: Option<SlhDsaEmergencyRotationParams>,
}

/// Parâmetros de comando para registro atômico de rotação emergencial SLH-DSA (I-WG-06)
/// no diário SQLite WAL.
#[derive(Debug, Clone)]
pub struct RecordSlhDsaEmergencyRotationRequest {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub envelope_hash: String,
    pub slh_dsa_quorum_root: String,
    pub new_validator_set_hash: String,
    pub recorded_at: u64,
    pub issuer: String,
}

/// Comandos aceitos pelo ator escritor único [`ReplayJournalActor`].
pub enum ReplayJournalCommand {
    /// Verifica invariantes de repetição e persiste o evento atomicamente no SQLite WAL,
    /// respondendo com a contagem atualizada de eventos verificados.
    RecordGatewayEvent {
        request: RecordGatewayEventRequest,
        reply: ReplySender<Result<usize, ReplayError>>,
    },
    /// Verifica assinatura FIPS 205 e persiste envelope de contingência SLH-DSA-SHA2-128s
    /// no diário SQLite WAL com travas `UNIQUE(envelope_hash)` e `UNIQUE(chain_id, rotation_epoch)`.
    VerifyAndRecordSlhDsaContingency {
        request: VerifyAndRecordSlhDsaContingencyRequest,
        reply: ReplySender<Result<SlhDsaContingencyEntry, ReplayError>>,
    },
    /// Verifica assinatura FIPS 205, política de confiança, payload canônico e monotonicidade,
    /// persistindo atomicamente envelope de contingência e rotação emergencial em `BEGIN IMMEDIATE`.
    VerifyAndRecordSlhDsaContingencyAtomic {
        request: VerifyAndRecordSlhDsaContingencyRequest,
        reply: ReplySender<Result<(SlhDsaContingencyEntry, bool), ReplayError>>,
    },
    /// Registra atomicamente rotação emergencial constitucional SLH-DSA (I-WG-06).
    RecordSlhDsaEmergencyRotation {
        request: RecordSlhDsaEmergencyRotationRequest,
        reply: ReplySender<Result<(), ReplayError>>,
    },
    /// Executa uma verificação de integridade (`health_check`) no SQLite WAL.
    HealthCheck {
        reply: ReplySender<Result<(), ReplayError>>,
    },
    #[cfg(test)]
    Shutdown,
}

/// Ator escritor único proprietário do [`PersistentReplayStore`] em thread dedicada do SO.
pub struct ReplayJournalActor {
    store: PersistentReplayStore,
    rx: mpsc::Receiver<ReplayJournalCommand>,
    healthy: Arc<AtomicBool>,
}

impl ReplayJournalActor {
    /// Inicia o ator escritor dedicado em uma thread isolada do SO, consumindo comandos
    /// de um canal limitado `tokio::sync::mpsc`.
    pub fn spawn(
        store: PersistentReplayStore,
        capacity: usize,
        backpressure_timeout: Duration,
    ) -> Result<ReplayJournalHandle, ReplayError> {
        let effective_capacity = capacity.max(1);
        let (tx, rx) = mpsc::channel(effective_capacity);
        let healthy = Arc::new(AtomicBool::new(true));
        let actor = Self {
            store,
            rx,
            healthy: Arc::clone(&healthy),
        };
        let join_handle = std::thread::Builder::new()
            .name("l4-replay-journal-actor".to_string())
            .spawn(move || actor.run())
            .map_err(|err| {
                ReplayError::Persistence(format!(
                    "falha ao iniciar thread do ator do diário de repetição: {err}"
                ))
            })?;

        Ok(ReplayJournalHandle {
            tx: Some(tx),
            join_handle: Some(join_handle),
            backpressure_timeout,
            capacity: effective_capacity,
            healthy,
        })
    }

    fn run(mut self) {
        while let Some(cmd) = self.rx.blocking_recv() {
            match cmd {
                ReplayJournalCommand::RecordGatewayEvent { request, reply } => {
                    let result = self
                        .store
                        .check_and_record_gateway_event(
                            &request.event_id,
                            &request.final_accumulator_hash,
                            &request.publisher_pubkey,
                            request.created_at,
                            &request.chain_id,
                            &request.proposal_id,
                            request.envelope_hash.as_deref(),
                            request.recorded_at,
                        )
                        .map(|()| self.store.verified_event_count());
                    match &result {
                        Ok(_) => self.healthy.store(true, Ordering::Release),
                        Err(ReplayError::Persistence(_)) => {
                            self.healthy.store(false, Ordering::Release);
                        }
                        Err(_) => {}
                    }
                    reply.send(result);
                }
                ReplayJournalCommand::VerifyAndRecordSlhDsaContingency { request, reply } => {
                    let result = self.store.verify_and_record_slh_dsa_contingency_envelope(
                        &request.chain_id,
                        request.rotation_epoch,
                        &request.payload,
                        &request.public_key,
                        &request.signature,
                        &request.fips205_context,
                        request.quorum_root_commitment,
                        request.recorded_at,
                    );
                    match &result {
                        Ok(_) => self.healthy.store(true, Ordering::Release),
                        Err(ReplayError::Persistence(_)) => {
                            self.healthy.store(false, Ordering::Release);
                        }
                        Err(_) => {}
                    }
                    reply.send(result);
                }
                ReplayJournalCommand::VerifyAndRecordSlhDsaContingencyAtomic { request, reply } => {
                    let result = self.store.verify_and_record_slh_dsa_contingency_atomic(
                        &request.chain_id,
                        request.rotation_epoch,
                        &request.payload,
                        &request.public_key,
                        &request.signature,
                        &request.fips205_context,
                        request.quorum_root_commitment,
                        request.recorded_at,
                        &request.trust_policy,
                        request.emergency_rotation.as_ref(),
                    );
                    match &result {
                        Ok(_) => self.healthy.store(true, Ordering::Release),
                        Err(ReplayError::Persistence(_)) => {
                            self.healthy.store(false, Ordering::Release);
                        }
                        Err(_) => {}
                    }
                    reply.send(result);
                }
                ReplayJournalCommand::RecordSlhDsaEmergencyRotation { request, reply } => {
                    let result = self.store.record_slh_dsa_emergency_rotation(
                        &request.chain_id,
                        request.rotation_epoch,
                        &request.envelope_hash,
                        &request.slh_dsa_quorum_root,
                        &request.new_validator_set_hash,
                        request.recorded_at,
                        &request.issuer,
                    );
                    match &result {
                        Ok(_) => self.healthy.store(true, Ordering::Release),
                        Err(ReplayError::Persistence(_)) => {
                            self.healthy.store(false, Ordering::Release);
                        }
                        Err(_) => {}
                    }
                    reply.send(result);
                }
                ReplayJournalCommand::HealthCheck { reply } => {
                    let result = self.store.health_check();
                    self.healthy.store(result.is_ok(), Ordering::Release);
                    reply.send(result);
                }
                #[cfg(test)]
                ReplayJournalCommand::Shutdown => {
                    break;
                }
            }
        }
    }
}

/// Alça compartilhável (`Send + Sync`) para envio de comandos ao [`ReplayJournalActor`].
///
/// Ao ser descartada, fecha o canal de envio e aguarda a thread do ator drenar comandos
/// em voo e fechar o SQLite WAL sem corrupção.
pub struct ReplayJournalHandle {
    tx: Option<mpsc::Sender<ReplayJournalCommand>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
    backpressure_timeout: Duration,
    capacity: usize,
    healthy: Arc<AtomicBool>,
}

impl ReplayJournalHandle {
    /// Indica se o canal do ator ainda está aberto para receber comandos.
    pub fn is_alive(&self) -> bool {
        self.tx.as_ref().is_some_and(|tx| !tx.is_closed())
    }

    /// Indica se o ator está ativo e sem falhas recentes de persistência SQLite,
    /// e se há comandos atualmente na fila de escrita.
    pub fn is_busy_and_healthy(&self) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| !tx.is_closed() && tx.capacity() < self.capacity)
            && self.healthy.load(Ordering::Acquire)
    }

    /// Envia um comando de registro atômico de forma assíncrona, aplicando timeout de
    /// contrapressão caso a fila esteja saturada.
    pub async fn record_gateway_event(
        &self,
        request: RecordGatewayEventRequest,
    ) -> Result<usize, JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = ReplayJournalCommand::RecordGatewayEvent {
            request,
            reply: ReplySender::Async(reply_tx),
        };
        tx.send_timeout(cmd, self.backpressure_timeout)
            .await
            .map_err(map_send_timeout_err)?;

        match reply_rx.await {
            Ok(Ok(count)) => Ok(count),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Verifica off-chain (FIPS 205) e persiste atomicamente um envelope de contingência
    /// SLH-DSA-SHA2-128s no ator escritor único de forma assíncrona.
    pub async fn verify_and_record_slh_dsa_contingency(
        &self,
        request: VerifyAndRecordSlhDsaContingencyRequest,
    ) -> Result<SlhDsaContingencyEntry, JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = ReplayJournalCommand::VerifyAndRecordSlhDsaContingency {
            request,
            reply: ReplySender::Async(reply_tx),
        };
        tx.send_timeout(cmd, self.backpressure_timeout)
            .await
            .map_err(map_send_timeout_err)?;

        match reply_rx.await {
            Ok(Ok(entry)) => Ok(entry),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Verifica off-chain (FIPS 205) e persiste atomicamente envelope de contingência e eventual
    /// rotação emergencial `SLH-DSA-SHA2-128s` em uma única transação `BEGIN IMMEDIATE` (assíncrono).
    pub async fn verify_and_record_slh_dsa_contingency_atomic(
        &self,
        request: VerifyAndRecordSlhDsaContingencyRequest,
    ) -> Result<(SlhDsaContingencyEntry, bool), JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = ReplayJournalCommand::VerifyAndRecordSlhDsaContingencyAtomic {
            request,
            reply: ReplySender::Async(reply_tx),
        };
        tx.send_timeout(cmd, self.backpressure_timeout)
            .await
            .map_err(map_send_timeout_err)?;

        match reply_rx.await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Registra atomicamente uma rotação emergencial SLH-DSA (I-WG-06) de forma assíncrona.
    pub async fn record_slh_dsa_emergency_rotation(
        &self,
        request: RecordSlhDsaEmergencyRotationRequest,
    ) -> Result<(), JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = ReplayJournalCommand::RecordSlhDsaEmergencyRotation {
            request,
            reply: ReplySender::Async(reply_tx),
        };
        tx.send_timeout(cmd, self.backpressure_timeout)
            .await
            .map_err(map_send_timeout_err)?;

        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Executa `health_check` no SQLite WAL através do ator de forma assíncrona.
    pub async fn health_check(&self) -> Result<(), JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = ReplayJournalCommand::HealthCheck {
            reply: ReplySender::Async(reply_tx),
        };
        tx.send_timeout(cmd, self.backpressure_timeout)
            .await
            .map_err(map_send_timeout_err)?;

        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Variante síncrona de [`Self::record_gateway_event`] compatível com chamadores fora
    /// ou dentro de um runtime Tokio sem risco de pânico de `blocking_send`.
    pub fn record_gateway_event_blocking(
        &self,
        request: RecordGatewayEventRequest,
    ) -> Result<usize, JournalActorError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let cmd = ReplayJournalCommand::RecordGatewayEvent {
            request,
            reply: ReplySender::Sync(reply_tx),
        };
        self.send_with_deadline_blocking(cmd)?;

        match reply_rx.recv() {
            Ok(Ok(count)) => Ok(count),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Variante síncrona de [`Self::verify_and_record_slh_dsa_contingency`].
    pub fn verify_and_record_slh_dsa_contingency_blocking(
        &self,
        request: VerifyAndRecordSlhDsaContingencyRequest,
    ) -> Result<SlhDsaContingencyEntry, JournalActorError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let cmd = ReplayJournalCommand::VerifyAndRecordSlhDsaContingency {
            request,
            reply: ReplySender::Sync(reply_tx),
        };
        self.send_with_deadline_blocking(cmd)?;

        match reply_rx.recv() {
            Ok(Ok(entry)) => Ok(entry),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Variante síncrona de [`Self::verify_and_record_slh_dsa_contingency_atomic`].
    pub fn verify_and_record_slh_dsa_contingency_atomic_blocking(
        &self,
        request: VerifyAndRecordSlhDsaContingencyRequest,
    ) -> Result<(SlhDsaContingencyEntry, bool), JournalActorError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let cmd = ReplayJournalCommand::VerifyAndRecordSlhDsaContingencyAtomic {
            request,
            reply: ReplySender::Sync(reply_tx),
        };
        self.send_with_deadline_blocking(cmd)?;

        match reply_rx.recv() {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Variante síncrona de [`Self::record_slh_dsa_emergency_rotation`].
    pub fn record_slh_dsa_emergency_rotation_blocking(
        &self,
        request: RecordSlhDsaEmergencyRotationRequest,
    ) -> Result<(), JournalActorError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let cmd = ReplayJournalCommand::RecordSlhDsaEmergencyRotation {
            request,
            reply: ReplySender::Sync(reply_tx),
        };
        self.send_with_deadline_blocking(cmd)?;

        match reply_rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    /// Variante síncrona de [`Self::health_check`].
    pub fn health_check_blocking(&self) -> Result<(), JournalActorError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let cmd = ReplayJournalCommand::HealthCheck {
            reply: ReplySender::Sync(reply_tx),
        };
        self.send_with_deadline_blocking(cmd)?;

        match reply_rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(replay_err)) => Err(JournalActorError::Replay(replay_err)),
            Err(_) => Err(JournalActorError::ActorUnavailable),
        }
    }

    fn send_with_deadline_blocking(
        &self,
        mut cmd: ReplayJournalCommand,
    ) -> Result<(), JournalActorError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(JournalActorError::ActorUnavailable)?;
        let deadline = Instant::now() + self.backpressure_timeout;
        loop {
            match tx.try_send(cmd) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Closed(_)) => return Err(JournalActorError::ActorUnavailable),
                Err(TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        return Err(JournalActorError::QueueFull);
                    }
                    cmd = returned;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn shutdown_for_test(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ReplayJournalCommand::Shutdown);
            let deadline = Instant::now() + Duration::from_secs(2);
            while !tx.is_closed() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn from_sender_for_test(
        tx: mpsc::Sender<ReplayJournalCommand>,
        backpressure_timeout: Duration,
    ) -> Self {
        let capacity = tx.max_capacity();
        Self {
            tx: Some(tx),
            join_handle: None,
            backpressure_timeout,
            capacity,
            healthy: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl Drop for ReplayJournalHandle {
    fn drop(&mut self) {
        // Fecha o canal primeiro para permitir que o ator drene comandos pendentes e encerre.
        self.tx.take();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

fn map_send_timeout_err<T>(err: SendTimeoutError<T>) -> JournalActorError {
    match err {
        SendTimeoutError::Timeout(_) => JournalActorError::QueueFull,
        SendTimeoutError::Closed(_) => JournalActorError::ActorUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(id: &str, created_at: u64) -> RecordGatewayEventRequest {
        RecordGatewayEventRequest {
            event_id: format!("evt-{id}"),
            final_accumulator_hash: format!("acc-{id}"),
            publisher_pubkey: "pub-1".to_string(),
            created_at,
            chain_id: "l4-governance-gateway".to_string(),
            proposal_id: format!("prop-{id}"),
            envelope_hash: None,
            recorded_at: created_at,
        }
    }

    #[tokio::test]
    async fn actor_records_events_and_reports_health_until_shutdown() {
        let store = PersistentReplayStore::in_memory().unwrap();
        let handle = ReplayJournalActor::spawn(store, 8, Duration::from_millis(100)).unwrap();

        assert!(handle.is_alive());
        handle.health_check().await.unwrap();

        let count = handle
            .record_gateway_event(sample_request("1", 100))
            .await
            .unwrap();
        assert_eq!(count, 1);

        let dup = handle.record_gateway_event(sample_request("1", 101)).await;
        assert!(matches!(
            dup,
            Err(JournalActorError::Replay(ReplayError::DuplicateEventId(_)))
        ));

        handle.shutdown_for_test();
        assert!(!handle.is_alive());

        let after_shutdown = handle.record_gateway_event(sample_request("2", 102)).await;
        assert!(matches!(
            after_shutdown,
            Err(JournalActorError::ActorUnavailable)
        ));
        let health_after_shutdown = handle.health_check().await;
        assert!(matches!(
            health_after_shutdown,
            Err(JournalActorError::ActorUnavailable)
        ));
    }

    #[tokio::test]
    async fn full_bounded_channel_returns_queue_full_after_backpressure_timeout() {
        let (tx, _rx) = mpsc::channel(1);
        let handle =
            ReplayJournalHandle::from_sender_for_test(tx.clone(), Duration::from_millis(20));

        // Preenche o único slot do canal limitado sem consumidor drenando.
        let (reply_tx, _reply_rx) = oneshot::channel();
        tx.try_send(ReplayJournalCommand::HealthCheck {
            reply: ReplySender::Async(reply_tx),
        })
        .unwrap();

        let err = handle
            .record_gateway_event(sample_request("backpressure", 200))
            .await;
        assert!(matches!(err, Err(JournalActorError::QueueFull)));
    }
}
