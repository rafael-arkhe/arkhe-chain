use crate::replay_store::{PersistentReplayStore, ReplayError};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;
use thiserror::Error;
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

/// Comandos aceitos pelo ator escritor único [`ReplayJournalActor`].
pub enum ReplayJournalCommand {
    /// Verifica invariantes de repetição e persiste o evento atomicamente no SQLite WAL,
    /// respondendo com a contagem atualizada de eventos verificados.
    RecordGatewayEvent {
        request: RecordGatewayEventRequest,
        reply: ReplySender<Result<usize, ReplayError>>,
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
    _store: PersistentReplayStore,
    _rx: mpsc::Receiver<ReplayJournalCommand>,
}

/// Alça compartilhável (`Send + Sync`) para envio de comandos ao [`ReplayJournalActor`].
pub struct ReplayJournalHandle {
    _tx: Option<mpsc::Sender<ReplayJournalCommand>>,
    _join_handle: Option<std::thread::JoinHandle<()>>,
    _backpressure_timeout: Duration,
}
