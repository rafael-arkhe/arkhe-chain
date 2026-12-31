//! Listener Unix Domain Socket endurecido reutilizável (`0o600`, `SO_PEERCRED`,
//! semáforo de concorrência e timeout de leitura por frame).

use crate::{
    PeerCredentials, TransportError, DEFAULT_UDS_IDLE_READ_TIMEOUT,
    DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufRead;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Modo padrão estrito de permissão POSIX para sockets Unix endurecidos (`0o600`).
pub const DEFAULT_HARDENED_SOCKET_MODE: u32 = 0o600;

/// Retorna o UID efetivo do processo atual em plataformas Unix.
#[cfg(unix)]
pub fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Configuração fail-closed para [`HardenedUnixListener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardenedUnixListenerConfig {
    /// Permissões POSIX do arquivo de socket (deve ser estritamente `0o600`).
    pub socket_mode: u32,
    /// Lista explícita de UIDs autorizados via `SO_PEERCRED` (vazia falha fechado).
    pub allowed_peer_uids: Vec<u32>,
    /// Limite máximo de conexões simultâneas controladas por [`Semaphore`].
    pub max_concurrent_connections: usize,
    /// Tempo limite de leitura por frame/linha antes de desconectar clientes lentos.
    pub read_timeout: Duration,
}

impl Default for HardenedUnixListenerConfig {
    fn default() -> Self {
        #[cfg(unix)]
        let allowed_peer_uids = vec![current_effective_uid()];
        #[cfg(not(unix))]
        let allowed_peer_uids = Vec::new();

        Self {
            socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids,
            max_concurrent_connections: DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
            read_timeout: DEFAULT_UDS_IDLE_READ_TIMEOUT,
        }
    }
}

impl HardenedUnixListenerConfig {
    /// Valida fail-closed todos os parâmetros de segurança do listener UDS.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.socket_mode != DEFAULT_HARDENED_SOCKET_MODE {
            return Err(TransportError::SocketPermissions {
                path: "<config>".to_string(),
                mode: self.socket_mode,
            });
        }
        if self.allowed_peer_uids.is_empty() {
            return Err(TransportError::EmptyUidPolicy);
        }
        if self.max_concurrent_connections == 0 {
            return Err(TransportError::InvalidLimits(
                "max_concurrent_connections deve ser maior que zero".into(),
            ));
        }
        if self.read_timeout.is_zero() {
            return Err(TransportError::InvalidLimits(
                "read_timeout deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

/// Guarda de uma conexão UDS endurecida: mantém o permit do semáforo de concorrência,
/// as credenciais `SO_PEERCRED` autenticadas e o `read_timeout` configurado.
#[derive(Debug)]
pub struct HardenedConnectionGuard {
    peer_credentials: PeerCredentials,
    read_timeout: Duration,
    _permit: OwnedSemaphorePermit,
}

impl HardenedConnectionGuard {
    /// Credenciais `SO_PEERCRED` autenticadas pelo kernel para esta conexão.
    pub fn peer_credentials(&self) -> PeerCredentials {
        self.peer_credentials
    }

    /// Tempo limite configurado para leituras nesta conexão.
    pub fn read_timeout(&self) -> Duration {
        self.read_timeout
    }

    /// Lê um frame delimitado por `\n` (até `max_bytes + 1` bytes) aplicando o `read_timeout`
    /// configurado no listener.
    pub async fn read_frame_line<R>(
        &self,
        _reader: &mut R,
        _buf: &mut Vec<u8>,
        _max_bytes: usize,
    ) -> Result<usize, TransportError>
    where
        R: AsyncBufRead + Unpin,
    {
        Err(TransportError::Io(
            "HardenedConnectionGuard::read_frame_line ainda não implementado".into(),
        ))
    }
}

/// Conexão UDS aceita, autenticada via `SO_PEERCRED` e limitada por semáforo de concorrência.
#[cfg(unix)]
#[derive(Debug)]
pub struct HardenedUnixConnection {
    stream: tokio::net::UnixStream,
    guard: HardenedConnectionGuard,
}

#[cfg(unix)]
impl HardenedUnixConnection {
    /// Credenciais `SO_PEERCRED` autenticadas para este peer.
    pub fn peer_credentials(&self) -> PeerCredentials {
        self.guard.peer_credentials()
    }

    /// Tempo limite configurado para leituras nesta conexão.
    pub fn read_timeout(&self) -> Duration {
        self.guard.read_timeout()
    }

    /// Divide a conexão em metades de leitura/escrita preservando o [`HardenedConnectionGuard`].
    pub fn into_split(
        self,
    ) -> (
        tokio::net::unix::OwnedReadHalf,
        tokio::net::unix::OwnedWriteHalf,
        HardenedConnectionGuard,
    ) {
        let (reader, writer) = self.stream.into_split();
        (reader, writer, self.guard)
    }
}

/// Listener Unix Domain Socket endurecido com permissões `0o600`, validação `SO_PEERCRED`,
/// limite de concorrência via [`Semaphore`] e timeout de leitura por conexão.
pub struct HardenedUnixListener {
    socket_path: PathBuf,
    config: HardenedUnixListenerConfig,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    semaphore: Arc<Semaphore>,
}

impl HardenedUnixListener {
    /// Vincula um socket Unix endurecido em `socket_path` de acordo com `config`.
    pub fn bind<P: AsRef<Path>>(
        socket_path: P,
        config: HardenedUnixListenerConfig,
    ) -> Result<Self, TransportError> {
        let _ = socket_path.as_ref();
        config.validate()?;
        Err(TransportError::Io(
            "HardenedUnixListener::bind ainda não implementado".into(),
        ))
    }

    /// Caminho do arquivo de socket vinculado.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Configuração de endurecimento ativa neste listener.
    pub fn config(&self) -> &HardenedUnixListenerConfig {
        &self.config
    }

    /// Número de slots de concorrência atualmente disponíveis no semáforo.
    pub fn available_connection_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Aceita a próxima conexão autorizada via `SO_PEERCRED` com slot de semáforo disponível.
    #[cfg(unix)]
    pub async fn accept(&self) -> Result<HardenedUnixConnection, TransportError> {
        let _ = &self.listener;
        Err(TransportError::Io(
            "HardenedUnixListener::accept ainda não implementado".into(),
        ))
    }

    /// Executa o loop de aceite endurecido até `shutdown`, despachando cada conexão autorizada
    /// com permit de semáforo vinculado ao ciclo de vida da tarefa.
    #[cfg(unix)]
    pub async fn serve_with_shutdown<F, H, Fut>(
        self,
        _shutdown: F,
        _handler: H,
    ) -> Result<(), TransportError>
    where
        F: Future<Output = ()>,
        H: Fn(HardenedUnixConnection) -> Fut + Send + Sync,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Err(TransportError::Io(
            "HardenedUnixListener::serve_with_shutdown ainda não implementado".into(),
        ))
    }
}
