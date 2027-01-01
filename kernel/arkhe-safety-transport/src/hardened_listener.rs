//! Listener Unix Domain Socket endurecido reutilizável (`0o600`, `SO_PEERCRED`,
//! semáforo de concorrência e timeout de leitura por frame).

use crate::{
    PeerCredentials, TransportError, DEFAULT_UDS_IDLE_READ_TIMEOUT,
    DEFAULT_UDS_MAX_CONCURRENT_CLIENTS, DEFAULT_UDS_WRITE_TIMEOUT,
};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite};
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
    /// Tempo limite de escrita (incluindo `flush`) por resposta antes de desconectar clientes lentos.
    pub write_timeout: Duration,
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
            write_timeout: DEFAULT_UDS_WRITE_TIMEOUT,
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
        if self.write_timeout.is_zero() {
            return Err(TransportError::InvalidLimits(
                "write_timeout deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

/// Guarda de uma conexão UDS endurecida: mantém o permit do semáforo de concorrência,
/// as credenciais `SO_PEERCRED` autenticadas e os timeouts de leitura/escrita configurados.
#[derive(Debug)]
pub struct HardenedConnectionGuard {
    peer_credentials: PeerCredentials,
    read_timeout: Duration,
    write_timeout: Duration,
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

    /// Tempo limite configurado para escritas (incluindo `flush`) nesta conexão.
    pub fn write_timeout(&self) -> Duration {
        self.write_timeout
    }

    /// Escreve integralmente `payload` e executa `flush` aplicando o `write_timeout`
    /// configurado no listener (fail-closed sob leitor lento).
    pub async fn write_line<W>(&self, writer: &mut W, payload: &[u8]) -> Result<(), TransportError>
    where
        W: AsyncWrite + Unpin,
    {
        crate::write_strict_line_with_timeout(writer, payload, self.write_timeout).await
    }

    /// Lê um frame delimitado por `\n` (até `max_bytes + 1` bytes) aplicando o `read_timeout`
    /// configurado no listener.
    pub async fn read_frame_line<R>(
        &self,
        reader: &mut R,
        buf: &mut Vec<u8>,
        max_bytes: usize,
    ) -> Result<usize, TransportError>
    where
        R: AsyncBufRead + Unpin,
    {
        if max_bytes == 0 {
            return Err(TransportError::InvalidLimits(
                "max_bytes deve ser maior que zero".into(),
            ));
        }
        buf.clear();
        let limit = (max_bytes as u64).saturating_add(1);
        match tokio::time::timeout(self.read_timeout, reader.take(limit).read_until(b'\n', buf))
            .await
        {
            Err(_elapsed) => {
                buf.clear();
                Err(TransportError::ReadTimeout {
                    timeout_ms: u64::try_from(self.read_timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
            Ok(Ok(n)) => Ok(n),
            Ok(Err(err)) => {
                buf.clear();
                Err(crate::classify_io_error(err, self.read_timeout))
            }
        }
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

    /// Tempo limite configurado para escritas nesta conexão.
    pub fn write_timeout(&self) -> Duration {
        self.guard.write_timeout()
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

    /// Converte o stream Tokio em [`std::os::unix::net::UnixStream`] preservando o
    /// [`HardenedConnectionGuard`] (permit do semáforo, `SO_PEERCRED` e timeouts).
    pub fn into_std(
        self,
    ) -> std::io::Result<(std::os::unix::net::UnixStream, HardenedConnectionGuard)> {
        let stream = self.stream.into_std()?;
        Ok((stream, self.guard))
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
        config.validate()?;
        #[cfg(unix)]
        {
            let socket_path = socket_path.as_ref().to_path_buf();
            let listener = crate::bind_restricted_unix_listener(&socket_path)?;
            let semaphore = Arc::new(Semaphore::new(config.max_concurrent_connections));
            Ok(Self {
                socket_path,
                config,
                listener,
                semaphore,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = socket_path.as_ref();
            Err(TransportError::UnsupportedPlatform)
        }
    }

    /// Caminho do arquivo de socket vinculado.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Configuração de endurecimento ativa neste listener.
    pub fn config(&self) -> &HardenedUnixListenerConfig {
        &self.config
    }

    /// Atualiza a configuração fail-closed e reconstrói o semáforo de concorrência do listener
    /// já vinculado (validando todos os parâmetros antes de aplicá-los).
    pub fn with_config(
        mut self,
        config: HardenedUnixListenerConfig,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        self.semaphore = Arc::new(Semaphore::new(config.max_concurrent_connections));
        self.config = config;
        Ok(self)
    }

    /// Número de slots de concorrência atualmente disponíveis no semáforo.
    pub fn available_connection_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Aceita a próxima conexão autorizada via `SO_PEERCRED` com slot de semáforo disponível.
    ///
    /// Peers com UID não autorizado ou quando o semáforo de concorrência está esgotado têm
    /// suas conexões encerradas imediatamente (*fail-closed*) sem interromper o loop de aceite.
    #[cfg(unix)]
    pub async fn accept(&self) -> Result<HardenedUnixConnection, TransportError> {
        loop {
            let (stream, _) = self.listener.accept().await.map_err(|e| {
                TransportError::Io(format!(
                    "falha ao aceitar conexão no socket Unix {}: {e}",
                    self.socket_path.display()
                ))
            })?;
            let peer_credentials = match crate::read_peer_credentials(&stream) {
                Ok(creds) => creds,
                Err(_) => {
                    drop(stream);
                    continue;
                }
            };
            if !self
                .config
                .allowed_peer_uids
                .contains(&peer_credentials.uid)
            {
                drop(stream);
                continue;
            }
            let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            return Ok(HardenedUnixConnection {
                stream,
                guard: HardenedConnectionGuard {
                    peer_credentials,
                    read_timeout: self.config.read_timeout,
                    write_timeout: self.config.write_timeout,
                    _permit: permit,
                },
            });
        }
    }

    /// Executa o loop de aceite endurecido até `shutdown`, despachando cada conexão autorizada
    /// com permit de semáforo vinculado ao ciclo de vida da tarefa.
    #[cfg(unix)]
    pub async fn serve_with_shutdown<F, H, Fut>(
        self,
        shutdown: F,
        handler: H,
    ) -> Result<(), TransportError>
    where
        F: Future<Output = ()>,
        H: Fn(HardenedUnixConnection) -> Fut + Send + Sync,
        Fut: Future<Output = ()> + Send + 'static,
    {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    return Ok(());
                }
                accepted = self.accept() => {
                    let conn = accepted?;
                    tokio::spawn(handler(conn));
                }
            }
        }
    }
}

impl Drop for HardenedUnixListener {
    fn drop(&mut self) {
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_socket_path(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-hardened-uds-{label}-{}-{seq}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn config_rejects_insecure_mode_empty_uids_and_zero_limits() {
        let base = HardenedUnixListenerConfig::default();
        assert!(base.validate().is_ok());

        let bad_mode = HardenedUnixListenerConfig {
            socket_mode: 0o666,
            ..base.clone()
        };
        assert!(matches!(
            bad_mode.validate(),
            Err(TransportError::SocketPermissions { mode: 0o666, .. })
        ));

        let empty_uids = HardenedUnixListenerConfig {
            allowed_peer_uids: vec![],
            ..base.clone()
        };
        assert_eq!(empty_uids.validate(), Err(TransportError::EmptyUidPolicy));

        let zero_conns = HardenedUnixListenerConfig {
            max_concurrent_connections: 0,
            ..base.clone()
        };
        assert!(matches!(
            zero_conns.validate(),
            Err(TransportError::InvalidLimits(_))
        ));

        let zero_timeout = HardenedUnixListenerConfig {
            read_timeout: Duration::ZERO,
            ..base.clone()
        };
        assert!(matches!(
            zero_timeout.validate(),
            Err(TransportError::InvalidLimits(_))
        ));

        let zero_write_timeout = HardenedUnixListenerConfig {
            write_timeout: Duration::ZERO,
            ..base
        };
        assert!(matches!(
            zero_write_timeout.validate(),
            Err(TransportError::InvalidLimits(_))
        ));
    }

    #[tokio::test]
    async fn hardened_listener_enforces_0600_peercred_semaphore_and_timeout() {
        let my_uid = current_effective_uid();
        let other_uid = if my_uid == u32::MAX {
            my_uid - 1
        } else {
            my_uid + 1
        };

        // 1. Rejeita UID não autorizado via SO_PEERCRED.
        let unauth_sock = temp_socket_path("unauth");
        let unauth_listener = HardenedUnixListener::bind(
            &unauth_sock,
            HardenedUnixListenerConfig {
                socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
                allowed_peer_uids: vec![other_uid],
                max_concurrent_connections: 4,
                read_timeout: Duration::from_millis(150),
                write_timeout: DEFAULT_UDS_WRITE_TIMEOUT,
            },
        )
        .expect("bind listener com UID distinto");
        let mode = std::fs::metadata(&unauth_sock)
            .expect("metadados do socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let (tx_unauth, rx_unauth) = tokio::sync::oneshot::channel::<()>();
        let unauth_task = tokio::spawn(async move {
            unauth_listener
                .serve_with_shutdown(
                    async move {
                        let _ = rx_unauth.await;
                    },
                    |conn| async move {
                        let (_r, mut w, _g) = conn.into_split();
                        let _ = w.write_all(b"OK\n").await;
                    },
                )
                .await
        });

        let mut client = UnixStream::connect(&unauth_sock)
            .await
            .expect("conectar ao socket não autorizado");
        let mut resp = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut resp))
            .await
            .expect("peer não autorizado deve ser encerrado rapidamente")
            .expect("ler EOF de rejeição");
        assert_eq!(n, 0, "peer não autorizado não pode receber dados");
        let _ = tx_unauth.send(());
        let _ = unauth_task.await;

        // 2. Aplica semáforo (max_concurrent_connections = 1) e read_timeout.
        let auth_sock = temp_socket_path("auth");
        let auth_listener = HardenedUnixListener::bind(
            &auth_sock,
            HardenedUnixListenerConfig {
                socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
                allowed_peer_uids: vec![my_uid],
                max_concurrent_connections: 1,
                read_timeout: Duration::from_millis(120),
                write_timeout: Duration::from_millis(120),
            },
        )
        .expect("bind listener autorizado");

        let (tx_auth, rx_auth) = tokio::sync::oneshot::channel::<()>();
        let auth_task = tokio::spawn(async move {
            auth_listener
                .serve_with_shutdown(
                    async move {
                        let _ = rx_auth.await;
                    },
                    |conn| async move {
                        let (r, mut w, guard) = conn.into_split();
                        let mut reader = BufReader::new(r);
                        let mut line = Vec::new();
                        if let Ok(n) = guard.read_frame_line(&mut reader, &mut line, 1024).await {
                            if n > 0 {
                                let _ = guard.write_line(&mut w, b"PONG\n").await;
                            }
                        }
                    },
                )
                .await
        });

        // Cliente lento segura o único slot do semáforo sem enviar '\n'.
        let mut slow = UnixStream::connect(&auth_sock)
            .await
            .expect("conectar cliente lento");
        slow.write_all(b"partial-without-newline")
            .await
            .expect("escrever quadro parcial");
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Segunda conexão simultânea deve ser rejeitada pelo semáforo (EOF ou ConnectionReset).
        let mut overflow = UnixStream::connect(&auth_sock)
            .await
            .expect("conectar cliente excedente");
        let _ = overflow.write_all(b"PING\n").await;
        let mut overflow_resp = Vec::new();
        let overflow_res = tokio::time::timeout(
            Duration::from_secs(1),
            overflow.read_to_end(&mut overflow_resp),
        )
        .await
        .expect("cliente excedente deve ser rejeitado sem travar");
        assert!(
            matches!(overflow_res, Ok(0))
                || matches!(
                    overflow_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "cliente excedente acima do semáforo deve ser encerrado fail-closed, obtido: {overflow_res:?}"
        );
        assert!(
            overflow_resp.is_empty(),
            "cliente excedente não pode receber dados"
        );

        // Cliente lento deve sofrer despejo pelo read_timeout e liberar o semáforo.
        let mut slow_resp = Vec::new();
        let slow_res =
            tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut slow_resp))
                .await
                .expect("cliente lento deve ser encerrado pelo read_timeout");
        assert!(
            matches!(slow_res, Ok(0))
                || matches!(
                    slow_res.as_ref().err().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
                ),
            "cliente lento deve ser encerrado pelo read_timeout, obtido: {slow_res:?}"
        );
        assert!(slow_resp.is_empty());

        // Após liberação do semáforo, cliente legítimo recebe resposta normalmente.
        let mut good = UnixStream::connect(&auth_sock)
            .await
            .expect("conectar cliente legítimo");
        good.write_all(b"PING\n")
            .await
            .expect("escrever cliente legítimo");
        let mut good_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), good.read_to_end(&mut good_resp))
            .await
            .expect("cliente legítimo deve responder dentro do prazo")
            .expect("ler resposta do cliente legítimo");
        assert_eq!(good_resp, b"PONG\n");

        let _ = tx_auth.send(());
        let _ = auth_task.await;
    }

    #[tokio::test]
    async fn hardened_connection_guard_write_line_times_out_on_slow_reader_and_releases_permit() {
        let sock = temp_socket_path("write-timeout");
        let listener = HardenedUnixListener::bind(
            &sock,
            HardenedUnixListenerConfig {
                socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
                allowed_peer_uids: vec![current_effective_uid()],
                max_concurrent_connections: 1,
                read_timeout: Duration::from_millis(150),
                write_timeout: Duration::from_millis(50),
            },
        )
        .expect("bind listener para teste de write_timeout");

        assert_eq!(listener.available_connection_permits(), 1);
        let _client = UnixStream::connect(&sock)
            .await
            .expect("conectar peer para adquirir permit");
        let conn = listener.accept().await.expect("aceitar conexão autorizada");
        assert_eq!(conn.write_timeout(), Duration::from_millis(50));
        assert_eq!(listener.available_connection_permits(), 0);

        let (_r, _w, guard) = conn.into_split();
        let (mut writer, _stalled_reader) = tokio::io::duplex(32);
        let payload = vec![b'X'; 256];
        let err = guard
            .write_line(&mut writer, &payload)
            .await
            .expect_err("write_line deve expirar fail-closed sob leitor lento");
        assert_eq!(err, TransportError::WriteTimeout { timeout_ms: 50 });

        drop(guard);
        assert_eq!(
            listener.available_connection_permits(),
            1,
            "descarte do HardenedConnectionGuard após WriteTimeout deve liberar o permit"
        );
    }
}
