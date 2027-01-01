#![forbid(unsafe_code)]
//! Transporte compartilhado do plano de segurança único do Arkhe (`CG-1`, `CG-3`, `CG-6`, `CG-7`).
//!
//! Encapsula:
//! - Binding de socket Unix restrito a `0o600` com verificação pós-binding fail-closed.
//! - Extração e validação estrita de credenciais `SO_PEERCRED` (rejeitando UIDs desconhecidos).
//! - Carregamento obrigatório de `SigningKey` e verificação obrigatória de `VerifyingKey` Ed25519.

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use std::io::{BufRead, ErrorKind, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

pub mod hardened_listener;
#[cfg(unix)]
pub use hardened_listener::{current_effective_uid, HardenedUnixConnection};
pub use hardened_listener::{
    HardenedConnectionGuard, HardenedUnixListener, HardenedUnixListenerConfig,
    DEFAULT_HARDENED_SOCKET_MODE,
};

/// Limite padrão de clientes simultâneos aceitos por um servidor UDS do plano de segurança.
pub const DEFAULT_UDS_MAX_CONCURRENT_CLIENTS: usize = 64;

/// Timeout padrão de leitura ociosa por linha NDJSON em conexões UDS.
pub const DEFAULT_UDS_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão de escrita (incluindo `flush`) por linha NDJSON em conexões UDS.
pub const DEFAULT_UDS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Limite padrão de bytes por linha NDJSON em conexões UDS (64 KiB).
pub const DEFAULT_UDS_MAX_LINE_BYTES: usize = 64 * 1024;

/// Limites operacionais fail-closed para servidores e leitores IPC sobre Unix Domain Socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdsServerLimits {
    /// Número máximo de clientes UDS simultâneos atendidos pelo servidor (semáforo).
    pub max_concurrent_clients: usize,
    /// Tempo máximo de espera (ocioso/leitura) para conclusão de uma linha NDJSON delimitada por `\n`.
    pub idle_read_timeout: Duration,
    /// Limite máximo de bytes por linha NDJSON (incluindo delimitador `\n`).
    pub max_line_bytes: usize,
}

impl Default for UdsServerLimits {
    fn default() -> Self {
        Self {
            max_concurrent_clients: DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
            idle_read_timeout: DEFAULT_UDS_IDLE_READ_TIMEOUT,
            max_line_bytes: DEFAULT_UDS_MAX_LINE_BYTES,
        }
    }
}

impl UdsServerLimits {
    /// Valida fail-closed os limites configurados para o servidor UDS.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_concurrent_clients == 0 {
            return Err(TransportError::InvalidLimits(
                "max_concurrent_clients deve ser maior que zero".into(),
            ));
        }
        if self.idle_read_timeout.is_zero() {
            return Err(TransportError::InvalidLimits(
                "idle_read_timeout deve ser maior que zero".into(),
            ));
        }
        if self.max_line_bytes == 0
            || self.max_line_bytes > arkhe_safety_protocol::MAX_CANONICAL_LINE_BYTES
        {
            return Err(TransportError::InvalidLimits(format!(
                "max_line_bytes deve estar entre 1 e {} bytes (recebido {})",
                arkhe_safety_protocol::MAX_CANONICAL_LINE_BYTES,
                self.max_line_bytes
            )));
        }
        Ok(())
    }

    /// Constrói o semáforo de controle de concorrência validando os limites fail-closed.
    pub fn connection_semaphore(&self) -> Result<Arc<Semaphore>, TransportError> {
        self.validate()?;
        Ok(Arc::new(Semaphore::new(self.max_concurrent_clients)))
    }
}

/// Erros fail-closed da camada compartilhada de transporte e credenciais do plano de segurança.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("erro de I/O no transporte do plano de segurança: {0}")]
    Io(String),
    #[error("permissões inseguras no socket {path}: esperado 0o600, obtido 0o{mode:03o}")]
    SocketPermissions { path: String, mode: u32 },
    #[error("credenciais SO_PEERCRED indisponíveis: {0}")]
    PeerCredUnavailable(String),
    #[error("UID de peer não autorizado via SO_PEERCRED: {uid}")]
    UnauthorizedPeerUid { uid: u32 },
    #[error("política de UIDs SO_PEERCRED vazia: ao menos arkhe_uids ou operator_uids deve ser configurado")]
    EmptyUidPolicy,
    #[error("chave privada Ed25519 obrigatória não configurada")]
    MissingSigningKey,
    #[error("chave pública Ed25519 obrigatória não configurada")]
    MissingVerifyingKey,
    #[error("hexadecimal de chave Ed25519 inválido: {0}")]
    InvalidKeyHex(String),
    #[error("tamanho de chave Ed25519 inválido: esperado {expected} bytes, obtido {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("chave pública Ed25519 inválida: {0}")]
    InvalidEd25519Key(String),
    #[error("transporte Unix SO_PEERCRED não suportado nesta plataforma")]
    UnsupportedPlatform,
    #[error("limites UDS inválidos: {0}")]
    InvalidLimits(String),
    #[error("timeout de leitura UDS após {timeout_ms} ms")]
    ReadTimeout { timeout_ms: u64 },
    #[error("timeout de escrita UDS após {timeout_ms} ms")]
    WriteTimeout { timeout_ms: u64 },
    #[error(
        "linha NDJSON excede limite máximo de {max_bytes} bytes ou não possui delimitador '\\n'"
    )]
    LineTooLargeOrUnterminated { max_bytes: usize },
    #[error("linha JSON inválida na fronteira UDS: {0}")]
    InvalidJsonLine(String),
    #[error("peer UDS desconectado: {0}")]
    Disconnected(String),
    #[error("limite máximo de {max_concurrent_clients} conexões UDS simultâneas atingido")]
    ConnectionLimitReached { max_concurrent_clients: usize },
}

/// Credenciais OS autenticadas pelo kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Papel de autoridade atribuído a um UID autenticado via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    ArkheGovernance,
    ExternalSafetyOperator,
}

/// Política explícita e fail-closed de autorização de UIDs via `SO_PEERCRED`.
///
/// Qualquer UID ausente tanto de `arkhe_uids` quanto de `operator_uids` é rejeitado.
/// Se um UID aparecer em ambas as listas, `ArkheGovernance` tem precedência (`CG-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerUidPolicy {
    arkhe_uids: Vec<u32>,
    operator_uids: Vec<u32>,
}

impl PeerUidPolicy {
    /// Cria uma política explícita de UIDs, falhando fechado se ambas as listas estiverem vazias.
    pub fn new(arkhe_uids: Vec<u32>, operator_uids: Vec<u32>) -> Result<Self, TransportError> {
        if arkhe_uids.is_empty() && operator_uids.is_empty() {
            return Err(TransportError::EmptyUidPolicy);
        }
        Ok(Self {
            arkhe_uids,
            operator_uids,
        })
    }

    pub fn arkhe_uids(&self) -> &[u32] {
        &self.arkhe_uids
    }

    pub fn operator_uids(&self) -> &[u32] {
        &self.operator_uids
    }

    /// Classifica um UID autenticado via `SO_PEERCRED`, rejeitando UIDs desconhecidos.
    pub fn classify(&self, uid: u32) -> Result<PeerRole, TransportError> {
        if self.arkhe_uids.contains(&uid) {
            Ok(PeerRole::ArkheGovernance)
        } else if self.operator_uids.contains(&uid) {
            Ok(PeerRole::ExternalSafetyOperator)
        } else {
            Err(TransportError::UnauthorizedPeerUid { uid })
        }
    }

    /// Retorna `true` apenas se o UID pertence explicitamente à lista de governança ou operadores.
    pub fn is_authorized(&self, uid: u32) -> bool {
        self.classify(uid).is_ok()
    }
}

/// Decodifica uma seed Ed25519 de 32 bytes em hexadecimal para [`SigningKey`].
pub fn parse_signing_key_hex(raw: &str) -> Result<SigningKey, TransportError> {
    let bytes =
        hex::decode(raw.trim()).map_err(|e| TransportError::InvalidKeyHex(e.to_string()))?;
    let actual = bytes.len();
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TransportError::InvalidKeyLength {
            expected: 32,
            actual,
        })?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Decodifica uma chave pública Ed25519 de 32 bytes em hexadecimal para [`VerifyingKey`].
pub fn parse_verifying_key_hex(raw: &str) -> Result<VerifyingKey, TransportError> {
    let bytes =
        hex::decode(raw.trim()).map_err(|e| TransportError::InvalidKeyHex(e.to_string()))?;
    let actual = bytes.len();
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TransportError::InvalidKeyLength {
            expected: 32,
            actual,
        })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| TransportError::InvalidEd25519Key(e.to_string()))
}

/// Carrega obrigatoriamente uma [`SigningKey`] Ed25519 a partir de CLI ou variáveis de ambiente.
///
/// Falha fechado com [`TransportError::MissingSigningKey`] caso nenhuma fonte válida seja fornecida;
/// nunca recorre a chaves fixas nem gera chaves efêmeras silenciosamente.
pub fn load_required_signing_key(
    hex_arg: Option<&str>,
    file_arg: Option<&Path>,
    env_hex_var: &str,
    env_file_var: &str,
) -> Result<SigningKey, TransportError> {
    if let Some(hex_str) = hex_arg.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_signing_key_hex(hex_str);
    }
    if let Some(path) = file_arg {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            TransportError::Io(format!(
                "falha ao ler arquivo de chave {}: {e}",
                path.display()
            ))
        })?;
        return parse_signing_key_hex(&raw);
    }
    if let Ok(env_hex) = std::env::var(env_hex_var) {
        if !env_hex.trim().is_empty() {
            return parse_signing_key_hex(&env_hex);
        }
    }
    if let Ok(env_file) = std::env::var(env_file_var) {
        let trimmed = env_file.trim();
        if !trimmed.is_empty() {
            let raw = std::fs::read_to_string(trimmed).map_err(|e| {
                TransportError::Io(format!("falha ao ler {env_file_var} ({trimmed}): {e}"))
            })?;
            return parse_signing_key_hex(&raw);
        }
    }
    Err(TransportError::MissingSigningKey)
}

/// Carrega obrigatoriamente uma [`VerifyingKey`] Ed25519 a partir de CLI ou variáveis de ambiente.
pub fn load_required_verifying_key(
    hex_arg: Option<&str>,
    file_arg: Option<&Path>,
    env_hex_var: &str,
    env_file_var: &str,
) -> Result<VerifyingKey, TransportError> {
    if let Some(hex_str) = hex_arg.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_verifying_key_hex(hex_str);
    }
    if let Some(path) = file_arg {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            TransportError::Io(format!(
                "falha ao ler arquivo de chave pública {}: {e}",
                path.display()
            ))
        })?;
        return parse_verifying_key_hex(&raw);
    }
    if let Ok(env_hex) = std::env::var(env_hex_var) {
        if !env_hex.trim().is_empty() {
            return parse_verifying_key_hex(&env_hex);
        }
    }
    if let Ok(env_file) = std::env::var(env_file_var) {
        let trimmed = env_file.trim();
        if !trimmed.is_empty() {
            let raw = std::fs::read_to_string(trimmed).map_err(|e| {
                TransportError::Io(format!("falha ao ler {env_file_var} ({trimmed}): {e}"))
            })?;
            return parse_verifying_key_hex(&raw);
        }
    }
    Err(TransportError::MissingVerifyingKey)
}

/// Exige a presença de uma [`VerifyingKey`] Ed25519 para validação de recibos (fail-closed).
pub fn require_verifying_key(
    verifying_key: Option<&VerifyingKey>,
) -> Result<&VerifyingKey, TransportError> {
    verifying_key.ok_or(TransportError::MissingVerifyingKey)
}

/// Cria e vincula um [`tokio::net::UnixListener`] com permissão estrita `0o700` no diretório
/// pai dedicado (não-sticky), proteção anti-symlink fail-closed e permissão `0o600` no socket.
///
/// Se qualquer verificação anti-symlink ou de permissão `0o700`/`0o600` falhar, remove o socket
/// recém-criado e retorna erro.
#[cfg(unix)]
pub fn bind_restricted_unix_listener(
    socket_path: &Path,
) -> Result<tokio::net::UnixListener, TransportError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(parent_meta) => {
                    if parent_meta.file_type().is_symlink() {
                        return Err(TransportError::Io(format!(
                            "diretório pai do socket Unix {} é um symlink (rejeitado fail-closed)",
                            parent.display()
                        )));
                    }
                    if !parent_meta.is_dir() {
                        return Err(TransportError::Io(format!(
                            "diretório pai do socket Unix {} não é um diretório",
                            parent.display()
                        )));
                    }
                    let full_mode = parent_meta.permissions().mode() & 0o7777;
                    if (full_mode & 0o1000) == 0 && parent_meta.uid() == current_effective_uid() {
                        if (full_mode & 0o777) != 0o700 {
                            std::fs::set_permissions(
                                parent,
                                std::fs::Permissions::from_mode(0o700),
                            )
                            .map_err(|e| {
                                TransportError::Io(format!(
                                    "falha ao restringir permissões 0o700 em {}: {e}",
                                    parent.display()
                                ))
                            })?;
                        }
                        let verified = std::fs::symlink_metadata(parent).map_err(|e| {
                            TransportError::Io(format!(
                                "falha ao verificar metadados de {}: {e}",
                                parent.display()
                            ))
                        })?;
                        if verified.file_type().is_symlink()
                            || (verified.permissions().mode() & 0o777) != 0o700
                        {
                            return Err(TransportError::Io(format!(
                                "diretório pai do socket Unix {} não atende 0o700 anti-symlink",
                                parent.display()
                            )));
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true).mode(0o700);
                    builder.create(parent).map_err(|err| {
                        TransportError::Io(format!(
                            "falha ao criar diretório do socket {}: {err}",
                            parent.display()
                        ))
                    })?;
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|err| {
                            TransportError::Io(format!(
                                "falha ao restringir permissões 0o700 em {}: {err}",
                                parent.display()
                            ))
                        })?;
                    let verified = std::fs::symlink_metadata(parent).map_err(|err| {
                        TransportError::Io(format!(
                            "falha ao verificar metadados de {}: {err}",
                            parent.display()
                        ))
                    })?;
                    if verified.file_type().is_symlink()
                        || (verified.permissions().mode() & 0o777) != 0o700
                    {
                        return Err(TransportError::Io(format!(
                            "diretório pai do socket Unix {} não atende 0o700 anti-symlink",
                            parent.display()
                        )));
                    }
                }
                Err(e) => {
                    return Err(TransportError::Io(format!(
                        "falha ao inspecionar diretório pai do socket {}: {e}",
                        parent.display()
                    )));
                }
            }
        }
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;

            if meta.file_type().is_symlink() {
                return Err(TransportError::Io(format!(
                    "caminho do socket Unix {} é um symlink (rejeitado fail-closed)",
                    socket_path.display()
                )));
            }
            if !meta.file_type().is_socket() {
                return Err(TransportError::Io(format!(
                    "caminho {} já existe e não é um socket Unix (recusado remover fail-closed)",
                    socket_path.display()
                )));
            }
            std::fs::remove_file(socket_path).map_err(|e| {
                TransportError::Io(format!(
                    "falha ao remover socket Unix anterior {}: {e}",
                    socket_path.display()
                ))
            })?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TransportError::Io(format!(
                "falha ao inspecionar caminho do socket Unix {}: {e}",
                socket_path.display()
            )));
        }
    }

    let listener = tokio::net::UnixListener::bind(socket_path).map_err(|e| {
        TransportError::Io(format!(
            "falha ao vincular socket Unix {}: {e}",
            socket_path.display()
        ))
    })?;

    if let Err(e) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(socket_path);
        return Err(TransportError::Io(format!(
            "falha ao restringir permissões 0o600 em {}: {e}",
            socket_path.display()
        )));
    }

    let meta = std::fs::symlink_metadata(socket_path).map_err(|e| {
        let _ = std::fs::remove_file(socket_path);
        TransportError::Io(format!(
            "falha ao verificar metadados de {}: {e}",
            socket_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        let _ = std::fs::remove_file(socket_path);
        return Err(TransportError::Io(format!(
            "caminho do socket Unix {} tornou-se symlink pós-bind (rejeitado fail-closed)",
            socket_path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        let _ = std::fs::remove_file(socket_path);
        return Err(TransportError::SocketPermissions {
            path: socket_path.display().to_string(),
            mode,
        });
    }

    Ok(listener)
}

/// Extrai credenciais autenticadas via `SO_PEERCRED` de uma conexão Unix.
#[cfg(unix)]
pub fn read_peer_credentials(
    stream: &tokio::net::UnixStream,
) -> Result<PeerCredentials, TransportError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| TransportError::PeerCredUnavailable(e.to_string()))?;
    Ok(PeerCredentials {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    })
}

/// Extrai credenciais autenticadas via `SO_PEERCRED` de um [`std::os::unix::net::UnixStream`]
/// síncrono, sem exigir um runtime Tokio ativo.
#[cfg(unix)]
pub fn read_std_peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> Result<PeerCredentials, TransportError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let cred = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|e| TransportError::PeerCredUnavailable(e.to_string()))?;
        Ok(PeerCredentials {
            uid: cred.uid.as_raw(),
            gid: cred.gid.as_raw(),
            pid: Some(cred.pid.as_raw_nonzero().get()),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
        Err(TransportError::UnsupportedPlatform)
    }
}

fn validate_read_bounds(max_line_bytes: usize, timeout: Duration) -> Result<(), TransportError> {
    if timeout.is_zero() {
        return Err(TransportError::InvalidLimits(
            "timeout de leitura UDS deve ser maior que zero".into(),
        ));
    }
    if max_line_bytes == 0 || max_line_bytes > arkhe_safety_protocol::MAX_CANONICAL_LINE_BYTES {
        return Err(TransportError::InvalidLimits(format!(
            "max_line_bytes deve estar entre 1 e {} bytes (recebido {max_line_bytes})",
            arkhe_safety_protocol::MAX_CANONICAL_LINE_BYTES
        )));
    }
    Ok(())
}

pub(crate) fn classify_io_error(err: std::io::Error, timeout: Duration) -> TransportError {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => TransportError::ReadTimeout {
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        },
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionRefused
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => TransportError::Disconnected(err.to_string()),
        _ => TransportError::Io(err.to_string()),
    }
}

pub(crate) fn classify_write_io_error(err: std::io::Error, timeout: Duration) -> TransportError {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => TransportError::WriteTimeout {
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        },
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionRefused
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => TransportError::Disconnected(err.to_string()),
        _ => TransportError::Io(err.to_string()),
    }
}

/// Escreve integralmente `payload` e executa `flush` em um escritor assíncrono UDS dentro de
/// `timeout` (fail-closed), retornando [`TransportError::WriteTimeout`] caso um peer lento não
/// drene a leitura antes do vencimento.
pub async fn write_strict_line_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    timeout: Duration,
) -> Result<(), TransportError> {
    if timeout.is_zero() {
        return Err(TransportError::InvalidLimits(
            "timeout de escrita UDS deve ser maior que zero".into(),
        ));
    }
    match tokio::time::timeout(timeout, async {
        writer.write_all(payload).await?;
        writer.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(classify_write_io_error(err, timeout)),
        Err(_elapsed) => Err(TransportError::WriteTimeout {
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        }),
    }
}

/// Lê e decodifica estritamente uma única linha JSON delimitada por `\n` em leitor assíncrono,
/// aplicando teto de bytes (`max_line_bytes`), timeout de leitura (`timeout`) e rejeição
/// fail-closed de chaves JSON duplicadas via [`arkhe_safety_protocol::decode_json_line`].
///
/// - Retorna `Ok(None)` em EOF limpo antes de qualquer byte do próximo frame.
/// - Retorna `Err(TransportError::ReadTimeout)` se `timeout` expirar antes do `\n`.
/// - Retorna `Err(TransportError::LineTooLargeOrUnterminated)` se o frame exceder `max_line_bytes`
///   ou terminar em EOF sem delimitador `\n`.
/// - Retorna `Err(TransportError::InvalidJsonLine)` para JSON malformado, vazio, com chaves
///   duplicadas ou campos desconhecidos (quando o tipo `T` declara `#[serde(deny_unknown_fields)]`).
pub async fn read_strict_json_line_with_timeout<R, T>(
    reader: &mut R,
    line_buf: &mut String,
    max_line_bytes: usize,
    timeout: Duration,
) -> Result<Option<T>, TransportError>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    validate_read_bounds(max_line_bytes, timeout)?;
    line_buf.clear();
    let limit = (max_line_bytes as u64).saturating_add(1);
    let read_res = tokio::time::timeout(timeout, reader.take(limit).read_line(line_buf)).await;
    match read_res {
        Err(_elapsed) => {
            line_buf.clear();
            Err(TransportError::ReadTimeout {
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            })
        }
        Ok(Err(err)) => {
            line_buf.clear();
            Err(classify_io_error(err, timeout))
        }
        Ok(Ok(0)) => Ok(None),
        Ok(Ok(bytes_read)) => {
            if bytes_read > max_line_bytes || !line_buf.ends_with('\n') {
                line_buf.clear();
                return Err(TransportError::LineTooLargeOrUnterminated {
                    max_bytes: max_line_bytes,
                });
            }
            arkhe_safety_protocol::decode_json_line::<T>(line_buf)
                .map(Some)
                .map_err(|e| TransportError::InvalidJsonLine(e.to_string()))
        }
    }
}

/// Lê e decodifica estritamente uma única linha JSON delimitada por `\n` em leitor síncrono
/// (ex.: [`std::os::unix::net::UnixStream`] com `read_timeout` configurado), aplicando teto de
/// bytes (`max_line_bytes`) e rejeição fail-closed de chaves JSON duplicadas via
/// [`arkhe_safety_protocol::decode_json_line`].
pub fn read_strict_json_line_std<R, T>(
    reader: &mut R,
    line_buf: &mut String,
    max_line_bytes: usize,
    timeout: Duration,
) -> Result<Option<T>, TransportError>
where
    R: BufRead,
    T: DeserializeOwned,
{
    validate_read_bounds(max_line_bytes, timeout)?;
    line_buf.clear();
    let limit = (max_line_bytes as u64).saturating_add(1);
    match reader.by_ref().take(limit).read_line(line_buf) {
        Ok(0) => Ok(None),
        Ok(bytes_read) => {
            if bytes_read > max_line_bytes || !line_buf.ends_with('\n') {
                line_buf.clear();
                return Err(TransportError::LineTooLargeOrUnterminated {
                    max_bytes: max_line_bytes,
                });
            }
            arkhe_safety_protocol::decode_json_line::<T>(line_buf)
                .map(Some)
                .map_err(|e| TransportError::InvalidJsonLine(e.to_string()))
        }
        Err(err) => {
            line_buf.clear();
            Err(classify_io_error(err, timeout))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_uid_policy_rejects_empty_and_unknown_uids() {
        assert_eq!(
            PeerUidPolicy::new(vec![], vec![]),
            Err(TransportError::EmptyUidPolicy)
        );
        let policy = PeerUidPolicy::new(vec![1000], vec![2000]).unwrap();
        assert_eq!(policy.classify(1000), Ok(PeerRole::ArkheGovernance));
        assert_eq!(policy.classify(2000), Ok(PeerRole::ExternalSafetyOperator));
        assert_eq!(
            policy.classify(9999),
            Err(TransportError::UnauthorizedPeerUid { uid: 9999 })
        );
        assert!(!policy.is_authorized(9999));

        // Arkhe UID takes precedence over operator UID (CG-3 fail-closed).
        let overlap = PeerUidPolicy::new(vec![1000], vec![1000]).unwrap();
        assert_eq!(overlap.classify(1000), Ok(PeerRole::ArkheGovernance));
    }

    #[test]
    fn required_key_loaders_fail_closed_when_missing() {
        assert_eq!(
            load_required_signing_key(
                None,
                None,
                "ARKHE_TEST_MISSING_SIGNING_KEY_HEX",
                "ARKHE_TEST_MISSING_SIGNING_KEY_FILE"
            ),
            Err(TransportError::MissingSigningKey)
        );
        assert_eq!(
            load_required_verifying_key(
                None,
                None,
                "ARKHE_TEST_MISSING_VERIFYING_KEY_HEX",
                "ARKHE_TEST_MISSING_VERIFYING_KEY_FILE"
            ),
            Err(TransportError::MissingVerifyingKey)
        );
        assert_eq!(
            require_verifying_key(None),
            Err(TransportError::MissingVerifyingKey)
        );
    }

    #[test]
    fn parse_signing_and_verifying_keys_roundtrip() {
        let seed_hex = hex::encode([0x42u8; 32]);
        let sk = parse_signing_key_hex(&seed_hex).unwrap();
        let vk_hex = hex::encode(sk.verifying_key().as_bytes());
        let vk = parse_verifying_key_hex(&vk_hex).unwrap();
        assert_eq!(vk, sk.verifying_key());
        assert_eq!(require_verifying_key(Some(&vk)), Ok(&vk));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restricted_unix_listener_enforces_0600_and_reads_peercred() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "arkhe-safety-transport-test-{}",
            std::process::id()
        ));
        let sock = dir.join("gateway.sock");
        let listener = bind_restricted_unix_listener(&sock).unwrap();

        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let connect_sock = sock.clone();
        let client_task = tokio::spawn(async move {
            tokio::net::UnixStream::connect(&connect_sock)
                .await
                .unwrap()
        });
        let (server_stream, _) = listener.accept().await.unwrap();
        let _client_stream = client_task.await.unwrap();

        let creds = read_peer_credentials(&server_stream).unwrap();
        assert!(creds.pid.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_std_peer_credentials_succeeds_without_tokio_runtime() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let creds = read_std_peer_credentials(&a).unwrap();
        assert_eq!(creds.pid, Some(std::process::id() as i32));
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StrictSampleFrame {
        seq: u64,
    }

    #[test]
    fn uds_server_limits_validate_and_build_semaphore_fail_closed() {
        let default_limits = UdsServerLimits::default();
        let sem = default_limits.connection_semaphore().unwrap();
        assert_eq!(sem.available_permits(), DEFAULT_UDS_MAX_CONCURRENT_CLIENTS);

        let zero_clients = UdsServerLimits {
            max_concurrent_clients: 0,
            ..default_limits
        };
        assert!(matches!(
            zero_clients.connection_semaphore(),
            Err(TransportError::InvalidLimits(_))
        ));

        let zero_timeout = UdsServerLimits {
            idle_read_timeout: Duration::ZERO,
            ..default_limits
        };
        assert!(matches!(
            zero_timeout.validate(),
            Err(TransportError::InvalidLimits(_))
        ));

        let zero_line = UdsServerLimits {
            max_line_bytes: 0,
            ..default_limits
        };
        assert!(matches!(
            zero_line.validate(),
            Err(TransportError::InvalidLimits(_))
        ));
    }

    #[tokio::test]
    async fn read_strict_json_line_with_timeout_enforces_bounds_timeout_and_duplicate_keys() {
        use tokio::io::{AsyncWriteExt, BufReader};

        let mut buf = String::new();

        // 1. Frame válido + EOF limpo.
        let (mut writer, reader_half) = tokio::io::duplex(256);
        writer.write_all(b"{\"seq\":42}\n").await.unwrap();
        drop(writer);
        let mut reader = BufReader::new(reader_half);
        let parsed: Option<StrictSampleFrame> =
            read_strict_json_line_with_timeout(&mut reader, &mut buf, 128, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(parsed, Some(StrictSampleFrame { seq: 42 }));
        let eof: Option<StrictSampleFrame> =
            read_strict_json_line_with_timeout(&mut reader, &mut buf, 128, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(eof, None);

        // 2. Chave JSON duplicada falha fechado via decode_json_line.
        let (mut writer, reader_half) = tokio::io::duplex(256);
        writer.write_all(b"{\"seq\":1,\"seq\":2}\n").await.unwrap();
        drop(writer);
        let mut reader = BufReader::new(reader_half);
        let dup_err = read_strict_json_line_with_timeout::<_, StrictSampleFrame>(
            &mut reader,
            &mut buf,
            128,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&dup_err, TransportError::InvalidJsonLine(msg) if msg.contains("chave JSON duplicada")),
            "esperado InvalidJsonLine por chave duplicada, obtido: {dup_err:?}"
        );

        // 3. Campo desconhecido falha fechado com deny_unknown_fields.
        let (mut writer, reader_half) = tokio::io::duplex(256);
        writer
            .write_all(b"{\"seq\":1,\"extra\":true}\n")
            .await
            .unwrap();
        drop(writer);
        let mut reader = BufReader::new(reader_half);
        let unknown_err = read_strict_json_line_with_timeout::<_, StrictSampleFrame>(
            &mut reader,
            &mut buf,
            128,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(unknown_err, TransportError::InvalidJsonLine(_)));

        // 4. Linha acima de max_line_bytes falha fechado.
        let (mut writer, reader_half) = tokio::io::duplex(256);
        writer
            .write_all(b"{\"seq\":1234567890123456789}\n")
            .await
            .unwrap();
        drop(writer);
        let mut reader = BufReader::new(reader_half);
        let over_err = read_strict_json_line_with_timeout::<_, StrictSampleFrame>(
            &mut reader,
            &mut buf,
            8,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(
            over_err,
            TransportError::LineTooLargeOrUnterminated { max_bytes: 8 }
        );

        // 5. Timeout de leitura ociosa sem `\n` retorna ReadTimeout.
        let (_writer_held_open, reader_half) = tokio::io::duplex(256);
        let mut reader = BufReader::new(reader_half);
        let timeout_err = read_strict_json_line_with_timeout::<_, StrictSampleFrame>(
            &mut reader,
            &mut buf,
            128,
            Duration::from_millis(30),
        )
        .await
        .unwrap_err();
        assert!(matches!(timeout_err, TransportError::ReadTimeout { .. }));
    }

    #[test]
    fn read_strict_json_line_std_rejects_duplicate_keys_and_oversized_lines() {
        let mut buf = String::new();
        let mut ok_reader = std::io::Cursor::new(b"{\"seq\":7}\n".as_slice());
        let parsed: Option<StrictSampleFrame> =
            read_strict_json_line_std(&mut ok_reader, &mut buf, 64, Duration::from_secs(1))
                .unwrap();
        assert_eq!(parsed, Some(StrictSampleFrame { seq: 7 }));

        let mut dup_reader = std::io::Cursor::new(b"{\"seq\":7,\"seq\":8}\n".as_slice());
        let dup_err = read_strict_json_line_std::<_, StrictSampleFrame>(
            &mut dup_reader,
            &mut buf,
            64,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            matches!(&dup_err, TransportError::InvalidJsonLine(msg) if msg.contains("chave JSON duplicada")),
            "esperado InvalidJsonLine por chave duplicada, obtido: {dup_err:?}"
        );

        let mut over_reader = std::io::Cursor::new(b"{\"seq\":1234567890}\n".as_slice());
        let over_err = read_strict_json_line_std::<_, StrictSampleFrame>(
            &mut over_reader,
            &mut buf,
            8,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(
            over_err,
            TransportError::LineTooLargeOrUnterminated { max_bytes: 8 }
        );
    }

    #[tokio::test]
    async fn write_strict_line_with_timeout_enforces_bounds_and_slow_reader_timeout() {
        // 1. Timeout zero falha fechado com InvalidLimits.
        let (mut writer, _reader) = tokio::io::duplex(64);
        let zero_err =
            write_strict_line_with_timeout(&mut writer, b"{\"ok\":true}\n", Duration::ZERO)
                .await
                .unwrap_err();
        assert!(matches!(zero_err, TransportError::InvalidLimits(_)));

        // 2. Escrita nominal com leitor drenando conclui com sucesso.
        let (mut writer, mut reader) = tokio::io::duplex(64);
        write_strict_line_with_timeout(&mut writer, b"{\"ok\":true}\n", DEFAULT_UDS_WRITE_TIMEOUT)
            .await
            .unwrap();
        let mut received = vec![0u8; 12];
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"{\"ok\":true}\n");

        // 3. Peer que não drena leitura acima da capacidade do buffer falha com WriteTimeout.
        let (mut writer, _stalled_reader) = tokio::io::duplex(64);
        let oversized = vec![b'x'; 256];
        let timeout_err =
            write_strict_line_with_timeout(&mut writer, &oversized, Duration::from_millis(30))
                .await
                .unwrap_err();
        assert_eq!(timeout_err, TransportError::WriteTimeout { timeout_ms: 30 });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restricted_unix_listener_enforces_0700_parent_and_rejects_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let base = std::env::temp_dir().join(format!(
            "arkhe-safety-transport-hardened-dir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);

        // 1. Diretório pai criado automaticamente recebe 0o700 e socket recebe 0o600.
        let sock_dir = base.join("dedicated");
        let sock_path = sock_dir.join("service.sock");
        let listener = bind_restricted_unix_listener(&sock_path)
            .expect("vincular socket em diretório dedicado");
        let dir_mode = std::fs::symlink_metadata(&sock_dir)
            .expect("metadados do diretório pai")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::symlink_metadata(&sock_path)
            .expect("metadados do socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
        drop(listener);

        // 2. Symlink no caminho do socket (inclusive pendente) é rejeitado fail-closed.
        let dangling_link = sock_dir.join("dangling.sock");
        symlink(sock_dir.join("nonexistent-target"), &dangling_link)
            .expect("criar symlink pendente");
        let err = bind_restricted_unix_listener(&dangling_link)
            .expect_err("symlink no socket deve ser rejeitado");
        assert!(
            matches!(&err, TransportError::Io(msg) if msg.contains("symlink")),
            "esperado erro anti-symlink, obtido: {err:?}"
        );

        // 3. Symlink no diretório pai é rejeitado fail-closed.
        let symlink_parent = base.join("parent-link");
        symlink(&sock_dir, &symlink_parent).expect("criar symlink de diretório pai");
        let err = bind_restricted_unix_listener(&symlink_parent.join("child.sock"))
            .expect_err("diretório pai symlink deve ser rejeitado");
        assert!(
            matches!(&err, TransportError::Io(msg) if msg.contains("symlink")),
            "esperado erro anti-symlink no diretório pai, obtido: {err:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
