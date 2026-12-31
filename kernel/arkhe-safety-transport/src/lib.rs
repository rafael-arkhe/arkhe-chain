#![forbid(unsafe_code)]
//! Transporte compartilhado do plano de segurança único do Arkhe (`CG-1`, `CG-3`, `CG-6`, `CG-7`).
//!
//! Encapsula:
//! - Binding de socket Unix restrito a `0o600` com verificação pós-binding fail-closed.
//! - Extração e validação estrita de credenciais `SO_PEERCRED` (rejeitando UIDs desconhecidos).
//! - Carregamento obrigatório de `SigningKey` e verificação obrigatória de `VerifyingKey` Ed25519.

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use std::io::BufRead;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::AsyncBufRead;
use tokio::sync::Semaphore;

/// Limite padrão de clientes simultâneos aceitos por um servidor UDS do plano de segurança.
pub const DEFAULT_UDS_MAX_CONCURRENT_CLIENTS: usize = 64;

/// Timeout padrão de leitura ociosa por linha NDJSON em conexões UDS.
pub const DEFAULT_UDS_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Cria e vincula um [`tokio::net::UnixListener`] com permissão estrita `0o600`.
///
/// Se a aplicação ou verificação da permissão `0o600` falhar, remove o socket e retorna erro.
#[cfg(unix)]
pub fn bind_restricted_unix_listener(
    socket_path: &Path,
) -> Result<tokio::net::UnixListener, TransportError> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                TransportError::Io(format!(
                    "falha ao criar diretório do socket {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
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

    let meta = std::fs::metadata(socket_path).map_err(|e| {
        let _ = std::fs::remove_file(socket_path);
        TransportError::Io(format!(
            "falha ao verificar metadados de {}: {e}",
            socket_path.display()
        ))
    })?;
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
    let _ = (reader, line_buf, max_line_bytes, timeout);
    Err(TransportError::Io(
        "read_strict_json_line_with_timeout ainda não implementado (contrato Commit 1)".into(),
    ))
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
    let _ = (reader, line_buf, max_line_bytes, timeout);
    Err(TransportError::Io(
        "read_strict_json_line_std ainda não implementado (contrato Commit 1)".into(),
    ))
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
}
