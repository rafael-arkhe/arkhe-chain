//! Servidor e cliente IPC sobre Unix domain socket para o serviço verificador isolado.
//!
//! Protocolo JSON delimitado por nova linha (`NDJSON`). A chave privada Ed25519
//! nunca atravessa esta fronteira de IPC; somente a chave pública (`GetPublicKey`) e
//! pacotes assinados [`SignedConstitutionalAttestation`] são retornados.

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use arkhe_core::Digest32;
use arkhe_health::ipc::HealthIpcResponse;
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry};
use arkhe_kernel::SignedConstitutionalAttestation;
use arkhe_mmr::Mmr;
pub use arkhe_safety_transport::UdsServerLimits;
use arkhe_safety_transport::{
    HardenedUnixConnection, HardenedUnixListener, HardenedUnixListenerConfig, TransportError,
    DEFAULT_HARDENED_SOCKET_MODE,
};
use arkhe_tee::WindowClosingAlert;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::Semaphore,
    task::JoinSet,
};

use crate::evidential::{
    EvidentialIoEnvelope, PeerAuthPolicy, DEFAULT_HEALTH_TIMEOUT, DEFAULT_MAX_BLOCKING_OPS,
};
use crate::ledger::LedgerError;
use crate::verifier::{AttestationRequest, IsolatedAttestationService, VerifierError};

/// Limite máximo de tamanho de requisição IPC (1 MiB).
pub const MAX_IPC_LINE_BYTES: usize = 1_048_576;

/// Timeout padrão de leitura de uma linha IPC antes de encerrar a conexão em modo fail-closed.
pub const DEFAULT_IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão de escrita (incluindo `shutdown`) no transporte IPC Unix antes de falhar fechado.
pub const DEFAULT_IPC_WRITE_TIMEOUT: Duration = arkhe_safety_transport::DEFAULT_UDS_WRITE_TIMEOUT;

/// Limite padrão de conexões IPC simultâneas aceitas antes de rejeitar novas conexões
/// em modo fail-closed (semáforo pré-spawn via [`HardenedUnixListener`]).
pub const DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS: usize =
    arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS;

/// Política padrão fail-closed de `SO_PEERCRED` para o socket IPC constitucional:
/// autoriza exclusivamente o UID efetivo do processo atual em plataformas Unix.
#[must_use]
pub fn default_ipc_peer_policy() -> PeerAuthPolicy {
    #[cfg(unix)]
    let allowed_uids = vec![arkhe_safety_transport::current_effective_uid()];
    #[cfg(not(unix))]
    let allowed_uids = Vec::new();
    PeerAuthPolicy::new(allowed_uids, None)
}

/// Limites operacionais padrão fail-closed para o servidor IPC Unix constitucional.
#[must_use]
pub const fn default_ipc_server_limits() -> UdsServerLimits {
    UdsServerLimits {
        max_concurrent_clients: DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS,
        idle_read_timeout: DEFAULT_IPC_READ_TIMEOUT,
        max_line_bytes: MAX_IPC_LINE_BYTES,
    }
}

/// Escreve integralmente `payload` e encerra a metade de escrita (`shutdown`) dentro de
/// `write_timeout` em modo fail-closed.
pub async fn write_bounded_ipc_line<W>(
    writer: &mut W,
    payload: &[u8],
    write_timeout: Duration,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if write_timeout.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "FAIL_CLOSED: timeout de escrita IPC deve ser maior que zero",
        ));
    }
    match tokio::time::timeout(write_timeout, async {
        writer.write_all(payload).await?;
        writer.shutdown().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "FAIL_CLOSED: timeout de escrita IPC após {} ms",
                write_timeout.as_millis()
            ),
        )),
    }
}

/// Escreve `bytes` e executa `shutdown()` no stream IPC respeitando `write_timeout`
/// em modo fail-closed contra peers slow-reader.
pub async fn write_ipc_payload_with_timeout<W>(
    writer: &mut W,
    bytes: &[u8],
    write_timeout: Duration,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_bounded_ipc_line(writer, bytes, write_timeout).await
}

pub(crate) fn transport_error_to_io(err: TransportError) -> std::io::Error {
    match err {
        TransportError::InvalidLimits(_)
        | TransportError::EmptyUidPolicy
        | TransportError::SocketPermissions { .. } => {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string())
        }
        TransportError::ReadTimeout { .. } | TransportError::WriteTimeout { .. } => {
            std::io::Error::new(std::io::ErrorKind::TimedOut, err.to_string())
        }
        other => std::io::Error::other(other.to_string()),
    }
}

/// Erro tipado para leitura limitada de linhas Unix IPC com timeout estrito.
#[derive(Debug, Error)]
pub enum BoundedIpcReadError {
    /// Linha recebida excedeu o limite máximo configurado em bytes (sem precisar conter `\n`).
    #[error("FAIL_CLOSED: payload IPC excede limite máximo de {max_bytes} bytes")]
    PayloadTooLarge { max_bytes: usize },
    /// Conexão excedeu o timeout de leitura antes de concluir a linha delimitada por `\n`.
    #[error("FAIL_CLOSED: timeout de leitura IPC após {} ms", timeout.as_millis())]
    Timeout { timeout: Duration },
    /// Erro de I/O subjacente durante a leitura da linha IPC (inclui UTF-8 inválido).
    #[error("FAIL_CLOSED: erro de I/O na leitura IPC: {0}")]
    Io(#[from] std::io::Error),
}

/// Lê uma linha delimitada por `\n` em um stream IPC respeitando limite estrito de
/// `max_bytes` via [`AsyncReadExt::take`] (`(max_bytes + 1) as u64`) e `read_timeout`.
///
/// Retorna `Ok(None)` em EOF limpo (`0` bytes lidos), `Ok(Some(line))` quando a linha
/// está dentro da cota e é UTF-8 válida, `Err(BoundedIpcReadError::PayloadTooLarge)` assim
/// que a leitura ultrapassa `max_bytes` (mesmo sem `\n`), ou `Err(BoundedIpcReadError::Timeout)`
/// quando o peer não conclui a linha dentro de `read_timeout`.
pub async fn read_bounded_ipc_line<R>(
    reader: R,
    max_bytes: usize,
    read_timeout: Duration,
) -> Result<Option<String>, BoundedIpcReadError>
where
    R: AsyncRead + Unpin,
{
    let limit = (max_bytes as u64).saturating_add(1);
    let mut limited = BufReader::new(reader.take(limit));
    let mut buf = Vec::new();
    let read_bytes =
        match tokio::time::timeout(read_timeout, limited.read_until(b'\n', &mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(BoundedIpcReadError::Io(err)),
            Err(_) => {
                return Err(BoundedIpcReadError::Timeout {
                    timeout: read_timeout,
                });
            }
        };
    if read_bytes == 0 {
        return Ok(None);
    }
    if read_bytes > max_bytes {
        return Err(BoundedIpcReadError::PayloadTooLarge { max_bytes });
    }
    let line = String::from_utf8(buf).map_err(|err| {
        BoundedIpcReadError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    })?;
    Ok(Some(line))
}

/// Tempo máximo padrão para drenar tarefas IPC ativas durante encerramento gracioso.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout explícito padrão para a sonda assíncrona do razão SQLite em `spawn_blocking`.
pub const DEFAULT_LEDGER_HEALTH_CHECK_TIMEOUT: Duration = arkhe_health::DEFAULT_CHECK_TIMEOUT;

/// Domínio canônico de assinatura Ed25519 para declarações de ausência de conflito de interesse (COI).
pub const COI_DECLARATION_DOMAIN: &[u8] = b"AKG:ATTESTATION:COI-DECLARATION:v1\0";

/// Identidade criptográfica tipada do autor original da execução ou evidência atestada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorIdentity {
    /// Identificador lógico do autor (não vazio).
    pub author_id: String,
    /// Chave pública Ed25519 do autor codificada em hexadecimal (32 bytes = 64 caracteres).
    pub author_pubkey_hex: String,
}

/// Identidade criptográfica tipada do replicador independente de terceiros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentReplicatorIdentity {
    /// Identificador lógico do replicador independente (não vazio).
    pub replicator_id: String,
    /// Chave pública Ed25519 do replicador codificada em hexadecimal (32 bytes = 64 caracteres).
    pub replicator_pubkey_hex: String,
}

/// Declaração assinada de ausência de conflito de interesse (COI) emitida pelo replicador independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCoiDeclaration {
    /// Texto explícito (não vazio) declarando ausência de conflito de interesse.
    pub statement: String,
    /// Carimbo temporal Unix (segundos) da assinatura da declaração de COI.
    pub declared_at_epoch: i64,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) produzida pela chave do replicador independente.
    pub signature_hex: String,
}

/// Cabeçalho obrigatório de atestação de terceiros na fronteira IPC.
///
/// Separa criptograficamente [`AuthorIdentity`] e [`IndependentReplicatorIdentity`]
/// e exige [`SignedCoiDeclaration`] válida antes de persistir ou emitir qualquer recibo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThirdPartyAttestationHeader {
    pub author: AuthorIdentity,
    pub replicator: IndependentReplicatorIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coi_declaration: Option<SignedCoiDeclaration>,
}

fn decode_ed25519_verifying_key(hex_str: &str, role: &str) -> Result<VerifyingKey, String> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|err| format!("FAIL_CLOSED: chave pública Ed25519 inválida para {role}: {err}"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        format!("FAIL_CLOSED: chave pública Ed25519 para {role} deve ter exatamente 32 bytes")
    })?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|err| format!("FAIL_CLOSED: ponto Ed25519 inválido para {role}: {err}"))?;
    if vk.is_weak() {
        return Err(format!(
            "FAIL_CLOSED: chave pública Ed25519 de ordem fraca rejeitada para {role}"
        ));
    }
    Ok(vk)
}

fn push_len_prefixed(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

impl AuthorIdentity {
    /// Constrói uma identidade tipada de autor a partir de sua chave pública Ed25519.
    #[must_use]
    pub fn from_verifying_key(author_id: impl Into<String>, key: &VerifyingKey) -> Self {
        Self {
            author_id: author_id.into(),
            author_pubkey_hex: hex::encode(key.to_bytes()),
        }
    }

    /// Decodifica e valida a chave pública Ed25519 do autor em modo fail-closed.
    pub fn verifying_key(&self) -> Result<VerifyingKey, String> {
        if self.author_id.trim().is_empty() {
            return Err("FAIL_CLOSED: author_id ausente no ThirdPartyAttestationHeader".into());
        }
        decode_ed25519_verifying_key(&self.author_pubkey_hex, "autor")
    }
}

impl IndependentReplicatorIdentity {
    /// Constrói uma identidade tipada de replicador independente a partir de sua chave pública Ed25519.
    #[must_use]
    pub fn from_verifying_key(replicator_id: impl Into<String>, key: &VerifyingKey) -> Self {
        Self {
            replicator_id: replicator_id.into(),
            replicator_pubkey_hex: hex::encode(key.to_bytes()),
        }
    }

    /// Decodifica e valida a chave pública Ed25519 do replicador independente em modo fail-closed.
    pub fn verifying_key(&self) -> Result<VerifyingKey, String> {
        if self.replicator_id.trim().is_empty() {
            return Err("FAIL_CLOSED: replicator_id ausente no ThirdPartyAttestationHeader".into());
        }
        decode_ed25519_verifying_key(&self.replicator_pubkey_hex, "replicador independente")
    }
}

impl ThirdPartyAttestationHeader {
    /// Calcula o resumo canônico com separação de domínio assinado na declaração de ausência de COI.
    pub fn coi_signing_digest(
        author: &AuthorIdentity,
        replicator: &IndependentReplicatorIdentity,
        operation_id: Digest32,
        statement: &str,
        declared_at_epoch: i64,
    ) -> Result<Digest32, String> {
        let author_vk = author.verifying_key()?;
        let replicator_vk = replicator.verifying_key()?;
        let mut preimage = Vec::new();
        push_len_prefixed(&mut preimage, author.author_id.trim());
        preimage.extend_from_slice(&author_vk.to_bytes());
        push_len_prefixed(&mut preimage, replicator.replicator_id.trim());
        preimage.extend_from_slice(&replicator_vk.to_bytes());
        preimage.extend_from_slice(&operation_id.0);
        push_len_prefixed(&mut preimage, statement.trim());
        preimage.extend_from_slice(&declared_at_epoch.to_le_bytes());
        Ok(Digest32::blake3(COI_DECLARATION_DOMAIN, &preimage))
    }

    /// Constrói e assina um [`ThirdPartyAttestationHeader`] com declaração de ausência de COI
    /// usando a chave privada Ed25519 do replicador independente.
    pub fn sign_coi(
        author: AuthorIdentity,
        replicator_id: impl Into<String>,
        replicator_signing_key: &SigningKey,
        operation_id: Digest32,
        statement: impl Into<String>,
        declared_at_epoch: i64,
    ) -> Result<Self, String> {
        let replicator = IndependentReplicatorIdentity::from_verifying_key(
            replicator_id,
            &replicator_signing_key.verifying_key(),
        );
        let statement = statement.into();
        let digest = Self::coi_signing_digest(
            &author,
            &replicator,
            operation_id,
            &statement,
            declared_at_epoch,
        )?;
        let signature = replicator_signing_key.sign(&digest.0);
        Ok(Self {
            author,
            replicator,
            coi_declaration: Some(SignedCoiDeclaration {
                statement,
                declared_at_epoch,
                signature_hex: hex::encode(signature.to_bytes()),
            }),
        })
    }

    /// Valida em modo estritamente fail-closed a separação criptográfica entre autor e replicador
    /// (`author_pubkey != replicator_pubkey`) e a assinatura Ed25519 da declaração de ausência de COI.
    pub fn validate_for_operation(&self, operation_id: Digest32) -> Result<(), String> {
        let author_vk = self.author.verifying_key()?;
        let replicator_vk = self.replicator.verifying_key()?;

        if author_vk.to_bytes() == replicator_vk.to_bytes() {
            return Err(
                "FAIL_CLOSED: conflito de interesse (COI) rejeitado — chave pública do autor coincide com a do replicador independente"
                    .into(),
            );
        }

        let decl = self.coi_declaration.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: declaração assinada de ausência de COI ausente no ThirdPartyAttestationHeader"
                .to_string()
        })?;

        if decl.statement.trim().is_empty() {
            return Err(
                "FAIL_CLOSED: texto da declaração assinada de ausência de COI está vazio".into(),
            );
        }

        if decl.declared_at_epoch <= 0 {
            return Err(
                "FAIL_CLOSED: carimbo temporal inválido na declaração assinada de ausência de COI"
                    .into(),
            );
        }

        let sig_bytes = hex::decode(decl.signature_hex.trim()).map_err(|err| {
            format!("FAIL_CLOSED: assinatura Ed25519 da declaração de COI malformada: {err}")
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            "FAIL_CLOSED: assinatura Ed25519 da declaração de COI deve ter exatamente 64 bytes"
                .to_string()
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let digest = Self::coi_signing_digest(
            &self.author,
            &self.replicator,
            operation_id,
            &decl.statement,
            decl.declared_at_epoch,
        )?;

        replicator_vk
            .verify_strict(&digest.0, &signature)
            .map_err(|err| {
                format!(
                    "FAIL_CLOSED: assinatura Ed25519 da declaração de ausência de COI inválida: {err}"
                )
            })
    }
}

/// Comandos aceitos pelo `arkhe-attestation-daemon` via Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "command",
    rename_all = "snake_case",
    deny_unknown_fields,
    from = "AttestationIpcCommandWire"
)]
pub enum AttestationIpcCommand {
    Health,
    GetPublicKey,
    Attest {
        request: Box<AttestationRequest>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        third_party_header: Option<ThirdPartyAttestationHeader>,
        /// Resumo criptográfico obrigatório (SHA-256/BLAKE3) da versão exata da
        /// regra/objetivo vigente no instante da inferência.
        policy_version_digest: Digest32,
    },
}

/// Representação interna de desserialização estrita para `AttestationIpcCommand`.
///
/// Usa um `Visitor` direto sobre o mapa JSON para:
/// 1. rejeitar campos desconhecidos inclusive nas variantes unitárias (`health`, `get_public_key`);
/// 2. evitar o buffer `serde::__private::de::Content` de enums `#[serde(tag = "...")]`,
///    que não suporta campos `u128` (`flops_consumed` e `declared_training_flops`).
#[derive(Debug)]
enum AttestationIpcCommandWire {
    Health {},
    GetPublicKey {},
    Attest {
        request: Box<AttestationRequest>,
        third_party_header: Option<ThirdPartyAttestationHeader>,
        policy_version_digest: Digest32,
    },
}

impl<'de> Deserialize<'de> for AttestationIpcCommandWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct WireVisitor;

        impl<'de> serde::de::Visitor<'de> for WireVisitor {
            type Value = AttestationIpcCommandWire;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .write_str("um objeto JSON de comando IPC (health, get_public_key ou attest)")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                const FIELDS: &[&str] = &[
                    "command",
                    "request",
                    "third_party_header",
                    "policy_version_digest",
                ];
                let mut command: Option<String> = None;
                let mut request: Option<Box<AttestationRequest>> = None;
                let mut third_party_header: Option<Option<ThirdPartyAttestationHeader>> = None;
                let mut policy_version_digest: Option<Digest32> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "command" => {
                            if command.is_some() {
                                return Err(serde::de::Error::duplicate_field("command"));
                            }
                            command = Some(map.next_value()?);
                        }
                        "request" => {
                            if request.is_some() {
                                return Err(serde::de::Error::duplicate_field("request"));
                            }
                            request = Some(map.next_value()?);
                        }
                        "third_party_header" => {
                            if third_party_header.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "third_party_header",
                                ));
                            }
                            third_party_header = Some(map.next_value()?);
                        }
                        "policy_version_digest" => {
                            if policy_version_digest.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    "policy_version_digest",
                                ));
                            }
                            policy_version_digest = Some(map.next_value()?);
                        }
                        other => return Err(serde::de::Error::unknown_field(other, FIELDS)),
                    }
                }

                let command = command.ok_or_else(|| serde::de::Error::missing_field("command"))?;
                match command.as_str() {
                    "health" => {
                        if request.is_some() {
                            return Err(serde::de::Error::unknown_field("request", &["command"]));
                        }
                        if third_party_header.is_some() {
                            return Err(serde::de::Error::unknown_field(
                                "third_party_header",
                                &["command"],
                            ));
                        }
                        if policy_version_digest.is_some() {
                            return Err(serde::de::Error::unknown_field(
                                "policy_version_digest",
                                &["command"],
                            ));
                        }
                        Ok(AttestationIpcCommandWire::Health {})
                    }
                    "get_public_key" => {
                        if request.is_some() {
                            return Err(serde::de::Error::unknown_field("request", &["command"]));
                        }
                        if third_party_header.is_some() {
                            return Err(serde::de::Error::unknown_field(
                                "third_party_header",
                                &["command"],
                            ));
                        }
                        if policy_version_digest.is_some() {
                            return Err(serde::de::Error::unknown_field(
                                "policy_version_digest",
                                &["command"],
                            ));
                        }
                        Ok(AttestationIpcCommandWire::GetPublicKey {})
                    }
                    "attest" => {
                        let request =
                            request.ok_or_else(|| serde::de::Error::missing_field("request"))?;
                        let policy_version_digest = policy_version_digest.ok_or_else(|| {
                            serde::de::Error::missing_field("policy_version_digest")
                        })?;
                        Ok(AttestationIpcCommandWire::Attest {
                            request,
                            third_party_header: third_party_header.flatten(),
                            policy_version_digest,
                        })
                    }
                    other => Err(serde::de::Error::unknown_variant(
                        other,
                        &["health", "get_public_key", "attest"],
                    )),
                }
            }
        }

        deserializer.deserialize_map(WireVisitor)
    }
}

impl From<AttestationIpcCommandWire> for AttestationIpcCommand {
    fn from(wire: AttestationIpcCommandWire) -> Self {
        match wire {
            AttestationIpcCommandWire::Health {} => Self::Health,
            AttestationIpcCommandWire::GetPublicKey {} => Self::GetPublicKey,
            AttestationIpcCommandWire::Attest {
                request,
                third_party_header,
                policy_version_digest,
            } => Self::Attest {
                request,
                third_party_header,
                policy_version_digest,
            },
        }
    }
}

/// Código estruturado de erro fail-closed retornado pela fronteira IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationIpcErrorCode {
    PayloadTooLarge,
    ReadTimeout,
    UnauthorizedPeer,
    InvalidCommand,
    PolicyVersionMismatch,
    ServiceUnavailable,
    LedgerPersistenceIo,
    MmrPersistenceIo,
    CoiViolation,
    ConflictOfInterestRejected,
    ModelAttestationRejected,
    ComputeAttestationRejected,
    AttestationRejected,
    SerializationError,
}

/// Erro explícito fail-closed ao resolver a versão vigente da política na fronteira IPC.
#[derive(Debug, Error)]
pub enum ActivePolicyVersionError {
    #[error("FAIL_CLOSED: lock do provedor de política ativa envenenado")]
    LockPoisoned,
    #[error("FAIL_CLOSED: policy_version_digest da política ativa é nulo (Digest32::ZERO)")]
    ZeroDigest,
    #[error("FAIL_CLOSED: falha ao resolver política ativa: {0}")]
    Unavailable(String),
}

/// Contrato injetável para resolução em tempo real do `policy_version_digest` vigente.
///
/// Permite que o daemon IPC consulte a versão exata da regra/objetivo ativa no
/// milissegundo da inferência e rejeite requisições divergentes em modo fail-closed.
pub trait ActivePolicyVersionProvider: Send + Sync {
    /// Retorna o digest criptográfico (`Digest32`) da versão exata da política vigente.
    fn active_policy_version_digest(
        &self,
        request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError>;
}

/// Provedor padrão que usa `request.policy.policy_digest` como referência de política ativa
/// quando não há um provedor externo de rotação em tempo real configurado.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequestPolicyBindingProvider;

impl ActivePolicyVersionProvider for RequestPolicyBindingProvider {
    fn active_policy_version_digest(
        &self,
        request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError> {
        if request.policy.policy_digest == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        Ok(request.policy.policy_digest)
    }
}

/// Provedor em tempo real de `policy_version_digest` com atualização atômica segura entre threads.
pub struct RealtimePolicyVersionProvider {
    active_digest: RwLock<Digest32>,
}

impl RealtimePolicyVersionProvider {
    /// Constrói o provedor com o digest inicial da regra/objetivo vigente.
    #[must_use]
    pub fn new(initial_digest: Digest32) -> Self {
        Self {
            active_digest: RwLock::new(initial_digest),
        }
    }

    /// Atualiza atomicamente o digest da política vigente em tempo real.
    pub fn set_active_policy_version_digest(
        &self,
        new_digest: Digest32,
    ) -> Result<(), ActivePolicyVersionError> {
        if new_digest == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        let mut guard = self
            .active_digest
            .write()
            .map_err(|_| ActivePolicyVersionError::LockPoisoned)?;
        *guard = new_digest;
        Ok(())
    }

    /// Lê o digest da política ativa atual.
    pub fn current_digest(&self) -> Result<Digest32, ActivePolicyVersionError> {
        let guard = self
            .active_digest
            .read()
            .map_err(|_| ActivePolicyVersionError::LockPoisoned)?;
        if *guard == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        Ok(*guard)
    }
}

impl ActivePolicyVersionProvider for RealtimePolicyVersionProvider {
    fn active_policy_version_digest(
        &self,
        _request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError> {
        self.current_digest()
    }
}

/// Erro explícito fail-closed de persistência durável na fronteira IPC.
#[derive(Debug, Error)]
pub enum AttestationPersistenceError {
    #[error("FAIL_CLOSED: erro de I/O na persistência durável do ledger: {0}")]
    LedgerIo(#[source] std::io::Error),
    #[error("FAIL_CLOSED: erro de I/O na persistência durável do MMR: {0}")]
    MmrIo(#[source] std::io::Error),
}

impl AttestationPersistenceError {
    /// Mapeia a falha de persistência para o código estruturado de erro IPC correspondente.
    #[must_use]
    pub fn error_code(&self) -> AttestationIpcErrorCode {
        match self {
            Self::LedgerIo(_) => AttestationIpcErrorCode::LedgerPersistenceIo,
            Self::MmrIo(_) => AttestationIpcErrorCode::MmrPersistenceIo,
        }
    }
}

/// Prova verificável de persistência durável (ledger + MMR) emitida somente após confirmação
/// de escrita durável antes do retorno do recibo IPC.
///
/// Contrato de esquema fechado (F0.1): rejeita campos desconhecidos em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurablePersistenceProof {
    pub operation_id_hex: String,
    pub mmr_root_hex: String,
    pub leaf_index: u64,
    /// Resumo criptográfico da versão exata da política vinculada à folha durável.
    pub policy_version_digest: Digest32,
}

/// Contrato injetável e verificável de persistência durável na fronteira IPC.
///
/// Obriga confirmação durável no ledger e no MMR antes que qualquer recibo
/// [`SignedConstitutionalAttestation`] possa ser emitido ao consumidor.
pub trait AttestationPersistence: Send + Sync {
    /// Persiste duravelmente a atestação no ledger e no MMR antes da emissão do recibo IPC.
    ///
    /// Qualquer erro de I/O deve retornar `Err(AttestationPersistenceError)` e abortar
    /// imediatamente em modo fail-closed (sem emitir recibo).
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError>;
}

/// Implementação padrão de [`AttestationPersistence`] que confirma saúde/durabilidade do
/// [`crate::ledger::AttestationLedger`] e anexa o resumo canônico do recibo no MMR antes
/// da emissão pela fronteira IPC.
pub struct LedgerMmrPersistence {
    service: Arc<IsolatedAttestationService>,
    mmr: StdMutex<(Mmr, u64)>,
}

impl LedgerMmrPersistence {
    /// Constrói a barreira padrão ledger + MMR associada ao serviço verificador.
    #[must_use]
    pub fn new(service: Arc<IsolatedAttestationService>) -> Self {
        Self {
            service,
            mmr: StdMutex::new((Mmr::new(), 0)),
        }
    }
}

impl AttestationPersistence for LedgerMmrPersistence {
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        self.service
            .ledger()
            .health_check()
            .map_err(|err| AttestationPersistenceError::LedgerIo(std::io::Error::other(err)))?;

        let encoded = serde_json::to_vec(attestation)
            .map_err(|err| AttestationPersistenceError::MmrIo(std::io::Error::other(err)))?;
        let mut leaf_preimage = Vec::with_capacity(32 + encoded.len());
        leaf_preimage.extend_from_slice(policy_version_digest.as_bytes());
        leaf_preimage.extend_from_slice(&encoded);
        let leaf_digest = Digest32::blake3(b"AKG:ATTESTATION:IPC-MMR-LEAF:v2\0", &leaf_preimage);

        let mut guard = self.mmr.lock().map_err(|_| {
            AttestationPersistenceError::MmrIo(std::io::Error::other("lock do MMR envenenado"))
        })?;
        let (mmr, next_index) = &mut *guard;
        let leaf_index = *next_index;
        mmr.append(leaf_digest.0);
        let mmr_root = Digest32(mmr.root());
        *next_index = leaf_index.saturating_add(1);

        Ok(DurablePersistenceProof {
            operation_id_hex: attestation.payload.operation_id.to_hex(),
            mmr_root_hex: mmr_root.to_hex(),
            leaf_index,
            policy_version_digest,
        })
    }
}

/// Resposta estruturada do `arkhe-attestation-daemon`.
///
/// Contrato de esquema fechado (F0.1): rejeita campos desconhecidos em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    /// Resumo criptográfico da versão exata da regra/objetivo vigente vinculado ao recibo IPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version_digest: Option<Digest32>,
    /// Resumo canônico SHA-256 opcional da [`arkhe_tee::ModelAttestation`] validada durante
    /// esta emissão (exposto no envelope IPC e registrado no ledger atômico fora da assinatura
    /// Ed25519 de `ConstitutionalAttestationPayload`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_attestation_digest: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedConstitutionalAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_proof: Option<DurablePersistenceProof>,
    /// Alerta `WINDOW_CLOSING` (`COMP-G4`) emitido quando o P&D crítico de governança de compute
    /// está atrasado frente à concentração de fabricação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_closing_alert: Option<WindowClosingAlert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthIpcResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<AttestationIpcErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AttestationIpcResponse {
    /// Constrói resposta fail-closed garantindo estruturalmente ausência de recibo e de prova.
    #[must_use]
    pub fn fail_closed(code: AttestationIpcErrorCode, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            verifying_key_hex: None,
            policy_version_digest: None,
            model_attestation_digest: None,
            attestation: None,
            persistence_proof: None,
            window_closing_alert: None,
            health: None,
            error_code: Some(code),
            error: Some(error.into()),
        }
    }
}

/// Constrói o registro `arkhe-health` avaliando o razão SQLite via `AsyncHealthCheck`
/// isolado em `spawn_blocking` com `Semaphore` e timeout explícito, além do estado de drenagem.
pub fn build_health_registry(
    service: Arc<IsolatedAttestationService>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    build_health_registry_with_envelope(service, draining, EvidentialIoEnvelope::default())
}

/// Constrói o registro `arkhe-health` com timeout explícito configurável para a sonda assíncrona
/// do razão SQLite executada via `spawn_blocking`.
pub fn build_health_registry_with_timeout(
    service: Arc<IsolatedAttestationService>,
    draining: Arc<AtomicBool>,
    ledger_check_timeout: Duration,
) -> Arc<HealthRegistry> {
    build_health_registry_with_envelope(
        service,
        draining,
        EvidentialIoEnvelope {
            max_blocking_ops: DEFAULT_MAX_BLOCKING_OPS,
            health_timeout: ledger_check_timeout,
        },
    )
}

/// Constrói o registro `arkhe-health` aplicando o [`EvidentialIoEnvelope`] explícito
/// (`max_blocking_ops` e `health_timeout`) à sonda assíncrona do razão SQLite.
pub fn build_health_registry_with_envelope(
    service: Arc<IsolatedAttestationService>,
    draining: Arc<AtomicBool>,
    io_envelope: EvidentialIoEnvelope,
) -> Arc<HealthRegistry> {
    let max_blocking_ops = io_envelope.max_blocking_ops.max(1);
    let health_timeout = if io_envelope.health_timeout.is_zero() {
        DEFAULT_HEALTH_TIMEOUT
    } else {
        io_envelope.health_timeout
    };
    let blocking_semaphore = Arc::new(Semaphore::new(max_blocking_ops));

    Arc::new(
        HealthRegistry::new("arkhe-attestation-daemon")
            .with_timeout(health_timeout)
            .with_check(AsyncHealthCheck::new("ledger", move || {
                let svc = Arc::clone(&service);
                let sem = Arc::clone(&blocking_semaphore);
                async move {
                    let permit =
                        match tokio::time::timeout(health_timeout, sem.acquire_owned()).await {
                            Ok(Ok(permit)) => permit,
                            _ => return ComponentStatus::Unavailable,
                        };
                    let check_task = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        svc.ledger().health_check().is_ok()
                    });
                    match tokio::time::timeout(health_timeout, check_task).await {
                        Ok(Ok(true)) => ComponentStatus::Ready,
                        _ => ComponentStatus::Unavailable,
                    }
                }
            }))
            .with_check(AsyncHealthCheck::new("draining", move || {
                let draining = Arc::clone(&draining);
                async move { ComponentStatus::from_ready(!draining.load(Ordering::SeqCst)) }
            })),
    )
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com barreira de
/// persistência durável [`AttestationPersistence`], provedor de política vigente
/// [`ActivePolicyVersionProvider`], política explícita [`PeerAuthPolicy`], limite de
/// conexões simultâneas pré-spawn (`Arc<Semaphore>`) e timeout explícito de escrita.
#[allow(clippy::too_many_arguments)]
pub async fn serve_unix_socket_with_hardening_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    peer_policy: PeerAuthPolicy,
    max_concurrent_connections: usize,
    write_timeout: Duration,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let limits = UdsServerLimits {
        max_concurrent_clients: max_concurrent_connections,
        ..default_ipc_server_limits()
    };
    serve_unix_socket_hardened_inner(
        socket_path,
        service,
        persistence,
        policy_provider,
        peer_policy,
        limits,
        write_timeout,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com barreira de
/// persistência durável [`AttestationPersistence`] e provedor de política vigente
/// [`ActivePolicyVersionProvider`] injetáveis, encerramento gracioso controlado por
/// `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL e remoção automática do
/// socket ao sair.
#[allow(clippy::too_many_arguments)]
pub async fn serve_unix_socket_with_persistence_policy_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    peer_policy: PeerAuthPolicy,
    limits: UdsServerLimits,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_unix_socket_hardened_inner(
        socket_path,
        service,
        persistence,
        policy_provider,
        peer_policy,
        limits,
        DEFAULT_IPC_WRITE_TIMEOUT,
        shutdown,
        drain_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_unix_socket_hardened_inner<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    peer_policy: PeerAuthPolicy,
    limits: UdsServerLimits,
    write_timeout: Duration,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    if write_timeout.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "FAIL_CLOSED: write_timeout deve ser maior que zero",
        ));
    }
    limits.validate().map_err(transport_error_to_io)?;
    let listener_config = HardenedUnixListenerConfig {
        socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
        allowed_peer_uids: peer_policy.allowed_uids.clone(),
        max_concurrent_connections: limits.max_concurrent_clients,
        read_timeout: limits.idle_read_timeout,
        write_timeout,
    };
    let listener =
        HardenedUnixListener::bind(socket_path, listener_config).map_err(transport_error_to_io)?;

    let peer_policy = Arc::new(peer_policy);
    let draining = Arc::new(AtomicBool::new(false));
    let health_registry = build_health_registry(Arc::clone(&service), Arc::clone(&draining));
    let mut tasks = JoinSet::new();
    let mut accept_err: Option<std::io::Error> = None;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("sinal de encerramento recebido; interrompendo novas conexões IPC");
                draining.store(true, Ordering::SeqCst);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(conn) => {
                        let svc = Arc::clone(&service);
                        let persist = Arc::clone(&persistence);
                        let policy = Arc::clone(&policy_provider);
                        let peer_pol = Arc::clone(&peer_policy);
                        let registry = Arc::clone(&health_registry);
                        let max_line_bytes = limits.max_line_bytes;
                        tasks.spawn(async move {
                            let _ = handle_connection(
                                conn,
                                svc,
                                persist,
                                policy,
                                peer_pol,
                                max_line_bytes,
                                registry,
                                write_timeout,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        draining.store(true, Ordering::SeqCst);
                        accept_err = Some(transport_error_to_io(err));
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    if !tasks.is_empty() {
        tracing::info!(
            active_tasks = tasks.len(),
            timeout_secs = drain_timeout.as_secs(),
            "drenando conexões IPC ativas do arkhe-attestation-daemon"
        );
        let drained = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                remaining_tasks = tasks.len(),
                timeout_secs = drain_timeout.as_secs(),
                "timeout de drenagem expirado; abortando tarefas IPC remanescentes"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    if let Err(err) = service.ledger().wal_checkpoint_truncate() {
        tracing::warn!(error = %err, "falha no checkpoint WAL durante encerramento");
    }

    if let Some(err) = accept_err {
        return Err(err);
    }

    Ok(())
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com provedor de
/// política vigente [`ActivePolicyVersionProvider`] injetável e barreira padrão
/// [`LedgerMmrPersistence`].
pub async fn serve_unix_socket_with_policy_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let persistence: Arc<dyn AttestationPersistence> =
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&service)));
    serve_unix_socket_with_persistence_policy_and_shutdown(
        socket_path,
        service,
        persistence,
        policy_provider,
        default_ipc_peer_policy(),
        default_ipc_server_limits(),
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com barreira de
/// persistência durável injetável [`AttestationPersistence`], encerramento gracioso
/// controlado por `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL e remoção
/// automática do socket ao sair.
pub async fn serve_unix_socket_with_persistence_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let policy_provider: Arc<dyn ActivePolicyVersionProvider> =
        Arc::new(RequestPolicyBindingProvider);
    serve_unix_socket_with_persistence_policy_and_shutdown(
        socket_path,
        service,
        persistence,
        policy_provider,
        default_ipc_peer_policy(),
        default_ipc_server_limits(),
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com encerramento
/// gracioso controlado por `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL
/// e remoção automática do socket ao sair.
pub async fn serve_unix_socket_with_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let persistence: Arc<dyn AttestationPersistence> =
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&service)));
    serve_unix_socket_with_persistence_and_shutdown(
        socket_path,
        service,
        persistence,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` escutando `SIGTERM`/`SIGINT`.
pub async fn serve_unix_socket(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
) -> std::io::Result<()> {
    serve_unix_socket_with_shutdown(
        socket_path,
        service,
        arkhe_telemetry::shutdown_signal(),
        DEFAULT_SHUTDOWN_TIMEOUT,
    )
    .await
}

fn validate_policy_version_digest(
    policy_provider: &dyn ActivePolicyVersionProvider,
    request: &AttestationRequest,
    policy_version_digest: Digest32,
) -> Result<Digest32, String> {
    if policy_version_digest == Digest32::ZERO {
        return Err("FAIL_CLOSED: policy_version_digest nulo (Digest32::ZERO) rejeitado".into());
    }
    let active_digest = policy_provider
        .active_policy_version_digest(request)
        .map_err(|err| err.to_string())?;
    if active_digest == Digest32::ZERO {
        return Err(ActivePolicyVersionError::ZeroDigest.to_string());
    }
    if policy_version_digest != active_digest {
        return Err(format!(
            "FAIL_CLOSED: policy_version_digest divergente da política vigente: esperado={}, recebido={}",
            active_digest.to_hex(),
            policy_version_digest.to_hex()
        ));
    }
    if request.policy.policy_digest != policy_version_digest {
        return Err(format!(
            "FAIL_CLOSED: policy_version_digest divergente de request.policy.policy_digest: envelope={}, request={}",
            policy_version_digest.to_hex(),
            request.policy.policy_digest.to_hex()
        ));
    }
    Ok(active_digest)
}

async fn write_attestation_response(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    response: &AttestationIpcResponse,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let mut out = serde_json::to_vec(response).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error_code\":\"serialization_error\",\"error\":\"FAIL_CLOSED: erro de serializacao\"}"
            .to_vec()
    });
    out.push(b'\n');
    write_ipc_payload_with_timeout(write_half, &out, write_timeout).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    conn: HardenedUnixConnection,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    peer_policy: Arc<PeerAuthPolicy>,
    max_line_bytes: usize,
    health_registry: Arc<HealthRegistry>,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let start = std::time::Instant::now();
    let (read_half, mut write_half, conn_guard) = conn.into_split();
    let creds = conn_guard.peer_credentials();
    if let Err(auth_err) = peer_policy.authorize(creds.uid, creds.pid) {
        let elapsed = start.elapsed();
        let status = arkhe_telemetry::rpc_status(false);
        arkhe_telemetry::record_rpc_duration("unauthorized_peer", status, elapsed);
        arkhe_observability::record_rpc_request(
            "arkhe-attestation-daemon",
            "unauthorized_peer",
            status,
            elapsed,
        );
        let resp = AttestationIpcResponse::fail_closed(
            AttestationIpcErrorCode::UnauthorizedPeer,
            auth_err.to_string(),
        );
        return write_attestation_response(&mut write_half, &resp, write_timeout).await;
    }

    let (rpc_method, response) = match read_bounded_ipc_line(
        read_half,
        max_line_bytes,
        conn_guard.read_timeout(),
    )
    .await
    {
        Ok(None) => return Ok(()),
        Err(BoundedIpcReadError::PayloadTooLarge { .. }) => (
            "payload_too_large",
            AttestationIpcResponse::fail_closed(
                AttestationIpcErrorCode::PayloadTooLarge,
                "FAIL_CLOSED: payload IPC excede limite máximo",
            ),
        ),
        Err(BoundedIpcReadError::Timeout { timeout }) => {
            tracing::warn!(
                    timeout_ms = timeout.as_millis(),
                    "timeout de leitura no socket IPC de atestação; encerrando peer ocioso em modo fail-closed"
                );
            (
                "read_timeout",
                AttestationIpcResponse::fail_closed(
                    AttestationIpcErrorCode::ReadTimeout,
                    format!(
                        "FAIL_CLOSED: timeout de leitura IPC após {} ms",
                        timeout.as_millis()
                    ),
                ),
            )
        }
        Err(BoundedIpcReadError::Io(err)) => return Err(err),
        Ok(Some(line)) => {
            match arkhe_verify_core::from_json_str_strict::<AttestationIpcCommand>(line.trim()) {
                Ok(AttestationIpcCommand::Health) => {
                    let report = health_registry.readiness().await;
                    let health = HealthIpcResponse::from_report(report);
                    let ok = health.ready;
                    (
                        "health",
                        AttestationIpcResponse {
                            ok,
                            verifying_key_hex: Some(hex::encode(
                                service.verifying_key().to_bytes(),
                            )),
                            policy_version_digest: None,
                            model_attestation_digest: None,
                            attestation: None,
                            persistence_proof: None,
                            window_closing_alert: None,
                            health: Some(health),
                            error_code: if ok {
                                None
                            } else {
                                Some(AttestationIpcErrorCode::ServiceUnavailable)
                            },
                            error: if ok {
                                None
                            } else {
                                Some("service_unavailable".into())
                            },
                        },
                    )
                }
                Ok(AttestationIpcCommand::GetPublicKey) => (
                    "get_public_key",
                    AttestationIpcResponse {
                        ok: true,
                        verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                        policy_version_digest: None,
                        model_attestation_digest: None,
                        attestation: None,
                        persistence_proof: None,
                        window_closing_alert: None,
                        health: None,
                        error_code: None,
                        error: None,
                    },
                ),
                Ok(AttestationIpcCommand::Attest {
                    request,
                    third_party_header,
                    policy_version_digest,
                }) => (
                    "attest",
                    match validate_policy_version_digest(
                        policy_provider.as_ref(),
                        &request,
                        policy_version_digest,
                    ) {
                        Err(reason) => AttestationIpcResponse::fail_closed(
                            AttestationIpcErrorCode::PolicyVersionMismatch,
                            reason,
                        ),
                        Ok(active_digest) => {
                            let operation_id = request.intent.operation_id();
                            let header_validation = match third_party_header.as_ref() {
                            Some(header) => header.validate_for_operation(operation_id),
                            None => Err(
                                "FAIL_CLOSED: cabeçalho ThirdPartyAttestationHeader obrigatório ausente na fronteira IPC"
                                    .into(),
                            ),
                        };
                            if let Err(err) = header_validation {
                                AttestationIpcResponse::fail_closed(
                                    AttestationIpcErrorCode::ConflictOfInterestRejected,
                                    err,
                                )
                            } else {
                                match service.attest_with_metadata(&request) {
                                Ok(emission)
                                    if emission.attestation.payload.policy_digest
                                        != active_digest =>
                                {
                                    AttestationIpcResponse::fail_closed(
                                        AttestationIpcErrorCode::PolicyVersionMismatch,
                                        format!(
                                            "FAIL_CLOSED: policy_digest assinado diverge da política vigente: esperado={}, assinado={}",
                                            active_digest.to_hex(),
                                            emission.attestation.payload.policy_digest.to_hex()
                                        ),
                                    )
                                }
                                Ok(emission) => match persistence.persist_durable_attestation(
                                    &emission.attestation,
                                    active_digest,
                                ) {
                                    Ok(proof) => AttestationIpcResponse {
                                        ok: true,
                                        verifying_key_hex: Some(hex::encode(
                                            service.verifying_key().to_bytes(),
                                        )),
                                        policy_version_digest: Some(active_digest),
                                        model_attestation_digest: emission.model_attestation_digest,
                                        attestation: Some(emission.attestation),
                                        persistence_proof: Some(proof),
                                        window_closing_alert: emission.window_closing_alert,
                                        health: None,
                                        error_code: None,
                                        error: None,
                                    },
                                    Err(err) => AttestationIpcResponse::fail_closed(
                                        err.error_code(),
                                        err.to_string(),
                                    ),
                                },
                                Err(
                                    err @ (VerifierError::Ledger(LedgerError::Sqlite(_))
                                    | VerifierError::Ledger(LedgerError::LockPoisoned)
                                    | VerifierError::Ledger(
                                        LedgerError::StateIntegrityViolation { .. },
                                    )
                                    | VerifierError::Ledger(
                                        LedgerError::IntegerRangeViolation { .. },
                                    )),
                                ) => AttestationIpcResponse::fail_closed(
                                    AttestationIpcErrorCode::LedgerPersistenceIo,
                                    err.to_string(),
                                ),
                                Err(
                                    err @ (VerifierError::InvalidReplicationKey { .. }
                                    | VerifierError::SameAuthorAndReplicatorKey { .. }
                                    | VerifierError::CoiViolation(_)),
                                ) => AttestationIpcResponse::fail_closed(
                                    AttestationIpcErrorCode::CoiViolation,
                                    err.to_string(),
                                ),
                                Err(err @ VerifierError::ModelAttestationRejected(_)) => {
                                    AttestationIpcResponse::fail_closed(
                                        AttestationIpcErrorCode::ModelAttestationRejected,
                                        err.to_string(),
                                    )
                                }
                                Err(err @ VerifierError::ComputeAttestationRejected(_)) => {
                                    AttestationIpcResponse::fail_closed(
                                        AttestationIpcErrorCode::ComputeAttestationRejected,
                                        err.to_string(),
                                    )
                                }
                                Err(err) => AttestationIpcResponse::fail_closed(
                                    AttestationIpcErrorCode::AttestationRejected,
                                    err.to_string(),
                                ),
                            }
                            }
                        }
                    },
                ),
                Err(err) => (
                    "invalid_command",
                    AttestationIpcResponse::fail_closed(
                        AttestationIpcErrorCode::InvalidCommand,
                        format!("FAIL_CLOSED: comando IPC inválido: {err}"),
                    ),
                ),
            }
        }
    };

    let elapsed = start.elapsed();
    let status = arkhe_telemetry::rpc_status(response.ok);
    arkhe_telemetry::record_rpc_duration(rpc_method, status, elapsed);
    arkhe_observability::record_rpc_request(
        "arkhe-attestation-daemon",
        rpc_method,
        status,
        elapsed,
    );

    write_attestation_response(&mut write_half, &response, write_timeout).await
}

/// Envia um comando IPC ao `arkhe-attestation-daemon` via Unix domain socket.
pub async fn send_ipc_command(
    socket_path: &Path,
    cmd: &AttestationIpcCommand,
) -> Result<AttestationIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| format!("FAIL_CLOSED: serviço de atestação indisponível: {err}"))?;
    let mut encoded = serde_json::to_vec(cmd)
        .map_err(|err| format!("FAIL_CLOSED: falha ao serializar comando IPC: {err}"))?;
    encoded.push(b'\n');
    write_bounded_ipc_line(&mut stream, &encoded, DEFAULT_IPC_WRITE_TIMEOUT)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao enviar comando IPC: {err}"))?;

    let response_line =
        match read_bounded_ipc_line(stream, MAX_IPC_LINE_BYTES, DEFAULT_IPC_READ_TIMEOUT).await {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(
                    "FAIL_CLOSED: serviço de atestação encerrou conexão antes de responder".into(),
                );
            }
            Err(BoundedIpcReadError::PayloadTooLarge { max_bytes }) => {
                return Err(format!(
                    "FAIL_CLOSED: resposta IPC excede limite máximo de {max_bytes} bytes"
                ));
            }
            Err(BoundedIpcReadError::Timeout { timeout }) => {
                return Err(format!(
                    "FAIL_CLOSED: timeout de leitura ao aguardar resposta IPC ({} ms)",
                    timeout.as_millis()
                ));
            }
            Err(BoundedIpcReadError::Io(err)) => {
                return Err(format!("FAIL_CLOSED: falha ao ler resposta IPC: {err}"));
            }
        };
    arkhe_verify_core::from_json_str_strict::<AttestationIpcResponse>(response_line.trim())
        .map_err(|err| format!("FAIL_CLOSED: resposta IPC inválida: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::AttestationLedger;
    use crate::verifier::DEFAULT_WINDOW_SECS;
    use arkhe_health::ComponentStatus;
    use ed25519_dalek::SigningKey;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn health_command_returns_not_ok_when_ledger_mutex_is_poisoned() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_path = tmp.path().join("poisoned.sock");
        let ledger = AttestationLedger::open_in_memory().unwrap();
        let service = Arc::new(IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x31u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        ));

        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = socket_path.clone();
        let svc_srv = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_shutdown(
                &sock_srv,
                svc_srv,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(5),
            )
            .await
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Healthy before poisoning.
        let ok_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(ok_resp.ok);
        assert_eq!(
            ok_resp.health.as_ref().unwrap().components.get("ledger"),
            Some(&ComponentStatus::Ready)
        );

        // Poison SQLite mutex -> Health returns ok=false without leaking SQLite errors.
        service.ledger().poison_lock_for_test();
        assert!(service.ledger().health_check().is_err());

        let bad_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(!bad_resp.ok);
        let health = bad_resp.health.as_ref().expect("health payload");
        assert!(!health.ready);
        assert_eq!(health.status, ComponentStatus::Unavailable);
        assert_eq!(
            health.components.get("ledger"),
            Some(&ComponentStatus::Unavailable)
        );
        let raw = serde_json::to_string(&bad_resp).unwrap();
        assert!(!raw.contains("SQLite"));
        assert!(!raw.contains("SELECT 1"));

        let _ = tx.send(());
        server.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_accepts_valid_line_and_exact_limit() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"{\"ok\":true}\n").await.unwrap();
        client.shutdown().await.unwrap();

        let line = read_bounded_ipc_line(server, 12, Duration::from_secs(1))
            .await
            .expect("linha no limite exato deve ser aceita");
        assert_eq!(line.as_deref(), Some("{\"ok\":true}\n"));
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_returns_none_on_clean_eof() {
        let (mut client, server) = tokio::io::duplex(64);
        client.shutdown().await.unwrap();

        let line = read_bounded_ipc_line(server, 64, Duration::from_secs(1))
            .await
            .expect("EOF limpo deve retornar Ok(None)");
        assert!(line.is_none());
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_rejects_oversized_without_newline_before_timeout() {
        let (mut client, server) = tokio::io::duplex(128);
        let max_bytes = 32;
        let timeout = Duration::from_secs(2);

        let writer = tokio::spawn(async move {
            // Envia max_bytes + 8 bytes sem '\n' e mantém o stream aberto.
            let payload = vec![b'A'; max_bytes + 8];
            let _ = client.write_all(&payload).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let started = std::time::Instant::now();
        let err = read_bounded_ipc_line(server, max_bytes, timeout)
            .await
            .expect_err("payload acima do limite sem '\\n' deve falhar fechado");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, BoundedIpcReadError::PayloadTooLarge { max_bytes: 32 }),
            "esperado PayloadTooLarge, obtido: {err:?}"
        );
        assert!(
            elapsed < timeout,
            "rejeição de payload oversized deve ocorrer antes do timeout (elapsed={elapsed:?})"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_rejects_oversized_invalid_utf8_as_payload_too_large() {
        let (mut client, server) = tokio::io::duplex(64);
        let max_bytes = 16;
        client
            .write_all(&vec![0xFFu8; max_bytes + 1])
            .await
            .unwrap();

        let err = read_bounded_ipc_line(server, max_bytes, Duration::from_secs(1))
            .await
            .expect_err("payload acima do limite com bytes não-UTF8 deve retornar PayloadTooLarge");
        assert!(
            matches!(err, BoundedIpcReadError::PayloadTooLarge { max_bytes: 16 }),
            "esperado PayloadTooLarge, obtido: {err:?}"
        );
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_times_out_for_silent_slowloris_peer() {
        let (_client, server) = tokio::io::duplex(64);
        let timeout = Duration::from_millis(120);

        let started = std::time::Instant::now();
        let err = read_bounded_ipc_line(server, 64, timeout)
            .await
            .expect_err("peer silencioso deve expirar em timeout");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, BoundedIpcReadError::Timeout { .. }),
            "esperado Timeout, obtido: {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(80),
            "timeout não deve disparar prematuramente (elapsed={elapsed:?})"
        );
    }

    #[tokio::test]
    async fn read_bounded_ipc_line_rejects_invalid_utf8_within_limit() {
        let err = read_bounded_ipc_line(&[0xffu8, 0xfe, b'\n'][..], 16, Duration::from_secs(1))
            .await
            .expect_err("UTF-8 inválido dentro do limite deve retornar erro de I/O");
        match err {
            BoundedIpcReadError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::InvalidData);
            }
            other => panic!("esperado BoundedIpcReadError::Io(InvalidData), obtido: {other:?}"),
        }
    }
}
