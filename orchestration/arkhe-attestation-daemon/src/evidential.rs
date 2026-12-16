//! Contrato IPC evidencial isolado (`0o600` Unix domain socket + `SO_PEERCRED` +
//! `WormGraph` + WAL SQLite dedicado + recibos assinados com chave pinada `ML-DSA-65`).
//!
//! Mantém o armazenamento evidencial (socket Unix, banco SQLite WAL, âncora e chave
//! `ML-DSA-65`) fisicamente separado do razão de atestação constitucional (`ledger.rs`)
//! para impedir contaminação entre superfícies.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use fips204::ml_dsa_65;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Contexto canônico de separação de domínio FIPS 204 para recibos IPC evidenciais.
pub const EVIDENTIAL_MLDSA65_CONTEXT: &[u8] = b"AKG:EVIDENTIAL-IPC:RECEIPT:v1";

/// Limite máximo de tamanho de requisição IPC evidencial (1 MiB).
pub const MAX_EVIDENTIAL_IPC_LINE_BYTES: usize = 1_048_576;

/// Tamanho canônico da chave pública ML-DSA-65 (FIPS 204): 1952 bytes.
pub const EVIDENTIAL_MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;

/// Tamanho canônico da chave privada ML-DSA-65 (FIPS 204): 4032 bytes.
pub const EVIDENTIAL_MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN;

/// Tamanho canônico da assinatura ML-DSA-65 (FIPS 204): 3309 bytes.
pub const EVIDENTIAL_MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Política de autenticação de pares OS via `SO_PEERCRED` (UID e PID obrigatórios).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    /// Lista de UIDs autorizados; lista vazia falha fechada (nega todos os pares).
    pub allowed_uids: Vec<u32>,
    /// Lista opcional de PIDs autorizados; quando `Some`, o PID do par precisa constar na lista.
    pub allowed_pids: Option<Vec<i32>>,
}

impl PeerAuthPolicy {
    /// Constrói política de autenticação fail-closed para UIDs e PIDs opcionais.
    pub fn new(allowed_uids: Vec<u32>, allowed_pids: Option<Vec<i32>>) -> Self {
        Self {
            allowed_uids,
            allowed_pids,
        }
    }

    /// Valida credenciais OS (`SO_PEERCRED`) em modo fail-closed.
    pub fn authorize(&self, uid: u32, pid: Option<i32>) -> Result<(), EvidentialError> {
        if self.allowed_uids.is_empty() || !self.allowed_uids.contains(&uid) {
            return Err(EvidentialError::UnauthorizedPeer { uid, pid });
        }
        if let Some(ref allowed_pids) = self.allowed_pids {
            match pid {
                Some(peer_pid) if !allowed_pids.is_empty() && allowed_pids.contains(&peer_pid) => {}
                _ => return Err(EvidentialError::UnauthorizedPeer { uid, pid }),
            }
        }
        Ok(())
    }
}

/// Erros determinísticos fail-closed da superfície IPC evidencial.
#[derive(Debug, Error)]
pub enum EvidentialError {
    #[error("FAIL_CLOSED: par Unix não autorizado via SO_PEERCRED (uid={uid}, pid={pid:?})")]
    UnauthorizedPeer { uid: u32, pid: Option<i32> },
    #[error("FAIL_CLOSED: falha ao ler credenciais SO_PEERCRED: {0}")]
    PeerCredUnavailable(String),
    #[error("FAIL_CLOSED: chave pública ML-DSA-65 não corresponde a nenhuma chave pinada")]
    UntrustedPublicKey,
    #[error("FAIL_CLOSED: assinatura ML-DSA-65 inválida no recibo evidencial: {0}")]
    InvalidSignature(String),
    #[error("FAIL_CLOSED: falha na persistência de âncora antes do commit WAL: {0}")]
    AnchorPersistenceFailed(String),
    #[error("FAIL_CLOSED: erro no armazenamento WAL SQLite evidencial: {0}")]
    WalSqlite(String),
    #[error("FAIL_CLOSED: violação WORM/MMR no WormGraph: {0}")]
    WormGraph(String),
    #[error("FAIL_CLOSED: lock do serviço evidencial envenenado")]
    LockPoisoned,
    #[error("FAIL_CLOSED: material de chave ML-DSA-65 inválido: {0}")]
    InvalidKeyMaterial(String),
    #[error("FAIL_CLOSED: erro de transporte IPC evidencial: {0}")]
    Ipc(String),
    #[error("FAIL_CLOSED: implementação da superfície IPC evidencial pendente")]
    NotImplemented,
}

/// Contrato de persistência de âncora executada obrigatoriamente antes do commit no SQLite WAL.
pub trait AnchorPersistence: Send + Sync {
    /// Persiste a âncora criptográfica para `(record_hash, mmr_root, leaf_index)` antes do WAL.
    fn persist_anchor(
        &self,
        record_hash: Digest32,
        mmr_root: Digest32,
        leaf_index: usize,
    ) -> Result<String, String>;
}

/// Persistência de âncora em arquivo dedicado fora do banco SQLite WAL.
#[derive(Debug, Clone)]
pub struct FileAnchorStore {
    path: PathBuf,
}

impl FileAnchorStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AnchorPersistence for FileAnchorStore {
    fn persist_anchor(
        &self,
        _record_hash: Digest32,
        _mmr_root: Digest32,
        _leaf_index: usize,
    ) -> Result<String, String> {
        Err("FAIL_CLOSED: FileAnchorStore ainda não implementado".into())
    }
}

/// Recibo evidencial assinado com `ML-DSA-65` (FIPS 204) sobre o estado comprometido no `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEvidentialReceipt {
    pub record_hash: Digest32,
    pub mmr_root: Digest32,
    pub mmr_len: usize,
    pub leaf_index: usize,
    pub anchor_ref: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedEvidentialReceipt {
    /// Bytes canônicos com separação de domínio cobertos pela assinatura `ML-DSA-65`.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"AKG:EVIDENTIAL:RECEIPT:PAYLOAD:v1\0");
        out.extend_from_slice(&self.record_hash.0);
        out.extend_from_slice(&self.mmr_root.0);
        out.extend_from_slice(&(self.mmr_len as u64).to_le_bytes());
        out.extend_from_slice(&(self.leaf_index as u64).to_le_bytes());
        out.extend_from_slice(&(self.anchor_ref.len() as u64).to_le_bytes());
        out.extend_from_slice(self.anchor_ref.as_bytes());
        out
    }

    /// Verifica a assinatura `ML-DSA-65` contra um conjunto não-vazio de chaves públicas pinadas.
    pub fn verify_with_pinned_keys(
        &self,
        _pinned_public_keys: &[Vec<u8>],
    ) -> Result<(), EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }
}

/// Comandos NDJSON aceitos no Unix domain socket evidencial dedicado (`0o600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum EvidentialIpcCommand {
    Health,
    GetPublicKey,
    Append { envelope: EvidenceEnvelope },
    Get { record_hash: Digest32 },
}

/// Resposta NDJSON estruturada da superfície IPC evidencial.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidentialIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_public_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<SignedEvidentialReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EvidenceEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmr_root: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmr_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Par de chaves `ML-DSA-65` (FIPS 204) exclusivo do servidor evidencial.
pub struct EvidentialSigningKey {
    public_key: ml_dsa_65::PublicKey,
    private_key: ml_dsa_65::PrivateKey,
}

impl EvidentialSigningKey {
    /// Gera novo par de chaves `ML-DSA-65`.
    pub fn generate() -> Result<Self, EvidentialError> {
        let (public_key, private_key) = ml_dsa_65::try_keygen()
            .map_err(|e| EvidentialError::InvalidKeyMaterial(e.to_string()))?;
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// Carrega ou cria par de chaves `ML-DSA-65` persistido em `path` com permissão `0o600`.
    pub fn load_or_create(_path: &Path) -> Result<Self, EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }

    /// Bytes canônicos da chave pública `ML-DSA-65` (1952 bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        use fips204::traits::SerDes;
        self.public_key.clone().into_bytes().to_vec()
    }

    /// Assina `message` com `ML-DSA-65` sob [`EVIDENTIAL_MLDSA65_CONTEXT`].
    pub fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, EvidentialError> {
        let _ = &self.private_key;
        Err(EvidentialError::NotImplemented)
    }
}

/// Serviço evidencial isolado combinando `WormGraph`, SQLite WAL dedicado, âncora e `ML-DSA-65`.
pub struct EvidentialService {
    _private: (),
}

impl EvidentialService {
    /// Abre (ou cria) o serviço evidencial com WAL SQLite dedicado e reidrata `WormGraph`.
    pub async fn open(
        _db_path: &Path,
        _signing_key: EvidentialSigningKey,
        _anchor: Arc<dyn AnchorPersistence>,
    ) -> Result<Self, EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }

    /// Retorna os bytes da chave pública `ML-DSA-65` do daemon evidencial.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        Vec::new()
    }

    /// Persiste âncora antes de confirmar o SQLite WAL e adiciona o envelope ao `WormGraph`.
    pub async fn append(
        &self,
        _envelope: EvidenceEnvelope,
    ) -> Result<SignedEvidentialReceipt, EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }

    /// Consulta envelope comprometido no `WormGraph` evidencial.
    pub async fn get(&self, _record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }

    /// Retorna `(mmr_root, mmr_len)` atuais do `WormGraph`.
    pub async fn mmr_state(&self) -> (Digest32, usize) {
        (Digest32::ZERO, 0)
    }

    /// Verifica conectividade do SQLite WAL evidencial.
    pub fn health_check(&self) -> Result<(), EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }

    /// Executa `PRAGMA wal_checkpoint(TRUNCATE)` no SQLite WAL evidencial.
    pub fn wal_checkpoint_truncate(&self) -> Result<(), EvidentialError> {
        Err(EvidentialError::NotImplemented)
    }
}

/// Inicia o listener Unix domain socket evidencial dedicado (`0o600` + `SO_PEERCRED`).
pub async fn serve_evidential_unix_socket_with_shutdown<F>(
    _socket_path: &Path,
    _service: Arc<EvidentialService>,
    _peer_policy: PeerAuthPolicy,
    _shutdown: F,
    _drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "FAIL_CLOSED: serve_evidential_unix_socket_with_shutdown pendente",
    ))
}

/// Envia comando IPC ao socket evidencial validando recibos contra chaves `ML-DSA-65` pinadas.
pub async fn send_evidential_ipc_command_pinned(
    _socket_path: &Path,
    _cmd: &EvidentialIpcCommand,
    _pinned_public_keys: &[Vec<u8>],
) -> Result<EvidentialIpcResponse, EvidentialError> {
    Err(EvidentialError::NotImplemented)
}
