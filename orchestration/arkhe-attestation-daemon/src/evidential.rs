//! Superfície IPC evidencial isolada (`0o600` Unix domain socket + `SO_PEERCRED` +
//! `WormGraph` + WAL SQLite dedicado + recibos assinados com chave pinada `ML-DSA-65`).
//!
//! Mantém o armazenamento evidencial (socket Unix, banco SQLite WAL, âncora e chave
//! `ML-DSA-65`) fisicamente separado do razão de atestação constitucional (`ledger.rs`)
//! para impedir contaminação entre superfícies.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub use arkhe_core::WorkloadIdentity;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_pqc_core::{
    generate_ml_dsa_65_keypair, MlDsa65PrivateKey, MlDsa65PublicKey, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN,
};
use arkhe_wormgraph::WormGraph;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

pub use crate::evidential_ipc::{
    default_evidential_ipc_server_limits, send_evidential_ipc_command_pinned,
    serve_evidential_unix_socket_with_limits_and_shutdown,
    serve_evidential_unix_socket_with_shutdown,
};
use crate::evidential_persistence::{
    read_secret_file_strict_0600, sync_parent_dir, write_secret_file_atomic_0600,
    EvidentialPersistenceActor, PersistAppendPayload, MAX_MLDSA65_KEY_FILE_BYTES,
};
pub use crate::evidential_persistence::{AnchorPersistence, FileAnchorStore};
use crate::ledger::SqliteDurabilityPolicy;

/// Contexto canônico de separação de domínio FIPS 204 para recibos IPC evidenciais
/// com `WorkloadIdentity` vinculada obrigatoriamente.
pub const EVIDENTIAL_MLDSA65_CONTEXT: &[u8] = b"AKG:EVIDENTIAL-IPC:RECEIPT:v2";

/// Limite máximo de tamanho de requisição IPC evidencial (1 MiB).
pub const MAX_EVIDENTIAL_IPC_LINE_BYTES: usize = 1_048_576;

/// Capacidade máxima padrão de operações em voo no actor dedicado de persistência evidencial.
pub const DEFAULT_EVIDENTIAL_MAX_IN_FLIGHT: usize = 64;

/// Envelope operacional de persistência evidencial com fila limitada fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidentialPersistenceEnvelope {
    /// Limite estrito de operações de persistência em voo aceitas simultaneamente.
    /// Quando saturado, novas operações falham fechadas com [`EvidentialError::QueueSaturated`].
    pub max_in_flight: usize,
}

impl EvidentialPersistenceEnvelope {
    /// Constrói um envelope de persistência validando `max_in_flight >= 1` em modo fail-closed.
    pub fn new(max_in_flight: usize) -> Result<Self, EvidentialError> {
        if max_in_flight == 0 {
            return Err(EvidentialError::InvalidPersistenceEnvelope(
                "max_in_flight deve ser maior ou igual a 1".into(),
            ));
        }
        Ok(Self { max_in_flight })
    }
}

impl Default for EvidentialPersistenceEnvelope {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_EVIDENTIAL_MAX_IN_FLIGHT,
        }
    }
}

/// Tamanho canônico da chave pública ML-DSA-65 (FIPS 204): 1952 bytes.
pub const EVIDENTIAL_MLDSA65_PK_LEN: usize = ML_DSA_65_PK_LEN;

/// Tamanho canônico da chave privada ML-DSA-65 (FIPS 204): 4032 bytes.
pub const EVIDENTIAL_MLDSA65_SK_LEN: usize = ML_DSA_65_SK_LEN;

/// Tamanho canônico da assinatura ML-DSA-65 (FIPS 204): 3309 bytes.
pub const EVIDENTIAL_MLDSA65_SIG_LEN: usize = ML_DSA_65_SIG_LEN;

/// Limite padrão de operações bloqueantes simultâneas (SQLite WAL/fsync/âncora) no pool `spawn_blocking`.
pub const DEFAULT_MAX_BLOCKING_OPS: usize = 8;

/// Timeout padrão aplicado a sondas de saúde assíncronas (`AsyncHealthCheck` / `HealthRegistry`).
pub const DEFAULT_HEALTH_TIMEOUT: Duration = Duration::from_millis(1500);

/// Envelope operacional de I/O bloqueante e sondas de saúde do serviço evidencial e IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidentialIoEnvelope {
    /// Número máximo de operações bloqueantes simultâneas permitidas via `tokio::sync::Semaphore`.
    pub max_blocking_ops: usize,
    /// Timeout máximo permitido para sondas de saúde assíncronas.
    pub health_timeout: Duration,
}

impl Default for EvidentialIoEnvelope {
    fn default() -> Self {
        Self {
            max_blocking_ops: DEFAULT_MAX_BLOCKING_OPS,
            health_timeout: DEFAULT_HEALTH_TIMEOUT,
        }
    }
}

impl EvidentialIoEnvelope {
    /// Constrói e valida um [`EvidentialIoEnvelope`] em modo fail-closed.
    pub fn new(max_blocking_ops: usize, health_timeout: Duration) -> Result<Self, EvidentialError> {
        let envelope = Self {
            max_blocking_ops,
            health_timeout,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Valida os limites operacionais do envelope em modo fail-closed.
    pub fn validate(&self) -> Result<(), EvidentialError> {
        if self.max_blocking_ops == 0 {
            return Err(EvidentialError::InvalidIoEnvelope(
                "max_blocking_ops deve ser maior que zero".into(),
            ));
        }
        if self.health_timeout.is_zero() {
            return Err(EvidentialError::InvalidIoEnvelope(
                "health_timeout deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

/// Resultado determinístico da prévia incremental de raiz `AKG-MMR-v2` em `O(log N)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrRootPreview {
    /// Índice da próxima folha no acumulador MMR.
    pub leaf_index: usize,
    /// Total de folhas após a anexação da nova folha.
    pub mmr_len: usize,
    /// Próxima raiz `AKG-MMR-v2` calculada incrementalmente a partir dos picos atuais.
    pub mmr_root: Digest32,
}

/// Calcula em `O(log N)` a próxima raiz `AKG-MMR-v2` a partir dos picos atuais
/// `(prev_leaf_count, prev_peaks)` sem reconstruir folhas históricas.
pub fn preview_incremental_mmr_root(
    prev_leaf_count: u64,
    prev_peaks: &[Digest32],
    next_record_hash: Digest32,
) -> Result<MmrRootPreview, EvidentialError> {
    let leaf_index = usize::try_from(prev_leaf_count).map_err(|_| {
        EvidentialError::WormGraph("overflow de índice de folha na prévia incremental MMR".into())
    })?;
    let snapshot =
        arkhe_wormgraph::regenerate::advance_peaks(prev_leaf_count, prev_peaks, next_record_hash)
            .map_err(|status| {
            EvidentialError::WormGraph(format!(
                "falha ao avançar picos MMR na prévia incremental: {status:?}"
            ))
        })?;
    let mmr_len = usize::try_from(snapshot.leaf_count).map_err(|_| {
        EvidentialError::WormGraph("overflow de comprimento MMR na prévia incremental".into())
    })?;
    Ok(MmrRootPreview {
        leaf_index,
        mmr_len,
        mmr_root: snapshot.root,
    })
}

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
    #[error("FAIL_CLOSED: recibo evidencial rejeitado sem WorkloadIdentity vinculada")]
    MissingWorkloadIdentity,
    #[error("FAIL_CLOSED: WorkloadIdentity inválida no recibo evidencial: {0}")]
    InvalidWorkloadIdentity(String),
    #[error("FAIL_CLOSED: identidade de workload divergente no recibo evidencial")]
    WorkloadIdentityMismatch,
    #[error(
        "FAIL_CLOSED: fila de persistência evidencial saturada (max_in_flight={max_in_flight})"
    )]
    QueueSaturated { max_in_flight: usize },
    #[error("FAIL_CLOSED: envelope de persistência evidencial inválido: {0}")]
    InvalidPersistenceEnvelope(String),
    #[error("FAIL_CLOSED: actor de persistência evidencial indisponível ou encerrado")]
    PersistenceActorUnavailable,
    #[error("FAIL_CLOSED: envelope operacional de I/O evidencial inválido: {0}")]
    InvalidIoEnvelope(String),
    #[error("FAIL_CLOSED: falha no isolamento de tarefa bloqueante evidencial: {0}")]
    BlockingIo(String),
}

/// Recibo evidencial assinado com `ML-DSA-65` (FIPS 204) sobre o estado comprometido no `WormGraph`,
/// criptograficamente vinculado à [`WorkloadIdentity`] canônica do workload emissor.
///
/// Contrato de esquema fechado (F0.1): rejeita campos desconhecidos em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEvidentialReceipt {
    pub record_hash: Digest32,
    pub mmr_root: Digest32,
    pub mmr_len: usize,
    pub leaf_index: usize,
    pub anchor_ref: String,
    pub workload_identity: WorkloadIdentity,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedEvidentialReceipt {
    /// Bytes canônicos com separação de domínio cobertos pela assinatura `ML-DSA-65`,
    /// vinculando obrigatoriamente a [`WorkloadIdentity`] canônica.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"AKG:EVIDENTIAL:RECEIPT:PAYLOAD:v2\0");
        out.extend_from_slice(&self.record_hash.0);
        out.extend_from_slice(&self.mmr_root.0);
        out.extend_from_slice(&(self.mmr_len as u64).to_le_bytes());
        out.extend_from_slice(&(self.leaf_index as u64).to_le_bytes());
        out.extend_from_slice(&(self.anchor_ref.len() as u64).to_le_bytes());
        out.extend_from_slice(self.anchor_ref.as_bytes());
        let wi_bytes = self.workload_identity.canonical_bytes();
        out.extend_from_slice(&(wi_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&wi_bytes);
        out
    }

    /// Verifica a [`WorkloadIdentity`] vinculada e a assinatura `ML-DSA-65` contra um conjunto
    /// não-vazio de chaves públicas pinadas em modo fail-closed.
    pub fn verify_with_pinned_keys(
        &self,
        pinned_public_keys: &[Vec<u8>],
    ) -> Result<(), EvidentialError> {
        self.workload_identity
            .validate()
            .map_err(|e| EvidentialError::InvalidWorkloadIdentity(e.to_string()))?;
        if pinned_public_keys.is_empty() {
            return Err(EvidentialError::UntrustedPublicKey);
        }
        let pk_bytes = hex::decode(&self.public_key_hex).map_err(|e| {
            EvidentialError::InvalidSignature(format!("public_key_hex inválido: {e}"))
        })?;
        if !pinned_public_keys.iter().any(|pinned| pinned == &pk_bytes) {
            return Err(EvidentialError::UntrustedPublicKey);
        }
        if pk_bytes.len() != EVIDENTIAL_MLDSA65_PK_LEN {
            return Err(EvidentialError::InvalidSignature(
                "comprimento inválido da chave pública ML-DSA-65".into(),
            ));
        }
        let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).map_err(|e| {
            EvidentialError::InvalidSignature(format!("chave pública ML-DSA-65 inválida: {e}"))
        })?;

        let sig_bytes = hex::decode(&self.signature_hex).map_err(|e| {
            EvidentialError::InvalidSignature(format!("signature_hex inválido: {e}"))
        })?;
        if sig_bytes.len() != EVIDENTIAL_MLDSA65_SIG_LEN {
            return Err(EvidentialError::InvalidSignature(
                "comprimento inválido da assinatura ML-DSA-65".into(),
            ));
        }

        let msg = self.canonical_signing_bytes();
        if pk
            .verify(&msg, &sig_bytes, EVIDENTIAL_MLDSA65_CONTEXT)
            .is_err()
        {
            return Err(EvidentialError::InvalidSignature(
                "assinatura ML-DSA-65 rejeitada na verificação FIPS 204".into(),
            ));
        }
        Ok(())
    }

    /// Verifica a assinatura `ML-DSA-65` contra chaves pinadas e exige correspondência exata
    /// com a `WorkloadIdentity` esperada em modo fail-closed.
    pub fn verify_with_pinned_keys_and_workload(
        &self,
        pinned_public_keys: &[Vec<u8>],
        expected_workload_identity: &WorkloadIdentity,
    ) -> Result<(), EvidentialError> {
        expected_workload_identity
            .validate()
            .map_err(|e| EvidentialError::InvalidWorkloadIdentity(e.to_string()))?;
        self.verify_with_pinned_keys(pinned_public_keys)?;
        if &self.workload_identity != expected_workload_identity {
            return Err(EvidentialError::WorkloadIdentityMismatch);
        }
        Ok(())
    }
}

/// Comandos NDJSON aceitos no Unix domain socket evidencial dedicado (`0o600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum EvidentialIpcCommand {
    Health,
    GetPublicKey,
    Append {
        envelope: EvidenceEnvelope,
        #[serde(default)]
        workload_identity: Option<WorkloadIdentity>,
    },
    Get {
        record_hash: Digest32,
    },
}

/// Resposta NDJSON estruturada da superfície IPC evidencial.
///
/// Contrato de esquema fechado (F0.1): rejeita campos desconhecidos em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Formato JSON persistido da chave `ML-DSA-65` (`0o600`).
///
/// Contrato de esquema fechado (F0.1): rejeita campos desconhecidos em modo fail-closed
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMlDsa65KeyFile {
    public_key_hex: String,
    private_key_hex: String,
}

/// Par de chaves `ML-DSA-65` (FIPS 204) exclusivo do servidor evidencial.
pub struct EvidentialSigningKey {
    public_key: MlDsa65PublicKey,
    private_key: MlDsa65PrivateKey,
}

impl EvidentialSigningKey {
    /// Gera novo par de chaves `ML-DSA-65`.
    pub fn generate() -> Result<Self, EvidentialError> {
        let (public_key, private_key) = generate_ml_dsa_65_keypair()
            .map_err(|e| EvidentialError::InvalidKeyMaterial(e.to_string()))?;
        Ok(Self {
            public_key,
            private_key,
        })
    }

    /// Carrega ou cria par de chaves `ML-DSA-65` persistido em `path` com permissão `0o600`.
    pub fn load_or_create(path: &Path) -> Result<Self, EvidentialError> {
        let key_exists = match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(EvidentialError::InvalidKeyMaterial(format!(
                    "falha ao inspecionar metadados da chave ML-DSA-65 em '{}': {e}",
                    path.display()
                )));
            }
        };
        if key_exists {
            let raw_bytes = read_secret_file_strict_0600(path, MAX_MLDSA65_KEY_FILE_BYTES)
                .map_err(|e| {
                    EvidentialError::InvalidKeyMaterial(format!(
                        "falha ao ler chave ML-DSA-65 em '{}': {e}",
                        path.display()
                    ))
                })?;
            let raw = String::from_utf8(raw_bytes).map_err(|e| {
                EvidentialError::InvalidKeyMaterial(format!(
                    "codificação UTF-8 inválida na chave ML-DSA-65 em '{}': {e}",
                    path.display()
                ))
            })?;
            let parsed: PersistedMlDsa65KeyFile =
                serde_json::from_str(raw.trim()).map_err(|e| {
                    EvidentialError::InvalidKeyMaterial(format!(
                        "formato inválido da chave ML-DSA-65 em '{}': {e}",
                        path.display()
                    ))
                })?;
            let pk_bytes = hex::decode(parsed.public_key_hex.trim()).map_err(|e| {
                EvidentialError::InvalidKeyMaterial(format!("pk hex inválido: {e}"))
            })?;
            let sk_bytes = hex::decode(parsed.private_key_hex.trim()).map_err(|e| {
                EvidentialError::InvalidKeyMaterial(format!("sk hex inválido: {e}"))
            })?;
            if pk_bytes.len() != EVIDENTIAL_MLDSA65_PK_LEN {
                return Err(EvidentialError::InvalidKeyMaterial(
                    "comprimento inválido da chave pública ML-DSA-65".into(),
                ));
            }
            if sk_bytes.len() != EVIDENTIAL_MLDSA65_SK_LEN {
                return Err(EvidentialError::InvalidKeyMaterial(
                    "comprimento inválido da chave privada ML-DSA-65".into(),
                ));
            }
            let public_key = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|e| EvidentialError::InvalidKeyMaterial(e.to_string()))?;
            let private_key = MlDsa65PrivateKey::from_bytes(&sk_bytes)
                .map_err(|e| EvidentialError::InvalidKeyMaterial(e.to_string()))?;
            return Ok(Self {
                public_key,
                private_key,
            });
        }

        let generated = Self::generate()?;
        let persisted = PersistedMlDsa65KeyFile {
            public_key_hex: hex::encode(generated.public_key.to_bytes()),
            private_key_hex: hex::encode(generated.private_key.to_bytes()),
        };
        let encoded = serde_json::to_string(&persisted)
            .map_err(|e| EvidentialError::InvalidKeyMaterial(e.to_string()))?;
        write_secret_file_atomic_0600(path, encoded.as_bytes()).map_err(|e| {
            EvidentialError::InvalidKeyMaterial(format!(
                "falha ao persistir chave ML-DSA-65 em '{}': {e}",
                path.display()
            ))
        })?;
        Ok(generated)
    }

    /// Bytes canônicos da chave pública `ML-DSA-65` (1952 bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes().to_vec()
    }

    /// Assina `message` com `ML-DSA-65` sob [`EVIDENTIAL_MLDSA65_CONTEXT`].
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EvidentialError> {
        let sig = self
            .private_key
            .sign(message, EVIDENTIAL_MLDSA65_CONTEXT)
            .map_err(|e| EvidentialError::InvalidSignature(e.to_string()))?;
        Ok(sig.to_vec())
    }
}

/// Calcula em `O(log N)` a próxima raiz `AKG-MMR-v2` a partir do instantâneo de picos
/// atuais `(leaf_count, peaks)` sem reconstruir as folhas históricas.
fn preview_next_mmr_root_from_peaks(
    leaf_count: u64,
    peaks: &[Digest32],
    leaf: Digest32,
) -> Digest32 {
    let mut current = arkhe_mmr::leaf_hash(&leaf.0);
    let mut next_peaks: Vec<[u8; 32]> = peaks.iter().map(|p| p.0).collect();
    let mut trailing = leaf_count;
    while (trailing & 1) == 1 {
        if let Some(left_peak) = next_peaks.pop() {
            current = arkhe_mmr::node_hash(&left_peak, &current);
        }
        trailing >>= 1;
    }
    next_peaks.push(current);
    let next_leaf_count = leaf_count.saturating_add(1);
    Digest32(arkhe_mmr::bag_peaks(next_leaf_count, &next_peaks))
}

/// Serviço evidencial isolado combinando `WormGraph`, SQLite WAL dedicado, âncora e `ML-DSA-65`.
pub struct EvidentialService {
    persistence: EvidentialPersistenceActor,
    in_flight_permits: Semaphore,
    graph: WormGraph,
    write_lock: AsyncMutex<()>,
    signing_key: EvidentialSigningKey,
    persistence_envelope: EvidentialPersistenceEnvelope,
    io_envelope: EvidentialIoEnvelope,
}

impl EvidentialService {
    /// Abre (ou cria) o serviço evidencial com WAL SQLite dedicado, reidrata `WormGraph`
    /// e aplica o [`EvidentialPersistenceEnvelope`] padrão.
    pub async fn open(
        db_path: &Path,
        signing_key: EvidentialSigningKey,
        anchor: Arc<dyn AnchorPersistence>,
    ) -> Result<Self, EvidentialError> {
        Self::open_with_envelope(
            db_path,
            signing_key,
            anchor,
            EvidentialPersistenceEnvelope::default(),
        )
        .await
    }

    /// Abre (ou cria) o serviço evidencial com WAL SQLite dedicado, aplica e verifica a política
    /// de durabilidade via [`crate::ledger::SqliteDurabilityPolicy::apply_and_verify`], reidrata
    /// o `WormGraph` com validação fail-closed de integridade (`record_hash`, `mmr_root`,
    /// `leaf_index`, `workload_identity_json` e `anchor_ref`) e aplica o
    /// [`EvidentialPersistenceEnvelope`] explícito em modo fail-closed.
    pub async fn open_with_envelope(
        db_path: &Path,
        signing_key: EvidentialSigningKey,
        anchor: Arc<dyn AnchorPersistence>,
        persistence_envelope: EvidentialPersistenceEnvelope,
    ) -> Result<Self, EvidentialError> {
        if persistence_envelope.max_in_flight == 0 {
            return Err(EvidentialError::InvalidPersistenceEnvelope(
                "max_in_flight deve ser maior ou igual a 1".into(),
            ));
        }
        let io_envelope = EvidentialIoEnvelope::default();
        let db_path_owned = db_path.to_path_buf();
        let (conn, persisted_rows) = tokio::task::spawn_blocking(move || {
            if let Some(parent) = db_path_owned.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        EvidentialError::WalSqlite(format!(
                            "falha ao criar diretório do WAL evidencial '{}': {e}",
                            parent.display()
                        ))
                    })?;
                }
            }
            let existed = db_path_owned.exists();
            let conn = Connection::open(&db_path_owned).map_err(|e| {
                EvidentialError::WalSqlite(format!("falha ao abrir WAL SQLite: {e}"))
            })?;
            SqliteDurabilityPolicy::apply_and_verify(&conn).map_err(|e| {
                EvidentialError::WalSqlite(format!(
                    "política de durabilidade SQLite WAL violada: {e}"
                ))
            })?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS evidential_records (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     record_hash TEXT UNIQUE NOT NULL,
                     envelope_json TEXT NOT NULL,
                     workload_identity_json TEXT NOT NULL,
                     mmr_root TEXT NOT NULL,
                     leaf_index INTEGER NOT NULL,
                     anchor_ref TEXT NOT NULL
                 );",
            )
            .map_err(|e| {
                EvidentialError::WalSqlite(format!("falha ao inicializar esquema WAL: {e}"))
            })?;
            if !existed {
                sync_parent_dir(&db_path_owned).map_err(|e| {
                    EvidentialError::WalSqlite(format!(
                        "falha ao sincronizar diretório pai do WAL evidencial '{}': {e}",
                        db_path_owned.display()
                    ))
                })?;
            }

            struct PersistedEvidentialRow {
                record_hash: String,
                envelope: EvidenceEnvelope,
                mmr_root: String,
                leaf_index: usize,
            }

            let mut persisted_rows: Vec<PersistedEvidentialRow> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT record_hash, envelope_json, workload_identity_json, mmr_root, leaf_index, anchor_ref
                         FROM evidential_records
                         ORDER BY seq ASC",
                    )
                    .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, String>(5)?,
                        ))
                    })
                    .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;
                for row in rows {
                    let (
                        record_hash,
                        raw_envelope_json,
                        raw_workload_identity_json,
                        mmr_root,
                        raw_leaf_index,
                        anchor_ref,
                    ) = row.map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;
                    let leaf_index = usize::try_from(raw_leaf_index).map_err(|_| {
                        EvidentialError::WalSqlite(format!(
                            "leaf_index inválido no WAL evidencial: {raw_leaf_index}"
                        ))
                    })?;
                    let envelope: EvidenceEnvelope = serde_json::from_str(&raw_envelope_json)
                        .map_err(|e| {
                            EvidentialError::WalSqlite(format!("envelope corrompido no WAL: {e}"))
                        })?;
                    let workload_identity: WorkloadIdentity =
                        serde_json::from_str(&raw_workload_identity_json).map_err(|e| {
                            EvidentialError::WalSqlite(format!(
                                "WorkloadIdentity corrompida no WAL: {e}"
                            ))
                        })?;
                    workload_identity.validate().map_err(|e| {
                        EvidentialError::WalSqlite(format!("WorkloadIdentity inválida no WAL: {e}"))
                    })?;
                    if anchor_ref.trim().is_empty() || anchor_ref.trim() == "PENDING_ANCHOR" {
                        return Err(EvidentialError::WalSqlite(format!(
                            "anchor_ref inválido ou pendente no WAL evidencial (leaf_index={leaf_index})"
                        )));
                    }
                    persisted_rows.push(PersistedEvidentialRow {
                        record_hash,
                        envelope,
                        mmr_root,
                        leaf_index,
                    });
                }
            }
            Ok::<_, EvidentialError>((conn, persisted_rows))
        })
        .await
        .map_err(|_| EvidentialError::PersistenceActorUnavailable)??;

        let graph = WormGraph::new();
        for (expected_leaf_index, row) in persisted_rows.into_iter().enumerate() {
            if row.leaf_index != expected_leaf_index {
                return Err(EvidentialError::WalSqlite(format!(
                    "leaf_index divergente na reidratação do WAL evidencial (esperado={expected_leaf_index}, armazenado={})",
                    row.leaf_index
                )));
            }
            let canonical_hash = WormGraph::compute_record_hash(&row.envelope);
            if row.envelope.record_hash != canonical_hash
                || row.record_hash != row.envelope.record_hash.to_hex()
            {
                return Err(EvidentialError::WalSqlite(format!(
                    "record_hash divergente na reidratação do WAL evidencial (leaf_index={expected_leaf_index}, armazenado={}, envelope={}, canônico={})",
                    row.record_hash,
                    row.envelope.record_hash.to_hex(),
                    canonical_hash.to_hex()
                )));
            }
            graph
                .append_verified(row.envelope)
                .await
                .map_err(EvidentialError::WormGraph)?;
            let actual_mmr_root = graph.mmr_root().await.to_hex();
            if row.mmr_root != actual_mmr_root {
                return Err(EvidentialError::WalSqlite(format!(
                    "mmr_root divergente na reidratação do WAL evidencial (leaf_index={expected_leaf_index}, armazenado={}, esperado={actual_mmr_root})",
                    row.mmr_root
                )));
            }
        }

        let committed_leaf_count = graph.mmr_len().await;
        let anchor_for_reconcile = Arc::clone(&anchor);
        let reconciled = tokio::task::spawn_blocking(move || {
            anchor_for_reconcile
                .reconcile_with_wal_tip(committed_leaf_count)
                .map_err(EvidentialError::AnchorPersistenceFailed)
        })
        .await
        .map_err(|_| EvidentialError::PersistenceActorUnavailable)??;
        if reconciled > 0 {
            tracing::warn!(
                reconciled_orphans = reconciled,
                committed_leaf_count,
                "âncoras órfãs reconciliadas na inicialização contra o topo do SQLite WAL"
            );
        }

        let persistence =
            EvidentialPersistenceActor::spawn(conn, anchor, persistence_envelope.max_in_flight)?;

        Ok(Self {
            persistence,
            in_flight_permits: Semaphore::new(persistence_envelope.max_in_flight),
            graph,
            write_lock: AsyncMutex::new(()),
            signing_key,
            persistence_envelope,
            io_envelope,
        })
    }

    /// Abre (ou cria) o serviço evidencial aplicando um [`EvidentialIoEnvelope`] explícito
    /// em modo fail-closed (mapeando `max_blocking_ops` para o limite de fila do actor dedicado).
    pub async fn open_with_io_envelope(
        db_path: &Path,
        signing_key: EvidentialSigningKey,
        anchor: Arc<dyn AnchorPersistence>,
        io_envelope: EvidentialIoEnvelope,
    ) -> Result<Self, EvidentialError> {
        io_envelope.validate()?;
        let persistence_envelope =
            EvidentialPersistenceEnvelope::new(io_envelope.max_blocking_ops)?;
        let mut service =
            Self::open_with_envelope(db_path, signing_key, anchor, persistence_envelope).await?;
        service.io_envelope = io_envelope;
        Ok(service)
    }

    /// Retorna o envelope operacional de persistência evidencial ativo.
    pub fn persistence_envelope(&self) -> EvidentialPersistenceEnvelope {
        self.persistence_envelope
    }

    /// Retorna o envelope operacional de I/O configurado para este serviço evidencial.
    pub fn io_envelope(&self) -> EvidentialIoEnvelope {
        self.io_envelope
    }

    /// Calcula em `O(log N)` a próxima raiz `AKG-MMR-v2` resultante da inserção de `leaf`
    /// utilizando apenas os picos atuais do `WormGraph`, sem reconstrução completa `O(N)`.
    pub async fn preview_next_root(&self, leaf: Digest32) -> Digest32 {
        let (leaf_count, peaks) = self.graph.mmr_peaks_snapshot().await;
        preview_next_mmr_root_from_peaks(leaf_count, &peaks, leaf)
    }

    /// Retorna os bytes da chave pública `ML-DSA-65` do daemon evidencial.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.signing_key.public_key_bytes()
    }

    /// Calcula em `O(log N)` a prévia da próxima raiz `AKG-MMR-v2` para `next_record_hash`
    /// a partir do snapshot de picos do `WormGraph`.
    pub async fn preview_next_mmr_root(
        &self,
        next_record_hash: Digest32,
    ) -> Result<MmrRootPreview, EvidentialError> {
        let (leaf_count, peaks) = self.graph.mmr_peaks_snapshot().await;
        preview_incremental_mmr_root(leaf_count, &peaks, next_record_hash)
    }

    /// Persiste âncora antes de confirmar o SQLite WAL e adiciona o envelope ao `WormGraph`.
    ///
    /// Caso a persistência de âncora falhe, a transação SQLite WAL sofre rollback atômico e
    /// o `WormGraph` permanece inalterado.
    pub async fn append(
        &self,
        envelope: EvidenceEnvelope,
        workload_identity: Option<WorkloadIdentity>,
    ) -> Result<SignedEvidentialReceipt, EvidentialError> {
        let _in_flight_permit =
            self.in_flight_permits
                .try_acquire()
                .map_err(|_| EvidentialError::QueueSaturated {
                    max_in_flight: self.persistence_envelope.max_in_flight,
                })?;
        let _write_guard = self.write_lock.lock().await;

        let workload_identity =
            workload_identity.ok_or(EvidentialError::MissingWorkloadIdentity)?;
        workload_identity
            .validate()
            .map_err(|e| EvidentialError::InvalidWorkloadIdentity(e.to_string()))?;

        self.validate_envelope_before_commit(&envelope).await?;

        let id = envelope.record_hash;
        if let Some(existing) = self
            .graph
            .get(id)
            .await
            .map_err(EvidentialError::WormGraph)?
        {
            if existing != envelope {
                return Err(EvidentialError::WormGraph(
                    "same record_hash bound to different envelope".into(),
                ));
            }
            let (mmr_root, leaf_index, anchor_ref, persisted_wi) =
                self.load_persisted_meta(id).await?;
            if persisted_wi != workload_identity {
                return Err(EvidentialError::WorkloadIdentityMismatch);
            }
            let mmr_len = self.graph.mmr_len().await;
            if leaf_index >= mmr_len {
                return Err(EvidentialError::WalSqlite(format!(
                    "leaf_index fora de faixa sob retry idempotente (leaf_index={leaf_index}, mmr_len={mmr_len})"
                )));
            }
            if leaf_index + 1 == mmr_len {
                let tip_root = self.graph.mmr_root().await;
                if mmr_root != tip_root {
                    return Err(EvidentialError::WalSqlite(format!(
                        "mmr_root divergente no topo do WormGraph sob retry idempotente (armazenado={}, esperado={})",
                        mmr_root.to_hex(),
                        tip_root.to_hex()
                    )));
                }
            }
            return self.sign_receipt(id, mmr_root, mmr_len, leaf_index, anchor_ref, persisted_wi);
        }

        // Calcula a próxima raiz MMR determinística em O(log N) a partir dos picos atuais.
        let preview = self.preview_next_mmr_root(id).await?;
        let next_leaf_index = preview.leaf_index;
        let next_mmr_len = preview.mmr_len;
        let next_mmr_root = preview.mmr_root;

        let envelope_json = serde_json::to_string(&envelope).map_err(|e| {
            EvidentialError::WalSqlite(format!("falha ao serializar envelope: {e}"))
        })?;
        let workload_identity_json = serde_json::to_string(&workload_identity).map_err(|e| {
            EvidentialError::WalSqlite(format!("falha ao serializar WorkloadIdentity: {e}"))
        })?;
        let record_hex = id.to_hex();
        let mmr_root_hex = next_mmr_root.to_hex();

        let anchor_ref = self
            .persistence
            .persist_append(PersistAppendPayload {
                record_hash: id,
                record_hex,
                envelope_json,
                workload_identity_json,
                next_mmr_root,
                mmr_root_hex,
                next_leaf_index,
            })
            .await?;

        self.graph
            .append_verified(envelope)
            .await
            .map_err(EvidentialError::WormGraph)?;
        let committed_root = self.graph.mmr_root().await;
        if committed_root != next_mmr_root {
            return Err(EvidentialError::WormGraph(
                "divergência interna de raiz MMR após commit no WormGraph".into(),
            ));
        }

        self.sign_receipt(
            id,
            committed_root,
            next_mmr_len,
            next_leaf_index,
            anchor_ref,
            workload_identity,
        )
    }

    async fn validate_envelope_before_commit(
        &self,
        envelope: &EvidenceEnvelope,
    ) -> Result<(), EvidentialError> {
        if envelope.kind.trim().is_empty() {
            return Err(EvidentialError::WormGraph(
                "envelope kind cannot be empty".into(),
            ));
        }
        if envelope.record_hash == Digest32::ZERO {
            return Err(EvidentialError::WormGraph(
                "envelope record_hash cannot be zero".into(),
            ));
        }
        if envelope.payload_digest == Digest32::ZERO {
            return Err(EvidentialError::WormGraph(
                "envelope payload_digest cannot be zero".into(),
            ));
        }
        let expected_hash = WormGraph::compute_record_hash(envelope);
        if envelope.record_hash != expected_hash {
            return Err(EvidentialError::WormGraph(
                "envelope record_hash does not match canonical digest".into(),
            ));
        }
        let mut seen = HashSet::with_capacity(envelope.causal_parents.len());
        for parent in &envelope.causal_parents {
            if *parent == Digest32::ZERO {
                return Err(EvidentialError::WormGraph(
                    "causal parent cannot be zero".into(),
                ));
            }
            if *parent == envelope.record_hash {
                return Err(EvidentialError::WormGraph(
                    "envelope cannot reference itself as causal parent".into(),
                ));
            }
            if !seen.insert(*parent) {
                return Err(EvidentialError::WormGraph(
                    "duplicate causal parent in envelope".into(),
                ));
            }
            if self
                .graph
                .get(*parent)
                .await
                .map_err(EvidentialError::WormGraph)?
                .is_none()
            {
                return Err(EvidentialError::WormGraph(format!(
                    "missing causal parent {} in WormGraph",
                    parent.to_hex()
                )));
            }
        }
        Ok(())
    }

    async fn load_persisted_meta(
        &self,
        record_hash: Digest32,
    ) -> Result<(Digest32, usize, String, WorkloadIdentity), EvidentialError> {
        self.persistence.load_persisted_meta(record_hash).await
    }

    fn sign_receipt(
        &self,
        record_hash: Digest32,
        mmr_root: Digest32,
        mmr_len: usize,
        leaf_index: usize,
        anchor_ref: String,
        workload_identity: WorkloadIdentity,
    ) -> Result<SignedEvidentialReceipt, EvidentialError> {
        workload_identity
            .validate()
            .map_err(|e| EvidentialError::InvalidWorkloadIdentity(e.to_string()))?;
        let mut receipt = SignedEvidentialReceipt {
            record_hash,
            mmr_root,
            mmr_len,
            leaf_index,
            anchor_ref,
            workload_identity,
            public_key_hex: hex::encode(self.signing_key.public_key_bytes()),
            signature_hex: String::new(),
        };
        let msg = receipt.canonical_signing_bytes();
        let sig = self.signing_key.sign(&msg)?;
        receipt.signature_hex = hex::encode(sig);
        Ok(receipt)
    }

    /// Consulta envelope comprometido no `WormGraph` evidencial.
    pub async fn get(
        &self,
        record_hash: Digest32,
    ) -> Result<Option<EvidenceEnvelope>, EvidentialError> {
        self.graph
            .get(record_hash)
            .await
            .map_err(EvidentialError::WormGraph)
    }

    /// Retorna `(mmr_root, mmr_len)` atuais do `WormGraph`.
    pub async fn mmr_state(&self) -> (Digest32, usize) {
        (self.graph.mmr_root().await, self.graph.mmr_len().await)
    }

    /// Verifica conectividade do SQLite WAL evidencial sem bloquear o runtime Tokio.
    pub async fn health_check(&self) -> Result<(), EvidentialError> {
        self.persistence.health_check().await
    }

    /// Verifica conectividade do SQLite WAL evidencial via actor dedicado aplicando
    /// o timeout explícito de [`EvidentialIoEnvelope`].
    pub async fn health_check_async(&self) -> Result<(), EvidentialError> {
        tokio::time::timeout(
            self.io_envelope.health_timeout,
            self.persistence.health_check(),
        )
        .await
        .map_err(|_| {
            EvidentialError::BlockingIo(
                "timeout na verificação de saúde do SQLite WAL evidencial".into(),
            )
        })?
    }

    /// Executa `PRAGMA wal_checkpoint(TRUNCATE)` no SQLite WAL evidencial via actor dedicado.
    pub async fn wal_checkpoint_truncate(&self) -> Result<(), EvidentialError> {
        self.persistence.wal_checkpoint_truncate().await
    }
}
