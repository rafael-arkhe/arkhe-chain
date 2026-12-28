use crate::bootstrap::HyperspaceBootstrapConfig;
use crate::handshake::{
    read_handshake_v2, HandshakeError, HandshakeNonceCache, IpConnectionLimiter, IpPenaltyPolicy,
    P2pHandshakeV2, P2pHandshakeValidator, DEFAULT_MAX_TOTAL_CONNECTIONS,
};
use crate::health::HyperspaceHealthMonitor;
use crate::keystore::{
    default_transport_key_path, default_validator_key_path, EphemeralValidatorKeyProvider,
    FileTransportKeyProvider, FileValidatorKeyProvider, KeystoreError, TransportKeyProvider,
    ValidatorKeyProvider,
};
use crate::p2p::{
    read_frame, sign_frame, write_frame, AfirReplaySnapshot, AnchorPayload, HyperspaceMessage,
    HyperspaceResponse, P2pError, P2pTimeouts, PeerConnectionPool, PeerPoolKey, SignedP2pFrame,
};
use arkhe_afir::AfirVerifier;
use arkhe_consensus_core::bft_quorum_threshold;
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, ProposalScope,
    RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{ConsensusError, DagBlock, MysticetiDagState};
use arkhe_p2p_guard::{
    AfirReplayGuard, AfirReplayPolicy, BoundedWorkerPool, P2pGuardPolicy, ReplayError,
    SubmitterAcl, TokenBucketRateLimiter,
};
use ed25519_dalek::SigningKey;
use opentelemetry::KeyValue;
use rand::rngs::OsRng;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Erros tipados da camada de persistência SQLite WAL do motor de consenso Mysticeti.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusStateError {
    #[error("estado de consenso indisponível: lock envenenado")]
    LockPoisoned,
    #[error("falha de persistência SQLite WAL no motor de consenso: {0}")]
    Persistence(String),
}

/// Instantâneo de recuperação carregado do armazenamento durável na inicialização do nó.
#[derive(Clone, Debug, Default)]
pub struct ConsensusStateSnapshot {
    pub committee: BTreeMap<String, MlDsa65PublicKey>,
    pub dag_blocks: Vec<DagBlock>,
    pub replay_entries: Vec<([u8; 32], [u8; 32], u64)>,
    pub anchored_afir_roots: HashMap<Digest32, Digest32>,
    pub anchored_mmr_roots: HashMap<Digest32, Digest32>,
    pub admitted_proposals: HashMap<Digest32, SelfImprovementProposal>,
}

/// Entrada de proteção contra replay a ser persistida atomicamente no SQLite WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayPersistenceEntry {
    pub sender: [u8; 32],
    pub message_id: [u8; 32],
    pub timestamp_secs: u64,
}

/// Raiz ancorada (AFiR ou MMR) vinculada ao bloco DAG em uma transação atômica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchoredRootEntry {
    Afir {
        inference_root: Digest32,
        block_hash: Digest32,
    },
    Mmr {
        bagged_peak_hash: Digest32,
        block_hash: Digest32,
    },
}

/// Bloco DAG construído e validado de forma pura (sem mutar `self.dag` nem o SQLite),
/// pronto para atingir quórum BFT e ser persistido antes do commit em memória.
#[derive(Clone, Debug)]
struct PreparedAnchorBlock {
    block: DagBlock,
    anchored_root: AnchoredRootEntry,
}

/// Lote de persistência atômica por frame P2P (entrada de replay opcional, bloco DAG opcional
/// e raiz ancorada AFiR/MMR opcional) gravado em uma única transação SQLite `BEGIN IMMEDIATE`.
#[derive(Clone, Debug, Default)]
pub struct FramePersistenceBatch {
    pub replay_entry: Option<ReplayPersistenceEntry>,
    pub dag_block: Option<DagBlock>,
    pub anchored_root: Option<AnchoredRootEntry>,
}

impl FramePersistenceBatch {
    /// Cria um lote contendo apenas a entrada de proteção contra replay.
    pub fn replay_only(entry: ReplayPersistenceEntry) -> Self {
        Self {
            replay_entry: Some(entry),
            dag_block: None,
            anchored_root: None,
        }
    }

    /// Indica se o lote não possui mutações para persistir.
    pub fn is_empty(&self) -> bool {
        self.replay_entry.is_none() && self.dag_block.is_none() && self.anchored_root.is_none()
    }
}

/// Contrato de persistência durável para DAG, guarda de replay, raízes ancoradas e propostas RSI.
pub trait ConsensusStateStore: Send + Sync {
    fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError>;
    fn save_committee(
        &self,
        committee: &BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<(), ConsensusStateError>;
    fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError>;
    fn record_replay_entry(
        &self,
        sender: [u8; 32],
        message_id: [u8; 32],
        timestamp_secs: u64,
    ) -> Result<(), ConsensusStateError>;
    /// Remove entradas de replay mais antigas que `cutoff_secs`, retornando a quantidade podada.
    fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError>;
    fn put_anchored_afir_root(
        &self,
        inference_root: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStateError>;
    fn put_anchored_mmr_root(
        &self,
        bagged_peak_hash: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStateError>;
    fn put_admitted_proposal(
        &self,
        proposal: &SelfImprovementProposal,
    ) -> Result<(), ConsensusStateError>;
    /// Persiste atomicamente entrada de replay opcional, bloco DAG opcional e raiz ancorada
    /// AFiR/MMR opcional em uma única transação durável.
    fn persist_frame_atomic(
        &self,
        batch: FramePersistenceBatch,
    ) -> Result<(), ConsensusStateError> {
        if let Some(entry) = batch.replay_entry {
            self.record_replay_entry(entry.sender, entry.message_id, entry.timestamp_secs)?;
        }
        if let Some(block) = &batch.dag_block {
            self.append_dag_block(block)?;
        }
        if let Some(root) = batch.anchored_root {
            match root {
                AnchoredRootEntry::Afir {
                    inference_root,
                    block_hash,
                } => self.put_anchored_afir_root(inference_root, block_hash)?,
                AnchoredRootEntry::Mmr {
                    bagged_peak_hash,
                    block_hash,
                } => self.put_anchored_mmr_root(bagged_peak_hash, block_hash)?,
            }
        }
        Ok(())
    }
    /// Remove atomicamente um bloco DAG ainda não confirmado e a raiz ancorada associada
    /// (caso o `block_hash` coincida) em uma única transação SQLite `BEGIN IMMEDIATE`.
    fn delete_uncommitted_anchor(
        &self,
        block_hash: &Digest32,
        root: &AnchoredRootEntry,
    ) -> Result<(), ConsensusStateError>;
    fn health_check(&self) -> Result<(), ConsensusStateError>;
}

/// Modo de durabilidade SQLite WAL para [`SqliteConsensusStateStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SqliteDurabilityMode {
    /// Durabilidade estrita com `PRAGMA synchronous = FULL` (padrão fail-closed).
    #[default]
    Full,
    /// `PRAGMA synchronous = NORMAL` em modo WAL para ambientes com checkpoint controlado.
    WalNormal,
}

impl SqliteDurabilityMode {
    fn pragma_synchronous(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::WalNormal => "NORMAL",
        }
    }
}

/// Implementação SQLite WAL durável de [`ConsensusStateStore`] usando `PRAGMA journal_mode = WAL`,
/// `PRAGMA synchronous` configurável via [`SqliteDurabilityMode`] e transações `BEGIN IMMEDIATE`.
pub struct SqliteConsensusStateStore {
    path: Option<PathBuf>,
    durability: SqliteDurabilityMode,
    conn: Mutex<Connection>,
    healthy: AtomicBool,
}

impl SqliteConsensusStateStore {
    /// Abre (ou cria) o banco SQLite WAL de consenso em `path` com durabilidade padrão [`SqliteDurabilityMode::Full`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsensusStateError> {
        Self::open_with_durability(path, SqliteDurabilityMode::Full)
    }

    /// Abre (ou cria) o banco SQLite WAL de consenso em `path` com o [`SqliteDurabilityMode`] especificado.
    pub fn open_with_durability(
        path: impl AsRef<Path>,
        durability: SqliteDurabilityMode,
    ) -> Result<Self, ConsensusStateError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path), durability)
    }

    /// Cria um banco SQLite em memória (para testes unitários efêmeros) com durabilidade padrão [`SqliteDurabilityMode::Full`].
    pub fn in_memory() -> Result<Self, ConsensusStateError> {
        Self::in_memory_with_durability(SqliteDurabilityMode::Full)
    }

    /// Cria um banco SQLite em memória com o [`SqliteDurabilityMode`] especificado.
    pub fn in_memory_with_durability(
        durability: SqliteDurabilityMode,
    ) -> Result<Self, ConsensusStateError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None, durability)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
        durability: SqliteDurabilityMode,
    ) -> Result<Self, ConsensusStateError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

        let pragmas = format!(
            "PRAGMA journal_mode = WAL;\nPRAGMA synchronous = {};\nPRAGMA foreign_keys = ON;",
            durability.pragma_synchronous()
        );
        conn.execute_batch(&pragmas)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS dag_committee (
                validator_id TEXT PRIMARY KEY,
                pubkey_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dag_blocks (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                block_hash BLOB NOT NULL UNIQUE,
                block_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS replay_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                sender BLOB NOT NULL,
                message_id BLOB NOT NULL,
                timestamp_secs INTEGER NOT NULL,
                UNIQUE(sender, message_id)
            );

            CREATE INDEX IF NOT EXISTS idx_replay_entries_timestamp
                ON replay_entries (timestamp_secs);

            CREATE TABLE IF NOT EXISTS anchored_afir_roots (
                inference_root BLOB PRIMARY KEY,
                block_hash BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS anchored_mmr_roots (
                bagged_peak_hash BLOB PRIMARY KEY,
                block_hash BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admitted_proposals (
                proposal_id BLOB PRIMARY KEY,
                proposal_json TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

        Ok(Self {
            path,
            durability,
            conn: Mutex::new(conn),
            healthy: AtomicBool::new(true),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn record_health<T>(&self, result: &Result<T, ConsensusStateError>) {
        self.healthy.store(result.is_ok(), Ordering::Release);
    }

    /// Retorna o modo de durabilidade SQLite WAL configurado nesta instância.
    pub fn durability_mode(&self) -> SqliteDurabilityMode {
        self.durability
    }
}

fn decode_32_bytes(raw: &[u8], field: &str) -> Result<[u8; 32], ConsensusStateError> {
    raw.try_into().map_err(|_| {
        ConsensusStateError::Persistence(format!(
            "campo '{field}' corrompido no SQLite: esperado 32 bytes, obtido {}",
            raw.len()
        ))
    })
}

fn decode_digest32(raw: &[u8], field: &str) -> Result<Digest32, ConsensusStateError> {
    let arr = decode_32_bytes(raw, field)?;
    Digest32::from_bytes(&arr)
        .map_err(|e| ConsensusStateError::Persistence(format!("campo '{field}' inválido: {e}")))
}

impl ConsensusStateStore for SqliteConsensusStateStore {
    fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let mut snapshot = ConsensusStateSnapshot::default();

        {
            let mut stmt = conn
                .prepare(
                    "SELECT validator_id, pubkey_json FROM dag_committee ORDER BY validator_id",
                )
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let (id, pk_json) =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let pk: MlDsa65PublicKey = serde_json::from_str(&pk_json)
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                snapshot.committee.insert(id, pk);
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT block_json FROM dag_blocks ORDER BY seq ASC")
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let block_json =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let block: DagBlock = serde_json::from_str(&block_json)
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                snapshot.dag_blocks.push(block);
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT sender, message_id, timestamp_secs FROM replay_entries ORDER BY seq ASC",
                )
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let (sender_raw, msg_raw, ts_i64) =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let sender = decode_32_bytes(&sender_raw, "replay_entries.sender")?;
                let msg_id = decode_32_bytes(&msg_raw, "replay_entries.message_id")?;
                let ts = u64::try_from(ts_i64).map_err(|_| {
                    ConsensusStateError::Persistence("timestamp negativo em replay_entries".into())
                })?;
                snapshot.replay_entries.push((sender, msg_id, ts));
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT inference_root, block_hash FROM anchored_afir_roots")
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let (root_raw, bh_raw) =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let root = decode_digest32(&root_raw, "anchored_afir_roots.inference_root")?;
                let bh = decode_digest32(&bh_raw, "anchored_afir_roots.block_hash")?;
                snapshot.anchored_afir_roots.insert(root, bh);
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT bagged_peak_hash, block_hash FROM anchored_mmr_roots")
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let (root_raw, bh_raw) =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let root = decode_digest32(&root_raw, "anchored_mmr_roots.bagged_peak_hash")?;
                let bh = decode_digest32(&bh_raw, "anchored_mmr_roots.block_hash")?;
                snapshot.anchored_mmr_roots.insert(root, bh);
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT proposal_id, proposal_json FROM admitted_proposals")
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            for row in rows {
                let (pid_raw, prop_json) =
                    row.map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                let pid = decode_digest32(&pid_raw, "admitted_proposals.proposal_id")?;
                let proposal: SelfImprovementProposal = serde_json::from_str(&prop_json)
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                snapshot.admitted_proposals.insert(pid, proposal);
            }
        }

        Ok(snapshot)
    }

    fn save_committee(
        &self,
        committee: &BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        for (validator_id, pk) in committee {
            let pk_json = serde_json::to_string(pk)
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            tx.execute(
                "INSERT OR REPLACE INTO dag_committee (validator_id, pubkey_json) VALUES (?1, ?2)",
                params![validator_id, pk_json],
            )
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let block_json = serde_json::to_string(block)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR IGNORE INTO dag_blocks (block_hash, block_json) VALUES (?1, ?2)",
            params![block.block_hash.as_bytes().as_slice(), block_json],
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn record_replay_entry(
        &self,
        sender: [u8; 32],
        message_id: [u8; 32],
        timestamp_secs: u64,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let ts = i64::try_from(timestamp_secs).map_err(|_| {
            ConsensusStateError::Persistence("timestamp fora do intervalo i64".into())
        })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR IGNORE INTO replay_entries (sender, message_id, timestamp_secs) VALUES (?1, ?2, ?3)",
            params![sender.as_slice(), message_id.as_slice(), ts],
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let cutoff = i64::try_from(cutoff_secs).map_err(|_| {
            ConsensusStateError::Persistence("cutoff_secs fora do intervalo i64".into())
        })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let deleted = tx
            .execute(
                "DELETE FROM replay_entries WHERE timestamp_secs < ?1",
                params![cutoff],
            )
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(deleted)
    }

    fn put_anchored_afir_root(
        &self,
        inference_root: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO anchored_afir_roots (inference_root, block_hash) VALUES (?1, ?2)",
            params![inference_root.as_bytes().as_slice(), block_hash.as_bytes().as_slice()],
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn put_anchored_mmr_root(
        &self,
        bagged_peak_hash: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO anchored_mmr_roots (bagged_peak_hash, block_hash) VALUES (?1, ?2)",
            params![bagged_peak_hash.as_bytes().as_slice(), block_hash.as_bytes().as_slice()],
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn put_admitted_proposal(
        &self,
        proposal: &SelfImprovementProposal,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let prop_json = serde_json::to_string(proposal)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO admitted_proposals (proposal_id, proposal_json) VALUES (?1, ?2)",
            params![proposal.proposal_id.as_bytes().as_slice(), prop_json],
        )
        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_frame_atomic(
        &self,
        batch: FramePersistenceBatch,
    ) -> Result<(), ConsensusStateError> {
        if batch.is_empty() {
            return Ok(());
        }

        let result = (|| -> Result<(), ConsensusStateError> {
            let block_json = match &batch.dag_block {
                Some(block) => Some(
                    serde_json::to_string(block)
                        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?,
                ),
                None => None,
            };
            let replay_ts = match &batch.replay_entry {
                Some(entry) => Some(i64::try_from(entry.timestamp_secs).map_err(|_| {
                    ConsensusStateError::Persistence("timestamp fora do intervalo i64".into())
                })?),
                None => None,
            };

            let mut conn = self
                .conn
                .lock()
                .map_err(|_| ConsensusStateError::LockPoisoned)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

            if let (Some(entry), Some(ts)) = (&batch.replay_entry, replay_ts) {
                tx.execute(
                    "INSERT OR IGNORE INTO replay_entries (sender, message_id, timestamp_secs) VALUES (?1, ?2, ?3)",
                    params![entry.sender.as_slice(), entry.message_id.as_slice(), ts],
                )
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            }

            if let (Some(block), Some(json)) = (&batch.dag_block, &block_json) {
                tx.execute(
                    "INSERT OR IGNORE INTO dag_blocks (block_hash, block_json) VALUES (?1, ?2)",
                    params![block.block_hash.as_bytes().as_slice(), json],
                )
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            }

            if let Some(root) = &batch.anchored_root {
                match root {
                    AnchoredRootEntry::Afir {
                        inference_root,
                        block_hash,
                    } => {
                        tx.execute(
                            "INSERT OR REPLACE INTO anchored_afir_roots (inference_root, block_hash) VALUES (?1, ?2)",
                            params![
                                inference_root.as_bytes().as_slice(),
                                block_hash.as_bytes().as_slice()
                            ],
                        )
                        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                    }
                    AnchoredRootEntry::Mmr {
                        bagged_peak_hash,
                        block_hash,
                    } => {
                        tx.execute(
                            "INSERT OR REPLACE INTO anchored_mmr_roots (bagged_peak_hash, block_hash) VALUES (?1, ?2)",
                            params![
                                bagged_peak_hash.as_bytes().as_slice(),
                                block_hash.as_bytes().as_slice()
                            ],
                        )
                        .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                    }
                }
            }

            tx.commit()
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            Ok(())
        })();

        self.record_health(&result);
        result
    }

    fn delete_uncommitted_anchor(
        &self,
        block_hash: &Digest32,
        root: &AnchoredRootEntry,
    ) -> Result<(), ConsensusStateError> {
        let result = (|| -> Result<(), ConsensusStateError> {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| ConsensusStateError::LockPoisoned)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

            tx.execute(
                "DELETE FROM dag_blocks WHERE block_hash = ?1",
                params![block_hash.as_bytes().as_slice()],
            )
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

            match root {
                AnchoredRootEntry::Afir {
                    inference_root,
                    block_hash: root_block_hash,
                } => {
                    tx.execute(
                        "DELETE FROM anchored_afir_roots WHERE inference_root = ?1 AND block_hash = ?2",
                        params![
                            inference_root.as_bytes().as_slice(),
                            root_block_hash.as_bytes().as_slice()
                        ],
                    )
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                }
                AnchoredRootEntry::Mmr {
                    bagged_peak_hash,
                    block_hash: root_block_hash,
                } => {
                    tx.execute(
                        "DELETE FROM anchored_mmr_roots WHERE bagged_peak_hash = ?1 AND block_hash = ?2",
                        params![
                            bagged_peak_hash.as_bytes().as_slice(),
                            root_block_hash.as_bytes().as_slice()
                        ],
                    )
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
                }
            }

            tx.commit()
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            Ok(())
        })();

        self.record_health(&result);
        result
    }

    fn health_check(&self) -> Result<(), ConsensusStateError> {
        if self.conn.is_poisoned() {
            return Err(ConsensusStateError::LockPoisoned);
        }
        if !self.healthy.load(Ordering::Acquire) {
            return Err(ConsensusStateError::Persistence(
                "armazenamento SQLite WAL reportou falha na última operação".into(),
            ));
        }
        Ok(())
    }
}

const SUBMITTER_REPLAY_DOMAIN: &[u8] = b"ARKHE-HYPERSPACE-SUBMITTER-V1";
const MAX_BROADCAST_CONCURRENCY: usize = 16;
const DEFAULT_REPLAY_PRUNE_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_HANDSHAKE_RATE_LIMIT_CAPACITY: u32 = 64;
const DEFAULT_HANDSHAKE_RATE_LIMIT_REFILL_PER_SEC: f64 = 16.0;

/// Proposal metadata admitted into Mysticeti consensus after L4 Gateway verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub weights_cid: String,
    pub eval_verdict_hash: Digest32,
    pub created_at: u64,
    #[serde(default)]
    pub scope: ProposalScope,
}

impl SelfImprovementProposal {
    pub fn new(
        proposer_id: String,
        description: String,
        weights_cid: String,
        eval_verdict_hash: Digest32,
        created_at: u64,
        scope: ProposalScope,
    ) -> Self {
        let proposal_id = Self::compute_id(
            &proposer_id,
            &description,
            &weights_cid,
            &eval_verdict_hash,
            created_at,
            scope,
        );
        Self {
            proposal_id,
            proposer_id,
            description,
            weights_cid,
            eval_verdict_hash,
            created_at,
            scope,
        }
    }

    fn compute_id(
        proposer_id: &str,
        description: &str,
        weights_cid: &str,
        eval_verdict_hash: &Digest32,
        created_at: u64,
        scope: ProposalScope,
    ) -> Digest32 {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"ARKHE-RSI-PROPOSAL-V2:");
        buf.extend_from_slice(proposer_id.as_bytes());
        buf.extend_from_slice(description.as_bytes());
        buf.extend_from_slice(weights_cid.as_bytes());
        buf.extend_from_slice(eval_verdict_hash.as_bytes());
        buf.extend_from_slice(&created_at.to_be_bytes());
        let scope_tag: u8 = match scope {
            ProposalScope::Standard => 0,
            ProposalScope::ProtectedWeights => 1,
            ProposalScope::ConstitutionalAmendment => 2,
        };
        buf.push(scope_tag);
        arkhe_core::hash_blake3(&buf)
    }

    pub fn verify_id(&self) -> bool {
        self.proposal_id
            == Self::compute_id(
                &self.proposer_id,
                &self.description,
                &self.weights_cid,
                &self.eval_verdict_hash,
                self.created_at,
                self.scope,
            )
    }
}

#[derive(Debug, Error)]
pub enum ConsensusAdmissionError {
    #[error("política de confiança de gateway L4 não configurada (fail-closed)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão RSI ausente")]
    MissingAdmissionCertificate,
    #[error("identificador de proposta RSI inválido")]
    InvalidProposalId,
    #[error("certificado de admissão inválido: {0}")]
    InvalidCertificate(#[from] CryptoError),
    #[error("remetente não autorizado na ACL fail-closed")]
    UnauthorizedSubmitter,
    #[error("mensagem rejeitada pela guarda de replay: {0}")]
    ReplayRejected(#[from] ReplayError),
    #[error("limite de taxa excedido para o remetente")]
    RateLimited,
    #[error("falha no estado durável de consenso: {0}")]
    State(#[from] ConsensusStateError),
    #[error("mutex envenenado em '{0}'")]
    LockPoisoned(&'static str),
}

/// Authenticated peer endpoint in the Mysticeti DAG cluster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpoint {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Real Mysticeti DAG consensus engine with fail-closed P2P guard middleware
/// (`SubmitterAcl`, `TokenBucketRateLimiter`, `BoundedWorkerPool`, `AfirReplayGuard`).
#[derive(Clone)]
pub struct MysticetiConsensusEngine {
    pub node_id: String,
    signing_key: Arc<SigningKey>,
    block_keypair: Arc<MlDsa65KeyPair>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    submitter_acl: SubmitterAcl,
    rate_limiter: TokenBucketRateLimiter<[u8; 32]>,
    handshake_rate_limiter: TokenBucketRateLimiter<IpAddr>,
    handshake_nonce_cache: HandshakeNonceCache,
    worker_pool: BoundedWorkerPool,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    trusted_mmr_pqc_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    trusted_mmr_ed25519_keys: Arc<Mutex<Vec<[u8; 32]>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    replay_policy: AfirReplayPolicy,
    replay_prune_interval: Duration,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    gateway_policy: GatewayTrustPolicy,
    admitted_proposals: Arc<Mutex<HashMap<Digest32, SelfImprovementProposal>>>,
    state_store: Arc<dyn ConsensusStateStore>,
    state_store_healthy: Arc<AtomicBool>,
    p2p_timeouts: P2pTimeouts,
    peer_pool: PeerConnectionPool,
    ip_limiter: IpConnectionLimiter,
    #[cfg(feature = "risc0-prover")]
    settlement_proof_dispatcher: Option<Arc<crate::zk_prover::SettlementProofDispatcher>>,
}

impl P2pHandshakeValidator for MysticetiConsensusEngine {
    fn validate_handshake(
        &self,
        handshake: &P2pHandshakeV2,
        now_secs: u64,
    ) -> Result<[u8; 32], HandshakeError> {
        handshake.verify_timestamp(
            now_secs,
            self.replay_policy.max_age_secs,
            self.replay_policy.max_future_skew_secs,
        )?;
        if !self.is_authorized_submitter(&handshake.sender_pubkey) {
            return Err(HandshakeError::Unauthorized);
        }
        handshake.verify_signature()?;
        let nonce_ttl_secs = self
            .replay_policy
            .max_age_secs
            .saturating_add(self.replay_policy.max_future_skew_secs);
        self.handshake_nonce_cache.check_and_record(
            handshake.sender_pubkey,
            handshake.nonce,
            handshake.timestamp_secs,
            now_secs,
            nonce_ttl_secs,
        )?;
        if !self
            .rate_limiter
            .check_and_consume(&handshake.sender_pubkey)
        {
            return Err(HandshakeError::RateLimited);
        }
        Ok(handshake.sender_pubkey)
    }

    fn validate_handshake_from_ip(
        &self,
        handshake: &P2pHandshakeV2,
        source_ip: IpAddr,
        now_secs: u64,
    ) -> Result<[u8; 32], HandshakeError> {
        if !self.handshake_rate_limiter.check_and_consume(&source_ip) {
            return Err(HandshakeError::RateLimited);
        }
        handshake.verify_timestamp(
            now_secs,
            self.replay_policy.max_age_secs,
            self.replay_policy.max_future_skew_secs,
        )?;
        if !self.is_authorized_submitter(&handshake.sender_pubkey) {
            return Err(HandshakeError::Unauthorized);
        }
        if let Err(err) = handshake.verify_signature() {
            self.ip_limiter
                .record_signature_failure_at(source_ip, now_secs);
            return Err(err);
        }
        let nonce_ttl_secs = self
            .replay_policy
            .max_age_secs
            .saturating_add(self.replay_policy.max_future_skew_secs);
        if let Err(err) = self.handshake_nonce_cache.check_and_record(
            handshake.sender_pubkey,
            handshake.nonce,
            handshake.timestamp_secs,
            now_secs,
            nonce_ttl_secs,
        ) {
            if matches!(err, HandshakeError::ReplayedNonce) {
                self.ip_limiter
                    .record_signature_failure_at(source_ip, now_secs);
            }
            return Err(err);
        }
        if !self
            .rate_limiter
            .check_and_consume(&handshake.sender_pubkey)
        {
            return Err(HandshakeError::RateLimited);
        }
        Ok(handshake.sender_pubkey)
    }
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with empty fail-closed ACL and gateway trust policies
    /// backed by an in-memory SQLite state store (for ephemeral tests).
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, AfirReplayPolicy::default())
    }

    /// Abre o motor de consenso apoiado por SQLite WAL durável em `state_path`,
    /// carregando as chaves ML-DSA-65 e Ed25519 dos arquivos dedicados `0600` adjacentes
    /// e recuperando o estado.
    pub fn open(
        node_id: String,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusStateError> {
        let state_ref = state_path.as_ref();
        let key_provider: Arc<dyn ValidatorKeyProvider> = Arc::new(FileValidatorKeyProvider::new(
            default_validator_key_path(state_ref),
        ));
        let transport_key_provider: Arc<dyn TransportKeyProvider> = Arc::new(
            FileTransportKeyProvider::new(default_transport_key_path(state_ref)),
        );
        Self::open_with_key_providers(node_id, state_ref, key_provider, transport_key_provider)
    }

    /// Abre o motor de consenso apoiado por SQLite WAL durável em `state_path` com um
    /// [`ValidatorKeyProvider`] externo e chave Ed25519 persistida (`0600`) ao lado de `state_path`.
    pub fn open_with_key_provider(
        node_id: String,
        state_path: impl AsRef<Path>,
        key_provider: Arc<dyn ValidatorKeyProvider>,
    ) -> Result<Self, ConsensusStateError> {
        let state_ref = state_path.as_ref();
        let transport_key_provider: Arc<dyn TransportKeyProvider> = Arc::new(
            FileTransportKeyProvider::new(default_transport_key_path(state_ref)),
        );
        Self::open_with_key_providers(node_id, state_ref, key_provider, transport_key_provider)
    }

    /// Abre o motor de consenso apoiado por SQLite WAL durável em `state_path` com provedores
    /// externos para a chave ML-DSA-65 de validador e para a chave Ed25519 de transporte P2P.
    pub fn open_with_key_providers(
        node_id: String,
        state_path: impl AsRef<Path>,
        key_provider: Arc<dyn ValidatorKeyProvider>,
        transport_key_provider: Arc<dyn TransportKeyProvider>,
    ) -> Result<Self, ConsensusStateError> {
        Self::open_with_key_providers_and_validators(
            node_id,
            state_path,
            key_provider,
            transport_key_provider,
            None,
        )
    }

    /// Abre o motor de consenso apoiado por SQLite WAL durável em `state_path` com provedores
    /// externos para a chave ML-DSA-65 de validador, chave Ed25519 de transporte P2P e comitê
    /// Mysticeti explícito opcional de validadores L1 (`validators`).
    pub fn open_with_key_providers_and_validators(
        node_id: String,
        state_path: impl AsRef<Path>,
        key_provider: Arc<dyn ValidatorKeyProvider>,
        transport_key_provider: Arc<dyn TransportKeyProvider>,
        validators: Option<BTreeMap<String, MlDsa65PublicKey>>,
    ) -> Result<Self, ConsensusStateError> {
        let store = Arc::new(SqliteConsensusStateStore::open(state_path)?);
        let signing_key = transport_key_provider
            .load_or_create_transport_key(&node_id)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Self::with_state_store_and_key_provider(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            validators,
            store,
            key_provider,
        )
    }

    /// Abre o motor de consenso com comitê explícito de validadores L1 e persistência SQLite WAL.
    pub fn open_with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusStateError> {
        let state_ref = state_path.as_ref();
        let store = Arc::new(SqliteConsensusStateStore::open(state_ref)?);
        let transport_key_provider =
            FileTransportKeyProvider::new(default_transport_key_path(state_ref));
        let signing_key = transport_key_provider
            .load_or_create_transport_key(&node_id)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let key_provider: Arc<dyn ValidatorKeyProvider> = Arc::new(FileValidatorKeyProvider::new(
            default_validator_key_path(state_ref),
        ));
        Self::with_state_store_and_key_provider(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            Some(validators),
            store,
            key_provider,
        )
    }

    /// Inicializa o motor de consenso sobre uma implementação de [`ConsensusStateStore`]
    /// restaurando todo o estado persistido com provedor efêmero de chave.
    pub fn with_state_store(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
        validators: Option<BTreeMap<String, MlDsa65PublicKey>>,
        state_store: Arc<dyn ConsensusStateStore>,
    ) -> Result<Self, ConsensusStateError> {
        Self::with_state_store_and_key_provider(
            node_id,
            signing_key,
            replay_policy,
            validators,
            state_store,
            Arc::new(EphemeralValidatorKeyProvider),
        )
    }

    /// Inicializa o motor de consenso sobre [`ConsensusStateStore`] e [`ValidatorKeyProvider`],
    /// validando a identidade ML-DSA-65 contra `dag_committee` (fail-closed) e podando
    /// `replay_entries` expiradas antes do carregamento.
    pub fn with_state_store_and_key_provider(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
        validators: Option<BTreeMap<String, MlDsa65PublicKey>>,
        state_store: Arc<dyn ConsensusStateStore>,
        key_provider: Arc<dyn ValidatorKeyProvider>,
    ) -> Result<Self, ConsensusStateError> {
        let block_keypair = key_provider
            .load_or_create_validator_key(&node_id)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

        let now_secs = Self::now_unix_secs();
        let cutoff_secs = now_secs.saturating_sub(replay_policy.max_age_secs);
        let _ = state_store.prune_replay_entries(cutoff_secs)?;

        let snapshot = state_store.load_snapshot()?;
        let guard_policy = P2pGuardPolicy::default();
        let committee = if let Some(explicit) = validators {
            if let Some(expected_pk) = explicit.get(&node_id) {
                if expected_pk != &block_keypair.public {
                    return Err(ConsensusStateError::Persistence(
                        KeystoreError::CommitteeMismatch { node_id }.to_string(),
                    ));
                }
            }
            if !snapshot.committee.is_empty() && snapshot.committee != explicit {
                return Err(ConsensusStateError::Persistence(
                    KeystoreError::CommitteeMismatch { node_id }.to_string(),
                ));
            }
            state_store.save_committee(&explicit)?;
            explicit
        } else if !snapshot.committee.is_empty() {
            if let Some(expected_pk) = snapshot.committee.get(&node_id) {
                if expected_pk != &block_keypair.public {
                    return Err(ConsensusStateError::Persistence(
                        KeystoreError::CommitteeMismatch { node_id }.to_string(),
                    ));
                }
            }
            snapshot.committee
        } else {
            let mut local = BTreeMap::new();
            local.insert(node_id.clone(), block_keypair.public.clone());
            state_store.save_committee(&local)?;
            local
        };

        let mut dag = MysticetiDagState::from_committee(committee)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        for block in snapshot.dag_blocks {
            dag.insert_block(block)
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        }

        let mut replay_guard = AfirReplayGuard::new(replay_policy.clone());
        for (sender, msg_id, ts) in snapshot.replay_entries {
            if ts < cutoff_secs {
                continue;
            }
            match replay_guard.validate_and_record(sender, msg_id, ts, now_secs) {
                Ok(()) | Err(ReplayError::Expired) | Err(ReplayError::ReplayDetected) => {}
                Err(ReplayError::CapacityExceeded) => {
                    return Err(ConsensusStateError::Persistence(
                        "capacidade da tabela de replay esgotada ao recarregar estado após poda TTL"
                            .into(),
                    ));
                }
                Err(ReplayError::FutureTimestamp) => {}
            }
        }

        let signing_key = Arc::new(signing_key);
        let peer_pool = PeerConnectionPool::new(P2pTimeouts::default(), Arc::clone(&signing_key));

        Ok(Self {
            node_id,
            signing_key,
            block_keypair: Arc::new(block_keypair),
            peers: Arc::new(Mutex::new(Vec::new())),
            submitter_acl: SubmitterAcl::empty(),
            rate_limiter: TokenBucketRateLimiter::from_policy(&guard_policy),
            handshake_rate_limiter: TokenBucketRateLimiter::with_max_buckets(
                DEFAULT_HANDSHAKE_RATE_LIMIT_CAPACITY,
                DEFAULT_HANDSHAKE_RATE_LIMIT_REFILL_PER_SEC,
                guard_policy.rate_limit_max_buckets,
            ),
            handshake_nonce_cache: HandshakeNonceCache::default(),
            worker_pool: BoundedWorkerPool::from_policy(&guard_policy),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            trusted_mmr_pqc_keys: Arc::new(Mutex::new(Vec::new())),
            trusted_mmr_ed25519_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(replay_guard)),
            replay_policy,
            replay_prune_interval: DEFAULT_REPLAY_PRUNE_INTERVAL,
            anchored_afir_roots: Arc::new(Mutex::new(snapshot.anchored_afir_roots)),
            anchored_mmr_roots: Arc::new(Mutex::new(snapshot.anchored_mmr_roots)),
            gateway_policy: GatewayTrustPolicy {
                trusted_gateways: Vec::new(),
                required_quorum: 0,
            },
            admitted_proposals: Arc::new(Mutex::new(snapshot.admitted_proposals)),
            state_store,
            state_store_healthy: Arc::new(AtomicBool::new(true)),
            p2p_timeouts: P2pTimeouts::default(),
            peer_pool,
            ip_limiter: IpConnectionLimiter::default(),
            #[cfg(feature = "risc0-prover")]
            settlement_proof_dispatcher: None,
        })
    }

    /// Injeta opcionalmente o despachante assíncrono RISC Zero 3.1.0 de provas de liquidação.
    #[cfg(feature = "risc0-prover")]
    pub fn with_settlement_proof_dispatcher(
        mut self,
        dispatcher: Option<Arc<crate::zk_prover::SettlementProofDispatcher>>,
    ) -> Self {
        self.settlement_proof_dispatcher = dispatcher;
        self
    }

    /// Retorna o despachante assíncrono RISC Zero 3.1.0 de provas de liquidação, se configurado.
    #[cfg(feature = "risc0-prover")]
    pub fn settlement_proof_dispatcher(
        &self,
    ) -> Option<&Arc<crate::zk_prover::SettlementProofDispatcher>> {
        self.settlement_proof_dispatcher.as_ref()
    }

    /// Fecha um lote de pagamentos `StreamingSettlement` e despacha a prova RISC Zero 3.1.0
    /// em tempo O(1) via fila limitada quando o despachante está configurado.
    ///
    /// Retorna `Ok(true)` quando enfileirado, `Ok(false)` quando o provador RISC Zero não está
    /// habilitado, ou `Err(ProverDispatchError)` em entrada inválida ou backpressure (`QueueFull`).
    #[cfg(feature = "risc0-prover")]
    pub fn close_payment_settlement_batch(
        &self,
        max_deposit: u64,
        vouchers: &[arkhe_hyperspace_sdk::payment::StreamingSettlement],
    ) -> Result<bool, crate::zk_prover::ProverDispatchError> {
        let Some(dispatcher) = &self.settlement_proof_dispatcher else {
            return Ok(false);
        };
        dispatcher.try_enqueue_sdk_vouchers(max_deposit, vouchers)?;
        Ok(true)
    }

    pub fn with_signing_key(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
    ) -> Self {
        let store = Arc::new(
            SqliteConsensusStateStore::in_memory()
                .expect("falha ao inicializar SQLite em memória do Hyperspace"),
        );
        Self::with_state_store(node_id, signing_key, replay_policy, None, store)
            .expect("falha ao inicializar MysticetiConsensusEngine em memória")
    }

    /// Configura os tempos limite P2P do servidor e do pool persistente de peers.
    pub fn with_p2p_timeouts(mut self, timeouts: P2pTimeouts) -> Self {
        self.p2p_timeouts = timeouts;
        self.peer_pool = PeerConnectionPool::new(timeouts, Arc::clone(&self.signing_key));
        self
    }

    /// Configura o limite máximo de conexões TCP concorrentes por endereço IP.
    pub fn with_max_connections_per_ip(mut self, max_per_ip: usize) -> Self {
        let policy = self.ip_limiter.penalty_policy();
        self.ip_limiter = IpConnectionLimiter::with_penalty_policy(
            max_per_ip,
            DEFAULT_MAX_TOTAL_CONNECTIONS,
            policy,
        );
        self
    }

    /// Configura a política de quarentena temporária e backoff exponencial por endereço IP.
    pub fn with_ip_penalty_policy(mut self, policy: IpPenaltyPolicy) -> Self {
        self.ip_limiter = IpConnectionLimiter::with_penalty_policy(
            self.ip_limiter.max_per_ip(),
            self.ip_limiter.max_total(),
            policy,
        );
        self
    }

    /// Configura o limitador de taxa de admissão de handshakes por endereço IP de origem.
    pub fn with_handshake_rate_limit(mut self, capacity: u32, refill_per_sec: f64) -> Self {
        self.handshake_rate_limiter = TokenBucketRateLimiter::new(capacity, refill_per_sec);
        self
    }

    /// Configura o intervalo da rotina periódica de poda TTL de `replay_entries`.
    pub fn with_replay_prune_interval(mut self, interval: Duration) -> Self {
        self.replay_prune_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Retorna o número de permissões livres no `worker_pool` de processamento autenticado.
    pub fn worker_pool_available_permits(&self) -> usize {
        self.worker_pool.available_permits()
    }

    /// Executa poda TTL de `replay_entries` expiradas no armazenamento SQLite no instante atual.
    pub fn prune_expired_replay_entries(&self) -> Result<usize, ConsensusStateError> {
        self.prune_expired_replay_entries_at(Self::now_unix_secs())
    }

    /// Executa poda TTL de `replay_entries` expiradas considerando o instante `now_secs`.
    pub fn prune_expired_replay_entries_at(
        &self,
        now_secs: u64,
    ) -> Result<usize, ConsensusStateError> {
        let cutoff_secs = now_secs.saturating_sub(self.replay_policy.max_age_secs);
        self.state_store.prune_replay_entries(cutoff_secs)
    }

    /// Retorna referência ao pool persistente de conexões com peers.
    pub fn peer_pool(&self) -> &PeerConnectionPool {
        &self.peer_pool
    }

    /// Inicializa o motor de consenso com validadores L1 fixados e par de chaves ML-DSA-65 do nó.
    pub fn with_validators(
        node_id: String,
        block_keypair: MlDsa65KeyPair,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        if validators.get(&node_id) != Some(&block_keypair.public) {
            return Err(ConsensusError::InvalidCommittee);
        }
        let dag = MysticetiDagState::from_committee(validators.clone())?;
        let store = Arc::new(
            SqliteConsensusStateStore::in_memory().map_err(|_| ConsensusError::InvalidCommittee)?,
        );
        let _ = store.save_committee(&validators);
        let mut engine = Self::new(node_id);
        engine.block_keypair = Arc::new(block_keypair);
        engine.dag = Arc::new(Mutex::new(dag));
        engine.state_store = store;
        Ok(engine)
    }

    pub fn block_public_key(&self) -> &MlDsa65PublicKey {
        &self.block_keypair.public
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn add_peer(&self, peer: PeerEndpoint) -> Result<(), ConsensusAdmissionError> {
        self.submitter_acl.allow_peer(peer.pubkey);
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("peers"))?;
        if !peers.iter().any(|p| p.pubkey == peer.pubkey) {
            peers.push(peer);
        }
        Ok(())
    }

    pub fn allow_client(&self, pubkey: [u8; 32]) {
        self.submitter_acl.allow_client(pubkey);
    }

    pub fn add_trusted_afir_key(
        &self,
        key: MlDsa65PublicKey,
    ) -> Result<(), ConsensusAdmissionError> {
        let mut keys = self
            .trusted_afir_keys
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("trusted_afir_keys"))?;
        if !keys.contains(&key) {
            keys.push(key);
        }
        Ok(())
    }

    /// Registra o par de chaves confiáveis (ML-DSA-65 StrongBox + Ed25519 TEE) para compromissos MMR.
    pub fn add_trusted_mmr_keys(
        &self,
        pqc_key: MlDsa65PublicKey,
        ed25519_key: [u8; 32],
    ) -> Result<(), ConsensusAdmissionError> {
        let mut pqc_keys = self
            .trusted_mmr_pqc_keys
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("trusted_mmr_pqc_keys"))?;
        if !pqc_keys.contains(&pqc_key) {
            pqc_keys.push(pqc_key);
        }
        let mut ed_keys = self
            .trusted_mmr_ed25519_keys
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("trusted_mmr_ed25519_keys"))?;
        if !ed_keys.contains(&ed25519_key) {
            ed_keys.push(ed25519_key);
        }
        Ok(())
    }

    /// Aplica o manifesto de bootstrap P2P validado (peers, ACL de clientes, chaves AFiR/MMR
    /// e política de confiança de gateway L4) antes do início do servidor P2P.
    pub fn apply_bootstrap_config(
        &mut self,
        cfg: &HyperspaceBootstrapConfig,
    ) -> Result<(), ConsensusAdmissionError> {
        for peer in &cfg.peers {
            self.add_peer(peer.clone())?;
        }
        for client_pk in &cfg.allowed_clients {
            self.allow_client(*client_pk);
        }
        for afir_key in &cfg.trusted_afir_keys {
            self.add_trusted_afir_key(afir_key.clone())?;
        }
        if !cfg.trusted_mmr_pqc_keys.is_empty() {
            let mut pqc_keys = self
                .trusted_mmr_pqc_keys
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("trusted_mmr_pqc_keys"))?;
            for key in &cfg.trusted_mmr_pqc_keys {
                if !pqc_keys.contains(key) {
                    pqc_keys.push(key.clone());
                }
            }
        }
        if !cfg.trusted_mmr_ed25519_keys.is_empty() {
            let mut ed_keys = self
                .trusted_mmr_ed25519_keys
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("trusted_mmr_ed25519_keys"))?;
            for key in &cfg.trusted_mmr_ed25519_keys {
                if !ed_keys.contains(key) {
                    ed_keys.push(*key);
                }
            }
        }
        if let Some(policy) = &cfg.gateway_policy {
            self.gateway_policy = policy.clone();
        }
        Ok(())
    }

    pub fn is_block_finalized(
        &self,
        block_hash: &Digest32,
    ) -> Result<bool, ConsensusAdmissionError> {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        let dag = self
            .dag
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag"))?;
        Ok(dag.is_finalized(block_hash))
    }

    pub fn is_afir_root_anchored(
        &self,
        inference_root: &Digest32,
    ) -> Result<bool, ConsensusAdmissionError> {
        let roots = self
            .anchored_afir_roots
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_afir_roots"))?;
        Ok(roots.contains_key(inference_root))
    }

    pub fn is_mmr_root_anchored(
        &self,
        bagged_peak_hash: &Digest32,
    ) -> Result<bool, ConsensusAdmissionError> {
        let roots = self
            .anchored_mmr_roots
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_mmr_roots"))?;
        Ok(roots.contains_key(bagged_peak_hash))
    }

    pub fn current_round(&self) -> Result<u64, ConsensusAdmissionError> {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        let dag = self
            .dag
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag"))?;
        Ok(dag.get_round())
    }

    pub fn replay_snapshot(&self) -> Result<AfirReplaySnapshot, ConsensusAdmissionError> {
        let guard = self
            .replay_guard
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("replay_guard"))?;
        Ok(AfirReplaySnapshot {
            tracked_entries: guard.len(),
        })
    }

    /// Verifica se o armazenamento SQLite WAL de consenso está saudável e acessível
    /// via estado atômico atualizado pelo writer, sem disputar o mutex de escrita no worker Tokio.
    pub fn is_state_store_healthy(&self) -> bool {
        self.state_store_healthy.load(Ordering::Acquire) && self.state_store.health_check().is_ok()
    }

    /// Verifica se o estado DAG Mysticeti está acessível (mutex não envenenado).
    pub fn is_dag_healthy(&self) -> bool {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        self.dag
            .lock()
            .map(|dag| {
                let _ = dag.get_round();
            })
            .is_ok()
    }

    /// Verifica se a guarda de replay AFiR está acessível (mutex não envenenado).
    pub fn is_replay_guard_healthy(&self) -> bool {
        self.replay_guard
            .lock()
            .map(|guard| {
                let _ = guard.len();
            })
            .is_ok()
    }

    /// Verifica se os demais mutexes de estado de consenso estão acessíveis (não envenenados).
    pub fn is_consensus_locks_healthy(&self) -> bool {
        self.peers.lock().is_ok()
            && self.trusted_afir_keys.lock().is_ok()
            && self.trusted_mmr_pqc_keys.lock().is_ok()
            && self.trusted_mmr_ed25519_keys.lock().is_ok()
            && self.anchored_afir_roots.lock().is_ok()
            && self.anchored_mmr_roots.lock().is_ok()
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Fail-closed check: returns `true` only if `pubkey` is explicitly registered as a peer.
    pub fn is_authorized_peer(&self, pubkey: &[u8; 32]) -> bool {
        self.submitter_acl.is_authorized_peer(pubkey)
    }

    /// Fail-closed check: returns `true` only if `pubkey` is explicitly registered as a client or peer.
    /// An empty allowlist rejects ALL submitters (never fails open).
    pub fn is_authorized_submitter(&self, pubkey: &[u8; 32]) -> bool {
        self.submitter_acl.is_authorized_submitter(pubkey)
    }

    /// Valida ACL, rate limit por remetente e proteção contra replay AFiR apenas em memória,
    /// liberando o lock de `replay_guard` antes de qualquer I/O SQLite.
    fn validate_submitter_frame_in_memory(
        &self,
        frame: &SignedP2pFrame,
        timestamp_secs: u64,
        now_secs: u64,
    ) -> Result<ReplayPersistenceEntry, ConsensusAdmissionError> {
        if !self.is_authorized_submitter(&frame.sender_pubkey) {
            return Err(ConsensusAdmissionError::UnauthorizedSubmitter);
        }
        if !self.rate_limiter.check_and_consume(&frame.sender_pubkey) {
            return Err(ConsensusAdmissionError::RateLimited);
        }
        let msg_id = AfirReplayGuard::message_id(SUBMITTER_REPLAY_DOMAIN, &frame.payload);
        {
            let mut guard = self
                .replay_guard
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("replay_guard"))?;
            guard.validate_and_record(frame.sender_pubkey, msg_id, timestamp_secs, now_secs)?;
        }
        Ok(ReplayPersistenceEntry {
            sender: frame.sender_pubkey,
            message_id: msg_id,
            timestamp_secs,
        })
    }

    /// Validates sender ACL, per-sender rate limit, and AFiR replay protection BEFORE DAG admission.
    pub fn validate_submitter_frame(
        &self,
        frame: &SignedP2pFrame,
        timestamp_secs: u64,
        now_secs: u64,
    ) -> Result<[u8; 32], ConsensusAdmissionError> {
        let entry = self.validate_submitter_frame_in_memory(frame, timestamp_secs, now_secs)?;
        let res = self.state_store.record_replay_entry(
            entry.sender,
            entry.message_id,
            entry.timestamp_secs,
        );
        self.state_store_healthy
            .store(res.is_ok(), Ordering::Release);
        res?;
        Ok(entry.message_id)
    }

    fn verify_anchor_payload(&self, anchor: &AnchorPayload) -> Result<(), String> {
        match anchor {
            AnchorPayload::AfirReceipt(receipt) => {
                let trusted_keys = self
                    .trusted_afir_keys
                    .lock()
                    .map_err(|_| {
                        ConsensusAdmissionError::LockPoisoned("trusted_afir_keys").to_string()
                    })?
                    .clone();
                AfirVerifier::verify_with_trusted_keys(receipt, &trusted_keys)
                    .map_err(|err| err.to_string())
            }
            AnchorPayload::MmrRoot(commitment) => {
                let trusted_pqc = self
                    .trusted_mmr_pqc_keys
                    .lock()
                    .map_err(|_| {
                        ConsensusAdmissionError::LockPoisoned("trusted_mmr_pqc_keys").to_string()
                    })?
                    .clone();
                let trusted_ed = self
                    .trusted_mmr_ed25519_keys
                    .lock()
                    .map_err(|_| {
                        ConsensusAdmissionError::LockPoisoned("trusted_mmr_ed25519_keys")
                            .to_string()
                    })?
                    .clone();
                commitment
                    .verify(&trusted_pqc, &trusted_ed)
                    .map_err(|err| err.to_string())
            }
        }
    }

    fn anchored_root_entry(anchor: &AnchorPayload, block_hash: Digest32) -> AnchoredRootEntry {
        match anchor {
            AnchorPayload::AfirReceipt(receipt) => AnchoredRootEntry::Afir {
                inference_root: receipt.inference_root,
                block_hash,
            },
            AnchorPayload::MmrRoot(commitment) => AnchoredRootEntry::Mmr {
                bagged_peak_hash: commitment.bagged_peak_hash,
                block_hash,
            },
        }
    }

    fn insert_anchored_root_in_memory(
        &self,
        entry: &AnchoredRootEntry,
    ) -> Result<(), ConsensusAdmissionError> {
        match entry {
            AnchoredRootEntry::Afir {
                inference_root,
                block_hash,
            } => {
                self.anchored_afir_roots
                    .lock()
                    .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_afir_roots"))?
                    .insert(*inference_root, *block_hash);
            }
            AnchoredRootEntry::Mmr {
                bagged_peak_hash,
                block_hash,
            } => {
                self.anchored_mmr_roots
                    .lock()
                    .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_mmr_roots"))?
                    .insert(*bagged_peak_hash, *block_hash);
            }
        }
        Ok(())
    }

    fn remove_anchored_root_in_memory(&self, entry: &AnchoredRootEntry) {
        match entry {
            AnchoredRootEntry::Afir {
                inference_root,
                block_hash,
            } => {
                if let Ok(mut roots) = self.anchored_afir_roots.lock() {
                    if roots.get(inference_root) == Some(block_hash) {
                        roots.remove(inference_root);
                    }
                }
            }
            AnchoredRootEntry::Mmr {
                bagged_peak_hash,
                block_hash,
            } => {
                if let Ok(mut roots) = self.anchored_mmr_roots.lock() {
                    if roots.get(bagged_peak_hash) == Some(block_hash) {
                        roots.remove(bagged_peak_hash);
                    }
                }
            }
        }
    }

    fn rollback_dag_block_in_memory(&self, block_hash: &Digest32, prev_round: u64) {
        if let Ok(mut dag) = self.dag.lock() {
            dag.rollback_uncommitted_block(block_hash, prev_round);
        }
    }

    /// Executa `delete_uncommitted_anchor` fora dos workers Tokio (`spawn_blocking`) e sem segurar
    /// locks de consenso, atualizando o estado atômico de saúde do `state_store`.
    async fn delete_uncommitted_anchor_async(
        &self,
        block_hash: Digest32,
        root: AnchoredRootEntry,
    ) -> Result<(), ConsensusAdmissionError> {
        let store = Arc::clone(&self.state_store);
        let healthy = Arc::clone(&self.state_store_healthy);
        let result = match tokio::task::spawn_blocking(move || {
            store.delete_uncommitted_anchor(&block_hash, &root)
        })
        .await
        {
            Ok(res) => res,
            Err(join_err) => Err(ConsensusStateError::Persistence(format!(
                "tarefa blocking de rollback SQLite interrompida: {join_err}"
            ))),
        };
        healthy.store(result.is_ok(), Ordering::Release);
        result.map_err(ConsensusAdmissionError::from)
    }

    async fn rollback_persisted_anchor_async(
        &self,
        block_hash: Digest32,
        prev_round: u64,
        anchored_root: AnchoredRootEntry,
    ) {
        self.remove_anchored_root_in_memory(&anchored_root);
        let _ = self
            .delete_uncommitted_anchor_async(block_hash, anchored_root)
            .await;
        self.rollback_dag_block_in_memory(&block_hash, prev_round);
    }

    /// Executa `persist_frame_atomic` fora dos workers Tokio (`spawn_blocking`) e sem segurar
    /// locks de consenso, atualizando o estado atômico de saúde do `state_store`.
    async fn persist_frame_atomic_async(
        &self,
        batch: FramePersistenceBatch,
    ) -> Result<(), ConsensusAdmissionError> {
        if batch.is_empty() {
            return Ok(());
        }
        let store = Arc::clone(&self.state_store);
        let healthy = Arc::clone(&self.state_store_healthy);
        let result =
            match tokio::task::spawn_blocking(move || store.persist_frame_atomic(batch)).await {
                Ok(res) => res,
                Err(join_err) => Err(ConsensusStateError::Persistence(format!(
                    "tarefa blocking de persistência SQLite interrompida: {join_err}"
                ))),
            };
        healthy.store(result.is_ok(), Ordering::Release);
        result.map_err(ConsensusAdmissionError::from)
    }

    /// Fase 1 (Validate): constrói e valida um [`DagBlock`] sob leitura rápida de `self.dag`,
    /// sem mutar `self.dag`, `anchored_*_roots` nem o armazenamento SQLite.
    fn prepare_anchor_block(&self, anchor: &AnchorPayload) -> Result<PreparedAnchorBlock, String> {
        let payload_bytes = serde_json::to_vec(anchor)
            .map_err(|err| format!("falha ao serializar AnchorPayload: {err}"))?;

        let block = {
            let dag = self
                .dag
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag").to_string())?;
            let (round, parents) = if dag.current_round == 0 {
                (1, Vec::new())
            } else if dag.has_author_block_in_round(dag.current_round, &self.node_id) {
                let next_round = dag.current_round.saturating_add(1);
                let parent_hashes = dag.sorted_round_parents(dag.current_round);
                (next_round, parent_hashes)
            } else if dag.current_round == 1 {
                (1, Vec::new())
            } else {
                let prev_parent_round = dag.current_round - 1;
                let parent_hashes = dag.sorted_round_parents(prev_parent_round);
                (dag.current_round, parent_hashes)
            };

            let block = DagBlock::new_signed(
                round,
                self.node_id.clone(),
                parents,
                &payload_bytes,
                &self.block_keypair,
            );
            dag.validate_block_insertion(&block)
                .map_err(|err| err.to_string())?;
            block
        };

        let anchored_root = Self::anchored_root_entry(anchor, block.block_hash);
        Ok(PreparedAnchorBlock {
            block,
            anchored_root,
        })
    }

    /// Fase 2 (Persist -> Apply): persiste atomicamente no SQLite WAL (fora dos locks de consenso)
    /// e só após confirmação durável aplica o bloco em `self.dag` e a raiz em memória. Em caso
    /// extremo de falha pós-persistência (ex.: equivocação concorrente ou lock poisoned), executa
    /// rollback compensatório no SQLite/DAG como defesa em profundidade.
    async fn commit_prepared_block(
        &self,
        prepared: PreparedAnchorBlock,
        replay_entry: Option<ReplayPersistenceEntry>,
    ) -> Result<DagBlock, String> {
        let PreparedAnchorBlock {
            block,
            anchored_root,
        } = prepared;
        let block_hash = block.block_hash;
        let batch = FramePersistenceBatch {
            replay_entry,
            dag_block: Some(block.clone()),
            anchored_root: Some(anchored_root.clone()),
        };
        self.persist_frame_atomic_async(batch)
            .await
            .map_err(|err| err.to_string())?;
        let insert_result: Result<u64, String> = {
            self.dag
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag").to_string())
                .and_then(|mut dag| {
                    let prev_round = dag.current_round;
                    dag.insert_block(block.clone())
                        .map(|()| prev_round)
                        .map_err(|err| err.to_string())
                })
        };
        let prev_round = match insert_result {
            Ok(prev_round) => prev_round,
            Err(err) => {
                let _ = self
                    .delete_uncommitted_anchor_async(block_hash, anchored_root)
                    .await;
                return Err(err);
            }
        };
        if let Err(err) = self.insert_anchored_root_in_memory(&anchored_root) {
            self.rollback_persisted_anchor_async(block_hash, prev_round, anchored_root)
                .await;
            return Err(err.to_string());
        }
        Ok(block)
    }

    async fn anchor_and_broadcast(
        &self,
        anchor: AnchorPayload,
        replay_entry: Option<ReplayPersistenceEntry>,
    ) -> HyperspaceResponse {
        if let Err(reason) = self.verify_anchor_payload(&anchor) {
            if let Some(entry) = replay_entry {
                let _ = self
                    .persist_frame_atomic_async(FramePersistenceBatch::replay_only(entry))
                    .await;
            }
            return HyperspaceResponse::Rejected { reason };
        }
        let prepared = match self.prepare_anchor_block(&anchor) {
            Ok(p) => p,
            Err(reason) => {
                if let Some(entry) = replay_entry {
                    let _ = self
                        .persist_frame_atomic_async(FramePersistenceBatch::replay_only(entry))
                        .await;
                }
                return HyperspaceResponse::Rejected { reason };
            }
        };
        let replay_snapshot = match self.replay_snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                if let Some(entry) = replay_entry {
                    let _ = self
                        .persist_frame_atomic_async(FramePersistenceBatch::replay_only(entry))
                        .await;
                }
                return HyperspaceResponse::Rejected {
                    reason: err.to_string(),
                };
            }
        };
        let peer_acks = match self
            .broadcast_to_peers(&prepared.block, &anchor, &replay_snapshot)
            .await
        {
            Ok(acks) => acks,
            Err(reason) => {
                if let Some(entry) = replay_entry {
                    let _ = self
                        .persist_frame_atomic_async(FramePersistenceBatch::replay_only(entry))
                        .await;
                }
                return HyperspaceResponse::Rejected { reason };
            }
        };
        let committed = match self.commit_prepared_block(prepared, replay_entry).await {
            Ok(b) => b,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };
        HyperspaceResponse::Anchored {
            block_hash: committed.block_hash,
            round: committed.round,
            peer_acks,
        }
    }

    async fn handle_connection(
        &self,
        mut stream: TcpStream,
        source_ip: IpAddr,
    ) -> Result<(), P2pError> {
        let _ = stream.set_nodelay(true);
        let timeouts = self.p2p_timeouts;

        // Fase 1: Handshake binário P2P v2 de tamanho fixo (128 bytes <= 256 bytes) sob timeout de 2s.
        // Nenhum frame JSON de 4 MiB é alocado e nenhum slot de `worker_pool` é consumido antes
        // de rate limit pré-autenticação por IP, ACL fail-closed, autenticação Ed25519 e rate limit por pubkey.
        let handshake = tokio::time::timeout(timeouts.handshake, read_handshake_v2(&mut stream))
            .await
            .map_err(|_| P2pError::Handshake(HandshakeError::Timeout(timeouts.handshake)))??;
        let authenticated_pubkey =
            self.validate_handshake_from_ip(&handshake, source_ip, Self::now_unix_secs())?;

        // Fase 2: Loop autenticado de frames JSON (até 4 MiB), adquirindo `worker_pool`
        // exclusivamente durante `process_authenticated_frame`.
        loop {
            let frame = match tokio::time::timeout(timeouts.idle, read_frame(&mut stream)).await {
                Ok(Ok(f)) => f,
                Ok(Err(P2pError::Io(io_err)))
                    if matches!(
                        io_err.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Ok(());
                }
                Ok(Err(err)) => {
                    let now = Self::now_unix_secs();
                    let resp = HyperspaceResponse::Rejected {
                        reason: format!("Autenticação P2P falhou: {err}"),
                    };
                    let payload = serde_json::to_vec(&resp)?;
                    let signed = sign_frame(&self.node_id, &self.signing_key, payload, now);
                    let _ = tokio::time::timeout(timeouts.write, write_frame(&mut stream, &signed))
                        .await;
                    return Err(err);
                }
                Err(_) => {
                    return Ok(());
                }
            };

            if frame.sender_pubkey != authenticated_pubkey {
                return Err(P2pError::PeerIdentityMismatch);
            }

            let now = Self::now_unix_secs();
            let (tx, rx) = oneshot::channel();
            let work_engine = self.clone();
            let response = match self.worker_pool.try_spawn(async move {
                let resp = work_engine.process_authenticated_frame(&frame, now).await;
                let _ = tx.send(resp);
            }) {
                Ok(_task) => match rx.await {
                    Ok(resp) => resp,
                    Err(_) => HyperspaceResponse::Rejected {
                        reason: "tarefa de processamento de frame interrompida".into(),
                    },
                },
                Err(_) => HyperspaceResponse::Rejected {
                    reason: "pool de workers P2P saturado".into(),
                },
            };

            let payload = serde_json::to_vec(&response)?;
            let resp_frame = sign_frame(&self.node_id, &self.signing_key, payload, now);
            tokio::time::timeout(timeouts.write, write_frame(&mut stream, &resp_frame))
                .await
                .map_err(|_| P2pError::Timeout {
                    operation: "write",
                    elapsed: timeouts.write,
                })??;
        }
    }

    /// Envia um [`DagBlock`] assinado em paralelo aos peers registrados reutilizando o
    /// [`PeerConnectionPool`], retornando assim que o quórum é atingido e drenando a cauda
    /// dentro do orçamento [`P2pTimeouts::tail_budget`].
    pub async fn broadcast_to_peers(
        &self,
        block: &DagBlock,
        anchor: &AnchorPayload,
        replay_snapshot: &AfirReplaySnapshot,
    ) -> Result<usize, String> {
        let peers = self
            .peers
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("peers").to_string())?
            .clone();
        if peers.is_empty() {
            return Ok(0);
        }

        let total_peers = peers.len();
        let total_nodes = total_peers.saturating_add(1);
        let required_acks = bft_quorum_threshold(total_nodes).saturating_sub(1);
        let msg = HyperspaceMessage::DagBlockBroadcast {
            block: block.clone(),
            anchor: anchor.clone(),
            replay_snapshot: replay_snapshot.clone(),
        };
        let payload = serde_json::to_vec(&msg)
            .map_err(|err| format!("Falha ao serializar broadcast DAG: {err}"))?;
        let signed_frame = Arc::new(sign_frame(
            &self.node_id,
            &self.signing_key,
            payload,
            Self::now_unix_secs(),
        ));
        let expected_block_hash = block.block_hash;

        let concurrency = Arc::new(tokio::sync::Semaphore::new(MAX_BROADCAST_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();

        for peer in peers {
            let pool = self.peer_pool.clone();
            let frame = Arc::clone(&signed_frame);
            let sem = Arc::clone(&concurrency);
            join_set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let key = PeerPoolKey {
                    pubkey: peer.pubkey,
                    addr: peer.addr,
                };
                let result = pool
                    .send_signed_frame::<HyperspaceResponse>(key, &frame)
                    .await;
                (peer.node_id, result)
            });
        }

        let mut acks = 0usize;
        let mut failures = 0usize;
        let mut last_error = String::new();

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_peer_id, Ok(HyperspaceResponse::Ack { block_hash, .. })))
                    if block_hash == expected_block_hash =>
                {
                    acks += 1;
                    if acks >= required_acks {
                        if !join_set.is_empty() {
                            let tail_timeout = self.p2p_timeouts.tail_budget();
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(tail_timeout, async move {
                                    while join_set.join_next().await.is_some() {}
                                })
                                .await;
                            });
                        }
                        return Ok(acks);
                    }
                }
                Ok((peer_id, Ok(HyperspaceResponse::Rejected { reason }))) => {
                    failures += 1;
                    last_error = format!("peer {peer_id} rejeitou bloco: {reason}");
                }
                Ok((peer_id, Ok(other))) => {
                    failures += 1;
                    last_error = format!("resposta inesperada de {peer_id}: {other:?}");
                }
                Ok((peer_id, Err(err))) => {
                    failures += 1;
                    last_error = format!("falha P2P com {peer_id}: {err}");
                }
                Err(join_err) => {
                    failures += 1;
                    last_error = format!("tarefa de broadcast P2P interrompida: {join_err}");
                }
            }

            let remaining = total_peers.saturating_sub(acks + failures);
            if acks + remaining < required_acks {
                join_set.abort_all();
                return Err(format!(
                    "Quórum Mysticeti inatingível ({acks}/{required_acks} acks, {failures} falhas): {last_error}"
                ));
            }
        }

        Err(format!(
            "Quórum Mysticeti não atingido ({acks}/{required_acks} acks): {last_error}"
        ))
    }

    pub async fn process_authenticated_frame(
        &self,
        frame: &SignedP2pFrame,
        now_secs: u64,
    ) -> HyperspaceResponse {
        let start = Instant::now();
        let msg: HyperspaceMessage = match arkhe_core::from_strict_json_slice(&frame.payload) {
            Ok(m) => m,
            Err(err) => {
                arkhe_telemetry::record_rpc_duration(
                    "decode",
                    arkhe_telemetry::rpc_status(false),
                    start.elapsed(),
                );
                return HyperspaceResponse::Rejected {
                    reason: format!("payload inválido: {err}"),
                };
            }
        };

        let rpc_method = match &msg {
            HyperspaceMessage::QueryStatus => "query_status",
            HyperspaceMessage::SubmitAfirAnchor { .. } => "submit_afir_anchor",
            HyperspaceMessage::SubmitMmrAnchor { .. } => "submit_mmr_anchor",
            HyperspaceMessage::DagBlockBroadcast { .. } => "dag_block_broadcast",
        };

        let response = match msg {
            HyperspaceMessage::QueryStatus => {
                if !self.is_authorized_submitter(&frame.sender_pubkey) {
                    HyperspaceResponse::Rejected {
                        reason: "unauthorized submitter".into(),
                    }
                } else if !self.rate_limiter.check_and_consume(&frame.sender_pubkey) {
                    HyperspaceResponse::Rejected {
                        reason: ConsensusAdmissionError::RateLimited.to_string(),
                    }
                } else {
                    let status_result: Result<HyperspaceResponse, ConsensusAdmissionError> =
                        (|| {
                            let current_round = self.current_round()?;
                            let finalized_blocks = self
                                .dag
                                .lock()
                                .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag"))?
                                .blocks
                                .len();
                            let anchored_afir_roots = self
                                .anchored_afir_roots
                                .lock()
                                .map_err(|_| {
                                    ConsensusAdmissionError::LockPoisoned("anchored_afir_roots")
                                })?
                                .len();
                            let anchored_mmr_roots = self
                                .anchored_mmr_roots
                                .lock()
                                .map_err(|_| {
                                    ConsensusAdmissionError::LockPoisoned("anchored_mmr_roots")
                                })?
                                .len();
                            Ok(HyperspaceResponse::Status {
                                node_id: self.node_id.clone(),
                                current_round,
                                finalized_blocks,
                                anchored_afir_roots,
                                anchored_mmr_roots,
                            })
                        })();
                    match status_result {
                        Ok(resp) => resp,
                        Err(err) => HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        },
                    }
                }
            }
            HyperspaceMessage::SubmitAfirAnchor { receipt } => {
                match self.validate_submitter_frame_in_memory(frame, frame.timestamp_secs, now_secs)
                {
                    Err(err) => HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    },
                    Ok(replay_entry) => {
                        self.anchor_and_broadcast(
                            AnchorPayload::AfirReceipt(receipt),
                            Some(replay_entry),
                        )
                        .await
                    }
                }
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                match self.validate_submitter_frame_in_memory(frame, frame.timestamp_secs, now_secs)
                {
                    Err(err) => HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    },
                    Ok(replay_entry) => {
                        self.anchor_and_broadcast(
                            AnchorPayload::MmrRoot(commitment),
                            Some(replay_entry),
                        )
                        .await
                    }
                }
            }
            HyperspaceMessage::DagBlockBroadcast { block, anchor, .. } => {
                if !self.is_authorized_peer(&frame.sender_pubkey) {
                    HyperspaceResponse::Rejected {
                        reason: "peer não autorizado na ACL fail-closed".into(),
                    }
                } else {
                    match self.validate_submitter_frame_in_memory(
                        frame,
                        frame.timestamp_secs,
                        now_secs,
                    ) {
                        Err(err) => HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        },
                        Ok(replay_entry) => {
                            let validation_err = match serde_json::to_vec(&anchor) {
                                Err(err) => {
                                    Some(format!("falha ao serializar AnchorPayload: {err}"))
                                }
                                Ok(anchor_bytes) => {
                                    let expected_digest = arkhe_core::hash_blake3(&anchor_bytes);
                                    if block.payload_digest != expected_digest {
                                        Some(
                                            "digest do payload do bloco DAG diverge do AnchorPayload"
                                                .into(),
                                        )
                                    } else {
                                        self.verify_anchor_payload(&anchor).err()
                                    }
                                }
                            };

                            if let Some(reason) = validation_err {
                                let _ = self
                                    .persist_frame_atomic_async(FramePersistenceBatch::replay_only(
                                        replay_entry,
                                    ))
                                    .await;
                                HyperspaceResponse::Rejected { reason }
                            } else {
                                let block_hash = block.block_hash;
                                let validation_result = {
                                    self.dag
                                        .lock()
                                        .map_err(|_| {
                                            ConsensusAdmissionError::LockPoisoned("dag").to_string()
                                        })
                                        .and_then(|dag| {
                                            dag.validate_block_insertion(&block)
                                                .map_err(|err| err.to_string())
                                        })
                                };

                                match validation_result {
                                    Ok(()) => {
                                        let prepared = PreparedAnchorBlock {
                                            block,
                                            anchored_root: Self::anchored_root_entry(
                                                &anchor, block_hash,
                                            ),
                                        };
                                        match self
                                            .commit_prepared_block(prepared, Some(replay_entry))
                                            .await
                                        {
                                            Ok(committed) => HyperspaceResponse::Ack {
                                                block_hash: committed.block_hash,
                                                round: committed.round,
                                            },
                                            Err(reason) => HyperspaceResponse::Rejected { reason },
                                        }
                                    }
                                    Err(reason) => {
                                        let _ = self
                                            .persist_frame_atomic_async(
                                                FramePersistenceBatch::replay_only(replay_entry),
                                            )
                                            .await;
                                        HyperspaceResponse::Rejected { reason }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        let status =
            arkhe_telemetry::rpc_status(!matches!(response, HyperspaceResponse::Rejected { .. }));
        arkhe_telemetry::record_rpc_duration(rpc_method, status, start.elapsed());
        arkhe_telemetry::meter("hyperspace-node")
            .u64_counter("hyperspace.messages")
            .with_description("Total authenticated Hyperspace P2P consensus messages processed")
            .build()
            .add(
                1,
                &[
                    KeyValue::new("rpc.method", rpc_method),
                    KeyValue::new("rpc.status", status),
                ],
            );
        response
    }

    /// Binds a real TCP listener and spawns the authenticated P2P accept loop using the bounded worker pool.
    pub async fn bind_and_serve(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        let health = HyperspaceHealthMonitor::new(self);
        self.bind_and_serve_with_health_and_shutdown(bind_addr, &health, std::future::pending())
            .await
    }

    /// Vincula o listener TCP e inicia o loop de aceite P2P autenticado atualizando o [`HyperspaceHealthMonitor`],
    /// encerrando de forma limpa ao receber o sinal `shutdown`.
    pub async fn bind_and_serve_with_health(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
        shutdown: oneshot::Receiver<()>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        self.bind_and_serve_with_health_and_shutdown(bind_addr, health, async move {
            let _ = shutdown.await;
        })
        .await
    }

    /// Vincula o listener TCP e inicia o loop de aceite P2P autenticado até receber o sinal `shutdown`.
    pub async fn bind_and_serve_with_health_and_shutdown<F>(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
        shutdown: F,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let engine = self.clone();
        let health = health.clone();
        let exit_guard = health.loop_exit_guard();
        health.set_listener_ready(true);
        health.beat();

        let handle = tokio::spawn(async move {
            let _guard = exit_guard;
            let mut heartbeat_ticker = tokio::time::interval(health.heartbeat_interval());
            heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut replay_prune_ticker = tokio::time::interval(engine.replay_prune_interval);
            replay_prune_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            replay_prune_ticker.reset();
            tokio::pin!(shutdown);

            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        break;
                    }
                    _ = heartbeat_ticker.tick() => {
                        health.beat();
                    }
                    _ = replay_prune_ticker.tick() => {
                        let prune_engine = engine.clone();
                        match tokio::task::spawn_blocking(move || {
                            prune_engine.prune_expired_replay_entries()
                        })
                        .await
                        {
                            Ok(Ok(_)) => {}
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    service = "hyperspace-node",
                                    node_id = %engine.node_id,
                                    error = %err,
                                    "Falha na poda periódica TTL de replay_entries"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    service = "hyperspace-node",
                                    node_id = %engine.node_id,
                                    error = %err,
                                    "Tarefa bloqueante de poda periódica TTL de replay_entries interrompida"
                                );
                            }
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, remote)) => {
                                health.beat();
                                let Some(ip_guard) = engine
                                    .ip_limiter
                                    .try_acquire_at(remote.ip(), Self::now_unix_secs())
                                else {
                                    drop(stream);
                                    continue;
                                };
                                let conn_engine = engine.clone();
                                let source_ip = remote.ip();
                                tokio::spawn(async move {
                                    let _ip_guard = ip_guard;
                                    let _ = conn_engine.handle_connection(stream, source_ip).await;
                                });
                            }
                            Err(_) => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok((local_addr, handle))
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Returns whether `proposal_id` has been admitted into consensus.
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals
            .lock()
            .map(|proposals| proposals.contains_key(proposal_id))
            .unwrap_or(false)
    }

    /// Admits an RSI `SelfImprovementProposal` into Mysticeti consensus ONLY if accompanied
    /// by valid hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s).
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: SelfImprovementProposal,
        certificates: &[RsiAdmissionCertificate],
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<Digest32, ConsensusAdmissionError> {
        if self.gateway_policy.trusted_gateways.is_empty()
            || self.gateway_policy.required_quorum == 0
        {
            return Err(ConsensusAdmissionError::GatewayTrustUnconfigured);
        }
        if certificates.is_empty() {
            return Err(ConsensusAdmissionError::MissingAdmissionCertificate);
        }
        if !proposal.verify_id() {
            return Err(ConsensusAdmissionError::InvalidProposalId);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            &proposal.proposal_id,
            &proposal.eval_verdict_hash,
            expected_delta_bundle_digest,
            proposal.scope,
        )?;

        let proposal_id = proposal.proposal_id;
        self.state_store.put_admitted_proposal(&proposal)?;
        let mut admitted = self
            .admitted_proposals
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        admitted.insert(proposal_id, proposal);
        Ok(proposal_id)
    }

    /// Starts the authenticated TCP listener for the Hyperspace node at `bind_addr`.
    pub async fn start(
        &self,
        bind_addr: SocketAddr,
        shutdown: oneshot::Receiver<()>,
    ) -> Result<(), P2pError> {
        let health = HyperspaceHealthMonitor::new(self);
        self.start_with_health(bind_addr, &health, shutdown).await
    }
    /// Inicia o listener TCP autenticado do Hyperspace Node atualizando o [`HyperspaceHealthMonitor`]
    /// e encerrando de forma limpa quando `shutdown` é acionado.
    pub async fn start_with_health(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
        shutdown: oneshot::Receiver<()>,
    ) -> Result<(), P2pError> {
        self.start_with_health_and_shutdown(bind_addr, health, async move {
            let _ = shutdown.await;
        })
        .await
    }

    /// Inicia o listener TCP autenticado do Hyperspace Node até concluir o futuro `shutdown`.
    pub async fn start_with_health_and_shutdown<F>(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
        shutdown: F,
    ) -> Result<(), P2pError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let (local_addr, handle) = self
            .bind_and_serve_with_health_and_shutdown(bind_addr, health, shutdown)
            .await?;
        tracing::info!(
            service = "hyperspace-node",
            node_id = %self.node_id,
            local_addr = %local_addr,
            "Advancing DAG consensus rounds"
        );
        let _ = handle.await;
        health.mark_unhealthy();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::{
        send_authenticated_request, verify_frame, AnchorPayload, MmrAnchorCommitment,
    };
    use arkhe_afir::{AfirReceipt, AfirSigner};
    use arkhe_crypto::{
        DistributedHybridSignature, GatewayTrustRoot, MlDsa65KeyPair, MlDsa65PublicKey,
        MlDsa65Signature,
    };
    use arkhe_hyperspace_sdk::DagBlock;

    fn make_afir_receipt(
        keypair: MlDsa65KeyPair,
        session_id: &str,
        sequence_number: u64,
        nonce_byte: u8,
        root_label: &[u8],
    ) -> AfirReceipt {
        let signer = AfirSigner::new(keypair);
        signer
            .issue_receipt(
                session_id,
                sequence_number,
                1_700_000_000,
                [nonce_byte; 16],
                "bafk2-blake3-model-weights",
                arkhe_core::hash_blake3(b"input"),
                arkhe_core::hash_blake3(b"output"),
                arkhe_core::hash_blake3(root_label),
            )
            .expect("recibo AFiR válido")
    }

    fn make_validator_engine_with_peer() -> (MysticetiConsensusEngine, MlDsa65KeyPair, SigningKey) {
        let node_kp = MlDsa65KeyPair::generate();
        let validator_kp = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("node-1".to_string(), node_kp.public.clone());
        validators.insert("val-1".to_string(), validator_kp.public.clone());
        let engine =
            MysticetiConsensusEngine::with_validators("node-1".into(), node_kp, validators)
                .expect("comitê válido");

        let peer_sk = SigningKey::generate(&mut OsRng);
        engine
            .add_peer(PeerEndpoint {
                node_id: "val-1".into(),
                addr: "127.0.0.1:9001".parse().unwrap(),
                pubkey: peer_sk.verifying_key().to_bytes(),
            })
            .unwrap();

        (engine, validator_kp, peer_sk)
    }

    #[tokio::test]
    async fn test_dag_block_broadcast_verifies_anchor_payload_and_trusted_afir_keys() {
        let (engine, validator_kp, peer_sk) = make_validator_engine_with_peer();
        let now = 1_700_000_000;

        // 1. Recibo AFiR assinado por chave ausente em trusted_afir_keys deve ser rejeitado
        let untrusted_kp = MlDsa65KeyPair::generate();
        let untrusted_receipt =
            make_afir_receipt(untrusted_kp, "sess-untrusted", 1, 0x21, b"untrusted-root");
        let untrusted_root = untrusted_receipt.inference_root;
        let untrusted_anchor = AnchorPayload::AfirReceipt(Box::new(untrusted_receipt));
        let untrusted_bytes = serde_json::to_vec(&untrusted_anchor).unwrap();
        let untrusted_block =
            DagBlock::new_signed(1, "val-1".into(), vec![], &untrusted_bytes, &validator_kp);
        let untrusted_msg = HyperspaceMessage::DagBlockBroadcast {
            block: untrusted_block,
            anchor: untrusted_anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let untrusted_frame = sign_frame(
            "val-1",
            &peer_sk,
            serde_json::to_vec(&untrusted_msg).unwrap(),
            now,
        );
        let untrusted_resp = engine
            .process_authenticated_frame(&untrusted_frame, now)
            .await;
        assert!(
            matches!(untrusted_resp, HyperspaceResponse::Rejected { .. }),
            "DagBlockBroadcast deve rejeitar AfirReceipt com chave fora de trusted_afir_keys: {untrusted_resp:?}"
        );
        assert!(!engine.is_afir_root_anchored(&untrusted_root).unwrap());
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 2. Bloco com payload_digest divergente do AnchorPayload serializado deve ser rejeitado
        let trusted_kp = MlDsa65KeyPair::generate();
        let trusted_pk = trusted_kp.public.clone();
        engine.add_trusted_afir_key(trusted_pk).unwrap();
        let mismatch_receipt =
            make_afir_receipt(trusted_kp, "sess-mismatch", 1, 0x22, b"mismatch-root");
        let mismatch_root = mismatch_receipt.inference_root;
        let mismatch_anchor = AnchorPayload::AfirReceipt(Box::new(mismatch_receipt));
        let mismatched_block = DagBlock::new_signed(
            1,
            "val-1".into(),
            vec![],
            b"payload-divergente",
            &validator_kp,
        );
        let mismatch_msg = HyperspaceMessage::DagBlockBroadcast {
            block: mismatched_block,
            anchor: mismatch_anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let mismatch_frame = sign_frame(
            "val-1",
            &peer_sk,
            serde_json::to_vec(&mismatch_msg).unwrap(),
            now,
        );
        let mismatch_resp = engine
            .process_authenticated_frame(&mismatch_frame, now)
            .await;
        assert!(
            matches!(mismatch_resp, HyperspaceResponse::Rejected { .. }),
            "DagBlockBroadcast deve rejeitar payload_digest divergente: {mismatch_resp:?}"
        );
        assert!(!engine.is_afir_root_anchored(&mismatch_root).unwrap());
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 3. AnchorPayload::MmrRoot sem assinatura verificável deve ser rejeitado fail-closed
        let mmr_root = arkhe_core::hash_blake3(b"unsigned-mmr-peak");
        let mmr_anchor = AnchorPayload::MmrRoot(MmrAnchorCommitment {
            device_id: "dev-1".into(),
            checkpoint_seq: 1,
            bagged_peak_hash: mmr_root,
            total_leaves: 4,
            signature: DistributedHybridSignature {
                strongbox_pqc_sig: MlDsa65Signature { sig_bytes: vec![] },
                strongbox_pqc_pubkey: MlDsa65PublicKey { key_bytes: vec![] },
                tee_ed25519_sig: vec![],
                tee_ed25519_pubkey: vec![],
            },
        });
        let mmr_bytes = serde_json::to_vec(&mmr_anchor).unwrap();
        let mmr_block = DagBlock::new_signed(1, "val-1".into(), vec![], &mmr_bytes, &validator_kp);
        let mmr_msg = HyperspaceMessage::DagBlockBroadcast {
            block: mmr_block,
            anchor: mmr_anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let mmr_frame = sign_frame(
            "val-1",
            &peer_sk,
            serde_json::to_vec(&mmr_msg).unwrap(),
            now,
        );
        let mmr_resp = engine.process_authenticated_frame(&mmr_frame, now).await;
        assert!(
            matches!(mmr_resp, HyperspaceResponse::Rejected { .. }),
            "DagBlockBroadcast deve rejeitar MmrRoot sem assinatura criptográfica: {mmr_resp:?}"
        );
        assert!(!engine.is_mmr_root_anchored(&mmr_root).unwrap());
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 4. DagBlock válido com AfirReceipt de chave confiável é inserido no DAG e grava block_hash real
        let valid_afir_kp = MlDsa65KeyPair::generate();
        engine
            .add_trusted_afir_key(valid_afir_kp.public.clone())
            .unwrap();
        let valid_receipt =
            make_afir_receipt(valid_afir_kp, "sess-valid", 1, 0x23, b"valid-afir-root");
        let valid_root = valid_receipt.inference_root;
        let valid_anchor = AnchorPayload::AfirReceipt(Box::new(valid_receipt));
        let valid_bytes = serde_json::to_vec(&valid_anchor).unwrap();
        let valid_block =
            DagBlock::new_signed(1, "val-1".into(), vec![], &valid_bytes, &validator_kp);
        let expected_block_hash = valid_block.block_hash;
        let valid_msg = HyperspaceMessage::DagBlockBroadcast {
            block: valid_block,
            anchor: valid_anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let valid_frame = sign_frame(
            "val-1",
            &peer_sk,
            serde_json::to_vec(&valid_msg).unwrap(),
            now,
        );
        let valid_resp = engine.process_authenticated_frame(&valid_frame, now).await;
        assert!(
            matches!(
                valid_resp,
                HyperspaceResponse::Ack { block_hash, round: 1 } if block_hash == expected_block_hash
            ),
            "DagBlockBroadcast válido deve retornar Ack com block_hash real: {valid_resp:?}"
        );
        assert!(engine.is_afir_root_anchored(&valid_root).unwrap());
        assert_eq!(
            engine.anchored_afir_roots.lock().unwrap().get(&valid_root),
            Some(&expected_block_hash),
            "anchored_afir_roots deve registrar o block_hash real do DagBlock"
        );
        assert!(engine
            .dag
            .lock()
            .unwrap()
            .blocks
            .contains_key(&expected_block_hash));
    }

    #[tokio::test]
    async fn test_submitter_frame_rejects_expired_signed_timestamp() {
        let (engine, validator_kp, peer_sk) = make_validator_engine_with_peer();
        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();

        let receipt = make_afir_receipt(afir_kp, "sess-expired", 1, 0x31, b"expired-root");
        let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
        let anchor_bytes = serde_json::to_vec(&anchor).unwrap();
        let block = DagBlock::new_signed(1, "val-1".into(), vec![], &anchor_bytes, &validator_kp);
        let msg = HyperspaceMessage::DagBlockBroadcast {
            block,
            anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };

        let stale_timestamp = 1_700_000_000;
        let now_secs = stale_timestamp + AfirReplayPolicy::default().max_age_secs + 60;
        let frame = sign_frame(
            "val-1",
            &peer_sk,
            serde_json::to_vec(&msg).unwrap(),
            stale_timestamp,
        );

        let resp = engine.process_authenticated_frame(&frame, now_secs).await;
        assert!(
            matches!(resp, HyperspaceResponse::Rejected { .. }),
            "frame com timestamp_secs expirado deve ser rejeitado pela guarda de replay: {resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());
    }

    fn make_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustRoot) {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        let root = GatewayTrustRoot {
            gateway_id: "gw-1".into(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, root)
    }

    #[tokio::test]
    async fn test_submitter_acl_fails_closed_when_empty_and_enforces_replay_guard() {
        let engine = MysticetiConsensusEngine::new("node-1".into());
        let client_sk = SigningKey::generate(&mut OsRng);
        let client_pk = client_sk.verifying_key().to_bytes();
        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);

        // 1. Empty ACL fails closed (rejects all submitters)
        assert!(!engine.is_authorized_submitter(&client_pk));

        let peak = arkhe_core::hash_blake3(b"peak-1");
        let msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-1".into(),
                1,
                peak,
                4,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let payload = serde_json::to_vec(&msg).unwrap();
        let frame = sign_frame("client-1", &client_sk, payload, 1_700_000_000);

        let unauth_resp = engine
            .process_authenticated_frame(&frame, 1_700_000_000)
            .await;
        assert!(matches!(unauth_resp, HyperspaceResponse::Rejected { .. }));
        assert!(!engine.is_mmr_root_anchored(&peak).unwrap());

        // 2. Allow client explicitly and pin MMR device trust root -> first submission succeeds
        engine.allow_client(client_pk);
        engine
            .add_trusted_mmr_keys(mmr_pqc.public.clone(), mmr_ed.verifying_key().to_bytes())
            .unwrap();
        assert!(engine.is_authorized_submitter(&client_pk));

        let ok_resp = engine
            .process_authenticated_frame(&frame, 1_700_000_000)
            .await;
        match ok_resp {
            HyperspaceResponse::Anchored {
                block_hash, round, ..
            } => {
                assert_eq!(round, 1);
                assert_ne!(block_hash, arkhe_core::hash_blake3(peak.as_bytes()));
                assert!(
                    engine.dag.lock().unwrap().blocks.contains_key(&block_hash),
                    "block_hash ancorado deve existir em self.dag.blocks"
                );
            }
            other => panic!("esperava HyperspaceResponse::Anchored, obteve {other:?}"),
        }
        assert!(engine.is_mmr_root_anchored(&peak).unwrap());

        // 3. Replaying the exact same frame is rejected by AfirReplayGuard
        let replay_resp = engine
            .process_authenticated_frame(&frame, 1_700_000_001)
            .await;
        assert!(matches!(replay_resp, HyperspaceResponse::Rejected { .. }));
    }

    #[test]
    fn test_hyperspace_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let manifest_digest = arkhe_core::hash_blake3(b"weight-manifest-v1");
        let proposal = SelfImprovementProposal::new(
            "trainer-1".into(),
            "RSI v3.3 update".into(),
            "bafk2-blake3-weights".into(),
            acc_hash,
            1770000100,
            ProposalScope::ProtectedWeights,
        );
        let cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            ProposalScope::ProtectedWeights,
            manifest_digest,
            1770000105,
            "gw-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();

        // 1. Default engine (no pinned gateway) fails closed
        let mut unconfigured = MysticetiConsensusEngine::new("node-1".into());
        assert!(matches!(
            unconfigured.admit_rsi_proposal(
                proposal.clone(),
                std::slice::from_ref(&cert),
                &delta_digest
            ),
            Err(ConsensusAdmissionError::GatewayTrustUnconfigured)
        ));

        // 2. Configured engine rejects missing certificate
        let mut engine = MysticetiConsensusEngine::new("node-1".into())
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert!(matches!(
            engine.admit_rsi_proposal(proposal.clone(), &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        ));

        // 3. Configured engine rejects untrusted gateway certificate
        let (rogue_pqc, rogue_ed, _) = make_gateway();
        let rogue_cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            ProposalScope::ProtectedWeights,
            manifest_digest,
            1770000105,
            "gw-1".into(),
            &rogue_pqc,
            &rogue_ed,
        )
        .unwrap();
        assert!(matches!(
            engine.admit_rsi_proposal(proposal.clone(), &[rogue_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::UntrustedKey
            ))
        ));

        // 3b. Scope mismatch between proposal and certificate is rejected
        let wrong_scope_cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            ProposalScope::Standard,
            manifest_digest,
            1770000105,
            "gw-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();
        assert!(matches!(
            engine.admit_rsi_proposal(proposal.clone(), &[wrong_scope_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::CertificateBindingMismatch("certified_scope")
            ))
        ));

        // 4. Valid pinned gateway certificate is admitted
        assert!(matches!(
            engine.admit_rsi_proposal(proposal.clone(), &[cert], &delta_digest),
            Ok(id) if id == proposal.proposal_id
        ));
        assert!(engine.is_proposal_admitted(&proposal.proposal_id));
    }

    #[tokio::test]
    async fn test_hyperspace_bind_and_serve_query_status() {
        let engine = MysticetiConsensusEngine::new("node-loopback".into());
        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");

        let client_key = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_key.verifying_key().to_bytes());
        let resp: HyperspaceResponse = send_authenticated_request(
            addr,
            Some(engine.public_key_bytes()),
            "client-1",
            &client_key,
            &HyperspaceMessage::QueryStatus,
        )
        .await
        .expect("query status");

        match resp {
            HyperspaceResponse::Status {
                node_id,
                current_round,
                ..
            } => {
                assert_eq!(node_id, "node-loopback");
                assert_eq!(current_round, 0);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        handle.abort();
    }

    async fn wait_until(timeout: std::time::Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if cond() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        cond()
    }

    async fn serve_engine_with_accept_counter_and_reset(
        engine: MysticetiConsensusEngine,
        delay: std::time::Duration,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<tokio::sync::Notify>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let reset_notify = Arc::new(tokio::sync::Notify::new());

        let accepts_bg = Arc::clone(&accepts);
        let reset_bg = Arc::clone(&reset_notify);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, remote)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let conn_engine = engine.clone();
                let conn_reset = Arc::clone(&reset_bg);
                let source_ip = remote.ip();
                tokio::spawn(async move {
                    if delay.is_zero() {
                        tokio::select! {
                            _ = conn_engine.handle_connection(stream, source_ip) => {}
                            _ = conn_reset.notified() => {}
                        }
                    } else {
                        let _ = stream.set_nodelay(true);
                        let timeouts = conn_engine.p2p_timeouts;
                        let Ok(Ok(handshake)) = tokio::time::timeout(
                            timeouts.handshake,
                            read_handshake_v2(&mut stream),
                        )
                        .await
                        else {
                            return;
                        };
                        let Ok(authenticated_pubkey) = conn_engine.validate_handshake_from_ip(
                            &handshake,
                            source_ip,
                            MysticetiConsensusEngine::now_unix_secs(),
                        ) else {
                            return;
                        };
                        loop {
                            let read_res = tokio::select! {
                                res = tokio::time::timeout(timeouts.idle, read_frame(&mut stream)) => res,
                                _ = conn_reset.notified() => return,
                            };
                            let frame = match read_res {
                                Ok(Ok(f)) => f,
                                _ => return,
                            };
                            if frame.sender_pubkey != authenticated_pubkey {
                                return;
                            }
                            tokio::time::sleep(delay).await;
                            let now = MysticetiConsensusEngine::now_unix_secs();
                            let resp = conn_engine.process_authenticated_frame(&frame, now).await;
                            let payload = match serde_json::to_vec(&resp) {
                                Ok(p) => p,
                                Err(_) => return,
                            };
                            let signed = sign_frame(
                                &conn_engine.node_id,
                                &conn_engine.signing_key,
                                payload,
                                now,
                            );
                            if write_frame(&mut stream, &signed).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        (addr, accepts, reset_notify, handle)
    }

    async fn spawn_blackhole_peer() -> (
        SocketAddr,
        [u8; 32],
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key = SigningKey::generate(&mut OsRng);
        let pubkey = key.verifying_key().to_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);

        let handle = tokio::spawn(async move {
            let mut held_streams = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                // Mantém o socket aberto sem nunca responder, simulando peer em blackhole.
                held_streams.push(stream);
            }
        });

        (addr, pubkey, accepts, handle)
    }

    #[tokio::test]
    async fn quorum_anchor_completes_under_blackholed_peer_and_parallel_rtt() {
        use std::time::Duration;

        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let kp3 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("coord-1".to_string(), kp1.public.clone());
        validators.insert("healthy-2".to_string(), kp2.public.clone());
        validators.insert("healthy-3".to_string(), kp3.public.clone());

        let timeouts = P2pTimeouts {
            connect: Duration::from_millis(250),
            handshake: Duration::from_millis(250),
            write: Duration::from_millis(250),
            read: Duration::from_millis(250),
            idle: Duration::from_secs(5),
        };

        let n1 =
            MysticetiConsensusEngine::with_validators("coord-1".into(), kp1, validators.clone())
                .unwrap()
                .with_p2p_timeouts(timeouts);
        let n2 =
            MysticetiConsensusEngine::with_validators("healthy-2".into(), kp2, validators.clone())
                .unwrap()
                .with_p2p_timeouts(timeouts);
        let n3 = MysticetiConsensusEngine::with_validators("healthy-3".into(), kp3, validators)
            .unwrap()
            .with_p2p_timeouts(timeouts);

        for node in [&n1, &n2, &n3] {
            node.add_trusted_afir_key(afir_pk.clone()).unwrap();
        }

        let (bh_addr, bh_pubkey, _bh_accepts, bh_handle) = spawn_blackhole_peer().await;
        let (addr2, _acc2, _rst2, h2) =
            serve_engine_with_accept_counter_and_reset(n2.clone(), Duration::from_millis(60)).await;
        let (addr3, _acc3, _rst3, h3) =
            serve_engine_with_accept_counter_and_reset(n3.clone(), Duration::from_millis(60)).await;

        let ep1 = PeerEndpoint {
            node_id: "coord-1".into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            pubkey: n1.public_key_bytes(),
        };
        n2.add_peer(ep1.clone()).unwrap();
        n3.add_peer(ep1).unwrap();

        // Registra o peer em blackhole PRIMEIRO para garantir que uma implementação sequencial falharia.
        n1.add_peer(PeerEndpoint {
            node_id: "blackhole-peer".into(),
            addr: bh_addr,
            pubkey: bh_pubkey,
        })
        .unwrap();
        n1.add_peer(PeerEndpoint {
            node_id: "healthy-2".into(),
            addr: addr2,
            pubkey: n2.public_key_bytes(),
        })
        .unwrap();
        n1.add_peer(PeerEndpoint {
            node_id: "healthy-3".into(),
            addr: addr3,
            pubkey: n3.public_key_bytes(),
        })
        .unwrap();

        let receipt = afir_signer
            .issue_receipt(
                "sess-bh",
                1,
                MysticetiConsensusEngine::now_unix_secs(),
                [0x51; 16],
                "bafk2-blake3-model-weights",
                arkhe_core::hash_blake3(b"input"),
                arkhe_core::hash_blake3(b"output"),
                arkhe_core::hash_blake3(b"bh-afir-root-1"),
            )
            .expect("recibo AFiR válido");
        let afir_root = receipt.inference_root;
        let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
        let anchor_bytes = serde_json::to_vec(&anchor).unwrap();
        let block = DagBlock::new_signed(
            1,
            "coord-1".into(),
            vec![],
            &anchor_bytes,
            &n1.block_keypair,
        );

        let start = Instant::now();
        let peer_acks = n1
            .broadcast_to_peers(&block, &anchor, &AfirReplaySnapshot::default())
            .await
            .expect("broadcast em quórum paralelo deve concluir mesmo com peer em blackhole");
        let elapsed = start.elapsed();

        assert_eq!(peer_acks, 2, "quórum de 3 peers exige 2 acks");
        assert!(
            elapsed < Duration::from_millis(250),
            "ancoragem em quórum com 1 blackhole e 2 peers de 60ms deveria completar em <250ms, levou {elapsed:?}"
        );
        assert!(n2.is_afir_root_anchored(&afir_root).unwrap());
        assert!(n3.is_afir_root_anchored(&afir_root).unwrap());

        // Aguarda o timeout de leitura da cauda destacada e verifica que a conexão travada foi removida do pool.
        let bh_key = PeerPoolKey {
            pubkey: bh_pubkey,
            addr: bh_addr,
        };
        let healthy2_key = PeerPoolKey {
            pubkey: n2.public_key_bytes(),
            addr: addr2,
        };
        tokio::time::sleep(Duration::from_millis(310)).await;
        assert!(
            !n1.peer_pool().has_cached_stream(&bh_key).await,
            "conexão travada do peer em blackhole deve ser removida do pool após timeout"
        );
        assert!(
            n1.peer_pool().has_cached_stream(&healthy2_key).await,
            "conexão saudável deve permanecer no pool após o quórum"
        );

        bh_handle.abort();
        h2.abort();
        h3.abort();
    }

    #[tokio::test]
    async fn persistent_peer_pool_reuses_connections_across_anchors_and_recovers_on_drop() {
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let kp3 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("pool-1".to_string(), kp1.public.clone());
        validators.insert("pool-2".to_string(), kp2.public.clone());
        validators.insert("pool-3".to_string(), kp3.public.clone());

        let n1 =
            MysticetiConsensusEngine::with_validators("pool-1".into(), kp1, validators.clone())
                .unwrap();
        let n2 =
            MysticetiConsensusEngine::with_validators("pool-2".into(), kp2, validators.clone())
                .unwrap();
        let n3 =
            MysticetiConsensusEngine::with_validators("pool-3".into(), kp3, validators).unwrap();

        for node in [&n1, &n2, &n3] {
            node.add_trusted_afir_key(afir_pk.clone()).unwrap();
        }

        let (addr2, acc2, reset2, h2) =
            serve_engine_with_accept_counter_and_reset(n2.clone(), Duration::ZERO).await;
        let (addr3, acc3, _reset3, h3) =
            serve_engine_with_accept_counter_and_reset(n3.clone(), Duration::ZERO).await;

        let ep1 = PeerEndpoint {
            node_id: "pool-1".into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            pubkey: n1.public_key_bytes(),
        };
        n2.add_peer(ep1.clone()).unwrap();
        n3.add_peer(ep1).unwrap();

        n1.add_peer(PeerEndpoint {
            node_id: "pool-2".into(),
            addr: addr2,
            pubkey: n2.public_key_bytes(),
        })
        .unwrap();
        n1.add_peer(PeerEndpoint {
            node_id: "pool-3".into(),
            addr: addr3,
            pubkey: n3.public_key_bytes(),
        })
        .unwrap();

        // 10 broadcasts consecutivos devem reutilizar apenas 1 conexão TCP por peer.
        let mut last_root = Digest32::ZERO;
        let mut prev_block_hash: Option<Digest32> = None;
        for i in 1u64..=10 {
            let receipt = afir_signer
                .issue_receipt(
                    "sess-pool",
                    i,
                    MysticetiConsensusEngine::now_unix_secs(),
                    [i as u8; 16],
                    "bafk2-blake3-model-weights",
                    arkhe_core::hash_blake3(b"input"),
                    arkhe_core::hash_blake3(b"output"),
                    arkhe_core::hash_blake3(format!("pool-afir-{i}").as_bytes()),
                )
                .expect("recibo AFiR válido");
            last_root = receipt.inference_root;
            let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
            let anchor_bytes = serde_json::to_vec(&anchor).unwrap();
            let parents: Vec<Digest32> = prev_block_hash.into_iter().collect();
            let block = DagBlock::new_signed(
                i,
                "pool-1".into(),
                parents,
                &anchor_bytes,
                &n1.block_keypair,
            );
            prev_block_hash = Some(block.block_hash);

            let acks = n1
                .broadcast_to_peers(&block, &anchor, &AfirReplaySnapshot::default())
                .await
                .unwrap_or_else(|e| panic!("âncora AFiR #{i} falhou: {e}"));
            assert!(
                (1..=2).contains(&acks),
                "quórum early-return deve retornar entre 1 e 2 acks, obtido {acks}"
            );
            assert!(
                wait_until(Duration::from_millis(500), || {
                    n2.is_afir_root_anchored(&last_root).unwrap()
                        && n3.is_afir_root_anchored(&last_root).unwrap()
                })
                .await,
                "ambos os peers devem replicar AFiR #{i}"
            );
        }

        assert!(n2.is_afir_root_anchored(&last_root).unwrap());
        assert!(n3.is_afir_root_anchored(&last_root).unwrap());
        assert_eq!(
            acc2.load(Ordering::SeqCst),
            1,
            "10 âncoras consecutivas devem abrir apenas 1 conexão TCP em pool-2"
        );
        assert_eq!(
            acc3.load(Ordering::SeqCst),
            1,
            "10 âncoras consecutivas devem abrir apenas 1 conexão TCP em pool-3"
        );

        // Simula reset/queda abrupta do socket no peer 2 e valida recuperação automática na próxima âncora.
        reset2.notify_one();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let recovery_receipt = afir_signer
            .issue_receipt(
                "sess-pool",
                11,
                MysticetiConsensusEngine::now_unix_secs(),
                [0x66; 16],
                "bafk2-blake3-model-weights",
                arkhe_core::hash_blake3(b"input"),
                arkhe_core::hash_blake3(b"output"),
                arkhe_core::hash_blake3(b"pool-afir-11"),
            )
            .expect("recibo AFiR válido");
        let recovery_root = recovery_receipt.inference_root;
        let recovery_anchor = AnchorPayload::AfirReceipt(Box::new(recovery_receipt));
        let recovery_bytes = serde_json::to_vec(&recovery_anchor).unwrap();
        let recovery_parents: Vec<Digest32> = prev_block_hash.into_iter().collect();
        let recovery_block = DagBlock::new_signed(
            11,
            "pool-1".into(),
            recovery_parents,
            &recovery_bytes,
            &n1.block_keypair,
        );

        let recovery_acks = n1
            .broadcast_to_peers(
                &recovery_block,
                &recovery_anchor,
                &AfirReplaySnapshot::default(),
            )
            .await
            .expect("âncora após queda de socket deve ter sucesso");
        assert!((1..=2).contains(&recovery_acks));
        assert!(
            wait_until(Duration::from_millis(500), || {
                n2.is_afir_root_anchored(&recovery_root).unwrap()
                    && n3.is_afir_root_anchored(&recovery_root).unwrap()
            })
            .await,
            "peer reconectado (pool-2) e peer saudável (pool-3) devem ancorar após reset"
        );

        assert_eq!(
            acc2.load(Ordering::SeqCst),
            2,
            "pool-2 deve ter aberto exatamente 1 nova conexão TCP após o reset"
        );
        assert_eq!(
            acc3.load(Ordering::SeqCst),
            1,
            "pool-3 não afetado deve continuar reutilizando sua conexão TCP original"
        );

        h2.abort();
        h3.abort();
    }

    #[tokio::test]
    async fn peer_pool_does_not_retry_after_read_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let server_key = SigningKey::generate(&mut OsRng);
        let server_pubkey = server_key.verifying_key().to_bytes();
        let client_key = SigningKey::generate(&mut OsRng);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let frames_received = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::new(AtomicUsize::new(0));
        let frames_bg = Arc::clone(&frames_received);
        let accepts_bg = Arc::clone(&accepts);

        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let frames_conn = Arc::clone(&frames_bg);
                let handle = tokio::spawn(async move {
                    if read_handshake_v2(&mut stream).await.is_ok()
                        && read_frame(&mut stream).await.is_ok()
                    {
                        frames_conn.fetch_add(1, Ordering::SeqCst);
                        // Mantém o socket aberto sem responder para provocar read timeout no cliente.
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
                held.push(handle);
            }
        });

        let pool = PeerConnectionPool::new(
            P2pTimeouts {
                connect: Duration::from_millis(150),
                handshake: Duration::from_millis(150),
                write: Duration::from_millis(150),
                read: Duration::from_millis(120),
                idle: Duration::from_secs(5),
            },
            Arc::new(client_key.clone()),
        );
        let key = PeerPoolKey {
            pubkey: server_pubkey,
            addr,
        };
        let payload = serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap();
        let frame = sign_frame(
            "client-1",
            &client_key,
            payload,
            MysticetiConsensusEngine::now_unix_secs(),
        );

        let err = pool
            .send_signed_frame::<HyperspaceResponse>(key, &frame)
            .await
            .expect_err("timeout de leitura deve retornar P2pError::Timeout");
        assert!(
            matches!(
                err,
                P2pError::Timeout {
                    operation: "read",
                    ..
                }
            ),
            "esperado P2pError::Timeout(read), obtido {err:?}"
        );
        assert!(
            !pool.has_cached_stream(&key).await,
            "socket após read timeout deve ser descartado do pool"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "não deve reconectar automaticamente após read timeout"
        );
        assert_eq!(
            frames_received.load(Ordering::SeqCst),
            1,
            "não deve reenviar o frame após read timeout para evitar replays"
        );

        server.abort();
    }

    #[tokio::test]
    async fn test_submit_afir_anchor_rejects_untrusted_key_and_inserts_dag_block_with_peer_acks() {
        let node1_pqc = MlDsa65KeyPair::generate();
        let node2_pqc = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("node-1".to_string(), node1_pqc.public.clone());
        validators.insert("node-2".to_string(), node2_pqc.public.clone());

        let node1 = MysticetiConsensusEngine::with_validators(
            "node-1".into(),
            node1_pqc,
            validators.clone(),
        )
        .expect("node-1 committee");
        let node2 =
            MysticetiConsensusEngine::with_validators("node-2".into(), node2_pqc, validators)
                .expect("node-2 committee");

        let (addr1, handle1) = node1
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind node-1");
        let (addr2, handle2) = node2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind node-2");

        node1
            .add_peer(PeerEndpoint {
                node_id: "node-2".into(),
                addr: addr2,
                pubkey: node2.public_key_bytes(),
            })
            .unwrap();
        node2
            .add_peer(PeerEndpoint {
                node_id: "node-1".into(),
                addr: addr1,
                pubkey: node1.public_key_bytes(),
            })
            .unwrap();

        let client_key = SigningKey::generate(&mut OsRng);
        node1.allow_client(client_key.verifying_key().to_bytes());

        let afir_keypair = MlDsa65KeyPair::generate();
        let afir_pubkey = afir_keypair.public.clone();
        let signer = AfirSigner::new(afir_keypair);
        let now = MysticetiConsensusEngine::now_unix_secs();

        let untrusted_receipt = signer
            .issue_receipt(
                "sess-afir-1",
                1,
                now,
                [0x11; 16],
                "bafk2-weights-v1",
                arkhe_core::hash_blake3(b"prompt-1"),
                arkhe_core::hash_blake3(b"output-1"),
                arkhe_core::hash_blake3(b"root-untrusted"),
            )
            .expect("issue untrusted receipt");

        // 1. Sem trusted_afir_keys configurada, o motor deve rejeitar fail-closed sem mutar o DAG.
        let rejected: HyperspaceResponse = send_authenticated_request(
            addr1,
            Some(node1.public_key_bytes()),
            "client-afir",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(untrusted_receipt.clone()),
            },
        )
        .await
        .expect("send untrusted afir");
        assert!(
            matches!(rejected, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição fail-closed sem chave confiável, obteve {rejected:?}"
        );
        assert!(node1.dag.lock().unwrap().blocks.is_empty());
        assert!(!node1
            .is_afir_root_anchored(&untrusted_receipt.inference_root)
            .unwrap());

        // 2. Registra chave confiável AFiR em ambos os nós e verifica rejeição de recibo adulterado.
        node1.add_trusted_afir_key(afir_pubkey.clone()).unwrap();
        node2.add_trusted_afir_key(afir_pubkey).unwrap();

        let mut tampered_receipt = untrusted_receipt.clone();
        tampered_receipt.output_digest = arkhe_core::hash_blake3(b"output-tampered");
        let tampered_resp: HyperspaceResponse = send_authenticated_request(
            addr1,
            Some(node1.public_key_bytes()),
            "client-afir",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(tampered_receipt),
            },
        )
        .await
        .expect("send tampered afir");
        assert!(
            matches!(tampered_resp, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição de recibo AFiR adulterado, obteve {tampered_resp:?}"
        );
        assert!(node1.dag.lock().unwrap().blocks.is_empty());

        // 3. Recibo válido com chave confiável deve criar DagBlock real, inserir em node-1 e propagar ao peer node-2.
        let valid_receipt = signer
            .issue_receipt(
                "sess-afir-2",
                2,
                now,
                [0x22; 16],
                "bafk2-weights-v1",
                arkhe_core::hash_blake3(b"prompt-2"),
                arkhe_core::hash_blake3(b"output-2"),
                arkhe_core::hash_blake3(b"root-valid"),
            )
            .expect("issue valid receipt");

        let anchored: HyperspaceResponse = send_authenticated_request(
            addr1,
            Some(node1.public_key_bytes()),
            "client-afir",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(valid_receipt.clone()),
            },
        )
        .await
        .expect("send valid afir");

        match anchored {
            HyperspaceResponse::Anchored {
                block_hash,
                round,
                peer_acks,
            } => {
                assert_eq!(round, 1);
                assert!(
                    peer_acks > 0,
                    "esperava peer_acks > 0 em cluster loopback, obteve {peer_acks}"
                );
                assert_ne!(
                    block_hash,
                    arkhe_core::hash_blake3(valid_receipt.inference_root.as_bytes()),
                    "block_hash não pode ser hash sintético da raiz"
                );
                assert!(
                    node1.dag.lock().unwrap().blocks.contains_key(&block_hash),
                    "DagBlock deve estar presente em node1.dag.blocks"
                );
                assert!(
                    node2.dag.lock().unwrap().blocks.contains_key(&block_hash),
                    "DagBlock deve ser propagado para node2.dag.blocks"
                );
                assert!(node1
                    .is_afir_root_anchored(&valid_receipt.inference_root)
                    .unwrap());
                assert!(node2
                    .is_afir_root_anchored(&valid_receipt.inference_root)
                    .unwrap());
            }
            other => panic!("esperava HyperspaceResponse::Anchored, obteve {other:?}"),
        }

        // 4. DagBlockBroadcast com payload_digest divergente deve ser rejeitado por node-2.
        let mismatched_block = DagBlock::new_signed(
            2,
            "node-1".into(),
            node1.dag.lock().unwrap().blocks.keys().copied().collect(),
            b"outro-payload-nao-correspondente",
            &node1.block_keypair,
        );
        let bad_broadcast = HyperspaceMessage::DagBlockBroadcast {
            block: mismatched_block,
            anchor: AnchorPayload::AfirReceipt(Box::new(valid_receipt)),
            replay_snapshot: node1.replay_snapshot().unwrap(),
        };
        let bad_broadcast_resp: HyperspaceResponse = send_authenticated_request(
            addr2,
            Some(node2.public_key_bytes()),
            "node-1",
            &node1.signing_key,
            &bad_broadcast,
        )
        .await
        .expect("send mismatched broadcast");
        assert!(
            matches!(bad_broadcast_resp, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição de DagBlockBroadcast com payload_digest divergente, obteve {bad_broadcast_resp:?}"
        );

        handle1.abort();
        handle2.abort();
    }

    #[tokio::test]
    async fn test_submit_mmr_anchor_rejects_unsigned_or_tampered_commitment() {
        let engine = MysticetiConsensusEngine::new("node-mmr".into());
        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());

        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);
        let now = 1_700_000_000;
        let peak = arkhe_core::hash_blake3(b"mmr-peak-1");

        // 1. Compromisso sem assinatura válida (vazia) é rejeitado mesmo com chaves confiáveis.
        let unsigned_commitment = MmrAnchorCommitment {
            device_id: "dev-unsigned".into(),
            checkpoint_seq: 1,
            bagged_peak_hash: peak,
            total_leaves: 8,
            signature: DistributedHybridSignature {
                strongbox_pqc_sig: MlDsa65Signature { sig_bytes: vec![] },
                strongbox_pqc_pubkey: MlDsa65PublicKey { key_bytes: vec![] },
                tee_ed25519_sig: vec![],
                tee_ed25519_pubkey: vec![],
            },
        };
        let unsigned_frame = sign_frame(
            "client-mmr",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitMmrAnchor {
                commitment: unsigned_commitment,
            })
            .unwrap(),
            now,
        );
        let unsigned_resp = engine
            .process_authenticated_frame(&unsigned_frame, now)
            .await;
        assert!(
            matches!(unsigned_resp, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição de compromisso MMR sem assinatura, obteve {unsigned_resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());
        assert!(!engine.is_mmr_root_anchored(&peak).unwrap());

        // 2. Compromisso assinado por chave não registrada em chaves confiáveis falha fechado.
        let valid_commitment =
            MmrAnchorCommitment::new_signed("dev-trusted".into(), 1, peak, 8, &mmr_pqc, &mmr_ed);
        let untrusted_frame = sign_frame(
            "client-mmr",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitMmrAnchor {
                commitment: valid_commitment.clone(),
            })
            .unwrap(),
            now,
        );
        let untrusted_resp = engine
            .process_authenticated_frame(&untrusted_frame, now)
            .await;
        assert!(
            matches!(untrusted_resp, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição de compromisso MMR sem chave confiável, obteve {untrusted_resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 3. Registra chaves confiáveis, mas compromisso adulterado após assinatura é rejeitado.
        engine
            .add_trusted_mmr_keys(mmr_pqc.public.clone(), mmr_ed.verifying_key().to_bytes())
            .unwrap();
        let mut tampered_commitment = valid_commitment.clone();
        tampered_commitment.checkpoint_seq = 99;
        let tampered_frame = sign_frame(
            "client-mmr",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitMmrAnchor {
                commitment: tampered_commitment,
            })
            .unwrap(),
            now,
        );
        let tampered_resp = engine
            .process_authenticated_frame(&tampered_frame, now)
            .await;
        assert!(
            matches!(tampered_resp, HyperspaceResponse::Rejected { .. }),
            "esperava rejeição de compromisso MMR adulterado, obteve {tampered_resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 4. Compromisso assinado e confiável (novo payload/seq para não colidir no replay guard) é ancorado em DagBlock real.
        let fresh_peak = arkhe_core::hash_blake3(b"mmr-peak-2");
        let fresh_commitment = MmrAnchorCommitment::new_signed(
            "dev-trusted".into(),
            2,
            fresh_peak,
            16,
            &mmr_pqc,
            &mmr_ed,
        );
        let valid_frame = sign_frame(
            "client-mmr",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitMmrAnchor {
                commitment: fresh_commitment,
            })
            .unwrap(),
            now,
        );
        let ok_resp = engine.process_authenticated_frame(&valid_frame, now).await;
        match ok_resp {
            HyperspaceResponse::Anchored {
                block_hash,
                round,
                peer_acks,
            } => {
                assert_eq!(round, 1);
                assert_eq!(peer_acks, 0);
                assert_ne!(block_hash, arkhe_core::hash_blake3(fresh_peak.as_bytes()));
                assert!(engine.dag.lock().unwrap().blocks.contains_key(&block_hash));
                assert!(engine.is_mmr_root_anchored(&fresh_peak).unwrap());
            }
            other => panic!("esperava Anchored, obteve {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_submitter_frame_enforces_signed_timestamp_replay_window() {
        let policy = AfirReplayPolicy {
            max_entries: 128,
            max_age_secs: 60,
            max_future_skew_secs: 10,
        };
        let node_sk = SigningKey::generate(&mut OsRng);
        let engine =
            MysticetiConsensusEngine::with_signing_key("node-replay".into(), node_sk, policy);
        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());

        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);
        engine
            .add_trusted_mmr_keys(mmr_pqc.public.clone(), mmr_ed.verifying_key().to_bytes())
            .unwrap();

        let now_secs = 1_700_000_000;

        // 1. Frame expirado (timestamp_secs < now_secs - max_age_secs) deve ser rejeitado.
        let expired_peak = arkhe_core::hash_blake3(b"peak-expired");
        let expired_msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-replay".into(),
                1,
                expired_peak,
                4,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let expired_frame = sign_frame(
            "client-replay",
            &client_sk,
            serde_json::to_vec(&expired_msg).unwrap(),
            now_secs - 61,
        );
        let expired_resp = engine
            .process_authenticated_frame(&expired_frame, now_secs)
            .await;
        assert!(
            matches!(expired_resp, HyperspaceResponse::Rejected { .. }),
            "frame expirado deve ser rejeitado pelo AfirReplayGuard, obteve {expired_resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 2. Frame com desvio futuro além do permitido deve ser rejeitado.
        let future_peak = arkhe_core::hash_blake3(b"peak-future");
        let future_msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-replay".into(),
                2,
                future_peak,
                5,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let future_frame = sign_frame(
            "client-replay",
            &client_sk,
            serde_json::to_vec(&future_msg).unwrap(),
            now_secs + 11,
        );
        let future_resp = engine
            .process_authenticated_frame(&future_frame, now_secs)
            .await;
        assert!(
            matches!(future_resp, HyperspaceResponse::Rejected { .. }),
            "frame com timestamp futuro deve ser rejeitado, obteve {future_resp:?}"
        );
        assert!(engine.dag.lock().unwrap().blocks.is_empty());

        // 3. Adulteração de timestamp_secs após assinatura invalida verify_frame.
        let mut tampered_ts_frame = expired_frame.clone();
        tampered_ts_frame.timestamp_secs = now_secs;
        assert!(matches!(
            verify_frame(&tampered_ts_frame),
            Err(P2pError::InvalidSignature)
        ));

        // 4. Frame com timestamp dentro da janela válida é aceito e ancorado.
        let valid_peak = arkhe_core::hash_blake3(b"peak-valid-window");
        let valid_msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-replay".into(),
                3,
                valid_peak,
                6,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let valid_frame = sign_frame(
            "client-replay",
            &client_sk,
            serde_json::to_vec(&valid_msg).unwrap(),
            now_secs - 5,
        );
        let valid_resp = engine
            .process_authenticated_frame(&valid_frame, now_secs)
            .await;
        assert!(
            matches!(valid_resp, HyperspaceResponse::Anchored { .. }),
            "frame dentro da janela válida deve ser ancorado, obteve {valid_resp:?}"
        );
    }

    #[tokio::test]
    async fn test_anchor_and_broadcast_enforces_quorum_after_legacy_removal() {
        let node1_pqc = MlDsa65KeyPair::generate();
        let peer2_pqc = MlDsa65KeyPair::generate();
        let peer3_pqc = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("quorum-node-1".to_string(), node1_pqc.public.clone());
        validators.insert("quorum-peer-2".to_string(), peer2_pqc.public.clone());
        validators.insert("quorum-peer-3".to_string(), peer3_pqc.public.clone());

        let timeouts = P2pTimeouts {
            connect: Duration::from_millis(200),
            handshake: Duration::from_millis(200),
            write: Duration::from_millis(200),
            read: Duration::from_millis(200),
            idle: Duration::from_secs(5),
        };
        let engine = MysticetiConsensusEngine::with_validators(
            "quorum-node-1".into(),
            node1_pqc,
            validators,
        )
        .expect("comitê válido")
        .with_p2p_timeouts(timeouts);

        // Registra 2 peers inacessíveis (portas fechadas) para simular ausência de quórum.
        let closed_listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr_a = closed_listener_a.local_addr().unwrap();
        drop(closed_listener_a);
        let closed_listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr_b = closed_listener_b.local_addr().unwrap();
        drop(closed_listener_b);

        let peer2_sk = SigningKey::generate(&mut OsRng);
        let peer3_sk = SigningKey::generate(&mut OsRng);
        engine
            .add_peer(PeerEndpoint {
                node_id: "quorum-peer-2".into(),
                addr: closed_addr_a,
                pubkey: peer2_sk.verifying_key().to_bytes(),
            })
            .unwrap();
        engine
            .add_peer(PeerEndpoint {
                node_id: "quorum-peer-3".into(),
                addr: closed_addr_b,
                pubkey: peer3_sk.verifying_key().to_bytes(),
            })
            .unwrap();

        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());

        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();
        let now = MysticetiConsensusEngine::now_unix_secs();
        let receipt = make_afir_receipt(afir_kp, "sess-quorum-fail", 1, 0x77, b"quorum-fail-root");
        let root = receipt.inference_root;
        let msg = HyperspaceMessage::SubmitAfirAnchor {
            receipt: Box::new(receipt),
        };
        let frame = sign_frame(
            "client-quorum",
            &client_sk,
            serde_json::to_vec(&msg).unwrap(),
            now,
        );

        let resp = engine.process_authenticated_frame(&frame, now).await;
        match resp {
            HyperspaceResponse::Rejected { reason } => {
                assert!(
                    reason.contains("Quórum"),
                    "esperava motivo de falha de quórum, obteve: {reason}"
                );
            }
            other => panic!(
                "SubmitAfirAnchor sem quórum disponível deve retornar Rejected (fail-closed), obteve: {other:?}"
            ),
        }

        // Rejeição por ausência de quórum BFT não pode mutar self.dag, raízes em memória nem SQLite.
        assert!(
            !engine.is_afir_root_anchored(&root).unwrap(),
            "raiz AFiR não pode constar como ancorada após falha de quórum BFT"
        );
        assert_eq!(
            engine.current_round().unwrap(),
            0,
            "current_round não pode avançar após rejeição por ausência de quórum BFT"
        );
        assert!(
            engine.dag.lock().unwrap().blocks.is_empty(),
            "self.dag deve permanecer vazio após rejeição por ausência de quórum BFT"
        );

        let status_frame = sign_frame(
            "client-quorum",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now,
        );
        match engine.process_authenticated_frame(&status_frame, now).await {
            HyperspaceResponse::Status {
                current_round,
                finalized_blocks,
                anchored_afir_roots,
                anchored_mmr_roots,
                ..
            } => {
                assert_eq!(current_round, 0);
                assert_eq!(finalized_blocks, 0);
                assert_eq!(anchored_afir_roots, 0);
                assert_eq!(anchored_mmr_roots, 0);
            }
            other => panic!("esperava HyperspaceResponse::Status limpo, obteve: {other:?}"),
        }

        let snapshot = engine.state_store.load_snapshot().unwrap();
        assert!(
            snapshot.dag_blocks.is_empty(),
            "SQLite não pode persistir dag_blocks sem quórum BFT"
        );
        assert!(
            snapshot.anchored_afir_roots.is_empty(),
            "SQLite não pode persistir anchored_afir_roots sem quórum BFT"
        );
        assert!(
            snapshot.anchored_mmr_roots.is_empty(),
            "SQLite não pode persistir anchored_mmr_roots sem quórum BFT"
        );
    }

    #[tokio::test]
    async fn test_v2_handshake_rejects_oversized_unauthenticated_frame_before_alloc() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let engine = MysticetiConsensusEngine::new("node-v2-edge".into())
            .with_max_connections_per_ip(4)
            .with_p2p_timeouts(P2pTimeouts {
                connect: Duration::from_secs(2),
                handshake: Duration::from_millis(300),
                write: Duration::from_secs(2),
                read: Duration::from_secs(2),
                idle: Duration::from_secs(5),
            });
        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let initial_permits = engine.worker_pool_available_permits();

        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");

        // 1. Envia cabeçalho de frame legado anunciando 4 MiB (> 256 bytes) sem handshake v2.
        // O servidor deve rejeitar imediatamente nos primeiros 4 bytes e fechar o socket sem
        // responder JSON nem consumir worker_pool.
        let mut attacker = TcpStream::connect(addr).await.unwrap();
        let legacy_4mib_prefix = (4u32 * 1024 * 1024).to_be_bytes();
        let mut oversized_probe = Vec::with_capacity(512);
        oversized_probe.extend_from_slice(&legacy_4mib_prefix);
        oversized_probe.extend_from_slice(&[b'A'; 508]);
        let _ = attacker.write_all(&oversized_probe).await;
        let _ = attacker.flush().await;

        let mut resp_buf = [0u8; 64];
        let read_res =
            tokio::time::timeout(Duration::from_millis(500), attacker.read(&mut resp_buf))
                .await
                .expect("servidor deve encerrar conexão inválida imediatamente");
        match read_res {
            Ok(0) => {} // EOF imediato (socket fechado sem resposta JSON)
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => {
                panic!("esperava encerramento imediato do socket sem payload, obteve {other:?}")
            }
        }
        assert_eq!(
            engine.worker_pool_available_permits(),
            initial_permits,
            "conexão não autenticada não pode reter slot de worker_pool"
        );

        // 2. Abre 4 conexões ociosas simultâneas do mesmo IP (atingindo o teto por IP = 4).
        // A 5ª conexão do mesmo IP deve ser descartada imediatamente pelo IpConnectionLimiter,
        // enquanto worker_pool permanece 100% livre (desacoplado de conexões ociosas).
        let mut idle_conns = Vec::new();
        for _ in 0..4 {
            let s = TcpStream::connect(addr).await.unwrap();
            idle_conns.push(s);
        }
        assert!(
            wait_until(Duration::from_millis(300), || {
                engine
                    .ip_limiter
                    .active_for_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                    == 4
            })
            .await,
            "deveria registrar 4 conexões ativas para 127.0.0.1"
        );
        assert_eq!(
            engine.worker_pool_available_permits(),
            initial_permits,
            "conexões ociosas não devem ocupar slots de worker_pool"
        );

        let mut blocked = TcpStream::connect(addr).await.unwrap();
        let mut probe = [0u8; 16];
        let blocked_read =
            tokio::time::timeout(Duration::from_millis(300), blocked.read(&mut probe))
                .await
                .expect("5ª conexão do mesmo IP deve ser fechada imediatamente");
        assert!(
            matches!(blocked_read, Ok(0)) || blocked_read.is_err(),
            "conexão excedente por IP deve ser rejeitada imediatamente: {blocked_read:?}"
        );

        // 3. Libera conexões ociosas e confirma que peer legítimo completa handshake v2 e recebe Status.
        drop(idle_conns);
        assert!(
            wait_until(Duration::from_millis(500), || {
                engine
                    .ip_limiter
                    .active_for_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                    == 0
            })
            .await,
            "slots por IP devem ser liberados após encerramento das conexões"
        );

        let status_resp: HyperspaceResponse = send_authenticated_request(
            addr,
            Some(engine.public_key_bytes()),
            "legit-client",
            &client_sk,
            &HyperspaceMessage::QueryStatus,
        )
        .await
        .expect("cliente legítimo com handshake v2 deve ter sucesso");
        assert!(matches!(
            status_resp,
            HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-v2-edge"
        ));
        assert_eq!(engine.worker_pool_available_permits(), initial_permits);

        handle.abort();
    }

    #[tokio::test]
    async fn test_validator_key_provider_reloads_identity_and_prunes_replay_ttl() {
        use crate::keystore::{FileValidatorKeyProvider, StaticValidatorKeyProvider};

        let dir = std::env::temp_dir().join(format!(
            "arkhe-hyperspace-keystore-ttl-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("consensus.db");
        let key_path = dir.join("validator_external.key");

        let client_sk = SigningKey::generate(&mut OsRng);
        let client_pk = client_sk.verifying_key().to_bytes();
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let now = MysticetiConsensusEngine::now_unix_secs();
        let policy = AfirReplayPolicy {
            max_entries: 64,
            max_age_secs: 60,
            max_future_skew_secs: 30,
        };

        // 1. Boot #1: cria chave externa 0600 fora do SQLite, ancora bloco #1 e registra
        // uma entrada de replay expirada e uma entrada fresca no SQLite.
        let original_pubkey = {
            let store = Arc::new(SqliteConsensusStateStore::open(&state_path).unwrap());
            let provider: Arc<dyn ValidatorKeyProvider> =
                Arc::new(FileValidatorKeyProvider::new(&key_path));
            let engine = MysticetiConsensusEngine::with_state_store_and_key_provider(
                "val-restart-1".into(),
                SigningKey::generate(&mut OsRng),
                policy.clone(),
                None,
                Arc::clone(&store) as Arc<dyn ConsensusStateStore>,
                provider,
            )
            .expect("boot #1 com FileValidatorKeyProvider");

            engine.allow_client(client_pk);
            engine.add_trusted_afir_key(afir_pk.clone()).unwrap();

            let r1 = afir_signer
                .issue_receipt(
                    "sess-ks",
                    1,
                    now,
                    [0x11; 16],
                    "bafk2-weights-ks",
                    arkhe_core::hash_blake3(b"in-1"),
                    arkhe_core::hash_blake3(b"out-1"),
                    arkhe_core::hash_blake3(b"root-ks-1"),
                )
                .unwrap();
            let f1 = sign_frame(
                "client-ks",
                &client_sk,
                serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                    receipt: Box::new(r1),
                })
                .unwrap(),
                now,
            );
            let resp1 = engine.process_authenticated_frame(&f1, now).await;
            assert!(
                matches!(resp1, HyperspaceResponse::Anchored { round: 1, .. }),
                "boot #1 deve ancorar bloco 1, obteve {resp1:?}"
            );

            // Insere entrada expirada (timestamp muito antigo) diretamente no SQLite.
            store
                .record_replay_entry([0xAA; 32], [0xBB; 32], now.saturating_sub(600))
                .unwrap();

            engine.block_public_key().clone()
        };

        // Verifica isolamento: arquivo externo existe com 0600 e SQLite não armazena chave privada.
        assert!(key_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let secret_bytes = fs::read(&key_path).unwrap();
        let db_bytes = fs::read(&state_path).unwrap();
        assert!(
            !db_bytes.windows(32).any(|w| w == &secret_bytes[0..32]),
            "bytes secretos da chave ML-DSA-65 não podem existir no arquivo SQLite"
        );

        // 2. Reabertura com chave divergente deve falhar fechado contra dag_committee.
        let wrong_provider: Arc<dyn ValidatorKeyProvider> = Arc::new(
            StaticValidatorKeyProvider::from_keypair(&MlDsa65KeyPair::generate()),
        );
        let wrong_boot = MysticetiConsensusEngine::open_with_key_provider(
            "val-restart-1".into(),
            &state_path,
            wrong_provider,
        );
        assert!(
            wrong_boot.is_err(),
            "reinício com chave divergente de dag_committee deve falhar fechado"
        );

        // 3. Boot #2: reinicia com FileValidatorKeyProvider apontando para a chave externa.
        // Deve podar a entrada expirada, preservar a fresca e assinar bloco #2 sem UntrustedValidator.
        let store2 = Arc::new(SqliteConsensusStateStore::open(&state_path).unwrap());
        let provider2: Arc<dyn ValidatorKeyProvider> =
            Arc::new(FileValidatorKeyProvider::new(&key_path));
        let engine2 = MysticetiConsensusEngine::with_state_store_and_key_provider(
            "val-restart-1".into(),
            SigningKey::generate(&mut OsRng),
            policy,
            None,
            Arc::clone(&store2) as Arc<dyn ConsensusStateStore>,
            provider2,
        )
        .expect("boot #2 com FileValidatorKeyProvider")
        .with_replay_prune_interval(Duration::from_millis(25));

        assert_eq!(engine2.block_public_key(), &original_pubkey);
        let snap_after_boot = store2.load_snapshot().unwrap();
        assert!(
            snap_after_boot
                .replay_entries
                .iter()
                .all(|(s, m, _)| !(*s == [0xAA; 32] && *m == [0xBB; 32])),
            "entrada de replay expirada deve ter sido podada no boot"
        );
        assert_eq!(
            snap_after_boot.replay_entries.len(),
            1,
            "apenas a entrada fresca do boot #1 deve permanecer"
        );

        engine2.allow_client(client_pk);
        engine2.add_trusted_afir_key(afir_pk).unwrap();

        let r2 = afir_signer
            .issue_receipt(
                "sess-ks",
                2,
                now + 1,
                [0x22; 16],
                "bafk2-weights-ks",
                arkhe_core::hash_blake3(b"in-2"),
                arkhe_core::hash_blake3(b"out-2"),
                arkhe_core::hash_blake3(b"root-ks-2"),
            )
            .unwrap();
        let f2 = sign_frame(
            "client-ks",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r2),
            })
            .unwrap(),
            now + 1,
        );
        let resp2 = engine2.process_authenticated_frame(&f2, now + 1).await;
        assert!(
            matches!(resp2, HyperspaceResponse::Anchored { round: 2, .. }),
            "boot #2 deve assinar e inserir novo bloco DAG sem UntrustedValidator, obteve {resp2:?}"
        );

        // 4. Verifica poda periódica em execução durante o ciclo de vida do listener.
        let (_addr, listener_handle) = engine2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");
        store2
            .record_replay_entry([0xCC; 32], [0xDD; 32], now.saturating_sub(900))
            .unwrap();
        assert!(
            wait_until(Duration::from_millis(400), || {
                store2
                    .load_snapshot()
                    .unwrap()
                    .replay_entries
                    .iter()
                    .all(|(s, m, _)| !(*s == [0xCC; 32] && *m == [0xDD; 32]))
            })
            .await,
            "rotina periódica do listener deve podar replay_entries expiradas"
        );

        listener_handle.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_persist_frame_atomic_consolidates_into_single_tx_outside_consensus_locks() {
        use std::sync::atomic::AtomicUsize;

        struct RecordingStateStore {
            inner: SqliteConsensusStateStore,
            atomic_calls: AtomicUsize,
            legacy_replay_calls: AtomicUsize,
            legacy_dag_calls: AtomicUsize,
            legacy_afir_calls: AtomicUsize,
            legacy_mmr_calls: AtomicUsize,
            dag_ref: Mutex<Option<Arc<Mutex<MysticetiDagState>>>>,
            replay_ref: Mutex<Option<Arc<Mutex<AfirReplayGuard>>>>,
            dag_unlocked_during_persist: AtomicBool,
            replay_unlocked_during_persist: AtomicBool,
        }

        impl ConsensusStateStore for RecordingStateStore {
            fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
                self.inner.load_snapshot()
            }
            fn save_committee(
                &self,
                committee: &BTreeMap<String, MlDsa65PublicKey>,
            ) -> Result<(), ConsensusStateError> {
                self.inner.save_committee(committee)
            }
            fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
                self.legacy_dag_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.append_dag_block(block)
            }
            fn record_replay_entry(
                &self,
                sender: [u8; 32],
                message_id: [u8; 32],
                timestamp_secs: u64,
            ) -> Result<(), ConsensusStateError> {
                self.legacy_replay_calls.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .record_replay_entry(sender, message_id, timestamp_secs)
            }
            fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
                self.inner.prune_replay_entries(cutoff_secs)
            }
            fn put_anchored_afir_root(
                &self,
                inference_root: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.legacy_afir_calls.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .put_anchored_afir_root(inference_root, block_hash)
            }
            fn put_anchored_mmr_root(
                &self,
                bagged_peak_hash: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.legacy_mmr_calls.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .put_anchored_mmr_root(bagged_peak_hash, block_hash)
            }
            fn put_admitted_proposal(
                &self,
                proposal: &SelfImprovementProposal,
            ) -> Result<(), ConsensusStateError> {
                self.inner.put_admitted_proposal(proposal)
            }
            fn persist_frame_atomic(
                &self,
                batch: FramePersistenceBatch,
            ) -> Result<(), ConsensusStateError> {
                self.atomic_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(dag) = self.dag_ref.lock().unwrap().as_ref() {
                    if dag.try_lock().is_err() {
                        self.dag_unlocked_during_persist
                            .store(false, Ordering::SeqCst);
                    }
                }
                if let Some(replay) = self.replay_ref.lock().unwrap().as_ref() {
                    if replay.try_lock().is_err() {
                        self.replay_unlocked_during_persist
                            .store(false, Ordering::SeqCst);
                    }
                }
                self.inner.persist_frame_atomic(batch)
            }
            fn delete_uncommitted_anchor(
                &self,
                block_hash: &Digest32,
                root: &AnchoredRootEntry,
            ) -> Result<(), ConsensusStateError> {
                self.inner.delete_uncommitted_anchor(block_hash, root)
            }
            fn health_check(&self) -> Result<(), ConsensusStateError> {
                self.inner.health_check()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "arkhe-hyperspace-atomic-tx-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("atomic.db");

        let store = Arc::new(RecordingStateStore {
            inner: SqliteConsensusStateStore::open(&state_path).unwrap(),
            atomic_calls: AtomicUsize::new(0),
            legacy_replay_calls: AtomicUsize::new(0),
            legacy_dag_calls: AtomicUsize::new(0),
            legacy_afir_calls: AtomicUsize::new(0),
            legacy_mmr_calls: AtomicUsize::new(0),
            dag_ref: Mutex::new(None),
            replay_ref: Mutex::new(None),
            dag_unlocked_during_persist: AtomicBool::new(true),
            replay_unlocked_during_persist: AtomicBool::new(true),
        });

        let val_kp = MlDsa65KeyPair::generate();
        let peer_val_kp = MlDsa65KeyPair::generate();
        let mut committee = BTreeMap::new();
        committee.insert("val-atomic".to_string(), val_kp.public.clone());
        committee.insert("val-peer".to_string(), peer_val_kp.public.clone());

        let provider: Arc<dyn ValidatorKeyProvider> = Arc::new(
            crate::keystore::StaticValidatorKeyProvider::from_keypair(&val_kp),
        );
        let engine = MysticetiConsensusEngine::with_state_store_and_key_provider(
            "val-atomic".into(),
            SigningKey::generate(&mut OsRng),
            AfirReplayPolicy::default(),
            Some(committee),
            Arc::clone(&store) as Arc<dyn ConsensusStateStore>,
            provider,
        )
        .expect("inicializar engine com RecordingStateStore");

        *store.dag_ref.lock().unwrap() = Some(Arc::clone(&engine.dag));
        *store.replay_ref.lock().unwrap() = Some(Arc::clone(&engine.replay_guard));

        let client_sk = SigningKey::generate(&mut OsRng);
        let peer_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        engine
            .add_peer(PeerEndpoint {
                node_id: "val-peer".into(),
                addr: "127.0.0.1:9998".parse().unwrap(),
                pubkey: peer_sk.verifying_key().to_bytes(),
            })
            .unwrap();

        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);
        engine.add_trusted_afir_key(afir_pk).unwrap();

        let now = MysticetiConsensusEngine::now_unix_secs();

        // 1. SubmitAfirAnchor deve disparar 1 única transação atômica e 0 chamadas legadas.
        let r1 = afir_signer
            .issue_receipt(
                "sess-atomic",
                1,
                now,
                [0x31; 16],
                "bafk2-atomic-1",
                arkhe_core::hash_blake3(b"in-atomic-1"),
                arkhe_core::hash_blake3(b"out-atomic-1"),
                arkhe_core::hash_blake3(b"root-atomic-1"),
            )
            .unwrap();
        let root1 = r1.inference_root;
        let f1 = sign_frame(
            "client-atomic",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r1),
            })
            .unwrap(),
            now,
        );
        // Remove peer temporariamente para ancorar sem precisar de servidor TCP do peer.
        engine.peers.lock().unwrap().clear();
        let resp1 = engine.process_authenticated_frame(&f1, now).await;
        assert!(
            matches!(resp1, HyperspaceResponse::Anchored { round: 1, .. }),
            "SubmitAfirAnchor deveria ancorar, obteve {resp1:?}"
        );
        assert_eq!(store.atomic_calls.load(Ordering::SeqCst), 1);
        assert_eq!(store.legacy_replay_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_dag_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_afir_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_mmr_calls.load(Ordering::SeqCst), 0);

        // 2. DagBlockBroadcast deve disparar 1 única transação atômica e 0 chamadas legadas.
        let r2 = afir_signer
            .issue_receipt(
                "sess-atomic",
                2,
                now + 1,
                [0x32; 16],
                "bafk2-atomic-2",
                arkhe_core::hash_blake3(b"in-atomic-2"),
                arkhe_core::hash_blake3(b"out-atomic-2"),
                arkhe_core::hash_blake3(b"root-atomic-2"),
            )
            .unwrap();
        let root2 = r2.inference_root;
        let anchor2 = AnchorPayload::AfirReceipt(Box::new(r2));
        let anchor2_bytes = serde_json::to_vec(&anchor2).unwrap();
        let peer_block =
            DagBlock::new_signed(1, "val-peer".into(), vec![], &anchor2_bytes, &peer_val_kp);
        let f2 = sign_frame(
            "val-peer",
            &peer_sk,
            serde_json::to_vec(&HyperspaceMessage::DagBlockBroadcast {
                block: peer_block,
                anchor: anchor2,
                replay_snapshot: AfirReplaySnapshot::default(),
            })
            .unwrap(),
            now + 1,
        );
        let resp2 = engine.process_authenticated_frame(&f2, now + 1).await;
        assert!(
            matches!(resp2, HyperspaceResponse::Ack { round: 1, .. }),
            "DagBlockBroadcast deveria retornar Ack, obteve {resp2:?}"
        );

        assert_eq!(store.atomic_calls.load(Ordering::SeqCst), 2);
        assert_eq!(store.legacy_replay_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_dag_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_afir_calls.load(Ordering::SeqCst), 0);
        assert_eq!(store.legacy_mmr_calls.load(Ordering::SeqCst), 0);
        assert!(
            store.dag_unlocked_during_persist.load(Ordering::SeqCst),
            "self.dag não pode permanecer travado durante persist_frame_atomic"
        );
        assert!(
            store.replay_unlocked_during_persist.load(Ordering::SeqCst),
            "self.replay_guard não pode permanecer travado durante persist_frame_atomic"
        );

        // 3. Reabre SQLite e confirma persistência durável dos 2 blocos, 2 replays e 2 raízes.
        let reopened_store = SqliteConsensusStateStore::open(&state_path).unwrap();
        let snap = reopened_store.load_snapshot().unwrap();
        assert_eq!(snap.dag_blocks.len(), 2);
        assert_eq!(snap.replay_entries.len(), 2);
        assert!(snap.anchored_afir_roots.contains_key(&root1));
        assert!(snap.anchored_afir_roots.contains_key(&root2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_persist_frame_atomic_failure_marks_store_unhealthy_and_fails_closed() {
        struct FailingAtomicStore {
            inner: SqliteConsensusStateStore,
        }

        impl ConsensusStateStore for FailingAtomicStore {
            fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
                self.inner.load_snapshot()
            }
            fn save_committee(
                &self,
                committee: &BTreeMap<String, MlDsa65PublicKey>,
            ) -> Result<(), ConsensusStateError> {
                self.inner.save_committee(committee)
            }
            fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
                self.inner.append_dag_block(block)
            }
            fn record_replay_entry(
                &self,
                sender: [u8; 32],
                message_id: [u8; 32],
                timestamp_secs: u64,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .record_replay_entry(sender, message_id, timestamp_secs)
            }
            fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
                self.inner.prune_replay_entries(cutoff_secs)
            }
            fn put_anchored_afir_root(
                &self,
                inference_root: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_afir_root(inference_root, block_hash)
            }
            fn put_anchored_mmr_root(
                &self,
                bagged_peak_hash: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_mmr_root(bagged_peak_hash, block_hash)
            }
            fn put_admitted_proposal(
                &self,
                proposal: &SelfImprovementProposal,
            ) -> Result<(), ConsensusStateError> {
                self.inner.put_admitted_proposal(proposal)
            }
            fn persist_frame_atomic(
                &self,
                _batch: FramePersistenceBatch,
            ) -> Result<(), ConsensusStateError> {
                Err(ConsensusStateError::Persistence(
                    "falha simulada de disco".into(),
                ))
            }
            fn delete_uncommitted_anchor(
                &self,
                block_hash: &Digest32,
                root: &AnchoredRootEntry,
            ) -> Result<(), ConsensusStateError> {
                self.inner.delete_uncommitted_anchor(block_hash, root)
            }
            fn health_check(&self) -> Result<(), ConsensusStateError> {
                self.inner.health_check()
            }
        }

        let store = Arc::new(FailingAtomicStore {
            inner: SqliteConsensusStateStore::in_memory().unwrap(),
        });
        let engine = MysticetiConsensusEngine::with_state_store(
            "val-fail-atomic".into(),
            SigningKey::generate(&mut OsRng),
            AfirReplayPolicy::default(),
            None,
            store,
        )
        .expect("engine com FailingAtomicStore");

        assert!(engine.is_state_store_healthy());

        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);
        engine.add_trusted_afir_key(afir_pk).unwrap();

        let now = MysticetiConsensusEngine::now_unix_secs();
        let root_submit = arkhe_core::hash_blake3(b"root-fail");
        let r = afir_signer
            .issue_receipt(
                "sess-fail",
                1,
                now,
                [0x44; 16],
                "bafk2-fail",
                arkhe_core::hash_blake3(b"in-fail"),
                arkhe_core::hash_blake3(b"out-fail"),
                root_submit,
            )
            .unwrap();
        let frame = sign_frame(
            "client-fail",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r),
            })
            .unwrap(),
            now,
        );
        let resp = engine.process_authenticated_frame(&frame, now).await;
        assert!(
            matches!(resp, HyperspaceResponse::Rejected { .. }),
            "falha em persist_frame_atomic deve rejeitar fail-closed, obteve {resp:?}"
        );
        assert!(
            !engine.is_state_store_healthy(),
            "falha em persist_frame_atomic deve marcar state_store como indisponível"
        );
        assert_eq!(
            engine.current_round().unwrap(),
            0,
            "SubmitAfirAnchor com falha de persistência não pode avançar current_round"
        );
        assert!(
            !engine.is_afir_root_anchored(&root_submit).unwrap(),
            "SubmitAfirAnchor com falha de persistência não pode ancorar raiz em memória"
        );
        assert!(
            engine.dag.lock().unwrap().blocks.is_empty(),
            "SubmitAfirAnchor com falha de persistência não pode inserir bloco em self.dag"
        );

        let status_frame = sign_frame(
            "client-fail",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now,
        );
        match engine.process_authenticated_frame(&status_frame, now).await {
            HyperspaceResponse::Status {
                current_round,
                finalized_blocks,
                anchored_afir_roots,
                anchored_mmr_roots,
                ..
            } => {
                assert_eq!(current_round, 0);
                assert_eq!(finalized_blocks, 0);
                assert_eq!(anchored_afir_roots, 0);
                assert_eq!(anchored_mmr_roots, 0);
            }
            other => panic!("esperava HyperspaceResponse::Status limpo, obteve: {other:?}"),
        }

        let snapshot = engine.state_store.load_snapshot().unwrap();
        assert!(
            snapshot.dag_blocks.is_empty(),
            "snapshot SQLite deve permanecer vazio após falha em persist_frame_atomic"
        );
        assert!(
            snapshot.anchored_afir_roots.is_empty(),
            "snapshot SQLite não deve conter raízes AFiR após falha em persist_frame_atomic"
        );

        // Também valida o fluxo DagBlockBroadcast sob falha de persist_frame_atomic.
        let peer_sk = SigningKey::generate(&mut OsRng);
        engine
            .add_peer(PeerEndpoint {
                node_id: "peer-fail-atomic".into(),
                addr: "127.0.0.1:1".parse().unwrap(),
                pubkey: peer_sk.verifying_key().to_bytes(),
            })
            .unwrap();

        let root_broadcast = arkhe_core::hash_blake3(b"root-fail-broadcast");
        let r_broadcast = afir_signer
            .issue_receipt(
                "sess-fail-broadcast",
                2,
                now,
                [0x55; 16],
                "bafk2-fail-broadcast",
                arkhe_core::hash_blake3(b"in-fail-broadcast"),
                arkhe_core::hash_blake3(b"out-fail-broadcast"),
                root_broadcast,
            )
            .unwrap();
        let anchor_broadcast = AnchorPayload::AfirReceipt(Box::new(r_broadcast));
        let anchor_broadcast_bytes = serde_json::to_vec(&anchor_broadcast).unwrap();
        let remote_block = DagBlock::new_signed(
            1,
            "val-fail-atomic".into(),
            vec![],
            &anchor_broadcast_bytes,
            &engine.block_keypair,
        );
        let remote_block_hash = remote_block.block_hash;
        let broadcast_frame = sign_frame(
            "peer-fail-atomic",
            &peer_sk,
            serde_json::to_vec(&HyperspaceMessage::DagBlockBroadcast {
                block: remote_block,
                anchor: anchor_broadcast,
                replay_snapshot: AfirReplaySnapshot::default(),
            })
            .unwrap(),
            now,
        );
        let broadcast_resp = engine
            .process_authenticated_frame(&broadcast_frame, now)
            .await;
        assert!(
            matches!(broadcast_resp, HyperspaceResponse::Rejected { .. }),
            "DagBlockBroadcast com falha em persist_frame_atomic deve rejeitar fail-closed, obteve {broadcast_resp:?}"
        );
        assert!(
            !engine.is_state_store_healthy(),
            "DagBlockBroadcast com falha em persist_frame_atomic deve manter state_store indisponível"
        );
        assert_eq!(
            engine.current_round().unwrap(),
            0,
            "DagBlockBroadcast com falha de persistência não pode avançar current_round"
        );
        assert!(
            !engine.is_afir_root_anchored(&root_broadcast).unwrap(),
            "DagBlockBroadcast com falha de persistência não pode ancorar raiz em memória"
        );
        assert!(
            !engine
                .dag
                .lock()
                .unwrap()
                .blocks
                .contains_key(&remote_block_hash),
            "DagBlockBroadcast com falha de persistência não pode inserir bloco em self.dag"
        );
    }

    #[tokio::test]
    async fn test_dag_block_broadcast_persist_failure_rolls_back_dag_state() {
        struct FailingBroadcastStore {
            inner: SqliteConsensusStateStore,
        }

        impl ConsensusStateStore for FailingBroadcastStore {
            fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
                self.inner.load_snapshot()
            }
            fn save_committee(
                &self,
                committee: &BTreeMap<String, MlDsa65PublicKey>,
            ) -> Result<(), ConsensusStateError> {
                self.inner.save_committee(committee)
            }
            fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
                self.inner.append_dag_block(block)
            }
            fn record_replay_entry(
                &self,
                sender: [u8; 32],
                message_id: [u8; 32],
                timestamp_secs: u64,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .record_replay_entry(sender, message_id, timestamp_secs)
            }
            fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
                self.inner.prune_replay_entries(cutoff_secs)
            }
            fn put_anchored_afir_root(
                &self,
                inference_root: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_afir_root(inference_root, block_hash)
            }
            fn put_anchored_mmr_root(
                &self,
                bagged_peak_hash: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_mmr_root(bagged_peak_hash, block_hash)
            }
            fn put_admitted_proposal(
                &self,
                proposal: &SelfImprovementProposal,
            ) -> Result<(), ConsensusStateError> {
                self.inner.put_admitted_proposal(proposal)
            }
            fn persist_frame_atomic(
                &self,
                _batch: FramePersistenceBatch,
            ) -> Result<(), ConsensusStateError> {
                Err(ConsensusStateError::Persistence(
                    "falha simulada de disco em DagBlockBroadcast".into(),
                ))
            }
            fn delete_uncommitted_anchor(
                &self,
                block_hash: &Digest32,
                root: &AnchoredRootEntry,
            ) -> Result<(), ConsensusStateError> {
                self.inner.delete_uncommitted_anchor(block_hash, root)
            }
            fn health_check(&self) -> Result<(), ConsensusStateError> {
                self.inner.health_check()
            }
        }

        let local_pqc = MlDsa65KeyPair::generate();
        let peer_pqc = MlDsa65KeyPair::generate();
        let mut committee = BTreeMap::new();
        committee.insert("val-bcast-local".to_string(), local_pqc.public.clone());
        committee.insert("val-bcast-peer".to_string(), peer_pqc.public.clone());

        let inner = SqliteConsensusStateStore::in_memory().unwrap();
        inner.save_committee(&committee).unwrap();
        let store = Arc::new(FailingBroadcastStore { inner });

        let engine = MysticetiConsensusEngine::with_state_store_and_key_provider(
            "val-bcast-local".into(),
            SigningKey::generate(&mut OsRng),
            AfirReplayPolicy::default(),
            None,
            store,
            Arc::new(crate::keystore::StaticValidatorKeyProvider::from_keypair(
                &local_pqc,
            )),
        )
        .expect("engine com FailingBroadcastStore");

        let peer_sk = SigningKey::generate(&mut OsRng);
        engine
            .add_peer(PeerEndpoint {
                node_id: "val-bcast-peer".into(),
                addr: "127.0.0.1:1".parse().unwrap(),
                pubkey: peer_sk.verifying_key().to_bytes(),
            })
            .unwrap();
        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();

        let now = MysticetiConsensusEngine::now_unix_secs();
        let receipt = make_afir_receipt(afir_kp, "sess-bcast-fail", 1, 0x55, b"bcast-fail-root");
        let inference_root = receipt.inference_root;
        let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
        let payload_bytes = serde_json::to_vec(&anchor).unwrap();
        let block = DagBlock::new_signed(
            1,
            "val-bcast-peer".into(),
            vec![],
            &payload_bytes,
            &peer_pqc,
        );
        let block_hash = block.block_hash;

        let msg = HyperspaceMessage::DagBlockBroadcast {
            block,
            anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let frame = sign_frame(
            "val-bcast-peer",
            &peer_sk,
            serde_json::to_vec(&msg).unwrap(),
            now,
        );

        let resp = engine.process_authenticated_frame(&frame, now).await;
        match resp {
            HyperspaceResponse::Rejected { reason } => {
                assert!(
                    reason.contains("falha simulada de disco em DagBlockBroadcast"),
                    "esperava erro de persistência simulado, obteve: {reason}"
                );
            }
            other => panic!(
                "falha de persistência em DagBlockBroadcast deve retornar Rejected, obteve {other:?}"
            ),
        }
        assert!(!engine.is_state_store_healthy());
        assert!(!engine.is_afir_root_anchored(&inference_root).unwrap());
        assert_eq!(engine.current_round().unwrap(), 0);
        assert!(
            !engine.dag.lock().unwrap().blocks.contains_key(&block_hash),
            "bloco DAG não persistido em DagBlockBroadcast deve sofrer rollback em memória"
        );
        let snapshot = engine.state_store.load_snapshot().unwrap();
        assert!(snapshot.dag_blocks.is_empty());
        assert!(snapshot.anchored_afir_roots.is_empty());
    }

    #[test]
    fn test_sqlite_delete_uncommitted_anchor_removes_block_and_matching_root() {
        let store = SqliteConsensusStateStore::in_memory().unwrap();
        let kp = MlDsa65KeyPair::generate();
        let block = DagBlock::new_signed(1, "val-del".into(), vec![], b"payload-del", &kp);
        let block_hash = block.block_hash;
        let inference_root = arkhe_core::hash_blake3(b"afir-del");
        let root = AnchoredRootEntry::Afir {
            inference_root,
            block_hash,
        };

        store
            .persist_frame_atomic(FramePersistenceBatch {
                replay_entry: None,
                dag_block: Some(block),
                anchored_root: Some(root.clone()),
            })
            .unwrap();

        let before = store.load_snapshot().unwrap();
        assert_eq!(before.dag_blocks.len(), 1);
        assert_eq!(
            before.anchored_afir_roots.get(&inference_root),
            Some(&block_hash)
        );

        store.delete_uncommitted_anchor(&block_hash, &root).unwrap();

        let after = store.load_snapshot().unwrap();
        assert!(after.dag_blocks.is_empty());
        assert!(after.anchored_afir_roots.is_empty());
    }

    #[test]
    fn test_sqlite_durability_mode_configures_synchronous_pragma() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-hyperspace-durability-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let full_path = dir.join("full.db");
        let full_store = SqliteConsensusStateStore::open(&full_path).unwrap();
        assert_eq!(full_store.durability_mode(), SqliteDurabilityMode::Full);
        let full_sync: i64 = full_store
            .conn
            .lock()
            .unwrap()
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            full_sync, 2,
            "modo Full deve configurar synchronous = FULL (2)"
        );

        let normal_path = dir.join("wal_normal.db");
        let normal_store = SqliteConsensusStateStore::open_with_durability(
            &normal_path,
            SqliteDurabilityMode::WalNormal,
        )
        .unwrap();
        assert_eq!(
            normal_store.durability_mode(),
            SqliteDurabilityMode::WalNormal
        );
        let normal_sync: i64 = normal_store
            .conn
            .lock()
            .unwrap()
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            normal_sync, 1,
            "modo WalNormal deve configurar synchronous = NORMAL (1)"
        );

        let mem_normal =
            SqliteConsensusStateStore::in_memory_with_durability(SqliteDurabilityMode::WalNormal)
                .unwrap();
        assert_eq!(
            mem_normal.durability_mode(),
            SqliteDurabilityMode::WalNormal
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_async_state_store_writes_release_locks_and_use_spawn_blocking() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread::ThreadId;

        struct SpyStateStore {
            inner: SqliteConsensusStateStore,
            worker_thread: ThreadId,
            dag_lock: Mutex<Option<Arc<Mutex<MysticetiDagState>>>>,
            replay_lock: Mutex<Option<Arc<Mutex<AfirReplayGuard>>>>,
            blocking_calls: AtomicUsize,
        }

        impl SpyStateStore {
            fn assert_offloaded_and_locks_released(&self, op: &str) {
                assert_ne!(
                    std::thread::current().id(),
                    self.worker_thread,
                    "{op} deve executar em pool spawn_blocking fora da thread worker Tokio"
                );
                if let Some(dag) = self.dag_lock.lock().unwrap().as_ref() {
                    assert!(
                        dag.try_lock().is_ok(),
                        "self.dag não pode permanecer bloqueado durante {op}"
                    );
                }
                if let Some(replay) = self.replay_lock.lock().unwrap().as_ref() {
                    assert!(
                        replay.try_lock().is_ok(),
                        "self.replay_guard não pode permanecer bloqueado durante {op}"
                    );
                }
                self.blocking_calls.fetch_add(1, Ordering::SeqCst);
            }
        }

        impl ConsensusStateStore for SpyStateStore {
            fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
                self.inner.load_snapshot()
            }

            fn save_committee(
                &self,
                committee: &BTreeMap<String, MlDsa65PublicKey>,
            ) -> Result<(), ConsensusStateError> {
                self.inner.save_committee(committee)
            }

            fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
                self.assert_offloaded_and_locks_released("append_dag_block");
                self.inner.append_dag_block(block)
            }

            fn record_replay_entry(
                &self,
                sender: [u8; 32],
                message_id: [u8; 32],
                timestamp_secs: u64,
            ) -> Result<(), ConsensusStateError> {
                self.assert_offloaded_and_locks_released("record_replay_entry");
                self.inner
                    .record_replay_entry(sender, message_id, timestamp_secs)
            }

            fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
                self.inner.prune_replay_entries(cutoff_secs)
            }

            fn put_anchored_afir_root(
                &self,
                inference_root: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.assert_offloaded_and_locks_released("put_anchored_afir_root");
                self.inner
                    .put_anchored_afir_root(inference_root, block_hash)
            }

            fn put_anchored_mmr_root(
                &self,
                bagged_peak_hash: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.assert_offloaded_and_locks_released("put_anchored_mmr_root");
                self.inner
                    .put_anchored_mmr_root(bagged_peak_hash, block_hash)
            }

            fn put_admitted_proposal(
                &self,
                proposal: &SelfImprovementProposal,
            ) -> Result<(), ConsensusStateError> {
                self.inner.put_admitted_proposal(proposal)
            }

            fn delete_uncommitted_anchor(
                &self,
                block_hash: &Digest32,
                root: &AnchoredRootEntry,
            ) -> Result<(), ConsensusStateError> {
                self.assert_offloaded_and_locks_released("delete_uncommitted_anchor");
                self.inner.delete_uncommitted_anchor(block_hash, root)
            }

            fn health_check(&self) -> Result<(), ConsensusStateError> {
                self.inner.health_check()
            }
        }

        let spy = Arc::new(SpyStateStore {
            inner: SqliteConsensusStateStore::in_memory_with_durability(
                SqliteDurabilityMode::WalNormal,
            )
            .unwrap(),
            worker_thread: std::thread::current().id(),
            dag_lock: Mutex::new(None),
            replay_lock: Mutex::new(None),
            blocking_calls: AtomicUsize::new(0),
        });

        let engine = MysticetiConsensusEngine::with_state_store(
            "node-blocking-check".into(),
            SigningKey::generate(&mut OsRng),
            AfirReplayPolicy::default(),
            None,
            Arc::clone(&spy) as Arc<dyn ConsensusStateStore>,
        )
        .unwrap();
        *spy.dag_lock.lock().unwrap() = Some(Arc::clone(&engine.dag));
        *spy.replay_lock.lock().unwrap() = Some(Arc::clone(&engine.replay_guard));

        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);
        engine
            .add_trusted_mmr_keys(mmr_pqc.public.clone(), mmr_ed.verifying_key().to_bytes())
            .unwrap();

        let now = MysticetiConsensusEngine::now_unix_secs();
        let peak = arkhe_core::hash_blake3(b"peak-spawn-blocking");
        let msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-blocking".into(),
                1,
                peak,
                8,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let frame = sign_frame(
            "client-blocking",
            &client_sk,
            serde_json::to_vec(&msg).unwrap(),
            now,
        );

        let resp = engine.process_authenticated_frame(&frame, now).await;
        assert!(
            matches!(resp, HyperspaceResponse::Anchored { round: 1, .. }),
            "SubmitMmrAnchor deve ancorar via spawn_blocking sem segurar locks, obteve {resp:?}"
        );
        assert_eq!(
            spy.blocking_calls.load(Ordering::SeqCst),
            3,
            "esperadas 3 escritas SQLite em spawn_blocking (record_replay_entry, append_dag_block, put_anchored_mmr_root)"
        );
    }

    #[test]
    fn spoofed_handshake_flood_throttles_source_ip_without_blocking_validator_pubkey() {
        use std::net::Ipv4Addr;

        let mut engine = MysticetiConsensusEngine::new("node-spoof-guard".into())
            .with_handshake_rate_limit(3, 0.0);
        // Balde autenticado de frames de consenso com apenas 2 tokens e sem recarga:
        // qualquer débito indevido antes de verify_signature() bloquearia o validador legítimo.
        engine.rate_limiter = TokenBucketRateLimiter::new(2, 0.0);

        let validator_sk = SigningKey::generate(&mut OsRng);
        let validator_pubkey = validator_sk.verifying_key().to_bytes();
        engine.allow_client(validator_pubkey);

        let now = MysticetiConsensusEngine::now_unix_secs();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let validator_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));

        // 1. Flood de handshakes forjados reivindicando a pubkey do validador autorizado.
        let mut spoofed = P2pHandshakeV2::new_signed(&validator_sk, now, [0xAA; 16]);
        spoofed.signature[0] ^= 0xFF;

        for attempt in 1..=3 {
            let err = engine
                .validate_handshake_from_ip(&spoofed, attacker_ip, now)
                .expect_err("handshake forjado deve ser rejeitado");
            assert!(
                matches!(err, HandshakeError::InvalidSignature),
                "tentativa {attempt} deveria falhar com InvalidSignature, obteve {err:?}"
            );
        }
        assert_eq!(
            engine.ip_limiter.signature_failures_for_ip(attacker_ip),
            3,
            "falhas de assinatura devem ser contabilizadas para o IP atacante"
        );

        // A partir da 4ª tentativa do mesmo IP atacante, o balde pré-autenticação por IP limita a taxa.
        for attempt in 4..=5 {
            let err = engine
                .validate_handshake_from_ip(&spoofed, attacker_ip, now)
                .expect_err("IP atacante deve ser limitado por taxa");
            assert!(
                matches!(err, HandshakeError::RateLimited),
                "tentativa {attempt} do IP atacante deveria retornar RateLimited, obteve {err:?}"
            );
        }

        // Chamada direta a validate_handshake também não deve debitar o balde por pubkey antes de verify_signature().
        let direct_err = engine
            .validate_handshake(&spoofed, now)
            .expect_err("assinatura forjada deve falhar em validate_handshake");
        assert!(matches!(direct_err, HandshakeError::InvalidSignature));

        // 2. O validador legítimo vindo de seu IP próprio continua sendo admitido normalmente
        // tanto no handshake quanto no balde autenticado de frames de consenso.
        let valid_hs = P2pHandshakeV2::new_signed(&validator_sk, now, [0xBB; 16]);
        let authed = engine
            .validate_handshake_from_ip(&valid_hs, validator_ip, now)
            .expect("validador legítimo não pode ser bloqueado por flood forjado de outro IP");
        assert_eq!(authed, validator_pubkey);
        assert_eq!(engine.ip_limiter.signature_failures_for_ip(validator_ip), 0);

        let consensus_frame = sign_frame(
            "validator-legit",
            &validator_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now,
        );
        engine
            .validate_submitter_frame_in_memory(&consensus_frame, now, now)
            .expect("balde autenticado de frames de consenso do validador deve permanecer intacto");
    }

    #[test]
    fn invalid_handshake_signatures_do_not_exhaust_validator_rate_limit_bucket() {
        let mut engine = MysticetiConsensusEngine::new("node-handshake-sig-order".into());
        let burst: u32 = 4;
        engine.rate_limiter = TokenBucketRateLimiter::new(burst, 0.0);

        let validator_sk = SigningKey::generate(&mut OsRng);
        let validator_pubkey = validator_sk.verifying_key().to_bytes();
        engine.submitter_acl.allow_peer(validator_pubkey);

        let now = MysticetiConsensusEngine::now_unix_secs();

        // Envia N > burst handshakes forjados reivindicando a chave pública do validador
        // autorizado com assinatura inválida; nenhum deles deve debitar o balde.
        for i in 1..=(burst + 4) {
            let mut forged = P2pHandshakeV2::new_signed(&validator_sk, now, [i as u8; 16]);
            forged.signature[0] ^= 0xFF;
            let err = engine
                .validate_handshake(&forged, now)
                .expect_err("assinatura forjada deve ser rejeitada");
            assert!(
                matches!(err, HandshakeError::InvalidSignature),
                "handshake forjado #{i} deve falhar por assinatura inválida sem debitar rate_limiter, obteve {err:?}"
            );
        }

        // O handshake legítimo subsequente do validador autorizado deve ser aceito.
        let legit = P2pHandshakeV2::new_signed(&validator_sk, now, [0xAA; 16]);
        let authenticated = engine
            .validate_handshake(&legit, now)
            .expect("handshake legítimo não pode sofrer lockout após pacotes forjados");
        assert_eq!(authenticated, validator_pubkey);

        // Tráfego autenticado continua sujeito ao limite de taxa após esgotar o burst.
        for i in 1..burst {
            let extra = P2pHandshakeV2::new_signed(&validator_sk, now, [(0xB0 + i) as u8; 16]);
            assert_eq!(
                engine
                    .validate_handshake(&extra, now)
                    .expect("handshake autenticado dentro do burst deve ser aceito"),
                validator_pubkey
            );
        }
        let over_burst = P2pHandshakeV2::new_signed(&validator_sk, now, [0xFF; 16]);
        let err = engine
            .validate_handshake(&over_burst, now)
            .expect_err("handshake autenticado acima do burst deve ser limitado");
        assert!(
            matches!(err, HandshakeError::RateLimited),
            "esperado HandshakeError::RateLimited após esgotar burst legítimo, obteve {err:?}"
        );
    }

    #[tokio::test]
    async fn test_replayed_p2p_handshake_v2_is_rejected_without_draining_peer_rate_limit() {
        use std::net::Ipv4Addr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut engine = MysticetiConsensusEngine::new("node-handshake-anti-replay".into());
        // Balde autenticado do validador com exatamente 3 tokens e sem recarga:
        // - token 1: handshake inicial legítimo
        // - token 2: handshake fresco subsequente do validador
        // - token 3: consulta QueryStatus autenticada pós-handshake
        // Qualquer débito por replay esgotaria o balde e bloquearia o validador legítimo.
        engine.rate_limiter = TokenBucketRateLimiter::new(3, 0.0);

        let validator_sk = SigningKey::generate(&mut OsRng);
        let validator_pubkey = validator_sk.verifying_key().to_bytes();
        engine.submitter_acl.allow_peer(validator_pubkey);
        let initial_permits = engine.worker_pool_available_permits();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let now = MysticetiConsensusEngine::now_unix_secs();
        let initial_hs = P2pHandshakeV2::new_signed(&validator_sk, now, [0x7A; 16]);
        let captured_bytes = initial_hs.to_bytes();
        assert_eq!(
            captured_bytes.len(),
            crate::handshake::HANDSHAKE_V2_FRAME_LEN
        );

        // 1. Primeira conexão TCP legítima do validador: handshake aceito (consome token 1).
        let validator_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let server_engine = engine.clone();
        let first_server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let res = server_engine.handle_connection(stream, validator_ip).await;
            (listener, res)
        });

        let mut client1 = TcpStream::connect(addr).await.unwrap();
        client1.write_all(&captured_bytes).await.unwrap();
        client1.flush().await.unwrap();
        drop(client1);

        let (listener, first_res) = first_server.await.unwrap();
        first_res.expect("handshake inicial legítimo deve ser aceito");

        // 2. Atacantes de IPs distintos reenviam exatamente os 128 bytes capturados dentro de
        // max_age_secs em novas conexões TCP. Cada replay deve falhar com ReplayedNonce,
        // penalizar o IP atacante e preservar integralmente o rate_limiter do validador.
        let mut listener = listener;
        for idx in 0..4u8 {
            let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20 + idx));
            let replay_engine = engine.clone();
            let replay_server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let res = replay_engine.handle_connection(stream, attacker_ip).await;
                (listener, res)
            });

            let mut attacker = TcpStream::connect(addr).await.unwrap();
            attacker.write_all(&captured_bytes).await.unwrap();
            attacker.flush().await.unwrap();

            let mut probe = [0u8; 32];
            let read_res =
                tokio::time::timeout(Duration::from_millis(500), attacker.read(&mut probe))
                    .await
                    .expect("conexão com handshake retransmitido deve ser encerrada imediatamente");
            assert!(
                matches!(read_res, Ok(0)) || read_res.is_err(),
                "replay #{idx} não pode receber payload autenticado: {read_res:?}"
            );

            let (returned_listener, replay_res) = replay_server.await.unwrap();
            listener = returned_listener;
            let err = replay_res.expect_err("replay de P2pHandshakeV2 deve ser rejeitado");
            assert!(
                matches!(err, P2pError::Handshake(HandshakeError::ReplayedNonce)),
                "replay #{idx} deveria falhar com HandshakeError::ReplayedNonce, obteve {err:?}"
            );
            assert_eq!(
                engine.ip_limiter.signature_failures_for_ip(attacker_ip),
                1,
                "replay #{idx} deve contabilizar falha para o IP atacante"
            );
        }

        // Chamada direta a validate_handshake também rejeita o replay sem debitar rate_limiter.
        let direct_replay_err = engine
            .validate_handshake(&initial_hs, now)
            .expect_err("validate_handshake deve rejeitar replay de nonce");
        assert!(matches!(direct_replay_err, HandshakeError::ReplayedNonce));
        assert_eq!(engine.worker_pool_available_permits(), initial_permits);
        assert_eq!(engine.ip_limiter.signature_failures_for_ip(validator_ip), 0);

        // 3. Handshake fresco do validador legítimo em nova conexão TCP passa imediatamente
        // (token 2 ainda intacto) e recebe resposta autenticada Status.
        let fresh_hs = P2pHandshakeV2::new_signed(&validator_sk, now, [0x7B; 16]);
        let fresh_engine = engine.clone();
        let fresh_server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            fresh_engine.handle_connection(stream, validator_ip).await
        });

        let mut client2 = TcpStream::connect(addr).await.unwrap();
        client2.write_all(&fresh_hs.to_bytes()).await.unwrap();
        client2.flush().await.unwrap();

        let status_frame = sign_frame(
            "validator-legit",
            &validator_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now,
        );
        write_frame(&mut client2, &status_frame).await.unwrap();
        let resp_frame = read_frame(&mut client2).await.unwrap();
        let resp: HyperspaceResponse = serde_json::from_slice(&resp_frame.payload).unwrap();
        assert!(
            matches!(
                resp,
                HyperspaceResponse::Status { ref node_id, .. }
                    if node_id == "node-handshake-anti-replay"
            ),
            "validador legítimo deve receber Status após replays de terceiros, obteve {resp:?}"
        );
        drop(client2);
        fresh_server
            .await
            .unwrap()
            .expect("segunda conexão legítima deve encerrar limpo após EOF");

        // 4. Confirma que os 3 tokens exatos foram consumidos apenas pelas 3 operações legítimas
        // (2 handshakes + 1 QueryStatus) e o próximo handshake fresco atinge RateLimited.
        let over_budget = P2pHandshakeV2::new_signed(&validator_sk, now, [0x7C; 16]);
        let over_err = engine
            .validate_handshake(&over_budget, now)
            .expect_err("após os 3 tokens legítimos, próximo handshake deve atingir RateLimited");
        assert!(matches!(over_err, HandshakeError::RateLimited));
    }

    #[tokio::test]
    async fn test_query_status_enforces_rate_limiter_and_rejects_unknown_frame_fields() {
        use std::net::Ipv4Addr;
        use tokio::io::AsyncWriteExt;

        let mut engine = MysticetiConsensusEngine::new("node-query-status-rl".into());
        // 3 tokens sem recarga:
        // - token 1: handshake P2pHandshakeV2 da conexão TCP
        // - token 2: 1º QueryStatus pós-handshake -> Status
        // - token 3: 2º QueryStatus pós-handshake -> Status
        // - 3º QueryStatus pós-handshake -> Rejected(RateLimited)
        engine.rate_limiter = TokenBucketRateLimiter::new(3, 0.0);

        let client_sk = SigningKey::generate(&mut OsRng);
        let client_pubkey = client_sk.verifying_key().to_bytes();
        engine.allow_client(client_pubkey);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77));
        let now = MysticetiConsensusEngine::now_unix_secs();

        let server_engine = engine.clone();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server_engine.handle_connection(stream, client_ip).await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let hs = P2pHandshakeV2::new_signed(&client_sk, now, [0x51; 16]);
        stream.write_all(&hs.to_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        // 1. Envia 3 QueryStatus autenticados na conexão TCP pós-handshake:
        // os 2 primeiros devem retornar Status e o 3º deve ser rejeitado por RateLimited.
        let query_payload = serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap();
        for idx in 1..=2 {
            let frame = sign_frame("client-rl", &client_sk, query_payload.clone(), now);
            write_frame(&mut stream, &frame).await.unwrap();
            let resp_frame = read_frame(&mut stream).await.unwrap();
            let resp: HyperspaceResponse = serde_json::from_slice(&resp_frame.payload).unwrap();
            assert!(
                matches!(
                    resp,
                    HyperspaceResponse::Status { ref node_id, .. }
                        if node_id == "node-query-status-rl"
                ),
                "QueryStatus #{idx} dentro do burst deve retornar Status, obteve {resp:?}"
            );
        }

        let third_frame = sign_frame("client-rl", &client_sk, query_payload.clone(), now);
        write_frame(&mut stream, &third_frame).await.unwrap();
        let third_resp_frame = read_frame(&mut stream).await.unwrap();
        let third_resp: HyperspaceResponse =
            serde_json::from_slice(&third_resp_frame.payload).unwrap();
        let expected_rate_limit_reason = ConsensusAdmissionError::RateLimited.to_string();
        assert!(
            matches!(
                third_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason == &expected_rate_limit_reason
            ),
            "3º QueryStatus pós-handshake deve ser rejeitado por RateLimited, obteve {third_resp:?}"
        );

        // 2. Payload HyperspaceMessage com campo JSON desconhecido deve falhar fechado na desserialização.
        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);
        let base_msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment::new_signed(
                "dev-extra-field".into(),
                1,
                arkhe_core::hash_blake3(b"peak-extra-field"),
                4,
                &mmr_pqc,
                &mmr_ed,
            ),
        };
        let mut msg_val = serde_json::to_value(&base_msg).unwrap();
        msg_val
            .get_mut("SubmitMmrAnchor")
            .and_then(|v| v.as_object_mut())
            .unwrap()
            .insert(
                "unexpected_payload_field".to_string(),
                serde_json::Value::Bool(true),
            );
        let bad_msg_payload = serde_json::to_vec(&msg_val).unwrap();
        let msg_deser_err = serde_json::from_slice::<HyperspaceMessage>(&bad_msg_payload)
            .expect_err("HyperspaceMessage deve rejeitar campo JSON desconhecido");
        assert!(
            msg_deser_err.to_string().contains("unknown field"),
            "erro de desserialização de HyperspaceMessage deve citar unknown field: {msg_deser_err}"
        );

        let bad_msg_frame = sign_frame("client-rl", &client_sk, bad_msg_payload, now);
        write_frame(&mut stream, &bad_msg_frame).await.unwrap();
        let bad_msg_resp_frame = read_frame(&mut stream).await.unwrap();
        let bad_msg_resp: HyperspaceResponse =
            serde_json::from_slice(&bad_msg_resp_frame.payload).unwrap();
        assert!(
            matches!(
                bad_msg_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason.contains("payload inválido") && reason.contains("unknown field")
            ),
            "HyperspaceMessage com campo extra deve ser rejeitado fail-closed, obteve {bad_msg_resp:?}"
        );

        // 3. Envelope SignedP2pFrame com campo JSON desconhecido deve falhar fechado na desserialização
        // e derrubar a conexão com P2pError::Serialization.
        let valid_frame = sign_frame("client-rl", &client_sk, query_payload, now);
        let mut frame_val = serde_json::to_value(&valid_frame).unwrap();
        frame_val.as_object_mut().unwrap().insert(
            "unexpected_frame_field".to_string(),
            serde_json::Value::Bool(true),
        );
        let bad_frame_bytes = serde_json::to_vec(&frame_val).unwrap();
        let frame_deser_err = serde_json::from_slice::<SignedP2pFrame>(&bad_frame_bytes)
            .expect_err("SignedP2pFrame deve rejeitar campo JSON desconhecido");
        assert!(
            frame_deser_err.to_string().contains("unknown field"),
            "erro de desserialização de SignedP2pFrame deve citar unknown field: {frame_deser_err}"
        );

        let len_prefix = (bad_frame_bytes.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await.unwrap();
        stream.write_all(&bad_frame_bytes).await.unwrap();
        stream.flush().await.unwrap();

        let bad_frame_resp_frame = read_frame(&mut stream).await.unwrap();
        let bad_frame_resp: HyperspaceResponse =
            serde_json::from_slice(&bad_frame_resp_frame.payload).unwrap();
        assert!(
            matches!(
                bad_frame_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason.contains("unknown field")
            ),
            "SignedP2pFrame com campo extra deve retornar Rejected, obteve {bad_frame_resp:?}"
        );
        drop(stream);

        let server_err = server_task
            .await
            .unwrap()
            .expect_err("handle_connection deve rejeitar SignedP2pFrame com campo extra");
        assert!(
            matches!(server_err, P2pError::StrictJson(_)),
            "esperado P2pError::StrictJson para campo desconhecido em SignedP2pFrame, obteve {server_err:?}"
        );
    }

    #[test]
    fn test_open_with_key_providers_and_validators_loads_committee_and_enforces_match() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-hyperspace-committee-ctor-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.db");

        let local_kp = MlDsa65KeyPair::generate();
        let remote_kp = MlDsa65KeyPair::generate();
        let wrong_kp = MlDsa65KeyPair::generate();

        let val_provider = Arc::new(FileValidatorKeyProvider::new(default_validator_key_path(
            &state_path,
        )));
        val_provider
            .save_keypair(&local_kp)
            .expect("salvar chave ML-DSA-65 local");
        let transport_provider: Arc<dyn TransportKeyProvider> = Arc::new(
            FileTransportKeyProvider::new(default_transport_key_path(&state_path)),
        );

        let mut committee = BTreeMap::new();
        committee.insert("val-local".to_string(), local_kp.public.clone());
        committee.insert("val-remote".to_string(), remote_kp.public.clone());

        let engine = MysticetiConsensusEngine::open_with_key_providers_and_validators(
            "val-local".to_string(),
            &state_path,
            val_provider.clone(),
            transport_provider.clone(),
            Some(committee),
        )
        .expect("abrir motor com comitê explícito compatível");

        // Bloco DAG assinado pelo validador remoto deve ser aceito pelo DAG do motor.
        let remote_block = DagBlock::new_signed(1, "val-remote".into(), vec![], b"p", &remote_kp);
        engine
            .dag
            .lock()
            .unwrap()
            .insert_block(remote_block)
            .expect("bloco de validador remoto do comitê deve ser aceito");

        // Comitê com chave divergente para val-local deve falhar fechado (CommitteeMismatch).
        let mut mismatched = BTreeMap::new();
        mismatched.insert("val-local".to_string(), wrong_kp.public.clone());
        mismatched.insert("val-remote".to_string(), remote_kp.public.clone());
        let err = MysticetiConsensusEngine::open_with_key_providers_and_validators(
            "val-local".to_string(),
            &state_path,
            val_provider,
            transport_provider,
            Some(mismatched),
        )
        .err()
        .expect("divergência entre chave local e comitê deve falhar fechado");
        assert!(
            err.to_string().contains("diverge do comitê"),
            "erro esperado de divergência de comitê, obtido: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_consensus_engine_rejects_duplicate_json_keys_and_unknown_nested_fields() {
        let engine = MysticetiConsensusEngine::new("node-strict-json".into());
        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let now = MysticetiConsensusEngine::now_unix_secs();

        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);
        let commitment = MmrAnchorCommitment::new_signed(
            "dev-strict".into(),
            1,
            arkhe_core::hash_blake3(b"peak-strict"),
            4,
            &mmr_pqc,
            &mmr_ed,
        );

        // 1. HyperspaceMessage com chave JSON duplicada dentro de MmrAnchorCommitment deve ser rejeitada.
        let commitment_json = serde_json::to_string(&commitment).unwrap();
        let dup_commitment_json = commitment_json.replacen(
            r#""checkpoint_seq":1"#,
            r#""checkpoint_seq":1,"checkpoint_seq":99"#,
            1,
        );
        assert_ne!(
            dup_commitment_json, commitment_json,
            "substituição de chave duplicada deve alterar o JSON"
        );
        let dup_payload =
            format!(r#"{{"SubmitMmrAnchor":{{"commitment":{dup_commitment_json}}}}}"#);
        let dup_frame = sign_frame("client-strict", &client_sk, dup_payload.into_bytes(), now);
        let dup_resp = engine.process_authenticated_frame(&dup_frame, now).await;
        assert!(
            matches!(
                dup_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason.contains("payload inválido")
                        && reason.contains("chave JSON duplicada")
            ),
            "HyperspaceMessage com chave duplicada deve ser rejeitada, obtido: {dup_resp:?}"
        );

        // 2. Campo desconhecido dentro de MmrAnchorCommitment deve ser rejeitado por deny_unknown_fields.
        let mut mmr_msg_val = serde_json::to_value(HyperspaceMessage::SubmitMmrAnchor {
            commitment: commitment.clone(),
        })
        .unwrap();
        mmr_msg_val["SubmitMmrAnchor"]["commitment"]
            .as_object_mut()
            .unwrap()
            .insert(
                "unexpected_mmr_field".to_string(),
                serde_json::Value::Bool(true),
            );
        let mmr_unknown_frame = sign_frame(
            "client-strict",
            &client_sk,
            serde_json::to_vec(&mmr_msg_val).unwrap(),
            now,
        );
        let mmr_unknown_resp = engine
            .process_authenticated_frame(&mmr_unknown_frame, now)
            .await;
        assert!(
            matches!(
                mmr_unknown_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason.contains("payload inválido") && reason.contains("unknown field")
            ),
            "MmrAnchorCommitment com campo desconhecido deve ser rejeitado, obtido: {mmr_unknown_resp:?}"
        );

        // 3. Campo desconhecido dentro de AfirReplaySnapshot em DagBlockBroadcast deve ser rejeitado.
        let block = DagBlock::new_signed(1, "node-strict-json".into(), vec![], b"b", &mmr_pqc);
        let mut broadcast_val = serde_json::to_value(HyperspaceMessage::DagBlockBroadcast {
            block,
            anchor: AnchorPayload::MmrRoot(commitment),
            replay_snapshot: AfirReplaySnapshot { tracked_entries: 3 },
        })
        .unwrap();
        broadcast_val["DagBlockBroadcast"]["replay_snapshot"]
            .as_object_mut()
            .unwrap()
            .insert(
                "unexpected_snapshot_field".to_string(),
                serde_json::Value::Bool(true),
            );
        let snap_unknown_frame = sign_frame(
            "client-strict",
            &client_sk,
            serde_json::to_vec(&broadcast_val).unwrap(),
            now,
        );
        let snap_unknown_resp = engine
            .process_authenticated_frame(&snap_unknown_frame, now)
            .await;
        assert!(
            matches!(
                snap_unknown_resp,
                HyperspaceResponse::Rejected { ref reason }
                    if reason.contains("payload inválido") && reason.contains("unknown field")
            ),
            "AfirReplaySnapshot com campo desconhecido deve ser rejeitado, obtido: {snap_unknown_resp:?}"
        );

        // 4. HyperspaceResponse com campo desconhecido deve ser rejeitada por deny_unknown_fields.
        let resp_unknown = br#"{"Rejected":{"reason":"erro","extra_field":true}}"#;
        assert!(
            arkhe_core::from_strict_json_slice::<HyperspaceResponse>(resp_unknown).is_err(),
            "HyperspaceResponse deve rejeitar campo desconhecido"
        );
    }

    #[tokio::test]
    async fn test_create_anchor_block_uses_indexed_round_parents_without_full_dag_scan() {
        let local_pqc = MlDsa65KeyPair::generate();
        let peer_pqc = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("node-local".to_string(), local_pqc.public.clone());
        validators.insert("node-peer".to_string(), peer_pqc.public.clone());

        let engine =
            MysticetiConsensusEngine::with_validators("node-local".into(), local_pqc, validators)
                .expect("comitê válido");

        let mmr_pqc = MlDsa65KeyPair::generate();
        let mmr_ed = SigningKey::generate(&mut OsRng);

        let make_anchor = |seq: u64| {
            let commitment = MmrAnchorCommitment::new_signed(
                "dev-indexed-parents".into(),
                seq,
                arkhe_core::hash_blake3(format!("peak-{seq}").as_bytes()),
                seq * 2,
                &mmr_pqc,
                &mmr_ed,
            );
            AnchorPayload::MmrRoot(commitment)
        };

        // Rodada 1: DAG vazio -> sem pais; após inserção, índice registra node-local na rodada 1.
        let r1_prepared = engine
            .prepare_anchor_block(&make_anchor(1))
            .expect("preparar rodada 1");
        let r1_local = engine
            .commit_prepared_block(r1_prepared, None)
            .await
            .expect("ancorar rodada 1");
        assert_eq!(r1_local.round, 1);
        assert!(r1_local.parents.is_empty());

        // Insere bloco concorrente de node-peer na rodada 1 para garantir múltiplos pais na rodada 2.
        let r1_peer = DagBlock::new_signed(1, "node-peer".into(), vec![], b"peer-r1", &peer_pqc);
        {
            let mut dag = engine.dag.lock().unwrap();
            assert!(dag.has_author_block_in_round(1, "node-local"));
            assert!(!dag.has_author_block_in_round(1, "node-peer"));
            dag.insert_block(r1_peer)
                .expect("inserir bloco peer rodada 1");
            assert!(dag.has_author_block_in_round(1, "node-peer"));
        }

        // Múltiplas rodadas sequenciais (2..=6): cobre ambos os ramos de criação de bloco
        // (autor já publicou na rodada atual vs. peer avançou a rodada antes do nó local).
        for seq in 2..=6u64 {
            let expected_round = seq;
            let expected_parents = {
                let dag = engine.dag.lock().unwrap();
                dag.sorted_round_parents(expected_round - 1)
            };
            assert!(
                !expected_parents.is_empty(),
                "índice da rodada anterior {} deve conter pais",
                expected_round - 1
            );
            assert!(
                expected_parents
                    .windows(2)
                    .all(|w| w[0].as_bytes() < w[1].as_bytes()),
                "sorted_round_parents deve retornar hashes em ordem lexicográfica estrita"
            );

            if seq % 2 == 1 {
                let peer_block = DagBlock::new_signed(
                    expected_round,
                    "node-peer".into(),
                    expected_parents.clone(),
                    format!("peer-r{expected_round}").as_bytes(),
                    &peer_pqc,
                );
                let mut dag = engine.dag.lock().unwrap();
                dag.insert_block(peer_block)
                    .expect("inserir bloco peer adiantado");
                assert!(!dag.has_author_block_in_round(expected_round, "node-local"));
            }

            let prepared_local = engine
                .prepare_anchor_block(&make_anchor(seq))
                .expect("preparar bloco sequencial");
            let local_block = engine
                .commit_prepared_block(prepared_local, None)
                .await
                .expect("ancorar bloco sequencial");
            assert_eq!(local_block.round, expected_round);
            assert_eq!(
                local_block.parents, expected_parents,
                "pais do bloco da rodada {expected_round} devem coincidir com o índice ordenado da rodada anterior"
            );

            let mut dag = engine.dag.lock().unwrap();
            assert!(dag.has_author_block_in_round(expected_round, "node-local"));
            assert!(!dag.has_author_block_in_round(expected_round + 1, "node-local"));

            if seq % 2 == 0 {
                let peer_block = DagBlock::new_signed(
                    expected_round,
                    "node-peer".into(),
                    expected_parents,
                    format!("peer-r{expected_round}").as_bytes(),
                    &peer_pqc,
                );
                dag.insert_block(peer_block)
                    .expect("inserir bloco peer na rodada par");
            }
            assert_eq!(dag.sorted_round_parents(expected_round).len(), 2);
        }
    }

    #[tokio::test]
    async fn test_repeated_forged_handshake_triggers_ip_quarantine_and_recovers_after_ttl() {
        use std::net::Ipv4Addr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let failure_threshold = 3;
        let policy = IpPenaltyPolicy {
            failure_threshold,
            base_ban_secs: 2,
            max_ban_secs: 8,
            window_secs: 60,
            max_tracked_ips: 64,
        };
        let engine = MysticetiConsensusEngine::new("node-ip-quarantine".into())
            .with_ip_penalty_policy(policy)
            .with_handshake_rate_limit(100, 100.0);

        let validator_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(validator_sk.verifying_key().to_bytes());

        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind_and_serve deve iniciar listener TCP");

        let attacker_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let honest_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

        // 1. Envia `failure_threshold` handshakes forjados via TCP real a partir de 127.0.0.1.
        for attempt in 1..=failure_threshold {
            let now = MysticetiConsensusEngine::now_unix_secs();
            let mut forged = P2pHandshakeV2::new_signed(&validator_sk, now, [attempt as u8; 16]);
            forged.signature[0] ^= 0xFF;

            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&forged.to_bytes()).await.unwrap();
            stream.flush().await.unwrap();

            let mut probe = [0u8; 32];
            let read_res =
                tokio::time::timeout(Duration::from_millis(500), stream.read(&mut probe))
                    .await
                    .expect("conexão com handshake forjado deve ser encerrada");
            assert!(
                matches!(read_res, Ok(0)) || read_res.is_err(),
                "handshake forjado #{attempt} não deve receber resposta: {read_res:?}"
            );
        }

        assert!(
            wait_until(Duration::from_millis(500), || {
                engine.ip_limiter.signature_failures_for_ip(attacker_ip) == failure_threshold
            })
            .await,
            "deveria contabilizar {failure_threshold} falhas de assinatura para {attacker_ip}"
        );
        assert!(
            engine
                .ip_limiter
                .is_banned_at(attacker_ip, MysticetiConsensusEngine::now_unix_secs()),
            "IP atacante deve entrar em quarentena imediatamente após atingir failure_threshold"
        );

        // 2. Próxima conexão do mesmo IP é descartada imediatamente em listener.accept()
        // sem invocar validate_handshake_from_ip (contador de falhas não incrementa).
        let now_quarantined = MysticetiConsensusEngine::now_unix_secs();
        let mut extra_forged =
            P2pHandshakeV2::new_signed(&validator_sk, now_quarantined, [0xEE; 16]);
        extra_forged.signature[0] ^= 0xFF;

        let mut blocked = TcpStream::connect(addr).await.unwrap();
        let _ = blocked.write_all(&extra_forged.to_bytes()).await;
        let _ = blocked.flush().await;
        let mut probe = [0u8; 32];
        let blocked_read =
            tokio::time::timeout(Duration::from_millis(500), blocked.read(&mut probe))
                .await
                .expect("conexão de IP em quarentena deve ser fechada imediatamente");
        assert!(
            matches!(blocked_read, Ok(0)) || blocked_read.is_err(),
            "IP em quarentena deve receber EOF/reset imediato: {blocked_read:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            engine.ip_limiter.signature_failures_for_ip(attacker_ip),
            failure_threshold,
            "conexão descartada em listener.accept() não pode invocar validate_handshake_from_ip"
        );

        // 3. Outro IP de validador honesto (127.0.0.2) não é afetado pela quarentena de 127.0.0.1.
        let honest_socket = tokio::net::TcpSocket::new_v4().unwrap();
        honest_socket
            .bind(SocketAddr::new(honest_ip, 0))
            .expect("bind loopback 127.0.0.2");
        let mut honest_stream = honest_socket
            .connect(addr)
            .await
            .expect("validador honesto em 127.0.0.2 deve conectar");
        let now_honest = MysticetiConsensusEngine::now_unix_secs();
        let honest_hs = P2pHandshakeV2::new_signed(&validator_sk, now_honest, [0x91; 16]);
        honest_stream
            .write_all(&honest_hs.to_bytes())
            .await
            .unwrap();
        honest_stream.flush().await.unwrap();

        let status_payload = serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap();
        let honest_frame = sign_frame(
            "validator-honest",
            &validator_sk,
            status_payload,
            now_honest,
        );
        write_frame(&mut honest_stream, &honest_frame)
            .await
            .unwrap();
        let honest_resp_frame = read_frame(&mut honest_stream).await.unwrap();
        let honest_resp: HyperspaceResponse =
            serde_json::from_slice(&honest_resp_frame.payload).unwrap();
        assert!(
            matches!(
                honest_resp,
                HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-ip-quarantine"
            ),
            "validador honesto em outro IP deve receber Status normalmente, obteve {honest_resp:?}"
        );
        assert_eq!(engine.ip_limiter.signature_failures_for_ip(honest_ip), 0);
        drop(honest_stream);

        // 4. Após expirar o TTL de quarentena (base_ban_secs = 2s), 127.0.0.1 recupera normalmente.
        assert!(
            wait_until(Duration::from_secs(4), || {
                !engine
                    .ip_limiter
                    .is_banned_at(attacker_ip, MysticetiConsensusEngine::now_unix_secs())
            })
            .await,
            "quarentena de {attacker_ip} deve expirar após o TTL"
        );

        let recovered_resp: HyperspaceResponse = send_authenticated_request(
            addr,
            Some(engine.public_key_bytes()),
            "validator-recovered",
            &validator_sk,
            &HyperspaceMessage::QueryStatus,
        )
        .await
        .expect("IP deve recuperar conectividade autenticada após expirar o TTL");
        assert!(
            matches!(
                recovered_resp,
                HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-ip-quarantine"
            ),
            "esperava Status após recuperação do TTL, obteve {recovered_resp:?}"
        );

        handle.abort();
    }

    #[test]
    fn test_self_improvement_proposal_denies_unknown_fields() {
        let proposal = SelfImprovementProposal::new(
            "node-local".into(),
            "atualização controlada".into(),
            "bafk2-weights-test".into(),
            arkhe_core::hash_blake3(b"eval-verdict"),
            1_700_000_000,
            ProposalScope::ProtectedWeights,
        );
        let mut value = serde_json::to_value(&proposal).expect("serializar proposta válida");
        value
            .as_object_mut()
            .expect("objeto JSON")
            .insert("campo_desconhecido".to_string(), serde_json::json!(true));
        let raw = serde_json::to_vec(&value).expect("codificar JSON");
        let err = arkhe_core::from_strict_json_slice::<SelfImprovementProposal>(&raw)
            .expect_err("SelfImprovementProposal deve rejeitar campos desconhecidos");
        assert!(
            err.to_string().contains("unknown field"),
            "erro inesperado ao rejeitar campo desconhecido: {err}"
        );
    }

    #[tokio::test]
    async fn test_broadcast_to_peers_requires_strict_bft_quorum_for_n7_cluster() {
        use std::time::Duration;

        // Cenário N = 7 (1 nó local + 6 peers remotos, f = 2, q = 5):
        // exige pelo menos 4 acks remotos (1 local + 4 remotos = 5/7).
        async fn run_n7_broadcast(healthy_remote_peers: usize) -> Result<usize, String> {
            let afir_kp = MlDsa65KeyPair::generate();
            let afir_pk = afir_kp.public.clone();
            let afir_signer = AfirSigner::new(afir_kp);

            let local_kp = MlDsa65KeyPair::generate();
            let remote_kps: Vec<(String, MlDsa65KeyPair)> = (1..=6)
                .map(|i| (format!("peer-{i}"), MlDsa65KeyPair::generate()))
                .collect();

            let mut validators = BTreeMap::new();
            validators.insert("local-0".to_string(), local_kp.public.clone());
            for (id, kp) in &remote_kps {
                validators.insert(id.clone(), kp.public.clone());
            }

            let timeouts = P2pTimeouts {
                connect: Duration::from_millis(500),
                handshake: Duration::from_millis(500),
                write: Duration::from_millis(500),
                read: Duration::from_millis(500),
                idle: Duration::from_secs(5),
            };

            let local = MysticetiConsensusEngine::with_validators(
                "local-0".into(),
                local_kp,
                validators.clone(),
            )
            .unwrap()
            .with_p2p_timeouts(timeouts);
            local.add_trusted_afir_key(afir_pk.clone()).unwrap();

            let local_ep = PeerEndpoint {
                node_id: "local-0".into(),
                addr: "127.0.0.1:0".parse().unwrap(),
                pubkey: local.public_key_bytes(),
            };

            let mut handles = Vec::new();
            for (idx, (peer_id, peer_kp)) in remote_kps.into_iter().enumerate() {
                if idx < healthy_remote_peers {
                    let remote = MysticetiConsensusEngine::with_validators(
                        peer_id.clone(),
                        peer_kp,
                        validators.clone(),
                    )
                    .unwrap()
                    .with_p2p_timeouts(timeouts);
                    remote.add_trusted_afir_key(afir_pk.clone()).unwrap();
                    remote.add_peer(local_ep.clone()).unwrap();

                    let (addr, _acc, _rst, handle) =
                        serve_engine_with_accept_counter_and_reset(remote.clone(), Duration::ZERO)
                            .await;
                    local
                        .add_peer(PeerEndpoint {
                            node_id: peer_id,
                            addr,
                            pubkey: remote.public_key_bytes(),
                        })
                        .unwrap();
                    handles.push(handle);
                } else {
                    let (bh_addr, bh_pubkey, _acc, bh_handle) = spawn_blackhole_peer().await;
                    local
                        .add_peer(PeerEndpoint {
                            node_id: peer_id,
                            addr: bh_addr,
                            pubkey: bh_pubkey,
                        })
                        .unwrap();
                    handles.push(bh_handle);
                }
            }

            let receipt = afir_signer
                .issue_receipt(
                    "sess-n7-bft",
                    1,
                    MysticetiConsensusEngine::now_unix_secs(),
                    [0x77; 16],
                    "bafk2-blake3-model-weights",
                    arkhe_core::hash_blake3(b"n7-input"),
                    arkhe_core::hash_blake3(b"n7-output"),
                    arkhe_core::hash_blake3(b"n7-afir-root"),
                )
                .expect("recibo AFiR válido");
            let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
            let anchor_bytes = serde_json::to_vec(&anchor).unwrap();
            let block = DagBlock::new_signed(
                1,
                "local-0".into(),
                vec![],
                &anchor_bytes,
                &local.block_keypair,
            );

            let result = local
                .broadcast_to_peers(&block, &anchor, &AfirReplaySnapshot::default())
                .await;

            for handle in handles {
                handle.abort();
            }
            result
        }

        // 3 acks remotos + 1 local = 4/7 (< 5/7): deve falhar fechado com erro de quórum.
        let sub_quorum_err = run_n7_broadcast(3)
            .await
            .expect_err("cluster N=7 não pode aceitar apenas 3 acks remotos (4/7 < 5/7)");
        assert!(
            sub_quorum_err.contains("Quórum Mysticeti"),
            "erro esperado de quórum Mysticeti, obtido: {sub_quorum_err}"
        );

        // 4 acks remotos + 1 local = 5/7: deve atingir quórum BFT estrito e retornar Ok(4).
        let quorum_acks = run_n7_broadcast(4)
            .await
            .expect("cluster N=7 com 4 acks remotos + nó local (5/7) deve concluir");
        assert_eq!(quorum_acks, 4);
    }
}
