use crate::health::HyperspaceHealthMonitor;
use crate::p2p::{
    read_frame_with_admission, sign_frame, write_frame, AfirReplaySnapshot, AnchorPayload,
    HyperspaceMessage, HyperspaceResponse, P2pError, P2pTimeouts, PeerConnectionPool, PeerPoolKey,
    SignedP2pFrame, MAX_P2P_FRAME_BYTES, MAX_UNAUTHENTICATED_FRAME_BYTES,
};
use arkhe_afir::AfirVerifier;
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, ProposalScope,
    RsiAdmissionCertificate, MLDSA65_SECRET_KEY_LEN,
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};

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
    fn load_node_block_keypair(
        &self,
        node_id: &str,
    ) -> Result<Option<MlDsa65KeyPair>, ConsensusStateError>;
    fn save_node_block_keypair(
        &self,
        node_id: &str,
        keypair: &MlDsa65KeyPair,
    ) -> Result<(), ConsensusStateError>;
    fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError>;
    fn health_check(&self) -> Result<(), ConsensusStateError>;
}

/// Implementação SQLite WAL durável de [`ConsensusStateStore`] usando `PRAGMA journal_mode = WAL`,
/// `PRAGMA synchronous = FULL` e transações `BEGIN IMMEDIATE`.
pub struct SqliteConsensusStateStore {
    path: Option<PathBuf>,
    conn: Mutex<Connection>,
}

impl SqliteConsensusStateStore {
    /// Abre (ou cria) o banco SQLite WAL de consenso em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsensusStateError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Cria um banco SQLite em memória (para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ConsensusStateError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ConsensusStateError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            ",
        )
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

            CREATE INDEX IF NOT EXISTS idx_replay_entries_timestamp_secs
                ON replay_entries(timestamp_secs);

            CREATE TABLE IF NOT EXISTS node_identity (
                node_id TEXT PRIMARY KEY,
                block_sk_bytes BLOB NOT NULL
            );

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
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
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

    fn load_node_block_keypair(
        &self,
        node_id: &str,
    ) -> Result<Option<MlDsa65KeyPair>, ConsensusStateError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let mut stmt = conn
            .prepare("SELECT block_sk_bytes FROM node_identity WHERE node_id = ?1")
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let mut rows = stmt
            .query(params![node_id])
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let Some(row) = rows
            .next()
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?
        else {
            return Ok(None);
        };
        let raw: Vec<u8> = row
            .get(0)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        let sk_bytes: [u8; MLDSA65_SECRET_KEY_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
            ConsensusStateError::Persistence(format!(
                "chave privada ML-DSA-65 corrompida em node_identity: esperado {MLDSA65_SECRET_KEY_LEN} bytes, obtido {}",
                v.len()
            ))
        })?;
        let keypair = MlDsa65KeyPair::from_private_bytes(sk_bytes).map_err(|e| {
            ConsensusStateError::Persistence(format!(
                "falha ao reconstruir MlDsa65KeyPair a partir de node_identity: {e}"
            ))
        })?;
        Ok(Some(keypair))
    }

    fn save_node_block_keypair(
        &self,
        node_id: &str,
        keypair: &MlDsa65KeyPair,
    ) -> Result<(), ConsensusStateError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let sk_bytes = keypair.to_private_bytes();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO node_identity (node_id, block_sk_bytes) VALUES (?1, ?2)",
            params![node_id, sk_bytes.as_slice()],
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

    fn health_check(&self) -> Result<(), ConsensusStateError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStateError::LockPoisoned)?;
        let _: i64 = conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        Ok(())
    }
}

const SUBMITTER_REPLAY_DOMAIN: &[u8] = b"ARKHE-HYPERSPACE-SUBMITTER-V1";
const MAX_BROADCAST_CONCURRENCY: usize = 16;
const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 64;
const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 8;

/// Rastreador de conexões TCP simultâneas por endereço IP com liberação RAII.
#[derive(Clone, Debug)]
struct IpConnectionTracker {
    max_per_ip: usize,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// Guarda RAII que decrementa automaticamente a contagem do IP ao encerrar a conexão.
struct IpConnectionGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl IpConnectionTracker {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<IpConnectionGuard> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(IpConnectionGuard {
            ip,
            counts: Arc::clone(&self.counts),
        })
    }

    #[cfg(test)]
    fn active_for_ip(&self, ip: IpAddr) -> usize {
        let counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counts.get(&ip).copied().unwrap_or(0)
    }
}

/// Proposal metadata admitted into Mysticeti consensus after L4 Gateway verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug)]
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
    worker_pool: BoundedWorkerPool,
    connection_semaphore: Arc<Semaphore>,
    ip_connections: IpConnectionTracker,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    trusted_mmr_pqc_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    trusted_mmr_ed25519_keys: Arc<Mutex<Vec<[u8; 32]>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    gateway_policy: GatewayTrustPolicy,
    admitted_proposals: Arc<Mutex<HashMap<Digest32, SelfImprovementProposal>>>,
    state_store: Arc<dyn ConsensusStateStore>,
    p2p_timeouts: P2pTimeouts,
    peer_pool: PeerConnectionPool,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with empty fail-closed ACL and gateway trust policies
    /// backed by an in-memory SQLite state store (for ephemeral tests).
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, AfirReplayPolicy::default())
    }

    /// Abre o motor de consenso apoiado por SQLite WAL durável em `state_path`,
    /// recuperando DAG, guarda de replay, raízes ancoradas e propostas RSI admitidas.
    pub fn open(
        node_id: String,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusStateError> {
        let store = Arc::new(SqliteConsensusStateStore::open(state_path)?);
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_state_store(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            None,
            store,
        )
    }

    /// Abre o motor de consenso com comitê explícito de validadores L1 e persistência SQLite WAL.
    pub fn open_with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusStateError> {
        let store = Arc::new(SqliteConsensusStateStore::open(state_path)?);
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_state_store(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            Some(validators),
            store,
        )
    }

    /// Inicializa o motor de consenso sobre uma implementação de [`ConsensusStateStore`]
    /// restaurando todo o estado persistido.
    pub fn with_state_store(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
        validators: Option<BTreeMap<String, MlDsa65PublicKey>>,
        state_store: Arc<dyn ConsensusStateStore>,
    ) -> Result<Self, ConsensusStateError> {
        let now_secs = Self::now_unix_secs();
        let cutoff_secs = now_secs.saturating_sub(replay_policy.max_age_secs);
        state_store.prune_replay_entries(cutoff_secs)?;

        let snapshot = state_store.load_snapshot()?;
        let guard_policy = P2pGuardPolicy::default();
        let persisted_keypair = state_store.load_node_block_keypair(&node_id)?;
        let (block_keypair, committee) = if let Some(explicit) = validators {
            let kp = match (persisted_keypair, explicit.get(&node_id)) {
                (Some(loaded), Some(expected_pk)) => {
                    if &loaded.public != expected_pk {
                        return Err(ConsensusStateError::Persistence(format!(
                            "chave ML-DSA-65 persistida para '{node_id}' diverge da entrada em dag_committee"
                        )));
                    }
                    loaded
                }
                (None, Some(_)) => {
                    return Err(ConsensusStateError::Persistence(format!(
                        "chave ML-DSA-65 ausente em node_identity para validador '{node_id}' presente em dag_committee"
                    )));
                }
                (Some(loaded), None) => loaded,
                (None, None) => {
                    let generated = MlDsa65KeyPair::generate();
                    state_store.save_node_block_keypair(&node_id, &generated)?;
                    generated
                }
            };
            state_store.save_committee(&explicit)?;
            (kp, explicit)
        } else if !snapshot.committee.is_empty() {
            let kp = match (persisted_keypair, snapshot.committee.get(&node_id)) {
                (Some(loaded), Some(expected_pk)) => {
                    if &loaded.public != expected_pk {
                        return Err(ConsensusStateError::Persistence(format!(
                            "chave ML-DSA-65 persistida para '{node_id}' diverge da entrada em dag_committee"
                        )));
                    }
                    loaded
                }
                (None, Some(_)) => {
                    return Err(ConsensusStateError::Persistence(format!(
                        "chave ML-DSA-65 ausente em node_identity para validador '{node_id}' presente em dag_committee"
                    )));
                }
                (Some(loaded), None) => loaded,
                (None, None) => {
                    let generated = MlDsa65KeyPair::generate();
                    state_store.save_node_block_keypair(&node_id, &generated)?;
                    generated
                }
            };
            (kp, snapshot.committee)
        } else {
            let kp = match persisted_keypair {
                Some(loaded) => loaded,
                None => {
                    let generated = MlDsa65KeyPair::generate();
                    state_store.save_node_block_keypair(&node_id, &generated)?;
                    generated
                }
            };
            let mut local = BTreeMap::new();
            local.insert(node_id.clone(), kp.public.clone());
            state_store.save_committee(&local)?;
            (kp, local)
        };

        let mut dag = MysticetiDagState::from_committee(committee)
            .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        for block in snapshot.dag_blocks {
            dag.insert_block(block)
                .map_err(|e| ConsensusStateError::Persistence(e.to_string()))?;
        }

        let mut replay_guard = AfirReplayGuard::new(replay_policy);
        for (sender, msg_id, ts) in snapshot.replay_entries {
            match replay_guard.validate_and_record(sender, msg_id, ts, now_secs) {
                Ok(()) | Err(ReplayError::ReplayDetected | ReplayError::Expired) => {}
                Err(err @ ReplayError::CapacityExceeded) => {
                    return Err(ConsensusStateError::Persistence(format!(
                        "capacidade de AfirReplayGuard excedida na recarga do SQLite: {err}"
                    )));
                }
                Err(ReplayError::FutureTimestamp) => {
                    return Err(ConsensusStateError::Persistence(format!(
                        "timestamp futuro inválido em replay_entries na recarga do SQLite: {ts}"
                    )));
                }
            }
        }

        let max_total_conns =
            (guard_policy.max_established_incoming as usize).max(DEFAULT_MAX_TOTAL_CONNECTIONS);

        Ok(Self {
            node_id,
            signing_key: Arc::new(signing_key),
            block_keypair: Arc::new(block_keypair),
            peers: Arc::new(Mutex::new(Vec::new())),
            submitter_acl: SubmitterAcl::empty(),
            rate_limiter: TokenBucketRateLimiter::from_policy(&guard_policy),
            worker_pool: BoundedWorkerPool::from_policy(&guard_policy),
            connection_semaphore: Arc::new(Semaphore::new(max_total_conns)),
            ip_connections: IpConnectionTracker::new(DEFAULT_MAX_CONNECTIONS_PER_IP),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            trusted_mmr_pqc_keys: Arc::new(Mutex::new(Vec::new())),
            trusted_mmr_ed25519_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(replay_guard)),
            anchored_afir_roots: Arc::new(Mutex::new(snapshot.anchored_afir_roots)),
            anchored_mmr_roots: Arc::new(Mutex::new(snapshot.anchored_mmr_roots)),
            gateway_policy: GatewayTrustPolicy {
                trusted_gateways: Vec::new(),
                required_quorum: 0,
            },
            admitted_proposals: Arc::new(Mutex::new(snapshot.admitted_proposals)),
            state_store,
            p2p_timeouts: P2pTimeouts::default(),
            peer_pool: PeerConnectionPool::new(P2pTimeouts::default()),
        })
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
        self.peer_pool = PeerConnectionPool::new(timeouts);
        self
    }

    /// Configura os limites de sockets TCP simultâneos (global e por endereço IP).
    pub fn with_connection_limits(
        mut self,
        max_total_connections: usize,
        max_connections_per_ip: usize,
    ) -> Self {
        self.connection_semaphore = Arc::new(Semaphore::new(max_total_connections.max(1)));
        self.ip_connections = IpConnectionTracker::new(max_connections_per_ip);
        self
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
        let _ = store.save_node_block_keypair(&node_id, &block_keypair);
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

    /// Verifica se o armazenamento SQLite WAL de consenso está saudável e acessível.
    pub fn is_state_store_healthy(&self) -> bool {
        self.state_store.health_check().is_ok()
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

    /// Validates sender ACL, per-sender rate limit, and AFiR replay protection BEFORE DAG admission.
    pub fn validate_submitter_frame(
        &self,
        frame: &SignedP2pFrame,
        timestamp_secs: u64,
        now_secs: u64,
    ) -> Result<[u8; 32], ConsensusAdmissionError> {
        if !self.is_authorized_submitter(&frame.sender_pubkey) {
            return Err(ConsensusAdmissionError::UnauthorizedSubmitter);
        }
        if !self.rate_limiter.check_and_consume(&frame.sender_pubkey) {
            return Err(ConsensusAdmissionError::RateLimited);
        }
        let msg_id = AfirReplayGuard::message_id(SUBMITTER_REPLAY_DOMAIN, &frame.payload);
        let mut guard = self
            .replay_guard
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned("replay_guard"))?;
        guard.validate_and_record(frame.sender_pubkey, msg_id, timestamp_secs, now_secs)?;
        self.state_store
            .record_replay_entry(frame.sender_pubkey, msg_id, timestamp_secs)?;
        Ok(msg_id)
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

    fn record_anchored_root(
        &self,
        anchor: &AnchorPayload,
        block_hash: Digest32,
    ) -> Result<(), ConsensusAdmissionError> {
        match anchor {
            AnchorPayload::AfirReceipt(receipt) => {
                self.state_store
                    .put_anchored_afir_root(receipt.inference_root, block_hash)?;
                self.anchored_afir_roots
                    .lock()
                    .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_afir_roots"))?
                    .insert(receipt.inference_root, block_hash);
            }
            AnchorPayload::MmrRoot(commitment) => {
                self.state_store
                    .put_anchored_mmr_root(commitment.bagged_peak_hash, block_hash)?;
                self.anchored_mmr_roots
                    .lock()
                    .map_err(|_| ConsensusAdmissionError::LockPoisoned("anchored_mmr_roots"))?
                    .insert(commitment.bagged_peak_hash, block_hash);
            }
        }
        Ok(())
    }

    fn create_and_insert_anchor_block(&self, anchor: &AnchorPayload) -> Result<DagBlock, String> {
        let payload_bytes = serde_json::to_vec(anchor)
            .map_err(|err| format!("falha ao serializar AnchorPayload: {err}"))?;

        let block = {
            let mut dag = self
                .dag
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag").to_string())?;
            let (round, parents) = if dag.current_round == 0 {
                (1, Vec::new())
            } else {
                let authored_in_current = dag
                    .blocks
                    .values()
                    .any(|b| b.round == dag.current_round && b.author == self.node_id);
                if authored_in_current {
                    let next_round = dag.current_round.saturating_add(1);
                    let mut parent_hashes: Vec<Digest32> = dag
                        .blocks
                        .iter()
                        .filter(|(_, b)| b.round == dag.current_round)
                        .map(|(h, _)| *h)
                        .collect();
                    parent_hashes.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                    (next_round, parent_hashes)
                } else if dag.current_round == 1 {
                    (1, Vec::new())
                } else {
                    let prev_round = dag.current_round - 1;
                    let mut parent_hashes: Vec<Digest32> = dag
                        .blocks
                        .iter()
                        .filter(|(_, b)| b.round == prev_round)
                        .map(|(h, _)| *h)
                        .collect();
                    parent_hashes.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                    (dag.current_round, parent_hashes)
                }
            };

            let block = DagBlock::new_signed(
                round,
                self.node_id.clone(),
                parents,
                &payload_bytes,
                &self.block_keypair,
            );
            dag.insert_block(block.clone())
                .map_err(|err| err.to_string())?;
            self.state_store
                .append_dag_block(&block)
                .map_err(|err| err.to_string())?;
            block
        };

        self.record_anchored_root(anchor, block.block_hash)
            .map_err(|err| err.to_string())?;
        Ok(block)
    }

    async fn anchor_and_broadcast(&self, anchor: AnchorPayload) -> HyperspaceResponse {
        if let Err(reason) = self.verify_anchor_payload(&anchor) {
            return HyperspaceResponse::Rejected { reason };
        }
        let block = match self.create_and_insert_anchor_block(&anchor) {
            Ok(b) => b,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };
        let block_hash = block.block_hash;
        let round = block.round;
        let replay_snapshot = match self.replay_snapshot() {
            Ok(snapshot) => snapshot,
            Err(err) => {
                return HyperspaceResponse::Rejected {
                    reason: err.to_string(),
                };
            }
        };
        let peer_acks = match self
            .broadcast_to_peers(&block, &anchor, &replay_snapshot)
            .await
        {
            Ok(acks) => acks,
            Err(reason) => {
                return HyperspaceResponse::Rejected { reason };
            }
        };
        HyperspaceResponse::Anchored {
            block_hash,
            round,
            peer_acks,
        }
    }

    async fn execute_on_worker_pool(
        &self,
        frame: SignedP2pFrame,
        now_secs: u64,
    ) -> HyperspaceResponse {
        let (tx, rx) = oneshot::channel();
        let engine = self.clone();
        match self.worker_pool.try_spawn(async move {
            let response = engine.process_authenticated_frame(&frame, now_secs).await;
            let _ = tx.send(response);
        }) {
            Ok(_handle) => match rx.await {
                Ok(response) => response,
                Err(_) => HyperspaceResponse::Rejected {
                    reason: "worker de consenso interrompido antes de concluir".into(),
                },
            },
            Err(err) => HyperspaceResponse::Rejected {
                reason: err.to_string(),
            },
        }
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let _ = stream.set_nodelay(true);
        let timeouts = self.p2p_timeouts;
        let mut authenticated = false;

        loop {
            let read_timeout = if authenticated {
                timeouts.idle
            } else {
                timeouts.handshake
            };
            let max_frame_bytes = if authenticated {
                MAX_P2P_FRAME_BYTES
            } else {
                MAX_UNAUTHENTICATED_FRAME_BYTES
            };
            let frame = match tokio::time::timeout(
                read_timeout,
                read_frame_with_admission(&mut stream, max_frame_bytes, |candidate| {
                    if !self.is_authorized_submitter(&candidate.sender_pubkey) {
                        return Err(P2pError::UnauthorizedSender(candidate.sender_id.clone()));
                    }
                    if !self
                        .rate_limiter
                        .check_and_consume(&candidate.sender_pubkey)
                    {
                        return Err(P2pError::RateLimited(candidate.sender_id.clone()));
                    }
                    Ok(())
                }),
            )
            .await
            {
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
                Ok(Err(err @ P2pError::FrameTooLarge { .. })) if !authenticated => {
                    return Err(err);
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

            authenticated = true;
            let now = Self::now_unix_secs();
            let response = self.execute_on_worker_pool(frame, now).await;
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
        let required_acks = total_peers.div_ceil(2);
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
        let msg: HyperspaceMessage = match serde_json::from_slice(&frame.payload) {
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
                if let Err(err) =
                    self.validate_submitter_frame(frame, frame.timestamp_secs, now_secs)
                {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    self.anchor_and_broadcast(AnchorPayload::AfirReceipt(receipt))
                        .await
                }
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                if let Err(err) =
                    self.validate_submitter_frame(frame, frame.timestamp_secs, now_secs)
                {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    self.anchor_and_broadcast(AnchorPayload::MmrRoot(commitment))
                        .await
                }
            }
            HyperspaceMessage::DagBlockBroadcast { block, anchor, .. } => {
                if !self.is_authorized_peer(&frame.sender_pubkey) {
                    HyperspaceResponse::Rejected {
                        reason: "peer não autorizado na ACL fail-closed".into(),
                    }
                } else if let Err(err) =
                    self.validate_submitter_frame(frame, frame.timestamp_secs, now_secs)
                {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    match serde_json::to_vec(&anchor) {
                        Err(err) => HyperspaceResponse::Rejected {
                            reason: format!("falha ao serializar AnchorPayload: {err}"),
                        },
                        Ok(anchor_bytes) => {
                            let expected_digest = arkhe_core::hash_blake3(&anchor_bytes);
                            if block.payload_digest != expected_digest {
                                HyperspaceResponse::Rejected {
                                    reason:
                                        "digest do payload do bloco DAG diverge do AnchorPayload"
                                            .into(),
                                }
                            } else if let Err(reason) = self.verify_anchor_payload(&anchor) {
                                HyperspaceResponse::Rejected { reason }
                            } else {
                                let block_hash = block.block_hash;
                                let round = block.round;
                                match self
                                    .dag
                                    .lock()
                                    .map_err(|_| ConsensusAdmissionError::LockPoisoned("dag"))
                                {
                                    Ok(mut dag) => match dag.insert_block(block.clone()) {
                                        Ok(()) => {
                                            if let Err(err) =
                                                self.state_store.append_dag_block(&block)
                                            {
                                                HyperspaceResponse::Rejected {
                                                    reason: err.to_string(),
                                                }
                                            } else {
                                                match self.record_anchored_root(&anchor, block_hash)
                                                {
                                                    Ok(()) => HyperspaceResponse::Ack {
                                                        block_hash,
                                                        round,
                                                    },
                                                    Err(err) => HyperspaceResponse::Rejected {
                                                        reason: err.to_string(),
                                                    },
                                                }
                                            }
                                        }
                                        Err(err) => HyperspaceResponse::Rejected {
                                            reason: err.to_string(),
                                        },
                                    },
                                    Err(err) => HyperspaceResponse::Rejected {
                                        reason: err.to_string(),
                                    },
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
            tokio::pin!(shutdown);

            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        break;
                    }
                    _ = heartbeat_ticker.tick() => {
                        health.beat();
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, remote)) => {
                                health.beat();
                                let Ok(conn_permit) =
                                    engine.connection_semaphore.clone().try_acquire_owned()
                                else {
                                    tracing::warn!(
                                        service = "hyperspace-node",
                                        node_id = %engine.node_id,
                                        remote_ip = %remote.ip(),
                                        "Conexão TCP rejeitada: limite global de sockets simultâneos atingido"
                                    );
                                    drop(stream);
                                    continue;
                                };
                                let Some(ip_guard) = engine.ip_connections.try_acquire(remote.ip()) else {
                                    tracing::warn!(
                                        service = "hyperspace-node",
                                        node_id = %engine.node_id,
                                        remote_ip = %remote.ip(),
                                        "Conexão TCP rejeitada: limite de sockets simultâneos por IP atingido"
                                    );
                                    drop(conn_permit);
                                    drop(stream);
                                    continue;
                                };
                                let conn_engine = engine.clone();
                                tokio::spawn(async move {
                                    let _conn_permit = conn_permit;
                                    let _ip_guard = ip_guard;
                                    let _ = conn_engine.handle_connection(stream).await;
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
        read_frame, send_authenticated_request, send_signed_frame_on_stream, verify_frame,
        AnchorPayload, MmrAnchorCommitment,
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
            while let Ok((mut stream, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let conn_engine = engine.clone();
                let conn_reset = Arc::clone(&reset_bg);
                tokio::spawn(async move {
                    if delay.is_zero() {
                        tokio::select! {
                            _ = conn_engine.handle_connection(stream) => {}
                            _ = conn_reset.notified() => {}
                        }
                    } else {
                        let _ = stream.set_nodelay(true);
                        let timeouts = conn_engine.p2p_timeouts;
                        loop {
                            let read_res = tokio::select! {
                                res = tokio::time::timeout(timeouts.idle, read_frame(&mut stream)) => res,
                                _ = conn_reset.notified() => return,
                            };
                            let frame = match read_res {
                                Ok(Ok(f)) => f,
                                _ => return,
                            };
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
                    if read_frame(&mut stream).await.is_ok() {
                        frames_conn.fetch_add(1, Ordering::SeqCst);
                        // Mantém o socket aberto sem responder para provocar read timeout no cliente.
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
                held.push(handle);
            }
        });

        let pool = PeerConnectionPool::new(P2pTimeouts {
            connect: Duration::from_millis(150),
            handshake: Duration::from_millis(150),
            write: Duration::from_millis(150),
            read: Duration::from_millis(120),
            idle: Duration::from_secs(5),
        });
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
    async fn test_anchor_and_broadcast_fails_closed_without_quorum_using_peer_pool() {
        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let kp3 = MlDsa65KeyPair::generate();
        let kp4 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("quorum-1".to_string(), kp1.public.clone());
        validators.insert("quorum-2".to_string(), kp2.public.clone());
        validators.insert("quorum-3".to_string(), kp3.public.clone());
        validators.insert("quorum-4".to_string(), kp4.public.clone());

        let timeouts = P2pTimeouts {
            connect: Duration::from_millis(200),
            handshake: Duration::from_millis(200),
            write: Duration::from_millis(200),
            read: Duration::from_millis(200),
            idle: Duration::from_secs(5),
        };

        let n1 =
            MysticetiConsensusEngine::with_validators("quorum-1".into(), kp1, validators.clone())
                .unwrap()
                .with_p2p_timeouts(timeouts);
        let n2 =
            MysticetiConsensusEngine::with_validators("quorum-2".into(), kp2, validators.clone())
                .unwrap()
                .with_p2p_timeouts(timeouts);
        let n3 =
            MysticetiConsensusEngine::with_validators("quorum-3".into(), kp3, validators.clone())
                .unwrap()
                .with_p2p_timeouts(timeouts);
        let n4 = MysticetiConsensusEngine::with_validators("quorum-4".into(), kp4, validators)
            .unwrap()
            .with_p2p_timeouts(timeouts);

        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);
        for node in [&n1, &n2, &n3, &n4] {
            node.add_trusted_afir_key(afir_pk.clone()).unwrap();
        }

        let (addr1, h1) = n1
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr2, h2) = n2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr3, h3) = n3
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr4, h4) = n4
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let ep1 = PeerEndpoint {
            node_id: "quorum-1".into(),
            addr: addr1,
            pubkey: n1.public_key_bytes(),
        };
        for peer in [&n2, &n3, &n4] {
            peer.add_peer(ep1.clone()).unwrap();
        }
        n1.add_peer(PeerEndpoint {
            node_id: "quorum-2".into(),
            addr: addr2,
            pubkey: n2.public_key_bytes(),
        })
        .unwrap();
        n1.add_peer(PeerEndpoint {
            node_id: "quorum-3".into(),
            addr: addr3,
            pubkey: n3.public_key_bytes(),
        })
        .unwrap();
        n1.add_peer(PeerEndpoint {
            node_id: "quorum-4".into(),
            addr: addr4,
            pubkey: n4.public_key_bytes(),
        })
        .unwrap();

        let client_sk = SigningKey::generate(&mut OsRng);
        n1.allow_client(client_sk.verifying_key().to_bytes());
        let now = MysticetiConsensusEngine::now_unix_secs();

        // 1. Com todos os 3 peers ativos, SubmitAfirAnchor atinge quórum (>=2 acks) e popula o PeerConnectionPool.
        let receipt_ok = afir_signer
            .issue_receipt(
                "sess-quorum-ok",
                1,
                now,
                [0x41; 16],
                "bafk2-weights-quorum",
                arkhe_core::hash_blake3(b"in-quorum-ok"),
                arkhe_core::hash_blake3(b"out-quorum-ok"),
                arkhe_core::hash_blake3(b"root-quorum-ok"),
            )
            .unwrap();
        let ok_resp: HyperspaceResponse = send_authenticated_request(
            addr1,
            Some(n1.public_key_bytes()),
            "client-quorum",
            &client_sk,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt_ok),
            },
        )
        .await
        .unwrap();
        match ok_resp {
            HyperspaceResponse::Anchored { peer_acks, .. } => {
                assert!(
                    peer_acks >= 2,
                    "quórum de 3 peers exige >= 2 acks, obtido {peer_acks}"
                );
            }
            other => panic!("esperava Anchored com quórum saudável, obteve {other:?}"),
        }

        let peer2_key = PeerPoolKey {
            pubkey: n2.public_key_bytes(),
            addr: addr2,
        };
        let peer3_key = PeerPoolKey {
            pubkey: n3.public_key_bytes(),
            addr: addr3,
        };
        let peer4_key = PeerPoolKey {
            pubkey: n4.public_key_bytes(),
            addr: addr4,
        };
        let pooled_count = usize::from(n1.peer_pool().has_cached_stream(&peer2_key).await)
            + usize::from(n1.peer_pool().has_cached_stream(&peer3_key).await)
            + usize::from(n1.peer_pool().has_cached_stream(&peer4_key).await);
        assert!(
            pooled_count >= 2,
            "anchor_and_broadcast deve reutilizar PeerConnectionPool (conexões em cache: {pooled_count})"
        );

        // 2. Derruba a maioria dos peers (quorum-3 e quorum-4) e limpa conexões cacheadas deles;
        // com apenas 1 peer de 3 ativo (< 2 necessários), SubmitAfirAnchor deve falhar fechado (Rejected).
        h3.abort();
        h4.abort();
        let _ = h3.await;
        let _ = h4.await;
        n1.peer_pool().evict(&peer3_key).await;
        n1.peer_pool().evict(&peer4_key).await;

        let receipt_no_quorum = afir_signer
            .issue_receipt(
                "sess-quorum-fail",
                2,
                now,
                [0x42; 16],
                "bafk2-weights-quorum",
                arkhe_core::hash_blake3(b"in-quorum-fail"),
                arkhe_core::hash_blake3(b"out-quorum-fail"),
                arkhe_core::hash_blake3(b"root-quorum-fail"),
            )
            .unwrap();
        let rejected_resp: HyperspaceResponse = send_authenticated_request(
            addr1,
            Some(n1.public_key_bytes()),
            "client-quorum",
            &client_sk,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt_no_quorum),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(rejected_resp, HyperspaceResponse::Rejected { .. }),
            "sem quórum de peers, anchor_and_broadcast deve retornar Rejected e nunca Anchored com zero/sub-quórum acks: {rejected_resp:?}"
        );

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn test_slowloris_idle_connections_do_not_starve_authenticated_submitter() {
        use std::net::Ipv4Addr;
        use tokio::net::TcpSocket;

        let timeouts = P2pTimeouts {
            connect: Duration::from_secs(2),
            handshake: Duration::from_millis(400),
            write: Duration::from_secs(2),
            read: Duration::from_secs(2),
            idle: Duration::from_secs(30),
        };
        let engine = MysticetiConsensusEngine::new("node-slowloris".into())
            .with_p2p_timeouts(timeouts)
            .with_connection_limits(64, 8);

        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();
        let afir_signer = AfirSigner::new(afir_kp);

        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");

        // Abre 20 conexões TCP ociosas simultâneas de 127.0.0.1 (acima dos 16 slots do worker_pool).
        let mut slowloris_sockets = Vec::with_capacity(20);
        for _ in 0..20 {
            if let Ok(stream) = TcpStream::connect(addr).await {
                slowloris_sockets.push(stream);
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert_eq!(
            engine.worker_pool.available_permits(),
            engine.worker_pool.max_concurrency(),
            "conexões TCP ociosas nunca podem reter permits do worker_pool"
        );
        let active_attacker = engine
            .ip_connections
            .active_for_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(
            active_attacker <= 8,
            "limite por IP deve conter rajada Slowloris em <= 8 sockets simultâneos, obtido {active_attacker}"
        );

        // Submitter autenticado em IP distinto (127.0.0.2 no loopback) conclui QueryStatus e
        // SubmitAfirAnchor dentro do SLA mesmo com as 20 conexões ociosas abertas.
        let sla_start = Instant::now();
        let submitter_socket = TcpSocket::new_v4().unwrap();
        submitter_socket
            .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0))
            .unwrap();
        let mut submitter_stream = submitter_socket.connect(addr).await.unwrap();
        let now = MysticetiConsensusEngine::now_unix_secs();

        let status_frame = sign_frame(
            "auth-client",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap(),
            now,
        );
        let status_resp: HyperspaceResponse = send_signed_frame_on_stream(
            &mut submitter_stream,
            &status_frame,
            Some(engine.public_key_bytes()),
            timeouts,
        )
        .await
        .expect("QueryStatus autenticado deve concluir sob Slowloris");
        assert!(
            matches!(status_resp, HyperspaceResponse::Status { ref node_id, .. } if node_id == "node-slowloris"),
            "esperado Status, obtido {status_resp:?}"
        );

        let receipt = afir_signer
            .issue_receipt(
                "sess-slowloris",
                1,
                now,
                [0x77; 16],
                "bafk2-weights-slowloris",
                arkhe_core::hash_blake3(b"in-slowloris"),
                arkhe_core::hash_blake3(b"out-slowloris"),
                arkhe_core::hash_blake3(b"root-slowloris"),
            )
            .unwrap();
        let anchor_frame = sign_frame(
            "auth-client",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt),
            })
            .unwrap(),
            now,
        );
        let anchor_resp: HyperspaceResponse = send_signed_frame_on_stream(
            &mut submitter_stream,
            &anchor_frame,
            Some(engine.public_key_bytes()),
            timeouts,
        )
        .await
        .expect("SubmitAfirAnchor autenticado deve concluir sob Slowloris");
        assert!(
            matches!(anchor_resp, HyperspaceResponse::Anchored { round: 1, .. }),
            "esperado Anchored(round=1), obtido {anchor_resp:?}"
        );
        assert!(
            sla_start.elapsed() < Duration::from_secs(2),
            "submitter autenticado excedeu SLA sob Slowloris: {:?}",
            sla_start.elapsed()
        );
        assert_eq!(
            engine.worker_pool.available_permits(),
            engine.worker_pool.max_concurrency(),
            "permit do worker_pool deve ser liberado após processar cada frame"
        );

        // Após o timeout de handshake (400ms), as conexões ociosas de 127.0.0.1 são encerradas e liberadas pelo RAII.
        assert!(
            wait_until(Duration::from_secs(2), || {
                engine
                    .ip_connections
                    .active_for_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    == 0
            })
            .await,
            "conexões anônimas ociosas devem expirar no timeout curto de handshake"
        );

        drop(slowloris_sockets);
        drop(submitter_stream);
        handle.abort();
    }

    #[tokio::test]
    async fn test_unauthenticated_oversized_frame_rejected_before_4mib_alloc() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let engine = MysticetiConsensusEngine::new("node-prealloc".into());
        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");

        let mut anon_stream = TcpStream::connect(addr).await.unwrap();
        // Envia apenas o cabeçalho de 4 bytes anunciando 4 MiB (> MAX_UNAUTHENTICATED_FRAME_BYTES)
        // sem enviar corpo: se não houver checagem pré-alocação, o servidor alocaria 4 MiB e ficaria bloqueado.
        let oversized_len = (MAX_P2P_FRAME_BYTES as u32).to_be_bytes();
        anon_stream.write_all(&oversized_len).await.unwrap();
        anon_stream.flush().await.unwrap();

        let mut probe = [0u8; 16];
        let read_res = tokio::time::timeout(
            Duration::from_millis(500),
            anon_stream.read(&mut probe),
        )
        .await
        .expect(
            "servidor deve fechar imediatamente socket anônimo com frame acima do teto pré-auth",
        );
        match read_res {
            Ok(0) => {}
            Err(io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) => {}
            other => panic!("esperado fechamento imediato do socket anônimo, obtido {other:?}"),
        }

        assert_eq!(
            engine.worker_pool.available_permits(),
            engine.worker_pool.max_concurrency(),
            "frame anônimo rejeitado antes da alocação não pode consumir worker_pool"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_restart_preserves_block_keypair_and_prunes_expired_replay_entries() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-hyperspace-restart-keystore-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("hyperspace_keystore.db");

        let client_sk = SigningKey::generate(&mut OsRng);
        let client_pk = client_sk.verifying_key().to_bytes();
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);
        let now = MysticetiConsensusEngine::now_unix_secs();

        let original_block_pk = {
            let engine1 = MysticetiConsensusEngine::open("node-keystore-1".into(), &state_path)
                .expect("abrir motor inicial com SQLite WAL");
            engine1.allow_client(client_pk);
            engine1.add_trusted_afir_key(afir_pk.clone()).unwrap();

            let receipt1 = afir_signer
                .issue_receipt(
                    "sess-ks-1",
                    1,
                    now,
                    [0x81; 16],
                    "bafk2-weights-ks",
                    arkhe_core::hash_blake3(b"in-ks-1"),
                    arkhe_core::hash_blake3(b"out-ks-1"),
                    arkhe_core::hash_blake3(b"root-ks-1"),
                )
                .unwrap();
            let frame1 = sign_frame(
                "client-ks",
                &client_sk,
                serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                    receipt: Box::new(receipt1),
                })
                .unwrap(),
                now,
            );
            let resp1 = engine1.process_authenticated_frame(&frame1, now).await;
            assert!(
                matches!(resp1, HyperspaceResponse::Anchored { round: 1, .. }),
                "primeiro bloco antes do restart deve ser ancorado: {resp1:?}"
            );
            engine1.block_public_key().clone()
        };

        // Injeta uma entrada expirada em replay_entries diretamente no SQLite WAL.
        let expired_msg_id = [0xEE; 32];
        {
            let store = SqliteConsensusStateStore::open(&state_path).unwrap();
            store
                .record_replay_entry(client_pk, expired_msg_id, now.saturating_sub(3_600))
                .unwrap();
        }

        // Reabre no mesmo SQLite WAL: deve preservar block_keypair, inserir novo bloco sem UntrustedValidator
        // e podar a entrada expirada de replay_entries.
        {
            let engine2 = MysticetiConsensusEngine::open("node-keystore-1".into(), &state_path)
                .expect("reabrir motor no mesmo SQLite WAL");
            assert_eq!(
                engine2.block_public_key(),
                &original_block_pk,
                "block_keypair ML-DSA-65 deve ser preservado entre reinicializações"
            );

            engine2.allow_client(client_pk);
            engine2.add_trusted_afir_key(afir_pk).unwrap();

            let receipt2 = afir_signer
                .issue_receipt(
                    "sess-ks-2",
                    2,
                    now,
                    [0x82; 16],
                    "bafk2-weights-ks",
                    arkhe_core::hash_blake3(b"in-ks-2"),
                    arkhe_core::hash_blake3(b"out-ks-2"),
                    arkhe_core::hash_blake3(b"root-ks-2"),
                )
                .unwrap();
            let frame2 = sign_frame(
                "client-ks",
                &client_sk,
                serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                    receipt: Box::new(receipt2),
                })
                .unwrap(),
                now,
            );
            let resp2 = engine2.process_authenticated_frame(&frame2, now).await;
            assert!(
                matches!(resp2, HyperspaceResponse::Anchored { round: 2, .. }),
                "novo bloco pós-restart deve ser inserido sem erro UntrustedValidator: {resp2:?}"
            );
        }

        let store_after = SqliteConsensusStateStore::open(&state_path).unwrap();
        let snap_after = store_after.load_snapshot().unwrap();
        assert!(
            !snap_after
                .replay_entries
                .iter()
                .any(|(_, msg_id, _)| *msg_id == expired_msg_id),
            "entrada expirada em replay_entries deve ter sido podada no boot"
        );
        assert!(
            snap_after.replay_entries.len() >= 2,
            "entradas válidas dentro da janela de replay devem ser preservadas"
        );

        // Validação fail-closed: se dag_committee divergir da chave persistida em node_identity, boot falha.
        let rogue_kp = MlDsa65KeyPair::generate();
        let mut tampered_committee = BTreeMap::new();
        tampered_committee.insert("node-keystore-1".to_string(), rogue_kp.public);
        store_after.save_committee(&tampered_committee).unwrap();
        let mismatch_err = MysticetiConsensusEngine::open("node-keystore-1".into(), &state_path);
        assert!(
            matches!(mismatch_err, Err(ConsensusStateError::Persistence(_))),
            "divergência entre node_identity e dag_committee deve falhar fechado no boot"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
