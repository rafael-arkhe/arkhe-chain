use crate::health::HyperspaceHealthMonitor;
use crate::p2p::{
    read_frame, sign_frame, write_frame, AfirReplaySnapshot, AnchorPayload, HyperspaceMessage,
    HyperspaceResponse, P2pError, SignedP2pFrame,
};
use arkhe_afir::AfirVerifier;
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
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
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
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    submitter_acl: SubmitterAcl,
    rate_limiter: TokenBucketRateLimiter<[u8; 32]>,
    worker_pool: BoundedWorkerPool,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    gateway_policy: GatewayTrustPolicy,
    admitted_proposals: Arc<Mutex<HashMap<Digest32, SelfImprovementProposal>>>,
    state_store: Arc<dyn ConsensusStateStore>,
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
        let snapshot = state_store.load_snapshot()?;
        let guard_policy = P2pGuardPolicy::default();
        let committee = if let Some(explicit) = validators {
            state_store.save_committee(&explicit)?;
            explicit
        } else if !snapshot.committee.is_empty() {
            snapshot.committee
        } else {
            let block_keypair = MlDsa65KeyPair::generate();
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

        let mut replay_guard = AfirReplayGuard::new(replay_policy);
        for (sender, msg_id, ts) in snapshot.replay_entries {
            let _ = replay_guard.validate_and_record(sender, msg_id, ts, ts);
        }

        Ok(Self {
            node_id,
            signing_key: Arc::new(signing_key),
            peers: Arc::new(Mutex::new(Vec::new())),
            submitter_acl: SubmitterAcl::empty(),
            rate_limiter: TokenBucketRateLimiter::from_policy(&guard_policy),
            worker_pool: BoundedWorkerPool::from_policy(&guard_policy),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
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

    /// Initializes the consensus engine with pinned L1 validators and empty fail-closed policies.
    pub fn with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let dag = MysticetiDagState::from_committee(validators.clone())?;
        let store = Arc::new(
            SqliteConsensusStateStore::in_memory().map_err(|_| ConsensusError::InvalidCommittee)?,
        );
        let _ = store.save_committee(&validators);
        let mut engine = Self::new(node_id);
        engine.dag = Arc::new(Mutex::new(dag));
        engine.state_store = store;
        Ok(engine)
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

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = read_frame(&mut stream).await?;
        let now = Self::now_unix_secs();
        let response = self.process_authenticated_frame(&frame, now);
        let payload = serde_json::to_vec(&response)?;
        let resp_frame = sign_frame(&self.node_id, &self.signing_key, payload, now);
        write_frame(&mut stream, &resp_frame).await
    }

    pub fn process_authenticated_frame(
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
            HyperspaceMessage::SubmitAfirAnchor { .. } => {
                if let Err(err) =
                    self.validate_submitter_frame(frame, frame.timestamp_secs, now_secs)
                {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    HyperspaceResponse::Rejected {
                        reason: "submissão direta de âncora AFiR desabilitada (fail-closed): envie um DagBlockBroadcast assinado por validador do comitê".into(),
                    }
                }
            }
            HyperspaceMessage::SubmitMmrAnchor { .. } => {
                if let Err(err) =
                    self.validate_submitter_frame(frame, frame.timestamp_secs, now_secs)
                {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    HyperspaceResponse::Rejected {
                        reason: "submissão direta de âncora MMR desabilitada (fail-closed): envie um DagBlockBroadcast assinado por validador do comitê".into(),
                    }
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
                        Ok(serialized_anchor) => {
                            let expected_digest = arkhe_core::hash_blake3(&serialized_anchor);
                            if block.payload_digest != expected_digest {
                                HyperspaceResponse::Rejected {
                                    reason: "payload_digest do DagBlock não corresponde ao AnchorPayload serializado".into(),
                                }
                            } else {
                                let afir_root_result = match &anchor {
                                    AnchorPayload::AfirReceipt(receipt) => match self
                                        .trusted_afir_keys
                                        .lock()
                                        .map_err(|_| {
                                            ConsensusAdmissionError::LockPoisoned(
                                                "trusted_afir_keys",
                                            )
                                        }) {
                                        Ok(trusted_keys) => AfirVerifier::verify_with_trusted_keys(
                                            receipt,
                                            &trusted_keys,
                                        )
                                        .map(|()| receipt.inference_root)
                                        .map_err(|err| {
                                            format!(
                                                "recibo AFiR inválido no DagBlockBroadcast: {err}"
                                            )
                                        }),
                                        Err(err) => Err(err.to_string()),
                                    },
                                    AnchorPayload::MmrRoot(_) => Err(
                                        "AnchorPayload::MmrRoot rejeitado (fail-closed): MmrAnchorCommitment não possui assinatura criptográfica verificável".into(),
                                    ),
                                };

                                match afir_root_result {
                                    Err(reason) => HyperspaceResponse::Rejected { reason },
                                    Ok(inference_root) => {
                                        let block_hash = block.block_hash;
                                        let round = block.round;
                                        match self.dag.lock().map_err(|_| {
                                            ConsensusAdmissionError::LockPoisoned("dag")
                                        }) {
                                            Ok(mut dag) => match dag.insert_block(block.clone()) {
                                                Ok(()) => {
                                                    if let Err(err) =
                                                        self.state_store.append_dag_block(&block)
                                                    {
                                                        HyperspaceResponse::Rejected {
                                                            reason: err.to_string(),
                                                        }
                                                    } else if let Err(err) =
                                                        self.state_store.put_anchored_afir_root(
                                                            inference_root,
                                                            block_hash,
                                                        )
                                                    {
                                                        HyperspaceResponse::Rejected {
                                                            reason: err.to_string(),
                                                        }
                                                    } else {
                                                        match self
                                                            .anchored_afir_roots
                                                            .lock()
                                                            .map_err(|_| {
                                                                ConsensusAdmissionError::LockPoisoned(
                                                                    "anchored_afir_roots",
                                                                )
                                                            }) {
                                                            Ok(mut roots) => {
                                                                roots.insert(
                                                                    inference_root,
                                                                    block_hash,
                                                                );
                                                                HyperspaceResponse::Ack {
                                                                    block_hash,
                                                                    round,
                                                                }
                                                            }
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
                            Ok((stream, _remote)) => {
                                health.beat();
                                let conn_engine = engine.clone();
                                let _ = engine.worker_pool.try_spawn(async move {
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
    use crate::p2p::{send_authenticated_request, AnchorPayload, MmrAnchorCommitment};
    use arkhe_afir::{AfirReceipt, AfirSigner};
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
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
        let validator_kp = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("val-1".to_string(), validator_kp.public.clone());
        let engine = MysticetiConsensusEngine::with_validators("node-1".into(), validators)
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

    #[test]
    fn test_submit_afir_and_mmr_anchors_fail_closed_without_fabricated_receipts() {
        let engine = MysticetiConsensusEngine::new("node-1".into());
        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());

        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();
        let receipt = make_afir_receipt(afir_kp, "sess-legacy", 1, 0x11, b"legacy-afir-root");
        let afir_root = receipt.inference_root;

        let afir_msg = HyperspaceMessage::SubmitAfirAnchor {
            receipt: Box::new(receipt),
        };
        let afir_frame = sign_frame(
            "client-1",
            &client_sk,
            serde_json::to_vec(&afir_msg).unwrap(),
            1_700_000_000,
        );
        let afir_resp = engine.process_authenticated_frame(&afir_frame, 1_700_000_000);
        assert!(
            matches!(afir_resp, HyperspaceResponse::Rejected { .. }),
            "SubmitAfirAnchor deve falhar fechado em vez de fabricar Anchored: {afir_resp:?}"
        );
        assert!(
            !engine.is_afir_root_anchored(&afir_root).unwrap(),
            "SubmitAfirAnchor não pode marcar raiz AFiR como ancorada sem inserção no DAG"
        );

        let mmr_root = arkhe_core::hash_blake3(b"legacy-mmr-peak");
        let mmr_msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment {
                device_id: "dev-legacy".into(),
                checkpoint_seq: 1,
                bagged_peak_hash: mmr_root,
                total_leaves: 8,
            },
        };
        let mmr_frame = sign_frame(
            "client-1",
            &client_sk,
            serde_json::to_vec(&mmr_msg).unwrap(),
            1_700_000_000,
        );
        let mmr_resp = engine.process_authenticated_frame(&mmr_frame, 1_700_000_000);
        assert!(
            matches!(mmr_resp, HyperspaceResponse::Rejected { .. }),
            "SubmitMmrAnchor deve falhar fechado em vez de fabricar Anchored: {mmr_resp:?}"
        );
        assert!(
            !engine.is_mmr_root_anchored(&mmr_root).unwrap(),
            "SubmitMmrAnchor não pode marcar raiz MMR como ancorada sem inserção no DAG"
        );
    }

    #[test]
    fn test_dag_block_broadcast_verifies_anchor_payload_and_trusted_afir_keys() {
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
        let untrusted_resp = engine.process_authenticated_frame(&untrusted_frame, now);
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
        let mismatch_resp = engine.process_authenticated_frame(&mismatch_frame, now);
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
        let mmr_resp = engine.process_authenticated_frame(&mmr_frame, now);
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
        let valid_resp = engine.process_authenticated_frame(&valid_frame, now);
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

    #[test]
    fn test_submitter_frame_rejects_expired_signed_timestamp() {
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

        let resp = engine.process_authenticated_frame(&frame, now_secs);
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

    #[test]
    fn test_submitter_acl_fails_closed_when_empty_and_enforces_replay_guard() {
        let validator_kp = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("val-1".to_string(), validator_kp.public.clone());
        let engine = MysticetiConsensusEngine::with_validators("node-1".into(), validators)
            .expect("comitê válido");

        let afir_kp = MlDsa65KeyPair::generate();
        engine.add_trusted_afir_key(afir_kp.public.clone()).unwrap();
        let receipt = make_afir_receipt(afir_kp, "sess-acl", 1, 0x41, b"acl-afir-root");
        let afir_root = receipt.inference_root;
        let anchor = AnchorPayload::AfirReceipt(Box::new(receipt));
        let anchor_bytes = serde_json::to_vec(&anchor).unwrap();
        let block = DagBlock::new_signed(1, "val-1".into(), vec![], &anchor_bytes, &validator_kp);
        let expected_block_hash = block.block_hash;

        let peer_sk = SigningKey::generate(&mut OsRng);
        let peer_pk = peer_sk.verifying_key().to_bytes();

        // 1. ACL vazia falha fechada (rejeita todos os remetentes)
        assert!(!engine.is_authorized_submitter(&peer_pk));

        let msg = HyperspaceMessage::DagBlockBroadcast {
            block,
            anchor,
            replay_snapshot: AfirReplaySnapshot::default(),
        };
        let payload = serde_json::to_vec(&msg).unwrap();
        let frame = sign_frame("val-1", &peer_sk, payload, 1_700_000_000);

        let unauth_resp = engine.process_authenticated_frame(&frame, 1_700_000_000);
        assert!(matches!(unauth_resp, HyperspaceResponse::Rejected { .. }));
        assert!(!engine.is_afir_root_anchored(&afir_root).unwrap());

        // 2. Autorizar peer explicitamente -> primeira submissão de DagBlockBroadcast sucede
        engine
            .add_peer(PeerEndpoint {
                node_id: "val-1".into(),
                addr: "127.0.0.1:9001".parse().unwrap(),
                pubkey: peer_pk,
            })
            .unwrap();
        assert!(engine.is_authorized_submitter(&peer_pk));

        let ok_resp = engine.process_authenticated_frame(&frame, 1_700_000_000);
        assert!(matches!(
            ok_resp,
            HyperspaceResponse::Ack { block_hash, round: 1 } if block_hash == expected_block_hash
        ));
        assert!(engine.is_afir_root_anchored(&afir_root).unwrap());

        // 3. Replay do mesmo frame é rejeitado pela AfirReplayGuard
        let replay_resp = engine.process_authenticated_frame(&frame, 1_700_000_001);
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
}
