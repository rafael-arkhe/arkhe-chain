use crate::health::HyperspaceHealthMonitor;
use crate::p2p::{
    read_frame, sign_frame, write_frame, AfirReplaySnapshot, HyperspaceMessage, HyperspaceResponse,
    P2pError, SignedP2pFrame,
};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, ProposalScope,
    RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use arkhe_p2p_guard::{
    AfirReplayGuard, AfirReplayPolicy, BoundedWorkerPool, P2pGuardPolicy, ReplayError,
    SubmitterAcl, TokenBucketRateLimiter,
};
use ed25519_dalek::SigningKey;
use opentelemetry::KeyValue;
use rand::rngs::OsRng;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

const SUBMITTER_REPLAY_DOMAIN: &[u8] = b"ARKHE-HYPERSPACE-SUBMITTER-V1";
const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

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
pub enum ConsensusStoreError {
    #[error("mutex do armazenamento de consenso envenenado")]
    LockPoisoned,
    #[error("falha de persistência SQLite WAL do consenso: {0}")]
    Persistence(String),
    #[error("falha de serialização do estado de consenso: {0}")]
    Serialization(String),
}

/// Instantâneo de estado recuperado do armazenamento durável de consenso Mysticeti.
#[derive(Clone, Debug, Default)]
pub struct RecoveredConsensusState {
    pub validators: BTreeMap<String, MlDsa65PublicKey>,
    pub dag_blocks: Vec<arkhe_hyperspace_sdk::DagBlock>,
    pub replay_entries: Vec<([u8; 32], [u8; 32], u64)>,
    pub anchored_afir_roots: HashMap<Digest32, Digest32>,
    pub anchored_mmr_roots: HashMap<Digest32, Digest32>,
    pub admitted_proposals: HashMap<Digest32, SelfImprovementProposal>,
}

/// Contrato de persistência durável para DAG, guarda de replay, âncoras e propostas admitidas.
pub trait ConsensusStateStore: Send + Sync {
    fn save_validators(
        &self,
        validators: &BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<(), ConsensusStoreError>;
    fn persist_dag_block(
        &self,
        block: &arkhe_hyperspace_sdk::DagBlock,
    ) -> Result<(), ConsensusStoreError>;
    fn persist_replay_entry(
        &self,
        sender: [u8; 32],
        message_id: [u8; 32],
        timestamp_secs: u64,
    ) -> Result<(), ConsensusStoreError>;
    fn persist_afir_anchor(
        &self,
        inference_root: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStoreError>;
    fn persist_mmr_anchor(
        &self,
        bagged_peak_hash: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStoreError>;
    fn persist_admitted_proposal(
        &self,
        proposal: &SelfImprovementProposal,
    ) -> Result<(), ConsensusStoreError>;
    fn load_state(&self) -> Result<RecoveredConsensusState, ConsensusStoreError>;
    fn is_healthy(&self) -> bool;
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
    #[error("estado interno de consenso indisponível (mutex envenenado)")]
    LockPoisoned,
    #[error("falha de persistência do estado de consenso: {0}")]
    Persistence(#[from] ConsensusStoreError),
}

/// Authenticated peer endpoint in the Mysticeti DAG cluster.
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Armazenamento durável de estado de consenso Mysticeti em SQLite WAL
/// (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`).
#[derive(Clone)]
pub struct SqliteConsensusStateStore {
    path: Option<PathBuf>,
    conn: Arc<Mutex<Connection>>,
}

impl SqliteConsensusStateStore {
    /// Abre (ou cria) o banco SQLite WAL de estado de consenso em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsensusStoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Cria um armazenamento SQLite em memória (para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ConsensusStoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ConsensusStoreError> {
        conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
            .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS consensus_validators (
                validator_id TEXT PRIMARY KEY,
                pubkey_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consensus_dag_blocks (
                block_hash TEXT PRIMARY KEY,
                round INTEGER NOT NULL,
                block_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consensus_replay_guard (
                sender_hex TEXT NOT NULL,
                message_id_hex TEXT NOT NULL,
                timestamp_secs INTEGER NOT NULL,
                PRIMARY KEY (sender_hex, message_id_hex)
            );
            CREATE TABLE IF NOT EXISTS consensus_afir_anchors (
                inference_root TEXT PRIMARY KEY,
                block_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consensus_mmr_anchors (
                bagged_peak_hash TEXT PRIMARY KEY,
                block_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consensus_admitted_proposals (
                proposal_id TEXT PRIMARY KEY,
                proposal_json TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn decode_hex_array_32(hex_str: &str) -> Result<[u8; 32], ConsensusStoreError> {
    let raw = hex::decode(hex_str)
        .map_err(|e| ConsensusStoreError::Serialization(format!("hex inválido: {e}")))?;
    raw.try_into()
        .map_err(|_| ConsensusStoreError::Serialization("comprimento esperado de 32 bytes".into()))
}

impl ConsensusStateStore for SqliteConsensusStateStore {
    fn save_validators(
        &self,
        validators: &BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<(), ConsensusStoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        let tx = conn
            .transaction()
            .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        for (id, pk) in validators {
            let pk_json = serde_json::to_string(pk)
                .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
            tx.execute(
                "INSERT OR REPLACE INTO consensus_validators (validator_id, pubkey_json) VALUES (?1, ?2)",
                params![id, pk_json],
            )
            .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_dag_block(
        &self,
        block: &arkhe_hyperspace_sdk::DagBlock,
    ) -> Result<(), ConsensusStoreError> {
        let block_hash = hex::encode(block.block_hash.as_bytes());
        let block_json = serde_json::to_string(block)
            .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR IGNORE INTO consensus_dag_blocks (block_hash, round, block_json) VALUES (?1, ?2, ?3)",
            params![block_hash, block.round as i64, block_json],
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_replay_entry(
        &self,
        sender: [u8; 32],
        message_id: [u8; 32],
        timestamp_secs: u64,
    ) -> Result<(), ConsensusStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR IGNORE INTO consensus_replay_guard (sender_hex, message_id_hex, timestamp_secs) VALUES (?1, ?2, ?3)",
            params![hex::encode(sender), hex::encode(message_id), timestamp_secs as i64],
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_afir_anchor(
        &self,
        inference_root: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO consensus_afir_anchors (inference_root, block_hash) VALUES (?1, ?2)",
            params![hex::encode(inference_root.as_bytes()), hex::encode(block_hash.as_bytes())],
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_mmr_anchor(
        &self,
        bagged_peak_hash: Digest32,
        block_hash: Digest32,
    ) -> Result<(), ConsensusStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO consensus_mmr_anchors (bagged_peak_hash, block_hash) VALUES (?1, ?2)",
            params![hex::encode(bagged_peak_hash.as_bytes()), hex::encode(block_hash.as_bytes())],
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn persist_admitted_proposal(
        &self,
        proposal: &SelfImprovementProposal,
    ) -> Result<(), ConsensusStoreError> {
        let proposal_id = hex::encode(proposal.proposal_id.as_bytes());
        let proposal_json = serde_json::to_string(proposal)
            .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO consensus_admitted_proposals (proposal_id, proposal_json) VALUES (?1, ?2)",
            params![proposal_id, proposal_json],
        )
        .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn load_state(&self) -> Result<RecoveredConsensusState, ConsensusStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        let mut state = RecoveredConsensusState::default();

        {
            let mut stmt = conn
                .prepare("SELECT validator_id, pubkey_json FROM consensus_validators")
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let (id, pk_json) =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                let pk: MlDsa65PublicKey = serde_json::from_str(&pk_json)
                    .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
                state.validators.insert(id, pk);
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT block_json FROM consensus_dag_blocks ORDER BY round ASC, block_hash ASC",
                )
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let block_json =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                let block: arkhe_hyperspace_sdk::DagBlock = serde_json::from_str(&block_json)
                    .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
                state.dag_blocks.push(block);
            }
        }

        {
            let mut stmt = conn
                .prepare(
                    "SELECT sender_hex, message_id_hex, timestamp_secs FROM consensus_replay_guard ORDER BY timestamp_secs ASC",
                )
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let (sender_hex, msg_hex, ts) =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                let sender = decode_hex_array_32(&sender_hex)?;
                let msg_id = decode_hex_array_32(&msg_hex)?;
                state
                    .replay_entries
                    .push((sender, msg_id, u64::try_from(ts).unwrap_or(0)));
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT inference_root, block_hash FROM consensus_afir_anchors")
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let (root_hex, bh_hex) =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                state.anchored_afir_roots.insert(
                    Digest32(decode_hex_array_32(&root_hex)?),
                    Digest32(decode_hex_array_32(&bh_hex)?),
                );
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT bagged_peak_hash, block_hash FROM consensus_mmr_anchors")
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let (root_hex, bh_hex) =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                state.anchored_mmr_roots.insert(
                    Digest32(decode_hex_array_32(&root_hex)?),
                    Digest32(decode_hex_array_32(&bh_hex)?),
                );
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT proposal_id, proposal_json FROM consensus_admitted_proposals")
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
            for row in rows {
                let (pid_hex, prop_json) =
                    row.map_err(|e| ConsensusStoreError::Persistence(e.to_string()))?;
                let proposal: SelfImprovementProposal = serde_json::from_str(&prop_json)
                    .map_err(|e| ConsensusStoreError::Serialization(e.to_string()))?;
                state
                    .admitted_proposals
                    .insert(Digest32(decode_hex_array_32(&pid_hex)?), proposal);
            }
        }

        Ok(state)
    }

    fn is_healthy(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .is_ok()
    }
}

/// Real Mysticeti DAG consensus engine with fail-closed P2P guard middleware
/// (`SubmitterAcl`, `TokenBucketRateLimiter`, `BoundedWorkerPool`, `AfirReplayGuard`)
/// and SQLite WAL persistence.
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
    /// backed by an in-memory SQLite state store (for ephemeral unit tests).
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, AfirReplayPolicy::default())
    }

    /// Abre (ou cria) o motor de consenso apoiado por persistência SQLite WAL em `db_path`,
    /// recuperando blocos DAG, guarda de replay, âncoras AFiR/MMR e propostas admitidas.
    pub fn open(node_id: String, db_path: impl AsRef<Path>) -> Result<Self, ConsensusStoreError> {
        let store = Arc::new(SqliteConsensusStateStore::open(db_path)?);
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_store(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            None,
            store,
        )
    }

    /// Abre (ou cria) o motor de consenso com comitê de validadores fixado e persistência SQLite WAL.
    pub fn open_with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
        db_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusStoreError> {
        let store = Arc::new(SqliteConsensusStateStore::open(db_path)?);
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_store(
            node_id,
            signing_key,
            AfirReplayPolicy::default(),
            Some(validators),
            store,
        )
    }

    /// Constrói o motor de consenso sobre qualquer implementação de [`ConsensusStateStore`],
    /// reidratando todo o estado persistido.
    pub fn from_store(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
        validators_override: Option<BTreeMap<String, MlDsa65PublicKey>>,
        state_store: Arc<dyn ConsensusStateStore>,
    ) -> Result<Self, ConsensusStoreError> {
        let recovered = state_store.load_state()?;
        let guard_policy = P2pGuardPolicy::default();

        let committee = if let Some(v) = validators_override {
            state_store.save_validators(&v)?;
            v
        } else if !recovered.validators.is_empty() {
            recovered.validators
        } else {
            let block_keypair = MlDsa65KeyPair::generate();
            let mut default_committee = BTreeMap::new();
            default_committee.insert(node_id.clone(), block_keypair.public.clone());
            state_store.save_validators(&default_committee)?;
            default_committee
        };

        let mut dag = MysticetiDagState::from_committee(committee)
            .unwrap_or_else(|_| MysticetiDagState::new());
        for block in recovered.dag_blocks {
            if let Err(err) = dag.insert_block(block) {
                tracing::warn!(
                    service = "hyperspace-node",
                    node_id = %node_id,
                    error = %err,
                    "Bloco DAG persistido ignorado durante recuperação WAL"
                );
            }
        }

        let mut replay_guard = AfirReplayGuard::new(replay_policy);
        for (sender, msg_id, ts) in recovered.replay_entries {
            replay_guard.restore_entry(sender, msg_id, ts);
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
            anchored_afir_roots: Arc::new(Mutex::new(recovered.anchored_afir_roots)),
            anchored_mmr_roots: Arc::new(Mutex::new(recovered.anchored_mmr_roots)),
            gateway_policy: GatewayTrustPolicy {
                trusted_gateways: Vec::new(),
                required_quorum: 0,
            },
            admitted_proposals: Arc::new(Mutex::new(recovered.admitted_proposals)),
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
                .expect("falha ao inicializar SqliteConsensusStateStore em memória"),
        );
        Self::from_store(node_id, signing_key, replay_policy, None, store)
            .expect("falha ao construir MysticetiConsensusEngine em memória")
    }

    /// Initializes the consensus engine with pinned L1 validators and empty fail-closed policies.
    pub fn with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let dag = MysticetiDagState::from_committee(validators.clone())?;
        let mut engine = Self::new(node_id);
        let _ = engine.state_store.save_validators(&validators);
        engine.dag = Arc::new(Mutex::new(dag));
        Ok(engine)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn add_peer(&self, peer: PeerEndpoint) {
        self.submitter_acl.allow_peer(peer.pubkey);
        if let Ok(mut peers) = self.peers.lock() {
            if !peers.iter().any(|p| p.pubkey == peer.pubkey) {
                peers.push(peer);
            }
        }
    }

    pub fn allow_client(&self, pubkey: [u8; 32]) {
        self.submitter_acl.allow_client(pubkey);
    }

    pub fn add_trusted_afir_key(&self, key: MlDsa65PublicKey) {
        if let Ok(mut keys) = self.trusted_afir_keys.lock() {
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }

    pub fn is_block_finalized(&self, block_hash: &Digest32) -> bool {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        self.dag
            .lock()
            .map(|dag| dag.is_finalized(block_hash))
            .unwrap_or(false)
    }

    pub fn is_afir_root_anchored(&self, inference_root: &Digest32) -> bool {
        self.anchored_afir_roots
            .lock()
            .map(|map| map.contains_key(inference_root))
            .unwrap_or(false)
    }

    pub fn is_mmr_root_anchored(&self, bagged_peak_hash: &Digest32) -> bool {
        self.anchored_mmr_roots
            .lock()
            .map(|map| map.contains_key(bagged_peak_hash))
            .unwrap_or(false)
    }

    pub fn current_round(&self) -> u64 {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        self.dag.lock().map(|dag| dag.get_round()).unwrap_or(0)
    }

    pub fn dag_block_count(&self) -> Result<usize, ConsensusStoreError> {
        let dag = self
            .dag
            .lock()
            .map_err(|_| ConsensusStoreError::LockPoisoned)?;
        Ok(dag.blocks.len())
    }

    pub fn replay_snapshot(&self) -> AfirReplaySnapshot {
        AfirReplaySnapshot {
            tracked_entries: self.replay_guard.lock().map(|g| g.len()).unwrap_or(0),
        }
    }

    /// Verifica se o estado DAG Mysticeti e o armazenamento WAL estão acessíveis (mutex não envenenado).
    pub fn is_dag_healthy(&self) -> bool {
        use arkhe_hyperspace_sdk::DagConsensusReader;
        self.state_store.is_healthy()
            && self
                .dag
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

    /// Envenena propositalmente o mutex do DAG para testes de segurança contra pânico.
    #[doc(hidden)]
    pub fn poison_dag_lock_for_test(&self) {
        let dag = Arc::clone(&self.dag);
        let _ = std::thread::spawn(move || {
            let _guard = dag.lock().unwrap();
            panic!("envenenamento intencional de mutex DAG em teste");
        })
        .join();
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
        {
            let mut guard = self
                .replay_guard
                .lock()
                .map_err(|_| ConsensusAdmissionError::LockPoisoned)?;
            guard.validate_and_record(frame.sender_pubkey, msg_id, timestamp_secs, now_secs)?;
        }
        self.state_store
            .persist_replay_entry(frame.sender_pubkey, msg_id, timestamp_secs)?;
        Ok(msg_id)
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = read_frame(&mut stream).await?;
        let now = Self::now_unix_secs();
        let response = self.process_authenticated_frame(&frame, now);
        let payload = serde_json::to_vec(&response)?;
        let resp_frame = sign_frame(&self.node_id, &self.signing_key, payload);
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
                    match (
                        self.dag.lock(),
                        self.anchored_afir_roots.lock(),
                        self.anchored_mmr_roots.lock(),
                    ) {
                        (Ok(dag), Ok(afir), Ok(mmr)) => {
                            use arkhe_hyperspace_sdk::DagConsensusReader;
                            HyperspaceResponse::Status {
                                node_id: self.node_id.clone(),
                                current_round: dag.get_round(),
                                finalized_blocks: dag.blocks.len(),
                                anchored_afir_roots: afir.len(),
                                anchored_mmr_roots: mmr.len(),
                            }
                        }
                        _ => HyperspaceResponse::Rejected {
                            reason: "estado interno de consenso indisponível (mutex envenenado)"
                                .into(),
                        },
                    }
                }
            }
            HyperspaceMessage::SubmitAfirAnchor { receipt } => {
                if let Err(err) = self.validate_submitter_frame(frame, now_secs, now_secs) {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    let root = receipt.inference_root;
                    let block_hash = arkhe_core::hash_blake3(root.as_bytes());
                    if let Err(err) = self.state_store.persist_afir_anchor(root, block_hash) {
                        HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        }
                    } else if let Ok(mut roots) = self.anchored_afir_roots.lock() {
                        roots.insert(root, block_hash);
                        HyperspaceResponse::Anchored {
                            block_hash,
                            round: self.current_round(),
                            peer_acks: 0,
                        }
                    } else {
                        HyperspaceResponse::Rejected {
                            reason: "estado interno de âncoras AFiR envenenado".into(),
                        }
                    }
                }
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                if let Err(err) = self.validate_submitter_frame(frame, now_secs, now_secs) {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    let root = commitment.bagged_peak_hash;
                    let block_hash = arkhe_core::hash_blake3(root.as_bytes());
                    if let Err(err) = self.state_store.persist_mmr_anchor(root, block_hash) {
                        HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        }
                    } else if let Ok(mut roots) = self.anchored_mmr_roots.lock() {
                        roots.insert(root, block_hash);
                        HyperspaceResponse::Anchored {
                            block_hash,
                            round: self.current_round(),
                            peer_acks: 0,
                        }
                    } else {
                        HyperspaceResponse::Rejected {
                            reason: "estado interno de âncoras MMR envenenado".into(),
                        }
                    }
                }
            }
            HyperspaceMessage::DagBlockBroadcast { block, .. } => {
                if !self.is_authorized_peer(&frame.sender_pubkey) {
                    HyperspaceResponse::Rejected {
                        reason: "unauthorized peer".into(),
                    }
                } else if let Err(err) = self.validate_submitter_frame(frame, now_secs, now_secs) {
                    HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    }
                } else {
                    let block_hash = block.block_hash;
                    let round = block.round;
                    let block_for_wal = block.clone();
                    match self.dag.lock() {
                        Ok(mut dag) => match dag.insert_block(block) {
                            Ok(()) => match self.state_store.persist_dag_block(&block_for_wal) {
                                Ok(()) => HyperspaceResponse::Ack { block_hash, round },
                                Err(err) => HyperspaceResponse::Rejected {
                                    reason: err.to_string(),
                                },
                            },
                            Err(err) => HyperspaceResponse::Rejected {
                                reason: err.to_string(),
                            },
                        },
                        Err(_) => HyperspaceResponse::Rejected {
                            reason: "estado interno do DAG envenenado".into(),
                        },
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
        self.bind_and_serve_with_health(bind_addr, &health).await
    }

    /// Vincula o listener TCP e inicia o loop de aceite P2P autenticado encerrável por `shutdown`,
    /// atualizando o [`HyperspaceHealthMonitor`].
    pub async fn bind_and_serve_until_with_health<F>(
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
                        tracing::info!(
                            service = "hyperspace-node",
                            node_id = %engine.node_id,
                            "Sinal de encerramento recebido no loop de aceite do Hyperspace Node"
                        );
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

    /// Vincula o listener TCP e inicia o loop de aceite P2P autenticado atualizando o [`HyperspaceHealthMonitor`].
    pub async fn bind_and_serve_with_health(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        self.bind_and_serve_until_with_health(bind_addr, health, std::future::pending())
            .await
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Retorna se `proposal_id` foi admitida no consenso (fail-closed se o mutex estiver envenenado).
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals
            .lock()
            .map(|proposals| proposals.contains_key(proposal_id))
            .unwrap_or(false)
    }

    /// Admite uma `SelfImprovementProposal` RSI no consenso Mysticeti SOMENTE se acompanhada
    /// de certificado(s) híbrido(s) válido(s) emitido(s) por L4 Governance Gateway(s) fixado(s),
    /// persistindo a admissão em SQLite WAL antes de atualizar o estado em memória.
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

        self.state_store.persist_admitted_proposal(&proposal)?;
        let proposal_id = proposal.proposal_id;
        let mut proposals = self
            .admitted_proposals
            .lock()
            .map_err(|_| ConsensusAdmissionError::LockPoisoned)?;
        proposals.insert(proposal_id, proposal);
        Ok(proposal_id)
    }

    /// Starts the authenticated TCP listener for the Hyperspace node at `bind_addr`.
    pub async fn start(&self, bind_addr: SocketAddr) -> Result<(), P2pError> {
        let health = HyperspaceHealthMonitor::new(self);
        self.start_with_health(bind_addr, &health).await
    }
    /// Inicia o listener TCP autenticado do Hyperspace Node encerrável por `shutdown`,
    /// atualizando o [`HyperspaceHealthMonitor`].
    pub async fn start_until_with_health<F>(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
        shutdown: F,
    ) -> Result<(), P2pError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let (local_addr, handle) = self
            .bind_and_serve_until_with_health(bind_addr, health, shutdown)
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

    /// Inicia o listener TCP autenticado do Hyperspace Node atualizando o [`HyperspaceHealthMonitor`].
    pub async fn start_with_health(
        &self,
        bind_addr: SocketAddr,
        health: &HyperspaceHealthMonitor,
    ) -> Result<(), P2pError> {
        self.start_until_with_health(bind_addr, health, std::future::pending())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::{send_authenticated_request, MmrAnchorCommitment};
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};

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
        let engine = MysticetiConsensusEngine::new("node-1".into());
        let client_sk = SigningKey::generate(&mut OsRng);
        let client_pk = client_sk.verifying_key().to_bytes();

        // 1. Empty ACL fails closed (rejects all submitters)
        assert!(!engine.is_authorized_submitter(&client_pk));

        let msg = HyperspaceMessage::SubmitMmrAnchor {
            commitment: MmrAnchorCommitment {
                device_id: "dev-1".into(),
                checkpoint_seq: 1,
                bagged_peak_hash: arkhe_core::hash_blake3(b"peak-1"),
                total_leaves: 4,
            },
        };
        let payload = serde_json::to_vec(&msg).unwrap();
        let frame = sign_frame("client-1", &client_sk, payload);

        let unauth_resp = engine.process_authenticated_frame(&frame, 1_700_000_000);
        assert!(matches!(unauth_resp, HyperspaceResponse::Rejected { .. }));
        assert!(!engine.is_mmr_root_anchored(&arkhe_core::hash_blake3(b"peak-1")));

        // 2. Allow client explicitly -> first submission succeeds
        engine.allow_client(client_pk);
        assert!(engine.is_authorized_submitter(&client_pk));

        let ok_resp = engine.process_authenticated_frame(&frame, 1_700_000_000);
        assert!(matches!(ok_resp, HyperspaceResponse::Anchored { .. }));
        assert!(engine.is_mmr_root_anchored(&arkhe_core::hash_blake3(b"peak-1")));

        // 3. Replaying the exact same frame is rejected by AfirReplayGuard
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
