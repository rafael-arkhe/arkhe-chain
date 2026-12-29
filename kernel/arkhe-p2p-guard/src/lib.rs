//! Middleware unificado de segurança P2P fail-closed (`arkhe-p2p-guard`).
//!
//! Fornece política compartilhada de admissão de peers e remetentes,
//! limites de conexão libp2p, limitação de taxa por peer (token bucket),
//! pool assíncrono limitado de workers e guarda contra replay (`AfirReplayGuard`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
#[cfg(feature = "libp2p")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "libp2p")]
use arc_swap::ArcSwap;
use lru::LruCache;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

pub mod quarantine;

#[cfg(feature = "libp2p")]
pub use quarantine::GuardAdmissionPolicy;
pub use quarantine::{
    BroadcastRevocationBroadcaster, DenyAllQuarantineStore, InMemoryQuarantineStore,
    NoopRevocationBroadcaster, PeerQuarantineManager, QuarantineDecision, QuarantineError,
    QuarantinePolicy, QuarantineRecord, QuarantineStore, RevocationBroadcaster, RevocationSignal,
    ViolationKind,
};

const DEFAULT_RATE_LIMIT_MAX_BUCKETS: usize = 16_384;
const RATE_LIMIT_SHARD_COUNT: usize = 16;
const DEFAULT_MAX_SNAPSHOT_FUTURE_SKEW_SECS: u64 = 30;

fn default_rate_limit_max_buckets() -> usize {
    DEFAULT_RATE_LIMIT_MAX_BUCKETS
}

fn default_max_snapshot_future_skew_secs() -> u64 {
    DEFAULT_MAX_SNAPSHOT_FUTURE_SKEW_SECS
}

/// Política unificada de proteção P2P aplicada em `arkhe-chain` e `hyperspace-node`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct P2pGuardPolicy {
    pub max_established_incoming: u32,
    pub max_established_outgoing: u32,
    pub max_established_total: u32,
    pub max_established_per_peer: u32,
    pub max_pending_incoming: u32,
    pub max_pending_outgoing: u32,
    pub rate_limit_capacity: u32,
    pub rate_limit_refill_per_sec: f64,
    #[serde(default = "default_rate_limit_max_buckets")]
    pub rate_limit_max_buckets: usize,
    pub worker_pool_concurrency: usize,
    pub replay_max_entries: usize,
    pub replay_max_age_secs: u64,
    pub replay_max_future_skew_secs: u64,
    #[serde(default)]
    pub quarantine: QuarantinePolicy,
}

impl Default for P2pGuardPolicy {
    fn default() -> Self {
        Self {
            max_established_incoming: 64,
            max_established_outgoing: 64,
            max_established_total: 128,
            max_established_per_peer: 2,
            max_pending_incoming: 32,
            max_pending_outgoing: 32,
            rate_limit_capacity: 4_096,
            rate_limit_refill_per_sec: 1_024.0,
            rate_limit_max_buckets: DEFAULT_RATE_LIMIT_MAX_BUCKETS,
            worker_pool_concurrency: 16,
            replay_max_entries: 10_000,
            replay_max_age_secs: 300,
            replay_max_future_skew_secs: 30,
            quarantine: QuarantinePolicy::default(),
        }
    }
}

impl P2pGuardPolicy {
    /// Constrói um `AfirReplayPolicy` a partir desta política P2P.
    pub fn replay_policy(&self) -> AfirReplayPolicy {
        AfirReplayPolicy {
            max_entries: self.replay_max_entries.max(1),
            max_age_secs: self.replay_max_age_secs,
            max_future_skew_secs: self.replay_max_future_skew_secs,
        }
    }
}

/// Constrói o `libp2p::connection_limits::Behaviour` configurado a partir de `P2pGuardPolicy`.
#[cfg(feature = "libp2p")]
pub fn connection_limits_behaviour(policy: &P2pGuardPolicy) -> libp2p_connection_limits::Behaviour {
    let limits = libp2p_connection_limits::ConnectionLimits::default()
        .with_max_established_incoming(Some(policy.max_established_incoming))
        .with_max_established_outgoing(Some(policy.max_established_outgoing))
        .with_max_established(Some(policy.max_established_total))
        .with_max_established_per_peer(Some(policy.max_established_per_peer))
        .with_max_pending_incoming(Some(policy.max_pending_incoming))
        .with_max_pending_outgoing(Some(policy.max_pending_outgoing));
    libp2p_connection_limits::Behaviour::new(limits)
}

/// Lista de permissão fail-closed para `libp2p_identity::PeerId`.
/// Uma lista vazia rejeita TODOS os peers.
#[cfg(feature = "libp2p")]
#[derive(Clone, Debug, Default)]
pub struct PeerAllowlist {
    allowed: Arc<RwLock<HashSet<libp2p_identity::PeerId>>>,
}

#[cfg(feature = "libp2p")]
impl PeerAllowlist {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn new(peers: impl IntoIterator<Item = libp2p_identity::PeerId>) -> Self {
        Self {
            allowed: Arc::new(RwLock::new(peers.into_iter().collect())),
        }
    }

    pub fn allow(&self, peer: libp2p_identity::PeerId) {
        if let Ok(mut guard) = self.allowed.write() {
            guard.insert(peer);
        }
    }

    pub fn revoke(&self, peer: &libp2p_identity::PeerId) -> bool {
        self.allowed
            .write()
            .map(|mut guard| guard.remove(peer))
            .unwrap_or(false)
    }

    /// Retorna `true` somente se a lista não estiver vazia e contiver `peer` (fail-closed).
    pub fn is_allowed(&self, peer: &libp2p_identity::PeerId) -> bool {
        let Ok(guard) = self.allowed.read() else {
            return false;
        };
        if guard.is_empty() {
            return false;
        }
        guard.contains(peer)
    }

    pub fn len(&self) -> usize {
        self.allowed.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Erro retornado por uma [`PeerAdmissionPolicy`] fail-closed ao rejeitar um par `libp2p`.
#[cfg(feature = "libp2p")]
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum PeerAdmissionError {
    #[error("snapshot de stake ou reputação ausente (fail-closed)")]
    MissingSnapshot,
    #[error("snapshot de stake ou reputação expirado (fail-closed)")]
    ExpiredSnapshot,
    #[error("snapshot de stake ou reputação com carimbo temporal futuro além do desvio permitido (fail-closed)")]
    FutureSnapshot,
    #[error("raiz de estado de reputação divergente no snapshot (fail-closed)")]
    StateRootMismatch,
    #[error("par não registrado ou sem vínculo ativo de stake: {peer_id}")]
    UnregisteredPeer { peer_id: String },
    #[error("par encarcerado (jailed) por equivocação: {peer_id}")]
    JailedPeer { peer_id: String },
    #[error("stake insuficiente para {peer_id}: {actual} < mínimo {required}")]
    InsufficientStake {
        peer_id: String,
        actual: u64,
        required: u64,
    },
    #[error("reputação insuficiente para {peer_id}: {actual_bps} bps < mínimo {required_bps} bps")]
    InsufficientReputation {
        peer_id: String,
        actual_bps: u32,
        required_bps: u32,
    },
    #[error("par ainda em período probatório: {peer_id}")]
    InProbation { peer_id: String },
    #[error("par em quarentena até {banned_until_unix_secs} ({violations} violações, motivo: {reason}): {peer_id}")]
    Quarantined {
        peer_id: String,
        banned_until_unix_secs: u64,
        violations: u32,
        reason: String,
    },
    #[error("armazenamento de quarentena indisponível (fail-closed): {reason}")]
    QuarantineStoreUnavailable { reason: String },
    #[error("par rejeitado pela política de admissão: {reason}")]
    Denied { reason: String },
}

/// Contrato fail-closed para decisão de admissão de pares autenticados pelo handshake Noise.
#[cfg(feature = "libp2p")]
pub trait PeerAdmissionPolicy: Send + Sync {
    /// Decide se `peer_id` está autorizado a manter conexão e submeter requisições.
    fn check_peer(&self, peer_id: &libp2p_identity::PeerId) -> Result<(), PeerAdmissionError>;
}

#[cfg(feature = "libp2p")]
impl PeerAdmissionPolicy for PeerAllowlist {
    fn check_peer(&self, peer_id: &libp2p_identity::PeerId) -> Result<(), PeerAdmissionError> {
        if self.is_allowed(peer_id) {
            Ok(())
        } else {
            Err(PeerAdmissionError::UnregisteredPeer {
                peer_id: peer_id.to_string(),
            })
        }
    }
}

/// Política padrão fail-closed que recusa todos os pares enquanto nenhum snapshot válido estiver ativo.
#[cfg(feature = "libp2p")]
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllAdmissionPolicy;

#[cfg(feature = "libp2p")]
impl PeerAdmissionPolicy for DenyAllAdmissionPolicy {
    fn check_peer(&self, _peer_id: &libp2p_identity::PeerId) -> Result<(), PeerAdmissionError> {
        Err(PeerAdmissionError::MissingSnapshot)
    }
}

/// Configuração de admissão anti-Sybil baseada em stake mínimo, `reputation_bps` mínimo
/// e janela máxima de validade do snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeAdmissionConfig {
    /// Stake mínimo caucionado exigido para admitir o par.
    pub min_bonded_stake: u64,
    /// Limiar mínimo de reputação (em basis points, `[0, 10_000]`).
    pub min_reputation_bps: u32,
    /// Idade máxima aceita (em segundos) para o snapshot de stake e reputação.
    pub max_snapshot_age_secs: u64,
    /// Desvio futuro máximo aceito (em segundos) para o carimbo temporal do snapshot.
    #[serde(default = "default_max_snapshot_future_skew_secs")]
    pub max_snapshot_future_skew_secs: u64,
    /// Época atual usada para avaliar elegibilidade após período probatório.
    pub current_epoch: u64,
}

impl Default for StakeAdmissionConfig {
    fn default() -> Self {
        Self {
            min_bonded_stake: 100_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 300,
            max_snapshot_future_skew_secs: DEFAULT_MAX_SNAPSHOT_FUTURE_SKEW_SECS,
            current_epoch: 0,
        }
    }
}

/// Deriva o [`libp2p_identity::PeerId`] canônico a partir de uma chave pública Ed25519 de 32 bytes.
#[cfg(feature = "libp2p")]
pub fn peer_id_from_ed25519_pubkey(pubkey: &[u8; 32]) -> Option<libp2p_identity::PeerId> {
    let ed_pk = libp2p_identity::ed25519::PublicKey::try_from_bytes(pubkey).ok()?;
    let public_key = libp2p_identity::PublicKey::from(ed_pk);
    Some(libp2p_identity::PeerId::from_public_key(&public_key))
}

/// Extrai a chave pública Ed25519 bruta (32 bytes) de um [`libp2p_identity::Keypair`].
#[cfg(feature = "libp2p")]
pub fn ed25519_pubkey_from_keypair(keypair: &libp2p_identity::Keypair) -> Option<[u8; 32]> {
    let ed_pk = keypair.public().try_into_ed25519().ok()?;
    Some(ed_pk.to_bytes())
}

/// Registro econômico e de reputação de um par para avaliação direta na camada L1.
#[cfg(feature = "libp2p")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakePeerRecord {
    pub bonded_stake: u64,
    pub reputation_bps: u32,
    pub jailed: bool,
}

/// Snapshot imutável de registros de stake/reputação com carimbo temporal e raiz de estado.
#[cfg(feature = "libp2p")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeSnapshot {
    pub records: HashMap<libp2p_identity::PeerId, StakePeerRecord>,
    pub state_root: [u8; 32],
    pub captured_at_unix_secs: u64,
}

#[cfg(feature = "libp2p")]
impl StakeSnapshot {
    /// Calcula a raiz BLAKE3 determinística sobre os registros ordenados por `PeerId`.
    pub fn compute_state_root(
        records: &HashMap<libp2p_identity::PeerId, StakePeerRecord>,
    ) -> [u8; 32] {
        let mut entries: Vec<(Vec<u8>, StakePeerRecord)> = records
            .iter()
            .map(|(peer, rec)| (peer.to_bytes(), *rec))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:P2P_GUARD:STAKE_SNAPSHOT_ROOT:v1");
        hasher.update(&[0u8]);
        for (peer_bytes, rec) in entries {
            hasher.update(&(peer_bytes.len() as u64).to_be_bytes());
            hasher.update(&peer_bytes);
            hasher.update(&rec.bonded_stake.to_be_bytes());
            hasher.update(&rec.reputation_bps.to_be_bytes());
            hasher.update(&[u8::from(rec.jailed)]);
        }
        *hasher.finalize().as_bytes()
    }

    /// Constrói um snapshot válido com `state_root` calculado deterministicamente.
    pub fn new(
        records: HashMap<libp2p_identity::PeerId, StakePeerRecord>,
        captured_at_unix_secs: u64,
    ) -> Self {
        let state_root = Self::compute_state_root(&records);
        Self {
            records,
            state_root,
            captured_at_unix_secs,
        }
    }
}

#[cfg(feature = "libp2p")]
fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(feature = "libp2p")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompiledPeerDecision {
    Admit,
    Jailed,
    InsufficientStake { actual: u64, required: u64 },
    InsufficientReputation { actual_bps: u32, required_bps: u32 },
}

#[cfg(feature = "libp2p")]
#[derive(Clone, Debug)]
enum CompiledSnapshotState {
    Missing,
    InvalidStateRoot,
    Ready {
        captured_at_unix_secs: u64,
        state_root: [u8; 32],
        decisions: HashMap<libp2p_identity::PeerId, CompiledPeerDecision>,
    },
}

#[cfg(feature = "libp2p")]
fn compile_stake_snapshot(
    config: &StakeAdmissionConfig,
    expected_state_root: Option<[u8; 32]>,
    snapshot: &StakeSnapshot,
) -> Result<CompiledSnapshotState, PeerAdmissionError> {
    let recomputed_root = StakeSnapshot::compute_state_root(&snapshot.records);
    if snapshot.state_root != recomputed_root {
        return Err(PeerAdmissionError::StateRootMismatch);
    }
    if let Some(expected) = expected_state_root {
        if snapshot.state_root != expected {
            return Err(PeerAdmissionError::StateRootMismatch);
        }
    }

    let mut decisions = HashMap::with_capacity(snapshot.records.len());
    for (&peer_id, record) in &snapshot.records {
        let decision = if record.jailed {
            CompiledPeerDecision::Jailed
        } else if record.bonded_stake < config.min_bonded_stake {
            CompiledPeerDecision::InsufficientStake {
                actual: record.bonded_stake,
                required: config.min_bonded_stake,
            }
        } else if record.reputation_bps < config.min_reputation_bps {
            CompiledPeerDecision::InsufficientReputation {
                actual_bps: record.reputation_bps,
                required_bps: config.min_reputation_bps,
            }
        } else {
            CompiledPeerDecision::Admit
        };
        decisions.insert(peer_id, decision);
    }

    Ok(CompiledSnapshotState::Ready {
        captured_at_unix_secs: snapshot.captured_at_unix_secs,
        state_root: snapshot.state_root,
        decisions,
    })
}

/// Política fail-closed de admissão por stake e reputação independente de `arkhe-openclaw`,
/// adequada para camadas base como `arkhe-omninode-client`.
#[cfg(feature = "libp2p")]
#[derive(Clone)]
pub struct StakeAdmissionPolicy {
    config: StakeAdmissionConfig,
    expected_state_root: Option<[u8; 32]>,
    state: Arc<ArcSwap<CompiledSnapshotState>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

#[cfg(feature = "libp2p")]
impl StakeAdmissionPolicy {
    /// Cria uma política vazia (fail-closed) que rejeita todos os pares até receber um snapshot válido.
    pub fn empty(config: StakeAdmissionConfig) -> Self {
        Self {
            config,
            expected_state_root: None,
            state: Arc::new(ArcSwap::from_pointee(CompiledSnapshotState::Missing)),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Cria uma política inicializada com um snapshot pré-validado de stake e reputação.
    pub fn with_snapshot(config: StakeAdmissionConfig, snapshot: StakeSnapshot) -> Self {
        let compiled = compile_stake_snapshot(&config, None, &snapshot)
            .unwrap_or(CompiledSnapshotState::InvalidStateRoot);
        Self {
            config,
            expected_state_root: None,
            state: Arc::new(ArcSwap::from_pointee(compiled)),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Injeta um relógio determinístico (útil para testes de expiração de snapshot).
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Fixa o `state_root` esperado; qualquer divergência falha fechado.
    pub fn with_expected_state_root(mut self, root: [u8; 32]) -> Self {
        self.expected_state_root = Some(root);
        let current = self.state.load();
        if let CompiledSnapshotState::Ready { state_root, .. } = current.as_ref() {
            if *state_root != root {
                self.state
                    .store(Arc::new(CompiledSnapshotState::InvalidStateRoot));
            }
        }
        self
    }

    /// Atualiza o snapshot ativo de forma atômica após validação completa e compilação da tabela.
    pub fn update_snapshot(
        &self,
        snapshot: Option<StakeSnapshot>,
    ) -> Result<(), PeerAdmissionError> {
        let Some(snapshot) = snapshot else {
            self.state.store(Arc::new(CompiledSnapshotState::Missing));
            return Ok(());
        };
        match compile_stake_snapshot(&self.config, self.expected_state_root, &snapshot) {
            Ok(compiled) => {
                self.state.store(Arc::new(compiled));
                Ok(())
            }
            Err(err) => {
                self.state
                    .store(Arc::new(CompiledSnapshotState::InvalidStateRoot));
                Err(err)
            }
        }
    }
}

#[cfg(feature = "libp2p")]
impl PeerAdmissionPolicy for StakeAdmissionPolicy {
    fn check_peer(&self, peer_id: &libp2p_identity::PeerId) -> Result<(), PeerAdmissionError> {
        let state = self.state.load();
        let CompiledSnapshotState::Ready {
            captured_at_unix_secs,
            decisions,
            ..
        } = state.as_ref()
        else {
            return match state.as_ref() {
                CompiledSnapshotState::Missing => Err(PeerAdmissionError::MissingSnapshot),
                CompiledSnapshotState::InvalidStateRoot => {
                    Err(PeerAdmissionError::StateRootMismatch)
                }
                CompiledSnapshotState::Ready { .. } => unreachable!(),
            };
        };

        let now = (self.clock)();
        if *captured_at_unix_secs > now.saturating_add(self.config.max_snapshot_future_skew_secs) {
            return Err(PeerAdmissionError::FutureSnapshot);
        }
        if now.saturating_sub(*captured_at_unix_secs) > self.config.max_snapshot_age_secs {
            return Err(PeerAdmissionError::ExpiredSnapshot);
        }

        match decisions.get(peer_id) {
            Some(CompiledPeerDecision::Admit) => Ok(()),
            Some(CompiledPeerDecision::Jailed) => Err(PeerAdmissionError::JailedPeer {
                peer_id: peer_id.to_string(),
            }),
            Some(CompiledPeerDecision::InsufficientStake { actual, required }) => {
                Err(PeerAdmissionError::InsufficientStake {
                    peer_id: peer_id.to_string(),
                    actual: *actual,
                    required: *required,
                })
            }
            Some(CompiledPeerDecision::InsufficientReputation {
                actual_bps,
                required_bps,
            }) => Err(PeerAdmissionError::InsufficientReputation {
                peer_id: peer_id.to_string(),
                actual_bps: *actual_bps,
                required_bps: *required_bps,
            }),
            None => Err(PeerAdmissionError::UnregisteredPeer {
                peer_id: peer_id.to_string(),
            }),
        }
    }
}

/// ACL fail-closed de remetentes baseada em chaves públicas Ed25519 (`[u8; 32]`).
/// Uma ACL vazia rejeita TODOS os remetentes (sem fallback fail-open).
#[derive(Clone, Debug, Default)]
pub struct SubmitterAcl {
    allowed_clients: Arc<RwLock<HashSet<[u8; 32]>>>,
    allowed_peers: Arc<RwLock<HashSet<[u8; 32]>>>,
}

impl SubmitterAcl {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn new(
        clients: impl IntoIterator<Item = [u8; 32]>,
        peers: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            allowed_clients: Arc::new(RwLock::new(clients.into_iter().collect())),
            allowed_peers: Arc::new(RwLock::new(peers.into_iter().collect())),
        }
    }

    pub fn allow_client(&self, pubkey: [u8; 32]) {
        if let Ok(mut guard) = self.allowed_clients.write() {
            guard.insert(pubkey);
        }
    }

    pub fn allow_peer(&self, pubkey: [u8; 32]) {
        if let Ok(mut guard) = self.allowed_peers.write() {
            guard.insert(pubkey);
        }
    }

    pub fn revoke_client(&self, pubkey: &[u8; 32]) -> bool {
        self.allowed_clients
            .write()
            .map(|mut guard| guard.remove(pubkey))
            .unwrap_or(false)
    }

    pub fn revoke_peer(&self, pubkey: &[u8; 32]) -> bool {
        self.allowed_peers
            .write()
            .map(|mut guard| guard.remove(pubkey))
            .unwrap_or(false)
    }

    /// Retorna `true` somente se `pubkey` estiver registrado como peer autorizado.
    pub fn is_authorized_peer(&self, pubkey: &[u8; 32]) -> bool {
        let Ok(peers) = self.allowed_peers.read() else {
            return false;
        };
        if peers.is_empty() {
            return false;
        }
        peers.contains(pubkey)
    }

    /// Retorna `true` somente se `pubkey` estiver registrado como cliente ou peer autorizado.
    /// Falha fechada (`false`) quando ambas as listas estiverem vazias.
    pub fn is_authorized_submitter(&self, pubkey: &[u8; 32]) -> bool {
        let Ok(clients) = self.allowed_clients.read() else {
            return false;
        };
        let Ok(peers) = self.allowed_peers.read() else {
            return false;
        };
        if clients.is_empty() && peers.is_empty() {
            return false;
        }
        clients.contains(pubkey) || peers.contains(pubkey)
    }

    pub fn is_empty(&self) -> bool {
        let c = self.allowed_clients.read().map(|g| g.len()).unwrap_or(0);
        let p = self.allowed_peers.read().map(|g| g.len()).unwrap_or(0);
        c == 0 && p == 0
    }
}

#[derive(Clone, Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Limitador de taxa por chave (peer ou remetente) baseado em token bucket com shards LRU limitados.
#[derive(Clone, Debug)]
pub struct TokenBucketRateLimiter<K: Eq + Hash + Clone> {
    capacity: f64,
    refill_per_sec: f64,
    max_buckets: usize,
    hasher: RandomState,
    shards: Arc<Vec<Mutex<LruCache<K, Bucket>>>>,
}

impl<K: Eq + Hash + Clone> TokenBucketRateLimiter<K> {
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        Self::with_max_buckets(capacity, refill_per_sec, DEFAULT_RATE_LIMIT_MAX_BUCKETS)
    }

    pub fn with_max_buckets(capacity: u32, refill_per_sec: f64, max_buckets: usize) -> Self {
        let cap = f64::from(capacity.max(1));
        let rate = if refill_per_sec.is_finite() && refill_per_sec >= 0.0 {
            refill_per_sec
        } else {
            0.0
        };
        let total_buckets = max_buckets.max(1);
        let shard_count = RATE_LIMIT_SHARD_COUNT.min(total_buckets);
        let base_cap = total_buckets / shard_count;
        let remainder = total_buckets % shard_count;
        let shards = (0..shard_count)
            .map(|idx| {
                let shard_cap = base_cap + usize::from(idx < remainder);
                let non_zero = NonZeroUsize::new(shard_cap).expect("capacidade de shard >= 1");
                Mutex::new(LruCache::new(non_zero))
            })
            .collect();
        Self {
            capacity: cap,
            refill_per_sec: rate,
            max_buckets: total_buckets,
            hasher: RandomState::new(),
            shards: Arc::new(shards),
        }
    }

    pub fn from_policy(policy: &P2pGuardPolicy) -> Self {
        Self::with_max_buckets(
            policy.rate_limit_capacity,
            policy.rate_limit_refill_per_sec,
            policy.rate_limit_max_buckets,
        )
    }

    pub fn max_buckets(&self) -> usize {
        self.max_buckets
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().map(|cache| cache.len()).unwrap_or(0))
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn shard_index(&self, key: &K) -> usize {
        (self.hasher.hash_one(key) as usize) % self.shards.len()
    }

    /// Consome 1 token para `key` no instante atual. Retorna `false` se o limite foi excedido.
    pub fn check_and_consume(&self, key: &K) -> bool {
        self.check_and_consume_at(key, Instant::now())
    }

    /// Variante determinística para testes com instante explícito.
    pub fn check_and_consume_at(&self, key: &K, now: Instant) -> bool {
        let idx = self.shard_index(key);
        let Ok(mut shard) = self.shards[idx].lock() else {
            return false;
        };
        if let Some(entry) = shard.get_mut(key) {
            let elapsed = now
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 && self.refill_per_sec > 0.0 {
                entry.tokens = (entry.tokens + elapsed * self.refill_per_sec).min(self.capacity);
                entry.last_refill = now;
            }
            if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                true
            } else {
                false
            }
        } else {
            let mut bucket = Bucket {
                tokens: self.capacity,
                last_refill: now,
            };
            let allowed = if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                true
            } else {
                false
            };
            shard.put(key.clone(), bucket);
            allowed
        }
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum WorkerPoolError {
    #[error("pool de workers P2P saturado (limite de concorrência atingido)")]
    Saturated,
    #[error("pool de workers P2P encerrado")]
    Closed,
}

/// Pool assíncrono limitado para isolar handlers pesados do loop de eventos da rede.
#[derive(Clone, Debug)]
pub struct BoundedWorkerPool {
    semaphore: Arc<Semaphore>,
    max_concurrency: usize,
}

impl BoundedWorkerPool {
    pub fn new(max_concurrency: usize) -> Self {
        let cap = max_concurrency.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(cap)),
            max_concurrency: cap,
        }
    }

    pub fn from_policy(policy: &P2pGuardPolicy) -> Self {
        Self::new(policy.worker_pool_concurrency)
    }

    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Despacha uma tarefa assíncrona sem bloquear o loop de eventos; falha fechada se saturado.
    pub fn try_spawn<F>(&self, fut: F) -> Result<JoinHandle<()>, WorkerPoolError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkerPoolError::Saturated)?;
        Ok(tokio::spawn(async move {
            let _permit = permit;
            fut.await;
        }))
    }

    /// Despacha uma tarefa bloqueante/CPU-bound em thread dedicada do Tokio sem travar o loop de eventos.
    pub fn try_spawn_blocking<F, R>(&self, f: F) -> Result<JoinHandle<R>, WorkerPoolError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkerPoolError::Saturated)?;
        Ok(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        }))
    }
}

/// Política da guarda contra replay `AfirReplayGuard`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReplayPolicy {
    pub max_entries: usize,
    pub max_age_secs: u64,
    pub max_future_skew_secs: u64,
}

impl Default for AfirReplayPolicy {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_age_secs: 300,
            max_future_skew_secs: 30,
        }
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    #[error("mensagem rejeitada por replay detectado")]
    ReplayDetected,
    #[error("mensagem expirada fora da janela de replay")]
    Expired,
    #[error("timestamp da mensagem excede o desvio futuro permitido")]
    FutureTimestamp,
    #[error("capacidade da tabela de replay esgotada")]
    CapacityExceeded,
}

/// Guarda fail-closed contra ataques de replay para mensagens submetidas por peers/clientes.
#[derive(Clone, Debug)]
pub struct AfirReplayGuard {
    policy: AfirReplayPolicy,
    seen: HashMap<([u8; 32], [u8; 32]), u64>,
    by_timestamp: BTreeMap<(u64, u64), ([u8; 32], [u8; 32])>,
    next_seq: u64,
}

impl AfirReplayGuard {
    pub fn new(policy: AfirReplayPolicy) -> Self {
        Self {
            policy,
            seen: HashMap::new(),
            by_timestamp: BTreeMap::new(),
            next_seq: 0,
        }
    }

    /// Deriva um identificador canônico de mensagem via BLAKE3 com separação de domínio.
    pub fn message_id(domain: &[u8], payload: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&[0u8]);
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Valida frescor e unicidade de `(sender, message_id)` e registra em caso de sucesso.
    pub fn validate_and_record(
        &mut self,
        sender: [u8; 32],
        message_id: [u8; 32],
        timestamp_secs: u64,
        now_secs: u64,
    ) -> Result<(), ReplayError> {
        if now_secs.saturating_sub(timestamp_secs) > self.policy.max_age_secs {
            return Err(ReplayError::Expired);
        }
        if timestamp_secs > now_secs.saturating_add(self.policy.max_future_skew_secs) {
            return Err(ReplayError::FutureTimestamp);
        }

        self.evict_expired(now_secs);

        let key = (sender, message_id);
        if self.seen.contains_key(&key) {
            return Err(ReplayError::ReplayDetected);
        }
        if self.seen.len() >= self.policy.max_entries.max(1) {
            return Err(ReplayError::CapacityExceeded);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.seen.insert(key, timestamp_secs);
        self.by_timestamp.insert((timestamp_secs, seq), key);
        Ok(())
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some((&(ts, _seq), _)) = self.by_timestamp.first_key_value() {
            if now_secs.saturating_sub(ts) > self.policy.max_age_secs {
                if let Some((_order_key, key)) = self.by_timestamp.pop_first() {
                    if self.seen.get(&key).copied() == Some(ts) {
                        self.seen.remove(&key);
                    }
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn submitter_acl_fails_closed_when_empty() {
        let acl = SubmitterAcl::empty();
        let pubkey = [7u8; 32];
        assert!(acl.is_empty());
        assert!(!acl.is_authorized_submitter(&pubkey));
        assert!(!acl.is_authorized_peer(&pubkey));

        acl.allow_client(pubkey);
        assert!(acl.is_authorized_submitter(&pubkey));
        assert!(!acl.is_authorized_peer(&pubkey));

        let peer_key = [9u8; 32];
        acl.allow_peer(peer_key);
        assert!(acl.is_authorized_peer(&peer_key));
        assert!(acl.is_authorized_submitter(&peer_key));
        assert!(!acl.is_authorized_submitter(&[1u8; 32]));
    }

    #[test]
    fn token_bucket_enforces_burst_and_refills() {
        let limiter = TokenBucketRateLimiter::new(2, 1.0);
        let t0 = Instant::now();
        assert!(limiter.check_and_consume_at(&"peer-a", t0));
        assert!(limiter.check_and_consume_at(&"peer-a", t0));
        assert!(!limiter.check_and_consume_at(&"peer-a", t0));
        // Independent peer still has its own budget
        assert!(limiter.check_and_consume_at(&"peer-b", t0));
        // After 1 second, 1 token is refilled
        assert!(limiter.check_and_consume_at(&"peer-a", t0 + Duration::from_secs(1)));
        assert!(!limiter.check_and_consume_at(&"peer-a", t0 + Duration::from_secs(1)));
    }

    #[test]
    fn replay_guard_rejects_duplicates_expired_and_future_messages() {
        let mut guard = AfirReplayGuard::new(AfirReplayPolicy {
            max_entries: 2,
            max_age_secs: 60,
            max_future_skew_secs: 10,
        });
        let sender = [0x11u8; 32];
        let msg1 = AfirReplayGuard::message_id(b"test", b"payload-1");
        let msg2 = AfirReplayGuard::message_id(b"test", b"payload-2");
        let msg3 = AfirReplayGuard::message_id(b"test", b"payload-3");

        assert_eq!(
            guard.validate_and_record(sender, msg1, 1_000, 1_005),
            Ok(())
        );
        assert_eq!(
            guard.validate_and_record(sender, msg1, 1_000, 1_006),
            Err(ReplayError::ReplayDetected)
        );
        assert_eq!(
            guard.validate_and_record(sender, msg2, 900, 1_005),
            Err(ReplayError::Expired)
        );
        assert_eq!(
            guard.validate_and_record(sender, msg2, 1_050, 1_005),
            Err(ReplayError::FutureTimestamp)
        );
        assert_eq!(
            guard.validate_and_record(sender, msg2, 1_005, 1_005),
            Ok(())
        );
        assert_eq!(
            guard.validate_and_record(sender, msg3, 1_005, 1_005),
            Err(ReplayError::CapacityExceeded)
        );
    }

    #[tokio::test]
    async fn bounded_worker_pool_enforces_concurrency_without_blocking() {
        let pool = BoundedWorkerPool::new(1);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = pool
            .try_spawn(async move {
                let _ = rx.await;
            })
            .expect("first task should acquire permit");

        // Pool is saturated: second task is rejected immediately without blocking
        let err = pool.try_spawn(async {}).unwrap_err();
        assert_eq!(err, WorkerPoolError::Saturated);

        let _ = tx.send(());
        handle.await.unwrap();
        assert_eq!(pool.available_permits(), 1);
    }

    #[cfg(feature = "libp2p")]
    #[test]
    fn peer_allowlist_and_connection_limits_fail_closed() {
        let allowlist = PeerAllowlist::empty();
        let peer = libp2p_identity::PeerId::random();
        assert!(!allowlist.is_allowed(&peer));
        allowlist.allow(peer);
        assert!(allowlist.is_allowed(&peer));
        assert!(!allowlist.is_allowed(&libp2p_identity::PeerId::random()));

        let policy = P2pGuardPolicy::default();
        let _behaviour = connection_limits_behaviour(&policy);
    }

    #[cfg(feature = "libp2p")]
    #[test]
    fn stake_admission_policy_fails_closed_on_missing_expired_root_mismatch_and_thresholds() {
        let kp_valid = libp2p_identity::Keypair::generate_ed25519();
        let peer_valid = kp_valid.public().to_peer_id();
        let pk_valid = ed25519_pubkey_from_keypair(&kp_valid).expect("ed25519 pubkey");
        assert_eq!(peer_id_from_ed25519_pubkey(&pk_valid), Some(peer_valid));

        let peer_low_stake = libp2p_identity::PeerId::random();
        let peer_low_rep = libp2p_identity::PeerId::random();
        let peer_jailed = libp2p_identity::PeerId::random();
        let peer_unknown = libp2p_identity::PeerId::random();

        let config = StakeAdmissionConfig {
            min_bonded_stake: 100_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 60,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 2,
        };

        // 1. Missing snapshot fails closed
        let empty = StakeAdmissionPolicy::empty(config).with_clock(|| 1_000);
        assert_eq!(
            empty.check_peer(&peer_valid),
            Err(PeerAdmissionError::MissingSnapshot)
        );
        assert_eq!(
            DenyAllAdmissionPolicy.check_peer(&peer_valid),
            Err(PeerAdmissionError::MissingSnapshot)
        );

        let mut records = HashMap::new();
        records.insert(
            peer_valid,
            StakePeerRecord {
                bonded_stake: 150_000,
                reputation_bps: 8_000,
                jailed: false,
            },
        );
        records.insert(
            peer_low_stake,
            StakePeerRecord {
                bonded_stake: 50_000,
                reputation_bps: 9_000,
                jailed: false,
            },
        );
        records.insert(
            peer_low_rep,
            StakePeerRecord {
                bonded_stake: 200_000,
                reputation_bps: 2_500,
                jailed: false,
            },
        );
        records.insert(
            peer_jailed,
            StakePeerRecord {
                bonded_stake: 200_000,
                reputation_bps: 9_000,
                jailed: true,
            },
        );

        let snapshot = StakeSnapshot::new(records, 1_000);
        let policy = StakeAdmissionPolicy::with_snapshot(config, snapshot.clone())
            .with_clock(|| 1_030)
            .with_expected_state_root(snapshot.state_root);

        // 2. Valid peer admitted; insufficient stake, low rep, jailed, and unknown denied
        assert_eq!(policy.check_peer(&peer_valid), Ok(()));
        assert!(matches!(
            policy.check_peer(&peer_low_stake),
            Err(PeerAdmissionError::InsufficientStake { .. })
        ));
        assert!(matches!(
            policy.check_peer(&peer_low_rep),
            Err(PeerAdmissionError::InsufficientReputation { .. })
        ));
        assert!(matches!(
            policy.check_peer(&peer_jailed),
            Err(PeerAdmissionError::JailedPeer { .. })
        ));
        assert!(matches!(
            policy.check_peer(&peer_unknown),
            Err(PeerAdmissionError::UnregisteredPeer { .. })
        ));

        // 3. Expired snapshot fails closed
        let expired =
            StakeAdmissionPolicy::with_snapshot(config, snapshot.clone()).with_clock(|| 1_061);
        assert_eq!(
            expired.check_peer(&peer_valid),
            Err(PeerAdmissionError::ExpiredSnapshot)
        );

        // 4. Divergent state root fails closed
        let mut tampered = snapshot.clone();
        tampered.state_root[0] ^= 0xff;
        let divergent =
            StakeAdmissionPolicy::with_snapshot(config, tampered.clone()).with_clock(|| 1_010);
        assert_eq!(
            divergent.check_peer(&peer_valid),
            Err(PeerAdmissionError::StateRootMismatch)
        );

        // 5. Future snapshot beyond allowed skew fails closed
        let future_policy =
            StakeAdmissionPolicy::with_snapshot(config, snapshot.clone()).with_clock(|| 969); // captured_at=1000 > 969 + 30 = 999
        assert_eq!(
            future_policy.check_peer(&peer_valid),
            Err(PeerAdmissionError::FutureSnapshot)
        );
        let skew_edge_policy =
            StakeAdmissionPolicy::with_snapshot(config, snapshot.clone()).with_clock(|| 970); // captured_at=1000 == 970 + 30
        assert_eq!(skew_edge_policy.check_peer(&peer_valid), Ok(()));

        // 6. update_snapshot pre-validates state_root and swaps atomically
        let dynamic = StakeAdmissionPolicy::empty(config).with_clock(|| 1_010);
        assert_eq!(
            dynamic.update_snapshot(Some(tampered)),
            Err(PeerAdmissionError::StateRootMismatch)
        );
        assert_eq!(
            dynamic.check_peer(&peer_valid),
            Err(PeerAdmissionError::StateRootMismatch)
        );
        assert_eq!(dynamic.update_snapshot(Some(snapshot)), Ok(()));
        assert_eq!(dynamic.check_peer(&peer_valid), Ok(()));
    }

    #[test]
    fn token_bucket_sharded_lru_bounds_memory_and_evicts_lru() {
        let limiter = TokenBucketRateLimiter::<u64>::with_max_buckets(1, 0.0, 32);
        assert_eq!(limiter.max_buckets(), 32);
        assert_eq!(limiter.shard_count(), 16);

        let t0 = Instant::now();
        for key in 0..500u64 {
            assert!(limiter.check_and_consume_at(&key, t0));
        }
        assert!(
            limiter.len() <= 32,
            "total de buckets {} excedeu max_buckets 32",
            limiter.len()
        );

        // Limite unitário garante evicção LRU determinística em um único shard
        let tiny = TokenBucketRateLimiter::<u64>::with_max_buckets(1, 0.0, 1);
        assert_eq!(tiny.shard_count(), 1);
        assert!(tiny.check_and_consume_at(&1, t0));
        assert!(!tiny.check_and_consume_at(&1, t0));
        assert!(tiny.check_and_consume_at(&2, t0));
        assert_eq!(tiny.len(), 1);
        // Chave 1 foi evictada e recebe novo bucket
        assert!(tiny.check_and_consume_at(&1, t0));
    }

    #[test]
    fn replay_guard_evicts_expired_entries_behind_future_skew_without_hol_blocking() {
        let mut guard = AfirReplayGuard::new(AfirReplayPolicy {
            max_entries: 2,
            max_age_secs: 60,
            max_future_skew_secs: 30,
        });
        let sender = [0x22u8; 32];
        let msg_future = AfirReplayGuard::message_id(b"test", b"future-skew");
        let msg_old = AfirReplayGuard::message_id(b"test", b"older");
        let msg_new = AfirReplayGuard::message_id(b"test", b"newer");

        assert_eq!(
            guard.validate_and_record(sender, msg_future, 1_025, 1_000),
            Ok(())
        );
        assert_eq!(
            guard.validate_and_record(sender, msg_old, 950, 1_000),
            Ok(())
        );
        assert_eq!(guard.len(), 2);

        // Em t = 1_020, msg_old (950) expirou (idade 70 > 60), enquanto msg_future (1_025) segue válida.
        assert_eq!(
            guard.validate_and_record(sender, msg_new, 1_020, 1_020),
            Ok(())
        );
        assert_eq!(guard.len(), 2);
        assert_eq!(
            guard.validate_and_record(sender, msg_future, 1_025, 1_020),
            Err(ReplayError::ReplayDetected)
        );
    }
}
