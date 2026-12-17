//! Middleware unificado de segurança P2P fail-closed (`arkhe-p2p-guard`).
//!
//! Fornece política compartilhada de admissão de peers e remetentes,
//! limites de conexão libp2p, limitação de taxa por peer (token bucket),
//! pool assíncrono limitado de workers e guarda contra replay (`AfirReplayGuard`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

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
    pub worker_pool_concurrency: usize,
    pub replay_max_entries: usize,
    pub replay_max_age_secs: u64,
    pub replay_max_future_skew_secs: u64,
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
            worker_pool_concurrency: 16,
            replay_max_entries: 10_000,
            replay_max_age_secs: 300,
            replay_max_future_skew_secs: 30,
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

/// Limitador de taxa por chave (peer ou remetente) baseado em token bucket.
#[derive(Clone, Debug)]
pub struct TokenBucketRateLimiter<K: Eq + Hash + Clone> {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Arc<Mutex<HashMap<K, Bucket>>>,
}

impl<K: Eq + Hash + Clone> TokenBucketRateLimiter<K> {
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        let cap = f64::from(capacity.max(1));
        let rate = if refill_per_sec.is_finite() && refill_per_sec >= 0.0 {
            refill_per_sec
        } else {
            0.0
        };
        Self {
            capacity: cap,
            refill_per_sec: rate,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn from_policy(policy: &P2pGuardPolicy) -> Self {
        Self::new(policy.rate_limit_capacity, policy.rate_limit_refill_per_sec)
    }

    /// Consome 1 token para `key` no instante atual. Retorna `false` se o limite foi excedido.
    pub fn check_and_consume(&self, key: &K) -> bool {
        self.check_and_consume_at(key, Instant::now())
    }

    /// Variante determinística para testes com instante explícito.
    pub fn check_and_consume_at(&self, key: &K, now: Instant) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        let entry = map.entry(key.clone()).or_insert_with(|| Bucket {
            tokens: self.capacity,
            last_refill: now,
        });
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
    order: VecDeque<([u8; 32], [u8; 32], u64)>,
}

impl AfirReplayGuard {
    pub fn new(policy: AfirReplayPolicy) -> Self {
        Self {
            policy,
            seen: HashMap::new(),
            order: VecDeque::new(),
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

    /// Restaura uma entrada persistida em WAL durante a recuperação de inicialização.
    pub fn restore_entry(&mut self, sender: [u8; 32], message_id: [u8; 32], timestamp_secs: u64) {
        let key = (sender, message_id);
        if self.seen.insert(key, timestamp_secs).is_none() {
            self.order.push_back((sender, message_id, timestamp_secs));
        }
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

        self.seen.insert(key, timestamp_secs);
        self.order.push_back((sender, message_id, timestamp_secs));
        Ok(())
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some(&(sender, msg_id, ts)) = self.order.front() {
            if now_secs.saturating_sub(ts) > self.policy.max_age_secs {
                self.order.pop_front();
                if self.seen.get(&(sender, msg_id)).copied() == Some(ts) {
                    self.seen.remove(&(sender, msg_id));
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
}
