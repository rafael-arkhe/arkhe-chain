//! Contratos fail-closed de quarentena persistente, banimento exponencial e propagação de
//! revogação para o middleware `arkhe-p2p-guard` (`I-12`, `I-14`, `P2P-AC25`, `P2P-AC26`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;

#[cfg(feature = "libp2p")]
use crate::{PeerAdmissionError, PeerAdmissionPolicy};

const DEFAULT_VIOLATION_THRESHOLD: u32 = 3;
const DEFAULT_BASE_BAN_SECS: u64 = 30;
const DEFAULT_MAX_BAN_SECS: u64 = 86_400;
const DEFAULT_BACKOFF_MULTIPLIER: u32 = 2;
const DEFAULT_VIOLATION_WINDOW_SECS: u64 = 300;
const DEFAULT_REVOCATION_CHANNEL_CAPACITY: usize = 256;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Classificação das violações P2P que alimentam a quarentena persistente.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    /// Excesso de requisições além do `TokenBucketRateLimiter`.
    RateLimitExceeded,
    /// Tentativa de conexão ou requisição rejeitada por ACL / stake / reputação.
    AclDenied,
    /// Falha no handshake P0 KYA/BSL (assinatura, mandato ou status inválido).
    HandshakeFailed,
    /// Saturação abusiva ou violação de protocolo P2P.
    ProtocolViolation,
}

impl ViolationKind {
    /// Representação canônica estável para persistência (ex.: coluna SQLite) e auditoria.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::AclDenied => "acl_denied",
            Self::HandshakeFailed => "handshake_failed",
            Self::ProtocolViolation => "protocol_violation",
        }
    }

    /// Reconstrução determinística a partir da representação canônica persistida.
    pub fn parse_canonical(raw: &str) -> Result<Self, QuarantineError> {
        match raw {
            "rate_limit_exceeded" => Ok(Self::RateLimitExceeded),
            "acl_denied" => Ok(Self::AclDenied),
            "handshake_failed" => Ok(Self::HandshakeFailed),
            "protocol_violation" => Ok(Self::ProtocolViolation),
            other => Err(QuarantineError::Persistence(format!(
                "tipo de violação persistido desconhecido: '{other}'"
            ))),
        }
    }
}

impl fmt::Display for ViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Política de quarentena persistente e banimento com backoff exponencial.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePolicy {
    /// Quantidade de violações dentro da janela necessária para acionar banimento.
    pub violation_threshold: u32,
    /// Duração inicial de banimento (em segundos) no primeiro strike.
    pub base_ban_secs: u64,
    /// Teto máximo de banimento (em segundos) após escalonamento exponencial.
    pub max_ban_secs: u64,
    /// Fator multiplicador do backoff exponencial entre strikes consecutivos (`>= 1`).
    pub backoff_multiplier: u32,
    /// Janela temporal (em segundos) para agrupamento de violações antes de zerar o contador.
    pub violation_window_secs: u64,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            violation_threshold: DEFAULT_VIOLATION_THRESHOLD,
            base_ban_secs: DEFAULT_BASE_BAN_SECS,
            max_ban_secs: DEFAULT_MAX_BAN_SECS,
            backoff_multiplier: DEFAULT_BACKOFF_MULTIPLIER,
            violation_window_secs: DEFAULT_VIOLATION_WINDOW_SECS,
        }
    }
}

impl QuarantinePolicy {
    /// Valida invariantes fail-closed da política de quarentena.
    pub fn validate(&self) -> Result<(), QuarantineError> {
        if self.violation_threshold == 0 {
            return Err(QuarantineError::InvalidPolicy(
                "violation_threshold deve ser >= 1".to_string(),
            ));
        }
        if self.base_ban_secs == 0 {
            return Err(QuarantineError::InvalidPolicy(
                "base_ban_secs deve ser >= 1".to_string(),
            ));
        }
        if self.max_ban_secs < self.base_ban_secs {
            return Err(QuarantineError::InvalidPolicy(
                "max_ban_secs deve ser >= base_ban_secs".to_string(),
            ));
        }
        if self.backoff_multiplier == 0 {
            return Err(QuarantineError::InvalidPolicy(
                "backoff_multiplier deve ser >= 1".to_string(),
            ));
        }
        if self.violation_window_secs == 0 {
            return Err(QuarantineError::InvalidPolicy(
                "violation_window_secs deve ser >= 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Calcula a duração de banimento (em segundos) para o `strike_count` (1-indexado)
    /// com backoff exponencial saturado em `max_ban_secs`.
    pub fn ban_duration_for_strike(&self, strike_count: u32) -> u64 {
        let exponent = strike_count.saturating_sub(1);
        let factor = u64::from(self.backoff_multiplier.max(1)).saturating_pow(exponent);
        self.base_ban_secs
            .saturating_mul(factor)
            .clamp(1, self.max_ban_secs.max(1))
    }
}

/// Estado persistido de violações e quarentena de um peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub peer_id: String,
    pub violations: u32,
    pub strike_count: u32,
    pub banned_until_unix_secs: u64,
    pub last_violation_unix_secs: u64,
    pub last_reason: ViolationKind,
    pub updated_at_unix_secs: u64,
}

impl QuarantineRecord {
    /// Indica se o peer encontra-se atualmente banido no instante `now_unix_secs`.
    pub fn is_quarantined_at(&self, now_unix_secs: u64) -> bool {
        self.banned_until_unix_secs > now_unix_secs
    }
}

/// Sinal estruturado de propagação de revogação emitido para a camada de status/governança
/// sempre que um peer entra em quarentena persistente (`P2P-AC26`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationSignal {
    pub peer_id: String,
    pub reason: ViolationKind,
    pub violations: u32,
    pub strike_count: u32,
    pub banned_until_unix_secs: u64,
    pub emitted_at_unix_secs: u64,
    /// Digest BLAKE3 determinístico com separação de domínio para auditoria e deduplicação.
    pub signal_digest: [u8; 32],
}

impl RevocationSignal {
    /// Constrói um [`RevocationSignal`] com `signal_digest` calculado deterministicamente.
    pub fn new(
        peer_id: String,
        reason: ViolationKind,
        violations: u32,
        strike_count: u32,
        banned_until_unix_secs: u64,
        emitted_at_unix_secs: u64,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:P2P_GUARD:REVOCATION_SIGNAL:v1");
        hasher.update(&[0u8]);
        hasher.update(&(peer_id.len() as u64).to_be_bytes());
        hasher.update(peer_id.as_bytes());
        hasher.update(reason.as_str().as_bytes());
        hasher.update(&violations.to_be_bytes());
        hasher.update(&strike_count.to_be_bytes());
        hasher.update(&banned_until_unix_secs.to_be_bytes());
        hasher.update(&emitted_at_unix_secs.to_be_bytes());
        let signal_digest = *hasher.finalize().as_bytes();
        Self {
            peer_id,
            reason,
            violations,
            strike_count,
            banned_until_unix_secs,
            emitted_at_unix_secs,
            signal_digest,
        }
    }
}

/// Resultado de registrar uma violação de segurança P2P no [`PeerQuarantineManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuarantineDecision {
    /// Violação contabilizada, mas ainda abaixo do limiar de banimento.
    Warning {
        violations: u32,
        remaining_before_ban: u32,
    },
    /// Peer colocado (ou mantido) em quarentena persistente com sinal de revogação associado.
    Quarantined {
        record: QuarantineRecord,
        signal: RevocationSignal,
    },
}

/// Erros fail-closed do subsistema de quarentena persistente e propagação de revogação.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum QuarantineError {
    #[error("política de quarentena inválida (fail-closed): {0}")]
    InvalidPolicy(String),
    #[error("armazenamento persistente de quarentena indisponível (fail-closed): {0}")]
    StoreUnavailable(String),
    #[error("trava interna de quarentena envenenada (fail-closed)")]
    LockPoisoned,
    #[error("falha de persistência de quarentena (fail-closed): {0}")]
    Persistence(String),
    #[error("falha ao propagar sinal de revogação (fail-closed): {0}")]
    BroadcastFailed(String),
}

/// Contrato fail-closed de persistência durável para registros de quarentena de peers.
pub trait QuarantineStore: Send + Sync {
    /// Carrega o registro de quarentena de `peer_id`, se existir.
    fn load_record(&self, peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError>;

    /// Persiste atomicamente o registro de quarentena de um peer.
    fn save_record(&self, record: &QuarantineRecord) -> Result<(), QuarantineError>;

    /// Lista todos os peers atualmente em quarentena no instante `now_unix_secs`.
    fn list_active_quarantines(
        &self,
        now_unix_secs: u64,
    ) -> Result<Vec<QuarantineRecord>, QuarantineError>;

    /// Remove o registro de quarentena de `peer_id` (ex.: limpeza administrativa).
    fn remove_record(&self, peer_id: &str) -> Result<bool, QuarantineError>;
}

/// Contrato para propagação de sinais de revogação/quarentena à camada de status/governança.
pub trait RevocationBroadcaster: Send + Sync {
    /// Emite um sinal de revogação para consumidores de governança/status.
    fn broadcast_revocation(&self, signal: RevocationSignal) -> Result<(), QuarantineError>;
}

/// Implementação fail-closed que recusa qualquer leitura/escrita quando nenhum store durável
/// foi configurado.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllQuarantineStore;

impl QuarantineStore for DenyAllQuarantineStore {
    fn load_record(&self, _peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError> {
        Err(QuarantineError::StoreUnavailable(
            "nenhum QuarantineStore configurado".to_string(),
        ))
    }

    fn save_record(&self, _record: &QuarantineRecord) -> Result<(), QuarantineError> {
        Err(QuarantineError::StoreUnavailable(
            "nenhum QuarantineStore configurado".to_string(),
        ))
    }

    fn list_active_quarantines(
        &self,
        _now_unix_secs: u64,
    ) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        Err(QuarantineError::StoreUnavailable(
            "nenhum QuarantineStore configurado".to_string(),
        ))
    }

    fn remove_record(&self, _peer_id: &str) -> Result<bool, QuarantineError> {
        Err(QuarantineError::StoreUnavailable(
            "nenhum QuarantineStore configurado".to_string(),
        ))
    }
}

/// Implementação em memória de [`QuarantineStore`] (para testes unitários e modo volátil explícito).
#[derive(Clone, Debug, Default)]
pub struct InMemoryQuarantineStore {
    records: Arc<RwLock<HashMap<String, QuarantineRecord>>>,
}

impl InMemoryQuarantineStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl QuarantineStore for InMemoryQuarantineStore {
    fn load_record(&self, peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError> {
        let guard = self
            .records
            .read()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        Ok(guard.get(peer_id).cloned())
    }

    fn save_record(&self, record: &QuarantineRecord) -> Result<(), QuarantineError> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        guard.insert(record.peer_id.clone(), record.clone());
        Ok(())
    }

    fn list_active_quarantines(
        &self,
        now_unix_secs: u64,
    ) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        let guard = self
            .records
            .read()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        Ok(guard
            .values()
            .filter(|rec| rec.is_quarantined_at(now_unix_secs))
            .cloned()
            .collect())
    }

    fn remove_record(&self, peer_id: &str) -> Result<bool, QuarantineError> {
        let mut guard = self
            .records
            .write()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        Ok(guard.remove(peer_id).is_some())
    }
}

/// Emissor de sinais de revogação baseado em canal `tokio::sync::broadcast` limitado.
///
/// Mantém também o último conjunto recente de sinais não bloqueante: se nenhum assinante
/// estiver conectado no momento do disparo, não falha a aplicação da quarentena local.
#[derive(Clone, Debug)]
pub struct BroadcastRevocationBroadcaster {
    sender: broadcast::Sender<RevocationSignal>,
}

impl Default for BroadcastRevocationBroadcaster {
    fn default() -> Self {
        Self::new(DEFAULT_REVOCATION_CHANNEL_CAPACITY)
    }
}

impl BroadcastRevocationBroadcaster {
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self { sender }
    }

    /// Inscreve um consumidor de governança/status para receber sinais de revogação.
    pub fn subscribe(&self) -> broadcast::Receiver<RevocationSignal> {
        self.sender.subscribe()
    }
}

impl RevocationBroadcaster for BroadcastRevocationBroadcaster {
    fn broadcast_revocation(&self, signal: RevocationSignal) -> Result<(), QuarantineError> {
        let _ = self.sender.send(signal);
        Ok(())
    }
}

/// Emissor no-op explícito para cenários sem camada de propagação externa.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopRevocationBroadcaster;

impl RevocationBroadcaster for NoopRevocationBroadcaster {
    fn broadcast_revocation(&self, _signal: RevocationSignal) -> Result<(), QuarantineError> {
        Ok(())
    }
}

/// Gerenciador fail-closed de quarentena persistente, backoff exponencial e propagação de
/// revogação por peer.
#[derive(Clone)]
pub struct PeerQuarantineManager {
    policy: QuarantinePolicy,
    store: Arc<dyn QuarantineStore>,
    broadcaster: Arc<dyn RevocationBroadcaster>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    write_lock: Arc<Mutex<()>>,
}

impl PeerQuarantineManager {
    /// Constrói o gerenciador validando a política em modo fail-closed.
    pub fn new(
        policy: QuarantinePolicy,
        store: Arc<dyn QuarantineStore>,
        broadcaster: Arc<dyn RevocationBroadcaster>,
    ) -> Result<Self, QuarantineError> {
        policy.validate()?;
        Ok(Self {
            policy,
            store,
            broadcaster,
            clock: Arc::new(current_unix_secs),
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Injeta um relógio determinístico (Unix secs) para testes de backoff e expiração.
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Retorna a política de quarentena ativa.
    pub fn policy(&self) -> QuarantinePolicy {
        self.policy
    }

    /// Retorna o instante atual (Unix secs) do relógio configurado.
    pub fn current_unix_secs(&self) -> u64 {
        (self.clock)()
    }

    /// Verifica se `peer_id` está atualmente em quarentena persistente (fail-closed em erro do store).
    pub fn check_quarantined(
        &self,
        peer_id: &str,
    ) -> Result<Option<QuarantineRecord>, QuarantineError> {
        let now = (self.clock)();
        let Some(record) = self.store.load_record(peer_id)? else {
            return Ok(None);
        };
        if record.is_quarantined_at(now) {
            Ok(Some(record))
        } else {
            Ok(None)
        }
    }

    /// Lista todos os peers com quarentena ativa no instante atual.
    pub fn list_active_quarantines(&self) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        let now = (self.clock)();
        self.store.list_active_quarantines(now)
    }

    /// Carrega o registro bruto persistido para `peer_id`.
    pub fn load_record(&self, peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError> {
        self.store.load_record(peer_id)
    }

    /// Registra uma violação para `peer_id`, persiste o estado e, ao atingir
    /// `policy.violation_threshold`, aplica banimento exponencial durável e propaga
    /// um [`RevocationSignal`] para a camada de status/governança.
    pub fn record_violation(
        &self,
        peer_id: &str,
        kind: ViolationKind,
    ) -> Result<QuarantineDecision, QuarantineError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let now = (self.clock)();
        let existing = self.store.load_record(peer_id)?;

        let mut record = match existing {
            Some(mut rec) => {
                if rec.is_quarantined_at(now) {
                    rec.violations = rec.violations.saturating_add(1);
                    rec.last_violation_unix_secs = now;
                    rec.last_reason = kind;
                    rec.updated_at_unix_secs = now;
                    self.store.save_record(&rec)?;
                    let signal = RevocationSignal::new(
                        rec.peer_id.clone(),
                        kind,
                        rec.violations,
                        rec.strike_count,
                        rec.banned_until_unix_secs,
                        now,
                    );
                    self.broadcaster.broadcast_revocation(signal.clone())?;
                    return Ok(QuarantineDecision::Quarantined {
                        record: rec,
                        signal,
                    });
                }

                // Se a janela anterior expirou após o fim de eventual banimento, reinicia
                // apenas o contador de violações mantendo `strike_count` para backoff exponencial.
                if now.saturating_sub(rec.last_violation_unix_secs)
                    > self.policy.violation_window_secs
                {
                    rec.violations = 0;
                }
                rec.violations = rec.violations.saturating_add(1);
                rec.last_violation_unix_secs = now;
                rec.last_reason = kind;
                rec.updated_at_unix_secs = now;
                rec
            }
            None => QuarantineRecord {
                peer_id: peer_id.to_string(),
                violations: 1,
                strike_count: 0,
                banned_until_unix_secs: 0,
                last_violation_unix_secs: now,
                last_reason: kind,
                updated_at_unix_secs: now,
            },
        };

        if record.violations >= self.policy.violation_threshold {
            record.strike_count = record.strike_count.saturating_add(1);
            let ban_secs = self.policy.ban_duration_for_strike(record.strike_count);
            record.banned_until_unix_secs = now.saturating_add(ban_secs);
            let trigger_violations = record.violations;
            record.violations = 0;
            record.updated_at_unix_secs = now;

            self.store.save_record(&record)?;

            let signal = RevocationSignal::new(
                record.peer_id.clone(),
                kind,
                trigger_violations,
                record.strike_count,
                record.banned_until_unix_secs,
                now,
            );
            self.broadcaster.broadcast_revocation(signal.clone())?;
            Ok(QuarantineDecision::Quarantined { record, signal })
        } else {
            let remaining = self
                .policy
                .violation_threshold
                .saturating_sub(record.violations);
            self.store.save_record(&record)?;
            Ok(QuarantineDecision::Warning {
                violations: record.violations,
                remaining_before_ban: remaining,
            })
        }
    }
}

/// Política fail-closed composta que acopla [`PeerQuarantineManager`] (quarentena persistente)
/// antes da política de admissão interna (`PeerAllowlist`, `StakeAdmissionPolicy` ou
/// `ReputationStakeAdmissionPolicy`).
///
/// Qualquer indisponibilidade do armazenamento de quarentena falha fechado
/// (`PeerAdmissionError::QuarantineStoreUnavailable`).
#[cfg(feature = "libp2p")]
#[derive(Clone)]
pub struct GuardAdmissionPolicy {
    inner: Arc<dyn PeerAdmissionPolicy>,
    quarantine: Arc<PeerQuarantineManager>,
}

#[cfg(feature = "libp2p")]
impl GuardAdmissionPolicy {
    /// Constrói a política de admissão protegida por quarentena persistente fail-closed.
    pub fn new(
        inner: Arc<dyn PeerAdmissionPolicy>,
        quarantine: Arc<PeerQuarantineManager>,
    ) -> Self {
        Self { inner, quarantine }
    }

    /// Retorna referência ao gerenciador de quarentena acoplado.
    pub fn quarantine_manager(&self) -> &Arc<PeerQuarantineManager> {
        &self.quarantine
    }

    /// Registra uma violação de segurança P2P para `peer_id`.
    pub fn record_violation(
        &self,
        peer_id: &libp2p_identity::PeerId,
        kind: ViolationKind,
    ) -> Result<QuarantineDecision, QuarantineError> {
        self.quarantine.record_violation(&peer_id.to_string(), kind)
    }
}

#[cfg(feature = "libp2p")]
impl PeerAdmissionPolicy for GuardAdmissionPolicy {
    fn check_peer(&self, peer_id: &libp2p_identity::PeerId) -> Result<(), PeerAdmissionError> {
        let peer_str = peer_id.to_string();
        match self.quarantine.check_quarantined(&peer_str) {
            Ok(Some(record)) => {
                return Err(PeerAdmissionError::Quarantined {
                    peer_id: peer_str,
                    banned_until_unix_secs: record.banned_until_unix_secs,
                    violations: record.violations,
                    reason: record.last_reason.to_string(),
                });
            }
            Ok(None) => {}
            Err(err) => {
                return Err(PeerAdmissionError::QuarantineStoreUnavailable {
                    reason: err.to_string(),
                });
            }
        }
        self.inner.check_peer(peer_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn quarantine_policy_rejects_invalid_bounds_and_computes_exponential_backoff() {
        let bad = QuarantinePolicy {
            violation_threshold: 0,
            ..QuarantinePolicy::default()
        };
        assert!(matches!(
            bad.validate(),
            Err(QuarantineError::InvalidPolicy(_))
        ));

        let policy = QuarantinePolicy {
            violation_threshold: 2,
            base_ban_secs: 10,
            max_ban_secs: 50,
            backoff_multiplier: 2,
            violation_window_secs: 60,
        };
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(policy.ban_duration_for_strike(1), 10);
        assert_eq!(policy.ban_duration_for_strike(2), 20);
        assert_eq!(policy.ban_duration_for_strike(3), 40);
        assert_eq!(policy.ban_duration_for_strike(4), 50); // clamped at max_ban_secs
    }

    #[test]
    fn manager_escalates_exponential_backoff_and_emits_revocation_signal() {
        let now = Arc::new(AtomicU64::new(1_000));
        let store = Arc::new(InMemoryQuarantineStore::new());
        let broadcaster = Arc::new(BroadcastRevocationBroadcaster::new(16));
        let mut rx = broadcaster.subscribe();

        let policy = QuarantinePolicy {
            violation_threshold: 2,
            base_ban_secs: 30,
            max_ban_secs: 300,
            backoff_multiplier: 2,
            violation_window_secs: 60,
        };
        let manager = PeerQuarantineManager::new(policy, store, broadcaster)
            .expect("política válida")
            .with_clock({
                let now = Arc::clone(&now);
                move || now.load(Ordering::SeqCst)
            });

        // 1ª violação: aviso
        assert_eq!(
            manager.record_violation("peer-1", ViolationKind::RateLimitExceeded),
            Ok(QuarantineDecision::Warning {
                violations: 1,
                remaining_before_ban: 1
            })
        );
        assert_eq!(manager.check_quarantined("peer-1"), Ok(None));

        // 2ª violação: strike 1 -> banido por 30s (até 1_030)
        let decision1 = manager
            .record_violation("peer-1", ViolationKind::RateLimitExceeded)
            .expect("strike 1");
        match decision1 {
            QuarantineDecision::Quarantined { record, signal } => {
                assert_eq!(record.strike_count, 1);
                assert_eq!(record.banned_until_unix_secs, 1_030);
                assert_eq!(signal.peer_id, "peer-1");
                assert_eq!(signal.reason, ViolationKind::RateLimitExceeded);
                let received = rx.try_recv().expect("sinal de revogação recebido");
                assert_eq!(received, signal);
            }
            other => panic!("esperado Quarantined, obtido {other:?}"),
        }
        assert!(manager.check_quarantined("peer-1").unwrap().is_some());

        // Avança tempo além do 1º banimento (1_031) e provoca reincidência
        now.store(1_031, Ordering::SeqCst);
        assert_eq!(manager.check_quarantined("peer-1"), Ok(None));

        assert!(matches!(
            manager.record_violation("peer-1", ViolationKind::HandshakeFailed),
            Ok(QuarantineDecision::Warning { .. })
        ));
        let decision2 = manager
            .record_violation("peer-1", ViolationKind::HandshakeFailed)
            .expect("strike 2");
        match decision2 {
            QuarantineDecision::Quarantined { record, signal } => {
                assert_eq!(record.strike_count, 2);
                assert_eq!(record.banned_until_unix_secs, 1_031 + 60);
                assert_eq!(signal.strike_count, 2);
                assert_eq!(signal.reason, ViolationKind::HandshakeFailed);
            }
            other => panic!("esperado Quarantined no strike 2, obtido {other:?}"),
        }
    }

    #[cfg(feature = "libp2p")]
    #[test]
    fn guard_admission_policy_fails_closed_when_store_unavailable_or_peer_quarantined() {
        let peer = libp2p_identity::PeerId::random();
        let allowlist = Arc::new(crate::PeerAllowlist::new([peer]));

        // Store indisponível -> fail-closed mesmo para peer na allowlist
        let broken_manager = Arc::new(
            PeerQuarantineManager::new(
                QuarantinePolicy::default(),
                Arc::new(DenyAllQuarantineStore),
                Arc::new(NoopRevocationBroadcaster),
            )
            .expect("manager com DenyAllQuarantineStore"),
        );
        let broken_policy = GuardAdmissionPolicy::new(allowlist.clone(), broken_manager);
        assert!(matches!(
            broken_policy.check_peer(&peer),
            Err(PeerAdmissionError::QuarantineStoreUnavailable { .. })
        ));

        // Peer em quarentena -> negado mesmo estando na allowlist
        let store = Arc::new(InMemoryQuarantineStore::new());
        let policy = QuarantinePolicy {
            violation_threshold: 1,
            base_ban_secs: 60,
            max_ban_secs: 600,
            backoff_multiplier: 2,
            violation_window_secs: 60,
        };
        let manager = Arc::new(
            PeerQuarantineManager::new(policy, store, Arc::new(NoopRevocationBroadcaster))
                .expect("manager válido")
                .with_clock(|| 2_000),
        );
        let guard_policy = GuardAdmissionPolicy::new(allowlist, manager);
        assert_eq!(guard_policy.check_peer(&peer), Ok(()));

        let _ = guard_policy
            .record_violation(&peer, ViolationKind::RateLimitExceeded)
            .expect("quarentena");
        assert!(matches!(
            guard_policy.check_peer(&peer),
            Err(PeerAdmissionError::Quarantined {
                banned_until_unix_secs: 2_060,
                ..
            })
        ));
    }
}
