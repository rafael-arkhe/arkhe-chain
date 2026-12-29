//! Ponte fail-closed de admissão de pares `libp2p` ligada a [`AgentReputation`]
//! (`arkhe-openclaw`) e [`ValidatorRegistry`] (`arkhe-consensus-core`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use arkhe_consensus_core::ValidatorRegistry;
use arkhe_core::{from_canonical_cbor, to_canonical_cbor, Digest32};
use arkhe_openclaw::reputation::{ReputationStateSnapshot, ValidatorPubkey};
use arkhe_p2p_guard::{
    peer_id_from_ed25519_pubkey, PeerAdmissionError, PeerAdmissionPolicy, StakeAdmissionConfig,
};
use libp2p_identity::PeerId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::kya_handshake::{
    PeerAdmissionVerifier, PeerHandshakeCredentials, PeerHandshakeError, VerifiedPeerAdmission,
};

/// Tamanho máximo aceito para o arquivo de snapshot de admissão anti-Sybil (16 MiB).
pub const MAX_ADMISSION_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Formato serializável de arquivo de snapshot anti-Sybil carregado pelo OmniNode.
///
/// Suporta serialização determinística em CBOR canônico (formato primário, compatível
/// com mapas indexados por chave pública Ed25519 `[u8; 32]`) e decodificação JSON
/// quando o payload inicia com `{`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionSnapshotFile {
    pub reputation_snapshot: ReputationStateSnapshot,
    #[serde(default)]
    pub validator_registry: Option<ValidatorRegistry>,
    pub captured_at_unix_secs: u64,
    #[serde(default)]
    pub expected_reputation_state_root: Option<Digest32>,
    #[serde(default)]
    pub config: Option<StakeAdmissionConfig>,
}

impl AdmissionSnapshotFile {
    /// Serializa o arquivo de snapshot em CBOR canônico (RFC 8949).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, AdmissionLoadError> {
        to_canonical_cbor(self).map_err(|err| AdmissionLoadError::Decode(err.to_string()))
    }

    /// Decodifica um [`AdmissionSnapshotFile`] a partir de bytes em CBOR canônico ou JSON.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AdmissionLoadError> {
        if bytes.is_empty() {
            return Err(AdmissionLoadError::Decode(
                "arquivo de snapshot de admissão vazio".to_string(),
            ));
        }
        if bytes.len() > MAX_ADMISSION_SNAPSHOT_BYTES {
            return Err(AdmissionLoadError::Decode(format!(
                "arquivo de snapshot excede o limite máximo de {MAX_ADMISSION_SNAPSHOT_BYTES} bytes"
            )));
        }
        let first_non_ws = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
        if first_non_ws == Some(b'{') {
            arkhe_core::from_strict_json_slice(bytes)
                .map_err(|err| AdmissionLoadError::Decode(err.to_string()))
        } else {
            from_canonical_cbor(bytes).map_err(|err| AdmissionLoadError::Decode(err.to_string()))
        }
    }
}

/// Erros fail-closed ao carregar ou validar um arquivo de snapshot de admissão em disco.
#[derive(Debug, Error)]
pub enum AdmissionLoadError {
    #[error("falha de E/S ao ler snapshot de admissão em '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao decodificar arquivo de snapshot de admissão: {0}")]
    Decode(String),
    #[error("snapshot de reputação inválido na validação criptográfica: {0}")]
    InvalidSnapshot(String),
    #[error("divergência de reputation_state_root: esperado {expected}, obtido {actual}")]
    StateRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("raiz esperada OMNINODE_EXPECTED_REPUTATION_ROOT inválida: {0}")]
    InvalidExpectedRootHex(String),
}

/// Carrega e valida criptograficamente um snapshot anti-Sybil a partir de `path`.
///
/// Abre o arquivo em descritor único sem seguir links simbólicos (`O_NOFOLLOW` + `O_NONBLOCK`
/// em Unix), valida `is_file()` e o teto [`MAX_ADMISSION_SNAPSHOT_BYTES`] via `fstat` e lê de
/// forma limitada com `Read::take(MAX_ADMISSION_SNAPSHOT_BYTES + 1)`.
///
/// Verifica a integridade interna do [`ReputationStateSnapshot`] e, quando informado,
/// valida a pinagem de `reputation_state_root` contra `expected_root` e contra
/// `AdmissionSnapshotFile::expected_reputation_state_root`.
pub fn load_admission_snapshot_from_path(
    path: &Path,
    expected_root: Option<Digest32>,
) -> Result<(StakeAdmissionConfig, ReputationStakeSnapshot), AdmissionLoadError> {
    let bytes = arkhe_core::read_regular_file_bounded(path, MAX_ADMISSION_SNAPSHOT_BYTES, false)
        .map_err(|source| AdmissionLoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let file = AdmissionSnapshotFile::from_bytes(&bytes)?;

    file.reputation_snapshot
        .validate()
        .map_err(|err| AdmissionLoadError::InvalidSnapshot(err.to_string()))?;

    let actual_root = file.reputation_snapshot.reputation_state_root();
    if let Some(file_expected_root) = file.expected_reputation_state_root {
        if actual_root != file_expected_root {
            return Err(AdmissionLoadError::StateRootMismatch {
                expected: file_expected_root,
                actual: actual_root,
            });
        }
    }
    if let Some(pinned_root) = expected_root {
        if actual_root != pinned_root {
            return Err(AdmissionLoadError::StateRootMismatch {
                expected: pinned_root,
                actual: actual_root,
            });
        }
    }

    let effective_expected_root = expected_root
        .or(file.expected_reputation_state_root)
        .or(Some(actual_root));
    let config = file.config.unwrap_or_default();
    let snapshot = ReputationStakeSnapshot::new(
        file.reputation_snapshot,
        file.validator_registry,
        file.captured_at_unix_secs,
        effective_expected_root,
    );

    Ok((config, snapshot))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pubkey_hex(pk: &ValidatorPubkey) -> String {
    hex::encode(pk)
}

/// Instantâneo verificado de reputação e registro de validadores usado pela política de admissão.
#[derive(Clone, Debug)]
pub struct ReputationStakeSnapshot {
    pub reputation_snapshot: ReputationStateSnapshot,
    pub validator_registry: Option<ValidatorRegistry>,
    pub captured_at_unix_secs: u64,
    pub expected_reputation_state_root: Option<Digest32>,
    peer_index: HashMap<PeerId, ValidatorPubkey>,
}

impl ReputationStakeSnapshot {
    /// Constrói o snapshot de admissão indexando os `PeerId` derivados das chaves Ed25519.
    pub fn new(
        reputation_snapshot: ReputationStateSnapshot,
        validator_registry: Option<ValidatorRegistry>,
        captured_at_unix_secs: u64,
        expected_reputation_state_root: Option<Digest32>,
    ) -> Self {
        let mut peer_index = HashMap::new();
        for pubkey in reputation_snapshot.reputations().keys() {
            if let Some(peer_id) = peer_id_from_ed25519_pubkey(pubkey) {
                peer_index.insert(peer_id, *pubkey);
            }
        }
        Self {
            reputation_snapshot,
            validator_registry,
            captured_at_unix_secs,
            expected_reputation_state_root,
            peer_index,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompiledPeerDecision {
    Admit,
    Jailed,
    InProbation,
    InsufficientStake { actual: u64, required: u64 },
    InsufficientReputation { actual_bps: u32, required_bps: u32 },
}

#[derive(Clone, Debug)]
enum CompiledSnapshotState {
    Missing,
    InvalidStateRoot,
    Ready {
        captured_at_unix_secs: u64,
        decisions: HashMap<PeerId, CompiledPeerDecision>,
    },
}

fn compile_reputation_snapshot(
    config: &StakeAdmissionConfig,
    snapshot: &ReputationStakeSnapshot,
) -> Result<CompiledSnapshotState, PeerAdmissionError> {
    if snapshot.reputation_snapshot.validate().is_err() {
        return Err(PeerAdmissionError::StateRootMismatch);
    }
    if let Some(expected_root) = snapshot.expected_reputation_state_root {
        if snapshot.reputation_snapshot.reputation_state_root() != expected_root {
            return Err(PeerAdmissionError::StateRootMismatch);
        }
    }

    let required_stake = config
        .min_bonded_stake
        .max(snapshot.reputation_snapshot.min_bond());

    let registry_index = snapshot.validator_registry.as_ref().map(|registry| {
        let mut active_by_pubkey = HashMap::new();
        for id in registry.active_validator_ids() {
            if let Some(validator) = registry.get(&id) {
                if let Some(pk) = validator.ed25519_pubkey {
                    active_by_pubkey.insert(pk, (validator.jailed, validator.bond_amount));
                }
            }
        }
        let mut jailed_pubkeys = HashSet::new();
        for id in registry.jailed_validators() {
            if let Some(validator) = registry.get(id) {
                if let Some(pk) = validator.ed25519_pubkey {
                    jailed_pubkeys.insert(pk);
                }
            }
        }
        (active_by_pubkey, jailed_pubkeys)
    });

    let mut decisions = HashMap::with_capacity(snapshot.peer_index.len());
    for (&peer_id, pubkey) in &snapshot.peer_index {
        let peer_str = peer_id.to_string();
        let pk_hex = pubkey_hex(pubkey);

        if snapshot.reputation_snapshot.is_jailed(&peer_str)
            || snapshot.reputation_snapshot.is_jailed(&pk_hex)
        {
            decisions.insert(peer_id, CompiledPeerDecision::Jailed);
            continue;
        }

        let Some(rep) = snapshot.reputation_snapshot.get(pubkey) else {
            continue;
        };

        if rep.bonded_stake() < required_stake {
            decisions.insert(
                peer_id,
                CompiledPeerDecision::InsufficientStake {
                    actual: rep.bonded_stake(),
                    required: required_stake,
                },
            );
            continue;
        }

        if !rep.is_past_probation(config.current_epoch) {
            decisions.insert(peer_id, CompiledPeerDecision::InProbation);
            continue;
        }

        if rep.reputation_bps() < config.min_reputation_bps {
            decisions.insert(
                peer_id,
                CompiledPeerDecision::InsufficientReputation {
                    actual_bps: rep.reputation_bps(),
                    required_bps: config.min_reputation_bps,
                },
            );
            continue;
        }

        if let Some((active_by_pubkey, jailed_pubkeys)) = &registry_index {
            match active_by_pubkey.get(pubkey) {
                Some(&(true, _)) => {
                    decisions.insert(peer_id, CompiledPeerDecision::Jailed);
                }
                Some(&(false, bond_amount)) if bond_amount < required_stake => {
                    decisions.insert(
                        peer_id,
                        CompiledPeerDecision::InsufficientStake {
                            actual: bond_amount,
                            required: required_stake,
                        },
                    );
                }
                Some(&(false, _)) => {
                    decisions.insert(peer_id, CompiledPeerDecision::Admit);
                }
                None => {
                    if jailed_pubkeys.contains(pubkey) {
                        decisions.insert(peer_id, CompiledPeerDecision::Jailed);
                    }
                    // Ausente do registro de validadores: omitido -> UnregisteredPeer.
                }
            }
        } else {
            decisions.insert(peer_id, CompiledPeerDecision::Admit);
        }
    }

    Ok(CompiledSnapshotState::Ready {
        captured_at_unix_secs: snapshot.captured_at_unix_secs,
        decisions,
    })
}

#[derive(Clone, Debug)]
struct CompiledPolicyState {
    config: StakeAdmissionConfig,
    snapshot: CompiledSnapshotState,
}

/// Implementação fail-closed de [`PeerAdmissionPolicy`] baseada em `AgentReputation`
/// (`ReputationStateSnapshot`) e `ValidatorRegistry`.
///
/// Rejeita novos pares quando o snapshot estiver ausente, expirado, futuro além do
/// desvio permitido, com `reputation_state_root` divergente, sem stake mínimo, em
/// período probatório, encarcerado (jailed) ou abaixo do limiar de `reputation_bps`.
#[derive(Clone)]
pub struct ReputationStakeAdmissionPolicy {
    state: Arc<ArcSwap<CompiledPolicyState>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ReputationStakeAdmissionPolicy {
    /// Cria uma política sem snapshot ativo (fail-closed: nega todos os pares).
    pub fn empty(config: StakeAdmissionConfig) -> Self {
        Self {
            state: Arc::new(ArcSwap::from_pointee(CompiledPolicyState {
                config,
                snapshot: CompiledSnapshotState::Missing,
            })),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Cria uma política inicializada com um [`ReputationStakeSnapshot`] pré-validado.
    pub fn with_snapshot(config: StakeAdmissionConfig, snapshot: ReputationStakeSnapshot) -> Self {
        let compiled = compile_reputation_snapshot(&config, &snapshot)
            .unwrap_or(CompiledSnapshotState::InvalidStateRoot);
        Self {
            state: Arc::new(ArcSwap::from_pointee(CompiledPolicyState {
                config,
                snapshot: compiled,
            })),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Injeta um relógio determinístico para validação temporal do snapshot.
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Substitui atomicamente o snapshot de reputação e stake ativo após pré-validação e compilação,
    /// preservando a configuração atual.
    pub fn update_snapshot(
        &self,
        snapshot: Option<ReputationStakeSnapshot>,
    ) -> Result<(), PeerAdmissionError> {
        let config = self.config();
        self.update_snapshot_with_config(config, snapshot)
    }

    /// Substitui atomicamente a configuração e o snapshot de reputação/stake após pré-validação.
    pub fn update_snapshot_with_config(
        &self,
        config: StakeAdmissionConfig,
        snapshot: Option<ReputationStakeSnapshot>,
    ) -> Result<(), PeerAdmissionError> {
        let Some(snapshot) = snapshot else {
            self.state.store(Arc::new(CompiledPolicyState {
                config,
                snapshot: CompiledSnapshotState::Missing,
            }));
            return Ok(());
        };
        match compile_reputation_snapshot(&config, &snapshot) {
            Ok(compiled) => {
                self.state.store(Arc::new(CompiledPolicyState {
                    config,
                    snapshot: compiled,
                }));
                Ok(())
            }
            Err(err) => {
                self.state.store(Arc::new(CompiledPolicyState {
                    config,
                    snapshot: CompiledSnapshotState::InvalidStateRoot,
                }));
                Err(err)
            }
        }
    }

    /// Degrada atomicamente a política para o estado fail-closed `InvalidStateRoot`
    /// (por exemplo, após falha de recarga em runtime).
    pub fn mark_invalid_state_root(&self) {
        let config = self.config();
        self.state.store(Arc::new(CompiledPolicyState {
            config,
            snapshot: CompiledSnapshotState::InvalidStateRoot,
        }));
    }

    /// Indica se há um snapshot válido, não expirado e dentro do desvio temporal permitido.
    pub fn is_snapshot_ready(&self) -> bool {
        let state = self.state.load();
        let CompiledSnapshotState::Ready {
            captured_at_unix_secs,
            ..
        } = &state.snapshot
        else {
            return false;
        };
        let now = (self.clock)();
        if *captured_at_unix_secs > now.saturating_add(state.config.max_snapshot_future_skew_secs) {
            return false;
        }
        now.saturating_sub(*captured_at_unix_secs) <= state.config.max_snapshot_age_secs
    }

    /// Retorna a configuração de limiares ativa desta política.
    pub fn config(&self) -> StakeAdmissionConfig {
        self.state.load().config
    }
}

impl PeerAdmissionPolicy for ReputationStakeAdmissionPolicy {
    fn check_peer(&self, peer_id: &PeerId) -> Result<(), PeerAdmissionError> {
        let state = self.state.load();
        let CompiledSnapshotState::Ready {
            captured_at_unix_secs,
            decisions,
        } = &state.snapshot
        else {
            return match &state.snapshot {
                CompiledSnapshotState::Missing => Err(PeerAdmissionError::MissingSnapshot),
                CompiledSnapshotState::InvalidStateRoot => {
                    Err(PeerAdmissionError::StateRootMismatch)
                }
                CompiledSnapshotState::Ready { .. } => unreachable!(),
            };
        };

        let now = (self.clock)();
        if *captured_at_unix_secs > now.saturating_add(state.config.max_snapshot_future_skew_secs) {
            return Err(PeerAdmissionError::FutureSnapshot);
        }
        if now.saturating_sub(*captured_at_unix_secs) > state.config.max_snapshot_age_secs {
            return Err(PeerAdmissionError::ExpiredSnapshot);
        }

        match decisions.get(peer_id) {
            Some(CompiledPeerDecision::Admit) => Ok(()),
            Some(CompiledPeerDecision::Jailed) => Err(PeerAdmissionError::JailedPeer {
                peer_id: peer_id.to_string(),
            }),
            Some(CompiledPeerDecision::InProbation) => Err(PeerAdmissionError::InProbation {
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

/// Política composta fail-closed que exige aprovação tanto da política de stake/reputação
/// (`inner`) quanto de um handshake P0 KYA/BSL verificado e não expirado (`verifier`).
#[derive(Clone)]
pub struct KyaHandshakeAdmissionPolicy {
    inner: Arc<dyn PeerAdmissionPolicy>,
    verifier: Arc<dyn PeerAdmissionVerifier>,
    admitted: Arc<RwLock<HashMap<PeerId, VerifiedPeerAdmission>>>,
}

impl KyaHandshakeAdmissionPolicy {
    /// Cria a política composta em estado fail-closed (nenhum peer admitido inicialmente).
    pub fn new(
        inner: Arc<dyn PeerAdmissionPolicy>,
        verifier: Arc<dyn PeerAdmissionVerifier>,
    ) -> Self {
        Self {
            inner,
            verifier,
            admitted: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Executa a verificação P0 KYA/BSL do handshake de `peer_id`.
    ///
    /// Em caso de rejeição, remove qualquer admissão prévia do peer (fail-closed).
    pub fn verify_and_admit(
        &self,
        peer_id: &PeerId,
        credentials: &PeerHandshakeCredentials,
    ) -> Result<VerifiedPeerAdmission, PeerHandshakeError> {
        match self.verifier.verify_peer_handshake(peer_id, credentials) {
            Ok(admission) => {
                if let Ok(mut guard) = self.admitted.write() {
                    guard.insert(*peer_id, admission.clone());
                }
                Ok(admission)
            }
            Err(err) => {
                self.revoke_peer(peer_id);
                Err(err)
            }
        }
    }

    /// Revoga imediatamente a admissão em memória de `peer_id`.
    pub fn revoke_peer(&self, peer_id: &PeerId) {
        if let Ok(mut guard) = self.admitted.write() {
            guard.remove(peer_id);
        }
    }
}

impl PeerAdmissionPolicy for KyaHandshakeAdmissionPolicy {
    fn check_peer(&self, peer_id: &PeerId) -> Result<(), PeerAdmissionError> {
        self.inner.check_peer(peer_id)?;
        let now = self.verifier.current_unix_secs();
        let expired_at = {
            let Ok(guard) = self.admitted.read() else {
                return Err(PeerAdmissionError::Denied {
                    reason: "tabela de admissão KYA indisponível (fail-closed)".to_string(),
                });
            };
            match guard.get(peer_id) {
                None => {
                    return Err(PeerAdmissionError::Denied {
                        reason: PeerHandshakeError::HandshakeRequired {
                            peer_id: peer_id.to_string(),
                        }
                        .to_string(),
                    });
                }
                Some(admission) if now >= admission.expires_at_unix_secs => {
                    Some(admission.expires_at_unix_secs)
                }
                Some(_) => None,
            }
        };
        if let Some(expired_at) = expired_at {
            self.revoke_peer(peer_id);
            return Err(PeerAdmissionError::Denied {
                reason: PeerHandshakeError::AdmissionExpired {
                    peer_id: peer_id.to_string(),
                    expired_at,
                    now,
                }
                .to_string(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_consensus_core::EquivocationEvidence;
    use arkhe_openclaw::reputation::AgentReputationTracker;
    use arkhe_p2p_guard::ed25519_pubkey_from_keypair;
    use libp2p_identity::Keypair;
    use std::collections::HashSet;

    fn make_keypair_and_pk() -> (Keypair, PeerId, ValidatorPubkey) {
        let kp = Keypair::generate_ed25519();
        let peer_id = kp.public().to_peer_id();
        let pk = ed25519_pubkey_from_keypair(&kp).expect("chave pública Ed25519");
        (kp, peer_id, pk)
    }

    #[test]
    fn admission_fails_closed_on_missing_expired_and_divergent_snapshot_root() {
        let (_kp, peer_id, pk) = make_keypair_and_pk();
        let config = StakeAdmissionConfig {
            min_bonded_stake: 100_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 60,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 5,
        };

        let empty = ReputationStakeAdmissionPolicy::empty(config).with_clock(|| 1_000);
        assert_eq!(
            empty.check_peer(&peer_id),
            Err(PeerAdmissionError::MissingSnapshot)
        );

        let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
        tracker
            .enroll_validator(pk, 200_000, 1)
            .expect("inscrever validador")
            .record_successes(10);
        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
        let root = rep_snap.reputation_state_root();

        let valid_policy = ReputationStakeAdmissionPolicy::with_snapshot(
            config,
            ReputationStakeSnapshot::new(rep_snap.clone(), None, 1_000, Some(root)),
        )
        .with_clock(|| 1_020);
        assert_eq!(valid_policy.check_peer(&peer_id), Ok(()));

        let expired_policy = ReputationStakeAdmissionPolicy::with_snapshot(
            config,
            ReputationStakeSnapshot::new(rep_snap.clone(), None, 1_000, Some(root)),
        )
        .with_clock(|| 1_061);
        assert_eq!(
            expired_policy.check_peer(&peer_id),
            Err(PeerAdmissionError::ExpiredSnapshot)
        );

        let wrong_root = arkhe_core::hash_blake3(b"divergent-root");
        let divergent_policy = ReputationStakeAdmissionPolicy::with_snapshot(
            config,
            ReputationStakeSnapshot::new(rep_snap, None, 1_000, Some(wrong_root)),
        )
        .with_clock(|| 1_010);
        assert_eq!(
            divergent_policy.check_peer(&peer_id),
            Err(PeerAdmissionError::StateRootMismatch)
        );
    }

    #[test]
    fn admission_rejects_unstaked_slashed_and_jailed_validators() {
        let (_kp_ok, peer_ok, pk_ok) = make_keypair_and_pk();
        let (_kp_slashed, peer_slashed, pk_slashed) = make_keypair_and_pk();
        let (_kp_jailed, peer_jailed, pk_jailed) = make_keypair_and_pk();
        let (_kp_sybil, peer_sybil, _pk_sybil) = make_keypair_and_pk();

        let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
        tracker
            .enroll_validator(pk_ok, 250_000, 1)
            .expect("ok")
            .record_successes(10);
        let slashed = tracker
            .enroll_validator(pk_slashed, 250_000, 1)
            .expect("slashed");
        slashed.record_successes(10);
        slashed.slash_equivocation();
        slashed.slash_equivocation(); // reduz stake e corta reputation_bps abaixo do limiar

        tracker
            .enroll_validator(pk_jailed, 250_000, 1)
            .expect("jailed")
            .record_successes(10);

        let mut registry = ValidatorRegistry::new();
        registry
            .onboard_bonded("val-ok", pk_ok, 250_000)
            .expect("onboard ok");
        registry
            .onboard_bonded("val-slashed", pk_slashed, 250_000)
            .expect("onboard slashed");
        registry
            .onboard_bonded("val-jailed", pk_jailed, 250_000)
            .expect("onboard jailed");
        let evidence =
            EquivocationEvidence::new("val-jailed", 4, [1u8; 32], [2u8; 32]).expect("evidence");
        registry
            .record_equivocation(&evidence)
            .expect("jail validator");

        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, registry.jailed_validators())
                .expect("snapshot");
        let root = rep_snap.reputation_state_root();

        let config = StakeAdmissionConfig {
            min_bonded_stake: 100_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 300,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 5,
        };
        let policy = ReputationStakeAdmissionPolicy::with_snapshot(
            config,
            ReputationStakeSnapshot::new(rep_snap, Some(registry), 2_000, Some(root)),
        )
        .with_clock(|| 2_010);

        assert_eq!(policy.check_peer(&peer_ok), Ok(()));
        assert!(matches!(
            policy.check_peer(&peer_slashed),
            Err(PeerAdmissionError::InsufficientStake { .. })
                | Err(PeerAdmissionError::InsufficientReputation { .. })
        ));
        assert!(matches!(
            policy.check_peer(&peer_jailed),
            Err(PeerAdmissionError::JailedPeer { .. })
        ));
        assert!(matches!(
            policy.check_peer(&peer_sybil),
            Err(PeerAdmissionError::UnregisteredPeer { .. })
        ));
    }

    #[test]
    fn load_admission_snapshot_from_path_validates_cbor_pinning_and_fails_closed() {
        let (_kp_ok, peer_ok, pk_ok) = make_keypair_and_pk();
        let (_kp_other, peer_other, _pk_other) = make_keypair_and_pk();

        let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
        tracker
            .enroll_validator(pk_ok, 250_000, 1)
            .expect("inscrever validador")
            .record_successes(10);

        let mut registry = ValidatorRegistry::new();
        registry
            .onboard_bonded("val-loader", pk_ok, 250_000)
            .expect("registrar validador");

        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
        let valid_root = rep_snap.reputation_state_root();
        let wrong_root = arkhe_core::hash_blake3(b"wrong-pinned-root");

        let config = StakeAdmissionConfig {
            min_bonded_stake: 100_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 60,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 5,
        };

        let file_payload = AdmissionSnapshotFile {
            reputation_snapshot: rep_snap,
            validator_registry: Some(registry),
            captured_at_unix_secs: 5_000,
            expected_reputation_state_root: Some(valid_root),
            config: Some(config),
        };
        let encoded = file_payload
            .to_canonical_cbor()
            .expect("codificar snapshot em CBOR canônico");

        let dir = std::env::temp_dir().join(format!(
            "arkhe-admission-loader-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("snapshot.cbor");
        std::fs::write(&snap_path, &encoded).unwrap();

        // 1. Carregamento válido com root pinado.
        let (loaded_cfg, loaded_snap) =
            load_admission_snapshot_from_path(&snap_path, Some(valid_root))
                .expect("carregar snapshot válido");
        assert_eq!(loaded_cfg, config);
        let policy = ReputationStakeAdmissionPolicy::with_snapshot(loaded_cfg, loaded_snap)
            .with_clock(|| 5_010);
        assert!(policy.is_snapshot_ready());
        assert_eq!(policy.check_peer(&peer_ok), Ok(()));
        assert!(matches!(
            policy.check_peer(&peer_other),
            Err(PeerAdmissionError::UnregisteredPeer { .. })
        ));

        // 2. Divergência com expected_root pinado falha fechado.
        let err = load_admission_snapshot_from_path(&snap_path, Some(wrong_root))
            .expect_err("raiz divergente deve falhar");
        assert!(matches!(err, AdmissionLoadError::StateRootMismatch { .. }));

        // 3. Degradação explícita para InvalidStateRoot falha fechado e marca snapshot não pronto.
        policy.mark_invalid_state_root();
        assert!(!policy.is_snapshot_ready());
        assert_eq!(
            policy.check_peer(&peer_ok),
            Err(PeerAdmissionError::StateRootMismatch)
        );

        // 4. Arquivo ausente e bytes corrompidos falham fechado.
        let missing_err = load_admission_snapshot_from_path(&dir.join("inexistente.cbor"), None)
            .expect_err("arquivo ausente deve falhar");
        assert!(matches!(missing_err, AdmissionLoadError::Io { .. }));

        let corrupt_path = dir.join("corrupt.cbor");
        std::fs::write(&corrupt_path, b"not-valid-cbor").unwrap();
        let corrupt_err = load_admission_snapshot_from_path(&corrupt_path, None)
            .expect_err("arquivo corrompido deve falhar");
        assert!(matches!(corrupt_err, AdmissionLoadError::Decode(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_admission_snapshot_json_rejects_unknown_fields() {
        let tracker = AgentReputationTracker::with_policy(100_000, 1);
        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
        let valid_payload = AdmissionSnapshotFile {
            reputation_snapshot: rep_snap,
            validator_registry: None,
            captured_at_unix_secs: 5_000,
            expected_reputation_state_root: None,
            config: None,
        };

        let valid_json = serde_json::to_vec(&valid_payload).expect("serializar snapshot JSON");
        AdmissionSnapshotFile::from_bytes(&valid_json)
            .expect("JSON válido de AdmissionSnapshotFile deve ser aceito");

        let mut with_unknown = serde_json::to_value(&valid_payload).unwrap();
        with_unknown
            .as_object_mut()
            .unwrap()
            .insert("unexpected_field".to_string(), serde_json::json!(true));
        let unknown_bytes = serde_json::to_vec(&with_unknown).unwrap();

        let err = AdmissionSnapshotFile::from_bytes(&unknown_bytes)
            .expect_err("AdmissionSnapshotFile::from_bytes deve rejeitar campos desconhecidos");
        assert!(
            matches!(err, AdmissionLoadError::Decode(_)),
            "esperado AdmissionLoadError::Decode, obtido {err:?}"
        );
    }

    #[test]
    fn test_admission_snapshot_json_rejects_duplicate_keys() {
        let tracker = AgentReputationTracker::with_policy(100_000, 1);
        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
        let valid_payload = AdmissionSnapshotFile {
            reputation_snapshot: rep_snap,
            validator_registry: None,
            captured_at_unix_secs: 5_000,
            expected_reputation_state_root: None,
            config: None,
        };

        let valid_json = serde_json::to_string(&valid_payload).expect("serializar snapshot JSON");
        let dup_json = valid_json.replacen(
            r#""captured_at_unix_secs":5000"#,
            r#""captured_at_unix_secs":5000,"captured_at_unix_secs":9999"#,
            1,
        );
        assert_ne!(
            dup_json, valid_json,
            "substituição de chave duplicada deve alterar o JSON"
        );

        let err = AdmissionSnapshotFile::from_bytes(dup_json.as_bytes())
            .expect_err("AdmissionSnapshotFile::from_bytes deve rejeitar chaves JSON duplicadas");
        assert!(
            matches!(err, AdmissionLoadError::Decode(ref msg) if msg.contains("chave JSON duplicada")),
            "esperado erro de chave JSON duplicada, obtido {err:?}"
        );
    }

    #[test]
    fn test_load_admission_snapshot_rejects_symlink_and_oversized_file() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-admission-bounded-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let tracker = AgentReputationTracker::with_policy(100_000, 1);
        let rep_snap =
            ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
        let valid_payload = AdmissionSnapshotFile {
            reputation_snapshot: rep_snap,
            validator_registry: None,
            captured_at_unix_secs: 5_000,
            expected_reputation_state_root: None,
            config: None,
        };
        let encoded = valid_payload
            .to_canonical_cbor()
            .expect("codificar snapshot em CBOR canônico");
        let valid_path = dir.join("valid.cbor");
        std::fs::write(&valid_path, &encoded).unwrap();

        // 1. Diretório (não é arquivo regular) deve falhar fechado com InvalidInput.
        let dir_err = load_admission_snapshot_from_path(&dir, None)
            .expect_err("diretório não pode ser aceito como snapshot");
        assert!(
            matches!(
                dir_err,
                AdmissionLoadError::Io { ref source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "esperado AdmissionLoadError::Io(InvalidInput) para diretório, obtido {dir_err:?}"
        );

        // 2. Arquivo acima de MAX_ADMISSION_SNAPSHOT_BYTES deve falhar fechado na leitura limitada.
        let oversized_path = dir.join("oversized.cbor");
        let oversized_file = std::fs::File::create(&oversized_path).unwrap();
        oversized_file
            .set_len((MAX_ADMISSION_SNAPSHOT_BYTES as u64) + 1)
            .unwrap();
        let oversized_err = load_admission_snapshot_from_path(&oversized_path, None)
            .expect_err("snapshot acima do limite deve ser rejeitado");
        assert!(
            matches!(
                oversized_err,
                AdmissionLoadError::Io { ref source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidData
            ),
            "esperado AdmissionLoadError::Io(InvalidData), obtido {oversized_err:?}"
        );

        // 3. Symlink para snapshot válido deve falhar fechado via O_NOFOLLOW.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_path = dir.join("snapshot-link.cbor");
            symlink(&valid_path, &sym_path).unwrap();
            let sym_err = load_admission_snapshot_from_path(&sym_path, None)
                .expect_err("symlink de snapshot deve ser rejeitado");
            assert!(
                matches!(
                    sym_err,
                    AdmissionLoadError::Io { ref source, .. }
                        if source.kind() == std::io::ErrorKind::InvalidInput
                ),
                "esperado AdmissionLoadError::Io(InvalidInput), obtido {sym_err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
