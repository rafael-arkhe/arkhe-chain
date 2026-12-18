//! Ponte fail-closed de admissão de pares `libp2p` ligada a [`AgentReputation`]
//! (`arkhe-openclaw`) e [`ValidatorRegistry`] (`arkhe-consensus-core`).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_consensus_core::ValidatorRegistry;
use arkhe_core::Digest32;
use arkhe_openclaw::reputation::{ReputationStateSnapshot, ValidatorPubkey};
use arkhe_p2p_guard::{
    peer_id_from_ed25519_pubkey, PeerAdmissionError, PeerAdmissionPolicy, StakeAdmissionConfig,
};
use libp2p_identity::PeerId;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pubkey_hex(pk: &ValidatorPubkey) -> String {
    hex::encode(pk)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegistryPeerStatus {
    Active { bond_amount: u64 },
    Jailed,
}

#[derive(Clone, Debug)]
enum ReputationSnapshotState {
    Missing,
    Invalid(PeerAdmissionError),
    Valid(Box<ReputationStakeSnapshot>),
}

/// Instantâneo verificado de reputação e registro de validadores usado pela política de admissão.
#[derive(Clone, Debug)]
pub struct ReputationStakeSnapshot {
    pub reputation_snapshot: ReputationStateSnapshot,
    pub validator_registry: Option<ValidatorRegistry>,
    pub captured_at_unix_secs: u64,
    pub expected_reputation_state_root: Option<Digest32>,
    peer_index: HashMap<PeerId, ValidatorPubkey>,
    registry_peer_index: Option<HashMap<PeerId, RegistryPeerStatus>>,
}

impl ReputationStakeSnapshot {
    /// Constrói o snapshot de admissão indexando os `PeerId` derivados das chaves Ed25519
    /// e o status de cada validador em [`ValidatorRegistry`] para consulta O(1).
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
        let registry_peer_index = validator_registry.as_ref().map(|registry| {
            let mut index = HashMap::new();
            for id in registry.active_validator_ids() {
                if let Some(validator) = registry.get(&id) {
                    if let Some(pubkey) = validator.ed25519_pubkey {
                        if let Some(peer_id) = peer_id_from_ed25519_pubkey(&pubkey) {
                            let status = if validator.jailed {
                                RegistryPeerStatus::Jailed
                            } else {
                                RegistryPeerStatus::Active {
                                    bond_amount: validator.bond_amount,
                                }
                            };
                            index.insert(peer_id, status);
                        }
                    }
                }
            }
            for id in registry.jailed_validators() {
                if let Some(validator) = registry.get(id) {
                    if let Some(pubkey) = validator.ed25519_pubkey {
                        if let Some(peer_id) = peer_id_from_ed25519_pubkey(&pubkey) {
                            index.insert(peer_id, RegistryPeerStatus::Jailed);
                        }
                    }
                }
            }
            index
        });
        Self {
            reputation_snapshot,
            validator_registry,
            captured_at_unix_secs,
            expected_reputation_state_root,
            peer_index,
            registry_peer_index,
        }
    }
}

/// Implementação fail-closed de [`PeerAdmissionPolicy`] baseada em `AgentReputation`
/// (`ReputationStateSnapshot`) e `ValidatorRegistry`.
///
/// Rejeita novos pares quando o snapshot estiver ausente, expirado, futuro, com
/// `reputation_state_root` divergente, sem stake mínimo, em período probatório,
/// encarcerado (jailed) ou abaixo do limiar de `reputation_bps`.
#[derive(Clone)]
pub struct ReputationStakeAdmissionPolicy {
    config: StakeAdmissionConfig,
    snapshot: Arc<RwLock<ReputationSnapshotState>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ReputationStakeAdmissionPolicy {
    fn validate_snapshot_integrity(
        snapshot: ReputationStakeSnapshot,
    ) -> Result<ReputationStakeSnapshot, PeerAdmissionError> {
        if snapshot.reputation_snapshot.validate().is_err() {
            return Err(PeerAdmissionError::StateRootMismatch);
        }
        if let Some(expected_root) = snapshot.expected_reputation_state_root {
            if snapshot.reputation_snapshot.reputation_state_root() != expected_root {
                return Err(PeerAdmissionError::StateRootMismatch);
            }
        }
        Ok(snapshot)
    }

    /// Cria uma política sem snapshot ativo (fail-closed: nega todos os pares).
    pub fn empty(config: StakeAdmissionConfig) -> Self {
        Self {
            config,
            snapshot: Arc::new(RwLock::new(ReputationSnapshotState::Missing)),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Cria uma política inicializada com um [`ReputationStakeSnapshot`] pré-validado.
    pub fn with_snapshot(config: StakeAdmissionConfig, snapshot: ReputationStakeSnapshot) -> Self {
        let state = match Self::validate_snapshot_integrity(snapshot) {
            Ok(valid) => ReputationSnapshotState::Valid(Box::new(valid)),
            Err(err) => ReputationSnapshotState::Invalid(err),
        };
        Self {
            config,
            snapshot: Arc::new(RwLock::new(state)),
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

    /// Pré-valida e substitui atomicamente o snapshot de reputação e stake ativo.
    ///
    /// Em caso de raiz divergente ou timestamp futuro acima do desvio permitido,
    /// transita para estado fail-closed e retorna o erro correspondente.
    pub fn update_snapshot(
        &self,
        snapshot: Option<ReputationStakeSnapshot>,
    ) -> Result<(), PeerAdmissionError> {
        let (next_state, result) = match snapshot {
            None => (ReputationSnapshotState::Missing, Ok(())),
            Some(snap) => match Self::validate_snapshot_integrity(snap) {
                Err(err) => (ReputationSnapshotState::Invalid(err.clone()), Err(err)),
                Ok(valid) => {
                    let now = (self.clock)();
                    if valid.captured_at_unix_secs
                        > now.saturating_add(self.config.max_snapshot_future_skew_secs)
                    {
                        let err = PeerAdmissionError::FutureSnapshot;
                        (ReputationSnapshotState::Invalid(err.clone()), Err(err))
                    } else {
                        (ReputationSnapshotState::Valid(Box::new(valid)), Ok(()))
                    }
                }
            },
        };

        let mut guard = self
            .snapshot
            .write()
            .map_err(|_| PeerAdmissionError::MissingSnapshot)?;
        *guard = next_state;
        result
    }

    /// Retorna a configuração de limiares desta política.
    pub fn config(&self) -> StakeAdmissionConfig {
        self.config
    }
}

impl PeerAdmissionPolicy for ReputationStakeAdmissionPolicy {
    fn check_peer(&self, peer_id: &PeerId) -> Result<(), PeerAdmissionError> {
        let guard = self
            .snapshot
            .read()
            .map_err(|_| PeerAdmissionError::MissingSnapshot)?;
        let active = match &*guard {
            ReputationSnapshotState::Missing => return Err(PeerAdmissionError::MissingSnapshot),
            ReputationSnapshotState::Invalid(err) => return Err(err.clone()),
            ReputationSnapshotState::Valid(active) => active.as_ref(),
        };

        let now = (self.clock)();
        if active.captured_at_unix_secs
            > now.saturating_add(self.config.max_snapshot_future_skew_secs)
        {
            return Err(PeerAdmissionError::FutureSnapshot);
        }
        if now.saturating_sub(active.captured_at_unix_secs) > self.config.max_snapshot_age_secs {
            return Err(PeerAdmissionError::ExpiredSnapshot);
        }

        let Some(pubkey) = active.peer_index.get(peer_id) else {
            return Err(PeerAdmissionError::UnregisteredPeer {
                peer_id: peer_id.to_string(),
            });
        };

        let peer_str = peer_id.to_string();
        let pk_hex = pubkey_hex(pubkey);

        if active.reputation_snapshot.is_jailed(&peer_str)
            || active.reputation_snapshot.is_jailed(&pk_hex)
        {
            return Err(PeerAdmissionError::JailedPeer { peer_id: peer_str });
        }

        let Some(rep) = active.reputation_snapshot.get(pubkey) else {
            return Err(PeerAdmissionError::UnregisteredPeer { peer_id: peer_str });
        };

        let required_stake = self
            .config
            .min_bonded_stake
            .max(active.reputation_snapshot.min_bond());
        if rep.bonded_stake() < required_stake {
            return Err(PeerAdmissionError::InsufficientStake {
                peer_id: peer_str,
                actual: rep.bonded_stake(),
                required: required_stake,
            });
        }

        if !rep.is_past_probation(self.config.current_epoch) {
            return Err(PeerAdmissionError::InProbation { peer_id: peer_str });
        }

        if rep.reputation_bps() < self.config.min_reputation_bps {
            return Err(PeerAdmissionError::InsufficientReputation {
                peer_id: peer_str,
                actual_bps: rep.reputation_bps(),
                required_bps: self.config.min_reputation_bps,
            });
        }

        if let Some(registry_index) = &active.registry_peer_index {
            match registry_index.get(peer_id) {
                None => return Err(PeerAdmissionError::UnregisteredPeer { peer_id: peer_str }),
                Some(RegistryPeerStatus::Jailed) => {
                    return Err(PeerAdmissionError::JailedPeer { peer_id: peer_str });
                }
                Some(RegistryPeerStatus::Active { bond_amount }) => {
                    if *bond_amount < required_stake {
                        return Err(PeerAdmissionError::InsufficientStake {
                            peer_id: peer_str,
                            actual: *bond_amount,
                            required: required_stake,
                        });
                    }
                }
            }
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
}
