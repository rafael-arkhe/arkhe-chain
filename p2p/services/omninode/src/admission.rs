//! Ponte fail-closed de admissão de pares `libp2p` ligada a [`AgentReputation`]
//! (`arkhe-openclaw`) e [`ValidatorRegistry`] (`arkhe-consensus-core`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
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

/// Implementação fail-closed de [`PeerAdmissionPolicy`] baseada em `AgentReputation`
/// (`ReputationStateSnapshot`) e `ValidatorRegistry`.
///
/// Rejeita novos pares quando o snapshot estiver ausente, expirado, futuro além do
/// desvio permitido, com `reputation_state_root` divergente, sem stake mínimo, em
/// período probatório, encarcerado (jailed) ou abaixo do limiar de `reputation_bps`.
#[derive(Clone)]
pub struct ReputationStakeAdmissionPolicy {
    config: StakeAdmissionConfig,
    state: Arc<ArcSwap<CompiledSnapshotState>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ReputationStakeAdmissionPolicy {
    /// Cria uma política sem snapshot ativo (fail-closed: nega todos os pares).
    pub fn empty(config: StakeAdmissionConfig) -> Self {
        Self {
            config,
            state: Arc::new(ArcSwap::from_pointee(CompiledSnapshotState::Missing)),
            clock: Arc::new(current_unix_secs),
        }
    }

    /// Cria uma política inicializada com um [`ReputationStakeSnapshot`] pré-validado.
    pub fn with_snapshot(config: StakeAdmissionConfig, snapshot: ReputationStakeSnapshot) -> Self {
        let compiled = compile_reputation_snapshot(&config, &snapshot)
            .unwrap_or(CompiledSnapshotState::InvalidStateRoot);
        Self {
            config,
            state: Arc::new(ArcSwap::from_pointee(compiled)),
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

    /// Substitui atomicamente o snapshot de reputação e stake ativo após pré-validação e compilação.
    pub fn update_snapshot(
        &self,
        snapshot: Option<ReputationStakeSnapshot>,
    ) -> Result<(), PeerAdmissionError> {
        let Some(snapshot) = snapshot else {
            self.state.store(Arc::new(CompiledSnapshotState::Missing));
            return Ok(());
        };
        match compile_reputation_snapshot(&self.config, &snapshot) {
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

    /// Retorna a configuração de limiares desta política.
    pub fn config(&self) -> StakeAdmissionConfig {
        self.config
    }
}

impl PeerAdmissionPolicy for ReputationStakeAdmissionPolicy {
    fn check_peer(&self, peer_id: &PeerId) -> Result<(), PeerAdmissionError> {
        let state = self.state.load();
        let CompiledSnapshotState::Ready {
            captured_at_unix_secs,
            decisions,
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
