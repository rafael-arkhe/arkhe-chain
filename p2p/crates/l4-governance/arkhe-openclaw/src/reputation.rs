use arkhe_core::Digest32;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Limiar mínimo padrão de reputação (em bps) para elegibilidade de voto BFT.
pub const DEFAULT_MIN_VALIDATOR_REPUTATION_BPS: u32 = 5_000;
/// Peso prévio bayesiano (pseudo-observações neutras/negativas iniciais) exigindo
/// um número mínimo de inferências verificadas antes de atingir elegibilidade BFT.
pub const REPUTATION_PRIOR_WEIGHT: u64 = 10;
/// Número padrão de inferências iniciais atribuídas a validadores de gênese no bootstrap explícito.
pub const GENESIS_VALIDATOR_INITIAL_INFERENCES: u64 = 100;
const DISPUTE_WEIGHT: u128 = 5;

pub const REPUTATION_STATE_ROOT_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_STATE_ROOT:v1";
pub const JAILED_SET_ROOT_DOMAIN: &str = "ARKHE:OPENCLAW:JAILED_SET_ROOT:v1";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationSnapshotError {
    #[error("identificador de agente divergente no snapshot de reputação: chave '{key}', registro '{agent_id}'")]
    AgentIdKeyMismatch { key: String, agent_id: String },
    #[error(
        "reputation_bps inconsistente para '{agent_id}': esperado {expected}, obtido {actual}"
    )]
    InconsistentReputationBps {
        agent_id: String,
        expected: u32,
        actual: u32,
    },
    #[error("reputation_state_root divergente: esperado {expected}, obtido {actual}")]
    ReputationStateRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("jailed_set_root divergente: esperado {expected}, obtido {actual}")]
    JailedSetRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("erro de serialização CBOR canônica do snapshot de reputação: {0}")]
    SerializationError(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentReputation {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    #[serde(default)]
    equivocation_slashes: u64,
    reputation_bps: u32, // bounded [0, 10_000]
}

#[derive(Deserialize)]
struct AgentReputationRaw {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    #[serde(default)]
    equivocation_slashes: u64,
    reputation_bps: u32,
}

/// Calcula deterministicamente a reputação em basis points (`[0, MAX_REPUTATION_BPS]`)
/// a partir dos contadores canônicos de inferências e cortes por equivocação,
/// aplicando o peso prévio bayesiano (`REPUTATION_PRIOR_WEIGHT`).
pub fn compute_reputation_bps(
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocation_slashes: u64,
) -> u32 {
    AgentReputation::compute_reputation_bps(
        successful_inferences,
        disputed_inferences,
        equivocation_slashes,
    )
}

impl<'de> Deserialize<'de> for AgentReputation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = AgentReputationRaw::deserialize(deserializer)?;
        if raw.reputation_bps > MAX_REPUTATION_BPS {
            return Err(serde::de::Error::custom(format!(
                "reputation_bps ({}) excede o limite máximo permitido ({})",
                raw.reputation_bps, MAX_REPUTATION_BPS
            )));
        }
        let expected_bps = Self::compute_reputation_bps(
            raw.successful_inferences,
            raw.disputed_inferences,
            raw.equivocation_slashes,
        );
        if raw.reputation_bps != expected_bps {
            return Err(serde::de::Error::custom(format!(
                "reputation_bps ({}) diverge do valor canônico recomputado ({})",
                raw.reputation_bps, expected_bps
            )));
        }
        Ok(Self {
            agent_id: raw.agent_id,
            successful_inferences: raw.successful_inferences,
            disputed_inferences: raw.disputed_inferences,
            equivocation_slashes: raw.equivocation_slashes,
            reputation_bps: expected_bps,
        })
    }
}

impl AgentReputation {
    /// Inicializa um novo agente com 0 bps (fail-closed contra lavagem Sybil de reputação).
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: 0,
        }
    }

    /// Calcula determinísticamente `reputation_bps` a partir dos contadores e cortes
    /// acumulados, aplicando o peso prévio bayesiano (`REPUTATION_PRIOR_WEIGHT`).
    pub fn compute_reputation_bps(
        successful_inferences: u64,
        disputed_inferences: u64,
        equivocation_slashes: u64,
    ) -> u32 {
        let successes = u128::from(successful_inferences);
        let weighted_disputes = u128::from(disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
        let prior = u128::from(REPUTATION_PRIOR_WEIGHT);
        let total = successes
            .saturating_add(weighted_disputes)
            .saturating_add(prior);
        let scaled = successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
        let base_bps = scaled
            .checked_div(total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0)
            .min(MAX_REPUTATION_BPS);
        let shift = u32::try_from(equivocation_slashes).unwrap_or(u32::MAX);
        if shift >= 32 {
            0
        } else {
            base_bps >> shift
        }
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    pub fn successful_inferences(&self) -> u64 {
        self.successful_inferences
    }

    pub fn disputed_inferences(&self) -> u64 {
        self.disputed_inferences
    }

    pub fn equivocation_slashes(&self) -> u64 {
        self.equivocation_slashes
    }

    pub fn reputation_bps(&self) -> u32 {
        self.reputation_bps
    }

    pub fn reputation_score(&self) -> f64 {
        f64::from(self.reputation_bps) / f64::from(MAX_REPUTATION_BPS)
    }

    pub fn record_success(&mut self) {
        self.record_successes(1);
    }

    pub fn record_successes(&mut self, count: u64) {
        self.successful_inferences = self.successful_inferences.saturating_add(count);
        self.update_score();
    }

    pub fn record_dispute(&mut self) {
        self.record_disputes(1);
    }

    pub fn record_disputes(&mut self, count: u64) {
        self.disputed_inferences = self.disputed_inferences.saturating_add(count);
        self.update_score();
    }

    /// Aplica penalidade severa de equivocação BFT: registra uma disputa e aplica corte
    /// cumulativo de pelo menos 50% sobre a reputação do validador.
    pub fn slash_equivocation(&mut self) {
        self.disputed_inferences = self.disputed_inferences.saturating_add(1);
        self.equivocation_slashes = self.equivocation_slashes.saturating_add(1);
        self.update_score();
    }

    fn update_score(&mut self) {
        self.reputation_bps = Self::compute_reputation_bps(
            self.successful_inferences,
            self.disputed_inferences,
            self.equivocation_slashes,
        );
    }
}

pub struct AgentReputationTracker {
    reputations: HashMap<String, AgentReputation>,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self {
            reputations: HashMap::new(),
        }
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn reputations(&self) -> &HashMap<String, AgentReputation> {
        &self.reputations
    }

    /// Retorna a reputação atual em bps (`0` para agentes desconhecidos/não registrados,
    /// impedindo lavagem Sybil de identidade).
    pub fn reputation_bps_or_default(&self, agent_id: &str) -> u32 {
        self.reputations
            .get(agent_id)
            .map_or(0, AgentReputation::reputation_bps)
    }

    pub fn get_or_register(&mut self, agent_id: &str) -> &mut AgentReputation {
        self.reputations
            .entry(agent_id.to_string())
            .or_insert_with(|| AgentReputation::new(agent_id.to_string()))
    }

    /// Inicializa explicitamente um validador de gênese/administrativo com um histórico inicial
    /// de inferências verificadas para que redes legítimas iniciem acima do limiar `3f + 1`.
    pub fn bootstrap_validator(
        &mut self,
        agent_id: &str,
        initial_verified_inferences: u64,
    ) -> &mut AgentReputation {
        let rep = self.get_or_register(agent_id);
        if rep.successful_inferences == 0
            && rep.disputed_inferences == 0
            && rep.equivocation_slashes == 0
        {
            rep.record_successes(initial_verified_inferences);
        }
        rep
    }

    /// Inicializa um conjunto de validadores de gênese com [`GENESIS_VALIDATOR_INITIAL_INFERENCES`]
    /// inferências verificadas cada, posicionando-os acima de [`DEFAULT_MIN_VALIDATOR_REPUTATION_BPS`].
    pub fn bootstrap_genesis_validators<'a>(
        &mut self,
        validator_ids: impl IntoIterator<Item = &'a str>,
    ) {
        for validator_id in validator_ids {
            self.bootstrap_validator(validator_id, GENESIS_VALIDATOR_INITIAL_INFERENCES);
        }
    }
}

impl Default for AgentReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Instantâneo canônico e determinístico do estado de reputação e validadores bloqueados,
/// comprometido por raízes BLAKE3 separadas por domínio sobre CBOR canônico.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationStateSnapshot {
    reputations: BTreeMap<String, AgentReputation>,
    jailed_validators: BTreeSet<String>,
    reputation_state_root: Digest32,
    jailed_set_root: Digest32,
}

impl ReputationStateSnapshot {
    /// Constrói um `ReputationStateSnapshot` canônico a partir de um `AgentReputationTracker`
    /// e do conjunto de validadores bloqueados (`jailed_validators`).
    pub fn from_tracker(
        tracker: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
    ) -> Result<Self, ReputationSnapshotError> {
        let reputations: BTreeMap<String, AgentReputation> = tracker
            .reputations()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let jailed: BTreeSet<String> = jailed_validators.iter().cloned().collect();
        Self::from_parts(reputations, jailed)
    }

    /// Constrói um `ReputationStateSnapshot` canônico a partir de mapas/conjuntos ordenados.
    pub fn from_parts(
        reputations: BTreeMap<String, AgentReputation>,
        jailed_validators: BTreeSet<String>,
    ) -> Result<Self, ReputationSnapshotError> {
        for (key, rep) in &reputations {
            if key != rep.agent_id() {
                return Err(ReputationSnapshotError::AgentIdKeyMismatch {
                    key: key.clone(),
                    agent_id: rep.agent_id().to_string(),
                });
            }
            let expected_bps = AgentReputation::compute_reputation_bps(
                rep.successful_inferences(),
                rep.disputed_inferences(),
                rep.equivocation_slashes(),
            );
            if rep.reputation_bps() != expected_bps {
                return Err(ReputationSnapshotError::InconsistentReputationBps {
                    agent_id: rep.agent_id().to_string(),
                    expected: expected_bps,
                    actual: rep.reputation_bps(),
                });
            }
        }
        let reputation_state_root = Self::compute_reputation_root(&reputations)?;
        let jailed_set_root = Self::compute_jailed_root(&jailed_validators)?;
        Ok(Self {
            reputations,
            jailed_validators,
            reputation_state_root,
            jailed_set_root,
        })
    }

    /// Retorna um snapshot vazio canônico (nenhum histórico negativo nem validadores bloqueados).
    pub fn empty() -> Result<Self, ReputationSnapshotError> {
        Self::from_parts(BTreeMap::new(), BTreeSet::new())
    }

    fn compute_reputation_root(
        reputations: &BTreeMap<String, AgentReputation>,
    ) -> Result<Digest32, ReputationSnapshotError> {
        let encoded = arkhe_core::to_canonical_cbor(reputations)
            .map_err(|e| ReputationSnapshotError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            REPUTATION_STATE_ROOT_DOMAIN,
            &encoded,
        ))
    }

    fn compute_jailed_root(
        jailed_validators: &BTreeSet<String>,
    ) -> Result<Digest32, ReputationSnapshotError> {
        let encoded = arkhe_core::to_canonical_cbor(jailed_validators)
            .map_err(|e| ReputationSnapshotError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(JAILED_SET_ROOT_DOMAIN, &encoded))
    }

    /// Revalida todas as entradas de reputação e ambas as raízes criptográficas do snapshot.
    pub fn validate(&self) -> Result<(), ReputationSnapshotError> {
        for (key, rep) in &self.reputations {
            if key != rep.agent_id() {
                return Err(ReputationSnapshotError::AgentIdKeyMismatch {
                    key: key.clone(),
                    agent_id: rep.agent_id().to_string(),
                });
            }
            let expected_bps = AgentReputation::compute_reputation_bps(
                rep.successful_inferences(),
                rep.disputed_inferences(),
                rep.equivocation_slashes(),
            );
            if rep.reputation_bps() != expected_bps {
                return Err(ReputationSnapshotError::InconsistentReputationBps {
                    agent_id: rep.agent_id().to_string(),
                    expected: expected_bps,
                    actual: rep.reputation_bps(),
                });
            }
        }
        let expected_rep_root = Self::compute_reputation_root(&self.reputations)?;
        if self.reputation_state_root != expected_rep_root {
            return Err(ReputationSnapshotError::ReputationStateRootMismatch {
                expected: expected_rep_root,
                actual: self.reputation_state_root,
            });
        }
        let expected_jailed_root = Self::compute_jailed_root(&self.jailed_validators)?;
        if self.jailed_set_root != expected_jailed_root {
            return Err(ReputationSnapshotError::JailedSetRootMismatch {
                expected: expected_jailed_root,
                actual: self.jailed_set_root,
            });
        }
        Ok(())
    }

    pub fn reputation_state_root(&self) -> Digest32 {
        self.reputation_state_root
    }

    pub fn jailed_set_root(&self) -> Digest32 {
        self.jailed_set_root
    }

    pub fn reputations(&self) -> &BTreeMap<String, AgentReputation> {
        &self.reputations
    }

    pub fn jailed_validators(&self) -> &BTreeSet<String> {
        &self.jailed_validators
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    /// Retorna a reputação atual em bps (`0` para agentes desconhecidos/não registrados,
    /// impedindo lavagem Sybil de identidade).
    pub fn reputation_bps_or_default(&self, agent_id: &str) -> u32 {
        self.reputations
            .get(agent_id)
            .map_or(0, AgentReputation::reputation_bps)
    }

    pub fn is_jailed(&self, agent_id: &str) -> bool {
        self.jailed_validators.contains(agent_id)
    }

    pub fn equivocation_slashes(&self, agent_id: &str) -> u64 {
        self.reputations
            .get(agent_id)
            .map_or(0, AgentReputation::equivocation_slashes)
    }

    pub fn is_slashed(&self, agent_id: &str) -> bool {
        self.equivocation_slashes(agent_id) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reputation() {
        let mut tracker = AgentReputationTracker::new();
        // Agente desconhecido começa em 0 bps (fail-closed contra Sybil)
        assert_eq!(tracker.reputation_bps_or_default("unknown-sybil"), 0);

        let rep = tracker.get_or_register("agent-007");
        assert_eq!(rep.agent_id(), "agent-007");
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        // 1 sucesso com prior=10 -> 10_000 / 11 = 909 bps (abaixo do limiar BFT 5_000)
        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), 909);
        assert!(rep.reputation_bps() < DEFAULT_MIN_VALIDATOR_REPUTATION_BPS);

        // 9 sucessos (total 10) -> 100_000 / 20 = 5_000 bps (atinge elegibilidade BFT)
        rep.record_successes(9);
        assert_eq!(rep.successful_inferences(), 10);
        assert_eq!(rep.reputation_bps(), DEFAULT_MIN_VALIDATOR_REPUTATION_BPS);

        // 1 disputa (peso 5) -> 100_000 / 25 = 4_000 bps (perde elegibilidade BFT)
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 4_000);
        assert!(rep.reputation_bps() < DEFAULT_MIN_VALIDATOR_REPUTATION_BPS);
        assert!(rep.reputation_score() < 0.5);
    }

    #[test]
    fn test_reputation_canonical_cbor_roundtrip() {
        let mut rep = AgentReputation::new("agent-cbor".into());
        rep.record_success();
        rep.record_success();
        rep.record_dispute();

        let encoded = arkhe_core::to_canonical_cbor(&rep).unwrap();
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded).unwrap();
        assert_eq!(rep, decoded);
        // 2 sucessos, 1 disputa (peso 5), prior 10 -> 20_000 / 17 = 1_176
        assert_eq!(decoded.reputation_bps(), 1_176);
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow_and_roundtrips_canonical_cbor() {
        let mut rep = AgentReputation::new("agent-extreme".to_string());
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        let encoded = arkhe_core::to_canonical_cbor(&rep)
            .expect("AgentReputation must serialize to canonical CBOR without floats");
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded)
            .expect("AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded, rep);

        // Also test u64::MAX successes + u64::MAX disputes
        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 1_666);

        let encoded_max = arkhe_core::to_canonical_cbor(&rep)
            .expect("maxed AgentReputation must serialize to canonical CBOR");
        let decoded_max: AgentReputation = arkhe_core::from_canonical_cbor(&encoded_max)
            .expect("maxed AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded_max, rep);
    }

    #[test]
    fn test_reputation_deserialization_rejects_out_of_bounds_and_forged_bps() {
        #[derive(Serialize)]
        struct ForgedReputation {
            agent_id: String,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        let out_of_bounds = ForgedReputation {
            agent_id: "agent-forged".into(),
            successful_inferences: 100,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS + 1,
        };
        let encoded = arkhe_core::to_canonical_cbor(&out_of_bounds).unwrap();
        let decoded: Result<AgentReputation, _> = arkhe_core::from_canonical_cbor(&encoded);
        assert!(
            decoded.is_err(),
            "Desserialização de AgentReputation com reputation_bps > MAX_REPUTATION_BPS deve falhar"
        );

        // Payload forjado dentro da faixa [0, 10_000], mas incompatível com 0 sucessos
        let forged_sybil = ForgedReputation {
            agent_id: "sybil-forged".into(),
            successful_inferences: 0,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        let encoded_sybil = arkhe_core::to_canonical_cbor(&forged_sybil).unwrap();
        let decoded_sybil: Result<AgentReputation, _> =
            arkhe_core::from_canonical_cbor(&encoded_sybil);
        assert!(
            decoded_sybil.is_err(),
            "Desserialização de AgentReputation com reputation_bps forjado deve falhar"
        );

        // Payload forjado ignorando equivocation_slashes
        let forged_slashed = ForgedReputation {
            agent_id: "slashed-forged".into(),
            successful_inferences: 100,
            disputed_inferences: 1,
            equivocation_slashes: 1,
            reputation_bps: 9_000,
        };
        let encoded_slashed = arkhe_core::to_canonical_cbor(&forged_slashed).unwrap();
        let decoded_slashed: Result<AgentReputation, _> =
            arkhe_core::from_canonical_cbor(&encoded_slashed);
        assert!(
            decoded_slashed.is_err(),
            "Desserialização de AgentReputation ignorando equivocation_slashes deve falhar"
        );
    }

    #[test]
    fn test_genesis_bootstrap_enables_validators_and_roundtrips_cbor() {
        let mut tracker = AgentReputationTracker::new();
        tracker.bootstrap_genesis_validators(["val_0", "val_1", "val_2", "val_3"]);
        for vid in ["val_0", "val_1", "val_2", "val_3"] {
            let bps = tracker.reputation_bps_or_default(vid);
            assert!(bps >= DEFAULT_MIN_VALIDATOR_REPUTATION_BPS);
            let rep = tracker.get(vid).unwrap();
            let encoded = arkhe_core::to_canonical_cbor(rep).unwrap();
            let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded).unwrap();
            assert_eq!(&decoded, rep);
        }
        assert_eq!(tracker.reputation_bps_or_default("unregistered_sybil"), 0);
    }

    #[test]
    fn test_equivocation_slash_drops_veteran_reputation_by_at_least_50_percent() {
        let mut rep = AgentReputation::new("veteran-validator".into());
        rep.record_successes(10_000);
        let before = rep.reputation_bps();
        assert_eq!(before, 9_990);

        rep.slash_equivocation();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.equivocation_slashes(), 1);
        assert!(
            rep.reputation_bps() <= before / 2,
            "Corte de equivocação deve reduzir reputação em pelo menos 50% (antes={}, depois={})",
            before,
            rep.reputation_bps()
        );
    }

    #[test]
    fn test_reputation_deserialization_rejects_forged_reputation_bps() {
        #[derive(Serialize)]
        struct ForgedReputation {
            agent_id: String,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        // Pontuação inflada apesar de disputas registradas
        let forged_disputed = ForgedReputation {
            agent_id: "agent-forged-disputed".into(),
            successful_inferences: 1,
            disputed_inferences: 10,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        let encoded_cbor = arkhe_core::to_canonical_cbor(&forged_disputed).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded_cbor).is_err(),
            "Desserialização CBOR de reputation_bps forjado deve falhar"
        );
        let encoded_json = serde_json::to_string(&forged_disputed).unwrap();
        assert!(
            serde_json::from_str::<AgentReputation>(&encoded_json).is_err(),
            "Desserialização JSON de reputation_bps forjado deve falhar"
        );

        // Pontuação inflada ignorando corte de equivocação
        let forged_slashed = ForgedReputation {
            agent_id: "agent-forged-slashed".into(),
            successful_inferences: 100,
            disputed_inferences: 1,
            equivocation_slashes: 1,
            reputation_bps: 9_523, // base_bps sem o deslocamento >> 1
        };
        let encoded_slashed = arkhe_core::to_canonical_cbor(&forged_slashed).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded_slashed).is_err(),
            "Desserialização deve rejeitar reputation_bps que ignora equivocation_slashes"
        );
    }
}
