use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Limiar mínimo padrão de reputação (em bps) para elegibilidade de voto BFT.
pub const DEFAULT_MIN_VALIDATOR_REPUTATION_BPS: u32 = 5_000;
const DISPUTE_WEIGHT: u128 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentReputation {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocations: u64,
    reputation_bps: u32, // bounded [0, 10_000]
}

#[derive(Deserialize)]
struct RawAgentReputation {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    #[serde(default)]
    equivocations: u64,
    reputation_bps: u32,
}

impl<'de> Deserialize<'de> for AgentReputation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawAgentReputation::deserialize(deserializer)?;
        if raw.agent_id.trim().is_empty() {
            return Err(D::Error::custom(
                "agent_id não pode ser vazio em AgentReputation",
            ));
        }
        if raw.reputation_bps > MAX_REPUTATION_BPS {
            return Err(D::Error::custom(format!(
                "reputation_bps ({}) excede MAX_REPUTATION_BPS ({MAX_REPUTATION_BPS})",
                raw.reputation_bps
            )));
        }
        let expected_bps = Self::compute_score_bps(
            raw.successful_inferences,
            raw.disputed_inferences,
            raw.equivocations,
        );
        if raw.reputation_bps != expected_bps {
            return Err(D::Error::custom(format!(
                "reputation_bps inconsistente: esperado {expected_bps}, obtido {}",
                raw.reputation_bps
            )));
        }
        Ok(Self {
            agent_id: raw.agent_id,
            successful_inferences: raw.successful_inferences,
            disputed_inferences: raw.disputed_inferences,
            equivocations: raw.equivocations,
            reputation_bps: raw.reputation_bps,
        })
    }
}

impl AgentReputation {
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            equivocations: 0,
            reputation_bps: MAX_REPUTATION_BPS,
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

    pub fn equivocations(&self) -> u64 {
        self.equivocations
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

    /// Registra equivocação BFT e zera imediatamente a reputação do agente,
    /// impedindo diluição por histórico longo de inferências bem-sucedidas.
    pub fn record_equivocation(&mut self) {
        self.equivocations = self.equivocations.saturating_add(1);
        self.disputed_inferences = self.disputed_inferences.saturating_add(1);
        self.update_score();
    }

    fn compute_score_bps(
        successful_inferences: u64,
        disputed_inferences: u64,
        equivocations: u64,
    ) -> u32 {
        if equivocations > 0 {
            return 0;
        }
        let successes = u128::from(successful_inferences);
        let weighted_disputes = u128::from(disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
        let total = successes.saturating_add(weighted_disputes);
        let scaled = successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
        let bps = scaled
            .checked_div(total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(MAX_REPUTATION_BPS);
        bps.min(MAX_REPUTATION_BPS)
    }

    fn update_score(&mut self) {
        self.reputation_bps = Self::compute_score_bps(
            self.successful_inferences,
            self.disputed_inferences,
            self.equivocations,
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

    /// Retorna a reputação atual em bps (padrão `MAX_REPUTATION_BPS` para agentes sem histórico negativo).
    pub fn reputation_bps_or_default(&self, agent_id: &str) -> u32 {
        self.reputations
            .get(agent_id)
            .map_or(MAX_REPUTATION_BPS, AgentReputation::reputation_bps)
    }

    pub fn get_or_register(&mut self, agent_id: &str) -> &mut AgentReputation {
        self.reputations
            .entry(agent_id.to_string())
            .or_insert_with(|| AgentReputation::new(agent_id.to_string()))
    }
}

impl Default for AgentReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reputation() {
        let mut tracker = AgentReputationTracker::new();
        let rep = tracker.get_or_register("agent-007");
        assert_eq!(rep.agent_id(), "agent-007");
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);

        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);
        assert_eq!(rep.reputation_score(), 1.0);

        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 1_666);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);
        assert!(rep.reputation_score() < 1.0);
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
        assert_eq!(decoded.reputation_bps(), 2_857);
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
    fn test_equivocation_zeroes_reputation_even_after_100_successes() {
        let mut rep = AgentReputation::new("validator-veteran".into());
        rep.record_successes(100);
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);

        rep.record_equivocation();
        assert_eq!(rep.equivocations(), 1);
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 0);
        assert!(rep.reputation_bps() < DEFAULT_MIN_VALIDATOR_REPUTATION_BPS);

        // Further successes cannot restore reputation once equivocated
        rep.record_successes(1_000);
        assert_eq!(rep.reputation_bps(), 0);
    }

    #[test]
    fn test_reputation_deserialization_rejects_tampered_fields() {
        // Out-of-bounds reputation_bps > 10_000
        let over_max = serde_json::json!({
            "agent_id": "agent-1",
            "successful_inferences": 10,
            "disputed_inferences": 0,
            "equivocations": 0,
            "reputation_bps": 10_001
        });
        assert!(serde_json::from_value::<AgentReputation>(over_max).is_err());

        // Forged reputation_bps inconsistent with equivocations
        let forged_equiv = serde_json::json!({
            "agent_id": "agent-1",
            "successful_inferences": 100,
            "disputed_inferences": 1,
            "equivocations": 1,
            "reputation_bps": 9_500
        });
        assert!(serde_json::from_value::<AgentReputation>(forged_equiv).is_err());

        // Empty agent_id
        let empty_id = serde_json::json!({
            "agent_id": "   ",
            "successful_inferences": 1,
            "disputed_inferences": 0,
            "equivocations": 0,
            "reputation_bps": 10_000
        });
        assert!(serde_json::from_value::<AgentReputation>(empty_id).is_err());
    }
}
