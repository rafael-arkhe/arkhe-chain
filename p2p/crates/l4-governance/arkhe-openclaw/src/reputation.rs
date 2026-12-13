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
/// a partir dos contadores canônicos de inferências e cortes por equivocação.
pub fn compute_reputation_bps(
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocation_slashes: u64,
) -> u32 {
    let successes = u128::from(successful_inferences);
    let weighted_disputes = u128::from(disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
    let total = successes.saturating_add(weighted_disputes);
    let scaled = successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
    let base_bps = scaled
        .checked_div(total)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(MAX_REPUTATION_BPS)
        .min(MAX_REPUTATION_BPS);
    let shift = u32::try_from(equivocation_slashes).unwrap_or(u32::MAX);
    if shift >= 32 {
        0
    } else {
        base_bps >> shift
    }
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
        let expected_bps = compute_reputation_bps(
            raw.successful_inferences,
            raw.disputed_inferences,
            raw.equivocation_slashes,
        );
        if raw.reputation_bps != expected_bps {
            return Err(serde::de::Error::custom(format!(
                "reputation_bps ({}) diverge do valor determinístico esperado ({})",
                raw.reputation_bps, expected_bps
            )));
        }
        Ok(Self {
            agent_id: raw.agent_id,
            successful_inferences: raw.successful_inferences,
            disputed_inferences: raw.disputed_inferences,
            equivocation_slashes: raw.equivocation_slashes,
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
            equivocation_slashes: 0,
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
        self.reputation_bps = compute_reputation_bps(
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
    fn test_reputation_deserialization_rejects_out_of_bounds_bps() {
        #[derive(Serialize)]
        struct ForgedReputation {
            agent_id: String,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        let forged = ForgedReputation {
            agent_id: "agent-forged".into(),
            successful_inferences: 100,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS + 1,
        };
        let encoded = arkhe_core::to_canonical_cbor(&forged).unwrap();
        let decoded: Result<AgentReputation, _> = arkhe_core::from_canonical_cbor(&encoded);
        assert!(
            decoded.is_err(),
            "Desserialização de AgentReputation com reputation_bps > MAX_REPUTATION_BPS deve falhar"
        );
    }

    #[test]
    fn test_equivocation_slash_drops_veteran_reputation_by_at_least_50_percent() {
        let mut rep = AgentReputation::new("veteran-validator".into());
        rep.record_successes(10_000);
        let before = rep.reputation_bps();
        assert_eq!(before, MAX_REPUTATION_BPS);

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
    fn test_reputation_deserialization_rejects_mismatched_reputation_bps_cbor_and_json() {
        #[derive(Serialize)]
        struct ForgedReputation {
            agent_id: String,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        // Contadores indicam 1 disputa e 1 corte de equivocação (esperado != 10_000)
        let forged = ForgedReputation {
            agent_id: "agent-forged-score".into(),
            successful_inferences: 10,
            disputed_inferences: 1,
            equivocation_slashes: 1,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        assert_ne!(compute_reputation_bps(10, 1, 1), MAX_REPUTATION_BPS);

        let cbor = arkhe_core::to_canonical_cbor(&forged).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&cbor).is_err(),
            "Desserialização CBOR com reputation_bps forjado deve falhar"
        );

        let json = serde_json::to_string(&forged).unwrap();
        assert!(
            serde_json::from_str::<AgentReputation>(&json).is_err(),
            "Desserialização JSON com reputation_bps forjado deve falhar"
        );
    }
}
