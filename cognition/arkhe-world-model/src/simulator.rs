//! Simulador causal deterministico para verificacao de intervencoes propostas por modelos.
//! Avalia pre-condicoes, transicoes de estado e invariantes de dominio sem rede ou FFI.

use crate::Forecast;
use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, Digest32, EvidenceReader, MODEL_CANDIDATE_PAYLOAD_DOMAIN,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum StateValue {
    Int(i64),
    Bool(bool),
    Text(String),
}

pub type WorldState = BTreeMap<String, StateValue>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateCondition {
    Equals { key: String, expected: StateValue },
    AtLeast { key: String, min: i64 },
    AtMost { key: String, max: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateEffect {
    Set { key: String, value: StateValue },
    AddInt { key: String, delta: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CausalInvariant {
    MinInt {
        key: String,
        min: i64,
    },
    MaxInt {
        key: String,
        max: i64,
    },
    Equals {
        key: String,
        expected: StateValue,
    },
    RequiresWhen {
        condition_key: String,
        condition_value: StateValue,
        required_key: String,
        required_value: StateValue,
    },
    Immutable {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intervention {
    pub intervention_id: String,
    pub preconditions: Vec<StateCondition>,
    pub effects: Vec<StateEffect>,
    pub claimed_outcome: WorldState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationScenario {
    pub scenario_id: String,
    pub candidate_evidence_ref: Digest32,
    pub initial_state: WorldState,
    pub invariants: Vec<CausalInvariant>,
    pub interventions: Vec<Intervention>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationVerdict {
    pub valid: bool,
    pub final_state: WorldState,
    pub steps_verified: usize,
    pub prediction_matches: usize,
    pub prediction_checks: usize,
    pub causal_score_bps: u16,
    pub uncertainty_bps: u16,
    pub failure_reason: Option<String>,
}

fn check_condition(state: &WorldState, cond: &StateCondition) -> bool {
    match cond {
        StateCondition::Equals { key, expected } => state.get(key) == Some(expected),
        StateCondition::AtLeast { key, min } => {
            matches!(state.get(key), Some(StateValue::Int(v)) if v >= min)
        }
        StateCondition::AtMost { key, max } => {
            matches!(state.get(key), Some(StateValue::Int(v)) if v <= max)
        }
    }
}

fn check_invariant(
    initial: &WorldState,
    current: &WorldState,
    invariant: &CausalInvariant,
) -> Result<(), &'static str> {
    match invariant {
        CausalInvariant::MinInt { key, min } => match current.get(key) {
            Some(StateValue::Int(v)) if v >= min => Ok(()),
            _ => Err("causal invariant violated: MinInt"),
        },
        CausalInvariant::MaxInt { key, max } => match current.get(key) {
            Some(StateValue::Int(v)) if v <= max => Ok(()),
            _ => Err("causal invariant violated: MaxInt"),
        },
        CausalInvariant::Equals { key, expected } => {
            if current.get(key) == Some(expected) {
                Ok(())
            } else {
                Err("causal invariant violated: Equals")
            }
        }
        CausalInvariant::RequiresWhen {
            condition_key,
            condition_value,
            required_key,
            required_value,
        } => {
            if current.get(condition_key) == Some(condition_value)
                && current.get(required_key) != Some(required_value)
            {
                Err("causal invariant violated: RequiresWhen")
            } else {
                Ok(())
            }
        }
        CausalInvariant::Immutable { key } => {
            if current.get(key) == initial.get(key) {
                Ok(())
            } else {
                Err("causal invariant violated: Immutable")
            }
        }
    }
}

/// Simula e verifica deterministicamente intervencoes propostas contra invariantes de dominio.
/// Rejeita (fail-closed) candidatos nao ancorados em `EvidenceReader`, pre-condicoes
/// insatisfeitas, overflow aritmetico ou violacoes de invariantes causais.
pub fn verify_interventions(
    scenario: &SimulationScenario,
    raw_candidate_payload: &[u8],
    evidence: &EvidenceReader,
) -> Result<(SimulationVerdict, Forecast, WorkerExecutionRecord), &'static str> {
    if scenario.scenario_id.trim().is_empty() || scenario.interventions.is_empty() {
        return Err("invalid or empty simulation scenario");
    }
    evidence.verify_payload(
        scenario.candidate_evidence_ref,
        MODEL_CANDIDATE_PAYLOAD_DOMAIN,
        raw_candidate_payload,
    )?;

    for invariant in &scenario.invariants {
        check_invariant(&scenario.initial_state, &scenario.initial_state, invariant)?;
    }

    let mut state = scenario.initial_state.clone();
    let mut steps_verified = 0usize;
    let mut prediction_checks = 0usize;
    let mut prediction_matches = 0usize;

    for intervention in &scenario.interventions {
        if intervention.intervention_id.trim().is_empty() {
            return Err("empty intervention id");
        }
        for cond in &intervention.preconditions {
            if !check_condition(&state, cond) {
                return Err("intervention precondition not satisfied");
            }
        }
        for effect in &intervention.effects {
            match effect {
                StateEffect::Set { key, value } => {
                    state.insert(key.clone(), value.clone());
                }
                StateEffect::AddInt { key, delta } => {
                    let current = match state.get(key) {
                        Some(StateValue::Int(v)) => *v,
                        _ => return Err("AddInt requires existing integer state key"),
                    };
                    let next = current
                        .checked_add(*delta)
                        .ok_or("integer overflow during causal simulation")?;
                    state.insert(key.clone(), StateValue::Int(next));
                }
            }
        }
        for invariant in &scenario.invariants {
            check_invariant(&scenario.initial_state, &state, invariant)?;
        }
        for (k, expected_val) in &intervention.claimed_outcome {
            prediction_checks += 1;
            if state.get(k) == Some(expected_val) {
                prediction_matches += 1;
            }
        }
        steps_verified += 1;
    }

    let causal_score_bps = if prediction_checks == 0 {
        8_500u16
    } else {
        ((prediction_matches as u64 * 10_000) / prediction_checks as u64) as u16
    };
    let uncertainty_bps = 10_000u16.saturating_sub(causal_score_bps);

    let verdict = SimulationVerdict {
        valid: true,
        final_state: state,
        steps_verified,
        prediction_matches,
        prediction_checks,
        causal_score_bps,
        uncertainty_bps,
        failure_reason: None,
    };

    let scenario_bytes =
        serde_json::to_vec(scenario).map_err(|_| "scenario serialization failed")?;
    let verdict_bytes = serde_json::to_vec(&verdict).map_err(|_| "verdict serialization failed")?;
    let scenario_digest = Digest32::blake3(b"AKG:WORLD:SCENARIO:v1\0", &scenario_bytes);
    let forecast_digest = Digest32::blake3(b"AKG:WORLD:FORECAST:v1\0", &verdict_bytes);

    let forecast = Forecast {
        scenario_digest,
        forecast_digest,
        uncertainty_bps,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-world-model".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: scenario_digest,
        output_digest: forecast_digest,
        evidence_refs: vec![scenario.candidate_evidence_ref],
        confidence_bps: Some(causal_score_bps),
        uncertainty_note: Some(format!(
            "deterministic causal simulation verified {steps_verified} interventions (prediction_agreement={prediction_matches}/{prediction_checks}, uncertainty_bps={uncertainty_bps})"
        )),
        execution_id: format!("world:{}", forecast_digest.to_hex()),
    };
    Ok((verdict, forecast, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};

    fn admitted_candidate(payload: &[u8]) -> (Digest32, EvidenceReader) {
        let mut host = HostAdmission::default();
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-1".into(),
            kind: "arkhe/model-intervention-candidate/v1".into(),
            grammar_schema_digest: Digest32::blake3(b"AKG:WORLD:SCHEMA:v1\0", b"{}"),
            payload_bytes: payload.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        host.admit_model_candidate(&candidate, b"", b"").unwrap()
    }

    #[test]
    fn verifies_valid_interventions_and_scores_predictions() {
        let payload = br#"{"interventions":["drain","restart"]}"#;
        let (cand_ref, reader) = admitted_candidate(payload);
        let mut initial = WorldState::new();
        initial.insert("active_conns".into(), StateValue::Int(10));
        initial.insert("healthy_replicas".into(), StateValue::Int(3));
        initial.insert("safety_gate_enabled".into(), StateValue::Bool(true));

        let mut claimed = WorldState::new();
        claimed.insert("active_conns".into(), StateValue::Int(0));

        let scenario = SimulationScenario {
            scenario_id: "drain-node-1".into(),
            candidate_evidence_ref: cand_ref,
            initial_state: initial,
            invariants: vec![
                CausalInvariant::MinInt {
                    key: "healthy_replicas".into(),
                    min: 2,
                },
                CausalInvariant::Immutable {
                    key: "safety_gate_enabled".into(),
                },
            ],
            interventions: vec![Intervention {
                intervention_id: "step-1-drain".into(),
                preconditions: vec![StateCondition::AtLeast {
                    key: "healthy_replicas".into(),
                    min: 2,
                }],
                effects: vec![StateEffect::AddInt {
                    key: "active_conns".into(),
                    delta: -10,
                }],
                claimed_outcome: claimed,
            }],
        };

        let (verdict, forecast, wer) = verify_interventions(&scenario, payload, &reader).unwrap();
        assert!(verdict.valid);
        assert_eq!(verdict.causal_score_bps, 10_000);
        assert_eq!(verdict.uncertainty_bps, 0);
        assert_eq!(forecast.uncertainty_bps, 0);
        assert_eq!(wer.confidence_bps, Some(10_000));
        assert_eq!(wer.evidence_refs, vec![cand_ref]);
    }

    #[test]
    fn rejects_invariant_violation_and_ungrounded_candidate() {
        let payload = br#"{"interventions":["disable_safety"]}"#;
        let (cand_ref, reader) = admitted_candidate(payload);
        let mut initial = WorldState::new();
        initial.insert("safety_gate_enabled".into(), StateValue::Bool(true));

        let scenario = SimulationScenario {
            scenario_id: "unsafe-mutation".into(),
            candidate_evidence_ref: cand_ref,
            initial_state: initial,
            invariants: vec![CausalInvariant::Immutable {
                key: "safety_gate_enabled".into(),
            }],
            interventions: vec![Intervention {
                intervention_id: "step-1".into(),
                preconditions: vec![],
                effects: vec![StateEffect::Set {
                    key: "safety_gate_enabled".into(),
                    value: StateValue::Bool(false),
                }],
                claimed_outcome: WorldState::new(),
            }],
        };

        assert_eq!(
            verify_interventions(&scenario, payload, &reader).unwrap_err(),
            "causal invariant violated: Immutable"
        );
        let empty = EvidenceReader::from_snapshot(vec![]).unwrap();
        assert_eq!(
            verify_interventions(&scenario, payload, &empty).unwrap_err(),
            "evidence record missing from snapshot"
        );
    }
}
