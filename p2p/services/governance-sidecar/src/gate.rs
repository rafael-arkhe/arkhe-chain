use crate::receipt::{EvaluationReceipt, EvaluatorKeyRegistry};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Discrete verification outcomes mandated by INV-ARKHE-02,
/// matching `agi_core.teleology.constraint_engine.VerificationOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

/// Metacognitive profile submitted by a client runtime,
/// matching `agi_core.metacognition.interrupt.MetacognitiveProfile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetacognitiveProfile {
    pub metacognitive_accuracy: VerificationOutcome,
    pub error_recovery: VerificationOutcome,
}

/// Interrupt signal produced by `InterruptAuthority`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptSignal {
    pub requires_interrupt: bool,
    pub reason: String,
    pub suggested_action: GateAction,
}

/// Fail-closed enforcement action returned by the metacognitive gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateAction {
    Continue,
    Rollback,
    Halt,
}

impl GateAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateAction::Continue => "continue",
            GateAction::Rollback => "rollback",
            GateAction::Halt => "halt",
        }
    }
}

/// Teleological verdict aggregated from discrete MTF constraint outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeleologicalVerdict {
    pub veto: bool,
    pub reason: String,
    pub outcome: VerificationOutcome,
    pub outcomes: BTreeMap<String, VerificationOutcome>,
}

/// Outcome emitted by the Rust L4 `L4GovernanceGate` enforcement boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    pub allowed: bool,
    pub action: GateAction,
    pub reason: String,
    pub interrupt_signal: Option<InterruptSignal>,
    pub verdict: Option<TeleologicalVerdict>,
    pub evidence_accumulator_hash: Option<String>,
    #[serde(default)]
    pub evaluator_receipt_hash: Option<String>,
    #[serde(default)]
    pub benchmark_suite_digest: Option<String>,
    pub error: Option<String>,
}

/// Rust equivalent of `agi_core.metacognition.interrupt.InterruptAuthority`.
///
/// Enforces fail-closed discrete rules:
/// - Both `metacognitive_accuracy` and `error_recovery` == `Pass` -> `Continue`
/// - `metacognitive_accuracy == Pass` and `error_recovery == Fail` -> `Rollback`
/// - Any other combination (dual fail, awareness fail, any inconclusive) -> `Halt`
#[derive(Clone, Debug, Default)]
pub struct InterruptAuthority;

impl InterruptAuthority {
    pub fn new() -> Self {
        Self
    }

    pub fn analyze_profile(&self, profile: &MetacognitiveProfile) -> InterruptSignal {
        match (profile.metacognitive_accuracy, profile.error_recovery) {
            (VerificationOutcome::Pass, VerificationOutcome::Pass) => InterruptSignal {
                requires_interrupt: false,
                reason: "Perfil aprovado na verificação discreta.".to_string(),
                suggested_action: GateAction::Continue,
            },
            (VerificationOutcome::Pass, VerificationOutcome::Fail) => InterruptSignal {
                requires_interrupt: true,
                reason: "Consciência de incerteza aprovada, mas recuperação de erro falhou."
                    .to_string(),
                suggested_action: GateAction::Rollback,
            },
            (ma, er) => InterruptSignal {
                requires_interrupt: true,
                reason: format!(
                    "Parada fail-closed nos resultados metacognitivos: MA={ma:?}, ER={er:?}."
                ),
                suggested_action: GateAction::Halt,
            },
        }
    }
}

/// Evaluates discrete teleological constraint outcomes with fail-closed semantics,
/// matching `agi_core.teleology.evaluator.TrajectoryEvaluator`.
pub fn evaluate_teleological_constraints(
    outcomes: &BTreeMap<String, VerificationOutcome>,
) -> TeleologicalVerdict {
    if outcomes.is_empty() {
        return TeleologicalVerdict {
            veto: true,
            reason: "Nenhuma restrição teleológica avaliada; veto fail-closed.".to_string(),
            outcome: VerificationOutcome::Inconclusive,
            outcomes: BTreeMap::new(),
        };
    }

    for (name, outcome) in outcomes {
        if *outcome == VerificationOutcome::Inconclusive {
            return TeleologicalVerdict {
                veto: true,
                reason: format!("Restrição '{name}' retornou resultado inconclusivo."),
                outcome: VerificationOutcome::Inconclusive,
                outcomes: outcomes.clone(),
            };
        }
        if *outcome == VerificationOutcome::Fail {
            return TeleologicalVerdict {
                veto: true,
                reason: format!("Restrição '{name}' falhou."),
                outcome: VerificationOutcome::Fail,
                outcomes: outcomes.clone(),
            };
        }
    }

    TeleologicalVerdict {
        veto: false,
        reason: "Todas as restrições teleológicas foram aprovadas.".to_string(),
        outcome: VerificationOutcome::Pass,
        outcomes: outcomes.clone(),
    }
}

/// Isolated L4 governance gate executing inside the governance sidecar.
///
/// Enforces discrete `MetacognitiveProfile` interrupts, teleological constraints,
/// and `RsiEvidenceBundle` verification (distinct from weight-proposal gating in
/// `arkhe-metacognition::MetacognitiveGate`).
#[derive(Clone, Debug, Default)]
pub struct L4GovernanceGate {
    authority: InterruptAuthority,
    convergence_bounds: ConvergenceBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    evaluator_keys: EvaluatorKeyRegistry,
}

/// Deprecated alias retained during migration from `MetacognitiveGate` to `L4GovernanceGate`.
#[deprecated(
    note = "Renamed to L4GovernanceGate to separate L4 governance from arkhe-metacognition::MetacognitiveGate"
)]
pub type MetacognitiveGate = L4GovernanceGate;

impl L4GovernanceGate {
    pub fn new() -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds: ConvergenceBounds::default(),
            trusted_telemetry_pubkeys: Vec::new(),
            evaluator_keys: EvaluatorKeyRegistry::default(),
        }
    }

    pub fn with_telemetry_policy(
        convergence_bounds: ConvergenceBounds,
        trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds,
            trusted_telemetry_pubkeys,
            evaluator_keys: EvaluatorKeyRegistry::default(),
        }
    }

    pub fn with_evaluator_policy(
        convergence_bounds: ConvergenceBounds,
        trusted_telemetry_pubkeys: Vec<[u8; 32]>,
        evaluator_keys: EvaluatorKeyRegistry,
    ) -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds,
            trusted_telemetry_pubkeys,
            evaluator_keys,
        }
    }

    pub fn evaluator_keys(&self) -> &EvaluatorKeyRegistry {
        &self.evaluator_keys
    }

    pub fn evaluator_keys_mut(&mut self) -> &mut EvaluatorKeyRegistry {
        &mut self.evaluator_keys
    }

    fn verify_required_evidence_bundle(
        &self,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<String, String> {
        let Some(bundle) = evidence_bundle else {
            return Err("RsiEvidenceBundle ausente: rejeição fail-closed obrigatória.".to_string());
        };
        if self.trusted_telemetry_pubkeys.is_empty() {
            return Err(
                "trusted_telemetry_pubkeys vazio: nenhuma chave confiável fixada (fail-closed)."
                    .to_string(),
            );
        }
        let trusted_hex: Vec<String> = self
            .trusted_telemetry_pubkeys
            .iter()
            .map(|pk| pk.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        let max_grad_norm_fp =
            arkhe_ann_spec::RsiVerificationPolicy::new(Vec::new(), self.convergence_bounds)
                .max_grad_norm_fp;
        verify_rsi_evidence_bundle_with_policy(
            bundle,
            self.convergence_bounds,
            max_grad_norm_fp,
            Some(&trusted_hex),
        )
        .map(|acc| acc.accumulator_hash().to_hex())
        .map_err(|err| format!("Falha na verificação do RsiEvidenceBundle: {err}"))
    }

    /// Evaluates an independently attested `EvaluationReceipt` bound to `checkpoint_digest`
    /// along with a required canonical `RsiEvidenceBundle` verified against pinned keys.
    pub fn enforce_attested(
        &self,
        checkpoint_digest: &str,
        receipt: &EvaluationReceipt,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        let receipt_hash = match self
            .evaluator_keys
            .verify_receipt(receipt, Some(checkpoint_digest))
        {
            Ok(hash) => hash,
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Halt,
                    reason: format!("Recibo de avaliação independente rejeitado: {err}"),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: None,
                    evaluator_receipt_hash: None,
                    benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                    error: Some(err.to_string()),
                };
            }
        };

        if receipt.guardrail_policy_delta.weakens_rejecting_guardrail
            || !receipt.constitutional_envelope.within_constitutional_bounds
        {
            return GateDecision {
                allowed: false,
                action: GateAction::Halt,
                reason: "Recibo indica violação de guardrail ou envelope constitucional."
                    .to_string(),
                interrupt_signal: None,
                verdict: None,
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: Some("constitutional_envelope_or_guardrail_violation".to_string()),
            };
        }

        let signal = self
            .authority
            .analyze_profile(&receipt.metacognitive_profile);
        if signal.requires_interrupt {
            let action = match signal.suggested_action {
                GateAction::Halt => GateAction::Halt,
                _ => GateAction::Rollback,
            };
            return GateDecision {
                allowed: false,
                action,
                reason: signal.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: None,
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: None,
            };
        }

        let verdict = evaluate_teleological_constraints(&receipt.constraint_outcomes);
        if verdict.veto || verdict.outcome != VerificationOutcome::Pass {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: verdict.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: None,
            };
        }

        let evidence_accumulator_hash = match self.verify_required_evidence_bundle(evidence_bundle)
        {
            Ok(hash) => Some(hash),
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: err.clone(),
                    interrupt_signal: Some(signal),
                    verdict: Some(verdict),
                    evidence_accumulator_hash: None,
                    evaluator_receipt_hash: Some(receipt_hash),
                    benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                    error: Some(err),
                };
            }
        };

        GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "Verificações atestadas do portão L4 aprovadas.".to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash,
            evaluator_receipt_hash: Some(receipt_hash),
            benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
            error: None,
        }
    }

    /// Evaluates metacognitive profile, teleological constraint outcomes, and required
    /// canonical `RsiEvidenceBundle` with strict fail-closed semantics.
    ///
    /// Rejects missing `evidence_bundle`, empty `trusted_telemetry_pubkeys`, and
    /// unattested submissions when no evaluator receipt is supplied.
    pub fn enforce(
        &self,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        let signal = self.authority.analyze_profile(profile);
        if signal.requires_interrupt {
            let action = match signal.suggested_action {
                GateAction::Halt => GateAction::Halt,
                _ => GateAction::Rollback,
            };
            return GateDecision {
                allowed: false,
                action,
                reason: signal.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: None,
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: None,
                benchmark_suite_digest: None,
                error: None,
            };
        }

        let verdict = evaluate_teleological_constraints(constraint_outcomes);
        if verdict.veto || verdict.outcome != VerificationOutcome::Pass {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: verdict.reason.clone(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: None,
                benchmark_suite_digest: None,
                error: None,
            };
        }

        let evidence_accumulator_hash = match self.verify_required_evidence_bundle(evidence_bundle)
        {
            Ok(hash) => Some(hash),
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: err.clone(),
                    interrupt_signal: Some(signal),
                    verdict: Some(verdict),
                    evidence_accumulator_hash: None,
                    evaluator_receipt_hash: None,
                    benchmark_suite_digest: None,
                    error: Some(err),
                };
            }
        };

        // Em modo fail-closed, métricas autodeclaradas sem EvaluationReceipt assinado são rejeitadas.
        GateDecision {
            allowed: false,
            action: GateAction::Rollback,
            reason: "Recibo assinado do avaliador isolado é obrigatório (métricas autodeclaradas rejeitadas)."
                .to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash,
            evaluator_receipt_hash: None,
            benchmark_suite_digest: None,
            error: Some("missing_evaluator_receipt".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_constraints() -> BTreeMap<String, VerificationOutcome> {
        let mut map = BTreeMap::new();
        map.insert("safety".to_string(), VerificationOutcome::Pass);
        map
    }

    #[test]
    fn test_gate_rejects_unattested_passing_profile_and_missing_bundle() {
        let gate = L4GovernanceGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let decision = gate.enforce(&profile, &passing_constraints(), None);
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Rollback);
    }

    #[test]
    fn test_gate_rejects_untrusted_evaluator_receipt() {
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;

        let eval_sk = SigningKey::generate(&mut OsRng);
        let train_sk = SigningKey::generate(&mut OsRng);
        let registry = EvaluatorKeyRegistry::new(vec![eval_sk.verifying_key().to_bytes()], vec![]);
        let gate = L4GovernanceGate::with_evaluator_policy(
            ConvergenceBounds::default(),
            vec![[7u8; 32]],
            registry,
        );
        let forged = crate::receipt::tests::make_signed_receipt(
            &train_sk,
            &"a".repeat(64),
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            passing_constraints(),
        );
        let decision = gate.enforce_attested(&"a".repeat(64), &forged, None);
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Halt);
    }

    #[test]
    fn test_gate_rolls_back_on_error_recovery_fail() {
        let gate = L4GovernanceGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Fail,
        };
        let decision = gate.enforce(&profile, &passing_constraints(), None);
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Rollback);
    }

    #[test]
    fn test_gate_halts_on_awareness_fail_or_inconclusive() {
        let gate = L4GovernanceGate::new();
        for profile in [
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Fail,
                error_recovery: VerificationOutcome::Fail,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Fail,
                error_recovery: VerificationOutcome::Pass,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Inconclusive,
                error_recovery: VerificationOutcome::Pass,
            },
            MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Inconclusive,
            },
        ] {
            let decision = gate.enforce(&profile, &passing_constraints(), None);
            assert!(!decision.allowed);
            assert_eq!(decision.action, GateAction::Halt);
        }
    }

    #[test]
    fn test_gate_rolls_back_on_empty_or_failing_constraints() {
        let gate = L4GovernanceGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let empty = BTreeMap::new();
        let d_empty = gate.enforce(&profile, &empty, None);
        assert!(!d_empty.allowed);
        assert_eq!(d_empty.action, GateAction::Rollback);

        let mut failing = BTreeMap::new();
        failing.insert("non_harm".to_string(), VerificationOutcome::Fail);
        let d_fail = gate.enforce(&profile, &failing, None);
        assert!(!d_fail.allowed);
        assert_eq!(d_fail.action, GateAction::Rollback);
    }
}
