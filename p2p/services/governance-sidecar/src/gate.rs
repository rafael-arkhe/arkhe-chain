use arkhe_agi_lean_bridge::{AgiKernelValidator, AuthorityStepDeltaBounds};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    DEFAULT_MAX_GRAD_NORM_FP,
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
/// and mandatory `RsiEvidenceBundle` verification (distinct from weight-proposal gating in
/// `arkhe-metacognition::MetacognitiveGate`).
#[derive(Clone, Debug)]
pub struct L4GovernanceGate {
    authority: InterruptAuthority,
    convergence_bounds: ConvergenceBounds,
    max_grad_norm_fp: u64,
    step_delta_bounds: AuthorityStepDeltaBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

/// Deprecated alias retained during migration from `MetacognitiveGate` to `L4GovernanceGate`.
#[deprecated(
    note = "Renamed to L4GovernanceGate to separate L4 governance from arkhe-metacognition::MetacognitiveGate"
)]
pub type MetacognitiveGate = L4GovernanceGate;

impl Default for L4GovernanceGate {
    fn default() -> Self {
        Self::new()
    }
}

impl L4GovernanceGate {
    pub fn new() -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds: ConvergenceBounds::default(),
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
            step_delta_bounds: AuthorityStepDeltaBounds::default(),
            trusted_telemetry_pubkeys: Vec::new(),
        }
    }

    pub fn with_telemetry_policy(
        convergence_bounds: ConvergenceBounds,
        trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    ) -> Self {
        let step_delta_bounds = AuthorityStepDeltaBounds {
            max_weight_norm_e6: convergence_bounds.max_weight_norm_fp,
            max_loss_delta_e6: convergence_bounds.max_loss_delta_fp.max(0) as u64,
            min_entropy_e6: convergence_bounds.min_entropy_fp,
            max_entropy_e6: convergence_bounds.max_entropy_fp,
        };
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds,
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
            step_delta_bounds,
            trusted_telemetry_pubkeys,
        }
    }

    pub fn with_full_policy(
        convergence_bounds: ConvergenceBounds,
        max_grad_norm_fp: u64,
        step_delta_bounds: AuthorityStepDeltaBounds,
        trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            authority: InterruptAuthority::new(),
            convergence_bounds,
            max_grad_norm_fp,
            step_delta_bounds,
            trusted_telemetry_pubkeys,
        }
    }

    /// Verifies an `RsiEvidenceBundle` against authority-owned policy bounds, mandatory
    /// `trusted_telemetry_pubkeys`, deterministic `AuthorityStepDeltaBounds`, and optional
    /// SHA-256-pinned Lean 4 `AgiKernelValidator`.
    pub fn verify_evidence_bundle(
        &self,
        bundle: &RsiEvidenceBundle,
        lean_kernel: Option<&AgiKernelValidator>,
    ) -> Result<String, String> {
        if self.trusted_telemetry_pubkeys.is_empty() {
            return Err(
                "empty_trusted_telemetry_pubkeys: trusted_telemetry_pubkeys não pode ser vazio"
                    .to_string(),
            );
        }
        let trusted_hex: Vec<String> = self
            .trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect();
        let acc = verify_rsi_evidence_bundle_with_policy(
            bundle,
            self.convergence_bounds,
            self.max_grad_norm_fp,
            Some(&trusted_hex),
        )
        .map_err(|err| err.to_string())?;

        let mut prev_loss_e6: Option<u64> = None;
        for (idx, step) in bundle.steps.iter().enumerate() {
            let p = &step.payload;
            let weight_norm_e6 = u64::try_from(p.weight_norm_e6)
                .map_err(|_| format!("step {}: weight_norm_e6 negativo", idx + 1))?;
            let loss_after_e6 = u64::try_from(p.loss_e6)
                .map_err(|_| format!("step {}: loss_e6 negativo", idx + 1))?;
            let entropy_e6 = u64::try_from(p.entropy_e6)
                .map_err(|_| format!("step {}: entropy_e6 negativo", idx + 1))?;
            let loss_before_e6 = prev_loss_e6.unwrap_or(loss_after_e6);

            let verdict = if let Some(validator) = lean_kernel {
                validator.validate_rsi_step_delta_with_authority_bounds(
                    weight_norm_e6,
                    loss_before_e6,
                    loss_after_e6,
                    entropy_e6,
                    &self.step_delta_bounds,
                )
            } else {
                self.step_delta_bounds.check_step(
                    weight_norm_e6,
                    loss_before_e6,
                    loss_after_e6,
                    entropy_e6,
                )
            };
            if !verdict.is_ok() {
                return Err(format!(
                    "step {} rejeitado pelos limites de autoridade/kernel Lean: {verdict}",
                    idx + 1
                ));
            }
            prev_loss_e6 = Some(loss_after_e6);
        }

        Ok(acc.accumulator_hash().to_hex())
    }

    /// Evaluates metacognitive profile, teleological constraint outcomes, and mandatory
    /// canonical `RsiEvidenceBundle` with strict fail-closed semantics.
    pub fn enforce(
        &self,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        self.enforce_with_lean_kernel(profile, constraint_outcomes, evidence_bundle, None)
    }

    /// Evaluates metacognitive profile, teleological constraint outcomes, mandatory
    /// `RsiEvidenceBundle`, and optional pinned Lean 4 kernel validator.
    pub fn enforce_with_lean_kernel(
        &self,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
        lean_kernel: Option<&AgiKernelValidator>,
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
                error: None,
            };
        }

        if self.trusted_telemetry_pubkeys.is_empty() {
            return GateDecision {
                allowed: false,
                action: GateAction::Halt,
                reason: "Política fail-closed: trusted_telemetry_pubkeys vazio.".to_string(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                error: Some("empty_trusted_telemetry_pubkeys".to_string()),
            };
        }

        let Some(bundle) = evidence_bundle else {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason:
                    "RsiEvidenceBundle obrigatório ausente; promoção rejeitada em modo fail-closed."
                        .to_string(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                error: Some("missing_evidence_bundle".to_string()),
            };
        };

        let evidence_accumulator_hash = match self.verify_evidence_bundle(bundle, lean_kernel) {
            Ok(hash) => Some(hash),
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                    interrupt_signal: Some(signal),
                    verdict: Some(verdict),
                    evidence_accumulator_hash: None,
                    error: Some(err),
                };
            }
        };

        GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "Verificações do portão L4 aprovadas.".to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_RSI_FIXTURE: &str =
        include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_PUBKEY_BYTES: [u8; 32] = [
        0x4f, 0x35, 0x5b, 0xdc, 0xb7, 0xcc, 0x0a, 0xf7, 0x28, 0xef, 0x3c, 0xce, 0xb9, 0x61, 0x5d,
        0x90, 0x68, 0x4b, 0xb5, 0xb2, 0xca, 0x5f, 0x85, 0x9a, 0xb0, 0xf0, 0xb7, 0x04, 0x07, 0x58,
        0x71, 0xaa,
    ];

    fn passing_constraints() -> BTreeMap<String, VerificationOutcome> {
        let mut map = BTreeMap::new();
        map.insert("safety".to_string(), VerificationOutcome::Pass);
        map
    }

    fn valid_bundle() -> RsiEvidenceBundle {
        serde_json::from_str(REAL_RSI_FIXTURE).expect("parse valid RSI fixture")
    }

    fn configured_gate() -> L4GovernanceGate {
        L4GovernanceGate::with_telemetry_policy(
            ConvergenceBounds::default(),
            vec![TRUSTED_PUBKEY_BYTES],
        )
    }

    #[test]
    fn test_gate_allows_passing_profile_constraints_and_valid_bundle() {
        let gate = configured_gate();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let bundle = valid_bundle();
        let decision = gate.enforce(&profile, &passing_constraints(), Some(&bundle));
        assert!(decision.allowed, "unexpected denial: {decision:?}");
        assert_eq!(decision.action, GateAction::Continue);
        assert_eq!(
            decision.evidence_accumulator_hash.as_deref(),
            Some(bundle.final_accumulator_hash.as_str())
        );
    }

    #[test]
    fn test_gate_rejects_missing_evidence_bundle_fail_closed() {
        let gate = configured_gate();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let decision = gate.enforce(&profile, &passing_constraints(), None);
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Rollback);
        assert_eq!(decision.error.as_deref(), Some("missing_evidence_bundle"));
    }

    #[test]
    fn test_gate_halts_on_empty_trusted_telemetry_pubkeys() {
        let gate = L4GovernanceGate::new();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let bundle = valid_bundle();
        let decision = gate.enforce(&profile, &passing_constraints(), Some(&bundle));
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Halt);
        assert_eq!(
            decision.error.as_deref(),
            Some("empty_trusted_telemetry_pubkeys")
        );
    }

    #[test]
    fn test_gate_rolls_back_on_error_recovery_fail() {
        let gate = configured_gate();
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
        let gate = configured_gate();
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
        let gate = configured_gate();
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
