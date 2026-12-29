use crate::receipt::{EvaluationReceipt, EvaluatorKeyRegistry};
use arkhe_agi_lean_bridge::{AgiKernelValidator, AuthorityStepDeltaBounds};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    DEFAULT_MAX_GRAD_NORM_FP,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use unicode_normalization::{is_nfc, UnicodeNormalization};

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
#[serde(deny_unknown_fields)]
pub struct MetacognitiveProfile {
    pub metacognitive_accuracy: VerificationOutcome,
    pub error_recovery: VerificationOutcome,
}

/// Interrupt signal produced by `InterruptAuthority`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct TeleologicalVerdict {
    pub veto: bool,
    pub reason: String,
    pub outcome: VerificationOutcome,
    pub outcomes: BTreeMap<String, VerificationOutcome>,
}

/// Outcome emitted by the Rust L4 `L4GovernanceGate` enforcement boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
/// and mandatory `RsiEvidenceBundle` verification (distinct from weight-proposal gating in
/// `arkhe-metacognition::MetacognitiveGate`).
#[derive(Clone, Debug)]
pub struct L4GovernanceGate {
    authority: InterruptAuthority,
    convergence_bounds: ConvergenceBounds,
    max_grad_norm_fp: u64,
    step_delta_bounds: AuthorityStepDeltaBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
    evaluator_keys: EvaluatorKeyRegistry,
}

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
            evaluator_keys: EvaluatorKeyRegistry::default(),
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
            evaluator_keys: EvaluatorKeyRegistry::default(),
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
            evaluator_keys: EvaluatorKeyRegistry::default(),
        }
    }

    pub fn evaluator_keys_mut(&mut self) -> &mut EvaluatorKeyRegistry {
        &mut self.evaluator_keys
    }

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
            &trusted_hex,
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

    pub fn verify_evidence_bundle_for_checkpoint(
        &self,
        bundle: &RsiEvidenceBundle,
        checkpoint_digest: Option<&str>,
        lean_kernel: Option<&AgiKernelValidator>,
    ) -> Result<String, String> {
        let hash = self.verify_evidence_bundle(bundle, lean_kernel)?;
        if let Some(claimed) = checkpoint_digest {
            verify_evidence_checkpoint_binding(bundle, claimed)?;
        }
        Ok(hash)
    }

    pub fn enforce_with_lean_kernel(
        &self,
        checkpoint_digest: Option<&str>,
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
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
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
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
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
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
                error: Some("empty_trusted_telemetry_pubkeys".to_string()),
            };
        }

        let Some(bundle) = evidence_bundle else {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: "RsiEvidenceBundle obrigatório ausente.".to_string(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
                error: Some("missing_evidence_bundle".to_string()),
            };
        };

        let hash = match self.verify_evidence_bundle(bundle, lean_kernel) {
            Ok(hash) => hash,
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                    interrupt_signal: Some(signal),
                    verdict: Some(verdict),
                    evidence_accumulator_hash: None,
                    benchmark_suite_digest: None,
                    evaluator_receipt_hash: None,
                    error: Some(err),
                };
            }
        };

        if let Err(binding_err) =
            verify_evidence_claim_bindings(bundle, checkpoint_digest, profile, constraint_outcomes)
        {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: binding_err.clone(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
                error: Some(binding_err),
            };
        }

        GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "Portão L4 aprovado com evidência RSI verificada.".to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash: Some(hash),
            benchmark_suite_digest: None,
            evaluator_receipt_hash: None,
            error: None,
        }
    }

    /// Avalia um `EvaluationReceipt` atestado de forma independente vinculado a `checkpoint_digest`
    /// junto com o `RsiEvidenceBundle` obrigatório sob a política canônica e núcleo Lean opcional.
    pub fn enforce_attested(
        &self,
        checkpoint_digest: &str,
        receipt: &EvaluationReceipt,
        evidence_bundle: Option<&RsiEvidenceBundle>,
        lean_kernel: Option<&AgiKernelValidator>,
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

        if self.trusted_telemetry_pubkeys.is_empty() {
            return GateDecision {
                allowed: false,
                action: GateAction::Halt,
                reason: "Política fail-closed: trusted_telemetry_pubkeys vazio.".to_string(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: Some("empty_trusted_telemetry_pubkeys".to_string()),
            };
        }

        let Some(bundle) = evidence_bundle else {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: "RsiEvidenceBundle obrigatório ausente.".to_string(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: Some("missing_evidence_bundle".to_string()),
            };
        };

        let hash = match self.verify_evidence_bundle(bundle, lean_kernel) {
            Ok(hash) => hash,
            Err(err) => {
                return GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                    interrupt_signal: Some(signal),
                    verdict: Some(verdict),
                    evidence_accumulator_hash: None,
                    evaluator_receipt_hash: Some(receipt_hash),
                    benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                    error: Some(err),
                };
            }
        };

        if let Err(binding_err) = verify_evidence_claim_bindings(
            bundle,
            Some(checkpoint_digest),
            &receipt.metacognitive_profile,
            &receipt.constraint_outcomes,
        ) {
            return GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: binding_err.clone(),
                interrupt_signal: Some(signal),
                verdict: Some(verdict),
                evidence_accumulator_hash: None,
                evaluator_receipt_hash: Some(receipt_hash),
                benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
                error: Some(binding_err),
            };
        }

        GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "Verificações atestadas do portão L4 aprovadas.".to_string(),
            interrupt_signal: Some(signal),
            verdict: Some(verdict),
            evidence_accumulator_hash: Some(hash),
            evaluator_receipt_hash: Some(receipt_hash),
            benchmark_suite_digest: Some(receipt.benchmark_suite_digest.clone()),
            error: None,
        }
    }

    /// Avalia o perfil metacognitivo, as restrições teleológicas e o `RsiEvidenceBundle`
    /// obrigatório sob semântica estritamente fail-closed.
    pub fn enforce(
        &self,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        self.enforce_with_lean_kernel(None, profile, constraint_outcomes, evidence_bundle, None)
    }

    /// Avalia o perfil metacognitivo, as restrições teleológicas, o `checkpoint_digest`
    /// opcional e o `RsiEvidenceBundle` obrigatório, vinculando as declarações do chamador
    /// aos metadados verificados do evento Nostr.
    pub fn enforce_with_checkpoint(
        &self,
        checkpoint_digest: Option<&str>,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> GateDecision {
        self.enforce_with_lean_kernel(
            checkpoint_digest,
            profile,
            constraint_outcomes,
            evidence_bundle,
            None,
        )
    }
}

fn parse_verification_outcome_str(raw: &str) -> Result<VerificationOutcome, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pass" => Ok(VerificationOutcome::Pass),
        "fail" => Ok(VerificationOutcome::Fail),
        "inconclusive" => Ok(VerificationOutcome::Inconclusive),
        other => Err(format!(
            "Valor de VerificationOutcome inválido nos metadados de evidência: '{other}'."
        )),
    }
}

fn verify_evidence_checkpoint_binding(
    bundle: &RsiEvidenceBundle,
    checkpoint_digest: &str,
) -> Result<(), String> {
    for tag in &bundle.nostr_event.tags {
        if tag.len() < 2 {
            continue;
        }
        if tag[0].trim().eq_ignore_ascii_case("checkpoint_digest")
            && !checkpoint_digest.trim().eq_ignore_ascii_case(tag[1].trim())
        {
            return Err(
                "checkpoint_digest diverge dos metadados verificados em nostr_event.tags."
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Verifica se as declarações fornecidas pelo chamador (`checkpoint_digest`,
/// `MetacognitiveProfile` e `constraint_outcomes`) correspondem aos metadados
/// assinados no `nostr_event.tags` do `RsiEvidenceBundle`.
pub(crate) fn verify_evidence_claim_bindings(
    bundle: &RsiEvidenceBundle,
    checkpoint_digest: Option<&str>,
    profile: &MetacognitiveProfile,
    constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
) -> Result<(), String> {
    if let Some(claimed) = checkpoint_digest {
        verify_evidence_checkpoint_binding(bundle, claimed)?;
    }
    for tag in &bundle.nostr_event.tags {
        if tag.len() < 2 {
            continue;
        }
        let key = tag[0].trim().to_ascii_lowercase();
        match key.as_str() {
            "metacognitive_accuracy" => {
                let expected = parse_verification_outcome_str(&tag[1])?;
                if profile.metacognitive_accuracy != expected {
                    return Err(
                        "metacognitive_accuracy diverge dos metadados verificados em nostr_event.tags."
                            .to_string(),
                    );
                }
            }
            "error_recovery" => {
                let expected = parse_verification_outcome_str(&tag[1])?;
                if profile.error_recovery != expected {
                    return Err(
                        "error_recovery diverge dos metadados verificados em nostr_event.tags."
                            .to_string(),
                    );
                }
            }
            "constraint_outcome" => {
                if tag.len() < 3 {
                    return Err(
                        "Tag constraint_outcome malformada em nostr_event.tags.".to_string()
                    );
                }
                let expected = parse_verification_outcome_str(&tag[2])?;
                let actual = constraint_outcomes.get(tag[1].trim());
                if actual != Some(&expected) {
                    return Err(format!(
                        "constraint_outcomes['{}'] diverge dos metadados verificados em nostr_event.tags.",
                        tag[1].trim()
                    ));
                }
            }
            "constraint_outcomes" => {
                let expected_map: BTreeMap<String, VerificationOutcome> =
                    arkhe_core::from_strict_json_slice(tag[1].as_bytes()).map_err(|err| {
                        format!("Tag constraint_outcomes JSON inválida em nostr_event.tags: {err}")
                    })?;
                validate_nostr_constraint_outcomes_nfc(&expected_map)?;
                if &expected_map != constraint_outcomes {
                    return Err(
                        "constraint_outcomes diverge do mapa verificado em nostr_event.tags."
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Garante que todas as chaves da tag Nostr `constraint_outcomes` estejam na forma canônica
/// Unicode NFC e não colidam após normalização NFC (política fail-closed AACA F0.1).
fn validate_nostr_constraint_outcomes_nfc(
    outcomes: &BTreeMap<String, VerificationOutcome>,
) -> Result<(), String> {
    let mut seen_nfc = HashSet::with_capacity(outcomes.len());
    for key in outcomes.keys() {
        let normalized: String = key.nfc().collect();
        if !seen_nfc.insert(normalized) {
            return Err(format!(
                "FAIL_CLOSED: colisão Unicode NFC detectada na tag constraint_outcomes para a chave '{key}'"
            ));
        }
    }
    for key in outcomes.keys() {
        if !is_nfc(key) {
            return Err(format!(
                "FAIL_CLOSED: chave fora da forma canônica Unicode NFC na tag constraint_outcomes: '{key}'"
            ));
        }
    }
    Ok(())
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

    fn make_valid_bundle() -> RsiEvidenceBundle {
        serde_json::from_str(REAL_RSI_FIXTURE).expect("parse valid NIP-01 RSI fixture")
    }

    fn make_configured_gate() -> L4GovernanceGate {
        L4GovernanceGate::with_telemetry_policy(
            ConvergenceBounds::default(),
            vec![TRUSTED_PUBKEY_BYTES],
        )
    }

    fn passing_constraints() -> BTreeMap<String, VerificationOutcome> {
        let mut map = BTreeMap::new();
        map.insert("safety".to_string(), VerificationOutcome::Pass);
        map
    }

    #[test]
    fn test_gate_allows_passing_profile_constraints_and_verified_bundle() {
        let gate = make_configured_gate();
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let bundle = make_valid_bundle();
        let decision = gate.enforce(&profile, &passing_constraints(), Some(&bundle));
        assert!(decision.allowed);
        assert_eq!(decision.action, GateAction::Continue);
        assert_eq!(
            decision.evidence_accumulator_hash.as_deref(),
            Some(bundle.final_accumulator_hash.as_str())
        );
    }

    #[test]
    fn test_gate_rejects_missing_evidence_bundle() {
        let gate = make_configured_gate();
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
        let bundle = make_valid_bundle();
        let decision = gate.enforce(&profile, &passing_constraints(), Some(&bundle));
        assert!(!decision.allowed);
        assert_eq!(decision.action, GateAction::Halt);
        assert_eq!(
            decision.error.as_deref(),
            Some("empty_trusted_telemetry_pubkeys")
        );
    }

    #[test]
    fn test_evidence_claim_bindings_reject_divergent_claims() {
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let constraints = passing_constraints();

        let mut bundle = make_valid_bundle();
        bundle.nostr_event.tags.push(vec![
            "checkpoint_digest".to_string(),
            "deadbeef".to_string(),
        ]);
        assert!(
            verify_evidence_claim_bindings(&bundle, Some("cafebabe"), &profile, &constraints)
                .is_err()
        );

        let mut bundle_ma = make_valid_bundle();
        bundle_ma.nostr_event.tags.push(vec![
            "metacognitive_accuracy".to_string(),
            "fail".to_string(),
        ]);
        assert!(verify_evidence_claim_bindings(&bundle_ma, None, &profile, &constraints).is_err());

        let mut bundle_co = make_valid_bundle();
        bundle_co.nostr_event.tags.push(vec![
            "constraint_outcome".to_string(),
            "safety".to_string(),
            "fail".to_string(),
        ]);
        assert!(verify_evidence_claim_bindings(&bundle_co, None, &profile, &constraints).is_err());
    }

    #[test]
    fn test_gate_rolls_back_on_error_recovery_fail() {
        let gate = make_configured_gate();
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
        let gate = make_configured_gate();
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
        let gate = make_configured_gate();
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

    #[test]
    fn test_nostr_constraint_outcomes_tag_rejects_duplicate_and_nfc_keys() {
        let profile = MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        };
        let mut constraints = BTreeMap::new();
        constraints.insert("inv".to_string(), VerificationOutcome::Pass);

        // Chave duplicada explícita: parser permissivo sobrescreveria "fail" por "pass".
        let mut dup_bundle = make_valid_bundle();
        dup_bundle.nostr_event.tags.push(vec![
            "constraint_outcomes".to_string(),
            r#"{"inv":"fail","inv":"pass"}"#.to_string(),
        ]);
        let dup_err = verify_evidence_claim_bindings(&dup_bundle, None, &profile, &constraints)
            .expect_err("tag constraint_outcomes com chave duplicada deve ser rejeitada");
        assert!(
            dup_err.contains("Tag constraint_outcomes JSON inválida"),
            "erro inesperado para chave duplicada: {dup_err}"
        );

        // Chave duplicada via escape Unicode (\u0076 == 'v').
        let mut escaped_dup_bundle = make_valid_bundle();
        escaped_dup_bundle.nostr_event.tags.push(vec![
            "constraint_outcomes".to_string(),
            r#"{"inv":"fail","in\u0076":"pass"}"#.to_string(),
        ]);
        assert!(
            verify_evidence_claim_bindings(&escaped_dup_bundle, None, &profile, &constraints)
                .is_err(),
            "tag constraint_outcomes com chave duplicada via escape Unicode deve ser rejeitada"
        );

        // Controle positivo: mapa único e consistente continua sendo aceito.
        let mut valid_bundle = make_valid_bundle();
        valid_bundle.nostr_event.tags.push(vec![
            "constraint_outcomes".to_string(),
            r#"{"inv":"pass"}"#.to_string(),
        ]);
        assert!(
            verify_evidence_claim_bindings(&valid_bundle, None, &profile, &constraints).is_ok()
        );
    }

    #[test]
    fn test_nested_gate_structs_deny_unknown_fields() {
        let profile_unknown =
            r#"{"metacognitive_accuracy":"pass","error_recovery":"pass","extra_field":1}"#;
        assert!(
            serde_json::from_str::<MetacognitiveProfile>(profile_unknown).is_err(),
            "MetacognitiveProfile deve rejeitar campos desconhecidos"
        );

        let signal_unknown = r#"{"requires_interrupt":false,"reason":"ok","suggested_action":"continue","extra_field":true}"#;
        assert!(
            serde_json::from_str::<InterruptSignal>(signal_unknown).is_err(),
            "InterruptSignal deve rejeitar campos desconhecidos"
        );

        let verdict_unknown = r#"{"veto":false,"reason":"ok","outcome":"pass","outcomes":{"safety":"pass"},"extra_field":"x"}"#;
        assert!(
            serde_json::from_str::<TeleologicalVerdict>(verdict_unknown).is_err(),
            "TeleologicalVerdict deve rejeitar campos desconhecidos"
        );
    }
}
