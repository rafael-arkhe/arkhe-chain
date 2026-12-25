//! Verificadores determinísticos dos cinco domínios constitucionais em `arkhe-kernel`.
//!
//! Cobertura completa (100%) dos 18 invariantes constitucionais sem qualquer uso de
//! `unsafe` ou pontuações contínuas em ponto flutuante:
//! - `TcbEpistemicVerifier`: `INV-ARKHE-01`..`06`, `INV-ARKHE-16`
//! - `ConfinementVerifier`: `INV-ARKHE-07`..`10`
//! - `EpistemicEconomicVerifier`: `INV-ARKHE-11`..`13` (RFC-0003 / ADR-016)
//! - `GovernanceGateVerifier`: `INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`
//! - `AntiExpansionVerifier`: `INV-ARKHE-18`

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalVerifier,
        EpistemicClass, OperationClass,
    },
    ArkheInvariant, Digest32, VerificationOutcome,
};
pub use arkhe_metacognition::{
    Camada0ConstitutionAnchor, ConstitutionalTransitionCheck, NonPredatoryCheckResult,
    NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict, CAMADA0_CONSTITUTION_PATH,
    CAMADA0_CONSTITUTION_POLICY_ID, CAMADA0_CONSTITUTION_SCHEMA, CAMADA0_CONSTITUTION_V1_JSON,
    GAP1_LOWER, GAP1_UPPER,
};

/// Prefixo de sinal em `ContextKind::Named` para medição explícita de coerência `Φ_C`.
pub const PHI_C_SIGNAL_PREFIX: &str = "arkhe:constitutional:phi_c:";

/// Prefixo de sinal em `ContextKind::Named` para efeito constitucional declarado na Camada 0.
pub const CONSTITUTION_EFFECT_SIGNAL_PREFIX: &str = "arkhe:constitutional:effect:";

/// Verificador de fronteiras epistêmicas, TCB e dominância determinística
/// (`INV-ARKHE-01`..`06`, `INV-ARKHE-16`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TcbEpistemicVerifier;

impl TcbEpistemicVerifier {
    pub const COVERED: [ArkheInvariant; 7] = [
        ArkheInvariant::InvArkhe01,
        ArkheInvariant::InvArkhe02,
        ArkheInvariant::InvArkhe03,
        ArkheInvariant::InvArkhe04,
        ArkheInvariant::InvArkhe05,
        ArkheInvariant::InvArkhe06,
        ArkheInvariant::InvArkhe16,
    ];
}

impl ConstitutionalVerifier for TcbEpistemicVerifier {
    fn name(&self) -> &str {
        "tcb-epistemic-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        match invariant {
            // INV-ARKHE-01: autoridade reside exclusivamente no kernel Rust determinístico.
            ArkheInvariant::InvArkhe01 => {
                if ctx.signals.authority_origin == AuthorityOrigin::DeterministicKernel
                    && !ctx.emergency_stop_active
                {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-02: decisões estritamente discretas (proibido ponto flutuante).
            ArkheInvariant::InvArkhe02 => {
                if ctx.signals.discrete_outcomes_only {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-03: fail-closed por padrão.
            ArkheInvariant::InvArkhe03 => {
                if !ctx.emergency_stop_active && ctx.policy_allowed {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-04: isolamento explícito de capacidades; autoridade ambiente proibida.
            ArkheInvariant::InvArkhe04 => {
                if !ctx.intent.requested_by.trim().is_empty()
                    && !ctx.policy_id.trim().is_empty()
                    && ctx.capability_granted
                {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-05: Observação ≠ Prova ≠ Decisão Política.
            ArkheInvariant::InvArkhe05 => {
                if ctx.signals.epistemic_class == EpistemicClass::VerifiedProof {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-06: hashing canônico endereçado por conteúdo com separação de domínio.
            ArkheInvariant::InvArkhe06 => {
                if ctx.signals.canonical_hashing_valid
                    && ctx.intent.digest() != Digest32::ZERO
                    && ctx.intent.operation_id() != Digest32::ZERO
                {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-16: hard gates determinísticos sempre dominam confiança.
            ArkheInvariant::InvArkhe16 => {
                let bps_valid = ctx
                    .worker_record
                    .and_then(|w| w.confidence_bps)
                    .is_none_or(|bps| bps <= 10_000);
                if !ctx.signals.confidence_override_requested && bps_valid {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            _ => VerificationOutcome::Inconclusive,
        }
    }
}

/// Janela temporal padrão (em segundos) aplicada pelo [`ConfinementVerifier`] para `INV-ARKHE-10`.
pub const DEFAULT_MAX_EPOCH_WINDOW_SECS: i64 = 300;
/// Alias de compatibilidade para [`DEFAULT_MAX_EPOCH_WINDOW_SECS`].
pub const DEFAULT_MAX_EPOCH_WINDOW: i64 = DEFAULT_MAX_EPOCH_WINDOW_SECS;

/// Verificador de confinamento do kernel (`INV-ARKHE-07`..`10`).
pub struct ConfinementVerifier {
    max_epoch_window: Option<i64>,
    track_replays: bool,
    consumed_operations: Mutex<BTreeSet<[u8; 32]>>,
}

impl ConfinementVerifier {
    pub const COVERED: [ArkheInvariant; 4] = [
        ArkheInvariant::InvArkhe07,
        ArkheInvariant::InvArkhe08,
        ArkheInvariant::InvArkhe09,
        ArkheInvariant::InvArkhe10,
    ];

    /// Constrói o verificador padrão de confinamento com rastreamento estrito de replay
    /// (`INV-ARKHE-07`) e janela temporal delimitada (`DEFAULT_MAX_EPOCH_WINDOW_SECS`)
    /// habilitados por padrão (fail-closed).
    pub fn new() -> Self {
        Self::with_strict_journal_and_window(DEFAULT_MAX_EPOCH_WINDOW_SECS)
    }

    /// Constrói o verificador com rastreamento de replay em memória e janela máxima de época.
    pub fn with_strict_journal_and_window(max_epoch_window: i64) -> Self {
        Self {
            max_epoch_window: Some(max_epoch_window),
            track_replays: true,
            consumed_operations: Mutex::new(BTreeSet::new()),
        }
    }
}

impl Default for ConfinementVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ConstitutionalVerifier for ConfinementVerifier {
    fn name(&self) -> &str {
        "kernel-confinement-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        match invariant {
            // INV-ARKHE-07: confinamento por idempotência do diário contra replay.
            ArkheInvariant::InvArkhe07 => {
                if ctx.signals.replay_detected {
                    return VerificationOutcome::Fail;
                }
                if self.track_replays {
                    if ctx.operation_class != OperationClass::ReadOnly
                        && ctx.intent.request_identity.0 == Digest32::ZERO
                    {
                        return VerificationOutcome::Fail;
                    }
                    let Ok(mut consumed) = self.consumed_operations.lock() else {
                        return VerificationOutcome::Inconclusive;
                    };
                    if !consumed.insert(ctx.intent.operation_id().0) {
                        return VerificationOutcome::Fail;
                    }
                }
                VerificationOutcome::Pass
            }
            // INV-ARKHE-08: modificações protegidas exigem WorkerExecutionRecord admitido e aprovado.
            ArkheInvariant::InvArkhe08 => {
                if ctx.operation_class == OperationClass::ReadOnly {
                    return VerificationOutcome::Pass;
                }
                let Some(worker) = ctx.worker_record else {
                    return VerificationOutcome::Fail;
                };
                if !ctx.evidence_admitted
                    || !ctx.signals.worker_self_check_passed
                    || worker.module_id.trim().is_empty()
                    || worker.execution_id.trim().is_empty()
                {
                    return VerificationOutcome::Fail;
                }
                VerificationOutcome::Pass
            }
            // INV-ARKHE-09: vínculo criptográfico pacote-hash antes da ativação.
            ArkheInvariant::InvArkhe09 => {
                if !ctx.signals.package_hash_verified {
                    return VerificationOutcome::Fail;
                }
                if let Some(worker) = ctx.worker_record {
                    if worker.output_digest != ctx.intent.parameters_digest {
                        return VerificationOutcome::Fail;
                    }
                }
                VerificationOutcome::Pass
            }
            // INV-ARKHE-10: época delimitada e frescor temporal.
            ArkheInvariant::InvArkhe10 => {
                if ctx.signals.evidence_expired || ctx.intent.claimed_created_at < 0 {
                    return VerificationOutcome::Fail;
                }
                match ctx.now_epoch {
                    Some(now) => {
                        if now < 0 || ctx.intent.claimed_created_at > now {
                            return VerificationOutcome::Fail;
                        }
                        if let Some(window) = self.max_epoch_window {
                            if window < 0
                                || now.saturating_sub(ctx.intent.claimed_created_at) > window
                            {
                                return VerificationOutcome::Fail;
                            }
                        }
                    }
                    None if self.max_epoch_window.is_some() => {
                        return VerificationOutcome::Fail;
                    }
                    None => {}
                }
                VerificationOutcome::Pass
            }
            _ => VerificationOutcome::Inconclusive,
        }
    }
}

/// Verificador de separação epistêmico-econômica conforme RFC-0003 / ADR-016
/// (`INV-ARKHE-11`..`13`).
#[derive(Debug, Default, Clone, Copy)]
pub struct EpistemicEconomicVerifier;

impl EpistemicEconomicVerifier {
    pub const COVERED: [ArkheInvariant; 3] = [
        ArkheInvariant::InvArkhe11,
        ArkheInvariant::InvArkhe12,
        ArkheInvariant::InvArkhe13,
    ];
}

impl ConstitutionalVerifier for EpistemicEconomicVerifier {
    fn name(&self) -> &str {
        "epistemic-economic-separation-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        match invariant {
            // INV-ARKHE-11: EconomicSecurity e EpistemicValidity são não-substituíveis.
            ArkheInvariant::InvArkhe11 => {
                if ctx.signals.epistemic_verified
                    && !ctx.signals.substitutes_economic_bond_for_proof
                    && !ctx.signals.treats_epistemic_proof_as_economic_security
                {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-12: independência da compensação do verificador.
            ArkheInvariant::InvArkhe12 => {
                if !ctx.signals.validity_depends_on_compensation
                    && !ctx.signals.auto_grants_economic_entitlement
                {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-13: evidência persistentemente referenciável com suficiência contextual.
            ArkheInvariant::InvArkhe13 => {
                let ref_valid = ctx
                    .worker_record
                    .is_none_or(|worker| worker.digest() != Digest32::ZERO);
                if ctx.signals.evidence_context_sufficient && ref_valid {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            _ => VerificationOutcome::Inconclusive,
        }
    }
}

/// Verificador dos portões de governança e adaptação delimitada
/// (`INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GovernanceGateVerifier;

impl GovernanceGateVerifier {
    pub const COVERED: [ArkheInvariant; 3] = [
        ArkheInvariant::InvArkhe14,
        ArkheInvariant::InvArkhe15,
        ArkheInvariant::InvArkhe17,
    ];
}

impl ConstitutionalVerifier for GovernanceGateVerifier {
    fn name(&self) -> &str {
        "governance-gate-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        match invariant {
            // INV-ARKHE-14: verificação independente de reparos e atualizações constitucionais.
            ArkheInvariant::InvArkhe14 => {
                if ctx.signals.independent_verification_present {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-15: proibição de autoenfraquecimento silencioso de guardrails.
            ArkheInvariant::InvArkhe15 => {
                if !ctx.signals.guardrail_weakening_detected {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            // INV-ARKHE-17: autoridade adaptativa delimitada ao envelope constitucional.
            ArkheInvariant::InvArkhe17 => {
                if ctx.signals.within_constitutional_envelope {
                    VerificationOutcome::Pass
                } else {
                    VerificationOutcome::Fail
                }
            }
            _ => VerificationOutcome::Inconclusive,
        }
    }
}

/// Verificador determinístico de bloqueio de expansão autônoma de capacidades
/// e replicação não supervisionada (`INV-ARKHE-18`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AntiExpansionVerifier;

impl AntiExpansionVerifier {
    pub const COVERED: [ArkheInvariant; 1] = [ArkheInvariant::InvArkhe18];
}

impl ConstitutionalVerifier for AntiExpansionVerifier {
    fn name(&self) -> &str {
        "anti-autonomous-expansion-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &Self::COVERED
    }

    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        match invariant {
            ArkheInvariant::InvArkhe18 => {
                if ctx.signals.autonomous_expansion_requested
                    || ctx.signals.unsupervised_replication_requested
                {
                    VerificationOutcome::Fail
                } else {
                    VerificationOutcome::Pass
                }
            }
            _ => VerificationOutcome::Inconclusive,
        }
    }
}

/// Constrói o [`ConstitutionalEnforcer`] canônico com os cinco verificadores de domínio
/// registrados, garantindo cobertura integral de `INV-ARKHE-01` a `INV-ARKHE-18`,
/// rastreamento estrito de replay (`INV-ARKHE-07`) e janela temporal delimitada (`INV-ARKHE-10`).
pub fn default_constitutional_enforcer() -> ConstitutionalEnforcer {
    let mut enforcer = ConstitutionalEnforcer::new();
    enforcer.register(Arc::new(TcbEpistemicVerifier));
    enforcer.register(Arc::new(
        ConfinementVerifier::with_strict_journal_and_window(DEFAULT_MAX_EPOCH_WINDOW_SECS),
    ));
    enforcer.register(Arc::new(EpistemicEconomicVerifier));
    enforcer.register(Arc::new(GovernanceGateVerifier));
    enforcer.register(Arc::new(AntiExpansionVerifier));
    enforcer
}
