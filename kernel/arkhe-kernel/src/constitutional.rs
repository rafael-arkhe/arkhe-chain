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
use std::sync::{Arc, Mutex, OnceLock};

use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalVerifier,
        EpistemicClass, OperationClass,
    },
    work::{ContextEntry, ContextKind, WorkIntent},
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_governance::mandate::Constitution;
pub use arkhe_metacognition::{
    evaluate_phi_c_boundary, Camada0ConstitutionAnchor, ConstitutionalTransitionCheck,
    NonPredatoryCheckResult, NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict,
    CAMADA0_CONSTITUTION_PATH, CAMADA0_CONSTITUTION_POLICY_ID, CAMADA0_CONSTITUTION_SCHEMA,
    CAMADA0_CONSTITUTION_V1_JSON, GAP1_LOWER, GAP1_UPPER, PREDATORY_TRANSITION_TOKENS,
};

/// Prefixo de sinal em `ContextKind::Named` para medição explícita de coerência `Φ_C`.
pub const PHI_C_SIGNAL_PREFIX: &str = "arkhe:constitutional:phi_c:";

/// Prefixo de sinal em `ContextKind::Named` para efeito constitucional declarado na Camada 0.
pub const CONSTITUTION_EFFECT_SIGNAL_PREFIX: &str = "arkhe:constitutional:effect:";

/// Constrói uma entrada de contexto `ContextKind::Named` com o sinal explícito de coerência
/// constitucional `Φ_C` (`arkhe:constitutional:phi_c:<valor>`) para avaliação em `INV-ARKHE-17`.
#[must_use]
pub fn phi_c_signal_entry(phi_c: f64) -> ContextEntry {
    let raw = format!("{PHI_C_SIGNAL_PREFIX}{phi_c}");
    let hash = Digest32::blake3(b"ARKHE:CONSTITUTIONAL:PHI_C", raw.as_bytes());
    ContextEntry {
        kind: ContextKind::Named(raw),
        hash,
    }
}

/// Constrói uma entrada de contexto `ContextKind::Named` com o efeito constitucional declarado
/// na Camada 0 (`arkhe:constitutional:effect:<efeito>`) para avaliação em `INV-ARKHE-17`.
#[must_use]
pub fn constitution_effect_signal_entry(declared_effect: &str) -> ContextEntry {
    let raw = format!("{CONSTITUTION_EFFECT_SIGNAL_PREFIX}{declared_effect}");
    let hash = Digest32::blake3(b"ARKHE:CONSTITUTIONAL:EFFECT", raw.as_bytes());
    ContextEntry {
        kind: ContextKind::Named(raw),
        hash,
    }
}

/// Constrói o par canônico de entradas de contexto exigidas em modo `Strict` por `INV-ARKHE-17`:
/// coerência `Φ_C` na banda Gap-1 (`0.577350 < Φ_C <= 0.999900`) e efeito constitucional
/// não-predatório ancorado em `governance/camada0/CONSTITUTION-v1.json`.
#[must_use]
pub fn constitutional_signal_entries(phi_c: f64, declared_effect: &str) -> [ContextEntry; 2] {
    [
        phi_c_signal_entry(phi_c),
        constitution_effect_signal_entry(declared_effect),
    ]
}

/// Anexa ao [`WorkIntent`] os sinais canônicos de `INV-ARKHE-17` (`Φ_C` e efeito Camada 0),
/// substituindo eventuais entradas anteriores com os mesmos prefixos.
pub fn attach_constitutional_signals(intent: &mut WorkIntent, phi_c: f64, declared_effect: &str) {
    intent.context.retain(|entry| {
        !matches!(
            entry.kind,
            ContextKind::Named(ref name)
                if name.starts_with(PHI_C_SIGNAL_PREFIX)
                    || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
        )
    });
    intent
        .context
        .extend(constitutional_signal_entries(phi_c, declared_effect));
}

/// Modo de imposição constitucional em `GovernanceGateVerifier` (`INV-ARKHE-17`).
///
/// Em builds de produção (`#[cfg(not(test))]`), apenas [`Self::Strict`] está disponível,
/// bloqueando com [`VerificationOutcome::Inconclusive`] sempre que sinais `Φ_C` ou
/// `declared_effect` estiverem ausentes. A variante `TestOnlyPermissive` existe
/// exclusivamente sob `#[cfg(test)]` para compatibilidade temporária com testes legados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConstitutionalEnforcementMode {
    /// Exige sinais `Φ_C` e `declared_effect` presentes e válidos (fail-closed).
    #[cfg_attr(not(test), default)]
    Strict,
    /// Modo permissivo restrito exclusivamente a `#[cfg(test)]` para testes unitários legados.
    #[cfg(test)]
    #[default]
    TestOnlyPermissive,
}

impl ConstitutionalEnforcementMode {
    /// Retorna `true` quando o modo exige sinais constitucionais obrigatórios em `INV-ARKHE-17`.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

/// Converte deterministicamente [`PhiCBoundaryVerdict`] para [`VerificationOutcome`]
/// preservando a semântica discreta *fail-closed* (`Pass` / `Fail` / `Inconclusive`).
#[must_use]
pub const fn phi_c_verdict_to_outcome(verdict: PhiCBoundaryVerdict) -> VerificationOutcome {
    match verdict {
        PhiCBoundaryVerdict::Pass => VerificationOutcome::Pass,
        PhiCBoundaryVerdict::Fail => VerificationOutcome::Fail,
        PhiCBoundaryVerdict::Inconclusive => VerificationOutcome::Inconclusive,
    }
}

#[derive(Debug, serde::Deserialize)]
struct Camada0Envelope {
    payload: Camada0Payload,
}

#[derive(Debug, serde::Deserialize)]
struct Camada0Payload {
    statements: Constitution,
}

static CACHED_ANCHOR: OnceLock<Result<Camada0ConstitutionAnchor, String>> = OnceLock::new();

fn load_validated_camada0_anchor() -> Result<&'static Camada0ConstitutionAnchor, &'static str> {
    CACHED_ANCHOR
        .get_or_init(|| {
            let anchor = Camada0ConstitutionAnchor::embedded()?;
            let envelope: Camada0Envelope = serde_json::from_str(CAMADA0_CONSTITUTION_V1_JSON)
                .map_err(|err| format!("falha ao validar Constitution Camada 0: {err}"))?;
            envelope
                .payload
                .statements
                .validate()
                .map_err(|err| format!("Constitution Camada 0 inválida: {err:?}"))?;
            Ok(anchor)
        })
        .as_ref()
        .map_err(String::as_str)
}

fn parse_phi_c_signal(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("missing")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("null")
    {
        return None;
    }
    trimmed.parse::<f64>().ok()
}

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
///
/// # Contrato fail-closed para `INV-ARKHE-17`
/// Em [`ConstitutionalVerifier::verify_invariant`] para [`ArkheInvariant::InvArkhe17`],
/// no modo padrão [`ConstitutionalEnforcementMode::Strict`], tanto o sinal de coerência
/// constitucional ([`PHI_C_SIGNAL_PREFIX`]) quanto o sinal de efeito declarado
/// ([`CONSTITUTION_EFFECT_SIGNAL_PREFIX`]) são obrigatórios em `ctx.intent.context`.
/// A ausência de qualquer um desses sinais retorna [`VerificationOutcome::Inconclusive`]
/// (bloqueio *fail-closed*), nunca [`VerificationOutcome::Pass`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GovernanceGateVerifier {
    enforcement_mode: ConstitutionalEnforcementMode,
}

impl GovernanceGateVerifier {
    pub const COVERED: [ArkheInvariant; 3] = [
        ArkheInvariant::InvArkhe14,
        ArkheInvariant::InvArkhe15,
        ArkheInvariant::InvArkhe17,
    ];

    /// Constrói o verificador no perfil estrito (`Production`), exigindo sinais
    /// explícitos `Φ_C` e `declared_effect` em `INV-ARKHE-17` (fail-closed).
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            enforcement_mode: ConstitutionalEnforcementMode::Strict,
        }
    }

    /// Constrói o verificador com o modo de imposição constitucional especificado.
    #[must_use]
    pub const fn with_mode(enforcement_mode: ConstitutionalEnforcementMode) -> Self {
        Self { enforcement_mode }
    }

    /// Retorna o modo de imposição constitucional ativo neste verificador.
    #[must_use]
    pub const fn enforcement_mode(&self) -> ConstitutionalEnforcementMode {
        self.enforcement_mode
    }

    /// Carrega e valida a âncora canônica `governance/camada0/CONSTITUTION-v1.json`
    /// verificando integridade estrutural via [`arkhe_governance::Constitution::validate`].
    pub fn constitution_anchor() -> Result<Camada0ConstitutionAnchor, String> {
        load_validated_camada0_anchor()
            .cloned()
            .map_err(str::to_string)
    }

    /// Avalia uma transição constitucional explícita (banda `Φ_C` Gap-1 + restrição ética
    /// não-predatória ancorada na Camada 0) retornando [`VerificationOutcome`] *fail-closed*.
    #[must_use]
    pub fn verify_phi_c_transition(
        &self,
        check: &ConstitutionalTransitionCheck,
    ) -> VerificationOutcome {
        phi_c_verdict_to_outcome(self.evaluate_transition(check))
    }
}

impl PhiCBoundaryEvaluator for GovernanceGateVerifier {
    fn evaluate_phi_c(&self, phi_c: Option<f64>) -> PhiCBoundaryVerdict {
        evaluate_phi_c_boundary(phi_c)
    }

    fn check_non_predatory(
        &self,
        declared_effect: &str,
        target_scope: Option<&str>,
    ) -> NonPredatoryCheckResult {
        match load_validated_camada0_anchor() {
            Ok(anchor) => anchor.check_non_predatory(declared_effect, target_scope),
            Err(err) => NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Inconclusive,
                constitution_policy_id: CAMADA0_CONSTITUTION_POLICY_ID.to_string(),
                constitution_sha256: String::new(),
                violation: Some(NonPredatoryViolation::InvalidConstitutionAnchor(
                    err.to_string(),
                )),
            },
        }
    }

    fn evaluate_transition(&self, check: &ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict {
        let phi_verdict = self.evaluate_phi_c(check.phi_c);
        let ethical_verdict = self
            .check_non_predatory(&check.declared_effect, check.target_scope.as_deref())
            .verdict;
        let jurisdiction_verdict = match check.target_jurisdiction.as_deref() {
            None => PhiCBoundaryVerdict::Pass,
            Some(jurisdiction) => match load_validated_camada0_anchor() {
                Ok(anchor) => match anchor.check_jurisdiction(jurisdiction) {
                    Ok(()) => PhiCBoundaryVerdict::Pass,
                    Err(_) => PhiCBoundaryVerdict::Fail,
                },
                Err(_) => PhiCBoundaryVerdict::Inconclusive,
            },
        };
        match (phi_verdict, ethical_verdict, jurisdiction_verdict) {
            (PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass) => {
                PhiCBoundaryVerdict::Pass
            }
            (PhiCBoundaryVerdict::Fail, _, _)
            | (_, PhiCBoundaryVerdict::Fail, _)
            | (_, _, PhiCBoundaryVerdict::Fail) => PhiCBoundaryVerdict::Fail,
            (PhiCBoundaryVerdict::Inconclusive, _, _)
            | (_, PhiCBoundaryVerdict::Inconclusive, _)
            | (_, _, PhiCBoundaryVerdict::Inconclusive) => PhiCBoundaryVerdict::Inconclusive,
        }
    }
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
            // INV-ARKHE-17: autoridade adaptativa delimitada ao envelope constitucional,
            // banda Φ_C Gap-1 (0.577350 < Φ_C <= 0.999900) e restrições éticas não-predatórias
            // ancoradas em governance/camada0/CONSTITUTION-v1.json.
            ArkheInvariant::InvArkhe17 => {
                let Ok(anchor) = load_validated_camada0_anchor() else {
                    return VerificationOutcome::Inconclusive;
                };
                if !ctx.signals.within_constitutional_envelope {
                    return VerificationOutcome::Fail;
                }

                let mut saw_phi_c = false;
                let mut saw_declared_effect = false;

                for entry in &ctx.intent.context {
                    let ContextKind::Named(ref name) = entry.kind else {
                        continue;
                    };
                    if let Some(raw_phi_c) = name.strip_prefix(PHI_C_SIGNAL_PREFIX) {
                        saw_phi_c = true;
                        let phi_verdict = self.evaluate_phi_c(parse_phi_c_signal(raw_phi_c));
                        if phi_verdict.is_blocking() {
                            return phi_c_verdict_to_outcome(phi_verdict);
                        }
                    } else if let Some(raw_effect) =
                        name.strip_prefix(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
                    {
                        saw_declared_effect = true;
                        let check = anchor.check_non_predatory(raw_effect, None);
                        if check.verdict.is_blocking() {
                            return phi_c_verdict_to_outcome(check.verdict);
                        }
                    } else if anchor.find_reserved_or_predatory_violation(name).is_some() {
                        return VerificationOutcome::Fail;
                    }
                }

                if self.enforcement_mode.is_strict() && (!saw_phi_c || !saw_declared_effect) {
                    return VerificationOutcome::Inconclusive;
                }

                VerificationOutcome::Pass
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
    enforcer.register(Arc::new(GovernanceGateVerifier::default()));
    enforcer.register(Arc::new(AntiExpansionVerifier));
    enforcer
}

/// Constrói o [`ConstitutionalEnforcer`] canônico em modo estrito (`GovernanceGateVerifier::strict()`),
/// impondo `INV-ARKHE-17` (*fail-closed* para sinais `Φ_C` e efeito Camada 0) de forma idêntica
/// em builds de produção e sob `#[cfg(test)]`, sem qualquer fallback para `TestOnlyPermissive`.
pub fn strict_constitutional_enforcer() -> ConstitutionalEnforcer {
    let mut enforcer = ConstitutionalEnforcer::new();
    enforcer.register(Arc::new(TcbEpistemicVerifier));
    enforcer.register(Arc::new(
        ConfinementVerifier::with_strict_journal_and_window(DEFAULT_MAX_EPOCH_WINDOW_SECS),
    ));
    enforcer.register(Arc::new(EpistemicEconomicVerifier));
    enforcer.register(Arc::new(GovernanceGateVerifier::strict()));
    enforcer.register(Arc::new(AntiExpansionVerifier));
    enforcer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv_arkhe_17_reuses_cached_camada0_anchor_pointer() {
        let first: &'static Camada0ConstitutionAnchor = load_validated_camada0_anchor()
            .expect("âncora constitucional Camada 0 embutida deve validar");
        let second: &'static Camada0ConstitutionAnchor = load_validated_camada0_anchor()
            .expect("âncora constitucional Camada 0 embutida deve continuar válida");

        assert!(
            std::ptr::eq(first, second),
            "load_validated_camada0_anchor deve reutilizar a mesma referência estática em OnceLock"
        );
        assert_eq!(first.policy_id, CAMADA0_CONSTITUTION_POLICY_ID);
        assert_eq!(first.schema, CAMADA0_CONSTITUTION_SCHEMA);
    }
}
