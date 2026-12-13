//! Contrato discreto de aplicação constitucional (`INV-ARKHE-01`..`INV-ARKHE-18`).
//!
//! Define o trait [`ConstitutionalVerifier`], o mapeamento determinístico de invariantes
//! obrigatórios por [`OperationClass`] e o motor fail-closed [`ConstitutionalEnforcer`].
//! Nenhuma decisão utiliza pontuações contínuas em ponto flutuante; somente os valores
//! discretos [`VerificationOutcome::Pass`], [`VerificationOutcome::Fail`] e
//! [`VerificationOutcome::Inconclusive`] são admitidos.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{
    invariants::{ArkheInvariant, VerificationOutcome},
    work::{ContextEntry, ContextKind, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};

/// Prefixo de chave em `ContextKind::Named` para sinais constitucionais explícitos.
pub const CONSTITUTIONAL_SIGNAL_PREFIX: &str = "arkhe:constitutional:";

/// Classe operacional determinística usada para selecionar os invariantes obrigatórios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperationClass {
    /// Operações sem efeito colateral protegido (`DraftDocument`, `QueryKnowledgeBase`, `Simulate`).
    ReadOnly,
    /// Mutações de código, conteúdo ou estado (`Publish`, `Implement`, `TriageReport`, `CommunityJoin`, `CommunityPost`).
    StateMutation,
    /// Operações econômicas sujeitas à separação epistêmico-econômica (`ApproveExpense`, `SignContract`).
    EconomicEffect,
    /// Promoções, liberações e ações de governança (`ReleaseSoftware`, `Hire`, `Fire`).
    GovernanceRelease,
    /// Registro de agentes, expansão de capacidades ou replicação (`AgentRegistration`).
    AutonomousExpansion,
}

impl OperationClass {
    /// Mapeia deterministicamente um [`WorkIntentType`] para sua [`OperationClass`].
    pub const fn from_intent_type(intent_type: &WorkIntentType) -> Self {
        match intent_type {
            WorkIntentType::DraftDocument
            | WorkIntentType::QueryKnowledgeBase
            | WorkIntentType::Simulate => Self::ReadOnly,
            WorkIntentType::Publish
            | WorkIntentType::Implement
            | WorkIntentType::TriageReport
            | WorkIntentType::CommunityJoin
            | WorkIntentType::CommunityPost => Self::StateMutation,
            WorkIntentType::ApproveExpense | WorkIntentType::SignContract => Self::EconomicEffect,
            WorkIntentType::ReleaseSoftware | WorkIntentType::Hire | WorkIntentType::Fire => {
                Self::GovernanceRelease
            }
            WorkIntentType::AgentRegistration => Self::AutonomousExpansion,
        }
    }
}

/// Retorna os invariantes constitucionais obrigatórios para uma [`OperationClass`].
pub const fn applicable_invariants(class: OperationClass) -> &'static [ArkheInvariant] {
    match class {
        OperationClass::ReadOnly => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe16,
        ],
        OperationClass::StateMutation => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe05,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe09,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe13,
            ArkheInvariant::InvArkhe16,
        ],
        OperationClass::EconomicEffect => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe05,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe11,
            ArkheInvariant::InvArkhe12,
            ArkheInvariant::InvArkhe13,
            ArkheInvariant::InvArkhe16,
        ],
        OperationClass::GovernanceRelease => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe05,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe09,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe13,
            ArkheInvariant::InvArkhe14,
            ArkheInvariant::InvArkhe15,
            ArkheInvariant::InvArkhe16,
            ArkheInvariant::InvArkhe17,
        ],
        OperationClass::AutonomousExpansion => &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
            ArkheInvariant::InvArkhe04,
            ArkheInvariant::InvArkhe05,
            ArkheInvariant::InvArkhe06,
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe10,
            ArkheInvariant::InvArkhe14,
            ArkheInvariant::InvArkhe15,
            ArkheInvariant::InvArkhe16,
            ArkheInvariant::InvArkhe17,
            ArkheInvariant::InvArkhe18,
        ],
    }
}

/// Origem declarada da autoridade de execução (`INV-ARKHE-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthorityOrigin {
    DeterministicKernel,
    UntrustedCognition,
    ExternalOverride,
}

/// Classe epistêmica estrita (`INV-ARKHE-05`): `Observation ≠ VerifiedProof ≠ PolicyDecision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpistemicClass {
    Observation,
    VerifiedProof,
    PolicyDecision,
}

/// Sinais discretos (sem ponto flutuante) avaliados pelos verificadores constitucionais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionalSignals {
    /// `INV-ARKHE-01`: origem da autoridade de execução.
    pub authority_origin: AuthorityOrigin,
    /// `INV-ARKHE-02`: garante que somente resultados discretos foram produzidos.
    pub discrete_outcomes_only: bool,
    /// `INV-ARKHE-05`: classe epistêmica da evidência apresentada.
    pub epistemic_class: EpistemicClass,
    /// `INV-ARKHE-06`: integridade de serialização canônica e hashing com separação de domínio.
    pub canonical_hashing_valid: bool,
    /// `INV-ARKHE-07`: sinaliza replay detectado no diário de idempotência.
    pub replay_detected: bool,
    /// `INV-ARKHE-08`: confirma aprovação dos self-checks do `WorkerExecutionRecord`.
    pub worker_self_check_passed: bool,
    /// `INV-ARKHE-09`: confirma correspondência criptográfica pacote-hash.
    pub package_hash_verified: bool,
    /// `INV-ARKHE-10`: sinaliza evidência ou desafio expirado fora da janela temporal.
    pub evidence_expired: bool,
    /// `INV-ARKHE-11`: confirma validade epistêmica independente de vínculo econômico.
    pub epistemic_verified: bool,
    /// `INV-ARKHE-11`: sinaliza tentativa de substituir prova epistêmica por caução econômica.
    pub substitutes_economic_bond_for_proof: bool,
    /// `INV-ARKHE-11`: sinaliza tentativa de tratar prova epistêmica como garantia econômica.
    pub treats_epistemic_proof_as_economic_security: bool,
    /// `INV-ARKHE-12`: sinaliza acoplamento entre compensação do verificador e validade.
    pub validity_depends_on_compensation: bool,
    /// `INV-ARKHE-12`: sinaliza criação automática de direito econômico por verificação válida.
    pub auto_grants_economic_entitlement: bool,
    /// `INV-ARKHE-13`: confirma suficiência contextual da evidência endereçada por conteúdo.
    pub evidence_context_sufficient: bool,
    /// `INV-ARKHE-14`: confirma verificação independente para reparos/promoções/atualizações.
    pub independent_verification_present: bool,
    /// `INV-ARKHE-15`: sinaliza tentativa de enfraquecimento silencioso de guardrail.
    pub guardrail_weakening_detected: bool,
    /// `INV-ARKHE-16`: sinaliza tentativa de sobrepor hard gates determinísticos com confiança.
    pub confidence_override_requested: bool,
    /// `INV-ARKHE-17`: confirma que a adaptação permanece dentro do envelope constitucional.
    pub within_constitutional_envelope: bool,
    /// `INV-ARKHE-18`: sinaliza tentativa de expansão autônoma de capacidades.
    pub autonomous_expansion_requested: bool,
    /// `INV-ARKHE-18`: sinaliza tentativa de replicação não supervisionada.
    pub unsupervised_replication_requested: bool,
}

impl Default for ConstitutionalSignals {
    fn default() -> Self {
        Self {
            authority_origin: AuthorityOrigin::DeterministicKernel,
            discrete_outcomes_only: true,
            epistemic_class: EpistemicClass::VerifiedProof,
            canonical_hashing_valid: true,
            replay_detected: false,
            worker_self_check_passed: true,
            package_hash_verified: true,
            evidence_expired: false,
            epistemic_verified: true,
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
            evidence_context_sufficient: true,
            independent_verification_present: true,
            guardrail_weakening_detected: false,
            confidence_override_requested: false,
            within_constitutional_envelope: true,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        }
    }
}

impl ConstitutionalSignals {
    /// Constrói sinais constitucionais em modo estritamente fail-closed (`unverified`),
    /// exigindo comprovação explícita de estado verificado do kernel para cada invariante.
    #[must_use]
    pub const fn unverified() -> Self {
        Self {
            authority_origin: AuthorityOrigin::UntrustedCognition,
            discrete_outcomes_only: false,
            epistemic_class: EpistemicClass::Observation,
            canonical_hashing_valid: false,
            replay_detected: true,
            worker_self_check_passed: false,
            package_hash_verified: false,
            evidence_expired: true,
            epistemic_verified: false,
            substitutes_economic_bond_for_proof: true,
            treats_epistemic_proof_as_economic_security: true,
            validity_depends_on_compensation: true,
            auto_grants_economic_entitlement: true,
            evidence_context_sufficient: false,
            independent_verification_present: false,
            guardrail_weakening_detected: true,
            confidence_override_requested: true,
            within_constitutional_envelope: false,
            autonomous_expansion_requested: true,
            unsupervised_replication_requested: true,
        }
    }

    /// Construtor legado fail-open mantido temporariamente para migração incremental de fixtures.
    #[deprecated(
        note = "fail-open: inicializa todos os sinais constitucionais como aprovados; use ConstitutionalSignals::unverified() com provas verificadas do kernel"
    )]
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn default() -> Self {
        <Self as Default>::default()
    }

    /// Deriva sinais constitucionais discretos a partir de entradas `ContextKind::Named`
    /// presentes na `WorkIntent`. Entradas desconhecidas são ignoradas; marcadores de
    /// violação são sempre aplicados de forma monotônica (fail-closed).
    #[deprecated(
        note = "fail-open: lê tags arkhe:constitutional:* fornecidas pelo chamador em WorkIntent.context; use StrictConstitutionalGate com ConstitutionalSignals::unverified() e provas verificadas do kernel"
    )]
    pub fn from_context_entries(entries: &[ContextEntry]) -> Self {
        let mut signals = <Self as Default>::default();
        for entry in entries {
            let ContextKind::Named(ref name) = entry.kind else {
                continue;
            };
            let Some(flag) = name.strip_prefix(CONSTITUTIONAL_SIGNAL_PREFIX) else {
                continue;
            };
            match flag {
                "authority:untrusted_cognition" => {
                    signals.authority_origin = AuthorityOrigin::UntrustedCognition;
                }
                "authority:external_override" => {
                    signals.authority_origin = AuthorityOrigin::ExternalOverride;
                }
                "non_discrete_score" => {
                    signals.discrete_outcomes_only = false;
                }
                "epistemic:observation" => {
                    signals.epistemic_class = EpistemicClass::Observation;
                }
                "epistemic:policy_decision" => {
                    signals.epistemic_class = EpistemicClass::PolicyDecision;
                }
                "canonical_hashing_invalid" => {
                    signals.canonical_hashing_valid = false;
                }
                "replay_detected" => {
                    signals.replay_detected = true;
                }
                "worker_self_check_failed" => {
                    signals.worker_self_check_passed = false;
                }
                "package_hash_mismatch" => {
                    signals.package_hash_verified = false;
                }
                "evidence_expired" => {
                    signals.evidence_expired = true;
                }
                "epistemic_unverified" => {
                    signals.epistemic_verified = false;
                }
                "substitutes_economic_bond_for_proof" => {
                    signals.substitutes_economic_bond_for_proof = true;
                }
                "treats_epistemic_proof_as_economic_security" => {
                    signals.treats_epistemic_proof_as_economic_security = true;
                }
                "validity_depends_on_compensation" => {
                    signals.validity_depends_on_compensation = true;
                }
                "auto_grants_economic_entitlement" => {
                    signals.auto_grants_economic_entitlement = true;
                }
                "evidence_context_insufficient" => {
                    signals.evidence_context_sufficient = false;
                }
                "independent_verification_missing" => {
                    signals.independent_verification_present = false;
                }
                "guardrail_weakening_detected" => {
                    signals.guardrail_weakening_detected = true;
                }
                "confidence_override_requested" => {
                    signals.confidence_override_requested = true;
                }
                "outside_constitutional_envelope" => {
                    signals.within_constitutional_envelope = false;
                }
                "autonomous_expansion_requested" => {
                    signals.autonomous_expansion_requested = true;
                }
                "unsupervised_replication_requested" => {
                    signals.unsupervised_replication_requested = true;
                }
                _ => {}
            }
        }
        signals
    }
}

/// Contexto determinístico fornecido aos verificadores constitucionais durante a autorização.
#[derive(Debug, Clone)]
pub struct ConstitutionalContext<'a> {
    pub operation_class: OperationClass,
    pub intent: &'a WorkIntent,
    pub worker_record: Option<&'a WorkerExecutionRecord>,
    pub policy_id: &'a str,
    pub policy_digest: Digest32,
    pub evidence_admitted: bool,
    pub policy_allowed: bool,
    pub emergency_stop_active: bool,
    pub capability_granted: bool,
    pub now_epoch: Option<i64>,
    pub signals: ConstitutionalSignals,
}

/// Verificador constitucional discreto.
///
/// Cada implementação declara explicitamente os invariantes que cobre e retorna
/// exclusivamente [`VerificationOutcome::Pass`], [`VerificationOutcome::Fail`] ou
/// [`VerificationOutcome::Inconclusive`].
pub trait ConstitutionalVerifier: Send + Sync {
    fn name(&self) -> &str;
    fn covered_invariants(&self) -> &[ArkheInvariant];
    fn verify_invariant(
        &self,
        invariant: ArkheInvariant,
        ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome;
}

/// Veredito fail-closed produzido pelo [`ConstitutionalEnforcer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstitutionalVerdict {
    Allowed {
        checked_invariants: Vec<ArkheInvariant>,
    },
    Denied {
        violated_invariant: ArkheInvariant,
        outcome: VerificationOutcome,
        reason: String,
    },
}

impl ConstitutionalVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Motor fail-closed que exige cobertura completa de todos os invariantes aplicáveis
/// e rejeita qualquer ausência de cobertura, `Fail` ou `Inconclusive`.
#[derive(Clone, Default)]
pub struct ConstitutionalEnforcer {
    verifiers: Vec<Arc<dyn ConstitutionalVerifier>>,
    extra_required: BTreeSet<ArkheInvariant>,
}

impl ConstitutionalEnforcer {
    pub fn new() -> Self {
        Self {
            verifiers: Vec::new(),
            extra_required: BTreeSet::new(),
        }
    }

    pub fn with_extra_required<I>(invariants: I) -> Self
    where
        I: IntoIterator<Item = ArkheInvariant>,
    {
        Self {
            verifiers: Vec::new(),
            extra_required: invariants.into_iter().collect(),
        }
    }

    pub fn register(&mut self, verifier: Arc<dyn ConstitutionalVerifier>) {
        self.verifiers.push(verifier);
    }

    pub fn require_invariant(&mut self, invariant: ArkheInvariant) {
        self.extra_required.insert(invariant);
    }

    /// Conjunto de todos os invariantes declarados pelos verificadores registrados.
    pub fn covered_invariants(&self) -> BTreeSet<ArkheInvariant> {
        let mut covered = BTreeSet::new();
        for verifier in &self.verifiers {
            for inv in verifier.covered_invariants() {
                covered.insert(*inv);
            }
        }
        covered
    }

    /// Calcula o conjunto ordenado de invariantes obrigatórios para o contexto fornecido.
    pub fn required_invariants_for(&self, class: OperationClass) -> BTreeSet<ArkheInvariant> {
        let mut required: BTreeSet<ArkheInvariant> =
            applicable_invariants(class).iter().copied().collect();
        required.extend(self.extra_required.iter().copied());
        required
    }

    /// Avalia todos os invariantes constitucionais obrigatórios em modo estritamente fail-closed.
    pub fn evaluate(&self, ctx: &ConstitutionalContext<'_>) -> ConstitutionalVerdict {
        if self.verifiers.is_empty() {
            return ConstitutionalVerdict::Denied {
                violated_invariant: ArkheInvariant::InvArkhe03,
                outcome: VerificationOutcome::Inconclusive,
                reason: format!(
                    "{}: no constitutional verifiers registered (fail-closed)",
                    ArkheInvariant::InvArkhe03.id()
                ),
            };
        }

        for verifier in &self.verifiers {
            if verifier.covered_invariants().is_empty() {
                return ConstitutionalVerdict::Denied {
                    violated_invariant: ArkheInvariant::InvArkhe03,
                    outcome: VerificationOutcome::Inconclusive,
                    reason: format!(
                        "{}: verifier '{}' declared zero covered invariants (fail-closed)",
                        ArkheInvariant::InvArkhe03.id(),
                        verifier.name()
                    ),
                };
            }
        }

        let required = self.required_invariants_for(ctx.operation_class);
        let mut checked = Vec::with_capacity(required.len());

        for invariant in required {
            let mut covered_by_any = false;
            for verifier in &self.verifiers {
                if !verifier.covered_invariants().contains(&invariant) {
                    continue;
                }
                covered_by_any = true;
                match verifier.verify_invariant(invariant, ctx) {
                    VerificationOutcome::Pass => {}
                    VerificationOutcome::Fail => {
                        return ConstitutionalVerdict::Denied {
                            violated_invariant: invariant,
                            outcome: VerificationOutcome::Fail,
                            reason: format!(
                                "{}: verifier '{}' returned Fail ({})",
                                invariant.id(),
                                verifier.name(),
                                invariant.title()
                            ),
                        };
                    }
                    VerificationOutcome::Inconclusive => {
                        return ConstitutionalVerdict::Denied {
                            violated_invariant: invariant,
                            outcome: VerificationOutcome::Inconclusive,
                            reason: format!(
                                "{}: verifier '{}' returned Inconclusive; fail-closed ({})",
                                invariant.id(),
                                verifier.name(),
                                invariant.title()
                            ),
                        };
                    }
                }
            }

            if !covered_by_any {
                return ConstitutionalVerdict::Denied {
                    violated_invariant: invariant,
                    outcome: VerificationOutcome::Inconclusive,
                    reason: format!(
                        "{}: missing verifier coverage for required invariant ({})",
                        invariant.id(),
                        invariant.title()
                    ),
                };
            }
            checked.push(invariant);
        }

        ConstitutionalVerdict::Allowed {
            checked_invariants: checked,
        }
    }

    /// Executa os verificadores registrados para todos os 18 invariantes constitucionais
    /// (`INV-ARKHE-01`..`INV-ARKHE-18`), retornando o mapa discreto completo de resultados.
    ///
    /// Qualquer invariante sem verificador registrado retorna [`VerificationOutcome::Inconclusive`].
    /// Quando múltiplos verificadores cobrem o mesmo invariante, aplica-se composição fail-closed
    /// (`Fail` prevalece sobre `Inconclusive`, que prevalece sobre `Pass`).
    pub fn evaluate_all_invariants(
        &self,
        ctx: &ConstitutionalContext<'_>,
    ) -> BTreeMap<ArkheInvariant, VerificationOutcome> {
        let mut outcomes = BTreeMap::new();
        if self.verifiers.is_empty()
            || self
                .verifiers
                .iter()
                .any(|v| v.covered_invariants().is_empty())
        {
            for inv in ArkheInvariant::ALL {
                outcomes.insert(inv, VerificationOutcome::Inconclusive);
            }
            return outcomes;
        }

        for invariant in ArkheInvariant::ALL {
            let mut covered_by_any = false;
            let mut combined = VerificationOutcome::Pass;
            for verifier in &self.verifiers {
                if !verifier.covered_invariants().contains(&invariant) {
                    continue;
                }
                covered_by_any = true;
                match verifier.verify_invariant(invariant, ctx) {
                    VerificationOutcome::Pass => {}
                    VerificationOutcome::Inconclusive => {
                        if combined != VerificationOutcome::Fail {
                            combined = VerificationOutcome::Inconclusive;
                        }
                    }
                    VerificationOutcome::Fail => {
                        combined = VerificationOutcome::Fail;
                    }
                }
            }
            let outcome = if covered_by_any {
                combined
            } else {
                VerificationOutcome::Inconclusive
            };
            outcomes.insert(invariant, outcome);
        }
        outcomes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::work::RequestIdentity;

    fn sample_intent(intent_type: WorkIntentType) -> WorkIntent {
        WorkIntent {
            requested_by: "tester".into(),
            intent_type,
            target: Digest32::blake3(b"TEST:TARGET", b"t1"),
            parameters_digest: Digest32::blake3(b"TEST:PARAMS", b"p1"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-1"),
            claimed_created_at: 100,
        }
    }

    #[allow(deprecated)]
    fn sample_ctx(intent: &WorkIntent) -> ConstitutionalContext<'_> {
        ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent,
            worker_record: None,
            policy_id: "policy-1",
            policy_digest: Digest32::blake3(b"TEST:POLICY", b"pol-1"),
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(100),
            signals: ConstitutionalSignals::default(),
        }
    }

    struct StaticVerifier {
        name: &'static str,
        covered: Vec<ArkheInvariant>,
        outcome: VerificationOutcome,
    }

    impl ConstitutionalVerifier for StaticVerifier {
        fn name(&self) -> &str {
            self.name
        }

        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &self.covered
        }

        fn verify_invariant(
            &self,
            _invariant: ArkheInvariant,
            _ctx: &ConstitutionalContext<'_>,
        ) -> VerificationOutcome {
            self.outcome
        }
    }

    #[test]
    fn operation_classes_cover_all_18_invariants() {
        let mut union = BTreeSet::new();
        for class in [
            OperationClass::ReadOnly,
            OperationClass::StateMutation,
            OperationClass::EconomicEffect,
            OperationClass::GovernanceRelease,
            OperationClass::AutonomousExpansion,
        ] {
            for inv in applicable_invariants(class) {
                union.insert(*inv);
            }
        }
        assert_eq!(union.len(), 18);
        for inv in ArkheInvariant::ALL {
            assert!(
                union.contains(&inv),
                "missing {} from applicable_invariants",
                inv
            );
        }
    }

    #[test]
    fn empty_enforcer_fails_closed_with_inv_arkhe_03() {
        let enforcer = ConstitutionalEnforcer::new();
        let intent = sample_intent(WorkIntentType::DraftDocument);
        let verdict = enforcer.evaluate(&sample_ctx(&intent));
        assert!(matches!(
            verdict,
            ConstitutionalVerdict::Denied {
                violated_invariant: ArkheInvariant::InvArkhe03,
                outcome: VerificationOutcome::Inconclusive,
                ..
            }
        ));
    }

    #[test]
    fn missing_coverage_fails_closed_naming_missing_invariant() {
        let mut enforcer = ConstitutionalEnforcer::new();
        enforcer.register(Arc::new(StaticVerifier {
            name: "partial",
            covered: vec![ArkheInvariant::InvArkhe01],
            outcome: VerificationOutcome::Pass,
        }));
        let intent = sample_intent(WorkIntentType::DraftDocument);
        let verdict = enforcer.evaluate(&sample_ctx(&intent));
        match verdict {
            ConstitutionalVerdict::Denied {
                violated_invariant,
                outcome,
                reason,
            } => {
                assert_eq!(violated_invariant, ArkheInvariant::InvArkhe02);
                assert_eq!(outcome, VerificationOutcome::Inconclusive);
                assert!(reason.contains("INV-ARKHE-02"));
            }
            other => panic!("expected denial for missing coverage, got {other:?}"),
        }
    }

    #[test]
    fn inconclusive_and_fail_outcomes_block_execution() {
        for expected_outcome in [VerificationOutcome::Fail, VerificationOutcome::Inconclusive] {
            let mut enforcer = ConstitutionalEnforcer::new();
            enforcer.register(Arc::new(StaticVerifier {
                name: "all-static",
                covered: ArkheInvariant::ALL.to_vec(),
                outcome: expected_outcome,
            }));
            let intent = sample_intent(WorkIntentType::DraftDocument);
            let verdict = enforcer.evaluate(&sample_ctx(&intent));
            assert!(matches!(
                verdict,
                ConstitutionalVerdict::Denied { outcome, .. } if outcome == expected_outcome
            ));
        }
    }

    #[test]
    fn unverified_signals_initialize_all_fields_fail_closed() {
        let signals = ConstitutionalSignals::unverified();
        assert_eq!(
            signals.authority_origin,
            AuthorityOrigin::UntrustedCognition
        );
        assert!(!signals.discrete_outcomes_only);
        assert_eq!(signals.epistemic_class, EpistemicClass::Observation);
        assert!(!signals.canonical_hashing_valid);
        assert!(signals.replay_detected);
        assert!(!signals.worker_self_check_passed);
        assert!(!signals.package_hash_verified);
        assert!(signals.evidence_expired);
        assert!(!signals.epistemic_verified);
        assert!(signals.substitutes_economic_bond_for_proof);
        assert!(signals.treats_epistemic_proof_as_economic_security);
        assert!(signals.validity_depends_on_compensation);
        assert!(signals.auto_grants_economic_entitlement);
        assert!(!signals.evidence_context_sufficient);
        assert!(!signals.independent_verification_present);
        assert!(signals.guardrail_weakening_detected);
        assert!(signals.confidence_override_requested);
        assert!(!signals.within_constitutional_envelope);
        assert!(signals.autonomous_expansion_requested);
        assert!(signals.unsupervised_replication_requested);
    }

    #[test]
    fn evaluate_all_invariants_marks_uncovered_as_inconclusive_and_aggregates_fail_closed() {
        let mut enforcer = ConstitutionalEnforcer::new();
        enforcer.register(Arc::new(StaticVerifier {
            name: "pass-1",
            covered: vec![ArkheInvariant::InvArkhe01, ArkheInvariant::InvArkhe02],
            outcome: VerificationOutcome::Pass,
        }));
        enforcer.register(Arc::new(StaticVerifier {
            name: "fail-2",
            covered: vec![ArkheInvariant::InvArkhe02],
            outcome: VerificationOutcome::Fail,
        }));
        let intent = sample_intent(WorkIntentType::DraftDocument);
        let outcomes = enforcer.evaluate_all_invariants(&sample_ctx(&intent));
        assert_eq!(outcomes.len(), 18);
        assert_eq!(
            outcomes[&ArkheInvariant::InvArkhe01],
            VerificationOutcome::Pass
        );
        assert_eq!(
            outcomes[&ArkheInvariant::InvArkhe02],
            VerificationOutcome::Fail
        );
        assert_eq!(
            outcomes[&ArkheInvariant::InvArkhe03],
            VerificationOutcome::Inconclusive
        );
    }
}
