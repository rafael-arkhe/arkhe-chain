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
    /// Padrão estritamente fail-closed (`INV-ARKHE-03`): nenhum sinal positivo é
    /// presumido sem verificação explícita e atestada pelo serviço verificador isolado.
    fn default() -> Self {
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
}

impl ConstitutionalSignals {
    /// Constrói sinais constitucionais em estado não verificado (fail-closed por padrão).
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

    /// Deriva sinais constitucionais discretos a partir de entradas `ContextKind::Named`
    /// presentes na `WorkIntent`. Parte sempre do estado fail-closed (`Self::default()`)
    /// para impedir que entradas de contexto não confiáveis forjem aprovação; marcadores
    /// de violação são aplicados de forma monotônica.
    pub fn from_context_entries(entries: &[ContextEntry]) -> Self {
        let mut signals = Self::default();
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

/// Veredito fail-closed produzido pelo [`ConstitutionalEnforcer`], preservando o
/// mapa discreto de resultados por invariante avaliado ao vivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstitutionalVerdict {
    Allowed {
        checked_invariants: Vec<ArkheInvariant>,
        outcomes: BTreeMap<ArkheInvariant, VerificationOutcome>,
    },
    Denied {
        violated_invariant: ArkheInvariant,
        outcome: VerificationOutcome,
        reason: String,
        outcomes: BTreeMap<ArkheInvariant, VerificationOutcome>,
    },
}

impl ConstitutionalVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Retorna o mapa de resultados discretos produzidos pela avaliação ao vivo.
    #[must_use]
    pub fn outcomes(&self) -> &BTreeMap<ArkheInvariant, VerificationOutcome> {
        match self {
            Self::Allowed { outcomes, .. } | Self::Denied { outcomes, .. } => outcomes,
        }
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

    /// Avalia todos os invariantes constitucionais obrigatórios em modo estritamente fail-closed,
    /// registrando o resultado discreto de cada invariante avaliado.
    pub fn evaluate(&self, ctx: &ConstitutionalContext<'_>) -> ConstitutionalVerdict {
        let required = self.required_invariants_for(ctx.operation_class);
        self.evaluate_invariants(ctx, required, false)
    }

    /// Avalia todos os 18 invariantes de [`ArkheInvariant::ALL`] em modo estritamente
    /// fail-closed, retornando o mapa completo de resultados ao vivo para emissão de recibos.
    pub fn evaluate_all(&self, ctx: &ConstitutionalContext<'_>) -> ConstitutionalVerdict {
        let all: BTreeSet<ArkheInvariant> = ArkheInvariant::ALL.into_iter().collect();
        self.evaluate_invariants(ctx, all, true)
    }

    fn evaluate_invariants(
        &self,
        ctx: &ConstitutionalContext<'_>,
        required: BTreeSet<ArkheInvariant>,
        collect_all: bool,
    ) -> ConstitutionalVerdict {
        let mut outcomes = BTreeMap::new();

        if self.verifiers.is_empty() {
            outcomes.insert(
                ArkheInvariant::InvArkhe03,
                VerificationOutcome::Inconclusive,
            );
            return ConstitutionalVerdict::Denied {
                violated_invariant: ArkheInvariant::InvArkhe03,
                outcome: VerificationOutcome::Inconclusive,
                reason: format!(
                    "{}: no constitutional verifiers registered (fail-closed)",
                    ArkheInvariant::InvArkhe03.id()
                ),
                outcomes,
            };
        }

        for verifier in &self.verifiers {
            if verifier.covered_invariants().is_empty() {
                outcomes.insert(
                    ArkheInvariant::InvArkhe03,
                    VerificationOutcome::Inconclusive,
                );
                return ConstitutionalVerdict::Denied {
                    violated_invariant: ArkheInvariant::InvArkhe03,
                    outcome: VerificationOutcome::Inconclusive,
                    reason: format!(
                        "{}: verifier '{}' declared zero covered invariants (fail-closed)",
                        ArkheInvariant::InvArkhe03.id(),
                        verifier.name()
                    ),
                    outcomes,
                };
            }
        }

        let mut checked = Vec::with_capacity(required.len());
        let mut first_violation: Option<(ArkheInvariant, VerificationOutcome, String)> = None;

        for invariant in required {
            let mut covered_by_any = false;
            let mut invariant_outcome = VerificationOutcome::Pass;
            for verifier in &self.verifiers {
                if !verifier.covered_invariants().contains(&invariant) {
                    continue;
                }
                covered_by_any = true;
                match verifier.verify_invariant(invariant, ctx) {
                    VerificationOutcome::Pass => {}
                    VerificationOutcome::Fail => {
                        invariant_outcome = VerificationOutcome::Fail;
                        let reason = format!(
                            "{}: verifier '{}' returned Fail ({})",
                            invariant.id(),
                            verifier.name(),
                            invariant.title()
                        );
                        if !collect_all {
                            outcomes.insert(invariant, VerificationOutcome::Fail);
                            return ConstitutionalVerdict::Denied {
                                violated_invariant: invariant,
                                outcome: VerificationOutcome::Fail,
                                reason,
                                outcomes,
                            };
                        }
                        if first_violation.is_none() {
                            first_violation = Some((invariant, VerificationOutcome::Fail, reason));
                        }
                        break;
                    }
                    VerificationOutcome::Inconclusive => {
                        invariant_outcome = VerificationOutcome::Inconclusive;
                        let reason = format!(
                            "{}: verifier '{}' returned Inconclusive; fail-closed ({})",
                            invariant.id(),
                            verifier.name(),
                            invariant.title()
                        );
                        if !collect_all {
                            outcomes.insert(invariant, VerificationOutcome::Inconclusive);
                            return ConstitutionalVerdict::Denied {
                                violated_invariant: invariant,
                                outcome: VerificationOutcome::Inconclusive,
                                reason,
                                outcomes,
                            };
                        }
                        if first_violation.is_none() {
                            first_violation =
                                Some((invariant, VerificationOutcome::Inconclusive, reason));
                        }
                        break;
                    }
                }
            }

            if !covered_by_any {
                let reason = format!(
                    "{}: missing verifier coverage for required invariant ({})",
                    invariant.id(),
                    invariant.title()
                );
                outcomes.insert(invariant, VerificationOutcome::Inconclusive);
                if !collect_all {
                    return ConstitutionalVerdict::Denied {
                        violated_invariant: invariant,
                        outcome: VerificationOutcome::Inconclusive,
                        reason,
                        outcomes,
                    };
                }
                if first_violation.is_none() {
                    first_violation =
                        Some((invariant, VerificationOutcome::Inconclusive, reason));
                }
                continue;
            }
            outcomes.insert(invariant, invariant_outcome);
            if invariant_outcome == VerificationOutcome::Pass {
                checked.push(invariant);
            }
        }

        if let Some((violated_invariant, outcome, reason)) = first_violation {
            return ConstitutionalVerdict::Denied {
                violated_invariant,
                outcome,
                reason,
                outcomes,
            };
        }

        ConstitutionalVerdict::Allowed {
            checked_invariants: checked,
            outcomes,
        }
    }

    /// Avalia todos os 18 invariantes constitucionais em modo estritamente fail-closed
    /// e retorna simultaneamente o veredito para a classe operacional e o mapa completo
    /// de resultados discretos (`BTreeMap<ArkheInvariant, VerificationOutcome>`).
    ///
    /// Nenhum invariante recebe `VerificationOutcome::Pass` por padrão: invariantes sem
    /// cobertura recebem `VerificationOutcome::Inconclusive`.
    pub fn evaluate_outcomes(
        &self,
        ctx: &ConstitutionalContext<'_>,
    ) -> (
        ConstitutionalVerdict,
        BTreeMap<ArkheInvariant, VerificationOutcome>,
    ) {
        let mut outcomes: BTreeMap<ArkheInvariant, VerificationOutcome> = ArkheInvariant::ALL
            .into_iter()
            .map(|inv| (inv, VerificationOutcome::Inconclusive))
            .collect();

        if self.verifiers.is_empty() {
            return (
                ConstitutionalVerdict::Denied {
                    violated_invariant: ArkheInvariant::InvArkhe03,
                    outcome: VerificationOutcome::Inconclusive,
                    reason: format!(
                        "{}: no constitutional verifiers registered (fail-closed)",
                        ArkheInvariant::InvArkhe03.id()
                    ),
                    outcomes: outcomes.clone(),
                },
                outcomes,
            );
        }

        for verifier in &self.verifiers {
            if verifier.covered_invariants().is_empty() {
                return (
                    ConstitutionalVerdict::Denied {
                        violated_invariant: ArkheInvariant::InvArkhe03,
                        outcome: VerificationOutcome::Inconclusive,
                        reason: format!(
                            "{}: verifier '{}' declared zero covered invariants (fail-closed)",
                            ArkheInvariant::InvArkhe03.id(),
                            verifier.name()
                        ),
                        outcomes: outcomes.clone(),
                    },
                    outcomes,
                );
            }
        }

        let required = self.required_invariants_for(ctx.operation_class);
        let mut first_denial: Option<ConstitutionalVerdict> = None;

        for invariant in ArkheInvariant::ALL {
            let mut covered_by_any = false;
            let mut merged_outcome = VerificationOutcome::Pass;
            let mut denying_verifier: Option<&str> = None;

            for verifier in &self.verifiers {
                if !verifier.covered_invariants().contains(&invariant) {
                    continue;
                }
                covered_by_any = true;
                let res = verifier.verify_invariant(invariant, ctx);
                match res {
                    VerificationOutcome::Pass => {}
                    VerificationOutcome::Inconclusive => {
                        if merged_outcome == VerificationOutcome::Pass {
                            merged_outcome = VerificationOutcome::Inconclusive;
                            denying_verifier = Some(verifier.name());
                        }
                    }
                    VerificationOutcome::Fail => {
                        if merged_outcome != VerificationOutcome::Fail {
                            merged_outcome = VerificationOutcome::Fail;
                            denying_verifier = Some(verifier.name());
                        }
                    }
                }
            }

            let final_outcome = if covered_by_any {
                merged_outcome
            } else {
                VerificationOutcome::Inconclusive
            };
            outcomes.insert(invariant, final_outcome);

            if required.contains(&invariant)
                && final_outcome != VerificationOutcome::Pass
                && first_denial.is_none()
            {
                let reason = if !covered_by_any {
                    format!(
                        "{}: missing verifier coverage for required invariant ({})",
                        invariant.id(),
                        invariant.title()
                    )
                } else {
                    let vname = denying_verifier.unwrap_or("unknown");
                    match final_outcome {
                        VerificationOutcome::Fail => format!(
                            "{}: verifier '{}' returned Fail ({})",
                            invariant.id(),
                            vname,
                            invariant.title()
                        ),
                        VerificationOutcome::Inconclusive => format!(
                            "{}: verifier '{}' returned Inconclusive; fail-closed ({})",
                            invariant.id(),
                            vname,
                            invariant.title()
                        ),
                        VerificationOutcome::Pass => unreachable!(),
                    }
                };
                first_denial = Some(ConstitutionalVerdict::Denied {
                    violated_invariant: invariant,
                    outcome: final_outcome,
                    reason,
                    outcomes: outcomes.clone(),
                });
            }
        }

        let verdict = match first_denial {
            Some(ConstitutionalVerdict::Denied {
                violated_invariant,
                outcome,
                reason,
                ..
            }) => ConstitutionalVerdict::Denied {
                violated_invariant,
                outcome,
                reason,
                outcomes: outcomes.clone(),
            },
            Some(other) => other,
            None => ConstitutionalVerdict::Allowed {
                checked_invariants: required.into_iter().collect(),
                outcomes: outcomes.clone(),
            },
        };
        (verdict, outcomes)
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
                outcomes,
            } => {
                assert_eq!(violated_invariant, ArkheInvariant::InvArkhe02);
                assert_eq!(outcome, VerificationOutcome::Inconclusive);
                assert!(reason.contains("INV-ARKHE-02"));
                assert_eq!(
                    outcomes.get(&ArkheInvariant::InvArkhe01),
                    Some(&VerificationOutcome::Pass)
                );
                assert_eq!(
                    outcomes.get(&ArkheInvariant::InvArkhe02),
                    Some(&VerificationOutcome::Inconclusive)
                );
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
    fn default_signals_fail_closed_on_all_fields() {
        let s = ConstitutionalSignals::default();
        assert_eq!(s.authority_origin, AuthorityOrigin::UntrustedCognition);
        assert!(!s.discrete_outcomes_only);
        assert_eq!(s.epistemic_class, EpistemicClass::Observation);
        assert!(!s.canonical_hashing_valid);
        assert!(s.replay_detected);
        assert!(!s.worker_self_check_passed);
        assert!(!s.package_hash_verified);
        assert!(s.evidence_expired);
        assert!(!s.epistemic_verified);
        assert!(s.substitutes_economic_bond_for_proof);
        assert!(s.treats_epistemic_proof_as_economic_security);
        assert!(s.validity_depends_on_compensation);
        assert!(s.auto_grants_economic_entitlement);
        assert!(!s.evidence_context_sufficient);
        assert!(!s.independent_verification_present);
        assert!(s.guardrail_weakening_detected);
        assert!(s.confidence_override_requested);
        assert!(!s.within_constitutional_envelope);
        assert!(s.autonomous_expansion_requested);
        assert!(s.unsupervised_replication_requested);
        // Untrusted context entries cannot elevate fail-closed signals to passing.
        let from_ctx = ConstitutionalSignals::from_context_entries(&[]);
        assert_eq!(from_ctx, s);
    }

    #[test]
    fn evaluate_outcomes_marks_uncovered_invariants_inconclusive() {
        let mut enforcer = ConstitutionalEnforcer::new();
        enforcer.register(Arc::new(StaticVerifier {
            name: "partial",
            covered: vec![ArkheInvariant::InvArkhe01],
            outcome: VerificationOutcome::Pass,
        }));
        let intent = sample_intent(WorkIntentType::DraftDocument);
        let (verdict, outcomes) = enforcer.evaluate_outcomes(&sample_ctx(&intent));
        assert!(!verdict.is_allowed());
        assert_eq!(outcomes.len(), 18);
        assert_eq!(
            outcomes.get(&ArkheInvariant::InvArkhe01),
            Some(&VerificationOutcome::Pass)
        );
        assert_eq!(
            outcomes.get(&ArkheInvariant::InvArkhe02),
            Some(&VerificationOutcome::Inconclusive)
        );
    }
}
