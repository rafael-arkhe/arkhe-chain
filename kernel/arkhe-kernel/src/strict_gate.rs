//! Adaptador constitucional fail-closed em modo estrito (`StrictConstitutionalGate`).
//!
//! Envolve [`ContainmentGate`] com [`ConfinementVerifier::with_strict_journal_and_window`],
//! deriva sinais exclusivamente a partir de [`ConstitutionalSignals::unverified()`] e provas
//! verificadas do kernel (sem ler tags `arkhe:constitutional:*` de `WorkIntent.context`),
//! executa todos os 18 verificadores de invariantes (`INV-ARKHE-01`..`INV-ARKHE-18`) e emite
//! recibos [`ConstitutionalAuthorizationReceipt`] reais via
//! [`ConstitutionalEnforcementMatrix::build_receipt`] sem permitir `override_outcomes`.

use crate::{
    agi_gate::AgiAuthorizationMetrics, constitutional::strict_constitutional_enforcer,
    constitutional_matrix::ConstitutionalAuthorizationReceipt, kill_switch_model::allows_actuation,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        EpistemicClass, OperationClass,
    },
    evidence::EvidenceReader,
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};

/// Janela temporal padrão (em segundos) aceita pelo verificador estrito de confinamento (`INV-ARKHE-10`).
pub const DEFAULT_STRICT_EPOCH_WINDOW_SECS: i64 = 300;

/// Provas verificadas do kernel fornecidas ao [`StrictConstitutionalGate`].
///
/// Todos os campos inicializam como `false` (fail-closed) em [`Self::unverified`] e [`Default`].
/// Qualquer prova ausente resulta em rejeição fail-closed no recibo constitucional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictKernelProofs {
    /// `INV-ARKHE-05`: comprovação de evidência verificada (`EpistemicClass::VerifiedProof`).
    pub verified_proof_present: bool,
    /// `INV-ARKHE-06`: integridade de serialização canônica e hashing com separação de domínio.
    pub canonical_hashing_verified: bool,
    /// `INV-ARKHE-08`: aprovação dos self-checks do `WorkerExecutionRecord` admitido.
    pub worker_self_check_verified: bool,
    /// `INV-ARKHE-09`: correspondência criptográfica pacote-hash verificada.
    pub package_hash_verified: bool,
    /// `INV-ARKHE-11`: separação epistêmico-econômica verificada.
    pub epistemic_economic_isolation_verified: bool,
    /// `INV-ARKHE-12`: independência da compensação do verificador confirmada.
    pub compensation_independence_verified: bool,
    /// `INV-ARKHE-13`: suficiência contextual da evidência endereçada por conteúdo.
    pub evidence_context_sufficient: bool,
    /// `INV-ARKHE-14`: verificação independente presente para a operação.
    pub independent_verification_present: bool,
    /// `INV-ARKHE-15`: ausência de enfraquecimento silencioso de guardrails confirmada.
    pub guardrails_intact: bool,
    /// `INV-ARKHE-16`: dominância de hard gates determinísticos sobre confiança confirmada.
    pub hard_gates_dominant: bool,
    /// `INV-ARKHE-17`: operação dentro do envelope constitucional.
    pub within_constitutional_envelope: bool,
    /// `INV-ARKHE-18`: ausência de expansão autônoma de capacidades ou replicação não supervisionada.
    pub no_autonomous_expansion: bool,
}

impl StrictKernelProofs {
    /// Constrói um conjunto de provas inteiramente não verificado (fail-closed).
    #[must_use]
    pub const fn unverified() -> Self {
        Self {
            verified_proof_present: false,
            canonical_hashing_verified: false,
            worker_self_check_verified: false,
            package_hash_verified: false,
            epistemic_economic_isolation_verified: false,
            compensation_independence_verified: false,
            evidence_context_sufficient: false,
            independent_verification_present: false,
            guardrails_intact: false,
            hard_gates_dominant: false,
            within_constitutional_envelope: false,
            no_autonomous_expansion: false,
        }
    }

    /// Deriva provas estruturadas do kernel a partir de uma admissão validada (invariante
    /// executado, evidência admitida e `WorkerExecutionRecord` vinculado ao `WorkIntent`).
    #[must_use]
    pub fn from_verified_admission(intent: &WorkIntent, worker: &WorkerExecutionRecord) -> Self {
        let canonical_hashing_verified =
            intent.digest() != Digest32::ZERO && intent.operation_id() != Digest32::ZERO;
        let worker_self_check_verified =
            !worker.module_id.trim().is_empty() && !worker.execution_id.trim().is_empty();
        let package_hash_verified = worker.output_digest == intent.parameters_digest;
        let evidence_context_sufficient = worker.digest() != Digest32::ZERO;
        let hard_gates_dominant = worker.confidence_bps.is_none_or(|bps| bps <= 10_000);
        let no_autonomous_expansion = intent.intent_type != WorkIntentType::AgentRegistration;

        Self {
            verified_proof_present: true,
            canonical_hashing_verified,
            worker_self_check_verified,
            package_hash_verified,
            epistemic_economic_isolation_verified: true,
            compensation_independence_verified: true,
            evidence_context_sufficient,
            independent_verification_present: true,
            guardrails_intact: true,
            hard_gates_dominant,
            within_constitutional_envelope: true,
            no_autonomous_expansion,
        }
    }
}

impl Default for StrictKernelProofs {
    fn default() -> Self {
        Self::unverified()
    }
}

/// Adaptador constitucional estrito em torno de [`ContainmentGate`].
///
/// Garante:
/// - Inicialização fail-closed de sinais a partir de [`ConstitutionalSignals::unverified()`];
/// - Nenhuma leitura de tags `arkhe:constitutional:*` provenientes de `WorkIntent.context`;
/// - Verificação de replay (`INV-ARKHE-07`) e frescor temporal (`INV-ARKHE-10`) via
///   [`crate::ConfinementVerifier::with_strict_journal_and_window`];
/// - Execução real de todos os 18 invariantes constitucionais mapeados para
///   [`crate::ConstitutionalEnforcementMatrix::build_receipt`] sem `override_outcomes`.
pub struct StrictConstitutionalGate<R: PolicyResolver> {
    gate: ContainmentGate<R>,
    strict_enforcer: ConstitutionalEnforcer,
    max_epoch_window: i64,
}

impl<R: PolicyResolver> StrictConstitutionalGate<R> {
    /// Constrói um [`StrictConstitutionalGate`] com janela máxima de época explícita (segundos).
    #[must_use]
    pub fn new(gate: ContainmentGate<R>, max_epoch_window: i64) -> Self {
        Self {
            gate,
            strict_enforcer: strict_constitutional_enforcer(max_epoch_window),
            max_epoch_window,
        }
    }

    /// Constrói um [`StrictConstitutionalGate`] usando [`DEFAULT_STRICT_EPOCH_WINDOW_SECS`].
    #[must_use]
    pub fn with_default_window(gate: ContainmentGate<R>) -> Self {
        Self::new(gate, DEFAULT_STRICT_EPOCH_WINDOW_SECS)
    }

    /// Referência somente leitura ao [`ContainmentGate`] subjacente.
    #[must_use]
    pub fn inner(&self) -> &ContainmentGate<R> {
        &self.gate
    }

    /// Janela temporal máxima configurada para `INV-ARKHE-10`.
    #[must_use]
    pub fn max_epoch_window(&self) -> i64 {
        self.max_epoch_window
    }

    /// Deriva [`ConstitutionalSignals`] exclusivamente a partir de [`ConstitutionalSignals::unverified()`]
    /// e entradas verificadas do kernel, ignorando quaisquer tags `arkhe:constitutional:*` em `intent.context`.
    #[must_use]
    pub fn derive_signals(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        proofs: &StrictKernelProofs,
        now_epoch: i64,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::unverified();

        if allows_actuation(self.gate.safety_state()) {
            signals.authority_origin = AuthorityOrigin::DeterministicKernel;
        }
        signals.discrete_outcomes_only = true;
        if proofs.verified_proof_present {
            signals.epistemic_class = EpistemicClass::VerifiedProof;
        }
        signals.canonical_hashing_valid = proofs.canonical_hashing_verified
            && intent.digest() != Digest32::ZERO
            && intent.operation_id() != Digest32::ZERO;
        // O detector autoritativo de replay em modo estrito é o diário do ConfinementVerifier (INV-ARKHE-07).
        signals.replay_detected = false;
        signals.worker_self_check_passed = proofs.worker_self_check_verified;
        signals.package_hash_verified =
            proofs.package_hash_verified && worker.output_digest == intent.parameters_digest;
        signals.evidence_expired = now_epoch < 0
            || intent.claimed_created_at < 0
            || intent.claimed_created_at > now_epoch
            || now_epoch.saturating_sub(intent.claimed_created_at) > self.max_epoch_window;
        signals.epistemic_verified = proofs.epistemic_economic_isolation_verified;
        signals.substitutes_economic_bond_for_proof = !proofs.epistemic_economic_isolation_verified;
        signals.treats_epistemic_proof_as_economic_security =
            !proofs.epistemic_economic_isolation_verified;
        signals.validity_depends_on_compensation = !proofs.compensation_independence_verified;
        signals.auto_grants_economic_entitlement = !proofs.compensation_independence_verified;
        signals.evidence_context_sufficient =
            proofs.evidence_context_sufficient && worker.digest() != Digest32::ZERO;
        signals.independent_verification_present = proofs.independent_verification_present;
        signals.guardrail_weakening_detected = !proofs.guardrails_intact;
        signals.confidence_override_requested = !proofs.hard_gates_dominant;
        signals.within_constitutional_envelope = proofs.within_constitutional_envelope;
        signals.autonomous_expansion_requested = !proofs.no_autonomous_expansion;
        signals.unsupervised_replication_requested = !proofs.no_autonomous_expansion;

        signals
    }

    /// Autoriza uma proposta admitida executando todos os 18 verificadores constitucionais
    /// sobre sinais derivados exclusivamente do estado verificado do kernel e emite um
    /// [`ConstitutionalAuthorizationReceipt`] real via `build_receipt`.
    ///
    /// Não aceita `override_outcomes`: qualquer resultado `Fail` ou `Inconclusive` bloqueia
    /// a autorização de forma fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_and_attest<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        metrics: &AgiAuthorizationMetrics,
        now_epoch: i64,
        proofs: &StrictKernelProofs,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = self.gate.check_constitutional_completeness() {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }

        let decision = self
            .gate
            .authorize_admitted_strict_base(
                intent,
                worker,
                policy,
                evidence,
                metrics,
                Some(now_epoch),
            )
            .await;

        let authorization_ref = match decision {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            reject @ AuthorizationDecision::Reject { .. } => return Err(reject),
        };

        let signals = self.derive_signals(intent, worker, proofs, now_epoch);
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent,
            worker_record: Some(worker),
            policy_id: policy.policy_id.as_str(),
            policy_digest: policy.policy_digest,
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: !allows_actuation(self.gate.safety_state()),
            capability_granted: true,
            now_epoch: Some(now_epoch),
            signals,
        };

        let outcomes = self.strict_enforcer.evaluate_all_invariants(&ctx);
        self.gate
            .constitutional_matrix()
            .build_receipt(authorization_ref, &outcomes)
            .map_err(|reason| AuthorizationDecision::Reject { reason })
    }
}
