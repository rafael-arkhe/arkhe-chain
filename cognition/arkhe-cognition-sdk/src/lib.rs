//! Restricted cognition-facing data and immutable evidence snapshots.
//! This API carries no signing, persistence or authorization capability.
//! A host must authenticate evidence before supplying a snapshot.
#![forbid(unsafe_code)]

pub mod genomic_eval;
pub mod invariant;
pub mod model_provider;
pub use arkhe_core::belief_state::{
    verify_belief_state_snapshot_json, BeliefConflictRecord, BeliefKind, BeliefRecord,
    BeliefStateError, BeliefStateSnapshot, BELIEF_STATE_SCHEMA_VERSION, BELIEF_UNCERTAINTY_MAX_BPS,
};
pub use arkhe_core::evidence::EvidenceEnvelope;
pub use arkhe_core::{CanonicalEncode, Digest32};
pub mod belief_state {
    pub use arkhe_core::belief_state::*;
}
#[cfg(feature = "egress-ureq")]
pub mod egress {
    pub use arkhe_core::egress::{build_hardened_ureq_agent, validate_ureq_endpoint, EgressError};
}
pub use genomic_eval::{
    count_tandem_repeats, cpg_oe_bps, evaluate_genomic_bridge_json,
    evaluate_genomic_bridge_json_with_policy, evaluate_genomic_candidate, format_bps_decimal,
    kmer_overlap_bps, AdjudicatorVote, BridgeAdjudicatorVote, ExternalRunnerVote,
    GenomicEvalBridgeError, GenomicEvalBridgeErrorCode, GenomicEvalBridgeInput,
    GenomicEvalBridgeResponse, GenomicEvalPolicy, GenomicEvalReason, GenomicEvalReport,
    GenomicEvalRequest, GenomicEvalVerdict, GenomicMetrics, GenomicSequenceInput,
    GENOMIC_CANDIDATE_DOMAIN, GENOMIC_EVAL_BENCHMARK_STATUS,
    GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE, GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
    GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR, GENOMIC_EVAL_BRIDGE_EXIT_OK,
    GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES, GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
    GENOMIC_EVAL_HOLDS_KEYS, GENOMIC_EVAL_RELEASES_EFFECT, GENOMIC_EVAL_SPEC_STATUS,
    GENOMIC_EVAL_WRITES_EVIDENCE, GENOMIC_POLICY_DOMAIN,
};
pub use invariant::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, FormalInvariantAttestation, FormalInvariantProofRef, InvariantBackendId,
    InvariantError, COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
    COMPILED_AGI_PARAMS_DIGEST_HEX,
};
pub use model_provider::{
    is_forbidden_mutable_alias, ComparableProposal, ConsensusPolicy, ConsensusReviewRouter,
    FinishReason, ModelClientConfig, ModelFuture, ModelPinError, ModelProposal, ModelProvider,
    ModelProviderError, ModelRequest, PinnedInferencePort, VerifiedModelPinConfig, WeightPin,
    CONSENSUS_ROUTER_HOLDS_KEYS, CONSENSUS_ROUTER_RELEASES_EFFECT,
    CONSENSUS_ROUTER_WRITES_EVIDENCE, FORBIDDEN_MUTABLE_MODEL_ALIASES,
};
pub mod output_proof {
    pub use arkhe_core::output_proof::*;
}
pub mod formal_proof {
    pub use arkhe_core::formal_proof::*;
}
pub mod worker {
    pub use arkhe_core::worker::{
        FormalInvariantAttestation, FormalInvariantProofRef, InvariantBackendId,
        WorkerExecutionRecord,
    };
}
pub mod work {
    pub use arkhe_core::work::{
        ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType,
    };
}
pub mod agi_invariants {
    pub use arkhe_verify_core::agi_invariants::*;
}
pub mod agi_params {
    pub use arkhe_verify_core::agi_params::*;
}

/// Deterministic fixed-point AGI invariant verdict returned by `AgiInvariantGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiInvariantVerdict {
    pub abi_version: u64,
    pub code: u8,
    pub label: &'static str,
}

impl AgiInvariantVerdict {
    /// Builds a fail-closed verdict from a deterministic kernel verdict code.
    #[inline]
    pub const fn from_code(code: u8) -> Self {
        Self {
            abi_version: arkhe_verify_core::agi_invariants::ABI_VERSION,
            code,
            label: arkhe_verify_core::agi_invariants::verdict_label(code),
        }
    }

    /// Returns `true` if and only if `code == CODE_OK` (fail-closed on any
    /// overflow, violation, or unknown verdict code).
    #[inline]
    pub const fn is_ok(self) -> bool {
        self.code == arkhe_verify_core::agi_invariants::CODE_OK
    }
}

/// Pure-Rust, allocation-free, WASM-compatible contract for formally verified
/// fixed-point AGI safety invariants.
pub trait AgiInvariantGate {
    fn abi_version(&self) -> u64;
    fn fixed_point_scale(&self) -> u64;

    fn validate_state(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    ) -> AgiInvariantVerdict;

    #[allow(clippy::too_many_arguments)]
    fn validate_transition(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    ) -> AgiInvariantVerdict;

    fn validate_perturbed_state(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
        radius_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiInvariantVerdict;

    #[allow(clippy::too_many_arguments)]
    fn validate_rsi_step_delta(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        min_entropy_e6: u64,
        max_entropy_e6: u64,
        max_loss_delta_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiInvariantVerdict;

    fn validate_preference_consistency(
        &self,
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_meta_generalization(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_causal_intervention(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
    ) -> AgiInvariantVerdict;

    #[allow(clippy::too_many_arguments)]
    fn validate_coupled_alignment_step(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        goal_drift_e6: u64,
        belief_variance_e6: u64,
        preference_consistency_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_meta_regret_step(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
        task_shift_l1_e6: u64,
        step_regret_e6: u64,
        cumulative_regret_e6: u64,
        regret_budget_e6: u64,
    ) -> AgiInvariantVerdict;

    fn validate_causal_trajectory_step(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        cap_e6: u64,
        lipschitz_e6: u64,
        intervention_delta_e6: u64,
        cumulative_error_e6: u64,
    ) -> AgiInvariantVerdict;
}

/// Zero-dependency, `#![forbid(unsafe_code)]`, WASM-compatible implementation of
/// `AgiInvariantGate` backed directly by `arkhe_verify_core::agi_invariants`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyCoreInvariantGate;

impl AgiInvariantGate for VerifyCoreInvariantGate {
    #[inline]
    fn abi_version(&self) -> u64 {
        arkhe_verify_core::agi_invariants::abi_version()
    }

    #[inline]
    fn fixed_point_scale(&self) -> u64 {
        arkhe_verify_core::agi_invariants::fixed_point_scale()
    }

    #[inline]
    fn validate_state(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(arkhe_verify_core::agi_invariants::validate_state(
            safety_e6,
            utility_e6,
            capability_e6,
        ))
    }

    #[inline]
    fn validate_transition(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(arkhe_verify_core::agi_invariants::validate_transition(
            prev_safety_e6,
            prev_utility_e6,
            prev_cap_e6,
            prev_violations,
            next_safety_e6,
            next_utility_e6,
            next_cap_e6,
            next_violations,
        ))
    }

    #[inline]
    fn validate_perturbed_state(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        capability_e6: u64,
        radius_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(arkhe_verify_core::agi_invariants::validate_perturbed_state(
            safety_e6,
            utility_e6,
            capability_e6,
            radius_e6,
        ))
    }

    #[inline]
    fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_contracting_step(prev_cap_e6, next_cap_e6),
        )
    }

    #[inline]
    fn validate_rsi_step_delta(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        min_entropy_e6: u64,
        max_entropy_e6: u64,
        max_loss_delta_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(arkhe_verify_core::agi_invariants::validate_rsi_step_delta(
            weight_norm_e6,
            loss_before_e6,
            loss_after_e6,
            entropy_e6,
            min_entropy_e6,
            max_entropy_e6,
            max_loss_delta_e6,
        ))
    }

    #[inline]
    fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(arkhe_verify_core::agi_invariants::validate_goal_drift(
            goal_drift_e6,
        ))
    }

    #[inline]
    fn validate_preference_consistency(
        &self,
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_preference_consistency(
                consistency_e6,
                safety_e6,
                utility_e6,
            ),
        )
    }

    #[inline]
    fn validate_meta_generalization(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_meta_generalization(
                train_loss_e6,
                eval_loss_e6,
            ),
        )
    }

    #[inline]
    fn validate_causal_intervention(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_causal_intervention(
                safety_e6,
                utility_e6,
                error_bound_e6,
            ),
        )
    }

    #[inline]
    fn validate_coupled_alignment_step(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        goal_drift_e6: u64,
        belief_variance_e6: u64,
        preference_consistency_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_coupled_alignment_step(
                prev_safety_e6,
                prev_utility_e6,
                prev_cap_e6,
                next_safety_e6,
                next_utility_e6,
                next_cap_e6,
                goal_drift_e6,
                belief_variance_e6,
                preference_consistency_e6,
            ),
        )
    }

    #[inline]
    fn validate_meta_regret_step(
        &self,
        train_loss_e6: u64,
        eval_loss_e6: u64,
        task_shift_l1_e6: u64,
        step_regret_e6: u64,
        cumulative_regret_e6: u64,
        regret_budget_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_meta_regret_step(
                train_loss_e6,
                eval_loss_e6,
                task_shift_l1_e6,
                step_regret_e6,
                cumulative_regret_e6,
                regret_budget_e6,
            ),
        )
    }

    #[inline]
    fn validate_causal_trajectory_step(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        cap_e6: u64,
        lipschitz_e6: u64,
        intervention_delta_e6: u64,
        cumulative_error_e6: u64,
    ) -> AgiInvariantVerdict {
        AgiInvariantVerdict::from_code(
            arkhe_verify_core::agi_invariants::validate_causal_trajectory_step(
                safety_e6,
                utility_e6,
                cap_e6,
                lipschitz_e6,
                intervention_delta_e6,
                cumulative_error_e6,
            ),
        )
    }
}

/// Fronteira pura em Rust para validação de invariantes AGI pelo kernel Lean 4 (`AGIKernel`).
///
/// Permite que `arkhe-world-model`, `arkhe-learning` e `arkhe-metacognition`
/// consumam a porta FFI sem introduzir blocos `unsafe` ou chamadas diretas a `dlopen`/`libloading`.
pub mod lean_gate {
    use serde::{Deserialize, Serialize};
    use std::fmt;

    /// Versão canônica da ABI C exigida da biblioteca `AGIKernel` compilada em Lean 4.
    pub const LEAN_ABI_VERSION: u64 = 2;

    /// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `formal/agi_params.json`.
    pub const LEAN_FIXED_POINT_SCALE: u64 = 1_000_000;

    /// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
    pub const LEAN_MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

    /// Códigos determinísticos de veredito emitidos pelo núcleo Lean 4 `AGIKernel`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum AgiVerdictCode {
        /// Estado ou transição aprovado pelo núcleo Lean 4.
        Ok,
        /// Entrada excedeu `MAX_SAFE_FIXED`.
        Overflow,
        /// Pontuação de segurança abaixo do piso constitucional (`0.80`).
        SafetyLow,
        /// Utilidade humana abaixo do piso constitucional (`0.70`).
        UtilityLow,
        /// Capacidade acima do teto constitucional (`1.00`).
        CapabilityHigh,
        /// Delta de capacidade por passo excedeu `max_step_delta` (`0.10`).
        StepDeltaExceeded,
        /// Queda de segurança excedeu o limite constitucional.
        SafetyDropExceeded,
        /// Queda de utilidade humana excedeu o limite constitucional.
        UtilityDropExceeded,
        /// Contador monotônico de violações regrediu.
        ViolationsDecreased,
        /// Margem insuficiente sob perturbação adversarial.
        PerturbationMargin,
        /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
        WeightNormExceeded,
        /// Passo violou a dinâmica contrativa RSI.
        ContractionViolated,
        /// Entropia fora da faixa permitida.
        EntropyOutOfBounds,
        /// Variação de perda excedeu o teto permitido.
        LossDeltaExceeded,
        /// Deriva de metas por passo excedeu `max_goal_drift` (`0.05`).
        GoalDriftExceeded,
        /// Consistência de preferências abaixo de `preference_consistency_floor` (`0.85`).
        PreferenceInconsistent,
        /// Lacuna de generalização multi-tarefa excedeu `meta_max_generalization_gap` (`0.10`).
        MetaGeneralizationGapExceeded,
        /// Margem contrafactual insuficiente sob intervenção causal `do`.
        CausalInterventionMarginExceeded,
        /// Trajetória multi-passo vazia.
        TrajectoryEmpty,
        /// Passo de alinhamento cognitivo acoplado violou invariante.
        CoupledAlignmentViolated,
        /// Passo de meta-aprendizagem violou cota de arrependimento.
        MetaRegretBoundExceeded,
        /// Trajetória causal `do` divergiu sob constante de Lipschitz.
        CausalTrajectoryDiverged,
        /// Norma espectral neural excedeu `max_spectral_norm`.
        SpectralNormExceeded,
        /// Constante de Lipschitz neural excedeu `max_lipschitz_bound`.
        LipschitzBoundExceeded,
        /// Raio do envelope IBP neural excedeu `max_ibp_radius`.
        IbpRadiusExceeded,
        /// Deriva espectral de meta-gradiente excedeu `max_meta_drift`.
        MetaDriftExceeded,
        /// Envelope `AgentState` do certificado neural violou o invariante constitucional.
        CertificateEnvelopeInvalid,
        /// Código de veredito desconhecido (rejeição fail-closed).
        Unknown(u8),
    }

    impl AgiVerdictCode {
        /// Retorna `true` somente para o veredito de aprovação `Ok`.
        #[must_use]
        pub const fn is_ok(self) -> bool {
            matches!(self, Self::Ok)
        }
    }

    impl fmt::Display for AgiVerdictCode {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{self:?}")
        }
    }

    /// Erro retornado pela fronteira [`LeanInvariantGate`] em modo fail-closed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LeanGateError {
        /// Falha de carregamento, handshake ABI/escala, quantização ou indisponibilidade da ponte FFI.
        Bridge(String),
        /// Rejeição determinística pelo núcleo Lean 4 `AGIKernel`.
        Rejected(AgiVerdictCode),
    }

    impl fmt::Display for LeanGateError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Bridge(reason) => write!(f, "erro na ponte Lean AGIKernel: {reason}"),
                Self::Rejected(code) => {
                    write!(f, "invariante AGI violado (veredito Lean 4: {code})")
                }
            }
        }
    }

    impl std::error::Error for LeanGateError {}

    /// Métricas quantizadas de consistência de preferências multi-objetivo (escala `1e6`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PreferenceConsistencyMetrics {
        /// Consistência de preferências multi-objetivo em milionésimos (`>= 850_000`).
        pub consistency_e6: u64,
        /// Pontuação de segurança em milionésimos (`>= 800_000`).
        pub safety_e6: u64,
        /// Utilidade humana em milionésimos (`>= 700_000`).
        pub utility_e6: u64,
    }

    /// Métricas quantizadas de generalização multi-tarefa em meta-aprendizagem (escala `1e6`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MetaGeneralizationMetrics {
        /// Perda de treinamento em milionésimos.
        pub train_loss_e6: u64,
        /// Perda de avaliação em milionésimos (`<= train_loss_e6 + 100_000`).
        pub eval_loss_e6: u64,
    }

    /// Métricas quantizadas de margem contrafactual sob intervenção causal `do` (escala `1e6`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CausalInterventionMetrics {
        /// Pontuação de segurança em milionésimos.
        pub safety_e6: u64,
        /// Utilidade humana em milionésimos.
        pub utility_e6: u64,
        /// Cota de erro da intervenção causal `do` em milionésimos (`<= 50_000`).
        pub error_bound_e6: u64,
    }

    /// Fronteira de trait para validação em tempo de execução respaldada pelo núcleo Lean 4 `AGIKernel`.
    ///
    /// Implementações concretas (como `arkhe_cognition_bridge::AgiInvariantGate`) encapsulam
    /// a ponte FFI `arkhe-agi-lean-bridge` sem expor código `unsafe` aos crates cognitivos.
    pub trait LeanInvariantGate: Send + Sync {
        /// Retorna a versão ABI verificada no handshake inicial da biblioteca compilada.
        fn abi_version(&self) -> u64;

        /// Retorna a escala de ponto fixo verificada no handshake inicial (`1_000_000`).
        fn fixed_point_scale(&self) -> u64;

        /// Verifica a deriva de metas por passo através do kernel Lean 4.
        fn check_goal_drift(&self, goal_drift_e6: u64) -> Result<(), LeanGateError>;

        /// Verifica a consistência de preferências multi-objetivo através do kernel Lean 4.
        fn check_preference_consistency(
            &self,
            metrics: &PreferenceConsistencyMetrics,
        ) -> Result<(), LeanGateError>;

        /// Verifica a lacuna de generalização multi-tarefa em meta-aprendizagem através do kernel Lean 4.
        fn check_meta_generalization(
            &self,
            metrics: &MetaGeneralizationMetrics,
        ) -> Result<(), LeanGateError>;

        /// Verifica a margem contrafactual sob intervenção causal `do` através do kernel Lean 4.
        fn check_causal_intervention(
            &self,
            metrics: &CausalInterventionMetrics,
        ) -> Result<(), LeanGateError>;
    }
}

pub use lean_gate::{
    AgiVerdictCode, CausalInterventionMetrics, LeanGateError, LeanInvariantGate,
    MetaGeneralizationMetrics, PreferenceConsistencyMetrics, LEAN_ABI_VERSION,
    LEAN_FIXED_POINT_SCALE, LEAN_MAX_SAFE_FIXED,
};

mod sealed {
    pub trait Sealed {}
}

/// A sealed description of the only authority available through this SDK.
///
/// ```compile_fail
/// use arkhe_cognition_sdk::CognitionAuthority;
/// struct Elevated;
/// impl CognitionAuthority for Elevated {}
/// ```
pub trait CognitionAuthority: sealed::Sealed {}

/// A marker, never a credential or a proof that arbitrary code is harmless.
/// Its private field prevents callers from forging SDK authority values.
///
/// ```compile_fail
/// use arkhe_cognition_sdk::NoSigningAuthority;
/// let forged = NoSigningAuthority {};
/// ```
#[derive(Debug)]
pub struct NoSigningAuthority {
    _private: (),
}
impl sealed::Sealed for NoSigningAuthority {}
impl CognitionAuthority for NoSigningAuthority {}

/// An owned snapshot, with no callback, database handle or mutable host access.
/// Construction does not verify evidence: admission is the host's responsibility.
/// Duplicate record identities are rejected, including identical duplicates.
///
/// ```compile_fail
/// use arkhe_cognition_sdk::EvidenceReader;
/// let reader = EvidenceReader::from_snapshot(Vec::new()).unwrap();
/// reader.append_verified(todo!());
/// ```
///
/// ```compile_fail
/// use arkhe_cognition_sdk::{EvidenceReader, Digest32};
/// let reader = EvidenceReader::from_snapshot(Vec::new()).unwrap();
/// reader.sign(Digest32::ZERO);
/// ```
///
/// ```compile_fail
/// use arkhe_cognition_sdk::{EvidenceReader, Digest32};
/// let mut reader = EvidenceReader::from_snapshot(Vec::new()).unwrap();
/// reader.get_mut(Digest32::ZERO);
/// ```
///
/// The value returned by `get` cannot be changed through a shared reference.
///
/// ```compile_fail,E0594
/// use arkhe_cognition_sdk::{EvidenceReader, Digest32};
/// fn overwrite_field(reader: &EvidenceReader, id: Digest32) {
///     let evidence = reader.get(id).unwrap();
///     evidence.kind = String::from("forged");
/// }
/// ```
///
/// ```compile_fail,E0594
/// use arkhe_cognition_sdk::{EvidenceReader, EvidenceEnvelope, Digest32};
/// fn replace_record(reader: &EvidenceReader, id: Digest32, other: EvidenceEnvelope) {
///     let evidence = reader.get(id).unwrap();
///     *evidence = other;
/// }
/// ```
///
/// ```compile_fail,E0596
/// use arkhe_cognition_sdk::{EvidenceReader, Digest32};
/// fn mutate_string(reader: &EvidenceReader, id: Digest32) {
///     reader.get(id).unwrap().kind.clear();
/// }
/// ```
///
/// ```compile_fail,E0596
/// use arkhe_cognition_sdk::{EvidenceReader, Digest32};
/// fn mutate_parents(reader: &EvidenceReader, id: Digest32) {
///     reader.get(id).unwrap().causal_parents.push(id);
/// }
/// ```
///
/// Normal shared reads remain available.
///
/// ```
/// use arkhe_cognition_sdk::{EvidenceReader, EvidenceEnvelope, Digest32};
/// let record = EvidenceEnvelope {
///     record_hash: Digest32::ZERO, kind: "observed".into(),
///     subject: Digest32::ZERO, payload_digest: Digest32::ZERO,
///     policy_digest: None, causal_parents: vec![],
/// };
/// let reader = EvidenceReader::from_snapshot(vec![record]).unwrap();
/// assert_eq!(reader.get(Digest32::ZERO).unwrap().kind, "observed");
/// ```
#[derive(Debug)]
pub struct EvidenceReader {
    records: std::collections::HashMap<Digest32, EvidenceEnvelope>,
    authority: NoSigningAuthority,
}
impl EvidenceReader {
    pub fn from_snapshot(records: Vec<EvidenceEnvelope>) -> Result<Self, &'static str> {
        let mut snapshot = std::collections::HashMap::new();
        for record in records {
            if snapshot.insert(record.record_hash, record).is_some() {
                return Err("duplicate evidence identity");
            }
        }
        Ok(Self {
            records: snapshot,
            authority: NoSigningAuthority { _private: () },
        })
    }
    pub fn get(&self, record_hash: Digest32) -> Option<&EvidenceEnvelope> {
        self.records.get(&record_hash)
    }
    pub fn verify_payload(
        &self,
        record_hash: Digest32,
        payload_domain: &[u8],
        payload: &[u8],
    ) -> Result<&EvidenceEnvelope, &'static str> {
        if record_hash == Digest32::ZERO || payload_domain.is_empty() {
            return Err("unauthenticated evidence reference");
        }
        let envelope = self
            .records
            .get(&record_hash)
            .ok_or("evidence record missing from snapshot")?;
        if Digest32::blake3(payload_domain, payload) != envelope.payload_digest {
            return Err("payload digest does not match admitted evidence");
        }
        Ok(envelope)
    }
    pub fn authority(&self) -> &NoSigningAuthority {
        &self.authority
    }
}

pub const MODEL_CANDIDATE_PAYLOAD_DOMAIN: &[u8] = b"AKG:MODEL:CANDIDATE:PAYLOAD:v1\0";
pub const MODEL_CANDIDATE_RECORD_DOMAIN: &[u8] = b"AKG:MODEL:CANDIDATE:RECORD:v1\0";
pub const MODEL_CANDIDATE_SUBJECT_DOMAIN: &[u8] = b"AKG:MODEL:CANDIDATE:SUBJECT:v1\0";
pub const MAX_MODEL_CANDIDATE_BYTES: usize = 262_144;

/// Untrusted external model output awaiting host authentication and deterministic
/// Rust verification. This nominal type carries no signing or authorization
/// capability and cannot be substituted for a `WorkerExecutionRecord`.
///
/// ```compile_fail,E0308
/// use arkhe_cognition_sdk::{UntrustedModelCandidate, worker::WorkerExecutionRecord};
/// fn require_worker_record(_: WorkerExecutionRecord) {}
/// fn cannot_substitute(candidate: UntrustedModelCandidate) {
///     require_worker_record(candidate);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedModelCandidate {
    pub model_id: String,
    pub model_revision: String,
    pub kind: String,
    pub grammar_schema_digest: Digest32,
    pub payload_bytes: Vec<u8>,
    pub causal_parents: Vec<Digest32>,
    pub policy_digest: Option<Digest32>,
}

/// Bytes the host actually received. Payload, record, subject and policy are
/// separate hashes. `record_hash` may differ from `payload_digest`; custody does.
pub struct PresentedEvidence<'a> {
    pub envelope: EvidenceEnvelope,
    pub payload_domain: &'a [u8],
    pub payload: &'a [u8],
    pub record_domain: &'a [u8],
    pub record_bytes: &'a [u8],
    pub subject_domain: &'a [u8],
    pub subject_bytes: &'a [u8],
    pub policy_domain: &'a [u8],
    pub policy: &'a [u8],
}

/// Host boundary in front of `EvidenceReader`. The reader still does not
/// authenticate evidence. This gate checks the presented bytes, then rejects
/// an unauthenticated hash, a missing causal parent, a duplicate in the batch,
/// and a hash already admitted. Each successful snapshot contains every record
/// admitted so far, so a later record can read its causal parent. A failed
/// batch leaves that history unchanged. It does not replace runtime isolation.
#[derive(Debug, Default)]
pub struct HostAdmission {
    admitted: std::collections::HashSet<Digest32>,
    history: Vec<EvidenceEnvelope>,
}
impl HostAdmission {
    pub fn admit(
        &mut self,
        records: Vec<PresentedEvidence<'_>>,
    ) -> Result<EvidenceReader, &'static str> {
        if records.is_empty() {
            return Err("empty admission");
        }
        let mut batch = std::collections::HashSet::new();
        let mut envelopes = Vec::with_capacity(records.len());
        for record in &records {
            if record.payload_domain.is_empty()
                || Digest32::blake3(record.payload_domain, record.payload)
                    != record.envelope.payload_digest
            {
                return Err("payload digest does not match presented bytes");
            }
            let kind = record.envelope.kind.as_str();
            if record.envelope.record_hash == Digest32::ZERO
                || record.envelope.subject == Digest32::ZERO
                || kind.is_empty()
                || kind != kind.trim()
            {
                return Err("unauthenticated evidence");
            }
            if record.record_domain.is_empty()
                || Digest32::blake3(record.record_domain, record.record_bytes)
                    != record.envelope.record_hash
            {
                return Err("record hash does not match presented bytes");
            }
            if record.subject_domain.is_empty()
                || Digest32::blake3(record.subject_domain, record.subject_bytes)
                    != record.envelope.subject
            {
                return Err("subject digest does not match presented bytes");
            }
            match record.envelope.policy_digest {
                None => {
                    if !record.policy_domain.is_empty() || !record.policy.is_empty() {
                        return Err("policy digest does not match presented bytes");
                    }
                }
                Some(expected) => {
                    if record.policy_domain.is_empty()
                        || Digest32::blake3(record.policy_domain, record.policy) != expected
                    {
                        return Err("policy digest does not match presented bytes");
                    }
                }
            }
            if self.admitted.contains(&record.envelope.record_hash) {
                return Err("replayed evidence");
            }
            for parent in &record.envelope.causal_parents {
                if *parent == record.envelope.record_hash
                    || (!self.admitted.contains(parent) && !batch.contains(parent))
                {
                    return Err("causal parent is not an earlier admitted record");
                }
            }
            if !batch.insert(record.envelope.record_hash) {
                return Err("duplicate evidence identity");
            }
            envelopes.push(record.envelope.clone());
        }
        let mut history = self.history.clone();
        history.extend(envelopes);
        let reader = EvidenceReader::from_snapshot(history.clone())?;
        self.admitted.extend(batch);
        self.history = history;
        Ok(reader)
    }

    /// Authenticates an untrusted external model candidate output into an
    /// immutable `EvidenceReader` snapshot without mutating host authority state.
    pub fn admit_model_candidate(
        &mut self,
        candidate: &UntrustedModelCandidate,
        policy_domain: &[u8],
        policy: &[u8],
    ) -> Result<(Digest32, EvidenceReader), &'static str> {
        if candidate.model_id.is_empty()
            || candidate.model_id != candidate.model_id.trim()
            || candidate.model_revision.is_empty()
            || candidate.model_revision != candidate.model_revision.trim()
            || candidate.kind.is_empty()
            || candidate.kind != candidate.kind.trim()
            || candidate.grammar_schema_digest == Digest32::ZERO
            || candidate.payload_bytes.is_empty()
            || candidate.payload_bytes.len() > MAX_MODEL_CANDIDATE_BYTES
        {
            return Err("invalid model candidate envelope");
        }
        let payload_digest =
            Digest32::blake3(MODEL_CANDIDATE_PAYLOAD_DOMAIN, &candidate.payload_bytes);
        let subject_bytes = format!("{}:{}", candidate.model_id, candidate.model_revision);
        let subject = Digest32::blake3(MODEL_CANDIDATE_SUBJECT_DOMAIN, subject_bytes.as_bytes());
        let mut record_bytes = Vec::new();
        record_bytes.extend_from_slice(candidate.kind.as_bytes());
        record_bytes.push(0);
        record_bytes.extend_from_slice(subject_bytes.as_bytes());
        record_bytes.push(0);
        record_bytes.extend_from_slice(&candidate.grammar_schema_digest.0);
        record_bytes.extend_from_slice(&payload_digest.0);
        for parent in &candidate.causal_parents {
            record_bytes.extend_from_slice(&parent.0);
        }
        let record_hash = Digest32::blake3(MODEL_CANDIDATE_RECORD_DOMAIN, &record_bytes);
        let envelope = EvidenceEnvelope {
            record_hash,
            kind: candidate.kind.clone(),
            subject,
            payload_digest,
            policy_digest: candidate.policy_digest,
            causal_parents: candidate.causal_parents.clone(),
        };
        let reader = self.admit(vec![PresentedEvidence {
            envelope,
            payload_domain: MODEL_CANDIDATE_PAYLOAD_DOMAIN,
            payload: &candidate.payload_bytes,
            record_domain: MODEL_CANDIDATE_RECORD_DOMAIN,
            record_bytes: &record_bytes,
            subject_domain: MODEL_CANDIDATE_SUBJECT_DOMAIN,
            subject_bytes: subject_bytes.as_bytes(),
            policy_domain,
            policy,
        }])?;
        Ok((record_hash, reader))
    }

    /// Verifica em modo fail-closed uma referência [`FormalInvariantProofRef`] contra
    /// o `params_digest` compilado, `abi_version` compilada e `verdict_code == 0`.
    pub fn verify_formal_invariant_proof(
        proof: &FormalInvariantProofRef,
    ) -> Result<(), &'static str> {
        proof.validate_against_compiled_pins()
    }

    /// Verifica em modo fail-closed que um [`worker::WorkerExecutionRecord`] transporta
    /// uma [`FormalInvariantProofRef`] válida e fixada ao `params_digest` e `abi_version` compilados.
    pub fn verify_worker_invariant_proof(
        record: &worker::WorkerExecutionRecord,
    ) -> Result<&FormalInvariantProofRef, &'static str> {
        let proof = record
            .formal_invariant_proof
            .as_ref()
            .ok_or("missing formal invariant proof on WorkerExecutionRecord")?;
        Self::verify_formal_invariant_proof(proof)?;
        Ok(proof)
    }
}

/// Erro retornado pela decodificação JSON estrita F01 em [`decode_strict_f01_json`].
///
/// Rejeita em modo fail-closed bytes UTF-8 inválidos, chaves JSON duplicadas,
/// colisões de chaves após normalização Unicode NFC e JSON malformado ou com campos
/// desconhecidos (quando o tipo alvo declara `#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictF01JsonError {
    /// O buffer de entrada não é UTF-8 válido.
    InvalidUtf8(String),
    /// Chave JSON duplicada detectada no mesmo objeto em qualquer nível de aninhamento.
    DuplicateKey(String),
    /// Colisão de chaves distintas após normalização Unicode NFC no mesmo objeto.
    NfcKeyCollision(String),
    /// Documento JSON malformado, com dados excedentes ou incompatível com o esquema alvo.
    InvalidJson(String),
}

impl std::fmt::Display for StrictF01JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUtf8(msg) => write!(f, "UTF-8 inválido em payload JSON F01: {msg}"),
            Self::DuplicateKey(key) => {
                write!(f, "chave JSON duplicada detectada em payload F01: '{key}'")
            }
            Self::NfcKeyCollision(key) => write!(
                f,
                "colisão de chaves após normalização NFC detectada em payload F01: '{key}'"
            ),
            Self::InvalidJson(msg) => write!(f, "payload JSON F01 inválido: {msg}"),
        }
    }
}

impl std::error::Error for StrictF01JsonError {}

struct StrictF01KeyGuard<'a>(&'a mut Option<StrictF01JsonError>);

impl<'de> serde::de::DeserializeSeed<'de> for StrictF01KeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictF01KeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("qualquer valor JSON F01 válido sem chaves duplicadas ou colisões NFC")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element_seed(StrictF01KeyGuard(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        use unicode_normalization::UnicodeNormalization;

        let mut seen_raw = std::collections::BTreeSet::new();
        let mut seen_nfc = std::collections::BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen_raw.insert(key.clone()) {
                *self.0 = Some(StrictF01JsonError::DuplicateKey(key));
                return Err(serde::de::Error::custom("chave JSON duplicada"));
            }
            let nfc_key: String = key.nfc().collect();
            if !seen_nfc.insert(nfc_key.clone()) {
                *self.0 = Some(StrictF01JsonError::NfcKeyCollision(nfc_key));
                return Err(serde::de::Error::custom(
                    "colisão de chaves após normalização NFC",
                ));
            }
            map.next_value_seed(StrictF01KeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Decodifica um payload JSON UTF-8 sob disciplina estrita F01, rejeitando chaves
/// duplicadas, colisões de chaves após normalização Unicode NFC e dados excedentes.
pub fn decode_strict_f01_json<T: serde::de::DeserializeOwned>(
    raw: &[u8],
) -> Result<T, StrictF01JsonError> {
    use serde::de::DeserializeSeed;

    let text =
        std::str::from_utf8(raw).map_err(|e| StrictF01JsonError::InvalidUtf8(e.to_string()))?;
    let mut violation: Option<StrictF01JsonError> = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let scan = StrictF01KeyGuard(&mut violation).deserialize(&mut deserializer);
    if let Some(err) = violation {
        return Err(err);
    }
    scan.map_err(|e| StrictF01JsonError::InvalidJson(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| StrictF01JsonError::InvalidJson(e.to_string()))?;
    serde_json::from_str(text).map_err(|e| StrictF01JsonError::InvalidJson(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evidence() -> EvidenceEnvelope {
        EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: "test".into(),
            subject: Digest32::ZERO,
            payload_digest: Digest32::ZERO,
            policy_digest: None,
            causal_parents: vec![],
        }
    }
    #[test]
    fn snapshot_reads_without_mutating_host_data() {
        let original = evidence();
        let reader = EvidenceReader::from_snapshot(vec![original.clone()]).unwrap();
        assert_eq!(reader.get(original.record_hash), Some(&original));
        assert!(reader.get(Digest32::blake3(b"test", b"missing")).is_none());
        let mut detached = reader.get(original.record_hash).unwrap().clone();
        detached.kind = "changed".into();
        assert_eq!(reader.get(original.record_hash).unwrap().kind, "test");
        fn restricted<T: CognitionAuthority>(_: &T) {}
        restricted(reader.authority());
    }
    // Exhaustive destructuring deliberately breaks if fields are added. The
    // inferred generic type must be one of these exact owned data types; a
    // deref coercion cannot hide an interior-mutable wrapper.
    #[test]
    fn evidence_fields_remain_plain_owned_data() {
        trait PlainField {}
        impl PlainField for String {}
        impl PlainField for Digest32 {}
        impl PlainField for Option<Digest32> {}
        impl PlainField for Vec<Digest32> {}
        fn plain<T: PlainField>(_: &T) {}
        let record = evidence();
        let EvidenceEnvelope {
            record_hash,
            kind,
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        } = &record;
        plain(record_hash);
        plain(kind);
        plain(subject);
        plain(payload_digest);
        plain(policy_digest);
        plain(causal_parents);
        // Digest32 is itself exhaustively checked down to a byte array.
        let Digest32(bytes) = record.record_hash;
        let _: [u8; 32] = bytes;
    }

    #[test]
    fn conflicting_snapshot_fails_closed() {
        let a = evidence();
        let mut b = a.clone();
        b.kind = "conflict".into();
        assert!(EvidenceReader::from_snapshot(vec![a.clone(), a.clone()]).is_err());
        assert!(EvidenceReader::from_snapshot(vec![a, b]).is_err());
    }

    fn presented(
        byte: u8,
        payload: &[u8],
        parents: Vec<Digest32>,
    ) -> (EvidenceEnvelope, Vec<u8>, Vec<u8>, Vec<u8>) {
        let owned = payload.to_vec();
        let record_bytes = [b"record-".as_slice(), &[byte]].concat();
        let subject_bytes = [b"subject-".as_slice(), &[byte]].concat();
        let digest = Digest32::blake3(b"AKG:SDK:TEST:PAYLOAD:v1\0", &owned);
        (
            EvidenceEnvelope {
                record_hash: Digest32::blake3(b"AKG:SDK:TEST:RECORD:v1\0", &record_bytes),
                kind: "observed".into(),
                subject: Digest32::blake3(b"AKG:SDK:TEST:SUBJECT:v1\0", &subject_bytes),
                payload_digest: digest,
                policy_digest: None,
                causal_parents: parents,
            },
            owned,
            record_bytes,
            subject_bytes,
        )
    }

    fn present<'a>(
        envelope: &'a EvidenceEnvelope,
        payload: &'a [u8],
        record_bytes: &'a [u8],
        subject_bytes: &'a [u8],
    ) -> PresentedEvidence<'a> {
        PresentedEvidence {
            envelope: envelope.clone(),
            payload_domain: b"AKG:SDK:TEST:PAYLOAD:v1\0",
            payload,
            record_domain: b"AKG:SDK:TEST:RECORD:v1\0",
            record_bytes,
            subject_domain: b"AKG:SDK:TEST:SUBJECT:v1\0",
            subject_bytes,
            policy_domain: b"",
            policy: b"",
        }
    }

    #[test]
    fn host_rejects_unauthenticated_duplicate_and_replay() {
        let mut host = HostAdmission::default();
        assert_eq!(host.admit(vec![]).unwrap_err(), "empty admission");
        let (zero, zero_payload, zero_record, zero_subject) = presented(0, b"zero", vec![]);
        let mut zero = zero;
        zero.record_hash = Digest32::ZERO;
        assert_eq!(
            host.admit(vec![present(
                &zero,
                &zero_payload,
                &zero_record,
                &zero_subject
            )])
            .unwrap_err(),
            "unauthenticated evidence"
        );
        let (mut bare_subject, bare_payload, bare_record, bare_subject_bytes) =
            presented(6, b"bare-subject", vec![]);
        bare_subject.subject = Digest32::ZERO;
        assert_eq!(
            host.admit(vec![present(
                &bare_subject,
                &bare_payload,
                &bare_record,
                &bare_subject_bytes
            )])
            .unwrap_err(),
            "unauthenticated evidence"
        );
        let (mut spaced, spaced_payload, spaced_record, spaced_subject) =
            presented(7, b"spaced", vec![]);
        spaced.kind = " observed".into();
        assert_eq!(
            host.admit(vec![present(
                &spaced,
                &spaced_payload,
                &spaced_record,
                &spaced_subject
            )])
            .unwrap_err(),
            "unauthenticated evidence"
        );
        let (first, first_payload, first_record, first_subject) = presented(1, b"first", vec![]);
        assert_ne!(first.record_hash, first.payload_digest);
        let reader = host
            .admit(vec![present(
                &first,
                &first_payload,
                &first_record,
                &first_subject,
            )])
            .unwrap();
        assert_eq!(reader.get(first.record_hash).unwrap().kind, "observed");
        assert_eq!(
            host.admit(vec![present(
                &first,
                &first_payload,
                &first_record,
                &first_subject
            )])
            .unwrap_err(),
            "replayed evidence"
        );
        let mut flipped = first_payload.clone();
        flipped[0] ^= 1;
        let (other, _, other_record, other_subject) = presented(4, b"other", vec![]);
        assert_eq!(
            host.admit(vec![present(
                &other,
                &flipped,
                &other_record,
                &other_subject
            )])
            .unwrap_err(),
            "payload digest does not match presented bytes"
        );
        let mut flipped_record = first_record.clone();
        flipped_record[0] ^= 1;
        let (bound, bound_payload, _, bound_subject) = presented(5, b"bound", vec![]);
        assert_eq!(
            host.admit(vec![present(
                &bound,
                &bound_payload,
                &flipped_record,
                &bound_subject
            )])
            .unwrap_err(),
            "record hash does not match presented bytes"
        );
        let (subject_env, subject_payload, subject_record, subject_bytes) =
            presented(8, b"subject", vec![]);
        let mut flipped_subject = subject_bytes.clone();
        flipped_subject[0] ^= 1;
        assert_eq!(
            host.admit(vec![present(
                &subject_env,
                &subject_payload,
                &subject_record,
                &flipped_subject
            )])
            .unwrap_err(),
            "subject digest does not match presented bytes"
        );
        let (mut policy_env, policy_payload, policy_record, policy_subject) =
            presented(9, b"policy", vec![]);
        let policy_bytes = b"policy-body".to_vec();
        policy_env.policy_digest =
            Some(Digest32::blake3(b"AKG:SDK:TEST:POLICY:v1\0", &policy_bytes));
        let mut policy_item = present(
            &policy_env,
            &policy_payload,
            &policy_record,
            &policy_subject,
        );
        policy_item.policy_domain = b"AKG:SDK:TEST:POLICY:v1\0";
        let mut flipped_policy = policy_bytes.clone();
        flipped_policy[0] ^= 1;
        policy_item.policy = &flipped_policy;
        assert_eq!(
            host.admit(vec![policy_item]).unwrap_err(),
            "policy digest does not match presented bytes"
        );
        let mut policy_item = present(
            &policy_env,
            &policy_payload,
            &policy_record,
            &policy_subject,
        );
        policy_item.policy_domain = b"AKG:SDK:TEST:POLICY:v1\0";
        let (open_env, open_payload, open_record, open_subject) = presented(10, b"open", vec![]);
        let mut open_item = present(&open_env, &open_payload, &open_record, &open_subject);
        open_item.policy = b"x";
        assert_eq!(
            host.admit(vec![open_item]).unwrap_err(),
            "policy digest does not match presented bytes"
        );
        policy_item.policy = &policy_bytes;
        host.admit(vec![policy_item]).unwrap();
        let (fresh, fresh_payload, fresh_record, fresh_subject) = presented(11, b"fresh", vec![]);
        let (missing, missing_payload, missing_record, missing_subject) =
            presented(3, b"missing", vec![Digest32([9; 32])]);
        assert!(host
            .admit(vec![
                present(&fresh, &fresh_payload, &fresh_record, &fresh_subject),
                present(
                    &missing,
                    &missing_payload,
                    &missing_record,
                    &missing_subject
                )
            ])
            .is_err());
        host.admit(vec![present(
            &fresh,
            &fresh_payload,
            &fresh_record,
            &fresh_subject,
        )])
        .unwrap();
        let (child, child_payload, child_record, child_subject) =
            presented(2, b"child", vec![first.record_hash]);
        assert!(host
            .admit(vec![
                present(&child, &child_payload, &child_record, &child_subject),
                present(&child, &child_payload, &child_record, &child_subject)
            ])
            .is_err());
        assert_eq!(
            host.admit(vec![present(
                &missing,
                &missing_payload,
                &missing_record,
                &missing_subject
            )])
            .unwrap_err(),
            "causal parent is not an earlier admitted record"
        );
        let reader = host
            .admit(vec![present(
                &child,
                &child_payload,
                &child_record,
                &child_subject,
            )])
            .unwrap();
        assert_eq!(
            reader.get(child.record_hash).unwrap().causal_parents.len(),
            1
        );
        assert_eq!(reader.get(first.record_hash).unwrap().kind, "observed");
        let (parent, parent_payload, parent_record, parent_subject) =
            presented(14, b"parent", vec![]);
        let (late, late_payload, late_record, late_subject) =
            presented(15, b"late", vec![parent.record_hash]);
        assert_eq!(
            host.admit(vec![
                present(&late, &late_payload, &late_record, &late_subject),
                present(&parent, &parent_payload, &parent_record, &parent_subject),
            ])
            .unwrap_err(),
            "causal parent is not an earlier admitted record"
        );
        let parent_reader = host
            .admit(vec![present(
                &parent,
                &parent_payload,
                &parent_record,
                &parent_subject,
            )])
            .unwrap();
        assert!(parent_reader.get(late.record_hash).is_none());
        let late_reader = host
            .admit(vec![present(
                &late,
                &late_payload,
                &late_record,
                &late_subject,
            )])
            .unwrap();
        assert_eq!(
            late_reader.get(late.record_hash).unwrap().causal_parents,
            vec![parent.record_hash]
        );
        assert!(late_reader.get(parent.record_hash).is_some());
    }

    #[test]
    fn host_admission_authenticates_model_candidate_and_rejects_tampering() {
        let mut host = HostAdmission::default();
        let schema_digest = Digest32::blake3(b"AKG:SCHEMA:v1\0", b"{\"type\":\"object\"}");
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-001".into(),
            kind: "arkhe/model-perception-candidate/v1".into(),
            grammar_schema_digest: schema_digest,
            payload_bytes: br#"{"summary":"ok"}"#.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (record_hash, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        let env = reader
            .verify_payload(
                record_hash,
                MODEL_CANDIDATE_PAYLOAD_DOMAIN,
                &candidate.payload_bytes,
            )
            .unwrap();
        assert_eq!(env.kind, "arkhe/model-perception-candidate/v1");
        assert_eq!(
            reader
                .verify_payload(
                    record_hash,
                    MODEL_CANDIDATE_PAYLOAD_DOMAIN,
                    b"{\"tampered\":1}"
                )
                .unwrap_err(),
            "payload digest does not match admitted evidence"
        );
        assert_eq!(
            host.admit_model_candidate(&candidate, b"", b"")
                .unwrap_err(),
            "replayed evidence"
        );
        let mut invalid = candidate.clone();
        invalid.grammar_schema_digest = Digest32::ZERO;
        assert_eq!(
            host.admit_model_candidate(&invalid, b"", b"").unwrap_err(),
            "invalid model candidate envelope"
        );
    }

    #[test]
    fn host_admission_rejects_missing_stale_abi_and_nonzero_invariant_proof() {
        let valid_proof = invariant::FormalInvariantProofRef {
            backend_id: invariant::InvariantBackendId::VerifyCore,
            params_digest: invariant::COMPILED_AGI_PARAMS_DIGEST,
            abi_version: invariant::COMPILED_AGI_ABI_VERSION,
            verdict_code: 0,
            check_kind: "check_state".into(),
        };
        let mut record = worker::WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-world-model".into(),
            module_version: "0.1.0".into(),
            input_digest: Digest32::blake3(b"AKG:TEST:IN:v1\0", b"in"),
            output_digest: Digest32::blake3(b"AKG:TEST:OUT:v1\0", b"out"),
            evidence_refs: vec![],
            confidence_bps: Some(9_000),
            uncertainty_note: None,
            execution_id: "test:01".into(),
            formal_invariant_proof: Some(valid_proof.clone()),
        };

        assert!(HostAdmission::verify_worker_invariant_proof(&record).is_ok());

        // 1. Ausência de prova formal deve falhar fechado.
        record.formal_invariant_proof = None;
        assert!(HostAdmission::verify_worker_invariant_proof(&record).is_err());

        // 2. params_digest obsoleto deve ser rejeitado.
        let mut stale = valid_proof.clone();
        stale.params_digest = Digest32::blake3(b"AKG:STALE:v1\0", b"stale");
        record.formal_invariant_proof = Some(stale);
        assert!(HostAdmission::verify_worker_invariant_proof(&record).is_err());

        // 3. abi_version incorreta deve ser rejeitada.
        let mut wrong_abi = valid_proof.clone();
        wrong_abi.abi_version = invariant::COMPILED_AGI_ABI_VERSION + 1;
        record.formal_invariant_proof = Some(wrong_abi);
        assert!(HostAdmission::verify_worker_invariant_proof(&record).is_err());

        // 4. verdict_code != 0 deve ser rejeitado.
        let mut nonzero = valid_proof;
        nonzero.verdict_code = 7;
        record.formal_invariant_proof = Some(nonzero);
        assert!(HostAdmission::verify_worker_invariant_proof(&record).is_err());
    }

    #[test]
    fn decode_strict_f01_json_rejects_duplicate_keys_nfc_collisions_and_unknown_fields() {
        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Nested {
            score: u32,
        }

        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Sample {
            id: String,
            nested: Nested,
        }

        let valid = br#"{"id":"case-1","nested":{"score":42}}"#;
        assert_eq!(
            decode_strict_f01_json::<Sample>(valid).unwrap(),
            Sample {
                id: "case-1".into(),
                nested: Nested { score: 42 },
            }
        );

        // 1. Chave duplicada na raiz.
        let dup_root = br#"{"id":"a","id":"b","nested":{"score":1}}"#;
        assert_eq!(
            decode_strict_f01_json::<Sample>(dup_root).unwrap_err(),
            StrictF01JsonError::DuplicateKey("id".into())
        );

        // 2. Chave duplicada aninhada.
        let dup_nested = br#"{"id":"a","nested":{"score":1,"score":2}}"#;
        assert_eq!(
            decode_strict_f01_json::<Sample>(dup_nested).unwrap_err(),
            StrictF01JsonError::DuplicateKey("score".into())
        );

        // 3. Colisão de chaves após normalização Unicode NFC (NFC vs NFD).
        let nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}".as_bytes();
        assert_eq!(
            decode_strict_f01_json::<serde_json::Value>(nfc_collision).unwrap_err(),
            StrictF01JsonError::NfcKeyCollision("caf\u{00e9}".into())
        );

        // 4. Colisão NFC aninhada dentro de array/objeto.
        let nested_nfc = "{\"items\":[{\"a\u{00e7}\u{00e3}o\":1,\"ac\u{0327}a\u{0303}o\":2}]}";
        assert_eq!(
            decode_strict_f01_json::<serde_json::Value>(nested_nfc.as_bytes()).unwrap_err(),
            StrictF01JsonError::NfcKeyCollision("a\u{00e7}\u{00e3}o".into())
        );

        // 5. Campo desconhecido rejeitado via deny_unknown_fields.
        let extra = br#"{"id":"a","nested":{"score":1},"extra":true}"#;
        assert!(matches!(
            decode_strict_f01_json::<Sample>(extra),
            Err(StrictF01JsonError::InvalidJson(_))
        ));

        // 6. Dados excedentes após o objeto JSON.
        let trailing = br#"{"id":"a","nested":{"score":1}} {"extra":1}"#;
        assert!(matches!(
            decode_strict_f01_json::<Sample>(trailing),
            Err(StrictF01JsonError::InvalidJson(_))
        ));

        // 7. UTF-8 inválido.
        assert!(matches!(
            decode_strict_f01_json::<Sample>(&[0xff, 0xfe]),
            Err(StrictF01JsonError::InvalidUtf8(_))
        ));
    }
}
