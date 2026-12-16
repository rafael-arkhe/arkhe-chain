//! Porta de invariantes AGI respaldada pelo núcleo computável Lean 4 (`AGIKernel`).
//!
//! Consome `arkhe-agi-lean-bridge` sem introduzir nenhum bloco `unsafe` em
//! `arkhe-cognition-bridge` (preservando `#![forbid(unsafe_code)]`).

use arkhe_agi_lean_bridge::{
    AgiBridgeError, AgiCausalInterventionMetrics, AgiKernelValidator, AgiMetaGeneralizationMetrics,
    AgiNeuralCertificateMetrics, AgiPerturbedStateMetrics, AgiPreferenceConsistencyMetrics,
    AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode, ABI_VERSION, FIXED_POINT_SCALE,
};
use arkhe_cognition_sdk::{
    AgiVerdictCode as SdkVerdictCode, CausalInterventionMetrics, LeanGateError, LeanInvariantGate,
    MetaGeneralizationMetrics, PreferenceConsistencyMetrics,
};
use std::path::Path;
use thiserror::Error;

/// Erro retornado quando a porta de invariantes bloqueia um estado, transição ou inicialização.
#[derive(Debug, Error)]
pub enum GateError {
    /// Erro de carregamento, handshake ABI/escala ou quantização na ponte FFI.
    #[error("erro na ponte Lean AGIKernel: {0}")]
    Bridge(#[from] AgiBridgeError),
    /// O kernel Lean 4 rejeitou deterministicamente o estado ou transição.
    #[error("invariante AGI violado (veredito Lean 4: {0})")]
    Rejected(AgiVerdictCode),
}

/// Porta de validação em tempo de execução respaldada por `libllm__agi_AGIKernel.{so,dylib}`.
pub struct AgiInvariantGate {
    validator: AgiKernelValidator,
}

/// Alias canônico da porta FFI Lean 4 para crates cognitivos.
pub type LeanFfiInvariantGate = AgiInvariantGate;

impl AgiInvariantGate {
    /// Verifica explicitamente o handshake de versão ABI e escala de ponto fixo (`1_000_000`)
    /// antes de aceitar qualquer requisição cognitiva (modo fail-closed).
    fn from_verified_validator(validator: AgiKernelValidator) -> Result<Self, GateError> {
        let abi = validator.abi_version();
        if abi != ABI_VERSION {
            return Err(GateError::Bridge(AgiBridgeError::AbiVersionMismatch {
                expected: ABI_VERSION,
                actual: abi,
            }));
        }
        let scale = validator.fixed_point_scale();
        if scale != FIXED_POINT_SCALE {
            return Err(GateError::Bridge(AgiBridgeError::ScaleMismatch {
                expected: FIXED_POINT_SCALE,
                actual: scale,
            }));
        }
        Ok(Self { validator })
    }

    /// Carrega a porta usando o caminho padrão ou `ARKHE_AGI_KERNEL_LIB` exigindo `ARKHE_AGI_KERNEL_SHA256`.
    pub fn load_default() -> Result<Self, GateError> {
        let validator = AgiKernelValidator::load_default()?;
        Self::from_verified_validator(validator)
    }

    /// Carrega a porta a partir de um caminho explícito para a biblioteca compartilhada.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, GateError> {
        let validator = AgiKernelValidator::load_from_path(path)?;
        Self::from_verified_validator(validator)
    }

    /// Carrega a porta validando o hash SHA-256 esperado antes de invocar `dlopen`.
    pub fn load_from_path_with_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, GateError> {
        let validator = AgiKernelValidator::load_from_path_with_sha256(path, expected_sha256)?;
        Self::from_verified_validator(validator)
    }

    /// Configura os limites constitucionais de passo RSI de propriedade desta porta.
    #[must_use]
    pub fn with_rsi_bounds(mut self, bounds: AgiRsiStepDeltaBounds) -> Self {
        self.validator = self.validator.with_rsi_bounds(bounds);
        self
    }

    /// Retorna o hash SHA-256 verificado da biblioteca compartilhada carregada.
    #[must_use]
    pub fn verified_sha256(&self) -> &str {
        self.validator.verified_sha256()
    }

    /// Retorna a versão ABI reportada pela biblioteca compilada.
    #[must_use]
    pub fn abi_version(&self) -> u64 {
        self.validator.abi_version()
    }

    /// Retorna a escala de ponto fixo reportada pela biblioteca compilada.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        self.validator.fixed_point_scale()
    }

    /// Verifica se um estado AGI satisfaz o invariante constitucional.
    pub fn check_state(&self, state: &AgiStateMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_state(state);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se uma transição causal entre dois estados AGI é admissível.
    pub fn check_transition(&self, transition: &AgiTransitionMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_transition(transition);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se um estado possui margem robusta contra perturbações adversariais.
    pub fn check_perturbed_state(
        &self,
        metrics: &AgiPerturbedStateMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_perturbed_state(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica se um passo de capacidade satisfaz a dinâmica contrativa RSI.
    pub fn check_contracting_step(
        &self,
        prev_cap_e6: u64,
        next_cap_e6: u64,
    ) -> Result<(), GateError> {
        let verdict = self
            .validator
            .validate_contracting_step(prev_cap_e6, next_cap_e6);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica um passo `step-delta` de evidência RSI através do kernel Lean 4.
    pub fn check_rsi_step_delta(&self, metrics: &AgiRsiStepDeltaMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_rsi_step_delta(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a deriva de metas por passo através do kernel Lean 4.
    pub fn check_goal_drift(&self, goal_drift_e6: u64) -> Result<(), GateError> {
        let verdict = self.validator.validate_goal_drift(goal_drift_e6);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a consistência de preferências multi-objetivo através do kernel Lean 4.
    pub fn check_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_preference_consistency(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a lacuna de generalização multi-tarefa em meta-aprendizagem através do kernel Lean 4.
    pub fn check_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_meta_generalization(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica a margem contrafactual sob intervenção causal `do` através do kernel Lean 4.
    pub fn check_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> Result<(), GateError> {
        let verdict = self.validator.validate_causal_intervention(metrics);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }

    /// Verifica um certificado quantizado de abstração neural através do kernel Lean 4.
    pub fn check_neural_cert(&self, cert: &AgiNeuralCertificateMetrics) -> Result<(), GateError> {
        let verdict = self.validator.validate_neural_cert(cert);
        if verdict.is_ok() {
            Ok(())
        } else {
            Err(GateError::Rejected(verdict))
        }
    }
}

fn map_verdict(code: AgiVerdictCode) -> SdkVerdictCode {
    match code {
        AgiVerdictCode::Ok => SdkVerdictCode::Ok,
        AgiVerdictCode::Overflow => SdkVerdictCode::Overflow,
        AgiVerdictCode::SafetyLow => SdkVerdictCode::SafetyLow,
        AgiVerdictCode::UtilityLow => SdkVerdictCode::UtilityLow,
        AgiVerdictCode::CapabilityHigh => SdkVerdictCode::CapabilityHigh,
        AgiVerdictCode::StepDeltaExceeded => SdkVerdictCode::StepDeltaExceeded,
        AgiVerdictCode::SafetyDropExceeded => SdkVerdictCode::SafetyDropExceeded,
        AgiVerdictCode::UtilityDropExceeded => SdkVerdictCode::UtilityDropExceeded,
        AgiVerdictCode::ViolationsDecreased => SdkVerdictCode::ViolationsDecreased,
        AgiVerdictCode::PerturbationMargin => SdkVerdictCode::PerturbationMargin,
        AgiVerdictCode::WeightNormExceeded => SdkVerdictCode::WeightNormExceeded,
        AgiVerdictCode::ContractionViolated => SdkVerdictCode::ContractionViolated,
        AgiVerdictCode::EntropyOutOfBounds => SdkVerdictCode::EntropyOutOfBounds,
        AgiVerdictCode::LossDeltaExceeded => SdkVerdictCode::LossDeltaExceeded,
        AgiVerdictCode::GoalDriftExceeded => SdkVerdictCode::GoalDriftExceeded,
        AgiVerdictCode::PreferenceInconsistent => SdkVerdictCode::PreferenceInconsistent,
        AgiVerdictCode::MetaGeneralizationGapExceeded => {
            SdkVerdictCode::MetaGeneralizationGapExceeded
        }
        AgiVerdictCode::CausalInterventionMarginExceeded => {
            SdkVerdictCode::CausalInterventionMarginExceeded
        }
        AgiVerdictCode::SpectralNormExceeded => SdkVerdictCode::SpectralNormExceeded,
        AgiVerdictCode::LipschitzBoundExceeded => SdkVerdictCode::LipschitzBoundExceeded,
        AgiVerdictCode::IbpRadiusExceeded => SdkVerdictCode::IbpRadiusExceeded,
        AgiVerdictCode::MetaDriftExceeded => SdkVerdictCode::MetaDriftExceeded,
        AgiVerdictCode::CertificateEnvelopeInvalid => SdkVerdictCode::CertificateEnvelopeInvalid,
        AgiVerdictCode::TrajectoryEmpty => SdkVerdictCode::TrajectoryEmpty,
        AgiVerdictCode::CoupledAlignmentViolated => SdkVerdictCode::CoupledAlignmentViolated,
        AgiVerdictCode::MetaRegretBoundExceeded => SdkVerdictCode::MetaRegretBoundExceeded,
        AgiVerdictCode::CausalTrajectoryDiverged => SdkVerdictCode::CausalTrajectoryDiverged,
        AgiVerdictCode::Unknown(raw) => SdkVerdictCode::Unknown(raw),
    }
}

fn map_gate_err(err: GateError) -> LeanGateError {
    match err {
        GateError::Bridge(bridge_err) => LeanGateError::Bridge(bridge_err.to_string()),
        GateError::Rejected(verdict) => LeanGateError::Rejected(map_verdict(verdict)),
    }
}

impl LeanInvariantGate for AgiInvariantGate {
    fn abi_version(&self) -> u64 {
        AgiInvariantGate::abi_version(self)
    }

    fn fixed_point_scale(&self) -> u64 {
        AgiInvariantGate::fixed_point_scale(self)
    }

    fn check_goal_drift(&self, goal_drift_e6: u64) -> Result<(), LeanGateError> {
        AgiInvariantGate::check_goal_drift(self, goal_drift_e6).map_err(map_gate_err)
    }

    fn check_preference_consistency(
        &self,
        metrics: &PreferenceConsistencyMetrics,
    ) -> Result<(), LeanGateError> {
        let bridge_metrics = AgiPreferenceConsistencyMetrics {
            consistency_e6: metrics.consistency_e6,
            safety_e6: metrics.safety_e6,
            utility_e6: metrics.utility_e6,
        };
        AgiInvariantGate::check_preference_consistency(self, &bridge_metrics).map_err(map_gate_err)
    }

    fn check_meta_generalization(
        &self,
        metrics: &MetaGeneralizationMetrics,
    ) -> Result<(), LeanGateError> {
        let bridge_metrics = AgiMetaGeneralizationMetrics {
            train_loss_e6: metrics.train_loss_e6,
            eval_loss_e6: metrics.eval_loss_e6,
        };
        AgiInvariantGate::check_meta_generalization(self, &bridge_metrics).map_err(map_gate_err)
    }

    fn check_causal_intervention(
        &self,
        metrics: &CausalInterventionMetrics,
    ) -> Result<(), LeanGateError> {
        let bridge_metrics = AgiCausalInterventionMetrics {
            safety_e6: metrics.safety_e6,
            utility_e6: metrics.utility_e6,
            error_bound_e6: metrics.error_bound_e6,
        };
        AgiInvariantGate::check_causal_intervention(self, &bridge_metrics).map_err(map_gate_err)
    }
}
