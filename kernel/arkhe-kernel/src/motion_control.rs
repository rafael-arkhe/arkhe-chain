//! Contrato canônico e determinístico das 9 primitivas de controle de movimento
//! acopladas à `SafetyLayer`, ao `SafetyPlane` e ao loop proprioceptivo de `1 kHz`.
//!
//! Ordem normativa obrigatória no comando de junta:
//! `safety -> token -> execução`.
//!
//! Invariantes garantidas pelo contrato:
//! - Rejeição fail-closed de entradas, parâmetros ou saídas `NaN`/`±Inf`.
//! - Rejeição fail-closed de `dt <= 0` ou `joint_index >= DOF_COUNT` (`33`).
//! - Reutilização direta de [`SafetyLimits`], [`JointActuationCommand`], [`SafetyLayer`]
//!   e [`SafetyPlane`] de `arkhe-safety-core` (sem duplicação de limites).
//! - Saturação determinística de torque, velocidade, posição e jerk sem alocação
//!   de heap no hot path.

use arkhe_safety_core::{
    JointActuationCommand, SafetyCommand, SafetyDecision, SafetyLayer, SafetyLimits, SafetyPlane,
    SafetyRejection, WatchdogStage, DOF_COUNT,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Período nominal do loop proprioceptivo de controle a `1 kHz` em segundos (`0,001 s`).
pub const NOMINAL_CONTROL_DT_S: f64 = 0.001;

/// Orçamento máximo do ciclo de controle de `1 kHz` em nanossegundos (`1 ms`).
pub const CONTROL_LOOP_BUDGET_NS: u64 = 1_000_000;

/// Limite padrão conservador de jerk de junta em `rad/s³` para saturação determinística.
pub const DEFAULT_MAX_JERK_RADPS3: f64 = 250.0;

/// Catálogo canônico das 9 primitivas de controle de movimento pendentes acopladas ao kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MotionControlKind {
    Pid,
    CascadedLoops,
    Feedforward,
    GravityCompensation,
    InputShaping,
    PurePursuit,
    Lqr,
    Mpc,
    ImpedanceControl,
}

impl MotionControlKind {
    /// Lista ordenada e exaustiva das 9 primitivas canônicas.
    pub const ALL: [Self; 9] = [
        Self::Pid,
        Self::CascadedLoops,
        Self::Feedforward,
        Self::GravityCompensation,
        Self::InputShaping,
        Self::PurePursuit,
        Self::Lqr,
        Self::Mpc,
        Self::ImpedanceControl,
    ];

    /// Identificador canônico legível por máquina da primitiva.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pid => "PID",
            Self::CascadedLoops => "CASCADED_LOOPS",
            Self::Feedforward => "FEEDFORWARD",
            Self::GravityCompensation => "GRAVITY_COMPENSATION",
            Self::InputShaping => "INPUT_SHAPING",
            Self::PurePursuit => "PURE_PURSUIT",
            Self::Lqr => "LQR",
            Self::Mpc => "MPC",
            Self::ImpedanceControl => "IMPEDANCE_CONTROL",
        }
    }
}

/// Erros determinísticos e fail-closed do contrato de controle de movimento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MotionControlError {
    #[error("entrada não finita (NaN ou Inf) rejeitada em modo fail-closed")]
    NonFiniteInput,
    #[error("parâmetro de controlador não finito ou inválido rejeitado em modo fail-closed")]
    NonFiniteParameter,
    #[error("saída de controlador não finita (NaN ou Inf) rejeitada em modo fail-closed")]
    NonFiniteOutput,
    #[error("passo temporal dt inválido (esperado finito e > 0)")]
    InvalidDt,
    #[error("índice de junta fora da faixa válida de 33 DOF (joint_index={joint_index})")]
    InvalidJointIndex { joint_index: u8 },
    #[error("limites físicos de segurança inválidos (SafetyLimits ou max_jerk_radps3)")]
    InvalidSafetyLimits,
    #[error("horizonte ou configuração estrutural de trajetória inválida")]
    InvalidHorizon,
    #[error("comando rejeitado pelo SafetyPlane: {reason:?}")]
    SafetyPlaneRejected { reason: SafetyRejection },
    #[error("comando viola limites imutáveis da SafetyLayer na junta {joint_index}")]
    SafetyLayerLimitExceeded { joint_index: u8 },
}

/// Comando canônico emitido por uma primitiva de controle de movimento (zero alocação).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MotionControlCommand {
    pub kind: MotionControlKind,
    pub joint_index: u8,
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
    pub jerk_radps3: f64,
    pub saturated: bool,
}

impl MotionControlCommand {
    /// Verifica a invariante obrigatória de saída finita e índice de junta válido (`0..33`).
    #[inline]
    pub fn validate_finite(&self) -> Result<(), MotionControlError> {
        if usize::from(self.joint_index) >= DOF_COUNT {
            return Err(MotionControlError::InvalidJointIndex {
                joint_index: self.joint_index,
            });
        }
        if !self.torque_nm.is_finite()
            || !self.velocity_radps.is_finite()
            || !self.position_rad.is_finite()
            || !self.jerk_radps3.is_finite()
        {
            return Err(MotionControlError::NonFiniteOutput);
        }
        Ok(())
    }

    /// Aplica saturação determinística de torque, velocidade, posição e jerk com base nos
    /// limites imutáveis [`SafetyLimits`] e `max_jerk_radps3`.
    #[inline]
    pub fn saturate_deterministic(
        mut self,
        limits: SafetyLimits,
        max_jerk_radps3: f64,
    ) -> Result<Self, MotionControlError> {
        validate_safety_limits(limits, max_jerk_radps3)?;
        self.validate_finite()?;

        let clamped_torque = self
            .torque_nm
            .clamp(-limits.max_torque_nm(), limits.max_torque_nm());
        let clamped_velocity = self
            .velocity_radps
            .clamp(-limits.max_velocity_radps(), limits.max_velocity_radps());
        let clamped_position = self
            .position_rad
            .clamp(limits.min_position_rad(), limits.max_position_rad());
        let clamped_jerk = self.jerk_radps3.clamp(-max_jerk_radps3, max_jerk_radps3);

        let was_clamped = clamped_torque != self.torque_nm
            || clamped_velocity != self.velocity_radps
            || clamped_position != self.position_rad
            || clamped_jerk != self.jerk_radps3;

        self.torque_nm = clamped_torque;
        self.velocity_radps = clamped_velocity;
        self.position_rad = clamped_position;
        self.jerk_radps3 = clamped_jerk;
        self.saturated = self.saturated || was_clamped;
        Ok(self)
    }

    /// Converte o comando para [`JointActuationCommand`] após validação de saída finita.
    #[inline]
    pub fn to_joint_actuation_command(&self) -> Result<JointActuationCommand, MotionControlError> {
        self.validate_finite()?;
        Ok(JointActuationCommand {
            joint_index: self.joint_index,
            torque_nm: self.torque_nm,
            velocity_radps: self.velocity_radps,
            position_rad: self.position_rad,
        })
    }

    /// Converte o comando para [`SafetyCommand::Actuate`] para avaliação pelo [`SafetyPlane`].
    #[inline]
    pub fn to_safety_command(&self) -> Result<SafetyCommand, MotionControlError> {
        self.validate_finite()?;
        Ok(SafetyCommand::Actuate {
            joint_index: self.joint_index,
            torque_nm: self.torque_nm,
            velocity_radps: self.velocity_radps,
            position_rad: self.position_rad,
        })
    }

    /// Valida o comando contra os limites imutáveis por junta da [`SafetyLayer`].
    #[inline]
    pub fn verify_against_safety_layer(
        &self,
        safety_layer: &SafetyLayer,
    ) -> Result<JointActuationCommand, MotionControlError> {
        let joint_cmd = self.to_joint_actuation_command()?;
        let limits = safety_layer.joint_limits()[usize::from(self.joint_index)];
        if !limits.max_torque_nm().is_finite()
            || !limits.max_velocity_radps().is_finite()
            || !limits.min_position_rad().is_finite()
            || !limits.max_position_rad().is_finite()
        {
            return Err(MotionControlError::InvalidSafetyLimits);
        }
        if joint_cmd.torque_nm.abs() > limits.max_torque_nm()
            || joint_cmd.velocity_radps.abs() > limits.max_velocity_radps()
            || joint_cmd.position_rad < limits.min_position_rad()
            || joint_cmd.position_rad > limits.max_position_rad()
        {
            return Err(MotionControlError::SafetyLayerLimitExceeded {
                joint_index: self.joint_index,
            });
        }
        Ok(joint_cmd)
    }
}

/// Resultado verificado da cadeia `primitiva -> saturação -> SafetyLayer -> SafetyPlane`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VerifiedMotionOutput {
    pub command: MotionControlCommand,
    pub joint_command: JointActuationCommand,
    pub watchdog_stage: WatchdogStage,
    pub clamped: bool,
}

/// Valida os limites físicos de segurança e o limite de jerk em modo fail-closed.
#[inline]
pub fn validate_safety_limits(
    limits: SafetyLimits,
    max_jerk_radps3: f64,
) -> Result<(), MotionControlError> {
    if !limits.max_torque_nm().is_finite()
        || limits.max_torque_nm() < 0.0
        || !limits.max_velocity_radps().is_finite()
        || limits.max_velocity_radps() < 0.0
        || !limits.min_position_rad().is_finite()
        || !limits.max_position_rad().is_finite()
        || limits.min_position_rad() > limits.max_position_rad()
        || !max_jerk_radps3.is_finite()
        || max_jerk_radps3 <= 0.0
    {
        return Err(MotionControlError::InvalidSafetyLimits);
    }
    Ok(())
}

/// Valida `dt_s` para o loop determinístico em modo fail-closed.
#[inline]
pub fn validate_dt(dt_s: f64) -> Result<(), MotionControlError> {
    if !dt_s.is_finite() || dt_s <= 0.0 {
        return Err(MotionControlError::InvalidDt);
    }
    Ok(())
}

/// Trait canônico para todas as primitivas de controle de movimento no hot path de `1 kHz`.
///
/// Toda implementação deve:
/// 1. Executar sem alocações de heap em `step_raw`.
/// 2. Rejeitar entradas ou parâmetros não finitos em modo fail-closed.
/// 3. Passar obrigatoriamente por [`MotionController::step_safe`] antes de emitir
///    [`JointActuationCommand`] ao `AuthorizedActionExecutor` / `SafetyPlane`.
pub trait MotionController {
    type Input: Copy;

    /// Retorna o identificador canônico da primitiva.
    fn kind(&self) -> MotionControlKind;

    /// Retorna o índice da junta alvo (`0..DOF_COUNT`).
    fn joint_index(&self) -> u8;

    /// Reinicia o estado interno determinístico do controlador.
    fn reset(&mut self);

    /// Calcula um passo bruto determinístico (sem alocação de heap).
    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError>;

    /// Executa a cadeia normativa completa:
    /// validação de `joint_index`/`dt_s` -> cálculo bruto -> invariante de saída finita ->
    /// saturação determinística (torque/velocidade/posição/jerk) -> validação na `SafetyLayer` ->
    /// avaliação fail-closed no `SafetyPlane`.
    fn step_safe(
        &mut self,
        input: Self::Input,
        dt_s: f64,
        max_jerk_radps3: f64,
        safety_layer: &SafetyLayer,
        safety_plane: &mut SafetyPlane,
        elapsed_since_heartbeat_ms: u64,
    ) -> Result<VerifiedMotionOutput, MotionControlError> {
        let joint_index = self.joint_index();
        if usize::from(joint_index) >= DOF_COUNT {
            return Err(MotionControlError::InvalidJointIndex { joint_index });
        }
        validate_dt(dt_s)?;

        let limits = safety_layer.joint_limits()[usize::from(joint_index)];
        validate_safety_limits(limits, max_jerk_radps3)?;

        let raw = self.step_raw(input, dt_s)?;
        if raw.joint_index != joint_index {
            return Err(MotionControlError::InvalidJointIndex {
                joint_index: raw.joint_index,
            });
        }
        raw.validate_finite()?;

        let saturated_cmd = raw.saturate_deterministic(limits, max_jerk_radps3)?;
        let _layer_checked = saturated_cmd.verify_against_safety_layer(safety_layer)?;

        let decision = safety_plane.evaluate_command(
            saturated_cmd.to_safety_command()?,
            elapsed_since_heartbeat_ms,
        );
        match decision {
            SafetyDecision::Clamped {
                torque_nm,
                velocity_radps,
                position_rad,
                stage,
            } => {
                let plane_clamped = torque_nm != saturated_cmd.torque_nm
                    || velocity_radps != saturated_cmd.velocity_radps
                    || position_rad != saturated_cmd.position_rad;
                let final_cmd = MotionControlCommand {
                    kind: self.kind(),
                    joint_index,
                    torque_nm,
                    velocity_radps,
                    position_rad,
                    jerk_radps3: saturated_cmd.jerk_radps3,
                    saturated: saturated_cmd.saturated || plane_clamped,
                };
                final_cmd.validate_finite()?;
                let joint_command = final_cmd.verify_against_safety_layer(safety_layer)?;
                Ok(VerifiedMotionOutput {
                    command: final_cmd,
                    joint_command,
                    watchdog_stage: stage,
                    clamped: final_cmd.saturated,
                })
            }
            SafetyDecision::Rejected { reason, .. } => {
                Err(MotionControlError::SafetyPlaneRejected { reason })
            }
            SafetyDecision::HeartbeatAck { .. } => Err(MotionControlError::SafetyPlaneRejected {
                reason: SafetyRejection::NonFiniteCommand,
            }),
        }
    }
}
