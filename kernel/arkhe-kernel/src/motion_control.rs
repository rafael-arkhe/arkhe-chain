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

// ---------------------------------------------------------------------------
// Auxiliares determinísticos em pilha (zero alocação no hot path)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct JerkTracker {
    prev_velocity_radps: f64,
    prev_accel_radps2: f64,
    initialized: bool,
}

impl JerkTracker {
    #[inline]
    const fn new() -> Self {
        Self {
            prev_velocity_radps: 0.0,
            prev_accel_radps2: 0.0,
            initialized: false,
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.prev_velocity_radps = 0.0;
        self.prev_accel_radps2 = 0.0;
        self.initialized = false;
    }

    #[inline]
    fn update(&mut self, velocity_radps: f64, dt_s: f64) -> Result<f64, MotionControlError> {
        if !velocity_radps.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }
        if !self.initialized {
            self.prev_velocity_radps = velocity_radps;
            self.prev_accel_radps2 = 0.0;
            self.initialized = true;
            return Ok(0.0);
        }
        let accel = (velocity_radps - self.prev_velocity_radps) / dt_s;
        let jerk = (accel - self.prev_accel_radps2) / dt_s;
        if !accel.is_finite() || !jerk.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }
        self.prev_velocity_radps = velocity_radps;
        self.prev_accel_radps2 = accel;
        Ok(jerk)
    }
}

#[inline]
fn check_joint_index(joint_index: u8) -> Result<(), MotionControlError> {
    if usize::from(joint_index) >= DOF_COUNT {
        return Err(MotionControlError::InvalidJointIndex { joint_index });
    }
    Ok(())
}

#[inline]
fn check_non_negative_param(value: f64) -> Result<(), MotionControlError> {
    if !value.is_finite() || value < 0.0 {
        return Err(MotionControlError::NonFiniteParameter);
    }
    Ok(())
}

#[inline]
fn check_positive_param(value: f64) -> Result<(), MotionControlError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(MotionControlError::NonFiniteParameter);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. PID (Proporcional-Integral-Derivativo com anti-windup determinístico)
// ---------------------------------------------------------------------------

/// Entrada determinística do controlador PID de junta.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PidInput {
    pub target_position_rad: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador PID determinístico com anti-windup em pilha.
#[derive(Debug, Clone, Copy)]
pub struct PidController {
    joint_index: u8,
    kp: f64,
    ki: f64,
    kd: f64,
    integral_limit: f64,
    integral_accum: f64,
    prev_error: f64,
    has_prev_error: bool,
    jerk_tracker: JerkTracker,
}

impl PidController {
    pub fn new(
        joint_index: u8,
        kp: f64,
        ki: f64,
        kd: f64,
        integral_limit: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(kp)?;
        check_non_negative_param(ki)?;
        check_non_negative_param(kd)?;
        check_non_negative_param(integral_limit)?;
        Ok(Self {
            joint_index,
            kp,
            ki,
            kd,
            integral_limit,
            integral_accum: 0.0,
            prev_error: 0.0,
            has_prev_error: false,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for PidController {
    type Input = PidInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::Pid
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.integral_accum = 0.0;
        self.prev_error = 0.0;
        self.has_prev_error = false;
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let error = input.target_position_rad - input.measured_position_rad;
        let next_integral =
            (self.integral_accum + error * dt_s).clamp(-self.integral_limit, self.integral_limit);
        let derivative = if self.has_prev_error {
            (error - self.prev_error) / dt_s
        } else {
            0.0
        };
        let torque_nm = self.kp * error + self.ki * next_integral + self.kd * derivative;
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.measured_velocity_radps, dt_s)?;
        self.integral_accum = next_integral;
        self.prev_error = error;
        self.has_prev_error = true;

        Ok(MotionControlCommand {
            kind: MotionControlKind::Pid,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.measured_velocity_radps,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. Cascaded Loops (Malha externa de posição -> malha interna de velocidade)
// ---------------------------------------------------------------------------

/// Entrada determinística do controlador em cascata posição-velocidade.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CascadedLoopInput {
    pub target_position_rad: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador em cascata (malha externa P de posição + malha interna PI de velocidade).
#[derive(Debug, Clone, Copy)]
pub struct CascadedLoopController {
    joint_index: u8,
    kp_position: f64,
    max_outer_velocity_radps: f64,
    kp_velocity: f64,
    ki_velocity: f64,
    vel_integral_limit: f64,
    vel_integral_accum: f64,
    jerk_tracker: JerkTracker,
}

impl CascadedLoopController {
    pub fn new(
        joint_index: u8,
        kp_position: f64,
        max_outer_velocity_radps: f64,
        kp_velocity: f64,
        ki_velocity: f64,
        vel_integral_limit: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(kp_position)?;
        check_positive_param(max_outer_velocity_radps)?;
        check_non_negative_param(kp_velocity)?;
        check_non_negative_param(ki_velocity)?;
        check_non_negative_param(vel_integral_limit)?;
        Ok(Self {
            joint_index,
            kp_position,
            max_outer_velocity_radps,
            kp_velocity,
            ki_velocity,
            vel_integral_limit,
            vel_integral_accum: 0.0,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for CascadedLoopController {
    type Input = CascadedLoopInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::CascadedLoops
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.vel_integral_accum = 0.0;
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let pos_error = input.target_position_rad - input.measured_position_rad;
        let raw_vel_ref = self.kp_position * pos_error;
        let vel_ref = raw_vel_ref.clamp(
            -self.max_outer_velocity_radps,
            self.max_outer_velocity_radps,
        );
        let outer_saturated = vel_ref != raw_vel_ref;

        let vel_error = vel_ref - input.measured_velocity_radps;
        let next_integral = (self.vel_integral_accum + vel_error * dt_s)
            .clamp(-self.vel_integral_limit, self.vel_integral_limit);
        let torque_nm = self.kp_velocity * vel_error + self.ki_velocity * next_integral;
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self.jerk_tracker.update(vel_ref, dt_s)?;
        self.vel_integral_accum = next_integral;

        Ok(MotionControlCommand {
            kind: MotionControlKind::CascadedLoops,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: vel_ref,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: outer_saturated,
        })
    }
}

// ---------------------------------------------------------------------------
// 3. Feedforward (Dinâmica inversa inercial + atrito viscoso/Coulomb + trim)
// ---------------------------------------------------------------------------

/// Entrada determinística do controlador de feedforward dinâmico.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FeedforwardInput {
    pub target_position_rad: f64,
    pub target_velocity_radps: f64,
    pub target_acceleration_radps2: f64,
    pub measured_position_rad: f64,
}

/// Controlador de feedforward baseado em dinâmica inversa de junta.
#[derive(Debug, Clone, Copy)]
pub struct FeedforwardController {
    joint_index: u8,
    inertia_kgm2: f64,
    viscous_damping_nms: f64,
    coulomb_friction_nm: f64,
    kp_trim: f64,
    jerk_tracker: JerkTracker,
}

impl FeedforwardController {
    pub fn new(
        joint_index: u8,
        inertia_kgm2: f64,
        viscous_damping_nms: f64,
        coulomb_friction_nm: f64,
        kp_trim: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(inertia_kgm2)?;
        check_non_negative_param(viscous_damping_nms)?;
        check_non_negative_param(coulomb_friction_nm)?;
        check_non_negative_param(kp_trim)?;
        Ok(Self {
            joint_index,
            inertia_kgm2,
            viscous_damping_nms,
            coulomb_friction_nm,
            kp_trim,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for FeedforwardController {
    type Input = FeedforwardInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::Feedforward
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.target_velocity_radps.is_finite()
            || !input.target_acceleration_radps2.is_finite()
            || !input.measured_position_rad.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let coulomb_sign = if input.target_velocity_radps > 1e-6 {
            1.0
        } else if input.target_velocity_radps < -1e-6 {
            -1.0
        } else {
            0.0
        };
        let tau_ff = self.inertia_kgm2 * input.target_acceleration_radps2
            + self.viscous_damping_nms * input.target_velocity_radps
            + self.coulomb_friction_nm * coulomb_sign;
        let tau_trim = self.kp_trim * (input.target_position_rad - input.measured_position_rad);
        let torque_nm = tau_ff + tau_trim;
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.target_velocity_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::Feedforward,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.target_velocity_radps,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 4. Gravity Compensation (Compensação gravitacional analítica de elo)
// ---------------------------------------------------------------------------

/// Aceleração gravitacional padrão em `m/s²`.
pub const STANDARD_GRAVITY_MPS2: f64 = 9.80665;

/// Entrada determinística do controlador de compensação gravitacional.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GravityCompensationInput {
    pub target_position_rad: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador determinístico de compensação gravitacional com amortecimento de manutenção.
#[derive(Debug, Clone, Copy)]
pub struct GravityCompensationController {
    joint_index: u8,
    mass_kg: f64,
    com_length_m: f64,
    gravity_mps2: f64,
    zero_angle_offset_rad: f64,
    kp_hold: f64,
    kd_hold: f64,
    jerk_tracker: JerkTracker,
}

impl GravityCompensationController {
    pub fn new(
        joint_index: u8,
        mass_kg: f64,
        com_length_m: f64,
        gravity_mps2: f64,
        zero_angle_offset_rad: f64,
        kp_hold: f64,
        kd_hold: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(mass_kg)?;
        check_non_negative_param(com_length_m)?;
        check_non_negative_param(gravity_mps2)?;
        if !zero_angle_offset_rad.is_finite() {
            return Err(MotionControlError::NonFiniteParameter);
        }
        check_non_negative_param(kp_hold)?;
        check_non_negative_param(kd_hold)?;
        Ok(Self {
            joint_index,
            mass_kg,
            com_length_m,
            gravity_mps2,
            zero_angle_offset_rad,
            kp_hold,
            kd_hold,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for GravityCompensationController {
    type Input = GravityCompensationInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::GravityCompensation
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let tau_gravity = self.mass_kg
            * self.gravity_mps2
            * self.com_length_m
            * (input.measured_position_rad + self.zero_angle_offset_rad).sin();
        let tau_hold = self.kp_hold * (input.target_position_rad - input.measured_position_rad)
            - self.kd_hold * input.measured_velocity_radps;
        let torque_nm = tau_gravity + tau_hold;
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.measured_velocity_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::GravityCompensation,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.measured_velocity_radps,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 5. Input Shaping (Zero-Vibration ZV 2-impulsos com ring buffer em pilha)
// ---------------------------------------------------------------------------

/// Capacidade fixa do buffer circular em pilha para `InputShapingController` (zero alocação).
pub const INPUT_SHAPING_RING_CAPACITY: usize = 256;

/// Entrada determinística do controlador com modelagem de entrada (ZV Input Shaping).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputShapingInput {
    pub raw_target_position_rad: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador Zero-Vibration (ZV) Input Shaping com ring buffer fixo em pilha.
#[derive(Debug, Clone, Copy)]
pub struct InputShapingController {
    joint_index: u8,
    a1: f64,
    a2: f64,
    delay_ticks: usize,
    kp: f64,
    kd: f64,
    ring: [f64; INPUT_SHAPING_RING_CAPACITY],
    cursor: usize,
    initialized: bool,
    jerk_tracker: JerkTracker,
}

impl InputShapingController {
    /// Constrói um shaper ZV de 2 impulsos para frequência natural `natural_freq_hz` e razão de
    /// amortecimento `damping_ratio` em `[0.0, 0.999]`, discretizado em `dt_s`.
    pub fn new(
        joint_index: u8,
        natural_freq_hz: f64,
        damping_ratio: f64,
        dt_s: f64,
        kp: f64,
        kd: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_positive_param(natural_freq_hz)?;
        validate_dt(dt_s)?;
        if !damping_ratio.is_finite() || !(0.0..0.999).contains(&damping_ratio) {
            return Err(MotionControlError::NonFiniteParameter);
        }
        check_non_negative_param(kp)?;
        check_non_negative_param(kd)?;

        let damped_factor = (1.0 - damping_ratio * damping_ratio).sqrt();
        let k = (-damping_ratio * core::f64::consts::PI / damped_factor).exp();
        let a1 = 1.0 / (1.0 + k);
        let a2 = k / (1.0 + k);
        let half_period_s = 0.5 / (natural_freq_hz * damped_factor);
        let raw_ticks = (half_period_s / dt_s).round();
        if !raw_ticks.is_finite() || raw_ticks < 1.0 {
            return Err(MotionControlError::InvalidHorizon);
        }
        let delay_ticks = (raw_ticks as usize).clamp(1, INPUT_SHAPING_RING_CAPACITY - 1);

        Ok(Self {
            joint_index,
            a1,
            a2,
            delay_ticks,
            kp,
            kd,
            ring: [0.0; INPUT_SHAPING_RING_CAPACITY],
            cursor: 0,
            initialized: false,
            jerk_tracker: JerkTracker::new(),
        })
    }

    #[inline]
    pub const fn impulse_weights(&self) -> (f64, f64) {
        (self.a1, self.a2)
    }

    #[inline]
    pub const fn delay_ticks(&self) -> usize {
        self.delay_ticks
    }
}

impl MotionController for InputShapingController {
    type Input = InputShapingInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::InputShaping
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.ring = [0.0; INPUT_SHAPING_RING_CAPACITY];
        self.cursor = 0;
        self.initialized = false;
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.raw_target_position_rad.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        if !self.initialized {
            self.ring = [input.measured_position_rad; INPUT_SHAPING_RING_CAPACITY];
            self.initialized = true;
        }

        let delayed_idx = (self.cursor + INPUT_SHAPING_RING_CAPACITY - self.delay_ticks)
            % INPUT_SHAPING_RING_CAPACITY;
        let delayed_ref = self.ring[delayed_idx];
        self.ring[self.cursor] = input.raw_target_position_rad;
        self.cursor = (self.cursor + 1) % INPUT_SHAPING_RING_CAPACITY;

        let shaped_target = self.a1 * input.raw_target_position_rad + self.a2 * delayed_ref;
        let torque_nm = self.kp * (shaped_target - input.measured_position_rad)
            - self.kd * input.measured_velocity_radps;
        if !shaped_target.is_finite() || !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.measured_velocity_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::InputShaping,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.measured_velocity_radps,
            position_rad: shaped_target,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 6. Pure Pursuit (Rastreamento geométrico de trajetória em pilha)
// ---------------------------------------------------------------------------

/// Número máximo de waypoints em pilha para [`PurePursuitController`] (zero alocação).
pub const MAX_PURE_PURSUIT_WAYPOINTS: usize = 32;

/// Ponto 2D de trajetória em metros.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Waypoint2D {
    pub x_m: f64,
    pub y_m: f64,
}

/// Entrada determinística do controlador geométrico Pure Pursuit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PurePursuitInput {
    pub x_m: f64,
    pub y_m: f64,
    pub heading_rad: f64,
    pub forward_velocity_mps: f64,
    pub measured_steer_rad: f64,
    pub measured_steer_rate_radps: f64,
}

/// Controlador Pure Pursuit determinístico com tabela de waypoints fixa em pilha.
#[derive(Debug, Clone, Copy)]
pub struct PurePursuitController {
    joint_index: u8,
    waypoints: [Waypoint2D; MAX_PURE_PURSUIT_WAYPOINTS],
    waypoint_count: usize,
    lookahead_m: f64,
    wheelbase_m: f64,
    kp_steer: f64,
    kd_steer: f64,
    jerk_tracker: JerkTracker,
}

impl PurePursuitController {
    pub fn new(
        joint_index: u8,
        path: &[Waypoint2D],
        lookahead_m: f64,
        wheelbase_m: f64,
        kp_steer: f64,
        kd_steer: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        if path.is_empty() || path.len() > MAX_PURE_PURSUIT_WAYPOINTS {
            return Err(MotionControlError::InvalidHorizon);
        }
        check_positive_param(lookahead_m)?;
        check_positive_param(wheelbase_m)?;
        check_non_negative_param(kp_steer)?;
        check_non_negative_param(kd_steer)?;

        let mut waypoints = [Waypoint2D::default(); MAX_PURE_PURSUIT_WAYPOINTS];
        for (idx, wp) in path.iter().enumerate() {
            if !wp.x_m.is_finite() || !wp.y_m.is_finite() {
                return Err(MotionControlError::NonFiniteParameter);
            }
            waypoints[idx] = *wp;
        }

        Ok(Self {
            joint_index,
            waypoints,
            waypoint_count: path.len(),
            lookahead_m,
            wheelbase_m,
            kp_steer,
            kd_steer,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for PurePursuitController {
    type Input = PurePursuitInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::PurePursuit
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.x_m.is_finite()
            || !input.y_m.is_finite()
            || !input.heading_rad.is_finite()
            || !input.forward_velocity_mps.is_finite()
            || !input.measured_steer_rad.is_finite()
            || !input.measured_steer_rate_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        // Seleciona o primeiro waypoint cuja distância seja >= lookahead_m (fallback: último).
        let mut target = self.waypoints[self.waypoint_count - 1];
        for wp in &self.waypoints[..self.waypoint_count] {
            let dx = wp.x_m - input.x_m;
            let dy = wp.y_m - input.y_m;
            if dx.hypot(dy) >= self.lookahead_m {
                target = *wp;
                break;
            }
        }

        let dx = target.x_m - input.x_m;
        let dy = target.y_m - input.y_m;
        let cos_h = input.heading_rad.cos();
        let sin_h = input.heading_rad.sin();
        let y_local = -sin_h * dx + cos_h * dy;
        let dist_sq = (dx * dx + dy * dy).max(self.lookahead_m * self.lookahead_m);

        let curvature = 2.0 * y_local / dist_sq;
        let target_steer_rad = (self.wheelbase_m * curvature).atan();
        let target_yaw_rate_radps = input.forward_velocity_mps * curvature;
        let torque_nm = self.kp_steer * (target_steer_rad - input.measured_steer_rad)
            + self.kd_steer * (target_yaw_rate_radps - input.measured_steer_rate_radps);

        if !target_steer_rad.is_finite()
            || !target_yaw_rate_radps.is_finite()
            || !torque_nm.is_finite()
        {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self.jerk_tracker.update(target_yaw_rate_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::PurePursuit,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: target_yaw_rate_radps,
            position_rad: target_steer_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 7. LQR (Regulador Linear Quadrático discreto 2 estados em pilha)
// ---------------------------------------------------------------------------

/// Entrada determinística do controlador LQR de junta (`[posição, velocidade]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LqrInput {
    pub target_position_rad: f64,
    pub target_velocity_radps: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador LQR determinístico com realimentação de estado completa `u = -K * (x - x_ref)`.
#[derive(Debug, Clone, Copy)]
pub struct LqrController {
    joint_index: u8,
    k_pos: f64,
    k_vel: f64,
    jerk_tracker: JerkTracker,
}

impl LqrController {
    pub fn new(joint_index: u8, k_pos: f64, k_vel: f64) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(k_pos)?;
        check_non_negative_param(k_vel)?;
        Ok(Self {
            joint_index,
            k_pos,
            k_vel,
            jerk_tracker: JerkTracker::new(),
        })
    }

    /// Calcula o ganho ótimo `K = [k_pos, k_vel]` resolvendo a equação algébrica de Riccati
    /// discreta (DARE) 2x2 em pilha para uma junta de inércia `inertia_kgm2` e amortecimento
    /// `damping_nms`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_discrete_riccati(
        joint_index: u8,
        inertia_kgm2: f64,
        damping_nms: f64,
        dt_s: f64,
        q_pos: f64,
        q_vel: f64,
        r_u: f64,
        iterations: usize,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_positive_param(inertia_kgm2)?;
        check_non_negative_param(damping_nms)?;
        validate_dt(dt_s)?;
        check_positive_param(q_pos)?;
        check_non_negative_param(q_vel)?;
        check_positive_param(r_u)?;
        if iterations == 0 {
            return Err(MotionControlError::InvalidHorizon);
        }

        // Modelo discreto de Euler:
        // A = [[1, dt], [0, 1 - dt * b / I]], B = [0, dt / I]^T
        let a00 = 1.0;
        let a01 = dt_s;
        let a11 = 1.0 - dt_s * damping_nms / inertia_kgm2;
        let b1 = dt_s / inertia_kgm2;

        let mut p00 = q_pos;
        let mut p01 = 0.0;
        let mut p11 = q_vel;

        for _ in 0..iterations {
            // B^T P B + R (escalar)
            let denom = r_u + b1 * b1 * p11;
            if !denom.is_finite() || denom <= 0.0 {
                return Err(MotionControlError::NonFiniteOutput);
            }
            // K = (R + B^T P B)^-1 B^T P A
            let k0 = (b1 * p01 * a00) / denom;
            let k1 = (b1 * (p01 * a01 + p11 * a11)) / denom;

            // A_cl = A - B K
            let acl00 = a00;
            let acl01 = a01;
            let acl10 = -b1 * k0;
            let acl11 = a11 - b1 * k1;

            // P_next = Q + K^T R K + A_cl^T P A_cl (forma de Joseph simétrica)
            let pa00 = p00 * acl00 + p01 * acl10;
            let pa01 = p00 * acl01 + p01 * acl11;
            let pa10 = p01 * acl00 + p11 * acl10;
            let pa11 = p01 * acl01 + p11 * acl11;

            let next_p00 = q_pos + r_u * k0 * k0 + acl00 * pa00 + acl10 * pa10;
            let next_p01 = r_u * k0 * k1 + acl00 * pa01 + acl10 * pa11;
            let next_p11 = q_vel + r_u * k1 * k1 + acl01 * pa01 + acl11 * pa11;

            if !next_p00.is_finite() || !next_p01.is_finite() || !next_p11.is_finite() {
                return Err(MotionControlError::NonFiniteOutput);
            }
            p00 = next_p00;
            p01 = next_p01;
            p11 = next_p11;
        }

        let denom = r_u + b1 * b1 * p11;
        let k_pos = (b1 * p01 * a00) / denom;
        let k_vel = (b1 * (p01 * a01 + p11 * a11)) / denom;
        Self::new(joint_index, k_pos, k_vel)
    }

    #[inline]
    pub const fn gains(&self) -> (f64, f64) {
        (self.k_pos, self.k_vel)
    }
}

impl MotionController for LqrController {
    type Input = LqrInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::Lqr
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.target_velocity_radps.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let e_pos = input.measured_position_rad - input.target_position_rad;
        let e_vel = input.measured_velocity_radps - input.target_velocity_radps;
        let torque_nm = -(self.k_pos * e_pos + self.k_vel * e_vel);
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.measured_velocity_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::Lqr,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.measured_velocity_radps,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 8. MPC (Controle Preditivo em Horizonte Recedente com restrições em pilha)
// ---------------------------------------------------------------------------

/// Horizonte máximo determinístico em pilha para [`MpcController`] (zero alocação).
pub const MAX_MPC_HORIZON: usize = 8;

/// Entrada determinística do controlador preditivo MPC.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MpcInput {
    pub target_position_rad: f64,
    pub target_velocity_radps: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
}

/// Controlador MPC quadrático de horizonte recedente sem alocação de heap no hot path.
#[derive(Debug, Clone, Copy)]
pub struct MpcController {
    joint_index: u8,
    horizon: usize,
    inertia_kgm2: f64,
    damping_nms: f64,
    q_pos: f64,
    q_vel: f64,
    r_u: f64,
    r_du: f64,
    u_limit_nm: f64,
    du_limit_nm: f64,
    prev_u_nm: f64,
    warm_plan: [f64; MAX_MPC_HORIZON],
    jerk_tracker: JerkTracker,
}

impl MpcController {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        joint_index: u8,
        horizon: usize,
        inertia_kgm2: f64,
        damping_nms: f64,
        q_pos: f64,
        q_vel: f64,
        r_u: f64,
        r_du: f64,
        u_limit_nm: f64,
        du_limit_nm: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        if horizon == 0 || horizon > MAX_MPC_HORIZON {
            return Err(MotionControlError::InvalidHorizon);
        }
        check_positive_param(inertia_kgm2)?;
        check_non_negative_param(damping_nms)?;
        check_positive_param(q_pos)?;
        check_non_negative_param(q_vel)?;
        check_positive_param(r_u)?;
        check_non_negative_param(r_du)?;
        check_positive_param(u_limit_nm)?;
        check_positive_param(du_limit_nm)?;
        Ok(Self {
            joint_index,
            horizon,
            inertia_kgm2,
            damping_nms,
            q_pos,
            q_vel,
            r_u,
            r_du,
            u_limit_nm,
            du_limit_nm,
            prev_u_nm: 0.0,
            warm_plan: [0.0; MAX_MPC_HORIZON],
            jerk_tracker: JerkTracker::new(),
        })
    }

    #[inline]
    pub const fn horizon(&self) -> usize {
        self.horizon
    }
}

impl MotionController for MpcController {
    type Input = MpcInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::Mpc
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.prev_u_nm = 0.0;
        self.warm_plan = [0.0; MAX_MPC_HORIZON];
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.target_velocity_radps.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let h = self.horizon;
        let b1 = dt_s / self.inertia_kgm2;
        let a11 = 1.0 - dt_s * self.damping_nms / self.inertia_kgm2;

        // Warm-start deslocando o plano anterior em 1 passo (horizonte recedente).
        let mut u = [0.0f64; MAX_MPC_HORIZON];
        for k in 0..h {
            u[k] = if k + 1 < h {
                self.warm_plan[k + 1]
            } else {
                self.warm_plan[h - 1]
            };
        }

        // Passo determinístico de gradiente projetado em pilha (16 iterações fixas).
        let lipschitz = (self.r_u
            + 2.0 * self.r_du
            + (h as f64) * b1 * b1 * (self.q_vel + (h as f64) * dt_s * dt_s * self.q_pos))
            .max(1e-6);
        let step_size = 0.5 / lipschitz;

        let mut pos_traj = [0.0f64; MAX_MPC_HORIZON + 1];
        let mut vel_traj = [0.0f64; MAX_MPC_HORIZON + 1];

        for _ in 0..16 {
            pos_traj[0] = input.measured_position_rad;
            vel_traj[0] = input.measured_velocity_radps;
            for k in 0..h {
                pos_traj[k + 1] = pos_traj[k] + dt_s * vel_traj[k];
                vel_traj[k + 1] = a11 * vel_traj[k] + b1 * u[k];
            }

            // Adjunto reverso (backpropagation exata no horizonte finito H).
            let mut lam_p = 0.0f64;
            let mut lam_v = 0.0f64;
            let mut grad = [0.0f64; MAX_MPC_HORIZON];
            for k in (0..h).rev() {
                lam_p += 2.0 * self.q_pos * (pos_traj[k + 1] - input.target_position_rad);
                lam_v += 2.0 * self.q_vel * (vel_traj[k + 1] - input.target_velocity_radps);

                let u_prev = if k == 0 { self.prev_u_nm } else { u[k - 1] };
                let du_term = 2.0 * self.r_du * (u[k] - u_prev)
                    - if k + 1 < h {
                        2.0 * self.r_du * (u[k + 1] - u[k])
                    } else {
                        0.0
                    };
                grad[k] = 2.0 * self.r_u * u[k] + du_term + b1 * lam_v;

                let next_lam_v = dt_s * lam_p + a11 * lam_v;
                lam_v = next_lam_v;
            }

            // Atualização + projeção determinística nas restrições de torque e taxa de variação.
            for k in 0..h {
                let u_prev = if k == 0 { self.prev_u_nm } else { u[k - 1] };
                let candidate = u[k] - step_size * grad[k];
                let rate_bounded =
                    candidate.clamp(u_prev - self.du_limit_nm, u_prev + self.du_limit_nm);
                u[k] = rate_bounded.clamp(-self.u_limit_nm, self.u_limit_nm);
            }
        }

        let u0 = u[0];
        let next_vel = a11 * input.measured_velocity_radps + b1 * u0;
        let next_pos = input.measured_position_rad + dt_s * input.measured_velocity_radps;
        if !u0.is_finite() || !next_vel.is_finite() || !next_pos.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self.jerk_tracker.update(next_vel, dt_s)?;
        self.prev_u_nm = u0;
        self.warm_plan = u;

        Ok(MotionControlCommand {
            kind: MotionControlKind::Mpc,
            joint_index: self.joint_index,
            torque_nm: u0,
            velocity_radps: next_vel,
            position_rad: next_pos,
            jerk_radps3,
            saturated: u0.abs() >= self.u_limit_nm,
        })
    }
}

// ---------------------------------------------------------------------------
// 9. Impedance Control (Controle de impedância mecânica complacente)
// ---------------------------------------------------------------------------

/// Entrada determinística do controlador de impedância mecânica.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ImpedanceInput {
    pub target_position_rad: f64,
    pub target_velocity_radps: f64,
    pub target_acceleration_radps2: f64,
    pub measured_position_rad: f64,
    pub measured_velocity_radps: f64,
    pub measured_acceleration_radps2: f64,
    pub external_torque_nm: f64,
}

/// Controlador de impedância determinístico (`M_v * e_ddot + B_d * e_dot + K_p * e - alpha * tau_ext`).
#[derive(Debug, Clone, Copy)]
pub struct ImpedanceController {
    joint_index: u8,
    stiffness_nm_per_rad: f64,
    damping_nms_per_rad: f64,
    virtual_inertia_kgm2: f64,
    external_torque_compliance_gain: f64,
    jerk_tracker: JerkTracker,
}

impl ImpedanceController {
    pub fn new(
        joint_index: u8,
        stiffness_nm_per_rad: f64,
        damping_nms_per_rad: f64,
        virtual_inertia_kgm2: f64,
        external_torque_compliance_gain: f64,
    ) -> Result<Self, MotionControlError> {
        check_joint_index(joint_index)?;
        check_non_negative_param(stiffness_nm_per_rad)?;
        check_non_negative_param(damping_nms_per_rad)?;
        check_non_negative_param(virtual_inertia_kgm2)?;
        check_non_negative_param(external_torque_compliance_gain)?;
        Ok(Self {
            joint_index,
            stiffness_nm_per_rad,
            damping_nms_per_rad,
            virtual_inertia_kgm2,
            external_torque_compliance_gain,
            jerk_tracker: JerkTracker::new(),
        })
    }
}

impl MotionController for ImpedanceController {
    type Input = ImpedanceInput;

    #[inline]
    fn kind(&self) -> MotionControlKind {
        MotionControlKind::ImpedanceControl
    }

    #[inline]
    fn joint_index(&self) -> u8 {
        self.joint_index
    }

    fn reset(&mut self) {
        self.jerk_tracker.reset();
    }

    fn step_raw(
        &mut self,
        input: Self::Input,
        dt_s: f64,
    ) -> Result<MotionControlCommand, MotionControlError> {
        validate_dt(dt_s)?;
        if !input.target_position_rad.is_finite()
            || !input.target_velocity_radps.is_finite()
            || !input.target_acceleration_radps2.is_finite()
            || !input.measured_position_rad.is_finite()
            || !input.measured_velocity_radps.is_finite()
            || !input.measured_acceleration_radps2.is_finite()
            || !input.external_torque_nm.is_finite()
        {
            return Err(MotionControlError::NonFiniteInput);
        }

        let pos_err = input.target_position_rad - input.measured_position_rad;
        let vel_err = input.target_velocity_radps - input.measured_velocity_radps;
        let acc_err = input.target_acceleration_radps2 - input.measured_acceleration_radps2;
        let torque_nm = self.stiffness_nm_per_rad * pos_err
            + self.damping_nms_per_rad * vel_err
            + self.virtual_inertia_kgm2 * acc_err
            - self.external_torque_compliance_gain * input.external_torque_nm;
        if !torque_nm.is_finite() {
            return Err(MotionControlError::NonFiniteOutput);
        }

        let jerk_radps3 = self
            .jerk_tracker
            .update(input.measured_velocity_radps, dt_s)?;
        Ok(MotionControlCommand {
            kind: MotionControlKind::ImpedanceControl,
            joint_index: self.joint_index,
            torque_nm,
            velocity_radps: input.measured_velocity_radps,
            position_rad: input.target_position_rad,
            jerk_radps3,
            saturated: false,
        })
    }
}
