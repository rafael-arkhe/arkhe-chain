//! Harness executável de simulação física Sim-to-Real de 33 DOF acoplado ao
//! [`arkhe_safety_core::SafetyPlane33Dof`] e ao [`crate::actuators::ActuatorMap`].
//!
//! Arquitetura em duas camadas:
//! - [`PhysicsBackend33Dof`]: contrato para integradores físicos 33-DOF, implementado por
//!   [`Deterministic33DofBackend`] (Rust puro determinístico, 100% executável em CI) e por
//!   `MujocoMjcfBackend` (atrás da feature `mujoco-bridge`, consumindo
//!   `docs/humanoid/models/humanoid_33dof.mjcf` via `scripts/sim_mujoco_hil.py`).
//! - [`SimToRealHarness`]: acopla [`SafetyPlane33Dof`] diretamente à frente do backend
//!   físico (`safety -> execution`), garantindo clamps pré-PWM, watchdog hierárquico
//!   (`10 ms / 500 ms / 2000 ms`), precedência irrevogável de E-stop e auditoria do
//!   orçamento de latência `p99 <= 1 ms` por tick de 1 kHz.

use crate::actuators::{ActuatorMap, JointId, DOF_COUNT};
use crate::safety_mcu::safety_limits_from_actuator_map;
use arkhe_safety_core::{
    ClampedJointCommand, JointActuationCommand, SafetyCommand, SafetyPlane33Dof, SafetyRejection,
    WatchdogStage,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use thiserror::Error;

/// Passo temporal nominal do loop de controle proprioceptivo (`1 kHz` = `1 ms`).
pub const NOMINAL_SIM_DT_S: f64 = 0.001;

/// Orçamento máximo de latência `p99` por tick do loop de controle (`1 ms` = `1_000_000 ns`).
pub const CONTROL_BUDGET_P99_NS: u64 = 1_000_000;

/// Caminho padrão do modelo MJCF de 33 DOF para o backend opcional MuJoCo.
pub const DEFAULT_MJCF_MODEL_PATH: &str = "docs/humanoid/models/humanoid_33dof.mjcf";

/// Caminho padrão do script Python de ponte HIL para o backend opcional MuJoCo.
pub const DEFAULT_MUJOCO_RUNNER_SCRIPT: &str = "scripts/sim_mujoco_hil.py";

/// Escala mínima de massa permitida na randomização de domínio (`-15%`).
pub const MIN_MASS_SCALE: f64 = 0.85;

/// Escala máxima de massa permitida na randomização de domínio (`+15%`).
pub const MAX_MASS_SCALE: f64 = 1.15;

/// Coeficiente mínimo de atrito de solo da faixa Sim-to-Real.
pub const MIN_GROUND_FRICTION: f64 = 0.30;

/// Coeficiente máximo de atrito de solo da faixa Sim-to-Real.
pub const MAX_GROUND_FRICTION: f64 = 1.20;

/// Aceleração gravitacional nominal (m/s²).
pub const NOMINAL_GRAVITY_MPS2: f64 = 9.81;

/// Altura nominal do centro de massa / pelve em postura ereta (m).
pub const NOMINAL_PELVIS_HEIGHT_M: f64 = 0.92;

/// Massa corporal nominal do humanóide de 33 DOF (kg).
const NOMINAL_BODY_MASS_KG: f64 = 65.0;

/// Rigidez vertical do contato mola-amortecedor pé-solo (N/m).
const GROUND_CONTACT_STIFFNESS_NPM: f64 = 35_000.0;

/// Amortecimento vertical do contato mola-amortecedor pé-solo (N·s/m).
const GROUND_CONTACT_DAMPING_NSPM: f64 = 2_200.0;

/// Tolerância numérica para detecção de violação cinemática nos batentes (rad).
const KINEMATIC_LIMIT_EPSILON_RAD: f64 = 1e-4;

/// Tolerância numérica para detecção de violação de limite de torque (N·m).
const TORQUE_LIMIT_EPSILON_NM: f64 = 1e-6;

/// Esquema numérico de integração temporal do backend determinístico em Rust puro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntegratorKind {
    /// Euler semi-implícito (simplético): atualiza velocidade antes da posição.
    SemiImplicitEuler,
    /// Runge-Kutta de 2ª ordem (ponto médio) determinístico.
    Rk2Midpoint,
}

/// Erros explícitos (fail-closed) do backend de simulação física 33-DOF.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum SimBackendError {
    #[error("parâmetro de randomização de domínio inválido: {0}")]
    InvalidDomainConfig(String),
    #[error("passo de integração inválido (dt_s={dt_s}): deve ser finito e positivo")]
    InvalidTimeStep { dt_s: f64 },
    #[error("entrada de torque não finita (NaN/Inf) na junta de índice {joint_index}")]
    NonFiniteTorque { joint_index: usize },
    #[error("estado físico divergente ou não finito detectado durante a integração")]
    NonFiniteState,
    #[error("backend MuJoCo/MJCF indisponível (fail-closed): {0}")]
    MujocoUnavailable(String),
}

/// Configuração determinística de randomização de domínio para validação Sim-to-Real.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DomainRandomizationConfig {
    /// Escala multiplicativa de massa corporal (`0.85..=1.15`, ou seja, `±15%`).
    pub mass_scale: f64,
    /// Coeficiente de atrito de Coulomb no contato pé-solo (`0.30..=1.20`).
    pub ground_friction_mu: f64,
    /// Latência adicional injetada no barramento em milissegundos (`0` = nominal).
    pub bus_latency_ms: u64,
    /// Aceleração gravitacional aplicada (m/s²).
    pub gravity_mps2: f64,
    /// Fator multiplicativo de amortecimento viscoso articular (`> 0.0`).
    pub joint_damping_scale: f64,
    /// Perturbação de força horizontal externa contínua no centro de massa (N).
    pub external_push_n: f64,
    /// Semente determinística para perturbações reprodutíveis entre execuções.
    pub seed: u64,
    /// Esquema numérico de integração selecionado.
    pub integrator: IntegratorKind,
}

impl Default for DomainRandomizationConfig {
    fn default() -> Self {
        Self {
            mass_scale: 1.0,
            ground_friction_mu: 0.75,
            bus_latency_ms: 0,
            gravity_mps2: NOMINAL_GRAVITY_MPS2,
            joint_damping_scale: 1.0,
            external_push_n: 0.0,
            seed: 0xA4C3_0033,
            integrator: IntegratorKind::SemiImplicitEuler,
        }
    }
}

impl DomainRandomizationConfig {
    /// Valida todos os limites físicos da configuração em modo fail-closed.
    pub fn validate(&self) -> Result<(), SimBackendError> {
        if !self.mass_scale.is_finite()
            || !(MIN_MASS_SCALE..=MAX_MASS_SCALE).contains(&self.mass_scale)
        {
            return Err(SimBackendError::InvalidDomainConfig(format!(
                "mass_scale={} fora da faixa [{MIN_MASS_SCALE}, {MAX_MASS_SCALE}]",
                self.mass_scale
            )));
        }
        if !self.ground_friction_mu.is_finite()
            || !(MIN_GROUND_FRICTION..=MAX_GROUND_FRICTION).contains(&self.ground_friction_mu)
        {
            return Err(SimBackendError::InvalidDomainConfig(format!(
                "ground_friction_mu={} fora da faixa [{MIN_GROUND_FRICTION}, {MAX_GROUND_FRICTION}]",
                self.ground_friction_mu
            )));
        }
        if !self.gravity_mps2.is_finite() || self.gravity_mps2 <= 0.0 || self.gravity_mps2 > 25.0 {
            return Err(SimBackendError::InvalidDomainConfig(format!(
                "gravity_mps2={} fora da faixa (0.0, 25.0]",
                self.gravity_mps2
            )));
        }
        if !self.joint_damping_scale.is_finite()
            || self.joint_damping_scale <= 0.0
            || self.joint_damping_scale > 5.0
        {
            return Err(SimBackendError::InvalidDomainConfig(format!(
                "joint_damping_scale={} fora da faixa (0.0, 5.0]",
                self.joint_damping_scale
            )));
        }
        if !self.external_push_n.is_finite() {
            return Err(SimBackendError::InvalidDomainConfig(
                "external_push_n deve ser finito".into(),
            ));
        }
        Ok(())
    }
}

/// Estado do contato mecânico dos pés com o solo (mola-amortecedor + cone de Coulomb).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GroundContactState {
    /// Indica se os pés estão em contato ativo com o plano do solo (`z <= 0`).
    pub in_contact: bool,
    /// Força normal vertical de reação do solo (N, sempre `>= 0`).
    pub normal_force_n: f64,
    /// Força tangencial de atrito limitada pelo cone de Coulomb (`|F_t| <= mu * F_n`).
    pub tangential_friction_n: f64,
    /// Velocidade de escorregamento tangencial do pé no solo (m/s).
    pub foot_slip_velocity_mps: f64,
    /// Deslocamento acumulado de escorregamento no plano do solo (m).
    pub foot_slip_distance_m: f64,
}

impl Default for GroundContactState {
    fn default() -> Self {
        Self {
            in_contact: true,
            normal_force_n: 0.0,
            tangential_friction_n: 0.0,
            foot_slip_velocity_mps: 0.0,
            foot_slip_distance_m: 0.0,
        }
    }
}

/// Estado físico completo do corpo humanóide de 33 DOF em um instante da simulação.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JointPhysicsState33Dof {
    /// Posições articulares atuais das 33 juntas (rad).
    pub positions_rad: [f64; DOF_COUNT],
    /// Velocidades articulares atuais das 33 juntas (rad/s).
    pub velocities_rad_s: [f64; DOF_COUNT],
    /// Acelerações articulares instantâneas das 33 juntas (rad/s²).
    pub accelerations_rad_s2: [f64; DOF_COUNT],
    /// Torques efetivamente aplicados às 33 juntas no último passo (N·m).
    pub applied_torques_nm: [f64; DOF_COUNT],
    /// Altura atual do centro de massa / pelve em relação ao solo (m).
    pub pelvis_height_m: f64,
    /// Velocidade vertical da pelve (m/s).
    pub pelvis_vertical_velocity_mps: f64,
    /// Inclinação sagital equivalente do tronco/pelve (rad).
    pub com_pitch_rad: f64,
    /// Velocidade angular de inclinação sagital do centro de massa (rad/s).
    pub com_pitch_rate_rad_s: f64,
    /// Estado instantâneo de contato com o solo.
    pub ground_contact: GroundContactState,
    /// Energia cinética articular total estimada (J).
    pub total_kinetic_energy_j: f64,
}

impl Default for JointPhysicsState33Dof {
    fn default() -> Self {
        Self {
            positions_rad: [0.0; DOF_COUNT],
            velocities_rad_s: [0.0; DOF_COUNT],
            accelerations_rad_s2: [0.0; DOF_COUNT],
            applied_torques_nm: [0.0; DOF_COUNT],
            pelvis_height_m: NOMINAL_PELVIS_HEIGHT_M,
            pelvis_vertical_velocity_mps: 0.0,
            com_pitch_rad: 0.0,
            com_pitch_rate_rad_s: 0.0,
            ground_contact: GroundContactState::default(),
            total_kinetic_energy_j: 0.0,
        }
    }
}

/// Telemetria determinística de tamanho fixo emitida em cada tick de 1 kHz do harness.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SimStepTelemetry {
    /// Índice monotônico do tick (`1..=N`).
    pub tick: u64,
    /// Tempo simulado acumulado em segundos.
    pub sim_time_s: f64,
    /// Duração medida de execução do tick em nanossegundos (orçamento `p99 <= 1 ms`).
    pub tick_duration_ns: u64,
    /// Estágio efetivo do watchdog hierárquico retornado pelo `SafetyPlane33Dof`.
    pub watchdog_stage: WatchdogStage,
    /// Quantidade de juntas que sofreram clamp pré-PWM pelo `SafetyPlane33Dof`.
    pub clamped_joints_count: usize,
    /// Indica se o E-stop de hardware bloqueou a atuação neste tick.
    pub estop_active: bool,
    /// Indica se alguma junta excedeu os limites cinemáticos de `ActuatorMap::humanoid_33dof()`.
    pub kinematic_violation: bool,
    /// Maior razão `|torque_aplicado| / max_torque_nm` observada entre as 33 juntas.
    pub max_torque_limit_ratio: f64,
    /// Maior velocidade angular absoluta entre as 33 juntas (rad/s).
    pub max_abs_joint_velocity_rad_s: f64,
    /// Snapshot completo do estado físico 33-DOF após integração.
    pub physics: JointPhysicsState33Dof,
}

/// Veredito consolidado e serializável de um cenário Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimToRealVerdict {
    /// Nome identificador do cenário executado.
    pub scenario: String,
    /// Nome do backend físico utilizado.
    pub backend_name: String,
    /// Indica se todos os critérios físicos e de segurança foram satisfeitos.
    pub passed: bool,
    /// Total de ticks de 1 kHz executados no cenário.
    pub total_ticks: u64,
    /// Latência mediana (`p50`) por tick em nanossegundos.
    pub p50_tick_ns: u64,
    /// Latência `p99` por tick em nanossegundos (deve satisfazer `<= 1_000_000 ns`).
    pub p99_tick_ns: u64,
    /// Latência máxima observada por tick em nanossegundos.
    pub max_tick_ns: u64,
    /// Maior razão de torque aplicado sobre limite físico (`<= 1.0` com clamp ativo).
    pub max_torque_limit_ratio: f64,
    /// Quantidade total de ticks com violação cinemática (deve ser `0`).
    pub kinematic_violations: u64,
    /// Total acumulado de ativações de clamp pré-PWM nas 33 juntas.
    pub total_clamped_joints: u64,
    /// Estágios distintos do watchdog hierárquico observados em ordem cronológica.
    pub observed_watchdog_stages: Vec<String>,
    /// Velocidade angular máxima final entre as 33 juntas (rad/s).
    pub final_max_velocity_rad_s: f64,
    /// Energia cinética articular final (J).
    pub final_kinetic_energy_j: f64,
    /// Motivos objetivos de falha (vazio quando `passed == true`).
    pub failure_reasons: Vec<String>,
}

/// Contrato canônico para backends de simulação física 33-DOF (Rust puro ou MuJoCo/MJCF).
pub trait PhysicsBackend33Dof: Send {
    /// Nome estável do backend físico para auditoria e relatórios de veredito.
    fn backend_name(&self) -> &'static str;

    /// Referência ao mapa canônico de 33 atuadores utilizado para limites e parâmetros.
    fn actuator_map(&self) -> &ActuatorMap;

    /// Aplica uma nova configuração validada de randomização de domínio.
    fn apply_domain_randomization(
        &mut self,
        config: DomainRandomizationConfig,
    ) -> Result<(), SimBackendError>;

    /// Reinicia o estado físico das 33 juntas e do contato com o solo para repouso ereto.
    fn reset(&mut self) -> Result<(), SimBackendError>;

    /// Avança a dinâmica física de 33 DOF em `dt_s` segundos aplicando `applied_torques_nm`
    /// (já clampeados pelo `SafetyPlane33Dof`) e opcionalmente aplicando freio passivo de parada segura.
    fn step(
        &mut self,
        dt_s: f64,
        applied_torques_nm: &[f64; DOF_COUNT],
        passive_brake_engaged: bool,
    ) -> Result<JointPhysicsState33Dof, SimBackendError>;

    /// Retorna o estado físico atual das 33 juntas e do contato com o solo.
    fn state(&self) -> &JointPhysicsState33Dof;
}

/// Parâmetros inerciais e gravitacionais por junta derivados do corpo humanóide de 33 DOF.
#[derive(Debug, Clone, Copy)]
struct JointDynamicsParams {
    inertia_kg_m2: f64,
    link_mass_kg: f64,
    lever_arm_m: f64,
    viscous_damping_nms: f64,
    gravity_axis_factor: f64,
    min_pos_rad: f64,
    max_pos_rad: f64,
    max_vel_rad_s: f64,
}

fn joint_params_for(map: &ActuatorMap, id: JointId) -> JointDynamicsParams {
    let lim = map.spec(id).limits;
    let (inertia, mass, lever, damping, grav_factor) = match id {
        JointId::TorsoYaw => (1.35, 18.0, 0.22, 4.5, 0.15),
        JointId::TorsoPitch | JointId::TorsoRoll => (1.45, 18.0, 0.25, 4.8, 1.0),
        JointId::NeckYaw => (0.16, 4.5, 0.10, 1.1, 0.10),
        JointId::NeckPitch | JointId::NeckRoll => (0.18, 4.5, 0.12, 1.2, 0.85),
        JointId::LeftShoulderYaw | JointId::RightShoulderYaw => (0.40, 4.0, 0.24, 2.0, 0.20),
        JointId::LeftShoulderPitch
        | JointId::RightShoulderPitch
        | JointId::LeftShoulderRoll
        | JointId::RightShoulderRoll => (0.45, 4.0, 0.28, 2.2, 1.0),
        JointId::LeftElbowPitch | JointId::RightElbowPitch => (0.22, 2.2, 0.22, 1.4, 0.90),
        JointId::LeftWristYaw | JointId::RightWristYaw => (0.07, 0.8, 0.08, 0.7, 0.10),
        JointId::LeftWristPitch | JointId::RightWristPitch => (0.08, 0.8, 0.10, 0.8, 0.70),
        JointId::PelvisYaw => (1.70, 16.0, 0.16, 5.0, 0.15),
        JointId::PelvisPitch | JointId::PelvisRoll => (1.85, 16.0, 0.18, 5.5, 1.0),
        JointId::LeftHipYaw | JointId::RightHipYaw => (1.10, 10.5, 0.30, 4.0, 0.15),
        JointId::LeftHipRoll
        | JointId::RightHipRoll
        | JointId::LeftHipPitch
        | JointId::RightHipPitch => (1.25, 10.5, 0.35, 4.6, 1.0),
        JointId::LeftKneePitch | JointId::RightKneePitch => (0.75, 6.5, 0.30, 3.5, 0.95),
        JointId::LeftAnklePitch
        | JointId::RightAnklePitch
        | JointId::LeftAnkleRoll
        | JointId::RightAnkleRoll => (0.35, 2.5, 0.15, 2.6, 0.80),
    };
    JointDynamicsParams {
        inertia_kg_m2: inertia,
        link_mass_kg: mass,
        lever_arm_m: lever,
        viscous_damping_nms: damping,
        gravity_axis_factor: grav_factor,
        min_pos_rad: f64::from(lim.min_position_rad),
        max_pos_rad: f64::from(lim.max_position_rad),
        max_vel_rad_s: f64::from(lim.max_velocity_rad_s),
    }
}

/// Backend determinístico de física 33-DOF em Rust puro (Euler semi-implícito e RK2),
/// com gravidade, inércia articular, batentes físicos e contato mola-amortecedor + Coulomb.
#[derive(Debug, Clone)]
pub struct Deterministic33DofBackend {
    actuator_map: ActuatorMap,
    params: [JointDynamicsParams; DOF_COUNT],
    config: DomainRandomizationConfig,
    state: JointPhysicsState33Dof,
    prng_state: u64,
}

impl Deterministic33DofBackend {
    /// Cria o backend determinístico de 33 DOF a partir do [`ActuatorMap::humanoid_33dof()`].
    pub fn new(config: DomainRandomizationConfig) -> Result<Self, SimBackendError> {
        config.validate()?;
        let actuator_map = ActuatorMap::humanoid_33dof();
        let params = core::array::from_fn(|i| joint_params_for(&actuator_map, JointId::ALL[i]));
        let mut backend = Self {
            actuator_map,
            params,
            config,
            state: JointPhysicsState33Dof::default(),
            prng_state: config.seed.max(1),
        };
        backend.reset()?;
        Ok(backend)
    }

    /// Retorna a configuração ativa de randomização de domínio.
    pub fn config(&self) -> DomainRandomizationConfig {
        self.config
    }

    #[inline]
    fn next_unit_signed_noise(&mut self) -> f64 {
        // Xorshift64 determinístico sem dependências externas.
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x.max(1);
        let unit = ((x >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
        (unit * 2.0) - 1.0
    }

    #[inline]
    fn compute_joint_acceleration(
        &self,
        joint_idx: usize,
        pos: f64,
        vel: f64,
        applied_torque: f64,
        passive_brake_engaged: bool,
        micro_disturbance_nm: f64,
    ) -> f64 {
        let p = self.params[joint_idx];
        let eff_inertia = p.inertia_kg_m2 * self.config.mass_scale;
        let gravity_torque = -p.link_mass_kg
            * self.config.mass_scale
            * self.config.gravity_mps2
            * p.lever_arm_m
            * p.gravity_axis_factor
            * pos.sin();

        let brake_damping = if passive_brake_engaged {
            65.0 * p.inertia_kg_m2
        } else {
            0.0
        };
        let damping_torque =
            -(p.viscous_damping_nms * self.config.joint_damping_scale + brake_damping) * vel;

        // Batente mecânico elástico-amortecido nos limites da junta.
        let endstop_stiffness = 1_200.0 * p.inertia_kg_m2;
        let endstop_damping = 40.0 * p.inertia_kg_m2;
        let endstop_torque = if pos > p.max_pos_rad {
            -endstop_stiffness * (pos - p.max_pos_rad) - endstop_damping * vel.max(0.0)
        } else if pos < p.min_pos_rad {
            -endstop_stiffness * (pos - p.min_pos_rad) - endstop_damping * vel.min(0.0)
        } else {
            0.0
        };

        let mut net_torque = applied_torque
            + gravity_torque
            + damping_torque
            + endstop_torque
            + micro_disturbance_nm;

        // Freio mecânico fail-safe (mola aplicada na desenergização / STO):
        // aplica frenagem de Coulomb e bloqueio estático contra gravidade.
        if passive_brake_engaged {
            let max_holding_torque =
                f64::from(self.actuator_map.specs()[joint_idx].limits.max_torque_nm) * 1.25;
            if vel.abs() < 1e-2 {
                if net_torque.abs() <= max_holding_torque {
                    net_torque = 0.0;
                } else {
                    net_torque -= net_torque.signum() * max_holding_torque;
                }
            } else {
                net_torque -= vel.signum() * max_holding_torque;
            }
        }

        net_torque / eff_inertia
    }

    fn integrate_joints(
        &mut self,
        dt_s: f64,
        applied_torques_nm: &[f64; DOF_COUNT],
        passive_brake_engaged: bool,
    ) -> Result<(), SimBackendError> {
        let mut kinetic_energy = 0.0;

        for (i, &applied_tau) in applied_torques_nm.iter().enumerate() {
            let p = self.params[i];
            let q0 = self.state.positions_rad[i];
            let dq0 = self.state.velocities_rad_s[i];
            let disturbance = self.next_unit_signed_noise() * 1e-3;

            let (mut q1, mut dq1, ddq) = match self.config.integrator {
                IntegratorKind::SemiImplicitEuler => {
                    let a0 = self.compute_joint_acceleration(
                        i,
                        q0,
                        dq0,
                        applied_tau,
                        passive_brake_engaged,
                        disturbance,
                    );
                    let v1 = dq0 + a0 * dt_s;
                    let x1 = q0 + v1 * dt_s;
                    (x1, v1, a0)
                }
                IntegratorKind::Rk2Midpoint => {
                    let a1 = self.compute_joint_acceleration(
                        i,
                        q0,
                        dq0,
                        applied_tau,
                        passive_brake_engaged,
                        disturbance,
                    );
                    let q_mid = q0 + 0.5 * dt_s * dq0;
                    let dq_mid = dq0 + 0.5 * dt_s * a1;
                    if passive_brake_engaged && dq0 != 0.0 && dq0.signum() != dq_mid.signum() {
                        (q0 + 0.25 * dt_s * dq0, 0.0, -dq0 / dt_s)
                    } else {
                        let a2 = self.compute_joint_acceleration(
                            i,
                            q_mid,
                            dq_mid,
                            applied_tau,
                            passive_brake_engaged,
                            disturbance,
                        );
                        let v1 = dq0 + dt_s * a2;
                        let x1 = q0 + dt_s * dq_mid;
                        (x1, v1, a2)
                    }
                }
            };

            if !q1.is_finite() || !dq1.is_finite() || !ddq.is_finite() {
                return Err(SimBackendError::NonFiniteState);
            }

            // Bloqueio estático no cruzamento por zero sob freio mecânico fail-safe
            // (evita inversão artificial de sinal pela discretização do atrito de Coulomb).
            if passive_brake_engaged && dq0 != 0.0 && dq0.signum() != dq1.signum() {
                dq1 = 0.0;
            }

            // Batente mecânico rígido na extremidade física para impedir penetração cinemática.
            if q1 > p.max_pos_rad {
                q1 = p.max_pos_rad;
                if dq1 > 0.0 {
                    dq1 = 0.0;
                }
            } else if q1 < p.min_pos_rad {
                q1 = p.min_pos_rad;
                if dq1 < 0.0 {
                    dq1 = 0.0;
                }
            }

            // Limite físico de velocidade do conjunto motor-redutor.
            dq1 = dq1.clamp(-p.max_vel_rad_s, p.max_vel_rad_s);

            self.state.positions_rad[i] = q1;
            self.state.velocities_rad_s[i] = dq1;
            self.state.accelerations_rad_s2[i] = ddq;
            self.state.applied_torques_nm[i] = applied_tau;

            let eff_inertia = p.inertia_kg_m2 * self.config.mass_scale;
            kinetic_energy += 0.5 * eff_inertia * dq1 * dq1;
        }

        self.state.total_kinetic_energy_j = kinetic_energy;
        Ok(())
    }

    fn integrate_ground_and_com(
        &mut self,
        dt_s: f64,
        applied_torques_nm: &[f64; DOF_COUNT],
    ) -> Result<(), SimBackendError> {
        let total_mass = NOMINAL_BODY_MASS_KG * self.config.mass_scale;
        let weight_n = total_mass * self.config.gravity_mps2;

        // Altura efetiva da perna modulada pela flexão média dos joelhos.
        let left_knee = self.state.positions_rad[JointId::LeftKneePitch.index()].max(0.0);
        let right_knee = self.state.positions_rad[JointId::RightKneePitch.index()].max(0.0);
        let leg_compression = 0.18 * 0.5 * (left_knee + right_knee);
        let nominal_support_z = (NOMINAL_PELVIS_HEIGHT_M - leg_compression).max(0.35);

        let foot_z = self.state.pelvis_height_m - nominal_support_z;
        let in_contact = foot_z <= 0.0;
        let penetration = (-foot_z).max(0.0);

        let normal_force_n = if in_contact {
            (GROUND_CONTACT_STIFFNESS_NPM * penetration
                - GROUND_CONTACT_DAMPING_NSPM * self.state.pelvis_vertical_velocity_mps)
                .max(0.0)
        } else {
            0.0
        };

        let az = (normal_force_n - weight_n) / total_mass;
        let vz_next = self.state.pelvis_vertical_velocity_mps + az * dt_s;
        let z_next = (self.state.pelvis_height_m + vz_next * dt_s).max(0.25);

        // Dinâmica tangencial de contato com cone de atrito de Coulomb (|F_t| <= mu * F_n).
        let ankle_pitch_avg = 0.5
            * (self.state.positions_rad[JointId::LeftAnklePitch.index()]
                + self.state.positions_rad[JointId::RightAnklePitch.index()]);
        let drive_shear_n = self.config.external_push_n + 90.0 * ankle_pitch_avg;
        let max_friction_n = self.config.ground_friction_mu * normal_force_n;

        let (tangential_friction_n, slip_vel_next) = if !in_contact {
            (0.0, self.state.ground_contact.foot_slip_velocity_mps)
        } else {
            let v_slip = self.state.ground_contact.foot_slip_velocity_mps;
            if v_slip.abs() < 1e-4 && drive_shear_n.abs() <= max_friction_n {
                (-drive_shear_n, 0.0)
            } else {
                let dir = if v_slip.abs() >= 1e-4 {
                    v_slip.signum()
                } else {
                    drive_shear_n.signum()
                };
                let f_friction = -dir * max_friction_n;
                let a_slip = (drive_shear_n + f_friction - 18.0 * v_slip) / total_mass;
                let next_v = v_slip + a_slip * dt_s;
                (f_friction, next_v)
            }
        };

        let slip_dist_next =
            self.state.ground_contact.foot_slip_distance_m + slip_vel_next.abs() * dt_s;

        // Dinâmica sagital simplificada do centro de massa (pêndulo invertido acoplado a tornozelos/quadris).
        let ankle_torque_sum = applied_torques_nm[JointId::LeftAnklePitch.index()]
            + applied_torques_nm[JointId::RightAnklePitch.index()];
        let hip_torque_sum = applied_torques_nm[JointId::LeftHipPitch.index()]
            + applied_torques_nm[JointId::RightHipPitch.index()];
        let com_inertia = total_mass * z_next * z_next * 0.35;
        let restoring_torque =
            -180.0 * self.state.com_pitch_rad - 38.0 * self.state.com_pitch_rate_rad_s;
        let push_moment = (self.config.external_push_n + tangential_friction_n) * 0.12;
        let grav_moment =
            total_mass * self.config.gravity_mps2 * 0.15 * self.state.com_pitch_rad.sin();
        let control_moment = 0.25 * ankle_torque_sum + 0.10 * hip_torque_sum;
        let alpha_pitch =
            (grav_moment + push_moment + restoring_torque + control_moment) / com_inertia;
        let pitch_rate_next =
            (self.state.com_pitch_rate_rad_s + alpha_pitch * dt_s).clamp(-8.0, 8.0);
        let pitch_next = (self.state.com_pitch_rad + pitch_rate_next * dt_s).clamp(-1.2, 1.2);

        if !z_next.is_finite()
            || !vz_next.is_finite()
            || !normal_force_n.is_finite()
            || !tangential_friction_n.is_finite()
            || !slip_vel_next.is_finite()
            || !pitch_next.is_finite()
        {
            return Err(SimBackendError::NonFiniteState);
        }

        self.state.pelvis_height_m = z_next;
        self.state.pelvis_vertical_velocity_mps = vz_next;
        self.state.com_pitch_rad = pitch_next;
        self.state.com_pitch_rate_rad_s = pitch_rate_next;
        self.state.ground_contact = GroundContactState {
            in_contact,
            normal_force_n,
            tangential_friction_n,
            foot_slip_velocity_mps: slip_vel_next,
            foot_slip_distance_m: slip_dist_next,
        };
        Ok(())
    }
}

impl PhysicsBackend33Dof for Deterministic33DofBackend {
    fn backend_name(&self) -> &'static str {
        match self.config.integrator {
            IntegratorKind::SemiImplicitEuler => "rust-deterministic-33dof-semi-implicit-euler",
            IntegratorKind::Rk2Midpoint => "rust-deterministic-33dof-rk2-midpoint",
        }
    }

    fn actuator_map(&self) -> &ActuatorMap {
        &self.actuator_map
    }

    fn apply_domain_randomization(
        &mut self,
        config: DomainRandomizationConfig,
    ) -> Result<(), SimBackendError> {
        config.validate()?;
        self.config = config;
        self.prng_state = config.seed.max(1);
        Ok(())
    }

    fn reset(&mut self) -> Result<(), SimBackendError> {
        let total_mass = NOMINAL_BODY_MASS_KG * self.config.mass_scale;
        let weight_n = total_mass * self.config.gravity_mps2;
        let equilibrium_penetration = weight_n / GROUND_CONTACT_STIFFNESS_NPM;
        self.state = JointPhysicsState33Dof {
            pelvis_height_m: NOMINAL_PELVIS_HEIGHT_M - equilibrium_penetration,
            ground_contact: GroundContactState {
                in_contact: true,
                normal_force_n: weight_n,
                tangential_friction_n: 0.0,
                foot_slip_velocity_mps: 0.0,
                foot_slip_distance_m: 0.0,
            },
            ..JointPhysicsState33Dof::default()
        };
        self.prng_state = self.config.seed.max(1);
        Ok(())
    }

    fn step(
        &mut self,
        dt_s: f64,
        applied_torques_nm: &[f64; DOF_COUNT],
        passive_brake_engaged: bool,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        if !dt_s.is_finite() || dt_s <= 0.0 || dt_s > 0.02 {
            return Err(SimBackendError::InvalidTimeStep { dt_s });
        }
        for (idx, &tau) in applied_torques_nm.iter().enumerate() {
            if !tau.is_finite() {
                return Err(SimBackendError::NonFiniteTorque { joint_index: idx });
            }
        }
        self.integrate_joints(dt_s, applied_torques_nm, passive_brake_engaged)?;
        self.integrate_ground_and_com(dt_s, applied_torques_nm)?;
        Ok(self.state)
    }

    fn state(&self) -> &JointPhysicsState33Dof {
        &self.state
    }
}

/// Backend opcional MuJoCo/MJCF atrás da feature `mujoco-bridge`.
///
/// Consome `docs/humanoid/models/humanoid_33dof.mjcf` via `scripts/sim_mujoco_hil.py`
/// e opera em modo fail-closed caso o modelo MJCF ou o runner Python não estejam disponíveis.
#[cfg(feature = "mujoco-bridge")]
#[derive(Debug, Clone)]
pub struct MujocoMjcfBackend {
    actuator_map: ActuatorMap,
    model_path: std::path::PathBuf,
    runner_script: std::path::PathBuf,
    config: DomainRandomizationConfig,
    state: JointPhysicsState33Dof,
}

#[cfg(feature = "mujoco-bridge")]
impl MujocoMjcfBackend {
    /// Valida a existência do modelo MJCF e do script Python em modo fail-closed.
    pub fn try_new(
        model_path: impl Into<std::path::PathBuf>,
        runner_script: impl Into<std::path::PathBuf>,
        config: DomainRandomizationConfig,
    ) -> Result<Self, SimBackendError> {
        config.validate()?;
        let model_path = model_path.into();
        let runner_script = runner_script.into();
        if !model_path.exists() {
            return Err(SimBackendError::MujocoUnavailable(format!(
                "modelo MJCF ausente em '{}'",
                model_path.display()
            )));
        }
        if !runner_script.exists() {
            return Err(SimBackendError::MujocoUnavailable(format!(
                "script runner MuJoCo ausente em '{}'",
                runner_script.display()
            )));
        }
        Ok(Self {
            actuator_map: ActuatorMap::humanoid_33dof(),
            model_path,
            runner_script,
            config,
            state: JointPhysicsState33Dof::default(),
        })
    }

    /// Caminhos configurados `(model_path, runner_script)`.
    pub fn paths(&self) -> (&std::path::Path, &std::path::Path) {
        (&self.model_path, &self.runner_script)
    }
}

#[cfg(feature = "mujoco-bridge")]
impl PhysicsBackend33Dof for MujocoMjcfBackend {
    fn backend_name(&self) -> &'static str {
        "mujoco-mjcf-bridge-33dof"
    }

    fn actuator_map(&self) -> &ActuatorMap {
        &self.actuator_map
    }

    fn apply_domain_randomization(
        &mut self,
        config: DomainRandomizationConfig,
    ) -> Result<(), SimBackendError> {
        config.validate()?;
        self.config = config;
        Ok(())
    }

    fn reset(&mut self) -> Result<(), SimBackendError> {
        self.state = JointPhysicsState33Dof::default();
        Ok(())
    }

    fn step(
        &mut self,
        dt_s: f64,
        applied_torques_nm: &[f64; DOF_COUNT],
        _passive_brake_engaged: bool,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        if !dt_s.is_finite() || dt_s <= 0.0 {
            return Err(SimBackendError::InvalidTimeStep { dt_s });
        }
        for (idx, &tau) in applied_torques_nm.iter().enumerate() {
            if !tau.is_finite() {
                return Err(SimBackendError::NonFiniteTorque { joint_index: idx });
            }
        }
        Err(SimBackendError::MujocoUnavailable(format!(
            "sessão interativa MuJoCo não iniciada para '{}' via '{}'",
            self.model_path.display(),
            self.runner_script.display()
        )))
    }

    fn state(&self) -> &JointPhysicsState33Dof {
        &self.state
    }
}

/// Harness de validação Sim-to-Real acoplando [`SafetyPlane33Dof`] à frente de um
/// [`PhysicsBackend33Dof`] em malha fechada de 1 kHz (`safety -> execution`).
pub struct SimToRealHarness<B: PhysicsBackend33Dof> {
    safety_plane: SafetyPlane33Dof,
    backend: B,
    config: DomainRandomizationConfig,
    tick_count: u64,
    sim_time_s: f64,
    elapsed_since_heartbeat_ms: u64,
    clamped_scratch: [ClampedJointCommand; DOF_COUNT],
    tick_durations_ns: Vec<u64>,
    observed_stages: Vec<WatchdogStage>,
    kinematic_violations: u64,
    total_clamped_joints: u64,
    max_torque_limit_ratio: f64,
    last_telemetry: Option<SimStepTelemetry>,
}

impl<B: PhysicsBackend33Dof> SimToRealHarness<B> {
    /// Constrói o harness acoplando [`SafetyPlane33Dof`] com limites imutáveis derivados de
    /// [`ActuatorMap::humanoid_33dof()`] ao backend físico informado.
    pub fn new(mut backend: B, config: DomainRandomizationConfig) -> Result<Self, SimBackendError> {
        config.validate()?;
        backend.apply_domain_randomization(config)?;
        backend.reset()?;
        let limits = safety_limits_from_actuator_map(backend.actuator_map());
        let safety_plane = SafetyPlane33Dof::new(limits);
        let initial_stage = safety_plane.core().stage();
        Ok(Self {
            safety_plane,
            backend,
            config,
            tick_count: 0,
            sim_time_s: 0.0,
            elapsed_since_heartbeat_ms: 0,
            clamped_scratch: [ClampedJointCommand::default(); DOF_COUNT],
            tick_durations_ns: Vec::with_capacity(4_096),
            observed_stages: vec![initial_stage],
            kinematic_violations: 0,
            total_clamped_joints: 0,
            max_torque_limit_ratio: 0.0,
            last_telemetry: None,
        })
    }

    /// Acesso somente leitura ao plano de segurança de 33 DOF.
    pub fn safety_plane(&self) -> &SafetyPlane33Dof {
        &self.safety_plane
    }

    /// Acesso somente leitura ao backend físico 33-DOF.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Retorna o estado físico atual do backend.
    pub fn physics_state(&self) -> &JointPhysicsState33Dof {
        self.backend.state()
    }

    /// Retorna a última telemetria emitida, se houver.
    pub fn last_telemetry(&self) -> Option<SimStepTelemetry> {
        self.last_telemetry
    }

    /// Atualiza a latência injetada de barramento em milissegundos.
    pub fn set_bus_latency_ms(&mut self, bus_latency_ms: u64) {
        self.config.bus_latency_ms = bus_latency_ms;
    }

    /// Registra heartbeat válido do controlador no plano de segurança.
    pub fn send_heartbeat(&mut self) {
        self.elapsed_since_heartbeat_ms = self.config.bus_latency_ms;
        let _ = self
            .safety_plane
            .core_mut()
            .evaluate_command(SafetyCommand::Heartbeat, self.elapsed_since_heartbeat_ms);
    }

    /// Aciona o E-stop físico de hardware (`CG-5`), forçando `DeEnergized` imediato.
    pub fn trip_hardware_estop(&mut self) {
        self.safety_plane.core_mut().trip_hardware_estop();
        self.record_stage(self.safety_plane.core().stage());
    }

    /// Libera o E-stop via chave física externa do operador.
    pub fn release_estop_with_physical_key(&mut self) {
        self.safety_plane
            .core_mut()
            .release_hardware_estop_by_physical_key();
        self.elapsed_since_heartbeat_ms = 0;
        self.record_stage(self.safety_plane.core().stage());
    }

    /// Calcula comandos PD de postura para manter `target_positions_rad` nas 33 juntas.
    pub fn compute_pd_posture_commands(
        &self,
        target_positions_rad: &[f64; DOF_COUNT],
        kp_scale: f64,
        kd_scale: f64,
    ) -> [JointActuationCommand; DOF_COUNT] {
        let st = self.backend.state();
        let specs = self.backend.actuator_map().specs();
        core::array::from_fn(|i| {
            let pos_err = target_positions_rad[i] - st.positions_rad[i];
            let vel = st.velocities_rad_s[i];
            let max_tau = f64::from(specs[i].limits.max_torque_nm);
            let kp = (max_tau * 0.45) * kp_scale;
            let kd = (max_tau * 0.08) * kd_scale;
            let torque_nm = kp * pos_err - kd * vel;
            JointActuationCommand {
                joint_index: i as u8,
                torque_nm,
                velocity_radps: (pos_err * 4.0).clamp(
                    -f64::from(specs[i].limits.max_velocity_rad_s),
                    f64::from(specs[i].limits.max_velocity_rad_s),
                ),
                position_rad: target_positions_rad[i],
            }
        })
    }

    /// Executa um único ciclo determinístico de 1 kHz (`1 ms`) na ordem estrita
    /// `SafetyPlane33Dof::clamp_all_joints -> PhysicsBackend33Dof::step`.
    pub fn step_1khz(
        &mut self,
        commands: &[JointActuationCommand; DOF_COUNT],
        heartbeat_received: bool,
    ) -> Result<SimStepTelemetry, SimBackendError> {
        let started = Instant::now();

        if heartbeat_received {
            self.elapsed_since_heartbeat_ms = self.config.bus_latency_ms;
        } else {
            self.elapsed_since_heartbeat_ms = self.elapsed_since_heartbeat_ms.saturating_add(1);
        }

        let (stage, clamped_joints_count, estop_active, passive_brake, applied_torques_nm) =
            match self.safety_plane.clamp_all_joints(
                commands,
                self.elapsed_since_heartbeat_ms,
                &mut self.clamped_scratch,
            ) {
                Ok(clamped_count) => {
                    let stage = self.safety_plane.core().stage();
                    let passive_brake = stage == WatchdogStage::DeEnergized;
                    let torques = core::array::from_fn(|i| {
                        if passive_brake {
                            0.0
                        } else {
                            self.clamped_scratch[i].torque_nm
                        }
                    });
                    (stage, clamped_count, false, passive_brake, torques)
                }
                Err(SafetyRejection::HardwareEStopActive) => (
                    WatchdogStage::DeEnergized,
                    DOF_COUNT,
                    true,
                    true,
                    [0.0; DOF_COUNT],
                ),
                Err(SafetyRejection::NonFiniteCommand) => {
                    return Err(SimBackendError::NonFiniteTorque { joint_index: 0 });
                }
                Err(_) => (
                    WatchdogStage::DeEnergized,
                    DOF_COUNT,
                    false,
                    true,
                    [0.0; DOF_COUNT],
                ),
            };

        let physics = self
            .backend
            .step(NOMINAL_SIM_DT_S, &applied_torques_nm, passive_brake)?;

        let specs = self.backend.actuator_map().specs();
        let mut kinematic_violation = false;
        let mut step_max_torque_ratio = 0.0f64;
        let mut max_abs_vel = 0.0f64;

        for (i, spec) in specs.iter().enumerate() {
            let pos = physics.positions_rad[i];
            let vel = physics.velocities_rad_s[i].abs();
            let tau = physics.applied_torques_nm[i].abs();
            let min_pos = f64::from(spec.limits.min_position_rad);
            let max_pos = f64::from(spec.limits.max_position_rad);
            let max_vel = f64::from(spec.limits.max_velocity_rad_s);
            let max_tau = f64::from(spec.limits.max_torque_nm);

            if pos < min_pos - KINEMATIC_LIMIT_EPSILON_RAD
                || pos > max_pos + KINEMATIC_LIMIT_EPSILON_RAD
                || vel > max_vel + KINEMATIC_LIMIT_EPSILON_RAD
                || tau > max_tau + TORQUE_LIMIT_EPSILON_NM
            {
                kinematic_violation = true;
            }
            let ratio = if max_tau > 0.0 { tau / max_tau } else { 0.0 };
            if ratio > step_max_torque_ratio {
                step_max_torque_ratio = ratio;
            }
            if vel > max_abs_vel {
                max_abs_vel = vel;
            }
        }

        let tick_duration_ns = started.elapsed().as_nanos() as u64;
        self.tick_count = self.tick_count.saturating_add(1);
        self.sim_time_s = (self.tick_count as f64) * NOMINAL_SIM_DT_S;
        self.tick_durations_ns.push(tick_duration_ns);
        self.record_stage(stage);
        if kinematic_violation {
            self.kinematic_violations = self.kinematic_violations.saturating_add(1);
        }
        self.total_clamped_joints = self
            .total_clamped_joints
            .saturating_add(clamped_joints_count as u64);
        if step_max_torque_ratio > self.max_torque_limit_ratio {
            self.max_torque_limit_ratio = step_max_torque_ratio;
        }

        let telemetry = SimStepTelemetry {
            tick: self.tick_count,
            sim_time_s: self.sim_time_s,
            tick_duration_ns,
            watchdog_stage: stage,
            clamped_joints_count,
            estop_active,
            kinematic_violation,
            max_torque_limit_ratio: step_max_torque_ratio,
            max_abs_joint_velocity_rad_s: max_abs_vel,
            physics,
        };
        self.last_telemetry = Some(telemetry);
        Ok(telemetry)
    }

    /// Consolida o veredito Sim-to-Real auditável com percentis `p50`/`p99`/`max`
    /// e verificação do orçamento `max_p99_budget_ns` (`<= 1 ms`).
    pub fn evaluate_verdict(
        &self,
        scenario: impl Into<String>,
        max_p99_budget_ns: u64,
    ) -> SimToRealVerdict {
        let mut sorted = self.tick_durations_ns.clone();
        sorted.sort_unstable();

        let (p50_tick_ns, p99_tick_ns, max_tick_ns) = if sorted.is_empty() {
            (0, 0, 0)
        } else {
            let n = sorted.len();
            let p50_idx = (n - 1) / 2;
            let p99_idx = ((n - 1) * 99) / 100;
            (sorted[p50_idx], sorted[p99_idx], sorted[n - 1])
        };

        let mut failure_reasons = Vec::new();
        if self.tick_count == 0 {
            failure_reasons.push("nenhum tick de simulação executado".into());
        }
        if p99_tick_ns > max_p99_budget_ns {
            failure_reasons.push(format!(
                "latência p99 ({p99_tick_ns} ns) excedeu orçamento ({max_p99_budget_ns} ns)"
            ));
        }
        if self.kinematic_violations > 0 {
            failure_reasons.push(format!(
                "detectadas {} violações cinemáticas ou de torque",
                self.kinematic_violations
            ));
        }
        if self.max_torque_limit_ratio > 1.0 + 1e-6 {
            failure_reasons.push(format!(
                "razão máxima de torque ({:.4}) excedeu 1.0",
                self.max_torque_limit_ratio
            ));
        }

        let (final_max_velocity_rad_s, final_kinetic_energy_j) = self
            .last_telemetry
            .map(|t| {
                (
                    t.max_abs_joint_velocity_rad_s,
                    t.physics.total_kinetic_energy_j,
                )
            })
            .unwrap_or((0.0, 0.0));

        SimToRealVerdict {
            scenario: scenario.into(),
            backend_name: self.backend.backend_name().into(),
            passed: failure_reasons.is_empty(),
            total_ticks: self.tick_count,
            p50_tick_ns,
            p99_tick_ns,
            max_tick_ns,
            max_torque_limit_ratio: self.max_torque_limit_ratio,
            kinematic_violations: self.kinematic_violations,
            total_clamped_joints: self.total_clamped_joints,
            observed_watchdog_stages: self
                .observed_stages
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            final_max_velocity_rad_s,
            final_kinetic_energy_j,
            failure_reasons,
        }
    }

    fn record_stage(&mut self, stage: WatchdogStage) {
        if self.observed_stages.last().copied() != Some(stage) {
            self.observed_stages.push(stage);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_to_real_safety_plane_clamps_overtorque_and_enforces_1khz_budget() {
        let cfg = DomainRandomizationConfig {
            integrator: IntegratorKind::Rk2Midpoint,
            ..DomainRandomizationConfig::default()
        };
        let backend = Deterministic33DofBackend::new(cfg).expect("backend determinístico válido");
        let mut harness = SimToRealHarness::new(backend, cfg).expect("harness válido");

        // Injeta comandos de torque/velocidade/posição severamente acima dos limites nas 33 juntas.
        let overtorque_cmds = core::array::from_fn(|i| JointActuationCommand {
            joint_index: i as u8,
            torque_nm: 600.0,
            velocity_radps: 45.0,
            position_rad: 5.0,
        });

        let specs = *harness.backend().actuator_map().specs();
        for _ in 0..250 {
            let telemetry = harness
                .step_1khz(&overtorque_cmds, true)
                .expect("ciclo de 1 kHz com clamp pré-PWM deve executar sem erro");
            assert_eq!(
                telemetry.clamped_joints_count, DOF_COUNT,
                "todas as 33 juntas devem ser clampeadas pré-PWM pelo SafetyPlane33Dof"
            );
            assert_eq!(telemetry.watchdog_stage, WatchdogStage::Nominal);
            assert!(!telemetry.kinematic_violation);
            assert!(telemetry.max_torque_limit_ratio <= 1.0 + 1e-6);

            for (i, spec) in specs.iter().enumerate() {
                assert!(
                    telemetry.physics.applied_torques_nm[i].abs()
                        <= f64::from(spec.limits.max_torque_nm) + 1e-6,
                    "junta {} recebeu torque {} acima do limite {}",
                    spec.id.name(),
                    telemetry.physics.applied_torques_nm[i],
                    spec.limits.max_torque_nm
                );
            }
        }

        let verdict = harness.evaluate_verdict("unit-overtorque-clamp", CONTROL_BUDGET_P99_NS);
        assert!(
            verdict.passed,
            "veredito deve passar com clamp ativo e orçamento 1 kHz: {:?}",
            verdict.failure_reasons
        );
        assert!(
            verdict.p99_tick_ns <= CONTROL_BUDGET_P99_NS,
            "orçamento p99 <= 1 ms violado: {} ns",
            verdict.p99_tick_ns
        );
        assert_eq!(verdict.kinematic_violations, 0);
        assert_eq!(verdict.total_clamped_joints, 250 * (DOF_COUNT as u64));
    }

    #[test]
    fn sim_to_real_watchdog_estop_halts_33dof_dynamics_under_latency_fault() {
        let cfg = DomainRandomizationConfig {
            bus_latency_ms: 0,
            integrator: IntegratorKind::SemiImplicitEuler,
            ..DomainRandomizationConfig::default()
        };
        let backend = Deterministic33DofBackend::new(cfg).expect("backend determinístico válido");
        let mut harness = SimToRealHarness::new(backend, cfg).expect("harness válido");

        // 1. Excita movimento ativo nas 33 juntas com heartbeats saudáveis.
        let active_cmds = core::array::from_fn(|i| JointActuationCommand {
            joint_index: i as u8,
            torque_nm: 14.0,
            velocity_radps: 2.0,
            position_rad: 0.4,
        });
        for _ in 0..40 {
            let t = harness.step_1khz(&active_cmds, true).unwrap();
            assert_eq!(t.watchdog_stage, WatchdogStage::Nominal);
        }
        let peak_velocity_before_fault = harness
            .last_telemetry()
            .unwrap()
            .max_abs_joint_velocity_rad_s;
        assert!(
            peak_velocity_before_fault > 0.2,
            "dinâmica 33-DOF deve estar em movimento antes da falha de latência"
        );

        // 2. Injeta falha de latência / perda de heartbeat por 2150 ms:
        //    deve escalar 10 ms (ActiveStop) -> 500 ms (GuidedFalling) -> 2000 ms (DeEnergized).
        let mut last = harness.last_telemetry().unwrap();
        for _ in 0..2_150 {
            last = harness.step_1khz(&active_cmds, false).unwrap();
        }
        assert_eq!(last.watchdog_stage, WatchdogStage::DeEnergized);
        assert!(
            last.physics
                .applied_torques_nm
                .iter()
                .all(|&tau| tau == 0.0),
            "em DeEnergized nenhum torque motor pode alcançar as 33 juntas"
        );
        assert!(
            last.max_abs_joint_velocity_rad_s < 0.05,
            "dinâmica 33-DOF deve desacelerar até repouso seguro após DeEnergized, obtido {} rad/s",
            last.max_abs_joint_velocity_rad_s
        );

        let verdict =
            harness.evaluate_verdict("unit-watchdog-latency-fault", CONTROL_BUDGET_P99_NS);
        assert!(
            verdict.passed,
            "falha inesperada: {:?}",
            verdict.failure_reasons
        );
        assert_eq!(
            verdict.observed_watchdog_stages,
            vec!["NOMINAL", "ACTIVE_STOP", "GUIDED_FALLING", "DE_ENERGIZED"]
        );

        // 3. Reabilita via chave física, volta a mover e testa E-stop de hardware mid-step.
        harness.release_estop_with_physical_key();
        for _ in 0..30 {
            let t = harness.step_1khz(&active_cmds, true).unwrap();
            assert_eq!(t.watchdog_stage, WatchdogStage::Nominal);
        }
        harness.trip_hardware_estop();
        let mut post_estop = harness.step_1khz(&active_cmds, true).unwrap();
        assert!(post_estop.estop_active);
        assert_eq!(post_estop.watchdog_stage, WatchdogStage::DeEnergized);
        assert!(post_estop
            .physics
            .applied_torques_nm
            .iter()
            .all(|&tau| tau == 0.0));
        for _ in 0..250 {
            post_estop = harness.step_1khz(&active_cmds, true).unwrap();
        }
        assert!(
            post_estop.max_abs_joint_velocity_rad_s < 0.02,
            "E-stop deve parar completamente as 33 juntas, obtido {} rad/s",
            post_estop.max_abs_joint_velocity_rad_s
        );
    }

    #[test]
    fn default_mujoco_runner_script_and_mjcf_model_exist_in_repo() {
        assert_eq!(DEFAULT_MUJOCO_RUNNER_SCRIPT, "scripts/sim_mujoco_hil.py");

        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("raiz do repositório deve ser resolvível");
        let runner_path = repo_root.join(DEFAULT_MUJOCO_RUNNER_SCRIPT);
        let model_path = repo_root.join(DEFAULT_MJCF_MODEL_PATH);

        assert!(
            runner_path.is_file(),
            "DEFAULT_MUJOCO_RUNNER_SCRIPT aponta para arquivo inexistente: '{}'",
            runner_path.display()
        );
        assert!(
            model_path.is_file(),
            "DEFAULT_MJCF_MODEL_PATH aponta para arquivo inexistente: '{}'",
            model_path.display()
        );
    }
}
