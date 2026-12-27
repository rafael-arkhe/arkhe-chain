//! Contrato de interface do harness de simulação física Sim-to-Real de 33 DOF
//! acoplado ao [`arkhe_safety_core::SafetyPlane33Dof`] e ao [`crate::actuators::ActuatorMap`].
//!
//! Este módulo define:
//! - [`PhysicsBackend33Dof`]: abstração de integrador físico 33-DOF (backend determinístico
//!   em Rust puro e ponte opcional MuJoCo/MJCF sob a feature `mujoco-bridge`);
//! - [`DomainRandomizationConfig`]: perturbações físicas determinísticas (massa `±15%`,
//!   atrito de solo `0.3–1.2`, latência de barramento e gravidade);
//! - [`SimStepTelemetry`]: telemetria de tamanho fixo (zero alocação) por ciclo de 1 kHz;
//! - [`SimToRealVerdict`]: veredito auditável de cenário Sim-to-Real com orçamento de
//!   latência `p99 <= 1 ms` e validação de limites cinemáticos e de torque.

use crate::actuators::{ActuatorMap, DOF_COUNT};
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Passo temporal nominal do loop de controle proprioceptivo (`1 kHz` = `1 ms`).
pub const NOMINAL_SIM_DT_S: f64 = 0.001;

/// Orçamento máximo de latência `p99` por tick do loop de controle (`1 ms` = `1_000_000 ns`).
pub const CONTROL_BUDGET_P99_NS: u64 = 1_000_000;

/// Caminho padrão do modelo MJCF de 33 DOF para o backend opcional MuJoCo.
pub const DEFAULT_MJCF_MODEL_PATH: &str = "docs/humanoid/models/humanoid_33dof.mjcf";

/// Caminho padrão do script Python de ponte para o backend opcional MuJoCo.
pub const DEFAULT_MUJOCO_RUNNER_SCRIPT: &str = "scripts/sim_mujoco_runner.py";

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
