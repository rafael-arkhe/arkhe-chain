//! Contrato determinístico de simulação física Sim-to-Real para a pilha humanóide de 33 DOF.
//!
//! Define a interface independente de motor físico compatível com MuJoCo/MJCF como
//! baseline reproduzível em CI CPU e extensível para Isaac Sim/OpenUSD, acoplada
//! obrigatoriamente ao `SafetyPlane`/`ContainmentGate` e ao orçamento de controle
//! determinístico de 1 kHz (`1000 µs`).

use crate::actuators::{ActuatorMap, JointCommand, DOF_COUNT};
use crate::telemetry::NOMINAL_CYCLE_PERIOD_US;
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use thiserror::Error;

/// Orçamento determinístico de controle em tempo real de 1 kHz em microssegundos (`1000 µs`).
pub const SIM_CONTROL_BUDGET_US: u64 = NOMINAL_CYCLE_PERIOD_US;

/// Passo temporal nominal do loop de controle proprioceptivo (`1 kHz` = `1 ms`).
pub const NOMINAL_SIM_DT_S: f64 = 0.001;

/// Orçamento máximo de latência `p99` por tick do loop de controle (`1 ms` = `1_000_000 ns`).
pub const CONTROL_BUDGET_P99_NS: u64 = 1_000_000;

/// Caminho padrão do modelo MJCF de 33 DOF para o backend MuJoCo.
pub const DEFAULT_MJCF_MODEL_PATH: &str = "docs/humanoid/models/humanoid_33dof.mjcf";

/// Caminho padrão do script Python de ponte HIL para o backend MuJoCo.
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

/// Limite superior de ciclos de atraso determinístico de barramento suportados pelo contrato.
pub const MAX_BUS_DELAY_CYCLES: usize = 32;

/// Modo de relógio utilizado pelo harness Sim-to-Real para contabilizar e aplicar
/// o orçamento de controle de 1 kHz (`1000 µs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SimClockMode {
    /// Modo determinístico (padrão para CI e replay bit-a-bit): utiliza apenas a
    /// latência lógica/injetada (`injected_step_latency_us`) na decisão fail-closed
    /// do orçamento de 1 kHz; o tempo de parede (`wall_us`) permanece somente como
    /// telemetria observacional fora do `state_digest`.
    #[default]
    DeterministicInjected,
    /// Modo monotônico em tempo real (HIL/bancada): soma o tempo de parede monotônico
    /// (`Instant::now()` / [`SimClock`]) à latência injetada e aplica corte fail-closed
    /// quando o total excede o orçamento de 1 kHz.
    RealtimeMonotonic,
}

impl SimClockMode {
    /// Identificador canônico do modo de relógio para telemetria e auditoria.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicInjected => "deterministic-injected",
            Self::RealtimeMonotonic => "realtime-monotonic",
        }
    }

    /// Calcula a latência efetiva utilizada na decisão do orçamento de 1 kHz.
    ///
    /// Em [`SimClockMode::DeterministicInjected`], ignora `wall_us` para impedir que
    /// jitter de escalonador ou carga de CPU altere o resultado fail-closed.
    /// Em [`SimClockMode::RealtimeMonotonic`], soma `wall_us` e `injected_step_latency_us`.
    pub const fn decision_latency_us(self, wall_us: u64, injected_step_latency_us: u64) -> u64 {
        match self {
            Self::DeterministicInjected => injected_step_latency_us,
            Self::RealtimeMonotonic => wall_us.saturating_add(injected_step_latency_us),
        }
    }
}

/// Relógio monotônico injetável para medição determinística de latência de ciclo no harness.
pub trait SimClock: Send + Sync {
    /// Retorna o instante monotônico atual em nanossegundos.
    fn now_ns(&self) -> u64;

    /// Calcula a duração decorrida em nanossegundos desde `start_ns` (saturando em zero).
    fn elapsed_ns(&self, start_ns: u64) -> u64 {
        self.now_ns().saturating_sub(start_ns)
    }
}

/// Relógio monotônico padrão baseado em [`std::time::Instant`].
#[derive(Debug, Clone, Copy)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// Cria um novo relógio monotônico ancorado no instante atual.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SimClock for SystemMonotonicClock {
    fn now_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
    }
}

/// Relógio determinístico injetável para testes reproduzíveis e auditoria de orçamento em CI.
///
/// Suporta avanço manual (`advance_ns` / `set_ns`) ou incremento automático fixo a cada
/// leitura (`with_auto_advance_ns`), eliminando dependência de jitter de CPU do host.
#[derive(Debug)]
pub struct DeterministicSimClock {
    current_ns: AtomicU64,
    auto_advance_ns: u64,
}

impl DeterministicSimClock {
    /// Cria um relógio determinístico fixo em `initial_ns` (sem avanço automático).
    pub const fn new(initial_ns: u64) -> Self {
        Self {
            current_ns: AtomicU64::new(initial_ns),
            auto_advance_ns: 0,
        }
    }

    /// Cria um relógio determinístico que avança `auto_advance_ns` a cada leitura de `now_ns`.
    pub const fn with_auto_advance_ns(initial_ns: u64, auto_advance_ns: u64) -> Self {
        Self {
            current_ns: AtomicU64::new(initial_ns),
            auto_advance_ns,
        }
    }

    /// Avança manualmente o relógio em `delta_ns` nanossegundos (com saturação monotônica).
    pub fn advance_ns(&self, delta_ns: u64) -> u64 {
        let mut prev = self.current_ns.load(Ordering::Acquire);
        loop {
            let next = prev.saturating_add(delta_ns);
            match self.current_ns.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Define explicitamente o instante atual em nanossegundos.
    pub fn set_ns(&self, ns: u64) {
        self.current_ns.store(ns, Ordering::Release);
    }

    /// Lê o instante atual sem disparar avanço automático.
    pub fn peek_ns(&self) -> u64 {
        self.current_ns.load(Ordering::Acquire)
    }
}

impl Default for DeterministicSimClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SimClock for DeterministicSimClock {
    fn now_ns(&self) -> u64 {
        if self.auto_advance_ns == 0 {
            return self.current_ns.load(Ordering::Acquire);
        }
        let mut prev = self.current_ns.load(Ordering::Acquire);
        loop {
            let next = prev.saturating_add(self.auto_advance_ns);
            match self.current_ns.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return prev,
                Err(actual) => prev = actual,
            }
        }
    }
}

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

impl From<DomainRandomizationConfig> for DomainPerturbationProfile {
    fn from(cfg: DomainRandomizationConfig) -> Self {
        Self {
            seed: cfg.seed,
            friction_scale: cfg.joint_damping_scale,
            coulomb_friction_nm: 0.0,
            bus_delay_cycles: usize::try_from(cfg.bus_latency_ms)
                .unwrap_or(MAX_BUS_DELAY_CYCLES)
                .min(MAX_BUS_DELAY_CYCLES),
            mass_scale: cfg.mass_scale,
            inertia_jitter_ratio: 0.0,
            injected_step_latency_us: 0,
        }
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

impl JointPhysicsState33Dof {
    /// Verifica se as posições, velocidades e torques das 33 juntas são estritamente finitos.
    pub fn is_finite(&self) -> bool {
        self.positions_rad.iter().all(|v| v.is_finite())
            && self.velocities_rad_s.iter().all(|v| v.is_finite())
            && self.applied_torques_nm.iter().all(|v| v.is_finite())
    }

    /// Converte o estado físico 33-DOF para o arranjo compacto `[SimJointState; DOF_COUNT]`.
    pub fn to_sim_joint_states(&self) -> [SimJointState; DOF_COUNT] {
        core::array::from_fn(|i| SimJointState {
            position_rad: self.positions_rad[i],
            velocity_rad_s: self.velocities_rad_s[i],
            applied_torque_nm: self.applied_torques_nm[i],
        })
    }

    /// Constrói um [`JointPhysicsState33Dof`] a partir de `[SimJointState; DOF_COUNT]`.
    pub fn from_sim_joint_states(states: &[SimJointState; DOF_COUNT]) -> Self {
        let mut out = Self::default();
        for (i, st) in states.iter().enumerate() {
            out.positions_rad[i] = st.position_rad;
            out.velocities_rad_s[i] = st.velocity_rad_s;
            out.applied_torques_nm[i] = st.applied_torque_nm;
        }
        out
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

/// Motor físico alvo do harness Sim-to-Real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhysicsEngineKind {
    /// Baseline determinístico em CPU compatível com modelos MuJoCo/MJCF.
    MujocoMjcf,
    /// Contrato extensível para estágios físicos Isaac Sim / OpenUSD.
    IsaacSimUsd,
}

impl PhysicsEngineKind {
    /// Identificador canônico do motor para telemetria e auditoria.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MujocoMjcf => "mujoco-mjcf",
            Self::IsaacSimUsd => "isaac-sim-usd",
        }
    }
}

/// Descritor imutável da cena física carregada pelo backend Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneDescriptor {
    pub engine: PhysicsEngineKind,
    /// URI da definição física (ex.: `mjcf://arkhe_humanoid_33dof.xml` ou `usd://arkhe/humanoid_33dof.usd`).
    pub asset_uri: String,
    /// Número de graus de liberdade controlados (deve coincidir com [`DOF_COUNT`]).
    pub dof_count: usize,
    /// Passo de integração nominal em microssegundos (`<= SIM_CONTROL_BUDGET_US`).
    pub timestep_us: u64,
}

impl SceneDescriptor {
    /// Cria o descritor canônico MuJoCo/MJCF para o humanóide de 33 DOF em 1 kHz.
    pub fn canonical_mujoco_33dof() -> Self {
        Self {
            engine: PhysicsEngineKind::MujocoMjcf,
            asset_uri: "mjcf://arkhe_humanoid_33dof_v1.xml".to_string(),
            dof_count: DOF_COUNT,
            timestep_us: SIM_CONTROL_BUDGET_US,
        }
    }

    /// Cria um descritor compatível com Isaac Sim / OpenUSD para o humanóide de 33 DOF em 1 kHz.
    pub fn canonical_isaac_usd_33dof(asset_uri: impl Into<String>) -> Self {
        Self {
            engine: PhysicsEngineKind::IsaacSimUsd,
            asset_uri: asset_uri.into(),
            dof_count: DOF_COUNT,
            timestep_us: SIM_CONTROL_BUDGET_US,
        }
    }

    /// Valida invariantes estruturais da cena física (falha fechada em divergência).
    pub fn validate(&self) -> Result<(), SimContractError> {
        if self.asset_uri.trim().is_empty() {
            return Err(SimContractError::InvalidScene(
                "asset_uri da cena física não pode ser vazio".to_string(),
            ));
        }
        if self.dof_count != DOF_COUNT {
            return Err(SimContractError::InvalidScene(format!(
                "dof_count inválido: esperado {DOF_COUNT}, obtido {}",
                self.dof_count
            )));
        }
        if self.timestep_us == 0 || self.timestep_us > SIM_CONTROL_BUDGET_US {
            return Err(SimContractError::InvalidScene(format!(
                "timestep_us={} fora da faixa permitida 1..={SIM_CONTROL_BUDGET_US}",
                self.timestep_us
            )));
        }
        Ok(())
    }
}

/// Perfil determinístico de perturbações de domínio Sim-to-Real.
///
/// Cobre variações reproduzíveis de atrito, atraso de barramento e massa/inércia,
/// todas parametrizadas por `seed` fixa.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DomainPerturbationProfile {
    /// Semente fixa para reprodutibilidade determinística bit-a-bit entre execuções.
    pub seed: u64,
    /// Multiplicador de atrito viscoso articular/contato (`> 0.0`, nominal `1.0`).
    pub friction_scale: f64,
    /// Atrito seco de Coulomb adicional por junta em N·m (`>= 0.0`, nominal `0.0`).
    pub coulomb_friction_nm: f64,
    /// Atraso determinístico de barramento em ciclos de 1 kHz (`0..=MAX_BUS_DELAY_CYCLES`).
    pub bus_delay_cycles: usize,
    /// Multiplicador global de massa/inércia dos elos (`> 0.0`, nominal `1.0`).
    pub mass_scale: f64,
    /// Amplitude determinística de variação relativa de inércia por junta derivada da `seed` (`0.0..=0.5`).
    pub inertia_jitter_ratio: f64,
    /// Latência sintética adicional por passo (em µs) para validar estouro do orçamento de 1 kHz.
    pub injected_step_latency_us: u64,
}

impl DomainPerturbationProfile {
    /// Perfil nominal sem perturbações extras para uma semente determinística fixa.
    pub const fn nominal(seed: u64) -> Self {
        Self {
            seed,
            friction_scale: 1.0,
            coulomb_friction_nm: 0.0,
            bus_delay_cycles: 0,
            mass_scale: 1.0,
            inertia_jitter_ratio: 0.0,
            injected_step_latency_us: 0,
        }
    }

    /// Valida que todos os parâmetros de perturbação são finitos e fisicamente admissíveis.
    pub fn validate(&self) -> Result<(), SimContractError> {
        if !self.friction_scale.is_finite() || self.friction_scale <= 0.0 {
            return Err(SimContractError::InvalidPerturbation(
                "friction_scale deve ser finito e estritamente positivo".to_string(),
            ));
        }
        if !self.coulomb_friction_nm.is_finite() || self.coulomb_friction_nm < 0.0 {
            return Err(SimContractError::InvalidPerturbation(
                "coulomb_friction_nm deve ser finito e não negativo".to_string(),
            ));
        }
        if self.bus_delay_cycles > MAX_BUS_DELAY_CYCLES {
            return Err(SimContractError::InvalidPerturbation(format!(
                "bus_delay_cycles={} excede o máximo permitido ({MAX_BUS_DELAY_CYCLES})",
                self.bus_delay_cycles
            )));
        }
        if !self.mass_scale.is_finite() || self.mass_scale <= 0.0 {
            return Err(SimContractError::InvalidPerturbation(
                "mass_scale deve ser finito e estritamente positivo".to_string(),
            ));
        }
        if !self.inertia_jitter_ratio.is_finite()
            || !(0.0..=0.5).contains(&self.inertia_jitter_ratio)
        {
            return Err(SimContractError::InvalidPerturbation(
                "inertia_jitter_ratio deve ser finito e estar em 0.0..=0.5".to_string(),
            ));
        }
        Ok(())
    }
}

/// Veredito do gancho obrigatório de `ContainmentGate` / veto paralelo antes da atuação física.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainmentVetoVerdict {
    /// Veto paralelo inativo; atuação pode prosseguir sujeita aos clamps do `SafetyPlane`.
    Allow,
    /// Veto paralelo ativo; obriga parada segura imediata com torque zero (fail-closed).
    Veto { code: String, reason: String },
}

impl ContainmentVetoVerdict {
    /// Retorna `true` somente quando a atuação é explicitamente permitida.
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Entrada determinística de um ciclo de 1 kHz do harness Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimStepInput {
    /// Índice sequencial do passo de simulação.
    pub step_index: u64,
    /// Timestamp monotônico do passo em microssegundos (valores regressivos falham fechado).
    pub step_timestamp_us: u64,
    /// Tempo decorrido desde o último heartbeat válido em milissegundos (watchdog do `SafetyPlane`).
    pub elapsed_since_heartbeat_ms: u64,
    /// Indica acionamento de E-stop físico de hardware no ciclo atual.
    pub hardware_estop: bool,
    /// Comandos solicitados para os 33 DOF do humanóide.
    #[serde(with = "serde_dof_array")]
    pub commands: [JointCommand; DOF_COUNT],
}

impl SimStepInput {
    /// Constrói uma entrada nominal com comandos zerados para os 33 DOF.
    pub fn zeroed(step_index: u64, step_timestamp_us: u64) -> Self {
        Self {
            step_index,
            step_timestamp_us,
            elapsed_since_heartbeat_ms: 0,
            hardware_estop: false,
            commands: [JointCommand::default(); DOF_COUNT],
        }
    }

    /// Verifica se todos os comandos articulares possuem valores estritamente finitos.
    pub fn all_commands_finite(&self) -> bool {
        self.commands.iter().all(|cmd| {
            cmd.target_position_rad.is_finite()
                && cmd.target_velocity_rad_s.is_finite()
                && cmd.target_torque_nm.is_finite()
        })
    }
}

/// Estado cinemático e dinâmico de uma junta após o passo de física.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct SimJointState {
    pub position_rad: f64,
    pub velocity_rad_s: f64,
    pub applied_torque_nm: f64,
}

impl SimJointState {
    /// Verifica se todas as grandezas físicas da junta são finitas.
    pub fn is_finite(&self) -> bool {
        self.position_rad.is_finite()
            && self.velocity_rad_s.is_finite()
            && self.applied_torque_nm.is_finite()
    }
}

/// Motivo explícito de acionamento fail-closed no harness Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SimFaultReason {
    /// Comando articular continha `NaN` ou `±Inf`.
    NonFiniteInput,
    /// Timestamp não estritamente crescente em relação ao ciclo anterior.
    RegressiveTimestamp { previous_us: u64, received_us: u64 },
    /// Perfil de perturbação inválido ou não finito.
    InvalidPerturbationProfile { reason: String },
    /// Violação do veto paralelo do `ContainmentGate`.
    ParallelContainmentVeto { code: String, reason: String },
    /// Rejeição pelo `SafetyPlane33Dof` (ex.: E-stop de hardware ou comando inválido).
    SafetyPlaneRejected { code: String },
    /// Estouro do orçamento determinístico de controle de 1 kHz (`1000 µs`).
    ControlBudgetExceeded { measured_us: u64, budget_us: u64 },
    /// Falha do backend físico ou estado de saída não finito.
    BackendStepFailed { reason: String },
}

/// Saída determinística de um ciclo de 1 kHz do harness Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimStepOutput {
    pub step_index: u64,
    pub step_timestamp_us: u64,
    pub engine: PhysicsEngineKind,
    #[serde(with = "serde_watchdog_stage")]
    pub watchdog_stage: WatchdogStage,
    /// `true` sempre que o harness acionou parada segura fail-closed com torque zero.
    pub safe_stop_engaged: bool,
    /// Motivo da falha fechada, quando presente.
    pub fail_closed_fault: Option<SimFaultReason>,
    /// Veredito emitido pelo gancho obrigatório de `ContainmentGate`.
    pub containment_verdict: ContainmentVetoVerdict,
    /// Quantidade de juntas limitadas pelos clamps pré-PWM do `SafetyPlane33Dof`.
    pub clamped_joints_count: usize,
    /// Torques efetivamente aplicados às 33 juntas após clamps, atraso e verificação fail-closed.
    #[serde(with = "serde_dof_array")]
    pub applied_torques_nm: [f64; DOF_COUNT],
    /// Estado físico resultante das 33 juntas.
    #[serde(with = "serde_dof_array")]
    pub joint_states: [SimJointState; DOF_COUNT],
    /// Latência efetiva contabilizada no ciclo em microssegundos.
    pub effective_latency_us: u64,
    /// Indica conformidade com o orçamento determinístico de 1 kHz (`<= 1000 µs`).
    pub within_1khz_budget: bool,
    /// Digest BLAKE3 determinístico do estado do passo para verificação bit-a-bit.
    pub state_digest: [u8; 32],
}

/// Erros estruturais do contrato Sim-to-Real.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SimContractError {
    #[error("cena física inválida: {0}")]
    InvalidScene(String),
    #[error("perfil de perturbação inválido: {0}")]
    InvalidPerturbation(String),
    #[error("erro no backend físico: {0}")]
    BackendError(String),
}

impl From<SimBackendError> for SimContractError {
    fn from(err: SimBackendError) -> Self {
        match err {
            SimBackendError::InvalidDomainConfig(msg) => Self::InvalidPerturbation(msg),
            other => Self::BackendError(other.to_string()),
        }
    }
}

impl From<SimContractError> for SimBackendError {
    fn from(err: SimContractError) -> Self {
        match err {
            SimContractError::InvalidPerturbation(msg) => Self::InvalidDomainConfig(msg),
            SimContractError::InvalidScene(msg) | SimContractError::BackendError(msg) => {
                Self::MujocoUnavailable(msg)
            }
        }
    }
}

/// Gancho obrigatório de acoplamento entre o harness Sim-to-Real e o `ContainmentGate`.
///
/// Qualquer implementação deve falhar fechado retornando [`ContainmentVetoVerdict::Veto`]
/// ou `is_parallel_veto_active() == true` sempre que o veto paralelo ou política de contenção
/// bloquear a atuação.
pub trait ContainmentGateHook {
    /// Avalia se o ciclo atual é permitido pelo `ContainmentGate`.
    fn evaluate_step_veto(&mut self, input: &SimStepInput) -> ContainmentVetoVerdict;

    /// Indica se há veto paralelo ativo que impede qualquer comando de torque não nulo.
    fn is_parallel_veto_active(&self) -> bool;
}

/// Gancho pass-through utilizado no modo de suíte física quando não há `ContainmentGate`
/// externo acoplado, preservando todos os clamps e watchdogs do `SafetyPlane33Dof`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PassThroughContainmentGate;

impl ContainmentGateHook for PassThroughContainmentGate {
    fn evaluate_step_veto(&mut self, _input: &SimStepInput) -> ContainmentVetoVerdict {
        ContainmentVetoVerdict::Allow
    }

    fn is_parallel_veto_active(&self) -> bool {
        false
    }
}

/// Contrato canônico unificado para backends de simulação física Sim-to-Real 33-DOF
/// (Rust puro, MuJoCo/MJCF em CPU/HIL ou Isaac Sim/OpenUSD).
pub trait SimPhysicsBackend: Send {
    /// Nome estável do backend físico para auditoria e relatórios de veredito.
    fn backend_name(&self) -> &'static str;

    /// Retorna o motor físico implementado por este backend.
    fn engine_kind(&self) -> PhysicsEngineKind {
        self.scene_descriptor().engine
    }

    /// Retorna o descritor imutável da cena física carregada.
    fn scene_descriptor(&self) -> &SceneDescriptor;

    /// Referência ao mapa canônico de 33 atuadores utilizado para limites e parâmetros.
    fn actuator_map(&self) -> &ActuatorMap;

    /// Aplica uma nova configuração validada de randomização de domínio.
    fn apply_domain_randomization(
        &mut self,
        _config: DomainRandomizationConfig,
    ) -> Result<(), SimBackendError> {
        Ok(())
    }

    /// Reinicia o estado físico das 33 juntas e do contato com o solo deterministicamente
    /// sob o perfil de perturbação informado.
    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError>;

    /// Avança a dinâmica física de 33 DOF por `dt_s` segundos aplicando `torques_nm`
    /// (já clampeados pelo `SafetyPlane33Dof`), opcionalmente com freio passivo de parada segura.
    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        passive_brake_engaged: bool,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError>;

    /// Retorna o estado físico completo atual das 33 juntas e do contato com o solo.
    fn physics_state(&self) -> &JointPhysicsState33Dof;

    /// Retorna a projeção compacta `[SimJointState; DOF_COUNT]` do estado atual sem avançar o integrador.
    fn current_state(&self) -> [SimJointState; DOF_COUNT] {
        self.physics_state().to_sim_joint_states()
    }
}

mod serde_watchdog_stage {
    use arkhe_safety_core::WatchdogStage;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        stage: &WatchdogStage,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(stage.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WatchdogStage, D::Error> {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "NOMINAL" => Ok(WatchdogStage::Nominal),
            "ACTIVE_STOP" => Ok(WatchdogStage::ActiveStop),
            "GUIDED_FALLING" => Ok(WatchdogStage::GuidedFalling),
            "DE_ENERGIZED" => Ok(WatchdogStage::DeEnergized),
            other => Err(serde::de::Error::custom(format!(
                "estágio de watchdog desconhecido: {other}"
            ))),
        }
    }
}

mod serde_dof_array {
    use crate::actuators::DOF_COUNT;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::fmt;
    use std::marker::PhantomData;

    pub fn serialize<S, T>(array: &[T; DOF_COUNT], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        let mut seq = serializer.serialize_tuple(DOF_COUNT)?;
        for item in array {
            seq.serialize_element(item)?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<[T; DOF_COUNT], D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de> + Copy + Default,
    {
        struct DofArrayVisitor<T>(PhantomData<T>);

        impl<'de, T> Visitor<'de> for DofArrayVisitor<T>
        where
            T: Deserialize<'de> + Copy + Default,
        {
            type Value = [T; DOF_COUNT];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "um arranjo fixo de exatamente {DOF_COUNT} elementos"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [T::default(); DOF_COUNT];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(DOF_COUNT + 1, &self));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(DOF_COUNT, DofArrayVisitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_scenes_and_perturbation_validation() {
        let mjcf = SceneDescriptor::canonical_mujoco_33dof();
        assert_eq!(mjcf.engine, PhysicsEngineKind::MujocoMjcf);
        assert_eq!(mjcf.timestep_us, 1_000);
        assert!(mjcf.validate().is_ok());

        let isaac = SceneDescriptor::canonical_isaac_usd_33dof("usd://arkhe/humanoid_33dof.usd");
        assert_eq!(isaac.engine, PhysicsEngineKind::IsaacSimUsd);
        assert!(isaac.validate().is_ok());

        let mut bad_scene = mjcf;
        bad_scene.timestep_us = SIM_CONTROL_BUDGET_US + 1;
        assert!(bad_scene.validate().is_err());

        let nominal = DomainPerturbationProfile::nominal(42);
        assert!(nominal.validate().is_ok());

        let mut bad_pert = nominal;
        bad_pert.friction_scale = f64::NAN;
        assert!(bad_pert.validate().is_err());

        let mut bad_mass = nominal;
        bad_mass.mass_scale = 0.0;
        assert!(bad_mass.validate().is_err());

        let mut bad_delay = nominal;
        bad_delay.bus_delay_cycles = MAX_BUS_DELAY_CYCLES + 1;
        assert!(bad_delay.validate().is_err());
    }

    #[test]
    fn sim_step_input_detects_non_finite_commands() {
        let mut input = SimStepInput::zeroed(1, 1_000);
        assert!(input.all_commands_finite());

        input.commands[7].target_torque_nm = f32::NAN;
        assert!(!input.all_commands_finite());

        input.commands[7].target_torque_nm = f32::INFINITY;
        assert!(!input.all_commands_finite());
    }

    #[test]
    fn deterministic_sim_clock_manual_and_auto_advance() {
        let manual = DeterministicSimClock::new(1_000);
        assert_eq!(manual.now_ns(), 1_000);
        assert_eq!(manual.elapsed_ns(1_000), 0);
        assert_eq!(manual.advance_ns(250_000), 251_000);
        assert_eq!(manual.elapsed_ns(1_000), 250_000);
        manual.set_ns(5_000);
        assert_eq!(manual.peek_ns(), 5_000);
        // Saturação monotônica em overflow.
        manual.set_ns(u64::MAX - 10);
        assert_eq!(manual.advance_ns(100), u64::MAX);

        let auto = DeterministicSimClock::with_auto_advance_ns(0, 300_000);
        let t0 = auto.now_ns();
        assert_eq!(t0, 0);
        assert_eq!(auto.elapsed_ns(t0), 300_000);
        assert_eq!(auto.elapsed_ns(t0), 600_000);
        assert_eq!(auto.peek_ns(), 900_000);
    }

    #[test]
    fn domain_randomization_config_and_mujoco_hil_script_contract() {
        assert_eq!(DEFAULT_MUJOCO_RUNNER_SCRIPT, "scripts/sim_mujoco_hil.py");
        assert_eq!(
            DEFAULT_MJCF_MODEL_PATH,
            "docs/humanoid/models/humanoid_33dof.mjcf"
        );

        let cfg = DomainRandomizationConfig {
            mass_scale: 1.10,
            ground_friction_mu: 0.65,
            bus_latency_ms: 4,
            joint_damping_scale: 1.25,
            seed: 99,
            ..DomainRandomizationConfig::default()
        };
        assert!(cfg.validate().is_ok());

        let pert: DomainPerturbationProfile = cfg.into();
        assert_eq!(pert.seed, 99);
        assert_eq!(pert.mass_scale, 1.10);
        assert_eq!(pert.friction_scale, 1.25);
        assert_eq!(pert.bus_delay_cycles, 4);
        assert!(pert.validate().is_ok());

        let invalid = DomainRandomizationConfig {
            mass_scale: 1.50,
            ..DomainRandomizationConfig::default()
        };
        assert!(matches!(
            invalid.validate(),
            Err(SimBackendError::InvalidDomainConfig(_))
        ));
    }

    #[test]
    fn sim_clock_mode_computes_decision_latency_deterministically() {
        assert_eq!(SimClockMode::default(), SimClockMode::DeterministicInjected);
        assert_eq!(
            SimClockMode::DeterministicInjected.as_str(),
            "deterministic-injected"
        );
        assert_eq!(
            SimClockMode::RealtimeMonotonic.as_str(),
            "realtime-monotonic"
        );

        // No modo determinístico, o tempo de parede (wall_us) nunca afeta a decisão.
        assert_eq!(
            SimClockMode::DeterministicInjected.decision_latency_us(9_500, 0),
            0
        );
        assert_eq!(
            SimClockMode::DeterministicInjected.decision_latency_us(9_500, 1_001),
            1_001
        );

        // No modo monotônico em tempo real, soma wall_us com a latência injetada (saturating).
        assert_eq!(
            SimClockMode::RealtimeMonotonic.decision_latency_us(1_250, 50),
            1_300
        );
        assert_eq!(
            SimClockMode::RealtimeMonotonic.decision_latency_us(u64::MAX, 10),
            u64::MAX
        );
    }
}
