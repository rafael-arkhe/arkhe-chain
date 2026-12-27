//! Contrato determinístico de simulação física Sim-to-Real para a pilha humanóide de 33 DOF.
//!
//! Define a interface independente de motor físico compatível com MuJoCo/MJCF como
//! baseline reproduzível em CI CPU e extensível para Isaac Sim/OpenUSD, acoplada
//! obrigatoriamente ao `SafetyPlane`/`ContainmentGate` e ao orçamento de controle
//! determinístico de 1 kHz (`1000 µs`).

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::telemetry::NOMINAL_CYCLE_PERIOD_US;
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Orçamento determinístico de controle em tempo real de 1 kHz em microssegundos (`1000 µs`).
pub const SIM_CONTROL_BUDGET_US: u64 = NOMINAL_CYCLE_PERIOD_US;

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
    /// (`Instant::now()`) à latência injetada e aplica corte fail-closed quando o total
    /// excede o orçamento de 1 kHz.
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

/// Contrato extensível de backend físico Sim-to-Real (MuJoCo/MJCF em CPU ou Isaac Sim/USD).
pub trait SimPhysicsBackend {
    /// Retorna o motor físico implementado por este backend.
    fn engine_kind(&self) -> PhysicsEngineKind;

    /// Retorna o descritor da cena física carregada.
    fn scene_descriptor(&self) -> &SceneDescriptor;

    /// Reinicia o estado físico deterministicamente sob o perfil de perturbação informado.
    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError>;

    /// Avança a simulação física por `dt_s` segundos aplicando `torques_nm` às 33 juntas.
    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError>;

    /// Retorna o estado atual das 33 juntas sem avançar o integrador.
    fn current_state(&self) -> [SimJointState; DOF_COUNT];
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
