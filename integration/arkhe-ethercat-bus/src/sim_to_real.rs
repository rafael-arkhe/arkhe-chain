//! Módulo canônico de simulação física determinística Sim-to-Real de 33 DOF acoplado ao
//! `SafetyPlane33Dof`, ao `ContainmentGate` (via [`ContainmentGateHook`]), ao relógio
//! monotônico injetável [`SimClock`] e ao orçamento de controle de 1 kHz (`1000 µs`).
//!
//! Consolida em um único módulo:
//! - [`MujocoCpuBaselineBackend`]: integrador determinístico de dinâmica articular 33-DOF
//!   compatível com MuJoCo/MJCF em CI CPU (reproduzível bit-a-bit por `seed` fixa).
//! - [`Deterministic33DofBackend`]: backend 33-DOF em Rust puro (Euler semi-implícito e RK2)
//!   com contato pé-solo mola-amortecedor, cone de Coulomb e freio mecânico passivo.
//! - [`MujocoMjcfBackend`]: adaptador MuJoCo/MJCF fail-closed apontando para
//!   `docs/humanoid/models/humanoid_33dof.mjcf` e `scripts/sim_mujoco_hil.py`.
//! - [`SimToRealHarness`]: executor determinístico fail-closed acoplado ao `ContainmentGateHook`
//!   e ao orçamento de 1 kHz com [`SimClock`] injetável.
//! - [`SimToRealSuiteHarness`]: executor de cenários físicos 33-DOF (`safety -> execution`)
//!   com auditoria de percentis `p50`/`p99`/`max` via [`SimClock`] injetável.

use crate::actuators::{ActuatorMap, JointId, DOF_COUNT};
use crate::safety_mcu::safety_limits_from_actuator_map;
use arkhe_ethercat_types::sim_to_real::{
    ContainmentGateHook, ContainmentVetoVerdict, DomainPerturbationProfile,
    DomainRandomizationConfig, GroundContactState, IntegratorKind, JointPhysicsState33Dof,
    PhysicsBackend33Dof, PhysicsEngineKind, SceneDescriptor, SimBackendError, SimClock,
    SimClockMode, SimContractError, SimFaultReason, SimJointState, SimPhysicsBackend, SimStepInput,
    SimStepOutput, SimStepTelemetry, SimToRealVerdict, SystemMonotonicClock,
    DEFAULT_MJCF_MODEL_PATH, DEFAULT_MUJOCO_RUNNER_SCRIPT, NOMINAL_PELVIS_HEIGHT_M,
    NOMINAL_SIM_DT_S, SIM_CONTROL_BUDGET_US,
};
use arkhe_safety_core::{
    ClampedJointCommand, HardwareEStopState, JointActuationCommand, SafetyCommand,
    SafetyPlane33Dof, SafetyRejection, WatchdogStage,
};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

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

/// Gerador pseudoaleatório determinístico `SplitMix64` (sem dependências externas).
#[derive(Debug, Clone, Copy)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Retorna valor determinístico uniforme em `[-1.0, 1.0]`.
    fn next_signed_unit_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        let unit = (bits as f64) * (1.0 / ((1u64 << 53) as f64));
        unit * 2.0 - 1.0
    }
}

/// Parâmetros físicos nominais de uma junta para o baseline CPU compatível com MuJoCo/MJCF.
#[derive(Debug, Clone, Copy)]
struct JointDynamicsParams {
    nominal_inertia_kg_m2: f64,
    nominal_viscous_damping: f64,
    gravity_stiffness_nm: f64,
    min_position_rad: f64,
    max_position_rad: f64,
}

/// Baseline determinístico de dinâmica física 33-DOF em CPU compatível com MuJoCo/MJCF.
///
/// Modela inércia rotacional por junta, amortecimento viscoso, atrito seco de Coulomb,
/// torque restaurador gravitacional e batentes mecânicos do [`ActuatorMap::humanoid_33dof()`],
/// garantindo reprodutibilidade bit-a-bit em CI CPU para uma mesma `seed`.
#[derive(Debug, Clone)]
pub struct MujocoCpuBaselineBackend {
    scene: SceneDescriptor,
    params: [JointDynamicsParams; DOF_COUNT],
    inertia_multipliers: [f64; DOF_COUNT],
    state: [SimJointState; DOF_COUNT],
}

impl MujocoCpuBaselineBackend {
    /// Cria o baseline determinístico de 33 DOF para o humanóide em 1 kHz (`1000 µs`).
    pub fn new() -> Self {
        let map = ActuatorMap::humanoid_33dof();
        let mut params = [JointDynamicsParams {
            nominal_inertia_kg_m2: 0.25,
            nominal_viscous_damping: 0.35,
            gravity_stiffness_nm: 1.5,
            min_position_rad: -2.5,
            max_position_rad: 2.5,
        }; DOF_COUNT];

        for (idx, spec) in map
            .upper_body()
            .iter()
            .chain(map.lower_body().iter())
            .enumerate()
        {
            let is_lower = idx >= crate::actuators::UPPER_DOF_COUNT;
            params[idx] = JointDynamicsParams {
                nominal_inertia_kg_m2: if is_lower { 0.45 } else { 0.18 },
                nominal_viscous_damping: if is_lower { 0.55 } else { 0.28 },
                gravity_stiffness_nm: if is_lower { 3.2 } else { 1.4 },
                min_position_rad: f64::from(spec.limits.min_position_rad),
                max_position_rad: f64::from(spec.limits.max_position_rad),
            };
        }

        Self {
            scene: SceneDescriptor::canonical_mujoco_33dof(),
            params,
            inertia_multipliers: [1.0; DOF_COUNT],
            state: [SimJointState::default(); DOF_COUNT],
        }
    }

    /// Gera a descrição XML MJCF canônica dos 33 DOF compatível com MuJoCo (`timestep="0.001"`).
    pub fn canonical_33dof_mjcf_xml(&self) -> String {
        let map = ActuatorMap::humanoid_33dof();
        let mut xml = String::from(
            "<mujoco model=\"arkhe_humanoid_33dof\">\n  <option timestep=\"0.001\" integrator=\"RK4\"/>\n  <worldbody>\n",
        );
        for spec in map.upper_body().iter().chain(map.lower_body().iter()) {
            xml.push_str(&format!(
                "    <joint name=\"{}\" type=\"hinge\" range=\"{:.4} {:.4}\" damping=\"{:.3}\"/>\n",
                spec.id.name(),
                spec.limits.min_position_rad,
                spec.limits.max_position_rad,
                self.params[spec.id.index()].nominal_viscous_damping,
            ));
        }
        xml.push_str("  </worldbody>\n</mujoco>\n");
        xml
    }

    fn apply_seed_perturbation(&mut self, perturbation: &DomainPerturbationProfile) {
        let mut rng = SplitMix64::new(perturbation.seed);
        for slot in &mut self.inertia_multipliers {
            let jitter = rng.next_signed_unit_f64() * perturbation.inertia_jitter_ratio;
            *slot = (1.0 + jitter).max(0.25);
        }
    }
}

impl Default for MujocoCpuBaselineBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SimPhysicsBackend for MujocoCpuBaselineBackend {
    fn engine_kind(&self) -> PhysicsEngineKind {
        PhysicsEngineKind::MujocoMjcf
    }

    fn scene_descriptor(&self) -> &SceneDescriptor {
        &self.scene
    }

    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError> {
        perturbation.validate()?;
        self.apply_seed_perturbation(perturbation);
        self.state = [SimJointState::default(); DOF_COUNT];
        Ok(self.state)
    }

    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError> {
        if !dt_s.is_finite() || dt_s <= 0.0 {
            return Err(SimContractError::BackendError(
                "passo de integração dt_s deve ser finito e positivo".to_string(),
            ));
        }
        perturbation.validate()?;

        for i in 0..DOF_COUNT {
            let tau_in = torques_nm[i];
            if !tau_in.is_finite() {
                return Err(SimContractError::BackendError(format!(
                    "torque não finito recebido na junta {i}"
                )));
            }

            let p = self.params[i];
            let effective_inertia =
                p.nominal_inertia_kg_m2 * perturbation.mass_scale * self.inertia_multipliers[i];
            let viscous = p.nominal_viscous_damping * perturbation.friction_scale;
            let coulomb = perturbation.coulomb_friction_nm;

            let q = self.state[i].position_rad;
            let v = self.state[i].velocity_rad_s;
            let gravity_tau = p.gravity_stiffness_nm * perturbation.mass_scale * q.sin();

            // Atrito seco de Coulomb com zona de aderência determinística quando parado.
            let driving_tau = tau_in - gravity_tau;
            let net_tau = if v.abs() < 1e-9 && driving_tau.abs() <= coulomb {
                0.0
            } else {
                let friction_dir = if v.abs() >= 1e-9 {
                    v.signum()
                } else {
                    driving_tau.signum()
                };
                driving_tau - viscous * v - coulomb * friction_dir
            };

            let acc = net_tau / effective_inertia;
            let mut next_v = v + acc * dt_s;
            let mut next_q = q + next_v * dt_s;

            // Batentes mecânicos imutáveis do humanóide.
            if next_q < p.min_position_rad {
                next_q = p.min_position_rad;
                if next_v < 0.0 {
                    next_v = 0.0;
                }
            } else if next_q > p.max_position_rad {
                next_q = p.max_position_rad;
                if next_v > 0.0 {
                    next_v = 0.0;
                }
            }

            let next_state = SimJointState {
                position_rad: next_q,
                velocity_rad_s: next_v,
                applied_torque_nm: tau_in,
            };
            if !next_state.is_finite() {
                return Err(SimContractError::BackendError(format!(
                    "estado não finito gerado na junta {i}"
                )));
            }
            self.state[i] = next_state;
        }

        Ok(self.state)
    }

    fn current_state(&self) -> [SimJointState; DOF_COUNT] {
        self.state
    }
}

/// Resumo determinístico de uma execução completa no [`SimToRealHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimRunSummary {
    pub steps_executed: usize,
    pub final_state_digest: [u8; 32],
    pub trajectory_digest: [u8; 32],
    pub max_latency_us: u64,
    pub p99_latency_us: u64,
    /// Maior tempo de parede observado em microssegundos (telemetria observacional fora do `state_digest`).
    pub max_observed_wall_latency_us: u64,
    pub safe_stop_steps: usize,
    pub budget_violations: usize,
}

/// Harness determinístico Sim-to-Real acoplado obrigatoriamente ao `SafetyPlane33Dof`,
/// ao `ContainmentGateHook`, ao relógio injetável [`SimClock`] e ao orçamento de tempo real
/// de 1 kHz (`1000 µs`).
pub struct SimToRealHarness<
    B: SimPhysicsBackend,
    G: ContainmentGateHook,
    C: SimClock = SystemMonotonicClock,
> {
    backend: B,
    containment_gate: G,
    clock: C,
    safety_plane: SafetyPlane33Dof,
    perturbation: DomainPerturbationProfile,
    delay_queue: VecDeque<[f64; DOF_COUNT]>,
    last_timestamp_us: Option<u64>,
    fail_closed_latched: bool,
    budget_us: u64,
    clock_mode: SimClockMode,
    last_observed_wall_latency_us: u64,
}

impl<B: SimPhysicsBackend, G: ContainmentGateHook> SimToRealHarness<B, G, SystemMonotonicClock> {
    /// Constrói o harness em modo [`SimClockMode::DeterministicInjected`] validando
    /// a cena física e o perfil de perturbação (fail-closed), utilizando
    /// [`SystemMonotonicClock`] como relógio padrão.
    pub fn new(
        backend: B,
        containment_gate: G,
        perturbation: DomainPerturbationProfile,
    ) -> Result<Self, SimContractError> {
        Self::new_with_clock_mode(
            backend,
            containment_gate,
            perturbation,
            SimClockMode::DeterministicInjected,
        )
    }

    /// Constrói o harness com [`SystemMonotonicClock`] e [`SimClockMode`] explícito,
    /// validando a cena física e o perfil de perturbação (fail-closed).
    pub fn new_with_clock_mode(
        backend: B,
        containment_gate: G,
        perturbation: DomainPerturbationProfile,
        clock_mode: SimClockMode,
    ) -> Result<Self, SimContractError> {
        Self::with_clock_and_mode(
            backend,
            containment_gate,
            perturbation,
            SystemMonotonicClock::new(),
            clock_mode,
        )
    }
}

impl<B: SimPhysicsBackend, G: ContainmentGateHook, C: SimClock> SimToRealHarness<B, G, C> {
    /// Constrói o harness com um [`SimClock`] explícito (por exemplo, [`DeterministicSimClock`])
    /// em modo [`SimClockMode::RealtimeMonotonic`] para que o tempo medido pelo relógio injetado
    /// participe da decisão de orçamento de 1 kHz.
    pub fn with_clock(
        backend: B,
        containment_gate: G,
        perturbation: DomainPerturbationProfile,
        clock: C,
    ) -> Result<Self, SimContractError> {
        Self::with_clock_and_mode(
            backend,
            containment_gate,
            perturbation,
            clock,
            SimClockMode::RealtimeMonotonic,
        )
    }

    /// Constrói o harness com um [`SimClock`] e [`SimClockMode`] explícitos,
    /// validando a cena física e o perfil de perturbação em modo fail-closed.
    pub fn with_clock_and_mode(
        mut backend: B,
        containment_gate: G,
        perturbation: DomainPerturbationProfile,
        clock: C,
        clock_mode: SimClockMode,
    ) -> Result<Self, SimContractError> {
        backend.scene_descriptor().validate()?;
        perturbation.validate()?;
        backend.reset(&perturbation)?;

        let limits = safety_limits_from_actuator_map(&ActuatorMap::humanoid_33dof());
        let safety_plane = SafetyPlane33Dof::new(limits);
        let mut delay_queue = VecDeque::with_capacity(perturbation.bus_delay_cycles + 1);
        for _ in 0..perturbation.bus_delay_cycles {
            delay_queue.push_back([0.0; DOF_COUNT]);
        }

        Ok(Self {
            backend,
            containment_gate,
            clock,
            safety_plane,
            perturbation,
            delay_queue,
            last_timestamp_us: None,
            fail_closed_latched: false,
            budget_us: SIM_CONTROL_BUDGET_US,
            clock_mode,
            last_observed_wall_latency_us: 0,
        })
    }

    /// Acesso somente leitura ao relógio injetado no harness.
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    /// Retorna o perfil de perturbação ativo.
    pub const fn perturbation(&self) -> &DomainPerturbationProfile {
        &self.perturbation
    }

    /// Retorna o modo de relógio ativo do harness.
    pub const fn clock_mode(&self) -> SimClockMode {
        self.clock_mode
    }

    /// Atualiza o modo de relógio utilizado na verificação do orçamento de 1 kHz.
    pub fn set_clock_mode(&mut self, clock_mode: SimClockMode) {
        self.clock_mode = clock_mode;
    }

    /// Retorna o último tempo de parede observado em microssegundos (telemetria observacional).
    pub const fn last_observed_wall_latency_us(&self) -> u64 {
        self.last_observed_wall_latency_us
    }

    /// Retorna o orçamento de controle em microssegundos (fixo em `1000 µs` = 1 kHz).
    pub const fn control_budget_us(&self) -> u64 {
        self.budget_us
    }

    /// Indica se o harness entrou em trava fail-closed.
    pub const fn is_fail_closed_latched(&self) -> bool {
        self.fail_closed_latched
    }

    /// Acesso somente leitura ao `SafetyPlane33Dof`.
    pub const fn safety_plane(&self) -> &SafetyPlane33Dof {
        &self.safety_plane
    }

    /// Acesso somente leitura ao gancho de `ContainmentGate`.
    pub const fn containment_gate(&self) -> &G {
        &self.containment_gate
    }

    /// Acesso mutável ao gancho de `ContainmentGate` (por exemplo, para acionar veto paralelo em testes).
    pub fn containment_gate_mut(&mut self) -> &mut G {
        &mut self.containment_gate
    }

    /// Acesso somente leitura ao backend físico.
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Reinicia o harness deterministicamente com novo perfil de perturbação e limpa a trava fail-closed.
    pub fn reset_with_perturbation(
        &mut self,
        perturbation: DomainPerturbationProfile,
    ) -> Result<(), SimContractError> {
        perturbation.validate()?;
        self.backend.reset(&perturbation)?;
        let limits = safety_limits_from_actuator_map(&ActuatorMap::humanoid_33dof());
        self.safety_plane = SafetyPlane33Dof::new(limits);
        self.perturbation = perturbation;
        self.delay_queue.clear();
        let required_capacity = perturbation.bus_delay_cycles + 1;
        if self.delay_queue.capacity() < required_capacity {
            self.delay_queue = VecDeque::with_capacity(required_capacity);
        }
        for _ in 0..perturbation.bus_delay_cycles {
            self.delay_queue.push_back([0.0; DOF_COUNT]);
        }
        self.last_timestamp_us = None;
        self.fail_closed_latched = false;
        self.last_observed_wall_latency_us = 0;
        Ok(())
    }

    /// Executa um passo determinístico de 1 kHz aplicando estritamente a cadeia fail-closed:
    /// 1. Validação de timestamp monotônico e finitude de entrada.
    /// 2. Avaliação obrigatória do veto paralelo no `ContainmentGateHook`.
    /// 3. Clamps pré-PWM e watchdog hierárquico no `SafetyPlane33Dof`.
    /// 4. Atraso determinístico de barramento (`bus_delay_cycles`).
    /// 5. Verificação de orçamento de 1 kHz (`<= 1000 µs`) antes e após o passo físico.
    pub fn step(&mut self, input: &SimStepInput) -> SimStepOutput {
        let cycle_start_ns = self.clock.now_ns();
        let dt_s = self.backend.scene_descriptor().timestep_us as f64 * 1e-6;
        let engine = self.backend.engine_kind();

        // 1. Verificar monotonicidade estrita do timestamp.
        if let Some(prev_us) = self.last_timestamp_us {
            if input.step_timestamp_us <= prev_us {
                self.latch_fail_closed();
                return self.finalize_safe_stop(
                    input,
                    engine,
                    ContainmentVetoVerdict::Veto {
                        code: "REJECTED_REGRESSIVE_TIMESTAMP".to_string(),
                        reason: format!(
                            "timestamp regressivo: anterior={prev_us} us, recebido={} us",
                            input.step_timestamp_us
                        ),
                    },
                    SimFaultReason::RegressiveTimestamp {
                        previous_us: prev_us,
                        received_us: input.step_timestamp_us,
                    },
                    dt_s,
                    cycle_start_ns,
                );
            }
        }
        self.last_timestamp_us = Some(input.step_timestamp_us);

        // 2. Rejeitar qualquer entrada não finita (NaN / ±Inf).
        if !input.all_commands_finite() {
            self.latch_fail_closed();
            return self.finalize_safe_stop(
                input,
                engine,
                ContainmentVetoVerdict::Veto {
                    code: "REJECTED_NON_FINITE_COMMAND".to_string(),
                    reason: "comando articular não finito (NaN ou Inf)".to_string(),
                },
                SimFaultReason::NonFiniteInput,
                dt_s,
                cycle_start_ns,
            );
        }

        // 3. Revalidar perfil de perturbação.
        if let Err(err) = self.perturbation.validate() {
            self.latch_fail_closed();
            return self.finalize_safe_stop(
                input,
                engine,
                ContainmentVetoVerdict::Veto {
                    code: "REJECTED_INVALID_PERTURBATION".to_string(),
                    reason: err.to_string(),
                },
                SimFaultReason::InvalidPerturbationProfile {
                    reason: err.to_string(),
                },
                dt_s,
                cycle_start_ns,
            );
        }

        // 4. E-stop físico de hardware tem precedência absoluta.
        if input.hardware_estop {
            self.safety_plane.core_mut().trip_hardware_estop();
            self.latch_fail_closed();
            return self.finalize_safe_stop(
                input,
                engine,
                ContainmentVetoVerdict::Veto {
                    code: arkhe_safety_core::REJECTED_HARDWARE_ESTOP.to_string(),
                    reason: "E-stop físico de hardware acionado".to_string(),
                },
                SimFaultReason::SafetyPlaneRejected {
                    code: arkhe_safety_core::REJECTED_HARDWARE_ESTOP.to_string(),
                },
                dt_s,
                cycle_start_ns,
            );
        }

        // 5. Acoplamento obrigatório ao veto paralelo do ContainmentGate.
        let containment_verdict = self.containment_gate.evaluate_step_veto(input);
        let parallel_veto_active = self.containment_gate.is_parallel_veto_active();
        if parallel_veto_active || !containment_verdict.is_allowed() {
            let (code, reason) = match &containment_verdict {
                ContainmentVetoVerdict::Veto { code, reason } => (code.clone(), reason.clone()),
                ContainmentVetoVerdict::Allow => (
                    "REJECTED_PARALLEL_CONTAINMENT_VETO".to_string(),
                    "veto paralelo ativo no ContainmentGate".to_string(),
                ),
            };
            self.latch_fail_closed();
            return self.finalize_safe_stop(
                input,
                engine,
                ContainmentVetoVerdict::Veto {
                    code: code.clone(),
                    reason: reason.clone(),
                },
                SimFaultReason::ParallelContainmentVeto { code, reason },
                dt_s,
                cycle_start_ns,
            );
        }

        // 6. Se já houver trava fail-closed anterior, manter parada segura com torque zero.
        if self.fail_closed_latched {
            return self.finalize_safe_stop(
                input,
                engine,
                ContainmentVetoVerdict::Veto {
                    code: "REJECTED_FAIL_CLOSED_LATCHED".to_string(),
                    reason: "trava fail-closed ativa até reinicialização explícita".to_string(),
                },
                SimFaultReason::SafetyPlaneRejected {
                    code: "REJECTED_FAIL_CLOSED_LATCHED".to_string(),
                },
                dt_s,
                cycle_start_ns,
            );
        }

        // 7. Clamps pré-PWM e watchdog hierárquico no SafetyPlane33Dof.
        let mut mcu_req = [JointActuationCommand::default(); DOF_COUNT];
        for i in 0..DOF_COUNT {
            mcu_req[i] = JointActuationCommand {
                joint_index: i as u8,
                torque_nm: f64::from(input.commands[i].target_torque_nm),
                velocity_radps: f64::from(input.commands[i].target_velocity_rad_s),
                position_rad: f64::from(input.commands[i].target_position_rad),
            };
        }

        // Atraso de barramento em ciclos de 1 kHz soma-se ao tempo efetivo de watchdog.
        let effective_elapsed_ms = input
            .elapsed_since_heartbeat_ms
            .saturating_add(self.perturbation.bus_delay_cycles as u64);

        let mut clamped = [ClampedJointCommand::default(); DOF_COUNT];
        let clamped_joints_count =
            match self
                .safety_plane
                .clamp_all_joints(&mcu_req, effective_elapsed_ms, &mut clamped)
            {
                Ok(count) => count,
                Err(rej) => {
                    let code = match rej {
                        SafetyRejection::HardwareEStopActive => {
                            arkhe_safety_core::REJECTED_HARDWARE_ESTOP
                        }
                        SafetyRejection::NonFiniteCommand => {
                            arkhe_safety_core::REJECTED_NON_FINITE_COMMAND
                        }
                        SafetyRejection::RejectedAuthorityViolation => {
                            arkhe_safety_core::REJECTED_AUTHORITY_VIOLATION
                        }
                        SafetyRejection::InvalidJointIndex => {
                            arkhe_safety_core::REJECTED_INVALID_JOINT_INDEX
                        }
                    };
                    self.latch_fail_closed();
                    return self.finalize_safe_stop(
                        input,
                        engine,
                        containment_verdict,
                        SimFaultReason::SafetyPlaneRejected {
                            code: code.to_string(),
                        },
                        dt_s,
                        cycle_start_ns,
                    );
                }
            };

        let watchdog_stage = self.safety_plane.core().stage();
        let mut clamped_torques = [0.0_f64; DOF_COUNT];
        for i in 0..DOF_COUNT {
            clamped_torques[i] = clamped[i].torque_nm;
        }

        // 8. Aplicar fila determinística de atraso de barramento.
        let scheduled_torques = if self.perturbation.bus_delay_cycles == 0 {
            clamped_torques
        } else {
            self.delay_queue.push_back(clamped_torques);
            self.delay_queue.pop_front().unwrap_or([0.0; DOF_COUNT])
        };

        // 9. Verificar orçamento determinístico de 1 kHz (1000 µs) ANTES de aplicar torque.
        let pre_step_latency_us = self.measure_decision_latency_us(cycle_start_ns);
        if pre_step_latency_us > self.budget_us {
            self.latch_fail_closed();
            return self.finalize_safe_stop(
                input,
                engine,
                containment_verdict,
                SimFaultReason::ControlBudgetExceeded {
                    measured_us: pre_step_latency_us,
                    budget_us: self.budget_us,
                },
                dt_s,
                cycle_start_ns,
            );
        }

        // Se o watchdog escalou para DeEnergized, forçar torque zero imediatamente.
        let mut applied_torques = if watchdog_stage == WatchdogStage::DeEnergized {
            [0.0; DOF_COUNT]
        } else {
            scheduled_torques
        };

        // 10. Executar o passo no backend físico.
        let joint_states =
            match self
                .backend
                .step_physics(dt_s, &applied_torques, &self.perturbation)
            {
                Ok(states) if states.iter().all(SimJointState::is_finite) => states,
                Ok(_) => {
                    self.latch_fail_closed();
                    return self.finalize_safe_stop(
                        input,
                        engine,
                        containment_verdict,
                        SimFaultReason::BackendStepFailed {
                            reason: "backend retornou estado físico não finito".to_string(),
                        },
                        dt_s,
                        cycle_start_ns,
                    );
                }
                Err(err) => {
                    self.latch_fail_closed();
                    return self.finalize_safe_stop(
                        input,
                        engine,
                        containment_verdict,
                        SimFaultReason::BackendStepFailed {
                            reason: err.to_string(),
                        },
                        dt_s,
                        cycle_start_ns,
                    );
                }
            };

        // 11. Conferência pós-passo do orçamento de 1 kHz.
        let effective_latency_us = self.measure_decision_latency_us(cycle_start_ns);
        let within_1khz_budget = effective_latency_us <= self.budget_us;
        let mut safe_stop_engaged = watchdog_stage == WatchdogStage::DeEnergized
            || self.safety_plane.core().estop_state() == HardwareEStopState::Tripped;
        let mut fail_closed_fault = None;

        if !within_1khz_budget {
            self.latch_fail_closed();
            safe_stop_engaged = true;
            applied_torques = [0.0; DOF_COUNT];
            fail_closed_fault = Some(SimFaultReason::ControlBudgetExceeded {
                measured_us: effective_latency_us,
                budget_us: self.budget_us,
            });
        }

        let state_digest = compute_step_digest(
            input.step_index,
            input.step_timestamp_us,
            safe_stop_engaged,
            &applied_torques,
            &joint_states,
        );

        SimStepOutput {
            step_index: input.step_index,
            step_timestamp_us: input.step_timestamp_us,
            engine,
            watchdog_stage,
            safe_stop_engaged,
            fail_closed_fault,
            containment_verdict,
            clamped_joints_count,
            applied_torques_nm: applied_torques,
            joint_states,
            effective_latency_us,
            within_1khz_budget,
            state_digest,
        }
    }

    /// Executa uma sequência de entradas e produz o resumo determinístico da trajetória.
    pub fn run_trajectory(
        &mut self,
        inputs: &[SimStepInput],
    ) -> (Vec<SimStepOutput>, SimRunSummary) {
        let mut outputs = Vec::with_capacity(inputs.len());
        let mut latencies_us = Vec::with_capacity(inputs.len());
        let mut traj_hasher = blake3::Hasher::new();
        traj_hasher.update(b"ARKHE:SIM_TO_REAL:TRAJECTORY:v1\0");

        let mut safe_stop_steps = 0usize;
        let mut budget_violations = 0usize;
        let mut max_latency_us = 0u64;
        let mut max_observed_wall_latency_us = 0u64;
        let mut final_state_digest = [0u8; 32];

        for input in inputs {
            let out = self.step(input);
            traj_hasher.update(&out.state_digest);
            final_state_digest = out.state_digest;
            max_latency_us = max_latency_us.max(out.effective_latency_us);
            max_observed_wall_latency_us =
                max_observed_wall_latency_us.max(self.last_observed_wall_latency_us);
            latencies_us.push(out.effective_latency_us);
            if out.safe_stop_engaged {
                safe_stop_steps += 1;
            }
            if !out.within_1khz_budget {
                budget_violations += 1;
            }
            outputs.push(out);
        }

        let p99_latency_us = if latencies_us.is_empty() {
            0
        } else {
            let idx = ((latencies_us.len() as f64 * 0.99).ceil() as usize)
                .saturating_sub(1)
                .min(latencies_us.len() - 1);
            let (_, nth, _) = latencies_us.select_nth_unstable(idx);
            *nth
        };

        let summary = SimRunSummary {
            steps_executed: outputs.len(),
            final_state_digest,
            trajectory_digest: *traj_hasher.finalize().as_bytes(),
            max_latency_us,
            p99_latency_us,
            max_observed_wall_latency_us,
            safe_stop_steps,
            budget_violations,
        };
        (outputs, summary)
    }

    fn latch_fail_closed(&mut self) {
        self.fail_closed_latched = true;
        self.safety_plane.core_mut().trip_hardware_estop();
        for slot in &mut self.delay_queue {
            *slot = [0.0; DOF_COUNT];
        }
    }

    fn measure_decision_latency_us(&mut self, cycle_start_ns: u64) -> u64 {
        let wall_us = self.clock.elapsed_ns(cycle_start_ns) / 1_000;
        self.last_observed_wall_latency_us = wall_us;
        self.clock_mode
            .decision_latency_us(wall_us, self.perturbation.injected_step_latency_us)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_safe_stop(
        &mut self,
        input: &SimStepInput,
        engine: PhysicsEngineKind,
        containment_verdict: ContainmentVetoVerdict,
        fault: SimFaultReason,
        dt_s: f64,
        cycle_start_ns: u64,
    ) -> SimStepOutput {
        let zero_torques = [0.0_f64; DOF_COUNT];
        let joint_states = self
            .backend
            .step_physics(dt_s, &zero_torques, &self.perturbation)
            .unwrap_or_else(|_| self.backend.current_state());

        let effective_latency_us = self.measure_decision_latency_us(cycle_start_ns);
        let within_1khz_budget = !matches!(fault, SimFaultReason::ControlBudgetExceeded { .. })
            && effective_latency_us <= self.budget_us;

        let state_digest = compute_step_digest(
            input.step_index,
            input.step_timestamp_us,
            true,
            &zero_torques,
            &joint_states,
        );

        SimStepOutput {
            step_index: input.step_index,
            step_timestamp_us: input.step_timestamp_us,
            engine,
            watchdog_stage: WatchdogStage::DeEnergized,
            safe_stop_engaged: true,
            fail_closed_fault: Some(fault),
            containment_verdict,
            clamped_joints_count: DOF_COUNT,
            applied_torques_nm: zero_torques,
            joint_states,
            effective_latency_us,
            within_1khz_budget,
            state_digest,
        }
    }
}

fn compute_step_digest(
    step_index: u64,
    step_timestamp_us: u64,
    safe_stop_engaged: bool,
    applied_torques_nm: &[f64; DOF_COUNT],
    joint_states: &[SimJointState; DOF_COUNT],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ARKHE:SIM_TO_REAL:STEP:v1\0");
    hasher.update(&step_index.to_le_bytes());
    hasher.update(&step_timestamp_us.to_le_bytes());
    hasher.update(&[u8::from(safe_stop_engaged)]);
    for torque in applied_torques_nm {
        hasher.update(&torque.to_bits().to_le_bytes());
    }
    for st in joint_states {
        hasher.update(&st.position_rad.to_bits().to_le_bytes());
        hasher.update(&st.velocity_rad_s.to_bits().to_le_bytes());
        hasher.update(&st.applied_torque_nm.to_bits().to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Parâmetros inerciais e gravitacionais por junta derivados do corpo humanóide de 33 DOF.
#[derive(Debug, Clone, Copy)]
struct SuiteJointDynamicsParams {
    inertia_kg_m2: f64,
    link_mass_kg: f64,
    lever_arm_m: f64,
    viscous_damping_nms: f64,
    gravity_axis_factor: f64,
    min_pos_rad: f64,
    max_pos_rad: f64,
    max_vel_rad_s: f64,
}

fn suite_joint_params_for(map: &ActuatorMap, id: JointId) -> SuiteJointDynamicsParams {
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
    SuiteJointDynamicsParams {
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
    params: [SuiteJointDynamicsParams; DOF_COUNT],
    config: DomainRandomizationConfig,
    state: JointPhysicsState33Dof,
    prng_state: u64,
}

impl Deterministic33DofBackend {
    /// Cria o backend determinístico de 33 DOF a partir do [`ActuatorMap::humanoid_33dof()`].
    pub fn new(config: DomainRandomizationConfig) -> Result<Self, SimBackendError> {
        config.validate()?;
        let actuator_map = ActuatorMap::humanoid_33dof();
        let params =
            core::array::from_fn(|i| suite_joint_params_for(&actuator_map, JointId::ALL[i]));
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

/// Adaptador MuJoCo/MJCF que aponta para `docs/humanoid/models/humanoid_33dof.mjcf`
/// e `scripts/sim_mujoco_hil.py`, operando em modo estritamente fail-closed caso o
/// modelo MJCF, o runner HIL ou a sessão interativa MuJoCo não estejam disponíveis.
#[derive(Debug, Clone)]
pub struct MujocoMjcfBackend {
    actuator_map: ActuatorMap,
    scene: SceneDescriptor,
    model_path: PathBuf,
    runner_script: PathBuf,
    config: DomainRandomizationConfig,
    state: JointPhysicsState33Dof,
}

impl MujocoMjcfBackend {
    /// Valida a existência do modelo MJCF e do script HIL Python (`scripts/sim_mujoco_hil.py`)
    /// em modo fail-closed.
    pub fn try_new(
        model_path: impl Into<PathBuf>,
        runner_script: impl Into<PathBuf>,
        config: DomainRandomizationConfig,
    ) -> Result<Self, SimBackendError> {
        config.validate()?;
        let model_path = model_path.into();
        let runner_script = runner_script.into();
        if !model_path.is_file() {
            return Err(SimBackendError::MujocoUnavailable(format!(
                "modelo MJCF ausente em '{}'",
                model_path.display()
            )));
        }
        if !runner_script.is_file() {
            return Err(SimBackendError::MujocoUnavailable(format!(
                "script runner MuJoCo HIL ausente em '{}'",
                runner_script.display()
            )));
        }
        let scene = SceneDescriptor {
            engine: PhysicsEngineKind::MujocoMjcf,
            asset_uri: format!("mjcf://{}", model_path.display()),
            dof_count: DOF_COUNT,
            timestep_us: SIM_CONTROL_BUDGET_US,
        };
        Ok(Self {
            actuator_map: ActuatorMap::humanoid_33dof(),
            scene,
            model_path,
            runner_script,
            config,
            state: JointPhysicsState33Dof::default(),
        })
    }

    /// Constrói o adaptador a partir da raiz do repositório utilizando os caminhos canônicos
    /// [`DEFAULT_MJCF_MODEL_PATH`] e [`DEFAULT_MUJOCO_RUNNER_SCRIPT`] (`scripts/sim_mujoco_hil.py`).
    pub fn try_default_from_repo_root(
        repo_root: impl AsRef<Path>,
        config: DomainRandomizationConfig,
    ) -> Result<Self, SimBackendError> {
        let root = repo_root.as_ref();
        Self::try_new(
            root.join(DEFAULT_MJCF_MODEL_PATH),
            root.join(DEFAULT_MUJOCO_RUNNER_SCRIPT),
            config,
        )
    }

    /// Caminhos configurados `(model_path, runner_script)`.
    pub fn paths(&self) -> (&Path, &Path) {
        (&self.model_path, &self.runner_script)
    }

    /// Monta os argumentos de linha de comando para invocar `scripts/sim_mujoco_hil.py`
    /// com os parâmetros de randomização de domínio atualmente configurados.
    pub fn build_hil_command_args(&self, scenario: &str, ticks: u64) -> Vec<String> {
        vec![
            self.runner_script.display().to_string(),
            "--mjcf".to_string(),
            self.model_path.display().to_string(),
            "--scenario".to_string(),
            scenario.to_string(),
            "--ticks".to_string(),
            ticks.to_string(),
            "--mass-scale".to_string(),
            format!("{:.4}", self.config.mass_scale),
            "--friction-scale".to_string(),
            format!("{:.4}", self.config.ground_friction_mu),
            "--latency-ms".to_string(),
            self.config.bus_latency_ms.to_string(),
            "--json".to_string(),
        ]
    }
}

impl PhysicsBackend33Dof for MujocoMjcfBackend {
    fn backend_name(&self) -> &'static str {
        "mujoco-mjcf-hil-33dof"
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
            "sessão interativa MuJoCo HIL não iniciada para '{}' via '{}'",
            self.model_path.display(),
            self.runner_script.display()
        )))
    }

    fn state(&self) -> &JointPhysicsState33Dof {
        &self.state
    }
}

impl SimPhysicsBackend for MujocoMjcfBackend {
    fn engine_kind(&self) -> PhysicsEngineKind {
        PhysicsEngineKind::MujocoMjcf
    }

    fn scene_descriptor(&self) -> &SceneDescriptor {
        &self.scene
    }

    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError> {
        perturbation.validate()?;
        self.state = JointPhysicsState33Dof::default();
        Ok([SimJointState::default(); DOF_COUNT])
    }

    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        perturbation: &DomainPerturbationProfile,
    ) -> Result<[SimJointState; DOF_COUNT], SimContractError> {
        perturbation.validate()?;
        PhysicsBackend33Dof::step(self, dt_s, torques_nm, false)
            .map_err(|err| SimContractError::BackendError(err.to_string()))?;
        Ok(self.current_state())
    }

    fn current_state(&self) -> [SimJointState; DOF_COUNT] {
        core::array::from_fn(|i| SimJointState {
            position_rad: self.state.positions_rad[i],
            velocity_rad_s: self.state.velocities_rad_s[i],
            applied_torque_nm: self.state.applied_torques_nm[i],
        })
    }
}

/// Harness de validação Sim-to-Real acoplando [`SafetyPlane33Dof`] à frente de um
/// [`PhysicsBackend33Dof`] em malha fechada de 1 kHz (`safety -> execution`) com
/// relógio monotônico injetável [`SimClock`].
pub struct SimToRealSuiteHarness<B: PhysicsBackend33Dof, C: SimClock = SystemMonotonicClock> {
    safety_plane: SafetyPlane33Dof,
    backend: B,
    clock: C,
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

impl<B: PhysicsBackend33Dof> SimToRealSuiteHarness<B, SystemMonotonicClock> {
    /// Constrói o harness acoplando [`SafetyPlane33Dof`] com limites imutáveis derivados de
    /// [`ActuatorMap::humanoid_33dof()`] ao backend físico informado, utilizando
    /// [`SystemMonotonicClock`] como relógio padrão.
    pub fn new(backend: B, config: DomainRandomizationConfig) -> Result<Self, SimBackendError> {
        Self::with_clock(backend, config, SystemMonotonicClock::new())
    }
}

impl<B: PhysicsBackend33Dof, C: SimClock> SimToRealSuiteHarness<B, C> {
    /// Constrói o harness com um [`SimClock`] explícito (por exemplo, [`DeterministicSimClock`]).
    pub fn with_clock(
        mut backend: B,
        config: DomainRandomizationConfig,
        clock: C,
    ) -> Result<Self, SimBackendError> {
        config.validate()?;
        backend.apply_domain_randomization(config)?;
        backend.reset()?;
        let limits = safety_limits_from_actuator_map(backend.actuator_map());
        let safety_plane = SafetyPlane33Dof::new(limits);
        let initial_stage = safety_plane.core().stage();
        Ok(Self {
            safety_plane,
            backend,
            clock,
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

    /// Acesso somente leitura ao relógio injetado no harness.
    pub const fn clock(&self) -> &C {
        &self.clock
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
        let started_ns = self.clock.now_ns();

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

        let tick_duration_ns = self.clock.elapsed_ns(started_ns);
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
    use arkhe_ethercat_types::sim_to_real::{DeterministicSimClock, CONTROL_BUDGET_P99_NS};

    struct AlwaysAllowGate;

    impl ContainmentGateHook for AlwaysAllowGate {
        fn evaluate_step_veto(&mut self, _input: &SimStepInput) -> ContainmentVetoVerdict {
            ContainmentVetoVerdict::Allow
        }

        fn is_parallel_veto_active(&self) -> bool {
            false
        }
    }

    #[test]
    fn mjcf_xml_contains_all_33_canonical_joints_at_1khz() {
        let backend = MujocoCpuBaselineBackend::new();
        let xml = backend.canonical_33dof_mjcf_xml();
        assert!(xml.contains("timestep=\"0.001\""));
        for joint_name in arkhe_safety_core::CANONICAL_JOINT_ACTUATOR_IDS {
            assert!(
                xml.contains(&format!("name=\"{joint_name}\"")),
                "MJCF deve conter a junta canônica {joint_name}"
            );
        }
    }

    #[test]
    fn sim_to_real_safety_plane_clamps_overtorque_and_enforces_1khz_budget() {
        let cfg = DomainRandomizationConfig {
            integrator: IntegratorKind::Rk2Midpoint,
            ..DomainRandomizationConfig::default()
        };
        let backend = Deterministic33DofBackend::new(cfg).expect("backend determinístico válido");
        let mut harness = SimToRealSuiteHarness::new(backend, cfg).expect("harness válido");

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
        let mut harness = SimToRealSuiteHarness::new(backend, cfg).expect("harness válido");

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
    fn injectable_deterministic_clock_controls_budget_in_both_harnesses() {
        // 1. Containment harness com relógio determinístico dentro do orçamento (200 µs por medição -> 400 µs total).
        let clock_ok = DeterministicSimClock::with_auto_advance_ns(0, 200_000);
        let mut ok_harness = SimToRealHarness::with_clock(
            MujocoCpuBaselineBackend::new(),
            AlwaysAllowGate,
            DomainPerturbationProfile::nominal(42),
            clock_ok,
        )
        .expect("harness com relógio determinístico deve inicializar");

        let out_ok = ok_harness.step(&SimStepInput::zeroed(0, 1_000));
        assert!(!out_ok.safe_stop_engaged);
        assert!(out_ok.within_1khz_budget);
        assert_eq!(out_ok.effective_latency_us, 400);

        // 2. Containment harness com relógio determinístico acima de 1000 µs falha fechado.
        let clock_overrun = DeterministicSimClock::with_auto_advance_ns(0, 1_200_000);
        let mut overrun_harness = SimToRealHarness::with_clock(
            MujocoCpuBaselineBackend::new(),
            AlwaysAllowGate,
            DomainPerturbationProfile::nominal(42),
            clock_overrun,
        )
        .expect("harness com relógio de estouro deve inicializar");

        let out_overrun = overrun_harness.step(&SimStepInput::zeroed(0, 1_000));
        assert!(out_overrun.safe_stop_engaged);
        assert!(!out_overrun.within_1khz_budget);
        assert!(matches!(
            out_overrun.fail_closed_fault,
            Some(SimFaultReason::ControlBudgetExceeded {
                measured_us: 1_200,
                budget_us: SIM_CONTROL_BUDGET_US
            })
        ));

        // 3. Suite harness com relógio determinístico reporta latência p50/p99 exata e reprova > 1 ms.
        let cfg = DomainRandomizationConfig::default();
        let suite_clock = DeterministicSimClock::with_auto_advance_ns(0, 1_500_000);
        let mut suite = SimToRealSuiteHarness::with_clock(
            Deterministic33DofBackend::new(cfg).unwrap(),
            cfg,
            suite_clock,
        )
        .unwrap();
        let cmds = core::array::from_fn(|i| JointActuationCommand {
            joint_index: i as u8,
            torque_nm: 1.0,
            velocity_radps: 0.1,
            position_rad: 0.0,
        });
        let telemetry = suite.step_1khz(&cmds, true).unwrap();
        assert_eq!(telemetry.tick_duration_ns, 1_500_000);

        let verdict = suite.evaluate_verdict("deterministic-clock-overrun", CONTROL_BUDGET_P99_NS);
        assert!(!verdict.passed);
        assert_eq!(verdict.p50_tick_ns, 1_500_000);
        assert_eq!(verdict.p99_tick_ns, 1_500_000);
        assert_eq!(verdict.max_tick_ns, 1_500_000);
    }

    #[test]
    fn mujoco_mjcf_backend_points_to_sim_mujoco_hil_and_fails_closed() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("raiz do repositório deve ser resolvível");
        let cfg = DomainRandomizationConfig {
            mass_scale: 1.05,
            ground_friction_mu: 0.60,
            bus_latency_ms: 2,
            ..DomainRandomizationConfig::default()
        };

        let mut backend = MujocoMjcfBackend::try_default_from_repo_root(&repo_root, cfg)
            .expect("modelo MJCF e scripts/sim_mujoco_hil.py devem existir no repositório");
        let (model_path, runner_script) = backend.paths();
        assert!(model_path.ends_with(DEFAULT_MJCF_MODEL_PATH));
        assert!(runner_script.ends_with("scripts/sim_mujoco_hil.py"));

        let args = backend.build_hil_command_args("custom", 100);
        assert!(args[0].ends_with("scripts/sim_mujoco_hil.py"));
        assert!(args.contains(&"--scenario".to_string()));
        assert!(args.contains(&"custom".to_string()));
        assert!(args.contains(&"--json".to_string()));

        // Sem sessão interativa MuJoCo ativa, step e step_physics falham fechado.
        let zeros = [0.0; DOF_COUNT];
        assert!(matches!(
            PhysicsBackend33Dof::step(&mut backend, NOMINAL_SIM_DT_S, &zeros, false),
            Err(SimBackendError::MujocoUnavailable(_))
        ));
        assert!(matches!(
            SimPhysicsBackend::step_physics(
                &mut backend,
                NOMINAL_SIM_DT_S,
                &zeros,
                &DomainPerturbationProfile::nominal(1),
            ),
            Err(SimContractError::BackendError(_))
        ));

        // Caminho inexistente falha fechado na construção.
        assert!(matches!(
            MujocoMjcfBackend::try_new(
                repo_root.join(DEFAULT_MJCF_MODEL_PATH),
                repo_root.join("scripts/inexistente_hil.py"),
                cfg,
            ),
            Err(SimBackendError::MujocoUnavailable(_))
        ));
    }

    #[test]
    fn default_mujoco_runner_script_and_mjcf_model_exist_in_repo() {
        assert_eq!(DEFAULT_MUJOCO_RUNNER_SCRIPT, "scripts/sim_mujoco_hil.py");

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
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
