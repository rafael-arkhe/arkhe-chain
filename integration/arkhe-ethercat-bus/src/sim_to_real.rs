//! Harness de simulação física determinística Sim-to-Real acoplado ao
//! `SafetyPlane33Dof`, ao `ContainmentGate` (via [`ContainmentGateHook`]) e ao
//! orçamento de controle de 1 kHz (`1000 µs`).
//!
//! Fornece:
//! - [`MujocoCpuBaselineBackend`]: integrador determinístico de dinâmica articular 33-DOF
//!   compatível com MuJoCo/MJCF em CI CPU (reproduzível bit-a-bit por `seed` fixa).
//! - [`SimToRealHarness`]: executor determinístico fail-closed que impõe a ordem
//!   `entrada finita/monotônica -> veto paralelo do ContainmentGate -> clamps pré-PWM do SafetyPlane33Dof -> fila de atraso de barramento -> orçamento de 1 kHz -> passo físico`.

use crate::actuators::{ActuatorMap, DOF_COUNT};
use crate::safety_mcu::safety_limits_from_actuator_map;
use arkhe_ethercat_types::sim_to_real::{
    ContainmentGateHook, ContainmentVetoVerdict, DomainPerturbationProfile, PhysicsEngineKind,
    SceneDescriptor, SimClockMode, SimContractError, SimFaultReason, SimJointState,
    SimPhysicsBackend, SimStepInput, SimStepOutput, SIM_CONTROL_BUDGET_US,
};
use arkhe_safety_core::{
    ClampedJointCommand, HardwareEStopState, JointActuationCommand, SafetyPlane33Dof,
    SafetyRejection, WatchdogStage,
};
use std::collections::VecDeque;
use std::time::Instant;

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
/// ao `ContainmentGateHook` e ao orçamento de tempo real de 1 kHz (`1000 µs`).
pub struct SimToRealHarness<B: SimPhysicsBackend, G: ContainmentGateHook> {
    backend: B,
    containment_gate: G,
    safety_plane: SafetyPlane33Dof,
    perturbation: DomainPerturbationProfile,
    delay_queue: VecDeque<[f64; DOF_COUNT]>,
    last_timestamp_us: Option<u64>,
    fail_closed_latched: bool,
    budget_us: u64,
    clock_mode: SimClockMode,
    last_observed_wall_latency_us: u64,
}

impl<B: SimPhysicsBackend, G: ContainmentGateHook> SimToRealHarness<B, G> {
    /// Constrói o harness em modo [`SimClockMode::DeterministicInjected`] validando
    /// a cena física e o perfil de perturbação (fail-closed).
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

    /// Constrói o harness com o [`SimClockMode`] explícito validando a cena física
    /// e o perfil de perturbação (fail-closed).
    pub fn new_with_clock_mode(
        mut backend: B,
        containment_gate: G,
        perturbation: DomainPerturbationProfile,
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
        let cycle_start = Instant::now();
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
                    cycle_start,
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
                cycle_start,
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
                cycle_start,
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
                cycle_start,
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
                cycle_start,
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
                cycle_start,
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
                        cycle_start,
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
        let pre_step_latency_us = self.measure_decision_latency_us(cycle_start);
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
                cycle_start,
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
                        cycle_start,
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
                        cycle_start,
                    );
                }
            };

        // 11. Conferência pós-passo do orçamento de 1 kHz.
        let effective_latency_us = self.measure_decision_latency_us(cycle_start);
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

    fn measure_decision_latency_us(&mut self, cycle_start: Instant) -> u64 {
        let wall_us = cycle_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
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
        cycle_start: Instant,
    ) -> SimStepOutput {
        let zero_torques = [0.0_f64; DOF_COUNT];
        let joint_states = self
            .backend
            .step_physics(dt_s, &zero_torques, &self.perturbation)
            .unwrap_or_else(|_| self.backend.current_state());

        let effective_latency_us = self.measure_decision_latency_us(cycle_start);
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
