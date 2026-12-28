//! Testes de integração e de consumidor do harness Sim-to-Real determinístico
//! acoplado ao `arkhe_kernel::ContainmentGate`, ao `SafetyPlane33Dof` e ao
//! orçamento de controle de 1 kHz (`1000 µs`).
//!
//! Cobre:
//! 1. Reprodutibilidade determinística bit-a-bit com a mesma `seed`.
//! 2. Perturbações Sim-to-Real de atrito, atraso de barramento e massa/inércia.
//! 3. Comportamento estritamente fail-closed em entrada não finita (`NaN`/`Inf`) e
//!    timestamp regressivo.
//! 4. Teste consumidor que falha caso o acoplamento ao `ContainmentGate` ou o limite
//!    de 1 kHz (`1000 µs`) seja removido (`sim_to_real_consumer_fails_without_containment_gate_or_1khz_budget`).
//! 5. Extensibilidade de contrato para backend `IsaacSimUsd`.

use arkhe_core::decision::Decision;
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    ActuatorMap, ContainmentGateHook, ContainmentVetoVerdict, DomainPerturbationProfile,
    JointCommand, JointId, JointPhysicsState33Dof, MujocoCpuBaselineBackend, OperationMode,
    PhysicsEngineKind, SceneDescriptor, SimBackendError, SimClockMode, SimFaultReason,
    SimPhysicsBackend, SimStepInput, SimToRealHarness, DOF_COUNT, SIM_CONTROL_BUDGET_US,
};
use arkhe_governance::event_policy::{Resolution, RuleAction};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::kill_switch_model::EStopState;
use arkhe_kernel::ContainmentGate;
use arkhe_safety_core::WatchdogStage;

#[derive(Clone)]
struct AllowSimPolicy;

impl PolicyResolver for AllowSimPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

/// Adaptador real de consumidor que conecta `arkhe_kernel::ContainmentGate` ao
/// contrato [`ContainmentGateHook`] do harness Sim-to-Real.
struct KernelContainmentGateAdapter {
    gate: ContainmentGate<AllowSimPolicy>,
    policy_allows: bool,
    evaluations: usize,
}

impl KernelContainmentGateAdapter {
    fn nominal() -> Self {
        Self {
            gate: ContainmentGate::with_external_safety_state(AllowSimPolicy, EStopState::Nominal),
            policy_allows: true,
            evaluations: 0,
        }
    }

    fn engage_parallel_estop(&mut self) {
        self.gate =
            ContainmentGate::with_external_safety_state(AllowSimPolicy, EStopState::ActiveStop);
    }

    fn set_policy_allows(&mut self, allows: bool) {
        self.policy_allows = allows;
    }

    fn evaluations(&self) -> usize {
        self.evaluations
    }
}

impl ContainmentGateHook for KernelContainmentGateAdapter {
    fn evaluate_step_veto(&mut self, input: &SimStepInput) -> ContainmentVetoVerdict {
        self.evaluations = self.evaluations.saturating_add(1);
        let subject = Digest32::blake3(b"SIM_TO_REAL_STEP", &input.step_index.to_le_bytes());
        let policy_digest = Digest32::blake3(b"SIM_TO_REAL_POLICY", b"humanoid-1khz-v1");
        let resolution = Resolution::Rule {
            rule_id: "humanoid-sim-actuate".to_string(),
            action: if self.policy_allows {
                RuleAction::Allow
            } else {
                RuleAction::Reject
            },
            policy_digest,
        };

        match self.gate.decide_event(
            subject,
            "humanoid.sim.step",
            "humanoid-sim-policy-v1",
            &resolution,
        ) {
            Ok(verdict) if verdict.decision == Decision::Allow => ContainmentVetoVerdict::Allow,
            Ok(verdict) => ContainmentVetoVerdict::Veto {
                code: format!("CONTAINMENT_GATE_{:?}", verdict.reason).to_uppercase(),
                reason: format!("ContainmentGate vetou o ciclo: {:?}", verdict.reason),
            },
            Err(err) => ContainmentVetoVerdict::Veto {
                code: "CONTAINMENT_GATE_INVALID_VERDICT".to_string(),
                reason: err.to_string(),
            },
        }
    }

    fn is_parallel_veto_active(&self) -> bool {
        self.gate.safety_state() != EStopState::Nominal
    }
}

fn build_step_input(step_index: u64, torque_nm: f32) -> SimStepInput {
    let mut input = SimStepInput::zeroed(step_index, (step_index + 1) * SIM_CONTROL_BUDGET_US);
    input.commands[JointId::LeftShoulderPitch.index()] = JointCommand {
        target_position_rad: 0.35,
        target_velocity_rad_s: 1.5,
        target_torque_nm: torque_nm,
        mode: OperationMode::CyclicSynchronousTorque,
    };
    input.commands[JointId::RightKneePitch.index()] = JointCommand {
        target_position_rad: 0.25,
        target_velocity_rad_s: 1.2,
        target_torque_nm: torque_nm,
        mode: OperationMode::CyclicSynchronousTorque,
    };
    input
}

#[test]
fn sim_to_real_deterministic_same_seed_produces_identical_trajectory() {
    let mut profile = DomainPerturbationProfile::nominal(0x5EED_CAFE_1024);
    profile.inertia_jitter_ratio = 0.15;
    profile.friction_scale = 1.2;
    profile.mass_scale = 1.1;

    let inputs: Vec<SimStepInput> = (0..200).map(|i| build_step_input(i, 12.5)).collect();

    let mut harness_a = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        profile,
    )
    .expect("harness A deve inicializar");
    let (out_a, sum_a) = harness_a.run_trajectory(&inputs);

    let mut harness_b = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        profile,
    )
    .expect("harness B deve inicializar");
    let (out_b, sum_b) = harness_b.run_trajectory(&inputs);

    assert_eq!(sum_a.trajectory_digest, sum_b.trajectory_digest);
    assert_eq!(sum_a.final_state_digest, sum_b.final_state_digest);
    assert_eq!(sum_a.safe_stop_steps, 0);
    assert_eq!(sum_a.budget_violations, 0);
    assert_eq!(out_a.len(), out_b.len());
    for (a, b) in out_a.iter().zip(out_b.iter()) {
        assert_eq!(a.state_digest, b.state_digest);
        assert_eq!(a.applied_torques_nm, b.applied_torques_nm);
        assert_eq!(a.joint_states, b.joint_states);
    }

    // Semente diferente sob inertia_jitter_ratio > 0 deve alterar a trajetória deterministicamente.
    let mut other_profile = profile;
    other_profile.seed = 0x5EED_CAFE_9999;
    let mut harness_c = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        other_profile,
    )
    .expect("harness C deve inicializar");
    let (_, sum_c) = harness_c.run_trajectory(&inputs);
    assert_ne!(sum_a.trajectory_digest, sum_c.trajectory_digest);
}

#[test]
fn sim_to_real_perturbations_friction_bus_delay_and_mass_affect_dynamics_safely() {
    let shoulder = JointId::LeftShoulderPitch.index();
    let knee = JointId::RightKneePitch.index();
    let inputs: Vec<SimStepInput> = (0..60).map(|i| build_step_input(i, 14.0)).collect();

    // 1. Baseline nominal.
    let mut baseline = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(77),
    )
    .unwrap();
    let (base_out, base_sum) = baseline.run_trajectory(&inputs);
    let base_vel = base_out.last().unwrap().joint_states[shoulder].velocity_rad_s;
    assert!(base_vel > 0.0, "baseline deve acelerar sob torque positivo");

    // 2. Perturbação de atrito (viscoso + Coulomb) reduz velocidade final sem violar segurança.
    let mut friction_prof = DomainPerturbationProfile::nominal(77);
    friction_prof.friction_scale = 3.0;
    friction_prof.coulomb_friction_nm = 2.0;
    let mut friction_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        friction_prof,
    )
    .unwrap();
    let (fric_out, fric_sum) = friction_harness.run_trajectory(&inputs);
    let fric_vel = fric_out.last().unwrap().joint_states[shoulder].velocity_rad_s;
    assert!(
        fric_vel < base_vel,
        "atrito maior deve reduzir a velocidade resultante ({fric_vel} < {base_vel})"
    );
    assert_ne!(base_sum.trajectory_digest, fric_sum.trajectory_digest);
    assert_eq!(fric_sum.safe_stop_steps, 0);

    // 3. Perturbação de massa/inércia reduz aceleração e aciona clamp pré-PWM sob torque extremo.
    let mut mass_prof = DomainPerturbationProfile::nominal(77);
    mass_prof.mass_scale = 2.0;
    let mut mass_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        mass_prof,
    )
    .unwrap();
    let (mass_out, _) = mass_harness.run_trajectory(&inputs);
    let mass_vel = mass_out.last().unwrap().joint_states[knee].velocity_rad_s;
    let base_knee_vel = base_out.last().unwrap().joint_states[knee].velocity_rad_s;
    assert!(
        mass_vel < base_knee_vel,
        "massa/inércia maior deve reduzir a aceleração angular ({mass_vel} < {base_knee_vel})"
    );

    // Torque acima do limite físico da junta deve ser limitado pelo SafetyPlane33Dof.
    let extreme_input = build_step_input(60, 500.0);
    let clamped_out = mass_harness.step(&extreme_input);
    assert!(clamped_out.clamped_joints_count >= 2);
    let shoulder_limit = mass_harness.safety_plane().joint_limits()[shoulder].max_torque_nm();
    assert!(
        clamped_out.applied_torques_nm[shoulder] <= shoulder_limit,
        "torque aplicado deve respeitar o clamp imutável do SafetyPlane33Dof"
    );

    // 4. Perturbação de atraso de barramento (4 ciclos = 4 ms) retarda aplicação de torque.
    let mut delay_prof = DomainPerturbationProfile::nominal(77);
    delay_prof.bus_delay_cycles = 4;
    let mut delay_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        delay_prof,
    )
    .unwrap();
    let (delay_out, _) = delay_harness.run_trajectory(&inputs[..10]);
    for step in &delay_out[..4] {
        assert_eq!(
            step.applied_torques_nm[shoulder], 0.0,
            "durante os 4 ciclos de atraso do barramento, o torque aplicado deve permanecer 0.0"
        );
    }
    assert!(
        delay_out[4].applied_torques_nm[shoulder] > 0.0,
        "no 5º ciclo (índice 4), o comando atrasado deve chegar ao atuador"
    );

    // 5. Atraso excessivo de barramento (>= 10 ms) escala o watchdog do SafetyPlane para ActiveStop.
    let mut excessive_delay = DomainPerturbationProfile::nominal(77);
    excessive_delay.bus_delay_cycles = 12;
    let mut watchdog_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        excessive_delay,
    )
    .unwrap();
    let escalated = watchdog_harness.step(&build_step_input(0, 12.0));
    assert_eq!(
        escalated.watchdog_stage,
        WatchdogStage::ActiveStop,
        "atraso de barramento >= 10 ms deve escalar o watchdog do SafetyPlane para ActiveStop"
    );
}

#[test]
fn sim_to_real_fail_closed_on_non_finite_and_regressive_timestamp() {
    let mut harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(11),
    )
    .unwrap();

    // Passo nominal inicial.
    let ok_step = harness.step(&build_step_input(0, 8.0));
    assert!(!ok_step.safe_stop_engaged);
    assert!(ok_step.applied_torques_nm[JointId::LeftShoulderPitch.index()] > 0.0);

    // Entrada NaN dispara parada segura imediata com torque zero.
    let mut nan_input = build_step_input(1, 8.0);
    nan_input.commands[JointId::LeftShoulderPitch.index()].target_torque_nm = f32::NAN;
    let nan_out = harness.step(&nan_input);
    assert!(nan_out.safe_stop_engaged);
    assert_eq!(
        nan_out.fail_closed_fault,
        Some(SimFaultReason::NonFiniteInput)
    );
    assert_eq!(nan_out.applied_torques_nm, [0.0; DOF_COUNT]);
    assert!(harness.is_fail_closed_latched());

    // Reinicialização explícita para testar +Inf.
    harness
        .reset_with_perturbation(DomainPerturbationProfile::nominal(11))
        .unwrap();
    let mut inf_input = build_step_input(0, 8.0);
    inf_input.commands[JointId::RightKneePitch.index()].target_velocity_rad_s = f32::INFINITY;
    let inf_out = harness.step(&inf_input);
    assert!(inf_out.safe_stop_engaged);
    assert_eq!(
        inf_out.fail_closed_fault,
        Some(SimFaultReason::NonFiniteInput)
    );
    assert_eq!(inf_out.applied_torques_nm, [0.0; DOF_COUNT]);

    // Reinicialização explícita para testar timestamp regressivo/igual.
    harness
        .reset_with_perturbation(DomainPerturbationProfile::nominal(11))
        .unwrap();
    let first = harness.step(&build_step_input(0, 8.0));
    assert!(!first.safe_stop_engaged);

    let mut regressive = build_step_input(1, 8.0);
    regressive.step_timestamp_us = first.step_timestamp_us; // não estritamente crescente
    let reg_out = harness.step(&regressive);
    assert!(reg_out.safe_stop_engaged);
    assert_eq!(
        reg_out.fail_closed_fault,
        Some(SimFaultReason::RegressiveTimestamp {
            previous_us: first.step_timestamp_us,
            received_us: first.step_timestamp_us,
        })
    );
    assert_eq!(reg_out.applied_torques_nm, [0.0; DOF_COUNT]);
}

/// Teste consumidor obrigatório: falha imediatamente se o acoplamento com o
/// `ContainmentGate` ou o limite determinístico de 1 kHz (`1000 µs`) for removido.
#[test]
fn sim_to_real_consumer_fails_without_containment_gate_or_1khz_budget() {
    let mut harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(2026),
    )
    .unwrap();

    // 1. Execução contínua em 1 kHz (1000 passos = 1 s simulado) deve passar dentro de 1000 µs
    //    e consultar o ContainmentGate em TODOS os passos.
    let nominal_inputs: Vec<SimStepInput> = (0..1_000).map(|i| build_step_input(i, 10.0)).collect();
    let (outputs, summary) = harness.run_trajectory(&nominal_inputs);
    assert_eq!(
        harness.containment_gate().evaluations(),
        1_000,
        "ContainmentGate deve ser consultado em 100% dos ciclos Sim-to-Real"
    );
    assert_eq!(
        summary.budget_violations, 0,
        "execução nominal de 1000 ciclos não pode exceder o orçamento de 1 kHz (max={} µs)",
        summary.max_latency_us
    );
    assert!(
        summary.p99_latency_us <= SIM_CONTROL_BUDGET_US,
        "p99 ({} µs) deve respeitar o orçamento de 1 kHz ({SIM_CONTROL_BUDGET_US} µs)",
        summary.p99_latency_us
    );
    assert!(outputs.last().unwrap().applied_torques_nm[JointId::LeftShoulderPitch.index()] > 0.0);

    // 2. Violação do veto paralelo (E-stop no ContainmentGate) falha fechado com torque zero.
    harness.containment_gate_mut().engage_parallel_estop();
    let veto_out = harness.step(&build_step_input(1_000, 15.0));
    assert!(
        veto_out.safe_stop_engaged,
        "veto paralelo do ContainmentGate deve acionar parada segura imediata"
    );
    assert_eq!(
        veto_out.applied_torques_nm, [0.0; DOF_COUNT],
        "veto paralelo deve impor torque zero nos 33 DOF"
    );
    assert!(matches!(
        veto_out.fail_closed_fault,
        Some(SimFaultReason::ParallelContainmentVeto { .. })
    ));

    // Mesmo após restaurar política, a trava fail-closed permanece até reinicialização explícita.
    let latched_out = harness.step(&build_step_input(1_001, 15.0));
    assert!(latched_out.safe_stop_engaged);
    assert_eq!(latched_out.applied_torques_nm, [0.0; DOF_COUNT]);

    // 3. Negação de política no ContainmentGate também falha fechado imediatamente.
    let mut policy_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(2026),
    )
    .unwrap();
    policy_harness
        .containment_gate_mut()
        .set_policy_allows(false);
    let deny_out = policy_harness.step(&build_step_input(0, 15.0));
    assert!(deny_out.safe_stop_engaged);
    assert_eq!(deny_out.applied_torques_nm, [0.0; DOF_COUNT]);
    assert!(matches!(
        deny_out.fail_closed_fault,
        Some(SimFaultReason::ParallelContainmentVeto { .. })
    ));

    // 4. Estouro do orçamento de 1 kHz (> 1000 µs) falha fechado com torque zero.
    let mut overrun_profile = DomainPerturbationProfile::nominal(2026);
    overrun_profile.injected_step_latency_us = SIM_CONTROL_BUDGET_US + 1;
    let mut overrun_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        overrun_profile,
    )
    .unwrap();
    let overrun_out = overrun_harness.step(&build_step_input(0, 15.0));
    assert!(
        overrun_out.safe_stop_engaged,
        "estouro do orçamento de 1 kHz deve acionar parada segura fail-closed"
    );
    assert!(!overrun_out.within_1khz_budget);
    assert_eq!(overrun_out.applied_torques_nm, [0.0; DOF_COUNT]);
    assert!(matches!(
        overrun_out.fail_closed_fault,
        Some(SimFaultReason::ControlBudgetExceeded {
            measured_us,
            budget_us: SIM_CONTROL_BUDGET_US
        }) if measured_us > SIM_CONTROL_BUDGET_US
    ));
}

/// Backend stub mínimo validando que o contrato `SimPhysicsBackend` aceita
/// estágios Isaac Sim / OpenUSD herdando todos os guardrails fail-closed.
struct IsaacSimUsdContractAdapter {
    actuator_map: ActuatorMap,
    scene: SceneDescriptor,
    state: JointPhysicsState33Dof,
}

impl IsaacSimUsdContractAdapter {
    fn new() -> Self {
        Self {
            actuator_map: ActuatorMap::humanoid_33dof(),
            scene: SceneDescriptor::canonical_isaac_usd_33dof("usd://arkhe/humanoid_33dof_v1.usd"),
            state: JointPhysicsState33Dof::default(),
        }
    }
}

impl SimPhysicsBackend for IsaacSimUsdContractAdapter {
    fn backend_name(&self) -> &'static str {
        "isaac-sim-usd-contract-adapter"
    }

    fn engine_kind(&self) -> PhysicsEngineKind {
        PhysicsEngineKind::IsaacSimUsd
    }

    fn scene_descriptor(&self) -> &SceneDescriptor {
        &self.scene
    }

    fn actuator_map(&self) -> &ActuatorMap {
        &self.actuator_map
    }

    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        perturbation.validate()?;
        self.state = JointPhysicsState33Dof::default();
        Ok(self.state)
    }

    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        _passive_brake_engaged: bool,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        perturbation.validate()?;
        for (i, &tau) in torques_nm.iter().enumerate() {
            let acc = tau / (0.3 * perturbation.mass_scale);
            self.state.velocities_rad_s[i] += acc * dt_s;
            self.state.positions_rad[i] += self.state.velocities_rad_s[i] * dt_s;
        }
        self.state.applied_torques_nm.copy_from_slice(torques_nm);
        Ok(self.state)
    }

    fn physics_state(&self) -> &JointPhysicsState33Dof {
        &self.state
    }
}

#[test]
fn sim_to_real_isaac_sim_usd_contract_extensibility() {
    let mut harness = SimToRealHarness::new(
        IsaacSimUsdContractAdapter::new(),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(9001),
    )
    .expect("contrato IsaacSimUsd deve ser aceito pelo mesmo SimToRealHarness");

    assert_eq!(
        harness.backend().engine_kind(),
        PhysicsEngineKind::IsaacSimUsd
    );

    let out = harness.step(&build_step_input(0, 9.0));
    assert_eq!(out.engine, PhysicsEngineKind::IsaacSimUsd);
    assert!(!out.safe_stop_engaged);
    assert!(out.within_1khz_budget);

    // Veto paralelo deve falhar fechado da mesma forma sob IsaacSimUsd.
    harness.containment_gate_mut().engage_parallel_estop();
    let vetoed = harness.step(&build_step_input(1, 9.0));
    assert!(vetoed.safe_stop_engaged);
    assert_eq!(vetoed.applied_torques_nm, [0.0; DOF_COUNT]);
}

/// Wrapper determinístico que injeta carga real de CPU/tempo de parede em cada passo
/// físico (> 1000 µs) para provar que `SimClockMode::DeterministicInjected` não sofre
/// não-determinismo por `Instant::now()`, enquanto `SimClockMode::RealtimeMonotonic`
/// aplica corte fail-closed sobre o atraso real de parede.
struct CpuLoadBackendWrapper {
    inner: MujocoCpuBaselineBackend,
    simulated_wall_load: std::time::Duration,
}

impl CpuLoadBackendWrapper {
    fn new(simulated_wall_load: std::time::Duration) -> Self {
        Self {
            inner: MujocoCpuBaselineBackend::new(),
            simulated_wall_load,
        }
    }
}

impl SimPhysicsBackend for CpuLoadBackendWrapper {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    fn engine_kind(&self) -> PhysicsEngineKind {
        self.inner.engine_kind()
    }

    fn scene_descriptor(&self) -> &SceneDescriptor {
        self.inner.scene_descriptor()
    }

    fn actuator_map(&self) -> &ActuatorMap {
        self.inner.actuator_map()
    }

    fn reset(
        &mut self,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        self.inner.reset(perturbation)
    }

    fn step_physics(
        &mut self,
        dt_s: f64,
        torques_nm: &[f64; DOF_COUNT],
        passive_brake_engaged: bool,
        perturbation: &DomainPerturbationProfile,
    ) -> Result<JointPhysicsState33Dof, SimBackendError> {
        let spin_start = std::time::Instant::now();
        while spin_start.elapsed() < self.simulated_wall_load {
            std::hint::spin_loop();
        }
        self.inner
            .step_physics(dt_s, torques_nm, passive_brake_engaged, perturbation)
    }

    fn physics_state(&self) -> &JointPhysicsState33Dof {
        self.inner.physics_state()
    }
}

/// Teste consumidor obrigatório: falha se `Instant::now()` voltar a contaminar a decisão
/// fail-closed no modo determinístico ou se o corte fail-closed por orçamento injetado /
/// tempo real monotônico for removido.
#[test]
fn sim_to_real_rejects_injected_budget_overrun_deterministically_under_cpu_load() {
    let cpu_load = std::time::Duration::from_micros(SIM_CONTROL_BUDGET_US + 600);
    let inputs: Vec<SimStepInput> = (0..8).map(|i| build_step_input(i, 11.0)).collect();

    // 1. No modo DeterministicInjected com latência lógica dentro do orçamento (250 µs),
    //    carga real de CPU > 1000 µs NÃO altera state_digest, trajectory_digest nem dispara
    //    falso estouro; wall_us fica restrito à telemetria observacional.
    let mut within_budget_profile = DomainPerturbationProfile::nominal(0xC0DE_1000);
    within_budget_profile.injected_step_latency_us = 250;

    let mut fast_harness = SimToRealHarness::new(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        within_budget_profile,
    )
    .expect("harness rápido deve inicializar");
    assert_eq!(
        fast_harness.clock_mode(),
        SimClockMode::DeterministicInjected
    );
    let (fast_out, fast_sum) = fast_harness.run_trajectory(&inputs);

    let mut loaded_harness = SimToRealHarness::new_with_clock_mode(
        CpuLoadBackendWrapper::new(cpu_load),
        KernelContainmentGateAdapter::nominal(),
        within_budget_profile,
        SimClockMode::DeterministicInjected,
    )
    .expect("harness sob carga de CPU deve inicializar");
    let (loaded_out, loaded_sum) = loaded_harness.run_trajectory(&inputs);

    assert_eq!(fast_sum.trajectory_digest, loaded_sum.trajectory_digest);
    assert_eq!(fast_sum.final_state_digest, loaded_sum.final_state_digest);
    assert_eq!(loaded_sum.budget_violations, 0);
    assert_eq!(loaded_sum.safe_stop_steps, 0);
    assert_eq!(loaded_sum.max_latency_us, 250);
    assert_eq!(loaded_sum.p99_latency_us, 250);
    assert!(
        loaded_sum.max_observed_wall_latency_us > SIM_CONTROL_BUDGET_US,
        "telemetria observacional wall_us deve registrar a carga real de CPU ({} µs > {SIM_CONTROL_BUDGET_US} µs)",
        loaded_sum.max_observed_wall_latency_us
    );
    for (a, b) in fast_out.iter().zip(loaded_out.iter()) {
        assert_eq!(a.state_digest, b.state_digest);
        assert_eq!(a.effective_latency_us, 250);
        assert_eq!(b.effective_latency_us, 250);
        assert!(b.within_1khz_budget);
    }

    // 2. Com latência lógica injetada > 1000 µs, o corte fail-closed ocorre de forma
    //    bit-a-bit idêntica tanto sem carga quanto sob carga real de CPU.
    let mut overrun_profile = DomainPerturbationProfile::nominal(0xC0DE_1000);
    overrun_profile.injected_step_latency_us = SIM_CONTROL_BUDGET_US + 1;

    let mut fast_overrun = SimToRealHarness::new_with_clock_mode(
        MujocoCpuBaselineBackend::new(),
        KernelContainmentGateAdapter::nominal(),
        overrun_profile,
        SimClockMode::DeterministicInjected,
    )
    .unwrap();
    let mut loaded_overrun = SimToRealHarness::new_with_clock_mode(
        CpuLoadBackendWrapper::new(cpu_load),
        KernelContainmentGateAdapter::nominal(),
        overrun_profile,
        SimClockMode::DeterministicInjected,
    )
    .unwrap();

    let fast_rej = fast_overrun.step(&inputs[0]);
    let loaded_rej = loaded_overrun.step(&inputs[0]);

    assert!(fast_rej.safe_stop_engaged);
    assert!(loaded_rej.safe_stop_engaged);
    assert!(!loaded_rej.within_1khz_budget);
    assert_eq!(loaded_rej.applied_torques_nm, [0.0; DOF_COUNT]);
    assert_eq!(loaded_rej.effective_latency_us, SIM_CONTROL_BUDGET_US + 1);
    assert_eq!(
        loaded_rej.fail_closed_fault,
        Some(SimFaultReason::ControlBudgetExceeded {
            measured_us: SIM_CONTROL_BUDGET_US + 1,
            budget_us: SIM_CONTROL_BUDGET_US,
        })
    );
    assert_eq!(fast_rej.state_digest, loaded_rej.state_digest);
    assert!(
        loaded_overrun.last_observed_wall_latency_us() > SIM_CONTROL_BUDGET_US,
        "telemetria observacional deve preservar o tempo de parede medido mesmo em safe stop"
    );

    // 3. No modo RealtimeMonotonic, a mesma carga real > 1000 µs deve acionar
    //    corte fail-closed mesmo com injected_step_latency_us == 0.
    let mut realtime_harness = SimToRealHarness::new_with_clock_mode(
        CpuLoadBackendWrapper::new(cpu_load),
        KernelContainmentGateAdapter::nominal(),
        DomainPerturbationProfile::nominal(0xC0DE_1000),
        SimClockMode::RealtimeMonotonic,
    )
    .unwrap();
    let rt_out = realtime_harness.step(&inputs[0]);
    assert!(
        rt_out.safe_stop_engaged,
        "modo RealtimeMonotonic deve falhar fechado quando wall_us excede 1000 µs"
    );
    assert!(!rt_out.within_1khz_budget);
    assert_eq!(rt_out.applied_torques_nm, [0.0; DOF_COUNT]);
    assert!(matches!(
        rt_out.fail_closed_fault,
        Some(SimFaultReason::ControlBudgetExceeded {
            measured_us,
            budget_us: SIM_CONTROL_BUDGET_US,
        }) if measured_us > SIM_CONTROL_BUDGET_US
    ));
}
