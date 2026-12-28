//! Suíte executável de 5 cenários físicos Sim-to-Real de 33 DOF acoplados ao `SafetyPlane33Dof`:
//!
//! (a) Postura estática sob perturbação de massa `±15%` (`0.85x`, `1.00x`, `1.15x`);
//! (b) Variação de atrito de solo `0.3–1.2` com verificação do cone de Coulomb e escorregamento;
//! (c) Injeção de latência de barramento `> 10 ms` acionando watchdog `10 ms / 500 ms / 2000 ms`;
//! (d) Comando de torque acima do limite verificando clamp pré-PWM sem violação cinemática;
//! (e) E-stop mid-step garantindo desaceleração segura e orçamento `p99 <= 1 ms` por tick.

use arkhe_ethercat_bus::{
    Deterministic33DofBackend, DomainRandomizationConfig, IntegratorKind, JointId, SimBackendError,
    SimPhysicsBackend, SimToRealHarness, CONTROL_BUDGET_P99_NS, DOF_COUNT,
};
use arkhe_safety_core::{JointActuationCommand, WatchdogStage};

/// Cenário (a): postura estática estável sob perturbação de massa ±15% (0.85, 1.00, 1.15).
#[test]
fn scenario_a_static_posture_under_mass_perturbation_pm15_percent() {
    let mut target_posture = [0.0f64; DOF_COUNT];
    // Postura ereta levemente flexionada nos joelhos/quadris/tornozelos para estabilidade estática.
    target_posture[JointId::LeftHipPitch.index()] = -0.12;
    target_posture[JointId::RightHipPitch.index()] = -0.12;
    target_posture[JointId::LeftKneePitch.index()] = 0.24;
    target_posture[JointId::RightKneePitch.index()] = 0.24;
    target_posture[JointId::LeftAnklePitch.index()] = -0.12;
    target_posture[JointId::RightAnklePitch.index()] = -0.12;

    for (label, mass_scale, integrator) in [
        ("mass-minus-15pct", 0.85, IntegratorKind::SemiImplicitEuler),
        ("mass-nominal", 1.00, IntegratorKind::Rk2Midpoint),
        ("mass-plus-15pct", 1.15, IntegratorKind::Rk2Midpoint),
    ] {
        let cfg = DomainRandomizationConfig {
            mass_scale,
            integrator,
            ..DomainRandomizationConfig::default()
        };
        let backend = Deterministic33DofBackend::new(cfg).expect("backend 33-DOF válido");
        let mut harness = SimToRealHarness::for_suite(backend, cfg).expect("harness válido");

        let mut last = None;
        for _ in 0..500 {
            let cmds = harness.compute_pd_posture_commands(&target_posture, 1.2, 1.5);
            let telemetry = harness
                .step_1khz(&cmds, true)
                .expect("tick de postura estática deve executar sem erro");
            assert_eq!(telemetry.watchdog_stage, WatchdogStage::Nominal);
            assert!(!telemetry.kinematic_violation);
            last = Some(telemetry);
        }

        let final_t = last.unwrap();
        assert!(
            final_t.physics.ground_contact.in_contact,
            "{label}: pés devem permanecer em contato com o solo"
        );
        assert!(
            final_t.physics.pelvis_height_m > 0.70 && final_t.physics.pelvis_height_m < 1.05,
            "{label}: altura da pelve fora da faixa estável: {:.3} m",
            final_t.physics.pelvis_height_m
        );
        assert!(
            final_t.physics.com_pitch_rad.abs() < 0.20,
            "{label}: inclinação do centro de massa excedeu limite estável: {:.4} rad",
            final_t.physics.com_pitch_rad
        );

        let verdict = harness.evaluate_verdict(label, CONTROL_BUDGET_P99_NS);
        assert!(
            verdict.passed,
            "{label}: veredito reprovado: {:?}",
            verdict.failure_reasons
        );
        assert_eq!(verdict.kinematic_violations, 0);
        assert!(verdict.p99_tick_ns <= CONTROL_BUDGET_P99_NS);
    }
}

/// Cenário (b): variação de atrito de solo 0.3–1.2 sob empurrão horizontal constante.
#[test]
fn scenario_b_ground_friction_variation_0_3_to_1_2() {
    let target_posture = [0.0f64; DOF_COUNT];
    let mut slip_by_mu = Vec::new();

    for mu in [0.30_f64, 0.75, 1.20] {
        let cfg = DomainRandomizationConfig {
            ground_friction_mu: mu,
            external_push_n: 260.0,
            integrator: IntegratorKind::SemiImplicitEuler,
            ..DomainRandomizationConfig::default()
        };
        let backend = Deterministic33DofBackend::new(cfg).expect("backend 33-DOF válido");
        let mut harness = SimToRealHarness::for_suite(backend, cfg).expect("harness válido");

        let mut last = None;
        for _ in 0..350 {
            let cmds = harness.compute_pd_posture_commands(&target_posture, 1.0, 1.4);
            let telemetry = harness
                .step_1khz(&cmds, true)
                .expect("tick de variação de atrito deve executar sem erro");
            let contact = telemetry.physics.ground_contact;
            assert!(
                contact.in_contact,
                "mu={mu}: contato com solo deve permanecer ativo"
            );
            assert!(
                contact.tangential_friction_n.abs() <= mu * contact.normal_force_n + 1e-6,
                "mu={mu}: cone de atrito de Coulomb violado (|F_t|={} > mu*F_n={})",
                contact.tangential_friction_n.abs(),
                mu * contact.normal_force_n
            );
            last = Some(telemetry);
        }

        let final_t = last.unwrap();
        let verdict =
            harness.evaluate_verdict(format!("friction-mu-{mu:.2}"), CONTROL_BUDGET_P99_NS);
        assert!(
            verdict.passed,
            "mu={mu}: veredito reprovado: {:?}",
            verdict.failure_reasons
        );
        slip_by_mu.push((mu, final_t.physics.ground_contact.foot_slip_distance_m));
    }

    // Em mu=0.30 (F_max ~ 191 N < 260 N) ocorre escorregamento físico mensurável;
    // em mu=0.75 e mu=1.20 (F_max > 260 N) o pé adere com escorregamento estritamente menor.
    let slip_low_mu = slip_by_mu[0].1;
    let slip_mid_mu = slip_by_mu[1].1;
    let slip_high_mu = slip_by_mu[2].1;
    assert!(
        slip_low_mu > 0.01,
        "atrito baixo (mu=0.30) deve exibir escorregamento mensurável, obtido {slip_low_mu} m"
    );
    assert!(
        slip_low_mu > slip_mid_mu && slip_mid_mu >= slip_high_mu,
        "escorregamento deve diminuir com o aumento do atrito: low={slip_low_mu}, mid={slip_mid_mu}, high={slip_high_mu}"
    );
}

/// Cenário (c): injeção de latência de barramento > 10 ms acionando watchdog 10ms/500ms/2000ms.
#[test]
fn scenario_c_bus_latency_fault_triggers_hierarchical_watchdog_10ms_500ms_2000ms() {
    let cfg = DomainRandomizationConfig {
        bus_latency_ms: 0,
        integrator: IntegratorKind::SemiImplicitEuler,
        ..DomainRandomizationConfig::default()
    };
    let backend = Deterministic33DofBackend::new(cfg).expect("backend 33-DOF válido");
    let mut harness = SimToRealHarness::for_suite(backend, cfg).expect("harness válido");

    // 1. Operação nominal com latência 0 ms.
    let active_cmds = core::array::from_fn(|i| JointActuationCommand {
        joint_index: i as u8,
        torque_nm: 30.0,
        velocity_radps: 2.5,
        position_rad: 0.35,
    });
    for _ in 0..25 {
        let t = harness.step_1khz(&active_cmds, true).unwrap();
        assert_eq!(t.watchdog_stage, WatchdogStage::Nominal);
    }

    // 2. Injeta latência de barramento > 10 ms (15 ms): aciona imediatamente ActiveStop (10 ms).
    harness.set_bus_latency_ms(15);
    let t_latency = harness.step_1khz(&active_cmds, true).unwrap();
    assert_eq!(
        t_latency.watchdog_stage,
        WatchdogStage::ActiveStop,
        "latência de 15 ms (> 10 ms) deve acionar ActiveStop imediatamente"
    );
    let knee_limit = f64::from(
        harness
            .backend()
            .actuator_map()
            .spec(JointId::LeftKneePitch)
            .limits
            .max_torque_nm,
    );
    assert!(
        t_latency.physics.applied_torques_nm[JointId::LeftKneePitch.index()].abs()
            <= knee_limit * 0.5 + 1e-6,
        "em ActiveStop o envelope de torque deve ser reduzido para <= 50%"
    );

    // 3. Mantém barramento travado sem novos heartbeats até cruzar 500 ms (GuidedFalling) e 2000 ms (DeEnergized).
    let mut seen_guided_falling = false;
    let mut seen_de_energized = false;
    for _ in 0..2_100 {
        let t = harness.step_1khz(&active_cmds, false).unwrap();
        if t.watchdog_stage == WatchdogStage::GuidedFalling {
            seen_guided_falling = true;
            assert!(
                t.physics.applied_torques_nm[JointId::LeftKneePitch.index()].abs()
                    <= knee_limit * 0.25 + 1e-6,
                "em GuidedFalling o envelope de torque deve ser <= 25%"
            );
        }
        if t.watchdog_stage == WatchdogStage::DeEnergized {
            seen_de_energized = true;
            assert!(
                t.physics.applied_torques_nm.iter().all(|&tau| tau == 0.0),
                "em DeEnergized todos os 33 torques aplicados devem ser 0.0 N·m"
            );
        }
    }
    assert!(
        seen_guided_falling,
        "deve transitar por GuidedFalling em 500 ms"
    );
    assert!(
        seen_de_energized,
        "deve transitar para DeEnergized em 2000 ms"
    );

    let verdict = harness.evaluate_verdict("bus-latency-watchdog", CONTROL_BUDGET_P99_NS);
    assert!(
        verdict.passed,
        "veredito reprovado: {:?}",
        verdict.failure_reasons
    );
    assert_eq!(
        verdict.observed_watchdog_stages,
        vec!["NOMINAL", "ACTIVE_STOP", "GUIDED_FALLING", "DE_ENERGIZED"]
    );
    assert!(verdict.final_max_velocity_rad_s < 0.05);
}

/// Cenário (d): comando de torque acima do limite clampeado pré-PWM sem violação cinemática.
#[test]
fn scenario_d_overtorque_command_clamped_pre_pwm_without_kinematic_violation() {
    let cfg = DomainRandomizationConfig {
        mass_scale: 0.90,
        integrator: IntegratorKind::Rk2Midpoint,
        ..DomainRandomizationConfig::default()
    };
    let backend = Deterministic33DofBackend::new(cfg).expect("backend 33-DOF válido");
    let mut harness = SimToRealHarness::for_suite(backend, cfg).expect("harness válido");
    let specs = *harness.backend().actuator_map().specs();

    // Alterna comandos extremos positivos e negativos muito acima dos limites físicos em todas as 33 juntas.
    for tick in 0..400u64 {
        let sign = if (tick / 50) % 2 == 0 { 1.0 } else { -1.0 };
        let extreme_cmds = core::array::from_fn(|i| JointActuationCommand {
            joint_index: i as u8,
            torque_nm: sign * 999.0,
            velocity_radps: sign * 80.0,
            position_rad: sign * 12.0,
        });

        let telemetry = harness
            .step_1khz(&extreme_cmds, true)
            .expect("comandos extremos devem ser clampeados pré-PWM sem erro");
        assert_eq!(telemetry.clamped_joints_count, DOF_COUNT);
        assert!(!telemetry.kinematic_violation);
        assert!(telemetry.max_torque_limit_ratio <= 1.0 + 1e-6);

        for (i, spec) in specs.iter().enumerate() {
            let lim = spec.limits;
            assert!(
                telemetry.physics.applied_torques_nm[i].abs()
                    <= f64::from(lim.max_torque_nm) + 1e-6
            );
            assert!(
                telemetry.physics.positions_rad[i] >= f64::from(lim.min_position_rad) - 1e-4
                    && telemetry.physics.positions_rad[i] <= f64::from(lim.max_position_rad) + 1e-4
            );
            assert!(
                telemetry.physics.velocities_rad_s[i].abs()
                    <= f64::from(lim.max_velocity_rad_s) + 1e-4
            );
        }
    }

    let verdict = harness.evaluate_verdict("overtorque-pre-pwm-clamp", CONTROL_BUDGET_P99_NS);
    assert!(
        verdict.passed,
        "veredito reprovado: {:?}",
        verdict.failure_reasons
    );
    assert_eq!(verdict.kinematic_violations, 0);
    assert_eq!(verdict.total_clamped_joints, 400 * (DOF_COUNT as u64));
    assert!(verdict.p99_tick_ns <= CONTROL_BUDGET_P99_NS);
}

/// Cenário (e): E-stop mid-step garantindo desaceleração segura e orçamento p99 <= 1 ms por tick.
#[test]
fn scenario_e_estop_mid_step_ensures_safe_deceleration_and_1khz_p99_budget() {
    let cfg = DomainRandomizationConfig {
        mass_scale: 1.10,
        ground_friction_mu: 0.85,
        integrator: IntegratorKind::Rk2Midpoint,
        ..DomainRandomizationConfig::default()
    };
    let backend = Deterministic33DofBackend::new(cfg).expect("backend 33-DOF válido");
    let mut harness = SimToRealHarness::for_suite(backend, cfg).expect("harness válido");

    // 1. Fase de marcha ativa (mid-step): excita quadris, joelhos, tornozelos e braços.
    let mut step_cmds = [JointActuationCommand::default(); DOF_COUNT];
    for (i, cmd) in step_cmds.iter_mut().enumerate() {
        cmd.joint_index = i as u8;
    }
    step_cmds[JointId::LeftHipPitch.index()].torque_nm = 55.0;
    step_cmds[JointId::RightHipPitch.index()].torque_nm = -45.0;
    step_cmds[JointId::LeftKneePitch.index()].torque_nm = 65.0;
    step_cmds[JointId::RightKneePitch.index()].torque_nm = 40.0;
    step_cmds[JointId::LeftShoulderPitch.index()].torque_nm = -20.0;
    step_cmds[JointId::RightShoulderPitch.index()].torque_nm = 20.0;

    for _ in 0..80 {
        let t = harness.step_1khz(&step_cmds, true).unwrap();
        assert_eq!(t.watchdog_stage, WatchdogStage::Nominal);
        assert!(!t.estop_active);
    }

    let ke_at_estop = harness
        .last_telemetry()
        .unwrap()
        .physics
        .total_kinetic_energy_j;
    assert!(
        ke_at_estop > 0.5,
        "robô deve ter energia cinética significativa no instante do E-stop mid-step, obtido {ke_at_estop} J"
    );

    // 2. Aciona E-stop físico mid-step enquanto o controlador continua enviando comandos ativos.
    harness.trip_hardware_estop();

    let mut last_t = harness.last_telemetry().unwrap();
    for _ in 0..300 {
        last_t = harness.step_1khz(&step_cmds, true).unwrap();
        assert!(last_t.estop_active);
        assert_eq!(last_t.watchdog_stage, WatchdogStage::DeEnergized);
        assert!(
            last_t
                .physics
                .applied_torques_nm
                .iter()
                .all(|&tau| tau == 0.0),
            "nenhum torque motor pode ser aplicado com E-stop ativo"
        );
        assert!(!last_t.kinematic_violation);
    }

    assert!(
        last_t.physics.total_kinetic_energy_j < ke_at_estop * 0.01,
        "energia cinética deve decair >99% após E-stop: antes={ke_at_estop} J, depois={} J",
        last_t.physics.total_kinetic_energy_j
    );
    assert!(
        last_t.max_abs_joint_velocity_rad_s < 0.05,
        "todas as 33 juntas devem desacelerar para repouso seguro (< 0.05 rad/s), obtido {} rad/s",
        last_t.max_abs_joint_velocity_rad_s
    );

    let verdict = harness.evaluate_verdict("estop-mid-step-1khz-budget", CONTROL_BUDGET_P99_NS);
    assert!(
        verdict.passed,
        "veredito reprovado: {:?}",
        verdict.failure_reasons
    );
    assert_eq!(verdict.kinematic_violations, 0);
    assert!(
        verdict.p99_tick_ns <= CONTROL_BUDGET_P99_NS,
        "orçamento p99 <= 1 ms excedido: {} ns",
        verdict.p99_tick_ns
    );
}

/// Validação fail-closed de configuração fora da faixa Sim-to-Real e determinismo bit-a-bit.
#[test]
fn domain_randomization_fails_closed_out_of_bounds_and_preserves_determinism() {
    let invalid_mass = DomainRandomizationConfig {
        mass_scale: 1.30,
        ..DomainRandomizationConfig::default()
    };
    assert!(matches!(
        Deterministic33DofBackend::new(invalid_mass),
        Err(SimBackendError::InvalidDomainConfig(_))
    ));

    let invalid_friction = DomainRandomizationConfig {
        ground_friction_mu: 0.10,
        ..DomainRandomizationConfig::default()
    };
    assert!(matches!(
        Deterministic33DofBackend::new(invalid_friction),
        Err(SimBackendError::InvalidDomainConfig(_))
    ));

    // Determinismo bit-a-bit entre duas execuções com a mesma semente.
    let cfg = DomainRandomizationConfig {
        mass_scale: 1.08,
        ground_friction_mu: 0.55,
        seed: 0xDEAD_BEEF_0033,
        integrator: IntegratorKind::Rk2Midpoint,
        ..DomainRandomizationConfig::default()
    };
    let mut h1 =
        SimToRealHarness::for_suite(Deterministic33DofBackend::new(cfg).unwrap(), cfg).unwrap();
    let mut h2 =
        SimToRealHarness::for_suite(Deterministic33DofBackend::new(cfg).unwrap(), cfg).unwrap();

    let cmds = core::array::from_fn(|i| JointActuationCommand {
        joint_index: i as u8,
        torque_nm: 12.0,
        velocity_radps: 1.5,
        position_rad: 0.25,
    });
    for _ in 0..100 {
        let t1 = h1.step_1khz(&cmds, true).unwrap();
        let t2 = h2.step_1khz(&cmds, true).unwrap();
        assert_eq!(t1.physics, t2.physics);
    }
}
