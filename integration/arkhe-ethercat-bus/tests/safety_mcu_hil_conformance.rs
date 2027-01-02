//! End-to-end Hardware-in-the-Loop (HIL) Conformance Suite for ContainmentGate & Safety MCU
//! (`CG-1` through `CG-7`).
//!
//! Verifies all five acceptance criteria:
//! 1. Simulated host SoC power-off triggers MCU hardware timer watchdog escalation at
//!    `10 ms` (`ActiveStop`), `500 ms` (`GuidedFalling`), and `2000 ms` (`DeEnergized`),
//!    executing active-stop / guided-falling over the redundant 33-DOF EtherCAT ring
//!    and de-energizing the physical safety contactor (`CG-4`, `CG-7`).
//! 2. Physical hardware E-stop activation cuts actuator release immediately even when
//!    `arkhe-kernel` transmits a valid Ed25519 `Proceed` token (`CG-5`).
//! 3. Pre-PWM clamps on the safety MCU bound torque, velocity, and position for all
//!    33 DOFs before EtherCAT PDO frames reach joint drives (`CG-2`).
//! 4. Host CAN FD / EtherCAT attempts to disable or relax `SafetyLimits` are rejected
//!    with `REJECTED_AUTHORITY_VIOLATION` (`CG-3`).
//! 5. Signed two-phase pre-dispatch and post-execution verification links `ContainmentGate`
//!    to the MCU (`CG-1`) and streams every hardware-signed MCU containment event
//!    asynchronously into `evidence/arkhe-wormgraph` with verifiable Ed25519 signatures
//!    and `AKG-MMR-v2` inclusion proofs (`CG-6`).

#![cfg(feature = "sim-test-only")]

use arkhe_core::{
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_ethercat_bus::InMemoryRedundantRing;
use arkhe_ethercat_bus::{
    ActuatorGroup, EtherCatMaster, JointCommand, LocalSimMcuAuditSigner, OperationMode, RingHealth,
    SafetyMcuBusError, SafetyMcuEtherCatBridge, DOF_COUNT,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    mcu_bridge::{CanFdMcuContainmentBridge, TwoPhaseBridgeError},
    safety_client::{SignedSafetyReceipt, UnixSocketSafetyPlaneClient},
    ContainmentGate, CONSTITUTION_EFFECT_SIGNAL_PREFIX, PHI_C_SIGNAL_PREFIX,
};
use arkhe_mcu_audit_adapter::{verify_anchored_audit, McuContainmentAuditSink};
use arkhe_safety_core::{
    BrakeState, ContainmentEventKind, DualChannelTorqueSample, HardwareEStopState,
    JointActuationCommand, SafetyLayerDecision, SafetyLayerViolation, SafetyLimits,
    SlidingNonceWindow, WatchdogStage, REJECTED_AUTHORITY_VIOLATION, UPPER_DOF_COUNT,
};
use arkhe_safety_mcu::{
    CanFdCommandKind, CanFdIntentFrame, McuCommandError, ProceedToken, SafetyMcuController,
    Stm32h7MmioContactorGpio, Stm32h7MmioFlashSector, Stm32h7MmioTim2,
};
use arkhe_wormgraph::akg_mmr::verify_inclusion_proof;
use ed25519_dalek::{Signer, SigningKey};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;

#[derive(Clone)]
struct AllowHumanoidPolicy;

impl PolicyResolver for AllowHumanoidPolicy {
    fn resolve(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

fn sample_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "humanoid-containment-wave2".into(),
        version: 2,
        policy_digest: Digest32::blake3(b"hil-policy", b"wave2"),
    }
}

fn sample_constitutional_signals() -> Vec<ContextEntry> {
    vec![
        ContextEntry {
            kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.75")),
            hash: Digest32::blake3(b"HIL:CONST:PHIC", b"0.75"),
        },
        ContextEntry {
            kind: ContextKind::Named(format!(
                "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
            )),
            hash: Digest32::blake3(b"HIL:CONST:EFFECT", b"prepare_release"),
        },
    ]
}

fn sample_intent(tag: u8) -> WorkIntent {
    WorkIntent {
        requested_by: "bipedal-locomotion-vla".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"hil-target", b"humanoid-33dof"),
        parameters_digest: Digest32::blake3(b"hil-params", &[tag]),
        context: sample_constitutional_signals(),
        context_refs: Vec::new(),
        request_identity: RequestIdentity(Digest32::blake3(b"hil-req", &[tag])),
        claimed_created_at: 1_700_000_000,
    }
}

fn valid_33dof_samples(now_us: u64) -> [DualChannelTorqueSample; DOF_COUNT] {
    core::array::from_fn(|i| {
        if i < UPPER_DOF_COUNT {
            DualChannelTorqueSample::new_qdd(i as u8, 8.0, 800, 8.2, 820, now_us - 100)
        } else {
            DualChannelTorqueSample::new_sea(i as u8, 12.0, 1200, 11.8, 1180, now_us - 100)
        }
    })
}

#[test]
fn hil_cg2_pre_pwm_clamps_bound_all_33_dofs_before_ethercat_pdo() {
    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x11; 32]));
    let gov_key = SigningKey::from_bytes(&[0x22; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    assert_eq!(bridge.mcu().stage(), WatchdogStage::DeEnergized);
    assert!(!bridge.mcu().is_contactor_energized());
    bridge.mcu_mut().physical_key_reset_estop();

    // Request extreme out-of-bounds torque, velocity, and position across ALL 33 DOFs.
    let extreme_cmds = [JointCommand {
        target_position_rad: 9.9,
        target_velocity_rad_s: 99.0,
        target_torque_nm: 999.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    let intent_digest = [0xAA; 32];
    let token = ProceedToken::sign(&gov_key, intent_digest, [0xBB; 32], 1, 0, 5_000);
    let can_frame = CanFdIntentFrame {
        kind: CanFdCommandKind::Actuate33Dof,
        sequence: 1,
        intent_digest,
        proceed_token: Some(token),
    };

    let now_us = 25_000;
    let samples = valid_33dof_samples(now_us);
    let (report, admit) = bridge
        .step_1khz_cycle_verified(
            BrakeState::Released,
            &samples,
            now_us,
            Some(&can_frame),
            &extreme_cmds,
        )
        .expect("MCU must clamp all 33 DOFs pre-PWM so EtherCAT master accepts bounded PDOs");

    assert_eq!(admit.decision, SafetyLayerDecision::Admit);
    assert_ne!(admit.receipt_hash, [0u8; 32]);
    assert_eq!(report.mcu_outcome.clamped_joints_count, DOF_COUNT);
    assert_eq!(report.mcu_outcome.stage, WatchdogStage::Nominal);
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::Nominal);
    assert!(report.mcu_outcome.contactor_energized);
    assert!(report.ring_report.health.all_slaves_reachable());

    let limits = bridge.mcu().joint_limits();
    for i in 0..DOF_COUNT {
        let clamped = report.clamped_commands[i];
        assert!(clamped.was_clamped, "joint {i} must be clamped pre-PWM");
        assert!(clamped.torque_nm <= limits[i].max_torque_nm());
        assert!(clamped.velocity_radps <= limits[i].max_velocity_radps());
        assert!(clamped.position_rad <= limits[i].max_position_rad());
        assert!(clamped.position_rad >= limits[i].min_position_rad());
    }
}

#[test]
fn hil_cg4_cg7_host_soc_power_off_triggers_hardware_watchdog_10ms_500ms_2000ms_and_opens_contactor()
{
    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x12; 32]));
    let gov_key = SigningKey::from_bytes(&[0x23; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    bridge.mcu_mut().physical_key_reset_estop();

    let nominal_cmd = [JointCommand {
        target_position_rad: 0.1,
        target_velocity_rad_s: 1.0,
        target_torque_nm: 10.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    // Simulate complete host SoC power loss for 2005 ms (2005 hardware 1 kHz timer ticks)
    // with zero CAN FD frames arriving from the host.
    let stages = bridge
        .simulate_host_power_loss_ms(2_005, &nominal_cmd)
        .expect("autonomous MCU watchdog must execute over redundant EtherCAT ring");

    assert_eq!(
        stages,
        vec![
            WatchdogStage::Nominal,
            WatchdogStage::ActiveStop,
            WatchdogStage::GuidedFalling,
            WatchdogStage::DeEnergized,
        ]
    );
    assert_eq!(bridge.mcu().stage(), WatchdogStage::DeEnergized);
    assert!(
        !bridge.mcu().is_contactor_energized(),
        "safety contactor coil must be de-energized at 2000 ms"
    );
    assert!(
        bridge.master().all_drives_safe(),
        "all 33 EtherCAT drives must be in Safe Torque Off / safe state"
    );
}

#[test]
fn hil_verified_1khz_cycle_watchdog_escalation_and_double_link_loss() {
    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x14; 32]));
    let gov_key = SigningKey::from_bytes(&[0x25; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    bridge.reset_after_operator_reconciliation();

    // Injeta ruptura dupla no anel superior para disparar MasterError::DoubleLinkLoss.
    bridge
        .master_mut()
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 4);
    bridge
        .master_mut()
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 12);

    let nominal_cmd = [JointCommand {
        target_position_rad: 0.1,
        target_velocity_rad_s: 1.0,
        target_torque_nm: 10.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    let mut observed_stages = vec![bridge.mcu().stage()];
    let mut last_stage = bridge.mcu().stage();
    let mut now_us = 10_000u64;

    for tick in 0..2_005u64 {
        now_us += 1_000;
        let samples = valid_33dof_samples(now_us);
        let (report, admit) = bridge
            .step_1khz_cycle_verified(BrakeState::Released, &samples, now_us, None, &nominal_cmd)
            .expect(
                "ciclo verificado deve reter DoubleLinkLoss para escalação hierárquica do watchdog",
            );

        assert_eq!(admit.decision, SafetyLayerDecision::Admit);
        assert!(matches!(
            report.ring_report.upper.health,
            RingHealth::DoubleBreakFault { .. }
        ));
        assert_eq!(
            bridge.master().watchdog_stage(),
            report.mcu_outcome.stage,
            "estágio do watchdog no mestre EtherCAT deve acompanhar o MCU no tick {tick}"
        );

        // Após o primeiro tick com falha dupla de enlace, heartbeats do cliente devem ser
        // suprimidos pelo latch `double_link_fault_latched` para não mascarar a escalação.
        if tick == 0 || tick == 9 || tick == 499 {
            let hb_stage = bridge
                .record_client_heartbeat()
                .expect("heartbeat suprimido em falha dupla de enlace não deve falhar");
            assert_eq!(hb_stage, report.mcu_outcome.stage);
        }

        if report.mcu_outcome.stage != last_stage {
            last_stage = report.mcu_outcome.stage;
            observed_stages.push(last_stage);
        }
    }

    assert_eq!(
        observed_stages,
        vec![
            WatchdogStage::Nominal,
            WatchdogStage::ActiveStop,
            WatchdogStage::GuidedFalling,
            WatchdogStage::DeEnergized,
        ]
    );
    assert_eq!(bridge.mcu().stage(), WatchdogStage::DeEnergized);
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::DeEnergized);
    assert!(
        !bridge.mcu().is_contactor_energized(),
        "contator de segurança deve desenergizar em 2000 ms"
    );
    assert!(
        bridge.master().all_drives_safe(),
        "todos os 33 drives EtherCAT devem estar em Safe Torque Off"
    );
    assert_eq!(
        bridge.master().reconciliation_log().len(),
        1,
        "latch deenergized_preempted deve disparar preempção única ao atingir DeEnergized"
    );
}

#[test]
fn hil_cg5_hardware_estop_overrides_valid_ed25519_proceed_token_immediately() {
    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x13; 32]));
    let gov_key = SigningKey::from_bytes(&[0x24; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    bridge.mcu_mut().physical_key_reset_estop();

    // Trip physical hardware E-stop EXTI line.
    bridge.trip_hardware_estop();
    assert!(!bridge.mcu().is_contactor_energized());

    // Host arkhe-kernel transmits a cryptographically valid Ed25519 Proceed token.
    let intent_digest = [0xCC; 32];
    let valid_token = ProceedToken::sign(&gov_key, intent_digest, [0xDD; 32], 7, 0, 10_000);
    let mut replay_guard = SlidingNonceWindow::new();
    assert!(valid_token.verify(&gov_key.verifying_key(), 1, &mut replay_guard));

    let can_frame = CanFdIntentFrame {
        kind: CanFdCommandKind::Actuate33Dof,
        sequence: 7,
        intent_digest,
        proceed_token: Some(valid_token),
    };
    let req = [JointCommand::default(); DOF_COUNT];

    let now_us = 30_000;
    let samples = valid_33dof_samples(now_us);
    let err = bridge
        .step_1khz_cycle_verified(
            BrakeState::Released,
            &samples,
            now_us,
            Some(&can_frame),
            &req,
        )
        .expect_err("hardware E-stop MUST override valid Ed25519 Proceed token");
    assert!(matches!(
        err,
        SafetyMcuBusError::McuRejected(McuCommandError::DualChannelTorqueRejected(
            SafetyLayerViolation::BrakeOrEStopBlocked {
                estop: HardwareEStopState::Tripped,
                brake: BrakeState::Released,
            }
        ))
    ));
    assert!(!bridge.mcu().is_contactor_energized());
    assert!(bridge.master().all_drives_safe());
}

#[tokio::test]
async fn hil_cg1_cg3_cg6_two_phase_bridge_and_async_wormgraph_mmr_audit() {
    let mcu_key = SigningKey::from_bytes(&[0x31; 32]);
    let mcu_vk = mcu_key.verifying_key();
    let gov_key = SigningKey::from_bytes(&[0x32; 32]);

    let mut mcu = SafetyMcuController::new_stm32h7(
        [SafetyLimits::default(); DOF_COUNT],
        mcu_key,
        gov_key.verifying_key(),
    );
    mcu.physical_key_reset_estop();

    // Sobe um servidor IPC de plano de segurança efêmero com assinatura Ed25519 obrigatória.
    let safety_key = SigningKey::from_bytes(&[0x55; 32]);
    let safety_vk = safety_key.verifying_key();
    let dir = tempfile::tempdir().expect("tempdir para socket de segurança");
    let sock_path = dir.path().join("hil-safety-plane.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket de teste HIL");
    let server_key = safety_key.clone();
    let _server_handle = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                let req: serde_json::Value =
                    serde_json::from_str(&line).unwrap_or_else(|_| serde_json::json!({}));
                let cmd = req
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("pre_dispatch");
                let mut receipt = SignedSafetyReceipt {
                    seq: 1,
                    prev_hash_hex: "0".repeat(64),
                    phase: cmd.to_string(),
                    monotonic_ns: 1_000_000,
                    subject: req
                        .get("action")
                        .or_else(|| req.get("outcome"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("hil")
                        .to_string(),
                    payload_nonce: 1,
                    applied_torque_nm: 0.0,
                    released_to_wbc: true,
                    allowed: true,
                    safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                        arkhe_kernel::kill_switch_model::EStopState::Nominal,
                    ),
                    watchdog_stage: "NOMINAL".into(),
                    hardware_estop_active: false,
                    receipt_digest_hex: String::new(),
                    signature_hex: String::new(),
                    verifying_key_hex: hex::encode(server_key.verifying_key().as_bytes()),
                };
                let digest = receipt.canonical_digest();
                let sig = server_key.sign(&digest);
                receipt.receipt_digest_hex = hex::encode(digest);
                receipt.signature_hex = hex::encode(sig.to_bytes());
                let resp = serde_json::json!({
                    "ok": true,
                    "allowed": true,
                    "code": "OK",
                    "safety_state": "NOMINAL",
                    "watchdog_level": "HEALTHY",
                    "watchdog_stage": "NOMINAL",
                    "hardware_estop_active": false,
                    "receipt": receipt,
                });
                let mut writer = stream;
                let _ = writeln!(writer, "{resp}");
                let _ = writer.flush();
            }
        }
    });

    let safety_client = Arc::new(
        UnixSocketSafetyPlaneClient::new(sock_path, std::time::Duration::from_secs(2))
            .with_verifying_key(safety_vk),
    );

    let gate = ContainmentGate::with_capability_gate(
        AllowHumanoidPolicy,
        arkhe_kernel::CapabilityGate {
            capabilities: vec![arkhe_kernel::Capability {
                principal: "bipedal-locomotion-vla".into(),
                action: "DraftDocument".into(),
                scope: "*".into(),
                expires_at: u64::MAX,
            }],
        },
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_agi_gate_binding(arkhe_kernel::AgiGateBinding::embedded_wasm())
    .with_safety_plane_client(safety_client);
    let mut can_bridge = CanFdMcuContainmentBridge::new(gate, gov_key, 1_000);

    // Spawn non-blocking asynchronous WormGraph audit sink on the host.
    let sink = McuContainmentAuditSink::spawn(mcu_vk, 128);

    // 1. CG-3: Host attempts to disable safety plane and relax limits over CAN FD.
    assert_eq!(
        can_bridge.attempt_disable_or_relax_limits(&mut mcu, false),
        Err(TwoPhaseBridgeError::AuthorityViolation(
            REJECTED_AUTHORITY_VIOLATION
        ))
    );
    assert_eq!(
        can_bridge.attempt_disable_or_relax_limits(&mut mcu, true),
        Err(TwoPhaseBridgeError::AuthorityViolation(
            REJECTED_AUTHORITY_VIOLATION
        ))
    );
    assert_eq!(mcu.authority_violations(), 2);

    // 2. CG-1 & CG-2: Two-phase pre-dispatch + post-execution with pre-PWM clamp activation.
    let mut req = [JointActuationCommand::default(); DOF_COUNT];
    req[5] = JointActuationCommand {
        joint_index: 5,
        torque_nm: 150.0, // exceeds 60.0 Nm -> clamped pre-PWM + ClampActivated audit frame
        velocity_radps: 2.0,
        position_rad: 0.2,
    };
    let agi_next = arkhe_kernel::agi_gate::AgiStateMetrics {
        safety_e6: 960_000,
        utility_e6: 910_000,
        capability_e6: 900_000,
    };
    let agi_metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 800_000,
            },
            prev_violations: 0,
            next: agi_next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_kernel::agi_gate::AgiPerturbedStateMetrics {
            state: agi_next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(arkhe_kernel::agi_gate::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    };
    // Asserção negativa fail-closed (INV-ARKHE-17): omitir sinais Φ_C / effect deve ser rejeitado
    // na Fase 1 por ConstitutionalEnforcementMode::Strict.
    let mut intent_without_signals = sample_intent(0);
    intent_without_signals.context.clear();
    let missing_signals_err = can_bridge
        .dispatch_two_phase_with_metrics(
            &intent_without_signals,
            None,
            &sample_policy(),
            &agi_metrics,
            &req,
            &mut mcu,
        )
        .expect_err(
            "intenção sem sinais constitucionais deve falhar em modo Strict (INV-ARKHE-17)",
        );
    match missing_signals_err {
        TwoPhaseBridgeError::Phase1Denied(reason) => {
            assert!(
                reason.contains("INV-ARKHE-17"),
                "motivo da rejeição deve referenciar INV-ARKHE-17, obtido: {reason}"
            );
        }
        other => {
            panic!("esperado TwoPhaseBridgeError::Phase1Denied com INV-ARKHE-17, obtido: {other:?}")
        }
    }

    let exec_res = can_bridge
        .dispatch_two_phase_with_metrics(
            &sample_intent(1),
            None,
            &sample_policy(),
            &agi_metrics,
            &req,
            &mut mcu,
        )
        .expect("two-phase dispatch must succeed");
    assert_eq!(exec_res.clamped_joints[5].torque_nm, 60.0);
    assert!(can_bridge
        .journal()
        .verify_all_entries(&can_bridge.governance_verifying_key(), &mcu_vk)
        .is_ok());

    // 3. CG-4: Watchdog transition event.
    assert_eq!(mcu.advance_hardware_timer_ms(10), WatchdogStage::ActiveStop);

    // 4. CG-5: Hardware E-stop trip event.
    mcu.on_hardware_estop_trip();

    // Stream all hardware-signed MCU containment frames asynchronously into WormGraph.
    let mut drained_count = 0usize;
    while let Some(signed_frame) = mcu.drain_next_audit_frame() {
        sink.try_enqueue(signed_frame, Some(*exec_res.authorization_ref.as_bytes()))
            .expect("async WormGraph sink must accept frame without blocking 1 kHz loop");
        drained_count += 1;
    }
    assert!(
        drained_count >= 5,
        "expected authority, clamp, post-exec, watchdog, and E-stop frames"
    );

    let store = sink.flush_and_shutdown().await;
    let guard = store.read().await;
    assert_eq!(guard.anchored_records().len(), drained_count);
    assert_eq!(guard.rejected_invalid_signatures(), 0);
    assert!(guard.graph().verify_chain().is_ok());

    let mut seen_authority = false;
    let mut seen_clamp = false;
    let mut seen_watchdog = false;
    let mut seen_estop = false;

    for anchored in guard.anchored_records() {
        verify_anchored_audit(&mcu_vk, anchored)
            .expect("every MCU frame must verify both Ed25519 signature and AKG-MMR-v2 proof");
        let (latest_proof, latest_root) = guard
            .generate_latest_proof(anchored.leaf_index)
            .expect("latest MMR inclusion proof");
        assert!(verify_inclusion_proof(
            &anchored.record_hash,
            &latest_proof,
            &latest_root
        ));
        match anchored.signed_frame.frame.kind {
            ContainmentEventKind::AuthorityViolation => seen_authority = true,
            ContainmentEventKind::ClampActivated => seen_clamp = true,
            ContainmentEventKind::WatchdogTransition => seen_watchdog = true,
            ContainmentEventKind::EStopTripped => seen_estop = true,
            _ => {}
        }
    }

    assert!(
        seen_authority,
        "authority violation must be anchored in WormGraph"
    );
    assert!(seen_clamp, "clamp activation must be anchored in WormGraph");
    assert!(
        seen_watchdog,
        "watchdog transition must be anchored in WormGraph"
    );
    assert!(seen_estop, "E-stop trip must be anchored in WormGraph");
}

#[test]
fn hil_cg6_audit_ring_overflow_fails_closed_to_de_energized_and_preserves_all_faults() {
    let mcu_key = SigningKey::from_bytes(&[0x41; 32]);
    let gov_key = SigningKey::from_bytes(&[0x42; 32]);
    let mut mcu = SafetyMcuController::<4, 8>::with_peripherals(
        [SafetyLimits::default(); DOF_COUNT],
        Stm32h7MmioTim2::new_1khz(),
        Stm32h7MmioContactorGpio::new(),
        Stm32h7MmioFlashSector::new(),
        mcu_key,
        gov_key.verifying_key(),
    );
    mcu.physical_key_reset_estop();

    // Host stops draining while 6 faults occur (ring capacity is 4).
    for seq in 1..=6u64 {
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::DisableSafetyPlane,
            sequence: seq,
            intent_digest: [seq as u8; 32],
            proceed_token: None,
        };
        let _ = mcu.handle_can_fd_frame(&frame);
    }

    assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
    assert!(mcu.flash_preserved_count() >= 1);
    let oldest_in_flash = mcu
        .read_flash_preserved(0)
        .expect("oldest fault preserved in flash");
    assert_eq!(oldest_in_flash.frame.seq, 1);
    assert!(oldest_in_flash.verify(&mcu.mcu_verifying_key()));
    // Nenhuma falha pode ser descartada silenciosamente: flash + anel = 6.
    let mut drained = 0usize;
    while mcu.drain_next_audit_frame().is_some() {
        drained += 1;
    }
    assert_eq!(mcu.flash_preserved_count() + drained, 6);
}

#[test]
fn hil_authorized_step_request_enforces_proceed_token_and_pre_pdo_clamps() {
    use arkhe_ethercat_bus::AuthorizedStepRequest;

    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x51; 32]));
    let gov_key = SigningKey::from_bytes(&[0x52; 32]);
    let wrong_key = SigningKey::from_bytes(&[0x53; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    bridge.reset_after_operator_reconciliation();

    let extreme_cmds = [JointCommand {
        target_position_rad: 8.5,
        target_velocity_rad_s: 75.0,
        target_torque_nm: 500.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    // 1. Rejeita número incorreto de comandos articulares
    let bad_len_token = ProceedToken::sign(&gov_key, [0x01; 32], [0x02; 32], 1, 0, 10_000);
    let mut bad_len_req = AuthorizedStepRequest::from_proceed_token(1, bad_len_token, extreme_cmds);
    bad_len_req.commands.pop();
    assert!(matches!(
        bridge.execute_authorized_step(&bad_len_req),
        Err(SafetyMcuBusError::InvalidStepRequest(_))
    ));

    // 2. Rejeita assinatura vazia/inválida
    let mut unsigned_req = AuthorizedStepRequest::from_proceed_token(
        2,
        ProceedToken::sign(&gov_key, [0x01; 32], [0x02; 32], 2, 0, 10_000),
        extreme_cmds,
    );
    unsigned_req.signature_hex.clear();
    assert!(matches!(
        bridge.execute_authorized_step(&unsigned_req),
        Err(SafetyMcuBusError::InvalidStepRequest(_))
    ));

    // 3. Rejeita token assinado por chave não autorizada (fora do AuthorizedActionExecutor)
    let wrong_sig_req = AuthorizedStepRequest::from_proceed_token(
        3,
        ProceedToken::sign(&wrong_key, [0x01; 32], [0x02; 32], 3, 0, 10_000),
        extreme_cmds,
    );
    assert!(matches!(
        bridge.execute_authorized_step(&wrong_sig_req),
        Err(SafetyMcuBusError::McuRejected(_))
    ));

    // 4. Aceita token Ed25519 válido e aplica clamps pré-PDO em todos os 33 DOFs
    let valid_req = AuthorizedStepRequest::from_proceed_token(
        4,
        ProceedToken::sign(&gov_key, [0x01; 32], [0x02; 32], 4, 0, 10_000),
        extreme_cmds,
    );
    let report = bridge
        .execute_authorized_step(&valid_req)
        .expect("AuthorizedStepRequest válido deve ser aceito e clampeado pré-PDO");
    assert_eq!(report.mcu_outcome.clamped_joints_count, DOF_COUNT);
    assert_eq!(report.mcu_outcome.stage, WatchdogStage::Nominal);
    let limits = bridge.mcu().joint_limits();
    for i in 0..DOF_COUNT {
        assert!(report.clamped_commands[i].was_clamped);
        assert!(report.clamped_commands[i].torque_nm <= limits[i].max_torque_nm());
        assert!(report.clamped_commands[i].velocity_radps <= limits[i].max_velocity_radps());
        assert!(report.clamped_commands[i].position_rad <= limits[i].max_position_rad());
    }
}

#[test]
fn wire_format_parity_between_firmware_and_wormgraph_mcu_audit() {
    use arkhe_mcu_audit_adapter::{McuAuditEnvelope, McuAuditStore};
    use arkhe_safety_core::ContainmentEventFrame;
    use arkhe_safety_mcu::{SignedContainmentEventFrame, MCU_EVENT_SIGNING_DOMAIN};

    let mcu_key = SigningKey::from_bytes(&[0x61; 32]);
    let mcu_vk = mcu_key.verifying_key();
    let frame = ContainmentEventFrame {
        seq: 101,
        mcu_uptime_ms: 4_096,
        kind: ContainmentEventKind::TwoPhasePostExecution,
        stage: WatchdogStage::Nominal,
        estop_tripped: false,
        contactor_energized: true,
        joint_index: 0xFF,
        detail_code: 33,
        clamped_torque_milli_nm: 15_000,
        clamped_velocity_milli_radps: -500,
        intent_digest: [0xCD; 32],
    };

    let mut expected_msg = [0u8; 92];
    expected_msg[..20].copy_from_slice(b"AKG:MCU:CONTAIN:v1\0\0");
    expected_msg[20..].copy_from_slice(&frame.to_bytes());

    assert_eq!(MCU_EVENT_SIGNING_DOMAIN, b"AKG:MCU:CONTAIN:v1\0\0");
    assert_eq!(
        SignedContainmentEventFrame::signing_message(&frame),
        expected_msg
    );

    let signed_by_firmware = SignedContainmentEventFrame::sign(frame, &mcu_key);
    let mut store = McuAuditStore::new();
    let anchored = store
        .anchor_verified(
            &mcu_vk,
            McuAuditEnvelope {
                signed_frame: signed_by_firmware,
                authorization_receipt_digest: Some([0xEE; 32]),
            },
        )
        .expect("firmware-signed frame must verify and anchor in arkhe-wormgraph::mcu_audit");
    assert!(verify_anchored_audit(&mcu_vk, &anchored).is_ok());
}

#[test]
fn hil_verified_cycle_propagates_watchdog_stage_and_handles_double_link_loss() {
    use arkhe_ethercat_bus::{ActuatorGroup, RingHealth};
    use arkhe_safety_core::{BrakeState, DualChannelTorqueSample, UPPER_DOF_COUNT};

    let mcu_signer = LocalSimMcuAuditSigner::new(SigningKey::from_bytes(&[0x71; 32]));
    let gov_key = SigningKey::from_bytes(&[0x72; 32]);
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let mut bridge = SafetyMcuEtherCatBridge::new(master, &mcu_signer, gov_key.verifying_key())
        .expect("LocalSimMcuAuditSigner must construct HIL bridge");
    bridge.reset_after_operator_reconciliation();

    let requested = [JointCommand {
        target_position_rad: 0.1,
        target_velocity_rad_s: 0.5,
        target_torque_nm: 8.0,
        mode: OperationMode::CyclicSynchronousTorque,
    }; DOF_COUNT];

    let now_us = 25_000;
    let valid_samples: [DualChannelTorqueSample; DOF_COUNT] = core::array::from_fn(|i| {
        if i < UPPER_DOF_COUNT {
            DualChannelTorqueSample::new_qdd(i as u8, 8.0, 800, 8.2, 820, now_us - 100)
        } else {
            DualChannelTorqueSample::new_sea(i as u8, 12.0, 1200, 11.8, 1180, now_us - 100)
        }
    });

    // 1. Propagação de watchdog_stage ao longo da escalação 10 ms / 500 ms / 2000 ms
    //    sem quadros de intenção do host.
    let mut last_stage = WatchdogStage::Nominal;
    for ms in 1..=2_000u64 {
        let (report, _admit) = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &valid_samples,
                now_us,
                None,
                &requested,
            )
            .expect("ciclo verificado autônomo deve avançar o watchdog sem erro");
        last_stage = report.mcu_outcome.stage;
        assert_eq!(
            bridge.master().watchdog_stage(),
            report.mcu_outcome.stage,
            "master.watchdog_stage() deve refletir o estágio do MCU no tick {ms} ms"
        );
        if ms == 10 {
            assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::ActiveStop);
        } else if ms == 500 {
            assert_eq!(
                bridge.master().watchdog_stage(),
                WatchdogStage::GuidedFalling
            );
        }
    }
    assert_eq!(last_stage, WatchdogStage::DeEnergized);
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::DeEnergized);

    // 2. Idempotência de deenergized_preempted: trigger_barrier_preemption dispara apenas
    //    uma vez por entrada em DeEnergized, mesmo sob ciclos consecutivos nesse estágio.
    let preemptions_on_entry = bridge.master().reconciliation_log().len();
    assert_eq!(
        preemptions_on_entry, 1,
        "entrada em DeEnergized deve registrar exatamente uma preempção"
    );
    assert_eq!(bridge.master().pending_reconciliations(), 1);

    for _ in 0..5 {
        let (report, _admit) = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &valid_samples,
                now_us,
                None,
                &requested,
            )
            .expect("ciclos subsequentes em DeEnergized devem manter estado seguro");
        assert_eq!(report.mcu_outcome.stage, WatchdogStage::DeEnergized);
        assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::DeEnergized);
    }
    assert_eq!(
        bridge.master().reconciliation_log().len(),
        preemptions_on_entry,
        "trigger_barrier_preemption não pode disparar novamente enquanto permanecer em DeEnergized"
    );
    assert_eq!(bridge.master().pending_reconciliations(), 1);

    // 3. Reconciliação de operador e injeção de perda dupla de enlace (DoubleLinkLoss):
    //    deve reter o relatório do anel sem abortar o ciclo e travar double_link_fault_latched.
    bridge.reset_after_operator_reconciliation();
    bridge.master_mut().acknowledge_reconciliation();
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::Nominal);

    bridge
        .master_mut()
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 4);
    bridge
        .master_mut()
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 12);

    let (fault_report, _admit) = bridge
        .step_1khz_cycle_verified(
            BrakeState::Released,
            &valid_samples,
            now_us,
            None,
            &requested,
        )
        .expect("DoubleLinkLoss no ciclo verificado deve ser retido pelo watchdog hierárquico");
    assert!(matches!(
        fault_report.ring_report.upper.health,
        RingHealth::DoubleBreakFault { .. }
    ));

    // Avança 9 ms adicionais (total 10 ms) até ActiveStop e confirma que double_link_fault_latched
    // suprime heartbeats do cliente (não permite retorno silencioso a Nominal).
    for _ in 0..9 {
        let _ = bridge
            .step_1khz_cycle_verified(
                BrakeState::Released,
                &valid_samples,
                now_us,
                None,
                &requested,
            )
            .expect("escalação sob DoubleLinkLoss deve prosseguir sem erro");
    }
    assert_eq!(bridge.mcu().stage(), WatchdogStage::ActiveStop);
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::ActiveStop);

    let stage_after_heartbeat = bridge
        .record_client_heartbeat()
        .expect("heartbeat suprimido sob double_link_fault_latched retorna estágio atual");
    assert_eq!(
        stage_after_heartbeat,
        WatchdogStage::ActiveStop,
        "double_link_fault_latched deve impedir reset do watchdog por heartbeat de cliente"
    );
    assert_eq!(bridge.mcu().stage(), WatchdogStage::ActiveStop);
    assert_eq!(bridge.master().watchdog_stage(), WatchdogStage::ActiveStop);
}
