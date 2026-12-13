//! Testes de integração do mestre EtherCAT em anel redundante, validação de 33 DOF
//! (18 superiores + 15 inferiores), injeção de falha de cabo, limites físicos,
//! canal SDO assíncrono e preempção obrigatória via `arkhe-barrier`.

use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_ethercat_bus::{
    coe_index, Cia402State, EtherCatMaster, InMemoryRedundantRing, JointCommand, JointId,
    MasterError, OperationMode, RingHealth, SafeStopMode, SafetyViolation, SdoAddress, SdoError,
    SdoOperation, SdoRequest, SdoValue, DOF_COUNT, EXPECTED_RING_WKC, LOWER_DOF_COUNT,
    MAX_JITTER_BUDGET_NS, UPPER_DOF_COUNT,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn test_image() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn build_qualified_barrier_context() -> (
    ChannelPolicyBinding,
    BarrierQualification,
    [u8; 32],
    [u8; 32],
    [u8; 32],
) {
    let signer = SigningKey::from_bytes(&[21u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [4u8; 32];
    let binary = [5u8; 32];

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ethercat.sock"),
        expected_peer_uid: 10001,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();

    let mut qual = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1_000,
        expires_at: 10_000,
        evidence_digest: [8u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [9u8; 32],
        image: test_image(),
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    (binding, qual, pubkey, engine, binary)
}

fn authorize_and_energize(master: &mut EtherCatMaster<InMemoryRedundantRing>) {
    let (binding, qual, pubkey, engine, binary) = build_qualified_barrier_context();
    master
        .authorize_with_barrier(
            b"ethercat-humanoid-33dof-energize",
            Channel::LocalIpc,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            5_000,
        )
        .expect("concessão mediada válida deve ser admitida");
    master
        .request_energize()
        .expect("energização deve ser liberada após concessão");

    // 3 ciclos CiA 402: SwitchOnDisabled -> ReadyToSwitchOn -> SwitchedOn -> OperationEnabled
    for _ in 0..4 {
        let report = master.run_pdo_cycle().expect("ciclo nominal de partida");
        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    }
    assert!(master.all_drives_operational());
}

#[test]
fn fail_closed_without_barrier_grant() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let err = master.request_energize().unwrap_err();
    assert!(matches!(err, MasterError::Barrier(_)));

    let report = master.run_pdo_cycle().expect("ciclo seguro sem energia");
    assert_eq!(report.health, RingHealth::Healthy);
    assert!(master.all_drives_safe());
    assert!(!master.all_drives_operational());

    let snapshot = master.telemetry_snapshot();
    assert_eq!(snapshot.transport_kind, "in-memory-simulation");
    assert!(!snapshot.hardware_connected);
    assert!(!snapshot.energized);
    assert!(!snapshot.barrier_permitted);
}

#[test]
fn nominal_33dof_closed_loop_tracks_upper_and_lower_groups_within_jitter_budget() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    assert_eq!(master.actuator_map().upper_body().len(), UPPER_DOF_COUNT);
    assert_eq!(master.actuator_map().lower_body().len(), LOWER_DOF_COUNT);
    assert_eq!(UPPER_DOF_COUNT + LOWER_DOF_COUNT, DOF_COUNT);

    authorize_and_energize(&mut master);

    let mut commands = [JointCommand::default(); DOF_COUNT];
    // Comanda junta superior (braço esquerdo) e junta inferior (joelho direito)
    commands[JointId::LeftShoulderPitch.index()] = JointCommand {
        target_position_rad: 0.5,
        target_velocity_rad_s: 0.0,
        target_torque_nm: 8.0,
        mode: OperationMode::CyclicSynchronousPosition,
    };
    commands[JointId::RightKneePitch.index()] = JointCommand {
        target_position_rad: 0.6,
        target_velocity_rad_s: 0.0,
        target_torque_nm: 25.0,
        mode: OperationMode::CyclicSynchronousPosition,
    };
    master.set_commands(commands).unwrap();

    for _ in 0..50 {
        let report = master.run_pdo_cycle().unwrap();
        assert_eq!(report.health, RingHealth::Healthy);
        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
        assert!(report.dc_offset_ns.unsigned_abs() < MAX_JITTER_BUDGET_NS);
    }

    assert!(master.all_drives_operational());
    assert!(master.feedback()[JointId::LeftShoulderPitch.index()].position_rad > 0.05);
    assert!(master.feedback()[JointId::RightKneePitch.index()].position_rad > 0.05);
}

#[test]
fn single_cable_break_detected_in_one_cycle_without_dropping_operational_state() {
    for break_segment in [0usize, 1, 17, 18, 32, 33] {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);

        // Injeta ruptura física no anel durante o movimento
        master.transport_mut().inject_cable_break(break_segment);

        // Em um único ciclo o mestre deve detectar a queda de WKC primário e comutar
        // tráfego bidirecional pela porta secundária mantendo todos os 33 drives operacionais.
        let report = master
            .run_pdo_cycle()
            .expect("quebra simples não deve interromper o ciclo de controle");

        assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
        assert!(report.bidirectional_active);
        assert!(matches!(
            report.health,
            RingHealth::DegradedSingleBreak { .. }
        ));
        assert!(master.all_drives_operational());
        assert!(master.transport().all_drives_al_operational());
        assert!(
            !master.ring_fault_events().is_empty(),
            "evento de falha deve ser gravado no log de evidências"
        );
        assert_ne!(master.ring_fault_events()[0].evidence_digest, [0u8; 32]);

        // Restaura cabo e valida retorno para Healthy sem perda operacional
        master.transport_mut().repair_cable(break_segment);
        let recovered = master.run_pdo_cycle().unwrap();
        assert_eq!(recovered.health, RingHealth::Healthy);
        assert!(!recovered.bidirectional_active);
        assert!(master.all_drives_operational());
    }
}

#[test]
fn double_cable_break_triggers_sto_and_preempted_uncertain() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    master.transport_mut().inject_cable_break(4);
    master.transport_mut().inject_cable_break(20);

    let err = master.run_pdo_cycle().unwrap_err();
    assert!(matches!(err, MasterError::DoubleLinkLoss { .. }));
    assert!(!master.barrier().is_energize_permitted());
    let last_preemption = master
        .barrier()
        .last_preemption()
        .expect("preempção deve ter sido registrada");
    assert!(last_preemption.requires_reconciliation());
    assert!(matches!(
        last_preemption,
        Preemption::PreemptedUncertain { .. }
    ));
    assert!(!master.reconciliation_log().is_empty());
}

#[test]
fn excessive_torque_command_is_blocked_before_frame_transmission() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    let mut bad_commands = [JointCommand::default(); DOF_COUNT];
    // Limite do pescoço é 18 N·m; 95 N·m deve ser bloqueado antes da transmissão
    bad_commands[JointId::NeckPitch.index()].target_torque_nm = 95.0;

    let err = master.set_commands(bad_commands).unwrap_err();
    assert!(matches!(
        err,
        MasterError::Safety(SafetyViolation::TorqueLimitExceeded {
            joint: JointId::NeckPitch,
            ..
        })
    ));
    assert!(master.all_drives_safe());
    assert!(matches!(
        master.barrier().last_preemption(),
        Some(Preemption::PreemptedUncertain { .. })
    ));
}

#[test]
fn explicit_barrier_preemption_forces_all_33_drives_safe_and_logs_reconciliation() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    let preemption = master.trigger_barrier_preemption(
        "operator-estop-001",
        SafeStopMode::QuickStop,
        "preempção explícita da barreira durante trajetória",
    );
    assert!(preemption.requires_reconciliation());
    assert!(matches!(preemption, Preemption::PreemptedUncertain { .. }));

    for fb in master.feedback() {
        assert_eq!(fb.state, Cia402State::QuickStopActive);
        assert!(fb.state.is_safe_state());
        assert_eq!(fb.torque_nm, 0.0);
    }

    let log = master.reconciliation_log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].affected_drives, DOF_COUNT);
    assert!(log[0].requires_reconciliation);
}

#[test]
fn async_sdo_channel_reads_and_writes_coe_objects() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());

    master
        .enqueue_sdo(SdoRequest {
            request_id: 1,
            address: SdoAddress {
                joint: JointId::LeftHipPitch,
                index: coe_index::MANUFACTURER_DEVICE_NAME.0,
                subindex: coe_index::MANUFACTURER_DEVICE_NAME.1,
            },
            operation: SdoOperation::Read,
        })
        .unwrap();

    master
        .enqueue_sdo(SdoRequest {
            request_id: 2,
            address: SdoAddress {
                joint: JointId::LeftHipPitch,
                index: coe_index::MAX_TORQUE.0,
                subindex: coe_index::MAX_TORQUE.1,
            },
            operation: SdoOperation::Write(SdoValue::U16(750)),
        })
        .unwrap();

    master
        .enqueue_sdo(SdoRequest {
            request_id: 3,
            address: SdoAddress {
                joint: JointId::LeftHipPitch,
                index: coe_index::MAX_TORQUE.0,
                subindex: coe_index::MAX_TORQUE.1,
            },
            operation: SdoOperation::Read,
        })
        .unwrap();

    master
        .enqueue_sdo(SdoRequest {
            request_id: 4,
            address: SdoAddress {
                joint: JointId::LeftHipPitch,
                index: coe_index::STATUSWORD.0,
                subindex: coe_index::STATUSWORD.1,
            },
            operation: SdoOperation::Write(SdoValue::U16(0)),
        })
        .unwrap();

    assert_eq!(master.poll_sdo_channel(10), 4);

    let r1 = master.try_pop_sdo_response().unwrap();
    assert_eq!(
        r1.result,
        Ok(Some(SdoValue::Text("ARKHE-CIA402-left_hip_pitch".into())))
    );

    let r2 = master.try_pop_sdo_response().unwrap();
    assert_eq!(r2.result, Ok(None));

    let r3 = master.try_pop_sdo_response().unwrap();
    assert_eq!(r3.result, Ok(Some(SdoValue::U16(750))));

    let r4 = master.try_pop_sdo_response().unwrap();
    assert!(matches!(r4.result, Err(SdoError::ReadOnlyObject { .. })));
}

#[test]
fn ethercrab_transport_implements_redundant_ring_and_fails_closed_on_missing_nic() {
    fn assert_transport<T: arkhe_ethercat_bus::RedundantRingTransport + Send>() {}
    assert_transport::<arkhe_ethercat_bus::EtherCrabRedundantRing>();

    let cfg = arkhe_ethercat_bus::EtherCrabHardwareConfig::default_1khz(
        "arkhe_nonexistent_nic0",
        "arkhe_nonexistent_nic1",
    );
    let err = arkhe_ethercat_bus::EtherCrabRedundantRing::connect(cfg)
        .err()
        .expect("interface inexistente deve falhar de forma explícita");
    assert!(matches!(
        err,
        arkhe_ethercat_bus::EtherCrabError::InterfaceOpen { .. }
    ));
}

#[test]
fn ethercrab_wire_33dof_frame_packing_wkc_reconciliation_and_dc_offset_reporting() {
    use arkhe_ethercat_bus::{
        pack_rx_pdos, reconcile_dual_port_cycle, unpack_tx_pdos, PortExchangeMetrics, RxPdo,
        TransportMode, TxPdo, RX_PDO_BYTES, TX_PDO_BYTES, WKC_PER_SLAVE,
    };

    // 1. Empacotamento e desempacotamento real ethercrab-wire de 33 DOF
    let rx_commands: [RxPdo; DOF_COUNT] = core::array::from_fn(|i| RxPdo {
        controlword: 0x000F,
        target_position_rad: (i as f32) * 0.02 - 0.3,
        target_velocity_rad_s: 0.1 * (i as f32),
        target_torque_nm: 1.5 + (i as f32) * 0.25,
        mode_of_operation: OperationMode::CyclicSynchronousPosition as i8,
    });
    let mut rx_wire = [0u8; RX_PDO_BYTES * DOF_COUNT];
    pack_rx_pdos(&rx_commands, &mut rx_wire);

    let mut tx_wire = [0u8; TX_PDO_BYTES * DOF_COUNT];
    for i in 0..DOF_COUNT {
        let tx = TxPdo {
            statusword: Cia402State::OperationEnabled.to_statusword(),
            error_code: 0,
            actual_position_rad: rx_commands[i].target_position_rad,
            actual_velocity_rad_s: rx_commands[i].target_velocity_rad_s,
            actual_torque_nm: rx_commands[i].target_torque_nm,
            temperature_c: 34.0 + (i as f32) * 0.1,
        };
        ethercrab_wire::EtherCrabWireWrite::pack_to_slice_unchecked(
            &tx,
            &mut tx_wire[i * TX_PDO_BYTES..(i + 1) * TX_PDO_BYTES],
        );
    }

    let mut decoded = [TxPdo::default(); DOF_COUNT];
    unpack_tx_pdos(&tx_wire, &mut decoded);
    for i in 0..DOF_COUNT {
        assert_eq!(decoded[i].state(), Cia402State::OperationEnabled);
        assert!((decoded[i].actual_position_rad - rx_commands[i].target_position_rad).abs() < 1e-6);
        assert!((decoded[i].actual_torque_nm - rx_commands[i].target_torque_nm).abs() < 1e-6);
    }

    // 2. Reconciliação WKC e DC offset em anel íntegro
    let all_served = [true; DOF_COUNT];
    let healthy = reconcile_dual_port_cycle(
        10,
        PortExchangeMetrics {
            wkc: EXPECTED_RING_WKC,
            slaves_served: DOF_COUNT,
            dc_offset_ns: Some(420),
            link_ok: true,
        },
        PortExchangeMetrics {
            wkc: EXPECTED_RING_WKC,
            slaves_served: DOF_COUNT,
            dc_offset_ns: Some(-780),
            link_ok: true,
        },
        &all_served,
    );
    assert_eq!(healthy.health, RingHealth::Healthy);
    assert_eq!(healthy.reconciled_wkc, EXPECTED_RING_WKC);
    assert!(!healthy.bidirectional_active);
    assert_eq!(healthy.dc_offset_ns, -780);

    // 3. Reconciliação WKC e DC offset em quebra simples (18 primária + 15 secundária)
    let degraded = reconcile_dual_port_cycle(
        11,
        PortExchangeMetrics {
            wkc: 18 * WKC_PER_SLAVE,
            slaves_served: 18,
            dc_offset_ns: Some(1_250),
            link_ok: true,
        },
        PortExchangeMetrics {
            wkc: 15 * WKC_PER_SLAVE,
            slaves_served: 15,
            dc_offset_ns: Some(950),
            link_ok: true,
        },
        &all_served,
    );
    assert_eq!(
        degraded.health,
        RingHealth::DegradedSingleBreak {
            break_after_slave: Some(17),
            primary_wkc: 54,
            secondary_wkc: 45,
        }
    );
    assert_eq!(degraded.reconciled_wkc, EXPECTED_RING_WKC);
    assert!(degraded.bidirectional_active);
    assert_eq!(degraded.dc_offset_ns, 1_250);

    // 4. Reconciliação em perda dupla de enlace
    let mut partial_served = [false; DOF_COUNT];
    for slot in partial_served.iter_mut().take(10) {
        *slot = true;
    }
    for slot in partial_served.iter_mut().skip(23) {
        *slot = true;
    }
    let fault = reconcile_dual_port_cycle(
        12,
        PortExchangeMetrics {
            wkc: 10 * WKC_PER_SLAVE,
            slaves_served: 10,
            dc_offset_ns: Some(2_100),
            link_ok: true,
        },
        PortExchangeMetrics {
            wkc: 10 * WKC_PER_SLAVE,
            slaves_served: 10,
            dc_offset_ns: None,
            link_ok: true,
        },
        &partial_served,
    );
    assert_eq!(
        fault.health,
        RingHealth::DoubleBreakFault {
            reconciled_wkc: 60,
            expected_wkc: EXPECTED_RING_WKC,
        }
    );
    assert!(!fault.bidirectional_active);
    assert_eq!(fault.dc_offset_ns, 2_100);

    // 5. Verifica serialização de transport_mode no BusTelemetrySnapshot
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let snap = master.telemetry_snapshot();
    assert_eq!(snap.transport_mode, TransportMode::Simulation);
    let json = serde_json::to_value(&snap).unwrap();
    assert_eq!(json["transport_mode"], "simulation");
    assert_eq!(
        serde_json::to_value(TransportMode::Hardware).unwrap(),
        "hardware"
    );
}
