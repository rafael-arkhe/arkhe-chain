//! Testes de integração do mestre EtherCAT em anel redundante, validação de 33 DOF
//! (18 superiores + 15 inferiores), injeção de falha de cabo, limites físicos,
//! canal SDO assíncrono e preempção obrigatória via `arkhe-barrier`.

#![cfg(feature = "dev-sim")]

use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_ethercat_bus::{
    coe_index, reconcile_domain_ring_cycle, validate_domain_station_aliases, ActuatorMap,
    Cia402State, DualRingTransport, EtherCatMaster, EtherCrabDualRingConfig,
    EtherCrabTransportError, InMemoryRedundantRing, JointCommand, JointId, MasterError,
    OperationMode, RingDomain, RingHealth, RxPdo, SafeStopMode, SafetyViolation, SdoAddress,
    SdoError, SdoOperation, SdoRequest, SdoValue, TransportMode, TxPdo, DOF_COUNT,
    EXPECTED_RING_WKC, LOWER_DOF_COUNT, LOWER_RING_WKC, MAX_JITTER_BUDGET_NS, RX_PDO_BYTES,
    TX_PDO_BYTES, UPPER_DOF_COUNT, UPPER_RING_WKC, WKC_PER_SLAVE,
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
    for (domain, break_segment) in [
        (RingDomain::UpperBody, 0usize),
        (RingDomain::UpperBody, 1),
        (RingDomain::UpperBody, 9),
        (RingDomain::UpperBody, 18),
        (RingDomain::LowerBody, 0),
        (RingDomain::LowerBody, 7),
        (RingDomain::LowerBody, 15),
    ] {
        let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
        authorize_and_energize(&mut master);

        // Comanda juntas distintas no anel superior e inferior para provar endereçamento por station_alias
        let mut cmds = [JointCommand::default(); DOF_COUNT];
        cmds[JointId::RightWristPitch.index()].target_position_rad = 0.42;
        cmds[JointId::RightAnkleRoll.index()].target_position_rad = -0.35;
        master.set_commands(cmds).unwrap();

        // Injeta ruptura física apenas no domínio alvo durante o movimento
        master
            .transport_mut()
            .inject_domain_cable_break(domain, break_segment);

        // Em um único ciclo o mestre deve detectar a queda de WKC primário no domínio afetado,
        // comutar tráfego bidirecional por station_alias e manter o outro domínio íntegro (Healthy).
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

        let other_domain = match domain {
            RingDomain::UpperBody => RingDomain::LowerBody,
            RingDomain::LowerBody => RingDomain::UpperBody,
        };
        assert_eq!(
            master.transport().domain_health(other_domain),
            RingHealth::Healthy,
            "quebra simples em {domain:?} não pode degradar {other_domain:?}"
        );
        assert!(matches!(
            master.transport().domain_health(domain),
            RingHealth::DegradedSingleBreak { .. }
        ));
        assert!(
            !master.ring_fault_events().is_empty(),
            "evento de falha deve ser gravado no log de evidências"
        );
        assert_ne!(master.ring_fault_events()[0].evidence_digest, [0u8; 32]);

        // Verifica que os comandos atingiram exatamente as juntas endereçadas por station_alias
        for _ in 0..10 {
            master.run_pdo_cycle().unwrap();
        }
        assert!(master.feedback()[JointId::RightWristPitch.index()].position_rad > 0.01);
        assert!(master.feedback()[JointId::RightAnkleRoll.index()].position_rad < -0.01);
        assert!(
            master.feedback()[JointId::TorsoYaw.index()]
                .position_rad
                .abs()
                < 1e-4,
            "junta 0 não deve receber comando destinado ao escravo 17"
        );

        // Restaura cabo e valida retorno para Healthy sem perda operacional
        master
            .transport_mut()
            .repair_domain_cable(domain, break_segment);
        let recovered = master.run_pdo_cycle().unwrap();
        assert_eq!(recovered.health, RingHealth::Healthy);
        assert!(!recovered.bidirectional_active);
        assert!(master.all_drives_operational());
    }
}

#[test]
fn dual_ring_contract_isolates_wkc_and_station_alias_between_18dof_upper_and_15dof_lower() {
    let mut ring = InMemoryRedundantRing::new();
    let mut tx = [RxPdo::default(); DOF_COUNT];
    let mut rx = [TxPdo::default(); DOF_COUNT];

    // Rampa CiA 402 até OperationEnabled nos dois anéis
    for seq in 1..=4u64 {
        for i in 0..DOF_COUNT {
            let cur = rx[i].state();
            tx[i].controlword = cur.next_controlword_toward_operational();
        }
        let dual = ring.exchange_dual_ring(seq, &tx, &mut rx);
        assert_eq!(dual.upper.expected_wkc, UPPER_RING_WKC);
        assert_eq!(dual.upper.reconciled_wkc, UPPER_RING_WKC);
        assert_eq!(dual.upper.health, RingHealth::Healthy);
        assert_eq!(dual.lower.expected_wkc, LOWER_RING_WKC);
        assert_eq!(dual.lower.reconciled_wkc, LOWER_RING_WKC);
        assert_eq!(dual.lower.health, RingHealth::Healthy);
    }

    // Injeta quebra simples no anel superior (segmento 6) e comandos distintos por station_alias
    ring.inject_domain_cable_break(RingDomain::UpperBody, 6);
    tx[JointId::RightWristPitch.index()].target_position_rad = 0.75;
    tx[JointId::LeftAnklePitch.index()].target_position_rad = -0.30;

    let dual = ring.exchange_dual_ring(5, &tx, &mut rx);
    assert_eq!(dual.upper.reconciled_wkc, UPPER_RING_WKC);
    assert!(matches!(
        dual.upper.health,
        RingHealth::DegradedSingleBreak {
            break_after_slave: Some(5),
            ..
        }
    ));
    // Anel inferior permanece 100% íntegro com WKC = 45 (15 * 3)
    assert_eq!(dual.lower.health, RingHealth::Healthy);
    assert_eq!(dual.lower.primary_wkc, LOWER_RING_WKC);
    assert_eq!(dual.lower.secondary_wkc, LOWER_RING_WKC);
    assert_eq!(dual.lower.reconciled_wkc, LOWER_RING_WKC);

    // Quebra dupla isolada no anel superior NÃO derruba o anel inferior
    ring.inject_domain_cable_break(RingDomain::UpperBody, 12);
    let dual_fault = ring.exchange_dual_ring(6, &tx, &mut rx);
    assert!(matches!(
        dual_fault.upper.health,
        RingHealth::DoubleBreakFault { .. }
    ));
    assert_eq!(dual_fault.lower.health, RingHealth::Healthy);
    assert_eq!(dual_fault.lower.reconciled_wkc, LOWER_RING_WKC);
    assert!(ring.domain_drives_al_operational(RingDomain::LowerBody));
}

#[test]
fn station_alias_validation_fails_closed_on_zero_duplicate_or_cross_domain_aliases() {
    let map = ActuatorMap::humanoid_33dof();
    let valid_upper: Vec<u16> = (1..=18).collect();
    let resolved =
        validate_domain_station_aliases(RingDomain::UpperBody, &valid_upper, &map).unwrap();
    assert_eq!(resolved[0], Some(JointId::TorsoYaw));
    assert_eq!(resolved[17], Some(JointId::RightWristPitch));

    // Ordem física reversa (porta secundária) continua mapeando para as juntas exatas por alias
    let reversed_lower: Vec<u16> = (19..=33).rev().collect();
    let resolved_lower =
        validate_domain_station_aliases(RingDomain::LowerBody, &reversed_lower, &map).unwrap();
    assert_eq!(resolved_lower[0], Some(JointId::RightAnkleRoll));
    assert_eq!(resolved_lower[14], Some(JointId::PelvisYaw));

    // Alias zero (EEPROM não programado) -> falha fechada
    let mut with_zero = valid_upper.clone();
    with_zero[3] = 0;
    assert!(matches!(
        validate_domain_station_aliases(RingDomain::UpperBody, &with_zero, &map),
        Err(EtherCrabTransportError::InvalidStationAlias { .. })
    ));

    // Alias duplicado -> falha fechada
    let mut with_dup = valid_upper.clone();
    with_dup[5] = 1;
    assert!(matches!(
        validate_domain_station_aliases(RingDomain::UpperBody, &with_dup, &map),
        Err(EtherCrabTransportError::InvalidStationAlias { .. })
    ));

    // Alias do domínio inferior no anel superior -> falha fechada
    let mut cross_domain = valid_upper;
    cross_domain[0] = 19;
    assert!(matches!(
        validate_domain_station_aliases(RingDomain::UpperBody, &cross_domain, &map),
        Err(EtherCrabTransportError::InvalidStationAlias { .. })
    ));
}

#[test]
fn double_cable_break_triggers_sto_and_preempted_uncertain() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    // Quebra dupla no mesmo domínio (UpperBody) isola escravos entre os segmentos 4 e 12
    master
        .transport_mut()
        .inject_domain_cable_break(RingDomain::UpperBody, 4);
    master
        .transport_mut()
        .inject_domain_cable_break(RingDomain::UpperBody, 12);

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
    assert!(matches!(err, EtherCrabTransportError::InterfaceBind { .. }));

    let dual_dup = EtherCrabDualRingConfig::default_1khz("eth0", "eth1", "eth1", "eth3");
    assert!(matches!(
        dual_dup.validate(),
        Err(EtherCrabTransportError::InvalidInterface(_))
    ));
}

#[test]
fn ethercrab_wire_33dof_frame_packing_wkc_reconciliation_and_dc_offset_reporting() {
    use ethercrab_wire::{EtherCrabWireRead, EtherCrabWireWrite};

    // 1. Empacotamento e desempacotamento real ethercrab-wire de 33 DOF
    let rx_commands: [RxPdo; DOF_COUNT] = core::array::from_fn(|i| RxPdo {
        controlword: 0x000F,
        target_position_rad: (i as f32) * 0.02 - 0.3,
        target_velocity_rad_s: 0.1 * (i as f32),
        target_torque_nm: 1.5 + (i as f32) * 0.25,
        mode_of_operation: OperationMode::CyclicSynchronousPosition as i8,
    });
    let mut rx_wire = [0u8; RX_PDO_BYTES * DOF_COUNT];
    for (i, cmd) in rx_commands.iter().enumerate() {
        cmd.pack_to_slice_unchecked(&mut rx_wire[i * RX_PDO_BYTES..(i + 1) * RX_PDO_BYTES]);
    }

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
        tx.pack_to_slice_unchecked(&mut tx_wire[i * TX_PDO_BYTES..(i + 1) * TX_PDO_BYTES]);
    }

    let mut decoded = [TxPdo::default(); DOF_COUNT];
    for i in 0..DOF_COUNT {
        decoded[i] =
            TxPdo::unpack_from_slice(&tx_wire[i * TX_PDO_BYTES..(i + 1) * TX_PDO_BYTES]).unwrap();
        assert_eq!(decoded[i].state(), Cia402State::OperationEnabled);
        assert!((decoded[i].actual_position_rad - rx_commands[i].target_position_rad).abs() < 1e-6);
        assert!((decoded[i].actual_torque_nm - rx_commands[i].target_torque_nm).abs() < 1e-6);
    }

    // 2. Reconciliação WKC por domínio (18 DOF superior e 15 DOF inferior)
    let upper_healthy = reconcile_domain_ring_cycle(
        RingDomain::UpperBody,
        10,
        UPPER_RING_WKC,
        UPPER_RING_WKC,
        UPPER_DOF_COUNT,
        UPPER_DOF_COUNT,
        420,
    );
    assert_eq!(upper_healthy.health, RingHealth::Healthy);
    assert_eq!(upper_healthy.reconciled_wkc, UPPER_RING_WKC);
    assert!(!upper_healthy.bidirectional_active);

    let lower_degraded = reconcile_domain_ring_cycle(
        RingDomain::LowerBody,
        11,
        10 * WKC_PER_SLAVE,
        5 * WKC_PER_SLAVE,
        LOWER_DOF_COUNT,
        10,
        1_250,
    );
    assert_eq!(
        lower_degraded.health,
        RingHealth::DegradedSingleBreak {
            break_after_slave: Some(9),
            primary_wkc: 30,
            secondary_wkc: 15,
        }
    );
    assert_eq!(lower_degraded.reconciled_wkc, LOWER_RING_WKC);
    assert!(lower_degraded.bidirectional_active);

    let upper_fault = reconcile_domain_ring_cycle(
        RingDomain::UpperBody,
        12,
        6 * WKC_PER_SLAVE,
        5 * WKC_PER_SLAVE,
        11,
        6,
        2_100,
    );
    assert_eq!(
        upper_fault.health,
        RingHealth::DoubleBreakFault {
            reconciled_wkc: 33,
            expected_wkc: UPPER_RING_WKC,
        }
    );
    assert!(!upper_fault.bidirectional_active);

    // 3. Verifica serialização de transport_mode no BusTelemetrySnapshot
    let master = EtherCatMaster::new(InMemoryRedundantRing::new());
    let snap = master.telemetry_snapshot();
    assert_eq!(snap.transport_mode, TransportMode::InMemorySimulation);
}

#[test]
fn ethercrab_dual_ring_repeated_connect_has_zero_leaked_storages() {
    use arkhe_ethercat_bus::{
        active_ethercrab_storage_allocations, EtherCrabDualRing, EtherCrabDualRingConfig,
        EtherCrabHardwareConfig, DEFAULT_PDU_TIMEOUT_US,
    };

    assert_eq!(active_ethercrab_storage_allocations(), 0);

    for attempt in 0..10 {
        let cfg = EtherCrabDualRingConfig {
            upper: EtherCrabHardwareConfig {
                primary_interface: format!("arkhe-nonexistent-up0-{attempt}"),
                secondary_interface: format!("arkhe-nonexistent-up1-{attempt}"),
                cycle_period_us: 1_000,
                max_jitter_us: 100,
                pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            },
            lower: EtherCrabHardwareConfig {
                primary_interface: format!("arkhe-nonexistent-lo0-{attempt}"),
                secondary_interface: format!("arkhe-nonexistent-lo1-{attempt}"),
                cycle_period_us: 1_000,
                max_jitter_us: 100,
                pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            },
        };
        let res = EtherCrabDualRing::connect(cfg);
        assert!(res.is_err());
        assert_eq!(
            active_ethercrab_storage_allocations(),
            0,
            "falha em EtherCrabDualRing::connect não pode vazar PduStorage (tentativa {attempt})"
        );
    }
}
