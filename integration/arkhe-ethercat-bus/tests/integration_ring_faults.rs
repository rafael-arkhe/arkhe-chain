//! Testes de integração do mestre EtherCAT em anel redundante, validação de 33 DOF
//! (18 superiores + 15 inferiores), injeção de falha de cabo, limites físicos,
//! canal SDO assíncrono e preempção obrigatória via `arkhe-barrier`.

#[cfg(feature = "sim-test-only")]
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
#[cfg(feature = "sim-test-only")]
use arkhe_barrier::preempt::Preemption;
#[cfg(feature = "sim-test-only")]
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
#[cfg(feature = "sim-test-only")]
use arkhe_ethercat_bus::{
    coe_index, reconcile_dual_group_ring_cycle, reconcile_group_ring_cycle, ActuatorGroup,
    Cia402State, DualRingTransport, EtherCatMaster, InMemoryRedundantRing, JointCommand,
    MasterError, OperationMode, RingHealth, RxPdo, SafeStopMode, SafetyViolation, SdoAddress,
    SdoError, SdoOperation, SdoRequest, SdoValue, StationAliasTable, TransportMode, TxPdo,
    DOF_COUNT, EXPECTED_LOWER_WKC, EXPECTED_RING_WKC, EXPECTED_UPPER_WKC, LOWER_DOF_COUNT,
    LOWER_RING_WKC, MAX_JITTER_BUDGET_NS, UPPER_DOF_COUNT, UPPER_RING_WKC, WKC_PER_SLAVE,
};
use arkhe_ethercat_bus::{
    validate_domain_station_aliases, ActuatorMap, EtherCrabDualRing, EtherCrabDualRingConfig,
    EtherCrabRedundantRing, EtherCrabTransportError, JointId, RedundantRingTransport, RingDomain,
    DEFAULT_PDU_TIMEOUT_US,
};
#[cfg(feature = "sim-test-only")]
use ed25519_dalek::SigningKey;
#[cfg(feature = "sim-test-only")]
use std::collections::BTreeMap;
#[cfg(feature = "sim-test-only")]
use std::path::PathBuf;

#[cfg(feature = "sim-test-only")]
fn test_image() -> String {
    format!("sha256:{}", "b".repeat(64))
}

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
#[test]
fn double_cable_break_triggers_sto_and_preempted_uncertain() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    // Duas rupturas no mesmo grupo (UpperBody) isolam escravos superiores.
    master
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 4);
    master
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 12);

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
    // O grupo inferior (15 DOF) permanece completamente saudável e isolado da falha superior.
    let last_report = master.last_ring_report();
    assert!(matches!(
        last_report.upper.health,
        RingHealth::DoubleBreakFault { .. }
    ));
    assert_eq!(last_report.lower.health, RingHealth::Healthy);
    assert_eq!(last_report.lower.reconciled_wkc, EXPECTED_LOWER_WKC);
}

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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

#[cfg(feature = "sim-test-only")]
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
    fn assert_transport<T: RedundantRingTransport + Send>() {}
    assert_transport::<EtherCrabRedundantRing>();
    assert_transport::<EtherCrabDualRing>();

    let cfg = EtherCrabDualRingConfig::default_1khz(
        "arkhe_nonexistent_up0",
        "arkhe_nonexistent_us1",
        "arkhe_nonexistent_lp2",
        "arkhe_nonexistent_ls3",
    );
    assert_eq!(cfg.upper.pdu_timeout_us, DEFAULT_PDU_TIMEOUT_US);
    assert_eq!(cfg.lower.pdu_timeout_us, DEFAULT_PDU_TIMEOUT_US);
    assert_eq!(cfg.upper.pdu_timeout_us, 400);
    let err = EtherCrabDualRing::connect(cfg)
        .err()
        .expect("interface inexistente deve falhar de forma explícita");
    assert!(matches!(err, EtherCrabTransportError::InterfaceBind { .. }));
}

#[cfg(feature = "sim-test-only")]
#[test]
fn dual_group_contract_validates_wkc_per_group_and_station_alias_under_single_break() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    // 1. Verifica tabela de station alias (1..=18 UpperBody, 19..=33 LowerBody)
    let map = ActuatorMap::humanoid_33dof();
    let table = StationAliasTable::from_actuator_map(&map);
    assert_eq!(
        table.resolve_for_group(1, ActuatorGroup::UpperBody),
        Some(JointId::TorsoYaw)
    );
    assert_eq!(table.resolve_for_group(1, ActuatorGroup::LowerBody), None);
    assert_eq!(
        table.resolve_for_group(19, ActuatorGroup::LowerBody),
        Some(JointId::PelvisYaw)
    );
    assert_eq!(table.resolve_for_group(19, ActuatorGroup::UpperBody), None);

    // 2. Comanda posições distintas em juntas UpperBody (braço direito, índice 15 -> alias 16)
    //    e LowerBody (tornozelo direito, índice 31 -> alias 32)
    let mut cmds = [JointCommand::default(); DOF_COUNT];
    cmds[JointId::RightElbowPitch.index()].target_position_rad = -0.35;
    cmds[JointId::RightAnklePitch.index()].target_position_rad = 0.25;
    master.set_commands(cmds).unwrap();

    // 3. Quebra simples no grupo superior (segmento 6) NÃO afeta o grupo inferior
    master
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::UpperBody, 6);
    for _ in 0..10 {
        let report = master
            .run_pdo_cycle()
            .expect("quebra simples no grupo superior deve manter controle ativo");
        assert_eq!(report.upper.expected_wkc, EXPECTED_UPPER_WKC);
        assert_eq!(report.upper.reconciled_wkc, EXPECTED_UPPER_WKC);
        assert_eq!(report.upper.primary_wkc, 6 * WKC_PER_SLAVE);
        assert_eq!(report.upper.secondary_wkc, 12 * WKC_PER_SLAVE);
        assert!(matches!(
            report.upper.health,
            RingHealth::DegradedSingleBreak { .. }
        ));
        assert!(report.upper.bidirectional_active);

        // Grupo inferior permanece 100% Healthy e com WKC cheio em ambas as portas
        assert_eq!(report.lower.expected_wkc, EXPECTED_LOWER_WKC);
        assert_eq!(report.lower.reconciled_wkc, EXPECTED_LOWER_WKC);
        assert_eq!(report.lower.primary_wkc, EXPECTED_LOWER_WKC);
        assert_eq!(report.lower.secondary_wkc, EXPECTED_LOWER_WKC);
        assert_eq!(report.lower.health, RingHealth::Healthy);
        assert!(!report.lower.bidirectional_active);
    }

    // Verifica que o endereçamento por station alias na porta secundária entregou o comando
    // exatamente na junta RightElbowPitch (não em índice invertido errado)
    let elbow_pos = master.feedback()[JointId::RightElbowPitch.index()].position_rad;
    let ankle_pos = master.feedback()[JointId::RightAnklePitch.index()].position_rad;
    assert!(
        elbow_pos < -0.02,
        "RightElbowPitch deve rastrear -0.35 rad via station alias sob quebra simples, obtido {elbow_pos}"
    );
    assert!(
        ankle_pos > 0.02,
        "RightAnklePitch deve rastrear +0.25 rad no grupo inferior saudável, obtido {ankle_pos}"
    );

    // 4. Quebra simples simultânea no grupo inferior mantém todos os 33 DOF alcançáveis
    master
        .transport_mut()
        .inject_group_cable_break(ActuatorGroup::LowerBody, 5);
    let dual_single = master
        .run_pdo_cycle()
        .expect("uma quebra simples em cada grupo independente mantém todos os 33 DOF ativos");
    assert_eq!(dual_single.reconciled_wkc, EXPECTED_RING_WKC);
    assert_eq!(dual_single.upper.reconciled_wkc, EXPECTED_UPPER_WKC);
    assert_eq!(dual_single.lower.reconciled_wkc, EXPECTED_LOWER_WKC);
    assert_eq!(dual_single.lower.primary_wkc, 5 * WKC_PER_SLAVE);
    assert_eq!(dual_single.lower.secondary_wkc, 10 * WKC_PER_SLAVE);
    assert!(master.all_drives_operational());

    // 5. Reconciliação pura de relatórios de grupos duplos + serialização de TransportMode
    let upper_rep = reconcile_group_ring_cycle(
        ActuatorGroup::UpperBody,
        EXPECTED_UPPER_WKC,
        EXPECTED_UPPER_WKC,
        UPPER_DOF_COUNT,
        UPPER_DOF_COUNT,
        420,
        0,
    );
    let lower_rep = reconcile_group_ring_cycle(
        ActuatorGroup::LowerBody,
        EXPECTED_LOWER_WKC,
        EXPECTED_LOWER_WKC,
        LOWER_DOF_COUNT,
        LOWER_DOF_COUNT,
        -780,
        0,
    );
    let combined = reconcile_dual_group_ring_cycle(42, upper_rep, lower_rep);
    assert_eq!(combined.health, RingHealth::Healthy);
    assert_eq!(combined.reconciled_wkc, EXPECTED_RING_WKC);
    assert_eq!(combined.dc_offset_ns, -780);
    assert_eq!(
        master.telemetry_snapshot().transport_mode,
        TransportMode::InMemorySimulation
    );
}
