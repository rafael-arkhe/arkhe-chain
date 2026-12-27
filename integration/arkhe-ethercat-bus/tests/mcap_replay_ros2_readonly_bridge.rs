//! Testes de consumidor e integração para gravação/replay determinístico MCAP/Foxglove
//! e ponte ROS 2 estritamente somente-leitura isolada do laço determinístico de 1 kHz.

use arkhe_ethercat_bus::{
    canonical_foxglove_schemas, crc32_ieee, ActuatorGroup, BoundedReadOnlyRos2Bridge,
    BusTelemetrySnapshot, DeterministicMcapReader, DeterministicMcapWriter, GroupRingCycleReport,
    InMemoryRos2ReadOnlySink, JointFeedback, JointId, McapEpisodeReader, McapEpisodeWriter,
    McapReadPolicy, McapReplayError, ProprioceptiveImuSnapshot, ReadOnlyRos2Bridge,
    RingCycleReport, RingHealth, RoboticsTelemetryFrame, Ros2BridgeDirection, Ros2BridgeError,
    SafetyPlaneTelemetryState, TelemetrySampleBundle, TransportMode,
    DEFAULT_FOXGLOVE_TELEMETRY_TOPIC, EXPECTED_LOWER_WKC, EXPECTED_RING_WKC, EXPECTED_UPPER_WKC,
    MAX_JITTER_BUDGET_NS, MAX_MCAP_FILE_BYTES, MCAP_MAGIC, NOMINAL_CYCLE_PERIOD_US,
    SCHEMA_ARKHE_SAFETY_STATE, SCHEMA_FOXGLOVE_IMU, SCHEMA_FOXGLOVE_JOINT_STATES, TOPIC_IMU,
    TOPIC_JOINT_STATES, TOPIC_SAFETY_STATE,
};
#[cfg(feature = "sim-test-only")]
use arkhe_ethercat_bus::{read_telemetry_frame_from_seqlock, DaemonConfig, EtherCatDaemonHandle};
#[cfg(feature = "sim-test-only")]
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn sample_frame(episode_id: &str, cycle_seq: u64) -> RoboticsTelemetryFrame {
    let base_ns = 1_000_000_000u64 + cycle_seq * NOMINAL_CYCLE_PERIOD_US * 1_000;
    let mut joints: Vec<JointFeedback> = JointId::ALL
        .iter()
        .map(|&id| {
            let mut fb = JointFeedback::initial(id);
            fb.position_rad = (cycle_seq as f32) * 0.001 + (id.index() as f32) * 0.01;
            fb.velocity_rad_s = 0.05;
            fb.torque_nm = 1.25;
            fb.temperature_c = 34.5;
            fb
        })
        .collect();
    joints[0].position_rad = (cycle_seq as f32) * 0.002;

    let upper_group = GroupRingCycleReport::initial(ActuatorGroup::UpperBody);
    let lower_group = GroupRingCycleReport::initial(ActuatorGroup::LowerBody);

    let ring = RingCycleReport {
        cycle_seq,
        primary_wkc: EXPECTED_RING_WKC,
        secondary_wkc: EXPECTED_RING_WKC,
        reconciled_wkc: EXPECTED_RING_WKC,
        expected_wkc: EXPECTED_RING_WKC,
        health: RingHealth::Healthy,
        bidirectional_active: false,
        dc_offset_ns: 120,
        upper: upper_group,
        lower: lower_group,
    };
    let upper_ring = RingCycleReport {
        expected_wkc: EXPECTED_UPPER_WKC,
        primary_wkc: EXPECTED_UPPER_WKC,
        secondary_wkc: EXPECTED_UPPER_WKC,
        reconciled_wkc: EXPECTED_UPPER_WKC,
        ..ring
    };
    let lower_ring = RingCycleReport {
        expected_wkc: EXPECTED_LOWER_WKC,
        primary_wkc: EXPECTED_LOWER_WKC,
        secondary_wkc: EXPECTED_LOWER_WKC,
        reconciled_wkc: EXPECTED_LOWER_WKC,
        ..ring
    };

    let snapshot = BusTelemetrySnapshot {
        cycle_seq,
        transport_mode: TransportMode::InMemorySimulation,
        upper_dof_count: 18,
        lower_dof_count: 15,
        energized: true,
        barrier_permitted: true,
        transport_kind: "in-memory-simulation".to_string(),
        hardware_connected: false,
        watchdog_stage: "NOMINAL".to_string(),
        ring,
        upper_ring,
        lower_ring,
        last_cycle_duration_ns: 18_500,
        max_jitter_ns: 4_200,
        joints,
        fault_events_recorded: 0,
        pending_reconciliations: 0,
    };

    RoboticsTelemetryFrame::from_snapshot(episode_id, base_ns, base_ns + 5_000, snapshot)
}

#[test]
fn mcap_episode_record_and_offline_replay_are_byte_deterministic() {
    let frames: Vec<RoboticsTelemetryFrame> = (1..=32)
        .map(|seq| sample_frame("ep-humanoid-walk-001", seq))
        .collect();

    // Duas gravações independentes do mesmo episódio devem produzir bytes e digests idênticos.
    let mut writer_a =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer A válido");
    let mut writer_b =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer B válido");
    for frame in &frames {
        writer_a.record_frame(frame).expect("gravação A");
        writer_b.record_frame(frame).expect("gravação B");
    }

    let (bytes_a, summary_a) = writer_a.finish().expect("finalização A");
    let (bytes_b, summary_b) = writer_b.finish().expect("finalização B");

    assert_eq!(&bytes_a[..8], &MCAP_MAGIC);
    assert_eq!(&bytes_a[bytes_a.len() - 8..], &MCAP_MAGIC);
    assert_eq!(
        bytes_a, bytes_b,
        "container MCAP deve ser determinístico byte a byte"
    );
    assert_eq!(
        summary_a, summary_b,
        "resumo e digests BLAKE3 devem ser idênticos"
    );
    assert_eq!(summary_a.frame_count, 32);
    assert_eq!(summary_a.topic, DEFAULT_FOXGLOVE_TELEMETRY_TOPIC);

    // Replay offline via arquivo em disco valida integridade estrutural, CRC32 e digest.
    let tmp = tempfile::tempdir().expect("diretório temporário");
    let mcap_path = tmp.path().join("episode-001.mcap");
    let mut writer_disk =
        McapEpisodeWriter::new_canonical("ep-humanoid-walk-001").expect("writer disco");
    for frame in &frames {
        writer_disk.record_frame(frame).expect("gravação disco");
    }
    let disk_summary = writer_disk
        .finish_to_path(&mcap_path)
        .expect("gravação em disco");
    assert_eq!(disk_summary, summary_a);

    let reader = McapEpisodeReader::from_path(&mcap_path).expect("leitura MCAP em disco");
    let (replayed_frames, replay_summary) = reader.replay_frames().expect("replay determinístico");
    assert_eq!(replayed_frames, frames);
    assert_eq!(replay_summary, summary_a);

    // Adulteração de 1 bit na seção de dados deve falhar fail-closed na verificação CRC32.
    let mut tampered = bytes_a.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let err = McapEpisodeReader::from_bytes(tampered)
        .replay_frames()
        .expect_err("adulteração MCAP deve ser rejeitada fail-closed");
    assert!(
        matches!(
            err,
            arkhe_ethercat_bus::McapReplayError::ChecksumMismatch { .. }
                | arkhe_ethercat_bus::McapReplayError::Serialization(_)
                | arkhe_ethercat_bus::McapReplayError::TruncatedRecord
        ),
        "erro inesperado ao detectar adulteração: {err:?}"
    );

    // Timestamp não monotônico deve ser rejeitado fail-closed já na gravação.
    let mut writer_mono =
        McapEpisodeWriter::new_canonical("ep-mono-check").expect("writer monotonicidade");
    let f1 = sample_frame("ep-mono-check", 10);
    let mut f2 = sample_frame("ep-mono-check", 11);
    f2.log_time_ns = f1.log_time_ns - 1;
    writer_mono
        .record_frame(&f1)
        .expect("primeiro quadro válido");
    let mono_err = writer_mono
        .record_frame(&f2)
        .expect_err("timestamp regressivo deve falhar fail-closed");
    assert!(matches!(
        mono_err,
        arkhe_ethercat_bus::McapReplayError::NonMonotonicTimestamp { .. }
    ));
}

#[test]
fn ros2_readonly_bridge_is_non_blocking_under_queue_saturation_at_1khz() {
    // Consumidor deliberadamente lento (5 ms/quadro, 5x mais lento que 1 kHz) + fila pequena (8).
    let slow_sink = Arc::new(InMemoryRos2ReadOnlySink::with_delay(Duration::from_millis(
        5,
    )));
    let bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        42,
        8,
        Arc::clone(&slow_sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 somente-leitura válida");

    let total_frames = 400u64;
    let producer_start = Instant::now();
    let mut max_enqueue_ns = 0u64;

    for seq in 1..=total_frames {
        let frame = sample_frame("ep-saturation-1khz", seq);
        let t0 = Instant::now();
        let _accepted = bridge.try_enqueue_telemetry(frame);
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        if elapsed_ns > max_enqueue_ns {
            max_enqueue_ns = elapsed_ns;
        }
    }

    let total_enqueue_elapsed = producer_start.elapsed();
    let metrics_mid = bridge.metrics();

    assert_eq!(metrics_mid.queue_capacity, 8);
    assert_eq!(
        metrics_mid.enqueued_frames + metrics_mid.dropped_frames,
        total_frames,
        "cada quadro deve ser contabilizado como enfileirado ou descartado"
    );
    assert!(
        metrics_mid.dropped_frames > 0,
        "sob saturação com consumidor lento, a fila bounded deve descartar quadros em vez de bloquear"
    );
    // Se bloqueasse no sink de 5 ms * 400 quadros, levaria >= 2.000 ms; non-blocking conclui em poucos ms.
    assert!(
        total_enqueue_elapsed < Duration::from_millis(250),
        "produtor de 1 kHz não pode sofrer bloqueio sob saturação (levou {:?})",
        total_enqueue_elapsed
    );
    assert!(
        max_enqueue_ns < NOMINAL_CYCLE_PERIOD_US * 1_000,
        "enfileiramento não-bloqueante excedeu período de 1 kHz: {} ns (orçamento de jitter {} ns)",
        max_enqueue_ns,
        MAX_JITTER_BUDGET_NS
    );

    // Encerramento ordenado drena os quadros já aceitos na fila bounded.
    let expected_enqueued = metrics_mid.enqueued_frames;
    bridge.shutdown();
    let published = slow_sink.published_messages();
    assert_eq!(
        published.len() as u64,
        expected_enqueued,
        "worker isolado deve publicar todos os quadros aceitos sem perder os enfileirados"
    );
}

#[test]
fn ros2_readonly_bridge_rejects_all_actuator_write_paths_fail_closed() {
    let sink = Arc::new(InMemoryRos2ReadOnlySink::new());
    let bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        7,
        16,
        Arc::clone(&sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 válida");

    assert_eq!(
        bridge.direction(),
        Ros2BridgeDirection::ReadOnlyObservability
    );
    assert_eq!(bridge.topic(), DEFAULT_FOXGLOVE_TELEMETRY_TOPIC);
    assert_eq!(bridge.dds_domain_id(), 7);

    let forbidden_topics = [
        "/cmd_vel",
        "/arkhe/actuators/command",
        "/arkhe/ethercat/rx_pdo",
        "/arkhe/safety_mcu/override",
    ];
    for topic in forbidden_topics {
        let err = bridge
            .reject_actuator_write(topic, b"{\"target_torque_nm\": 12.0}")
            .expect_err("qualquer caminho de escrita/comando deve ser rejeitado fail-closed");
        assert!(
            matches!(err, Ros2BridgeError::WritePathForbidden { topic: ref t, .. } if t == topic),
            "erro inesperado para tópico proibido {topic}: {err:?}"
        );
    }

    let metrics = bridge.metrics();
    assert_eq!(
        metrics.rejected_write_attempts,
        forbidden_topics.len() as u64
    );
    assert_eq!(metrics.enqueued_frames, 0);
    assert_eq!(metrics.published_frames, 0);

    // Configurações inválidas também falham fail-closed na construção.
    assert!(matches!(
        BoundedReadOnlyRos2Bridge::new("sem_barra_inicial", 0, 8, Arc::clone(&sink) as _),
        Err(Ros2BridgeError::InvalidTopic { .. })
    ));
    assert!(matches!(
        BoundedReadOnlyRos2Bridge::new(
            DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
            0,
            0,
            Arc::clone(&sink) as _,
        ),
        Err(Ros2BridgeError::InvalidQueueCapacity)
    ));
}

#[cfg(feature = "sim-test-only")]
#[test]
fn daemon_1khz_seqlock_feeds_mcap_and_readonly_ros2_without_blocking_rt_loop() {
    let tmp = tempfile::tempdir().expect("diretório temporário");
    let socket_path = tmp.path().join("ethercat-mcap-ros2.sock");
    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let cfg = DaemonConfig::simulation(socket_path, verifying_key);

    let daemon = EtherCatDaemonHandle::spawn(cfg).expect("daemon EtherCAT simulado em 1 kHz");
    let seqlock = daemon.telemetry_seqlock();

    let sink = Arc::new(InMemoryRos2ReadOnlySink::new());
    let ros2_bridge = BoundedReadOnlyRos2Bridge::new(
        DEFAULT_FOXGLOVE_TELEMETRY_TOPIC,
        0,
        32,
        Arc::clone(&sink) as Arc<dyn arkhe_ethercat_bus::Ros2ReadOnlySink>,
    )
    .expect("ponte ROS 2 somente-leitura");

    let mut writer =
        McapEpisodeWriter::new_canonical("ep-daemon-1khz-live").expect("gravador MCAP");

    let mut last_seq = None;
    let mut captured = 0u64;
    let deadline = Instant::now() + Duration::from_secs(2);
    while captured < 12 && Instant::now() < deadline {
        let state = seqlock.read();
        if last_seq.is_none_or(|prev| state.cycle_seq > prev) {
            let ts = 10_000_000_000u64 + captured * NOMINAL_CYCLE_PERIOD_US * 1_000;
            let frame =
                read_telemetry_frame_from_seqlock(&seqlock, "ep-daemon-1khz-live", ts, ts + 2_000);
            if last_seq.is_none_or(|prev| frame.cycle_seq >= prev) {
                writer
                    .record_frame(&frame)
                    .expect("gravação de quadro ao vivo");
                let _ = ros2_bridge.try_enqueue_telemetry(frame.clone());
                last_seq = Some(frame.cycle_seq);
                captured += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    daemon.shutdown();

    assert_eq!(
        captured, 12,
        "deve capturar 12 quadros reais do seqlock de 1 kHz"
    );
    let (mcap_bytes, write_summary) = writer.finish().expect("finalização MCAP");
    let (replayed, replay_summary) = McapEpisodeReader::from_bytes(mcap_bytes)
        .replay_frames()
        .expect("replay offline dos quadros capturados");
    assert_eq!(replayed.len(), 12);
    assert_eq!(replay_summary, write_summary);

    // Valida que qualquer escrita na ponte ROS 2 permanece bloqueada fail-closed.
    assert!(matches!(
        ros2_bridge.reject_actuator_write("/arkhe/actuators/command", b"stop"),
        Err(Ros2BridgeError::WritePathForbidden { .. })
    ));

    let expected_enqueued = ros2_bridge.metrics().enqueued_frames;
    ros2_bridge.shutdown();
    assert_eq!(sink.published_messages().len() as u64, expected_enqueued);
    assert!(expected_enqueued > 0);
}

#[test]
fn mcap_sample_bundle_roundtrip_and_non_finite_rejection() {
    let frame = sample_frame("ep-bundle-unified", 1);
    let valid_bundle = TelemetrySampleBundle {
        log_time_ns: frame.log_time_ns,
        publish_time_ns: frame.publish_time_ns,
        bus: frame.snapshot.clone(),
        imu: Some(ProprioceptiveImuSnapshot {
            sequence: 1,
            imu_timestamp_ns: frame.publish_time_ns,
            accel_norm_mps2: 9.81,
            ..ProprioceptiveImuSnapshot::default()
        }),
        safety: SafetyPlaneTelemetryState {
            watchdog_stage: "NOMINAL".to_string(),
            estop_active: false,
            de_energized_latched: false,
            audit_ring_full_latched: false,
            authority_violations: 0,
            clamp_activations: 0,
            wkc_errors: 0,
        },
    };

    let mut writer =
        McapEpisodeWriter::new_canonical("ep-bundle-unified").expect("writer unificado válido");
    writer
        .record_sample_bundle(&valid_bundle)
        .expect("gravação de bundle válido deve suceder");
    let (bytes, write_summary) = writer.finish().expect("finalização MCAP");
    let (replayed, replay_summary) = McapEpisodeReader::from_bytes(bytes)
        .replay_frames()
        .expect("replay offline determinístico");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0], frame);
    assert_eq!(replay_summary, write_summary);

    // Rejeição fail-closed de contagem inválida de juntas (!= 33).
    let mut bad_count = valid_bundle.clone();
    bad_count.bus.joints.pop();
    let mut writer_bad_count =
        McapEpisodeWriter::new_canonical("ep-bundle-bad-count").expect("writer");
    assert!(matches!(
        writer_bad_count.record_sample_bundle(&bad_count),
        Err(arkhe_ethercat_bus::McapReplayError::InvalidSchema(_))
    ));

    // Rejeição fail-closed de telemetria articular não finita (NaN).
    let mut bad_joint = valid_bundle.clone();
    bad_joint.bus.joints[0].torque_nm = f32::NAN;
    let mut writer_bad_joint =
        McapEpisodeWriter::new_canonical("ep-bundle-bad-joint").expect("writer");
    assert!(matches!(
        writer_bad_joint.record_sample_bundle(&bad_joint),
        Err(arkhe_ethercat_bus::McapReplayError::Serialization(_))
    ));

    // Rejeição fail-closed de IMU não finita (NaN).
    let mut bad_imu = valid_bundle;
    bad_imu.imu.as_mut().expect("imu presente").roll_rad = f64::NAN;
    let mut writer_bad_imu = McapEpisodeWriter::new_canonical("ep-bundle-bad-imu").expect("writer");
    assert!(matches!(
        writer_bad_imu.record_sample_bundle(&bad_imu),
        Err(arkhe_ethercat_bus::McapReplayError::Serialization(_))
    ));
}

#[cfg(feature = "ros2-signed-commands")]
#[test]
fn ros2_signed_commands_bridge_rejects_unsigned_and_stale_fail_closed() {
    use arkhe_ethercat_bus::{
        compute_ros2_command_intent_digest, safety_limits_from_actuator_map, ActuatorMap,
        BridgeRejectReason, FailClosedRos2Bridge, IncomingRos2Command, JointCommand, OperationMode,
        Ros2BridgeBoundary, DOF_COUNT, MAX_ROS2_COMMAND_AGE_NS,
    };
    use arkhe_safety_core::SafetyPlane33Dof;
    use arkhe_safety_mcu::ProceedToken;
    use ed25519_dalek::SigningKey;

    let gov_key = SigningKey::from_bytes(&[0x71; 32]);
    let map = ActuatorMap::humanoid_33dof();
    let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
    let mut bridge = FailClosedRos2Bridge::new(gov_key.verifying_key(), safety_plane);

    let now_ns = 9_000_000_000u64;
    let fresh_ts_ns = now_ns - 1_000_000;
    let commands = vec![
        JointCommand {
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 1.0,
            mode: OperationMode::CyclicSynchronousTorque,
        };
        DOF_COUNT
    ];

    // Sem assinatura Ed25519 -> rejeitado fail-closed.
    let unsigned = IncomingRos2Command {
        source_topic: "/joint_trajectory_controller/commands".to_string(),
        sequence: 1,
        timestamp_ns: fresh_ts_ns,
        elapsed_since_heartbeat_ms: 1,
        proceed_token: None,
        commands: commands.clone(),
    };
    assert_eq!(
        bridge.ingest_external_command(&unsigned, now_ns),
        Err(BridgeRejectReason::MissingAuthorizationToken)
    );

    // Timestamp obsoleto (> 10 ms) mesmo assinado -> rejeitado fail-closed.
    let stale_ts_ns = now_ns - MAX_ROS2_COMMAND_AGE_NS - 1;
    let digest = compute_ros2_command_intent_digest(
        "/joint_trajectory_controller/commands",
        2,
        stale_ts_ns,
        &commands,
    );
    let token = ProceedToken::sign(
        &gov_key,
        digest,
        [0x11; 32],
        42,
        stale_ts_ns / 1_000_000,
        (now_ns / 1_000_000) + 1_000,
    );
    let stale = IncomingRos2Command {
        source_topic: "/joint_trajectory_controller/commands".to_string(),
        sequence: 2,
        timestamp_ns: stale_ts_ns,
        elapsed_since_heartbeat_ms: 1,
        proceed_token: Some(token),
        commands,
    };
    assert!(matches!(
        bridge.ingest_external_command(&stale, now_ns),
        Err(BridgeRejectReason::StaleTimestamp { .. })
    ));
}

#[test]
fn crc32_ieee_matches_standard_check_vector_and_rejects_data_and_summary_crc_corruption() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b""), 0x0000_0000);

    let mut writer = McapEpisodeWriter::new_canonical("ep-crc-neg").expect("writer válido");
    writer
        .record_frame(&sample_frame("ep-crc-neg", 1))
        .expect("gravação válida");
    let (valid_bytes, _) = writer.finish().expect("finalização válida");

    // 1. Corrompe um byte no início da seção de dados (Header/Schema) -> deve falhar fail-closed.
    let mut bad_data = valid_bytes.clone();
    bad_data[MCAP_MAGIC.len() + 12] ^= 0xFF;
    let err_data = McapEpisodeReader::from_bytes(bad_data)
        .replay_frames()
        .expect_err("corrupção na seção de dados deve falhar fail-closed");
    assert!(
        matches!(
            err_data,
            McapReplayError::ChecksumMismatch { .. }
                | McapReplayError::TruncatedRecord
                | McapReplayError::Serialization(_)
        ),
        "erro inesperado ao corromper seção de dados: {err_data:?}"
    );

    // 2. Corrompe o byte do summary_crc no Footer (imediatamente antes do magic final de 8 bytes).
    let mut bad_summary = valid_bytes;
    let crc_idx = bad_summary.len() - MCAP_MAGIC.len() - 1;
    bad_summary[crc_idx] ^= 0x01;
    let err_summary = McapEpisodeReader::from_bytes(bad_summary)
        .replay_frames()
        .expect_err("corrupção de summary_crc no Footer deve falhar fail-closed");
    assert!(
        matches!(err_summary, McapReplayError::ChecksumMismatch { .. }),
        "corrupção do summary_crc deve retornar ChecksumMismatch, obtido: {err_summary:?}"
    );
}

#[test]
fn mcap_writer_rejects_non_finite_telemetry_fail_closed() {
    let mut writer = McapEpisodeWriter::new_canonical("ep-nan-neg").expect("writer válido");

    let mut nan_pos = sample_frame("ep-nan-neg", 1);
    nan_pos.snapshot.joints[4].position_rad = f32::NAN;
    assert_eq!(
        writer.record_frame(&nan_pos),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].position_rad"
        })
    );

    let mut nan_torque = sample_frame("ep-nan-neg", 2);
    nan_torque.snapshot.joints[0].torque_nm = f32::NAN;
    assert_eq!(
        writer.record_frame(&nan_torque),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].torque_nm"
        })
    );

    let mut inf_vel = sample_frame("ep-nan-neg", 3);
    inf_vel.snapshot.joints[17].velocity_rad_s = f32::INFINITY;
    assert_eq!(
        writer.record_frame(&inf_vel),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].velocity_rad_s"
        })
    );

    let mut neg_inf_temp = sample_frame("ep-nan-neg", 4);
    neg_inf_temp.snapshot.joints[32].temperature_c = f32::NEG_INFINITY;
    assert_eq!(
        writer.record_frame(&neg_inf_temp),
        Err(McapReplayError::NonFiniteTelemetry {
            field: "joints[].temperature_c"
        })
    );
}

#[test]
fn mcap_ros2_exposes_canonical_foxglove_schemas_for_joint_states_imu_and_safety_state() {
    let schemas = canonical_foxglove_schemas();
    assert_eq!(schemas.len(), 3);
    assert_eq!(schemas[0].topic, TOPIC_JOINT_STATES);
    assert_eq!(schemas[0].schema_name, SCHEMA_FOXGLOVE_JOINT_STATES);
    assert_eq!(schemas[1].topic, TOPIC_IMU);
    assert_eq!(schemas[1].schema_name, SCHEMA_FOXGLOVE_IMU);
    assert_eq!(schemas[2].topic, TOPIC_SAFETY_STATE);
    assert_eq!(schemas[2].schema_name, SCHEMA_ARKHE_SAFETY_STATE);

    // Cada schema Foxglove canônico pode instanciar o gravador MCAP único e reproduzir offline.
    for schema in schemas {
        let topic = schema.topic.clone();
        let mut writer =
            McapEpisodeWriter::with_schema("ep-foxglove-schema", schema).expect("writer válido");
        writer
            .record_frame(&sample_frame("ep-foxglove-schema", 1))
            .expect("gravação válida");
        let (bytes, summary) = writer.finish().expect("finalização válida");
        assert_eq!(summary.topic, topic);

        let (frames, replay_summary) = McapEpisodeReader::from_bytes(bytes)
            .replay_frames()
            .expect("replay válido");
        assert_eq!(frames.len(), 1);
        assert_eq!(replay_summary, summary);
    }
}

fn zero_data_end_crc(mcap: &[u8]) -> Vec<u8> {
    let mut out = mcap.to_vec();
    let end = out.len() - MCAP_MAGIC.len();
    let mut cursor = MCAP_MAGIC.len();
    let mut found = false;
    while cursor < end {
        let opcode = out[cursor];
        cursor += 1;
        let body_len = u64::from_le_bytes(out[cursor..cursor + 8].try_into().unwrap()) as usize;
        cursor += 8;
        if opcode == 0x0F {
            out[cursor..cursor + 4].copy_from_slice(&0u32.to_le_bytes());
            found = true;
            break;
        }
        cursor += body_len;
    }
    assert!(found, "registro DataEnd (0x0F) deve existir no container");
    out
}

fn zero_footer_summary_crc(mcap: &[u8]) -> Vec<u8> {
    let mut out = mcap.to_vec();
    let crc_start = out.len() - MCAP_MAGIC.len() - 4;
    out[crc_start..crc_start + 4].copy_from_slice(&0u32.to_le_bytes());
    out
}

fn build_mcap_with_mutated_message_payload(
    mcap: &[u8],
    mutate_payload: impl FnOnce(&str) -> String,
) -> Vec<u8> {
    let end = mcap.len() - MCAP_MAGIC.len();
    let mut cursor = MCAP_MAGIC.len();
    let mut out = Vec::with_capacity(mcap.len() + 64);
    out.extend_from_slice(&MCAP_MAGIC);

    let mut summary_start: Option<usize> = None;
    let mut mutated = false;
    let mut mutate_fn = Some(mutate_payload);

    while cursor < end {
        let opcode = mcap[cursor];
        cursor += 1;
        let body_len = u64::from_le_bytes(mcap[cursor..cursor + 8].try_into().unwrap()) as usize;
        cursor += 8;
        let body = &mcap[cursor..cursor + body_len];
        cursor += body_len;

        match opcode {
            0x05 if !mutated => {
                // Header fixo de Message: channel_id (2) + sequence (4) + log_time (8) + publish_time (8) = 22 bytes.
                let prefix = &body[..22];
                let payload_str = std::str::from_utf8(&body[22..]).expect("payload JSON UTF-8");
                let new_payload = mutate_fn.take().unwrap()(payload_str);
                let mut new_body = Vec::with_capacity(22 + new_payload.len());
                new_body.extend_from_slice(prefix);
                new_body.extend_from_slice(new_payload.as_bytes());
                out.push(opcode);
                out.extend_from_slice(&(new_body.len() as u64).to_le_bytes());
                out.extend_from_slice(&new_body);
                mutated = true;
            }
            0x0F => {
                // Recalcula CRC-32 válido sobre a seção de dados modificada.
                let data_crc = crc32_ieee(&out);
                out.push(opcode);
                out.extend_from_slice(&4u64.to_le_bytes());
                out.extend_from_slice(&data_crc.to_le_bytes());
                summary_start = Some(out.len());
            }
            0x02 => {
                // Reconstrói Footer com summary_start atualizado e summary_crc válido.
                let sum_start = summary_start.expect("DataEnd deve preceder Footer");
                let mut footer_prefix = [0u8; 25];
                footer_prefix[0] = 0x02;
                footer_prefix[1..9].copy_from_slice(&20u64.to_le_bytes());
                footer_prefix[9..17].copy_from_slice(&(sum_start as u64).to_le_bytes());
                footer_prefix[17..25].copy_from_slice(&0u64.to_le_bytes());
                let mut crc_buf = Vec::from(&out[sum_start..]);
                crc_buf.extend_from_slice(&footer_prefix);
                let summary_crc = crc32_ieee(&crc_buf);
                out.extend_from_slice(&footer_prefix);
                out.extend_from_slice(&summary_crc.to_le_bytes());
            }
            _ => {
                out.push(opcode);
                out.extend_from_slice(&(body.len() as u64).to_le_bytes());
                out.extend_from_slice(body);
            }
        }
    }
    assert!(mutated, "ao menos um registro Message deve ser mutado");
    out.extend_from_slice(&MCAP_MAGIC);
    out
}

#[test]
fn mcap_reader_strict_default_rejects_zero_crc_and_duplicate_keys() {
    assert_eq!(McapReadPolicy::default(), McapReadPolicy::Strict);

    let mut writer = McapEpisodeWriter::new_canonical("ep-strict-guard").expect("writer válido");
    writer
        .record_frame(&sample_frame("ep-strict-guard", 1))
        .expect("gravação válida");
    let (valid_bytes, valid_summary) = writer.finish().expect("finalização válida");
    assert!(!valid_summary.unverified_crc);

    let default_reader = McapEpisodeReader::from_bytes(valid_bytes.clone());
    assert_eq!(default_reader.policy(), McapReadPolicy::Strict);
    let (_, replayed_summary) = default_reader
        .replay_frames()
        .expect("container válido com CRC não-zero deve passar em Strict");
    assert!(!replayed_summary.unverified_crc);

    // 1. DataEnd com CRC=0 deve falhar fail-closed em Strict (from_bytes e from_path).
    let zero_data_crc = zero_data_end_crc(&valid_bytes);
    assert_eq!(
        McapEpisodeReader::from_bytes(zero_data_crc.clone()).replay_frames(),
        Err(McapReplayError::UnverifiedCrcForbidden {
            section: "data_end",
        })
    );

    let tmp = tempfile::tempdir().expect("diretório temporário");
    let zero_data_path = tmp.path().join("zero-data-crc.mcap");
    std::fs::write(&zero_data_path, &zero_data_crc).expect("escrita fixture");
    let path_reader = McapEpisodeReader::from_path(&zero_data_path).expect("leitura arquivo");
    assert_eq!(path_reader.policy(), McapReadPolicy::Strict);
    assert_eq!(
        path_reader.replay_frames(),
        Err(McapReplayError::UnverifiedCrcForbidden {
            section: "data_end",
        })
    );

    // 2. Footer com summary_crc=0 deve falhar fail-closed em Strict (from_bytes e from_path).
    let zero_footer_crc = zero_footer_summary_crc(&valid_bytes);
    assert_eq!(
        McapEpisodeReader::from_bytes(zero_footer_crc.clone()).replay_frames(),
        Err(McapReplayError::UnverifiedCrcForbidden {
            section: "footer_summary",
        })
    );
    let zero_footer_path = tmp.path().join("zero-footer-crc.mcap");
    std::fs::write(&zero_footer_path, &zero_footer_crc).expect("escrita fixture");
    assert_eq!(
        McapEpisodeReader::from_path(&zero_footer_path)
            .expect("leitura arquivo")
            .replay_frames(),
        Err(McapReplayError::UnverifiedCrcForbidden {
            section: "footer_summary",
        })
    );

    // 3. Payload JSON com chave duplicada no nível raiz (F0.1), mesmo com CRCs válidos, deve falhar.
    let dup_top_bytes = build_mcap_with_mutated_message_payload(&valid_bytes, |json| {
        json.replacen(
            r#""episode_id":"ep-strict-guard""#,
            r#""episode_id":"ep-strict-guard","episode_id":"ep-strict-guard""#,
            1,
        )
    });
    assert_eq!(
        McapEpisodeReader::from_bytes(dup_top_bytes).replay_frames(),
        Err(McapReplayError::DuplicateJsonKey {
            key: "episode_id".to_string(),
        })
    );

    // 4. Payload JSON com chave duplicada aninhada em `snapshot` (F0.1) também deve falhar.
    let dup_nested_bytes = build_mcap_with_mutated_message_payload(&valid_bytes, |json| {
        json.replacen(
            r#""watchdog_stage":"NOMINAL""#,
            r#""watchdog_stage":"NOMINAL","watchdog_stage":"NOMINAL""#,
            1,
        )
    });
    assert_eq!(
        McapEpisodeReader::from_bytes(dup_nested_bytes).replay_frames(),
        Err(McapReplayError::DuplicateJsonKey {
            key: "watchdog_stage".to_string(),
        })
    );
}

#[test]
fn mcap_reader_legacy_optional_crc_marks_unverified_crc_and_keeps_f01_and_tamper_guards() {
    let mut writer = McapEpisodeWriter::new_canonical("ep-legacy-audit").expect("writer válido");
    writer
        .record_frame(&sample_frame("ep-legacy-audit", 1))
        .expect("gravação válida");
    let (valid_bytes, _) = writer.finish().expect("finalização válida");

    let zero_data_crc = zero_data_end_crc(&valid_bytes);
    let zero_footer_crc = zero_footer_summary_crc(&valid_bytes);

    // 1. API explícita `allow_unverified_crc` aceita data_end CRC=0 emitindo `unverified_crc: true`.
    let (frames_data, summary_data) =
        McapEpisodeReader::from_bytes_allow_unverified_crc(zero_data_crc.clone())
            .replay_frames()
            .expect("LegacyOptionalCrc deve permitir data_end CRC=0");
    assert_eq!(frames_data.len(), 1);
    assert!(
        summary_data.unverified_crc,
        "relatório de replay deve sinalizar integridade degradada (unverified_crc=true)"
    );

    // Builder `.allow_unverified_crc()` e `from_path_with_policy` / `from_path_allow_unverified_crc`.
    let (_, summary_builder) = McapEpisodeReader::from_bytes(zero_footer_crc.clone())
        .allow_unverified_crc()
        .replay_frames()
        .expect("LegacyOptionalCrc deve permitir footer summary_crc=0");
    assert!(summary_builder.unverified_crc);

    let tmp = tempfile::tempdir().expect("diretório temporário");
    let legacy_path = tmp.path().join("legacy-zero-crc.mcap");
    std::fs::write(&legacy_path, &zero_data_crc).expect("escrita fixture");

    let (_, summary_path_policy) =
        McapEpisodeReader::from_path_with_policy(&legacy_path, McapReadPolicy::LegacyOptionalCrc)
            .expect("leitura arquivo com política legada")
            .replay_frames()
            .expect("replay legado via from_path_with_policy");
    assert!(summary_path_policy.unverified_crc);

    let (_, summary_path_explicit) =
        McapEpisodeReader::from_path_allow_unverified_crc(&legacy_path)
            .expect("leitura arquivo com allow_unverified_crc")
            .replay_frames()
            .expect("replay legado via from_path_allow_unverified_crc");
    assert!(summary_path_explicit.unverified_crc);

    // 2. Quando os CRCs são não-zero e válidos, mesmo sob LegacyOptionalCrc `unverified_crc` é false.
    let (_, summary_verified) =
        McapEpisodeReader::from_bytes_allow_unverified_crc(valid_bytes.clone())
            .replay_frames()
            .expect("CRCs válidos devem passar");
    assert!(!summary_verified.unverified_crc);

    // 3. CRC não-zero adulterado continua rejeitado fail-closed mesmo em LegacyOptionalCrc.
    let mut tampered_summary_crc = valid_bytes.clone();
    let crc_idx = tampered_summary_crc.len() - MCAP_MAGIC.len() - 1;
    tampered_summary_crc[crc_idx] ^= 0x01;
    let err = McapEpisodeReader::from_bytes_allow_unverified_crc(tampered_summary_crc)
        .replay_frames()
        .expect_err("CRC não-zero adulterado deve falhar mesmo em LegacyOptionalCrc");
    assert!(matches!(err, McapReplayError::ChecksumMismatch { .. }));

    // 4. Chaves JSON duplicadas (F0.1) continuam rejeitadas fail-closed mesmo em LegacyOptionalCrc.
    let dup_bytes = build_mcap_with_mutated_message_payload(&valid_bytes, |json| {
        json.replacen(
            r#""episode_id":"ep-legacy-audit""#,
            r#""episode_id":"ep-legacy-audit","episode_id":"ep-legacy-audit""#,
            1,
        )
    });
    assert_eq!(
        McapEpisodeReader::from_bytes_allow_unverified_crc(dup_bytes).replay_frames(),
        Err(McapReplayError::DuplicateJsonKey {
            key: "episode_id".to_string(),
        })
    );
}

#[test]
fn mcap_reader_enforces_max_file_bytes_regular_file_and_atomic_write() {
    let tmp = tempfile::tempdir().expect("diretório temporário");
    let mcap_path = tmp.path().join("atomic-episode.mcap");

    // 1. Escrita atômica cria arquivo válido e não deixa artefatos `.tmp` residuais (inclusive em sobrescrita).
    for cycle_seq in [1u64, 2u64] {
        let mut writer =
            McapEpisodeWriter::new_canonical("ep-atomic-write").expect("writer válido");
        writer
            .record_frame(&sample_frame("ep-atomic-write", cycle_seq))
            .expect("gravação válida");
        let summary = writer
            .finish_to_path(&mcap_path)
            .expect("finish_to_path atômico deve suceder");
        let (frames, replayed) = McapEpisodeReader::from_path(&mcap_path)
            .expect("leitura arquivo gravado")
            .replay_frames()
            .expect("replay válido");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].cycle_seq, cycle_seq);
        assert_eq!(replayed, summary);
    }
    let leftover_tmps: Vec<_> = std::fs::read_dir(tmp.path())
        .expect("leitura diretório")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".tmp"))
        })
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "escrita atômica não pode deixar arquivos .tmp residuais: {leftover_tmps:?}"
    );

    // 2. Caminho não-regular (diretório) deve ser rejeitado fail-closed.
    assert!(matches!(
        McapEpisodeReader::from_path(tmp.path()),
        Err(McapReplayError::Io(_))
    ));
    assert!(matches!(
        McapEpisodeReader::from_path_with_policy(tmp.path(), McapReadPolicy::LegacyOptionalCrc),
        Err(McapReplayError::Io(_))
    ));

    // 3. Arquivo esparso excedendo MAX_MCAP_FILE_BYTES deve ser rejeitado fail-closed em O(1) antes da leitura total.
    let oversized_path = tmp.path().join("oversized.mcap");
    let oversized_len = (MAX_MCAP_FILE_BYTES as u64) + 1;
    let file = std::fs::File::create(&oversized_path).expect("criar arquivo esparso");
    file.set_len(oversized_len)
        .expect("definir tamanho esparso > MAX_MCAP_FILE_BYTES");
    drop(file);

    assert_eq!(
        McapEpisodeReader::from_path(&oversized_path).err(),
        Some(McapReplayError::FileTooLarge {
            actual: oversized_len,
            max: MAX_MCAP_FILE_BYTES as u64,
        })
    );
    assert_eq!(
        McapEpisodeReader::from_path_allow_unverified_crc(&oversized_path).err(),
        Some(McapReplayError::FileTooLarge {
            actual: oversized_len,
            max: MAX_MCAP_FILE_BYTES as u64,
        })
    );
}
