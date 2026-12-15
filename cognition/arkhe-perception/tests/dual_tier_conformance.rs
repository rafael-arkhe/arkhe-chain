//! Suíte de testes determinísticos de conformidade dual-tier (`PC-1` a `PC-6`).

use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_perception::audit::{
    percentile_ms, run_conformance_audit, run_conformance_audit_with_options,
    write_audit_artifacts, AuditOptions,
};
use arkhe_perception::{
    fuse_proprioceptive_and_vision, observe_captured, AtomicSnapshotBus, CameraFaultMode,
    DualTierConfig, DualTierPerceptionEngine, FixedWords, ImuCaptureAdapter, McuStateRing,
    MonotonicClock, ProprioceptiveEkf, StereoCameraCaptureAdapter, TemporalAlignmentValidator,
    VisionPipeline, DEFAULT_MAX_SKEW_NS, DEFAULT_VISION_STALE_THRESHOLD_NS,
    MAX_CAPTURE_TO_TIMESTAMP_NS,
};
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn pc1_rejeita_fusao_quando_skew_excede_limiar_e_emite_telemetria() {
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
    let ok = validator.validate_pair(100_000_000, 102_500_000);
    assert_eq!(ok, Ok(2_500_000));
    assert_eq!(validator.accepted_count(), 1);
    assert_eq!(validator.rejected_count(), 0);

    let err = validator
        .validate_pair(100_000_000, 100_000_000 + DEFAULT_MAX_SKEW_NS + 1)
        .expect_err("skew acima do limiar deve rejeitar fusão");
    assert_eq!(err.skew_ns, DEFAULT_MAX_SKEW_NS + 1);
    assert_eq!(err.threshold_ns, DEFAULT_MAX_SKEW_NS);
    assert_eq!(validator.rejected_count(), 1);

    // Valida separação entre skew síncrono (5 ms) e frescor da visão assíncrona 30 Hz (100 ms):
    // Um quadro nominal de visão a 30 Hz (25 ms de idade) NÃO pode ser rejeitado por FLAG_SKEW_REJECTED.
    let clock = MonotonicClock::new();
    let mut imu_adapter = ImuCaptureAdapter::new();
    let mut cam_adapter = StereoCameraCaptureAdapter::new(32, 24, 0.12, 320.0);
    let mut ekf = ProprioceptiveEkf::new();
    let pipeline = VisionPipeline::default();

    let frame = cam_adapter
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura nominal");
    let mut vision = pipeline.process_frame(&frame, &clock);
    let mut imu = imu_adapter.capture(&clock, [0.0, 0.0, 9.80665], [0.0, 0.0, 0.0]);
    imu.timing.captured_at_ns = 100_000_000;
    vision.captured_at_ns = 75_000_000; // 25 ms atrás (operação nominal 30 Hz: 14-35 ms)

    let ekf_state = ekf.step(&imu, 0.001);
    let fused_nominal = fuse_proprioceptive_and_vision(
        &imu,
        &ekf_state,
        Some(&vision),
        imu.timing.captured_at_ns,
        imu.timing.captured_at_ns,
        DEFAULT_VISION_STALE_THRESHOLD_NS,
        &validator,
    );
    assert!(
        fused_nominal.vision_available(),
        "visão nominal de 30 Hz (25 ms) deve permanecer disponível dentro do limite de 100 ms"
    );
    assert!(
        !fused_nominal.skew_rejected(),
        "visão assíncrona nominal de 30 Hz não deve acionar FLAG_SKEW_REJECTED"
    );
    assert!(!fused_nominal.vision_stale());
    assert_eq!(validator.rejected_count(), 1);

    // Visão acima do limite de obsolescência (120 ms > 100 ms) deve ser marcada como stale.
    vision.captured_at_ns = 0;
    let fused_stale = fuse_proprioceptive_and_vision(
        &imu,
        &ekf_state,
        Some(&vision),
        120_000_000,
        120_000_000,
        DEFAULT_VISION_STALE_THRESHOLD_NS,
        &validator,
    );
    assert!(fused_stale.vision_stale());
    assert!(!fused_stale.vision_available());
    assert!(!fused_stale.skew_rejected());
}

#[test]
fn pc2_timestamp_no_ponto_de_captura_dentro_de_0_2_ms_e_propagado_ao_observation() {
    let clock = MonotonicClock::new();
    let mut imu_adapter = ImuCaptureAdapter::new();
    let mut cam_adapter = StereoCameraCaptureAdapter::new(32, 24, 0.12, 320.0);
    let mut latencies_ns = Vec::with_capacity(256);

    for _ in 0..200 {
        let imu = imu_adapter.capture(&clock, [0.01, -0.02, 9.80665], [0.001, 0.0, 0.0]);
        latencies_ns.push(imu.timing.capture_to_timestamp_ns);
    }
    for _ in 0..20 {
        let frame = cam_adapter
            .capture_synthetic(&clock, CameraFaultMode::Nominal)
            .expect("captura estéreo nominal");
        latencies_ns.push(frame.timing.capture_to_timestamp_ns);
    }

    let p99_ms = percentile_ms(&latencies_ns, 0.99);
    assert!(
        p99_ms <= 0.2,
        "capture -> timestamp p99 excedeu 0,2 ms: {p99_ms:.4} ms"
    );

    // Propaga metadados de captura até Observation preservando atestação BLAKE3.
    let imu = imu_adapter.capture(&clock, [0.0, 0.0, 9.80665], [0.0, 0.0, 0.0]);
    let att = Digest32([0x7A; 32]);
    let (obs, wer) = observe_captured(b"imu-frame", imu.timing, Some(att));
    assert_eq!(obs.capture_timestamp_ns, Some(imu.timing.captured_at_ns));
    assert!(
        obs.capture_to_timestamp_ns.unwrap() <= MAX_CAPTURE_TO_TIMESTAMP_NS,
        "latência de captura excedeu 200_000 ns"
    );
    assert_eq!(obs.encoder_attestation, Some(att));
    assert_eq!(wer.digest(), wer.object_digest());
}

#[test]
fn pc3_atraso_de_500ms_na_camera_nao_bloqueia_loop_ekf_de_1khz() {
    let config = DualTierConfig::default();
    let engine =
        DualTierPerceptionEngine::start(config, CameraFaultMode::Delayed { delay_ms: 500 });
    std::thread::sleep(Duration::from_millis(600));
    let metrics = engine.stop();

    assert!(
        metrics.ekf_effective_hz >= 990.0,
        "loop EKF degradou sob atraso de 500 ms da câmera: {:.1} Hz",
        metrics.ekf_effective_hz
    );
    assert!(
        metrics.ekf_cycles >= 450,
        "poucos ciclos EKF executados durante atraso de 500 ms: {}",
        metrics.ekf_cycles
    );
}

#[test]
fn pc4_e_pc5_respeitam_orcamentos_de_latencia_por_tier() {
    let config = DualTierConfig::default();
    let engine = DualTierPerceptionEngine::start(config, CameraFaultMode::Nominal);
    std::thread::sleep(Duration::from_millis(250));
    let snapshot = engine
        .latest_fused_snapshot()
        .expect("snapshot fundido disponível sem bloqueio");
    assert!(snapshot.mcu_packets_produced > 0);
    let metrics = engine.stop();

    let prop_p99 = percentile_ms(&metrics.proprioceptive_cycle_ns, 0.99);
    let vis_p95 = percentile_ms(&metrics.vision_pipeline_ns, 0.95);
    assert!(
        prop_p99 <= 1.0,
        "tier proprioceptivo excedeu p99 <= 1.0 ms: {prop_p99:.4} ms"
    );
    assert!(
        metrics.ekf_effective_hz >= 990.0,
        "tier proprioceptivo degradou abaixo de 990 Hz: {:.1} Hz",
        metrics.ekf_effective_hz
    );
    assert!(
        !metrics.vision_pipeline_ns.is_empty(),
        "tier de visão deve processar quadros assíncronos"
    );
    assert!(
        vis_p95 <= 35.0,
        "tier de visão excedeu p95 <= 35 ms: {vis_p95:.4} ms"
    );

    // PC-4 fail-closed: amostras NaN / ±∞ / fora de faixa não podem envenenar o estado do EKF.
    let clock = MonotonicClock::new();
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
    let mut imu_adapter = ImuCaptureAdapter::new();
    let mut ekf = ProprioceptiveEkf::new();
    let good = imu_adapter.capture(&clock, [0.1, -0.05, 9.80665], [0.01, -0.02, 0.005]);
    let baseline_state = ekf.step(&good, 0.001);

    for bad_sample in [
        imu_adapter.capture(&clock, [f64::NAN, 0.0, 9.80665], [0.0, 0.0, 0.0]),
        imu_adapter.capture(&clock, [f64::INFINITY, 0.0, 9.80665], [0.0, 0.0, 0.0]),
        imu_adapter.capture(&clock, [0.0, 0.0, 9.80665], [f64::NEG_INFINITY, 0.0, 0.0]),
        imu_adapter.capture(&clock, [500.0, 0.0, 9.80665], [0.0, 0.0, 0.0]),
    ] {
        let state_after = ekf.step(&bad_sample, 0.001);
        assert_eq!(
            state_after, baseline_state,
            "EKF deve preservar o último estado finito diante de amostra inválida"
        );
        let fused = fuse_proprioceptive_and_vision(
            &bad_sample,
            &state_after,
            None,
            clock.now_ns(),
            clock.now_ns(),
            DEFAULT_VISION_STALE_THRESHOLD_NS,
            &validator,
        );
        assert!(fused.imu_invalid(), "FLAG_IMU_INVALID deve estar ativo");
        assert!(fused.accel_norm_mps2.is_finite());
    }
    let after_bad_dt = ekf.step(&good, f64::NAN);
    assert_eq!(after_bad_dt, baseline_state);
}

#[test]
fn pc6_camera_offline_mantem_entrega_ao_mcu_e_registra_worker_execution_record() {
    let config = DualTierConfig::default();
    let engine = DualTierPerceptionEngine::start(config, CameraFaultMode::Offline);
    std::thread::sleep(Duration::from_millis(200));

    let mut received = 0u64;
    let mut stale_seen = false;
    while let Some(pkt) = engine.pop_mcu_state() {
        received += 1;
        if pkt.vision_stale() {
            stale_seen = true;
        }
    }
    let metrics = engine.stop();

    assert!(
        received >= 100,
        "consumidor MCU recebeu pacotes insuficientes com câmera offline: {received}"
    );
    assert!(
        stale_seen,
        "snapshot de visão deve ser marcado como obsoleto"
    );
    assert!(
        !metrics.vision_fault_records.is_empty(),
        "falha de câmera deve ser registrada em WorkerExecutionRecord"
    );
    let first = &metrics.vision_fault_records[0];
    assert_eq!(first.module_id, "arkhe-perception");
    assert!(first.execution_id.starts_with("perception:vision-fault:"));
    assert!(first
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("offline"));
}

#[test]
fn auditoria_gera_artefatos_com_metadados_ao_vivo_e_modo_pc5() {
    let report = run_conformance_audit();
    assert_eq!(report.total_invariants, 6);
    assert_eq!(report.target.commit_sha.len(), 40);
    assert!(report
        .target
        .commit_sha
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(
        report.target.commit_sha, "4a7e5bdcef287cf9e02ca73bbeab1c009cbbe99a",
        "commit_sha não pode permanecer fixo no snapshot obsoleto"
    );
    assert_ne!(
        report.generated_at_utc, "2026-12-12T06:45:00Z",
        "generated_at_utc deve refletir o relógio UTC em tempo de execução"
    );
    assert!(report.generated_at_utc.ends_with('Z'));

    for inv in &report.invariants {
        if inv.id == "PC-5" {
            assert!(
                inv.details.contains("YOLOv8") && inv.details.contains("estéreo"),
                "PC-5 deve documentar estéreo/YOLOv8: {}",
                inv.details
            );
            #[cfg(feature = "real-vision")]
            {
                assert_eq!(inv.verification_mode, "REAL_PIPELINE");
                assert!(
                    inv.status == "PASS" || inv.status == "FAIL",
                    "PC-5 com real-vision deve avaliar orçamento real (encontrado {})",
                    inv.status
                );
            }
            #[cfg(not(feature = "real-vision"))]
            {
                assert_eq!(inv.status, "NOT_VERIFIED");
                assert_eq!(inv.verification_mode, "SYNTHETIC_STUB");
            }
        } else {
            assert_eq!(inv.verification_mode, "REAL_PIPELINE");
            assert_eq!(
                inv.status, "PASS",
                "invariante {} falhou: {} ({})",
                inv.id, inv.measured, inv.details
            );
        }
    }

    let pc5_latency = report
        .latency_breakdown
        .iter()
        .find(|row| row.stage == "stereo_yolov8_obstacle_map")
        .expect("linha de latência PC-5 presente");

    #[cfg(not(feature = "real-vision"))]
    {
        assert_eq!(report.overall_status, "NOT_VERIFIED");
        assert_eq!(report.passed_invariants, 5);
        assert_eq!(pc5_latency.status, "NOT_VERIFIED");
    }
    #[cfg(feature = "real-vision")]
    {
        assert!(
            pc5_latency.status == "PASS" || pc5_latency.status == "FAIL",
            "latência PC-5 com real-vision deve ser PASS ou FAIL (encontrado {})",
            pc5_latency.status
        );
    }

    let tmp_dir = PathBuf::from("/tmp/arkhe-perception-audit-test");
    write_audit_artifacts(&report, &tmp_dir).expect("escrita de artefatos");
    assert!(tmp_dir.join("perception_conformance_report.json").is_file());
    assert!(tmp_dir.join("perception_latency_breakdown.csv").is_file());
}

#[cfg(feature = "real-vision")]
#[test]
fn real_vision_onnx_yolov8_stereo_processa_quadro_640x480_em_milissegundos() {
    use arkhe_perception::VerificationMode;

    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(640, 480, 0.12, 520.0);
    let pipeline =
        VisionPipeline::onnx_yolov8_stereo().expect("inicialização do backend ONNX YOLOv8 estéreo");
    assert_eq!(pipeline.verification_mode(), VerificationMode::RealPipeline);

    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura estéreo 640x480");
    let snapshot = pipeline.process_frame(&frame, &clock);
    assert!(snapshot.camera_online);
    assert!(
        snapshot.obstacle_count >= 1,
        "detector ONNX YOLOv8 + estéreo deve detectar ao menos 1 obstáculo na fixture 640x480"
    );
    assert!(snapshot.nearest_obstacle_distance_m.is_finite());
    assert!(
        snapshot.pipeline_latency_ns >= 100_000,
        "pipeline real 640x480 deve registrar latência realista (> 0.1 ms), obtido {} ns",
        snapshot.pipeline_latency_ns
    );
}

#[test]
fn tensorrt_yolov8_backend_falha_fechado_sem_engine_e_publica_no_atomic_snapshot_bus() {
    use arkhe_perception::{
        CalibratedStereoDatasetReader, StereoCalibration, TensorRtYoloV8Config,
        TensorRtYoloV8GpuStereoBackend, VisionBackendError,
    };

    // 1. Fail-closed quando o arquivo .engine TensorRT está ausente.
    let missing_cfg = TensorRtYoloV8Config {
        engine_path: PathBuf::from("/tmp/inexistente-yolov8n.engine"),
        worker_command: PathBuf::from("/tmp/inexistente-worker.py"),
        ..TensorRtYoloV8Config::default()
    };
    let err = match TensorRtYoloV8GpuStereoBackend::new(missing_cfg) {
        Ok(_) => panic!("backend TensorRT deve falhar fechado sem arquivo .engine"),
        Err(err) => err,
    };
    assert!(matches!(err, VisionBackendError::HardwareUnavailable(_)));

    // 2. Dataset estéreo calibrado 640x480 + worker IPC publicando VisionSnapshot no AtomicSnapshotBus.
    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-ipc-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("yolov8n_test.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine de teste");
    let worker_script = test_dir.join("mock_orin_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    assert req["width"] == 640 and req["height"] == 480
    resp = {
        "ok": True,
        "backend": "tensorrt-yolov8-gpu-stereo",
        "hardware_accelerated": True,
        "inference_ns": 14500000,
        "obstacles": [
            {
                "class_id": 1,
                "confidence": 0.92,
                "distance_m": 2.15,
                "bearing_rad": 0.05,
                "width_m": 0.6,
                "height_m": 1.7
            }
        ]
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("gravar worker IPC de teste");

    let cfg = TensorRtYoloV8Config {
        engine_path: fake_engine,
        worker_command: worker_script,
        confidence_threshold: 0.45,
        max_disparity_px: 64,
        gpu_device_id: 0,
        ..TensorRtYoloV8Config::default()
    };
    let pipeline =
        VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg).expect("inicializar backend TensorRT");
    assert_eq!(pipeline.backend_name(), "tensorrt-yolov8-gpu-stereo");
    assert!(pipeline.is_hardware_accelerated());

    let cal = StereoCalibration::default();
    let frame_len = usize::from(cal.width) * usize::from(cal.height);
    let reader = CalibratedStereoDatasetReader::from_in_memory(
        cal,
        vec![(vec![120u8; frame_len], vec![118u8; frame_len])],
    )
    .expect("leitor estéreo calibrado 640x480");

    let engine_cfg = DualTierConfig {
        frame_width: 640,
        frame_height: 480,
        ..DualTierConfig::default()
    };
    let engine = DualTierPerceptionEngine::start_with_vision_pipeline(
        engine_cfg,
        CameraFaultMode::Nominal,
        pipeline,
        Box::new(reader),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let vision_snap = loop {
        if let Some(fused) = engine.latest_fused_snapshot() {
            if let Some(snap) = fused.vision {
                break snap;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "VisionSnapshot não foi publicado pelo backend TensorRT no AtomicSnapshotBus dentro de 2s (falhas={:?})",
            engine.vision_fault_records()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(vision_snap.camera_online);
    assert_eq!(vision_snap.obstacle_count, 1);
    assert!((vision_snap.nearest_obstacle_distance_m - 2.15).abs() < 1e-2);
    let metrics = engine.stop();
    assert!(metrics.ekf_cycles >= 100);
    assert!(metrics.vision_frames_processed >= 1);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StressPacket {
    seq: u64,
    mirror_a: u64,
    mirror_b: u64,
    checksum: u64,
}

impl StressPacket {
    fn new(seq: u64) -> Self {
        let mirror_a = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mirror_b = seq ^ 0xA5A5_5A5A_F0F0_0F0F;
        let checksum = seq ^ mirror_a ^ mirror_b;
        Self {
            seq,
            mirror_a,
            mirror_b,
            checksum,
        }
    }

    fn is_consistent(&self) -> bool {
        let expected = Self::new(self.seq);
        *self == expected
    }
}

impl FixedWords<4> for StressPacket {
    fn to_words(&self) -> [u64; 4] {
        [self.seq, self.mirror_a, self.mirror_b, self.checksum]
    }

    fn from_words(words: &[u64; 4]) -> Self {
        Self {
            seq: words[0],
            mirror_a: words[1],
            mirror_b: words[2],
            checksum: words[3],
        }
    }
}

#[test]
fn lockfree_seqlock_e_mcu_ring_sem_leituras_rasgadas_nem_descarte_indevido() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // 1. Estresse concorrente em AtomicSnapshotBus: zero leituras rasgadas.
    let bus = Arc::new(AtomicSnapshotBus::<4>::new());
    let done = Arc::new(AtomicBool::new(false));
    let bus_writer = Arc::clone(&bus);
    let done_writer = Arc::clone(&done);

    let writer = std::thread::spawn(move || {
        for seq in 1..=25_000u64 {
            bus_writer.publish(&StressPacket::new(seq));
        }
        done_writer.store(true, Ordering::Release);
    });

    let mut reads = 0u64;
    while !done.load(Ordering::Acquire) || reads < 100 {
        if let Some((_seq, pkt)) = bus.latest::<StressPacket>() {
            assert!(
                pkt.is_consistent(),
                "leitura rasgada detectada no AtomicSnapshotBus: {pkt:?}"
            );
            reads += 1;
        }
        if done.load(Ordering::Acquire) && reads >= 100 {
            break;
        }
    }
    writer.join().expect("thread escritora seqlock finalizou");

    // 2. McuStateRing::pop sob escrita concorrente sem sobrescrita: nenhum pacote perdido.
    let ring = Arc::new(McuStateRing::<128, 4>::new());
    let consumed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ring_writer = Arc::clone(&ring);
    let consumed_writer = Arc::clone(&consumed);
    let total = 4_000u64;
    let producer = std::thread::spawn(move || {
        for seq in 1..=total {
            // Mantém ocupação abaixo de CAP para que nenhuma sobrescrita real ocorra.
            while ring_writer
                .produced_count()
                .saturating_sub(consumed_writer.load(Ordering::Acquire))
                >= 64
            {
                std::hint::spin_loop();
            }
            ring_writer.push(&StressPacket::new(seq));
            if seq % 32 == 0 {
                std::thread::yield_now();
            }
        }
    });

    let mut expected_seq = 1u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while expected_seq <= total {
        if let Some(pkt) = ring.pop::<StressPacket>() {
            assert!(
                pkt.is_consistent(),
                "leitura rasgada no McuStateRing: {pkt:?}"
            );
            assert_eq!(
                pkt.seq, expected_seq,
                "McuStateRing::pop descartou pacote válido sem sobrescrita (esperado {expected_seq}, obtido {})",
                pkt.seq
            );
            consumed.store(expected_seq, Ordering::Release);
            expected_seq += 1;
        } else {
            assert!(
                std::time::Instant::now() < deadline,
                "timeout aguardando drenagem do McuStateRing em seq={expected_seq}"
            );
            std::hint::spin_loop();
        }
    }
    producer.join().expect("thread produtora do ring finalizou");
    assert_eq!(ring.overwritten_count(), 0);
}

#[test]
fn tensorrt_ipc_timeout_encerra_e_reinicia_worker_automaticamente() {
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-timeout-test");
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("yolov8n_timeout.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine");
    let marker_file = test_dir.join("hung_once.marker");
    let worker_script = test_dir.join("hang_once_worker.py");
    std::fs::write(
        &worker_script,
        format!(
            r#"#!/usr/bin/env python3
import json, os, sys, time
marker = {marker:?}
should_hang = not os.path.exists(marker)
if should_hang:
    with open(marker, "w", encoding="utf-8") as fh:
        fh.write("1")
for line in sys.stdin:
    if not line.strip():
        continue
    if should_hang:
        time.sleep(5.0)
    resp = {{
        "ok": True,
        "backend": "tensorrt-yolov8-gpu-stereo",
        "hardware_accelerated": True,
        "inference_ns": 5000000,
        "obstacles": []
    }}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
            marker = marker_file.to_string_lossy()
        ),
    )
    .expect("gravar worker hang_once");

    let cfg = TensorRtYoloV8Config {
        engine_path: fake_engine,
        worker_command: worker_script,
        ipc_timeout_ms: 250,
        ..TensorRtYoloV8Config::default()
    };
    let pipeline =
        VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg).expect("inicializar backend TensorRT");
    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(64, 48, 0.12, 320.0);
    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura sintética");

    let t0 = std::time::Instant::now();
    let err = pipeline
        .process_frame_checked(&frame, &clock)
        .expect_err("worker travado deve disparar timeout IPC");
    assert!(
        t0.elapsed() < Duration::from_millis(1_500),
        "timeout IPC bloqueou por tempo excessivo: {:?}",
        t0.elapsed()
    );
    match err {
        VisionBackendError::InferenceFailed(msg) => {
            assert!(msg.contains("timeout IPC"), "mensagem inesperada: {msg}");
        }
        other => panic!("esperado InferenceFailed por timeout IPC, obtido {other:?}"),
    }

    // Segunda chamada deve reiniciar o worker automaticamente e retornar snapshot válido.
    let snap = pipeline
        .process_frame_checked(&frame, &clock)
        .expect("worker reiniciado deve responder normalmente");
    assert!(snap.hardware_accelerated);
    assert!(snap.camera_online);
}

#[test]
fn vision_pipeline_rejeita_fail_closed_quando_worker_retorna_hardware_accelerated_false() {
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-nohw-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("yolov8n_nohw.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine");
    let worker_script = test_dir.join("nohw_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    resp = {
        "ok": True,
        "backend": "tensorrt-yolov8-gpu-stereo",
        "hardware_accelerated": False,
        "inference_ns": 5000000,
        "obstacles": []
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("gravar worker nohw");

    let cfg = TensorRtYoloV8Config {
        engine_path: fake_engine,
        worker_command: worker_script,
        ipc_timeout_ms: 250,
        ..TensorRtYoloV8Config::default()
    };
    let pipeline =
        VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg).expect("inicializar backend TensorRT");
    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(64, 48, 0.12, 320.0);
    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura sintética");

    let err = pipeline
        .process_frame_checked(&frame, &clock)
        .expect_err("hardware_accelerated=false deve falhar fechado em pipeline acelerado");
    assert!(matches!(err, VisionBackendError::HardwareUnavailable(_)));
}

#[test]
fn auditoria_hil_orin_executa_ekf_1khz_concorrente_com_tensorrt_e_valida_hw_accel() {
    let test_dir = PathBuf::from("/tmp/arkhe-perception-hil-concurrent-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("yolov8n_hil.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine");

    // Dataset estéreo calibrado leve para manter IPC base64 < 35 ms mesmo em build debug.
    let dataset_dir = test_dir.join("dataset");
    std::fs::create_dir_all(&dataset_dir).expect("criar dir dataset");
    let frame_bytes = vec![128u8; 64 * 48];
    std::fs::write(dataset_dir.join("left_0.raw"), &frame_bytes).expect("gravar left");
    std::fs::write(dataset_dir.join("right_0.raw"), &frame_bytes).expect("gravar right");
    std::fs::write(
        dataset_dir.join("dataset_manifest.json"),
        r#"{
  "calibration": {
    "width": 64,
    "height": 48,
    "baseline_m": 0.12,
    "focal_px": 320.0,
    "cx_px": 32.0,
    "cy_px": 24.0,
    "rectified": true
  },
  "frames": [
    { "left_path": "left_0.raw", "right_path": "right_0.raw" }
  ]
}"#,
    )
    .expect("gravar manifesto estéreo");

    let worker_ok = test_dir.join("hil_worker_ok.py");
    std::fs::write(
        &worker_ok,
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    resp = {
        "ok": True,
        "backend": "tensorrt-yolov8-gpu-stereo",
        "hardware_accelerated": True,
        "inference_ns": 8000000,
        "obstacles": [
            {
                "class_id": 1,
                "confidence": 0.91,
                "distance_m": 2.4,
                "bearing_rad": 0.0,
                "width_m": 0.5,
                "height_m": 1.6
            }
        ]
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("gravar worker hil_ok");

    let report = run_conformance_audit_with_options(&AuditOptions {
        hil_orin: true,
        trt_engine_path: Some(fake_engine.clone()),
        stereo_dataset_dir: Some(dataset_dir.clone()),
        worker_command: Some(worker_ok),
        ..AuditOptions::default()
    });
    assert_eq!(report.overall_status, "PASS", "report={report:?}");
    assert!(report.hardware_accelerated);
    assert_eq!(report.passed_invariants, 6);
    let prop_row = report
        .latency_breakdown
        .iter()
        .find(|r| r.stage == "imu_ekf_fusion")
        .expect("linha imu_ekf_fusion presente");
    assert_eq!(prop_row.budget_ms, 1.0);
    assert!(prop_row.p99_ms <= 1.0);
    let vis_row = report
        .latency_breakdown
        .iter()
        .find(|r| r.stage == "stereo_yolov8_obstacle_map")
        .expect("linha stereo_yolov8_obstacle_map presente");
    assert!(vis_row.p95_ms <= 35.0);
    assert!(vis_row.sample_count >= 1);

    // Fail-closed em --hil-orin quando o worker devolve hardware_accelerated=false.
    let worker_nohw = test_dir.join("hil_worker_nohw.py");
    std::fs::write(
        &worker_nohw,
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    resp = {
        "ok": True,
        "backend": "tensorrt-yolov8-gpu-stereo",
        "hardware_accelerated": False,
        "inference_ns": 8000000,
        "obstacles": []
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("gravar worker hil_nohw");

    let failed_report = run_conformance_audit_with_options(&AuditOptions {
        hil_orin: true,
        trt_engine_path: Some(fake_engine),
        stereo_dataset_dir: Some(dataset_dir),
        worker_command: Some(worker_nohw),
        ..AuditOptions::default()
    });
    assert_eq!(failed_report.overall_status, "FAIL");
    assert!(!failed_report.hardware_accelerated);
}

#[test]
fn imu_frame_source_contrato_exige_amostras_finitas_e_timestamps_monotonicos() {
    use arkhe_perception::{ImuFrameSource, MonotonicClock, RecordedImuFrameSource};

    assert!(
        RecordedImuFrameSource::from_samples(Vec::new()).is_err(),
        "RecordedImuFrameSource deve rejeitar lista vazia de amostras"
    );

    let clock = MonotonicClock::new();
    let mut source = RecordedImuFrameSource::calibrated_nominal();
    let mut last_ts = 0u64;
    for idx in 0..128 {
        let sample = source.next_sample(&clock);
        assert!(
            sample.is_valid(),
            "amostra IMU gravada #{idx} deve ser finita e válida"
        );
        assert!(
            sample.accel_mps2.iter().all(|v| v.is_finite())
                && sample.gyro_radps.iter().all(|v| v.is_finite()),
            "amostra IMU gravada #{idx} deve ter componentes finitos"
        );
        assert!(
            sample.timing.captured_at_ns >= last_ts,
            "timestamp IMU deve ser monotônico: {} < {}",
            sample.timing.captured_at_ns,
            last_ts
        );
        last_ts = sample.timing.captured_at_ns;
    }
}

#[test]
fn dual_tier_engine_costura_com_imu_gravada_entrega_estado_ao_mcu() {
    use arkhe_perception::{
        CameraFaultMode, DualTierConfig, DualTierPerceptionEngine, RecordedImuFrameSource,
        StereoCameraCaptureAdapter, VisionPipeline,
    };

    let recorded = RecordedImuFrameSource::from_samples(vec![
        ([0.15, -0.08, 9.80665], [0.05, -0.03, 0.25]),
        ([0.15, -0.08, 9.80665], [0.05, -0.03, 0.25]),
    ])
    .expect("fonte IMU gravada válida");
    let camera = Box::new(StereoCameraCaptureAdapter::new(64, 48, 0.12, 320.0));
    let engine = DualTierPerceptionEngine::start_with_sources(
        DualTierConfig::default(),
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(recorded),
    );

    std::thread::sleep(Duration::from_millis(80));
    let mut delivered = 0usize;
    let mut last_yaw_rad = 0.0f64;
    while let Some(state) = engine.pop_mcu_state() {
        assert!(
            !state.imu_invalid(),
            "estado entregue ao MCU deve ter IMU válida"
        );
        assert!(
            state.roll_rad.is_finite()
                && state.pitch_rad.is_finite()
                && state.yaw_rad.is_finite()
                && state.vz_mps.is_finite(),
            "estado EKF entregue ao MCU deve ser estritamente finito"
        );
        last_yaw_rad = state.yaw_rad;
        delivered += 1;
    }
    let metrics = engine.stop();
    assert!(
        delivered >= 20 && metrics.ekf_cycles >= 20,
        "costura engine + RecordedImuFrameSource deve entregar pacotes ao MCU (delivered={delivered}, cycles={})",
        metrics.ekf_cycles
    );
    assert!(
        last_yaw_rad > 0.005,
        "EKF deve integrar gyro_z=0.25 rad/s da fonte RecordedImuFrameSource injetada (yaw={last_yaw_rad})"
    );
}
