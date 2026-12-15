//! Suíte de testes determinísticos de conformidade dual-tier (`PC-1` a `PC-6`).

use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_perception::audit::{percentile_ms, run_conformance_audit, write_audit_artifacts};
use arkhe_perception::{
    fuse_proprioceptive_and_vision, observe_captured, CameraFaultMode, DualTierConfig,
    DualTierPerceptionEngine, ImuCaptureAdapter, MonotonicClock, ProprioceptiveEkf,
    StereoCameraCaptureAdapter, TemporalAlignmentValidator, VisionPipeline, DEFAULT_MAX_SKEW_NS,
    DEFAULT_VISION_STALE_THRESHOLD_NS, MAX_CAPTURE_TO_TIMESTAMP_NS,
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

    // Valida que a fusão marca FLAG_SKEW_REJECTED quando IMU e visão estão dessincronizados.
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
    imu.timing.captured_at_ns = 50_000_000;
    vision.captured_at_ns = 50_000_000 + DEFAULT_MAX_SKEW_NS + 2_000_000;

    let ekf_state = ekf.step(&imu, 0.001);
    let fused = fuse_proprioceptive_and_vision(
        &imu,
        &ekf_state,
        Some(&vision),
        imu.timing.captured_at_ns,
        imu.timing.captured_at_ns,
        DEFAULT_VISION_STALE_THRESHOLD_NS,
        &validator,
    );
    assert!(fused.skew_rejected());
    assert!(!fused.vision_available());
    assert_eq!(validator.rejected_count(), 2);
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
        metrics.ekf_effective_hz >= 850.0,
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
        prop_p99 <= 2.0,
        "tier proprioceptivo excedeu p99 <= 2 ms: {prop_p99:.4} ms"
    );
    assert!(
        !metrics.vision_pipeline_ns.is_empty(),
        "tier de visão deve processar quadros assíncronos"
    );
    assert!(
        vis_p95 <= 35.0,
        "tier de visão excedeu p95 <= 35 ms: {vis_p95:.4} ms"
    );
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
        report.target.commit_sha,
        "4a7e5bdcef287cf9e02ca73bbeab1c009cbbe99a",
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
