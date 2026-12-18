//! Suíte de testes determinísticos de conformidade dual-tier (`PC-1` a `PC-6`).

use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_perception::audit::{
    percentile_ms, run_conformance_audit_with_options, try_run_conformance_audit_with_options,
    validate_audit_options, write_audit_artifacts, AuditOptions, PacerProfile,
};
use arkhe_perception::{
    fuse_proprioceptive_and_vision, observe_captured, AtomicSnapshotBus, CameraFaultMode,
    DualTierConfig, DualTierPerceptionEngine, FixedWords, HybridSpinPacer, ImuCaptureAdapter,
    McuStateRing, MonotonicClock, ProprioceptiveEkf, RealTimePacer, RecordedImuFrameSource,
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
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Delayed { delay_ms: 500 },
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );
    std::thread::sleep(Duration::from_millis(600));
    let metrics = engine.stop();

    assert!(
        metrics.ekf_effective_hz >= 990.0,
        "loop EKF degradou sob atraso de 500 ms da câmera: {:.1} Hz",
        metrics.ekf_effective_hz
    );
    assert!(
        metrics.ekf_cycles >= 550,
        "poucos ciclos EKF executados durante atraso de 500 ms: {}",
        metrics.ekf_cycles
    );
}

#[test]
fn pc4_e_pc5_respeitam_orcamentos_de_latencia_por_tier() {
    let config = DualTierConfig::default();
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );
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
    let options = AuditOptions {
        pacer_profile: PacerProfile::HybridSpinNonRt,
        ..AuditOptions::from_env()
    };
    let report = run_conformance_audit_with_options(&options);
    assert_eq!(report.total_invariants, 6);
    assert_eq!(report.pacer_profile, "HYBRID_SPIN_NON_RT");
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
    let json_path = tmp_dir.join("perception_conformance_report.json");
    assert!(json_path.is_file());
    assert!(tmp_dir.join("perception_latency_breakdown.csv").is_file());
    let written_json = std::fs::read_to_string(&json_path).expect("leitura do JSON de auditoria");
    assert!(
        written_json.contains("\"pacer_profile\": \"HYBRID_SPIN_NON_RT\""),
        "JSON de auditoria deve registrar explicitamente pacer_profile=HYBRID_SPIN_NON_RT"
    );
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
import argparse, mmap, os, struct, sys

HDR_FMT = struct.Struct("<4sIIIQHHffIIIIIII")
REQ_FMT = struct.Struct("<4sIQ")
RESP_HDR_FMT = struct.Struct("<4sIIIQ")
OBS_FMT = struct.Struct("<Ifffff")

parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--slot-count", type=int, default=2)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
args, _ = parser.parse_known_args()

shm_path = os.path.join("/dev/shm", args.shm_name.lstrip("/"))
fd = os.open(shm_path, os.O_RDONLY)
mm = mmap.mmap(fd, args.shm_size, mmap.MAP_SHARED, mmap.PROT_READ)
os.close(fd)

try:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    stdout.write(b"ARK0")
    stdout.flush()
    while True:
        req = stdin.read(REQ_FMT.size)
        if not req or len(req) < REQ_FMT.size:
            break
        magic, slot_idx, frame_id = REQ_FMT.unpack(req)
        assert magic == b"ARKQ"
        base = slot_idx * args.slot_stride
        hdr = HDR_FMT.unpack_from(mm, base)
        assert hdr[0] == b"ARKV"
        assert hdr[4] == frame_id
        assert hdr[5] == 640 and hdr[6] == 480
        assert hdr[9] == 640 * 480 and hdr[10] == 640 * 480
        stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 14_500_000))
        stdout.write(OBS_FMT.pack(1, 0.92, 2.15, 0.05, 0.6, 1.7))
        stdout.flush()
finally:
    mm.close()
"#,
    )
    .expect("gravar worker IPC binário de teste");

    let cfg = TensorRtYoloV8Config {
        engine_path: fake_engine,
        worker_command: worker_script,
        confidence_threshold: 0.45,
        max_disparity_px: 64,
        gpu_device_id: 0,
        ipc_timeout_ms: 200,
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

#[test]
fn shm_ipc_timeout_falha_fechado_e_limpa_dev_shm() {
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-timeout-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("timeout_test.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine de teste");
    let worker_script = test_dir.join("hanging_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import argparse, sys, time
parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--slot-count", type=int, default=2)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
parser.parse_known_args()
sys.stdout.buffer.write(b"ARK0")
sys.stdout.buffer.flush()
# Lê a requisição e trava propositalmente por 5 segundos para testar timeout.
_ = sys.stdin.buffer.read(16)
time.sleep(5.0)
"#,
    )
    .expect("gravar worker travado");

    let pid_marker = format!("arkhe_vis_{}_", std::process::id());
    {
        let cfg = TensorRtYoloV8Config {
            engine_path: fake_engine,
            worker_command: worker_script,
            ipc_timeout_ms: 80,
            ..TensorRtYoloV8Config::default()
        };
        let pipeline =
            VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg).expect("inicializar backend");
        let clock = MonotonicClock::new();
        let mut cam = StereoCameraCaptureAdapter::new(640, 480, 0.12, 520.0);
        let frame = cam
            .capture_synthetic(&clock, CameraFaultMode::Nominal)
            .expect("captura estéreo");

        let started = std::time::Instant::now();
        let err = pipeline
            .process_frame_checked(&frame, &clock)
            .expect_err("worker travado deve falhar por timeout");
        let elapsed = started.elapsed();
        assert!(
            matches!(err, VisionBackendError::InferenceFailed(_)),
            "esperado InferenceFailed por timeout, obtido: {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "timeout IPC demorou demais: {elapsed:?}"
        );
    }

    // Após Drop do pipeline, nenhum segmento SHM deste processo deve permanecer em /dev/shm.
    if let Ok(entries) = std::fs::read_dir("/dev/shm") {
        let leftovers: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with(&pid_marker))
            .collect();
        assert!(
            leftovers.is_empty(),
            "segmentos /dev/shm vazados após Drop/timeout: {leftovers:?}"
        );
    }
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
fn vision_pipeline_rejeita_hardware_accelerated_false_fail_closed() {
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-nohw-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("nohw_test.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine de teste");
    let worker_script = test_dir.join("nohw_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import argparse, struct, sys
REQ_FMT = struct.Struct("<4sIQ")
RESP_HDR_FMT = struct.Struct("<4sIIIQ")
parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--slot-count", type=int, default=2)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
parser.parse_known_args()
sys.stdout.buffer.write(b"ARK0")
sys.stdout.buffer.flush()
while True:
    req = sys.stdin.buffer.read(REQ_FMT.size)
    if not req or len(req) < REQ_FMT.size:
        break
    # Retorna status=0 mas hw_accel=0 (hardware_accelerated=false).
    sys.stdout.buffer.write(RESP_HDR_FMT.pack(b"ARKR", 0, 0, 0, 5_000_000))
    sys.stdout.buffer.flush()
"#,
    )
    .expect("gravar worker no-hw");

    let cfg = TensorRtYoloV8Config {
        engine_path: fake_engine,
        worker_command: worker_script,
        ipc_timeout_ms: 200,
        ..TensorRtYoloV8Config::default()
    };
    let pipeline = VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg).expect("inicializar backend");
    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(640, 480, 0.12, 520.0);
    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura estéreo");

    let err = pipeline
        .process_frame_checked(&frame, &clock)
        .expect_err("hardware_accelerated=false deve ser rejeitado fail-closed");
    assert!(
        matches!(err, VisionBackendError::HardwareUnavailable(_)),
        "esperado HardwareUnavailable, obtido: {err:?}"
    );
}

#[test]
fn spsc_ring_concorrente_sem_perda_ou_corrupcao() {
    use arkhe_perception::{FusedProprioceptiveState, McuStateRing, FUSED_STATE_WORDS};
    use std::sync::Arc;

    const TOTAL_ITEMS: u64 = 50_000;
    let ring = Arc::new(McuStateRing::<128, FUSED_STATE_WORDS>::new());
    let producer_ring = Arc::clone(&ring);

    let producer = std::thread::spawn(move || {
        for seq in 1..=TOTAL_ITEMS {
            let pkt = FusedProprioceptiveState {
                sequence: seq,
                imu_timestamp_ns: seq * 1_000_000,
                pitch_rad: (seq as f64) * 1e-4,
                roll_rad: -(seq as f64) * 1e-4,
                yaw_rad: 0.0,
                ..FusedProprioceptiveState::default()
            };
            producer_ring.push(&pkt);
        }
    });

    let mut last_seq = 0u64;
    let mut consumed = 0u64;
    loop {
        if let Some(pkt) = ring.pop::<FusedProprioceptiveState>() {
            assert!(
                pkt.sequence > last_seq,
                "sequência fora de ordem no anel SPSC: {} <= {}",
                pkt.sequence,
                last_seq
            );
            assert_eq!(
                pkt.imu_timestamp_ns,
                pkt.sequence * 1_000_000,
                "leitura rasgada detectada no anel SPSC para seq={}",
                pkt.sequence
            );
            assert!(pkt.pitch_rad.is_finite() && pkt.roll_rad.is_finite());
            last_seq = pkt.sequence;
            consumed += 1;
        } else if producer.is_finished() {
            break;
        } else {
            std::thread::yield_now();
        }
    }
    producer.join().expect("producer thread");
    assert!(consumed > 0, "consumidor deve ler pacotes do anel SPSC");
    assert_eq!(
        consumed + ring.overwritten_count(),
        TOTAL_ITEMS,
        "total consumido + sobrescrito deve corresponder exatamente ao total produzido"
    );
}

#[test]
fn ekf_e_fusao_rejeitam_imu_nan_infinito_ou_fora_de_limites_com_flag_imu_invalid() {
    use arkhe_perception::FLAG_IMU_INVALID;

    let clock = MonotonicClock::new();
    let mut imu_adapter = ImuCaptureAdapter::new();
    let mut ekf = ProprioceptiveEkf::new();
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);

    // Passo nominal estabelece estado finito conhecido.
    let nominal_imu = imu_adapter.capture(&clock, [0.1, -0.1, 9.80665], [0.02, -0.01, 0.0]);
    assert!(nominal_imu.is_valid());
    let nominal_state = ekf.step(&nominal_imu, 0.001);
    assert!(nominal_state.pitch_rad.is_finite());

    let bad_samples: [([f64; 3], [f64; 3]); 5] = [
        ([f64::NAN, 0.0, 9.80665], [0.0, 0.0, 0.0]),
        ([0.0, f64::INFINITY, 9.80665], [0.0, 0.0, 0.0]),
        ([0.0, 0.0, 9.80665], [f64::NEG_INFINITY, 0.0, 0.0]),
        ([500.0, 0.0, 9.80665], [0.0, 0.0, 0.0]),
        ([0.0, 0.0, 9.80665], [0.0, 120.0, 0.0]),
    ];

    for (accel, gyro) in bad_samples {
        let bad_imu = imu_adapter.capture(&clock, accel, gyro);
        assert!(
            !bad_imu.is_valid(),
            "ImuSample deve rejeitar amostra inválida"
        );
        let state = ekf.step(&bad_imu, 0.001);
        assert_eq!(
            state.pitch_rad, nominal_state.pitch_rad,
            "estado EKF não pode ser contaminado por amostra IMU inválida"
        );
        assert!(state.pitch_rad.is_finite() && state.roll_rad.is_finite());

        let fused = fuse_proprioceptive_and_vision(
            &bad_imu,
            &state,
            None,
            bad_imu.timing.captured_at_ns,
            bad_imu.timing.captured_at_ns,
            DEFAULT_VISION_STALE_THRESHOLD_NS,
            &validator,
        );
        assert!(fused.imu_invalid(), "FLAG_IMU_INVALID deve estar ativa");
        assert_ne!(fused.flags & FLAG_IMU_INVALID, 0);
    }
}

#[test]
fn visao_assincrona_causal_30hz_aceita_sem_flag_skew_rejected() {
    let clock = MonotonicClock::new();
    let mut imu_adapter = ImuCaptureAdapter::new();
    let mut cam_adapter = StereoCameraCaptureAdapter::new(32, 24, 0.12, 320.0);
    let mut ekf = ProprioceptiveEkf::new();
    let pipeline = VisionPipeline::default();
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);

    let frame = cam_adapter
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura estéreo");
    let mut vision = pipeline.process_frame(&frame, &clock);
    let mut imu = imu_adapter.capture(&clock, [0.0, 0.0, 9.80665], [0.0, 0.0, 0.0]);

    // Visão causal 25 ms mais antiga que IMU (nominal a 30 Hz, período ~33 ms <= 100 ms).
    imu.timing.captured_at_ns = 100_000_000;
    vision.captured_at_ns = 75_000_000;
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
    assert!(
        fused.vision_available(),
        "visão causal de 25 ms deve ser aceita"
    );
    assert!(
        !fused.skew_rejected(),
        "visão causal dentro do limiar não deve acionar FLAG_SKEW_REJECTED"
    );
    assert!(
        !fused.vision_stale(),
        "visão de 25 ms não deve ser marcada obsoleta"
    );
}

#[test]
fn auditoria_hil_orin_executa_ekf_1khz_concorrente_com_worker_shm() {
    use arkhe_perception::audit::{run_conformance_audit_with_options, AuditOptions};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-hil-audit-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("hil_audit.engine");
    std::fs::write(&fake_engine, b"trt-engine-header").expect("gravar engine");
    let worker_script = test_dir.join("fast_hil_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import mmap, os, struct, sys

HDR_FMT = struct.Struct("<4sIIIQHHffIIIIIII")
REQ_FMT = struct.Struct("<4sIQ")
RESP_HDR_FMT = struct.Struct("<4sIIIQ")
OBS_FMT = struct.Struct("<Ifffff")

argv = sys.argv[1:]
kv = {argv[i]: argv[i + 1] for i in range(0, len(argv) - 1, 2)}
shm_name = kv["--shm-name"]
shm_size = int(kv["--shm-size"])
slot_stride = int(kv["--slot-stride"])

shm_path = os.path.join("/dev/shm", shm_name.lstrip("/"))
fd = os.open(shm_path, os.O_RDONLY)
mm = mmap.mmap(fd, shm_size, mmap.MAP_SHARED, mmap.PROT_READ)
os.close(fd)
try:
    sys.stdout.buffer.write(b"ARK0")
    sys.stdout.buffer.flush()
    while True:
        req = sys.stdin.buffer.read(REQ_FMT.size)
        if not req or len(req) < REQ_FMT.size:
            break
        magic, slot_idx, frame_id = REQ_FMT.unpack(req)
        assert magic == b"ARKQ"
        hdr = HDR_FMT.unpack_from(mm, slot_idx * slot_stride)
        assert hdr[0] == b"ARKV" and hdr[4] == frame_id
        sys.stdout.buffer.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 8_000_000))
        sys.stdout.buffer.write(OBS_FMT.pack(0, 0.91, 1.8, 0.0, 0.5, 1.5))
        sys.stdout.buffer.flush()
finally:
    mm.close()
"#,
    )
    .expect("gravar worker HIL");

    let options = AuditOptions {
        hil_orin: true,
        trt_engine_path: Some(fake_engine),
        worker_command: Some(worker_script),
        ..AuditOptions::default()
    };

    let report = run_conformance_audit_with_options(&options);
    assert_eq!(report.pacer_profile, "POSIX_STRICT_RT");
    assert!(
        report.hardware_accelerated,
        "HIL deve reportar hardware_accelerated=true (invariants={:?})",
        report.invariants
    );
    assert_eq!(
        report.overall_status, "PASS",
        "auditoria HIL concorrente deve aprovar todos os invariantes: {:?}",
        report.invariants
    );
    assert_eq!(report.passed_invariants, 6);
}

#[test]
fn auditoria_hil_orin_rejeita_hybrid_spin_non_rt_fail_closed() {
    let invalid_options = AuditOptions {
        hil_orin: true,
        pacer_profile: PacerProfile::HybridSpinNonRt,
        ..AuditOptions::default()
    };

    let err = validate_audit_options(&invalid_options)
        .expect_err("hil_orin com HybridSpinNonRt deve falhar fechado");
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("HYBRID_SPIN_NON_RT"),
        "erro fail-closed inesperado: {err}"
    );

    let try_err = try_run_conformance_audit_with_options(&invalid_options).expect_err(
        "try_run_conformance_audit_with_options deve bloquear hil_orin + HybridSpinNonRt",
    );
    assert!(try_err.contains("FAIL_CLOSED"));

    let report = run_conformance_audit_with_options(&invalid_options);
    assert_eq!(report.pacer_profile, "HYBRID_SPIN_NON_RT");
    assert_eq!(report.overall_status, "FAIL");
    assert_eq!(report.passed_invariants, 0);
    assert!(
        report.invariants.iter().all(|inv| inv.status == "FAIL"),
        "todas as invariantes devem falhar fechadas para combinação proibida"
    );
}

#[test]
fn loop_proprioceptivo_reporta_deadline_overruns_sem_reset_silencioso() {
    use std::sync::atomic::AtomicBool;

    struct SlowTestPacer {
        extra_sleep_ms: u64,
    }

    impl RealTimePacer for SlowTestPacer {
        fn sleep_until_ns(
            &mut self,
            clock: &MonotonicClock,
            deadline_ns: u64,
            _running: &AtomicBool,
        ) -> u64 {
            std::thread::sleep(Duration::from_millis(self.extra_sleep_ms));
            clock.now_ns().saturating_sub(deadline_ns)
        }
    }

    let config = DualTierConfig::default();
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(SlowTestPacer { extra_sleep_ms: 8 }),
    );
    std::thread::sleep(Duration::from_millis(60));
    let metrics = engine.stop();

    assert!(
        metrics.deadline_overruns > 0,
        "estouros de deadline devem ser contabilizados explicitamente em EngineRunMetrics::deadline_overruns (obtido {})",
        metrics.deadline_overruns
    );
}

#[test]
fn imu_frame_source_contrato_amostras_finitas_e_timestamps_monotonicos() {
    use arkhe_perception::{ImuFrameSource, RecordedImuFrameSource};

    let clock = MonotonicClock::new();
    let mut source = RecordedImuFrameSource::from_samples(vec![
        ([0.0, 0.0, 9.80665], [0.0, 0.0, 0.0]),
        ([0.05, -0.02, 9.80665], [0.01, -0.01, 0.002]),
        ([-0.03, 0.04, 9.80665], [-0.005, 0.008, 0.0]),
    ])
    .expect("amostras IMU gravadas válidas");

    let mut prev_ts = 0u64;
    let mut prev_seq = 0u64;
    for _ in 0..32 {
        let sample = source.next_sample(&clock);
        assert!(
            sample.is_valid(),
            "amostra IMU deve ser finita e dentro dos limites físicos"
        );
        assert!(
            sample.timing.captured_at_ns >= prev_ts,
            "timestamp da IMU deve ser monotônico: {} < {}",
            sample.timing.captured_at_ns,
            prev_ts
        );
        assert!(sample.sequence > prev_seq, "sequência da IMU deve avançar");
        prev_ts = sample.timing.captured_at_ns;
        prev_seq = sample.sequence;
    }

    // Rejeita fail-closed amostras não finitas ou fora de limites na construção.
    assert!(RecordedImuFrameSource::from_samples(vec![]).is_err());
    assert!(RecordedImuFrameSource::from_samples(vec![([f64::NAN, 0.0, 9.8], [0.0; 3])]).is_err());
    assert!(
        RecordedImuFrameSource::from_samples(vec![([0.0, 0.0, 9.8], [100.0, 0.0, 0.0])]).is_err()
    );
}

#[test]
fn seam_motor_dual_tier_integra_recorded_imu_frame_source() {
    use arkhe_perception::RecordedImuFrameSource;

    let config = DualTierConfig::default();
    let imu_source = RecordedImuFrameSource::from_samples(vec![
        ([1.2, 0.0, 9.73], [0.0, 0.0, 0.0]),
        ([1.2, 0.0, 9.73], [0.0, 0.0, 0.0]),
    ])
    .expect("amostras IMU gravadas");
    let camera =
        StereoCameraCaptureAdapter::new(config.frame_width, config.frame_height, 0.12, 320.0);
    let engine = DualTierPerceptionEngine::start_with_sources(
        config,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        Box::new(camera),
        Box::new(imu_source),
    );
    std::thread::sleep(Duration::from_millis(120));
    let snapshot = engine
        .latest_fused_snapshot()
        .expect("snapshot fundido disponível na costura com RecordedImuFrameSource");
    assert!(snapshot.proprioceptive.pitch_rad.is_finite());
    assert!(!snapshot.proprioceptive.imu_invalid());
    assert!(
        snapshot.proprioceptive.pitch_rad.abs() > 0.05,
        "EKF deve refletir a inclinação da RecordedImuFrameSource injetada (pitch_rad={})",
        snapshot.proprioceptive.pitch_rad
    );
    let metrics = engine.stop();
    assert!(
        metrics.ekf_cycles >= 80,
        "ciclos EKF insuficientes: {}",
        metrics.ekf_cycles
    );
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
