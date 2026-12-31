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
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// Guardião estático para serializar testes de loop EKF 1 kHz sob `cargo test` paralelo,
/// com recuperação automática de mutex envenenado para não propagar falhas em cascata.
static RT_TEST_LOCK: Mutex<()> = Mutex::new(());

fn acquire_rt_test_guard() -> MutexGuard<'static, ()> {
    RT_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn pc1_rejeita_fusao_quando_skew_excede_limiar_e_emite_telemetria() {
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let fake_engine_bytes = b"trt-engine-header";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine de teste");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);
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
        expected_engine_sha256: Some(fake_engine_sha256),
        worker_command: worker_script,
        confidence_threshold: 0.45,
        max_disparity_px: 64,
        gpu_device_id: 0,
        ipc_timeout_ms: 200,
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
    let started_at = std::time::Instant::now();
    let min_window = started_at + Duration::from_millis(120);
    let deadline = started_at + Duration::from_secs(2);
    let mut vision_snap = None;
    loop {
        if vision_snap.is_none() {
            if let Some(fused) = engine.latest_fused_snapshot() {
                if let Some(snap) = fused.vision {
                    vision_snap = Some(snap);
                }
            }
        }
        let now = std::time::Instant::now();
        if vision_snap.is_some() && now >= min_window {
            break;
        }
        assert!(
            now < deadline,
            "VisionSnapshot não foi publicado pelo backend TensorRT no AtomicSnapshotBus dentro de 2s (falhas={:?})",
            engine.vision_fault_records()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let vision_snap = vision_snap.expect("VisionSnapshot publicado antes do encerramento do loop");
    assert!(vision_snap.camera_online);
    assert_eq!(vision_snap.obstacle_count, 1);
    assert!((vision_snap.nearest_obstacle_distance_m - 2.15).abs() < 1e-2);
    let metrics = engine.stop();
    assert!(metrics.ekf_cycles >= 100);
    assert!(metrics.vision_frames_processed >= 1);
}

#[test]
fn shm_ipc_timeout_falha_fechado_e_limpa_dev_shm() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SHM_TIMEOUT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique_id = SHM_TIMEOUT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let test_dir = std::env::temp_dir().join(format!(
        "arkhe-perception-trt-timeout-test-{}-{unique_id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("timeout_test.engine");
    let fake_engine_bytes = b"trt-engine-header";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine de teste");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);
    let worker_script = test_dir.join("hanging_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import argparse, pathlib, sys, time
parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--slot-count", type=int, default=2)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
args, _ = parser.parse_known_args()
(pathlib.Path(__file__).resolve().parent / "shm_name.txt").write_text(
    args.shm_name, encoding="utf-8"
)
sys.stdout.buffer.write(b"ARK0")
sys.stdout.buffer.flush()
# Lê a requisição e trava propositalmente por 5 segundos para testar timeout.
_ = sys.stdin.buffer.read(16)
time.sleep(5.0)
"#,
    )
    .expect("gravar worker travado");

    {
        let cfg = TensorRtYoloV8Config {
            engine_path: fake_engine,
            expected_engine_sha256: Some(fake_engine_sha256),
            worker_command: worker_script,
            ipc_timeout_ms: 80,
            shm_prefix: "vis_timeout".to_string(),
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

    // Após Drop do pipeline, o segmento SHM exato recebido pelo worker deve usar o prefixo
    // isolado desta instância e ter sido removido de /dev/shm.
    let shm_name_raw = std::fs::read_to_string(test_dir.join("shm_name.txt"))
        .expect("ler shm_name.txt gravado pelo worker antes de ARK0");
    let shm_name = shm_name_raw.trim();
    assert!(
        !shm_name.is_empty(),
        "nome do segmento SHM gravado em shm_name.txt não pode ser vazio"
    );
    let expected_prefix = format!("arkhe_vis_timeout_{}_", std::process::id());
    let shm_leaf = shm_name.trim_start_matches('/');
    assert!(
        shm_leaf.starts_with(&expected_prefix),
        "segmento SHM deve usar o prefixo isolado '{expected_prefix}', obtido: '{shm_name}'"
    );
    let shm_path = std::path::Path::new("/dev/shm").join(shm_leaf);
    assert!(
        !shm_path.exists(),
        "segmento /dev/shm vazado após Drop/timeout: {}",
        shm_path.display()
    );
    let _ = std::fs::remove_dir_all(&test_dir);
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-trt-nohw-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("nohw_test.engine");
    let fake_engine_bytes = b"trt-engine-header";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine de teste");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);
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
        expected_engine_sha256: Some(fake_engine_sha256),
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
fn tensorrt_worker_propaga_expected_engine_sha256_e_falha_fechado_em_divergencia() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{TensorRtYoloV8Config, VisionBackendError};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SHA_PROP_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique_id = SHA_PROP_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let test_dir = std::env::temp_dir().join(format!(
        "arkhe-perception-trt-sha256-prop-{}-{unique_id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("sha256_prop.engine");
    let fake_engine_bytes = b"arkhe-trt-engine-verified-bytes";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine de teste");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);
    let worker_script = test_dir.join("sha256_strict_worker.py");
    std::fs::write(
        &worker_script,
        r#"#!/usr/bin/env python3
import argparse, hashlib, hmac, pathlib, struct, sys

REQ_FMT = struct.Struct("<4sIQ")
RESP_HDR_FMT = struct.Struct("<4sIIIQ")
OBS_FMT = struct.Struct("<Ifffff")

parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--expected-engine-sha256", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
args = parser.parse_args()

actual = hashlib.sha256(pathlib.Path(args.engine).read_bytes()).hexdigest()
if not hmac.compare_digest(actual, args.expected_engine_sha256.strip().lower()):
    sys.stderr.write("FAIL_CLOSED: engine sha256 mismatch\n")
    raise SystemExit(2)

(pathlib.Path(__file__).resolve().parent / "received_sha256.txt").write_text(
    args.expected_engine_sha256, encoding="utf-8"
)
sys.stdout.buffer.write(b"ARK0")
sys.stdout.buffer.flush()
while True:
    req = sys.stdin.buffer.read(REQ_FMT.size)
    if not req or len(req) < REQ_FMT.size:
        break
    sys.stdout.buffer.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 9_000_000))
    sys.stdout.buffer.write(OBS_FMT.pack(1, 0.94, 2.0, 0.0, 0.5, 1.5))
    sys.stdout.buffer.flush()
"#,
    )
    .expect("gravar worker estrito com --expected-engine-sha256");

    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(640, 480, 0.12, 520.0);
    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura estéreo");

    // 1. Caminho nominal: worker recebe --expected-engine-sha256 exato e conclui inferência.
    {
        let cfg = TensorRtYoloV8Config {
            engine_path: fake_engine.clone(),
            expected_engine_sha256: Some(fake_engine_sha256.clone()),
            worker_command: worker_script.clone(),
            ipc_timeout_ms: 500,
            shm_prefix: "vis_sha_ok".to_string(),
            ..TensorRtYoloV8Config::default()
        };
        let pipeline = VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg)
            .expect("inicializar backend com SHA-256 verificado");
        let snap = pipeline
            .process_frame_checked(&frame, &clock)
            .expect("worker deve aceitar --expected-engine-sha256 compatível");
        assert!(snap.camera_online);
        assert_eq!(snap.obstacle_count, 1);
        let received = std::fs::read_to_string(test_dir.join("received_sha256.txt"))
            .expect("ler digest propagado ao worker");
        assert_eq!(received.trim(), fake_engine_sha256);
    }

    // 2. Adulteração TOCTOU após ::new() antes do spawn: worker deve falhar fechado.
    {
        let cfg = TensorRtYoloV8Config {
            engine_path: fake_engine.clone(),
            expected_engine_sha256: Some(fake_engine_sha256),
            worker_command: worker_script,
            ipc_timeout_ms: 500,
            shm_prefix: "vis_sha_tamper".to_string(),
            ..TensorRtYoloV8Config::default()
        };
        let pipeline = VisionPipeline::tensorrt_yolov8_gpu_stereo(cfg)
            .expect("inicializar backend antes da adulteração");
        std::fs::write(&fake_engine, b"tampered-trt-engine-bytes")
            .expect("simular adulteração TOCTOU do .engine");
        let err = pipeline
            .process_frame_checked(&frame, &clock)
            .expect_err("adulteração do .engine antes do boot do worker deve falhar fechado");
        assert!(
            matches!(err, VisionBackendError::HardwareUnavailable(_)),
            "esperado HardwareUnavailable na divergência SHA-256 no boot, obtido: {err:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn compute_file_sha256_hex_rejeita_symlink_e_diretorio_fail_closed() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        compute_file_sha256_hex, sha256_hex, VisionBackendError, MAX_TENSORRT_ENGINE_BYTES,
        SHA256_STREAM_CHUNK_BYTES,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static SHA_HARDEN_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique_id = SHA_HARDEN_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let test_dir = std::env::temp_dir().join(format!(
        "arkhe-perception-sha256-hardening-{}-{unique_id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("criar diretório temporário");

    // 1. Caminho nominal multi-bloco (> SHA256_STREAM_CHUNK_BYTES = 64 KiB): digest deve casar exatamente com sha256_hex.
    assert_eq!(SHA256_STREAM_CHUNK_BYTES, 64 * 1024);
    let regular_file = test_dir.join("valid_multi_chunk.engine");
    let mut payload = Vec::with_capacity(SHA256_STREAM_CHUNK_BYTES * 2 + 137);
    for idx in 0..(SHA256_STREAM_CHUNK_BYTES * 2 + 137) {
        payload.push((idx % 251) as u8);
    }
    std::fs::write(&regular_file, &payload).expect("gravar arquivo regular multi-bloco");
    let expected = sha256_hex(&payload);
    let actual = compute_file_sha256_hex(&regular_file)
        .expect("arquivo regular válido deve calcular SHA-256");
    assert_eq!(actual, expected);

    // 2. Diretório deve ser rejeitado fail-closed (`!metadata.is_file()`).
    let sub_dir = test_dir.join("dir_engine");
    std::fs::create_dir_all(&sub_dir).expect("criar subdiretório");
    let dir_err = compute_file_sha256_hex(&sub_dir)
        .expect_err("diretório deve ser rejeitado fail-closed em compute_file_sha256_hex");
    assert!(
        matches!(dir_err, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED")),
        "esperado HardwareUnavailable com FAIL_CLOSED para diretório, obtido: {dir_err:?}"
    );

    // 3. Symlink apontando para arquivo regular válido deve ser rejeitado fail-closed (`O_NOFOLLOW`).
    #[cfg(unix)]
    {
        let symlink_path = test_dir.join("symlink_to_valid.engine");
        std::os::unix::fs::symlink(&regular_file, &symlink_path).expect("criar symlink de teste");
        let sym_err = compute_file_sha256_hex(&symlink_path)
            .expect_err("symlink deve ser rejeitado fail-closed por O_NOFOLLOW");
        assert!(
            matches!(sym_err, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED")),
            "esperado HardwareUnavailable com FAIL_CLOSED para symlink, obtido: {sym_err:?}"
        );
    }

    // 4. Arquivo acima de MAX_TENSORRT_ENGINE_BYTES deve ser rejeitado fail-closed (usando arquivo esparso).
    let oversized_path = test_dir.join("oversized_sparse.engine");
    let oversized_file =
        std::fs::File::create(&oversized_path).expect("criar arquivo esparso acima do teto");
    oversized_file
        .set_len(MAX_TENSORRT_ENGINE_BYTES + 1)
        .expect("ajustar tamanho lógico acima de MAX_TENSORRT_ENGINE_BYTES");
    drop(oversized_file);
    let oversized_err = compute_file_sha256_hex(&oversized_path)
        .expect_err("arquivo acima de MAX_TENSORRT_ENGINE_BYTES deve falhar fechado");
    assert!(
        matches!(oversized_err, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED")),
        "esperado HardwareUnavailable com FAIL_CLOSED para arquivo acima do teto, obtido: {oversized_err:?}"
    );

    let _ = std::fs::remove_dir_all(&test_dir);
}

#[cfg(feature = "real-vision")]
#[test]
fn onnx_backend_rejeita_symlink_fail_closed() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::OnnxYolov8StereoBackend;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NOFOLLOW_ONNX_COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique_id = NOFOLLOW_ONNX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let test_dir = std::env::temp_dir().join(format!(
        "arkhe-perception-onnx-nofollow-{}-{unique_id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&test_dir).expect("criar diretório temporário");

    let target_onnx = test_dir.join("target_model.onnx");
    std::fs::write(&target_onnx, b"not-a-valid-onnx-payload").expect("gravar alvo ONNX");

    // Diretório deve ser rejeitado fail-closed antes do parser ONNX.
    let dir_err = OnnxYolov8StereoBackend::from_onnx_path(&test_dir)
        .expect_err("diretório deve ser rejeitado fail-closed em from_onnx_path");
    assert!(
        dir_err.contains("FAIL_CLOSED"),
        "esperado erro FAIL_CLOSED para diretório ONNX, obtido: {dir_err}"
    );

    // Symlink deve ser rejeitado fail-closed via O_NOFOLLOW antes da leitura.
    #[cfg(unix)]
    {
        let symlink_onnx = test_dir.join("linked_model.onnx");
        std::os::unix::fs::symlink(&target_onnx, &symlink_onnx)
            .expect("criar symlink ONNX de teste");
        let sym_err = OnnxYolov8StereoBackend::from_onnx_path(&symlink_onnx)
            .expect_err("symlink deve ser rejeitado fail-closed em from_onnx_path");
        assert!(
            sym_err.contains("FAIL_CLOSED"),
            "esperado erro FAIL_CLOSED para symlink ONNX, obtido: {sym_err}"
        );
    }
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn spsc_ring_concorrente_sem_perda_ou_corrupcao() {
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::audit::{run_conformance_audit_with_options, AuditOptions};

    let test_dir = PathBuf::from("/tmp/arkhe-perception-hil-audit-test");
    std::fs::create_dir_all(&test_dir).expect("criar dir temporário");
    let fake_engine = test_dir.join("hil_audit.engine");
    let fake_engine_bytes = b"trt-engine-header";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);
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
        trt_engine_sha256: Some(fake_engine_sha256),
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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
    let _rt_guard = acquire_rt_test_guard();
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

mod perception_acal_ablation {
    use arkhe_metacognition::{
        BaselineCalibrationConfig, BaselineCalibrationError, BroadcastEvent,
        BroadcastToMetacognition, MetacognitiveGate, NoiseThresholdBaselineReport,
        TauEpistemicStatus, CANONICAL_BASELINE_SEEDS, MIN_BASELINE_SEEDS, NOISE_THRESHOLD,
    };
    use arkhe_perception::audit::{
        percentile_ms, PerceptionAnomalySample, PerceptionBridgeObservation,
        PerceptionLesionOutcome, PerceptionMetacognitiveBridge,
    };
    use arkhe_perception::{
        fuse_proprioceptive_and_vision, CalibratedStereoDatasetReader, CameraFaultMode,
        DualTierConfig, DualTierPerceptionEngine, HybridSpinPacer, ImuFrameSource, MonotonicClock,
        Obstacle, ProprioceptiveEkf, RecordedImuFrameSource, StereoCalibration, StereoFrame,
        TemporalAlignmentValidator, VerificationMode, VisionBackend, VisionBackendError,
        VisionInferenceOutput, VisionPipeline, DEFAULT_MAX_SKEW_NS,
        DEFAULT_VISION_STALE_THRESHOLD_NS,
    };
    use serde::{Deserialize, Serialize};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Adaptador que conecta [`PerceptionAnomalySample`] ao contrato ablatável
    /// [`BroadcastToMetacognition`] do [`MetacognitiveGate`].
    struct MetacognitiveGatePerceptionBridge {
        gate: MetacognitiveGate,
    }

    impl MetacognitiveGatePerceptionBridge {
        fn new() -> Self {
            Self {
                gate: MetacognitiveGate::default(),
            }
        }
    }

    impl PerceptionMetacognitiveBridge for MetacognitiveGatePerceptionBridge {
        fn observe_anomaly(
            &mut self,
            sample: &PerceptionAnomalySample,
        ) -> Option<PerceptionBridgeObservation> {
            let event = BroadcastEvent {
                broadcast_id: sample.sample_digest,
                source_module: sample.source_module.clone(),
                salience_bps: sample.salience_bps,
                noise_level: sample.sensory_noise_level,
                evidence_refs: vec![sample.sample_digest],
            };
            let marker = self.gate.on_broadcast(&event)?;
            Some(PerceptionBridgeObservation {
                sample_digest: marker.broadcast_id,
                attended: marker.attended,
                calibrated_confidence_bps: marker.calibrated_confidence_bps,
                effective_noise: marker.effective_noise,
                noise_threshold: marker.noise_threshold,
                exceeds_noise_threshold: marker.exceeds_noise_threshold,
                anomaly_detected: marker.exceeds_noise_threshold
                    || sample.skew_rejected
                    || sample.imu_invalid,
            })
        }

        fn lesion_metacognition(&mut self) -> PerceptionLesionOutcome {
            let report = BroadcastToMetacognition::lesion_metacognition(&mut self.gate);
            PerceptionLesionOutcome {
                applied: report.applied,
                previous_active: report.previous_active,
                active_now: report.active_now,
            }
        }

        fn is_metacognition_active(&self) -> bool {
            self.gate.attended_status().metacognition_active
        }
    }

    /// Controle negativo (ponte no-op): `lesion_metacognition()` não altera o
    /// ruído efetivo, devendo acionar falsificação fail-closed.
    #[derive(Default)]
    struct DecoupledNoOpPerceptionBridge;

    impl PerceptionMetacognitiveBridge for DecoupledNoOpPerceptionBridge {
        fn observe_anomaly(
            &mut self,
            sample: &PerceptionAnomalySample,
        ) -> Option<PerceptionBridgeObservation> {
            Some(PerceptionBridgeObservation {
                sample_digest: sample.sample_digest,
                attended: true,
                calibrated_confidence_bps: Some(sample.salience_bps),
                effective_noise: sample.sensory_noise_level,
                noise_threshold: NOISE_THRESHOLD,
                exceeds_noise_threshold: sample.sensory_noise_level > NOISE_THRESHOLD,
                anomaly_detected: sample.skew_rejected || sample.imu_invalid,
            })
        }

        fn lesion_metacognition(&mut self) -> PerceptionLesionOutcome {
            PerceptionLesionOutcome {
                applied: false,
                previous_active: false,
                active_now: false,
            }
        }

        fn is_metacognition_active(&self) -> bool {
            false
        }
    }

    /// Backend de replay determinístico sobre quadros estéreo gravados calibrado
    /// para operar dentro do orçamento nominal de visão (`14–25 ms`).
    struct RecordedVisionReplayBackend {
        frames_seen: AtomicU64,
        base_latency_ms: u64,
    }

    impl RecordedVisionReplayBackend {
        fn new(base_latency_ms: u64) -> Self {
            Self {
                frames_seen: AtomicU64::new(0),
                base_latency_ms,
            }
        }
    }

    impl VisionBackend for RecordedVisionReplayBackend {
        fn backend_name(&self) -> &'static str {
            "recorded-stereo-replay-14-25ms"
        }

        fn is_hardware_accelerated(&self) -> bool {
            false
        }

        fn verification_mode(&self) -> VerificationMode {
            VerificationMode::SyntheticStub
        }

        fn infer(&self, frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
            let idx = self.frames_seen.fetch_add(1, Ordering::Relaxed);
            // Cadência determinística de 16–18 ms (folga segura dentro da janela 14–25 ms).
            let latency_ms = self.base_latency_ms + (idx % 3);
            std::thread::sleep(Duration::from_millis(latency_ms));

            // Projeção determinística simples a partir dos bytes gravados do par estéreo.
            let sample_diff = frame
                .left_luma
                .iter()
                .zip(frame.right_luma.iter())
                .take(64)
                .map(|(&l, &r)| l.abs_diff(r) as f32)
                .sum::<f32>()
                / 64.0;
            let distance_m = (2.2 + (sample_diff * 0.01)).clamp(0.5, 10.0);

            Ok(VisionInferenceOutput {
                obstacles: vec![Obstacle {
                    class_id: 1,
                    confidence: 0.91,
                    distance_m,
                    bearing_rad: 0.04,
                    width_m: 0.55,
                    height_m: 1.65,
                }],
                hardware_accelerated: false,
            })
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct RegimeBudgetSummary {
        regime: String,
        ekf_cycles: u64,
        ekf_effective_hz: f64,
        ekf_p99_ms: f64,
        vision_frames_processed: u64,
        vision_p50_ms: f64,
        vision_p95_ms: f64,
        mcu_packets_consumed: u64,
        skew_rejections_observed: u64,
        threshold_exceeded_count: usize,
        calibrated_confidence_count: usize,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct PerceptionAcalAblationReport {
        schema_version: String,
        tau_status: String,
        epistemic_note: String,
        seed_count: usize,
        welch_t_statistic: f64,
        welch_df: f64,
        p_value_upper_bound: f64,
        non_overlapping_margin: f64,
        derived_threshold: f64,
        falsification_passed: bool,
        coupled_regime: RegimeBudgetSummary,
        lesioned_regime: RegimeBudgetSummary,
    }

    fn build_recorded_stereo_reader() -> CalibratedStereoDatasetReader {
        let cal = StereoCalibration {
            width: 64,
            height: 48,
            baseline_m: 0.12,
            focal_px: 320.0,
            cx_px: 32.0,
            cy_px: 24.0,
            rectified: true,
        };
        let frame_len = usize::from(cal.width) * usize::from(cal.height);
        let frames = (0..8u8)
            .map(|idx| {
                let left = vec![110u8.wrapping_add(idx * 4); frame_len];
                let right = vec![106u8.wrapping_add(idx * 4); frame_len];
                (left, right)
            })
            .collect();
        CalibratedStereoDatasetReader::from_in_memory(cal, frames)
            .expect("dataset estéreo gravado válido")
    }

    fn run_dual_tier_regime_replay(
        regime_name: &str,
        lesion_metacognition: bool,
        config: &BaselineCalibrationConfig,
    ) -> (Vec<f64>, RegimeBudgetSummary) {
        let dual_cfg = DualTierConfig {
            vision_period_ms: 5,
            frame_width: 64,
            frame_height: 48,
            ..DualTierConfig::default()
        };
        let pipeline =
            VisionPipeline::with_backend(Box::new(RecordedVisionReplayBackend::new(16)), 0.45, 32);
        let engine = DualTierPerceptionEngine::start_with_pacer(
            dual_cfg,
            CameraFaultMode::Nominal,
            pipeline,
            Box::new(build_recorded_stereo_reader()),
            Box::new(RecordedImuFrameSource::calibrated_nominal()),
            Box::new(HybridSpinPacer),
        );

        // Executa o motor dual-tier concorrente durante a coleta das 32 seeds determinísticas.
        let started = std::time::Instant::now();
        let mut mcu_packets_consumed = 0u64;
        let clock = MonotonicClock::new();
        let mut recorded_imu = RecordedImuFrameSource::calibrated_nominal();
        let mut ekf_probe = ProprioceptiveEkf::new();
        let skew_validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);

        let mut effective_noise_samples = Vec::with_capacity(config.seed_count);
        let mut threshold_exceeded_count = 0usize;
        let mut calibrated_confidence_count = 0usize;

        for seed_idx in 0..config.seed_count {
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let imu_sample = recorded_imu.next_sample(&clock);
            assert!(imu_sample.is_valid());
            let ekf_state = ekf_probe.step(&imu_sample, 0.001);

            // Validação determinística de skew sobre carimbos gravados: seeds pares recebem
            // skew dentro do limiar (2 ms) e seeds ímpares recebem skew excedente (7 ms > 5 ms).
            let injected_skew_ns = if seed_idx % 2 == 0 {
                2_000_000
            } else {
                DEFAULT_MAX_SKEW_NS + 2_000_000
            };
            let skew_rejected = skew_validator
                .validate_pair(100_000_000, 100_000_000 + injected_skew_ns)
                .is_err();
            assert_eq!(
                skew_rejected,
                seed_idx % 2 == 1,
                "validador de skew deve rejeitar estritamente acima de DEFAULT_MAX_SKEW_NS"
            );

            let fused_probe = fuse_proprioceptive_and_vision(
                &imu_sample,
                &ekf_state,
                None,
                imu_sample.timing.captured_at_ns,
                imu_sample.timing.captured_at_ns,
                DEFAULT_VISION_STALE_THRESHOLD_NS,
                &skew_validator,
            );

            let mut bridge = MetacognitiveGatePerceptionBridge::new();
            let warmup_sample = PerceptionAnomalySample::from_recorded_replay(
                seed,
                "arkhe-perception/audit",
                2_000_000,
                false,
                fused_probe.imu_invalid(),
                fused_probe.vision_stale(),
                config.nominal_noise,
                config.salience_bps,
                1_000.0,
                17.0,
            );
            let warmup_obs = bridge
                .observe_anomaly(&warmup_sample)
                .expect("aquecimento deve emitir observação metacognitiva");
            assert!(warmup_obs.attended);
            assert!(bridge.is_metacognition_active());

            if lesion_metacognition {
                let lesion = bridge.lesion_metacognition();
                assert!(
                    lesion.applied && lesion.previous_active && !lesion.active_now,
                    "seed {seed_idx}: lesion_metacognition() deve desativar efetivamente o monitor"
                );
                assert!(!bridge.is_metacognition_active());
            }

            let probe_sample = PerceptionAnomalySample::from_recorded_replay(
                seed,
                "arkhe-perception/audit",
                injected_skew_ns,
                skew_rejected,
                fused_probe.imu_invalid(),
                fused_probe.vision_stale(),
                perturbed_noise,
                salience_bps,
                1_000.0,
                17.0,
            );
            let obs = bridge
                .observe_anomaly(&probe_sample)
                .expect("sonda sensorial deve emitir observação");
            assert_eq!(obs.sample_digest, probe_sample.sample_digest);
            assert!(obs.attended);

            if obs.exceeds_noise_threshold {
                threshold_exceeded_count += 1;
            }
            if obs.calibrated_confidence_bps.is_some() {
                calibrated_confidence_count += 1;
            }
            if lesion_metacognition {
                assert!(
                    obs.calibrated_confidence_bps.is_none(),
                    "seed {seed_idx}: regime lesionado não pode emitir confiança calibrada"
                );
                assert!(
                    obs.exceeds_noise_threshold && obs.effective_noise > NOISE_THRESHOLD,
                    "seed {seed_idx}: regime lesionado ({}) deve cruzar NOISE_THRESHOLD ({NOISE_THRESHOLD})",
                    obs.effective_noise
                );
                assert!(obs.anomaly_detected);
            } else {
                assert!(
                    obs.calibrated_confidence_bps.is_some(),
                    "seed {seed_idx}: regime acoplado deve emitir confiança calibrada"
                );
                assert!(
                    !obs.exceeds_noise_threshold && obs.effective_noise < NOISE_THRESHOLD,
                    "seed {seed_idx}: regime acoplado ({}) deve permanecer abaixo de NOISE_THRESHOLD ({NOISE_THRESHOLD})",
                    obs.effective_noise
                );
            }

            effective_noise_samples.push(obs.effective_noise);

            while engine.pop_mcu_state().is_some() {
                mcu_packets_consumed += 1;
            }
        }

        // Garante janela mínima de 240 ms para acumular amostras estáveis de 1 kHz e 14–25 ms.
        let min_window = Duration::from_millis(240);
        while started.elapsed() < min_window {
            while engine.pop_mcu_state().is_some() {
                mcu_packets_consumed += 1;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        while engine.pop_mcu_state().is_some() {
            mcu_packets_consumed += 1;
        }

        let metrics = engine.stop();
        let ekf_p99_ms = percentile_ms(&metrics.proprioceptive_cycle_ns, 0.99);
        let vision_p50_ms = percentile_ms(&metrics.vision_pipeline_ns, 0.50);
        let vision_p95_ms = percentile_ms(&metrics.vision_pipeline_ns, 0.95);

        let summary = RegimeBudgetSummary {
            regime: regime_name.to_string(),
            ekf_cycles: metrics.ekf_cycles,
            ekf_effective_hz: metrics.ekf_effective_hz,
            ekf_p99_ms,
            vision_frames_processed: metrics.vision_frames_processed,
            vision_p50_ms,
            vision_p95_ms,
            mcu_packets_consumed,
            skew_rejections_observed: skew_validator.rejected_count(),
            threshold_exceeded_count,
            calibrated_confidence_count,
        };

        (effective_noise_samples, summary)
    }

    #[test]
    fn ekf_1khz_and_vision_25ms_preserve_budget_under_metacognitive_lesion() {
        let _rt_guard = super::acquire_rt_test_guard();
        let config = BaselineCalibrationConfig::canonical();
        assert_eq!(config.seed_count, CANONICAL_BASELINE_SEEDS);
        assert!(config.seed_count >= MIN_BASELINE_SEEDS);

        let (coupled_samples, coupled_summary) =
            run_dual_tier_regime_replay("coupled", false, &config);
        let (lesioned_samples, lesioned_summary) =
            run_dual_tier_regime_replay("lesioned_metacognition", true, &config);

        // 1. Validação dos orçamentos de tempo real em AMBOS os regimes (1 kHz / <= 1 ms e 14–25 ms).
        for summary in [&coupled_summary, &lesioned_summary] {
            assert!(
                summary.ekf_effective_hz >= 990.0,
                "regime {}: taxa efetiva do loop EKF degradou abaixo de 990 Hz: {:.2} Hz",
                summary.regime,
                summary.ekf_effective_hz
            );
            assert!(
                summary.ekf_p99_ms <= 1.0,
                "regime {}: latência p99 do loop EKF excedeu 1.0 ms: {:.4} ms",
                summary.regime,
                summary.ekf_p99_ms
            );
            assert!(
                summary.vision_frames_processed >= 5,
                "regime {}: quadros de visão insuficientes para estatística: {}",
                summary.regime,
                summary.vision_frames_processed
            );
            assert!(
                (14.0..=25.0).contains(&summary.vision_p50_ms),
                "regime {}: latência p50 de visão fora da janela 14–25 ms: {:.3} ms",
                summary.regime,
                summary.vision_p50_ms
            );
            assert!(
                (14.0..=25.0).contains(&summary.vision_p95_ms),
                "regime {}: latência p95 de visão fora da janela 14–25 ms: {:.3} ms",
                summary.regime,
                summary.vision_p95_ms
            );
            assert!(
                summary.mcu_packets_consumed >= 100,
                "regime {}: entrega contínua ao MCU insuficiente: {}",
                summary.regime,
                summary.mcu_packets_consumed
            );
            assert_eq!(
                summary.skew_rejections_observed,
                (config.seed_count / 2) as u64,
                "regime {}: rejeições determinísticas de skew divergiram",
                summary.regime
            );
        }

        // 2. Separação estatística Welch p < 0.05 (n = 32) via NoiseThresholdBaselineReport::from_paired_samples.
        let baseline_report = NoiseThresholdBaselineReport::from_paired_samples(
            &coupled_samples,
            &lesioned_samples,
            &config.criteria,
        )
        .expect("ablação ACAL pareada deve atingir separação estatística Welch p < 0.05");

        assert_eq!(baseline_report.seed_count, CANONICAL_BASELINE_SEEDS);
        assert!(baseline_report.falsification_passed);
        assert!(
            baseline_report.p_value_upper_bound < 0.05,
            "esperado Welch p < 0.05, obtido p_upper={}",
            baseline_report.p_value_upper_bound
        );
        assert!(
            baseline_report.non_overlapping_margin > 0.0,
            "margem não-sobreposta deve ser estritamente positiva: {}",
            baseline_report.non_overlapping_margin
        );
        assert_eq!(
            baseline_report.tau_status,
            TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
            "replay gravado deve permanecer estritamente classificado como DERIVADO"
        );
        assert_eq!(baseline_report.tau_status.as_tau_label(), "DERIVADO");

        // 3. Emissão de relatório JSON auditável respeitando estritamente a disciplina τ.
        let ablation_report = PerceptionAcalAblationReport {
            schema_version: "arkhe-perception-acal-ablation/v1".into(),
            tau_status: baseline_report.tau_status.as_tau_label().into(),
            epistemic_note: "Evidência derivada de replay offline sobre quadros IMU/visão gravados; não representa validação em hardware físico.".into(),
            seed_count: baseline_report.seed_count,
            welch_t_statistic: baseline_report.welch_t_statistic,
            welch_df: baseline_report.welch_df,
            p_value_upper_bound: baseline_report.p_value_upper_bound,
            non_overlapping_margin: baseline_report.non_overlapping_margin,
            derived_threshold: baseline_report.derived_threshold,
            falsification_passed: baseline_report.falsification_passed,
            coupled_regime: coupled_summary,
            lesioned_regime: lesioned_summary,
        };

        let out_dir = PathBuf::from("/tmp/arkhe-perception-acal-ablation");
        std::fs::create_dir_all(&out_dir).expect("criar diretório do relatório ACAL");
        let report_path = out_dir.join("perception_acal_ablation_report.json");
        let serialized = serde_json::to_string_pretty(&ablation_report)
            .expect("serialização do relatório JSON de ablação ACAL");
        std::fs::write(&report_path, format!("{serialized}\n"))
            .expect("gravação do relatório JSON de ablação ACAL");

        let parsed: serde_json::Value =
            serde_json::from_str(&serialized).expect("JSON de ablação deve ser válido");
        assert_eq!(parsed["tau_status"], "DERIVADO");
        assert_ne!(parsed["tau_status"], "CONFIRMADO");
        assert!(!serialized.contains("CONFIRMADO"));
        assert_eq!(parsed["seed_count"], CANONICAL_BASELINE_SEEDS);
        assert_eq!(parsed["falsification_passed"], true);

        // 4. Controle negativo (fail-closed): ponte no-op sem separação sob lesion_metacognition().
        let mut noop_coupled = Vec::with_capacity(config.seed_count);
        let mut noop_lesioned = Vec::with_capacity(config.seed_count);
        for seed_idx in 0..config.seed_count {
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let sample = PerceptionAnomalySample::from_recorded_replay(
                seed,
                "arkhe-perception/audit",
                2_000_000,
                false,
                false,
                false,
                perturbed_noise,
                salience_bps,
                1_000.0,
                17.0,
            );
            let mut a = DecoupledNoOpPerceptionBridge;
            let mut b = DecoupledNoOpPerceptionBridge;
            let lesion = b.lesion_metacognition();
            assert!(!lesion.applied);
            noop_coupled.push(a.observe_anomaly(&sample).expect("no-op").effective_noise);
            noop_lesioned.push(b.observe_anomaly(&sample).expect("no-op").effective_noise);
        }
        let noop_result = NoiseThresholdBaselineReport::from_paired_samples(
            &noop_coupled,
            &noop_lesioned,
            &config.criteria,
        );
        assert!(
            matches!(
                noop_result,
                Err(BaselineCalibrationError::FalsificationTriggered(_))
            ),
            "ponte no-op sem separação sob lesion_metacognition() deve falhar fechada"
        );

        // 5. Controle negativo (fail-closed): número insuficiente de seeds (n < 20).
        let short_result = NoiseThresholdBaselineReport::from_paired_samples(
            &coupled_samples[..MIN_BASELINE_SEEDS - 1],
            &lesioned_samples[..MIN_BASELINE_SEEDS - 1],
            &config.criteria,
        );
        assert!(
            matches!(
                short_result,
                Err(BaselineCalibrationError::InsufficientSeeds { .. })
            ),
            "amostra com n < 20 seeds deve falhar fechada com InsufficientSeeds"
        );
    }
}

#[test]
fn stereo_dataset_manifest_rejeita_campos_desconhecidos_e_chaves_duplicadas_fail_closed() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::CalibratedStereoDatasetReader;

    let base_dir = std::env::temp_dir().join(format!(
        "arkhe-perception-strict-manifest-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).expect("criar diretório temporário de dataset");

    // Cria um par estéreo 2x2 válido (4 bytes cada) para que apenas o contrato JSON decida o resultado.
    std::fs::write(base_dir.join("left.raw"), [16u8; 4]).expect("gravar left.raw");
    std::fs::write(base_dir.join("right.raw"), [16u8; 4]).expect("gravar right.raw");

    // Controle positivo: manifesto estrito válido carrega normalmente.
    let valid_manifest = r#"{
        "calibration": {
            "width": 2,
            "height": 2,
            "baseline_m": 0.12,
            "focal_px": 525.0,
            "cx_px": 1.0,
            "cy_px": 1.0,
            "rectified": true
        },
        "frames": [
            { "left_path": "left.raw", "right_path": "right.raw" }
        ]
    }"#;
    std::fs::write(base_dir.join("dataset_manifest.json"), valid_manifest)
        .expect("gravar manifesto válido");
    let reader = CalibratedStereoDatasetReader::from_directory(&base_dir)
        .expect("manifesto estéreo válido deve carregar");
    assert_eq!(reader.frame_count(), 1);

    // Vetores negativos: campos desconhecidos em StereoDatasetManifest, StereoCalibration
    // e StereoDatasetFrameEntry, além de chaves JSON duplicadas na raiz e aninhadas.
    let negative_vectors: &[(&str, &str, &str)] = &[
        (
            "manifest-unknown-field",
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
                "frames": [{"left_path":"left.raw","right_path":"right.raw"}],
                "unexpected_root": true
            }"#,
            "unknown field",
        ),
        (
            "calibration-unknown-field",
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true,"spoof_gain":9.9},
                "frames": [{"left_path":"left.raw","right_path":"right.raw"}]
            }"#,
            "unknown field",
        ),
        (
            "frame-entry-unknown-field",
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
                "frames": [{"left_path":"left.raw","right_path":"right.raw","injected":"x"}]
            }"#,
            "unknown field",
        ),
        (
            "calibration-duplicate-key",
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"baseline_m":0.99,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
                "frames": [{"left_path":"left.raw","right_path":"right.raw"}]
            }"#,
            "chave JSON duplicada",
        ),
        (
            "frame-entry-duplicate-key",
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
                "frames": [{"left_path":"left.raw","left_path":"right.raw","right_path":"right.raw"}]
            }"#,
            "chave JSON duplicada",
        ),
    ];

    for (case_name, manifest_json, expected_err_fragment) in negative_vectors {
        std::fs::write(base_dir.join("dataset_manifest.json"), manifest_json)
            .expect("gravar manifesto negativo");
        let err = CalibratedStereoDatasetReader::from_directory(&base_dir).expect_err(&format!(
            "caso {case_name} deve falhar fechado ao carregar dataset_manifest.json"
        ));
        assert!(
            err.to_string().contains(expected_err_fragment),
            "caso {case_name} deve conter '{expected_err_fragment}', obtido: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn consumidor_fusao_sensorial_deterministica_imu_encoder_depth_preserva_psd() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        is_symmetric_psd, CaptureTiming, DepthCloudSample, DeterministicSensorFusionEkf, ImuSample,
        JointEncoderSample, SensorFreshnessPolicy, SensorFusionFilter,
    };

    let policy = SensorFreshnessPolicy::default();
    let mut ekf_a = DeterministicSensorFusionEkf::try_new(policy).expect("política padrão válida");
    let mut ekf_b = DeterministicSensorFusionEkf::try_new(policy).expect("política padrão válida");

    let initial = ekf_a.state();
    assert!(is_symmetric_psd(&initial.covariance, 1e-12));

    let imu_frames = [
        ImuSample {
            sequence: 1,
            accel_mps2: [0.4, 0.0, 9.80665],
            gyro_radps: [0.0, 0.0, 0.05],
            timing: CaptureTiming {
                captured_at_ns: 1_000_000_000,
                stamped_at_ns: 1_000_001_000,
                capture_to_timestamp_ns: 1_000,
            },
        },
        ImuSample {
            sequence: 2,
            accel_mps2: [0.4, 0.0, 9.80665],
            gyro_radps: [0.0, 0.0, 0.05],
            timing: CaptureTiming {
                captured_at_ns: 1_010_000_000,
                stamped_at_ns: 1_010_001_000,
                capture_to_timestamp_ns: 1_000,
            },
        },
    ];

    let encoder_frame = JointEncoderSample {
        sequence: 1,
        timing: CaptureTiming {
            captured_at_ns: 1_012_000_000,
            stamped_at_ns: 1_012_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        joint_positions_rad: vec![0.1, -0.2, 0.35, -0.15],
        joint_velocities_radps: vec![0.5, 0.4, -0.3, 0.2],
        odometry_velocity_mps: [1.2, 0.05, 0.0],
        measurement_variance: 1e-3,
    };

    let depth_frame = DepthCloudSample {
        sequence: 1,
        timing: CaptureTiming {
            captured_at_ns: 1_015_000_000,
            stamped_at_ns: 1_015_002_000,
            capture_to_timestamp_ns: 2_000,
        },
        points: vec![[1.5, 0.2, 0.4], [2.1, -0.5, 0.3], [3.0, 0.0, 0.8]],
        pose_observation_m: [0.85, 0.02, 0.0],
        yaw_observation_rad: Some(0.12),
        position_variance_m2: 2e-3,
        min_valid_points: 3,
    };

    let mut state_a = ekf_a
        .ingest_imu(&imu_frames[0], 1_000_500_000)
        .expect("primeiro IMU válido");
    let mut state_b = ekf_b
        .ingest_imu(&imu_frames[0], 1_000_500_000)
        .expect("primeiro IMU válido");
    assert_eq!(state_a, state_b);
    assert!(is_symmetric_psd(&state_a.covariance, 1e-12));

    state_a = ekf_a
        .ingest_imu(&imu_frames[1], 1_010_500_000)
        .expect("segundo IMU válido");
    state_b = ekf_b
        .ingest_imu(&imu_frames[1], 1_010_500_000)
        .expect("segundo IMU válido");
    assert_eq!(state_a, state_b);
    let trace_before_encoder = state_a.covariance_trace;

    state_a = ekf_a
        .ingest_joint_encoder(&encoder_frame, 1_013_000_000)
        .expect("encoder articular válido");
    state_b = ekf_b
        .ingest_joint_encoder(&encoder_frame, 1_013_000_000)
        .expect("encoder articular válido");
    assert_eq!(state_a, state_b);
    assert!(
        state_a.covariance_trace < trace_before_encoder,
        "atualização de encoder articular deve reduzir incerteza da velocidade"
    );
    assert!(
        state_a.velocity_mps[0] > 0.9,
        "velocidade fundida deve convergir para a odometria articular (obtido {})",
        state_a.velocity_mps[0]
    );
    let trace_before_depth = state_a.covariance_trace;

    state_a = ekf_a
        .ingest_depth_cloud(&depth_frame, 1_020_000_000)
        .expect("nuvem Depth/LiDAR válida");
    state_b = ekf_b
        .ingest_depth_cloud(&depth_frame, 1_020_000_000)
        .expect("nuvem Depth/LiDAR válida");

    // Determinismo bit-a-bit entre duas instâncias independentes.
    assert_eq!(state_a, state_b);
    assert_eq!(state_a.state_digest, state_b.state_digest);
    assert_eq!(state_a.imu_updates, 2);
    assert_eq!(state_a.encoder_updates, 1);
    assert_eq!(state_a.depth_updates, 1);
    assert_eq!(state_a.rejected_frames, 0);
    assert!(
        state_a.covariance_trace < trace_before_depth,
        "atualização de nuvem Depth/LiDAR deve reduzir incerteza de pose"
    );
    assert!(
        (state_a.position_m[0] - 0.85).abs() < 0.05,
        "posição X fundida deve convergir para observação Depth/LiDAR (obtido {})",
        state_a.position_m[0]
    );
    assert!(
        is_symmetric_psd(&state_a.covariance, 1e-12),
        "covariância 9x9 deve permanecer estritamente simétrica positiva semidefinida"
    );
}

#[test]
fn consumidor_fusao_rejeita_fail_closed_regressivo_atrasado_corrompido_e_dimensao_invalida() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CaptureTiming, DepthCloudSample, DeterministicSensorFusionEkf, ImuSample,
        JointEncoderSample, SensorFreshnessPolicy, SensorFusionError, SensorFusionFilter,
        SensorModality,
    };

    // Política inválida deve falhar fechado na construção.
    let bad_policy = SensorFreshnessPolicy {
        imu_max_age_ns: 0,
        ..SensorFreshnessPolicy::default()
    };
    assert!(matches!(
        DeterministicSensorFusionEkf::try_new(bad_policy),
        Err(SensorFusionError::InvalidPolicy(_))
    ));

    let mut ekf = DeterministicSensorFusionEkf::default();
    let baseline_imu = ImuSample {
        sequence: 1,
        accel_mps2: [0.0, 0.0, 9.80665],
        gyro_radps: [0.0, 0.0, 0.0],
        timing: CaptureTiming {
            captured_at_ns: 2_000_000_000,
            stamped_at_ns: 2_000_001_000,
            capture_to_timestamp_ns: 1_000,
        },
    };
    let clean_state = ekf
        .ingest_imu(&baseline_imu, 2_000_500_000)
        .expect("IMU inicial válida");

    // 1. Timestamp regressivo / duplicado na IMU.
    let regressive_imu = ImuSample {
        sequence: 2,
        timing: CaptureTiming {
            captured_at_ns: 1_999_000_000,
            stamped_at_ns: 1_999_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        ..baseline_imu
    };
    assert!(matches!(
        ekf.ingest_imu(&regressive_imu, 2_001_000_000),
        Err(SensorFusionError::RegressiveTimestamp {
            modality: SensorModality::Imu,
            ..
        })
    ));

    // 2. Quadro IMU atrasado além da janela de frescor (5 ms).
    let stale_imu = ImuSample {
        sequence: 3,
        timing: CaptureTiming {
            captured_at_ns: 2_001_000_000,
            stamped_at_ns: 2_001_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        ..baseline_imu
    };
    assert!(matches!(
        ekf.ingest_imu(&stale_imu, 2_020_000_000),
        Err(SensorFusionError::StaleFrame {
            modality: SensorModality::Imu,
            ..
        })
    ));

    // 3. IMU corrompida com NaN / +Inf.
    let nan_imu = ImuSample {
        sequence: 4,
        accel_mps2: [f64::NAN, 0.0, 9.80665],
        timing: CaptureTiming {
            captured_at_ns: 2_002_000_000,
            stamped_at_ns: 2_002_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        ..baseline_imu
    };
    assert!(matches!(
        ekf.ingest_imu(&nan_imu, 2_002_500_000),
        Err(SensorFusionError::NonFiniteValue {
            modality: SensorModality::Imu,
            ..
        })
    ));

    // 4. Encoder com dimensões divergentes (posições vs. velocidades).
    let mismatched_encoder = JointEncoderSample {
        sequence: 1,
        timing: CaptureTiming {
            captured_at_ns: 2_003_000_000,
            stamped_at_ns: 2_003_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        joint_positions_rad: vec![0.1, 0.2],
        joint_velocities_radps: vec![0.1],
        odometry_velocity_mps: [0.5, 0.0, 0.0],
        measurement_variance: 1e-3,
    };
    assert!(matches!(
        ekf.ingest_joint_encoder(&mismatched_encoder, 2_003_500_000),
        Err(SensorFusionError::InvalidDimensions {
            modality: SensorModality::JointEncoder,
            ..
        })
    ));

    // 5. DepthCloud com ponto NaN e abaixo do mínimo de pontos.
    let nan_depth = DepthCloudSample {
        sequence: 1,
        timing: CaptureTiming {
            captured_at_ns: 2_004_000_000,
            stamped_at_ns: 2_004_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        points: vec![[1.0, f64::INFINITY, 0.5]],
        pose_observation_m: [1.0, 0.0, 0.0],
        yaw_observation_rad: None,
        position_variance_m2: 1e-2,
        min_valid_points: 1,
    };
    assert!(matches!(
        ekf.ingest_depth_cloud(&nan_depth, 2_004_500_000),
        Err(SensorFusionError::NonFiniteValue {
            modality: SensorModality::DepthCloud,
            ..
        })
    ));

    let sparse_depth = DepthCloudSample {
        sequence: 2,
        timing: CaptureTiming {
            captured_at_ns: 2_005_000_000,
            stamped_at_ns: 2_005_001_000,
            capture_to_timestamp_ns: 1_000,
        },
        points: vec![[1.0, 0.2, 0.5]],
        pose_observation_m: [1.0, 0.0, 0.0],
        yaw_observation_rad: None,
        position_variance_m2: 1e-2,
        min_valid_points: 4,
    };
    assert!(matches!(
        ekf.ingest_depth_cloud(&sparse_depth, 2_005_500_000),
        Err(SensorFusionError::InvalidDimensions {
            modality: SensorModality::DepthCloud,
            ..
        })
    ));

    // Invariante transacional fail-closed: o vetor de estado e a covariância NUNCA foram
    // contaminados pelas 6 rejeições, e apenas rejected_frames avançou.
    let after_rejections = ekf.state();
    assert_eq!(after_rejections.position_m, clean_state.position_m);
    assert_eq!(after_rejections.velocity_mps, clean_state.velocity_mps);
    assert_eq!(
        after_rejections.orientation_rad,
        clean_state.orientation_rad
    );
    assert_eq!(after_rejections.covariance, clean_state.covariance);
    assert_eq!(after_rejections.imu_updates, 1);
    assert_eq!(after_rejections.encoder_updates, 0);
    assert_eq!(after_rejections.depth_updates, 0);
    assert_eq!(after_rejections.rejected_frames, 6);
}

#[test]
fn consumidor_pc5_separa_validacao_cpu_de_hardware_orin_e_bloqueia_forjamento() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        parse_json_str_strict, DefaultPc5ContractVerifier, Pc5AcceleratorContract,
        Pc5ContractVerifier, Pc5ExecutionEnvironment, Pc5PrecisionProfile, Pc5RuntimeObservation,
        Pc5TensorRtManifest, Pc5VerificationStatus, PC5_CONTRACT_VERSION,
    };

    let valid_sha = "a".repeat(64);
    let contract = Pc5AcceleratorContract {
        contract_version: PC5_CONTRACT_VERSION.into(),
        manifest: Pc5TensorRtManifest {
            engine_name: "yolov8n_640x480_fp16.engine".into(),
            engine_sha256: valid_sha.clone(),
            artifact_pin: None,
            precision: Pc5PrecisionProfile::Fp16,
            input_width: 640,
            input_height: 480,
            max_batch_size: 1,
            expected_tensorrt_major: 10,
            expected_cuda_major: 12,
        },
        latency_budget_p95_ms: 35.0,
        latency_budget_p99_ms: 48.0,
        min_fps: 30.0,
        require_hardware_acceleration_for_pass: true,
    };
    let verifier = DefaultPc5ContractVerifier::new();

    // 1. Validação em CPU: nunca forja HardwarePass; retorna ContractValidCpuOnly com hardware_verified=false.
    let cpu_obs = Pc5RuntimeObservation {
        environment: Pc5ExecutionEnvironment::CpuContractValidation,
        hardware_accelerated: false,
        device_name: None,
        cuda_major: None,
        tensorrt_major: None,
        observed_engine_sha256: Some(valid_sha.clone()),
        observed_precision: Some(Pc5PrecisionProfile::Fp16),
        observed_p50_ms: None,
        observed_p95_ms: None,
        observed_p99_ms: None,
        observed_frames: 0,
    };
    let cpu_res = verifier.verify_contract(&contract, &cpu_obs);
    assert_eq!(cpu_res.status, Pc5VerificationStatus::ContractValidCpuOnly);
    assert!(cpu_res.contract_valid);
    assert!(
        !cpu_res.hardware_verified,
        "validação em CPU nunca pode marcar hardware_verified=true"
    );
    assert_eq!(cpu_res.epistemic_label, "NAO_VERIFICADO_EM_HARDWARE_CPU");
    assert!(cpu_res.violations.is_empty());

    // 2. Tentativa de forjar hardware_accelerated=true em CPU falha fechado (Failed).
    let forged_cpu_obs = Pc5RuntimeObservation {
        hardware_accelerated: true,
        ..cpu_obs.clone()
    };
    let forged_res = verifier.verify_contract(&contract, &forged_cpu_obs);
    assert_eq!(forged_res.status, Pc5VerificationStatus::Failed);
    assert!(!forged_res.hardware_verified);
    assert!(forged_res
        .violations
        .iter()
        .any(|v| v.contains("CpuContractValidation")));

    // 3. Execução real em Jetson Orin GPU dentro do orçamento e com SHA-256 correspondente -> HardwarePass.
    let orin_obs = Pc5RuntimeObservation {
        environment: Pc5ExecutionEnvironment::JetsonOrinGpu,
        hardware_accelerated: true,
        device_name: Some("NVIDIA Jetson AGX Orin 64GB".into()),
        cuda_major: Some(12),
        tensorrt_major: Some(10),
        observed_engine_sha256: Some(valid_sha),
        observed_precision: Some(Pc5PrecisionProfile::Fp16),
        observed_p50_ms: Some(14.2),
        observed_p95_ms: Some(22.8),
        observed_p99_ms: Some(27.5),
        observed_frames: 120,
    };
    let orin_res = verifier.verify_contract(&contract, &orin_obs);
    assert_eq!(orin_res.status, Pc5VerificationStatus::HardwarePass);
    assert!(orin_res.contract_valid);
    assert!(orin_res.hardware_verified);
    assert_eq!(orin_res.epistemic_label, "CONFIRMADO_HARDWARE_ORIN");
    assert!(orin_res.violations.is_empty());
    assert_eq!(orin_res.contract_digest, cpu_res.contract_digest);

    // 4. Latência acima do orçamento PC-5 (p95 > 35 ms) em Orin -> Failed fail-closed.
    let over_budget_obs = Pc5RuntimeObservation {
        observed_p95_ms: Some(41.0),
        ..orin_obs
    };
    let over_budget_res = verifier.verify_contract(&contract, &over_budget_obs);
    assert_eq!(over_budget_res.status, Pc5VerificationStatus::Failed);
    assert!(!over_budget_res.hardware_verified);
    assert!(over_budget_res
        .violations
        .iter()
        .any(|v| v.contains("excede orçamento PC-5")));

    // 5. Compatibilidade com F0.1: contratos JSON rejeitam campos desconhecidos e chaves duplicadas.
    let unknown_field_json = r#"{
        "contract_version": "pc5-orin-trt/v1",
        "manifest": {
            "engine_name": "yolov8n.engine",
            "engine_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "precision": "Fp16",
            "input_width": 640,
            "input_height": 480,
            "max_batch_size": 1,
            "expected_tensorrt_major": 10,
            "expected_cuda_major": 12
        },
        "latency_budget_p95_ms": 35.0,
        "latency_budget_p99_ms": 48.0,
        "min_fps": 30.0,
        "require_hardware_acceleration_for_pass": true,
        "forged_bypass": true
    }"#;
    assert!(
        parse_json_str_strict::<Pc5AcceleratorContract>(unknown_field_json).is_err(),
        "Pc5AcceleratorContract deve rejeitar campo desconhecido (deny_unknown_fields)"
    );
}

#[test]
fn dual_tier_engine_fuses_33dof_encoders_and_rejects_stale_depth_without_blocking_1khz() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        DepthFilterConfig, DepthFrame, DepthIntrinsics, JointEncoderVector33,
        ProprioceptiveJointEncoderSample, SensorFusionError, JOINT_DOF_COUNT,
    };

    let config = DualTierConfig {
        encoder_max_stale_ns: 20_000_000, // 20 ms para tolerar agendador de CI não-RT
        depth_filter: DepthFilterConfig {
            z_min_m: 0.25,
            z_max_m: 8.0,
            voxel_size_m: 0.10,
            max_age_ns: 40_000_000, // 40 ms
            max_skew_ns: 5_000_000,
            max_invalid_ratio: 0.50,
        },
        ..DualTierConfig::default()
    };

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

    let make_33dof = |ts_ns: u64, base_pos: f32| -> JointEncoderVector33 {
        let joints = core::array::from_fn(|i| ProprioceptiveJointEncoderSample {
            joint_index: i as u8,
            position_rad: base_pos + (i as f32) * 0.015,
            velocity_rad_s: 0.05 + (i as f32) * 0.002,
            torque_nm: 1.2,
            temperature_c: 33.5,
            error_code: 0,
        });
        JointEncoderVector33::new(ts_ns, joints)
    };

    // 1. Publica 33 encoders articulares frescos periodicamente (lock-free) e verifica fusão no EKF 1 kHz.
    for _ in 0..35 {
        let enc = make_33dof(engine.now_ns(), 0.30);
        engine.publish_joint_encoders(&enc);
        std::thread::sleep(Duration::from_millis(2));
    }

    let snap_with_encoders = engine
        .latest_fused_snapshot()
        .expect("snapshot fundido deve estar disponível sem bloqueio");
    let all_33_mask = (1u64 << JOINT_DOF_COUNT) - 1;
    assert!(
        snap_with_encoders.proprioceptive.encoders_available(),
        "33 encoders frescos devem estar fundidos no estado proprioceptivo"
    );
    assert!(
        !snap_with_encoders.proprioceptive.encoders_stale(),
        "encoders frescos não devem ser marcados como obsoletos"
    );
    assert_eq!(
        snap_with_encoders.proprioceptive.joint_valid_mask, all_33_mask,
        "todas as 33 juntas devem constar válidas na máscara"
    );
    assert!(
        snap_with_encoders.joint_encoders.is_some(),
        "FusedPerceptionSnapshot deve expor o slot lock-free de JointEncoderVector33"
    );
    assert!(
        snap_with_encoders.proprioceptive.joint_positions_rad[0] > 0.15,
        "posição estimada da junta 0 deve convergir para o encoder publicado (obtido {})",
        snap_with_encoders.proprioceptive.joint_positions_rad[0]
    );
    assert!(
        snap_with_encoders.proprioceptive.joint_positions_rad[32]
            > snap_with_encoders.proprioceptive.joint_positions_rad[0],
        "perfil monotonicamente crescente das 33 juntas deve ser preservado"
    );

    // 2. Ingere DepthFrame válido no tier assíncrono de 30 Hz e confirma publicação do DepthCloudSummary.
    let intrinsics = DepthIntrinsics {
        fx: 500.0,
        fy: 500.0,
        cx: 4.0,
        cy: 4.0,
    };
    let valid_depth = DepthFrame {
        frame_id: 7,
        width: 8,
        height: 8,
        captured_at_ns: engine.now_ns(),
        intrinsics,
        depth_m: vec![2.0; 64],
    };
    let cloud = engine
        .ingest_depth_frame(&valid_depth)
        .expect("DepthFrame válido deve gerar PointCloud3D e DepthCloudSummary lock-free");
    let summary = cloud.summary();
    assert_eq!(summary.frame_id, 7);
    assert!(summary.point_count > 0);
    assert!(summary.nearest_point_m.is_finite() && summary.nearest_point_m > 0.0);

    let snap_with_depth = engine
        .latest_fused_snapshot()
        .expect("snapshot após DepthFrame válido");
    assert_eq!(snap_with_depth.depth_cloud, Some(summary));
    assert!(!snap_with_depth.depth_stale);
    assert_eq!(snap_with_depth.depth_rejections_total, 0);

    // 3. Rejeita fail-closed DepthFrame obsoleto (> max_age_ns) e com NaN sem corromper o último resumo válido.
    // Garante que o relógio monotônico do motor já ultrapassou max_age_ns (40 ms).
    while engine.now_ns() < config.depth_filter.max_age_ns + 15_000_000 {
        let enc = make_33dof(engine.now_ns(), 0.30);
        engine.publish_joint_encoders(&enc);
        std::thread::sleep(Duration::from_millis(5));
    }

    let stale_depth = DepthFrame {
        frame_id: 8,
        width: 4,
        height: 4,
        captured_at_ns: engine
            .now_ns()
            .saturating_sub(config.depth_filter.max_age_ns + 10_000_000),
        intrinsics,
        depth_m: vec![1.5; 16],
    };
    let stale_err = engine
        .ingest_depth_frame(&stale_depth)
        .expect_err("DepthFrame obsoleto deve ser rejeitado fail-closed");
    assert!(
        matches!(stale_err, SensorFusionError::StaleDepthFrame { .. }),
        "esperado StaleDepthFrame, obtido: {stale_err:?}"
    );

    let nan_depth = DepthFrame {
        frame_id: 9,
        width: 2,
        height: 2,
        captured_at_ns: engine.now_ns(),
        intrinsics,
        depth_m: vec![1.0, f32::NAN, 1.5, 2.0],
    };
    let nan_err = engine
        .ingest_depth_frame(&nan_depth)
        .expect_err("DepthFrame com NaN deve ser rejeitado fail-closed");
    assert!(
        matches!(nan_err, SensorFusionError::NonFiniteDepthPixel { index: 1 }),
        "esperado NonFiniteDepthPixel {{ index: 1 }}, obtido: {nan_err:?}"
    );

    let snap_after_rejections = engine
        .latest_fused_snapshot()
        .expect("snapshot após rejeições de depth");
    assert_eq!(
        snap_after_rejections.depth_cloud,
        Some(summary),
        "rejeições fail-closed nunca podem sobrescrever o último DepthCloudSummary válido"
    );
    assert_eq!(snap_after_rejections.depth_rejections_total, 2);

    // 4. Interrompe atualização dos encoders por > encoder_max_stale_ns e confirma degradação fail-closed
    //    sem interromper a cadência de 1 kHz do EKF proprioceptivo.
    std::thread::sleep(Duration::from_millis(45));
    let snap_stale_enc = engine
        .latest_fused_snapshot()
        .expect("snapshot após expiração dos encoders");
    assert!(
        snap_stale_enc.proprioceptive.encoders_stale(),
        "encoders expirados devem acionar FLAG_ENCODERS_STALE em modo fail-closed"
    );
    assert!(
        !snap_stale_enc.proprioceptive.encoders_available(),
        "encoders expirados não podem permanecer marcados como disponíveis"
    );

    let metrics = engine.stop();
    let prop_p99_ms = percentile_ms(&metrics.proprioceptive_cycle_ns, 0.99);
    assert!(
        metrics.ekf_effective_hz >= 990.0,
        "loop proprioceptivo de 1 kHz degradou sob fusão 33-DOF + rejeições Depth: {:.1} Hz",
        metrics.ekf_effective_hz
    );
    assert!(
        prop_p99_ms <= 1.0,
        "latência p99 do tier proprioceptivo excedeu 1.0 ms: {prop_p99_ms:.4} ms"
    );
}

#[test]
fn dual_tier_propaga_flags_encoders_33dof_e_ingere_depth_pointcloud_fail_closed() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        DepthFrame, DepthIntrinsics, EncoderFrameSource, JointEncoderVector33,
        ProprioceptiveJointEncoderSample, SensorFusionError, FLAG_ENCODERS_AVAILABLE,
        FLAG_ENCODERS_STALE,
    };
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;

    const MODE_FRESH: u8 = 0;
    const MODE_STALE: u8 = 1;
    const MODE_ABSENT: u8 = 2;

    struct SwitchableEncoderSource {
        mode: Arc<AtomicU8>,
    }

    impl EncoderFrameSource for SwitchableEncoderSource {
        fn next_encoders(&mut self, clock: &MonotonicClock) -> Option<JointEncoderVector33> {
            let now_ns = clock.now_ns();
            match self.mode.load(Ordering::Acquire) {
                MODE_FRESH => {
                    let joints = core::array::from_fn(|idx| {
                        let mut fb = ProprioceptiveJointEncoderSample::initial(idx as u8);
                        fb.position_rad = 0.15 + (idx as f32) * 0.01;
                        fb.velocity_rad_s = 0.05 + (idx as f32) * 0.002;
                        fb
                    });
                    Some(JointEncoderVector33::new(now_ns, joints))
                }
                MODE_STALE => {
                    // Feedback 20 ms atrasado (> 5 ms DEFAULT_ENCODER_MAX_STALE_NS) com valores
                    // discrepantes que NÃO podem contaminar o estado articular do EKF.
                    let joints = core::array::from_fn(|idx| {
                        let mut fb = ProprioceptiveJointEncoderSample::initial(idx as u8);
                        fb.position_rad = 3.0;
                        fb.velocity_rad_s = -4.0;
                        fb
                    });
                    Some(JointEncoderVector33::new(
                        now_ns.saturating_sub(20_000_000),
                        joints,
                    ))
                }
                _ => None,
            }
        }
    }

    let encoder_mode = Arc::new(AtomicU8::new(MODE_FRESH));
    let config = DualTierConfig {
        depth_filter: arkhe_perception::DepthFilterConfig {
            max_age_ns: 10_000_000,
            ..arkhe_perception::DepthFilterConfig::default()
        },
        ..DualTierConfig::default()
    };
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_encoders_and_pacer(
        config,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(SwitchableEncoderSource {
            mode: Arc::clone(&encoder_mode),
        }),
        Box::new(HybridSpinPacer),
    );

    // 1. Fase nominal: FLAG_ENCODERS_AVAILABLE propagada em snapshot e canal MCU com 33-DOF fundidos.
    let deadline_fresh = std::time::Instant::now() + Duration::from_secs(2);
    let fresh_snap = loop {
        if let Some(snap) = engine.latest_fused_snapshot() {
            if (snap.proprioceptive.flags & FLAG_ENCODERS_AVAILABLE) != 0
                && snap.proprioceptive.joint_positions_rad[0] > 0.05
            {
                break snap;
            }
        }
        assert!(
            std::time::Instant::now() < deadline_fresh,
            "DualTierPerceptionEngine deveria propagar FLAG_ENCODERS_AVAILABLE com encoders frescos"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(fresh_snap.proprioceptive.encoders_available());
    assert!(!fresh_snap.proprioceptive.encoders_stale());
    assert_eq!(fresh_snap.proprioceptive.flags & FLAG_ENCODERS_STALE, 0);
    assert!(
        fresh_snap.proprioceptive.joint_positions_rad[32]
            > fresh_snap.proprioceptive.joint_positions_rad[0]
    );
    assert!(fresh_snap.proprioceptive.encoder_timestamp_ns > 0);
    let fresh_pos_j0 = fresh_snap.proprioceptive.joint_positions_rad[0];

    let mut mcu_saw_available = false;
    while let Some(pkt) = engine.pop_mcu_state() {
        if (pkt.flags & FLAG_ENCODERS_AVAILABLE) != 0 {
            mcu_saw_available = true;
        }
    }
    assert!(
        mcu_saw_available,
        "canal MCU deve receber pacotes com FLAG_ENCODERS_AVAILABLE"
    );

    // 2. Fase obsoleta (> 5 ms): transição fail-closed para FLAG_ENCODERS_STALE sem corromper juntas.
    encoder_mode.store(MODE_STALE, Ordering::Release);
    let deadline_stale = std::time::Instant::now() + Duration::from_secs(2);
    let stale_snap = loop {
        if let Some(snap) = engine.latest_fused_snapshot() {
            if (snap.proprioceptive.flags & FLAG_ENCODERS_STALE) != 0 {
                break snap;
            }
        }
        assert!(
            std::time::Instant::now() < deadline_stale,
            "DualTierPerceptionEngine deveria propagar FLAG_ENCODERS_STALE para encoders obsoletos"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(stale_snap.proprioceptive.encoders_stale());
    assert!(!stale_snap.proprioceptive.encoders_available());
    assert_eq!(stale_snap.proprioceptive.flags & FLAG_ENCODERS_AVAILABLE, 0);
    assert!(
        stale_snap.proprioceptive.joint_positions_rad[0] < 1.0
            && stale_snap.proprioceptive.joint_positions_rad[0] >= fresh_pos_j0 - 0.05,
        "encoders obsoletos não podem sobrescrever o estado articular estimado (obtido: {})",
        stale_snap.proprioceptive.joint_positions_rad[0]
    );

    // 3. Ausência de leitura (`None`): permanece em FLAG_ENCODERS_STALE mantendo loop 1 kHz ativo.
    encoder_mode.store(MODE_ABSENT, Ordering::Release);
    std::thread::sleep(Duration::from_millis(15));
    let absent_snap = engine
        .latest_fused_snapshot()
        .expect("snapshot deve permanecer disponível quando fonte retorna None");
    assert!(absent_snap.proprioceptive.encoders_stale());
    assert!(!absent_snap.proprioceptive.encoders_available());

    // 4. DepthFrame -> PointCloud3D fail-closed no DualTierPerceptionEngine.
    let intrinsics = DepthIntrinsics {
        fx: 500.0,
        fy: 500.0,
        cx: 1.0,
        cy: 1.0,
    };
    let nan_depth = DepthFrame {
        frame_id: 1,
        width: 2,
        height: 2,
        captured_at_ns: engine.clock_now_ns(),
        intrinsics,
        depth_m: vec![1.0, f32::NAN, 1.5, 2.0],
    };
    assert_eq!(
        engine.ingest_depth_frame(&nan_depth),
        Err(SensorFusionError::NonFiniteDepthPixel { index: 1 })
    );
    assert!(engine.latest_point_cloud().is_none());

    let valid_depth = DepthFrame {
        frame_id: 2,
        width: 2,
        height: 2,
        captured_at_ns: engine.clock_now_ns(),
        intrinsics,
        depth_m: vec![1.0, 1.5, 2.0, 2.5],
    };
    let cloud = engine
        .ingest_depth_frame(&valid_depth)
        .expect("DepthFrame válido deve gerar PointCloud3D no DualTierPerceptionEngine");
    assert_eq!(cloud.frame_id, 2);
    assert_eq!(cloud.valid_pixels, 4);
    assert!(!cloud.points.is_empty());
    assert_eq!(engine.latest_point_cloud(), Some(cloud.clone()));

    let snap_with_cloud = engine
        .latest_fused_snapshot()
        .expect("snapshot fundido deve expor PointCloud3D");
    assert_eq!(snap_with_cloud.point_cloud, Some(cloud.clone()));

    // Quadro de profundidade obsoleto deve falhar fechado sem sobrescrever a nuvem válida.
    let stale_depth = DepthFrame {
        frame_id: 3,
        width: 2,
        height: 2,
        captured_at_ns: engine.clock_now_ns().saturating_sub(250_000_000),
        intrinsics,
        depth_m: vec![3.0, 3.0, 3.0, 3.0],
    };
    assert!(matches!(
        engine.ingest_depth_frame(&stale_depth),
        Err(SensorFusionError::StaleDepthFrame { .. })
    ));
    assert_eq!(engine.latest_point_cloud(), Some(cloud));

    let metrics = engine.stop();
    assert!(metrics.ekf_cycles >= 20);
    assert_eq!(metrics.depth_frames_processed, 1);
    assert_eq!(metrics.depth_frames_rejected, 2);
}

#[test]
fn proprioceptive_ekf_rejeita_encoder_timestamp_zero_e_regressivo_nos_primeiros_5ms() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CaptureTiming, ImuSample, JointEncoderVector33, ProprioceptiveJointEncoderSample,
        SensorFusionError, SensorModality, DEFAULT_ENCODER_MAX_STALE_NS,
    };

    let make_imu = |seq: u64, captured_at_ns: u64| ImuSample {
        sequence: seq,
        timing: CaptureTiming {
            captured_at_ns,
            stamped_at_ns: captured_at_ns.saturating_add(1_000),
            capture_to_timestamp_ns: 1_000,
        },
        accel_mps2: [0.02, -0.01, 9.80665],
        gyro_radps: [0.001, -0.002, 0.0005],
    };
    let make_encoders = |captured_at_ns: u64, base_pos: f32, base_vel: f32| {
        let joints = core::array::from_fn(|idx| {
            let mut fb = ProprioceptiveJointEncoderSample::initial(idx as u8);
            fb.position_rad = base_pos + (idx as f32) * 0.01;
            fb.velocity_rad_s = base_vel + (idx as f32) * 0.002;
            fb
        });
        JointEncoderVector33::new(captured_at_ns, joints)
    };

    // 1. Estabelece estado articular válido ainda nos primeiros 5 ms do relógio monotônico.
    let mut ekf = ProprioceptiveEkf::new();
    let initial_now_ns = 2_000_000u64; // 2 ms (< 5 ms DEFAULT_ENCODER_MAX_STALE_NS)
    let imu_nominal = make_imu(1, 1_900_000);
    let encoders_nominal = make_encoders(1_800_000, 0.15, 0.05);
    let baseline = ekf
        .step_with_encoders(
            &imu_nominal,
            &encoders_nominal,
            0.001,
            initial_now_ns,
            DEFAULT_ENCODER_MAX_STALE_NS,
        )
        .expect("encoders nominais nos primeiros 5 ms devem ser fundidos");
    assert_eq!(baseline.joint_feedback_timestamp_ns, 1_800_000);
    assert!(baseline.joint_positions_rad[0] > 0.05);

    // 2. Reproduz `now_ns.saturating_sub(20_000_000) == 0` com `reference_ns < 5_000_000`:
    //    deve falhar fechado com `StaleEncoderFeedback` sem sobrescrever `joint_pos`/`joint_vel`.
    let reference_under_5ms = 2_500_000u64; // 2,5 ms (< 5 ms)
    let imu_step2 = make_imu(2, reference_under_5ms - 100_000);
    let zero_ts_encoders = make_encoders(reference_under_5ms.saturating_sub(20_000_000), 3.0, -4.0);
    assert_eq!(zero_ts_encoders.captured_at_ns, 0);

    let validate_err = zero_ts_encoders
        .validate_against_timestamp(reference_under_5ms, DEFAULT_ENCODER_MAX_STALE_NS)
        .expect_err("captured_at_ns == 0 deve falhar fechado mesmo com reference_ns < 5 ms");
    assert!(
        matches!(validate_err, SensorFusionError::StaleEncoderFeedback { .. }),
        "esperado StaleEncoderFeedback para captured_at_ns == 0, obtido: {validate_err:?}"
    );

    let zero_err = ekf
        .step_with_encoders(
            &imu_step2,
            &zero_ts_encoders,
            0.001,
            reference_under_5ms,
            DEFAULT_ENCODER_MAX_STALE_NS,
        )
        .expect_err("step_with_encoders deve rejeitar captured_at_ns == 0 nos primeiros 5 ms");
    assert!(
        matches!(zero_err, SensorFusionError::StaleEncoderFeedback { .. }),
        "esperado StaleEncoderFeedback, obtido: {zero_err:?}"
    );
    assert_eq!(
        ekf.current_state(),
        baseline,
        "timestamp zero não pode mutar joint_positions_rad nem joint_velocities_rad_s"
    );

    // 3. Timestamp duplicado (`captured_at_ns == last_joint_timestamp_ns`) dentro da janela de 5 ms:
    //    deve falhar fechado com `RegressiveTimestamp` sem sobrescrever o estado.
    let duplicate_encoders = make_encoders(1_800_000, 3.0, -4.0);
    let dup_err = ekf
        .step_with_encoders(
            &imu_step2,
            &duplicate_encoders,
            0.001,
            reference_under_5ms,
            DEFAULT_ENCODER_MAX_STALE_NS,
        )
        .expect_err("timestamp duplicado deve violar monotonicidade estrita");
    assert_eq!(
        dup_err,
        SensorFusionError::RegressiveTimestamp {
            modality: SensorModality::JointEncoder,
            previous_ns: 1_800_000,
            received_ns: 1_800_000,
        }
    );
    assert_eq!(
        ekf.current_state(),
        baseline,
        "timestamp duplicado não pode sobrescrever o estado do EKF"
    );

    // 4. Timestamp regressivo não nulo (`captured_at_ns < last_joint_timestamp_ns`) ainda dentro de 5 ms:
    //    deve falhar fechado com `RegressiveTimestamp` sem sobrescrever o estado.
    let regressive_encoders = make_encoders(1_200_000, 3.0, -4.0);
    let reg_err = ekf
        .step_with_encoders(
            &imu_step2,
            &regressive_encoders,
            0.001,
            reference_under_5ms,
            DEFAULT_ENCODER_MAX_STALE_NS,
        )
        .expect_err("timestamp regressivo deve falhar fechado mesmo dentro da janela de 5 ms");
    assert_eq!(
        reg_err,
        SensorFusionError::RegressiveTimestamp {
            modality: SensorModality::JointEncoder,
            previous_ns: 1_800_000,
            received_ns: 1_200_000,
        }
    );
    assert_eq!(
        ekf.current_state(),
        baseline,
        "timestamp regressivo não pode sobrescrever o estado do EKF"
    );

    // 5. Após rejeições fail-closed, novo vetor estritamente monotônico deve fundir normalmente.
    let next_now_ns = 3_000_000u64;
    let imu_step3 = make_imu(3, 2_900_000);
    let next_encoders = make_encoders(2_800_000, 0.20, 0.06);
    let recovered = ekf
        .step_with_encoders(
            &imu_step3,
            &next_encoders,
            0.001,
            next_now_ns,
            DEFAULT_ENCODER_MAX_STALE_NS,
        )
        .expect("timestamp estritamente crescente deve retomar fusão nominal");
    assert_eq!(recovered.joint_feedback_timestamp_ns, 2_800_000);
    assert!(recovered.joint_positions_rad[0] > baseline.joint_positions_rad[0]);
    assert!(recovered.joint_positions_rad[0] < 1.0);
}

#[test]
fn depth_cloud_summary_stays_finite_on_empty_cloud_and_rejects_voxel_key_overflow() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        DepthCloudSummary, DepthFilterConfig, DepthFrame, DepthIntrinsics, SensorFusionError,
        SensorModality, DEPTH_CLOUD_SUMMARY_WORDS, MIN_VOXEL_SIZE_M,
    };

    let now_ns = 1_000_000_000u64;
    let intrinsics = DepthIntrinsics {
        fx: 500.0,
        fy: 500.0,
        cx: 1.0,
        cy: 1.0,
    };

    // 1. Nuvem vazia (todos os pixels finitos porém fora de [z_min_m, z_max_m], com max_invalid_ratio = 1.0):
    //    `DepthCloudSummary::nearest_point_m` deve permanecer finito (`0.0`), preservando
    //    `has_points() == false`, `nearest_point_m_checked() == None` e serialização lock-free
    //    no `AtomicSnapshotBus` de 7 palavras `u64`.
    let allow_empty_cfg = DepthFilterConfig {
        z_min_m: 0.5,
        z_max_m: 5.0,
        voxel_size_m: 0.05,
        max_age_ns: 100_000_000,
        max_skew_ns: 5_000_000,
        max_invalid_ratio: 1.0,
    };
    let empty_frame = DepthFrame {
        frame_id: 700,
        width: 2,
        height: 2,
        captured_at_ns: now_ns - 1_000_000,
        intrinsics,
        depth_m: vec![0.1, 0.2, 9.5, 12.0],
    };
    let empty_cloud = empty_frame
        .to_point_cloud(now_ns, &allow_empty_cfg)
        .expect("quadro com max_invalid_ratio=1.0 deve produzir nuvem vazia determinística");
    assert!(empty_cloud.points.is_empty());
    assert_eq!(empty_cloud.valid_pixels, 0);
    assert_eq!(empty_cloud.invalid_pixels, 4);

    let empty_summary = empty_cloud.summary();
    assert_eq!(empty_summary.point_count, 0);
    assert!(!empty_summary.has_points());
    assert!(
        empty_summary.nearest_point_m.is_finite(),
        "nearest_point_m nunca pode ser infinito em nuvem vazia, obtido: {}",
        empty_summary.nearest_point_m
    );
    assert_eq!(empty_summary.nearest_point_m, 0.0);
    assert_eq!(empty_summary.nearest_point_m_checked(), None);
    assert_eq!(empty_summary.centroid_m, [0.0; 3]);

    let bus = AtomicSnapshotBus::<DEPTH_CLOUD_SUMMARY_WORDS>::new();
    bus.publish(&empty_summary);
    let (_seq, bus_summary) = bus
        .latest::<DepthCloudSummary>()
        .expect("barramento lock-free deve devolver DepthCloudSummary publicado");
    assert_eq!(bus_summary, empty_summary);
    assert!(bus_summary.nearest_point_m.is_finite());
    assert!(!bus_summary.has_points());
    assert_eq!(bus_summary.nearest_point_m_checked(), None);

    // 2. Configuração com voxel_size_m < MIN_VOXEL_SIZE_M é rejeitada fail-closed.
    let invalid_voxel_cfg = DepthFilterConfig {
        voxel_size_m: MIN_VOXEL_SIZE_M * 0.25,
        ..DepthFilterConfig::default()
    };
    let probe_frame = DepthFrame {
        frame_id: 701,
        width: 2,
        height: 2,
        captured_at_ns: now_ns - 1_000_000,
        intrinsics,
        depth_m: vec![1.0, 1.2, 1.4, 1.6],
    };
    assert!(matches!(
        probe_frame.to_point_cloud(now_ns, &invalid_voxel_cfg),
        Err(SensorFusionError::InvalidDepthConfig(_))
    ));

    // 3. Coordenadas voxelizadas acima de `i32::MAX` (mas dentro de `i64`) com
    //    `voxel_size_m == MIN_VOXEL_SIZE_M`: permanecem em voxels distintos em `i64`
    //    em vez de saturarem silenciosamente em `i32::MAX`.
    let fine_voxel_cfg = DepthFilterConfig {
        z_min_m: 0.20,
        z_max_m: 10.0,
        voxel_size_m: MIN_VOXEL_SIZE_M,
        max_age_ns: 100_000_000,
        max_skew_ns: 5_000_000,
        max_invalid_ratio: 0.50,
    };
    let beyond_i32_frame = DepthFrame {
        frame_id: 702,
        width: 2,
        height: 1,
        captured_at_ns: now_ns - 1_000_000,
        intrinsics: DepthIntrinsics {
            fx: 1e-5,
            fy: 500.0,
            cx: -1.0,
            cy: 0.0,
        },
        depth_m: vec![4.0, 5.0],
    };
    let beyond_i32_cloud = beyond_i32_frame
        .to_point_cloud(now_ns, &fine_voxel_cfg)
        .expect("voxelização em faixa i64 acima de i32::MAX deve suceder sem saturação");
    assert_eq!(
        beyond_i32_cloud.points.len(),
        2,
        "chaves de voxel > i32::MAX devem permanecer distintas em i64"
    );

    // 4. Consumidor DualTierPerceptionEngine rejeita fail-closed overflow positivo e negativo
    //    de VoxelKey (`i64`) sem sobrescrever o último DepthCloudSummary válido publicado no barramento.
    let engine_cfg = DualTierConfig {
        depth_filter: fine_voxel_cfg,
        ..DualTierConfig::default()
    };
    let camera = Box::new(StereoCameraCaptureAdapter::new(
        engine_cfg.frame_width,
        engine_cfg.frame_height,
        0.12,
        320.0,
    ));
    let engine = DualTierPerceptionEngine::start_with_pacer(
        engine_cfg,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );

    let valid_frame = DepthFrame {
        frame_id: 703,
        width: 2,
        height: 2,
        captured_at_ns: engine.now_ns(),
        intrinsics,
        depth_m: vec![2.0, 2.1, 2.2, 2.3],
    };
    let valid_cloud = engine
        .ingest_depth_frame(&valid_frame)
        .expect("DepthFrame nominal com voxel_size_m == MIN_VOXEL_SIZE_M deve ser aceito");
    let valid_summary = valid_cloud.summary();
    assert!(valid_summary.has_points());
    assert!(valid_summary.nearest_point_m_checked().is_some());

    // u=1, cx=0, z=5.0, fx=1e-20 => x = 5e20 m => x / 1e-4 = 5e24 > i64::MAX (overflow positivo).
    let overflow_pos_frame = DepthFrame {
        frame_id: 704,
        width: 2,
        height: 1,
        captured_at_ns: engine.now_ns(),
        intrinsics: DepthIntrinsics {
            fx: 1e-20,
            fy: 500.0,
            cx: 0.0,
            cy: 0.0,
        },
        depth_m: vec![1.0, 5.0],
    };
    let overflow_pos_err = engine
        .ingest_depth_frame(&overflow_pos_frame)
        .expect_err("overflow positivo de chave de voxel i64 deve falhar fechado no consumidor");
    assert!(
        matches!(
            overflow_pos_err,
            SensorFusionError::OutOfPhysicalBounds {
                modality: SensorModality::DepthCloud,
                ..
            }
        ),
        "esperado OutOfPhysicalBounds para overflow positivo de VoxelKey, obtido: {overflow_pos_err:?}"
    );

    // u=0, cx=1, z=5.0, fx=1e-20 => x = -5e20 m => x / 1e-4 = -5e24 < i64::MIN (overflow negativo).
    let overflow_neg_frame = DepthFrame {
        frame_id: 705,
        width: 2,
        height: 1,
        captured_at_ns: engine.now_ns(),
        intrinsics: DepthIntrinsics {
            fx: 1e-20,
            fy: 500.0,
            cx: 1.0,
            cy: 0.0,
        },
        depth_m: vec![5.0, 1.0],
    };
    let overflow_neg_err = engine
        .ingest_depth_frame(&overflow_neg_frame)
        .expect_err("overflow negativo de chave de voxel i64 deve falhar fechado no consumidor");
    assert!(
        matches!(
            overflow_neg_err,
            SensorFusionError::OutOfPhysicalBounds {
                modality: SensorModality::DepthCloud,
                ..
            }
        ),
        "esperado OutOfPhysicalBounds para overflow negativo de VoxelKey, obtido: {overflow_neg_err:?}"
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let snap = loop {
        if let Some(snap) = engine.latest_fused_snapshot() {
            break snap;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "snapshot fundido deve permanecer disponível após rejeição"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(
        snap.depth_cloud,
        Some(valid_summary),
        "overflow de chave de voxel não pode sobrescrever o último DepthCloudSummary válido"
    );
    assert_eq!(snap.depth_rejections_total, 2);

    let metrics = engine.stop();
    assert_eq!(metrics.depth_frames_processed, 1);
    assert_eq!(metrics.depth_frames_rejected, 2);
}

#[test]
fn calibrated_stereo_dataset_reader_emite_erro_tipado_em_traversal_oom_e_pgm_invalido() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CalibratedStereoDatasetReader, StereoCalibration, StereoDatasetError,
        MAX_STEREO_DATASET_FRAMES, MAX_STEREO_MANIFEST_BYTES, MAX_STEREO_PGM_HEADER_BYTES,
    };

    let root_tmp = std::env::temp_dir().join(format!(
        "arkhe-perception-stereo-dataset-security-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root_tmp);
    let dataset_dir = root_tmp.join("dataset");
    std::fs::create_dir_all(&dataset_dir).expect("criar diretório de dataset");

    // Arquivo fora do dataset para testar escape via `../`, caminho absoluto e symlink.
    let outside_secret = root_tmp.join("outside_secret.raw");
    std::fs::write(&outside_secret, [0xAAu8; 4]).expect("gravar arquivo externo");

    // Par estéreo válido em PGM P5 (2x2 = 4 bytes) com comentário para controle positivo.
    let valid_pgm_left = b"P5\n# comentario valido\n2 2\n255\n\x10\x20\x30\x40";
    let valid_pgm_right = b"P5\n2 2\n255\n\x11\x21\x31\x41";
    std::fs::write(dataset_dir.join("left.pgm"), valid_pgm_left).expect("gravar left.pgm");
    std::fs::write(dataset_dir.join("right.pgm"), valid_pgm_right).expect("gravar right.pgm");
    std::fs::write(dataset_dir.join("right.raw"), [0x22u8; 4]).expect("gravar right.raw");

    let write_manifest = |json: &str| {
        std::fs::write(dataset_dir.join("dataset_manifest.json"), json)
            .expect("gravar dataset_manifest.json");
    };

    // 0. Controle positivo: PGM P5 válido carrega sem erros.
    write_manifest(
        r#"{
            "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
            "frames": [{"left_path":"left.pgm","right_path":"right.pgm"}]
        }"#,
    );
    let ok_reader = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect("PGM P5 válido deve carregar normalmente");
    assert_eq!(ok_reader.frame_count(), 1);

    // 1. PathEscape: traversal relativo `../`.
    write_manifest(
        r#"{
            "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
            "frames": [{"left_path":"../outside_secret.raw","right_path":"right.raw"}]
        }"#,
    );
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("traversal relativo ../ deve retornar PathEscape");
    assert!(
        matches!(err, StereoDatasetError::PathEscape { .. }),
        "esperado StereoDatasetError::PathEscape para ../, obtido: {err:?}"
    );

    // 2. PathEscape: caminho absoluto.
    let abs_manifest = format!(
        r#"{{
            "calibration": {{"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true}},
            "frames": [{{"left_path":"{}","right_path":"right.raw"}}]
        }}"#,
        outside_secret.display()
    );
    write_manifest(&abs_manifest);
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("caminho absoluto deve retornar PathEscape");
    assert!(
        matches!(err, StereoDatasetError::PathEscape { .. }),
        "esperado StereoDatasetError::PathEscape para caminho absoluto, obtido: {err:?}"
    );

    // 3. PathEscape: symlink dentro do dataset apontando para fora.
    #[cfg(unix)]
    {
        let escape_link = dataset_dir.join("escape_link.raw");
        let _ = std::fs::remove_file(&escape_link);
        std::os::unix::fs::symlink(&outside_secret, &escape_link).expect("criar symlink de escape");
        write_manifest(
            r#"{
                "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
                "frames": [{"left_path":"escape_link.raw","right_path":"right.raw"}]
            }"#,
        );
        let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
            .expect_err("symlink apontando para fora deve retornar PathEscape");
        assert!(
            matches!(err, StereoDatasetError::PathEscape { .. }),
            "esperado StereoDatasetError::PathEscape para symlink externo, obtido: {err:?}"
        );
        let _ = std::fs::remove_file(&escape_link);
    }

    // 4. NonRegularFile: entrada apontando para um subdiretório.
    let subdir = dataset_dir.join("not_a_file");
    std::fs::create_dir_all(&subdir).expect("criar subdiretório");
    write_manifest(
        r#"{
            "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
            "frames": [{"left_path":"not_a_file","right_path":"right.raw"}]
        }"#,
    );
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("diretório no lugar de arquivo de luma deve retornar NonRegularFile");
    assert!(
        matches!(err, StereoDatasetError::NonRegularFile { .. }),
        "esperado StereoDatasetError::NonRegularFile, obtido: {err:?}"
    );

    // 5. OversizedFile: arquivo de quadro acima de expected_len + MAX_STEREO_PGM_HEADER_BYTES.
    let oversized_frame_len = 4 + MAX_STEREO_PGM_HEADER_BYTES + 1;
    std::fs::write(
        dataset_dir.join("oversized.raw"),
        vec![0x55u8; oversized_frame_len],
    )
    .expect("gravar arquivo oversized");
    write_manifest(
        r#"{
            "calibration": {"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
            "frames": [{"left_path":"oversized.raw","right_path":"right.raw"}]
        }"#,
    );
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("arquivo de quadro acima do limite deve retornar OversizedFile");
    assert!(
        matches!(err, StereoDatasetError::OversizedFile { .. }),
        "esperado StereoDatasetError::OversizedFile para luma gigante, obtido: {err:?}"
    );

    // 6. OversizedFile: manifesto acima de MAX_STEREO_MANIFEST_BYTES.
    let oversized_manifest = " ".repeat((MAX_STEREO_MANIFEST_BYTES as usize) + 1);
    write_manifest(&oversized_manifest);
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("manifesto acima de 1 MiB deve retornar OversizedFile");
    assert!(
        matches!(err, StereoDatasetError::OversizedFile { .. }),
        "esperado StereoDatasetError::OversizedFile para manifesto gigante, obtido: {err:?}"
    );

    // 7. InvalidCalibration: baseline_m <= 0 em disco e dimensões zero em memória.
    write_manifest(
        r#"{
            "calibration": {"width":2,"height":2,"baseline_m":-0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true},
            "frames": [{"left_path":"left.pgm","right_path":"right.pgm"}]
        }"#,
    );
    let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("baseline_m negativo deve retornar InvalidCalibration");
    assert!(
        matches!(err, StereoDatasetError::InvalidCalibration { .. }),
        "esperado StereoDatasetError::InvalidCalibration para baseline_m <= 0, obtido: {err:?}"
    );

    let zero_cal = StereoCalibration {
        width: 0,
        height: 2,
        ..StereoCalibration::default()
    };
    let err = CalibratedStereoDatasetReader::from_in_memory(zero_cal, vec![(vec![], vec![])])
        .expect_err("calibração com width=0 deve retornar InvalidCalibration");
    assert!(
        matches!(err, StereoDatasetError::InvalidCalibration { .. }),
        "esperado StereoDatasetError::InvalidCalibration em from_in_memory, obtido: {err:?}"
    );

    // 8. InvalidPgmHeader: maxval=65535 (16-bit), dimensões divergentes e payload com bytes extras.
    let pgm_cases: &[(&str, &[u8])] = &[
        ("maxval-65535", b"P5\n2 2\n65535\n\x01\x02\x03\x04"),
        ("dimensoes-divergentes", b"P5\n3 2\n255\n\x01\x02\x03\x04"),
        ("payload-excedente", b"P5\n2 2\n255\n\x01\x02\x03\x04\x05"),
        ("assinatura-invalida", b"P6\n2 2\n255\n\x01\x02\x03\x04"),
    ];
    for (case_name, bytes) in pgm_cases {
        let pgm_name = format!("bad_{case_name}.pgm");
        std::fs::write(dataset_dir.join(&pgm_name), bytes).expect("gravar PGM inválido");
        let manifest = format!(
            r#"{{
                "calibration": {{"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true}},
                "frames": [{{"left_path":"{pgm_name}","right_path":"right.pgm"}}]
            }}"#
        );
        write_manifest(&manifest);
        let err = CalibratedStereoDatasetReader::from_directory(&dataset_dir).expect_err(&format!(
            "caso PGM {case_name} deve retornar InvalidPgmHeader"
        ));
        assert!(
            matches!(err, StereoDatasetError::InvalidPgmHeader { .. }),
            "caso PGM {case_name}: esperado StereoDatasetError::InvalidPgmHeader, obtido: {err:?}"
        );
    }

    // 9. FrameCountExceeded: mais quadros que MAX_STEREO_DATASET_FRAMES em memória.
    let small_cal = StereoCalibration {
        width: 2,
        height: 2,
        baseline_m: 0.12,
        focal_px: 525.0,
        cx_px: 1.0,
        cy_px: 1.0,
        rectified: true,
    };
    let too_many_frames = vec![(vec![0u8; 4], vec![0u8; 4]); MAX_STEREO_DATASET_FRAMES + 1];
    let err = CalibratedStereoDatasetReader::from_in_memory(small_cal, too_many_frames)
        .expect_err("excesso de quadros deve retornar FrameCountExceeded");
    assert!(
        matches!(
            err,
            StereoDatasetError::FrameCountExceeded {
                count,
                max
            } if count == MAX_STEREO_DATASET_FRAMES + 1 && max == MAX_STEREO_DATASET_FRAMES
        ),
        "esperado StereoDatasetError::FrameCountExceeded, obtido: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&root_tmp);
}

#[test]
fn dual_tier_vision_loop_respeita_teto_de_amostras_e_nao_panica_em_mutex_envenenado() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CameraCaptureError, DepthFrame, DepthIntrinsics, SensorFusionError, StereoFrame,
        StereoFrameSource, PROPRIO_LATENCY_SAMPLE_CAPACITY, VISION_LATENCY_SAMPLE_CAPACITY,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    struct FastBurstStereoSource {
        emitted: Arc<AtomicU64>,
        width: u16,
        height: u16,
        luma_template: Vec<u8>,
    }

    impl FastBurstStereoSource {
        fn new(emitted: Arc<AtomicU64>, width: u16, height: u16) -> Self {
            let len = usize::from(width) * usize::from(height);
            Self {
                emitted,
                width,
                height,
                luma_template: vec![128u8; len],
            }
        }
    }

    impl StereoFrameSource for FastBurstStereoSource {
        fn next_frame(
            &mut self,
            clock: &MonotonicClock,
            fault: CameraFaultMode,
        ) -> Result<StereoFrame, CameraCaptureError> {
            let frame_id = self.emitted.fetch_add(1, Ordering::AcqRel) + 1;
            match fault {
                CameraFaultMode::Offline => Err(CameraCaptureError::Offline {
                    frame_attempt: frame_id,
                }),
                CameraFaultMode::Delayed { delay_ms } => {
                    std::thread::sleep(Duration::from_millis(delay_ms));
                    Ok(StereoFrame {
                        frame_id,
                        width: self.width,
                        height: self.height,
                        baseline_m: 0.12,
                        focal_px: 320.0,
                        left_luma: self.luma_template.clone(),
                        right_luma: self.luma_template.clone(),
                        timing: clock.stamp_capture(),
                    })
                }
                CameraFaultMode::Nominal => Ok(StereoFrame {
                    frame_id,
                    width: self.width,
                    height: self.height,
                    baseline_m: 0.12,
                    focal_px: 320.0,
                    left_luma: self.luma_template.clone(),
                    right_luma: self.luma_template.clone(),
                    timing: clock.stamp_capture(),
                }),
            }
        }
    }

    // 1. Teto explícito VISION_LATENCY_SAMPLE_CAPACITY (4.096) com > 4.500 quadros processados.
    let target_frames: u64 = 4_500;
    assert!(target_frames as usize > VISION_LATENCY_SAMPLE_CAPACITY);
    let emitted = Arc::new(AtomicU64::new(0));
    let burst_cfg = DualTierConfig {
        vision_period_ms: 0,
        frame_width: 8,
        frame_height: 8,
        ..DualTierConfig::default()
    };
    let burst_engine = DualTierPerceptionEngine::start_with_pacer(
        burst_cfg,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        Box::new(FastBurstStereoSource::new(Arc::clone(&emitted), 8, 8)),
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );
    let burst_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while emitted.load(Ordering::Acquire) < target_frames + 32 {
        assert!(
            std::time::Instant::now() < burst_deadline,
            "fonte rápida de visão não atingiu {} quadros dentro de 10s (emitidos={})",
            target_frames,
            emitted.load(Ordering::Acquire)
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let burst_metrics = burst_engine.stop();
    assert!(
        burst_metrics.vision_frames_processed >= target_frames,
        "esperado >= {target_frames} quadros de visão processados, obtido {}",
        burst_metrics.vision_frames_processed
    );
    assert!(
        burst_metrics.vision_pipeline_ns.len() <= VISION_LATENCY_SAMPLE_CAPACITY,
        "buffer de latência de visão excedeu teto VISION_LATENCY_SAMPLE_CAPACITY ({}): obtido {}",
        VISION_LATENCY_SAMPLE_CAPACITY,
        burst_metrics.vision_pipeline_ns.len()
    );
    assert_eq!(
        burst_metrics.vision_pipeline_ns.len(),
        VISION_LATENCY_SAMPLE_CAPACITY,
        "buffer de latência de visão deve preencher exatamente até o teto configurado"
    );
    assert!(
        burst_metrics.capture_to_timestamp_ns.len()
            <= PROPRIO_LATENCY_SAMPLE_CAPACITY + VISION_LATENCY_SAMPLE_CAPACITY,
        "buffer combinado capture_to_timestamp_ns excedeu soma dos tetos proprioceptivo e de visão"
    );

    // 2. Degradação fail-closed sem pânico em Mutex envenenado (latest_point_cloud e vision_fault_records).
    let fault_emitted = Arc::new(AtomicU64::new(0));
    let poison_cfg = DualTierConfig {
        vision_period_ms: 5,
        frame_width: 8,
        frame_height: 8,
        ..DualTierConfig::default()
    };
    let poison_engine = DualTierPerceptionEngine::start_with_pacer(
        poison_cfg,
        CameraFaultMode::Nominal,
        VisionPipeline::default(),
        Box::new(FastBurstStereoSource::new(Arc::clone(&fault_emitted), 8, 8)),
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );

    poison_engine.poison_latest_point_cloud_mutex_for_test();
    poison_engine.poison_vision_fault_records_mutex_for_test();

    // latest_point_cloud() deve degradar fail-closed retornando None sem pânico.
    assert_eq!(
        poison_engine.latest_point_cloud(),
        None,
        "latest_point_cloud() com mutex envenenado deve retornar None"
    );

    // ingest_depth_frame() deve rejeitar fail-closed com SensorFusionError::LockPoisoned sem pânico.
    let valid_depth = DepthFrame {
        frame_id: 900,
        width: 2,
        height: 2,
        captured_at_ns: poison_engine.now_ns(),
        intrinsics: DepthIntrinsics {
            fx: 500.0,
            fy: 500.0,
            cx: 1.0,
            cy: 1.0,
        },
        depth_m: vec![1.5, 1.6, 1.7, 1.8],
    };
    let ingest_err = poison_engine
        .ingest_depth_frame(&valid_depth)
        .expect_err("ingest_depth_frame() com mutex envenenado deve retornar Err(LockPoisoned)");
    assert!(
        matches!(ingest_err, SensorFusionError::LockPoisoned(_)),
        "esperado SensorFusionError::LockPoisoned, obtido: {ingest_err:?}"
    );

    // vision_fault_records() deve emitir registro de degradação sem pânico.
    let degraded_records = poison_engine.vision_fault_records();
    assert!(
        !degraded_records.is_empty(),
        "vision_fault_records() com mutex envenenado deve retornar registro explícito de degradação"
    );
    assert!(
        degraded_records[0]
            .uncertainty_note
            .as_deref()
            .unwrap_or("")
            .contains("envenenado"),
        "registro de degradação deve documentar envenenamento do mutex: {:?}",
        degraded_records[0].uncertainty_note
    );

    // Falha de câmera na thread de visão com vision_fault_records envenenado não pode derrubar a thread.
    poison_engine.set_camera_fault(CameraFaultMode::Offline);
    let fault_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while poison_engine
        .latest_fused_snapshot()
        .is_none_or(|snap| snap.camera_fault_count == 0)
    {
        assert!(
            std::time::Instant::now() < fault_deadline,
            "falha de câmera não foi contabilizada durante envenenamento do mutex"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // stop() deve finalizar ambas as threads sem pânico e preservar o registro de degradação.
    let poison_metrics = poison_engine.stop();
    assert!(poison_metrics.camera_fault_count >= 1);
    assert_eq!(poison_metrics.depth_frames_processed, 0);
    assert!(poison_metrics.depth_frames_rejected >= 1);
    assert!(!poison_metrics.vision_fault_records.is_empty());
    assert!(poison_metrics.vision_fault_records[0]
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("envenenado"));
}

#[test]
fn dual_tier_vision_loop_mantem_janela_deslizante_limitada_e_sobrevive_a_mutex_envenenado() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CameraCaptureError, CaptureTiming, DepthFrame, DepthIntrinsics, SensorFusionError,
        StereoFrame, StereoFrameSource, VerificationMode, VisionBackend, VisionBackendError,
        VisionInferenceOutput, VISION_LATENCY_SAMPLE_CAPACITY,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    const VISION_CAPTURE_TAG_NS: u64 = 10_000_000_000;
    const TARGET_FRAMES: u64 = (VISION_LATENCY_SAMPLE_CAPACITY as u64) + 128;

    struct SequentialTagFrameSource {
        next_frame_id: u64,
    }

    impl StereoFrameSource for SequentialTagFrameSource {
        fn next_frame(
            &mut self,
            clock: &MonotonicClock,
            fault: CameraFaultMode,
        ) -> Result<StereoFrame, CameraCaptureError> {
            self.next_frame_id = self.next_frame_id.wrapping_add(1);
            let frame_id = self.next_frame_id;
            if matches!(fault, CameraFaultMode::Offline) {
                return Err(CameraCaptureError::Offline {
                    frame_attempt: frame_id,
                });
            }
            let now_ns = clock.now_ns();
            Ok(StereoFrame {
                frame_id,
                width: 4,
                height: 4,
                baseline_m: 0.12,
                focal_px: 320.0,
                left_luma: vec![0u8; 16],
                right_luma: vec![0u8; 16],
                timing: CaptureTiming {
                    captured_at_ns: now_ns,
                    stamped_at_ns: now_ns,
                    capture_to_timestamp_ns: VISION_CAPTURE_TAG_NS + frame_id,
                },
            })
        }
    }

    struct FastToggleVisionBackend {
        fail_inference: Arc<AtomicBool>,
    }

    impl VisionBackend for FastToggleVisionBackend {
        fn backend_name(&self) -> &'static str {
            "fast-toggle-conformance-backend"
        }

        fn is_hardware_accelerated(&self) -> bool {
            false
        }

        fn verification_mode(&self) -> VerificationMode {
            VerificationMode::SyntheticStub
        }

        fn infer(&self, _frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
            if self.fail_inference.load(Ordering::Acquire) {
                return Err(VisionBackendError::InferenceFailed(
                    "falha sintética de inferência para teste de mutex envenenado".into(),
                ));
            }
            Ok(VisionInferenceOutput {
                obstacles: Vec::new(),
                hardware_accelerated: false,
            })
        }
    }

    // Parte 1: Janela deslizante circular limitada a VISION_LATENCY_SAMPLE_CAPACITY (4_096)
    // retendo exatamente as amostras mais recentes após > 4_096 quadros processados.
    assert_eq!(VISION_LATENCY_SAMPLE_CAPACITY, 4_096);
    let fail_inference = Arc::new(AtomicBool::new(false));
    let config = DualTierConfig {
        vision_period_ms: 0,
        frame_width: 4,
        frame_height: 4,
        ..DualTierConfig::default()
    };
    let pipeline = VisionPipeline::with_backend(
        Box::new(FastToggleVisionBackend {
            fail_inference: Arc::clone(&fail_inference),
        }),
        0.5,
        16,
    );
    let engine = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Nominal,
        pipeline,
        Box::new(SequentialTagFrameSource { next_frame_id: 0 }),
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(fused) = engine.latest_fused_snapshot() {
            if let Some(vision) = fused.vision {
                if vision.frame_id >= TARGET_FRAMES {
                    break;
                }
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "run_vision_loop não processou {TARGET_FRAMES} quadros dentro de 5s"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    let metrics = engine.stop();
    assert!(
        metrics.vision_frames_processed > VISION_LATENCY_SAMPLE_CAPACITY as u64,
        "esperado > {} quadros processados, obtido {}",
        VISION_LATENCY_SAMPLE_CAPACITY,
        metrics.vision_frames_processed
    );
    assert!(
        metrics.vision_pipeline_ns.len() <= VISION_LATENCY_SAMPLE_CAPACITY,
        "vision_pipeline_ns excedeu o teto de {}: {}",
        VISION_LATENCY_SAMPLE_CAPACITY,
        metrics.vision_pipeline_ns.len()
    );
    assert_eq!(
        metrics.vision_pipeline_ns.len(),
        VISION_LATENCY_SAMPLE_CAPACITY,
        "janela deslizante deve permanecer cheia com exatamente {} amostras",
        VISION_LATENCY_SAMPLE_CAPACITY
    );

    let vision_capture_samples: Vec<u64> = metrics
        .capture_to_timestamp_ns
        .iter()
        .copied()
        .filter(|&sample| sample > VISION_CAPTURE_TAG_NS)
        .collect();
    assert_eq!(
        vision_capture_samples.len(),
        VISION_LATENCY_SAMPLE_CAPACITY,
        "capture_to_timestamp_ns do tier de visão deve respeitar o teto de {}",
        VISION_LATENCY_SAMPLE_CAPACITY
    );
    let expected_newest = VISION_CAPTURE_TAG_NS + metrics.vision_frames_processed;
    let expected_oldest = expected_newest - (VISION_LATENCY_SAMPLE_CAPACITY as u64) + 1;
    assert_eq!(
        vision_capture_samples.first().copied(),
        Some(expected_oldest),
        "amostra mais antiga retida deve corresponder ao início da janela mais recente"
    );
    assert_eq!(
        vision_capture_samples.last().copied(),
        Some(expected_newest),
        "amostra mais recente retida deve corresponder ao último quadro processado"
    );
    assert!(
        vision_capture_samples
            .windows(2)
            .all(|pair| pair[1] == pair[0] + 1),
        "amostras da janela deslizante devem preservar ordem FIFO contígua das mais recentes"
    );

    // Parte 2: Sobrevivência fail-closed sem panic! diante de Mutex envenenado (PoisonError)
    // em todos os pontos de lock de DualTierPerceptionEngine e run_vision_loop.
    let fail_inference_p2 = Arc::new(AtomicBool::new(true));
    let pipeline_p2 = VisionPipeline::with_backend(
        Box::new(FastToggleVisionBackend {
            fail_inference: Arc::clone(&fail_inference_p2),
        }),
        0.5,
        16,
    );
    let engine_poisoned = DualTierPerceptionEngine::start_with_pacer(
        config,
        CameraFaultMode::Nominal,
        pipeline_p2,
        Box::new(SequentialTagFrameSource { next_frame_id: 0 }),
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        Box::new(HybridSpinPacer),
    );
    engine_poisoned.poison_mutexes_for_conformance_test();

    // Leitura e escrita de nuvem de pontos 3D sob latest_point_cloud envenenado não podem dar panic!.
    assert!(
        engine_poisoned.latest_point_cloud().is_none(),
        "latest_point_cloud deve retornar None em modo fail-closed sob PoisonError"
    );
    let depth_frame = DepthFrame {
        frame_id: 1,
        width: 2,
        height: 2,
        captured_at_ns: engine_poisoned.now_ns(),
        intrinsics: DepthIntrinsics {
            fx: 500.0,
            fy: 500.0,
            cx: 1.0,
            cy: 1.0,
        },
        depth_m: vec![2.0, 2.1, 2.2, 2.3],
    };
    let ingest_err = engine_poisoned
        .ingest_depth_frame(&depth_frame)
        .expect_err("ingest_depth_frame deve falhar fechado com LockPoisoned sob PoisonError");
    assert!(
        matches!(ingest_err, SensorFusionError::LockPoisoned(_)),
        "esperado SensorFusionError::LockPoisoned, obtido: {ingest_err:?}"
    );
    assert!(
        engine_poisoned.latest_point_cloud().is_none(),
        "mutex envenenado deve permanecer fail-closed retornando None"
    );

    // Leitura de registros de falha sob vision_fault_records envenenado não pode dar panic!
    // e deve emitir registro explícito de degradação.
    let degraded_records = engine_poisoned.vision_fault_records();
    assert!(
        !degraded_records.is_empty(),
        "vision_fault_records deve emitir registro explícito de degradação sob PoisonError"
    );
    assert!(
        degraded_records[0]
            .uncertainty_note
            .as_deref()
            .unwrap_or("")
            .contains("envenenado"),
        "registro de degradação deve documentar envenenamento do mutex: {:?}",
        degraded_records[0].uncertainty_note
    );

    // Exercita os dois ramos de falha em run_vision_loop (erro de inferência e câmera offline)
    // garantindo que a thread de visão não sofra panic! ao registrar falhas sob PoisonError.
    let wait_faults = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(snap) = engine_poisoned.latest_fused_snapshot() {
            if snap.camera_fault_count >= 2 {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < wait_faults,
            "run_vision_loop deve continuar contabilizando falhas de inferência sob PoisonError"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let faults_before_offline = engine_poisoned
        .latest_fused_snapshot()
        .map(|s| s.camera_fault_count)
        .unwrap_or(0);
    engine_poisoned.set_camera_fault(CameraFaultMode::Offline);
    let wait_offline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(snap) = engine_poisoned.latest_fused_snapshot() {
            if snap.camera_fault_count > faults_before_offline {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < wait_offline,
            "run_vision_loop deve continuar contabilizando falhas de câmera offline sob PoisonError"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let poisoned_metrics = engine_poisoned.stop();
    assert!(
        poisoned_metrics.camera_fault_count > faults_before_offline,
        "stop() deve encerrar sem panic! preservando contadores atômicos de falha"
    );
    assert!(
        !poisoned_metrics.vision_fault_records.is_empty(),
        "stop() deve preservar registro explícito de degradação sob PoisonError"
    );
}

#[test]
fn calibrated_stereo_dataset_reader_rejeita_path_traversal_symlink_e_leitura_ilimitada() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        CalibratedStereoDatasetReader, StereoCalibration, MAX_STEREO_DATASET_FRAMES,
        MAX_STEREO_MANIFEST_BYTES, MAX_STEREO_PGM_HEADER_BYTES,
    };

    let root = std::env::temp_dir().join(format!(
        "arkhe-perception-stereo-hardening-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let dataset_dir = root.join("dataset");
    let outside_dir = root.join("outside");
    std::fs::create_dir_all(&dataset_dir).expect("criar diretório de dataset");
    std::fs::create_dir_all(&outside_dir).expect("criar diretório externo");

    let write_manifest = |left_path: &str, right_path: &str, cal_json: &str| {
        let json = format!(
            r#"{{
                "calibration": {cal_json},
                "frames": [{{ "left_path": "{left_path}", "right_path": "{right_path}" }}]
            }}"#
        );
        std::fs::write(dataset_dir.join("dataset_manifest.json"), json)
            .expect("gravar dataset_manifest.json");
    };

    let valid_cal_json = r#"{"width":2,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true}"#;
    let valid_pgm_left = b"P5\n# quadro esquerdo calibrado\n2 2\n255\n\x10\x20\x30\x40";
    let valid_pgm_right = b"P5\n2 2\n255\n\x11\x21\x31\x41";
    std::fs::write(dataset_dir.join("left.pgm"), valid_pgm_left).expect("gravar left.pgm");
    std::fs::write(dataset_dir.join("right.pgm"), valid_pgm_right).expect("gravar right.pgm");
    std::fs::write(outside_dir.join("fora.pgm"), valid_pgm_left).expect("gravar fora.pgm");

    // Controle positivo: PGM P5 válido com comentário carrega exatamente os 4 bytes de payload.
    write_manifest("left.pgm", "right.pgm", valid_cal_json);
    let mut reader = CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect("dataset PGM P5 válido e confinado deve carregar");
    assert_eq!(reader.frame_count(), 1);
    let clock = MonotonicClock::new();
    let frame = arkhe_perception::StereoFrameSource::next_frame(
        &mut reader,
        &clock,
        CameraFaultMode::Nominal,
    )
    .expect("leitura do quadro PGM P5 válido");
    assert_eq!(frame.left_luma, vec![0x10, 0x20, 0x30, 0x40]);
    assert_eq!(frame.right_luma, vec![0x11, 0x21, 0x31, 0x41]);

    // (a) Path traversal (`../fora.pgm`) e caminho absoluto (`/etc/hosts`) devem falhar fechado.
    write_manifest("../outside/fora.pgm", "right.pgm", valid_cal_json);
    CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("path traversal ../outside/fora.pgm deve falhar fechado");

    write_manifest("/etc/hosts", "right.pgm", valid_cal_json);
    CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("caminho absoluto /etc/hosts deve falhar fechado");

    // (b) Symlink apontando para fora de `dataset_dir` deve falhar fechado.
    #[cfg(unix)]
    {
        let escaped_link = dataset_dir.join("escape_link.pgm");
        std::os::unix::fs::symlink(outside_dir.join("fora.pgm"), &escaped_link)
            .expect("criar symlink externo");
        write_manifest("escape_link.pgm", "right.pgm", valid_cal_json);
        CalibratedStereoDatasetReader::from_directory(&dataset_dir)
            .expect_err("symlink apontando para fora de dataset_dir deve falhar fechado");
        let _ = std::fs::remove_file(&escaped_link);
    }

    // (c) Manifesto válido acima de MAX_STEREO_MANIFEST_BYTES deve falhar fechado.
    let max_manifest_bytes = MAX_STEREO_MANIFEST_BYTES as usize;
    let valid_manifest_body = format!(
        r#"{{"calibration": {valid_cal_json}, "frames": [{{"left_path": "left.pgm", "right_path": "right.pgm"}}]}}"#
    );
    let mut oversized_manifest = String::with_capacity(max_manifest_bytes + 256);
    oversized_manifest.push_str(&valid_manifest_body);
    oversized_manifest.push_str(&" ".repeat(max_manifest_bytes + 16));
    std::fs::write(
        dataset_dir.join("dataset_manifest.json"),
        &oversized_manifest,
    )
    .expect("gravar manifesto acima do teto");
    CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("manifesto acima de MAX_STEREO_MANIFEST_BYTES deve falhar fechado");

    // (c.2) Quadro acima de expected_len + MAX_STEREO_PGM_HEADER_BYTES deve falhar fechado.
    let mut oversized_frame = Vec::with_capacity(4 + MAX_STEREO_PGM_HEADER_BYTES + 64);
    oversized_frame.extend_from_slice(b"P5\n2 2\n255\n");
    oversized_frame.resize(4 + MAX_STEREO_PGM_HEADER_BYTES + 32, 0xAA);
    std::fs::write(dataset_dir.join("oversized.pgm"), &oversized_frame)
        .expect("gravar quadro acima do teto");
    write_manifest("oversized.pgm", "right.pgm", valid_cal_json);
    CalibratedStereoDatasetReader::from_directory(&dataset_dir).expect_err(
        "quadro acima de expected_len + MAX_STEREO_PGM_HEADER_BYTES deve falhar fechado",
    );

    // (d) StereoCalibration inválida deve falhar fechado em validate(), from_in_memory() e from_directory().
    let invalid_calibrations = [
        StereoCalibration {
            width: 0,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            height: 0,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            baseline_m: 0.0,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            baseline_m: -0.05,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            focal_px: f32::NAN,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            focal_px: f32::INFINITY,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            cx_px: -1.0,
            ..StereoCalibration::default()
        },
        StereoCalibration {
            cy_px: 999.0,
            ..StereoCalibration::default()
        },
    ];
    for cal in invalid_calibrations {
        cal.validate()
            .expect_err("calibração inválida deve falhar em StereoCalibration::validate");
        let len = usize::from(cal.width) * usize::from(cal.height);
        CalibratedStereoDatasetReader::from_in_memory(cal, vec![(vec![0u8; len], vec![0u8; len])])
            .expect_err("from_in_memory deve rejeitar StereoCalibration inválida");
    }

    // Limite de quantidade de quadros em from_in_memory.
    let tiny_cal = StereoCalibration {
        width: 1,
        height: 1,
        baseline_m: 0.12,
        focal_px: 100.0,
        cx_px: 0.5,
        cy_px: 0.5,
        rectified: true,
    };
    let too_many_frames = vec![(vec![1u8], vec![1u8]); MAX_STEREO_DATASET_FRAMES + 1];
    CalibratedStereoDatasetReader::from_in_memory(tiny_cal, too_many_frames)
        .expect_err("from_in_memory deve rejeitar acima de MAX_STEREO_DATASET_FRAMES");

    // Calibração inválida no manifesto em disco (`width == 0`, `baseline_m <= 0.0`).
    write_manifest(
        "left.pgm",
        "right.pgm",
        r#"{"width":0,"height":2,"baseline_m":0.12,"focal_px":525.0,"cx_px":0.0,"cy_px":1.0,"rectified":true}"#,
    );
    CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("manifesto com width == 0 deve falhar fechado");

    write_manifest(
        "left.pgm",
        "right.pgm",
        r#"{"width":2,"height":2,"baseline_m":0.0,"focal_px":525.0,"cx_px":1.0,"cy_px":1.0,"rectified":true}"#,
    );
    CalibratedStereoDatasetReader::from_directory(&dataset_dir)
        .expect_err("manifesto com baseline_m <= 0.0 deve falhar fechado");

    // (e) PGM P5 estrito: dimensões divergentes, maxval != 255 e bytes excedentes devem falhar fechado.
    let bad_pgm_cases: &[(&str, &[u8])] = &[
        (
            "pgm-dimensoes-divergentes",
            b"P5\n4 1\n255\n\x10\x20\x30\x40",
        ),
        ("pgm-maxval-divergente", b"P5\n2 2\n65535\n\x10\x20\x30\x40"),
        (
            "pgm-bytes-excedentes",
            b"P5\n2 2\n255\n\x10\x20\x30\x40\x50\x60",
        ),
        ("pgm-payload-truncado", b"P5\n2 2\n255\n\x10\x20\x30"),
    ];
    for (name, bytes) in bad_pgm_cases {
        let fname = format!("{name}.pgm");
        std::fs::write(dataset_dir.join(&fname), bytes).expect("gravar PGM P5 inválido");
        write_manifest(&fname, "right.pgm", valid_cal_json);
        CalibratedStereoDatasetReader::from_directory(&dataset_dir).expect_err(&format!(
            "caso {name} deve falhar fechado no parser PGM P5 estrito"
        ));
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn arkr_protocolo_rejeita_count_or_len_acima_do_limite_e_recicla_worker() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        StereoFrame, TensorRtYoloV8Config, TensorRtYoloV8GpuStereoBackend, VisionBackend,
        VisionBackendError, MAX_IPC_ERROR_BYTES, MAX_OBSTACLES,
    };

    let pid = std::process::id();
    let root = PathBuf::from(format!("/tmp/arkhe-perception-arkr-strict-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("criar diretório temporário de teste ARKR");

    let fake_engine = root.join("yolov8n_arkr_strict.engine");
    let fake_engine_bytes = b"trt-engine-arkr-strict";
    std::fs::write(&fake_engine, fake_engine_bytes).expect("gravar engine de teste");
    let fake_engine_sha256 = arkhe_perception::sha256_hex(fake_engine_bytes);

    let make_frame = |frame_id: u64| {
        let clock = MonotonicClock::new();
        let mut cam = StereoCameraCaptureAdapter::new(32, 24, 0.12, 320.0);
        let mut frame: StereoFrame = cam
            .capture_synthetic(&clock, CameraFaultMode::Nominal)
            .expect("captura estéreo sintética");
        frame.frame_id = frame_id;
        frame
    };

    // Caso 1: status == 0 com count_or_len == MAX_OBSTACLES + 1 -> rejeita e recicla worker.
    // Caso 2: status == 1 com count_or_len == MAX_IPC_ERROR_BYTES + 1 -> rejeita e recicla worker.
    // Caso 3: hw_accel == 2 (fora de {0, 1}) -> rejeita e recicla worker.
    let scenarios: &[(&str, &str)] = &[
        (
            "overflow_obstacles",
            r#"
        if attempt == 1:
            n = MAX_OBSTACLES + 1
            try:
                stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, n, 1_000_000))
                for _ in range(n):
                    stdout.write(OBS_FMT.pack(1, 0.90, 2.0, 0.0, 0.5, 1.5))
                stdout.flush()
            except (BrokenPipeError, OSError):
                break
        else:
            stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 1_200_000))
            stdout.write(OBS_FMT.pack(7, 0.88, 3.25, -0.1, 0.55, 1.65))
            stdout.flush()
"#,
        ),
        (
            "overflow_error_len",
            r#"
        if attempt == 1:
            n = MAX_IPC_ERROR_BYTES + 1
            try:
                stdout.write(RESP_HDR_FMT.pack(b"ARKR", 1, 0, n, 500_000))
                stdout.write(b"E" * n)
                stdout.flush()
            except (BrokenPipeError, OSError):
                break
        else:
            stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 1_200_000))
            stdout.write(OBS_FMT.pack(7, 0.88, 3.25, -0.1, 0.55, 1.65))
            stdout.flush()
"#,
        ),
        (
            "invalid_hw_accel",
            r#"
        if attempt == 1:
            try:
                stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 2, 0, 500_000))
                stdout.flush()
            except (BrokenPipeError, OSError):
                break
        else:
            stdout.write(RESP_HDR_FMT.pack(b"ARKR", 0, 1, 1, 1_200_000))
            stdout.write(OBS_FMT.pack(7, 0.88, 3.25, -0.1, 0.55, 1.65))
            stdout.flush()
"#,
        ),
    ];

    for (name, branch_body) in scenarios {
        let scenario_dir = root.join(name);
        std::fs::create_dir_all(&scenario_dir).expect("criar diretório de cenário");
        let attempt_file = scenario_dir.join("attempt.txt");
        let pids_file = scenario_dir.join("pids.txt");
        let worker_script = scenario_dir.join("mock_worker.py");

        let script = format!(
            r#"#!/usr/bin/env python3
import argparse, mmap, os, struct, sys

REQ_FMT = struct.Struct("<4sIQ")
RESP_HDR_FMT = struct.Struct("<4sIIIQ")
OBS_FMT = struct.Struct("<Ifffff")
MAX_OBSTACLES = {MAX_OBSTACLES}
MAX_IPC_ERROR_BYTES = {MAX_IPC_ERROR_BYTES}
ATTEMPT_FILE = {attempt_path:?}
PIDS_FILE = {pids_path:?}

parser = argparse.ArgumentParser()
parser.add_argument("--engine", required=True)
parser.add_argument("--shm-name", required=True)
parser.add_argument("--shm-size", type=int, required=True)
parser.add_argument("--slot-stride", type=int, required=True)
parser.add_argument("--slot-count", type=int, default=2)
parser.add_argument("--confidence-threshold", type=float, default=0.45)
parser.add_argument("--max-disparity", type=int, default=64)
args, _ = parser.parse_known_args()

with open(PIDS_FILE, "a", encoding="utf-8") as fp:
    fp.write(f"{{os.getpid()}}\n")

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
        magic, _slot_idx, _frame_id = REQ_FMT.unpack(req)
        assert magic == b"ARKQ"
        attempt = 0
        if os.path.exists(ATTEMPT_FILE):
            with open(ATTEMPT_FILE, "r", encoding="utf-8") as fp:
                attempt = int(fp.read().strip() or "0")
        attempt += 1
        with open(ATTEMPT_FILE, "w", encoding="utf-8") as fp:
            fp.write(str(attempt))
{branch_body}
finally:
    mm.close()
"#,
            attempt_path = attempt_file.to_string_lossy(),
            pids_path = pids_file.to_string_lossy(),
        );
        std::fs::write(&worker_script, script).expect("gravar script mock ARKR");

        let cfg = TensorRtYoloV8Config {
            engine_path: fake_engine.clone(),
            expected_engine_sha256: Some(fake_engine_sha256.clone()),
            worker_command: worker_script,
            confidence_threshold: 0.45,
            max_disparity_px: 16,
            gpu_device_id: 0,
            ipc_timeout_ms: 500,
            ..TensorRtYoloV8Config::default()
        };
        let backend = TensorRtYoloV8GpuStereoBackend::new(cfg)
            .expect("inicializar backend TensorRT para cenário ARKR");

        // Primeira chamada deve falhar fechado e reciclar o handle do worker (*guard = None).
        let first_err = match backend.infer(&make_frame(1)) {
            Err(err) => err,
            Ok(out) => {
                panic!("cenário {name} deve falhar fechado na 1ª chamada, mas retornou Ok({out:?})")
            }
        };
        assert!(
            matches!(first_err, VisionBackendError::InferenceFailed(_)),
            "cenário {name} deve retornar InferenceFailed, obteve: {first_err:?}"
        );

        // Segunda chamada deve iniciar um novo processo worker limpo e concluir sem dessincronização.
        let second_ok = backend
            .infer(&make_frame(2))
            .unwrap_or_else(|err| panic!("cenário {name} deve recuperar na 2ª chamada: {err:?}"));
        assert!(second_ok.hardware_accelerated);
        assert_eq!(second_ok.obstacles.len(), 1);
        assert_eq!(second_ok.obstacles[0].class_id, 7);
        assert!((second_ok.obstacles[0].distance_m - 3.25).abs() < 1e-5);

        let pids_raw = std::fs::read_to_string(&pids_file).expect("ler log de PIDs do worker");
        let pids: Vec<&str> = pids_raw.lines().collect();
        assert_eq!(
            pids.len(),
            2,
            "cenário {name} deve reciclar o worker e iniciar novo processo (pids={pids:?})"
        );
        assert_ne!(
            pids[0], pids[1],
            "cenário {name} deve ter PID distinto após reciclagem do worker"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn vision_pipeline_descarta_obstaculos_invalidos_nan_e_nao_positivos_fail_closed() {
    let _rt_guard = acquire_rt_test_guard();
    use arkhe_perception::{
        Obstacle, StereoFrame, VerificationMode, VisionBackend, VisionBackendError,
        VisionInferenceOutput,
    };

    struct FixedObstaclesBackend {
        obstacles: Vec<Obstacle>,
    }

    impl VisionBackend for FixedObstaclesBackend {
        fn backend_name(&self) -> &'static str {
            "fixed-obstacles-test"
        }

        fn is_hardware_accelerated(&self) -> bool {
            false
        }

        fn verification_mode(&self) -> VerificationMode {
            VerificationMode::SyntheticStub
        }

        fn infer(&self, _frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
            Ok(VisionInferenceOutput {
                obstacles: self.obstacles.clone(),
                hardware_accelerated: false,
            })
        }
    }

    let invalid_obstacles = vec![
        Obstacle {
            class_id: 1,
            confidence: f32::NAN,
            distance_m: 2.0,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 2,
            confidence: -0.1,
            distance_m: 2.0,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 3,
            confidence: 1.5,
            distance_m: 2.0,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 4,
            confidence: 0.9,
            distance_m: 0.0,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 5,
            confidence: 0.9,
            distance_m: -1.5,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 6,
            confidence: 0.9,
            distance_m: f32::INFINITY,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 7,
            confidence: 0.9,
            distance_m: 2.0,
            bearing_rad: f32::NAN,
            width_m: 0.5,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 8,
            confidence: 0.9,
            distance_m: 2.0,
            bearing_rad: 0.0,
            width_m: f32::INFINITY,
            height_m: 1.5,
        },
        Obstacle {
            class_id: 9,
            confidence: 0.9,
            distance_m: 2.0,
            bearing_rad: 0.0,
            width_m: 0.5,
            height_m: -0.1,
        },
    ];

    for obs in &invalid_obstacles {
        assert!(
            !obs.is_valid(),
            "obstáculo inválido class_id={} não pode ser aceito por Obstacle::is_valid",
            obs.class_id
        );
    }

    let valid_obstacle = Obstacle {
        class_id: 42,
        confidence: 0.92,
        distance_m: 2.75,
        bearing_rad: -0.15,
        width_m: 0.6,
        height_m: 1.7,
    };
    assert!(valid_obstacle.is_valid());

    let clock = MonotonicClock::new();
    let mut cam = StereoCameraCaptureAdapter::new(32, 24, 0.12, 320.0);
    let frame = cam
        .capture_synthetic(&clock, CameraFaultMode::Nominal)
        .expect("captura estéreo nominal");

    // Somente obstáculos inválidos -> todos descartados, obstacle_count == 0 e distância == +inf.
    let pipeline_only_invalid = VisionPipeline::with_backend(
        Box::new(FixedObstaclesBackend {
            obstacles: invalid_obstacles.clone(),
        }),
        0.45,
        16,
    );
    let snap_empty = pipeline_only_invalid
        .process_frame_checked(&frame, &clock)
        .expect("pipeline deve processar quadro descartando obstáculos inválidos");
    assert_eq!(snap_empty.obstacle_count, 0);
    assert!(snap_empty.nearest_obstacle_distance_m.is_infinite());
    assert!(snap_empty.nearest_obstacle_distance_m.is_sign_positive());

    // Coexistência de obstáculos inválidos e um válido -> apenas o válido sobrevive.
    let mut mixed = invalid_obstacles;
    mixed.push(valid_obstacle);
    let pipeline_mixed = VisionPipeline::with_backend(
        Box::new(FixedObstaclesBackend { obstacles: mixed }),
        0.45,
        16,
    );
    let snap_mixed = pipeline_mixed
        .process_frame_checked(&frame, &clock)
        .expect("pipeline deve preservar obstáculo válido entre inválidos");
    assert_eq!(snap_mixed.obstacle_count, 1);
    assert_eq!(
        snap_mixed.nearest_obstacle_distance_m,
        f64::from(valid_obstacle.distance_m)
    );
    assert_eq!(snap_mixed.obstacles[0], valid_obstacle);
}
