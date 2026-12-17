//! Orquestrador dual-tier com isolamento lock-free entre o loop proprioceptivo de 1 kHz
//! e o pipeline assíncrono de visão (`PC-3`, `PC-4`, `PC-5`, `PC-6`).

use crate::clock::{MonotonicClock, TemporalAlignmentValidator, DEFAULT_MAX_SKEW_NS};
use crate::lockfree::{AtomicSnapshotBus, McuStateRing};
use crate::proprioceptive::{
    fuse_proprioceptive_and_vision, FusedProprioceptiveState, ImuFrameSource, ProprioceptiveEkf,
    RecordedImuFrameSource, FUSED_STATE_WORDS,
};
use crate::vision::{
    camera_fault_worker_record, CameraCaptureError, CameraFaultMode, StereoCameraCaptureAdapter,
    StereoFrameSource, VisionPipeline, VisionSnapshot, DEFAULT_VISION_STALE_THRESHOLD_NS,
    VISION_SNAPSHOT_WORDS,
};
use arkhe_cognition_sdk::worker::WorkerExecutionRecord;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

const FAULT_NOMINAL: u8 = 0;
const FAULT_DELAYED: u8 = 1;
const FAULT_OFFLINE: u8 = 2;

/// Capacidade do canal ring buffer entregue ao MCU central (potência de 2).
pub const MCU_RING_CAPACITY: usize = 1024;

/// Perfil explícito de temporização do loop proprioceptivo de 1 kHz.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacerProfile {
    /// Perfil estrito de produção RT/HIL usando `PosixRealTimePacer` (`clock_nanosleep`).
    #[default]
    PosixStrictRt,
    /// Perfil determinístico para hosts Linux não-RT em CI com `yield_now()` cooperativo + spin curto.
    HybridSpinNonRt,
}

impl PacerProfile {
    /// Retorna a identificação canônica serializada no relatório de auditoria.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PosixStrictRt => "POSIX_STRICT_RT",
            Self::HybridSpinNonRt => "HYBRID_SPIN_NON_RT",
        }
    }

    /// Converte uma string de CLI ou variável de ambiente em `PacerProfile`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "POSIX_STRICT_RT" | "POSIX-STRICT-RT" => Ok(Self::PosixStrictRt),
            "HYBRID_SPIN_NON_RT" | "HYBRID-SPIN-NON-RT" => Ok(Self::HybridSpinNonRt),
            other => Err(format!(
                "perfil de temporizador inválido '{other}'; valores aceitos: POSIX_STRICT_RT, HYBRID_SPIN_NON_RT"
            )),
        }
    }

    /// Instancia o `RealTimePacer` correspondente ao perfil selecionado.
    pub fn build_pacer(self) -> Box<dyn RealTimePacer> {
        match self {
            Self::PosixStrictRt => Box::new(PosixRealTimePacer),
            Self::HybridSpinNonRt => Box::new(HybridSpinPacer),
        }
    }
}

impl std::fmt::Display for PacerProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PacerProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Temporizador de tempo real injetável para controle de cadência do loop proprioceptivo de 1 kHz.
pub trait RealTimePacer: Send {
    /// Aguarda até `deadline_ns` no relógio monotônico comum, interrompendo imediatamente se `running` for falso.
    fn sleep_until_ns(&mut self, clock: &MonotonicClock, deadline_ns: u64, running: &AtomicBool);
}

/// Temporizador de tempo real em Linux/Orin usando `clock_nanosleep(CLOCK_MONOTONIC)` via
/// `arkhe-perception-posix` (preservando `#![forbid(unsafe_code)]` em `arkhe-perception`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PosixRealTimePacer;

impl RealTimePacer for PosixRealTimePacer {
    #[inline]
    fn sleep_until_ns(&mut self, clock: &MonotonicClock, deadline_ns: u64, running: &AtomicBool) {
        let after_ns = clock.now_ns();
        if deadline_ns > after_ns {
            let remaining_ns = deadline_ns - after_ns;
            if remaining_ns > 180_000 {
                #[cfg(feature = "posix-ipc")]
                arkhe_perception_posix::sleep_monotonic_nanos(remaining_ns - 100_000);
                #[cfg(all(not(feature = "posix-ipc"), not(target_arch = "wasm32")))]
                std::thread::sleep(std::time::Duration::from_nanos(remaining_ns - 120_000));
            }
            while running.load(Ordering::Acquire) && clock.now_ns() < deadline_ns {
                std::hint::spin_loop();
            }
        }
    }
}

/// Constrói o temporizador de tempo real padrão para a plataforma atual.
pub fn default_realtime_pacer() -> Box<dyn RealTimePacer> {
    Box::new(PosixRealTimePacer)
}

/// Temporizador híbrido para hosts Linux não-RT em CI: usa `std::thread::yield_now()`
/// cooperativo até a janela final de spin e `spin_loop()` nos últimos microssegundos antes
/// de `deadline_ns`, evitando o timer slack de `clock_nanosleep`/`std::thread::sleep`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HybridSpinPacer;

impl HybridSpinPacer {
    /// Janela final (em nanossegundos) dedicada a `spin_loop()` antes do deadline.
    pub const SPIN_WINDOW_NS: u64 = 50_000;
}

impl RealTimePacer for HybridSpinPacer {
    #[inline]
    fn sleep_until_ns(&mut self, clock: &MonotonicClock, deadline_ns: u64, running: &AtomicBool) {
        while running.load(Ordering::Acquire) {
            let now_ns = clock.now_ns();
            if now_ns >= deadline_ns {
                break;
            }
            if deadline_ns - now_ns > Self::SPIN_WINDOW_NS {
                std::thread::yield_now();
            } else {
                std::hint::spin_loop();
            }
        }
    }
}
/// Configuração do núcleo dual-tier de percepção.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DualTierConfig {
    /// Limiar máximo de skew temporal `|t_i - t_j|` em nanossegundos (`PC-1`).
    pub max_skew_ns: u64,
    /// Limite de idade para marcar o snapshot de visão como obsoleto em nanossegundos (`PC-6`).
    pub vision_stale_threshold_ns: u64,
    /// Período alvo do loop proprioceptivo em microssegundos (1_000 us = 1 kHz).
    pub proprioceptive_period_us: u64,
    /// Período alvo do worker de visão em milissegundos (33 ms ≈ 30 Hz).
    pub vision_period_ms: u64,
    /// Largura do quadro estéreo processado pelo tier de visão.
    pub frame_width: u16,
    /// Altura do quadro estéreo processado pelo tier de visão.
    pub frame_height: u16,
}

impl Default for DualTierConfig {
    fn default() -> Self {
        Self {
            max_skew_ns: DEFAULT_MAX_SKEW_NS,
            vision_stale_threshold_ns: DEFAULT_VISION_STALE_THRESHOLD_NS,
            proprioceptive_period_us: 1_000,
            vision_period_ms: 33,
            frame_width: 64,
            frame_height: 48,
        }
    }
}

/// Snapshot imutável fundido exposto de forma não bloqueante ao runtime cognitivo e à ponte Python.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusedPerceptionSnapshot {
    pub proprioceptive: FusedProprioceptiveState,
    pub vision: Option<VisionSnapshot>,
    pub vision_stale: bool,
    pub skew_rejected: bool,
    pub skew_rejections_total: u64,
    pub camera_fault_count: u64,
    pub mcu_packets_produced: u64,
}

/// Métricas agregadas coletadas ao encerrar uma execução do motor dual-tier.
#[derive(Debug, Clone)]
pub struct EngineRunMetrics {
    pub duration_ns: u64,
    pub ekf_cycles: u64,
    pub ekf_effective_hz: f64,
    pub deadline_overruns: u64,
    pub vision_frames_processed: u64,
    pub mcu_packets_produced: u64,
    pub mcu_packets_overwritten: u64,
    pub skew_rejections: u64,
    pub camera_fault_count: u64,
    pub capture_to_timestamp_ns: Vec<u64>,
    pub proprioceptive_cycle_ns: Vec<u64>,
    pub vision_pipeline_ns: Vec<u64>,
    pub vision_fault_records: Vec<WorkerExecutionRecord>,
}

struct SharedBusState {
    clock: MonotonicClock,
    skew_validator: TemporalAlignmentValidator,
    vision_bus: AtomicSnapshotBus<VISION_SNAPSHOT_WORDS>,
    fused_bus: AtomicSnapshotBus<FUSED_STATE_WORDS>,
    mcu_ring: McuStateRing<MCU_RING_CAPACITY, FUSED_STATE_WORDS>,
    running: AtomicBool,
    fault_mode: AtomicU8,
    fault_delay_ms: AtomicU64,
    camera_fault_count: AtomicU64,
    /// Exclusivo do worker de visão e consumidores fora do caminho crítico de 1 kHz.
    vision_fault_records: Mutex<Vec<WorkerExecutionRecord>>,
}

/// Motor dual-tier em Rust com thread proprioceptiva dedicada (1 kHz) e worker de visão isolado.
#[cfg(not(target_arch = "wasm32"))]
pub struct DualTierPerceptionEngine {
    shared: Arc<SharedBusState>,
    started_at_ns: u64,
    proprio_handle: Option<std::thread::JoinHandle<ProprioThreadReport>>,
    vision_handle: Option<std::thread::JoinHandle<VisionThreadReport>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct ProprioThreadReport {
    cycles: u64,
    deadline_overruns: u64,
    capture_to_timestamp_ns: Vec<u64>,
    cycle_latencies_ns: Vec<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
struct VisionThreadReport {
    frames_processed: u64,
    capture_to_timestamp_ns: Vec<u64>,
    pipeline_latencies_ns: Vec<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
impl DualTierPerceptionEngine {
    /// Inicia as threads independentes dos tiers proprioceptivo (1 kHz) e de visão assíncrona.
    pub fn start(config: DualTierConfig, initial_fault: CameraFaultMode) -> Self {
        let camera: Box<dyn StereoFrameSource> = Box::new(StereoCameraCaptureAdapter::new(
            config.frame_width,
            config.frame_height,
            0.12,
            320.0,
        ));
        Self::start_with_vision_pipeline(config, initial_fault, VisionPipeline::default(), camera)
    }

    /// Inicia o motor dual-tier com pipeline de visão explícito (ex.: TensorRT YOLOv8 + GPU stereo)
    /// e fonte de quadros estéreo calibrados, mantendo o loop proprioceptivo de 1 kHz isolado.
    pub fn start_with_vision_pipeline(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
    ) -> Self {
        Self::start_with_sources(
            config,
            initial_fault,
            pipeline,
            frame_source,
            Box::new(RecordedImuFrameSource::calibrated_stationary()),
        )
    }

    /// Inicia o motor dual-tier com injeção explícita de `ImuFrameSource`, `VisionPipeline`
    /// e `StereoFrameSource` (costura de integração para sensores reais e gravados),
    /// utilizando o temporizador de tempo real padrão (`default_realtime_pacer()`).
    pub fn start_with_sources(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
        imu_source: Box<dyn ImuFrameSource>,
    ) -> Self {
        Self::start_with_pacer(
            config,
            initial_fault,
            pipeline,
            frame_source,
            imu_source,
            default_realtime_pacer(),
        )
    }

    /// Inicia o motor dual-tier com injeção explícita de `RealTimePacer`, `ImuFrameSource`,
    /// `VisionPipeline` e `StereoFrameSource`.
    pub fn start_with_pacer(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
        imu_source: Box<dyn ImuFrameSource>,
        pacer: Box<dyn RealTimePacer>,
    ) -> Self {
        let (mode_code, delay_ms) = encode_fault_mode(initial_fault);
        let shared = Arc::new(SharedBusState {
            clock: MonotonicClock::new(),
            skew_validator: TemporalAlignmentValidator::new(config.max_skew_ns),
            vision_bus: AtomicSnapshotBus::new(),
            fused_bus: AtomicSnapshotBus::new(),
            mcu_ring: McuStateRing::new(),
            running: AtomicBool::new(true),
            fault_mode: AtomicU8::new(mode_code),
            fault_delay_ms: AtomicU64::new(delay_ms),
            camera_fault_count: AtomicU64::new(0),
            vision_fault_records: Mutex::new(Vec::new()),
        });
        let started_at_ns = shared.clock.now_ns();

        // Thread dedicada do tier proprioceptivo (1 kHz): ZERO locks compartilhados, ZERO alocação por ciclo,
        // ZERO transferências GPU ou sincronização de stream CUDA.
        let proprio_shared = Arc::clone(&shared);
        let proprio_handle = std::thread::Builder::new()
            .name("arkhe-perception-proprio-1khz".into())
            .spawn(move || run_proprioceptive_loop(proprio_shared, config, pacer, imu_source))
            .expect("falha ao iniciar thread proprioceptiva");

        // Thread assíncrona independente do tier de visão e detecção.
        let vision_shared = Arc::clone(&shared);
        let vision_handle = std::thread::Builder::new()
            .name("arkhe-perception-vision-async".into())
            .spawn(move || run_vision_loop(vision_shared, config, pipeline, frame_source))
            .expect("falha ao iniciar thread de visão");

        Self {
            shared,
            started_at_ns,
            proprio_handle: Some(proprio_handle),
            vision_handle: Some(vision_handle),
        }
    }

    /// Altera o modo de injeção de falha da câmera em tempo de execução sem bloquear nenhum tier.
    pub fn set_camera_fault(&self, fault: CameraFaultMode) {
        let (code, delay_ms) = encode_fault_mode(fault);
        self.shared
            .fault_delay_ms
            .store(delay_ms, Ordering::Release);
        self.shared.fault_mode.store(code, Ordering::Release);
    }

    /// Lê o snapshot fundido mais recente de forma não bloqueante (lock-free).
    pub fn latest_fused_snapshot(&self) -> Option<FusedPerceptionSnapshot> {
        let (_, proprioceptive) = self.shared.fused_bus.latest::<FusedProprioceptiveState>()?;
        let vision = self
            .shared
            .vision_bus
            .latest::<VisionSnapshot>()
            .map(|(_, snap)| snap);
        Some(FusedPerceptionSnapshot {
            vision_stale: proprioceptive.vision_stale(),
            skew_rejected: proprioceptive.skew_rejected(),
            proprioceptive,
            vision,
            skew_rejections_total: self.shared.skew_validator.rejected_count(),
            camera_fault_count: self.shared.camera_fault_count.load(Ordering::Acquire),
            mcu_packets_produced: self.shared.mcu_ring.produced_count(),
        })
    }

    /// Consome o próximo pacote de estado fundido destinado ao MCU central sem bloqueio.
    pub fn pop_mcu_state(&self) -> Option<FusedProprioceptiveState> {
        self.shared.mcu_ring.pop::<FusedProprioceptiveState>()
    }

    /// Total de pacotes já produzidos no canal do MCU central.
    pub fn mcu_packets_produced(&self) -> u64 {
        self.shared.mcu_ring.produced_count()
    }

    /// Retorna uma cópia dos registros `WorkerExecutionRecord` de falhas de câmera.
    pub fn vision_fault_records(&self) -> Vec<WorkerExecutionRecord> {
        self.shared
            .vision_fault_records
            .lock()
            .expect("lock de registros de falha de visão")
            .clone()
    }

    /// Encerra ambas as threads de forma limpa e retorna todas as métricas de latência e taxa.
    pub fn stop(mut self) -> EngineRunMetrics {
        self.shared.running.store(false, Ordering::Release);
        let duration_ns = self
            .shared
            .clock
            .now_ns()
            .saturating_sub(self.started_at_ns);

        let proprio = self
            .proprio_handle
            .take()
            .expect("handle proprioceptivo presente")
            .join()
            .expect("thread proprioceptiva finalizou sem pânico");
        let vision = self
            .vision_handle
            .take()
            .expect("handle de visão presente")
            .join()
            .expect("thread de visão finalizou sem pânico");

        let mut capture_to_timestamp_ns = proprio.capture_to_timestamp_ns;
        capture_to_timestamp_ns.extend_from_slice(&vision.capture_to_timestamp_ns);

        let duration_s = (duration_ns as f64 / 1_000_000_000.0).max(1e-6);
        let ekf_effective_hz = proprio.cycles as f64 / duration_s;
        let vision_fault_records = self
            .shared
            .vision_fault_records
            .lock()
            .expect("lock de registros de falha de visão")
            .clone();

        EngineRunMetrics {
            duration_ns,
            ekf_cycles: proprio.cycles,
            ekf_effective_hz,
            deadline_overruns: proprio.deadline_overruns,
            vision_frames_processed: vision.frames_processed,
            mcu_packets_produced: self.shared.mcu_ring.produced_count(),
            mcu_packets_overwritten: self.shared.mcu_ring.overwritten_count(),
            skew_rejections: self.shared.skew_validator.rejected_count(),
            camera_fault_count: self.shared.camera_fault_count.load(Ordering::Acquire),
            capture_to_timestamp_ns,
            proprioceptive_cycle_ns: proprio.cycle_latencies_ns,
            vision_pipeline_ns: vision.pipeline_latencies_ns,
            vision_fault_records,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn encode_fault_mode(fault: CameraFaultMode) -> (u8, u64) {
    match fault {
        CameraFaultMode::Nominal => (FAULT_NOMINAL, 0),
        CameraFaultMode::Delayed { delay_ms } => (FAULT_DELAYED, delay_ms),
        CameraFaultMode::Offline => (FAULT_OFFLINE, 0),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_fault_mode(shared: &SharedBusState) -> CameraFaultMode {
    match shared.fault_mode.load(Ordering::Acquire) {
        FAULT_DELAYED => CameraFaultMode::Delayed {
            delay_ms: shared.fault_delay_ms.load(Ordering::Acquire),
        },
        FAULT_OFFLINE => CameraFaultMode::Offline,
        _ => CameraFaultMode::Nominal,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn run_proprioceptive_loop(
    shared: Arc<SharedBusState>,
    config: DualTierConfig,
    mut pacer: Box<dyn RealTimePacer>,
    mut imu_source: Box<dyn ImuFrameSource>,
) -> ProprioThreadReport {
    let mut ekf = ProprioceptiveEkf::new();
    // Pré-alocação fora do caminho crítico para evitar alocações durante a malha de 1 kHz.
    let capacity = 16_384;
    let mut capture_to_timestamp_ns = Vec::with_capacity(capacity);
    let mut cycle_latencies_ns = Vec::with_capacity(capacity);

    let period_ns = config
        .proprioceptive_period_us
        .saturating_mul(1_000)
        .max(100_000);
    let mut next_deadline_ns = shared.clock.now_ns();
    let mut prev_imu_ns: Option<u64> = None;
    let mut cycles = 0u64;
    let mut deadline_overruns = 0u64;

    while shared.running.load(Ordering::Acquire) {
        let cycle_start_ns = shared.clock.now_ns();

        // Captura da IMU via fonte injetada (`ImuFrameSource`) sem gerador sintético inline.
        let imu = imu_source.next_sample(&shared.clock);

        let dt_s = match prev_imu_ns {
            Some(prev) => (imu.timing.captured_at_ns.saturating_sub(prev) as f64) / 1_000_000_000.0,
            None => (period_ns as f64) / 1_000_000_000.0,
        };
        prev_imu_ns = Some(imu.timing.captured_at_ns);

        // Executa EKF 6-estados em pilha sem alocação.
        let ekf_state = ekf.step(&imu, dt_s);

        // Leitura lock-free não bloqueante do último snapshot de visão.
        let latest_vision = shared.vision_bus.latest::<VisionSnapshot>().map(|(_, s)| s);
        let now_ns = shared.clock.now_ns();

        let fused = fuse_proprioceptive_and_vision(
            &imu,
            &ekf_state,
            latest_vision.as_ref(),
            now_ns,
            cycle_start_ns,
            config.vision_stale_threshold_ns,
            &shared.skew_validator,
        );

        // Publica no barramento cognitivo e no canal do MCU central de forma wait-free.
        shared.fused_bus.publish(&fused);
        shared.mcu_ring.push(&fused);

        if capture_to_timestamp_ns.len() < capacity {
            capture_to_timestamp_ns.push(imu.timing.capture_to_timestamp_ns);
            cycle_latencies_ns.push(fused.cycle_latency_ns);
        }
        cycles += 1;

        // Temporização determinística de 1 kHz via `RealTimePacer` (`clock_nanosleep` em Linux RT
        // ou `HybridSpinPacer` em CI não-RT), registrando estouros de deadline sem reset silencioso.
        next_deadline_ns = next_deadline_ns.saturating_add(period_ns);
        let after_ns = shared.clock.now_ns();
        if next_deadline_ns > after_ns {
            pacer.sleep_until_ns(&shared.clock, next_deadline_ns, &shared.running);
        } else {
            deadline_overruns = deadline_overruns.saturating_add(1);
        }
    }

    ProprioThreadReport {
        cycles,
        deadline_overruns,
        capture_to_timestamp_ns,
        cycle_latencies_ns,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn run_vision_loop(
    shared: Arc<SharedBusState>,
    config: DualTierConfig,
    pipeline: VisionPipeline,
    mut camera: Box<dyn StereoFrameSource>,
) -> VisionThreadReport {
    let mut capture_to_timestamp_ns = Vec::with_capacity(512);
    let mut pipeline_latencies_ns = Vec::with_capacity(512);
    let mut frames_processed = 0u64;
    let period = std::time::Duration::from_millis(config.vision_period_ms.max(5));

    while shared.running.load(Ordering::Acquire) {
        let fault = decode_fault_mode(&shared);
        match camera.next_frame(&shared.clock, fault) {
            Ok(frame) => {
                if !shared.running.load(Ordering::Acquire) {
                    break;
                }
                match pipeline.process_frame_checked(&frame, &shared.clock) {
                    Ok(snapshot) => {
                        shared.vision_bus.publish(&snapshot);
                        capture_to_timestamp_ns.push(frame.timing.capture_to_timestamp_ns);
                        pipeline_latencies_ns.push(snapshot.pipeline_latency_ns);
                        frames_processed += 1;
                    }
                    Err(err) => {
                        let now_ns = shared.clock.now_ns();
                        shared.camera_fault_count.fetch_add(1, Ordering::Release);
                        let cap_err = CameraCaptureError::DatasetIoError {
                            frame_attempt: frame.frame_id,
                            reason: err.to_string(),
                        };
                        let record = camera_fault_worker_record(&cap_err, now_ns);
                        let mut records = shared
                            .vision_fault_records
                            .lock()
                            .expect("lock de registros de falha de visão");
                        if records.len() < 64 {
                            records.push(record);
                        }
                    }
                }
            }
            Err(err) => {
                let now_ns = shared.clock.now_ns();
                shared.camera_fault_count.fetch_add(1, Ordering::Release);
                let record = camera_fault_worker_record(&err, now_ns);
                let mut records = shared
                    .vision_fault_records
                    .lock()
                    .expect("lock de registros de falha de visão");
                if records.len() < 64 {
                    records.push(record);
                }
            }
        }

        // Espera interruptível até o próximo frame de visão.
        let deadline = shared
            .clock
            .now_ns()
            .saturating_add(period.as_nanos() as u64);
        while shared.running.load(Ordering::Acquire) && shared.clock.now_ns() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    VisionThreadReport {
        frames_processed,
        capture_to_timestamp_ns,
        pipeline_latencies_ns,
    }
}
