//! Orquestrador dual-tier com isolamento lock-free entre o loop proprioceptivo de 1 kHz
//! e o pipeline assíncrono de visão (`PC-3`, `PC-4`, `PC-5`, `PC-6`).

use crate::clock::{MonotonicClock, TemporalAlignmentValidator, DEFAULT_MAX_SKEW_NS};
use crate::depth::{
    DepthCloudSummary, DepthFilterConfig, DepthFrame, PointCloud3D, DEPTH_CLOUD_SUMMARY_WORDS,
};
use crate::lockfree::{AtomicSnapshotBus, McuStateRing};
use crate::proprioceptive::{
    fuse_proprioceptive_and_vision, EncoderFrameSource, FusedProprioceptiveState, ImuFrameSource,
    JointEncoderVector33, ProprioceptiveEkf, RecordedImuFrameSource, SensorFusionError,
    DEFAULT_ENCODER_MAX_STALE_NS, FLAG_ENCODERS_AVAILABLE, FLAG_ENCODERS_INVALID,
    FLAG_ENCODERS_STALE, FLAG_JOINTS_AVAILABLE, FUSED_STATE_WORDS, JOINT_ENCODER_VECTOR33_WORDS,
};
use crate::vision::{
    camera_fault_worker_record, CameraCaptureError, CameraFaultMode, StereoCameraCaptureAdapter,
    StereoFrameSource, VisionPipeline, VisionSnapshot, DEFAULT_VISION_STALE_THRESHOLD_NS,
    VISION_SNAPSHOT_WORDS,
};
use arkhe_cognition_sdk::worker::WorkerExecutionRecord;
use arkhe_cognition_sdk::Digest32;
use arkhe_metacognition::{
    AccessMarker, BroadcastEvent, BroadcastToMetacognition, TauEpistemicStatus, NOISE_THRESHOLD,
};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

const FAULT_NOMINAL: u8 = 0;
const FAULT_DELAYED: u8 = 1;
const FAULT_OFFLINE: u8 = 2;

/// Período padrão do loop proprioceptivo (1 ms = 1 kHz).
const DEFAULT_PROPRIOCEPTIVE_PERIOD_NS: u64 = 1_000_000;
/// Margem mínima de spin do pacer adaptativo (100 us, preservando baixa CPU em `PREEMPT_RT`).
const MIN_ADAPTIVE_SPIN_MARGIN_NS: u64 = 100_000;
/// Fração máxima do período alocável à margem de spin adaptativa (70% -> 700 us em 1 ms).
const MAX_SPIN_MARGIN_NUMERATOR: u64 = 7;
const MAX_SPIN_MARGIN_DENOMINATOR: u64 = 10;
/// Duração mínima de sono que compensa o custo da syscall `clock_nanosleep`.
const MIN_SLEEP_DURATION_NS: u64 = 50_000;
/// Folga de segurança adicionada acima do overshoot observado no wakeup do kernel.
const OVERSHOOT_HEADROOM_NS: u64 = 40_000;
/// Divisor EWMA inteiro para decaimento gradual da margem quando o jitter cessa.
const SPIN_MARGIN_DECAY_DIVISOR: u64 = 16;
/// Passo mínimo de decaimento por ciclo calmo (1 us).
const MIN_SPIN_MARGIN_DECAY_STEP_NS: u64 = 1_000;
/// Limite de períodos compensáveis após atrasos curtos no loop proprioceptivo.
const MAX_CATCHUP_PERIODS: u64 = 16;
/// Teto de registros `WorkerExecutionRecord` de falha de visão retidos em memória.
const MAX_VISION_FAULT_RECORDS: usize = 64;

/// Capacidade do canal ring buffer entregue ao MCU central (potência de 2).
pub const MCU_RING_CAPACITY: usize = 1024;
/// Teto explícito de amostras de latência coletadas no tier proprioceptivo (alocação única pré-loop).
pub const PROPRIO_LATENCY_SAMPLE_CAPACITY: usize = 16_384;
/// Capacidade máxima da janela deslizante circular (`VecDeque`) de amostras de latência do tier de visão.
pub const VISION_LATENCY_SAMPLE_CAPACITY: usize = 4_096;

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
            Self::PosixStrictRt => Box::new(PosixRealTimePacer::default()),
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
    /// Configura a thread proprioceptiva antes do início do loop de tempo real
    /// (por exemplo, redução de `timer_slack` e calibração do teto de margem para `period_ns`).
    fn prepare_thread(&mut self, _period_ns: u64) {}

    /// Aguarda até `deadline_ns` no relógio monotônico comum, interrompendo imediatamente se
    /// `running` for falso. Retorna o overshoot de wakeup observado em nanossegundos.
    fn sleep_until_ns(
        &mut self,
        clock: &MonotonicClock,
        deadline_ns: u64,
        running: &AtomicBool,
    ) -> u64;
}

/// Temporizador de tempo real em Linux/Orin usando `clock_nanosleep(CLOCK_MONOTONIC)` e
/// `prctl(PR_SET_TIMERSLACK, 1)` via `arkhe-perception-posix` com margem de spin adaptativa
/// (preservando `#![forbid(unsafe_code)]` em `arkhe-perception`).
#[derive(Debug, Clone, Copy)]
pub struct PosixRealTimePacer {
    spin_margin_ns: u64,
    min_spin_margin_ns: u64,
    max_spin_margin_ns: u64,
    max_wakeup_overshoot_ns: u64,
    timer_slack_configured: bool,
}

impl Default for PosixRealTimePacer {
    fn default() -> Self {
        Self::new(DEFAULT_PROPRIOCEPTIVE_PERIOD_NS)
    }
}

impl PosixRealTimePacer {
    /// Cria um pacer adaptativo calibrado para `period_ns` (ex.: `1_000_000` ns para 1 kHz).
    pub fn new(period_ns: u64) -> Self {
        let (min_spin_margin_ns, max_spin_margin_ns) = Self::margin_bounds_for_period(period_ns);
        Self {
            spin_margin_ns: min_spin_margin_ns,
            min_spin_margin_ns,
            max_spin_margin_ns,
            max_wakeup_overshoot_ns: 0,
            timer_slack_configured: false,
        }
    }

    #[inline]
    fn margin_bounds_for_period(period_ns: u64) -> (u64, u64) {
        let max_margin = period_ns
            .saturating_mul(MAX_SPIN_MARGIN_NUMERATOR)
            .checked_div(MAX_SPIN_MARGIN_DENOMINATOR)
            .unwrap_or(MIN_ADAPTIVE_SPIN_MARGIN_NS)
            .max(1);
        let min_margin = MIN_ADAPTIVE_SPIN_MARGIN_NS.min(max_margin);
        (min_margin, max_margin)
    }

    /// Atualiza os limites de margem adaptativa para o período efetivo do loop.
    pub fn configure_period(&mut self, period_ns: u64) {
        let (min_margin, max_margin) = Self::margin_bounds_for_period(period_ns);
        self.min_spin_margin_ns = min_margin;
        self.max_spin_margin_ns = max_margin;
        self.spin_margin_ns = self.spin_margin_ns.clamp(min_margin, max_margin);
    }

    /// Retorna a margem de spin adaptativa atual em nanossegundos.
    #[inline]
    pub fn spin_margin_ns(&self) -> u64 {
        self.spin_margin_ns
    }

    /// Retorna o piso da margem de spin adaptativa em nanossegundos.
    #[inline]
    pub fn min_spin_margin_ns(&self) -> u64 {
        self.min_spin_margin_ns
    }

    /// Retorna o teto da margem de spin adaptativa em nanossegundos.
    #[inline]
    pub fn max_spin_margin_ns(&self) -> u64 {
        self.max_spin_margin_ns
    }

    /// Retorna o maior overshoot de wakeup observado até o momento em nanossegundos.
    #[inline]
    pub fn max_wakeup_overshoot_ns(&self) -> u64 {
        self.max_wakeup_overshoot_ns
    }

    /// Indica se `prctl(PR_SET_TIMERSLACK, 1)` foi aplicado com sucesso na thread.
    #[inline]
    pub fn timer_slack_configured(&self) -> bool {
        self.timer_slack_configured
    }

    /// Atualiza a margem adaptativa com base no overshoot observado em um wakeup de sono:
    /// ataque rápido sob jitter para proteger a cadência e decaimento gradual quando o jitter cessa.
    #[inline]
    pub fn observe_wakeup_overshoot(&mut self, overshoot_ns: u64) {
        self.max_wakeup_overshoot_ns = self.max_wakeup_overshoot_ns.max(overshoot_ns);
        let target_margin_ns = overshoot_ns
            .saturating_add(OVERSHOOT_HEADROOM_NS)
            .clamp(self.min_spin_margin_ns, self.max_spin_margin_ns);

        if target_margin_ns > self.spin_margin_ns {
            self.spin_margin_ns = target_margin_ns;
        } else if target_margin_ns < self.spin_margin_ns {
            let diff = self.spin_margin_ns - target_margin_ns;
            let step = (diff / SPIN_MARGIN_DECAY_DIVISOR)
                .max(MIN_SPIN_MARGIN_DECAY_STEP_NS)
                .min(diff);
            self.spin_margin_ns = self
                .spin_margin_ns
                .saturating_sub(step)
                .max(self.min_spin_margin_ns);
        }
    }
}

impl RealTimePacer for PosixRealTimePacer {
    fn prepare_thread(&mut self, period_ns: u64) {
        self.configure_period(period_ns);
        #[cfg(feature = "posix-ipc")]
        {
            self.timer_slack_configured = arkhe_perception_posix::configure_low_timer_slack();
        }
    }

    #[inline]
    fn sleep_until_ns(
        &mut self,
        clock: &MonotonicClock,
        deadline_ns: u64,
        running: &AtomicBool,
    ) -> u64 {
        let before_ns = clock.now_ns();
        if deadline_ns <= before_ns {
            let late_ns = before_ns.saturating_sub(deadline_ns);
            self.max_wakeup_overshoot_ns = self.max_wakeup_overshoot_ns.max(late_ns);
            return late_ns;
        }

        let sleep_target_ns = deadline_ns.saturating_sub(self.spin_margin_ns);
        let sleep_duration_ns = sleep_target_ns.saturating_sub(before_ns);
        let mut observed_overshoot_ns = 0u64;

        if sleep_duration_ns >= MIN_SLEEP_DURATION_NS {
            #[cfg(feature = "posix-ipc")]
            arkhe_perception_posix::sleep_monotonic_nanos(sleep_duration_ns);
            #[cfg(all(not(feature = "posix-ipc"), not(target_arch = "wasm32")))]
            std::thread::sleep(std::time::Duration::from_nanos(sleep_duration_ns));

            let wakeup_ns = clock.now_ns();
            observed_overshoot_ns = wakeup_ns.saturating_sub(sleep_target_ns);
            self.observe_wakeup_overshoot(observed_overshoot_ns);
        }

        while running.load(Ordering::Acquire) && clock.now_ns() < deadline_ns {
            std::hint::spin_loop();
        }

        if running.load(Ordering::Acquire) {
            let final_overshoot_ns = clock.now_ns().saturating_sub(deadline_ns);
            let reported = observed_overshoot_ns.max(final_overshoot_ns);
            self.max_wakeup_overshoot_ns = self.max_wakeup_overshoot_ns.max(reported);
            return reported;
        }
        observed_overshoot_ns
    }
}

/// Constrói o temporizador de tempo real padrão para a plataforma atual.
pub fn default_realtime_pacer() -> Box<dyn RealTimePacer> {
    Box::new(PosixRealTimePacer::default())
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
    fn sleep_until_ns(
        &mut self,
        clock: &MonotonicClock,
        deadline_ns: u64,
        running: &AtomicBool,
    ) -> u64 {
        while running.load(Ordering::Acquire) {
            let now_ns = clock.now_ns();
            if now_ns >= deadline_ns {
                return now_ns.saturating_sub(deadline_ns);
            }
            if deadline_ns - now_ns > Self::SPIN_WINDOW_NS {
                std::thread::yield_now();
            } else {
                std::hint::spin_loop();
            }
        }
        0
    }
}
const fn default_encoder_max_stale_ns() -> u64 {
    DEFAULT_ENCODER_MAX_STALE_NS
}

/// Configuração do núcleo dual-tier de percepção.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DualTierConfig {
    /// Limiar máximo de skew temporal `|t_i - t_j|` em nanossegundos (`PC-1`).
    pub max_skew_ns: u64,
    /// Limite de idade para marcar o snapshot de visão como obsoleto em nanossegundos (`PC-6`).
    pub vision_stale_threshold_ns: u64,
    /// Limite de obsolescência/skew aceito para o vetor de 33 encoders articulares (ns).
    #[serde(default = "default_encoder_max_stale_ns")]
    pub encoder_max_stale_ns: u64,
    /// Configuração determinística de filtragem e voxelização para `DepthFrame` -> `PointCloud3D`.
    #[serde(default)]
    pub depth_filter: DepthFilterConfig,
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
            encoder_max_stale_ns: DEFAULT_ENCODER_MAX_STALE_NS,
            depth_filter: DepthFilterConfig::default(),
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
    /// Último vetor lock-free de 33 encoders articulares publicado no tier de 1 kHz.
    #[serde(default)]
    pub joint_encoders: Option<JointEncoderVector33>,
    /// Resumo compacto lock-free da última nuvem `PointCloud3D` aceita no tier assíncrono de 30 Hz.
    #[serde(default)]
    pub depth_cloud: Option<DepthCloudSummary>,
    /// Indica se o resumo de profundidade está ausente ou excedeu `depth_filter.max_age_ns`.
    #[serde(default)]
    pub depth_stale: bool,
    /// Total acumulado de quadros `DepthFrame` rejeitados em modo fail-closed.
    #[serde(default)]
    pub depth_rejections_total: u64,
    /// Última nuvem de pontos 3D completa ingerida no tier assíncrono.
    #[serde(default)]
    pub point_cloud: Option<PointCloud3D>,
    pub vision_stale: bool,
    pub skew_rejected: bool,
    pub skew_rejections_total: u64,
    pub camera_fault_count: u64,
    pub mcu_packets_produced: u64,
}

/// Sinal de anomalia sensorial extraído de `PerceptionCore` (`skew`, `vision_stale`,
/// `torque_perturbation`) para encaminhamento ao contrato ablatável [`BroadcastToMetacognition`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensoryAnomalySignal {
    /// Indica se a fusão temporal foi rejeitada por skew acima do limiar (`PC-1`).
    pub skew_rejected: bool,
    /// Indica se o snapshot de visão está obsoleto (`PC-6`).
    pub vision_stale: bool,
    /// Perturbação de torque observada/solicitada em N·m (`>= 0.0`, finita).
    pub torque_perturbation_nm: f64,
    /// Limite nominal de torque articular em N·m (`> 0.0`) usado na normalização do sinal.
    pub torque_limit_nm: f64,
    /// Total acumulado de rejeições por skew no barramento de percepção.
    pub skew_rejections_total: u64,
    /// Total acumulado de falhas de câmera observadas.
    pub camera_fault_count: u64,
    /// Latência observada do ciclo proprioceptivo de 1 kHz em nanossegundos.
    pub proprioceptive_cycle_ns: u64,
    /// Saliência declarada do evento em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Classificação epistemológica τ da origem do sinal (`DERIVADO` para sensor sintético,
    /// `CONFIRMADO` apenas para runtime vivo verificado multi-seed).
    pub source_tau_status: TauEpistemicStatus,
}

impl SensoryAnomalySignal {
    /// Converte o sinal de anomalia sensorial em [`BroadcastEvent`] determinístico.
    ///
    /// Falha fechado (`NOISE_THRESHOLD + 1.0`) caso `torque_perturbation_nm` seja não finito
    /// ou negativo, ou caso `torque_limit_nm` não seja finito e positivo.
    pub fn to_broadcast_event(&self, broadcast_id: Digest32) -> BroadcastEvent {
        let noise_level = if !self.torque_perturbation_nm.is_finite()
            || self.torque_perturbation_nm < 0.0
            || !self.torque_limit_nm.is_finite()
            || self.torque_limit_nm <= 0.0
        {
            NOISE_THRESHOLD + 1.0
        } else {
            let normalized_torque = (self.torque_perturbation_nm / self.torque_limit_nm).min(2.0);
            let mut noise = normalized_torque * 0.10;
            if self.skew_rejected {
                noise += 0.025;
            }
            if self.vision_stale {
                noise += 0.015;
            }
            noise.max(f64::EPSILON)
        };

        BroadcastEvent {
            broadcast_id,
            source_module: "arkhe-perception/perception_core".into(),
            salience_bps: self.salience_bps.min(10_000),
            noise_level,
            evidence_refs: vec![broadcast_id],
        }
    }
}

impl FusedPerceptionSnapshot {
    /// Constrói um [`SensoryAnomalySignal`] combinando flags temporais (`skew_rejected`,
    /// `vision_stale`) do snapshot fundido com a perturbação de torque observada.
    pub fn sensory_anomaly_signal(
        &self,
        torque_perturbation_nm: f64,
        torque_limit_nm: f64,
        salience_bps: u16,
        source_tau_status: TauEpistemicStatus,
    ) -> SensoryAnomalySignal {
        SensoryAnomalySignal {
            skew_rejected: self.skew_rejected,
            vision_stale: self.vision_stale,
            torque_perturbation_nm,
            torque_limit_nm,
            skew_rejections_total: self.skew_rejections_total,
            camera_fault_count: self.camera_fault_count,
            proprioceptive_cycle_ns: self.proprioceptive.cycle_latency_ns,
            salience_bps: salience_bps.min(10_000),
            source_tau_status,
        }
    }
}

/// Métricas agregadas coletadas ao encerrar uma execução do motor dual-tier.
#[derive(Debug, Clone)]
pub struct EngineRunMetrics {
    pub duration_ns: u64,
    pub ekf_cycles: u64,
    pub ekf_effective_hz: f64,
    pub deadline_overruns: u64,
    pub max_wakeup_overshoot_ns: u64,
    pub vision_frames_processed: u64,
    pub mcu_packets_produced: u64,
    pub mcu_packets_overwritten: u64,
    pub skew_rejections: u64,
    pub camera_fault_count: u64,
    pub depth_frames_processed: u64,
    pub depth_frames_rejected: u64,
    pub capture_to_timestamp_ns: Vec<u64>,
    pub proprioceptive_cycle_ns: Vec<u64>,
    pub vision_pipeline_ns: Vec<u64>,
    pub vision_fault_records: Vec<WorkerExecutionRecord>,
}

struct SharedBusState {
    clock: MonotonicClock,
    skew_validator: TemporalAlignmentValidator,
    depth_filter: DepthFilterConfig,
    vision_bus: AtomicSnapshotBus<VISION_SNAPSHOT_WORDS>,
    encoder_bus: AtomicSnapshotBus<JOINT_ENCODER_VECTOR33_WORDS>,
    depth_bus: AtomicSnapshotBus<DEPTH_CLOUD_SUMMARY_WORDS>,
    fused_bus: AtomicSnapshotBus<FUSED_STATE_WORDS>,
    mcu_ring: McuStateRing<MCU_RING_CAPACITY, FUSED_STATE_WORDS>,
    running: AtomicBool,
    fault_mode: AtomicU8,
    fault_delay_ms: AtomicU64,
    camera_fault_count: AtomicU64,
    depth_frames_processed: AtomicU64,
    depth_frames_rejected: AtomicU64,
    /// Exclusivo do worker de visão e consumidores fora do caminho crítico de 1 kHz.
    vision_fault_records: Mutex<Vec<WorkerExecutionRecord>>,
    /// Última nuvem de pontos 3D válida; acessada exclusivamente fora do caminho crítico de 1 kHz.
    latest_point_cloud: Mutex<Option<PointCloud3D>>,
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
    max_wakeup_overshoot_ns: u64,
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
    /// `VisionPipeline` e `StereoFrameSource` (costura determinística para testes de pacing).
    pub fn start_with_pacer(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
        imu_source: Box<dyn ImuFrameSource>,
        pacer: Box<dyn RealTimePacer>,
    ) -> Self {
        Self::start_internal(
            config,
            initial_fault,
            pipeline,
            frame_source,
            imu_source,
            None,
            pacer,
        )
    }

    /// Inicia o motor dual-tier acoplando uma fonte de 33 encoders articulares (`EncoderFrameSource`)
    /// ao loop proprioceptivo de 1 kHz via `ProprioceptiveEkf::step_with_encoders`, além de
    /// `RealTimePacer`, `ImuFrameSource`, `VisionPipeline` e `StereoFrameSource`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_encoders_and_pacer(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
        imu_source: Box<dyn ImuFrameSource>,
        encoder_source: Box<dyn EncoderFrameSource>,
        pacer: Box<dyn RealTimePacer>,
    ) -> Self {
        Self::start_internal(
            config,
            initial_fault,
            pipeline,
            frame_source,
            imu_source,
            Some(encoder_source),
            pacer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_internal(
        config: DualTierConfig,
        initial_fault: CameraFaultMode,
        pipeline: VisionPipeline,
        frame_source: Box<dyn StereoFrameSource>,
        imu_source: Box<dyn ImuFrameSource>,
        encoder_source: Option<Box<dyn EncoderFrameSource>>,
        pacer: Box<dyn RealTimePacer>,
    ) -> Self {
        let (mode_code, delay_ms) = encode_fault_mode(initial_fault);
        let shared = Arc::new(SharedBusState {
            clock: MonotonicClock::new(),
            skew_validator: TemporalAlignmentValidator::new(config.max_skew_ns),
            depth_filter: config.depth_filter,
            vision_bus: AtomicSnapshotBus::new(),
            encoder_bus: AtomicSnapshotBus::new(),
            depth_bus: AtomicSnapshotBus::new(),
            fused_bus: AtomicSnapshotBus::new(),
            mcu_ring: McuStateRing::new(),
            running: AtomicBool::new(true),
            fault_mode: AtomicU8::new(mode_code),
            fault_delay_ms: AtomicU64::new(delay_ms),
            camera_fault_count: AtomicU64::new(0),
            depth_frames_processed: AtomicU64::new(0),
            depth_frames_rejected: AtomicU64::new(0),
            vision_fault_records: Mutex::new(Vec::new()),
            latest_point_cloud: Mutex::new(None),
        });
        let started_at_ns = shared.clock.now_ns();

        // Thread dedicada do tier proprioceptivo (1 kHz): ZERO locks compartilhados, ZERO alocação por ciclo,
        // ZERO transferências GPU ou sincronização de stream CUDA.
        let proprio_shared = Arc::clone(&shared);
        let proprio_handle = std::thread::Builder::new()
            .name("arkhe-perception-proprio-1khz".into())
            .spawn(move || {
                run_proprioceptive_loop(proprio_shared, config, pacer, imu_source, encoder_source)
            })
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

    /// Retorna o instante atual no relógio monotônico interno do motor (ns).
    #[inline]
    pub fn now_ns(&self) -> u64 {
        self.shared.clock.now_ns()
    }

    /// Alias compatível para o instante atual no relógio monotônico interno do motor (ns).
    #[inline]
    pub fn clock_now_ns(&self) -> u64 {
        self.now_ns()
    }

    /// Publica de forma wait-free um vetor de 33 encoders articulares para fusão no loop de 1 kHz.
    #[inline]
    pub fn publish_joint_encoders(&self, encoders: &JointEncoderVector33) -> u64 {
        self.shared.encoder_bus.publish(encoders)
    }

    /// Ingere um `DepthFrame` no tier assíncrono de 30 Hz (fora do loop proprioceptivo de 1 kHz),
    /// projetando-o em `PointCloud3D` em modo fail-closed e publicando seu `DepthCloudSummary`
    /// no barramento lock-free.
    ///
    /// Em caso de rejeição (`NaN`/`Inf`, quadro obsoleto, skew excessivo, teto de pontos ou
    /// excesso de pixels inválidos), preserva intactos a última nuvem e o último resumo válidos.
    pub fn ingest_depth_frame(
        &self,
        frame: &DepthFrame,
    ) -> Result<PointCloud3D, SensorFusionError> {
        let now_ns = self.shared.clock.now_ns();
        match frame.to_point_cloud(now_ns, &self.shared.depth_filter) {
            Ok(cloud) => {
                let mut guard = match self.shared.latest_point_cloud.lock() {
                    Ok(guard) => guard,
                    Err(_) => {
                        self.shared
                            .depth_frames_rejected
                            .fetch_add(1, Ordering::Release);
                        return Err(SensorFusionError::LockPoisoned(
                            "mutex latest_point_cloud envenenado".into(),
                        ));
                    }
                };
                let summary = cloud.summary();
                *guard = Some(cloud.clone());
                drop(guard);
                self.shared.depth_bus.publish(&summary);
                self.shared
                    .depth_frames_processed
                    .fetch_add(1, Ordering::Release);
                Ok(cloud)
            }
            Err(err) => {
                self.shared
                    .depth_frames_rejected
                    .fetch_add(1, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Retorna a última nuvem de pontos 3D válida ingerida (fora do loop crítico de 1 kHz).
    /// Degrada fail-closed retornando `None` se o mutex estiver envenenado.
    pub fn latest_point_cloud(&self) -> Option<PointCloud3D> {
        self.shared
            .latest_point_cloud
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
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
        let joint_encoders = self
            .shared
            .encoder_bus
            .latest::<JointEncoderVector33>()
            .map(|(_, enc)| enc);
        let depth_cloud = self
            .shared
            .depth_bus
            .latest::<DepthCloudSummary>()
            .map(|(_, summary)| summary);
        let now_ns = self.shared.clock.now_ns();
        let depth_stale = match depth_cloud {
            Some(summary) => {
                now_ns.saturating_sub(summary.captured_at_ns) > self.shared.depth_filter.max_age_ns
            }
            None => true,
        };
        let point_cloud = self
            .shared
            .latest_point_cloud
            .try_lock()
            .ok()
            .and_then(|guard| guard.clone());
        Some(FusedPerceptionSnapshot {
            vision_stale: proprioceptive.vision_stale(),
            skew_rejected: proprioceptive.skew_rejected(),
            proprioceptive,
            vision,
            joint_encoders,
            depth_cloud,
            depth_stale,
            depth_rejections_total: self.shared.depth_frames_rejected.load(Ordering::Acquire),
            point_cloud,
            skew_rejections_total: self.shared.skew_validator.rejected_count(),
            camera_fault_count: self.shared.camera_fault_count.load(Ordering::Acquire),
            mcu_packets_produced: self.shared.mcu_ring.produced_count(),
        })
    }

    /// Lê o snapshot fundido mais recente de forma lock-free (fora do loop crítico de 1 kHz)
    /// e encaminha o [`SensoryAnomalySignal`] ao contrato ablatável [`BroadcastToMetacognition`].
    pub fn broadcast_latest_anomaly<M: BroadcastToMetacognition>(
        &self,
        monitor: &mut M,
        broadcast_id: Digest32,
        torque_perturbation_nm: f64,
        torque_limit_nm: f64,
        salience_bps: u16,
        source_tau_status: TauEpistemicStatus,
    ) -> Option<(SensoryAnomalySignal, Option<AccessMarker>)> {
        let snapshot = self.latest_fused_snapshot()?;
        let signal = snapshot.sensory_anomaly_signal(
            torque_perturbation_nm,
            torque_limit_nm,
            salience_bps,
            source_tau_status,
        );
        let event = signal.to_broadcast_event(broadcast_id);
        let marker = monitor.on_broadcast(&event);
        Some((signal, marker))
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
    /// Em caso de mutex envenenado, degrada fail-closed emitindo registro explícito de degradação.
    pub fn vision_fault_records(&self) -> Vec<WorkerExecutionRecord> {
        read_vision_fault_records_fail_closed(
            &self.shared.vision_fault_records,
            self.shared.clock.now_ns(),
        )
    }

    /// Injeta envenenamento determinístico no `Mutex` de `latest_point_cloud` para testes
    /// de conformidade fail-closed.
    #[doc(hidden)]
    pub fn poison_latest_point_cloud_mutex_for_test(&self) {
        let shared = Arc::clone(&self.shared);
        let _ = std::thread::spawn(move || {
            let _guard = shared.latest_point_cloud.lock();
            panic!("injeção determinística de PoisonError em latest_point_cloud");
        })
        .join();
    }

    /// Injeta envenenamento determinístico no `Mutex` de `vision_fault_records` para testes
    /// de conformidade fail-closed.
    #[doc(hidden)]
    pub fn poison_vision_fault_records_mutex_for_test(&self) {
        let shared = Arc::clone(&self.shared);
        let _ = std::thread::spawn(move || {
            let _guard = shared.vision_fault_records.lock();
            panic!("injeção determinística de PoisonError em vision_fault_records");
        })
        .join();
    }

    /// Costura determinística de injeção de `PoisonError` em ambos os mutexes internos para
    /// testes de conformidade fail-closed.
    #[doc(hidden)]
    pub fn poison_mutexes_for_conformance_test(&self) {
        self.poison_latest_point_cloud_mutex_for_test();
        self.poison_vision_fault_records_mutex_for_test();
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
        let vision_fault_records = self.vision_fault_records();

        EngineRunMetrics {
            duration_ns,
            ekf_cycles: proprio.cycles,
            ekf_effective_hz,
            deadline_overruns: proprio.deadline_overruns,
            max_wakeup_overshoot_ns: proprio.max_wakeup_overshoot_ns,
            vision_frames_processed: vision.frames_processed,
            mcu_packets_produced: self.shared.mcu_ring.produced_count(),
            mcu_packets_overwritten: self.shared.mcu_ring.overwritten_count(),
            skew_rejections: self.shared.skew_validator.rejected_count(),
            camera_fault_count: self.shared.camera_fault_count.load(Ordering::Acquire),
            depth_frames_processed: self.shared.depth_frames_processed.load(Ordering::Acquire),
            depth_frames_rejected: self.shared.depth_frames_rejected.load(Ordering::Acquire),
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
fn poisoned_vision_fault_record(now_ns: u64) -> WorkerExecutionRecord {
    let err = CameraCaptureError::DatasetIoError {
        frame_attempt: 0,
        reason: "FAIL_CLOSED: mutex vision_fault_records envenenado".into(),
    };
    camera_fault_worker_record(&err, now_ns)
}

#[cfg(not(target_arch = "wasm32"))]
fn push_vision_fault_fail_closed(
    records_lock: &Mutex<Vec<WorkerExecutionRecord>>,
    record: WorkerExecutionRecord,
) {
    if let Ok(mut records) = records_lock.lock() {
        if records.len() < MAX_VISION_FAULT_RECORDS {
            records.push(record);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn read_vision_fault_records_fail_closed(
    records_lock: &Mutex<Vec<WorkerExecutionRecord>>,
    now_ns: u64,
) -> Vec<WorkerExecutionRecord> {
    match records_lock.lock() {
        Ok(records) => records.clone(),
        Err(_) => vec![poisoned_vision_fault_record(now_ns)],
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn run_proprioceptive_loop(
    shared: Arc<SharedBusState>,
    config: DualTierConfig,
    mut pacer: Box<dyn RealTimePacer>,
    mut imu_source: Box<dyn ImuFrameSource>,
    mut encoder_source: Option<Box<dyn EncoderFrameSource>>,
) -> ProprioThreadReport {
    let mut ekf = ProprioceptiveEkf::new();
    // Pré-alocação fora do caminho crítico para evitar alocações durante a malha de 1 kHz.
    let capacity = PROPRIO_LATENCY_SAMPLE_CAPACITY;
    let mut capture_to_timestamp_ns = Vec::with_capacity(capacity);
    let mut cycle_latencies_ns = Vec::with_capacity(capacity);

    let period_ns = config
        .proprioceptive_period_us
        .saturating_mul(1_000)
        .max(100_000);
    pacer.prepare_thread(period_ns);
    let mut next_deadline_ns = shared.clock.now_ns();
    let mut prev_imu_ns: Option<u64> = None;
    let mut last_encoder_bus_seq: Option<u64> = None;
    let mut cycles = 0u64;
    let mut deadline_overruns = 0u64;
    let mut max_wakeup_overshoot_ns = 0u64;

    while shared.running.load(Ordering::Acquire) {
        let cycle_start_ns = shared.clock.now_ns();

        // Captura da IMU via fonte injetada (`ImuFrameSource`) sem gerador sintético inline.
        let imu = imu_source.next_sample(&shared.clock);

        let dt_s = match prev_imu_ns {
            Some(prev) => (imu.timing.captured_at_ns.saturating_sub(prev) as f64) / 1_000_000_000.0,
            None => (period_ns as f64) / 1_000_000_000.0,
        };
        prev_imu_ns = Some(imu.timing.captured_at_ns);

        // Leitura lock-free não bloqueante do último snapshot de visão.
        let latest_vision = shared.vision_bus.latest::<VisionSnapshot>().map(|(_, s)| s);
        let now_ns = shared.clock.now_ns();

        // Executa EKF proprioceptivo (IMU 6-estados + 33 encoders via `EncoderFrameSource`
        // ou publicados no `encoder_bus` lock-free) em pilha sem alocação, degradando
        // fail-closed para `FLAG_ENCODERS_STALE`/`FLAG_ENCODERS_INVALID` sem interromper 1 kHz.
        let ekf_state = match encoder_source.as_mut() {
            Some(source) => match source.next_encoders(&shared.clock) {
                Some(encoders) => {
                    let enc_now_ns = shared.clock.now_ns().max(imu.timing.captured_at_ns);
                    match ekf.step_with_encoders(
                        &imu,
                        &encoders,
                        dt_s,
                        enc_now_ns,
                        config.encoder_max_stale_ns,
                    ) {
                        Ok(state) => {
                            shared.encoder_bus.publish(&encoders);
                            state
                        }
                        Err(err) => {
                            let mut fallback = ekf.step(&imu, dt_s);
                            fallback.joint_flags = match err {
                                SensorFusionError::StaleEncoderFeedback { .. }
                                | SensorFusionError::EncoderClockSkew { .. }
                                | SensorFusionError::StaleFrame { .. }
                                | SensorFusionError::FutureSkewExceeded { .. }
                                | SensorFusionError::RegressiveTimestamp { .. } => {
                                    FLAG_ENCODERS_STALE
                                }
                                SensorFusionError::NonFiniteEncoder { .. }
                                | SensorFusionError::JointOrderMismatch { .. } => {
                                    FLAG_ENCODERS_INVALID
                                }
                                _ => fallback.joint_flags & !FLAG_ENCODERS_AVAILABLE,
                            };
                            fallback
                        }
                    }
                }
                None => {
                    let mut fallback = ekf.step(&imu, dt_s);
                    fallback.joint_flags = FLAG_ENCODERS_STALE;
                    fallback
                }
            },
            None => match shared.encoder_bus.latest::<JointEncoderVector33>() {
                Some((seq, encoders)) if last_encoder_bus_seq == Some(seq) => {
                    if encoders
                        .validate_against_timestamp(now_ns, config.encoder_max_stale_ns)
                        .and_then(|()| {
                            encoders.validate_against_timestamp(
                                imu.timing.captured_at_ns,
                                config.encoder_max_stale_ns,
                            )
                        })
                        .is_ok()
                    {
                        ekf.step(&imu, dt_s)
                    } else {
                        let mut fallback = ekf.step(&imu, dt_s);
                        fallback.joint_flags &= !FLAG_JOINTS_AVAILABLE;
                        fallback.joint_flags |= FLAG_ENCODERS_STALE;
                        fallback
                    }
                }
                Some((seq, encoders)) => match ekf.step_with_encoders(
                    &imu,
                    &encoders,
                    dt_s,
                    now_ns,
                    config.encoder_max_stale_ns,
                ) {
                    Ok(state) => {
                        last_encoder_bus_seq = Some(seq);
                        state
                    }
                    Err(err) => {
                        let mut fallback = ekf.step(&imu, dt_s);
                        fallback.joint_flags &= !FLAG_JOINTS_AVAILABLE;
                        match err {
                            SensorFusionError::StaleEncoderFeedback { .. }
                            | SensorFusionError::EncoderClockSkew { .. }
                            | SensorFusionError::StaleFrame { .. }
                            | SensorFusionError::FutureSkewExceeded { .. }
                            | SensorFusionError::RegressiveTimestamp { .. } => {
                                fallback.joint_flags |= FLAG_ENCODERS_STALE;
                            }
                            _ => {
                                fallback.joint_flags |= FLAG_ENCODERS_INVALID;
                            }
                        }
                        fallback
                    }
                },
                None => ekf.step(&imu, dt_s),
            },
        };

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

        // Temporização determinística de 1 kHz via `RealTimePacer` (`clock_nanosleep` e
        // `timer_slack` reduzido no Linux RT ou `HybridSpinPacer` em CI não-RT), com
        // telemetria explícita de overrun/overshoot sem reset silencioso.
        next_deadline_ns = next_deadline_ns.saturating_add(period_ns);
        let after_ns = shared.clock.now_ns();
        if next_deadline_ns > after_ns {
            let overshoot_ns =
                pacer.sleep_until_ns(&shared.clock, next_deadline_ns, &shared.running);
            max_wakeup_overshoot_ns = max_wakeup_overshoot_ns.max(overshoot_ns);
        } else {
            let overrun_ns = after_ns.saturating_sub(next_deadline_ns);
            deadline_overruns = deadline_overruns.saturating_add(1);
            max_wakeup_overshoot_ns = max_wakeup_overshoot_ns.max(overrun_ns);

            // Compensação limitada de atrasos curtos sem descarte silencioso de ciclos:
            // permite recuperar até `MAX_CATCHUP_PERIODS` períodos e contabiliza qualquer
            // excedente em `deadline_overruns`.
            let max_catchup_ns = period_ns.saturating_mul(MAX_CATCHUP_PERIODS);
            if overrun_ns > max_catchup_ns {
                let clamped_deadline_ns = after_ns.saturating_sub(max_catchup_ns);
                let skipped_periods =
                    clamped_deadline_ns.saturating_sub(next_deadline_ns) / period_ns;
                deadline_overruns = deadline_overruns.saturating_add(skipped_periods);
                next_deadline_ns = clamped_deadline_ns;
            }
        }
    }

    ProprioThreadReport {
        cycles,
        deadline_overruns,
        max_wakeup_overshoot_ns,
        capture_to_timestamp_ns,
        cycle_latencies_ns,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn push_bounded_sample(window: &mut VecDeque<u64>, sample: u64) {
    if window.len() == VISION_LATENCY_SAMPLE_CAPACITY {
        let _ = window.pop_front();
    }
    window.push_back(sample);
}

#[cfg(not(target_arch = "wasm32"))]
fn run_vision_loop(
    shared: Arc<SharedBusState>,
    config: DualTierConfig,
    pipeline: VisionPipeline,
    mut camera: Box<dyn StereoFrameSource>,
) -> VisionThreadReport {
    // Pré-alocação única com janela deslizante circular `VecDeque` de capacidade fixa
    // `VISION_LATENCY_SAMPLE_CAPACITY` (4.096 amostras), eliminando crescimento O(T) ilimitado
    // em execuções de longa duração e preservando sempre as amostras mais recentes em O(1).
    let mut capture_to_timestamp_ns = VecDeque::with_capacity(VISION_LATENCY_SAMPLE_CAPACITY);
    let mut pipeline_latencies_ns = VecDeque::with_capacity(VISION_LATENCY_SAMPLE_CAPACITY);
    let mut frames_processed = 0u64;
    let period = std::time::Duration::from_millis(config.vision_period_ms);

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
                        push_bounded_sample(
                            &mut capture_to_timestamp_ns,
                            frame.timing.capture_to_timestamp_ns,
                        );
                        push_bounded_sample(
                            &mut pipeline_latencies_ns,
                            snapshot.pipeline_latency_ns,
                        );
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
                        push_vision_fault_fail_closed(&shared.vision_fault_records, record);
                    }
                }
            }
            Err(err) => {
                let now_ns = shared.clock.now_ns();
                shared.camera_fault_count.fetch_add(1, Ordering::Release);
                let record = camera_fault_worker_record(&err, now_ns);
                push_vision_fault_fail_closed(&shared.vision_fault_records, record);
            }
        }

        if !period.is_zero() {
            // Espera interruptível até o próximo frame de visão.
            let deadline = shared
                .clock
                .now_ns()
                .saturating_add(period.as_nanos() as u64);
            while shared.running.load(Ordering::Acquire) && shared.clock.now_ns() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }

    VisionThreadReport {
        frames_processed,
        capture_to_timestamp_ns: Vec::from(capture_to_timestamp_ns),
        pipeline_latencies_ns: Vec::from(pipeline_latencies_ns),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_adaptativo_cresce_sob_jitter_e_decai_quando_jitter_cessa() {
        let mut pacer = PosixRealTimePacer::new(1_000_000);
        assert_eq!(pacer.min_spin_margin_ns(), 100_000);
        assert_eq!(pacer.max_spin_margin_ns(), 700_000);
        assert_eq!(pacer.spin_margin_ns(), 100_000);

        // Jitter simulado de 260 us deve expandir rapidamente a margem acima do overshoot.
        pacer.observe_wakeup_overshoot(260_000);
        let after_jitter = pacer.spin_margin_ns();
        assert!(
            (300_000..=700_000).contains(&after_jitter),
            "margem adaptativa deveria crescer sob jitter de 260 us (obtido: {after_jitter} ns)"
        );

        // Pico extremo de 950 us deve respeitar o teto de 700 us (70% do período de 1 ms).
        pacer.observe_wakeup_overshoot(950_000);
        assert_eq!(
            pacer.spin_margin_ns(),
            700_000,
            "margem adaptativa deve ser limitada ao teto de 700 us"
        );
        assert_eq!(pacer.max_wakeup_overshoot_ns(), 950_000);

        // Quando o jitter cessa (overshoot típico RT de 10 us), a margem deve decair gradualmente.
        let mut prev_margin = pacer.spin_margin_ns();
        for _ in 0..160 {
            pacer.observe_wakeup_overshoot(10_000);
            let current = pacer.spin_margin_ns();
            assert!(
                current <= prev_margin,
                "margem adaptativa não deve crescer durante ciclos calmos ({prev_margin} -> {current})"
            );
            prev_margin = current;
        }
        assert_eq!(
            pacer.spin_margin_ns(),
            100_000,
            "margem adaptativa deve convergir de volta ao piso de 100 us quando o jitter cessa"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn start_with_pacer_registra_deadline_overruns_e_max_wakeup_overshoot_ns() {
        struct DeterministicJitterPacer {
            prepared_period_ns: Arc<AtomicU64>,
            calls: u64,
        }

        impl RealTimePacer for DeterministicJitterPacer {
            fn prepare_thread(&mut self, period_ns: u64) {
                self.prepared_period_ns.store(period_ns, Ordering::Release);
            }

            fn sleep_until_ns(
                &mut self,
                clock: &MonotonicClock,
                deadline_ns: u64,
                running: &AtomicBool,
            ) -> u64 {
                self.calls += 1;
                if self.calls == 2 {
                    // Simula um atraso de 3 ms para forçar deadline_overruns no loop.
                    std::thread::sleep(std::time::Duration::from_millis(3));
                    return 2_000_000;
                }
                while running.load(Ordering::Acquire) && clock.now_ns() < deadline_ns {
                    std::hint::spin_loop();
                }
                35_000
            }
        }

        let prepared_period_ns = Arc::new(AtomicU64::new(0));
        let pacer = Box::new(DeterministicJitterPacer {
            prepared_period_ns: Arc::clone(&prepared_period_ns),
            calls: 0,
        });
        let config = DualTierConfig::default();
        let camera: Box<dyn StereoFrameSource> = Box::new(StereoCameraCaptureAdapter::new(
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
            pacer,
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
        let metrics = engine.stop();

        assert_eq!(
            prepared_period_ns.load(Ordering::Acquire),
            1_000_000,
            "prepare_thread deve receber o período configurado de 1 ms"
        );
        assert!(
            metrics.ekf_cycles >= 10,
            "loop EKF deveria executar ciclos com pacer injetado (obtido: {})",
            metrics.ekf_cycles
        );
        assert!(
            metrics.deadline_overruns >= 1,
            "atraso injetado deve registrar deadline_overruns > 0 (obtido: {})",
            metrics.deadline_overruns
        );
        assert!(
            metrics.max_wakeup_overshoot_ns >= 2_000_000,
            "overshoot injetado deve ser refletido em max_wakeup_overshoot_ns (obtido: {})",
            metrics.max_wakeup_overshoot_ns
        );
    }
}
