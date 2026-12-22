//! Motor determinístico de auditoria de conformidade em tempo real (`PC-1` a `PC-6`)
//! e geração dos artefatos `perception_conformance_report.json` e `perception_latency_breakdown.csv`.

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::{MonotonicClock, TemporalAlignmentValidator, DEFAULT_MAX_SKEW_NS};
pub use crate::engine::PacerProfile;
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{DualTierConfig, DualTierPerceptionEngine};
#[cfg(not(target_arch = "wasm32"))]
use crate::proprioceptive::{
    fuse_proprioceptive_and_vision, ImuCaptureAdapter, ProprioceptiveEkf, RecordedImuFrameSource,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::vision::{
    CalibratedStereoDatasetReader, CameraFaultMode, StereoCameraCaptureAdapter, StereoFrameSource,
    TensorRtYoloV8Config, VerificationMode, VisionPipeline, DEFAULT_VISION_STALE_THRESHOLD_NS,
};
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Amostra determinística de anomalia/perturbação sensorial coletada sobre
/// replay gravado de IMU e visão para avaliação de ablação ACAL (GWT ↔ HOT).
///
/// # Disciplina epistemológica (τ)
/// Amostras derivadas de replay gravado em memória (`RecordedImuFrameSource` e
/// dataset estéreo calibrado) produzem evidência classificada como **`DERIVADO`**,
/// nunca **`CONFIRMADO`** em hardware.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerceptionAnomalySample {
    /// Seed determinística da execução pareada (acoplado vs. lesionado).
    pub seed: u64,
    /// Digest criptográfico BLAKE3 vinculando seed, `skew` e perturbação sensorial.
    pub sample_digest: Digest32,
    /// Módulo produtor do evento sensorial (ex.: `"arkhe-perception/audit"`).
    pub source_module: String,
    /// Skew temporal observado `|t_imu - t_visao|` em nanossegundos (`PC-1`).
    pub skew_ns: u64,
    /// Indica se o `TemporalAlignmentValidator` rejeitou o par por exceder `max_skew_ns`.
    pub skew_rejected: bool,
    /// Indica se a leitura da IMU violou finitude ou limites físicos (`PC-4`).
    pub imu_invalid: bool,
    /// Indica se o snapshot de visão estava obsoleto (`PC-6`).
    pub vision_stale: bool,
    /// Nível normalizado de perturbação/ruído sensorial (`>= 0.0`) encaminhado ao monitor.
    pub sensory_noise_level: f64,
    /// Saliência do evento sensorial em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Taxa efetiva medida do loop EKF proprioceptivo (Hz).
    pub ekf_effective_hz: f64,
    /// Latência observada do pipeline de visão (ms).
    pub vision_latency_ms: f64,
}

impl PerceptionAnomalySample {
    /// Domínio canônico BLAKE3 para derivação determinística do digest da amostra.
    pub const DIGEST_DOMAIN: &'static [u8] = b"AKG:PERCEPTION:ACAL_ANOMALY_SAMPLE:v1\0";

    /// Constrói uma amostra de anomalia sensorial com `sample_digest` determinístico.
    #[allow(clippy::too_many_arguments)]
    pub fn from_recorded_replay(
        seed: u64,
        source_module: impl Into<String>,
        skew_ns: u64,
        skew_rejected: bool,
        imu_invalid: bool,
        vision_stale: bool,
        sensory_noise_level: f64,
        salience_bps: u16,
        ekf_effective_hz: f64,
        vision_latency_ms: f64,
    ) -> Self {
        let source_module = source_module.into();
        let mut payload = Vec::with_capacity(48);
        payload.extend_from_slice(&seed.to_le_bytes());
        payload.extend_from_slice(&skew_ns.to_le_bytes());
        payload.push(u8::from(skew_rejected));
        payload.push(u8::from(imu_invalid));
        payload.push(u8::from(vision_stale));
        payload.extend_from_slice(&sensory_noise_level.to_bits().to_le_bytes());
        payload.extend_from_slice(&salience_bps.to_le_bytes());
        let sample_digest = Digest32::blake3(Self::DIGEST_DOMAIN, &payload);

        Self {
            seed,
            sample_digest,
            source_module,
            skew_ns,
            skew_rejected,
            imu_invalid,
            vision_stale,
            sensory_noise_level,
            salience_bps: salience_bps.min(10_000),
            ekf_effective_hz,
            vision_latency_ms,
        }
    }
}

/// Observação retornada pelo adaptador [`PerceptionMetacognitiveBridge`] após
/// propagar uma [`PerceptionAnomalySample`] ao monitor metacognitivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerceptionBridgeObservation {
    /// Digest da amostra sensorial atendida.
    pub sample_digest: Digest32,
    /// Indica se o evento sensorial foi atendido no canal de broadcast.
    pub attended: bool,
    /// Confiança calibrada emitida pelo monitor (`None` quando lesionado).
    pub calibrated_confidence_bps: Option<u16>,
    /// Ruído efetivo observado após o ponto de acoplamento metacognitivo.
    pub effective_noise: f64,
    /// Limiar de ruído ativo no monitor metacognitivo no momento da avaliação.
    pub noise_threshold: f64,
    /// Indica se `effective_noise` excedeu `noise_threshold`.
    pub exceeds_noise_threshold: bool,
    /// Indica se houve detecção de anomalia (limiar de ruído, `skew` ou IMU inválida).
    pub anomaly_detected: bool,
}

/// Relatório determinístico retornado ao aplicar lesão metacognitiva via
/// [`PerceptionMetacognitiveBridge::lesion_metacognition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptionLesionOutcome {
    /// `true` se a chamada desativou efetivamente o monitor metacognitivo; `false` em no-op.
    pub applied: bool,
    /// Estado ativo anterior à chamada de lesão.
    pub previous_active: bool,
    /// Estado ativo após a chamada de lesão.
    pub active_now: bool,
}

/// Adaptador de interface ablatável entre eventos de anomalia/skew de
/// `arkhe-perception` e o monitor metacognitivo (`MetacognitiveGate`).
///
/// Mantém o núcleo de percepção desacoplado de `arkhe-metacognition` em tempo
/// de produção (sem impactar o hot-path de 1 kHz nem `arkhe-kernel`), permitindo
/// harnesses de ablação ACAL pareados (regime acoplado vs. `lesion_metacognition()`).
pub trait PerceptionMetacognitiveBridge {
    /// Propaga uma [`PerceptionAnomalySample`] ao monitor metacognitivo acoplado.
    /// Retorna `None` quando o canal de broadcast está lesionado.
    fn observe_anomaly(
        &mut self,
        sample: &PerceptionAnomalySample,
    ) -> Option<PerceptionBridgeObservation>;

    /// Aplica lesão explícita ao monitor metacognitivo (ablação ACAL).
    fn lesion_metacognition(&mut self) -> PerceptionLesionOutcome;

    /// Indica se o monitor metacognitivo permanece ativo neste adaptador.
    fn is_metacognition_active(&self) -> bool;
}

/// Opções dinâmicas de execução da auditoria `PC-1`..`PC-6` (CPU PR, `real-vision` ONNX ou bancada Jetson Orin HIL).
#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub commit_sha: Option<String>,
    pub branch: Option<String>,
    pub generated_at_utc: Option<String>,
    pub hil_orin: bool,
    pub trt_engine_path: Option<PathBuf>,
    pub trt_engine_sha256: Option<String>,
    pub stereo_dataset_dir: Option<PathBuf>,
    pub worker_command: Option<PathBuf>,
    pub pacer_profile: PacerProfile,
}

impl AuditOptions {
    /// Constrói opções lendo variáveis de ambiente padrão de CI (`ARKHE_COMMIT_SHA`, `GITHUB_SHA`, etc.).
    pub fn from_env() -> Self {
        Self {
            commit_sha: std::env::var("ARKHE_COMMIT_SHA")
                .ok()
                .or_else(|| std::env::var("GITHUB_SHA").ok()),
            branch: std::env::var("ARKHE_BRANCH")
                .ok()
                .or_else(|| std::env::var("GITHUB_REF_NAME").ok()),
            generated_at_utc: std::env::var("ARKHE_GENERATED_AT_UTC").ok(),
            hil_orin: std::env::var("ARKHE_HIL_ORIN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            trt_engine_path: std::env::var("ARKHE_TRT_ENGINE_PATH")
                .ok()
                .map(PathBuf::from),
            trt_engine_sha256: std::env::var("ARKHE_TRT_ENGINE_SHA256").ok(),
            stereo_dataset_dir: std::env::var("ARKHE_STEREO_DATASET_DIR")
                .ok()
                .map(PathBuf::from),
            worker_command: std::env::var("ARKHE_ORIN_VISION_WORKER")
                .ok()
                .map(PathBuf::from),
            pacer_profile: std::env::var("ARKHE_PACER_PROFILE")
                .ok()
                .and_then(|v| PacerProfile::parse(&v).ok())
                .unwrap_or_default(),
        }
    }
}

/// Resumo de percentis de latência em milissegundos para um estágio da camada de percepção.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStageRow {
    pub stage: String,
    pub tier: String,
    pub sample_count: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub budget_metric: String,
    pub budget_ms: f64,
    pub status: String,
}

/// Alvo auditado no esquema `humanoid-conformance-report/v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditTargetMetadata {
    pub component: String,
    pub repository: String,
    pub branch: String,
    pub commit_sha: String,
    pub primary_files: Vec<String>,
}

/// Referência à especificação canônica no esquema `humanoid-conformance-report/v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSpecificationMetadata {
    pub document_path: String,
    pub document_status: String,
    pub invariant_range: String,
}

/// Resultado de conformidade para uma invariante individual (`PC-1` a `PC-6`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantAuditResult {
    pub id: String,
    pub title: String,
    pub requirement: String,
    pub name: String,
    pub status: String,
    pub verification_mode: String,
    pub threshold: String,
    pub measured: String,
    pub details: String,
}

/// Metadados de execução injetados em tempo real (HEAD SHA, branch e timestamp UTC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditContext {
    pub commit_sha: String,
    pub branch: String,
    pub generated_at_utc: String,
}

/// Formata segundos desde a época Unix em ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Conversão civil a partir de dias desde 1970-01-01 (algoritmo de Howard Hinnant).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Retorna o timestamp UTC atual no formato `YYYY-MM-DDTHH:MM:SSZ`.
pub fn current_utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_timestamp(secs)
}

#[cfg(not(target_arch = "wasm32"))]
fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(not(target_arch = "wasm32"))]
fn run_git_cmd(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Resolve `git rev-parse HEAD` no repositório atual.
#[cfg(not(target_arch = "wasm32"))]
pub fn detect_git_head() -> Option<String> {
    let sha = run_git_cmd(&["rev-parse", "HEAD"])?.to_ascii_lowercase();
    is_hex40(&sha).then_some(sha)
}

/// Resolve o nome da branch atual via git.
#[cfg(not(target_arch = "wasm32"))]
pub fn detect_git_branch() -> Option<String> {
    run_git_cmd(&["rev-parse", "--abbrev-ref", "HEAD"])
}

#[cfg(not(target_arch = "wasm32"))]
impl AuditContext {
    /// Detecta `commit_sha`, `branch` e `generated_at_utc` via variáveis de ambiente ou git/relógio ao vivo.
    pub fn detect() -> Self {
        let env_sha = std::env::var("ARKHE_COMMIT_SHA")
            .ok()
            .or_else(|| std::env::var("GITHUB_SHA").ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| is_hex40(s));

        let commit_sha = env_sha
            .or_else(detect_git_head)
            .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_string());

        let branch = std::env::var("ARKHE_BRANCH")
            .ok()
            .or_else(|| std::env::var("GITHUB_REF_NAME").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(detect_git_branch)
            .unwrap_or_else(|| "main".to_string());

        let generated_at_utc = std::env::var("ARKHE_GENERATED_AT_UTC")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(current_utc_timestamp);

        Self {
            commit_sha,
            branch,
            generated_at_utc,
        }
    }

    /// Alias compatível com `AuditMetadata::from_env_or_git()`.
    pub fn from_env_or_git() -> Self {
        Self::detect()
    }
}

/// Alias de compatibilidade para `AuditContext`.
pub type AuditMetadata = AuditContext;

/// Relatório completo de conformidade de percepção humanoide (`perception_conformance_report.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerceptionConformanceReport {
    pub schema_version: String,
    pub report_type: String,
    pub task_id: String,
    pub generated_at_utc: String,
    pub target: AuditTargetMetadata,
    pub specification: AuditSpecificationMetadata,
    pub module: String,
    pub pacer_profile: String,
    pub vision_backend: String,
    pub hardware_accelerated: bool,
    pub overall_status: String,
    pub passed_invariants: usize,
    pub total_invariants: usize,
    pub invariants: Vec<InvariantAuditResult>,
    pub latency_breakdown: Vec<LatencyStageRow>,
}

/// Alias compatível para o timestamp UTC atual em ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_utc_iso8601() -> String {
    current_utc_timestamp()
}

fn is_valid_hex40(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolve dinamicamente o SHA-1 de 40 caracteres do commit `HEAD` sem constantes fixas no código.
pub fn resolve_commit_sha(explicit: Option<&str>) -> String {
    if let Some(candidate) = explicit {
        let trimmed = candidate.trim().to_ascii_lowercase();
        if is_valid_hex40(&trimmed) {
            return trimmed;
        }
    }
    for env_key in ["ARKHE_COMMIT_SHA", "GITHUB_SHA"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim().to_ascii_lowercase();
            if is_valid_hex40(&trimmed) {
                return trimmed;
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(sha) = detect_git_head() {
        return sha;
    }
    "0000000000000000000000000000000000000000".into()
}

/// Resolve o nome da branch atual via valor explícito, `ARKHE_BRANCH`/`GITHUB_REF_NAME` ou git.
pub fn resolve_branch(explicit: Option<&str>) -> String {
    if let Some(candidate) = explicit {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for env_key in ["ARKHE_BRANCH", "GITHUB_REF_NAME"] {
        if let Ok(branch) = std::env::var(env_key) {
            let trimmed = branch.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(branch) = detect_git_branch() {
        return branch;
    }
    "main".to_string()
}
/// Calcula percentil linear (`0.0..=1.0`) em nanossegundos convertidos para milissegundos.
pub fn percentile_ms(samples_ns: &[u64], quantile: f64) -> f64 {
    if samples_ns.is_empty() {
        return 0.0;
    }
    let mut sorted = samples_ns.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() - 1) as f64 * quantile.clamp(0.0, 1.0)).round() as usize;
    sorted[idx] as f64 / 1_000_000.0
}

/// Executa a suíte determinística com opções derivadas do ambiente e gera o relatório `PC-1`..`PC-6`.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit() -> PerceptionConformanceReport {
    run_conformance_audit_with_options(&AuditOptions::from_env())
}

/// Alias compatível com `run_conformance_audit_with_metadata`.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit_with_metadata(metadata: AuditMetadata) -> PerceptionConformanceReport {
    run_conformance_audit_with_context(metadata)
}

/// Executa a suíte determinística com contexto explícito de auditoria (`commit_sha`, `branch`, `generated_at_utc`).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit_with_context(ctx: AuditContext) -> PerceptionConformanceReport {
    let options = AuditOptions {
        commit_sha: Some(ctx.commit_sha),
        branch: Some(ctx.branch),
        generated_at_utc: Some(ctx.generated_at_utc),
        ..AuditOptions::default()
    };
    run_conformance_audit_with_options(&options)
}

/// Valida combinações de `AuditOptions` em modo fail-closed.
///
/// Em bancada Jetson Orin HIL (`hil_orin == true`), apenas `PacerProfile::PosixStrictRt`
/// (`clock_nanosleep`) é permitido; solicitar `PacerProfile::HybridSpinNonRt` é rejeitado.
pub fn validate_audit_options(options: &AuditOptions) -> Result<(), String> {
    if options.hil_orin && options.pacer_profile == PacerProfile::HybridSpinNonRt {
        return Err(
            "FAIL_CLOSED: perfil HYBRID_SPIN_NON_RT é proibido sob --hil-orin; bancada Jetson Orin HIL exige POSIX_STRICT_RT (clock_nanosleep)."
                .to_string(),
        );
    }
    Ok(())
}

/// Executa a suíte `PC-1`..`PC-6` validando opções em modo fail-closed antes de iniciar o motor.
#[cfg(not(target_arch = "wasm32"))]
pub fn try_run_conformance_audit_with_options(
    options: &AuditOptions,
) -> Result<PerceptionConformanceReport, String> {
    validate_audit_options(options)?;
    Ok(run_conformance_audit_with_options(options))
}

#[cfg(not(target_arch = "wasm32"))]
fn start_engine_with_profile(
    config: DualTierConfig,
    initial_fault: CameraFaultMode,
    profile: PacerProfile,
) -> DualTierPerceptionEngine {
    let camera: Box<dyn StereoFrameSource> = Box::new(StereoCameraCaptureAdapter::new(
        config.frame_width,
        config.frame_height,
        0.12,
        320.0,
    ));
    DualTierPerceptionEngine::start_with_pacer(
        config,
        initial_fault,
        VisionPipeline::default(),
        camera,
        Box::new(RecordedImuFrameSource::calibrated_stationary()),
        profile.build_pacer(),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn build_fail_closed_options_report(
    options: &AuditOptions,
    reason: &str,
) -> PerceptionConformanceReport {
    let commit_sha = resolve_commit_sha(options.commit_sha.as_deref());
    let branch = resolve_branch(options.branch.as_deref());
    let generated_at_utc = options
        .generated_at_utc
        .clone()
        .unwrap_or_else(current_utc_iso8601);
    let mode = VerificationMode::RealPipeline.as_str().to_string();

    let invariant_specs = [
        ("PC-1", "Base temporal comum e rejeição de skew"),
        (
            "PC-2",
            "Fusão proprioceptiva EKF auditável e timestamp na captura",
        ),
        (
            "PC-3",
            "Isolamento do loop EKF sob atraso de câmera de 500 ms",
        ),
        (
            "PC-4",
            "Descarte fail-closed de leituras corrompidas e orçamento de 1 kHz",
        ),
        (
            "PC-5",
            "Proveniência de sensor e orçamento do tier de detecção (estéreo + YOLOv8)",
        ),
        (
            "PC-6",
            "Continuidade do MCU e degradação graciosa com câmera offline",
        ),
    ];

    let invariants: Vec<InvariantAuditResult> = invariant_specs
        .into_iter()
        .map(|(id, title)| InvariantAuditResult {
            id: id.into(),
            title: title.into(),
            requirement: "Validação fail-closed das opções de auditoria antes da execução.".into(),
            name: title.into(),
            status: "FAIL".into(),
            verification_mode: mode.clone(),
            threshold: "hil_orin exige PacerProfile::PosixStrictRt".into(),
            measured: format!("pacer_profile={}", options.pacer_profile.as_str()),
            details: reason.to_string(),
        })
        .collect();

    let total_invariants = invariants.len();
    PerceptionConformanceReport {
        schema_version: "humanoid-conformance-report/v1".into(),
        report_type: "component_conformance_audit".into(),
        task_id: if options.hil_orin {
            "ci-hil-orin-audit-perception".into()
        } else {
            "ci-audit-perception".into()
        },
        generated_at_utc,
        target: AuditTargetMetadata {
            component: "PerceptionCore".into(),
            repository: "rafael-arkhe/arkhe-chain".into(),
            branch,
            commit_sha,
            primary_files: vec![
                "cognition/arkhe-perception/src/lib.rs".into(),
                "cognition/arkhe-perception/src/vision.rs".into(),
                "cognition/arkhe-runtime/arkhe_runtime/perception.py".into(),
            ],
        },
        specification: AuditSpecificationMetadata {
            document_path: "docs/humanoid/architecture-spec-v1.md".into(),
            document_status: "PUBLISHED".into(),
            invariant_range: "PC-1..PC-6".into(),
        },
        module: "arkhe-perception".into(),
        pacer_profile: options.pacer_profile.as_str().to_string(),
        vision_backend: "tensorrt-yolov8-gpu-stereo".into(),
        hardware_accelerated: false,
        overall_status: "FAIL".into(),
        passed_invariants: 0,
        total_invariants,
        invariants,
        latency_breakdown: Vec::new(),
    }
}

/// Executa a suíte `PC-1`..`PC-6` com opções explícitas (incluindo modo bancada Jetson Orin HIL ou `real-vision`).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit_with_options(options: &AuditOptions) -> PerceptionConformanceReport {
    if let Err(reason) = validate_audit_options(options) {
        return build_fail_closed_options_report(options, &reason);
    }

    // PC-1: Base temporal comum e rejeição de skew.
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
    let aligned_ok = validator.validate_pair(10_000_000, 12_000_000).is_ok();
    let skewed_err = validator
        .validate_pair(10_000_000, 10_000_000 + DEFAULT_MAX_SKEW_NS + 1_000_000)
        .is_err();
    let pc1_pass = aligned_ok && skewed_err && validator.rejected_count() == 1;

    // Cenário nominal: em --hil-orin executa o loop EKF de 1 kHz CONCORRENTEMENTE com
    // TensorRtYoloV8GpuStereoBackend via DualTierPerceptionEngine::start_with_vision_pipeline.
    let config = if options.hil_orin {
        DualTierConfig {
            frame_width: 640,
            frame_height: 480,
            ..DualTierConfig::default()
        }
    } else {
        DualTierConfig::default()
    };

    let clock = MonotonicClock::new();
    let mut capture_samples_ns: Vec<u64> = Vec::new();
    let mut vision_samples_ns: Vec<u64> = Vec::new();
    let vision_backend_name: String;
    let hardware_accelerated: bool;
    let pc5_verification_mode: VerificationMode;
    let mut pc5_error_detail: Option<String> = None;
    let mut nominal_mcu_consumed = 0u64;

    let nominal_metrics = if options.hil_orin {
        pc5_verification_mode = VerificationMode::RealPipeline;
        let mut trt_cfg = TensorRtYoloV8Config::default();
        if let Some(ref engine_path) = options.trt_engine_path {
            trt_cfg.engine_path = engine_path.clone();
        }
        if let Some(ref engine_sha256) = options.trt_engine_sha256 {
            trt_cfg.expected_engine_sha256 = Some(engine_sha256.clone());
        }
        if let Some(ref worker) = options.worker_command {
            trt_cfg.worker_command = worker.clone();
        }

        let mut source_opt: Option<Box<dyn StereoFrameSource>> = None;
        if let Some(ref ds_dir) = options.stereo_dataset_dir {
            match CalibratedStereoDatasetReader::from_directory(ds_dir) {
                Ok(reader) => source_opt = Some(Box::new(reader)),
                Err(err) => {
                    pc5_error_detail = Some(format!(
                        "falha ao carregar dataset estéreo calibrado: {err}"
                    ));
                }
            }
        } else {
            source_opt = Some(Box::new(StereoCameraCaptureAdapter::new(
                640, 480, 0.12, 525.0,
            )));
        }

        match (
            pc5_error_detail.is_none(),
            VisionPipeline::tensorrt_yolov8_gpu_stereo(trt_cfg),
            source_opt,
        ) {
            (true, Ok(pipeline), Some(mut source)) => {
                vision_backend_name = pipeline.backend_name().to_string();
                // Warmup de 1 quadro fora da estatística para inicializar worker/SHM/CUDA.
                match source.next_frame(&clock, CameraFaultMode::Nominal) {
                    Ok(warmup_frame) => {
                        if let Err(err) = pipeline.process_frame_checked(&warmup_frame, &clock) {
                            pc5_error_detail = Some(err.to_string());
                        }
                    }
                    Err(err) => {
                        pc5_error_detail =
                            Some(format!("erro de captura estéreo no warmup: {err:?}"));
                    }
                }

                if pc5_error_detail.is_some() {
                    hardware_accelerated = false;
                    let fallback_engine = start_engine_with_profile(
                        config,
                        CameraFaultMode::Nominal,
                        options.pacer_profile,
                    );
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    while fallback_engine.pop_mcu_state().is_some() {
                        nominal_mcu_consumed += 1;
                    }
                    let metrics = fallback_engine.stop();
                    capture_samples_ns.extend_from_slice(&metrics.capture_to_timestamp_ns);
                    metrics
                } else {
                    let hil_engine = DualTierPerceptionEngine::start_with_pacer(
                        config,
                        CameraFaultMode::Nominal,
                        pipeline,
                        source,
                        Box::new(RecordedImuFrameSource::calibrated_stationary()),
                        options.pacer_profile.build_pacer(),
                    );
                    let start_instant = std::time::Instant::now();
                    let min_duration = std::time::Duration::from_millis(350);
                    let max_duration = std::time::Duration::from_millis(1_200);
                    let mut saw_hw_true = false;
                    let mut saw_hw_false = false;
                    let mut last_vision_frame_id = 0u64;
                    let mut observed_vision_frames = 0u64;

                    while start_instant.elapsed() < max_duration {
                        while hil_engine.pop_mcu_state().is_some() {
                            nominal_mcu_consumed += 1;
                        }
                        if let Some(fused) = hil_engine.latest_fused_snapshot() {
                            if let Some(snap) = fused.vision {
                                if snap.frame_id != last_vision_frame_id {
                                    last_vision_frame_id = snap.frame_id;
                                    observed_vision_frames += 1;
                                }
                                if snap.hardware_accelerated {
                                    saw_hw_true = true;
                                } else {
                                    saw_hw_false = true;
                                }
                            }
                        }
                        if start_instant.elapsed() >= min_duration && observed_vision_frames >= 5 {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    while hil_engine.pop_mcu_state().is_some() {
                        nominal_mcu_consumed += 1;
                    }
                    let metrics = hil_engine.stop();
                    capture_samples_ns.extend_from_slice(&metrics.capture_to_timestamp_ns);
                    vision_samples_ns.extend_from_slice(&metrics.vision_pipeline_ns);
                    if !metrics.vision_fault_records.is_empty() {
                        let fault_note = metrics
                            .vision_fault_records
                            .first()
                            .and_then(|r| r.uncertainty_note.clone())
                            .unwrap_or_else(|| {
                                format!(
                                    "falha fail-closed no worker TensorRT/GPU ({} registro(s) de falha)",
                                    metrics.vision_fault_records.len()
                                )
                            });
                        pc5_error_detail = Some(fault_note);
                        hardware_accelerated = false;
                    } else if saw_hw_false || !saw_hw_true || vision_samples_ns.is_empty() {
                        pc5_error_detail = Some(
                            "worker TensorRT/GPU não confirmou hardware_accelerated=true em todos os quadros"
                                .into(),
                        );
                        hardware_accelerated = false;
                    } else {
                        hardware_accelerated = true;
                    }
                    metrics
                }
            }
            (_, Err(err), _) => {
                vision_backend_name = "tensorrt-yolov8-gpu-stereo".to_string();
                hardware_accelerated = false;
                pc5_error_detail = Some(err.to_string());
                let fallback_engine = start_engine_with_profile(
                    config,
                    CameraFaultMode::Nominal,
                    options.pacer_profile,
                );
                std::thread::sleep(std::time::Duration::from_millis(250));
                while fallback_engine.pop_mcu_state().is_some() {
                    nominal_mcu_consumed += 1;
                }
                let metrics = fallback_engine.stop();
                capture_samples_ns.extend_from_slice(&metrics.capture_to_timestamp_ns);
                metrics
            }
            _ => {
                vision_backend_name = "tensorrt-yolov8-gpu-stereo".to_string();
                hardware_accelerated = false;
                let fallback_engine = start_engine_with_profile(
                    config,
                    CameraFaultMode::Nominal,
                    options.pacer_profile,
                );
                std::thread::sleep(std::time::Duration::from_millis(250));
                while fallback_engine.pop_mcu_state().is_some() {
                    nominal_mcu_consumed += 1;
                }
                let metrics = fallback_engine.stop();
                capture_samples_ns.extend_from_slice(&metrics.capture_to_timestamp_ns);
                metrics
            }
        }
    } else {
        let nominal_engine =
            start_engine_with_profile(config, CameraFaultMode::Nominal, options.pacer_profile);
        std::thread::sleep(std::time::Duration::from_millis(250));
        while nominal_engine.pop_mcu_state().is_some() {
            nominal_mcu_consumed += 1;
        }
        let metrics = nominal_engine.stop();
        capture_samples_ns.extend_from_slice(&metrics.capture_to_timestamp_ns);

        #[cfg(feature = "real-vision")]
        {
            let mut cam = StereoCameraCaptureAdapter::new(640, 480, 0.12, 520.0);
            let pipeline = VisionPipeline::onnx_yolov8_stereo()
                .expect("falha ao inicializar OnnxYolov8StereoBackend com feature real-vision");
            vision_backend_name = pipeline.backend_name().to_string();
            hardware_accelerated = pipeline.is_hardware_accelerated();
            pc5_verification_mode = pipeline.verification_mode();
            // Warmup de 1 quadro fora da estatística.
            if let Ok(warmup_frame) = cam.capture_synthetic(&clock, CameraFaultMode::Nominal) {
                let _ = pipeline.process_frame(&warmup_frame, &clock);
            }
            for _ in 0..20 {
                if let Ok(frame) = cam.capture_synthetic(&clock, CameraFaultMode::Nominal) {
                    capture_samples_ns.push(frame.timing.capture_to_timestamp_ns);
                    let snap = pipeline.process_frame(&frame, &clock);
                    vision_samples_ns.push(snap.pipeline_latency_ns);
                }
            }
        }
        #[cfg(not(feature = "real-vision"))]
        {
            vision_samples_ns.extend_from_slice(&metrics.vision_pipeline_ns);
            let mut cam = StereoCameraCaptureAdapter::new(
                config.frame_width,
                config.frame_height,
                0.12,
                320.0,
            );
            let pipeline = VisionPipeline::default();
            vision_backend_name = pipeline.backend_name().to_string();
            hardware_accelerated = pipeline.is_hardware_accelerated();
            pc5_verification_mode = pipeline.verification_mode();
            for _ in 0..40 {
                if let Ok(frame) = cam.capture_synthetic(&clock, CameraFaultMode::Nominal) {
                    capture_samples_ns.push(frame.timing.capture_to_timestamp_ns);
                    let snap = pipeline.process_frame(&frame, &clock);
                    vision_samples_ns.push(snap.pipeline_latency_ns);
                }
            }
        }
        metrics
    };

    // Verificações normativas adicionais de PC-2 (EKF auditável), PC-4 (descarte fail-closed de NaN)
    // e PC-5 (proveniência e atestação de sensor).
    let mut ekf_probe = ProprioceptiveEkf::new();
    let mut imu_probe = ImuCaptureAdapter::new();
    let valid_imu = imu_probe.capture(&clock, [0.01, -0.02, 9.80665], [0.001, 0.0, 0.0]);
    let valid_ekf = ekf_probe.step(&valid_imu, 0.001);
    let ekf_cov_valid = valid_ekf.covariance_trace.is_finite() && valid_ekf.covariance_trace > 0.0;

    let nan_imu = imu_probe.capture(&clock, [f64::NAN, 0.0, 9.80665], [0.0, 0.0, 0.0]);
    let after_nan = ekf_probe.step(&nan_imu, 0.001);
    let nan_fused = fuse_proprioceptive_and_vision(
        &nan_imu,
        &after_nan,
        None,
        clock.now_ns(),
        clock.now_ns(),
        DEFAULT_VISION_STALE_THRESHOLD_NS,
        &validator,
    );
    let pc4_nan_fail_closed = after_nan == valid_ekf
        && after_nan.roll_rad.is_finite()
        && after_nan.vx_mps.is_finite()
        && nan_fused.imu_invalid()
        && nan_fused.accel_norm_mps2.is_finite();

    let att_digest = Digest32([0x5A; 32]);
    let (obs_probe, _) = crate::observe_captured(
        b"pc5-sensor-attestation",
        valid_imu.timing,
        Some(att_digest),
    );
    let pc5_provenance_ok = !obs_probe.rejected
        && obs_probe.encoder_attestation == Some(att_digest)
        && obs_probe.capture_timestamp_ns == Some(valid_imu.timing.captured_at_ns);

    // PC-3: Injeção de atraso de 500 ms na câmera — EKF deve manter 1 kHz sem bloqueio.
    let delayed_engine = start_engine_with_profile(
        config,
        CameraFaultMode::Delayed { delay_ms: 500 },
        options.pacer_profile,
    );
    std::thread::sleep(std::time::Duration::from_millis(600));
    let delayed_metrics = delayed_engine.stop();

    // PC-6: Câmera offline — entrega contínua de pacotes EKF ao MCU e registro em WorkerExecutionRecord.
    let offline_engine =
        start_engine_with_profile(config, CameraFaultMode::Offline, options.pacer_profile);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let mut offline_mcu_packets = 0u64;
    let mut saw_stale_flag = false;
    while let Some(pkt) = offline_engine.pop_mcu_state() {
        offline_mcu_packets += 1;
        if pkt.vision_stale() {
            saw_stale_flag = true;
        }
    }
    let offline_metrics = offline_engine.stop();

    // Percentis por estágio.
    let cap_p50 = percentile_ms(&capture_samples_ns, 0.50);
    let cap_p95 = percentile_ms(&capture_samples_ns, 0.95);
    let cap_p99 = percentile_ms(&capture_samples_ns, 0.99);
    let cap_max = percentile_ms(&capture_samples_ns, 1.00);

    let prop_p50 = percentile_ms(&nominal_metrics.proprioceptive_cycle_ns, 0.50);
    let prop_p95 = percentile_ms(&nominal_metrics.proprioceptive_cycle_ns, 0.95);
    let prop_p99 = percentile_ms(&nominal_metrics.proprioceptive_cycle_ns, 0.99);
    let prop_max = percentile_ms(&nominal_metrics.proprioceptive_cycle_ns, 1.00);

    let vis_p50 = percentile_ms(&vision_samples_ns, 0.50);
    let vis_p95 = percentile_ms(&vision_samples_ns, 0.95);
    let vis_p99 = percentile_ms(&vision_samples_ns, 0.99);
    let vis_max = percentile_ms(&vision_samples_ns, 1.00);

    let pc2_pass = cap_p99 <= 0.2 && ekf_cov_valid;
    let pc3_pass = delayed_metrics.ekf_effective_hz >= 990.0 && delayed_metrics.ekf_cycles >= 450;
    let pc4_pass = prop_p99 <= 1.0
        && nominal_metrics.ekf_effective_hz >= 990.0
        && nominal_metrics.ekf_cycles >= 150
        && pc4_nan_fail_closed;
    let pc6_pass = offline_mcu_packets >= 100
        && saw_stale_flag
        && !offline_metrics.vision_fault_records.is_empty();

    let status_str = |ok: bool| {
        if ok {
            "PASS".to_string()
        } else {
            "FAIL".to_string()
        }
    };

    let (pc5_status, pc5_details) = if options.hil_orin {
        let pc5_pass = pc5_error_detail.is_none()
            && pc5_provenance_ok
            && vis_p95 <= 35.0
            && !vision_samples_ns.is_empty()
            && hardware_accelerated;
        let details = match &pc5_error_detail {
            Some(err) => format!("Falha fail-closed no backend {vision_backend_name}: {err}"),
            None => format!(
                "Pipeline assíncrono concorrente ({vision_backend_name}, gpu_hw={hardware_accelerated}, proveniencia={pc5_provenance_ok}) processou {} quadros estéreo YOLOv8 com projeção 3D de obstáculos.",
                vision_samples_ns.len()
            ),
        };
        (status_str(pc5_pass), details)
    } else {
        match pc5_verification_mode {
            VerificationMode::RealPipeline => {
                let pc5_pass = pc5_provenance_ok && vis_p95 <= 35.0 && !vision_samples_ns.is_empty();
                (
                    status_str(pc5_pass),
                    format!(
                        "Backend real '{vision_backend_name}' (proveniencia={pc5_provenance_ok}) processou {} quadros estéreo 640x480 com inferência ONNX YOLOv8 e projeção 3D de obstáculos.",
                        vision_samples_ns.len()
                    ),
                )
            }
            VerificationMode::SyntheticStub => (
                "NOT_VERIFIED".to_string(),
                format!(
                    "NOT_VERIFIED: VisionPipeline executou o backend de referência CPU ({vision_backend_name}, {} quadros, proveniencia={pc5_provenance_ok}); correspondência estéreo e inferência YOLOv8 exigem feature 'real-vision' ou bancada Jetson Orin HIL (--hil-orin).",
                    vision_samples_ns.len()
                ),
            ),
        }
    };
    let real_mode = VerificationMode::RealPipeline.as_str().to_string();

    let invariants = vec![
        InvariantAuditResult {
            id: "PC-1".into(),
            title: "Base temporal comum e rejeição de skew".into(),
            requirement: "Todas as observações fundidas (IMU, encoder, visão) devem carregar capture_timestamp_ns monotônico comum e rejeitar skew acima de 5 ms.".into(),
            name: "Base temporal comum e rejeição de skew".into(),
            status: status_str(pc1_pass),
            verification_mode: real_mode.clone(),
            threshold: format!("|t_i - t_j| <= {:.2} ms", DEFAULT_MAX_SKEW_NS as f64 / 1_000_000.0),
            measured: format!("rejeicoes_skew={}", validator.rejected_count()),
            details: "Validador monotônico em nanossegundos aceitou amostras alinhadas e rejeitou fusão acima do limiar.".into(),
        },
        InvariantAuditResult {
            id: "PC-2".into(),
            title: "Fusão proprioceptiva EKF auditável e timestamp na captura".into(),
            requirement: "Fusão de IMU e encoders em estado cinemático unificado com covariância rastreável e latência capture -> timestamp p99 <= 0,200 ms.".into(),
            name: "Fusão proprioceptiva EKF auditável e timestamp na captura".into(),
            status: status_str(pc2_pass),
            verification_mode: real_mode.clone(),
            threshold: "capture -> timestamp p99 <= 0.200 ms e covariância finita > 0".into(),
            measured: format!(
                "p99={cap_p99:.4} ms (max={cap_max:.4} ms), cov_trace={:.6}",
                valid_ekf.covariance_trace
            ),
            details: format!("Latência e covariância EKF medidas em {} amostras de IMU e câmera estéreo.", capture_samples_ns.len()),
        },
        InvariantAuditResult {
            id: "PC-3".into(),
            title: "Isolamento do loop EKF sob atraso de câmera de 500 ms".into(),
            requirement: "O loop proprioceptivo EKF de 1 kHz deve executar desacoplado do tier de visão assíncrono, sem bloqueio por atraso de câmera de 500 ms.".into(),
            name: "Isolamento do loop EKF sob atraso de câmera de 500 ms".into(),
            status: status_str(pc3_pass),
            verification_mode: real_mode.clone(),
            threshold: "EKF 1 kHz (>= 990 Hz) sem bloqueio sob atraso de 500 ms".into(),
            measured: format!(
                "{:.1} Hz ({} ciclos em {:.0} ms, pacer_profile={}, deadline_overruns={})",
                delayed_metrics.ekf_effective_hz,
                delayed_metrics.ekf_cycles,
                delayed_metrics.duration_ns as f64 / 1_000_000.0,
                options.pacer_profile.as_str(),
                delayed_metrics.deadline_overruns,
            ),
            details: format!(
                "Barramento lock-free manteve o tier proprioceptivo livre de bloqueio durante atraso de 500 ms na câmera (perfil={}).",
                options.pacer_profile.as_str()
            ),
        },
        InvariantAuditResult {
            id: "PC-4".into(),
            title: "Descarte fail-closed de leituras corrompidas e orçamento de 1 kHz".into(),
            requirement: "Leituras NaN, fora de faixa física ou expiradas devem ser descartadas em modo fail-closed mantendo p99 <= 1,000 ms e taxa >= 990 Hz.".into(),
            name: "Descarte fail-closed de leituras corrompidas e orçamento de 1 kHz".into(),
            status: status_str(pc4_pass),
            verification_mode: real_mode.clone(),
            threshold: "p99 <= 1.000 ms, >= 990.0 Hz e descarte fail-closed de NaN".into(),
            measured: format!(
                "p50={prop_p50:.4} ms, p95={prop_p95:.4} ms, p99={prop_p99:.4} ms, hz={:.1}, nan_fail_closed={pc4_nan_fail_closed}, pacer_profile={}, deadline_overruns={} (mcu_consumidos={nominal_mcu_consumed})",
                nominal_metrics.ekf_effective_hz,
                options.pacer_profile.as_str(),
                nominal_metrics.deadline_overruns,
            ),
            details: format!(
                "Execução em thread dedicada sem alocação dinâmica, rejeitando amostras IMU NaN/fora de faixa em modo fail-closed (perfil={}).",
                options.pacer_profile.as_str()
            ),
        },
        InvariantAuditResult {
            id: "PC-5".into(),
            title: "Proveniência de sensor e orçamento do tier de detecção (estéreo + YOLOv8)".into(),
            requirement: "O estado fundido deve preservar digest de entrada e atestação de sensor, e o pipeline estéreo + YOLOv8 deve manter p95 <= 35,000 ms (hardware_accelerated=true em HIL).".into(),
            name: "Proveniência de sensor e orçamento do tier de detecção (estéreo + YOLOv8)".into(),
            status: pc5_status.clone(),
            verification_mode: pc5_verification_mode.as_str().to_string(),
            threshold: "p95 <= 35.000 ms, proveniencia=true e hardware_accelerated=true (HIL)".into(),
            measured: format!("p50={vis_p50:.4} ms, p95={vis_p95:.4} ms, p99={vis_p99:.4} ms, hw_accel={hardware_accelerated}"),
            details: pc5_details,
        },
        InvariantAuditResult {
            id: "PC-6".into(),
            title: "Continuidade do MCU e degradação graciosa com câmera offline".into(),
            requirement: "Mesmo com câmeras offline, o loop proprioceptivo deve manter entrega contínua ao MCU, marcar snapshot obsoleto e registrar falha em WorkerExecutionRecord.".into(),
            name: "Continuidade do MCU e degradação graciosa com câmera offline".into(),
            status: status_str(pc6_pass),
            verification_mode: real_mode,
            threshold: "entrega contínua ao MCU, snapshot obsoleto e registro em WorkerExecutionRecord".into(),
            measured: format!(
                "pacotes_mcu={offline_mcu_packets}, snapshot_obsoleto={saw_stale_flag}, registros_falha={}",
                offline_metrics.vision_fault_records.len()
            ),
            details: "Tier proprioceptivo manteve entrega contínua ao MCU com câmera desconectada e falha registrada em WorkerExecutionRecord.".into(),
        },
    ];

    let passed_invariants = invariants.iter().filter(|inv| inv.status == "PASS").count();
    let failed_invariants = invariants.iter().filter(|inv| inv.status == "FAIL").count();
    let total_invariants = invariants.len();
    let overall_status = if failed_invariants > 0 {
        "FAIL".to_string()
    } else if passed_invariants == total_invariants {
        "PASS".to_string()
    } else {
        "NOT_VERIFIED".to_string()
    };

    let latency_breakdown = vec![
        LatencyStageRow {
            stage: "capture_to_timestamp".into(),
            tier: "capture_adapters".into(),
            sample_count: capture_samples_ns.len(),
            p50_ms: cap_p50,
            p95_ms: cap_p95,
            p99_ms: cap_p99,
            max_ms: cap_max,
            budget_metric: "p99".into(),
            budget_ms: 0.2,
            status: status_str(pc2_pass),
        },
        LatencyStageRow {
            stage: "imu_ekf_fusion".into(),
            tier: "proprioceptive_1khz".into(),
            sample_count: nominal_metrics.proprioceptive_cycle_ns.len(),
            p50_ms: prop_p50,
            p95_ms: prop_p95,
            p99_ms: prop_p99,
            max_ms: prop_max,
            budget_metric: "p99".into(),
            budget_ms: 1.0,
            status: status_str(pc4_pass),
        },
        LatencyStageRow {
            stage: "stereo_yolov8_obstacle_map".into(),
            tier: "vision_detection_async".into(),
            sample_count: vision_samples_ns.len(),
            p50_ms: vis_p50,
            p95_ms: vis_p95,
            p99_ms: vis_p99,
            max_ms: vis_max,
            budget_metric: "p95".into(),
            budget_ms: 35.0,
            status: pc5_status,
        },
    ];

    let commit_sha = resolve_commit_sha(options.commit_sha.as_deref());
    let branch = resolve_branch(options.branch.as_deref());
    let generated_at_utc = options
        .generated_at_utc
        .clone()
        .unwrap_or_else(current_utc_iso8601);

    PerceptionConformanceReport {
        schema_version: "humanoid-conformance-report/v1".into(),
        report_type: "component_conformance_audit".into(),
        task_id: if options.hil_orin {
            "ci-hil-orin-audit-perception".into()
        } else {
            "ci-audit-perception".into()
        },
        generated_at_utc,
        target: AuditTargetMetadata {
            component: "PerceptionCore".into(),
            repository: "rafael-arkhe/arkhe-chain".into(),
            branch,
            commit_sha,
            primary_files: vec![
                "cognition/arkhe-perception/src/lib.rs".into(),
                "cognition/arkhe-perception/src/vision.rs".into(),
                "cognition/arkhe-runtime/arkhe_runtime/perception.py".into(),
            ],
        },
        specification: AuditSpecificationMetadata {
            document_path: "docs/humanoid/architecture-spec-v1.md".into(),
            document_status: "PUBLISHED".into(),
            invariant_range: "PC-1..PC-6".into(),
        },
        module: "arkhe-perception".into(),
        pacer_profile: options.pacer_profile.as_str().to_string(),
        vision_backend: vision_backend_name,
        hardware_accelerated,
        overall_status,
        passed_invariants,
        total_invariants,
        invariants,
        latency_breakdown,
    }
}

/// Grava `perception_conformance_report.json` e `perception_latency_breakdown.csv` em `output_dir`.
pub fn write_audit_artifacts(
    report: &PerceptionConformanceReport,
    output_dir: &Path,
) -> std::io::Result<()> {
    std::fs::create_dir_all(output_dir)?;

    let json_path = output_dir.join("perception_conformance_report.json");
    let json = serde_json::to_string_pretty(report)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    std::fs::write(json_path, format!("{json}\n"))?;

    let csv_path = output_dir.join("perception_latency_breakdown.csv");
    let mut csv = String::from(
        "stage,tier,sample_count,p50_ms,p95_ms,p99_ms,max_ms,budget_metric,budget_ms,status\n",
    );
    for row in &report.latency_breakdown {
        csv.push_str(&format!(
            "{},{},{},{:.6},{:.6},{:.6},{:.6},{},{:.3},{}\n",
            row.stage,
            row.tier,
            row.sample_count,
            row.p50_ms,
            row.p95_ms,
            row.p99_ms,
            row.max_ms,
            row.budget_metric,
            row.budget_ms,
            row.status
        ));
    }
    std::fs::write(csv_path, csv)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        format_utc_timestamp, PerceptionAnomalySample, PerceptionBridgeObservation,
        PerceptionLesionOutcome, PerceptionMetacognitiveBridge,
    };

    #[test]
    fn formata_timestamps_utc_iso8601_deterministamente() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_timestamp(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_utc_timestamp(1_765_521_900), "2025-12-12T06:45:00Z");
    }

    #[test]
    fn perception_anomaly_sample_gera_digest_deterministico_e_clampa_saliencia() {
        let a = PerceptionAnomalySample::from_recorded_replay(
            7,
            "arkhe-perception/audit",
            6_200_000,
            true,
            false,
            false,
            0.105,
            12_500,
            1_000.0,
            17.5,
        );
        let b = PerceptionAnomalySample::from_recorded_replay(
            7,
            "arkhe-perception/audit",
            6_200_000,
            true,
            false,
            false,
            0.105,
            12_500,
            1_000.0,
            17.5,
        );
        assert_eq!(a.sample_digest, b.sample_digest);
        assert_eq!(a.salience_bps, 10_000);

        struct StubBridge {
            active: bool,
        }

        impl PerceptionMetacognitiveBridge for StubBridge {
            fn observe_anomaly(
                &mut self,
                sample: &PerceptionAnomalySample,
            ) -> Option<PerceptionBridgeObservation> {
                let effective_noise = if self.active {
                    sample.sensory_noise_level * 0.5
                } else {
                    sample.sensory_noise_level * 3.0
                };
                Some(PerceptionBridgeObservation {
                    sample_digest: sample.sample_digest,
                    attended: true,
                    calibrated_confidence_bps: self.active.then_some(sample.salience_bps),
                    effective_noise,
                    noise_threshold: 0.177_479_194_022,
                    exceeds_noise_threshold: effective_noise > 0.177_479_194_022,
                    anomaly_detected: sample.skew_rejected || effective_noise > 0.177_479_194_022,
                })
            }

            fn lesion_metacognition(&mut self) -> PerceptionLesionOutcome {
                let previous_active = self.active;
                self.active = false;
                PerceptionLesionOutcome {
                    applied: previous_active,
                    previous_active,
                    active_now: false,
                }
            }

            fn is_metacognition_active(&self) -> bool {
                self.active
            }
        }

        let mut bridge = StubBridge { active: true };
        assert!(bridge.is_metacognition_active());
        let coupled = bridge.observe_anomaly(&a).expect("observação acoplada");
        assert!(!coupled.exceeds_noise_threshold);
        let lesion = bridge.lesion_metacognition();
        assert!(lesion.applied && !lesion.active_now);
        let lesioned = bridge.observe_anomaly(&a).expect("observação lesionada");
        assert!(lesioned.exceeds_noise_threshold);
    }
}
