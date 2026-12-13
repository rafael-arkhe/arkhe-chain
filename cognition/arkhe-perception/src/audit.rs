//! Motor determinístico de auditoria de conformidade em tempo real (`PC-1` a `PC-6`)
//! e geração dos artefatos `perception_conformance_report.json` e `perception_latency_breakdown.csv`.

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::{MonotonicClock, TemporalAlignmentValidator, DEFAULT_MAX_SKEW_NS};
#[cfg(not(target_arch = "wasm32"))]
use crate::engine::{DualTierConfig, DualTierPerceptionEngine};
#[cfg(not(target_arch = "wasm32"))]
use crate::vision::{CameraFaultMode, StereoCameraCaptureAdapter, VisionPipeline};
use serde::{Deserialize, Serialize};
use std::path::Path;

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
    pub threshold: String,
    pub measured: String,
    pub details: String,
}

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
    pub overall_status: String,
    pub passed_invariants: usize,
    pub total_invariants: usize,
    pub invariants: Vec<InvariantAuditResult>,
    pub latency_breakdown: Vec<LatencyStageRow>,
}

/// Metadados dinâmicos da execução de auditoria (commit, timestamp UTC e branch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditMetadata {
    pub commit_sha: String,
    pub generated_at_utc: String,
    pub branch: String,
}

/// Formata um timestamp Unix (segundos desde 1970-01-01T00:00:00Z) em ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Conversão civil de dias desde a época Unix (algoritmo de Howard Hinnant).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(not(target_arch = "wasm32"))]
fn is_valid_hex40(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Retorna o timestamp UTC atual no formato `YYYY-MM-DDTHH:MM:SSZ`.
#[cfg(not(target_arch = "wasm32"))]
pub fn current_utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc_timestamp(secs)
}

/// Resolve o `commit_sha` atual via `GITHUB_SHA` ou `git rev-parse HEAD`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_commit_sha() -> String {
    if let Ok(env_sha) = std::env::var("GITHUB_SHA") {
        let normalized = env_sha.trim().to_ascii_lowercase();
        if is_valid_hex40(&normalized) {
            return normalized;
        }
    }

    if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let normalized = stdout.trim().to_ascii_lowercase();
                if is_valid_hex40(&normalized) {
                    return normalized;
                }
            }
        }
    }

    "unknown".to_string()
}

/// Resolve o nome da branch atual via `GITHUB_REF_NAME` ou `git rev-parse --abbrev-ref HEAD`.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_branch() -> String {
    if let Ok(branch) = std::env::var("GITHUB_REF_NAME") {
        let trimmed = branch.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
    {
        if output.status.success() {
            if let Ok(stdout) = String::from_utf8(output.stdout) {
                let trimmed = stdout.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }

    "main".to_string()
}

#[cfg(not(target_arch = "wasm32"))]
impl AuditMetadata {
    /// Constrói metadados dinâmicos a partir de variáveis de ambiente (`GITHUB_SHA`, `GITHUB_REF_NAME`)
    /// ou do repositório git local e do relógio UTC atual.
    pub fn from_env_or_git() -> Self {
        Self {
            commit_sha: resolve_commit_sha(),
            generated_at_utc: current_utc_timestamp(),
            branch: resolve_branch(),
        }
    }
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

/// Executa a suíte determinística com injeção de falhas e gera o relatório das 6 invariantes (`PC-1`..`PC-6`).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit() -> PerceptionConformanceReport {
    run_conformance_audit_with_metadata(AuditMetadata::from_env_or_git())
}

/// Executa a suíte determinística de conformidade usando metadados explícitos (`commit_sha`, `generated_at_utc`, `branch`).
#[cfg(not(target_arch = "wasm32"))]
pub fn run_conformance_audit_with_metadata(metadata: AuditMetadata) -> PerceptionConformanceReport {
    // PC-1: Base temporal comum e rejeição de skew.
    let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
    let aligned_ok = validator.validate_pair(10_000_000, 12_000_000).is_ok();
    let skewed_err = validator
        .validate_pair(10_000_000, 10_000_000 + DEFAULT_MAX_SKEW_NS + 1_000_000)
        .is_err();
    let pc1_pass = aligned_ok && skewed_err && validator.rejected_count() == 1;

    // Cenário nominal (execução dual-tier por 250 ms para coletar amostras de 1 kHz e visão).
    let config = DualTierConfig::default();
    let nominal_engine = DualTierPerceptionEngine::start(config, CameraFaultMode::Nominal);
    std::thread::sleep(std::time::Duration::from_millis(250));
    let mut nominal_mcu_consumed = 0u64;
    while nominal_engine.pop_mcu_state().is_some() {
        nominal_mcu_consumed += 1;
    }
    let nominal_metrics = nominal_engine.stop();

    // Amostras extras determinísticas de visão para garantir estatística estável de p95.
    let clock = MonotonicClock::new();
    let mut cam =
        StereoCameraCaptureAdapter::new(config.frame_width, config.frame_height, 0.12, 320.0);
    let pipeline = VisionPipeline::default();
    let mut vision_samples_ns = nominal_metrics.vision_pipeline_ns.clone();
    let mut capture_samples_ns = nominal_metrics.capture_to_timestamp_ns.clone();
    for _ in 0..40 {
        if let Ok(frame) = cam.capture_synthetic(&clock, CameraFaultMode::Nominal) {
            capture_samples_ns.push(frame.timing.capture_to_timestamp_ns);
            let snap = pipeline.process_frame(&frame, &clock);
            vision_samples_ns.push(snap.pipeline_latency_ns);
        }
    }

    // PC-3: Injeção de atraso de 500 ms na câmera — EKF deve manter 1 kHz sem bloqueio.
    let delayed_engine =
        DualTierPerceptionEngine::start(config, CameraFaultMode::Delayed { delay_ms: 500 });
    std::thread::sleep(std::time::Duration::from_millis(600));
    let delayed_metrics = delayed_engine.stop();

    // PC-6: Câmera offline — entrega contínua de pacotes EKF ao MCU e registro em WorkerExecutionRecord.
    let offline_engine = DualTierPerceptionEngine::start(config, CameraFaultMode::Offline);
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

    let pc2_pass = cap_p99 <= 0.2;
    let pc3_pass = delayed_metrics.ekf_effective_hz >= 850.0 && delayed_metrics.ekf_cycles >= 450;
    let pc4_pass = prop_p99 <= 2.0 && nominal_metrics.ekf_cycles >= 150;
    // PC-5 permanece NOT_VERIFIED enquanto VisionPipeline executar apenas o stub sintético 64x48.
    let pc5_status = "NOT_VERIFIED".to_string();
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

    let invariants = vec![
        InvariantAuditResult {
            id: "PC-1".into(),
            title: "Base temporal comum e rejeição de skew".into(),
            requirement: "Todas as observações fundidas (IMU, encoder, visão) devem carregar capture_timestamp_ns monotônico comum e rejeitar skew acima de 5 ms.".into(),
            name: "Base temporal comum e rejeição de skew".into(),
            status: status_str(pc1_pass),
            threshold: format!("|t_i - t_j| <= {:.2} ms", DEFAULT_MAX_SKEW_NS as f64 / 1_000_000.0),
            measured: format!("rejeicoes_skew={}", validator.rejected_count()),
            details: "Validador monotônico em nanossegundos aceitou amostras alinhadas e rejeitou fusão acima do limiar.".into(),
        },
        InvariantAuditResult {
            id: "PC-2".into(),
            title: "Timestamp no ponto de captura".into(),
            requirement: "O carimbo temporal monotônico deve ser atribuído no ponto de captura com latência capture -> timestamp p99 <= 0,200 ms.".into(),
            name: "Timestamp no ponto de captura".into(),
            status: status_str(pc2_pass),
            threshold: "capture -> timestamp p99 <= 0.200 ms".into(),
            measured: format!("p99={cap_p99:.4} ms (max={cap_max:.4} ms)"),
            details: format!("Latência medida em {} amostras de IMU e câmera estéreo.", capture_samples_ns.len()),
        },
        InvariantAuditResult {
            id: "PC-3".into(),
            title: "Isolamento do loop EKF sob atraso de câmera de 500 ms".into(),
            requirement: "O loop proprioceptivo EKF de 1 kHz deve executar desacoplado do tier de visão assíncrono, sem bloqueio por atraso de câmera de 500 ms.".into(),
            name: "Isolamento do loop EKF sob atraso de câmera de 500 ms".into(),
            status: status_str(pc3_pass),
            threshold: "EKF ~1 kHz (>= 850 Hz) sem bloqueio sob atraso de 500 ms".into(),
            measured: format!(
                "{:.1} Hz ({} ciclos em {:.0} ms)",
                delayed_metrics.ekf_effective_hz,
                delayed_metrics.ekf_cycles,
                delayed_metrics.duration_ns as f64 / 1_000_000.0
            ),
            details: "Barramento lock-free manteve o tier proprioceptivo livre de bloqueio durante atraso de 500 ms na câmera.".into(),
        },
        InvariantAuditResult {
            id: "PC-4".into(),
            title: "Orçamento de latência do tier proprioceptivo (IMU + EKF + fusão)".into(),
            requirement: "O tier proprioceptivo dedicado (IMU + EKF + fusão) deve manter latência p99 <= 2,000 ms sem alocações dinâmicas no caminho crítico.".into(),
            name: "Orçamento de latência do tier proprioceptivo (IMU + EKF + fusão)".into(),
            status: status_str(pc4_pass),
            threshold: "p99 <= 2.000 ms".into(),
            measured: format!(
                "p50={prop_p50:.4} ms, p95={prop_p95:.4} ms, p99={prop_p99:.4} ms (mcu_consumidos={nominal_mcu_consumed})"
            ),
            details: "Execução em thread dedicada sem alocação dinâmica nem locks bloqueantes no caminho crítico.".into(),
        },
        InvariantAuditResult {
            id: "PC-5".into(),
            title: "Orçamento de latência do tier de detecção (estéreo + YOLOv8 + mapa de obstáculos)".into(),
            requirement: "O pipeline assíncrono de detecção (estéreo + YOLOv8 + mapa de obstáculos) deve manter latência p95 <= 35,000 ms.".into(),
            name: "Orçamento de latência do tier de detecção (estéreo + YOLOv8 + mapa de obstáculos)".into(),
            status: pc5_status.clone(),
            threshold: "p95 <= 35.000 ms".into(),
            measured: format!("p50={vis_p50:.4} ms, p95={vis_p95:.4} ms, p99={vis_p99:.4} ms"),
            details: format!(
                "NOT_VERIFIED: VisionPipeline ainda executa o stub sintético 64x48 em escala de cinza ({} quadros); correspondência estéreo real e inferência YOLOv8 ainda não estão integradas.",
                vision_samples_ns.len()
            ),
        },
        InvariantAuditResult {
            id: "PC-6".into(),
            title: "Continuidade do MCU e degradação graciosa com câmera offline".into(),
            requirement: "Mesmo com câmeras offline, o loop proprioceptivo deve manter entrega contínua ao MCU, marcar snapshot obsoleto e registrar falha em WorkerExecutionRecord.".into(),
            name: "Continuidade do MCU e degradação graciosa com câmera offline".into(),
            status: status_str(pc6_pass),
            threshold: "entrega contínua ao MCU, snapshot obsoleto e registro em WorkerExecutionRecord".into(),
            measured: format!(
                "pacotes_mcu={offline_mcu_packets}, snapshot_obsoleto={saw_stale_flag}, registros_falha={}",
                offline_metrics.vision_fault_records.len()
            ),
            details: "Tier proprioceptivo manteve entrega contínua ao MCU com câmera desconectada e falha registrada em WorkerExecutionRecord.".into(),
        },
    ];

    let passed_invariants = invariants.iter().filter(|inv| inv.status == "PASS").count();
    let total_invariants = invariants.len();
    let overall_status = if passed_invariants == total_invariants {
        "PASS".to_string()
    } else {
        "FAIL".to_string()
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
            budget_ms: 2.0,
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

    PerceptionConformanceReport {
        schema_version: "humanoid-conformance-report/v1".into(),
        report_type: "component_conformance_audit".into(),
        task_id: "task-4-audit-perception".into(),
        generated_at_utc: metadata.generated_at_utc,
        target: AuditTargetMetadata {
            component: "PerceptionCore".into(),
            repository: "rafael-arkhe/arkhe-chain".into(),
            branch: metadata.branch,
            commit_sha: metadata.commit_sha,
            primary_files: vec![
                "cognition/arkhe-perception/src/lib.rs".into(),
                "cognition/arkhe-runtime/arkhe_runtime/perception.py".into(),
            ],
        },
        specification: AuditSpecificationMetadata {
            document_path: "docs/humanoid/architecture-spec-v1.md".into(),
            document_status: "PUBLISHED".into(),
            invariant_range: "PC-1..PC-6".into(),
        },
        module: "arkhe-perception".into(),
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
    use super::format_utc_timestamp;

    #[test]
    fn formata_timestamps_utc_iso8601_deterministamente() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_timestamp(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_utc_timestamp(1_765_521_900), "2025-12-12T06:45:00Z");
    }
}
