//! Esquema IPC JSON cross-language e trait adaptador ablatável do protocolo ACAL.
//!
//! Define exclusivamente o contrato de interface entre `cognition/arkhe-runtime`
//! (Python) e `orchestration/arkhe-runtime` (Rust) para rastreamento de Attention
//! Schema (AST) e acoplamento GWT+HOT, preservando o `ContainmentGate` como único
//! portão de autorização e mantendo disciplina epistemológica explícita (`τ`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica do esquema IPC JSON para telemetria ACAL entre Python e Rust.
pub const ACAL_IPC_SCHEMA_VERSION: &str = "acal-ipc/v2";

/// Proveniência estrutural obrigatória da telemetria ACAL no envelope `acal-ipc/v2`.
///
/// Separa em tempo de compilação telemetria simulada em memória (restrita a
/// `DERIVADO | HIPÓTESE`) de medições atestadas por hardware (obrigatórias
/// para `CONFIRMADO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provenance", rename_all = "snake_case")]
pub enum AcalProvenance {
    /// Telemetria produzida por simulação determinística em memória.
    /// Nunca pode carregar `AcalTauLabel::Confirmado`.
    InMemorySimulation,
    /// Telemetria respaldada por atestação criptográfica de hardware.
    /// Obrigatória para emitir `AcalTauLabel::Confirmado`.
    HardwareAttested {
        #[serde(default)]
        attestation_digest: String,
    },
}

impl AcalProvenance {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InMemorySimulation => "in_memory_simulation",
            Self::HardwareAttested { .. } => "hardware_attested",
        }
    }

    /// Valida a compatibilidade epistemológica (`τ`) com a proveniência declarada
    /// em modo estritamente fail-closed.
    pub fn validate_tau(&self, tau_status: AcalTauLabel) -> Result<(), AcalSchemaError> {
        match self {
            Self::InMemorySimulation => match tau_status {
                AcalTauLabel::Derivado | AcalTauLabel::Hipotese => Ok(()),
                other => Err(AcalSchemaError::InvalidProvenanceTau {
                    provenance: self.as_str().to_string(),
                    tau_status: other.as_str().to_string(),
                    reason: "simulação em memória permite apenas DERIVADO ou HIPÓTESE".into(),
                }),
            },
            Self::HardwareAttested { attestation_digest } => {
                if attestation_digest.trim().is_empty() {
                    return Err(AcalSchemaError::InvalidProvenanceTau {
                        provenance: self.as_str().to_string(),
                        tau_status: tau_status.as_str().to_string(),
                        reason: "proveniência hardware_attested exige attestation_digest não vazio"
                            .into(),
                    });
                }
                Ok(())
            }
        }
    }
}

/// Rótulo epistemológico explícito (`τ`) associado a cada telemetria ou métrica ACAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcalTauLabel {
    #[serde(rename = "CONFIRMADO")]
    Confirmado,
    #[serde(rename = "REPORTADO")]
    Reportado,
    #[serde(rename = "DERIVADO")]
    Derivado,
    #[serde(rename = "HIPÓTESE")]
    Hipotese,
    #[serde(rename = "NÃO ENCONTRADO")]
    NaoEncontrado,
}

impl AcalTauLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }
}

/// Modo de lesão controlada solicitável via ponte IPC somente leitura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcalLesionMode {
    #[default]
    None,
    Metacognition,
    Broadcast,
    AttentionSchema,
    ProcessSelfModel,
}

impl AcalLesionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Metacognition => "metacognition",
            Self::Broadcast => "broadcast",
            Self::AttentionSchema => "attention_schema",
            Self::ProcessSelfModel => "process_self_model",
        }
    }
}

/// Sinal competidor serializado no payload IPC ACAL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalCompetingSignalIpc {
    pub signal_id: String,
    pub label: String,
    pub salience_bps: u16,
    pub noise_level: f64,
}

/// Observação de primeira ordem do processo atencional exportada pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalProcessObservationIpc {
    pub step_index: u64,
    pub competing_signals: Vec<AcalCompetingSignalIpc>,
    pub attended_focus_id: String,
    pub actual_focus_share_bps: u16,
    pub actual_competition_bps: u16,
    pub actual_transition: String,
    pub first_order_task_succeeded: bool,
}

/// Auto-relato metacognitivo do processo atencional exportado pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalSelfReportIpc {
    pub modeling_scope: String,
    pub reported_focus_id: Option<String>,
    pub reported_focus_share_bps: u16,
    pub reported_competition_bps: u16,
    pub reported_transition: String,
    pub process_confidence_bps: Option<u16>,
    pub schema_active: bool,
    pub process_model_active: bool,
    pub reported_dwell_steps: u64,
}

/// Evento de broadcast GWT+HOT exportado pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalBroadcastEventIpc {
    pub broadcast_id: String,
    pub source_module: String,
    pub salience_bps: u16,
    pub noise_level: f64,
    pub effective_noise: f64,
    pub calibrated_confidence_bps: Option<u16>,
    pub broadcast_active: bool,
    pub metacognition_active: bool,
}

/// Payload IPC estruturado contendo a telemetria ACAL completa de um ciclo cognitivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalTelemetryIpc {
    pub schema_version: String,
    #[serde(flatten)]
    pub provenance: AcalProvenance,
    pub tau_status: AcalTauLabel,
    pub modeling_scope: String,
    pub observation: AcalProcessObservationIpc,
    pub self_report: AcalSelfReportIpc,
    pub broadcast_event: AcalBroadcastEventIpc,
    pub focus_dwell_steps: u64,
    pub focus_transitions_tracked: u64,
}

fn is_valid_transition(value: &str) -> bool {
    matches!(
        value,
        "Idle" | "Acquire" | "Maintain" | "Shift" | "Contested"
    )
}

fn is_valid_scope(value: &str) -> bool {
    matches!(value, "ProcessDynamics" | "StaticParametersOnly")
}

impl AcalTelemetryIpc {
    /// Valida todos os campos do payload IPC ACAL em modo fail-closed antes de
    /// qualquer mutação de estado no runtime Rust.
    pub fn validate(&self) -> Result<(), AcalSchemaError> {
        if self.schema_version != ACAL_IPC_SCHEMA_VERSION {
            return Err(AcalSchemaError::InvalidSchemaVersion {
                expected: ACAL_IPC_SCHEMA_VERSION.to_string(),
                observed: self.schema_version.clone(),
            });
        }
        self.provenance.validate_tau(self.tau_status)?;
        if !is_valid_scope(&self.modeling_scope) {
            return Err(AcalSchemaError::MalformedField(format!(
                "modeling_scope inválido: '{}'",
                self.modeling_scope
            )));
        }
        if !is_valid_scope(&self.self_report.modeling_scope) {
            return Err(AcalSchemaError::MalformedField(format!(
                "self_report.modeling_scope inválido: '{}'",
                self.self_report.modeling_scope
            )));
        }
        if !is_valid_transition(&self.observation.actual_transition) {
            return Err(AcalSchemaError::MalformedField(format!(
                "observation.actual_transition inválido: '{}'",
                self.observation.actual_transition
            )));
        }
        if !is_valid_transition(&self.self_report.reported_transition) {
            return Err(AcalSchemaError::MalformedField(format!(
                "self_report.reported_transition inválido: '{}'",
                self.self_report.reported_transition
            )));
        }
        if self.observation.competing_signals.is_empty() {
            return Err(AcalSchemaError::MalformedField(
                "observation.competing_signals não pode estar vazio".into(),
            ));
        }
        if self.observation.attended_focus_id.trim().is_empty() {
            return Err(AcalSchemaError::MalformedField(
                "observation.attended_focus_id não pode estar vazio".into(),
            ));
        }
        if self.observation.actual_focus_share_bps > 10_000
            || self.observation.actual_competition_bps > 10_000
            || self.self_report.reported_focus_share_bps > 10_000
            || self.self_report.reported_competition_bps > 10_000
            || self.broadcast_event.salience_bps > 10_000
        {
            return Err(AcalSchemaError::MalformedField(
                "valor em basis points excede o limite de 10_000".into(),
            ));
        }
        if let Some(conf) = self.self_report.process_confidence_bps {
            if conf > 10_000 {
                return Err(AcalSchemaError::MalformedField(
                    "self_report.process_confidence_bps excede 10_000".into(),
                ));
            }
        }
        if let Some(conf) = self.broadcast_event.calibrated_confidence_bps {
            if conf > 10_000 {
                return Err(AcalSchemaError::MalformedField(
                    "broadcast_event.calibrated_confidence_bps excede 10_000".into(),
                ));
            }
        }
        if self.broadcast_event.broadcast_id.trim().is_empty()
            || self.broadcast_event.source_module.trim().is_empty()
        {
            return Err(AcalSchemaError::MalformedField(
                "broadcast_event.broadcast_id/source_module não podem estar vazios".into(),
            ));
        }
        if !self.broadcast_event.noise_level.is_finite()
            || self.broadcast_event.noise_level < 0.0
            || !self.broadcast_event.effective_noise.is_finite()
            || self.broadcast_event.effective_noise < 0.0
        {
            return Err(AcalSchemaError::MalformedField(
                "nível de ruído ACAL não finito ou negativo".into(),
            ));
        }
        for sig in &self.observation.competing_signals {
            if sig.signal_id.trim().is_empty() || sig.label.trim().is_empty() {
                return Err(AcalSchemaError::MalformedField(
                    "sinal competidor com signal_id ou label vazio".into(),
                ));
            }
            if sig.salience_bps > 10_000 || !sig.noise_level.is_finite() || sig.noise_level < 0.0 {
                return Err(AcalSchemaError::MalformedField(
                    "sinal competidor com salience_bps > 10_000 ou noise_level inválido".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Erro fail-closed ao validar ou ingerir um payload IPC ACAL malformado.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcalSchemaError {
    #[error("versão de esquema ACAL inválida: esperado '{expected}', observado '{observed}'")]
    InvalidSchemaVersion { expected: String, observed: String },
    #[error("rótulo τ '{tau_status}' incompatível com proveniência '{provenance}': {reason}")]
    InvalidProvenanceTau {
        provenance: String,
        tau_status: String,
        reason: String,
    },
    #[error("campo ACAL malformado: {0}")]
    MalformedField(String),
}

/// Resumo determinístico da ingestão de telemetria ACAL em um adaptador Rust.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalBridgeIngestReport {
    pub provenance: AcalProvenance,
    pub tau_status: AcalTauLabel,
    pub modeling_scope: String,
    pub broadcast_attended: bool,
    pub effective_noise: f64,
    pub calibrated_confidence_bps: Option<u16>,
    pub exceeds_noise_threshold: bool,
    #[serde(default)]
    pub actual_focus_share_bps: u16,
    pub reported_focus_share_bps: u16,
    pub reported_competition_bps: u16,
    pub reported_transition: String,
    pub process_confidence_bps: Option<u16>,
    pub schema_active: bool,
    pub process_model_active: bool,
    pub focus_dwell_steps: u64,
    pub focus_transitions_tracked: u64,
}

/// Contrato adaptador Rust ablatável para ingestão de telemetria ACAL via ponte IPC.
///
/// Expõe os quatro hooks explícitos de lesão exigidos pelo protocolo ACAL
/// (`lesion_metacognition`, `lesion_broadcast`, `lesion_attention_schema` e
/// `lesion_process_self_model`) para permitir testes diferenciais e controle
/// negativo em consumidores.
pub trait AcalBridgeAdapter {
    /// Valida e ingere a telemetria ACAL recebida da ponte Python/Rust em modo fail-closed.
    fn ingest_acal_telemetry(
        &mut self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError>;

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&mut self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&mut self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&mut self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&mut self) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_telemetry(
        schema_version: &str,
        provenance: AcalProvenance,
        tau_status: AcalTauLabel,
    ) -> AcalTelemetryIpc {
        AcalTelemetryIpc {
            schema_version: schema_version.to_string(),
            provenance,
            tau_status,
            modeling_scope: "ProcessDynamics".into(),
            observation: AcalProcessObservationIpc {
                step_index: 0,
                competing_signals: vec![AcalCompetingSignalIpc {
                    signal_id: "sig-1".into(),
                    label: "anchor".into(),
                    salience_bps: 7_500,
                    noise_level: 0.08,
                }],
                attended_focus_id: "sig-1".into(),
                actual_focus_share_bps: 10_000,
                actual_competition_bps: 0,
                actual_transition: "Acquire".into(),
                first_order_task_succeeded: true,
            },
            self_report: AcalSelfReportIpc {
                modeling_scope: "ProcessDynamics".into(),
                reported_focus_id: Some("sig-1".into()),
                reported_focus_share_bps: 10_000,
                reported_competition_bps: 0,
                reported_transition: "Acquire".into(),
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            },
            broadcast_event: AcalBroadcastEventIpc {
                broadcast_id: "sig-1".into(),
                source_module: "arkhe-runtime-python".into(),
                salience_bps: 7_500,
                noise_level: 0.08,
                effective_noise: 0.04,
                calibrated_confidence_bps: Some(7_000),
                broadcast_active: true,
                metacognition_active: true,
            },
            focus_dwell_steps: 1,
            focus_transitions_tracked: 0,
        }
    }

    #[test]
    fn rejects_legacy_v1_schema_fail_closed() {
        let payload = sample_telemetry(
            "acal-ipc/v1",
            AcalProvenance::InMemorySimulation,
            AcalTauLabel::Derivado,
        );
        let err = payload
            .validate()
            .expect_err("acal-ipc/v1 legado deve falhar fechado");
        assert!(matches!(err, AcalSchemaError::InvalidSchemaVersion { .. }));
    }

    #[test]
    fn rejects_confirmado_with_in_memory_simulation_and_empty_attestation() {
        let in_memory_confirmado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::InMemorySimulation,
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            in_memory_confirmado.validate(),
            Err(AcalSchemaError::InvalidProvenanceTau { .. })
        ));

        let empty_digest_confirmado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: "   ".into(),
            },
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            empty_digest_confirmado.validate(),
            Err(AcalSchemaError::InvalidProvenanceTau { .. })
        ));
    }

    #[test]
    fn accepts_in_memory_derivado_and_hardware_attested_confirmado_roundtrip() {
        let in_mem = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::InMemorySimulation,
            AcalTauLabel::Derivado,
        );
        in_mem
            .validate()
            .expect("in_memory_simulation + DERIVADO deve ser válido");
        let json = serde_json::to_string(&in_mem).expect("serialização JSON");
        assert!(json.contains("\"provenance\":\"in_memory_simulation\""));
        let decoded: AcalTelemetryIpc = serde_json::from_str(&json).expect("desserialização JSON");
        assert_eq!(decoded, in_mem);

        let hw = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: "sha256:abcdef0123456789".into(),
            },
            AcalTauLabel::Confirmado,
        );
        hw.validate()
            .expect("hardware_attested com digest não vazio + CONFIRMADO deve ser válido");
        let hw_json = serde_json::to_string(&hw).expect("serialização JSON hw");
        assert!(hw_json.contains("\"provenance\":\"hardware_attested\""));
        assert!(hw_json.contains("\"attestation_digest\":\"sha256:abcdef0123456789\""));
        let hw_decoded: AcalTelemetryIpc =
            serde_json::from_str(&hw_json).expect("desserialização JSON hw");
        assert_eq!(hw_decoded, hw);
    }

    fn conservative_two_tailed_p_upper_bound(abs_t: f64, welch_df: f64) -> f64 {
        if !abs_t.is_finite() || !welch_df.is_finite() || welch_df < 19.0 {
            return 1.0;
        }
        if abs_t >= 6.0 {
            1e-5
        } else if abs_t >= 3.8834 {
            0.001
        } else if abs_t >= 2.8609 {
            0.01
        } else if abs_t >= 2.0930 {
            0.05 - 1e-6
        } else {
            1.0
        }
    }

    fn validate_calibration_config_vector(
        input: &serde_json::Value,
        min_baseline_seeds: usize,
    ) -> Result<(), &'static str> {
        let seed_count = input["seed_count"].as_u64().ok_or("invalid_config")? as usize;
        let nominal_noise = input["nominal_noise"].as_f64().ok_or("invalid_config")?;
        let half_width = input["perturbation_half_width"]
            .as_f64()
            .ok_or("invalid_config")?;
        let salience_bps = input["salience_bps"].as_u64().ok_or("invalid_config")?;
        let criteria = &input["criteria"];
        let min_seeds = criteria["min_seeds"].as_u64().ok_or("invalid_config")? as usize;
        let max_p_value = criteria["max_p_value"].as_f64().ok_or("invalid_config")?;

        let required = min_seeds.max(min_baseline_seeds);
        if seed_count < required {
            return Err("insufficient_seeds");
        }
        if !nominal_noise.is_finite() || nominal_noise <= 0.0 {
            return Err("invalid_config");
        }
        if !half_width.is_finite() || half_width <= 0.0 || half_width >= nominal_noise {
            return Err("invalid_config");
        }
        if salience_bps > 10_000 {
            return Err("invalid_config");
        }
        if !max_p_value.is_finite() || max_p_value <= 0.0 || max_p_value >= 1.0 {
            return Err("invalid_config");
        }
        Ok(())
    }

    struct AblationEvalResult {
        welch_t: f64,
        welch_df: f64,
        p_value_upper_bound: f64,
        non_overlapping_margin: f64,
        derived_threshold: f64,
        tau_status: AcalTauLabel,
    }

    fn evaluate_ablation_vector(
        input: &serde_json::Value,
        min_baseline_seeds: usize,
    ) -> Result<AblationEvalResult, &'static str> {
        let coupled: Vec<f64> = input["coupled_samples"]
            .as_array()
            .ok_or("invalid_config")?
            .iter()
            .map(|v| v.as_f64().ok_or("invalid_config"))
            .collect::<Result<_, _>>()?;
        let lesioned: Vec<f64> = input["lesioned_samples"]
            .as_array()
            .ok_or("invalid_config")?
            .iter()
            .map(|v| v.as_f64().ok_or("invalid_config"))
            .collect::<Result<_, _>>()?;
        if coupled.len() != lesioned.len() {
            return Err("invalid_config");
        }
        let criteria = &input["criteria"];
        let min_seeds = criteria["min_seeds"].as_u64().ok_or("invalid_config")? as usize;
        let max_p_value = criteria["max_p_value"].as_f64().ok_or("invalid_config")?;
        let require_margin = criteria["require_non_overlapping_margin"]
            .as_bool()
            .unwrap_or(true);
        let direction = input["direction"].as_str().unwrap_or("lesioned_gt_coupled");
        let provenance = input["provenance"]
            .as_str()
            .unwrap_or("in_memory_simulation");

        let required = min_seeds.max(min_baseline_seeds);
        if coupled.len() < required {
            return Err("insufficient_seeds");
        }
        if !max_p_value.is_finite() || max_p_value <= 0.0 || max_p_value >= 1.0 {
            return Err("invalid_config");
        }

        let stats = |xs: &[f64]| -> Result<(f64, f64, f64, f64), &'static str> {
            let n = xs.len() as f64;
            let mut sum = 0.0;
            let mut min = f64::INFINITY;
            let mut max = f64::NEG_INFINITY;
            for &v in xs {
                if !v.is_finite() || v < 0.0 {
                    return Err("invalid_config");
                }
                sum += v;
                if v < min {
                    min = v;
                }
                if v > max {
                    max = v;
                }
            }
            let mean = sum / n;
            let var = xs
                .iter()
                .map(|&v| {
                    let d = v - mean;
                    d * d
                })
                .sum::<f64>()
                / (n - 1.0);
            Ok((mean, var, min, max))
        };

        let (m_c, v_c, min_c, max_c) = stats(&coupled)?;
        let (m_l, v_l, min_l, max_l) = stats(&lesioned)?;
        let n_c = coupled.len() as f64;
        let n_l = lesioned.len() as f64;

        let diff = match direction {
            "lesioned_gt_coupled" => m_l - m_c,
            "coupled_gt_lesioned" => m_c - m_l,
            _ => return Err("invalid_config"),
        };
        if !diff.is_finite() || diff <= 0.0 {
            return Err("no_amplification_or_noop");
        }

        let var_c_over_n = v_c / n_c;
        let var_l_over_n = v_l / n_l;
        let se_diff = (var_c_over_n + var_l_over_n).sqrt();
        if !se_diff.is_finite() || se_diff <= 0.0 {
            return Err("no_amplification_or_noop");
        }

        let welch_t = diff / se_diff;
        let df_num = (var_c_over_n + var_l_over_n).powi(2);
        let df_den = (var_c_over_n.powi(2) / (n_c - 1.0)) + (var_l_over_n.powi(2) / (n_l - 1.0));
        let welch_df = if df_den > 0.0 {
            df_num / df_den
        } else {
            (n_c - 1.0).min(n_l - 1.0)
        };
        let p_value_upper_bound = conservative_two_tailed_p_upper_bound(welch_t, welch_df);
        if !p_value_upper_bound.is_finite() || p_value_upper_bound >= max_p_value {
            return Err("insufficient_statistical_separation");
        }

        let derived_threshold = (m_c + m_l) * 0.5;
        let (non_overlapping_margin, margin_ok) = match direction {
            "lesioned_gt_coupled" => {
                let margin = min_l - max_c;
                (
                    margin,
                    margin > 0.0 && max_c < derived_threshold && derived_threshold < min_l,
                )
            }
            "coupled_gt_lesioned" => {
                let margin = min_c - max_l;
                (
                    margin,
                    margin > 0.0 && max_l < derived_threshold && derived_threshold < min_c,
                )
            }
            _ => return Err("invalid_config"),
        };
        if require_margin && !margin_ok {
            return Err("non_overlapping_margin_violated");
        }

        let tau_status = if provenance == "hardware_attested" {
            AcalTauLabel::Confirmado
        } else {
            AcalTauLabel::Derivado
        };

        Ok(AblationEvalResult {
            welch_t,
            welch_df,
            p_value_upper_bound,
            non_overlapping_margin,
            derived_threshold,
            tau_status,
        })
    }

    #[test]
    fn acal_golden_vectors_conformance() {
        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../conformance/acal_vectors.v1.json");
        let raw = std::fs::read_to_string(&manifest_path)
            .expect("manifesto canônico cognition/conformance/acal_vectors.v1.json deve existir");
        let manifest: serde_json::Value =
            serde_json::from_str(&raw).expect("JSON válido em acal_vectors.v1.json");

        assert_eq!(manifest["schema_version"].as_u64(), Some(1));
        assert_eq!(manifest["domain"].as_str(), Some("acal_conformance"));
        assert_eq!(
            manifest["constants"]["acal_ipc_schema_version"].as_str(),
            Some(ACAL_IPC_SCHEMA_VERSION)
        );
        let min_baseline_seeds = manifest["constants"]["min_baseline_seeds"]
            .as_u64()
            .expect("min_baseline_seeds") as usize;
        assert_eq!(min_baseline_seeds, 20);
        assert_eq!(
            manifest["constants"]["canonical_baseline_seeds"].as_u64(),
            Some(32)
        );
        assert!(
            (manifest["constants"]["noise_threshold"]
                .as_f64()
                .expect("noise_threshold")
                - 0.177_479_194_022)
                .abs()
                < 1e-12
        );
        assert!(
            (manifest["constants"]["max_p_value"]
                .as_f64()
                .expect("max_p_value")
                - 0.05)
                .abs()
                < 1e-12
        );

        let vectors = manifest["vectors"]
            .as_array()
            .expect("array 'vectors' obrigatório");
        let mut tau_count = 0usize;
        let mut prov_count = 0usize;
        let mut cal_count = 0usize;
        let mut abl_count = 0usize;

        for vec in vectors {
            let id = vec["id"].as_str().expect("id do vetor");
            let kind = vec["kind"].as_str().expect("kind do vetor");
            let input = &vec["input"];
            let expected = &vec["expected_output"];

            match kind {
                "tau_label" => {
                    tau_count += 1;
                    let raw_label = input["raw_label"].as_str().expect("raw_label");
                    let serialized = serde_json::to_string(raw_label).expect("serializar string");
                    let parsed = serde_json::from_str::<AcalTauLabel>(&serialized);
                    if expected["valid"].as_bool() == Some(true) {
                        let label = parsed.unwrap_or_else(|e| {
                            panic!("{id}: rótulo τ válido '{raw_label}' rejeitado: {e}")
                        });
                        let expected_canonical = expected["canonical_label"]
                            .as_str()
                            .expect("canonical_label");
                        assert_eq!(label.as_str(), expected_canonical, "{id}: roundtrip τ");
                        let actual_hex: String = label
                            .as_str()
                            .as_bytes()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        assert_eq!(
                            actual_hex,
                            expected["utf8_hex"].as_str().expect("utf8_hex"),
                            "{id}: bytes UTF-8 NFC divergentes"
                        );
                    } else {
                        assert!(
                            parsed.is_err(),
                            "{id}: rótulo τ inválido '{raw_label}' deveria falhar fechado"
                        );
                    }
                }
                "provenance_tau_matrix" => {
                    prov_count += 1;
                    let schema_version = input["schema_version"].as_str().expect("schema_version");
                    let tau_str = input["tau_status"].as_str().expect("tau_status");
                    let tau_label: AcalTauLabel = serde_json::from_str(
                        &serde_json::to_string(tau_str).expect("serializar tau_status"),
                    )
                    .expect("tau_status canônico na matriz");
                    let provenance = match input["provenance"].as_str().expect("provenance") {
                        "in_memory_simulation" => AcalProvenance::InMemorySimulation,
                        "hardware_attested" => AcalProvenance::HardwareAttested {
                            attestation_digest: input["attestation_digest"]
                                .as_str()
                                .unwrap_or("")
                                .to_string(),
                        },
                        other => panic!("{id}: proveniência desconhecida '{other}'"),
                    };

                    let payload = sample_telemetry(schema_version, provenance.clone(), tau_label);
                    let payload_res = payload.validate();
                    let expected_valid = expected["valid"].as_bool().expect("expected.valid");

                    if expected_valid {
                        provenance
                            .validate_tau(tau_label)
                            .unwrap_or_else(|e| panic!("{id}: validate_tau deveria aceitar: {e}"));
                        payload_res.unwrap_or_else(|e| {
                            panic!("{id}: AcalTelemetryIpc::validate deveria aceitar: {e}")
                        });
                    } else {
                        let err = payload_res
                            .expect_err(&format!("{id}: caso negativo deveria falhar fechado"));
                        match expected["error_code"].as_str().expect("error_code") {
                            "invalid_provenance_tau" => {
                                assert!(
                                    matches!(err, AcalSchemaError::InvalidProvenanceTau { .. }),
                                    "{id}: erro inesperado {err:?}"
                                );
                                assert!(
                                    provenance.validate_tau(tau_label).is_err(),
                                    "{id}: validate_tau também deve falhar fechado"
                                );
                            }
                            "invalid_schema_version" => {
                                assert!(
                                    matches!(err, AcalSchemaError::InvalidSchemaVersion { .. }),
                                    "{id}: erro inesperado {err:?}"
                                );
                            }
                            other => panic!("{id}: error_code desconhecido '{other}'"),
                        }
                    }
                }
                "baseline_calibration_config" => {
                    cal_count += 1;
                    let res = validate_calibration_config_vector(input, min_baseline_seeds);
                    if expected["valid"].as_bool() == Some(true) {
                        res.unwrap_or_else(|e| panic!("{id}: config válida rejeitada: {e}"));
                    } else {
                        let err_code = res
                            .expect_err(&format!("{id}: config inválida deveria falhar fechado"));
                        assert_eq!(
                            err_code,
                            expected["error_code"].as_str().expect("error_code"),
                            "{id}: código de erro de calibração divergente"
                        );
                    }
                }
                "ablation_verdict" => {
                    abl_count += 1;
                    let res = evaluate_ablation_vector(input, min_baseline_seeds);
                    let expected_verdict = expected["verdict"].as_str().expect("verdict");
                    if expected_verdict == "accepted" {
                        let eval =
                            res.unwrap_or_else(|e| panic!("{id}: ablação válida rejeitada: {e}"));
                        assert_eq!(
                            eval.tau_status.as_str(),
                            expected["tau_status"].as_str().expect("tau_status"),
                            "{id}: tau_status divergente"
                        );
                        assert!(
                            (eval.welch_t - expected["welch_t_statistic"].as_f64().unwrap()).abs()
                                < 1e-9,
                            "{id}: welch_t divergente"
                        );
                        assert!(
                            (eval.welch_df - expected["welch_df"].as_f64().unwrap()).abs() < 1e-9,
                            "{id}: welch_df divergente"
                        );
                        assert!(
                            (eval.p_value_upper_bound
                                - expected["p_value_upper_bound"].as_f64().unwrap())
                            .abs()
                                < 1e-12,
                            "{id}: p_value_upper_bound divergente"
                        );
                        assert!(
                            (eval.non_overlapping_margin
                                - expected["non_overlapping_margin"].as_f64().unwrap())
                            .abs()
                                < 1e-9,
                            "{id}: non_overlapping_margin divergente"
                        );
                        assert!(
                            (eval.derived_threshold
                                - expected["derived_threshold"].as_f64().unwrap())
                            .abs()
                                < 1e-9,
                            "{id}: derived_threshold divergente"
                        );
                    } else {
                        let err_code = res.err().unwrap_or_else(|| {
                            panic!("{id}: ablação inválida deveria ser rejeitada fail-closed")
                        });
                        assert_eq!(
                            err_code,
                            expected["error_code"].as_str().expect("error_code"),
                            "{id}: error_code de ablação divergente"
                        );
                    }
                }
                other => panic!("{id}: categoria ACAL desconhecida '{other}'"),
            }
        }

        assert!(tau_count >= 10, "cobertura mínima de rótulos τ violada");
        assert!(
            prov_count >= 11,
            "cobertura mínima da matriz de proveniência violada"
        );
        assert!(cal_count >= 7, "cobertura mínima de calibração violada");
        assert!(
            abl_count >= 6,
            "cobertura mínima de vereditos de ablação violada"
        );
    }
}
