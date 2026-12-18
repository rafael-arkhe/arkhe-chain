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

/// Valida e decodifica um digest criptográfico canônico de 32 bytes (64 dígitos hex),
/// aceitando prefixo opcional `blake3:` ou `sha256:` e rejeitando digest nulo (`0x00..00`).
pub fn parse_acal_digest_hex(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("digest ACAL vazio");
    }
    let hex_part = trimmed
        .strip_prefix("blake3:")
        .or_else(|| trimmed.strip_prefix("sha256:"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 {
        return Err("digest ACAL deve conter exatamente 32 bytes (64 caracteres hex)");
    }
    let bytes = hex_part.as_bytes();
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi =
            decode_hex_nibble(bytes[idx * 2]).ok_or("digest ACAL contém caractere hex inválido")?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])
            .ok_or("digest ACAL contém caractere hex inválido")?;
        *dst = (hi << 4) | lo;
    }
    if out.iter().all(|&b| b == 0) {
        return Err("digest ACAL não pode ser todo zeros");
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Proveniência estrutural obrigatória da telemetria ACAL no envelope `acal-ipc/v2`.
///
/// Separa em tempo de compilação telemetria simulada em memória (restrita a
/// `DERIVADO | HIPÓTESE`) de medições atestadas por hardware (obrigatórias
/// para `CONFIRMADO` com vínculo criptográfico AFiR ML-DSA-65 e folha MMR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provenance", rename_all = "snake_case")]
pub enum AcalProvenance {
    /// Telemetria produzida por simulação determinística em memória.
    /// Nunca pode carregar `AcalTauLabel::Confirmado`.
    InMemorySimulation,
    /// Telemetria respaldada por atestação criptográfica de hardware.
    /// Obrigatória para emitir `AcalTauLabel::Confirmado`, exigindo digest TEE/hardware
    /// de 32 bytes não-zero e vínculos criptográficos `afir_receipt_digest` e `mmr_leaf_digest`.
    HardwareAttested {
        #[serde(default)]
        attestation_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        afir_receipt_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mmr_leaf_digest: Option<String>,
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
            Self::HardwareAttested {
                attestation_digest,
                afir_receipt_digest,
                mmr_leaf_digest,
            } => {
                if let Err(reason) = parse_acal_digest_hex(attestation_digest) {
                    return Err(AcalSchemaError::InvalidProvenanceTau {
                        provenance: self.as_str().to_string(),
                        tau_status: tau_status.as_str().to_string(),
                        reason: format!(
                            "proveniência hardware_attested exige attestation_digest válido: {reason}"
                        ),
                    });
                }
                if let Some(ref afir_digest) = afir_receipt_digest {
                    if let Err(reason) = parse_acal_digest_hex(afir_digest) {
                        return Err(AcalSchemaError::InvalidProvenanceTau {
                            provenance: self.as_str().to_string(),
                            tau_status: tau_status.as_str().to_string(),
                            reason: format!("afir_receipt_digest inválido: {reason}"),
                        });
                    }
                }
                if let Some(ref mmr_digest) = mmr_leaf_digest {
                    if let Err(reason) = parse_acal_digest_hex(mmr_digest) {
                        return Err(AcalSchemaError::InvalidProvenanceTau {
                            provenance: self.as_str().to_string(),
                            tau_status: tau_status.as_str().to_string(),
                            reason: format!("mmr_leaf_digest inválido: {reason}"),
                        });
                    }
                }
                if tau_status == AcalTauLabel::Confirmado {
                    if afir_receipt_digest.is_none() {
                        return Err(AcalSchemaError::InvalidProvenanceTau {
                            provenance: self.as_str().to_string(),
                            tau_status: tau_status.as_str().to_string(),
                            reason: "CONFIRMADO exige afir_receipt_digest vinculado a recibo AFiR ML-DSA-65"
                                .into(),
                        });
                    }
                    if mmr_leaf_digest.is_none() {
                        return Err(AcalSchemaError::InvalidProvenanceTau {
                            provenance: self.as_str().to_string(),
                            tau_status: tau_status.as_str().to_string(),
                            reason:
                                "CONFIRMADO exige mmr_leaf_digest vinculado à folha canônica MMR"
                                    .into(),
                        });
                    }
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
                afir_receipt_digest: None,
                mmr_leaf_digest: None,
            },
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            empty_digest_confirmado.validate(),
            Err(AcalSchemaError::InvalidProvenanceTau { .. })
        ));

        let shallow_digest_confirmado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: "sha256:abcdef0123456789".into(),
                afir_receipt_digest: None,
                mmr_leaf_digest: None,
            },
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            shallow_digest_confirmado.validate(),
            Err(AcalSchemaError::InvalidProvenanceTau { .. })
        ));

        let unbound_confirmado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: format!("blake3:{}", "a".repeat(64)),
                afir_receipt_digest: None,
                mmr_leaf_digest: None,
            },
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            unbound_confirmado.validate(),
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

        let att_digest = format!("blake3:{}", "a".repeat(64));
        let afir_digest = format!("blake3:{}", "b".repeat(64));
        let mmr_digest = format!("blake3:{}", "c".repeat(64));
        let hw = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: att_digest.clone(),
                afir_receipt_digest: Some(afir_digest.clone()),
                mmr_leaf_digest: Some(mmr_digest.clone()),
            },
            AcalTauLabel::Confirmado,
        );
        hw.validate()
            .expect("hardware_attested com vínculos criptográficos + CONFIRMADO deve ser válido");
        let hw_json = serde_json::to_string(&hw).expect("serialização JSON hw");
        assert!(hw_json.contains("\"provenance\":\"hardware_attested\""));
        assert!(hw_json.contains(&att_digest));
        assert!(hw_json.contains(&afir_digest));
        assert!(hw_json.contains(&mmr_digest));
        let hw_decoded: AcalTelemetryIpc =
            serde_json::from_str(&hw_json).expect("desserialização JSON hw");
        assert_eq!(hw_decoded, hw);
    }
}
