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

/// Contexto FIPS 204 canônico obrigatório para assinaturas ML-DSA-65 de telemetria ACAL.
pub const ACAL_TELEMETRY_FIPS204_CONTEXT: &[u8] = b"arkhe.acal.telemetry.v1";

/// Representação textual UTF-8 do contexto FIPS 204 canônico de telemetria ACAL.
pub const ACAL_TELEMETRY_FIPS204_CONTEXT_STR: &str = "arkhe.acal.telemetry.v1";

/// Política de verificação de contexto FIPS 204 para assinaturas ML-DSA-65 de telemetria ACAL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ContextPolicy {
    /// Modo estrito fail-closed: exige exclusivamente `b"arkhe.acal.telemetry.v1"` não vazio.
    #[default]
    Strict,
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

    /// Valida a compatibilidade epistemológica (`τ`) em conjunto com o modo de
    /// lesão controlada ACAL em modo estritamente fail-closed.
    ///
    /// Qualquer um dos 4 modos de lesão ativos (`metacognition`, `broadcast`,
    /// `attention_schema` ou `process_self_model`) bloqueia a autorização mesmo
    /// quando `validate_tau` é satisfeita.
    pub fn validate_tau_with_lesion(
        &self,
        tau_status: AcalTauLabel,
        lesion_mode: AcalLesionMode,
    ) -> Result<(), AcalSchemaError> {
        self.validate_tau(tau_status)?;
        if lesion_mode.is_lesioned() {
            return Err(AcalSchemaError::InvalidProvenanceTau {
                provenance: self.as_str().to_string(),
                tau_status: tau_status.as_str().to_string(),
                reason: format!(
                    "modo de lesão ACAL '{}' ativo bloqueia autorização fail-closed",
                    lesion_mode.as_str()
                ),
            });
        }
        Ok(())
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
    #[serde(rename = "INDETERMINADO")]
    Indeterminado,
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
            Self::Indeterminado => "INDETERMINADO",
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

    /// Retorna `true` quando qualquer um dos 4 modos de lesão controlada ACAL está ativo.
    pub const fn is_lesioned(self) -> bool {
        !matches!(self, Self::None)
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
    /// Assinatura ML-DSA-65 em hexadecimal (3309 bytes) obrigatória para `CONFIRMADO`.
    #[serde(default)]
    pub signature_mldsa65: Option<String>,
    /// Identificador da chave pública ML-DSA-65 registrada que assinou o envelope.
    #[serde(default)]
    pub signer_key_id: Option<String>,
    /// Nonce monotônico anti-replay obrigatório para `CONFIRMADO`.
    #[serde(default)]
    pub nonce: Option<u64>,
    /// Contexto FIPS 204 explícito (`"arkhe.acal.telemetry.v1"`).
    #[serde(default)]
    pub fips204_context: Option<String>,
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
    /// Serializa de forma determinística o payload canônico assinado por ML-DSA-65
    /// (todos os campos do envelope exceto `signature_mldsa65`).
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, AcalSchemaError> {
        #[derive(Serialize)]
        struct CanonicalAcalPayload<'a> {
            schema_version: &'a str,
            #[serde(flatten)]
            provenance: &'a AcalProvenance,
            tau_status: AcalTauLabel,
            modeling_scope: &'a str,
            observation: &'a AcalProcessObservationIpc,
            self_report: &'a AcalSelfReportIpc,
            broadcast_event: &'a AcalBroadcastEventIpc,
            focus_dwell_steps: u64,
            focus_transitions_tracked: u64,
            signer_key_id: Option<&'a str>,
            nonce: Option<u64>,
            fips204_context: Option<&'a str>,
        }

        let view = CanonicalAcalPayload {
            schema_version: &self.schema_version,
            provenance: &self.provenance,
            tau_status: self.tau_status,
            modeling_scope: &self.modeling_scope,
            observation: &self.observation,
            self_report: &self.self_report,
            broadcast_event: &self.broadcast_event,
            focus_dwell_steps: self.focus_dwell_steps,
            focus_transitions_tracked: self.focus_transitions_tracked,
            signer_key_id: self.signer_key_id.as_deref(),
            nonce: self.nonce,
            fips204_context: self.fips204_context.as_deref(),
        };

        let mut out = b"ARKHE:ACAL:TELEMETRY:SIGN:v1\0".to_vec();
        let body = serde_json::to_vec(&view).map_err(|e| {
            AcalSchemaError::MalformedField(format!("falha ao serializar payload canônico: {e}"))
        })?;
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Assina este envelope com ML-DSA-65 sob o contexto FIPS 204 canônico
    /// (`b"arkhe.acal.telemetry.v1"`) e nonce anti-replay monotônico (> 0).
    pub fn sign_mldsa65(
        &mut self,
        signer_key_id: impl Into<String>,
        nonce: u64,
        secret_key: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<(), AcalSchemaError> {
        let key_id = signer_key_id.into();
        if key_id.trim().is_empty() {
            return Err(AcalSchemaError::InvalidAttestationSignature(
                "signer_key_id não pode estar vazio".into(),
            ));
        }
        if nonce == 0 {
            return Err(AcalSchemaError::InvalidAttestationSignature(
                "nonce anti-replay deve ser maior que zero".into(),
            ));
        }
        self.signer_key_id = Some(key_id);
        self.nonce = Some(nonce);
        self.fips204_context = Some(ACAL_TELEMETRY_FIPS204_CONTEXT_STR.to_string());
        self.signature_mldsa65 = None;

        let msg = self.canonical_signing_bytes()?;
        let sig = secret_key
            .sign_deterministic(&msg, ACAL_TELEMETRY_FIPS204_CONTEXT)
            .map_err(|e| AcalSchemaError::InvalidAttestationSignature(e.to_string()))?;
        self.signature_mldsa65 = Some(hex::encode(sig));
        Ok(())
    }

    /// Verifica criptograficamente a assinatura ML-DSA-65 via `arkhe-pqc-core`
    /// sob `ContextPolicy::Strict` (contexto FIPS 204 `b"arkhe.acal.telemetry.v1"` não vazio).
    pub fn verify_mldsa65(
        &self,
        public_key: &[u8],
        policy: ContextPolicy,
    ) -> Result<(), AcalSchemaError> {
        let ContextPolicy::Strict = policy;
        let signer_key_id = self
            .signer_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AcalSchemaError::InvalidAttestationSignature(
                    "signer_key_id ausente ou vazio".into(),
                )
            })?;
        let _ = signer_key_id;
        let nonce = self.nonce.filter(|&n| n > 0).ok_or_else(|| {
            AcalSchemaError::InvalidAttestationSignature(
                "nonce anti-replay ausente ou igual a zero".into(),
            )
        })?;
        let _ = nonce;
        let ctx = self.fips204_context.as_deref().ok_or_else(|| {
            AcalSchemaError::InvalidAttestationSignature("fips204_context ausente".into())
        })?;
        if ctx.as_bytes() != ACAL_TELEMETRY_FIPS204_CONTEXT {
            return Err(AcalSchemaError::InvalidAttestationSignature(format!(
                "fips204_context inválido: esperado '{ACAL_TELEMETRY_FIPS204_CONTEXT_STR}', observado '{ctx}'"
            )));
        }
        let sig_hex = self
            .signature_mldsa65
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AcalSchemaError::InvalidAttestationSignature("signature_mldsa65 ausente".into())
            })?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| {
            AcalSchemaError::InvalidAttestationSignature(format!(
                "signature_mldsa65 hexadecimal inválida: {e}"
            ))
        })?;
        let msg = self.canonical_signing_bytes()?;
        arkhe_pqc_core::verify_ml_dsa_65(
            public_key,
            &msg,
            &sig_bytes,
            ACAL_TELEMETRY_FIPS204_CONTEXT,
        )
        .map_err(|e| AcalSchemaError::InvalidAttestationSignature(e.to_string()))
    }

    /// Valida os campos estruturais do payload IPC ACAL em modo fail-closed
    /// (versão do esquema, proveniência, escopo, transições e limites numéricos).
    pub fn validate_structure(&self) -> Result<(), AcalSchemaError> {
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

    /// Valida todos os campos do payload IPC ACAL em modo fail-closed antes de
    /// qualquer mutação de estado no runtime Rust.
    ///
    /// Para `AcalTauLabel::Confirmado`, exige presença e formato válidos de
    /// `signer_key_id`, `nonce` (> 0), `fips204_context` (`"arkhe.acal.telemetry.v1"`)
    /// e `signature_mldsa65` (3309 bytes em hexadecimal).
    pub fn validate(&self) -> Result<(), AcalSchemaError> {
        self.validate_structure()?;
        if self.tau_status == AcalTauLabel::Confirmado {
            if self
                .signer_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err(AcalSchemaError::InvalidAttestationSignature(
                    "CONFIRMADO exige signer_key_id não vazio".into(),
                ));
            }
            if self.nonce.filter(|&n| n > 0).is_none() {
                return Err(AcalSchemaError::InvalidAttestationSignature(
                    "CONFIRMADO exige nonce anti-replay > 0".into(),
                ));
            }
            match self.fips204_context.as_deref() {
                Some(ctx) if ctx.as_bytes() == ACAL_TELEMETRY_FIPS204_CONTEXT => {}
                Some(ctx) => {
                    return Err(AcalSchemaError::InvalidAttestationSignature(format!(
                        "CONFIRMADO exige fips204_context '{ACAL_TELEMETRY_FIPS204_CONTEXT_STR}', observado '{ctx}'"
                    )));
                }
                None => {
                    return Err(AcalSchemaError::InvalidAttestationSignature(
                        "CONFIRMADO exige fips204_context explícito".into(),
                    ));
                }
            }
            let sig_hex = self
                .signature_mldsa65
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AcalSchemaError::InvalidAttestationSignature(
                        "CONFIRMADO exige signature_mldsa65 não vazia".into(),
                    )
                })?;
            let sig_bytes = hex::decode(sig_hex).map_err(|e| {
                AcalSchemaError::InvalidAttestationSignature(format!(
                    "signature_mldsa65 hexadecimal inválida: {e}"
                ))
            })?;
            if sig_bytes.len() != arkhe_pqc_core::ML_DSA_65_SIG_LEN {
                return Err(AcalSchemaError::InvalidAttestationSignature(format!(
                    "comprimento inválido de signature_mldsa65: esperado {}, observado {}",
                    arkhe_pqc_core::ML_DSA_65_SIG_LEN,
                    sig_bytes.len()
                )));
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
    #[error("assinatura ML-DSA-65 de atestação ACAL inválida: {0}")]
    InvalidAttestationSignature(String),
    #[error("replay de telemetria ACAL detectado para signer '{signer_key_id}': nonce {nonce} <= último nonce {last_nonce}")]
    ReplayDetected {
        signer_key_id: String,
        nonce: u64,
        last_nonce: u64,
    },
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
            signature_mldsa65: None,
            signer_key_id: None,
            nonce: None,
            fips204_context: None,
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
        let mut hw = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: att_digest.clone(),
                afir_receipt_digest: Some(afir_digest.clone()),
                mmr_leaf_digest: Some(mmr_digest.clone()),
            },
            AcalTauLabel::Confirmado,
        );
        // Sem assinatura ML-DSA-65 ou nonce, CONFIRMADO deve falhar fechado.
        assert!(matches!(
            hw.validate(),
            Err(AcalSchemaError::InvalidAttestationSignature(_))
        ));

        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        hw.sign_mldsa65("hw-tee-signer-1", 1, &sk)
            .expect("assinatura ML-DSA-65 deve suceder");
        hw.validate()
            .expect("hardware_attested com vínculos criptográficos assinado com ML-DSA-65 + CONFIRMADO deve ser válido");
        hw.verify_mldsa65(&pk.to_bytes(), ContextPolicy::Strict)
            .expect("verificação ML-DSA-65 sob ContextPolicy::Strict deve suceder");

        // Contexto FIPS 204 vazio ou divergente deve falhar fechado.
        let mut bad_ctx = hw.clone();
        bad_ctx.fips204_context = Some(String::new());
        assert!(matches!(
            bad_ctx.verify_mldsa65(&pk.to_bytes(), ContextPolicy::Strict),
            Err(AcalSchemaError::InvalidAttestationSignature(_))
        ));

        let hw_json = serde_json::to_string(&hw).expect("serialização JSON hw");
        assert!(hw_json.contains("\"provenance\":\"hardware_attested\""));
        assert!(hw_json.contains(&att_digest));
        assert!(hw_json.contains(&afir_digest));
        assert!(hw_json.contains(&mmr_digest));
        assert!(hw_json.contains("\"fips204_context\":\"arkhe.acal.telemetry.v1\""));
        let hw_decoded: AcalTelemetryIpc =
            serde_json::from_str(&hw_json).expect("desserialização JSON hw");
        assert_eq!(hw_decoded, hw);
    }

    #[test]
    fn conformance_acal_vectors_v1_matches_tau_and_seed_contracts() {
        let vectors_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../conformance/acal_vectors.v1.json");
        let raw = std::fs::read_to_string(&vectors_path)
            .expect("ler manifesto canônico acal_vectors.v1.json");
        let suite: serde_json::Value =
            serde_json::from_str(&raw).expect("parsear JSON de acal_vectors.v1.json");

        assert_eq!(
            suite["schema_version"].as_str(),
            Some("arkhe.cognition.acal_tau.v1")
        );
        assert_eq!(
            suite["constants"]["ipc_schema_version"].as_str(),
            Some(ACAL_IPC_SCHEMA_VERSION)
        );
        let min_seeds = suite["constants"]["min_baseline_seeds"]
            .as_u64()
            .expect("min_baseline_seeds inteiro");
        assert_eq!(min_seeds, 20);
        assert_eq!(
            suite["constants"]["canonical_baseline_seeds"].as_u64(),
            Some(32)
        );

        let tau_vectors = suite["tau_provenance_vectors"]
            .as_array()
            .expect("tau_provenance_vectors presente");
        assert!(
            tau_vectors.len() >= 13,
            "cobertura mínima de vetores τ/proveniência"
        );

        let (_pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        let canonical_att_digest = format!("sha256:{}", "ab".repeat(32));
        let canonical_afir_digest = format!("blake3:{}", "cd".repeat(32));
        let canonical_mmr_digest = format!("blake3:{}", "ef".repeat(32));

        for vec_entry in tau_vectors {
            let name = vec_entry["name"].as_str().expect("nome do vetor");
            let expected_valid = vec_entry["expected_valid"]
                .as_bool()
                .expect("expected_valid booleano");
            let tau_status: AcalTauLabel = serde_json::from_value(vec_entry["tau_status"].clone())
                .unwrap_or_else(|e| panic!("tau_status inválido no vetor {name}: {e}"));
            let provenance = match vec_entry["provenance"].as_str().expect("provenance string") {
                "in_memory_simulation" => AcalProvenance::InMemorySimulation,
                "hardware_attested" => {
                    let raw_digest = vec_entry["attestation_digest"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    if raw_digest.trim().is_empty() {
                        AcalProvenance::HardwareAttested {
                            attestation_digest: raw_digest,
                            afir_receipt_digest: None,
                            mmr_leaf_digest: None,
                        }
                    } else {
                        AcalProvenance::HardwareAttested {
                            attestation_digest: canonical_att_digest.clone(),
                            afir_receipt_digest: Some(canonical_afir_digest.clone()),
                            mmr_leaf_digest: Some(canonical_mmr_digest.clone()),
                        }
                    }
                }
                other => panic!("proveniência desconhecida no vetor {name}: {other}"),
            };

            let direct = provenance.validate_tau(tau_status);
            let mut envelope = sample_telemetry(ACAL_IPC_SCHEMA_VERSION, provenance, tau_status);
            if expected_valid && tau_status == AcalTauLabel::Confirmado {
                envelope
                    .sign_mldsa65("hw-tee-signer-1", 1, &sk)
                    .expect("assinatura ML-DSA-65 de vetor CONFIRMADO válido");
            }
            let full = envelope.validate();

            if expected_valid {
                direct.unwrap_or_else(|e| panic!("vetor {name} deveria ser válido: {e}"));
                full.unwrap_or_else(|e| panic!("envelope {name} deveria ser válido: {e}"));
            } else {
                assert!(
                    matches!(direct, Err(AcalSchemaError::InvalidProvenanceTau { .. })),
                    "vetor {name} deveria falhar fechado em validate_tau, obtido {direct:?}"
                );
                assert!(
                    matches!(full, Err(AcalSchemaError::InvalidProvenanceTau { .. })),
                    "envelope {name} deveria falhar fechado em validate(), obtido {full:?}"
                );
            }
        }

        let schema_vectors = suite["schema_version_vectors"]
            .as_array()
            .expect("schema_version_vectors presente");
        assert!(schema_vectors.len() >= 2);
        for vec_entry in schema_vectors {
            let name = vec_entry["name"].as_str().expect("nome do vetor");
            let schema_ver = vec_entry["schema_version"]
                .as_str()
                .expect("schema_version string");
            let expected_valid = vec_entry["expected_valid"]
                .as_bool()
                .expect("expected_valid booleano");
            let payload = sample_telemetry(
                schema_ver,
                AcalProvenance::InMemorySimulation,
                AcalTauLabel::Derivado,
            );
            assert_eq!(
                payload.validate().is_ok(),
                expected_valid,
                "divergência de esquema no vetor {name}"
            );
        }

        let seed_vectors = suite["seed_gate_vectors"]
            .as_array()
            .expect("seed_gate_vectors presente");
        assert!(seed_vectors.len() >= 5);
        for vec_entry in seed_vectors {
            let name = vec_entry["name"].as_str().expect("nome do vetor");
            let seed_count = vec_entry["seed_count"]
                .as_u64()
                .expect("seed_count inteiro");
            let expected_sufficient = vec_entry["expected_sufficient"]
                .as_bool()
                .expect("expected_sufficient booleano");
            assert_eq!(
                seed_count >= min_seeds,
                expected_sufficient,
                "divergência no gate de seeds no vetor {name}"
            );
        }
    }

    #[derive(Debug, Deserialize)]
    struct LeanAcalVectorFile {
        schema_version: String,
        source: String,
        vector_count: usize,
        vectors: Vec<LeanAcalVector>,
    }

    #[derive(Debug, Deserialize)]
    struct LeanAcalVector {
        name: String,
        provenance: String,
        attestation_digest: Option<String>,
        tau_status: AcalTauLabel,
        lesion_mode: AcalLesionMode,
        expected_tau_ok: bool,
        expected_tau_verdict: String,
        expected_coupling_ok: bool,
        expected_coupling_verdict: String,
    }

    #[test]
    fn validates_all_lean_acal_epistemic_vectors() {
        let raw = include_str!("../../conformance/acal_epistemic_vectors.v1.json");
        let parsed: LeanAcalVectorFile =
            serde_json::from_str(raw).expect("vetores ACAL canônicos gerados por Lean inválidos");

        assert_eq!(parsed.schema_version, "arkhe-acal-epistemic-vectors-v1");
        assert_eq!(parsed.source, "lean-llm-agi/AcalEpistemic.lean");
        assert_eq!(parsed.vector_count, parsed.vectors.len());
        assert_eq!(
            parsed.vectors.len(),
            100,
            "matriz canônica deve cobrir 4 casos de proveniência x 5 rótulos τ x 5 modos de lesão"
        );

        let mut saw_in_memory_confirmado_rejected = false;
        let mut saw_empty_digest_rejected = false;
        let mut saw_whitespace_digest_rejected = false;
        let mut saw_lesion_rejections = [false; 4];

        let (_pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x77u8; 32]);
        let canonical_att_digest = format!("sha256:{}", "ab".repeat(32));
        let canonical_afir_digest = format!("blake3:{}", "cd".repeat(32));
        let canonical_mmr_digest = format!("blake3:{}", "ef".repeat(32));

        for vec in &parsed.vectors {
            let provenance = match vec.provenance.as_str() {
                "in_memory_simulation" => AcalProvenance::InMemorySimulation,
                "hardware_attested" => {
                    let raw_digest = vec.attestation_digest.clone().unwrap_or_default();
                    if raw_digest.trim().is_empty() {
                        AcalProvenance::HardwareAttested {
                            attestation_digest: raw_digest,
                            afir_receipt_digest: None,
                            mmr_leaf_digest: None,
                        }
                    } else {
                        AcalProvenance::HardwareAttested {
                            attestation_digest: canonical_att_digest.clone(),
                            afir_receipt_digest: Some(canonical_afir_digest.clone()),
                            mmr_leaf_digest: Some(canonical_mmr_digest.clone()),
                        }
                    }
                }
                other => panic!(
                    "proveniência desconhecida no vetor '{}': {}",
                    vec.name, other
                ),
            };

            let tau_res = provenance.validate_tau(vec.tau_status);
            assert_eq!(
                tau_res.is_ok(),
                vec.expected_tau_ok,
                "divergência validate_tau no vetor '{}' (veredito Lean: {})",
                vec.name,
                vec.expected_tau_verdict
            );

            let coupling_res = provenance.validate_tau_with_lesion(vec.tau_status, vec.lesion_mode);
            assert_eq!(
                coupling_res.is_ok(),
                vec.expected_coupling_ok,
                "divergência validate_tau_with_lesion no vetor '{}' (veredito Lean: {})",
                vec.name,
                vec.expected_coupling_verdict
            );

            // Também valida coerência com o envelope completo AcalTelemetryIpc::validate.
            let mut payload =
                sample_telemetry(ACAL_IPC_SCHEMA_VERSION, provenance.clone(), vec.tau_status);
            if vec.expected_tau_ok && vec.tau_status == AcalTauLabel::Confirmado {
                assert!(
                    matches!(
                        payload.validate(),
                        Err(AcalSchemaError::InvalidAttestationSignature(_))
                    ),
                    "CONFIRMADO sem assinatura ML-DSA-65 deve falhar fechado no vetor '{}'",
                    vec.name
                );
                payload
                    .sign_mldsa65("lean-vector-signer", 1, &sk)
                    .expect("assinatura ML-DSA-65 de vetor Lean deve suceder");
            }
            assert_eq!(
                payload.validate().is_ok(),
                vec.expected_tau_ok,
                "divergência AcalTelemetryIpc::validate no vetor '{}'",
                vec.name
            );

            // Rastreamento explícito dos casos de fronteira obrigatórios.
            if matches!(provenance, AcalProvenance::InMemorySimulation)
                && vec.tau_status == AcalTauLabel::Confirmado
            {
                assert!(!vec.expected_tau_ok);
                assert!(!vec.expected_coupling_ok);
                assert!(tau_res.is_err());
                saw_in_memory_confirmado_rejected = true;
            }
            if let AcalProvenance::HardwareAttested {
                ref attestation_digest,
                ..
            } = provenance
            {
                if attestation_digest.is_empty() {
                    assert!(!vec.expected_tau_ok);
                    assert!(!vec.expected_coupling_ok);
                    assert!(tau_res.is_err());
                    saw_empty_digest_rejected = true;
                } else if attestation_digest.trim().is_empty() {
                    assert!(!vec.expected_tau_ok);
                    assert!(!vec.expected_coupling_ok);
                    assert!(tau_res.is_err());
                    saw_whitespace_digest_rejected = true;
                }
            }
            if vec.lesion_mode.is_lesioned() {
                assert!(
                    !vec.expected_coupling_ok,
                    "lesão '{}' deve bloquear acoplamento no vetor '{}'",
                    vec.lesion_mode.as_str(),
                    vec.name
                );
                assert!(coupling_res.is_err());
                match vec.lesion_mode {
                    AcalLesionMode::Metacognition => saw_lesion_rejections[0] = true,
                    AcalLesionMode::Broadcast => saw_lesion_rejections[1] = true,
                    AcalLesionMode::AttentionSchema => saw_lesion_rejections[2] = true,
                    AcalLesionMode::ProcessSelfModel => saw_lesion_rejections[3] = true,
                    AcalLesionMode::None => unreachable!(),
                }
            }
        }

        assert!(saw_in_memory_confirmado_rejected);
        assert!(saw_empty_digest_rejected);
        assert!(saw_whitespace_digest_rejected);
        assert!(
            saw_lesion_rejections.iter().all(|&seen| seen),
            "todos os 4 modos de lesão ACAL devem ser cobertos e rejeitados"
        );
    }
}
