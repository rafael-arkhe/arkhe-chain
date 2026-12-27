//! Esquema IPC JSON cross-language e trait adaptador ablatável do protocolo ACAL.
//!
//! Define exclusivamente o contrato de interface entre `cognition/arkhe-runtime`
//! (Python) e `orchestration/arkhe-runtime` (Rust) para rastreamento de Attention
//! Schema (AST) e acoplamento GWT+HOT, preservando o `ContainmentGate` como único
//! portão de autorização e mantendo disciplina epistemológica explícita (`τ`).

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Versão canônica do esquema IPC JSON para telemetria ACAL entre Python e Rust.
pub const ACAL_IPC_SCHEMA_VERSION: &str = "acal-ipc/v2";

/// Allowlist fechada de chaves permitidas no objeto JSON raiz de [`AcalTelemetryIpc`],
/// contornando a restrição do `serde` entre `#[serde(flatten)]` e `#[serde(deny_unknown_fields)]`.
pub const ACAL_TELEMETRY_IPC_ALLOWED_KEYS: &[&str] = &[
    "schema_version",
    "provenance",
    "attestation_digest",
    "tau_status",
    "modeling_scope",
    "observation",
    "self_report",
    "broadcast_event",
    "focus_dwell_steps",
    "focus_transitions_tracked",
    "signature_mldsa65",
    "signer_key_id",
    "nonce",
    "fips204_context",
];

/// Valida a allowlist fechada de chaves do objeto JSON raiz de [`AcalTelemetryIpc`].
pub fn validate_acal_telemetry_ipc_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), AcalSchemaError> {
    for key in obj.keys() {
        if !ACAL_TELEMETRY_IPC_ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(AcalSchemaError::MalformedField(format!(
                "campo desconhecido em AcalTelemetryIpc (F0.1 fail-closed): '{key}'"
            )));
        }
    }
    if obj.contains_key("attestation_digest")
        && obj.get("provenance").and_then(serde_json::Value::as_str) != Some("hardware_attested")
    {
        return Err(AcalSchemaError::MalformedField(
            "attestation_digest só é permitido quando provenance == 'hardware_attested'".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum F01DuplicateKeyKind {
    Exact,
    NfcCollision,
}

struct StrictF01JsonKeyGuard<'a>(&'a mut Option<F01DuplicateKeyKind>);

impl<'de> DeserializeSeed<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valor JSON F0.1 válido sem chaves duplicadas ou colisões NFC")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _v: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictF01JsonKeyGuard(self.0))?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen_raw = HashSet::new();
        let mut seen_nfc = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen_raw.insert(key.clone()) {
                *self.0 = Some(F01DuplicateKeyKind::Exact);
                return Err(de::Error::custom("chave JSON duplicada (violação F0.1)"));
            }
            let nfc_key: String = key.nfc().collect();
            if !seen_nfc.insert(nfc_key) {
                *self.0 = Some(F01DuplicateKeyKind::NfcCollision);
                return Err(de::Error::custom(
                    "colisão de chave JSON após normalização Unicode NFC (violação F0.1)",
                ));
            }
            map.next_value_seed(StrictF01JsonKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Valida um slice JSON sob disciplina estrita F0.1 (UTF-8 válido, sem chaves duplicadas
/// exatas ou colisões após normalização Unicode NFC em qualquer profundidade, e sem
/// bytes excedentes após o valor raiz).
pub(crate) fn scan_strict_f01_json_slice(bytes: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "payload JSON não é UTF-8 válido (violação F0.1)".to_string())?;
    let mut duplicate = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let scan = StrictF01JsonKeyGuard(&mut duplicate).deserialize(&mut deserializer);
    if let Some(kind) = duplicate {
        return Err(match kind {
            F01DuplicateKeyKind::Exact => "chave JSON duplicada no payload IPC (violação F0.1)",
            F01DuplicateKeyKind::NfcCollision => {
                "colisão de chave JSON após normalização NFC no payload IPC (violação F0.1)"
            }
        }
        .to_string());
    }
    scan.map_err(|e| format!("JSON malformado (F0.1): {e}"))?;
    deserializer
        .end()
        .map_err(|e| format!("bytes excedentes após valor JSON raiz (F0.1): {e}"))?;
    Ok(text)
}

/// Referência estruturada e validada de atestação criptográfica de hardware
/// contendo um digest de 32 bytes (64 caracteres hexadecimais) garantidamente não-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalAttestationRef {
    pub digest: [u8; 32],
}

impl AcalAttestationRef {
    /// Constrói uma referência de atestação a partir de 32 bytes brutos, rejeitando digest zerado.
    pub fn from_digest(digest: [u8; 32]) -> Result<Self, AcalSchemaError> {
        if digest == [0u8; 32] {
            return Err(AcalSchemaError::MalformedField(
                "attestation_digest não pode ser composto apenas por zeros".into(),
            ));
        }
        Ok(Self { digest })
    }

    /// Faz o parse estrito de um digest hexadecimal de 32 bytes (64 caracteres hex),
    /// aceitando opcionalmente os prefixos canônicos `0x`, `sha256:` ou `blake3:`.
    /// Falha fechado para entradas vazias, não-hex, tamanho inválido ou totalmente zeradas.
    pub fn parse_hex(raw: &str) -> Result<Self, AcalSchemaError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AcalSchemaError::MalformedField(
                "attestation_digest não pode estar vazio".into(),
            ));
        }
        let hex_part = trimmed
            .strip_prefix("sha256:")
            .or_else(|| trimmed.strip_prefix("blake3:"))
            .or_else(|| trimmed.strip_prefix("0x"))
            .unwrap_or(trimmed);
        if hex_part.len() != 64 {
            return Err(AcalSchemaError::MalformedField(format!(
                "attestation_digest deve conter exatamente 64 caracteres hexadecimais (32 bytes), recebido {}",
                hex_part.len()
            )));
        }
        let mut digest = [0u8; 32];
        let bytes = hex_part.as_bytes();
        for i in 0..32 {
            let hi = decode_hex_nibble(bytes[i * 2]).ok_or_else(|| {
                AcalSchemaError::MalformedField(
                    "attestation_digest contém caractere não hexadecimal".into(),
                )
            })?;
            let lo = decode_hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
                AcalSchemaError::MalformedField(
                    "attestation_digest contém caractere não hexadecimal".into(),
                )
            })?;
            digest[i] = (hi << 4) | lo;
        }
        Self::from_digest(digest)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in &self.digest {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Status epistemológico `τ` canônico para simulação determinística em memória.
pub const ACAL_TAU_STATUS_IN_MEMORY: &str = "DerivadoSimulacaoEmMemoria";

/// Status epistemológico `τ` canônico para execução observada em runtime HTTP
/// sem atestação criptográfica de hardware (TEE/SGX).
pub const ACAL_TAU_STATUS_RUNTIME_UNATTESTED: &str = "RuntimeObservadoNaoAtestado";

/// Status epistemológico `τ` canônico para medição respaldada por atestação de hardware.
pub const ACAL_TAU_STATUS_HARDWARE_ATTESTED: &str = "ConfirmadoHardwareAtestado";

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
/// `DERIVADO | HIPÓTESE`), telemetria observada em runtime HTTP real sem atestação
/// TEE/SGX (`RuntimeObservadoNaoAtestado`, restrita a `DERIVADO | REPORTADO | HIPÓTESE`),
/// e medições atestadas por hardware (obrigatórias para `CONFIRMADO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provenance", rename_all = "snake_case")]
pub enum AcalProvenance {
    /// Telemetria produzida por simulação determinística em memória.
    /// Nunca pode carregar `AcalTauLabel::Confirmado`.
    InMemorySimulation,
    /// Telemetria observada via runtime HTTP real (`arkhe-runtime` em loopback),
    /// distinta de simulação em memória, mas sem atestação criptográfica TEE/SGX.
    /// Nunca pode promover a `AcalTauLabel::Confirmado` sem atestação de hardware.
    RuntimeHttpObserved,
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
            Self::RuntimeHttpObserved => "runtime_http_observed",
            Self::HardwareAttested { .. } => "hardware_attested",
        }
    }

    /// Extrai e valida a referência estruturada [`AcalAttestationRef`] quando a
    /// proveniência é `HardwareAttested`.
    pub fn attestation_ref(&self) -> Result<Option<AcalAttestationRef>, AcalSchemaError> {
        match self {
            Self::InMemorySimulation | Self::RuntimeHttpObserved => Ok(None),
            Self::HardwareAttested { attestation_digest } => {
                AcalAttestationRef::parse_hex(attestation_digest).map(Some)
            }
        }
    }

    /// Converte a proveniência para os campos canônicos `(provenance_tag, has_attestation_digest)`
    /// da fronteira Lean 4 / WASM (`AcalEpistemic.validateAcalTauC`).
    /// Variantes fora da tabela canônica Lean 4 (`RuntimeHttpObserved`) retornam `(u8::MAX, 0)`
    /// para falhar fechado com `CODE_ERR_ACAL_INVALID_PROVENANCE` na fronteira WASM.
    pub fn to_abi_tags(&self) -> (u8, u8) {
        match self {
            Self::InMemorySimulation => (0, 0),
            Self::RuntimeHttpObserved => (u8::MAX, 0),
            Self::HardwareAttested { attestation_digest } => (
                1,
                u8::from(AcalAttestationRef::parse_hex(attestation_digest).is_ok()),
            ),
        }
    }

    /// Retorna o status epistemológico `τ` canônico que separa explicitamente
    /// simulação em memória (`DerivadoSimulacaoEmMemoria`) de runtime HTTP
    /// observado sem atestação de hardware (`RuntimeObservadoNaoAtestado`).
    pub const fn canonical_tau_status(&self) -> &'static str {
        match self {
            Self::InMemorySimulation => ACAL_TAU_STATUS_IN_MEMORY,
            Self::RuntimeHttpObserved => ACAL_TAU_STATUS_RUNTIME_UNATTESTED,
            Self::HardwareAttested { .. } => ACAL_TAU_STATUS_HARDWARE_ATTESTED,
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
            Self::RuntimeHttpObserved => match tau_status {
                AcalTauLabel::Derivado | AcalTauLabel::Reportado | AcalTauLabel::Hipotese => Ok(()),
                other => Err(AcalSchemaError::InvalidProvenanceTau {
                    provenance: self.as_str().to_string(),
                    tau_status: other.as_str().to_string(),
                    reason: "runtime HTTP observado sem atestação TEE/hardware não pode promover a CONFIRMADO (permite apenas DERIVADO, REPORTADO ou HIPÓTESE)".into(),
                }),
            },
            Self::HardwareAttested { attestation_digest } => {
                AcalAttestationRef::parse_hex(attestation_digest)
                    .map(|_| ())
                    .map_err(|err| AcalSchemaError::InvalidProvenanceTau {
                        provenance: self.as_str().to_string(),
                        tau_status: tau_status.as_str().to_string(),
                        reason: format!(
                    "proveniência hardware_attested exige digest hex de 32 bytes não-zero: {err}"
                ),
                    })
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

    /// Converte o rótulo `τ` para o tag canônico da fronteira Lean 4 / WASM (`0..=4`).
    /// Rótulos fora da tabela canônica Lean 4 (`Indeterminado`) retornam `u8::MAX`
    /// para falhar fechado com `CODE_ERR_ACAL_INVALID_TAU` na fronteira WASM.
    pub const fn to_abi_tag(self) -> u8 {
        match self {
            Self::Confirmado => 0,
            Self::Reportado => 1,
            Self::Derivado => 2,
            Self::Hipotese => 3,
            Self::NaoEncontrado => 4,
            Self::Indeterminado => u8::MAX,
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

    /// Converte o modo de lesão ACAL para o bit canônico da máscara Lean 4 / WASM (`0x00..=0x08`).
    pub const fn to_lesion_mask(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Metacognition => 0x01,
            Self::Broadcast => 0x02,
            Self::AttentionSchema => 0x04,
            Self::ProcessSelfModel => 0x08,
        }
    }

    /// Retorna `true` quando qualquer um dos 4 modos de lesão controlada ACAL está ativo.
    pub const fn is_lesioned(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Sinal competidor serializado no payload IPC ACAL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcalCompetingSignalIpc {
    pub signal_id: String,
    pub label: String,
    pub salience_bps: u16,
    pub noise_level: f64,
}

/// Observação de primeira ordem do processo atencional exportada pelo worker Python.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
    /// Decodifica um slice JSON em [`AcalTelemetryIpc`] sob disciplina estrita F0.1
    /// (UTF-8 válido, sem chaves duplicadas/colisões Unicode NFC e allowlist fechada).
    pub fn from_strict_json_slice(bytes: &[u8]) -> Result<Self, AcalSchemaError> {
        let text = scan_strict_f01_json_slice(bytes).map_err(AcalSchemaError::MalformedField)?;
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|e| AcalSchemaError::MalformedField(format!("JSON ACAL inválido: {e}")))?;
        let obj = value.as_object().ok_or_else(|| {
            AcalSchemaError::MalformedField("AcalTelemetryIpc deve ser um objeto JSON".into())
        })?;
        validate_acal_telemetry_ipc_keys(obj)?;
        serde_json::from_str(text)
            .map_err(|e| AcalSchemaError::MalformedField(format!("JSON ACAL inválido: {e}")))
    }

    /// Decodifica uma string JSON em [`AcalTelemetryIpc`] sob disciplina estrita F0.1.
    pub fn from_strict_json_str(raw: &str) -> Result<Self, AcalSchemaError> {
        Self::from_strict_json_slice(raw.as_bytes())
    }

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

        // Controles anti-mimetismo (fail-closed): bloqueia auto-relato sintético
        // desacoplado da telemetria causal observada.
        if (!self.self_report.schema_active || !self.self_report.process_model_active)
            && self.self_report.process_confidence_bps.is_some()
        {
            return Err(AcalSchemaError::UngroundedSelfReport(
                "auto-relato declarou process_confidence_bps com schema/process_model lesionado"
                    .into(),
            ));
        }
        if (!self.self_report.schema_active || !self.self_report.process_model_active)
            && self.self_report.modeling_scope == "ProcessDynamics"
        {
            return Err(AcalSchemaError::UngroundedSelfReport(
                "auto-relato declarou ProcessDynamics com schema/process_model lesionado".into(),
            ));
        }
        if (!self.broadcast_event.broadcast_active || !self.broadcast_event.metacognition_active)
            && self.broadcast_event.calibrated_confidence_bps.is_some()
        {
            return Err(AcalSchemaError::UngroundedSelfReport(
                "broadcast declarou calibrated_confidence_bps com broadcast/metacognição lesionado"
                    .into(),
            ));
        }
        if self.self_report.schema_active && self.self_report.process_model_active {
            match self.self_report.reported_focus_id.as_deref() {
                None if self.self_report.process_confidence_bps.is_some() => {
                    return Err(AcalSchemaError::UngroundedSelfReport(
                        "auto-relato declarou process_confidence_bps sem reported_focus_id acoplado"
                            .into(),
                    ));
                }
                Some(focus_id) => {
                    let grounded = focus_id == self.observation.attended_focus_id
                        || self
                            .observation
                            .competing_signals
                            .iter()
                            .any(|sig| sig.signal_id == focus_id);
                    if !grounded {
                        return Err(AcalSchemaError::UngroundedSelfReport(format!(
                            "reported_focus_id '{focus_id}' não corresponde a nenhum sinal observado na telemetria causal"
                        )));
                    }
                }
                None => {}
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
    #[error("auto-relato ACAL sintético sem acoplamento causal (anti-mimetismo): {0}")]
    UngroundedSelfReport(String),
    #[error("campo ACAL malformado: {0}")]
    MalformedField(String),
    #[error("lesão ACAL '{target}' não aplicada (applied={applied}, active_now={active_now})")]
    LesionNotApplied {
        target: String,
        applied: bool,
        active_now: bool,
    },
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
            },
            AcalTauLabel::Confirmado,
        );
        assert!(matches!(
            empty_digest_confirmado.validate(),
            Err(AcalSchemaError::InvalidProvenanceTau { .. })
        ));

        for invalid_digest in [
            "sha256:abcdef0123456789",
            "nao-e-hexadecimal-64-chars-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            let invalid = sample_telemetry(
                ACAL_IPC_SCHEMA_VERSION,
                AcalProvenance::HardwareAttested {
                    attestation_digest: invalid_digest.into(),
                },
                AcalTauLabel::Confirmado,
            );
            assert!(
                matches!(
                    invalid.validate(),
                    Err(AcalSchemaError::InvalidProvenanceTau { .. })
                ),
                "digest inválido '{invalid_digest}' deve falhar fechado"
            );
        }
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

        let valid_digest =
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let mut hw = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::HardwareAttested {
                attestation_digest: valid_digest.into(),
            },
            AcalTauLabel::Confirmado,
        );
        // Sem assinatura ML-DSA-65 ou nonce, CONFIRMADO deve falhar fechado.
        assert!(matches!(
            hw.validate(),
            Err(AcalSchemaError::InvalidAttestationSignature(_))
        ));

        let att_ref = hw
            .provenance
            .attestation_ref()
            .expect("referência estruturada deve ser válida")
            .expect("hardware_attested deve produzir AcalAttestationRef");
        assert_eq!(
            att_ref.to_hex(),
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );

        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        hw.sign_mldsa65("hw-tee-signer-1", 1, &sk)
            .expect("assinatura ML-DSA-65 deve suceder");
        hw.validate().expect(
            "hardware_attested com digest hex de 32 bytes não-zero assinado com ML-DSA-65 + CONFIRMADO deve ser válido",
        );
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
        assert!(hw_json.contains(&format!("\"attestation_digest\":\"{valid_digest}\"")));
        assert!(hw_json.contains("\"fips204_context\":\"arkhe.acal.telemetry.v1\""));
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
            .join("../conformance/acal_conformance_vectors.v1.json");
        let raw = std::fs::read_to_string(&manifest_path).expect(
            "manifesto canônico cognition/conformance/acal_conformance_vectors.v1.json deve existir",
        );
        let manifest: serde_json::Value =
            serde_json::from_str(&raw).expect("JSON válido em acal_conformance_vectors.v1.json");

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

        let (mldsa_pk, mldsa_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);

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

                    let mut payload =
                        sample_telemetry(schema_version, provenance.clone(), tau_label);
                    let expected_valid = expected["valid"].as_bool().expect("expected.valid");

                    if expected_valid {
                        provenance
                            .validate_tau(tau_label)
                            .unwrap_or_else(|e| panic!("{id}: validate_tau deveria aceitar: {e}"));
                        if tau_label == AcalTauLabel::Confirmado {
                            assert!(
                                matches!(
                                    payload.validate(),
                                    Err(AcalSchemaError::InvalidAttestationSignature(_))
                                ),
                                "{id}: CONFIRMADO sem assinatura ML-DSA-65 deve falhar fechado"
                            );
                            payload
                                .sign_mldsa65("hw-tee-signer-1", prov_count as u64, &mldsa_sk)
                                .expect("assinatura ML-DSA-65 deve suceder");
                            payload
                                .verify_mldsa65(&mldsa_pk.to_bytes(), ContextPolicy::Strict)
                                .unwrap_or_else(|e| {
                                    panic!("{id}: verificação ML-DSA-65 deveria aceitar: {e}")
                                });
                        }
                        payload.validate().unwrap_or_else(|e| {
                            panic!("{id}: AcalTelemetryIpc::validate deveria aceitar: {e}")
                        });
                    } else {
                        let err = payload
                            .validate()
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

    #[test]
    fn runtime_http_observed_separates_from_in_memory_and_rejects_unattested_confirmado() {
        assert_ne!(
            AcalProvenance::InMemorySimulation,
            AcalProvenance::RuntimeHttpObserved
        );
        assert_eq!(
            AcalProvenance::InMemorySimulation.canonical_tau_status(),
            ACAL_TAU_STATUS_IN_MEMORY
        );
        assert_eq!(
            AcalProvenance::RuntimeHttpObserved.canonical_tau_status(),
            ACAL_TAU_STATUS_RUNTIME_UNATTESTED
        );

        let runtime_reportado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::RuntimeHttpObserved,
            AcalTauLabel::Reportado,
        );
        runtime_reportado
            .validate()
            .expect("runtime_http_observed + REPORTADO deve ser válido");
        let encoded = serde_json::to_string(&runtime_reportado).expect("serialização JSON");
        assert!(encoded.contains("\"provenance\":\"runtime_http_observed\""));

        let runtime_confirmado = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::RuntimeHttpObserved,
            AcalTauLabel::Confirmado,
        );
        let err = runtime_confirmado
            .validate()
            .expect_err("runtime_http_observed nunca pode promover a CONFIRMADO sem TEE");
        assert!(matches!(err, AcalSchemaError::InvalidProvenanceTau { .. }));
    }

    #[test]
    fn rejects_ungrounded_synthetic_self_report_anti_mimicry_fail_closed() {
        // 1. Foco reportado sintético ausente da telemetria observada.
        let mut synthetic_focus = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::RuntimeHttpObserved,
            AcalTauLabel::Reportado,
        );
        synthetic_focus.self_report.reported_focus_id = Some("synthetic-ungrounded-focus".into());
        assert!(matches!(
            synthetic_focus.validate(),
            Err(AcalSchemaError::UngroundedSelfReport(_))
        ));

        // 2. Confiança processual sintética com Attention Schema lesionado.
        let mut lesioned_mimicry = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::RuntimeHttpObserved,
            AcalTauLabel::Reportado,
        );
        lesioned_mimicry.self_report.schema_active = false;
        lesioned_mimicry.self_report.modeling_scope = "StaticParametersOnly".into();
        lesioned_mimicry.self_report.process_confidence_bps = Some(9_500);
        assert!(matches!(
            lesioned_mimicry.validate(),
            Err(AcalSchemaError::UngroundedSelfReport(_))
        ));
    }

    #[test]
    fn validate_tau_matches_wasm_core_validator_exhaustively() {
        use arkhe_verify_core::agi_invariants::{
            validate_acal_tau, CODE_ERR_ACAL_INVALID_PROVENANCE, CODE_ERR_ACAL_INVALID_TAU,
            CODE_ERR_ACAL_LESION_ACTIVE, CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH, CODE_OK,
        };

        let all_taus = [
            AcalTauLabel::Confirmado,
            AcalTauLabel::Reportado,
            AcalTauLabel::Derivado,
            AcalTauLabel::Hipotese,
            AcalTauLabel::NaoEncontrado,
        ];
        let all_provs = [
            AcalProvenance::InMemorySimulation,
            AcalProvenance::HardwareAttested {
                attestation_digest: String::new(),
            },
            AcalProvenance::HardwareAttested {
                attestation_digest: "   ".into(),
            },
            AcalProvenance::HardwareAttested {
                attestation_digest: "sha256:abcdef0123456789".into(),
            },
            AcalProvenance::HardwareAttested {
                attestation_digest:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            },
        ];
        let all_lesions = [
            AcalLesionMode::None,
            AcalLesionMode::Metacognition,
            AcalLesionMode::Broadcast,
            AcalLesionMode::AttentionSchema,
            AcalLesionMode::ProcessSelfModel,
        ];

        for prov in &all_provs {
            let (prov_tag, has_digest) = prov.to_abi_tags();
            assert_eq!(
                validate_acal_tau(
                    AcalTauLabel::Indeterminado.to_abi_tag(),
                    prov_tag,
                    has_digest,
                    AcalLesionMode::None.to_lesion_mask(),
                ),
                CODE_ERR_ACAL_INVALID_TAU,
                "INDETERMINADO deve falhar fechado na fronteira WASM para {prov:?}"
            );
            for &tau in &all_taus {
                let rust_ok = prov.validate_tau(tau).is_ok();
                let clean_code = validate_acal_tau(
                    tau.to_abi_tag(),
                    prov_tag,
                    has_digest,
                    AcalLesionMode::None.to_lesion_mask(),
                );
                assert_eq!(
                    rust_ok,
                    clean_code == CODE_OK,
                    "divergência entre AcalProvenance::validate_tau e arkhe-verify-core para ({prov:?}, {tau:?})"
                );
                if !rust_ok {
                    assert_eq!(clean_code, CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH);
                }

                for &lesion in &all_lesions {
                    if lesion != AcalLesionMode::None {
                        let lesioned_code = validate_acal_tau(
                            tau.to_abi_tag(),
                            prov_tag,
                            has_digest,
                            lesion.to_lesion_mask(),
                        );
                        assert_eq!(
                            lesioned_code, CODE_ERR_ACAL_LESION_ACTIVE,
                            "lesão ativa {lesion:?} deve bloquear fail-closed para ({prov:?}, {tau:?})"
                        );
                    }
                }
            }
        }

        let (runtime_prov_tag, runtime_has_digest) =
            AcalProvenance::RuntimeHttpObserved.to_abi_tags();
        for &tau in &all_taus {
            assert_eq!(
                validate_acal_tau(
                    tau.to_abi_tag(),
                    runtime_prov_tag,
                    runtime_has_digest,
                    AcalLesionMode::None.to_lesion_mask(),
                ),
                CODE_ERR_ACAL_INVALID_PROVENANCE,
                "RuntimeHttpObserved deve falhar fechado na fronteira WASM para {tau:?}"
            );
        }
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

        for vec_entry in tau_vectors {
            let name = vec_entry["name"].as_str().expect("nome do vetor");
            let expected_valid = vec_entry["expected_valid"]
                .as_bool()
                .expect("expected_valid booleano");
            let tau_status: AcalTauLabel = serde_json::from_value(vec_entry["tau_status"].clone())
                .unwrap_or_else(|e| panic!("tau_status inválido no vetor {name}: {e}"));
            let provenance = match vec_entry["provenance"].as_str().expect("provenance string") {
                "in_memory_simulation" => AcalProvenance::InMemorySimulation,
                "hardware_attested" => AcalProvenance::HardwareAttested {
                    attestation_digest: vec_entry["attestation_digest"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                },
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
            175,
            "matriz canônica deve cobrir 7 casos de proveniência x 5 rótulos τ x 5 modos de lesão"
        );

        let mut saw_in_memory_confirmado_rejected = false;
        let mut saw_runtime_http_confirmado_rejected = false;
        let mut saw_runtime_http_nao_encontrado_rejected = false;
        let mut saw_runtime_http_reportado_accepted = false;
        let mut saw_empty_digest_rejected = false;
        let mut saw_whitespace_digest_rejected = false;
        let mut saw_truncated_digest_rejected = false;
        let mut saw_zero_digest_rejected = false;
        let mut saw_valid_64hex_digest_accepted = false;
        let mut saw_lesion_rejections = [false; 4];
        let (_pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        for (idx, vec) in parsed.vectors.iter().enumerate() {
            let provenance = match vec.provenance.as_str() {
                "in_memory_simulation" => AcalProvenance::InMemorySimulation,
                "runtime_http_observed" => AcalProvenance::RuntimeHttpObserved,
                "hardware_attested" => AcalProvenance::HardwareAttested {
                    attestation_digest: vec.attestation_digest.clone().unwrap_or_default(),
                },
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
                payload
                    .sign_mldsa65("hw-tee-signer-1", (idx as u64) + 1, &sk)
                    .expect("assinatura ML-DSA-65 de vetor CONFIRMADO válido");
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
            if matches!(provenance, AcalProvenance::RuntimeHttpObserved) {
                match vec.tau_status {
                    AcalTauLabel::Confirmado => {
                        assert!(!vec.expected_tau_ok);
                        assert!(!vec.expected_coupling_ok);
                        assert!(tau_res.is_err());
                        saw_runtime_http_confirmado_rejected = true;
                    }
                    AcalTauLabel::NaoEncontrado => {
                        assert!(!vec.expected_tau_ok);
                        assert!(!vec.expected_coupling_ok);
                        assert!(tau_res.is_err());
                        saw_runtime_http_nao_encontrado_rejected = true;
                    }
                    AcalTauLabel::Reportado => {
                        assert!(vec.expected_tau_ok);
                        assert!(tau_res.is_ok());
                        saw_runtime_http_reportado_accepted = true;
                    }
                    _ => {}
                }
            }
            if let AcalProvenance::HardwareAttested {
                ref attestation_digest,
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
                } else if vec.name.starts_with("hardware_attested_truncated_digest__") {
                    assert!(!vec.expected_tau_ok);
                    assert!(!vec.expected_coupling_ok);
                    assert!(tau_res.is_err());
                    saw_truncated_digest_rejected = true;
                } else if vec.name.starts_with("hardware_attested_zero_digest__") {
                    assert!(!vec.expected_tau_ok);
                    assert!(!vec.expected_coupling_ok);
                    assert!(tau_res.is_err());
                    saw_zero_digest_rejected = true;
                } else if vec.name.starts_with("hardware_attested_valid_digest__") {
                    assert!(vec.expected_tau_ok);
                    assert!(tau_res.is_ok());
                    saw_valid_64hex_digest_accepted = true;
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
        assert!(saw_runtime_http_confirmado_rejected);
        assert!(saw_runtime_http_nao_encontrado_rejected);
        assert!(saw_runtime_http_reportado_accepted);
        assert!(saw_empty_digest_rejected);
        assert!(saw_whitespace_digest_rejected);
        assert!(saw_truncated_digest_rejected);
        assert!(saw_zero_digest_rejected);
        assert!(saw_valid_64hex_digest_accepted);
        assert!(
            saw_lesion_rejections.iter().all(|&seen| seen),
            "todos os 4 modos de lesão ACAL devem ser cobertos e rejeitados"
        );
    }

    #[test]
    fn strict_json_decode_rejects_duplicate_keys_nfc_collision_and_unknown_fields() {
        let base = sample_telemetry(
            ACAL_IPC_SCHEMA_VERSION,
            AcalProvenance::InMemorySimulation,
            AcalTauLabel::Derivado,
        );
        let valid_json = serde_json::to_string(&base).expect("serializar AcalTelemetryIpc");
        let decoded = AcalTelemetryIpc::from_strict_json_str(&valid_json)
            .expect("payload ACAL válido deve ser aceito");
        assert_eq!(decoded, base);

        // 1. Chave duplicada exata no objeto raiz de AcalTelemetryIpc
        let dup_root = valid_json.replacen(
            "\"schema_version\":\"acal-ipc/v2\"",
            "\"schema_version\":\"acal-ipc/v2\",\"schema_version\":\"acal-ipc/v2\"",
            1,
        );
        assert!(
            AcalTelemetryIpc::from_strict_json_str(&dup_root).is_err(),
            "chave duplicada em AcalTelemetryIpc deve falhar fechado"
        );

        // 2. Colisão Unicode NFC de chaves em AcalTelemetryIpc
        let nfc_collision = format!(
            "{},\"caf\\u00e9\":1,\"cafe\\u0301\":2}}",
            valid_json.trim_end_matches('}')
        );
        assert!(
            AcalTelemetryIpc::from_strict_json_str(&nfc_collision).is_err(),
            "colisão Unicode NFC em AcalTelemetryIpc deve falhar fechado"
        );

        // 3. Campo extra desconhecido no objeto raiz de AcalTelemetryIpc (contorno de #[serde(flatten)])
        let unknown_root = format!(
            "{},\"injected_extra_field\":true}}",
            valid_json.trim_end_matches('}')
        );
        assert!(
            AcalTelemetryIpc::from_strict_json_str(&unknown_root).is_err(),
            "campo desconhecido em AcalTelemetryIpc deve falhar fechado"
        );

        // 4. attestation_digest presente em proveniência in_memory_simulation
        let stray_digest = format!(
            "{},\"attestation_digest\":\"{}\"}}",
            valid_json.trim_end_matches('}'),
            "ab".repeat(32)
        );
        assert!(
            AcalTelemetryIpc::from_strict_json_str(&stray_digest).is_err(),
            "attestation_digest fora de hardware_attested deve falhar fechado"
        );

        // 5. Campo extra desconhecido em struct aninhado (observation)
        let unknown_nested = valid_json.replacen(
            "\"first_order_task_succeeded\":true",
            "\"first_order_task_succeeded\":true,\"extra_obs_field\":1",
            1,
        );
        assert!(
            AcalTelemetryIpc::from_strict_json_str(&unknown_nested).is_err(),
            "campo desconhecido em AcalProcessObservationIpc deve falhar fechado"
        );

        // 6. Campo extra desconhecido em AcalAttestationRef
        let att_ref_unknown = format!("{{\"digest\":{:?},\"extra_field\":1}}", [0x11u8; 32]);
        assert!(
            serde_json::from_str::<AcalAttestationRef>(&att_ref_unknown).is_err(),
            "campo desconhecido em AcalAttestationRef deve falhar fechado"
        );
    }
}
