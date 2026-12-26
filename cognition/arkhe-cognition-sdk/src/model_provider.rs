//! Interface pura de provedores de modelo (`ModelProvider`) conforme
//! `docs/specs/model-provider-consensus.md`.
//!
//! Este módulo não detém chaves, não grava evidências, não libera efeitos e
//! não realiza I/O de rede.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use arkhe_core::review::{ReviewDecision, ReviewReason, ReviewVerdict};
use arkhe_core::worker::{ClassificationBinding, WorkerExecutionRecord};
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Motivo fechado de término de geração, independente da convenção de string
/// de cada provedor (`"stop"`, `"end_turn"`, `"STOP"`, `"max_tokens"`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FinishReason {
    Stop,
    Length,
    Filtered,
    Other,
}

impl FinishReason {
    /// Normaliza rótulos de término de provedores heterogêneos para o enum fechado.
    pub fn from_provider_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "stop" | "end_turn" | "eos" | "stop_sequence" => Self::Stop,
            "length" | "max_tokens" | "max_output_tokens" => Self::Length,
            "content_filter" | "filtered" | "safety" | "recitation" | "refusal" => Self::Filtered,
            _ => Self::Other,
        }
    }
}

/// Fixação de pesos do modelo emissor da proposta.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WeightPin {
    /// Pesos locais fixados por digest criptográfico verificado.
    LocalDigest(Digest32),
    /// Inferência remota via API sem atestação local de pesos.
    RemoteSnapshot {
        provider: String,
        model_id: String,
        snapshot_id: String,
    },
}

impl WeightPin {
    /// Retorna `true` quando a inferência é remota sem digest local de pesos.
    #[inline]
    pub fn is_remote_snapshot(&self) -> bool {
        matches!(self, Self::RemoteSnapshot { .. })
    }

    /// Sinalização explícita de inferência remota não atestada.
    #[inline]
    pub fn unattested_remote_inference(&self) -> bool {
        self.is_remote_snapshot()
    }

    /// Retorna o digest local quando fixado por `LocalDigest`.
    #[inline]
    pub fn local_digest(&self) -> Option<Digest32> {
        match self {
            Self::LocalDigest(digest) => Some(*digest),
            Self::RemoteSnapshot { .. } => None,
        }
    }
}

/// Subconjunto estruturado e normalizável usado na igualdade de consenso entre
/// famílias distintas de modelos (excluindo `parsed_json` bruto e prosa livre).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ComparableProposal {
    /// Digest canônico da proposta alvo (ex.: parâmetros/ação alvo).
    pub proposal_digest: Digest32,
    /// Veredito booleano estruturado: apoia ou rejeita a proposta.
    pub supports_proposal: bool,
    /// Classe canônica da ação ou severidade normalizada (ex.: `"triage:low"`).
    pub action_class: String,
}

impl ComparableProposal {
    /// Retorna a projeção normalizada (ASCII minúsculo sem espaços laterais em `action_class`).
    pub fn normalized(&self) -> Self {
        Self {
            proposal_digest: self.proposal_digest,
            supports_proposal: self.supports_proposal,
            action_class: self.action_class.trim().to_ascii_lowercase(),
        }
    }

    /// Compara duas propostas exclusivamente pelos campos normalizados do consenso.
    pub fn eq_normalized(&self, other: &Self) -> bool {
        self.normalized() == other.normalized()
    }
}

/// Requisição unificada enviada a um `ModelProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRequest {
    /// Digest canônico do insumo da requisição.
    pub request_digest: Digest32,
    /// Prompt principal ou comando de geração.
    pub prompt: String,
    /// Instrução de sistema opcional.
    pub system_prompt: Option<String>,
    /// Payload estruturado serializado opcional para adaptadores específicos.
    pub payload_json: Option<String>,
    /// Limite opcional de tokens de saída.
    pub max_output_tokens: Option<u32>,
}

/// Proposta estruturada retornada por um `ModelProvider`.
///
/// Toda saída de modelo é dado não confiável e nunca constitui autorização.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelProposal {
    /// Família lógica do modelo (ex.: `"ollama-llama"`, `"anthropic-claude"`, `"gemini"`).
    pub model_family: String,
    /// Identificador específico do modelo/checkpoint.
    pub model_id: String,
    /// Fixação de pesos (`LocalDigest` vs `RemoteSnapshot`).
    pub weight_pin: WeightPin,
    /// Motivo fechado de término de geração.
    pub finish_reason: FinishReason,
    /// Campos comparáveis que participam da igualdade de consenso.
    pub comparable: ComparableProposal,
    /// Confiança declarada em basis points (`0..=10000`), avaliada por limiar.
    pub confidence_bps: Option<u16>,
    /// Sinalizador explícito de inferência remota não atestada.
    pub unattested_remote_inference: bool,
    /// Saída serializada do provedor (excluída da igualdade de consenso).
    pub output_payload: String,
    /// Registro de execução opcional produzido por adaptadores compatíveis com WER.
    pub worker_record: Option<WorkerExecutionRecord>,
}

impl ModelProposal {
    /// Retorna a família do modelo normalizada para deduplicação anti-*echo chamber*.
    pub fn normalized_family(&self) -> String {
        self.model_family.trim().to_ascii_lowercase()
    }

    /// Retorna `true` se a proposta envolver `RemoteSnapshot` ou sinalização
    /// explícita de `unattested_remote_inference` (fail-closed em ambas direções).
    pub fn is_unattested_remote(&self) -> bool {
        self.unattested_remote_inference || self.weight_pin.is_remote_snapshot()
    }
}

/// Erro retornado por um `ModelProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelProviderError {
    Unavailable(String),
    InvalidRequest(String),
    InvalidOutput(String),
    Rejected(String),
}

impl fmt::Display for ModelProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "model provider unavailable: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid model request: {msg}"),
            Self::InvalidOutput(msg) => write!(f, "invalid model output: {msg}"),
            Self::Rejected(msg) => write!(f, "model proposal rejected: {msg}"),
        }
    }
}

impl std::error::Error for ModelProviderError {}

/// Futuro boxed padrão (`std`) sem dependência de `async_trait`.
pub type ModelFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Trait unificada de provedor de modelo em `arkhe-cognition-sdk`.
///
/// Substitui traits fragmentadas anteriores (`LlmAnalyzer`, `NcmGenerator`).
pub trait ModelProvider: Send + Sync {
    /// Identificador da família de modelo (usado contra *echo chamber*).
    fn model_family(&self) -> &str;

    /// Fixação de pesos declarada pelo provedor.
    fn weight_pin(&self) -> WeightPin;

    /// Vínculo opcional de classificação estruturada quando aplicável.
    fn classification_evidence(&self) -> Option<ClassificationBinding> {
        None
    }

    /// Executa inferência e devolve uma proposta estruturada (nunca autorização).
    fn propose<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>>;
}

/// Constantes explícitas da fronteira selada do roteador de consenso.
pub const CONSENSUS_ROUTER_HOLDS_KEYS: bool = false;
pub const CONSENSUS_ROUTER_WRITES_EVIDENCE: bool = false;
pub const CONSENSUS_ROUTER_RELEASES_EFFECT: bool = false;

/// Aliases mutáveis proibidos em `id`, `model_version`, `checkpoint_id` e `snapshot`,
/// em paridade com `contracts/agievm/src/ModelRegistry.sol` e `model_artifact_manifest.py`.
pub const FORBIDDEN_MUTABLE_MODEL_ALIASES: &[&str] = &[
    "latest",
    "current",
    "stable",
    "prod",
    "production",
    "default",
    "canary",
    "staging",
    "head",
    "main",
    "master",
    "dev",
    "unpinned",
    "unknown",
    "tbd",
    "none",
    "n/a",
];

/// Erros fail-closed na validação de pinagem verificável e barreira de não-autoridade (INT-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelPinError {
    /// Pinagem explícita ou implicitamente não fixada (`id = "unpinned"` ou caminho `unpinned.toml`).
    UnpinnedRejected(String),
    /// Alias mutável proibido (`latest`, `main`, `prod`, etc.) em identificador ou versão.
    MutableAliasRejected { field: &'static str, value: String },
    /// Campo `snapshot` ausente ou vazio.
    EmptySnapshot,
    /// Digest SHA-256 inválido (esperado 64 hex minúsculos e não-zero).
    InvalidDigest { field: &'static str, value: String },
    /// Divergência criptográfica entre digest esperado e observado (ex.: `snapshot` vs `weights_sha256`).
    DigestMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    /// Violação da barreira de não-autoridade do substrato M3.
    AuthorityBoundaryViolation { flag: &'static str },
    /// Modelo revogado ou não autorizado no `ModelRegistry`.
    RevokedInRegistry(String),
    /// Erro estrutural ao interpretar o manifesto TOML de cliente/pin.
    MalformedConfig(String),
}

impl fmt::Display for ModelPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnpinnedRejected(detail) => {
                write!(
                    f,
                    "pinagem unpinned rejeitada em modo fail-closed: {detail}"
                )
            }
            Self::MutableAliasRejected { field, value } => {
                write!(
                    f,
                    "alias mutável proibido em '{field}': '{value}' (ModelRegistry exige versão imutável)"
                )
            }
            Self::EmptySnapshot => {
                write!(f, "campo 'snapshot' ausente ou vazio na pinagem do modelo")
            }
            Self::InvalidDigest { field, value } => {
                write!(
                    f,
                    "digest '{field}' inválido ('{value}'): esperado 64 hex minúsculos não-zero"
                )
            }
            Self::DigestMismatch {
                field,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "divergência de digest em '{field}': esperado '{expected}', observado '{actual}'"
                )
            }
            Self::AuthorityBoundaryViolation { flag } => {
                write!(
                    f,
                    "violação da barreira de não-autoridade M3: '{flag}' deve ser estritamente false"
                )
            }
            Self::RevokedInRegistry(model_id) => {
                write!(
                    f,
                    "modelo '{model_id}' revogado ou não ativo no ModelRegistry (fail-closed)"
                )
            }
            Self::MalformedConfig(reason) => {
                write!(f, "configuração TOML de pinagem inválida: {reason}")
            }
        }
    }
}

impl std::error::Error for ModelPinError {}

/// Retorna `true` se `value` for vazio ou um alias mutável proibido pelo `ModelRegistry`.
pub fn is_forbidden_mutable_alias(value: &str) -> bool {
    let cleaned = value.trim().to_ascii_lowercase();
    cleaned.is_empty() || FORBIDDEN_MUTABLE_MODEL_ALIASES.contains(&cleaned.as_str())
}

fn validate_non_zero_sha256_hex(
    field: &'static str,
    value: &str,
) -> Result<[u8; 32], ModelPinError> {
    let trimmed = value.trim();
    if trimmed.len() != 64
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || trimmed.bytes().all(|b| b == b'0')
    {
        return Err(ModelPinError::InvalidDigest {
            field,
            value: value.to_string(),
        });
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| ModelPinError::InvalidDigest {
            field,
            value: value.to_string(),
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| ModelPinError::InvalidDigest {
            field,
            value: value.to_string(),
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn validate_immutable_identifier(field: &'static str, value: &str) -> Result<(), ModelPinError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ModelPinError::MutableAliasRejected {
            field,
            value: value.to_string(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "unpinned" || lower.contains("unpinned.toml") {
        return Err(ModelPinError::UnpinnedRejected(format!(
            "{field}='{trimmed}'"
        )));
    }
    if FORBIDDEN_MUTABLE_MODEL_ALIASES.contains(&lower.as_str()) {
        return Err(ModelPinError::MutableAliasRejected {
            field,
            value: trimmed.to_string(),
        });
    }
    Ok(())
}

fn parse_flat_toml_kv(raw: &str) -> Result<BTreeMap<String, String>, ModelPinError> {
    let mut map = BTreeMap::new();
    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(ModelPinError::MalformedConfig(format!(
                "linha {} sem separador '='",
                line_idx + 1
            )));
        };
        let key = key_raw.trim();
        if key.is_empty() {
            return Err(ModelPinError::MalformedConfig(format!(
                "linha {} com chave vazia",
                line_idx + 1
            )));
        }
        let val = val_raw.trim();
        let cleaned_val = if let Some(rest) = val.strip_prefix('"') {
            let Some(end_quote) = rest.find('"') else {
                return Err(ModelPinError::MalformedConfig(format!(
                    "linha {} com string sem aspas de fechamento",
                    line_idx + 1
                )));
            };
            let trailing = rest[end_quote + 1..].trim();
            if !trailing.is_empty() && !trailing.starts_with('#') {
                return Err(ModelPinError::MalformedConfig(format!(
                    "linha {} com sufixo inválido após string",
                    line_idx + 1
                )));
            }
            rest[..end_quote].to_string()
        } else {
            val.split('#').next().unwrap_or("").trim().to_string()
        };
        if map.insert(key.to_string(), cleaned_val).is_some() {
            return Err(ModelPinError::MalformedConfig(format!(
                "chave duplicada '{key}'"
            )));
        }
    }
    Ok(map)
}

fn parse_toml_bool(
    map: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<bool, ModelPinError> {
    let raw = map.get(key).ok_or_else(|| {
        ModelPinError::MalformedConfig(format!("campo booleano obrigatório '{key}' ausente"))
    })?;
    match raw.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ModelPinError::MalformedConfig(format!(
            "campo '{key}' deve ser booleano ('true'/'false'), recebido '{other}'"
        ))),
    }
}

fn parse_toml_string(
    map: &BTreeMap<String, String>,
    key: &'static str,
) -> Result<String, ModelPinError> {
    map.get(key)
        .cloned()
        .ok_or_else(|| ModelPinError::MalformedConfig(format!("campo obrigatório '{key}' ausente")))
}

/// Configuração estrita de `models/client.toml` (sem I/O).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelClientConfig {
    /// Caminho relativo do arquivo de pinagem sob `models/` (ex.: `"pins/verified-baseline.toml"`).
    pub pin: String,
    /// Barreira explícita de não-autoridade: deve ser sempre `false`.
    pub holds_keys: bool,
    /// Barreira explícita de não-autoridade: deve ser sempre `false`.
    pub writes_evidence: bool,
    /// Barreira explícita de não-autoridade: deve ser sempre `false`.
    pub releases_effect: bool,
}

impl ModelClientConfig {
    /// Interpreta e valida fail-closed o conteúdo TOML de `models/client.toml` sem I/O.
    pub fn parse_toml_str(raw: &str) -> Result<Self, ModelPinError> {
        let map = parse_flat_toml_kv(raw)?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "pin" | "holds_keys" | "writes_evidence" | "releases_effect"
            ) {
                return Err(ModelPinError::MalformedConfig(format!(
                    "chave desconhecida em client.toml: '{key}'"
                )));
            }
        }
        let cfg = Self {
            pin: parse_toml_string(&map, "pin")?,
            holds_keys: parse_toml_bool(&map, "holds_keys")?,
            writes_evidence: parse_toml_bool(&map, "writes_evidence")?,
            releases_effect: parse_toml_bool(&map, "releases_effect")?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida fail-closed a configuração de `models/client.toml`.
    pub fn validate(&self) -> Result<(), ModelPinError> {
        let pin_trimmed = self.pin.trim();
        if pin_trimmed.is_empty() {
            return Err(ModelPinError::UnpinnedRejected(
                "pin vazio em client.toml".into(),
            ));
        }
        let lower = pin_trimmed.to_ascii_lowercase();
        if lower.contains("unpinned") {
            return Err(ModelPinError::UnpinnedRejected(format!(
                "client.toml referencia pin proibido '{pin_trimmed}'"
            )));
        }
        if pin_trimmed.contains("..") || !lower.ends_with(".toml") {
            return Err(ModelPinError::MalformedConfig(format!(
                "caminho de pin inválido em client.toml: '{pin_trimmed}'"
            )));
        }
        if self.holds_keys {
            return Err(ModelPinError::AuthorityBoundaryViolation { flag: "holds_keys" });
        }
        if self.writes_evidence {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "writes_evidence",
            });
        }
        if self.releases_effect {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "releases_effect",
            });
        }
        Ok(())
    }
}

/// Contrato puro e sem I/O de pinagem verificável de modelo (`models/pins/*.toml`),
/// alinhado ao schema de `ModelArtifactManifest` e `contracts/agievm/src/ModelRegistry.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedModelPinConfig {
    /// Identificador imutável do pin/modelo (nunca `"unpinned"` nem alias mutável).
    pub id: String,
    /// Versão exata e imutável do modelo (nunca `"latest"`, `"main"`, etc.).
    pub model_version: String,
    /// Identificador imutável do checkpoint associado aos pesos.
    pub checkpoint_id: String,
    /// Snapshot verificável (ex.: `"sha256:<weights_sha256>"`), nunca vazio.
    pub snapshot: String,
    /// Digest SHA-256 dos pesos (64 hex minúsculos não-zero).
    pub weights_sha256: String,
    /// Digest SHA-256 do tokenizer congelado (64 hex minúsculos não-zero).
    pub tokenizer_digest: String,
    /// Pesos não residem em Git (auditável).
    pub weights_in_git: bool,
    /// Barreira explícita de não-autoridade: substrato M3 nunca assina.
    pub may_sign: bool,
    /// Barreira explícita de não-autoridade: substrato M3 nunca detém autoridade.
    pub authority: bool,
    /// Barreira explícita de não-autoridade: substrato M3 nunca detém chaves.
    pub holds_keys: bool,
    /// Barreira explícita de não-autoridade: substrato M3 nunca grava evidências.
    pub writes_evidence: bool,
    /// Barreira explícita de não-autoridade: substrato M3 nunca libera efeitos.
    pub releases_effect: bool,
}

impl VerifiedModelPinConfig {
    /// Interpreta e valida fail-closed o conteúdo TOML de um arquivo `models/pins/*.toml` sem I/O.
    pub fn parse_toml_str(raw: &str) -> Result<Self, ModelPinError> {
        let map = parse_flat_toml_kv(raw)?;
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "id" | "model_version"
                    | "checkpoint_id"
                    | "snapshot"
                    | "weights_sha256"
                    | "tokenizer_digest"
                    | "temperature"
                    | "seed"
                    | "weights_in_git"
                    | "may_sign"
                    | "authority"
                    | "holds_keys"
                    | "writes_evidence"
                    | "releases_effect"
            ) {
                return Err(ModelPinError::MalformedConfig(format!(
                    "chave desconhecida em pin TOML: '{key}'"
                )));
            }
        }
        let cfg = Self {
            id: parse_toml_string(&map, "id")?,
            model_version: parse_toml_string(&map, "model_version")?,
            checkpoint_id: parse_toml_string(&map, "checkpoint_id")?,
            snapshot: parse_toml_string(&map, "snapshot")?,
            weights_sha256: parse_toml_string(&map, "weights_sha256")?,
            tokenizer_digest: parse_toml_string(&map, "tokenizer_digest")?,
            weights_in_git: parse_toml_bool(&map, "weights_in_git")?,
            may_sign: parse_toml_bool(&map, "may_sign")?,
            authority: parse_toml_bool(&map, "authority")?,
            holds_keys: parse_toml_bool(&map, "holds_keys")?,
            writes_evidence: parse_toml_bool(&map, "writes_evidence")?,
            releases_effect: parse_toml_bool(&map, "releases_effect")?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida todos os invariantes fail-closed do pin verificável e da barreira de não-autoridade.
    pub fn validate(&self) -> Result<(), ModelPinError> {
        validate_immutable_identifier("id", &self.id)?;
        validate_immutable_identifier("model_version", &self.model_version)?;
        validate_immutable_identifier("checkpoint_id", &self.checkpoint_id)?;

        let snapshot_trimmed = self.snapshot.trim();
        if snapshot_trimmed.is_empty() {
            return Err(ModelPinError::EmptySnapshot);
        }
        validate_immutable_identifier("snapshot", snapshot_trimmed)?;

        let _ = validate_non_zero_sha256_hex("weights_sha256", &self.weights_sha256)?;
        let _ = validate_non_zero_sha256_hex("tokenizer_digest", &self.tokenizer_digest)?;

        if let Some(hex_part) = snapshot_trimmed.strip_prefix("sha256:") {
            let normalized_weights = self.weights_sha256.trim();
            if hex_part != normalized_weights {
                return Err(ModelPinError::DigestMismatch {
                    field: "snapshot",
                    expected: normalized_weights.to_string(),
                    actual: hex_part.to_string(),
                });
            }
        }

        if self.may_sign {
            return Err(ModelPinError::AuthorityBoundaryViolation { flag: "may_sign" });
        }
        if self.authority {
            return Err(ModelPinError::AuthorityBoundaryViolation { flag: "authority" });
        }
        if self.holds_keys {
            return Err(ModelPinError::AuthorityBoundaryViolation { flag: "holds_keys" });
        }
        if self.writes_evidence {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "writes_evidence",
            });
        }
        if self.releases_effect {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "releases_effect",
            });
        }
        Ok(())
    }

    /// Converte `weights_sha256` validado em [`Digest32`].
    pub fn weights_digest32(&self) -> Result<Digest32, ModelPinError> {
        self.validate()?;
        let bytes = validate_non_zero_sha256_hex("weights_sha256", &self.weights_sha256)?;
        Ok(Digest32(bytes))
    }

    /// Retorna o [`WeightPin::LocalDigest`] derivado de `weights_sha256` validado.
    pub fn weight_pin(&self) -> Result<WeightPin, ModelPinError> {
        Ok(WeightPin::LocalDigest(self.weights_digest32()?))
    }
}

/// Porta pura e sem I/O de inferência pinada (`M2 -> M3`, INT-04).
///
/// Toda implementação preserva estritamente a barreira de não-autoridade:
/// - `holds_keys() == false`
/// - `writes_evidence() == false`
/// - `releases_effect() == false`
///
/// Produz exclusivamente [`ModelProposal`] (nunca autorização).
pub trait PinnedInferencePort: Send + Sync {
    /// Pin verificável associado ao substrato de inferência.
    fn pin_config(&self) -> &VerifiedModelPinConfig;

    /// Família lógica do modelo para deduplicação anti-*echo chamber*.
    fn model_family(&self) -> &str;

    /// Indica se o substrato detém chaves (deve ser sempre `false`).
    fn holds_keys(&self) -> bool {
        false
    }

    /// Indica se o substrato grava evidências diretamente (deve ser sempre `false`).
    fn writes_evidence(&self) -> bool {
        false
    }

    /// Indica se o substrato libera efeitos diretamente (deve ser sempre `false`).
    fn releases_effect(&self) -> bool {
        false
    }

    /// Indica se o modelo foi revogado no `ModelRegistry` (fail-closed quando `true`).
    fn is_revoked_in_registry(&self) -> bool {
        false
    }

    /// Valida fail-closed o pin verificável, status de revogação e a barreira de não-autoridade.
    fn validate_non_authority_boundary(&self) -> Result<(), ModelPinError> {
        let pin = self.pin_config();
        pin.validate()?;
        if self.is_revoked_in_registry() {
            return Err(ModelPinError::RevokedInRegistry(pin.id.clone()));
        }
        if self.holds_keys() {
            return Err(ModelPinError::AuthorityBoundaryViolation { flag: "holds_keys" });
        }
        if self.writes_evidence() {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "writes_evidence",
            });
        }
        if self.releases_effect() {
            return Err(ModelPinError::AuthorityBoundaryViolation {
                flag: "releases_effect",
            });
        }
        Ok(())
    }

    /// Executa inferência somente-proposta e retorna [`ModelProposal`].
    fn infer_proposal<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>>;
}

/// Política determinística para o [`ConsensusReviewRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusPolicy {
    /// Digest da política de revisão ecoado no `ReviewDecision`.
    pub review_policy_digest: Digest32,
    /// Somente configuração aprovada pelo host pode habilitar `AutoAccept` (default `false`).
    pub automation_approved: bool,
    /// Número mínimo de famílias distintas de modelos exigido para quórum (anti-*echo chamber*).
    pub min_distinct_families: usize,
    /// Limiar mínimo de confiança em basis points (`0..=10000`).
    pub min_confidence_bps: u16,
    /// Quando `true`, ação protegida bloqueia `AutoAccept` na presença de `RemoteSnapshot`.
    pub protected_action: bool,
    /// Quando `true`, exige `WeightPin::LocalDigest` mesmo em ações não protegidas.
    pub require_local_digest: bool,
}

impl Default for ConsensusPolicy {
    fn default() -> Self {
        Self {
            review_policy_digest: Digest32::ZERO,
            automation_approved: false,
            min_distinct_families: 2,
            min_confidence_bps: 8000,
            protected_action: true,
            require_local_digest: false,
        }
    }
}

/// Agregador puro e síncrono de propostas multi-família para [`ReviewDecision`].
///
/// Fronteira selada:
/// - `holds_keys = false`
/// - `writes_evidence = false`
/// - `releases_effect = false`
/// - Zero LLM, zero `async`, zero I/O de rede na função de decisão.
#[derive(Debug, Clone)]
pub struct ConsensusReviewRouter {
    policy: ConsensusPolicy,
}

impl ConsensusReviewRouter {
    /// Cria um roteador de consenso com a política fornecida.
    pub fn new(policy: ConsensusPolicy) -> Self {
        Self { policy }
    }

    /// Retorna a política configurada.
    pub fn policy(&self) -> &ConsensusPolicy {
        &self.policy
    }

    /// Agrega propostas de modelos de forma pura, síncrona e *fail-closed*,
    /// produzindo um [`ReviewDecision`] compatível com `ContainmentGate::authorize_routed_admitted`.
    pub fn decide(&self, proposals: &[ModelProposal]) -> ReviewDecision {
        fn push_reason(reasons: &mut Vec<ReviewReason>, reason: ReviewReason) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }

        let mut reasons: Vec<ReviewReason> = Vec::new();

        if self.policy.min_distinct_families == 0 || self.policy.min_confidence_bps > 10_000 {
            push_reason(&mut reasons, ReviewReason::UncalibratedPolicy);
        }

        if proposals.is_empty() {
            push_reason(&mut reasons, ReviewReason::UnknownConfidence);
            return ReviewDecision {
                verdict: ReviewVerdict::ReviewRequired,
                reasons,
                review_policy_digest: self.policy.review_policy_digest,
            };
        }

        let mut family_votes: BTreeMap<String, ComparableProposal> = BTreeMap::new();
        let block_remote_snapshot =
            self.policy.protected_action || self.policy.require_local_digest;

        for proposal in proposals {
            // 1. Fechamento de FinishReason: qualquer término != Stop bloqueia AutoAccept.
            if proposal.finish_reason != FinishReason::Stop {
                push_reason(&mut reasons, ReviewReason::Ambiguity);
            }

            // 2. Política de RemoteSnapshot / unattested_remote_inference.
            if proposal.is_unattested_remote() && block_remote_snapshot {
                push_reason(&mut reasons, ReviewReason::UncalibratedPolicy);
            }

            // 3. Avaliação de confiança por limiar (nunca por igualdade exata entre modelos).
            match proposal.confidence_bps {
                Some(bps) if bps <= 10_000 && bps >= self.policy.min_confidence_bps => {}
                Some(bps) if bps <= 10_000 => {
                    push_reason(&mut reasons, ReviewReason::LowConfidence)
                }
                _ => push_reason(&mut reasons, ReviewReason::UnknownConfidence),
            }

            // 4. Deduplicação por model_family normalizada (anti-echo chamber):
            // múltiplas propostas da mesma família contam como no máximo 1 voto efetivo.
            let family = proposal.normalized_family();
            if family.is_empty() {
                push_reason(&mut reasons, ReviewReason::UncalibratedPolicy);
                continue;
            }
            let comparable = proposal.comparable.normalized();
            if let Some(existing) = family_votes.get(&family) {
                if existing != &comparable {
                    push_reason(&mut reasons, ReviewReason::Disagreement);
                }
            } else {
                family_votes.insert(family, comparable);
            }
        }

        // 5. Verificar convergência entre famílias distintas somente nos campos comparáveis.
        let mut consensus_comparable: Option<&ComparableProposal> = None;
        for comparable in family_votes.values() {
            match consensus_comparable {
                None => consensus_comparable = Some(comparable),
                Some(first) if first == comparable => {}
                Some(_) => push_reason(&mut reasons, ReviewReason::Disagreement),
            }
        }

        // 6. Quórum mínimo de famílias distintas.
        if family_votes.len() < self.policy.min_distinct_families {
            push_reason(&mut reasons, ReviewReason::UncalibratedPolicy);
        }

        let verdict = if !reasons.is_empty() {
            ReviewVerdict::ReviewRequired
        } else if let Some(agreed) = consensus_comparable {
            if !agreed.supports_proposal {
                push_reason(&mut reasons, ReviewReason::ModelRejects);
                ReviewVerdict::AutoReject
            } else if !self.policy.automation_approved {
                push_reason(&mut reasons, ReviewReason::UncalibratedPolicy);
                ReviewVerdict::ReviewRequired
            } else {
                ReviewVerdict::AutoAccept
            }
        } else {
            push_reason(&mut reasons, ReviewReason::UnknownConfidence);
            ReviewVerdict::ReviewRequired
        };

        ReviewDecision {
            verdict,
            reasons,
            review_policy_digest: self.policy.review_policy_digest,
        }
    }
}
