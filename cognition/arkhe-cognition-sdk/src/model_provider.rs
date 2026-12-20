//! Interface pura de provedores de modelo (`ModelProvider`) conforme
//! `docs/specs/model-provider-consensus.md`.
//!
//! Este módulo não detém chaves, não grava evidências, não libera efeitos e
//! não realiza I/O de rede.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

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
