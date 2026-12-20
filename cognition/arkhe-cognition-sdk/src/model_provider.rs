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
