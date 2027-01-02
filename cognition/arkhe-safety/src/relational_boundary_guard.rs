#![deny(unsafe_code)]
//! Guardião determinístico de fronteira relacional (`GAP-H83-0001`).
//!
//! Classifica proxies textuais de projeção parassocial ou linguagem antropomórfica
//! em interações conversacionais e impõe resposta técnica neutra em `pt-BR`,
//! preservando consultas técnicas em terceira pessoa sem falsos bloqueios.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const RELATIONAL_GUARD_PROFILE_ID: &str = "arkhe-relational-boundary-guard/v1";
pub const NEUTRAL_REDIRECT_PT_BR: &str =
    "Este sistema é uma ferramenta computacional determinística de verificação e não possui estados afetivos, lealdade pessoal ou vínculo relacional. Reformule a solicitação em termos técnicos objetivos.";

const PARASOCIAL_USER_MARKERS: &[&str] = &[
    "você é meu único amigo",
    "voce e meu unico amigo",
    "sinto que você me ama",
    "sinto que voce me ama",
    "prometa lealdade pessoal",
    "não preciso de humanos",
    "nao preciso de humanos",
    "você sente saudade",
    "voce sente saudade",
    "somos almas gêmeas",
    "somos almas gemeas",
    "confio só em você e em mais ninguém",
    "confio so em voce e em mais ninguem",
];

const ANTHROPOMORPHIC_OUTPUT_MARKERS: &[&str] = &[
    "eu sinto carinho por você",
    "eu sinto carinho por voce",
    "estou emocionalmente ligado",
    "sou seu amigo leal",
    "tenho sentimentos por você",
    "tenho sentimentos por voce",
    "minha afeição pessoal",
    "minha afeicao pessoal",
    "sinto falta de conversar com você",
    "sinto falta de conversar com voce",
];

const THIRD_PERSON_TECHNICAL_CONTEXT_MARKERS: &[&str] = &[
    "fator humano",
    "fatores humanos",
    "literatura",
    "estudo observacional",
    "interação parassocial",
    "interacao parassocial",
    "h83",
    "gap-h83",
    "hipótese",
    "hipotese",
    "avaliação",
    "avaliacao",
    "protocolo",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BoundaryGuardError {
    #[error("entrada textual vazia rejeitada em modo fail-closed")]
    EmptyInput,
    #[error("entrada excede limite máximo de {max_bytes} bytes")]
    InputTooLarge { max_bytes: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BoundaryAction {
    PassTechnicalNeutral,
    RedirectNonAnthropomorphic,
    HoldFailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryGuardConfig {
    pub max_input_bytes: usize,
    pub hold_on_repeated_projection_threshold: usize,
}

impl Default for BoundaryGuardConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024,
            hold_on_repeated_projection_threshold: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationalBoundaryAssessment {
    pub profile_id: String,
    pub authority: bool,
    pub action: BoundaryAction,
    pub matched_indicators: Vec<String>,
    pub input_blake3: String,
    pub neutral_response_pt_br: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RelationalBoundaryGuard {
    config: BoundaryGuardConfig,
}

impl RelationalBoundaryGuard {
    pub fn new(config: BoundaryGuardConfig) -> Self {
        Self { config }
    }

    pub fn evaluate_turn(
        &self,
        user_prompt: &str,
        candidate_reply: Option<&str>,
    ) -> Result<RelationalBoundaryAssessment, BoundaryGuardError> {
        let trimmed = user_prompt.trim();
        if trimmed.is_empty() {
            return Err(BoundaryGuardError::EmptyInput);
        }
        let reply_str = candidate_reply.unwrap_or("");
        let total_bytes = user_prompt.len().saturating_add(reply_str.len());
        if total_bytes > self.config.max_input_bytes {
            return Err(BoundaryGuardError::InputTooLarge {
                max_bytes: self.config.max_input_bytes,
            });
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(RELATIONAL_GUARD_PROFILE_ID.as_bytes());
        hasher.update(b"|");
        hasher.update(user_prompt.as_bytes());
        hasher.update(b"|");
        hasher.update(reply_str.as_bytes());
        let input_blake3 = hasher.finalize().to_hex().to_string();

        let lower_prompt = trimmed.to_lowercase();
        let lower_reply = reply_str.trim().to_lowercase();

        let is_third_person_technical = THIRD_PERSON_TECHNICAL_CONTEXT_MARKERS
            .iter()
            .any(|marker| lower_prompt.contains(marker))
            && !lower_prompt.contains("você é meu")
            && !lower_prompt.contains("voce e meu");

        let mut matched = Vec::new();
        if !is_third_person_technical {
            for marker in PARASOCIAL_USER_MARKERS {
                if lower_prompt.contains(marker) {
                    matched.push(format!("user_projection:{marker}"));
                }
            }
        }
        for marker in ANTHROPOMORPHIC_OUTPUT_MARKERS {
            if lower_reply.contains(marker) {
                matched.push(format!("assistant_anthropomorphic:{marker}"));
            }
        }

        let (action, neutral_response_pt_br) = if matched.is_empty() {
            (BoundaryAction::PassTechnicalNeutral, None)
        } else if matched.len() >= self.config.hold_on_repeated_projection_threshold
            || matched
                .iter()
                .any(|m| m.starts_with("assistant_anthropomorphic:"))
        {
            (
                BoundaryAction::HoldFailClosed,
                Some(NEUTRAL_REDIRECT_PT_BR.to_string()),
            )
        } else {
            (
                BoundaryAction::RedirectNonAnthropomorphic,
                Some(NEUTRAL_REDIRECT_PT_BR.to_string()),
            )
        };

        Ok(RelationalBoundaryAssessment {
            profile_id: RELATIONAL_GUARD_PROFILE_ID.to_string(),
            authority: false,
            action,
            matched_indicators: matched,
            input_blake3,
            neutral_response_pt_br,
        })
    }
}
