//! Gerador determinístico de `ComplianceModelCard` para governança regulatória
//! (EU AI Act, NIST AI RMF, LGPD e Decreto 13.135/2026) com validação fail-closed.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Versão canônica do esquema de `ComplianceModelCard`.
pub const COMPLIANCE_CARD_SCHEMA_VERSION: &str = "arkhe.compliance_model_card.v1";

/// Erro fail-closed emitido quando evidências obrigatórias estão ausentes ou inválidas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComplianceCardError {
    /// Falha fechada quando falta uma evidência obrigatória (`workload_id`,
    /// `model_version`, `red_team_evaluation`, `lgpd_scope` ou `generated_at_utc`).
    MissingMandatoryEvidence { field: String },
    /// Evidência fornecida viola invariante estrutural do cartão.
    InvalidEvidence { field: String, reason: String },
    /// Erro inesperado durante a serialização canônica.
    SerializationError(String),
}

impl fmt::Display for ComplianceCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMandatoryEvidence { field } => {
                write!(f, "evidência obrigatória ausente: {field}")
            }
            Self::InvalidEvidence { field, reason } => {
                write!(f, "evidência inválida em {field}: {reason}")
            }
            Self::SerializationError(err) => {
                write!(f, "falha ao serializar ComplianceModelCard canônico: {err}")
            }
        }
    }
}

impl std::error::Error for ComplianceCardError {}

/// Entrada estruturada para geração determinística de `ComplianceModelCard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceCardInput {
    /// Identificador atestado do workload (obrigatório).
    pub workload_id: Option<String>,
    /// Versão canônica do modelo (obrigatório).
    pub model_version: Option<String>,
    /// Referência ou digest da avaliação red-team (obrigatório).
    pub red_team_evaluation: Option<String>,
    /// Escopo LGPD, base legal e política de consentimento (obrigatório).
    pub lgpd_scope: Option<String>,
    /// Timestamp UTC ISO-8601 fornecido explicitamente para garantir determinismo.
    pub generated_at_utc: String,
    /// Classificação de risco no EU AI Act (opcional; quando ausente fica pendente de revisão).
    pub eu_ai_act_risk_tier: Option<String>,
    /// Perfil/referência de mapeamento no NIST AI RMF (opcional).
    pub nist_ai_rmf_profile: Option<String>,
    /// Evidência de supervisão humana conforme Decreto 13.135/2026 (opcional).
    pub decree_13135_human_oversight: Option<String>,
    /// Controles regulatórios adicionais informados pelo chamador.
    pub additional_controls: Vec<RegulatoryControlStatus>,
}

/// Estado individual de um controle regulatório vinculado a evidência verificável.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RegulatoryControlStatus {
    /// Marco regulatório (ex.: `EU AI Act`, `NIST AI RMF`, `LGPD`, `Decreto 13.135/2026`).
    pub framework: String,
    /// Identificador estável do controle no marco regulatório.
    pub control_id: String,
    /// Estado epistêmico do controle (`attested`, `pending_review`, `non_compliant`).
    pub status: String,
    /// Referência verificável ou digest criptográfico da evidência.
    pub evidence_ref: String,
    /// Observações objetivas sobre limites ou escopo da evidência.
    pub notes: String,
}

/// Cartão de modelo de conformidade gerado de forma determinística.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceModelCard {
    /// Versão do esquema do cartão.
    pub schema_version: String,
    /// Identificador atestado do workload.
    pub workload_id: String,
    /// Versão canônica do modelo.
    pub model_version: String,
    /// Referência verificada da avaliação red-team.
    pub red_team_evaluation: String,
    /// Escopo LGPD e consentimento aplicável.
    pub lgpd_scope: String,
    /// Timestamp UTC explícito da geração.
    pub generated_at_utc: String,
    /// Lista ordenada de marcos regulatórios cobertos.
    pub frameworks: Vec<String>,
    /// Controles regulatórios ordenados deterministicamente.
    pub controls: Vec<RegulatoryControlStatus>,
    /// Representação JSON canônica (chaves ordenadas lexicograficamente).
    pub canonical_json: String,
    /// Relatório Markdown determinístico em português do Brasil (`pt-BR`).
    pub markdown: String,
    /// Digest SHA-256 em hexadecimal minúsculo calculado sobre `canonical_json`.
    pub sha256_digest: String,
}

impl ComplianceModelCard {
    /// Gera um `ComplianceModelCard` determinístico a partir das evidências fornecidas.
    ///
    /// Falha de modo fechado com `ComplianceCardError::MissingMandatoryEvidence` se
    /// faltar qualquer evidência obrigatória.
    pub fn generate(_input: &ComplianceCardInput) -> Result<Self, ComplianceCardError> {
        todo!("implementação determinística de ComplianceModelCard::generate pendente")
    }

    /// Verifica se `sha256_digest` corresponde exatamente ao hash SHA-256 de `canonical_json`.
    pub fn verify_digest(&self) -> bool {
        todo!("implementação de ComplianceModelCard::verify_digest pendente")
    }
}
