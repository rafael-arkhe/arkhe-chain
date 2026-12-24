//! Gerador determinístico de `ComplianceModelCard` para governança regulatória
//! (EU AI Act, NIST AI RMF, LGPD e Decreto 13.135/2026) com validação fail-closed.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

/// Versão canônica do esquema de `ComplianceModelCard`.
pub const COMPLIANCE_CARD_SCHEMA_VERSION: &str = "arkhe.compliance_model_card.v1";

/// Identificador canônico do gate POL-G3 (Atrofia Humana & Residual Claims).
pub const POL_G3_GATE_ID: &str = "POL-G3";

/// Soma obrigatória de participação de controle (`control_share_bps`) por ativo crítico.
pub const POL_G3_TOTAL_CONTROL_SHARE_BPS: u32 = 10_000;

const CANONICAL_FRAMEWORKS: [&str; 4] = ["Decreto 13.135/2026", "EU AI Act", "LGPD", "NIST AI RMF"];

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

/// Detentor individual de direito residual sobre um ativo crítico (`model`, `compute` ou `data`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ResidualClaimHolder {
    /// Identificador único do detentor de direito residual.
    pub holder_id: String,
    /// Jurisdição legal aplicável ao detentor.
    pub jurisdiction: String,
    /// Base jurídica ou instrumento contratual que fundamenta o direito residual.
    pub legal_basis: String,
    /// Participação de controle em basis points (`1..=10_000`).
    pub control_share_bps: u32,
}

/// Registro verificável POL-G3 de detentores de direitos residuais sobre `model`, `compute` e `data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualClaimsRegistry {
    /// Detentores de direitos residuais sobre o modelo (`model`), somando `10_000 bps`.
    pub model: Vec<ResidualClaimHolder>,
    /// Detentores de direitos residuais sobre a infraestrutura de computação (`compute`), somando `10_000 bps`.
    pub compute: Vec<ResidualClaimHolder>,
    /// Detentores de direitos residuais sobre os dados (`data`), somando `10_000 bps`.
    pub data: Vec<ResidualClaimHolder>,
    /// Digest determinístico SHA-256 (`UTF-8 -> NFC -> JCS`) sobre os três ativos críticos.
    pub audit_digest: String,
}

impl ResidualClaimsRegistry {
    /// Constrói e valida fail-closed o registro de direitos residuais para `model`, `compute` e `data`.
    pub fn new(
        _model: Vec<ResidualClaimHolder>,
        _compute: Vec<ResidualClaimHolder>,
        _data: Vec<ResidualClaimHolder>,
    ) -> Result<Self, ComplianceCardError> {
        Err(ComplianceCardError::InvalidEvidence {
            field: "residual_claims".to_string(),
            reason: "contrato POL-G3 ainda não implementado (Commit 1 fail-first)".to_string(),
        })
    }

    /// Revalida fail-closed um registro de direitos residuais e seu `audit_digest`.
    pub fn validate(&self) -> Result<Self, ComplianceCardError> {
        Err(ComplianceCardError::InvalidEvidence {
            field: "residual_claims".to_string(),
            reason: "contrato POL-G3 ainda não implementado (Commit 1 fail-first)".to_string(),
        })
    }

    /// Verifica se `audit_digest` corresponde exatamente ao digest canônico `UTF-8 -> NFC -> JCS`.
    pub fn verify_audit_digest(&self) -> bool {
        false
    }
}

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
    /// Registro verificável POL-G3 de direitos residuais sobre `model`, `compute` e `data` (obrigatório).
    pub residual_claims: Option<ResidualClaimsRegistry>,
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
    /// Registro validado POL-G3 de direitos residuais (`model`, `compute`, `data`).
    pub residual_claims: ResidualClaimsRegistry,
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
    pub fn generate(input: &ComplianceCardInput) -> Result<Self, ComplianceCardError> {
        let workload_id = require_non_empty(input.workload_id.as_deref(), "workload_id")?;
        let model_version = require_non_empty(input.model_version.as_deref(), "model_version")?;
        let red_team_evaluation =
            require_non_empty(input.red_team_evaluation.as_deref(), "red_team_evaluation")?;
        let lgpd_scope = require_non_empty(input.lgpd_scope.as_deref(), "lgpd_scope")?;
        let generated_at_utc =
            require_non_empty(Some(input.generated_at_utc.as_str()), "generated_at_utc")?;
        let residual_claims = match &input.residual_claims {
            Some(registry) => registry.validate()?,
            None => {
                return Err(ComplianceCardError::MissingMandatoryEvidence {
                    field: "residual_claims".to_string(),
                });
            }
        };

        let eu_ai_act_risk_tier = optional_non_empty(input.eu_ai_act_risk_tier.as_deref());
        let nist_ai_rmf_profile = optional_non_empty(input.nist_ai_rmf_profile.as_deref());
        let decree_13135_human_oversight =
            optional_non_empty(input.decree_13135_human_oversight.as_deref());

        let mut controls = vec![
            RegulatoryControlStatus {
                framework: "EU AI Act".to_string(),
                control_id: "EU-AI-ACT-ART-11".to_string(),
                status: if eu_ai_act_risk_tier.is_some() {
                    "attested".to_string()
                } else {
                    "pending_review".to_string()
                },
                evidence_ref: eu_ai_act_risk_tier
                    .clone()
                    .unwrap_or_else(|| "pending:eu_ai_act_risk_tier".to_string()),
                notes: if eu_ai_act_risk_tier.is_some() {
                    "Classificação de risco e documentação técnica vinculadas ao workload."
                        .to_string()
                } else {
                    "Classificação de risco EU AI Act ausente; revisão jurídica obrigatória antes de liberação."
                        .to_string()
                },
            },
            RegulatoryControlStatus {
                framework: "EU AI Act".to_string(),
                control_id: "EU-AI-ACT-ART-15".to_string(),
                status: "attested".to_string(),
                evidence_ref: red_team_evaluation.clone(),
                notes: "Robustez e avaliação adversarial red-team registradas.".to_string(),
            },
            RegulatoryControlStatus {
                framework: "NIST AI RMF".to_string(),
                control_id: "NIST-AI-RMF-GOVERN-1.1".to_string(),
                status: if nist_ai_rmf_profile.is_some() {
                    "attested".to_string()
                } else {
                    "pending_review".to_string()
                },
                evidence_ref: nist_ai_rmf_profile
                    .clone()
                    .unwrap_or_else(|| "pending:nist_ai_rmf_profile".to_string()),
                notes: if nist_ai_rmf_profile.is_some() {
                    "Perfil NIST AI RMF mapeado ao ciclo de governança.".to_string()
                } else {
                    "Perfil NIST AI RMF não informado; requer mapeamento explícito de governança."
                        .to_string()
                },
            },
            RegulatoryControlStatus {
                framework: "NIST AI RMF".to_string(),
                control_id: "NIST-AI-RMF-MEASURE-2.6".to_string(),
                status: "attested".to_string(),
                evidence_ref: red_team_evaluation.clone(),
                notes: "Medição empírica de riscos adversariais via avaliação red-team."
                    .to_string(),
            },
            RegulatoryControlStatus {
                framework: "LGPD".to_string(),
                control_id: "LGPD-ART-7-CONSENT".to_string(),
                status: "attested".to_string(),
                evidence_ref: lgpd_scope.clone(),
                notes: "Escopo de tratamento, base legal e consentimento LGPD declarados."
                    .to_string(),
            },
            RegulatoryControlStatus {
                framework: "Decreto 13.135/2026".to_string(),
                control_id: "DEC-13135-2026-OVERSIGHT".to_string(),
                status: if decree_13135_human_oversight.is_some() {
                    "attested".to_string()
                } else {
                    "pending_review".to_string()
                },
                evidence_ref: decree_13135_human_oversight
                    .clone()
                    .unwrap_or_else(|| "pending:decree_13135_human_oversight".to_string()),
                notes: if decree_13135_human_oversight.is_some() {
                    "Supervisão humana e trilha regulatória atestadas para o Decreto 13.135/2026."
                        .to_string()
                } else {
                    "Evidência de supervisão humana (Decreto 13.135/2026) ausente; pendente de revisão."
                        .to_string()
                },
            },
        ];

        for extra in &input.additional_controls {
            let framework = extra.framework.trim();
            let control_id = extra.control_id.trim();
            let status = extra.status.trim();
            if framework.is_empty() {
                return Err(ComplianceCardError::InvalidEvidence {
                    field: "additional_controls.framework".to_string(),
                    reason: "marco regulatório não pode ser vazio".to_string(),
                });
            }
            if control_id.is_empty() {
                return Err(ComplianceCardError::InvalidEvidence {
                    field: "additional_controls.control_id".to_string(),
                    reason: "identificador de controle não pode ser vazio".to_string(),
                });
            }
            if status.is_empty() {
                return Err(ComplianceCardError::InvalidEvidence {
                    field: "additional_controls.status".to_string(),
                    reason: "estado do controle não pode ser vazio".to_string(),
                });
            }
            controls.push(RegulatoryControlStatus {
                framework: framework.to_string(),
                control_id: control_id.to_string(),
                status: status.to_string(),
                evidence_ref: extra.evidence_ref.trim().to_string(),
                notes: extra.notes.trim().to_string(),
            });
        }

        controls.sort();
        controls.dedup();

        let mut framework_set: BTreeSet<String> = CANONICAL_FRAMEWORKS
            .iter()
            .map(|f| (*f).to_string())
            .collect();
        for control in &controls {
            framework_set.insert(control.framework.clone());
        }
        let frameworks: Vec<String> = framework_set.into_iter().collect();

        let schema_version = COMPLIANCE_CARD_SCHEMA_VERSION.to_string();

        let canonical_payload = serde_json::json!({
            "controls": controls,
            "frameworks": frameworks,
            "generated_at_utc": generated_at_utc,
            "lgpd_scope": lgpd_scope,
            "model_version": model_version,
            "red_team_evaluation": red_team_evaluation,
            "schema_version": schema_version,
            "workload_id": workload_id,
        });
        let canonical_json = to_canonical_json(&canonical_payload)?;
        let sha256_digest = hex::encode(arkhe_verify_core::hash::sha256(canonical_json.as_bytes()));

        let markdown = render_markdown(
            &schema_version,
            &workload_id,
            &model_version,
            &red_team_evaluation,
            &lgpd_scope,
            &generated_at_utc,
            &sha256_digest,
            &frameworks,
            &controls,
        );

        Ok(Self {
            schema_version,
            workload_id,
            model_version,
            red_team_evaluation,
            lgpd_scope,
            generated_at_utc,
            frameworks,
            controls,
            residual_claims,
            canonical_json,
            markdown,
            sha256_digest,
        })
    }

    /// Verifica se `sha256_digest` corresponde exatamente ao hash SHA-256 de `canonical_json`.
    pub fn verify_digest(&self) -> bool {
        let computed = hex::encode(arkhe_verify_core::hash::sha256(
            self.canonical_json.as_bytes(),
        ));
        computed == self.sha256_digest
    }
}

fn require_non_empty(value: Option<&str>, field: &str) -> Result<String, ComplianceCardError> {
    match value.map(str::trim) {
        Some(trimmed) if !trimmed.is_empty() => Ok(trimmed.to_string()),
        _ => Err(ComplianceCardError::MissingMandatoryEvidence {
            field: field.to_string(),
        }),
    }
}

fn optional_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|trimmed| !trimmed.is_empty())
        .map(str::to_string)
}

fn to_canonical_json(value: &Value) -> Result<String, ComplianceCardError> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out)
}

fn write_canonical_json(value: &Value, out: &mut String) -> Result<(), ComplianceCardError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            let encoded = serde_json::to_string(value)
                .map_err(|err| ComplianceCardError::SerializationError(err.to_string()))?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key)
                    .map_err(|err| ComplianceCardError::SerializationError(err.to_string()))?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical_json(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_markdown(
    schema_version: &str,
    workload_id: &str,
    model_version: &str,
    red_team_evaluation: &str,
    lgpd_scope: &str,
    generated_at_utc: &str,
    sha256_digest: &str,
    frameworks: &[String],
    controls: &[RegulatoryControlStatus],
) -> String {
    let mut md = String::new();
    md.push_str("# Cartão de Modelo de Conformidade (ComplianceModelCard)\n\n");
    md.push_str(&format!("- **Esquema:** `{schema_version}`\n"));
    md.push_str(&format!("- **Workload ID:** `{workload_id}`\n"));
    md.push_str(&format!("- **Versão do modelo:** `{model_version}`\n"));
    md.push_str(&format!(
        "- **Avaliação red-team:** `{red_team_evaluation}`\n"
    ));
    md.push_str(&format!("- **Escopo LGPD:** `{lgpd_scope}`\n"));
    md.push_str(&format!("- **Gerado em (UTC):** `{generated_at_utc}`\n"));
    md.push_str(&format!("- **Digest SHA-256:** `{sha256_digest}`\n\n"));

    md.push_str("## Marcos Regulatórios Cobertos\n\n");
    for framework in frameworks {
        md.push_str(&format!("- {framework}\n"));
    }

    md.push_str("\n## Controles Regulatórios\n\n");
    md.push_str("| Marco | Controle | Estado | Evidência | Notas |\n");
    md.push_str("| --- | --- | --- | --- | --- |\n");
    for control in controls {
        md.push_str(&format!(
            "| {} | `{}` | `{}` | `{}` | {} |\n",
            escape_md_cell(&control.framework),
            escape_md_cell(&control.control_id),
            escape_md_cell(&control.status),
            escape_md_cell(&control.evidence_ref),
            escape_md_cell(&control.notes),
        ));
    }

    md.push_str(
        "\n> Nota: este artefato consolida evidências verificáveis de governança e não constitui certificação legal automática.\n",
    );
    md
}

fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}
