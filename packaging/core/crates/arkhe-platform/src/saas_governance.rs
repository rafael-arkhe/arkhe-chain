//! Registro versionado de métricas SaaS em margem de contribuição, catálogo
//! canônico de portões de receita (`S-G1`–`S-G15`), contratos fail-closed de
//! descoberta/GTM/instrumentação (`M-S5`–`M-S10`) e política fail-closed de
//! grandfathering por coorte, grants expiratórios e feature flags de
//! pricing/entitlement (`M-S11`–`M-S14`, `M-S19`–`M-S21`).
//!
//! Todos os valores monetários são representados em unidades mínimas inteiras
//! (`i64`, ex.: centavos) e taxas/razões em pontos-base (`bps`, onde
//! `10_000 bps = 100,00%` ou `1,00x`) ou centésimos de mês (`_x100`), evitando
//! imprecisão de ponto flutuante (`f64`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Identificador de esquema para artefatos de governança SaaS.
pub const SAAS_GOVERNANCE_SCHEMA: &str = "arkhe-saas-governance/v1";
/// Identificador de esquema para decisão pré-condicional de pricing/coorte/grandfathering.
pub const PRICING_GATE_DECISION_SCHEMA: &str = "arkhe-pricing-gate-decision/v1";

const BPS_SCALE: i128 = 10_000;
const MONTHS_PER_YEAR: i128 = 12;
const HUNDREDTHS_SCALE: i128 = 100;

fn is_valid_token(raw: &str, max_len: usize) -> bool {
    !raw.is_empty() && raw.len() <= max_len && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn is_valid_currency(raw: &str) -> bool {
    raw.len() == 3 && raw.bytes().all(|b| b.is_ascii_uppercase())
}

fn looks_like_signup_date_predicate(cohort_id: &str) -> bool {
    let lower = cohort_id.to_ascii_lowercase();
    lower.contains('=')
        || lower.contains('<')
        || lower.contains('>')
        || lower.contains("signup_date")
        || lower.contains("signup_at")
        || lower.contains("created_at")
        || lower.contains("registered_at")
        || lower.contains("data_cadastro")
}

fn checked_i64(value: i128, op: &'static str) -> Result<i64, SaasGovernanceError> {
    i64::try_from(value).map_err(|_| SaasGovernanceError::NumericOverflow(op))
}

/// Erros fail-closed de métricas SaaS, grandfathering, grants e validação de boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaasGovernanceError {
    /// Versão de definição ausente, inválida ou não registrada no `SaasMetricsRegistry`.
    UnknownOrMissingDefinitionVersion(String),
    /// Tentativa de registrar definição de métrica com `deductions_required = false`
    /// ou conflito de imutabilidade para versão já registrada.
    InvalidMetricDefinition(String),
    /// Entrada vazia ou inválida para cálculo de métrica SaaS.
    EmptyInput(&'static str),
    /// Valor monetário negativo onde se exige valor não negativo.
    NegativeAmount { field: &'static str, value: i64 },
    /// Moeda inválida ou divergente entre registros agregados.
    CurrencyMismatch { expected: String, found: String },
    /// Deduções obrigatórias (PSP, impostos e inferência IA) não contabilizadas.
    MissingMandatoryDeductions,
    /// Base de receita ou CAC não positiva para razão/payback.
    NonPositiveDenominator { field: &'static str, value: i64 },
    /// Componentes de retenção inválidos (ex.: contração + churn > MRR inicial).
    InvalidRetentionComponents(String),
    /// Fórmula ingênua `1/churn` proibida (especialmente em base jovem).
    NaiveInverseChurnProhibited {
        cohort_age_months: u32,
        monthly_churn_bps: u32,
    },
    /// Margem de contribuição não positiva impede cálculo de LTV ou payback.
    NonPositiveContributionMargin { contribution_margin_minor: i64 },
    /// Estouro aritmético inteiro durante o cálculo.
    NumericOverflow(&'static str),
    /// Política de coorte inválida ou contendo predicado de comparação por data exata.
    InvalidCohortPolicy(String),
    /// Coorte duplicada na configuração de boot.
    DuplicateCohortId(String),
    /// Plano inexistente no catálogo atual de entitlements.
    UnknownPlanTier(String),
    /// `M-S21`: grandfathering redundante para funcionalidade já permitida no plano atual.
    RedundantGrandfathering {
        cohort_id: String,
        plan_tier: String,
        feature: String,
    },
    /// Exceção pontual (`ExpiringGrant`) inválida ou sem janela de expiração válida.
    InvalidGrant(String),
    /// `M-S21`: feature flag de pricing/entitlement sem `owner` definido.
    FlagMissingOwner { flag_key: String },
    /// `M-S21`: feature flag de pricing/entitlement sem `expiry` (`expires_at`).
    FlagMissingExpiry { flag_key: String },
    /// `M-S21`: feature flag de pricing/entitlement já expirada no boot.
    FlagExpiredAtBoot {
        flag_key: String,
        expires_at: DateTime<Utc>,
        boot_at: DateTime<Utc>,
    },
    /// Feature flag inválida ou duplicada na configuração de boot.
    InvalidFlag(String),
    /// `M-S5`: critério de kill/pivot de MVP ausente, inválido ou violado.
    InvalidMvpKillCriteria(String),
    /// `M-S6`: qualificação de ICP ou evidência primária de descoberta insuficiente.
    InvalidDiscoveryIcp(String),
    /// `M-S7` / `M-S8`: declaração ou critério de escala de movimento GTM (`PLG`/`SLG`) inválido.
    InvalidGtmMotion(String),
    /// `M-S9` / `M-S10`: contrato ou evolução de instrumentação versionada inválido.
    InvalidInstrumentationContract(String),
}

impl fmt::Display for SaasGovernanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOrMissingDefinitionVersion(v) => write!(
                f,
                "FAIL_CLOSED: definition_version ausente ou não registrada: '{v}'"
            ),
            Self::InvalidMetricDefinition(msg) => {
                write!(f, "FAIL_CLOSED: definição de métrica inválida: {msg}")
            }
            Self::EmptyInput(ctx) => write!(f, "FAIL_CLOSED: entrada vazia para {ctx}"),
            Self::NegativeAmount { field, value } => {
                write!(f, "FAIL_CLOSED: campo '{field}' não pode ser negativo ({value})")
            }
            Self::CurrencyMismatch { expected, found } => write!(
                f,
                "FAIL_CLOSED: moeda divergente (esperada '{expected}', encontrada '{found}')"
            ),
            Self::MissingMandatoryDeductions => write!(
                f,
                "FAIL_CLOSED: deduções obrigatórias de PSP, impostos e inferência IA não foram contabilizadas"
            ),
            Self::NonPositiveDenominator { field, value } => {
                write!(f, "FAIL_CLOSED: campo '{field}' deve ser positivo ({value})")
            }
            Self::InvalidRetentionComponents(msg) => {
                write!(f, "FAIL_CLOSED: componentes de retenção inválidos: {msg}")
            }
            Self::NaiveInverseChurnProhibited {
                cohort_age_months,
                monthly_churn_bps,
            } => write!(
                f,
                "FAIL_CLOSED: fórmula ingênua 1/churn é proibida (idade da coorte={cohort_age_months}m, churn={monthly_churn_bps}bps); utilize coorte realizada ou mediana de sobrevivência"
            ),
            Self::NonPositiveContributionMargin {
                contribution_margin_minor,
            } => write!(
                f,
                "FAIL_CLOSED: margem de contribuição não positiva ({contribution_margin_minor}); cálculo bloqueado"
            ),
            Self::NumericOverflow(op) => {
                write!(f, "FAIL_CLOSED: estouro aritmético em {op}")
            }
            Self::InvalidCohortPolicy(msg) => {
                write!(f, "FAIL_CLOSED: política de coorte inválida: {msg}")
            }
            Self::DuplicateCohortId(id) => {
                write!(f, "FAIL_CLOSED: cohort_id duplicado no boot: '{id}'")
            }
            Self::UnknownPlanTier(tier) => {
                write!(f, "FAIL_CLOSED: plan_tier desconhecido no catálogo atual: '{tier}'")
            }
            Self::RedundantGrandfathering {
                cohort_id,
                plan_tier,
                feature,
            } => write!(
                f,
                "FAIL_CLOSED: grandfathering redundante no boot para coorte '{cohort_id}' no plano '{plan_tier}': funcionalidade '{feature}' já é permitida no plano atual"
            ),
            Self::InvalidGrant(msg) => write!(f, "FAIL_CLOSED: grant inválido: {msg}"),
            Self::FlagMissingOwner { flag_key } => write!(
                f,
                "FAIL_CLOSED: feature flag '{flag_key}' exige owner não vazio no boot"
            ),
            Self::FlagMissingExpiry { flag_key } => write!(
                f,
                "FAIL_CLOSED: feature flag '{flag_key}' exige expires_at obrigatório no boot"
            ),
            Self::FlagExpiredAtBoot {
                flag_key,
                expires_at,
                boot_at,
            } => write!(
                f,
                "FAIL_CLOSED: feature flag '{flag_key}' já expirada no boot (expires_at={expires_at}, boot_at={boot_at})"
            ),
            Self::InvalidFlag(msg) => write!(f, "FAIL_CLOSED: feature flag inválida: {msg}"),
            Self::InvalidMvpKillCriteria(msg) => {
                write!(f, "FAIL_CLOSED (M-S5): critério de kill de MVP inválido: {msg}")
            }
            Self::InvalidDiscoveryIcp(msg) => {
                write!(f, "FAIL_CLOSED (M-S6): evidência de ICP/descoberta inválida: {msg}")
            }
            Self::InvalidGtmMotion(msg) => {
                write!(f, "FAIL_CLOSED (M-S7/M-S8): declaração GTM PLG/SLG inválida: {msg}")
            }
            Self::InvalidInstrumentationContract(msg) => {
                write!(
                    f,
                    "FAIL_CLOSED (M-S9/M-S10): contrato de instrumentação versionada inválido: {msg}"
                )
            }
        }
    }
}

impl std::error::Error for SaasGovernanceError {}

/// Versão canônica de definição de métricas SaaS (`M-S11`–`M-S14`).
///
/// Toda emissão de `MRR`, `ARR`, `NRR`, `GRR`, `LTV/CAC` e `CAC payback`
/// exige uma `MetricDefinitionVersion` registrada com deduções obrigatórias
/// de PSP, impostos e inferência IA.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MetricDefinitionVersion {
    pub version: String,
    pub effective_from: DateTime<Utc>,
    pub formula_notes: String,
    pub deductions_required: bool,
}

impl MetricDefinitionVersion {
    /// Valida integridade da versão de definição de métrica (fail-closed).
    pub fn validate(&self) -> Result<(), SaasGovernanceError> {
        if !is_valid_token(&self.version, 64) {
            return Err(SaasGovernanceError::InvalidMetricDefinition(
                "version deve ser não vazia, ASCII gráfico e ter no máximo 64 caracteres".into(),
            ));
        }
        if self.formula_notes.trim().is_empty() {
            return Err(SaasGovernanceError::InvalidMetricDefinition(
                "formula_notes é obrigatório".into(),
            ));
        }
        if !self.deductions_required {
            return Err(SaasGovernanceError::InvalidMetricDefinition(
                "deductions_required deve ser true (PSP, impostos e inferência IA são obrigatórios)"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Entrada de margem de contribuição em unidades monetárias inteiras (`i64`).
///
/// Deduz explicitamente taxas de PSP, impostos e custo variável de inferência IA
/// da receita recorrente bruta.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContributionMarginInput {
    pub currency: String,
    pub gross_recurring_revenue_minor: i64,
    pub psp_fees_minor: i64,
    pub taxes_minor: i64,
    pub ai_inference_cost_minor: i64,
    pub deductions_accounted: bool,
}

impl ContributionMarginInput {
    /// Valida a entrada de margem de contribuição (moeda, valores não negativos e deduções contabilizadas).
    pub fn validate(&self) -> Result<(), SaasGovernanceError> {
        if !is_valid_currency(&self.currency) {
            return Err(SaasGovernanceError::CurrencyMismatch {
                expected: "ISO-4217 (3 letras maiúsculas)".into(),
                found: self.currency.clone(),
            });
        }
        if !self.deductions_accounted {
            return Err(SaasGovernanceError::MissingMandatoryDeductions);
        }
        for (field, value) in [
            (
                "gross_recurring_revenue_minor",
                self.gross_recurring_revenue_minor,
            ),
            ("psp_fees_minor", self.psp_fees_minor),
            ("taxes_minor", self.taxes_minor),
            ("ai_inference_cost_minor", self.ai_inference_cost_minor),
        ] {
            if value < 0 {
                return Err(SaasGovernanceError::NegativeAmount { field, value });
            }
        }
        Ok(())
    }

    /// Calcula a margem de contribuição líquida: `bruta - PSP - impostos - inferência IA`.
    pub fn net_contribution_margin_minor(&self) -> Result<i64, SaasGovernanceError> {
        self.validate()?;
        let net = i128::from(self.gross_recurring_revenue_minor)
            - i128::from(self.psp_fees_minor)
            - i128::from(self.taxes_minor)
            - i128::from(self.ai_inference_cost_minor);
        checked_i64(net, "net_contribution_margin_minor")
    }

    /// Calcula a razão de margem de contribuição em pontos-base (`10_000 bps = 100%`).
    pub fn contribution_margin_bps(&self) -> Result<i64, SaasGovernanceError> {
        let net = self.net_contribution_margin_minor()?;
        if self.gross_recurring_revenue_minor <= 0 {
            return Err(SaasGovernanceError::NonPositiveDenominator {
                field: "gross_recurring_revenue_minor",
                value: self.gross_recurring_revenue_minor,
            });
        }
        let numerator =
            i128::from(net)
                .checked_mul(BPS_SCALE)
                .ok_or(SaasGovernanceError::NumericOverflow(
                    "contribution_margin_bps",
                ))?;
        let bps = numerator / i128::from(self.gross_recurring_revenue_minor);
        checked_i64(bps, "contribution_margin_bps")
    }
}

/// Relatório versionado de `MRR` e `ARR` em margem de contribuição.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MrrArrReport {
    pub definition_version: String,
    pub currency: String,
    pub gross_mrr_minor: i64,
    pub total_psp_fees_minor: i64,
    pub total_taxes_minor: i64,
    pub total_ai_inference_cost_minor: i64,
    pub contribution_mrr_minor: i64,
    pub contribution_arr_minor: i64,
}

/// Entrada para cálculo de `NRR` e `GRR` em margem de contribuição.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetentionCohortInput {
    pub currency: String,
    pub starting_contribution_mrr_minor: i64,
    pub expansion_contribution_mrr_minor: i64,
    pub contraction_contribution_mrr_minor: i64,
    pub churned_contribution_mrr_minor: i64,
}

/// Relatório versionado de `GRR` e `NRR` em pontos-base (`10_000 bps = 100%`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetentionReport {
    pub definition_version: String,
    pub currency: String,
    pub starting_contribution_mrr_minor: i64,
    pub ending_contribution_mrr_minor: i64,
    pub grr_bps: i64,
    pub nrr_bps: i64,
}

/// Metodologia permitida para estimativa de LTV em `LTV/CAC`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum LtvMethod {
    /// Coorte realizada: margem de contribuição acumulada efetivamente observada por cliente.
    RealizedCohort {
        cohort_id: String,
        cohort_age_months: u32,
        observed_cumulative_contribution_margin_minor: i64,
    },
    /// Mediana de sobrevivência empírica multiplicada pela margem de contribuição mensal.
    SurvivalMedian {
        cohort_id: String,
        cohort_age_months: u32,
        monthly_contribution_margin: ContributionMarginInput,
        /// Mediana de sobrevivência em centésimos de mês (ex.: `1_850` = `18,50` meses).
        median_survival_months_x100: u32,
    },
    /// Fórmula ingênua `1/churn` — bloqueada fail-closed pelo motor canônico.
    NaiveInverseChurn {
        cohort_age_months: u32,
        monthly_churn_bps: u32,
    },
}

/// Entrada para cálculo versionado de `LTV/CAC`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LtvCacInput {
    pub currency: String,
    pub cac_minor: i64,
    pub method: LtvMethod,
}

/// Relatório versionado de `LTV/CAC` (`ltv_to_cac_bps`: `10_000 = 1,00x`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LtvCacReport {
    pub definition_version: String,
    pub currency: String,
    pub methodology: String,
    pub ltv_minor: i64,
    pub cac_minor: i64,
    pub ltv_to_cac_bps: i64,
}

/// Entrada para cálculo versionado de `CAC payback` em margem de contribuição.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CacPaybackInput {
    pub cac_minor: i64,
    pub monthly_contribution_margin: ContributionMarginInput,
}

/// Relatório versionado de `CAC payback` em centésimos de mês (`payback_months_x100`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CacPaybackReport {
    pub definition_version: String,
    pub currency: String,
    pub cac_minor: i64,
    pub monthly_contribution_margin_minor: i64,
    /// Meses de payback em centésimos arredondados para cima (fail-closed).
    pub payback_months_x100: i64,
}

/// Registro imutável de definições versionadas de métricas SaaS (`M-S11`–`M-S14`).
#[derive(Debug, Clone, Default)]
pub struct SaasMetricsRegistry {
    definitions: BTreeMap<String, MetricDefinitionVersion>,
}

impl SaasMetricsRegistry {
    /// Cria um novo registro vazio de definições versionadas.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra uma `MetricDefinitionVersion` imutável após validação fail-closed.
    pub fn register(
        &mut self,
        definition: MetricDefinitionVersion,
    ) -> Result<(), SaasGovernanceError> {
        definition.validate()?;
        if let Some(existing) = self.definitions.get(&definition.version) {
            if existing == &definition {
                return Ok(());
            }
            return Err(SaasGovernanceError::InvalidMetricDefinition(format!(
                "versão '{}' já registrada com definição divergente (imutabilidade violada)",
                definition.version
            )));
        }
        self.definitions
            .insert(definition.version.clone(), definition);
        Ok(())
    }

    /// Recupera uma definição registrada por identificador de versão.
    pub fn get(&self, version: &str) -> Option<&MetricDefinitionVersion> {
        self.definitions.get(version)
    }

    fn require_version(
        &self,
        definition_version: &str,
    ) -> Result<&MetricDefinitionVersion, SaasGovernanceError> {
        let trimmed = definition_version.trim();
        if trimmed.is_empty() {
            return Err(SaasGovernanceError::UnknownOrMissingDefinitionVersion(
                definition_version.to_string(),
            ));
        }
        let def = self.definitions.get(trimmed).ok_or_else(|| {
            SaasGovernanceError::UnknownOrMissingDefinitionVersion(trimmed.to_string())
        })?;
        def.validate()?;
        Ok(def)
    }

    /// Calcula `MRR` e `ARR` em margem de contribuição vinculados a `definition_version`.
    pub fn compute_mrr_arr(
        &self,
        definition_version: &str,
        subscriptions: &[ContributionMarginInput],
    ) -> Result<MrrArrReport, SaasGovernanceError> {
        let def = self.require_version(definition_version)?;
        if subscriptions.is_empty() {
            return Err(SaasGovernanceError::EmptyInput("subscriptions"));
        }
        let expected_currency = subscriptions[0].currency.clone();
        let mut gross_sum: i128 = 0;
        let mut psp_sum: i128 = 0;
        let mut tax_sum: i128 = 0;
        let mut ai_sum: i128 = 0;
        let mut contribution_sum: i128 = 0;

        for item in subscriptions {
            item.validate()?;
            if item.currency != expected_currency {
                return Err(SaasGovernanceError::CurrencyMismatch {
                    expected: expected_currency,
                    found: item.currency.clone(),
                });
            }
            let net = item.net_contribution_margin_minor()?;
            gross_sum = gross_sum
                .checked_add(i128::from(item.gross_recurring_revenue_minor))
                .ok_or(SaasGovernanceError::NumericOverflow("gross_mrr_minor"))?;
            psp_sum = psp_sum
                .checked_add(i128::from(item.psp_fees_minor))
                .ok_or(SaasGovernanceError::NumericOverflow("total_psp_fees_minor"))?;
            tax_sum = tax_sum
                .checked_add(i128::from(item.taxes_minor))
                .ok_or(SaasGovernanceError::NumericOverflow("total_taxes_minor"))?;
            ai_sum = ai_sum
                .checked_add(i128::from(item.ai_inference_cost_minor))
                .ok_or(SaasGovernanceError::NumericOverflow(
                    "total_ai_inference_cost_minor",
                ))?;
            contribution_sum = contribution_sum.checked_add(i128::from(net)).ok_or(
                SaasGovernanceError::NumericOverflow("contribution_mrr_minor"),
            )?;
        }

        let contribution_arr = contribution_sum.checked_mul(MONTHS_PER_YEAR).ok_or(
            SaasGovernanceError::NumericOverflow("contribution_arr_minor"),
        )?;

        Ok(MrrArrReport {
            definition_version: def.version.clone(),
            currency: expected_currency,
            gross_mrr_minor: checked_i64(gross_sum, "gross_mrr_minor")?,
            total_psp_fees_minor: checked_i64(psp_sum, "total_psp_fees_minor")?,
            total_taxes_minor: checked_i64(tax_sum, "total_taxes_minor")?,
            total_ai_inference_cost_minor: checked_i64(ai_sum, "total_ai_inference_cost_minor")?,
            contribution_mrr_minor: checked_i64(contribution_sum, "contribution_mrr_minor")?,
            contribution_arr_minor: checked_i64(contribution_arr, "contribution_arr_minor")?,
        })
    }

    /// Calcula `GRR` e `NRR` em margem de contribuição vinculados a `definition_version`.
    pub fn compute_retention(
        &self,
        definition_version: &str,
        input: &RetentionCohortInput,
    ) -> Result<RetentionReport, SaasGovernanceError> {
        let def = self.require_version(definition_version)?;
        if !is_valid_currency(&input.currency) {
            return Err(SaasGovernanceError::CurrencyMismatch {
                expected: "ISO-4217 (3 letras maiúsculas)".into(),
                found: input.currency.clone(),
            });
        }
        if input.starting_contribution_mrr_minor <= 0 {
            return Err(SaasGovernanceError::NonPositiveDenominator {
                field: "starting_contribution_mrr_minor",
                value: input.starting_contribution_mrr_minor,
            });
        }
        for (field, value) in [
            (
                "expansion_contribution_mrr_minor",
                input.expansion_contribution_mrr_minor,
            ),
            (
                "contraction_contribution_mrr_minor",
                input.contraction_contribution_mrr_minor,
            ),
            (
                "churned_contribution_mrr_minor",
                input.churned_contribution_mrr_minor,
            ),
        ] {
            if value < 0 {
                return Err(SaasGovernanceError::NegativeAmount { field, value });
            }
        }

        let starting = i128::from(input.starting_contribution_mrr_minor);
        let expansion = i128::from(input.expansion_contribution_mrr_minor);
        let contraction = i128::from(input.contraction_contribution_mrr_minor);
        let churned = i128::from(input.churned_contribution_mrr_minor);

        let losses = contraction
            .checked_add(churned)
            .ok_or(SaasGovernanceError::NumericOverflow("retention_losses"))?;
        if losses > starting {
            return Err(SaasGovernanceError::InvalidRetentionComponents(format!(
                "contração + churn ({losses}) excede o MRR inicial em margem de contribuição ({starting})"
            )));
        }

        let retained_gross = starting - losses;
        let ending_net =
            retained_gross
                .checked_add(expansion)
                .ok_or(SaasGovernanceError::NumericOverflow(
                    "ending_contribution_mrr_minor",
                ))?;

        let grr_bps = retained_gross
            .checked_mul(BPS_SCALE)
            .ok_or(SaasGovernanceError::NumericOverflow("grr_bps"))?
            / starting;
        let nrr_bps = ending_net
            .checked_mul(BPS_SCALE)
            .ok_or(SaasGovernanceError::NumericOverflow("nrr_bps"))?
            / starting;

        Ok(RetentionReport {
            definition_version: def.version.clone(),
            currency: input.currency.clone(),
            starting_contribution_mrr_minor: input.starting_contribution_mrr_minor,
            ending_contribution_mrr_minor: checked_i64(
                ending_net,
                "ending_contribution_mrr_minor",
            )?,
            grr_bps: checked_i64(grr_bps, "grr_bps")?,
            nrr_bps: checked_i64(nrr_bps, "nrr_bps")?,
        })
    }

    /// Calcula `LTV/CAC` por coorte realizada ou mediana de sobrevivência, bloqueando `1/churn`.
    pub fn compute_ltv_cac(
        &self,
        definition_version: &str,
        input: &LtvCacInput,
    ) -> Result<LtvCacReport, SaasGovernanceError> {
        let def = self.require_version(definition_version)?;
        if !is_valid_currency(&input.currency) {
            return Err(SaasGovernanceError::CurrencyMismatch {
                expected: "ISO-4217 (3 letras maiúsculas)".into(),
                found: input.currency.clone(),
            });
        }
        if input.cac_minor <= 0 {
            return Err(SaasGovernanceError::NonPositiveDenominator {
                field: "cac_minor",
                value: input.cac_minor,
            });
        }

        let (ltv_minor, methodology) = match &input.method {
            LtvMethod::NaiveInverseChurn {
                cohort_age_months,
                monthly_churn_bps,
            } => {
                return Err(SaasGovernanceError::NaiveInverseChurnProhibited {
                    cohort_age_months: *cohort_age_months,
                    monthly_churn_bps: *monthly_churn_bps,
                });
            }
            LtvMethod::RealizedCohort {
                cohort_id,
                cohort_age_months,
                observed_cumulative_contribution_margin_minor,
            } => {
                if !is_valid_token(cohort_id, 64) {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "cohort_id em RealizedCohort deve ser não vazio e ASCII gráfico".into(),
                    ));
                }
                if *cohort_age_months == 0 {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "cohort_age_months deve ser >= 1 para LTV por coorte realizada".into(),
                    ));
                }
                if *observed_cumulative_contribution_margin_minor <= 0 {
                    return Err(SaasGovernanceError::NonPositiveContributionMargin {
                        contribution_margin_minor: *observed_cumulative_contribution_margin_minor,
                    });
                }
                (
                    *observed_cumulative_contribution_margin_minor,
                    "realized_cohort".to_string(),
                )
            }
            LtvMethod::SurvivalMedian {
                cohort_id,
                cohort_age_months,
                monthly_contribution_margin,
                median_survival_months_x100,
            } => {
                if !is_valid_token(cohort_id, 64) {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "cohort_id em SurvivalMedian deve ser não vazio e ASCII gráfico".into(),
                    ));
                }
                if *cohort_age_months == 0 {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "cohort_age_months deve ser >= 1 para LTV por mediana de sobrevivência"
                            .into(),
                    ));
                }
                if *median_survival_months_x100 == 0 {
                    return Err(SaasGovernanceError::NonPositiveDenominator {
                        field: "median_survival_months_x100",
                        value: 0,
                    });
                }
                monthly_contribution_margin.validate()?;
                if monthly_contribution_margin.currency != input.currency {
                    return Err(SaasGovernanceError::CurrencyMismatch {
                        expected: input.currency.clone(),
                        found: monthly_contribution_margin.currency.clone(),
                    });
                }
                let monthly_cm = monthly_contribution_margin.net_contribution_margin_minor()?;
                if monthly_cm <= 0 {
                    return Err(SaasGovernanceError::NonPositiveContributionMargin {
                        contribution_margin_minor: monthly_cm,
                    });
                }
                let ltv = i128::from(monthly_cm)
                    .checked_mul(i128::from(*median_survival_months_x100))
                    .ok_or(SaasGovernanceError::NumericOverflow("ltv_minor"))?
                    / HUNDREDTHS_SCALE;
                (
                    checked_i64(ltv, "ltv_minor")?,
                    "survival_median".to_string(),
                )
            }
        };

        let ratio_bps = i128::from(ltv_minor)
            .checked_mul(BPS_SCALE)
            .ok_or(SaasGovernanceError::NumericOverflow("ltv_to_cac_bps"))?
            / i128::from(input.cac_minor);

        Ok(LtvCacReport {
            definition_version: def.version.clone(),
            currency: input.currency.clone(),
            methodology,
            ltv_minor,
            cac_minor: input.cac_minor,
            ltv_to_cac_bps: checked_i64(ratio_bps, "ltv_to_cac_bps")?,
        })
    }

    /// Calcula `CAC payback` sobre a margem de contribuição mensal líquida.
    pub fn compute_cac_payback(
        &self,
        definition_version: &str,
        input: &CacPaybackInput,
    ) -> Result<CacPaybackReport, SaasGovernanceError> {
        let def = self.require_version(definition_version)?;
        if input.cac_minor <= 0 {
            return Err(SaasGovernanceError::NonPositiveDenominator {
                field: "cac_minor",
                value: input.cac_minor,
            });
        }
        let monthly_cm = input
            .monthly_contribution_margin
            .net_contribution_margin_minor()?;
        if monthly_cm <= 0 {
            return Err(SaasGovernanceError::NonPositiveContributionMargin {
                contribution_margin_minor: monthly_cm,
            });
        }
        let scaled_cac = i128::from(input.cac_minor)
            .checked_mul(HUNDREDTHS_SCALE)
            .ok_or(SaasGovernanceError::NumericOverflow("payback_months_x100"))?;
        let cm_i128 = i128::from(monthly_cm);
        // Arredondamento para cima (fail-closed) para nunca subestimar o tempo de payback.
        let payback_x100 = scaled_cac
            .checked_add(cm_i128 - 1)
            .ok_or(SaasGovernanceError::NumericOverflow("payback_months_x100"))?
            / cm_i128;

        Ok(CacPaybackReport {
            definition_version: def.version.clone(),
            currency: input.monthly_contribution_margin.currency.clone(),
            cac_minor: input.cac_minor,
            monthly_contribution_margin_minor: monthly_cm,
            payback_months_x100: checked_i64(payback_x100, "payback_months_x100")?,
        })
    }
}

/// Política contínua de preço e grandfathering por coorte (`M-S19`).
///
/// Modela grandfathering exclusivamente como relação contínua de coorte e
/// versão de tabela de preços (`price_book_version`), nunca como comparação
/// ad-hoc por data exata de cadastro.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CohortPricingPolicy {
    pub cohort_id: String,
    pub plan_tier: String,
    pub price_book_version: String,
    pub currency: String,
    pub monthly_base_minor: i64,
    pub unit_price_minor: i64,
    #[serde(default)]
    pub grandfathered_features: BTreeSet<String>,
}

impl CohortPricingPolicy {
    /// Valida a política contínua de coorte (rejeitando identificadores vazios ou predicados por data de cadastro).
    pub fn validate(&self) -> Result<(), SaasGovernanceError> {
        if !is_valid_token(&self.cohort_id, 64) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "cohort_id deve ser não vazio, ASCII gráfico e ter no máximo 64 caracteres".into(),
            ));
        }
        if looks_like_signup_date_predicate(&self.cohort_id) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(format!(
                "cohort_id '{}' aparenta comparação por data exata de cadastro; modele grandfathering como relação contínua de coorte",
                self.cohort_id
            )));
        }
        if !is_valid_token(&self.plan_tier, 64) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "plan_tier deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_token(&self.price_book_version, 64) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "price_book_version deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_currency(&self.currency) {
            return Err(SaasGovernanceError::CurrencyMismatch {
                expected: "ISO-4217 (3 letras maiúsculas)".into(),
                found: self.currency.clone(),
            });
        }
        if self.monthly_base_minor < 0 {
            return Err(SaasGovernanceError::NegativeAmount {
                field: "monthly_base_minor",
                value: self.monthly_base_minor,
            });
        }
        if self.unit_price_minor < 0 {
            return Err(SaasGovernanceError::NegativeAmount {
                field: "unit_price_minor",
                value: self.unit_price_minor,
            });
        }
        for feature in &self.grandfathered_features {
            if !is_valid_token(feature, 128) {
                return Err(SaasGovernanceError::InvalidCohortPolicy(format!(
                    "funcionalidade de grandfathering inválida '{feature}' na coorte '{}'",
                    self.cohort_id
                )));
            }
        }
        Ok(())
    }
}

/// Exceção pontual de entitlement (`Grant`) com expiração obrigatória (`M-S20`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExpiringGrant {
    pub grant_id: String,
    pub tenant_id: String,
    pub feature: String,
    pub reason: String,
    pub granted_by: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ExpiringGrant {
    /// Valida campos obrigatórios e garante janela positiva (`expires_at > granted_at`).
    pub fn validate(&self) -> Result<(), SaasGovernanceError> {
        if !is_valid_token(&self.grant_id, 64) {
            return Err(SaasGovernanceError::InvalidGrant(
                "grant_id deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_token(&self.tenant_id, 128) {
            return Err(SaasGovernanceError::InvalidGrant(
                "tenant_id deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_token(&self.feature, 128) {
            return Err(SaasGovernanceError::InvalidGrant(
                "feature deve ser não vazia e ASCII gráfico".into(),
            ));
        }
        if self.reason.trim().is_empty() {
            return Err(SaasGovernanceError::InvalidGrant(
                "reason é obrigatório para auditoria do grant".into(),
            ));
        }
        if self.granted_by.trim().is_empty() {
            return Err(SaasGovernanceError::InvalidGrant(
                "granted_by é obrigatório para auditoria do grant".into(),
            ));
        }
        if self.expires_at <= self.granted_at {
            return Err(SaasGovernanceError::InvalidGrant(format!(
                "grant '{}' exige expires_at ({}) estritamente posterior a granted_at ({})",
                self.grant_id, self.expires_at, self.granted_at
            )));
        }
        Ok(())
    }

    /// Retorna `true` somente enquanto `granted_at <= now < expires_at` (fail-closed na expiração).
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > self.granted_at && now >= self.granted_at && now < self.expires_at
    }
}

/// Domínio de governança de uma feature flag de pricing/entitlement (`M-S21`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PricingFlagDomain {
    Pricing,
    Entitlement,
}

/// Feature flag de pricing/entitlement com `owner` e `expiry` obrigatórios no boot (`M-S21`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnedExpiringFlag {
    pub flag_key: String,
    pub domain: PricingFlagDomain,
    pub owner: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub enabled: bool,
}

impl OwnedExpiringFlag {
    /// Valida fail-closed a presença de `owner`, `expires_at` e vigência no instante `boot_at`.
    pub fn validate_at_boot(&self, boot_at: DateTime<Utc>) -> Result<(), SaasGovernanceError> {
        if !is_valid_token(&self.flag_key, 128) {
            return Err(SaasGovernanceError::InvalidFlag(
                "flag_key deve ser não vazia e ASCII gráfico".into(),
            ));
        }
        if self.owner.trim().is_empty() {
            return Err(SaasGovernanceError::FlagMissingOwner {
                flag_key: self.flag_key.clone(),
            });
        }
        let Some(expires_at) = self.expires_at else {
            return Err(SaasGovernanceError::FlagMissingExpiry {
                flag_key: self.flag_key.clone(),
            });
        };
        if expires_at <= boot_at {
            return Err(SaasGovernanceError::FlagExpiredAtBoot {
                flag_key: self.flag_key.clone(),
                expires_at,
                boot_at,
            });
        }
        Ok(())
    }
}

/// Configuração consolidada de pricing, coortes, grants e flags validada no boot (`M-S21`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct PricingBootConfig {
    pub current_plan_entitlements: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub cohort_policies: Vec<CohortPricingPolicy>,
    #[serde(default)]
    pub grants: Vec<ExpiringGrant>,
    #[serde(default)]
    pub feature_flags: Vec<OwnedExpiringFlag>,
}

/// Entitlements e precificação efetivos resolvidos para um tenant em determinado instante.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EffectiveEntitlements {
    pub tenant_id: String,
    pub plan_tier: String,
    pub cohort_id: String,
    pub price_book_version: String,
    pub currency: String,
    pub monthly_base_minor: i64,
    pub unit_price_minor: i64,
    pub effective_features: BTreeSet<String>,
    pub active_grant_ids: BTreeSet<String>,
    pub expired_grant_ids: BTreeSet<String>,
}

/// Valida fail-closed toda a configuração de pricing, grandfathering, grants e feature flags no boot (`M-S21`).
pub fn validate_pricing_boot_config(
    config: &PricingBootConfig,
    boot_at: DateTime<Utc>,
) -> Result<(), SaasGovernanceError> {
    if config.current_plan_entitlements.is_empty() {
        return Err(SaasGovernanceError::EmptyInput("current_plan_entitlements"));
    }

    let mut seen_cohorts = BTreeSet::new();
    for policy in &config.cohort_policies {
        policy.validate()?;
        if !seen_cohorts.insert(policy.cohort_id.as_str()) {
            return Err(SaasGovernanceError::DuplicateCohortId(
                policy.cohort_id.clone(),
            ));
        }
        let current_features = config
            .current_plan_entitlements
            .get(&policy.plan_tier)
            .ok_or_else(|| SaasGovernanceError::UnknownPlanTier(policy.plan_tier.clone()))?;
        for feature in &policy.grandfathered_features {
            if current_features.contains(feature) {
                return Err(SaasGovernanceError::RedundantGrandfathering {
                    cohort_id: policy.cohort_id.clone(),
                    plan_tier: policy.plan_tier.clone(),
                    feature: feature.clone(),
                });
            }
        }
    }

    for grant in &config.grants {
        grant.validate()?;
    }

    let mut seen_flags = BTreeSet::new();
    for flag in &config.feature_flags {
        flag.validate_at_boot(boot_at)?;
        if !seen_flags.insert(flag.flag_key.as_str()) {
            return Err(SaasGovernanceError::InvalidFlag(format!(
                "flag_key duplicada no boot: '{}'",
                flag.flag_key
            )));
        }
    }

    Ok(())
}

/// Resolve precificação contínua da coorte e entitlements efetivos (plano atual + grandfathering da coorte + grants ativos).
pub fn resolve_effective_entitlements(
    config: &PricingBootConfig,
    tenant_id: &str,
    cohort_id: &str,
    now: DateTime<Utc>,
) -> Result<EffectiveEntitlements, SaasGovernanceError> {
    if !is_valid_token(tenant_id, 128) {
        return Err(SaasGovernanceError::InvalidGrant(
            "tenant_id deve ser não vazio e ASCII gráfico".into(),
        ));
    }
    let policy = config
        .cohort_policies
        .iter()
        .find(|p| p.cohort_id == cohort_id)
        .ok_or_else(|| {
            SaasGovernanceError::InvalidCohortPolicy(format!(
                "coorte '{cohort_id}' não encontrada na política contínua de pricing"
            ))
        })?;
    policy.validate()?;

    let mut effective_features = config
        .current_plan_entitlements
        .get(&policy.plan_tier)
        .ok_or_else(|| SaasGovernanceError::UnknownPlanTier(policy.plan_tier.clone()))?
        .clone();

    for feature in &policy.grandfathered_features {
        effective_features.insert(feature.clone());
    }

    let mut active_grant_ids = BTreeSet::new();
    let mut expired_grant_ids = BTreeSet::new();
    for grant in config.grants.iter().filter(|g| g.tenant_id == tenant_id) {
        grant.validate()?;
        if grant.is_active_at(now) {
            effective_features.insert(grant.feature.clone());
            active_grant_ids.insert(grant.grant_id.clone());
        } else if now >= grant.expires_at {
            expired_grant_ids.insert(grant.grant_id.clone());
        }
    }

    Ok(EffectiveEntitlements {
        tenant_id: tenant_id.to_string(),
        plan_tier: policy.plan_tier.clone(),
        cohort_id: policy.cohort_id.clone(),
        price_book_version: policy.price_book_version.clone(),
        currency: policy.currency.clone(),
        monthly_base_minor: policy.monthly_base_minor,
        unit_price_minor: policy.unit_price_minor,
        effective_features,
        active_grant_ids,
        expired_grant_ids,
    })
}

/// Identificador canônico do catálogo de portões de receita SaaS (`S-G1`–`S-G15`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RevenueGateId {
    #[serde(rename = "S-G1")]
    SG1,
    #[serde(rename = "S-G2")]
    SG2,
    #[serde(rename = "S-G3")]
    SG3,
    #[serde(rename = "S-G4")]
    SG4,
    #[serde(rename = "S-G5")]
    SG5,
    #[serde(rename = "S-G6")]
    SG6,
    #[serde(rename = "S-G7")]
    SG7,
    #[serde(rename = "S-G8")]
    SG8,
    #[serde(rename = "S-G9")]
    SG9,
    #[serde(rename = "S-G10")]
    SG10,
    #[serde(rename = "S-G11")]
    SG11,
    #[serde(rename = "S-G12")]
    SG12,
    #[serde(rename = "S-G13")]
    SG13,
    #[serde(rename = "S-G14")]
    SG14,
    #[serde(rename = "S-G15")]
    SG15,
}

impl RevenueGateId {
    /// Lista ordenada de todos os 15 portões canônicos (`S-G1`–`S-G15`).
    pub const ALL: [Self; 15] = [
        Self::SG1,
        Self::SG2,
        Self::SG3,
        Self::SG4,
        Self::SG5,
        Self::SG6,
        Self::SG7,
        Self::SG8,
        Self::SG9,
        Self::SG10,
        Self::SG11,
        Self::SG12,
        Self::SG13,
        Self::SG14,
        Self::SG15,
    ];

    /// Retorna o código textual canônico (`"S-G1"`..`"S-G15"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SG1 => "S-G1",
            Self::SG2 => "S-G2",
            Self::SG3 => "S-G3",
            Self::SG4 => "S-G4",
            Self::SG5 => "S-G5",
            Self::SG6 => "S-G6",
            Self::SG7 => "S-G7",
            Self::SG8 => "S-G8",
            Self::SG9 => "S-G9",
            Self::SG10 => "S-G10",
            Self::SG11 => "S-G11",
            Self::SG12 => "S-G12",
            Self::SG13 => "S-G13",
            Self::SG14 => "S-G14",
            Self::SG15 => "S-G15",
        }
    }
}

/// Metadados canônicos de rastreabilidade de um portão `S-G1`–`S-G15`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevenueGateDescriptor {
    pub id: RevenueGateId,
    pub phase: &'static str,
    pub title: &'static str,
    pub invariants: &'static [&'static str],
    pub canonical_module: &'static str,
    pub consumer_test: &'static str,
}

/// Registro canônico completo dos 15 portões de receita (`S-G1`–`S-G15`).
pub const REVENUE_GATE_CATALOG: [RevenueGateDescriptor; 15] = [
    RevenueGateDescriptor {
        id: RevenueGateId::SG1,
        phase: "F1",
        title: "Declaração de ICP e dor verificável",
        invariants: &["M-S1", "M-S2", "M-S6"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_pmf_gate_blocks_churn_above_05_pct_monthly",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG2,
        phase: "F1",
        title: "Critério objetivo de kill/pivot de MVP",
        invariants: &["M-S5"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_revenue_gates_sg1_sg15_and_ms5_ms10_fail_closed",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG3,
        phase: "F1",
        title: "Retenção e teto de churn para declaração de PMF",
        invariants: &["M-S3", "M-S4"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_pmf_gate_blocks_churn_above_05_pct_monthly",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG4,
        phase: "F2",
        title: "Registro versionado e imutável de definições de métricas SaaS",
        invariants: &["M-S11"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG5,
        phase: "F3",
        title: "Margem de contribuição líquida (PSP, impostos e inferência IA)",
        invariants: &["M-S12"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG6,
        phase: "F3",
        title: "Retenção GRR/NRR calculada em margem de contribuição",
        invariants: &["M-S13"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG7,
        phase: "F3",
        title: "LTV/CAC e CAC payback sem fórmula ingênua 1/churn",
        invariants: &["M-S14"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG8,
        phase: "F4",
        title: "Deduplicação CAPI por event_id determinístico browser/server",
        invariants: &["M-S15"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_capi_dedup_by_deterministic_event_id",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG9,
        phase: "F5",
        title: "Grandfathering contínuo por coorte sem predicado de data",
        invariants: &["M-S19"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_grandfathering_continuous_cohort_vs_expiring_grant",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG10,
        phase: "F5",
        title: "Exceções pontuais via ExpiringGrant com expiração obrigatória",
        invariants: &["M-S20"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_grandfathering_continuous_cohort_vs_expiring_grant",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG11,
        phase: "F6",
        title: "Validação fail-closed de flags de pricing e grandfathering no boot",
        invariants: &["M-S21"],
        canonical_module: "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
        consumer_test: "packaging/core/crates/arkhe-provenance-mcp/tests/billing_gateway_routes.rs::test_boot_rejects_expired_pricing_flag_and_redundant_grandfathering",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG12,
        phase: "F7",
        title: "Movimento GTM PLG/SLG declarado e critérios de escala",
        invariants: &["M-S7", "M-S8", "M-S18"],
        canonical_module: "packaging/core/crates/arkhe-platform/src/saas_governance.rs",
        consumer_test: "packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_revenue_gates_sg1_sg15_and_ms5_ms10_fail_closed",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG13,
        phase: "F7",
        title: "Experimento A/B com z_beta e Fixed Horizon anti-peeking",
        invariants: &["M-S16", "M-S17"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_ab_test_requires_z_beta_sample_size_and_rejects_peeking",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG14,
        phase: "F8",
        title: "Instrumentação versionada e bloqueio de drift de schema",
        invariants: &["M-S9", "M-S10"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_growth_gates_canonical_single_source",
    },
    RevenueGateDescriptor {
        id: RevenueGateId::SG15,
        phase: "F8",
        title: "Sanitização fail-closed de PII em UTMs e atribuição",
        invariants: &["M-S26", "M-S27", "M-S28"],
        canonical_module: "cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
        consumer_test: "cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_utm_attribution_strips_pii",
    },
];

/// Recupera o descritor canônico de um portão de receita (`S-G1`–`S-G15`).
pub fn revenue_gate_descriptor(id: RevenueGateId) -> &'static RevenueGateDescriptor {
    REVENUE_GATE_CATALOG
        .iter()
        .find(|entry| entry.id == id)
        .expect("REVENUE_GATE_CATALOG cobre todos os 15 RevenueGateId")
}

/// Contrato de critério objetivo de kill/pivot de MVP (`M-S5`, F1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MvpKillCriteriaSpec {
    pub experiment_id: String,
    pub hypothesis: String,
    pub kill_metric_name: String,
    pub kill_threshold_bps: i64,
    pub observed_metric_bps: i64,
    pub evaluation_window_days: u32,
    pub elapsed_days: u32,
    pub kill_or_pivot_executed: bool,
}

/// Contrato de qualificação de ICP e evidência primária de descoberta (`M-S6`, F1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryIcpSpec {
    pub icp_segment_id: String,
    pub problem_statement: String,
    pub primary_interviews_count: u32,
    pub willingness_to_pay_evidence_count: u32,
    pub min_primary_interviews: u32,
    pub min_willingness_to_pay_evidence: u32,
}

/// Movimento Go-To-Market declarado (`M-S7`, `M-S8`, F7).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum GtmMotionKind {
    Plg,
    Slg,
}

/// Contrato de declaração explícita e critérios de escala PLG/SLG (`M-S7`, `M-S8`, F7).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GtmMotionSpec {
    pub motion: Option<GtmMotionKind>,
    pub self_serve_activation_enabled: bool,
    pub sales_playbook_ref: Option<String>,
    pub target_acv_minor: i64,
    pub observed_cohort_size: u32,
    pub observed_activation_rate_bps: i64,
    pub min_cohort_size: u32,
    pub min_activation_rate_bps: i64,
}

/// Contrato de instrumentação versionada com schema imutável (`M-S9`, F8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VersionedInstrumentationSpec {
    pub event_name: String,
    pub schema_version: String,
    pub owner: String,
    pub required_fields: BTreeSet<String>,
    pub pii_scrubbed: bool,
}

/// Contrato de evolução versionada de schema de instrumentação sem drift silencioso (`M-S10`, F8).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstrumentationEvolutionSpec {
    pub previous: VersionedInstrumentationSpec,
    pub next: VersionedInstrumentationSpec,
    pub breaking_change_approved: bool,
}

fn is_forbidden_pii_field(field: &str) -> bool {
    let normalized: String = field
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        normalized.as_str(),
        "email"
            | "mail"
            | "useremail"
            | "leademail"
            | "customeremail"
            | "cpf"
            | "cnpj"
            | "rg"
            | "phone"
            | "telefone"
            | "tel"
            | "cel"
            | "celular"
            | "whatsapp"
            | "mobile"
            | "name"
            | "nome"
            | "fullname"
            | "firstname"
            | "lastname"
            | "sobrenome"
            | "address"
            | "endereco"
            | "cep"
            | "ssn"
            | "passport"
            | "creditcard"
            | "cardnumber"
            | "ip"
            | "ipaddress"
    )
}

/// Valida fail-closed o contrato `M-S5` (critério objetivo de kill/pivot de MVP).
pub fn validate_mvp_kill_criteria(spec: &MvpKillCriteriaSpec) -> Result<(), SaasGovernanceError> {
    if !is_valid_token(&spec.experiment_id, 64) {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(
            "experiment_id deve ser não vazio, ASCII gráfico e <= 64 caracteres".into(),
        ));
    }
    if spec.hypothesis.trim().is_empty() {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(
            "hypothesis é obrigatória antes do lançamento do MVP".into(),
        ));
    }
    if !is_valid_token(&spec.kill_metric_name, 64) {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(
            "kill_metric_name deve ser não vazio e ASCII gráfico".into(),
        ));
    }
    if spec.kill_threshold_bps <= 0 || spec.kill_threshold_bps > 10_000 {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(format!(
            "kill_threshold_bps ({}) deve estar em 1..=10000",
            spec.kill_threshold_bps
        )));
    }
    if spec.observed_metric_bps < 0 || spec.observed_metric_bps > 10_000 {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(format!(
            "observed_metric_bps ({}) deve estar em 0..=10000",
            spec.observed_metric_bps
        )));
    }
    if spec.evaluation_window_days == 0 {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(
            "evaluation_window_days deve ser >= 1".into(),
        ));
    }
    if spec.elapsed_days >= spec.evaluation_window_days
        && spec.observed_metric_bps < spec.kill_threshold_bps
        && !spec.kill_or_pivot_executed
    {
        return Err(SaasGovernanceError::InvalidMvpKillCriteria(format!(
            "janela de avaliação encerrada ({}/{} dias) com métrica '{}' abaixo do limiar ({} < {} bps) sem execução de kill/pivot",
            spec.elapsed_days,
            spec.evaluation_window_days,
            spec.kill_metric_name,
            spec.observed_metric_bps,
            spec.kill_threshold_bps
        )));
    }
    Ok(())
}

/// Valida fail-closed o contrato `M-S6` (ICP e evidência primária de descoberta).
pub fn validate_discovery_icp(spec: &DiscoveryIcpSpec) -> Result<(), SaasGovernanceError> {
    if !is_valid_token(&spec.icp_segment_id, 64) {
        return Err(SaasGovernanceError::InvalidDiscoveryIcp(
            "icp_segment_id deve ser não vazio, ASCII gráfico e <= 64 caracteres".into(),
        ));
    }
    if spec.problem_statement.trim().is_empty() {
        return Err(SaasGovernanceError::InvalidDiscoveryIcp(
            "problem_statement é obrigatório para qualificação de ICP".into(),
        ));
    }
    if spec.min_primary_interviews == 0 || spec.min_willingness_to_pay_evidence == 0 {
        return Err(SaasGovernanceError::InvalidDiscoveryIcp(
            "limiares mínimos de entrevistas primárias e disposição a pagar devem ser >= 1".into(),
        ));
    }
    if spec.primary_interviews_count < spec.min_primary_interviews {
        return Err(SaasGovernanceError::InvalidDiscoveryIcp(format!(
            "entrevistas primárias insuficientes ({} < mínimo {})",
            spec.primary_interviews_count, spec.min_primary_interviews
        )));
    }
    if spec.willingness_to_pay_evidence_count < spec.min_willingness_to_pay_evidence {
        return Err(SaasGovernanceError::InvalidDiscoveryIcp(format!(
            "evidências de disposição a pagar insuficientes ({} < mínimo {})",
            spec.willingness_to_pay_evidence_count, spec.min_willingness_to_pay_evidence
        )));
    }
    Ok(())
}

/// Valida fail-closed os contratos `M-S7` e `M-S8` (movimento GTM PLG/SLG e escala).
pub fn validate_gtm_motion(spec: &GtmMotionSpec) -> Result<(), SaasGovernanceError> {
    let Some(motion) = spec.motion else {
        return Err(SaasGovernanceError::InvalidGtmMotion(
            "M-S7: movimento GTM (PLG ou SLG) deve ser explicitamente declarado".into(),
        ));
    };
    if spec.target_acv_minor <= 0 {
        return Err(SaasGovernanceError::InvalidGtmMotion(format!(
            "M-S7: target_acv_minor ({}) deve ser estritamente positivo",
            spec.target_acv_minor
        )));
    }
    match motion {
        GtmMotionKind::Plg => {
            if !spec.self_serve_activation_enabled {
                return Err(SaasGovernanceError::InvalidGtmMotion(
                    "M-S7: movimento PLG exige self_serve_activation_enabled = true".into(),
                ));
            }
        }
        GtmMotionKind::Slg => {
            let valid_playbook = spec
                .sales_playbook_ref
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !valid_playbook {
                return Err(SaasGovernanceError::InvalidGtmMotion(
                    "M-S7: movimento SLG exige sales_playbook_ref não vazio".into(),
                ));
            }
        }
    }
    if spec.min_cohort_size == 0 {
        return Err(SaasGovernanceError::InvalidGtmMotion(
            "M-S8: min_cohort_size deve ser >= 1".into(),
        ));
    }
    if spec.min_activation_rate_bps <= 0 || spec.min_activation_rate_bps > 10_000 {
        return Err(SaasGovernanceError::InvalidGtmMotion(format!(
            "M-S8: min_activation_rate_bps ({}) deve estar em 1..=10000",
            spec.min_activation_rate_bps
        )));
    }
    if spec.observed_activation_rate_bps < 0 || spec.observed_activation_rate_bps > 10_000 {
        return Err(SaasGovernanceError::InvalidGtmMotion(format!(
            "M-S8: observed_activation_rate_bps ({}) deve estar em 0..=10000",
            spec.observed_activation_rate_bps
        )));
    }
    if spec.observed_cohort_size < spec.min_cohort_size {
        return Err(SaasGovernanceError::InvalidGtmMotion(format!(
            "M-S8: amostra de coorte insuficiente ({} < mínimo {})",
            spec.observed_cohort_size, spec.min_cohort_size
        )));
    }
    if spec.observed_activation_rate_bps < spec.min_activation_rate_bps {
        return Err(SaasGovernanceError::InvalidGtmMotion(format!(
            "M-S8: taxa de ativação abaixo do mínimo para escala ({} < {} bps)",
            spec.observed_activation_rate_bps, spec.min_activation_rate_bps
        )));
    }
    Ok(())
}

/// Valida fail-closed o contrato `M-S9` (instrumentação versionada).
pub fn validate_versioned_instrumentation(
    spec: &VersionedInstrumentationSpec,
) -> Result<(), SaasGovernanceError> {
    if !is_valid_token(&spec.event_name, 64) {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            "M-S9: event_name deve ser não vazio, ASCII gráfico e <= 64 caracteres".into(),
        ));
    }
    if !is_valid_token(&spec.schema_version, 32)
        || (!spec.schema_version.starts_with('v') && !spec.schema_version.contains('.'))
    {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            format!(
            "M-S9: schema_version '{}' inválido (esperado formato versionado como 'v1' ou '1.0.0')",
            spec.schema_version
        ),
        ));
    }
    if spec.owner.trim().is_empty() {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            "M-S9: owner da instrumentação é obrigatório".into(),
        ));
    }
    if !spec.pii_scrubbed {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            "M-S9: pii_scrubbed deve ser true para qualquer evento instrumentado".into(),
        ));
    }
    if spec.required_fields.is_empty() {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            "M-S9: required_fields deve declarar ao menos um campo obrigatório".into(),
        ));
    }
    for field in &spec.required_fields {
        if !is_valid_token(field, 64) {
            return Err(SaasGovernanceError::InvalidInstrumentationContract(
                format!("M-S9: campo obrigatório inválido '{field}'"),
            ));
        }
        if is_forbidden_pii_field(field) {
            return Err(SaasGovernanceError::InvalidInstrumentationContract(
                format!("M-S9: campo de PII proibido na instrumentação: '{field}'"),
            ));
        }
    }
    Ok(())
}

/// Valida fail-closed o contrato `M-S10` (evolução de schema de instrumentação sem drift).
pub fn validate_instrumentation_evolution(
    spec: &InstrumentationEvolutionSpec,
) -> Result<(), SaasGovernanceError> {
    validate_versioned_instrumentation(&spec.previous)?;
    validate_versioned_instrumentation(&spec.next)?;

    if spec.previous.event_name != spec.next.event_name {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            format!(
                "M-S10: event_name divergente na evolução ('{}' vs '{}')",
                spec.previous.event_name, spec.next.event_name
            ),
        ));
    }
    let fields_changed = spec.previous.required_fields != spec.next.required_fields;
    if fields_changed && spec.previous.schema_version == spec.next.schema_version {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(format!(
            "M-S10: drift silencioso detectado em '{}' — required_fields mudou sem incremento de schema_version ('{}')",
            spec.next.event_name, spec.next.schema_version
        )));
    }
    let removed_fields: Vec<&String> = spec
        .previous
        .required_fields
        .difference(&spec.next.required_fields)
        .collect();
    if !removed_fields.is_empty() && !spec.breaking_change_approved {
        return Err(SaasGovernanceError::InvalidInstrumentationContract(
            format!(
                "M-S10: remoção não aprovada de campos obrigatórios em '{}': {:?}",
                spec.next.event_name, removed_fields
            ),
        ));
    }
    Ok(())
}

/// Veredito do portão de pricing, plano, coorte e grandfathering (`saas_governance`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PricingGateVerdict {
    /// Cobrança autorizada segundo política contínua de plano, coorte e grandfathering.
    Allowed,
    /// Cobrança negada em modo *fail-closed* por divergência de plano, coorte, moeda ou valor.
    Denied,
}

/// Decisão pré-condicional obrigatória de pricing/coorte/grandfathering emitida por `saas_governance`.
///
/// Vincula o [`crate::charge_skeleton::ChargeCandidateAct`] (Passo 2) à política contínua de
/// plano, coorte e grandfathering antes de qualquer execução no PSP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PricingGateDecision {
    pub schema: String,
    pub verdict: PricingGateVerdict,
    pub tenant_id: String,
    pub plan_tier: String,
    pub cohort_id: String,
    pub price_book_version: String,
    pub currency: String,
    pub authorized_amount_minor: i64,
    pub grandfathered: bool,
    pub evaluated_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
}

impl PricingGateDecision {
    /// Construtor de contrato para uma decisão autorizada a partir de parâmetros canônicos.
    #[allow(clippy::too_many_arguments)]
    pub fn allowed(
        tenant_id: impl Into<String>,
        plan_tier: impl Into<String>,
        cohort_id: impl Into<String>,
        price_book_version: impl Into<String>,
        currency: impl Into<String>,
        authorized_amount_minor: i64,
        grandfathered: bool,
        evaluated_at_unix: i64,
    ) -> Self {
        Self {
            schema: PRICING_GATE_DECISION_SCHEMA.to_string(),
            verdict: PricingGateVerdict::Allowed,
            tenant_id: tenant_id.into(),
            plan_tier: plan_tier.into(),
            cohort_id: cohort_id.into(),
            price_book_version: price_book_version.into(),
            currency: currency.into(),
            authorized_amount_minor,
            grandfathered,
            evaluated_at_unix,
            denial_reason: None,
        }
    }

    /// Valida invariantes estruturais *fail-closed* da decisão de pricing/coorte/grandfathering.
    pub fn validate(&self) -> Result<(), SaasGovernanceError> {
        if self.schema != PRICING_GATE_DECISION_SCHEMA {
            return Err(SaasGovernanceError::InvalidCohortPolicy(format!(
                "schema de PricingGateDecision desconhecido: '{}'",
                self.schema
            )));
        }
        if !is_valid_token(&self.tenant_id, 128) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "tenant_id em PricingGateDecision deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_token(&self.plan_tier, 64) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "plan_tier em PricingGateDecision deve ser não vazio e ASCII gráfico".into(),
            ));
        }
        if !is_valid_token(&self.cohort_id, 64) || looks_like_signup_date_predicate(&self.cohort_id)
        {
            return Err(SaasGovernanceError::InvalidCohortPolicy(format!(
                "cohort_id '{}' inválido em PricingGateDecision",
                self.cohort_id
            )));
        }
        if !is_valid_token(&self.price_book_version, 64) {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "price_book_version em PricingGateDecision deve ser não vazio e ASCII gráfico"
                    .into(),
            ));
        }
        if !is_valid_currency(&self.currency) {
            return Err(SaasGovernanceError::CurrencyMismatch {
                expected: "ISO-4217 (3 letras maiúsculas)".into(),
                found: self.currency.clone(),
            });
        }
        if self.evaluated_at_unix < 0 {
            return Err(SaasGovernanceError::InvalidCohortPolicy(
                "evaluated_at_unix em PricingGateDecision não pode ser negativo".into(),
            ));
        }
        match self.verdict {
            PricingGateVerdict::Allowed => {
                if self.authorized_amount_minor <= 0 {
                    return Err(SaasGovernanceError::NonPositiveDenominator {
                        field: "authorized_amount_minor",
                        value: self.authorized_amount_minor,
                    });
                }
                if self.denial_reason.is_some() {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "PricingGateDecision autorizada não pode conter denial_reason".into(),
                    ));
                }
            }
            PricingGateVerdict::Denied => {
                if self.authorized_amount_minor < 0 {
                    return Err(SaasGovernanceError::NegativeAmount {
                        field: "authorized_amount_minor",
                        value: self.authorized_amount_minor,
                    });
                }
                if self
                    .denial_reason
                    .as_deref()
                    .is_none_or(|reason| reason.trim().is_empty())
                {
                    return Err(SaasGovernanceError::InvalidCohortPolicy(
                        "PricingGateDecision negada exige denial_reason não vazio".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Avalia fail-closed o portão de pricing/plano/coorte/grandfathering antes do `Candidate Act`.
///
/// Valida a configuração de boot (`validate_pricing_boot_config`), resolve a política contínua
/// da coorte e entitlements efetivos (`resolve_effective_entitlements`), e verifica se o plano,
/// a moeda e o valor solicitados são compatíveis com a coorte (incluindo grandfathering).
pub fn evaluate_pricing_gate(
    config: &PricingBootConfig,
    tenant_id: &str,
    cohort_id: &str,
    requested_plan_tier: &str,
    requested_amount_minor: i64,
    requested_currency: &str,
    now: DateTime<Utc>,
) -> Result<PricingGateDecision, SaasGovernanceError> {
    validate_pricing_boot_config(config, now)?;
    let effective = resolve_effective_entitlements(config, tenant_id, cohort_id, now)?;
    let cohort_policy = config
        .cohort_policies
        .iter()
        .find(|p| p.cohort_id == cohort_id)
        .ok_or_else(|| {
            SaasGovernanceError::InvalidCohortPolicy(format!(
                "coorte '{cohort_id}' não encontrada na política contínua de pricing"
            ))
        })?;
    let grandfathered = !cohort_policy.grandfathered_features.is_empty();
    let evaluated_at_unix = now.timestamp();

    let deny = |reason: String| -> Result<PricingGateDecision, SaasGovernanceError> {
        let decision = PricingGateDecision {
            schema: PRICING_GATE_DECISION_SCHEMA.to_string(),
            verdict: PricingGateVerdict::Denied,
            tenant_id: effective.tenant_id.clone(),
            plan_tier: effective.plan_tier.clone(),
            cohort_id: effective.cohort_id.clone(),
            price_book_version: effective.price_book_version.clone(),
            currency: effective.currency.clone(),
            authorized_amount_minor: 0,
            grandfathered,
            evaluated_at_unix,
            denial_reason: Some(reason),
        };
        decision.validate()?;
        Ok(decision)
    };

    if requested_plan_tier != effective.plan_tier {
        return deny(format!(
            "plano solicitado '{}' diverge do plano da coorte '{}' ('{}')",
            requested_plan_tier, effective.cohort_id, effective.plan_tier
        ));
    }
    if requested_currency != effective.currency {
        return deny(format!(
            "moeda solicitada '{}' diverge da moeda da coorte '{}' ('{}')",
            requested_currency, effective.cohort_id, effective.currency
        ));
    }
    if requested_amount_minor <= 0 {
        return deny(format!(
            "valor solicitado {} deve ser estritamente positivo",
            requested_amount_minor
        ));
    }
    let matches_base =
        effective.monthly_base_minor > 0 && requested_amount_minor == effective.monthly_base_minor;
    let matches_unit =
        effective.unit_price_minor > 0 && requested_amount_minor == effective.unit_price_minor;
    if !matches_base && !matches_unit {
        return deny(format!(
            "valor solicitado {} não corresponde ao preço autorizado da coorte '{}' (base={}, unit={})",
            requested_amount_minor,
            effective.cohort_id,
            effective.monthly_base_minor,
            effective.unit_price_minor
        ));
    }

    let decision = PricingGateDecision::allowed(
        effective.tenant_id,
        effective.plan_tier,
        effective.cohort_id,
        effective.price_book_version,
        effective.currency,
        requested_amount_minor,
        grandfathered,
        evaluated_at_unix,
    );
    decision.validate()?;
    Ok(decision)
}
