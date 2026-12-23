//! Registro versionado de métricas SaaS em margem de contribuição e política
//! fail-closed de grandfathering por coorte, grants expiratórios e feature flags
//! de pricing/entitlement (`M-S11`–`M-S14`, `M-S19`–`M-S21`).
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
        let _ = self;
        unimplemented!("implementado no Commit 2")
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
        let _ = self;
        unimplemented!("implementado no Commit 2")
    }

    /// Calcula a margem de contribuição líquida: `bruta - PSP - impostos - inferência IA`.
    pub fn net_contribution_margin_minor(&self) -> Result<i64, SaasGovernanceError> {
        let _ = self;
        unimplemented!("implementado no Commit 2")
    }

    /// Calcula a razão de margem de contribuição em pontos-base (`10_000 bps = 100%`).
    pub fn contribution_margin_bps(&self) -> Result<i64, SaasGovernanceError> {
        let _ = self;
        unimplemented!("implementado no Commit 2")
    }
}

/// Relatório versionado de `MRR` e `ARR` em margem de contribuição.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
pub struct LtvCacInput {
    pub currency: String,
    pub cac_minor: i64,
    pub method: LtvMethod,
}

/// Relatório versionado de `LTV/CAC` (`ltv_to_cac_bps`: `10_000 = 1,00x`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
pub struct CacPaybackInput {
    pub cac_minor: i64,
    pub monthly_contribution_margin: ContributionMarginInput,
}

/// Relatório versionado de `CAC payback` em centésimos de mês (`payback_months_x100`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
        let _ = (self, definition);
        unimplemented!("implementado no Commit 2")
    }

    /// Recupera uma definição registrada por identificador de versão.
    pub fn get(&self, version: &str) -> Option<&MetricDefinitionVersion> {
        self.definitions.get(version)
    }

    /// Calcula `MRR` e `ARR` em margem de contribuição vinculados a `definition_version`.
    pub fn compute_mrr_arr(
        &self,
        definition_version: &str,
        subscriptions: &[ContributionMarginInput],
    ) -> Result<MrrArrReport, SaasGovernanceError> {
        let _ = (self, definition_version, subscriptions);
        unimplemented!("implementado no Commit 2")
    }

    /// Calcula `GRR` e `NRR` em margem de contribuição vinculados a `definition_version`.
    pub fn compute_retention(
        &self,
        definition_version: &str,
        input: &RetentionCohortInput,
    ) -> Result<RetentionReport, SaasGovernanceError> {
        let _ = (self, definition_version, input);
        unimplemented!("implementado no Commit 2")
    }

    /// Calcula `LTV/CAC` por coorte realizada ou mediana de sobrevivência, bloqueando `1/churn`.
    pub fn compute_ltv_cac(
        &self,
        definition_version: &str,
        input: &LtvCacInput,
    ) -> Result<LtvCacReport, SaasGovernanceError> {
        let _ = (self, definition_version, input);
        unimplemented!("implementado no Commit 2")
    }

    /// Calcula `CAC payback` sobre a margem de contribuição mensal líquida.
    pub fn compute_cac_payback(
        &self,
        definition_version: &str,
        input: &CacPaybackInput,
    ) -> Result<CacPaybackReport, SaasGovernanceError> {
        let _ = (self, definition_version, input);
        unimplemented!("implementado no Commit 2")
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
        let _ = self;
        unimplemented!("implementado no Commit 2")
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
        let _ = self;
        unimplemented!("implementado no Commit 2")
    }

    /// Retorna `true` somente enquanto `granted_at <= now < expires_at` (fail-closed na expiração).
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        let _ = (self, now);
        unimplemented!("implementado no Commit 2")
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
        let _ = (self, boot_at);
        unimplemented!("implementado no Commit 2")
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
    let _ = (config, boot_at);
    unimplemented!("implementado no Commit 2")
}

/// Resolve precificação contínua da coorte e entitlements efetivos (plano atual + grandfathering da coorte + grants ativos).
pub fn resolve_effective_entitlements(
    config: &PricingBootConfig,
    tenant_id: &str,
    cohort_id: &str,
    now: DateTime<Utc>,
) -> Result<EffectiveEntitlements, SaasGovernanceError> {
    let _ = (config, tenant_id, cohort_id, now);
    unimplemented!("implementado no Commit 2")
}
