//! Testes consumidores fail-closed para registro versionado de métricas SaaS
//! em margem de contribuição, grandfathering contínuo por coorte vs. `ExpiringGrant`,
//! e validação de boot (`M-S11`–`M-S14`, `M-S19`–`M-S21`).

use arkhe_platform::{
    resolve_effective_entitlements, validate_pricing_boot_config, CacPaybackInput,
    CohortPricingPolicy, ContributionMarginInput, ExpiringGrant, LtvCacInput, LtvMethod,
    MetricDefinitionVersion, OwnedExpiringFlag, PricingBootConfig, PricingFlagDomain,
    RetentionCohortInput, SaasGovernanceError, SaasMetricsRegistry,
};
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, BTreeSet};

fn ts(unix_secs: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(unix_secs, 0).expect("timestamp válido")
}

fn canonical_definition(version: &str) -> MetricDefinitionVersion {
    MetricDefinitionVersion {
        version: version.to_string(),
        effective_from: ts(1_767_225_600),
        formula_notes: "MRR/ARR/NRR/GRR/LTV/CAC/payback em margem de contribuição líquida (bruta - PSP - impostos - inferência IA)".to_string(),
        deductions_required: true,
    }
}

fn sample_boot_config(boot_at: DateTime<Utc>) -> PricingBootConfig {
    let mut current_plan_entitlements = BTreeMap::new();
    current_plan_entitlements.insert(
        "starter".to_string(),
        BTreeSet::from([
            "verify_mldsa65".to_string(),
            "oidc_auth".to_string(),
            "stripe_metered_sync".to_string(),
        ]),
    );
    current_plan_entitlements.insert(
        "pro".to_string(),
        BTreeSet::from([
            "verify_mldsa65".to_string(),
            "oidc_auth".to_string(),
            "stripe_metered_sync".to_string(),
            "kms_key_rotation".to_string(),
            "multi_region_sla_probes".to_string(),
        ]),
    );

    PricingBootConfig {
        current_plan_entitlements,
        cohort_policies: vec![CohortPricingPolicy {
            cohort_id: "cohort-2025-founders".to_string(),
            plan_tier: "starter".to_string(),
            price_book_version: "pb-2025-q4".to_string(),
            currency: "BRL".to_string(),
            monthly_base_minor: 3_900,
            unit_price_minor: 18,
            grandfathered_features: BTreeSet::from(["legacy_dedicated_webhook_burst".to_string()]),
        }],
        grants: vec![ExpiringGrant {
            grant_id: "grant-pilot-kms-001".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            feature: "kms_key_rotation".to_string(),
            reason: "Piloto corporativo de 30 dias aprovado pela diretoria".to_string(),
            granted_by: "revops@arkhe.cloud".to_string(),
            granted_at: boot_at - Duration::days(2),
            expires_at: boot_at + Duration::days(28),
        }],
        feature_flags: vec![
            OwnedExpiringFlag {
                flag_key: "pricing_tiered_overage_v2".to_string(),
                domain: PricingFlagDomain::Pricing,
                owner: "time-billing@arkhe.cloud".to_string(),
                expires_at: Some(boot_at + Duration::days(45)),
                enabled: true,
            },
            OwnedExpiringFlag {
                flag_key: "entitlement_sovereign_export_beta".to_string(),
                domain: PricingFlagDomain::Entitlement,
                owner: "time-plataforma@arkhe.cloud".to_string(),
                expires_at: Some(boot_at + Duration::days(30)),
                enabled: false,
            },
        ],
    }
}

#[test]
fn test_metrics_require_version_and_contribution_margin() {
    let mut registry = SaasMetricsRegistry::new();

    // 1. Definição sem deduções obrigatórias falha fechado.
    let invalid_def = MetricDefinitionVersion {
        deductions_required: false,
        ..canonical_definition("saas-v1")
    };
    assert!(matches!(
        registry.register(invalid_def),
        Err(SaasGovernanceError::InvalidMetricDefinition(_))
    ));

    // Registra definição canônica v1.
    registry
        .register(canonical_definition("saas-v1"))
        .expect("definição canônica válida");

    // Imutabilidade: re-registrar mesma versão com notas diferentes falha fechado.
    let mut mutated_def = canonical_definition("saas-v1");
    mutated_def.formula_notes = "alteração silenciosa".to_string();
    assert!(matches!(
        registry.register(mutated_def),
        Err(SaasGovernanceError::InvalidMetricDefinition(_))
    ));

    let sub_a = ContributionMarginInput {
        currency: "BRL".to_string(),
        gross_recurring_revenue_minor: 100_000, // R$ 1.000,00
        psp_fees_minor: 3_500,                  // R$ 35,00
        taxes_minor: 12_000,                    // R$ 120,00
        ai_inference_cost_minor: 14_500,        // R$ 145,00
        deductions_accounted: true,
    };
    let sub_b = ContributionMarginInput {
        currency: "BRL".to_string(),
        gross_recurring_revenue_minor: 50_000, // R$ 500,00
        psp_fees_minor: 2_000,                 // R$ 20,00
        taxes_minor: 6_000,                    // R$ 60,00
        ai_inference_cost_minor: 7_000,        // R$ 70,00
        deductions_accounted: true,
    };
    // Margem líquida: sub_a = 70_000, sub_b = 35_000 -> total MRR = 105_000; ARR = 1_260_000.
    assert_eq!(sub_a.net_contribution_margin_minor().unwrap(), 70_000);
    assert_eq!(sub_a.contribution_margin_bps().unwrap(), 7_000); // 70,00%

    // 2. Qualquer cálculo sem definition_version registrada falha fechado.
    assert!(matches!(
        registry.compute_mrr_arr("", std::slice::from_ref(&sub_a)),
        Err(SaasGovernanceError::UnknownOrMissingDefinitionVersion(_))
    ));
    assert!(matches!(
        registry.compute_mrr_arr("saas-unregistered", std::slice::from_ref(&sub_a)),
        Err(SaasGovernanceError::UnknownOrMissingDefinitionVersion(_))
    ));

    // 3. Entrada sem deduções contabilizadas falha fechado.
    let unadjusted = ContributionMarginInput {
        deductions_accounted: false,
        ..sub_a.clone()
    };
    assert_eq!(
        registry.compute_mrr_arr("saas-v1", &[unadjusted]),
        Err(SaasGovernanceError::MissingMandatoryDeductions)
    );

    // 4. MRR e ARR em margem de contribuição carregam definition_version e deduções.
    let mrr_arr = registry
        .compute_mrr_arr("saas-v1", &[sub_a.clone(), sub_b])
        .expect("cálculo MRR/ARR válido");
    assert_eq!(mrr_arr.definition_version, "saas-v1");
    assert_eq!(mrr_arr.gross_mrr_minor, 150_000);
    assert_eq!(mrr_arr.total_psp_fees_minor, 5_500);
    assert_eq!(mrr_arr.total_taxes_minor, 18_000);
    assert_eq!(mrr_arr.total_ai_inference_cost_minor, 21_500);
    assert_eq!(mrr_arr.contribution_mrr_minor, 105_000);
    assert_eq!(mrr_arr.contribution_arr_minor, 1_260_000);

    // 5. NRR e GRR em margem de contribuição.
    let retention = registry
        .compute_retention(
            "saas-v1",
            &RetentionCohortInput {
                currency: "BRL".to_string(),
                starting_contribution_mrr_minor: 100_000,
                expansion_contribution_mrr_minor: 20_000,
                contraction_contribution_mrr_minor: 5_000,
                churned_contribution_mrr_minor: 5_000,
            },
        )
        .expect("cálculo GRR/NRR válido");
    assert_eq!(retention.definition_version, "saas-v1");
    assert_eq!(retention.grr_bps, 9_000); // 90,00%
    assert_eq!(retention.nrr_bps, 11_000); // 110,00%

    // 6. LTV/CAC: proíbe 1/churn ingênuo em base jovem; aceita coorte realizada e mediana de sobrevivência.
    let naive_ltv = registry.compute_ltv_cac(
        "saas-v1",
        &LtvCacInput {
            currency: "BRL".to_string(),
            cac_minor: 400_000,
            method: LtvMethod::NaiveInverseChurn {
                cohort_age_months: 4,
                monthly_churn_bps: 300,
            },
        },
    );
    assert_eq!(
        naive_ltv,
        Err(SaasGovernanceError::NaiveInverseChurnProhibited {
            cohort_age_months: 4,
            monthly_churn_bps: 300,
        })
    );

    let realized = registry
        .compute_ltv_cac(
            "saas-v1",
            &LtvCacInput {
                currency: "BRL".to_string(),
                cac_minor: 400_000,
                method: LtvMethod::RealizedCohort {
                    cohort_id: "cohort-2025-q1".to_string(),
                    cohort_age_months: 12,
                    observed_cumulative_contribution_margin_minor: 1_200_000,
                },
            },
        )
        .expect("LTV por coorte realizada válido");
    assert_eq!(realized.definition_version, "saas-v1");
    assert_eq!(realized.methodology, "realized_cohort");
    assert_eq!(realized.ltv_to_cac_bps, 30_000); // 3,00x

    let survival = registry
        .compute_ltv_cac(
            "saas-v1",
            &LtvCacInput {
                currency: "BRL".to_string(),
                cac_minor: 400_000,
                method: LtvMethod::SurvivalMedian {
                    cohort_id: "cohort-2025-q2".to_string(),
                    cohort_age_months: 9,
                    monthly_contribution_margin: sub_a.clone(), // 70_000/mês
                    median_survival_months_x100: 1_800,         // 18,00 meses -> LTV = 1_260_000
                },
            },
        )
        .expect("LTV por mediana de sobrevivência válido");
    assert_eq!(survival.definition_version, "saas-v1");
    assert_eq!(survival.methodology, "survival_median");
    assert_eq!(survival.ltv_minor, 1_260_000);
    assert_eq!(survival.ltv_to_cac_bps, 31_500); // 3,15x

    // 7. CAC payback sobre margem de contribuição (nunca receita bruta) e fail-closed se margem <= 0.
    let payback = registry
        .compute_cac_payback(
            "saas-v1",
            &CacPaybackInput {
                cac_minor: 400_000,
                monthly_contribution_margin: sub_a, // 70_000/mês -> 400_000 / 70_000 = 5,714... -> ceil = 572
            },
        )
        .expect("CAC payback válido");
    assert_eq!(payback.definition_version, "saas-v1");
    assert_eq!(payback.monthly_contribution_margin_minor, 70_000);
    assert_eq!(payback.payback_months_x100, 572);

    let underwater = ContributionMarginInput {
        currency: "BRL".to_string(),
        gross_recurring_revenue_minor: 20_000,
        psp_fees_minor: 1_000,
        taxes_minor: 3_000,
        ai_inference_cost_minor: 18_000, // margem = -2_000
        deductions_accounted: true,
    };
    assert_eq!(
        registry.compute_cac_payback(
            "saas-v1",
            &CacPaybackInput {
                cac_minor: 400_000,
                monthly_contribution_margin: underwater,
            },
        ),
        Err(SaasGovernanceError::NonPositiveContributionMargin {
            contribution_margin_minor: -2_000,
        })
    );
}

#[test]
fn test_grandfathering_continuous_cohort_vs_expiring_grant() {
    let boot_at = ts(1_770_000_000);
    let config = sample_boot_config(boot_at);
    validate_pricing_boot_config(&config, boot_at).expect("configuração válida no boot");

    // 1. Grandfathering não pode usar comparação por data exata de cadastro.
    let date_predicate_policy = CohortPricingPolicy {
        cohort_id: "signup_date<2026-01-01".to_string(),
        plan_tier: "starter".to_string(),
        price_book_version: "pb-legacy".to_string(),
        currency: "BRL".to_string(),
        monthly_base_minor: 3_900,
        unit_price_minor: 18,
        grandfathered_features: BTreeSet::new(),
    };
    assert!(matches!(
        date_predicate_policy.validate(),
        Err(SaasGovernanceError::InvalidCohortPolicy(_))
    ));

    // 2. Grant sem expires_at falha na desserialização e grant com expires_at <= granted_at falha na validação.
    let missing_expiry_json = r#"{
        "grant_id": "grant-no-expiry",
        "tenant_id": "tenant-alpha",
        "feature": "kms_key_rotation",
        "reason": "teste",
        "granted_by": "ops@arkhe.cloud",
        "granted_at": "2026-02-01T00:00:00Z"
    }"#;
    assert!(serde_json::from_str::<ExpiringGrant>(missing_expiry_json).is_err());

    let non_expiring = ExpiringGrant {
        grant_id: "grant-bad-window".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        feature: "kms_key_rotation".to_string(),
        reason: "janela inválida".to_string(),
        granted_by: "ops@arkhe.cloud".to_string(),
        granted_at: boot_at,
        expires_at: boot_at,
    };
    assert!(matches!(
        non_expiring.validate(),
        Err(SaasGovernanceError::InvalidGrant(_))
    ));

    // 3. Durante a vigência do grant: tenant mantém preço contínuo da coorte + grandfathering + grant ativo.
    let during_grant = resolve_effective_entitlements(
        &config,
        "tenant-alpha",
        "cohort-2025-founders",
        boot_at + Duration::days(10),
    )
    .expect("resolução durante vigência do grant");
    assert_eq!(during_grant.price_book_version, "pb-2025-q4");
    assert_eq!(during_grant.monthly_base_minor, 3_900);
    assert_eq!(during_grant.unit_price_minor, 18);
    assert!(during_grant
        .effective_features
        .contains("legacy_dedicated_webhook_burst"));
    assert!(during_grant.effective_features.contains("kms_key_rotation"));
    assert!(during_grant
        .active_grant_ids
        .contains("grant-pilot-kms-001"));
    assert!(during_grant.expired_grant_ids.is_empty());

    // 4. No instante exato de expiração (fail-closed): grant expira, mas grandfathering contínuo permanece.
    let at_expiry = resolve_effective_entitlements(
        &config,
        "tenant-alpha",
        "cohort-2025-founders",
        boot_at + Duration::days(28),
    )
    .expect("resolução no instante de expiração do grant");
    assert_eq!(at_expiry.price_book_version, "pb-2025-q4");
    assert_eq!(at_expiry.monthly_base_minor, 3_900);
    assert!(at_expiry
        .effective_features
        .contains("legacy_dedicated_webhook_burst"));
    assert!(
        !at_expiry.effective_features.contains("kms_key_rotation"),
        "grant expirado não pode permanecer ativo no instante expires_at"
    );
    assert!(at_expiry.active_grant_ids.is_empty());
    assert!(at_expiry.expired_grant_ids.contains("grant-pilot-kms-001"));
}

#[test]
fn test_boot_fails_on_redundant_grandfathering_or_flag_without_owner_expiry() {
    let boot_at = ts(1_770_000_000);

    // Baseline válido passa no boot.
    let valid_config = sample_boot_config(boot_at);
    validate_pricing_boot_config(&valid_config, boot_at).expect("baseline válido passa no boot");

    // 1. Grandfathering redundante (funcionalidade já permitida no plano atual) falha fechado no boot.
    let mut redundant_gf = sample_boot_config(boot_at);
    redundant_gf.cohort_policies[0]
        .grandfathered_features
        .insert("verify_mldsa65".to_string());
    assert_eq!(
        validate_pricing_boot_config(&redundant_gf, boot_at),
        Err(SaasGovernanceError::RedundantGrandfathering {
            cohort_id: "cohort-2025-founders".to_string(),
            plan_tier: "starter".to_string(),
            feature: "verify_mldsa65".to_string(),
        })
    );

    // 2. Feature flag de pricing sem owner falha fechado no boot.
    let mut missing_owner = sample_boot_config(boot_at);
    missing_owner.feature_flags[0].owner = "   ".to_string();
    assert_eq!(
        validate_pricing_boot_config(&missing_owner, boot_at),
        Err(SaasGovernanceError::FlagMissingOwner {
            flag_key: "pricing_tiered_overage_v2".to_string(),
        })
    );

    // 3. Feature flag de entitlement sem expiry (expires_at = None) falha fechado no boot.
    let mut missing_expiry = sample_boot_config(boot_at);
    missing_expiry.feature_flags[1].expires_at = None;
    assert_eq!(
        validate_pricing_boot_config(&missing_expiry, boot_at),
        Err(SaasGovernanceError::FlagMissingExpiry {
            flag_key: "entitlement_sovereign_export_beta".to_string(),
        })
    );

    // 4. Feature flag já expirada no instante do boot falha fechado.
    let mut expired_flag = sample_boot_config(boot_at);
    let expired_at = boot_at - Duration::seconds(1);
    expired_flag.feature_flags[0].expires_at = Some(expired_at);
    assert_eq!(
        validate_pricing_boot_config(&expired_flag, boot_at),
        Err(SaasGovernanceError::FlagExpiredAtBoot {
            flag_key: "pricing_tiered_overage_v2".to_string(),
            expires_at: expired_at,
            boot_at,
        })
    );
}
