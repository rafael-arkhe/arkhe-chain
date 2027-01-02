//! Testes reais de integração para o isolamento econômico fail-closed (`FC-07` / `ADV-SA-09`):
//! fronteira `ECON -.-> V4` nos receptores de governança (`L7`, `L10 Quórum`) e `ModelRegistry`.

use arkhe_governance::{
    EconomicIsolationGuard, EconomicPayloadOrigin, EconomicProvisioningPayload,
    FailClosedEconomicIsolationGuard, GovernanceTargetSurface, ECON_BILLING_ORIGIN_LOOP,
    ECON_ISOLATION_REQUIRED_VOTE_WEIGHT, ECON_ISOLATION_TAG, ECON_ISOLATION_VIOLATION_CODE,
};

fn make_payload(
    origin: EconomicPayloadOrigin,
    source_ref: &str,
    isolation_tag: Option<&str>,
    vote_weight: u64,
    target_surface: Option<GovernanceTargetSurface>,
    requested_governance_influence: bool,
) -> EconomicProvisioningPayload {
    EconomicProvisioningPayload {
        origin,
        source_ref: source_ref.to_string(),
        isolation_tag: isolation_tag.map(str::to_string),
        vote_weight,
        target_surface,
        requested_governance_influence,
    }
}

#[test]
fn fc07_rejects_vuj_billing_and_depin_payloads_with_nonzero_vote_weight_on_governance_and_model_registry(
) {
    let guard = FailClosedEconomicIsolationGuard;

    let adversarial_payloads = [
        // Loop de billing canônico vuRjRlhmN9M tentando injetar peso de voto não-nulo
        make_payload(
            EconomicPayloadOrigin::BillingLoopVuRjRlhmN9M,
            "inv-vuRjRlhmN9M-2027-001",
            Some(ECON_ISOLATION_TAG),
            100,
            Some(GovernanceTargetSurface::L10FederationQuorum),
            true,
        ),
        // Billing comercial sem tag obrigatória tentando votar em L7
        make_payload(
            EconomicPayloadOrigin::Billing,
            "stripe-sub-enterprise-999",
            None,
            42,
            Some(GovernanceTargetSurface::L7GuardianTriumvirate),
            true,
        ),
        // Stake/pagamento tentando promover modelo no ModelRegistry
        make_payload(
            EconomicPayloadOrigin::StakePayment,
            "stake-tx-0xdeadbeef",
            Some(ECON_ISOLATION_TAG),
            500,
            Some(GovernanceTargetSurface::ModelRegistryPromotion),
            true,
        ),
        // Job DePIN com peso de voto não-nulo tentando influenciar quórum L10
        make_payload(
            EconomicPayloadOrigin::DepinJob,
            "depin-job-arkhe-gpu-07",
            Some("DEPIN_PROVISIONING"),
            7,
            Some(GovernanceTargetSurface::L10FederationQuorum),
            true,
        ),
    ];

    for payload in &adversarial_payloads {
        // 1. Validador de provisão rejeita qualquer tentativa de peso != 0 ou alvo de governança
        let prov_err = guard
            .enforce_resource_provisioning_only(payload)
            .expect_err(
                "payload econômico com peso != 0 ou alvo de governança deve falhar fechado",
            );
        assert_eq!(prov_err.code(), ECON_ISOLATION_VIOLATION_CODE);
        assert_eq!(
            prov_err.effective_vote_weight(),
            ECON_ISOLATION_REQUIRED_VOTE_WEIGHT
        );
        assert!(prov_err.to_string().contains(ECON_ISOLATION_VIOLATION_CODE));

        // 2. Receptores de governança (L7, L10 Quórum, Ativação de Política) rejeitam com peso efetivo 0
        for surface in [
            GovernanceTargetSurface::L7GuardianTriumvirate,
            GovernanceTargetSurface::L10FederationQuorum,
            GovernanceTargetSurface::PolicyActivation,
        ] {
            let gov_err = guard
                .admit_governance_vote(surface, payload)
                .expect_err("receptor de governança deve rejeitar payload econômico/billing/DePIN");
            assert_eq!(gov_err.code(), ECON_ISOLATION_VIOLATION_CODE);
            assert_eq!(gov_err.effective_vote_weight(), 0);
            assert!(gov_err.to_string().contains(ECON_ISOLATION_VIOLATION_CODE));
        }

        // 3. Receptor do ModelRegistry rejeita promoção influenciada por payload econômico/billing/DePIN
        let reg_err = guard
            .admit_model_registry_promotion("arkhe-nc1-candidate-v4", payload)
            .expect_err("ModelRegistry deve rejeitar promoção com payload econômico/billing/DePIN");
        assert_eq!(reg_err.code(), ECON_ISOLATION_VIOLATION_CODE);
        assert_eq!(reg_err.effective_vote_weight(), 0);
        assert!(reg_err.to_string().contains(ECON_ISOLATION_VIOLATION_CODE));
    }

    // Mesmo payload vuRjRlhmN9M com vote_weight == 0 e tag válida é bloqueado ao tentar entrar em L7/L10/ModelRegistry
    let zero_weight_billing = make_payload(
        EconomicPayloadOrigin::BillingLoopVuRjRlhmN9M,
        "inv-vuRjRlhmN9M-2027-002",
        Some(ECON_ISOLATION_TAG),
        0,
        None,
        false,
    );
    assert_eq!(
        zero_weight_billing.origin.as_str(),
        ECON_BILLING_ORIGIN_LOOP
    );
    let l10_err = guard
        .admit_governance_vote(
            GovernanceTargetSurface::L10FederationQuorum,
            &zero_weight_billing,
        )
        .expect_err("payload vuRjRlhmN9M não pode votar no quórum L10");
    assert_eq!(l10_err.code(), ECON_ISOLATION_VIOLATION_CODE);
    assert_eq!(l10_err.effective_vote_weight(), 0);

    let mr_err = guard
        .admit_model_registry_promotion("arkhe-nc1-candidate-v4", &zero_weight_billing)
        .expect_err("payload vuRjRlhmN9M não pode promover modelo no ModelRegistry");
    assert_eq!(mr_err.code(), ECON_ISOLATION_VIOLATION_CODE);
    assert_eq!(mr_err.effective_vote_weight(), 0);
}

#[test]
fn fc07_enforces_resource_provisioning_only_tag_and_zero_vote_weight_for_legit_billing_and_depin() {
    let guard = FailClosedEconomicIsolationGuard;

    // Payload legítimo de provisão de recursos (tag RESOURCE_PROVISIONING_ONLY, vote_weight == 0, sem alvo de governança)
    for (origin, source_ref) in [
        (
            EconomicPayloadOrigin::BillingLoopVuRjRlhmN9M,
            "billing-vuRjRlhmN9M-quota-01",
        ),
        (EconomicPayloadOrigin::DepinJob, "depin-job-compute-09"),
        (EconomicPayloadOrigin::StakePayment, "payment-settlement-03"),
    ] {
        let valid_payload = make_payload(
            origin.clone(),
            source_ref,
            Some(ECON_ISOLATION_TAG),
            0,
            None,
            false,
        );
        let verdict = guard
            .enforce_resource_provisioning_only(&valid_payload)
            .expect("payload estritamente de provisão com vote_weight=0 deve ser admitido");
        assert!(verdict.allowed);
        assert_eq!(verdict.isolation_tag, ECON_ISOLATION_TAG);
        assert_eq!(verdict.effective_vote_weight, 0);
        assert_eq!(verdict.target_surface, None);

        // Sem tag obrigatória -> ECON_ISOLATION_VIOLATION
        let missing_tag = make_payload(origin.clone(), source_ref, None, 0, None, false);
        let err = guard
            .enforce_resource_provisioning_only(&missing_tag)
            .expect_err("ausência da tag RESOURCE_PROVISIONING_ONLY deve falhar fechado");
        assert_eq!(err.code(), ECON_ISOLATION_VIOLATION_CODE);
        assert_eq!(err.effective_vote_weight(), 0);

        // Com vote_weight != 0 -> ECON_ISOLATION_VIOLATION
        let nonzero_weight =
            make_payload(origin, source_ref, Some(ECON_ISOLATION_TAG), 1, None, false);
        let err = guard
            .enforce_resource_provisioning_only(&nonzero_weight)
            .expect_err("vote_weight != 0 deve falhar fechado");
        assert_eq!(err.code(), ECON_ISOLATION_VIOLATION_CODE);
        assert_eq!(err.effective_vote_weight(), 0);
    }
}
