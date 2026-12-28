"""Testes consumidores e negativos dos gates de Growth, Descoberta e CRO (F1, F4, F7, F8).

Cobre os invariantes `M-S1`–`M-S4`, `M-S15`–`M-S18` e `M-S26`–`M-S28`:
- `test_capi_dedup_by_deterministic_event_id` (`M-S15`);
- `test_ab_test_requires_z_beta_sample_size_and_rejects_peeking` (`M-S16`, `M-S17`);
- `test_pmf_gate_blocks_churn_above_05_pct_monthly` (`M-S1`–`M-S4`, `M-S18`);
- `test_utm_attribution_strips_pii` (`M-S26`–`M-S28`).
"""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from arkhe_runtime.growth_cro_gates import (
    MAX_PMF_ANNUAL_CHURN_RATE,
    MAX_PMF_MONTHLY_CHURN_RATE,
    REVENUE_GATE_CATALOG,
    AbExperimentGate,
    AbExperimentObservation,
    AbExperimentSpec,
    AbGateStatus,
    CapiDeduplicationGate,
    CapiDedupStatus,
    CapiEventEnvelope,
    CapiSourceChannel,
    DiscoveryIcpSpec,
    GrowthCroGateError,
    GtmMotion,
    GtmMotionDeclaration,
    MvpKillCriteriaSpec,
    OrganicFunnelSeoSpec,
    OrganicRouteSeoSpec,
    OrganicSeoGateStatus,
    PmfDiscoveryGate,
    PmfGateEvidence,
    PmfGateStatus,
    RevenueGateId,
    UtmAttributionSanitizer,
    VersionedInstrumentationSpec,
    compute_fixed_horizon_sample_size,
    compute_z_scores_from_alpha_power,
    evaluate_organic_funnel_seo_gate,
    get_revenue_gate_descriptor,
    validate_discovery_icp,
    validate_gtm_motion_declaration,
    validate_instrumentation_evolution,
    validate_mvp_kill_criteria,
    validate_versioned_instrumentation,
)


def test_capi_dedup_by_deterministic_event_id() -> None:
    """M-S15: browser e server com mesmo event_id determinístico deduplicam na janela."""
    gate = CapiDeduplicationGate()
    tx_key = "checkout-order-2026-0001"
    expected_id = CapiEventEnvelope.compute_deterministic_event_id("Purchase", tx_key)

    # Determinismo estrito entre chamadas e normalização de caixa/espaço
    assert expected_id == CapiEventEnvelope.compute_deterministic_event_id(
        "  purchase  ",
        f"  {tx_key}  ",
    )
    assert len(expected_id) == 64

    browser_event = CapiEventEnvelope.from_canonical(
        event_name="Purchase",
        source_channel=CapiSourceChannel.BROWSER,
        event_time_utc=1_766_000_000,
        session_or_transaction_key=tx_key,
        dedup_window_seconds=3_600,
        payload_metadata={"utm_source": "linkedin", "utm_campaign": "q4_enterprise"},
    )
    server_event = CapiEventEnvelope.from_canonical(
        event_name="Purchase",
        source_channel=CapiSourceChannel.SERVER,
        event_time_utc=1_766_000_045,
        session_or_transaction_key=tx_key,
        dedup_window_seconds=3_600,
        payload_metadata={"utm_source": "linkedin", "utm_campaign": "q4_enterprise"},
    )
    assert browser_event.event_id == server_event.event_id == expected_id

    first = gate.ingest(browser_event)
    assert first.accepted is True
    assert first.deduplicated is False
    assert first.status is CapiDedupStatus.ACCEPTED_PRIMARY
    assert first.unique_event_count == 1

    # Evento server complementar dentro da janela é deduplicado sem dupla contagem
    second = gate.ingest(server_event)
    assert second.accepted is True
    assert second.deduplicated is True
    assert second.status is CapiDedupStatus.DEDUPLICATED_WITHIN_WINDOW
    assert second.unique_event_count == 1
    assert gate.unique_event_count == 1

    # Replay fora da janela de deduplicação falha fechado
    late_replay = CapiEventEnvelope.from_canonical(
        event_name="Purchase",
        source_channel=CapiSourceChannel.SERVER,
        event_time_utc=1_766_005_000,
        session_or_transaction_key=tx_key,
        dedup_window_seconds=3_600,
    )
    rejected_late = gate.ingest(late_replay)
    assert rejected_late.accepted is False
    assert rejected_late.deduplicated is False
    assert rejected_late.status is CapiDedupStatus.REJECTED_OUTSIDE_DEDUP_WINDOW
    assert gate.unique_event_count == 1

    # event_id aleatório/não determinístico ou vazio é rejeitado fail-closed
    forged_event = CapiEventEnvelope(
        event_name="Purchase",
        source_channel=CapiSourceChannel.BROWSER,
        event_time_utc=1_766_000_010,
        session_or_transaction_key="checkout-order-2026-0002",
        event_id="random-non-deterministic-uuid-1234",
    )
    rejected_forged = gate.ingest(forged_event)
    assert rejected_forged.accepted is False
    assert rejected_forged.status is CapiDedupStatus.REJECTED_NON_DETERMINISTIC_EVENT_ID
    assert gate.unique_event_count == 1


def test_capi_gate_rejects_pii_in_payload_metadata() -> None:
    """M-S15 + M-S26: CAPI rejeita metadados contaminados por PII."""
    gate = CapiDeduplicationGate()
    tainted = CapiEventEnvelope.from_canonical(
        event_name="Lead",
        source_channel=CapiSourceChannel.SERVER,
        event_time_utc=1_766_001_000,
        session_or_transaction_key="lead-2026-99",
        payload_metadata={"utm_source": "ads", "email": "ceo@cliente.com.br"},
    )
    verdict = gate.ingest(tainted)
    assert verdict.accepted is False
    assert verdict.status is CapiDedupStatus.REJECTED_PII_IN_PAYLOAD
    assert gate.unique_event_count == 0


def test_ab_test_requires_z_beta_sample_size_and_rejects_peeking() -> None:
    """M-S16/M-S17: exige tamanho amostral com z_beta e bloqueia peeking/parada antecipada."""
    gate = AbExperimentGate()
    baseline = Decimal("0.10")
    mde = Decimal("0.02")
    z_alpha = Decimal("1.96")
    z_beta = Decimal("0.8416")  # poder estatístico de 80%

    required_n = compute_fixed_horizon_sample_size(baseline, mde, z_alpha, z_beta)
    assert required_n > 3_500

    # 1. Rejeita z_beta ausente/zerado (sem poder estatístico)
    with pytest.raises(GrowthCroGateError) as exc_info:
        compute_fixed_horizon_sample_size(baseline, mde, z_alpha, Decimal("0"))
    assert exc_info.value.invariant == "M-S16"

    spec_no_power = AbExperimentSpec(
        experiment_id="exp-cro-checkout-01",
        baseline_rate=baseline,
        minimum_detectable_effect=mde,
        z_alpha=z_alpha,
        z_beta=Decimal("0"),
        fixed_horizon_n=required_n,
    )
    obs_full = AbExperimentObservation(
        experiment_id="exp-cro-checkout-01",
        control_n=required_n,
        treatment_n=required_n,
        control_conversions=int(required_n * Decimal("0.10")),
        treatment_conversions=int(required_n * Decimal("0.125")),
    )
    verdict_no_power = gate.evaluate(spec_no_power, obs_full)
    assert verdict_no_power.passed is False
    assert verdict_no_power.status is AbGateStatus.REJECTED_INVALID_SPEC
    assert "M-S16" in verdict_no_power.violated_invariants

    # 2. Rejeita fixed_horizon_n subdimensionado (ex.: calculado sem z_beta)
    underpowered_spec = AbExperimentSpec(
        experiment_id="exp-cro-checkout-01",
        baseline_rate=baseline,
        minimum_detectable_effect=mde,
        z_alpha=z_alpha,
        z_beta=z_beta,
        fixed_horizon_n=required_n - 1,
    )
    verdict_underpowered = gate.evaluate(underpowered_spec, obs_full)
    assert verdict_underpowered.passed is False
    assert verdict_underpowered.status is AbGateStatus.REJECTED_UNDERPOWERED_SAMPLE_SIZE
    assert "M-S16" in verdict_underpowered.violated_invariants

    # 3. Rejeita peeking explícito (allow_peeking=True ou interim_look_count > 0)
    valid_spec = AbExperimentSpec(
        experiment_id="exp-cro-checkout-01",
        baseline_rate=baseline,
        minimum_detectable_effect=mde,
        z_alpha=z_alpha,
        z_beta=z_beta,
        fixed_horizon_n=required_n,
        allow_peeking=False,
    )
    peeking_spec = AbExperimentSpec(
        experiment_id="exp-cro-checkout-01",
        baseline_rate=baseline,
        minimum_detectable_effect=mde,
        z_alpha=z_alpha,
        z_beta=z_beta,
        fixed_horizon_n=required_n,
        allow_peeking=True,
    )
    verdict_allow_peek = gate.evaluate(peeking_spec, obs_full)
    assert verdict_allow_peek.passed is False
    assert verdict_allow_peek.status is AbGateStatus.REJECTED_PEEKING_OR_EARLY_STOP
    assert "M-S17" in verdict_allow_peek.violated_invariants

    obs_interim_peek = AbExperimentObservation(
        experiment_id="exp-cro-checkout-01",
        control_n=required_n,
        treatment_n=required_n,
        control_conversions=int(required_n * Decimal("0.10")),
        treatment_conversions=int(required_n * Decimal("0.125")),
        interim_look_count=1,
    )
    verdict_interim = gate.evaluate(valid_spec, obs_interim_peek)
    assert verdict_interim.passed is False
    assert verdict_interim.status is AbGateStatus.REJECTED_PEEKING_OR_EARLY_STOP

    # 4. Rejeita parada antecipada antes do horizonte fixo
    obs_early = AbExperimentObservation(
        experiment_id="exp-cro-checkout-01",
        control_n=required_n // 2,
        treatment_n=required_n // 2,
        control_conversions=150,
        treatment_conversions=250,
        early_stop_requested=True,
    )
    verdict_early_stop = gate.evaluate(valid_spec, obs_early)
    assert verdict_early_stop.passed is False
    assert verdict_early_stop.status is AbGateStatus.REJECTED_PEEKING_OR_EARLY_STOP

    obs_incomplete = AbExperimentObservation(
        experiment_id="exp-cro-checkout-01",
        control_n=required_n - 10,
        treatment_n=required_n,
        control_conversions=300,
        treatment_conversions=400,
    )
    verdict_incomplete = gate.evaluate(valid_spec, obs_incomplete)
    assert verdict_incomplete.passed is False
    assert verdict_incomplete.status is AbGateStatus.REJECTED_HORIZON_NOT_REACHED
    assert "M-S17" in verdict_incomplete.violated_invariants

    # 5. Aprova quando fixed_horizon_n >= required_n, sem peeking e horizonte atingido
    verdict_ok = gate.evaluate(valid_spec, obs_full)
    assert verdict_ok.passed is True
    assert verdict_ok.status is AbGateStatus.APPROVED_FIXED_HORIZON
    assert verdict_ok.required_n_per_variant == required_n
    assert verdict_ok.z_statistic is not None and verdict_ok.z_statistic > Decimal("0")


def test_pmf_gate_blocks_churn_above_05_pct_monthly() -> None:
    """M-S1..M-S4, M-S18: bloqueia PMF com churn mensal >= 0,5% (anual >= 6%) e exige PLG/SLG."""
    gate = PmfDiscoveryGate()

    # 1. Bloqueio no limite exato: churn mensal == 0,5% (0.005)
    at_boundary = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=10,
        gtm_motion=GtmMotion.SLG,
        monthly_churn_rate=MAX_PMF_MONTHLY_CHURN_RATE,  # 0.005 = 0.5%/mês
        annual_churn_rate=Decimal("0.0584"),
        active_cohort_months=6,
        cohort_customer_count=40,
    )
    verdict_boundary = gate.evaluate(at_boundary)
    assert verdict_boundary.passed is False
    assert verdict_boundary.pmf_allowed is False
    assert verdict_boundary.status is PmfGateStatus.REJECTED_CHURN_ABOVE_PMF_THRESHOLD
    assert "M-S3" in verdict_boundary.violated_invariants

    # 2. Bloqueio acima do limite mensal (0,8%/mês) e anual (9,2%/ano)
    high_churn = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=10,
        gtm_motion=GtmMotion.PLG,
        monthly_churn_rate=Decimal("0.008"),
        annual_churn_rate=Decimal("0.092"),
        active_cohort_months=6,
        cohort_customer_count=50,
    )
    verdict_high = gate.evaluate(high_churn)
    assert verdict_high.passed is False
    assert verdict_high.pmf_allowed is False
    assert verdict_high.status is PmfGateStatus.REJECTED_CHURN_ABOVE_PMF_THRESHOLD
    assert "M-S3" in verdict_high.violated_invariants
    assert "M-S4" in verdict_high.violated_invariants

    # 3. Bloqueio quando churn anual >= 6% mesmo com mensal < 0,5%
    high_annual = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=10,
        gtm_motion=GtmMotion.SLG,
        monthly_churn_rate=Decimal("0.004"),
        annual_churn_rate=MAX_PMF_ANNUAL_CHURN_RATE,  # 0.06 = 6%/ano
        active_cohort_months=12,
        cohort_customer_count=50,
    )
    verdict_annual = gate.evaluate(high_annual)
    assert verdict_annual.passed is False
    assert verdict_annual.pmf_allowed is False
    assert verdict_annual.status is PmfGateStatus.REJECTED_CHURN_ABOVE_PMF_THRESHOLD
    assert "M-S4" in verdict_annual.violated_invariants

    # 4. Bloqueio quando movimento GTM (PLG vs SLG) não é declarado (`M-S18`)
    missing_gtm = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=10,
        gtm_motion=None,
        monthly_churn_rate=Decimal("0.003"),
        annual_churn_rate=Decimal("0.036"),
        active_cohort_months=6,
        cohort_customer_count=40,
    )
    verdict_missing_gtm = gate.evaluate(missing_gtm)
    assert verdict_missing_gtm.passed is False
    assert verdict_missing_gtm.pmf_allowed is False
    assert verdict_missing_gtm.status is PmfGateStatus.REJECTED_MISSING_GTM_MOTION
    assert "M-S18" in verdict_missing_gtm.violated_invariants

    # 5. Bloqueio sem declaração de ICP (`M-S1`) ou evidência insuficiente (`M-S2`)
    missing_icp = PmfGateEvidence(
        icp_segment_id="   ",
        icp_pain_evidence_count=10,
        gtm_motion=GtmMotion.PLG,
        monthly_churn_rate=Decimal("0.003"),
        annual_churn_rate=Decimal("0.036"),
        active_cohort_months=6,
        cohort_customer_count=40,
    )
    assert gate.evaluate(missing_icp).status is PmfGateStatus.REJECTED_MISSING_ICP_DECLARATION

    weak_discovery = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=2,
        gtm_motion=GtmMotion.PLG,
        monthly_churn_rate=Decimal("0.003"),
        annual_churn_rate=Decimal("0.036"),
        active_cohort_months=6,
        cohort_customer_count=40,
    )
    assert (
        gate.evaluate(weak_discovery).status
        is PmfGateStatus.REJECTED_INSUFFICIENT_DISCOVERY_EVIDENCE
    )

    # 6. Aprovação com ICP, evidência, PLG/SLG e churn estritamente abaixo dos tetos
    healthy = PmfGateEvidence(
        icp_segment_id="ai-native-enterprise-vendor",
        icp_pain_evidence_count=10,
        gtm_motion=GtmMotion.SLG,
        monthly_churn_rate=Decimal("0.004"),
        annual_churn_rate=Decimal("0.047"),
        active_cohort_months=6,
        cohort_customer_count=40,
    )
    verdict_ok = gate.evaluate(healthy)
    assert verdict_ok.passed is True
    assert verdict_ok.pmf_allowed is True
    assert verdict_ok.status is PmfGateStatus.APPROVED_PMF_GATE
    assert verdict_ok.gtm_motion is GtmMotion.SLG


def test_utm_attribution_strips_pii() -> None:
    """M-S26..M-S28: sanitiza PII em parâmetros UTM, valores codificados e URLs."""
    sanitizer = UtmAttributionSanitizer()

    tainted_params = {
        "utm_source": "google",
        "utm_medium": "cpc",
        "utm_campaign": "q4_2026_enterprise",
        "utm_term": "joao.silva@empresa.com.br",
        "utm_content": "cpf_123.456.789-01",
        "email": "maria@cliente.org",
        "telefone": "+55 11 98765-4321",
        "cpf": "12345678901",
        "ip_address": "192.168.10.42",
    }

    result = sanitizer.sanitize_params(tainted_params)
    assert result.pii_detected is True
    assert dict(result.sanitized_params) == {
        "utm_source": "google",
        "utm_medium": "cpc",
        "utm_campaign": "q4_2026_enterprise",
    }
    for key in ("utm_term", "utm_content", "email", "telefone", "cpf", "ip_address"):
        assert key in result.stripped_keys
        assert key not in result.sanitized_params

    # assert_no_pii falha fechado quando há PII e passa para UTMs limpos
    with pytest.raises(GrowthCroGateError) as exc_info:
        sanitizer.assert_no_pii(tainted_params)
    assert exc_info.value.reason == "pii_detected_in_attribution"
    sanitizer.assert_no_pii(result.sanitized_params)

    # Sanitização de URL com PII percent-encoded (inclusive dupla codificação) e fragmento
    tainted_url = (
        "https://arkhe.computer/demo"
        "?utm_source=linkedin"
        "&utm_campaign=launch_2026"
        "&utm_term=contato%2540empresa.com.br"
        "&utm_content=tel_%2B55%2011%2098765-4321"
        "&email=lead%40acme.io"
        "#cpf=123.456.789-01"
    )
    url_result = sanitizer.sanitize_url(tainted_url)
    assert url_result.pii_detected is True
    assert url_result.sanitized_url == (
        "https://arkhe.computer/demo?utm_campaign=launch_2026&utm_source=linkedin"
    )
    assert "empresa.com.br" not in (url_result.sanitized_url or "")
    assert "acme.io" not in (url_result.sanitized_url or "")
    assert "123.456.789-01" not in (url_result.sanitized_url or "")
    assert "98765-4321" not in (url_result.sanitized_url or "")
    assert "#fragment" in url_result.stripped_keys


def test_growth_gates_canonical_single_source() -> None:
    """Garante fonte única (sem growth_experimentation.py/flags.rs), S-G1..S-G15, M-S5..M-S10 e z_beta."""
    repo_root = Path(__file__).resolve().parents[3]
    assert not (
        repo_root / "python/arkhe-validators/src/arkhe_validators/growth_experimentation.py"
    ).exists(), "módulo duplicado growth_experimentation.py não pode existir"
    assert not (repo_root / "p2p/arkhe-p2p-test/src/flags.rs").exists(), (
        "módulo duplicado p2p/arkhe-p2p-test/src/flags.rs não pode existir"
    )

    # 1. Catálogo canônico S-G1..S-G15 completo e rastreável
    assert len(RevenueGateId) == 15
    assert len(REVENUE_GATE_CATALOG) == 15
    for idx, gate_id in enumerate(RevenueGateId, start=1):
        assert gate_id.value == f"S-G{idx}"
        desc = get_revenue_gate_descriptor(gate_id)
        assert desc.gate_id is gate_id
        assert desc.invariants
        assert "::" in desc.consumer_test

    # 2. Caso migrado de z_beta via alpha/power (baseline=0.10, mde=0.05, alpha=0.05, power=0.80 -> n=686)
    z_alpha, z_beta = compute_z_scores_from_alpha_power(alpha=0.05, power=0.80)
    assert z_alpha > Decimal("1.9599")
    assert z_beta > Decimal("0.8416")
    spec_from_power = AbExperimentSpec.from_alpha_power(
        experiment_id="exp-checkout-2026-q4",
        baseline_rate=Decimal("0.10"),
        minimum_detectable_effect=Decimal("0.05"),
        alpha=Decimal("0.05"),
        power=Decimal("0.80"),
    )
    assert spec_from_power.fixed_horizon_n == 686

    with pytest.raises(GrowthCroGateError) as power_err:
        compute_z_scores_from_alpha_power(alpha=0.05, power=0.50)
    assert power_err.value.invariant == "M-S16"

    # 3. M-S5..M-S10 fail-closed
    mvp_ok = MvpKillCriteriaSpec(
        experiment_id="mvp-01",
        hypothesis="Fluxo self-serve reduz tempo de ativação",
        kill_metric_name="d7_activation",
        kill_threshold_bps=2_500,
        observed_metric_bps=3_000,
        evaluation_window_days=14,
        elapsed_days=14,
        kill_or_pivot_executed=False,
    )
    validate_mvp_kill_criteria(mvp_ok)
    with pytest.raises(GrowthCroGateError) as ms5_err:
        validate_mvp_kill_criteria(
            MvpKillCriteriaSpec(
                experiment_id="mvp-01",
                hypothesis="Fluxo self-serve reduz tempo de ativação",
                kill_metric_name="d7_activation",
                kill_threshold_bps=2_500,
                observed_metric_bps=1_200,
                evaluation_window_days=14,
                elapsed_days=14,
                kill_or_pivot_executed=False,
            )
        )
    assert ms5_err.value.invariant == "M-S5"

    validate_discovery_icp(
        DiscoveryIcpSpec(
            icp_segment_id="enterprise-ai-compliance",
            problem_statement="Auditoria de recibos de inferência",
            primary_interviews_count=6,
            willingness_to_pay_evidence_count=3,
        )
    )
    with pytest.raises(GrowthCroGateError) as ms6_err:
        validate_discovery_icp(
            DiscoveryIcpSpec(
                icp_segment_id="enterprise-ai-compliance",
                problem_statement="Auditoria de recibos de inferência",
                primary_interviews_count=2,
                willingness_to_pay_evidence_count=3,
            )
        )
    assert ms6_err.value.invariant == "M-S6"

    validate_gtm_motion_declaration(
        GtmMotionDeclaration(
            motion=GtmMotion.PLG,
            self_serve_activation_enabled=True,
            sales_playbook_ref=None,
            target_acv_minor=360_000,
            observed_cohort_size=30,
            observed_activation_rate_bps=2_800,
        )
    )
    with pytest.raises(GrowthCroGateError) as ms7_err:
        validate_gtm_motion_declaration(
            GtmMotionDeclaration(
                motion=None,
                self_serve_activation_enabled=True,
                sales_playbook_ref=None,
                target_acv_minor=360_000,
                observed_cohort_size=30,
                observed_activation_rate_bps=2_800,
            )
        )
    assert ms7_err.value.invariant == "M-S7"

    with pytest.raises(GrowthCroGateError) as ms8_err:
        validate_gtm_motion_declaration(
            GtmMotionDeclaration(
                motion=GtmMotion.SLG,
                self_serve_activation_enabled=False,
                sales_playbook_ref="docs/playbooks/slg-v1.md",
                target_acv_minor=1_200_000,
                observed_cohort_size=5,
                observed_activation_rate_bps=2_500,
                min_cohort_size=20,
            )
        )
    assert ms8_err.value.invariant == "M-S8"

    v1 = VersionedInstrumentationSpec(
        event_name="checkout_completed",
        schema_version="v1.0.0",
        owner="time-growth@arkhe.cloud",
        required_fields=frozenset({"event_id", "plan_tier", "currency"}),
        pii_scrubbed=True,
    )
    validate_versioned_instrumentation(v1)
    with pytest.raises(GrowthCroGateError) as ms9_err:
        validate_versioned_instrumentation(
            VersionedInstrumentationSpec(
                event_name="checkout_completed",
                schema_version="v1.0.0",
                owner="time-growth@arkhe.cloud",
                required_fields=frozenset({"event_id", "cpf"}),
                pii_scrubbed=True,
            )
        )
    assert ms9_err.value.invariant == "M-S9"

    with pytest.raises(GrowthCroGateError) as ms10_err:
        validate_instrumentation_evolution(
            v1,
            VersionedInstrumentationSpec(
                event_name="checkout_completed",
                schema_version="v1.0.0",
                owner="time-growth@arkhe.cloud",
                required_fields=frozenset({"event_id", "plan_tier", "currency", "cohort_id"}),
                pii_scrubbed=True,
            ),
        )
    assert ms10_err.value.invariant == "M-S10"

    validate_instrumentation_evolution(
        v1,
        VersionedInstrumentationSpec(
            event_name="checkout_completed",
            schema_version="v1.1.0",
            owner="time-growth@arkhe.cloud",
            required_fields=frozenset({"event_id", "plan_tier", "currency", "cohort_id"}),
            pii_scrubbed=True,
        ),
    )


def test_organic_funnel_seo_gate_fail_closed() -> None:
    """Portão fail-closed de SEO orgânico: bloqueia CSR legado, divergência de canonical, noindex, links quebrados, OG/JSON-LD e lacunas."""
    repo_root = Path(__file__).resolve().parents[3]
    assert not (repo_root / "site").exists(), (
        "pacote legado Vite CSR site/ deve permanecer removido"
    )

    healthy_routes = (
        OrganicRouteSeoSpec(
            path="/",
            title="Arkhe-Intra | Governança verificável",
            description="Documentos, assinaturas e evidências em um workplace verificável.",
            canonical="/",
            ssr_rendered=True,
            robots_index=True,
            in_sitemap=True,
        ),
        OrganicRouteSeoSpec(
            path="/arkhe-chain",
            title="arkhe-chain | Nó local com falha fechada",
            description="arkhe-chain — nó local com falha fechada. Não homologado.",
            canonical="/arkhe-chain",
            ssr_rendered=True,
            robots_index=True,
            in_sitemap=True,
        ),
        OrganicRouteSeoSpec(
            path="/faturamento",
            title="Faturamento e Planos | Arkhe-Intra",
            description="Consulte planos, consumo verificável, faturas e alertas de cota.",
            canonical="/faturamento",
            ssr_rendered=True,
            robots_index=True,
            in_sitemap=True,
        ),
        OrganicRouteSeoSpec(
            path="/registro",
            title="Registro de Credencial | Arkhe-Intra",
            description="Valide seu convite de governança e registre sua chave Ed25519.",
            canonical="/registro",
            ssr_rendered=True,
            robots_index=True,
            in_sitemap=True,
        ),
    )

    healthy_spec = OrganicFunnelSeoSpec(
        canonical_origin="https://intra.arkhe.chain",
        landing_route="/arkhe-chain",
        routes=healthy_routes,
        legacy_csr_site_present=False,
        google_site_verification="gsc-live-token",
        bing_site_verification="bing-live-token",
        require_search_verification=True,
    )
    ok_verdict = evaluate_organic_funnel_seo_gate(healthy_spec)
    assert ok_verdict.passed is True
    assert ok_verdict.status is OrganicSeoGateStatus.APPROVED_ORGANIC_SEO_GATE
    assert ok_verdict.violated_invariants == ()

    # 1. Bloqueia se o pacote legado Vite CSR (site/) ainda existir
    csr_legacy = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=healthy_routes,
            legacy_csr_site_present=True,
        )
    )
    assert csr_legacy.passed is False
    assert csr_legacy.status is OrganicSeoGateStatus.REJECTED_LEGACY_CSR_SITE_PRESENT

    # 2. Bloqueia divergência de canonical/subpath (ex.: base '/arkhe-chain/' vs 'https://arkhe.chain/')
    divergent_origin = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://arkhe.chain/arkhe-chain/",
            landing_route="/arkhe-chain",
            routes=healthy_routes,
        )
    )
    assert divergent_origin.passed is False
    assert divergent_origin.status is OrganicSeoGateStatus.REJECTED_CANONICAL_DIVERGENCE

    divergent_route_canonical = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                OrganicRouteSeoSpec(
                    path="/arkhe-chain",
                    title="arkhe-chain",
                    description="Landing",
                    canonical="https://arkhe.chain/",
                    ssr_rendered=True,
                    robots_index=True,
                    in_sitemap=True,
                ),
                healthy_routes[2],
                healthy_routes[3],
            ),
        )
    )
    assert divergent_route_canonical.passed is False
    assert divergent_route_canonical.status is OrganicSeoGateStatus.REJECTED_CANONICAL_DIVERGENCE

    # 3. Bloqueia landing sem SSR nativo
    non_ssr = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                OrganicRouteSeoSpec(
                    path="/arkhe-chain",
                    title="arkhe-chain",
                    description="Landing CSR",
                    canonical="/arkhe-chain",
                    ssr_rendered=False,
                    robots_index=True,
                    in_sitemap=True,
                ),
                healthy_routes[2],
                healthy_routes[3],
            ),
        )
    )
    assert non_ssr.passed is False
    assert non_ssr.status is OrganicSeoGateStatus.REJECTED_NON_SSR_LANDING

    # 4. Bloqueia noindex em rota do funil (/faturamento ou /registro)
    noindex_faturamento = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                healthy_routes[1],
                OrganicRouteSeoSpec(
                    path="/faturamento",
                    title="Faturamento",
                    description="Planos",
                    canonical="/faturamento",
                    ssr_rendered=True,
                    robots_index=False,
                    in_sitemap=True,
                ),
                healthy_routes[3],
            ),
        )
    )
    assert noindex_faturamento.passed is False
    assert noindex_faturamento.status is OrganicSeoGateStatus.REJECTED_NOINDEX_ON_FUNNEL_ROUTE

    # 5. Bloqueia ausência no sitemap.xml
    missing_sitemap = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                healthy_routes[1],
                healthy_routes[2],
                OrganicRouteSeoSpec(
                    path="/registro",
                    title="Registro",
                    description="Cadastro",
                    canonical="/registro",
                    ssr_rendered=True,
                    robots_index=True,
                    in_sitemap=False,
                ),
            ),
        )
    )
    assert missing_sitemap.passed is False
    assert missing_sitemap.status is OrganicSeoGateStatus.REJECTED_MISSING_SITEMAP_COVERAGE

    # 6. Bloqueia ausência de verificação GSC/Bing quando exigida
    missing_verification = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=healthy_routes,
            google_site_verification="   ",
            bing_site_verification=None,
            require_search_verification=True,
        )
    )
    assert missing_verification.passed is False
    assert missing_verification.status is OrganicSeoGateStatus.REJECTED_MISSING_SEARCH_VERIFICATION

    # 7. Bloqueia rota obrigatória ausente (ex.: /registro faltando)
    missing_route = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=healthy_routes[:3],
        )
    )
    assert missing_route.passed is False
    assert missing_route.status is OrganicSeoGateStatus.REJECTED_MISSING_ROUTE_METADATA

    # 8. Bloqueia links quebrados, ausência de OG/X Cards, JSON-LD ausente e broken_link_count negativo
    broken_links = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                healthy_routes[1],
                OrganicRouteSeoSpec(
                    path="/faturamento",
                    title="Faturamento",
                    description="Planos",
                    canonical="/faturamento",
                    broken_link_count=2,
                ),
                healthy_routes[3],
            ),
        )
    )
    assert broken_links.passed is False
    assert broken_links.status is OrganicSeoGateStatus.REJECTED_BROKEN_LINKS

    missing_social = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                healthy_routes[1],
                OrganicRouteSeoSpec(
                    path="/faturamento",
                    title="Faturamento",
                    description="Planos",
                    canonical="/faturamento",
                    has_og_and_x_cards=False,
                ),
                healthy_routes[3],
            ),
        )
    )
    assert missing_social.passed is False
    assert missing_social.status is OrganicSeoGateStatus.REJECTED_MISSING_SOCIAL_META

    missing_jsonld = evaluate_organic_funnel_seo_gate(
        OrganicFunnelSeoSpec(
            canonical_origin="https://intra.arkhe.chain",
            landing_route="/arkhe-chain",
            routes=(
                healthy_routes[0],
                healthy_routes[1],
                OrganicRouteSeoSpec(
                    path="/faturamento",
                    title="Faturamento",
                    description="Planos",
                    canonical="/faturamento",
                    has_json_ld=False,
                ),
                healthy_routes[3],
            ),
        )
    )
    assert missing_jsonld.passed is False
    assert missing_jsonld.status is OrganicSeoGateStatus.REJECTED_MISSING_JSON_LD

    with pytest.raises(GrowthCroGateError):
        OrganicRouteSeoSpec(
            path="/faturamento",
            title="Faturamento",
            description="Planos",
            canonical="/faturamento",
            broken_link_count=-1,
        )
