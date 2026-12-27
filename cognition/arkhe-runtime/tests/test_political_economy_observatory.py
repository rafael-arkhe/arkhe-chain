"""Testes de contrato e consumidor fail-closed para `PoliticalEconomyReport` (Observatório F4)."""

from __future__ import annotations

import importlib
from dataclasses import replace

import pytest
from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.political_economy_observatory import (
    POL_G1_BPS_MAX,
    POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION,
    REQUIRED_CONCENTRATION_DIMENSIONS,
    ConcentrationMetrics,
    EconomicRegimeDimension,
    EmpiricalRegimeInstrument,
    PoliticalEconomyObservatory,
    PoliticalEconomyReport,
    PoliticalEconomyReportError,
    PowerConcentrationDimension,
    RegimeInstrument,
    ResidualClaimRecord,
    SkillAtrophyMetrics,
    aggregate_political_economy_reports,
    compute_hhi_from_shares,
    validate_political_economy_report,
)
from arkhe_runtime.viability_observatory import AvcViabilityObservatory


def _hex64(ch: str) -> str:
    return ch * 64


def _make_instrument(
    *,
    instrument_id: str = "inst-pnad-compute-v1",
    covered_dimensions: tuple[EconomicRegimeDimension, ...] = (
        EconomicRegimeDimension.ADOPTION,
        EconomicRegimeDimension.EMPLOYMENT,
        EconomicRegimeDimension.WAGES,
        EconomicRegimeDimension.CONCENTRATION,
    ),
) -> RegimeInstrument:
    return RegimeInstrument(
        instrument_id=instrument_id,
        instrument_name="Painel Longitudinal de Adoção, Trabalho e Concentração",
        methodology="diferencas_em_diferencas_com_registro_administrativo",
        covered_dimensions=covered_dimensions,
        source_uri="https://observatory.arkhe.local/instruments/inst-pnad-compute-v1",
        instrument_digest=_hex64("a"),
    )


def _make_concentration(
    *,
    market_hhi: float = 0.42,
    compute_hhi: float = 0.68,
    data_hhi: float = 0.55,
    bargaining_power_hhi: float = 0.49,
    top_k_market_share: float = 0.71,
    top_k_compute_share: float = 0.86,
    top_k_data_share: float = 0.78,
    top_k_bargaining_power_share: float = 0.74,
    top_k: int = 4,
) -> ConcentrationMetrics:
    return ConcentrationMetrics(
        market_hhi=market_hhi,
        compute_hhi=compute_hhi,
        data_hhi=data_hhi,
        bargaining_power_hhi=bargaining_power_hhi,
        top_k_market_share=top_k_market_share,
        top_k_compute_share=top_k_compute_share,
        top_k_data_share=top_k_data_share,
        top_k_bargaining_power_share=top_k_bargaining_power_share,
        top_k=top_k,
    )


def _make_skill_atrophy(
    *,
    baseline_proficiency: float = 0.88,
    observed_proficiency: float = 0.74,
    atrophy_rate: float = 0.159091,
    human_override_success_rate: float = 0.81,
    assessed_cohort_size: int = 120,
    measurement_window_days: int = 180,
) -> SkillAtrophyMetrics:
    return SkillAtrophyMetrics(
        baseline_proficiency=baseline_proficiency,
        observed_proficiency=observed_proficiency,
        atrophy_rate=atrophy_rate,
        human_override_success_rate=human_override_success_rate,
        assessed_cohort_size=assessed_cohort_size,
        measurement_window_days=measurement_window_days,
    )


def _make_residual_claims() -> tuple[ResidualClaimRecord, ...]:
    return (
        ResidualClaimRecord(
            claim_id="claim-compute-01",
            holder_id="holder-cloud-consortium",
            holder_class="compute_provider",
            claim_scope="compute_rents",
            share_fraction=0.55,
            governance_rights=("capacity_allocation", "pricing_policy"),
            provenance_digest=_hex64("b"),
        ),
        ResidualClaimRecord(
            claim_id="claim-labor-02",
            holder_id="holder-engineering-coop",
            holder_class="labor_cooperative",
            claim_scope="net_surplus",
            share_fraction=0.30,
            governance_rights=("audit_access", "skill_retraining_fund"),
            provenance_digest=_hex64("c"),
        ),
        ResidualClaimRecord(
            claim_id="claim-public-03",
            holder_id="holder-sovereign-trust",
            holder_class="public_trust",
            claim_scope="data_royalties",
            share_fraction=0.15,
            governance_rights=("public_audit",),
            provenance_digest=_hex64("d"),
        ),
    )


def _make_report(
    *,
    report_id: str = "pe-report-br-se-001",
    region: str = "BR-SE",
    sector: str = "software_engineering",
    period_start_at: int = 1_700_000_000,
    period_end_at: int = 1_707_776_000,
    recorded_at: int = 1_707_800_000,
    regime_instrument: RegimeInstrument | None = None,
    concentration: ConcentrationMetrics | None = None,
    skill_atrophy: SkillAtrophyMetrics | None = None,
    residual_claims: tuple[ResidualClaimRecord, ...] | None = None,
    regime_signals: dict[EconomicRegimeDimension, float] | None = None,
) -> PoliticalEconomyReport:
    return PoliticalEconomyReport(
        report_id=report_id,
        region=region,
        sector=sector,
        period_start_at=period_start_at,
        period_end_at=period_end_at,
        recorded_at=recorded_at,
        regime_signals=(
            {
                EconomicRegimeDimension.ADOPTION: 0.72,
                EconomicRegimeDimension.EMPLOYMENT: -0.08,
                EconomicRegimeDimension.WAGES: 0.04,
                EconomicRegimeDimension.CONCENTRATION: 0.68,
            }
            if regime_signals is None
            else regime_signals
        ),
        regime_label="concentrated_augmentation",
        regime_instrument=_make_instrument() if regime_instrument is None else regime_instrument,
        concentration=_make_concentration() if concentration is None else concentration,
        skill_atrophy=_make_skill_atrophy() if skill_atrophy is None else skill_atrophy,
        residual_claims=_make_residual_claims() if residual_claims is None else residual_claims,
        provenance_digests=(_hex64("e"), _hex64("f")),
    )


def test_political_economy_report_requires_instrument_and_residual_claims() -> None:
    """Teste consumidor obrigatório: falha se relatório omitir instrumento, concentração ou residual claims."""
    valid_report = _make_report()
    validated = validate_political_economy_report(valid_report)
    assert validated.report_id == valid_report.report_id
    assert validated.schema_version == POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION
    assert len(validated.compute_digest()) == 64

    # 1. Omitir instrumento declarado -> falha fail-closed.
    without_instrument = replace(valid_report, regime_instrument=None)
    with pytest.raises(PoliticalEconomyReportError) as inst_err:
        validate_political_economy_report(without_instrument)
    assert inst_err.value.reason == "missing_regime_instrument"

    # 2. Instrumento com dimensões incompletas (omite 'concentration') -> falha fail-closed.
    partial_instrument = replace(
        _make_instrument(),
        covered_dimensions=(
            EconomicRegimeDimension.ADOPTION,
            EconomicRegimeDimension.EMPLOYMENT,
            EconomicRegimeDimension.WAGES,
        ),
    )
    with pytest.raises(PoliticalEconomyReportError) as partial_inst_err:
        validate_political_economy_report(
            replace(valid_report, regime_instrument=partial_instrument)
        )
    assert partial_inst_err.value.reason == "incomplete_regime_instrument_dimensions"

    # 3. Omitir métricas de concentração de mercado/compute/dados -> falha fail-closed.
    without_concentration = replace(valid_report, concentration=None)
    with pytest.raises(PoliticalEconomyReportError) as conc_err:
        validate_political_economy_report(without_concentration)
    assert conc_err.value.reason == "missing_concentration_metrics"

    # 4. Omitir detentores de residual claims (lista vazia) -> falha fail-closed.
    without_claims = replace(valid_report, residual_claims=())
    with pytest.raises(PoliticalEconomyReportError) as claims_err:
        validate_political_economy_report(without_claims)
    assert claims_err.value.reason == "missing_residual_claims"

    # 5. Registro de residual claim sem detentor (holder_id vazio) -> falha fail-closed.
    blank_holder_claim = replace(_make_residual_claims()[0], holder_id="   ")
    with pytest.raises(PoliticalEconomyReportError) as holder_err:
        validate_political_economy_report(
            replace(valid_report, residual_claims=(blank_holder_claim,))
        )
    assert holder_err.value.reason == "invalid_residual_claim_holder"


def test_political_economy_report_enforces_regime_dimensions_atrophy_and_epistemic_limits() -> None:
    """Valida dimensões obrigatórias de regime, atrofia humana, soma de claims e limites epistêmicos."""
    valid_report = _make_report()

    # 1. Sinal de regime omitindo 'wages' -> falha fail-closed.
    incomplete_signals = {
        EconomicRegimeDimension.ADOPTION: 0.72,
        EconomicRegimeDimension.EMPLOYMENT: -0.08,
        EconomicRegimeDimension.CONCENTRATION: 0.68,
    }
    with pytest.raises(PoliticalEconomyReportError) as sig_err:
        validate_political_economy_report(replace(valid_report, regime_signals=incomplete_signals))
    assert sig_err.value.reason == "missing_regime_dimensions"

    # 2. Omitir atrofia de habilidades humanas -> falha fail-closed.
    with pytest.raises(PoliticalEconomyReportError) as atrophy_err:
        validate_political_economy_report(replace(valid_report, skill_atrophy=None))
    assert atrophy_err.value.reason == "missing_skill_atrophy_metrics"

    # 3. Soma de share_fraction > 1.0 -> falha fail-closed.
    over_allocated = (
        replace(_make_residual_claims()[0], share_fraction=0.70),
        replace(_make_residual_claims()[1], share_fraction=0.45),
    )
    with pytest.raises(PoliticalEconomyReportError) as share_err:
        validate_political_economy_report(replace(valid_report, residual_claims=over_allocated))
    assert share_err.value.reason == "residual_claim_share_overflow"

    # 4. Concentração fora de [0.0, 1.0] -> falha fail-closed.
    bad_conc = replace(_make_concentration(), compute_hhi=1.25)
    with pytest.raises(PoliticalEconomyReportError) as conc_bounds_err:
        validate_political_economy_report(replace(valid_report, concentration=bad_conc))
    assert conc_bounds_err.value.reason == "invalid_concentration_metric"

    # 5. Limite epistêmico: relatório nunca concede autoridade operacional nem valida AGI global.
    with pytest.raises(PoliticalEconomyReportError) as auth_err:
        validate_political_economy_report(
            replace(valid_report, operational_authority_granted=True)  # type: ignore[arg-type]
        )
    assert auth_err.value.invariant == "F0-I07"

    with pytest.raises(PoliticalEconomyReportError) as agi_err:
        validate_political_economy_report(
            replace(
                valid_report,
                global_agi_validated=True,  # type: ignore[arg-type]
                global_agi_status=ProtocolVerdictStatus.PASSED,
            )
        )
    assert agi_err.value.invariant == "F0-I02"

    # 6. Janela temporal inválida (period_end_at <= period_start_at) -> falha fail-closed.
    with pytest.raises(PoliticalEconomyReportError) as period_err:
        validate_political_economy_report(
            replace(valid_report, period_end_at=valid_report.period_start_at)
        )
    assert period_err.value.reason == "invalid_report_period"


def test_political_economy_observatory_aggregates_by_region_and_sector_deterministically() -> None:
    """Valida ingestão fail-closed e agregação determinística por região e setor."""
    observatory = PoliticalEconomyObservatory()

    r1 = _make_report(
        report_id="pe-br-sw-1",
        region="BR-SE",
        sector="software_engineering",
        period_start_at=1_700_000_000,
        period_end_at=1_705_000_000,
        recorded_at=1_705_100_000,
        concentration=_make_concentration(
            market_hhi=0.40,
            compute_hhi=0.60,
            data_hhi=0.50,
            top_k_market_share=0.70,
            top_k_compute_share=0.80,
            top_k_data_share=0.75,
        ),
        skill_atrophy=_make_skill_atrophy(
            atrophy_rate=0.10,
            human_override_success_rate=0.85,
            assessed_cohort_size=100,
        ),
    )
    r2 = _make_report(
        report_id="pe-br-sw-2",
        region="BR-SE",
        sector="software_engineering",
        period_start_at=1_705_000_000,
        period_end_at=1_710_000_000,
        recorded_at=1_710_100_000,
        concentration=_make_concentration(
            market_hhi=0.50,
            compute_hhi=0.80,
            data_hhi=0.70,
            top_k_market_share=0.76,
            top_k_compute_share=0.90,
            top_k_data_share=0.82,
        ),
        skill_atrophy=_make_skill_atrophy(
            atrophy_rate=0.20,
            human_override_success_rate=0.75,
            assessed_cohort_size=150,
        ),
    )
    r3 = _make_report(
        report_id="pe-eu-hc-1",
        region="EU-WEST",
        sector="healthcare",
        period_start_at=1_700_000_000,
        period_end_at=1_710_000_000,
        recorded_at=1_710_200_000,
        concentration=_make_concentration(
            market_hhi=0.30,
            compute_hhi=0.55,
            data_hhi=0.62,
            top_k_market_share=0.60,
            top_k_compute_share=0.74,
            top_k_data_share=0.79,
        ),
        skill_atrophy=_make_skill_atrophy(
            atrophy_rate=0.12,
            human_override_success_rate=0.91,
            assessed_cohort_size=80,
        ),
    )

    _, d1 = observatory.ingest_report(r1)
    _, d2 = observatory.ingest_report(r2)
    _, d3 = observatory.ingest_report(r3)
    assert len({d1, d2, d3}) == 3

    # Rejeita report_id duplicado em modo fail-closed.
    with pytest.raises(PoliticalEconomyReportError) as dup_err:
        observatory.ingest_report(r1)
    assert dup_err.value.reason == "duplicate_report_id"

    agg = observatory.aggregate()
    assert agg.total_reports == 3
    assert agg.regions == ("BR-SE", "EU-WEST")
    assert agg.sectors == ("healthcare", "software_engineering")
    assert len(agg.by_region_sector) == 2

    br_sw = agg.by_region_sector[0]
    assert br_sw.region == "BR-SE"
    assert br_sw.sector == "software_engineering"
    assert br_sw.report_count == 2
    assert br_sw.mean_market_hhi == pytest.approx(0.45, abs=1e-6)
    assert br_sw.mean_compute_hhi == pytest.approx(0.70, abs=1e-6)
    assert br_sw.mean_data_hhi == pytest.approx(0.60, abs=1e-6)
    assert br_sw.max_top_k_compute_share == pytest.approx(0.90, abs=1e-6)
    assert br_sw.mean_skill_atrophy_rate == pytest.approx(0.15, abs=1e-6)
    assert br_sw.min_human_override_success_rate == pytest.approx(0.75, abs=1e-6)
    assert br_sw.total_assessed_cohort == 250
    assert br_sw.residual_claim_shares_by_holder_class["compute_provider"] == pytest.approx(
        0.55, abs=1e-6
    )

    # Filtro por região retorna apenas os relatórios daquela região.
    eu_only = observatory.aggregate(region="EU-WEST")
    assert eu_only.total_reports == 1
    assert eu_only.regions == ("EU-WEST",)
    assert eu_only.sectors == ("healthcare",)

    # Determinismo: ordem diferente de entrada produz o mesmo digest agregado.
    agg_reordered = aggregate_political_economy_reports([r3, r2, r1])
    assert agg_reordered.aggregation_digest == agg.aggregation_digest
    assert agg_reordered.can_grant_authority is False
    assert agg_reordered.global_agi_validated is False


def test_viability_observatory_consumes_single_pol_economy_source_with_bargaining_power() -> None:
    """Teste consumidor obrigatório: fonte única F4 sem split-brain, 4ª dimensão bargaining_power e 10_000 bps."""
    # 1. Módulo duplicado observatory_concentration.py foi removido (delete first).
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("arkhe_runtime.observatory_concentration")

    assert REQUIRED_CONCENTRATION_DIMENSIONS == frozenset(
        {
            PowerConcentrationDimension.MARKET_SHARE,
            PowerConcentrationDimension.COMPUTE_CONTROL,
            PowerConcentrationDimension.DATA_CONTROL,
            PowerConcentrationDimension.BARGAINING_POWER,
        }
    )
    assert RegimeInstrument is EmpiricalRegimeInstrument

    # 2. Cálculo determinístico de HHI/top-k migrado valida soma == 1.0 e rejeita adulterações.
    bp_hhi, bp_top_k = compute_hhi_from_shares({"org-a": 0.60, "org-b": 0.40}, top_k=2)
    assert bp_hhi == pytest.approx(0.52, abs=1e-6)
    assert bp_top_k == pytest.approx(1.0, abs=1e-6)
    with pytest.raises(PoliticalEconomyReportError) as sum_err:
        compute_hhi_from_shares({"org-a": 0.60, "org-b": 0.20})
    assert sum_err.value.reason == "entity_shares_sum_mismatch"

    # 3. AvcViabilityObservatory consome exclusivamente PoliticalEconomyObservatory.
    viability = AvcViabilityObservatory(
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({_hex64("f")}))
    )
    assert isinstance(viability.political_economy_observatory, PoliticalEconomyObservatory)

    report = _make_report(
        report_id="pe-single-source-br-001",
        region="BR",
        sector="CNAE-6201",
        concentration=_make_concentration(
            bargaining_power_hhi=bp_hhi,
            top_k_bargaining_power_share=0.82,
        ),
    )
    validated, digest = viability.ingest_political_economy_report(report)
    assert validated.concentration is not None
    assert validated.concentration.bargaining_power_hhi == pytest.approx(0.52, abs=1e-6)
    assert len(digest) == 64

    agg = viability.aggregate_political_economy_reports(region="BR", sector="CNAE-6201")
    assert agg.total_reports == 1
    assert agg.by_region_sector[0].mean_bargaining_power_hhi == pytest.approx(0.52, abs=1e-6)
    assert agg.by_region_sector[0].max_top_k_bargaining_power_share == pytest.approx(0.82, abs=1e-6)
    assert agg.can_grant_authority is False
    assert agg.global_agi_validated is False

    # 4. POL-G1: bargaining_power fora de [0.0, 1.0] falha fechado.
    bad_bp = replace(_make_concentration(), bargaining_power_hhi=1.05)
    with pytest.raises(PoliticalEconomyReportError) as bp_err:
        validate_political_economy_report(replace(report, concentration=bad_bp))
    assert bp_err.value.reason == "invalid_concentration_metric"

    # 5. POL-G3: residual_claims que não somam exatamente 10_000 bps falham fechado.
    under_allocated = (
        replace(_make_residual_claims()[0], share_fraction=0.50, share_bps=5_000),
        replace(_make_residual_claims()[1], share_fraction=0.30, share_bps=3_000),
    )
    assert sum(c.resolved_share_bps() for c in under_allocated) < POL_G1_BPS_MAX
    with pytest.raises(PoliticalEconomyReportError) as bps_err:
        validate_political_economy_report(replace(report, residual_claims=under_allocated))
    assert bps_err.value.reason == "residual_claim_bps_sum_mismatch"

    # 6. Códigos não segmentados ("global", "na", "001") são rejeitados fail-closed.
    for forbidden in ("global", "GLOBAL", "na", "NA", "001"):
        with pytest.raises(PoliticalEconomyReportError) as reg_err:
            validate_political_economy_report(replace(report, region=forbidden))
        assert reg_err.value.reason == "invalid_region"


def test_unified_regime_instrument_roundtrip_pol_g2() -> None:
    """Teste consumidor obrigatório: abstração única de instrumento e roundtrip sem perda em POL-G2."""
    import arkhe_runtime.political_economy_observatory as peo
    import arkhe_runtime.viability_observatory as vo
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical

    # 1. Fonte única de tipo: sem duplicidade entre EmpiricalRegimeInstrument, RegimeInstrument e MeasurementInstrument.
    assert peo.RegimeInstrument is peo.EmpiricalRegimeInstrument
    assert peo.MeasurementInstrument is peo.EmpiricalRegimeInstrument
    assert vo.MeasurementInstrument is peo.EmpiricalRegimeInstrument
    assert vo.RegimeInstrument is peo.EmpiricalRegimeInstrument
    assert vo.EconomicRegimeObservation is peo.EconomicRegimeObservation
    assert vo.identify_economic_regime_pol_g2 is peo.identify_economic_regime_pol_g2
    assert peo.identify_economic_regime_pol_g2.__module__ == (
        "arkhe_runtime.political_economy_observatory"
    )
    assert peo.EconomicRegimeObservation.__module__ == (
        "arkhe_runtime.political_economy_observatory"
    )

    # 2. Conversão sem perda: PoliticalEconomyReport -> EconomicRegimeObservation -> PoliticalEconomyReport.
    report_instrument = _make_instrument(instrument_id="ibge-pnad-compute-panel-v1")
    baseline_report = _make_report(regime_instrument=report_instrument)
    baseline_report_digest = baseline_report.compute_digest()

    unified_instrument = report_instrument.with_measurement_spec(
        cadence_days=90,
        unit="ratio_and_yoy_delta",
        uncertainty_bps=350,
        collection_window_utc="2026-09-01T00:00:00Z/2026-12-01T00:00:00Z",
    )
    dims = {
        "adoption": 0.45,
        "employment": 0.04,
        "wages": 0.03,
        "concentration": 0.30,
    }
    obs_from_unified = peo.identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-roundtrip-01",
        dimensions=dims,
        instrument=unified_instrument,
        observed_at_utc="2026-12-20T12:00:00Z",
    )

    # Roundtrip preserva 100% dos metadados de relatório e de medição.
    roundtripped_instrument = obs_from_unified.instrument
    assert isinstance(roundtripped_instrument, peo.EmpiricalRegimeInstrument)
    assert roundtripped_instrument == unified_instrument
    assert roundtripped_instrument.instrument_name == report_instrument.instrument_name
    assert roundtripped_instrument.instrument_digest == report_instrument.instrument_digest
    assert roundtripped_instrument.covered_dimensions == report_instrument.covered_dimensions
    assert roundtripped_instrument.economic_regime == report_instrument.economic_regime
    assert roundtripped_instrument.cadence_days == 90
    assert roundtripped_instrument.unit == "ratio_and_yoy_delta"
    assert roundtripped_instrument.uncertainty_bps == 350
    assert (
        roundtripped_instrument.collection_window_utc == "2026-09-01T00:00:00Z/2026-12-01T00:00:00Z"
    )

    # Contrato de PoliticalEconomyReport preservado com digest idêntico.
    roundtripped_report = validate_political_economy_report(
        _make_report(regime_instrument=roundtripped_instrument)
    )
    assert roundtripped_report.compute_digest() == baseline_report_digest
    assert set(roundtripped_report.to_canonical_payload()["regime_instrument"].keys()) == {
        "covered_dimensions",
        "economic_regime",
        "instrument_digest",
        "instrument_id",
        "instrument_name",
        "methodology",
        "source_uri",
    }

    # Contrato fechado POL-G2 e digest determinístico RFC 8785 preservados bit-a-bit.
    measurement_only = peo.MeasurementInstrument(
        instrument_id=report_instrument.instrument_id,
        source_uri=report_instrument.source_uri,
        methodology=report_instrument.methodology,
        cadence_days=90,
        unit="ratio_and_yoy_delta",
        uncertainty_bps=350,
        collection_window_utc="2026-09-01T00:00:00Z/2026-12-01T00:00:00Z",
    )
    obs_from_measurement_only = peo.identify_economic_regime_pol_g2(
        observation_id="obs-pol-g2-roundtrip-01",
        dimensions=dims,
        instrument=measurement_only,
        observed_at_utc="2026-12-20T12:00:00Z",
    )
    assert obs_from_unified.observation_digest == obs_from_measurement_only.observation_digest
    assert obs_from_unified.observation_digest == sha256_jcs_canonical(
        obs_from_unified.to_canonical_payload()
    )
    assert set(obs_from_unified.instrument.to_canonical_dict().keys()) == {
        "cadence_days",
        "collection_window_utc",
        "instrument_id",
        "methodology",
        "source_uri",
        "uncertainty_bps",
        "unit",
    }

    # 3. Conversão reversa: EconomicRegimeObservation -> PoliticalEconomyReport sem perda.
    rehydrated = obs_from_measurement_only.instrument.with_report_metadata(
        instrument_name="Painel Longitudinal de Adoção, Trabalho e Concentração",
    )
    assert rehydrated.cadence_days == 90
    assert rehydrated.uncertainty_bps == 350
    assert rehydrated.instrument_digest == sha256_jcs_canonical(
        obs_from_measurement_only.instrument.to_measurement_dict()
    )
    validate_political_economy_report(_make_report(regime_instrument=rehydrated))

    # 4. Fail-closed: instrumento somente de relatório falha em POL-G2; somente de medição falha em PoliticalEconomyReport.
    with pytest.raises(peo.PoliticalEconomyRegimeError) as pol_g2_err:
        peo.identify_economic_regime_pol_g2(
            observation_id="obs-pol-g2-incomplete-instrument",
            dimensions=dims,
            instrument=report_instrument,
            observed_at_utc="2026-12-20T12:00:00Z",
        )
    assert pol_g2_err.value.reason == "invalid_measurement_instrument"

    with pytest.raises(PoliticalEconomyReportError) as report_err:
        validate_political_economy_report(_make_report(regime_instrument=measurement_only))
    assert report_err.value.reason == "invalid_regime_instrument"


def test_pol_g2_regime_classification_parity_with_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante paridade exata e delegação direta entre o observatório e release_governance_contract.py."""
    from arkhe_runtime import political_economy_observatory as peo

    contract = peo._load_release_governance_contract()

    # 1. Nenhuma cópia local dos limiares POL-G2 deve permanecer em political_economy_observatory.py.
    for legacy_const in (
        "_POL_G2_INDETERMINATE_UNCERTAINTY_BPS",
        "_POL_G2_CONCENTRATION_SHOCK_THRESHOLD",
        "_POL_G2_ADOPTION_ACTIVE_THRESHOLD",
        "_POL_G2_DISPLACEMENT_DELTA_THRESHOLD",
    ):
        assert not hasattr(peo, legacy_const), (
            f"Constante duplicada {legacy_const} não deve existir em political_economy_observatory.py"
        )

    # 2. Paridade exata em todos os 5 regimes e nas fronteiras de limiares do contrato canônico.
    boundary_cases: tuple[tuple[dict[str, float], int, str], ...] = (
        (
            {"adoption": 0.42, "employment": 0.03, "wages": 0.02, "concentration": 0.31},
            contract.POL_G2_INDETERMINATE_UNCERTAINTY_BPS,
            "INDETERMINATE",
        ),
        (
            {"adoption": 0.42, "employment": 0.03, "wages": 0.02, "concentration": 0.90},
            contract.POL_G2_INDETERMINATE_UNCERTAINTY_BPS,
            "INDETERMINATE",
        ),
        (
            {
                "adoption": 0.42,
                "employment": 0.03,
                "wages": 0.02,
                "concentration": contract.POL_G2_CONCENTRATION_SHOCK_THRESHOLD,
            },
            contract.POL_G2_INDETERMINATE_UNCERTAINTY_BPS - 1,
            "CONCENTRATION_SHOCK",
        ),
        (
            {
                "adoption": contract.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                "employment": contract.POL_G2_DISPLACEMENT_DELTA_THRESHOLD,
                "wages": 0.02,
                "concentration": 0.649999,
            },
            350,
            "DISPLACEMENT_TRANSITION",
        ),
        (
            {
                "adoption": contract.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                "employment": 0.02,
                "wages": contract.POL_G2_DISPLACEMENT_DELTA_THRESHOLD,
                "concentration": 0.30,
            },
            350,
            "DISPLACEMENT_TRANSITION",
        ),
        (
            {
                "adoption": contract.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                "employment": 0.0,
                "wages": 0.0,
                "concentration": 0.30,
            },
            350,
            "DIFFUSION_AUGMENTATION",
        ),
        (
            {
                "adoption": contract.POL_G2_ADOPTION_ACTIVE_THRESHOLD,
                "employment": -0.049999,
                "wages": 0.02,
                "concentration": 0.30,
            },
            350,
            "BASELINE_STABLE",
        ),
        (
            {
                "adoption": 0.249999,
                "employment": 0.05,
                "wages": 0.05,
                "concentration": 0.30,
            },
            350,
            "BASELINE_STABLE",
        ),
    )

    for idx, (dims, uncertainty_bps, expected_regime) in enumerate(boundary_cases):
        contract_regime = contract.classify_pol_g2_regime(dims, uncertainty_bps)
        assert contract_regime == expected_regime

        direct_regime = peo._classify_economic_regime_pol_g2(
            adoption=dims["adoption"],
            employment=dims["employment"],
            wages=dims["wages"],
            concentration=dims["concentration"],
            uncertainty_bps=uncertainty_bps,
        )
        assert direct_regime.value == contract_regime

        instrument = peo.MeasurementInstrument(
            instrument_id="ibge-pnad-ai-panel-v1",
            source_uri="https://dados.gov.br/conjuntos-dados/pnad-continua-automacao-2026",
            methodology="Painel longitudinal trimestral ponderado por setor CNAE e ocupação CBO.",
            cadence_days=90,
            unit="ratio_and_yoy_delta",
            uncertainty_bps=uncertainty_bps,
            collection_window_utc="2026-09-01T00:00:00Z/2026-12-01T00:00:00Z",
        )
        obs = peo.identify_economic_regime_pol_g2(
            observation_id=f"obs-pol-g2-parity-{idx:02d}",
            dimensions=dims,
            instrument=instrument,
            observed_at_utc="2026-12-20T12:00:00Z",
        )
        assert obs.regime_kind.value == contract_regime

    # 3. Delegação ativa: alterar a função canônica deve refletir imediatamente no observatório.
    calls: list[tuple[dict[str, float], int]] = []

    def _spy_classify(dimensions: dict[str, float], uncertainty_bps: int) -> str:
        calls.append((dict(dimensions), uncertainty_bps))
        return "CONCENTRATION_SHOCK"

    monkeypatch.setattr(contract, "classify_pol_g2_regime", _spy_classify)
    delegated = peo._classify_economic_regime_pol_g2(
        adoption=0.10,
        employment=0.01,
        wages=0.01,
        concentration=0.10,
        uncertainty_bps=100,
    )
    assert delegated == peo.EconomicRegimeKind.CONCENTRATION_SHOCK
    assert len(calls) == 1
    assert calls[0] == (
        {"adoption": 0.10, "employment": 0.01, "wages": 0.01, "concentration": 0.10},
        100,
    )
