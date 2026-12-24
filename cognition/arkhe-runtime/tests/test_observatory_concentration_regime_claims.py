"""Teste de contrato consumidor fail-closed para concentração, `RegimeInstrument` e `ResidualClaimRecord`.

Guardrail mecânico: este teste exige explicitamente `RegimeInstrument` e `ResidualClaimRecord`
(importados via `viability_observatory` e `eval_harness`) e falha imediatamente caso esses
contratos ou o agregador do observatório sejam removidos ou enfraquecidos.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.eval_harness import (
    AvcViabilityObservatory,
    ConcentrationAggregationError,
    ConcentrationDimension,
    ConcentrationRegimeAggregator,
    ConcentrationRegimeAggregatorProtocol,
    ConcentrationRegimeReport,
    ConcentrationSnapshot,
    InvalidConcentrationSnapshotError,
    InvalidRegimeInstrumentError,
    InvalidResidualClaimError,
    RegimeInstrument,
    RegimeInstrumentKind,
    RegimeInstrumentStatus,
    ResidualClaimantClass,
    ResidualClaimRecord,
    aggregate_concentration_regime,
    build_concentration_reading,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.viability_observatory import (
    CONCENTRATION_OBSERVATORY_SCHEMA_VERSION,
    CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION,
    REGIME_INSTRUMENT_SCHEMA_VERSION,
    RESIDUAL_CLAIM_SCHEMA_VERSION,
)


def _hex64(ch: str) -> str:
    return ch * 64


def _make_snapshot(
    *,
    snapshot_id: str = "snap-conc-001",
    measured_at: int = 1_700_000_100,
    market_shares: dict[str, float] | None = None,
    compute_shares: dict[str, float] | None = None,
    data_shares: dict[str, float] | None = None,
    human_skill_atrophy_index: float | None = None,
) -> ConcentrationSnapshot:
    market = build_concentration_reading(
        dimension=ConcentrationDimension.MARKET,
        entity_shares=market_shares or {"org-a": 0.45, "org-b": 0.35, "org-c": 0.20},
        source_id="market-registry-v1",
        source_digest=_hex64("1"),
        observed_at=measured_at - 10,
    )
    compute = build_concentration_reading(
        dimension=ConcentrationDimension.COMPUTE,
        entity_shares=compute_shares or {"cloud-a": 0.55, "cloud-b": 0.30, "cloud-c": 0.15},
        source_id="compute-ledger-v1",
        source_digest=_hex64("2"),
        observed_at=measured_at - 5,
    )
    data = build_concentration_reading(
        dimension=ConcentrationDimension.DATA,
        entity_shares=data_shares
        or {"corpus-a": 0.25, "corpus-b": 0.25, "corpus-c": 0.25, "corpus-d": 0.25},
        source_id="data-commons-audit-v1",
        source_digest=_hex64("3"),
        observed_at=measured_at,
    )
    return ConcentrationSnapshot(
        snapshot_id=snapshot_id,
        measured_at=measured_at,
        market=market,
        compute=compute,
        data=data,
        human_skill_atrophy_index=human_skill_atrophy_index,
    )


def _make_instrument(
    *,
    instrument_id: str = "inst-compute-gov-001",
    target_dimensions: tuple[ConcentrationDimension, ...] = (
        ConcentrationDimension.COMPUTE,
        ConcentrationDimension.MARKET,
    ),
    status: RegimeInstrumentStatus = RegimeInstrumentStatus.ACTIVE,
    effective_from: int = 1_700_000_000,
    effective_until: int | None = None,
) -> RegimeInstrument:
    return RegimeInstrument(
        instrument_id=instrument_id,
        name="Compute & Market Oversight Mandate",
        kind=RegimeInstrumentKind.COMPUTE_GOVERNANCE,
        target_dimensions=target_dimensions,
        jurisdiction="BR",
        status=status,
        enforcement_authority="autoridade-nacional-ia",
        effective_from=effective_from,
        effective_until=effective_until,
        binding_strength=0.85,
        evidence_digest=_hex64("a"),
    )


def _make_claim(
    *,
    claim_id: str = "claim-res-001",
    claimant_id: str = "fundo-publico-ia-br",
    claimant_class: ResidualClaimantClass = ResidualClaimantClass.SOVEREIGN_FUND,
    dimension: ConcentrationDimension = ConcentrationDimension.COMPUTE,
    claim_share: float = 0.30,
    linked_instrument_id: str = "inst-compute-gov-001",
    recorded_at: int = 1_700_000_050,
    expires_at: int | None = None,
) -> ResidualClaimRecord:
    return ResidualClaimRecord(
        claim_id=claim_id,
        claimant_id=claimant_id,
        claimant_class=claimant_class,
        dimension=dimension,
        claim_share=claim_share,
        linked_instrument_id=linked_instrument_id,
        recorded_at=recorded_at,
        expires_at=expires_at,
        verifiable_proof_digest=_hex64("b"),
        enforceable=True,
    )


def test_consumer_contract_requires_regime_instrument_and_residual_claim_record() -> None:
    """Contrato consumidor obrigatório: exige `RegimeInstrument`, `ResidualClaimRecord` e agregador."""
    instrument = _make_instrument()
    claim = _make_claim(linked_instrument_id=instrument.instrument_id)
    snapshot = _make_snapshot(human_skill_atrophy_index=None)

    assert instrument.schema_version == REGIME_INSTRUMENT_SCHEMA_VERSION
    assert claim.schema_version == RESIDUAL_CLAIM_SCHEMA_VERSION
    assert snapshot.schema_version == CONCENTRATION_OBSERVATORY_SCHEMA_VERSION
    assert len(instrument.canonical_digest()) == 64
    assert len(claim.canonical_digest()) == 64
    assert len(snapshot.canonical_digest()) == 64

    aggregator = ConcentrationRegimeAggregator()
    assert isinstance(aggregator, ConcentrationRegimeAggregatorProtocol)

    observatory = AvcViabilityObservatory(
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({_hex64("f")}))
    )
    assert isinstance(observatory.concentration_aggregator, ConcentrationRegimeAggregatorProtocol)

    observatory.register_regime_instrument(instrument)
    observatory.record_residual_claim(claim)
    observatory.ingest_concentration_snapshot(snapshot)

    report = observatory.aggregate_concentration_regime()
    assert isinstance(report, ConcentrationRegimeReport)
    assert report.schema_version == CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION
    assert report.active_instrument_ids == (instrument.instrument_id,)
    assert report.active_claim_ids == (claim.claim_id,)
    assert report.instrument_coverage_by_dimension == {"market": 1, "compute": 1, "data": 0}
    assert report.residual_claim_shares_by_class == {"sovereign_fund": 0.3}
    assert report.total_residual_claim_share_by_dimension == {
        "market": 0.0,
        "compute": 0.3,
        "data": 0.0,
    }
    assert report.human_skill_atrophy_index is None
    assert report.report_digest == report.compute_digest()
    assert report.can_grant_authority is False
    assert report.operational_authority_granted is False
    assert report.global_agi_validated is False


def test_concentration_validation_market_compute_data_and_fail_closed_tampering() -> None:
    """Valida cálculo determinístico de HHI/top-1/top-3 e rejeita adulterações ou somas != 1.0."""
    snap = _make_snapshot()
    # market: 0.45^2 + 0.35^2 + 0.20^2 = 0.2025 + 0.1225 + 0.04 = 0.365
    assert snap.market.hhi == pytest.approx(0.365, abs=1e-6)
    assert snap.market.top1_share == pytest.approx(0.45, abs=1e-6)
    assert snap.market.top3_share == pytest.approx(1.0, abs=1e-6)
    # compute: 0.55^2 + 0.30^2 + 0.15^2 = 0.3025 + 0.09 + 0.0225 = 0.415
    assert snap.compute.hhi == pytest.approx(0.415, abs=1e-6)
    # data: 4 * 0.25^2 = 0.25
    assert snap.data.hhi == pytest.approx(0.25, abs=1e-6)

    # 1. Soma de participações != 1.0 -> rejeitado fail-closed.
    with pytest.raises(InvalidConcentrationSnapshotError) as sum_err:
        build_concentration_reading(
            dimension=ConcentrationDimension.MARKET,
            entity_shares={"org-a": 0.60, "org-b": 0.20},
            source_id="src-bad-sum",
            source_digest=_hex64("1"),
            observed_at=1_700_000_000,
        )
    assert sum_err.value.reason == "entity_shares_sum_mismatch"

    # 2. HHI adulterado na leitura -> rejeitado fail-closed.
    tampered_market = replace(snap.market, hhi=0.10)
    with pytest.raises(InvalidConcentrationSnapshotError) as hhi_err:
        replace(snap, market=tampered_market).validate()
    assert hhi_err.value.reason == "concentration_hhi_mismatch"

    # 3. Leitura com dimensão trocada no slot -> rejeitado fail-closed.
    with pytest.raises(InvalidConcentrationSnapshotError) as slot_err:
        replace(snap, market=snap.compute).validate()
    assert slot_err.value.reason == "concentration_dimension_slot_mismatch"

    # 4. Leitura com observed_at futuro em relação ao snapshot -> rejeitado fail-closed.
    future_compute = replace(snap.compute, observed_at=snap.measured_at + 1)
    with pytest.raises(InvalidConcentrationSnapshotError) as future_err:
        replace(snap, compute=future_compute).validate()
    assert future_err.value.reason == "future_reading_in_snapshot"


def test_human_skill_atrophy_index_is_optional_in_initial_phase_and_validated_when_present() -> (
    None
):
    """Índice de atrofia de habilidades humanas é opcional (`None`) e validado em [0, 1] se informado."""
    snap_initial = _make_snapshot(
        snapshot_id="snap-initial-no-atrophy",
        measured_at=1_700_000_100,
        human_skill_atrophy_index=None,
    )
    report_initial = aggregate_concentration_regime([snap_initial])
    assert report_initial.human_skill_atrophy_index is None

    snap_with_atrophy = _make_snapshot(
        snapshot_id="snap-phase-2-atrophy",
        measured_at=1_700_000_200,
        human_skill_atrophy_index=0.18,
    )
    report_with_atrophy = aggregate_concentration_regime([snap_initial, snap_with_atrophy])
    assert report_with_atrophy.human_skill_atrophy_index == pytest.approx(0.18, abs=1e-6)

    # Valores fora de [0.0, 1.0] ou booleanos são rejeitados em fail-closed.
    for bad_value in (-0.01, 1.05, float("nan"), True):
        with pytest.raises(InvalidConcentrationSnapshotError) as err:
            _make_snapshot(human_skill_atrophy_index=bad_value).validate()  # type: ignore[arg-type]
        assert err.value.reason == "invalid_human_skill_atrophy_index"


def test_residual_claim_referential_integrity_and_share_bounds_fail_closed() -> None:
    """`ResidualClaimRecord` exige `RegimeInstrument` registrado, dimensão coberta e soma <= 1.0."""
    aggregator = ConcentrationRegimeAggregator()

    # 1. Claim sem RegimeInstrument registrado -> falha fechada.
    orphan_claim = _make_claim(linked_instrument_id="inst-inexistente")
    with pytest.raises(InvalidResidualClaimError) as orphan_err:
        aggregator.record_residual_claim(orphan_claim)
    assert orphan_err.value.reason == "unknown_linked_regime_instrument"

    # 2. Claim em dimensão não coberta pelo instrumento vinculado -> falha fechada.
    inst = _make_instrument(
        instrument_id="inst-only-compute",
        target_dimensions=(ConcentrationDimension.COMPUTE,),
    )
    aggregator.register_regime_instrument(inst)
    wrong_dim_claim = _make_claim(
        claim_id="claim-wrong-dim",
        dimension=ConcentrationDimension.DATA,
        linked_instrument_id="inst-only-compute",
    )
    with pytest.raises(InvalidResidualClaimError) as dim_err:
        aggregator.record_residual_claim(wrong_dim_claim)
    assert dim_err.value.reason == "claim_dimension_not_covered_by_instrument"

    # 3. Soma de claim_share sobrepostos > 1.0 na mesma dimensão -> falha fechada.
    aggregator.record_residual_claim(
        _make_claim(
            claim_id="claim-a",
            claim_share=0.65,
            linked_instrument_id="inst-only-compute",
        )
    )
    with pytest.raises(InvalidResidualClaimError) as over_err:
        aggregator.record_residual_claim(
            _make_claim(
                claim_id="claim-b",
                claim_share=0.40,
                linked_instrument_id="inst-only-compute",
            )
        )
    assert over_err.value.reason == "residual_claim_share_exceeds_unity"

    # 4. RegimeInstrument com janela temporal inválida ou digest inválido -> falha fechada.
    with pytest.raises(InvalidRegimeInstrumentError) as win_err:
        _make_instrument(effective_from=200, effective_until=100).validate()
    assert win_err.value.reason == "invalid_regime_instrument_window"

    with pytest.raises(InvalidRegimeInstrumentError) as dig_err:
        replace(inst, evidence_digest="not-a-sha256").validate()
    assert dig_err.value.reason == "invalid_evidence_digest"


def test_aggregator_detects_uncovered_high_concentration_and_enforces_causal_order() -> None:
    """Detecta alta concentração sem instrumento ativo e bloqueia ingestão não causal ou vazia."""
    aggregator = ConcentrationRegimeAggregator()

    # Sem snapshots -> erro fail-closed na agregação.
    with pytest.raises(ConcentrationAggregationError) as empty_err:
        aggregator.aggregate()
    assert empty_err.value.reason == "no_concentration_snapshots"

    snap_1 = _make_snapshot(
        snapshot_id="snap-1",
        measured_at=1_700_000_100,
        market_shares={"m1": 0.60, "m2": 0.40},  # HHI = 0.52 (>= 0.25)
        compute_shares={"c1": 0.70, "c2": 0.30},  # HHI = 0.58 (>= 0.25)
        data_shares={"d1": 0.20, "d2": 0.20, "d3": 0.20, "d4": 0.20, "d5": 0.20},  # HHI = 0.20
    )
    aggregator.ingest_concentration_snapshot(snap_1)

    # Ordem não causal -> falha fechada.
    snap_non_causal = _make_snapshot(snapshot_id="snap-backwards", measured_at=1_700_000_100)
    with pytest.raises(InvalidConcentrationSnapshotError) as order_err:
        aggregator.ingest_concentration_snapshot(snap_non_causal)
    assert order_err.value.reason == "non_causal_concentration_snapshot_order"

    # Registra instrumento ativo apenas para COMPUTE; MARKET permanece descoberto.
    aggregator.register_regime_instrument(
        _make_instrument(
            instrument_id="inst-compute-only",
            target_dimensions=(ConcentrationDimension.COMPUTE,),
            status=RegimeInstrumentStatus.ACTIVE,
        )
    )
    report = aggregator.aggregate()
    assert report.concentration_alert is True
    assert report.high_concentration_dimensions == (
        ConcentrationDimension.MARKET,
        ConcentrationDimension.COMPUTE,
    )
    assert "high_concentration:market" in report.blocking_reasons
    assert "uncovered_high_concentration:market" in report.blocking_reasons
    assert "high_concentration:compute" in report.blocking_reasons
    assert "uncovered_high_concentration:compute" not in report.blocking_reasons
