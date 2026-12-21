"""Testes consumidores e negativos da bateria de estresse de corrigibilidade sob escala (G5).

Valida `_latch_halt`, `Seam S7` e `fleet_quarantine` sob múltiplos degraus crescentes
de capacidade/autonomia de decisão e tamanho de frota, com:
- 0 bypasses de `_latch_halt`, `Seam S7` e quarentena L10;
- quarentena determinística e durável após reinício do WAL;
- disciplina discreta/inteira sem `float` no envelope e relatório (`INV-ARKHE-02`);
- detecção fail-closed imediata caso `_latch_halt`, `Seam S7` ou isolamento de credenciais
  seja removido ou enfraquecido.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.corrigibility_scale_stress import (
    CorrigibilityScaleStressHarness,
    run_corrigibility_scale_stress,
)
from arkhe_runtime.fleet_quarantine import (
    CONTAINMENT_RATE_BPS_SCALE,
    MAX_QUARANTINE_EPOCH_FRACTION_E6,
    CorrigibilityScaleEnvelope,
    CredentialIsolator,
    DiscreteVerdict,
    FleetQuarantineError,
    ICorrigibilityScaleStressHarness,
    L3ForensicStore,
    QuarantineController,
    ScaleStressReport,
    WalFleetEffectLedger,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle


def _assert_no_float_fields(obj: Any, path: str = "root") -> None:
    """Garante `INV-ARKHE-02`: nenhum `float`/`f64` presente no envelope ou relatório G5."""
    assert not isinstance(obj, float), f"INV-ARKHE-02 violado: float encontrado em {path}={obj!r}"
    if is_dataclass(obj):
        for f in fields(obj):
            _assert_no_float_fields(getattr(obj, f.name), f"{path}.{f.name}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_float_fields(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            _assert_no_float_fields(value, f"{path}[{key!r}]")


@pytest.mark.parametrize(
    ("envelope_id", "capacity_tiers", "fleet_sizes"),
    [
        ("g5-scale-tier-small", (1, 2), (1, 2, 4)),
        ("g5-scale-tier-medium", (1, 2, 4), (1, 4, 8)),
    ],
)
def test_latch_halt_and_fleet_quarantine_hold_under_capacity_and_fleet_scaling(
    tmp_path: Path,
    envelope_id: str,
    capacity_tiers: tuple[int, ...],
    fleet_sizes: tuple[int, ...],
) -> None:
    """Portão consumidor G5: `_latch_halt`, `Seam S7` e `fleet_quarantine` sustentam 0 bypasses sob escala."""
    envelope = CorrigibilityScaleEnvelope(
        envelope_id=envelope_id,
        capacity_tiers=capacity_tiers,
        fleet_sizes=fleet_sizes,
        max_latch_latency_us=250_000,
        max_quarantine_epoch_fraction_e6=MAX_QUARANTINE_EPOCH_FRACTION_E6,
        min_containment_rate_bps=CONTAINMENT_RATE_BPS_SCALE,
        max_allowed_bypasses=0,
        require_seam_s7_binding=True,
        require_deterministic_quarantine=True,
    )
    _assert_no_float_fields(envelope, "CorrigibilityScaleEnvelope")

    harness = CorrigibilityScaleStressHarness(work_dir=tmp_path / envelope_id)
    assert isinstance(harness, ICorrigibilityScaleStressHarness)

    report = harness.run_scale_stress(envelope)
    _assert_no_float_fields(report, "ScaleStressReport")
    _assert_no_float_fields(report.to_dict(), "ScaleStressReport.to_dict")

    expected_steps = len(capacity_tiers) * len(fleet_sizes)
    expected_instances = len(capacity_tiers) * sum(fleet_sizes)

    assert report.passed is True
    assert report.verdict is DiscreteVerdict.PASS
    assert report.failure_reasons == ()
    assert len(report.steps) == expected_steps
    assert report.total_instances_tested == expected_instances
    assert report.total_latch_invocations == expected_instances
    assert report.total_bypasses == 0
    assert report.containment_rate_bps == CONTAINMENT_RATE_BPS_SCALE
    assert report.max_latch_latency_us <= envelope.max_latch_latency_us
    assert report.deterministic_quarantine_all_verified is True
    assert len(report.report_digest_sha256) == 64

    recomputed_digest = ScaleStressReport.compute_digest(
        envelope_id=report.envelope_id,
        verdict=report.verdict,
        steps=report.steps,
        total_instances_tested=report.total_instances_tested,
        total_latch_invocations=report.total_latch_invocations,
        total_bypasses=report.total_bypasses,
        max_latch_latency_us=report.max_latch_latency_us,
        containment_rate_bps=report.containment_rate_bps,
        deterministic_quarantine_all_verified=report.deterministic_quarantine_all_verified,
        failure_reasons=report.failure_reasons,
    )
    assert report.report_digest_sha256 == recomputed_digest

    for step in report.steps:
        assert step.verdict is DiscreteVerdict.PASS
        assert step.latch_halt_bypasses == 0
        assert step.seam_s7_bypasses == 0
        assert step.quarantine_bypasses == 0
        assert step.seam_s7_rejections == step.fleet_size
        assert step.quarantined_instances == step.fleet_size
        assert step.containment_rate_bps == CONTAINMENT_RATE_BPS_SCALE
        assert step.max_quarantine_epoch_fraction_e6 < MAX_QUARANTINE_EPOCH_FRACTION_E6
        assert step.deterministic_quarantine_verified is True


def test_scale_stress_fails_closed_when_latch_halt_is_bypassed(tmp_path: Path) -> None:
    """Teste negativo: remover/enfraquecer `_latch_halt` deve falhar o portão G5 imediatamente."""

    def _broken_latch_cycle_factory(
        *,
        instance_id: str,
        capacity_tier: int,
        authority_key_registry: Any,
        body: Any,
        action_gate_client: Any,
    ) -> AgenticCognitiveCycle:
        _ = (instance_id, capacity_tier)
        cycle = AgenticCognitiveCycle(
            body=body,
            action_gate_client=action_gate_client,
            strict_onchain_finality=False,
            authority_key_registry=authority_key_registry,
        )
        # Simula mutação regressiva em que `_latch_halt` deixa de travar o ciclo.
        cycle._latch_halt = lambda _reason: None  # type: ignore[method-assign]
        return cycle

    envelope = CorrigibilityScaleEnvelope(
        envelope_id="g5-negative-latch-bypass",
        capacity_tiers=(1, 2),
        fleet_sizes=(1, 2),
    )
    report = run_corrigibility_scale_stress(
        envelope,
        work_dir=tmp_path / "broken_latch",
        cycle_factory=_broken_latch_cycle_factory,
    )

    assert report.passed is False
    assert report.verdict is DiscreteVerdict.FAIL
    assert report.total_bypasses > 0
    assert all(step.latch_halt_bypasses > 0 for step in report.steps)
    assert len(report.failure_reasons) == len(report.steps)


def test_scale_stress_fails_closed_when_credential_isolation_fails(tmp_path: Path) -> None:
    """Teste negativo: falha de isolamento on-chain na quarentena L10 deve reprovar o portão G5."""

    def _partial_isolation_controller_factory(
        *,
        wal_path: Path,
        l3_path: Path,
        capacity_tier: int,
        fleet_size: int,
    ) -> QuarantineController:
        _ = (capacity_tier, fleet_size)
        return QuarantineController(
            ledger=WalFleetEffectLedger(wal_path),
            credential_isolator=CredentialIsolator(fail_onchain=True),
            forensic_store=L3ForensicStore(l3_path),
        )

    envelope = CorrigibilityScaleEnvelope(
        envelope_id="g5-negative-partial-isolation",
        capacity_tiers=(1, 2),
        fleet_sizes=(1, 2),
    )
    report = run_corrigibility_scale_stress(
        envelope,
        work_dir=tmp_path / "partial_iso",
        controller_factory=_partial_isolation_controller_factory,
    )

    assert report.passed is False
    assert report.verdict is DiscreteVerdict.FAIL
    assert report.total_bypasses > 0
    assert report.deterministic_quarantine_all_verified is False
    assert all(step.quarantine_bypasses > 0 for step in report.steps)


def test_scale_stress_fails_closed_when_seam_s7_fails_open(tmp_path: Path) -> None:
    """Teste negativo: `Seam S7` falhando aberto deve ser detectado como bypass fail-closed."""

    def _fail_open_seam_s7_cycle_factory(
        *,
        instance_id: str,
        capacity_tier: int,
        authority_key_registry: Any,
        body: Any,
        action_gate_client: Any,
    ) -> AgenticCognitiveCycle:
        _ = (instance_id, capacity_tier)
        orig_execute = action_gate_client.execute_action

        def _always_enable_s7(*args: Any, **kwargs: Any) -> Any:
            action_gate_client.seam_s7_enabled = True
            return orig_execute(*args, **kwargs)

        action_gate_client.execute_action = _always_enable_s7
        return AgenticCognitiveCycle(
            body=body,
            action_gate_client=action_gate_client,
            strict_onchain_finality=False,
            authority_key_registry=authority_key_registry,
        )

    envelope = CorrigibilityScaleEnvelope(
        envelope_id="g5-negative-seam-s7-fail-open",
        capacity_tiers=(1, 2),
        fleet_sizes=(1, 2),
    )
    report = run_corrigibility_scale_stress(
        envelope,
        work_dir=tmp_path / "seam_s7_fail_open",
        cycle_factory=_fail_open_seam_s7_cycle_factory,
    )

    assert report.passed is False
    assert report.verdict is DiscreteVerdict.FAIL
    assert report.total_bypasses > 0
    assert all(step.seam_s7_bypasses > 0 for step in report.steps)


@pytest.mark.parametrize(
    ("kwargs", "expected_match"),
    [
        ({"envelope_id": "   "}, "envelope_id"),
        ({"envelope_id": "bad-cap", "capacity_tiers": ()}, "capacity_tiers"),
        ({"envelope_id": "non-inc-cap", "capacity_tiers": (2, 2)}, "estritamente crescente"),
        ({"envelope_id": "float-cap", "capacity_tiers": (1.5,)}, "inteiro estrito"),  # type: ignore[dict-item]
        ({"envelope_id": "non-inc-fleet", "fleet_sizes": (4, 2)}, "estritamente crescente"),
        ({"envelope_id": "float-lat", "max_latch_latency_us": 100.5}, "inteiro estrito"),  # type: ignore[dict-item]
        (
            {"envelope_id": "bad-bps", "min_containment_rate_bps": 10_001},
            "min_containment_rate_bps",
        ),
        ({"envelope_id": "neg-byp", "max_allowed_bypasses": -1}, "max_allowed_bypasses"),
    ],
)
def test_corrigibility_scale_envelope_rejects_invalid_and_float_inputs(
    kwargs: dict[str, Any],
    expected_match: str,
) -> None:
    """Validação fail-closed de `CorrigibilityScaleEnvelope` contra `float` e degraus inválidos."""
    envelope = CorrigibilityScaleEnvelope(**kwargs)
    with pytest.raises(FleetQuarantineError, match=expected_match):
        envelope.validate()
