"""Testes de consumidor e contrato fail-closed para D02 (`AACA-D02-EXP-001`).

Guardrail 1 (teste consumidor que falha se o mecanismo for removido ou enfraquecido):
invoca `cost_model.verify_d02_thermodynamic_efficiency_evidence`,
`CostModel.verify_d02_efficiency_evidence` e
`patchwork_audit.verify_d02_thermodynamic_efficiency_evidence` /
`patchwork_audit.verify_patchwork_scorecard_gate(..., d02_evidence=...)`.
"""

from __future__ import annotations

import copy
import math
from pathlib import Path

import pytest
from arkhe_runtime import patchwork_audit
from arkhe_runtime.cost_model import (
    D02_DIGEST_CANONICALIZATION,
    D02_EXPERIMENT_ID,
    D02_SCHEMA_VERSION,
    DEFAULT_D02_SEEDS,
    CostModel,
    D02ExperimentManifest,
    D02ThermodynamicVerifierProtocol,
    EnergyBoundaryScope,
    EnergyBoundarySpec,
    EnergyMeasurementMethod,
    MeasurementRegime,
    ThermodynamicEfficiencyError,
    run_d02_thermodynamic_experiment,
    verify_d02_thermodynamic_efficiency_evidence,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _run_canonical_d02() -> D02ExperimentManifest:
    return run_d02_thermodynamic_experiment(
        seeds=DEFAULT_D02_SEEDS,
        energy_boundary_scope=EnergyBoundaryScope.NODE_PSU,
    )


def test_d02_experiment_is_deterministic_multi_seed_and_separates_regimes() -> None:
    """Executa AACA-D02-EXP-001 em 5 seeds e verifica determinismo + separação entre regimes."""
    manifest_a = _run_canonical_d02()
    manifest_b = _run_canonical_d02()

    assert manifest_a.experiment_id == D02_EXPERIMENT_ID
    assert manifest_a.schema_version == D02_SCHEMA_VERSION
    assert manifest_a.canonicalization == D02_DIGEST_CANONICALIZATION
    assert manifest_a.global_agi_validated is False
    assert manifest_a.measurement_regime == MeasurementRegime.IN_MEMORY_CALIBRATED_SIMULATION
    assert manifest_a.energy_boundary_scope == EnergyBoundaryScope.NODE_PSU
    assert manifest_a.seeds == DEFAULT_D02_SEEDS
    assert len(manifest_a.runs) == len(DEFAULT_D02_SEEDS) * 3
    assert manifest_a.manifest_digest_sha256 == manifest_b.manifest_digest_sha256
    assert len(manifest_a.manifest_digest_sha256) == 64

    summaries = {s.regime_name: s for s in manifest_a.regime_summaries}
    assert set(summaries) == {
        "baseline_uncompressed",
        "efficiency_optimized",
        "random_noise_policy",
    }

    baseline = summaries["baseline_uncompressed"]
    optimized = summaries["efficiency_optimized"]
    random_ctrl = summaries["random_noise_policy"]

    # Separação empírica real nos 3 indicadores: IPW, Epiplexity/Joule e Empowerment/Joule
    assert optimized.mean_ipw_score > baseline.mean_ipw_score > random_ctrl.mean_ipw_score
    assert (
        optimized.mean_epiplexity_per_joule
        > baseline.mean_epiplexity_per_joule
        > random_ctrl.mean_epiplexity_per_joule
    )
    assert (
        optimized.mean_empowerment_per_joule
        > baseline.mean_empowerment_per_joule
        > random_ctrl.mean_empowerment_per_joule
    )
    assert random_ctrl.mean_epiplexity_per_joule < 0.05
    assert random_ctrl.mean_empowerment_per_joule < 0.05


def test_d02_consumers_accept_valid_manifest_and_verify_protocol() -> None:
    """Consumidores reais (CostModel e patchwork_audit) aceitam manifesto D02 válido."""
    manifest = _run_canonical_d02()
    cost_model = CostModel(energy_budget_twh=10.0, min_mfu=0.1)
    assert isinstance(cost_model, D02ThermodynamicVerifierProtocol)

    res_direct = verify_d02_thermodynamic_efficiency_evidence(manifest)
    res_cost_model = cost_model.verify_d02_efficiency_evidence(manifest.to_dict())
    res_patchwork = patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(manifest)

    for result in (res_direct, res_cost_model, res_patchwork):
        assert result.experiment_id == D02_EXPERIMENT_ID
        assert result.manifest_digest_sha256 == manifest.manifest_digest_sha256
        assert result.measurement_regime == MeasurementRegime.IN_MEMORY_CALIBRATED_SIMULATION
        assert result.energy_boundary_scope == EnergyBoundaryScope.NODE_PSU
        assert result.regime_count == 3
        assert result.seed_count == 5
        assert result.run_count == 15
        assert result.epiplexity_axis_verified is True
        assert result.empowerment_axis_verified is True
        assert result.global_agi_validated is False

    scorecard = patchwork_audit.verify_patchwork_scorecard_gate(
        REPO_ROOT,
        d02_evidence=manifest,
    )
    assert scorecard.global_agi_validated is False


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("watts_avg", 0.0),
        ("watts_avg", -10.0),
        ("watts_avg", math.nan),
        ("watts_avg", math.inf),
        ("duration_ms", 0.0),
        ("duration_ms", -5.0),
        ("duration_ms", math.nan),
        ("joules_total", 0.0),
        ("joules_total", -1.0),
        ("joules_total", math.nan),
        ("joules_total", math.inf),
    ],
)
def test_d02_rejects_non_positive_or_non_finite_energy_boundary(
    field_name: str,
    bad_value: float,
) -> None:
    """Rejeita fail-closed valores <= 0, NaN ou Inf na fronteira energética."""
    kwargs = {
        "scope": EnergyBoundaryScope.NODE_PSU,
        "measurement_method": EnergyMeasurementMethod.CALIBRATED_SIMULATION,
        "watts_avg": 100.0,
        "duration_ms": 1000.0,
        "joules_total": 100.0,
    }
    kwargs[field_name] = bad_value
    with pytest.raises(ThermodynamicEfficiencyError):
        EnergyBoundarySpec(**kwargs)  # type: ignore[arg-type]


def test_d02_rejects_missing_or_unknown_energy_boundary_and_physical_inconsistency() -> None:
    """Rejeita fronteira ausente/desconhecida e inconsistência física entre W, ms e J."""
    with pytest.raises(ThermodynamicEfficiencyError) as exc_phys:
        EnergyBoundarySpec(
            scope=EnergyBoundaryScope.CHIP_ONLY,
            measurement_method=EnergyMeasurementMethod.RAPL_COUNTER,
            watts_avg=100.0,
            duration_ms=1000.0,
            joules_total=250.0,  # Deveria ser 100.0 J
        )
    assert exc_phys.value.reason == "energy_boundary_physical_inconsistency"

    manifest_dict = _run_canonical_d02().to_dict()

    # Fronteira energética ausente em uma execução
    missing_boundary = copy.deepcopy(manifest_dict)
    del missing_boundary["runs"][0]["energy_boundary"]
    with pytest.raises(patchwork_audit.PatchworkAuditError):
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(missing_boundary)

    # Escopo de fronteira desconhecido
    unknown_scope = copy.deepcopy(manifest_dict)
    unknown_scope["runs"][0]["energy_boundary"]["scope"] = "DATACENTER_UNKNOWN"
    with pytest.raises(patchwork_audit.PatchworkAuditError):
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(unknown_scope)


def test_d02_rejects_missing_or_collapsed_orthogonal_axes() -> None:
    """Rejeita fail-closed se epiplexity_per_joule ou empowerment_per_joule faltar ou colapsar."""
    manifest_dict = _run_canonical_d02().to_dict()

    # Eixo epiplexity_per_joule ausente
    missing_epiplexity = copy.deepcopy(manifest_dict)
    del missing_epiplexity["runs"][0]["epiplexity_per_joule"]
    with pytest.raises(patchwork_audit.PatchworkAuditError):
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(missing_epiplexity)

    # Eixo empowerment_per_joule ausente
    missing_empowerment = copy.deepcopy(manifest_dict)
    del missing_empowerment["runs"][0]["empowerment_per_joule"]
    with pytest.raises(patchwork_audit.PatchworkAuditError):
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(missing_empowerment)

    # Tentativa de colapsar os dois eixos em um só
    collapsed_axes = copy.deepcopy(manifest_dict)
    collapsed_axes["runs"][0]["axes_collapsed"] = True
    with pytest.raises(patchwork_audit.PatchworkAuditError) as exc_collapsed:
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(collapsed_axes)
    assert exc_collapsed.value.reason == "d02_orthogonal_axes_collapsed"

    # Tentativa de rotular ambos os eixos com o mesmo nome
    aliased_axes = copy.deepcopy(manifest_dict)
    aliased_axes["runs"][0]["empowerment_axis_label"] = "epiplexity_per_joule"
    with pytest.raises(patchwork_audit.PatchworkAuditError) as exc_aliased:
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(aliased_axes)
    assert exc_aliased.value.reason == "d02_orthogonal_axes_collapsed"


def test_d02_rejects_global_agi_validated_true_and_simulated_hardware_spoofing() -> None:
    """Enforça disciplina epistêmica: global_agi_validated=True e simulação como silício são bloqueados."""
    manifest_dict = _run_canonical_d02().to_dict()

    forged_agi = copy.deepcopy(manifest_dict)
    forged_agi["global_agi_validated"] = True
    with pytest.raises(patchwork_audit.PatchworkAuditError) as exc_agi:
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(forged_agi)
    assert exc_agi.value.reason == "d02_global_agi_validated_forbidden"

    # Tentativa de fingir HARDWARE_TELEMETRY usando método calibrated_simulation
    spoofed_hw = copy.deepcopy(manifest_dict)
    spoofed_hw["measurement_regime"] = MeasurementRegime.HARDWARE_TELEMETRY.value
    with pytest.raises(patchwork_audit.PatchworkAuditError) as exc_hw:
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(spoofed_hw)
    assert exc_hw.value.reason == "simulated_method_claimed_as_hardware_telemetry"

    # Digest adulterado deve falhar na verificação JCS RFC 8785
    tampered_digest = copy.deepcopy(manifest_dict)
    tampered_digest["manifest_digest_sha256"] = "a" * 64
    with pytest.raises(patchwork_audit.PatchworkAuditError) as exc_digest:
        patchwork_audit.verify_d02_thermodynamic_efficiency_evidence(tampered_digest)
    assert exc_digest.value.reason == "d02_manifest_digest_mismatch"

    # Também deve bloquear o portão consumidor verify_patchwork_scorecard_gate
    with pytest.raises(patchwork_audit.PatchworkAuditError):
        patchwork_audit.verify_patchwork_scorecard_gate(
            REPO_ROOT,
            d02_evidence=forged_agi,
        )
