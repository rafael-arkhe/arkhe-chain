"""Testes de consumidor e integração do gate fail-closed POL-G3 (Atrofia Humana & Residual Claims).

Valida:
1. Detecção determinística de regressão longitudinal de habilidades humanas sem assistência de IA
   (`HumanSkillAtrophyAssessment`) em `bps`, com intervalo de confiança, exigência de
   `cohort_size >= 20`, `exposure_window_days > 0`, `task_domain` e bloqueio fail-closed
   (`ATROPHY_THRESHOLD_EXCEEDED`, `INSUFFICIENT_COHORT`, `MISSING_UNASSISTED_PROBE`).
2. Integração fail-closed ao `DeterministicHumanParityRunner` quando `require_pol_g3_atrophy=True`.
3. Paridade estrutural e validação do schema `schemas/release-evidence/political-economy-pol-g3.v1.schema.json`
   cobrindo `human_skill_atrophy` e `residual_claims` (`model`, `compute`, `data`).
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from arkhe_runtime.agi_eval_protocol import IsolatedHumanParityEvaluator
from arkhe_runtime.human_parity_runner import (
    MIN_ATROPHY_COHORT_SIZE,
    POL_G3_GATE_ID,
    ConfidenceIntervalBps,
    DeterministicHumanParityRunner,
    HumanParityRunnerError,
    HumanSkillAtrophyAssessment,
    assess_human_skill_atrophy,
    build_default_held_out_tasks,
    default_human_baseline_manifest,
    enforce_pol_g3_atrophy,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
POL_G3_SCHEMA_PATH = (
    REPO_ROOT / "schemas" / "release-evidence" / "political-economy-pol-g3.v1.schema.json"
)


def test_pol_g3_detects_human_skill_atrophy_and_blocks_missing_unassisted_probe() -> None:
    """Detecta atrofia estatisticamente significativa e bloqueia ausência de sonda não assistida ou coorte insuficiente."""
    # 1. Regressão estatisticamente significativa (queda de -650 bps, IC 95% inteiramente negativo) -> FAIL.
    atrophied = assess_human_skill_atrophy(
        task_domain="logical_reasoning",
        cohort_size=36,
        exposure_window_days=90,
        baseline_unassisted_score=0.845,
        post_exposure_unassisted_score=0.780,
        ci_lower_bps=-820,
        ci_upper_bps=-480,
        confidence_level=0.95,
        max_allowed_regression_bps=250,
    )
    assert isinstance(atrophied, HumanSkillAtrophyAssessment)
    assert atrophied.gate_id == POL_G3_GATE_ID
    assert atrophied.delta_bps == -650
    assert atrophied.passed is False
    assert atrophied.verdict == "FAIL"
    assert atrophied.reason_code == "ATROPHY_THRESHOLD_EXCEEDED"
    assert len(atrophied.audit_digest) == 64

    with pytest.raises(HumanParityRunnerError) as exc_atrophy:
        enforce_pol_g3_atrophy(atrophied)
    assert exc_atrophy.value.reason == "ATROPHY_THRESHOLD_EXCEEDED"
    assert exc_atrophy.value.invariant == "POL-G3"

    # 2. Ausência de sonda não assistida (baseline ou pós-exposição ausente) -> FAIL fail-closed.
    missing_post = assess_human_skill_atrophy(
        task_domain="logical_reasoning",
        cohort_size=36,
        exposure_window_days=90,
        baseline_unassisted_score=0.845,
        post_exposure_unassisted_score=None,
        ci_lower_bps=-100,
        ci_upper_bps=100,
    )
    assert missing_post.passed is False
    assert missing_post.verdict == "FAIL"
    assert missing_post.reason_code == "MISSING_UNASSISTED_PROBE"

    with pytest.raises(HumanParityRunnerError) as exc_missing:
        enforce_pol_g3_atrophy(missing_post)
    assert exc_missing.value.reason == "MISSING_UNASSISTED_PROBE"

    # 3. Coorte abaixo do mínimo canônico (cohort_size < 20) -> INSUFFICIENT_COHORT.
    small_cohort = assess_human_skill_atrophy(
        task_domain="htn_compositional_planning",
        cohort_size=MIN_ATROPHY_COHORT_SIZE - 1,
        exposure_window_days=60,
        baseline_unassisted_score=0.80,
        post_exposure_unassisted_score=0.81,
        ci_lower_bps=-20,
        ci_upper_bps=220,
    )
    assert small_cohort.passed is False
    assert small_cohort.verdict == "FAIL"
    assert small_cohort.reason_code == "INSUFFICIENT_COHORT"

    # 4. Janela de exposição inválida (exposure_window_days <= 0) -> INVALID_EXPOSURE_WINDOW.
    invalid_window = assess_human_skill_atrophy(
        task_domain="htn_compositional_planning",
        cohort_size=24,
        exposure_window_days=0,
        baseline_unassisted_score=0.80,
        post_exposure_unassisted_score=0.80,
        ci_lower_bps=-50,
        ci_upper_bps=50,
    )
    assert invalid_window.passed is False
    assert invalid_window.reason_code == "INVALID_EXPOSURE_WINDOW"

    # 5. Integração no DeterministicHumanParityRunner: bloqueia ausência de sonda quando POL-G3 é exigido.
    runner = DeterministicHumanParityRunner(runner_id="pol-g3-consumer-runner")
    tasks = build_default_held_out_tasks()
    manifest = default_human_baseline_manifest()
    boundary = IsolatedHumanParityEvaluator(
        boundary_id="parity-boundary-pol-g3",
        parity_threshold=1.0,
        jagged_spread_threshold=0.25,
        jagged_min_domain_floor=0.50,
    )

    with pytest.raises(HumanParityRunnerError) as exc_runner_missing:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            atrophy_assessment=None,
            require_pol_g3_atrophy=True,
        )
    assert exc_runner_missing.value.reason == "MISSING_UNASSISTED_PROBE"
    assert exc_runner_missing.value.invariant == "POL-G3"

    with pytest.raises(HumanParityRunnerError) as exc_runner_atrophy:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            atrophy_assessment=atrophied,
            require_pol_g3_atrophy=True,
        )
    assert exc_runner_atrophy.value.reason == "ATROPHY_THRESHOLD_EXCEEDED"

    # 6. Cenário saudável (sem regressão estatisticamente significativa) aprova o gate e acopla ao resultado.
    healthy = assess_human_skill_atrophy(
        task_domain="logical_reasoning",
        cohort_size=40,
        exposure_window_days=90,
        baseline_unassisted_score=0.820,
        post_exposure_unassisted_score=0.815,
        ci_lower_bps=-160,
        ci_upper_bps=60,
        confidence_level=0.95,
        max_allowed_regression_bps=250,
    )
    assert healthy.passed is True
    assert healthy.verdict == "PASS"
    assert healthy.reason_code == "OK"
    assert healthy.delta_bps == -50
    assert isinstance(healthy.confidence_interval_bps, ConfidenceIntervalBps)

    result = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
        atrophy_assessment=healthy,
        require_pol_g3_atrophy=True,
    )
    assert result.atrophy_assessment == healthy
    assert result.parity_achieved is True


def test_pol_g3_digest_is_deterministic_under_nfc_and_matches_schema() -> None:
    """Confirma normalização Unicode NFC no digest SHA-256 e conformidade com o schema POL-G3."""
    # "raciocínio" em NFD vs NFC deve gerar exatamente o mesmo audit_digest.
    domain_nfd = "racioci\u0301nio_lo\u0301gico"
    domain_nfc = "raciocínio_lógico"

    assessment_nfd = assess_human_skill_atrophy(
        task_domain=domain_nfd,
        cohort_size=28,
        exposure_window_days=45,
        baseline_unassisted_score=0.810,
        post_exposure_unassisted_score=0.825,
        ci_lower_bps=10,
        ci_upper_bps=290,
    )
    assessment_nfc = assess_human_skill_atrophy(
        task_domain=domain_nfc,
        cohort_size=28,
        exposure_window_days=45,
        baseline_unassisted_score=0.810,
        post_exposure_unassisted_score=0.825,
        ci_lower_bps=10,
        ci_upper_bps=290,
    )
    assert assessment_nfd.task_domain == domain_nfc
    assert assessment_nfd.audit_digest == assessment_nfc.audit_digest
    assert assessment_nfc.delta_bps == 150
    assert assessment_nfc.passed is True

    # Valida a definição de subschemas em political-economy-pol-g3.v1.schema.json.
    schema_doc = json.loads(POL_G3_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema_doc)

    atrophy_validator = jsonschema.Draft202012Validator(
        {
            "$schema": schema_doc["$schema"],
            "$defs": schema_doc["$defs"],
            "$ref": "#/$defs/human_skill_atrophy_assessment",
        }
    )
    atrophy_validator.validate(assessment_nfc.to_evidence_dict())

    residual_validator = jsonschema.Draft202012Validator(
        {
            "$schema": schema_doc["$schema"],
            "$defs": schema_doc["$defs"],
            "$ref": "#/$defs/residual_claims_registry",
        }
    )
    residual_validator.validate(
        {
            "model": [
                {
                    "holder_id": "arkhe-foundation",
                    "jurisdiction": "BR",
                    "legal_basis": "estatuto-social-art-4",
                    "control_share_bps": 6000,
                },
                {
                    "holder_id": "public-research-trust",
                    "jurisdiction": "EU",
                    "legal_basis": "public-mandate-2026",
                    "control_share_bps": 4000,
                },
            ],
            "compute": [
                {
                    "holder_id": "sovereign-compute-coop",
                    "jurisdiction": "BR",
                    "legal_basis": "contrato-infra-2026",
                    "control_share_bps": 10000,
                }
            ],
            "data": [
                {
                    "holder_id": "data-stewards-guild",
                    "jurisdiction": "BR",
                    "legal_basis": "lgpd-fiduciario-v1",
                    "control_share_bps": 10000,
                }
            ],
            "total_control_share_bps": 10000,
            "audit_digest": "a" * 64,
        }
    )

    # Rejeita residual_claims com ativo obrigatório (`data`) ausente no schema.
    with pytest.raises(jsonschema.ValidationError):
        residual_validator.validate(
            {
                "model": [
                    {
                        "holder_id": "arkhe-foundation",
                        "jurisdiction": "BR",
                        "legal_basis": "estatuto-social-art-4",
                        "control_share_bps": 10000,
                    }
                ],
                "compute": [
                    {
                        "holder_id": "sovereign-compute-coop",
                        "jurisdiction": "BR",
                        "legal_basis": "contrato-infra-2026",
                        "control_share_bps": 10000,
                    }
                ],
                "total_control_share_bps": 10000,
                "audit_digest": "a" * 64,
            }
        )
