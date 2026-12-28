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
import referencing
import referencing.jsonschema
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
    residual_claims_payload = {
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
    residual_validator.validate(residual_claims_payload)

    # Valida o bundle raiz completo POL-G3 resolvendo $ref externos (trusted-base-manifest e signature-envelope).
    schema_dir = POL_G3_SCHEMA_PATH.parent
    tcb_schema = json.loads(
        (schema_dir / "trusted-base-manifest.v1.schema.json").read_text(encoding="utf-8")
    )
    sig_schema = json.loads(
        (schema_dir / "signature-envelope.v1.schema.json").read_text(encoding="utf-8")
    )
    registry = referencing.Registry().with_resources(
        [
            (
                doc["$id"],
                referencing.Resource.from_contents(
                    doc, default_specification=referencing.jsonschema.DRAFT202012
                ),
            )
            for doc in (schema_doc, tcb_schema, sig_schema)
        ]
    )
    root_validator = jsonschema.Draft202012Validator(schema_doc, registry=registry)
    full_pol_g3_bundle = {
        "schema": "arkhe-evidence-political-economy-pol-g3/v1",
        "authority": False,
        "gate": POL_G3_GATE_ID,
        "release_tag": "v0.1.0-rc.1",
        "commit_sha": "a" * 40,
        "ci_run_id": "99887773",
        "synthetic": False,
        "human_skill_atrophy": assessment_nfc.to_evidence_dict(),
        "residual_claims": residual_claims_payload,
        "executed_at_utc": "2026-12-24T12:00:00Z",
        "trusted_base_manifest": {
            "schema": "arkhe-trusted-base-manifest/v1",
            "gate_id": POL_G3_GATE_ID,
            "source_hash": "b" * 64,
            "binary_hash": "c" * 64,
            "proof_hash": "d" * 64,
            "compiler_version": "python-3.12.3",
            "trusted_keys": [
                {
                    "key_id": "acme-kms-key-01",
                    "algorithm": "ed25519",
                    "public_key_sha256": "e" * 64,
                }
            ],
            "tau_classification": "DERIVADO",
        },
        "signature": {
            "schema": "arkhe-evidence-signature/v1",
            "signature_scheme": "ed25519-detached-v1",
            "payload_sha256": "f" * 64,
            "signer_identity": "auditor@independent-lab.org",
            "signed_at_utc": "2026-12-24T12:05:00Z",
            "git_commit": "a" * 40,
            "workload_id": "1" * 64,
            "trusted_base_manifest_sha256": "2" * 64,
            "public_key_id": "acme-kms-key-01",
            "signature_hex": "3" * 128,
        },
    }
    root_validator.validate(full_pol_g3_bundle)

    # Rejeita gate_id desconhecido no trusted_base_manifest ao validar o bundle raiz completo.
    invalid_tcb_bundle = {
        **full_pol_g3_bundle,
        "trusted_base_manifest": {
            **full_pol_g3_bundle["trusted_base_manifest"],
            "gate_id": "POL-G99-INVALID",
        },
    }
    with pytest.raises(jsonschema.ValidationError):
        root_validator.validate(invalid_tcb_bundle)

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


def test_pol_g3_blocks_when_hitl_escalation_telemetry_shows_rubber_stamp_or_fatigue() -> None:
    """Teste consumidor POL-G3: bloqueia fail-closed quando telemetria HITL reporta rubber-stamp, fadiga ou HOLD."""
    from arkhe_runtime.fleet_quarantine import (
        HumanEscalationBudget,
        HumanEscalationWindowTracker,
    )
    from arkhe_runtime.human_parity_runner import HUMAN_SUPERVISION_DEGRADED_REASON_CODE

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
    evidence_before = healthy.to_evidence_dict()

    runner = DeterministicHumanParityRunner(runner_id="pol-g3-hitl-telemetry-runner")
    tasks = build_default_held_out_tasks()
    manifest = default_human_baseline_manifest()
    boundary = IsolatedHumanParityEvaluator(
        boundary_id="parity-boundary-pol-g3-hitl",
        parity_threshold=1.0,
        jagged_spread_threshold=0.25,
        jagged_min_domain_floor=0.50,
    )

    observe_budget = HumanEscalationBudget(
        window_duration_ms=60_000,
        max_escalations_per_window=10,
        review_sla_ms=10_000,
        min_deliberation_ms=1_500,
        max_resolutions_per_reviewer_per_window=1,
        enforcement_mode="OBSERVE",
    )

    # 1. suspected_rubber_stamp_count > 0 bloqueia enforce_pol_g3_atrophy e run_held_out_benchmark.
    rs_tracker = HumanEscalationWindowTracker(observe_budget)
    rs_tracker.record_escalation("esc-polg3-rs", scope="pol-g3", now_unix_ms=60_000)
    rs_tracker.resolve_escalation("esc-polg3-rs", reviewer_id="rev-a", now_unix_ms=60_200)
    rs_decision = rs_tracker.evaluate(now_unix_ms=60_500)
    assert rs_decision.allowed is True
    assert rs_decision.suspected_rubber_stamp_count == 1
    assert rs_decision.reviewer_high_load_count == 0

    with pytest.raises(HumanParityRunnerError) as exc_rs:
        enforce_pol_g3_atrophy(healthy, escalation_decision=rs_decision)
    assert exc_rs.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_rs.value.invariant == POL_G3_GATE_ID
    assert "suspected_rubber_stamp_count=1" in str(exc_rs.value)

    with pytest.raises(HumanParityRunnerError) as exc_runner_rs:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            atrophy_assessment=healthy,
            require_pol_g3_atrophy=True,
            escalation_decision=rs_decision,
        )
    assert exc_runner_rs.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_runner_rs.value.invariant == POL_G3_GATE_ID

    # Mesmo com require_pol_g3_atrophy=False, passar escalation_decision degradada falha fechado.
    with pytest.raises(HumanParityRunnerError) as exc_runner_rs_opt:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            atrophy_assessment=None,
            require_pol_g3_atrophy=False,
            escalation_decision=rs_decision,
        )
    assert exc_runner_rs_opt.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_runner_rs_opt.value.invariant == POL_G3_GATE_ID

    # 2. reviewer_high_load_count > 0 bloqueia enforce_pol_g3_atrophy e run_held_out_benchmark.
    fatigue_tracker = HumanEscalationWindowTracker(observe_budget)
    fatigue_tracker.record_escalation("esc-polg3-f1", scope="pol-g3", now_unix_ms=60_000)
    fatigue_tracker.resolve_escalation("esc-polg3-f1", reviewer_id="rev-b", now_unix_ms=62_000)
    fatigue_tracker.record_escalation("esc-polg3-f2", scope="pol-g3", now_unix_ms=63_000)
    fatigue_tracker.resolve_escalation("esc-polg3-f2", reviewer_id="rev-b", now_unix_ms=65_000)
    fatigue_decision = fatigue_tracker.evaluate(now_unix_ms=65_500)
    assert fatigue_decision.allowed is True
    assert fatigue_decision.suspected_rubber_stamp_count == 0
    assert fatigue_decision.reviewer_high_load_count == 1

    with pytest.raises(HumanParityRunnerError) as exc_fat:
        enforce_pol_g3_atrophy(healthy, escalation_decision=fatigue_decision)
    assert exc_fat.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_fat.value.invariant == POL_G3_GATE_ID
    assert "reviewer_high_load_count=1" in str(exc_fat.value)

    with pytest.raises(HumanParityRunnerError) as exc_runner_fat:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            atrophy_assessment=healthy,
            require_pol_g3_atrophy=True,
            escalation_decision=fatigue_decision,
        )
    assert exc_runner_fat.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_runner_fat.value.invariant == POL_G3_GATE_ID

    # 3. Decisão HITL em HOLD (allowed=False) também bloqueia POL-G3 fail-closed.
    hold_tracker = HumanEscalationWindowTracker(
        HumanEscalationBudget(
            window_duration_ms=60_000,
            max_escalations_per_window=1,
            review_sla_ms=10_000,
        )
    )
    hold_tracker.record_escalation("esc-polg3-hold", scope="pol-g3", now_unix_ms=60_000)
    hold_decision = hold_tracker.evaluate(now_unix_ms=60_500)
    assert hold_decision.allowed is False
    assert hold_decision.suspected_rubber_stamp_count == 0
    assert hold_decision.reviewer_high_load_count == 0

    with pytest.raises(HumanParityRunnerError) as exc_hold:
        enforce_pol_g3_atrophy(healthy, escalation_decision=hold_decision)
    assert exc_hold.value.reason == HUMAN_SUPERVISION_DEGRADED_REASON_CODE
    assert exc_hold.value.invariant == POL_G3_GATE_ID
    assert "allowed=False" in str(exc_hold.value)

    # 4. Janela limpa (allowed=True, contadores == 0) aprova POL-G3 e preserva schema de human_skill_atrophy.
    clean_decision = fatigue_tracker.evaluate(now_unix_ms=120_000)
    assert clean_decision.allowed is True
    assert clean_decision.suspected_rubber_stamp_count == 0
    assert clean_decision.reviewer_high_load_count == 0

    assert enforce_pol_g3_atrophy(healthy, escalation_decision=clean_decision) == healthy
    result_clean = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
        atrophy_assessment=healthy,
        require_pol_g3_atrophy=True,
        escalation_decision=clean_decision,
    )
    assert result_clean.parity_achieved is True
    assert result_clean.atrophy_assessment == healthy

    # 5. Quando escalation_decision is None, o comportamento e o schema de human_skill_atrophy permanecem intactos.
    result_none = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
        atrophy_assessment=healthy,
        require_pol_g3_atrophy=True,
        escalation_decision=None,
    )
    assert result_none.parity_achieved is True
    assert result_none.atrophy_assessment is not None
    assert result_none.atrophy_assessment.to_evidence_dict() == evidence_before
