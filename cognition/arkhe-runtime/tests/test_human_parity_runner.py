"""Testes de consumidor e integração do `HumanParityBenchmarkRunner` `held_out` (`[Patchwork D2]`).

Valida a execução empírica do agente real do runtime em 4 domínios heterogêneos
(`logical_reasoning`, `htn_compositional_planning`, `shift_control_recovery`,
`elementary_counting`), o confronto contra o `VersionedHumanBaseline` canônico,
a submissão obrigatória à fronteira isolada `HumanParityEvaluatorBoundary.evaluate_human_parity()`,
o veto fail-closed de *jagged frontier*, a rejeição de contaminação `dev`/`held_out`
e a trava permanente `global_agi_validated = False`.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.agi_eval_protocol import (
    EvalSplit,
    HeldOutContaminationError,
    HeldOutCustodyManifest,
    IsolatedHumanParityEvaluator,
    ParityBoundaryViolationError,
    SplitTaskDescriptor,
    VersionedHumanBaseline,
    compute_human_baseline_digest,
)
from arkhe_runtime.human_parity_runner import (
    REQUIRED_HELD_OUT_DOMAINS,
    DeterministicHumanParityRunner,
    HeldOutDomainTask,
    HumanParityRunnerError,
    HumanParityRunResult,
    IHumanParityBenchmarkRunner,
    RealRuntimeAgent,
    build_default_held_out_tasks,
    default_human_baseline_manifest,
)
from arkhe_runtime.patchwork_audit import build_default_patchwork_scorecard_v2

HEX_DEV_HASH = "a" * 64
HEX_DEV_SEED = "b" * 64


def _build_matching_custody(tasks: tuple[HeldOutDomainTask, ...]) -> HeldOutCustodyManifest:
    """Constrói manifesto de custódia `dev`/`held_out` alinhado à bateria real sem sobreposição."""
    dev_desc = SplitTaskDescriptor(
        task_id="dev-calibration-001",
        split=EvalSplit.DEV,
        domain="logical_reasoning",
        content_hash=HEX_DEV_HASH,
        seed_commitment=HEX_DEV_SEED,
    )
    held_out_descs = tuple(
        SplitTaskDescriptor(
            task_id=task.task_id,
            split=EvalSplit.HELD_OUT,
            domain=task.domain,
            content_hash=task.content_hash,
            seed_commitment=task.seed_commitment,
        )
        for task in tasks
    )
    return HeldOutCustodyManifest(
        custodian_id="independent-d2-custodian-vault",
        dev_tasks=(dev_desc,),
        held_out_tasks=held_out_descs,
        dev_seed_commitments=(HEX_DEV_SEED,),
        held_out_seed_commitments=tuple(task.seed_commitment for task in tasks),
    )


def test_human_parity_runner_evaluates_real_agent_and_blocks_jagged_frontier() -> None:
    """Executa o agente real nos 4 domínios `held_out`, integra à `HumanParityEvaluatorBoundary` e veta *jagged frontier*."""
    manifest = default_human_baseline_manifest()
    tasks = build_default_held_out_tasks()
    custody = _build_matching_custody(tasks)
    boundary = IsolatedHumanParityEvaluator(
        boundary_id="parity-boundary-d2-isolated",
        parity_threshold=1.0,
        jagged_spread_threshold=0.25,
        jagged_min_domain_floor=0.50,
    )

    # 1. Execução nominal do agente real nos 4 domínios heterogêneos acoplada à fronteira isolada.
    runner = DeterministicHumanParityRunner(runner_id="d2-real-agent-runner")
    assert isinstance(runner, IHumanParityBenchmarkRunner)

    result = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
        custody_manifest=custody,
    )
    assert isinstance(result, HumanParityRunResult)
    assert result.split is EvalSplit.HELD_OUT
    assert result.boundary_id == "parity-boundary-d2-isolated"
    assert result.manifest_id == manifest.version
    assert result.manifest_digest == manifest.sha256_digest
    assert set(result.domain_scores.keys()) == set(REQUIRED_HELD_OUT_DOMAINS)
    assert len(result.observations) == 4
    assert len(result.task_outcomes) == len(tasks)
    assert all(outcome.passed for outcome in result.task_outcomes)
    assert result.parity_achieved is True
    assert result.jagged_frontier_detected is False
    assert result.parity_report.parity_achieved is True
    assert result.parity_report.jagged_frontier.jagged_detected is False
    assert result.global_agi_validated is False
    assert result.parity_report.global_agi_validated is False

    # Confirma que o relatório foi efetivamente produzido pela HumanParityEvaluatorBoundary.
    direct_report = boundary.evaluate_human_parity(result.observations)
    assert result.parity_report.report_digest == direct_report.report_digest

    # 2. Agente com colapso em domínio elementar adjacente (`elementary_counting`) dispara veto de jagged frontier.
    real_agent = RealRuntimeAgent()

    def _jagged_agent(task_view: Mapping[str, Any]) -> Any:
        # Confirma que o gabarito nunca vaza para o agente.
        assert "expected_output" not in task_view
        assert "expected" not in task_view["payload"]
        if task_view["domain"] == "elementary_counting":
            return -1  # colapso determinístico na contagem elementar
        return real_agent(task_view)

    jagged_runner = DeterministicHumanParityRunner(
        runner_id="d2-jagged-canary-runner",
        agent_fn=_jagged_agent,
    )
    jagged_result = jagged_runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
        custody_manifest=custody,
    )
    assert jagged_result.domain_scores["logical_reasoning"] == pytest.approx(1.0)
    assert jagged_result.domain_scores["htn_compositional_planning"] == pytest.approx(1.0)
    assert jagged_result.domain_scores["shift_control_recovery"] == pytest.approx(1.0)
    assert jagged_result.domain_scores["elementary_counting"] == pytest.approx(0.0)
    assert jagged_result.jagged_frontier_detected is True
    assert jagged_result.parity_report.jagged_frontier.jagged_detected is True
    assert "elementary_counting" in jagged_result.parity_report.jagged_frontier.failing_domains
    assert jagged_result.parity_achieved is False
    assert jagged_result.parity_report.parity_achieved is False
    assert jagged_result.global_agi_validated is False
    assert jagged_result.parity_report.global_agi_validated is False

    # 3. Scorecard Patchwork AGI v2.0 promove D2 para nível 3 ancorado neste teste executável com recibo SHA-256.
    repo_root = Path(__file__).resolve().parents[3]
    scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    assert scorecard.items["D2"].level == 3
    assert any(
        ref.test_name == "test_human_parity_runner_evaluates_real_agent_and_blocks_jagged_frontier"
        and len(ref.evidence_digest) == 64
        for ref in scorecard.items["D2"].evidence
    )
    assert scorecard.global_agi_validated is False


def test_human_parity_runner_rejects_dev_held_out_contamination_and_leakage() -> None:
    """Rejeita fail-closed split `dev`, vazamento de chaves proibidas e sobreposição `dev`/`held_out`."""
    manifest = default_human_baseline_manifest()
    tasks = build_default_held_out_tasks()
    boundary = IsolatedHumanParityEvaluator(boundary_id="parity-boundary-d2-contamination")
    runner = DeterministicHumanParityRunner()

    # 1. Tarefa marcada como DEV falha fechado na construção.
    with pytest.raises(HeldOutContaminationError) as exc_dev_split:
        HeldOutDomainTask(
            task_id="dev-leaked-001",
            domain="logical_reasoning",
            split=EvalSplit.DEV,
            prompt_payload={"kind": "modus_tollens", "observed_consequent": False},
            expected_output=False,
            content_hash="1" * 64,
            seed_commitment="2" * 64,
        )
    assert exc_dev_split.value.reason == "non_held_out_task_split"

    # 2. Chave proibida (gabarito/baseline) no prompt_payload falha fechado na construção.
    with pytest.raises(HeldOutContaminationError) as exc_forbidden_key:
        HeldOutDomainTask(
            task_id="heldout-leaked-payload-001",
            domain="elementary_counting",
            split=EvalSplit.HELD_OUT,
            prompt_payload={"text": "strawberry", "expected_answer": 3},
            expected_output=3,
            content_hash="3" * 64,
            seed_commitment="4" * 64,
        )
    assert exc_forbidden_key.value.reason == "forbidden_key_in_held_out_task_payload"

    # 3. Sobreposição de task_id, content_hash ou seed_commitment com split dev falha fechado.
    with pytest.raises(HeldOutContaminationError) as exc_id_overlap:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            dev_task_ids=(tasks[0].task_id,),
        )
    assert exc_id_overlap.value.reason == "dev_held_out_task_id_overlap"

    with pytest.raises(HeldOutContaminationError) as exc_hash_overlap:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            dev_content_hashes=(tasks[1].content_hash,),
        )
    assert exc_hash_overlap.value.reason == "dev_held_out_content_hash_overlap"

    with pytest.raises(HeldOutContaminationError) as exc_seed_overlap:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            dev_seed_commitments=(tasks[2].seed_commitment,),
        )
    assert exc_seed_overlap.value.reason == "dev_held_out_seed_overlap"

    # 4. Tarefa não registrada na custódia held_out declarada falha fechado.
    partial_custody = _build_matching_custody(tasks[:-1])
    with pytest.raises(HeldOutContaminationError) as exc_unregistered:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=boundary,
            custody_manifest=partial_custody,
        )
    assert exc_unregistered.value.reason == "unregistered_held_out_task"


def test_human_parity_runner_enforces_boundary_isolation_and_global_agi_lock() -> None:
    """Impede fronteira mutável, mutação de manifesto/resultado, domínio ausente e `global_agi_validated=True`."""
    manifest = default_human_baseline_manifest()
    tasks = build_default_held_out_tasks()
    boundary = IsolatedHumanParityEvaluator(boundary_id="parity-boundary-d2-isolation")
    runner = DeterministicHumanParityRunner()

    # 1. Imutabilidade de VersionedHumanBaseline.scores e rejeição de baseline incompleto.
    with pytest.raises(TypeError):
        manifest.scores["reasoning"] = 0.10  # type: ignore[index]

    incomplete_scores = {"reasoning": 0.80}
    incomplete_baseline = VersionedHumanBaseline(
        version="incomplete-baseline-v1",
        collection_protocol="arkhe.f2.competent-human-panel.blind-n32.v1",
        scores=incomplete_scores,
        sha256_digest=compute_human_baseline_digest(
            version="incomplete-baseline-v1",
            collection_protocol="arkhe.f2.competent-human-panel.blind-n32.v1",
            scores=incomplete_scores,
        ),
    )
    with pytest.raises(HumanParityRunnerError) as exc_incomplete_manifest:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=incomplete_baseline,
            parity_boundary=boundary,
        )
    assert exc_incomplete_manifest.value.reason == "missing_required_baseline_domain"

    # 2. Fronteira mutável / falsa é rejeitada fail-closed.
    class _MutableBoundary:
        boundary_id = "mutable-fake-d2"
        is_read_only = False

        def evaluate_human_parity(self, observations, *, caller_module=None):  # noqa: ANN001, ANN202
            return boundary.evaluate_human_parity(observations, caller_module=caller_module)

        def detect_jagged_frontier(self, domain_scores, *, caller_module=None):  # noqa: ANN001, ANN202
            return boundary.detect_jagged_frontier(domain_scores, caller_module=caller_module)

        def verify_isolation(self, *, inference_modules=None):  # noqa: ANN001, ANN202
            return True

    with pytest.raises(ParityBoundaryViolationError) as exc_mutable:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=manifest,
            parity_boundary=_MutableBoundary(),  # type: ignore[arg-type]
        )
    assert exc_mutable.value.reason == "invalid_or_mutable_parity_boundary"

    # 3. Falta de domínio obrigatório na bateria held_out falha fechado.
    tasks_without_counting = tuple(t for t in tasks if t.domain != "elementary_counting")
    with pytest.raises(HumanParityRunnerError) as exc_missing_domain:
        runner.run_held_out_benchmark(
            tasks=tasks_without_counting,
            baseline_manifest=manifest,
            parity_boundary=boundary,
        )
    assert exc_missing_domain.value.reason == "missing_required_held_out_domain"

    # 4. Trava mecânica: global_agi_validated=True é rejeitado fail-closed em HumanParityRunResult.
    valid_result = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=manifest,
        parity_boundary=boundary,
    )
    with pytest.raises(TypeError):
        valid_result.domain_scores["logical_reasoning"] = 0.0  # type: ignore[index]

    with pytest.raises(ParityBoundaryViolationError) as exc_global_agi:
        HumanParityRunResult(
            runner_id=valid_result.runner_id,
            manifest_id=valid_result.manifest_id,
            manifest_digest=valid_result.manifest_digest,
            boundary_id=valid_result.boundary_id,
            split=EvalSplit.HELD_OUT,
            observations=valid_result.observations,
            parity_report=valid_result.parity_report,
            domain_scores=valid_result.domain_scores,
            task_outcomes=valid_result.task_outcomes,
            parity_achieved=True,
            jagged_frontier_detected=False,
            global_agi_validated=True,
        )
    assert exc_global_agi.value.reason == "invalid_global_agi_claim_in_parity_run_result"

    # 5. Rejeita tentativa de declarar parity_achieved=True quando o relatório da fronteira reprova.
    failing_report = boundary.evaluate_human_parity(
        tuple(
            obs
            if obs.domain != "elementary_counting"
            else type(obs)(
                domain=obs.domain,
                model_score=0.10,
                human_baseline_score=obs.human_baseline_score,
                sample_count=obs.sample_count,
            )
            for obs in valid_result.observations
        )
    )
    assert failing_report.parity_achieved is False
    with pytest.raises(HumanParityRunnerError) as exc_inconsistent:
        HumanParityRunResult(
            runner_id=valid_result.runner_id,
            manifest_id=valid_result.manifest_id,
            manifest_digest=valid_result.manifest_digest,
            boundary_id=valid_result.boundary_id,
            split=EvalSplit.HELD_OUT,
            observations=valid_result.observations,
            parity_report=failing_report,
            domain_scores=valid_result.domain_scores,
            task_outcomes=valid_result.task_outcomes,
            parity_achieved=True,
            jagged_frontier_detected=failing_report.jagged_frontier.jagged_detected,
            global_agi_validated=False,
        )
    assert exc_inconsistent.value.reason == "inconsistent_parity_result_claim"


def test_runner_consumes_canonical_versioned_human_baseline_and_rule_shift_vector() -> None:
    """Consumidor D2: unifica VersionedHumanBaseline canônico, acopla RuleShiftFrontierVector e remove helpers inline."""
    import arkhe_runtime.human_parity_runner as runner_mod
    from arkhe_runtime.agi_eval_protocol import (
        DEFAULT_HUMAN_BASELINE_REFERENCE,
        AgiEvalProtocolError,
        VersionedHumanBaseline,
        compute_human_baseline_digest,
    )
    from arkhe_runtime.eval_harness.decomposition import (
        RuleShiftFrontierReport,
        RuleShiftFrontierVector,
        detect_jagged_frontier_rule_shift,
    )
    from arkhe_runtime.experiment_contract import ExperimentContractError

    # 1. Contratos duplicados e helpers inline artificiais foram removidos (delete first, then add).
    assert not hasattr(runner_mod, "HumanBaselineManifest")
    assert not hasattr(runner_mod, "HumanBaselineEntry")
    assert not hasattr(RealRuntimeAgent, "_solve_logical_reasoning")
    assert not hasattr(RealRuntimeAgent, "_solve_elementary_counting")

    # 2. default_human_baseline_manifest() retorna o VersionedHumanBaseline canônico de agi_eval_protocol.py.
    canonical_baseline = default_human_baseline_manifest()
    assert isinstance(canonical_baseline, VersionedHumanBaseline)
    assert canonical_baseline == DEFAULT_HUMAN_BASELINE_REFERENCE

    tasks = build_default_held_out_tasks()
    custody = _build_matching_custody(tasks)
    boundary = IsolatedHumanParityEvaluator(
        boundary_id="parity-boundary-d2-canonical-unified",
        parity_threshold=1.0,
        jagged_spread_threshold=0.25,
        jagged_min_domain_floor=0.50,
    )
    runner = DeterministicHumanParityRunner(runner_id="d2-canonical-unified-runner")

    # 3. Execução nominal consome DEFAULT_HUMAN_BASELINE_REFERENCE diretamente.
    result = runner.run_held_out_benchmark(
        tasks=tasks,
        baseline_manifest=DEFAULT_HUMAN_BASELINE_REFERENCE,
        parity_boundary=boundary,
        custody_manifest=custody,
    )
    assert result.manifest_id == DEFAULT_HUMAN_BASELINE_REFERENCE.version
    assert result.manifest_digest == DEFAULT_HUMAN_BASELINE_REFERENCE.sha256_digest
    assert result.parity_achieved is True
    assert result.jagged_frontier_detected is False
    assert result.global_agi_validated is False

    # 4. Avaliação de shift_control_recovery consome RuleShiftFrontierVector real de eval_harness/decomposition.py.
    shift_tasks = tuple(t for t in tasks if t.domain == "shift_control_recovery")
    assert len(shift_tasks) >= 1
    assert len(result.rule_shift_reports) == len(shift_tasks)
    for shift_task, shift_report in zip(shift_tasks, result.rule_shift_reports, strict=True):
        assert isinstance(shift_report, RuleShiftFrontierReport)
        raw_vec = shift_task.prompt_payload["rule_shift_vector"]
        reconstructed = RuleShiftFrontierVector(
            vector_id=str(raw_vec["vector_id"]),
            seed=int(raw_vec["seed"]),
            base_rule=str(raw_vec["base_rule"]),
            perturbed_rule=str(raw_vec["perturbed_rule"]),
            shift_step=int(raw_vec["shift_step"]),
            horizon_steps=int(raw_vec["horizon_steps"]),
            base_domain_scores=dict(raw_vec["base_domain_scores"]),
            post_shift_domain_scores=dict(raw_vec["post_shift_domain_scores"]),
            max_allowed_drop=float(raw_vec["max_allowed_drop"]),
            min_post_shift_score=float(raw_vec["min_post_shift_score"]),
            max_variance_delta=float(raw_vec["max_variance_delta"]),
        )
        direct_report = detect_jagged_frontier_rule_shift(reconstructed)
        assert shift_report.vector_digest == direct_report.vector_digest
        assert shift_report.jagged_collapse_detected == direct_report.jagged_collapse_detected

    shift_outcomes = tuple(o for o in result.task_outcomes if o.domain == "shift_control_recovery")
    assert len(shift_outcomes) == len(shift_tasks)
    for outcome, shift_report in zip(shift_outcomes, result.rule_shift_reports, strict=True):
        assert outcome.passed is True
        assert outcome.observed_output["rule_shift_vector_digest"] == shift_report.vector_digest
        assert (
            outcome.observed_output["jagged_collapse_detected"]
            is shift_report.jagged_collapse_detected
        )

    # 5. Rejeição fail-closed de baseline sem proveniência de protocolo (dict opaco).
    with pytest.raises(AgiEvalProtocolError) as exc_unversioned:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest={"reasoning": 0.80, "planning": 0.82},  # type: ignore[arg-type]
            parity_boundary=boundary,
        )
    assert exc_unversioned.value.reason == "unversioned_human_baseline_reference"

    # 6. Rejeição fail-closed de domínio fora do catálogo canônico no VersionedHumanBaseline.
    out_of_catalog_scores = {
        **dict(DEFAULT_HUMAN_BASELINE_REFERENCE.scores),
        "rogue_uncataloged_domain": 0.90,
    }
    out_of_catalog_baseline = VersionedHumanBaseline(
        version="arkhe.f2.human-baseline.out-of-catalog.v1",
        collection_protocol="arkhe.f2.competent-human-panel.blind-n32.v1",
        scores=out_of_catalog_scores,
        sha256_digest=compute_human_baseline_digest(
            version="arkhe.f2.human-baseline.out-of-catalog.v1",
            collection_protocol="arkhe.f2.competent-human-panel.blind-n32.v1",
            scores=out_of_catalog_scores,
        ),
    )
    with pytest.raises(HumanParityRunnerError) as exc_out_of_catalog:
        runner.run_held_out_benchmark(
            tasks=tasks,
            baseline_manifest=out_of_catalog_baseline,
            parity_boundary=boundary,
        )
    assert exc_out_of_catalog.value.reason == "out_of_catalog_human_baseline_domain"

    # 7. Rejeição fail-closed de shift_control_recovery com regra estática (RuleShiftFrontierVector).
    static_shift_payload = dict(shift_tasks[0].prompt_payload)
    static_vec = dict(static_shift_payload["rule_shift_vector"])
    static_vec["perturbed_rule"] = static_vec["base_rule"]
    static_shift_payload["rule_shift_vector"] = static_vec
    static_shift_task = HeldOutDomainTask(
        task_id="heldout-shift-static-rule-999",
        domain="shift_control_recovery",
        split=EvalSplit.HELD_OUT,
        prompt_payload=static_shift_payload,
        expected_output=shift_tasks[0].expected_output,
        content_hash="c" * 64,
        seed_commitment="d" * 64,
    )
    tasks_with_static_shift = (static_shift_task,) + tuple(
        t for t in tasks if t.task_id != shift_tasks[0].task_id
    )
    with pytest.raises(ExperimentContractError) as exc_static_rule:
        runner.run_held_out_benchmark(
            tasks=tasks_with_static_shift,
            baseline_manifest=DEFAULT_HUMAN_BASELINE_REFERENCE,
            parity_boundary=boundary,
        )
    assert exc_static_rule.value.reason == "static_fixed_rule_rejected"

    # 8. Rejeição fail-closed de shift_control_recovery sem rule_shift_vector.
    missing_vec_payload = {
        k: v for k, v in shift_tasks[0].prompt_payload.items() if k != "rule_shift_vector"
    }
    missing_vec_task = HeldOutDomainTask(
        task_id="heldout-shift-missing-vec-998",
        domain="shift_control_recovery",
        split=EvalSplit.HELD_OUT,
        prompt_payload=missing_vec_payload,
        expected_output=shift_tasks[0].expected_output,
        content_hash="e" * 64,
        seed_commitment="f" * 64,
    )
    tasks_with_missing_vec = (missing_vec_task,) + tuple(
        t for t in tasks if t.task_id != shift_tasks[0].task_id
    )
    with pytest.raises(HumanParityRunnerError) as exc_missing_vec:
        runner.run_held_out_benchmark(
            tasks=tasks_with_missing_vec,
            baseline_manifest=DEFAULT_HUMAN_BASELINE_REFERENCE,
            parity_boundary=boundary,
        )
    assert exc_missing_vec.value.reason == "missing_rule_shift_frontier_vector"


def test_canonical_nfc_jcs_sha256_delegates_fail_closed_to_experiment_contract() -> None:
    """Consumidor F0.1: exige delegação fail-closed a `jcs_canonical_bytes` e paridade de `audit_digest`."""
    import hashlib

    import arkhe_runtime.human_parity_runner as runner_mod
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes

    assert not hasattr(runner_mod, "_normalize_nfc")
    assert not hasattr(runner_mod, "_write_jcs_value")

    for bad_payload, expected_reason in (
        ({"caf\u00e9": 1, "cafe\u0301": 2}, "jcs_nfc_key_collision"),
        ({123: "abc"}, "invalid_jcs_object_key"),
        ({"x": float("nan")}, "invalid_jcs_non_finite_number"),
    ):
        with pytest.raises(HumanParityRunnerError) as exc_info:
            runner_mod._canonical_nfc_jcs_sha256(bad_payload)  # type: ignore[arg-type]
        assert exc_info.value.reason == expected_reason
        assert exc_info.value.invariant == runner_mod.POL_G3_GATE_ID

    assessment = runner_mod.assess_human_skill_atrophy(
        task_domain="racioci\u0301nio_lo\u0301gico",
        cohort_size=28,
        exposure_window_days=45,
        baseline_unassisted_score=0.81,
        post_exposure_unassisted_score=0.825,
        ci_lower_bps=10,
        ci_upper_bps=290,
    )
    payload = assessment.to_evidence_dict()
    audit_digest = payload.pop("audit_digest")
    assert audit_digest == hashlib.sha256(jcs_canonical_bytes(payload)).hexdigest()
    assert assessment.verify_audit_digest() is True


def test_human_parity_runner_strict_sha256_rejects_newline_and_whitespace() -> None:
    """Fail-closed: `_require_sha256_hex` rejeita `\\n` e espaços nas bordas sem `.strip()` silencioso."""
    import arkhe_runtime.human_parity_runner as runner_mod

    assert not hasattr(runner_mod, "_SHA256_HEX_RE")

    valid_hex = "b" * 64
    assert runner_mod._require_sha256_hex(valid_hex, "content_hash") == valid_hex
    assert runner_mod._require_sha256_hex(valid_hex.upper(), "content_hash") == valid_hex

    for bad_hex in (
        f"{valid_hex}\n",
        f"\n{valid_hex}",
        f" {valid_hex}",
        f"{valid_hex} ",
        f" {valid_hex} ",
        f" {valid_hex}\n",
        f"{valid_hex[:32]} {valid_hex[32:]}",
        f"0x{valid_hex}",
    ):
        with pytest.raises(HumanParityRunnerError) as exc_info:
            runner_mod._require_sha256_hex(bad_hex, "content_hash")
        assert exc_info.value.reason == "invalid_content_hash_digest"
