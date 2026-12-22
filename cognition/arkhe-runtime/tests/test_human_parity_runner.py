"""Testes de consumidor e integração do `HumanParityBenchmarkRunner` `held_out` (`[Patchwork D2]`).

Valida a execução empírica do agente real do runtime em 4 domínios heterogêneos
(`logical_reasoning`, `htn_compositional_planning`, `shift_control_recovery`,
`elementary_counting`), o confronto contra o `HumanBaselineManifest` imutável,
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
)
from arkhe_runtime.human_parity_runner import (
    REQUIRED_HELD_OUT_DOMAINS,
    DeterministicHumanParityRunner,
    HeldOutDomainTask,
    HumanBaselineEntry,
    HumanBaselineManifest,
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
    assert result.manifest_id == manifest.manifest_id
    assert result.manifest_digest == manifest.manifest_digest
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

    # 3. Scorecard Patchwork AGI v2.0 promove D2 para nível 2 ancorado neste teste executável.
    repo_root = Path(__file__).resolve().parents[3]
    scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    assert scorecard.items["D2"].level == 2
    assert any(
        ref.test_name == "test_human_parity_runner_evaluates_real_agent_and_blocks_jagged_frontier"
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

    # 1. Imutabilidade de HumanBaselineManifest.entries e rejeição de manifesto incompleto.
    with pytest.raises(TypeError):
        manifest.entries["logical_reasoning"] = HumanBaselineEntry(  # type: ignore[index]
            domain="logical_reasoning",
            human_score=0.10,
            sample_size=1,
            source_version="tampered",
        )

    with pytest.raises(HumanParityRunnerError) as exc_incomplete_manifest:
        HumanBaselineManifest(
            manifest_id="incomplete-manifest",
            version="1.0.0",
            entries={"logical_reasoning": manifest.entries["logical_reasoning"]},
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
