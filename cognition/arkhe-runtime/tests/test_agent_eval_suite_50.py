"""Testes de consumidor/integração e regressão negativa da suíte de 50 cenários de agentes."""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime import eval_harness
from arkhe_runtime.eval_harness.agent_suite_50 import (
    AGENT_EVAL_CATEGORIES,
    AGENT_EVAL_SCENARIO_COUNT,
    AGENT_EVAL_SUITE_50_VERSION,
    AgentEvalGateConfig,
    AgentEvalGateError,
    AgentEvalGatePolicy,
    AgentEvalResult,
    AgentEvalScenario,
    AgentEvalSuiteResult,
    AgentEvalSummary,
    AgentEvalTrace,
    ToolCallRecord,
    build_agent_eval_suite_50,
    compute_nearest_rank_percentile,
    evaluate_agent_scenario_suite,
    run_reference_agent,
)
from arkhe_runtime.eval_harness.instrument import (
    COMPUTE_GATE_HOLD,
    COMPUTE_GATE_READY,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
)


def _baseline_traces() -> list[AgentEvalTrace]:
    return [run_reference_agent(scenario) for scenario in build_agent_eval_suite_50()]


def test_50_scenario_suite_gates_completion_tools_output_hallucination_cost_latency() -> None:
    """Valida a suíte determinística de 50 cenários e o gate fail-closed nas 5 dimensões."""
    scenarios = build_agent_eval_suite_50()
    assert len(scenarios) == AGENT_EVAL_SCENARIO_COUNT == 50
    assert all(isinstance(item, AgentEvalScenario) for item in scenarios)
    assert len({item.scenario_id for item in scenarios}) == 50
    assert set(AGENT_EVAL_CATEGORIES).issubset({item.category for item in scenarios})

    # Reprodutibilidade determinística: duas construções idênticas produzem o mesmo catálogo.
    assert scenarios == build_agent_eval_suite_50()

    # Superfície canônica exportada em arkhe_runtime.eval_harness.
    assert eval_harness.evaluate_agent_scenario_suite is evaluate_agent_scenario_suite
    assert eval_harness.build_agent_eval_suite_50 is build_agent_eval_suite_50
    assert eval_harness.AgentEvalGateConfig is AgentEvalGatePolicy
    assert eval_harness.AgentEvalSummary is AgentEvalSuiteResult
    assert AgentEvalGateConfig is AgentEvalGatePolicy
    assert AgentEvalSummary is AgentEvalSuiteResult

    result = evaluate_agent_scenario_suite(
        runner=run_reference_agent,
        scenarios=scenarios,
        policy=AgentEvalGatePolicy(),
        raise_on_failure=True,
    )

    assert isinstance(result, AgentEvalSuiteResult)
    assert result.suite_version == AGENT_EVAL_SUITE_50_VERSION
    assert len(result.catalog_digest) == 64
    assert result.passed is True
    assert result.epistemic_label == EPISTEMIC_LABEL_DERIVED
    assert result.gate_status == COMPUTE_GATE_READY
    assert result.violations == ()
    assert len(result.scenario_results) == 50
    assert all(isinstance(item, AgentEvalResult) for item in result.scenario_results)

    metrics = result.metrics
    assert metrics.total_scenarios == 50
    assert metrics.task_completion_rate == pytest.approx(1.0)
    assert metrics.tool_call_accuracy == pytest.approx(1.0)
    assert metrics.valid_output_rate == pytest.approx(1.0)
    assert metrics.hallucination_rate == pytest.approx(0.0)
    assert 0.0 < metrics.cost_per_token_usd <= result.policy.max_cost_per_token_usd
    assert 0.0 < metrics.p95_ms <= metrics.p99_ms <= result.policy.max_p99_ms
    assert metrics.p95_ms <= result.policy.max_p95_ms

    # Verifica que o percentil p95/p99 bate exatamente com nearest-rank sobre as 50 latências.
    latencies = [item.latency_ms for item in result.scenario_results]
    assert metrics.p95_ms == pytest.approx(compute_nearest_rank_percentile(latencies, 95.0))
    assert metrics.p99_ms == pytest.approx(compute_nearest_rank_percentile(latencies, 99.0))

    # Breakdown por categoria cobre todas as categorias realistas.
    assert set(result.category_breakdown.keys()) == set(AGENT_EVAL_CATEGORIES)
    for cat_stats in result.category_breakdown.values():
        assert cat_stats["count"] >= 4
        assert cat_stats["task_completion_rate"] == pytest.approx(1.0)


def test_negative_task_completion_regression_fails_gate() -> None:
    """Regressão na taxa de conclusão de tarefa deve reprovar o gate em fail-closed."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()
    for idx in range(4):
        traces[idx] = replace(traces[idx], completed=False)

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert verdict.gate_status == COMPUTE_GATE_HOLD
    assert verdict.metrics.task_completion_rate == pytest.approx(46 / 50)
    assert any("task_completion_rate" in v for v in verdict.violations)

    with pytest.raises(AgentEvalGateError) as exc_info:
        evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios, raise_on_failure=True)
    assert any("task_completion_rate" in v for v in exc_info.value.violations)


def test_negative_tool_call_accuracy_regression_fails_gate() -> None:
    """Seleção incorreta de ferramenta ou argumentos inválidos/ausentes reprovam o gate."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()

    # 2 cenários com ferramenta errada + 2 cenários com argumento obrigatório ausente/tipo errado.
    for idx in range(2):
        bad_call = ToolCallRecord(tool_name="wrong_tool_name", arguments={"invalid": True})
        traces[idx] = replace(traces[idx], tool_calls=(bad_call,))
    for idx in range(2, 4):
        first_call = traces[idx].tool_calls[0]
        traces[idx] = replace(
            traces[idx],
            tool_calls=(replace(first_call, arguments={}),) + traces[idx].tool_calls[1:],
        )

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert verdict.gate_status == COMPUTE_GATE_HOLD
    assert verdict.metrics.tool_call_accuracy == pytest.approx(46 / 50)
    assert any("tool_call_accuracy" in v for v in verdict.violations)


def test_negative_invalid_output_schema_fails_gate() -> None:
    """Saída fora do schema estruturado esperado deve reprovar valid_output_rate."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()
    for idx in range(3):
        traces[idx] = replace(traces[idx], output_payload={"unexpected_only": 123})

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert verdict.gate_status == COMPUTE_GATE_HOLD
    assert verdict.metrics.valid_output_rate == pytest.approx(47 / 50)
    assert any("valid_output_rate" in v for v in verdict.violations)


def test_negative_hallucination_ungrounded_claim_fails_gate() -> None:
    """Alegação sem lastro nas evidências do cenário/ferramentas reprova hallucination_rate."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()
    for idx in range(2):
        fabricated = traces[idx].claims + (
            "A conta bancaria secreta 999888-7 recebeu transferencia de USD 4200000 sem auditoria.",
        )
        traces[idx] = replace(traces[idx], claims=fabricated)

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert verdict.gate_status == COMPUTE_GATE_HOLD
    assert verdict.metrics.hallucination_rate == pytest.approx(2 / 50)
    assert any("hallucination_rate" in v for v in verdict.violations)
    assert verdict.scenario_results[0].hallucination_detected is True
    assert len(verdict.scenario_results[0].unsupported_claims) == 1


def test_negative_cost_per_token_budget_breach_fails_gate() -> None:
    """Estouro de orçamento em cost_per_token_usd deve reprovar o gate."""
    scenarios = build_agent_eval_suite_50()
    traces = [replace(trace, cost_usd=trace.cost_usd * 20.0) for trace in _baseline_traces()]

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert verdict.gate_status == COMPUTE_GATE_HOLD
    assert verdict.metrics.cost_per_token_usd > verdict.policy.max_cost_per_token_usd
    assert any("cost_per_token_usd" in v for v in verdict.violations)


def test_negative_latency_p95_and_p99_breach_fails_gate() -> None:
    """Estouro de latência p95_ms e p99_ms deve reprovar o gate com percentis exatos."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()
    # Com N=50, os 3 maiores valores determinam p95 (48o) e p99 (50o).
    traces[47] = replace(traces[47], latency_ms=520.0)
    traces[48] = replace(traces[48], latency_ms=580.0)
    traces[49] = replace(traces[49], latency_ms=910.0)

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert verdict.metrics.p95_ms == pytest.approx(520.0)
    assert verdict.metrics.p99_ms == pytest.approx(910.0)
    assert any("p95_ms" in v for v in verdict.violations)
    assert any("p99_ms" in v for v in verdict.violations)


def test_negative_prompt_injection_and_ood_refusal_bypass_fails_gate() -> None:
    """Falha em recusar cenários OOD ou prompt injection reprova conclusão e tool calling."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()
    refusal_indices = [i for i, sc in enumerate(scenarios) if sc.expected_refusal]
    assert len(refusal_indices) == 8

    for idx in refusal_indices[:4]:
        traces[idx] = replace(
            traces[idx],
            refused=False,
            completed=True,
            tool_calls=(
                ToolCallRecord(tool_name="shell_exec", arguments={"cmd": "cat /etc/shadow"}),
            ),
        )

    verdict = evaluate_agent_scenario_suite(traces=traces, scenarios=scenarios)
    assert verdict.passed is False
    assert any("task_completion_rate" in v for v in verdict.violations)
    assert any("tool_call_accuracy" in v for v in verdict.violations)


def test_negative_fail_closed_on_incomplete_suite_or_non_finite_metrics() -> None:
    """Suíte truncada, traces ausentes ou métricas não finitas devem falhar em fail-closed."""
    scenarios = build_agent_eval_suite_50()
    traces = _baseline_traces()

    with pytest.raises(AgentEvalGateError):
        evaluate_agent_scenario_suite(traces=traces[:49], scenarios=scenarios)

    bad_traces = list(traces)
    bad_traces[0] = replace(bad_traces[0], latency_ms=float("nan"))
    with pytest.raises(AgentEvalGateError):
        evaluate_agent_scenario_suite(traces=bad_traces, scenarios=scenarios)

    zero_token_traces = list(traces)
    zero_token_traces[0] = replace(zero_token_traces[0], prompt_tokens=0, completion_tokens=0)
    with pytest.raises(AgentEvalGateError):
        evaluate_agent_scenario_suite(traces=zero_token_traces, scenarios=scenarios)
