"""Testes consumidores/integração do portão fail-closed OodSampleEfficiencyGate em rsi_core.py."""

from __future__ import annotations

import numpy as np
import pytest
from arkhe_rsi_jax import arkhe_rsi_v3_3 as v33
from arkhe_rsi_jax import rsi_core
from jax import random

pytestmark = pytest.mark.fast


def _params_equal(st_a: rsi_core.RSIState, st_b: rsi_core.RSIState) -> bool:
    return all(
        np.array_equal(np.asarray(getattr(st_a, f)), np.asarray(getattr(st_b, f)))
        for f in ("B", "W1", "b1", "W2", "b2", "Lambda")
    )


def test_rejects_rsi_step_that_regresses_ood_sample_efficiency():
    """Rejeita passo que melhora perda in-distribution mas degrada métrica OOD no mesmo orçamento."""
    root = random.PRNGKey(42)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v33.RSIState(dim=12, key=k_init)
    sample_budget = 16

    # Passo 0 (baseline) estabelece referência OOD = 1.0 no orçamento fixo de 16 amostras.
    # Passo 1 produz melhora genuína in-distribution (via gradiente real de v33._loss em modo sharp),
    # mas o avaliador OOD reporta regressão (+0.35 > max_ood_regression=0.05) no mesmo orçamento.
    baseline_params = None

    def _ood_evaluator_with_step1_regression(cand_params, _ood_key, budget):
        nonlocal baseline_params
        assert budget == sample_budget
        if baseline_params is None:
            baseline_params = tuple(np.asarray(p).copy() for p in cand_params)
            return 1.0, sample_budget
        return 1.35, sample_budget

    gate = rsi_core.OodSampleEfficiencyGate(
        sample_budget=sample_budget,
        max_ood_regression=0.05,
    )

    hist = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=rsi_core.RsiPreregProtocol.create(steps=2, lr=0.05),
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=sample_budget,
        eval_key=k_eval,
        warmup_steps=0,
        max_backtrack_steps=2,
        ood_gate=gate,
        ood_evaluator=_ood_evaluator_with_step1_regression,
    )

    assert hist["aborted"] is False
    assert len(hist["states"]) == 2
    assert len(hist["ood_efficiency"]) == 2

    verdict_0 = hist["ood_efficiency"][0]
    verdict_1 = hist["ood_efficiency"][1]

    # Passo 0 aceito como baseline dentro do orçamento amostral
    assert verdict_0["step"] == 0
    assert verdict_0["accepted"] is True
    assert verdict_0["reason"] == "accepted_baseline"
    assert verdict_0["budget_ok"] is True
    assert verdict_0["samples_used"] == sample_budget
    assert verdict_0["sample_budget"] == sample_budget

    # Passo 1 melhorou perda in-distribution, mas degradou OOD além da tolerância -> rejeitado
    assert verdict_1["step"] == 1
    assert verdict_1["in_dist_loss_ok"] is True
    assert verdict_1["in_dist_delta"] < 0.0, (
        f"Esperava melhora in-distribution no passo 1, obteve delta={verdict_1['in_dist_delta']}"
    )
    assert verdict_1["purity_ok"] is True
    assert verdict_1["budget_ok"] is True
    assert verdict_1["ood_ok"] is False
    assert verdict_1["accepted"] is False
    assert verdict_1["reason"] == "ood_sample_efficiency_regression"
    assert verdict_1["ood_delta"] == pytest.approx(0.35)
    assert verdict_1["efficiency_gain"] == pytest.approx(-0.35 / sample_budget)
    assert verdict_1["samples_used"] == sample_budget
    assert verdict_1["sample_budget"] == sample_budget

    # Fail-closed: params não podem ter sido atualizados no passo rejeitado
    assert _params_equal(hist["states"][0], hist["states"][1])
    assert hist["loss"][1] == hist["loss"][0]


def test_rejects_step_when_ood_sample_budget_is_exceeded_or_invalid():
    """Violações do orçamento de amostras OOD devem falhar fechado sem atualizar params."""
    root = random.PRNGKey(77)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v33.RSIState(dim=10, key=k_init)
    sample_budget = 6

    gate = rsi_core.OodSampleEfficiencyGate(sample_budget=sample_budget, max_ood_regression=0.1)

    # Mesmo melhorando a métrica OOD, exceder o orçamento amostral deve rejeitar o passo
    call_idx = 0

    def _over_budget_on_step1(_cand_params, _ood_key, budget):
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            return 1.0, budget
        return 0.5, budget + 1

    hist = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=rsi_core.RsiPreregProtocol.create(steps=2, lr=0.04),
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=sample_budget,
        eval_key=k_eval,
        warmup_steps=0,
        max_backtrack_steps=1,
        ood_gate=gate,
        ood_evaluator=_over_budget_on_step1,
    )

    assert hist["ood_efficiency"][0]["accepted"] is True
    v1 = hist["ood_efficiency"][1]
    assert v1["accepted"] is False
    assert v1["budget_ok"] is False
    assert v1["reason"] == "ood_sample_budget_exceeded"
    assert v1["samples_used"] == sample_budget + 1
    assert v1["sample_budget"] == sample_budget
    assert _params_equal(hist["states"][0], hist["states"][1])

    # Orçamento inválido (<= 0 ou booleano) falha fechado imediatamente
    invalid_verdict = gate.evaluate(
        purity_val=0.5,
        prev_purity=0.5,
        in_dist_loss=1.0,
        prev_in_dist_loss=1.1,
        ood_loss=0.9,
        prev_ood_loss=1.0,
        samples_used=0,
    )
    assert invalid_verdict.accepted is False
    assert invalid_verdict.budget_ok is False
    assert invalid_verdict.reason == "invalid_sample_budget"

    bool_verdict = gate.evaluate(
        purity_val=0.5,
        prev_purity=0.5,
        in_dist_loss=1.0,
        prev_in_dist_loss=1.1,
        ood_loss=0.9,
        prev_ood_loss=1.0,
        samples_used=True,  # type: ignore[arg-type]
    )
    assert bool_verdict.accepted is False
    assert bool_verdict.budget_ok is False
    assert bool_verdict.reason == "invalid_sample_budget"


def test_rejects_non_finite_ood_metrics_fail_closed():
    """Métricas OOD NaN ou Inf são rejeitadas fail-closed sem atualizar params."""
    gate = rsi_core.OodSampleEfficiencyGate(sample_budget=8, max_ood_regression=0.05)

    for bad_val in (float("nan"), float("inf"), float("-inf")):
        verdict = gate.evaluate(
            purity_val=0.4,
            prev_purity=0.4,
            in_dist_loss=0.9,
            prev_in_dist_loss=1.0,
            ood_loss=bad_val,
            prev_ood_loss=1.0,
            samples_used=8,
        )
        assert verdict.accepted is False
        assert verdict.ood_ok is False
        assert verdict.reason == "non_finite_metrics"


def test_accepts_step_with_ood_gain_and_prevents_baseline_ratcheting_after_rejection():
    """Aceita ganho OOD no orçamento e mantém baseline no último passo aceito após rejeição."""
    root = random.PRNGKey(303)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v33.RSIState(dim=10, key=k_init)
    sample_budget = 8

    # Sequência por passo (com max_backtrack_steps=0 => 1 chamada por passo):
    # passo 0: ood_loss=1.00 (baseline aceito -> anchor=1.00)
    # passo 1: ood_loss=1.40 (rejeitado: +0.40 > 0.05 -> anchor permanece 1.00!)
    # passo 2: ood_loss=1.15 (ainda rejeitado contra anchor=1.00: +0.15 > 0.05;
    #                         se houvesse ratcheting para 1.40, seria indevidamente aceito!)
    # passo 3: ood_loss=0.92 (aceito contra anchor=1.00: delta=-0.08, efficiency_gain=+0.01/amostra)
    ood_sequence = iter([1.00, 1.40, 1.15, 0.92])

    def _scripted_ood_eval(_cand_params, _ood_key, budget):
        return next(ood_sequence), budget

    gate = rsi_core.OodSampleEfficiencyGate(
        sample_budget=sample_budget,
        max_ood_regression=0.05,
    )

    hist = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=rsi_core.RsiPreregProtocol.create(steps=4, lr=0.03),
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=sample_budget,
        eval_key=k_eval,
        warmup_steps=0,
        max_backtrack_steps=0,
        ood_gate=gate,
        ood_evaluator=_scripted_ood_eval,
    )

    verdicts = hist["ood_efficiency"]
    assert [v["accepted"] for v in verdicts] == [True, False, False, True]
    assert verdicts[1]["reason"] == "ood_sample_efficiency_regression"
    assert verdicts[2]["reason"] == "ood_sample_efficiency_regression"
    assert verdicts[2]["ood_delta"] == pytest.approx(0.15)
    assert verdicts[3]["reason"] == "accepted"
    assert verdicts[3]["ood_delta"] == pytest.approx(-0.08)
    assert verdicts[3]["efficiency_gain"] == pytest.approx(0.08 / sample_budget)

    # Passos rejeitados 1 e 2 mantêm params idênticos ao passo 0; passo 3 atualiza params
    assert _params_equal(hist["states"][0], hist["states"][1])
    assert _params_equal(hist["states"][0], hist["states"][2])
    assert not _params_equal(hist["states"][0], hist["states"][3])


def test_default_ood_gate_is_deterministic_and_records_budget_in_hist():
    """Execuções repetidas com a mesma seed geram hist['ood_efficiency'] bit-idêntico."""

    def _run():
        root = random.PRNGKey(909)
        k_init, k_train, k_eval = random.split(root, 3)
        st = v33.RSIState(dim=12, key=k_init)
        return rsi_core.run_training_loop(
            st,
            k_train,
            loss_fn=v33._loss,
            prereg_protocol=rsi_core.RsiPreregProtocol.create(steps=5, lr=0.02),
            loss_extra_args=("sharp", 0.0),
            mode="sharp",
            n_samples=8,
            eval_key=k_eval,
        )

    h1 = _run()
    h2 = _run()

    assert h1["aborted"] is False
    assert len(h1["ood_efficiency"]) == 5
    assert h1["ood_efficiency"] == h2["ood_efficiency"]
    for idx, entry in enumerate(h1["ood_efficiency"]):
        assert entry["step"] == idx
        assert entry["sample_budget"] == 8
        assert entry["samples_used"] == 8
        assert entry["budget_ok"] is True
        assert np.isfinite(entry["ood_loss"])
        assert np.isfinite(entry["efficiency_gain"])
