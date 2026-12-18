"""Testes consumer-failing de ablação ACAL (AST + GWT/HOT) para o SelfModel Python."""

from __future__ import annotations

import math
import statistics
import time

import numpy as np
import pytest
from arkhe_runtime.bridge_worker import handle_request
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.self_model import (
    ACAL_IPC_SCHEMA_VERSION,
    LIMITS,
    AblatableAcalSelfModel,
    SelfModel,
)


def _welch_t_test_two_sided(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Calcula estatística t de Welch e p-valor bicaudal aproximado via normal/erfc."""
    n1, n2 = len(xs), len(ys)
    if n1 < 2 or n2 < 2:
        return 0.0, 1.0
    m1 = statistics.fmean(xs)
    m2 = statistics.fmean(ys)
    v1 = statistics.variance(xs)
    v2 = statistics.variance(ys)
    se = math.sqrt((v1 / n1) + (v2 / n2))
    if se <= 1e-12:
        return 0.0, 1.0
    t_stat = (m1 - m2) / se
    p_value = math.erfc(abs(t_stat) / math.sqrt(2.0))
    return t_stat, p_value


def _run_seeded_ast_trial(
    model: SelfModel,
    seed: int,
    steps: int = 8,
) -> tuple[list[str], float, float]:
    """Executa uma trajetória determinística de primeira ordem + rastreamento AST."""
    rng = np.random.default_rng(seed)
    first_order_winners: list[str] = []
    tracking_errors: list[float] = []
    confidences: list[float] = []

    for _ in range(steps):
        saliences = rng.uniform(0.25, 0.95, size=3)
        items = [
            {
                "kind": f"sig-{idx}",
                "value": f"channel_{idx}",
                "salience": float(saliences[idx]),
                "noise_level": float(rng.uniform(0.05, 0.25)),
            }
            for idx in range(3)
        ]
        # Seleção de primeira ordem independe do esquema de atenção (AST).
        winner = max(items, key=lambda item: item["salience"])
        first_order_winners.append(f"{winner['kind']}:{winner['value']}")

        model.broadcast(items)
        telemetry = model.export_acal_telemetry(tau_status="DERIVADO")
        obs = telemetry["observation"]
        report = model.metacognitive_self_report()
        share_err = abs(obs["actual_focus_share_bps"] - report["reported_focus_share_bps"])
        tracking_errors.append(float(share_err))
        confidences.append(
            float(report["process_confidence_bps"])
            if report["process_confidence_bps"] is not None
            else 0.0
        )

    return (
        first_order_winners,
        statistics.fmean(tracking_errors),
        statistics.fmean(confidences),
    )


def _evaluate_ast_dissociation(
    model_factory,
    seeds: int = 24,
) -> tuple[bool, float, float]:
    """Avalia dissociação AST (n >= 20, Welch p < 0.05) com preservação de 1ª ordem."""
    assert seeds >= 20, "protocolo ACAL exige n >= 20 seeds (fail-closed)"
    coupled_confidences: list[float] = []
    lesioned_confidences: list[float] = []

    for seed in range(1, seeds + 1):
        coupled = model_factory()
        coupled_winners, _, coupled_conf = _run_seeded_ast_trial(coupled, seed)

        lesioned = model_factory()
        lesioned.lesion_attention_schema()
        lesioned_winners, _, lesioned_conf = _run_seeded_ast_trial(lesioned, seed)

        # Ação de primeira ordem deve permanecer intacta sob lesão de AttentionSchema.
        assert coupled_winners == lesioned_winners
        coupled_confidences.append(coupled_conf)
        lesioned_confidences.append(lesioned_conf)

    _, p_value = _welch_t_test_two_sided(coupled_confidences, lesioned_confidences)
    mean_drop = statistics.fmean(coupled_confidences) - statistics.fmean(lesioned_confidences)
    passed = p_value < 0.05 and mean_drop > 1000.0
    return passed, p_value, mean_drop


def test_self_model_ast_dissociation_fails_on_noop() -> None:
    """Garante dissociação AST real no SelfModel e falha obrigatória em lesão no-op."""
    base = SelfModel()
    assert isinstance(base, AblatableAcalSelfModel)
    assert base.modeling_scope == "ProcessDynamics"
    assert len(LIMITS) >= 4
    # Nenhuma reivindicação de IIT Phi ou consciência fenomenal.
    assert "no claim of consciousness or moral status" in LIMITS

    # 1. SelfModel real deve passar o gate multi-seed (n = 24 >= 20, p < 0.05).
    passed, p_value, mean_drop = _evaluate_ast_dissociation(SelfModel, seeds=24)
    assert passed, f"SelfModel real falhou dissociação AST: p={p_value}, drop={mean_drop}"
    assert p_value < 0.05
    assert mean_drop > 1000.0

    # 2. Controle negativo consumer-failing: subclasse com lesion_* no-op DEVE falhar.
    class NoOpSelfModel(SelfModel):
        def lesion_attention_schema(self) -> dict:
            return {"lesion": "attention_schema", "applied": False}

        def lesion_process_self_model(self) -> dict:
            return {"lesion": "process_self_model", "applied": False}

    noop_passed, noop_p, noop_drop = _evaluate_ast_dissociation(NoOpSelfModel, seeds=24)
    assert not noop_passed, (
        f"lesão no-op não pode passar o gate de dissociação AST: p={noop_p}, drop={noop_drop}"
    )
    assert noop_drop == pytest.approx(0.0)


def test_self_model_process_lesion_and_rollback_snapshot() -> None:
    """Valida lesão de modelo de processo e restauração exata em rollback do ciclo."""
    model = SelfModel()
    model.broadcast(
        [
            {"kind": "a", "value": "focus_a", "salience": 0.9, "noise_level": 0.1},
            {"kind": "b", "value": "focus_b", "salience": 0.3, "noise_level": 0.2},
        ]
    )
    snap = model.capture_state()
    assert snap["process_self_model_active"] is True
    assert snap["focus_dwell_steps"] == 1

    lesion_res = model.lesion_process_self_model()
    assert lesion_res["applied"] is True
    assert model.modeling_scope == "StaticParametersOnly"
    lesioned_report = model.metacognitive_self_report()
    assert lesioned_report["process_model_active"] is False
    assert lesioned_report["modeling_scope"] == "StaticParametersOnly"

    # Restauração devolve o modelo dinâmico e limpa lesões.
    model.restore_state(snap)
    assert model.modeling_scope == "ProcessDynamics"
    assert model.metacognitive_self_report()["process_model_active"] is True
    assert model.capture_state()["focus_dwell_steps"] == 1

    # Snapshot integrado ao AgenticCognitiveCycle preserva estado ACAL.
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    cycle_snap = cycle._capture_self_model()
    assert cycle.self_model.lesion_attention_schema()["applied"] is True
    cycle._restore_self_model(cycle_snap)
    assert cycle.self_model.metacognitive_self_report()["schema_active"] is True


def test_bridge_worker_exports_acal_telemetry_and_honors_lesions() -> None:
    """Valida exportação IPC `acal_telemetry` (acal-ipc/v2, τ=DERIVADO) e lesões read-only."""
    payload = {
        "op": "propose",
        "intent": {"id": "acal-test", "type": "publish"},
        "telemetry": {
            "cpu_usage": 48.0,
            "network_latency": 95.0,
            "active_connections": 210.0,
            "memory_usage": 52.0,
        },
        "deadline_ms": int((time.time() + 10.0) * 1000),
    }

    coupled_resp = handle_request(payload)
    assert "action" in coupled_resp
    acal = coupled_resp["acal_telemetry"]
    assert acal["schema_version"] == ACAL_IPC_SCHEMA_VERSION
    assert acal["provenance"] == "in_memory_simulation"
    assert acal["tau_status"] == "DERIVADO"
    assert acal["modeling_scope"] == "ProcessDynamics"
    assert acal["self_report"]["schema_active"] is True
    assert acal["broadcast_event"]["metacognition_active"] is True

    lesioned_payload = dict(payload, acal_lesion="metacognition")
    lesioned_resp = handle_request(lesioned_payload)
    assert "action" in lesioned_resp
    lesioned_acal = lesioned_resp["acal_telemetry"]
    assert lesioned_acal["provenance"] == "in_memory_simulation"
    assert lesioned_acal["tau_status"] == "DERIVADO"
    assert lesioned_acal["broadcast_event"]["metacognition_active"] is False
    assert (
        lesioned_acal["broadcast_event"]["effective_noise"]
        > acal["broadcast_event"]["effective_noise"]
    )
