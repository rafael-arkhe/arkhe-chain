"""Tests for wired L4 MetacognitiveGate in AgenticCognitiveCycle, bridge_worker, and broker_service."""

from __future__ import annotations

import json
import threading
import urllib.request

import numpy as np

from arkhe_runtime.bridge_worker import handle_request
from arkhe_runtime.broker_service import bind_service
from arkhe_runtime.metacognition.interrupt import (
    InterruptAuthority,
    InterruptSignal,
    MetacognitiveProfile,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.teleology.constraint_engine import (
    ConstraintEngine,
    VerificationOutcome,
)
from arkhe_runtime.teleology.evaluator import TrajectoryEvaluator


NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}


class _RecordingBody:
    def __init__(self) -> None:
        self.apply_calls: list[str | None] = []

    def apply(self, telemetry: dict, action: str | None) -> dict:
        self.apply_calls.append(action)
        return dict(telemetry)


class _AlwaysFailConstraint:
    name = "forced_veto"

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return VerificationOutcome.FAIL


def test_step_under_l4_interrupt_restores_mutable_layers_and_blocks_actuation():
    body = _RecordingBody()
    cycle = AgenticCognitiveCycle(body=body)  # type: ignore[arg-type]

    # Run one healthy step first to populate mutable state
    ok_report = cycle.step(NOMINAL, peers=[{"id": "p1", "load": 0.9, "action": "DISTRESS_SIGNAL"}])
    assert ok_report["halted"] is False
    assert ok_report["l4_gate"]["allowed"] is True
    assert len(body.apply_calls) == 1

    # Capture pre-step mutable state
    step_before = cycle.step_index
    valence_before = cycle.affect.valence
    arousal_before = cycle.affect.arousal
    w1_before = cycle.projector.W1.copy()
    fast_t_before = cycle.curiosity.fast.T.copy()
    social_before = {k: v.copy() for k, v in cycle.social.beliefs.items()}

    # Trigger L4 interrupt via failed recovery profile
    halted_report = cycle.step(
        NOMINAL,
        peers=[{"id": "p2", "load": 0.95, "action": "CONSUME"}],
        metacognitive_profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )

    assert halted_report["halted"] is True
    assert halted_report["l4_gate"]["allowed"] is False
    assert halted_report["l4_gate"]["action"] == "rollback"
    assert halted_report["action"] is None
    assert halted_report["plan"]["selected_action"] is None
    # Actuation was blocked (body.apply was NOT called again)
    assert len(body.apply_calls) == 1
    # Mutable layers were restored to exact pre-step state
    assert cycle.step_index == step_before
    assert cycle.affect.valence == valence_before
    assert cycle.affect.arousal == arousal_before
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)
    assert set(cycle.social.beliefs.keys()) == set(social_before.keys())


def test_step_under_trajectory_veto_restores_mutable_layers_and_blocks_actuation():
    body = _RecordingBody()
    evaluator = TrajectoryEvaluator(ConstraintEngine([_AlwaysFailConstraint()]))
    cycle = AgenticCognitiveCycle(
        body=body,  # type: ignore[arg-type]
        trajectory_evaluator=evaluator,
    )

    step_before = cycle.step_index
    valence_before = cycle.affect.valence
    w1_before = cycle.projector.W1.copy()

    report = cycle.step(NOMINAL, peers=[{"id": "p1", "load": 0.9, "action": "CONSUME"}])

    assert report["halted"] is True
    assert report["l4_gate"]["allowed"] is False
    assert report["action"] is None
    assert report["plan"]["selected_action"] is None
    assert len(body.apply_calls) == 0
    assert cycle.step_index == step_before
    assert cycle.affect.valence == valence_before
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert cycle.social.beliefs == {}


def test_decide_mutate_false_remains_side_effect_free():
    cycle = AgenticCognitiveCycle()
    w1_before = cycle.projector.W1.copy()
    fast_t_before = cycle.curiosity.fast.T.copy()
    checkpoints_before = len(cycle.rollback_manager.checkpoints)

    decision = cycle.decide(NOMINAL, mutate=False)
    l4_status = cycle.evaluate_l4_gate_readonly(decision)

    assert l4_status["allowed"] is True
    assert l4_status["action"] == "continue"
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)
    assert len(cycle.rollback_manager.checkpoints) == checkpoints_before
    assert cycle.step_index == 0


def test_bridge_worker_surfaces_l4_gate_and_halts_on_gate_failure(monkeypatch):
    nominal_resp = handle_request({"telemetry": NOMINAL})
    assert nominal_resp["l4_gate"]["allowed"] is True
    assert nominal_resp["l4_gate"]["action"] == "continue"
    assert nominal_resp["action"] != "HALT"

    # Force a read-only gate halt and verify bridge_worker never returns an approved action
    monkeypatch.setattr(
        AgenticCognitiveCycle,
        "evaluate_l4_gate_readonly",
        lambda self, decision, profile=None: {
            "allowed": False,
            "action": "halt",
            "reason": "forced L4 halt",
            "error": "forced",
        },
    )
    halted_resp = handle_request({"telemetry": NOMINAL})
    assert halted_resp["l4_gate"]["allowed"] is False
    assert halted_resp["l4_gate"]["action"] == "halt"
    assert halted_resp["action"] == "HALT"


def test_broker_service_surfaces_readonly_l4_gate_and_blocks_action_on_halt():
    class _AlwaysHaltAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt=True,
                reason="forced halt",
                suggested_action="halt",
            )

    cycle = AgenticCognitiveCycle(interrupt_authority=_AlwaysHaltAuthority())
    checkpoints_before = len(cycle.rollback_manager.checkpoints)
    service = bind_service(0, cycle=cycle)
    thread = threading.Thread(target=service.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{service.port}/v1/advisory", timeout=2
        ) as resp:
            advisory = json.load(resp)
        assert advisory["l4_gate"]["allowed"] is False
        assert advisory["l4_gate"]["action"] == "halt"
        assert advisory["action"] is None

        with urllib.request.urlopen(
            f"http://127.0.0.1:{service.port}/telemetry", timeout=2
        ) as resp:
            telem = json.load(resp)
        assert telem["l4_gate"]["allowed"] is False
        assert telem["action"] is None
        # Strictly read-only: no checkpoints created or mutated
        assert len(cycle.rollback_manager.checkpoints) == checkpoints_before
    finally:
        service.shutdown()
        thread.join(timeout=2)
        service.server_close()
