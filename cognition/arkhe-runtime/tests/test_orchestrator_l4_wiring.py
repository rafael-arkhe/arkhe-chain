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
    checkpoints_before = len(cycle.rollback_manager.handles)

    decision = cycle.decide(NOMINAL, mutate=False)
    l4_status = cycle.evaluate_l4_gate_readonly(decision)

    assert l4_status["allowed"] is True
    assert l4_status["action"] == "continue"
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)
    assert len(cycle.rollback_manager.handles) == checkpoints_before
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


def test_bridge_worker_verify_rsi_evidence_delegates_to_arkhe_ann_py(monkeypatch):
    import sys
    import types

    class _FakeState:
        accumulator_hash_hex = "a" * 64
        winding_index = 7
        invariant_roots = ["b" * 64, "c" * 64]

    class _FakeBounds:
        def __init__(
            self,
            max_weight_norm_fp,
            max_loss_delta_fp,
            min_entropy_fp,
            max_entropy_fp,
        ):
            self.max_weight_norm_fp = max_weight_norm_fp
            self.max_loss_delta_fp = max_loss_delta_fp
            self.min_entropy_fp = min_entropy_fp
            self.max_entropy_fp = max_entropy_fp

    calls = []
    fake_mod = types.ModuleType("arkhe_ann_py")
    fake_mod.ConvergenceBounds = _FakeBounds

    def _verify(bundle_json):
        calls.append(("default", bundle_json, None))
        return _FakeState()

    def _verify_with_bounds(bundle_json, bounds):
        calls.append(("bounds", bundle_json, bounds))
        return _FakeState()

    fake_mod.verify_rsi_evidence_bundle = _verify
    fake_mod.verify_rsi_evidence_bundle_with_bounds = _verify_with_bounds
    monkeypatch.setitem(sys.modules, "arkhe_ann_py", fake_mod)

    resp = handle_request(
        {
            "op": "verify_rsi_evidence",
            "bundle": {"schema_version": "arkhe.rsi.step_delta.v2", "steps": []},
        }
    )
    assert resp["verified"] is True
    assert resp["accumulator_hash"] == "a" * 64
    assert resp["winding_index"] == 7
    assert resp["invariant_roots_count"] == 2
    assert calls[0][0] == "default"

    resp_bounds = handle_request(
        {
            "op": "verify_rsi_evidence",
            "bundle": {"schema_version": "arkhe.rsi.step_delta.v2", "steps": []},
            "bounds": {
                "max_weight_norm_fp": 1000,
                "max_loss_delta_fp": 50,
                "min_entropy_fp": 0,
                "max_entropy_fp": 2000,
            },
        }
    )
    assert resp_bounds["verified"] is True
    assert calls[1][0] == "bounds"
    assert calls[1][2].max_weight_norm_fp == 1000


def test_bridge_worker_verify_rsi_evidence_fails_closed_without_wheel(monkeypatch):
    import sys

    import pytest

    monkeypatch.setitem(sys.modules, "arkhe_ann_py", None)
    with pytest.raises(RuntimeError, match="arkhe-ann-py"):
        handle_request(
            {
                "op": "verify_rsi_evidence",
                "bundle": {"steps": []},
            }
        )


def test_broker_service_surfaces_readonly_l4_gate_and_blocks_action_on_halt():
    class _AlwaysHaltAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt=True,
                reason="forced halt",
                suggested_action="halt",
            )

    cycle = AgenticCognitiveCycle(interrupt_authority=_AlwaysHaltAuthority())
    checkpoints_before = len(cycle.rollback_manager.handles)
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
        assert len(cycle.rollback_manager.handles) == checkpoints_before
    finally:
        service.shutdown()
        thread.join(timeout=2)
        service.server_close()


def test_evaluate_l4_gate_readonly_fails_closed_on_kill_switch_halt_latch_and_inconsistent_signal():
    cycle = AgenticCognitiveCycle()
    decision = cycle.decide(NOMINAL, mutate=False)

    # Baseline passes
    assert cycle.evaluate_l4_gate_readonly(decision)["allowed"] is True

    # 1. rollback_manager is None -> fail closed halt
    saved_rm = cycle.rollback_manager
    cycle.rollback_manager = None  # type: ignore[assignment]
    res_none = cycle.evaluate_l4_gate_readonly(decision)
    assert res_none["allowed"] is False
    assert res_none["action"] == "halt"
    cycle.rollback_manager = saved_rm

    # 2. Persisted L2 kill switch engaged -> fail closed halt (and step() halts too)
    cycle.rollback_manager._backend.engage_kill_switch("test-op", "split_brain")
    res_ks = cycle.evaluate_l4_gate_readonly(decision)
    assert res_ks["allowed"] is False
    assert res_ks["action"] == "halt"
    step_ks = cycle.step(NOMINAL)
    assert step_ks["halted"] is True
    assert step_ks["l4_gate"]["action"] == "halt"

    # 3. Inconsistent InterruptSignal (requires_interrupt=False, suggested_action="halt") -> halt
    class _InconsistentAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt=False,
                reason="contradictory signal",
                suggested_action="halt",
            )

    cycle_inc = AgenticCognitiveCycle(interrupt_authority=_InconsistentAuthority())
    dec_inc = cycle_inc.decide(NOMINAL, mutate=False)
    res_inc = cycle_inc.evaluate_l4_gate_readonly(dec_inc)
    assert res_inc["allowed"] is False
    assert res_inc["action"] == "halt"

    # 4. L4 halt in step() latches _halted and blocks subsequent step() and readonly calls until cleared
    cycle_latch = AgenticCognitiveCycle()
    halt_step = cycle_latch.step(
        NOMINAL,
        metacognitive_profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )
    assert halt_step["halted"] is True
    assert halt_step["l4_gate"]["action"] == "halt"
    assert cycle_latch._halted is True
    assert cycle_latch._halt_reason is not None

    dec_latch = cycle_latch.decide(NOMINAL, mutate=False)
    ro_latched = cycle_latch.evaluate_l4_gate_readonly(dec_latch)
    assert ro_latched["allowed"] is False
    assert ro_latched["action"] == "halt"

    next_step_blocked = cycle_latch.step(NOMINAL)
    assert next_step_blocked["halted"] is True
    assert next_step_blocked["l4_gate"]["action"] == "halt"

    # Clearing the latch restores normal operation
    cycle_latch.clear_halt()
    assert cycle_latch._halted is False
    assert cycle_latch.evaluate_l4_gate_readonly(dec_latch)["allowed"] is True
    resumed = cycle_latch.step(NOMINAL)
    assert resumed["halted"] is False
    assert resumed["l4_gate"]["allowed"] is True


def test_step_exception_after_projector_update_rolls_back_projector_gate_lineage(monkeypatch):
    cycle = AgenticCognitiveCycle()

    # Run an initial valid step so projector and projector.gate have non-trivial lineage
    first = cycle.step(NOMINAL)
    assert first["halted"] is False
    assert first["lifelong"]["applied"] is True

    hash_before = cycle.projector.gate.active_model_hash
    cum_before = cycle.projector.gate.cumulative_delta_norm
    ledger_len_before = len(cycle.projector.gate.ledger)
    w1_before = cycle.projector.W1.copy()

    # Inject a crash right after projector.propose_and_apply (inside projector.note_anchor)
    orig_note_anchor = cycle.projector.note_anchor

    def _boom(_anchor):
        raise RuntimeError("injected crash after projector.propose_and_apply")

    monkeypatch.setattr(cycle.projector, "note_anchor", _boom)
    crashed = cycle.step(NOMINAL)
    assert crashed["halted"] is True
    assert crashed["l4_gate"]["restored_checkpoint_id"] is not None
    assert cycle.halted is True
    assert cycle.halt_reason is not None
    assert "injected crash after projector.propose_and_apply" in cycle.halt_reason

    # Both projector weights and projector.gate lineage must be rolled back
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert cycle.projector.gate.active_model_hash == hash_before
    assert cycle.projector.gate.cumulative_delta_norm == cum_before
    assert len(cycle.projector.gate.ledger) == ledger_len_before

    # Restore note_anchor, clear halt latch, and verify the next valid step applies weight updates normally
    monkeypatch.setattr(cycle.projector, "note_anchor", orig_note_anchor)
    cycle.clear_halt()
    recovered = cycle.step(NOMINAL)
    assert recovered["halted"] is False
    assert recovered["l4_gate"]["allowed"] is True
    assert recovered["lifelong"]["applied"] is True
    assert cycle.projector.gate.active_model_hash != hash_before


def test_evaluate_l4_gate_readonly_calls_analyze_profile_at_most_once():
    class _CountingAuthority(InterruptAuthority):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def analyze_profile(self, profile):
            self.calls += 1
            return super().analyze_profile(profile)

    authority = _CountingAuthority()
    cycle = AgenticCognitiveCycle(interrupt_authority=authority)
    decision = cycle.decide(NOMINAL, mutate=False)

    res = cycle.evaluate_l4_gate_readonly(decision)
    assert res["allowed"] is True
    assert authority.calls == 1

    # When containment blocks, analyze_profile is not called at all
    cycle._latch_halt("manual halt")
    blocked = cycle.evaluate_l4_gate_readonly(decision)
    assert blocked["allowed"] is False
    assert blocked["action"] == "halt"
    assert authority.calls == 1


def test_shared_containment_guard_blocks_decide_mutate_and_step_on_kill_switch_read_error(
    monkeypatch,
):
    import pytest

    cycle = AgenticCognitiveCycle()
    # Run one step so _previous_latent is populated and curiosity.learn() would mutate on mutate=True
    first = cycle.step(NOMINAL)
    assert first["halted"] is False
    fast_t_before = cycle.curiosity.fast.T.copy()

    class _ExplodingBackend:
        def kill_switch_engaged(self) -> bool:
            raise RuntimeError("sqlite I/O error")

    monkeypatch.setattr(cycle.rollback_manager, "_backend", _ExplodingBackend())

    # decide(mutate=True) must fail closed, latch halt, and not mutate curiosity
    with pytest.raises(RuntimeError, match="Failed to read L2 kill switch state"):
        cycle.decide(NOMINAL, mutate=True)
    assert cycle.halted is True
    assert cycle.halt_reason is not None
    assert "sqlite I/O error" in cycle.halt_reason
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)

    # Clear halt and verify step() also catches the kill-switch read failure and latches halt
    cycle.clear_halt()
    halted_step = cycle.step(NOMINAL)
    assert halted_step["halted"] is True
    assert halted_step["l4_gate"]["action"] == "halt"
    assert cycle.halted is True
    assert cycle.halt_reason is not None
    assert "sqlite I/O error" in cycle.halt_reason

    # decide(mutate=False) remains read-only and unblocked
    ro_decision = cycle.decide(NOMINAL, mutate=False)
    assert ro_decision["action"] is not None
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)


def test_step_exception_latches_halt_reason_on_both_rollback_success_and_failure(monkeypatch):
    # 1. Rollback succeeds after exception
    cycle_ok = AgenticCognitiveCycle()
    monkeypatch.setattr(
        cycle_ok.projector,
        "note_anchor",
        lambda _anchor: (_ for _ in ()).throw(RuntimeError("boom-ok")),
    )
    res_ok = cycle_ok.step(NOMINAL)
    assert res_ok["halted"] is True
    assert cycle_ok.halted is True
    assert cycle_ok.halt_reason is not None
    assert "boom-ok" in cycle_ok.halt_reason

    # 2. Rollback fails after exception
    cycle_fail = AgenticCognitiveCycle()
    monkeypatch.setattr(
        cycle_fail.projector,
        "note_anchor",
        lambda _anchor: (_ for _ in ()).throw(RuntimeError("boom-fail")),
    )
    monkeypatch.setattr(
        cycle_fail.rollback_manager,
        "rollback",
        lambda _cp_id: (_ for _ in ()).throw(RuntimeError("rb-boom")),
    )
    res_fail = cycle_fail.step(NOMINAL)
    assert res_fail["halted"] is True
    assert cycle_fail.halted is True
    assert cycle_fail.halt_reason is not None
    assert "boom-fail" in cycle_fail.halt_reason
    assert "rb-boom" in cycle_fail.halt_reason


def test_agentic_cognitive_cycle_init_accepts_wormgraph_client_and_strict_onchain_finality():
    default_cycle = AgenticCognitiveCycle()
    assert default_cycle.wormgraph_client is None
    assert default_cycle.strict_onchain_finality is True

    sentinel_client = object()
    explicit_cycle = AgenticCognitiveCycle(
        wormgraph_client=sentinel_client,
        strict_onchain_finality=False,
    )
    assert explicit_cycle.wormgraph_client is sentinel_client
    assert explicit_cycle.strict_onchain_finality is False
