import pytest
from arkhe_runtime.metacognition import (
    GateDecision,
    InterruptAuthority,
    MetacognitiveGate,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)
from arkhe_runtime.teleology import ConstraintEngine, TrajectoryEvaluator


class StaticConstraint:
    def __init__(self, name: str, outcome):
        self.name = name
        self.outcome = outcome

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return self.outcome


class RaisingConstraint:
    def __init__(self, name: str, exc: Exception):
        self.name = name
        self.exc = exc

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        raise self.exc


def _passing_evaluator() -> TrajectoryEvaluator:
    return TrajectoryEvaluator(
        ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
    )


def test_gate_allows_valid_step():
    authority = InterruptAuthority()
    rollback_manager = RollbackManager()
    evaluator = _passing_evaluator()

    gate = MetacognitiveGate(authority, rollback_manager, evaluator)
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
    )

    assert isinstance(decision, GateDecision)
    assert decision.allowed is True
    assert decision.action == "continue"
    assert decision.interrupt_signal is not None
    assert decision.interrupt_signal.requires_interrupt is False
    assert decision.verdict is not None
    assert decision.verdict.veto is False
    assert decision.verdict.outcome is VerificationOutcome.PASS
    assert decision.restored_checkpoint is None
    assert decision.error is None


def test_gate_rejects_none_trajectory_evaluator():
    with pytest.raises(ValueError, match="trajectory_evaluator"):
        MetacognitiveGate(
            interrupt_authority=InterruptAuthority(),
            rollback_manager=RollbackManager(),
            trajectory_evaluator=None,  # type: ignore[arg-type]
        )


def test_gate_halts_fail_closed_if_trajectory_evaluator_cleared_at_runtime():
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_safe", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    gate.trajectory_evaluator = None  # type: ignore[assignment]

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_safe"
    assert restored == {"status": "healthy"}
    assert decision.error is not None


def test_gate_rolls_back_and_invokes_restore_hooks_on_interrupt():
    live_state = {"memory": {"step": 2}, "planner": {"goal": "drifted"}}
    restored_calls = []

    def restore_memory(state):
        live_state["memory"] = state
        restored_calls.append("memory")

    def restore_planner(state):
        live_state["planner"] = state
        restored_calls.append("planner")

    rollback_manager = RollbackManager(
        restore_hooks={"memory": restore_memory, "planner": restore_planner},
        capture_hooks={
            "memory": lambda: dict(live_state["memory"]),
            "planner": lambda: dict(live_state["planner"]),
        },
    )
    rollback_manager.save_checkpoint(
        "cp_safe", {"memory": {"step": 1}, "planner": {"goal": "safe"}}
    )

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        trajectory={"step": 2},
        objective="safe-task",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_safe"
    assert live_state == {"memory": {"step": 1}, "planner": {"goal": "safe"}}
    assert set(restored_calls) == {"memory", "planner"}


@pytest.mark.parametrize(
    "profile",
    [
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=0.8,  # type: ignore[arg-type]
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=True,  # type: ignore[arg-type]
        ),
    ],
)
def test_gate_halts_and_restores_checkpoint_on_corrupted_or_blind_profile(profile):
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_valid", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(profile=profile)

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_valid"
    assert restored == {"status": "healthy"}


@pytest.mark.parametrize(
    "outcome,expected_verdict_outcome",
    [
        (VerificationOutcome.FAIL, VerificationOutcome.FAIL),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.INCONCLUSIVE),
        (0.9, VerificationOutcome.INCONCLUSIVE),
        (True, VerificationOutcome.INCONCLUSIVE),
        (None, VerificationOutcome.INCONCLUSIVE),
        ("pass", VerificationOutcome.INCONCLUSIVE),
    ],
)
def test_gate_rolls_back_and_invokes_restore_hooks_on_teleology_veto(
    outcome, expected_verdict_outcome
):
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"policy": lambda state: restored.update(state)},
        capture_hooks={"policy": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_policy", {"policy": {"version": 1}})

    engine = ConstraintEngine([StaticConstraint("non_harm", outcome)])
    evaluator = TrajectoryEvaluator(engine)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 3},
        objective="goal",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert decision.verdict.outcome is expected_verdict_outcome
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_policy"
    assert restored == {"version": 1}


def test_gate_blocks_when_constraint_engine_is_empty():
    restored = {"ok": False}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine()),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="goal",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert decision.verdict.outcome is VerificationOutcome.INCONCLUSIVE
    assert restored == {"ok": True}


def test_gate_halts_when_no_checkpoint_exists():
    rollback_manager = RollbackManager()
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None


def test_gate_halts_when_explicit_checkpoint_missing():
    state_box = {"ok": False}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: state_box.update(state)},
        capture_hooks={"core": lambda: dict(state_box)},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        checkpoint_id="missing_cp",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "missing_cp" in decision.error


def test_gate_halts_when_restore_callback_raises():
    def failing_hook(state):
        raise RuntimeError("hardware restore failure")

    rollback_manager = RollbackManager(
        restore_hooks={"core": failing_hook},
        capture_hooks={"core": lambda: {"ok": False}},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "hardware restore failure" in decision.error


def test_gate_halts_when_constraint_raises():
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    engine = ConstraintEngine([RaisingConstraint("safety", RuntimeError("constraint crashed"))])
    evaluator = TrajectoryEvaluator(engine)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory="traj",
        objective="obj",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "constraint crashed" in decision.error
    assert restored == {"ok": True}


def test_gate_halts_when_interrupt_authority_raises():
    class FailingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("telemetry bus offline")

    rollback_manager = RollbackManager()
    gate = MetacognitiveGate(
        interrupt_authority=FailingAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "telemetry bus offline" in decision.error


def test_gate_halts_fail_closed_on_runtime_none_managers():
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_safe", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    gate.interrupt_authority = None  # type: ignore[assignment]
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        )
    )
    assert decision.allowed is False
    assert decision.action == "halt"
    assert restored == {"ok": True}

    gate2 = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    gate2.rollback_manager = None  # type: ignore[assignment]
    decision2 = gate2.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        )
    )
    assert decision2.allowed is False
    assert decision2.action == "halt"
    assert "rollback_manager" in (decision2.error or "")


@pytest.mark.parametrize(
    "bad_signal",
    [
        None,
        "invalid-signal",
        {"requires_interrupt": False},
        42,
    ],
)
def test_gate_halts_on_none_or_malformed_interrupt_signal(bad_signal):
    from arkhe_runtime.metacognition.interrupt import InterruptSignal

    class MalformedAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return bad_signal  # type: ignore[return-value]

    restored = {"status": "drifted"}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_safe", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=MalformedAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "Invalid interrupt signal" in decision.error
    assert decision.restored_checkpoint is not None
    assert restored == {"status": "healthy"}

    # Also test InterruptSignal with non-bool requires_interrupt
    class BadFlagAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt="yes",  # type: ignore[arg-type]
                reason="malformed",
                suggested_action="halt",
            )

    gate_bad_flag = MetacognitiveGate(
        interrupt_authority=BadFlagAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    decision_flag = gate_bad_flag.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        )
    )
    assert decision_flag.allowed is False
    assert decision_flag.action == "halt"
    assert decision_flag.error is not None
    assert "Invalid interrupt signal" in decision_flag.error

    # Also test inconsistent InterruptSignal fields
    class InconsistentAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt=False,
                reason="contradictory",
                suggested_action="halt",
            )

    restored.clear()
    gate_inconsistent = MetacognitiveGate(
        interrupt_authority=InconsistentAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    decision_inc = gate_inconsistent.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        )
    )
    assert decision_inc.allowed is False
    assert decision_inc.action == "halt"
    assert restored == {"status": "healthy"}


def test_agentic_cognitive_cycle_step_rolls_back_and_halts_actuation_on_l4_interrupt_and_agi_veto():
    from arkhe_runtime.embodiment import SimulatedBody
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle
    from arkhe_runtime.wormgraph_client import LocalActionGateClient

    telemetry = {
        "cpu_usage": 35.0,
        "network_latency": 25.0,
        "active_connections": 150.0,
        "memory_usage": 45.0,
    }

    # 1. Normal step passes L4 gate + S3 && S7 ActionGate and advances step_index
    cycle = AgenticCognitiveCycle(
        body=SimulatedBody(),
        action_gate_client=LocalActionGateClient(),
        strict_onchain_finality=False,
    )
    ok_res = cycle.step(telemetry)
    assert ok_res["halted"] is False
    assert ok_res["actuation_allowed"] is True
    assert ok_res["metacognitive_gate"]["allowed"] is True
    assert ok_res["plan"]["selected_action"] is not None
    assert cycle.step_index == 1

    # 2. Failed metacognitive profile rolls back live cycle state and halts actuation
    halted_res = cycle.step(
        telemetry,
        metacognitive_profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )
    assert halted_res["halted"] is True
    assert halted_res["actuation_allowed"] is False
    assert halted_res["plan"]["selected_action"] is None
    assert halted_res["metacognitive_gate"]["allowed"] is False
    assert halted_res["metacognitive_gate"]["restored_handle_token"].startswith("chk:")
    # step_index was rolled back to 1 (pre-step state)
    assert cycle.step_index == 1

    # 3. AGI invariant checker rejection also rolls back live state and halts actuation
    cycle_agi = AgenticCognitiveCycle(
        body=SimulatedBody(),
        agi_invariant_checker=lambda _res: False,
    )
    agi_res = cycle_agi.step(telemetry)
    assert agi_res["halted"] is True
    assert agi_res["actuation_allowed"] is False
    assert agi_res["plan"]["selected_action"] is None
    assert cycle_agi.step_index == 0


def test_gate_halts_fail_closed_when_rollback_manager_cleared_at_runtime():
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=_passing_evaluator(),
    )
    gate.rollback_manager = None  # type: ignore[assignment]

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        )
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "rollback_manager" in decision.error


def test_gate_preserves_rollback_error_when_authority_raises():
    class FailingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("authority crashed")

    def failing_restore(_state):
        raise RuntimeError("restore crashed")

    rollback_manager = RollbackManager(
        restore_hooks={"core": failing_restore},
        capture_hooks={"core": lambda: {"ok": True}},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=FailingAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        )
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "authority crashed" in decision.error
    assert "restore crashed" in decision.error


def test_gate_evaluate_readonly_checks_kill_switch_halt_latch_and_signal_without_rollback():
    from arkhe_runtime.metacognition.interrupt import InterruptSignal

    rollback_calls = 0
    live = {"v": 99}

    def restore_core(state):
        nonlocal rollback_calls
        rollback_calls += 1
        live.update(state)

    rollback_manager = RollbackManager(
        restore_hooks={"core": restore_core},
        capture_hooks={"core": lambda: dict(live)},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"v": 1}})

    healthy_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )

    # 1. Nominal readonly check passes without mutating state
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    ok = gate.evaluate_readonly(healthy_profile, trajectory={"step": 1}, objective="ok")
    assert ok.allowed is True
    assert ok.action == "continue"
    assert rollback_calls == 0

    # 2. Halt latch engaged -> allowed=False, action="halt", no rollback
    latched = gate.evaluate_readonly(
        healthy_profile, trajectory={"step": 1}, objective="ok", halted=True
    )
    assert latched.allowed is False
    assert latched.action == "halt"
    assert rollback_calls == 0

    # 3. Malformed InterruptSignal -> allowed=False, action="halt", no rollback
    class InconsistentAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            return InterruptSignal(
                requires_interrupt=False,
                reason="contradictory",
                suggested_action="halt",
            )

    bad_sig_gate = MetacognitiveGate(
        interrupt_authority=InconsistentAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    bad_sig = bad_sig_gate.evaluate_readonly(
        healthy_profile, trajectory={"step": 1}, objective="ok"
    )
    assert bad_sig.allowed is False
    assert bad_sig.action == "halt"
    assert rollback_calls == 0
    assert live == {"v": 99}

    # 4. Kill switch engaged -> both evaluate_readonly and enforce return halt without rollback
    rollback_manager._backend.engage_kill_switch("test-op", "kill switch test")
    ks_ro = gate.evaluate_readonly(healthy_profile, trajectory={"step": 1}, objective="ok")
    assert ks_ro.allowed is False
    assert ks_ro.action == "halt"
    assert "kill switch" in ks_ro.reason.lower()

    ks_enf = gate.enforce(healthy_profile, trajectory={"step": 1}, objective="ok")
    assert ks_enf.allowed is False
    assert ks_enf.action == "halt"
    assert rollback_calls == 0
    assert live == {"v": 99}


def test_gate_fails_closed_while_prepared_rollback_lease_exists_until_reconciled():
    live = {"v": 2}
    rollback_calls = 0

    def restore_core(state):
        nonlocal rollback_calls
        rollback_calls += 1
        live.clear()
        live.update(state)

    rollback_manager = RollbackManager(
        restore_hooks={"core": restore_core},
        capture_hooks={"core": lambda: dict(live)},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"v": 1}})
    rollback_manager.save_checkpoint("cp2", {"core": {"v": 2}})

    healthy_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    # Orphaned PREPARED row blocks both evaluate_readonly and enforce without mutating layers
    rollback_manager._backend.prepare_rollback("cp1", {"core"})
    assert rollback_manager.has_prepared_rollback is True

    ro_decision = gate.evaluate_readonly(healthy_profile, trajectory={"step": 1}, objective="ok")
    assert ro_decision.allowed is False
    assert ro_decision.action == "halt"
    assert "prepared" in ro_decision.reason.lower()

    enf_decision = gate.enforce(healthy_profile, trajectory={"step": 1}, objective="ok")
    assert enf_decision.allowed is False
    assert enf_decision.action == "halt"
    assert "prepared" in enf_decision.reason.lower()
    assert rollback_calls == 0
    assert live == {"v": 2}

    # After reconciliation resolves the PREPARED row to COMPENSATED, gate resumes allowing steps
    assert rollback_manager.reconcile_prepared_rollback() == "COMPENSATED"
    assert rollback_manager.has_prepared_rollback is False

    ok_decision = gate.enforce(healthy_profile, trajectory={"step": 2}, objective="ok")
    assert ok_decision.allowed is True
    assert ok_decision.action == "continue"


def test_check_containment_and_decide_block_on_prepared_rollback_lease():
    import numpy as np
    from arkhe_runtime.embodiment import SimulatedBody
    from arkhe_runtime.metacognition.gate import check_containment
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle

    telemetry = {
        "cpu_usage": 35.0,
        "network_latency": 25.0,
        "active_connections": 150.0,
        "memory_usage": 45.0,
    }
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    # Run one valid step so _previous_latent is populated and curiosity.learn() would run
    ok_res = cycle.step(telemetry)
    assert ok_res["halted"] is False
    assert cycle.rollback_manager.has_prepared_lease is False

    # Create an unreconciled PREPARED rollback lease
    cp_id = cycle.rollback_manager.current_state_id
    assert cp_id is not None
    layer_names = set(cycle.rollback_manager.handles[cp_id].layer_names)
    cycle.rollback_manager._backend.prepare_rollback(cp_id, layer_names)
    assert cycle.rollback_manager.has_prepared_rollback is True
    assert cycle.rollback_manager.has_prepared_lease is True

    # check_containment must fail closed with action="halt" and invoke on_halt
    halted_reasons: list[str] = []
    containment = check_containment(
        halted=False,
        rollback_manager=cycle.rollback_manager,
        on_halt=halted_reasons.append,
    )
    assert containment is not None
    assert containment.allowed is False
    assert containment.action == "halt"
    assert "prepared" in containment.reason.lower()
    assert len(halted_reasons) == 1

    # check_containment must also fail closed when reading has_prepared_rollback raises
    class BrokenRollbackManager:
        kill_switch_engaged = False

        @property
        def has_prepared_rollback(self) -> bool:
            raise RuntimeError("sqlite unavailable")

    err_reasons: list[str] = []
    err_containment = check_containment(
        halted=False,
        rollback_manager=BrokenRollbackManager(),  # type: ignore[arg-type]
        on_halt=err_reasons.append,
    )
    assert err_containment is not None
    assert err_containment.allowed is False
    assert err_containment.action == "halt"
    assert len(err_reasons) == 1

    # decide(mutate=True) must raise RuntimeError, latch halt, and leave curiosity.fast.T unchanged
    fast_t_before = cycle.curiosity.fast.T.copy()
    with pytest.raises(RuntimeError, match="PREPARED"):
        cycle.decide(telemetry, mutate=True)
    assert cycle.halted is True
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)


def test_metacognitive_gate_blocks_stage_skip_and_holds_on_uncertainty():
    import time

    from arkhe_runtime.metacognition import (
        AuthorityToken,
        GraduatedResponse,
        GraduatedStage,
        ProvisionalPermissionState,
        StageJumpError,
    )

    now = time.time()

    # 1. GraduatedResponse enforces |next - prev| <= 1 directly
    gr = GraduatedResponse(GraduatedStage.NOMINAL)
    assert gr.can_transition(GraduatedStage.THROTTLED) is True
    assert gr.can_transition(GraduatedStage.SANDBOX_HOLD) is False
    with pytest.raises(StageJumpError):
        gr.transition(GraduatedStage.SANDBOX_HOLD, reason="illegal jump")
    tr = gr.transition(GraduatedStage.THROTTLED, reason="step to stage 1", now_unix_secs=now)
    assert tr.previous_stage is GraduatedStage.NOMINAL
    assert tr.next_stage is GraduatedStage.THROTTLED
    assert gr.current_stage is GraduatedStage.THROTTLED

    # 2. MetacognitiveGate blocks illegal stage jump (0 -> 2) fail-closed
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_stage", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    passing_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )

    jump_decision = gate.enforce(
        profile=passing_profile,
        requested_stage=GraduatedStage.SANDBOX_HOLD,
    )
    assert jump_decision.allowed is False
    assert "illegal_stage_jump" in (jump_decision.error or jump_decision.reason)
    assert jump_decision.stage is GraduatedStage.NOMINAL

    # Valid step 0 -> 1 succeeds
    step1_decision = gate.enforce(
        profile=passing_profile,
        requested_stage=GraduatedStage.THROTTLED,
    )
    assert step1_decision.allowed is True
    assert step1_decision.stage is GraduatedStage.THROTTLED
    assert step1_decision.previous_stage is GraduatedStage.NOMINAL

    # 3. AuthorityToken revocation and scope check fail closed; sibling token succeeds
    revoked_token = AuthorityToken(
        token_id="tok-revoked-1",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=1,
        issued_at_unix_secs=now,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        signature_hex="aa" * 32,
    )
    sibling_token = AuthorityToken(
        token_id="tok-valid-2",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=1,
        issued_at_unix_secs=now,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        signature_hex="bb" * 32,
    )

    revoked_decision = gate.enforce(
        profile=passing_profile,
        authority_token=revoked_token,
        revoked_token_ids={"tok-revoked-1"},
        required_capability="actuate:gripper",
    )
    assert revoked_decision.allowed is False
    assert "revoked" in revoked_decision.reason.lower()

    sibling_decision = gate.enforce(
        profile=passing_profile,
        authority_token=sibling_token,
        revoked_token_ids={"tok-revoked-1"},
        required_capability="actuate:gripper",
    )
    assert sibling_decision.allowed is True

    # 4. VerificationOutcome.INCONCLUSIVE emits ProvisionalPermissionToken (EpistemicHold)
    inconclusive_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
        error_recovery=VerificationOutcome.PASS,
    )
    hold_decision = gate.enforce(profile=inconclusive_profile)
    assert hold_decision.allowed is False
    assert hold_decision.epistemic_hold is True
    assert hold_decision.provisional_token is not None
    assert hold_decision.provisional_token.state is ProvisionalPermissionState.EPISTEMIC_HOLD
    assert hold_decision.provisional_token.is_actuation_allowed(now_unix_secs=now) is False

    # DITL approval lifts the epistemic hold before expiry, and fails closed after TTL
    ditl_decision = gate.enforce(
        profile=inconclusive_profile,
        ditl_approval_hash="0x" + "11" * 32,
    )
    assert ditl_decision.allowed is True
    assert ditl_decision.epistemic_hold is False
    assert ditl_decision.provisional_token is not None
    assert ditl_decision.provisional_token.state is ProvisionalPermissionState.APPROVED
    assert ditl_decision.provisional_token.is_actuation_allowed() is True
    assert (
        ditl_decision.provisional_token.is_actuation_allowed(
            now_unix_secs=ditl_decision.provisional_token.issued_at_unix_secs
            + ditl_decision.provisional_token.ttl_secs
            + 1.0
        )
        is False
    )
