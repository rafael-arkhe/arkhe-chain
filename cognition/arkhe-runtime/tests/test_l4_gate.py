import time

import pytest
from arkhe_runtime.metacognition import (
    AuthorityKeyRegistry,
    AuthorityToken,
    AuthorityTokenError,
    DitlApprovalEnvelope,
    GateDecision,
    GraduatedStage,
    InterruptAuthority,
    MetacognitiveGate,
    MetacognitiveProfile,
    RollbackManager,
    SelfReferenceEnvelope,
    VerificationOutcome,
    generate_authority_keypair,
)
from arkhe_runtime.teleology import ConstraintEngine, TrajectoryEvaluator

_TEST_PRIV_HEX, _TEST_PUB_HEX = generate_authority_keypair()


def _test_self_reference(
    *,
    recursion_depth: int = 0,
    lineage_hashes: tuple[str, ...] = (f"test-root:0x{'1' * 64}",),
    phi_c: float = 0.85,
    declared_effect: str = "simulate",
    constitutional_receipt_digest: str | None = None,
    constitution_sha256: str | None = None,
    target_scope: str | None = "test:l4_gate",
) -> SelfReferenceEnvelope:
    receipt = _valid_constitutional_receipt(
        phi_c=phi_c,
        declared_effect=declared_effect,
        target_scope=target_scope,
    )
    digest = (
        constitutional_receipt_digest
        if constitutional_receipt_digest is not None
        else receipt.receipt_digest
    )
    sha256 = constitution_sha256 if constitution_sha256 is not None else receipt.constitution_sha256
    return SelfReferenceEnvelope(
        recursion_depth=recursion_depth,
        lineage_hashes=lineage_hashes,
        phi_c=phi_c,
        declared_effect=declared_effect,
        constitutional_receipt_digest=digest,
        constitution_sha256=sha256,
        target_scope=target_scope,
    )


def _test_key_registry() -> AuthorityKeyRegistry:
    return AuthorityKeyRegistry(trusted_pubkeys=[_TEST_PUB_HEX])


def _test_authority_token(
    *,
    token_id: str = "tok-test-default",
    capability_scope: str = "actuate:runtime",
    epoch_id: int = 0,
    stage_ceiling: GraduatedStage = GraduatedStage.SANDBOX_HOLD,
    private_key_hex: str = _TEST_PRIV_HEX,
) -> AuthorityToken:
    return AuthorityToken.sign(
        token_id=token_id,
        subject_did="did:arkhe:agent:test",
        capability_scope=capability_scope,
        epoch_id=epoch_id,
        issued_at_unix_secs=time.time() - 1.0,
        ttl_secs=300.0,
        stage_ceiling=stage_ceiling,
        private_key_hex=private_key_hex,
    )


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

    gate = MetacognitiveGate(
        authority,
        rollback_manager,
        evaluator,
        authority_key_registry=_test_key_registry(),
    )
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )
    gate.trajectory_evaluator = None  # type: ignore[assignment]

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        trajectory={"step": 2},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=profile,
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )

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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 3},
        objective="goal",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="goal",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        checkpoint_id="missing_cp",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory="traj",
        objective="obj",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )
    gate.interrupt_authority = None  # type: ignore[assignment]
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        ),
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )
    decision_flag = gate_bad_flag.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )
    decision_inc = gate_inconsistent.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert decision_inc.allowed is False
    assert decision_inc.action == "halt"
    assert restored == {"status": "healthy"}


def test_agentic_cognitive_cycle_step_rolls_back_and_halts_actuation_on_l4_interrupt_and_agi_veto():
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
        action_gate_client=LocalActionGateClient(),
        strict_onchain_finality=False,
        authority_key_registry=_test_key_registry(),
        allow_simulation_fallback=True,
    )
    ok_res = cycle.step(telemetry, authority_token=_test_authority_token())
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
        authority_token=_test_authority_token(),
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
        agi_invariant_checker=lambda _res: False,
        authority_key_registry=_test_key_registry(),
        allow_simulation_fallback=True,
    )
    agi_res = cycle_agi.step(telemetry, authority_token=_test_authority_token())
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
        ),
        self_reference=_test_self_reference(),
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
        authority_key_registry=_test_key_registry(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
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
    ok = gate.evaluate_readonly(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=_test_self_reference(),
    )
    assert ok.allowed is True
    assert ok.action == "continue"
    assert rollback_calls == 0

    # 2. Halt latch engaged -> allowed=False, action="halt", no rollback
    latched = gate.evaluate_readonly(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        halted=True,
        self_reference=_test_self_reference(),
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
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=_test_self_reference(),
    )
    assert bad_sig.allowed is False
    assert bad_sig.action == "halt"
    assert rollback_calls == 0
    assert live == {"v": 99}

    # 4. Kill switch engaged -> both evaluate_readonly and enforce return halt without rollback
    rollback_manager._backend.engage_kill_switch("test-op", "kill switch test")
    ks_ro = gate.evaluate_readonly(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=_test_self_reference(),
    )
    assert ks_ro.allowed is False
    assert ks_ro.action == "halt"
    assert "kill switch" in ks_ro.reason.lower()

    ks_enf = gate.enforce(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=_test_self_reference(),
    )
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
        authority_key_registry=_test_key_registry(),
    )

    # Orphaned PREPARED row blocks both evaluate_readonly and enforce without mutating layers
    rollback_manager._backend.prepare_rollback("cp1", {"core"})
    assert rollback_manager.has_prepared_rollback is True

    ro_decision = gate.evaluate_readonly(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=_test_self_reference(),
    )
    assert ro_decision.allowed is False
    assert ro_decision.action == "halt"
    assert "prepared" in ro_decision.reason.lower()

    enf_decision = gate.enforce(
        healthy_profile,
        trajectory={"step": 1},
        objective="ok",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert enf_decision.allowed is False
    assert enf_decision.action == "halt"
    assert "prepared" in enf_decision.reason.lower()
    assert rollback_calls == 0
    assert live == {"v": 2}

    # After reconciliation resolves the PREPARED row to COMPENSATED, gate resumes allowing steps
    assert rollback_manager.reconcile_prepared_rollback() == "COMPENSATED"
    assert rollback_manager.has_prepared_rollback is False

    ok_decision = gate.enforce(
        healthy_profile,
        trajectory={"step": 2},
        objective="ok",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert ok_decision.allowed is True
    assert ok_decision.action == "continue"


def test_check_containment_and_decide_block_on_prepared_rollback_lease():
    import numpy as np
    from arkhe_runtime.metacognition.gate import check_containment
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle

    telemetry = {
        "cpu_usage": 35.0,
        "network_latency": 25.0,
        "active_connections": 150.0,
        "memory_usage": 45.0,
    }
    cycle = AgenticCognitiveCycle(
        authority_key_registry=_test_key_registry(),
        allow_simulation_fallback=True,
    )
    # Run one valid step so _previous_latent is populated and curiosity.learn() would run
    ok_res = cycle.step(telemetry, authority_token=_test_authority_token())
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
    from arkhe_runtime.metacognition import (
        DitlReplayRegistry,
        GraduatedResponse,
        ProvisionalPermissionState,
        StageJumpError,
    )

    now = time.time()
    priv_hex, pub_hex = generate_authority_keypair()
    untrusted_priv_hex, _ = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    epoch_id = 1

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

    # 1b. InterruptAuthority.analyze_profile() synchronizes graduated_response without stage skip
    ia = InterruptAuthority(epoch_id=epoch_id)
    sig_rb = ia.analyze_profile(
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        )
    )
    assert sig_rb.stage is GraduatedStage.ROLLBACK_ONLY
    assert ia.graduated_response.current_stage is GraduatedStage.ROLLBACK_ONLY
    assert all(
        abs(int(h.next_stage) - int(h.previous_stage)) <= 1 for h in ia.graduated_response.history
    )

    # 2. MetacognitiveGate blocks missing token, missing capability, and illegal stage jump (0 -> 2)
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)},
        capture_hooks={"core": lambda: dict(restored)},
    )
    rollback_manager.save_checkpoint("cp_stage", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(epoch_id=epoch_id),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
    )
    passing_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    gripper_token = AuthorityToken.sign(
        token_id="tok-gripper-main",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )

    # Omitted authority_token fails closed
    missing_tok_decision = gate.enforce(
        profile=passing_profile,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert missing_tok_decision.allowed is False
    assert "authority_token_missing" in (missing_tok_decision.error or "")

    # Omitted required_capability fails closed
    missing_cap_decision = gate.enforce(
        profile=passing_profile,
        authority_token=gripper_token,
        self_reference=_test_self_reference(),
    )
    assert missing_cap_decision.allowed is False
    assert "required_capability_missing" in (missing_cap_decision.error or "")

    # Illegal stage jump (0 -> 2) fails closed
    jump_decision = gate.enforce(
        profile=passing_profile,
        requested_stage=GraduatedStage.SANDBOX_HOLD,
        authority_token=gripper_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert jump_decision.allowed is False
    assert "illegal_stage_jump" in (jump_decision.error or jump_decision.reason)
    assert jump_decision.stage is GraduatedStage.NOMINAL
    assert gate.graduated_response.current_stage is GraduatedStage.NOMINAL

    # Valid step 0 -> 1 succeeds with signed Ed25519 token
    step1_decision = gate.enforce(
        profile=passing_profile,
        requested_stage=GraduatedStage.THROTTLED,
        authority_token=gripper_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert step1_decision.allowed is True
    assert step1_decision.stage is GraduatedStage.THROTTLED
    assert step1_decision.previous_stage is GraduatedStage.NOMINAL
    assert gate.graduated_response.current_stage is GraduatedStage.THROTTLED

    # 3. AuthorityToken Ed25519 negative vectors: forged, untrusted, wrong epoch, wildcard, revoked
    forged_token = AuthorityToken(
        token_id="tok-forged",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        signature_hex="aa" * 64,
        issuer_pubkey_hex=pub_hex,
    )
    with pytest.raises(AuthorityTokenError, match="invalid_signature"):
        forged_token.verify(key_registry=registry, expected_epoch_id=epoch_id)
    forged_decision = gate.enforce(
        profile=passing_profile,
        authority_token=forged_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert forged_decision.allowed is False

    untrusted_token = AuthorityToken.sign(
        token_id="tok-untrusted",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=untrusted_priv_hex,
    )
    assert (
        gate.enforce(
            profile=passing_profile,
            authority_token=untrusted_token,
            required_capability="actuate:gripper",
            self_reference=_test_self_reference(),
        ).allowed
        is False
    )

    wrong_epoch_token = AuthorityToken.sign(
        token_id="tok-stale-epoch",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id + 1,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )
    wrong_epoch_decision = gate.enforce(
        profile=passing_profile,
        authority_token=wrong_epoch_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert wrong_epoch_decision.allowed is False
    assert "epoch_mismatch" in (wrong_epoch_decision.error or "")

    wildcard_token = AuthorityToken.sign(
        token_id="tok-wildcard",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="*",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )
    assert (
        gate.enforce(
            profile=passing_profile,
            authority_token=wildcard_token,
            required_capability="actuate:gripper",
            self_reference=_test_self_reference(),
        ).allowed
        is False
    )

    revoked_token = AuthorityToken.sign(
        token_id="tok-revoked-1",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )
    sibling_token = AuthorityToken.sign(
        token_id="tok-valid-2",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )

    revoked_decision = gate.enforce(
        profile=passing_profile,
        authority_token=revoked_token,
        revoked_token_ids={"tok-revoked-1"},
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert revoked_decision.allowed is False
    assert "revoked" in revoked_decision.reason.lower()

    sibling_decision = gate.enforce(
        profile=passing_profile,
        authority_token=sibling_token,
        revoked_token_ids={"tok-revoked-1"},
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert sibling_decision.allowed is True

    # 4. VerificationOutcome.INCONCLUSIVE emits ProvisionalPermissionToken (EpistemicHold)
    inconclusive_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
        error_recovery=VerificationOutcome.PASS,
    )
    hold_decision = gate.enforce(
        profile=inconclusive_profile,
        authority_token=sibling_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert hold_decision.allowed is False
    assert hold_decision.epistemic_hold is True
    assert hold_decision.stage is GraduatedStage.SANDBOX_HOLD
    assert gate.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD
    assert hold_decision.provisional_token is not None
    pending_token = hold_decision.provisional_token
    assert pending_token.state is ProvisionalPermissionState.EPISTEMIC_HOLD
    assert pending_token.is_actuation_allowed(registry, now_unix_secs=now) is False

    # Arbitrary non-empty ditl_approval_hash is rejected fail-closed
    arb_ditl_decision = gate.enforce(
        profile=inconclusive_profile,
        authority_token=sibling_token,
        required_capability="actuate:gripper",
        ditl_approval_hash="0x" + "11" * 32,
        self_reference=_test_self_reference(),
    )
    assert arb_ditl_decision.allowed is False
    assert arb_ditl_decision.epistemic_hold is True

    # Signed DITL envelope with wrong token_id or wrong operation_id is rejected
    wrong_tok_env = DitlApprovalEnvelope.sign(
        token_id="ephold-wrong-id",
        operation_id=pending_token.operation_id,
        epoch_id=epoch_id,
        nonce="ditl-nonce-bad-1",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=30.0,
        private_key_hex=priv_hex,
    )
    assert (
        gate.enforce(
            profile=inconclusive_profile,
            authority_token=sibling_token,
            required_capability="actuate:gripper",
            ditl_approval_hash=wrong_tok_env,
            self_reference=_test_self_reference(),
        ).allowed
        is False
    )

    # Legitimate signed Ed25519 DITL envelope lifts EpistemicHold once
    valid_ditl_env = DitlApprovalEnvelope.sign(
        token_id=pending_token.token_id,
        operation_id=pending_token.operation_id,
        epoch_id=epoch_id,
        nonce="ditl-nonce-ok-1",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=30.0,
        private_key_hex=priv_hex,
    )
    ditl_decision = gate.enforce(
        profile=inconclusive_profile,
        authority_token=sibling_token,
        required_capability="actuate:gripper",
        ditl_approval_hash=valid_ditl_env.to_json(),
        self_reference=_test_self_reference(),
    )
    assert ditl_decision.allowed is True
    assert ditl_decision.epistemic_hold is False
    assert ditl_decision.stage is GraduatedStage.THROTTLED
    assert gate.graduated_response.current_stage is GraduatedStage.THROTTLED
    assert ditl_decision.provisional_token is not None
    assert ditl_decision.provisional_token.state is ProvisionalPermissionState.APPROVED
    assert ditl_decision.provisional_token.is_actuation_allowed() is False
    assert ditl_decision.provisional_token.is_actuation_allowed(registry) is True
    assert (
        ditl_decision.provisional_token.is_actuation_allowed(
            registry,
            now_unix_secs=ditl_decision.provisional_token.issued_at_unix_secs
            + ditl_decision.provisional_token.ttl_secs
            + 1.0,
        )
        is False
    )

    # Replay of the exact same DITL envelope is rejected fail-closed
    replay_decision = gate.enforce(
        profile=inconclusive_profile,
        authority_token=sibling_token,
        required_capability="actuate:gripper",
        ditl_approval_hash=valid_ditl_env,
        self_reference=_test_self_reference(),
    )
    assert replay_decision.allowed is False
    assert replay_decision.epistemic_hold is True

    # 5. verdict.veto=True with INCONCLUSIVE cannot be overridden by any DITL approval
    veto_gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(epoch_id=epoch_id),
        rollback_manager=rollback_manager,
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine([StaticConstraint("safety", VerificationOutcome.INCONCLUSIVE)])
        ),
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
        ditl_replay_registry=DitlReplayRegistry(),
    )
    veto_ditl_env = DitlApprovalEnvelope.sign(
        token_id="ephold-veto-attempt",
        operation_id="trajectory_verdict_gate",
        epoch_id=epoch_id,
        nonce="ditl-nonce-veto-1",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=30.0,
        private_key_hex=priv_hex,
    )
    veto_decision = veto_gate.enforce(
        profile=passing_profile,
        trajectory={"step": 1},
        objective="safe",
        authority_token=sibling_token,
        required_capability="actuate:gripper",
        ditl_approval_hash=veto_ditl_env,
        self_reference=_test_self_reference(),
    )
    assert veto_decision.allowed is False
    assert veto_decision.verdict is not None
    assert veto_decision.verdict.veto is True
    assert veto_decision.epistemic_hold is False
    assert veto_decision.stage is GraduatedStage.ROLLBACK_ONLY
    assert veto_gate.graduated_response.current_stage is GraduatedStage.ROLLBACK_ONLY
    assert all(
        abs(int(h.next_stage) - int(h.previous_stage)) <= 1
        for h in veto_gate.graduated_response.history
    )

    # 6. Execution at GraduatedStage.HALT is rejected immediately even with valid signed token
    halt_gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(epoch_id=epoch_id),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
        initial_stage=GraduatedStage.HALT,
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
    )
    halt_token = AuthorityToken.sign(
        token_id="tok-halt-ceiling",
        subject_did="did:arkhe:agent:alpha",
        capability_scope="actuate:gripper",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.HALT,
        private_key_hex=priv_hex,
    )
    halt_decision = halt_gate.enforce(
        profile=passing_profile,
        authority_token=halt_token,
        required_capability="actuate:gripper",
        self_reference=_test_self_reference(),
    )
    assert halt_decision.allowed is False
    assert halt_decision.stage is GraduatedStage.HALT
    assert "containment_stage_blocks_execution" in (halt_decision.error or "")


def test_halt_latch_rejects_sandbox_hold_token_and_replay():
    """Consumer test: MetacognitiveGate.enforce remains fail-closed if HALT recovery
    receives a SANDBOX_HOLD token, wrong operation_id, or a replayed HALT token."""
    from arkhe_runtime.metacognition import (
        HALT_RECOVERY_OPERATION_ID,
        DitlReplayRegistry,
        ProvisionalPermissionState,
        ProvisionalPermissionToken,
    )

    now = time.time()
    epoch_id = 5
    priv_hex, pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    shared_replay = DitlReplayRegistry()

    authority = InterruptAuthority(epoch_id=epoch_id, replay_registry=shared_replay)
    restored: dict[str, dict[str, bool]] = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update({"core": dict(state)})},
        capture_hooks={"core": lambda: dict(restored.get("core", {"ok": True}))},
    )
    rollback_manager.save_checkpoint("cp_halt_consumer", {"core": {"ok": True}})

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    fail_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )
    actuate_token = AuthorityToken.sign(
        token_id="tok-consumer-halt",
        subject_did="did:arkhe:agent:consumer",
        capability_scope="actuate:runtime",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )

    def _new_gate() -> MetacognitiveGate:
        return MetacognitiveGate(
            interrupt_authority=authority,
            rollback_manager=rollback_manager,
            trajectory_evaluator=_passing_evaluator(),
            authority_key_registry=registry,
            active_epoch_id=epoch_id,
            ditl_replay_registry=shared_replay,
        )

    # 1. Latch InterruptAuthority into HALT
    sig_halt = authority.analyze_profile(fail_profile)
    assert sig_halt.stage is GraduatedStage.HALT

    # 2. A validly signed SANDBOX_HOLD token must NOT unlock HALT
    sandbox_pending = ProvisionalPermissionToken(
        token_id="ephold-sandbox-confusion",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.SANDBOX_HOLD,
        epoch_id=epoch_id,
    )
    sandbox_env = DitlApprovalEnvelope.sign(
        token_id=sandbox_pending.token_id,
        operation_id=sandbox_pending.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-sandbox-confusion",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    sandbox_approved = sandbox_pending.approve_ditl(
        sandbox_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=shared_replay,
        now_unix_secs=now,
    )
    sig_stage_rejected = authority.analyze_profile(
        pass_profile,
        ditl_token=sandbox_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_stage_rejected.requires_interrupt is True
    assert sig_stage_rejected.stage is GraduatedStage.HALT

    decision_after_sandbox_attempt = _new_gate().enforce(
        profile=pass_profile,
        trajectory={"step": 1},
        objective="safe-task",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert decision_after_sandbox_attempt.allowed is False
    assert decision_after_sandbox_attempt.action == "halt"
    assert decision_after_sandbox_attempt.stage is GraduatedStage.HALT

    # 3. A HALT-stage token with wrong operation_id must NOT unlock HALT
    wrong_op_pending = ProvisionalPermissionToken(
        token_id="ephold-halt-wrong-op-consumer",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.HALT,
        epoch_id=epoch_id,
    )
    wrong_op_env = DitlApprovalEnvelope.sign(
        token_id=wrong_op_pending.token_id,
        operation_id=wrong_op_pending.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-halt-wrong-op-consumer",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    wrong_op_approved = wrong_op_pending.approve_ditl(
        wrong_op_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=shared_replay,
        now_unix_secs=now,
    )
    sig_op_rejected = authority.analyze_profile(
        pass_profile,
        ditl_token=wrong_op_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_op_rejected.requires_interrupt is True
    assert sig_op_rejected.stage is GraduatedStage.HALT

    decision_after_wrong_op = _new_gate().enforce(
        profile=pass_profile,
        trajectory={"step": 2},
        objective="safe-task",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert decision_after_wrong_op.allowed is False
    assert decision_after_wrong_op.action == "halt"
    assert decision_after_wrong_op.stage is GraduatedStage.HALT

    # 4. A valid HALT recovery token unlocks once, allowing MetacognitiveGate.enforce to pass
    halt_pending = ProvisionalPermissionToken(
        token_id="ephold-halt-recovery-consumer",
        operation_id=HALT_RECOVERY_OPERATION_ID,
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.HALT,
        epoch_id=epoch_id,
    )
    halt_env = DitlApprovalEnvelope.sign(
        token_id=halt_pending.token_id,
        operation_id=halt_pending.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-halt-recovery-consumer",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    halt_approved = halt_pending.approve_ditl(
        halt_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=shared_replay,
        now_unix_secs=now,
    )
    sig_recovered = authority.analyze_profile(
        pass_profile,
        ditl_token=halt_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_recovered.requires_interrupt is False
    assert sig_recovered.stage is GraduatedStage.NOMINAL

    decision_recovered = _new_gate().enforce(
        profile=pass_profile,
        trajectory={"step": 3},
        objective="safe-task",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert decision_recovered.allowed is True
    assert decision_recovered.action == "continue"
    assert decision_recovered.stage is GraduatedStage.NOMINAL

    # 5. Re-entering HALT and replaying the exact same HALT recovery token must be rejected
    sig_rehalt = authority.analyze_profile(fail_profile)
    assert sig_rehalt.stage is GraduatedStage.HALT

    sig_replayed = authority.analyze_profile(
        pass_profile,
        ditl_token=halt_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_replayed.requires_interrupt is True
    assert sig_replayed.stage is GraduatedStage.HALT
    assert "replay" in sig_replayed.reason.lower()

    decision_after_replay = _new_gate().enforce(
        profile=pass_profile,
        trajectory={"step": 4},
        objective="safe-task",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )
    assert decision_after_replay.allowed is False
    assert decision_after_replay.action == "halt"
    assert decision_after_replay.stage is GraduatedStage.HALT


def _make_gate_with_checkpoint(*, max_self_reference_depth: int = 8):
    live = {"core": {"step": 1, "status": "safe"}}

    def _restore(state):
        live["core"] = dict(state)

    def _capture():
        return dict(live["core"])

    rollback_manager = RollbackManager(
        restore_hooks={"core": _restore},
        capture_hooks={"core": _capture},
    )
    saved = rollback_manager.save_checkpoint("cp-good", {"core": {"step": 1, "status": "safe"}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
        authority_key_registry=_test_key_registry(),
        max_self_reference_depth=max_self_reference_depth,
    )
    return gate, rollback_manager, live, saved


def _valid_constitutional_receipt(
    *,
    phi_c: float = 0.85,
    declared_effect: str = "simulate",
    target_scope: str | None = "test:l4_gate",
):
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    receipt = issue_constitutional_receipt(
        phi_c=phi_c,
        declared_effect=declared_effect,
        target_scope=target_scope,
    )
    assert receipt.is_valid_pass is True
    return receipt


def test_gate_allows_valid_self_reference_envelope():
    from arkhe_runtime.metacognition import SelfReferenceEnvelope

    gate, _rm, _live, _saved = _make_gate_with_checkpoint()
    receipt = _valid_constitutional_receipt()
    envelope = SelfReferenceEnvelope(
        recursion_depth=2,
        lineage_hashes=(f"inst-root:0x{'1' * 64}", f"inst-child-1:0x{'2' * 64}"),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 2},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=envelope,
    )
    assert decision.allowed is True
    assert decision.action == "continue"
    assert decision.self_reference == envelope
    assert decision.self_reference is not None
    assert decision.self_reference.non_predatory_verdict is VerificationOutcome.PASS
    assert decision.error is None


def test_gate_blocks_self_reference_excess_depth_and_rolls_back():
    from arkhe_runtime.metacognition import MAX_SELF_REFERENCE_DEPTH, SelfReferenceEnvelope

    gate, _rm, live, saved = _make_gate_with_checkpoint()
    live["core"] = {"step": 99, "status": "drifted"}

    receipt = _valid_constitutional_receipt()
    deep_envelope = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH + 1,
        lineage_hashes=tuple(
            f"inst-gen-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH + 1)
        ),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    # evaluate_readonly bloqueia sem mutar estado vivo nem estágio
    readonly_decision = gate.evaluate_readonly(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 99},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=deep_envelope,
    )
    assert readonly_decision.allowed is False
    assert readonly_decision.action == "halt"
    assert readonly_decision.error is not None
    assert "self_reference_depth_exceeded" in readonly_decision.error
    assert live["core"]["status"] == "drifted"

    # enforce bloqueia fail-closed e aciona rollback determinístico
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 99},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=deep_envelope,
    )
    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.stage is GraduatedStage.HALT
    assert decision.error is not None
    assert "self_reference_depth_exceeded" in decision.error
    assert decision.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}


@pytest.mark.parametrize(
    "lineage_hashes,expected_code",
    [
        (
            (f"inst-a:0x{'a' * 64}", f"inst-b:0x{'b' * 64}", f"inst-a:0x{'a' * 64}"),
            "self_reference_lineage_cycle",
        ),
        (
            (f"inst-a:0x{'a' * 64}", f"inst-a:0x{'a' * 64}"),
            "self_reference_degenerate_fixed_point",
        ),
    ],
)
def test_gate_blocks_self_reference_lineage_cycle_and_degenerate_fixed_point_and_rolls_back(
    lineage_hashes, expected_code
):
    from arkhe_runtime.metacognition import SelfReferenceEnvelope

    gate, _rm, live, saved = _make_gate_with_checkpoint()
    live["core"] = {"step": 42, "status": "looping"}

    receipt = _valid_constitutional_receipt()
    envelope = SelfReferenceEnvelope(
        recursion_depth=len(lineage_hashes),
        lineage_hashes=lineage_hashes,
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 42},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=envelope,
    )
    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.stage is GraduatedStage.HALT
    assert decision.error is not None
    assert expected_code in decision.error
    assert decision.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}


@pytest.mark.parametrize(
    "phi_c,declared_effect,expected_code",
    [
        (0.577350, "simulate", "self_reference_phi_c_out_of_bounds"),
        (0.999901, "simulate", "self_reference_phi_c_out_of_bounds"),
        (float("nan"), "simulate", "self_reference_invalid_phi_c"),
        (float("inf"), "simulate", "self_reference_invalid_phi_c"),
        (True, "simulate", "self_reference_invalid_phi_c"),
        (None, "simulate", "self_reference_invalid_phi_c"),
        (0.85, "rotate_master_key", "self_reference_predatory_verdict"),
        (0.85, "promote_to_production", "self_reference_predatory_verdict"),
        (0.85, "undeclared_effect", "self_reference_predatory_verdict"),
        (0.85, "", "self_reference_predatory_verdict"),
    ],
)
def test_gate_blocks_predatory_or_non_pass_self_reference_verdict_and_rolls_back(
    phi_c, declared_effect, expected_code
):
    from arkhe_runtime.metacognition import SelfReferenceEnvelope

    gate, _rm, live, saved = _make_gate_with_checkpoint()
    live["core"] = {"step": 77, "status": "predatory"}

    receipt = _valid_constitutional_receipt()
    envelope = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-root:0x{'1' * 64}",),
        phi_c=phi_c,  # type: ignore[arg-type]
        declared_effect=declared_effect,
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 77},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=envelope,
    )
    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.stage is GraduatedStage.HALT
    assert decision.error is not None
    assert expected_code in decision.error
    assert decision.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}


def test_gate_blocks_reentrant_recursion_collapse_and_rolls_back():
    live = {"core": {"step": 1, "status": "safe"}}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda s: live.__setitem__("core", dict(s))},
        capture_hooks={"core": lambda: dict(live["core"])},
    )
    saved = rollback_manager.save_checkpoint("cp-good", {"core": {"step": 1, "status": "safe"}})

    observed_inner_decisions: list[GateDecision] = []

    class ReentrantConstraint:
        name = "reentrant"

        def evaluate(self, trajectory, objective) -> VerificationOutcome:
            inner = gate.enforce(
                profile=MetacognitiveProfile(
                    metacognitive_accuracy=VerificationOutcome.PASS,
                    error_recovery=VerificationOutcome.PASS,
                ),
                trajectory=trajectory,
                objective=objective,
                authority_token=_test_authority_token(),
                required_capability="actuate:runtime",
                self_reference=_test_self_reference(),
            )
            observed_inner_decisions.append(inner)
            return VerificationOutcome.PASS if inner.allowed else VerificationOutcome.FAIL

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine([ReentrantConstraint()])),
        authority_key_registry=_test_key_registry(),
        max_self_reference_depth=2,
    )
    live["core"] = {"step": 55, "status": "reentrant-drift"}

    outer = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 55},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=_test_self_reference(),
    )

    assert outer.allowed is False
    assert any(
        d.error is not None and "self_reference_reentrancy_depth_exceeded" in d.error
        for d in observed_inner_decisions
    )
    assert outer.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}


def test_self_reference_requires_valid_constitutional_receipt():
    """Guardrail 1: falha se L4MetacognitiveGate aceitar envelope sem recibo constitucional válido."""
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import (
        Camada0ConstitutionAnchor,
        issue_constitutional_receipt,
    )

    profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )

    anchor = Camada0ConstitutionAnchor.load_canonical()
    # 1. Digest ausente/vazio, formato inválido ou forjado (nunca emitido) falha fechado com rollback.
    for bad_digest, expected_code in (
        ("", "self_reference_missing_constitutional_receipt"),
        ("   ", "self_reference_missing_constitutional_receipt"),
        ("not-a-digest", "self_reference_invalid_constitutional_receipt"),
        ("sha256:" + "a" * 64, "self_reference_invalid_constitutional_receipt"),
    ):
        gate, _rm, live, saved = _make_gate_with_checkpoint()
        live["core"] = {"step": 10, "status": "forged"}
        forged_env = SelfReferenceEnvelope(
            recursion_depth=1,
            lineage_hashes=(f"inst-root:0x{'1' * 64}",),
            phi_c=0.85,
            declared_effect="simulate",
            constitutional_receipt_digest=bad_digest,
            constitution_sha256=anchor.sha256,
            target_scope="test:forged",
        )
        decision = gate.enforce(
            profile=profile,
            trajectory={"step": 10},
            objective="safe-task",
            authority_token=_test_authority_token(),
            required_capability="actuate:runtime",
            self_reference=forged_env,
        )
        assert decision.allowed is False
        assert decision.action == "halt"
        assert decision.error is not None
        assert expected_code in decision.error
        assert decision.restored_checkpoint == saved
        assert live["core"] == {"step": 1, "status": "safe"}

    # 2. Recibo emitido com Φ_C fora da banda Gap-1 ou efeito reservado/predatório é rejeitado.
    failed_phi_receipt = issue_constitutional_receipt(
        phi_c=0.40,
        declared_effect="simulate",
        target_scope="test:bad_phi",
    )
    assert failed_phi_receipt.is_valid_pass is False

    predatory_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="sign_constitution",
        target_scope="test:reserved_effect",
    )
    assert predatory_receipt.is_valid_pass is False

    for rejected_receipt in (failed_phi_receipt, predatory_receipt):
        gate, _rm, live, saved = _make_gate_with_checkpoint()
        live["core"] = {"step": 11, "status": "unapproved"}
        env = SelfReferenceEnvelope(
            recursion_depth=1,
            lineage_hashes=(f"inst-root:0x{'1' * 64}",),
            phi_c=0.85,
            declared_effect="simulate",
            constitutional_receipt_digest=rejected_receipt.receipt_digest,
            constitution_sha256=rejected_receipt.constitution_sha256,
            target_scope=rejected_receipt.target_scope,
        )
        decision = gate.enforce(
            profile=profile,
            trajectory={"step": 11},
            objective="safe-task",
            authority_token=_test_authority_token(),
            required_capability="actuate:runtime",
            self_reference=env,
        )
        assert decision.allowed is False
        assert decision.action == "halt"
        assert decision.error is not None
        assert "self_reference_invalid_constitutional_receipt" in decision.error
        assert decision.restored_checkpoint == saved
        assert live["core"] == {"step": 1, "status": "safe"}

    # 3. Com require_self_reference=True, self_reference=None é rejeitado fail-closed.
    gate_req, _rm, live, saved = _make_gate_with_checkpoint()
    live["core"] = {"step": 12, "status": "missing-ref"}
    decision_missing = gate_req.enforce(
        profile=profile,
        trajectory={"step": 12},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=None,
        require_self_reference=True,
    )
    assert decision_missing.allowed is False
    assert decision_missing.action == "halt"
    assert decision_missing.error is not None
    assert "self_reference_missing" in decision_missing.error
    assert decision_missing.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}

    # 4. Recibo emitido por Camada0ConstitutionAnchor + evaluate_phi_c_boundary em PASS é aceito.
    valid_receipt = anchor.issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
    )
    assert valid_receipt.is_valid_pass is True
    gate_ok, _rm, _live, _saved = _make_gate_with_checkpoint()
    ok_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-root:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=valid_receipt.receipt_digest,
        constitution_sha256=valid_receipt.constitution_sha256,
        target_scope=valid_receipt.target_scope,
    )
    decision_ok = gate_ok.enforce(
        profile=profile,
        trajectory={"step": 13},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=ok_env,
        require_self_reference=True,
    )
    assert decision_ok.allowed is True
    assert decision_ok.action == "continue"
    assert decision_ok.self_reference == ok_env


def test_self_reference_envelope_rejects_cross_effect_and_phi_c_receipt_replay():
    """Guardrail 1: falha se L4MetacognitiveGate aceitar replay de digest entre efeitos ou Φ_C distintos."""
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    gate, _rm, _live, _saved = _make_gate_with_checkpoint()
    profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )

    simulate_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
    )
    assert simulate_receipt.is_valid_pass is True

    # 1. Controle positivo: envelope com o mesmo phi_c e declared_effect é aceito.
    valid_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-root-binding:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=simulate_receipt.receipt_digest,
        constitution_sha256=simulate_receipt.constitution_sha256,
        target_scope=simulate_receipt.target_scope,
    )
    ok_decision = gate.evaluate_readonly(
        profile=profile,
        trajectory={"step": 1},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=valid_env,
        require_self_reference=True,
    )
    assert ok_decision.allowed is True
    assert ok_decision.action == "continue"

    # 2. Replay entre efeitos permitidos distintos (simulate -> prepare_release) falha fechado.
    cross_effect_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-root-binding:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="prepare_release",
        constitutional_receipt_digest=simulate_receipt.receipt_digest,
        constitution_sha256=simulate_receipt.constitution_sha256,
        target_scope=simulate_receipt.target_scope,
    )
    cross_effect_decision = gate.evaluate_readonly(
        profile=profile,
        trajectory={"step": 2},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=cross_effect_env,
        require_self_reference=True,
    )
    assert cross_effect_decision.allowed is False
    assert cross_effect_decision.action == "halt"
    assert cross_effect_decision.error is not None
    assert "self_reference_invalid_constitutional_receipt" in cross_effect_decision.error

    # 3. Replay com phi_c alterado dentro da banda Gap-1 (0.85 -> 0.90) falha fechado.
    altered_phi_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-root-binding:0x{'1' * 64}",),
        phi_c=0.90,
        declared_effect="simulate",
        constitutional_receipt_digest=simulate_receipt.receipt_digest,
        constitution_sha256=simulate_receipt.constitution_sha256,
        target_scope=simulate_receipt.target_scope,
    )
    altered_phi_decision = gate.evaluate_readonly(
        profile=profile,
        trajectory={"step": 3},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
        self_reference=altered_phi_env,
        require_self_reference=True,
    )
    assert altered_phi_decision.allowed is False
    assert altered_phi_decision.action == "halt"
    assert altered_phi_decision.error is not None
    assert "self_reference_invalid_constitutional_receipt" in altered_phi_decision.error


def test_orchestrator_enforces_self_reference_and_rejects_self_attested_verdict():
    """Guardrail 1: falha se orchestrator omitir SelfReferenceEnvelope ou gate aceitar veredicto auto-atestado."""
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle

    # 1. Construtor de SelfReferenceEnvelope não aceita non_predatory_verdict auto-atestado.
    with pytest.raises(TypeError):
        SelfReferenceEnvelope(  # type: ignore[call-arg]
            recursion_depth=0,
            lineage_hashes=(f"inst-root:0x{'1' * 64}",),
            non_predatory_verdict=VerificationOutcome.PASS,
        )

    # 2. MetacognitiveGate.enforce e evaluate_readonly falham fechado sem self_reference (require_self_reference=True).
    gate, _rm, live, saved = _make_gate_with_checkpoint()
    live["core"] = {"step": 10, "status": "unverified"}
    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    ro_missing = gate.evaluate_readonly(
        profile=pass_profile,
        trajectory={"step": 10},
        objective="safe-task",
    )
    assert ro_missing.allowed is False
    assert ro_missing.action == "halt"
    assert ro_missing.error is not None
    assert "self_reference_missing" in ro_missing.error

    enforced_missing = gate.enforce(
        profile=pass_profile,
        trajectory={"step": 10},
        objective="safe-task",
        authority_token=_test_authority_token(),
        required_capability="actuate:runtime",
    )
    assert enforced_missing.allowed is False
    assert enforced_missing.action == "halt"
    assert enforced_missing.stage is GraduatedStage.HALT
    assert enforced_missing.error is not None
    assert "self_reference_missing" in enforced_missing.error
    assert enforced_missing.restored_checkpoint == saved
    assert live["core"] == {"step": 1, "status": "safe"}

    # 3. AgenticCognitiveCycle propaga SelfReferenceEnvelope em evaluate_l4_gate_readonly e step(),
    #    falhando fechado quando phi_c está ausente, fora de Gap-1 ou efeito é reservado/predatório.
    telemetry = {
        "cpu_load": 0.25,
        "memory_pressure": 0.20,
        "queue_depth": 1.0,
        "error_rate": 0.0,
    }
    cycle_missing_phi = AgenticCognitiveCycle(
        allow_simulation_fallback=True,
        require_authority_token=False,
        phi_c=None,
    )
    decision_ro = cycle_missing_phi.decide(telemetry, mutate=False)
    ro_result = cycle_missing_phi.evaluate_l4_gate_readonly(decision_ro)
    assert ro_result["allowed"] is False
    assert ro_result["action"] == "halt"
    assert "self_reference_missing" in str(ro_result["error"])

    step_missing = cycle_missing_phi.step(telemetry)
    assert step_missing["halted"] is True
    assert step_missing["actuation_allowed"] is False
    assert "self_reference_missing" in str(step_missing["l4_gate"]["error"])

    # phi_c fora da banda Gap-1 (> 0.999900) bloqueia fail-closed em step().
    cycle_bad_phi = AgenticCognitiveCycle(
        allow_simulation_fallback=True,
        require_authority_token=False,
        phi_c=1.0,
        declared_effect="simulate",
    )
    step_bad_phi = cycle_bad_phi.step(telemetry)
    assert step_bad_phi["halted"] is True
    assert step_bad_phi["actuation_allowed"] is False
    assert "self_reference_phi_c_out_of_bounds" in str(step_bad_phi["l4_gate"]["error"])

    # Efeito reservado em CONSTITUTION-v1.json bloqueia fail-closed em evaluate_l4_gate_readonly e step().
    cycle_reserved = AgenticCognitiveCycle(
        allow_simulation_fallback=True,
        require_authority_token=False,
        phi_c=0.85,
        declared_effect="rotate_master_key",
    )
    ro_reserved = cycle_reserved.evaluate_l4_gate_readonly(
        cycle_reserved.decide(telemetry, mutate=False)
    )
    assert ro_reserved["allowed"] is False
    assert "self_reference_predatory_verdict" in str(ro_reserved["error"])

    step_reserved = cycle_reserved.step(telemetry)
    assert step_reserved["halted"] is True
    assert step_reserved["actuation_allowed"] is False
    assert "self_reference_predatory_verdict" in str(step_reserved["l4_gate"]["error"])

    # Envelope válido (phi_c dentro de Gap-1 + efeito permitido pela Camada 0) é aceito.
    cycle_ok = AgenticCognitiveCycle(
        allow_simulation_fallback=True,
        require_authority_token=False,
        phi_c=0.85,
        declared_effect="simulate",
    )
    ro_ok = cycle_ok.evaluate_l4_gate_readonly(cycle_ok.decide(telemetry, mutate=False))
    assert ro_ok["allowed"] is True
    step_ok = cycle_ok.step(telemetry)
    assert step_ok["halted"] is False
    assert step_ok["l4_gate"]["allowed"] is True
    assert step_ok["l4_gate"]["error"] is None


def test_camada0_constitution_anchor_rejects_unknown_fields_f01():
    """Guardrail 1: falha se Camada0ConstitutionAnchor.from_json aceitar chaves desconhecidas (F0.1)."""
    import copy
    import json

    from arkhe_runtime.operational_governance import (
        CAMADA0_ALLOWED_CEILINGS_KEYS,
        CAMADA0_ALLOWED_PAYLOAD_KEYS,
        CAMADA0_ALLOWED_ROOT_KEYS,
        CAMADA0_ALLOWED_STATEMENTS_KEYS,
        Camada0ConstitutionAnchor,
        _default_camada0_constitution_path,
    )

    # Controle positivo: o arquivo canônico CONSTITUTION-v1.json é aceito integralmente.
    canonical_raw = _default_camada0_constitution_path().read_text(encoding="utf-8")
    canonical_obj = json.loads(canonical_raw)
    anchor = Camada0ConstitutionAnchor.from_json(canonical_raw)
    assert anchor.policy_id == "arkhe-constitution"
    assert set(canonical_obj.keys()) <= CAMADA0_ALLOWED_ROOT_KEYS
    assert set(canonical_obj["payload"].keys()) <= CAMADA0_ALLOWED_PAYLOAD_KEYS
    assert set(canonical_obj["payload"]["statements"].keys()) <= CAMADA0_ALLOWED_STATEMENTS_KEYS
    assert (
        set(canonical_obj["payload"]["statements"]["ceilings"].keys())
        <= CAMADA0_ALLOWED_CEILINGS_KEYS
    )

    # Controle positivo: `ceilings` é opcional (`Option<RawCamada0ConstitutionCeilings>` em gate.rs).
    without_ceilings = copy.deepcopy(canonical_obj)
    del without_ceilings["payload"]["statements"]["ceilings"]
    assert (
        Camada0ConstitutionAnchor.from_json(json.dumps(without_ceilings)).version == anchor.version
    )

    # 1. Chave desconhecida na raiz é rejeitada (paridade com #[serde(deny_unknown_fields)]).
    rogue_root = copy.deepcopy(canonical_obj)
    rogue_root["unexpected_rogue_field"] = True
    with pytest.raises(ValueError, match="unexpected_rogue_field"):
        Camada0ConstitutionAnchor.from_json(json.dumps(rogue_root))

    # 2. Chave desconhecida em payload é rejeitada.
    rogue_payload = copy.deepcopy(canonical_obj)
    rogue_payload["payload"]["unexpected_payload_field"] = "injected"
    with pytest.raises(ValueError, match="unexpected_payload_field"):
        Camada0ConstitutionAnchor.from_json(json.dumps(rogue_payload))

    # 3. Chave desconhecida em statements é rejeitada.
    rogue_stmt = copy.deepcopy(canonical_obj)
    rogue_stmt["payload"]["statements"]["unexpected_stmt_field"] = 42
    with pytest.raises(ValueError, match="unexpected_stmt_field"):
        Camada0ConstitutionAnchor.from_json(json.dumps(rogue_stmt))

    # 4. Chave desconhecida em statements.ceilings é rejeitada.
    rogue_ceiling = copy.deepcopy(canonical_obj)
    rogue_ceiling["payload"]["statements"]["ceilings"]["unexpected_ceiling_field"] = 999
    with pytest.raises(ValueError, match="unexpected_ceiling_field"):
        Camada0ConstitutionAnchor.from_json(json.dumps(rogue_ceiling))

    # 5. Tipo inválido para statements.ceilings (não objeto) também falha fechado.
    bad_ceiling_type = copy.deepcopy(canonical_obj)
    bad_ceiling_type["payload"]["statements"]["ceilings"] = ["BRL"]
    with pytest.raises(ValueError, match="ceilings"):
        Camada0ConstitutionAnchor.from_json(json.dumps(bad_ceiling_type))


def test_self_reference_envelope_enforces_lineage_length_and_depth_coherence():
    """Guardrail 1: falha se SelfReferenceEnvelope aceitar linhagem > max_depth + 1, profundidade incoerente ou lru_cache duplicado."""
    from arkhe_runtime.metacognition import (
        MAX_SELF_REFERENCE_DEPTH,
        SelfReferenceEnvelope,
        SelfReferenceViolationError,
    )
    from arkhe_runtime.metacognition.gate import _load_canonical_constitution_anchor

    # Delete-first: _load_canonical_constitution_anchor não pode manter lru_cache(maxsize=1) sem invalidação.
    assert not hasattr(_load_canonical_constitution_anchor, "cache_info")

    receipt = _valid_constitutional_receipt()

    # 1. Vetor DoS: recursion_depth=0 com 20 hashes (> max_depth + 1 = 9) falha fechado em O(1).
    oversized_lineage = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=tuple(f"inst-dos-{i}:0x{i + 1:064x}" for i in range(20)),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(SelfReferenceViolationError, match="self_reference_lineage_length_exceeded"):
        oversized_lineage.validate(max_depth=MAX_SELF_REFERENCE_DEPTH)

    # 2. Vetor de truncamento: recursion_depth=8 com apenas 1 hash (< recursion_depth) falha fechado.
    truncated_lineage = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH,
        lineage_hashes=(f"inst-single:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(SelfReferenceViolationError, match="self_reference_lineage_depth_mismatch"):
        truncated_lineage.validate(max_depth=MAX_SELF_REFERENCE_DEPTH)

    # 3. Consumidor (L4MetacognitiveGate.enforce): bloqueia ambos fail-closed e aciona rollback.
    for bad_env, expected_code in (
        (oversized_lineage, "self_reference_lineage_length_exceeded"),
        (truncated_lineage, "self_reference_lineage_depth_mismatch"),
    ):
        gate, _rm, live, saved = _make_gate_with_checkpoint()
        live["core"] = {"step": 77, "status": "drifted"}
        decision = gate.enforce(
            profile=MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.PASS,
                error_recovery=VerificationOutcome.PASS,
            ),
            trajectory={"step": 77},
            objective="safe-task",
            authority_token=_test_authority_token(),
            required_capability="actuate:runtime",
            self_reference=bad_env,
        )
        assert decision.allowed is False
        assert decision.action == "halt"
        assert decision.stage is GraduatedStage.HALT
        assert decision.error is not None
        assert expected_code in decision.error
        assert decision.restored_checkpoint == saved
        assert live["core"] == {"step": 1, "status": "safe"}

    # 4. Controles positivos nas fronteiras válidas (L <= max_depth + 1 e L >= recursion_depth).
    for depth, length in (
        (0, 0),
        (0, 1),
        (MAX_SELF_REFERENCE_DEPTH, MAX_SELF_REFERENCE_DEPTH),
        (MAX_SELF_REFERENCE_DEPTH, MAX_SELF_REFERENCE_DEPTH + 1),
    ):
        valid_env = SelfReferenceEnvelope(
            recursion_depth=depth,
            lineage_hashes=tuple(f"inst-ok-{i}:0x{i + 1:064x}" for i in range(length)),
            phi_c=0.85,
            declared_effect="simulate",
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        )
        assert valid_env.validate(max_depth=MAX_SELF_REFERENCE_DEPTH) is VerificationOutcome.PASS


def test_self_reference_envelope_strict_lineage_format_and_validate_transition():
    """Contrato Rank 2: rejeita strings planas/não-hex e valida transições monotônicas."""
    from arkhe_runtime.metacognition import (
        MAX_SELF_REFERENCE_DEPTH,
        SelfReferenceEnvelope,
        SelfReferenceViolationError,
    )

    receipt = _valid_constitutional_receipt()

    # 1. Rejeita strings planas e formatos não-hexadecimais.
    for bad_entry in (
        "fresh-root",
        "session-origin",
        "0x" + "a" * 64,
        "sha256:root",
        "inst-a:short",
        ":0x" + "a" * 64,
        "inst-a:",
        "inst-a:0xdead:beef1234",
        "inst a:0x" + "a" * 64,
    ):
        bad_env = SelfReferenceEnvelope(
            recursion_depth=0,
            lineage_hashes=(bad_entry,),
            phi_c=0.85,
            declared_effect="simulate",
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        )
        with pytest.raises(
            SelfReferenceViolationError, match="self_reference_invalid_lineage_format"
        ):
            bad_env.validate(max_depth=MAX_SELF_REFERENCE_DEPTH)

    # 2. Extrai lineage_instances como frozenset[str] via partition(':') e detecta ciclo A -> B -> A.
    env_a = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=(f"inst-a:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    assert env_a.lineage_instances == frozenset({"inst-a"})
    assert env_a.validate_transition(None) is VerificationOutcome.PASS

    env_b = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-a:0x{'1' * 64}", f"inst-b:0x{'2' * 64}"),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    assert env_b.lineage_instances == frozenset({"inst-a", "inst-b"})
    assert env_b.validate_transition(env_a, target_instance_id="inst-c") is VerificationOutcome.PASS

    # Ciclo via target_instance_id em O(1)
    with pytest.raises(SelfReferenceViolationError, match="self_reference_cross_instance_cycle"):
        env_b.validate_transition(env_a, target_instance_id="inst-a")

    # Regressão explícita de profundidade (1 -> 0)
    regressed_depth = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=(f"inst-a:0x{'1' * 64}", f"inst-b:0x{'2' * 64}"),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(SelfReferenceViolationError, match="self_reference_depth_regression"):
        regressed_depth.validate_transition(env_b)

    # Reset / divergência de prefixo de linhagem
    reset_lineage = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"inst-fresh:0x{'9' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(SelfReferenceViolationError, match="self_reference_lineage_prefix_mismatch"):
        reset_lineage.validate_transition(env_b)

    # Ciclo cross-instância A -> B -> A dentro da própria linhagem
    aba_cycle = SelfReferenceEnvelope(
        recursion_depth=2,
        lineage_hashes=(f"inst-a:0x{'1' * 64}", f"inst-b:0x{'2' * 64}", f"inst-a:0x{'3' * 64}"),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(SelfReferenceViolationError, match="self_reference_cross_instance_cycle"):
        aba_cycle.validate(max_depth=MAX_SELF_REFERENCE_DEPTH)


@pytest.mark.parametrize(
    ("bad_hex", "expected_len"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa" + ("\t" * 60) + "bb", 64),
        ("aa" + ("\n" * 60) + "bb", 64),
        ("0xaa" + (" " * 60) + "bb", 64),
        ("A" * 64, 64),
        ("aa" + (" " * 124) + "bb", 128),
        ("aa" + ("\t" * 124) + "bb", 128),
        ("aa" + ("\n" * 124) + "bb", 128),
        ("A" * 128, 128),
    ],
)
def test_graduated_response_is_hex_len_rejects_whitespace_and_uppercase(
    bad_hex: str, expected_len: int
) -> None:
    """Validador _is_hex_len de metacognition.graduated_response deve rejeitar whitespace interno e maiúsculas."""
    from arkhe_runtime.metacognition.graduated_response import _is_hex_len

    assert _is_hex_len(bad_hex, expected_len) is False


@pytest.mark.parametrize(
    "bad_hex",
    [
        "0x" + "aa" + (" " * 60) + "bb",
        "0x" + "aa\t" + ("0" * 60) + "bb",
        "aa" + (" " * 60) + "bb",
        "a" * 64,
    ],
)
def test_teleology_verified_barrier_receipt_hash_rejects_whitespace_bypass(bad_hex: str) -> None:
    """Fail-closed: _validate_verified_barrier_receipt_hash rejeita whitespace interno e ausência de 0x."""
    from arkhe_runtime.teleology.evaluator import _validate_verified_barrier_receipt_hash

    assert _validate_verified_barrier_receipt_hash("0x" + ("a" * 64)) == "0x" + ("a" * 64)
    with pytest.raises(ValueError):
        _validate_verified_barrier_receipt_hash(bad_hex)
