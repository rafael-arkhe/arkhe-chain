from dataclasses import FrozenInstanceError
from types import MappingProxyType
import pytest
from arkhe_runtime.registry import Registry
from arkhe_runtime.metacognition import (
    InterruptAuthority,
    MetacognitiveProfile,
    VerificationOutcome,
)
from arkhe_runtime.metacognition.rollback import Checkpoint, RollbackManager


def test_interrupt_authority():
    authority = InterruptAuthority()

    # Awareness PASS, Recovery FAIL -> Needs interrupt (rollback)
    profile_bad = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority.analyze_profile(profile_bad)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "rollback"

    # Awareness PASS, Recovery PASS -> OK
    profile_good = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    signal = authority.analyze_profile(profile_good)
    assert signal.requires_interrupt is False
    assert signal.suggested_action == "continue"

    # Awareness FAIL, Recovery FAIL (blind collapse) -> Fail-closed interrupt (halt)
    profile_blind = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority.analyze_profile(profile_blind)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "halt"


def test_interrupt_authority_rejects_float_threshold_args():
    with pytest.raises(TypeError):
        InterruptAuthority(ma_threshold=0.6, er_floor=0.4)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "ma,er,expected_action",
    [
        # Discrete rollback and halt matrix
        (VerificationOutcome.PASS, VerificationOutcome.FAIL, "rollback"),
        (VerificationOutcome.FAIL, VerificationOutcome.FAIL, "halt"),
        (VerificationOutcome.FAIL, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, VerificationOutcome.INCONCLUSIVE, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.FAIL, VerificationOutcome.INCONCLUSIVE, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.FAIL, "halt"),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.INCONCLUSIVE, "halt"),
        # Non-enum float, int, bool, None, and string probes -> halt
        (0.9, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, 0.9, "halt"),
        (float("nan"), VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, float("inf"), "halt"),
        (True, VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, False, "halt"),
        (1, VerificationOutcome.PASS, "halt"),
        (None, VerificationOutcome.PASS, "halt"),
        ("pass", VerificationOutcome.PASS, "halt"),
        (VerificationOutcome.PASS, "pass", "halt"),
    ],
)
def test_interrupt_authority_fail_closed_probes(ma, er, expected_action):
    authority = InterruptAuthority()
    signal = authority.analyze_profile(
        MetacognitiveProfile(metacognitive_accuracy=ma, error_recovery=er)
    )
    assert signal.requires_interrupt is True
    assert signal.suggested_action == expected_action


def _make_in_memory_manager(*layer_names: str) -> tuple[RollbackManager, dict[str, dict]]:
    store: dict[str, dict] = {name: {} for name in layer_names}
    manager = RollbackManager()
    for name in layer_names:
        def _capture(_name: str = name):
            return dict(store[_name])

        def _restore(state, _name: str = name):
            store[_name] = dict(state)

        manager.register_layer_hooks(name, _capture, _restore)
    return manager, store


def test_rollback_manager():
    manager, _ = _make_in_memory_manager("layer1", "layer2")

    layer_states = {"layer1": {"x": 1}, "layer2": {"y": 2}}
    manager.save_checkpoint("cp1", layer_states)

    # Modify original to ensure checkpoint was a copy
    layer_states["layer1"]["x"] = 99

    cp = manager.rollback("cp1")
    assert cp.layer_states["layer1"]["x"] == 1

    with pytest.raises(ValueError):
        manager.rollback("non_existent")


def test_rollback_manager_invokes_restore_hooks_with_isolated_copies():
    restored_layer1 = {}
    restored_layer2 = {}

    def restore_l1(state):
        restored_layer1.clear()
        restored_layer1.update(state)
        # Mutate received state to verify checkpoint isolation
        state["x"] = -1

    def restore_l2(state):
        restored_layer2.clear()
        restored_layer2.update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(restored_layer1)},
    )
    manager.register_layer_hooks("layer2", lambda: dict(restored_layer2), restore_l2)
    manager.save_checkpoint("cp1", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    cp = manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}
    assert restored_layer2 == {"y": 20}
    assert cp.layer_states["layer1"]["x"] == 10

    # Second rollback remains idempotent despite mutation in restore_l1
    restored_layer1["x"] = 999
    manager.rollback("cp1")
    assert restored_layer1 == {"x": 10}


def test_rollback_manager_rejects_non_callable_hook():
    manager = RollbackManager()
    with pytest.raises(TypeError):
        manager.register_restore_hook("layer1", "not-callable")  # type: ignore[arg-type]


def test_checkpoint_immutability_and_digest_verification():
    raw = {"layer1": {"x": 1, "items": [1, 2, {"k": "v"}]}}
    cp = Checkpoint("cp1", raw)

    assert len(cp.digest) == 64
    assert cp.verify() is True
    assert isinstance(cp.layer_states, MappingProxyType)
    assert isinstance(cp.layer_states["layer1"], MappingProxyType)
    assert isinstance(cp.layer_states["layer1"]["items"], tuple)
    assert isinstance(cp.layer_states["layer1"]["items"][2], MappingProxyType)

    # Frozen dataclass attributes cannot be reassigned
    with pytest.raises(FrozenInstanceError):
        cp.state_id = "cp2"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        cp.digest = "0" * 64  # type: ignore[misc]

    # Nested containers cannot be mutated
    with pytest.raises(TypeError):
        cp.layer_states["layer1"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        cp.layer_states["layer1"]["x"] = 999  # type: ignore[index]
    with pytest.raises(TypeError):
        cp.layer_states["layer1"]["items"][2]["k"] = "tampered"  # type: ignore[index]

    # Tampered digest fails verify()
    bad_cp = Checkpoint("cp1", raw, digest="0" * 64)
    assert bad_cp.verify() is False


def test_rollback_manager_defensive_copy_isolation_across_repeated_rollbacks():
    manager, _ = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1, "nested": [1, 2]}})

    stored = manager.checkpoints["cp1"]
    cp_first = manager.rollback("cp1")
    cp_second = manager.rollback("cp1")

    assert cp_first is not stored
    assert cp_second is not stored
    assert cp_first is not cp_second
    assert cp_first.layer_states is not stored.layer_states
    assert cp_first.digest == stored.digest == cp_second.digest
    assert cp_first.verify() is True
    assert cp_second.verify() is True
    assert cp_first.layer_states["layer1"]["x"] == 1
    assert cp_second.layer_states["layer1"]["nested"] == (1, 2)


def test_rollback_manager_rejects_duplicate_state_id():
    manager, _ = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    original_digest = manager.checkpoints["cp1"].digest

    with pytest.raises(ValueError, match="already exists"):
        manager.save_checkpoint("cp1", {"layer1": {"x": 2}})

    assert manager.checkpoints["cp1"].digest == original_digest
    assert manager.rollback("cp1").layer_states["layer1"]["x"] == 1


def test_rollback_manager_rejects_non_json_serializable_state():
    manager, _ = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_obj", {"layer1": {"obj": object()}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_set", {"layer1": {"tags": {1, 2}}})

    assert "cp_bad_obj" not in manager.checkpoints
    assert "cp_bad_set" not in manager.checkpoints
    assert manager.current_state_id == "cp1"


def test_rollback_manager_detects_tampered_checkpoint():
    class LiveLayer:
        def __init__(self):
            self.state = {"x": 99}

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            self.state = state

    layer = LiveLayer()
    registry = Registry()
    registry.register("layer1", layer)

    hook_called = False

    def on_restore(_state):
        nonlocal hook_called
        hook_called = True

    manager = RollbackManager(restore_hooks={"layer1": on_restore}, registry=registry)
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert manager.current_state_id == "cp2"

    # Tamper with stored digest via object.__setattr__
    object.__setattr__(manager.checkpoints["cp1"], "digest", "f" * 64)

    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp1")

    assert manager.current_state_id == "cp2"
    assert layer.state == {"x": 99}
    assert hook_called is False

    # Tamper with stored layer_states while keeping old digest
    object.__setattr__(
        manager.checkpoints["cp2"],
        "layer_states",
        MappingProxyType({"layer1": MappingProxyType({"x": 999})}),
    )
    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp2")

    assert layer.state == {"x": 99}
    assert hook_called is False


def test_rollback_manager_restores_live_registry_layers():
    class LiveLayer:
        def __init__(self, initial):
            self.state = initial
            self.restores = 0

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            self.restores += 1
            self.state = state

    memory = LiveLayer({"step": 5, "history": ["a", "b"]})
    planner = LiveLayer({"goal": "drifted"})

    registry = Registry()
    registry.register("memory", memory)
    registry.register("planner", planner)

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint(
        "cp_safe",
        {"memory": {"step": 1, "history": ["init"]}, "planner": {"goal": "safe"}},
    )
    manager.save_checkpoint(
        "cp_later",
        {"memory": {"step": 2, "history": ["init", "step2"]}, "planner": {"goal": "next"}},
    )

    cp = manager.rollback("cp_safe")
    assert manager.current_state_id == "cp_safe"
    assert cp.state_id == "cp_safe"
    assert cp.verify() is True
    assert memory.state == {"step": 1, "history": ["init"]}
    assert planner.state == {"goal": "safe"}
    assert memory.restores == 1
    assert planner.restores == 1

    # Mutate live layer state after rollback and ensure second rollback is isolated
    memory.state["history"].append("corrupted")
    planner.state["goal"] = "corrupted"

    manager.rollback("cp_safe")
    assert memory.state == {"step": 1, "history": ["init"]}
    assert planner.state == {"goal": "safe"}
    assert memory.restores == 2
    assert planner.restores == 2


def test_rollback_manager_registry_failure_does_not_update_current_state_id():
    class LiveLayer:
        def __init__(self, initial):
            self.state = initial

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            self.state = state

    memory = LiveLayer({"step": 99})
    registry = Registry()
    registry.register("memory", memory)

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp_valid", {"memory": {"step": 2}})

    with pytest.raises(ValueError, match="missing from Registry"):
        manager.save_checkpoint("cp_missing_layer", {"memory": {"step": 1}, "unknown": {"v": 2}})

    assert manager.current_state_id == "cp_valid"
    assert memory.state == {"step": 99}


def test_rollback_manager_encapsulates_checkpoints_and_current_state_id():
    manager, _ = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    assert isinstance(manager.checkpoints, MappingProxyType)
    with pytest.raises(TypeError):
        manager.checkpoints["cp2"] = manager.checkpoints["cp1"]  # type: ignore[index]
    with pytest.raises(AttributeError):
        manager.current_state_id = "cp_tampered"  # type: ignore[misc]


def test_rollback_manager_missing_layer_coverage_raises_without_mutating():
    layer1_state = {"x": 100}
    layer1_restore_calls = 0

    def restore_l1(state):
        nonlocal layer1_restore_calls
        layer1_restore_calls += 1
        layer1_state.clear()
        layer1_state.update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(layer1_state)},
    )
    manager.save_checkpoint("cp_valid", {"layer1": {"x": 1}})

    # Unhooked layer2 rejected on save_checkpoint
    with pytest.raises(ValueError, match="layer2"):
        manager.save_checkpoint("cp_unhooked", {"layer1": {"x": 2}, "layer2": {"y": 3}})
    assert layer1_restore_calls == 0
    assert layer1_state == {"x": 100}

    # Layer losing hook coverage before rollback raises ValueError without mutating layer1
    layer2_state = {"y": 200}
    manager.register_layer_hooks(
        "layer2",
        lambda: dict(layer2_state),
        lambda state: layer2_state.update(state),
    )
    manager.save_checkpoint("cp_both", {"layer1": {"x": 2}, "layer2": {"y": 3}})
    del manager._restore_hooks["layer2"]

    with pytest.raises(ValueError, match="layer2"):
        manager.rollback("cp_both")

    assert layer1_restore_calls == 0
    assert layer1_state == {"x": 100}
    assert manager.current_state_id == "cp_both"


def test_rollback_manager_compensates_first_layer_on_second_layer_exception():
    layer1_state = {"x": 10}
    layer2_state = {"y": 20}
    fail_layer2 = False

    def restore_l1(state):
        layer1_state.clear()
        layer1_state.update(state)

    def restore_l2(state):
        if fail_layer2:
            raise RuntimeError("layer2 hardware fault")
        layer2_state.clear()
        layer2_state.update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1, "layer2": restore_l2},
        capture_hooks={
            "layer1": lambda: dict(layer1_state),
            "layer2": lambda: dict(layer2_state),
        },
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 2}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    # Live state drifted before rollback
    layer1_state["x"] = 99
    layer2_state["y"] = 88
    fail_layer2 = True

    with pytest.raises(RuntimeError, match="layer2 hardware fault"):
        manager.rollback("cp1")

    # Layer 1 compensated back to pre-rollback live state; current_state_id unchanged
    assert layer1_state == {"x": 99}
    assert layer2_state == {"y": 88}
    assert manager.current_state_id == "cp2"


def test_rollback_manager_post_restore_digest_mismatch_compensates_to_pre_rollback_state():
    layer1_state = {"x": 10}
    layer2_state = {"y": 20}
    corrupt_layer2_after_restore = False

    def restore_l1(state):
        layer1_state.clear()
        layer1_state.update(state)

    def restore_l2(state):
        layer2_state.clear()
        if corrupt_layer2_after_restore:
            # Simulate stale/non-matching live state after restore
            layer2_state.update({"y": 9999})
        else:
            layer2_state.update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1, "layer2": restore_l2},
        capture_hooks={
            "layer1": lambda: dict(layer1_state),
            "layer2": lambda: dict(layer2_state),
        },
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 2}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    layer1_state["x"] = 42
    layer2_state["y"] = 84
    corrupt_layer2_after_restore = True

    # On compensation, disable corruption so compensation restores pre-rollback cleanly
    orig_restore_l2 = restore_l2

    def restore_l2_with_comp(state):
        nonlocal corrupt_layer2_after_restore
        if corrupt_layer2_after_restore:
            corrupt_layer2_after_restore = False
            layer2_state.clear()
            layer2_state.update({"y": 9999})
        else:
            orig_restore_l2(state)

    manager.register_restore_hook("layer2", restore_l2_with_comp)

    with pytest.raises(ValueError, match="Post-restore digest verification failed"):
        manager.rollback("cp1")

    assert layer1_state == {"x": 42}
    assert layer2_state == {"y": 84}
    assert manager.current_state_id == "cp2"
