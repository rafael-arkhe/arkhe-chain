import sqlite3
from dataclasses import FrozenInstanceError
from types import MappingProxyType
import pytest
from arkhe_runtime.registry import Registry
from arkhe_runtime.metacognition import (
    CheckpointHandle,
    InterruptAuthority,
    KillSwitchEngagedError,
    MetacognitiveProfile,
    RollbackVerificationError,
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


def test_rollback_manager():
    restored = {}
    manager = RollbackManager(
        restore_hooks={
            "layer1": lambda s: restored.__setitem__("layer1", s),
            "layer2": lambda s: restored.__setitem__("layer2", s),
        }
    )

    layer_states = {"layer1": {"x": 1}, "layer2": {"y": 2}}
    saved = manager.save_checkpoint("cp1", layer_states)
    assert isinstance(saved, CheckpointHandle)
    assert saved.handle_token.startswith("chk:")
    assert not hasattr(manager, "checkpoints")

    # Modify original to ensure checkpoint was persisted canonically
    layer_states["layer1"]["x"] = 99

    handle = manager.rollback("cp1")
    assert isinstance(handle, CheckpointHandle)
    assert handle == saved
    assert restored["layer1"]["x"] == 1
    assert restored["layer2"]["y"] == 2

    # current_state_id is read-only
    with pytest.raises(AttributeError):
        manager.current_state_id = "tampered"  # type: ignore[misc]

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

    manager = RollbackManager(restore_hooks={"layer1": restore_l1})
    manager.register_restore_hook("layer2", restore_l2)
    manager.save_checkpoint("cp1", {"layer1": {"x": 10}, "layer2": {"y": 20}})

    handle = manager.rollback("cp1")
    assert isinstance(handle, CheckpointHandle)
    assert restored_layer1 == {"x": 10}
    assert restored_layer2 == {"y": 20}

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

    assert ":" in cp.digest and len(cp.digest.split(":", 1)[1]) == 64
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
    observed = []
    manager = RollbackManager(
        restore_hooks={"layer1": lambda state: observed.append(state)}
    )
    saved = manager.save_checkpoint("cp1", {"layer1": {"x": 1, "nested": [1, 2]}})

    assert isinstance(manager.handles, MappingProxyType)
    with pytest.raises(TypeError):
        manager.handles["cp1"] = saved  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        saved.state_id = "tampered"  # type: ignore[misc]

    h_first = manager.rollback("cp1")
    h_second = manager.rollback("cp1")

    assert h_first == saved == h_second
    assert observed[0] is not observed[1]
    assert observed[0] == {"x": 1, "nested": [1, 2]}
    assert observed[1] == {"x": 1, "nested": [1, 2]}


def test_rollback_manager_rejects_duplicate_state_id():
    restored = {}
    manager = RollbackManager(
        restore_hooks={"layer1": lambda s: restored.update(s)}
    )
    first = manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(ValueError, match="already exists"):
        manager.save_checkpoint("cp1", {"layer1": {"x": 2}})

    assert manager.handles["cp1"].digest == first.digest
    manager.rollback("cp1")
    assert restored["x"] == 1


def test_rollback_manager_rejects_non_json_serializable_state():
    manager = RollbackManager()
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_obj", {"layer1": {"obj": object()}})

    with pytest.raises(TypeError):
        manager.save_checkpoint("cp_bad_set", {"layer1": {"tags": {1, 2}}})

    assert "cp_bad_obj" not in manager.handles
    assert "cp_bad_set" not in manager.handles
    assert manager.current_state_id == "cp1"


def test_rollback_manager_detects_tampered_checkpoint():
    class LiveLayer:
        def __init__(self):
            self.state = {"x": 99}

        def capture_state(self):
            return self.state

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

    # Tamper with persisted digest directly in SQLite WAL
    with sqlite3.connect(str(manager.db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET payload_digest = ? WHERE checkpoint_id = ?",
            ("blake3:" + "f" * 64, "cp1"),
        )
        conn.commit()

    with pytest.raises(ValueError, match="integrity verification"):
        manager.rollback("cp1")

    assert manager.current_state_id == "cp2"
    assert layer.state == {"x": 99}
    assert hook_called is False

    # Tamper with persisted payload JSON while keeping old digest
    with sqlite3.connect(str(manager.db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET payload_json = ? WHERE checkpoint_id = ?",
            ('{"layer1":{"x":999}}', "cp2"),
        )
        conn.commit()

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
            return self.state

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

    handle = manager.rollback("cp_safe")
    assert manager.current_state_id == "cp_safe"
    assert handle.state_id == "cp_safe"
    assert handle.layer_names == ("memory", "planner")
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
            return self.state

        def restore_state(self, state):
            self.state = state

    memory = LiveLayer({"step": 99})
    registry = Registry()
    registry.register("memory", memory)

    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp_missing_layer", {"memory": {"step": 1}, "unknown": {"v": 2}})
    manager.save_checkpoint("cp_valid", {"memory": {"step": 2}})

    with pytest.raises(KeyError):
        manager.rollback("cp_missing_layer")

    assert manager.current_state_id == "cp_valid"
    assert memory.state == {"step": 99}


def test_rollback_compensates_mid_restore_exception_and_engages_kill_switch_on_split_brain():
    class HealthyLayer:
        def __init__(self, initial):
            self.state = initial

        def capture_state(self):
            return self.state

        def restore_state(self, state):
            self.state = state

    class FlakyLayer:
        def __init__(self, initial, fail_mode="first_restore"):
            self.state = initial
            self.fail_mode = fail_mode

        def capture_state(self):
            return self.state

        def restore_state(self, state):
            if self.fail_mode == "first_restore":
                self.fail_mode = "ok"
                raise RuntimeError("transient restore failure")
            if self.fail_mode == "corrupt_always":
                self.state = {"corrupted": True}
                return
            self.state = state

    # Case 1: Mid-restore exception compensated cleanly -> pre-restore state intact, kill switch stays off
    layer_a = HealthyLayer({"step": 5})
    layer_b = FlakyLayer({"step": 5}, fail_mode="first_restore")
    registry = Registry()
    registry.register("a", layer_a)
    registry.register("b", layer_b)
    manager = RollbackManager(registry=registry)
    manager.save_checkpoint("cp1", {"a": {"step": 1}, "b": {"step": 1}})
    manager.save_checkpoint("cp2", {"a": {"step": 5}, "b": {"step": 5}})

    with pytest.raises(RollbackVerificationError, match="compensated"):
        manager.rollback("cp1")
    assert layer_a.state == {"step": 5}
    assert layer_b.state == {"step": 5}
    assert manager.kill_switch_engaged is False

    # Case 2: Uncompensated split-brain (corrupts live state on restore and compensation) -> L2 kill switch engages!
    layer_b.fail_mode = "corrupt_always"
    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager.rollback("cp1")
    assert manager.kill_switch_engaged is True

    # Subsequent rollbacks are blocked fail-closed by the persisted L2 kill switch
    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager.rollback("cp2")
