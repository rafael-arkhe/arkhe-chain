import copy
import sqlite3
import threading
from dataclasses import FrozenInstanceError
from types import MappingProxyType

import pytest
from arkhe_runtime.metacognition import (
    CheckpointHandle,
    InterruptAuthority,
    KillSwitchEngagedError,
    MetacognitiveProfile,
    RollbackVerificationError,
    VerificationOutcome,
)
from arkhe_runtime.metacognition.rollback import Checkpoint, RollbackManager
from arkhe_runtime.registry import Registry


def test_interrupt_authority():
    # Awareness PASS, Recovery PASS -> OK
    authority_ok = InterruptAuthority()
    profile_good = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    signal = authority_ok.analyze_profile(profile_good)
    assert signal.requires_interrupt is False
    assert signal.suggested_action == "continue"

    # Awareness PASS, Recovery FAIL -> Needs interrupt (rollback)
    authority_rb = InterruptAuthority()
    profile_bad = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority_rb.analyze_profile(profile_bad)
    assert signal.requires_interrupt is True
    assert signal.suggested_action == "rollback"

    # Awareness FAIL, Recovery FAIL (blind collapse) -> Fail-closed interrupt (halt)
    authority_halt = InterruptAuthority()
    profile_blind = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )
    signal = authority_halt.analyze_profile(profile_blind)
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
    manager, restored = _make_in_memory_manager("layer1", "layer2")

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

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(restored_layer1)},
    )
    manager.register_layer_hooks("layer2", lambda: dict(restored_layer2), restore_l2)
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
        restore_hooks={"layer1": lambda state: observed.append(state)},
        capture_hooks={"layer1": lambda: copy.deepcopy(observed[-1]) if observed else {}},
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
        restore_hooks={"layer1": lambda s: restored.update(s)},
        capture_hooks={"layer1": lambda: dict(restored)},
    )
    first = manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    with pytest.raises(ValueError, match="already exists"):
        manager.save_checkpoint("cp1", {"layer1": {"x": 2}})

    assert manager.handles["cp1"].digest == first.digest
    manager.rollback("cp1")
    assert restored["x"] == 1


def test_rollback_manager_rejects_non_json_serializable_state():
    manager, _ = _make_in_memory_manager("layer1")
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


def test_rollback_manager_encapsulates_handles_and_current_state_id():
    manager, _ = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    assert isinstance(manager.handles, MappingProxyType)
    with pytest.raises(TypeError):
        manager.handles["cp2"] = manager.handles["cp1"]  # type: ignore[index]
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
        nonlocal fail_layer2
        if fail_layer2:
            fail_layer2 = False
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

    with pytest.raises(RollbackVerificationError, match="layer2 hardware fault"):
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


def test_rollback_manager_rejects_unpaired_restore_hook_at_construction():
    live = {"x": 100}
    restore_calls = 0

    def restore_l1(state):
        nonlocal restore_calls
        restore_calls += 1
        live.clear()
        live.update(state)

    with pytest.raises(RollbackVerificationError, match="capture_callback"):
        RollbackManager(restore_hooks={"layer1": restore_l1})

    manager = RollbackManager()
    with pytest.raises(RollbackVerificationError, match="capture_callback"):
        manager.register_restore_hook("layer1", restore_l1)

    assert restore_calls == 0
    assert live == {"x": 100}


def test_rollback_manager_fails_closed_when_capture_hook_removed_at_runtime():
    live = {"x": 100}
    restore_calls = 0

    def restore_l1(state):
        nonlocal restore_calls
        restore_calls += 1
        live.clear()
        live.update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(live)},
    )

    # Removing capture hook before save_checkpoint must fail closed
    del manager._capture_hooks["layer1"]
    with pytest.raises(RollbackVerificationError, match="capture_hook"):
        manager.save_checkpoint("cp_no_capture", {"layer1": {"x": 1}})
    assert "cp_no_capture" not in manager.handles
    assert restore_calls == 0
    assert live == {"x": 100}

    # Re-register capture hook, save checkpoint, then remove capture hook -> rollback must fail closed
    manager.register_capture_hook("layer1", lambda: dict(live))
    manager.save_checkpoint("cp_valid", {"layer1": {"x": 1}})
    del manager._capture_hooks["layer1"]

    with pytest.raises(RollbackVerificationError, match="capture_hook"):
        manager.rollback("cp_valid")

    assert restore_calls == 0
    assert live == {"x": 100}
    with sqlite3.connect(str(manager.db_path)) as conn:
        rows = conn.execute("SELECT phase FROM cognitive_rollback_journal").fetchall()
    assert rows == []


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf")])
def test_rollback_recovers_cleanly_from_nan_or_inf_live_state(bad_value):
    live = {"layer1": {"x": 1.0}}
    manager = RollbackManager(
        restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
    )
    saved = manager.save_checkpoint("cp_clean", {"layer1": {"x": 1.0}})

    # Corrupt live layer with NaN or Inf
    live["layer1"]["x"] = bad_value

    restored = manager.rollback("cp_clean")
    assert restored == saved
    assert live["layer1"] == {"x": 1.0}
    assert manager.kill_switch_engaged is False

    with sqlite3.connect(str(manager.db_path)) as conn:
        row = conn.execute(
            "SELECT phase, target_live_digest, observed_live_digest "
            "FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    phase, expected_digest, observed_digest = row
    assert phase == "COMMITTED"
    assert observed_digest == expected_digest


def test_rollback_engages_kill_switch_if_restore_fails_after_nan_corruption():
    live = {"layer1": {"x": 1.0}}
    fail_restore = False

    def restore_l1(state):
        if fail_restore:
            raise RuntimeError("restore failed under NaN corruption")
        live["layer1"].clear()
        live["layer1"].update(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
    )
    manager.save_checkpoint("cp_clean", {"layer1": {"x": 1.0}})

    live["layer1"]["x"] = float("nan")
    fail_restore = True

    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager.rollback("cp_clean")

    assert manager.kill_switch_engaged is True
    with sqlite3.connect(str(manager.db_path)) as conn:
        row = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()
    assert row == ("HALTED_SPLIT_BRAIN",)


def test_commit_rollback_rejects_concurrent_kill_switch_and_non_prepared_rows():
    manager, _ = _make_in_memory_manager("layer1")
    h1 = manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert manager.current_state_id == "cp2"

    rollback_id, handle, _target, expected_live_digest = manager._backend.prepare_rollback(
        "cp1", {"layer1"}
    )
    assert handle == h1

    # Engage kill switch concurrently between prepare_rollback and commit_rollback
    manager._backend.engage_kill_switch("test-operator", "concurrent_halt")

    with pytest.raises(KillSwitchEngagedError):
        manager._backend.commit_rollback(rollback_id, handle, expected_live_digest)

    # Active checkpoint pointer must remain unchanged
    assert manager.current_state_id == "cp2"

    # Separate manager: committing an already-committed (non-PREPARED) rollback_id must fail
    manager2, _ = _make_in_memory_manager("layer1")
    h2_first = manager2.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager2.save_checkpoint("cp2", {"layer1": {"x": 2}})
    rb_id, rb_handle, _t, rb_digest = manager2._backend.prepare_rollback("cp1", {"layer1"})
    manager2._backend.commit_rollback(rb_id, rb_handle, rb_digest)
    assert manager2.current_state_id == "cp1"

    with pytest.raises(RollbackVerificationError, match="PREPARED"):
        manager2._backend.commit_rollback(rb_id, h2_first, rb_digest)


def test_rollback_manager_serializes_concurrent_rollbacks():
    manager, store = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    errors: list[Exception] = []

    def worker(target: str) -> None:
        try:
            for _ in range(5):
                manager.rollback(target)
        except Exception as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=("cp1",)),
        threading.Thread(target=worker, args=("cp2",)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert errors == []
    assert store["layer1"] in ({"x": 1}, {"x": 2})


def test_rollback_handles_sqlite_error_and_concurrent_kill_switch_during_commit(monkeypatch):
    # Case 1: SQLite OperationalError during commit_rollback -> compensates cleanly, no PREPARED row
    manager, store = _make_in_memory_manager("layer1", "layer2")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}, "layer2": {"y": 2}})
    store["layer1"] = {"x": 20}
    store["layer2"] = {"y": 20}

    def fail_sqlite_commit(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(manager._backend, "commit_rollback", fail_sqlite_commit)

    with pytest.raises(RollbackVerificationError, match="compensated"):
        manager.rollback("cp1")

    assert store == {"layer1": {"x": 20}, "layer2": {"y": 20}}
    assert manager.kill_switch_engaged is False
    assert manager.has_prepared_rollback is False
    assert manager.current_state_id == "cp2"
    with sqlite3.connect(str(manager.db_path)) as conn:
        prepared = conn.execute(
            "SELECT COUNT(*) FROM cognitive_rollback_journal WHERE phase = 'PREPARED'"
        ).fetchone()[0]
        last_phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert prepared == 0
    assert last_phase == "COMPENSATED"

    # Case 2: SQLite error during commit_rollback when compensation fails -> engages kill switch
    live_state = {"x": 2}
    fail_second_restore = False

    def restore_l1(state):
        nonlocal fail_second_restore
        if fail_second_restore:
            raise RuntimeError("compensation failed")
        live_state.clear()
        live_state.update(state)
        fail_second_restore = True

    manager_ks = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(live_state)},
    )
    manager_ks.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager_ks.save_checkpoint("cp2", {"layer1": {"x": 2}})
    monkeypatch.setattr(manager_ks._backend, "commit_rollback", fail_sqlite_commit)

    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager_ks.rollback("cp1")

    assert manager_ks.kill_switch_engaged is True
    assert manager_ks.has_prepared_rollback is False
    with sqlite3.connect(str(manager_ks.db_path)) as conn:
        prepared = conn.execute(
            "SELECT COUNT(*) FROM cognitive_rollback_journal WHERE phase = 'PREPARED'"
        ).fetchone()[0]
        last_phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert prepared == 0
    assert last_phase == "HALTED_SPLIT_BRAIN"

    # Case 3: Concurrent kill switch engaged right before commit_rollback -> HALTED_SPLIT_BRAIN & re-raise
    manager_conc, store_conc = _make_in_memory_manager("layer1")
    manager_conc.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager_conc.save_checkpoint("cp2", {"layer1": {"x": 2}})
    store_conc["layer1"] = {"x": 2}

    orig_commit = manager_conc._backend.commit_rollback

    def commit_after_kill_switch(
        rollback_id,
        handle,
        observed_digest,
        *,
        owner_id=None,
        fencing_epoch=None,
    ):
        manager_conc._backend.engage_kill_switch("test-operator", "concurrent_halt")
        return orig_commit(
            rollback_id,
            handle,
            observed_digest,
            owner_id=owner_id,
            fencing_epoch=fencing_epoch,
        )

    monkeypatch.setattr(manager_conc._backend, "commit_rollback", commit_after_kill_switch)

    with pytest.raises(KillSwitchEngagedError):
        manager_conc.rollback("cp1")

    assert manager_conc.kill_switch_engaged is True
    assert manager_conc.has_prepared_rollback is False
    assert manager_conc.current_state_id == "cp2"
    with sqlite3.connect(str(manager_conc.db_path)) as conn:
        prepared = conn.execute(
            "SELECT COUNT(*) FROM cognitive_rollback_journal WHERE phase = 'PREPARED'"
        ).fetchone()[0]
        last_phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert prepared == 0
    assert last_phase == "HALTED_SPLIT_BRAIN"


def test_save_checkpoint_rejects_write_while_prepared_row_exists():
    manager, _store = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert manager.current_state_id == "cp2"
    assert manager.has_prepared_rollback is False

    # Create an orphaned PREPARED row without committing
    manager._backend.prepare_rollback("cp1", {"layer1"})
    assert manager.has_prepared_rollback is True

    # has_prepared_rollback is read-only
    with pytest.raises(AttributeError):
        manager.has_prepared_rollback = False  # type: ignore[misc]

    # save_checkpoint must reject writes and leave active state untouched
    with pytest.raises(RollbackVerificationError, match="PREPARED"):
        manager.save_checkpoint("cp3", {"layer1": {"x": 3}})

    assert manager.current_state_id == "cp2"
    assert "cp3" not in manager.handles


def test_reconcile_prepared_rollback_all_outcomes():
    # No PREPARED row -> returns None cleanly
    manager_clean, _ = _make_in_memory_manager("layer1")
    manager_clean.save_checkpoint("cp1", {"layer1": {"x": 1}})
    assert manager_clean.reconcile_prepared_rollback() is None
    assert manager_clean.has_prepared_rollback is False
    assert manager_clean.kill_switch_engaged is False

    # Outcome 1: Live state matches target -> COMMITTED and updates cognitive_checkpoint_active
    manager_commit, store_commit = _make_in_memory_manager("layer1", "layer2")
    manager_commit.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 1}})
    manager_commit.save_checkpoint("cp2", {"layer1": {"x": 2}, "layer2": {"y": 2}})
    manager_commit._backend.prepare_rollback("cp1", {"layer1", "layer2"})
    store_commit["layer1"] = {"x": 1}
    store_commit["layer2"] = {"y": 1}

    assert manager_commit.has_prepared_rollback is True
    assert manager_commit.reconcile_prepared_rollback() == "COMMITTED"
    assert manager_commit.has_prepared_rollback is False
    assert manager_commit.kill_switch_engaged is False
    assert manager_commit.current_state_id == "cp1"
    with sqlite3.connect(str(manager_commit.db_path)) as conn:
        phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert phase == "COMMITTED"

    # Outcome 2: Live state matches previous checkpoint -> COMPENSATED, active stays previous
    manager_comp, store_comp = _make_in_memory_manager("layer1", "layer2")
    manager_comp.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 1}})
    manager_comp.save_checkpoint("cp2", {"layer1": {"x": 2}, "layer2": {"y": 2}})
    manager_comp._backend.prepare_rollback("cp1", {"layer1", "layer2"})
    store_comp["layer1"] = {"x": 2}
    store_comp["layer2"] = {"y": 2}

    assert manager_comp.reconcile_prepared_rollback() == "COMPENSATED"
    assert manager_comp.has_prepared_rollback is False
    assert manager_comp.kill_switch_engaged is False
    assert manager_comp.current_state_id == "cp2"
    with sqlite3.connect(str(manager_comp.db_path)) as conn:
        phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert phase == "COMPENSATED"

    # Outcome 3: Live state matches neither target nor previous -> HALTED_SPLIT_BRAIN + kill switch
    manager_halt, store_halt = _make_in_memory_manager("layer1", "layer2")
    manager_halt.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 1}})
    manager_halt.save_checkpoint("cp2", {"layer1": {"x": 2}, "layer2": {"y": 2}})
    manager_halt._backend.prepare_rollback("cp1", {"layer1", "layer2"})
    # Split-brain: layer1 has cp1, layer2 still has cp2
    store_halt["layer1"] = {"x": 1}
    store_halt["layer2"] = {"y": 2}

    assert manager_halt.reconcile_prepared_rollback() == "HALTED_SPLIT_BRAIN"
    assert manager_halt.has_prepared_rollback is False
    assert manager_halt.kill_switch_engaged is True
    assert manager_halt.current_state_id == "cp2"
    with sqlite3.connect(str(manager_halt.db_path)) as conn:
        phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert phase == "HALTED_SPLIT_BRAIN"


@pytest.mark.parametrize(
    "tampered_layer_names_json",
    [
        "[]",
        '["layer1"]',
        '["layer2", "layer1"]',
        '["layer1", "layer2", "layer3"]',
        '{"layer1": true}',
        "not-json",
    ],
)
def test_tampered_layer_names_json_rejected_before_any_live_mutation(tampered_layer_names_json):
    live = {"layer1": {"x": 99}, "layer2": {"y": 99}}
    mutations = 0

    def _make_restore(name: str):
        def _restore(state):
            nonlocal mutations
            mutations += 1
            live[name] = dict(state)

        return _restore

    manager = RollbackManager(
        restore_hooks={"layer1": _make_restore("layer1"), "layer2": _make_restore("layer2")},
        capture_hooks={
            "layer1": lambda: dict(live["layer1"]),
            "layer2": lambda: dict(live["layer2"]),
        },
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}, "layer2": {"y": 2}})

    with sqlite3.connect(str(manager.db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET layer_names_json = ? WHERE checkpoint_id = ?",
            (tampered_layer_names_json, "cp1"),
        )
        conn.commit()

    with pytest.raises(RollbackVerificationError):
        manager._backend.prepare_rollback("cp1", {"layer1", "layer2"})

    with pytest.raises(RollbackVerificationError):
        manager.rollback("cp1")

    with pytest.raises(RollbackVerificationError):
        _ = manager.handles

    assert mutations == 0
    assert live == {"layer1": {"x": 99}, "layer2": {"y": 99}}
    assert manager.has_prepared_rollback is False


def test_rollback_clears_in_flight_state_on_success_and_failures(monkeypatch):
    # 1. Successful rollback sets in-flight state during restore and resets both to None afterwards.
    live = {"layer1": {"x": 2}}
    observed_during_restore: dict[str, object] = {}

    def restore_ok(state):
        observed_during_restore["active_state_id"] = manager.active_rollback_state_id
        observed_during_restore["in_flight_id"] = manager._backend._in_flight_rollback_id
        live["layer1"] = dict(state)

    manager = RollbackManager(
        restore_hooks={"layer1": restore_ok},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})

    handle = manager.rollback("cp1")
    assert handle.state_id == "cp1"
    assert observed_during_restore["active_state_id"] == "cp1"
    assert observed_during_restore["in_flight_id"] is not None
    assert manager.active_rollback_state_id is None
    assert manager._backend._in_flight_rollback_id is None

    # 2. Failed rollback (mid-restore exception -> compensated) resets both to None.
    live_fail = {"layer1": {"x": 2}}
    should_fail = True

    def restore_fail(state):
        nonlocal should_fail
        if should_fail:
            should_fail = False
            raise RuntimeError("boom during restore")
        live_fail["layer1"] = dict(state)

    manager_restore_fail = RollbackManager(
        restore_hooks={"layer1": restore_fail},
        capture_hooks={"layer1": lambda: dict(live_fail["layer1"])},
    )
    manager_restore_fail.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager_restore_fail.save_checkpoint("cp2", {"layer1": {"x": 2}})

    with pytest.raises(RollbackVerificationError, match="compensated"):
        manager_restore_fail.rollback("cp1")
    assert manager_restore_fail.active_rollback_state_id is None
    assert manager_restore_fail._backend._in_flight_rollback_id is None

    # 3. Failed rollback (sqlite3.OperationalError during commit_rollback) resets both to None.
    manager_sql, store_sql = _make_in_memory_manager("layer1")
    manager_sql.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager_sql.save_checkpoint("cp2", {"layer1": {"x": 2}})
    store_sql["layer1"] = {"x": 2}

    def fail_sqlite_commit(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(manager_sql._backend, "commit_rollback", fail_sqlite_commit)

    with pytest.raises(RollbackVerificationError, match="compensated"):
        manager_sql.rollback("cp1")
    assert manager_sql.active_rollback_state_id is None
    assert manager_sql._backend._in_flight_rollback_id is None

    # 4. Failed rollback (KillSwitchEngagedError during commit_rollback) resets both to None.
    manager_ks, store_ks = _make_in_memory_manager("layer1")
    manager_ks.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager_ks.save_checkpoint("cp2", {"layer1": {"x": 2}})
    store_ks["layer1"] = {"x": 2}

    orig_commit = manager_ks._backend.commit_rollback

    def engage_ks_then_commit(
        rollback_id,
        handle,
        observed_digest,
        *,
        owner_id=None,
        fencing_epoch=None,
    ):
        manager_ks._backend.engage_kill_switch("test-operator", "concurrent_halt")
        return orig_commit(
            rollback_id,
            handle,
            observed_digest,
            owner_id=owner_id,
            fencing_epoch=fencing_epoch,
        )

    monkeypatch.setattr(manager_ks._backend, "commit_rollback", engage_ks_then_commit)

    with pytest.raises(KillSwitchEngagedError):
        manager_ks.rollback("cp1")
    assert manager_ks.active_rollback_state_id is None
    assert manager_ks._backend._in_flight_rollback_id is None


def test_containment_status_and_has_prepared_lease_atomic_snapshot():
    from arkhe_runtime.metacognition import ContainmentStatus

    manager, _store = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})

    clean = manager.containment_status()
    assert isinstance(clean, ContainmentStatus)
    assert clean.kill_switch_engaged is False
    assert clean.has_prepared_lease is False
    assert clean.blocked is False
    assert manager.has_prepared_lease is False

    manager._backend.prepare_rollback("cp1", {"layer1"})
    prepared = manager.containment_status()
    assert prepared.kill_switch_engaged is False
    assert prepared.has_prepared_lease is True
    assert prepared.blocked is True
    assert prepared.prepared_rollback_id is not None
    assert prepared.prepared_owner_id == manager.owner_id
    assert prepared.prepared_fencing_epoch is not None
    assert manager.has_prepared_lease is True

    manager._backend.engage_kill_switch("test-op", "both_active")
    both = manager.containment_status()
    assert both.kill_switch_engaged is True
    assert both.has_prepared_lease is True
    assert both.blocked is True


def test_reconcile_prepared_rollback_refuses_live_cross_owner_lease_and_recovers_stale(tmp_path):
    db_path = tmp_path / "shared_lease.db"
    store_a = {"layer1": {"x": 2}}
    store_b = {"layer1": {"x": 2}}

    worker_a = RollbackManager(
        restore_hooks={"layer1": lambda s: store_a.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(store_a["layer1"])},
        db_path=db_path,
        owner_id="worker-a",
        lease_ttl_seconds=60,
    )
    worker_b = RollbackManager(
        restore_hooks={"layer1": lambda s: store_b.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(store_b["layer1"])},
        db_path=db_path,
        owner_id="worker-b",
        lease_ttl_seconds=60,
    )
    worker_a.save_checkpoint("cp1", {"layer1": {"x": 1}})
    worker_a.save_checkpoint("cp2", {"layer1": {"x": 2}})

    # Worker A acquires a live PREPARED lease.
    rollback_id, _handle, _states, _digest = worker_a._backend.prepare_rollback("cp1", {"layer1"})

    # Worker B must refuse to overwrite Worker A's live lease.
    with pytest.raises(RollbackVerificationError, match="live|active|owner"):
        worker_b.reconcile_prepared_rollback()
    assert worker_a.has_prepared_lease is True
    assert worker_b.kill_switch_engaged is False

    # Expire Worker A's lease -> Worker B can now fence and reconcile it cleanly.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rollback_id,),
        )
        conn.commit()

    assert worker_b.reconcile_prepared_rollback() == "COMPENSATED"
    assert worker_b.has_prepared_lease is False
    assert worker_b.kill_switch_engaged is False


def test_compensate_engages_kill_switch_when_record_rollback_failure_loses_fencing(monkeypatch):
    manager, store = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    store["layer1"] = {"x": 2}

    def fail_commit_fencing(*_args, **_kwargs):
        # Simulate another worker stealing/committing the row before our commit.
        with sqlite3.connect(str(manager.db_path)) as conn:
            conn.execute(
                "UPDATE cognitive_rollback_journal SET phase = 'COMMITTED', fencing_epoch = fencing_epoch + 1 WHERE phase = 'PREPARED'"
            )
            conn.commit()
        raise RollbackVerificationError("fencing mismatch on commit")

    monkeypatch.setattr(manager._backend, "commit_rollback", fail_commit_fencing)

    with pytest.raises(KillSwitchEngagedError, match="fencing|kill switch"):
        manager.rollback("cp1")
    assert manager.kill_switch_engaged is True


def test_recover_stale_lease_engages_kill_switch_on_fencing_mismatch_during_compensated(
    monkeypatch, tmp_path
):
    db_path = tmp_path / "recovery_fence.db"
    store = {"layer1": {"x": 2}}
    worker_a = RollbackManager(
        restore_hooks={"layer1": lambda s: store.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(store["layer1"])},
        db_path=db_path,
        owner_id="worker-a",
        lease_ttl_seconds=60,
    )
    worker_a.save_checkpoint("cp1", {"layer1": {"x": 1}})
    worker_a.save_checkpoint("cp2", {"layer1": {"x": 2}})
    rollback_id, _handle, _states, _digest = worker_a._backend.prepare_rollback("cp1", {"layer1"})
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rollback_id,),
        )
        conn.commit()

    worker_b = RollbackManager(
        restore_hooks={"layer1": lambda s: store.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(store["layer1"])},
        db_path=db_path,
        owner_id="worker-b",
        lease_ttl_seconds=60,
    )
    # Re-create an expired PREPARED lease after worker_b.__init__ ran recovery.
    worker_a.save_checkpoint("cp3", {"layer1": {"x": 2}})
    rb2, _h2, _s2, _d2 = worker_a._backend.prepare_rollback("cp1", {"layer1"})
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rb2,),
        )
        conn.commit()

    monkeypatch.setattr(worker_b._backend, "record_rollback_failure", lambda *a, **kw: 0)

    with pytest.raises(KillSwitchEngagedError, match="fencing|kill switch"):
        worker_b.recover_stale_lease()
    assert worker_b.kill_switch_engaged is True


def test_rollback_fencing_conflict_during_commit_engages_kill_switch(monkeypatch):
    manager, store = _make_in_memory_manager("layer1")
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})
    store["layer1"] = {"x": 2}

    orig_commit = manager._backend.commit_rollback

    def fence_by_other_worker_then_commit(
        rollback_id,
        handle,
        observed_digest,
        *,
        owner_id=None,
        fencing_epoch=None,
    ):
        # Simulate another worker fencing and committing the PREPARED row before this worker commits
        with sqlite3.connect(str(manager.db_path)) as conn:
            conn.execute(
                """
                UPDATE cognitive_rollback_journal
                SET owner_id = 'other-worker',
                    fencing_epoch = fencing_epoch + 1,
                    phase = 'COMMITTED'
                WHERE rollback_id = ?
                """,
                (rollback_id,),
            )
            conn.commit()
        return orig_commit(
            rollback_id,
            handle,
            observed_digest,
            owner_id=owner_id,
            fencing_epoch=fencing_epoch,
        )

    monkeypatch.setattr(manager._backend, "commit_rollback", fence_by_other_worker_then_commit)

    with pytest.raises(KillSwitchEngagedError):
        manager.rollback("cp1")

    assert manager.kill_switch_engaged is True


def test_recover_stale_lease_engages_kill_switch_on_compensated_fencing_conflict(
    tmp_path, monkeypatch
):
    db_path = tmp_path / "stale_fence.sqlite3"
    live = {"layer1": {"x": 2}}
    worker_a = RollbackManager(
        restore_hooks={"layer1": lambda st: live.__setitem__("layer1", dict(st))},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="worker-a",
        lease_ttl_seconds=60,
    )
    worker_a.save_checkpoint("cp1", {"layer1": {"x": 1}})
    worker_a.save_checkpoint("cp2", {"layer1": {"x": 2}})
    rollback_id, _, _, _ = worker_a._backend.prepare_rollback("cp1", {"layer1"})

    # Expire worker_a's lease so worker_b fences it
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rollback_id,),
        )
        conn.commit()

    worker_b = RollbackManager(
        restore_hooks={"layer1": lambda st: live.__setitem__("layer1", dict(st))},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="worker-b",
        lease_ttl_seconds=60,
    )
    # Re-create an expired PREPARED row to test worker_b.recover_stale_lease() explicitly
    # (constructor already recovered the first one cleanly).
    assert worker_b.has_prepared_rollback is False
    rb2, _, _, _ = worker_a._backend.prepare_rollback("cp1", {"layer1"})
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rb2,),
        )
        conn.commit()

    orig_record_failure = worker_b._backend.record_rollback_failure

    def simulate_fencing_loss_on_compensated(
        rollback_id_arg,
        phase,
        reason,
        *,
        observed_live_digest=None,
        owner_id=None,
        fencing_epoch=None,
    ):
        if phase == "COMPENSATED":
            return 0
        return orig_record_failure(
            rollback_id_arg,
            phase,
            reason,
            observed_live_digest=observed_live_digest,
            owner_id=owner_id,
            fencing_epoch=fencing_epoch,
        )

    monkeypatch.setattr(
        worker_b._backend, "record_rollback_failure", simulate_fencing_loss_on_compensated
    )

    result = worker_b.recover_stale_lease()
    assert result == "HALTED_SPLIT_BRAIN"
    assert worker_b.kill_switch_engaged is True


def test_reconcile_prepared_rollback_rejects_active_cross_owner_and_fences_expired(tmp_path):
    db_path = tmp_path / "reconcile_fence.sqlite3"
    live = {"layer1": {"x": 2}}

    worker_a = RollbackManager(
        restore_hooks={"layer1": lambda st: live.__setitem__("layer1", dict(st))},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="worker-a",
        lease_ttl_seconds=300,
    )
    worker_a.save_checkpoint("cp1", {"layer1": {"x": 1}})
    worker_a.save_checkpoint("cp2", {"layer1": {"x": 2}})

    worker_b = RollbackManager(
        restore_hooks={"layer1": lambda st: live.__setitem__("layer1", dict(st))},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="worker-b",
        lease_ttl_seconds=300,
    )

    rollback_id, _, _, _ = worker_a._backend.prepare_rollback("cp1", {"layer1"})
    with sqlite3.connect(str(db_path)) as conn:
        orig_epoch = conn.execute(
            "SELECT fencing_epoch FROM cognitive_rollback_journal WHERE rollback_id = ?",
            (rollback_id,),
        ).fetchone()[0]

    # 1. Another live worker MUST NOT overwrite an active unexpired PREPARED lease
    with pytest.raises(RollbackVerificationError):
        worker_b.reconcile_prepared_rollback()

    assert worker_b.has_prepared_rollback is True
    assert worker_b.kill_switch_engaged is False

    # 2. Once expired, worker_b fences by incrementing fencing_epoch and reconciles cleanly
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = 1 WHERE rollback_id = ?",
            (rollback_id,),
        )
        conn.commit()

    assert worker_b.reconcile_prepared_rollback() == "COMPENSATED"
    assert worker_b.has_prepared_rollback is False
    assert worker_b.kill_switch_engaged is False
    with sqlite3.connect(str(db_path)) as conn:
        row_owner, row_epoch, row_phase = conn.execute(
            "SELECT owner_id, fencing_epoch, phase FROM cognitive_rollback_journal WHERE rollback_id = ?",
            (rollback_id,),
        ).fetchone()
    assert row_owner == "worker-b"
    assert row_epoch == orig_epoch + 1
    assert row_phase == "COMPENSATED"

    # 3. Same non-in-flight owner can still reconcile its own orphaned unexpired lease
    rb_same, _, _, _ = worker_a._backend.prepare_rollback("cp1", {"layer1"})
    assert worker_a.has_prepared_lease is True
    assert worker_a.reconcile_prepared_rollback() == "COMPENSATED"
    assert worker_a.has_prepared_lease is False
    with sqlite3.connect(str(db_path)) as conn:
        same_phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal WHERE rollback_id = ?",
            (rb_same,),
        ).fetchone()[0]
    assert same_phase == "COMPENSATED"


def _crc32c_reference(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F63B78
            else:
                crc >>= 1
    return (~crc) & 0xFFFFFFFF


def test_rollback_manager_split_brain_syncs_shm_kill_switch(tmp_path, monkeypatch):
    import struct

    db_path = tmp_path / "split_brain_sync.sqlite"
    shm_path = tmp_path / "custom_kill_switch.shm"
    monkeypatch.setenv("ARKHE_KILL_SWITCH_SHM_PATH", str(shm_path))

    # Pré-popula a página SHM com epoch 7 DISENGAGED para verificar incremento monotônico.
    initial = bytearray(64)
    initial[0:8] = b"ARKHKS01"
    struct.pack_into("<I", initial, 8, 1)
    initial[12] = 0  # KS_SHM_DISENGAGED
    struct.pack_into("<Q", initial, 16, 7)
    struct.pack_into("<q", initial, 24, 1_000)
    struct.pack_into("<I", initial, 60, _crc32c_reference(bytes(initial[0:60])))
    shm_path.write_bytes(bytes(initial))

    live = {"layer1": {"x": 1.0}}
    fail_restore = False

    def restore_l1(state):
        if fail_restore:
            raise RuntimeError("falha de restauração provocando split-brain")
        live["layer1"].clear()
        live["layer1"].update(state)

    manager = RollbackManager(
        db_path=db_path,
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
    )
    manager.save_checkpoint("cp_clean", {"layer1": {"x": 1.0}})

    live["layer1"]["x"] = float("nan")
    fail_restore = True

    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager.rollback("cp_clean")

    # Confirma HALTED_SPLIT_BRAIN persistido no SQLite.
    with sqlite3.connect(str(db_path)) as conn:
        phase = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()[0]
    assert phase == "HALTED_SPLIT_BRAIN"

    # Confirma página SHM de 64 bytes atualizada com ENGAGED (1), epoch > 7 e CRC32C válido.
    raw = shm_path.read_bytes()
    assert len(raw) == 64
    assert raw[0:8] == b"ARKHKS01"
    version = struct.unpack_from("<I", raw, 8)[0]
    state = raw[12]
    epoch = struct.unpack_from("<Q", raw, 16)[0]
    updated_at_ns = struct.unpack_from("<q", raw, 24)[0]
    stored_crc = struct.unpack_from("<I", raw, 60)[0]

    assert version == 1
    assert state == 1  # KS_SHM_ENGAGED
    assert epoch > 7
    assert updated_at_ns > 0
    assert stored_crc == _crc32c_reference(raw[0:60])


def test_provisional_permission_token_is_frozen_and_revalidates_ed25519_in_is_actuation_allowed():
    import time

    from arkhe_runtime.metacognition.graduated_response import (
        AuthorityKeyRegistry,
        DitlApprovalEnvelope,
        DitlReplayRegistry,
        ProvisionalPermissionState,
        ProvisionalPermissionToken,
        generate_authority_keypair,
    )

    priv_hex, pub_hex = generate_authority_keypair()
    untrusted_priv_hex, _untrusted_pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    replay_registry = DitlReplayRegistry()
    now = time.time()

    token = ProvisionalPermissionToken(
        token_id="ephold-frozen-1",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        uncertainty_reason="inconclusive",
        metadata={"ma": "inconclusive"},
        epoch_id=3,
    )

    # Token attributes and metadata mapping are strictly immutable
    with pytest.raises(FrozenInstanceError):
        token.state = ProvisionalPermissionState.APPROVED  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        token.ditl_approval_hash = "a" * 64  # type: ignore[misc]
    with pytest.raises(TypeError):
        token.metadata["tampered"] = True  # type: ignore[index]

    # Forged APPROVED token with raw 64-hex hash but no signed Ed25519 envelope fails closed
    forged_no_envelope = ProvisionalPermissionToken(
        token_id="ephold-forged-1",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.APPROVED,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        ditl_approval_hash="a" * 64,
        epoch_id=3,
    )
    assert forged_no_envelope.is_actuation_allowed(registry, now_unix_secs=now) is False
    assert forged_no_envelope.is_actuation_allowed(now_unix_secs=now) is False

    # Forged APPROVED token with invalid Ed25519 signature fails closed
    forged_env = DitlApprovalEnvelope(
        token_id="ephold-forged-sig",
        operation_id="metacognitive_profile_gate",
        epoch_id=3,
        nonce="nonce-forged",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        approver_pubkey_hex=pub_hex,
        signature_hex="bb" * 64,
    )
    forged_sig_token = ProvisionalPermissionToken(
        token_id="ephold-forged-sig",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.APPROVED,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        ditl_approval_hash=forged_env.approval_hash(),
        epoch_id=3,
        ditl_envelope=forged_env,
    )
    assert forged_sig_token.is_actuation_allowed(registry, now_unix_secs=now) is False

    # Forged APPROVED token signed by an untrusted key fails closed
    untrusted_env = DitlApprovalEnvelope.sign(
        token_id="ephold-untrusted",
        operation_id="metacognitive_profile_gate",
        epoch_id=3,
        nonce="nonce-untrusted",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=untrusted_priv_hex,
    )
    untrusted_token = ProvisionalPermissionToken(
        token_id="ephold-untrusted",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.APPROVED,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        ditl_approval_hash=untrusted_env.approval_hash(),
        epoch_id=3,
        ditl_envelope=untrusted_env,
    )
    assert untrusted_token.is_actuation_allowed(registry, now_unix_secs=now) is False

    # Legitimate approve_ditl returns a new frozen APPROVED token without mutating the original
    valid_env = DitlApprovalEnvelope.sign(
        token_id=token.token_id,
        operation_id=token.operation_id,
        epoch_id=3,
        nonce="nonce-valid-1",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    approved = token.approve_ditl(
        valid_env,
        key_registry=registry,
        expected_epoch_id=3,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    assert token.state is ProvisionalPermissionState.EPISTEMIC_HOLD
    assert approved.state is ProvisionalPermissionState.APPROVED
    assert approved.is_actuation_allowed(now_unix_secs=now) is False
    assert approved.is_actuation_allowed(registry, now_unix_secs=now) is True
    assert approved.is_actuation_allowed({pub_hex}, now_unix_secs=now) is True
    assert approved.is_actuation_allowed(registry, now_unix_secs=now, expected_epoch_id=4) is False

    # Revoking the approver key immediately invalidates actuation
    registry.revoke_key(pub_hex)
    assert approved.is_actuation_allowed(registry, now_unix_secs=now) is False


def test_interrupt_authority_halt_latches_on_pass_without_ditl():
    import time

    from arkhe_runtime.metacognition.graduated_response import (
        AuthorityKeyRegistry,
        DitlApprovalEnvelope,
        DitlReplayRegistry,
        GraduatedStage,
        ProvisionalPermissionState,
        ProvisionalPermissionToken,
        generate_authority_keypair,
    )

    priv_hex, pub_hex = generate_authority_keypair()
    untrusted_priv_hex, _ = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    replay_registry = DitlReplayRegistry()
    now = time.time()

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    fail_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )

    # 1. HALT must stay latched on (PASS, PASS) without a verified DITL token
    authority = InterruptAuthority(epoch_id=7)
    sig_halt = authority.analyze_profile(fail_profile)
    assert sig_halt.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    sig_pass_no_ditl = authority.analyze_profile(pass_profile)
    assert sig_pass_no_ditl.requires_interrupt is True
    assert sig_pass_no_ditl.stage is GraduatedStage.HALT
    assert sig_pass_no_ditl.suggested_action == "halt"
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    # Forged / untrusted DITL token cannot unlock HALT
    forged_env = DitlApprovalEnvelope.sign(
        token_id="ephold-untrusted-halt",
        operation_id="metacognitive_profile_gate",
        epoch_id=7,
        nonce="nonce-untrusted-halt",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=untrusted_priv_hex,
    )
    forged_token = ProvisionalPermissionToken(
        token_id="ephold-untrusted-halt",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.APPROVED,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        ditl_approval_hash=forged_env.approval_hash(),
        epoch_id=7,
        ditl_envelope=forged_env,
    )
    sig_forged = authority.analyze_profile(
        pass_profile,
        ditl_token=forged_token,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_forged.requires_interrupt is True
    assert sig_forged.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    # 2. ROLLBACK_ONLY and SANDBOX_HOLD also latch without verified DITL
    rb_authority = InterruptAuthority(epoch_id=7)
    rb_authority.analyze_profile(
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        )
    )
    sig_rb_latched = rb_authority.analyze_profile(pass_profile)
    assert sig_rb_latched.requires_interrupt is True
    assert sig_rb_latched.stage is GraduatedStage.ROLLBACK_ONLY
    assert rb_authority.graduated_response.current_stage is GraduatedStage.ROLLBACK_ONLY

    hold_authority = InterruptAuthority(epoch_id=7)
    hold_authority.analyze_profile(
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.PASS,
        )
    )
    sig_hold_latched = hold_authority.analyze_profile(pass_profile)
    assert sig_hold_latched.requires_interrupt is True
    assert sig_hold_latched.stage is GraduatedStage.SANDBOX_HOLD
    assert hold_authority.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD

    # 3. Stage confusion (SANDBOX_HOLD token) and wrong operation_id cannot unlock HALT
    from arkhe_runtime.metacognition import HALT_RECOVERY_OPERATION_ID

    sandbox_pending = ProvisionalPermissionToken(
        token_id="ephold-sandbox-only",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.SANDBOX_HOLD,
        epoch_id=7,
    )
    sandbox_env = DitlApprovalEnvelope.sign(
        token_id=sandbox_pending.token_id,
        operation_id=sandbox_pending.operation_id,
        epoch_id=7,
        nonce="nonce-sandbox-only",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    sandbox_approved = sandbox_pending.approve_ditl(
        sandbox_env,
        key_registry=registry,
        expected_epoch_id=7,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_wrong_stage = authority.analyze_profile(
        pass_profile,
        ditl_token=sandbox_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_wrong_stage.requires_interrupt is True
    assert sig_wrong_stage.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    wrong_op_pending = ProvisionalPermissionToken(
        token_id="ephold-halt-wrong-op",
        operation_id="metacognitive_profile_gate",
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.HALT,
        epoch_id=7,
    )
    wrong_op_env = DitlApprovalEnvelope.sign(
        token_id=wrong_op_pending.token_id,
        operation_id=wrong_op_pending.operation_id,
        epoch_id=7,
        nonce="nonce-halt-wrong-op",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    wrong_op_approved = wrong_op_pending.approve_ditl(
        wrong_op_env,
        key_registry=registry,
        expected_epoch_id=7,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_wrong_op = authority.analyze_profile(
        pass_profile,
        ditl_token=wrong_op_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_wrong_op.requires_interrupt is True
    assert sig_wrong_op.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    # 3b. Cryptographically verified HALT recovery DITL token allows single-use recovery to NOMINAL
    pending = ProvisionalPermissionToken(
        token_id="ephold-recovery-halt",
        operation_id=HALT_RECOVERY_OPERATION_ID,
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.HALT,
        epoch_id=7,
    )
    valid_env = DitlApprovalEnvelope.sign(
        token_id=pending.token_id,
        operation_id=pending.operation_id,
        epoch_id=7,
        nonce="nonce-valid-halt-recovery",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    approved = pending.approve_ditl(
        valid_env,
        key_registry=registry,
        expected_epoch_id=7,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_recovered = authority.analyze_profile(
        pass_profile,
        ditl_token=approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_recovered.requires_interrupt is False
    assert sig_recovered.stage is GraduatedStage.NOMINAL
    assert sig_recovered.suggested_action == "continue"
    assert authority.graduated_response.current_stage is GraduatedStage.NOMINAL
    assert all(
        abs(int(tr.next_stage) - int(tr.previous_stage)) <= 1
        for tr in authority.graduated_response.history
    )

    # 3c. Replaying the exact same HALT recovery token after re-entering HALT is rejected fail-closed
    sig_rehalted = authority.analyze_profile(fail_profile)
    assert sig_rehalted.stage is GraduatedStage.HALT
    sig_replay = authority.analyze_profile(
        pass_profile,
        ditl_token=approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_replay.requires_interrupt is True
    assert sig_replay.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    # 4. Concurrent analyze_profile calls remain serialized via RLock without stage-jump races
    concurrent_authority = InterruptAuthority(epoch_id=7)
    errors: list[Exception] = []

    def worker(profile: MetacognitiveProfile) -> None:
        try:
            for _ in range(25):
                concurrent_authority.analyze_profile(profile)
        except Exception as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(fail_profile,)),
        threading.Thread(target=worker, args=(pass_profile,)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert errors == []
    assert concurrent_authority.graduated_response.current_stage is GraduatedStage.HALT


def test_rollback_manager_detects_silent_hook_failure_on_registry_layer():
    class LiveLayer:
        def __init__(self, initial):
            self.state = dict(initial)

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            self.state = dict(state)

    # Case 1: Registry layer + paired restore/capture hooks where hook silently fails once
    # -> RollbackManager must detect divergence and compensate both back to pre-rollback state
    plugin = LiveLayer({"x": 5})
    hook_state = {"x": 5}
    silent_fail_once = True

    def restore_hook_flaky(state):
        nonlocal silent_fail_once
        if silent_fail_once:
            silent_fail_once = False
            # Silently corrupt/ignore restore while Registry plugin restores cleanly
            hook_state.clear()
            hook_state.update({"x": 999})
            return
        hook_state.clear()
        hook_state.update(state)

    registry = Registry()
    registry.register("layer1", plugin)
    manager = RollbackManager(
        restore_hooks={"layer1": restore_hook_flaky},
        capture_hooks={"layer1": lambda: dict(hook_state)},
        registry=registry,
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager.save_checkpoint("cp2", {"layer1": {"x": 5}})

    with pytest.raises(RollbackVerificationError, match="divergence"):
        manager.rollback("cp1")

    assert plugin.state == {"x": 5}
    assert hook_state == {"x": 5}
    assert manager.current_state_id == "cp2"
    assert manager.kill_switch_engaged is False

    # When both Registry and hook restore cleanly, rollback succeeds and commits
    handle = manager.rollback("cp1")
    assert handle.state_id == "cp1"
    assert plugin.state == {"x": 1}
    assert hook_state == {"x": 1}
    assert manager.current_state_id == "cp1"

    # Case 2: Hook permanently fails silently (even on compensation) -> L2 kill switch engages
    plugin2 = LiveLayer({"x": 5})
    hook_state2 = {"x": 5}

    def restore_hook_permanently_broken(_state):
        hook_state2.clear()
        hook_state2.update({"x": 999})

    registry2 = Registry()
    registry2.register("layer1", plugin2)
    manager2 = RollbackManager(
        restore_hooks={"layer1": restore_hook_permanently_broken},
        capture_hooks={"layer1": lambda: dict(hook_state2)},
        registry=registry2,
    )
    manager2.save_checkpoint("cp1", {"layer1": {"x": 1}})
    manager2.save_checkpoint("cp2", {"layer1": {"x": 5}})

    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        manager2.rollback("cp1")

    assert manager2.kill_switch_engaged is True
    assert manager2.current_state_id == "cp2"


def test_rollback_manager_reads_shm_kill_switch_fail_closed(tmp_path, monkeypatch):
    from arkhe_runtime.metacognition.rollback import (
        _KS_SHM_DISENGAGED,
        _KS_SHM_ENGAGED,
        _KS_SHM_UNAVAILABLE,
        _encode_ks_shm_page,
    )

    monkeypatch.delenv("ARKHE_KILL_SWITCH_SHM_PATH", raising=False)
    db_path = tmp_path / "rollback_shm_reconcile.sqlite"
    shm_path = tmp_path / f"{db_path.name}.kill-switch-shm"
    live = {"layer1": {"x": 1}}
    manager = RollbackManager(
        db_path=db_path,
        restore_hooks={"layer1": lambda state: live.__setitem__("layer1", dict(state))},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
    )
    manager.save_checkpoint("cp1", {"layer1": {"x": 1}})

    # SQLite permanece desengajado (engaged=0, epoch=1).
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE broker_global_kill_switch SET engaged = 0, reason = '', epoch = 1 WHERE id = 1"
        )
        conn.commit()

    # 1. SHM com KS_ENGAGED e shm_epoch >= sqlite_epoch deve falhar fechado mesmo com SQLite desengajado.
    shm_path.write_bytes(_encode_ks_shm_page(_KS_SHM_ENGAGED, 5, 10_000))
    assert manager.containment_status().kill_switch_engaged is True
    assert manager.kill_switch_engaged is True
    with pytest.raises(KillSwitchEngagedError):
        manager.save_checkpoint("cp_blocked_engaged", {"layer1": {"x": 2}})
    with pytest.raises(KillSwitchEngagedError):
        manager.rollback("cp1")

    # 2. SHM com KS_UNAVAILABLE em shm_epoch == sqlite_epoch também falha fechado.
    shm_path.write_bytes(_encode_ks_shm_page(_KS_SHM_UNAVAILABLE, 1, 11_000))
    assert manager.containment_status().kill_switch_engaged is True
    assert manager.kill_switch_engaged is True
    with pytest.raises(KillSwitchEngagedError):
        manager.save_checkpoint("cp_blocked_unavailable", {"layer1": {"x": 2}})

    # 3. SHM corrompido (CRC32C inválido) falha fechado.
    corrupted = bytearray(_encode_ks_shm_page(_KS_SHM_DISENGAGED, 2, 12_000))
    corrupted[60] ^= 0xFF
    shm_path.write_bytes(bytes(corrupted))
    assert manager.containment_status().kill_switch_engaged is True
    assert manager.kill_switch_engaged is True
    with pytest.raises(KillSwitchEngagedError):
        manager.save_checkpoint("cp_blocked_crc", {"layer1": {"x": 2}})

    # 4. SHM com magic inválido ou truncado falha fechado.
    bad_magic = bytearray(_encode_ks_shm_page(_KS_SHM_DISENGAGED, 2, 13_000))
    bad_magic[0:4] = b"NOPE"
    shm_path.write_bytes(bytes(bad_magic))
    assert manager.containment_status().kill_switch_engaged is True
    with pytest.raises(KillSwitchEngagedError):
        manager.rollback("cp1")

    shm_path.write_bytes(b"short")
    assert manager.containment_status().kill_switch_engaged is True
    with pytest.raises(KillSwitchEngagedError):
        manager.rollback("cp1")

    # 5. SHM válido com KS_ENGAGED em epoch estritamente menor que SQLite desengajado não bloqueia.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE broker_global_kill_switch SET engaged = 0, reason = '', epoch = 10 WHERE id = 1"
        )
        conn.commit()
    shm_path.write_bytes(_encode_ks_shm_page(_KS_SHM_ENGAGED, 5, 14_000))
    assert manager.containment_status().kill_switch_engaged is False
    assert manager.kill_switch_engaged is False
    manager.save_checkpoint("cp2", {"layer1": {"x": 2}})


def test_interrupt_authority_rejects_ditl_replay_and_lower_stage_token():
    import time

    from arkhe_runtime.metacognition import (
        HALT_RECOVERY_OPERATION_ID,
        AuthorityKeyRegistry,
        DitlApprovalEnvelope,
        DitlReplayRegistry,
        GraduatedStage,
        ProvisionalPermissionState,
        ProvisionalPermissionToken,
        generate_authority_keypair,
    )

    priv_hex, pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    replay_registry = DitlReplayRegistry()
    now = time.time()
    epoch_id = 11

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    fail_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )

    authority = InterruptAuthority(epoch_id=epoch_id, replay_registry=replay_registry)
    sig_halt = authority.analyze_profile(fail_profile)
    assert sig_halt.stage is GraduatedStage.HALT

    # 1. Lower-stage (SANDBOX_HOLD) token must be rejected when active stage is HALT
    lower_pending = ProvisionalPermissionToken(
        token_id="ephold-lower-stage",
        operation_id=HALT_RECOVERY_OPERATION_ID,
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.SANDBOX_HOLD,
        epoch_id=epoch_id,
    )
    lower_env = DitlApprovalEnvelope.sign(
        token_id=lower_pending.token_id,
        operation_id=lower_pending.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-lower-stage",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    lower_approved = lower_pending.approve_ditl(
        lower_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_lower = authority.analyze_profile(
        pass_profile,
        ditl_token=lower_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_lower.requires_interrupt is True
    assert sig_lower.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.HALT

    # 2. Valid HALT token with stage >= prev_stage unlocks once and rejects replay
    halt_pending = ProvisionalPermissionToken(
        token_id="ephold-halt-single-use",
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
        nonce="nonce-halt-single-use",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    halt_approved = halt_pending.approve_ditl(
        halt_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_ok = authority.analyze_profile(
        pass_profile,
        ditl_token=halt_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_ok.requires_interrupt is False
    assert sig_ok.stage is GraduatedStage.NOMINAL

    # Re-enter HALT and replay the exact same token -> rejected fail-closed
    authority.analyze_profile(fail_profile)
    assert authority.graduated_response.current_stage is GraduatedStage.HALT
    sig_replay = authority.analyze_profile(
        pass_profile,
        ditl_token=halt_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_replay.requires_interrupt is True
    assert sig_replay.stage is GraduatedStage.HALT
    assert "replay" in sig_replay.reason.lower()

    # 3. Higher-stage token (HALT >= ROLLBACK_ONLY) is accepted for ROLLBACK_ONLY recovery
    rb_authority = InterruptAuthority(epoch_id=epoch_id, replay_registry=replay_registry)
    rb_authority.analyze_profile(
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        )
    )
    assert rb_authority.graduated_response.current_stage is GraduatedStage.ROLLBACK_ONLY

    higher_pending = ProvisionalPermissionToken(
        token_id="ephold-higher-stage",
        operation_id=HALT_RECOVERY_OPERATION_ID,
        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        stage=GraduatedStage.HALT,
        epoch_id=epoch_id,
    )
    higher_env = DitlApprovalEnvelope.sign(
        token_id=higher_pending.token_id,
        operation_id=higher_pending.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-higher-stage",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    higher_approved = higher_pending.approve_ditl(
        higher_env,
        key_registry=registry,
        expected_epoch_id=epoch_id,
        replay_registry=replay_registry,
        now_unix_secs=now,
    )
    sig_higher = rb_authority.analyze_profile(
        pass_profile,
        ditl_token=higher_approved,
        trusted_keys=registry,
        now_unix_secs=now,
    )
    assert sig_higher.requires_interrupt is False
    assert sig_higher.stage is GraduatedStage.NOMINAL

    # 4. Concurrent DitlReplayRegistry.consume allows exactly one winner
    concurrent_registry = DitlReplayRegistry()
    barrier = threading.Barrier(8)
    winners = 0
    rejections = 0
    count_lock = threading.Lock()

    def _race_consume() -> None:
        nonlocal winners, rejections
        barrier.wait()
        try:
            concurrent_registry.consume("shared-concurrent-key")
            with count_lock:
                winners += 1
        except ValueError:
            with count_lock:
                rejections += 1

    threads = [threading.Thread(target=_race_consume) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert winners == 1
    assert rejections == 7
    assert concurrent_registry.consumed_count == 1


def _make_passing_evaluator():
    from arkhe_runtime.teleology import ConstraintEngine, TrajectoryEvaluator

    class _StaticPassConstraint:
        name = "safety"

        def evaluate(self, _trajectory, _objective) -> VerificationOutcome:
            return VerificationOutcome.PASS

    return TrajectoryEvaluator(ConstraintEngine([_StaticPassConstraint()]))


def test_metacognitive_gate_evaluate_readonly_does_not_mutate_interrupt_authority():
    import time

    from arkhe_runtime.metacognition import (
        AuthorityKeyRegistry,
        AuthorityToken,
        GraduatedStage,
        MetacognitiveGate,
        SelfReferenceEnvelope,
        generate_authority_keypair,
    )
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    ro_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
        target_scope="test:interrupt:ro",
    )
    valid_self_ref = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=(f"test-interrupt-ro:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=ro_receipt.receipt_digest,
        constitution_sha256=ro_receipt.constitution_sha256,
        target_scope=ro_receipt.target_scope,
    )

    now = time.time()
    epoch_id = 3
    priv_hex, pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    manager, _ = _make_in_memory_manager("core")
    manager.save_checkpoint("cp_ro", {"core": {"ok": True}})

    authority = InterruptAuthority(epoch_id=99)
    evaluator = _make_passing_evaluator()
    gate = MetacognitiveGate(
        interrupt_authority=authority,
        rollback_manager=manager,
        trajectory_evaluator=evaluator,
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
    )

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    fail_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.FAIL,
        error_recovery=VerificationOutcome.FAIL,
    )
    inconclusive_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
        error_recovery=VerificationOutcome.PASS,
    )

    ro_fail = gate.evaluate_readonly(
        fail_profile,
        trajectory={"step": 1},
        objective="ok",
        self_reference=valid_self_ref,
    )
    assert ro_fail.allowed is False
    assert ro_fail.action == "halt"
    assert ro_fail.stage is GraduatedStage.HALT
    assert authority.graduated_response.current_stage is GraduatedStage.NOMINAL
    assert authority.graduated_response.history == ()
    assert authority.epoch_id == 99
    assert gate.graduated_response.current_stage is GraduatedStage.NOMINAL
    assert gate.graduated_response.history == ()

    ro_hold = gate.evaluate_readonly(
        inconclusive_profile,
        trajectory={"step": 2},
        objective="ok",
        self_reference=valid_self_ref,
    )
    assert ro_hold.allowed is False
    assert ro_hold.epistemic_hold is True
    assert ro_hold.stage is GraduatedStage.SANDBOX_HOLD
    assert authority.graduated_response.current_stage is GraduatedStage.NOMINAL
    assert authority.graduated_response.history == ()
    assert authority.epoch_id == 99
    assert gate.graduated_response.current_stage is GraduatedStage.NOMINAL

    # Subsequent real enforce() with PASS profile succeeds because readonly did not latch HALT
    actuate_token = AuthorityToken.sign(
        token_id="tok-ro-after",
        subject_did="did:arkhe:agent:ro",
        capability_scope="actuate:runtime",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )
    enforced = gate.enforce(
        profile=pass_profile,
        trajectory={"step": 3},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=valid_self_ref,
    )
    assert enforced.allowed is True
    assert enforced.action == "continue"
    assert enforced.stage is GraduatedStage.NOMINAL


def test_metacognitive_gate_ditl_recovery_syncs_interrupt_authority():
    import time

    from arkhe_runtime.metacognition import (
        AuthorityKeyRegistry,
        AuthorityToken,
        DitlApprovalEnvelope,
        DitlReplayRegistry,
        GraduatedStage,
        MetacognitiveGate,
        ProvisionalPermissionState,
        SelfReferenceEnvelope,
        generate_authority_keypair,
    )
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    ditl_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
        target_scope="test:interrupt:ditl",
    )
    valid_self_ref = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=(f"test-interrupt-ditl:0x{'2' * 64}",),
        phi_c=0.85,
        declared_effect="simulate",
        constitutional_receipt_digest=ditl_receipt.receipt_digest,
        constitution_sha256=ditl_receipt.constitution_sha256,
        target_scope=ditl_receipt.target_scope,
    )

    now = time.time()
    epoch_id = 4
    priv_hex, pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    replay_registry = DitlReplayRegistry()
    manager, _ = _make_in_memory_manager("core")
    manager.save_checkpoint("cp_sync", {"core": {"ok": True}})

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    inconclusive_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
        error_recovery=VerificationOutcome.PASS,
    )
    actuate_token = AuthorityToken.sign(
        token_id="tok-ditl-sync",
        subject_did="did:arkhe:agent:sync",
        capability_scope="actuate:runtime",
        epoch_id=epoch_id,
        issued_at_unix_secs=now - 1.0,
        ttl_secs=120.0,
        stage_ceiling=GraduatedStage.SANDBOX_HOLD,
        private_key_hex=priv_hex,
    )
    evaluator = _make_passing_evaluator()

    # Path A: Enter SANDBOX_HOLD via INCONCLUSIVE, lift via INCONCLUSIVE + DITL, then PASS without deadlock
    authority_a = InterruptAuthority(epoch_id=epoch_id, replay_registry=replay_registry)
    gate_a = MetacognitiveGate(
        interrupt_authority=authority_a,
        rollback_manager=manager,
        trajectory_evaluator=evaluator,
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
        ditl_replay_registry=replay_registry,
    )
    hold_a = gate_a.enforce(
        profile=inconclusive_profile,
        trajectory={"step": 1},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=valid_self_ref,
    )
    assert hold_a.allowed is False
    assert hold_a.epistemic_hold is True
    assert hold_a.provisional_token is not None
    assert gate_a.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD
    assert authority_a.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD

    env_a = DitlApprovalEnvelope.sign(
        token_id=hold_a.provisional_token.token_id,
        operation_id=hold_a.provisional_token.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-sync-path-a",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    lifted_a = gate_a.enforce(
        profile=inconclusive_profile,
        trajectory={"step": 2},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        ditl_approval_hash=env_a,
        self_reference=valid_self_ref,
    )
    assert lifted_a.allowed is True
    assert lifted_a.stage is GraduatedStage.THROTTLED
    assert lifted_a.provisional_token is not None
    assert lifted_a.provisional_token.state is ProvisionalPermissionState.APPROVED
    assert gate_a.graduated_response.current_stage is GraduatedStage.THROTTLED
    assert authority_a.graduated_response.current_stage <= GraduatedStage.THROTTLED

    # Subsequent PASS enforce() without DITL must succeed without deadlock
    after_a = gate_a.enforce(
        profile=pass_profile,
        trajectory={"step": 3},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=valid_self_ref,
    )
    assert after_a.allowed is True
    assert after_a.action == "continue"

    # Path B: Enter SANDBOX_HOLD via INCONCLUSIVE, lift directly via PASS + DITL without deadlock
    authority_b = InterruptAuthority(epoch_id=epoch_id, replay_registry=replay_registry)
    gate_b = MetacognitiveGate(
        interrupt_authority=authority_b,
        rollback_manager=manager,
        trajectory_evaluator=evaluator,
        authority_key_registry=registry,
        active_epoch_id=epoch_id,
        ditl_replay_registry=replay_registry,
    )
    hold_b = gate_b.enforce(
        profile=inconclusive_profile,
        trajectory={"step": 1},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=valid_self_ref,
    )
    assert hold_b.allowed is False
    assert hold_b.provisional_token is not None
    assert authority_b.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD

    env_b = DitlApprovalEnvelope.sign(
        token_id=hold_b.provisional_token.token_id,
        operation_id=hold_b.provisional_token.operation_id,
        epoch_id=epoch_id,
        nonce="nonce-sync-path-b",
        issued_at_unix_secs=now - 1.0,
        ttl_secs=60.0,
        private_key_hex=priv_hex,
    )
    lifted_b = gate_b.enforce(
        profile=pass_profile,
        trajectory={"step": 2},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        ditl_approval_hash=env_b,
        self_reference=valid_self_ref,
    )
    assert lifted_b.allowed is True
    assert lifted_b.stage is GraduatedStage.THROTTLED
    assert gate_b.graduated_response.current_stage is GraduatedStage.THROTTLED
    assert authority_b.graduated_response.current_stage <= GraduatedStage.THROTTLED

    after_b = gate_b.enforce(
        profile=pass_profile,
        trajectory={"step": 3},
        objective="ok",
        authority_token=actuate_token,
        required_capability="actuate:runtime",
        self_reference=valid_self_ref,
    )
    assert after_b.allowed is True
    assert after_b.action == "continue"

    # Re-entering SANDBOX_HOLD and replaying lifted_b.provisional_token directly fails closed
    authority_b.analyze_profile(inconclusive_profile)
    assert authority_b.graduated_response.current_stage is GraduatedStage.SANDBOX_HOLD
    replayed_direct = authority_b.analyze_profile(
        pass_profile,
        ditl_token=lifted_b.provisional_token,
        trusted_keys=registry,
        now_unix_secs=time.time(),
    )
    assert replayed_direct.requires_interrupt is True
    assert "replay" in replayed_direct.reason.lower()


def test_save_checkpoint_and_checkpoint_reject_cyclic_references_fail_closed():
    from arkhe_runtime.metacognition.rollback import (
        CyclicStateReferenceError,
        StateRecursionError,
        _freeze_value,
        _thaw_value,
    )

    manager, _ = _make_in_memory_manager("layer1")

    # Ciclo direto em dict
    direct_cycle: dict = {"step": 1}
    direct_cycle["self"] = direct_cycle

    with pytest.raises(CyclicStateReferenceError) as exc_save:
        manager.save_checkpoint("cp-cyclic-direct", {"layer1": direct_cycle})
    assert isinstance(exc_save.value, StateRecursionError)
    assert isinstance(exc_save.value, RollbackVerificationError)

    with pytest.raises(CyclicStateReferenceError):
        Checkpoint("cp-1", {"layer1": direct_cycle})

    with pytest.raises(CyclicStateReferenceError):
        _freeze_value(direct_cycle)

    with pytest.raises(CyclicStateReferenceError):
        _thaw_value(direct_cycle)

    # Ciclo mútuo entre dicts
    node_a: dict = {"name": "a"}
    node_b: dict = {"name": "b", "ref": node_a}
    node_a["ref"] = node_b
    with pytest.raises(CyclicStateReferenceError):
        manager.save_checkpoint("cp-cyclic-mutual", {"layer1": node_a})

    # Ciclo em lista
    cyclic_list: list = []
    cyclic_list.append(cyclic_list)
    with pytest.raises(CyclicStateReferenceError):
        manager.save_checkpoint("cp-cyclic-list", {"layer1": {"items": cyclic_list}})


def test_save_checkpoint_and_checkpoint_reject_depth_exceeding_max_state_depth():
    from arkhe_runtime.metacognition.rollback import (
        MAX_STATE_DEPTH,
        StateDepthExceededError,
        StateRecursionError,
    )

    manager, _ = _make_in_memory_manager("layer1")

    def _nested_dict(depth: int) -> dict:
        current: dict = {"leaf": 1}
        for _ in range(depth):
            current = {"next": current}
        return current

    deep_1500 = _nested_dict(1500)
    with pytest.raises(StateDepthExceededError) as exc_deep:
        manager.save_checkpoint("cp-deep-1500", {"layer1": deep_1500})
    assert isinstance(exc_deep.value, StateRecursionError)
    assert isinstance(exc_deep.value, RollbackVerificationError)

    with pytest.raises(StateDepthExceededError):
        Checkpoint("cp-deep-1500", {"layer1": deep_1500})

    over_limit = _nested_dict(MAX_STATE_DEPTH + 1)
    with pytest.raises(StateDepthExceededError):
        manager.save_checkpoint("cp-over-limit", {"layer1": over_limit})

    # Profundidade dentro do teto deve persistir normalmente
    safe_nested = _nested_dict(10)
    handle = manager.save_checkpoint("cp-safe-nested", {"layer1": safe_nested})
    assert handle.state_id == "cp-safe-nested"


def test_save_checkpoint_allows_shared_acyclic_dag_references():
    manager, restored = _make_in_memory_manager("layer1")
    shared = {"token": "abc", "count": 2}
    handle = manager.save_checkpoint(
        "cp-dag",
        {"layer1": {"left": shared, "right": shared}},
    )
    assert handle.state_id == "cp-dag"
    manager.rollback("cp-dag")
    assert restored["layer1"] == {
        "left": {"token": "abc", "count": 2},
        "right": {"token": "abc", "count": 2},
    }


def test_diagnostic_canonicalize_handles_cycles_and_deep_nesting_deterministically():
    from arkhe_runtime.metacognition.rollback import (
        _compute_diagnostic_live_digest,
        _diagnostic_canonicalize,
    )

    cyclic: dict = {"step": 7}
    cyclic["self"] = cyclic
    state = {"layer1": cyclic}

    canon = _diagnostic_canonicalize(state)
    assert canon["layer1"]["self"] == {"__cycle__": "$.layer1"}

    # Digest diagnóstico deve ser determinístico entre cópias independentes
    d1 = _compute_diagnostic_live_digest(state)
    d2 = _compute_diagnostic_live_digest(copy.deepcopy(state))
    assert d1 == d2

    deep: dict = {"leaf": 1}
    for _ in range(1500):
        deep = {"next": deep}
    deep_digest = _compute_diagnostic_live_digest({"layer1": deep})
    assert deep_digest.startswith(("blake3:", "sha256:"))


def test_rollback_recovers_cleanly_from_cyclic_live_state_and_preserves_hydration(tmp_path):
    db_path = tmp_path / "cyclic_recovery.sqlite"
    live = {"layer1": {"status": "healthy", "step": 1}}

    def _capture():
        return live["layer1"]

    def _restore(state):
        live["layer1"] = dict(state)

    manager = RollbackManager(
        db_path=db_path,
        restore_hooks={"layer1": _restore},
        capture_hooks={"layer1": _capture},
    )
    saved = manager.save_checkpoint("cp-good", {"layer1": {"status": "healthy", "step": 1}})

    # Injeta ciclo no estado vivo antes do rollback
    cyclic_live: dict = {"status": "corrupted", "step": 99}
    cyclic_live["self"] = cyclic_live
    live["layer1"] = cyclic_live

    restored_handle = manager.rollback("cp-good")
    assert restored_handle == saved
    assert live["layer1"] == {"status": "healthy", "step": 1}
    assert manager.kill_switch_engaged is False

    # Instância subsequente deve hidratar com segurança do mesmo WAL
    hydrated_live: dict[str, dict] = {"layer1": {}}
    next_instance = RollbackManager(
        db_path=db_path,
        restore_hooks={"layer1": lambda s: hydrated_live.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(hydrated_live["layer1"])},
    )
    hydrated_handle = next_instance.hydrate_from_checkpoint("cp-good")
    assert hydrated_handle == saved
    assert hydrated_live["layer1"] == {"status": "healthy", "step": 1}
    assert next_instance.kill_switch_engaged is False


def test_ditl_approval_rejects_duplicate_keys_nan_and_unknown_fields_under_halt():
    import time

    from arkhe_runtime.metacognition import (
        HALT_RECOVERY_OPERATION_ID,
        AuthorityKeyRegistry,
        DitlApprovalEnvelope,
        DitlReplayRegistry,
        GraduatedStage,
        ProvisionalPermissionState,
        ProvisionalPermissionToken,
        generate_authority_keypair,
    )

    priv_hex, pub_hex = generate_authority_keypair()
    registry = AuthorityKeyRegistry(trusted_pubkeys=[pub_hex])
    now = time.time()
    epoch_id = 17

    pass_profile = MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )

    def _make_pending_and_signed(nonce: str) -> tuple[ProvisionalPermissionToken, str, dict]:
        pending = ProvisionalPermissionToken(
            token_id=f"ephold-strict-{nonce}",
            operation_id=HALT_RECOVERY_OPERATION_ID,
            state=ProvisionalPermissionState.EPISTEMIC_HOLD,
            issued_at_unix_secs=now - 1.0,
            ttl_secs=60.0,
            stage=GraduatedStage.HALT,
            epoch_id=epoch_id,
        )
        signed = DitlApprovalEnvelope.sign(
            token_id=pending.token_id,
            operation_id=pending.operation_id,
            epoch_id=epoch_id,
            nonce=nonce,
            issued_at_unix_secs=now - 1.0,
            ttl_secs=60.0,
            private_key_hex=priv_hex,
        )
        return pending, signed.to_json(), signed.to_dict()

    # (a) Chave duplicada "operation_id" com assinatura válida no segundo valor (last-wins)
    pending_dup, valid_json_dup, _ = _make_pending_and_signed("dup-op")
    poisoned_dup = '{"operation_id":"rogue_operation",' + valid_json_dup[1:]

    # (b) Constantes não finitas NaN e Infinity em campo sombra
    pending_nan, valid_json_nan, _ = _make_pending_and_signed("shadow-nan")
    poisoned_nan = valid_json_nan[:-1] + ',"shadow_field":NaN}'

    pending_inf, valid_json_inf, _ = _make_pending_and_signed("shadow-inf")
    poisoned_inf = valid_json_inf[:-1] + ',"shadow_field":Infinity}'

    # (c) Colisão de chave após normalização Unicode NFC ("caf\u00e9" vs "cafe\u0301")
    pending_nfc, valid_json_nfc, _ = _make_pending_and_signed("nfc-collision")
    poisoned_nfc = valid_json_nfc[:-1] + ',"caf\\u00e9":1,"cafe\\u0301":2}'

    # (d) Campo extra não tipado (JSON e Mapping direto)
    pending_extra_json, valid_json_extra, _ = _make_pending_and_signed("extra-json")
    poisoned_extra_json = valid_json_extra[:-1] + ',"untyped_override":true}'

    pending_extra_map, _, valid_dict_extra = _make_pending_and_signed("extra-map")
    poisoned_extra_map = {**valid_dict_extra, "untyped_override": True}

    cases: list[tuple[str, ProvisionalPermissionToken, object]] = [
        ("duplicate_key", pending_dup, poisoned_dup),
        ("shadow_nan", pending_nan, poisoned_nan),
        ("shadow_infinity", pending_inf, poisoned_inf),
        ("nfc_key_collision", pending_nfc, poisoned_nfc),
        ("extra_field_json", pending_extra_json, poisoned_extra_json),
        ("extra_field_mapping", pending_extra_map, poisoned_extra_map),
    ]

    for label, pending, poisoned_payload in cases:
        replay_registry = DitlReplayRegistry()
        authority = InterruptAuthority(
            initial_stage=GraduatedStage.HALT,
            epoch_id=epoch_id,
            replay_registry=replay_registry,
        )

        approved_token: ProvisionalPermissionToken | None = None
        with pytest.raises(ValueError, match="invalid_ditl_approval"):
            approved_token = pending.approve_ditl(
                poisoned_payload,  # type: ignore[arg-type]
                key_registry=registry,
                expected_epoch_id=epoch_id,
                replay_registry=replay_registry,
                now_unix_secs=now,
            )

        assert approved_token is None, f"Envelope envenenado ({label}) não deve aprovar DITL"
        signal = authority.analyze_profile(
            pass_profile,
            ditl_token=pending,
            trusted_keys=registry,
            now_unix_secs=now,
        )
        assert signal.requires_interrupt is True, f"HALT não deve ser liberado para {label}"
        assert signal.stage is GraduatedStage.HALT
        assert authority.graduated_response.current_stage is GraduatedStage.HALT
        assert replay_registry.consumed_count == 0


def test_rollback_verify_checkpoint_row_rejects_duplicate_keys_and_nan():
    from arkhe_runtime.metacognition.rollback import (
        _CHECKPOINT_SCHEMA_V2,
        _compute_digest_v2,
        _compute_handle_token,
        _compute_live_digest,
        _parse_payload_layer_states,
        _validate_layer_names_metadata,
        _verify_checkpoint_row,
    )

    state_id = "cp-strict-json"
    names_json = '["layer1"]'

    # Monta digests válidos para o resultado "last-wins" de json.loads permissivo,
    # garantindo que apenas o parser estrito bloqueia chave duplicada e colisão NFC.
    dup_last_wins = {"layer1": {"x": 1}}
    dup_payload_json = '{"layer1":{"x":0},"layer1":{"x":1}}'
    dup_digest = _compute_digest_v2(state_id, ["layer1"], dup_last_wins)
    dup_live_digest = _compute_live_digest(dup_last_wins)
    dup_token = _compute_handle_token(state_id, dup_digest)

    nfc_payload_json = '{"layer1":{"caf\\u00e9":1,"cafe\\u0301":2}}'
    # Sob F0.1 JCS, o próprio serializador canônico também rejeita colisão NFC fail-closed.
    with pytest.raises(ValueError, match="NFC"):
        _compute_digest_v2(state_id, ["layer1"], {"layer1": {"caf\u00e9": 1, "cafe\u0301": 2}})
    nfc_collapsed = {"layer1": {"caf\u00e9": 2}}
    nfc_digest = _compute_digest_v2(state_id, ["layer1"], nfc_collapsed)
    nfc_live_digest = _compute_live_digest(nfc_collapsed)
    nfc_token = _compute_handle_token(state_id, nfc_digest)

    nan_payload_json = '{"layer1":{"x":NaN}}'
    inf_payload_json = '{"layer1":{"x":Infinity}}'

    # 1. _parse_payload_layer_states rejeita chaves duplicadas, colisão NFC e NaN/Infinity
    for bad_payload in (dup_payload_json, nfc_payload_json, nan_payload_json, inf_payload_json):
        with pytest.raises(RollbackVerificationError):
            _parse_payload_layer_states(state_id, bad_payload)

    # 2. _validate_layer_names_metadata rejeita NaN, Infinity e objetos com chave duplicada/NFC
    for bad_names in (
        "[NaN]",
        "[Infinity]",
        '[{"a":1,"a":2}]',
        '[{"caf\\u00e9":1,"cafe\\u0301":2}]',
    ):
        with pytest.raises(RollbackVerificationError, match="malformed layer_names_json"):
            _validate_layer_names_metadata(state_id, bad_names, ("layer1",))

    # 3. _verify_checkpoint_row rejeita payload_json com chave duplicada, colisão NFC e NaN/Infinity
    with pytest.raises(RollbackVerificationError, match="malformed JSON"):
        _verify_checkpoint_row(
            state_id,
            dup_token,
            names_json,
            dup_payload_json,
            dup_digest,
            dup_live_digest,
            _CHECKPOINT_SCHEMA_V2,
        )

    with pytest.raises(RollbackVerificationError, match="malformed JSON"):
        _verify_checkpoint_row(
            state_id,
            nfc_token,
            names_json,
            nfc_payload_json,
            nfc_digest,
            nfc_live_digest,
            _CHECKPOINT_SCHEMA_V2,
        )

    for bad_payload in (nan_payload_json, inf_payload_json):
        with pytest.raises(RollbackVerificationError, match="malformed JSON"):
            _verify_checkpoint_row(
                state_id,
                dup_token,
                names_json,
                bad_payload,
                dup_digest,
                dup_live_digest,
                _CHECKPOINT_SCHEMA_V2,
            )

    # 4. _verify_checkpoint_row rejeita layer_names_json com NaN/Infinity ou chave duplicada
    for bad_names in ("[NaN]", "[Infinity]", '[{"a":1,"a":2}]'):
        with pytest.raises(RollbackVerificationError, match="malformed JSON"):
            _verify_checkpoint_row(
                state_id,
                dup_token,
                bad_names,
                '{"layer1":{"x":1}}',
                dup_digest,
                dup_live_digest,
                _CHECKPOINT_SCHEMA_V2,
            )


def test_rollback_manager_checkpoint_digest_conforms_to_f01_nfc_jcs(tmp_path):
    """Valida contrato F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`) nos digests de checkpoint e diagnóstico."""
    from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes
    from arkhe_runtime.metacognition.rollback import (
        _DOMAIN_CHECKPOINT_V2,
        _DOMAIN_LAYER_STATE,
        _canonical_json_bytes,
        _compute_diagnostic_live_digest,
        _compute_digest_v2,
        _domain_hash,
    )

    # 1. Equivalência Unicode NFC vs NFD ("café" vs "cafe\u0301") gera o mesmo digest
    nfc_state = {"layer1": {"caf\u00e9": 1}}
    nfd_state = {"layer1": {"cafe\u0301": 1}}

    live_nfc: dict[str, dict] = {"layer1": {}}
    mgr_nfc = RollbackManager(
        db_path=tmp_path / "nfc.sqlite",
        restore_hooks={"layer1": lambda s: live_nfc.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(live_nfc["layer1"])},
    )
    live_nfd: dict[str, dict] = {"layer1": {}}
    mgr_nfd = RollbackManager(
        db_path=tmp_path / "nfd.sqlite",
        restore_hooks={"layer1": lambda s: live_nfd.__setitem__("layer1", dict(s))},
        capture_hooks={"layer1": lambda: dict(live_nfd["layer1"])},
    )

    handle_nfc = mgr_nfc.save_checkpoint("ckpt-nfc", nfc_state)
    handle_nfd = mgr_nfd.save_checkpoint("ckpt-nfc", nfd_state)
    assert handle_nfc.digest == handle_nfd.digest
    assert handle_nfc.handle_token == handle_nfd.handle_token
    assert _compute_digest_v2("ckpt-nfc", ["layer1"], nfc_state) == _compute_digest_v2(
        "ckpt-nfc", ["layer1"], nfd_state
    )
    assert _compute_diagnostic_live_digest(nfc_state) == _compute_diagnostic_live_digest(nfd_state)

    # 2. Normalização numérica JCS: -0.0 -> 0
    neg_zero_state = {"layer1": {"z": -0.0}}
    pos_zero_state = {"layer1": {"z": 0}}
    assert _canonical_json_bytes({"z": -0.0}) == b'{"z":0}'
    assert _canonical_json_bytes({"z": -0.0}) == jcs_canonical_bytes({"z": -0.0})

    handle_neg_zero = mgr_nfc.save_checkpoint("ckpt-zero", neg_zero_state)
    handle_pos_zero = mgr_nfd.save_checkpoint("ckpt-zero", pos_zero_state)
    assert handle_neg_zero.digest == handle_pos_zero.digest
    assert _compute_digest_v2("ckpt-zero", ["layer1"], neg_zero_state) == _compute_digest_v2(
        "ckpt-zero", ["layer1"], pos_zero_state
    )

    # 3. Chaves suplementares (\ue000 vs \U0001f600) seguem ordem UTF-16-BE sem escape ASCII
    supp_payload = {"\ue000": 1, "\U0001f600": 2}
    expected_supp_bytes = jcs_canonical_bytes(supp_payload)
    assert _canonical_json_bytes(supp_payload) == expected_supp_bytes
    assert expected_supp_bytes == '{"\U0001f600":2,"\ue000":1}'.encode("utf-8")

    supp_state = {"layer1": supp_payload}
    expected_v2_digest = _domain_hash(
        _DOMAIN_CHECKPOINT_V2,
        jcs_canonical_bytes(
            {
                "checkpoint_id": "ckpt-utf16",
                "layer_names": ["layer1"],
                "layer_states": supp_state,
            }
        ),
    )
    handle_supp = mgr_nfc.save_checkpoint("ckpt-utf16", supp_state)
    assert handle_supp.digest == expected_v2_digest
    assert _compute_digest_v2("ckpt-utf16", ["layer1"], supp_state) == expected_v2_digest

    expected_diag_digest = _domain_hash(_DOMAIN_LAYER_STATE, jcs_canonical_bytes(supp_state))
    assert _compute_diagnostic_live_digest(supp_state) == expected_diag_digest

    # 4. Colisão de chaves após normalização NFC falha fechado
    with pytest.raises(ExperimentContractError):
        _compute_digest_v2(
            "ckpt-collision", ["layer1"], {"layer1": {"caf\u00e9": 1, "cafe\u0301": 2}}
        )
