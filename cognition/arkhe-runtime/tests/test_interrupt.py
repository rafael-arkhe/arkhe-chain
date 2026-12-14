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


def test_rollback_manager_rejects_restore_hook_without_capture_hook():
    live = {"x": 100}
    restore_calls = 0

    def restore_l1(state):
        nonlocal restore_calls
        restore_calls += 1
        live.clear()
        live.update(state)

    # Reject on save_checkpoint when only restore_hook is registered
    manager = RollbackManager(restore_hooks={"layer1": restore_l1})
    with pytest.raises(RollbackVerificationError, match="capture_hook"):
        manager.save_checkpoint("cp_no_capture", {"layer1": {"x": 1}})
    assert "cp_no_capture" not in manager.handles
    assert restore_calls == 0
    assert live == {"x": 100}

    # Register capture hook, save checkpoint, then remove capture hook -> rollback must fail closed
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


def test_schema_migration_is_idempotent_and_preserves_legacy_v1_checkpoints(tmp_path):
    import json
    import time

    from arkhe_runtime.metacognition.rollback import (
        _compute_digest,
        _compute_digest_v2,
        _compute_handle_token,
        _compute_live_digest,
    )

    db_path = tmp_path / "legacy_v1.sqlite"
    v1_states = {"layer1": {"x": 7}, "layer2": {"y": 9}}
    v1_payload_json = json.dumps(v1_states, sort_keys=True, separators=(",", ":"))
    v1_names_json = json.dumps(["layer1", "layer2"])
    v1_digest = _compute_digest("cp_v1", v1_states)
    v1_live_digest = _compute_live_digest(v1_states)
    v1_token = _compute_handle_token("cp_v1", v1_digest)
    now = int(time.time())

    # Build a legacy v1 SQLite database lacking schema_version, owner_id, fencing_epoch, lease_expires_at.
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE cognitive_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                handle_token TEXT UNIQUE NOT NULL,
                layer_names_json TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                live_state_digest TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE cognitive_checkpoint_active (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                active_checkpoint_id TEXT,
                active_handle_token TEXT,
                active_digest TEXT,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE cognitive_rollback_journal (
                rollback_id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_checkpoint_id TEXT NOT NULL,
                target_digest TEXT NOT NULL,
                target_live_digest TEXT NOT NULL,
                previous_checkpoint_id TEXT,
                phase TEXT NOT NULL CHECK(phase IN ('PREPARED', 'COMMITTED', 'COMPENSATED', 'HALTED_SPLIT_BRAIN')),
                observed_live_digest TEXT,
                error_reason TEXT,
                recorded_at INTEGER NOT NULL
            );
            """
        )
        conn.execute(
            """
            INSERT INTO cognitive_checkpoints
            (checkpoint_id, handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("cp_v1", v1_token, v1_names_json, v1_payload_json, v1_digest, v1_live_digest, now),
        )
        conn.execute(
            """
            INSERT INTO cognitive_checkpoint_active
            (id, active_checkpoint_id, active_handle_token, active_digest, updated_at)
            VALUES (1, ?, ?, ?, ?)
            """,
            ("cp_v1", v1_token, v1_digest, now),
        )
        conn.execute(
            """
            INSERT INTO cognitive_rollback_journal
            (target_checkpoint_id, target_digest, target_live_digest, previous_checkpoint_id, phase, observed_live_digest, recorded_at)
            VALUES (?, ?, ?, NULL, 'COMMITTED', ?, ?)
            """,
            ("cp_v1", v1_digest, v1_live_digest, v1_live_digest, now),
        )
        conn.commit()

    store = {"layer1": {"x": 0}, "layer2": {"y": 0}}
    hooks = {
        "restore_hooks": {
            "layer1": lambda s: store["layer1"].update(s),
            "layer2": lambda s: store["layer2"].update(s),
        },
        "capture_hooks": {
            "layer1": lambda: dict(store["layer1"]),
            "layer2": lambda: dict(store["layer2"]),
        },
    }

    # Open twice to confirm idempotent migration.
    manager1 = RollbackManager(db_path=db_path, **hooks)
    manager2 = RollbackManager(db_path=db_path, **hooks)
    assert manager1.owner_id != manager2.owner_id

    # Legacy v1 checkpoint verifies and restores cleanly.
    assert "cp_v1" in manager2.handles
    restored = manager2.rollback("cp_v1")
    assert restored.state_id == "cp_v1"
    assert store == {"layer1": {"x": 7}, "layer2": {"y": 9}}

    # New checkpoints use v2 authenticated envelope.
    v2_states = {"layer1": {"x": 11}, "layer2": {"y": 22}}
    h_v2 = manager2.save_checkpoint("cp_v2", v2_states)
    assert h_v2.digest == _compute_digest_v2("cp_v2", ("layer1", "layer2"), v2_states)

    with sqlite3.connect(str(db_path)) as conn:
        versions = dict(
            conn.execute(
                "SELECT checkpoint_id, schema_version FROM cognitive_checkpoints"
            ).fetchall()
        )
        journal_count = conn.execute("SELECT COUNT(*) FROM cognitive_rollback_journal").fetchone()[
            0
        ]
    assert versions == {"cp_v1": 1, "cp_v2": 2}
    assert journal_count == 2


@pytest.mark.parametrize(
    "live_after_crash,expected_phase,expected_active,expected_kill_switch",
    [
        ({"x": 1}, "COMMITTED", "cp1", False),
        ({"x": 2}, "COMPENSATED", "cp2", False),
        ({"x": 999}, "HALTED_SPLIT_BRAIN", "cp2", True),
    ],
)
def test_expired_prepared_lease_fenced_and_reconciled_by_new_manager(
    tmp_path, live_after_crash, expected_phase, expected_active, expected_kill_switch
):
    import time

    db_path = tmp_path / f"recover_{expected_phase.lower()}.sqlite"
    live = {"layer1": {"x": 2}}

    def make_manager(owner_id: str) -> RollbackManager:
        return RollbackManager(
            restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
            capture_hooks={"layer1": lambda: dict(live["layer1"])},
            db_path=db_path,
            owner_id=owner_id,
            lease_ttl_seconds=30,
        )

    old_mgr = make_manager("dead-owner-1")
    old_mgr.save_checkpoint("cp1", {"layer1": {"x": 1}})
    old_mgr.save_checkpoint("cp2", {"layer1": {"x": 2}})
    assert old_mgr.current_state_id == "cp2"

    # Simulate mid-rollback crash: PREPARED row left behind with expired TTL.
    rb_id, _handle, _states, _live_digest = old_mgr._backend.prepare_rollback("cp1", {"layer1"})
    old_epoch = old_mgr._backend.get_prepared_epoch(rb_id)
    assert old_epoch is not None

    expired_ts = int(time.time()) - 60
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = ? WHERE rollback_id = ?",
            (expired_ts, rb_id),
        )
        conn.commit()

    # Set live state to simulate crash point before/after mutation or split-brain.
    live["layer1"] = dict(live_after_crash)

    # New RollbackManager starts up, fences the stale lease, and reconciles it.
    new_mgr = make_manager("new-owner-2")

    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT phase, owner_id, fencing_epoch FROM cognitive_rollback_journal WHERE rollback_id = ?",
            (rb_id,),
        ).fetchone()
    assert row == (expected_phase, "new-owner-2", old_epoch + 1)
    assert new_mgr.current_state_id == expected_active
    assert new_mgr.kill_switch_engaged is expected_kill_switch
    assert new_mgr.has_prepared_lease is False


def test_dead_pid_prepared_lease_reconciled_on_prepare_rollback(tmp_path):
    import time

    db_path = tmp_path / "dead_pid.sqlite"
    live = {"layer1": {"x": 2}}

    mgr = RollbackManager(
        restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        lease_ttl_seconds=300,
    )
    mgr.save_checkpoint("cp1", {"layer1": {"x": 1}})
    mgr.save_checkpoint("cp2", {"layer1": {"x": 2}})

    # Prepare a lease owned by a nonexistent PID whose TTL has NOT yet expired.
    rb_id, _handle, _states, _live_digest = mgr._backend.prepare_rollback(
        "cp1",
        {"layer1"},
        owner_id="pid:99999999:crashed",
        lease_ttl_seconds=3600,
    )
    future_ts = int(time.time()) + 3600
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = ? WHERE rollback_id = ?",
            (future_ts, rb_id),
        )
        conn.commit()

    # Calling rollback reconciles the dead-PID lease (to COMPENSATED since live == cp2) and succeeds.
    restored = mgr.rollback("cp1")
    assert restored.state_id == "cp1"
    assert live["layer1"] == {"x": 1}

    with sqlite3.connect(str(db_path)) as conn:
        phases = conn.execute(
            "SELECT rollback_id, phase FROM cognitive_rollback_journal ORDER BY rollback_id"
        ).fetchall()
    assert phases == [(rb_id, "COMPENSATED"), (rb_id + 1, "COMMITTED")]


def test_late_commit_from_fenced_owner_fails_and_leaves_active_checkpoint_unchanged(tmp_path):
    import time

    db_path = tmp_path / "fenced_commit.sqlite"
    live = {"layer1": {"x": 2}}

    def make_manager(owner_id: str) -> RollbackManager:
        return RollbackManager(
            restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
            capture_hooks={"layer1": lambda: dict(live["layer1"])},
            db_path=db_path,
            owner_id=owner_id,
            lease_ttl_seconds=30,
        )

    zombie = make_manager("zombie-owner")
    zombie.save_checkpoint("cp1", {"layer1": {"x": 1}})
    zombie.save_checkpoint("cp2", {"layer1": {"x": 2}})

    rb_id, handle, _states, expected_live_digest = zombie._backend.prepare_rollback(
        "cp1", {"layer1"}
    )
    old_epoch = zombie._backend.get_prepared_epoch(rb_id)
    assert old_epoch is not None

    # Case A: Lease fenced in-place (still PREPARED, owned by recovery-owner at bumped epoch).
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            UPDATE cognitive_rollback_journal
            SET owner_id = ?, fencing_epoch = ?, lease_expires_at = ?
            WHERE rollback_id = ?
            """,
            ("recovery-owner", old_epoch + 1, int(time.time()) + 60, rb_id),
        )
        conn.commit()

    with pytest.raises(RollbackVerificationError, match="Cannot commit rollback"):
        zombie._backend.commit_rollback(
            rb_id,
            handle,
            expected_live_digest,
            owner_id="zombie-owner",
            fencing_epoch=old_epoch,
        )
    assert zombie.current_state_id == "cp2"

    # Case B: Expire and let new manager reconcile to COMPENSATED; late commit still fails.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_rollback_journal SET lease_expires_at = ? WHERE rollback_id = ?",
            (int(time.time()) - 10, rb_id),
        )
        conn.commit()

    recovered = make_manager("recovery-owner-2")
    assert recovered.current_state_id == "cp2"
    assert recovered.has_prepared_lease is False

    with pytest.raises(RollbackVerificationError, match="Cannot commit rollback"):
        zombie._backend.commit_rollback(rb_id, handle, expected_live_digest)
    assert recovered.current_state_id == "cp2"


def test_commit_rollback_failure_in_rollback_manager_compensates_or_halts(tmp_path):
    db_path = tmp_path / "commit_failure.sqlite"
    live = {"layer1": {"x": 2}}
    fail_comp = False

    def restore_l1(state):
        if fail_comp and state == {"x": 2}:
            raise RuntimeError("compensation failed")
        live["layer1"] = dict(state)

    mgr = RollbackManager(
        restore_hooks={"layer1": restore_l1},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
    )
    mgr.save_checkpoint("cp1", {"layer1": {"x": 1}})
    mgr.save_checkpoint("cp2", {"layer1": {"x": 2}})

    orig_commit = mgr._backend.commit_rollback

    def failing_commit(*args, **kwargs):
        raise RollbackVerificationError("simulated commit failure")

    mgr._backend.commit_rollback = failing_commit  # type: ignore[method-assign]

    # Case 1: commit fails -> pre-restore state compensated cleanly, journal marked COMPENSATED.
    with pytest.raises(RollbackVerificationError, match="Commit rollback failed"):
        mgr.rollback("cp1")
    assert live["layer1"] == {"x": 2}
    assert mgr.current_state_id == "cp2"
    assert mgr.has_prepared_lease is False
    assert mgr.kill_switch_engaged is False

    # Case 2: commit fails AND compensation fails -> HALTED_SPLIT_BRAIN + kill switch engaged.
    fail_comp = True
    with pytest.raises(KillSwitchEngagedError, match="kill switch engaged"):
        mgr.rollback("cp1")
    assert mgr.kill_switch_engaged is True
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT phase FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()
    assert row == ("HALTED_SPLIT_BRAIN",)
    mgr._backend.commit_rollback = orig_commit  # type: ignore[method-assign]


def test_active_prepared_lease_blocks_save_checkpoint_and_fails_closed(tmp_path):
    db_path = tmp_path / "active_lease.sqlite"
    live = {"layer1": {"x": 1}}

    mgr1 = RollbackManager(
        restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="live-owner-1",
        lease_ttl_seconds=300,
    )
    mgr1.save_checkpoint("cp1", {"layer1": {"x": 1}})
    mgr1.save_checkpoint("cp2", {"layer1": {"x": 2}})

    mgr1._backend.prepare_rollback("cp1", {"layer1"})
    assert mgr1.has_prepared_lease is True
    assert mgr1.kill_switch_engaged is True

    # save_checkpoint must fail closed with RollbackVerificationError.
    with pytest.raises(RollbackVerificationError, match="PREPARED"):
        mgr1.save_checkpoint("cp3", {"layer1": {"x": 3}})
    assert "cp3" not in mgr1.handles
    assert mgr1.current_state_id == "cp2"

    # Another manager must NOT clear an active (unexpired) lease.
    mgr2 = RollbackManager(
        restore_hooks={"layer1": lambda s: live["layer1"].update(s)},
        capture_hooks={"layer1": lambda: dict(live["layer1"])},
        db_path=db_path,
        owner_id="live-owner-2",
        lease_ttl_seconds=300,
    )
    assert mgr2.has_prepared_lease is True
    assert mgr2.kill_switch_engaged is True
    with pytest.raises(RollbackVerificationError, match="PREPARED"):
        mgr2.rollback("cp1")


def test_layer_names_json_tampering_rejected_before_coverage_for_v2_and_v1(tmp_path):
    import json
    import time

    from arkhe_runtime.metacognition.rollback import (
        _compute_digest,
        _compute_handle_token,
        _compute_live_digest,
    )

    db_path = tmp_path / "tamper_layer_names.sqlite"
    live = {"layer1": {"x": 50}, "layer2": {"y": 60}}
    restore_calls = 0

    def restore_l1(state):
        nonlocal restore_calls
        restore_calls += 1
        live["layer1"] = dict(state)

    def restore_l2(state):
        nonlocal restore_calls
        restore_calls += 1
        live["layer2"] = dict(state)

    mgr = RollbackManager(
        restore_hooks={"layer1": restore_l1, "layer2": restore_l2},
        capture_hooks={
            "layer1": lambda: dict(live["layer1"]),
            "layer2": lambda: dict(live["layer2"]),
        },
        db_path=db_path,
    )
    mgr.save_checkpoint("cp_v2", {"layer1": {"x": 1}, "layer2": {"y": 2}})

    # Insert a valid legacy v1 checkpoint directly.
    v1_states = {"layer1": {"x": 10}, "layer2": {"y": 20}}
    v1_digest = _compute_digest("cp_v1", v1_states)
    v1_live_digest = _compute_live_digest(v1_states)
    v1_token = _compute_handle_token("cp_v1", v1_digest)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO cognitive_checkpoints
            (checkpoint_id, handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, created_at, schema_version)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                "cp_v1",
                v1_token,
                json.dumps(["layer1", "layer2"]),
                json.dumps(v1_states, sort_keys=True, separators=(",", ":")),
                v1_digest,
                v1_live_digest,
                int(time.time()),
            ),
        )
        conn.commit()

    # Tamper v2 layer_names_json with an unregistered layer -> cryptographic verification fails BEFORE coverage check.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET layer_names_json = ? WHERE checkpoint_id = ?",
            (json.dumps(["layer1", "layer2", "unregistered_layer"]), "cp_v2"),
        )
        conn.commit()

    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        mgr._backend.prepare_rollback("cp_v2", {"layer1", "layer2"})
    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        mgr.rollback("cp_v2")
    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        _ = mgr.handles

    # Restore v2 row to valid state so we can test v1 tampering cleanly.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET layer_names_json = ? WHERE checkpoint_id = ?",
            (json.dumps(["layer1", "layer2"]), "cp_v2"),
        )
        conn.commit()

    # Tamper v1 layer_names_json (omit layer2) -> fails integrity verification before mutation.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE cognitive_checkpoints SET layer_names_json = ? WHERE checkpoint_id = ?",
            (json.dumps(["layer1"]), "cp_v1"),
        )
        conn.commit()

    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        mgr._backend.prepare_rollback("cp_v1", {"layer1", "layer2"})
    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        mgr.rollback("cp_v1")
    with pytest.raises(RollbackVerificationError, match="integrity verification"):
        _ = mgr.handles

    assert restore_calls == 0
    assert live == {"layer1": {"x": 50}, "layer2": {"y": 60}}
