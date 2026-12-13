import copy
import sqlite3
import threading
import time
from dataclasses import FrozenInstanceError
from types import MappingProxyType
import pytest
from arkhe_runtime.registry import Registry, RestorableLayer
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


def test_rollback_manager_rejects_unpaired_restore_hook_and_missing_capture_support():
    manager = RollbackManager()
    with pytest.raises(RollbackVerificationError, match="paired capture_callback"):
        manager.register_restore_hook("layer1", lambda _state: None)

    with pytest.raises(RollbackVerificationError, match="paired capture_callback"):
        RollbackManager(restore_hooks={"layer1": lambda _state: None})

    # If a capture hook is removed after checkpoint creation, rollback rejects fail-closed
    live = {"x": 1}
    paired = RollbackManager()
    paired.register_layer_hooks("layer1", lambda: dict(live), lambda s: live.update(s))
    paired.save_checkpoint("cp1", {"layer1": {"x": 1}})
    del paired._capture_hooks["layer1"]

    with pytest.raises(RollbackVerificationError, match="lack capture support"):
        paired.rollback("cp1")


def test_rollback_recovers_from_nan_and_inf_live_state_and_records_diagnostic_on_failure():
    class NumericLayer:
        def __init__(self, initial):
            self.state = initial
            self.fail_restore = False

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            if self.fail_restore:
                raise RuntimeError("encoder write fault")
            self.state = dict(state)

    layer = NumericLayer({"weight": 1.0, "bias": 0.5})
    registry = Registry()
    registry.register("numeric", layer)
    assert isinstance(layer, RestorableLayer)

    manager = RollbackManager(registry=registry)
    saved = manager.save_checkpoint("cp_clean", {"numeric": {"weight": 1.0, "bias": 0.5}})

    # Strict allow_nan=False still rejects saving NaN/Inf checkpoints
    with pytest.raises(ValueError):
        manager.save_checkpoint("cp_nan", {"numeric": {"weight": float("nan"), "bias": 0.0}})

    # Corrupt live state with NaN and Inf -> recovery to clean checkpoint succeeds!
    layer.state = {"weight": float("nan"), "bias": float("inf")}
    restored = manager.rollback("cp_clean")
    assert restored == saved
    assert layer.state == {"weight": 1.0, "bias": 0.5}
    assert manager.kill_switch_engaged is False

    # If restoration fails while live state is NaN -> engages L2 kill switch with diagnostic digest
    layer.state = {"weight": float("-inf"), "bias": float("nan")}
    layer.fail_restore = True
    with pytest.raises(KillSwitchEngagedError, match="pre_restore_diagnostic_digest="):
        manager.rollback("cp_clean")
    assert manager.kill_switch_engaged is True

    with sqlite3.connect(str(manager.db_path)) as conn:
        row = conn.execute(
            "SELECT phase, observed_live_digest, error_reason "
            "FROM cognitive_rollback_journal ORDER BY rollback_id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    phase, observed_digest, error_reason = row
    assert phase == "HALTED_SPLIT_BRAIN"
    assert isinstance(observed_digest, str) and ":" in observed_digest
    assert "pre_restore_diagnostic_digest=" in error_reason


def test_rollback_single_flight_across_threads_and_connections_and_commit_guards(tmp_path):
    db_file = tmp_path / "shared_rollback.sqlite"
    active_restores = 0
    max_concurrent_restores = 0
    counter_lock = threading.Lock()

    class SlowLayer:
        def __init__(self, initial):
            self.state = dict(initial)

        def capture_state(self):
            return dict(self.state)

        def restore_state(self, state):
            nonlocal active_restores, max_concurrent_restores
            with counter_lock:
                active_restores += 1
                max_concurrent_restores = max(max_concurrent_restores, active_restores)
            try:
                time.sleep(0.03)
                self.state = dict(state)
            finally:
                with counter_lock:
                    active_restores -= 1

    layer = SlowLayer({"v": 0})
    registry = Registry()
    registry.register("slow", layer)
    manager = RollbackManager(registry=registry, db_path=db_file)
    manager.save_checkpoint("cp1", {"slow": {"v": 1}})
    manager.save_checkpoint("cp2", {"slow": {"v": 2}})

    errors: list[Exception] = []

    def _worker(target_id: str) -> None:
        try:
            manager.rollback(target_id)
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=("cp1",))
    t2 = threading.Thread(target=_worker, args=("cp2",))
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert not errors
    assert max_concurrent_restores == 1

    # Separate SQLite connections cannot overlap in PREPARED phase
    other_manager = RollbackManager(registry=registry, db_path=db_file)
    rb_id, handle, _states, live_digest = manager._backend.prepare_rollback("cp1", {"slow"})
    try:
        with pytest.raises(RollbackVerificationError, match="PREPARED"):
            other_manager._backend.prepare_rollback("cp2", {"slow"})

        # Engage kill switch before commit -> commit_rollback fails closed!
        other_manager._backend.engage_kill_switch("test-op", "emergency halt before commit")
        with pytest.raises(KillSwitchEngagedError, match="emergency halt before commit"):
            manager._backend.commit_rollback(rb_id, handle, live_digest)
    finally:
        manager._backend.record_rollback_failure(rb_id, "HALTED_SPLIT_BRAIN", "test cleanup")

    # Attempting to commit a non-PREPARED row fails closed (rowcount != 1)
    # Disengage kill switch directly to test the WHERE phase = 'PREPARED' guard
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE broker_global_kill_switch SET engaged = 0 WHERE id = 1")
        conn.commit()
    with pytest.raises(RollbackVerificationError, match="expected 1 PREPARED journal row"):
        manager._backend.commit_rollback(rb_id, handle, live_digest)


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
