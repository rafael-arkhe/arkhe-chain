import copy
from types import MappingProxyType

import pytest
from arkhe_runtime.registry import Registry, RestorableLayer


class DummyPlugin:
    pass


class StatefulLayer:
    def __init__(self, initial_state):
        self.state = initial_state
        self.restore_calls = 0

    def capture_state(self):
        return copy.deepcopy(self.state)

    def restore_state(self, state) -> None:
        self.restore_calls += 1
        self.state = state
        # Mutate received dict to verify deep-copy isolation from caller
        if isinstance(state, dict):
            state["mutated_by_layer"] = True


class RestoreOnlyPlugin:
    def restore_state(self, state) -> None:
        self.state = state


def test_registry_registration_and_resolution():
    registry = Registry()
    registry.register("dummy", DummyPlugin)

    resolved = registry.resolve("dummy")
    assert resolved is DummyPlugin


def test_registry_resolve_missing():
    registry = Registry()
    with pytest.raises(KeyError):
        registry.resolve("non_existent")


def test_registry_restore_layers_applies_deep_copied_states():
    layer_a = StatefulLayer({"step": 99})
    layer_b = StatefulLayer({"items": [9, 9]})
    assert isinstance(layer_a, RestorableLayer)
    assert not isinstance(DummyPlugin(), RestorableLayer)

    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("layer_b", layer_b)

    snapshot = {"layer_a": {"step": 1, "nested": {"v": 2}}, "layer_b": {"items": [1, 2]}}
    registry.restore_layers(snapshot)

    assert layer_a.restore_calls == 1
    assert layer_b.restore_calls == 1
    assert layer_a.state["step"] == 1
    assert layer_a.state["nested"] == {"v": 2}
    assert layer_b.state["items"] == [1, 2]
    # Caller snapshot was not mutated by StatefulLayer.restore_state
    assert "mutated_by_layer" not in snapshot["layer_a"]
    assert "mutated_by_layer" not in snapshot["layer_b"]


def test_registry_restore_layers_missing_plugin_fails_without_partial_rollback():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)

    with pytest.raises(KeyError):
        registry.restore_layers({"layer_a": {"step": 1}, "missing_layer": {"step": 2}})

    assert layer_a.restore_calls == 0
    assert layer_a.state == {"step": 99}


def test_registry_restore_layers_non_restorable_plugin_fails_without_partial_rollback():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("dummy", DummyPlugin())

    with pytest.raises(TypeError):
        registry.restore_layers({"layer_a": {"step": 1}, "dummy": {"x": 2}})

    assert layer_a.restore_calls == 0
    assert layer_a.state == {"step": 99}


def test_registry_restore_layers_accepts_mapping_proxy():
    layer_a = StatefulLayer({"step": 99})
    registry = Registry()
    registry.register("layer_a", layer_a)

    frozen_states = MappingProxyType({"layer_a": MappingProxyType({"step": 5})})
    registry.restore_layers(frozen_states)

    assert layer_a.restore_calls == 1
    assert layer_a.state["step"] == 5


def test_registry_capture_layers_and_requires_capture_state():
    layer_a = StatefulLayer({"step": 3})
    registry = Registry()
    registry.register("layer_a", layer_a)
    assert registry.has_layer("layer_a") is True
    assert registry.has_layer("missing") is False
    assert registry.layer_names() == ("layer_a",)

    captured = registry.capture_layers()
    assert captured == {"layer_a": {"step": 3}}
    captured["layer_a"]["step"] = 999
    assert layer_a.state == {"step": 3}

    # A plugin with only restore_state (missing capture_state) is rejected
    restore_only = RestoreOnlyPlugin()
    assert not isinstance(restore_only, RestorableLayer)
    registry.register("legacy", restore_only)
    with pytest.raises(TypeError, match="RestorableLayer"):
        registry.restore_layers({"layer_a": {"step": 1}, "legacy": {"step": 2}})
    assert layer_a.restore_calls == 0
    assert layer_a.state == {"step": 3}


def test_self_model_snapshot_contract_fail_closed_and_immutability():
    from dataclasses import FrozenInstanceError

    from arkhe_runtime.self_model import SelfModel, SelfModelSnapshot

    model = SelfModel(identity="snapshot-contract-node", max_history_entries=4)
    model.broadcast(
        [
            {
                "kind": "signal-a",
                "value": "v1",
                "salience": 0.9,
                "noise_level": 0.05,
            }
        ]
    )
    raw = model.capture_state()
    snap = SelfModelSnapshot.from_dict(raw)

    assert snap.to_dict() == raw
    with pytest.raises(FrozenInstanceError):
        snap.step_index = 999  # type: ignore[misc]

    # Controles negativos fail-closed do contrato SelfModelSnapshot.from_dict
    invalid_cases = [
        ("attention_schema_active", "false"),
        ("process_self_model_active", 0),
        ("broadcast_active", None),
        ("metacognition_active", "true"),
        ("noise_threshold", 0.0),
        ("noise_threshold", -0.1),
        ("noise_threshold", float("nan")),
        ("noise_threshold", float("inf")),
        ("estimated_transition", "InvalidTransition"),
        ("step_index", True),
        ("step_index", -1),
        ("run_index", False),
        ("max_history_entries", 0),
        ("estimated_focus_share_bps", float("nan")),
        ("estimated_competition_bps", 10_001.0),
        ("unregulated_noise_drift", -0.5),
        ("last_effective_noise", float("inf")),
        ("last_process_confidence_bps", True),
        ("last_process_confidence_bps", 10_001),
        ("observed_task_schemas", ["not", "a", "dict"]),
        ("workspace", "not-a-list"),
        ("self_modification_history", ["not-a-dict"]),
    ]
    for field_name, bad_value in invalid_cases:
        tampered = copy.deepcopy(raw)
        tampered[field_name] = bad_value
        with pytest.raises(ValueError):
            SelfModelSnapshot.from_dict(tampered)


def test_registry_restore_layers_preserves_self_model_state_on_failure():
    """Consumidor multi-camada: falha em SelfModel.restore_state não deixa estado rasgado."""
    from arkhe_runtime.self_model import SelfModel

    layer_a = StatefulLayer({"step": 10})
    self_model = SelfModel(identity="registry-atomic-node", max_history_entries=4)
    self_model.broadcast(
        [
            {
                "kind": "telemetry",
                "value": "baseline",
                "salience": 0.8,
                "noise_level": 0.08,
            }
        ]
    )
    baseline_self_model_state = self_model.capture_state()

    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("self_model", self_model)

    tampered_self_model = copy.deepcopy(baseline_self_model_state)
    tampered_self_model["step_index"] = 777
    tampered_self_model["attention_schema_active"] = False
    tampered_self_model["broadcast_active"] = False
    tampered_self_model["noise_threshold"] = 0.5
    tampered_self_model["longitudinal_history"] = [
        {
            "run_index": 0,
            "step_index": 0,
            "modeling_scope": "ProcessDynamics",
            "calibration_confidence_bps": 5000,
            "observed_domain_count": 0,
            "state_digest": "invalid-digest",
        }
    ]

    with pytest.raises(ValueError, match="state_digest"):
        registry.restore_layers({"layer_a": {"step": 99}, "self_model": tampered_self_model})

    # Camada anterior compensada pelo Registry e própria camada self_model sem torn state.
    assert layer_a.state["step"] == 10
    assert self_model.capture_state() == baseline_self_model_state


def test_registry_restore_layers_self_model_atomic_no_torn_state():
    """Falha em SelfModel.restore_state compensa outras camadas e não deixa SelfModel rasgado."""
    from arkhe_runtime.self_model import SelfModel

    layer_a = StatefulLayer({"step": 10})
    self_model = SelfModel(identity="atomic-node", max_history_entries=4)
    self_model.broadcast(
        [
            {
                "kind": "telemetry",
                "value": "nominal",
                "salience": 0.85,
                "noise_level": 0.04,
            }
        ]
    )
    self_model.lesion_metacognition()
    baseline_self_state = self_model.capture_state()

    registry = Registry()
    registry.register("layer_a", layer_a)
    registry.register("self_model", self_model)

    # Snapshot adulterado muta campos anteriores (flags, step_index, noise_threshold) e falha no histórico.
    tampered_self = copy.deepcopy(baseline_self_state)
    tampered_self["metacognition_active"] = True
    tampered_self["step_index"] = 777
    tampered_self["noise_threshold"] = 0.5
    tampered_self["longitudinal_history"] = [
        {
            "run_index": 0,
            "step_index": 0,
            "modeling_scope": "ProcessDynamics",
            "calibration_confidence_bps": 5000,
            "observed_domain_count": 0,
            "state_digest": "invalid-digest",
        }
    ]

    with pytest.raises(ValueError, match="state_digest"):
        registry.restore_layers({"layer_a": {"step": 99}, "self_model": tampered_self})

    # Camada anterior foi compensada e SelfModel permanece 100% intacto (sem estado rasgado).
    assert layer_a.state["step"] == 10
    assert self_model.capture_state() == baseline_self_state
    assert self_model.metacognition_active is False
    assert self_model.step_index == baseline_self_state["step_index"]


def test_self_model_restore_state_rejects_zero_noise_threshold_and_non_bool_flags():
    """restore_state rejeita noise_threshold=0.0 e flags não-bool sem mutar o modelo."""
    from arkhe_runtime.self_model import SelfModel

    model = SelfModel(identity="fail-closed-node")
    model.broadcast([{"kind": "sig", "value": "ok", "salience": 0.8, "noise_level": 0.05}])
    baseline = model.capture_state()

    zero_noise = copy.deepcopy(baseline)
    zero_noise["noise_threshold"] = 0.0
    zero_noise["step_index"] = 99
    with pytest.raises(ValueError, match="noise_threshold"):
        model.restore_state(zero_noise)
    assert model.capture_state() == baseline

    # broadcast subsequente não dispara ZeroDivisionError
    result = model.broadcast(
        [{"kind": "sig", "value": "after", "salience": 0.7, "noise_level": 0.05}]
    )
    assert result["self_report"]["reported_focus_id"] is not None

    baseline_after = model.capture_state()
    bad_flag = copy.deepcopy(baseline_after)
    bad_flag["attention_schema_active"] = "false"
    with pytest.raises(ValueError, match="attention_schema_active"):
        model.restore_state(bad_flag)
    assert model.capture_state() == baseline_after

    bad_transition = copy.deepcopy(baseline_after)
    bad_transition["estimated_transition"] = "CorruptedState"
    with pytest.raises(ValueError, match="estimated_transition"):
        model.restore_state(bad_transition)
    assert model.capture_state() == baseline_after
