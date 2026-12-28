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
