"""Testes consumidores da trava epistêmica QNB em arkhe_jax_v60."""

from __future__ import annotations

import pytest
from arkhe_validators.arkhe_jax_v60 import (
    ArkheJAXv6,
    SyntheticExosomeToyBridge,
    SyntheticMicrotubuleToyModel,
    ValidatedExosomeBridge,
    ValidatedMicrotubuleSurfaceCode,
)


def test_synthetic_toy_models_expose_immutable_qnb_locks() -> None:
    surface = SyntheticMicrotubuleToyModel()
    bridge = SyntheticExosomeToyBridge()

    for target in (
        SyntheticMicrotubuleToyModel,
        surface,
        SyntheticExosomeToyBridge,
        bridge,
    ):
        assert target.QNB_EPISTEMIC_STATUS == "SYNTHETIC_TOY_MODEL"
        assert target.QNB_CLASSICAL_NULL_COMPARED is False
        assert target.QNB_COGNITIVE_FUNCTION == "NOT_DEMONSTRATED"

        with pytest.raises(AttributeError):
            target.QNB_EPISTEMIC_STATUS = "VALIDATED"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            target.QNB_CLASSICAL_NULL_COMPARED = True  # type: ignore[misc]
        with pytest.raises(AttributeError):
            target.QNB_COGNITIVE_FUNCTION = "DEMONSTRATED"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            delattr(target, "QNB_EPISTEMIC_STATUS")
        with pytest.raises(AttributeError):
            delattr(target, "QNB_COGNITIVE_FUNCTION")


def test_deprecated_aliases_warn_and_preserve_epistemic_locks() -> None:
    with pytest.warns(DeprecationWarning, match="SyntheticMicrotubuleToyModel"):
        legacy_surface = ValidatedMicrotubuleSurfaceCode()
    assert isinstance(legacy_surface, SyntheticMicrotubuleToyModel)
    assert legacy_surface.QNB_EPISTEMIC_STATUS == "SYNTHETIC_TOY_MODEL"
    assert legacy_surface.QNB_COGNITIVE_FUNCTION == "NOT_DEMONSTRATED"

    with pytest.warns(DeprecationWarning, match="SyntheticExosomeToyBridge"):
        legacy_bridge = ValidatedExosomeBridge()
    assert isinstance(legacy_bridge, SyntheticExosomeToyBridge)
    assert legacy_bridge.QNB_EPISTEMIC_STATUS == "SYNTHETIC_TOY_MODEL"
    assert legacy_bridge.QNB_COGNITIVE_FUNCTION == "NOT_DEMONSTRATED"


def test_arkhe_jax_v6_uses_synthetic_toy_models(tmp_path) -> None:
    engine = ArkheJAXv6(state_file=str(tmp_path / "state.json"))
    assert type(engine.surface) is SyntheticMicrotubuleToyModel
    assert type(engine.exosome) is SyntheticExosomeToyBridge
    assert engine.surface.QNB_EPISTEMIC_STATUS == "SYNTHETIC_TOY_MODEL"
    assert engine.exosome.QNB_COGNITIVE_FUNCTION == "NOT_DEMONSTRATED"
