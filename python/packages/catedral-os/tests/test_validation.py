"""Tests for canonical validation modules (Prolog escaping & Lean validators)."""

from __future__ import annotations

import pytest

from catedral_os.validation import (
    ConsolidationLeanValidator,
    InvariantStatus,
    NHSELeanValidator,
    _escape_prolog_atom,
)


def test_escape_prolog_atom_vectors():
    assert _escape_prolog_atom("plain") == "plain"
    assert _escape_prolog_atom("it's\\test\n\r\t") == "it\\'s\\\\test\\n\\r\\t"
    with pytest.raises(ValueError):
        _escape_prolog_atom("bad\x00byte")
    with pytest.raises(TypeError):
        _escape_prolog_atom(123)  # type: ignore[arg-type]


def test_consolidation_and_nhse_validators():
    v280 = ConsolidationLeanValidator()
    rep280 = v280.verify(
        {
            "phi_history": [0.7, 0.8, 0.85],
            "phi_star": 0.85,
            "warp": 0.85,
            "delta_reward": 0.1,
            "ipfs_cid": "a" * 64,
            "chain_ok": True,
            "replay_size": 10,
            "replay_mean_priority": 1.0,
            "cpu_usage": 1.0,
            "memory_usage": 20.0,
        }
    )
    assert rep280.any_violated is False
    assert rep280.to_dict()["I238"]["status"] == InvariantStatus.VERIFIED.value

    v294 = NHSELeanValidator()
    rep294 = v294.verify(
        {
            "enhancement": 2.5,
            "cramer_rao": 0.05,
            "robustness_ratio": 0.92,
            "multi_parameter_det": 1.5,
            "duality_param": 1.0,
        }
    )
    assert rep294.all_verified is True
    assert rep294.any_violated is False
