"""Tests for canonical AnubisVeto thresholds and lazy amaranth loading."""

from __future__ import annotations

import importlib.util

import pytest

from catedral_os.veto.anubis_veto import AnubisVeto, _q


def test_anubis_veto_thresholds_and_fixed_point():
    assert AnubisVeto.ALPHA_WARN == 0.85
    assert AnubisVeto.ALPHA_KILL == 0.95
    assert AnubisVeto.SCALE == 256
    assert _q(0.85) == 218
    assert _q(0.95) == 243
    assert _q(1.0) == 256


def test_anubis_veto_lazy_amaranth_behavior():
    if importlib.util.find_spec("amaranth") is None:
        with pytest.raises(ImportError, match="amaranth"):
            AnubisVeto()
    else:
        veto = AnubisVeto()
        assert veto.width == 12
