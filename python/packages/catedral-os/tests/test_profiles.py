"""Tests for release profiles, CLI entrypoint, and asset availability."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from catedral_os.cli import main as cli_main
from catedral_os.profiles import PROFILES, get_profile, list_profiles

EXPECTED_PROFILES = ["v86", "v87", "v98", "v100", "v145", "v152", "v280", "v294", "v304"]


def test_all_expected_profiles_registered():
    assert list_profiles() == EXPECTED_PROFILES
    for name in EXPECTED_PROFILES:
        prof = get_profile(name)
        assert prof.name == name
        assert prof.ledger_id == f"catedral-os-{name}"
        assert prof.runner is not None


def test_get_profile_normalizes_prefix_and_rejects_unknown():
    assert get_profile("98").name == "v98"
    assert get_profile("V294").name == "v294"
    with pytest.raises(KeyError):
        get_profile("v999")


def test_profile_asset_paths_exist():
    for name, prof in PROFILES.items():
        if prof.prolog_file:
            assert Path(prof.prolog_file).is_file(), f"Missing Prolog asset for {name}"
        if prof.dashboard_asset:
            assert Path(prof.dashboard_asset).is_file(), f"Missing dashboard asset for {name}"
        if prof.theorem_file:
            assert Path(prof.theorem_file).is_file(), f"Missing Lean theorem asset for {name}"


def test_cli_list_and_describe_profiles(capsys):
    rc = cli_main(["--list-profiles"])
    assert rc == 0
    out = capsys.readouterr().out
    for name in EXPECTED_PROFILES:
        assert name in out

    rc2 = cli_main(["--profile", "v280", "--describe-profile"])
    assert rc2 == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["name"] == "v280"
    assert meta["ledger_id"] == "catedral-os-v280"
    assert "I238" in meta["invariants"]
