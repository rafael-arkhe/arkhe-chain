"""Testes de exportação de pacote e resolução de biblioteca de `arkhe_validators`."""

from __future__ import annotations

import sys
from pathlib import Path

import arkhe_validators
from arkhe_validators import (
    cluster_client,
    governance_validators,
    likelihood_analysis,
    thermodynamics_simulator,
    toon_ledger,
)


def test_arkhe_validators_exports_governance_modules() -> None:
    for name in (
        "agi_validators",
        "cluster_client",
        "governance_validators",
        "likelihood_analysis",
        "thermodynamics_simulator",
        "toon_ledger",
    ):
        assert name in arkhe_validators.__all__
        assert hasattr(arkhe_validators, name)

    assert toon_ledger.governance_validators is governance_validators
    assert cluster_client.governance_validators is governance_validators
    assert likelihood_analysis.governance_validators is governance_validators
    assert hasattr(thermodynamics_simulator, "ThermodynamicsLedger")


def test_default_library_path_prefers_env_then_cwd(monkeypatch, tmp_path: Path) -> None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    env_lib = tmp_path / f"custom_gov{ext}"
    env_lib.write_bytes(b"")

    monkeypatch.setenv("ARKHE_GOVERNANCE_LIB", str(env_lib))
    assert governance_validators._default_library_path() == env_lib

    monkeypatch.delenv("ARKHE_GOVERNANCE_LIB", raising=False)
    monkeypatch.chdir(tmp_path)
    expected_cwd_lib = (
        tmp_path
        / "src"
        / "Governance"
        / ".lake"
        / "build"
        / "lib"
        / f"libgovernance__proofs_Governance{ext}"
    )
    assert governance_validators._default_library_path() == expected_cwd_lib

    expected_cwd_lib.parent.mkdir(parents=True, exist_ok=True)
    expected_cwd_lib.write_bytes(b"")
    assert governance_validators._default_library_path() == expected_cwd_lib
