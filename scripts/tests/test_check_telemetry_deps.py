"""Testes de contrato para LockedDepSpec em scripts/check_telemetry_deps.py."""

from __future__ import annotations

import pathlib
import sys

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_telemetry_deps as ctd  # noqa: E402


def test_fails_on_unpinned_eval_harness_dependency(tmp_path: pathlib.Path) -> None:
    """Falha fechada quando dependência do harness de avaliação não tem versão exata ou hash em lockfile."""
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "pytest"\nversion = "9.2.0"\n',
        encoding="utf-8",
    )

    unpinned_spec = ctd.LockedDepSpec(
        name="pytest",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version=">=9.0",
        expected_hash="",
        role="eval_harness",
    )

    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(unpinned_spec,))
    assert errors, "esperava falha fechada para dependência de harness de avaliação sem pin/hash"
    joined = "\n".join(errors)
    assert "pytest" in joined
    assert "FAIL_CLOSED:" in joined
