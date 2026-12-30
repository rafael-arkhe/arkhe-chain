"""Testes determinísticos e de ausência de efeitos colaterais para grover_corrected."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from arkhe_quantum_validator import grover_corrected


def test_import_has_no_filesystem_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Importar/recarregar grover_corrected não grava grover_6_011001.qasm no diretório atual."""
    monkeypatch.chdir(tmp_path)
    importlib.reload(grover_corrected)
    assert list(tmp_path.iterdir()) == []


def test_run_grover_is_deterministic_with_seed() -> None:
    """Execuções repetidas com a mesma seed produzem contagens e QASM idênticos."""
    first = grover_corrected.run_grover(shots=2048, seed=42)
    second = grover_corrected.run_grover(shots=2048, seed=42)

    assert first["marked"] == "011001"
    assert first["fidelity"] > 0.9
    assert first == second


def test_run_grover_writes_qasm_only_when_requested(tmp_path: Path) -> None:
    """Grava arquivo OPENQASM 2.0 apenas quando qasm_output_path é especificado."""
    out_file = tmp_path / "grover_6_011001.qasm"
    result = grover_corrected.run_grover(shots=1024, seed=42, qasm_output_path=out_file)

    assert result["qasm_path"] == str(out_file)
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "OPENQASM 2.0;" in content
    assert "// Grover: 6 qubits, marcado |011001>, 6 iteracoes" in content


def test_run_grover_rejects_invalid_inputs_fail_closed() -> None:
    """Entradas inválidas falham de forma fechada com ValueError."""
    with pytest.raises(ValueError):
        grover_corrected.run_grover(n=6, marked="012001")
    with pytest.raises(ValueError):
        grover_corrected.run_grover(n=5, marked="011001")
    with pytest.raises(ValueError):
        grover_corrected.run_grover(iters=0)
    with pytest.raises(ValueError):
        grover_corrected.run_grover(shots=0)
