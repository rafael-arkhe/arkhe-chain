"""Testes determinísticos e de ausência de efeitos colaterais para grover_corrected."""

from __future__ import annotations

import importlib
import json
import re
from pathlib import Path

import jsonschema
import pytest
import qiskit

from arkhe_quantum_validator import grover_corrected
from arkhe_quantum_validator.statevector_oracle import (
    StatevectorOracleError,
    compute_oracle_provenance_payload_sha256,
    validate_oracle_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def test_import_has_no_filesystem_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Importar/recarregar grover_corrected não grava grover_6_011001.qasm no diretório atual."""
    monkeypatch.chdir(tmp_path)
    importlib.reload(grover_corrected)
    assert list(tmp_path.iterdir()) == []


def test_run_grover_is_deterministic_with_seed() -> None:
    """Execuções repetidas com a mesma seed produzem contagens e QASM idênticos."""
    fixed_ts = "2026-12-30T00:00:00Z"
    first = grover_corrected.run_grover(shots=2048, seed=42, signed_at=fixed_ts)
    second = grover_corrected.run_grover(shots=2048, seed=42, signed_at=fixed_ts)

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


def test_run_grover_emits_non_authoritative_envelope() -> None:
    """Teste consumidor: run_grover substitui campo solto de backend por envelope local_aer_ideal não autoritativo."""
    schema_validator = _load_schema_validator()
    result = grover_corrected.run_grover(shots=1024, seed=42)

    assert "backend" not in result
    envelope = result["execution_envelope"]
    schema_validator.validate(envelope)
    validate_oracle_envelope(envelope)

    assert envelope["schema_version"] == "1.0.0"
    assert envelope["execution_regime"] == "local_aer_ideal"
    assert envelope["provider"] == "qiskit_statevector_sampler"
    assert envelope["backend_name"] == "basic_simulator"
    assert envelope["sdk_version"] == f"qiskit=={qiskit.__version__}"
    assert envelope["circuit_ir_format"] == "openqasm3"
    assert _SHA256_HEX_RE.fullmatch(envelope["circuit_hash"])
    assert envelope["seed"] == 42
    assert envelope["shots"] == 1024
    assert envelope["calibration_timestamp"] is None
    assert envelope["noise_model_applied"] is False
    assert envelope["authority_eligible"] is False

    sig = envelope["provenance_signature"]
    expected_digest = compute_oracle_provenance_payload_sha256(envelope)
    assert sig["algorithm"] == "sha256-envelope-digest-v1"
    assert sig["payload_sha256"] == expected_digest
    assert sig["signature_hex"] == expected_digest
    assert sig["signer_id"] == "arkhe-quantum-validator-grover-corrected"

    assert envelope["payload"]["marked"] == "011001"
    assert envelope["payload"]["n"] == 6

    with pytest.raises(StatevectorOracleError, match="seed"):
        grover_corrected.run_grover(shots=256, seed=None)
    with pytest.raises(StatevectorOracleError, match="seed"):
        grover_corrected.run_grover(shots=256, seed=-1)
