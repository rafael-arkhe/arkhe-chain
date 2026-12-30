"""Testes determinísticos e de ausência de efeitos colaterais para grover_corrected."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path

import jsonschema
import pytest

from arkhe_quantum_validator import grover_corrected
from arkhe_quantum_validator.statevector_oracle import (
    compute_oracle_provenance_payload_sha256,
    validate_oracle_envelope,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _rust_parity_provenance_sha256(envelope: dict) -> str:
    """Replica exatamente compute_provenance_payload_sha256 de arkhe-verify-core/src/quantum_envelope.rs."""
    metadata = {
        "authority_eligible": envelope["authority_eligible"],
        "backend_name": envelope["backend_name"],
        "calibration_timestamp": envelope["calibration_timestamp"],
        "circuit_hash": envelope["circuit_hash"],
        "circuit_ir_format": envelope["circuit_ir_format"],
        "execution_regime": envelope["execution_regime"],
        "noise_model_applied": envelope["noise_model_applied"],
        "provider": envelope["provider"],
        "schema_version": envelope["schema_version"],
        "sdk_version": envelope["sdk_version"],
        "seed": envelope["seed"],
        "shots": envelope["shots"],
    }
    canonical = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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


def test_run_grover_emits_non_authoritative_envelope() -> None:
    """Teste consumidor: run_grover() emite envelope validado com authority_eligible=False."""
    from qiskit_aer.noise import NoiseModel, depolarizing_error

    schema_validator = _load_schema_validator()
    ideal = grover_corrected.run_grover(
        n=4,
        marked="1010",
        iters=3,
        shots=2048,
        seed=42,
        execution_regime="local_aer_ideal",
    )
    assert ideal["execution_regime"] == "local_aer_ideal"
    assert ideal["noise_model_applied"] is False
    assert ideal["authority_eligible"] is False
    assert isinstance(ideal["sdk_version"], str) and "qiskit==" in ideal["sdk_version"]
    assert ideal["backend"] == "aer_simulator"

    env_ideal = ideal["quantum_execution_envelope"]
    schema_validator.validate(env_ideal)
    validate_oracle_envelope(env_ideal)
    expected_ideal_digest = _rust_parity_provenance_sha256(env_ideal)
    assert env_ideal["provenance_signature"]["payload_sha256"] == expected_ideal_digest
    assert env_ideal["provenance_signature"]["signature_hex"] == expected_ideal_digest
    assert compute_oracle_provenance_payload_sha256(env_ideal) == expected_ideal_digest
    assert env_ideal["execution_regime"] == "local_aer_ideal"
    assert env_ideal["provider"] == "qiskit_aer_simulator"
    assert env_ideal["noise_model_applied"] is False
    assert env_ideal["calibration_timestamp"] is None
    assert env_ideal["authority_eligible"] is False
    assert env_ideal["circuit_ir_format"] == "openqasm3"
    assert len(env_ideal["circuit_hash"]) == 64

    noise_model = NoiseModel()
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.02, 1), ["h", "x", "rz", "p"])
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.05, 2), ["cx"])
    noisy = grover_corrected.run_grover(
        n=4,
        marked="1010",
        iters=3,
        shots=2048,
        seed=42,
        execution_regime="local_aer_noisy",
        noise_model=noise_model,
        calibration_timestamp="2026-12-30T00:00:00Z",
    )
    assert noisy["execution_regime"] == "local_aer_noisy"
    assert noisy["noise_model_applied"] is True
    assert noisy["authority_eligible"] is False
    assert noisy["fidelity"] < ideal["fidelity"]

    env_noisy = noisy["quantum_execution_envelope"]
    schema_validator.validate(env_noisy)
    validate_oracle_envelope(env_noisy)
    expected_noisy_digest = _rust_parity_provenance_sha256(env_noisy)
    assert env_noisy["provenance_signature"]["payload_sha256"] == expected_noisy_digest
    assert env_noisy["provenance_signature"]["signature_hex"] == expected_noisy_digest
    assert env_noisy["noise_model_applied"] is True
    assert env_noisy["calibration_timestamp"] == "2026-12-30T00:00:00Z"
    assert env_noisy["authority_eligible"] is False


def test_run_grover_rejects_qpu_without_credentials_and_invalid_regimes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_grover falha fechado em regimes QPU sem credenciais ou ruído inconsistente."""
    from qiskit_aer.noise import NoiseModel

    monkeypatch.delenv("IBM_QUANTUM_TOKEN", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_RESOURCE_ID", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_LOCATION", raising=False)

    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        grover_corrected.run_grover(
            n=4, marked="1010", iters=3, shots=256, execution_regime="ibm_quantum_qpu"
        )

    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        grover_corrected.run_grover(
            n=4, marked="1010", iters=3, shots=256, execution_regime="azure_quantum_qpu"
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        grover_corrected.run_grover(
            n=4, marked="1010", iters=3, shots=256, execution_regime="invalid_regime"
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        grover_corrected.run_grover(
            n=4,
            marked="1010",
            iters=3,
            shots=256,
            execution_regime="local_aer_noisy",
            noise_model=NoiseModel(),
            calibration_timestamp=None,
        )
