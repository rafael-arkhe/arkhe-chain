"""Testes determinísticos e de ausência de efeitos colaterais para grover_corrected."""

from __future__ import annotations

import copy
import importlib
import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import qiskit
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    compute_provenance_payload_sha256,
    validate_quantum_execution_envelope,
)

from arkhe_quantum_validator import grover_corrected
from arkhe_quantum_validator.statevector_oracle import StatevectorOracleError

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


def _strip_volatile_timing_from_result(result: dict[str, Any]) -> dict[str, Any]:
    """Remove apenas timing_breakdown real e assinatura dependente dele para comparar determinismo."""
    cleaned = copy.deepcopy(result)
    for key in ("quantum_execution_envelope", "execution_envelope"):
        env = cleaned.get(key)
        if isinstance(env, dict):
            payload = env.get("payload")
            if isinstance(payload, dict):
                payload.pop("timing_breakdown", None)
            env.pop("provenance_signature", None)
    return cleaned


def test_run_grover_is_deterministic_with_seed() -> None:
    """Execuções repetidas com a mesma seed produzem contagens, QASM e codesign_budget idênticos."""
    fixed_ts = "2026-12-30T00:00:00Z"
    first = grover_corrected.run_grover(shots=2048, seed=42, signed_at=fixed_ts)
    second = grover_corrected.run_grover(shots=2048, seed=42, signed_at=fixed_ts)

    assert first["marked"] == "011001"
    assert first["fidelity"] > 0.9
    assert "timing_breakdown" in first["quantum_execution_envelope"]["payload"]
    assert "timing_breakdown" in second["quantum_execution_envelope"]["payload"]
    assert (
        first["quantum_execution_envelope"]["payload"]["codesign_budget"]
        == second["quantum_execution_envelope"]["payload"]["codesign_budget"]
    )
    assert _strip_volatile_timing_from_result(first) == _strip_volatile_timing_from_result(second)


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
    assert "backend" not in ideal
    assert ideal["execution_regime"] == "local_aer_ideal"
    assert ideal["noise_model_applied"] is False
    assert ideal["authority_eligible"] is False
    assert ideal["sdk_version"].startswith(f"qiskit=={qiskit.__version__};qiskit-aer==")

    env_ideal = ideal["quantum_execution_envelope"]
    assert ideal["execution_envelope"] == env_ideal
    schema_validator.validate(env_ideal)
    validate_quantum_execution_envelope(env_ideal)
    expected_ideal_digest = compute_provenance_payload_sha256(env_ideal)
    assert env_ideal["provenance_signature"]["payload_sha256"] == expected_ideal_digest
    assert env_ideal["provenance_signature"]["signature_hex"] == expected_ideal_digest
    assert (
        env_ideal["provenance_signature"]["signer_id"] == "arkhe-quantum-validator-grover-corrected"
    )
    tampered_ideal = copy.deepcopy(env_ideal)
    tampered_ideal["payload"]["fidelity"] = 0.0
    with pytest.raises(QuantumEnvelopeError, match="payload_sha256 divergente"):
        validate_quantum_execution_envelope(tampered_ideal)
    assert env_ideal["execution_regime"] == "local_aer_ideal"
    assert env_ideal["provider"] == "qiskit_aer_simulator"
    assert env_ideal["backend_name"] == "aer_simulator"
    assert env_ideal["noise_model_applied"] is False
    assert env_ideal["calibration_timestamp"] is None
    assert env_ideal["authority_eligible"] is False
    assert env_ideal["circuit_ir_format"] == "openqasm3"
    assert _SHA256_HEX_RE.fullmatch(env_ideal["circuit_hash"])
    assert env_ideal["payload"]["marked"] == "1010"
    assert env_ideal["payload"]["n"] == 4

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
    assert "backend" not in noisy
    assert noisy["execution_regime"] == "local_aer_noisy"
    assert noisy["noise_model_applied"] is True
    assert noisy["authority_eligible"] is False
    assert noisy["fidelity"] < ideal["fidelity"]

    env_noisy = noisy["quantum_execution_envelope"]
    assert noisy["execution_envelope"] == env_noisy
    schema_validator.validate(env_noisy)
    validate_quantum_execution_envelope(env_noisy)
    expected_noisy_digest = compute_provenance_payload_sha256(env_noisy)
    assert env_noisy["provenance_signature"]["payload_sha256"] == expected_noisy_digest
    assert env_noisy["provenance_signature"]["signature_hex"] == expected_noisy_digest
    tampered_noisy = copy.deepcopy(env_noisy)
    tampered_noisy["payload"]["fidelity"] = 0.0
    with pytest.raises(QuantumEnvelopeError, match="payload_sha256 divergente"):
        validate_quantum_execution_envelope(tampered_noisy)
    assert env_noisy["noise_model_applied"] is True
    assert env_noisy["calibration_timestamp"] == "2026-12-30T00:00:00Z"
    assert env_noisy["authority_eligible"] is False

    with pytest.raises(StatevectorOracleError, match="seed"):
        grover_corrected.run_grover(shots=256, seed=None)
    with pytest.raises(StatevectorOracleError, match="seed"):
        grover_corrected.run_grover(shots=256, seed=-1)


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
