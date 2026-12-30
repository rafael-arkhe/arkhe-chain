"""Testes de contrato e regressão para QuantumResilienceValidatorV3 (síntese v-chain)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest
import qiskit
from qiskit.quantum_info import Statevector

from arkhe_quantum_validator.statevector_oracle import (
    StatevectorOracleError,
    compute_oracle_provenance_payload_sha256,
    validate_oracle_envelope,
)
from arkhe_quantum_validator.validator_v3 import QuantumResilienceValidatorV3

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _vector_from_bitstring(bitstring: str) -> list[float]:
    return [0.9 if bit == "1" else 0.1 for bit in bitstring]


def test_ancilla_decomposition_arbitrary_target() -> None:
    """Teste consumidor: use_ancilla=True sintetiza v-chain para qualquer target arbitrário."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    targets = ["101010", "000000", "111111", "011001"]
    hashes: dict[str, str] = {}

    for expected in targets:
        result = validator.validate(
            latent_vector=_vector_from_bitstring(expected),
            shots=2048,
            iters=6,
            seed=42,
        )
        assert result["marked_state"] == expected
        assert result["decomposition"] == "ancilla"
        assert result["fidelity"] > 0.9, (
            f"Fidelidade insuficiente para alvo {expected}: {result['fidelity']}"
        )
        assert result["is_resilient"] is True
        hashes[expected] = result["circuit_hash"]

    # Alvos distintos devem produzir circuitos e hashes distintos (sem QASM estático).
    assert len(set(hashes.values())) == len(targets)

    # Também deve aceitar target arbitrário diretamente por bitstring (incluindo n != 6).
    direct = validator.validate(target="1010", shots=2048, iters=3, seed=42)
    assert direct["marked_state"] == "1010"
    assert direct["decomposition"] == "ancilla"
    assert direct["fidelity"] > 0.9
    assert direct["is_resilient"] is True


def test_qiskit_decomposition_arbitrary_target() -> None:
    """Opção 1: use_ancilla=False propaga marked=target para alvos arbitrários."""
    validator = QuantumResilienceValidatorV3(use_ancilla=False)

    for expected in ("101010", "001100"):
        result = validator.validate(
            latent_vector=_vector_from_bitstring(expected),
            shots=2048,
            iters=6,
            seed=42,
        )
        assert result["marked_state"] == expected
        assert result["decomposition"] == "qiskit"
        assert result["fidelity"] > 0.9
        assert result["is_resilient"] is True


def test_validate_custom_latent_vector_and_determinism() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=False)
    latent_vector = [1, 0, 1, 0, 1, 0]
    fixed_ts = "2026-12-30T00:00:00Z"

    first = validator.validate(
        latent_vector=latent_vector,
        shots=2048,
        iters=6,
        seed=42,
        signed_at=fixed_ts,
    )
    second = validator.validate(
        latent_vector=latent_vector,
        shots=2048,
        iters=6,
        seed=42,
        signed_at=fixed_ts,
    )

    assert first["marked_state"] == "101010"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second


def test_validate_ancilla_default_target_succeeds() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=True)
    fixed_ts = "2026-12-30T00:00:00Z"

    first = validator.validate(shots=2048, seed=42, signed_at=fixed_ts)
    second = validator.validate(
        latent_vector=[0, 1, 1, 0, 0, 1],
        shots=2048,
        seed=42,
        signed_at=fixed_ts,
    )

    assert first["marked_state"] == "011001"
    assert first["decomposition"] == "ancilla"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second


def test_validate_deterministic_with_seed() -> None:
    """Opção 1: mesma seed produz fidelidade e circuit_hash idênticos nos dois modos."""
    latent = _vector_from_bitstring("101101")
    for use_ancilla in (False, True):
        validator = QuantumResilienceValidatorV3(use_ancilla=use_ancilla)
        r1 = validator.validate(latent_vector=latent, shots=1024, iters=6, seed=1337)
        r2 = validator.validate(latent_vector=latent, shots=1024, iters=6, seed=1337)
        assert r1["marked_state"] == "101101"
        assert r1["fidelity"] == r2["fidelity"]
        assert r1["circuit_hash"] == r2["circuit_hash"]
        assert r1["counts_total"] == r2["counts_total"]


def test_vchain_ancilla_circuit_structure_and_uncomputation() -> None:
    """Decomposição v-chain usa n + max(0, n - 3) qubits, portas ccx e descomputa ancillas."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    qc6, n6, marked6 = validator._build_vchain_ancilla_circuit(marked="101010", iters=6)
    assert n6 == 6
    assert marked6 == "101010"
    assert qc6.num_qubits == 9  # 6 dados + 3 ancillas
    assert qc6.num_clbits == 6
    assert qc6.count_ops().get("ccx", 0) == 6 * 2 * 7  # 6 iters * (oráculo + difusor) * 7 ccx

    # Verifica em 4 qubits (1 ancilla) que o qubit ancilla retorna ao estado |0>.
    qc4, n4, marked4 = validator._build_vchain_ancilla_circuit(marked="1010", iters=3)
    assert n4 == 4
    assert marked4 == "1010"
    assert qc4.num_qubits == 5  # 4 dados + 1 ancilla
    qc4_no_meas = qc4.remove_final_measurements(inplace=False)
    sv = Statevector.from_instruction(qc4_no_meas)
    ancilla_probs = sv.probabilities_dict(qargs=[4])
    assert ancilla_probs.get("0", 0.0) == pytest.approx(1.0, abs=1e-12)


def test_validate_rejects_invalid_inputs_fail_closed() -> None:
    """Entradas inválidas devem falhar de forma fechada com ValueError."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    with pytest.raises(ValueError):
        validator.validate(target="01201")
    with pytest.raises(ValueError):
        validator.validate(target="1")
    with pytest.raises(ValueError):
        validator.validate(latent_vector=[0.9], shots=128, iters=1)
    with pytest.raises(ValueError):
        validator.validate(
            latent_vector=_vector_from_bitstring("011001"),
            target="011001",
        )
    with pytest.raises(ValueError):
        validator.validate(target="011001", shots=0)
    with pytest.raises(ValueError):
        validator.validate(target="011001", iters=0)


def test_validator_emits_schema_valid_ideal_envelope() -> None:
    """Teste consumidor: validator_v3 substitui campo solto de backend por envelope local_aer_ideal válido."""
    schema_validator = _load_schema_validator()

    for use_ancilla in (False, True):
        validator = QuantumResilienceValidatorV3(use_ancilla=use_ancilla)
        result = validator.validate(target="101010", shots=1024, iters=6, seed=42)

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
        assert result["circuit_hash"] == envelope["circuit_hash"]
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
        assert sig["signer_id"] == "arkhe-quantum-validator-v3"

        assert envelope["payload"]["marked_state"] == "101010"
        assert envelope["payload"]["decomposition"] == ("ancilla" if use_ancilla else "qiskit")

    with pytest.raises(StatevectorOracleError, match="seed"):
        QuantumResilienceValidatorV3(use_ancilla=False).validate(
            target="1010", shots=256, iters=3, seed=None
        )
