"""Testes de contrato e regressão para QuantumResilienceValidatorV3 (síntese v-chain)."""

from __future__ import annotations

import copy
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
from qiskit.quantum_info import Statevector

from arkhe_quantum_validator.statevector_oracle import StatevectorOracleError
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
    assert "timing_breakdown" in first["quantum_execution_envelope"]["payload"]
    assert "timing_breakdown" in second["quantum_execution_envelope"]["payload"]
    assert (
        first["quantum_execution_envelope"]["payload"]["codesign_budget"]
        == second["quantum_execution_envelope"]["payload"]["codesign_budget"]
    )
    assert _strip_volatile_timing_from_result(first) == _strip_volatile_timing_from_result(second)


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
    assert "timing_breakdown" in first["quantum_execution_envelope"]["payload"]
    assert "timing_breakdown" in second["quantum_execution_envelope"]["payload"]
    assert (
        first["quantum_execution_envelope"]["payload"]["codesign_budget"]
        == second["quantum_execution_envelope"]["payload"]["codesign_budget"]
    )
    assert _strip_volatile_timing_from_result(first) == _strip_volatile_timing_from_result(second)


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


def test_validator_emits_schema_valid_envelope_and_supports_noisy_regime() -> None:
    """Teste consumidor: validate() emite envelope validado por JSON Schema e suporta local_aer_noisy."""
    from qiskit_aer.noise import NoiseModel, depolarizing_error

    schema_validator = _load_schema_validator()
    validator = QuantumResilienceValidatorV3(use_ancilla=True)
    assert not hasattr(validator, "script_path")

    ideal = validator.validate(
        target="1010",
        shots=2048,
        iters=3,
        seed=42,
        execution_regime="local_aer_ideal",
    )
    assert "backend" not in ideal
    assert ideal["execution_regime"] == "local_aer_ideal"
    assert ideal["noise_model_applied"] is False
    assert ideal["authority_eligible"] is False
    assert (
        isinstance(ideal["sdk_version"], str)
        and f"qiskit=={qiskit.__version__}" in ideal["sdk_version"]
    )
    assert "qiskit-aer==" in ideal["sdk_version"]

    env_ideal = ideal["quantum_execution_envelope"]
    assert ideal["execution_envelope"] == env_ideal
    schema_validator.validate(env_ideal)
    validate_quantum_execution_envelope(env_ideal)
    expected_ideal_digest = compute_provenance_payload_sha256(env_ideal)
    assert env_ideal["provenance_signature"]["payload_sha256"] == expected_ideal_digest
    assert env_ideal["provenance_signature"]["signature_hex"] == expected_ideal_digest
    assert env_ideal["provenance_signature"]["signer_id"] == "arkhe-quantum-validator-v3"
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
    assert ideal["circuit_hash"] == env_ideal["circuit_hash"]

    noise_model = NoiseModel()
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.02, 1), ["h", "x", "rz", "p"])
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.05, 2), ["cx"])
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.08, 3), ["ccx"])

    noisy = validator.validate(
        target="1010",
        shots=2048,
        iters=3,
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
    assert env_noisy["execution_regime"] == "local_aer_noisy"
    assert env_noisy["provider"] == "qiskit_aer_simulator"
    assert env_noisy["backend_name"] == "aer_simulator"
    assert env_noisy["noise_model_applied"] is True
    assert env_noisy["calibration_timestamp"] == "2026-12-30T00:00:00Z"
    assert env_noisy["authority_eligible"] is False


def test_validate_rejects_qpu_without_credentials_and_invalid_regimes_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regimes QPU sem credenciais, regimes desconhecidos, seed ausente e ruído inconsistente falham fechado."""
    from qiskit_aer.noise import NoiseModel

    monkeypatch.delenv("IBM_QUANTUM_TOKEN", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_RESOURCE_ID", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_LOCATION", raising=False)

    validator = QuantumResilienceValidatorV3(use_ancilla=False)

    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        validator.validate(target="1010", shots=256, iters=3, execution_regime="ibm_quantum_qpu")

    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        validator.validate(target="1010", shots=256, iters=3, execution_regime="azure_quantum_qpu")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validator.validate(target="1010", shots=256, iters=3, execution_regime="ad_hoc_simulator")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validator.validate(
            target="1010",
            shots=256,
            iters=3,
            execution_regime="local_aer_noisy",
            noise_model=None,
            calibration_timestamp="2026-12-30T00:00:00Z",
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validator.validate(
            target="1010",
            shots=256,
            iters=3,
            execution_regime="local_aer_noisy",
            noise_model=NoiseModel(),
            calibration_timestamp=None,
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validator.validate(
            target="1010",
            shots=256,
            iters=3,
            execution_regime="local_aer_ideal",
            noise_model=NoiseModel(),
        )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validator.validate(
            target="1010",
            shots=256,
            iters=3,
            execution_regime="local_aer_noisy",
            noise_model="not_a_noise_model",
            calibration_timestamp="2026-12-30T00:00:00Z",
        )

    with pytest.raises(StatevectorOracleError, match="seed"):
        validator.validate(target="1010", shots=256, iters=3, seed=None)

    with pytest.raises(StatevectorOracleError, match="seed"):
        validator.validate(target="1010", shots=256, iters=3, seed=-1)


def test_validator_emits_schema_valid_ideal_envelope() -> None:
    """Teste consumidor: validator_v3 substitui campo solto de backend por envelope local_aer_ideal válido."""
    schema_validator = _load_schema_validator()

    for use_ancilla in (False, True):
        validator = QuantumResilienceValidatorV3(use_ancilla=use_ancilla)
        result = validator.validate(target="101010", shots=1024, iters=6, seed=42)

        assert "backend" not in result
        envelope = result["execution_envelope"]
        assert result["quantum_execution_envelope"] == envelope
        schema_validator.validate(envelope)
        validate_quantum_execution_envelope(envelope)

        assert envelope["schema_version"] == "1.1.0"
        assert envelope["execution_regime"] == "local_aer_ideal"
        assert envelope["provider"] == "qiskit_aer_simulator"
        assert envelope["backend_name"] == "aer_simulator"
        assert envelope["sdk_version"].startswith(f"qiskit=={qiskit.__version__};qiskit-aer==")
        assert envelope["circuit_ir_format"] == "openqasm3"
        assert _SHA256_HEX_RE.fullmatch(envelope["circuit_hash"])
        assert result["circuit_hash"] == envelope["circuit_hash"]
        assert envelope["seed"] == 42
        assert envelope["shots"] == 1024
        assert envelope["calibration_timestamp"] is None
        assert envelope["noise_model_applied"] is False
        assert envelope["authority_eligible"] is False

        sig = envelope["provenance_signature"]
        expected_digest = compute_provenance_payload_sha256(envelope)
        assert sig["algorithm"] == "sha256-envelope-digest-v1"
        assert sig["payload_sha256"] == expected_digest
        assert sig["signature_hex"] == expected_digest
        assert sig["signer_id"] == "arkhe-quantum-validator-v3"

        assert envelope["payload"]["marked_state"] == "101010"
        assert envelope["payload"]["decomposition"] == ("ancilla" if use_ancilla else "qiskit")
