"""Testes de contrato fail-closed para schemas/quantum-execution-envelope.schema.json."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _canonical_provenance_sha256(envelope: dict) -> str:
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
    raw = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _valid_envelope(
    *,
    execution_regime: str = "local_aer_ideal",
    provider: str = "qiskit_statevector_sampler",
    noise_model_applied: bool = False,
    calibration_timestamp: str | None = None,
) -> dict:
    circuit_hash = hashlib.sha256(b"OPENQASM 3.0; qubit[1] q; h q[0];").hexdigest()
    env = {
        "schema_version": "1.0.0",
        "execution_regime": execution_regime,
        "provider": provider,
        "backend_name": "statevector_sampler",
        "sdk_version": "qiskit==2.0.0",
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash,
        "seed": 42,
        "shots": 2048,
        "calibration_timestamp": calibration_timestamp,
        "noise_model_applied": noise_model_applied,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": "arkhe-rf-test",
            "signed_at": "2026-12-29T00:00:00Z",
        },
        "payload": {"phi_estimated": 0.25},
    }
    digest = _canonical_provenance_sha256(env)
    env["provenance_signature"]["payload_sha256"] = digest
    env["provenance_signature"]["signature_hex"] = digest
    return env


def test_schema_exists_and_is_valid_draft_2020_12() -> None:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = _load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["properties"]["authority_eligible"]["const"] is False


@pytest.mark.parametrize(
    ("regime", "provider", "noise_applied", "cal_ts"),
    [
        ("local_aer_ideal", "qiskit_statevector_sampler", False, None),
        ("local_aer_ideal", "qiskit_aer_simulator", False, None),
        ("local_aer_noisy", "qiskit_aer_simulator", True, "2026-12-29T00:00:00Z"),
        ("ibm_quantum_qpu", "ibm_quantum_runtime", True, "2026-12-29T00:00:00Z"),
        ("azure_quantum_qpu", "azure_quantum", True, "2026-12-29T00:00:00Z"),
    ],
)
def test_schema_accepts_all_governed_regimes(
    regime: str, provider: str, noise_applied: bool, cal_ts: str | None
) -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())
    env = _valid_envelope(
        execution_regime=regime,
        provider=provider,
        noise_model_applied=noise_applied,
        calibration_timestamp=cal_ts,
    )
    validator.validate(env)


def test_schema_rejects_missing_or_invalid_execution_regime_fail_closed() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())

    missing = _valid_envelope()
    del missing["execution_regime"]
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(missing)

    invalid = _valid_envelope()
    invalid["execution_regime"] = "ad_hoc_simulator"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(invalid)


def test_schema_rejects_authority_eligible_not_false_fail_closed() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())

    for bad_value in (True, "false", 0, None):
        env = _valid_envelope()
        env["authority_eligible"] = bad_value
        with pytest.raises(jsonschema.ValidationError):
            validator.validate(env)

    missing = _valid_envelope()
    del missing["authority_eligible"]
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(missing)


def test_schema_rejects_qpu_or_noisy_without_calibration_timestamp() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())

    for regime, provider in (
        ("local_aer_noisy", "qiskit_aer_simulator"),
        ("ibm_quantum_qpu", "ibm_quantum_runtime"),
        ("azure_quantum_qpu", "azure_quantum"),
    ):
        env = _valid_envelope(
            execution_regime=regime,
            provider=provider,
            noise_model_applied=True,
            calibration_timestamp=None,
        )
        with pytest.raises(jsonschema.ValidationError):
            validator.validate(env)


def test_schema_rejects_extra_properties_and_provider_regime_mismatch() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())

    extra = copy.deepcopy(_valid_envelope())
    extra["unverified_override"] = True
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(extra)

    mismatch = _valid_envelope(
        execution_regime="ibm_quantum_qpu",
        provider="qiskit_aer_simulator",
        noise_model_applied=True,
        calibration_timestamp="2026-12-29T00:00:00Z",
    )
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(mismatch)
