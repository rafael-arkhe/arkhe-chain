"""Testes de contrato fail-closed para schemas/quantum-execution-envelope.schema.json."""

from __future__ import annotations

import ast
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
    from arkhe_rf.quantum_envelope import compute_provenance_payload_sha256

    return compute_provenance_payload_sha256(envelope)


def _valid_envelope(
    *,
    execution_regime: str = "local_aer_ideal",
    provider: str = "qiskit_statevector_sampler",
    noise_model_applied: bool = False,
    calibration_timestamp: str | None = None,
) -> dict:
    circuit_hash = hashlib.sha256(b"OPENQASM 3.0; qubit[1] q; h q[0];").hexdigest()
    env = {
        "schema_version": "1.1.0",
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


# ------------------------- adaptadores Python (Commit 2) ------------------


def test_python_validator_rejects_authority_true_placeholder_and_duplicate_keys() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    with pytest.raises(QuantumEnvelopeError):
        build_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_sampler",
            sdk_version="qiskit==2.0.0",
            circuit_ir_format="openqasm3",
            circuit_hash=hashlib.sha256(b"OPENQASM 3.0;").hexdigest(),
            seed=1,
            shots=128,
            authority_eligible=True,
        )

    placeholder = _valid_envelope()
    placeholder["circuit_hash"] = "0" * 64
    placeholder["provenance_signature"]["payload_sha256"] = _canonical_provenance_sha256(placeholder)
    placeholder["provenance_signature"]["signature_hex"] = placeholder["provenance_signature"][
        "payload_sha256"
    ]
    with pytest.raises(QuantumEnvelopeError):
        validate_quantum_execution_envelope(placeholder)

    smuggled = '{"execution_regime":"local_aer_ideal","authority_eligible":false,"authority_eligible":true}'
    with pytest.raises(QuantumEnvelopeError):
        parse_quantum_envelope_json(smuggled)


def test_ibm_and_azure_qpu_stubs_fail_closed_without_credentials_and_validate_wrapped_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from arkhe_rf.quantum_envelope import (
        AzureQuantumAdapter,
        IbmQuantumRuntimeAdapter,
        QuantumEnvelopeError,
        QuantumProviderUnavailableError,
        validate_quantum_execution_envelope,
    )

    monkeypatch.delenv("IBM_QUANTUM_TOKEN", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_RESOURCE_ID", raising=False)
    monkeypatch.delenv("AZURE_QUANTUM_LOCATION", raising=False)

    ibm = IbmQuantumRuntimeAdapter(backend_name="ibm_fez")
    assert not ibm.credentials_configured
    with pytest.raises(QuantumProviderUnavailableError):
        ibm.run(circuit=None, shots=1024)

    ibm_env = ibm.wrap_qpu_result(
        ir_source="OPENQASM 3.0; qubit[2] q; h q[0]; cx q[0], q[1];",
        sdk_version="qiskit-ibm-runtime==0.34.0",
        shots=2048,
        calibration_timestamp="2026-12-29T00:00:00Z",
        payload={"job_id": "c-ibm-001"},
    )
    validate_quantum_execution_envelope(ibm_env)
    assert ibm_env["execution_regime"] == "ibm_quantum_qpu"
    assert ibm_env["authority_eligible"] is False

    azure = AzureQuantumAdapter(backend_name="ionq.qpu.aria-1")
    assert not azure.credentials_configured
    with pytest.raises(QuantumProviderUnavailableError):
        azure.run(circuit=None, shots=1024)

    azure_env = azure.wrap_qpu_result(
        ir_source="; ModuleID = 'qir_test'\ndefine void @main() { ret void }",
        circuit_ir_format="qir",
        sdk_version="azure-quantum==2.2.0",
        shots=1024,
        calibration_timestamp="2026-12-29T00:00:00Z",
        payload={"job_id": "az-001"},
    )
    validate_quantum_execution_envelope(azure_env)
    assert azure_env["execution_regime"] == "azure_quantum_qpu"
    assert azure_env["circuit_ir_format"] == "qir"
    assert azure_env["authority_eligible"] is False

    with pytest.raises(QuantumEnvelopeError):
        azure.wrap_qpu_result(
            ir_source="; ModuleID = 'qir_test'",
            circuit_ir_format="qir",
            sdk_version="azure-quantum==2.2.0",
            shots=1024,
            calibration_timestamp="",
        )


@pytest.mark.quantum
def test_qiskit_and_aer_adapters_emit_validated_envelopes() -> None:
    qiskit = pytest.importorskip("qiskit")
    from arkhe_rf.qpe_estimator import run_qpe
    from arkhe_rf.quantum_envelope import (
        AerSimulatorAdapter,
        StatevectorSamplerAdapter,
        validate_quantum_execution_envelope,
    )
    from arkhe_rf.quantum_pipeline import VQClassifier

    qc = qiskit.QuantumCircuit(1, 1)
    qc.h(0)
    qc.measure(0, 0)

    counts, sv_env = StatevectorSamplerAdapter().run(qc, shots=256, seed=7)
    assert sum(counts.values()) == 256
    validate_quantum_execution_envelope(sv_env)
    assert sv_env["execution_regime"] == "local_aer_ideal"
    assert sv_env["authority_eligible"] is False

    qpe_res = run_qpe(0.25, n_est=4, shots=512, seed=0)
    assert qpe_res["execution_regime"] == "local_aer_ideal"
    assert qpe_res["authority_eligible"] is False
    validate_quantum_execution_envelope(qpe_res["quantum_execution_envelope"])

    vqc = VQClassifier(n_qubits=2, reps=1, seed=3)
    vqc_report = vqc.report()
    assert vqc_report["execution_regime"] == "local_aer_ideal"
    assert vqc_report["authority_eligible"] is False
    validate_quantum_execution_envelope(vqc_report["quantum_execution_envelope"])

    qiskit_aer_noise = pytest.importorskip("qiskit_aer.noise")
    noise_model = qiskit_aer_noise.NoiseModel()
    noise_model.add_all_qubit_quantum_error(qiskit_aer_noise.depolarizing_error(0.02, 1), ["h"])
    noisy_adapter = AerSimulatorAdapter(
        noise_model=noise_model,
        calibration_timestamp="2026-12-29T00:00:00Z",
    )
    noisy_counts, noisy_env = noisy_adapter.run(qc, shots=256, seed=7)
    assert sum(noisy_counts.values()) == 256
    validate_quantum_execution_envelope(noisy_env)
    assert noisy_env["execution_regime"] == "local_aer_noisy"
    assert noisy_env["noise_model_applied"] is True
    assert noisy_env["authority_eligible"] is False


def test_python_validator_enforces_plasma_noise_metadata_fail_closed() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        validate_quantum_execution_envelope,
    )

    circuit_hash = hashlib.sha256(b"OPENQASM 3.0; qubit[1] q; h q[0];").hexdigest()
    noisy_plasma = build_quantum_execution_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        backend_name="statevector_sampler",
        sdk_version="qiskit==2.0.0",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=42,
        shots=256,
        calibration_timestamp="2026-12-30T00:00:00Z",
        noise_model_applied=True,
        authority_eligible=False,
        plasma_noise=True,
        density_perturb=0.1,
        payload={"phi_estimated": 0.2506},
    )
    validate_quantum_execution_envelope(noisy_plasma)
    assert noisy_plasma["payload"]["plasma_noise"] is True
    assert noisy_plasma["payload"]["density_perturb"] == pytest.approx(0.1)

    with pytest.raises(QuantumEnvelopeError, match="local_aer_noisy"):
        build_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_sampler",
            sdk_version="qiskit==2.0.0",
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=42,
            shots=256,
            calibration_timestamp=None,
            noise_model_applied=False,
            authority_eligible=False,
            plasma_noise=True,
            density_perturb=0.1,
        )


# --------------------- envelopes históricos (contrato fail-closed) --------


def test_historical_envelope_validator_accepts_sanitized_ideal_and_noisy_envelopes() -> None:
    from arkhe_rf.quantum_envelope import (
        build_quantum_execution_envelope,
        compute_circuit_ir_hash,
        validate_historical_quantum_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    circuit_src = "// openqasm3-fallback-from-qasm2\nOPENQASM 2.0;\nqreg q[2];\nh q[0];\ncx q[0],q[1];\n"
    circuit_hash = compute_circuit_ir_hash(circuit_src)

    ideal_env = build_quantum_execution_envelope(
        execution_regime="local_aer_ideal",
        provider="qiskit_statevector_sampler",
        backend_name="historical_static_circuit",
        sdk_version="openqasm2-historical-archive",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=None,
        shots=1,
        calibration_timestamp=None,
        noise_model_applied=False,
        authority_eligible=False,
        signer_id="arkhe-historical-quantum-archive",
        signed_at="2026-12-30T00:00:00Z",
        payload={
            "historical_archive": True,
            "circuit_source": circuit_src,
        },
    )
    schema_validator.validate(ideal_env)
    validated_ideal = validate_historical_quantum_envelope(json.dumps(ideal_env), schema_path=SCHEMA_PATH)
    assert validated_ideal["authority_eligible"] is False
    assert validated_ideal["noise_model_applied"] is False

    noisy_env = build_quantum_execution_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        backend_name="historical_nisq_noisy_archive",
        sdk_version="openqasm2-historical-archive",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=None,
        shots=128,
        calibration_timestamp="2026-12-30T00:00:00Z",
        noise_model_applied=True,
        authority_eligible=False,
        signer_id="arkhe-historical-quantum-archive",
        signed_at="2026-12-30T00:00:00Z",
        payload={
            "historical_archive": True,
            "circuit_source": circuit_src,
            "counts": {"00": 64, "11": 64},
        },
    )
    schema_validator.validate(noisy_env)
    validated_noisy = validate_historical_quantum_envelope(json.dumps(noisy_env), schema_path=SCHEMA_PATH)
    assert validated_noisy["authority_eligible"] is False
    assert validated_noisy["noise_model_applied"] is True


@pytest.mark.parametrize(
    "forbidden_snippet",
    [
        "bc1p69jvvzlf0fcfnceh67s6v3ctcdgcdydy6hl6fermqf7f0r8y0pyq5efn47",
        "bc1q5n4c8ey736k72e8jhd5uyuaquzte7ze0en04wj",
        "krackpot",
        "Puzzle 71",
        "puzzle_71",
    ],
)
def test_historical_envelope_validator_rejects_unsanitized_btc_and_puzzle71_references(
    forbidden_snippet: str,
) -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        compute_circuit_ir_hash,
        validate_historical_quantum_envelope,
    )

    circuit_src = f"// {forbidden_snippet}\nOPENQASM 2.0;\nqreg q[1];\nh q[0];\n"
    circuit_hash = compute_circuit_ir_hash(circuit_src)
    with pytest.raises(QuantumEnvelopeError, match="referência proibida"):
        build_quantum_execution_envelope(
            execution_regime="local_aer_noisy",
            provider="qiskit_aer_simulator",
            backend_name="historical_nisq_noisy_archive",
            sdk_version="openqasm2-historical-archive",
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=None,
            shots=128,
            calibration_timestamp="2026-12-30T00:00:00Z",
            noise_model_applied=True,
            authority_eligible=False,
            signer_id="arkhe-historical-quantum-archive",
            signed_at="2026-12-30T00:00:00Z",
            payload={
                "historical_archive": True,
                "circuit_source": circuit_src,
            },
        )

    raw_env = {
        "schema_version": "1.1.0",
        "execution_regime": "local_aer_noisy",
        "provider": "qiskit_aer_simulator",
        "backend_name": "historical_nisq_noisy_archive",
        "sdk_version": "openqasm2-historical-archive",
        "circuit_ir_format": "openqasm3",
        "circuit_hash": circuit_hash,
        "seed": None,
        "shots": 128,
        "calibration_timestamp": "2026-12-30T00:00:00Z",
        "noise_model_applied": True,
        "authority_eligible": False,
        "provenance_signature": {
            "algorithm": "sha256-envelope-digest-v1",
            "payload_sha256": "",
            "signature_hex": "",
            "signer_id": "arkhe-historical-quantum-archive",
            "signed_at": "2026-12-30T00:00:00Z",
        },
        "payload": {
            "historical_archive": True,
            "circuit_source": circuit_src,
        },
    }
    digest = _canonical_provenance_sha256(raw_env)
    raw_env["provenance_signature"]["payload_sha256"] = digest
    raw_env["provenance_signature"]["signature_hex"] = digest
    with pytest.raises(QuantumEnvelopeError, match="referência proibida"):
        validate_historical_quantum_envelope(json.dumps(raw_env), schema_path=SCHEMA_PATH)


def test_historical_envelope_validator_rejects_tampered_hash_or_missing_archive_flag() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        compute_circuit_ir_hash,
        validate_historical_quantum_envelope,
    )

    circuit_src = "// openqasm3-fallback-from-qasm2\nOPENQASM 2.0;\nqreg q[1];\nh q[0];\n"
    env = build_quantum_execution_envelope(
        execution_regime="local_aer_ideal",
        provider="qiskit_statevector_sampler",
        backend_name="historical_static_circuit",
        sdk_version="openqasm2-historical-archive",
        circuit_ir_format="openqasm3",
        circuit_hash=compute_circuit_ir_hash(circuit_src),
        seed=None,
        shots=1,
        calibration_timestamp=None,
        noise_model_applied=False,
        authority_eligible=False,
        signer_id="arkhe-historical-quantum-archive",
        signed_at="2026-12-30T00:00:00Z",
        payload={
            "historical_archive": True,
            "circuit_source": circuit_src,
        },
    )

    tampered = copy.deepcopy(env)
    tampered["payload"]["circuit_source"] = circuit_src + "x q[0];\n"
    with pytest.raises(QuantumEnvelopeError, match="divergência entre circuit_hash"):
        validate_historical_quantum_envelope(json.dumps(tampered), schema_path=SCHEMA_PATH)

    missing_flag = copy.deepcopy(env)
    missing_flag["payload"]["historical_archive"] = False
    resigned_digest = _canonical_provenance_sha256(missing_flag)
    missing_flag["provenance_signature"]["payload_sha256"] = resigned_digest
    missing_flag["provenance_signature"]["signature_hex"] = resigned_digest
    with pytest.raises(QuantumEnvelopeError, match="historical_archive"):
        validate_historical_quantum_envelope(json.dumps(missing_flag), schema_path=SCHEMA_PATH)


def test_archived_historical_quantum_envelopes_satisfy_contract() -> None:
    """Teste consumidor: todos os artefatos históricos em arkhe-chain obedecem ao schema e sanitização."""
    from arkhe_rf.quantum_envelope import validate_historical_quantum_envelope

    historical_dir = REPO_ROOT / "python" / "packages" / "arkhe-quantum-validator" / "historical"
    assert historical_dir.is_dir(), f"Diretório histórico ausente em {historical_dir}"

    envelope_files = sorted(historical_dir.glob("*.envelope.json"))
    expected_names = {
        "circuit_513_encoding.envelope.json",
        "grover_6_011001.envelope.json",
        "grover_6_011001_nisq_noisy_archive.envelope.json",
    }
    found_names = {path.name for path in envelope_files}
    assert expected_names.issubset(found_names), (
        f"Envelopes históricos ausentes: {sorted(expected_names - found_names)}"
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    validated_by_name: dict[str, dict] = {}
    for path in envelope_files:
        raw_text = path.read_text(encoding="utf-8")
        env = validate_historical_quantum_envelope(raw_text, schema_path=SCHEMA_PATH)
        schema_validator.validate(env)
        assert env["authority_eligible"] is False
        assert env["provenance_signature"]["payload_sha256"] == _canonical_provenance_sha256(env)
        validated_by_name[path.name] = env

    noisy_archive = validated_by_name["grover_6_011001_nisq_noisy_archive.envelope.json"]
    assert noisy_archive["execution_regime"] == "local_aer_noisy"
    assert noisy_archive["provider"] == "qiskit_aer_simulator"
    assert noisy_archive["noise_model_applied"] is True
    assert noisy_archive["authority_eligible"] is False
    assert noisy_archive["shots"] == 128
    assert noisy_archive["payload"]["sanitized"] is True
    assert sum(noisy_archive["payload"]["counts"].values()) == 128


def test_payload_tampering_breaks_provenance_sha256() -> None:
    """Teste consumidor fail-closed: mutação de payload sem re-assinar é rejeitada em v1.1.0."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        compute_provenance_payload_sha256,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    env = _valid_envelope()
    validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)

    tampered_fidelity = copy.deepcopy(env)
    tampered_fidelity["payload"]["fidelity"] = 0.999999
    with pytest.raises(QuantumEnvelopeError, match="payload_sha256 divergente"):
        validate_quantum_execution_envelope(tampered_fidelity, schema_path=SCHEMA_PATH)

    injected_claim = copy.deepcopy(env)
    injected_claim["payload"]["fake_claim"] = "forged_qpu_advantage"
    with pytest.raises(QuantumEnvelopeError, match="payload_sha256 divergente"):
        parse_quantum_envelope_json(json.dumps(injected_claim), schema_path=SCHEMA_PATH)

    # Rejeição fail-closed de NaN/Inf na canonicalização de payload.
    nan_env = copy.deepcopy(env)
    nan_env["payload"]["bad_metric"] = float("nan")
    with pytest.raises(QuantumEnvelopeError, match="não finito"):
        compute_provenance_payload_sha256(nan_env)

    # Rejeição fail-closed de schema_version 1.0.0 legado.
    legacy_env = copy.deepcopy(env)
    legacy_env["schema_version"] = "1.0.0"
    with pytest.raises(QuantumEnvelopeError, match="schema_version não suportada"):
        validate_quantum_execution_envelope(legacy_env, schema_path=SCHEMA_PATH)


def test_schema_and_python_reject_plasma_noise_in_ideal_and_empty_historical_source() -> None:
    """Garante paridade entre JSON Schema v1.1.0 e Python para plasma_noise, density_perturb e histórico."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())

    plasma_ideal = _valid_envelope(execution_regime="local_aer_ideal")
    plasma_ideal["payload"]["plasma_noise"] = True
    digest = _canonical_provenance_sha256(plasma_ideal)
    plasma_ideal["provenance_signature"]["payload_sha256"] = digest
    plasma_ideal["provenance_signature"]["signature_hex"] = digest
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(plasma_ideal)
    with pytest.raises(QuantumEnvelopeError, match="local_aer_noisy"):
        validate_quantum_execution_envelope(plasma_ideal, schema_path=SCHEMA_PATH)

    density_ideal = _valid_envelope(execution_regime="local_aer_ideal")
    density_ideal["payload"]["density_perturb"] = 0.25
    digest = _canonical_provenance_sha256(density_ideal)
    density_ideal["provenance_signature"]["payload_sha256"] = digest
    density_ideal["provenance_signature"]["signature_hex"] = digest
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(density_ideal)
    with pytest.raises(QuantumEnvelopeError, match="local_aer_noisy"):
        validate_quantum_execution_envelope(density_ideal, schema_path=SCHEMA_PATH)

    empty_hist = _valid_envelope(execution_regime="local_aer_ideal")
    empty_hist["payload"]["historical_archive"] = True
    empty_hist["payload"]["circuit_source"] = "   "
    digest = _canonical_provenance_sha256(empty_hist)
    empty_hist["provenance_signature"]["payload_sha256"] = digest
    empty_hist["provenance_signature"]["signature_hex"] = digest
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(empty_hist)
    with pytest.raises(QuantumEnvelopeError, match="circuit_source"):
        validate_quantum_execution_envelope(empty_hist, schema_path=SCHEMA_PATH)


@pytest.mark.parametrize(
    "forbidden_note",
    [
        "contains forbidden krackpot marker",
        "bc1p69jvvzlf0fcfnceh67s6v3ctcdgcdydy6hl6fermqf7f0r8y0pyq5efn47",
        "bc1q5n4c8ey736k72e8jhd5uyuaquzte7ze0en04wj",
        "Puzzle 71",
    ],
)
def test_validate_quantum_execution_envelope_rejects_forbidden_historical_patterns(
    forbidden_note: str,
) -> None:
    """Paridade fail-closed Python↔Rust: historical_archive=True rejeita padrões proibidos em validate_quantum_execution_envelope."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    artifact = (
        REPO_ROOT
        / "python"
        / "packages"
        / "arkhe-quantum-validator"
        / "historical"
        / "circuit_513_encoding.envelope.json"
    )
    env = json.loads(artifact.read_text(encoding="utf-8"))
    validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)

    tampered = copy.deepcopy(env)
    tampered["payload"]["note"] = forbidden_note
    digest = _canonical_provenance_sha256(tampered)
    tampered["provenance_signature"]["payload_sha256"] = digest
    tampered["provenance_signature"]["signature_hex"] = digest

    with pytest.raises(QuantumEnvelopeError, match="referência proibida"):
        validate_quantum_execution_envelope(tampered, schema_path=SCHEMA_PATH)

    with pytest.raises(QuantumEnvelopeError, match="referência proibida"):
        parse_quantum_envelope_json(json.dumps(tampered), schema_path=SCHEMA_PATH)


# --------------------- timing_breakdown (QNT-08) e codesign_budget --------


def _valid_timing_breakdown() -> dict[str, float]:
    return {
        "T_preparação": 0.0012,
        "T_codificação": 0.0008,
        "T_execução": 0.0045,
        "T_mitigação": 0.0,
        "T_pós-processamento": 0.0005,
        "T_total": 0.007,
    }


def _valid_codesign_budget() -> dict[str, object]:
    return {
        "physical_qubits": 5,
        "logical_qubits": 1,
        "code_distance": 3,
        "logical_cycle_budget_us": 10.0,
        "decoder_latency_budget_us": 2.0,
        "erasure_model": "none",
        "erasure_conversion_fraction": 0.0,
    }


def _resign(env: dict) -> dict:
    digest = _canonical_provenance_sha256(env)
    env["provenance_signature"]["payload_sha256"] = digest
    env["provenance_signature"]["signature_hex"] = digest
    return env


def test_timing_breakdown_and_codesign_budget_valid_envelopes_pass_schema_and_python() -> None:
    from arkhe_rf.quantum_envelope import (
        build_quantum_execution_envelope,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    circuit_hash = hashlib.sha256(b"OPENQASM 3.0; qubit[5] q;").hexdigest()

    env_none = build_quantum_execution_envelope(
        execution_regime="local_aer_ideal",
        provider="qiskit_statevector_sampler",
        backend_name="qiskit_statevector_513_verifier",
        sdk_version="qiskit==2.6.3",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=42,
        shots=1,
        calibration_timestamp=None,
        noise_model_applied=False,
        authority_eligible=False,
        signed_at="2026-12-30T12:00:00Z",
        timing_breakdown=_valid_timing_breakdown(),
        codesign_budget=_valid_codesign_budget(),
    )
    schema_validator.validate(env_none)
    validate_quantum_execution_envelope(env_none, schema_path=SCHEMA_PATH)

    erasure_budget = _valid_codesign_budget()
    erasure_budget["erasure_model"] = "dual_rail_heralded"
    erasure_budget["erasure_conversion_fraction"] = 0.85
    env_erasure = build_quantum_execution_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        backend_name="aer_simulator",
        sdk_version="qiskit==2.6.3",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=42,
        shots=256,
        calibration_timestamp="2026-12-30T12:00:00Z",
        noise_model_applied=True,
        authority_eligible=False,
        signed_at="2026-12-30T12:00:00Z",
        timing_breakdown=_valid_timing_breakdown(),
        codesign_budget=erasure_budget,
    )
    schema_validator.validate(env_erasure)
    validate_quantum_execution_envelope(env_erasure, schema_path=SCHEMA_PATH)


@pytest.mark.parametrize(
    ("mutator_name", "mutator", "schema_must_reject"),
    [
        ("not_object", lambda tb: "invalid", True),
        ("missing_component", lambda tb: {k: v for k, v in tb.items() if k != "T_mitigação"}, True),
        ("missing_total", lambda tb: {k: v for k, v in tb.items() if k != "T_total"}, True),
        ("extra_field", lambda tb: {**tb, "T_extra": 0.0}, True),
        ("negative_component", lambda tb: {**tb, "T_execução": -0.001}, True),
        ("bool_component", lambda tb: {**tb, "T_preparação": True}, True),
        ("t_total_mismatch", lambda tb: {**tb, "T_total": 0.005}, False),
    ],
)
def test_timing_breakdown_negative_vectors_fail_closed(
    mutator_name: str,
    mutator,
    schema_must_reject: bool,
) -> None:
    """Vetores negativos QNT-08: qualquer omissão, campo extra, negativo ou soma divergente falha fechado."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    env = _valid_envelope()
    env["payload"]["timing_breakdown"] = mutator(_valid_timing_breakdown())
    _resign(env)

    if schema_must_reject:
        with pytest.raises(jsonschema.ValidationError):
            schema_validator.validate(env)
    with pytest.raises(QuantumEnvelopeError, match="QNT-08"):
        validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)


def test_timing_breakdown_rejects_non_finite_values() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    for bad_val in (float("nan"), float("inf")):
        env = _valid_envelope()
        tb = _valid_timing_breakdown()
        tb["T_execução"] = bad_val
        env["payload"]["timing_breakdown"] = tb
        with pytest.raises(QuantumEnvelopeError, match="QNT-08"):
            validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)


@pytest.mark.parametrize(
    ("mutator_name", "mutator", "schema_must_reject"),
    [
        ("not_object", lambda b: ["invalid"], True),
        ("missing_code_distance", lambda b: {k: v for k, v in b.items() if k != "code_distance"}, True),
        ("extra_field", lambda b: {**b, "unexpected": 1}, True),
        ("physical_lt_logical", lambda b: {**b, "physical_qubits": 1, "logical_qubits": 2}, False),
        ("zero_code_distance", lambda b: {**b, "code_distance": 0}, True),
        ("bool_physical_qubits", lambda b: {**b, "physical_qubits": True}, True),
        ("non_positive_cycle", lambda b: {**b, "logical_cycle_budget_us": 0.0}, True),
        ("non_positive_decoder", lambda b: {**b, "decoder_latency_budget_us": -1.0}, True),
        (
            "decoder_exceeds_cycle",
            lambda b: {**b, "logical_cycle_budget_us": 5.0, "decoder_latency_budget_us": 5.5},
            False,
        ),
        ("invalid_erasure_model", lambda b: {**b, "erasure_model": "unknown_erasure"}, True),
        (
            "none_with_nonzero_fraction",
            lambda b: {**b, "erasure_model": "none", "erasure_conversion_fraction": 0.1},
            True,
        ),
        (
            "heralded_with_zero_fraction",
            lambda b: {**b, "erasure_model": "dual_rail_heralded", "erasure_conversion_fraction": 0.0},
            True,
        ),
        (
            "fraction_above_one",
            lambda b: {**b, "erasure_model": "photonic_loss", "erasure_conversion_fraction": 1.2},
            True,
        ),
    ],
)
def test_codesign_budget_negative_vectors_fail_closed(
    mutator_name: str,
    mutator,
    schema_must_reject: bool,
) -> None:
    """Vetores negativos de codesign_budget: violações estruturais ou físicas falham fechado."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    env = _valid_envelope()
    env["payload"]["codesign_budget"] = mutator(_valid_codesign_budget())
    _resign(env)

    if schema_must_reject:
        with pytest.raises(jsonschema.ValidationError):
            schema_validator.validate(env)
    with pytest.raises(QuantumEnvelopeError, match="codesign_budget"):
        validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)


@pytest.mark.quantum
def test_qg2_arkhe_rf_modules_emit_valid_timing_breakdown_and_codesign_budget() -> None:
    """Teste consumidor: adaptadores, QPE e pipeline QML em arkhe-rf emitem QG-2/QNT-08 válido."""
    qiskit = pytest.importorskip("qiskit")
    qiskit_aer_noise = pytest.importorskip("qiskit_aer.noise")
    import numpy as np

    from arkhe_rf.qpe_estimator import run_qpe, run_qpe_with_plasma_noise
    from arkhe_rf.quantum_envelope import (
        QNT08_TIMING_KEYS,
        AerSimulatorAdapter,
        StatevectorSamplerAdapter,
        validate_quantum_execution_envelope,
    )
    from arkhe_rf.quantum_pipeline import QuantumSVMPipeline, VQClassifier

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    qc = qiskit.QuantumCircuit(2, 2)
    qc.h(0)
    qc.cx(0, 1)
    qc.measure([0, 1], [0, 1])

    noise = qiskit_aer_noise.NoiseModel()
    noise.add_all_qubit_quantum_error(qiskit_aer_noise.depolarizing_error(0.01, 1), ["h", "x"])

    _, env_sv = StatevectorSamplerAdapter().run(qc, shots=64, seed=7)
    _, env_aer = AerSimulatorAdapter(noise_model=noise, calibration_timestamp="2026-12-30T12:00:00Z").run(
        qc, shots=64, seed=7
    )
    env_qpe = run_qpe(0.25, n_est=4, shots=128, seed=0)["quantum_execution_envelope"]
    env_qpe_noisy = run_qpe_with_plasma_noise(0.25, n_est=4, shots=128, seed=0)["quantum_execution_envelope"]
    env_vqc = VQClassifier(n_qubits=2, seed=3).report()["quantum_execution_envelope"]

    X_small = np.array([[0.1, 0.2], [0.9, 0.8], [0.2, 0.1], [0.8, 0.9]])
    y_small = np.array([0, 1, 0, 1])
    qsvm = QuantumSVMPipeline(n_qubits=2, seed=3)
    qsvm.fit(X_small, y_small)
    env_qsvm = qsvm.report()["quantum_execution_envelope"]

    for name, env in [
        ("StatevectorSamplerAdapter", env_sv),
        ("AerSimulatorAdapter", env_aer),
        ("run_qpe", env_qpe),
        ("run_qpe_with_plasma_noise", env_qpe_noisy),
        ("VQClassifier", env_vqc),
        ("QuantumSVMPipeline", env_qsvm),
    ]:
        schema_validator.validate(env)
        validate_quantum_execution_envelope(env, schema_path=SCHEMA_PATH)
        assert "timing_breakdown" in env["payload"], f"timing_breakdown ausente em {name}"
        assert "codesign_budget" in env["payload"], f"codesign_budget ausente em {name}"
        assert set(env["payload"]["timing_breakdown"].keys()) == set(QNT08_TIMING_KEYS)
        assert env["payload"]["timing_breakdown"]["T_total"] >= 0.0
        assert env["payload"]["codesign_budget"]["physical_qubits"] >= 1
        assert env["payload"]["codesign_budget"]["logical_qubits"] >= 1


def test_optional_qiskit_imports_use_importorskip() -> None:
    """Contrato do perfil leve (`arkhe-rf-tests`): `qiskit`/`qiskit_aer` só via `pytest.importorskip`."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    direct_imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".", 1)[0] in {"qiskit", "qiskit_aer"}:
                    direct_imports.append(f"linha {node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".", 1)[0] in {"qiskit", "qiskit_aer"}:
                direct_imports.append(f"linha {node.lineno}: from {node.module} import ...")
    assert not direct_imports, (
        "Imports diretos de qiskit/qiskit_aer quebram o perfil leve `arkhe-rf-tests`; "
        f"use `pytest.importorskip(...)`: {direct_imports}"
    )


# ----------------- paridade F0.1 / RFC 3339 ASCII / surrogates ------------


def test_rejects_nfc_colliding_keys_in_payload_f01() -> None:
    """Paridade F0.1 Python↔Rust: colisão de chaves JSON após normalização NFC falha fechado."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        parse_quantum_envelope_json,
    )

    env = _valid_envelope()
    env["payload"] = {"caf\u00e9": 1, "cafe\u0301": 2}
    _resign(env)
    raw_json = json.dumps(env, ensure_ascii=False)

    with pytest.raises(QuantumEnvelopeError, match="NFC"):
        parse_quantum_envelope_json(raw_json, schema_path=SCHEMA_PATH)


def test_rejects_non_ascii_unicode_digits_in_rfc3339_timestamps(tmp_path: Path) -> None:
    """Paridade Python↔Rust e JSON Schema: dígitos Unicode não-ASCII em RFC 3339 falham fechado."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    arabic_indic_ts = "٢٠٢٧-٠١-٠٢T١٢:٠٠:٠٠Z"
    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    absent_schema = tmp_path / "absent-schema.json"

    # 1. calibration_timestamp com dígitos arábicos-índicos
    bad_cal = _valid_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        noise_model_applied=True,
        calibration_timestamp=arabic_indic_ts,
    )
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(bad_cal)
    with pytest.raises(QuantumEnvelopeError, match="calibration_timestamp"):
        validate_quantum_execution_envelope(bad_cal, schema_path=absent_schema)
    with pytest.raises(QuantumEnvelopeError, match="calibration_timestamp"):
        parse_quantum_envelope_json(json.dumps(bad_cal, ensure_ascii=False), schema_path=SCHEMA_PATH)

    # 2. provenance_signature.signed_at com dígitos arábicos-índicos
    bad_signed = _valid_envelope()
    bad_signed["provenance_signature"]["signed_at"] = arabic_indic_ts
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(bad_signed)
    with pytest.raises(QuantumEnvelopeError, match="signed_at"):
        validate_quantum_execution_envelope(bad_signed, schema_path=absent_schema)
    with pytest.raises(QuantumEnvelopeError, match="signed_at"):
        parse_quantum_envelope_json(json.dumps(bad_signed, ensure_ascii=False), schema_path=SCHEMA_PATH)


def test_rejects_lone_surrogate_with_typed_quantum_envelope_error() -> None:
    """Paridade Python↔Rust: lone surrogate `\\ud800` levanta QuantumEnvelopeError, nunca UnicodeEncodeError."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    base = _valid_envelope()
    base["payload"] = {"marker": "__SURROGATE_PLACEHOLDER__"}
    _resign(base)
    raw_with_surrogate = json.dumps(base).replace("__SURROGATE_PLACEHOLDER__", "\\ud800")

    with pytest.raises(QuantumEnvelopeError, match="surrogate"):
        parse_quantum_envelope_json(raw_with_surrogate, schema_path=SCHEMA_PATH)

    direct_env = _valid_envelope()
    direct_env["payload"] = {"marker": "\ud800"}
    with pytest.raises(QuantumEnvelopeError, match="surrogate"):
        validate_quantum_execution_envelope(direct_env, schema_path=SCHEMA_PATH)
