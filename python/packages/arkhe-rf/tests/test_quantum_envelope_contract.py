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


# --------------------- QG-2 / QNT-08 (timing_breakdown & codesign_budget) --


def _resign(envelope: dict) -> dict:
    digest = _canonical_provenance_sha256(envelope)
    envelope["provenance_signature"]["payload_sha256"] = digest
    envelope["provenance_signature"]["signature_hex"] = digest
    return envelope


def test_qg2_timing_breakdown_and_codesign_budget_accepts_valid_envelopes() -> None:
    """Aceita timing_breakdown e codesign_budget válidos em schema v1.1.0 e Python."""
    from arkhe_rf.quantum_envelope import (
        build_codesign_budget,
        build_timing_breakdown,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())

    # 1. Circuito não codificado em simulador ideal.
    unencoded = _valid_envelope()
    unencoded["payload"]["timing_breakdown"] = build_timing_breakdown(
        t_preparation_ms=0.15,
        t_encoding_ms=0.0,
        t_execution_ms=1.25,
        t_mitigation_ms=0.0,
        t_postprocessing_ms=0.10,
    )
    unencoded["payload"]["codesign_budget"] = build_codesign_budget(physical_qubits=4)
    _resign(unencoded)
    schema_validator.validate(unencoded)
    validate_quantum_execution_envelope(unencoded, schema_path=SCHEMA_PATH)
    assert unencoded["payload"]["codesign_budget"]["logical_qubits"] == 0
    assert unencoded["payload"]["codesign_budget"]["code_distance"] == 1
    assert unencoded["payload"]["codesign_budget"]["realtime_decode_feasible"] is None

    # 2. Código [[5,1,3]] em simulador ideal sem latência de decodificador modelada -> False.
    encoded_unmodeled = _valid_envelope()
    encoded_unmodeled["payload"]["timing_breakdown"] = build_timing_breakdown(
        t_preparation_ms=0.2,
        t_encoding_ms=0.3,
        t_execution_ms=0.5,
        t_mitigation_ms=0.0,
        t_postprocessing_ms=0.1,
    )
    encoded_unmodeled["payload"]["codesign_budget"] = build_codesign_budget(
        physical_qubits=5,
        logical_qubits=1,
        code_distance=3,
    )
    _resign(encoded_unmodeled)
    schema_validator.validate(encoded_unmodeled)
    validate_quantum_execution_envelope(encoded_unmodeled, schema_path=SCHEMA_PATH)
    assert encoded_unmodeled["payload"]["codesign_budget"]["realtime_decode_feasible"] is False

    # 3. Código [[5,1,3]] com modelo de ciclo/decodificador viável e inviável.
    feasible_env = _valid_envelope()
    feasible_env["payload"]["codesign_budget"] = build_codesign_budget(
        physical_qubits=5,
        logical_qubits=1,
        code_distance=3,
        logical_cycle_time_us=10.0,
        decoder_latency_us=4.5,
        physical_error_rate=0.001,
        erasure_rate=0.0,
        realtime_decode_feasible=True,
    )
    _resign(feasible_env)
    schema_validator.validate(feasible_env)
    validate_quantum_execution_envelope(feasible_env, schema_path=SCHEMA_PATH)

    infeasible_env = _valid_envelope()
    infeasible_env["payload"]["codesign_budget"] = build_codesign_budget(
        physical_qubits=5,
        logical_qubits=1,
        code_distance=3,
        logical_cycle_time_us=10.0,
        decoder_latency_us=12.5,
        physical_error_rate=0.005,
        erasure_rate=0.01,
        realtime_decode_feasible=False,
    )
    _resign(infeasible_env)
    schema_validator.validate(infeasible_env)
    validate_quantum_execution_envelope(infeasible_env, schema_path=SCHEMA_PATH)


def test_qg2_timing_breakdown_rejects_inconsistent_sum_negative_nonfinite_and_extra() -> None:
    """Testes negativos fail-closed para payload.timing_breakdown (também válidos sob python -O)."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())

    # 1. Soma inconsistente acima da tolerância 1e-6 ms.
    bad_sum = _valid_envelope()
    bad_sum["payload"]["timing_breakdown"] = {
        "t_preparation_ms": 1.0,
        "t_encoding_ms": 0.5,
        "t_execution_ms": 2.0,
        "t_mitigation_ms": 0.0,
        "t_postprocessing_ms": 0.25,
        "t_total_ms": 3.76,
    }
    _resign(bad_sum)
    with pytest.raises(QuantumEnvelopeError, match="soma das parcelas"):
        validate_quantum_execution_envelope(bad_sum, schema_path=SCHEMA_PATH)

    # 2. Valor negativo rejeitado em Python e no JSON Schema.
    negative = _valid_envelope()
    negative["payload"]["timing_breakdown"] = {
        "t_preparation_ms": -0.1,
        "t_encoding_ms": 0.0,
        "t_execution_ms": 0.5,
        "t_mitigation_ms": 0.0,
        "t_postprocessing_ms": 0.0,
        "t_total_ms": 0.4,
    }
    _resign(negative)
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(negative)
    with pytest.raises(QuantumEnvelopeError, match="t_preparation_ms"):
        validate_quantum_execution_envelope(negative, schema_path=SCHEMA_PATH)

    # 3. NaN / Inf rejeitados fail-closed.
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        non_finite = _valid_envelope()
        non_finite["payload"]["timing_breakdown"] = {
            "t_preparation_ms": 0.0,
            "t_encoding_ms": 0.0,
            "t_execution_ms": bad_val,
            "t_mitigation_ms": 0.0,
            "t_postprocessing_ms": 0.0,
            "t_total_ms": bad_val,
        }
        with pytest.raises(QuantumEnvelopeError, match="numérico finito"):
            validate_quantum_execution_envelope(non_finite, schema_path=SCHEMA_PATH)

    # 4. Campo extra (additionalProperties=false) rejeitado em schema e Python.
    extra_field = _valid_envelope()
    extra_field["payload"]["timing_breakdown"] = {
        "t_preparation_ms": 0.0,
        "t_encoding_ms": 0.0,
        "t_execution_ms": 1.0,
        "t_mitigation_ms": 0.0,
        "t_postprocessing_ms": 0.0,
        "t_total_ms": 1.0,
        "t_extra_ms": 0.0,
    }
    _resign(extra_field)
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(extra_field)
    with pytest.raises(QuantumEnvelopeError, match="additionalProperties"):
        validate_quantum_execution_envelope(extra_field, schema_path=SCHEMA_PATH)


def test_qg2_codesign_budget_rejects_invalid_qubit_ratio_and_realtime_decode_claims() -> None:
    """Testes negativos fail-closed para payload.codesign_budget (também válidos sob python -O)."""
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        validate_quantum_execution_envelope,
    )

    schema_validator = jsonschema.Draft202012Validator(_load_schema())

    # 1. physical_qubits < logical_qubits -> rejeitado.
    bad_qubits = _valid_envelope()
    bad_qubits["payload"]["codesign_budget"] = {
        "physical_qubits": 3,
        "logical_qubits": 5,
        "code_distance": 3,
        "logical_cycle_time_us": None,
        "decoder_latency_us": None,
        "physical_error_rate": 0.0,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": False,
    }
    _resign(bad_qubits)
    with pytest.raises(QuantumEnvelopeError, match="physical_qubits >= logical_qubits"):
        validate_quantum_execution_envelope(bad_qubits, schema_path=SCHEMA_PATH)

    # 2. decoder_latency_us > logical_cycle_time_us com realtime_decode_feasible=True -> rejeitado.
    false_claim = _valid_envelope()
    false_claim["payload"]["codesign_budget"] = {
        "physical_qubits": 5,
        "logical_qubits": 1,
        "code_distance": 3,
        "logical_cycle_time_us": 10.0,
        "decoder_latency_us": 15.0,
        "physical_error_rate": 0.001,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": True,
    }
    _resign(false_claim)
    with pytest.raises(QuantumEnvelopeError, match="realtime_decode_feasible"):
        validate_quantum_execution_envelope(false_claim, schema_path=SCHEMA_PATH)

    # 3. realtime_decode_feasible=True sem decoder_latency_us e logical_cycle_time_us -> rejeitado.
    missing_latencies = _valid_envelope()
    missing_latencies["payload"]["codesign_budget"] = {
        "physical_qubits": 5,
        "logical_qubits": 1,
        "code_distance": 3,
        "logical_cycle_time_us": None,
        "decoder_latency_us": None,
        "physical_error_rate": 0.0,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": True,
    }
    _resign(missing_latencies)
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(missing_latencies)
    with pytest.raises(QuantumEnvelopeError, match="explícitos"):
        validate_quantum_execution_envelope(missing_latencies, schema_path=SCHEMA_PATH)

    # 4. logical_qubits >= 1 e code_distance >= 3 com realtime_decode_feasible=None -> rejeitado.
    null_feasible = _valid_envelope()
    null_feasible["payload"]["codesign_budget"] = {
        "physical_qubits": 5,
        "logical_qubits": 1,
        "code_distance": 3,
        "logical_cycle_time_us": None,
        "decoder_latency_us": None,
        "physical_error_rate": 0.0,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": None,
    }
    _resign(null_feasible)
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(null_feasible)
    with pytest.raises(QuantumEnvelopeError, match="obrigatório"):
        validate_quantum_execution_envelope(null_feasible, schema_path=SCHEMA_PATH)

    # 5. decoder_latency_us <= logical_cycle_time_us mas realtime_decode_feasible=False -> rejeitado.
    inconsistent_false = _valid_envelope()
    inconsistent_false["payload"]["codesign_budget"] = {
        "physical_qubits": 5,
        "logical_qubits": 1,
        "code_distance": 3,
        "logical_cycle_time_us": 10.0,
        "decoder_latency_us": 5.0,
        "physical_error_rate": 0.001,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": False,
    }
    _resign(inconsistent_false)
    with pytest.raises(QuantumEnvelopeError, match="realtime_decode_feasible"):
        validate_quantum_execution_envelope(inconsistent_false, schema_path=SCHEMA_PATH)

    # 6. Campo extra em codesign_budget -> rejeitado.
    extra_budget = _valid_envelope()
    extra_budget["payload"]["codesign_budget"] = {
        "physical_qubits": 4,
        "logical_qubits": 0,
        "code_distance": 1,
        "logical_cycle_time_us": None,
        "decoder_latency_us": None,
        "physical_error_rate": 0.0,
        "erasure_rate": 0.0,
        "realtime_decode_feasible": None,
        "forged_ft_claim": True,
    }
    _resign(extra_budget)
    with pytest.raises(jsonschema.ValidationError):
        schema_validator.validate(extra_budget)
    with pytest.raises(QuantumEnvelopeError, match="additionalProperties"):
        validate_quantum_execution_envelope(extra_budget, schema_path=SCHEMA_PATH)


def test_qg2_arkhe_rf_modules_emit_valid_timing_breakdown_and_codesign_budget() -> None:
    """Teste consumidor: adaptadores, QPE e pipeline QML em arkhe-rf emitem QG-2 válido."""
    import numpy as np
    from qiskit import QuantumCircuit
    from qiskit_aer.noise import NoiseModel, depolarizing_error

    from arkhe_rf.qpe_estimator import run_qpe, run_qpe_with_plasma_noise
    from arkhe_rf.quantum_envelope import (
        AerSimulatorAdapter,
        StatevectorSamplerAdapter,
        validate_quantum_execution_envelope,
    )
    from arkhe_rf.quantum_pipeline import QuantumSVMPipeline, VQClassifier

    schema_validator = jsonschema.Draft202012Validator(_load_schema())
    qc = QuantumCircuit(2, 2)
    qc.h(0)
    qc.cx(0, 1)
    qc.measure([0, 1], [0, 1])

    noise = NoiseModel()
    noise.add_all_qubit_quantum_error(depolarizing_error(0.01, 1), ["h", "x"])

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
        assert env["payload"]["timing_breakdown"]["t_total_ms"] >= 0.0
        assert env["payload"]["codesign_budget"]["physical_qubits"] >= 1
