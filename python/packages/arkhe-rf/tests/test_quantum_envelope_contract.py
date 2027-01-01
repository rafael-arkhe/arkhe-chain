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
    env = build_quantum_execution_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        backend_name="historical_nisq_noisy_archive",
        sdk_version="openqasm2-historical-archive",
        circuit_ir_format="openqasm3",
        circuit_hash=compute_circuit_ir_hash(circuit_src),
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
    with pytest.raises(QuantumEnvelopeError, match="referência proibida"):
        validate_historical_quantum_envelope(json.dumps(env), schema_path=SCHEMA_PATH)


def test_historical_envelope_validator_rejects_tampered_hash_or_missing_archive_flag() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        compute_circuit_ir_hash,
        compute_observational_payload_sha256,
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
    with pytest.raises(QuantumEnvelopeError, match="observational_payload_sha256 divergente"):
        validate_historical_quantum_envelope(json.dumps(tampered), schema_path=SCHEMA_PATH)

    tampered["provenance_signature"]["observational_payload_sha256"] = compute_observational_payload_sha256(
        tampered["payload"]
    )
    with pytest.raises(QuantumEnvelopeError, match="divergência entre circuit_hash"):
        validate_historical_quantum_envelope(json.dumps(tampered), schema_path=SCHEMA_PATH)

    missing_flag = copy.deepcopy(env)
    missing_flag["payload"]["historical_archive"] = False
    missing_flag["provenance_signature"]["observational_payload_sha256"] = (
        compute_observational_payload_sha256(missing_flag["payload"])
    )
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
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        compute_observational_payload_sha256,
    )

    for path in envelope_files:
        raw_text = path.read_text(encoding="utf-8")
        env = validate_historical_quantum_envelope(raw_text, schema_path=SCHEMA_PATH)
        schema_validator.validate(env)
        assert env["authority_eligible"] is False
        assert env["provenance_signature"]["payload_sha256"] == _canonical_provenance_sha256(env)
        assert env["provenance_signature"]["observational_payload_sha256"] == (
            compute_observational_payload_sha256(env["payload"])
        )
        validated_by_name[path.name] = env

    # Mutação observacional em circuit_513_encoding.envelope.json deve falhar fechado.
    mutated_513 = copy.deepcopy(validated_by_name["circuit_513_encoding.envelope.json"])
    mutated_513["payload"]["fidelity"] = 0.999999
    mutated_513["payload"]["fake_claim"] = "unverified"
    with pytest.raises(QuantumEnvelopeError, match="observational_payload_sha256 divergente"):
        validate_historical_quantum_envelope(json.dumps(mutated_513), schema_path=SCHEMA_PATH)

    noisy_archive = validated_by_name["grover_6_011001_nisq_noisy_archive.envelope.json"]
    assert noisy_archive["execution_regime"] == "local_aer_noisy"
    assert noisy_archive["provider"] == "qiskit_aer_simulator"
    assert noisy_archive["noise_model_applied"] is True
    assert noisy_archive["authority_eligible"] is False
    assert noisy_archive["shots"] == 128
    assert noisy_archive["payload"]["sanitized"] is True
    assert sum(noisy_archive["payload"]["counts"].values()) == 128


def test_observational_payload_sha256_rejects_payload_mutation_and_enforces_strict_mode() -> None:
    from arkhe_rf.quantum_envelope import (
        QuantumEnvelopeError,
        build_quantum_execution_envelope,
        compute_observational_payload_sha256,
        parse_quantum_envelope_json,
        validate_quantum_execution_envelope,
    )

    circuit_hash = hashlib.sha256(b"OPENQASM 3.0; qubit[1] q; h q[0];").hexdigest()
    env = build_quantum_execution_envelope(
        execution_regime="local_aer_ideal",
        provider="qiskit_statevector_sampler",
        backend_name="statevector_sampler",
        sdk_version="qiskit==2.0.0",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=42,
        shots=256,
        payload={"fidelity": 0.95, "note": "codificação canônica"},
    )
    assert env["provenance_signature"]["observational_payload_sha256"] == (
        compute_observational_payload_sha256(env["payload"])
    )

    mutated = copy.deepcopy(env)
    mutated["payload"]["fidelity"] = 0.999999
    mutated["payload"]["fake_claim"] = True
    with pytest.raises(QuantumEnvelopeError, match="observational_payload_sha256 divergente"):
        validate_quantum_execution_envelope(mutated)
    with pytest.raises(QuantumEnvelopeError, match="observational_payload_sha256 divergente"):
        parse_quantum_envelope_json(json.dumps(mutated))

    # Envelope legado v1.0.0 sem observational_payload_sha256: retrocompatível por padrão,
    # rejeitado em modo estrito.
    legacy = _valid_envelope()
    validate_quantum_execution_envelope(legacy)
    with pytest.raises(QuantumEnvelopeError, match="observational_payload_sha256 ausente"):
        validate_quantum_execution_envelope(legacy, require_observational_payload_sha256=True)


def test_schema_enforces_plasma_noise_density_perturb_and_historical_archive_fail_closed() -> None:
    validator = jsonschema.Draft202012Validator(_load_schema())

    ideal_plasma = _valid_envelope()
    ideal_plasma["payload"]["plasma_noise"] = True
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(ideal_plasma)

    ideal_dp = _valid_envelope()
    ideal_dp["payload"]["density_perturb"] = 0.25
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(ideal_dp)

    noisy_neg_dp = _valid_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        noise_model_applied=True,
        calibration_timestamp="2026-12-30T00:00:00Z",
    )
    noisy_neg_dp["payload"]["density_perturb"] = -0.1
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(noisy_neg_dp)

    noisy_valid_plasma = _valid_envelope(
        execution_regime="local_aer_noisy",
        provider="qiskit_aer_simulator",
        noise_model_applied=True,
        calibration_timestamp="2026-12-30T00:00:00Z",
    )
    noisy_valid_plasma["payload"]["plasma_noise"] = True
    noisy_valid_plasma["payload"]["density_perturb"] = 0.25
    validator.validate(noisy_valid_plasma)

    hist_missing_src = _valid_envelope()
    hist_missing_src["payload"]["historical_archive"] = True
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(hist_missing_src)

    hist_blank_src = _valid_envelope()
    hist_blank_src["payload"]["historical_archive"] = True
    hist_blank_src["payload"]["circuit_source"] = "   \n  "
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(hist_blank_src)
