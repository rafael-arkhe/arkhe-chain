"""Suíte consumidora para o código QEC ``[[5,1,3]]``, estimador S2 Brydges-Elben e emulador S2.

Valida:
- Circuito ``[[5,1,3]]`` (``|0_L>``, ``|1_L>``, smoke test de estabilizadores, ausência de
  efeitos colaterais no import, serialização OpenQASM 3 e envelope fail-closed).
- Estimador não-enviesado ``estimator_s2_brydges_elben`` (determinismo por ``seed``,
  paridade numérica O(N^2) vs O(N*2^k), wrapper ``estimate_s2_v2_2`` e envelope).
- Emulador ``emulator_s2_validation`` (zero dependência de Qiskit via AST, determinismo
  em orçamento reduzido ``--n4 256``, regime ideal ``p_depol=0.0`` e regime ruidoso
  ``p_depol=0.0065`` com ``calibration_timestamp`` RFC 3339).
- Conformidade estrita contra ``schemas/quantum-execution-envelope.schema.json`` via
  ``jsonschema`` e ``arkhe_rf.quantum_envelope.validate_quantum_execution_envelope`` + testes
  negativos fail-closed.
"""

from __future__ import annotations

import ast
import copy
import importlib
import json
import sys
import warnings
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np
import pytest
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    validate_quantum_execution_envelope,
)
from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator

from arkhe_quantum_validator import (
    EMULATOR_BACKEND_NAME,
    QEC_513_BACKEND_NAME,
    QEC_513_EXECUTION_REGIME,
    QEC_513_PROVIDER,
    StatevectorOracleError,
    build_513_encoder,
    build_513_execution_envelope,
    build_513_logical_state,
    build_emulator_execution_envelope,
    circuit_513_to_openqasm3,
    collect_shadows_numpy,
    estimate_purity_randomized_pauli,
    estimate_s2_v2_2,
    estimate_s2_with_envelope,
    logical_zero_state,
    purity_from_shadows_fast,
    reduced_density,
    run_emulator_s2_validation,
    verify_513_stabilizers,
)
from arkhe_quantum_validator import emulator_s2_validation as emu
from arkhe_quantum_validator import estimator_s2_brydges_elben as s2_est

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_PATH = REPO_ROOT / "schemas" / "quantum-execution-envelope.schema.json"
EMULATOR_MODULE_PATH = (
    REPO_ROOT
    / "python"
    / "packages"
    / "arkhe-quantum-validator"
    / "src"
    / "arkhe_quantum_validator"
    / "emulator_s2_validation.py"
)


def _load_schema_validator() -> jsonschema.Draft202012Validator:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _assert_valid_envelope(envelope: dict[str, Any]) -> None:
    schema_validator = _load_schema_validator()
    schema_validator.validate(envelope)
    validate_quantum_execution_envelope(envelope)
    assert envelope["schema_version"] == "1.1.0"
    assert envelope["authority_eligible"] is False


def test_circuit_513_stabilizers_eigenvalues_and_envelope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """circuit_513_encoding não grava .qasm no import, prepara |0_L>/|1_L> e emite envelope válido."""
    monkeypatch.chdir(tmp_path)
    sys.modules.pop("arkhe_quantum_validator.circuit_513_encoding", None)

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        mod = importlib.import_module("arkhe_quantum_validator.circuit_513_encoding")
        qc_zero = mod.build_513_encoder()
        res_zero = mod.verify_513_stabilizers(qc_zero, logical_bit=0)
        qc_one = mod.build_513_logical_state(logical_bit=1)
        res_one = mod.verify_513_stabilizers(qc_one, logical_bit=1)
        smoke = mod.build_513_smoke_test_stabilizers()
        qasm3 = mod.circuit_513_to_openqasm3(qc_zero)
        prov_zero = mod.build_513_execution_envelope(
            qc_zero,
            logical_bit=0,
            seed=42,
            signed_at="2026-12-30T12:00:00Z",
        )
        prov_one = mod.build_513_execution_envelope(
            qc_one,
            logical_bit=1,
            seed=42,
            signed_at="2026-12-30T12:00:00Z",
        )

    assert list(tmp_path.iterdir()) == [], (
        "Importar circuit_513_encoding não deve gravar .qasm no cwd."
    )
    assert all(entry["pass"] for entry in res_zero.values())
    assert all(entry["pass"] for entry in res_one.values())
    assert abs(res_one["Z_L"]["expectation"] + 1.0) < 1e-8
    assert abs(res_one["X_L"]["expectation"]) < 1e-8
    assert len(smoke) == 4
    assert qasm3.startswith("OPENQASM 3.0;")

    env_zero = prov_zero.to_dict()
    env_one = prov_one.to_dict()
    _assert_valid_envelope(env_zero)
    _assert_valid_envelope(env_one)
    assert env_zero["execution_regime"] == QEC_513_EXECUTION_REGIME
    assert env_zero["provider"] == QEC_513_PROVIDER
    assert env_zero["backend_name"] == QEC_513_BACKEND_NAME
    assert env_zero["payload"]["code"] == "[[5,1,3]]"
    assert env_zero["payload"]["all_stabilizers_pass"] is True
    assert env_one["payload"]["logical_bit"] == 1
    assert env_one["payload"]["all_stabilizers_pass"] is True
    assert env_zero["circuit_hash"] != env_one["circuit_hash"]

    expected_timing_components = (
        "T_preparação",
        "T_codificação",
        "T_execução",
        "T_mitigação",
        "T_pós-processamento",
    )
    for env in (env_zero, env_one):
        assert env["authority_eligible"] is False
        timing = env["payload"]["timing_breakdown"]
        assert set(timing.keys()) == {*expected_timing_components, "T_total"}
        assert all(isinstance(timing[k], float) and timing[k] >= 0.0 for k in timing)
        assert timing["T_mitigação"] == 0.0
        assert timing["T_execução"] > 0.0
        assert abs(timing["T_total"] - sum(timing[k] for k in expected_timing_components)) <= 1e-6

        budget = env["payload"]["codesign_budget"]
        assert budget["physical_qubits"] == 5
        assert budget["logical_qubits"] == 1
        assert budget["code_distance"] == 3
        assert budget["decoder_latency_budget_us"] > 0.0
        assert budget["decoder_latency_budget_us"] <= budget["logical_cycle_budget_us"]
        assert budget["erasure_model"] == "none"
        assert budget["erasure_conversion_fraction"] == 0.0


def test_estimator_s2_brydges_elben_deterministic_with_seed_and_envelope() -> None:
    """estimator_s2_brydges_elben é determinístico com seed e emite envelope compatível com o schema."""
    qc_bell = QuantumCircuit(2)
    qc_bell.h(0)
    qc_bell.cx(0, 1)

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        res1 = estimate_purity_randomized_pauli(qc_bell, [0], 200, AerSimulator(), seed=42)
        res2 = estimate_purity_randomized_pauli(qc_bell, [0], 200, AerSimulator(), seed=42)
        res_wrapper = estimate_s2_v2_2(qc_bell, [0], 200, AerSimulator(), seed=42)
        res_env, prov_ideal = estimate_s2_with_envelope(
            qc_bell,
            [0],
            200,
            AerSimulator(),
            seed=42,
            signed_at="2026-12-30T12:00:00Z",
        )
        _, prov_noisy = estimate_s2_with_envelope(
            qc_bell,
            [0],
            200,
            AerSimulator(),
            execution_regime="local_aer_noisy",
            provider="qiskit_aer_simulator",
            calibration_timestamp="2026-12-30T11:55:00Z",
            seed=42,
            signed_at="2026-12-30T12:00:00Z",
        )

    assert res1 == res2 == res_wrapper == res_env
    assert 0.3 <= res1["purity_est"] <= 0.7
    assert 0.5 <= res1["S2_est"] <= 1.5

    env_ideal = prov_ideal.to_dict()
    _assert_valid_envelope(env_ideal)
    assert env_ideal["execution_regime"] == "local_aer_ideal"
    assert env_ideal["noise_model_applied"] is False
    assert env_ideal["shots"] == 200
    assert env_ideal["payload"]["estimator"] == "brydges_elben_2body_swap"

    env_noisy = prov_noisy.to_dict()
    _assert_valid_envelope(env_noisy)
    assert env_noisy["execution_regime"] == "local_aer_noisy"
    assert env_noisy["noise_model_applied"] is True
    assert env_noisy["calibration_timestamp"] == "2026-12-30T11:55:00Z"


def test_purity_fast_matches_reference_o_n2_bit_for_bit() -> None:
    """Garante paridade numérica exata entre o estimador O(N*2^k) e o O(N^2) de referência."""
    psi = logical_zero_state()
    rho = np.outer(psi, psi.conj())
    rho_a = reduced_density(rho, [0, 1])
    rng = np.random.default_rng(123)
    shadows = collect_shadows_numpy(rho_a, k=2, N_shadows=120, rng=rng)

    p_ref, _ = s2_est._purity_from_shadows(shadows, k=2)
    p_fast = purity_from_shadows_fast(shadows, k=2)
    assert abs(p_ref - p_fast) < 1e-12


def test_emulator_s2_has_zero_qiskit_imports() -> None:
    """Garante que emulator_s2_validation.py opera em NumPy puro sem dependência de Qiskit."""
    tree = ast.parse(EMULATOR_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])
    assert "qiskit" not in imported_roots
    assert "qiskit_aer" not in imported_roots


def test_emulator_s2_small_budget_smoke_and_envelopes(tmp_path: Path) -> None:
    """emulator_s2_validation executa deterministicamente e emite envelopes ideal e ruidoso válidos."""
    report1_path = tmp_path / "report1.json"
    report2_path = tmp_path / "report2.json"
    envelope_path = tmp_path / "envelope.json"

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        rc1 = emu.main(
            [
                "--n2",
                "128",
                "--n3",
                "128",
                "--n4",
                "256",
                "--n-boot",
                "10",
                "--seed",
                "42",
                "--json",
                str(report1_path),
                "--envelope-json",
                str(envelope_path),
            ]
        )
        rc2 = emu.main(
            [
                "--n2",
                "128",
                "--n3",
                "128",
                "--n4",
                "256",
                "--n-boot",
                "10",
                "--seed",
                "42",
                "--json",
                str(report2_path),
            ]
        )

    assert rc1 == 0
    assert rc2 == 0
    data1 = json.loads(report1_path.read_text(encoding="utf-8"))
    data2 = json.loads(report2_path.read_text(encoding="utf-8"))
    assert data1 == data2
    assert data1["all_ok"] is True
    assert [row["k"] for row in data1["rows"]] == [1, 2, 3, 4]

    envelope_ideal = json.loads(envelope_path.read_text(encoding="utf-8"))
    _assert_valid_envelope(envelope_ideal)
    assert envelope_ideal["execution_regime"] == "local_aer_ideal"
    assert envelope_ideal["backend_name"] == EMULATOR_BACKEND_NAME
    assert envelope_ideal["noise_model_applied"] is False
    assert envelope_ideal["shots"] == 600 + 128 + 128 + 256
    assert envelope_ideal["payload"]["qiskit_dependency_in_engine"] is False

    noisy_report, prov_noisy = run_emulator_s2_validation(
        n1=128,
        n2=128,
        n3=128,
        n4=128,
        p_depol=0.0065,
        n_boot=10,
        seed=42,
        calibration_timestamp="2026-12-30T11:50:00Z",
        signed_at="2026-12-30T12:00:00Z",
    )
    envelope_noisy = prov_noisy.to_dict()
    _assert_valid_envelope(envelope_noisy)
    assert envelope_noisy["execution_regime"] == "local_aer_noisy"
    assert envelope_noisy["provider"] == "qiskit_aer_simulator"
    assert envelope_noisy["noise_model_applied"] is True
    assert envelope_noisy["calibration_timestamp"] == "2026-12-30T11:50:00Z"
    assert noisy_report["p_depol"] == pytest.approx(0.0065)


def test_fail_closed_negative_guards_for_qec_513_and_s2_envelopes() -> None:
    """Testes negativos fail-closed para autoridade, parâmetros inválidos e violação de schema."""
    qc = build_513_encoder()

    with pytest.raises(StatevectorOracleError, match="authority_eligible"):
        build_513_execution_envelope(qc, authority_eligible=True)

    with pytest.raises(ValueError, match="logical_bit"):
        build_513_logical_state(logical_bit=2)

    with pytest.raises(StatevectorOracleError, match="authority_eligible"):
        estimate_s2_with_envelope(qc, [0], 20, AerSimulator(), authority_eligible=True)

    with pytest.raises(StatevectorOracleError, match="calibration_timestamp"):
        estimate_s2_with_envelope(
            qc,
            [0],
            20,
            AerSimulator(),
            execution_regime="local_aer_noisy",
            provider="qiskit_aer_simulator",
            calibration_timestamp=None,
            seed=42,
        )

    with pytest.raises(ValueError, match="p_depol"):
        run_emulator_s2_validation(p_depol=-0.01)

    with pytest.raises(StatevectorOracleError, match="authority_eligible"):
        build_emulator_execution_envelope(
            report={"all_ok": True, "rows": []},
            seed=42,
            shots=100,
            p_depol=0.0,
            authority_eligible=True,
        )

    valid_env = build_513_execution_envelope(
        qc,
        seed=42,
        signed_at="2026-12-30T12:00:00Z",
    ).to_dict()
    tampered = copy.deepcopy(valid_env)
    tampered["unexpected_field"] = "forged"
    with pytest.raises(QuantumEnvelopeError, match="additionalProperties"):
        validate_quantum_execution_envelope(tampered)
    with pytest.raises(jsonschema.ValidationError):
        _load_schema_validator().validate(tampered)

    # Verifica que verify_513_stabilizers detecta estado incorreto (|00000> != |0_L>)
    bad_results = verify_513_stabilizers(QuantumCircuit(5), logical_bit=0)
    assert not all(entry["pass"] for entry in bad_results.values())
    assert circuit_513_to_openqasm3(qc).startswith("OPENQASM 3.0;")
