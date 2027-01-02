"""Testes do QPE com ruído de frequência de plasma (DPDM)."""

from typing import get_args

import pytest

from arkhe_rf import QISKIT_OK
from arkhe_rf.qpe_estimator import (  # noqa: E402
    SIMULATION_AUTHORITY,
    ExecutionRegime,
    QPEResult,
    add_plasma_phase_noise,
    run_qpe,
    run_qpe_with_plasma_noise,
)

# ------------------------- contrato de interface --------------------------


def test_qpe_contract_exposes_execution_regimes_and_result_keys():
    assert get_args(ExecutionRegime) == ("ideal_statevector", "noisy_simulator", "qpu_hardware")
    required_keys = QPEResult.__required_keys__
    for key in (
        "phi_estimated",
        "k_decimal",
        "confidence",
        "counts",
        "n_est",
        "shots",
        "seed",
        "simulation_mode",
        "execution_regime",
        "backend",
        "authority",
        "sdk_version",
        "authority_eligible",
        "quantum_execution_envelope",
    ):
        assert key in required_keys


# ------------------------- modelo de ruído (numpy puro) -------------------


def test_noise_is_zero_for_uniform_plasma():
    n = add_plasma_phase_noise(0.25, density_perturb=0.0, n_est=6)
    assert n["phase_noise"] == 0.0
    assert n["phi_noisy"] == pytest.approx(0.25)


def test_noise_grows_with_density_perturbation():
    a = add_plasma_phase_noise(0.25, density_perturb=0.1, n_est=6)
    b = add_plasma_phase_noise(0.25, density_perturb=10.0, n_est=6)
    assert abs(b["phase_noise"]) > abs(a["phase_noise"])
    assert b["confidence"] < a["confidence"] <= 1.0


def test_k_noisy_stays_in_register_range():
    n_est = 6
    n = add_plasma_phase_noise(0.999, density_perturb=10.0, n_est=n_est)
    assert 0 <= n["k_noisy"] < (1 << n_est)


# ------------------------- circuito QPE (qiskit opcional) -----------------


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_run_qpe_recovers_well_aligned_phase():
    r = run_qpe(0.25, n_est=6, shots=2048)
    assert r["phi_estimated"] == pytest.approx(0.25, abs=1 / 64)
    assert r["confidence"] == 1.0
    assert r["n_est"] == 6


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_run_qpe_recovers_close_phase():
    r = run_qpe(0.3, n_est=5, shots=4096)
    assert r["phi_estimated"] == pytest.approx(0.3, abs=1 / 32)


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_plasma_noise_degrades_qpe_output():
    clean = run_qpe_with_plasma_noise(0.25, n_est=6, density_perturb=0.0)
    noisy = run_qpe_with_plasma_noise(0.25, n_est=6, density_perturb=10.0)
    assert noisy["confidence"] < clean["confidence"]
    assert "plasma_noise" in noisy
    assert noisy["density_perturb"] == 10.0
    assert noisy["phi_estimated"] != pytest.approx(clean["phi_estimated"], abs=1e-12)
    assert clean["simulation_mode"] == "ideal_statevector"
    assert noisy["simulation_mode"] == "ideal_statevector"
    assert clean["execution_regime"] == "local_aer_ideal"
    assert noisy["execution_regime"] == "local_aer_noisy"
    assert noisy["authority"] == SIMULATION_AUTHORITY
    assert noisy["authority_eligible"] is False


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
@pytest.mark.parametrize(
    ("phase", "expected_approx"),
    [
        (0.30, 0.5635),
        (10.5 / 32, 0.418),
    ],
)
def test_qpe_non_dyadic_confidence_matches_empirical_shots(phase: float, expected_approx: float):
    r = run_qpe(phase, n_est=5, shots=1024, seed=42)
    counts = r["counts"]
    total_shots = sum(counts.values())
    expected_conf = max(counts.values()) / total_shots
    assert total_shots == 1024
    assert len(counts) > 1
    assert r["confidence"] == pytest.approx(expected_conf, abs=1e-12)
    assert 0.0 < r["confidence"] < 0.9
    assert r["confidence"] == pytest.approx(expected_approx, abs=0.05)
    assert r["simulation_mode"] == "ideal_statevector"
    assert r["execution_regime"] == "local_aer_ideal"
    assert r["noise_model"] == "none"
    assert r["backend"] == "qiskit.primitives.StatevectorSampler"
    assert r["authority"] == SIMULATION_AUTHORITY
    assert r["authority_eligible"] is False
    assert r["shots"] == 1024
    assert r["seed"] == 42


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_qpe_noisy_simulator_degrades_confidence_vs_ideal():
    ideal = run_qpe_with_plasma_noise(
        0.25,
        n_est=5,
        shots=2048,
        density_perturb=0.0,
        seed=42,
        simulation_mode="ideal_statevector",
    )
    noisy_a = run_qpe_with_plasma_noise(
        0.25,
        n_est=5,
        shots=2048,
        density_perturb=0.0,
        seed=42,
        simulation_mode="noisy_simulator",
    )
    noisy_b = run_qpe_with_plasma_noise(
        0.25,
        n_est=5,
        shots=2048,
        density_perturb=0.0,
        seed=42,
        simulation_mode="noisy_simulator",
    )

    assert ideal["simulation_mode"] == "ideal_statevector"
    assert ideal["execution_regime"] == "local_aer_ideal"
    assert noisy_a["simulation_mode"] == "noisy_simulator"
    assert noisy_a["execution_regime"] == "local_aer_noisy"
    assert noisy_a["backend"] == "qiskit_aer.AerSimulator"
    assert noisy_a["authority"] == SIMULATION_AUTHORITY
    assert noisy_a["authority_eligible"] is False
    assert noisy_a["quantum_execution_envelope"]["noise_model_applied"] is True
    assert "noise_model" in noisy_a
    assert noisy_a["confidence"] < ideal["confidence"]
    assert noisy_a["counts"] == noisy_b["counts"]
    assert noisy_a["confidence"] == pytest.approx(noisy_b["confidence"], abs=1e-12)


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_qpe_noisy_simulator_monotonic_confidence_drop():
    levels = [
        (0.001, 0.005, 0.01),
        (0.01, 0.03, 0.05),
        (0.05, 0.10, 0.15),
    ]
    confidences = [
        run_qpe_with_plasma_noise(
            0.25,
            n_est=5,
            shots=2048,
            density_perturb=0.0,
            seed=7,
            simulation_mode="noisy_simulator",
            depolarizing_1q=p1,
            depolarizing_2q=p2,
            readout_error=ro,
        )["confidence"]
        for p1, p2, ro in levels
    ]
    assert confidences[0] > confidences[1] > confidences[2]

    with_plasma = run_qpe_with_plasma_noise(
        0.25,
        n_est=5,
        shots=2048,
        density_perturb=10.0,
        seed=7,
        simulation_mode="noisy_simulator",
        depolarizing_1q=levels[0][0],
        depolarizing_2q=levels[0][1],
        readout_error=levels[0][2],
    )
    assert with_plasma["confidence"] < confidences[0]
    assert with_plasma["simulation_mode"] == "noisy_simulator"
    assert with_plasma["execution_regime"] == "local_aer_noisy"
    assert with_plasma["density_perturb"] == 10.0
    assert "plasma_noise" in with_plasma


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_qpe_rejects_unconfigured_qpu_hardware_and_invalid_regime():
    with pytest.raises(NotImplementedError, match="qpu_hardware"):
        run_qpe(0.25, n_est=4, shots=64, simulation_mode="qpu_hardware")

    with pytest.raises(ValueError, match="simulation_mode inválido"):
        run_qpe(0.25, n_est=4, shots=64, simulation_mode="invalid_mode")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="readout_error"):
        run_qpe(0.25, n_est=4, shots=64, simulation_mode="noisy_simulator", readout_error=0.8)


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_qpe_provenance_and_authority_boundary():
    required_fields = {
        "confidence",
        "execution_regime",
        "noise_model",
        "backend",
        "sdk_version",
        "seed",
        "authority_eligible",
        "quantum_execution_envelope",
    }
    assert required_fields.issubset(QPEResult.__required_keys__)

    raw = run_qpe(0.30, n_est=5, shots=1024, seed=42)
    assert raw["execution_regime"] == "local_aer_ideal"
    assert raw["noise_model"] == "none"
    assert raw["backend"] == "qiskit.primitives.StatevectorSampler"
    assert isinstance(raw["sdk_version"], str) and len(raw["sdk_version"]) > 0
    assert raw["seed"] == 42
    assert raw["authority_eligible"] is False
    assert raw["quantum_execution_envelope"]["execution_regime"] == "local_aer_ideal"

    clean = run_qpe_with_plasma_noise(0.30, n_est=5, shots=1024, density_perturb=0.0, seed=42)
    assert clean["execution_regime"] == "local_aer_ideal"
    assert clean["noise_model"] == "none"
    assert clean["backend"] == "qiskit.primitives.StatevectorSampler"
    assert clean["sdk_version"] == raw["sdk_version"]
    assert clean["seed"] == 42
    assert clean["authority_eligible"] is False
    assert clean["quantum_execution_envelope"]["execution_regime"] == "local_aer_ideal"

    noisy = run_qpe_with_plasma_noise(0.30, n_est=5, shots=1024, density_perturb=10.0, seed=42)
    assert noisy["execution_regime"] == "local_aer_noisy"
    assert noisy["noise_model"] == "classical_postprocess"
    assert noisy["backend"] == "qiskit.primitives.StatevectorSampler"
    assert noisy["sdk_version"] == raw["sdk_version"]
    assert noisy["seed"] == 42
    assert noisy["authority_eligible"] is False
    assert noisy["confidence"] < raw["confidence"] < 1.0


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_qpe_results_expose_quantum_execution_envelope_and_deny_authority():
    """run_qpe e run_qpe_with_plasma_noise devem expor quantum_execution_envelope canônico não-autoritativo."""
    from arkhe_rf.quantum_envelope import QuantumEnvelopeError, validate_quantum_execution_envelope

    ideal = run_qpe(0.25, n_est=6, shots=1024, seed=7)
    assert "execution_envelope" not in ideal
    ideal_env = validate_quantum_execution_envelope(ideal["quantum_execution_envelope"])
    assert ideal_env["execution_regime"] == "local_aer_ideal"
    assert ideal_env["provider"] == "qiskit_statevector_sampler"
    assert ideal_env["sdk_version"].startswith("qiskit==")
    assert ideal_env["seed"] == 7
    assert ideal_env["shots"] == 1024
    assert ideal_env["noise_model_applied"] is False
    assert ideal_env["authority_eligible"] is False

    clean = run_qpe_with_plasma_noise(0.25, n_est=6, shots=1024, density_perturb=0.0, seed=7)
    assert "execution_envelope" not in clean
    clean_env = validate_quantum_execution_envelope(clean["quantum_execution_envelope"])
    assert clean_env["execution_regime"] == "local_aer_ideal"
    assert clean_env["noise_model_applied"] is False
    assert clean_env["authority_eligible"] is False

    noisy = run_qpe_with_plasma_noise(0.25, n_est=6, shots=1024, density_perturb=10.0, seed=7)
    assert "execution_envelope" not in noisy
    noisy_env = validate_quantum_execution_envelope(noisy["quantum_execution_envelope"])
    assert noisy_env["execution_regime"] == "local_aer_noisy"
    assert noisy_env["noise_model_applied"] is True
    assert noisy_env["payload"]["plasma_noise"] is True
    assert noisy_env["payload"]["density_perturb"] == 10.0
    assert noisy_env["shots"] == 1024
    assert noisy_env["seed"] == 7
    assert noisy_env["authority_eligible"] is False

    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        validate_quantum_execution_envelope({**noisy_env, "authority_eligible": True})


@pytest.mark.quantum
@pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')")
def test_run_qpe_with_plasma_noise_updates_canonical_envelope_to_noisy():
    """Teste consumidor fail-closed: density_perturb > 0 promove o envelope canônico para local_aer_noisy."""
    from arkhe_rf.quantum_envelope import validate_quantum_execution_envelope

    res = run_qpe_with_plasma_noise(
        unitary_phase=0.25,
        n_est=3,
        shots=256,
        density_perturb=0.1,
        seed=42,
        simulation_mode="ideal_statevector",
    )

    assert "execution_envelope" not in res
    env = validate_quantum_execution_envelope(res["quantum_execution_envelope"])
    assert env["execution_regime"] == "local_aer_noisy"
    assert env["provider"] == "qiskit_aer_simulator"
    assert env["noise_model_applied"] is True
    assert env["authority_eligible"] is False
    assert isinstance(env["calibration_timestamp"], str) and len(env["calibration_timestamp"]) > 0
    assert env["payload"]["plasma_noise"] is True
    assert env["payload"]["plasma_phase_noise"] == pytest.approx(res["plasma_noise"])
    assert env["payload"]["density_perturb"] == pytest.approx(0.1)
    assert env["payload"]["phi_estimated"] == pytest.approx(res["phi_estimated"])
    assert env["payload"]["k_decimal"] == res["k_decimal"]
    assert env["payload"]["confidence"] == pytest.approx(res["confidence"])
    assert res["execution_regime"] == "local_aer_noisy"
    assert res["authority_eligible"] is False

    clean = run_qpe_with_plasma_noise(
        unitary_phase=0.25,
        n_est=3,
        shots=256,
        density_perturb=0.0,
        seed=42,
        simulation_mode="ideal_statevector",
    )
    assert "execution_envelope" not in clean
    clean_env = validate_quantum_execution_envelope(clean["quantum_execution_envelope"])
    assert clean_env["execution_regime"] == "local_aer_ideal"
    assert clean_env["noise_model_applied"] is False

    noisy_aer = run_qpe_with_plasma_noise(
        unitary_phase=0.25,
        n_est=3,
        shots=256,
        density_perturb=0.1,
        seed=42,
        simulation_mode="noisy_simulator",
    )
    assert "execution_envelope" not in noisy_aer
    noisy_aer_env = validate_quantum_execution_envelope(noisy_aer["quantum_execution_envelope"])
    assert noisy_aer_env["execution_regime"] == "local_aer_noisy"
    assert noisy_aer_env["noise_model_applied"] is True
    assert noisy_aer_env["payload"]["density_perturb"] == pytest.approx(0.1)
    assert noisy_aer_env["payload"]["phi_estimated"] == pytest.approx(noisy_aer["phi_estimated"])
