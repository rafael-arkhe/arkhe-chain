import os
import sys
from unittest.mock import patch

import numpy as np
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from ico_qkd import ICOQKDProtocol


def test_no_eve_no_false_positive():
    """Sem Eve, a taxa de falso positivo deve ser baixa."""
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.001, seed=101)
    qkd.calibrate_threshold(alpha=0.01)
    fp_count = 0
    for _ in range(1000):
        result = qkd.run_session(has_eve=False)
        if result.session_aborted:
            fp_count += 1
    fp_rate = fp_count / 1000
    assert fp_rate < 0.05, f"FP rate = {fp_rate}"


def test_eve_detected():
    """Com Eve interceptando 30% dos qubits, detecção deve ser alta."""
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.001, seed=202)
    qkd.calibrate_threshold(alpha=0.01)
    tp_count = 0
    for _ in range(100):
        result = qkd.run_session(has_eve=True, eve_intercept_prob=0.30)
        if result.session_aborted:
            tp_count += 1
    tp_rate = tp_count / 100
    assert tp_rate > 0.80, f"TP rate = {tp_rate}"


def test_detection_probability_derived_from_quantum_switch_amplitude():
    """p_det deve derivar de _quantum_switch_amplitude e respeitar [p_honest, 1]."""
    qkd = ICOQKDProtocol(n_qubits=200, p_detect_honest=0.005, seed=7)

    for phase_control in (0.0, 0.25, np.pi / 4):
        for eve_strength in (0.0, 0.3, 0.5, 1.0):
            eve_perturbation = float(np.clip(eve_strength, 0.0, 1.0)) * (np.pi / 2.0)
            alpha, beta = qkd._quantum_switch_amplitude(phase_control, eve_perturbation)
            interference = float(2.0 * np.real(np.conj(alpha) * beta))
            expected = (1.0 - (1.0 - 2.0 * qkd.p_detect_honest) * interference) / 2.0
            expected = float(np.clip(expected, qkd.p_detect_honest, 1.0))

            with patch.object(
                qkd, "_quantum_switch_amplitude", wraps=qkd._quantum_switch_amplitude
            ) as spy_amp:
                p_det = qkd._detection_probability(
                    has_eve=True, eve_strength=eve_strength, phase_control=phase_control
                )
                assert spy_amp.call_count == 1

            assert qkd.p_detect_honest <= p_det <= 1.0
            assert p_det == pytest.approx(expected, rel=1e-12, abs=1e-12)

    # Sem Eve e fase zero -> exatamente p_detect_honest via _quantum_switch_amplitude
    with patch.object(
        qkd, "_quantum_switch_amplitude", wraps=qkd._quantum_switch_amplitude
    ) as spy_amp:
        p_honest = qkd._detection_probability(has_eve=False, eve_strength=0.9, phase_control=0.0)
        assert spy_amp.call_count == 1
    assert p_honest == pytest.approx(qkd.p_detect_honest, rel=1e-12, abs=1e-12)


def test_detection_probability_monotonic_in_eve_strength():
    """p_det deve ser monotonicamente crescente em eve_strength ∈ [0, 1] e >= p_honest."""
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.01)
    strengths = [0.0, 0.001, 0.1, 0.3, 0.5, 0.8, 1.0]
    probs = [qkd._detection_probability(has_eve=True, eve_strength=s) for s in strengths]

    assert probs[0] == pytest.approx(qkd.p_detect_honest, rel=1e-12, abs=1e-12)
    for p in probs:
        assert qkd.p_detect_honest <= p <= 1.0
    for earlier, later in zip(probs, probs[1:]):
        assert earlier < later, f"Esperado estritamente crescente: {probs}"


def test_run_session_reproducible_with_seed():
    """run_session com a mesma seed deve ser bit-a-bit reproduzível."""
    qkd_a = ICOQKDProtocol(n_qubits=256, p_detect_honest=0.001)
    qkd_b = ICOQKDProtocol(n_qubits=256, p_detect_honest=0.001)
    qkd_a.calibrate_threshold(alpha=0.01)
    qkd_b.calibrate_threshold(alpha=0.01)

    res_a = qkd_a.run_session(has_eve=False, seed=42)
    res_b = qkd_b.run_session(has_eve=False, seed=42)
    res_c = qkd_a.run_session(has_eve=False, seed=99)

    assert res_a.key == res_b.key
    assert res_a.control_measurements == res_b.control_measurements
    assert res_a.detection_probability == res_b.detection_probability
    assert res_a.session_aborted == res_b.session_aborted
    assert res_a.key != res_c.key

    # Também deve ser reproduzível via seed no construtor
    qkd_init_1 = ICOQKDProtocol(n_qubits=256, p_detect_honest=0.001, seed=12345)
    qkd_init_2 = ICOQKDProtocol(n_qubits=256, p_detect_honest=0.001, seed=12345)
    assert qkd_init_1.run_session(has_eve=True, eve_intercept_prob=0.2) == (
        qkd_init_2.run_session(has_eve=True, eve_intercept_prob=0.2)
    )


def test_run_session_does_not_mutate_global_numpy_rng():
    """Executar ICOQKDProtocol não deve alterar o estado global de np.random."""
    np.random.seed(777)
    state_before = np.random.get_state()

    qkd = ICOQKDProtocol(n_qubits=128, p_detect_honest=0.001, seed=55)
    qkd.run_session(has_eve=True, eve_intercept_prob=0.25, eve_strength=0.4, seed=55)

    state_after = np.random.get_state()
    assert state_before[0] == state_after[0]
    assert np.array_equal(state_before[1], state_after[1])
    assert state_before[2:] == state_after[2:]
