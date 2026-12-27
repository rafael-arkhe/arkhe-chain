import os
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from ico_qkd import ICOQKDProtocol


def test_no_eve_no_false_positive():
    """Sem Eve, a taxa de falso positivo deve ser baixa."""
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.001)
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
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.001)
    qkd.calibrate_threshold(alpha=0.01)
    tp_count = 0
    for _ in range(100):
        result = qkd.run_session(has_eve=True, eve_intercept_prob=0.30)
        if result.session_aborted:
            tp_count += 1
    tp_rate = tp_count / 100
    assert tp_rate > 0.80, f"TP rate = {tp_rate}"


def test_detection_probability_monotonic_in_eve_strength():
    """Composição do ruído honesto com perturbação de Eve deve ser monotônica e >= p_detect_honest."""
    qkd = ICOQKDProtocol(n_qubits=500, p_detect_honest=0.05)

    assert qkd._detection_probability(has_eve=False, eve_strength=0.05) == pytest.approx(0.05)

    # Caso crítico onde a fórmula antiga retornava 0.025 < 0.05
    p_small = qkd._detection_probability(has_eve=True, eve_strength=0.05)
    assert p_small >= qkd.p_detect_honest
    assert p_small == pytest.approx(1.0 - (1.0 - 0.05) * (1.0 - 0.5 * 0.05))

    strengths = [0.0, 0.01, 0.05, 0.1, 0.3, 0.5, 1.0]
    probs = [qkd._detection_probability(has_eve=True, eve_strength=s) for s in strengths]

    assert probs[0] == pytest.approx(qkd.p_detect_honest)
    for prev, curr in zip(probs[:-1], probs[1:], strict=True):
        assert curr >= prev
        assert curr >= qkd.p_detect_honest
        assert curr <= 1.0


@pytest.mark.parametrize("bad_strength", [-0.01, 1.01, float("nan")])
def test_detection_probability_rejects_invalid_eve_strength(bad_strength: float):
    """eve_strength fora de [0.0, 1.0] deve falhar fechado com ValueError."""
    qkd = ICOQKDProtocol(n_qubits=100, p_detect_honest=0.05)
    with pytest.raises(ValueError, match="eve_strength"):
        qkd._detection_probability(has_eve=True, eve_strength=bad_strength)


def test_run_session_reproducible_with_seed():
    """Sessões com mesma seed/rng devem ser reproduzíveis e isoladas do RNG global."""
    # Reprodutibilidade via seed no construtor (independente do estado global de np.random)
    np.random.seed(111)
    qkd_a = ICOQKDProtocol(n_qubits=128, p_detect_honest=0.01, seed=42)
    qkd_a.calibrate_threshold(alpha=0.01)
    global_before = np.random.get_state()[1].copy()
    res_a = qkd_a.run_session(has_eve=True, eve_intercept_prob=0.2, eve_strength=0.3)
    global_after = np.random.get_state()[1].copy()
    assert np.array_equal(global_before, global_after), "run_session não deve mutar RNG global"

    np.random.seed(999)
    qkd_b = ICOQKDProtocol(n_qubits=128, p_detect_honest=0.01, seed=42)
    qkd_b.calibrate_threshold(alpha=0.01)
    res_b = qkd_b.run_session(has_eve=True, eve_intercept_prob=0.2, eve_strength=0.3)

    assert res_a == res_b

    # Reprodutibilidade via seed por sessão
    res_s1 = qkd_a.run_session(has_eve=False, seed=2026)
    res_s2 = qkd_b.run_session(has_eve=False, seed=2026)
    assert res_s1 == res_s2
    assert len(res_s1.key) > 0 or res_s1.session_aborted

    # Reprodutibilidade via instância explícita de np.random.Generator
    res_g1 = qkd_a.run_session(has_eve=False, rng=np.random.default_rng(777))
    res_g2 = qkd_b.run_session(has_eve=False, rng=np.random.default_rng(777))
    assert res_g1 == res_g2

    # Falha fechada quando seed e rng são fornecidos simultaneamente
    with pytest.raises(ValueError, match="seed"):
        ICOQKDProtocol(seed=1, rng=np.random.default_rng(1))
    with pytest.raises(ValueError, match="seed"):
        qkd_a.run_session(seed=1, rng=np.random.default_rng(1))
