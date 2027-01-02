"""Testes do caminho paralelo Fase 3 — QKM/VQC (qiskit opcional)."""

import numpy as np
import pytest

from arkhe_rf import QISKIT_OK
from arkhe_rf.quantum_envelope import (
    QuantumEnvelopeError,
    build_quantum_execution_envelope,
    compute_circuit_ir_hash,
    validate_quantum_execution_envelope,
)
from arkhe_rf.quantum_pipeline import (
    QuantumKernel,
    QuantumSVMPipeline,
    VQClassifier,
    _wrap_transform,
    compare_quantum_classical,
)

pytestmark = [
    pytest.mark.quantum,
    pytest.mark.skipif(not QISKIT_OK, reason="Qiskit não disponível (extra 'quantum')"),
]


def _labeled_binary(n=240, dim=8, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.standard_normal((n, dim))
    y = (X[:, 0] + 0.8 * X[:, 1] > 0).astype(int)
    return X, y


def test_kernel_symmetric_and_psd():
    X, _ = _labeled_binary(n=12, dim=4)
    k = QuantumKernel(n_qubits=4, reps=1, seed=1)
    K = k.kernel(X)
    assert K.shape == (12, 12)
    assert np.allclose(K, K.T)
    assert np.allclose(K, K.T.conj())
    diag = np.diag(K)
    assert np.all(diag > 1.0 - 1e-9)
    assert np.allclose(diag, 1.0, atol=1e-9)
    # Fidelidade |<φ|φ>|² = 1 no estado puro.
    assert np.all(np.abs(np.diag(K) - 1.0) < 1e-8)


def test_kernel_rejects_wrong_dimension():
    k = QuantumKernel(n_qubits=4, seed=1)
    with pytest.raises(ValueError):
        k._state(np.zeros(3))


def test_qkm_fit_predict_and_report():
    X, y = _labeled_binary(n=120)
    q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=2)
    q.fit(X, y)
    assert q.train_emb_ is not None
    assert q.train_emb_.shape == (120, 4)
    acc = q.score(X, y)
    assert 0.5 <= acc <= 1.0
    rep = q.report()
    assert rep["n_qubits"] == 4
    assert "disclaimer" in rep
    assert rep["kernel_spectrum_min"] > 0.0  # Gram PSD (numérico)


def test_qkm_requires_fit_for_predict():
    q = QuantumSVMPipeline(n_qubits=4, seed=3)
    X, _ = _labeled_binary(n=8)
    with pytest.raises(RuntimeError):
        q.predict(X)


def test_vqc_fit_predict():
    X, y = _labeled_binary(n=48, dim=4)
    v = VQClassifier(n_qubits=3, reps=1, seed=4)
    res = v.fit(X, y, maxiter=60)
    assert "fun" in res and "success" in res
    assert v.fitted_
    pred = v.predict(X)
    assert pred.shape == (48,)
    assert set(np.unique(pred)).issubset({0, 1})
    assert v.score(X, y) >= 0.5


def test_vqc_requires_fit_for_predict():
    v = VQClassifier(n_qubits=3, seed=5)
    X, _ = _labeled_binary(n=4, dim=3)
    with pytest.raises(RuntimeError):
        v.predict(X)


def test_compare_honest_declares_regime():
    X, y = _labeled_binary(n=240)
    rep = compare_quantum_classical(X, y, n_qubits=4, seed=6)
    assert {"acc_quantum_qkm", "acc_classical_rbf", "delta"} <= set(rep)
    assert rep["dataset_regime"].startswith("sintético")
    assert "NÃO constitui" in rep["conclusion"]
    assert 0.0 <= rep["acc_quantum_qkm"] <= 1.0
    assert 0.0 <= rep["acc_classical_rbf"] <= 1.0
    assert rep["n_qubits"] == 4


def test_compare_accepts_rf_elf_shape():
    # Mesmo formato de entrada das Fases 1–2 (68+20 = 88 features).
    rng = np.random.default_rng(9)
    X = rng.standard_normal((120, 88))
    y = (X[:, 0] + X[:, 87] > 0).astype(int)
    rep = compare_quantum_classical(X, y, n_qubits=4, seed=9)
    assert rep["n_qubits"] == 4


def test_qkm_batch_vs_singleton_invariance_and_self_kernel():
    """Garante invariância lote-vs-singleton em predict() e K(x, x) == 1.0."""
    X_all, y_all = _labeled_binary(n=32, dim=6, seed=0)
    X_tr, y_tr = X_all[:24], y_all[:24]
    X_te = X_all[24:]

    q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=0)
    q.fit(X_tr, y_tr)
    assert q.train_emb_ is not None

    pred_tr_batch = q.predict(X_tr)
    pred_tr_single = np.array([q.predict(X_tr[i : i + 1])[0] for i in range(len(X_tr))])
    assert np.array_equal(pred_tr_batch, pred_tr_single)

    pred_te_batch = q.predict(X_te)
    pred_te_single = np.array([q.predict(X_te[i : i + 1])[0] for i in range(len(X_te))])
    assert np.array_equal(pred_te_batch, pred_te_single)

    # K(x_i, x_i) deve permanecer 1.0 mesmo quando x_i é embutido como singleton.
    for i in range(len(X_tr)):
        emb_single = q._embed(X_tr[i : i + 1])[0]
        assert np.allclose(emb_single, q.train_emb_[i], atol=1e-12)
        k_self = q.kernel_obj.kernel_row(emb_single, q.train_emb_)[i]
        assert k_self == pytest.approx(1.0, abs=1e-9)


def test_wrap_transform_strict_bounds_with_outliers():
    """Garante imagem estritamente em (-π/2, π/2) mesmo sob outliers 1e6 e sem dependência de lote."""
    outliers = np.array(
        [
            [0.0, 1.0, -1.0, 2.5],
            [1e6, -1e6, 1e6, -1e6],
            [-1e6, 0.25, -0.25, 1e6],
        ],
        dtype=float,
    )
    wrapped_batch = _wrap_transform(outliers)
    assert np.all(np.isfinite(wrapped_batch))
    assert np.all(wrapped_batch > -np.pi / 2.0)
    assert np.all(wrapped_batch < np.pi / 2.0)

    for i in range(len(outliers)):
        wrapped_single = _wrap_transform(outliers[i : i + 1])[0]
        assert np.allclose(wrapped_batch[i], wrapped_single, atol=1e-12)

    X_tr, y_tr = _labeled_binary(n=24, dim=6, seed=11)
    q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=11)
    q.fit(X_tr, y_tr)
    X_out = np.array([[1e6, -1e6, 1e6, -1e6, 1e6, -1e6]], dtype=float)
    emb_out = q._embed(X_out)
    assert np.all(np.isfinite(emb_out))
    assert np.all(emb_out > -np.pi / 2.0)
    assert np.all(emb_out < np.pi / 2.0)


def test_quantum_classes_preserve_global_numpy_rng_state():
    """Garante que QuantumKernel, QuantumSVMPipeline e VQClassifier não mutam np.random global."""
    np.random.seed(12345)
    expected = np.random.random(5)

    np.random.seed(12345)
    QuantumKernel(n_qubits=4, reps=1, seed=99)
    QuantumSVMPipeline(n_qubits=4, reps=1, seed=99)
    v1 = VQClassifier(n_qubits=3, reps=1, seed=99)
    observed = np.random.random(5)

    assert np.array_equal(observed, expected)

    # Determinismo local preservado via default_rng(seed).
    v2 = VQClassifier(n_qubits=3, reps=1, seed=99)
    assert np.array_equal(v1.theta_, v2.theta_)


def test_quantum_classes_do_not_mutate_global_numpy_rng():
    """Instanciar classes quânticas não pode mutar o estado global legado do NumPy RNG."""
    np.random.seed(12345)
    state_before = np.random.get_state()

    QuantumKernel(n_qubits=4, reps=1, seed=0)
    QuantumSVMPipeline(n_qubits=4, reps=1, seed=0)
    v1 = VQClassifier(n_qubits=3, reps=1, seed=42)
    v2 = VQClassifier(n_qubits=3, reps=1, seed=42)

    state_after = np.random.get_state()
    assert state_before[0] == state_after[0]
    assert np.array_equal(state_before[1], state_after[1])
    assert state_before[2:] == state_after[2:]
    assert np.array_equal(v1.theta_, v2.theta_)


def test_assert_non_authority_envelope_contract_fail_closed():
    """Contrato fail-closed bloqueia authority_eligible=True, regimes inválidos e ruído incoerente."""
    circuit_hash = compute_circuit_ir_hash("OPENQASM 3.0; qubit[1] q; h q[0];")
    valid = build_quantum_execution_envelope(
        execution_regime="local_aer_ideal",
        provider="qiskit_statevector_sampler",
        backend_name="statevector_exact",
        sdk_version="qiskit==2.0.0",
        circuit_ir_format="openqasm3",
        circuit_hash=circuit_hash,
        seed=7,
        shots=1,
        calibration_timestamp=None,
        noise_model_applied=False,
    )
    assert valid["authority_eligible"] is False
    assert valid["execution_regime"] == "local_aer_ideal"
    assert valid["sdk_version"].startswith("qiskit==")

    # Promover authority_eligible=True deve falhar com QuantumEnvelopeError.
    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        validate_quantum_execution_envelope({**valid, "authority_eligible": True})
    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        build_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_exact",
            sdk_version="qiskit==2.0.0",
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=7,
            shots=1,
            authority_eligible=True,
        )

    # Regime desconhecido ou ausente falha de forma fechada.
    with pytest.raises(QuantumEnvelopeError, match="execution_regime"):
        validate_quantum_execution_envelope({**valid, "execution_regime": "magic_qpu"})

    # Ideal não pode declarar noise_model_applied=True; noisy não pode declarar False.
    with pytest.raises(QuantumEnvelopeError, match="noise_model_applied"):
        validate_quantum_execution_envelope({**valid, "noise_model_applied": True})
    with pytest.raises(QuantumEnvelopeError, match="noise_model_applied"):
        validate_quantum_execution_envelope(
            {
                **valid,
                "execution_regime": "local_aer_noisy",
                "provider": "qiskit_aer_simulator",
                "noise_model_applied": False,
            }
        )

    # Campos obrigatórios ausentes ou shots inválidos falham.
    incomplete = dict(valid)
    incomplete.pop("sdk_version")
    with pytest.raises(QuantumEnvelopeError, match="ausentes"):
        validate_quantum_execution_envelope(incomplete)
    with pytest.raises(QuantumEnvelopeError, match="shots"):
        validate_quantum_execution_envelope({**valid, "shots": 0})


def test_quantum_reports_expose_regime_and_deny_execution_authority():
    """Teste consumidor: QuantumSVMPipeline.report() e VQClassifier.report() expõem envelope canônico."""
    X, y = _labeled_binary(n=36, dim=4, seed=17)

    q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=17)
    q.fit(X, y)
    q_rep = q.report(X, y)
    assert "execution_envelope" not in q_rep
    assert "quantum_execution_envelope" in q_rep
    q_env = validate_quantum_execution_envelope(q_rep["quantum_execution_envelope"])
    assert q_env["execution_regime"] == "local_aer_ideal"
    assert q_env["backend_name"] == "statevector_exact"
    assert q_env["sdk_version"].startswith("qiskit==")
    assert q_env["seed"] == 17
    assert q_env["shots"] == 1
    assert q_env["noise_model_applied"] is False
    assert q_env["authority_eligible"] is False

    v = VQClassifier(n_qubits=3, reps=1, seed=19)
    v.fit(X[:, :3], y, maxiter=20)
    v_rep = v.report(X[:, :3], y)
    assert "execution_envelope" not in v_rep
    assert "quantum_execution_envelope" in v_rep
    v_env = validate_quantum_execution_envelope(v_rep["quantum_execution_envelope"])
    assert v_env["execution_regime"] == "local_aer_ideal"
    assert v_env["backend_name"] == "statevector_exact"
    assert v_env["sdk_version"].startswith("qiskit==")
    assert v_env["seed"] == 19
    assert v_env["shots"] == 1
    assert v_env["noise_model_applied"] is False
    assert v_env["authority_eligible"] is False
    assert v_rep["fitted"] is True
    assert "acc_test" in v_rep

    # Qualquer tentativa de elevar authority_eligible nos relatórios falha com QuantumEnvelopeError.
    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        validate_quantum_execution_envelope({**q_env, "authority_eligible": True})
    with pytest.raises(QuantumEnvelopeError, match="authority_eligible"):
        validate_quantum_execution_envelope({**v_env, "authority_eligible": True})
