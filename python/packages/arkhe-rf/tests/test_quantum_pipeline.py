"""Testes do caminho paralelo Fase 3 — QKM/VQC (qiskit opcional)."""

import numpy as np
import pytest

from arkhe_rf import QISKIT_OK

if not QISKIT_OK:
    pytest.skip("Qiskit não disponível (extra 'quantum')", allow_module_level=True)

from arkhe_rf.quantum_pipeline import (  # noqa: E402
    QuantumKernel,
    QuantumSVMPipeline,
    VQClassifier,
    compare_quantum_classical,
)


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


def test_qkm_predict_invariant_batch_vs_singleton():
    """Predição em lote e singleton devem ser idênticas com embed_scale_ congelado no fit()."""
    X_tr, y_tr = _labeled_binary(n=24, dim=6, seed=0)
    X_te, _ = _labeled_binary(n=8, dim=6, seed=99)

    q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=0)
    q.fit(X_tr, y_tr)

    assert q.embed_scale_ is not None
    assert q.embed_scale_ > 0.0
    assert q.train_emb_ is not None

    pred_batch = q.predict(X_tr)
    pred_single = np.array([q.predict(X_tr[i : i + 1])[0] for i in range(len(X_tr))])
    assert np.array_equal(pred_batch, pred_single)

    self_kernel = q.kernel_obj.kernel_row(q._embed(X_tr[:1])[0], q.train_emb_[:1])[0]
    assert np.isclose(self_kernel, 1.0, atol=1e-9)

    pred_te_batch = q.predict(X_te)
    pred_te_single = np.array([q.predict(X_te[i : i + 1])[0] for i in range(len(X_te))])
    assert np.array_equal(pred_te_batch, pred_te_single)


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
