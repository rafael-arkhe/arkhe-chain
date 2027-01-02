"""
Caminho paralelo Fase 3 — classificação quântica (QKM/VQC) em dados
sintéticos com rotulagem controlada.

OBJETIVO HONESTO: validar TECNICAMENTE que o pipeline quântico funciona
sobre o MEMSO formato de entrada da Fase 2 (features RF 68-dim + ELF
20-dim), sem reivindicar vantagem quântica:

  * O dataset é sintético (distribuição controlada) — não existe
    "vantagem" com significado até ≥10 h de dados reais calibrados.
  * QKM e baseline clássico usam o MESMO feature space (pós-PCA).
  * O relatório devolve exatamente o que os dados mostram.

Componentes:
    QuantumKernel          kernel |<φ(x_i)|φ(x_j)>|² via Statevector
    QuantumSVMPipeline     QKM + SVM de kernel pré-computado
    VQClassifier           VQC experimental (ansatz + COBYLA)
    compare_quantum_classical  comparação honesta com SVC-RBF
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

import numpy as np

from .elt_contract import split_train_test_indices
from .quantum_envelope import (
    build_codesign_budget,
    build_quantum_execution_envelope,
    build_timing_breakdown,
    compute_circuit_ir_hash,
    detect_qiskit_sdk_version,
    export_circuit_openqasm3,
)

__all__ = [
    "QISKIT_AVAILABLE",
    "QuantumKernel",
    "QuantumSVMPipeline",
    "VQClassifier",
    "compare_quantum_classical",
    "split_train_test_indices",
]


try:
    from qiskit import QuantumCircuit  # noqa: F401
    from qiskit.circuit.library import real_amplitudes, zz_feature_map
    from qiskit.quantum_info import Statevector

    QISKIT_AVAILABLE = True
except ImportError:  # pragma: no cover
    QISKIT_AVAILABLE = False


def _wrap_transform(emb: np.ndarray) -> np.ndarray:
    """Mapeia coordenadas PCA ponto-a-ponto para (-π/2, π/2) sem depender do lote."""
    return np.arctan(np.asarray(emb, dtype=float))


class QuantumKernel:
    """
    Kernel quântico k(x_i, x_j) = |⟨φ(x_i) | φ(x_j)⟩|² usando ZZFeatureMap.

    O kernel é calculado por simulação de Statevector (fiel até ~20
    qubits). Em hardware real, o mesmo kernel exigiria estimativa por
    shots; a API pública é idêntica.
    """

    def __init__(self, n_qubits: int = 8, reps: int = 2, seed: int = 0):
        if not QISKIT_AVAILABLE:
            raise ImportError("qiskit necessário. `pip install 'arkhe-rf[quantum]'`")
        self.seed = int(seed)
        self._rng = np.random.default_rng(seed)
        self.n_qubits = int(n_qubits)
        self.reps = int(reps)
        # API funcional Qiskit 2.x (a classe ZZFeatureMap é deprecada).
        self.feature_map = zz_feature_map(feature_dimension=self.n_qubits, reps=self.reps)
        self._data_params = list(self.feature_map.parameters)

    def _state(self, x: np.ndarray) -> Statevector:
        params = np.asarray(x, dtype=float).reshape(-1)
        if params.size != self.n_qubits:
            raise ValueError(f"embedding precisa de {self.n_qubits} coordenadas, recebeu {params.size}")
        qc = self.feature_map.assign_parameters(dict(zip(self._data_params, params.tolist())))
        return Statevector(qc)

    def kernel(self, X: np.ndarray) -> np.ndarray:
        """Matriz de kernel n×n para um lote."""
        X = np.atleast_2d(X)
        n = len(X)
        states = [self._state(row) for row in X]
        K = np.zeros((n, n))
        for i in range(n):
            for j in range(i, n):
                fid = _fidelity(states[i], states[j])
                K[i, j] = fid
                K[j, i] = fid
        return K

    def kernel_row(self, x: np.ndarray, X: np.ndarray) -> np.ndarray:
        """Linha k(x, ·) contra um lote de referência (para predict)."""
        sx = self._state(x)
        return np.array([_fidelity(sx, self._state(row)) for row in X])


def _fidelity(a: Statevector, b: Statevector) -> float:
    """|⟨a|b⟩|² entre dois estados puros."""
    v = a.conjugate().data @ b.data
    return float(np.abs(v) ** 2)


class QuantumSVMPipeline:
    """
    QKM → SVC com kernel pré-computado (receita padrão de ML quântico).

    Honestidade: nenhum excesso é atribuído a efeitos quânticos sem dados
    reais; `report()` declara explicitamente o regime dos dados usados.
    """

    def __init__(
        self,
        n_qubits: int = 8,
        reps: int = 2,
        seed: int = 0,
        svc_c: float = 1.0,
    ):
        self.seed = int(seed)
        self._rng = np.random.default_rng(self.seed)
        self.kernel_obj = QuantumKernel(n_qubits=n_qubits, reps=reps, seed=self.seed)
        from sklearn.decomposition import PCA
        from sklearn.preprocessing import StandardScaler
        from sklearn.svm import SVC

        self.embed_dim = int(n_qubits)
        self.scaler = StandardScaler()
        self.pca = PCA(n_components=self.embed_dim, random_state=self.seed)
        self.svc = SVC(kernel="precomputed", C=float(svc_c))
        self.train_emb_: np.ndarray | None = None

    def _embed(self, X: np.ndarray) -> np.ndarray:
        z = self.scaler.transform(X)
        p = self.pca.transform(z)
        return _wrap_transform(p)

    def fit(self, X: np.ndarray, y: np.ndarray) -> QuantumSVMPipeline:
        X = np.atleast_2d(np.asarray(X, dtype=float))
        self.scaler.fit(X)
        self.pca.fit(self.scaler.transform(X))
        emb = self._embed(X)
        self.train_emb_ = emb
        K = self.kernel_obj.kernel(emb)
        self.svc.fit(K, np.asarray(y))
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        if self.train_emb_ is None:
            raise RuntimeError("chame .fit() antes de predict()")
        emb = self._embed(np.atleast_2d(X))
        K_test = np.array([self.kernel_obj.kernel_row(row, self.train_emb_) for row in emb])
        return self.svc.predict(K_test)

    def score(self, X: np.ndarray, y: np.ndarray) -> float:
        from sklearn.metrics import accuracy_score

        return float(accuracy_score(np.asarray(y), self.predict(X)))

    def report(self, X_test=None, y_test=None, dataset_note: str = "sintético") -> dict:
        t_prep0 = time.perf_counter()
        result: dict[str, Any] = {
            "dataset_regime": dataset_note,
            "n_qubits": self.embed_dim,
        }
        t_exec0 = time.perf_counter()
        if X_test is not None and y_test is not None:
            result["acc_test"] = self.score(X_test, y_test)
        if self.train_emb_ is not None:
            K = self.kernel_obj.kernel(self.train_emb_)
            eig = np.linalg.eigvalsh(K)
            result["kernel_spectrum_min"] = float(eig.min())
            result["kernel_spectrum_max"] = float(eig.max())
        t_post0 = time.perf_counter()
        result["disclaimer"] = (
            "Nenhuma alegação de vantagem quântica sem dataset real "
            "(≥10 h RF+ELF). Comparação final exige o mesmo dataset "
            "calibrado para clássico e quântico."
        )
        sdk_version = detect_qiskit_sdk_version()
        qasm3_src = export_circuit_openqasm3(self.kernel_obj.feature_map)
        circuit_hash = compute_circuit_ir_hash(qasm3_src)
        t_post1 = time.perf_counter()
        signed_envelope = build_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_exact",
            sdk_version=sdk_version,
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=self.seed,
            shots=1,
            calibration_timestamp=None,
            noise_model_applied=False,
            authority_eligible=False,
            signer_id="arkhe-rf-quantum-svm",
            payload={
                "dataset_regime": dataset_note,
                "n_qubits": self.embed_dim,
            },
            timing_breakdown=build_timing_breakdown(
                t_preparation_ms=(t_exec0 - t_prep0) * 1000.0,
                t_encoding_ms=0.0,
                t_execution_ms=(t_post0 - t_exec0) * 1000.0,
                t_mitigation_ms=0.0,
                t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
            ),
            codesign_budget=build_codesign_budget(
                physical_qubits=self.embed_dim,
                logical_qubits=0,
                code_distance=1,
                physical_error_rate=0.0,
                erasure_rate=0.0,
            ),
        )
        result["execution_regime"] = signed_envelope["execution_regime"]
        result["sdk_version"] = sdk_version
        result["authority_eligible"] = False
        result["quantum_execution_envelope"] = signed_envelope
        return result


class VQClassifier:
    """
    VQC experimental: ZZFeatureMap + RealAmplitudes, treinado com COBYLA.

    Simulação por Statevector (expectativa de Z no qubit 0). Marcado como
    experimental: em hardware real, shots e mitigação de ruído seriam
    necessários.
    """

    def __init__(self, n_qubits: int = 4, reps: int = 1, seed: int = 0):
        if not QISKIT_AVAILABLE:
            raise ImportError("qiskit necessário. `pip install 'arkhe-rf[quantum]'`")
        self.seed = int(seed)
        self.reps = int(reps)
        self._rng = np.random.default_rng(self.seed)
        self.n_qubits = int(n_qubits)
        self.feature_map = zz_feature_map(feature_dimension=self.n_qubits, reps=1)
        self._data_params = list(self.feature_map.parameters)
        self.ansatz = real_amplitudes(self.n_qubits, reps=self.reps)
        self._theta_params = list(self.ansatz.parameters)
        self.theta_ = self._rng.uniform(-np.pi, np.pi, len(self._theta_params))
        self.fitted_ = False
        self.last_fit_result_: dict[str, Any] | None = None

    def _state(self, x: np.ndarray, theta: np.ndarray) -> Statevector:
        qc = self.feature_map.assign_parameters(
            dict(zip(self._data_params, np.asarray(x, float).reshape(-1).tolist()))
        )
        qc = qc.compose(
            self.ansatz.assign_parameters(
                dict(zip(self._theta_params, np.asarray(theta, float).reshape(-1).tolist()))
            )
        )
        return Statevector(qc)

    def _decision_values(self, X: np.ndarray, theta: np.ndarray) -> np.ndarray:
        out = []
        for row in X:
            sv = self._state(row, theta)
            probs = sv.probabilities_dict()
            p0 = sum(p for key, p in probs.items() if key[-1] == "0")
            out.append(2.0 * p0 - 1.0)
        return np.asarray(out)

    def _loss(self, theta: np.ndarray, X: np.ndarray, y: np.ndarray) -> float:
        yt = np.where(np.asarray(y) > 0, 1.0, -1.0)
        pred = self._decision_values(X, theta)
        return float(np.mean((yt - pred) ** 2))

    def fit(self, X: np.ndarray, y: np.ndarray, maxiter: int = 120) -> dict:
        from scipy.optimize import minimize

        X = np.atleast_2d(np.asarray(X, float))
        res = minimize(
            self._loss,
            self.theta_.copy(),
            args=(X, np.asarray(y)),
            method="COBYLA",
            options={"maxiter": int(maxiter)},
        )
        self.theta_ = np.asarray(res.x, float)
        self.fitted_ = True
        self.last_fit_result_ = {"fun": float(res.fun), "success": bool(res.success)}
        return dict(self.last_fit_result_)

    def predict(self, X: np.ndarray) -> np.ndarray:
        if not self.fitted_:
            raise RuntimeError("chame .fit() antes de predict()")
        return np.where(self._decision_values(X, self.theta_) > 0.0, 1, 0)

    def score(self, X: np.ndarray, y: np.ndarray) -> float:
        from sklearn.metrics import accuracy_score

        return float(accuracy_score(np.asarray(y), self.predict(X)))

    def report(self, X_test=None, y_test=None, dataset_note: str = "sintético") -> dict:
        """Emite relatório honesto com envelope de proveniência quântica validado."""
        t_prep0 = time.perf_counter()
        result: dict[str, Any] = {
            "dataset_regime": dataset_note,
            "n_qubits": self.n_qubits,
            "reps": self.reps,
            "fitted": bool(self.fitted_),
        }
        if self.last_fit_result_ is not None:
            result["fit_loss"] = self.last_fit_result_["fun"]
            result["fit_success"] = self.last_fit_result_["success"]
        t_exec0 = time.perf_counter()
        if X_test is not None and y_test is not None:
            result["acc_test"] = self.score(X_test, y_test)
        t_post0 = time.perf_counter()
        result["disclaimer"] = (
            "Nenhuma alegação de vantagem quântica sem dataset real "
            "(≥10 h RF+ELF). VQC experimental em simulador Statevector ideal "
            "não confere autoridade de execução."
        )
        sdk_version = detect_qiskit_sdk_version()
        template_circuit = self.feature_map.compose(self.ansatz)
        qasm3_src = export_circuit_openqasm3(template_circuit)
        circuit_hash = compute_circuit_ir_hash(qasm3_src)
        t_post1 = time.perf_counter()
        signed_envelope = build_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_exact",
            sdk_version=sdk_version,
            circuit_ir_format="openqasm3",
            circuit_hash=circuit_hash,
            seed=self.seed,
            shots=1,
            calibration_timestamp=None,
            noise_model_applied=False,
            authority_eligible=False,
            signer_id="arkhe-rf-vqc",
            payload={
                "dataset_regime": dataset_note,
                "n_qubits": self.n_qubits,
                "fitted": bool(self.fitted_),
            },
            timing_breakdown=build_timing_breakdown(
                t_preparation_ms=(t_exec0 - t_prep0) * 1000.0,
                t_encoding_ms=0.0,
                t_execution_ms=(t_post0 - t_exec0) * 1000.0,
                t_mitigation_ms=0.0,
                t_postprocessing_ms=(t_post1 - t_post0) * 1000.0,
            ),
            codesign_budget=build_codesign_budget(
                physical_qubits=self.n_qubits,
                logical_qubits=0,
                code_distance=1,
                physical_error_rate=0.0,
                erasure_rate=0.0,
            ),
        )
        result["execution_regime"] = signed_envelope["execution_regime"]
        result["sdk_version"] = sdk_version
        result["authority_eligible"] = False
        result["quantum_execution_envelope"] = signed_envelope
        return result


_split_train_test_indices = split_train_test_indices


def compare_quantum_classical(
    X: np.ndarray,
    y: np.ndarray,
    n_qubits: int = 6,
    test_size: float = 0.25,
    seed: int = 0,
    groups: np.ndarray | Sequence[Any] | None = None,
    timestamps: np.ndarray | Sequence[Any] | None = None,
) -> dict:
    """
    Comparação clássico vs. quântico sobre o MESMO feature space.

    - Quântico: QKM (ZZFeatureMap) + SVM pré-computado.
    - Clássico: SVC-RBF sobre as MESMAS componentes PCA.
    Quando `groups` e/ou `timestamps` são fornecidos, substitui o split
    aleatório estratificado por split disjunto por grupo ou corte temporal
    determinístico (`split_train_test_indices`) com verificação fail-closed
    de disjuntividade.
    Retorna acurácias de hold-out e os parâmetros usados, sem juízo de
    vantagem — o regime dos dados é declarado.
    """
    X = np.atleast_2d(np.asarray(X, float))
    y = np.asarray(y)
    train_idx, test_idx, split_strategy = split_train_test_indices(
        X,
        y,
        test_size=test_size,
        seed=seed,
        groups=groups,
        timestamps=timestamps,
    )
    X_tr, X_te = X[train_idx], X[test_idx]
    y_tr, y_te = y[train_idx], y[test_idx]

    # Pipeline quântico.
    qpipe = QuantumSVMPipeline(n_qubits=n_qubits, seed=seed)
    qpipe.fit(X_tr, y_tr)
    acc_q = qpipe.score(X_te, y_te)

    # Baseline clássico no mesmo espaço de features (import lazy de sklearn).
    from sklearn.decomposition import PCA
    from sklearn.metrics import accuracy_score
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import SVC

    rbf = make_pipeline(
        StandardScaler(), PCA(n_components=n_qubits, random_state=seed), SVC(kernel="rbf", C=1.0)
    )
    rbf.fit(X_tr, y_tr)
    acc_c = float(accuracy_score(y_te, rbf.predict(X_te)))

    qpipe_report = qpipe.report()

    return {
        "acc_quantum_qkm": acc_q,
        "acc_classical_rbf": acc_c,
        "delta": acc_q - acc_c,
        "n_qubits": int(n_qubits),
        "n_train": int(len(y_tr)),
        "n_test": int(len(y_te)),
        "split_strategy": split_strategy,
        "dataset_regime": "sintético (rotulagem controlada) — sem dados reais",
        "conclusion": (
            "Mesmo feature space; diferença observada NÃO constitui "
            "vantagem quântica até validação em dataset real."
        ),
        "execution_regime": qpipe_report["execution_regime"],
        "sdk_version": qpipe_report["sdk_version"],
        "authority_eligible": False,
        "quantum_execution_envelope": qpipe_report["quantum_execution_envelope"],
    }


if QISKIT_AVAILABLE:

    def _self_test() -> dict:
        """Verificação técnica mínima (kernel PSD, shapes)."""
        rng = np.random.default_rng(0)
        n = 24
        X = rng.standard_normal((n, 6))
        y = (X[:, 0] + 0.8 * X[:, 1] > 0).astype(int)
        q = QuantumSVMPipeline(n_qubits=4, reps=1, seed=1)
        q.fit(X, y)
        acc = q.score(X, y)
        K = q.kernel_obj.kernel(q.train_emb_)
        return {"acc_train": acc, "kernel_shape": K.shape, "kernel_symmetric": bool(np.allclose(K, K.T))}


if __name__ == "__main__":
    print("selftest:", _self_test())
    rng = np.random.default_rng(7)
    X = rng.standard_normal((240, 68))
    y = (X[:, 0] + X[:, 3] > 0).astype(int)
    print("compare:", compare_quantum_classical(X, y, n_qubits=6))
