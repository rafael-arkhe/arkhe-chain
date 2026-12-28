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

from collections.abc import Sequence
from typing import Any

import numpy as np
from sklearn.decomposition import PCA
from sklearn.metrics import accuracy_score
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from .elt_contract import REASON_REJECTED_LEAKAGE, ELTContractError

__all__ = [
    "QISKIT_AVAILABLE",
    "QuantumKernel",
    "QuantumSVMPipeline",
    "VQClassifier",
    "compare_quantum_classical",
]


try:
    from qiskit import QuantumCircuit  # noqa: F401
    from qiskit.circuit.library import real_amplitudes, zz_feature_map
    from qiskit.quantum_info import Statevector

    QISKIT_AVAILABLE = True
except ImportError:  # pragma: no cover
    QISKIT_AVAILABLE = False

_FEATURE_MAX = np.pi / 2.0  # mapeia embeddings para (-π/2, π/2)


def _wrap_transform(emb: np.ndarray, *, scale: float | None = None) -> np.ndarray:
    """Leva coordenadas PCA para a faixa de fase dos feature maps.

    Quando ``scale`` é fornecido (congelado no ``fit()``), aplica escala fixa
    independente do lote de inferência.
    """
    if scale is None:
        mx = float(np.max(np.abs(emb))) + 1e-9
    else:
        mx = float(scale)
        if not np.isfinite(mx) or mx <= 0.0:
            raise ValueError(f"scale deve ser finito e positivo, recebeu {scale!r}")
    return emb * (_FEATURE_MAX / mx)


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
        self.kernel_obj = QuantumKernel(n_qubits=n_qubits, reps=reps, seed=seed)
        self.embed_dim = int(n_qubits)
        self.scaler = StandardScaler()
        self.pca = PCA(n_components=self.embed_dim, random_state=seed)
        self.svc = SVC(kernel="precomputed", C=float(svc_c))
        self.embed_scale_: float | None = None
        self.train_emb_: np.ndarray | None = None

    def _embed(self, X: np.ndarray) -> np.ndarray:
        if self.embed_scale_ is None:
            raise RuntimeError("chame .fit() antes de _embed()")
        z = self.scaler.transform(X)
        p = self.pca.transform(z)
        return _wrap_transform(p, scale=self.embed_scale_)

    def fit(self, X: np.ndarray, y: np.ndarray) -> QuantumSVMPipeline:
        X = np.atleast_2d(np.asarray(X, dtype=float))
        self.scaler.fit(X)
        z_train = self.scaler.transform(X)
        self.pca.fit(z_train)
        p_train = self.pca.transform(z_train)
        self.embed_scale_ = float(np.max(np.abs(p_train))) + 1e-9
        emb = _wrap_transform(p_train, scale=self.embed_scale_)
        self.train_emb_ = emb
        K = self.kernel_obj.kernel(emb)
        self.svc.fit(K, np.asarray(y))
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        if self.train_emb_ is None or self.embed_scale_ is None:
            raise RuntimeError("chame .fit() antes de predict()")
        emb = self._embed(np.atleast_2d(X))
        K_test = np.array([self.kernel_obj.kernel_row(row, self.train_emb_) for row in emb])
        return self.svc.predict(K_test)

    def score(self, X: np.ndarray, y: np.ndarray) -> float:
        return float(accuracy_score(np.asarray(y), self.predict(X)))

    def report(self, X_test=None, y_test=None, dataset_note: str = "sintético") -> dict:
        result = {"dataset_regime": dataset_note, "n_qubits": self.embed_dim}
        if X_test is not None and y_test is not None:
            result["acc_test"] = self.score(X_test, y_test)
        if self.train_emb_ is not None:
            K = self.kernel_obj.kernel(self.train_emb_)
            eig = np.linalg.eigvalsh(K)
            result["kernel_spectrum_min"] = float(eig.min())
            result["kernel_spectrum_max"] = float(eig.max())
        result["disclaimer"] = (
            "Nenhuma alegação de vantagem quântica sem dataset real "
            "(≥10 h RF+ELF). Comparação final exige o mesmo dataset "
            "calibrado para clássico e quântico."
        )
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
        self._rng = np.random.default_rng(seed)
        self.n_qubits = int(n_qubits)
        self.feature_map = zz_feature_map(feature_dimension=self.n_qubits, reps=1)
        self._data_params = list(self.feature_map.parameters)
        self.ansatz = real_amplitudes(self.n_qubits, reps=int(reps))
        self._theta_params = list(self.ansatz.parameters)
        self.theta_ = self._rng.uniform(-np.pi, np.pi, len(self._theta_params))
        self.fitted_ = False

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
        return {"fun": float(res.fun), "success": bool(res.success)}

    def predict(self, X: np.ndarray) -> np.ndarray:
        if not self.fitted_:
            raise RuntimeError("chame .fit() antes de predict()")
        return np.where(self._decision_values(X, self.theta_) > 0.0, 1, 0)

    def score(self, X: np.ndarray, y: np.ndarray) -> float:
        return float(accuracy_score(np.asarray(y), self.predict(X)))


def _validate_split_vector(
    values: np.ndarray | Sequence[Any], expected_len: int, *, field_name: str
) -> np.ndarray:
    """Valida vetor auxiliar de partição (grupos/timestamps) em modo fail-closed."""
    arr = np.asarray(values)
    if arr.ndim != 1 or len(arr) != expected_len:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `{field_name}` deve ser 1D com tamanho {expected_len}; "
            f"recebido shape={arr.shape}."
        )
    if arr.dtype == object and any(item is None for item in arr.tolist()):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `{field_name}` contém valor(es) None.")
    if np.issubdtype(arr.dtype, np.floating) and not np.all(np.isfinite(arr)):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `{field_name}` contém valor(es) NaN/Inf.")
    return arr


def _split_train_test_indices(
    X: np.ndarray,
    y: np.ndarray,
    *,
    test_size: float,
    seed: int,
    groups: np.ndarray | Sequence[Any] | None = None,
    timestamps: np.ndarray | Sequence[Any] | None = None,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Seleciona índices treino/teste com suporte a split por grupo e/ou temporal fail-closed."""
    from sklearn.model_selection import GroupShuffleSplit, train_test_split

    n_samples = len(y)
    if len(X) != n_samples or n_samples < 2:
        raise ELTContractError(f"`X` ({len(X)}) e `y` ({n_samples}) devem ter o mesmo tamanho (>= 2).")

    if groups is None and timestamps is None:
        all_idx = np.arange(n_samples)
        train_idx, test_idx = train_test_split(all_idx, test_size=test_size, random_state=seed, stratify=y)
        return np.asarray(train_idx, dtype=int), np.asarray(test_idx, dtype=int), "stratified_random"

    grp = _validate_split_vector(groups, n_samples, field_name="groups") if groups is not None else None
    ts = (
        _validate_split_vector(timestamps, n_samples, field_name="timestamps")
        if timestamps is not None
        else None
    )

    if ts is not None:
        if isinstance(test_size, float) and 0.0 < test_size < 1.0:
            n_test = max(1, int(round(n_samples * test_size)))
        elif isinstance(test_size, int) and not isinstance(test_size, bool):
            n_test = test_size
        else:
            raise ELTContractError(f"`test_size` inválido para corte temporal: {test_size!r}.")
        if n_test <= 0 or n_test >= n_samples:
            raise ELTContractError(
                f"`test_size` produziu partição temporal degenerada (n_samples={n_samples}, n_test={n_test})."
            )
        order = np.argsort(ts, kind="mergesort")
        n_train = n_samples - n_test
        train_idx = order[:n_train]
        test_idx = order[n_train:]

        if ts[train_idx].max() > ts[test_idx].min():
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: violação temporal detectada no corte determinístico."
            )

        if grp is not None:
            overlap = set(grp[train_idx].tolist()) & set(grp[test_idx].tolist())
            if overlap:
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupo entre treino e teste no corte "
                    f"temporal: {sorted(overlap, key=str)!r}."
                )
            return train_idx, test_idx, "temporal_group"
        return train_idx, test_idx, "temporal"

    assert grp is not None
    if len(np.unique(grp)) < 2:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `groups` precisa de ao menos 2 grupos distintos para split disjunto."
        )
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_idx, test_idx = next(splitter.split(X, y, groups=grp))
    overlap = set(grp[train_idx].tolist()) & set(grp[test_idx].tolist())
    if overlap:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupo detectada entre treino e teste: "
            f"{sorted(overlap, key=str)!r}."
        )
    return np.asarray(train_idx, dtype=int), np.asarray(test_idx, dtype=int), "group"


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
    aleatório por `GroupShuffleSplit` ou corte temporal determinístico
    com verificação fail-closed de disjuntividade.
    Retorna acurácias de hold-out e os parâmetros usados, sem juízo de
    vantagem — o regime dos dados é declarado.
    """
    X = np.atleast_2d(np.asarray(X, float))
    y = np.asarray(y)
    train_idx, test_idx, split_strategy = _split_train_test_indices(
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

    # Baseline clássico no mesmo espaço de features.
    from sklearn.pipeline import make_pipeline

    rbf = make_pipeline(
        StandardScaler(), PCA(n_components=n_qubits, random_state=seed), SVC(kernel="rbf", C=1.0)
    )
    rbf.fit(X_tr, y_tr)
    acc_c = float(accuracy_score(y_te, rbf.predict(X_te)))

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
