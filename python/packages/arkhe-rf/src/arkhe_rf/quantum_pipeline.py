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

from collections.abc import Mapping, Sequence
from typing import Any, Literal, TypedDict

import numpy as np

from .elt_contract import split_train_test_indices
from .quantum_envelope import (
    build_quantum_execution_envelope as build_signed_quantum_execution_envelope,
)
from .quantum_envelope import (
    compute_circuit_ir_hash,
    detect_qiskit_sdk_version,
    export_circuit_openqasm3,
)

ExecutionRegime = Literal["ideal_simulator", "noisy_simulator", "qpu_hardware"]
ALLOWED_EXECUTION_REGIMES: tuple[str, ...] = (
    "ideal_simulator",
    "noisy_simulator",
    "qpu_hardware",
)
_ENVELOPE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "execution_regime",
        "backend",
        "sdk_version",
        "seed",
        "shots",
        "noise_model",
        "authority_eligible",
    }
)


class QuantumExecutionEnvelope(TypedDict):
    """Contrato leve e verificável de proveniência para execuções quânticas.

    Não confere autoridade de decisão (`authority_eligible` é fixamente `False`).
    """

    execution_regime: ExecutionRegime
    backend: str
    sdk_version: str
    seed: int | None
    shots: int | None
    noise_model: str
    authority_eligible: Literal[False]


def _qiskit_sdk_version() -> str:
    """Retorna a versão instalada do SDK Qiskit em formato canônico."""
    try:
        import qiskit

        version = getattr(qiskit, "__version__", "")
        if isinstance(version, str) and version.strip():
            return f"qiskit=={version.strip()}"
    except ImportError:
        pass
    return "qiskit==unavailable"


def assert_non_authority_envelope(envelope: Mapping[str, Any]) -> QuantumExecutionEnvelope:
    """Valida de forma fail-closed um `QuantumExecutionEnvelope`.

    Qualquer tentativa de promover `authority_eligible=True`, omitir campos
    obrigatórios ou declarar regime/ruído incoerente falha com `ValueError`.
    """
    if not isinstance(envelope, Mapping):
        raise ValueError("FAIL_CLOSED: QuantumExecutionEnvelope deve ser um mapeamento válido.")

    missing = sorted(_ENVELOPE_REQUIRED_KEYS - set(envelope.keys()))
    if missing:
        raise ValueError(f"FAIL_CLOSED: QuantumExecutionEnvelope incompleto; campos ausentes: {missing}.")

    authority_eligible = envelope["authority_eligible"]
    if authority_eligible is not False:
        raise ValueError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente False; "
            "execução quântica não confere autoridade de decisão."
        )

    execution_regime = envelope["execution_regime"]
    if not isinstance(execution_regime, str) or execution_regime not in ALLOWED_EXECUTION_REGIMES:
        raise ValueError(
            "FAIL_CLOSED: execution_regime inválido: "
            f"{execution_regime!r} (esperado um de {ALLOWED_EXECUTION_REGIMES})."
        )

    backend = envelope["backend"]
    if not isinstance(backend, str) or not backend.strip():
        raise ValueError("FAIL_CLOSED: backend deve ser string não vazia.")

    sdk_version = envelope["sdk_version"]
    if not isinstance(sdk_version, str) or not sdk_version.strip():
        raise ValueError("FAIL_CLOSED: sdk_version deve ser string não vazia.")

    seed = envelope["seed"]
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise ValueError(f"FAIL_CLOSED: seed deve ser int ou None, obtido {seed!r}.")

    shots = envelope["shots"]
    if shots is not None and (isinstance(shots, bool) or not isinstance(shots, int) or shots <= 0):
        raise ValueError(f"FAIL_CLOSED: shots deve ser inteiro positivo ou None, obtido {shots!r}.")

    noise_model = envelope["noise_model"]
    if not isinstance(noise_model, str) or not noise_model.strip():
        raise ValueError("FAIL_CLOSED: noise_model deve ser string não vazia.")

    normalized_noise = noise_model.strip().lower()
    if execution_regime == "ideal_simulator" and normalized_noise != "none":
        raise ValueError(
            "FAIL_CLOSED: execution_regime='ideal_simulator' exige noise_model='none', "
            f"obtido {noise_model!r}."
        )
    if execution_regime == "noisy_simulator" and normalized_noise == "none":
        raise ValueError(
            "FAIL_CLOSED: execution_regime='noisy_simulator' exige descrição explícita "
            "de noise_model (não 'none')."
        )

    validated: QuantumExecutionEnvelope = {
        "execution_regime": execution_regime,  # type: ignore[typeddict-item]
        "backend": backend.strip(),
        "sdk_version": sdk_version.strip(),
        "seed": seed,
        "shots": shots,
        "noise_model": noise_model.strip(),
        "authority_eligible": False,
    }
    return validated


def build_quantum_execution_envelope(
    *,
    execution_regime: ExecutionRegime,
    backend: str,
    sdk_version: str | None = None,
    seed: int | None = None,
    shots: int | None = None,
    noise_model: str = "none",
    authority_eligible: bool = False,
) -> QuantumExecutionEnvelope:
    """Constrói e valida de forma fail-closed um `QuantumExecutionEnvelope`."""
    return assert_non_authority_envelope(
        {
            "execution_regime": execution_regime,
            "backend": backend,
            "sdk_version": sdk_version if sdk_version is not None else _qiskit_sdk_version(),
            "seed": seed,
            "shots": shots,
            "noise_model": noise_model,
            "authority_eligible": authority_eligible,
        }
    )


__all__ = [
    "ALLOWED_EXECUTION_REGIMES",
    "ExecutionRegime",
    "QISKIT_AVAILABLE",
    "QuantumExecutionEnvelope",
    "QuantumKernel",
    "QuantumSVMPipeline",
    "VQClassifier",
    "assert_non_authority_envelope",
    "build_quantum_execution_envelope",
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
        execution_envelope = build_quantum_execution_envelope(
            execution_regime="ideal_simulator",
            backend="qiskit.quantum_info.Statevector",
            seed=self.seed,
            shots=None,
            noise_model="none",
        )
        result: dict[str, Any] = {
            "dataset_regime": dataset_note,
            "n_qubits": self.embed_dim,
            "execution_envelope": execution_envelope,
        }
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
        sdk_version = detect_qiskit_sdk_version()
        qasm3_src = export_circuit_openqasm3(self.kernel_obj.feature_map)
        signed_envelope = build_signed_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_exact",
            sdk_version=sdk_version,
            circuit_ir_format="openqasm3",
            circuit_hash=compute_circuit_ir_hash(qasm3_src),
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
        execution_envelope = build_quantum_execution_envelope(
            execution_regime="ideal_simulator",
            backend="qiskit.quantum_info.Statevector",
            seed=self.seed,
            shots=None,
            noise_model="none",
        )
        result: dict[str, Any] = {
            "dataset_regime": dataset_note,
            "n_qubits": self.n_qubits,
            "reps": self.reps,
            "fitted": bool(self.fitted_),
            "execution_envelope": execution_envelope,
        }
        if self.last_fit_result_ is not None:
            result["fit_loss"] = self.last_fit_result_["fun"]
            result["fit_success"] = self.last_fit_result_["success"]
        if X_test is not None and y_test is not None:
            result["acc_test"] = self.score(X_test, y_test)
        result["disclaimer"] = (
            "Nenhuma alegação de vantagem quântica sem dataset real "
            "(≥10 h RF+ELF). VQC experimental em simulador Statevector ideal "
            "não confere autoridade de execução."
        )
        sdk_version = detect_qiskit_sdk_version()
        template_circuit = self.feature_map.compose(self.ansatz)
        qasm3_src = export_circuit_openqasm3(template_circuit)
        signed_envelope = build_signed_quantum_execution_envelope(
            execution_regime="local_aer_ideal",
            provider="qiskit_statevector_sampler",
            backend_name="statevector_exact",
            sdk_version=sdk_version,
            circuit_ir_format="openqasm3",
            circuit_hash=compute_circuit_ir_hash(qasm3_src),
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
        "execution_envelope": qpipe_report["execution_envelope"],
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
