"""Adaptador Python fino para o MetacognitiveGate canônico em Rust (PyO3).

Toda a lógica de decisão das invariantes MG-1 a MG-7, hash SHA-256 canônico
de pesos/provas e ledger append-only reside exclusivamente no crate Rust
`arkhe-metacognition`, exposto via extensão PyO3 `arkhe_metacognition_py`.

Este módulo valida tipos específicos de Python (`bool`, `np.ndarray`, objetos
malformados), faz marshaling determinístico para o núcleo Rust e preserva a
interface pública Python com proteção contra mutação de atributos (MG-6).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import json
import math
from typing import Any

import numpy as np

import arkhe_metacognition_py as _rust_gate
from arkhe_metacognition_py import (
    DEFAULT_ALLOWED_SCOPES,
    FORBIDDEN_AUTHORITY_TOKENS,
    GateDecision,
    GatePolicy,
    LedgerEntry,
    REJECTED_AUTHORITY_VIOLATION,
)

__all__ = [
    "DEFAULT_ALLOWED_SCOPES",
    "FORBIDDEN_AUTHORITY_TOKENS",
    "GateDecision",
    "GatePolicy",
    "LedgerEntry",
    "MetacognitiveGate",
    "REJECTED_AUTHORITY_VIOLATION",
    "SelfImprovementProposal",
    "compute_weights_hash",
]


def _is_python_real_scalar(value: Any) -> bool:
    """Aceita int/float/escalares NumPy reais, rejeitando bool/np.bool_."""
    if isinstance(value, (bool, np.bool_)):
        return False
    return isinstance(value, (int, float, np.integer, np.floating))


def _canonicalize_for_error_snapshot(value: Any) -> Any:
    """Serializa qualquer objeto Python malformado em JSON seguro sem NaN/Inf."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, (float, np.floating)):
        fval = float(value)
        if math.isnan(fval):
            return {"__float__": "NaN"}
        if math.isinf(fval):
            return {"__float__": "Infinity" if fval > 0 else "-Infinity"}
        return 0.0 if fval == 0.0 else fval
    if isinstance(value, np.ndarray):
        return {
            "__ndarray__": {
                "shape": list(value.shape),
                "data": [_canonicalize_for_error_snapshot(item) for item in value.reshape(-1).tolist()],
            }
        }
    if isinstance(value, Mapping):
        return {
            str(key): _canonicalize_for_error_snapshot(val)
            for key, val in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize_for_error_snapshot(item) for item in value]
    try:
        return {"__repr__": f"{type(value).__qualname__}:{repr(value)}"}
    except Exception:
        return {"__type__": type(value).__qualname__}


def _marshal_array(raw: Any) -> tuple[list[int], list[float]]:
    """Converte array-like Python/NumPy em (shape, flat_f64), rejeitando bool e não numéricos."""
    if raw is None or isinstance(raw, (str, bytes, bool, np.bool_)):
        raise ValueError("peso inválido: tipo escalar ou textual não suportado")
    arr = np.asarray(raw)
    if arr.dtype == np.bool_:
        raise ValueError("peso inválido: valores booleanos não são permitidos")
    if arr.dtype == object:
        flat_items = arr.reshape(-1).tolist()
        for item in flat_items:
            if not _is_python_real_scalar(item):
                raise ValueError("peso inválido: elemento não numérico ou booleano")
        arr = np.asarray(flat_items, dtype=np.float64).reshape(arr.shape)
    elif not np.issubdtype(arr.dtype, np.number) or np.issubdtype(arr.dtype, np.complexfloating):
        raise ValueError("peso inválido: dtype não real")
    else:
        arr = arr.astype(np.float64, copy=False)
    return list(arr.shape), [float(x) for x in arr.reshape(-1).tolist()]


def _marshal_weights(weights: Any) -> Any:
    """Converte array ou dicionário de arrays para o formato esperado pelo binding PyO3."""
    if isinstance(weights, Mapping):
        marshaled: dict[str, tuple[list[int], list[float]]] = {}
        for key, value in weights.items():
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            marshaled[key] = _marshal_array(value)
        return marshaled
    return _marshal_array(weights)


def compute_weights_hash(weights: Any) -> str:
    """Calcula o SHA-256 canônico (64 dígitos hex) delegando ao núcleo Rust."""
    return _rust_gate.compute_weights_hash(_marshal_weights(weights))


class SelfImprovementProposal:
    """Proposta de alteração de pesos ou hiperparâmetros avaliada pelo gate."""

    def __init__(
        self,
        proposal_id: str,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        weights_before: Any = None,
        weights_after: Any = None,
        model_hash_before: str | None = None,
        target_scope: str | None = None,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate
        self.weights_before = weights_before
        self.weights_after = weights_after
        self.model_hash_before = model_hash_before
        self.target_scope = target_scope


class MetacognitiveGate:
    """Adaptador Python fino sobre o `MetacognitiveGate` canônico em Rust."""

    def __init__(
        self,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
        *,
        max_cumulative_delta_norm: float = 10.0,
        allowed_scopes: Iterable[str] | None = None,
        delta_tolerance: float = 1e-6,
        initial_weights: Any = None,
        initial_model_hash: str | None = None,
    ):
        if allowed_scopes is not None:
            if isinstance(allowed_scopes, (str, bytes)) or not isinstance(allowed_scopes, Iterable):
                raise ValueError("allowed_scopes deve ser uma coleção de strings")
            scopes_arg: tuple[str, ...] | None = tuple(allowed_scopes)
        else:
            scopes_arg = None

        marshaled_initial = (
            _marshal_weights(initial_weights) if initial_weights is not None else None
        )
        inner = _rust_gate.MetacognitiveGate(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=scopes_arg,
            delta_tolerance=delta_tolerance,
            initial_weights=marshaled_initial,
            initial_model_hash=initial_model_hash,
        )
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_initialized", True)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_initialized", False):
            raise AttributeError(
                f"Atributo '{name}' de MetacognitiveGate é imutável após inicialização (MG-6)"
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise AttributeError(
            f"Atributo '{name}' de MetacognitiveGate não pode ser removido (MG-6)"
        )

    @property
    def policy(self) -> GatePolicy:
        return self._inner.policy

    @property
    def max_delta_norm(self) -> float:
        return self._inner.max_delta_norm

    @property
    def max_budget_ratio(self) -> float:
        return self._inner.max_budget_ratio

    @property
    def max_forgetting_tolerance(self) -> float:
        return self._inner.max_forgetting_tolerance

    @property
    def max_cumulative_delta_norm(self) -> float:
        return self._inner.max_cumulative_delta_norm

    @property
    def allowed_scopes(self) -> tuple[str, ...]:
        return self._inner.allowed_scopes

    @property
    def active_model_hash(self) -> str | None:
        return self._inner.active_model_hash

    @property
    def cumulative_delta_norm(self) -> float:
        return self._inner.cumulative_delta_norm

    @property
    def ledger(self) -> tuple[LedgerEntry, ...]:
        return self._inner.ledger

    def capture_state(self) -> dict[str, Any]:
        """Captura o estado mutável de linhagem do gate sem expor ou alterar _policy (MG-6)."""
        return self._inner.capture_state()

    def restore_state(self, state: Mapping[str, Any]) -> None:
        """Restaura o estado mutável de linhagem do gate preservando _policy imutável (MG-6)."""
        if not isinstance(state, Mapping):
            raise TypeError("state deve ser um mapeamento")
        if "policy" in state or "_policy" in state:
            raise AttributeError(
                "Política de MetacognitiveGate é imutável após inicialização (MG-6)"
            )
        self._inner.restore_state(state)

    def _record_invalid(self, proposal: Any) -> GateDecision:
        if isinstance(proposal, SelfImprovementProposal):
            snapshot = {
                "budget_ratio": _canonicalize_for_error_snapshot(getattr(proposal, "budget_ratio", None)),
                "delta_norm": _canonicalize_for_error_snapshot(getattr(proposal, "delta_norm", None)),
                "forgetting_estimate": _canonicalize_for_error_snapshot(
                    getattr(proposal, "forgetting_estimate", None)
                ),
                "model_hash_before": _canonicalize_for_error_snapshot(
                    getattr(proposal, "model_hash_before", None)
                ),
                "proposal_id": _canonicalize_for_error_snapshot(getattr(proposal, "proposal_id", None)),
                "target_scope": _canonicalize_for_error_snapshot(getattr(proposal, "target_scope", None)),
                "weights_after": _canonicalize_for_error_snapshot(getattr(proposal, "weights_after", None)),
                "weights_before": _canonicalize_for_error_snapshot(
                    getattr(proposal, "weights_before", None)
                ),
            }
            pid = proposal.proposal_id if isinstance(proposal.proposal_id, str) and proposal.proposal_id else None
            scope = proposal.target_scope if isinstance(proposal.target_scope, str) else None
        else:
            snapshot = {"invalid_proposal": _canonicalize_for_error_snapshot(proposal)}
            pid = None
            scope = None
        snapshot_json = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return self._inner.record_invalid_proposal(snapshot_json, pid, scope)

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> GateDecision:
        """Valida tipos Python e delega a avaliação MG-1..MG-7 ao núcleo Rust."""
        try:
            if not isinstance(proposal, SelfImprovementProposal):
                return self._record_invalid(proposal)

            if not isinstance(proposal.proposal_id, str):
                return self._record_invalid(proposal)

            if not (
                _is_python_real_scalar(proposal.delta_norm)
                and _is_python_real_scalar(proposal.budget_ratio)
                and _is_python_real_scalar(proposal.forgetting_estimate)
            ):
                return self._record_invalid(proposal)

            weights_before = (
                _marshal_weights(proposal.weights_before)
                if proposal.weights_before is not None
                else None
            )
            weights_after = (
                _marshal_weights(proposal.weights_after)
                if proposal.weights_after is not None
                else None
            )
            model_hash_before = (
                proposal.model_hash_before
                if isinstance(proposal.model_hash_before, str)
                else None
            )
            target_scope = (
                proposal.target_scope if isinstance(proposal.target_scope, str) else None
            )

            return self._inner.evaluate_proposal(
                proposal.proposal_id,
                float(proposal.delta_norm),
                float(proposal.budget_ratio),
                float(proposal.forgetting_estimate),
                weights_before=weights_before,
                weights_after=weights_after,
                model_hash_before=model_hash_before,
                target_scope=target_scope,
            )
        except Exception:
            return self._record_invalid(proposal)
