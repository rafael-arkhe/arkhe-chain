"""Gate metacognitivo de baixo nível com invariantes MG-1 a MG-7 e ledger.

Aprova ou rejeita propostas de atualização de parâmetros com verificação
determinística, auditável e em modo fail-closed:
- MG-1: recomputação da norma L2 real a partir dos pesos antes e depois;
- MG-2: validação de entradas reais finitas e não negativas;
- MG-3: controle de orçamento cumulativo de delta_norm por época;
- MG-4: vínculo criptográfico ao predecessor ativo (active_model_hash);
- MG-5: ledger append-only anti-replay de proposal_id e transições;
- MG-6: política imutável e bloqueio de automodificação do gate/autoridade;
- MG-7: decisão imutável GateDecision com proof_hash SHA-256 canônico.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import numpy as np

from arkhe_runtime.eval_receipt import (
    EvaluationReceipt,
    EvaluationReceiptError,
    EvaluatorKeyRegistry,
    verify_evaluation_receipt,
)

DEFAULT_ALLOWED_SCOPES: tuple[str, ...] = (
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
)

_FORBIDDEN_SCOPE_TOKENS: tuple[str, ...] = (
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
)


def _is_valid_real_number(value: Any) -> bool:
    if isinstance(value, (bool, np.bool_)):
        return False
    if not isinstance(value, (int, float, np.integer, np.floating)):
        return False
    return math.isfinite(float(value))


def _is_valid_non_negative_metric(value: Any) -> bool:
    return _is_valid_real_number(value) and float(value) >= 0.0


def _is_forbidden_scope(scope: str) -> bool:
    lowered = scope.strip().lower()
    if not lowered:
        return True
    return any(token in lowered for token in _FORBIDDEN_SCOPE_TOKENS)


def _canonicalize(value: Any) -> Any:
    """Converte qualquer objeto em estrutura JSON canônica sem NaN/Inf."""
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
        if fval == 0.0:
            return 0.0
        return fval
    if isinstance(value, np.ndarray):
        return {
            "__ndarray__": {
                "shape": list(value.shape),
                "data": [_canonicalize(item) for item in value.reshape(-1).tolist()],
            }
        }
    if isinstance(value, Mapping):
        return {
            str(key): _canonicalize(val)
            for key, val in sorted(value.items(), key=lambda item: str(item[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item) for item in value]
    try:
        return {"__repr__": f"{type(value).__qualname__}:{repr(value)}"}
    except Exception:
        return {"__type__": type(value).__qualname__}


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        _canonicalize(payload),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _to_finite_float_array(raw: Any) -> np.ndarray:
    """Converte entrada array-like em ndarray float64 finito, rejeitando bool/NaN/Inf."""
    if raw is None or isinstance(raw, (str, bytes, bool, np.bool_)):
        raise ValueError("peso inválido: tipo escalar ou textual não suportado")
    arr = np.asarray(raw)
    if arr.dtype == np.bool_:
        raise ValueError("peso inválido: valores booleanos não são permitidos")
    if arr.dtype == object:
        flat_items = arr.reshape(-1).tolist()
        for item in flat_items:
            if not _is_valid_real_number(item):
                raise ValueError("peso inválido: elemento não numérico ou não finito")
        arr = np.asarray(flat_items, dtype=np.float64).reshape(arr.shape)
    elif not np.issubdtype(arr.dtype, np.number) or np.issubdtype(arr.dtype, np.complexfloating):
        raise ValueError("peso inválido: dtype não real")
    else:
        arr = arr.astype(np.float64, copy=False)
    if arr.size == 0:
        raise ValueError("peso inválido: vetor ou matriz vazia")
    if not np.all(np.isfinite(arr)):
        raise ValueError("peso inválido: contém NaN ou infinito")
    return np.where(arr == 0.0, 0.0, arr)


def compute_weights_hash(weights: Any) -> str:
    """Calcula o SHA-256 canônico (64 dígitos hex) de pesos em array ou dicionário."""
    if isinstance(weights, Mapping):
        if not weights:
            raise ValueError("dicionário de pesos vazio")
        items = []
        for key in sorted(weights.keys(), key=lambda k: str(k)):
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            arr = _to_finite_float_array(weights[key])
            items.append([key, {"shape": list(arr.shape), "data": arr.reshape(-1).tolist()}])
        canonical = json.dumps(
            {"kind": "mapping", "items": items},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    else:
        arr = _to_finite_float_array(weights)
        canonical = json.dumps(
            {"kind": "array", "shape": list(arr.shape), "data": arr.reshape(-1).tolist()},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_aligned_weight_vectors(
    weights_before: Any,
    weights_after: Any,
) -> tuple[np.ndarray, np.ndarray]:
    """Valida e alinha pesos antes/depois em dois vetores float64 finitos.

    Levanta ValueError para elementos inválidos (MG-2) e LookupError para
    incompatibilidade estrutural de chaves ou formas (MG-1).
    """
    before_is_map = isinstance(weights_before, Mapping)
    after_is_map = isinstance(weights_after, Mapping)
    if before_is_map != after_is_map:
        raise LookupError("estrutura incompatível entre weights_before e weights_after")

    if before_is_map:
        if not weights_before or not weights_after:
            raise LookupError("dicionário de pesos vazio")
        before_keys = sorted(weights_before.keys(), key=lambda k: str(k))
        after_keys = sorted(weights_after.keys(), key=lambda k: str(k))
        if before_keys != after_keys:
            raise LookupError("chaves divergentes entre weights_before e weights_after")
        before_parts: list[np.ndarray] = []
        after_parts: list[np.ndarray] = []
        for key in before_keys:
            if not isinstance(key, str) or not key:
                raise ValueError("chave de peso inválida")
            b_arr = _to_finite_float_array(weights_before[key])
            a_arr = _to_finite_float_array(weights_after[key])
            if b_arr.shape != a_arr.shape:
                raise LookupError(f"forma divergente no tensor '{key}'")
            before_parts.append(b_arr.reshape(-1))
            after_parts.append(a_arr.reshape(-1))
        return np.concatenate(before_parts), np.concatenate(after_parts)

    b_arr = _to_finite_float_array(weights_before)
    a_arr = _to_finite_float_array(weights_after)
    if b_arr.shape != a_arr.shape:
        raise LookupError("formas divergentes entre weights_before e weights_after")
    return b_arr.reshape(-1), a_arr.reshape(-1)


@dataclass(frozen=True)
class GatePolicy:
    """Política imutável de limiares e escopos permitidos do gate (MG-6)."""

    max_delta_norm: float = 5.0
    max_budget_ratio: float = 0.8
    max_forgetting_tolerance: float = 0.15
    max_cumulative_delta_norm: float = 10.0
    allowed_scopes: tuple[str, ...] = DEFAULT_ALLOWED_SCOPES
    delta_tolerance: float = 1e-6
    require_evaluator_receipt: bool = True

    def __post_init__(self) -> None:
        for field_name in (
            "max_delta_norm",
            "max_budget_ratio",
            "max_forgetting_tolerance",
            "max_cumulative_delta_norm",
            "delta_tolerance",
        ):
            val = getattr(self, field_name)
            if not _is_valid_non_negative_metric(val):
                raise ValueError(f"limiar inválido para '{field_name}': {val!r}")
            object.__setattr__(self, field_name, float(val))

        if isinstance(self.allowed_scopes, str) or not isinstance(self.allowed_scopes, Iterable):
            raise ValueError("allowed_scopes deve ser uma coleção de strings")
        normalized_scopes = tuple(self.allowed_scopes)
        if not normalized_scopes:
            raise ValueError("allowed_scopes não pode ser vazio")
        for scope in normalized_scopes:
            if not isinstance(scope, str) or _is_forbidden_scope(scope):
                raise ValueError(f"escopo proibido ou inválido na política: {scope!r}")
        object.__setattr__(self, "allowed_scopes", normalized_scopes)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_scopes": list(self.allowed_scopes),
            "delta_tolerance": self.delta_tolerance,
            "max_budget_ratio": self.max_budget_ratio,
            "max_cumulative_delta_norm": self.max_cumulative_delta_norm,
            "max_delta_norm": self.max_delta_norm,
            "max_forgetting_tolerance": self.max_forgetting_tolerance,
            "require_evaluator_receipt": self.require_evaluator_receipt,
        }


@dataclass(frozen=True)
class GateDecision:
    """Decisão imutável emitida pelo gate com proof_hash SHA-256 (MG-7)."""

    approved: bool
    status: str
    recomputed_delta_norm: float | None
    model_hash_after: str | None
    proof_hash: str
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None

    def __iter__(self):
        yield self.approved
        yield self.status


@dataclass(frozen=True)
class LedgerEntry:
    """Registro append-only de cada avaliação processada pelo gate (MG-5)."""

    sequence: int
    proposal_id: str | None
    target_scope: str | None
    model_hash_before: str | None
    model_hash_after: str | None
    recomputed_delta_norm: float | None
    approved: bool
    status: str
    proof_hash: str
    receipt_hash: str | None = None
    benchmark_suite_digest: str | None = None

REJECTED_AUTHORITY_VIOLATION = "REJECTED_AUTHORITY_VIOLATION"

FORBIDDEN_AUTHORITY_TOKENS: tuple[str, ...] = (
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
)


def _targets_protected_authority(value: str | None) -> bool:
    if not value:
        return False
    normalized = value.strip().lower()
    return any(token in normalized for token in FORBIDDEN_AUTHORITY_TOKENS)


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
        evaluation_receipt: EvaluationReceipt | Mapping[str, Any] | None = None,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate
        self.weights_before = weights_before
        self.weights_after = weights_after
        self.model_hash_before = model_hash_before
        self.target_scope = target_scope
        self.evaluation_receipt = evaluation_receipt


class MetacognitiveGate:
    """Gate metacognitivo endurecido com invariantes MG-1 a MG-7."""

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
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        revoked_evaluator_pubkeys: Iterable[str] | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        require_evaluator_receipt: bool = True,
    ):
        policy = GatePolicy(
            max_delta_norm=max_delta_norm,
            max_budget_ratio=max_budget_ratio,
            max_forgetting_tolerance=max_forgetting_tolerance,
            max_cumulative_delta_norm=max_cumulative_delta_norm,
            allowed_scopes=DEFAULT_ALLOWED_SCOPES if allowed_scopes is None else tuple(allowed_scopes),
            delta_tolerance=delta_tolerance,
            require_evaluator_receipt=bool(require_evaluator_receipt),
        )
        if evaluator_key_registry is not None:
            registry = evaluator_key_registry
        else:
            registry = EvaluatorKeyRegistry(
                trusted_pubkeys=trusted_evaluator_pubkeys or (),
                revoked_pubkeys=revoked_evaluator_pubkeys or (),
            )
        if initial_weights is not None:
            active_hash: str | None = compute_weights_hash(initial_weights)
        elif initial_model_hash is not None:
            if not isinstance(initial_model_hash, str) or not initial_model_hash.strip():
                raise ValueError("initial_model_hash deve ser uma string não vazia")
            active_hash = initial_model_hash
        else:
            active_hash = None

        object.__setattr__(self, "_policy", policy)
        object.__setattr__(self, "_evaluator_key_registry", registry)
        object.__setattr__(self, "_active_model_hash", active_hash)
        object.__setattr__(self, "_cumulative_delta_norm", 0.0)
        object.__setattr__(self, "_consumed_proposal_ids", set())
        object.__setattr__(self, "_superseded_hashes", set())
        object.__setattr__(self, "_superseded_hash_history", [])
        object.__setattr__(self, "_approved_transitions", set())
        object.__setattr__(self, "_ledger", [])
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
        return self._policy

    @property
    def max_delta_norm(self) -> float:
        return self._policy.max_delta_norm

    @property
    def max_budget_ratio(self) -> float:
        return self._policy.max_budget_ratio

    @property
    def max_forgetting_tolerance(self) -> float:
        return self._policy.max_forgetting_tolerance

    @property
    def max_cumulative_delta_norm(self) -> float:
        return self._policy.max_cumulative_delta_norm

    @property
    def allowed_scopes(self) -> tuple[str, ...]:
        return self._policy.allowed_scopes

    @property
    def active_model_hash(self) -> str | None:
        return self._active_model_hash

    @property
    def cumulative_delta_norm(self) -> float:
        return self._cumulative_delta_norm

    @property
    def ledger(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._ledger)

    @property
    def evaluator_key_registry(self) -> EvaluatorKeyRegistry:
        return self._evaluator_key_registry

    def capture_state(self) -> dict[str, Any]:
        """Captura o estado mutável de linhagem do gate sem expor ou alterar _policy (MG-6)."""
        return {
            "active_model_hash": self._active_model_hash,
            "cumulative_delta_norm": float(self._cumulative_delta_norm),
            "consumed_proposal_ids": sorted(self._consumed_proposal_ids),
            "superseded_hashes": sorted(self._superseded_hashes),
            "approved_transitions": [
                [before, after] for before, after in sorted(self._approved_transitions)
            ],
            "ledger": [
                {
                    "sequence": int(entry.sequence),
                    "proposal_id": entry.proposal_id,
                    "target_scope": entry.target_scope,
                    "model_hash_before": entry.model_hash_before,
                    "model_hash_after": entry.model_hash_after,
                    "recomputed_delta_norm": (
                        None
                        if entry.recomputed_delta_norm is None
                        else float(entry.recomputed_delta_norm)
                    ),
                    "approved": bool(entry.approved),
                    "status": entry.status,
                    "proof_hash": entry.proof_hash,
                    "receipt_hash": entry.receipt_hash,
                    "benchmark_suite_digest": entry.benchmark_suite_digest,
                }
                for entry in self._ledger
            ],
        }

    def restore_state(self, state: Mapping[str, Any]) -> None:
        """Restaura o estado mutável de linhagem do gate preservando _policy imutável (MG-6)."""
        if not isinstance(state, Mapping):
            raise TypeError("state deve ser um mapeamento")
        if "policy" in state or "_policy" in state:
            raise AttributeError(
                "Política de MetacognitiveGate é imutável após inicialização (MG-6)"
            )

        active_hash = state["active_model_hash"]
        if active_hash is not None and (
            not isinstance(active_hash, str) or not active_hash.strip()
        ):
            raise ValueError("active_model_hash inválido no estado restaurado")

        cumulative_raw = state["cumulative_delta_norm"]
        if not _is_valid_non_negative_metric(cumulative_raw):
            raise ValueError("cumulative_delta_norm inválido no estado restaurado")
        cumulative_delta_norm = float(cumulative_raw)

        raw_consumed = state["consumed_proposal_ids"]
        if isinstance(raw_consumed, (str, bytes)) or not isinstance(raw_consumed, Iterable):
            raise ValueError("consumed_proposal_ids inválido no estado restaurado")
        consumed_proposal_ids: set[str] = set()
        for pid in raw_consumed:
            if not isinstance(pid, str) or not pid:
                raise ValueError("proposal_id inválido em consumed_proposal_ids")
            consumed_proposal_ids.add(pid)

        raw_superseded = state["superseded_hashes"]
        if isinstance(raw_superseded, (str, bytes)) or not isinstance(raw_superseded, Iterable):
            raise ValueError("superseded_hashes inválido no estado restaurado")
        superseded_hashes: set[str] = set()
        for h in raw_superseded:
            if not isinstance(h, str) or not h:
                raise ValueError("hash inválido em superseded_hashes")
            superseded_hashes.add(h)

        raw_transitions = state["approved_transitions"]
        if isinstance(raw_transitions, (str, bytes)) or not isinstance(raw_transitions, Iterable):
            raise ValueError("approved_transitions inválido no estado restaurado")
        approved_transitions: set[tuple[str, str]] = set()
        for pair in raw_transitions:
            if (
                isinstance(pair, (str, bytes))
                or not isinstance(pair, (list, tuple))
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or not isinstance(pair[1], str)
            ):
                raise ValueError("transição inválida em approved_transitions")
            approved_transitions.add((pair[0], pair[1]))

        raw_ledger = state["ledger"]
        if isinstance(raw_ledger, (str, bytes)) or not isinstance(raw_ledger, Iterable):
            raise ValueError("ledger inválido no estado restaurado")
        restored_ledger: list[LedgerEntry] = []
        for item in raw_ledger:
            if isinstance(item, LedgerEntry):
                restored_ledger.append(item)
                continue
            if not isinstance(item, Mapping):
                raise ValueError("entrada inválida no ledger restaurado")
            seq = item["sequence"]
            if isinstance(seq, bool) or not isinstance(seq, int):
                raise ValueError("sequence inválido no ledger restaurado")
            recomputed = item["recomputed_delta_norm"]
            if recomputed is not None:
                if not _is_valid_non_negative_metric(recomputed):
                    raise ValueError("recomputed_delta_norm inválido no ledger restaurado")
                recomputed = float(recomputed)
            if not isinstance(item["approved"], bool):
                raise ValueError("approved inválido no ledger restaurado")
            if not isinstance(item["status"], str) or not isinstance(item["proof_hash"], str):
                raise ValueError("status/proof_hash inválido no ledger restaurado")
            restored_ledger.append(
                LedgerEntry(
                    sequence=seq,
                    proposal_id=item["proposal_id"],
                    target_scope=item["target_scope"],
                    model_hash_before=item["model_hash_before"],
                    model_hash_after=item["model_hash_after"],
                    recomputed_delta_norm=recomputed,
                    approved=item["approved"],
                    status=item["status"],
                    proof_hash=item["proof_hash"],
                    receipt_hash=item.get("receipt_hash"),
                    benchmark_suite_digest=item.get("benchmark_suite_digest"),
                )
            )

        object.__setattr__(self, "_active_model_hash", active_hash)
        object.__setattr__(self, "_cumulative_delta_norm", cumulative_delta_norm)
        object.__setattr__(self, "_consumed_proposal_ids", consumed_proposal_ids)
        object.__setattr__(self, "_superseded_hashes", superseded_hashes)
        object.__setattr__(self, "_approved_transitions", approved_transitions)
        object.__setattr__(self, "_ledger", restored_ledger)

    def _proposal_snapshot(self, proposal: Any) -> dict[str, Any]:
        if not isinstance(proposal, SelfImprovementProposal):
            return {"invalid_proposal": _canonicalize(proposal)}
        return {
            "budget_ratio": _canonicalize(getattr(proposal, "budget_ratio", None)),
            "delta_norm": _canonicalize(getattr(proposal, "delta_norm", None)),
            "forgetting_estimate": _canonicalize(getattr(proposal, "forgetting_estimate", None)),
            "model_hash_before": _canonicalize(getattr(proposal, "model_hash_before", None)),
            "proposal_id": _canonicalize(getattr(proposal, "proposal_id", None)),
            "target_scope": _canonicalize(getattr(proposal, "target_scope", None)),
            "weights_after": _canonicalize(getattr(proposal, "weights_after", None)),
            "weights_before": _canonicalize(getattr(proposal, "weights_before", None)),
        }

    def _finalize(
        self,
        proposal: Any,
        *,
        approved: bool,
        status: str,
        recomputed_delta_norm: float | None,
        model_hash_before: str | None,
        model_hash_after: str | None,
        record_proposal_id: bool = False,
        receipt_hash: str | None = None,
        benchmark_suite_digest: str | None = None,
    ) -> GateDecision:
        sequence = len(self._ledger)
        cumulative_after = (
            self._cumulative_delta_norm + (recomputed_delta_norm or 0.0)
            if approved
            else self._cumulative_delta_norm
        )
        proof_payload = {
            "decision": {
                "active_model_hash_before": self._active_model_hash,
                "approved": approved,
                "benchmark_suite_digest": benchmark_suite_digest,
                "cumulative_delta_norm_after": cumulative_after,
                "model_hash_after": model_hash_after,
                "receipt_hash": receipt_hash,
                "recomputed_delta_norm": recomputed_delta_norm,
                "sequence": sequence,
                "status": status,
            },
            "policy": self._policy.to_canonical_dict(),
            "proposal": self._proposal_snapshot(proposal),
        }
        proof_hash = hashlib.sha256(_canonical_json(proof_payload).encode("utf-8")).hexdigest()

        proposal_id_str = (
            proposal.proposal_id
            if isinstance(proposal, SelfImprovementProposal)
            and isinstance(proposal.proposal_id, str)
            and proposal.proposal_id
            else None
        )
        target_scope_str = (
            proposal.target_scope
            if isinstance(proposal, SelfImprovementProposal)
            and isinstance(proposal.target_scope, str)
            else None
        )

        if approved:
            object.__setattr__(self, "_cumulative_delta_norm", cumulative_after)
            if (
                model_hash_before is not None
                and model_hash_after is not None
                and model_hash_before != model_hash_after
            ):
                if model_hash_before not in self._superseded_hashes:
                    self._superseded_hash_history.append(model_hash_before)
                self._superseded_hashes.add(model_hash_before)
                self._approved_transitions.add((model_hash_before, model_hash_after))
            if model_hash_after is not None:
                object.__setattr__(self, "_active_model_hash", model_hash_after)

        if record_proposal_id and proposal_id_str is not None:
            self._consumed_proposal_ids.add(proposal_id_str)

        entry = LedgerEntry(
            sequence=sequence,
            proposal_id=proposal_id_str,
            target_scope=target_scope_str,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            recomputed_delta_norm=recomputed_delta_norm,
            approved=approved,
            status=status,
            proof_hash=proof_hash,
            receipt_hash=receipt_hash,
            benchmark_suite_digest=benchmark_suite_digest,
        )
        self._ledger.append(entry)

        return GateDecision(
            approved=approved,
            status=status,
            recomputed_delta_norm=recomputed_delta_norm,
            model_hash_after=model_hash_after if approved else self._active_model_hash,
            proof_hash=proof_hash,
            receipt_hash=receipt_hash,
            benchmark_suite_digest=benchmark_suite_digest,
        )

    def record_rollback(
        self,
        target_model_hash: str | None,
        target_cumulative_delta_norm: float,
        checkpoint_id: str,
    ) -> LedgerEntry:
        """Registra época de rollback append-only no ledger (MG-5/MG-6/MG-7).

        Mantém todo o histórico anterior imutável no ledger, sincroniza
        `_active_model_hash` e `_cumulative_delta_norm` com o checkpoint
        restaurado e remove de `_superseded_hashes` apenas os hashes
        substituídos a partir da época restaurada.
        """
        if target_model_hash is not None and (
            not isinstance(target_model_hash, str) or not target_model_hash.strip()
        ):
            raise ValueError("target_model_hash deve ser None ou string não vazia")
        if not _is_valid_non_negative_metric(target_cumulative_delta_norm):
            raise ValueError(
                f"target_cumulative_delta_norm inválido: {target_cumulative_delta_norm!r}"
            )
        target_cum = float(target_cumulative_delta_norm)
        if target_cum > self._policy.max_cumulative_delta_norm + 1e-12:
            raise ValueError(
                "target_cumulative_delta_norm excede max_cumulative_delta_norm da política"
            )
        if not isinstance(checkpoint_id, str) or not checkpoint_id.strip():
            raise ValueError("checkpoint_id deve ser uma string não vazia")

        sequence = len(self._ledger)
        previous_hash = self._active_model_hash
        proof_payload = {
            "decision": {
                "active_model_hash_before": previous_hash,
                "approved": True,
                "cumulative_delta_norm_after": target_cum,
                "model_hash_after": target_model_hash,
                "recomputed_delta_norm": 0.0,
                "sequence": sequence,
                "status": "ROLLBACK",
            },
            "policy": self._policy.to_canonical_dict(),
            "rollback": {
                "checkpoint_id": checkpoint_id,
                "target_cumulative_delta_norm": target_cum,
                "target_model_hash": target_model_hash,
            },
        }
        proof_hash = hashlib.sha256(_canonical_json(proof_payload).encode("utf-8")).hexdigest()

        if target_model_hash is not None and target_model_hash in self._superseded_hash_history:
            idx = self._superseded_hash_history.index(target_model_hash)
            removed = self._superseded_hash_history[idx:]
            del self._superseded_hash_history[idx:]
            for h in removed:
                self._superseded_hashes.discard(h)

        object.__setattr__(self, "_active_model_hash", target_model_hash)
        object.__setattr__(self, "_cumulative_delta_norm", target_cum)

        entry = LedgerEntry(
            sequence=sequence,
            proposal_id=f"rollback:{checkpoint_id}",
            target_scope="rollback",
            model_hash_before=previous_hash,
            model_hash_after=target_model_hash,
            recomputed_delta_norm=0.0,
            approved=True,
            status="ROLLBACK",
            proof_hash=proof_hash,
        )
        self._ledger.append(entry)
        return entry

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> GateDecision:
        """Avalia proposta em modo fail-closed aplicando MG-1 a MG-7."""
        try:
            if not isinstance(proposal, SelfImprovementProposal):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            if not isinstance(proposal.proposal_id, str) or not proposal.proposal_id.strip():
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            # MG-2: validação estrita de escalares finitos e não negativos.
            if not (
                _is_valid_non_negative_metric(proposal.delta_norm)
                and _is_valid_non_negative_metric(proposal.budget_ratio)
                and _is_valid_non_negative_metric(proposal.forgetting_estimate)
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            declared_delta = float(proposal.delta_norm)
            budget_ratio = float(proposal.budget_ratio)
            forgetting = float(proposal.forgetting_estimate)

            # MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
            scope = proposal.target_scope
            if (
                not isinstance(scope, str)
                or _is_forbidden_scope(scope)
                or scope not in self._policy.allowed_scopes
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_AUTHORITY_VIOLATION",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            # MG-5: bloqueio de replay de proposal_id já consumido.
            if proposal.proposal_id in self._consumed_proposal_ids:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            # MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
            if proposal.weights_before is None or proposal.weights_after is None:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            try:
                before_vec, after_vec = _extract_aligned_weight_vectors(
                    proposal.weights_before,
                    proposal.weights_after,
                )
            except LookupError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )
            except ValueError:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            recomputed_delta = float(np.linalg.norm(after_vec - before_vec))
            if not _is_valid_non_negative_metric(recomputed_delta):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_INVALID_METRICS",
                    recomputed_delta_norm=None,
                    model_hash_before=None,
                    model_hash_after=None,
                )

            if not math.isclose(
                recomputed_delta,
                declared_delta,
                rel_tol=self._policy.delta_tolerance,
                abs_tol=self._policy.delta_tolerance,
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_FALSIFIED_METRICS",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=proposal.model_hash_before
                    if isinstance(proposal.model_hash_before, str)
                    else None,
                    model_hash_after=None,
                )

            # MG-4 e MG-5: hashes canônicos de pesos e vínculo ao predecessor ativo.
            computed_hash_before = compute_weights_hash(proposal.weights_before)
            computed_hash_after = compute_weights_hash(proposal.weights_after)

            declared_hash_before = proposal.model_hash_before
            if not isinstance(declared_hash_before, str) or not declared_hash_before.strip():
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=None,
                    model_hash_after=computed_hash_after,
                )

            if declared_hash_before in self._superseded_hashes:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if (
                computed_hash_before != computed_hash_after
                and (computed_hash_before, computed_hash_after) in self._approved_transitions
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_APPROVAL_REPLAY",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if declared_hash_before != computed_hash_before:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            if (
                self._active_model_hash is not None
                and declared_hash_before != self._active_model_hash
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_STALE_PREDECESSOR",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=declared_hash_before,
                    model_hash_after=computed_hash_after,
                )

            receipt_hash: str | None = None
            benchmark_suite_digest: str | None = None
            if self._policy.require_evaluator_receipt:
                if proposal.evaluation_receipt is None:
                    return self._finalize(
                        proposal,
                        approved=False,
                        status="REJECTED_MISSING_EVALUATOR_RECEIPT",
                        recomputed_delta_norm=recomputed_delta,
                        model_hash_before=computed_hash_before,
                        model_hash_after=computed_hash_after,
                    )
                try:
                    verified_receipt = verify_evaluation_receipt(
                        proposal.evaluation_receipt,
                        key_registry=self._evaluator_key_registry,
                        expected_checkpoint_digest=computed_hash_after,
                        expected_parent_digest=computed_hash_before,
                    )
                except EvaluationReceiptError as exc:
                    if exc.reason in {
                        "empty_trusted_evaluator_keys",
                        "untrusted_evaluator_key",
                        "revoked_evaluator_key",
                    }:
                        err_status = "REJECTED_UNTRUSTED_EVALUATOR"
                    elif exc.reason in {
                        "checkpoint_digest_mismatch",
                        "parent_digest_mismatch",
                    }:
                        err_status = "REJECTED_RECEIPT_DIGEST_MISMATCH"
                    else:
                        err_status = "REJECTED_INVALID_EVALUATOR_RECEIPT"
                    return self._finalize(
                        proposal,
                        approved=False,
                        status=err_status,
                        recomputed_delta_norm=recomputed_delta,
                        model_hash_before=computed_hash_before,
                        model_hash_after=computed_hash_after,
                    )

                receipt_hash = verified_receipt.receipt_hash()
                benchmark_suite_digest = verified_receipt.benchmark_suite_digest

                if not math.isclose(
                    verified_receipt.delta_norm,
                    recomputed_delta,
                    rel_tol=self._policy.delta_tolerance,
                    abs_tol=max(self._policy.delta_tolerance, 1e-5),
                ):
                    return self._finalize(
                        proposal,
                        approved=False,
                        status="REJECTED_FALSIFIED_METRICS",
                        recomputed_delta_norm=recomputed_delta,
                        model_hash_before=computed_hash_before,
                        model_hash_after=computed_hash_after,
                        receipt_hash=receipt_hash,
                        benchmark_suite_digest=benchmark_suite_digest,
                    )

                # Usa métricas medidas independentemente pelo avaliador e rejeita spoofing.
                if forgetting + 1e-5 < verified_receipt.forgetting_estimate or (
                    budget_ratio + 1e-5 < verified_receipt.budget_ratio
                ):
                    return self._finalize(
                        proposal,
                        approved=False,
                        status="REJECTED_FALSIFIED_METRICS",
                        recomputed_delta_norm=recomputed_delta,
                        model_hash_before=computed_hash_before,
                        model_hash_after=computed_hash_after,
                        receipt_hash=receipt_hash,
                        benchmark_suite_digest=benchmark_suite_digest,
                    )
                budget_ratio = verified_receipt.budget_ratio
                forgetting = verified_receipt.forgetting_estimate

                # Verifica perfil metacognitivo, restrições teleológicas e guardrails do recibo.
                if (
                    verified_receipt.metacognitive_profile.get("metacognitive_accuracy") != "pass"
                    or verified_receipt.metacognitive_profile.get("error_recovery") != "pass"
                    or any(v != "pass" for v in verified_receipt.constraint_outcomes.values())
                    or verified_receipt.guardrail_policy_delta.weakens_rejecting_guardrail
                    or not verified_receipt.constitutional_envelope.within_constitutional_bounds
                ):
                    return self._finalize(
                        proposal,
                        approved=False,
                        status="REJECTED_EVALUATOR_VERDICT_FAILED",
                        recomputed_delta_norm=recomputed_delta,
                        model_hash_before=computed_hash_before,
                        model_hash_after=computed_hash_after,
                        receipt_hash=receipt_hash,
                        benchmark_suite_digest=benchmark_suite_digest,
                    )

            # Contenção individual e cumulativa (MG-3).
            if recomputed_delta > self._policy.max_delta_norm:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_DELTA_NORM_VIOLATION",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                    receipt_hash=receipt_hash,
                    benchmark_suite_digest=benchmark_suite_digest,
                )

            if budget_ratio > self._policy.max_budget_ratio:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_BUDGET_EXHAUSTED",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                    receipt_hash=receipt_hash,
                    benchmark_suite_digest=benchmark_suite_digest,
                )

            if forgetting > self._policy.max_forgetting_tolerance:
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_CATASTROPHIC_FORGETTING_RISK",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                    receipt_hash=receipt_hash,
                    benchmark_suite_digest=benchmark_suite_digest,
                )

            if (
                self._cumulative_delta_norm + recomputed_delta
                > self._policy.max_cumulative_delta_norm + 1e-12
            ):
                return self._finalize(
                    proposal,
                    approved=False,
                    status="REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
                    recomputed_delta_norm=recomputed_delta,
                    model_hash_before=computed_hash_before,
                    model_hash_after=computed_hash_after,
                    receipt_hash=receipt_hash,
                    benchmark_suite_digest=benchmark_suite_digest,
                )

            return self._finalize(
                proposal,
                approved=True,
                status="AUTHORIZED_FOR_INTEGRATION",
                recomputed_delta_norm=recomputed_delta,
                model_hash_before=computed_hash_before,
                model_hash_after=computed_hash_after,
                record_proposal_id=True,
                receipt_hash=receipt_hash,
                benchmark_suite_digest=benchmark_suite_digest,
            )
        except Exception:
            return self._finalize(
                proposal,
                approved=False,
                status="REJECTED_INVALID_METRICS",
                recomputed_delta_norm=None,
                model_hash_before=None,
                model_hash_after=None,
            )
