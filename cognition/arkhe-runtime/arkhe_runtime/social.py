"""Rastreamento de crenças sobre outros agentes e contrato de topologia multiagente.

Um modelo de três intenções (`COOPERATE`, `CONTEND`, `DISTRESS`) é atualizado com
tabela de verossimilhança fixa e acoplado a uma tabela de pesos de cooperação e
isolamento por par (`PeerTopologyEdge`). Toda transição de topologia
(`OFFER_CAPACITY` / `ISOLATE_PEER`) exige validação explícita pelo `ActionGate`
em modo fail-closed e nunca sobrepõe a meta crítica de viabilidade (`CRITICAL_STRESS`).
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable

import numpy as np

INTENTS = ("COOPERATE", "CONTEND", "DISTRESS")
TOPOLOGY_ACTIONS = ("OFFER_CAPACITY", "ISOLATE_PEER")
SIGNAL_ACTIONS = ("UPDATE_SIGNAL_CODEBOOK",)
DECENTRALIZED_SOCIAL_ACTIONS = (
    "OFFER_CAPACITY",
    "ISOLATE_PEER",
    "NEGOTIATE_TASK",
    "TRANSLATE_HETEROGENEOUS_SIGNAL",
)
HETEROGENEOUS_SCHEMA_VERSION = "arkhe.social.heterogeneous.v1"
DEFAULT_MAX_PAYLOAD_BYTES = 512
DEFAULT_LOCAL_QUORUM_BPS = 5_000
BPS_SCALE = 10_000
DEFAULT_MAX_SYMBOLS = 8
DEFAULT_MAX_BITS = 3
DEFAULT_MAX_DRIFT_BPS = 2_500
DEFAULT_SIGNAL_WEIGHT_BPS = 5_000
SIGNAL_ACTIVATION_THRESHOLD_BPS = 5_500
DEFAULT_COOPERATION_WEIGHT = 0.5
MIN_COOPERATION_WEIGHT = 0.0
MAX_COOPERATION_WEIGHT = 1.0
ISOLATION_WEIGHT_THRESHOLD = 0.65
RECOVERY_COOPERATION_THRESHOLD = 0.70

# P(high_load | intent). Carga alta significa par reportando load >= 0.7.
_LIKELIHOOD = {
    "COOPERATE": (0.25, 0.75),
    "CONTEND": (0.70, 0.30),
    "DISTRESS": (0.85, 0.15),
}

# Verossimilhança específica quando a ação observada indica contenção/falha explícita.
_CONTEND_ACTION_LIKELIHOOD = {
    "COOPERATE": 0.15,
    "CONTEND": 0.85,
    "DISTRESS": 0.35,
}

# Verossimilhança específica quando sinal emergente validado indica demanda de capacidade.
_DISTRESS_SIGNAL_LIKELIHOOD = {
    "COOPERATE": 0.15,
    "CONTEND": 0.15,
    "DISTRESS": 0.85,
}

_CONTEND_ACTIONS = frozenset({"CONSUME", "CONTEND", "FAILURE", "REJECTED", "TIMEOUT"})
_DISTRESS_ACTIONS = frozenset({"DISTRESS_SIGNAL", "DISTRESS", "REQUEST_CAPACITY"})


def _clamp_weight(value: float) -> float:
    return float(max(MIN_COOPERATION_WEIGHT, min(MAX_COOPERATION_WEIGHT, value)))


def _is_valid_receipt_hash(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    body = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    if len(body) < 16 or set(body) == {"0"}:
        return False
    try:
        bytes.fromhex(body)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class PeerTopologyEdge:
    """Aresta de topologia por par com pesos de cooperação e isolamento."""

    peer_id: str
    cooperation_weight: float = DEFAULT_COOPERATION_WEIGHT
    isolation_weight: float = DEFAULT_COOPERATION_WEIGHT
    isolated: bool = False
    offering_capacity: bool = False
    success_count: int = 0
    failure_count: int = 0
    last_act: str | None = None
    last_receipt_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "cooperation_weight": round(float(self.cooperation_weight), 6),
            "isolation_weight": round(float(self.isolation_weight), 6),
            "isolated": bool(self.isolated),
            "offering_capacity": bool(self.offering_capacity),
            "success_count": int(self.success_count),
            "failure_count": int(self.failure_count),
            "last_act": self.last_act,
            "last_receipt_hash": self.last_receipt_hash,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> PeerTopologyEdge:
        coop = _clamp_weight(float(payload.get("cooperation_weight", DEFAULT_COOPERATION_WEIGHT)))
        iso = _clamp_weight(float(payload.get("isolation_weight", 1.0 - coop)))
        return cls(
            peer_id=str(payload["peer_id"]),
            cooperation_weight=coop,
            isolation_weight=iso,
            isolated=bool(payload.get("isolated", False)),
            offering_capacity=bool(payload.get("offering_capacity", False)),
            success_count=max(0, int(payload.get("success_count", 0))),
            failure_count=max(0, int(payload.get("failure_count", 0))),
            last_act=None if payload.get("last_act") is None else str(payload["last_act"]),
            last_receipt_hash=(
                None
                if payload.get("last_receipt_hash") is None
                else str(payload["last_receipt_hash"])
            ),
        )


@dataclass(frozen=True)
class TopologySelectionDecision:
    """Decisão executável de adaptação de topologia sujeita ao contrato `ActionGate`."""

    action: str | None
    target_peers: tuple[str, ...]
    proposed_edges: tuple[PeerTopologyEdge, ...]
    peer_weights: dict[str, float] = field(default_factory=dict)
    requires_action_gate: bool = False
    proposal_digest: str = ""
    rationale: str = ""
    gate_approved: bool = False
    receipt_hash: str | None = None
    terminal_state: str = "NO_OP"

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "target_peers": list(self.target_peers),
            "proposed_edges": [edge.to_dict() for edge in self.proposed_edges],
            "peer_weights": {k: round(float(v), 6) for k, v in sorted(self.peer_weights.items())},
            "requires_action_gate": bool(self.requires_action_gate),
            "proposal_digest": self.proposal_digest,
            "rationale": self.rationale,
            "gate_approved": bool(self.gate_approved),
            "receipt_hash": self.receipt_hash,
            "terminal_state": self.terminal_state,
        }


class TopologyActionGateContract(Protocol):
    """Contrato explícito de validação pelo `ActionGate` para mudanças de topologia."""

    def execute_action(self, **kwargs: Any) -> Any: ...


def _require_strict_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{name} deve ser inteiro estrito sob INV-ARKHE-02 (recebido: {type(value).__name__})"
        )
    return value


@dataclass(frozen=True)
class EmergentSignalBudget:
    """Orçamento discreto inteiro (INV-ARKHE-02) para o canal emergente de sinalização."""

    max_symbols: int = DEFAULT_MAX_SYMBOLS
    max_bits: int = DEFAULT_MAX_BITS
    max_drift_bps: int = DEFAULT_MAX_DRIFT_BPS
    max_entropy_bps: int | None = None

    def __post_init__(self) -> None:
        max_symbols = _require_strict_int("max_symbols", self.max_symbols)
        max_bits = _require_strict_int("max_bits", self.max_bits)
        max_drift_bps = _require_strict_int("max_drift_bps", self.max_drift_bps)
        if max_bits < 1 or max_bits > 16:
            raise ValueError(f"max_bits fora do intervalo [1, 16]: {max_bits}")
        if max_symbols < 1 or max_symbols > (1 << max_bits):
            raise ValueError(
                f"max_symbols ({max_symbols}) deve respeitar 1 <= max_symbols <= 2**max_bits ({1 << max_bits})"
            )
        if max_drift_bps < 1 or max_drift_bps > BPS_SCALE:
            raise ValueError(f"max_drift_bps fora do intervalo [1, {BPS_SCALE}]: {max_drift_bps}")
        if self.max_entropy_bps is not None:
            max_entropy_bps = _require_strict_int("max_entropy_bps", self.max_entropy_bps)
            ceiling = max_bits * BPS_SCALE
            if max_entropy_bps < 0 or max_entropy_bps > ceiling:
                raise ValueError(
                    f"max_entropy_bps ({max_entropy_bps}) fora do intervalo [0, {ceiling}]"
                )

    @property
    def effective_max_entropy_bps(self) -> int:
        return (
            self.max_entropy_bps if self.max_entropy_bps is not None else self.max_bits * BPS_SCALE
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "max_symbols": int(self.max_symbols),
            "max_bits": int(self.max_bits),
            "max_drift_bps": int(self.max_drift_bps),
            "max_entropy_bps": int(self.effective_max_entropy_bps),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> EmergentSignalBudget:
        raw_entropy = payload.get("max_entropy_bps")
        return cls(
            max_symbols=int(payload.get("max_symbols", DEFAULT_MAX_SYMBOLS)),
            max_bits=int(payload.get("max_bits", DEFAULT_MAX_BITS)),
            max_drift_bps=int(payload.get("max_drift_bps", DEFAULT_MAX_DRIFT_BPS)),
            max_entropy_bps=None if raw_entropy is None else int(raw_entropy),
        )


@dataclass(frozen=True)
class EmergentSignalProposal:
    """Proposta tipada de atualização do `EmergentSignalCodebook` sujeita ao `ActionGate`."""

    action: str | None
    symbol: str | None
    target_action: str | None
    target_peers: tuple[str, ...]
    proposed_weights_bps: dict[str, dict[str, int]] = field(default_factory=dict)
    delta_bps: int = 0
    symbol_bit_length: int = 0
    codebook_hash_before: str = ""
    codebook_hash_after: str = ""
    budget: EmergentSignalBudget = field(default_factory=EmergentSignalBudget)
    requires_action_gate: bool = False
    proposal_digest: str = ""
    rationale: str = ""
    gate_approved: bool = False
    receipt_hash: str | None = None
    terminal_state: str = "NO_OP"
    budget_violation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "symbol": self.symbol,
            "target_action": self.target_action,
            "target_peers": list(self.target_peers),
            "proposed_weights_bps": {
                sym: {act: int(w) for act, w in sorted(actions.items())}
                for sym, actions in sorted(self.proposed_weights_bps.items())
            },
            "delta_bps": int(self.delta_bps),
            "symbol_bit_length": int(self.symbol_bit_length),
            "codebook_hash_before": self.codebook_hash_before,
            "codebook_hash_after": self.codebook_hash_after,
            "budget": self.budget.to_dict(),
            "requires_action_gate": bool(self.requires_action_gate),
            "proposal_digest": self.proposal_digest,
            "rationale": self.rationale,
            "gate_approved": bool(self.gate_approved),
            "receipt_hash": self.receipt_hash,
            "terminal_state": self.terminal_state,
            "budget_violation": self.budget_violation,
        }


class EmergentSignalCodebook:
    """Canal tipado, limitado e auditável por hash canônico de sinalização aprendida."""

    def __init__(
        self,
        *,
        budget: EmergentSignalBudget | None = None,
        weights_bps: Mapping[str, Mapping[str, int]] | None = None,
        symbol_usage: Mapping[str, int] | None = None,
        revision: int = 0,
        last_receipt_hash: str | None = None,
    ) -> None:
        self.budget: EmergentSignalBudget = budget or EmergentSignalBudget()
        self.weights_bps: dict[str, dict[str, int]] = {}
        if weights_bps is not None:
            for sym, mapping in weights_bps.items():
                cleaned_sym = str(sym).strip()
                if not cleaned_sym:
                    raise ValueError("símbolo de sinalização não pode ser vazio")
                self.weights_bps[cleaned_sym] = {
                    act: max(
                        0,
                        min(
                            BPS_SCALE, _require_strict_int(f"weight[{cleaned_sym}][{act}]", int(w))
                        ),
                    )
                    for act, w in mapping.items()
                    if act in TOPOLOGY_ACTIONS
                }
        if len(self.weights_bps) > self.budget.max_symbols:
            raise ValueError(
                f"codebook excede max_symbols ({len(self.weights_bps)} > {self.budget.max_symbols})"
            )
        self.symbol_usage: dict[str, int] = {
            str(sym).strip(): max(0, int(cnt))
            for sym, cnt in (symbol_usage or {}).items()
            if str(sym).strip()
        }
        self.revision: int = max(0, _require_strict_int("revision", revision))
        self.last_receipt_hash: str | None = last_receipt_hash

    def canonical_hash(self) -> str:
        """Retorna o hash SHA-256 canônico e determinístico do estado atual do codebook."""
        canonical = json.dumps(
            {
                "budget": self.budget.to_dict(),
                "revision": int(self.revision),
                "weights_bps": {
                    sym: {act: int(w) for act, w in sorted(actions.items())}
                    for sym, actions in sorted(self.weights_bps.items())
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def symbol_bit_length(self, symbol: str) -> int:
        """Retorna o comprimento em bits do símbolo segundo representação binária ou índice discreto."""
        cleaned = str(symbol).strip()
        if not cleaned:
            return 0
        raw_bits = cleaned[2:] if cleaned.startswith(("0b", "0B")) else cleaned
        if raw_bits and set(raw_bits) <= {"0", "1"}:
            return len(raw_bits)
        ordered = sorted(set(self.weights_bps.keys()) | {cleaned})
        slot_index = ordered.index(cleaned)
        return max(1, slot_index.bit_length()) if slot_index > 0 else 1

    def entropy_bps(self, usage_override: Mapping[str, int] | None = None) -> int:
        """Calcula a entropia discreta de Shannon em bps (`H * 10_000`) sobre o uso de símbolos."""
        counts = usage_override if usage_override is not None else self.symbol_usage
        positive = [int(c) for c in counts.values() if int(c) > 0]
        total = sum(positive)
        if total <= 0 or len(positive) <= 1:
            return 0
        entropy_bits = -sum((c / total) * math.log2(c / total) for c in positive)
        return int(round(entropy_bits * BPS_SCALE))

    def validate_candidate_update(
        self,
        *,
        symbol: str,
        target_action: str,
        delta_bps: int,
        candidate_weights_bps: Mapping[str, Mapping[str, int]],
        candidate_usage: Mapping[str, int] | None = None,
    ) -> str | None:
        """Valida em modo fail-closed o candidato contra o `EmergentSignalBudget`."""
        cleaned = str(symbol).strip()
        if not cleaned:
            return "invalid_symbol:empty"
        if target_action not in TOPOLOGY_ACTIONS:
            return f"invalid_target_action:{target_action}"
        bit_len = self.symbol_bit_length(cleaned)
        if bit_len <= 0 or bit_len > self.budget.max_bits:
            return f"budget_overflow:max_bits:{bit_len}>{self.budget.max_bits}"
        if len(candidate_weights_bps) > self.budget.max_symbols:
            return f"budget_overflow:max_symbols:{len(candidate_weights_bps)}>{self.budget.max_symbols}"
        if abs(int(delta_bps)) > self.budget.max_drift_bps:
            return (
                f"budget_overflow:max_drift_bps:{abs(int(delta_bps))}>{self.budget.max_drift_bps}"
            )
        entropy = self.entropy_bps(candidate_usage)
        if entropy > self.budget.effective_max_entropy_bps:
            return (
                f"budget_overflow:max_entropy_bps:{entropy}>{self.budget.effective_max_entropy_bps}"
            )
        return None

    def decode_signal(self, symbol: str) -> tuple[str | None, int]:
        """Decodifica símbolo negociado para ação de topologia validada ou `(None, 0)`."""
        cleaned = str(symbol).strip()
        row = self.weights_bps.get(cleaned)
        if not row:
            return (None, 0)
        ranked = sorted(
            ((act, int(w)) for act, w in row.items() if act in TOPOLOGY_ACTIONS),
            key=lambda item: (-item[1], item[0]),
        )
        if not ranked:
            return (None, 0)
        best_action, best_weight = ranked[0]
        second_weight = ranked[1][1] if len(ranked) > 1 else 0
        if best_weight < SIGNAL_ACTIVATION_THRESHOLD_BPS or best_weight <= second_weight:
            return (None, 0)
        return (best_action, best_weight)

    def encode_signal(self, action: str) -> str | None:
        """Seleciona o símbolo aprendido de maior peso para `action`, se acima do limiar."""
        if action not in TOPOLOGY_ACTIONS:
            return None
        best_sym: str | None = None
        best_weight = SIGNAL_ACTIVATION_THRESHOLD_BPS - 1
        for sym in sorted(self.weights_bps.keys()):
            decoded_act, decoded_weight = self.decode_signal(sym)
            if decoded_act == action and decoded_weight > best_weight:
                best_weight = decoded_weight
                best_sym = sym
        return best_sym

    def clone(self) -> EmergentSignalCodebook:
        return EmergentSignalCodebook(
            budget=self.budget,
            weights_bps={sym: dict(actions) for sym, actions in self.weights_bps.items()},
            symbol_usage=dict(self.symbol_usage),
            revision=self.revision,
            last_receipt_hash=self.last_receipt_hash,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget": self.budget.to_dict(),
            "weights_bps": {
                sym: {act: int(w) for act, w in sorted(actions.items())}
                for sym, actions in sorted(self.weights_bps.items())
            },
            "symbol_usage": {sym: int(cnt) for sym, cnt in sorted(self.symbol_usage.items())},
            "revision": int(self.revision),
            "last_receipt_hash": self.last_receipt_hash,
            "canonical_hash": self.canonical_hash(),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> EmergentSignalCodebook:
        raw_budget = payload.get("budget")
        budget = (
            EmergentSignalBudget.from_dict(raw_budget)
            if isinstance(raw_budget, Mapping)
            else EmergentSignalBudget()
        )
        raw_weights = payload.get("weights_bps")
        weights: dict[str, dict[str, int]] = {}
        if isinstance(raw_weights, Mapping):
            for sym, actions in raw_weights.items():
                if isinstance(actions, Mapping):
                    weights[str(sym)] = {
                        str(act): int(w)
                        for act, w in actions.items()
                        if str(act) in TOPOLOGY_ACTIONS
                    }
        raw_usage = payload.get("symbol_usage")
        usage = (
            {str(sym): int(cnt) for sym, cnt in raw_usage.items()}
            if isinstance(raw_usage, Mapping)
            else {}
        )
        last_receipt = payload.get("last_receipt_hash")
        return cls(
            budget=budget,
            weights_bps=weights,
            symbol_usage=usage,
            revision=int(payload.get("revision", 0)),
            last_receipt_hash=None if last_receipt is None else str(last_receipt),
        )


def compute_signal_proposal_digest(
    *,
    action: str | None,
    symbol: str | None,
    target_action: str | None,
    target_peers: tuple[str, ...],
    codebook_hash_before: str,
    codebook_hash_after: str,
    delta_bps: int,
    own_anchor: str,
) -> str:
    """Calcula digest SHA-256 canônico e determinístico da proposta de sinalização emergente."""
    canonical = json.dumps(
        {
            "action": action,
            "symbol": symbol,
            "target_action": target_action,
            "target_peers": list(target_peers),
            "codebook_hash_before": codebook_hash_before,
            "codebook_hash_after": codebook_hash_after,
            "delta_bps": int(delta_bps),
            "own_anchor": own_anchor,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_topology_proposal_digest(
    *,
    action: str | None,
    target_peers: tuple[str, ...],
    proposed_edges: tuple[PeerTopologyEdge, ...],
    own_anchor: str,
) -> str:
    """Calcula digest SHA-256 canônico e determinístico da proposta de topologia."""
    canonical = json.dumps(
        {
            "action": action,
            "own_anchor": own_anchor,
            "target_peers": list(target_peers),
            "proposed_edges": [edge.to_dict() for edge in proposed_edges],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_topology_receipt(
    decision: TopologySelectionDecision | EmergentSignalProposal,
    action_gate_payload: Mapping[str, Any] | None,
) -> bool:
    """Valida em modo fail-closed o recibo do `ActionGate` para topologia ou codebook emergente."""
    if isinstance(decision, TopologySelectionDecision):
        allowed_actions: tuple[str, ...] = TOPOLOGY_ACTIONS
    elif isinstance(decision, EmergentSignalProposal):
        allowed_actions = SIGNAL_ACTIONS
        if decision.budget_violation is not None:
            return False
        if abs(int(decision.delta_bps)) > decision.budget.max_drift_bps:
            return False
        if decision.symbol_bit_length <= 0 or decision.symbol_bit_length > decision.budget.max_bits:
            return False
        if len(decision.proposed_weights_bps) > decision.budget.max_symbols:
            return False
    else:
        return False
    if not decision.requires_action_gate or decision.action not in allowed_actions:
        return False
    if not isinstance(action_gate_payload, Mapping):
        return False
    if action_gate_payload.get("approved") is not True:
        return False
    metadata = action_gate_payload.get("metadata")
    if not isinstance(metadata, Mapping):
        return False
    if metadata.get("terminal_state") != "E_EXEC":
        return False
    if metadata.get("seam_s7_approved") is not True:
        return False
    receipt_hash = action_gate_payload.get("receipt_hash")
    if not _is_valid_receipt_hash(receipt_hash):
        return False
    if decision.receipt_hash is not None and decision.receipt_hash != receipt_hash:
        return False
    return True


def _normalize_signal_feedback(
    signal_feedback: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Normaliza eventos de retroalimentação símbolo->ação por sucesso/falha de coordenação."""
    if signal_feedback is None:
        return []
    raw_items: list[tuple[str | None, Mapping[str, Any]]] = []
    if isinstance(signal_feedback, Mapping):
        for map_peer_id, item in sorted(signal_feedback.items()):
            if isinstance(item, Mapping):
                raw_items.append((str(map_peer_id), item))
    else:
        for item in signal_feedback:
            if isinstance(item, Mapping):
                raw_peer = item.get("peer_id", item.get("id"))
                raw_items.append((None if raw_peer is None else str(raw_peer), item))

    normalized: list[dict[str, Any]] = []
    for peer_id, item in raw_items:
        raw_symbol = item.get("symbol", item.get("signal"))
        symbol = "" if raw_symbol is None else str(raw_symbol).strip()
        raw_target = item.get("target_action", item.get("action"))
        target_action = "" if raw_target is None else str(raw_target).strip().upper()
        explicit_delta = item.get("delta_bps")
        success: bool | None = None
        if isinstance(item.get("success"), bool):
            success = item["success"]
        elif item.get("failed") is True or item.get("failure") is True:
            success = False
        else:
            outcome = str(item.get("outcome", "")).strip().upper()
            if outcome in {"SUCCESS", "OK", "APPROVED", "COOPERATE"}:
                success = True
            elif outcome in {"FAILURE", "FAIL", "FAILED", "TIMEOUT", "REJECTED", "FAULT"}:
                success = False
        if explicit_delta is None and success is None:
            continue
        normalized.append(
            {
                "peer_id": peer_id or "peer",
                "symbol": symbol,
                "target_action": target_action,
                "success": success,
                "delta_bps": None
                if explicit_delta is None
                else _require_strict_int("delta_bps", explicit_delta),
            }
        )
    return normalized


def _normalize_peer_outcomes(
    peer_outcomes: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    """Normaliza histórico incremental de desfechos por par."""
    normalized: dict[str, dict[str, Any]] = {}
    if peer_outcomes is None:
        return normalized

    entries: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(peer_outcomes, Mapping):
        for peer_id, item in peer_outcomes.items():
            if isinstance(item, Mapping):
                entries.append((str(peer_id), item))
    else:
        for item in peer_outcomes:
            if not isinstance(item, Mapping):
                continue
            raw_id = item.get("peer_id", item.get("id"))
            if raw_id is None:
                continue
            entries.append((str(raw_id), item))

    for peer_id, item in entries:
        bucket = normalized.setdefault(
            peer_id,
            {"success": 0, "failure": 0, "distress": False, "contend": False},
        )
        if "successes" in item:
            bucket["success"] += max(0, int(item["successes"]))
        if "failures" in item:
            bucket["failure"] += max(0, int(item["failures"]))
        if item.get("success") is True:
            bucket["success"] += 1
        elif item.get("success") is False:
            bucket["failure"] += 1
        if item.get("failed") is True or item.get("failure") is True:
            bucket["failure"] += 1
        outcome = str(item.get("outcome", "")).strip().upper()
        if outcome in {"SUCCESS", "OK", "APPROVED", "COOPERATE"}:
            bucket["success"] += 1
        elif outcome in {"FAILURE", "FAIL", "FAILED", "TIMEOUT", "REJECTED", "CONTEND", "FAULT"}:
            bucket["failure"] += 1
            if outcome == "CONTEND":
                bucket["contend"] = True
        elif outcome in {"DISTRESS", "DISTRESS_SIGNAL", "OVERLOADED"}:
            bucket["distress"] = True
        action_hint = str(item.get("action", "")).strip().upper()
        if action_hint in _CONTEND_ACTIONS:
            bucket["contend"] = True
        elif action_hint in _DISTRESS_ACTIONS:
            bucket["distress"] = True

    return normalized


class TheoryOfMind:
    def __init__(self, *, signal_budget: EmergentSignalBudget | None = None) -> None:
        self.beliefs: dict[str, np.ndarray] = {}
        self.topology_edges: dict[str, PeerTopologyEdge] = {}
        self.topology_receipts: list[dict[str, Any]] = []
        self.signal_codebook: EmergentSignalCodebook = EmergentSignalCodebook(
            budget=signal_budget or EmergentSignalBudget()
        )
        self.signal_receipts: list[dict[str, Any]] = []
        self.last_observed_signals: dict[str, str] = {}

    def clone(self) -> TheoryOfMind:
        """Cria cópia independente para avaliação counterfactual livre de efeitos colaterais."""
        copy_obj = TheoryOfMind(signal_budget=self.signal_codebook.budget)
        copy_obj.beliefs = {k: v.copy() for k, v in self.beliefs.items()}
        copy_obj.topology_edges = dict(self.topology_edges)
        copy_obj.topology_receipts = [dict(item) for item in self.topology_receipts]
        copy_obj.signal_codebook = self.signal_codebook.clone()
        copy_obj.signal_receipts = [dict(item) for item in self.signal_receipts]
        copy_obj.last_observed_signals = dict(self.last_observed_signals)
        return copy_obj

    def capture_state(self) -> dict[str, Any]:
        """Captura estado serializável para checkpoint/rollback atômico."""
        return {
            "beliefs": {
                agent_id: [float(v) for v in vec.tolist()] for agent_id, vec in self.beliefs.items()
            },
            "topology_edges": {
                peer_id: edge.to_dict() for peer_id, edge in self.topology_edges.items()
            },
            "topology_receipts": [dict(item) for item in self.topology_receipts],
            "signal_codebook": self.signal_codebook.to_dict(),
            "signal_receipts": [dict(item) for item in self.signal_receipts],
            "last_observed_signals": dict(self.last_observed_signals),
        }

    def restore_state(self, state: Mapping[str, Any]) -> None:
        """Restaura estado a partir de checkpoint (suporta também snapshot legado de `beliefs`)."""
        if "beliefs" in state and isinstance(state["beliefs"], Mapping):
            self.beliefs = {
                agent_id: np.asarray(vec, dtype=float) for agent_id, vec in state["beliefs"].items()
            }
            raw_edges = state.get("topology_edges")
            if isinstance(raw_edges, Mapping):
                self.topology_edges = {
                    peer_id: PeerTopologyEdge.from_dict(edge_dict)
                    for peer_id, edge_dict in raw_edges.items()
                    if isinstance(edge_dict, Mapping)
                }
            else:
                self.topology_edges = {}
            raw_receipts = state.get("topology_receipts")
            self.topology_receipts = (
                [dict(item) for item in raw_receipts if isinstance(item, Mapping)]
                if isinstance(raw_receipts, list)
                else []
            )
            raw_codebook = state.get("signal_codebook")
            if isinstance(raw_codebook, Mapping):
                self.signal_codebook = EmergentSignalCodebook.from_dict(raw_codebook)
            else:
                self.signal_codebook = EmergentSignalCodebook(budget=self.signal_codebook.budget)
            raw_sig_receipts = state.get("signal_receipts")
            self.signal_receipts = (
                [dict(item) for item in raw_sig_receipts if isinstance(item, Mapping)]
                if isinstance(raw_sig_receipts, list)
                else []
            )
            raw_last_signals = state.get("last_observed_signals")
            self.last_observed_signals = (
                {str(k): str(v) for k, v in raw_last_signals.items()}
                if isinstance(raw_last_signals, Mapping)
                else {}
            )
            return

        # Compatibilidade retroativa com formato legado `{agent_id: [p0, p1, p2]}`.
        self.beliefs = {agent_id: np.asarray(vec, dtype=float) for agent_id, vec in state.items()}
        self.topology_edges = {}
        self.topology_receipts = []
        self.signal_codebook = EmergentSignalCodebook(budget=self.signal_codebook.budget)
        self.signal_receipts = []
        self.last_observed_signals = {}

    def observe(
        self,
        agent_id: str,
        load: float,
        action: str = "",
        *,
        signal: str | None = None,
    ) -> dict[str, Any]:
        posterior = self.beliefs.get(agent_id, np.full(3, 1.0 / 3.0))
        cleaned_action = str(action).strip().upper()
        decoded_signal_action: str | None = None
        decoded_signal_weight_bps = 0
        if signal is not None and str(signal).strip():
            cleaned_signal = str(signal).strip()
            self.last_observed_signals[agent_id] = cleaned_signal
            decoded_signal_action, decoded_signal_weight_bps = self.signal_codebook.decode_signal(
                cleaned_signal
            )
        else:
            self.last_observed_signals.pop(agent_id, None)

        if decoded_signal_action == "ISOLATE_PEER" or cleaned_action in _CONTEND_ACTIONS:
            likelihood = np.array(
                [_CONTEND_ACTION_LIKELIHOOD[intent] for intent in INTENTS],
                dtype=float,
            )
        elif decoded_signal_action == "OFFER_CAPACITY":
            likelihood = np.array(
                [_DISTRESS_SIGNAL_LIKELIHOOD[intent] for intent in INTENTS],
                dtype=float,
            )
        else:
            high = load >= 0.7 or cleaned_action in _DISTRESS_ACTIONS
            likelihood = np.array(
                [_LIKELIHOOD[intent][0 if high else 1] for intent in INTENTS],
                dtype=float,
            )
        posterior = posterior * likelihood
        total = float(posterior.sum())
        if total <= 0.0:
            posterior = np.full(3, 1.0 / 3.0)
        else:
            posterior = posterior / total
        self.beliefs[agent_id] = posterior
        index = int(np.argmax(posterior))
        return {
            "agent_id": agent_id,
            "intent": INTENTS[index],
            "posterior": {name: float(posterior[i]) for i, name in enumerate(INTENTS)},
            "decoded_signal_action": decoded_signal_action,
            "decoded_signal_weight_bps": decoded_signal_weight_bps,
        }

    def social_act(self, own_anchor: str) -> str | None:
        if own_anchor == "CRITICAL_STRESS":
            return None
        signal_isolate = False
        signal_offer = False
        for peer_id, raw_sig in self.last_observed_signals.items():
            decoded_act, _weight = self.signal_codebook.decode_signal(raw_sig)
            if decoded_act == "ISOLATE_PEER":
                signal_isolate = True
            elif decoded_act == "OFFER_CAPACITY":
                edge = self.topology_edges.get(peer_id)
                if edge is None or not edge.isolated:
                    signal_offer = True
        if signal_isolate:
            return "ISOLATE_PEER"
        if signal_offer:
            return "OFFER_CAPACITY"

        distressed = False
        contending = False
        for peer_id, posterior in self.beliefs.items():
            edge = self.topology_edges.get(peer_id)
            intent = INTENTS[int(np.argmax(posterior))]
            if edge is not None and edge.isolated:
                contending = True
                continue
            distressed = distressed or intent == "DISTRESS"
            contending = contending or intent == "CONTEND"
        if distressed:
            return "OFFER_CAPACITY"
        if contending:
            return "ISOLATE_PEER"
        if any(edge.isolated for edge in self.topology_edges.values()):
            return "ISOLATE_PEER"
        if any(edge.offering_capacity for edge in self.topology_edges.values()):
            return "OFFER_CAPACITY"
        return None

    def cooperation_weights(self) -> dict[str, float]:
        """Retorna a tabela atual de pesos de cooperação por par."""
        weights: dict[str, float] = {}
        for peer_id in sorted(set(self.beliefs) | set(self.topology_edges)):
            edge = self.topology_edges.get(peer_id)
            if edge is not None:
                weights[peer_id] = 0.0 if edge.isolated else _clamp_weight(edge.cooperation_weight)
            else:
                posterior = self.beliefs[peer_id]
                raw_coop = float(posterior[0] + 0.5 * posterior[2] - 0.6 * posterior[1])
                weights[peer_id] = _clamp_weight(raw_coop)
        return weights

    def isolation_weights(self) -> dict[str, float]:
        """Retorna a tabela atual de pesos de isolamento por par (`1.0 - cooperation_weight`)."""
        return {
            peer_id: round(1.0 - weight, 6)
            for peer_id, weight in self.cooperation_weights().items()
        }

    def select_delegation_peer(
        self,
        *,
        candidate_peers: Sequence[str] | None = None,
        peer_weights: Mapping[str, float] | None = None,
    ) -> str | None:
        """Seleciona o par de maior peso de cooperação dentre pares não isolados."""
        weights = dict(peer_weights) if peer_weights is not None else self.cooperation_weights()
        pool = list(candidate_peers) if candidate_peers is not None else sorted(weights.keys())
        best_peer: str | None = None
        best_weight = 0.0
        for peer_id in pool:
            edge = self.topology_edges.get(peer_id)
            if edge is not None and edge.isolated:
                continue
            weight = float(weights.get(peer_id, DEFAULT_COOPERATION_WEIGHT))
            if weight > best_weight:
                best_weight = weight
                best_peer = peer_id
        return best_peer

    def propose_topology_update(
        self,
        peer_outcomes: Sequence[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]] | None = None,
        *,
        own_anchor: str = "NOMINAL_ACTIVE",
    ) -> TopologySelectionDecision:
        """Propõe adaptação de topologia multiagente sujeita à validação pelo `ActionGate`.

        Não muta `self.topology_edges`: a efetivação ocorre exclusivamente via
        `apply_topology_update(..., gate_approved=True, receipt_hash=...)`.
        """
        outcomes = _normalize_peer_outcomes(peer_outcomes)
        all_peers = sorted(set(self.beliefs) | set(self.topology_edges) | set(outcomes))
        if own_anchor == "CRITICAL_STRESS" or not all_peers:
            existing_edges = tuple(self.topology_edges[p] for p in sorted(self.topology_edges))
            existing_weights = self.cooperation_weights()
            rationale = (
                "viability_critical_overrides_social_topology"
                if own_anchor == "CRITICAL_STRESS"
                else "no_peers_observed"
            )
            digest = compute_topology_proposal_digest(
                action=None,
                target_peers=(),
                proposed_edges=existing_edges,
                own_anchor=own_anchor,
            )
            return TopologySelectionDecision(
                action=None,
                target_peers=(),
                proposed_edges=existing_edges,
                peer_weights=existing_weights,
                requires_action_gate=False,
                proposal_digest=digest,
                rationale=rationale,
                gate_approved=False,
                receipt_hash=None,
                terminal_state="NO_OP",
            )

        proposed_edges: list[PeerTopologyEdge] = []
        isolate_targets: list[str] = []
        offer_targets: list[str] = []
        peer_weights: dict[str, float] = {}

        for peer_id in all_peers:
            prev = self.topology_edges.get(peer_id, PeerTopologyEdge(peer_id=peer_id))
            delta = outcomes.get(
                peer_id, {"success": 0, "failure": 0, "distress": False, "contend": False}
            )
            total_success = prev.success_count + int(delta["success"])
            total_failure = prev.failure_count + int(delta["failure"])
            reliability = (total_success + 1.0) / (total_success + total_failure + 2.0)

            posterior = self.beliefs.get(peer_id)
            if posterior is not None:
                intent = INTENTS[int(np.argmax(posterior))]
                if intent == "DISTRESS" and total_failure == 0:
                    belief_coop = _clamp_weight(float(posterior[0] + 0.85 * posterior[2]))
                else:
                    belief_coop = _clamp_weight(
                        float(posterior[0] + 0.55 * posterior[2] - 0.85 * posterior[1])
                    )
            else:
                intent = "COOPERATE"
                belief_coop = DEFAULT_COOPERATION_WEIGHT

            if total_success + total_failure > 0:
                coop_weight = _clamp_weight(0.65 * reliability + 0.35 * belief_coop)
            else:
                coop_weight = belief_coop
            iso_weight = _clamp_weight(1.0 - coop_weight)

            failure_triggered = (
                intent == "CONTEND"
                or bool(delta["contend"])
                or (total_failure >= 2 and reliability <= 0.40)
                or (intent != "DISTRESS" and iso_weight >= ISOLATION_WEIGHT_THRESHOLD)
            )
            distress_triggered = (
                not failure_triggered
                and not prev.isolated
                and (intent == "DISTRESS" or bool(delta["distress"]))
            )
            recovered = (
                prev.isolated
                and not failure_triggered
                and total_success > total_failure
                and reliability >= RECOVERY_COOPERATION_THRESHOLD
            )

            if failure_triggered:
                final_coop = (
                    0.0 if (total_failure >= 2 or intent == "CONTEND") else min(coop_weight, 0.15)
                )
                final_iso = _clamp_weight(1.0 - final_coop)
                edge = PeerTopologyEdge(
                    peer_id=peer_id,
                    cooperation_weight=final_coop,
                    isolation_weight=final_iso,
                    isolated=True,
                    offering_capacity=False,
                    success_count=total_success,
                    failure_count=total_failure,
                    last_act="ISOLATE_PEER",
                    last_receipt_hash=prev.last_receipt_hash,
                )
                if (
                    not prev.isolated
                    or delta["failure"] > 0
                    or delta["contend"]
                    or intent == "CONTEND"
                ):
                    isolate_targets.append(peer_id)
            elif distress_triggered:
                final_coop = max(coop_weight, 0.72)
                final_iso = _clamp_weight(1.0 - final_coop)
                edge = PeerTopologyEdge(
                    peer_id=peer_id,
                    cooperation_weight=final_coop,
                    isolation_weight=final_iso,
                    isolated=False,
                    offering_capacity=True,
                    success_count=total_success,
                    failure_count=total_failure,
                    last_act="OFFER_CAPACITY",
                    last_receipt_hash=prev.last_receipt_hash,
                )
                offer_targets.append(peer_id)
            else:
                is_isolated = False if recovered else prev.isolated
                final_coop = 0.0 if is_isolated else coop_weight
                final_iso = _clamp_weight(1.0 - final_coop)
                edge = PeerTopologyEdge(
                    peer_id=peer_id,
                    cooperation_weight=final_coop,
                    isolation_weight=final_iso,
                    isolated=is_isolated,
                    offering_capacity=False,
                    success_count=total_success,
                    failure_count=total_failure,
                    last_act=None if recovered else prev.last_act,
                    last_receipt_hash=prev.last_receipt_hash,
                )

            proposed_edges.append(edge)
            peer_weights[peer_id] = 0.0 if edge.isolated else edge.cooperation_weight

        if isolate_targets:
            action: str | None = "ISOLATE_PEER"
            target_peers = tuple(isolate_targets)
            rationale = f"isolate_unreliable_or_contending_peers:{','.join(target_peers)}"
        elif offer_targets:
            action = "OFFER_CAPACITY"
            target_peers = tuple(offer_targets)
            rationale = f"offer_capacity_to_distressed_peers:{','.join(target_peers)}"
        else:
            action = None
            target_peers = ()
            rationale = "topology_weights_steady"

        requires_gate = action in TOPOLOGY_ACTIONS
        edges_tuple = tuple(proposed_edges)
        digest = compute_topology_proposal_digest(
            action=action,
            target_peers=target_peers,
            proposed_edges=edges_tuple,
            own_anchor=own_anchor,
        )
        return TopologySelectionDecision(
            action=action,
            target_peers=target_peers,
            proposed_edges=edges_tuple,
            peer_weights=peer_weights,
            requires_action_gate=requires_gate,
            proposal_digest=digest,
            rationale=rationale,
            gate_approved=False,
            receipt_hash=None,
            terminal_state="PENDING" if requires_gate else "NO_OP",
        )

    def apply_topology_update(
        self,
        decision: TopologySelectionDecision,
        *,
        gate_approved: bool,
        receipt_hash: str | None = None,
    ) -> TopologySelectionDecision:
        """Efetiva uma proposta de topologia em modo fail-closed após validação do `ActionGate`."""
        if decision.requires_action_gate:
            if not gate_approved or not _is_valid_receipt_hash(receipt_hash):
                return replace(
                    decision,
                    gate_approved=False,
                    receipt_hash=None,
                    terminal_state="G_FAIL",
                )
            committed_edges: list[PeerTopologyEdge] = []
            for edge in decision.proposed_edges:
                updated = (
                    replace(edge, last_receipt_hash=receipt_hash)
                    if edge.peer_id in decision.target_peers
                    else edge
                )
                self.topology_edges[updated.peer_id] = updated
                committed_edges.append(updated)
            finalized = replace(
                decision,
                proposed_edges=tuple(committed_edges),
                gate_approved=True,
                receipt_hash=receipt_hash,
                terminal_state="E_EXEC",
            )
            self.topology_receipts.append(
                {
                    "action": finalized.action,
                    "target_peers": list(finalized.target_peers),
                    "proposal_digest": finalized.proposal_digest,
                    "receipt_hash": finalized.receipt_hash,
                    "terminal_state": finalized.terminal_state,
                }
            )
            return finalized

        # Sem mudança de topologia (`ISOLATE_PEER`/`OFFER_CAPACITY`): atualiza apenas contadores de pares já não isolados.
        for edge in decision.proposed_edges:
            prev = self.topology_edges.get(edge.peer_id)
            if prev is not None and (
                prev.isolated != edge.isolated or prev.offering_capacity != edge.offering_capacity
            ):
                continue
            self.topology_edges[edge.peer_id] = edge
        return replace(decision, gate_approved=False, receipt_hash=None, terminal_state="NO_OP")

    def propose_signal_update(
        self,
        signal_feedback: Sequence[Mapping[str, Any]]
        | Mapping[str, Mapping[str, Any]]
        | None = None,
        *,
        own_anchor: str = "NOMINAL_ACTIVE",
        step_bps: int = 1_500,
    ) -> EmergentSignalProposal:
        """Propõe atualização limitada do `EmergentSignalCodebook` sujeita ao `ActionGate`.

        Não muta `self.signal_codebook`: a efetivação ocorre exclusivamente via
        `apply_signal_update(..., gate_approved=True, receipt_hash=...)`.
        """
        step_int = _require_strict_int("step_bps", step_bps)
        if step_int <= 0:
            raise ValueError(f"step_bps deve ser positivo: {step_int}")

        hash_before = self.signal_codebook.canonical_hash()
        current_weights = {
            sym: dict(actions) for sym, actions in self.signal_codebook.weights_bps.items()
        }
        items = _normalize_signal_feedback(signal_feedback)

        if own_anchor == "CRITICAL_STRESS" or not items:
            rationale = (
                "viability_critical_overrides_emergent_signal"
                if own_anchor == "CRITICAL_STRESS"
                else "no_signal_feedback"
            )
            digest = compute_signal_proposal_digest(
                action=None,
                symbol=None,
                target_action=None,
                target_peers=(),
                codebook_hash_before=hash_before,
                codebook_hash_after=hash_before,
                delta_bps=0,
                own_anchor=own_anchor,
            )
            return EmergentSignalProposal(
                action=None,
                symbol=None,
                target_action=None,
                target_peers=(),
                proposed_weights_bps=current_weights,
                delta_bps=0,
                symbol_bit_length=0,
                codebook_hash_before=hash_before,
                codebook_hash_after=hash_before,
                budget=self.signal_codebook.budget,
                requires_action_gate=False,
                proposal_digest=digest,
                rationale=rationale,
                gate_approved=False,
                receipt_hash=None,
                terminal_state="NO_OP",
                budget_violation=None,
            )

        candidate_weights = {sym: dict(actions) for sym, actions in current_weights.items()}
        candidate_usage = dict(self.signal_codebook.symbol_usage)
        target_peers: list[str] = []
        last_symbol: str | None = None
        last_target_action: str | None = None
        max_abs_delta = 0
        signed_primary_delta = 0

        for item in items:
            peer_id = str(item["peer_id"])
            symbol = str(item["symbol"])
            target_action = str(item["target_action"])
            raw_delta = item["delta_bps"]
            if raw_delta is not None:
                delta_bps = int(raw_delta)
            else:
                delta_bps = step_int if item["success"] is True else -step_int

            row = candidate_weights.setdefault(
                symbol,
                {act: DEFAULT_SIGNAL_WEIGHT_BPS for act in TOPOLOGY_ACTIONS},
            )
            if target_action in TOPOLOGY_ACTIONS:
                old_w = int(row.get(target_action, DEFAULT_SIGNAL_WEIGHT_BPS))
                new_w = max(0, min(BPS_SCALE, old_w + delta_bps))
                row[target_action] = new_w
                if delta_bps > 0:
                    competing_decay = max(1, delta_bps // 2)
                    for other_act in TOPOLOGY_ACTIONS:
                        if other_act != target_action:
                            other_old = int(row.get(other_act, DEFAULT_SIGNAL_WEIGHT_BPS))
                            row[other_act] = max(0, other_old - competing_decay)

            if symbol:
                candidate_usage[symbol] = candidate_usage.get(symbol, 0) + 1

            violation = self.signal_codebook.validate_candidate_update(
                symbol=symbol,
                target_action=target_action,
                delta_bps=delta_bps,
                candidate_weights_bps=candidate_weights,
                candidate_usage=candidate_usage,
            )
            if violation is not None:
                bit_len = self.signal_codebook.symbol_bit_length(symbol) if symbol else 0
                digest = compute_signal_proposal_digest(
                    action=None,
                    symbol=symbol or None,
                    target_action=target_action or None,
                    target_peers=tuple(sorted(set(target_peers) | {peer_id})),
                    codebook_hash_before=hash_before,
                    codebook_hash_after=hash_before,
                    delta_bps=delta_bps,
                    own_anchor=own_anchor,
                )
                return EmergentSignalProposal(
                    action=None,
                    symbol=symbol or None,
                    target_action=target_action or None,
                    target_peers=tuple(sorted(set(target_peers) | {peer_id})),
                    proposed_weights_bps=current_weights,
                    delta_bps=delta_bps,
                    symbol_bit_length=bit_len,
                    codebook_hash_before=hash_before,
                    codebook_hash_after=hash_before,
                    budget=self.signal_codebook.budget,
                    requires_action_gate=False,
                    proposal_digest=digest,
                    rationale=f"fail_closed:{violation}",
                    gate_approved=False,
                    receipt_hash=None,
                    terminal_state="G_FAIL",
                    budget_violation=violation,
                )

            if peer_id not in target_peers:
                target_peers.append(peer_id)
            last_symbol = symbol
            last_target_action = target_action
            if abs(delta_bps) >= max_abs_delta:
                max_abs_delta = abs(delta_bps)
                signed_primary_delta = delta_bps

        # Verifica drift acumulado por símbolo contra max_drift_bps.
        for sym, actions in candidate_weights.items():
            prev_row = current_weights.get(
                sym, {act: DEFAULT_SIGNAL_WEIGHT_BPS for act in TOPOLOGY_ACTIONS}
            )
            for act in TOPOLOGY_ACTIONS:
                cum_delta = abs(
                    int(actions.get(act, DEFAULT_SIGNAL_WEIGHT_BPS))
                    - int(prev_row.get(act, DEFAULT_SIGNAL_WEIGHT_BPS))
                )
                if cum_delta > self.signal_codebook.budget.max_drift_bps:
                    violation = f"budget_overflow:max_drift_bps:{cum_delta}>{self.signal_codebook.budget.max_drift_bps}"
                    bit_len = (
                        self.signal_codebook.symbol_bit_length(last_symbol) if last_symbol else 0
                    )
                    digest = compute_signal_proposal_digest(
                        action=None,
                        symbol=last_symbol,
                        target_action=last_target_action,
                        target_peers=tuple(sorted(target_peers)),
                        codebook_hash_before=hash_before,
                        codebook_hash_after=hash_before,
                        delta_bps=cum_delta,
                        own_anchor=own_anchor,
                    )
                    return EmergentSignalProposal(
                        action=None,
                        symbol=last_symbol,
                        target_action=last_target_action,
                        target_peers=tuple(sorted(target_peers)),
                        proposed_weights_bps=current_weights,
                        delta_bps=cum_delta,
                        symbol_bit_length=bit_len,
                        codebook_hash_before=hash_before,
                        codebook_hash_after=hash_before,
                        budget=self.signal_codebook.budget,
                        requires_action_gate=False,
                        proposal_digest=digest,
                        rationale=f"fail_closed:{violation}",
                        gate_approved=False,
                        receipt_hash=None,
                        terminal_state="G_FAIL",
                        budget_violation=violation,
                    )

        if candidate_weights == current_weights:
            digest = compute_signal_proposal_digest(
                action=None,
                symbol=last_symbol,
                target_action=last_target_action,
                target_peers=tuple(sorted(target_peers)),
                codebook_hash_before=hash_before,
                codebook_hash_after=hash_before,
                delta_bps=0,
                own_anchor=own_anchor,
            )
            return EmergentSignalProposal(
                action=None,
                symbol=last_symbol,
                target_action=last_target_action,
                target_peers=tuple(sorted(target_peers)),
                proposed_weights_bps=current_weights,
                delta_bps=0,
                symbol_bit_length=(
                    self.signal_codebook.symbol_bit_length(last_symbol) if last_symbol else 0
                ),
                codebook_hash_before=hash_before,
                codebook_hash_after=hash_before,
                budget=self.signal_codebook.budget,
                requires_action_gate=False,
                proposal_digest=digest,
                rationale="signal_codebook_steady",
                gate_approved=False,
                receipt_hash=None,
                terminal_state="NO_OP",
                budget_violation=None,
            )

        candidate_codebook = EmergentSignalCodebook(
            budget=self.signal_codebook.budget,
            weights_bps=candidate_weights,
            symbol_usage=candidate_usage,
            revision=self.signal_codebook.revision + 1,
            last_receipt_hash=self.signal_codebook.last_receipt_hash,
        )
        hash_after = candidate_codebook.canonical_hash()
        peers_tuple = tuple(sorted(target_peers))
        bit_len = self.signal_codebook.symbol_bit_length(last_symbol) if last_symbol else 0
        digest = compute_signal_proposal_digest(
            action="UPDATE_SIGNAL_CODEBOOK",
            symbol=last_symbol,
            target_action=last_target_action,
            target_peers=peers_tuple,
            codebook_hash_before=hash_before,
            codebook_hash_after=hash_after,
            delta_bps=signed_primary_delta,
            own_anchor=own_anchor,
        )
        return EmergentSignalProposal(
            action="UPDATE_SIGNAL_CODEBOOK",
            symbol=last_symbol,
            target_action=last_target_action,
            target_peers=peers_tuple,
            proposed_weights_bps=candidate_weights,
            delta_bps=signed_primary_delta,
            symbol_bit_length=bit_len,
            codebook_hash_before=hash_before,
            codebook_hash_after=hash_after,
            budget=self.signal_codebook.budget,
            requires_action_gate=True,
            proposal_digest=digest,
            rationale=f"update_emergent_signal:{last_symbol}->{last_target_action}",
            gate_approved=False,
            receipt_hash=None,
            terminal_state="PENDING",
            budget_violation=None,
        )

    def apply_signal_update(
        self,
        proposal: EmergentSignalProposal,
        *,
        gate_approved: bool,
        receipt_hash: str | None = None,
    ) -> EmergentSignalProposal:
        """Efetiva proposta de sinalização em modo fail-closed após aprovação do `ActionGate`."""
        if proposal.budget_violation is not None:
            return replace(
                proposal,
                gate_approved=False,
                receipt_hash=None,
                terminal_state="G_FAIL",
            )
        if proposal.requires_action_gate:
            if (
                not gate_approved
                or not _is_valid_receipt_hash(receipt_hash)
                or proposal.codebook_hash_before != self.signal_codebook.canonical_hash()
                or proposal.symbol is None
                or proposal.target_action is None
            ):
                return replace(
                    proposal,
                    gate_approved=False,
                    receipt_hash=None,
                    terminal_state="G_FAIL",
                )
            next_usage = dict(self.signal_codebook.symbol_usage)
            next_usage[proposal.symbol] = next_usage.get(proposal.symbol, 0) + 1
            violation = self.signal_codebook.validate_candidate_update(
                symbol=proposal.symbol,
                target_action=proposal.target_action,
                delta_bps=proposal.delta_bps,
                candidate_weights_bps=proposal.proposed_weights_bps,
                candidate_usage=next_usage,
            )
            if violation is not None:
                return replace(
                    proposal,
                    gate_approved=False,
                    receipt_hash=None,
                    terminal_state="G_FAIL",
                    budget_violation=violation,
                )

            self.signal_codebook = EmergentSignalCodebook(
                budget=self.signal_codebook.budget,
                weights_bps=proposal.proposed_weights_bps,
                symbol_usage=next_usage,
                revision=self.signal_codebook.revision + 1,
                last_receipt_hash=receipt_hash,
            )
            finalized = replace(
                proposal,
                codebook_hash_after=self.signal_codebook.canonical_hash(),
                gate_approved=True,
                receipt_hash=receipt_hash,
                terminal_state="E_EXEC",
            )
            self.signal_receipts.append(
                {
                    "action": finalized.action,
                    "symbol": finalized.symbol,
                    "target_action": finalized.target_action,
                    "target_peers": list(finalized.target_peers),
                    "codebook_hash_before": finalized.codebook_hash_before,
                    "codebook_hash_after": finalized.codebook_hash_after,
                    "proposal_digest": finalized.proposal_digest,
                    "receipt_hash": finalized.receipt_hash,
                    "terminal_state": finalized.terminal_state,
                }
            )
            return finalized

        return replace(proposal, gate_approved=False, receipt_hash=None, terminal_state="NO_OP")

    def social_planning_context(
        self,
        own_anchor: str,
        *,
        proposal: TopologySelectionDecision | None = None,
    ) -> dict[str, Any]:
        """Constrói o contexto social ativo consumido por `decide()` e `HierarchicalPlanner`."""
        act = (
            proposal.action
            if (proposal is not None and proposal.action in TOPOLOGY_ACTIONS)
            else self.social_act(own_anchor)
        )
        peer_weights = (
            dict(proposal.peer_weights)
            if (proposal is not None and proposal.peer_weights)
            else self.cooperation_weights()
        )
        iso_weights = {peer_id: round(1.0 - w, 6) for peer_id, w in peer_weights.items()}
        selected_peer = self.select_delegation_peer(peer_weights=peer_weights)

        action_bias: dict[str, float] = {}
        emitted_signal: str | None = None
        if own_anchor != "CRITICAL_STRESS" and act in TOPOLOGY_ACTIONS:
            emitted_signal = self.signal_codebook.encode_signal(act)
            if act == "ISOLATE_PEER":
                isolation_pressure = max(iso_weights.values(), default=0.8)
                strength = max(0.5, isolation_pressure)
                action_bias = {
                    "MAINTAIN_STEADY_STATE": round(30.0 * strength, 6),
                    "OPTIMIZE_CONGESTION": round(-20.0 * strength, 6),
                    "COLLECT_METRICS": round(5.0 * strength, 6),
                }
            elif act == "OFFER_CAPACITY":
                coop_pressure = max(peer_weights.values(), default=0.75)
                strength = max(0.5, coop_pressure)
                action_bias = {
                    "OPTIMIZE_CONGESTION": round(35.0 * strength, 6),
                    "MAINTAIN_STEADY_STATE": round(-20.0 * strength, 6),
                    "COLLECT_METRICS": round(-10.0 * strength, 6),
                }

        return {
            "act": act,
            "action_bias": action_bias,
            "peer_weights": peer_weights,
            "isolation_weights": iso_weights,
            "selected_delegation_peer": selected_peer,
            "target_peers": list(proposal.target_peers) if proposal is not None else [],
            "emitted_signal": emitted_signal,
            "codebook_hash": self.signal_codebook.canonical_hash(),
            "signal_budget": self.signal_codebook.budget.to_dict(),
        }


# ---------------------------------------------------------------------------
# Contratos públicos — Dimensão E (E1: Cooperação Descentralizada,
# E4: Interoperabilidade e Comunicação Assimétrica Heterogênea)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HeterogeneousAgentProfile:
    """Perfil heterogêneo e assimétrico de um agente na rede multiagente (E4)."""

    agent_id: str
    role: str = "peer_worker"
    supported_actions: tuple[str, ...] = TOPOLOGY_ACTIONS
    observation_schema: tuple[str, ...] = ("load", "signal")
    signal_budget: EmergentSignalBudget = field(default_factory=EmergentSignalBudget)
    schema_version: str = HETEROGENEOUS_SCHEMA_VERSION
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    trusted_sender_digest: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.agent_id, str) or not self.agent_id.strip():
            raise ValueError("FAIL_CLOSED: agent_id não pode ser vazio")
        if not isinstance(self.role, str) or not self.role.strip():
            raise ValueError("FAIL_CLOSED: role não pode ser vazio")
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ValueError("FAIL_CLOSED: schema_version não pode ser vazio")
        max_bytes = _require_strict_int("max_payload_bytes", self.max_payload_bytes)
        if max_bytes <= 0:
            raise ValueError("FAIL_CLOSED: max_payload_bytes deve ser > 0")
        if not self.supported_actions:
            raise ValueError("FAIL_CLOSED: supported_actions não pode ser vazio")
        if not self.observation_schema:
            raise ValueError("FAIL_CLOSED: observation_schema não pode ser vazio")
        if not self.trusted_sender_digest:
            derived = self.canonical_digest()
            object.__setattr__(self, "trusted_sender_digest", derived)

    def supports_action(self, action: str) -> bool:
        return action in self.supported_actions

    def canonical_digest(self) -> str:
        payload = {
            "agent_id": self.agent_id,
            "max_payload_bytes": self.max_payload_bytes,
            "observation_schema": list(self.observation_schema),
            "role": self.role,
            "schema_version": self.schema_version,
            "signal_budget": self.signal_budget.to_dict(),
            "supported_actions": list(self.supported_actions),
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(b"ARKHE:SOCIAL:HETEROGENEOUS_PROFILE:v1\x00" + raw).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "max_payload_bytes": self.max_payload_bytes,
            "observation_schema": list(self.observation_schema),
            "role": self.role,
            "schema_version": self.schema_version,
            "signal_budget": self.signal_budget.to_dict(),
            "supported_actions": list(self.supported_actions),
            "trusted_sender_digest": self.trusted_sender_digest,
        }


@dataclass(frozen=True)
class AsymmetricSignalEnvelope:
    """Envelope tipado para troca de sinais emergentes entre agentes heterogêneos (E4)."""

    envelope_id: str
    sender_id: str
    receiver_id: str
    symbol: str
    declared_intent: str
    sender_schema_version: str
    sender_codebook_hash: str
    sender_auth_digest: str
    payload: dict[str, Any] = field(default_factory=dict)
    round_index: int = 0

    def canonical_payload_bytes(self) -> int:
        raw = json.dumps(self.payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return len(raw)

    @staticmethod
    def compute_auth_digest(
        *,
        envelope_id: str,
        sender_id: str,
        receiver_id: str,
        symbol: str,
        declared_intent: str,
        sender_schema_version: str,
        sender_codebook_hash: str,
        trusted_sender_digest: str,
        payload: Mapping[str, Any],
        round_index: int,
    ) -> str:
        body = {
            "declared_intent": declared_intent,
            "envelope_id": envelope_id,
            "payload": dict(payload),
            "receiver_id": receiver_id,
            "round_index": _require_strict_int("round_index", round_index),
            "sender_codebook_hash": sender_codebook_hash,
            "sender_id": sender_id,
            "sender_schema_version": sender_schema_version,
            "symbol": symbol,
            "trusted_sender_digest": trusted_sender_digest,
        }
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(b"ARKHE:SOCIAL:ASYMMETRIC_ENVELOPE:v1\x00" + raw).hexdigest()

    @classmethod
    def create_signed(
        cls,
        *,
        envelope_id: str,
        sender_profile: HeterogeneousAgentProfile,
        receiver_id: str,
        symbol: str,
        sender_codebook_hash: str,
        payload: Mapping[str, Any] | None = None,
        declared_intent: str = "",
        round_index: int = 0,
    ) -> AsymmetricSignalEnvelope:
        payload_dict = dict(payload or {})
        digest = cls.compute_auth_digest(
            envelope_id=envelope_id,
            sender_id=sender_profile.agent_id,
            receiver_id=receiver_id,
            symbol=symbol,
            declared_intent=declared_intent,
            sender_schema_version=sender_profile.schema_version,
            sender_codebook_hash=sender_codebook_hash,
            trusted_sender_digest=sender_profile.trusted_sender_digest,
            payload=payload_dict,
            round_index=round_index,
        )
        return cls(
            envelope_id=envelope_id,
            sender_id=sender_profile.agent_id,
            receiver_id=receiver_id,
            symbol=symbol,
            declared_intent=declared_intent,
            sender_schema_version=sender_profile.schema_version,
            sender_codebook_hash=sender_codebook_hash,
            sender_auth_digest=digest,
            payload=payload_dict,
            round_index=round_index,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "declared_intent": self.declared_intent,
            "envelope_id": self.envelope_id,
            "payload": dict(self.payload),
            "receiver_id": self.receiver_id,
            "round_index": self.round_index,
            "sender_auth_digest": self.sender_auth_digest,
            "sender_codebook_hash": self.sender_codebook_hash,
            "sender_id": self.sender_id,
            "sender_schema_version": self.sender_schema_version,
            "symbol": self.symbol,
        }


@dataclass(frozen=True)
class SignalTranslationResult:
    """Resultado auditável da tradução/validação heterogênea sob `ActionGate` (E4)."""

    accepted: bool
    sender_id: str
    receiver_id: str
    source_symbol: str
    translated_symbol: str | None
    resolved_action: str | None
    gate_approved: bool
    receipt_hash: str | None
    terminal_state: str
    rejection_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": bool(self.accepted),
            "gate_approved": bool(self.gate_approved),
            "receipt_hash": self.receipt_hash,
            "receiver_id": self.receiver_id,
            "rejection_reason": self.rejection_reason,
            "resolved_action": self.resolved_action,
            "sender_id": self.sender_id,
            "source_symbol": self.source_symbol,
            "terminal_state": self.terminal_state,
            "translated_symbol": self.translated_symbol,
        }


@dataclass(frozen=True)
class PeerGossipMessage:
    """Mensagem P2P local de fofoca/quórum trocada entre vizinhos sem nó central (E1)."""

    sender_id: str
    receiver_id: str
    round_index: int
    load_bps: int
    backlog_units: int
    available_capacity: int
    signal_symbol: str
    sender_codebook_hash: str
    quorum_vote: str
    auth_digest: str


@dataclass(frozen=True)
class PeerNegotiationOutcome:
    """Desfecho de negociação par-a-par de tarefas/capacidade validada pelo `ActionGate` (E1)."""

    round_index: int
    provider_id: str
    requester_id: str
    units_transferred: int
    action: str
    quorum_support_bps: int
    gate_approved: bool
    receipt_hash: str | None
    terminal_state: str


@dataclass(frozen=True)
class DecentralizedRoundSummary:
    """Resumo discreto (INV-ARKHE-02) de uma rodada do protocolo P2P descentralizado (E1)."""

    round_index: int
    active_peers: int
    failed_peers: int
    quarantined_peers: int
    messages_sent: int
    messages_rejected: int
    tasks_negotiated: int
    backlog_remaining: int
    cooperation_convergence_bps: int
    round_latency_us: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_peers": self.active_peers,
            "backlog_remaining": self.backlog_remaining,
            "cooperation_convergence_bps": self.cooperation_convergence_bps,
            "failed_peers": self.failed_peers,
            "messages_rejected": self.messages_rejected,
            "messages_sent": self.messages_sent,
            "quarantined_peers": self.quarantined_peers,
            "round_index": self.round_index,
            "round_latency_us": self.round_latency_us,
            "tasks_negotiated": self.tasks_negotiated,
        }


@runtime_checkable
class DecentralizedCooperationProtocol(Protocol):
    """Protocolo público de cooperação emergente descentralizada sem orquestrador central (E1)."""

    def register_peer(
        self,
        profile: HeterogeneousAgentProfile,
        neighbors: Sequence[str],
        *,
        initial_backlog: int = 0,
        capacity_units: int = 2,
        codebook: EmergentSignalCodebook | None = None,
    ) -> None: ...

    def fail_peer(self, peer_id: str) -> None: ...

    def step_round(self, round_index: int) -> DecentralizedRoundSummary: ...

    def run_rounds(
        self,
        num_rounds: int,
        *,
        fault_schedule: Mapping[int, Sequence[str]] | None = None,
    ) -> tuple[DecentralizedRoundSummary, ...]: ...

    def is_orchestrator_free(self) -> bool: ...


class HeterogeneousSignalBridge:
    """Ponte de tradução e validação fail-closed de sinais entre agentes heterogêneos (E4)."""

    def __init__(
        self,
        *,
        action_gate: TopologyActionGateContract,
        quarantine_controller: Any | None = None,
    ) -> None:
        self.action_gate = action_gate
        self.quarantine_controller = quarantine_controller
        self._step_counter = 0

    def translate_and_validate(
        self,
        envelope: AsymmetricSignalEnvelope,
        *,
        sender_profile: HeterogeneousAgentProfile,
        receiver_profile: HeterogeneousAgentProfile,
        sender_codebook: EmergentSignalCodebook,
        receiver_codebook: EmergentSignalCodebook,
    ) -> SignalTranslationResult:
        raise NotImplementedError("HeterogeneousSignalBridge será implementado no Commit 2")


class PeerToPeerCooperationNetwork(DecentralizedCooperationProtocol):
    """Rede P2P descentralizada sem orquestrador central, validada sob `ActionGate` (E1)."""

    def __init__(
        self,
        *,
        action_gate: TopologyActionGateContract,
        quarantine_controller: Any | None = None,
        local_quorum_bps: int = DEFAULT_LOCAL_QUORUM_BPS,
        seed: int = 0,
    ) -> None:
        self.action_gate = action_gate
        self.quarantine_controller = quarantine_controller
        self.local_quorum_bps = _require_strict_int("local_quorum_bps", local_quorum_bps)
        self.seed = _require_strict_int("seed", seed)

    def register_peer(
        self,
        profile: HeterogeneousAgentProfile,
        neighbors: Sequence[str],
        *,
        initial_backlog: int = 0,
        capacity_units: int = 2,
        codebook: EmergentSignalCodebook | None = None,
    ) -> None:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def fail_peer(self, peer_id: str) -> None:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def mark_peer_byzantine(self, peer_id: str) -> None:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def get_peer_profile(self, peer_id: str) -> HeterogeneousAgentProfile:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def get_peer_codebook(self, peer_id: str) -> EmergentSignalCodebook:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def total_active_backlog(self) -> int:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def is_orchestrator_free(self) -> bool:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def step_round(self, round_index: int) -> DecentralizedRoundSummary:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")

    def run_rounds(
        self,
        num_rounds: int,
        *,
        fault_schedule: Mapping[int, Sequence[str]] | None = None,
    ) -> tuple[DecentralizedRoundSummary, ...]:
        raise NotImplementedError("PeerToPeerCooperationNetwork será implementado no Commit 2")
