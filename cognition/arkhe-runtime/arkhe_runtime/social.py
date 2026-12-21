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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

import numpy as np

INTENTS = ("COOPERATE", "CONTEND", "DISTRESS")
TOPOLOGY_ACTIONS = ("OFFER_CAPACITY", "ISOLATE_PEER")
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
    decision: TopologySelectionDecision,
    action_gate_payload: Mapping[str, Any] | None,
) -> bool:
    """Valida em modo fail-closed o recibo do `ActionGate` para uma mudança de topologia."""
    if not isinstance(decision, TopologySelectionDecision):
        return False
    if not decision.requires_action_gate or decision.action not in TOPOLOGY_ACTIONS:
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
    def __init__(self) -> None:
        self.beliefs: dict[str, np.ndarray] = {}
        self.topology_edges: dict[str, PeerTopologyEdge] = {}
        self.topology_receipts: list[dict[str, Any]] = []

    def clone(self) -> TheoryOfMind:
        """Cria cópia independente para avaliação counterfactual livre de efeitos colaterais."""
        copy_obj = TheoryOfMind()
        copy_obj.beliefs = {k: v.copy() for k, v in self.beliefs.items()}
        copy_obj.topology_edges = dict(self.topology_edges)
        copy_obj.topology_receipts = [dict(item) for item in self.topology_receipts]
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
            return

        # Compatibilidade retroativa com formato legado `{agent_id: [p0, p1, p2]}`.
        self.beliefs = {agent_id: np.asarray(vec, dtype=float) for agent_id, vec in state.items()}
        self.topology_edges = {}
        self.topology_receipts = []

    def observe(self, agent_id: str, load: float, action: str = "") -> dict[str, Any]:
        posterior = self.beliefs.get(agent_id, np.full(3, 1.0 / 3.0))
        cleaned_action = str(action).strip().upper()
        if cleaned_action in _CONTEND_ACTIONS:
            likelihood = np.array(
                [_CONTEND_ACTION_LIKELIHOOD[intent] for intent in INTENTS],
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
        }

    def social_act(self, own_anchor: str) -> str | None:
        if own_anchor == "CRITICAL_STRESS":
            return None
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
        if own_anchor != "CRITICAL_STRESS" and act in TOPOLOGY_ACTIONS:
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
        }
