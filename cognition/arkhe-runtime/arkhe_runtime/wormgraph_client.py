"""Cliente de leitura episódica do WormGraph e adaptador para `AnchoredReceipt`.

Mantém operação fail-closed: recibos sem finalização on-chain (`evm_tx_hash` e
`mmr_root` ausentes) ou falhas de rede/atraso do worker nunca satisfazem
pré-condições HTN estritas.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.error import URLError
from urllib.parse import urlencode

from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, AnchoredReceipt, keccak256_hex
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.http_egress import fetch_bounded_json

VALID_HUMAN_DECISION_TYPES: frozenset[str] = frozenset(
    {"APPROVE", "EDIT_AND_APPROVE", "ESCALATE", "REJECT"}
)


def _require_finite_float(value: Any, *, field_name: str) -> float:
    """Valida escalar numérico finito em modo fail-closed, rejeitando `bool` e `NaN`/`±Inf`."""
    if isinstance(value, bool):
        raise ValueError(f"{field_name} não pode ser bool (recebido: {value!r})")
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})") from exc
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})")
    return numeric


def _is_valid_tx_hash(value: Any) -> bool:
    """Valida hash de transação EVM (`0x` + 64 hex estritos) e rejeita `ZERO_BYTES32_HEX`."""
    return (
        isinstance(value, str)
        and value.startswith("0x")
        and is_strict_hex(value[2:], expected_len=64)
        and value != ZERO_BYTES32_HEX
    )


def _is_valid_mmr_root(value: Any) -> bool:
    """Valida raiz MMR (64 hex estritos, com ou sem prefixo `0x`) e rejeita `ZERO_BYTES32_HEX`."""
    if not isinstance(value, str) or not is_strict_hex(
        value, expected_len=64, allow_0x_prefix=True
    ):
        return False
    normalized = value if value.startswith("0x") else f"0x{value}"
    return normalized != ZERO_BYTES32_HEX


def is_valid_onchain_finality(
    evm_tx_hash: Any,
    mmr_root: Any,
    *,
    finalized_onchain: bool = True,
) -> bool:
    """Valida em modo fail-closed finalização on-chain (`evm_tx_hash` e `mmr_root` hex estritos não nulos)."""
    if not bool(finalized_onchain):
        return False
    return _is_valid_tx_hash(evm_tx_hash) and _is_valid_mmr_root(mmr_root)


def _normalize_bytes32(value: str | None) -> str:
    """Normaliza um hash hexadecimal para `0x` + 64 chars (ou deriva Keccak-256 canônico)."""
    if not value:
        return ZERO_BYTES32_HEX
    raw = str(value).strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if is_strict_hex(raw, expected_len=64):
        return "0x" + raw
    return keccak256_hex(str(value).encode("utf-8"))


@dataclass(frozen=True)
class HumanDecision:
    """Decisão humana auditável vinculada a uma proposta N1 (Estágio 1).

    Armazena exclusivamente hashes e metadados de conformidade (nunca PII bruto).
    """

    proposal_hash: str
    decision_type: str
    operator_id_hash: str
    rationale_hash: str
    decided_at: int
    signature_verified: bool = False

    @property
    def is_valid(self) -> bool:
        return bool(
            self.proposal_hash
            and self.decision_type in VALID_HUMAN_DECISION_TYPES
            and self.operator_id_hash
            and self.rationale_hash
            and self.decided_at > 0
            and self.signature_verified
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> HumanDecision:
        return cls(
            proposal_hash=str(payload["proposal_hash"]),
            decision_type=str(payload["decision_type"]).upper(),
            operator_id_hash=str(payload["operator_id_hash"]),
            rationale_hash=str(payload.get("rationale_hash", "")),
            decided_at=int(payload.get("decided_at", 0)),
            signature_verified=bool(payload.get("signature_verified", False)),
        )


@dataclass(frozen=True)
class AnchoredEpisode:
    """Recibo episódico retornado pela API de leitura do arkhe-wormgraph."""

    record_hash: str
    kind: str = "ActionGateReceipt"
    goal: str | None = None
    anchor_state: str | None = None
    action: str | None = None
    outcome: str | None = None
    causal_parents: tuple[str, ...] = ()
    mmr_leaf_count: int | None = None
    mmr_root: str | None = None
    action_gate_receipt_hash: str | None = None
    evm_tx_hash: str | None = None
    evm_block_number: int | None = None
    finalized_onchain: bool = False
    consent_scope: str | None = None
    pinned_model_version: str | None = None
    pii_commitment: str | None = None
    regulatory_trail_hash: str | None = None
    human_decision_kind: str | None = None
    attendant_id: str | None = None
    handle_time_ms: int | None = None

    @property
    def is_onchain_finalized(self) -> bool:
        """Validação fail-closed de finalização on-chain (tx EVM + raiz MMR)."""
        return is_valid_onchain_finality(
            self.evm_tx_hash,
            self.mmr_root,
            finalized_onchain=self.finalized_onchain,
        )

    @property
    def is_valid_n1_human_decision(self) -> bool:
        """Valida em modo fail-closed se o episódio é uma `HumanDecision` N1 completa e finalizada."""
        return bool(
            self.kind == "HumanDecision"
            and self.is_onchain_finalized
            and self.consent_scope
            and self.pinned_model_version
            and self.pii_commitment
            and self.regulatory_trail_hash
            and self.human_decision_kind
            and self.attendant_id
            and self.action_gate_receipt_hash
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> AnchoredEpisode:
        parents = payload.get("causal_parents") or ()
        return cls(
            record_hash=str(payload["record_hash"]),
            kind=str(payload.get("kind", "ActionGateReceipt")),
            goal=payload.get("goal"),
            anchor_state=payload.get("anchor_state"),
            action=payload.get("action"),
            outcome=payload.get("outcome"),
            causal_parents=tuple(str(p) for p in parents),
            mmr_leaf_count=(
                int(payload["mmr_leaf_count"])
                if payload.get("mmr_leaf_count") is not None
                else None
            ),
            mmr_root=payload.get("mmr_root"),
            action_gate_receipt_hash=payload.get("action_gate_receipt_hash"),
            evm_tx_hash=payload.get("evm_tx_hash"),
            evm_block_number=(
                int(payload["evm_block_number"])
                if payload.get("evm_block_number") is not None
                else None
            ),
            finalized_onchain=bool(payload.get("finalized_onchain", False)),
            consent_scope=payload.get("consent_scope"),
            pinned_model_version=payload.get("pinned_model_version"),
            pii_commitment=payload.get("pii_commitment"),
            regulatory_trail_hash=payload.get("regulatory_trail_hash"),
            human_decision_kind=payload.get("human_decision_kind"),
            attendant_id=payload.get("attendant_id"),
            handle_time_ms=(
                int(payload["handle_time_ms"])
                if payload.get("handle_time_ms") is not None
                else None
            ),
        )


@dataclass(frozen=True)
class ActionGateExecutionResult:
    """Resultado de encaminhamento de ação folha para o ActionGate."""

    approved: bool
    reason_code: str
    receipt_hash: str | None = None
    chat_seed: str | None = None
    reply_hash: str | None = None
    reply: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class WormGraphReceiptClient(Protocol):
    """Protocolo de leitura episódica consumido antes do planejamento HTN."""

    def query_anchored_receipts(
        self,
        *,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]: ...

    def query_human_decisions(
        self,
        *,
        consent_scope: str | None = None,
        pinned_model_version: str | None = None,
        attendant_id: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]: ...


class ActionGateClient(Protocol):
    """Protocolo de encaminhamento de ações primitivas aprovadas para o ActionGate."""

    def execute_action(
        self,
        *,
        goal: str,
        anchor_state: str,
        action: str,
        telemetry: dict[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
    ) -> ActionGateExecutionResult: ...


class HttpWormGraphClient:
    """Cliente HTTP fail-closed para a API de leitura do arkhe-wormgraph."""

    def __init__(self, base_url: str, *, timeout_secs: float = 2.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_secs = float(timeout_secs)
        self.last_error: str | None = None

    def query_anchored_receipts(
        self,
        *,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]:
        params: dict[str, str] = {
            "require_onchain_finality": "true" if require_onchain_finality else "false",
            "limit": str(max(1, int(limit))),
        }
        if goal is not None:
            params["goal"] = goal
        if anchor_state is not None:
            params["anchor_state"] = anchor_state
        if causal_parent is not None:
            params["causal_parent"] = causal_parent
        url = f"{self.base_url}/v1/wormgraph/receipts?{urlencode(params)}"
        try:
            data = fetch_bounded_json(url, timeout_secs=self.timeout_secs)
            items = data.get("receipts", data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                self.last_error = "malformed WormGraph response payload"
                return []
            episodes = [AnchoredEpisode.from_dict(item) for item in items if isinstance(item, dict)]
            self.last_error = None
            if require_onchain_finality:
                return [ep for ep in episodes if ep.is_onchain_finalized]
            return episodes
        except (URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
            # Fail-closed: atraso ou indisponibilidade nunca satisfaz pré-condição estrita.
            self.last_error = str(exc)
            return []

    def query_human_decisions(
        self,
        *,
        consent_scope: str | None = None,
        pinned_model_version: str | None = None,
        attendant_id: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]:
        params: dict[str, str] = {
            "kind": "HumanDecision",
            "require_onchain_finality": "true" if require_onchain_finality else "false",
            "limit": str(max(1, int(limit))),
        }
        if consent_scope is not None:
            params["consent_scope"] = consent_scope
        if pinned_model_version is not None:
            params["pinned_model_version"] = pinned_model_version
        if attendant_id is not None:
            params["attendant_id"] = attendant_id
        url = f"{self.base_url}/v1/wormgraph/receipts?{urlencode(params)}"
        try:
            data = fetch_bounded_json(url, timeout_secs=self.timeout_secs)
            items = data.get("receipts", data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                self.last_error = "malformed WormGraph response payload"
                return []
            episodes = [AnchoredEpisode.from_dict(item) for item in items if isinstance(item, dict)]
            self.last_error = None
            return [
                ep
                for ep in episodes
                if ep.kind == "HumanDecision"
                and (not require_onchain_finality or ep.is_valid_n1_human_decision)
            ]
        except (URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
            self.last_error = str(exc)
            return []


class InMemoryWormGraphClient:
    """Implementação em memória do cliente WormGraph para testes e simulações locais."""

    def __init__(self, episodes: list[AnchoredEpisode] | None = None) -> None:
        self._episodes: list[AnchoredEpisode] = list(episodes or [])

    def add_episode(self, episode: AnchoredEpisode) -> None:
        self._episodes.append(episode)

    def query_anchored_receipts(
        self,
        *,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]:
        matched: list[AnchoredEpisode] = []
        for ep in reversed(self._episodes):
            if len(matched) >= max(0, int(limit)):
                break
            if require_onchain_finality and not ep.is_onchain_finalized:
                continue
            if goal is not None and ep.goal != goal:
                continue
            if anchor_state is not None and ep.anchor_state != anchor_state:
                continue
            if causal_parent is not None and causal_parent not in ep.causal_parents:
                continue
            matched.append(ep)
        return matched

    def query_human_decisions(
        self,
        *,
        consent_scope: str | None = None,
        pinned_model_version: str | None = None,
        attendant_id: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]:
        matched: list[AnchoredEpisode] = []
        for ep in reversed(self._episodes):
            if len(matched) >= max(0, int(limit)):
                break
            if ep.kind != "HumanDecision":
                continue
            if require_onchain_finality and not ep.is_valid_n1_human_decision:
                continue
            if consent_scope is not None and ep.consent_scope != consent_scope:
                continue
            if pinned_model_version is not None and ep.pinned_model_version != pinned_model_version:
                continue
            if attendant_id is not None and ep.attendant_id != attendant_id:
                continue
            matched.append(ep)
        return matched


class LocalActionGateClient:
    """Adaptador local compatível com o contrato Seam S2/S7 do ActionGate.sol.

    Nunca emite `receipt_hash` nem invoca o modelo quando a ação é rejeitada (`REJECTED_*`).
    """

    def __init__(
        self,
        *,
        vetoed_actions: set[str] | None = None,
        seam_s7_enabled: bool = True,
    ) -> None:
        self.vetoed_actions: set[str] = set(vetoed_actions or set())
        self.seam_s7_enabled: bool = bool(seam_s7_enabled)
        self.history: list[dict[str, Any]] = []

    def execute_action(
        self,
        *,
        goal: str,
        anchor_state: str,
        action: str,
        telemetry: dict[str, Any],
        step_index: int,
        causal_parents: tuple[str, ...] = (),
    ) -> ActionGateExecutionResult:
        if action in self.vetoed_actions:
            result = ActionGateExecutionResult(
                approved=False,
                reason_code="REJECTED_SAFETY_PLANE",
                receipt_hash=None,
                chat_seed=None,
                reply_hash=None,
                reply="",
                metadata={
                    "terminal_state": "G_FAIL",
                    "seam_s7_approved": False,
                    "seam_s7_digest": ZERO_BYTES32_HEX,
                },
            )
            self.history.append(
                {
                    "goal": goal,
                    "anchor_state": anchor_state,
                    "action": action,
                    "step_index": step_index,
                    "result": result,
                }
            )
            return result

        if not self.seam_s7_enabled:
            result = ActionGateExecutionResult(
                approved=False,
                reason_code="REJECTED_SEAM_S7_FAILED",
                receipt_hash=None,
                chat_seed=None,
                reply_hash=None,
                reply="",
                metadata={
                    "terminal_state": "G_FAIL",
                    "seam_s7_approved": False,
                    "seam_s7_digest": ZERO_BYTES32_HEX,
                },
            )
            self.history.append(
                {
                    "goal": goal,
                    "anchor_state": anchor_state,
                    "action": action,
                    "step_index": step_index,
                    "result": result,
                }
            )
            return result

        payload = json.dumps(
            {
                "goal": goal,
                "anchor_state": anchor_state,
                "action": action,
                "step_index": step_index,
                "causal_parents": list(causal_parents),
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        seed = hashlib.sha256(b"chat-seed:" + payload).hexdigest()
        reply = f"approved:{action}:{step_index}"
        reply_hash = hashlib.sha256(reply.encode("utf-8")).hexdigest()
        seam_s7_digest = keccak256_hex(b"SEAM_S7:" + payload)
        receipt_hash = hashlib.sha256(
            b"action-gate-receipt:" + payload + reply_hash.encode("utf-8")
        ).hexdigest()
        result = ActionGateExecutionResult(
            approved=True,
            reason_code="APPROVED",
            receipt_hash=receipt_hash,
            chat_seed=seed,
            reply_hash=reply_hash,
            reply=reply,
            metadata={
                "terminal_state": "E_EXEC",
                "seam_s7_approved": True,
                "seam_s7_digest": seam_s7_digest,
            },
        )
        self.history.append(
            {
                "goal": goal,
                "anchor_state": anchor_state,
                "action": action,
                "step_index": step_index,
                "result": result,
            }
        )
        return result


class WormGraphEpisodicMemoryAdapter:
    """Adaptador fino que expõe `WormGraphReceiptClient` como fonte de `AnchoredReceipt`.

    Filtra episódios não finalizados de forma fail-closed (`evm_tx_hash` e `mmr_root`
    obrigatórios) e converte `AnchoredEpisode` para o contrato único `AnchoredReceipt`
    consumido por `HTNRegistry` e `PlanningCore`.
    """

    def __init__(
        self,
        client: WormGraphReceiptClient,
        *,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
    ) -> None:
        self.client = client
        self.goal = goal
        self.anchor_state = anchor_state
        self.causal_parent = causal_parent
        self.last_error: str | None = None
        self._local_metadata: dict[str, dict[str, Any]] = {}

    def record_local_metadata(
        self,
        receipt_hash: str,
        *,
        action: str,
        goal: str | None = None,
        anchor_state: str | None = None,
        outcome: str = "APPROVED",
        reward: float | None = None,
        gate_rejection_reason: str | None = None,
    ) -> None:
        """Associa metadados cognitivos locais (incluindo rejeições do ActionGate) a um `receipt_hash`."""
        validated_reward = (
            None if reward is None else _require_finite_float(reward, field_name="reward")
        )
        key = _normalize_bytes32(receipt_hash)
        self._local_metadata[key] = {
            "action": str(action),
            "goal": None if goal is None else str(goal),
            "anchor_state": None if anchor_state is None else str(anchor_state),
            "outcome": str(outcome),
            "reward": validated_reward,
            "gate_rejection_reason": (
                None if gate_rejection_reason is None else str(gate_rejection_reason)
            ),
        }

    def _episode_to_receipt(
        self, episode: AnchoredEpisode, fallback_sequence: int
    ) -> AnchoredReceipt:
        receipt_hash = _normalize_bytes32(episode.action_gate_receipt_hash or episode.record_hash)
        parent_hash = (
            _normalize_bytes32(episode.causal_parents[0])
            if episode.causal_parents
            else ZERO_BYTES32_HEX
        )
        sequence = (
            int(episode.mmr_leaf_count) if episode.mmr_leaf_count is not None else fallback_sequence
        )
        meta = self._local_metadata.get(receipt_hash)
        action = (
            episode.action if episode.action is not None else (meta["action"] if meta else None)
        )
        goal = episode.goal if episode.goal is not None else (meta["goal"] if meta else None)
        outcome = (
            episode.outcome
            if episode.outcome is not None
            else (meta["outcome"] if meta else "APPROVED")
        )
        reward = meta["reward"] if meta else None
        gate_rejection_reason = meta.get("gate_rejection_reason") if meta else None

        return AnchoredReceipt(
            receipt_hash=receipt_hash,
            parent_hash=parent_hash,
            model_id=ZERO_BYTES32_HEX,
            chat_seed=ZERO_BYTES32_HEX,
            sequence=sequence,
            mmr_root=_normalize_bytes32(episode.mmr_root),
            block_number=episode.evm_block_number,
            tx_hash=episode.evm_tx_hash.lower() if episode.evm_tx_hash else None,
            action=action,
            goal=goal,
            anchor_state=episode.anchor_state or (meta.get("anchor_state") if meta else None),
            outcome=outcome,
            reward=reward,
            gate_rejection_reason=gate_rejection_reason,
        )

    def recall_for_planning(
        self,
        *,
        limit: int = 16,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
    ) -> list[AnchoredReceipt]:
        """Consulta episódios finalizados no WormGraph e retorna `AnchoredReceipt` em ordem cronológica."""
        if limit <= 0:
            self.last_error = None
            return []

        try:
            episodes = self.client.query_anchored_receipts(
                goal=self.goal if goal is None else goal,
                anchor_state=self.anchor_state if anchor_state is None else anchor_state,
                causal_parent=self.causal_parent if causal_parent is None else causal_parent,
                require_onchain_finality=True,
                limit=int(limit),
            )
        except Exception as exc:
            # Fail-closed: erro de rede/banco/worker nunca satisfaz pré-condição HTN.
            self.last_error = str(exc)
            return []

        self.last_error = getattr(self.client, "last_error", None)
        # Revalidação fail-closed: descarta episódios sem evm_tx_hash ou mmr_root.
        finalized = [
            ep for ep in episodes if isinstance(ep, AnchoredEpisode) and ep.is_onchain_finalized
        ]
        # InMemoryWormGraphClient retorna mais recente primeiro; ordena cronologicamente
        # para manter compatibilidade com `EpisodicMemoryAdapter.recall_for_planning()`.
        ordered = list(reversed(finalized))
        receipts = [
            self._episode_to_receipt(ep, fallback_sequence=index)
            for index, ep in enumerate(ordered, start=1)
        ]
        receipts.sort(key=lambda item: (item.sequence, item.block_number or 0))
        existing_hashes = {item.receipt_hash for item in receipts}
        for key, meta in self._local_metadata.items():
            if key in existing_hashes:
                continue
            outcome = str(meta.get("outcome") or "")
            if (
                outcome == "REJECTED_BY_ACTION_GATE"
                or meta.get("gate_rejection_reason") is not None
            ):
                receipts.append(
                    AnchoredReceipt(
                        receipt_hash=key,
                        parent_hash=ZERO_BYTES32_HEX,
                        model_id=ZERO_BYTES32_HEX,
                        chat_seed=ZERO_BYTES32_HEX,
                        sequence=0,
                        mmr_root=ZERO_BYTES32_HEX,
                        block_number=None,
                        tx_hash=None,
                        action=meta.get("action"),
                        goal=meta.get("goal"),
                        anchor_state=meta.get("anchor_state"),
                        outcome=outcome or "REJECTED_BY_ACTION_GATE",
                        reward=meta.get("reward"),
                        gate_rejection_reason=meta.get("gate_rejection_reason"),
                    )
                )
        return receipts[-int(limit) :]
