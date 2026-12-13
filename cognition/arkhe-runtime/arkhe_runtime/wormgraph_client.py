"""Cliente de leitura episódica do WormGraph e ponte para o ActionGate.

Mantém operação fail-closed: recibos sem finalização on-chain (`evm_tx_hash` e
`mmr_root` ausentes) ou falhas de rede/atraso do worker nunca satisfazem
pré-condições HTN estritas.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import urlopen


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
        return bool(
            self.finalized_onchain
            and self.evm_tx_hash
            and self.evm_tx_hash.startswith("0x")
            and len(self.evm_tx_hash) == 66
            and self.mmr_root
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
            with urlopen(url, timeout=self.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
            data = json.loads(raw)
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
            with urlopen(url, timeout=self.timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
            data = json.loads(raw)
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
    """Adaptador local compatível com o contrato Seam S2 do ActionGate.sol.

    Nunca emite `receipt_hash` nem invoca o modelo quando a ação é rejeitada (`REJECTED_*`).
    """

    def __init__(self, *, vetoed_actions: set[str] | None = None) -> None:
        self.vetoed_actions: set[str] = set(vetoed_actions or set())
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
        ).encode("utf-8")
        seed = hashlib.sha256(b"chat-seed:" + payload).hexdigest()
        reply = f"approved:{action}:{step_index}"
        reply_hash = hashlib.sha256(reply.encode("utf-8")).hexdigest()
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
