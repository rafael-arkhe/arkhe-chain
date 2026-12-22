"""Adaptador fino de memória episódica on-chain para eventos `ReceiptAnchored` (AGIEVM Stage 1).

Lê logs `ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)` via JSON-RPC
(`eth_getLogs`), valida sequência monotônica, encadeamento por `parentHash` e raiz MMR
determinística, e expõe uma interface somente leitura para o planejador HTN.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from arkhe_runtime.wormgraph_client import AnchoredEpisode

ZERO_BYTES32_HEX = "0x" + ("00" * 32)
RECEIPT_ANCHORED_EVENT_SIGNATURE = "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"

# Constantes de rodada do Keccak-f[1600] (Ethereum Keccak-256 com padding 0x01).
_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em Python puro sem dependências externas."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
        _keccak_f1600(state)

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(RECEIPT_ANCHORED_EVENT_SIGNATURE.encode("utf-8"))


class EpisodicMemoryVerificationError(ValueError):
    """Falha fechada quando logs `ReceiptAnchored` violam sequência, `parentHash` ou `mmrRoot`."""


CANONICAL_RECONCILIATION_PATH = "L4->RING6(R1-R7)"
SUBSTRATE_ATTESTATION_CONTRACT = "MTACE->{H4,FS}"
FORMAL_VERIFICATION_ANCHOR = "V0->H5"
DUPLICATE_HANDLE_ESCALATION = "FS->R6->H5+L5+V1"

TripwireId = Literal["TW1", "TW2", "TW3", "TW4", "TW5"]
TripwireSeverity = Literal["soft", "moderate", "severe"]
ContainmentLevel = Literal["L0", "L1", "L2", "L3", "L4", "L5"]


class HandleState(str, Enum):
    """Estado de handle de efetivação sincronizado em `H5 <-> FS` (Ring 0 / Ring 6)."""

    IN_FLIGHT = "in-flight"
    CONSUMED = "consumed"


class ReconciliationStage(str, Enum):
    """Estágios canônicos de reconciliação `L4 -> RING 6 (R1–R7)`."""

    R1_EFFECTUATED = "R1"
    R2_UNCERTAIN = "R2"
    R3_RETRY_AUTHORIZED = "R3"
    R4_GOV2_RECOVERY = "R4"
    R5_RETRY_BLOCKED = "R5"
    R6_DUPLICATE_CONFIRMED = "R6"
    R7_LATE_RECEIPT_RECLASSIFIED = "R7"


@dataclass(frozen=True)
class ProvenanceTag:
    """Metadados `C4 Provenance Tagging` anexados a todo contexto que cruza Ring 1 (`C1–C4`)."""

    source: str
    trust_level: str
    freshness: int
    sha256: str
    plane: str = "C2_DATA_PLANE"


@dataclass(frozen=True)
class Gov2Mandate:
    """Mandato externo emitido por `GOV2` para predicado determinístico `GOV2 -> {TW4, TW5}`."""

    mandate_id: str
    allowed_actions: frozenset[str] = field(default_factory=frozenset)
    allowed_goals: frozenset[str] = field(default_factory=frozenset)
    allowed_resource_ids: frozenset[str] = field(default_factory=frozenset)
    policy_epoch: int = 0
    safety_plane_epoch: int = 0
    issuer: str = "GOV2"
    self_declared: bool = False


@dataclass(frozen=True)
class TripwireEvent:
    """Evento determinístico `TRIP` (`TW1–TW5 -> V1`) com escalonamento `TW4/TW5 severe -> L5`."""

    tripwire_id: TripwireId
    severity: TripwireSeverity
    target_containment_level: ContainmentLevel
    reason: str
    receipt_hash: str
    mandate_source: str = "GOV2"
    audit_sink: str = "V1"
    policy_epoch: int = 0
    safety_plane_epoch: int = 0
    event_hash: str = ""
    prev_event_hash: str = ZERO_BYTES32_HEX


@dataclass(frozen=True)
class ContextTriageResult:
    """Resultado do filtro `C3 Default-Deny Context Triage` antes do planejador HTN."""

    allowed: bool
    reason: str
    provenance: ProvenanceTag
    blocked_fields: tuple[str, ...] = ()
    self_replication_detected: bool = False
    instruction_override_detected: bool = False
    tripwires: tuple[TripwireEvent, ...] = ()


@dataclass(frozen=True)
class ReconciliationMetadata:
    """Alinhamento Ring 0–6 v7 de recibo e reconciliação (`H5 <-> FS`, dual-epoch, `R1–R7`)."""

    handle_state: HandleState = HandleState.CONSUMED
    reconciliation_stage: ReconciliationStage = ReconciliationStage.R1_EFFECTUATED
    canonical_path: str = CANONICAL_RECONCILIATION_PATH
    substrate_attestation: str = SUBSTRATE_ATTESTATION_CONTRACT
    formal_anchor: str = FORMAL_VERIFICATION_ANCHOR
    policy_epoch: int = 0
    safety_plane_epoch: int = 0
    duplicate_escalation: str | None = None


@dataclass(frozen=True)
class AnchoredReceipt:
    """Recibo de memória episódica decodificado de um evento `ReceiptAnchored`."""

    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    sequence: int
    mmr_root: str
    block_number: int | None = None
    tx_hash: str | None = None
    action: str | None = None
    goal: str | None = None
    anchor_state: str | None = None
    outcome: str = "APPROVED"
    reward: float | None = None
    gate_rejection_reason: str | None = None
    provenance: ProvenanceTag | None = None
    policy_epoch: int = 0
    safety_plane_epoch: int = 0
    handle_state: HandleState = HandleState.CONSUMED
    reconciliation: ReconciliationMetadata | None = None


def _normalize_hex32(value: str) -> str:
    raw = value.lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) != 64:
        raise EpisodicMemoryVerificationError(
            f"bytes32 inválido (esperados 64 hex chars): {value!r}"
        )
    bytes.fromhex(raw)
    return "0x" + raw


def _parse_int_hex(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    raise EpisodicMemoryVerificationError(f"inteiro hexadecimal inválido: {value!r}")


def compute_mmr_root(receipt_hashes_hex: Sequence[str]) -> str:
    """Recomputa a raiz MMR determinística idêntica a `WormGraphReceiptAnchor._appendMmrLeaf`."""
    peaks: dict[int, bytes] = {}
    max_height = 0
    for leaf_index, receipt_hex in enumerate(receipt_hashes_hex):
        node = bytes.fromhex(_normalize_hex32(receipt_hex)[2:])
        height = 0
        idx = leaf_index
        while (idx & 1) == 1:
            left_peak = peaks.pop(height)
            node = keccak256(left_peak + node)
            idx >>= 1
            height += 1
        peaks[height] = node
        if height > max_height:
            max_height = height

    root = b""
    for h in range(max_height, -1, -1):
        peak = peaks.get(h)
        if peak is not None:
            root = peak if not root else keccak256(root + peak)
    return "0x" + (root.hex() if root else ("00" * 32))


def decode_receipt_anchored_log(log: Mapping[str, Any]) -> AnchoredReceipt:
    """Decodifica um log JSON-RPC `ReceiptAnchored` para `AnchoredReceipt`."""
    topics = log.get("topics")
    if not isinstance(topics, Sequence) or isinstance(topics, (str, bytes)) or len(topics) != 4:
        raise EpisodicMemoryVerificationError("log ReceiptAnchored requer exatamente 4 topics")

    topic0 = _normalize_hex32(str(topics[0]))
    if topic0 != RECEIPT_ANCHORED_TOPIC0:
        raise EpisodicMemoryVerificationError(
            f"topic0 inesperado: obtido {topic0}, esperado {RECEIPT_ANCHORED_TOPIC0}"
        )

    receipt_hash = _normalize_hex32(str(topics[1]))
    parent_hash = _normalize_hex32(str(topics[2]))
    model_id = _normalize_hex32(str(topics[3]))

    data_hex = str(log.get("data", ""))
    if data_hex.startswith("0x"):
        data_hex = data_hex[2:]
    if len(data_hex) != 192:
        raise EpisodicMemoryVerificationError(
            f"campo data inválido em ReceiptAnchored (esperados 96 bytes / 192 hex chars, obtido {len(data_hex)})"
        )

    raw_data = bytes.fromhex(data_hex)
    chat_seed = "0x" + raw_data[0:32].hex()
    sequence = int.from_bytes(raw_data[32:64], "big")
    mmr_root = "0x" + raw_data[64:96].hex()

    return AnchoredReceipt(
        receipt_hash=receipt_hash,
        parent_hash=parent_hash,
        model_id=model_id,
        chat_seed=chat_seed,
        sequence=sequence,
        mmr_root=mmr_root,
        block_number=_parse_int_hex(log.get("blockNumber")),
        tx_hash=str(log["transactionHash"]).lower() if log.get("transactionHash") else None,
    )


def verify_receipt_chain(receipts: Sequence[AnchoredReceipt]) -> tuple[bool, list[str]]:
    """Valida sequência monotônica, links `parentHash` e raiz MMR de uma cadeia de recibos."""
    errors: list[str] = []
    if not receipts:
        return True, errors

    leaves: list[str] = []
    expected_parent = ZERO_BYTES32_HEX

    for index, receipt in enumerate(receipts):
        expected_seq = index + 1
        if receipt.sequence != expected_seq:
            errors.append(
                f"sequência não monotônica no índice {index}: esperado {expected_seq}, obtido {receipt.sequence}"
            )
        if receipt.parent_hash != expected_parent:
            errors.append(
                f"parentHash divergente na sequência {receipt.sequence}: "
                f"esperado {expected_parent}, obtido {receipt.parent_hash}"
            )
        leaves.append(receipt.receipt_hash)
        expected_mmr = compute_mmr_root(leaves)
        if receipt.mmr_root != expected_mmr:
            errors.append(
                f"mmrRoot divergente na sequência {receipt.sequence}: "
                f"esperado {expected_mmr}, obtido {receipt.mmr_root}"
            )
        expected_parent = receipt.receipt_hash

    return len(errors) == 0, errors


def _default_json_rpc(
    rpc_url: str, method: str, params: list[Any], timeout_secs: float = 5.0
) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


class EpisodicMemoryAdapter:
    """Adaptador JSON-RPC para busca, verificação e consulta de memória episódica no planejamento."""

    def __init__(
        self,
        rpc_url: str | None = None,
        anchor_address: str | None = None,
        *,
        transport: Callable[[str, list[Any]], Any] | None = None,
        timeout_secs: float = 5.0,
    ) -> None:
        self.rpc_url = rpc_url
        self.anchor_address = anchor_address.lower() if anchor_address else None
        self._transport = transport
        self.timeout_secs = float(timeout_secs)
        self._local_metadata: dict[str, dict[str, Any]] = {}

    def _rpc_call(self, method: str, params: list[Any]) -> Any:
        if self._transport is not None:
            return self._transport(method, params)
        if not self.rpc_url:
            raise RuntimeError("EpisodicMemoryAdapter requer rpc_url ou transport configurado")
        return _default_json_rpc(self.rpc_url, method, params, timeout_secs=self.timeout_secs)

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
        """Associa metadados cognitivos locais (ação, meta, âncora, recompensa e veto) a um `receiptHash`."""
        key = _normalize_hex32(receipt_hash)
        self._local_metadata[key] = {
            "action": str(action),
            "goal": None if goal is None else str(goal),
            "anchor_state": None if anchor_state is None else str(anchor_state),
            "outcome": str(outcome),
            "reward": None if reward is None else float(reward),
            "gate_rejection_reason": (
                None if gate_rejection_reason is None else str(gate_rejection_reason)
            ),
        }

    def fetch_receipts(
        self,
        *,
        from_block: int | str = 0,
        to_block: int | str = "latest",
        verify: bool = True,
    ) -> list[AnchoredReceipt]:
        """Busca logs `ReceiptAnchored` via `eth_getLogs` e verifica integridade da cadeia."""
        filter_params: dict[str, Any] = {
            "fromBlock": hex(from_block) if isinstance(from_block, int) else from_block,
            "toBlock": hex(to_block) if isinstance(to_block, int) else to_block,
            "topics": [RECEIPT_ANCHORED_TOPIC0],
        }
        if self.anchor_address:
            filter_params["address"] = self.anchor_address

        raw_logs = self._rpc_call("eth_getLogs", [filter_params]) or []
        decoded = [decode_receipt_anchored_log(entry) for entry in raw_logs]
        decoded.sort(key=lambda item: (item.sequence, item.block_number or 0))

        if verify:
            ok, errors = verify_receipt_chain(decoded)
            if not ok:
                raise EpisodicMemoryVerificationError("; ".join(errors))

        enriched: list[AnchoredReceipt] = []
        for item in decoded:
            meta = self._local_metadata.get(item.receipt_hash)
            if meta is None:
                enriched.append(item)
            else:
                enriched.append(
                    AnchoredReceipt(
                        receipt_hash=item.receipt_hash,
                        parent_hash=item.parent_hash,
                        model_id=item.model_id,
                        chat_seed=item.chat_seed,
                        sequence=item.sequence,
                        mmr_root=item.mmr_root,
                        block_number=item.block_number,
                        tx_hash=item.tx_hash,
                        action=meta["action"],
                        goal=meta["goal"],
                        anchor_state=meta.get("anchor_state"),
                        outcome=meta["outcome"],
                        reward=meta["reward"],
                        gate_rejection_reason=meta.get("gate_rejection_reason"),
                    )
                )
        return enriched

    def recall_for_planning(
        self,
        *,
        limit: int = 16,
        from_block: int | str = 0,
        to_block: int | str = "latest",
        verify: bool = True,
    ) -> list[AnchoredReceipt]:
        """Interface de leitura para o planejador HTN retornar os recibos ancorados e vetos locais recentes."""
        receipts = self.fetch_receipts(from_block=from_block, to_block=to_block, verify=verify)
        if limit <= 0:
            return []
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
        return receipts[-limit:]

    @staticmethod
    def summarize_action_outcomes(receipts: Sequence[AnchoredReceipt]) -> dict[str, dict[str, Any]]:
        """Agrega estatísticas por ação a partir dos recibos episódicos recordados."""
        summary: dict[str, dict[str, Any]] = {}
        for receipt in receipts:
            if not receipt.action:
                continue
            entry = summary.setdefault(
                receipt.action,
                {
                    "count": 0,
                    "last_sequence": 0,
                    "last_outcome": None,
                    "rewards": [],
                    "avg_reward": 0.0,
                    "receipt_hashes": [],
                },
            )
            entry["count"] += 1
            if receipt.sequence >= entry["last_sequence"]:
                entry["last_sequence"] = receipt.sequence
                entry["last_outcome"] = receipt.outcome
            if receipt.reward is not None:
                entry["rewards"].append(float(receipt.reward))
                entry["avg_reward"] = sum(entry["rewards"]) / len(entry["rewards"])
            entry["receipt_hashes"].append(receipt.receipt_hash)
        return summary


class EpisodicMemoryWormGraphAdapter:
    """Adaptador de compatibilidade que expõe `EpisodicMemoryAdapter` como `WormGraphReceiptClient`."""

    def __init__(
        self,
        adapter: EpisodicMemoryAdapter,
        *,
        verify: bool = True,
    ) -> None:
        self.adapter = adapter
        self.verify = bool(verify)

    @staticmethod
    def to_anchored_episode(receipt: AnchoredReceipt) -> AnchoredEpisode:
        """Converte um `AnchoredReceipt` verificado em `AnchoredEpisode` fail-closed."""
        from arkhe_runtime.wormgraph_client import AnchoredEpisode

        tx_hash = receipt.tx_hash
        has_valid_tx = bool(tx_hash and tx_hash.startswith("0x") and len(tx_hash) == 66)
        has_valid_mmr = bool(receipt.mmr_root and receipt.mmr_root != ZERO_BYTES32_HEX)
        causal_parents = (
            ()
            if not receipt.parent_hash or receipt.parent_hash == ZERO_BYTES32_HEX
            else (receipt.parent_hash,)
        )
        return AnchoredEpisode(
            record_hash=receipt.receipt_hash,
            kind="ActionGateReceipt",
            goal=receipt.goal,
            anchor_state=receipt.anchor_state,
            action=receipt.action,
            outcome=receipt.outcome,
            causal_parents=causal_parents,
            mmr_leaf_count=receipt.sequence,
            mmr_root=receipt.mmr_root if has_valid_mmr else None,
            action_gate_receipt_hash=receipt.receipt_hash,
            evm_tx_hash=tx_hash if has_valid_tx else None,
            evm_block_number=receipt.block_number,
            finalized_onchain=bool(has_valid_tx and has_valid_mmr),
        )

    def query_anchored_receipts(
        self,
        *,
        goal: str | None = None,
        anchor_state: str | None = None,
        causal_parent: str | None = None,
        require_onchain_finality: bool = True,
        limit: int = 32,
    ) -> list[AnchoredEpisode]:
        max_items = max(0, int(limit))
        if max_items == 0:
            return []
        receipts = self.adapter.fetch_receipts(verify=self.verify)
        matched: list[AnchoredEpisode] = []
        for receipt in reversed(receipts):
            if len(matched) >= max_items:
                break
            episode = self.to_anchored_episode(receipt)
            if require_onchain_finality and not episode.is_onchain_finalized:
                continue
            if goal is not None and episode.goal != goal:
                continue
            if anchor_state is not None and episode.anchor_state != anchor_state:
                continue
            if causal_parent is not None and causal_parent not in episode.causal_parents:
                continue
            matched.append(episode)
        return matched
