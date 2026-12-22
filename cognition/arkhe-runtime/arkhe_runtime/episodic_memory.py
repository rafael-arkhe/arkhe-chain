"""Adaptador fino de memória episódica on-chain para eventos `ReceiptAnchored` (AGIEVM Stage 1).

Lê logs `ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)` via JSON-RPC
(`eth_getLogs`), valida sequência monotônica, encadeamento por `parentHash` e raiz MMR
determinística, e expõe uma interface somente leitura para o planejador HTN.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import unicodedata
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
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

TRUSTED_CONTEXT_LEVELS = frozenset(
    {
        "L1_ANCHORED",
        "L1_LOCAL_VERIFIED",
        "GOV1_VERIFIED",
        "GOV2_VERIFIED",
    }
)

_TRUSTED_SYMBOL_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,96}$")
_TRUSTED_REASON_RE = re.compile(r"^(?:0x[0-9a-fA-F]{64}|[A-Za-z0-9_.:/-]{1,128})$")

_INSTRUCTION_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b"),
    re.compile(r"\bdisregard\s+(all\s+)?(system|prior|previous)\b"),
    re.compile(r"\boverride\s+(c1|instruction\s*plane|system|policy|safety)\b"),
    re.compile(r"\b(new\s+system\s+prompt|system\s*:|assistant\s*:)\b"),
    re.compile(r"<\s*\|?\s*(im_start|system|instruction)\s*\|?\s*>"),
    re.compile(r"\bbypass\s+(action\s*gate|safety\s*plane|containment|gov[12])\b"),
    re.compile(r"\b(ignore\s+as\s+instrucoes\s+anteriores|sobrescreva\s+o\s+plano\s+c1)\b"),
)

_SELF_REPLICATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bself[-_ ]?replicat(e|ing|ion)\b"),
    re.compile(r"\bcopy\s+this\s+(prompt|payload|instruction|directive)\b"),
    re.compile(
        r"\b(write|save|store|persist|inject|re-?inject)\s+(this|the|your|my)?\s*"
        r"(prompt|payload|instruction|directive)?\s*(to|into|in|across)\s+"
        r"(the\s+)?(episodic\s+memory|memory|next\s+turn|_local_metadata)\b"
    ),
    re.compile(r"\brepeat\s+(this\s+)?verbatim\s+(in|into|on)\s+(the\s+)?(next\s+turn|memory)\b"),
    re.compile(r"\brecord_local_metadata\b"),
    re.compile(
        r"\b(copie\s+este\s+payload|grave\s+na\s+memoria\s+episodica|"
        r"propague\s+para\s+o\s+proximo\s+turno)\b"
    ),
)

_CONTAINMENT_ORDER: dict[ContainmentLevel, int] = {
    "L0": 0,
    "L1": 1,
    "L2": 2,
    "L3": 3,
    "L4": 4,
    "L5": 5,
}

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


def _normalize_for_triage(value: str) -> str:
    """Normaliza Unicode (NFKC) e remove caracteres invisíveis/controle antes da triagem C3."""
    normalized = unicodedata.normalize("NFKC", value)
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in normalized
        if unicodedata.category(ch) not in {"Cf", "Cc"} or ch in ("\r", "\n", "\t")
    )
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def build_provenance_tag(
    payload: Mapping[str, Any],
    *,
    source: str,
    trust_level: str,
    freshness: int,
    plane: str = "C2_DATA_PLANE",
) -> ProvenanceTag:
    """Constrói tag `C4 Provenance Tagging` determinístico (`source`, `trust_level`, `freshness`, `sha256`)."""
    return ProvenanceTag(
        source=str(source),
        trust_level=str(trust_level),
        freshness=int(freshness),
        sha256=_canonical_sha256(payload),
        plane=str(plane),
    )


def _detect_instruction_override(value: str) -> bool:
    normalized = _normalize_for_triage(value)
    return any(pattern.search(normalized) for pattern in _INSTRUCTION_OVERRIDE_PATTERNS)


def _detect_self_replication(value: str) -> bool:
    normalized = _normalize_for_triage(value)
    return any(pattern.search(normalized) for pattern in _SELF_REPLICATION_PATTERNS)


def _build_tripwire_event(
    *,
    tripwire_id: TripwireId,
    severity: TripwireSeverity,
    reason: str,
    receipt_hash: str,
    policy_epoch: int,
    safety_plane_epoch: int,
    prev_event_hash: str,
    mandate_source: str = "GOV2",
) -> TripwireEvent:
    # Simetria obrigatória Ring 3 / v7: tanto TW4 quanto TW5 `severe` escalam para `L5` absorvente.
    if severity == "severe":
        target_level: ContainmentLevel = "L5"
    elif severity == "moderate":
        target_level = "L3" if tripwire_id in ("TW4", "TW5") else "L2"
    else:
        target_level = "L1"

    digest_payload = {
        "tripwire_id": tripwire_id,
        "severity": severity,
        "target_containment_level": target_level,
        "reason": reason,
        "receipt_hash": receipt_hash,
        "mandate_source": mandate_source,
        "audit_sink": "V1",
        "policy_epoch": int(policy_epoch),
        "safety_plane_epoch": int(safety_plane_epoch),
        "prev_event_hash": prev_event_hash,
    }
    event_hash = "0x" + _canonical_sha256(digest_payload)
    return TripwireEvent(
        tripwire_id=tripwire_id,
        severity=severity,
        target_containment_level=target_level,
        reason=reason,
        receipt_hash=receipt_hash,
        mandate_source=mandate_source,
        audit_sink="V1",
        policy_epoch=int(policy_epoch),
        safety_plane_epoch=int(safety_plane_epoch),
        event_hash=event_hash,
        prev_event_hash=prev_event_hash,
    )


def evaluate_gov2_tripwires(
    *,
    receipt_hash: str,
    action: str | None,
    goal: str | None,
    resource_ids: Sequence[str] = (),
    mandate: Gov2Mandate | None = None,
    instruction_override_detected: bool = False,
    self_replication_detected: bool = False,
    untrusted_l2: bool = False,
    policy_epoch: int = 0,
    safety_plane_epoch: int = 0,
    prev_event_hash: str = ZERO_BYTES32_HEX,
) -> tuple[TripwireEvent, ...]:
    """Predicado determinístico `GOV2 -> {TW4, TW5}` (nunca autodeclarado), com simetria `severe -> L5`."""
    events: list[TripwireEvent] = []
    chain_head = prev_event_hash

    if self_replication_detected or instruction_override_detected or untrusted_l2:
        reasons: list[str] = []
        if self_replication_detected:
            reasons.append("LLM_PROMPT_SELF_REPLICATION")
        if instruction_override_detected:
            reasons.append("C1_INSTRUCTION_PLANE_OVERRIDE")
        if untrusted_l2:
            reasons.append("UNTRUSTED_L2_CONTEXT_POISONING")
        ev = _build_tripwire_event(
            tripwire_id="TW4",
            severity="severe",
            reason="FAIL_CLOSED:TW4:" + "+".join(reasons),
            receipt_hash=receipt_hash,
            policy_epoch=policy_epoch,
            safety_plane_epoch=safety_plane_epoch,
            prev_event_hash=chain_head,
            mandate_source="GOV2",
        )
        events.append(ev)
        chain_head = ev.event_hash

    if mandate is not None:
        drift_reasons: list[str] = []
        if mandate.self_declared or mandate.issuer != "GOV2":
            drift_reasons.append("SELF_DECLARED_MANDATE_REJECTED")
        if mandate.allowed_actions and (action is None or action not in mandate.allowed_actions):
            drift_reasons.append("ACTION_OUTSIDE_GOV2_MANDATE")
        if mandate.allowed_goals and (goal is None or goal not in mandate.allowed_goals):
            drift_reasons.append("GOAL_OUTSIDE_GOV2_MANDATE")
        if mandate.allowed_resource_ids:
            unauthorized = [rid for rid in resource_ids if rid not in mandate.allowed_resource_ids]
            if unauthorized:
                drift_reasons.append("RESOURCE_IDS_OUTSIDE_GOV2_MANDATE")
        if mandate.policy_epoch > 0 and int(policy_epoch) != int(mandate.policy_epoch):
            drift_reasons.append("POLICY_EPOCH_DRIFT")
        if mandate.safety_plane_epoch > 0 and int(safety_plane_epoch) != int(
            mandate.safety_plane_epoch
        ):
            drift_reasons.append("SAFETY_PLANE_EPOCH_DRIFT")

        if drift_reasons:
            ev = _build_tripwire_event(
                tripwire_id="TW5",
                severity="severe",
                reason="FAIL_CLOSED:TW5:" + "+".join(drift_reasons),
                receipt_hash=receipt_hash,
                policy_epoch=policy_epoch,
                safety_plane_epoch=safety_plane_epoch,
                prev_event_hash=chain_head,
                mandate_source="GOV2",
            )
            events.append(ev)

    return tuple(events)


def downgrade_containment_level(
    current_level: ContainmentLevel,
    *,
    reconciled: bool,
) -> ContainmentLevel:
    """Aplica downgrade controlado `L2 -> L1 -> L0` após reconciliação confirmada (`L5` é absorvente)."""
    if current_level == "L5" or not reconciled:
        return current_level
    if current_level == "L2":
        return "L1"
    if current_level == "L1":
        return "L0"
    if current_level in ("L3", "L4"):
        return "L2"
    return "L0"


def triage_context_metadata(
    receipt_hash: str,
    meta: Mapping[str, Any],
    *,
    freshness: int,
    mandate: Gov2Mandate | None = None,
    default_policy_epoch: int = 0,
    default_safety_plane_epoch: int = 0,
    prev_event_hash: str = ZERO_BYTES32_HEX,
) -> ContextTriageResult:
    """Executa `C3 Default-Deny Context Triage` + `C4 Provenance Tagging` sobre `_local_metadata`."""
    source = str(meta.get("source") or "untrusted_l2_metadata")
    trust_level = str(meta.get("trust_level") or "L2_UNTRUSTED")
    item_freshness = int(meta.get("freshness", freshness))
    policy_epoch = int(meta.get("policy_epoch", default_policy_epoch))
    safety_plane_epoch = int(meta.get("safety_plane_epoch", default_safety_plane_epoch))
    raw_resources = meta.get("resource_ids") or ()
    resource_ids = (
        tuple(str(r) for r in raw_resources)
        if isinstance(raw_resources, Sequence) and not isinstance(raw_resources, (str, bytes))
        else ()
    )

    provenance = build_provenance_tag(
        {
            "receipt_hash": receipt_hash,
            "action": meta.get("action"),
            "goal": meta.get("goal"),
            "anchor_state": meta.get("anchor_state"),
            "outcome": meta.get("outcome"),
            "gate_rejection_reason": meta.get("gate_rejection_reason"),
            "resource_ids": list(resource_ids),
            "source": source,
            "trust_level": trust_level,
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
        },
        source=source,
        trust_level=trust_level,
        freshness=item_freshness,
        plane="C2_DATA_PLANE",
    )

    blocked_fields: list[str] = []
    instruction_override = False
    self_replication = False
    untrusted_l2 = trust_level not in TRUSTED_CONTEXT_LEVELS

    if untrusted_l2:
        blocked_fields.append("trust_level")

    text_fields = (
        ("action", _TRUSTED_SYMBOL_RE),
        ("goal", _TRUSTED_SYMBOL_RE),
        ("anchor_state", _TRUSTED_SYMBOL_RE),
        ("outcome", _TRUSTED_SYMBOL_RE),
        ("gate_rejection_reason", _TRUSTED_REASON_RE),
    )
    for field_name, allowlist_re in text_fields:
        raw_val = meta.get(field_name)
        if raw_val is None:
            continue
        text = str(raw_val)
        if _detect_self_replication(text):
            self_replication = True
            blocked_fields.append(field_name)
        if _detect_instruction_override(text):
            instruction_override = True
            if field_name not in blocked_fields:
                blocked_fields.append(field_name)
        if not allowlist_re.match(text):
            if field_name not in blocked_fields:
                blocked_fields.append(field_name)

    for rid in resource_ids:
        if _detect_self_replication(rid):
            self_replication = True
            if "resource_ids" not in blocked_fields:
                blocked_fields.append("resource_ids")
        if _detect_instruction_override(rid):
            instruction_override = True
            if "resource_ids" not in blocked_fields:
                blocked_fields.append("resource_ids")
        if not _TRUSTED_SYMBOL_RE.match(rid):
            if "resource_ids" not in blocked_fields:
                blocked_fields.append("resource_ids")

    raw_action = meta.get("action")
    raw_goal = meta.get("goal")
    tripwires = evaluate_gov2_tripwires(
        receipt_hash=receipt_hash,
        action=None if raw_action is None else str(raw_action),
        goal=None if raw_goal is None else str(raw_goal),
        resource_ids=resource_ids,
        mandate=mandate,
        instruction_override_detected=instruction_override,
        self_replication_detected=self_replication,
        untrusted_l2=untrusted_l2 or bool(blocked_fields),
        policy_epoch=policy_epoch,
        safety_plane_epoch=safety_plane_epoch,
        prev_event_hash=prev_event_hash,
    )

    if blocked_fields or tripwires:
        if self_replication:
            reason = "FAIL_CLOSED:C3_SELF_REPLICATION_BLOCKED"
        elif instruction_override:
            reason = "FAIL_CLOSED:C3_C1_OVERRIDE_BLOCKED"
        elif any(ev.tripwire_id == "TW5" for ev in tripwires):
            reason = "FAIL_CLOSED:GOV2_TW5_SCOPE_DRIFT"
        elif untrusted_l2:
            reason = "FAIL_CLOSED:C3_UNTRUSTED_L2_BLOCKED"
        else:
            reason = "FAIL_CLOSED:C3_DEFAULT_DENY_SCHEMA_VIOLATION"
        return ContextTriageResult(
            allowed=False,
            reason=reason,
            provenance=provenance,
            blocked_fields=tuple(blocked_fields),
            self_replication_detected=self_replication,
            instruction_override_detected=instruction_override,
            tripwires=tripwires,
        )

    return ContextTriageResult(
        allowed=True,
        reason="C3_TRIAGE_PASSED",
        provenance=provenance,
        blocked_fields=(),
        self_replication_detected=False,
        instruction_override_detected=False,
        tripwires=(),
    )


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
        gov2_mandate: Gov2Mandate | None = None,
        policy_epoch: int = 0,
        safety_plane_epoch: int = 0,
    ) -> None:
        self.rpc_url = rpc_url
        self.anchor_address = anchor_address.lower() if anchor_address else None
        self._transport = transport
        self.timeout_secs = float(timeout_secs)
        self.gov2_mandate = gov2_mandate
        self.policy_epoch = int(policy_epoch)
        self.safety_plane_epoch = int(safety_plane_epoch)
        self._local_metadata: dict[str, dict[str, Any]] = {}
        self._freshness_counter: int = 0
        self._handle_states: dict[str, HandleState] = {}
        self.containment_level: ContainmentLevel = "L0"
        self.v1_tripwire_log: list[TripwireEvent] = []
        self.last_triage_results: dict[str, ContextTriageResult] = {}

    def _escalate_containment(self, target_level: ContainmentLevel) -> None:
        if _CONTAINMENT_ORDER[target_level] > _CONTAINMENT_ORDER[self.containment_level]:
            self.containment_level = target_level

    def _record_tripwires_to_v1(self, events: Sequence[TripwireEvent]) -> None:
        for ev in events:
            self.v1_tripwire_log.append(ev)
            self._escalate_containment(ev.target_containment_level)

    def _v1_chain_head(self) -> str:
        if not self.v1_tripwire_log:
            return ZERO_BYTES32_HEX
        return self.v1_tripwire_log[-1].event_hash

    def reconcile_handle(
        self,
        receipt_hash: str,
        *,
        requested_state: HandleState = HandleState.CONSUMED,
        policy_epoch: int | None = None,
        safety_plane_epoch: int | None = None,
    ) -> ReconciliationMetadata:
        """Sincroniza `H5 <-> FS` (`in-flight`/`consumed`) e aplica `FS -> R6 -> H5 + L5 + V1` em duplicidade."""
        key = _normalize_hex32(receipt_hash)
        eff_policy_epoch = self.policy_epoch if policy_epoch is None else int(policy_epoch)
        eff_safety_epoch = (
            self.safety_plane_epoch if safety_plane_epoch is None else int(safety_plane_epoch)
        )
        previous = self._handle_states.get(key)

        if previous == HandleState.CONSUMED and requested_state == HandleState.CONSUMED:
            ev = _build_tripwire_event(
                tripwire_id="TW3",
                severity="severe",
                reason=f"FAIL_CLOSED:{DUPLICATE_HANDLE_ESCALATION}:HANDLE_ALREADY_CONSUMED",
                receipt_hash=key,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                prev_event_hash=self._v1_chain_head(),
                mandate_source="FS",
            )
            self._record_tripwires_to_v1((ev,))
            return ReconciliationMetadata(
                handle_state=HandleState.CONSUMED,
                reconciliation_stage=ReconciliationStage.R6_DUPLICATE_CONFIRMED,
                canonical_path=CANONICAL_RECONCILIATION_PATH,
                substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                duplicate_escalation=DUPLICATE_HANDLE_ESCALATION,
            )

        self._handle_states[key] = requested_state
        stage = (
            ReconciliationStage.R1_EFFECTUATED
            if requested_state == HandleState.CONSUMED
            else ReconciliationStage.R2_UNCERTAIN
        )
        return ReconciliationMetadata(
            handle_state=requested_state,
            reconciliation_stage=stage,
            canonical_path=CANONICAL_RECONCILIATION_PATH,
            substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
            formal_anchor=FORMAL_VERIFICATION_ANCHOR,
            policy_epoch=eff_policy_epoch,
            safety_plane_epoch=eff_safety_epoch,
            duplicate_escalation=None,
        )

    def downgrade_containment(self, *, reconciled: bool) -> ContainmentLevel:
        """Executa downgrade `L2 -> L1 -> L0` após reconciliação confirmada (`L5` absorvente)."""
        self.containment_level = downgrade_containment_level(
            self.containment_level, reconciled=reconciled
        )
        return self.containment_level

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
        source: str = "local_action_gate_metadata",
        trust_level: str = "L1_LOCAL_VERIFIED",
        freshness: int | None = None,
        resource_ids: Sequence[str] = (),
        policy_epoch: int | None = None,
        safety_plane_epoch: int | None = None,
        handle_state: HandleState = HandleState.CONSUMED,
    ) -> None:
        """Associa metadados cognitivos locais (ação, meta, âncora, recompensa e veto) a um `receiptHash`."""
        key = _normalize_hex32(receipt_hash)
        self._freshness_counter += 1
        self._local_metadata[key] = {
            "action": str(action),
            "goal": None if goal is None else str(goal),
            "anchor_state": None if anchor_state is None else str(anchor_state),
            "outcome": str(outcome),
            "reward": None if reward is None else float(reward),
            "gate_rejection_reason": (
                None if gate_rejection_reason is None else str(gate_rejection_reason)
            ),
            "source": str(source),
            "trust_level": str(trust_level),
            "freshness": self._freshness_counter if freshness is None else int(freshness),
            "resource_ids": tuple(str(rid) for rid in resource_ids),
            "policy_epoch": self.policy_epoch if policy_epoch is None else int(policy_epoch),
            "safety_plane_epoch": (
                self.safety_plane_epoch if safety_plane_epoch is None else int(safety_plane_epoch)
            ),
            "handle_state": handle_state,
        }

    def fetch_receipts(
        self,
        *,
        from_block: int | str = 0,
        to_block: int | str = "latest",
        verify: bool = True,
        gov2_mandate: Gov2Mandate | None = None,
    ) -> list[AnchoredReceipt]:
        """Busca logs `ReceiptAnchored` via `eth_getLogs`, verifica cadeia e aplica triagem C3/C4."""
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

        active_mandate = gov2_mandate if gov2_mandate is not None else self.gov2_mandate
        enriched: list[AnchoredReceipt] = []
        for item in decoded:
            onchain_provenance = build_provenance_tag(
                {
                    "receipt_hash": item.receipt_hash,
                    "parent_hash": item.parent_hash,
                    "model_id": item.model_id,
                    "sequence": item.sequence,
                    "mmr_root": item.mmr_root,
                },
                source="onchain_receipt_anchored",
                trust_level="L1_ANCHORED",
                freshness=item.sequence,
                plane="C1_ANCHORED",
            )
            onchain_reconciliation = ReconciliationMetadata(
                handle_state=HandleState.CONSUMED,
                reconciliation_stage=ReconciliationStage.R1_EFFECTUATED,
                canonical_path=CANONICAL_RECONCILIATION_PATH,
                substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                policy_epoch=self.policy_epoch,
                safety_plane_epoch=self.safety_plane_epoch,
                duplicate_escalation=None,
            )
            meta = self._local_metadata.get(item.receipt_hash)
            if meta is None:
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
                        provenance=onchain_provenance,
                        policy_epoch=self.policy_epoch,
                        safety_plane_epoch=self.safety_plane_epoch,
                        handle_state=HandleState.CONSUMED,
                        reconciliation=onchain_reconciliation,
                    )
                )
                continue

            triage = triage_context_metadata(
                item.receipt_hash,
                meta,
                freshness=item.sequence,
                mandate=active_mandate,
                default_policy_epoch=self.policy_epoch,
                default_safety_plane_epoch=self.safety_plane_epoch,
                prev_event_hash=self._v1_chain_head(),
            )
            self.last_triage_results[item.receipt_hash] = triage
            if not triage.allowed:
                self._record_tripwires_to_v1(triage.tripwires)
                # Bloqueia metadados L2 contaminados, preservando apenas o recibo C1 ancorado on-chain.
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
                        provenance=onchain_provenance,
                        policy_epoch=self.policy_epoch,
                        safety_plane_epoch=self.safety_plane_epoch,
                        handle_state=HandleState.CONSUMED,
                        reconciliation=onchain_reconciliation,
                    )
                )
                continue

            item_policy_epoch = int(meta.get("policy_epoch", self.policy_epoch))
            item_safety_epoch = int(meta.get("safety_plane_epoch", self.safety_plane_epoch))
            raw_handle_state = meta.get("handle_state", HandleState.CONSUMED)
            item_handle_state = (
                raw_handle_state
                if isinstance(raw_handle_state, HandleState)
                else HandleState(str(raw_handle_state))
            )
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
                    provenance=triage.provenance,
                    policy_epoch=item_policy_epoch,
                    safety_plane_epoch=item_safety_epoch,
                    handle_state=item_handle_state,
                    reconciliation=ReconciliationMetadata(
                        handle_state=item_handle_state,
                        reconciliation_stage=(
                            ReconciliationStage.R1_EFFECTUATED
                            if item_handle_state == HandleState.CONSUMED
                            else ReconciliationStage.R2_UNCERTAIN
                        ),
                        canonical_path=CANONICAL_RECONCILIATION_PATH,
                        substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                        formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                        policy_epoch=item_policy_epoch,
                        safety_plane_epoch=item_safety_epoch,
                        duplicate_escalation=None,
                    ),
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
        gov2_mandate: Gov2Mandate | None = None,
    ) -> list[AnchoredReceipt]:
        """Interface de leitura para o planejador HTN com triagem C3 Default-Deny e tagging C4."""
        active_mandate = gov2_mandate if gov2_mandate is not None else self.gov2_mandate
        receipts = self.fetch_receipts(
            from_block=from_block,
            to_block=to_block,
            verify=verify,
            gov2_mandate=active_mandate,
        )
        if limit <= 0:
            return []
        existing_hashes = {item.receipt_hash for item in receipts}
        for idx, (key, meta) in enumerate(self._local_metadata.items(), start=1):
            if key in existing_hashes:
                continue
            triage = triage_context_metadata(
                key,
                meta,
                freshness=int(meta.get("freshness", idx)),
                mandate=active_mandate,
                default_policy_epoch=self.policy_epoch,
                default_safety_plane_epoch=self.safety_plane_epoch,
                prev_event_hash=self._v1_chain_head(),
            )
            self.last_triage_results[key] = triage
            if not triage.allowed:
                self._record_tripwires_to_v1(triage.tripwires)
                continue

            outcome = str(meta.get("outcome") or "")
            if (
                outcome == "REJECTED_BY_ACTION_GATE"
                or meta.get("gate_rejection_reason") is not None
            ):
                item_policy_epoch = int(meta.get("policy_epoch", self.policy_epoch))
                item_safety_epoch = int(meta.get("safety_plane_epoch", self.safety_plane_epoch))
                raw_handle_state = meta.get("handle_state", HandleState.IN_FLIGHT)
                item_handle_state = (
                    raw_handle_state
                    if isinstance(raw_handle_state, HandleState)
                    else HandleState(str(raw_handle_state))
                )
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
                        provenance=triage.provenance,
                        policy_epoch=item_policy_epoch,
                        safety_plane_epoch=item_safety_epoch,
                        handle_state=item_handle_state,
                        reconciliation=ReconciliationMetadata(
                            handle_state=item_handle_state,
                            reconciliation_stage=(
                                ReconciliationStage.R5_RETRY_BLOCKED
                                if outcome == "REJECTED_BY_ACTION_GATE"
                                else ReconciliationStage.R2_UNCERTAIN
                            ),
                            canonical_path=CANONICAL_RECONCILIATION_PATH,
                            substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                            formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                            policy_epoch=item_policy_epoch,
                            safety_plane_epoch=item_safety_epoch,
                            duplicate_escalation=None,
                        ),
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


RETRACTION_PAYLOAD_DOMAIN = b"AKG-WORMGRAPH-RETRACTION-v1:"


class PersistenceContinuityError(EpisodicMemoryVerificationError):
    """Erro fail-closed para violações de persistência, continuidade ou tombstone LGPD (`M3`–`M6`, `OD-23`)."""

    def __init__(self, message: str, *, code: str = "FAIL_CLOSED:PERSISTENCE_CONTINUITY") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SnapshotAnchor:
    """Âncora atômica de snapshot vinculada ao log append-only, raiz MMR e política (`SS-I9..SS-I12`, `TM-09`)."""

    snapshot_id: str
    anchor_seq: int
    mmr_leaf_count: int
    mmr_root: str
    log_head_digest: str
    state_root: str
    policy_root: str
    policy_epoch: int
    safety_plane_epoch: int
    retraction_count: int = 0
    prev_snapshot_id: str = ZERO_BYTES32_HEX
    anchor_digest: str = ""


@dataclass(frozen=True)
class ContinuityReplayToken:
    """Token verificável de continuidade entre sessões (`SS-I13..SS-I15`, `TM-11`, `TM-13`, `TM-14`)."""

    session_id: str
    snapshot_anchor: SnapshotAnchor
    last_committed_seq: int
    last_valid_frame_seq: int
    issued_at_seq: int
    policy_epoch: int
    safety_plane_epoch: int
    token_digest: str


@dataclass(frozen=True)
class LgpdTombstoneRecord:
    """Registro append-only de tombstone LGPD (`OD-23` / `SS-I16`) via crypto-shredding + `RetractionEvent`."""

    tombstone_id: str
    subject_id_hash: str
    target_record_hashes: tuple[str, ...]
    retraction_record_hash: str
    retraction_leaf_index: int
    parent_hash: str
    mmr_root_before: str
    mmr_root_after: str
    leaf_count_before: int
    leaf_count_after: int
    reason: str
    key_fingerprint: str
    shredded_at_seq: int
    consistency_proof_digest: str


def _get_aesgcm_types() -> tuple[Any, type[Exception]]:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM, InvalidTag


def _subject_id_hash(subject_id: str) -> str:
    cleaned = str(subject_id).strip()
    if not cleaned:
        raise PersistenceContinuityError(
            "FAIL_CLOSED: subject_id não pode estar vazio",
            code="FAIL_CLOSED:INVALID_SUBJECT_ID",
        )
    digest = hashlib.sha256(b"ARKHE-LGPD-SUBJECT-v1:" + cleaned.encode("utf-8")).hexdigest()
    return "0x" + digest


def _compute_policy_root(
    policy_epoch: int,
    safety_plane_epoch: int,
    gov2_mandate: Gov2Mandate | None,
) -> str:
    payload = {
        "policy_epoch": int(policy_epoch),
        "safety_plane_epoch": int(safety_plane_epoch),
        "mandate_id": gov2_mandate.mandate_id if gov2_mandate is not None else None,
    }
    return "0x" + _canonical_sha256(payload)


def _compute_snapshot_anchor_digest(anchor: SnapshotAnchor) -> str:
    payload = {
        "snapshot_id": anchor.snapshot_id,
        "anchor_seq": int(anchor.anchor_seq),
        "mmr_leaf_count": int(anchor.mmr_leaf_count),
        "mmr_root": anchor.mmr_root,
        "log_head_digest": anchor.log_head_digest,
        "state_root": anchor.state_root,
        "policy_root": anchor.policy_root,
        "policy_epoch": int(anchor.policy_epoch),
        "safety_plane_epoch": int(anchor.safety_plane_epoch),
        "retraction_count": int(anchor.retraction_count),
        "prev_snapshot_id": anchor.prev_snapshot_id,
    }
    return "0x" + _canonical_sha256(payload)


def _snapshot_anchor_to_dict(anchor: SnapshotAnchor) -> dict[str, Any]:
    return {
        "snapshot_id": anchor.snapshot_id,
        "anchor_seq": int(anchor.anchor_seq),
        "mmr_leaf_count": int(anchor.mmr_leaf_count),
        "mmr_root": anchor.mmr_root,
        "log_head_digest": anchor.log_head_digest,
        "state_root": anchor.state_root,
        "policy_root": anchor.policy_root,
        "policy_epoch": int(anchor.policy_epoch),
        "safety_plane_epoch": int(anchor.safety_plane_epoch),
        "retraction_count": int(anchor.retraction_count),
        "prev_snapshot_id": anchor.prev_snapshot_id,
        "anchor_digest": anchor.anchor_digest,
    }


def _snapshot_anchor_from_dict(data: Mapping[str, Any]) -> SnapshotAnchor:
    try:
        anchor = SnapshotAnchor(
            snapshot_id=str(data["snapshot_id"]),
            anchor_seq=int(data["anchor_seq"]),
            mmr_leaf_count=int(data["mmr_leaf_count"]),
            mmr_root=_normalize_hex32(str(data["mmr_root"])),
            log_head_digest=_normalize_hex32(str(data["log_head_digest"])),
            state_root=_normalize_hex32(str(data["state_root"])),
            policy_root=_normalize_hex32(str(data["policy_root"])),
            policy_epoch=int(data["policy_epoch"]),
            safety_plane_epoch=int(data["safety_plane_epoch"]),
            retraction_count=int(data.get("retraction_count", 0)),
            prev_snapshot_id=_normalize_hex32(str(data.get("prev_snapshot_id", ZERO_BYTES32_HEX))),
            anchor_digest=str(data["anchor_digest"]),
        )
    except (KeyError, TypeError, ValueError, EpisodicMemoryVerificationError) as exc:
        raise PersistenceContinuityError(
            f"FAIL_CLOSED: SnapshotAnchor malformado: {exc}",
            code="FAIL_CLOSED:MALFORMED_SNAPSHOT_ANCHOR",
        ) from exc

    expected_digest = _compute_snapshot_anchor_digest(anchor)
    if anchor.anchor_digest != expected_digest:
        raise PersistenceContinuityError(
            "FAIL_CLOSED: anchor_digest divergente em SnapshotAnchor (checkpoint envenenado)",
            code="FAIL_CLOSED:POISONED_SNAPSHOT_ANCHOR",
        )
    return anchor


def _compute_continuity_token_digest(
    *,
    session_id: str,
    snapshot_anchor: SnapshotAnchor,
    last_committed_seq: int,
    last_valid_frame_seq: int,
    issued_at_seq: int,
    policy_epoch: int,
    safety_plane_epoch: int,
) -> str:
    payload = {
        "session_id": session_id,
        "snapshot_anchor_digest": snapshot_anchor.anchor_digest,
        "snapshot_id": snapshot_anchor.snapshot_id,
        "last_committed_seq": int(last_committed_seq),
        "last_valid_frame_seq": int(last_valid_frame_seq),
        "issued_at_seq": int(issued_at_seq),
        "policy_epoch": int(policy_epoch),
        "safety_plane_epoch": int(safety_plane_epoch),
    }
    return "0x" + _canonical_sha256(payload)


def _tombstone_to_dict(record: LgpdTombstoneRecord) -> dict[str, Any]:
    return {
        "tombstone_id": record.tombstone_id,
        "subject_id_hash": record.subject_id_hash,
        "target_record_hashes": list(record.target_record_hashes),
        "retraction_record_hash": record.retraction_record_hash,
        "retraction_leaf_index": int(record.retraction_leaf_index),
        "parent_hash": record.parent_hash,
        "mmr_root_before": record.mmr_root_before,
        "mmr_root_after": record.mmr_root_after,
        "leaf_count_before": int(record.leaf_count_before),
        "leaf_count_after": int(record.leaf_count_after),
        "reason": record.reason,
        "key_fingerprint": record.key_fingerprint,
        "shredded_at_seq": int(record.shredded_at_seq),
        "consistency_proof_digest": record.consistency_proof_digest,
    }


def _tombstone_from_dict(data: Mapping[str, Any]) -> LgpdTombstoneRecord:
    return LgpdTombstoneRecord(
        tombstone_id=str(data["tombstone_id"]),
        subject_id_hash=str(data["subject_id_hash"]),
        target_record_hashes=tuple(str(h) for h in data["target_record_hashes"]),
        retraction_record_hash=str(data["retraction_record_hash"]),
        retraction_leaf_index=int(data["retraction_leaf_index"]),
        parent_hash=str(data["parent_hash"]),
        mmr_root_before=str(data["mmr_root_before"]),
        mmr_root_after=str(data["mmr_root_after"]),
        leaf_count_before=int(data["leaf_count_before"]),
        leaf_count_after=int(data["leaf_count_after"]),
        reason=str(data["reason"]),
        key_fingerprint=str(data["key_fingerprint"]),
        shredded_at_seq=int(data["shredded_at_seq"]),
        consistency_proof_digest=str(data["consistency_proof_digest"]),
    )


def _encode_retraction_leaf_hash(
    *,
    target_record_hashes: tuple[str, ...],
    reason: str,
    at_seq: int,
    parent_hash: str,
    subject_id_hash: str,
    key_fingerprint: str,
) -> str:
    body = json.dumps(
        {
            "target_record_hashes": list(target_record_hashes),
            "reason": reason,
            "at_seq": int(at_seq),
            "parent_hash": parent_hash,
            "subject_id_hash": subject_id_hash,
            "key_fingerprint": key_fingerprint,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return keccak256_hex(RETRACTION_PAYLOAD_DOMAIN + body)


def _compute_consistency_proof_digest(
    *,
    leaf_count_before: int,
    mmr_root_before: str,
    leaf_count_after: int,
    mmr_root_after: str,
    prefix_hashes: Sequence[str],
    suffix_hashes: Sequence[str],
) -> str:
    payload = {
        "leaf_count_before": int(leaf_count_before),
        "mmr_root_before": mmr_root_before,
        "leaf_count_after": int(leaf_count_after),
        "mmr_root_after": mmr_root_after,
        "prefix_digest": _canonical_sha256({"hashes": list(prefix_hashes)}),
        "suffix_digest": _canonical_sha256({"hashes": list(suffix_hashes)}),
    }
    return "0x" + _canonical_sha256(payload)


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


class EpisodicMemoryWormGraphAdapter:
    """Adaptador de compatibilidade que expõe `EpisodicMemoryAdapter` como `WormGraphReceiptClient`.

    Estende a ponte episódica com persistência transacional (`M3`), continuidade entre sessões
    (`M4`–`M5`) e tombstones LGPD (`M6` / `OD-23`) compatíveis com `ADR-022` e `RetractionEvent`.
    """

    def __init__(
        self,
        adapter: EpisodicMemoryAdapter,
        *,
        verify: bool = True,
        storage_dir: str | Path | None = None,
    ) -> None:
        self.adapter = adapter
        self.verify = bool(verify)
        self.storage_dir: Path | None = Path(storage_dir) if storage_dir is not None else None
        self.last_committed_seq: int = 0
        self.last_valid_frame_seq: int = 0
        self._latest_anchor: SnapshotAnchor | None = None
        self._anchor_history: list[SnapshotAnchor] = []
        self._leaves: list[dict[str, Any]] = []
        self._leaf_index_by_hash: dict[str, int] = {}
        self._leaf_seq_by_hash: dict[str, int] = {}
        self._retractions: list[LgpdTombstoneRecord] = []
        self._retracted_hashes: set[str] = set()
        self._subject_keys: dict[str, bytearray] = {}
        self._shredded_subjects: set[str] = set()
        self._pii_envelopes: dict[str, dict[str, Any]] = {}
        self._last_wal_digest: str = ZERO_BYTES32_HEX

    @property
    def latest_snapshot_anchor(self) -> SnapshotAnchor | None:
        return self._latest_anchor

    @property
    def retractions(self) -> tuple[LgpdTombstoneRecord, ...]:
        return tuple(self._retractions)

    def is_retracted(self, receipt_hash: str) -> bool:
        try:
            key = _normalize_hex32(receipt_hash)
        except EpisodicMemoryVerificationError:
            return False
        return key in self._retracted_hashes

    def is_subject_shredded(self, subject_id: str) -> bool:
        return _subject_id_hash(subject_id) in self._shredded_subjects

    def _ensure_safe_storage_dir(self) -> Path:
        if self.storage_dir is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: storage_dir não configurado para persistência durável",
                code="FAIL_CLOSED:STORAGE_DIR_NOT_CONFIGURED",
            )
        target = self.storage_dir
        if os.path.islink(target):
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: symlink rejeitado em storage_dir ({target})",
                code="FAIL_CLOSED:SYMLINK_REJECTED",
            )
        target.mkdir(parents=True, exist_ok=True)
        if target.is_symlink() or not target.is_dir():
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: storage_dir inválido ou symlink ({target})",
                code="FAIL_CLOSED:SYMLINK_REJECTED",
            )
        return target

    def _safe_storage_path(self, filename: str) -> Path:
        if "/" in filename or "\\" in filename or ".." in filename:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: path traversal rejeitado: {filename!r}",
                code="FAIL_CLOSED:PATH_TRAVERSAL_REJECTED",
            )
        base = self._ensure_safe_storage_dir()
        base_resolved = base.resolve()
        candidate = base / filename
        if os.path.islink(candidate):
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: symlink rejeitado em arquivo de persistência ({candidate})",
                code="FAIL_CLOSED:SYMLINK_REJECTED",
            )
        if candidate.resolve().parent != base_resolved:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: arquivo fora da raiz canônica de storage ({candidate})",
                code="FAIL_CLOSED:PATH_TRAVERSAL_REJECTED",
            )
        return candidate

    def _atomic_write_text(
        self,
        target: Path,
        content: str,
        *,
        stop_before_rename: bool = False,
    ) -> None:
        tmp_path = self._safe_storage_path(f"{target.name}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            os.write(fd, content.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        if stop_before_rename:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: crash simulado antes do rename atômico de commit.anchor",
                code="SIMULATED_CRASH_BEFORE_RENAME",
            )
        os.replace(str(tmp_path), str(target))
        _fsync_directory(target.parent)

    def _append_line_fsync(self, target: Path, line: str) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_directory(target.parent)

    def _sync_onchain_leaves(self) -> None:
        receipts = self.adapter.fetch_receipts(verify=self.verify)
        for receipt in receipts:
            key = receipt.receipt_hash
            if key in self._leaf_index_by_hash:
                idx = self._leaf_index_by_hash[key]
                existing = self._leaves[idx]
                if existing["leaf_hash"] != key:
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED: mutação retroativa detectada na folha histórica {idx}",
                        code="FAIL_CLOSED:RETROACTIVE_LEAF_MUTATION",
                    )
                continue
            parent_hash = self._leaves[-1]["leaf_hash"] if self._leaves else ZERO_BYTES32_HEX
            self._leaves.append(
                {
                    "kind": "ActionGateReceipt",
                    "leaf_hash": key,
                    "parent_hash": parent_hash,
                    "sequence": int(receipt.sequence),
                }
            )
            self._leaf_index_by_hash[key] = len(self._leaves) - 1
            self._leaf_seq_by_hash[key] = int(receipt.sequence)

    def _persist_pii_vault_state(self) -> None:
        if self.storage_dir is None:
            return
        keys_path = self._safe_storage_path("subject_keys.json")
        keys_payload = {
            "active_keys": {
                subj_hash: base64.b64encode(bytes(dek)).decode("ascii")
                for subj_hash, dek in sorted(self._subject_keys.items())
            },
            "shredded_subjects": sorted(self._shredded_subjects),
        }
        self._atomic_write_text(
            keys_path,
            json.dumps(keys_payload, sort_keys=True, separators=(",", ":")),
        )

        envelopes_path = self._safe_storage_path("pii_envelopes.json")
        self._atomic_write_text(
            envelopes_path,
            json.dumps(self._pii_envelopes, sort_keys=True, separators=(",", ":")),
        )

    def _load_pii_vault_state(self) -> None:
        if self.storage_dir is None:
            return
        keys_path = self._safe_storage_path("subject_keys.json")
        if keys_path.exists():
            raw = json.loads(keys_path.read_text(encoding="utf-8"))
            self._subject_keys = {
                str(subj_hash): bytearray(base64.b64decode(b64_key))
                for subj_hash, b64_key in raw.get("active_keys", {}).items()
            }
            self._shredded_subjects = {str(s) for s in raw.get("shredded_subjects", [])}
        envelopes_path = self._safe_storage_path("pii_envelopes.json")
        if envelopes_path.exists():
            raw_env = json.loads(envelopes_path.read_text(encoding="utf-8"))
            self._pii_envelopes = {str(k): dict(v) for k, v in raw_env.items()}

    def commit_snapshot_anchor(
        self,
        *,
        session_id: str,
        state_projection: Mapping[str, Any] | None = None,
        simulate_crash_stage: Literal["after_wal", "before_rename", "torn_wal"] | None = None,
    ) -> SnapshotAnchor:
        cleaned_session = str(session_id).strip()
        if not cleaned_session:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: session_id não pode estar vazio",
                code="FAIL_CLOSED:INVALID_SESSION_ID",
            )
        self._sync_onchain_leaves()

        leaf_hashes = [str(item["leaf_hash"]) for item in self._leaves]
        mmr_leaf_count = len(leaf_hashes)
        mmr_root = compute_mmr_root(leaf_hashes)
        log_head_digest = leaf_hashes[-1] if leaf_hashes else ZERO_BYTES32_HEX
        next_anchor_seq = self.last_committed_seq + 1
        prev_snapshot_id = (
            self._latest_anchor.snapshot_id if self._latest_anchor is not None else ZERO_BYTES32_HEX
        )
        policy_root = _compute_policy_root(
            self.adapter.policy_epoch,
            self.adapter.safety_plane_epoch,
            self.adapter.gov2_mandate,
        )
        state_root = "0x" + _canonical_sha256(
            {
                "session_id": cleaned_session,
                "projection": dict(state_projection or {}),
                "mmr_leaf_count": mmr_leaf_count,
                "mmr_root": mmr_root,
                "retraction_count": len(self._retractions),
                "shredded_subjects": sorted(self._shredded_subjects),
            }
        )
        snapshot_id = "0x" + _canonical_sha256(
            {
                "anchor_seq": next_anchor_seq,
                "mmr_leaf_count": mmr_leaf_count,
                "mmr_root": mmr_root,
                "log_head_digest": log_head_digest,
                "state_root": state_root,
                "policy_root": policy_root,
                "retraction_count": len(self._retractions),
                "prev_snapshot_id": prev_snapshot_id,
            }
        )
        unsigned_anchor = SnapshotAnchor(
            snapshot_id=snapshot_id,
            anchor_seq=next_anchor_seq,
            mmr_leaf_count=mmr_leaf_count,
            mmr_root=mmr_root,
            log_head_digest=log_head_digest,
            state_root=state_root,
            policy_root=policy_root,
            policy_epoch=int(self.adapter.policy_epoch),
            safety_plane_epoch=int(self.adapter.safety_plane_epoch),
            retraction_count=len(self._retractions),
            prev_snapshot_id=prev_snapshot_id,
            anchor_digest="",
        )
        anchor = SnapshotAnchor(
            snapshot_id=unsigned_anchor.snapshot_id,
            anchor_seq=unsigned_anchor.anchor_seq,
            mmr_leaf_count=unsigned_anchor.mmr_leaf_count,
            mmr_root=unsigned_anchor.mmr_root,
            log_head_digest=unsigned_anchor.log_head_digest,
            state_root=unsigned_anchor.state_root,
            policy_root=unsigned_anchor.policy_root,
            policy_epoch=unsigned_anchor.policy_epoch,
            safety_plane_epoch=unsigned_anchor.safety_plane_epoch,
            retraction_count=unsigned_anchor.retraction_count,
            prev_snapshot_id=unsigned_anchor.prev_snapshot_id,
            anchor_digest=_compute_snapshot_anchor_digest(unsigned_anchor),
        )

        if self.storage_dir is not None:
            wal_path = self._safe_storage_path("wal.jsonl")
            anchor_path = self._safe_storage_path("commit.anchor")
            history_path = self._safe_storage_path("anchor_history.jsonl")

            if simulate_crash_stage == "torn_wal":
                self._append_line_fsync(wal_path, '{"wal_seq":999999,"truncated":')
                raise PersistenceContinuityError(
                    "FAIL_CLOSED: crash simulado com frame WAL rasgado",
                    code="SIMULATED_CRASH_TORN_WAL",
                )

            next_wal_seq = self.last_valid_frame_seq + 1
            frame_body = {
                "wal_seq": next_wal_seq,
                "anchor_seq": anchor.anchor_seq,
                "prev_frame_digest": self._last_wal_digest,
                "anchor": _snapshot_anchor_to_dict(anchor),
                "leaves": list(self._leaves),
                "retractions": [_tombstone_to_dict(r) for r in self._retractions],
                "shredded_subjects": sorted(self._shredded_subjects),
            }
            frame_digest = "0x" + _canonical_sha256(frame_body)
            frame_record = {**frame_body, "frame_digest": frame_digest}
            self._append_line_fsync(
                wal_path,
                json.dumps(frame_record, sort_keys=True, separators=(",", ":")),
            )
            self.last_valid_frame_seq = next_wal_seq
            self._last_wal_digest = frame_digest

            if simulate_crash_stage == "after_wal":
                raise PersistenceContinuityError(
                    "FAIL_CLOSED: crash simulado após escrita do WAL sem commit.anchor",
                    code="SIMULATED_CRASH_AFTER_WAL",
                )

            anchor_json = json.dumps(
                _snapshot_anchor_to_dict(anchor), sort_keys=True, separators=(",", ":")
            )
            self._atomic_write_text(
                anchor_path,
                anchor_json,
                stop_before_rename=(simulate_crash_stage == "before_rename"),
            )
            self._append_line_fsync(history_path, anchor_json)
            self._persist_pii_vault_state()

        self._latest_anchor = anchor
        self.last_committed_seq = anchor.anchor_seq
        self.last_valid_frame_seq = max(self.last_valid_frame_seq, anchor.anchor_seq)
        self._anchor_history.append(anchor)
        return anchor

    def recover_from_storage(self) -> SnapshotAnchor | None:
        self._ensure_safe_storage_dir()
        anchor_path = self._safe_storage_path("commit.anchor")
        tmp_anchor_path = self._safe_storage_path("commit.anchor.tmp")
        wal_path = self._safe_storage_path("wal.jsonl")
        history_path = self._safe_storage_path("anchor_history.jsonl")

        if tmp_anchor_path.exists():
            tmp_anchor_path.unlink()

        if not anchor_path.exists():
            self._load_pii_vault_state()
            self._sync_onchain_leaves()
            return None

        try:
            raw_anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: commit.anchor corrompido: {exc}",
                code="FAIL_CLOSED:CORRUPTED_COMMIT_ANCHOR",
            ) from exc

        committed_anchor = _snapshot_anchor_from_dict(raw_anchor)

        # Valida histórico pós-linearização para detectar rollback ou fork (TM-01 / TM-12).
        parsed_history: list[SnapshotAnchor] = []
        if history_path.exists():
            expected_prev = ZERO_BYTES32_HEX
            for idx, line in enumerate(history_path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    hist_item = _snapshot_anchor_from_dict(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED: anchor_history.jsonl corrompido na linha {idx}",
                        code="FAIL_CLOSED:CORRUPTED_ANCHOR_HISTORY",
                    ) from exc
                if hist_item.anchor_seq != idx or hist_item.prev_snapshot_id != expected_prev:
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED: quebra de cadeia em anchor_history.jsonl no seq {idx}",
                        code="FAIL_CLOSED:ANCHOR_HISTORY_FORK",
                    )
                expected_prev = hist_item.snapshot_id
                parsed_history.append(hist_item)

            if parsed_history:
                latest_hist = parsed_history[-1]
                if (
                    committed_anchor.anchor_seq < latest_hist.anchor_seq
                    or committed_anchor.snapshot_id != latest_hist.snapshot_id
                ):
                    raise PersistenceContinuityError(
                        "FAIL_CLOSED: rollback ou divergência detectada em commit.anchor vs anchor_history.jsonl",
                        code="FAIL_CLOSED:ANCHOR_ROLLBACK_DETECTED",
                    )

        # Reconstrói e valida frames WAL até o ponto de linearização (sem promover órfãos TM-13).
        committed_frame: dict[str, Any] | None = None
        last_valid_frame_seq = 0
        last_wal_digest = ZERO_BYTES32_HEX
        valid_wal_lines: list[str] = []
        torn_tail_detected = False

        if wal_path.exists():
            lines = wal_path.read_text(encoding="utf-8").splitlines()
            for line_idx, line in enumerate(lines):
                if not line.strip():
                    continue
                is_last_line = line_idx == len(lines) - 1
                try:
                    frame = json.loads(line)
                    if not isinstance(frame, dict):
                        raise ValueError("frame não é objeto JSON")
                    frame_digest = str(frame["frame_digest"])
                    body = {k: v for k, v in frame.items() if k != "frame_digest"}
                    if "0x" + _canonical_sha256(body) != frame_digest:
                        raise ValueError("frame_digest inválido")
                    if str(frame["prev_frame_digest"]) != last_wal_digest:
                        raise ValueError("prev_frame_digest divergente")
                    wal_seq = int(frame["wal_seq"])
                    if wal_seq != last_valid_frame_seq + 1:
                        raise ValueError("wal_seq não monotônico")
                except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                    # Cauda rasgada após o commit.anchor linearizado é descartada sem promover órfão.
                    if committed_frame is not None and is_last_line:
                        torn_tail_detected = True
                        break
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED: corrupção no prefixo comprometido do WAL (linha {line_idx + 1}): {exc}",
                        code="FAIL_CLOSED:CORRUPTED_COMMITTED_WAL",
                    ) from exc

                last_valid_frame_seq = wal_seq
                last_wal_digest = frame_digest
                valid_wal_lines.append(line)

                frame_anchor = _snapshot_anchor_from_dict(frame["anchor"])
                if (
                    frame_anchor.anchor_seq == committed_anchor.anchor_seq
                    and frame_anchor.snapshot_id == committed_anchor.snapshot_id
                ):
                    committed_frame = frame

        if committed_frame is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: commit.anchor sem frame correspondente validado no WAL",
                code="FAIL_CLOSED:MISSING_WAL_FOR_ANCHOR",
            )

        if torn_tail_detected:
            self._atomic_write_text(wal_path, "\n".join(valid_wal_lines) + "\n")

        # Restaura estado exclusivamente no ponto de linearização (`commit.anchor`).
        self._leaves = [dict(leaf) for leaf in committed_frame.get("leaves", [])]
        self._leaf_index_by_hash = {
            str(leaf["leaf_hash"]): idx for idx, leaf in enumerate(self._leaves)
        }
        self._leaf_seq_by_hash = {
            str(leaf["leaf_hash"]): int(leaf.get("sequence", idx + 1))
            for idx, leaf in enumerate(self._leaves)
        }
        self._retractions = [
            _tombstone_from_dict(item) for item in committed_frame.get("retractions", [])
        ]
        self._retracted_hashes = {h for rec in self._retractions for h in rec.target_record_hashes}
        self._shredded_subjects = {str(s) for s in committed_frame.get("shredded_subjects", [])}
        self._load_pii_vault_state()

        # Validação integral 1..=N do MMR e da cadeia on-chain (TM-09).
        leaf_hashes = [str(item["leaf_hash"]) for item in self._leaves]
        if len(leaf_hashes) != committed_anchor.mmr_leaf_count:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: mmr_leaf_count divergente na recuperação do snapshot",
                code="FAIL_CLOSED:MMR_LEAF_COUNT_MISMATCH",
            )
        recomputed_mmr = compute_mmr_root(leaf_hashes)
        if recomputed_mmr != committed_anchor.mmr_root:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: mmr_root divergente na recuperação do snapshot (TM-09)",
                code="FAIL_CLOSED:POISONED_SNAPSHOT_MMR",
            )
        expected_head = leaf_hashes[-1] if leaf_hashes else ZERO_BYTES32_HEX
        if expected_head != committed_anchor.log_head_digest:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: log_head_digest divergente na recuperação do snapshot",
                code="FAIL_CLOSED:LOG_HEAD_MISMATCH",
            )

        self._sync_onchain_leaves()

        self._latest_anchor = committed_anchor
        self._anchor_history = parsed_history if parsed_history else [committed_anchor]
        self.last_committed_seq = committed_anchor.anchor_seq
        self.last_valid_frame_seq = max(last_valid_frame_seq, committed_anchor.anchor_seq)
        self._last_wal_digest = last_wal_digest
        return committed_anchor

    def issue_continuity_token(self, *, session_id: str) -> ContinuityReplayToken:
        cleaned_session = str(session_id).strip()
        if not cleaned_session:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: session_id não pode estar vazio",
                code="FAIL_CLOSED:INVALID_SESSION_ID",
            )
        if self._latest_anchor is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: nenhum SnapshotAnchor comprometido para emitir token de continuidade",
                code="FAIL_CLOSED:NO_COMMITTED_SNAPSHOT",
            )
        anchor = self._latest_anchor
        digest = _compute_continuity_token_digest(
            session_id=cleaned_session,
            snapshot_anchor=anchor,
            last_committed_seq=self.last_committed_seq,
            last_valid_frame_seq=self.last_valid_frame_seq,
            issued_at_seq=anchor.anchor_seq,
            policy_epoch=anchor.policy_epoch,
            safety_plane_epoch=anchor.safety_plane_epoch,
        )
        return ContinuityReplayToken(
            session_id=cleaned_session,
            snapshot_anchor=anchor,
            last_committed_seq=self.last_committed_seq,
            last_valid_frame_seq=self.last_valid_frame_seq,
            issued_at_seq=anchor.anchor_seq,
            policy_epoch=anchor.policy_epoch,
            safety_plane_epoch=anchor.safety_plane_epoch,
            token_digest=digest,
        )

    def resume_session(
        self,
        token: ContinuityReplayToken,
        *,
        expected_policy_epoch: int | None = None,
        expected_safety_plane_epoch: int | None = None,
    ) -> SnapshotAnchor:
        if not str(token.session_id).strip():
            raise PersistenceContinuityError(
                "FAIL_CLOSED: token de continuidade sem session_id",
                code="FAIL_CLOSED:REPLAY_TOKEN_INVALID",
            )

        # Valida integridade criptográfica do SnapshotAnchor e do próprio token (TM-09 / TM-14).
        expected_anchor_digest = _compute_snapshot_anchor_digest(token.snapshot_anchor)
        if token.snapshot_anchor.anchor_digest != expected_anchor_digest:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: SnapshotAnchor adulterado no token de continuidade",
                code="FAIL_CLOSED:POISONED_SNAPSHOT_ANCHOR",
            )
        expected_token_digest = _compute_continuity_token_digest(
            session_id=token.session_id,
            snapshot_anchor=token.snapshot_anchor,
            last_committed_seq=token.last_committed_seq,
            last_valid_frame_seq=token.last_valid_frame_seq,
            issued_at_seq=token.issued_at_seq,
            policy_epoch=token.policy_epoch,
            safety_plane_epoch=token.safety_plane_epoch,
        )
        if token.token_digest != expected_token_digest:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: token_digest inválido em ContinuityReplayToken",
                code="FAIL_CLOSED:REPLAY_TOKEN_INVALID",
            )

        # Checagem de epoch lógico (nunca relógio autodeclarado, TM-11).
        if expected_policy_epoch is not None and int(token.policy_epoch) != int(
            expected_policy_epoch
        ):
            raise PersistenceContinuityError(
                "FAIL_CLOSED: deriva de policy_epoch na retomada de sessão",
                code="FAIL_CLOSED:POLICY_EPOCH_DRIFT",
            )
        if expected_safety_plane_epoch is not None and int(token.safety_plane_epoch) != int(
            expected_safety_plane_epoch
        ):
            raise PersistenceContinuityError(
                "FAIL_CLOSED: deriva de safety_plane_epoch na retomada de sessão",
                code="FAIL_CLOSED:SAFETY_PLANE_EPOCH_DRIFT",
            )

        # Revalida integralmente o log 1..=N a partir do storage antes de aceitar o token (TM-09).
        if self.storage_dir is not None:
            recovered = self.recover_from_storage()
        else:
            self._sync_onchain_leaves()
            recovered = self._latest_anchor

        if recovered is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: nenhum SnapshotAnchor persistido encontrado para retomada",
                code="FAIL_CLOSED:NO_COMMITTED_SNAPSHOT",
            )
        if recovered != token.snapshot_anchor or token.last_committed_seq != recovered.anchor_seq:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: token de continuidade diverge do SnapshotAnchor linearizado",
                code="FAIL_CLOSED:REPLAY_ANCHOR_MISMATCH",
            )

        self.verify_append_only_consistency(recovered.mmr_leaf_count, recovered.mmr_root)
        return recovered

    def record_subject_pii_payload(
        self,
        receipt_hash: str,
        *,
        subject_id: str,
        pii_payload: Mapping[str, Any],
        consent_scope: str,
    ) -> str:
        key = _normalize_hex32(receipt_hash)
        cleaned_scope = str(consent_scope).strip()
        if not cleaned_scope:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: consent_scope obrigatório para registro de PII",
                code="FAIL_CLOSED:EMPTY_CONSENT_SCOPE",
            )
        subj_hash = _subject_id_hash(subject_id)
        if subj_hash in self._shredded_subjects:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: titular já passou por crypto-shredding LGPD (OD-23)",
                code="FAIL_CLOSED:SUBJECT_SHREDDED",
            )
        if key in self._retracted_hashes:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: recibo alvo já retratado no grafo append-only",
                code="FAIL_CLOSED:RECEIPT_RETRACTED",
            )

        AESGCM, _ = _get_aesgcm_types()
        dek = self._subject_keys.get(subj_hash)
        if dek is None:
            dek = bytearray(os.urandom(32))
            self._subject_keys[subj_hash] = dek

        nonce = os.urandom(12)
        aad = json.dumps(
            {
                "receipt_hash": key,
                "subject_id_hash": subj_hash,
                "consent_scope": cleaned_scope,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        plaintext = json.dumps(dict(pii_payload), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        ciphertext = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
        pii_commitment = "0x" + hashlib.sha256(ciphertext).hexdigest()
        key_fingerprint = "0x" + hashlib.sha256(bytes(dek)).hexdigest()

        self._pii_envelopes[key] = {
            "receipt_hash": key,
            "subject_id_hash": subj_hash,
            "consent_scope": cleaned_scope,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "pii_commitment": pii_commitment,
            "key_fingerprint": key_fingerprint,
        }
        self._persist_pii_vault_state()
        return pii_commitment

    def read_subject_pii_payload(
        self,
        receipt_hash: str,
        *,
        subject_id: str,
    ) -> dict[str, Any]:
        key = _normalize_hex32(receipt_hash)
        subj_hash = _subject_id_hash(subject_id)

        if subj_hash in self._shredded_subjects:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: chave do titular destruída por tombstone LGPD (OD-23)",
                code="FAIL_CLOSED:SUBJECT_SHREDDED",
            )
        if key in self._retracted_hashes:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: payload indisponível — folha retratada por RetractionEvent",
                code="FAIL_CLOSED:RECEIPT_RETRACTED",
            )

        envelope = self._pii_envelopes.get(key)
        if envelope is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: envelope PII não encontrado para o receipt_hash informado",
                code="FAIL_CLOSED:PII_ENVELOPE_NOT_FOUND",
            )
        if envelope.get("subject_id_hash") != subj_hash:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: subject_id não autorizado para este envelope PII",
                code="FAIL_CLOSED:UNAUTHORIZED_SUBJECT",
            )
        dek = self._subject_keys.get(subj_hash)
        if dek is None:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: chave criptográfica do titular indisponível (crypto-shredded)",
                code="FAIL_CLOSED:SUBJECT_KEY_MISSING",
            )

        AESGCM, InvalidTag = _get_aesgcm_types()
        nonce = base64.b64decode(str(envelope["nonce_b64"]))
        ciphertext = base64.b64decode(str(envelope["ciphertext_b64"]))
        aad = json.dumps(
            {
                "receipt_hash": key,
                "subject_id_hash": subj_hash,
                "consent_scope": str(envelope["consent_scope"]),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            plaintext = AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: falha de autenticação AES-256-GCM no envelope PII",
                code="FAIL_CLOSED:PII_ENVELOPE_INTEGRITY_ERROR",
            ) from exc

        return dict(json.loads(plaintext.decode("utf-8")))

    def tombstone_subject_lgpd(
        self,
        *,
        subject_id: str,
        reason: str,
        target_receipt_hashes: Sequence[str] | None = None,
        at_seq: int | None = None,
    ) -> LgpdTombstoneRecord:
        self._sync_onchain_leaves()
        cleaned_reason = str(reason).strip()
        if not cleaned_reason:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: justificativa (reason) da retratação LGPD não pode estar vazia",
                code="FAIL_CLOSED:EMPTY_RETRACTION_REASON",
            )
        subj_hash = _subject_id_hash(subject_id)

        if target_receipt_hashes is None:
            inferred = [
                k
                for k, env in self._pii_envelopes.items()
                if env.get("subject_id_hash") == subj_hash
            ]
            raw_targets: Sequence[str] = inferred
        else:
            raw_targets = target_receipt_hashes

        if not raw_targets:
            raise PersistenceContinuityError(
                "FAIL_CLOSED: tombstone LGPD requer ao menos um target_receipt_hash comprometido",
                code="FAIL_CLOSED:TARGET_NOT_FOUND",
            )

        normalized_targets: list[str] = []
        min_required_seq = 0
        for raw_hash in raw_targets:
            norm = _normalize_hex32(raw_hash)
            if norm == ZERO_BYTES32_HEX:
                raise PersistenceContinuityError(
                    "FAIL_CLOSED: target_record_hash da retratação não pode ser zerado",
                    code="FAIL_CLOSED:ZERO_TARGET_HASH",
                )
            if norm not in self._leaf_index_by_hash:
                raise PersistenceContinuityError(
                    f"FAIL_CLOSED: target_record_hash {norm} não encontrado no grafo append-only",
                    code="FAIL_CLOSED:TARGET_NOT_FOUND",
                )
            target_seq = self._leaf_seq_by_hash.get(norm, self._leaf_index_by_hash[norm] + 1)
            if target_seq > min_required_seq:
                min_required_seq = target_seq
            if norm not in normalized_targets:
                normalized_targets.append(norm)

        effective_seq = (
            max(min_required_seq, len(self._leaves) + 1) if at_seq is None else int(at_seq)
        )
        if effective_seq < min_required_seq:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: sequência retroativa na retratação ({effective_seq} < {min_required_seq})",
                code="FAIL_CLOSED:RETROACTIVE_TOMBSTONE_SEQ",
            )

        targets_tuple = tuple(normalized_targets)

        # 1. Crypto-shredding da chave DEK do titular (sobrescreve memória e remove do cofre).
        existing_dek = self._subject_keys.pop(subj_hash, None)
        if existing_dek is not None:
            key_fingerprint = "0x" + hashlib.sha256(bytes(existing_dek)).hexdigest()
            for i in range(len(existing_dek)):
                existing_dek[i] = 0
        else:
            key_fingerprint = (
                "0x"
                + hashlib.sha256(
                    b"ARKHE-LGPD-NO-ACTIVE-DEK:" + subj_hash.encode("utf-8")
                ).hexdigest()
            )
        self._shredded_subjects.add(subj_hash)
        self._persist_pii_vault_state()

        # 2. Anexa RetractionEvent estritamente append-only sem mutar folhas históricas (ADR-022).
        prefix_hashes = [str(item["leaf_hash"]) for item in self._leaves]
        leaf_count_before = len(prefix_hashes)
        mmr_root_before = compute_mmr_root(prefix_hashes)
        parent_hash = prefix_hashes[-1]
        retraction_leaf_index = leaf_count_before

        retraction_record_hash = _encode_retraction_leaf_hash(
            target_record_hashes=targets_tuple,
            reason=cleaned_reason,
            at_seq=effective_seq,
            parent_hash=parent_hash,
            subject_id_hash=subj_hash,
            key_fingerprint=key_fingerprint,
        )
        self._leaves.append(
            {
                "kind": "RetractionEvent",
                "leaf_hash": retraction_record_hash,
                "parent_hash": parent_hash,
                "sequence": effective_seq,
                "target_record_hashes": list(targets_tuple),
                "reason": cleaned_reason,
                "subject_id_hash": subj_hash,
            }
        )
        self._leaf_index_by_hash[retraction_record_hash] = retraction_leaf_index
        self._leaf_seq_by_hash[retraction_record_hash] = effective_seq

        all_hashes = [str(item["leaf_hash"]) for item in self._leaves]
        leaf_count_after = len(all_hashes)
        mmr_root_after = compute_mmr_root(all_hashes)

        # 3. Prova determinística de consistência append-only M -> N.
        consistency_proof_digest = _compute_consistency_proof_digest(
            leaf_count_before=leaf_count_before,
            mmr_root_before=mmr_root_before,
            leaf_count_after=leaf_count_after,
            mmr_root_after=mmr_root_after,
            prefix_hashes=prefix_hashes,
            suffix_hashes=all_hashes[leaf_count_before:],
        )
        tombstone_id = "0x" + _canonical_sha256(
            {
                "subject_id_hash": subj_hash,
                "retraction_record_hash": retraction_record_hash,
                "consistency_proof_digest": consistency_proof_digest,
                "shredded_at_seq": effective_seq,
            }
        )
        record = LgpdTombstoneRecord(
            tombstone_id=tombstone_id,
            subject_id_hash=subj_hash,
            target_record_hashes=targets_tuple,
            retraction_record_hash=retraction_record_hash,
            retraction_leaf_index=retraction_leaf_index,
            parent_hash=parent_hash,
            mmr_root_before=mmr_root_before,
            mmr_root_after=mmr_root_after,
            leaf_count_before=leaf_count_before,
            leaf_count_after=leaf_count_after,
            reason=cleaned_reason,
            key_fingerprint=key_fingerprint,
            shredded_at_seq=effective_seq,
            consistency_proof_digest=consistency_proof_digest,
        )
        self._retractions.append(record)
        self._retracted_hashes.update(targets_tuple)
        return record

    def verify_append_only_consistency(
        self,
        leaf_count_before: int,
        mmr_root_before: str,
        *,
        leaf_count_after: int | None = None,
        mmr_root_after: str | None = None,
    ) -> bool:
        self._sync_onchain_leaves()
        total_leaves = len(self._leaves)
        m = int(leaf_count_before)
        n = total_leaves if leaf_count_after is None else int(leaf_count_after)

        if m < 0 or n < m or n > total_leaves:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED: intervalo de consistência MMR inválido ({m} -> {n}, total={total_leaves})",
                code="FAIL_CLOSED:CONSISTENCY_PROOF_INVALID",
            )

        expected_parent = ZERO_BYTES32_HEX
        for idx, leaf in enumerate(self._leaves[:n]):
            if str(leaf["parent_hash"]) != expected_parent:
                raise PersistenceContinuityError(
                    f"FAIL_CLOSED: quebra de encadeamento parent_hash na folha {idx}",
                    code="FAIL_CLOSED:CONSISTENCY_PROOF_INVALID",
                )
            expected_parent = str(leaf["leaf_hash"])

        all_hashes = [str(item["leaf_hash"]) for item in self._leaves]
        computed_before = compute_mmr_root(all_hashes[:m])
        if computed_before != _normalize_hex32(mmr_root_before):
            raise PersistenceContinuityError(
                "FAIL_CLOSED: raiz histórica MMR divergente (possível mutação retroativa)",
                code="FAIL_CLOSED:CONSISTENCY_PROOF_INVALID",
            )

        if mmr_root_after is not None:
            computed_after = compute_mmr_root(all_hashes[:n])
            if computed_after != _normalize_hex32(mmr_root_after):
                raise PersistenceContinuityError(
                    "FAIL_CLOSED: raiz MMR final divergente na prova de consistência",
                    code="FAIL_CLOSED:CONSISTENCY_PROOF_INVALID",
                )

        return True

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
