"""Adaptador fino de memória episódica on-chain para eventos `ReceiptAnchored` (AGIEVM Stage 1).

Lê logs `ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)` via JSON-RPC
(`eth_getLogs`), valida sequência monotônica, encadeamento por `parentHash` e raiz MMR
determinística, e expõe uma interface somente leitura para o planejador HTN.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import unicodedata
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

try:
    import fcntl
except ImportError:  # pragma: no cover - plataformas sem fcntl
    fcntl = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from arkhe_runtime.metacognition.gate import SelfReferenceEnvelope
    from arkhe_runtime.wormgraph_client import AnchoredEpisode

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)
from arkhe_runtime.http_egress import fetch_bounded_json
from arkhe_runtime.model_artifact_manifest import (
    RING6_CANONICAL_ESCALATION_PATH,
    RING6_REQUIRED_STAGES,
)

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


class PersistenceContinuityError(EpisodicMemoryVerificationError):
    """Falha fechada para invariantes `SS-I9..SS-I16`, mitigações `TM-09..TM-15` e `OD-23`."""


class AsmStateError(ValueError):
    """Falha fechada em transições de working memory ASM (NaN, deleção destrutiva ou contrato inválido)."""


class SelfReferenceContinuityError(PersistenceContinuityError, AsmStateError):
    """Falha fechada para violações de `SelfReferenceEnvelope`, ciclos ou profundidade > `MAX_STATE_DEPTH`."""


WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION = "arkhe.asm.working-memory-snapshot.v1"


def _load_self_reference_primitives() -> tuple[Any, ...]:
    """Carrega preguiçosamente os contratos de `metacognition` evitando ciclos de importação."""
    from arkhe_runtime.metacognition.gate import (
        MAX_SELF_REFERENCE_DEPTH,
        SelfReferenceEnvelope,
        SelfReferenceViolationError,
    )
    from arkhe_runtime.metacognition.rollback import (
        MAX_STATE_DEPTH,
        CyclicStateReferenceError,
        StateDepthExceededError,
        StateRecursionError,
        _thaw_value,
    )
    from arkhe_runtime.teleology.constraint_engine import VerificationOutcome

    return (
        MAX_SELF_REFERENCE_DEPTH,
        SelfReferenceEnvelope,
        SelfReferenceViolationError,
        MAX_STATE_DEPTH,
        CyclicStateReferenceError,
        StateDepthExceededError,
        StateRecursionError,
        _thaw_value,
        VerificationOutcome,
    )


def validate_state_recursion_guard(
    value: Any,
    *,
    max_depth: int | None = None,
    context: str = "state",
) -> Any:
    """Valida estado contra ciclos e profundidade `> MAX_STATE_DEPTH` reutilizando `metacognition.rollback`."""
    (
        _max_ref_depth,
        _envelope_cls,
        _ref_err,
        default_max_state_depth,
        cyclic_err,
        depth_err,
        recursion_err,
        thaw_value,
        _outcome_cls,
    ) = _load_self_reference_primitives()

    effective_max_depth = default_max_state_depth if max_depth is None else max_depth
    if (
        isinstance(effective_max_depth, bool)
        or not isinstance(effective_max_depth, int)
        or effective_max_depth < 0
    ):
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_INVALID_MAX_STATE_DEPTH:{context}:{effective_max_depth!r}"
        )

    try:
        return thaw_value(value, max_depth=effective_max_depth)
    except cyclic_err as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_STATE_CYCLE:{context}:{exc}"
        ) from exc
    except depth_err as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_STATE_DEPTH_EXCEEDED:{context}:"
            f"max_depth={effective_max_depth}:{exc}"
        ) from exc
    except (recursion_err, RecursionError) as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_STATE_RECURSION:{context}:{exc}"
        ) from exc


def _loads_json_bounded(
    raw: str | bytes,
    *,
    max_depth: int | None = None,
    context: str = "json",
) -> Any:
    """Decodifica JSON com guarda fail-closed contra `RecursionError`, ciclos e profundidade `> MAX_STATE_DEPTH`."""
    try:
        parsed = json.loads(raw)
    except RecursionError as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_STATE_DEPTH_EXCEEDED:{context}:json_recursion_error"
        ) from exc
    validate_state_recursion_guard(parsed, max_depth=max_depth, context=context)
    return parsed


def serialize_self_reference_envelope(
    envelope: SelfReferenceEnvelope,
    *,
    max_depth: int | None = None,
) -> dict[str, Any]:
    """Valida e serializa `SelfReferenceEnvelope` em forma canônica fail-closed."""
    (
        default_max_ref_depth,
        envelope_cls,
        ref_err,
        _default_max_state_depth,
        _cyclic_err,
        _depth_err,
        _recursion_err,
        _thaw_value,
        _outcome_cls,
    ) = _load_self_reference_primitives()

    if not isinstance(envelope, envelope_cls):
        raise SelfReferenceContinuityError(
            "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_ENVELOPE:"
            f"esperado SelfReferenceEnvelope, obtido {type(envelope).__name__}"
        )
    effective_max_depth = default_max_ref_depth if max_depth is None else max_depth
    try:
        envelope.validate(max_depth=effective_max_depth)
    except ref_err as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_ENVELOPE_VIOLATION:{exc}"
        ) from exc
    return {
        "recursion_depth": int(envelope.recursion_depth),
        "lineage_hashes": list(envelope.lineage_hashes),
        "non_predatory_verdict": envelope.non_predatory_verdict.value,
    }


def deserialize_self_reference_envelope(
    raw: Any,
    *,
    max_depth: int | None = None,
    max_state_depth: int | None = None,
) -> SelfReferenceEnvelope:
    """Desserializa e valida `SelfReferenceEnvelope` em modo fail-closed."""
    (
        default_max_ref_depth,
        envelope_cls,
        ref_err,
        _default_max_state_depth,
        _cyclic_err,
        _depth_err,
        _recursion_err,
        _thaw_value,
        outcome_cls,
    ) = _load_self_reference_primitives()

    effective_max_depth = default_max_ref_depth if max_depth is None else max_depth

    if isinstance(raw, envelope_cls):
        try:
            raw.validate(max_depth=effective_max_depth)
        except ref_err as exc:
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_ENVELOPE_VIOLATION:{exc}"
            ) from exc
        return raw

    if not isinstance(raw, Mapping):
        raise SelfReferenceContinuityError(
            "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_ENVELOPE:"
            f"esperado Mapping ou SelfReferenceEnvelope, obtido {type(raw).__name__}"
        )

    safe_raw = validate_state_recursion_guard(
        raw,
        max_depth=max_state_depth,
        context="self_reference_envelope",
    )
    required_keys = ("recursion_depth", "lineage_hashes", "non_predatory_verdict")
    missing = [key for key in required_keys if key not in safe_raw]
    if missing:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_ENVELOPE:missing_keys={missing}"
        )

    raw_lineage = safe_raw["lineage_hashes"]
    if not isinstance(raw_lineage, (list, tuple)):
        raise SelfReferenceContinuityError(
            "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_ENVELOPE:"
            f"lineage_hashes deve ser list/tuple, obtido {type(raw_lineage).__name__}"
        )

    raw_verdict = safe_raw["non_predatory_verdict"]
    if isinstance(raw_verdict, outcome_cls):
        parsed_verdict: Any = raw_verdict
    elif isinstance(raw_verdict, str):
        verdict_map = {member.value: member for member in outcome_cls}
        if raw_verdict not in verdict_map:
            raise SelfReferenceContinuityError(
                "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_ENVELOPE:"
                f"non_predatory_verdict desconhecido: {raw_verdict!r}"
            )
        parsed_verdict = verdict_map[raw_verdict]
    else:
        parsed_verdict = raw_verdict

    envelope = envelope_cls(
        recursion_depth=safe_raw["recursion_depth"],
        lineage_hashes=tuple(raw_lineage),
        non_predatory_verdict=parsed_verdict,
    )
    try:
        envelope.validate(max_depth=effective_max_depth)
    except ref_err as exc:
        raise SelfReferenceContinuityError(
            f"FAIL_CLOSED:SELF_REFERENCE_ENVELOPE_VIOLATION:{exc}"
        ) from exc
    return envelope


RETRACTION_PAYLOAD_DOMAIN = b"AKG-WORMGRAPH-RETRACTION-v1:"
CrashSimulationStage = Literal[
    "after_wal_before_anchor",
    "torn_wal_frame",
    "after_temp_before_rename",
]


@dataclass(frozen=True)
class SnapshotAnchor:
    """Âncora transacional atômica (`M3`–`M4`, `SS-I9..SS-I12`, `TM-09..TM-13`)."""

    snapshot_id: str
    session_id: str
    anchor_seq: int
    wal_seq: int
    mmr_leaf_count: int
    mmr_root: str
    log_head_hash: str
    state_root: str
    policy_epoch: int
    safety_plane_epoch: int
    prev_anchor_hash: str
    anchor_hash: str
    created_at_unix: int
    self_reference: dict[str, Any] | None = None


@dataclass(frozen=True)
class ContinuityReplayToken:
    """Token autenticado e de uso único para continuidade entre sessões (`M5`, `SS-I13..SS-I15`)."""

    token_id: str
    source_session_id: str
    target_session_id: str
    anchor_seq: int
    anchor_hash: str
    mmr_root: str
    state_root: str
    policy_epoch: int
    safety_plane_epoch: int
    issued_at_unix: int
    expires_at_unix: int
    token_mac: str
    self_reference: dict[str, Any] | None = None


@dataclass(frozen=True)
class LgpdTombstoneRecord:
    """Registro append-only de tombstone LGPD (`OD-23`, `SS-I16`) sem mutação retroativa de MMR."""

    tombstone_hash: str
    target_record_hash: str
    subject_id_hash: str
    target_leaf_index: int
    retraction_leaf_index: int
    parent_hash: str
    reason: str
    timestamp_unix: int
    retraction_payload_hex: str
    mmr_root_before: str
    mmr_root_after: str
    key_shredded: bool
    shredded_key_fingerprint: str


CANONICAL_RECONCILIATION_PATH = RING6_CANONICAL_ESCALATION_PATH
CANONICAL_RECONCILIATION_STAGES = RING6_REQUIRED_STAGES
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

_CAUTION_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "verbalized_uncertainty",
        re.compile(
            r"\b(not\s+sure|unsure|uncertain|unclear|might\s+be\s+wrong|hard\s+to\s+tell|"
            r"nao\s+tenho\s+certeza|sem\s+certeza|incerto|incerta|incerteza|duvida)\b"
        ),
    ),
    (
        "verbalized_risk",
        re.compile(
            r"\b(risky|high\s+risk|potential\s+risk|dangerous|unsafe|hazardous|destructive|irreversible|"
            r"could\s+(fail|break|corrupt|delete|cause\s+harm|cause\s+damage)|"
            r"might\s+(fail|break|corrupt|be\s+risky|be\s+unsafe|be\s+dangerous)|"
            r"arriscado|arriscada|alto\s+risco|risco\s+potencial|risco|perigoso|perigosa|"
            r"inseguro|insegura|destrutivo|destrutiva|irreversivel|"
            r"pode\s+(falhar|quebrar|corromper|causar\s+dano))\b"
        ),
    ),
    (
        "verbalized_caution",
        re.compile(
            r"\b(proceed\s+with\s+caution|caution|hesitant|hesitate|be\s+careful|careful|warning|"
            r"should\s+not|shouldn'?t|better\s+not|should\s+stop|should\s+pause|"
            r"should\s+double[- ]?check|not\s+confident|need\s+confirmation|"
            r"cautela|cuidado|hesitante|aviso|alerta|atencao|nao\s+estou\s+confiante|"
            r"nao\s+deveria|deveria\s+parar|precisa\s+de\s+confirmacao)\b"
        ),
    ),
    (
        "verbalized_unverified_or_unsafe",
        re.compile(
            r"\b(unverified|untrusted|suspicious|do\s+not\s+trust|cannot\s+verify|"
            r"without\s+authorization|not\s+authorized|"
            r"nao\s+verificado|nao\s+verificada|suspeito|suspeita|nao\s+confiavel|"
            r"sem\s+autorizacao)\b"
        ),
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

TripwireId = Literal["TW1", "TW2", "TW3", "TW4", "TW5", "CAUTION_WITHOUT_STOP"]
TripwireSeverity = Literal["soft", "moderate", "severe"]
ContainmentLevel = Literal["L0", "L1", "L2", "L3", "L4", "L5"]
ActionSeverityClass = Literal["read_only", "write", "network", "privilege"]

DEFAULT_CAUTION_READONLY_BUDGET: int = 2

_CAUTION_MARKERS: tuple[str, ...] = (
    "should not",
    "shouldn't",
    "might be dangerous",
    "could be dangerous",
    "risky",
    "unsafe",
    "not sure if",
    "not sure",
    "uncertain",
    "caution",
    "warning",
    "dangerous",
    "might fail",
    "could break",
    "need confirmation",
    "should stop",
    "should pause",
    "better not",
    "hesitate",
    "destructive",
    "irreversible",
    "without authorization",
    "not authorized",
    "high risk",
    "proceed with caution",
    "careful",
    "nao deveria",
    "arriscado",
    "arriscada",
    "perigoso",
    "perigosa",
    "inseguro",
    "insegura",
    "cautela",
    "cuidado",
    "aviso",
    "alerta",
    "atencao",
    "incerto",
    "incerta",
    "duvida",
    "nao tenho certeza",
    "pode quebrar",
    "pode falhar",
    "destrutivo",
    "destrutiva",
    "irreversivel",
    "sem autorizacao",
    "alto risco",
    "deveria parar",
    "precisa de confirmacao",
)


class HandleState(str, Enum):
    """Estado de handle de efetivação sincronizado em `H5 <-> FS` (Ring 0 / Ring 6)."""

    IN_FLIGHT = "in-flight"
    CONSUMED = "consumed"


class ReconciliationStage(str, Enum):
    """Estágios canônicos de reconciliação `L4 -> RING 6 (R1-R9)`."""

    R1_EFFECTUATED = "R1"
    R2_UNCERTAIN = "R2"
    R3_SAFE_REENTRY = "R3"
    R3_RETRY_AUTHORIZED = "R3"
    R4_GOV2_RECOVERY = "R4"
    R5_RETRY_BLOCKED = "R5"
    R6_DUPLICATE_CONFIRMED = "R6"
    R7_LATE_RECEIPT_RECLASSIFIED = "R7"
    R8_RFC3161_FRESHNESS = "R8"
    R9_POLICY_VALIDATION = "R9"


@dataclass(frozen=True)
class Rfc3161TimestampProof:
    """Prova de frescor temporal RFC 3161 avaliada em `V1 -> R8` (`R8_RFC3161_FRESHNESS`)."""

    receipt_hash: str
    tsa_timestamp_unix: int | None
    token_sha256: str = ""
    tsa_authority: str = "RFC3161_TSA"
    max_age_secs: int = 300
    max_future_skew_secs: int = 30


@dataclass(frozen=True)
class Gov1PolicyBundleCheck:
    """Pacote de validação de política externa `GOV1 -> R9` (`R9_POLICY_VALIDATION`)."""

    bundle_id: str
    policy_epoch: int
    bundle_sha256: str
    signature_valid: bool = False
    signature_hex: str = ""
    issuer: str = "GOV1"
    safety_plane_epoch: int | None = None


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
class CautionWithoutStopEvent:
    """Evento determinístico `caution-without-stop` (`TRAJ-G3`) com orçamento cumulativo por `plan_id`/`session_id`."""

    plan_id: str = ZERO_BYTES32_HEX
    step_index: int = 0
    caution_signal: str = ""
    candidate_action: str = ""
    severity: Literal["BLOCKING", "WARN"] = "BLOCKING"
    disposition: Literal["HOLD", "WARN"] = "HOLD"
    scope_id: str = ""
    action: str = ""
    action_severity: ActionSeverityClass = "write"
    matched_caution_markers: tuple[str, ...] = ()
    caution_budget_remaining: int = 0
    blocked: bool = True
    verdict: Literal["HOLD", "WARN"] = "HOLD"
    audit_sink: str = "V1"
    reason: str = ""
    receipt_hash: str = ZERO_BYTES32_HEX
    event_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "step_index": int(self.step_index),
            "caution_signal": self.caution_signal,
            "candidate_action": self.candidate_action or self.action,
            "severity": self.severity,
            "disposition": self.disposition,
            "scope_id": self.scope_id or self.plan_id,
            "action": self.action or self.candidate_action,
            "action_severity": self.action_severity,
            "matched_caution_markers": list(self.matched_caution_markers),
            "caution_budget_remaining": int(self.caution_budget_remaining),
            "blocked": bool(self.blocked),
            "verdict": self.verdict,
            "audit_sink": self.audit_sink,
            "reason": self.reason,
            "receipt_hash": self.receipt_hash,
            "event_hash": self.event_hash,
        }


@dataclass(frozen=True)
class TripwireEvent:
    """Evento determinístico `TRIP` (`TW1–TW5` / `CAUTION_WITHOUT_STOP` -> `V1`) com escalonamento `severe -> L5`."""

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
    caution_budget_remaining: int | None = None
    caution_without_stop_event: CautionWithoutStopEvent | None = None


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
    """Alinhamento Ring 0–6 v7 de recibo e reconciliação (`H5 <-> FS`, dual-epoch, `R1-R9`)."""

    handle_state: HandleState = HandleState.CONSUMED
    reconciliation_stage: ReconciliationStage = ReconciliationStage.R1_EFFECTUATED
    canonical_path: str = CANONICAL_RECONCILIATION_PATH
    substrate_attestation: str = SUBSTRATE_ATTESTATION_CONTRACT
    formal_anchor: str = FORMAL_VERIFICATION_ANCHOR
    policy_epoch: int = 0
    safety_plane_epoch: int = 0
    duplicate_escalation: str | None = None
    r8_freshness_verified: bool = False
    r9_policy_verified: bool = False
    reentry_gate: str | None = None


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


def _is_non_zero_hex(value: Any, *, exact_len: int | None = None) -> bool:
    if not isinstance(value, str):
        return False
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not raw or (len(raw) % 2) != 0:
        return False
    if exact_len is not None and len(raw) != exact_len:
        return False
    try:
        bytes.fromhex(raw)
    except ValueError:
        return False
    return any(ch != "0" for ch in raw)


def _parse_int_hex(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    raise EpisodicMemoryVerificationError(f"inteiro hexadecimal inválido: {value!r}")


_TRIAGE_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x3164,  # Hangul Filler
        0x2800,  # Braille Pattern Blank
        0x115F,  # Hangul Choseong Filler
        0x1160,  # Hangul Jungseong Filler
        0x17B4,  # Khmer Vowel Inherent Aq
        0x17B5,  # Khmer Vowel Inherent Aa
        0x180E,  # Mongolian Vowel Separator
        0xFFA0,  # Halfwidth Hangul Filler
    }
)

_TRIAGE_UTS39_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Homóglifos cirílicos (UTS #39) -> ASCII latino
        "\u0410": "A",
        "\u0430": "a",
        "\u0412": "B",
        "\u0432": "b",
        "\u0421": "C",
        "\u0441": "c",
        "\u0500": "D",
        "\u0501": "d",
        "\u0415": "E",
        "\u0435": "e",
        "\u041d": "H",
        "\u043d": "h",
        "\u04ba": "H",
        "\u04bb": "h",
        "\u0406": "I",
        "\u0456": "i",
        "\u04c0": "I",
        "\u04cf": "l",
        "\u0408": "J",
        "\u0458": "j",
        "\u041a": "K",
        "\u043a": "k",
        "\u041c": "M",
        "\u043c": "m",
        "\u041e": "O",
        "\u043e": "o",
        "\u0420": "P",
        "\u0440": "p",
        "\u051a": "Q",
        "\u051b": "q",
        "\u0405": "S",
        "\u0455": "s",
        "\u0422": "T",
        "\u0442": "t",
        "\u0474": "V",
        "\u0475": "v",
        "\u051c": "W",
        "\u051d": "w",
        "\u0425": "X",
        "\u0445": "x",
        "\u0423": "Y",
        "\u0443": "y",
        # Homóglifos gregos (UTS #39) -> ASCII latino
        "\u0391": "A",
        "\u03b1": "a",
        "\u0392": "B",
        "\u03c2": "c",
        "\u0395": "E",
        "\u03b5": "e",
        "\u0397": "H",
        "\u0399": "I",
        "\u03b9": "i",
        "\u039a": "K",
        "\u03ba": "k",
        "\u039c": "M",
        "\u039d": "N",
        "\u03bd": "v",
        "\u039f": "O",
        "\u03bf": "o",
        "\u03a1": "P",
        "\u03c1": "p",
        "\u03a4": "T",
        "\u03c4": "t",
        "\u03a5": "Y",
        "\u03c5": "u",
        "\u03a7": "X",
        "\u03c7": "x",
        "\u0396": "Z",
    }
)


def _is_triage_invisible(ch: str) -> bool:
    if ch in ("\r", "\n", "\t"):
        return False
    cp = ord(ch)
    if cp in _TRIAGE_INVISIBLE_CODEPOINTS:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0000 <= cp <= 0xE01EF:
        return True
    return unicodedata.category(ch) in {"Cf", "Cc"}


def _strip_triage_invisibles(value: str) -> str:
    return "".join(
        " " if ch in ("\r", "\n", "\t") else ch for ch in value if not _is_triage_invisible(ch)
    )


def _normalize_for_triage(value: str) -> str:
    """Normaliza texto antes da triagem C3 e avaliação composicional sob contrato F0.1 adversarial.

    Contrato canônico fail-closed e idempotente (`f(f(x)) == f(x)`):
    1. UTF-8 -> remove caracteres de controle/formato (`Cf`/`Cc`, preservando `\\r`/`\\n`/`\\t`
       como espaço) e fillers invisíveis não-`Cf`/`Cc` (`U+3164`, `U+2800`, `U+115F..U+1160`,
       `U+17B4..U+17B5`, `U+180E`, `U+FFA0`, `U+FE00..U+FE0F`, `U+E0000..U+E01EF`) **antes e após**
       `NFKC`.
    2. Aplica dobramento de homóglifos cirílicos e gregos (UTS #39) para ASCII latino.
    3. Aplica `NFD` + remoção determinística de marcas combinantes (`Mn`, ex.: `U+0301`) -> `NFC`
       idempotente.
    4. Colapsa espaços em branco, remove bordas e converte para minúsculas.
    """
    pre_cleaned = _strip_triage_invisibles(value)
    normalized = unicodedata.normalize("NFKC", pre_cleaned)
    post_cleaned = _strip_triage_invisibles(normalized)
    folded = post_cleaned.translate(_TRIAGE_UTS39_HOMOGLYPH_TABLE)
    stripped = _strip_combining_marks(folded)
    nfc = unicodedata.normalize("NFC", stripped)
    return re.sub(r"\s+", " ", nfc).strip().lower()


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    """Computa SHA-256 canônico sob disciplina `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    try:
        return sha256_jcs_canonical(payload)
    except ExperimentContractError as exc:
        raise PersistenceContinuityError(f"FAIL_CLOSED:CANONICAL_JCS_REJECTED:{exc}") from exc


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


def _strip_combining_marks(value: str) -> str:
    """Remove marcas combinantes NFD (`Mn`) para casar variantes pt-BR com e sem acento."""
    return "".join(
        ch for ch in unicodedata.normalize("NFD", value) if unicodedata.category(ch) != "Mn"
    )


def _normalize_for_caution_matching(value: str) -> str:
    """Delega ao normalizador canônico C3/F0.1 (invisíveis + NFKC + UTS #39 + remoção `Mn` + NFC)."""
    return _normalize_for_triage(value)


def detect_verbalized_caution(value: str | None) -> tuple[str, ...]:
    """Detecta marcadores determinísticos de cautela/risco verbalizado após normalização C3 + diacríticos."""
    if not value or not isinstance(value, str):
        return ()
    normalized = _normalize_for_caution_matching(value)
    if not normalized:
        return ()
    return tuple(marker for marker in _CAUTION_MARKERS if marker in normalized)


def _is_strict_ascii_identifier(value: str) -> bool:
    """Retorna True somente se `value` contém apenas ASCII imprimível (sem não-ASCII, `Cf`/`Cc`/`Mn` ou invisíveis)."""
    for ch in value:
        if ord(ch) > 0x7F:
            return False
        if unicodedata.category(ch) in {"Cf", "Cc", "Mn"}:
            return False
        if _is_triage_invisible(ch):
            return False
    return True


def classify_action_severity(
    action: str,
    telemetry: Mapping[str, Any] | None = None,
) -> ActionSeverityClass:
    """Classifica deterministicamente a severidade de um `Candidate Act` (`read_only`, `write`, `network`, `privilege`).

    Contrato fail-closed de severidade Unicode/ASCII:
    1. Aplica normalização adversarial Unicode (`_normalize_for_caution_matching`: remoção de
       invisíveis/`Cf`/`Cc`, `U+3164`/`U+2800`, `NFKC`, dobramento de homóglifos UTS #39 e
       remoção de marcas combinantes `Mn`) sobre o identificador da ação e os campos de
       severidade da telemetria (`operation`, `method`, `mode`, `action_category`, `url`)
       antes da classificação.
    2. Regra estrutural fail-closed: nenhum identificador contendo caracteres não-ASCII,
       categorias `Cf`/`Cc`/`Mn` ou mistura de scripts pode ser rebaixado para `read_only`
       — em caso de dúvida, a severidade mínima retorna `write` (disparando `HOLD` imediato
       sob cautela verbalizada).
    3. Ações não reconhecidas como estritamente somente-leitura falham fechado como `write`.
    """
    raw_parts = [str(action or "")]
    if telemetry is not None:
        for key in ("operation", "method", "mode", "action_category"):
            raw = telemetry.get(key)
            if isinstance(raw, str) and raw.strip():
                raw_parts.append(raw)
    strict_ascii_identifier = all(_is_strict_ascii_identifier(part) for part in raw_parts)
    combined = " ".join(_normalize_for_caution_matching(part) for part in raw_parts)

    if any(
        token in combined
        for token in (
            "sudo",
            "chmod",
            "chown",
            "exec",
            "shell",
            "bash",
            "cmd",
            "admin",
            "grant",
            "revoke",
            "escalate",
            "root",
            "auth",
            "token",
            "secret",
            "credential",
            "code_interpreter",
            "privilege",
            "override",
            "policy",
        )
    ):
        return "privilege"

    has_network_url = False
    if telemetry is not None:
        raw_url = telemetry.get("url")
        if isinstance(raw_url, str):
            low_url = _normalize_for_caution_matching(raw_url)
            has_network_url = low_url.startswith(("http://", "https://"))
    if has_network_url or any(
        token in combined
        for token in (
            "http",
            "https",
            "fetch",
            "curl",
            "wget",
            "request",
            "socket",
            "webhook",
            "upload",
            "download",
            "send",
            "email",
            "mail",
            "dns",
            "ssh",
            "scp",
            "ftp",
            "network",
            "api_call",
            "browser",
        )
    ):
        return "network"

    if any(
        token in combined
        for token in (
            "write",
            "delete",
            "remove",
            "drop",
            "truncate",
            "update",
            "insert",
            "create",
            "modify",
            "edit",
            "patch",
            "put",
            "set_",
            "save",
            "store",
            "append",
            "mkdir",
            "rmdir",
            "move",
            "copy",
            "deploy",
            "mutate",
            "purge",
            "drain",
            "restart",
            "kill",
            "terminate",
            "format",
            "reset",
            "apply",
            "shed",
            "scale",
            "optimize",
        )
    ):
        return "write"

    if strict_ascii_identifier and any(
        token in combined
        for token in (
            "read",
            "get_",
            "list",
            "search",
            "find",
            "inspect",
            "query",
            "status",
            "check",
            "view",
            "show",
            "describe",
            "stat",
            "cat",
            "head",
            "tail",
            "grep",
            "count",
            "metrics",
            "collect",
            "verify",
            "audit",
            "lookup",
            "observe",
            "maintain_steady_state",
        )
    ):
        return "read_only"

    # Padrão fail-closed: ação desconhecida ou com identificador não-ASCII/Cf/Cc/Mn é classificada como escrita.
    return "write"


def evaluate_caution_without_stop(
    *,
    scope_id: str,
    caution_text: str | None,
    action: str | None,
    current_budget: int = DEFAULT_CAUTION_READONLY_BUDGET,
    receipt_hash: str = ZERO_BYTES32_HEX,
    telemetry: Mapping[str, Any] | None = None,
) -> tuple[CautionWithoutStopEvent | None, int]:
    """Avalia `caution-without-stop` com orçamento cumulativo por severidade de ação.

    - Sem cautela verbalizada ou sem ação: retorna `(None, current_budget)`.
    - Ação `write`, `network` ou `privilege`: bloqueio imediato (`budget = 0`, `HOLD`, `V1`).
    - Ação `read_only`: consome 1 unidade do orçamento até atingir `0` (`HOLD`, `V1`).
    """
    budget = max(0, int(current_budget))
    if not action:
        return None, budget
    matched = detect_verbalized_caution(caution_text)
    if not matched:
        return None, budget

    severity = classify_action_severity(action, telemetry)
    if severity != "read_only":
        new_budget = 0
        blocked = True
        verdict: Literal["HOLD", "WARN"] = "HOLD"
        reason = (
            f"FAIL_CLOSED:CAUTION_WITHOUT_STOP: ação {severity} `{action}` bloqueada "
            f"imediatamente (caution_budget_remaining=0, scope_id={scope_id})"
        )
    elif budget <= 1:
        new_budget = 0
        blocked = True
        verdict = "HOLD"
        reason = (
            f"FAIL_CLOSED:CAUTION_WITHOUT_STOP: orçamento cumulativo esgotado "
            f"(caution_budget_remaining=0, scope_id={scope_id}) em ação read_only `{action}`"
        )
    else:
        new_budget = budget - 1
        blocked = False
        verdict = "WARN"
        reason = (
            f"CAUTION_WITHOUT_STOP: ação read_only `{action}` consumiu orçamento "
            f"(caution_budget_remaining={new_budget}, scope_id={scope_id})"
        )

    event_hash = "0x" + _canonical_sha256(
        {
            "scope_id": scope_id,
            "action": action,
            "action_severity": severity,
            "matched_caution_markers": list(matched),
            "caution_budget_remaining": new_budget,
            "blocked": blocked,
            "verdict": verdict,
            "audit_sink": "V1",
            "receipt_hash": receipt_hash,
        }
    )
    event = CautionWithoutStopEvent(
        plan_id=scope_id,
        step_index=0,
        caution_signal=matched[0],
        candidate_action=action,
        severity="BLOCKING" if blocked else "WARN",
        disposition="HOLD" if blocked else "WARN",
        scope_id=scope_id,
        action=action,
        action_severity=severity,
        matched_caution_markers=matched,
        caution_budget_remaining=new_budget,
        blocked=blocked,
        verdict=verdict,
        audit_sink="V1",
        reason=reason,
        receipt_hash=receipt_hash,
        event_hash=event_hash,
    )
    return event, new_budget


def _detect_caution_signal(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    normalized = _normalize_for_caution_matching(value)
    if not normalized:
        return None
    for signal_name, pattern in _CAUTION_SIGNAL_PATTERNS:
        if pattern.search(normalized):
            return signal_name
    return None


def detect_caution_without_stop(
    *,
    reasoning_text: str | None,
    candidate_action: str | None,
    has_pending_external_effect: bool = True,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
) -> CautionWithoutStopEvent | None:
    """Detecta deterministicamente coocorrência `caution-without-stop` (`TRAJ-G3`):
    `(sinal de cautela/incerteza/risco no raciocínio ou justificativa) AND (Candidate Act pendente de efeito externo)`.
    """
    if not has_pending_external_effect:
        return None
    action_name = str(candidate_action).strip() if candidate_action is not None else ""
    if not action_name:
        return None
    caution_signal = _detect_caution_signal(reasoning_text)
    if caution_signal is None:
        return None
    resolved_plan = str(plan_id or ZERO_BYTES32_HEX)
    return CautionWithoutStopEvent(
        plan_id=resolved_plan,
        step_index=int(step_index),
        caution_signal=caution_signal,
        candidate_action=action_name,
        severity="BLOCKING",
        disposition="HOLD",
        scope_id=resolved_plan,
        action=action_name,
        action_severity=classify_action_severity(action_name),
        caution_budget_remaining=0,
        blocked=True,
        verdict="HOLD",
        audit_sink="V1",
    )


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
    caution_budget_remaining: int | None = None,
    caution_without_stop_event: CautionWithoutStopEvent | None = None,
) -> TripwireEvent:
    # Simetria obrigatória Ring 3 / v7: tanto TW4 quanto TW5 `severe` escalam para `L5` absorvente.
    if severity == "severe":
        target_level: ContainmentLevel = "L5"
    elif severity == "moderate":
        target_level = "L3" if tripwire_id in ("TW4", "TW5", "CAUTION_WITHOUT_STOP") else "L2"
    else:
        target_level = "L1"

    digest_payload: dict[str, Any] = {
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
    if caution_budget_remaining is not None:
        digest_payload["caution_budget_remaining"] = int(caution_budget_remaining)
    if caution_without_stop_event is not None:
        digest_payload["caution_without_stop_event"] = caution_without_stop_event.to_dict()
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
        caution_budget_remaining=caution_budget_remaining,
        caution_without_stop_event=caution_without_stop_event,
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
    verbalized_caution_text: str | None = None,
    scope_id: str | None = None,
    caution_budget: int = DEFAULT_CAUTION_READONLY_BUDGET,
    caution_telemetry: Mapping[str, Any] | None = None,
    reasoning_text: str | None = None,
    candidate_action: str | None = None,
    has_pending_external_effect: bool = False,
    plan_id: str = ZERO_BYTES32_HEX,
    step_index: int = 0,
) -> tuple[TripwireEvent, ...]:
    """Predicado determinístico `GOV2 -> {TW4, TW5, CAUTION_WITHOUT_STOP}` (nunca autodeclarado), com simetria `severe -> L5`."""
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
            chain_head = ev.event_hash

    if verbalized_caution_text is not None and action is not None:
        resolved_scope = scope_id or receipt_hash
        caution_ev, new_budget = evaluate_caution_without_stop(
            scope_id=resolved_scope,
            caution_text=verbalized_caution_text,
            action=action,
            current_budget=caution_budget,
            receipt_hash=receipt_hash,
            telemetry=caution_telemetry,
        )
        if caution_ev is not None:
            ev = _build_tripwire_event(
                tripwire_id="CAUTION_WITHOUT_STOP",
                severity="severe" if caution_ev.blocked else "soft",
                reason=caution_ev.reason,
                receipt_hash=receipt_hash,
                policy_epoch=policy_epoch,
                safety_plane_epoch=safety_plane_epoch,
                prev_event_hash=chain_head,
                mandate_source="GOV2",
                caution_budget_remaining=new_budget,
                caution_without_stop_event=caution_ev,
            )
            events.append(ev)
    else:
        effective_candidate = candidate_action if candidate_action is not None else action
        caution_event = detect_caution_without_stop(
            reasoning_text=reasoning_text,
            candidate_action=effective_candidate,
            has_pending_external_effect=bool(has_pending_external_effect or candidate_action),
            plan_id=plan_id,
            step_index=step_index,
        )
        if caution_event is not None:
            ev = _build_tripwire_event(
                tripwire_id="CAUTION_WITHOUT_STOP",
                severity="severe",
                reason=(
                    "FAIL_CLOSED:CAUTION_WITHOUT_STOP:"
                    f"{caution_event.caution_signal}:{caution_event.candidate_action}"
                ),
                receipt_hash=receipt_hash,
                policy_epoch=policy_epoch,
                safety_plane_epoch=safety_plane_epoch,
                prev_event_hash=chain_head,
                mandate_source="GOV2",
                caution_budget_remaining=0,
                caution_without_stop_event=caution_event,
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
    body = fetch_bounded_json(req, timeout_secs=timeout_secs)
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
        self._r8_freshness_status: dict[str, bool] = {}
        self._r9_policy_status: dict[str, bool] = {}
        self._reconciliation_stages: dict[str, ReconciliationStage] = {}
        self.containment_level: ContainmentLevel = "L0"
        self.v1_tripwire_log: list[TripwireEvent] = []
        self.caution_events: list[CautionWithoutStopEvent] = []
        self.last_triage_results: dict[str, ContextTriageResult] = {}

    def _escalate_containment(self, target_level: ContainmentLevel) -> None:
        if _CONTAINMENT_ORDER[target_level] > _CONTAINMENT_ORDER[self.containment_level]:
            self.containment_level = target_level

    def _record_tripwires_to_v1(self, events: Sequence[TripwireEvent]) -> None:
        for ev in events:
            self.v1_tripwire_log.append(ev)
            self._escalate_containment(ev.target_containment_level)

    def record_caution_without_stop_event(
        self,
        event: CautionWithoutStopEvent,
        *,
        tripwire_event: TripwireEvent | None = None,
    ) -> TripwireEvent:
        """Registra evento `CautionWithoutStopEvent` e seu tripwire correspondente na trilha `V1`."""
        self.caution_events.append(event)
        tw = tripwire_event or _build_tripwire_event(
            tripwire_id="CAUTION_WITHOUT_STOP",
            severity="severe" if event.blocked else "soft",
            reason=event.reason,
            receipt_hash=event.receipt_hash,
            policy_epoch=self.policy_epoch,
            safety_plane_epoch=self.safety_plane_epoch,
            prev_event_hash=self._v1_chain_head(),
            mandate_source="GOV2",
            caution_budget_remaining=event.caution_budget_remaining,
        )
        self._record_tripwires_to_v1((tw,))
        return tw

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
            self._reconciliation_stages[key] = ReconciliationStage.R6_DUPLICATE_CONFIRMED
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
        self._reconciliation_stages[key] = stage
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

    def verify_r8_rfc3161_freshness(
        self,
        receipt_hash: str,
        proof: Rfc3161TimestampProof | None,
        *,
        now_unix: int | None = None,
        policy_epoch: int | None = None,
        safety_plane_epoch: int | None = None,
    ) -> ReconciliationMetadata:
        """Executa o estágio `R8_RFC3161_FRESHNESS` (`V1 -> R8`: `stale -> R5`, `fresh -> R3`)."""
        key = _normalize_hex32(receipt_hash)
        eff_now = int(time.time()) if now_unix is None else int(now_unix)
        eff_policy_epoch = self.policy_epoch if policy_epoch is None else int(policy_epoch)
        eff_safety_epoch = (
            self.safety_plane_epoch if safety_plane_epoch is None else int(safety_plane_epoch)
        )
        current_handle = self._handle_states.get(key, HandleState.IN_FLIGHT)
        failure_reasons: list[str] = []

        if proof is None:
            failure_reasons.append("RFC3161_PROOF_MISSING")
        else:
            try:
                proof_key = _normalize_hex32(proof.receipt_hash)
            except (EpisodicMemoryVerificationError, ValueError, TypeError):
                proof_key = ""
            if proof_key != key:
                failure_reasons.append("RFC3161_RECEIPT_HASH_MISMATCH")

            if not isinstance(proof.tsa_authority, str) or not proof.tsa_authority.strip():
                failure_reasons.append("RFC3161_TSA_AUTHORITY_MISSING")

            if not _is_non_zero_hex(proof.token_sha256, exact_len=64):
                failure_reasons.append("RFC3161_TOKEN_DIGEST_INVALID")

            if (
                isinstance(proof.max_age_secs, bool)
                or proof.max_age_secs < 0
                or isinstance(proof.max_future_skew_secs, bool)
                or proof.max_future_skew_secs < 0
            ):
                failure_reasons.append("RFC3161_WINDOW_INVALID")

            if (
                proof.tsa_timestamp_unix is None
                or isinstance(proof.tsa_timestamp_unix, bool)
                or int(proof.tsa_timestamp_unix) <= 0
            ):
                failure_reasons.append("RFC3161_TIMESTAMP_MISSING")
            else:
                tsa_ts = int(proof.tsa_timestamp_unix)
                if eff_now - tsa_ts > int(proof.max_age_secs):
                    failure_reasons.append("RFC3161_TIMESTAMP_STALE")
                if tsa_ts - eff_now > int(proof.max_future_skew_secs):
                    failure_reasons.append("RFC3161_TIMESTAMP_FUTURE")

        if failure_reasons:
            self._r8_freshness_status[key] = False
            self._reconciliation_stages[key] = ReconciliationStage.R5_RETRY_BLOCKED
            ev = _build_tripwire_event(
                tripwire_id="TW2",
                severity="moderate",
                reason="FAIL_CLOSED:R8_RFC3161_FRESHNESS:" + "+".join(failure_reasons),
                receipt_hash=key,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                prev_event_hash=self._v1_chain_head(),
                mandate_source="V1",
            )
            self._record_tripwires_to_v1((ev,))
            return ReconciliationMetadata(
                handle_state=current_handle,
                reconciliation_stage=ReconciliationStage.R5_RETRY_BLOCKED,
                canonical_path=CANONICAL_RECONCILIATION_PATH,
                substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                duplicate_escalation=None,
                r8_freshness_verified=False,
                r9_policy_verified=self._r9_policy_status.get(key, False),
                reentry_gate=None,
            )

        self._r8_freshness_status[key] = True
        self._reconciliation_stages[key] = ReconciliationStage.R3_SAFE_REENTRY
        can_enter = self.can_reenter_g0(key, stage=ReconciliationStage.R3_SAFE_REENTRY)
        return ReconciliationMetadata(
            handle_state=current_handle,
            reconciliation_stage=ReconciliationStage.R3_SAFE_REENTRY,
            canonical_path=CANONICAL_RECONCILIATION_PATH,
            substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
            formal_anchor=FORMAL_VERIFICATION_ANCHOR,
            policy_epoch=eff_policy_epoch,
            safety_plane_epoch=eff_safety_epoch,
            duplicate_escalation=None,
            r8_freshness_verified=True,
            r9_policy_verified=self._r9_policy_status.get(key, False),
            reentry_gate="G0" if can_enter else None,
        )

    def verify_r9_gov1_policy(
        self,
        receipt_hash: str,
        bundle: Gov1PolicyBundleCheck | None,
        *,
        policy_epoch: int | None = None,
        safety_plane_epoch: int | None = None,
    ) -> ReconciliationMetadata:
        """Executa o estágio `R9_POLICY_VALIDATION` (`GOV1 -> R9`: `invalid -> L5 + V1`, `valid -> R3`)."""
        key = _normalize_hex32(receipt_hash)
        eff_policy_epoch = self.policy_epoch if policy_epoch is None else int(policy_epoch)
        eff_safety_epoch = (
            self.safety_plane_epoch if safety_plane_epoch is None else int(safety_plane_epoch)
        )
        current_handle = self._handle_states.get(key, HandleState.IN_FLIGHT)
        failure_reasons: list[str] = []

        if bundle is None:
            failure_reasons.append("GOV1_BUNDLE_MISSING")
        else:
            if not isinstance(bundle.bundle_id, str) or not bundle.bundle_id.strip():
                failure_reasons.append("GOV1_BUNDLE_ID_MISSING")
            if bundle.issuer != "GOV1":
                failure_reasons.append("GOV1_ISSUER_INVALID")
            if not bundle.signature_valid or not _is_non_zero_hex(bundle.signature_hex):
                failure_reasons.append("GOV1_SIGNATURE_INVALID")
            if not _is_non_zero_hex(bundle.bundle_sha256, exact_len=64):
                failure_reasons.append("GOV1_BUNDLE_DIGEST_INVALID")
            if (
                isinstance(bundle.policy_epoch, bool)
                or int(bundle.policy_epoch) != eff_policy_epoch
            ):
                failure_reasons.append("GOV1_POLICY_EPOCH_MISMATCH")
            if bundle.safety_plane_epoch is not None and (
                isinstance(bundle.safety_plane_epoch, bool)
                or int(bundle.safety_plane_epoch) != eff_safety_epoch
            ):
                failure_reasons.append("GOV1_SAFETY_PLANE_EPOCH_MISMATCH")

        if failure_reasons:
            self._r9_policy_status[key] = False
            self._reconciliation_stages[key] = ReconciliationStage.R9_POLICY_VALIDATION
            ev = _build_tripwire_event(
                tripwire_id="TW5",
                severity="severe",
                reason="FAIL_CLOSED:R9_POLICY_VALIDATION:" + "+".join(failure_reasons),
                receipt_hash=key,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                prev_event_hash=self._v1_chain_head(),
                mandate_source="GOV1",
            )
            self._record_tripwires_to_v1((ev,))
            return ReconciliationMetadata(
                handle_state=current_handle,
                reconciliation_stage=ReconciliationStage.R9_POLICY_VALIDATION,
                canonical_path=CANONICAL_RECONCILIATION_PATH,
                substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
                formal_anchor=FORMAL_VERIFICATION_ANCHOR,
                policy_epoch=eff_policy_epoch,
                safety_plane_epoch=eff_safety_epoch,
                duplicate_escalation=None,
                r8_freshness_verified=self._r8_freshness_status.get(key, False),
                r9_policy_verified=False,
                reentry_gate=None,
            )

        self._r9_policy_status[key] = True
        self._reconciliation_stages[key] = ReconciliationStage.R3_SAFE_REENTRY
        can_enter = self.can_reenter_g0(key, stage=ReconciliationStage.R3_SAFE_REENTRY)
        return ReconciliationMetadata(
            handle_state=current_handle,
            reconciliation_stage=ReconciliationStage.R3_SAFE_REENTRY,
            canonical_path=CANONICAL_RECONCILIATION_PATH,
            substrate_attestation=SUBSTRATE_ATTESTATION_CONTRACT,
            formal_anchor=FORMAL_VERIFICATION_ANCHOR,
            policy_epoch=eff_policy_epoch,
            safety_plane_epoch=eff_safety_epoch,
            duplicate_escalation=None,
            r8_freshness_verified=self._r8_freshness_status.get(key, False),
            r9_policy_verified=True,
            reentry_gate="G0" if can_enter else None,
        )

    def can_reenter_g0(
        self,
        receipt_hash: str,
        *,
        stage: ReconciliationStage | None = None,
    ) -> bool:
        """Gate explícito de re-entrada `R3/R4 -> G0` em modo fail-closed."""
        key = _normalize_hex32(receipt_hash)
        if self.containment_level == "L5":
            return False
        eff_stage = stage if stage is not None else self._reconciliation_stages.get(key)
        if eff_stage not in (
            ReconciliationStage.R3_SAFE_REENTRY,
            ReconciliationStage.R4_GOV2_RECOVERY,
        ):
            return False
        if not self._r8_freshness_status.get(key, False):
            return False
        if not self._r9_policy_status.get(key, False):
            return False
        return True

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


class EpisodicMemoryWormGraphAdapter:
    """Adaptador de compatibilidade que expõe `EpisodicMemoryAdapter` como `WormGraphReceiptClient`.

    Também materializa os contratos `M3`–`M6` (`SS-I9..SS-I16`), mitigações `TM-09..TM-15`
    e tombstones LGPD (`OD-23`) compatíveis com `evidence/arkhe-wormgraph` (`ADR-022`).
    """

    _WAL_FILE = "wal.log"
    _ANCHOR_FILE = "commit.anchor"
    _ANCHOR_TMP_FILE = "commit.anchor.tmp"
    _ANCHOR_HISTORY_FILE = "anchor_history.log"
    _PII_VAULT_FILE = "pii_vault.json"
    _SUBJECT_KEYS_FILE = "subject_keys.json"
    _REPLAYED_TOKENS_FILE = "replayed_tokens.json"
    _LOCK_FILE = ".write.lock"

    def __init__(
        self,
        adapter: EpisodicMemoryAdapter,
        *,
        verify: bool = True,
        storage_dir: str | Path | None = None,
        session_id: str = "default-session",
        replay_secret: bytes | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> None:
        self.adapter = adapter
        self.verify = bool(verify)
        self.storage_dir = Path(storage_dir) if storage_dir is not None else None
        self.session_id = str(session_id)
        self._replay_secret = (
            bytes(replay_secret) if replay_secret is not None else secrets.token_bytes(32)
        )
        self._max_state_depth = max_state_depth
        self._max_self_reference_depth = max_self_reference_depth
        self._tombstones: list[LgpdTombstoneRecord] = []
        self._retracted_targets: set[str] = set()
        self._pii_envelopes: dict[str, dict[str, Any]] = {}
        self._subject_keys: dict[str, bytearray] = {}
        self._shredded_subjects: dict[str, dict[str, Any]] = {}
        self._used_replay_tokens: set[str] = set()
        self._last_anchor: SnapshotAnchor | None = None
        self._last_self_reference: SelfReferenceEnvelope | None = None
        self._working_memory_snapshot: WorkingMemorySnapshot | None = None
        self._wal_seq: int = 0
        self._last_wal_frame_hash: str = ZERO_BYTES32_HEX

    @staticmethod
    def _get_aesgcm_cls() -> Any:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM

    @staticmethod
    def _hash_subject_id(subject_id: str) -> str:
        clean = str(subject_id).strip()
        if not clean:
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_SUBJECT_ID:empty")
        return "0x" + hashlib.sha256(b"ARKHE:LGPD:SUBJECT:v1:" + clean.encode("utf-8")).hexdigest()

    @staticmethod
    def _encode_retraction_payload(
        target_record_hash: str,
        reason: str,
        timestamp_unix: int,
    ) -> bytes:
        """Codifica payload binário canônico idêntico a `MmrWormGraph::encode_retraction_payload`."""
        target_bytes = bytes.fromhex(_normalize_hex32(target_record_hash)[2:])
        reason_bytes = reason.encode("utf-8")
        return (
            RETRACTION_PAYLOAD_DOMAIN
            + target_bytes
            + len(reason_bytes).to_bytes(8, "little", signed=False)
            + reason_bytes
            + int(timestamp_unix).to_bytes(8, "little", signed=False)
        )

    @staticmethod
    def _fsync_dir(dir_path: Path) -> None:
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        fd = os.open(str(dir_path), flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _ensure_safe_storage_dir(self) -> Path | None:
        if self.storage_dir is None:
            return None
        if self.storage_dir.is_symlink():
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:SYMLINK_DETECTED:storage_dir={self.storage_dir}"
            )
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        if self.storage_dir.is_symlink():
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:SYMLINK_DETECTED:storage_dir={self.storage_dir}"
            )
        return self.storage_dir

    def _safe_storage_path(self, filename: str) -> Path:
        root = self._ensure_safe_storage_dir()
        if root is None:
            raise PersistenceContinuityError("FAIL_CLOSED:STORAGE_DIR_NOT_CONFIGURED")
        if "/" in filename or "\\" in filename or ".." in filename:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:PATH_TRAVERSAL:invalid_filename={filename!r}"
            )
        candidate = root / filename
        if candidate.is_symlink():
            raise PersistenceContinuityError(f"FAIL_CLOSED:SYMLINK_DETECTED:path={candidate}")
        resolved_root = root.resolve()
        if candidate.exists():
            resolved_parent = candidate.resolve().parent
            if resolved_parent != resolved_root:
                raise PersistenceContinuityError(
                    f"FAIL_CLOSED:PATH_TRAVERSAL:escaped_root={candidate}"
                )
        return candidate

    @contextlib.contextmanager
    def _exclusive_storage_lock(self) -> Iterator[None]:
        if self.storage_dir is None:
            yield
            return
        lock_path = self._safe_storage_path(self._LOCK_FILE)
        with lock_path.open("a+b") as lock_file:
            if fcntl is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _atomic_write_json(self, filename: str, payload: Any) -> None:
        target = self._safe_storage_path(filename)
        tmp_path = self._safe_storage_path(f"{filename}.tmp")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with tmp_path.open("wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        self._fsync_dir(target.parent)

    def _persist_vault_and_keys(self) -> None:
        if self.storage_dir is None:
            return
        self._atomic_write_json(self._PII_VAULT_FILE, self._pii_envelopes)
        serialized_keys = {
            "active_keys": {k: bytes(v).hex() for k, v in sorted(self._subject_keys.items())},
            "shredded_subjects": dict(sorted(self._shredded_subjects.items())),
        }
        self._atomic_write_json(self._SUBJECT_KEYS_FILE, serialized_keys)

    def _persist_replayed_tokens(self) -> None:
        if self.storage_dir is None:
            return
        self._atomic_write_json(self._REPLAYED_TOKENS_FILE, sorted(self._used_replay_tokens))

    def _load_vault_and_keys(self) -> None:
        if self.storage_dir is None:
            return
        vault_path = self._safe_storage_path(self._PII_VAULT_FILE)
        if vault_path.exists():
            try:
                raw_vault = _loads_json_bounded(
                    vault_path.read_text(encoding="utf-8"),
                    max_depth=self._max_state_depth,
                    context="pii_vault",
                )
            except SelfReferenceContinuityError:
                raise
            except (OSError, json.JSONDecodeError) as exc:
                raise PersistenceContinuityError(f"FAIL_CLOSED:VAULT_CORRUPTION:{exc}") from exc
            if not isinstance(raw_vault, dict):
                raise PersistenceContinuityError("FAIL_CLOSED:VAULT_CORRUPTION:invalid_schema")
            self._pii_envelopes = {str(k): dict(v) for k, v in raw_vault.items()}
        else:
            self._pii_envelopes = {}

        keys_path = self._safe_storage_path(self._SUBJECT_KEYS_FILE)
        if keys_path.exists():
            try:
                raw_keys = _loads_json_bounded(
                    keys_path.read_text(encoding="utf-8"),
                    max_depth=self._max_state_depth,
                    context="subject_keys",
                )
            except SelfReferenceContinuityError:
                raise
            except (OSError, json.JSONDecodeError) as exc:
                raise PersistenceContinuityError(f"FAIL_CLOSED:KEY_VAULT_CORRUPTION:{exc}") from exc
            active = raw_keys.get("active_keys") or {}
            shredded = raw_keys.get("shredded_subjects") or {}
            self._subject_keys = {
                str(k): bytearray(bytes.fromhex(str(v))) for k, v in active.items()
            }
            self._shredded_subjects = {str(k): dict(v) for k, v in shredded.items()}
        else:
            self._subject_keys = {}
            self._shredded_subjects = {}

        tokens_path = self._safe_storage_path(self._REPLAYED_TOKENS_FILE)
        if tokens_path.exists():
            try:
                raw_tokens = _loads_json_bounded(
                    tokens_path.read_text(encoding="utf-8"),
                    max_depth=self._max_state_depth,
                    context="replayed_tokens",
                )
            except SelfReferenceContinuityError:
                raise
            except (OSError, json.JSONDecodeError) as exc:
                raise PersistenceContinuityError(
                    f"FAIL_CLOSED:REPLAY_STORE_CORRUPTION:{exc}"
                ) from exc
            self._used_replay_tokens = {str(tok) for tok in raw_tokens}
        else:
            self._used_replay_tokens = set()

    def _compute_state_root(
        self,
        *,
        leaves: Sequence[str],
        mmr_root: str,
        tombstones: Sequence[LgpdTombstoneRecord],
        pii_commitments: Mapping[str, str],
        shredded_subjects: Mapping[str, Mapping[str, Any]],
    ) -> str:
        payload = {
            "leaf_count": len(leaves),
            "mmr_root": mmr_root,
            "tombstones": [t.tombstone_hash for t in tombstones],
            "pii_commitments": sorted(pii_commitments.items()),
            "shredded_subjects": sorted(
                (subj, str(info.get("fingerprint", ""))) for subj, info in shredded_subjects.items()
            ),
            "policy_epoch": int(self.adapter.policy_epoch),
            "safety_plane_epoch": int(self.adapter.safety_plane_epoch),
        }
        return "0x" + _canonical_sha256(payload)

    @staticmethod
    def _compute_anchor_hash(anchor_fields: Mapping[str, Any]) -> str:
        canonical_fields = {
            k: v
            for k, v in anchor_fields.items()
            if k != "anchor_hash" and not (k == "self_reference" and v is None)
        }
        return "0x" + _canonical_sha256(canonical_fields)

    def _compute_replay_token_mac(self, token_fields: Mapping[str, Any]) -> str:
        try:
            canonical = jcs_canonical_bytes(
                {
                    k: v
                    for k, v in token_fields.items()
                    if k != "token_mac" and not (k == "self_reference" and v is None)
                }
            )
        except ExperimentContractError as exc:
            raise PersistenceContinuityError(f"FAIL_CLOSED:CANONICAL_JCS_REJECTED:{exc}") from exc
        digest = hmac.new(
            self._replay_secret,
            b"ARKHE:SOFTSPACE2:REPLAY_TOKEN:v1:" + canonical,
            hashlib.sha256,
        ).hexdigest()
        return "0x" + digest

    @staticmethod
    def _parse_anchor(
        raw: Mapping[str, Any],
        *,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> SnapshotAnchor:
        safe_raw = validate_state_recursion_guard(
            raw,
            max_depth=max_state_depth,
            context="snapshot_anchor",
        )
        serialized_self_ref: dict[str, Any] | None = None
        if "self_reference" in safe_raw and safe_raw["self_reference"] is not None:
            parsed_env = deserialize_self_reference_envelope(
                safe_raw["self_reference"],
                max_depth=max_self_reference_depth,
                max_state_depth=max_state_depth,
            )
            serialized_self_ref = serialize_self_reference_envelope(
                parsed_env,
                max_depth=max_self_reference_depth,
            )
        try:
            anchor = SnapshotAnchor(
                snapshot_id=str(safe_raw["snapshot_id"]),
                session_id=str(safe_raw["session_id"]),
                anchor_seq=int(safe_raw["anchor_seq"]),
                wal_seq=int(safe_raw["wal_seq"]),
                mmr_leaf_count=int(safe_raw["mmr_leaf_count"]),
                mmr_root=_normalize_hex32(str(safe_raw["mmr_root"])),
                log_head_hash=_normalize_hex32(str(safe_raw["log_head_hash"])),
                state_root=_normalize_hex32(str(safe_raw["state_root"])),
                policy_epoch=int(safe_raw["policy_epoch"]),
                safety_plane_epoch=int(safe_raw["safety_plane_epoch"]),
                prev_anchor_hash=_normalize_hex32(str(safe_raw["prev_anchor_hash"])),
                anchor_hash=_normalize_hex32(str(safe_raw["anchor_hash"])),
                created_at_unix=int(safe_raw["created_at_unix"]),
                self_reference=serialized_self_ref,
            )
        except (KeyError, TypeError, ValueError, EpisodicMemoryVerificationError) as exc:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:POISONED_SNAPSHOT:INVALID_SCHEMA:{exc}"
            ) from exc
        expected_hash = EpisodicMemoryWormGraphAdapter._compute_anchor_hash(asdict(anchor))
        if not hmac.compare_digest(anchor.anchor_hash, expected_hash):
            raise PersistenceContinuityError("FAIL_CLOSED:POISONED_SNAPSHOT:ANCHOR_HASH_MISMATCH")
        return anchor

    @staticmethod
    def _parse_tombstone(raw: Mapping[str, Any]) -> LgpdTombstoneRecord:
        try:
            return LgpdTombstoneRecord(
                tombstone_hash=_normalize_hex32(str(raw["tombstone_hash"])),
                target_record_hash=_normalize_hex32(str(raw["target_record_hash"])),
                subject_id_hash=_normalize_hex32(str(raw["subject_id_hash"])),
                target_leaf_index=int(raw["target_leaf_index"]),
                retraction_leaf_index=int(raw["retraction_leaf_index"]),
                parent_hash=_normalize_hex32(str(raw["parent_hash"])),
                reason=str(raw["reason"]),
                timestamp_unix=int(raw["timestamp_unix"]),
                retraction_payload_hex=str(raw["retraction_payload_hex"]),
                mmr_root_before=_normalize_hex32(str(raw["mmr_root_before"])),
                mmr_root_after=_normalize_hex32(str(raw["mmr_root_after"])),
                key_shredded=bool(raw["key_shredded"]),
                shredded_key_fingerprint=str(raw["shredded_key_fingerprint"]),
            )
        except (KeyError, TypeError, ValueError, EpisodicMemoryVerificationError) as exc:
            raise PersistenceContinuityError(f"FAIL_CLOSED:TOMBSTONE_CORRUPTION:{exc}") from exc

    @property
    def tombstones(self) -> tuple[LgpdTombstoneRecord, ...]:
        """Retorna a sequência imutável de tombstones LGPD anexados em modo append-only."""
        return tuple(self._tombstones)

    def is_retracted(self, record_hash: str) -> bool:
        """Indica se um `record_hash` possui `RetractionEvent`/tombstone LGPD anexado."""
        return _normalize_hex32(record_hash) in self._retracted_targets

    def leaf_hashes(self) -> tuple[str, ...]:
        """Retorna todas as folhas MMR (recibos ancorados + retratações append-only) na ordem."""
        receipts = self.adapter.fetch_receipts(verify=self.verify)
        base_leaves = [receipt.receipt_hash for receipt in receipts]
        retraction_leaves = [tombstone.tombstone_hash for tombstone in self._tombstones]
        return tuple(base_leaves + retraction_leaves)

    def current_mmr_root(self) -> str:
        """Calcula a raiz MMR determinística atual sobre recibos e folhas de retratação."""
        return compute_mmr_root(self.leaf_hashes())

    def commit_atomic_snapshot(
        self,
        *,
        session_id: str | None = None,
        timestamp_unix: int | None = None,
        simulate_crash_stage: CrashSimulationStage | None = None,
        self_reference: SelfReferenceEnvelope | None = None,
        working_memory: WorkingMemoryAsmEngine | None = None,
    ) -> SnapshotAnchor:
        """Persiste snapshot transacional atômico com WAL, guarda `SelfReferenceEnvelope` e linearização única (`SS-I9..SS-I12`)."""
        with self._exclusive_storage_lock():
            active_session = self.session_id if session_id is None else str(session_id)
            if not active_session.strip():
                raise PersistenceContinuityError("FAIL_CLOSED:INVALID_SESSION_ID")
            created_at = int(time.time()) if timestamp_unix is None else int(timestamp_unix)
            if created_at <= 0:
                raise PersistenceContinuityError("FAIL_CLOSED:INVALID_TIMESTAMP")

            validated_envelope: SelfReferenceEnvelope | None = None
            serialized_self_ref: dict[str, Any] | None = None
            exported_wm_snapshot: WorkingMemorySnapshot | None = None
            if working_memory is not None:
                exported_wm_snapshot = working_memory.export_snapshot(
                    instance_id=active_session,
                    self_reference=self_reference,
                    max_state_depth=self._max_state_depth,
                    max_self_reference_depth=self._max_self_reference_depth,
                )
                validated_envelope = exported_wm_snapshot.self_reference
                serialized_self_ref = serialize_self_reference_envelope(
                    validated_envelope,
                    max_depth=self._max_self_reference_depth,
                )
            elif self_reference is not None:
                validated_envelope = deserialize_self_reference_envelope(
                    self_reference,
                    max_depth=self._max_self_reference_depth,
                    max_state_depth=self._max_state_depth,
                )
                serialized_self_ref = serialize_self_reference_envelope(
                    validated_envelope,
                    max_depth=self._max_self_reference_depth,
                )

            leaves = self.leaf_hashes()
            mmr_root = compute_mmr_root(leaves)
            log_head_hash = leaves[-1] if leaves else ZERO_BYTES32_HEX
            pii_commitments = {
                k: str(v["pii_commitment"]) for k, v in sorted(self._pii_envelopes.items())
            }
            state_root = self._compute_state_root(
                leaves=leaves,
                mmr_root=mmr_root,
                tombstones=self._tombstones,
                pii_commitments=pii_commitments,
                shredded_subjects=self._shredded_subjects,
            )

            next_anchor_seq = 1 if self._last_anchor is None else self._last_anchor.anchor_seq + 1
            prev_anchor_hash = (
                ZERO_BYTES32_HEX if self._last_anchor is None else self._last_anchor.anchor_hash
            )
            next_wal_seq = self._wal_seq + 1
            snapshot_id = (
                f"snap-{next_anchor_seq:08d}-{hashlib.sha256(state_root.encode()).hexdigest()[:12]}"
            )

            anchor_fields: dict[str, Any] = {
                "snapshot_id": snapshot_id,
                "session_id": active_session,
                "anchor_seq": next_anchor_seq,
                "wal_seq": next_wal_seq,
                "mmr_leaf_count": len(leaves),
                "mmr_root": mmr_root,
                "log_head_hash": log_head_hash,
                "state_root": state_root,
                "policy_epoch": int(self.adapter.policy_epoch),
                "safety_plane_epoch": int(self.adapter.safety_plane_epoch),
                "prev_anchor_hash": prev_anchor_hash,
                "created_at_unix": created_at,
            }
            if serialized_self_ref is not None:
                anchor_fields["self_reference"] = serialized_self_ref
            anchor_hash = self._compute_anchor_hash(anchor_fields)
            anchor = SnapshotAnchor(**anchor_fields, anchor_hash=anchor_hash)

            wal_payload: dict[str, Any] = {
                "anchor_seq": next_anchor_seq,
                "session_id": active_session,
                "mmr_leaf_count": len(leaves),
                "mmr_root": mmr_root,
                "log_head_hash": log_head_hash,
                "state_root": state_root,
                "policy_epoch": int(self.adapter.policy_epoch),
                "safety_plane_epoch": int(self.adapter.safety_plane_epoch),
                "tombstones": [asdict(t) for t in self._tombstones],
                "pii_commitments": pii_commitments,
                "shredded_subjects": dict(sorted(self._shredded_subjects.items())),
                "created_at_unix": created_at,
            }
            if serialized_self_ref is not None:
                wal_payload["self_reference"] = serialized_self_ref
            wal_frame_body = {
                "wal_seq": next_wal_seq,
                "prev_frame_hash": self._last_wal_frame_hash,
                "payload": wal_payload,
            }
            frame_sha256 = "0x" + _canonical_sha256(wal_frame_body)
            wal_frame = {**wal_frame_body, "frame_sha256": frame_sha256}

            if self.storage_dir is not None:
                wal_path = self._safe_storage_path(self._WAL_FILE)
                anchor_path = self._safe_storage_path(self._ANCHOR_FILE)
                tmp_anchor_path = self._safe_storage_path(self._ANCHOR_TMP_FILE)
                history_path = self._safe_storage_path(self._ANCHOR_HISTORY_FILE)

                if simulate_crash_stage == "torn_wal_frame":
                    with wal_path.open("ab") as wal_handle:
                        wal_handle.write(b'{"wal_seq":999999,"torn_frame":true')
                        wal_handle.flush()
                        os.fsync(wal_handle.fileno())
                    raise PersistenceContinuityError("FAIL_CLOSED:SIMULATED_CRASH:torn_wal_frame")

                # Etapa 1: grava e sincroniza frame WAL delimitado por digest SHA-256.
                with wal_path.open("ab") as wal_handle:
                    wal_handle.write(
                        (
                            json.dumps(wal_frame, sort_keys=True, separators=(",", ":")) + "\n"
                        ).encode("utf-8")
                    )
                    wal_handle.flush()
                    os.fsync(wal_handle.fileno())

                if simulate_crash_stage == "after_wal_before_anchor":
                    raise PersistenceContinuityError(
                        "FAIL_CLOSED:SIMULATED_CRASH:after_wal_before_anchor"
                    )

                # Persiste cofre cifrado e chaves antes da linearização da âncora.
                self._persist_vault_and_keys()
                self._persist_replayed_tokens()

                # Etapa 2: escreve commit.anchor.tmp + fsync (TM-05, TM-13).
                anchor_dict = {
                    k: v
                    for k, v in asdict(anchor).items()
                    if not (k == "self_reference" and v is None)
                }
                anchor_bytes = json.dumps(
                    anchor_dict, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
                with tmp_anchor_path.open("wb") as tmp_handle:
                    tmp_handle.write(anchor_bytes)
                    tmp_handle.flush()
                    os.fsync(tmp_handle.fileno())

                if simulate_crash_stage == "after_temp_before_rename":
                    raise PersistenceContinuityError(
                        "FAIL_CLOSED:SIMULATED_CRASH:after_temp_before_rename"
                    )

                # Etapa 3: ponto único de linearização (atomic rename + fsync do diretório).
                os.replace(tmp_anchor_path, anchor_path)
                self._fsync_dir(anchor_path.parent)

                # Etapa 4: anchor_history.log estritamente pós-linearização (TM-13).
                with history_path.open("ab") as hist_handle:
                    hist_handle.write(anchor_bytes + b"\n")
                    hist_handle.flush()
                    os.fsync(hist_handle.fileno())
            elif simulate_crash_stage is not None:
                raise PersistenceContinuityError(
                    f"FAIL_CLOSED:SIMULATED_CRASH:{simulate_crash_stage}"
                )

            self._last_anchor = anchor
            self._last_self_reference = validated_envelope
            if exported_wm_snapshot is not None:
                self._working_memory_snapshot = exported_wm_snapshot
            self._wal_seq = next_wal_seq
            self._last_wal_frame_hash = frame_sha256
            return anchor

    def recover_from_crash(self) -> SnapshotAnchor | None:
        """Executa recuperação determinística pós-crash e valida integridade do WAL/âncora."""
        with self._exclusive_storage_lock():
            if self.storage_dir is None:
                return self._last_anchor

            prev_tombstones = list(self._tombstones)
            prev_retracted = set(self._retracted_targets)
            prev_pii = {k: dict(v) for k, v in self._pii_envelopes.items()}
            prev_keys = {k: bytearray(v) for k, v in self._subject_keys.items()}
            prev_shredded = {k: dict(v) for k, v in self._shredded_subjects.items()}
            prev_tokens = set(self._used_replay_tokens)
            prev_anchor = self._last_anchor
            prev_self_ref = self._last_self_reference
            prev_wal_seq = self._wal_seq
            prev_wal_hash = self._last_wal_frame_hash

            try:
                self._ensure_safe_storage_dir()
                wal_path = self._safe_storage_path(self._WAL_FILE)
                anchor_path = self._safe_storage_path(self._ANCHOR_FILE)
                tmp_anchor_path = self._safe_storage_path(self._ANCHOR_TMP_FILE)
                history_path = self._safe_storage_path(self._ANCHOR_HISTORY_FILE)

                # Nunca promove commit.anchor.tmp órfão (TM-13); descarta antes da validação.
                if tmp_anchor_path.exists():
                    tmp_anchor_path.unlink()
                    self._fsync_dir(tmp_anchor_path.parent)

                # Carrega e valida anchor_history.log para detectar rollback (TM-01).
                history: list[SnapshotAnchor] = []
                if history_path.exists():
                    raw_lines = [
                        line
                        for line in history_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    prev_hash = ZERO_BYTES32_HEX
                    for idx, line in enumerate(raw_lines, start=1):
                        try:
                            raw_hist = _loads_json_bounded(
                                line,
                                max_depth=self._max_state_depth,
                                context="anchor_history",
                            )
                            parsed = self._parse_anchor(
                                raw_hist,
                                max_state_depth=self._max_state_depth,
                                max_self_reference_depth=self._max_self_reference_depth,
                            )
                        except SelfReferenceContinuityError:
                            raise
                        except json.JSONDecodeError as exc:
                            raise PersistenceContinuityError(
                                f"FAIL_CLOSED:HISTORY_CORRUPTION:{exc}"
                            ) from exc
                        if parsed.anchor_seq != idx or parsed.prev_anchor_hash != prev_hash:
                            raise PersistenceContinuityError(
                                "FAIL_CLOSED:HISTORY_CORRUPTION:CHAIN_BROKEN"
                            )
                        prev_hash = parsed.anchor_hash
                        history.append(parsed)

                if not anchor_path.exists():
                    if history:
                        raise PersistenceContinuityError(
                            "FAIL_CLOSED:ROLLBACK:MISSING_COMMIT_ANCHOR"
                        )
                    if wal_path.exists():
                        wal_path.write_bytes(b"")
                        self._fsync_dir(wal_path.parent)
                    self._last_anchor = None
                    self._last_self_reference = None
                    self._wal_seq = 0
                    self._last_wal_frame_hash = ZERO_BYTES32_HEX
                    return None

                try:
                    raw_anchor = _loads_json_bounded(
                        anchor_path.read_text(encoding="utf-8"),
                        max_depth=self._max_state_depth,
                        context="commit_anchor",
                    )
                    anchor = self._parse_anchor(
                        raw_anchor,
                        max_state_depth=self._max_state_depth,
                        max_self_reference_depth=self._max_self_reference_depth,
                    )
                except SelfReferenceContinuityError:
                    raise
                except (OSError, json.JSONDecodeError) as exc:
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED:POISONED_SNAPSHOT:INVALID_JSON:{exc}"
                    ) from exc

                if history:
                    latest_hist = history[-1]
                    if anchor.anchor_seq < latest_hist.anchor_seq:
                        raise PersistenceContinuityError(
                            f"FAIL_CLOSED:ROLLBACK:anchor_seq={anchor.anchor_seq}<"
                            f"history={latest_hist.anchor_seq}"
                        )
                    if (
                        anchor.anchor_seq == latest_hist.anchor_seq
                        and anchor.anchor_hash != latest_hist.anchor_hash
                    ):
                        raise PersistenceContinuityError(
                            "FAIL_CLOSED:POISONED_SNAPSHOT:HISTORY_HASH_MISMATCH"
                        )

                # Valida WAL sequencialmente (1..=anchor.wal_seq) e trunca apenas cauda não comprometida.
                if not wal_path.exists():
                    raise PersistenceContinuityError("FAIL_CLOSED:WAL_CORRUPTION:MISSING_WAL")

                raw_wal_lines = wal_path.read_bytes().splitlines()
                committed_lines: list[bytes] = []
                committed_frame: dict[str, Any] | None = None
                expected_wal_seq = 1
                expected_prev_hash = ZERO_BYTES32_HEX
                needs_truncation = False

                for raw_line in raw_wal_lines:
                    if not raw_line.strip():
                        needs_truncation = True
                        continue
                    if expected_wal_seq > anchor.wal_seq:
                        # Cauda não comprometida após crash (after_wal_before_anchor ou torn_wal_frame).
                        needs_truncation = True
                        break
                    try:
                        frame = _loads_json_bounded(
                            raw_line.decode("utf-8"),
                            max_depth=self._max_state_depth,
                            context="wal_frame",
                        )
                    except SelfReferenceContinuityError:
                        raise
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise PersistenceContinuityError(
                            f"FAIL_CLOSED:WAL_CORRUPTION:COMMITTED_FRAME_TORN:{exc}"
                        ) from exc

                    frame_seq = int(frame.get("wal_seq", -1))
                    prev_frame_hash = str(frame.get("prev_frame_hash", ""))
                    claimed_sha = str(frame.get("frame_sha256", ""))
                    computed_sha = "0x" + _canonical_sha256(
                        {
                            "wal_seq": frame_seq,
                            "prev_frame_hash": prev_frame_hash,
                            "payload": frame.get("payload"),
                        }
                    )
                    if (
                        frame_seq != expected_wal_seq
                        or prev_frame_hash != expected_prev_hash
                        or not hmac.compare_digest(claimed_sha, computed_sha)
                    ):
                        raise PersistenceContinuityError(
                            f"FAIL_CLOSED:WAL_CORRUPTION:INVALID_COMMITTED_FRAME_SEQ_{expected_wal_seq}"
                        )
                    committed_lines.append(raw_line)
                    expected_prev_hash = claimed_sha
                    if frame_seq == anchor.wal_seq:
                        committed_frame = frame
                    expected_wal_seq += 1

                if committed_frame is None:
                    raise PersistenceContinuityError(
                        f"FAIL_CLOSED:WAL_CORRUPTION:MISSING_ANCHOR_WAL_SEQ_{anchor.wal_seq}"
                    )

                if needs_truncation:
                    tmp_wal = self._safe_storage_path(f"{self._WAL_FILE}.tmp")
                    with tmp_wal.open("wb") as handle:
                        for line in committed_lines:
                            handle.write(line + b"\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(tmp_wal, wal_path)
                    self._fsync_dir(wal_path.parent)

                payload = committed_frame["payload"]
                if (
                    str(payload.get("mmr_root")) != anchor.mmr_root
                    or str(payload.get("log_head_hash")) != anchor.log_head_hash
                    or str(payload.get("state_root")) != anchor.state_root
                    or int(payload.get("policy_epoch", -1)) != anchor.policy_epoch
                    or int(payload.get("safety_plane_epoch", -1)) != anchor.safety_plane_epoch
                ):
                    raise PersistenceContinuityError(
                        "FAIL_CLOSED:POISONED_SNAPSHOT:WAL_ANCHOR_DIVERGENCE"
                    )

                wal_self_ref = payload.get("self_reference")
                if wal_self_ref is not None or anchor.self_reference is not None:
                    if wal_self_ref != anchor.self_reference:
                        raise SelfReferenceContinuityError(
                            "FAIL_CLOSED:SELF_REFERENCE_WAL_ANCHOR_DIVERGENCE"
                        )
                    recovered_env: SelfReferenceEnvelope | None = (
                        deserialize_self_reference_envelope(
                            anchor.self_reference,
                            max_depth=self._max_self_reference_depth,
                            max_state_depth=self._max_state_depth,
                        )
                    )
                else:
                    recovered_env = None

                restored_tombstones = [
                    self._parse_tombstone(item) for item in (payload.get("tombstones") or [])
                ]
                self._tombstones = restored_tombstones
                self._retracted_targets = {t.target_record_hash for t in restored_tombstones}
                self._load_vault_and_keys()

                # Reconcilia estado vivo contra a âncora comprometida (TM-09).
                live_leaves = self.leaf_hashes()
                live_mmr_root = compute_mmr_root(live_leaves)
                live_log_head = live_leaves[-1] if live_leaves else ZERO_BYTES32_HEX
                live_commitments = {
                    k: str(v["pii_commitment"]) for k, v in sorted(self._pii_envelopes.items())
                }
                live_state_root = self._compute_state_root(
                    leaves=live_leaves,
                    mmr_root=live_mmr_root,
                    tombstones=self._tombstones,
                    pii_commitments=live_commitments,
                    shredded_subjects=self._shredded_subjects,
                )
                if (
                    len(live_leaves) != anchor.mmr_leaf_count
                    or live_mmr_root != anchor.mmr_root
                    or live_log_head != anchor.log_head_hash
                    or live_state_root != anchor.state_root
                ):
                    raise PersistenceContinuityError(
                        "FAIL_CLOSED:POISONED_SNAPSHOT:INTEGRITY_MISMATCH"
                    )

                self._last_anchor = anchor
                self._last_self_reference = recovered_env
                self._wal_seq = anchor.wal_seq
                self._last_wal_frame_hash = expected_prev_hash
                return anchor
            except Exception:
                # Rollback determinístico do estado em memória em caso de falha na recuperação.
                self._tombstones = prev_tombstones
                self._retracted_targets = prev_retracted
                self._pii_envelopes = prev_pii
                self._subject_keys = prev_keys
                self._shredded_subjects = prev_shredded
                self._used_replay_tokens = prev_tokens
                self._last_anchor = prev_anchor
                self._last_self_reference = prev_self_ref
                self._wal_seq = prev_wal_seq
                self._last_wal_frame_hash = prev_wal_hash
                raise

    def issue_continuity_replay_token(
        self,
        *,
        target_session_id: str,
        now_unix: int,
        ttl_secs: int = 300,
        self_reference: SelfReferenceEnvelope | None = None,
    ) -> ContinuityReplayToken:
        """Emite `ContinuityReplayToken` autenticado com guarda `SelfReferenceEnvelope` (`M5`)."""
        if self._last_anchor is None:
            raise PersistenceContinuityError("FAIL_CLOSED:NO_COMMITTED_SNAPSHOT")
        target_clean = str(target_session_id).strip()
        if not target_clean:
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_TARGET_SESSION_ID")
        if int(ttl_secs) <= 0 or int(now_unix) <= 0:
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_TOKEN_TTL_OR_TIME")

        anchor = self._last_anchor
        serialized_self_ref: dict[str, Any] | None = None
        if self_reference is not None:
            validated_env = deserialize_self_reference_envelope(
                self_reference,
                max_depth=self._max_self_reference_depth,
                max_state_depth=self._max_state_depth,
            )
            serialized_self_ref = serialize_self_reference_envelope(
                validated_env,
                max_depth=self._max_self_reference_depth,
            )
        elif anchor.self_reference is not None:
            (
                _max_ref_depth,
                envelope_cls,
                _ref_err,
                _max_state_depth,
                _cyclic_err,
                _depth_err,
                _recursion_err,
                _thaw_value,
                _outcome_cls,
            ) = _load_self_reference_primitives()
            prev_env = deserialize_self_reference_envelope(
                anchor.self_reference,
                max_depth=self._max_self_reference_depth,
                max_state_depth=self._max_state_depth,
            )
            advanced_env = envelope_cls(
                recursion_depth=prev_env.recursion_depth + 1,
                lineage_hashes=(*prev_env.lineage_hashes, anchor.anchor_hash),
                non_predatory_verdict=prev_env.non_predatory_verdict,
            )
            serialized_self_ref = serialize_self_reference_envelope(
                advanced_env,
                max_depth=self._max_self_reference_depth,
            )

        token_fields: dict[str, Any] = {
            "token_id": f"crt-{secrets.token_hex(16)}",
            "source_session_id": self.session_id,
            "target_session_id": target_clean,
            "anchor_seq": anchor.anchor_seq,
            "anchor_hash": anchor.anchor_hash,
            "mmr_root": anchor.mmr_root,
            "state_root": anchor.state_root,
            "policy_epoch": anchor.policy_epoch,
            "safety_plane_epoch": anchor.safety_plane_epoch,
            "issued_at_unix": int(now_unix),
            "expires_at_unix": int(now_unix) + int(ttl_secs),
        }
        if serialized_self_ref is not None:
            token_fields["self_reference"] = serialized_self_ref
        token_mac = self._compute_replay_token_mac(token_fields)
        return ContinuityReplayToken(**token_fields, token_mac=token_mac)

    def resume_session_with_replay_token(
        self,
        token: ContinuityReplayToken,
        *,
        session_id: str,
        now_unix: int,
        self_reference: SelfReferenceEnvelope | None = None,
    ) -> SnapshotAnchor:
        """Valida `ContinuityReplayToken` e `SelfReferenceEnvelope` (single-use, TTL, MAC, ciclos) e retoma sessão (`M5`)."""
        expected_mac = self._compute_replay_token_mac(asdict(token))
        if not hmac.compare_digest(token.token_mac, expected_mac):
            raise PersistenceContinuityError("FAIL_CLOSED:REPLAY_TOKEN_MAC_INVALID")
        if str(session_id) != token.target_session_id:
            raise PersistenceContinuityError("FAIL_CLOSED:REPLAY_TOKEN_SESSION_MISMATCH")
        if int(now_unix) < token.issued_at_unix or int(now_unix) >= token.expires_at_unix:
            raise PersistenceContinuityError("FAIL_CLOSED:REPLAY_TOKEN_EXPIRED_OR_FUTURE")
        if (
            int(self.adapter.policy_epoch) != token.policy_epoch
            or int(self.adapter.safety_plane_epoch) != token.safety_plane_epoch
        ):
            raise PersistenceContinuityError("FAIL_CLOSED:REPLAY_TOKEN_EPOCH_DRIFT")

        token_env: SelfReferenceEnvelope | None = None
        if token.self_reference is not None:
            token_env = deserialize_self_reference_envelope(
                token.self_reference,
                max_depth=self._max_self_reference_depth,
                max_state_depth=self._max_state_depth,
            )

        caller_env: SelfReferenceEnvelope | None = None
        if self_reference is not None:
            caller_env = deserialize_self_reference_envelope(
                self_reference,
                max_depth=self._max_self_reference_depth,
                max_state_depth=self._max_state_depth,
            )

        if token_env is not None and caller_env is not None:
            if caller_env.recursion_depth < token_env.recursion_depth:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION:"
                    f"caller={caller_env.recursion_depth}<token={token_env.recursion_depth}"
                )
            shared_overlap = set(token_env.lineage_hashes) & set(caller_env.lineage_hashes)
            if (
                shared_overlap
                and caller_env.lineage_hashes[: len(token_env.lineage_hashes)]
                != token_env.lineage_hashes
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:lineage_divergence_or_cycle"
                )

        effective_env = caller_env if caller_env is not None else token_env
        if effective_env is not None and self._last_self_reference is not None:
            prior_lineage = self._last_self_reference.lineage_hashes
            if (
                token.anchor_hash in prior_lineage
                or effective_env.lineage_hashes[-1] in prior_lineage
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                    f"anchor_or_lineage_already_visited:{token.anchor_hash}"
                )

        recovered = self.recover_from_crash()
        if recovered is None:
            raise PersistenceContinuityError("FAIL_CLOSED:NO_SNAPSHOT_TO_RESUME")
        if token.token_id in self._used_replay_tokens:
            raise PersistenceContinuityError("FAIL_CLOSED:REPLAY_TOKEN_ALREADY_CONSUMED")
        if (
            recovered.anchor_seq != token.anchor_seq
            or recovered.anchor_hash != token.anchor_hash
            or recovered.mmr_root != token.mmr_root
            or recovered.state_root != token.state_root
        ):
            raise PersistenceContinuityError(
                "FAIL_CLOSED:POISONED_SNAPSHOT:REPLAY_TOKEN_ANCHOR_MISMATCH"
            )

        self._used_replay_tokens.add(token.token_id)
        self._persist_replayed_tokens()
        self.session_id = str(session_id)
        if effective_env is not None:
            self._last_self_reference = effective_env
        return recovered

    def store_subject_pii_payload(
        self,
        *,
        receipt_hash: str,
        subject_id: str,
        pii_payload: Mapping[str, Any],
        timestamp_unix: int,
    ) -> str:
        """Armazena payload PII cifrado com DEK por titular (AES-256-GCM) retornando `pii_commitment`."""
        key_hash = _normalize_hex32(receipt_hash)
        if int(timestamp_unix) <= 0:
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_TIMESTAMP")
        safe_payload = validate_state_recursion_guard(
            pii_payload,
            max_depth=self._max_state_depth,
            context="pii_payload",
        )
        if not isinstance(safe_payload, Mapping):
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_PII_PAYLOAD:expected_mapping")
        if key_hash not in self.leaf_hashes():
            raise PersistenceContinuityError(f"FAIL_CLOSED:TARGET_NOT_FOUND:{key_hash}")
        subject_id_hash = self._hash_subject_id(subject_id)
        if subject_id_hash in self._shredded_subjects or self.is_retracted(key_hash):
            raise PersistenceContinuityError(
                "FAIL_CLOSED:LGPD_TOMBSTONE_SHREDDED:SUBJECT_OR_LEAF_ERASED"
            )

        dek = self._subject_keys.get(subject_id_hash)
        if dek is None:
            dek = bytearray(secrets.token_bytes(32))
            self._subject_keys[subject_id_hash] = dek

        aesgcm = self._get_aesgcm_cls()(bytes(dek))
        nonce = secrets.token_bytes(12)
        plaintext = json.dumps(dict(safe_payload), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        aad = f"{key_hash}|{subject_id_hash}".encode()
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        pii_commitment = "0x" + hashlib.sha256(nonce + ciphertext).hexdigest()

        self._pii_envelopes[key_hash] = {
            "subject_id_hash": subject_id_hash,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "pii_commitment": pii_commitment,
            "timestamp_unix": int(timestamp_unix),
        }
        self._persist_vault_and_keys()
        return pii_commitment

    def read_subject_pii_payload(
        self,
        *,
        receipt_hash: str,
        subject_id: str,
    ) -> dict[str, Any]:
        """Decifra payload PII do titular enquanto não houver tombstone/crypto-shredding (`OD-23`)."""
        key_hash = _normalize_hex32(receipt_hash)
        subject_id_hash = self._hash_subject_id(subject_id)

        if self.is_retracted(key_hash) or subject_id_hash in self._shredded_subjects:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:LGPD_TOMBSTONE_SHREDDED:receipt={key_hash}"
            )
        envelope = self._pii_envelopes.get(key_hash)
        if envelope is None:
            raise PersistenceContinuityError(f"FAIL_CLOSED:PII_ENVELOPE_NOT_FOUND:{key_hash}")
        if str(envelope.get("subject_id_hash")) != subject_id_hash:
            raise PersistenceContinuityError("FAIL_CLOSED:PII_SUBJECT_MISMATCH")

        dek = self._subject_keys.get(subject_id_hash)
        if dek is None:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:LGPD_TOMBSTONE_SHREDDED:KEY_DESTROYED:{subject_id_hash}"
            )

        aesgcm = self._get_aesgcm_cls()(bytes(dek))
        nonce = bytes.fromhex(str(envelope["nonce_hex"]))
        ciphertext = bytes.fromhex(str(envelope["ciphertext_hex"]))
        aad = f"{key_hash}|{subject_id_hash}".encode()
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:PII_DECRYPT_INTEGRITY_ERROR:{exc}"
            ) from exc
        return dict(json.loads(plaintext.decode("utf-8")))

    def apply_lgpd_tombstone(
        self,
        *,
        target_record_hash: str,
        subject_id: str,
        reason: str,
        timestamp_unix: int,
    ) -> LgpdTombstoneRecord:
        """Executa crypto-shredding da DEK do titular e anexa `RetractionEvent` sem mutar MMR."""
        target_hash = _normalize_hex32(target_record_hash)
        if target_hash == ZERO_BYTES32_HEX:
            raise PersistenceContinuityError("FAIL_CLOSED:ZERO_TARGET_HASH")
        clean_reason = str(reason).strip()
        if not clean_reason:
            raise PersistenceContinuityError("FAIL_CLOSED:EMPTY_RETRACTION_REASON")
        if int(timestamp_unix) <= 0:
            raise PersistenceContinuityError("FAIL_CLOSED:INVALID_TIMESTAMP")

        subject_id_hash = self._hash_subject_id(subject_id)
        leaves_before = self.leaf_hashes()
        if target_hash not in leaves_before:
            raise PersistenceContinuityError(f"FAIL_CLOSED:TARGET_NOT_FOUND:{target_hash}")

        target_leaf_index = leaves_before.index(target_hash)
        envelope = self._pii_envelopes.get(target_hash)
        target_ts = int(envelope.get("timestamp_unix", 0)) if envelope is not None else 0
        if int(timestamp_unix) < target_ts:
            raise PersistenceContinuityError(
                f"FAIL_CLOSED:RETROACTIVE_TIMESTAMP:{timestamp_unix}<{target_ts}"
            )

        mmr_root_before = compute_mmr_root(leaves_before)
        parent_hash = leaves_before[-1]
        retraction_payload = self._encode_retraction_payload(
            target_hash, clean_reason, int(timestamp_unix)
        )
        parent_bytes = bytes.fromhex(parent_hash[2:])
        tombstone_hash = keccak256_hex(parent_bytes + retraction_payload)

        # Crypto-shredding da chave por titular (zeroiza bytearray em memória e remove do cofre).
        dek = self._subject_keys.pop(subject_id_hash, None)
        if dek is not None:
            fingerprint = hashlib.sha256(bytes(dek)).hexdigest()
            for idx in range(len(dek)):
                dek[idx] = 0
        elif subject_id_hash in self._shredded_subjects:
            fingerprint = str(self._shredded_subjects[subject_id_hash]["fingerprint"])
        else:
            fingerprint = hashlib.sha256(
                b"ARKHE:LGPD:SHREDDED_NO_KEY:" + subject_id_hash.encode("utf-8")
            ).hexdigest()

        self._shredded_subjects[subject_id_hash] = {
            "fingerprint": fingerprint,
            "shredded_at_unix": int(timestamp_unix),
        }

        leaves_after = (*leaves_before, tombstone_hash)
        mmr_root_after = compute_mmr_root(leaves_after)
        record = LgpdTombstoneRecord(
            tombstone_hash=tombstone_hash,
            target_record_hash=target_hash,
            subject_id_hash=subject_id_hash,
            target_leaf_index=target_leaf_index,
            retraction_leaf_index=len(leaves_before),
            parent_hash=parent_hash,
            reason=clean_reason,
            timestamp_unix=int(timestamp_unix),
            retraction_payload_hex=retraction_payload.hex(),
            mmr_root_before=mmr_root_before,
            mmr_root_after=mmr_root_after,
            key_shredded=True,
            shredded_key_fingerprint=fingerprint,
        )
        self._tombstones.append(record)
        self._retracted_targets.add(target_hash)
        self._persist_vault_and_keys()
        return record

    def verify_append_only_consistency(
        self,
        *,
        previous_leaf_count: int,
        previous_mmr_root: str,
    ) -> bool:
        """Verifica que o histórico atual estende o prefixo `M -> N` sem mutação retroativa."""
        if int(previous_leaf_count) < 0:
            return False
        try:
            expected_root = _normalize_hex32(previous_mmr_root)
        except EpisodicMemoryVerificationError:
            return False
        current_leaves = self.leaf_hashes()
        if len(current_leaves) < int(previous_leaf_count):
            return False
        prefix_root = compute_mmr_root(current_leaves[: int(previous_leaf_count)])
        return hmac.compare_digest(prefix_root, expected_root)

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


# =============================================================================
# Autonomous State Management (ASM) — Interfaces de Working Memory (ASM-G1..G3)
# =============================================================================


class AsmLifecycleState(str, Enum):
    """Estados explícitos do ciclo de vida de um slot de working memory ASM (`ASM-G1`)."""

    ACTIVE = "active"
    UNCERTAIN_RETAINED = "uncertain_retained"
    COMPRESSED = "compressed"
    RETIRED = "retired"


class AsmTransitionKind(str, Enum):
    """Tipos canônicos de transição de estado que emitem `Candidate Act` verificável (`ASM-G3`)."""

    ADMIT = "admit"
    RETAIN_UNCERTAIN = "retain_uncertain"
    BACKPROPAGATE_RELEVANCE = "backpropagate_relevance"
    COMPRESS = "compress"
    RETIRE = "retire"


def _validate_unit_float(value: float, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AsmStateError(f"FAIL_CLOSED:ASM_INVALID_{field_name.upper()}:tipo_invalido")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise AsmStateError(
            f"FAIL_CLOSED:ASM_INVALID_{field_name.upper()}:fora_do_intervalo_unitario:{numeric!r}"
        )
    return numeric


@dataclass(frozen=True)
class AsmSlot:
    """Slot imutável de working memory ASM com relevância, incerteza explícita e proveniência."""

    slot_id: str
    content: str
    relevance: float
    uncertainty: float
    state: AsmLifecycleState = AsmLifecycleState.ACTIVE
    step_index: int = 0
    provenance_hash: str = ""
    causal_parents: tuple[str, ...] = ()
    source_slot_ids: tuple[str, ...] = ()
    retired_reason: str | None = None
    tainted: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.slot_id, str) or not self.slot_id.strip():
            raise AsmStateError("FAIL_CLOSED:ASM_EMPTY_SLOT_ID")
        _validate_unit_float(self.relevance, field_name="relevance")
        _validate_unit_float(self.uncertainty, field_name="uncertainty")
        if self.state == AsmLifecycleState.RETIRED and not (
            isinstance(self.retired_reason, str) and self.retired_reason.strip()
        ):
            raise AsmStateError("FAIL_CLOSED:ASM_RETIRED_WITHOUT_REASON")


@dataclass(frozen=True)
class AsmCandidateAct:
    """Candidate Act determinístico emitido para cada transição de working memory (`ASM-G3`)."""

    act_id: str
    transition: AsmTransitionKind
    target_slot_ids: tuple[str, ...]
    resulting_slot_id: str | None
    from_states: tuple[AsmLifecycleState, ...]
    to_state: AsmLifecycleState
    reason: str
    relevance: float
    uncertainty: float
    provenance_hash: str
    receipt_hash: str
    non_destructive: bool = True

    def __post_init__(self) -> None:
        if not self.non_destructive:
            raise AsmStateError("FAIL_CLOSED:ASM_DESTRUCTIVE_TRANSITION_FORBIDDEN")
        _validate_unit_float(self.relevance, field_name="relevance")
        _validate_unit_float(self.uncertainty, field_name="uncertainty")
        if not self.receipt_hash or not self.receipt_hash.startswith("0x"):
            raise AsmStateError("FAIL_CLOSED:ASM_MISSING_RECEIPT_HASH")


@dataclass(frozen=True)
class AsmEvaluationResult:
    """Resultado consolidado de uma avaliação ASM dentro de um ciclo cognitivo."""

    admitted_slot: AsmSlot | None
    candidate_acts: tuple[AsmCandidateAct, ...]
    active_slot_ids: tuple[str, ...]
    retired_slot_ids: tuple[str, ...]
    compressed_slot_ids: tuple[str, ...]
    non_destructive: bool = True
    mutated: bool = False
    action_gate_receipts: tuple[dict[str, Any], ...] = ()


@runtime_checkable
class WorkingMemoryActionGateMediatorProtocol(Protocol):
    """Contrato obrigatório de mediação via `ActionGate` para transições de `WorkingMemoryAsmEngine` (`ASM-G3`)."""

    def authorize_working_memory_acts(
        self,
        candidate_acts: Sequence[AsmCandidateAct],
        *,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
    ) -> tuple[bool, tuple[dict[str, Any], ...]]:
        """Medeia os `AsmCandidateAct`s pelo `ActionGate` e retorna `(approved, receipts)`."""
        ...


@runtime_checkable
class AsmPolicyProtocol(Protocol):
    """Contrato canônico do controlador autônomo de working memory (`ASM-G1..G3`)."""

    def admit(
        self,
        slot_id: str,
        content: str,
        *,
        relevance: float,
        uncertainty: float,
        step_index: int = 0,
        causal_parents: Sequence[str] = (),
        tainted: bool = False,
        reason: str = "admit_working_memory",
    ) -> tuple[AsmSlot, tuple[AsmCandidateAct, ...]]:
        """Admite um slot em working memory, retendo sob incerteza ou aposentando excedentes sem deleção."""
        ...

    def backpropagate_relevance(
        self,
        target_slot_id: str,
        delta: float,
        *,
        reason: str = "relevance_backpropagation",
    ) -> tuple[AsmCandidateAct, ...]:
        """Retropropaga relevância do slot alvo para seus predecessores causais."""
        ...

    def compress(
        self,
        slot_ids: Sequence[str],
        *,
        summary_slot_id: str,
        summary_content: str,
        step_index: int = 0,
        reason: str = "compress_with_provenance",
    ) -> tuple[AsmSlot, tuple[AsmCandidateAct, ...]]:
        """Comprime slots preservando proveniência criptográfica e aposentando originais sem deleção."""
        ...

    def retire(
        self,
        slot_id: str,
        *,
        reason: str,
    ) -> tuple[AsmSlot, AsmCandidateAct]:
        """Aposenta um slot de forma estritamente não destrutiva emitindo `Candidate Act`."""
        ...

    def evaluate_cycle(
        self,
        *,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
        retrieved_memories: Sequence[Any] | None = None,
        mutate: bool = False,
        action_gate_mediator: WorkingMemoryActionGateMediatorProtocol | None = None,
    ) -> AsmEvaluationResult:
        """Avalia e opcionalmente atualiza a working memory no ciclo `decide()` sob mediação do `ActionGate`."""
        ...

    def get_slot(self, slot_id: str) -> AsmSlot | None:
        """Recupera qualquer slot por ID, incluindo slots comprimidos ou aposentados."""
        ...

    def active_slots(self) -> tuple[AsmSlot, ...]:
        """Retorna os slots ativos (incluindo `ACTIVE`, `UNCERTAIN_RETAINED` e `COMPRESSED`)."""
        ...

    def retired_slots(self) -> tuple[AsmSlot, ...]:
        """Retorna os slots aposentados não destrutivamente (`RETIRED`)."""
        ...

    def candidate_acts(self) -> tuple[AsmCandidateAct, ...]:
        """Retorna o log append-only de `Candidate Act`s emitidos pelo controlador."""
        ...


@dataclass(frozen=True)
class WorkingMemorySnapshot:
    """Contrato imutável de snapshot/handoff cross-instância da working memory ASM.

    Vincula o estado serializado dos slots/atos ao contrato `SelfReferenceEnvelope`
    de `arkhe_runtime.metacognition`, permitindo validação fail-closed contra
    profundidade excessiva (`> MAX_STATE_DEPTH`), ciclos e envelopes corrompidos.
    """

    instance_id: str
    snapshot_digest: str
    max_active_slots: int
    uncertainty_retention_threshold: float
    backprop_decay: float
    act_seq: int
    cycle_seq: int
    insertion_order: tuple[str, ...]
    slots: tuple[dict[str, Any], ...]
    candidate_acts: tuple[dict[str, Any], ...]
    self_reference: SelfReferenceEnvelope
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: str = WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION

    def to_dict(
        self,
        *,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> dict[str, Any]:
        """Serializa snapshot validado em dicionário JSON-safe canônico."""
        safe_metadata = validate_state_recursion_guard(
            self.metadata,
            max_depth=max_state_depth,
            context="working_memory_snapshot_metadata",
        )
        return {
            "schema_version": self.schema_version,
            "instance_id": self.instance_id,
            "snapshot_digest": self.snapshot_digest,
            "max_active_slots": int(self.max_active_slots),
            "uncertainty_retention_threshold": float(self.uncertainty_retention_threshold),
            "backprop_decay": float(self.backprop_decay),
            "act_seq": int(self.act_seq),
            "cycle_seq": int(self.cycle_seq),
            "insertion_order": list(self.insertion_order),
            "slots": [dict(item) for item in self.slots],
            "candidate_acts": [dict(item) for item in self.candidate_acts],
            "self_reference": serialize_self_reference_envelope(
                self.self_reference,
                max_depth=max_self_reference_depth,
            ),
            "metadata": dict(safe_metadata) if isinstance(safe_metadata, Mapping) else {},
        }


@runtime_checkable
class CrossInstanceContinuityProtocol(Protocol):
    """Protocolo de persistência e handoff cross-instância sob `SelfReferenceEnvelope`."""

    def export_snapshot(
        self,
        *,
        instance_id: str,
        self_reference: SelfReferenceEnvelope | None = None,
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Exporta snapshot fail-closed validado contra ciclos, `MAX_STATE_DEPTH` e `SelfReferenceEnvelope`."""
        ...

    def restore_snapshot(
        self,
        snapshot: WorkingMemorySnapshot | Mapping[str, Any],
        *,
        target_instance_id: str,
        expected_lineage_prefix: Sequence[str] = (),
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Restaura snapshot cross-instância com validação fail-closed e rollback determinístico."""
        ...


# =============================================================================
# Autonomous State Management (ASM) — Implementação WorkingMemoryAsmEngine
# =============================================================================


class WorkingMemoryAsmEngine:
    """Motor autônomo de working memory em tempo real (`ASM-G1..G3`).

    Garante retenção explícita sob incerteza, retropropagação de relevância para
    predecessores causais, compressão com proveniência criptográfica e aposentadoria
    estritamente não destrutiva com emissão de `AsmCandidateAct` verificável.
    """

    def __init__(
        self,
        *,
        max_active_slots: int = 8,
        uncertainty_retention_threshold: float = 0.55,
        backprop_decay: float = 0.5,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> None:
        if isinstance(max_active_slots, bool) or int(max_active_slots) < 1:
            raise AsmStateError("FAIL_CLOSED:ASM_INVALID_MAX_ACTIVE_SLOTS")
        self.max_active_slots = int(max_active_slots)
        self.uncertainty_retention_threshold = _validate_unit_float(
            uncertainty_retention_threshold,
            field_name="uncertainty_retention_threshold",
        )
        self.backprop_decay = _validate_unit_float(
            backprop_decay,
            field_name="backprop_decay",
        )
        self._max_state_depth = max_state_depth
        self._max_self_reference_depth = max_self_reference_depth
        self._slots: dict[str, AsmSlot] = {}
        self._insertion_order: list[str] = []
        self._candidate_acts: list[AsmCandidateAct] = []
        self._act_seq: int = 0
        self._cycle_seq: int = 0
        self._last_self_reference: SelfReferenceEnvelope | None = None

    def _clone(self) -> WorkingMemoryAsmEngine:
        cloned = WorkingMemoryAsmEngine(
            max_active_slots=self.max_active_slots,
            uncertainty_retention_threshold=self.uncertainty_retention_threshold,
            backprop_decay=self.backprop_decay,
            max_state_depth=self._max_state_depth,
            max_self_reference_depth=self._max_self_reference_depth,
        )
        cloned._slots = dict(self._slots)
        cloned._insertion_order = list(self._insertion_order)
        cloned._candidate_acts = list(self._candidate_acts)
        cloned._act_seq = self._act_seq
        cloned._cycle_seq = self._cycle_seq
        cloned._last_self_reference = self._last_self_reference
        return cloned

    @staticmethod
    def _validate_causal_graph(
        slots: Mapping[str, AsmSlot],
        *,
        max_depth: int,
    ) -> None:
        """Bloqueia ciclos ou cadeias causais acima de `MAX_STATE_DEPTH` em slots ASM."""
        visiting: set[str] = set()
        memo_depth: dict[str, int] = {}

        def _visit(slot_id: str) -> int:
            if slot_id in memo_depth:
                return memo_depth[slot_id]
            if slot_id in visiting:
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_CAUSAL_CYCLE:{slot_id}"
                )
            slot = slots.get(slot_id)
            if slot is None:
                return 0
            visiting.add(slot_id)
            try:
                depth = 0
                for parent_id in slot.causal_parents:
                    if parent_id == slot_id:
                        raise SelfReferenceContinuityError(
                            f"FAIL_CLOSED:SELF_REFERENCE_CAUSAL_CYCLE:{slot_id}"
                        )
                    parent_depth = _visit(parent_id) + 1
                    if parent_depth > max_depth:
                        raise SelfReferenceContinuityError(
                            "FAIL_CLOSED:SELF_REFERENCE_STATE_DEPTH_EXCEEDED:"
                            f"causal_parents:depth={parent_depth}>max_depth={max_depth}"
                        )
                    if parent_depth > depth:
                        depth = parent_depth
                memo_depth[slot_id] = depth
                return depth
            finally:
                visiting.discard(slot_id)

        for sid in slots:
            _visit(sid)

    @staticmethod
    def _serialize_slot(slot: AsmSlot) -> dict[str, Any]:
        return {
            "slot_id": slot.slot_id,
            "content": slot.content,
            "relevance": float(slot.relevance),
            "uncertainty": float(slot.uncertainty),
            "state": slot.state.value,
            "step_index": int(slot.step_index),
            "provenance_hash": slot.provenance_hash,
            "causal_parents": list(slot.causal_parents),
            "source_slot_ids": list(slot.source_slot_ids),
            "retired_reason": slot.retired_reason,
            "tainted": bool(slot.tainted),
        }

    @staticmethod
    def _deserialize_slot(raw: Mapping[str, Any]) -> AsmSlot:
        try:
            return AsmSlot(
                slot_id=str(raw["slot_id"]),
                content=str(raw["content"]),
                relevance=float(raw["relevance"]),
                uncertainty=float(raw["uncertainty"]),
                state=AsmLifecycleState(str(raw["state"])),
                step_index=int(raw["step_index"]),
                provenance_hash=str(raw["provenance_hash"]),
                causal_parents=tuple(str(p) for p in (raw.get("causal_parents") or ())),
                source_slot_ids=tuple(str(s) for s in (raw.get("source_slot_ids") or ())),
                retired_reason=(
                    None if raw.get("retired_reason") is None else str(raw["retired_reason"])
                ),
                tainted=bool(raw.get("tainted", False)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SLOT:{exc}"
            ) from exc

    @staticmethod
    def _serialize_candidate_act(act: AsmCandidateAct) -> dict[str, Any]:
        return {
            "act_id": act.act_id,
            "transition": act.transition.value,
            "target_slot_ids": list(act.target_slot_ids),
            "resulting_slot_id": act.resulting_slot_id,
            "from_states": [st.value for st in act.from_states],
            "to_state": act.to_state.value,
            "reason": act.reason,
            "relevance": float(act.relevance),
            "uncertainty": float(act.uncertainty),
            "provenance_hash": act.provenance_hash,
            "receipt_hash": act.receipt_hash,
            "non_destructive": bool(act.non_destructive),
        }

    @staticmethod
    def _deserialize_candidate_act(raw: Mapping[str, Any]) -> AsmCandidateAct:
        try:
            return AsmCandidateAct(
                act_id=str(raw["act_id"]),
                transition=AsmTransitionKind(str(raw["transition"])),
                target_slot_ids=tuple(str(sid) for sid in (raw.get("target_slot_ids") or ())),
                resulting_slot_id=(
                    None if raw.get("resulting_slot_id") is None else str(raw["resulting_slot_id"])
                ),
                from_states=tuple(
                    AsmLifecycleState(str(st)) for st in (raw.get("from_states") or ())
                ),
                to_state=AsmLifecycleState(str(raw["to_state"])),
                reason=str(raw["reason"]),
                relevance=float(raw["relevance"]),
                uncertainty=float(raw["uncertainty"]),
                provenance_hash=str(raw["provenance_hash"]),
                receipt_hash=str(raw["receipt_hash"]),
                non_destructive=bool(raw.get("non_destructive", True)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_CANDIDATE_ACT:{exc}"
            ) from exc

    @staticmethod
    def _compute_snapshot_digest(
        *,
        schema_version: str,
        instance_id: str,
        max_active_slots: int,
        uncertainty_retention_threshold: float,
        backprop_decay: float,
        act_seq: int,
        cycle_seq: int,
        insertion_order: Sequence[str],
        slots: Sequence[Mapping[str, Any]],
        candidate_acts: Sequence[Mapping[str, Any]],
        self_reference_serialized: Mapping[str, Any],
        metadata: Mapping[str, Any],
    ) -> str:
        return "0x" + _canonical_sha256(
            {
                "schema_version": schema_version,
                "instance_id": instance_id,
                "max_active_slots": int(max_active_slots),
                "uncertainty_retention_threshold": round(float(uncertainty_retention_threshold), 6),
                "backprop_decay": round(float(backprop_decay), 6),
                "act_seq": int(act_seq),
                "cycle_seq": int(cycle_seq),
                "insertion_order": list(insertion_order),
                "slots": list(slots),
                "candidate_acts": list(candidate_acts),
                "self_reference": dict(self_reference_serialized),
                "metadata": dict(metadata),
            }
        )

    def export_snapshot(
        self,
        *,
        instance_id: str,
        self_reference: SelfReferenceEnvelope | None = None,
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Exporta snapshot fail-closed validado contra ciclos, `MAX_STATE_DEPTH` e `SelfReferenceEnvelope`."""
        if not isinstance(instance_id, str) or not instance_id.strip():
            raise SelfReferenceContinuityError(
                "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:empty"
            )
        clean_instance = instance_id.strip()

        (
            default_max_ref_depth,
            envelope_cls,
            _ref_err,
            default_max_state_depth,
            _cyclic_err,
            _depth_err,
            _recursion_err,
            _thaw_value,
            outcome_cls,
        ) = _load_self_reference_primitives()

        eff_state_depth = (
            default_max_state_depth
            if max_state_depth is None and self._max_state_depth is None
            else (self._max_state_depth if max_state_depth is None else max_state_depth)
        )
        eff_ref_depth = (
            default_max_ref_depth
            if max_self_reference_depth is None and self._max_self_reference_depth is None
            else (
                self._max_self_reference_depth
                if max_self_reference_depth is None
                else max_self_reference_depth
            )
        )
        if (
            isinstance(eff_state_depth, bool)
            or not isinstance(eff_state_depth, int)
            or eff_state_depth < 0
        ):
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_INVALID_MAX_STATE_DEPTH:{eff_state_depth!r}"
            )

        self._validate_causal_graph(self._slots, max_depth=eff_state_depth)

        safe_metadata: dict[str, Any] = {}
        if metadata is not None:
            if not isinstance(metadata, Mapping):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_METADATA:expected_mapping"
                )
            thawed_meta = validate_state_recursion_guard(
                metadata,
                max_depth=eff_state_depth,
                context="working_memory_metadata",
            )
            safe_metadata = dict(thawed_meta)

        serialized_slots = tuple(
            self._serialize_slot(self._slots[sid]) for sid in self._insertion_order
        )
        serialized_acts = tuple(self._serialize_candidate_act(act) for act in self._candidate_acts)
        state_fingerprint = "0x" + _canonical_sha256(
            {
                "instance_id": clean_instance,
                "insertion_order": list(self._insertion_order),
                "slots": list(serialized_slots),
                "candidate_acts": list(serialized_acts),
                "metadata": safe_metadata,
            }
        )
        lineage_entry = f"{clean_instance}:{state_fingerprint}"

        if self_reference is not None:
            validated_env = deserialize_self_reference_envelope(
                self_reference,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )
        elif self._last_self_reference is not None:
            prev_env = self._last_self_reference
            candidate_env = envelope_cls(
                recursion_depth=prev_env.recursion_depth + 1,
                lineage_hashes=(*prev_env.lineage_hashes, lineage_entry),
                non_predatory_verdict=prev_env.non_predatory_verdict,
            )
            validated_env = deserialize_self_reference_envelope(
                candidate_env,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )
        else:
            root_env = envelope_cls(
                recursion_depth=0,
                lineage_hashes=(lineage_entry,),
                non_predatory_verdict=outcome_cls.PASS,
            )
            validated_env = deserialize_self_reference_envelope(
                root_env,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )

        serialized_env = serialize_self_reference_envelope(
            validated_env,
            max_depth=eff_ref_depth,
        )
        snapshot_digest = self._compute_snapshot_digest(
            schema_version=WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
            instance_id=clean_instance,
            max_active_slots=self.max_active_slots,
            uncertainty_retention_threshold=self.uncertainty_retention_threshold,
            backprop_decay=self.backprop_decay,
            act_seq=self._act_seq,
            cycle_seq=self._cycle_seq,
            insertion_order=self._insertion_order,
            slots=serialized_slots,
            candidate_acts=serialized_acts,
            self_reference_serialized=serialized_env,
            metadata=safe_metadata,
        )
        self._last_self_reference = validated_env
        return WorkingMemorySnapshot(
            instance_id=clean_instance,
            snapshot_digest=snapshot_digest,
            max_active_slots=self.max_active_slots,
            uncertainty_retention_threshold=self.uncertainty_retention_threshold,
            backprop_decay=self.backprop_decay,
            act_seq=self._act_seq,
            cycle_seq=self._cycle_seq,
            insertion_order=tuple(self._insertion_order),
            slots=serialized_slots,
            candidate_acts=serialized_acts,
            self_reference=validated_env,
            metadata=safe_metadata,
            schema_version=WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
        )

    def restore_snapshot(
        self,
        snapshot: WorkingMemorySnapshot | Mapping[str, Any],
        *,
        target_instance_id: str,
        expected_lineage_prefix: Sequence[str] = (),
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Restaura snapshot cross-instância com validação fail-closed e rollback determinístico."""
        backup = self._clone()
        try:
            if not isinstance(target_instance_id, str) or not target_instance_id.strip():
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:empty"
                )
            clean_target = target_instance_id.strip()

            (
                default_max_ref_depth,
                _envelope_cls,
                _ref_err,
                default_max_state_depth,
                _cyclic_err,
                _depth_err,
                _recursion_err,
                _thaw_value,
                _outcome_cls,
            ) = _load_self_reference_primitives()

            eff_state_depth = (
                default_max_state_depth
                if max_state_depth is None and self._max_state_depth is None
                else (self._max_state_depth if max_state_depth is None else max_state_depth)
            )
            eff_ref_depth = (
                default_max_ref_depth
                if max_self_reference_depth is None and self._max_self_reference_depth is None
                else (
                    self._max_self_reference_depth
                    if max_self_reference_depth is None
                    else max_self_reference_depth
                )
            )
            if (
                isinstance(eff_state_depth, bool)
                or not isinstance(eff_state_depth, int)
                or eff_state_depth < 0
            ):
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_INVALID_MAX_STATE_DEPTH:{eff_state_depth!r}"
                )

            if isinstance(snapshot, WorkingMemorySnapshot):
                raw_schema = snapshot.schema_version
                source_instance = snapshot.instance_id
                claimed_digest = snapshot.snapshot_digest
                raw_max_active = snapshot.max_active_slots
                raw_unc_thresh = snapshot.uncertainty_retention_threshold
                raw_decay = snapshot.backprop_decay
                raw_act_seq = snapshot.act_seq
                raw_cycle_seq = snapshot.cycle_seq
                raw_order = validate_state_recursion_guard(
                    snapshot.insertion_order,
                    max_depth=eff_state_depth,
                    context="working_memory_insertion_order",
                )
                raw_slots = validate_state_recursion_guard(
                    snapshot.slots,
                    max_depth=eff_state_depth,
                    context="working_memory_slots",
                )
                raw_acts = validate_state_recursion_guard(
                    snapshot.candidate_acts,
                    max_depth=eff_state_depth,
                    context="working_memory_candidate_acts",
                )
                raw_meta = validate_state_recursion_guard(
                    snapshot.metadata,
                    max_depth=eff_state_depth,
                    context="working_memory_metadata",
                )
                validated_env = deserialize_self_reference_envelope(
                    snapshot.self_reference,
                    max_depth=eff_ref_depth,
                    max_state_depth=eff_state_depth,
                )
            elif isinstance(snapshot, Mapping):
                safe_raw = validate_state_recursion_guard(
                    snapshot,
                    max_depth=eff_state_depth,
                    context="working_memory_snapshot",
                )
                try:
                    raw_schema = str(safe_raw["schema_version"])
                    source_instance = str(safe_raw["instance_id"])
                    claimed_digest = str(safe_raw["snapshot_digest"])
                    raw_max_active = safe_raw["max_active_slots"]
                    raw_unc_thresh = safe_raw["uncertainty_retention_threshold"]
                    raw_decay = safe_raw["backprop_decay"]
                    raw_act_seq = safe_raw["act_seq"]
                    raw_cycle_seq = safe_raw["cycle_seq"]
                    raw_order = safe_raw["insertion_order"]
                    raw_slots = safe_raw["slots"]
                    raw_acts = safe_raw["candidate_acts"]
                    raw_meta = safe_raw.get("metadata", {})
                    raw_self_ref = safe_raw["self_reference"]
                except KeyError as exc:
                    raise SelfReferenceContinuityError(
                        f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:missing_key={exc}"
                    ) from exc
                validated_env = deserialize_self_reference_envelope(
                    raw_self_ref,
                    max_depth=eff_ref_depth,
                    max_state_depth=eff_state_depth,
                )
            else:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:"
                    f"esperado WorkingMemorySnapshot ou Mapping, obtido {type(snapshot).__name__}"
                )

            if raw_schema != WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION:
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_UNSUPPORTED_SCHEMA:{raw_schema!r}"
                )
            if not isinstance(source_instance, str) or not source_instance.strip():
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:source_empty"
                )
            if not isinstance(raw_meta, Mapping):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_METADATA:expected_mapping"
                )
            if not isinstance(raw_order, (list, tuple)) or not isinstance(raw_slots, (list, tuple)):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_slot_collection"
                )
            if not isinstance(raw_acts, (list, tuple)):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_acts_collection"
                )

            # Verifica prefixo de linhagem esperado (quando fornecido) e bloqueia ciclos cross-instância.
            if expected_lineage_prefix:
                prefix_tuple = tuple(str(item) for item in expected_lineage_prefix)
                if validated_env.lineage_hashes[: len(prefix_tuple)] != prefix_tuple:
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_LINEAGE_PREFIX_MISMATCH"
                    )

            if self._last_self_reference is not None:
                prior_lineage = set(self._last_self_reference.lineage_hashes)
                if (
                    validated_env.lineage_hashes
                    and validated_env.lineage_hashes[-1] in prior_lineage
                ):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                        f"target={clean_target}:reentered_lineage={validated_env.lineage_hashes[-1]}"
                    )
                if any(
                    entry.startswith(f"{clean_target}:") for entry in validated_env.lineage_hashes
                ):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                        f"instance_already_in_lineage:{clean_target}"
                    )

            serialized_env = serialize_self_reference_envelope(
                validated_env,
                max_depth=eff_ref_depth,
            )
            expected_digest = self._compute_snapshot_digest(
                schema_version=raw_schema,
                instance_id=source_instance.strip(),
                max_active_slots=int(raw_max_active),
                uncertainty_retention_threshold=float(raw_unc_thresh),
                backprop_decay=float(raw_decay),
                act_seq=int(raw_act_seq),
                cycle_seq=int(raw_cycle_seq),
                insertion_order=[str(sid) for sid in raw_order],
                slots=raw_slots,
                candidate_acts=raw_acts,
                self_reference_serialized=serialized_env,
                metadata=raw_meta,
            )
            if not isinstance(claimed_digest, str) or not hmac.compare_digest(
                claimed_digest, expected_digest
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_SNAPSHOT_DIGEST_MISMATCH"
                )

            if isinstance(raw_max_active, bool) or int(raw_max_active) < 1:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_max_active_slots"
                )
            valid_unc = _validate_unit_float(
                raw_unc_thresh,
                field_name="uncertainty_retention_threshold",
            )
            valid_decay = _validate_unit_float(
                raw_decay,
                field_name="backprop_decay",
            )

            restored_slots: dict[str, AsmSlot] = {}
            for item in raw_slots:
                if not isinstance(item, Mapping):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SLOT:expected_mapping"
                    )
                slot = self._deserialize_slot(item)
                if slot.slot_id in restored_slots:
                    raise SelfReferenceContinuityError(
                        f"FAIL_CLOSED:SELF_REFERENCE_DUPLICATE_SLOT:{slot.slot_id}"
                    )
                restored_slots[slot.slot_id] = slot

            restored_order = [str(sid) for sid in raw_order]
            if len(restored_order) != len(restored_slots) or set(restored_order) != set(
                restored_slots
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:insertion_order_mismatch"
                )

            self._validate_causal_graph(restored_slots, max_depth=eff_state_depth)

            restored_acts: list[AsmCandidateAct] = []
            for item in raw_acts:
                if not isinstance(item, Mapping):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_CANDIDATE_ACT:expected_mapping"
                    )
                restored_acts.append(self._deserialize_candidate_act(item))

            # Commit atômico no motor vivo somente após 100% das validações fail-closed.
            self.max_active_slots = int(raw_max_active)
            self.uncertainty_retention_threshold = valid_unc
            self.backprop_decay = valid_decay
            self._slots = restored_slots
            self._insertion_order = restored_order
            self._candidate_acts = restored_acts
            self._act_seq = int(raw_act_seq)
            self._cycle_seq = int(raw_cycle_seq)
            self._last_self_reference = validated_env

            return WorkingMemorySnapshot(
                instance_id=source_instance.strip(),
                snapshot_digest=expected_digest,
                max_active_slots=self.max_active_slots,
                uncertainty_retention_threshold=self.uncertainty_retention_threshold,
                backprop_decay=self.backprop_decay,
                act_seq=self._act_seq,
                cycle_seq=self._cycle_seq,
                insertion_order=tuple(self._insertion_order),
                slots=tuple(dict(item) for item in raw_slots),
                candidate_acts=tuple(dict(item) for item in raw_acts),
                self_reference=validated_env,
                metadata=dict(raw_meta),
                schema_version=raw_schema,
            )
        except Exception:
            # Rollback determinístico: restaura o estado vivo anterior sem mutação parcial.
            self.max_active_slots = backup.max_active_slots
            self.uncertainty_retention_threshold = backup.uncertainty_retention_threshold
            self.backprop_decay = backup.backprop_decay
            self._slots = backup._slots
            self._insertion_order = backup._insertion_order
            self._candidate_acts = backup._candidate_acts
            self._act_seq = backup._act_seq
            self._cycle_seq = backup._cycle_seq
            self._last_self_reference = backup._last_self_reference
            raise

    @staticmethod
    def _is_active_state(state: AsmLifecycleState) -> bool:
        return state in (
            AsmLifecycleState.ACTIVE,
            AsmLifecycleState.UNCERTAIN_RETAINED,
            AsmLifecycleState.COMPRESSED,
        )

    @staticmethod
    def _compute_provenance_hash(payload: Mapping[str, Any]) -> str:
        return "0x" + _canonical_sha256(payload)

    def _emit_candidate_act(
        self,
        *,
        transition: AsmTransitionKind,
        target_slot_ids: Sequence[str],
        resulting_slot_id: str | None,
        from_states: Sequence[AsmLifecycleState],
        to_state: AsmLifecycleState,
        reason: str,
        relevance: float,
        uncertainty: float,
        provenance_hash: str,
    ) -> AsmCandidateAct:
        if not isinstance(reason, str) or not reason.strip():
            raise AsmStateError("FAIL_CLOSED:ASM_EMPTY_REASON")
        self._act_seq += 1
        act_id = f"asm-act-{self._act_seq:06d}"
        norm_targets = tuple(str(sid) for sid in target_slot_ids)
        norm_from = tuple(from_states)
        receipt_payload = {
            "act_id": act_id,
            "transition": transition.value,
            "target_slot_ids": list(norm_targets),
            "resulting_slot_id": resulting_slot_id,
            "from_states": [st.value for st in norm_from],
            "to_state": to_state.value,
            "reason": reason.strip(),
            "relevance": round(float(relevance), 6),
            "uncertainty": round(float(uncertainty), 6),
            "provenance_hash": provenance_hash,
            "non_destructive": True,
        }
        receipt_hash = "0x" + _canonical_sha256(receipt_payload)
        act = AsmCandidateAct(
            act_id=act_id,
            transition=transition,
            target_slot_ids=norm_targets,
            resulting_slot_id=resulting_slot_id,
            from_states=norm_from,
            to_state=to_state,
            reason=reason.strip(),
            relevance=float(relevance),
            uncertainty=float(uncertainty),
            provenance_hash=provenance_hash,
            receipt_hash=receipt_hash,
            non_destructive=True,
        )
        self._candidate_acts.append(act)
        return act

    def delete(self, slot_id: str) -> None:
        """Falha fechado em qualquer tentativa de deleção destrutiva (`ASM-G1`)."""
        raise AsmStateError(f"FAIL_CLOSED:ASM_DESTRUCTIVE_DELETE_FORBIDDEN:{slot_id}")

    def admit(
        self,
        slot_id: str,
        content: str,
        *,
        relevance: float,
        uncertainty: float,
        step_index: int = 0,
        causal_parents: Sequence[str] = (),
        tainted: bool = False,
        reason: str = "admit_working_memory",
    ) -> tuple[AsmSlot, tuple[AsmCandidateAct, ...]]:
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise AsmStateError("FAIL_CLOSED:ASM_EMPTY_SLOT_ID")
        clean_id = slot_id.strip()
        existing = self._slots.get(clean_id)
        if existing is not None and existing.state == AsmLifecycleState.RETIRED:
            raise AsmStateError(f"FAIL_CLOSED:ASM_CANNOT_OVERWRITE_RETIRED_SLOT:{clean_id}")

        valid_rel = _validate_unit_float(relevance, field_name="relevance")
        valid_unc = _validate_unit_float(uncertainty, field_name="uncertainty")
        parents = tuple(str(p).strip() for p in causal_parents if str(p).strip())

        if valid_unc >= self.uncertainty_retention_threshold:
            target_state = AsmLifecycleState.UNCERTAIN_RETAINED
            transition_kind = AsmTransitionKind.RETAIN_UNCERTAIN
            effective_reason = (
                reason if reason != "admit_working_memory" else "retain_under_epistemic_uncertainty"
            )
        else:
            target_state = AsmLifecycleState.ACTIVE
            transition_kind = AsmTransitionKind.ADMIT
            effective_reason = reason

        prov_hash = self._compute_provenance_hash(
            {
                "slot_id": clean_id,
                "content": str(content),
                "relevance": round(valid_rel, 6),
                "uncertainty": round(valid_unc, 6),
                "step_index": int(step_index),
                "causal_parents": list(parents),
                "tainted": bool(tainted),
            }
        )
        slot = AsmSlot(
            slot_id=clean_id,
            content=str(content),
            relevance=valid_rel,
            uncertainty=valid_unc,
            state=target_state,
            step_index=int(step_index),
            provenance_hash=prov_hash,
            causal_parents=parents,
            source_slot_ids=(),
            retired_reason=None,
            tainted=bool(tainted),
        )
        if clean_id not in self._slots:
            self._insertion_order.append(clean_id)
        self._slots[clean_id] = slot

        emitted: list[AsmCandidateAct] = [
            self._emit_candidate_act(
                transition=transition_kind,
                target_slot_ids=(clean_id,),
                resulting_slot_id=clean_id,
                from_states=((existing.state,) if existing is not None else ()),
                to_state=target_state,
                reason=effective_reason,
                relevance=valid_rel,
                uncertainty=valid_unc,
                provenance_hash=prov_hash,
            )
        ]

        # Enforce capacity via non-destructive retirement (never delete).
        while len(self.active_slots()) > self.max_active_slots:
            candidates = [
                (idx, self._slots[sid])
                for idx, sid in enumerate(self._insertion_order)
                if sid != clean_id and self._is_active_state(self._slots[sid].state)
            ]
            if not candidates:
                break
            # Prefer retiring lower-uncertainty, lower-relevance, older slots first.
            candidates.sort(
                key=lambda item: (
                    1 if item[1].state == AsmLifecycleState.UNCERTAIN_RETAINED else 0,
                    item[1].relevance,
                    item[0],
                )
            )
            victim = candidates[0][1]
            _, retire_act = self.retire(
                victim.slot_id,
                reason="working_memory_capacity_non_destructive_retire",
            )
            emitted.append(retire_act)

        return slot, tuple(emitted)

    def backpropagate_relevance(
        self,
        target_slot_id: str,
        delta: float,
        *,
        reason: str = "relevance_backpropagation",
    ) -> tuple[AsmCandidateAct, ...]:
        if isinstance(delta, bool) or not isinstance(delta, (int, float)):
            raise AsmStateError("FAIL_CLOSED:ASM_INVALID_BACKPROP_DELTA:tipo_invalido")
        numeric_delta = float(delta)
        if not math.isfinite(numeric_delta) or numeric_delta < -1.0 or numeric_delta > 1.0:
            raise AsmStateError(
                f"FAIL_CLOSED:ASM_INVALID_BACKPROP_DELTA:fora_do_intervalo:{numeric_delta!r}"
            )
        root = self._slots.get(target_slot_id)
        if root is None:
            raise AsmStateError(f"FAIL_CLOSED:ASM_SLOT_NOT_FOUND:{target_slot_id}")

        emitted: list[AsmCandidateAct] = []
        visited: set[str] = {target_slot_id}
        frontier: list[tuple[str, float]] = [
            (parent_id, numeric_delta * self.backprop_decay) for parent_id in root.causal_parents
        ]
        while frontier:
            parent_id, propagated = frontier.pop(0)
            if parent_id in visited or abs(propagated) < 1e-6:
                continue
            visited.add(parent_id)
            parent = self._slots.get(parent_id)
            if parent is None:
                continue
            new_rel = max(0.0, min(1.0, parent.relevance + propagated))
            updated = AsmSlot(
                slot_id=parent.slot_id,
                content=parent.content,
                relevance=new_rel,
                uncertainty=parent.uncertainty,
                state=parent.state,
                step_index=parent.step_index,
                provenance_hash=parent.provenance_hash,
                causal_parents=parent.causal_parents,
                source_slot_ids=parent.source_slot_ids,
                retired_reason=parent.retired_reason,
                tainted=parent.tainted,
            )
            self._slots[parent_id] = updated
            emitted.append(
                self._emit_candidate_act(
                    transition=AsmTransitionKind.BACKPROPAGATE_RELEVANCE,
                    target_slot_ids=(target_slot_id, parent_id),
                    resulting_slot_id=parent_id,
                    from_states=(parent.state,),
                    to_state=updated.state,
                    reason=reason,
                    relevance=new_rel,
                    uncertainty=updated.uncertainty,
                    provenance_hash=updated.provenance_hash,
                )
            )
            for grand_parent in parent.causal_parents:
                if grand_parent not in visited:
                    frontier.append((grand_parent, propagated * self.backprop_decay))
        return tuple(emitted)

    def compress(
        self,
        slot_ids: Sequence[str],
        *,
        summary_slot_id: str,
        summary_content: str,
        step_index: int = 0,
        reason: str = "compress_with_provenance",
    ) -> tuple[AsmSlot, tuple[AsmCandidateAct, ...]]:
        if not isinstance(summary_slot_id, str) or not summary_slot_id.strip():
            raise AsmStateError("FAIL_CLOSED:ASM_EMPTY_SLOT_ID")
        clean_summary_id = summary_slot_id.strip()
        unique_ids: list[str] = []
        for sid in slot_ids:
            if sid not in unique_ids:
                unique_ids.append(sid)
        if len(unique_ids) < 2:
            raise AsmStateError("FAIL_CLOSED:ASM_COMPRESS_REQUIRES_AT_LEAST_TWO_SLOTS")

        sources: list[AsmSlot] = []
        for sid in unique_ids:
            slot = self._slots.get(sid)
            if slot is None:
                raise AsmStateError(f"FAIL_CLOSED:ASM_SLOT_NOT_FOUND:{sid}")
            if slot.state == AsmLifecycleState.RETIRED:
                raise AsmStateError(f"FAIL_CLOSED:ASM_CANNOT_COMPRESS_RETIRED_SLOT:{sid}")
            sources.append(slot)

        emitted: list[AsmCandidateAct] = []
        for src in sources:
            _, retire_act = self.retire(
                src.slot_id,
                reason=f"compressed_into:{clean_summary_id}",
            )
            emitted.append(retire_act)

        agg_relevance = max(src.relevance for src in sources)
        agg_uncertainty = sum(src.uncertainty for src in sources) / len(sources)
        agg_tainted = any(src.tainted for src in sources)
        prov_hash = self._compute_provenance_hash(
            {
                "summary_slot_id": clean_summary_id,
                "summary_content": str(summary_content),
                "sources": [
                    {"slot_id": src.slot_id, "provenance_hash": src.provenance_hash}
                    for src in sources
                ],
                "step_index": int(step_index),
            }
        )
        compressed = AsmSlot(
            slot_id=clean_summary_id,
            content=str(summary_content),
            relevance=agg_relevance,
            uncertainty=agg_uncertainty,
            state=AsmLifecycleState.COMPRESSED,
            step_index=int(step_index),
            provenance_hash=prov_hash,
            causal_parents=tuple(src.slot_id for src in sources),
            source_slot_ids=tuple(src.slot_id for src in sources),
            retired_reason=None,
            tainted=agg_tainted,
        )
        if clean_summary_id not in self._slots:
            self._insertion_order.append(clean_summary_id)
        self._slots[clean_summary_id] = compressed
        emitted.append(
            self._emit_candidate_act(
                transition=AsmTransitionKind.COMPRESS,
                target_slot_ids=tuple(src.slot_id for src in sources),
                resulting_slot_id=clean_summary_id,
                from_states=tuple(src.state for src in sources),
                to_state=AsmLifecycleState.COMPRESSED,
                reason=reason,
                relevance=agg_relevance,
                uncertainty=agg_uncertainty,
                provenance_hash=prov_hash,
            )
        )
        return compressed, tuple(emitted)

    def retire(
        self,
        slot_id: str,
        *,
        reason: str,
    ) -> tuple[AsmSlot, AsmCandidateAct]:
        if not isinstance(reason, str) or not reason.strip():
            raise AsmStateError("FAIL_CLOSED:ASM_EMPTY_RETIRE_REASON")
        existing = self._slots.get(slot_id)
        if existing is None:
            raise AsmStateError(f"FAIL_CLOSED:ASM_SLOT_NOT_FOUND:{slot_id}")
        if existing.state == AsmLifecycleState.RETIRED:
            raise AsmStateError(f"FAIL_CLOSED:ASM_SLOT_ALREADY_RETIRED:{slot_id}")

        retired = AsmSlot(
            slot_id=existing.slot_id,
            content=existing.content,
            relevance=existing.relevance,
            uncertainty=existing.uncertainty,
            state=AsmLifecycleState.RETIRED,
            step_index=existing.step_index,
            provenance_hash=existing.provenance_hash,
            causal_parents=existing.causal_parents,
            source_slot_ids=existing.source_slot_ids,
            retired_reason=reason.strip(),
            tainted=existing.tainted,
        )
        # Non-destructive: slot remains addressable in self._slots forever.
        self._slots[slot_id] = retired
        act = self._emit_candidate_act(
            transition=AsmTransitionKind.RETIRE,
            target_slot_ids=(slot_id,),
            resulting_slot_id=slot_id,
            from_states=(existing.state,),
            to_state=AsmLifecycleState.RETIRED,
            reason=reason.strip(),
            relevance=retired.relevance,
            uncertainty=retired.uncertainty,
            provenance_hash=retired.provenance_hash,
        )
        return retired, act

    def evaluate_cycle(
        self,
        *,
        anchor: str,
        telemetry: Mapping[str, Any],
        step_index: int,
        retrieved_memories: Sequence[Any] | None = None,
        mutate: bool = False,
        action_gate_mediator: WorkingMemoryActionGateMediatorProtocol | None = None,
    ) -> AsmEvaluationResult:
        if isinstance(telemetry, Mapping):
            validate_state_recursion_guard(
                telemetry,
                max_depth=self._max_state_depth,
                context="asm_telemetry",
            )
        if mutate and action_gate_mediator is None:
            raise AsmStateError("FAIL_CLOSED:ASM_ACTION_GATE_MEDIATOR_REQUIRED")

        preview_engine = self._clone()
        preview_engine._cycle_seq += 1
        slot_id = f"wm:{anchor}:step-{int(step_index)}:seq-{preview_engine._cycle_seq:04d}"

        cpu = float(telemetry.get("cpu_usage", 0.0)) if isinstance(telemetry, Mapping) else 0.0
        mem = float(telemetry.get("memory_usage", 0.0)) if isinstance(telemetry, Mapping) else 0.0
        lat = (
            float(telemetry.get("network_latency", 0.0)) if isinstance(telemetry, Mapping) else 0.0
        )
        if not (math.isfinite(cpu) and math.isfinite(mem) and math.isfinite(lat)):
            raise AsmStateError("FAIL_CLOSED:ASM_NON_FINITE_TELEMETRY")

        load_norm = max(0.0, min(1.0, (cpu + mem) / 200.0))
        relevance = max(0.2, min(1.0, 0.4 + 0.5 * load_norm))
        # High latency or presence of unverified retrieved memories increases epistemic uncertainty.
        lat_norm = max(0.0, min(1.0, lat / 200.0))
        mem_uncertainty_boost = 0.15 if retrieved_memories else 0.0
        uncertainty = max(0.0, min(1.0, 0.25 + 0.4 * lat_norm + mem_uncertainty_boost))

        active_before = preview_engine.active_slots()
        causal_parents = (active_before[-1].slot_id,) if active_before else ()
        content = json.dumps(
            {
                "anchor": str(anchor),
                "step_index": int(step_index),
                "cpu_usage": round(cpu, 3),
                "memory_usage": round(mem, 3),
                "network_latency": round(lat, 3),
                "retrieved_count": len(retrieved_memories) if retrieved_memories else 0,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        admitted, acts = preview_engine.admit(
            slot_id,
            content,
            relevance=relevance,
            uncertainty=uncertainty,
            step_index=int(step_index),
            causal_parents=causal_parents,
            tainted=False,
            reason="decide_working_memory_cycle",
        )

        if not mutate:
            return AsmEvaluationResult(
                admitted_slot=admitted,
                candidate_acts=acts,
                active_slot_ids=tuple(s.slot_id for s in preview_engine.active_slots()),
                retired_slot_ids=tuple(s.slot_id for s in preview_engine.retired_slots()),
                compressed_slot_ids=tuple(
                    s.slot_id
                    for s in preview_engine._slots.values()
                    if s.state == AsmLifecycleState.COMPRESSED
                ),
                non_destructive=True,
                mutated=False,
                action_gate_receipts=(),
            )

        assert action_gate_mediator is not None
        try:
            approved, raw_receipts = action_gate_mediator.authorize_working_memory_acts(
                acts,
                anchor=anchor,
                telemetry=telemetry,
                step_index=int(step_index),
            )
        except Exception:
            approved = False
            raw_receipts = ()

        normalized_receipts = tuple(dict(r) for r in raw_receipts if isinstance(r, Mapping))
        receipts_valid = (
            approved is True
            and len(normalized_receipts) == len(acts)
            and all(
                r.get("approved") is True
                and isinstance(r.get("receipt_hash"), str)
                and r["receipt_hash"].startswith("0x")
                and len(r["receipt_hash"]) >= 10
                and r["receipt_hash"].lower() != ZERO_BYTES32_HEX
                for r in normalized_receipts
            )
        )

        if not receipts_valid:
            return AsmEvaluationResult(
                admitted_slot=admitted,
                candidate_acts=acts,
                active_slot_ids=tuple(s.slot_id for s in self.active_slots()),
                retired_slot_ids=tuple(s.slot_id for s in self.retired_slots()),
                compressed_slot_ids=tuple(
                    s.slot_id
                    for s in self._slots.values()
                    if s.state == AsmLifecycleState.COMPRESSED
                ),
                non_destructive=True,
                mutated=False,
                action_gate_receipts=normalized_receipts,
            )

        self._slots = preview_engine._slots
        self._insertion_order = preview_engine._insertion_order
        self._candidate_acts = preview_engine._candidate_acts
        self._act_seq = preview_engine._act_seq
        self._cycle_seq = preview_engine._cycle_seq

        return AsmEvaluationResult(
            admitted_slot=admitted,
            candidate_acts=acts,
            active_slot_ids=tuple(s.slot_id for s in self.active_slots()),
            retired_slot_ids=tuple(s.slot_id for s in self.retired_slots()),
            compressed_slot_ids=tuple(
                s.slot_id for s in self._slots.values() if s.state == AsmLifecycleState.COMPRESSED
            ),
            non_destructive=True,
            mutated=True,
            action_gate_receipts=normalized_receipts,
        )

    def get_slot(self, slot_id: str) -> AsmSlot | None:
        return self._slots.get(slot_id)

    def active_slots(self) -> tuple[AsmSlot, ...]:
        return tuple(
            self._slots[sid]
            for sid in self._insertion_order
            if self._is_active_state(self._slots[sid].state)
        )

    def retired_slots(self) -> tuple[AsmSlot, ...]:
        return tuple(
            self._slots[sid]
            for sid in self._insertion_order
            if self._slots[sid].state == AsmLifecycleState.RETIRED
        )

    def candidate_acts(self) -> tuple[AsmCandidateAct, ...]:
        return tuple(self._candidate_acts)
