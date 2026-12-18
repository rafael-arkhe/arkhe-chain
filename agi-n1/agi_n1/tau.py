"""Epistemic status discipline (arkhe-tau): τ-honesty primitives, rules, and audit chain."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from .crypto import canonical_json_bytes, sha256_hex, utc_now_iso


class TauLabel(str, Enum):
    """Canonical epistemic certainty labels ordered by grounding discipline."""

    CONFIRMADO = "CONFIRMADO"
    REPORTADO = "REPORTADO"
    DERIVADO = "DERIVADO"
    HIPOTESE = "HIPOTESE"
    NAO_ENCONTRADO = "NAO_ENCONTRADO"


class TauError(ValueError):
    """Base error for τ-honesty contract violations."""


class UnlabeledClaimError(TauError):
    """Raised when a claim lacks a valid TauLabel or statement."""


class MissingSearchSourceError(TauError):
    """Raised when NAO_ENCONTRADO lacks declared search_sources."""


class UngroundedConfirmationError(TauError):
    """Raised when CONFIRMADO or DERIVADO lacks required empirical/derivation backing."""


class InvalidTransitionError(TauError):
    """Raised when attempting an illegal epistemic status transition."""


VALID_TRANSITIONS: dict[TauLabel, frozenset[TauLabel]] = {
    TauLabel.HIPOTESE: frozenset(
        {
            TauLabel.CONFIRMADO,
            TauLabel.REPORTADO,
            TauLabel.DERIVADO,
            TauLabel.NAO_ENCONTRADO,
        }
    ),
    TauLabel.REPORTADO: frozenset(
        {
            TauLabel.CONFIRMADO,
            TauLabel.DERIVADO,
            TauLabel.NAO_ENCONTRADO,
        }
    ),
    TauLabel.NAO_ENCONTRADO: frozenset(
        {
            TauLabel.HIPOTESE,
            TauLabel.REPORTADO,
            TauLabel.CONFIRMADO,
        }
    ),
    TauLabel.DERIVADO: frozenset({TauLabel.CONFIRMADO}),
    TauLabel.CONFIRMADO: frozenset(),
}


@dataclass(frozen=True)
class EvidenceRef:
    """Reference to an artifact, execution trace, or literature source."""

    kind: str  # "file" | "command_output" | "paper" | "hash" | "trace"
    locator: str
    sha256: str = ""
    excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "locator": self.locator,
            "sha256": self.sha256,
            "excerpt": self.excerpt,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceRef":
        return cls(
            kind=str(data["kind"]),
            locator=str(data["locator"]),
            sha256=str(data.get("sha256", "")),
            excerpt=str(data.get("excerpt", "")),
        )


@dataclass(frozen=True)
class Claim:
    """An epistemic claim bound to an explicit TauLabel and its backing."""

    claim_id: str
    statement: str
    label: TauLabel
    evidence: tuple[EvidenceRef, ...] = ()
    derived_from: tuple[str, ...] = ()
    search_sources: tuple[str, ...] = ()
    created_at: str = field(default_factory=utc_now_iso)
    author: str = "system"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "statement": self.statement,
            "label": self.label.value if isinstance(self.label, TauLabel) else str(self.label),
            "evidence": [ev.to_dict() for ev in self.evidence],
            "derived_from": list(self.derived_from),
            "search_sources": list(self.search_sources),
            "created_at": self.created_at,
            "author": self.author,
            "metadata": dict(self.metadata),
        }

    def content_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Claim":
        raw_label = data.get("label")
        try:
            label = raw_label if isinstance(raw_label, TauLabel) else TauLabel(str(raw_label))
        except ValueError as exc:
            raise UnlabeledClaimError(f"Invalid TauLabel: {raw_label!r}") from exc
        return cls(
            claim_id=str(data["claim_id"]),
            statement=str(data["statement"]),
            label=label,
            evidence=tuple(EvidenceRef.from_dict(item) for item in data.get("evidence", [])),
            derived_from=tuple(str(item) for item in data.get("derived_from", [])),
            search_sources=tuple(str(item) for item in data.get("search_sources", [])),
            created_at=str(data.get("created_at") or utc_now_iso()),
            author=str(data.get("author", "system")),
            metadata=dict(data.get("metadata", {})),
        )


def audit_claim(claim: Claim) -> None:
    """Fail-closed validation of τ-honesty invariants on a single Claim."""
    if not isinstance(claim.label, TauLabel):
        raise UnlabeledClaimError(f"Claim {claim.claim_id!r} must have a TauLabel")
    if not claim.claim_id.strip():
        raise UnlabeledClaimError("Claim must have a non-empty claim_id")
    if not claim.statement.strip():
        raise UnlabeledClaimError(f"Claim {claim.claim_id!r} must have a non-empty statement")

    if claim.label is TauLabel.CONFIRMADO:
        valid_ev = [ev for ev in claim.evidence if ev.locator.strip() and ev.kind.strip()]
        if not valid_ev:
            raise UngroundedConfirmationError(
                f"CONFIRMADO claim {claim.claim_id!r} requires at least one EvidenceRef with kind and locator"
            )
    elif claim.label is TauLabel.DERIVADO:
        if not claim.derived_from and not claim.evidence:
            raise UngroundedConfirmationError(
                f"DERIVADO claim {claim.claim_id!r} requires derived_from claim IDs or supporting evidence"
            )
    elif claim.label is TauLabel.REPORTADO:
        if not claim.evidence and not claim.search_sources:
            raise UngroundedConfirmationError(
                f"REPORTADO claim {claim.claim_id!r} requires external source evidence or search_sources"
            )
    elif claim.label is TauLabel.NAO_ENCONTRADO:
        sources = [s.strip() for s in claim.search_sources if s.strip()]
        if not sources:
            raise MissingSearchSourceError(
                f"NAO_ENCONTRADO claim {claim.claim_id!r} must declare the search_sources checked"
            )


@dataclass(frozen=True)
class AuditEntry:
    """Single entry in the append-only τ-honesty hash chain."""

    seq: int
    event_type: str  # "REGISTER" | "TRANSITION"
    claim_id: str
    from_label: str | None
    to_label: str
    reason: str
    claim_hash: str
    prev_entry_hash: str
    entry_hash: str
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "claim_id": self.claim_id,
            "from_label": self.from_label,
            "to_label": self.to_label,
            "reason": self.reason,
            "claim_hash": self.claim_hash,
            "prev_entry_hash": self.prev_entry_hash,
            "entry_hash": self.entry_hash,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditEntry":
        return cls(
            seq=int(data["seq"]),
            event_type=str(data["event_type"]),
            claim_id=str(data["claim_id"]),
            from_label=data.get("from_label"),
            to_label=str(data["to_label"]),
            reason=str(data["reason"]),
            claim_hash=str(data["claim_hash"]),
            prev_entry_hash=str(data["prev_entry_hash"]),
            entry_hash=str(data["entry_hash"]),
            recorded_at=str(data["recorded_at"]),
        )


def _compute_entry_hash(
    *,
    seq: int,
    event_type: str,
    claim_id: str,
    from_label: str | None,
    to_label: str,
    reason: str,
    claim_hash: str,
    prev_entry_hash: str,
    recorded_at: str,
) -> str:
    payload = {
        "seq": seq,
        "event_type": event_type,
        "claim_id": claim_id,
        "from_label": from_label,
        "to_label": to_label,
        "reason": reason,
        "claim_hash": claim_hash,
        "prev_entry_hash": prev_entry_hash,
        "recorded_at": recorded_at,
    }
    return sha256_hex(canonical_json_bytes(payload))


class AuditLog:
    """Append-only hash-chained audit trail for claim registrations and transitions."""

    GENESIS_HASH = "0" * 64

    def __init__(self, entries: list[AuditEntry] | None = None) -> None:
        self._entries: list[AuditEntry] = list(entries or [])

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def append(
        self,
        *,
        event_type: str,
        claim: Claim,
        from_label: TauLabel | None,
        to_label: TauLabel,
        reason: str,
    ) -> AuditEntry:
        seq = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        recorded_at = utc_now_iso()
        claim_hash = claim.content_hash()
        from_val = from_label.value if from_label is not None else None
        entry_hash = _compute_entry_hash(
            seq=seq,
            event_type=event_type,
            claim_id=claim.claim_id,
            from_label=from_val,
            to_label=to_label.value,
            reason=reason,
            claim_hash=claim_hash,
            prev_entry_hash=prev_hash,
            recorded_at=recorded_at,
        )
        entry = AuditEntry(
            seq=seq,
            event_type=event_type,
            claim_id=claim.claim_id,
            from_label=from_val,
            to_label=to_label.value,
            reason=reason,
            claim_hash=claim_hash,
            prev_entry_hash=prev_hash,
            entry_hash=entry_hash,
            recorded_at=recorded_at,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries):
            if entry.seq != idx:
                return False
            if entry.prev_entry_hash != expected_prev:
                return False
            recomputed = _compute_entry_hash(
                seq=entry.seq,
                event_type=entry.event_type,
                claim_id=entry.claim_id,
                from_label=entry.from_label,
                to_label=entry.to_label,
                reason=entry.reason,
                claim_hash=entry.claim_hash,
                prev_entry_hash=entry.prev_entry_hash,
                recorded_at=entry.recorded_at,
            )
            if recomputed != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True

    def to_list(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self._entries]

    @classmethod
    def from_list(cls, items: list[dict[str, Any]]) -> "AuditLog":
        log = cls([AuditEntry.from_dict(item) for item in items])
        if not log.verify_chain():
            raise TauError("AuditLog hash chain verification failed")
        return log


class ClaimRegistry:
    """In-memory registry enforcing fail-closed τ transitions and hash-chained audit logs."""

    def __init__(self) -> None:
        self._claims: dict[str, Claim] = {}
        self._audit = AuditLog()

    @property
    def audit_log(self) -> AuditLog:
        return self._audit

    def register(self, claim: Claim, *, reason: str = "initial registration") -> Claim:
        if claim.claim_id in self._claims:
            raise TauError(f"Claim {claim.claim_id!r} already registered")
        audit_claim(claim)
        for dep_id in claim.derived_from:
            if dep_id not in self._claims:
                raise UngroundedConfirmationError(
                    f"DERIVADO claim {claim.claim_id!r} references unknown claim {dep_id!r}"
                )
        self._claims[claim.claim_id] = claim
        self._audit.append(
            event_type="REGISTER",
            claim=claim,
            from_label=None,
            to_label=claim.label,
            reason=reason,
        )
        return claim

    def transition(
        self,
        claim_id: str,
        new_label: TauLabel,
        *,
        reason: str,
        evidence: tuple[EvidenceRef, ...] = (),
        derived_from: tuple[str, ...] = (),
        search_sources: tuple[str, ...] = (),
        statement: str | None = None,
    ) -> Claim:
        if claim_id not in self._claims:
            raise TauError(f"Unknown claim_id: {claim_id!r}")
        if not reason.strip():
            raise TauError("Transition requires a non-empty reason")
        current = self._claims[claim_id]
        allowed = VALID_TRANSITIONS.get(current.label, frozenset())
        if new_label not in allowed:
            raise InvalidTransitionError(
                f"Illegal transition {current.label.value} -> {new_label.value} for {claim_id!r}"
            )
        updated = replace(
            current,
            label=new_label,
            statement=statement if statement is not None else current.statement,
            evidence=current.evidence + tuple(evidence),
            derived_from=current.derived_from + tuple(derived_from),
            search_sources=current.search_sources + tuple(search_sources),
        )
        audit_claim(updated)
        self._claims[claim_id] = updated
        self._audit.append(
            event_type="TRANSITION",
            claim=updated,
            from_label=current.label,
            to_label=new_label,
            reason=reason,
        )
        return updated

    def get(self, claim_id: str) -> Claim | None:
        return self._claims.get(claim_id)

    def claims(self) -> tuple[Claim, ...]:
        return tuple(self._claims.values())

    def audit_all(self) -> None:
        for claim in self._claims.values():
            audit_claim(claim)
        if not self._audit.verify_chain():
            raise TauError("ClaimRegistry audit chain verification failed")

    def export_snapshot(self) -> dict[str, Any]:
        return {
            "schema_version": "tau.v1",
            "claims": [claim.to_dict() for claim in self._claims.values()],
            "audit_log": self._audit.to_list(),
        }

    @classmethod
    def from_snapshot(cls, snapshot: dict[str, Any]) -> "ClaimRegistry":
        reg = cls()
        reg._audit = AuditLog.from_list(list(snapshot.get("audit_log", [])))
        for item in snapshot.get("claims", []):
            claim = Claim.from_dict(item)
            audit_claim(claim)
            reg._claims[claim.claim_id] = claim
        return reg
