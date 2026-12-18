"""Human boundary contracts (arkhe-human).

Architectural invariant: every machine component inside Arkhe is verified; the
human operator at the outer boundary is the unverified point of imputation and
accountability. No subclass of HumanBoundary may define human verification hooks.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .crypto import (
    MANIFEST_DOMAIN,
    KeyPair,
    canonical_json_bytes,
    sha256_hex,
    sign_bytes,
    utc_now_iso,
    verify_bytes,
)

RISK_TIER_ORDER: dict[str, int] = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

_FORBIDDEN_VERIFICATION_METHODS = frozenset(
    {
        "verify",
        "verify_human",
        "attest_human",
        "authenticate_human",
    }
)


class HumanBoundaryError(ValueError):
    """Raised when an operator action violates consent scope or boundary rules."""


@dataclass(frozen=True)
class ConsentScope:
    """Explicit consent boundary authorized by the accountable human operator."""

    operator_id_hash: str
    granted_actions: tuple[str, ...]
    max_risk_tier: str = "MEDIUM"
    jurisdiction: str = "global"
    expires_at: str | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        if self.max_risk_tier.upper() not in RISK_TIER_ORDER:
            raise HumanBoundaryError(f"Unknown risk tier: {self.max_risk_tier!r}")
        if not self.operator_id_hash.strip():
            raise HumanBoundaryError("ConsentScope requires non-empty operator_id_hash")

    def allows(self, action_type: str, risk_tier: str, *, now_iso: str | None = None) -> bool:
        tier = risk_tier.upper()
        if tier not in RISK_TIER_ORDER:
            return False
        if RISK_TIER_ORDER[tier] > RISK_TIER_ORDER[self.max_risk_tier.upper()]:
            return False
        if "*" not in self.granted_actions and action_type not in self.granted_actions:
            return False
        if self.expires_at is not None:
            current = now_iso or utc_now_iso()
            if current > self.expires_at:
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator_id_hash": self.operator_id_hash,
            "granted_actions": list(self.granted_actions),
            "max_risk_tier": self.max_risk_tier.upper(),
            "jurisdiction": self.jurisdiction,
            "expires_at": self.expires_at,
            "notes": self.notes,
        }

    def scope_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConsentScope":
        return cls(
            operator_id_hash=str(data["operator_id_hash"]),
            granted_actions=tuple(str(a) for a in data.get("granted_actions", [])),
            max_risk_tier=str(data.get("max_risk_tier", "MEDIUM")),
            jurisdiction=str(data.get("jurisdiction", "global")),
            expires_at=data.get("expires_at"),
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class ImputationPoint:
    """Identifies the external accountable human / institutional bearer."""

    operator_id_hash: str
    jurisdiction: str
    role: str = "operator"
    mandate_id: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator_id_hash": self.operator_id_hash,
            "jurisdiction": self.jurisdiction,
            "role": self.role,
            "mandate_id": self.mandate_id,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ImputationPoint":
        return cls(
            operator_id_hash=str(data["operator_id_hash"]),
            jurisdiction=str(data["jurisdiction"]),
            role=str(data.get("role", "operator")),
            mandate_id=str(data.get("mandate_id", "")),
            created_at=str(data.get("created_at") or utc_now_iso()),
        )


@dataclass(frozen=True)
class OperatorManifest:
    """Signed commitment to a ConsentScope, ImputationPoint, and sovereign trust roots.

    The signature commits to the manifest payload under a declared keypair so
    downstream components can detect tampering; it does NOT verify the human.
    """

    imputation: ImputationPoint
    consent_scope: ConsentScope
    trust_roots: tuple[str, ...] = ()
    signature_scheme: str = "ED25519"
    pubkey_hex: str = ""
    manifest_signature: str = ""

    def payload_for_signature(self) -> dict[str, Any]:
        return {
            "imputation": self.imputation.to_dict(),
            "consent_scope": self.consent_scope.to_dict(),
            "trust_roots": list(self.trust_roots),
            "signature_scheme": self.signature_scheme,
        }

    def manifest_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.payload_for_signature()))

    def integrity_valid(self) -> bool:
        if not self.pubkey_hex or not self.manifest_signature:
            return False
        return verify_bytes(
            self.pubkey_hex,
            MANIFEST_DOMAIN + canonical_json_bytes(self.payload_for_signature()),
            self.manifest_signature,
            self.signature_scheme,
        )

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_for_signature()
        data["pubkey_hex"] = self.pubkey_hex
        data["manifest_signature"] = self.manifest_signature
        return data

    @classmethod
    def sign(
        cls,
        *,
        imputation: ImputationPoint,
        consent_scope: ConsentScope,
        keypair: KeyPair,
        trust_roots: tuple[str, ...] = (),
    ) -> "OperatorManifest":
        unsigned = cls(
            imputation=imputation,
            consent_scope=consent_scope,
            trust_roots=trust_roots,
            signature_scheme=keypair.scheme,
            pubkey_hex=keypair.public_key_hex,
            manifest_signature="",
        )
        sig = sign_bytes(
            keypair,
            MANIFEST_DOMAIN + canonical_json_bytes(unsigned.payload_for_signature()),
        )
        return cls(
            imputation=imputation,
            consent_scope=consent_scope,
            trust_roots=trust_roots,
            signature_scheme=keypair.scheme,
            pubkey_hex=keypair.public_key_hex,
            manifest_signature=sig,
        )


@dataclass(frozen=True)
class ImputationRecord:
    """Audit link attributing an executed or rejected decision back to an ImputationPoint."""

    action_id: str
    proposal_hash: str
    operator_id_hash: str
    jurisdiction: str
    consent_scope_hash: str
    rationale: str
    recorded_at: str = field(default_factory=utc_now_iso)

    def record_hash(self) -> str:
        return sha256_hex(canonical_json_bytes(self.to_dict()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "proposal_hash": self.proposal_hash,
            "operator_id_hash": self.operator_id_hash,
            "jurisdiction": self.jurisdiction,
            "consent_scope_hash": self.consent_scope_hash,
            "rationale": self.rationale,
            "recorded_at": self.recorded_at,
        }


class HumanBoundary(ABC):
    """Abstract outer boundary enforcing that machines cannot verify the human operator."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        for forbidden in _FORBIDDEN_VERIFICATION_METHODS:
            if forbidden in cls.__dict__:
                raise TypeError(
                    f"{cls.__name__} cannot define {forbidden!r}: the human boundary is non-verified by design"
                )

    @property
    @abstractmethod
    def manifest(self) -> OperatorManifest:
        """Return the operator manifest describing scope and imputation."""

    def is_verified_entity(self) -> bool:
        """Always False: Arkhe verifies everything inside the boundary, never the human outside it."""
        return False


class HumanOperatorBoundary(HumanBoundary):
    """Concrete outer accountability boundary backed by an OperatorManifest."""

    def __init__(self, manifest: OperatorManifest) -> None:
        if manifest.imputation.operator_id_hash != manifest.consent_scope.operator_id_hash:
            raise HumanBoundaryError(
                "ImputationPoint operator_id_hash must match ConsentScope operator_id_hash"
            )
        if not manifest.integrity_valid():
            raise HumanBoundaryError("OperatorManifest commitment signature is invalid")
        self._manifest = manifest
        self._records: list[ImputationRecord] = []

    @property
    def manifest(self) -> OperatorManifest:
        return self._manifest

    @property
    def imputation_records(self) -> tuple[ImputationRecord, ...]:
        return tuple(self._records)

    def check_consent(self, action_type: str, risk_tier: str, *, now_iso: str | None = None) -> bool:
        return self._manifest.consent_scope.allows(action_type, risk_tier, now_iso=now_iso)

    def attribute(
        self,
        *,
        action_id: str,
        proposal_hash: str,
        action_type: str,
        risk_tier: str,
        rationale: str,
        now_iso: str | None = None,
    ) -> ImputationRecord:
        if not self.check_consent(action_type, risk_tier, now_iso=now_iso):
            raise HumanBoundaryError(
                f"Action {action_type!r} at risk tier {risk_tier!r} exceeds operator ConsentScope"
            )
        record = ImputationRecord(
            action_id=action_id,
            proposal_hash=proposal_hash,
            operator_id_hash=self._manifest.imputation.operator_id_hash,
            jurisdiction=self._manifest.imputation.jurisdiction,
            consent_scope_hash=self._manifest.consent_scope.scope_hash(),
            rationale=rationale,
        )
        self._records.append(record)
        return record
