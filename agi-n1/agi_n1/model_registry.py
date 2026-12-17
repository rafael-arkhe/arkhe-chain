"""ModelRegistry with immutable versions, governed alias promotion, and pinned resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .crypto import SUPPORTED_SCHEMES, utc_now_iso


@dataclass(frozen=True)
class ModelRecord:
    name: str
    version: str
    model_pubkey_hex: str
    model_hash: str
    signature_scheme: str
    registered_at: str
    registered_by: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "model_pubkey_hex": self.model_pubkey_hex,
            "model_hash": self.model_hash,
            "signature_scheme": self.signature_scheme,
            "registered_at": self.registered_at,
            "registered_by": self.registered_by,
        }


@dataclass(frozen=True)
class PromotionEvent:
    name: str
    version: str
    alias: str
    approvers: list[str]
    promoted_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "alias": self.alias,
            "approvers": list(self.approvers),
            "promoted_at": self.promoted_at,
        }


@dataclass
class ModelRegistry:
    """Governance-controlled registry mapping mutable aliases to immutable model versions."""

    admins: set[str] = field(default_factory=lambda: {"admin"})
    min_quorum: int = 1

    def __post_init__(self) -> None:
        if self.min_quorum < 1:
            raise ValueError("min_quorum must be >= 1")
        self._versions: dict[tuple[str, str], ModelRecord] = {}
        self._aliases: dict[tuple[str, str], str] = {}
        self._promotion_history: list[PromotionEvent] = []

    @property
    def promotion_history(self) -> list[PromotionEvent]:
        return list(self._promotion_history)

    def register_model(
        self,
        name: str,
        version: str,
        model_pubkey_hex: str,
        model_hash: str,
        *,
        signature_scheme: str = "ED25519",
        registered_by: str | None = None,
    ) -> ModelRecord:
        """Register an immutable (name, version) model record."""
        if not name or not version or not model_pubkey_hex or not model_hash:
            raise ValueError("name, version, model_pubkey_hex, and model_hash are required")
        if signature_scheme not in SUPPORTED_SCHEMES:
            raise ValueError(f"Unsupported signature_scheme: {signature_scheme}")
        if registered_by is not None and registered_by not in self.admins:
            raise PermissionError(f"Actor {registered_by!r} is not a registry admin")
        key = (name, version)
        if key in self._versions:
            raise ValueError(f"Model version {name}@{version} is already registered and immutable")

        record = ModelRecord(
            name=name,
            version=version,
            model_pubkey_hex=model_pubkey_hex,
            model_hash=model_hash,
            signature_scheme=signature_scheme,
            registered_at=utc_now_iso(),
            registered_by=registered_by or "registry-governance",
        )
        self._versions[key] = record
        return record

    def promote(
        self,
        name: str,
        version: str,
        *,
        alias: str = "prod",
        approvers: list[str],
    ) -> PromotionEvent:
        """Move mutable *alias* (e.g. 'prod') to an existing immutable *version* with quorum."""
        if (name, version) not in self._versions:
            raise KeyError(f"Cannot promote unregistered model version {name}@{version}")

        unique_valid = sorted({a for a in approvers if a in self.admins})
        unauthorized = [a for a in approvers if a not in self.admins]
        if unauthorized:
            raise PermissionError(f"Unauthorized approver(s): {unauthorized}")
        if len(unique_valid) < self.min_quorum:
            raise PermissionError(
                f"Promotion requires quorum >= {self.min_quorum}, got {len(unique_valid)}"
            )

        self._aliases[(name, alias)] = version
        event = PromotionEvent(
            name=name,
            version=version,
            alias=alias,
            approvers=unique_valid,
            promoted_at=utc_now_iso(),
        )
        self._promotion_history.append(event)
        return event

    def resolve(self, name: str, alias: str = "prod") -> ModelRecord:
        """Resolve a mutable *alias* to its pinned immutable ModelRecord."""
        version = self._aliases.get((name, alias))
        if version is None:
            raise KeyError(f"Alias {name}:{alias} is not set")
        return self.resolve_version(name, version)

    def resolve_version(self, name: str, version: str) -> ModelRecord:
        """Resolve an exact pinned *(name, version)* pair."""
        record = self._versions.get((name, version))
        if record is None:
            raise KeyError(f"Model version {name}@{version} not found")
        return record

    def export_snapshot(self) -> dict[str, Any]:
        """Export a JSON-serializable snapshot for offline external verification."""
        return {
            "governance": {
                "admins": sorted(self.admins),
                "min_quorum": self.min_quorum,
            },
            "versions": {
                f"{name}@{version}": record.to_dict()
                for (name, version), record in sorted(self._versions.items())
            },
            "aliases": {
                f"{name}:{alias}": version
                for (name, alias), version in sorted(self._aliases.items())
            },
            "promotion_history": [event.to_dict() for event in self._promotion_history],
        }

    @classmethod
    def from_snapshot(cls, snapshot: dict[str, Any]) -> "ModelRegistry":
        """Reconstruct a ModelRegistry from a snapshot exported by export_snapshot()."""
        gov = snapshot.get("governance", {})
        admins = set(gov.get("admins", ["admin"]))
        min_quorum = int(gov.get("min_quorum", 1))
        reg = cls(admins=admins, min_quorum=min_quorum)
        for key_str, rec_dict in snapshot.get("versions", {}).items():
            name = str(rec_dict["name"])
            version = str(rec_dict["version"])
            reg._versions[(name, version)] = ModelRecord(
                name=name,
                version=version,
                model_pubkey_hex=str(rec_dict["model_pubkey_hex"]),
                model_hash=str(rec_dict["model_hash"]),
                signature_scheme=str(rec_dict.get("signature_scheme", "ED25519")),
                registered_at=str(rec_dict.get("registered_at", "")),
                registered_by=str(rec_dict.get("registered_by", "registry-governance")),
            )
        for alias_key, ver in snapshot.get("aliases", {}).items():
            if ":" in alias_key:
                name, alias = alias_key.split(":", 1)
                reg._aliases[(name, alias)] = str(ver)
        for ev in snapshot.get("promotion_history", []):
            reg._promotion_history.append(
                PromotionEvent(
                    name=str(ev["name"]),
                    version=str(ev["version"]),
                    alias=str(ev["alias"]),
                    approvers=list(ev.get("approvers", [])),
                    promoted_at=str(ev.get("promoted_at", "")),
                )
            )
        return reg
