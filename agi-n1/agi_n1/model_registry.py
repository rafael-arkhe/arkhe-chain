"""ModelRegistry with immutable versions, governed alias promotion, and pinned resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

from .crypto import (
    MANIFEST_DOMAIN,
    SUPPORTED_SCHEMES,
    canonical_json_bytes,
    sha256_hex,
    utc_now_iso,
    verify_bytes,
)


@dataclass(frozen=True)
class ModelRecord:
    name: str
    version: str
    model_pubkey_hex: str
    model_hash: str
    signature_scheme: str
    registered_at: str
    registered_by: str
    quantization: str = "unspecified"
    hardware_sku: str = "unspecified"
    active_params_b: float | None = None
    max_context_tokens: int | None = None
    trust_score: float = 1.0
    trust_anchor_hash: str | None = None

    def effective_trust_score(self, days_elapsed: float = 0.0, decay_lambda: float = 0.02) -> float:
        """Compute exponentially decayed trust score for peer/model aging."""
        elapsed = max(0.0, float(days_elapsed))
        lam = max(0.0, float(decay_lambda))
        return max(0.0, min(1.0, float(self.trust_score) * math.exp(-lam * elapsed)))

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "version": self.version,
            "model_pubkey_hex": self.model_pubkey_hex,
            "model_hash": self.model_hash,
            "signature_scheme": self.signature_scheme,
            "registered_at": self.registered_at,
            "registered_by": self.registered_by,
        }
        if self.quantization != "unspecified":
            data["quantization"] = self.quantization
        if self.hardware_sku != "unspecified":
            data["hardware_sku"] = self.hardware_sku
        if self.active_params_b is not None:
            data["active_params_b"] = self.active_params_b
        if self.max_context_tokens is not None:
            data["max_context_tokens"] = self.max_context_tokens
        if self.trust_score != 1.0:
            data["trust_score"] = self.trust_score
        if self.trust_anchor_hash is not None:
            data["trust_anchor_hash"] = self.trust_anchor_hash
        return data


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
        self._four_axis: dict[tuple[str, str, str, str], ModelRecord] = {}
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
        quantization: str = "unspecified",
        hardware_sku: str = "unspecified",
        active_params_b: float | None = None,
        max_context_tokens: int | None = None,
        trust_score: float = 1.0,
        trust_anchor_hash: str | None = None,
    ) -> ModelRecord:
        """Register an immutable (name, version) and 4-axis checkpoint record."""
        if not name or not version or not model_pubkey_hex or not model_hash:
            raise ValueError("name, version, model_pubkey_hex, and model_hash are required")
        if signature_scheme not in SUPPORTED_SCHEMES:
            raise ValueError(f"Unsupported signature_scheme: {signature_scheme}")
        if not 0.0 <= float(trust_score) <= 1.0:
            raise ValueError("trust_score must be in [0.0, 1.0]")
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
            quantization=quantization,
            hardware_sku=hardware_sku,
            active_params_b=active_params_b,
            max_context_tokens=max_context_tokens,
            trust_score=float(trust_score),
            trust_anchor_hash=trust_anchor_hash,
        )
        self._versions[key] = record
        self._four_axis[(name, model_hash, quantization, hardware_sku)] = record
        return record

    def register_from_signed_manifest(
        self,
        manifest: dict[str, Any],
        *,
        signer_pubkey_hex: str,
        signature_scheme: str = "ED25519",
        registered_by: str | None = None,
    ) -> list[ModelRecord]:
        """Verify an upstream signed checkpoint manifest (e.g. Mistral) and register its models."""
        payload = manifest.get("payload")
        signature = str(manifest.get("signature", ""))
        if not isinstance(payload, dict) or not signature:
            raise PermissionError("Signed manifest requires 'payload' dict and non-empty 'signature'")
        if not verify_bytes(
            signer_pubkey_hex,
            MANIFEST_DOMAIN + canonical_json_bytes(payload),
            signature,
            signature_scheme,
        ):
            raise PermissionError("Signed checkpoint manifest signature verification failed")

        anchor_hash = sha256_hex(canonical_json_bytes(payload))
        models = payload.get("models", [])
        if not isinstance(models, list) or not models:
            raise ValueError("Signed manifest payload must contain non-empty 'models' list")

        records: list[ModelRecord] = []
        for entry in models:
            records.append(
                self.register_model(
                    name=str(entry["name"]),
                    version=str(entry["version"]),
                    model_pubkey_hex=str(entry["model_pubkey_hex"]),
                    model_hash=str(entry["model_hash"]),
                    signature_scheme=str(entry.get("signature_scheme", "ED25519")),
                    registered_by=registered_by,
                    quantization=str(entry.get("quantization", "unspecified")),
                    hardware_sku=str(entry.get("hardware_sku", "unspecified")),
                    active_params_b=entry.get("active_params_b"),
                    max_context_tokens=entry.get("max_context_tokens"),
                    trust_score=float(entry.get("trust_score", 1.0)),
                    trust_anchor_hash=anchor_hash,
                )
            )
        return records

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

    def resolve_four_axis(
        self,
        name: str,
        model_hash: str,
        quantization: str,
        hardware_sku: str,
    ) -> ModelRecord:
        """Resolve an exact 4-axis *(model_name, checkpoint_hash, quantization, hardware_sku)* pin."""
        record = self._four_axis.get((name, model_hash, quantization, hardware_sku))
        if record is None:
            raise KeyError(
                f"4-axis model pin ({name}, {model_hash[:12]}..., {quantization}, {hardware_sku}) not found"
            )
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
            rec = ModelRecord(
                name=name,
                version=version,
                model_pubkey_hex=str(rec_dict["model_pubkey_hex"]),
                model_hash=str(rec_dict["model_hash"]),
                signature_scheme=str(rec_dict.get("signature_scheme", "ED25519")),
                registered_at=str(rec_dict.get("registered_at", "")),
                registered_by=str(rec_dict.get("registered_by", "registry-governance")),
                quantization=str(rec_dict.get("quantization", "unspecified")),
                hardware_sku=str(rec_dict.get("hardware_sku", "unspecified")),
                active_params_b=rec_dict.get("active_params_b"),
                max_context_tokens=rec_dict.get("max_context_tokens"),
                trust_score=float(rec_dict.get("trust_score", 1.0)),
                trust_anchor_hash=rec_dict.get("trust_anchor_hash"),
            )
            reg._versions[(name, version)] = rec
            reg._four_axis[(name, rec.model_hash, rec.quantization, rec.hardware_sku)] = rec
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
