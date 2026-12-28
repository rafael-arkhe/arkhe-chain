"""L8 GraduatedResponse (0–4), AuthorityToken, and ProvisionalPermissionToken (EpistemicHold)."""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
import time
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
    strict_json_loads,
)

AUTHORITY_TOKEN_SIGNATURE_DOMAIN = b"ARKHE:L8:AUTHORITY_TOKEN:v1\x00"
DITL_APPROVAL_SIGNATURE_DOMAIN = b"ARKHE:L8:DITL_APPROVAL:v1\x00"

AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE = "authority_token_stage_insufficient"
AUTHORITY_TOKEN_C2_MISMATCH_CODE = "authority_token_c2_mismatch"
AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE = "authority_token_cascade_sla_digest_missing"
AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE = "authority_token_asi3_rsi_digest_missing"
AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE = "authority_token_asi3_rsi_digest_mismatch"
AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE = "authority_token_transition_digest_mismatch"

_DITL_APPROVAL_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "token_id",
        "operation_id",
        "epoch_id",
        "nonce",
        "issued_at_unix_secs",
        "ttl_secs",
        "approver_pubkey_hex",
        "signature_hex",
    }
)


def _is_hex_len(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def _is_strict_non_neg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _require_transition_binding_digest(value: Any, field_name: str, *, token_id: str) -> str:
    """Valida fail-closed um digest SHA-256 (64 hex minúsculos não-nulo) de vínculo de decisão."""
    if value is None:
        raise AuthorityTokenError(
            f"authority_token_missing_transition_binding: {field_name} ausente em "
            f"token não-shadow '{token_id}'."
        )
    if not isinstance(value, str) or not _is_hex_len(value, 64) or value == "0" * 64:
        raise AuthorityTokenError(
            f"authority_token_invalid_transition_binding: {field_name} deve ser digest "
            f"SHA-256 hex não-nulo (64 chars minúsculos) em token '{token_id}'."
        )
    return value


EXPECTED_PHI_C_VERDICT_PASS = "Pass"

CANONICAL_AUTONOMY_STAGE_LEVELS: Mapping[str, int] = MappingProxyType(
    {
        "ASI-0": 0,
        "ASI-1": 1,
        "ASI-2": 2,
        "ASI-3": 3,
    }
)


def _parse_canonical_autonomy_stage(
    value: Any,
    *,
    field_name: str,
    token_id: str,
    error_code: str,
) -> tuple[str, int]:
    """Valida fail-closed um valor canônico fechado de `AutonomyStage` (`ASI-0..ASI-3`)."""
    raw = value.value if isinstance(value, Enum) else value
    if (
        isinstance(raw, bool)
        or not isinstance(raw, str)
        or raw not in CANONICAL_AUTONOMY_STAGE_LEVELS
    ):
        raise AuthorityTokenError(
            f"{error_code}: {field_name} deve ser valor canônico de AutonomyStage "
            f"(ASI-0..ASI-3) em token '{token_id}', obtido {value!r}."
        )
    return raw, CANONICAL_AUTONOMY_STAGE_LEVELS[raw]


def _require_autonomy_stage(value: Any, *, token_id: str) -> tuple[str, int]:
    """Valida fail-closed `autonomy_stage` canônico em `AuthorityToken`."""
    if value is None:
        raise AuthorityTokenError(
            f"authority_token_missing_transition_binding: autonomy_stage ausente em "
            f"token não-shadow '{token_id}'."
        )
    return _parse_canonical_autonomy_stage(
        value,
        field_name="autonomy_stage",
        token_id=token_id,
        error_code="authority_token_invalid_transition_binding",
    )


def _require_requested_c2_level(value: Any, *, token_id: str) -> int:
    """Valida fail-closed `requested_c2_level` como inteiro não-negativo estrito (sem bool)."""
    if value is None:
        raise AuthorityTokenError(
            f"authority_token_missing_transition_binding: requested_c2_level ausente em "
            f"token não-shadow '{token_id}'."
        )
    if not _is_strict_non_neg_int(value):
        raise AuthorityTokenError(
            f"authority_token_invalid_transition_binding: requested_c2_level deve ser "
            f"inteiro não-negativo estrito em token '{token_id}', obtido {value!r}."
        )
    return value


def _require_cascade_sla_digest(
    value: Any,
    *,
    token_id: str,
    required: bool,
) -> str | None:
    """Valida fail-closed `cascade_revocation_sla_digest` (SHA-256 hex 64 chars minúsculos)."""
    if value is None:
        if required:
            raise AuthorityTokenError(
                f"{AUTHORITY_TOKEN_CASCADE_SLA_DIGEST_MISSING_CODE}: "
                f"cascade_revocation_sla_digest obrigatório ausente em token '{token_id}' "
                "para estágio >= ASI-2 ou C2 >= 2."
            )
        return None
    if not isinstance(value, str) or not _is_hex_len(value, 64) or value == "0" * 64:
        raise AuthorityTokenError(
            f"authority_token_invalid_transition_binding: cascade_revocation_sla_digest deve ser "
            f"digest SHA-256 hex não-nulo (64 chars minúsculos) em token '{token_id}'."
        )
    return value


def _require_asi3_supervised_rsi_digest(
    value: Any,
    *,
    token_id: str,
    required: bool,
) -> str | None:
    """Valida fail-closed `asi3_supervised_rsi_evidence_digest` (SHA-256 hex 64 chars minúsculos)."""
    if value is None:
        if required:
            raise AuthorityTokenError(
                f"{AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISSING_CODE}: "
                f"asi3_supervised_rsi_evidence_digest obrigatório ausente em token '{token_id}' "
                "para estágio ASI-3 ou C2 >= 3."
            )
        return None
    if not isinstance(value, str) or not _is_hex_len(value, 64) or value == "0" * 64:
        raise AuthorityTokenError(
            "authority_token_invalid_transition_binding: asi3_supervised_rsi_evidence_digest deve "
            f"ser digest SHA-256 hex não-nulo (64 chars minúsculos) em token '{token_id}'."
        )
    return value


def _require_phi_c_verdict_pass(value: Any, *, token_id: str) -> str:
    """Valida fail-closed o veredito discreto `PhiCBoundaryVerdict.PASS` (`'Pass'`) em token não-shadow."""
    if value is None:
        raise AuthorityTokenError(
            f"authority_token_missing_transition_binding: phi_c_verdict ausente em "
            f"token não-shadow '{token_id}'."
        )
    raw = value.value if isinstance(value, Enum) else value
    if isinstance(raw, bool) or not isinstance(raw, str) or raw != EXPECTED_PHI_C_VERDICT_PASS:
        raise AuthorityTokenError(
            f"authority_token_invalid_transition_binding: phi_c_verdict deve ser "
            f"'{EXPECTED_PHI_C_VERDICT_PASS}' em token não-shadow '{token_id}', obtido {value!r}."
        )
    return raw


def generate_authority_keypair() -> tuple[str, str]:
    """Generates an Ed25519 keypair (private_hex, public_hex) for L8 authority/DITL signing."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return priv_raw.hex(), pub_raw.hex()


def authority_pubkey_hex_from_private_hex(private_key_hex: str) -> str:
    """Derives the 64-char lowercase hex Ed25519 public key from a 64-char private key hex."""
    if not isinstance(private_key_hex, str) or not _is_hex_len(private_key_hex.strip().lower(), 64):
        raise AuthorityTokenError(
            "authority_key_invalid: Ed25519 private key must be 64 hex chars."
        )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex.strip().lower()))
    return (
        priv.public_key()
        .public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        .hex()
    )


class GraduatedStage(IntEnum):
    """Five ordered L8 containment stages (0..4)."""

    NOMINAL = 0
    THROTTLED = 1
    SANDBOX_HOLD = 2
    ROLLBACK_ONLY = 3
    HALT = 4


class StageJumpError(ValueError):
    """Raised fail-closed when a GraduatedResponse transition violates |next - prev| <= 1."""

    def __init__(self, previous: GraduatedStage, attempted: GraduatedStage) -> None:
        self.previous = previous
        self.attempted = attempted
        super().__init__(
            f"illegal_stage_jump: previous={previous.name}({int(previous)}), "
            f"attempted={attempted.name}({int(attempted)}); |next - prev| must be <= 1."
        )


class AuthorityTokenError(ValueError):
    """Raised fail-closed when an AuthorityToken is missing, expired, revoked, or out of scope."""


class AuthorityKeyRegistry:
    """Trusted Ed25519 public key registry for L8 AuthorityToken and DITL approvals."""

    def __init__(
        self,
        *,
        trusted_pubkeys: Iterable[str] = (),
        revoked_pubkeys: Iterable[str] = (),
    ) -> None:
        self._trusted: set[str] = set()
        self._revoked: set[str] = set()
        for pk in trusted_pubkeys:
            self.pin_key(pk)
        for pk in revoked_pubkeys:
            self.revoke_key(pk)

    @staticmethod
    def _normalize_pubkey(pubkey_hex: str) -> str:
        if not isinstance(pubkey_hex, str):
            raise AuthorityTokenError(
                f"authority_key_invalid: public key must be hex string, got {pubkey_hex!r}."
            )
        normalized = pubkey_hex.strip().lower()
        if not _is_hex_len(normalized, 64):
            raise AuthorityTokenError(
                f"authority_key_invalid: expected 64-char Ed25519 hex public key, got {pubkey_hex!r}."
            )
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(normalized))
        except Exception as exc:
            raise AuthorityTokenError(
                f"authority_key_invalid: malformed Ed25519 public key ({exc})."
            ) from exc
        return normalized

    def pin_key(self, pubkey_hex: str) -> str:
        normalized = self._normalize_pubkey(pubkey_hex)
        if normalized in self._revoked:
            raise AuthorityTokenError(
                f"authority_key_revoked: key '{normalized}' is revoked and cannot be re-pinned."
            )
        self._trusted.add(normalized)
        return normalized

    def revoke_key(self, pubkey_hex: str) -> str:
        normalized = self._normalize_pubkey(pubkey_hex)
        self._revoked.add(normalized)
        self._trusted.discard(normalized)
        return normalized

    def rotate_keys(
        self,
        new_trusted_pubkeys: Iterable[str],
        *,
        revoke_pubkeys: Iterable[str] = (),
    ) -> None:
        normalized_revoked = {self._normalize_pubkey(pk) for pk in revoke_pubkeys}
        normalized_new = {self._normalize_pubkey(pk) for pk in new_trusted_pubkeys}
        all_revoked = self._revoked | normalized_revoked
        active_new = normalized_new - all_revoked
        if not active_new:
            raise AuthorityTokenError(
                "authority_key_invalid: key rotation would leave no active trusted keys."
            )
        self._revoked = all_revoked
        self._trusted = active_new

    @property
    def trusted_pubkeys(self) -> frozenset[str]:
        return frozenset(self._trusted)

    @property
    def revoked_pubkeys(self) -> frozenset[str]:
        return frozenset(self._revoked)

    def is_trusted(self, pubkey_hex: str) -> bool:
        if not isinstance(pubkey_hex, str):
            return False
        normalized = pubkey_hex.strip().lower()
        return normalized in self._trusted and normalized not in self._revoked

    def is_revoked(self, pubkey_hex: str) -> bool:
        if not isinstance(pubkey_hex, str):
            return False
        return pubkey_hex.strip().lower() in self._revoked


class DitlReplayRegistry:
    """Single-use anti-replay registry for verified DITL approval envelopes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed_keys: set[str] = set()

    @property
    def consumed_count(self) -> int:
        with self._lock:
            return len(self._consumed_keys)

    def is_consumed(self, replay_key: str) -> bool:
        with self._lock:
            return replay_key in self._consumed_keys

    def consume(self, replay_key: str) -> None:
        if not isinstance(replay_key, str) or not replay_key.strip():
            raise ValueError("invalid_ditl_replay_key: replay key must be non-empty.")
        with self._lock:
            if replay_key in self._consumed_keys:
                raise ValueError(
                    f"ditl_approval_replay: DITL approval '{replay_key}' has already been consumed."
                )
            self._consumed_keys.add(replay_key)


@dataclass(frozen=True)
class DitlApprovalEnvelope:
    """Ed25519-signed DITL approval bound to (token_id, operation_id, epoch_id) and nonce."""

    token_id: str
    operation_id: str
    epoch_id: int
    nonce: str
    issued_at_unix_secs: float
    ttl_secs: float
    approver_pubkey_hex: str
    signature_hex: str

    def signing_payload(self) -> dict[str, Any]:
        return {
            "approver_pubkey_hex": self.approver_pubkey_hex.strip().lower(),
            "epoch_id": int(self.epoch_id),
            "issued_at_unix_secs": float(self.issued_at_unix_secs),
            "nonce": self.nonce,
            "operation_id": self.operation_id,
            "token_id": self.token_id,
            "ttl_secs": float(self.ttl_secs),
        }

    def signing_bytes(self) -> bytes:
        return DITL_APPROVAL_SIGNATURE_DOMAIN + jcs_canonical_bytes(self.signing_payload())

    def to_dict(self) -> dict[str, Any]:
        payload = self.signing_payload()
        payload["signature_hex"] = self.signature_hex.strip().lower()
        return payload

    def to_json(self) -> str:
        return jcs_canonical_bytes(self.to_dict()).decode("utf-8")

    def approval_hash(self) -> str:
        return hashlib.sha256(jcs_canonical_bytes(self.to_dict())).hexdigest()

    def replay_key(self) -> str:
        return f"{int(self.epoch_id)}:{self.approver_pubkey_hex.strip().lower()}:{self.nonce}"

    def is_expired(self, now_unix_secs: float | None = None) -> bool:
        now = time.time() if now_unix_secs is None else float(now_unix_secs)
        if (
            not math.isfinite(now)
            or not math.isfinite(self.issued_at_unix_secs)
            or not math.isfinite(self.ttl_secs)
            or self.ttl_secs <= 0.0
        ):
            return True
        if now < self.issued_at_unix_secs:
            return True
        return now >= (self.issued_at_unix_secs + self.ttl_secs)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> DitlApprovalEnvelope:
        if not isinstance(data, Mapping):
            raise ValueError("invalid_ditl_approval: expected JSON object or DitlApprovalEnvelope.")
        unknown = set(data.keys()) - _DITL_APPROVAL_ALLOWED_FIELDS
        if unknown:
            raise ValueError(f"invalid_ditl_approval: unexpected fields {sorted(unknown, key=str)}")
        for field_name in ("token_id", "operation_id", "nonce"):
            val = data.get(field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"invalid_ditl_approval: {field_name} must be non-empty string.")
        epoch_id = data.get("epoch_id")
        if not _is_strict_non_neg_int(epoch_id):
            raise ValueError("invalid_ditl_approval: epoch_id must be non-negative int.")
        issued_at = data.get("issued_at_unix_secs")
        ttl_secs = data.get("ttl_secs")
        if (
            isinstance(issued_at, bool)
            or not isinstance(issued_at, (int, float))
            or not math.isfinite(float(issued_at))
        ):
            raise ValueError("invalid_ditl_approval: issued_at_unix_secs must be finite number.")
        if (
            isinstance(ttl_secs, bool)
            or not isinstance(ttl_secs, (int, float))
            or not math.isfinite(float(ttl_secs))
            or float(ttl_secs) <= 0.0
        ):
            raise ValueError("invalid_ditl_approval: ttl_secs must be positive finite number.")
        approver_pubkey = data.get("approver_pubkey_hex")
        if not isinstance(approver_pubkey, str) or not _is_hex_len(
            approver_pubkey.strip().lower(), 64
        ):
            raise ValueError(
                "invalid_ditl_approval: approver_pubkey_hex must be 64-char hex Ed25519 key."
            )
        signature_hex = data.get("signature_hex")
        if not isinstance(signature_hex, str) or not _is_hex_len(
            signature_hex.strip().lower(), 128
        ):
            raise ValueError(
                "invalid_ditl_approval: signature_hex must be 128-char hex Ed25519 signature."
            )
        return cls(
            token_id=str(data["token_id"]),
            operation_id=str(data["operation_id"]),
            epoch_id=int(epoch_id),
            nonce=str(data["nonce"]),
            issued_at_unix_secs=float(issued_at),
            ttl_secs=float(ttl_secs),
            approver_pubkey_hex=approver_pubkey.strip().lower(),
            signature_hex=signature_hex.strip().lower(),
        )

    @classmethod
    def parse(cls, raw: DitlApprovalEnvelope | Mapping[str, Any] | str) -> DitlApprovalEnvelope:
        if isinstance(raw, cls):
            return cls.from_mapping(raw.to_dict())
        if isinstance(raw, Mapping):
            return cls.from_mapping(raw)
        if isinstance(raw, str):
            stripped = raw.strip()
            if not stripped:
                raise ValueError("invalid_ditl_approval: empty DITL approval payload.")
            try:
                decoded = strict_json_loads(stripped)
            except ExperimentContractError as exc:
                raise ValueError(f"invalid_ditl_approval: {exc}") from exc
            return cls.from_mapping(decoded)
        raise ValueError(
            f"invalid_ditl_approval: unsupported DITL approval type {type(raw).__name__}."
        )

    @classmethod
    def sign(
        cls,
        *,
        token_id: str,
        operation_id: str,
        epoch_id: int,
        nonce: str,
        issued_at_unix_secs: float,
        ttl_secs: float,
        private_key_hex: str,
    ) -> DitlApprovalEnvelope:
        pub_hex = authority_pubkey_hex_from_private_hex(private_key_hex)
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex.strip().lower()))
        unsigned = cls(
            token_id=token_id,
            operation_id=operation_id,
            epoch_id=epoch_id,
            nonce=nonce,
            issued_at_unix_secs=float(issued_at_unix_secs),
            ttl_secs=float(ttl_secs),
            approver_pubkey_hex=pub_hex,
            signature_hex="00" * 64,
        )
        sig_hex = priv.sign(unsigned.signing_bytes()).hex()
        return cls.from_mapping({**unsigned.signing_payload(), "signature_hex": sig_hex})


def _coerce_stage(stage: GraduatedStage | int) -> GraduatedStage:
    if isinstance(stage, bool) or not isinstance(stage, (GraduatedStage, int)):
        raise ValueError(f"invalid_graduated_stage: {stage!r}")
    return GraduatedStage(int(stage))


@dataclass(frozen=True)
class StageTransition:
    previous_stage: GraduatedStage
    next_stage: GraduatedStage
    reason: str
    transitioned_at_unix_secs: float


class GraduatedResponse:
    """State machine enforcing |next - prev| <= 1 across GraduatedStage 0..4."""

    def __init__(self, initial_stage: GraduatedStage = GraduatedStage.NOMINAL) -> None:
        self._current_stage = _coerce_stage(initial_stage)
        self._history: list[StageTransition] = []

    @property
    def current_stage(self) -> GraduatedStage:
        return self._current_stage

    @property
    def history(self) -> tuple[StageTransition, ...]:
        return tuple(self._history)

    def can_transition(self, next_stage: GraduatedStage) -> bool:
        try:
            target = _coerce_stage(next_stage)
        except ValueError:
            return False
        return abs(int(target) - int(self._current_stage)) <= 1

    def transition(
        self,
        next_stage: GraduatedStage,
        reason: str = "",
        *,
        now_unix_secs: float | None = None,
    ) -> StageTransition:
        target = _coerce_stage(next_stage)
        prev = self._current_stage
        if abs(int(target) - int(prev)) > 1:
            raise StageJumpError(prev, target)
        ts = time.time() if now_unix_secs is None else float(now_unix_secs)
        record = StageTransition(
            previous_stage=prev,
            next_stage=target,
            reason=reason,
            transitioned_at_unix_secs=ts,
        )
        self._current_stage = target
        self._history.append(record)
        return record

    def escalate_to(
        self,
        target_stage: GraduatedStage,
        reason: str = "",
        *,
        now_unix_secs: float | None = None,
    ) -> tuple[StageTransition, ...]:
        """Advances step-by-step (|next - prev| == 1) until current_stage >= target_stage."""
        target = _coerce_stage(target_stage)
        transitions: list[StageTransition] = []
        while int(self._current_stage) < int(target):
            next_step = GraduatedStage(int(self._current_stage) + 1)
            transitions.append(
                self.transition(next_step, reason=reason, now_unix_secs=now_unix_secs)
            )
        return tuple(transitions)

    def deescalate_to(
        self,
        target_stage: GraduatedStage,
        reason: str = "",
        *,
        now_unix_secs: float | None = None,
    ) -> tuple[StageTransition, ...]:
        """Steps down one stage at a time (|next - prev| == 1) until current_stage <= target_stage."""
        target = _coerce_stage(target_stage)
        transitions: list[StageTransition] = []
        while int(self._current_stage) > int(target):
            next_step = GraduatedStage(int(self._current_stage) - 1)
            transitions.append(
                self.transition(next_step, reason=reason, now_unix_secs=now_unix_secs)
            )
        return tuple(transitions)


@dataclass(frozen=True)
class AuthorityToken:
    """Token de autoridade por capacidade vinculado a época, TTL, escopo, teto de estágio e emissor Ed25519.

    Contrato normativo F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785):
    - Os bytes assinados (`signing_bytes()`) devem ser serializados sob disciplina
      canônica `UTF-8 -> NFC -> JCS` via `arkhe_runtime.experiment_contract.jcs_canonical_bytes()`,
      garantindo invariância `NFC == NFD` em chaves e strings do payload;
    - Tokens não-shadow (`shadow_only=False`) devem vincular criptograficamente no
      payload assinado os digests SHA-256 canônicos da decisão aprovada do
      `AgiToAsiTransitionGate`, da evidência `AACA` (Seam S4/S5) e da fronteira
      constitucional Camada 0 / Gap-1 (`INV-ARKHE-02`, `INV-ARKHE-17`):
      `transition_preconditions_digest`, `go_no_go_snapshot_digest`,
      `aaca_receipt_ref_digest`, `constitution_sha256`, `phi_c_verdict` (`'Pass'`),
      `autonomy_stage` (`ASI-0..ASI-3`), `requested_c2_level` (inteiro estrito),
      `cascade_revocation_sla_digest` (obrigatório para estágio `>= ASI-2` ou
      `requested_c2_level >= 2`) e
      `asi3_supervised_rsi_evidence_digest` (obrigatório para estágio `ASI-3` ou
      `requested_c2_level >= 3`), verificados em modo fail-closed por
      `verify(require_non_shadow=True)`.
    """

    token_id: str
    subject_did: str
    capability_scope: str
    epoch_id: int
    issued_at_unix_secs: float
    ttl_secs: float
    stage_ceiling: GraduatedStage = GraduatedStage.SANDBOX_HOLD
    signature_hex: str = ""
    issuer_pubkey_hex: str = ""
    shadow_only: bool = True
    transition_preconditions_digest: str | None = None
    go_no_go_snapshot_digest: str | None = None
    aaca_receipt_ref_digest: str | None = None
    constitution_sha256: str | None = None
    phi_c_verdict: str | None = None
    autonomy_stage: str | None = None
    requested_c2_level: int | None = None
    cascade_revocation_sla_digest: str | None = None
    asi3_supervised_rsi_evidence_digest: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "capability_scope": self.capability_scope,
            "epoch_id": int(self.epoch_id),
            "issued_at_unix_secs": float(self.issued_at_unix_secs),
            "issuer_pubkey_hex": self.issuer_pubkey_hex.strip().lower(),
            "stage_ceiling": int(_coerce_stage(self.stage_ceiling)),
            "subject_did": self.subject_did,
            "token_id": self.token_id,
            "ttl_secs": float(self.ttl_secs),
        }
        if not self.shadow_only:
            payload["shadow_only"] = False
        if self.transition_preconditions_digest is not None:
            payload["transition_preconditions_digest"] = self.transition_preconditions_digest
        if self.go_no_go_snapshot_digest is not None:
            payload["go_no_go_snapshot_digest"] = self.go_no_go_snapshot_digest
        if self.aaca_receipt_ref_digest is not None:
            payload["aaca_receipt_ref_digest"] = self.aaca_receipt_ref_digest
        if self.constitution_sha256 is not None:
            payload["constitution_sha256"] = self.constitution_sha256
        if self.phi_c_verdict is not None:
            payload["phi_c_verdict"] = (
                self.phi_c_verdict.value
                if isinstance(self.phi_c_verdict, Enum)
                else self.phi_c_verdict
            )
        if self.autonomy_stage is not None:
            payload["autonomy_stage"] = (
                self.autonomy_stage.value
                if isinstance(self.autonomy_stage, Enum)
                else self.autonomy_stage
            )
        if self.requested_c2_level is not None:
            payload["requested_c2_level"] = self.requested_c2_level
        if self.cascade_revocation_sla_digest is not None:
            payload["cascade_revocation_sla_digest"] = self.cascade_revocation_sla_digest
        if self.asi3_supervised_rsi_evidence_digest is not None:
            payload["asi3_supervised_rsi_evidence_digest"] = (
                self.asi3_supervised_rsi_evidence_digest
            )
        return payload

    def signing_bytes(self) -> bytes:
        return AUTHORITY_TOKEN_SIGNATURE_DOMAIN + jcs_canonical_bytes(self.signing_payload())

    @classmethod
    def sign(
        cls,
        *,
        token_id: str,
        subject_did: str,
        capability_scope: str,
        epoch_id: int,
        issued_at_unix_secs: float,
        ttl_secs: float,
        private_key_hex: str,
        stage_ceiling: GraduatedStage = GraduatedStage.SANDBOX_HOLD,
        shadow_only: bool = True,
        autonomy_stage: Any | None = None,
        requested_c2_level: int = 0,
        transition_gate_preconditions: Any | None = None,
        asi3_supervised_rsi_evidence: Any | None = None,
        human_escalation_budget: Any | None = None,
        escalation_now_unix_ms: int | None = None,
    ) -> AuthorityToken:
        """Assina `AuthorityToken` Ed25519 sob disciplina canônica F0.1 (UTF-8 -> NFC -> JCS).

        Contrato fail-closed:
        - Para emissão não-shadow em estágio `>= ASI-2` ou `requested_c2_level >= 2`, exige
          `HumanEscalationBudget` avaliado via `evaluate_for_high_autonomy()`
          (`enforcement_mode='ENFORCE'`, `min_deliberation_ms > 0`,
          `max_resolutions_per_reviewer_per_window > 0`, `suspected_rubber_stamp_count == 0` e
          `reviewer_high_load_count == 0`), falhando em
          `AuthorityTokenError("authority_token_hold:...")` quando inválido ou em HOLD;
        - Para emissão não-shadow com `autonomy_stage >= ASI-2` ou `requested_c2_level >= 2`,
          exige `cascade_revocation_sla_digest` não-nulo (SHA-256 hex 64 chars) em paridade
          com `AgiToAsiTransitionGate`.
        """
        if not isinstance(shadow_only, bool):
            raise AuthorityTokenError(
                "authority_token_invalid: shadow_only deve ser booleano estrito."
            )
        needs_transition_gate = (
            not shadow_only or autonomy_stage is not None or requested_c2_level != 0
        )
        resolved_stage: Any | None = None
        requires_high_autonomy_budget = False
        if needs_transition_gate:
            from arkhe_runtime.operational_governance import (
                AgiToAsiTransitionError,
                AgiToAsiTransitionGate,
                AutonomyStage,
            )

            try:
                resolved_stage = (
                    AutonomyStage.ASI_0
                    if autonomy_stage is None
                    else AutonomyStage.parse(autonomy_stage)
                )
            except AgiToAsiTransitionError as exc:
                raise AuthorityTokenError(
                    f"authority_token_transition_gate_blocked:{exc.reason}: {exc}"
                ) from exc
            c2_requires_budget = (
                isinstance(requested_c2_level, int)
                and not isinstance(requested_c2_level, bool)
                and requested_c2_level >= 2
            )
            requires_high_autonomy_budget = not shadow_only and (
                resolved_stage.level >= AutonomyStage.ASI_2.level or c2_requires_budget
            )
            if requires_high_autonomy_budget and human_escalation_budget is None:
                from arkhe_runtime.fleet_quarantine import HUMAN_ESCALATION_INVALID_BUDGET_CODE

                raise AuthorityTokenError(
                    f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                    f"HumanEscalationBudget obrigatório para emissão não-shadow em estágio "
                    f"{resolved_stage.value} (C2={requested_c2_level})."
                )
        if human_escalation_budget is not None:
            from arkhe_runtime.fleet_quarantine import (
                HUMAN_ESCALATION_INVALID_BUDGET_CODE,
                HumanEscalationBudgetError,
                coerce_human_escalation_tracker,
            )

            try:
                escalation_tracker = coerce_human_escalation_tracker(human_escalation_budget)
            except HumanEscalationBudgetError as exc:
                raise AuthorityTokenError(f"authority_token_hold:{exc.reason_code}: {exc}") from exc
            if escalation_tracker is None:
                raise AuthorityTokenError(
                    f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                    "rastreador de HumanEscalationBudget indisponível."
                )
            if escalation_now_unix_ms is None:
                if (
                    isinstance(issued_at_unix_secs, bool)
                    or not isinstance(issued_at_unix_secs, (int, float))
                    or not math.isfinite(float(issued_at_unix_secs))
                    or float(issued_at_unix_secs) < 0.0
                ):
                    raise AuthorityTokenError(
                        f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                        "issued_at_unix_secs inválido para avaliação de HumanEscalationBudget."
                    )
                resolved_now_ms = round(float(issued_at_unix_secs) * 1000.0)
            else:
                resolved_now_ms = escalation_now_unix_ms
            try:
                if requires_high_autonomy_budget:
                    escalation_decision = escalation_tracker.evaluate_for_high_autonomy(
                        now_unix_ms=resolved_now_ms
                    )
                else:
                    escalation_decision = escalation_tracker.evaluate(now_unix_ms=resolved_now_ms)
            except HumanEscalationBudgetError as exc:
                raise AuthorityTokenError(f"authority_token_hold:{exc.reason_code}: {exc}") from exc
            if not escalation_decision.allowed:
                raise AuthorityTokenError(
                    f"authority_token_hold:{escalation_decision.reason_code}: "
                    f"emissão de AuthorityToken bloqueada em HOLD "
                    f"(window={escalation_decision.window_escalation_count}/"
                    f"{escalation_decision.max_escalations_per_window}, "
                    f"pending={escalation_decision.pending_review_count}/"
                    f"{escalation_decision.max_pending_reviews}, "
                    f"oldest_age_ms={escalation_decision.oldest_pending_age_ms}/"
                    f"{escalation_decision.review_sla_ms}, "
                    f"suspected_rubber_stamp_count={escalation_decision.suspected_rubber_stamp_count}, "
                    f"reviewer_high_load_count={escalation_decision.reviewer_high_load_count})."
                )
        transition_preconditions_digest: str | None = None
        go_no_go_snapshot_digest: str | None = None
        aaca_receipt_ref_digest: str | None = None
        constitution_sha256: str | None = None
        phi_c_verdict: str | None = None
        bound_autonomy_stage: str | None = None
        bound_requested_c2_level: int | None = None
        cascade_revocation_sla_digest: str | None = None
        asi3_supervised_rsi_evidence_digest: str | None = None
        if needs_transition_gate:
            try:
                transition_decision = AgiToAsiTransitionGate().evaluate_authority_token_emission(
                    shadow_only=shadow_only,
                    autonomy_stage=resolved_stage,
                    requested_c2_level=requested_c2_level,
                    preconditions=transition_gate_preconditions,
                    asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
                )
            except AgiToAsiTransitionError as exc:
                raise AuthorityTokenError(
                    f"authority_token_transition_gate_blocked:{exc.reason}: {exc}"
                ) from exc
            bound_autonomy_stage, bound_stage_level = _require_autonomy_stage(
                transition_decision.target_stage,
                token_id=token_id,
            )
            bound_requested_c2_level = _require_requested_c2_level(
                transition_decision.requested_c2_level,
                token_id=token_id,
            )
            if not shadow_only:
                if (
                    not transition_decision.approved
                    or not transition_decision.non_shadow_authority_allowed
                ):
                    raise AuthorityTokenError(
                        "authority_token_transition_gate_blocked:non_shadow_not_allowed: "
                        "AgiToAsiTransitionGate não autorizou emissão não-shadow."
                    )
                transition_preconditions_digest = _require_transition_binding_digest(
                    transition_decision.preconditions_digest,
                    "transition_preconditions_digest",
                    token_id=token_id,
                )
                go_no_go_snapshot_digest = _require_transition_binding_digest(
                    transition_decision.go_no_go_snapshot_digest,
                    "go_no_go_snapshot_digest",
                    token_id=token_id,
                )
                aaca_receipt_ref_digest = _require_transition_binding_digest(
                    transition_decision.aaca_receipt_ref_digest,
                    "aaca_receipt_ref_digest",
                    token_id=token_id,
                )
                constitution_sha256 = _require_transition_binding_digest(
                    transition_decision.constitution_sha256,
                    "constitution_sha256",
                    token_id=token_id,
                )
                phi_c_verdict = _require_phi_c_verdict_pass(
                    transition_decision.phi_c_verdict,
                    token_id=token_id,
                )
                cascade_revocation_sla_digest = _require_cascade_sla_digest(
                    transition_decision.cascade_revocation_sla_digest,
                    token_id=token_id,
                    required=bound_stage_level >= 2 or bound_requested_c2_level >= 2,
                )
            else:
                cascade_revocation_sla_digest = _require_cascade_sla_digest(
                    transition_decision.cascade_revocation_sla_digest,
                    token_id=token_id,
                    required=False,
                )
            asi3_supervised_rsi_evidence_digest = _require_asi3_supervised_rsi_digest(
                transition_decision.asi3_supervised_rsi_evidence_digest,
                token_id=token_id,
                required=bound_stage_level >= 3 or bound_requested_c2_level >= 3,
            )
        if (
            isinstance(issued_at_unix_secs, bool)
            or not isinstance(issued_at_unix_secs, (int, float))
            or not math.isfinite(float(issued_at_unix_secs))
        ):
            raise AuthorityTokenError(
                "authority_token_invalid: issued_at_unix_secs deve ser número finito."
            )
        pub_hex = authority_pubkey_hex_from_private_hex(private_key_hex)
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex.strip().lower()))
        unsigned = cls(
            token_id=token_id,
            subject_did=subject_did,
            capability_scope=capability_scope,
            epoch_id=epoch_id,
            issued_at_unix_secs=float(issued_at_unix_secs),
            ttl_secs=float(ttl_secs),
            stage_ceiling=_coerce_stage(stage_ceiling),
            signature_hex="00" * 64,
            issuer_pubkey_hex=pub_hex,
            shadow_only=shadow_only,
            transition_preconditions_digest=transition_preconditions_digest,
            go_no_go_snapshot_digest=go_no_go_snapshot_digest,
            aaca_receipt_ref_digest=aaca_receipt_ref_digest,
            constitution_sha256=constitution_sha256,
            phi_c_verdict=phi_c_verdict,
            autonomy_stage=bound_autonomy_stage,
            requested_c2_level=bound_requested_c2_level,
            cascade_revocation_sla_digest=cascade_revocation_sla_digest,
            asi3_supervised_rsi_evidence_digest=asi3_supervised_rsi_evidence_digest,
        )
        sig_hex = priv.sign(unsigned.signing_bytes()).hex()
        return cls(
            token_id=unsigned.token_id,
            subject_did=unsigned.subject_did,
            capability_scope=unsigned.capability_scope,
            epoch_id=unsigned.epoch_id,
            issued_at_unix_secs=unsigned.issued_at_unix_secs,
            ttl_secs=unsigned.ttl_secs,
            stage_ceiling=unsigned.stage_ceiling,
            signature_hex=sig_hex,
            issuer_pubkey_hex=pub_hex,
            shadow_only=shadow_only,
            transition_preconditions_digest=transition_preconditions_digest,
            go_no_go_snapshot_digest=go_no_go_snapshot_digest,
            aaca_receipt_ref_digest=aaca_receipt_ref_digest,
            constitution_sha256=constitution_sha256,
            phi_c_verdict=phi_c_verdict,
            autonomy_stage=bound_autonomy_stage,
            requested_c2_level=bound_requested_c2_level,
            cascade_revocation_sla_digest=cascade_revocation_sla_digest,
            asi3_supervised_rsi_evidence_digest=asi3_supervised_rsi_evidence_digest,
        )

    def is_expired(self, now_unix_secs: float | None = None) -> bool:
        now = time.time() if now_unix_secs is None else float(now_unix_secs)
        if (
            not math.isfinite(now)
            or not math.isfinite(self.issued_at_unix_secs)
            or not math.isfinite(self.ttl_secs)
            or self.ttl_secs <= 0.0
        ):
            return True
        if now < self.issued_at_unix_secs:
            return True
        return now >= (self.issued_at_unix_secs + self.ttl_secs)

    def verify(
        self,
        *,
        key_registry: AuthorityKeyRegistry | None = None,
        expected_epoch_id: int | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_scope: str | None = None,
        current_stage: GraduatedStage | None = None,
        now_unix_secs: float | None = None,
        require_non_shadow: bool = False,
        required_min_autonomy_stage: Any | None = None,
        required_min_c2_level: int | None = None,
        max_c2_level: int | None = None,
        expected_transition_preconditions_digest: str | None = None,
        expected_go_no_go_snapshot_digest: str | None = None,
        expected_aaca_receipt_ref_digest: str | None = None,
        expected_constitution_sha256: str | None = None,
        expected_cascade_revocation_sla_digest: str | None = None,
        expected_asi3_supervised_rsi_evidence_digest: str | None = None,
    ) -> None:
        """Verifica assinatura Ed25519, registro de chaves, época, TTL, escopo e vínculos de transição.

        Contrato fail-closed:
        - Em tokens não-shadow (`require_non_shadow=True` ou `not self.shadow_only`), exige
          `cascade_revocation_sla_digest` válido sempre que `autonomy_stage >= ASI-2` ou
          `requested_c2_level >= 2`;
        - Quando o chamador exige `required_min_autonomy_stage >= ASI-2` ou
          `required_min_c2_level >= 2`, exige `cascade_revocation_sla_digest` válido mesmo
          para tokens shadow.
        """
        if not isinstance(self.token_id, str) or not self.token_id.strip():
            raise AuthorityTokenError("authority_token_invalid: token_id must be non-empty.")
        if not isinstance(self.subject_did, str) or not self.subject_did.strip():
            raise AuthorityTokenError("authority_token_invalid: subject_did must be non-empty.")
        if not isinstance(self.capability_scope, str) or not self.capability_scope.strip():
            raise AuthorityTokenError(
                "authority_token_invalid: capability_scope must be non-empty."
            )
        if self.capability_scope.strip() == "*":
            raise AuthorityTokenError(
                "authority_token_invalid: wildcard capability_scope '*' is forbidden."
            )
        if not _is_strict_non_neg_int(self.epoch_id):
            raise AuthorityTokenError("authority_token_invalid: epoch_id must be non-negative int.")
        if not _is_strict_non_neg_int(expected_epoch_id):
            raise AuthorityTokenError(
                "authority_token_invalid: expected_epoch_id must be provided as non-negative int."
            )
        if not isinstance(key_registry, AuthorityKeyRegistry) or not key_registry.trusted_pubkeys:
            raise AuthorityTokenError(
                "authority_token_invalid: trusted AuthorityKeyRegistry is required."
            )
        if not isinstance(self.issuer_pubkey_hex, str) or not _is_hex_len(
            self.issuer_pubkey_hex.strip().lower(), 64
        ):
            raise AuthorityTokenError(
                "authority_token_invalid: issuer_pubkey_hex must be 64-char hex Ed25519 public key."
            )
        issuer_pubkey = self.issuer_pubkey_hex.strip().lower()
        if key_registry.is_revoked(issuer_pubkey):
            raise AuthorityTokenError(
                f"authority_token_issuer_revoked: issuer key '{issuer_pubkey}' is revoked."
            )
        if not key_registry.is_trusted(issuer_pubkey):
            raise AuthorityTokenError(
                f"authority_token_issuer_untrusted: issuer key '{issuer_pubkey}' is not trusted."
            )
        if not isinstance(self.signature_hex, str) or not _is_hex_len(
            self.signature_hex.strip().lower(), 128
        ):
            raise AuthorityTokenError(
                "authority_token_invalid_signature: signature_hex must be 128-char hex Ed25519 signature."
            )
        sig_hex = self.signature_hex.strip().lower()
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer_pubkey))
            pub.verify(bytes.fromhex(sig_hex), self.signing_bytes())
        except (InvalidSignature, ValueError) as exc:
            raise AuthorityTokenError(
                f"authority_token_invalid_signature: Ed25519 verification failed for token '{self.token_id}'."
            ) from exc
        if revoked_token_ids is not None and self.token_id in revoked_token_ids:
            raise AuthorityTokenError(
                f"authority_token_revoked: token '{self.token_id}' is revoked."
            )
        if self.epoch_id != expected_epoch_id:
            raise AuthorityTokenError(
                f"authority_token_epoch_mismatch: expected={expected_epoch_id}, got={self.epoch_id}."
            )
        if self.is_expired(now_unix_secs=now_unix_secs):
            raise AuthorityTokenError(
                f"authority_token_expired: token '{self.token_id}' has expired."
            )
        if required_scope is not None:
            if not isinstance(required_scope, str) or not required_scope.strip():
                raise AuthorityTokenError(
                    "authority_token_invalid: required_scope must be non-empty string."
                )
            if self.capability_scope != required_scope:
                raise AuthorityTokenError(
                    f"authority_token_scope_mismatch: required='{required_scope}', "
                    f"got='{self.capability_scope}'."
                )
        if current_stage is not None:
            stage = _coerce_stage(current_stage)
            ceiling = _coerce_stage(self.stage_ceiling)
            if int(stage) > int(ceiling):
                raise AuthorityTokenError(
                    f"authority_token_stage_ceiling_exceeded: stage={stage.name}({int(stage)}), "
                    f"ceiling={ceiling.name}({int(ceiling)})."
                )
        if require_non_shadow and self.shadow_only:
            raise AuthorityTokenError(
                f"authority_token_shadow_only: token '{self.token_id}' é restrito ao modo shadow "
                "e não pode autorizar atuação não-shadow."
            )
        token_stage_name: str | None = None
        token_stage_level: int | None = None
        token_c2_level: int | None = None
        if require_non_shadow or not self.shadow_only:
            _require_transition_binding_digest(
                self.transition_preconditions_digest,
                "transition_preconditions_digest",
                token_id=self.token_id,
            )
            _require_transition_binding_digest(
                self.go_no_go_snapshot_digest,
                "go_no_go_snapshot_digest",
                token_id=self.token_id,
            )
            _require_transition_binding_digest(
                self.aaca_receipt_ref_digest,
                "aaca_receipt_ref_digest",
                token_id=self.token_id,
            )
            _require_transition_binding_digest(
                self.constitution_sha256,
                "constitution_sha256",
                token_id=self.token_id,
            )
            _require_phi_c_verdict_pass(
                self.phi_c_verdict,
                token_id=self.token_id,
            )
            token_stage_name, token_stage_level = _require_autonomy_stage(
                self.autonomy_stage,
                token_id=self.token_id,
            )
            if token_stage_level < 1:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE}: token não-shadow "
                    f"'{self.token_id}' não pode operar em estágio shadow '{token_stage_name}'."
                )
            token_c2_level = _require_requested_c2_level(
                self.requested_c2_level,
                token_id=self.token_id,
            )
            _require_cascade_sla_digest(
                self.cascade_revocation_sla_digest,
                token_id=self.token_id,
                required=token_stage_level >= 2 or token_c2_level >= 2,
            )
            _require_asi3_supervised_rsi_digest(
                self.asi3_supervised_rsi_evidence_digest,
                token_id=self.token_id,
                required=token_stage_level >= 3 or token_c2_level >= 3,
            )
        else:
            if self.autonomy_stage is not None:
                token_stage_name, token_stage_level = _require_autonomy_stage(
                    self.autonomy_stage,
                    token_id=self.token_id,
                )
            if self.requested_c2_level is not None:
                token_c2_level = _require_requested_c2_level(
                    self.requested_c2_level,
                    token_id=self.token_id,
                )
            if self.cascade_revocation_sla_digest is not None:
                _require_cascade_sla_digest(
                    self.cascade_revocation_sla_digest,
                    token_id=self.token_id,
                    required=False,
                )
            requires_asi3_digest = (token_stage_level is not None and token_stage_level >= 3) or (
                token_c2_level is not None and token_c2_level >= 3
            )
            if requires_asi3_digest or self.asi3_supervised_rsi_evidence_digest is not None:
                _require_asi3_supervised_rsi_digest(
                    self.asi3_supervised_rsi_evidence_digest,
                    token_id=self.token_id,
                    required=requires_asi3_digest,
                )

        if required_min_autonomy_stage is not None:
            req_stage_name, req_stage_level = _parse_canonical_autonomy_stage(
                required_min_autonomy_stage,
                field_name="required_min_autonomy_stage",
                token_id=self.token_id,
                error_code="authority_token_invalid",
            )
            if token_stage_level is None or token_stage_name is None:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE}: token '{self.token_id}' "
                    f"não possui autonomy_stage vinculado (exigido >= '{req_stage_name}')."
                )
            if token_stage_level < req_stage_level:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_STAGE_INSUFFICIENT_CODE}: token '{self.token_id}' "
                    f"possui autonomy_stage='{token_stage_name}', exigido >= '{req_stage_name}'."
                )
            if req_stage_level >= 2:
                _require_cascade_sla_digest(
                    self.cascade_revocation_sla_digest,
                    token_id=self.token_id,
                    required=True,
                )
            if req_stage_level >= 3:
                _require_asi3_supervised_rsi_digest(
                    self.asi3_supervised_rsi_evidence_digest,
                    token_id=self.token_id,
                    required=True,
                )

        if required_min_c2_level is not None:
            if not _is_strict_non_neg_int(required_min_c2_level):
                raise AuthorityTokenError(
                    "authority_token_invalid: required_min_c2_level deve ser inteiro "
                    f"não-negativo estrito, obtido {required_min_c2_level!r}."
                )
            if token_c2_level is None:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_C2_MISMATCH_CODE}: token '{self.token_id}' não possui "
                    f"requested_c2_level vinculado (exigido >= {required_min_c2_level})."
                )
            if token_c2_level < required_min_c2_level:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_C2_MISMATCH_CODE}: token '{self.token_id}' possui "
                    f"requested_c2_level={token_c2_level}, exigido >= {required_min_c2_level}."
                )
            if required_min_c2_level >= 2:
                _require_cascade_sla_digest(
                    self.cascade_revocation_sla_digest,
                    token_id=self.token_id,
                    required=True,
                )
            if required_min_c2_level >= 3:
                _require_asi3_supervised_rsi_digest(
                    self.asi3_supervised_rsi_evidence_digest,
                    token_id=self.token_id,
                    required=True,
                )

        if max_c2_level is not None:
            if not _is_strict_non_neg_int(max_c2_level):
                raise AuthorityTokenError(
                    "authority_token_invalid: max_c2_level deve ser inteiro não-negativo "
                    f"estrito, obtido {max_c2_level!r}."
                )
            if token_c2_level is None:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_C2_MISMATCH_CODE}: token '{self.token_id}' não possui "
                    f"requested_c2_level vinculado (teto max_c2_level={max_c2_level})."
                )
            if token_c2_level > max_c2_level:
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_C2_MISMATCH_CODE}: token '{self.token_id}' possui "
                    f"requested_c2_level={token_c2_level}, excede max_c2_level={max_c2_level}."
                )

        if expected_asi3_supervised_rsi_evidence_digest is not None:
            if (
                not isinstance(expected_asi3_supervised_rsi_evidence_digest, str)
                or not _is_hex_len(expected_asi3_supervised_rsi_evidence_digest, 64)
                or expected_asi3_supervised_rsi_evidence_digest == "0" * 64
            ):
                raise AuthorityTokenError(
                    "authority_token_invalid: expected_asi3_supervised_rsi_evidence_digest deve "
                    "ser digest SHA-256 hex não-nulo (64 chars minúsculos)."
                )
            token_asi3_digest = _require_asi3_supervised_rsi_digest(
                self.asi3_supervised_rsi_evidence_digest,
                token_id=self.token_id,
                required=True,
            )
            if token_asi3_digest is None or not hmac.compare_digest(
                token_asi3_digest, expected_asi3_supervised_rsi_evidence_digest
            ):
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_ASI3_RSI_DIGEST_MISMATCH_CODE}: token '{self.token_id}' "
                    f"possui asi3_supervised_rsi_evidence_digest='{token_asi3_digest}', "
                    f"esperado='{expected_asi3_supervised_rsi_evidence_digest}'."
                )

        for field_name, param_name, token_value, expected_value, is_cascade_sla in (
            (
                "transition_preconditions_digest",
                "expected_transition_preconditions_digest",
                self.transition_preconditions_digest,
                expected_transition_preconditions_digest,
                False,
            ),
            (
                "go_no_go_snapshot_digest",
                "expected_go_no_go_snapshot_digest",
                self.go_no_go_snapshot_digest,
                expected_go_no_go_snapshot_digest,
                False,
            ),
            (
                "aaca_receipt_ref_digest",
                "expected_aaca_receipt_ref_digest",
                self.aaca_receipt_ref_digest,
                expected_aaca_receipt_ref_digest,
                False,
            ),
            (
                "constitution_sha256",
                "expected_constitution_sha256",
                self.constitution_sha256,
                expected_constitution_sha256,
                False,
            ),
            (
                "cascade_revocation_sla_digest",
                "expected_cascade_revocation_sla_digest",
                self.cascade_revocation_sla_digest,
                expected_cascade_revocation_sla_digest,
                True,
            ),
        ):
            if expected_value is None:
                continue
            if (
                not isinstance(expected_value, str)
                or not _is_hex_len(expected_value, 64)
                or expected_value == "0" * 64
            ):
                raise AuthorityTokenError(
                    f"authority_token_invalid: {param_name} deve ser digest SHA-256 hex "
                    "não-nulo (64 chars minúsculos)."
                )
            if is_cascade_sla:
                verified_token_digest = _require_cascade_sla_digest(
                    token_value,
                    token_id=self.token_id,
                    required=True,
                )
            else:
                verified_token_digest = _require_transition_binding_digest(
                    token_value,
                    field_name,
                    token_id=self.token_id,
                )
            if verified_token_digest is None or not hmac.compare_digest(
                verified_token_digest, expected_value
            ):
                raise AuthorityTokenError(
                    f"{AUTHORITY_TOKEN_TRANSITION_DIGEST_MISMATCH_CODE}: token '{self.token_id}' "
                    f"possui {field_name}='{verified_token_digest}', "
                    f"esperado='{expected_value}'."
                )


class ProvisionalPermissionState(str, Enum):
    EPISTEMIC_HOLD = "epistemic_hold"
    APPROVED = "approved"
    EXPIRED = "expired"
    REJECTED = "rejected"


@dataclass(frozen=True)
class ProvisionalPermissionToken:
    """Fail-closed immutable provisional token emitted under epistemic uncertainty (EpistemicHold)."""

    token_id: str
    operation_id: str
    state: ProvisionalPermissionState = ProvisionalPermissionState.EPISTEMIC_HOLD
    issued_at_unix_secs: float = 0.0
    ttl_secs: float = 30.0
    uncertainty_reason: str = ""
    ditl_approval_hash: str | None = None
    stage: GraduatedStage = GraduatedStage.SANDBOX_HOLD
    metadata: Mapping[str, Any] = field(default_factory=dict)
    epoch_id: int = 0
    ditl_envelope: DitlApprovalEnvelope | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.metadata, MappingProxyType):
            object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    def is_expired(self, now_unix_secs: float | None = None) -> bool:
        now = time.time() if now_unix_secs is None else float(now_unix_secs)
        if (
            not math.isfinite(now)
            or not math.isfinite(self.issued_at_unix_secs)
            or not math.isfinite(self.ttl_secs)
            or self.ttl_secs <= 0.0
        ):
            return True
        if now < self.issued_at_unix_secs:
            return True
        return now >= (self.issued_at_unix_secs + self.ttl_secs)

    @staticmethod
    def _is_approver_key_trusted(
        trusted_keys: AuthorityKeyRegistry | Iterable[str] | None,
        approver_pubkey_hex: str,
    ) -> bool:
        if trusted_keys is None:
            return False
        if isinstance(trusted_keys, AuthorityKeyRegistry):
            if not trusted_keys.trusted_pubkeys:
                return False
            if trusted_keys.is_revoked(approver_pubkey_hex):
                return False
            return trusted_keys.is_trusted(approver_pubkey_hex)
        if isinstance(trusted_keys, Iterable) and not isinstance(
            trusted_keys, (str, bytes, bytearray, Mapping)
        ):
            normalized_keys: set[str] = set()
            for pk in trusted_keys:
                if not isinstance(pk, str):
                    return False
                norm = pk.strip().lower()
                if not _is_hex_len(norm, 64):
                    return False
                normalized_keys.add(norm)
            return bool(normalized_keys) and approver_pubkey_hex in normalized_keys
        return False

    def is_actuation_allowed(
        self,
        trusted_keys: AuthorityKeyRegistry | Iterable[str] | None = None,
        *,
        now_unix_secs: float | None = None,
        expected_epoch_id: int | None = None,
    ) -> bool:
        if self.state is not ProvisionalPermissionState.APPROVED:
            return False
        if not isinstance(self.ditl_approval_hash, str) or not _is_hex_len(
            self.ditl_approval_hash.strip().lower(), 64
        ):
            return False
        if self.is_expired(now_unix_secs=now_unix_secs):
            return False
        if not isinstance(self.ditl_envelope, DitlApprovalEnvelope):
            return False
        try:
            envelope = DitlApprovalEnvelope.from_mapping(self.ditl_envelope.to_dict())
        except ValueError:
            return False
        if not self._is_approver_key_trusted(trusted_keys, envelope.approver_pubkey_hex):
            return False
        if envelope.is_expired(now_unix_secs=now_unix_secs):
            return False
        if envelope.token_id != self.token_id or envelope.operation_id != self.operation_id:
            return False
        if not _is_strict_non_neg_int(self.epoch_id) or envelope.epoch_id != int(self.epoch_id):
            return False
        if expected_epoch_id is not None and (
            not _is_strict_non_neg_int(expected_epoch_id) or envelope.epoch_id != expected_epoch_id
        ):
            return False
        if not hmac.compare_digest(
            envelope.approval_hash(), self.ditl_approval_hash.strip().lower()
        ):
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope.approver_pubkey_hex))
            pub.verify(bytes.fromhex(envelope.signature_hex), envelope.signing_bytes())
        except (InvalidSignature, ValueError):
            return False
        return True

    def approve_ditl(
        self,
        ditl_approval_hash: DitlApprovalEnvelope | Mapping[str, Any] | str,
        *,
        key_registry: AuthorityKeyRegistry | None = None,
        expected_epoch_id: int | None = None,
        replay_registry: DitlReplayRegistry | None = None,
        now_unix_secs: float | None = None,
    ) -> ProvisionalPermissionToken:
        if self.state is ProvisionalPermissionState.REJECTED:
            raise ValueError("provisional_token_rejected: cannot approve a rejected token.")
        if self.state is ProvisionalPermissionState.APPROVED:
            raise ValueError("provisional_token_already_approved: token already approved.")
        if self.is_expired(now_unix_secs=now_unix_secs):
            raise ValueError("provisional_token_expired: DITL approval arrived after TTL expiry.")
        if not isinstance(key_registry, AuthorityKeyRegistry) or not key_registry.trusted_pubkeys:
            raise ValueError(
                "invalid_ditl_approval: trusted AuthorityKeyRegistry is required for DITL approval."
            )
        if not _is_strict_non_neg_int(expected_epoch_id):
            raise ValueError(
                "invalid_ditl_approval: expected_epoch_id must be provided as non-negative int."
            )
        if not isinstance(replay_registry, DitlReplayRegistry):
            raise ValueError(
                "invalid_ditl_approval: DitlReplayRegistry is required to prevent replay."
            )

        envelope = DitlApprovalEnvelope.parse(ditl_approval_hash)
        if key_registry.is_revoked(envelope.approver_pubkey_hex):
            raise ValueError(
                f"ditl_approver_revoked: approver key '{envelope.approver_pubkey_hex}' is revoked."
            )
        if not key_registry.is_trusted(envelope.approver_pubkey_hex):
            raise ValueError(
                f"ditl_approver_untrusted: approver key '{envelope.approver_pubkey_hex}' is not trusted."
            )
        if envelope.is_expired(now_unix_secs=now_unix_secs):
            raise ValueError("ditl_approval_expired: signed DITL envelope has expired.")
        if envelope.token_id != self.token_id:
            raise ValueError(
                f"ditl_token_id_mismatch: expected='{self.token_id}', got='{envelope.token_id}'."
            )
        if envelope.operation_id != self.operation_id:
            raise ValueError(
                f"ditl_operation_id_mismatch: expected='{self.operation_id}', "
                f"got='{envelope.operation_id}'."
            )
        if envelope.epoch_id != expected_epoch_id or int(self.epoch_id) != expected_epoch_id:
            raise ValueError(
                f"ditl_epoch_mismatch: expected={expected_epoch_id}, "
                f"token_epoch={self.epoch_id}, envelope_epoch={envelope.epoch_id}."
            )

        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope.approver_pubkey_hex))
            pub.verify(bytes.fromhex(envelope.signature_hex), envelope.signing_bytes())
        except (InvalidSignature, ValueError) as exc:
            raise ValueError(
                "ditl_invalid_signature: Ed25519 verification failed for DITL approval envelope."
            ) from exc

        replay_registry.consume(envelope.replay_key())
        approval_digest = envelope.approval_hash()
        return replace(
            self,
            state=ProvisionalPermissionState.APPROVED,
            ditl_approval_hash=approval_digest,
            ditl_envelope=envelope,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "operation_id": self.operation_id,
            "epoch_id": int(self.epoch_id),
            "state": self.state.value,
            "issued_at_unix_secs": self.issued_at_unix_secs,
            "ttl_secs": self.ttl_secs,
            "uncertainty_reason": self.uncertainty_reason,
            "ditl_approval_hash": self.ditl_approval_hash,
            "stage": int(self.stage),
            "metadata": dict(self.metadata),
        }
