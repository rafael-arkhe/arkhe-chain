"""L8 GraduatedResponse (0–4), AuthorityToken, and ProvisionalPermissionToken (EpistemicHold)."""

from __future__ import annotations

import math
import time
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Protocol, runtime_checkable

try:
    import arkhe_native as _arkhe_native
except ImportError:  # pragma: no cover - falhar fechado se o binding nativo não estiver instalado
    _arkhe_native = None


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


class SafetyLeaseVerificationError(AuthorityTokenError):
    """Erro tipado fail-closed para falhas do verificador nativo arkhe-safety-lease-core."""


class DitlApprovalError(ValueError):
    """Erro tipado fail-closed para envelopes de aprovação DITL inválidos, expirados ou replayed."""


@runtime_checkable
class SafetyLeaseVerifierProtocol(Protocol):
    """Protocolo canônico de verificação L8 delegado ao binding nativo `arkhe_native`."""

    @property
    def bus_path(self) -> str | None: ...

    def verify_lease_at(
        self,
        lease_json: str,
        now_unix_secs: int | None = None,
    ) -> Mapping[str, Any]: ...

    def verify_from_bus(self) -> Mapping[str, Any]: ...

    def verify_authority_token(
        self,
        token_id: str,
        subject_did: str,
        capability_scope: str,
        epoch_id: int,
        issued_at_unix_secs: int,
        ttl_secs: int,
        stage_ceiling: int,
        key_id: str,
        signature_hex: str,
        required_scope: str,
        now_unix_secs: int | None = None,
    ) -> None: ...

    def verify_ditl_approval(
        self,
        envelope_json: str,
        expected_token_id: str,
        expected_operation_id: str,
        expected_epoch_id: int,
        now_unix_secs: int | None = None,
    ) -> str: ...


def require_native_safety_lease_module() -> Any:
    """Retorna o módulo `arkhe_native` com `SafetyLeaseVerifier` ou falha fechado."""
    if _arkhe_native is None or not hasattr(_arkhe_native, "SafetyLeaseVerifier"):
        raise SafetyLeaseVerificationError(
            "arkhe_native_unavailable: extensão nativa arkhe_native com SafetyLeaseVerifier é obrigatória."
        )
    return _arkhe_native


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


@dataclass(frozen=True)
class AuthorityToken:
    """Per-capability authority token bound to epoch, TTL, scope, and stage ceiling."""

    token_id: str
    subject_did: str
    capability_scope: str
    epoch_id: int
    issued_at_unix_secs: float
    ttl_secs: float
    stage_ceiling: GraduatedStage = GraduatedStage.SANDBOX_HOLD
    signature_hex: str = ""
    key_id: str = ""
    lease_json: str | None = None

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
        revoked_token_ids: AbstractSet[str] | None = None,
        required_scope: str | None = None,
        current_stage: GraduatedStage | None = None,
        now_unix_secs: float | None = None,
    ) -> None:
        if not isinstance(self.token_id, str) or not self.token_id.strip():
            raise AuthorityTokenError("authority_token_invalid: token_id must be non-empty.")
        if not isinstance(self.subject_did, str) or not self.subject_did.strip():
            raise AuthorityTokenError("authority_token_invalid: subject_did must be non-empty.")
        if not isinstance(self.capability_scope, str) or not self.capability_scope.strip():
            raise AuthorityTokenError(
                "authority_token_invalid: capability_scope must be non-empty."
            )
        if not isinstance(self.signature_hex, str) or not self.signature_hex.strip():
            raise AuthorityTokenError("authority_token_invalid: signature_hex must be non-empty.")
        if (
            isinstance(self.epoch_id, bool)
            or not isinstance(self.epoch_id, int)
            or self.epoch_id < 0
        ):
            raise AuthorityTokenError("authority_token_invalid: epoch_id must be non-negative int.")
        if revoked_token_ids is not None and self.token_id in revoked_token_ids:
            raise AuthorityTokenError(
                f"authority_token_revoked: token '{self.token_id}' is revoked."
            )
        if self.is_expired(now_unix_secs=now_unix_secs):
            raise AuthorityTokenError(
                f"authority_token_expired: token '{self.token_id}' has expired."
            )
        if (
            required_scope is not None
            and self.capability_scope != required_scope
            and self.capability_scope != "*"
        ):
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


class ProvisionalPermissionState(str, Enum):
    EPISTEMIC_HOLD = "epistemic_hold"
    APPROVED = "approved"
    EXPIRED = "expired"
    REJECTED = "rejected"


@dataclass
class ProvisionalPermissionToken:
    """Fail-closed provisional token emitted under epistemic uncertainty (EpistemicHold)."""

    token_id: str
    operation_id: str
    state: ProvisionalPermissionState = ProvisionalPermissionState.EPISTEMIC_HOLD
    issued_at_unix_secs: float = 0.0
    ttl_secs: float = 30.0
    uncertainty_reason: str = ""
    ditl_approval_hash: str | None = None
    stage: GraduatedStage = GraduatedStage.SANDBOX_HOLD
    epoch_id: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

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

    def is_actuation_allowed(self, now_unix_secs: float | None = None) -> bool:
        if self.state is not ProvisionalPermissionState.APPROVED:
            return False
        if not isinstance(self.ditl_approval_hash, str) or not self.ditl_approval_hash.strip():
            return False
        return not self.is_expired(now_unix_secs=now_unix_secs)

    def approve_ditl(
        self,
        ditl_approval_hash: str,
        *,
        now_unix_secs: float | None = None,
    ) -> None:
        if self.state is ProvisionalPermissionState.REJECTED:
            raise ValueError("provisional_token_rejected: cannot approve a rejected token.")
        if self.is_expired(now_unix_secs=now_unix_secs):
            self.state = ProvisionalPermissionState.EXPIRED
            raise ValueError("provisional_token_expired: DITL approval arrived after TTL expiry.")
        if not isinstance(ditl_approval_hash, str) or not ditl_approval_hash.strip():
            raise ValueError("invalid_ditl_approval_hash: non-empty approval hash required.")
        self.ditl_approval_hash = ditl_approval_hash.strip()
        self.state = ProvisionalPermissionState.APPROVED

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "operation_id": self.operation_id,
            "state": self.state.value,
            "issued_at_unix_secs": self.issued_at_unix_secs,
            "ttl_secs": self.ttl_secs,
            "uncertainty_reason": self.uncertainty_reason,
            "ditl_approval_hash": self.ditl_approval_hash,
            "stage": int(self.stage),
            "metadata": dict(self.metadata),
        }
