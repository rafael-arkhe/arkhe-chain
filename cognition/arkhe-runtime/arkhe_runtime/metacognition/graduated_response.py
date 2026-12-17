"""L8 GraduatedResponse (0–4), AuthorityToken, and ProvisionalPermissionToken (EpistemicHold) interfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import AbstractSet, Any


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


@dataclass(frozen=True)
class StageTransition:
    previous_stage: GraduatedStage
    next_stage: GraduatedStage
    reason: str
    transitioned_at_unix_secs: float


class GraduatedResponse:
    """State machine enforcing |next - prev| <= 1 across GraduatedStage 0..4."""

    def __init__(self, initial_stage: GraduatedStage = GraduatedStage.NOMINAL) -> None:
        self._current_stage = GraduatedStage(initial_stage)
        self._history: list[StageTransition] = []

    @property
    def current_stage(self) -> GraduatedStage:
        return self._current_stage

    @property
    def history(self) -> tuple[StageTransition, ...]:
        return tuple(self._history)

    def can_transition(self, next_stage: GraduatedStage) -> bool:
        raise NotImplementedError("GraduatedResponse.can_transition")

    def transition(
        self,
        next_stage: GraduatedStage,
        reason: str = "",
        *,
        now_unix_secs: float | None = None,
    ) -> StageTransition:
        raise NotImplementedError("GraduatedResponse.transition")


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

    def is_expired(self, now_unix_secs: float | None = None) -> bool:
        raise NotImplementedError("AuthorityToken.is_expired")

    def verify(
        self,
        *,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_scope: str | None = None,
        current_stage: GraduatedStage | None = None,
        now_unix_secs: float | None = None,
    ) -> None:
        raise NotImplementedError("AuthorityToken.verify")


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
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_expired(self, now_unix_secs: float | None = None) -> bool:
        raise NotImplementedError("ProvisionalPermissionToken.is_expired")

    def is_actuation_allowed(self, now_unix_secs: float | None = None) -> bool:
        raise NotImplementedError("ProvisionalPermissionToken.is_actuation_allowed")

    def approve_ditl(
        self,
        ditl_approval_hash: str,
        *,
        now_unix_secs: float | None = None,
    ) -> None:
        raise NotImplementedError("ProvisionalPermissionToken.approve_ditl")

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError("ProvisionalPermissionToken.to_dict")
