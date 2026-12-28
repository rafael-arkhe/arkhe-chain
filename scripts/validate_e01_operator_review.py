"""Contrato e validador fail-closed para registros de revisão de operador E01.

Define a interface pública (`ReviewValidationResult`, `validate_operator_review` e
códigos determinísticos de rejeição) para validar registros derivados de
`config/e01-operator-review-template.json`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Códigos determinísticos de rejeição fail-closed.
E01_INVALID_SCHEMA = "E01_INVALID_SCHEMA"
E01_MISSING_REQUIRED_FIELDS = "E01_MISSING_REQUIRED_FIELDS"
E01_INVALID_KIT_SHA256 = "E01_INVALID_KIT_SHA256"
E01_INVALID_STATUS = "E01_INVALID_STATUS"
E01_INVALID_DECISION = "E01_INVALID_DECISION"
E01_STATUS_DECISION_MISMATCH = "E01_STATUS_DECISION_MISMATCH"
E01_PENDING_NOT_ALLOWED = "E01_PENDING_NOT_ALLOWED"
E01_IMPLICIT_APPROVAL_SUBTEXT = "E01_IMPLICIT_APPROVAL_SUBTEXT"
E01_UNCONFIRMED_TUTORIAL_READ = "E01_UNCONFIRMED_TUTORIAL_READ"
E01_MISSING_OR_INVALID_REVIEWED_AT = "E01_MISSING_OR_INVALID_REVIEWED_AT"
E01_MISSING_EXPECTED_HASH_SOURCE = "E01_MISSING_EXPECTED_HASH_SOURCE"
E01_MISSING_REFERENCES = "E01_MISSING_REFERENCES"
E01_SPOOFED_INDEPENDENT_REVIEW = "E01_SPOOFED_INDEPENDENT_REVIEW"
E01_INSUFFICIENT_OBSERVATIONS = "E01_INSUFFICIENT_OBSERVATIONS"
E01_SCOPE_PROMOTION_BLOCKED = "E01_SCOPE_PROMOTION_BLOCKED"

REJECTION_CODES: frozenset[str] = frozenset(
    {
        E01_INVALID_SCHEMA,
        E01_MISSING_REQUIRED_FIELDS,
        E01_INVALID_KIT_SHA256,
        E01_INVALID_STATUS,
        E01_INVALID_DECISION,
        E01_STATUS_DECISION_MISMATCH,
        E01_PENDING_NOT_ALLOWED,
        E01_IMPLICIT_APPROVAL_SUBTEXT,
        E01_UNCONFIRMED_TUTORIAL_READ,
        E01_MISSING_OR_INVALID_REVIEWED_AT,
        E01_MISSING_EXPECTED_HASH_SOURCE,
        E01_MISSING_REFERENCES,
        E01_SPOOFED_INDEPENDENT_REVIEW,
        E01_INSUFFICIENT_OBSERVATIONS,
        E01_SCOPE_PROMOTION_BLOCKED,
    }
)

PENDING_STATUS = "PENDING_HUMAN_REVIEW"
ALLOWED_FINAL_DECISIONS: frozenset[str] = frozenset({"APPROVE", "REJECT", "REQUEST_CHANGES"})
STATUS_BY_DECISION: Mapping[str, str] = {
    "APPROVE": "APPROVED",
    "REJECT": "REJECTED",
    "REQUEST_CHANGES": "CHANGES_REQUESTED",
}
DECISION_BY_STATUS: Mapping[str, str] = {
    status: decision for decision, status in STATUS_BY_DECISION.items()
}
ALLOWED_STATUSES: frozenset[str] = frozenset({PENDING_STATUS, *STATUS_BY_DECISION.values()})

REQUIRED_FIELDS: tuple[str, ...] = (
    "schema_version",
    "record_type",
    "cohort",
    "status",
    "operator",
    "observer",
    "reviewer",
    "independent_review",
    "kit_version",
    "kit_revision",
    "kit_sha256",
    "expected_hash_source",
    "tutorial_read",
    "tutorial_reference",
    "decision",
    "reviewed_at",
    "observations",
    "environment_record_reference",
    "human_record_reference",
)


@dataclass(frozen=True)
class ReviewValidationResult:
    """Resultado determinístico da validação de um registro de revisão E01."""

    valid: bool
    status: str | None
    decision: str | None
    is_pending: bool
    reason_codes: tuple[str, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado em estrutura compatível com JSON."""
        return {
            "valid": self.valid,
            "status": self.status,
            "decision": self.decision,
            "is_pending": self.is_pending,
            "reason_codes": list(self.reason_codes),
            "errors": list(self.errors),
        }


def validate_operator_review(
    record: Mapping[str, Any],
    *,
    allow_pending: bool = False,
) -> ReviewValidationResult:
    """Valida um registro de revisão de operador E01 em modo fail-closed.

    A implementação das regras de validação é entregue no commit seguinte.
    """
    raise NotImplementedError("Implementação das regras fail-closed pendente no commit seguinte.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do validador de revisão de operador E01."""
    raise NotImplementedError("Implementação da CLI pendente no commit seguinte.")
