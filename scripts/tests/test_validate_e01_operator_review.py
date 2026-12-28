"""Suíte de contrato fail-closed para `operator-review.json` da coorte E01.

Valida diretamente `config/e01-operator-review-template.json` e regras puras de
transição de estado em memória conforme `docs/E01-OPERATOR-INTAKE.md` e
`docs/E01-REVIEW-INTAKE-2026-10-21.md`:

- `null` significa não informado e nunca representa aprovação;
- notas ou comentários favoráveis em `observations` (subtexto) não constituem
  aprovação sem `decision == "APPROVE"`, `tutorial_read is True`, `reviewed_at`
  em ISO 8601 com fuso horário explícito e referências humanas/hash completas;
- `independent_review=True` é rejeitado quando papéis (`operator`, `observer`,
  `reviewer`) coincidem;
- qualquer erro de schema, tipo ou transição falha fechado (`ok=False`,
  `is_approved=False`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_PATH = REPO_ROOT / "config" / "e01-operator-review-template.json"

SCHEMA_VERSION = 1
EXPECTED_RECORD_TYPE = "operator_review"

ALLOWED_STATUSES: frozenset[str] = frozenset(
    {
        "PENDING_HUMAN_REVIEW",
        "APPROVED",
        "REJECTED",
        "CHANGES_REQUESTED",
    }
)

ALLOWED_DECISIONS: frozenset[str] = frozenset(
    {
        "APPROVE",
        "REJECT",
        "REQUEST_CHANGES",
    }
)

STATUS_TO_EXPECTED_DECISION: Mapping[str, str | None] = {
    "PENDING_HUMAN_REVIEW": None,
    "APPROVED": "APPROVE",
    "REJECTED": "REJECT",
    "CHANGES_REQUESTED": "REQUEST_CHANGES",
}

REQUIRED_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

FROZEN_KIT_KEYS: tuple[str, ...] = (
    "cohort",
    "kit_version",
    "kit_revision",
    "kit_sha256",
)

# Códigos de erro determinísticos do contrato E01 operator-review
ERR_MISSING_REQUIRED_KEYS = "E01_MISSING_REQUIRED_KEYS"
ERR_UNKNOWN_KEYS = "E01_UNKNOWN_KEYS"
ERR_INVALID_SCHEMA_VERSION = "E01_INVALID_SCHEMA_VERSION"
ERR_INVALID_RECORD_TYPE = "E01_INVALID_RECORD_TYPE"
ERR_INVALID_STATUS = "E01_INVALID_STATUS"
ERR_INVALID_DECISION = "E01_INVALID_DECISION"
ERR_NULL_AS_APPROVAL = "E01_NULL_AS_APPROVAL"
ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT = "E01_IMPLICIT_APPROVAL_FROM_SUBTEXT"
ERR_STATUS_DECISION_MISMATCH = "E01_STATUS_DECISION_MISMATCH"
ERR_SPOOFED_INDEPENDENT_REVIEW = "E01_SPOOFED_INDEPENDENT_REVIEW"
ERR_INVALID_ROLE = "E01_INVALID_ROLE"
ERR_INVALID_INDEPENDENT_REVIEW_TYPE = "E01_INVALID_INDEPENDENT_REVIEW_TYPE"
ERR_INVALID_KIT_SHA256 = "E01_INVALID_KIT_SHA256"
ERR_INVALID_KIT_METADATA = "E01_INVALID_KIT_METADATA"
ERR_FROZEN_KIT_MISMATCH = "E01_FROZEN_KIT_MISMATCH"
ERR_MISSING_TUTORIAL_READ_CONFIRMATION = "E01_MISSING_TUTORIAL_READ_CONFIRMATION"
ERR_INVALID_TUTORIAL_READ_TYPE = "E01_INVALID_TUTORIAL_READ_TYPE"
ERR_INVALID_REVIEWED_AT = "E01_INVALID_REVIEWED_AT"
ERR_MISSING_REQUIRED_FIELD = "E01_MISSING_REQUIRED_FIELD"

ERROR_CODES: frozenset[str] = frozenset(
    {
        ERR_MISSING_REQUIRED_KEYS,
        ERR_UNKNOWN_KEYS,
        ERR_INVALID_SCHEMA_VERSION,
        ERR_INVALID_RECORD_TYPE,
        ERR_INVALID_STATUS,
        ERR_INVALID_DECISION,
        ERR_NULL_AS_APPROVAL,
        ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT,
        ERR_STATUS_DECISION_MISMATCH,
        ERR_SPOOFED_INDEPENDENT_REVIEW,
        ERR_INVALID_ROLE,
        ERR_INVALID_INDEPENDENT_REVIEW_TYPE,
        ERR_INVALID_KIT_SHA256,
        ERR_INVALID_KIT_METADATA,
        ERR_FROZEN_KIT_MISMATCH,
        ERR_MISSING_TUTORIAL_READ_CONFIRMATION,
        ERR_INVALID_TUTORIAL_READ_TYPE,
        ERR_INVALID_REVIEWED_AT,
        ERR_MISSING_REQUIRED_FIELD,
    }
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class ValidationResult:
    """Resultado determinístico e fail-closed da validação de `operator-review.json`."""

    ok: bool
    is_approved: bool
    errors: tuple[str, ...]


def load_operator_review_template() -> dict[str, Any]:
    """Carrega `config/e01-operator-review-template.json` diretamente do repositório."""
    return json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_iso8601_with_tz(value: Any) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _append_unique(errors: list[str], code: str) -> None:
    if code not in errors:
        errors.append(code)


def validate_operator_review(
    record: Mapping[str, Any],
    *,
    frozen_template: Mapping[str, Any] | None = None,
) -> ValidationResult:
    """Valida um registro `operator-review.json` em memória de forma fail-closed.

    Args:
        record: Dicionário com os campos do registro de revisão humana E01.
        frozen_template: Modelo congelado opcional para impedir deriva de
            `cohort`, `kit_version`, `kit_revision` e `kit_sha256`.

    Returns:
        `ValidationResult` com `ok=True` apenas quando nenhuma regra é violada
        e `is_approved=True` exclusivamente para aprovação explícita e completa.
    """
    errors: list[str] = []

    keys = set(record.keys())
    if not REQUIRED_KEYS.issubset(keys):
        _append_unique(errors, ERR_MISSING_REQUIRED_KEYS)
    if keys - REQUIRED_KEYS:
        _append_unique(errors, ERR_UNKNOWN_KEYS)

    schema_version = record.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        _append_unique(errors, ERR_INVALID_SCHEMA_VERSION)

    if record.get("record_type") != EXPECTED_RECORD_TYPE:
        _append_unique(errors, ERR_INVALID_RECORD_TYPE)

    if not _is_non_empty_str(record.get("cohort")) or not _is_non_empty_str(
        record.get("kit_version")
    ):
        _append_unique(errors, ERR_INVALID_KIT_METADATA)

    kit_revision = record.get("kit_revision")
    if type(kit_revision) is not int or kit_revision < 1:
        _append_unique(errors, ERR_INVALID_KIT_METADATA)

    kit_sha256 = record.get("kit_sha256")
    if not isinstance(kit_sha256, str) or not _SHA256_HEX_RE.fullmatch(kit_sha256):
        _append_unique(errors, ERR_INVALID_KIT_SHA256)

    if frozen_template is not None:
        for key in FROZEN_KIT_KEYS:
            if record.get(key) != frozen_template.get(key):
                _append_unique(errors, ERR_FROZEN_KIT_MISMATCH)

    roles = [record.get("operator"), record.get("observer"), record.get("reviewer")]
    roles_valid = all(_is_non_empty_str(role) for role in roles)
    if not roles_valid:
        _append_unique(errors, ERR_INVALID_ROLE)

    independent_review = record.get("independent_review")
    if type(independent_review) is not bool:
        _append_unique(errors, ERR_INVALID_INDEPENDENT_REVIEW_TYPE)
    elif independent_review is True and roles_valid:
        normalized_roles = {str(role).strip().casefold() for role in roles}
        if len(normalized_roles) < 3:
            _append_unique(errors, ERR_SPOOFED_INDEPENDENT_REVIEW)

    tutorial_read = record.get("tutorial_read")
    if tutorial_read is not None and type(tutorial_read) is not bool:
        _append_unique(errors, ERR_INVALID_TUTORIAL_READ_TYPE)

    reviewed_at = record.get("reviewed_at")
    if reviewed_at is not None and not _is_valid_iso8601_with_tz(reviewed_at):
        _append_unique(errors, ERR_INVALID_REVIEWED_AT)

    status = record.get("status")
    decision = record.get("decision")
    observations = record.get("observations")

    if not isinstance(status, str) or status not in ALLOWED_STATUSES:
        _append_unique(errors, ERR_INVALID_STATUS)
        return ValidationResult(ok=False, is_approved=False, errors=tuple(errors))

    if decision is not None and (
        not isinstance(decision, str) or decision not in ALLOWED_DECISIONS
    ):
        _append_unique(errors, ERR_INVALID_DECISION)
        if status == "APPROVED":
            _append_unique(errors, ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT)

    expected_decision = STATUS_TO_EXPECTED_DECISION[status]

    if status == "PENDING_HUMAN_REVIEW":
        if decision is not None:
            _append_unique(errors, ERR_STATUS_DECISION_MISMATCH)
    elif status == "APPROVED":
        if decision is None:
            _append_unique(errors, ERR_NULL_AS_APPROVAL)
            if _is_non_empty_str(observations):
                _append_unique(errors, ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT)
        elif decision != expected_decision and decision in ALLOWED_DECISIONS:
            _append_unique(errors, ERR_STATUS_DECISION_MISMATCH)

        if tutorial_read is not True:
            _append_unique(errors, ERR_MISSING_TUTORIAL_READ_CONFIRMATION)

        if reviewed_at is None:
            _append_unique(errors, ERR_INVALID_REVIEWED_AT)

        for field in (
            "expected_hash_source",
            "tutorial_reference",
            "human_record_reference",
        ):
            if not _is_non_empty_str(record.get(field)):
                _append_unique(errors, ERR_MISSING_REQUIRED_FIELD)
    else:
        # REJECTED ou CHANGES_REQUESTED exigem decisão explícita correspondente,
        # timestamp com fuso horário, referência humana e justificativa.
        if decision != expected_decision:
            _append_unique(errors, ERR_STATUS_DECISION_MISMATCH)
        if reviewed_at is None:
            _append_unique(errors, ERR_INVALID_REVIEWED_AT)
        for field in ("observations", "human_record_reference"):
            if not _is_non_empty_str(record.get(field)):
                _append_unique(errors, ERR_MISSING_REQUIRED_FIELD)

    ok = len(errors) == 0
    is_approved = ok and status == "APPROVED" and decision == "APPROVE"
    return ValidationResult(ok=ok, is_approved=is_approved, errors=tuple(errors))
