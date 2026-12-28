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
import unittest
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


def _make_explicit_approval_record(
    *,
    independent_review: bool = False,
    operator: str = "admin",
    observer: str = "admin",
    reviewer: str = "admin",
) -> dict[str, Any]:
    record = load_operator_review_template()
    record.update(
        {
            "status": "APPROVED",
            "operator": operator,
            "observer": observer,
            "reviewer": reviewer,
            "independent_review": independent_review,
            "expected_hash_source": "SHA256SUMS publicado no manifesto congelado da coorte E01",
            "tutorial_read": True,
            "tutorial_reference": "TUTORIAL.md@e01-kit-0.1.0-rev1",
            "decision": "APPROVE",
            "reviewed_at": "2026-10-21T18:30:00Z",
            "observations": "Revisão explícita concluída sem ressalvas quanto ao material.",
            "environment_record_reference": None,
            "human_record_reference": "docs/E01-REVIEW-INTAKE-2026-10-21.md#decisao-humana",
        }
    )
    return record


def test_template_file_is_valid_pending_and_not_approved() -> None:
    """Valida diretamente `config/e01-operator-review-template.json` no repositório."""
    template = load_operator_review_template()

    assert set(template.keys()) == REQUIRED_KEYS
    assert template["schema_version"] == 1
    assert template["record_type"] == "operator_review"
    assert template["status"] == "PENDING_HUMAN_REVIEW"
    assert template["independent_review"] is False
    assert template["decision"] is None
    assert template["tutorial_read"] is None
    assert template["reviewed_at"] is None

    result = validate_operator_review(template, frozen_template=template)
    assert result.ok is True
    assert result.is_approved is False
    assert result.errors == ()


def test_partial_favorable_notes_remain_pending_and_not_approved() -> None:
    """Notas favoráveis parciais (E01-REVIEW-INTAKE-2026-10-21) mantêm status pendente."""
    template = load_operator_review_template()
    partial_intake = dict(template)
    partial_intake["observations"] = (
        "Comentários favoráveis sobre o tutorial do kit 0.1.0: runtime Node incluído, "
        "verificação local MCP/WASM, códigos de saída 0/1/2 e limites MMR."
    )

    result = validate_operator_review(partial_intake, frozen_template=template)
    assert result.ok is True
    assert result.is_approved is False
    assert result.errors == ()


def test_rejects_implicit_approval_from_subtext_and_spoofed_independent_review() -> None:
    """Rejeita aprovação por subtexto favorável e `independent_review=True` forjado."""
    template = load_operator_review_template()

    # Caso 1: notas favoráveis + status APPROVED com decision=None (subtexto + null)
    subtext_null_record = dict(template)
    subtext_null_record["status"] = "APPROVED"
    subtext_null_record["observations"] = (
        "Análise favorável do tutorial e dos códigos de saída 0/1/2; parece tudo certo."
    )
    subtext_null_result = validate_operator_review(subtext_null_record, frozen_template=template)
    assert subtext_null_result.ok is False
    assert subtext_null_result.is_approved is False
    assert ERR_NULL_AS_APPROVAL in subtext_null_result.errors
    assert ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT in subtext_null_result.errors
    assert ERR_MISSING_TUTORIAL_READ_CONFIRMATION in subtext_null_result.errors
    assert ERR_INVALID_REVIEWED_AT in subtext_null_result.errors
    assert ERR_MISSING_REQUIRED_FIELD in subtext_null_result.errors

    # Caso 2: decisão informal em texto livre tentando passar como aprovação
    informal_decision_record = _make_explicit_approval_record()
    informal_decision_record["decision"] = "análise favorável / LGTM"
    informal_result = validate_operator_review(informal_decision_record, frozen_template=template)
    assert informal_result.ok is False
    assert informal_result.is_approved is False
    assert ERR_INVALID_DECISION in informal_result.errors
    assert ERR_IMPLICIT_APPROVAL_FROM_SUBTEXT in informal_result.errors

    # Caso 3: `independent_review=True` com todos os papéis atribuídos a `admin`
    spoofed_all_admin = _make_explicit_approval_record(
        independent_review=True,
        operator="admin",
        observer="admin",
        reviewer="admin",
    )
    spoofed_all_result = validate_operator_review(spoofed_all_admin, frozen_template=template)
    assert spoofed_all_result.ok is False
    assert spoofed_all_result.is_approved is False
    assert ERR_SPOOFED_INDEPENDENT_REVIEW in spoofed_all_result.errors

    # Caso 4: coincidência parcial com variação de maiúsculas/espaços (`Admin` == `admin`)
    spoofed_partial = _make_explicit_approval_record(
        independent_review=True,
        operator="alice",
        observer="bob",
        reviewer=" Alice ",
    )
    spoofed_partial_result = validate_operator_review(spoofed_partial, frozen_template=template)
    assert spoofed_partial_result.ok is False
    assert spoofed_partial_result.is_approved is False
    assert ERR_SPOOFED_INDEPENDENT_REVIEW in spoofed_partial_result.errors


def test_rejects_null_as_approval_across_required_fields() -> None:
    """`null` em qualquer campo obrigatório de revisão nunca pode resultar em aprovação."""
    template = load_operator_review_template()

    null_expectations: tuple[tuple[str, str], ...] = (
        ("decision", ERR_NULL_AS_APPROVAL),
        ("tutorial_read", ERR_MISSING_TUTORIAL_READ_CONFIRMATION),
        ("reviewed_at", ERR_INVALID_REVIEWED_AT),
        ("expected_hash_source", ERR_MISSING_REQUIRED_FIELD),
        ("tutorial_reference", ERR_MISSING_REQUIRED_FIELD),
        ("human_record_reference", ERR_MISSING_REQUIRED_FIELD),
    )

    for field, expected_error in null_expectations:
        record = _make_explicit_approval_record()
        record[field] = None
        result = validate_operator_review(record, frozen_template=template)
        assert result.ok is False, f"Campo {field}=None deveria falhar fechado"
        assert result.is_approved is False
        assert expected_error in result.errors

    # `tutorial_read=False` também nunca aprova
    unread_record = _make_explicit_approval_record()
    unread_record["tutorial_read"] = False
    unread_result = validate_operator_review(unread_record, frozen_template=template)
    assert unread_result.ok is False
    assert unread_result.is_approved is False
    assert ERR_MISSING_TUTORIAL_READ_CONFIRMATION in unread_result.errors


def test_accepts_explicit_approval_with_non_independent_roles() -> None:
    """Aceita aprovação explícita completa quando `independent_review=False` é honesto."""
    template = load_operator_review_template()
    record = _make_explicit_approval_record(independent_review=False)

    result = validate_operator_review(record, frozen_template=template)
    assert result.ok is True
    assert result.is_approved is True
    assert result.errors == ()


def test_accepts_explicit_approval_with_distinct_independent_roles() -> None:
    """Aceita `independent_review=True` somente quando os três papéis são distintos."""
    template = load_operator_review_template()
    record = _make_explicit_approval_record(
        independent_review=True,
        operator="op-c01",
        observer="obs-c01",
        reviewer="rev-c01",
    )

    result = validate_operator_review(record, frozen_template=template)
    assert result.ok is True
    assert result.is_approved is True
    assert result.errors == ()


def test_accepts_explicit_reject_and_request_changes_transitions() -> None:
    """Aceita transições explícitas de rejeição e solicitação de alterações sem aprovar."""
    template = load_operator_review_template()

    for status, decision in (
        ("REJECTED", "REJECT"),
        ("CHANGES_REQUESTED", "REQUEST_CHANGES"),
    ):
        record = _make_explicit_approval_record()
        record["status"] = status
        record["decision"] = decision
        record["reviewed_at"] = "2026-10-21T15:00:00-03:00"
        record["observations"] = "Necessário esclarecer pré-requisitos da VM limpa."

        result = validate_operator_review(record, frozen_template=template)
        assert result.ok is True
        assert result.is_approved is False
        assert result.errors == ()


def test_rejects_naive_timestamp_invalid_sha256_and_frozen_kit_drift() -> None:
    """Rejeita timestamp sem fuso, SHA-256 inválido, deriva do kit congelado e campos extras."""
    template = load_operator_review_template()

    # Timestamp sem fuso horário explícito
    naive_ts = _make_explicit_approval_record()
    naive_ts["reviewed_at"] = "2026-10-21T18:30:00"
    res_naive = validate_operator_review(naive_ts, frozen_template=template)
    assert res_naive.ok is False
    assert res_naive.is_approved is False
    assert ERR_INVALID_REVIEWED_AT in res_naive.errors

    # Apenas data sem hora
    date_only = _make_explicit_approval_record()
    date_only["reviewed_at"] = "2026-10-21"
    res_date = validate_operator_review(date_only, frozen_template=template)
    assert res_date.ok is False
    assert ERR_INVALID_REVIEWED_AT in res_date.errors

    # SHA-256 fora do formato de 64 hexadecimais e divergência do kit congelado
    bad_hash = _make_explicit_approval_record()
    bad_hash["kit_sha256"] = "not-a-valid-sha256"
    res_hash = validate_operator_review(bad_hash, frozen_template=template)
    assert res_hash.ok is False
    assert ERR_INVALID_KIT_SHA256 in res_hash.errors
    assert ERR_FROZEN_KIT_MISMATCH in res_hash.errors

    # Campo desconhecido e campo obrigatório ausente (fail-closed)
    extra_and_missing = _make_explicit_approval_record()
    extra_and_missing.pop("human_record_reference")
    extra_and_missing["auto_approved"] = True
    res_keys = validate_operator_review(extra_and_missing, frozen_template=template)
    assert res_keys.ok is False
    assert ERR_MISSING_REQUIRED_KEYS in res_keys.errors
    assert ERR_UNKNOWN_KEYS in res_keys.errors


def test_rejects_non_bool_flags_and_status_decision_mismatch() -> None:
    """Rejeita coercões de tipo não booleanas e contradições entre `status` e `decision`."""
    template = load_operator_review_template()

    # `tutorial_read="true"` e `independent_review=0` não são booleanos estritos
    coerced = _make_explicit_approval_record()
    coerced["tutorial_read"] = "true"
    coerced["independent_review"] = 0
    res_coerced = validate_operator_review(coerced, frozen_template=template)
    assert res_coerced.ok is False
    assert res_coerced.is_approved is False
    assert ERR_INVALID_TUTORIAL_READ_TYPE in res_coerced.errors
    assert ERR_INVALID_INDEPENDENT_REVIEW_TYPE in res_coerced.errors
    assert ERR_MISSING_TUTORIAL_READ_CONFIRMATION in res_coerced.errors

    # `PENDING_HUMAN_REVIEW` não pode carregar `decision="APPROVE"`
    pending_with_approve = dict(template)
    pending_with_approve["decision"] = "APPROVE"
    res_pending = validate_operator_review(pending_with_approve, frozen_template=template)
    assert res_pending.ok is False
    assert res_pending.is_approved is False
    assert ERR_STATUS_DECISION_MISMATCH in res_pending.errors

    # `APPROVED` não pode carregar `decision="REJECT"`
    approved_with_reject = _make_explicit_approval_record()
    approved_with_reject["decision"] = "REJECT"
    res_mismatch = validate_operator_review(approved_with_reject, frozen_template=template)
    assert res_mismatch.ok is False
    assert res_mismatch.is_approved is False
    assert ERR_STATUS_DECISION_MISMATCH in res_mismatch.errors

    # Todos os códigos de erro emitidos pertencem ao catálogo canônico
    for res in (res_coerced, res_pending, res_mismatch):
        assert set(res.errors).issubset(ERROR_CODES)


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    """Expõe as funções `test_*` ao `unittest.TestLoader` (paridade com o CI)."""
    del loader, tests, pattern
    suite = unittest.TestSuite()
    for name, obj in sorted(globals().items()):
        if name.startswith("test_") and callable(obj):
            suite.addTest(unittest.FunctionTestCase(obj))
    return suite
