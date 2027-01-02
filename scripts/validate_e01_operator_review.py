"""Contrato e validador fail-closed para registros de revisão de operador E01.

Valida registros derivados de `config/e01-operator-review-template.json` contra:
1. Aprovação implícita por subtexto (notas favoráveis sem decisão explícita,
   `tutorial_read is not True`, `reviewed_at` ausente ou sem fuso ISO-8601,
   `expected_hash_source` vazio/nulo ou `decision` nulo tratado como aprovação).
2. Conflito de papéis / falsa independência (`independent_review is True` quando
   `operator == reviewer` ou `observer == reviewer` após normalização).
3. Verificação de entendimento e limites explícitos (`observations` substantivas
   >= 20 caracteres sem placeholders para decisões finais e bloqueio de promoção
   implícita de revisão documental para aprovação de ensaio técnico ou
   certificação de segurança).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from placeholder_markers import (  # noqa: E402
    is_placeholder_identifier as _is_placeholder_identifier,
)
from placeholder_markers import (  # noqa: E402
    is_placeholder_text as _is_placeholder_text,
)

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

MIN_OBSERVATIONS_LENGTH = 20

_SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_SHA256_SENTINEL_PREFIXES: tuple[str, ...] = ("deadbeef", "cafebabe", "feedface", "baadf00d")
_FAVORABLE_SUBTEXT_RE = re.compile(
    r"\b(?:"
    r"favor[áa]vel|parece\s+(?:bom|[óo]timo|correto|adequado)|"
    r"muito\s+bom|excelente|lgtm|tudo\s+(?:certo|ok|bem)|"
    r"sem\s+obje[çc][õo]es|aprov[áa]vel|looks\s+good|"
    r"claro\s+e\s+completo|bom\s+trabalho|aparenta\s+estar\s+correto"
    r")\b",
    re.IGNORECASE,
)
_SCOPE_PROMOTION_RE = re.compile(
    r"(?:"
    r"certifica(?:[çc][ãa]o|do|da|r)?\s+(?:a\s+|de\s+)?seguran[çc]a|"
    r"security\s+certifi(?:cation|ed)|"
    r"certified\s+secure|"
    r"aprova(?:[çc][ãa]o|do|da|r)?\s+(?:o\s+|do\s+)?ensaio\s+t[ée]cnico|"
    r"ensaio\s+t[ée]cnico\s+aprovado|"
    r"aprova(?:[çc][ãa]o|do|da|r)?\s+(?:a\s+|da\s+)?instala[çc][ãa]o\s+limpa|"
    r"technical\s+trial\s+approved|"
    r"clean[- ]install\s+approved|"
    r"promov(?:e|ido|ida|er)\s+(?:para\s+)?(?:certifica[çc][ãa]o|ensaio\s+t[ée]cnico|aprova[çc][ãa]o\s+t[ée]cnica)"
    r")",
    re.IGNORECASE,
)
_NEGATION_CUE_RE = re.compile(
    r"\b(?:n[ãa]o|nem|sem|jamais|nunca|not|never|without|does\s+not|do\s+not)\b",
    re.IGNORECASE,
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


def _normalize_role(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).casefold()


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_placeholder_sha256_hex(value: Any) -> bool:
    """Retorna True quando um digest SHA-256 hexadecimal é placeholder ou degenerado."""
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        return False
    normalized = value.casefold()
    if len(set(normalized)) <= 3:
        return True
    if any(
        normalized == (normalized[:period] * ((64 // period) + 1))[:64]
        for period in (*range(1, 17), 32)
    ):
        return True
    if normalized.startswith(_SHA256_SENTINEL_PREFIXES) and (
        len(set(normalized[8:])) <= 2 or normalized.endswith(_SHA256_SENTINEL_PREFIXES)
    ):
        return True
    return False


def _is_valid_iso8601_with_tz(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw and " " not in raw):
        return False
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _has_favorable_subtext(value: Any) -> bool:
    return isinstance(value, str) and bool(_FAVORABLE_SUBTEXT_RE.search(value))


def _has_unnegated_scope_promotion(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    clauses = re.split(r"[.;!?\n]+", value)
    for clause in clauses:
        for match in _SCOPE_PROMOTION_RE.finditer(clause):
            prefix = clause[: match.start()]
            if not _NEGATION_CUE_RE.search(prefix):
                return True
    return False


def _record_issue(
    codes: list[str],
    errors: list[str],
    code: str,
    message: str,
) -> None:
    if code not in codes:
        codes.append(code)
    errors.append(message)


def validate_operator_review(
    record: Mapping[str, Any],
    *,
    allow_pending: bool = False,
) -> ReviewValidationResult:
    """Valida um registro de revisão de operador E01 em modo fail-closed."""
    codes: list[str] = []
    errors: list[str] = []

    if not isinstance(record, Mapping):
        _record_issue(
            codes,
            errors,
            E01_INVALID_SCHEMA,
            "O registro deve ser um objeto JSON (mapeamento chave-valor).",
        )
        return ReviewValidationResult(
            valid=False,
            status=None,
            decision=None,
            is_pending=False,
            reason_codes=tuple(codes),
            errors=tuple(errors),
        )

    missing = [field for field in REQUIRED_FIELDS if field not in record]
    if missing:
        _record_issue(
            codes,
            errors,
            E01_MISSING_REQUIRED_FIELDS,
            f"Campos obrigatórios ausentes no registro: {', '.join(missing)}.",
        )

    if not _is_strict_int(record.get("schema_version")) or record.get("schema_version") != 1:
        _record_issue(
            codes,
            errors,
            E01_INVALID_SCHEMA,
            "O campo 'schema_version' deve ser o inteiro 1.",
        )

    if record.get("record_type") != "operator_review":
        _record_issue(
            codes,
            errors,
            E01_INVALID_SCHEMA,
            "O campo 'record_type' deve ser exatamente 'operator_review'.",
        )

    for str_field in ("cohort", "operator", "observer", "reviewer", "kit_version"):
        if str_field in record:
            raw_str = record.get(str_field)
            if not _is_non_empty_str(raw_str):
                _record_issue(
                    codes,
                    errors,
                    E01_INVALID_SCHEMA,
                    f"O campo '{str_field}' deve ser uma string não vazia.",
                )
            elif _is_placeholder_identifier(raw_str):
                _record_issue(
                    codes,
                    errors,
                    E01_INVALID_SCHEMA,
                    f"O campo '{str_field}' não pode conter valor placeholder ({raw_str!r}).",
                )

    if "kit_revision" in record and (
        not _is_strict_int(record.get("kit_revision")) or record["kit_revision"] < 1
    ):
        _record_issue(
            codes,
            errors,
            E01_INVALID_SCHEMA,
            "O campo 'kit_revision' deve ser um inteiro >= 1.",
        )

    kit_sha256 = record.get("kit_sha256")
    if not isinstance(kit_sha256, str) or not _SHA256_RE.fullmatch(kit_sha256):
        _record_issue(
            codes,
            errors,
            E01_INVALID_KIT_SHA256,
            "O campo 'kit_sha256' deve conter um digest SHA-256 válido de 64 caracteres "
            "hexadecimais (sem placeholders triviais ou padrões periódicos).",
        )
    elif is_placeholder_sha256_hex(kit_sha256):
        _record_issue(
            codes,
            errors,
            E01_INVALID_KIT_SHA256,
            "O campo 'kit_sha256' contém um valor placeholder ou degenerado e não pode "
            "substituir um digest SHA-256 real do kit.",
        )

    independent_review = record.get("independent_review")
    if not isinstance(independent_review, bool):
        _record_issue(
            codes,
            errors,
            E01_INVALID_SCHEMA,
            "O campo 'independent_review' deve ser um booleano estrito (true/false).",
        )
    elif independent_review is True:
        operator = record.get("operator")
        observer = record.get("observer")
        reviewer = record.get("reviewer")
        placeholder_roles = [
            role_name
            for role_name, role_val in (
                ("operator", operator),
                ("observer", observer),
                ("reviewer", reviewer),
            )
            if not _is_non_empty_str(role_val) or _is_placeholder_identifier(role_val)
        ]
        if placeholder_roles:
            _record_issue(
                codes,
                errors,
                E01_SPOOFED_INDEPENDENT_REVIEW,
                "Falsa declaração de independência ('independent_review=true') com "
                f"papéis ausentes ou placeholder: {', '.join(placeholder_roles)}.",
            )
        if _is_non_empty_str(reviewer):
            norm_reviewer = _normalize_role(reviewer)
            conflicts: list[str] = []
            if _is_non_empty_str(operator) and _normalize_role(operator) == norm_reviewer:
                conflicts.append("operator == reviewer")
            if _is_non_empty_str(observer) and _normalize_role(observer) == norm_reviewer:
                conflicts.append("observer == reviewer")
            if conflicts:
                _record_issue(
                    codes,
                    errors,
                    E01_SPOOFED_INDEPENDENT_REVIEW,
                    "Falsa declaração de independência ('independent_review=true') com "
                    f"conflito de papéis: {', '.join(conflicts)}.",
                )

    raw_status = record.get("status")
    status = raw_status if isinstance(raw_status, str) else None
    if status not in ALLOWED_STATUSES:
        _record_issue(
            codes,
            errors,
            E01_INVALID_STATUS,
            f"Status inválido: {raw_status!r}. Valores permitidos: "
            f"{', '.join(sorted(ALLOWED_STATUSES))}.",
        )

    raw_decision = record.get("decision")
    decision = raw_decision if isinstance(raw_decision, str) else None
    if raw_decision is not None and (
        not isinstance(raw_decision, str) or raw_decision not in ALLOWED_FINAL_DECISIONS
    ):
        _record_issue(
            codes,
            errors,
            E01_INVALID_DECISION,
            f"Decisão inválida: {raw_decision!r}. Valores permitidos: null, "
            f"{', '.join(sorted(ALLOWED_FINAL_DECISIONS))}.",
        )

    is_pending = status == PENDING_STATUS
    observations = record.get("observations")
    reviewed_at = record.get("reviewed_at")
    tutorial_read = record.get("tutorial_read")
    expected_hash_source = record.get("expected_hash_source")
    tutorial_reference = record.get("tutorial_reference")
    human_record_reference = record.get("human_record_reference")

    if is_pending:
        if raw_decision is not None:
            _record_issue(
                codes,
                errors,
                E01_STATUS_DECISION_MISMATCH,
                "Registro com status 'PENDING_HUMAN_REVIEW' não pode conter 'decision' preenchida.",
            )
        if tutorial_read is not None and not isinstance(tutorial_read, bool):
            _record_issue(
                codes,
                errors,
                E01_UNCONFIRMED_TUTORIAL_READ,
                "O campo 'tutorial_read' deve ser booleano ou null enquanto pendente.",
            )
        if reviewed_at is not None and not _is_valid_iso8601_with_tz(reviewed_at):
            _record_issue(
                codes,
                errors,
                E01_MISSING_OR_INVALID_REVIEWED_AT,
                "O campo 'reviewed_at' deve usar ISO-8601 com fuso horário explícito.",
            )
        if _has_unnegated_scope_promotion(observations):
            _record_issue(
                codes,
                errors,
                E01_SCOPE_PROMOTION_BLOCKED,
                "Observações tentam promover revisão documental para aprovação de ensaio técnico "
                "ou certificação de segurança.",
            )
        if not allow_pending:
            _record_issue(
                codes,
                errors,
                E01_PENDING_NOT_ALLOWED,
                "Registro permanece em 'PENDING_HUMAN_REVIEW'; em modo fail-closed "
                "(sem --allow-pending), estados pendentes são rejeitados.",
            )
            if _has_favorable_subtext(observations):
                _record_issue(
                    codes,
                    errors,
                    E01_IMPLICIT_APPROVAL_SUBTEXT,
                    "Observações favoráveis sem decisão explícita não podem ser convertidas "
                    "em aprovação implícita.",
                )
    else:
        # Transição para decisão final (ou tentativa inválida de status final).
        is_approval_attempt = status == "APPROVED" or decision == "APPROVE"

        if status in DECISION_BY_STATUS and decision != DECISION_BY_STATUS[status]:
            _record_issue(
                codes,
                errors,
                E01_STATUS_DECISION_MISMATCH,
                f"Inconsistência entre status={status!r} e decision={raw_decision!r}; "
                f"esperado decision={DECISION_BY_STATUS[status]!r}.",
            )
            if status == "APPROVED" and raw_decision is None:
                _record_issue(
                    codes,
                    errors,
                    E01_IMPLICIT_APPROVAL_SUBTEXT,
                    "Campo 'decision' nulo não pode ser tratado como aprovação em status 'APPROVED'.",
                )
        elif decision in STATUS_BY_DECISION and status != STATUS_BY_DECISION[decision]:
            _record_issue(
                codes,
                errors,
                E01_STATUS_DECISION_MISMATCH,
                f"Inconsistência entre decision={decision!r} e status={raw_status!r}; "
                f"esperado status={STATUS_BY_DECISION[decision]!r}.",
            )

        if is_approval_attempt:
            if tutorial_read is not True:
                _record_issue(
                    codes,
                    errors,
                    E01_UNCONFIRMED_TUTORIAL_READ,
                    "Aprovação exige confirmação booleana explícita 'tutorial_read: true'.",
                )
                _record_issue(
                    codes,
                    errors,
                    E01_IMPLICIT_APPROVAL_SUBTEXT,
                    "Bloqueada aprovação implícita sem confirmação explícita de leitura do tutorial.",
                )
            if not _is_non_empty_str(tutorial_reference) or _is_placeholder_text(
                tutorial_reference
            ):
                _record_issue(
                    codes,
                    errors,
                    E01_MISSING_REFERENCES,
                    "Aprovação exige 'tutorial_reference' preenchido e sem placeholders.",
                )
            if not _is_non_empty_str(human_record_reference) or _is_placeholder_text(
                human_record_reference
            ):
                _record_issue(
                    codes,
                    errors,
                    E01_MISSING_REFERENCES,
                    "Aprovação exige 'human_record_reference' vinculando a evidência humana.",
                )
        elif not isinstance(tutorial_read, bool):
            _record_issue(
                codes,
                errors,
                E01_UNCONFIRMED_TUTORIAL_READ,
                "Decisões finais exigem 'tutorial_read' booleano explícito (true ou false).",
            )

        if not _is_valid_iso8601_with_tz(reviewed_at):
            _record_issue(
                codes,
                errors,
                E01_MISSING_OR_INVALID_REVIEWED_AT,
                "Decisões finais exigem 'reviewed_at' em ISO-8601 com fuso horário explícito "
                "(ex.: '2026-10-21T15:30:00Z').",
            )
            if is_approval_attempt:
                _record_issue(
                    codes,
                    errors,
                    E01_IMPLICIT_APPROVAL_SUBTEXT,
                    "Bloqueada aprovação sem carimbo temporal ISO-8601 com fuso explícito.",
                )

        if not _is_non_empty_str(expected_hash_source) or _is_placeholder_text(
            expected_hash_source
        ):
            _record_issue(
                codes,
                errors,
                E01_MISSING_EXPECTED_HASH_SOURCE,
                "Decisões finais exigem 'expected_hash_source' não vazio e sem placeholders.",
            )
            if is_approval_attempt:
                _record_issue(
                    codes,
                    errors,
                    E01_IMPLICIT_APPROVAL_SUBTEXT,
                    "Bloqueada aprovação sem origem explícita do hash esperado ('expected_hash_source').",
                )

        if (
            not _is_non_empty_str(observations)
            or len(observations.strip()) < MIN_OBSERVATIONS_LENGTH
            or _is_placeholder_text(observations)
        ):
            _record_issue(
                codes,
                errors,
                E01_INSUFFICIENT_OBSERVATIONS,
                f"Decisões finais exigem 'observations' substantivas (>= {MIN_OBSERVATIONS_LENGTH} "
                "caracteres úteis e sem placeholders).",
            )
        elif _has_unnegated_scope_promotion(observations):
            _record_issue(
                codes,
                errors,
                E01_SCOPE_PROMOTION_BLOCKED,
                "Revisão documental não pode ser promovida implicitamente para aprovação do "
                "ensaio técnico ou certificação de segurança.",
            )

        if _has_unnegated_scope_promotion(human_record_reference):
            _record_issue(
                codes,
                errors,
                E01_SCOPE_PROMOTION_BLOCKED,
                "Referência humana tenta promover revisão documental para aprovação de ensaio "
                "técnico ou certificação de segurança.",
            )

    return ReviewValidationResult(
        valid=not codes,
        status=status,
        decision=decision,
        is_pending=is_pending,
        reason_codes=tuple(codes),
        errors=tuple(errors),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador fail-closed de registros de revisão de operador E01 "
            "(config/e01-operator-review-template.json)."
        )
    )
    parser.add_argument(
        "review_path",
        type=Path,
        help="Caminho para o arquivo JSON do registro de revisão de operador E01.",
    )
    parser.add_argument(
        "--allow-pending",
        action="store_true",
        help=(
            "Permite registros ainda em PENDING_HUMAN_REVIEW (ex.: o modelo congelado), "
            "sem promover aprovação e mantendo validação estrutural e de conflito de papéis."
        ),
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emite o resultado estruturado em JSON na saída padrão.",
    )
    return parser


def parse_strict_json_object(raw: str | bytes) -> dict[str, Any]:
    """Interpreta um objeto JSON estrito (F0.1) a partir de str ou bytes UTF-8."""
    if isinstance(raw, bytes):
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("A entrada JSON deve ser UTF-8 válido.") from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("A entrada JSON deve ser UTF-8 válido sem surrogates.") from exc
        decoded = raw
    else:
        raise ValueError("A entrada JSON deve ser str ou bytes.")

    def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for key, value in pairs:
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "Chave de objeto JSON contém UTF-8 inválido ou surrogate solitário."
                ) from exc
            nfc_key = unicodedata.normalize("NFC", key)
            if key in result:
                raise ValueError(f"Chave JSON duplicada detectada: {key!r}.")
            if nfc_key in seen_nfc:
                raise ValueError(f"Chave JSON duplicada após normalização NFC detectada: {key!r}.")
            seen_nfc.add(nfc_key)
            result[key] = value
        return result

    def _reject_nonfinite(token: str) -> Any:
        raise ValueError(f"Constante numérica JSON não-finita não permitida: {token!r}.")

    def _parse_finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"Overflow de ponto flutuante JSON não-finito: {token!r}.")
        return value

    parsed = json.loads(
        decoded,
        object_pairs_hook=_unique_object_pairs,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_finite_float,
    )

    stack: list[Any] = [parsed]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "String JSON decodificada contém UTF-8 inválido ou surrogate solitário."
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)

    if not isinstance(parsed, dict):
        raise ValueError("O registro deve ser um objeto JSON (mapeamento chave-valor).")
    return parsed


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do validador de revisão de operador E01."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        raw_bytes = args.review_path.read_bytes()
        payload = parse_strict_json_object(raw_bytes)
    except (OSError, ValueError) as exc:
        result = ReviewValidationResult(
            valid=False,
            status=None,
            decision=None,
            is_pending=False,
            reason_codes=(E01_INVALID_SCHEMA,),
            errors=(f"Falha ao ler ou interpretar JSON em '{args.review_path}': {exc}",),
        )
    else:
        result = validate_operator_review(payload, allow_pending=args.allow_pending)

    if args.as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    elif result.valid:
        state_label = "PENDENTE (permitido por --allow-pending)" if result.is_pending else "VÁLIDO"
        print(
            f"[OK] Registro E01 {state_label}: status={result.status}, decision={result.decision}"
        )
    else:
        print(
            f"[ERRO] Registro E01 rejeitado (fail-closed): códigos={', '.join(result.reason_codes)}",
            file=sys.stderr,
        )
        for err in result.errors:
            print(f"  - {err}", file=sys.stderr)

    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
