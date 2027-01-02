"""Marcadores compartilhados de placeholder e texto degenerado para validadores em `scripts/`.

Módulo utilitário puro (apenas biblioteca padrão Python) compartilhado entre
`scripts/check_adr_epistemic.py` e `scripts/validate_e01_operator_review.py`.
Scripts com contrato standalone isolado (como `scripts/grade_external_citation_review.py`)
não devem ser acoplados a este módulo.
"""

from __future__ import annotations

import re

PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "tba",
        "tbc",
        "wip",
        "fixme",
        "xxx",
        "n/a",
        "na",
        "ok",
        "lgtm",
        "none",
        "null",
        "nil",
        "unknown",
        "desconhecido",
        "desconhecida",
        "indefinido",
        "indefinida",
        "placeholder",
        "sem observações",
        "sem observacoes",
        "nenhuma",
        "nenhum",
        "a definir",
        "em breve",
        "coming soon",
        "to be determined",
        "to be decided",
        "to be defined",
        "não aplicável",
        "nao aplicavel",
        "pendente",
        "pending",
        "teste",
        "test",
        "...",
        "---",
    }
)

# Prefixo estrito para identificadores e campos estruturados (ex.: revisão E01).
PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:todo|tbd|tba|tbc|fixme|xxx|placeholder|wip|preencher|a\s+definir)\b",
    re.IGNORECASE,
)

# Prefixo seguro para prosa em pt-BR (ex.: seções Markdown de ADRs):
# evita falso positivo na palavra portuguesa "todo/Todo" ("todo ADR...", "Todo o sistema..."),
# exigindo "TODO" em caixa alta ou separador explícito (":", "-", "—", "/", "(", "[").
_PLACEHOLDER_PROSE_COMMON_PREFIX_RE = re.compile(
    r"^(?:tbd|tba|tbc|fixme|xxx|placeholder|wip|preencher|a\s+definir)\b",
    re.IGNORECASE,
)
_PLACEHOLDER_TODO_PUNCT_PREFIX_RE = re.compile(
    r"^todo\s*(?:[:\-—/(\[]|$)",
    re.IGNORECASE,
)
_PLACEHOLDER_TODO_UPPER_PREFIX_RE = re.compile(r"^TODO\b")

_WRAPPER_DELIMITERS_RE = re.compile(r"^[\[\(<\*_`\"']+|[\]\)>\*_`\"']+$")


def normalize_placeholder_candidate(value: str) -> str:
    """Normaliza espaços e caixa para comparação determinística de placeholders."""
    return re.sub(r"\s+", " ", value.strip()).casefold()


def unwrap_placeholder_candidate(value: str) -> str:
    """Remove delimitadores externos comuns (colchetes, parênteses, ênfase Markdown)."""
    return _WRAPPER_DELIMITERS_RE.sub("", value.strip()).strip()


def is_degenerate_text(value: str) -> bool:
    """Retorna True para texto vazio, apenas pontuação ou repetitivo de baixa entropia."""
    compact = re.sub(r"\s+", "", value.strip()).casefold()
    if not compact:
        return True
    if not any(ch.isalnum() for ch in compact):
        return True
    if len(set(compact)) <= 1 or (len(compact) >= 8 and len(set(compact)) <= 3):
        return True
    return False


def _matches_prose_placeholder_prefix(raw_candidate: str) -> bool:
    if _PLACEHOLDER_PROSE_COMMON_PREFIX_RE.search(raw_candidate):
        return True
    if _PLACEHOLDER_TODO_PUNCT_PREFIX_RE.search(raw_candidate):
        return True
    if _PLACEHOLDER_TODO_UPPER_PREFIX_RE.search(raw_candidate):
        return True
    return False


def is_placeholder_identifier(value: str) -> bool:
    """Retorna True quando um identificador ou metadado curto é vazio, degenerado ou placeholder."""
    stripped = normalize_placeholder_candidate(value)
    if not stripped:
        return True
    unwrapped = unwrap_placeholder_candidate(stripped)
    for candidate in (stripped, unwrapped):
        if not candidate or candidate in PLACEHOLDER_EXACT:
            return True
        if PLACEHOLDER_PREFIX_RE.search(candidate):
            return True
    if is_degenerate_text(stripped):
        return True
    return False


def is_placeholder_text(value: str, *, allow_portuguese_todo: bool = False) -> bool:
    """Retorna True quando um texto livre consiste em placeholder ou preenchimento degenerado."""
    raw_trimmed = re.sub(r"\s+", " ", value.strip())
    if not raw_trimmed:
        return True
    raw_unwrapped = unwrap_placeholder_candidate(raw_trimmed)

    for raw_candidate in (raw_trimmed, raw_unwrapped):
        normalized = raw_candidate.casefold()
        if not normalized or normalized in PLACEHOLDER_EXACT:
            return True
        if allow_portuguese_todo:
            if _matches_prose_placeholder_prefix(raw_candidate):
                return True
        elif PLACEHOLDER_PREFIX_RE.search(normalized):
            return True

    if is_degenerate_text(raw_trimmed):
        return True
    return False
