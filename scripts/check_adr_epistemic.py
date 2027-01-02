#!/usr/bin/env python3
"""Validador ratchet de completude epistêmica de ADRs.

Bloqueia ADRs novos ou modificados que sejam stubs (<800B) ou omitam qualquer
uma das 5 cláusulas epistêmicas obrigatórias:
1. Alternativas Rejeitadas
2. Premissas & Incertezas
3. Tensões / Paradoxos Aceitos
4. Critério de Falsificação / Gatilho de Revisão
5. Responsável pela Revisão
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from placeholder_markers import is_degenerate_text, is_placeholder_text  # noqa: E402

ADR_DIR_REL_PATH = "docs/adr"
ADR_TEMPLATE_REL_PATH = "docs/adr/0000-template.md"
STUB_BYTE_THRESHOLD = 800

# Apenas os 9 ADRs históricos selados byte a byte em MANIFEST.sha256 (ADR-021)
# permanecem como stubs imutáveis (<800B) em docs/adr/; sua completude epistêmica
# é validada via addenda em docs/selados/ (SEALED_ADR_COMPANION_DOCS), zerando
# o teto de ADRs incompletos.
DEFAULT_MAX_STUBS = 9
DEFAULT_MAX_INCOMPLETE = 0

ADR_FILENAME_RE = re.compile(r"^ADR-[A-Za-z0-9_-]+\.md$")
ADR_ID_RE = re.compile(r"^(ADR-\d+)\b", re.IGNORECASE)
MARKDOWN_HEADING_RE = re.compile(r"^(#{2,3})\s+(.+?)\s*$")
ANY_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
PLACEHOLDER_MARKER_CI_RE = re.compile(
    r"\b(?:tbd|fixme|wip|placeholder|a\s+definir|pendente|preencher)\b"
    r"|\bn\s*/\s*a\b"
    r"|\btodo(?=\s*[:\-—\]\)>]|$)",
    re.IGNORECASE,
)
PLACEHOLDER_MARKER_UPPER_TODO_RE = re.compile(r"\bTODO\b")
MARKDOWN_LABEL_PREFIX_RE = re.compile(
    r"^(?:\*\*[^*]{1,80}:\*\*|\*\*[^*]{1,80}\*\*\s*:|[^:\n]{1,60}:)\s*(.+)$"
)
_MARKDOWN_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*+>]+|\d+[.)])\s+")
_MARKDOWN_BOLD_LABEL_RE = re.compile(r"^(?:\*\*[^*]+:\*\*|__[^_]+:__)\s*")
ADR_STRATEGIC_SCOPE_LINE_RE = re.compile(
    r"^\s*(?:\*\*)?(?:strategic_scope|escopo[\s_-]+estrat[eé]gico)(?:\*\*)?\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
STRATEGIC_ADR_SCOPES: frozenset[str] = frozenset({"institutional"})
GEOPOLITICAL_POWER_SECTION_LABEL = "Contexto Geopolítico, Histórico e de Sistemas de Poder"

REQUIRED_GEOPOLITICAL_AXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Exposição geopolítica e conflito de leis",
        (
            "geopolítica",
            "geopolitica",
            "conflito de leis",
            "jurisdição",
            "jurisdicao",
            "sanções",
            "sancoes",
        ),
    ),
    (
        "Filosofia política e sistemas de poder",
        (
            "filosofia política",
            "filosofia politica",
            "sistemas de poder",
            "captura institucional",
            "separação de poderes",
            "separacao de poderes",
            "poder de veto",
        ),
    ),
    (
        "Precedentes históricos",
        (
            "precedentes históricos",
            "precedentes historicos",
            "história militar",
            "historia militar",
            "história econômica",
            "historia economica",
            "macro-histórica",
            "macro-historica",
            "dependência de trajetória",
            "dependencia de trajetoria",
        ),
    ),
    (
        "Dinâmica sociológica e antropológica",
        (
            "sociológica",
            "sociologica",
            "antropológica",
            "antropologica",
            "principal-agente",
            "incentivos organizacionais",
            "assimetria de poder",
            "confiança institucional",
            "confianca institucional",
        ),
    ),
)

REQUIRED_EPISTEMIC_CLAUSES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Alternativas Rejeitadas",
        ("alternativas rejeitadas", "alternativas", "rejected alternatives"),
    ),
    (
        "Premissas & Incertezas",
        ("premissas & incertezas", "premissas e incertezas", "incertezas", "assumptions"),
    ),
    (
        "Tensões / Paradoxos Aceitos",
        (
            "tensões / paradoxos aceitos",
            "tensoes / paradoxos aceitos",
            "tensões",
            "tensoes",
            "paradoxos",
            "trade-offs aceitos",
        ),
    ),
    (
        "Critério de Falsificação / Gatilho de Revisão",
        (
            "critério de falsificação",
            "criterio de falsificacao",
            "falsificação",
            "falsificacao",
            "gatilho de revisão",
            "gatilho de revisao",
            "gatilho objetivo de revisão",
            "falsification",
        ),
    ),
    (
        "Responsável pela Revisão",
        (
            "responsável pela revisão",
            "responsavel pela revisao",
            "responsável",
            "responsavel",
            "review owner",
        ),
    ),
)

# Exclusivamente os 9 ADRs históricos selados byte a byte em MANIFEST.sha256
# (ADR-022..030, imutáveis conforme ADR-021) permanecem isentos. Todos os demais
# ADRs editáveis (ADR-001..021, ADR-031+) são validados em modo estrito.
LEGACY_EPISTEMIC_EXEMPT_ADRS: frozenset[str] = frozenset(
    {
        "docs/adr/ADR-022-append-only-via-revoke-and-trigger.md",
        "docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md",
        "docs/adr/ADR-024-partitioning-deferred.md",
        "docs/adr/ADR-025-mmr-checkpoint.md",
        "docs/adr/ADR-026-cqrs-materialized-views.md",
        "docs/adr/ADR-027-mcp-as-primary-surface.md",
        "docs/adr/ADR-028-cosign-as-container-bridge.md",
        "docs/adr/ADR-029-wormgraph-as-substrate.md",
        "docs/adr/ADR-030-golden-vectors-independence.md",
    }
)


# Mapeamento canônico entre os 9 ADRs selados em MANIFEST.sha256 (ADR-022..030)
# e seus documentos complementares em docs/selados/ contendo os addenda epistêmicos.
SEALED_ADR_COMPANION_DOCS: dict[str, str] = {
    "docs/adr/ADR-022-append-only-via-revoke-and-trigger.md": "docs/selados/storage-sql.md",
    "docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md": "docs/selados/storage-sql.md",
    "docs/adr/ADR-024-partitioning-deferred.md": "docs/selados/storage-sql.md",
    "docs/adr/ADR-025-mmr-checkpoint.md": "docs/selados/storage-sql.md",
    "docs/adr/ADR-026-cqrs-materialized-views.md": "docs/selados/storage-sql.md",
    "docs/adr/ADR-027-mcp-as-primary-surface.md": "docs/selados/verification-docs.md",
    "docs/adr/ADR-028-cosign-as-container-bridge.md": "docs/selados/verification-docs.md",
    "docs/adr/ADR-029-wormgraph-as-substrate.md": "docs/selados/verification-docs.md",
    "docs/adr/ADR-030-golden-vectors-independence.md": "docs/selados/verification-docs.md",
}


@dataclass(frozen=True)
class AdrEpistemicResult:
    """Resultado da avaliação epistêmica de um único arquivo ADR."""

    rel_path: str
    byte_size: int
    is_stub: bool
    missing_clauses: tuple[str, ...]
    empty_clauses: tuple[str, ...]
    companion_path: str | None = None
    is_institutional: bool = False
    missing_geopolitical_axes: tuple[str, ...] = ()

    @property
    def is_complete(self) -> bool:
        if self.companion_path is not None:
            return (
                not self.missing_clauses
                and not self.empty_clauses
                and not self.missing_geopolitical_axes
            )
        return (
            not self.is_stub
            and not self.missing_clauses
            and not self.empty_clauses
            and not self.missing_geopolitical_axes
        )


@dataclass(frozen=True)
class AdrEpistemicReport:
    """Relatório agregado da validação ratchet de ADRs."""

    results: tuple[AdrEpistemicResult, ...]
    errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def total_adrs(self) -> int:
        return len(self.results)

    @property
    def complete_adrs(self) -> int:
        return sum(1 for item in self.results if item.is_complete)

    @property
    def stub_count(self) -> int:
        return sum(1 for item in self.results if item.is_stub)

    @property
    def completeness_ratio(self) -> float:
        if not self.results:
            return 1.0
        return self.complete_adrs / self.total_adrs


def _parse_markdown_sections(text: str, *, max_level: int = 3) -> list[tuple[str, str]]:
    """Extrai pares (cabeçalho_normalizado, corpo) para seções ##.. até max_level fora de código."""
    sections: list[tuple[str, list[str]]] = []
    in_fence = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            if sections:
                sections[-1][1].append(raw_line)
            continue
        if not in_fence:
            heading_match = ANY_HEADING_RE.match(raw_line)
            if heading_match and 2 <= len(heading_match.group(1)) <= max_level:
                heading_text = heading_match.group(2).strip().lower()
                sections.append((heading_text, []))
                continue
        if sections:
            sections[-1][1].append(raw_line)
    return [(heading, "\n".join(body_lines)) for heading, body_lines in sections]


def _strip_placeholder_framing(text: str) -> str:
    return text.strip(" \t\r\n-*>`*_~[]()<>\"'")


def _starts_with_placeholder_marker(text: str) -> bool:
    candidate = _strip_placeholder_framing(text)
    if not candidate:
        return True
    if PLACEHOLDER_MARKER_CI_RE.match(candidate) is not None:
        return True
    return PLACEHOLDER_MARKER_UPPER_TODO_RE.match(candidate) is not None


def _has_low_entropy_chars(text: str) -> bool:
    alnum_chars = [ch for ch in text.casefold() if ch.isalnum()]
    if not alnum_chars:
        return True
    if len(set(alnum_chars)) < 3:
        return True
    if len(alnum_chars) >= 8:
        most_common = max(Counter(alnum_chars).values())
        if most_common / len(alnum_chars) >= 0.75:
            return True
    return False


def _is_placeholder_fragment(fragment: str) -> bool:
    stripped = fragment.strip()
    if not stripped or _has_low_entropy_chars(stripped):
        return True
    if _starts_with_placeholder_marker(stripped):
        return True
    without_markers = PLACEHOLDER_MARKER_UPPER_TODO_RE.sub(
        "", PLACEHOLDER_MARKER_CI_RE.sub("", stripped)
    )
    if without_markers != stripped:
        remaining_alnum = sum(1 for ch in without_markers if ch.isalnum())
        if remaining_alnum < 10:
            return True
    return False


def _extract_substantive_line(raw_line: str) -> str:
    """Extrai o conteúdo útil de uma linha Markdown, descartando marcadores e placeholders."""
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    candidate = _MARKDOWN_LIST_PREFIX_RE.sub("", stripped)
    candidate = _MARKDOWN_BOLD_LABEL_RE.sub("", candidate)
    candidate = candidate.strip(" -*>\t`")
    if not candidate:
        return ""
    if is_placeholder_text(candidate, allow_portuguese_todo=True):
        return ""
    return candidate


def is_placeholder_clause_body(text: str) -> bool:
    """Retorna True se o corpo de uma cláusula for placeholder ou baixa entropia."""
    cleaned = HTML_COMMENT_RE.sub("", text)
    non_empty_lines = [
        extracted for line in cleaned.splitlines() if (extracted := _extract_substantive_line(line))
    ]
    if not non_empty_lines:
        return True

    joined = " ".join(non_empty_lines)
    if (
        is_degenerate_text(joined)
        or is_placeholder_text(joined, allow_portuguese_todo=True)
        or _is_placeholder_fragment(joined)
    ):
        return True

    for line in non_empty_lines:
        label_match = MARKDOWN_LABEL_PREFIX_RE.match(line)
        candidate = label_match.group(1) if label_match is not None else line
        if not _is_placeholder_fragment(candidate):
            return False
    return True


def _has_substantive_content(body: str) -> bool:
    """Verifica se o corpo de uma seção possui conteúdo substantivo não vazio e sem placeholders."""
    cleaned = HTML_COMMENT_RE.sub("", body)
    substantive_lines = [
        extracted for line in cleaned.splitlines() if (extracted := _extract_substantive_line(line))
    ]
    joined = " ".join(substantive_lines)
    if len(joined) < 10:
        return False
    if is_degenerate_text(joined):
        return False
    if is_placeholder_text(joined, allow_portuguese_todo=True):
        return False
    return not is_placeholder_clause_body(body)


def has_institutional_strategic_scope(text: str) -> bool:
    """Retorna True se o ADR declarar strategic_scope: institutional fora de blocos de código."""
    in_fence = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        scope_match = ADR_STRATEGIC_SCOPE_LINE_RE.match(raw_line)
        if scope_match:
            raw_scopes = re.split(r"[\s,;|]+", scope_match.group(1).strip().strip("*_`"))
            if any(token.lower() in STRATEGIC_ADR_SCOPES for token in raw_scopes if token):
                return True
    return False


def has_geopolitical_power_heading(heading: str) -> bool:
    """Retorna True se o cabeçalho corresponder à seção de contexto geopolítico e poder."""
    normalized = heading.strip().lower()
    return (
        "geopolítico" in normalized or "geopolitico" in normalized
    ) and "sistemas de poder" in normalized


def missing_geopolitical_axes(section_body: str) -> tuple[str, ...]:
    """Retorna os eixos obrigatórios ausentes no corpo da seção geopolítica e de poder."""
    normalized = HTML_COMMENT_RE.sub("", section_body).lower()
    missing: list[str] = []
    for axis_label, keywords in REQUIRED_GEOPOLITICAL_AXES:
        if not any(keyword in normalized for keyword in keywords):
            missing.append(axis_label)
    return tuple(missing)


def _extract_geopolitical_power_bodies(text: str) -> list[str]:
    """Extrai o corpo completo da seção de contexto geopolítico (H2 preferencial, H3 fallback)."""
    h2_sections = _parse_markdown_sections(text, max_level=2)
    h2_bodies = [body for heading, body in h2_sections if has_geopolitical_power_heading(heading)]
    if h2_bodies:
        return h2_bodies
    h3_sections = _parse_markdown_sections(text, max_level=3)
    return [body for heading, body in h3_sections if has_geopolitical_power_heading(heading)]


def _adr_id_from_rel_path(rel_path: str) -> str:
    stem = Path(rel_path).stem
    match = ADR_ID_RE.match(stem)
    return match.group(1).upper() if match else stem


def extract_sealed_adr_addendum(companion_text: str, adr_id: str) -> str | None:
    """Extrai a subseção de addendum epistêmico de um ADR selado no guia complementar."""
    id_re = re.compile(rf"\b{re.escape(adr_id)}\b", re.IGNORECASE)
    in_fence = False
    captured: list[str] = []
    target_level: int | None = None

    for raw_line in companion_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            if target_level is not None:
                captured.append(raw_line)
            continue

        if not in_fence:
            heading_match = ANY_HEADING_RE.match(raw_line)
            if heading_match:
                level = len(heading_match.group(1))
                heading_text = heading_match.group(2).strip()
                if target_level is None:
                    if 2 <= level <= 3 and id_re.search(heading_text):
                        target_level = level
                        captured.append(raw_line)
                    continue
                if level <= target_level:
                    break

        if target_level is not None:
            captured.append(raw_line)

    if not captured:
        return None
    return "\n".join(captured).strip()


def evaluate_sealed_adr_companion(
    rel_path: str,
    text: str,
    companion_rel: str,
    addendum_text: str | None,
) -> AdrEpistemicResult:
    """Avalia as 5 cláusulas epistêmicas de um ADR selado a partir do addendum em docs/selados/."""
    byte_size = len(text.encode("utf-8"))
    is_stub = byte_size < STUB_BYTE_THRESHOLD
    if addendum_text is None:
        return AdrEpistemicResult(
            rel_path=rel_path,
            byte_size=byte_size,
            is_stub=is_stub,
            missing_clauses=tuple(label for label, _ in REQUIRED_EPISTEMIC_CLAUSES),
            empty_clauses=(),
            companion_path=companion_rel,
        )

    sections = _parse_markdown_sections(addendum_text, max_level=4)
    missing_clauses: list[str] = []
    empty_clauses: list[str] = []
    for label, keywords in REQUIRED_EPISTEMIC_CLAUSES:
        matched_bodies = [
            body for heading, body in sections if any(keyword in heading for keyword in keywords)
        ]
        if not matched_bodies:
            missing_clauses.append(label)
        elif not any(_has_substantive_content(body) for body in matched_bodies):
            empty_clauses.append(label)

    return AdrEpistemicResult(
        rel_path=rel_path,
        byte_size=byte_size,
        is_stub=is_stub,
        missing_clauses=tuple(missing_clauses),
        empty_clauses=tuple(empty_clauses),
        companion_path=companion_rel,
    )


def evaluate_adr_epistemic(rel_path: str, text: str) -> AdrEpistemicResult:
    """Avalia tamanho mínimo, cláusulas epistêmicas e contexto geopolítico institucional."""
    byte_size = len(text.encode("utf-8"))
    is_stub = byte_size < STUB_BYTE_THRESHOLD
    sections = _parse_markdown_sections(text)

    missing_clauses: list[str] = []
    empty_clauses: list[str] = []

    for label, keywords in REQUIRED_EPISTEMIC_CLAUSES:
        matched_bodies = [
            body for heading, body in sections if any(keyword in heading for keyword in keywords)
        ]
        if not matched_bodies:
            missing_clauses.append(label)
        elif not any(_has_substantive_content(body) for body in matched_bodies):
            empty_clauses.append(label)

    is_institutional = has_institutional_strategic_scope(text)
    missing_axes: tuple[str, ...] = ()
    if is_institutional:
        geo_bodies = _extract_geopolitical_power_bodies(text)
        if not geo_bodies:
            missing_clauses.append(GEOPOLITICAL_POWER_SECTION_LABEL)
        elif not any(_has_substantive_content(body) for body in geo_bodies):
            empty_clauses.append(GEOPOLITICAL_POWER_SECTION_LABEL)
        else:
            missing_axes = missing_geopolitical_axes("\n".join(geo_bodies))

    return AdrEpistemicResult(
        rel_path=rel_path,
        byte_size=byte_size,
        is_stub=is_stub,
        missing_clauses=tuple(missing_clauses),
        empty_clauses=tuple(empty_clauses),
        is_institutional=is_institutional,
        missing_geopolitical_axes=missing_axes,
    )


def validate_adr_template(template_text: str, rel_path: str = ADR_TEMPLATE_REL_PATH) -> list[str]:
    """Valida que o template de ADR declara as 5 cláusulas e a seção geopolítica institucional."""
    errors: list[str] = []
    sections = _parse_markdown_sections(template_text)
    headings = [heading for heading, _ in sections]
    for label, keywords in REQUIRED_EPISTEMIC_CLAUSES:
        if not any(any(keyword in heading for keyword in keywords) for heading in headings):
            errors.append(
                f"adr_epistemic: template {rel_path} omite cláusula obrigatória '## {label}'"
            )
    if has_institutional_strategic_scope(template_text):
        geo_bodies = _extract_geopolitical_power_bodies(template_text)
        if not geo_bodies:
            errors.append(
                f"adr_epistemic: template {rel_path} omite cláusula obrigatória "
                f"'## {GEOPOLITICAL_POWER_SECTION_LABEL}'"
            )
        else:
            for axis in missing_geopolitical_axes("\n".join(geo_bodies)):
                errors.append(
                    f"adr_epistemic: template {rel_path} omite eixo obrigatório '{axis}' em "
                    f"'## {GEOPOLITICAL_POWER_SECTION_LABEL}'"
                )
    return errors


def _discover_adrs(root_resolved: Path, adr_dir: str) -> list[Path]:
    target = (root_resolved / adr_dir).resolve()
    if not target.is_dir():
        return []
    return sorted(p for p in target.iterdir() if p.is_file() and ADR_FILENAME_RE.match(p.name))


def _git_changed_files(root_resolved: Path, base_ref: str) -> frozenset[str]:
    """Retorna arquivos adicionados ou modificados em relação a base_ref."""
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=AM", f"{base_ref}...HEAD"],
        cwd=root_resolved,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return frozenset()
    return frozenset(line.strip() for line in proc.stdout.splitlines() if line.strip())


def check_adr_epistemic(
    root: Path = ROOT,
    *,
    adr_dir: str = ADR_DIR_REL_PATH,
    template_path: str | None = ADR_TEMPLATE_REL_PATH,
    legacy_exempt: frozenset[str] = LEGACY_EPISTEMIC_EXEMPT_ADRS,
    sealed_companion_docs: Mapping[str, str] | None = None,
    changed_files: frozenset[str] = frozenset(),
    max_stubs: int | None = DEFAULT_MAX_STUBS,
    max_incomplete: int | None = DEFAULT_MAX_INCOMPLETE,
    allow_empty: bool = False,
) -> AdrEpistemicReport:
    """Executa a validação ratchet de completude epistêmica sobre um diretório de ADRs."""
    root_resolved = Path(root).resolve()
    errors: list[str] = []
    companion_map = (
        SEALED_ADR_COMPANION_DOCS if sealed_companion_docs is None else sealed_companion_docs
    )
    companion_cache: dict[str, str | None] = {}

    if template_path is not None:
        tpl_file = root_resolved / template_path
        if not tpl_file.is_file():
            errors.append(f"adr_epistemic: template obrigatório ausente: {template_path}")
        else:
            errors.extend(
                validate_adr_template(tpl_file.read_text(encoding="utf-8"), rel_path=template_path)
            )

    adr_files = _discover_adrs(root_resolved, adr_dir)
    if not adr_files:
        if not allow_empty:
            errors.append(f"adr_epistemic: nenhum ADR encontrado em {adr_dir}")
        return AdrEpistemicReport(results=(), errors=tuple(errors))

    normalized_changed = frozenset(Path(p).as_posix() for p in changed_files)
    results: list[AdrEpistemicResult] = []

    for adr_file in adr_files:
        rel_path = adr_file.relative_to(root_resolved).as_posix()
        text = adr_file.read_text(encoding="utf-8")

        if (
            rel_path in legacy_exempt
            and rel_path not in normalized_changed
            and rel_path in companion_map
        ):
            companion_rel = companion_map[rel_path]
            if companion_rel not in companion_cache:
                companion_file = root_resolved / companion_rel
                companion_cache[companion_rel] = (
                    companion_file.read_text(encoding="utf-8") if companion_file.is_file() else None
                )
            companion_text = companion_cache[companion_rel]
            adr_id = _adr_id_from_rel_path(rel_path)
            if companion_text is None:
                addendum_text = None
                errors.append(
                    f"adr_epistemic: documento complementar ausente para {rel_path}: {companion_rel}"
                )
            else:
                addendum_text = extract_sealed_adr_addendum(companion_text, adr_id)
                if addendum_text is None:
                    errors.append(
                        f"adr_epistemic: {companion_rel} omite seção de addendum epistêmico "
                        f"para {adr_id} ({rel_path})"
                    )
            res = evaluate_sealed_adr_companion(rel_path, text, companion_rel, addendum_text)
            results.append(res)
            if addendum_text is not None:
                for clause in res.missing_clauses:
                    errors.append(
                        f"adr_epistemic: {companion_rel} ({adr_id}) omite cláusula obrigatória "
                        f"'#### {clause}'"
                    )
                for clause in res.empty_clauses:
                    errors.append(
                        f"adr_epistemic: {companion_rel} ({adr_id}) possui cláusula obrigatória "
                        f"vazia '#### {clause}'"
                    )
            continue

        res = evaluate_adr_epistemic(rel_path, text)
        results.append(res)

        strict_target = (rel_path not in legacy_exempt) or (rel_path in normalized_changed)
        if strict_target:
            if res.is_stub:
                errors.append(
                    f"adr_epistemic: {rel_path} é stub ({res.byte_size}B <{STUB_BYTE_THRESHOLD}B)"
                )
            for clause in res.missing_clauses:
                errors.append(f"adr_epistemic: {rel_path} omite cláusula obrigatória '## {clause}'")
            for clause in res.empty_clauses:
                errors.append(
                    f"adr_epistemic: {rel_path} possui cláusula obrigatória vazia '## {clause}'"
                )
            for axis in res.missing_geopolitical_axes:
                errors.append(
                    f"adr_epistemic: {rel_path} omite eixo obrigatório '{axis}' em "
                    f"'## {GEOPOLITICAL_POWER_SECTION_LABEL}'"
                )

    report = AdrEpistemicReport(results=tuple(results), errors=tuple(errors))

    ratchet_errors: list[str] = list(errors)
    if max_stubs is not None and report.stub_count > max_stubs:
        ratchet_errors.append(
            f"adr_epistemic: teto ratchet de stubs excedido ({report.stub_count} > {max_stubs})"
        )

    incomplete_count = report.total_adrs - report.complete_adrs
    if max_incomplete is not None and incomplete_count > max_incomplete:
        ratchet_errors.append(
            f"adr_epistemic: teto ratchet de ADRs incompletos excedido "
            f"({incomplete_count} > {max_incomplete})"
        )

    return AdrEpistemicReport(results=tuple(results), errors=tuple(ratchet_errors))


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validador ratchet de completude epistêmica de ADRs."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Raiz do repositório a auditar (padrão: raiz de arkhe-chain).",
    )
    parser.add_argument(
        "--adr-dir",
        default=ADR_DIR_REL_PATH,
        help="Diretório relativo de ADRs (padrão: docs/adr).",
    )
    parser.add_argument(
        "--template-path",
        default=ADR_TEMPLATE_REL_PATH,
        help="Caminho relativo do template de ADR (padrão: docs/adr/0000-template.md).",
    )
    parser.add_argument(
        "--skip-template",
        action="store_true",
        help="Não valida o template de ADR (útil ao auditar repositórios consumidores).",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Ref git base para exigir 100%% em ADRs novos/modificados (ex.: origin/main).",
    )
    parser.add_argument(
        "--changed-file",
        action="append",
        default=[],
        help="Caminho relativo explicitamente tratado como alterado/novo (pode repetir).",
    )
    parser.add_argument(
        "--max-stubs",
        type=int,
        default=DEFAULT_MAX_STUBS,
        help=f"Teto ratchet de stubs <{STUB_BYTE_THRESHOLD}B (padrão: {DEFAULT_MAX_STUBS}).",
    )
    parser.add_argument(
        "--max-incomplete",
        type=int,
        default=DEFAULT_MAX_INCOMPLETE,
        help=f"Teto ratchet de ADRs incompletos (padrão: {DEFAULT_MAX_INCOMPLETE}).",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Permite diretório de ADRs ainda sem arquivos ADR-*.md (mantendo validação do template).",
    )
    parser.add_argument(
        "--no-legacy-exempt",
        action="store_true",
        help="Desativa isenção de legado e exige 100%% em todos os ADRs do diretório.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Imprime relatório estruturado em JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do validador epistêmico de ADRs."""
    args = _build_arg_parser().parse_args(argv)
    repo_root = args.repo_root.resolve()

    changed: set[str] = set(args.changed_file)
    base_ref = args.base_ref
    if base_ref is None and os.environ.get("GITHUB_BASE_REF"):
        base_ref = f"origin/{os.environ['GITHUB_BASE_REF']}"
    if base_ref:
        changed.update(_git_changed_files(repo_root, base_ref))

    use_default_exempt = (
        not args.no_legacy_exempt
        and args.adr_dir == ADR_DIR_REL_PATH
        and repo_root == ROOT.resolve()
    )
    legacy_exempt = LEGACY_EPISTEMIC_EXEMPT_ADRS if use_default_exempt else frozenset()
    sealed_companion_docs = SEALED_ADR_COMPANION_DOCS if use_default_exempt else {}

    report = check_adr_epistemic(
        repo_root,
        adr_dir=args.adr_dir,
        template_path=None if args.skip_template else args.template_path,
        legacy_exempt=legacy_exempt,
        sealed_companion_docs=sealed_companion_docs,
        changed_files=frozenset(changed),
        max_stubs=args.max_stubs,
        max_incomplete=args.max_incomplete,
        allow_empty=args.allow_empty,
    )

    if args.output_json:
        payload = {
            "adr_dir": args.adr_dir,
            "total_adrs": report.total_adrs,
            "complete_adrs": report.complete_adrs,
            "stub_count": report.stub_count,
            "adr_epistemic_completeness": round(report.completeness_ratio * 100.0, 2),
            "errors": list(report.errors),
            "adrs": [
                {
                    "path": item.rel_path,
                    "byte_size": item.byte_size,
                    "is_stub": item.is_stub,
                    "is_complete": item.is_complete,
                    "is_institutional": item.is_institutional,
                    "missing_clauses": list(item.missing_clauses),
                    "empty_clauses": list(item.empty_clauses),
                    **(
                        {"missing_geopolitical_axes": list(item.missing_geopolitical_axes)}
                        if item.missing_geopolitical_axes
                        else {}
                    ),
                    **({"companion_path": item.companion_path} if item.companion_path else {}),
                }
                for item in report.results
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        pct = report.completeness_ratio * 100.0
        status = "PASS" if not report.errors else "FAIL"
        print(
            f"{status} adr-epistemic-completeness: {report.complete_adrs}/{report.total_adrs} "
            f"({pct:.1f}%), stubs(<{STUB_BYTE_THRESHOLD}B)={report.stub_count}"
            f"/{args.max_stubs if args.max_stubs is not None else 'unbounded'}"
        )
        for err in report.errors:
            print(f"ERROR: {err}", file=sys.stderr)

    return 0 if not report.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
