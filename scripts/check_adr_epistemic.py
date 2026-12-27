#!/usr/bin/env python3
"""Contrato do validador ratchet de completude epistêmica de ADRs.

Bloqueia ADRs novos ou modificados que sejam stubs (<800B) ou omitam qualquer
uma das 5 cláusulas epistêmicas obrigatórias:
1. Alternativas Rejeitadas
2. Premissas & Incertezas
3. Tensões / Paradoxos Aceitos
4. Critério de Falsificação / Gatilho de Revisão
5. Responsável pela Revisão
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADR_DIR_REL_PATH = "docs/adr"
ADR_TEMPLATE_REL_PATH = "docs/adr/0000-template.md"
STUB_BYTE_THRESHOLD = 800

# Apenas os 9 ADRs históricos selados byte a byte em MANIFEST.sha256 (ADR-021)
# permanecem como stubs imutáveis (<800B) em arkhe-chain após a migração de ADR-011..017.
DEFAULT_MAX_STUBS = 9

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

# ADRs históricos anteriores à política epistêmica que ainda aguardam migração
# incremental (ou estão selados por MANIFEST.sha256 em ADR-022..030).
# ADR-011..017 foram migrados no primeiro lote e NÃO são isentos.
LEGACY_EPISTEMIC_EXEMPT_ADRS: frozenset[str] = frozenset(
    {
        "docs/adr/ADR-001-cognition-no-authority.md",
        "docs/adr/ADR-002-no-direct-wormgraph-write.md",
        "docs/adr/ADR-003-work-environment-boundary.md",
        "docs/adr/ADR-004-invariant-resolver.md",
        "docs/adr/ADR-005-ontology-snapshot.md",
        "docs/adr/ADR-006-resolution-bindings.md",
        "docs/adr/ADR-007-verified-path.md",
        "docs/adr/ADR-008-presentation-and-state.md",
        "docs/adr/ADR-009-onboarding-preview-before-commit.md",
        "docs/adr/ADR-010-kya-brasil-consume-or-mirror.md",
        "docs/adr/ADR-018-journal-persistence.md",
        "docs/adr/ADR-019-cloud-evidence-adapters.md",
        "docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md",
        "docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md",
        "docs/adr/ADR-022-append-only-via-revoke-and-trigger.md",
        "docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md",
        "docs/adr/ADR-024-partitioning-deferred.md",
        "docs/adr/ADR-025-mmr-checkpoint.md",
        "docs/adr/ADR-026-cqrs-materialized-views.md",
        "docs/adr/ADR-027-mcp-as-primary-surface.md",
        "docs/adr/ADR-028-cosign-as-container-bridge.md",
        "docs/adr/ADR-029-wormgraph-as-substrate.md",
        "docs/adr/ADR-030-golden-vectors-independence.md",
        "docs/adr/ADR-031-chunks-hash-partitioning-hnsw-outbox-cleanup.md",
    }
)


@dataclass(frozen=True)
class AdrEpistemicResult:
    """Resultado da avaliação epistêmica de um único arquivo ADR."""

    rel_path: str
    byte_size: int
    is_stub: bool
    missing_clauses: tuple[str, ...]
    empty_clauses: tuple[str, ...]

    @property
    def is_complete(self) -> bool:
        return not self.is_stub and not self.missing_clauses and not self.empty_clauses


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


def evaluate_adr_epistemic(rel_path: str, text: str) -> AdrEpistemicResult:
    """Avalia tamanho mínimo e presença/conteúdo das 5 cláusulas epistêmicas."""
    raise NotImplementedError("Contrato apenas; implementação ocorre no Commit 2.")


def validate_adr_template(template_text: str, rel_path: str = ADR_TEMPLATE_REL_PATH) -> list[str]:
    """Valida que o template de ADR declara todas as 5 cláusulas epistêmicas obrigatórias."""
    raise NotImplementedError("Contrato apenas; implementação ocorre no Commit 2.")


def check_adr_epistemic(
    root: Path = ROOT,
    *,
    adr_dir: str = ADR_DIR_REL_PATH,
    template_path: str | None = ADR_TEMPLATE_REL_PATH,
    legacy_exempt: frozenset[str] = LEGACY_EPISTEMIC_EXEMPT_ADRS,
    changed_files: frozenset[str] = frozenset(),
    max_stubs: int | None = DEFAULT_MAX_STUBS,
    max_incomplete: int | None = None,
) -> AdrEpistemicReport:
    """Executa a validação ratchet de completude epistêmica sobre um diretório de ADRs."""
    raise NotImplementedError("Contrato apenas; implementação ocorre no Commit 2.")


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do validador epistêmico de ADRs."""
    raise NotImplementedError("Contrato apenas; implementação ocorre no Commit 2.")


if __name__ == "__main__":
    raise SystemExit(main())
