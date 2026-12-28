"""Offline stdlib verifier for the Arkhe AGI external-audit handoff package."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

SPEC_REL = "docs/specs/AACA-EST-001-CANONICAL.md"
SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_MANIFEST_PATHS: frozenset[str] = frozenset(
    {
        "docs/evidence/2026-12-26-agi-external-audit-handoff/README.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/B0-DOSSIER.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/THRESHOLD-RESOLUTION-MATRIX.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/threshold-matrix.json",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/AUDITOR-REPORT-TEMPLATE.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py",
        "docs/specs/AACA-EST-001-CANONICAL.md",
        "config/release-gates.json",
        "config/capability-status.json",
        "formal/constitutional_invariants.json",
    }
)
VALID_HUMAN_APPROVAL_STATES: frozenset[str] = frozenset({"PENDING", "APPROVED", "REJECTED"})
FORBIDDEN_PATTERNS = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)

# Regras declarativas de checagem cruzada de contagens (total_marker_occurrences, lines_with_marker)
# entre `threshold-matrix.json` e os documentos narrativos do pacote de handoff.
DOC_COUNT_CROSS_CHECK_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "README.md",
        re.compile(r"\*\*(\d+)\*\*\s+ocorr[eê]ncias\s+\(`(\d+)`\s+linhas\)"),
        "occurrences_and_lines",
    ),
    (
        "B0-DOSSIER.md",
        re.compile(r"`(\d+)`\s+ocorr[eê]ncias\s+\(`(\d+)`\s+linhas\)"),
        "occurrences_and_lines",
    ),
    (
        "THRESHOLD-RESOLUTION-MATRIX.md",
        re.compile(r"-\s+\*\*Linhas com marcador:\*\*\s+\*\*(\d+)\*\*"),
        "lines_only",
    ),
    (
        "THRESHOLD-RESOLUTION-MATRIX.md",
        re.compile(r"-\s+\*\*Total de ocorr[eê]ncias:\*\*\s+\*\*(\d+)\*\*"),
        "occurrences_only",
    ),
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON em O(1) amortizado por chave rejeitando duplicatas (F0.1)."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada detectada (F0.1): {key!r}")
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(token: str) -> Any:
    """Rejeita constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`) conforme F0.1."""
    raise ValueError(f"constante JSON não-finita proibida (F0.1): {token!r}")


def _strict_json_loads(raw: str) -> Any:
    """Parser JSON estrito 100% stdlib (F0.1): rejeita chaves duplicadas e NaN/Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_manifest_entries(manifest_text: str, repo_root: Path) -> int:
    """Valida integridade fechada do MANIFEST.sha256 em passagem única O(k).

    Contrato:
    - Rejeita formato inválido, digest fora de `SHA256_HEX_RE` ou digest nulo (`0*64`).
    - Rejeita caminhos absolutos, segmentos `..`, symlinks/resoluções fora de `repo_root`
      e entradas duplicadas.
    - Exige `checked > 0` e cobertura integral de `REQUIRED_MANIFEST_PATHS`.
    - Lança `ValueError` em qualquer violação; retorna a contagem de arquivos verificados.
    """
    raise NotImplementedError("contrato declarado; implementação na etapa seguinte")


def validate_threshold_matrix_est_i12(
    matrix: dict[str, Any],
    expected_entries_count: int,
) -> tuple[int, int]:
    """Recomputa EST-I12 em passagem única O(m) sobre `matrix["entries"]`.

    Contrato:
    - Valida que `entries` é lista com tamanho `expected_entries_count` e que cada item é `dict`.
    - Exige `human_approval` em `VALID_HUMAN_APPROVAL_STATES`, `approved_value is None`
      para `PENDING`/`REJECTED` e `approved_value is not None` para `APPROVED`.
    - Recomputa `(computed_pending, computed_approved)` e rejeita divergência contra
      `pending_count`/`approved_count` ou `computed_pending > 0` sem
      `est_i12_blocks_promotion is True`.
    - Lança `ValueError` em qualquer violação; retorna `(computed_pending, computed_approved)`.
    """
    raise NotImplementedError("contrato declarado; implementação na etapa seguinte")


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> int:
    manifest_path = HERE / "MANIFEST.sha256"
    if not manifest_path.exists():
        fail("MANIFEST.sha256 ausente")

    checked = 0
    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            fail(f"linha invalida em MANIFEST.sha256: {line}")
        expected_hash, rel_path = parts
        if len(expected_hash) != 64 or expected_hash == "0" * 64:
            fail(f"hash invalido em MANIFEST.sha256: {rel_path}")
        target = REPO_ROOT / rel_path
        if not target.exists():
            fail(f"arquivo listado no manifesto nao encontrado: {rel_path}")
        actual = sha256_file(target)
        if actual != expected_hash:
            fail(f"divergencia SHA-256 em {rel_path}: esperado {expected_hash}, obtido {actual}")
        checked += 1

    # Verify threshold matrix matches canonical spec exactly
    spec_path = REPO_ROOT / SPEC_REL
    spec_lines = spec_path.read_text(encoding="utf-8").splitlines()
    spec_line_count = sum(1 for line in spec_lines if "THRESHOLD_PENDING_VALIDATION" in line)
    spec_occ_count = sum(line.count("THRESHOLD_PENDING_VALIDATION") for line in spec_lines)

    try:
        matrix = _strict_json_loads((HERE / "threshold-matrix.json").read_text(encoding="utf-8"))
    except ValueError as exc:
        fail(f"threshold-matrix.json invalido sob parsing JSON estrito F0.1: {exc}")
    if not isinstance(matrix, dict):
        fail("threshold-matrix.json deve conter um objeto JSON na raiz")
    if matrix.get("authority") is not False:
        fail("threshold-matrix.json deve declarar authority=false")
    if matrix.get("canonical_spec_sha256") != sha256_file(spec_path):
        fail("canonical_spec_sha256 desatualizado em threshold-matrix.json")
    if matrix.get("lines_with_marker") != spec_line_count:
        fail(
            f"lines_with_marker divergente: matriz={matrix.get('lines_with_marker')} spec={spec_line_count}"
        )
    if matrix.get("total_marker_occurrences") != spec_occ_count:
        fail(
            f"total_marker_occurrences divergente: matriz={matrix.get('total_marker_occurrences')} spec={spec_occ_count}"
        )
    if len(matrix.get("entries", [])) != spec_occ_count:
        fail("numero de entradas em threshold-matrix.json divergente de total_marker_occurrences")
    if matrix.get("pending_count", 0) > 0 and matrix.get("est_i12_blocks_promotion") is not True:
        fail("EST-I12 violado: pending_count > 0 exige est_i12_blocks_promotion=true")
    for entry in matrix["entries"]:
        if entry.get("human_approval") == "PENDING" and entry.get("approved_value") is not None:
            fail(f"valor fabricado detectado para item pendente #{entry.get('index')}")

    # Cross-check narrative counts in README.md, B0-DOSSIER.md, and THRESHOLD-RESOLUTION-MATRIX.md
    doc_texts_cache: dict[str, str] = {}
    for doc_name, pattern, mode in DOC_COUNT_CROSS_CHECK_RULES:
        if doc_name not in doc_texts_cache:
            doc_texts_cache[doc_name] = (HERE / doc_name).read_text(encoding="utf-8")
        doc_match = pattern.search(doc_texts_cache[doc_name])
        if doc_match is None:
            fail(f"contagem de limiares ausente ou malformada em {doc_name}")
        if mode == "occurrences_and_lines":
            doc_occ = int(doc_match.group(1))
            doc_lines = int(doc_match.group(2))
            if doc_occ != spec_occ_count or doc_lines != spec_line_count:
                fail(
                    f"contagem divergente em {doc_name}: documento={doc_occ}/{doc_lines}, "
                    f"threshold-matrix.json={spec_occ_count}/{spec_line_count}"
                )
        elif mode == "lines_only":
            doc_lines = int(doc_match.group(1))
            if doc_lines != spec_line_count:
                fail(
                    f"lines_with_marker divergente em {doc_name}: documento={doc_lines}, "
                    f"threshold-matrix.json={spec_line_count}"
                )
        elif mode == "occurrences_only":
            doc_occ = int(doc_match.group(1))
            if doc_occ != spec_occ_count:
                fail(
                    f"total_marker_occurrences divergente em {doc_name}: documento={doc_occ}, "
                    f"threshold-matrix.json={spec_occ_count}"
                )

    # Verify B0-01..B0-20 completeness
    b0_text = (HERE / "B0-DOSSIER.md").read_text(encoding="utf-8")
    for i in range(1, 21):
        token = f"`B0-{i:02d}`"
        if token not in b0_text:
            fail(f"item ausente em B0-DOSSIER.md: {token}")

    # Verify EST-G0..EST-G6 completeness in auditor template
    tpl_text = (HERE / "AUDITOR-REPORT-TEMPLATE.md").read_text(encoding="utf-8")
    for g in range(7):
        token = f"`EST-G{g}`"
        if token not in tpl_text:
            fail(f"portao ausente em AUDITOR-REPORT-TEMPLATE.md: {token}")

    # Check forbidden markers across markdown/json artifacts
    for name in (
        "README.md",
        "B0-DOSSIER.md",
        "THRESHOLD-RESOLUTION-MATRIX.md",
        "AUDITOR-REPORT-TEMPLATE.md",
        "threshold-matrix.json",
    ):
        txt = (HERE / name).read_text(encoding="utf-8")
        for label, pat in FORBIDDEN_PATTERNS:
            m = pat.search(txt)
            if m:
                fail(f"{label} encontrado em {name}: {m.group(0)!r}")

    print(
        f"PASS: handoff verificado ({checked} arquivos no MANIFEST.sha256, "
        f"{spec_occ_count} limiares pendentes em {spec_line_count} linhas, "
        f"B0-01..B0-20 e EST-G0..EST-G6 completos, EST-I12 fail-closed ativo)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
