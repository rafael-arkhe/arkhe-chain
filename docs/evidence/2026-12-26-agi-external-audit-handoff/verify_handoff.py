"""Offline stdlib verifier for the Arkhe AGI external-audit handoff package."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

SPEC_REL = "docs/specs/AACA-EST-001-CANONICAL.md"
FORBIDDEN_PATTERNS = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    ("pt_pt_term", re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE)),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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

    matrix = json.loads((HERE / "threshold-matrix.json").read_text(encoding="utf-8"))
    if matrix.get("authority") is not False:
        fail("threshold-matrix.json deve declarar authority=false")
    if matrix.get("canonical_spec_sha256") != sha256_file(spec_path):
        fail("canonical_spec_sha256 desatualizado em threshold-matrix.json")
    if matrix.get("lines_with_marker") != spec_line_count:
        fail(f"lines_with_marker divergente: matriz={matrix.get('lines_with_marker')} spec={spec_line_count}")
    if matrix.get("total_marker_occurrences") != spec_occ_count:
        fail(f"total_marker_occurrences divergente: matriz={matrix.get('total_marker_occurrences')} spec={spec_occ_count}")
    if len(matrix.get("entries", [])) != spec_occ_count:
        fail("numero de entradas em threshold-matrix.json divergente de total_marker_occurrences")
    if matrix.get("pending_count", 0) > 0 and matrix.get("est_i12_blocks_promotion") is not True:
        fail("EST-I12 violado: pending_count > 0 exige est_i12_blocks_promotion=true")
    for entry in matrix["entries"]:
        if entry.get("human_approval") == "PENDING" and entry.get("approved_value") is not None:
            fail(f"valor fabricado detectado para item pendente #{entry.get('index')}")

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
    for name in ("README.md", "B0-DOSSIER.md", "THRESHOLD-RESOLUTION-MATRIX.md", "AUDITOR-REPORT-TEMPLATE.md", "threshold-matrix.json"):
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
