"""Suíte consumidora executável para a especificação canônica `AACA-ASI-DB-ARCH v1.2-draft`.

Verifica de forma fail-closed (usando exclusivamente stdlib Python 3.12 / `unittest`):
- Unicidade do documento canônico (`docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`), sem
  placeholders (`TODO`, `TBD`, `FIXME`, `XXX`, `PLACEHOLDER`, `0{64}`) nem termos `pt-PT`
  proibidos (`test_aaca_asi_db_arch_no_placeholders_or_ptpt`).
- Integridade normativa e sem lacunas (`test_aaca_asi_db_arch_completeness_and_no_gaps`):
  - 15 invariantes locais `DB-ASI-I01..DB-ASI-I15` e preservação explícita dos 59 invariantes mestres;
  - Matriz `O0 × DB-ASI` completa (`O0-I01..O0-I15`, incluindo `O0-I15`);
  - Perfis `SingleNode_Dev` vs. `Replicated_ControlPlane`, proibição de `WAL_fsync_local` isolado
    em `F3` e tabela `RPO`/`RTO`;
  - Unificação `commit_seq ≡ LP_commit_seq` (`ERR_STALE_COMMIT_SEQ`);
  - Unidade monotônica `(protocol_epoch, commit_seq)` e barreira `safe_reclaim_seq`;
  - 21 ameaças `TM-DB-01..TM-DB-21`;
  - Matriz literal `30 × 15` (`450` células `ACVR × DB-ASI`);
  - 32 protocolos falsificáveis `DB-T01..DB-T31` + `DB-T14b`;
  - `recovery_determinism` em 3 níveis (`RD-L1`, `RD-L2`, `RD-L3`).
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_SPECS_DIR = REPO_ROOT / "docs" / "specs"
SPEC_PATH = DOCS_SPECS_DIR / "AACA-ASI-DB-ARCH-CANONICAL.md"
RUST_DB_T_MAPPING_PATH = REPO_ROOT / "config" / "rust-db-t-mapping.json"

EXPECTED_DB_ASI_INVARIANT_COUNT = 15
EXPECTED_O0_ROW_COUNT = 15
EXPECTED_THREAT_COUNT = 21
EXPECTED_ACVR_ROWS = 30
EXPECTED_ACVR_COLS = 15
EXPECTED_ACVR_TOTAL_CELLS = EXPECTED_ACVR_ROWS * EXPECTED_ACVR_COLS  # 450
EXPECTED_PROTOCOL_COUNT = 32  # DB-T01..DB-T31 (31) + DB-T14b (1)
EXPECTED_RECOVERY_LEVELS = 3

VALID_ACVR_CELL_CODES: frozenset[str] = frozenset({"P", "S", "—"})

FORBIDDEN_PLACEHOLDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("todo_tbd_fixme_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256_placeholder", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_forbidden_term",
        re.compile(
            r"\b(?:ficheiro|registo|artefacto|controlo|utilizador|secção|secções|facto|ecrã|incorrecto|incorrecta|partilhado|partilhada)s?\b",
            re.IGNORECASE,
        ),
    ),
)

GENERIC_ACCEPTANCE_RE = re.compile(
    r"^(?:deve passar|passar|aprovado|ok|validar adequadamente|conforme|a definir)\.?$",
    re.IGNORECASE,
)


class DbArchContractViolationError(ValueError):
    """Erro fail-closed emitido quando um invariante de AACA-ASI-DB-ARCH é violado."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# Referências executáveis dos contratos normativos fail-closed
# ---------------------------------------------------------------------------


def validate_commit_seq_linearization(commit_seq: int, lp_commit_seq: int) -> int:
    """Enforça `commit_seq ≡ LP_commit_seq` (`DB-ASI-I01`), emitindo `ERR_STALE_COMMIT_SEQ`."""
    if commit_seq < 0 or lp_commit_seq < 0:
        raise DbArchContractViolationError(
            "ERR_STALE_COMMIT_SEQ", "commit_seq e LP_commit_seq devem ser não negativos"
        )
    if commit_seq != lp_commit_seq:
        raise DbArchContractViolationError(
            "ERR_STALE_COMMIT_SEQ",
            f"divergência de linearização: commit_seq={commit_seq} != LP_commit_seq={lp_commit_seq}",
        )
    return commit_seq


def validate_monotonic_cursor(
    prev_cursor: tuple[int, int], next_cursor: tuple[int, int]
) -> tuple[int, int]:
    """Enforça ordem lexicográfica estrita em `(protocol_epoch, commit_seq)` (`DB-ASI-I02`)."""
    prev_epoch, prev_seq = prev_cursor
    next_epoch, next_seq = next_cursor
    if prev_epoch < 1 or next_epoch < 1 or prev_seq < 0 or next_seq < 0:
        raise DbArchContractViolationError(
            "ERR_DB_ASI_EPOCH_REGRESSION",
            "protocol_epoch deve ser >= 1 e commit_seq >= 0",
        )
    if next_epoch < prev_epoch:
        raise DbArchContractViolationError(
            "ERR_DB_ASI_EPOCH_REGRESSION",
            f"regressão de época proibida: {next_epoch} < {prev_epoch}",
        )
    if next_cursor <= prev_cursor:
        raise DbArchContractViolationError(
            "ERR_STALE_COMMIT_SEQ",
            f"cursor não monotônico: {next_cursor} <= {prev_cursor}",
        )
    return next_cursor


def validate_safe_reclaim(target_reclaim_seq: int, safe_reclaim_seq: int) -> None:
    """Enforça barreira `safe_reclaim_seq` (`DB-ASI-I03`), emitindo `ERR_UNSAFE_RECLAIM_SEQ`."""
    if target_reclaim_seq < 0 or safe_reclaim_seq < 0:
        raise DbArchContractViolationError(
            "ERR_UNSAFE_RECLAIM_SEQ", "índices de coleta devem ser não negativos"
        )
    if target_reclaim_seq > safe_reclaim_seq:
        raise DbArchContractViolationError(
            "ERR_UNSAFE_RECLAIM_SEQ",
            f"coleta insegura acima da barreira: {target_reclaim_seq} > {safe_reclaim_seq}",
        )


def validate_profile_tier_admission(*, profile: str, tier: str, durability_mode: str) -> str:
    """Enforça separação `SingleNode_Dev` vs. `Replicated_ControlPlane` e proibição de
    `WAL_fsync_local` isolado em `F3` (`DB-ASI-I04`).
    """
    if tier == "F3" and (
        profile != "Replicated_ControlPlane" or durability_mode == "WAL_fsync_local"
    ):
        raise DbArchContractViolationError(
            "ERR_DB_F3_LOCAL_WAL_FORBIDDEN",
            "WAL_fsync_local isolado e SingleNode_Dev são estritamente proibidos em F3",
        )
    if profile == "SingleNode_Dev" and tier not in ("F0", "F1"):
        raise DbArchContractViolationError(
            "ERR_DB_F3_LOCAL_WAL_FORBIDDEN",
            f"SingleNode_Dev não é elegível para tier {tier}",
        )
    if profile == "Replicated_ControlPlane" and durability_mode != "WAL_quorum_replicated":
        raise DbArchContractViolationError(
            "ERR_DB_F3_LOCAL_WAL_FORBIDDEN",
            "Replicated_ControlPlane exige WAL_quorum_replicated",
        )
    if profile not in ("SingleNode_Dev", "Replicated_ControlPlane"):
        raise DbArchContractViolationError(
            "ERR_DB_F3_LOCAL_WAL_FORBIDDEN",
            f"perfil operacional desconhecido: {profile}",
        )
    return f"ADMITTED:{profile}:{tier}"


# ---------------------------------------------------------------------------
# Parser e validador estrutural/normativo de AACA-ASI-DB-ARCH-CANONICAL.md
# ---------------------------------------------------------------------------


def _extract_section(spec_text: str, section_number: int) -> str:
    pattern = re.compile(
        rf"^## {section_number}\. .*?(?=^## {section_number + 1}\. |\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(spec_text)
    return match.group(0) if match else ""


def _split_markdown_cells(raw: str) -> list[str]:
    """Divide células de tabela Markdown ignorando pipes `|` dentro de código inline (`...`)."""
    cells: list[str] = []
    buf: list[str] = []
    in_code = False
    for ch in raw:
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    cells.append("".join(buf).strip())
    return cells


def _parse_markdown_table_rows(section_text: str, id_pattern: str) -> list[list[str]]:
    rows: list[list[str]] = []
    row_re = re.compile(rf"^\|\s*`({id_pattern})`\s*\|(.+)\|$", re.MULTILINE)
    for match in row_re.finditer(section_text):
        item_id = match.group(1)
        rest = _split_markdown_cells(match.group(2))
        rows.append([item_id, *rest])
    return rows


def _validate_falsifiable_rule(item_id: str, rule_text: str, violations: list[str]) -> None:
    if "PASS:" not in rule_text or "FAIL:" not in rule_text:
        violations.append(
            f"protocolo {item_id} sem regra falsificável explícita (exige PASS: e FAIL:): {rule_text!r}"
        )
        return
    pass_part, fail_part = rule_text.split("FAIL:", 1)
    pass_body = pass_part.split("PASS:", 1)[1].strip(" ;.")
    fail_body = fail_part.strip(" ;.")
    if len(pass_body) < 12 or GENERIC_ACCEPTANCE_RE.match(pass_body):
        violations.append(
            f"protocolo {item_id} possui condição PASS genérica/insuficiente: {pass_body!r}"
        )
    if len(fail_body) < 10 or GENERIC_ACCEPTANCE_RE.match(fail_body):
        violations.append(
            f"protocolo {item_id} possui condição FAIL genérica/insuficiente: {fail_body!r}"
        )


def validate_no_duplicate_aaca_asi_db_arch_specs(
    specs_dir: Path = DOCS_SPECS_DIR,
) -> list[str]:
    """Falha fechado se a spec canônica estiver ausente ou houver documentos paralelos."""
    violations: list[str] = []
    if not SPEC_PATH.is_file():
        violations.append(f"especificação canônica ausente: {SPEC_PATH}")
    if specs_dir.is_dir():
        for path in sorted(specs_dir.glob("AACA-ASI-DB-ARCH*.md")):
            if path.name != SPEC_PATH.name:
                violations.append(
                    f"documento AACA-ASI-DB-ARCH paralelo/duplicado proibido em docs/specs/: {path.name}"
                )
    return violations


def validate_no_placeholders_or_ptpt(spec_text: str) -> list[str]:
    """Detecta placeholders proibidos (`TODO`, `TBD`, `0{64}`) e termos `pt-PT` proibidos."""
    violations: list[str] = []
    for name, pattern in FORBIDDEN_PLACEHOLDER_PATTERNS:
        match = pattern.search(spec_text)
        if match:
            violations.append(f"marcador proibido detectado ({name}): {match.group(0)!r}")
    return violations


def validate_aaca_asi_db_arch_canonical_spec(spec_text: str) -> list[str]:
    """Valida a integridade completa e sem lacunas de `docs/specs/AACA-ASI-DB-ARCH-CANONICAL.md`."""
    violations: list[str] = []

    # 1. Ausência de placeholders e termos pt-PT proibidos
    violations.extend(validate_no_placeholders_or_ptpt(spec_text))

    # 2. Marcadores normativos obrigatórios e preservação explícita dos 59 invariantes mestres
    required_tokens = (
        "AACA-ASI-DB-ARCH",
        "v1.2-draft",
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "59 invariantes mestres",
        "SCI-01..SCI-15",
        "EXP-I01..EXP-I08",
        "AACA-I1..AACA-I12",
        "F0-I01..F0-I10",
        "INV-ARKHE-01..INV-ARKHE-14",
        "SingleNode_Dev",
        "Replicated_ControlPlane",
        "WAL_fsync_local",
        "ERR_DB_F3_LOCAL_WAL_FORBIDDEN",
        "commit_seq ≡ LP_commit_seq",
        "ERR_STALE_COMMIT_SEQ",
        "(protocol_epoch, commit_seq)",
        "safe_reclaim_seq",
        "ERR_UNSAFE_RECLAIM_SEQ",
        "recovery_determinism",
        "test_aaca_asi_db_arch_completeness_and_no_gaps",
        "test_aaca_asi_db_arch_no_placeholders_or_ptpt",
    )
    for token in required_tokens:
        if token not in spec_text:
            violations.append(f"marcador normativo obrigatório ausente: {token}")

    # 3. Exatamente 10 seções de nível 2 numeradas 1..10 sem lacunas nem sobreposição
    h2_numbers = [int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", spec_text, re.MULTILINE)]
    if h2_numbers != list(range(1, 11)):
        violations.append(
            f"seções de nível 2 devem ser exatamente 1..10 sem lacunas, encontrado: {h2_numbers}"
        )

    # 4. Seção 2: exatamente 15 invariantes locais DB-ASI-I01..DB-ASI-I15
    sec2 = _extract_section(spec_text, 2)
    inv_rows = _parse_markdown_table_rows(sec2, r"DB-ASI-I\d{2}")
    expected_invs = [f"DB-ASI-I{i:02d}" for i in range(1, EXPECTED_DB_ASI_INVARIANT_COUNT + 1)]
    found_invs = [row[0] for row in inv_rows]
    if found_invs != expected_invs:
        violations.append(
            f"invariantes DB-ASI-I01..DB-ASI-I15 incompletos ou fora de ordem: encontrado {found_invs}"
        )
    for row in inv_rows:
        if len(row) < 6:
            violations.append(f"invariante {row[0]} com colunas incompletas")
            continue
        inv_id, _name, predicate, authority, blocking, status = row[:6]
        if not predicate or not authority or not blocking or status != "`CLOSED`":
            violations.append(f"invariante {inv_id} incompleto ou sem status CLOSED")

    # 5. Seção 3: matriz O0 × DB-ASI com O0-I01..O0-I15 (incluindo O0-I15 explícito)
    sec3 = _extract_section(spec_text, 3)
    o0_rows = _parse_markdown_table_rows(sec3, r"O0-I\d{2}")
    expected_o0 = [f"O0-I{i:02d}" for i in range(1, EXPECTED_O0_ROW_COUNT + 1)]
    found_o0 = [row[0] for row in o0_rows]
    if found_o0 != expected_o0:
        violations.append(
            f"matriz O0 × DB-ASI deve conter exatamente O0-I01..O0-I15, encontrado: {found_o0}"
        )
    for row in o0_rows:
        if len(row) < 5 or any(not cell for cell in row[:5]):
            violations.append(f"linha {row[0]} da matriz O0 × DB-ASI possui campos vazios")
        elif "DB-ASI-I" not in row[2]:
            violations.append(f"linha {row[0]} não referencia invariante DB-ASI-I*")

    # 6. Seção 4: perfis SingleNode_Dev vs. Replicated_ControlPlane, proibição WAL_fsync_local em F3 e tabela RPO/RTO
    sec4 = _extract_section(spec_text, 4)
    if not re.search(
        r"`WAL_fsync_local`\s+isolado\s+é\s+estritamente\s+proibido\s+em\s+`F3`",
        sec4,
    ):
        violations.append(
            "Seção 4 deve conter a cláusula explícita proibindo WAL_fsync_local isolado em F3"
        )
    if "`RPO`" not in sec4 or "`RTO`" not in sec4:
        violations.append("Seção 4 deve conter tabela normativa RPO/RTO")
    profile_rows = _parse_markdown_table_rows(sec4, r"SingleNode_Dev|Replicated_ControlPlane")
    profile_names = {row[0] for row in profile_rows}
    if profile_names != {"SingleNode_Dev", "Replicated_ControlPlane"} or len(profile_rows) < 2:
        violations.append(
            "tabela RPO/RTO na Seção 4 deve cobrir SingleNode_Dev e Replicated_ControlPlane"
        )
    for row in profile_rows:
        if len(row) < 8 or any(not cell for cell in row[:8]):
            violations.append(f"linha da tabela RPO/RTO para {row[0]} está incompleta")

    # 7. Seção 5: unificação commit_seq ≡ LP_commit_seq e ERR_STALE_COMMIT_SEQ
    sec5 = _extract_section(spec_text, 5)
    for token in ("commit_seq ≡ LP_commit_seq", "LP_commit_seq", "ERR_STALE_COMMIT_SEQ"):
        if token not in sec5:
            violations.append(f"Seção 5 sem cláusula obrigatória de linearização: {token}")

    # 8. Seção 6: unidade monotônica (protocol_epoch, commit_seq) e safe_reclaim_seq
    sec6 = _extract_section(spec_text, 6)
    for token in (
        "(protocol_epoch, commit_seq)",
        "protocol_epoch",
        "safe_reclaim_seq",
        "ERR_UNSAFE_RECLAIM_SEQ",
    ):
        if token not in sec6:
            violations.append(f"Seção 6 sem cláusula obrigatória de monotonicidade/GC: {token}")

    # 9. Seção 7: exatamente 21 ameaças TM-DB-01..TM-DB-21
    sec7 = _extract_section(spec_text, 7)
    tm_rows = _parse_markdown_table_rows(sec7, r"TM-DB-\d{2}")
    expected_tms = [f"TM-DB-{i:02d}" for i in range(1, EXPECTED_THREAT_COUNT + 1)]
    found_tms = [row[0] for row in tm_rows]
    if found_tms != expected_tms:
        violations.append(
            f"modelo de ameaças deve conter exatamente TM-DB-01..TM-DB-21, encontrado: {len(found_tms)} ({found_tms})"
        )
    for row in tm_rows:
        if len(row) < 6 or any(not cell for cell in row[:6]):
            violations.append(f"ameaça {row[0]} com colunas vazias ou incompletas")
        elif "DB-ASI-I" not in row[3] or "DB-T" not in row[5]:
            violations.append(
                f"ameaça {row[0]} deve vincular invariante DB-ASI-I* e protocolo DB-T*"
            )

    # 10. Seção 8: matriz literal 30 × 15 (450 células ACVR × DB-ASI)
    sec8 = _extract_section(spec_text, 8)
    expected_header_cols = [f"`I{i:02d}`" for i in range(1, EXPECTED_ACVR_COLS + 1)]
    header_match = re.search(r"^\|\s*ACVR\s*\|(.+)\|$", sec8, re.MULTILINE)
    if not header_match:
        violations.append("cabeçalho da matriz literal 30 × 15 (ACVR × DB-ASI) ausente na Seção 8")
    else:
        header_cells = _split_markdown_cells(header_match.group(1))
        if header_cells[1:] != expected_header_cols:
            violations.append(
                f"colunas da matriz ACVR × DB-ASI devem ser I01..I15, encontrado: {header_cells[1:]}"
            )

    acvr_rows = _parse_markdown_table_rows(sec8, r"ACVR-\d{2}")
    expected_acvrs = [f"ACVR-{i:02d}" for i in range(1, EXPECTED_ACVR_ROWS + 1)]
    found_acvrs = [row[0] for row in acvr_rows]
    if found_acvrs != expected_acvrs:
        violations.append(
            f"linhas da matriz ACVR devem ser exatamente ACVR-01..ACVR-30, encontrado: {len(found_acvrs)}"
        )

    total_cells = 0
    for row in acvr_rows:
        if len(row) != 2 + EXPECTED_ACVR_COLS:
            violations.append(
                f"linha {row[0]} da matriz ACVR × DB-ASI deve ter exatamente {EXPECTED_ACVR_COLS} células, encontrado: {len(row) - 2}"
            )
            continue
        if not row[1]:
            violations.append(f"linha {row[0]} da matriz ACVR sem descrição do requisito")
        matrix_cells = row[2:]
        for col_idx, cell in enumerate(matrix_cells, start=1):
            code = cell.strip("`").strip()
            if code not in VALID_ACVR_CELL_CODES:
                violations.append(f"célula inválida em ({row[0]}, DB-ASI-I{col_idx:02d}): {cell!r}")
            else:
                total_cells += 1

    if total_cells != EXPECTED_ACVR_TOTAL_CELLS:
        violations.append(
            f"matriz ACVR × DB-ASI deve totalizar exatamente {EXPECTED_ACVR_TOTAL_CELLS} células válidas, encontrado: {total_cells}"
        )

    # 11. Seção 9: exatamente 32 protocolos DB-T01..DB-T31 + DB-T14b com regras falsificáveis
    sec9 = _extract_section(spec_text, 9)
    proto_rows = _parse_markdown_table_rows(sec9, r"DB-T\d{2}b?")
    expected_protos = [
        *[f"DB-T{i:02d}" for i in range(1, 15)],
        "DB-T14b",
        *[f"DB-T{i:02d}" for i in range(15, 32)],
    ]
    assert len(expected_protos) == EXPECTED_PROTOCOL_COUNT
    found_protos = [row[0] for row in proto_rows]
    if found_protos != expected_protos:
        violations.append(
            f"protocolos DB-T devem ser exatamente DB-T01..DB-T31 + DB-T14b ({EXPECTED_PROTOCOL_COUNT}), encontrado: {len(found_protos)}"
        )
    for row in proto_rows:
        if len(row) < 5:
            violations.append(f"protocolo {row[0]} com colunas incompletas")
            continue
        proto_id, title, target, stimulus, rule_text = row[:5]
        if not title or not target or not stimulus:
            violations.append(f"protocolo {proto_id} sem título, alvo ou estímulo")
        _validate_falsifiable_rule(proto_id, rule_text, violations)

    # 12. Seção 10: recovery_determinism em exatamente 3 níveis (RD-L1, RD-L2, RD-L3)
    sec10 = _extract_section(spec_text, 10)
    rd_matches = re.findall(
        r"^\|\s*Nível\s+([123])\s*\|\s*`(RD-L[123])`\s*\(`([^`]+)`\)\s*\|(.+)\|$",
        sec10,
        re.MULTILINE,
    )
    found_levels = [(int(num), code) for num, code, _label, _rest in rd_matches]
    expected_levels = [(1, "RD-L1"), (2, "RD-L2"), (3, "RD-L3")]
    if found_levels != expected_levels or len(found_levels) != EXPECTED_RECOVERY_LEVELS:
        violations.append(
            f"recovery_determinism deve declarar exatamente 3 níveis {expected_levels}, encontrado: {found_levels}"
        )
    for num, code, label, rest in rd_matches:
        cells = _split_markdown_cells(rest)
        if not label or len(cells) < 4 or any(not c for c in cells[:4]):
            violations.append(f"nível {num} ({code}) de recovery_determinism está incompleto")

    return violations


# ---------------------------------------------------------------------------
# Testes consumidores obrigatórios (unittest e pytest)
# ---------------------------------------------------------------------------


def test_aaca_asi_db_arch_no_placeholders_or_ptpt() -> None:
    """Falha fechado se houver placeholders (`TODO`, `TBD`, `0{64}`) ou termos `pt-PT` proibidos."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_no_placeholders_or_ptpt(spec_text)
    assert violations == [], (
        "Placeholders ou termos pt-PT proibidos em AACA-ASI-DB-ARCH-CANONICAL.md:\n"
        + "\n".join(violations)
    )


def test_aaca_asi_db_arch_completeness_and_no_gaps() -> None:
    """Teste consumidor obrigatório: falha imediatamente se qualquer invariante DB-ASI-I01..I15,
    linha O0-I15, célula da matriz 30 × 15 (450 células), ameaça TM-DB-01..21, protocolo
    DB-T01..DB-T31/DB-T14b, cláusula de proibição de WAL_fsync_local em F3 ou nível de
    recovery_determinism for deletado ou degradado.
    """
    dup_violations = validate_no_duplicate_aaca_asi_db_arch_specs()
    assert dup_violations == [], "Duplicidade ou ausência de AACA-ASI-DB-ARCH:\n" + "\n".join(
        dup_violations
    )

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_aaca_asi_db_arch_canonical_spec(spec_text)
    assert violations == [], "Violações normativas em AACA-ASI-DB-ARCH-CANONICAL.md:\n" + "\n".join(
        violations
    )


def test_aaca_asi_db_arch_executable_contracts() -> None:
    """Valida de forma executável os contratos fail-closed de linearização, cursor monotônico,
    safe_reclaim_seq e proibição de WAL_fsync_local em F3.
    """
    # 1. Unificação commit_seq ≡ LP_commit_seq
    assert validate_commit_seq_linearization(42, 42) == 42
    try:
        validate_commit_seq_linearization(41, 42)
    except DbArchContractViolationError as exc:
        assert exc.code == "ERR_STALE_COMMIT_SEQ"
    else:
        raise AssertionError("Esperado ERR_STALE_COMMIT_SEQ para commit_seq < LP_commit_seq")

    # 2. Unidade monotônica (protocol_epoch, commit_seq)
    assert validate_monotonic_cursor((1, 10), (1, 11)) == (1, 11)
    assert validate_monotonic_cursor((1, 11), (2, 12)) == (2, 12)
    try:
        validate_monotonic_cursor((2, 12), (1, 99))
    except DbArchContractViolationError as exc:
        assert exc.code == "ERR_DB_ASI_EPOCH_REGRESSION"
    else:
        raise AssertionError("Esperado ERR_DB_ASI_EPOCH_REGRESSION para regressão de época")

    # 3. Barreira safe_reclaim_seq
    validate_safe_reclaim(100, 100)
    try:
        validate_safe_reclaim(101, 100)
    except DbArchContractViolationError as exc:
        assert exc.code == "ERR_UNSAFE_RECLAIM_SEQ"
    else:
        raise AssertionError("Esperado ERR_UNSAFE_RECLAIM_SEQ para coleta acima da barreira")

    # 4. Proibição de WAL_fsync_local isolado em F3
    assert (
        validate_profile_tier_admission(
            profile="SingleNode_Dev", tier="F0", durability_mode="WAL_fsync_local"
        )
        == "ADMITTED:SingleNode_Dev:F0"
    )
    assert (
        validate_profile_tier_admission(
            profile="Replicated_ControlPlane",
            tier="F3",
            durability_mode="WAL_quorum_replicated",
        )
        == "ADMITTED:Replicated_ControlPlane:F3"
    )
    for bad_kwargs in (
        {"profile": "SingleNode_Dev", "tier": "F3", "durability_mode": "WAL_fsync_local"},
        {"profile": "Replicated_ControlPlane", "tier": "F3", "durability_mode": "WAL_fsync_local"},
    ):
        try:
            validate_profile_tier_admission(**bad_kwargs)
        except DbArchContractViolationError as exc:
            assert exc.code == "ERR_DB_F3_LOCAL_WAL_FORBIDDEN"
        else:
            raise AssertionError(
                f"Esperado ERR_DB_F3_LOCAL_WAL_FORBIDDEN para configuração proibida: {bad_kwargs}"
            )


def test_aaca_asi_db_arch_mutation_and_deletion_fail_closed() -> None:
    """Garante que deletar qualquer elemento normativo ou injetar placeholders/pt-PT falha fechado."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")

    # 1. Deleção de linhas individuais em cada catálogo obrigatório
    deletion_targets = (
        "| `DB-ASI-I01` |",
        "| `DB-ASI-I04` |",
        "| `DB-ASI-I15` |",
        "| `O0-I15` |",
        "| `TM-DB-01` |",
        "| `TM-DB-21` |",
        "| `ACVR-01` |",
        "| `ACVR-30` |",
        "| `DB-T01` |",
        "| `DB-T14b` |",
        "| `DB-T31` |",
        "| Nível 1 | `RD-L1`",
        "| Nível 3 | `RD-L3`",
    )
    for prefix in deletion_targets:
        lines = spec_text.splitlines()
        filtered = [line for line in lines if not line.startswith(prefix)]
        assert len(filtered) < len(lines), f"Alvo de deleção ausente na spec: {prefix!r}"
        violations = validate_aaca_asi_db_arch_canonical_spec("\n".join(filtered))
        assert violations, f"Validador deveria falhar ao deletar linha {prefix!r}"

    # 2. Deleção de 1 única célula na matriz 30 × 15 (450 -> 449 células) e rejeição de código legado
    mutated_cell = re.sub(
        r"(\| `ACVR-01` \|[^|]+\| )`—`(\s*\|)",
        r"\1\2",
        spec_text,
        count=1,
    )
    assert mutated_cell != spec_text
    assert validate_aaca_asi_db_arch_canonical_spec(mutated_cell)

    legacy_code_cell = re.sub(
        r"(\| `ACVR-01` \|[^|]+\| )`—`(\s*\|)",
        r"\1`E`\2",
        spec_text,
        count=1,
    )
    assert legacy_code_cell != spec_text
    assert validate_aaca_asi_db_arch_canonical_spec(legacy_code_cell)

    # 3. Remoção da cláusula de proibição de WAL_fsync_local em F3
    no_f3_clause = spec_text.replace(
        "**`WAL_fsync_local` isolado é estritamente proibido em `F3`.**",
        "cláusula removida",
    )
    assert no_f3_clause != spec_text
    assert validate_aaca_asi_db_arch_canonical_spec(no_f3_clause)

    # 4. Injeção de placeholders proibidos (TODO, TBD, 0{64}) e termo pt-PT proibido
    for forbidden_sample in (
        "\nTODO: revisar depois\n",
        "\nTBD\n",
        f"\ndigest: {'0' * 64}\n",
        "\nEste ficheiro descreve o controlo do utilizador.\n",
    ):
        assert validate_no_placeholders_or_ptpt(spec_text + forbidden_sample)


def _strip_markdown_emphasis(value: str) -> str:
    return value.strip().strip("*").strip("`").strip()


def validate_aaca_asi_db_arch_cross_artifact_taxonomy_parity(
    spec_text: str,
    *,
    mapping_doc: dict[str, object] | None = None,
) -> list[str]:
    """Valida paridade fail-closed entre spec canônica, contratos Python, agregador e manifesto JSON."""
    runtime_dir = str(REPO_ROOT / "cognition" / "arkhe-runtime")
    scripts_dir = str(REPO_ROOT / "scripts")
    if runtime_dir not in sys.path:
        sys.path.insert(0, runtime_dir)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)

    import rust_db_t_aggregator as agg
    from arkhe_runtime import aaca_db_arch_adversarial_contracts as adv_contracts
    from arkhe_runtime import aaca_db_arch_contracts as contracts

    violations: list[str] = []

    # 1. Paridade de códigos de célula ACVR × DB-ASI (exclusivamente P / S / —)
    if VALID_ACVR_CELL_CODES != contracts.ACVR_CELL_CODES:
        violations.append(
            f"ACVR_CELL_CODES divergente entre teste ({VALID_ACVR_CELL_CODES}) e contratos ({contracts.ACVR_CELL_CODES})"
        )
    if adv_contracts.ACVR_CELL_CODES != contracts.ACVR_CELL_CODES:
        violations.append("ACVR_CELL_CODES divergente entre contratos e contratos adversariais")

    # 2. Paridade de DB-ASI-I01..I15 (IDs e títulos canônicos v1.2-draft)
    sec2 = _extract_section(spec_text, 2)
    spec_invariants = {
        row[0]: _strip_markdown_emphasis(row[1])
        for row in _parse_markdown_table_rows(sec2, r"DB-ASI-I\d{2}")
    }
    contract_invariants = {
        inv.value: title for inv, title in contracts.DB_ASI_INVARIANT_TITLES.items()
    }
    adv_invariants = {
        inv.value: title for inv, title in adv_contracts.DB_ASI_INVARIANT_TITLES.items()
    }
    if spec_invariants != contract_invariants:
        violations.append(
            f"DB-ASI-I01..I15 divergentes entre spec e aaca_db_arch_contracts: "
            f"spec={spec_invariants!r} vs contracts={contract_invariants!r}"
        )
    if adv_invariants != contract_invariants:
        violations.append(
            "DB-ASI-I01..I15 divergentes entre aaca_db_arch_contracts e aaca_db_arch_adversarial_contracts"
        )

    # 3. Paridade de TM-DB-01..TM-DB-21 (IDs e descrições canônicas v1.2-draft)
    sec7 = _extract_section(spec_text, 7)
    spec_threats = {
        row[0]: row[2].strip() for row in _parse_markdown_table_rows(sec7, r"TM-DB-\d{2}")
    }
    contract_threats = {
        tm_id.value: title for tm_id, title in adv_contracts.TM_DB_THREAT_TITLES.items()
    }
    if spec_threats != contract_threats:
        violations.append(
            f"TM-DB-01..21 divergentes entre spec e aaca_db_arch_adversarial_contracts: "
            f"spec={spec_threats!r} vs contracts={contract_threats!r}"
        )

    # 4. Paridade de DB-T01..DB-T31 + DB-T14b (ordem, títulos e ausência de DB-T32)
    sec9 = _extract_section(spec_text, 9)
    spec_proto_rows = _parse_markdown_table_rows(sec9, r"DB-T\d{2}b?")
    spec_proto_ids = tuple(row[0] for row in spec_proto_rows)
    spec_proto_titles = {row[0]: _strip_markdown_emphasis(row[1]) for row in spec_proto_rows}

    catalog_proto_ids = tuple(pid.value for pid in adv_contracts.DB_PROTOCOL_CATALOG)
    catalog_proto_titles = {
        pid.value: spec.title for pid, spec in adv_contracts.DB_PROTOCOL_CATALOG.items()
    }

    if spec_proto_ids != contracts.EXPECTED_PROTOCOL_IDS:
        violations.append(
            f"IDs de protocolo na spec ({spec_proto_ids}) diferem de contracts.EXPECTED_PROTOCOL_IDS"
        )
    if catalog_proto_ids != contracts.EXPECTED_PROTOCOL_IDS:
        violations.append(
            f"IDs em DB_PROTOCOL_CATALOG ({catalog_proto_ids}) diferem de contracts.EXPECTED_PROTOCOL_IDS"
        )
    if spec_proto_titles != catalog_proto_titles:
        violations.append(
            f"Títulos de protocolos DB-T divergentes entre spec e DB_PROTOCOL_CATALOG: "
            f"spec={spec_proto_titles!r} vs catalog={catalog_proto_titles!r}"
        )
    if agg.EXPECTED_PROTOCOL_IDS != contracts.EXPECTED_PROTOCOL_IDS:
        violations.append(
            f"rust_db_t_aggregator.EXPECTED_PROTOCOL_IDS ({agg.EXPECTED_PROTOCOL_IDS}) difere de contracts.EXPECTED_PROTOCOL_IDS"
        )

    doc = (
        mapping_doc
        if mapping_doc is not None
        else json.loads(RUST_DB_T_MAPPING_PATH.read_text(encoding="utf-8"))
    )
    protocols_raw = doc.get("protocols", [])
    manifest_proto_ids = tuple(
        str(entry["protocol_id"]) for entry in protocols_raw if isinstance(entry, dict)
    )
    if manifest_proto_ids != contracts.EXPECTED_PROTOCOL_IDS:
        violations.append(
            f"config/rust-db-t-mapping.json ({manifest_proto_ids}) difere de contracts.EXPECTED_PROTOCOL_IDS"
        )
    if (
        "DB-T32" in spec_proto_ids
        or "DB-T32" in manifest_proto_ids
        or "DB-T32" in agg.EXPECTED_PROTOCOL_IDS
    ):
        violations.append("ID inválido DB-T32 detectado em artefato canônico")

    return violations


def test_aaca_asi_db_arch_cross_artifact_taxonomy_parity() -> None:
    """Teste consumidor obrigatório: garante paridade 1:1 fail-closed entre spec canônica,
    contratos Python (`aaca_db_arch_contracts.py`, `aaca_db_arch_adversarial_contracts.py`),
    agregador Rust (`scripts/rust_db_t_aggregator.py`) e manifesto (`config/rust-db-t-mapping.json`).
    """
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_aaca_asi_db_arch_cross_artifact_taxonomy_parity(spec_text)
    assert violations == [], (
        "Divergência taxonômica cross-artifact em AACA-ASI-DB-ARCH v1.2-draft:\n"
        + "\n".join(violations)
    )

    # Teste negativo fail-closed: mutar título de invariante ou ameaça na spec deve falhar
    mutated_inv = spec_text.replace("Ordered Index Integrity", "Renumbered Index Integrity", 1)
    assert mutated_inv != spec_text
    assert validate_aaca_asi_db_arch_cross_artifact_taxonomy_parity(mutated_inv)

    mutated_tm = spec_text.replace(
        "Corrupção estrutural ou inversão de ordem em índice ordenado",
        "Vetor de ameaça renumerado",
        1,
    )
    assert mutated_tm != spec_text
    assert validate_aaca_asi_db_arch_cross_artifact_taxonomy_parity(mutated_tm)


class TestAacaAsiDbArchCanonicalSpec(unittest.TestCase):
    """Compatibilidade com execução via `python3 -m unittest` sem dependências externas."""

    def test_aaca_asi_db_arch_no_placeholders_or_ptpt(self) -> None:
        test_aaca_asi_db_arch_no_placeholders_or_ptpt()

    def test_aaca_asi_db_arch_completeness_and_no_gaps(self) -> None:
        test_aaca_asi_db_arch_completeness_and_no_gaps()

    def test_aaca_asi_db_arch_executable_contracts(self) -> None:
        test_aaca_asi_db_arch_executable_contracts()

    def test_aaca_asi_db_arch_mutation_and_deletion_fail_closed(self) -> None:
        test_aaca_asi_db_arch_mutation_and_deletion_fail_closed()

    def test_aaca_asi_db_arch_cross_artifact_taxonomy_parity(self) -> None:
        test_aaca_asi_db_arch_cross_artifact_taxonomy_parity()


if __name__ == "__main__":
    unittest.main()
