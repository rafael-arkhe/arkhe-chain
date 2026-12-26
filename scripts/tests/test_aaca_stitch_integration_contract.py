"""Suíte validadora executável e fail-closed para `AACA-CCL-STITCH-INTEGRATION-CONTRACT` (v1.0).

Verifica de forma determinística e fail-closed:
- Unicidade do documento normativo em `docs/specs/AACA-CCL-STITCH-INTEGRATION-CONTRACT.md`;
- Presença estrutural sem lacunas das 7 invariantes `I-01..I-07` e cobertura completa de
  `CCL-I01..CCL-I12`, dos 4 loops `LOOP-01..LOOP-04`, das 6 ameaças `TM-STITCH-01..TM-STITCH-06`,
  das 7 fases de rollout `P0..P6`, da cláusula `Workspace Health != Scientific Competency` e dos
  paths protegidos (`eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`,
  `.github/workflows/`);
- Registro explícito da ausência atual de `.github/CODEOWNERS` na raiz como pré-requisito de `P1`;
- Existência real e consistência dos artefatos canônicos de `rafael-arkhe/arkhe-chain`:
  `eval/tasks/tasks_manifest.json`, `eval/verifiers/FROZEN`,
  `governance/camada0/CONSTITUTION-v1.json` e `config/architecture.json`;
- Rejeição fail-closed caso o documento declare estado `FROZEN` sem bloco completo de aprovação
  humana explícita.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_SPECS_DIR = REPO_ROOT / "docs" / "specs"
SPEC_PATH = DOCS_SPECS_DIR / "AACA-CCL-STITCH-INTEGRATION-CONTRACT.md"

TASKS_MANIFEST_PATH = REPO_ROOT / "eval" / "tasks" / "tasks_manifest.json"
VERIFIERS_FROZEN_PATH = REPO_ROOT / "eval" / "verifiers" / "FROZEN"
CONSTITUTION_PATH = REPO_ROOT / "governance" / "camada0" / "CONSTITUTION-v1.json"
ARCHITECTURE_PATH = REPO_ROOT / "config" / "architecture.json"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"I-{i:02d}" for i in range(1, 8))
EXPECTED_CCL_INVARIANTS: tuple[str, ...] = tuple(f"CCL-I{i:02d}" for i in range(1, 13))
EXPECTED_LOOPS: tuple[str, ...] = tuple(f"LOOP-{i:02d}" for i in range(1, 5))
EXPECTED_THREATS: tuple[str, ...] = tuple(f"TM-STITCH-{i:02d}" for i in range(1, 7))
EXPECTED_ROLLOUT_PHASES: tuple[str, ...] = tuple(f"P{i}" for i in range(7))

PROTECTED_PATHS: tuple[str, ...] = (
    "eval/tasks/",
    "eval/verifiers/FROZEN",
    "governance/camada0/",
    ".github/workflows/",
)

EPISTEMIC_SEPARATION_CLAUSE = "Workspace Health != Scientific Competency"

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_placeholder", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

FROZEN_DECLARATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^\|\s*(?:Status(?:\s+normativo)?|Congelamento|Freeze)\s*\|\s*`?FROZEN`?\s*\|",
        re.MULTILINE,
    ),
    re.compile(
        r"^(?:\*\*)?(?:Status(?:\s+normativo)?|Congelamento|Freeze)(?:\*\*)?:\s*`?FROZEN`?\b",
        re.MULTILINE,
    ),
)

REQUIRED_APPROVAL_FIELDS: tuple[str, ...] = (
    "approval_status",
    "approver_name",
    "approver_role",
    "approval_timestamp_utc",
    "approval_signature_ref",
)


def _extract_section(spec_text: str, section_number: int) -> str:
    pattern = re.compile(
        rf"^## {section_number}\. .*?(?=^## {section_number + 1}\. |\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(spec_text)
    return match.group(0) if match else ""


def _split_markdown_cells(raw: str) -> list[str]:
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


def _parse_freeze_approval_block(spec_text: str) -> dict[str, str]:
    block_match = re.search(
        r"```yaml\s*\nfreeze_approval:\s*\n(.*?)```",
        spec_text,
        re.DOTALL,
    )
    if not block_match:
        return {}
    fields: dict[str, str] = {}
    for line in block_match.group(1).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        fields[key.strip()] = value.strip().strip('"').strip("'")
    return fields


def _declares_frozen(spec_text: str) -> bool:
    return any(pattern.search(spec_text) for pattern in FROZEN_DECLARATION_PATTERNS)


def validate_no_duplicate_stitch_specs(specs_dir: Path = DOCS_SPECS_DIR) -> list[str]:
    """Falha fechado se a spec canônica estiver ausente ou houver documentos paralelos."""
    violations: list[str] = []
    if not SPEC_PATH.is_file():
        violations.append(f"especificação canônica ausente: {SPEC_PATH}")
    if specs_dir.is_dir():
        for path in sorted(specs_dir.glob("AACA-CCL-STITCH-INTEGRATION-CONTRACT*.md")):
            if path.name != SPEC_PATH.name:
                violations.append(
                    f"documento AACA-CCL-STITCH-INTEGRATION-CONTRACT duplicado em docs/specs/: {path.name}"
                )
    return violations


def validate_stitch_integration_contract(spec_text: str) -> list[str]:
    """Valida de forma fail-closed o contrato `AACA-CCL-STITCH-INTEGRATION-CONTRACT.md`."""
    violations: list[str] = []

    # 1. Ausência de placeholders e termos pt-PT proibidos
    for label, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(spec_text):
            violations.append(f"marcador proibido detectado: {label}")

    # 2. Marcadores epistêmicos obrigatórios e pré-requisito explícito de CODEOWNERS
    required_tokens = (
        "AACA-CCL-STITCH-INTEGRATION-CONTRACT",
        EPISTEMIC_SEPARATION_CLAUSE,
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "EST-I09",
        "EST-I11",
        ".github/CODEOWNERS",
        "test_stitch_integration_contract_enforces_invariants_i01_to_i07_and_protected_paths",
    )
    for token in required_tokens:
        if token not in spec_text:
            violations.append(f"marcador normativo obrigatório ausente: {token}")

    # 3. Seções de nível 2 numeradas 1..8 sem lacunas
    h2_numbers = [int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", spec_text, re.MULTILINE)]
    if h2_numbers != list(range(1, 9)):
        violations.append(
            f"seções de nível 2 devem ser exatamente 1..8 sem lacunas, encontrado: {h2_numbers}"
        )

    # 4. Seção 2: tabela de paths protegidos + registro explícito de ausência de CODEOWNERS
    sec2 = _extract_section(spec_text, 2)
    for protected_path in PROTECTED_PATHS:
        if f"`{protected_path}`" not in sec2:
            violations.append(f"path protegido obrigatório ausente na Seção 2: {protected_path}")
    if ".github/CODEOWNERS" not in sec2 or "P1" not in sec2:
        violations.append(
            "Seção 2 deve registrar a ausência atual de .github/CODEOWNERS como pré-requisito de P1"
        )

    # 5. Seção 3: 7 invariantes I-01..I-07 + cobertura integral de CCL-I01..CCL-I12
    sec3 = _extract_section(spec_text, 3)
    inv_rows = _parse_markdown_table_rows(sec3, r"I-\d{2}")
    found_invs = [row[0] for row in inv_rows]
    if found_invs != list(EXPECTED_INVARIANTS):
        violations.append(
            f"invariantes I-01..I-07 incompletos ou fora de ordem: encontrado {found_invs}"
        )
    ccl_in_matrix: set[str] = set()
    for row in inv_rows:
        if len(row) < 5 or any(not cell for cell in row[:5]):
            violations.append(f"invariante {row[0]} com colunas incompletas na Seção 3")
            continue
        ccl_refs = re.findall(r"CCL-I\d{2}", row[2])
        if not ccl_refs:
            violations.append(f"invariante {row[0]} sem vínculo explícito a CCL-I01..CCL-I12")
        ccl_in_matrix.update(ccl_refs)
    missing_ccl = [ccl for ccl in EXPECTED_CCL_INVARIANTS if ccl not in ccl_in_matrix]
    if missing_ccl:
        violations.append(
            f"matriz I-01..I-07 <-> CCL-I01..CCL-I12 sem cobertura completa; ausentes: {missing_ccl}"
        )

    # 6. Seção 4: loops de controle LOOP-01..LOOP-04
    sec4 = _extract_section(spec_text, 4)
    loop_rows = _parse_markdown_table_rows(sec4, r"LOOP-\d{2}")
    found_loops = [row[0] for row in loop_rows]
    if found_loops != list(EXPECTED_LOOPS):
        violations.append(
            f"loops LOOP-01..LOOP-04 incompletos ou fora de ordem: encontrado {found_loops}"
        )
    for row in loop_rows:
        if len(row) < 6 or any(not cell for cell in row[:6]):
            violations.append(f"loop {row[0]} com colunas incompletas na Seção 4")

    # 7. Seção 5: threat model TM-STITCH-01..TM-STITCH-06
    sec5 = _extract_section(spec_text, 5)
    threat_rows = _parse_markdown_table_rows(sec5, r"TM-STITCH-\d{2}")
    found_threats = [row[0] for row in threat_rows]
    if found_threats != list(EXPECTED_THREATS):
        violations.append(
            f"threat model TM-STITCH-01..TM-STITCH-06 incompleto ou fora de ordem: encontrado {found_threats}"
        )
    for row in threat_rows:
        if len(row) < 6 or any(not cell for cell in row[:6]):
            violations.append(f"ameaça {row[0]} com colunas incompletas na Seção 5")

    # 8. Seção 6: rollout faseado P0..P6
    sec6 = _extract_section(spec_text, 6)
    phase_rows = _parse_markdown_table_rows(sec6, r"P\d")
    found_phases = [row[0] for row in phase_rows]
    if found_phases != list(EXPECTED_ROLLOUT_PHASES):
        violations.append(f"rollout P0..P6 incompleto ou fora de ordem: encontrado {found_phases}")
    for row in phase_rows:
        if len(row) < 6 or any(not cell for cell in row[:6]):
            violations.append(f"fase {row[0]} com colunas incompletas na Seção 6")

    # 9. Rejeição fail-closed se declarar FROZEN sem bloco completo de aprovação humana explícita
    approval_fields = _parse_freeze_approval_block(spec_text)
    if not approval_fields:
        violations.append("bloco YAML `freeze_approval` obrigatório ausente na Seção 8")
    if _declares_frozen(spec_text):
        if not approval_fields:
            violations.append(
                "ERR_STITCH_UNAPPROVED_FREEZE: documento declara FROZEN sem bloco de aprovação humana"
            )
        else:
            if approval_fields.get("approval_status") != "APPROVED":
                violations.append(
                    "ERR_STITCH_UNAPPROVED_FREEZE: documento declara FROZEN com approval_status != APPROVED"
                )
            for field in REQUIRED_APPROVAL_FIELDS:
                val = approval_fields.get(field, "")
                if not val or "PENDING" in val.upper():
                    violations.append(
                        f"ERR_STITCH_UNAPPROVED_FREEZE: campo de aprovação humana `{field}` ausente ou pendente"
                    )
            ts = approval_fields.get("approval_timestamp_utc", "")
            if not ISO_UTC_RE.match(ts):
                violations.append(
                    f"ERR_STITCH_UNAPPROVED_FREEZE: approval_timestamp_utc inválido para FROZEN: {ts!r}"
                )

    return violations


# ---------------------------------------------------------------------------
# Testes consumidores obrigatórios (pytest e unittest)
# ---------------------------------------------------------------------------


def test_stitch_integration_contract_enforces_invariants_i01_to_i07_and_protected_paths() -> None:
    """Teste consumidor obrigatório: falha imediatamente se qualquer invariante I-01..I-07,
    qualquer ameaça TM-STITCH-01..06, a cláusula `Workspace Health != Scientific Competency` ou
    os paths protegidos (`eval/tasks/`, `eval/verifiers/FROZEN`, `governance/camada0/`,
    `.github/workflows/`) forem removidos do contrato.
    """
    dup_violations = validate_no_duplicate_stitch_specs()
    assert dup_violations == [], "Duplicidade ou ausência do contrato:\n" + "\n".join(
        dup_violations
    )

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_stitch_integration_contract(spec_text)
    assert violations == [], "Violações normativas no contrato Stitch:\n" + "\n".join(violations)

    # Garante fail-closed sob remoção de qualquer invariante I-01..I-07
    for inv_id in EXPECTED_INVARIANTS:
        mutated = "\n".join(
            line for line in spec_text.splitlines() if not line.startswith(f"| `{inv_id}` |")
        )
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover invariante {inv_id}"
        )

    # Garante fail-closed sob remoção de qualquer ameaça TM-STITCH-01..06
    for threat_id in EXPECTED_THREATS:
        mutated = "\n".join(
            line for line in spec_text.splitlines() if not line.startswith(f"| `{threat_id}` |")
        )
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover ameaça {threat_id}"
        )

    # Garante fail-closed sob remoção da cláusula Workspace Health != Scientific Competency
    no_clause = spec_text.replace(EPISTEMIC_SEPARATION_CLAUSE, "Workspace Health Only")
    assert no_clause != spec_text
    assert validate_stitch_integration_contract(no_clause), (
        "Validador deveria falhar ao remover a cláusula Workspace Health != Scientific Competency"
    )

    # Garante fail-closed sob remoção de qualquer path protegido
    for protected_path in PROTECTED_PATHS:
        mutated = "\n".join(
            line
            for line in spec_text.splitlines()
            if not line.startswith(f"| `{protected_path}` |")
        )
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover path protegido {protected_path}"
        )


def test_stitch_integration_contract_real_repository_artifacts_exist_and_align() -> None:
    """Valida a existência real e consistência dos artefatos referenciados em arkhe-chain."""
    assert TASKS_MANIFEST_PATH.is_file(), f"Artefato ausente: {TASKS_MANIFEST_PATH}"
    assert VERIFIERS_FROZEN_PATH.is_file(), f"Artefato ausente: {VERIFIERS_FROZEN_PATH}"
    assert CONSTITUTION_PATH.is_file(), f"Artefato ausente: {CONSTITUTION_PATH}"
    assert ARCHITECTURE_PATH.is_file(), f"Artefato ausente: {ARCHITECTURE_PATH}"
    assert WORKFLOWS_DIR.is_dir(), f"Diretório ausente: {WORKFLOWS_DIR}"
    assert any(WORKFLOWS_DIR.glob("*.yml")), "Nenhum workflow encontrado em .github/workflows/"

    # Validação de eval/tasks/tasks_manifest.json e vínculo com eval/verifiers/FROZEN
    tasks_manifest = json.loads(TASKS_MANIFEST_PATH.read_text(encoding="utf-8"))
    assert tasks_manifest.get("frozen") is True
    assert "eval/tasks" in tasks_manifest.get("write_set_excludes", [])
    assert "eval/verifiers" in tasks_manifest.get("write_set_excludes", [])
    manifest_sha = tasks_manifest.get("manifest_sha256", "")
    assert SHA256_HEX_RE.match(manifest_sha), f"manifest_sha256 inválido: {manifest_sha!r}"

    frozen_text = VERIFIERS_FROZEN_PATH.read_text(encoding="utf-8")
    assert "tasks_manifest=eval/tasks/tasks_manifest.json" in frozen_text
    assert f"tasks_manifest_sha256={manifest_sha}" in frozen_text

    # Validação de governance/camada0/CONSTITUTION-v1.json
    constitution = json.loads(CONSTITUTION_PATH.read_text(encoding="utf-8"))
    payload = constitution.get("payload", {})
    assert payload.get("policy_id") == "arkhe-constitution"
    statements = payload.get("statements", {})
    assert "sign_constitution" in statements.get("reserved", [])
    assert isinstance(constitution.get("signature"), list) and len(constitution["signature"]) > 0

    # Validação de config/architecture.json
    architecture = json.loads(ARCHITECTURE_PATH.read_text(encoding="utf-8"))
    component_ids = {comp.get("id") for comp in architecture.get("components", [])}
    assert "eval" in component_ids
    assert "governance" in component_ids

    # Se .github/CODEOWNERS existir na raiz, deve proteger em modo fail-closed todos os paths protegidos
    if CODEOWNERS_PATH.is_file():
        codeowners_rules: dict[str, list[str]] = {}
        for raw_line in CODEOWNERS_PATH.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            pattern = parts[0].lstrip("/")
            owners = [tok for tok in parts[1:] if tok.startswith("@") and len(tok) > 1]
            codeowners_rules[pattern] = owners
        for protected_path in PROTECTED_PATHS:
            assert protected_path in codeowners_rules, (
                f"Entrada obrigatória ausente em .github/CODEOWNERS: {protected_path}"
            )
            assert codeowners_rules[protected_path], (
                f"Entrada sem proprietário (@owner) em .github/CODEOWNERS: {protected_path}"
            )


def test_stitch_integration_contract_rejects_frozen_without_explicit_human_approval() -> None:
    """Rejeita fail-closed se o documento declarar FROZEN sem bloco de aprovação humana explícita."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")

    # 1. Status normativo alterado para FROZEN mantendo PENDING_HUMAN_SIGNATURE
    unapproved_status = spec_text.replace(
        "| Status normativo | `READY_FOR_FREEZE` |",
        "| Status normativo | `FROZEN` |",
    )
    assert unapproved_status != spec_text
    violations = validate_stitch_integration_contract(unapproved_status)
    assert any("ERR_STITCH_UNAPPROVED_FREEZE" in v for v in violations), (
        f"Esperado ERR_STITCH_UNAPPROVED_FREEZE, obtido: {violations}"
    )

    # 2. Congelamento alterado para FROZEN mantendo PENDING_HUMAN_SIGNATURE
    unapproved_freeze = spec_text.replace(
        "| Congelamento | `NOT_FROZEN` |",
        "| Congelamento | `FROZEN` |",
    )
    assert unapproved_freeze != spec_text
    violations = validate_stitch_integration_contract(unapproved_freeze)
    assert any("ERR_STITCH_UNAPPROVED_FREEZE" in v for v in violations), (
        f"Esperado ERR_STITCH_UNAPPROVED_FREEZE, obtido: {violations}"
    )

    # 3. FROZEN com bloco de aprovação humana removido
    removed_block = re.sub(
        r"```yaml\s*\nfreeze_approval:\s*\n.*?```",
        "",
        unapproved_status,
        flags=re.DOTALL,
    )
    violations = validate_stitch_integration_contract(removed_block)
    assert any("ERR_STITCH_UNAPPROVED_FREEZE" in v for v in violations), (
        f"Esperado ERR_STITCH_UNAPPROVED_FREEZE sem bloco freeze_approval, obtido: {violations}"
    )

    # 4. FROZEN com bloco de aprovação humana completo e válido deve passar
    valid_frozen = (
        spec_text.replace(
            "| Status normativo | `READY_FOR_FREEZE` |", "| Status normativo | `FROZEN` |"
        )
        .replace("| Congelamento | `NOT_FROZEN` |", "| Congelamento | `FROZEN` |")
        .replace("approval_status: PENDING_HUMAN_SIGNATURE", "approval_status: APPROVED")
        .replace("approver_name: PENDING_HUMAN_SIGNATURE", "approver_name: Rafael Oliveira")
        .replace("approver_role: PENDING_HUMAN_SIGNATURE", "approver_role: Founder / Camada 0")
        .replace(
            "approval_timestamp_utc: PENDING_HUMAN_SIGNATURE",
            "approval_timestamp_utc: 2026-12-26T16:00:00Z",
        )
        .replace(
            "approval_signature_ref: PENDING_HUMAN_SIGNATURE",
            "approval_signature_ref: arkhe-founder-l7-prod-v1:sig-ref-001",
        )
    )
    assert validate_stitch_integration_contract(valid_frozen) == []


def test_stitch_integration_contract_rejects_deletion_of_loops_rollout_or_ccl_mapping() -> None:
    """Falha fechado ao remover qualquer LOOP-01..04, fase P0..P6, CCL-I01..I12 ou injetar placeholder."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")

    for loop_id in EXPECTED_LOOPS:
        mutated = "\n".join(
            line for line in spec_text.splitlines() if not line.startswith(f"| `{loop_id}` |")
        )
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover {loop_id}"
        )

    for phase_id in EXPECTED_ROLLOUT_PHASES:
        mutated = "\n".join(
            line for line in spec_text.splitlines() if not line.startswith(f"| `{phase_id}` |")
        )
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover fase {phase_id}"
        )

    for ccl_id in EXPECTED_CCL_INVARIANTS:
        mutated = spec_text.replace(ccl_id, "CCL-REMOVED")
        assert mutated != spec_text
        assert validate_stitch_integration_contract(mutated), (
            f"Validador deveria falhar ao remover cobertura de {ccl_id}"
        )

    assert validate_stitch_integration_contract(spec_text + "\nTODO: preencher depois\n")


class TestAacaStitchIntegrationContract(unittest.TestCase):
    """Compatibilidade com descoberta padrão `python3 -m unittest discover -s scripts/tests`."""

    def test_invariants_and_protected_paths(self) -> None:
        test_stitch_integration_contract_enforces_invariants_i01_to_i07_and_protected_paths()

    def test_real_repository_artifacts(self) -> None:
        test_stitch_integration_contract_real_repository_artifacts_exist_and_align()

    def test_frozen_requires_human_approval(self) -> None:
        test_stitch_integration_contract_rejects_frozen_without_explicit_human_approval()

    def test_loops_rollout_and_ccl_fail_closed(self) -> None:
        test_stitch_integration_contract_rejects_deletion_of_loops_rollout_or_ccl_mapping()


if __name__ == "__main__":
    unittest.main()
