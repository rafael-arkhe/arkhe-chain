import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_architecture import (  # noqa: E402
    ADR_CATALOG_REL_PATH,
    ADR_DECISION_SCHEMA_REL_PATH,
    ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING,
    ADR_TEMPLATE_REL_PATH,
    ALLOWED_ROOT_FILES,
    CANONICAL_RING_PREFIXES,
    CANONICAL_RING_RANKS,
    CANONICAL_RINGS,
    CONNECTOR_BLUEPRINTS_REL_PATH,
    OPENAPI_SPEC_TO_SLO_SERVICE,
    PLACEHOLDER_DECISION_VALUES,
    PRIORITY_GEOPOLITICAL_ADRS,
    REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_DIMENSIONS,
    REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS,
    REQUIRED_SLO_SERVICES,
    RUST_CRATE_ROOTS,
    SLO_BUDGETS_REL_PATH,
    _parse_yaml_scalar,
    check_adr_catalog,
    check_adr_template_geopolitical_power_section,
    check_canonical_identity_kernel_boundary,
    check_connector_blueprints,
    check_dependency_dag_allowlist,
    check_packaging_verification_primitives,
    check_policy_authority_gate_boundary,
    check_pure_verifier_dependencies,
    check_root_files_allowlist,
    check_root_topology,
    check_rust_members_against_registry,
    check_slo_budgets_parity,
    check_verify_wasm_strict_json_boundary,
    derive_rust_members,
    discover_adr_files,
    discover_crates,
    parse_adr_catalog,
    validate_component_rings,
    validate_slo_budgets_parity,
)
from check_openapi_breaking import DEFAULT_OPENAPI_SPECS  # noqa: E402
from strict_io import StrictInvalidUtf8Error, strict_json_loads  # noqa: E402


def _valid_madr_body(
    title: str,
    status: str = "Aceito",
    reversibility: str = "2-way",
    *,
    strategic_scope: str | None = None,
    include_geopolitical_context: bool = False,
) -> str:
    scope_line = f"strategic_scope: {strategic_scope}\n" if strategic_scope else ""
    geopolitical_section = (
        "## Contexto Geopolítico, Histórico e de Sistemas de Poder\n\n"
        "1. Exposição geopolítica e conflito de leis (BR/EU/US, sanções e controles de exportação).\n"
        "2. Filosofia política e sistemas de poder (veto, separação de poderes, reversibilidade, captura).\n"
        "3. Precedentes históricos (história militar de uso dual, história econômica e mundial).\n"
        "4. Dinâmica sociológica e antropológica (incentivos, deriva principal-agente, confiança institucional).\n\n"
        + _valid_geopolitical_power_table()
        + "\n"
        if include_geopolitical_context
        else ""
    )
    return (
        f"# {title}\n\n"
        f"Status: {status}\n"
        "Data: 2026-12-20\n"
        "Escopo: GLOBAL\n"
        f"{scope_line}"
        f"Reversibilidade: {reversibility}\n\n"
        "## Contexto\n\n"
        "Contexto resumido da decisão.\n\n"
        f"{geopolitical_section}"
        "## Decisão\n\n"
        "Decisão normativa adotada.\n\n"
        "## Alternativas Rejeitadas\n\n"
        "- Alternativa descartada.\n\n"
        "## Consequências\n\n"
        "- Consequência verificável.\n\n"
        "## Análise Estrutural, Pre-mortem e Vieses\n\n"
        "- Premissas, steelman, pre-mortem (3 causas + probabilidade), 2ª ordem e gatilho.\n\n"
        "## Validação e Testes Consumidores\n\n"
        "- `python3 -m unittest scripts/tests/test_check_architecture.py -v`\n"
    )


def _valid_geopolitical_power_table() -> str:
    header_row = "| " + " | ".join(REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS) + " |"
    separator_row = (
        "| " + " | ".join("---" for _ in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS) + " |"
    )
    rows = [
        f"| **{dim}** | Exposição exemplo | Falha exemplo | Mitigação exemplo |"
        for dim in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_DIMENSIONS
    ]
    return "\n".join([header_row, separator_row, *rows, ""])


def _valid_geopolitical_power_section() -> str:
    return "\n".join(
        [
            ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING,
            "",
            _valid_geopolitical_power_table(),
        ]
    )


def _write_minimal_catalog(root: Path, rows: list[str]) -> None:
    adr_dir = root / "docs/adr"
    adr_dir.mkdir(parents=True, exist_ok=True)
    (root / ADR_TEMPLATE_REL_PATH).write_text(
        _valid_madr_body("ADR-XXXX — Template", include_geopolitical_context=True),
        encoding="utf-8",
    )
    table = [
        "# Catálogo Mestre de ADRs",
        "",
        "| ID | Título | Status | Data | Caminho |",
        "| --- | --- | --- | --- | --- |",
        *rows,
        "",
    ]
    (root / ADR_CATALOG_REL_PATH).write_text("\n".join(table), encoding="utf-8")


ADR_TEMPLATE_REQUIRED_EPISTEMIC_SECTIONS = (
    "## Alternativas Rejeitadas",
    "## Premissas & Incertezas",
    "## Tensões / Paradoxos Aceitos",
    "## Critério de Falsificação / Gatilho de Revisão",
)


def _find_missing_adr_template_epistemic_sections(content: str) -> list[str]:
    """Retorna erros caso alguma seção epistêmica obrigatória esteja ausente ou vazia no template."""
    errors: list[str] = []
    for heading in ADR_TEMPLATE_REQUIRED_EPISTEMIC_SECTIONS:
        marker = f"\n{heading}\n"
        padded = f"\n{content}\n"
        if marker not in padded:
            errors.append(f"missing epistemic section '{heading}'")
            continue
        _, after_heading = padded.split(marker, 1)
        section_body = after_heading.split("\n## ", 1)[0].strip()
        if not section_body:
            errors.append(f"empty epistemic section '{heading}'")
    return errors


class AdrCatalogCheckTests(unittest.TestCase):
    def test_adr_catalog_check(self):
        """Real repository catalog must index all ADRs with valid scoped IDs and zero errors."""
        self.assertEqual(check_adr_catalog(ROOT), [])
        entries = parse_adr_catalog((ROOT / ADR_CATALOG_REL_PATH).read_text(encoding="utf-8"))
        discovered = discover_adr_files(ROOT)
        self.assertGreaterEqual(len(entries), 30)
        self.assertEqual(len(entries), len(discovered))
        self.assertEqual({entry["path"] for entry in entries}, set(discovered))

    def test_adr_catalog_rejects_unindexed_or_duplicate_id(self):
        """Fail closed when a new ADR is unindexed, collides IDs in the same scope, or lacks MADR structure."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adr1 = "docs/adr/ADR-001-exemplo.md"
            (root / adr1).parent.mkdir(parents=True, exist_ok=True)
            (root / adr1).write_text(_valid_madr_body("ADR-001 — Exemplo"), encoding="utf-8")
            _write_minimal_catalog(
                root,
                [
                    "| `GLOBAL-001` | Exemplo | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-001-exemplo.md](ADR-001-exemplo.md) |"
                ],
            )
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

            # 1. Unindexed (orphan) ADR must fail.
            orphan = "docs/adr/ADR-022-orfao.md"
            (root / orphan).write_text(_valid_madr_body("ADR-022 — Órfão"), encoding="utf-8")
            orphan_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any("unindexed ADR file docs/adr/ADR-022-orfao.md" in err for err in orphan_errors),
                msg=f"expected unindexed ADR error, got: {orphan_errors}",
            )
            (root / orphan).unlink()

            # 2. Duplicate numeric ID in the same scope (even with different zero-padding) must fail.
            dup = "docs/adr/ADR-0001-colisao.md"
            (root / dup).write_text(_valid_madr_body("ADR-0001 — Colisão"), encoding="utf-8")
            _write_minimal_catalog(
                root,
                [
                    "| `GLOBAL-001` | Exemplo | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-001-exemplo.md](ADR-001-exemplo.md) |",
                    "| `GLOBAL-0001` | Colisão | Proposto | 2026-12-20 | "
                    "[docs/adr/ADR-0001-colisao.md](ADR-0001-colisao.md) |",
                ],
            )
            dup_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any("duplicate ADR numeric ID 1 in scope GLOBAL" in err for err in dup_errors),
                msg=f"expected duplicate scope ID error, got: {dup_errors}",
            )
            (root / dup).unlink()

            # 3. New ADR with invalid Status or missing mandatory sections must fail.
            bad = "docs/adr/ADR-023-incompleto.md"
            (root / bad).write_text(
                "# ADR-023 — Incompleto\n\nStatus: RascunhoInvalido\n\n## Contexto\n\nSó contexto.\n",
                encoding="utf-8",
            )
            _write_minimal_catalog(
                root,
                [
                    "| `GLOBAL-001` | Exemplo | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-001-exemplo.md](ADR-001-exemplo.md) |",
                    "| `GLOBAL-023` | Incompleto | Proposto | 2026-12-20 | "
                    "[docs/adr/ADR-023-incompleto.md](ADR-023-incompleto.md) |",
                ],
            )
            bad_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any("invalid Status value" in err for err in bad_errors),
                msg=f"expected invalid Status error, got: {bad_errors}",
            )
            self.assertTrue(
                any("missing mandatory section '## Decisão'" in err for err in bad_errors),
                msg=f"expected missing section error, got: {bad_errors}",
            )
            self.assertTrue(
                any(
                    "missing mandatory section '## Validação e Testes Consumidores'" in err
                    for err in bad_errors
                ),
                msg=f"expected missing validation section error, got: {bad_errors}",
            )

    def test_adr_template_includes_geopolitical_power_section(self):
        """ADR template and priority ADRs must include geopolitical, historical, and power-systems context headers, failing closed when removed."""
        self.assertEqual(check_adr_template_geopolitical_power_section(ROOT), [])

        template_text = (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
        self.assertIn(ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING, template_text)
        for header in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS:
            self.assertIn(
                header,
                template_text,
                msg=f"{ADR_TEMPLATE_REL_PATH} deve conter o cabeçalho obrigatório {header!r}",
            )
        for dimension in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_DIMENSIONS:
            self.assertIn(
                dimension,
                template_text,
                msg=f"{ADR_TEMPLATE_REL_PATH} deve conter a dimensão obrigatória {dimension!r}",
            )

        for adr_rel_path in PRIORITY_GEOPOLITICAL_ADRS:
            adr_text = (ROOT / adr_rel_path).read_text(encoding="utf-8")
            self.assertIn(
                ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING,
                adr_text,
                msg=f"{adr_rel_path} deve incluir '{ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING}'",
            )
            for header in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS:
                self.assertIn(
                    header,
                    adr_text,
                    msg=f"{adr_rel_path} deve incluir o cabeçalho de tabela {header!r}",
                )

        # Negative fail-closed check: removing the section or headers from the template must fail.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adr1 = "docs/adr/ADR-001-exemplo.md"
            (root / adr1).parent.mkdir(parents=True, exist_ok=True)
            (root / adr1).write_text(_valid_madr_body("ADR-001 — Exemplo"), encoding="utf-8")
            _write_minimal_catalog(
                root,
                [
                    "| `GLOBAL-001` | Exemplo | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-001-exemplo.md](ADR-001-exemplo.md) |"
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                _valid_madr_body("ADR-XXXX — Template sem geopolítica"), encoding="utf-8"
            )
            template_errors = check_adr_template_geopolitical_power_section(root)
            self.assertTrue(
                any(ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING in err for err in template_errors),
                msg=f"expected missing geopolitical section error, got: {template_errors}",
            )
            catalog_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any("missing geopolitical table header" in err for err in catalog_errors),
                msg=f"expected missing geopolitical header error in check_adr_catalog, got: {catalog_errors}",
            )

    def test_strategic_adr_requires_geopolitical_and_power_context_section(self):
        """ADR-032+, ADRs com strategic_scope: institutional e o template devem exigir a seção geopolítica e de sistemas de poder."""
        # 1. Template real do repositório deve conter a seção obrigatória e os 4 eixos (8 tópicos) + fronteira POL-G1..G3.
        template_text = (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
        self.assertIn("## Contexto Geopolítico, Histórico e de Sistemas de Poder", template_text)
        for required_term in (
            "Exposição geopolítica",
            "Filosofia política",
            "sistemas de poder",
            "história militar",
            "história econômica",
            "história mundial",
            "sociológica",
            "antropológica",
            "POL-G1..G3",
        ):
            self.assertIn(
                required_term.lower(),
                template_text.lower(),
                msg=f"template {ADR_TEMPLATE_REL_PATH} deve cobrir {required_term!r}",
            )

        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH
        valid_frontmatter = (
            "---\n"
            "reversibility: partially_reversible\n"
            "confidence_p: 0.8\n"
            "premortem_failure_modes:\n"
            '  - "Deriva silenciosa de governança sem alerta em CI"\n'
            "second_order_effects:\n"
            '  - "Maior rigor na revisão institucional de novos ADRs"\n'
            'steelman_alternative: "Validar apenas revisão manual reduz atrito inicial"\n'
            'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
            "---\n\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            adr31 = "docs/adr/ADR-031-legado-recente.md"
            (root / adr31).parent.mkdir(parents=True, exist_ok=True)
            (root / adr31).write_text(_valid_madr_body("ADR-031 — Recente"), encoding="utf-8")
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-031` | Recente | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-031-legado-recente.md](ADR-031-legado-recente.md) |"
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                valid_frontmatter
                + _valid_madr_body("ADR-XXXX — Template", include_geopolitical_context=True),
                encoding="utf-8",
            )
            # ADR-031 sem strategic_scope: institutional continua válido.
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

            # 2. Template sem a seção obrigatória deve falhar fechado.
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                valid_frontmatter + _valid_madr_body("ADR-XXXX — Template sem seção"),
                encoding="utf-8",
            )
            template_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    ADR_TEMPLATE_REL_PATH in err
                    and "Contexto Geopolítico, Histórico e de Sistemas de Poder" in err
                    for err in template_errors
                ),
                msg=f"expected missing template geopolitical section error, got: {template_errors}",
            )
            # Restaurar template válido.
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                valid_frontmatter
                + _valid_madr_body("ADR-XXXX — Template", include_geopolitical_context=True),
                encoding="utf-8",
            )

            # 3. Novo ADR-032 sem a seção obrigatória deve falhar fechado.
            adr32 = "docs/adr/ADR-032-governanca-custodia.md"
            (root / adr32).write_text(
                valid_frontmatter + _valid_madr_body("ADR-032 — Governança e Custódia"),
                encoding="utf-8",
            )
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-031` | Recente | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-031-legado-recente.md](ADR-031-legado-recente.md) |",
                    "| `ADR-032` | Governança e Custódia | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-governanca-custodia.md](ADR-032-governanca-custodia.md) |",
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                valid_frontmatter
                + _valid_madr_body("ADR-XXXX — Template", include_geopolitical_context=True),
                encoding="utf-8",
            )
            adr32_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    adr32 in err
                    and "missing mandatory strategic section '## Contexto Geopolítico, Histórico e de Sistemas de Poder'"
                    in err
                    for err in adr32_errors
                ),
                msg=f"expected missing strategic section error for ADR-032, got: {adr32_errors}",
            )

            # ADR-032 com a seção obrigatória deve passar.
            (root / adr32).write_text(
                valid_frontmatter
                + _valid_madr_body(
                    "ADR-032 — Governança e Custódia", include_geopolitical_context=True
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

            # 4. ADR anterior a 032 marcado com strategic_scope: institutional sem a seção deve falhar fechado.
            adr20 = "docs/adr/ADR-020-escopo-institucional.md"
            (root / adr20).write_text(
                _valid_madr_body(
                    "ADR-020 — Escopo Institucional",
                    strategic_scope="institutional",
                    include_geopolitical_context=False,
                ),
                encoding="utf-8",
            )
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-020` | Escopo Institucional | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-020-escopo-institucional.md](ADR-020-escopo-institucional.md) |",
                    "| `ADR-031` | Recente | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-031-legado-recente.md](ADR-031-legado-recente.md) |",
                    "| `ADR-032` | Governança e Custódia | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-governanca-custodia.md](ADR-032-governanca-custodia.md) |",
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                valid_frontmatter
                + _valid_madr_body("ADR-XXXX — Template", include_geopolitical_context=True),
                encoding="utf-8",
            )
            inst_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    adr20 in err
                    and "missing mandatory strategic section '## Contexto Geopolítico, Histórico e de Sistemas de Poder'"
                    in err
                    for err in inst_errors
                ),
                msg=f"expected missing strategic section error for strategic_scope: institutional ADR, got: {inst_errors}",
            )

            # Com a seção obrigatória presente, passa.
            (root / adr20).write_text(
                _valid_madr_body(
                    "ADR-020 — Escopo Institucional",
                    strategic_scope="institutional",
                    include_geopolitical_context=True,
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

    def test_adr_frontmatter_rejects_missing_decision_schema_fields(self):
        """ADRs >= ADR-032 devem validar frontmatter YAML fechado contra schemas/adr-decision-record.v1.schema.json."""
        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH
        self.assertTrue(schema_src.is_file(), msg=f"missing schema {ADR_DECISION_SCHEMA_REL_PATH}")
        schema_obj = json.loads(schema_src.read_text(encoding="utf-8"))
        self.assertIs(schema_obj.get("additionalProperties"), False)
        self.assertEqual(
            set(schema_obj.get("required", [])),
            {
                "reversibility",
                "confidence_p",
                "premortem_failure_modes",
                "second_order_effects",
                "steelman_alternative",
                "revisit_trigger",
            },
        )

        valid_frontmatter = (
            "---\n"
            "reversibility: partially_reversible\n"
            "confidence_p: 0.8\n"
            "premortem_failure_modes:\n"
            '  - "Deriva silenciosa de schema sem erro em CI"\n'
            "second_order_effects:\n"
            '  - "Aumento do tempo de autoria de ADR compensado por revisões mais rápidas"\n'
            'steelman_alternative: "Validar apenas seções Markdown livres reduz atrito inicial"\n'
            'revisit_trigger: "Revisar após 10 ADRs publicados caso taxa de falso positivo > 5%"\n'
            "---\n\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )

            # 0. ADR-031 sem frontmatter permanece isento (retrocompatibilidade) e ADR-032 completo passa.
            adr31 = "docs/adr/ADR-031-legado.md"
            adr32 = "docs/adr/ADR-032-decisao-estruturada.md"
            (root / adr31).parent.mkdir(parents=True, exist_ok=True)
            (root / adr31).write_text(_valid_madr_body("ADR-031 — Legado"), encoding="utf-8")
            (root / adr32).write_text(
                valid_frontmatter
                + _valid_madr_body(
                    "ADR-032 — Decisão Estruturada", include_geopolitical_context=True
                ),
                encoding="utf-8",
            )
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-031` | Legado | Aceito | 2026-12-20 | "
                    "[docs/adr/ADR-031-legado.md](ADR-031-legado.md) |",
                    "| `ADR-032` | Decisão Estruturada | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-decisao-estruturada.md](ADR-032-decisao-estruturada.md) |",
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

            # 1. ADR-032 sem frontmatter YAML deve falhar fechado.
            (root / adr32).write_text(
                _valid_madr_body("ADR-032 — Sem Frontmatter"), encoding="utf-8"
            )
            missing_fm_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    adr32 in err and "missing mandatory YAML frontmatter" in err
                    for err in missing_fm_errors
                ),
                msg=f"expected missing frontmatter error, got: {missing_fm_errors}",
            )

            # 2. ADR-032 com campos obrigatórios ausentes no frontmatter deve falhar fechado.
            partial_frontmatter = "---\nreversibility: reversible\nconfidence_p: 0.7\n---\n\n"
            (root / adr32).write_text(
                partial_frontmatter + _valid_madr_body("ADR-032 — Incompleto"),
                encoding="utf-8",
            )
            missing_field_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            for field in (
                "premortem_failure_modes",
                "second_order_effects",
                "steelman_alternative",
                "revisit_trigger",
            ):
                self.assertTrue(
                    any(
                        adr32 in err and f"missing required field '{field}'" in err
                        for err in missing_field_errors
                    ),
                    msg=f"expected missing required field '{field}' error, got: {missing_field_errors}",
                )

            # 3. Propriedade extra não declarada viola additionalProperties: false.
            extra_prop_frontmatter = valid_frontmatter.replace(
                "---\n\n",
                'unexpected_extra_key: "proibido"\n---\n\n',
            )
            (root / adr32).write_text(
                extra_prop_frontmatter + _valid_madr_body("ADR-032 — Extra"),
                encoding="utf-8",
            )
            extra_prop_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    adr32 in err and "additional property 'unexpected_extra_key'" in err
                    for err in extra_prop_errors
                ),
                msg=f"expected additionalProperties error, got: {extra_prop_errors}",
            )

            # 4. Valores fora do domínio (enum, intervalo [0,1] e lista vazia) devem falhar fechado.
            invalid_values_frontmatter = (
                "---\n"
                "reversibility: talvez\n"
                "confidence_p: 1.5\n"
                "premortem_failure_modes: []\n"
                "second_order_effects:\n"
                '  - "   "\n'
                'steelman_alternative: "Alternativa válida"\n'
                'revisit_trigger: "Gatilho válido"\n'
                "---\n\n"
            )
            (root / adr32).write_text(
                invalid_values_frontmatter + _valid_madr_body("ADR-032 — Inválido"),
                encoding="utf-8",
            )
            invalid_val_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any("$.reversibility" in err for err in invalid_val_errors),
                msg=f"expected reversibility enum error, got: {invalid_val_errors}",
            )
            self.assertTrue(
                any(
                    "$.confidence_p" in err and "exceeds maximum" in err
                    for err in invalid_val_errors
                ),
                msg=f"expected confidence_p maximum error, got: {invalid_val_errors}",
            )
            self.assertTrue(
                any(
                    "$.premortem_failure_modes" in err and "at least 1 item" in err
                    for err in invalid_val_errors
                ),
                msg=f"expected premortem_failure_modes minItems error, got: {invalid_val_errors}",
            )
            self.assertTrue(
                any("$.second_order_effects[0]" in err for err in invalid_val_errors),
                msg=f"expected whitespace-only second_order_effects item error, got: {invalid_val_errors}",
            )

    def test_adr_catalog_rejects_new_adr_without_reversibility_or_premortem(self):
        """Fail closed when a new ADR (>= ADR-032) omits Reversibilidade, uses invalid value, or lacks structural pre-mortem section."""
        valid_frontmatter = (
            "---\n"
            "reversibility: partially_reversible\n"
            "confidence_p: 0.8\n"
            "premortem_failure_modes:\n"
            '  - "Deriva silenciosa sem alerta em CI"\n'
            "second_order_effects:\n"
            '  - "Maior rigor na revisão de novos ADRs"\n'
            'steelman_alternative: "Validar apenas revisão manual reduz custo inicial"\n'
            'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
            "---\n\n"
        )
        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            adr_path = "docs/adr/ADR-032-nova-decisao.md"
            (root / adr_path).parent.mkdir(parents=True, exist_ok=True)
            catalog_row = (
                "| `ADR-032` | Nova Decisão | Proposto | 2026-12-27 | "
                "[docs/adr/ADR-032-nova-decisao.md](ADR-032-nova-decisao.md) |"
            )
            _write_minimal_catalog(root, [catalog_row])
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            # 1. Valid new ADR with 1-way reversibility and structural pre-mortem section passes.
            (root / adr_path).write_text(
                valid_frontmatter
                + _valid_madr_body(
                    "ADR-032 — Nova Decisão",
                    reversibility="1-way",
                    include_geopolitical_context=True,
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_adr_catalog(root), [])

            # 2. Missing Reversibilidade header must fail closed.
            no_rev_body = valid_frontmatter + _valid_madr_body(
                "ADR-032 — Nova Decisão", include_geopolitical_context=True
            ).replace("Reversibilidade: 2-way\n", "")
            (root / adr_path).write_text(no_rev_body, encoding="utf-8")
            no_rev_errors = check_adr_catalog(root)
            self.assertTrue(
                any("missing mandatory 'Reversibilidade:' header" in err for err in no_rev_errors),
                msg=f"expected missing Reversibilidade error, got: {no_rev_errors}",
            )

            # 3. Invalid Reversibilidade values (including unfilled template placeholder) must fail closed.
            for invalid_rev in ("3-way", "1-way | 2-way"):
                invalid_rev_body = valid_frontmatter + _valid_madr_body(
                    "ADR-032 — Nova Decisão",
                    reversibility=invalid_rev,
                    include_geopolitical_context=True,
                )
                (root / adr_path).write_text(invalid_rev_body, encoding="utf-8")
                invalid_rev_errors = check_adr_catalog(root)
                self.assertTrue(
                    any("invalid Reversibilidade value" in err for err in invalid_rev_errors),
                    msg=f"expected invalid Reversibilidade error for {invalid_rev!r}, got: {invalid_rev_errors}",
                )

            # 4. Missing '## Análise Estrutural, Pre-mortem e Vieses' section must fail closed.
            no_premortem_body = (
                valid_frontmatter + "# ADR-032 — Nova Decisão\n\n"
                "Status: Proposto\n"
                "Data: 2026-12-27\n"
                "Escopo: GLOBAL\n"
                "Reversibilidade: 2-way\n\n"
                "## Contexto\n\nContexto.\n\n"
                "## Contexto Geopolítico, Histórico e de Sistemas de Poder\n\nContexto estratégico.\n\n"
                "## Decisão\n\nDecisão.\n\n"
                "## Alternativas Rejeitadas\n\n- Alternativa.\n\n"
                "## Consequências\n\n- Consequência.\n\n"
                "## Validação e Testes Consumidores\n\n- Teste.\n"
            )
            (root / adr_path).write_text(no_premortem_body, encoding="utf-8")
            no_premortem_errors = check_adr_catalog(root)
            self.assertTrue(
                any(
                    "missing mandatory section '## Análise Estrutural, Pre-mortem e Vieses'" in err
                    for err in no_premortem_errors
                ),
                msg=f"expected missing pre-mortem section error, got: {no_premortem_errors}",
            )

    def test_adr_rejects_contradictory_reversibility_and_cromwell_extremes(self):
        """ADRs >= ADR-032 devem rejeitar contradições entre frontmatter reversibility e Reversibilidade:, além de extremos 0.0/1.0 em confidence_p (regra de Cromwell)."""
        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH
        schema_obj = json.loads(schema_src.read_text(encoding="utf-8"))
        confidence_schema = schema_obj["properties"]["confidence_p"]
        self.assertEqual(confidence_schema.get("minimum"), 0.01)
        self.assertEqual(confidence_schema.get("maximum"), 0.99)

        def _make_adr(fm_reversibility: str, header_reversibility: str, confidence_p: float) -> str:
            frontmatter = (
                "---\n"
                f"reversibility: {fm_reversibility}\n"
                f"confidence_p: {confidence_p}\n"
                "premortem_failure_modes:\n"
                '  - "Falha de calibração ou reversibilidade contraditória não bloqueada em CI"\n'
                "second_order_effects:\n"
                '  - "Decisões irreversíveis classificadas com precisão antes da aprovação"\n'
                'steelman_alternative: "Validar apenas revisão humana reduz rigidez inicial"\n'
                'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
                "---\n\n"
            )
            return frontmatter + _valid_madr_body(
                "ADR-032 — Consistência de Reversibilidade e Cromwell",
                reversibility=header_reversibility,
                include_geopolitical_context=True,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            adr_path = "docs/adr/ADR-032-consistencia-reversibilidade.md"
            (root / adr_path).parent.mkdir(parents=True, exist_ok=True)
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-032` | Consistência de Reversibilidade | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-consistencia-reversibilidade.md](ADR-032-consistencia-reversibilidade.md) |"
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            # 1. Combinações válidas da tabela de compatibilidade + limites de Cromwell (0.01 e 0.99) devem passar.
            for fm_rev, header_rev, conf in (
                ("reversible", "2-way", 0.01),
                ("irreversible", "1-way", 0.99),
                ("partially_reversible", "1-way", 0.5),
                ("partially_reversible", "2-way", 0.75),
            ):
                (root / adr_path).write_text(_make_adr(fm_rev, header_rev, conf), encoding="utf-8")
                self.assertEqual(
                    check_adr_catalog(root, legacy_exempt=frozenset()),
                    [],
                    msg=f"expected valid combination ({fm_rev}, {header_rev}, {conf}) to pass",
                )

            # 2. Contradições entre frontmatter reversibility e cabeçalho Reversibilidade: devem falhar fechado.
            for fm_rev, header_rev in (
                ("irreversible", "2-way"),
                ("reversible", "1-way"),
            ):
                (root / adr_path).write_text(_make_adr(fm_rev, header_rev, 0.75), encoding="utf-8")
                contradiction_errors = check_adr_catalog(root, legacy_exempt=frozenset())
                self.assertTrue(
                    any(
                        adr_path in err and "contradictory reversibility" in err
                        for err in contradiction_errors
                    ),
                    msg=(
                        f"expected contradictory reversibility error for "
                        f"({fm_rev!r}, {header_rev!r}), got: {contradiction_errors}"
                    ),
                )

            # 3. Extremos de Cromwell (confidence_p=0.0 e confidence_p=1.0) devem falhar fechado.
            (root / adr_path).write_text(_make_adr("irreversible", "1-way", 0.0), encoding="utf-8")
            zero_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    "$.confidence_p" in err and "less than minimum 0.01" in err
                    for err in zero_errors
                ),
                msg=f"expected Cromwell lower-bound error for confidence_p=0.0, got: {zero_errors}",
            )

            (root / adr_path).write_text(_make_adr("irreversible", "1-way", 1.0), encoding="utf-8")
            one_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    "$.confidence_p" in err and "exceeds maximum 0.99" in err for err in one_errors
                ),
                msg=f"expected Cromwell upper-bound error for confidence_p=1.0, got: {one_errors}",
            )

    def test_adr_032_rejects_placeholder_frontmatter_values(self):
        """ADRs >= ADR-032 devem rejeitar placeholders (TBD/TODO/N/A/pendente/etc.) e strings < 10 chars no frontmatter."""
        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH
        schema_obj = json.loads(schema_src.read_text(encoding="utf-8"))
        props = schema_obj["properties"]
        self.assertEqual(props["premortem_failure_modes"]["items"].get("minLength"), 10)
        self.assertEqual(props["second_order_effects"]["items"].get("minLength"), 10)
        self.assertEqual(props["steelman_alternative"].get("minLength"), 10)
        self.assertEqual(props["revisit_trigger"].get("minLength"), 10)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            adr_path = "docs/adr/ADR-032-placeholders-frontmatter.md"
            (root / adr_path).parent.mkdir(parents=True, exist_ok=True)
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-032` | Placeholders Frontmatter | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-placeholders-frontmatter.md](ADR-032-placeholders-frontmatter.md) |"
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            valid_body = _valid_madr_body(
                "ADR-032 — Placeholders Frontmatter",
                reversibility="2-way",
                include_geopolitical_context=True,
            )

            # 1. Reprodução adversarial direta: TBD, N/A, 'x' e TODO devem falhar fechado.
            adversarial_fm = (
                "---\n"
                "reversibility: reversible\n"
                "confidence_p: 0.5\n"
                "premortem_failure_modes:\n"
                '  - "TBD"\n'
                "second_order_effects:\n"
                '  - "N/A"\n'
                'steelman_alternative: "x"\n'
                'revisit_trigger: "TODO"\n'
                "---\n\n"
            )
            (root / adr_path).write_text(adversarial_fm + valid_body, encoding="utf-8")
            adv_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            for field_path in (
                "$.premortem_failure_modes[0]",
                "$.second_order_effects[0]",
                "$.steelman_alternative",
                "$.revisit_trigger",
            ):
                self.assertTrue(
                    any(
                        adr_path in err and field_path in err and "length must be >= 10" in err
                        for err in adv_errors
                    ),
                    msg=f"expected minLength >= 10 error at {field_path}, got: {adv_errors}",
                )
            for placeholder_path in (
                "$.premortem_failure_modes[0]",
                "$.second_order_effects[0]",
                "$.revisit_trigger",
            ):
                self.assertTrue(
                    any(
                        adr_path in err and placeholder_path in err and "placeholder" in err
                        for err in adv_errors
                    ),
                    msg=f"expected placeholder error at {placeholder_path}, got: {adv_errors}",
                )

            # 2. Placeholders com padding de espaços (>= 10 chars brutos) ainda devem ser bloqueados.
            expected_placeholders = {
                "tbd",
                "todo",
                "n/a",
                "na",
                "pendente",
                "a definir",
                "nenhum",
                "nenhuma",
                "-",
                "--",
                "---",
                "—",
            }
            self.assertEqual(set(PLACEHOLDER_DECISION_VALUES), expected_placeholders)
            for token in sorted(PLACEHOLDER_DECISION_VALUES):
                padded = f"    {token.upper()}    "
                if len(padded) < 10:
                    padded = f"     {token.upper()}     "
                padded_fm = (
                    "---\n"
                    "reversibility: reversible\n"
                    "confidence_p: 0.65\n"
                    "premortem_failure_modes:\n"
                    '  - "Falha real de sincronização entre schema e validador em CI"\n'
                    "second_order_effects:\n"
                    '  - "Maior rigor na revisão de novos ADRs sem aumentar falsos positivos"\n'
                    f'steelman_alternative: "{padded}"\n'
                    'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
                    "---\n\n"
                )
                (root / adr_path).write_text(padded_fm + valid_body, encoding="utf-8")
                pad_errors = check_adr_catalog(root, legacy_exempt=frozenset())
                self.assertTrue(
                    any(
                        adr_path in err and "$.steelman_alternative" in err and "placeholder" in err
                        for err in pad_errors
                    ),
                    msg=f"expected placeholder rejection for padded {token!r}, got: {pad_errors}",
                )

            # 3. String curta com padding de espaços ('    x     ') deve falhar fechado.
            short_padded_fm = (
                "---\n"
                "reversibility: reversible\n"
                "confidence_p: 0.65\n"
                "premortem_failure_modes:\n"
                '  - "Falha real de sincronização entre schema e validador em CI"\n'
                "second_order_effects:\n"
                '  - "Maior rigor na revisão de novos ADRs sem aumentar falsos positivos"\n'
                'steelman_alternative: "Validar apenas revisão manual reduz atrito inicial"\n'
                'revisit_trigger: "    x     "\n'
                "---\n\n"
            )
            (root / adr_path).write_text(short_padded_fm + valid_body, encoding="utf-8")
            short_pad_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            self.assertTrue(
                any(
                    adr_path in err and "$.revisit_trigger" in err and "at least 10" in err
                    for err in short_pad_errors
                ),
                msg=f"expected non-whitespace minLength error for padded 'x', got: {short_pad_errors}",
            )

            # 4. ADR-032 com frontmatter substantivo (>= 10 chars não-placeholder) passa.
            valid_fm = (
                "---\n"
                "reversibility: reversible\n"
                "confidence_p: 0.75\n"
                "premortem_failure_modes:\n"
                '  - "Falha real de sincronização entre schema e validador em CI"\n'
                "second_order_effects:\n"
                '  - "Maior rigor na revisão de novos ADRs sem aumentar falsos positivos"\n'
                'steelman_alternative: "Validar apenas revisão manual reduz atrito inicial"\n'
                'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
                "---\n\n"
            )
            (root / adr_path).write_text(valid_fm + valid_body, encoding="utf-8")
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

    def test_adr_032_rejects_trivial_one_char_section_bodies(self):
        """ADRs >= ADR-032 devem rejeitar seções obrigatórias com 1 caractere, placeholders ou apenas comentários HTML."""
        schema_src = ROOT / ADR_DECISION_SCHEMA_REL_PATH
        valid_fm = (
            "---\n"
            "reversibility: reversible\n"
            "confidence_p: 0.75\n"
            "premortem_failure_modes:\n"
            '  - "Falha real de sincronização entre schema e validador em CI"\n'
            "second_order_effects:\n"
            '  - "Maior rigor na revisão de novos ADRs sem aumentar falsos positivos"\n'
            'steelman_alternative: "Validar apenas revisão manual reduz atrito inicial"\n'
            'revisit_trigger: "Revisar após 10 ADRs publicados caso falso positivo > 5%"\n'
            "---\n\n"
        )
        mandatory_labels = (
            "Contexto",
            "Contexto Geopolítico, Histórico e de Sistemas de Poder",
            "Decisão",
            "Alternativas Rejeitadas",
            "Consequências",
            "Análise Estrutural, Pre-mortem e Vieses",
            "Validação e Testes Consumidores",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ADR_DECISION_SCHEMA_REL_PATH).parent.mkdir(parents=True, exist_ok=True)
            (root / ADR_DECISION_SCHEMA_REL_PATH).write_text(
                schema_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            adr_path = "docs/adr/ADR-032-secoes-triviais.md"
            (root / adr_path).parent.mkdir(parents=True, exist_ok=True)
            _write_minimal_catalog(
                root,
                [
                    "| `ADR-032` | Seções Triviais | Proposto | 2026-12-27 | "
                    "[docs/adr/ADR-032-secoes-triviais.md](ADR-032-secoes-triviais.md) |"
                ],
            )
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            # 1. Seções obrigatórias preenchidas com apenas 1 caractere ('x') devem falhar fechado.
            one_char_doc = (
                valid_fm
                + "# ADR-032 — Seções Triviais\n\n"
                + "Status: Proposto\n"
                + "Data: 2026-12-27\n"
                + "Escopo: GLOBAL\n"
                + "Reversibilidade: 2-way\n\n"
                + "\n".join(f"## {label}\n\nx\n" for label in mandatory_labels)
            )
            (root / adr_path).write_text(one_char_doc, encoding="utf-8")
            one_char_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            for label in mandatory_labels:
                self.assertTrue(
                    any(
                        adr_path in err and f"'## {label}'" in err and "at least 10" in err
                        for err in one_char_errors
                    ),
                    msg=f"expected substantive content error for section '## {label}', got: {one_char_errors}",
                )

            # 2. Seções preenchidas apenas com comentários HTML ou listas de placeholders devem falhar fechado.
            placeholder_and_comment_doc = (
                valid_fm
                + "# ADR-032 — Seções com Placeholders e Comentários\n\n"
                + "Status: Proposto\n"
                + "Data: 2026-12-27\n"
                + "Escopo: GLOBAL\n"
                + "Reversibilidade: 2-way\n\n"
                + "## Contexto\n\n<!-- comentário HTML longo que não deve contar como conteúdo -->\n\n"
                + "## Contexto Geopolítico, Histórico e de Sistemas de Poder\n\n- TBD\n- TODO\n- N/A\n- pendente\n\n"
                + "## Decisão\n\n- a definir\n\n"
                + "## Alternativas Rejeitadas\n\n- nenhuma\n\n"
                + "## Consequências\n\n---\n\n"
                + "## Análise Estrutural, Pre-mortem e Vieses\n\n<!-- preencher depois -->\n—\n\n"
                + "## Validação e Testes Consumidores\n\n...\n"
            )
            (root / adr_path).write_text(placeholder_and_comment_doc, encoding="utf-8")
            placeholder_errors = check_adr_catalog(root, legacy_exempt=frozenset())
            for label in mandatory_labels:
                self.assertTrue(
                    any(
                        adr_path in err and f"'## {label}'" in err and "at least 10" in err
                        for err in placeholder_errors
                    ),
                    msg=f"expected placeholder/comment rejection for '## {label}', got: {placeholder_errors}",
                )

            # 3. ADR-032 com seções substantivas (>= 10 caracteres reais) passa.
            (root / adr_path).write_text(
                valid_fm
                + _valid_madr_body(
                    "ADR-032 — Seções Substantivas",
                    reversibility="2-way",
                    include_geopolitical_context=True,
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_adr_catalog(root, legacy_exempt=frozenset()), [])

    def test_adr_template_has_epistemic_sections(self):
        """Garante que docs/adr/0000-template.md mantém as quatro seções epistêmicas obrigatórias (fail-closed)."""
        template_path = ROOT / ADR_TEMPLATE_REL_PATH
        self.assertTrue(
            template_path.is_file(),
            msg=f"template de ADR obrigatório ausente: {template_path}",
        )
        content = template_path.read_text(encoding="utf-8")
        self.assertEqual(
            _find_missing_adr_template_epistemic_sections(content),
            [],
            msg="docs/adr/0000-template.md deve manter todas as seções epistêmicas obrigatórias",
        )

        # Controle negativo fail-closed: remover ou esvaziar qualquer seção epistêmica deve falhar imediatamente.
        for heading in ADR_TEMPLATE_REQUIRED_EPISTEMIC_SECTIONS:
            without_heading = content.replace(heading, "## Seção Removida")
            missing_errors = _find_missing_adr_template_epistemic_sections(without_heading)
            self.assertTrue(
                any(f"missing epistemic section '{heading}'" in err for err in missing_errors),
                msg=f"remoção de '{heading}' deve falhar fechado, obtido: {missing_errors}",
            )

            before, after = content.split(f"{heading}\n", 1)
            next_idx = after.find("\n## ")
            tail = after[next_idx:] if next_idx != -1 else "\n"
            emptied = f"{before}{heading}\n{tail}"
            empty_errors = _find_missing_adr_template_epistemic_sections(emptied)
            self.assertTrue(
                any(f"empty epistemic section '{heading}'" in err for err in empty_errors),
                msg=f"esvaziamento de '{heading}' deve falhar fechado, obtido: {empty_errors}",
            )

    def test_parse_yaml_scalar_rejects_escaped_surrogate(self):
        """_parse_yaml_scalar e strict_json_loads devem rejeitar surrogates UTF-16 escapados isolados (fail-closed)."""
        for raw_surrogate in ('"\\ud800"', '"\\udc00"'):
            with self.assertRaises(ValueError):
                _parse_yaml_scalar(raw_surrogate)
            with self.assertRaises(StrictInvalidUtf8Error):
                strict_json_loads(raw_surrogate, source="<test-surrogate>")

        for nested_payload in (
            '{"\\ud800": "chave"}',
            '{"a": [{"b": "\\udc00"}]}',
        ):
            with self.assertRaises(StrictInvalidUtf8Error):
                strict_json_loads(nested_payload, source="<test-nested-surrogate>")

        # Par surrogate UTF-16 válido deve continuar sendo decodificado normalmente.
        self.assertEqual(_parse_yaml_scalar('"\\ud83d\\ude00"'), "😀")
        self.assertEqual(strict_json_loads('"\\ud83d\\ude00"', source="<test-pair>"), "😀")


class WorkspaceArchitectureRegistrationTests(unittest.TestCase):
    def test_fuzz_workspace_member_registered_in_architecture_json(self):
        """Workspace member `fuzz` must be derived from architecture-registry.toml without duplicating `rust_members` in config/architecture.json."""
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        workspace_members = cargo["workspace"]["members"]
        architecture = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))

        self.assertNotIn(
            "rust_members",
            architecture,
            msg="config/architecture.json não deve duplicar `rust_members`; a fonte canônica única é architecture-registry.toml",
        )
        derived_members = derive_rust_members(ROOT)
        self.assertIn("fuzz", workspace_members)
        self.assertIn("fuzz", derived_members)
        self.assertEqual(workspace_members, derived_members)
        self.assertEqual(check_rust_members_against_registry(ROOT), [])

        component_paths = {component["path"] for component in architecture["components"]}
        self.assertIn("fuzz", component_paths)

        self.assertIn("fuzz", RUST_CRATE_ROOTS)
        discovered_with_fuzz = discover_crates(ROOT, RUST_CRATE_ROOTS, set())
        self.assertIn("fuzz", discovered_with_fuzz)

        roots_without_fuzz = tuple(root for root in RUST_CRATE_ROOTS if root != "fuzz")
        self.assertNotIn("fuzz", discover_crates(ROOT, roots_without_fuzz, set()))

        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_architecture.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS unified architecture", proc.stdout)

    def test_rust_members_registry_contract_fails_closed_on_duplication_or_drift(self):
        """Deve falhar fechado se `config/architecture.json` duplicar `rust_members` ou se `Cargo.toml` divergir de `architecture-registry.toml`."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir(parents=True)
            (root / "config/architecture.json").write_text(
                json.dumps({"version": 1, "rust_members": ["kernel/arkhe-core"]}),
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["kernel/arkhe-core", "contracts/cosmwasm/receipt-anchor"]\n',
                encoding="utf-8",
            )
            (root / "architecture-registry.toml").write_text(
                '[workspaces."rafael-arkhe/arkhe-chain"]\n'
                'root = "."\n'
                '[[workspaces."rafael-arkhe/arkhe-chain".exceptions]]\n'
                'path = "contracts/cosmwasm"\n'
                'reason = "Workspace CosmWasm isolado"\n\n'
                "[reserved_crates.arkhe-core]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "kernel/arkhe-core"\n\n'
                "[reserved_crates.arkhe-kernel]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "kernel/arkhe-kernel"\n\n'
                "[domain_crates.xclock-heartbeat-supervisor]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "contracts/cosmwasm/xclock-heartbeat-supervisor"\n',
                encoding="utf-8",
            )

            errors = check_rust_members_against_registry(root)
            self.assertTrue(
                any("rust_members" in err and "config/architecture.json" in err for err in errors),
                msg=f"expected duplicate rust_members error, got: {errors}",
            )
            self.assertTrue(
                any("contracts/cosmwasm/receipt-anchor" in err for err in errors),
                msg=f"expected exempted workspace overlap error, got: {errors}",
            )
            self.assertTrue(
                any("kernel/arkhe-kernel" in err for err in errors),
                msg=f"expected missing canonical crate error, got: {errors}",
            )
            self.assertFalse(
                any("xclock-heartbeat-supervisor" in err for err in errors),
                msg=f"exempted crate should not be required in root workspace, got: {errors}",
            )

            # Caso válido: sem rust_members em config/architecture.json e Cargo.toml alinhado ao registro.
            (root / "config/architecture.json").write_text(
                json.dumps({"version": 1}),
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["kernel/arkhe-core", "kernel/arkhe-kernel"]\n',
                encoding="utf-8",
            )
            self.assertEqual(check_rust_members_against_registry(root), [])
            self.assertEqual(
                derive_rust_members(root),
                ["kernel/arkhe-core", "kernel/arkhe-kernel"],
            )

    def test_pure_verifier_rejects_target_cfg_forbidden_dependency(self):
        """Pure verifier deve rejeitar dependências proibidas em target.<cfg>.dependencies e build-dependencies, permitindo apenas dev-dependencies."""
        architecture = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        forbid = architecture["pure_verifier"]["forbid_dependencies"]
        self.assertIn("rusqlite", forbid)

        # 1. Dependência proibida sob [target.'cfg(not(target_arch = "wasm32"))'.dependencies] deve falhar fechado.
        manifest_target_dep = tomllib.loads(
            """
[package]
name = "arkhe-verify-core"
version = "0.1.0"

[dependencies]
sha2 = "0.10"

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
rusqlite = { version = "0.43", features = ["bundled"], optional = true }
"""
        )
        self.assertEqual(
            check_pure_verifier_dependencies(manifest_target_dep, forbid),
            ["rusqlite"],
        )

        # 2. Renomeação via `package = "rusqlite"` sob target.<cfg>.dependencies também deve falhar fechado.
        manifest_target_renamed = tomllib.loads(
            """
[package]
name = "arkhe-verify-core"
version = "0.1.0"

[target.'cfg(unix)'.dependencies]
sqlite_alias = { package = "rusqlite", version = "0.43" }
"""
        )
        self.assertEqual(
            check_pure_verifier_dependencies(manifest_target_renamed, forbid),
            ["rusqlite"],
        )

        # 3. Dependência proibida sob target.<cfg>.build-dependencies também deve falhar fechado.
        manifest_target_build_dep = tomllib.loads(
            """
[package]
name = "arkhe-verify-core"
version = "0.1.0"

[target.'cfg(not(target_arch = "wasm32"))'.build-dependencies]
tokio = "1"
"""
        )
        self.assertEqual(
            check_pure_verifier_dependencies(manifest_target_build_dep, forbid),
            ["tokio"],
        )

        # 4. Dependência em [dev-dependencies] ou [target.<cfg>.dev-dependencies] é permitida (escopo exclusivo de examples/tests).
        manifest_dev_only = tomllib.loads(
            """
[package]
name = "arkhe-verify-core"
version = "0.1.0"

[dependencies]
sha2 = "0.10"

[dev-dependencies]
rusqlite = { version = "0.43", features = ["bundled"] }

[target.'cfg(not(target_arch = "wasm32"))'.dev-dependencies]
tokio = "1"
"""
        )
        self.assertEqual(check_pure_verifier_dependencies(manifest_dev_only, forbid), [])


class SloBudgetsParityTests(unittest.TestCase):
    def test_slo_budgets_parity_passes_on_real_repo(self):
        """scripts/load/slo-budgets.json deve manter paridade estrita com connectors-blueprints.json."""
        self.assertEqual(check_slo_budgets_parity(ROOT), [])

    def test_slo_budgets_parity_fails_closed_when_missing_or_permissive(self):
        """Ausência de slo-budgets.json ou relaxamento de p95/p99 acima do blueprint deve falhar fechado."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            missing_errors = check_slo_budgets_parity(
                ROOT, budgets_path=tmp_root / "missing-slo-budgets.json"
            )
            self.assertTrue(
                any("missing budget file" in err for err in missing_errors),
                msg=f"expected missing budget file error, got: {missing_errors}",
            )

            budgets = json.loads((ROOT / SLO_BUDGETS_REL_PATH).read_text(encoding="utf-8"))
            budgets["connectors"]["agievm"]["p95_ms"] = 999
            budgets["connectors"]["agievm"]["timeout_ms"] = 15000
            budgets["connectors"]["juno"]["timeout_ms"] = 30000
            budgets["services"]["arkhe-ask"]["p99_ms"] = 9999
            budgets["services"]["arkhe-runtime"]["timeout_ms"] = 15000
            mutated = tmp_root / "slo-budgets.json"
            mutated.write_text(json.dumps(budgets), encoding="utf-8")

            errors = check_slo_budgets_parity(ROOT, budgets_path=mutated)
            self.assertTrue(
                any(
                    "connectors.agievm" in err and "exceeds blueprint SLA" in err for err in errors
                ),
                msg=f"expected connector SLA breach error, got: {errors}",
            )
            self.assertTrue(
                any("connectors.agievm" in err and "timeout_ms=15000" in err for err in errors),
                msg=f"expected agievm timeout_ms breach error, got: {errors}",
            )
            self.assertTrue(
                any("connectors.juno" in err and "timeout_ms=30000" in err for err in errors),
                msg=f"expected juno timeout_ms breach error, got: {errors}",
            )
            self.assertTrue(
                any("services.arkhe-ask" in err and "exceeds blueprint" in err for err in errors),
                msg=f"expected service SLA breach error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "services.arkhe-runtime" in err and "timeout_ms=15000" in err for err in errors
                ),
                msg=f"expected arkhe-runtime timeout_ms breach error, got: {errors}",
            )

    def test_slo_budgets_fail_closed_on_missing_service_or_auth_bypass(self):
        """Remover arkhe-custody/arkhe_serving_gateway/aaca-evidence-api, rota não-health, fail_on_missing_auth ou guardrail k6/Makefile deve falhar fechado."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            base_budgets = json.loads((ROOT / SLO_BUDGETS_REL_PATH).read_text(encoding="utf-8"))

            # 0. Contrato positivo de aaca-evidence-api: rotas GET /readyz, GET /metrics e POST /v1/evidences assinada.
            evidence_svc = base_budgets["services"]["aaca-evidence-api"]
            self.assertEqual(evidence_svc["blueprint_ref"], "mcp")
            evidence_routes = {(r["method"], r["path"]): r for r in evidence_svc["routes"]}
            self.assertIn(("GET", "/readyz"), evidence_routes)
            self.assertIn(("GET", "/metrics"), evidence_routes)
            self.assertIn(("POST", "/v1/evidences"), evidence_routes)
            submit_route = evidence_routes[("POST", "/v1/evidences")]
            self.assertIs(submit_route.get("requires_signed_body"), True)
            self.assertEqual(submit_route.get("body_env"), "EVIDENCE_SUBMIT_BODY_FILE")
            self.assertEqual(submit_route.get("expected_status"), 201)
            self.assertEqual(
                submit_route.get("headers"),
                {
                    "Idempotency-Key": "slo-evidence-${VU}-${ITER}",
                    "X-Arkhe-Tenant-ID": "slo-probe",
                },
            )
            # 1. Ausência de arkhe-custody, arkhe_serving_gateway ou aaca-evidence-api deve falhar fechado.
            for svc_name in ("arkhe-custody", "arkhe_serving_gateway", "aaca-evidence-api"):
                mutated_budgets = json.loads(json.dumps(base_budgets))
                mutated_budgets["services"].pop(svc_name, None)
                mutated_path = tmp_root / f"missing-{svc_name}.json"
                mutated_path.write_text(json.dumps(mutated_budgets), encoding="utf-8")
                errors = check_slo_budgets_parity(ROOT, budgets_path=mutated_path)
                self.assertTrue(
                    any(f"missing required service '{svc_name}'" in err for err in errors),
                    msg=f"expected missing service error for {svc_name}, got: {errors}",
                )

            # 1b. Remover POST /v1/evidences de aaca-evidence-api (deixando apenas /readyz e /metrics) deve falhar fechado.
            evidence_probes_only = json.loads(json.dumps(base_budgets))
            evidence_probes_only["services"]["aaca-evidence-api"]["routes"] = [
                r
                for r in evidence_probes_only["services"]["aaca-evidence-api"]["routes"]
                if not (r.get("method") == "POST" and r.get("path") == "/v1/evidences")
            ]
            evidence_probes_only_path = tmp_root / "evidence-probes-only.json"
            evidence_probes_only_path.write_text(json.dumps(evidence_probes_only), encoding="utf-8")
            evidence_probe_errors = check_slo_budgets_parity(
                ROOT, budgets_path=evidence_probes_only_path
            )
            self.assertTrue(
                any(
                    "services.aaca-evidence-api" in err and "non-health" in err
                    for err in evidence_probe_errors
                ),
                msg=f"expected non-health route error for aaca-evidence-api, got: {evidence_probe_errors}",
            )

            # 1c. Remover body_env de rota requires_signed_body=true em aaca-evidence-api deve falhar fechado.
            evidence_missing_body_env = json.loads(json.dumps(base_budgets))
            for route in evidence_missing_body_env["services"]["aaca-evidence-api"]["routes"]:
                if route.get("path") == "/v1/evidences":
                    route.pop("body_env", None)
            evidence_missing_body_env_path = tmp_root / "evidence-missing-body-env.json"
            evidence_missing_body_env_path.write_text(
                json.dumps(evidence_missing_body_env), encoding="utf-8"
            )
            evidence_body_env_errors = check_slo_budgets_parity(
                ROOT, budgets_path=evidence_missing_body_env_path
            )
            self.assertTrue(
                any(
                    "services.aaca-evidence-api" in err and "body_env" in err
                    for err in evidence_body_env_errors
                ),
                msg=f"expected body_env error for aaca-evidence-api, got: {evidence_body_env_errors}",
            )

            # 2. Serviço com apenas rotas de health/ready (sem rota funcional) deve falhar fechado.
            health_only = json.loads(json.dumps(base_budgets))
            health_only["services"]["arkhe-runtime"]["routes"] = [
                {"name": "health", "method": "GET", "path": "/health", "expected_status": 200},
                {
                    "name": "v1_health",
                    "method": "GET",
                    "path": "/v1/health",
                    "expected_status": 200,
                },
            ]
            health_only_path = tmp_root / "health-only.json"
            health_only_path.write_text(json.dumps(health_only), encoding="utf-8")
            health_errors = check_slo_budgets_parity(ROOT, budgets_path=health_only_path)
            self.assertTrue(
                any(
                    "services.arkhe-runtime" in err and "non-health" in err for err in health_errors
                ),
                msg=f"expected non-health route error, got: {health_errors}",
            )

            # 3. Desabilitar fail_on_missing_auth em load/stress deve falhar fechado.
            auth_bypass_budgets = json.loads(json.dumps(base_budgets))
            auth_bypass_budgets["profiles"]["load"]["fail_on_missing_auth"] = False
            auth_bypass_budgets["profiles"]["stress"].pop("fail_on_missing_auth", None)
            auth_bypass_path = tmp_root / "auth-bypass-budgets.json"
            auth_bypass_path.write_text(json.dumps(auth_bypass_budgets), encoding="utf-8")
            auth_budget_errors = check_slo_budgets_parity(ROOT, budgets_path=auth_bypass_path)
            self.assertTrue(
                any(
                    "profiles.load" in err and "fail_on_missing_auth" in err
                    for err in auth_budget_errors
                ),
                msg=f"expected load fail_on_missing_auth error, got: {auth_budget_errors}",
            )
            self.assertTrue(
                any(
                    "profiles.stress" in err and "fail_on_missing_auth" in err
                    for err in auth_budget_errors
                ),
                msg=f"expected stress fail_on_missing_auth error, got: {auth_budget_errors}",
            )

            # 4. Script k6 que apenas filtra requires_auth sem falhar fechado deve falhar.
            permissive_k6 = tmp_root / "http-slo.k6.js"
            permissive_k6.write_text(
                "const activeRoutes = serviceConfig.routes.filter((r) => !(r.requires_auth && !AUTH_TOKEN));\n",
                encoding="utf-8",
            )
            k6_errors = check_slo_budgets_parity(ROOT, k6_script_path=permissive_k6)
            self.assertTrue(
                any("http-slo.k6.js" in err and "fail-closed" in err for err in k6_errors),
                msg=f"expected k6 fail-closed auth error, got: {k6_errors}",
            )

            # 5. Makefile sem acoplamento de npm run test:load:budgets em check-contracts deve falhar.
            uncoupled_makefile = tmp_root / "Makefile"
            uncoupled_makefile.write_text(
                "check-contracts:\n\tpython3 scripts/check_openapi_breaking.py --check-breaking $(BASE_REF)\n",
                encoding="utf-8",
            )
            makefile_errors = check_slo_budgets_parity(ROOT, makefile_path=uncoupled_makefile)
            self.assertTrue(
                any(
                    "Makefile" in err and "npm run test:load:budgets" in err
                    for err in makefile_errors
                ),
                msg=f"expected Makefile check-contracts coupling error, got: {makefile_errors}",
            )

    def test_every_openapi_gateway_has_slo_budget_entry(self):
        """Paridade 1:1 entre DEFAULT_OPENAPI_SPECS e slo-budgets.json deve passar no baseline e falhar fechado em qualquer drift."""
        self.assertEqual(validate_slo_budgets_parity(ROOT), [])
        self.assertIn("aaca-evidence-api", REQUIRED_SLO_SERVICES)
        self.assertEqual(
            OPENAPI_SPEC_TO_SLO_SERVICE.get("schemas/aaca/aaca-evidence-api.openapi.v1.json"),
            "aaca-evidence-api",
        )

        budgets = json.loads((ROOT / SLO_BUDGETS_REL_PATH).read_text(encoding="utf-8"))
        self.assertEqual(set(DEFAULT_OPENAPI_SPECS), set(OPENAPI_SPEC_TO_SLO_SERVICE.keys()))
        for spec_path in DEFAULT_OPENAPI_SPECS:
            svc_name = OPENAPI_SPEC_TO_SLO_SERVICE[spec_path]
            self.assertIn(
                svc_name,
                budgets["services"],
                msg=f"OpenAPI spec '{spec_path}' deve possuir orçamento em slo-budgets.json para '{svc_name}'",
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)

            # 1. Novo spec em DEFAULT_OPENAPI_SPECS sem mapeamento em OPENAPI_SPEC_TO_SLO_SERVICE deve falhar fechado.
            unmapped_spec = "apps/unmapped-gateway/openapi.json"
            unmapped_errors = validate_slo_budgets_parity(
                ROOT,
                openapi_specs=(*DEFAULT_OPENAPI_SPECS, unmapped_spec),
            )
            self.assertTrue(
                any("openapi_parity" in err and unmapped_spec in err for err in unmapped_errors),
                msg=f"expected unmapped OpenAPI spec error, got: {unmapped_errors}",
            )

            # 2. Spec mapeado para serviço ausente em slo-budgets.json deve falhar fechado.
            missing_aaca = json.loads(json.dumps(budgets))
            missing_aaca["services"].pop("aaca-evidence-api", None)
            missing_aaca_path = tmp_root / "missing-aaca.json"
            missing_aaca_path.write_text(json.dumps(missing_aaca), encoding="utf-8")
            missing_aaca_errors = validate_slo_budgets_parity(ROOT, budgets_path=missing_aaca_path)
            self.assertTrue(
                any(
                    "openapi_parity" in err
                    and "schemas/aaca/aaca-evidence-api.openapi.v1.json" in err
                    and "aaca-evidence-api" in err
                    for err in missing_aaca_errors
                ),
                msg=f"expected openapi_parity missing service error, got: {missing_aaca_errors}",
            )

            # 3. Mapeamento duplicado (dois specs apontando para o mesmo serviço) viola paridade 1:1 e deve falhar fechado.
            dup_mapping = dict(OPENAPI_SPEC_TO_SLO_SERVICE)
            dup_mapping["schemas/aaca/aaca-evidence-api.openapi.v1.json"] = "arkhe-ask"
            dup_errors = validate_slo_budgets_parity(ROOT, spec_to_service=dup_mapping)
            self.assertTrue(
                any(
                    "openapi_parity" in err and "duplicate 1:1 mapping" in err for err in dup_errors
                ),
                msg=f"expected duplicate 1:1 mapping error, got: {dup_errors}",
            )

            # 4. Entrada órfã/obsoleta em OPENAPI_SPEC_TO_SLO_SERVICE fora de DEFAULT_OPENAPI_SPECS deve falhar fechado.
            stale_mapping = dict(OPENAPI_SPEC_TO_SLO_SERVICE)
            stale_mapping["apps/stale-gateway/openapi.json"] = "stale-gateway"
            stale_errors = validate_slo_budgets_parity(ROOT, spec_to_service=stale_mapping)
            self.assertTrue(
                any("openapi_parity" in err and "stale mapping" in err for err in stale_errors),
                msg=f"expected stale mapping error, got: {stale_errors}",
            )


class ConnectorBlueprintsGuardTests(unittest.TestCase):
    def test_connector_blueprints_rejects_relaxed_timeouts_or_missing_witness_codes(self):
        """Relaxar timeout_ms, desativar failover Juno ou omitir códigos witness do CRM Bridge deve falhar fechado."""
        self.assertEqual(check_connector_blueprints(ROOT), [])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            catalog = json.loads((ROOT / CONNECTOR_BLUEPRINTS_REL_PATH).read_text(encoding="utf-8"))
            catalog["connectors"]["agievm"]["sla"]["timeout_ms"] = 15000
            catalog["connectors"]["juno"]["sla"]["timeout_ms"] = 30000
            catalog["connectors"]["juno"]["multi_endpoint_failover"] = {
                "supported": False,
                "status": "deferred_to_dedicated_pr",
                "note": "obsoleto",
            }
            catalog["connectors"]["salesforce-crm-bridge"]["fail_closed_modes"] = [
                mode
                for mode in catalog["connectors"]["salesforce-crm-bridge"]["fail_closed_modes"]
                if mode not in {"ERR_WITNESS_REQUIRED", "ERR_ROLLBACK_DETECTED"}
            ]
            mutated = tmp_root / "connectors-blueprints.json"
            mutated.write_text(json.dumps(catalog), encoding="utf-8")

            errors = check_connector_blueprints(ROOT, catalog_path=mutated)
            self.assertTrue(
                any(
                    "connector_blueprints[agievm]" in err
                    and "exceeds canonical ceiling 5000" in err
                    for err in errors
                ),
                msg=f"expected agievm timeout ceiling error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "connector_blueprints[juno]" in err and "exceeds canonical ceiling 10000" in err
                    for err in errors
                ),
                msg=f"expected juno timeout ceiling error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "connector_blueprints[juno]" in err
                    and "multi_endpoint_failover.supported must be true" in err
                    for err in errors
                ),
                msg=f"expected juno failover supported error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "connector_blueprints[salesforce-crm-bridge]" in err
                    and "ERR_WITNESS_REQUIRED" in err
                    for err in errors
                ),
                msg=f"expected missing ERR_WITNESS_REQUIRED error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "connector_blueprints[salesforce-crm-bridge]" in err
                    and "ERR_ROLLBACK_DETECTED" in err
                    for err in errors
                ),
                msg=f"expected missing ERR_ROLLBACK_DETECTED error, got: {errors}",
            )


PR_TEMPLATE_DECISION_BLOCK_START = "<!-- BEGIN: arkhe-decision-block -->"
PR_TEMPLATE_DECISION_BLOCK_END = "<!-- END: arkhe-decision-block -->"
PR_TEMPLATE_DECISION_SECTION = "## Bloco Decisório (Reversibilidade e Anti-Viés)"
PR_TEMPLATE_DECISION_HEADING_RE = re.compile(
    r"^##\s+(?:Bloco Decisório|Checagem Decisória)\b.*$",
    flags=re.MULTILINE,
)
PR_TEMPLATE_REQUIRED_DECISION_ELEMENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("reversibilidade", ("reversibilidade",)),
    ("plano de rollback / reversão", ("rollback", "reversão", "reversao")),
    ("anti-viés", ("anti-viés", "anti-vies")),
    ("alternativas consideradas", ("alternativas",)),
    ("pré-morte (pre-mortem)", ("pré-morte", "pre-mortem", "pre-morte")),
    (
        "critério de falha (fail-closed)",
        ("fail-closed", "critério de falha", "criterio de falha"),
    ),
    ("raio de impacto (blast radius)", ("raio de impacto", "blast radius")),
    (
        "evidência falsificável / teste consumidor",
        ("evidência falsificável", "evidencia falsificavel", "teste consumidor"),
    ),
)


def _find_missing_pr_template_decision_checks(content: str) -> list[str]:
    """Valida o bloco decisório canônico delimitado por BEGIN/END, seus 8 elementos e ausência de duplicatas."""
    errors: list[str] = []

    decision_headings = PR_TEMPLATE_DECISION_HEADING_RE.findall(content)
    if len(decision_headings) > 1:
        errors.append(
            f"duplicate decision section headings ({len(decision_headings)}): {decision_headings}"
        )
    if any("Checagem Decisória" in heading for heading in decision_headings):
        errors.append(
            "legacy decision heading '## Checagem Decisória' must be replaced by canonical block"
        )

    start_count = content.count(PR_TEMPLATE_DECISION_BLOCK_START)
    end_count = content.count(PR_TEMPLATE_DECISION_BLOCK_END)
    if start_count == 0:
        errors.append(f"missing marker '{PR_TEMPLATE_DECISION_BLOCK_START}'")
    elif start_count > 1:
        errors.append(f"duplicate marker '{PR_TEMPLATE_DECISION_BLOCK_START}' ({start_count})")
    if end_count == 0:
        errors.append(f"missing marker '{PR_TEMPLATE_DECISION_BLOCK_END}'")
    elif end_count > 1:
        errors.append(f"duplicate marker '{PR_TEMPLATE_DECISION_BLOCK_END}' ({end_count})")
    if start_count != 1 or end_count != 1:
        return errors

    start_idx = content.find(PR_TEMPLATE_DECISION_BLOCK_START)
    end_idx = content.find(PR_TEMPLATE_DECISION_BLOCK_END)
    if end_idx <= start_idx:
        errors.append(
            f"markers out of order ('{PR_TEMPLATE_DECISION_BLOCK_END}' before '{PR_TEMPLATE_DECISION_BLOCK_START}')"
        )
        return errors

    block_body = content[start_idx + len(PR_TEMPLATE_DECISION_BLOCK_START) : end_idx].strip()
    if not block_body:
        errors.append("empty canonical decision block")
        return errors

    if PR_TEMPLATE_DECISION_SECTION not in block_body:
        errors.append(f"missing section '{PR_TEMPLATE_DECISION_SECTION}' inside canonical block")

    checkbox_lines = [
        line.strip() for line in block_body.splitlines() if line.strip().startswith("- [ ]")
    ]
    if not any("2-way" in line for line in checkbox_lines):
        errors.append("missing '2-way' reversibility checkbox ('- [ ]') in canonical block")
    if not any("1-way" in line for line in checkbox_lines):
        errors.append("missing '1-way' reversibility checkbox ('- [ ]') in canonical block")

    normalized_block = block_body.lower()
    for label, keywords in PR_TEMPLATE_REQUIRED_DECISION_ELEMENTS:
        if not any(kw in normalized_block for kw in keywords):
            errors.append(f"missing decision element '{label}'")
    return errors


class PrTemplateDecisionChecksTests(unittest.TestCase):
    def test_pr_template_includes_reversibility_and_antibias_checks(self):
        """Garante que .github/PULL_REQUEST_TEMPLATE.md mantém o bloco decisório canônico sem duplicatas (fail-closed)."""
        template_path = ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"
        self.assertTrue(
            template_path.is_file(),
            msg=f"template obrigatório ausente: {template_path}",
        )
        content = template_path.read_text(encoding="utf-8")
        self.assertEqual(
            _find_missing_pr_template_decision_checks(content),
            [],
            msg=".github/PULL_REQUEST_TEMPLATE.md deve manter o bloco decisório canônico com marcadores BEGIN/END e sem duplicatas",
        )

        # Controle negativo fail-closed: remover marcadores BEGIN/END ou invertê-los deve falhar imediatamente.
        for marker in (PR_TEMPLATE_DECISION_BLOCK_START, PR_TEMPLATE_DECISION_BLOCK_END):
            without_marker = content.replace(marker, "")
            marker_errors = _find_missing_pr_template_decision_checks(without_marker)
            self.assertTrue(
                any(marker in err for err in marker_errors),
                msg=f"remoção do marcador '{marker}' deve falhar fechado, obtido: {marker_errors}",
            )

        inverted = (
            content.replace(PR_TEMPLATE_DECISION_BLOCK_START, "__TMP_END__")
            .replace(PR_TEMPLATE_DECISION_BLOCK_END, PR_TEMPLATE_DECISION_BLOCK_START)
            .replace("__TMP_END__", PR_TEMPLATE_DECISION_BLOCK_END)
        )
        inverted_errors = _find_missing_pr_template_decision_checks(inverted)
        self.assertTrue(
            any("markers out of order" in err for err in inverted_errors),
            msg=f"marcadores invertidos devem falhar fechado, obtido: {inverted_errors}",
        )

        # Controle negativo fail-closed: cabeçalho decisório duplicado ou seção legada residual deve falhar imediatamente.
        duplicated = content + f"\n{PR_TEMPLATE_DECISION_SECTION}\n\n- [ ] Duplicado\n"
        dup_errors = _find_missing_pr_template_decision_checks(duplicated)
        self.assertTrue(
            any("duplicate decision section headings" in err for err in dup_errors),
            msg=f"cabeçalho decisório duplicado deve falhar fechado, obtido: {dup_errors}",
        )

        with_legacy = (
            content + "\n## Checagem Decisória (Reversibilidade & Anti-Viés)\n\n- [ ] Legado\n"
        )
        legacy_errors = _find_missing_pr_template_decision_checks(with_legacy)
        self.assertTrue(
            any("duplicate decision section headings" in err for err in legacy_errors),
            msg=f"seção decisória legada duplicada deve falhar fechado, obtido: {legacy_errors}",
        )

        # Controle negativo fail-closed: remover qualquer um dos 8 elementos obrigatórios deve falhar imediatamente.
        for label, keywords in PR_TEMPLATE_REQUIRED_DECISION_ELEMENTS:
            mutated = content
            for kw in keywords:
                mutated = re.sub(re.escape(kw), "termo-removido", mutated, flags=re.IGNORECASE)
            elem_errors = _find_missing_pr_template_decision_checks(mutated)
            self.assertTrue(
                any(label in err for err in elem_errors),
                msg=f"remoção do elemento '{label}' deve falhar fechado, obtido: {elem_errors}",
            )


def test_adr_catalog_check():
    AdrCatalogCheckTests("test_adr_catalog_check").test_adr_catalog_check()


def test_adr_catalog_rejects_unindexed_or_duplicate_id():
    AdrCatalogCheckTests(
        "test_adr_catalog_rejects_unindexed_or_duplicate_id"
    ).test_adr_catalog_rejects_unindexed_or_duplicate_id()


def test_adr_template_includes_geopolitical_power_section():
    AdrCatalogCheckTests(
        "test_adr_template_includes_geopolitical_power_section"
    ).test_adr_template_includes_geopolitical_power_section()


def test_strategic_adr_requires_geopolitical_and_power_context_section():
    AdrCatalogCheckTests(
        "test_strategic_adr_requires_geopolitical_and_power_context_section"
    ).test_strategic_adr_requires_geopolitical_and_power_context_section()


def test_adr_frontmatter_rejects_missing_decision_schema_fields():
    AdrCatalogCheckTests(
        "test_adr_frontmatter_rejects_missing_decision_schema_fields"
    ).test_adr_frontmatter_rejects_missing_decision_schema_fields()


def test_adr_catalog_rejects_new_adr_without_reversibility_or_premortem():
    AdrCatalogCheckTests(
        "test_adr_catalog_rejects_new_adr_without_reversibility_or_premortem"
    ).test_adr_catalog_rejects_new_adr_without_reversibility_or_premortem()


def test_adr_template_has_epistemic_sections():
    AdrCatalogCheckTests(
        "test_adr_template_has_epistemic_sections"
    ).test_adr_template_has_epistemic_sections()


def test_parse_yaml_scalar_rejects_escaped_surrogate():
    AdrCatalogCheckTests(
        "test_parse_yaml_scalar_rejects_escaped_surrogate"
    ).test_parse_yaml_scalar_rejects_escaped_surrogate()


def test_fuzz_workspace_member_registered_in_architecture_json():
    WorkspaceArchitectureRegistrationTests(
        "test_fuzz_workspace_member_registered_in_architecture_json"
    ).test_fuzz_workspace_member_registered_in_architecture_json()


def test_rust_members_registry_contract_fails_closed_on_duplication_or_drift():
    WorkspaceArchitectureRegistrationTests(
        "test_rust_members_registry_contract_fails_closed_on_duplication_or_drift"
    ).test_rust_members_registry_contract_fails_closed_on_duplication_or_drift()


def test_pure_verifier_rejects_target_cfg_forbidden_dependency():
    WorkspaceArchitectureRegistrationTests(
        "test_pure_verifier_rejects_target_cfg_forbidden_dependency"
    ).test_pure_verifier_rejects_target_cfg_forbidden_dependency()


def test_connector_blueprints_rejects_relaxed_timeouts_or_missing_witness_codes():
    ConnectorBlueprintsGuardTests(
        "test_connector_blueprints_rejects_relaxed_timeouts_or_missing_witness_codes"
    ).test_connector_blueprints_rejects_relaxed_timeouts_or_missing_witness_codes()


def test_slo_budgets_fail_closed_on_missing_service_or_auth_bypass():
    SloBudgetsParityTests(
        "test_slo_budgets_fail_closed_on_missing_service_or_auth_bypass"
    ).test_slo_budgets_fail_closed_on_missing_service_or_auth_bypass()


def test_every_openapi_gateway_has_slo_budget_entry():
    SloBudgetsParityTests(
        "test_every_openapi_gateway_has_slo_budget_entry"
    ).test_every_openapi_gateway_has_slo_budget_entry()


def test_pr_template_includes_reversibility_and_antibias_checks():
    PrTemplateDecisionChecksTests(
        "test_pr_template_includes_reversibility_and_antibias_checks"
    ).test_pr_template_includes_reversibility_and_antibias_checks()


class VerifyWasmStrictJsonBoundaryTests(unittest.TestCase):
    def test_real_repo_passes_f01_verify_wasm_strict_json_boundary(self):
        self.assertEqual(check_verify_wasm_strict_json_boundary(ROOT), [])

    def test_rejects_direct_serde_json_in_prod_and_allows_cfg_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            src_dir = tmp_root / "verification" / "crates" / "arkhe-verify-wasm" / "src"
            src_dir.mkdir(parents=True)
            lib_rs = src_dir / "lib.rs"

            # Produção limpa + uso em #[cfg(test)] e #[cfg(all(test, feature = "js-bindings"))] passa.
            lib_rs.write_text(
                "\n".join(
                    [
                        "pub fn ok(s: &str) -> Result<u64, String> {",
                        "    // comentário citando serde_json::from_str não deve disparar falso positivo",
                        "    arkhe_verify_core::from_json_str_strict(s).map_err(|e| e.to_string())",
                        "}",
                        '#[cfg(all(test, feature = "js-bindings"))]',
                        "mod tests {",
                        "    fn helper() {",
                        '        let _: u64 = serde_json::from_str("1").unwrap();',
                        '        let _: u64 = serde_json::from_slice(b"1").unwrap();',
                        "    }",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(check_verify_wasm_strict_json_boundary(tmp_root), [])

            # Reintrodução de serde_json::from_str em produção falha fechado.
            lib_rs.write_text(
                "pub fn bad(s: &str) -> u64 { serde_json::from_str(s).unwrap() }\n",
                encoding="utf-8",
            )
            errs = check_verify_wasm_strict_json_boundary(tmp_root)
            self.assertEqual(len(errs), 1)
            self.assertIn("verify-wasm F0.1 boundary", errs[0])

            # Reintrodução de serde_json::from_slice após bloco #[cfg(test)] falha fechado.
            lib_rs.write_text(
                "\n".join(
                    [
                        "#[cfg(test)]",
                        "mod tests {",
                        '    fn ok() { let _: u64 = serde_json::from_str("1").unwrap(); }',
                        "}",
                        "pub fn bad_after_test(b: &[u8]) -> u64 {",
                        "    serde_json::from_slice(b).unwrap()",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errs = check_verify_wasm_strict_json_boundary(tmp_root)
            self.assertEqual(len(errs), 1)
            self.assertIn("lib.rs:6", errs[0])


def test_real_repo_passes_f01_verify_wasm_strict_json_boundary():
    VerifyWasmStrictJsonBoundaryTests(
        "test_real_repo_passes_f01_verify_wasm_strict_json_boundary"
    ).test_real_repo_passes_f01_verify_wasm_strict_json_boundary()


def test_rejects_direct_serde_json_in_prod_and_allows_cfg_test():
    VerifyWasmStrictJsonBoundaryTests(
        "test_rejects_direct_serde_json_in_prod_and_allows_cfg_test"
    ).test_rejects_direct_serde_json_in_prod_and_allows_cfg_test()


def _minimal_4ring_architecture():
    return {
        "rings": {
            "tcb-core": {
                "rank": 0,
                "canonical_prefixes": list(CANONICAL_RING_PREFIXES["tcb-core"]),
            },
            "runtime-product": {
                "rank": 1,
                "canonical_prefixes": list(CANONICAL_RING_PREFIXES["runtime-product"]),
            },
            "anchors-and-adapters": {
                "rank": 2,
                "canonical_prefixes": list(CANONICAL_RING_PREFIXES["anchors-and-adapters"]),
            },
            "surfaces-and-labs": {
                "rank": 3,
                "canonical_prefixes": list(CANONICAL_RING_PREFIXES["surfaces-and-labs"]),
            },
        },
        "components": [
            {"id": "kernel", "path": "kernel", "layer": "kernel", "ring": "tcb-core"},
            {"id": "governance", "path": "governance", "layer": "governance", "ring": "tcb-core"},
            {
                "id": "verification",
                "path": "verification",
                "layer": "verification",
                "ring": "tcb-core",
            },
            {
                "id": "orchestration",
                "path": "orchestration",
                "layer": "orchestration",
                "ring": "runtime-product",
            },
            {
                "id": "packaging-core",
                "path": "packaging/core",
                "layer": "packaging",
                "ring": "runtime-product",
            },
            {"id": "p2p", "path": "p2p", "layer": "p2p", "ring": "anchors-and-adapters"},
            {
                "id": "contracts",
                "path": "contracts/cosmwasm",
                "layer": "contracts",
                "ring": "anchors-and-adapters",
            },
            {
                "id": "cognition",
                "path": "cognition",
                "layer": "cognition",
                "ring": "surfaces-and-labs",
            },
            {
                "id": "app-demo",
                "path": "apps/demo",
                "layer": "application",
                "ring": "surfaces-and-labs",
            },
        ],
        "dependency_walls": {
            "mode": "strict-dag-allowlist",
            "ring_order": [ring_id for ring_id, _ in CANONICAL_RINGS],
            "layer_allowlist": {
                "tcb-core:kernel": {"inner_layers": [], "same_ring_layers": ["tcb-core:kernel"]},
                "tcb-core:governance": {
                    "inner_layers": [],
                    "same_ring_layers": ["tcb-core:kernel"],
                },
                "tcb-core:verification": {
                    "inner_layers": [],
                    "same_ring_layers": ["tcb-core:kernel"],
                },
                "runtime-product:orchestration": {
                    "inner_layers": ["tcb-core:kernel", "tcb-core:governance"],
                    "same_ring_layers": [],
                },
                "runtime-product:packaging": {
                    "inner_layers": ["tcb-core:kernel", "tcb-core:verification"],
                    "same_ring_layers": ["runtime-product:orchestration"],
                },
                "anchors-and-adapters:p2p": {
                    "inner_layers": ["tcb-core:kernel", "runtime-product:orchestration"],
                    "same_ring_layers": [],
                },
                "surfaces-and-labs:cognition": {
                    "inner_layers": ["tcb-core:kernel", "tcb-core:verification"],
                    "same_ring_layers": [],
                },
                "surfaces-and-labs:application": {
                    "inner_layers": [
                        "tcb-core:kernel",
                        "runtime-product:orchestration",
                        "anchors-and-adapters:p2p",
                    ],
                    "same_ring_layers": ["surfaces-and-labs:cognition"],
                },
            },
            "member_allowlist_rules": [
                {
                    "id": "cognition-proposes",
                    "from_prefixes": ["cognition/"],
                    "allowed_targets": ["arkhe-core", "cognition/*"],
                },
                {
                    "id": "consensus-is-not-the-gate",
                    "from_members": ["kernel/arkhe-chain"],
                    "groups": ["dependencies", "build-dependencies"],
                    "allowed_targets": ["arkhe-core"],
                },
            ],
            "legacy_ring_inversions": [],
            "canonical_identity_guard": {
                "authority_prefix": "kernel/",
                "types": [
                    "WorkIntent",
                    "WorkerExecutionRecord",
                    "WorkloadIdentity",
                    "SessionIdentityBinding",
                ],
            },
            "packaging_verification_guard": {
                "packaging_prefix": "packaging/",
                "verification_prefix": "verification/",
                "forbidden_primitives": [
                    "AKG_MMR_V2_PROFILE_ID",
                    "mmr_size",
                    "verify_bundle",
                    "VerificationResult",
                ],
            },
            "policy_authority_guard": {
                "contracts_dir": "contracts",
                "consensus_member": "kernel/arkhe-chain",
                "required_gate_tokens": ["ActionGate", "ContainmentGate"],
            },
        },
    }


class FourRingDagAllowlistTests(unittest.TestCase):
    """Testes consumidores (positivos e negativos) para a Frente 1: 4 Anéis + Allowlist DAG."""

    def test_real_repository_components_and_dag_allowlist_pass(self):
        """Repositório real deve satisfazer os 4 anéis, a allowlist DAG e todas as fronteiras."""
        arch = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        ws = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        members = ws["members"]
        parsed_manifests = {
            member: tomllib.loads((ROOT / member / "Cargo.toml").read_text(encoding="utf-8"))
            for member in members
        }

        self.assertEqual(CANONICAL_RING_RANKS["tcb-core"], 0)
        self.assertEqual(CANONICAL_RING_RANKS["runtime-product"], 1)
        self.assertEqual(CANONICAL_RING_RANKS["anchors-and-adapters"], 2)
        self.assertEqual(CANONICAL_RING_RANKS["surfaces-and-labs"], 3)

        self.assertEqual(validate_component_rings(arch), [])
        self.assertEqual(check_dependency_dag_allowlist(arch, members, parsed_manifests), [])
        self.assertEqual(check_canonical_identity_kernel_boundary(ROOT, arch, members), [])
        self.assertEqual(check_packaging_verification_primitives(ROOT, arch, members), [])
        self.assertEqual(check_policy_authority_gate_boundary(ROOT, arch, members), [])

        # Prova que o contrato substituiu a blacklist antiga (sem campo 'forbids').
        self.assertIsInstance(arch["dependency_walls"], dict)
        self.assertEqual(arch["dependency_walls"].get("mode"), "strict-dag-allowlist")
        self.assertNotIn("forbids", arch["dependency_walls"])

    def test_missing_or_invalid_component_ring_fails_closed(self):
        """Deletar o campo 'ring' ou classificar componente em anel incoerente deve falhar imediatamente."""
        arch = _minimal_4ring_architecture()
        self.assertEqual(validate_component_rings(arch), [])

        # 1. Remover campo 'ring' de um componente falha fechado.
        arch_missing = _minimal_4ring_architecture()
        del arch_missing["components"][0]["ring"]
        errors = validate_component_rings(arch_missing)
        self.assertTrue(
            any("missing mandatory 'ring'" in err and "kernel" in err for err in errors),
            msg=f"expected missing ring error, got: {errors}",
        )

        # 2. Valor desconhecido de 'ring' falha fechado.
        arch_unknown = _minimal_4ring_architecture()
        arch_unknown["components"][0]["ring"] = "ring-99-unknown"
        errors = validate_component_rings(arch_unknown)
        self.assertTrue(
            any("invalid ring" in err and "ring-99-unknown" in err for err in errors),
            msg=f"expected invalid ring error, got: {errors}",
        )

        # 3. Classificar prefixo canônico no anel errado (ex.: cognition em tcb-core) falha fechado.
        arch_misplaced = _minimal_4ring_architecture()
        for comp in arch_misplaced["components"]:
            if comp["id"] == "cognition":
                comp["ring"] = "tcb-core"
        errors = validate_component_rings(arch_misplaced)
        self.assertTrue(
            any("cognition" in err and "surfaces-and-labs" in err for err in errors),
            msg=f"expected canonical prefix mismatch error, got: {errors}",
        )

    def test_dag_allowlist_blocks_ring_inversion_unauthorized_same_ring_cycles_and_legacy_blacklist(
        self,
    ):
        """Inversão de anel, dependência mesmo-anel não permitida, ciclo ou blacklist legada devem falhar."""
        arch = _minimal_4ring_architecture()
        members = [
            "kernel/arkhe-core",
            "kernel/arkhe-chain",
            "governance/arkhe-governance",
            "orchestration/arkhe-runtime",
            "p2p/arkhe-net",
            "cognition/arkhe-agent",
        ]
        manifests = {
            "kernel/arkhe-core": {"package": {"name": "arkhe-core"}, "dependencies": {}},
            "kernel/arkhe-chain": {
                "package": {"name": "arkhe-chain"},
                "dependencies": {"arkhe-core": {"path": "../arkhe-core"}},
            },
            "governance/arkhe-governance": {
                "package": {"name": "arkhe-governance"},
                "dependencies": {"arkhe-core": {"path": "../../kernel/arkhe-core"}},
            },
            "orchestration/arkhe-runtime": {
                "package": {"name": "arkhe-runtime"},
                "dependencies": {
                    "arkhe-core": {"path": "../../kernel/arkhe-core"},
                    "arkhe-governance": {"path": "../../governance/arkhe-governance"},
                },
            },
            "p2p/arkhe-net": {
                "package": {"name": "arkhe-net"},
                "dependencies": {
                    "arkhe-core": {"path": "../../kernel/arkhe-core"},
                    "arkhe-runtime": {"path": "../../orchestration/arkhe-runtime"},
                },
            },
            "cognition/arkhe-agent": {
                "package": {"name": "arkhe-agent"},
                "dependencies": {"arkhe-core": {"path": "../../kernel/arkhe-core"}},
            },
        }
        self.assertEqual(check_dependency_dag_allowlist(arch, members, manifests), [])

        # 1. Inversão de anel: Ring 0 (kernel/arkhe-core) -> Ring 3 (arkhe-agent) deve falhar.
        manifests_inv = json.loads(json.dumps(manifests))
        manifests_inv["kernel/arkhe-core"]["dependencies"]["arkhe-agent"] = {
            "path": "../../cognition/arkhe-agent"
        }
        errors = check_dependency_dag_allowlist(arch, members, manifests_inv)
        self.assertTrue(
            any("ring inversion" in err and "kernel/arkhe-core" in err for err in errors),
            msg=f"expected ring inversion error, got: {errors}",
        )

        # 2. Dependência no mesmo anel não autorizada na allowlist (tcb-core:kernel -> tcb-core:governance).
        manifests_same = json.loads(json.dumps(manifests))
        manifests_same["kernel/arkhe-core"]["dependencies"]["arkhe-governance"] = {
            "path": "../../governance/arkhe-governance"
        }
        errors = check_dependency_dag_allowlist(arch, members, manifests_same)
        self.assertTrue(
            any("not allowlisted" in err and "tcb-core:governance" in err for err in errors),
            msg=f"expected same-ring not allowlisted error, got: {errors}",
        )

        # 3. Ciclo no grafo de dependências de crates (kernel/arkhe-core <-> kernel/arkhe-chain) deve falhar.
        manifests_cycle = json.loads(json.dumps(manifests))
        manifests_cycle["kernel/arkhe-core"]["dependencies"]["arkhe-chain"] = {
            "path": "../arkhe-chain"
        }
        errors = check_dependency_dag_allowlist(arch, members, manifests_cycle)
        self.assertTrue(
            any("dependency cycle" in err for err in errors),
            msg=f"expected dependency cycle error, got: {errors}",
        )

        # 4. Violação de allowlist fina por membro (cognition -> arkhe-governance sem permissão).
        manifests_member = json.loads(json.dumps(manifests))
        manifests_member["cognition/arkhe-agent"]["dependencies"]["arkhe-governance"] = {
            "path": "../../governance/arkhe-governance"
        }
        errors = check_dependency_dag_allowlist(arch, members, manifests_member)
        self.assertTrue(
            any("cognition-proposes" in err or "not allowlisted" in err for err in errors),
            msg=f"expected member/layer allowlist error, got: {errors}",
        )

        # 5. Deletar regra da allowlist ou voltar para lista blacklist 'forbids' deve falhar fechado.
        arch_blacklist = _minimal_4ring_architecture()
        arch_blacklist["dependency_walls"] = [
            {"id": "old-blacklist", "from_prefixes": ["cognition/"], "forbids": ["arkhe-kernel"]}
        ]
        errors = check_dependency_dag_allowlist(arch_blacklist, members, manifests)
        self.assertTrue(
            any("strict-dag-allowlist" in err for err in errors),
            msg=f"expected strict-dag-allowlist rejection of legacy blacklist, got: {errors}",
        )

        arch_missing_layer = _minimal_4ring_architecture()
        del arch_missing_layer["dependency_walls"]["layer_allowlist"]["surfaces-and-labs:cognition"]
        errors = check_dependency_dag_allowlist(arch_missing_layer, members, manifests)
        self.assertTrue(
            any("surfaces-and-labs:cognition" in err for err in errors),
            msg=f"expected missing layer_allowlist entry error, got: {errors}",
        )

    def test_canonical_identity_outside_kernel_fails_closed(self):
        """Nenhum crate fora de kernel/ pode definir tipos canônicos de identidade."""
        arch = _minimal_4ring_architecture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel_src = root / "kernel/arkhe-core/src"
            kernel_src.mkdir(parents=True)
            (kernel_src / "lib.rs").write_text(
                "pub struct WorkIntent;\n"
                "pub struct WorkerExecutionRecord;\n"
                "pub struct WorkloadIdentity;\n"
                "pub struct SessionIdentityBinding;\n",
                encoding="utf-8",
            )
            orch_src = root / "orchestration/arkhe-runtime/src"
            orch_src.mkdir(parents=True)
            (orch_src / "lib.rs").write_text("pub struct RuntimeHelper;\n", encoding="utf-8")

            members = ["kernel/arkhe-core", "orchestration/arkhe-runtime"]
            self.assertEqual(check_canonical_identity_kernel_boundary(root, arch, members), [])

            # Redefinir WorkloadIdentity fora de kernel/ deve falhar fechado.
            (orch_src / "lib.rs").write_text("pub struct WorkloadIdentity;\n", encoding="utf-8")
            errors = check_canonical_identity_kernel_boundary(root, arch, members)
            self.assertTrue(
                any(
                    "WorkloadIdentity" in err and "orchestration/arkhe-runtime" in err
                    for err in errors
                ),
                msg=f"expected canonical identity outside kernel error, got: {errors}",
            )

    def test_packaging_redefining_verification_primitives_fails_closed(self):
        """Nenhum crate em packaging/ pode redefinir primitivas de verification/."""
        arch = _minimal_4ring_architecture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg_src = root / "packaging/core/crates/arkhe-flow/src"
            pkg_src.mkdir(parents=True)
            (pkg_src / "lib.rs").write_text(
                "pub use arkhe_verify_core::verify_bundle;\n", encoding="utf-8"
            )
            members = ["packaging/core/crates/arkhe-flow"]
            self.assertEqual(check_packaging_verification_primitives(root, arch, members), [])

            # Redefinir primitiva de verification/ em packaging/ deve falhar fechado.
            (pkg_src / "lib.rs").write_text(
                "pub fn verify_bundle(_data: &[u8]) -> bool { true }\n", encoding="utf-8"
            )
            errors = check_packaging_verification_primitives(root, arch, members)
            self.assertTrue(
                any("verify_bundle" in err and "packaging/" in err for err in errors),
                msg=f"expected packaging verification primitive redefinition error, got: {errors}",
            )

    def test_contracts_or_chain_policy_authority_without_gate_fails_closed(self):
        """Contratos em contracts/ ou consenso em kernel/arkhe-chain não podem atuar como autoridade de política sem ActionGate/ContainmentGate."""
        arch = _minimal_4ring_architecture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sol_dir = root / "contracts/agievm/src"
            sol_dir.mkdir(parents=True)
            chain_src = root / "kernel/arkhe-chain/src"
            chain_src.mkdir(parents=True)

            # Caso positivo: contrato com ActionGate e chain sem autoridade própria de política.
            (sol_dir / "GatedAdapter.sol").write_text(
                "contract GatedAdapter {\n"
                "    ActionGate public gate;\n"
                "    function evaluatePolicy(bytes32 id) external returns (bool) {\n"
                "        return gate.check(id);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (chain_src / "lib.rs").write_text(
                "pub fn validate_block() -> bool { true }\n", encoding="utf-8"
            )
            self.assertEqual(
                check_policy_authority_gate_boundary(root, arch, ["kernel/arkhe-chain"]), []
            )

            # Caso negativo 1: contrato em contracts/ decide política sem ActionGate/ContainmentGate.
            (sol_dir / "RoguePolicy.sol").write_text(
                "contract RoguePolicy {\n"
                "    function evaluatePolicy(bytes32 id) external returns (bool) { return true; }\n"
                "}\n",
                encoding="utf-8",
            )
            errors = check_policy_authority_gate_boundary(root, arch, ["kernel/arkhe-chain"])
            self.assertTrue(
                any("RoguePolicy.sol" in err and "ActionGate" in err for err in errors),
                msg=f"expected ungated contract policy authority error, got: {errors}",
            )
            (sol_dir / "RoguePolicy.sol").unlink()

            # Caso negativo 2: kernel/arkhe-chain emite decisão de política em produção sem ContainmentGate/ActionGate.
            (chain_src / "lib.rs").write_text(
                "pub fn evaluate_policy() -> bool { true }\n", encoding="utf-8"
            )
            errors = check_policy_authority_gate_boundary(root, arch, ["kernel/arkhe-chain"])
            self.assertTrue(
                any("kernel/arkhe-chain" in err and "ContainmentGate" in err for err in errors),
                msg=f"expected ungated chain policy authority error, got: {errors}",
            )


class RootTopologyGuardTests(unittest.TestCase):
    def test_real_repo_passes_root_topology_guard(self):
        architecture = json.loads((ROOT / "config/architecture.json").read_text(encoding="utf-8"))
        self.assertEqual(check_root_topology(ROOT, architecture), [])

    def test_rejects_forbidden_root_dirs_prefixes_and_legacy_paths(self):
        architecture = {
            "root_topology": {
                "canonical_root_dirs": ["apps", "design", "examples", "integrations", "tests"],
                "forbidden_root_dirs": ["integration", "test", "arkhe-enterprise", "custodia"],
                "forbidden_root_prefixes": ["stitch_arkhe_"],
                "forbidden_legacy_paths": ["apps/arkhe-shmup", "apps/arkhe-shmup-unity"],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for name in ("apps", "design", "examples", "integrations", "tests", ".git", "target"):
                (tmp_root / name).mkdir()
            self.assertEqual(check_root_topology(tmp_root, architecture), [])

            # Reintrodução de diretórios legados falha fechado.
            for legacy_dir in (
                "integration",
                "test",
                "arkhe-enterprise",
                "custodia",
                "stitch_arkhe_novo_prototipo",
                "diretorio_nao_canonico",
            ):
                (tmp_root / legacy_dir).mkdir()
            (tmp_root / "apps" / "arkhe-shmup").mkdir()
            (tmp_root / "apps" / "arkhe-shmup-unity").mkdir()

            errs = check_root_topology(tmp_root, architecture)
            joined = "\n".join(errs)
            self.assertIn("integration/", joined)
            self.assertIn("test/", joined)
            self.assertIn("arkhe-enterprise/", joined)
            self.assertIn("custodia/", joined)
            self.assertIn("stitch_arkhe_novo_prototipo/", joined)
            self.assertIn("diretorio_nao_canonico/", joined)
            self.assertIn("apps/arkhe-shmup", joined)
            self.assertIn("apps/arkhe-shmup-unity", joined)

    def test_missing_root_topology_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            errs = check_root_topology(Path(tmp), {})
            self.assertEqual(len(errs), 1)
            self.assertIn("root_topology", errs[0])


def test_real_repo_passes_root_topology_guard():
    RootTopologyGuardTests(
        "test_real_repo_passes_root_topology_guard"
    ).test_real_repo_passes_root_topology_guard()


def test_rejects_forbidden_root_dirs_prefixes_and_legacy_paths():
    RootTopologyGuardTests(
        "test_rejects_forbidden_root_dirs_prefixes_and_legacy_paths"
    ).test_rejects_forbidden_root_dirs_prefixes_and_legacy_paths()


class RootFilesAllowlistTests(unittest.TestCase):
    def test_real_repo_passes_root_files_allowlist(self):
        """A raiz do repositório deve conter apenas arquivos da allowlist canônica."""
        self.assertEqual(check_root_files_allowlist(ROOT), [])

    def test_rejects_loose_root_files_and_dated_reports(self):
        """Criar .pdf/.png/.zip/.py avulso ou relatório datado na raiz deve falhar fechado imediatamente."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            # Arquivos padrão permitidos na raiz passam.
            for allowed in ("README.md", "Cargo.toml", "package.json", "MANIFEST.sha256"):
                self.assertIn(allowed, ALLOWED_ROOT_FILES)
                (tmp_root / allowed).write_text("ok\n", encoding="utf-8")
            (tmp_root / "docs").mkdir()
            self.assertEqual(check_root_files_allowlist(tmp_root), [])

            forbidden_cases = [
                ("relatorio-avulso.pdf", ".pdf"),
                ("captura-avulsa.png", ".png"),
                ("bundle-design.zip", ".zip"),
                ("script_solto.py", ".py"),
                ("REVISAO-AUDIT-2026-10-26.md", "relatório datado"),
                ("inventario-20261026.json", "relatório datado"),
                ("arquivo-desconhecido.txt", "não permitido"),
            ]
            for filename, expected_fragment in forbidden_cases:
                with self.subTest(filename=filename):
                    candidate = tmp_root / filename
                    candidate.write_text("conteudo\n", encoding="utf-8")
                    try:
                        errs = check_root_files_allowlist(tmp_root)
                        self.assertEqual(
                            len(errs), 1, msg=f"esperado 1 erro para {filename}, obtido: {errs}"
                        )
                        self.assertIn(filename, errs[0])
                        self.assertIn(expected_fragment, errs[0])
                    finally:
                        candidate.unlink()


if __name__ == "__main__":
    unittest.main()
