"""Testes unitários e de integração do validador epistêmico de ADRs."""

from __future__ import annotations

import ast
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from check_adr_epistemic import (  # noqa: E402
    ADR_TEMPLATE_REL_PATH,
    DEFAULT_MAX_INCOMPLETE,
    DEFAULT_MAX_STUBS,
    GEOPOLITICAL_POWER_SECTION_LABEL,
    LEGACY_EPISTEMIC_EXEMPT_ADRS,
    REQUIRED_GEOPOLITICAL_AXES,
    SEALED_ADR_COMPANION_DOCS,
    STUB_BYTE_THRESHOLD,
    _has_substantive_content,
    check_adr_epistemic,
    evaluate_adr_epistemic,
    extract_sealed_adr_addendum,
    has_institutional_strategic_scope,
    is_placeholder_clause_body,
    missing_geopolitical_axes,
    validate_adr_template,
)


def _complete_epistemic_adr(title: str = "ADR-032 — Decisão Epistêmica Completa") -> str:
    return (
        f"# {title}\n\n"
        "Status: Proposto\n"
        "Data: 2026-12-27\n"
        "Escopo: GLOBAL\n"
        "Reversibilidade: 2-way\n\n"
        "## Contexto\n\n"
        "Contexto técnico detalhado explicando a motivação arquitetural, os invariantes "
        "de segurança fail-closed e as restrições operacionais observadas no runtime.\n\n"
        "## Decisão\n\n"
        "Adotar a interface normativa com validação determinística em tempo de compilação "
        "e portão de CI bloqueante, mantendo compatibilidade estrita com o catálogo mestre.\n\n"
        "## Alternativas Rejeitadas\n\n"
        "- **Alternativa A (revisão manual em PR):** rejeitada por depender de disciplina "
        "humana não determinística e permitir regressão silenciosa de stubs.\n"
        "- **Alternativa B (linter apenas em modo aviso):** rejeitada por não bloquear "
        "ADRs incompletos antes do merge.\n\n"
        "## Premissas & Incertezas\n\n"
        "- **Premissas:** todo ADR editável é versionado em Markdown UTF-8 no diretório "
        "canônico e validado antes do merge.\n"
        "- **Incertezas:** o limiar de 800 bytes pode exigir ajuste fino caso ADRs muito "
        "concisos precisem ser diferenciados de stubs superficiais.\n\n"
        "## Tensões / Paradoxos Aceitos\n\n"
        "- **Rigor epistêmico vs. velocidade de escrita:** aceitamos maior custo inicial "
        "na redação de cada ADR para evitar decisões opacas e dívida arquitetural oculta.\n\n"
        "## Critério de Falsificação / Gatilho de Revisão\n\n"
        "- **Falsificação:** se mais de 20% dos ADRs aprovados cumprirem as seções com "
        "texto genérico sem valor decisório auditável, o critério estrutural deverá ser "
        "endurecido com revisão semântica.\n"
        "- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou se o tempo médio "
        "de aprovação de ADRs exceder 5 dias úteis.\n\n"
        "## Responsável pela Revisão\n\n"
        "- **Equipe responsável:** Arquitetura Core & Governança Documental (cadência semestral).\n\n"
        "## Consequências\n\n"
        "- **Positivas:** rastreabilidade completa de alternativas, riscos e gatilhos.\n"
        "- **Negativas:** exige preenchimento explícito das 5 cláusulas em novos ADRs.\n"
    )


class AdrEpistemicValidatorTests(unittest.TestCase):
    def test_adr_epistemic_lint_rejects_stub_without_alternatives_or_falsification(self) -> None:
        """Teste consumidor fail-closed: rejeita stub <800B sem alternativas ou falsificação."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adr_dir = root / "docs" / "adr"
            adr_dir.mkdir(parents=True, exist_ok=True)
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                _complete_epistemic_adr("ADR-XXXX — Template"), encoding="utf-8"
            )
            stub_rel = "docs/adr/ADR-032-stub-incompleto.md"
            (root / stub_rel).write_text(
                "# ADR-032 — Stub Incompleto\n\n"
                "Status: Proposto\n\n"
                "## Contexto\n\n"
                "Stub mínimo sem análise epistêmica.\n\n"
                "## Decisão\n\n"
                "Adotar abordagem X.\n",
                encoding="utf-8",
            )

            report = check_adr_epistemic(
                root,
                legacy_exempt=frozenset(),
                max_stubs=0,
            )
            self.assertEqual(report.stub_count, 1)
            self.assertEqual(report.complete_adrs, 0)
            self.assertTrue(
                any(stub_rel in err and f"<{STUB_BYTE_THRESHOLD}B" in err for err in report.errors),
                msg=f"esperado erro de stub <800B, obtido: {report.errors}",
            )
            self.assertTrue(
                any("Alternativas Rejeitadas" in err for err in report.errors),
                msg=f"esperado erro de Alternativas Rejeitadas ausente, obtido: {report.errors}",
            )
            self.assertTrue(
                any("Critério de Falsificação" in err for err in report.errors),
                msg=f"esperado erro de Critério de Falsificação ausente, obtido: {report.errors}",
            )

    def test_complete_adr_passes_epistemic_evaluation(self) -> None:
        """Um ADR >=800B com todas as 5 cláusulas preenchidas deve passar sem erros."""
        body = _complete_epistemic_adr()
        result = evaluate_adr_epistemic("docs/adr/ADR-032-completo.md", body)
        self.assertGreaterEqual(result.byte_size, STUB_BYTE_THRESHOLD)
        self.assertFalse(result.is_stub)
        self.assertEqual(result.missing_clauses, ())
        self.assertEqual(result.empty_clauses, ())
        self.assertTrue(result.is_complete)

    def test_empty_epistemic_section_is_rejected(self) -> None:
        """Cabeçalhos vazios sem conteúdo substantivo devem ser rejeitados fail-closed."""
        body = _complete_epistemic_adr().replace(
            "- **Equipe responsável:** Arquitetura Core & Governança Documental (cadência semestral).\n",
            "\n",
        )
        result = evaluate_adr_epistemic("docs/adr/ADR-032-secao-vazia.md", body)
        self.assertFalse(result.is_complete)
        self.assertIn("Responsável pela Revisão", result.empty_clauses)

    def test_placeholder_and_low_entropy_clause_bodies_are_rejected(self) -> None:
        """Corpos com marcadores de placeholder ou baixa entropia devem falhar fechado."""
        placeholder_samples = (
            "TODO: preencher depois",
            "TBD - a definir",
            "N/A (sem dados)",
            "placeholder text",
            "..........",
            "==========",
            "aaaaaaaaaaaa",
            "FIXME: completar antes do merge",
            "WIP: rascunho temporário",
            "pendente de aprovação",
            "preencher após revisão",
            "- **Equipe responsável:** TBD",
        )
        for sample in placeholder_samples:
            with self.subTest(sample=sample):
                self.assertTrue(
                    is_placeholder_clause_body(sample),
                    msg=f"esperado placeholder rejeitado para {sample!r}",
                )
                body = _complete_epistemic_adr().replace(
                    "- **Equipe responsável:** Arquitetura Core & Governança Documental (cadência semestral).\n",
                    f"{sample}\n",
                )
                result = evaluate_adr_epistemic("docs/adr/ADR-032-placeholder.md", body)
                self.assertFalse(
                    result.is_complete,
                    msg=f"esperado is_complete=False para {sample!r}",
                )
                self.assertIn(
                    "Responsável pela Revisão",
                    result.empty_clauses,
                    msg=f"esperado registro em empty_clauses para {sample!r}",
                )

    def test_legitimate_pt_br_clause_body_is_preserved(self) -> None:
        """Textos legítimos em pt-BR (ex.: 'Na arquitetura...') não devem sofrer falso positivo."""
        legitimate_samples = (
            "Na arquitetura do Arkhe, esta decisão garante rastreabilidade determinística.",
            "Na arquitetura do Arkhe...",
            "Todo ADR editável é versionado em Markdown UTF-8 no diretório canônico.",
        )
        for sample in legitimate_samples:
            with self.subTest(sample=sample):
                self.assertFalse(
                    is_placeholder_clause_body(sample),
                    msg=f"falso positivo em texto legítimo pt-BR: {sample!r}",
                )
                body = _complete_epistemic_adr().replace(
                    "- **Equipe responsável:** Arquitetura Core & Governança Documental (cadência semestral).\n",
                    f"{sample}\n",
                )
                result = evaluate_adr_epistemic("docs/adr/ADR-032-ptbr-valido.md", body)
                self.assertTrue(
                    result.is_complete,
                    msg=f"esperado is_complete=True para {sample!r}: {result}",
                )
                self.assertEqual(result.empty_clauses, ())

    def test_placeholder_and_degenerate_epistemic_sections_are_rejected(self) -> None:
        """Seções preenchidas com placeholders (>=10B) ou texto degenerado falham fechado."""
        placeholder_bodies = (
            "TODO: preencher depois da revisão arquitetural",
            "TBD — definir após reunião de arquitetura",
            "TBA: será definido no próximo ciclo",
            "WIP: seção em elaboração contínua",
            "FIXME: completar justificativa técnica",
            "placeholder para preenchimento futuro",
            "a definir posteriormente pelo comitê",
            "preencher antes do merge definitivo",
            "[TODO: completar alternativas rejeitadas]",
            "<TBD: definir gatilho de revisão>",
            "- **Equipe responsável:** TBD",
            "- **Equipe responsável:** a definir",
            "- **Alternativa A:** TODO: preencher depois\n- **Alternativa B:** N/A",
            "1. TODO: preencher item um\n2. TBD: preencher item dois",
            "aaaaaaaaaaaa",
            "ababababababab",
            "............",
            "____________",
            "| --- | --- |\n|     |     |",
        )
        for bad_section in placeholder_bodies:
            with self.subTest(bad_section=bad_section):
                self.assertFalse(
                    _has_substantive_content(bad_section),
                    msg=f"conteúdo placeholder/degenerado deveria ser rejeitado: {bad_section!r}",
                )
                body = _complete_epistemic_adr().replace(
                    "- **Equipe responsável:** Arquitetura Core & Governança Documental (cadência semestral).\n",
                    f"{bad_section}\n",
                )
                result = evaluate_adr_epistemic("docs/adr/ADR-032-placeholder.md", body)
                self.assertFalse(result.is_complete, msg=bad_section)
                self.assertIn("Responsável pela Revisão", result.empty_clauses, msg=bad_section)

        # Prosa legítima em pt-BR iniciada por "todo/Todo" (quantificador) deve continuar válida.
        valid_ptbr_bodies = (
            "Todo ADR editável é versionado em Markdown UTF-8 no diretório canônico.",
            "- **Premissas:** todo o repositório segue validação determinística fail-closed.",
        )
        for valid_section in valid_ptbr_bodies:
            with self.subTest(valid_section=valid_section):
                self.assertTrue(
                    _has_substantive_content(valid_section),
                    msg=f"prosa pt-BR legítima foi rejeitada indevidamente: {valid_section!r}",
                )

    def test_shared_placeholder_module_contract_and_grader_isolation(self) -> None:
        """check_adr_epistemic e validate_e01_operator_review compartilham placeholder_markers; grader permanece isolado."""
        scripts_dir = ROOT / "scripts"

        def _imported_top_modules(path: Path) -> set[str]:
            tree = ast.parse(path.read_text(encoding="utf-8"))
            mods: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods.add(node.module.split(".")[0])
            return mods

        self.assertIn(
            "placeholder_markers", _imported_top_modules(scripts_dir / "check_adr_epistemic.py")
        )
        self.assertIn(
            "placeholder_markers",
            _imported_top_modules(scripts_dir / "validate_e01_operator_review.py"),
        )
        self.assertNotIn(
            "placeholder_markers",
            _imported_top_modules(scripts_dir / "grade_external_citation_review.py"),
        )

    def test_ratchet_blocks_stub_count_increase_and_modified_legacy_adr(self) -> None:
        """O ratchet impede aumento de stubs e exige 100% em ADR legado modificado."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adr_dir = root / "docs" / "adr"
            adr_dir.mkdir(parents=True, exist_ok=True)
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                _complete_epistemic_adr("ADR-XXXX — Template"), encoding="utf-8"
            )
            legacy_rel = "docs/adr/ADR-001-legado.md"
            (root / legacy_rel).write_text(
                "# ADR-001 — Legado\n\n" + ("Texto legado longo. " * 60) + "\n",
                encoding="utf-8",
            )
            stub_rel = "docs/adr/ADR-022-stub-selado.md"
            (root / stub_rel).write_text("# ADR-022 — Stub Selado\nCurto.\n", encoding="utf-8")

            exempt = frozenset({legacy_rel, stub_rel})

            # Baseline passa com max_stubs=1 quando nenhum arquivo legado foi alterado.
            ok_report = check_adr_epistemic(
                root, legacy_exempt=exempt, max_stubs=1, max_incomplete=2
            )
            self.assertEqual(ok_report.errors, ())
            self.assertEqual(ok_report.stub_count, 1)

            # Se o ADR legado for modificado no diff, passa a ser validado com rigor total.
            mod_report = check_adr_epistemic(
                root,
                legacy_exempt=exempt,
                changed_files=frozenset({legacy_rel}),
                max_stubs=1,
                max_incomplete=2,
            )
            self.assertTrue(
                any(legacy_rel in err for err in mod_report.errors),
                msg=f"esperado bloqueio de ADR legado modificado, obtido: {mod_report.errors}",
            )

            # Se surgir um novo stub excedendo o teto ratchet, falha fechado.
            extra_stub = "docs/adr/ADR-023-novo-stub.md"
            (root / extra_stub).write_text("# ADR-023 — Novo Stub\nCurto.\n", encoding="utf-8")
            ratchet_report = check_adr_epistemic(
                root,
                legacy_exempt=exempt | {extra_stub},
                max_stubs=1,
                max_incomplete=3,
            )
            self.assertTrue(
                any(
                    "ratchet" in err.lower() and "stub" in err.lower()
                    for err in ratchet_report.errors
                ),
                msg=f"esperado erro de teto ratchet de stubs, obtido: {ratchet_report.errors}",
            )

    def test_template_validation_requires_all_five_clauses(self) -> None:
        """O template real docs/adr/0000-template.md deve conter as 5 cláusulas obrigatórias."""
        template_text = (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
        self.assertEqual(validate_adr_template(template_text), [])

        broken = template_text.replace("## Tensões / Paradoxos Aceitos", "## Notas Gerais")
        errors = validate_adr_template(broken)
        self.assertTrue(
            any("Tensões / Paradoxos Aceitos" in err for err in errors),
            msg=f"esperado erro no template sem Tensões / Paradoxos Aceitos, obtido: {errors}",
        )

    def test_only_sha256_sealed_adrs_are_exempt(self) -> None:
        """Garante que apenas os 9 ADRs selados em MANIFEST.sha256 (ADR-022..030) sejam isentos."""
        expected_sealed = frozenset(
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
        self.assertEqual(LEGACY_EPISTEMIC_EXEMPT_ADRS, expected_sealed)
        self.assertEqual(DEFAULT_MAX_STUBS, len(expected_sealed))
        self.assertEqual(DEFAULT_MAX_INCOMPLETE, 0)

        manifest_lines = (ROOT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        manifest_hashes: dict[str, str] = {}
        for line in manifest_lines:
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                manifest_hashes[parts[1].lstrip("*")] = parts[0]

        for rel_path in sorted(expected_sealed):
            self.assertIn(
                rel_path,
                manifest_hashes,
                msg=f"{rel_path} deve estar registrado em MANIFEST.sha256",
            )
            actual_sha256 = hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
            self.assertEqual(
                actual_sha256,
                manifest_hashes[rel_path],
                msg=f"Selo SHA-256 violado para ADR imutável {rel_path}",
            )

    def test_real_repository_passes_epistemic_ratchet(self) -> None:
        """O repositório real deve passar no ratchet com 100% de completude e <=9 stubs selados."""
        report = check_adr_epistemic(ROOT)
        self.assertEqual(report.errors, (), msg=f"erros no repositório real: {report.errors}")
        self.assertLessEqual(report.stub_count, DEFAULT_MAX_STUBS)
        self.assertLessEqual(report.total_adrs - report.complete_adrs, DEFAULT_MAX_INCOMPLETE)
        self.assertEqual(report.complete_adrs, report.total_adrs)
        for item in report.results:
            self.assertTrue(
                item.is_complete,
                msg=f"{item.rel_path} deveria estar 100% completo: {item}",
            )

    def test_institutional_adr_requires_geopolitical_power_context_section(self) -> None:
        """ADR com strategic_scope: institutional falha fechado sem seção geopolítica substantiva."""
        base_adr = _complete_epistemic_adr("ADR-032 — Decisão Institucional")
        institutional_without_geo = base_adr.replace(
            "Escopo: GLOBAL\n",
            "Escopo: GLOBAL\nstrategic_scope: institutional\n",
        )
        self.assertTrue(has_institutional_strategic_scope(institutional_without_geo))
        self.assertEqual(len(REQUIRED_GEOPOLITICAL_AXES), 4)

        # 1. Ausência da seção geopolítica falha fechado em evaluate_adr_epistemic e check_adr_epistemic.
        missing_res = evaluate_adr_epistemic(
            "docs/adr/ADR-032-institucional.md", institutional_without_geo
        )
        self.assertTrue(missing_res.is_institutional)
        self.assertIn(GEOPOLITICAL_POWER_SECTION_LABEL, missing_res.missing_clauses)
        self.assertFalse(missing_res.is_complete)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "adr").mkdir(parents=True, exist_ok=True)
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                (ROOT / ADR_TEMPLATE_REL_PATH).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            rel = "docs/adr/ADR-032-institucional.md"
            (root / rel).write_text(institutional_without_geo, encoding="utf-8")
            report = check_adr_epistemic(
                root,
                legacy_exempt=frozenset(),
                max_stubs=0,
                max_incomplete=0,
            )
            self.assertEqual(report.complete_adrs, 0)
            self.assertTrue(
                any(GEOPOLITICAL_POWER_SECTION_LABEL in err for err in report.errors),
                msg=f"esperado erro para seção geopolítica ausente, obtido: {report.errors}",
            )

        # 2. Seção geopolítica vazia falha fechado.
        institutional_empty_geo = institutional_without_geo.replace(
            "## Decisão\n",
            f"## {GEOPOLITICAL_POWER_SECTION_LABEL}\n\n<!-- pendente -->\n\n## Decisão\n",
        )
        empty_res = evaluate_adr_epistemic(
            "docs/adr/ADR-032-institucional-vazio.md", institutional_empty_geo
        )
        self.assertIn(GEOPOLITICAL_POWER_SECTION_LABEL, empty_res.empty_clauses)
        self.assertFalse(empty_res.is_complete)

        # 3. Seção geopolítica sem os 4 eixos obrigatórios falha fechado.
        partial_geo_section = (
            f"## {GEOPOLITICAL_POWER_SECTION_LABEL}\n\n"
            "1. **Exposição geopolítica e conflito de leis:** mitigação de sanções entre BR e EU.\n\n"
        )
        institutional_partial_geo = institutional_without_geo.replace(
            "## Decisão\n",
            f"{partial_geo_section}## Decisão\n",
        )
        partial_res = evaluate_adr_epistemic(
            "docs/adr/ADR-032-institucional-parcial.md", institutional_partial_geo
        )
        self.assertFalse(partial_res.is_complete)
        self.assertEqual(len(partial_res.missing_geopolitical_axes), 3)

        # 4. Seção geopolítica substantiva com os 4 eixos obrigatórios passa.
        full_geo_section = (
            f"## {GEOPOLITICAL_POWER_SECTION_LABEL}\n\n"
            "1. **Exposição geopolítica e conflito de leis:** analisa sanções, controles de "
            "exportação e conflitos normativos entre jurisdições BR, EU e US.\n"
            "2. **Filosofia política e sistemas de poder:** explicita poder de veto, separação "
            "de poderes e mitigação contra captura institucional.\n"
            "3. **Precedentes históricos:** incorpora lições da história militar e da história "
            "econômica sobre infraestruturas críticas e dependência de trajetória.\n"
            "4. **Dinâmica sociológica e antropológica:** avalia incentivos organizacionais, "
            "deriva principal-agente e preservação de confiança institucional.\n\n"
        )
        self.assertEqual(missing_geopolitical_axes(full_geo_section), ())
        institutional_complete = institutional_without_geo.replace(
            "## Decisão\n",
            f"{full_geo_section}## Decisão\n",
        )
        complete_res = evaluate_adr_epistemic(
            "docs/adr/ADR-032-institucional-completo.md", institutional_complete
        )
        self.assertTrue(complete_res.is_institutional)
        self.assertEqual(complete_res.missing_clauses, ())
        self.assertEqual(complete_res.empty_clauses, ())
        self.assertEqual(complete_res.missing_geopolitical_axes, ())
        self.assertTrue(complete_res.is_complete)

        # 5. ADR com strategic_scope: local não exige seção geopolítica.
        local_adr = base_adr.replace(
            "Escopo: GLOBAL\n",
            "Escopo: GLOBAL\nstrategic_scope: local\n",
        )
        self.assertFalse(has_institutional_strategic_scope(local_adr))
        local_res = evaluate_adr_epistemic("docs/adr/ADR-033-local.md", local_adr)
        self.assertFalse(local_res.is_institutional)
        self.assertTrue(local_res.is_complete)


class TestAdrEpistemic(unittest.TestCase):
    def test_sealed_adrs_have_validated_companion_epistemic_addenda(self) -> None:
        """Teste consumidor: ADR-022..030 devem ter addenda epistêmicos completos em docs/selados/."""
        self.assertEqual(
            frozenset(SEALED_ADR_COMPANION_DOCS.keys()),
            LEGACY_EPISTEMIC_EXEMPT_ADRS,
        )
        self.assertEqual(DEFAULT_MAX_INCOMPLETE, 0)

        for rel_path, companion_rel in sorted(SEALED_ADR_COMPANION_DOCS.items()):
            companion_file = ROOT / companion_rel
            self.assertTrue(
                companion_file.is_file(),
                msg=f"documento complementar ausente para {rel_path}: {companion_rel}",
            )
            adr_id = Path(rel_path).stem.split("-", 2)[:2]
            adr_code = "-".join(adr_id)
            addendum = extract_sealed_adr_addendum(
                companion_file.read_text(encoding="utf-8"),
                adr_code,
            )
            self.assertIsNotNone(
                addendum,
                msg=f"{companion_rel} não contém seção de addendum epistêmico para {adr_code}",
            )

        report = check_adr_epistemic(ROOT)
        self.assertEqual(report.errors, (), msg=f"erros na validação epistêmica: {report.errors}")
        self.assertEqual(
            report.complete_adrs,
            report.total_adrs,
            msg=(
                f"esperado 100% de completude epistêmica ({report.total_adrs}/{report.total_adrs}), "
                f"obtido {report.complete_adrs}/{report.total_adrs}"
            ),
        )
        by_path = {item.rel_path: item for item in report.results}
        for rel_path, companion_rel in sorted(SEALED_ADR_COMPANION_DOCS.items()):
            item = by_path[rel_path]
            self.assertTrue(item.is_stub, msg=f"{rel_path} deve permanecer stub selado intacto")
            self.assertEqual(item.companion_path, companion_rel)
            self.assertEqual(item.missing_clauses, ())
            self.assertEqual(item.empty_clauses, ())
            self.assertTrue(item.is_complete, msg=f"addendum de {rel_path} deveria estar completo")

    def test_missing_or_incomplete_companion_addendum_fails_closed(self) -> None:
        """Addendum complementar ausente ou sem alguma das 5 cláusulas deve falhar fechado."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "adr").mkdir(parents=True, exist_ok=True)
            (root / "docs" / "selados").mkdir(parents=True, exist_ok=True)
            (root / ADR_TEMPLATE_REL_PATH).write_text(
                _complete_epistemic_adr("ADR-XXXX — Template"),
                encoding="utf-8",
            )
            sealed_rel = "docs/adr/ADR-022-append-only-via-revoke-and-trigger.md"
            companion_rel = "docs/selados/storage-sql.md"
            (root / sealed_rel).write_text(
                "# ADR-0001 — Sealed stub\n\nStatus: Accepted.\n",
                encoding="utf-8",
            )
            (root / companion_rel).write_text(
                "# Guia Complementar\n\n"
                "## Addendum Epistêmico dos ADRs Selados\n\n"
                "### ADR-022 — Append-only\n\n"
                "#### Alternativas Rejeitadas\n\n"
                "- Alternativa descartada com justificativa técnica verificável.\n",
                encoding="utf-8",
            )

            report = check_adr_epistemic(
                root,
                legacy_exempt=frozenset({sealed_rel}),
                sealed_companion_docs={sealed_rel: companion_rel},
                max_stubs=1,
                max_incomplete=0,
            )
            self.assertEqual(report.complete_adrs, 0)
            self.assertTrue(
                any(
                    companion_rel in err and "Premissas & Incertezas" in err
                    for err in report.errors
                ),
                msg=f"esperado erro fail-closed em cláusula ausente no addendum, obtido: {report.errors}",
            )


if __name__ == "__main__":
    unittest.main()
