"""Suíte de validação da arquitetura de segurança (Matriz Zero-Trust/PKI/KMS/PQC, template de PR e Threat Models STRIDE).

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Inclui testes contra os artefatos reais do repositório e testes negativos
(mutações em diretórios temporários) comprovando em modo fail-closed que:
- remover a matriz canônica Zero-Trust/PKI/KMS/PQC ou a seção de revisão arquitetural
  de segurança do `.github/PULL_REQUEST_TEMPLATE.md` faz a auditoria falhar;
- remover um threat model STRIDE, omitir uma categoria STRIDE ou referenciar
  controles/testes inexistentes faz o auditor falhar.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_cloud_security_soc as soc  # noqa: E402
import check_stride_threat_models as stride  # noqa: E402


def _stage_security_architecture_tree(tmp_root: Path) -> Path:
    """Copia a matriz Zero-Trust, SECURITY-MODEL.md e PULL_REQUEST_TEMPLATE.md para um diretório temporário."""
    for rel in (
        soc.ZERO_TRUST_MATRIX_REL_PATH,
        soc.SECURITY_MODEL_REL_PATH,
        soc.PR_TEMPLATE_REL_PATH,
    ):
        src = ROOT / rel
        dst = tmp_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file():
            shutil.copy2(src, dst)
    return tmp_root


def _build_synthetic_repo(base: Path) -> None:
    """Cria um repositório sintético mínimo válido com os 2 threat models STRIDE."""
    src_file = base / "src/control.py"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("# synthetic control\n", encoding="utf-8")

    test_file = base / "tests/test_control.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("# synthetic test\n", encoding="utf-8")

    for idx, rel_doc in enumerate(stride.REQUIRED_THREAT_MODELS, start=1):
        doc_path = base / rel_doc
        doc_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": stride.SCHEMA_VERSION,
            "surface": f"Superfície sintética {idx}",
            "assets": ["Ativo sintético A"],
            "trust_boundaries": ["Fronteira cliente -> serviço"],
            "threats": [
                {
                    "id": f"SYN-{idx}-{c_idx:02d}",
                    "stride_category": category,
                    "entry_point": "POST /synthetic",
                    "mitigation_ref": ["src/control.py::enforce"],
                    "verification_test": ["tests/test_control.py::test_enforce"],
                    "residual_risk": "Risco residual sintético documentado.",
                    "owner_role": "Engenharia de Segurança",
                }
                for c_idx, category in enumerate(stride.REQUIRED_STRIDE_CATEGORIES, start=1)
            ],
        }
        doc_path.write_text(
            f"# Threat Model Sintético {idx}\n\n"
            "```json stride-threat-model\n"
            f"{json.dumps(payload, ensure_ascii=False, indent=2)}\n"
            "```\n",
            encoding="utf-8",
        )


def _stage_real_repo_copy(dst: Path) -> Path:
    """Espelha o repositório real em diretório temporário com cópia mutável de `docs/security/`."""
    for entry in ROOT.iterdir():
        if entry.name == ".git":
            continue
        target = dst / entry.name
        if entry.name == "docs":
            (target / "security").mkdir(parents=True, exist_ok=True)
            for rel_doc in stride.REQUIRED_THREAT_MODELS:
                src_doc = ROOT / rel_doc
                dst_doc = dst / rel_doc
                dst_doc.parent.mkdir(parents=True, exist_ok=True)
                dst_doc.write_text(src_doc.read_text(encoding="utf-8"), encoding="utf-8")
        else:
            target.symlink_to(entry, target_is_directory=entry.is_dir())
    return dst


def test_missing_zero_trust_matrix_or_pr_template_fails_audit() -> None:
    """Remove a matriz ou a seção de segurança do PULL_REQUEST_TEMPLATE.md e comprova erro fail-closed."""
    # Caso 1: remoção da matriz canônica Zero-Trust/PKI/KMS/PQC
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
        if matrix_path.is_file():
            matrix_path.unlink()

        findings = soc.audit_zero_trust_matrix(tmp_root)
        codes = {f.code for f in findings}
        assert "ZERO_TRUST_MATRIX_MISSING" in codes, (
            f"Esperado erro fail-closed ZERO_TRUST_MATRIX_MISSING ao remover matriz, obtido: {findings}"
        )

    # Caso 2: remoção completa do .github/PULL_REQUEST_TEMPLATE.md
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        if tpl_path.is_file():
            tpl_path.unlink()

        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_MISSING" in codes, (
            f"Esperado erro fail-closed PR_TEMPLATE_MISSING ao remover template de PR, obtido: {findings}"
        )

    # Caso 3: remoção da seção de Revisão Arquitetural de Segurança do PULL_REQUEST_TEMPLATE.md
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        tpl_path.parent.mkdir(parents=True, exist_ok=True)
        tpl_path.write_text(
            "## Resumo\n\nDescrição da mudança sem seção de segurança.\n",
            encoding="utf-8",
        )

        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_SECURITY_SECTION_MISSING" in codes, (
            "Esperado erro fail-closed PR_TEMPLATE_SECURITY_SECTION_MISSING ao remover seção de "
            f"revisão arquitetural de segurança, obtido: {findings}"
        )


def test_deleting_stride_threat_model_or_dropping_category_fails_audit() -> None:
    """Teste negativo: remover um threat model ou uma categoria STRIDE deve falhar o auditor."""
    # Caso 1: remoção de um dos arquivos obrigatórios de threat model (cópia do repo real)
    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_copy(Path(tmp))
        assert stride.run_stride_audit(repo) == []

        (repo / stride.REQUIRED_THREAT_MODELS[0]).unlink()
        findings = stride.run_stride_audit(repo)
        codes = {f.code for f in findings}
        assert "STRIDE_DOC_MISSING" in codes, f"Esperado STRIDE_DOC_MISSING, obtido: {findings}"
        assert stride.main(["--root", str(repo)]) == 1

    # Caso 2: remoção de uma categoria STRIDE (ex.: Elevation of Privilege) na cópia do repo real
    with tempfile.TemporaryDirectory() as tmp:
        repo = _stage_real_repo_copy(Path(tmp))
        target_doc = repo / stride.REQUIRED_THREAT_MODELS[1]
        text = target_doc.read_text(encoding="utf-8")
        match = stride.STRIDE_FENCE_RE.search(text)
        assert match is not None
        payload = json.loads(match.group(1))
        payload["threats"] = [
            t for t in payload["threats"] if t["stride_category"] != "Elevation of Privilege"
        ]
        mutated = (
            text[: match.start(1)]
            + json.dumps(payload, ensure_ascii=False, indent=2)
            + text[match.end(1) :]
        )
        target_doc.write_text(mutated, encoding="utf-8")

        findings = stride.run_stride_audit(repo)
        codes = {f.code for f in findings}
        assert "STRIDE_CATEGORY_MISSING" in codes, (
            f"Esperado STRIDE_CATEGORY_MISSING, obtido: {findings}"
        )
        assert stride.main(["--root", str(repo)]) == 1


def test_pr_template_and_matrix_link_ir_playbooks() -> None:
    """Garante que PULL_REQUEST_TEMPLATE.md e ZERO-TRUST-PKI-PQC-MATRIX.md apontam IR para ir-playbooks.md."""
    pr_tpl_text = (ROOT / soc.PR_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
    matrix_text = (ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH).read_text(encoding="utf-8")

    assert "ops/runbooks/ir-playbooks.md" in pr_tpl_text, (
        ".github/PULL_REQUEST_TEMPLATE.md deve referenciar ops/runbooks/ir-playbooks.md para IR."
    )
    assert "ops/runbooks/slo-alerts.md" not in pr_tpl_text, (
        ".github/PULL_REQUEST_TEMPLATE.md não deve referenciar ops/runbooks/slo-alerts.md para IR."
    )
    assert "ops/runbooks/ir-playbooks.md" in matrix_text, (
        "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md deve referenciar ops/runbooks/ir-playbooks.md."
    )
    assert "ops/runbooks/slo-alerts.md" not in matrix_text, (
        "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md não deve referenciar ops/runbooks/slo-alerts.md para IR."
    )

    # Teste negativo fail-closed: reverter o link para slo-alerts.md deve falhar a auditoria
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
        tpl_path.write_text(
            tpl_path.read_text(encoding="utf-8").replace(
                "ops/runbooks/ir-playbooks.md", "ops/runbooks/slo-alerts.md"
            ),
            encoding="utf-8",
        )
        findings = soc.audit_pr_security_template(tmp_root)
        codes = {f.code for f in findings}
        assert "PR_TEMPLATE_IR_PLAYBOOK_LINK_INVALID" in codes, (
            f"Reverter link de IR no PR template deveria falhar, obtido: {findings}"
        )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = _stage_security_architecture_tree(Path(tmp))
        matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
        matrix_path.write_text(
            matrix_path.read_text(encoding="utf-8").replace(
                "ops/runbooks/ir-playbooks.md", "ops/runbooks/slo-alerts.md"
            ),
            encoding="utf-8",
        )
        findings = soc.audit_zero_trust_matrix(tmp_root)
        codes = {f.code for f in findings}
        assert "ZERO_TRUST_MATRIX_IR_PLAYBOOK_LINK_INVALID" in codes, (
            f"Reverter link de IR na matriz Zero-Trust deveria falhar, obtido: {findings}"
        )


class SecurityArchitectureTests(unittest.TestCase):
    def test_pr_template_and_matrix_link_ir_playbooks(self) -> None:
        test_pr_template_and_matrix_link_ir_playbooks()

    def test_real_repository_passes_zero_trust_matrix_and_pr_template_audit(self) -> None:
        matrix_findings = soc.audit_zero_trust_matrix(ROOT)
        self.assertEqual(
            matrix_findings,
            [],
            f"Auditoria da matriz Zero-Trust/PKI/PQC encontrou violações: {matrix_findings}",
        )
        tpl_findings = soc.audit_pr_security_template(ROOT)
        self.assertEqual(
            tpl_findings,
            [],
            f"Auditoria do PULL_REQUEST_TEMPLATE.md encontrou violações: {tpl_findings}",
        )

    def test_missing_zero_trust_matrix_or_pr_template_fails_audit(self) -> None:
        test_missing_zero_trust_matrix_or_pr_template_fails_audit()

    def test_incomplete_zero_trust_matrix_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            matrix_path = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
            matrix_path.parent.mkdir(parents=True, exist_ok=True)
            matrix_path.write_text(
                "# Matriz Incompleta\n\n| Fronteira |\n| --- |\n| Ingress Edge |\n",
                encoding="utf-8",
            )

            findings = soc.audit_zero_trust_matrix(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("ZERO_TRUST_MATRIX_COLUMN_MISSING", codes)
            self.assertIn("ZERO_TRUST_MATRIX_BOUNDARY_MISSING", codes)
            self.assertIn("ZERO_TRUST_MATRIX_REFERENCE_MISSING", codes)

    def test_security_model_missing_matrix_link_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            sm_path = tmp_root / soc.SECURITY_MODEL_REL_PATH
            sm_path.parent.mkdir(parents=True, exist_ok=True)
            sm_path.write_text(
                "# Modelo de Segurança\n\nSem referência à matriz.\n", encoding="utf-8"
            )

            findings = soc.audit_zero_trust_matrix(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("SECURITY_MODEL_MATRIX_LINK_MISSING", codes)

    def test_pr_template_missing_required_checklist_items_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = _stage_security_architecture_tree(Path(tmp))
            tpl_path = tmp_root / soc.PR_TEMPLATE_REL_PATH
            tpl_path.parent.mkdir(parents=True, exist_ok=True)
            tpl_path.write_text(
                "## Revisão Arquitetural de Segurança\n\n- [ ] Checklist genérico incompleto.\n",
                encoding="utf-8",
            )

            findings = soc.audit_pr_security_template(tmp_root)
            codes = {f.code for f in findings}
            self.assertIn("PR_TEMPLATE_SECURITY_ITEM_MISSING", codes)

    def test_real_repository_passes_stride_threat_model_audit(self) -> None:
        findings = stride.run_stride_audit(ROOT)
        self.assertEqual(
            findings,
            [],
            f"Auditoria STRIDE encontrou violações no repositório real: {findings}",
        )
        self.assertEqual(stride.main(["--root", str(ROOT)]), 0)

    def test_deleting_stride_threat_model_or_dropping_category_fails_audit(self) -> None:
        test_deleting_stride_threat_model_or_dropping_category_fails_audit()

    def test_missing_mitigation_or_verification_path_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _build_synthetic_repo(repo)
            target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
            text = target_doc.read_text(encoding="utf-8")
            match = stride.STRIDE_FENCE_RE.search(text)
            self.assertIsNotNone(match)
            assert match is not None
            payload = json.loads(match.group(1))
            payload["threats"][0]["mitigation_ref"] = ["src/nao_existe.py"]
            payload["threats"][1]["verification_test"] = ["tests/test_inexistente.py"]
            mutated = (
                text[: match.start(1)]
                + json.dumps(payload, ensure_ascii=False, indent=2)
                + text[match.end(1) :]
            )
            target_doc.write_text(mutated, encoding="utf-8")

            findings = stride.run_stride_audit(repo)
            codes = {f.code for f in findings}
            self.assertIn("STRIDE_MITIGATION_REF_NOT_FOUND", codes)
            self.assertIn("STRIDE_VERIFICATION_TEST_NOT_FOUND", codes)

    def test_missing_required_schema_fields_fail_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _build_synthetic_repo(repo)
            target_doc = repo / stride.REQUIRED_THREAT_MODELS[0]
            text = target_doc.read_text(encoding="utf-8")
            match = stride.STRIDE_FENCE_RE.search(text)
            self.assertIsNotNone(match)
            assert match is not None
            payload = json.loads(match.group(1))
            payload.pop("trust_boundaries")
            payload["threats"][0].pop("owner_role")
            mutated = (
                text[: match.start(1)]
                + json.dumps(payload, ensure_ascii=False, indent=2)
                + text[match.end(1) :]
            )
            target_doc.write_text(mutated, encoding="utf-8")

            findings = stride.run_stride_audit(repo)
            codes = {f.code for f in findings}
            self.assertIn("STRIDE_FIELD_MISSING", codes)
            self.assertIn("STRIDE_THREAT_FIELD_MISSING", codes)


if __name__ == "__main__":
    unittest.main()
