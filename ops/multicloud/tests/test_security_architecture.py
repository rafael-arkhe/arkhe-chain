"""Suíte de validação da arquitetura de segurança (Matriz Zero-Trust/PKI/KMS/PQC e template de PR).

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Inclui testes contra os artefatos reais do repositório e testes negativos
(mutações em diretórios temporários) comprovando que remover a matriz canônica
ou a seção de revisão arquitetural de segurança do `.github/PULL_REQUEST_TEMPLATE.md`
faz a auditoria falhar em modo fail-closed.
"""

from __future__ import annotations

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


class SecurityArchitectureTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
