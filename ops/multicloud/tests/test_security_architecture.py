"""Suíte de validação da arquitetura de segurança (Threat Models STRIDE).

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Valida o contrato de schema STRIDE e comprova em modo fail-closed (via mutações
negativas em diretórios temporários) que remover um threat model, omitir uma
categoria STRIDE ou referenciar controles/testes inexistentes faz o auditor falhar.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_stride_threat_models as stride  # noqa: E402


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


class SecurityArchitectureTests(unittest.TestCase):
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
