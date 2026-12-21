#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/static_audit.py` e alvo `make check-contracts`."""

from __future__ import annotations

import importlib
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
STATIC_AUDIT_SCRIPT = SCRIPTS_DIR / "static_audit.py"
MAKEFILE_PATH = REPO_ROOT / "Makefile"

COGNITION_CRATES = (
    "arkhe-perception",
    "arkhe-rag",
    "arkhe-metacognition",
    "arkhe-world-model",
    "arkhe-learning",
    "arkhe-agent",
)


def _create_minimal_repo(root: Path, status_content: str) -> None:
    """Cria uma árvore mínima válida de repositório para testar `static_audit.py` isoladamente."""
    files = {
        "Cargo.toml": "[workspace]\nmembers = []\n",
        "kernel/arkhe-kernel/src/lib.rs": "// kernel\n",
        "kernel/arkhe-core/src/worker.rs": "pub struct WorkerExecutionRecord;\n",
        "evidence/arkhe-wormgraph/src/lib.rs": "pub trait EvidenceCommitter {}\n",
        "work/arkhe-work/src/lib.rs": "// work\n",
        "governance/arkhe-governance/src/lib.rs": "// governance\n",
        "docker-compose.yml": "services: {}\n",
        "docs/STATUS.md": status_content,
    }
    for crate in COGNITION_CRATES:
        files[f"cognition/{crate}/src/lib.rs"] = f"// {crate}\n"

    for rel_path, content in files.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class TestStaticAudit(unittest.TestCase):
    """Valida a auditoria estática em pt-BR (ADR-021) e o alvo `make check-contracts`."""

    def test_static_audit_passes_on_repository_head(self) -> None:
        """Executa `scripts/static_audit.py` contra o repositório real e exige `returncode == 0`."""
        completed = subprocess.run(
            [sys.executable, str(STATIC_AUDIT_SCRIPT)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=(
                "scripts/static_audit.py falhou na raiz do repositório.\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            ),
        )
        self.assertIn("PASS status honesty", completed.stdout)
        self.assertNotIn("FAIL ", completed.stdout)

    def test_static_audit_fails_closed_without_honesty_marker(self) -> None:
        """Exige falha (`returncode == 1`) quando `docs/STATUS.md` omite marcador de não-demonstração."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\nTodos os componentes estão ativos.\n",
            )

            completed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                1,
                msg=(
                    "scripts/static_audit.py deveria falhar (exit 1) sem marcador de honestidade.\n"
                    f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
                ),
            )
            self.assertIn("FAIL status honesty", completed.stdout)
            self.assertIn("PASS workspace exists", completed.stdout)

            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            checks_without_marker = static_audit.run_audit(tmp_root)
            self.assertFalse(checks_without_marker["status honesty"])

            (tmp_root / "docs/STATUS.md").write_text(
                "# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
                encoding="utf-8",
            )
            checks_with_marker = static_audit.run_audit(tmp_root)
            self.assertTrue(checks_with_marker["status honesty"])
            self.assertTrue(all(checks_with_marker.values()))

    def test_makefile_exposes_check_contracts_target(self) -> None:
        """Valida que `Makefile` expõe `check-contracts` invocando os 3 portões `--check-breaking`."""
        makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")

        self.assertRegex(
            makefile_text,
            r"(?m)^\.PHONY:.*\bcheck-contracts\b",
            msg="Makefile deve listar `check-contracts` em `.PHONY`.",
        )
        self.assertRegex(
            makefile_text,
            r"(?m)^BASE_REF\s*\?=\s*origin/main\s*$",
            msg="Makefile deve definir `BASE_REF ?= origin/main`.",
        )

        match = re.search(
            r"(?ms)^check-contracts:\s*\n((?:\t[^\n]*\n?)+)",
            makefile_text,
        )
        self.assertIsNotNone(match, msg="Alvo `check-contracts:` não encontrado no Makefile.")
        assert match is not None
        recipe = match.group(1)

        expected_invocations = (
            "contracts/agievm/scripts/export_abis.py --check-breaking",
            "contracts/agi-n1/scripts/export_abis.py --check-breaking",
            "scripts/verify_federation_contract.py --check-breaking",
        )
        for invocation in expected_invocations:
            self.assertIn(
                invocation,
                recipe,
                msg=f"Alvo `check-contracts` deve invocar `{invocation}`.",
            )


if __name__ == "__main__":
    unittest.main()
