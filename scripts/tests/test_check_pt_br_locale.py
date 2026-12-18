"""Testes unitários para scripts/check_pt_br_locale.py."""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_pt_br_locale as locale_gate  # noqa: E402


class CheckPtBrLocaleTests(unittest.TestCase):
    def test_real_repository_default_targets_pass(self) -> None:
        self.assertEqual(
            locale_gate.DEFAULT_TARGETS,
            (
                "kernel/arkhe-chain/src/main.rs",
                "kernel/arkhe-chain/src/error.rs",
            ),
        )
        for rel in locale_gate.DEFAULT_TARGETS:
            self.assertTrue((ROOT / rel).is_file(), f"alvo padrão ausente: {rel}")

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = locale_gate.main([])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertIn("OK:", stdout.getvalue())

    def test_missing_target_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nao_existe.rs"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = locale_gate.main([str(missing)])
            self.assertEqual(rc, 1)
            self.assertIn("alvos inexistentes", stderr.getvalue())

    def test_empty_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_dir = Path(td)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = locale_gate.main([str(empty_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_directory_without_scannable_extensions_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "README.md").write_text("documento pt-BR\n", encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = locale_gate.main([str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_detects_forbidden_pt_pt_term(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "sample.rs"
            sample.write_text('const MSG: &str = "erro ao abrir ficheiro";\n', encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = locale_gate.main([str(sample)])
            self.assertEqual(rc, 1)
            self.assertIn("ficheiro", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
