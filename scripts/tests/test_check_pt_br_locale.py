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

import check_pt_br_locale as locale_guard  # noqa: E402


class CheckPtBrLocaleTests(unittest.TestCase):
    def test_real_repository_default_targets_exist_and_pass(self) -> None:
        self.assertEqual(
            locale_guard.DEFAULT_TARGETS,
            (
                "kernel/arkhe-chain/src/main.rs",
                "kernel/arkhe-chain/src/error.rs",
            ),
        )
        for rel in locale_guard.DEFAULT_TARGETS:
            target = ROOT / rel
            self.assertTrue(
                target.is_file(),
                f"Alvo padrão ausente no repositório: {rel}",
            )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = locale_guard.main([])

        self.assertEqual(exit_code, 0, stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("OK:", stdout.getvalue())

    def test_missing_target_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "inexistente.rs"
            with self.assertRaises(FileNotFoundError):
                locale_guard.collect_files([missing])

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(missing)])

            self.assertEqual(exit_code, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("alvos inexistentes", stderr.getvalue())
            self.assertIn(str(missing), stderr.getvalue())

    def test_empty_target_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_dir = Path(td) / "vazio"
            empty_dir.mkdir()
            with self.assertRaises(ValueError):
                locale_guard.collect_files([empty_dir])

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(empty_dir)])

            self.assertEqual(exit_code, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_directory_without_scannable_extensions_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "README.md").write_text("documento pt-BR\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                locale_guard.collect_files([root])

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(root)])

            self.assertEqual(exit_code, 1)
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_forbidden_pt_pt_term_fails_and_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_file = Path(td) / "bad.rs"
            bad_term = "fich" + "eiro"
            bad_file.write_text(
                f'fn msg() -> &\'static str {{ "abra o {bad_term}" }}\n',
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(locale_guard.main([str(bad_file)]), 1)
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn(bad_term, stderr.getvalue())

            good_file = Path(td) / "good.rs"
            good_file.write_text(
                'fn msg() -> &\'static str { "abra o arquivo" }\n',
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(locale_guard.main([str(good_file)]), 0)
            self.assertIn("OK:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
