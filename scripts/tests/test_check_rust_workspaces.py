"""Testes unitários para scripts/check_rust_workspaces.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_rust_workspaces as guard  # noqa: E402


class CheckRustWorkspacesTest(unittest.TestCase):
    def _write_workspace(
        self,
        root: Path,
        manifest: str,
        lock: str,
        members: dict[str, str] | None = None,
    ) -> None:
        (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        (root / "Cargo.lock").write_text(lock, encoding="utf-8")
        for rel, content in (members or {}).items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

    def test_valid_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_workspace(
                root,
                '[workspace]\nmembers = ["crates/a"]\n',
                'version = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n',
                {"crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n'},
            )
            errors = guard.check_workspace(root, "Cargo.toml", run_cargo_metadata=False)
            self.assertEqual(errors, [])

    def test_duplicate_toml_key_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_workspace(
                root,
                '[workspace]\nmembers = ["crates/a"]\n[workspace.dependencies]\nfoo = "1"\nfoo = "2"\n',
                "version = 4\n",
                {"crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n'},
            )
            errors = guard.check_workspace(root, "Cargo.toml", run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("TOML inválido ou chave duplicada", errors[0])

    def test_duplicate_package_name_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_workspace(
                root,
                '[workspace]\nmembers = ["crates/a", "crates/b"]\n',
                "version = 4\n",
                {
                    "crates/a/Cargo.toml": '[package]\nname = "dup"\nversion = "0.1.0"\n',
                    "crates/b/Cargo.toml": '[package]\nname = "dup"\nversion = "0.1.0"\n',
                },
            )
            errors = guard.check_workspace(root, "Cargo.toml", run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("nome de pacote duplicado", errors[0])

    def test_duplicate_lockfile_package_entry_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_workspace(
                root,
                '[workspace]\nmembers = ["crates/a"]\n',
                (
                    "version = 4\n\n"
                    '[[package]]\nname = "a"\nversion = "0.1.0"\n\n'
                    '[[package]]\nname = "a"\nversion = "0.1.0"\n'
                ),
                {"crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n'},
            )
            errors = guard.check_workspace(root, "Cargo.toml", run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("entrada [[package]] duplicada", errors[0])


if __name__ == "__main__":
    unittest.main()
