"""Testes unitários para scripts/check_single_workspace.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_single_workspace as guard  # noqa: E402


class CheckSingleWorkspaceTest(unittest.TestCase):
    def _write_file(self, root: Path, rel: str, content: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_accepts_root_workspace_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_file(root, "Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(
                root,
                "contracts/cosmwasm/receipt-anchor/Cargo.toml",
                '[package]\nname = "receipt-anchor"\nversion = "0.1.0"\n',
            )
            self.assertEqual(guard.main(["--repo-root", str(root)]), 0)

    def test_accepts_root_and_isolated_cosmwasm_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_file(root, "Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(root, "contracts/cosmwasm/Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(
                root,
                "contracts/cosmwasm/receipt-anchor/Cargo.toml",
                '[package]\nname = "receipt-anchor"\nversion = "0.1.0"\n',
            )
            self.assertEqual(guard.main(["--repo-root", str(root)]), 0)

    def test_accepts_root_and_isolated_prover_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_file(root, "Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(root, "prover/Cargo.toml", "[workspace]\nmembers = []\n")
            self.assertEqual(guard.main(["--repo-root", str(root)]), 0)

    def test_accepts_root_and_isolated_rattle_agi_m1a_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_file(root, "Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(root, "rattle-agi-m1a/Cargo.toml", "[workspace]\nmembers = []\n")
            self.assertEqual(guard.main(["--repo-root", str(root)]), 0)

    def test_rejects_arbitrary_secondary_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_file(root, "Cargo.toml", "[workspace]\nmembers = []\n")
            self._write_file(root, "other/Cargo.toml", "[workspace]\nmembers = []\n")
            self.assertEqual(guard.main(["--repo-root", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
