#!/usr/bin/env python3
"""Testes unitários do guarda de sincronização de pins Git."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.check_git_pin_sync import DEFAULT_CANONICAL_PINS, check_repo_pins


class TestGitPinSync(unittest.TestCase):
    def test_accepts_canonical_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prim_rev = DEFAULT_CANONICAL_PINS["arkhe-verify-primitives"]["rev"]
            core_rev = DEFAULT_CANONICAL_PINS["arkhe-verify-core"]["rev"]
            mmr_rev = DEFAULT_CANONICAL_PINS["arkhe-mmr"]["rev"]
            (root / "Cargo.toml").write_text(
                f"""
[workspace.dependencies]
arkhe-verify-primitives = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{prim_rev}" }}
arkhe-verify-core = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{core_rev}" }}
arkhe-mmr = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{mmr_rev}" }}
""",
                encoding="utf-8",
            )
            errors, observed = check_repo_pins(root)
            self.assertEqual(errors, [])
            self.assertEqual(observed["arkhe-verify-primitives"], {prim_rev})
            self.assertEqual(observed["arkhe-verify-core"], {core_rev})
            self.assertEqual(observed["arkhe-mmr"], {mmr_rev})

    def test_rejects_stale_or_missing_rev_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                """
[dependencies]
arkhe-verify-primitives = { git = "https://github.com/rafael-arkhe/arkhe", rev = "0000000000000000000000000000000000000000" }
arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe", branch = "main" }
""",
                encoding="utf-8",
            )
            errors, _ = check_repo_pins(root)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("arkhe-verify-primitives" in e for e in errors))
            self.assertTrue(any("arkhe-mmr" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
