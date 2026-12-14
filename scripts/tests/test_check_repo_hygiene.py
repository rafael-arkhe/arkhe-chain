#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "tools" / "scripts"
if str(TOOLS_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_SCRIPTS_DIR))

import check_repo_hygiene as hygiene  # noqa: E402


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True
    )
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)


def _git_add(root: Path, *rel_paths: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", *rel_paths], check=True)


class TestCheckRepoHygiene(unittest.TestCase):
    def test_clean_repo_with_active_work_crates_and_evidence_logs_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            for rel in (
                "README.md",
                "work/arkhe-twin/Cargo.toml",
                "work/arkhe-work/Cargo.toml",
                "work/arkhe-work-channels/Cargo.toml",
                "docs/evidence/2026-10-17/run.log",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("ok\n", encoding="utf-8")
                _git_add(root, rel)

            pkg = root / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            _git_add(root, "pkg/__init__.py")

            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_zero_byte_file_fails_unless_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / "empty_placeholder.py").write_text("", encoding="utf-8")
            _git_add(root, "empty_placeholder.py")

            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

            allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
            allowlist.parent.mkdir(parents=True)
            allowlist.write_text("zero-byte:empty_placeholder.py\n", encoding="utf-8")

            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_forbidden_directories_fail_unless_allowlisted(self) -> None:
        for forbidden in (
            "output",
            "aegis-main",
            "vendor",
            "arkhe-agi-p2p",
            ".next",
            "TestResults",
        ):
            with self.subTest(forbidden=forbidden):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _init_git_repo(root)
                    target = root / forbidden / "artifact.txt"
                    target.parent.mkdir(parents=True)
                    target.write_text("snapshot\n", encoding="utf-8")
                    _git_add(root, f"{forbidden}/artifact.txt")

                    self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                    allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                    allowlist.parent.mkdir(parents=True)
                    allowlist.write_text(
                        f"forbidden-dir:{forbidden}/artifact.txt\n", encoding="utf-8"
                    )

                    self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_forbidden_ephemeral_artifacts_fail_unless_allowlisted(self) -> None:
        artifact_paths = (
            "aegis-rust-tests-20261026.log",
            "releases/arkhe-e02-v1.bundle",
            "reports/conformance.trx",
            "work/arkhe-patch-validation.index",
            "work/arkhe-repro-vm-build.log",
            "work/arkhe-196-source-filter-current.stderr",
            "work/nixpkgs-arkhe-before-196-refresh-20261029-173030/flake.nix",
        )
        for rel in artifact_paths:
            with self.subTest(path=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _init_git_repo(root)
                    target = root / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("ephemeral\n", encoding="utf-8")
                    _git_add(root, rel)

                    self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                    allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                    allowlist.parent.mkdir(parents=True)
                    allowlist.write_text(f"forbidden-artifact:{rel}\n", encoding="utf-8")

                    self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_invalid_gitmodules_urls_fail(self) -> None:
        bad_urls = [
            "https://github.com/example/lib.git",
            "https://example.com/org/repo.git",
            "https://example/lib.git",
            "git@github.com:example/lib.git",
            "",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _init_git_repo(root)
                    (root / ".gitmodules").write_text(
                        f'[submodule "external/lib"]\n\tpath = external/lib\n\turl = {url}\n',
                        encoding="utf-8",
                    )
                    _git_add(root, ".gitmodules")

                    self.assertEqual(hygiene.main(["--root", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
