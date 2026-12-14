"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "scripts"))

import check_repo_hygiene as crh  # noqa: E402


def _init_temp_git_repo(root: Path, files: dict[str, str]) -> None:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-f", "--", *files.keys()], check=True)


class RepoHygieneGuardTests(unittest.TestCase):
    def test_real_repository_passes_hygiene_guard(self) -> None:
        self.assertEqual(crh.main(["--root", str(ROOT)]), 0)

    def test_allows_active_work_crates_and_intentional_validation_logs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "work/arkhe-twin/Cargo.toml": '[package]\nname = "arkhe-twin"\n',
                    "work/arkhe-work/Cargo.toml": '[package]\nname = "arkhe-work"\n',
                    "work/arkhe-work-channels/Cargo.toml": '[package]\nname = "arkhe-work-channels"\n',
                    "docs/evidence/2026-10-17-execution/14-cargo-format.log": "ok\n",
                    "kernel/arkhe-chain/docs/validation.log": "ok\n",
                    "nixpkgs-arkhe/docs/validation/rust-1.96.0/sdd-parser-smoke.log": "ok\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_rejects_every_forbidden_ephemeral_artifact_pattern(self) -> None:
        forbidden_samples = [
            ".next/trace",
            "TestResults/desktop-conformance/desktop-conformance.trx",
            "aegis-rust-tests-20261026.log",
            "work/sample.log",
            "work/sample.stderr",
            "work/sample.index",
            "work/nixpkgs-arkhe-before-test/flake.nix",
            "releases/sample.bundle",
        ]
        for rel in forbidden_samples:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_temp_git_repo(repo, {rel: "artifact-content\n"})
                self.assertEqual(crh.main(["--root", str(repo)]), 1)

    def test_respects_forbidden_artifact_allowlist_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "work/exempt.log": "allowed-content\n",
                    ".github/repo-hygiene-allowlist.txt": "forbidden-artifact:work/exempt.log\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)


if __name__ == "__main__":
    unittest.main()
