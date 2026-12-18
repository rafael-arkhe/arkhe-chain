"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

import contextlib
import io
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

    def test_rejects_orphaned_root_rust_files(self) -> None:
        virtual_manifest = '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-chain"]\n'
        orphaned_samples = [
            "src/lib.rs",
            "src/nested/helper.rs",
            "tests/foo.rs",
            "tests/common/mod.rs",
        ]
        for rel in orphaned_samples:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_temp_git_repo(
                    repo,
                    {
                        "Cargo.toml": virtual_manifest,
                        rel: "pub fn orphaned() {}\n",
                    },
                )
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = crh.main(["--root", str(repo)])
                self.assertEqual(rc, 1)
                self.assertIn("kernel/arkhe-chain/", stdout.getvalue())

    def test_allows_non_rust_root_tests_in_virtual_workspace(self) -> None:
        virtual_manifest = '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-chain"]\n'
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "Cargo.toml": virtual_manifest,
                    "tests/test_delegated_audit.py": "assert True\n",
                    "tests/golden_vectors.json": '{"ok": true}\n',
                    "tests/negative_cases.md": "# Negative cases\n",
                    "kernel/arkhe-chain/src/main.rs": "fn main() {}\n",
                    "kernel/arkhe-chain/tests/smoke.rs": "#[test] fn ok() {}\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_allows_root_rust_files_when_cargo_toml_has_package(self) -> None:
        package_manifest = (
            '[workspace]\nresolver = "2"\nmembers = []\n\n'
            '[package]\nname = "root-crate"\nversion = "0.1.0"\nedition = "2021"\n'
        )
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "Cargo.toml": package_manifest,
                    "src/lib.rs": "pub fn active() {}\n",
                    "tests/integration.rs": "#[test] fn ok() {}\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)


if __name__ == "__main__":
    unittest.main()
