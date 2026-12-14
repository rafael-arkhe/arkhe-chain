"""Testes unitários para o validador fail-closed do registro arquitetural canônico."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = ROOT / "architecture-registry.toml"
SCRIPT_PATH = ROOT / "scripts/check_architecture_registry.py"
sys.path.insert(0, str(ROOT / "scripts"))

import check_architecture_registry  # noqa: E402


class CheckArchitectureRegistryTests(unittest.TestCase):
    def _create_minimal_arkhe_chain(self, root: Path) -> None:
        required_crates = [
            ("kernel/arkhe-core", "arkhe-core"),
            ("kernel/arkhe-kernel", "arkhe-kernel"),
            ("governance/arkhe-governance", "arkhe-governance"),
            ("verification/crates/arkhe-verify-core", "arkhe-verify-core"),
            ("evidence/arkhe-wormgraph", "arkhe-wormgraph"),
            ("orchestration/arkhe-runtime", "arkhe-runtime"),
            ("contracts/cosmwasm/xclock-heartbeat-supervisor", "xclock-heartbeat-supervisor"),
            ("kernel/arkhe-l10n", "arkhe-l10n"),
            ("probes/arkhe-observability", "arkhe-observability"),
        ]
        for rel, name in required_crates:
            crate_dir = root / rel
            crate_dir.mkdir(parents=True, exist_ok=True)
            (crate_dir / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
        (root / "formal").mkdir(parents=True, exist_ok=True)
        (root / "formal/constitutional_invariants.json").write_bytes(
            (ROOT / "formal/constitutional_invariants.json").read_bytes()
        )

    def test_broken_cargo_toml_syntax_returns_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            broken = root / "crates/broken"
            broken.mkdir(parents=True)
            (broken / "Cargo.toml").write_text(
                '[package]\nname = "broken"\nversion = [invalid\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--repo-root",
                    str(root),
                    "--repo",
                    "rafael-arkhe/arkhe-chain",
                    "--registry",
                    str(REGISTRY_PATH),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            self.assertIn("Erro de parsing TOML em crates/broken/Cargo.toml", proc.stderr)

    def test_duplicate_key_cargo_toml_returns_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            dup = root / "crates/dup-key"
            dup.mkdir(parents=True)
            (dup / "Cargo.toml").write_text(
                '[package]\nname = "dup-key"\nversion = "0.1.0"\n\n'
                '[dependencies]\nserde = "1.0"\nserde = "1.0"\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--repo-root",
                    str(root),
                    "--repo",
                    "rafael-arkhe/arkhe-chain",
                    "--registry",
                    str(REGISTRY_PATH),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            self.assertIn("Erro de parsing TOML em crates/dup-key/Cargo.toml", proc.stderr)

    def test_transversal_crates_blocked_outside_canonical_owner(self) -> None:
        cases = [
            ("arkhe-l10n", "rafael-arkhe/arkhe-solana", "crates/arkhe-l10n"),
            ("arkhe-crypto", "rafael-arkhe/arkhe-os", "crates/arkhe-crypto"),
            ("arkhe-verify", "rafael-arkhe/arkhe-os", "crates/arkhe-verify"),
            ("arkhe-mmr", "rafael-arkhe/quadratic-agi", "crates/arkhe-mmr"),
            ("arkhe-observability", "rafael-arkhe/arkhe-solana", "crates/arkhe-observability"),
        ]
        for crate_name, repo_name, rel_dir in cases:
            with self.subTest(crate=crate_name, repo=repo_name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    crate_dir = root / rel_dir
                    crate_dir.mkdir(parents=True, exist_ok=True)
                    (crate_dir / "Cargo.toml").write_text(
                        f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\n',
                        encoding="utf-8",
                    )
                    errors = check_architecture_registry.validate_repository(
                        root, repo_name, REGISTRY_PATH
                    )
                    self.assertTrue(
                        any(
                            f"Crate transversal protegido {crate_name!r} proibido em {repo_name}"
                            in err
                            for err in errors
                        ),
                        msg=errors,
                    )

    def test_is_canonical_git_submodule_parses_gitmodules_with_configparser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitmodules").write_text(
                '[submodule "os"]\n'
                "\tpath = os\n"
                "\turl = https://github.com/rafael-arkhe/arkhe-os.git\n",
                encoding="utf-8",
            )
            self.assertTrue(
                check_architecture_registry.is_canonical_git_submodule(
                    root, "os", "rafael-arkhe/arkhe-os"
                )
            )
            self.assertFalse(
                check_architecture_registry.is_canonical_git_submodule(
                    root, "os", "rafael-arkhe/other"
                )
            )

    def test_arkhe_core_stale_pin_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_dir = root / "crates/sample"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "sample"\nversion = "0.1.0"\n\n'
                '[dependencies]\n'
                'arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain.git", '
                'rev = "0000000000000000000000000000000000000000" }\n',
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-solana", REGISTRY_PATH
            )
            self.assertTrue(
                any("pino obsoleto ou divergente de arkhe-core" in err for err in errors),
                msg=errors,
            )

    def test_validate_min_rev_reachability_rejects_unmerged_side_branch_and_missing_commit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git_env = {
                "GIT_AUTHOR_NAME": "Arkhe Test",
                "GIT_AUTHOR_EMAIL": "test@arkhe.local",
                "GIT_COMMITTER_NAME": "Arkhe Test",
                "GIT_COMMITTER_EMAIL": "test@arkhe.local",
            }
            subprocess.run(["git", "init", "-b", "main", str(root)], check=True, capture_output=True)
            (root / "README.md").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-m", "base"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            base_rev = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
            ).strip()

            subprocess.run(
                ["git", "-C", str(root), "checkout", "-b", "side-bot-branch"],
                check=True,
                capture_output=True,
            )
            (root / "side.txt").write_text("unmerged\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-m", "side"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            side_rev = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(
                ["git", "-C", str(root), "checkout", "main"], check=True, capture_output=True
            )

            valid_registry = {
                "repositories": {
                    "quadratic-agi": {"repo": "rafael-arkhe/quadratic-agi", "min_rev": base_rev}
                },
                "reserved_crates": {
                    "arkhe-openclaw": {
                        "owner_repo": "rafael-arkhe/quadratic-agi",
                        "canonical_path": "arkhe-agi-p2p/crates/l4-governance/arkhe-openclaw",
                        "min_rev": base_rev,
                    }
                },
            }
            self.assertEqual(
                check_architecture_registry.validate_min_rev_reachability(
                    root, "rafael-arkhe/quadratic-agi", valid_registry
                ),
                [],
            )

            unmerged_registry = {
                "repositories": {
                    "quadratic-agi": {"repo": "rafael-arkhe/quadratic-agi", "min_rev": side_rev}
                },
                "reserved_crates": {
                    "arkhe-openclaw": {
                        "owner_repo": "rafael-arkhe/quadratic-agi",
                        "canonical_path": "arkhe-agi-p2p/crates/l4-governance/arkhe-openclaw",
                        "min_rev": "deadbeef" * 5,
                    }
                },
            }
            errors = check_architecture_registry.validate_min_rev_reachability(
                root, "rafael-arkhe/quadratic-agi", unmerged_registry
            )
            self.assertTrue(
                any("não é alcançável a partir de HEAD" in err for err in errors), msg=errors
            )
            self.assertTrue(
                any("inexistente ou inacessível" in err for err in errors), msg=errors
            )


if __name__ == "__main__":
    unittest.main()
