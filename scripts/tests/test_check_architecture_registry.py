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
            ("p2p/crates/l4-governance/arkhe-openclaw", "arkhe-openclaw"),
            ("p2p/crates/l4-governance/arkhe-ann-spec", "arkhe-ann-spec"),
            ("p2p/crates/l4-governance/arkhe-ann-py", "arkhe-ann-py"),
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
                            f"{crate_name!r}" in err
                            and repo_name in err
                            and "proprietário canônico:" in err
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
                "[dependencies]\n"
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

    def test_missing_canonical_path_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            # Remove o caminho canônico de arkhe-openclaw para verificar falha fechada.
            openclaw_manifest = root / "p2p/crates/l4-governance/arkhe-openclaw/Cargo.toml"
            openclaw_manifest.unlink()
            registry = check_architecture_registry.load_registry(REGISTRY_PATH)
            errors = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertTrue(
                any(
                    "Caminho canônico inexistente em [reserved_crates.arkhe-openclaw]" in err
                    for err in errors
                ),
                msg=errors,
            )

    def test_missing_reserved_crate_path_on_disk_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            # Remove p2p/crates/l4-governance/arkhe-openclaw/Cargo.toml
            (root / "p2p/crates/l4-governance/arkhe-openclaw/Cargo.toml").unlink()
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "Caminho canônico ausente em disco para crate reservado 'arkhe-openclaw'" in err
                    for err in errors
                ),
                msg=errors,
            )

    def test_unreachable_min_rev_on_main_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            subprocess.run(
                ["git", "init", "-b", "main", str(root)], check=True, capture_output=True
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "test@arkhe.local"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.name", "Arkhe Test"],
                check=True,
                capture_output=True,
            )
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-m", "initial"],
                check=True,
                capture_output=True,
            )
            head_sha = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
            ).strip()

            fake_registry = {
                "repositories": {
                    "arkhe-chain": {
                        "repo": "rafael-arkhe/arkhe-chain",
                        "min_rev": head_sha,
                        "p2p_workspace": "p2p",
                    }
                },
                "reserved_crates": {
                    "arkhe-openclaw": {
                        "owner_repo": "rafael-arkhe/arkhe-chain",
                        "canonical_path": "p2p/crates/l4-governance/arkhe-openclaw",
                        "min_rev": "4569d70d00000000000000000000000000000000",
                    }
                },
            }
            errors = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                root, "rafael-arkhe/arkhe-chain", fake_registry
            )
            self.assertTrue(
                any(
                    "Revisão mínima inacessível na branch" in err
                    and "reserved_crates.arkhe-openclaw" in err
                    for err in errors
                ),
                msg=errors,
            )

    def test_reserved_crate_min_rev_off_main_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_dir = root / "p2p/crates/l4-governance/arkhe-openclaw"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-openclaw"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            git_env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(
                ["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True
            )
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-m", "main commit"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            main_rev = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "main"], text=True
            ).strip()

            # Create an unmerged commit on a side branch
            subprocess.run(
                ["git", "-C", str(root), "checkout", "-b", "unmerged-side"],
                check=True,
                capture_output=True,
            )
            (root / "side.txt").write_text("unmerged\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "side.txt"], check=True, capture_output=True
            )
            subprocess.run(
                ["git", "-C", str(root), "commit", "-m", "side commit"],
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

            off_main_reserved = {
                "arkhe-openclaw": {
                    "owner_repo": "rafael-arkhe/arkhe-chain",
                    "canonical_path": "p2p/crates/l4-governance/arkhe-openclaw",
                    "min_rev": side_rev,
                }
            }
            errors = check_architecture_registry.validate_reserved_crates_on_disk_and_main(
                root, "rafael-arkhe/arkhe-chain", off_main_reserved
            )
            self.assertTrue(
                any("não é alcançável a partir de main" in err for err in errors),
                msg=errors,
            )

            on_main_reserved = {
                "arkhe-openclaw": {
                    "owner_repo": "rafael-arkhe/arkhe-chain",
                    "canonical_path": "p2p/crates/l4-governance/arkhe-openclaw",
                    "min_rev": main_rev,
                }
            }
            self.assertEqual(
                check_architecture_registry.validate_reserved_crates_on_disk_and_main(
                    root, "rafael-arkhe/arkhe-chain", on_main_reserved
                ),
                [],
            )

    def test_direct_fips204_dep_outside_arkhe_pqc_core_fails(self) -> None:
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        for forbidden_crate in ("fips204", "fips203", "fips205"):
            with self.subTest(crate=forbidden_crate):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    crate_dir = root / "crates/sample-consumer"
                    crate_dir.mkdir(parents=True)
                    (crate_dir / "Cargo.toml").write_text(
                        '[package]\nname = "sample-consumer"\nversion = "0.1.0"\n\n'
                        f'[dependencies]\n{forbidden_crate} = "=0.4.6"\n',
                        encoding="utf-8",
                    )
                    parsed, parse_errors = check_architecture_registry.scan_cargo_manifests_strict(
                        root
                    )
                    self.assertEqual(parse_errors, [])
                    errors = check_architecture_registry.validate_pqc_consolidation(
                        "rafael-arkhe/arkhe-chain",
                        registry,
                        parsed_manifests=parsed,
                    )
                    self.assertTrue(
                        any(forbidden_crate in err for err in errors),
                        msg=f"Esperado erro fail-closed para {forbidden_crate}, obtido: {errors}",
                    )

        # arkhe-pqc-core em rafael-arkhe/arkhe tem permissão exclusiva.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pqc_dir = root / "safe-core-monorepo/crates/arkhe-pqc-core"
            pqc_dir.mkdir(parents=True)
            (pqc_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-pqc-core"\nversion = "0.1.0"\n\n'
                '[dependencies]\nfips204 = "=0.4.6"\nfips203 = "0.4"\nfips205 = "0.4"\n',
                encoding="utf-8",
            )
            parsed, parse_errors = check_architecture_registry.scan_cargo_manifests_strict(root)
            self.assertEqual(parse_errors, [])
            errors = check_architecture_registry.validate_pqc_consolidation(
                "rafael-arkhe/arkhe",
                registry,
                parsed_manifests=parsed,
            )
            self.assertEqual(errors, [])

    def test_stale_pqc_pin_and_www_github_patch_fail_closed(self) -> None:
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n\n'
                '[workspace.dependencies]\n'
                'arkhe-verify-primitives = { git = "https://github.com/rafael-arkhe/arkhe", '
                'rev = "934f8e423171fa5f884268a0bfdeed3be430bcae" }\n\n'
                '[patch."https://github.com/rafael-arkhe/arkhe"]\n'
                'arkhe-pqc-core = { git = "https://www.github.com/rafael-arkhe/arkhe", '
                'rev = "37a2638c314a9b3fd75c7a930ce3b08aca9f1803" }\n',
                encoding="utf-8",
            )
            parsed, parse_errors = check_architecture_registry.scan_cargo_manifests_strict(root)
            self.assertEqual(parse_errors, [])
            errors = check_architecture_registry.validate_pqc_consolidation(
                "rafael-arkhe/quadratic-agi",
                registry,
                parsed_manifests=parsed,
            )
            self.assertTrue(any("Pino git atrasado" in err for err in errors), msg=errors)
            self.assertTrue(any("www.github.com" in err for err in errors), msg=errors)


if __name__ == "__main__":
    unittest.main()
