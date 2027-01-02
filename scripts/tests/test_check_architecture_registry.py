"""Testes unitários para o validador fail-closed do registro arquitetural canônico."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import tomllib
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

    def test_resolves_custom_default_branch_for_min_rev(self) -> None:
        custom_branch = "init-arkhe-repo-structure-12616459070799208584"
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream"
            upstream.mkdir()
            crate_dir = upstream / "crates/arkhe-solana-billing"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(upstream), "init", "-b", custom_branch],
                check=True,
                capture_output=True,
            )
            (upstream / "README.md").write_text("# arkhe-solana\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(upstream), "add", "."],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(upstream), "commit", "-m", "initial"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            base_sha = subprocess.check_output(
                ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
            ).strip()

            # 1. Resolução via [repositories.<name>].default_branch sem branch `main` e sem origin/HEAD.
            ci_checkout = tmp_path / "ci-checkout"
            ci_checkout.mkdir()
            subprocess.run(
                ["git", "-C", str(ci_checkout), "init"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(ci_checkout), "remote", "add", "origin", str(upstream)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(ci_checkout), "fetch", "origin", custom_branch],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(ci_checkout), "checkout", "--detach", base_sha],
                check=True,
                capture_output=True,
            )

            registry_with_default_branch = {
                "repositories": {
                    "arkhe-solana": {
                        "repo": "rafael-arkhe/arkhe-solana",
                        "default_branch": custom_branch,
                        "min_rev": base_sha,
                    }
                },
                "domain_crates": {
                    "arkhe-solana-billing": {
                        "owner_repo": "rafael-arkhe/arkhe-solana",
                        "canonical_path": "crates/arkhe-solana-billing",
                        "min_rev": base_sha,
                    }
                },
            }
            errors = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                ci_checkout, "rafael-arkhe/arkhe-solana", registry_with_default_branch
            )
            self.assertEqual(errors, [], msg=errors)

            # 2. Resolução via refs/remotes/origin/HEAD quando default_branch não é informado.
            cloned = tmp_path / "cloned"
            subprocess.run(
                ["git", "clone", str(upstream), str(cloned)],
                check=True,
                capture_output=True,
            )
            registry_without_default_branch = {
                "repositories": {
                    "arkhe-solana": {
                        "repo": "rafael-arkhe/arkhe-solana",
                        "min_rev": base_sha,
                    }
                }
            }
            errors_origin_head = (
                check_architecture_registry.validate_canonical_paths_and_main_reachability(
                    cloned, "rafael-arkhe/arkhe-solana", registry_without_default_branch
                )
            )
            self.assertEqual(errors_origin_head, [], msg=errors_origin_head)

            # 3. Revisão inalcançável continua falhando fechado.
            registry_bad_rev = {
                "repositories": {
                    "arkhe-solana": {
                        "repo": "rafael-arkhe/arkhe-solana",
                        "default_branch": custom_branch,
                        "min_rev": "deadbeef00000000000000000000000000000000",
                    }
                }
            }
            bad_errors = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                ci_checkout, "rafael-arkhe/arkhe-solana", registry_bad_rev
            )
            self.assertTrue(
                any("Revisão mínima inacessível na branch" in err for err in bad_errors),
                msg=bad_errors,
            )

            # 4. Repositório sem nenhuma referência resolvível (sem commits/HEAD) falha fechado.
            empty_repo = tmp_path / "empty-repo"
            empty_repo.mkdir()
            subprocess.run(
                ["git", "-C", str(empty_repo), "init", "-b", custom_branch],
                check=True,
                capture_output=True,
            )
            empty_errors = (
                check_architecture_registry.validate_canonical_paths_and_main_reachability(
                    empty_repo, "rafael-arkhe/arkhe-solana", registry_without_default_branch
                )
            )
            self.assertTrue(
                any("Não foi possível resolver a branch principal" in err for err in empty_errors),
                msg=empty_errors,
            )

    def test_resolves_head_fallback_in_single_ref_ci_checkout(self) -> None:
        custom_branch = "init-arkhe-repo-structure-12616459070799208584"
        feature_branch = "stitch/ci-feature-branch"
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream"
            upstream.mkdir()
            subprocess.run(
                ["git", "-C", str(upstream), "init", "-b", custom_branch],
                check=True,
                capture_output=True,
            )
            (upstream / "README.md").write_text("# arkhe-solana\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(upstream), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(upstream), "commit", "-m", "base"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            base_sha = subprocess.check_output(
                ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
            ).strip()

            subprocess.run(
                ["git", "-C", str(upstream), "checkout", "-b", feature_branch],
                check=True,
                capture_output=True,
            )
            (upstream / "feature.txt").write_text("change\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(upstream), "add", "feature.txt"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(upstream), "commit", "-m", "feature"],
                check=True,
                capture_output=True,
                env=git_env,
            )

            # Simula actions/checkout com fetch-depth: 0 em push para branch de feature:
            # apenas a ref da branch de feature é buscada (sem default_branch, main ou origin/HEAD).
            ci_checkout = tmp_path / "ci-single-ref"
            ci_checkout.mkdir()
            subprocess.run(
                ["git", "-C", str(ci_checkout), "init"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(ci_checkout), "remote", "add", "origin", str(upstream)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(ci_checkout),
                    "fetch",
                    "--no-tags",
                    "origin",
                    f"+refs/heads/{feature_branch}:refs/remotes/origin/{feature_branch}",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(ci_checkout),
                    "checkout",
                    "-B",
                    feature_branch,
                    f"refs/remotes/origin/{feature_branch}",
                ],
                check=True,
                capture_output=True,
            )

            registry_ok = {
                "repositories": {
                    "arkhe-solana": {
                        "repo": "rafael-arkhe/arkhe-solana",
                        "default_branch": custom_branch,
                        "min_rev": base_sha,
                    }
                }
            }
            errors_ok = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                ci_checkout, "rafael-arkhe/arkhe-solana", registry_ok
            )
            self.assertEqual(errors_ok, [], msg=errors_ok)

            registry_bad = {
                "repositories": {
                    "arkhe-solana": {
                        "repo": "rafael-arkhe/arkhe-solana",
                        "default_branch": custom_branch,
                        "min_rev": "deadbeef00000000000000000000000000000000",
                    }
                }
            }
            errors_bad = check_architecture_registry.validate_canonical_paths_and_main_reachability(
                ci_checkout, "rafael-arkhe/arkhe-solana", registry_bad
            )
            self.assertTrue(
                any("Revisão mínima inacessível na branch 'HEAD'" in err for err in errors_bad),
                msg=errors_bad,
            )

    def _write_synthetic_ecosystem(self, eco_dir: Path) -> Path:
        chain_dir = eco_dir / "arkhe-chain"
        arkhe_dir = eco_dir / "arkhe"
        (chain_dir / "kernel/arkhe-core").mkdir(parents=True)
        (chain_dir / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-core"]\n',
            encoding="utf-8",
        )
        (chain_dir / ".github/workflows").mkdir(parents=True)
        (chain_dir / ".github/workflows/ci.yml").write_text("name: CI\n", encoding="utf-8")
        (chain_dir / "kernel/arkhe-core/Cargo.toml").write_text(
            '[package]\nname = "arkhe-core"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        (chain_dir / "formal").mkdir(parents=True)
        manifest_bytes = (ROOT / "formal/constitutional_invariants.json").read_bytes()
        (chain_dir / "formal/constitutional_invariants.json").write_bytes(manifest_bytes)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        (chain_dir / "contracts/agievm").mkdir(parents=True)
        (chain_dir / "contracts/agievm/foundry.toml").write_text(
            '[profile.default]\nsolc_version = "0.8.28"\nevm_version = "cancun"\n',
            encoding="utf-8",
        )

        (arkhe_dir / "safe-core-monorepo/crates/arkhe-mmr").mkdir(parents=True)
        (arkhe_dir / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["safe-core-monorepo/crates/arkhe-mmr"]\n',
            encoding="utf-8",
        )
        (arkhe_dir / ".github/workflows").mkdir(parents=True)
        (arkhe_dir / ".github/workflows/ci.yml").write_text("name: CI\n", encoding="utf-8")
        (arkhe_dir / "safe-core-monorepo/crates/arkhe-mmr/Cargo.toml").write_text(
            '[package]\nname = "arkhe-mmr"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        registry_path = eco_dir / "synthetic-registry.toml"
        registry_path.write_text(
            '[registry]\nschema_version = 1\ncanonical_source = "rafael-arkhe/arkhe-chain"\n'
            'canonical_registry_path = "architecture-registry.toml"\n\n'
            "[constitutional_manifest]\n"
            'version = "1.0.0"\n'
            'canonical_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "formal/constitutional_invariants.json"\n'
            f'sha256 = "{manifest_sha}"\n'
            'min_arkhe_core_rev = "5ff0c474e7779d080bedf7e093ce04654840a993"\n\n'
            "[toolchain.solidity]\n"
            'foundry_version = "v1.10.1"\n'
            'foundry_sha256 = "577ba5548f74748c7e75bd324a98084b8812b1a34001b5c9527c832975ad06bc"\n'
            'solc_version = "0.8.28"\n'
            'evm_version = "cancun"\n\n'
            "[repositories.arkhe-chain]\n"
            'repo = "rafael-arkhe/arkhe-chain"\n\n'
            "[repositories.arkhe]\n"
            'repo = "rafael-arkhe/arkhe"\n\n'
            '[workspaces."rafael-arkhe/arkhe-chain"]\n'
            'root = "."\n'
            'ci_workflows = [".github/workflows/ci.yml"]\n'
            "exceptions = []\n\n"
            '[workspaces."rafael-arkhe/arkhe"]\n'
            'root = "."\n'
            'ci_workflows = [".github/workflows/ci.yml"]\n'
            "exceptions = []\n\n"
            "[reserved_crates.arkhe-core]\n"
            'owner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "kernel/arkhe-core"\n'
            'min_rev = "2e91f4a40e07c8da1ab157f695b07cecd112985b"\n\n'
            "[reserved_crates.arkhe-mmr]\n"
            'owner_repo = "rafael-arkhe/arkhe"\n'
            'canonical_path = "safe-core-monorepo/crates/arkhe-mmr"\n'
            'min_rev = "3090d53c4f9c933157dfc74c30857766bb8e7a90"\n\n'
            "[reserved_solidity_subtrees.agievm]\n"
            'owner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "contracts/agievm"\n\n'
            "[reserved_solidity_contracts.ActionGate]\n"
            'owner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_subtree = "contracts/agievm"\n'
            'canonical_path = "contracts/agievm/src/ActionGate.sol"\n\n'
            "[tcb_graph]\n"
            "schema_version = 1\n\n"
            "[tcb_graph.workspaces.arkhe-chain-root]\n"
            'repo = "rafael-arkhe/arkhe-chain"\n'
            'manifest_path = "Cargo.toml"\n'
            'role = "canonical-workspace"\n'
            'license_boundary = "Apache-2.0 OR MIT"\n'
            "isolated = false\n"
            'ci_workflows = [".github/workflows/ci.yml"]\n\n'
            "[tcb_graph.workspaces.arkhe-root]\n"
            'repo = "rafael-arkhe/arkhe"\n'
            'manifest_path = "Cargo.toml"\n'
            'role = "canonical-workspace"\n'
            'license_boundary = "MIT OR Apache-2.0"\n'
            "isolated = false\n"
            'ci_workflows = [".github/workflows/ci.yml"]\n\n'
            "[tcb_graph.verifiers.arkhe-core-verifier]\n"
            'repo = "rafael-arkhe/arkhe-chain"\n'
            'workspace = "arkhe-chain-root"\n'
            'crate = "arkhe-core"\n'
            'canonical_path = "kernel/arkhe-core"\n'
            'trust_tier = "core-tcb"\n\n'
            "[tcb_graph.verifiers.arkhe-mmr-verifier]\n"
            'repo = "rafael-arkhe/arkhe"\n'
            'workspace = "arkhe-root"\n'
            'crate = "arkhe-mmr"\n'
            'canonical_path = "safe-core-monorepo/crates/arkhe-mmr"\n'
            'trust_tier = "core-tcb"\n',
            encoding="utf-8",
        )
        return registry_path

    def test_ecosystem_dir_runs_cross_repo_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eco_dir = Path(tmp)
            registry_path = self._write_synthetic_ecosystem(eco_dir)

            # 1. Execução completa com --ecosystem-dir sem crash de AttributeError.
            proc_full = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--ecosystem-dir",
                    str(eco_dir),
                    "--registry",
                    str(registry_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_full.returncode, 0, msg=proc_full.stdout + proc_full.stderr)
            self.assertIn("ecossistema Arkhe (2 repositórios)", proc_full.stdout)

            # 2. Execução filtrada com --ecosystem-repos válido.
            proc_filtered = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--ecosystem-dir",
                    str(eco_dir),
                    "--ecosystem-repos",
                    "arkhe-chain",
                    "--registry",
                    str(registry_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_filtered.returncode, 0, msg=proc_filtered.stdout + proc_filtered.stderr
            )
            self.assertIn("ecossistema Arkhe (1 repositórios)", proc_filtered.stdout)

            # 3. Colisão cruzada entre repositórios é detectada em --ecosystem-dir.
            dup_dir = eco_dir / "arkhe/crates/arkhe-core"
            dup_dir.mkdir(parents=True)
            (dup_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            proc_collision = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--ecosystem-dir",
                    str(eco_dir),
                    "--registry",
                    str(registry_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_collision.returncode, 1, msg=proc_collision.stdout + proc_collision.stderr
            )
            self.assertIn("arkhe-core", proc_collision.stderr)

    def test_ecosystem_repos_rejects_unknown_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eco_dir = Path(tmp)
            registry_path = self._write_synthetic_ecosystem(eco_dir)

            proc_unknown = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--ecosystem-dir",
                    str(eco_dir),
                    "--ecosystem-repos",
                    "arkhe-chain,repo-inexistente",
                    "--registry",
                    str(registry_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_unknown.returncode, 1, msg=proc_unknown.stdout + proc_unknown.stderr
            )
            self.assertIn("Repositórios desconhecidos em --ecosystem-repos", proc_unknown.stderr)
            self.assertIn("repo-inexistente", proc_unknown.stderr)

            proc_empty = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--ecosystem-dir",
                    str(eco_dir),
                    "--ecosystem-repos",
                    " , ",
                    "--registry",
                    str(registry_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_empty.returncode, 1, msg=proc_empty.stdout + proc_empty.stderr)
            self.assertIn("--ecosystem-repos não pode ser vazio", proc_empty.stderr)

    def test_wave2_sunset_dates_schema_and_dead_entries_removed(self) -> None:
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        # As entradas consolidadas não devem mais existir em deprecated_duplicates.
        self.assertNotIn("arkhe-os-governance", registry.get("domain_crates", {}))
        deprecated = registry.get("deprecated_duplicates", {})
        self.assertNotIn("arkhe-mmr", deprecated)
        self.assertNotIn("arkhe-pea", deprecated)
        self.assertNotIn("arkhe-observability", deprecated)
        self.assertNotIn("arkhe-boot", deprecated)
        self.assertNotIn("arkhe-memory", deprecated)
        self.assertNotIn("arkhe-network", deprecated)
        self.assertNotIn("arkhe-storage", deprecated)
        self.assertNotIn("arkhe-evidence-client", deprecated)
        self.assertNotIn("arkhe-evidence-service", deprecated)
        self.assertNotIn("arkhe-l10n", deprecated)
        self.assertIn("arkhe-observability", registry.get("reserved_crates", {}))
        self.assertIn("arkhe-l10n", registry.get("reserved_crates", {}))

        # Todos os crates remanescentes da Onda 2 + arkhe-tee devem declarar sunset_date e consolidation_status.
        wave2_crates = [
            "arkhe-tee",
        ]
        for crate_name in wave2_crates:
            entry = deprecated.get(crate_name)
            self.assertIsNotNone(entry, msg=f"Crate {crate_name} ausente em deprecated_duplicates")
            self.assertRegex(entry.get("sunset_date", ""), r"^\d{4}-\d{2}-\d{2}$")
            self.assertTrue(entry.get("consolidation_status"))

        # Schema deve rejeitar sunset_date inválida em modo fail-closed.
        with tempfile.TemporaryDirectory() as tmp:
            bad_reg = Path(tmp) / "bad-registry.toml"
            bad_reg.write_text(
                REGISTRY_PATH.read_text(encoding="utf-8").replace(
                    'sunset_date = "2027-02-28"', 'sunset_date = "2027-02-30"', 1
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                check_architecture_registry.load_registry(bad_reg)
            self.assertIn("sunset_date", str(ctx.exception))

    def test_wave2_arkhe_l10n_duplicates_eliminated(self) -> None:
        """Garante que arkhe-l10n foi consolidado na fonte canônica e rejeita novas cópias locais fail-closed."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        # 1. Entrada transitória removida e crate reservado exclusivamente para rafael-arkhe/arkhe-chain:kernel/arkhe-l10n.
        self.assertNotIn("arkhe-l10n", registry.get("deprecated_duplicates", {}))
        reserved_entry = registry.get("reserved_crates", {}).get("arkhe-l10n")
        self.assertIsNotNone(reserved_entry, msg="[reserved_crates.arkhe-l10n] ausente no registro")
        assert reserved_entry is not None
        self.assertEqual(reserved_entry.get("owner_repo"), "rafael-arkhe/arkhe-chain")
        self.assertEqual(reserved_entry.get("canonical_path"), "kernel/arkhe-l10n")

        # 2. Qualquer cópia local de arkhe-l10n nos repositórios satélites (inclusive os caminhos legados) falha fechado.
        forbidden_copies = [
            ("rafael-arkhe/arkhe-os", "crates/arkhe-l10n"),
            ("rafael-arkhe/quadratic-agi", "arkhe/crates/arkhe-l10n"),
            ("rafael-arkhe/arkhe-solana", "crates/arkhe-l10n"),
            ("rafael-arkhe/arkhe", "crates/arkhe-l10n"),
        ]
        for repo_name, rel_dir in forbidden_copies:
            with self.subTest(repo=repo_name, path=rel_dir):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    dup_dir = root / rel_dir
                    dup_dir.mkdir(parents=True, exist_ok=True)
                    (dup_dir / "Cargo.toml").write_text(
                        '[package]\nname = "arkhe-l10n"\nversion = "0.1.0"\n',
                        encoding="utf-8",
                    )
                    errors = check_architecture_registry.validate_repository(
                        root, repo_name, REGISTRY_PATH
                    )
                    self.assertTrue(
                        any(
                            "arkhe-l10n" in err
                            and repo_name in err
                            and "rafael-arkhe/arkhe-chain:kernel/arkhe-l10n" in err
                            for err in errors
                        ),
                        msg=errors,
                    )

        # 3. Cópia fora do caminho canônico em arkhe-chain também falha fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            rogue = root / "crates/arkhe-l10n"
            rogue.mkdir(parents=True, exist_ok=True)
            (rogue / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-l10n"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
            )
            self.assertTrue(
                any("arkhe-l10n" in err and "fora do caminho canônico" in err for err in errors),
                msg=errors,
            )

    def test_f1_f6_empirical_eval_modules_registered_canonically(self) -> None:
        expected_modules = [
            "experiment_contract.py",
            "agi_eval_protocol.py",
            "cognitive_candidate_pipeline.py",
            "isoflop_scaling_fitter.py",
            "independent_assurance.py",
            "pretraining_arch_contract.py",
        ]
        canonical_dir = "cognition/arkhe-runtime/arkhe_runtime"

        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        reserved_modules = registry.get("reserved_python_modules", {})
        entry = reserved_modules.get("empirical_eval_f1_f6")
        self.assertIsNotNone(
            entry,
            msg="Seção [reserved_python_modules.empirical_eval_f1_f6] ausente em architecture-registry.toml",
        )
        assert entry is not None
        self.assertEqual(entry.get("owner_repo"), "rafael-arkhe/arkhe-chain")
        self.assertEqual(entry.get("canonical_path"), canonical_dir)
        self.assertEqual(entry.get("kind"), "python")
        self.assertEqual(entry.get("modules"), expected_modules)

        # Todos os 6 módulos F1–F6 devem existir no caminho canônico em arkhe-chain.
        for mod_file in expected_modules:
            self.assertTrue(
                (ROOT / canonical_dir / mod_file).is_file(),
                msg=f"Módulo canônico ausente em disco: {canonical_dir}/{mod_file}",
            )

        # 1. Proprietário canônico aceita os 6 módulos no caminho canônico.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            target_dir = root / canonical_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            for mod_file in expected_modules:
                (target_dir / mod_file).write_text("# canonical\n", encoding="utf-8")
            errors = check_architecture_registry.validate_reserved_python_modules(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(errors, [], msg=errors)

        # 2. Cópia duplicada fora do caminho canônico dentro de arkhe-chain deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            rogue_copy = root / "python/mirrors/experiment_contract.py"
            rogue_copy.parent.mkdir(parents=True, exist_ok=True)
            rogue_copy.write_text("# duplicate\n", encoding="utf-8")
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "experiment_contract.py" in err
                    and "fora do caminho canônico" in err
                    and f"{canonical_dir}/experiment_contract.py" in err
                    for err in errors
                ),
                msg=errors,
            )

        # 3. Cópias duplicadas nos 4 repositórios satélites devem ser bloqueadas fail-closed.
        satellite_repos = (
            "rafael-arkhe/arkhe",
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
        )
        for foreign_repo in satellite_repos:
            for mod_file in expected_modules:
                with self.subTest(repo=foreign_repo, module=mod_file):
                    with tempfile.TemporaryDirectory() as tmp:
                        root = Path(tmp)
                        mirror = root / "src/empirical_eval" / mod_file
                        mirror.parent.mkdir(parents=True, exist_ok=True)
                        mirror.write_text("# forbidden mirror\n", encoding="utf-8")
                        errors = check_architecture_registry.validate_repository(
                            root, foreign_repo, REGISTRY_PATH
                        )
                        self.assertTrue(
                            any(
                                mod_file in err
                                and foreign_repo in err
                                and f"rafael-arkhe/arkhe-chain:{canonical_dir}/{mod_file}" in err
                                for err in errors
                            ),
                            msg=errors,
                        )

            # Também bloquear pacote espelho <stem>/__init__.py em repositório satélite.
            with self.subTest(repo=foreign_repo, package="isoflop_scaling_fitter"):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    mirror_pkg = root / "packages/isoflop_scaling_fitter"
                    mirror_pkg.mkdir(parents=True, exist_ok=True)
                    (mirror_pkg / "__init__.py").write_text("# forbidden pkg\n", encoding="utf-8")
                    errors = check_architecture_registry.validate_repository(
                        root, foreign_repo, REGISTRY_PATH
                    )
                    self.assertTrue(
                        any(
                            "isoflop_scaling_fitter" in err
                            and foreign_repo in err
                            and "rafael-arkhe/arkhe-chain" in err
                            for err in errors
                        ),
                        msg=errors,
                    )

        # 4. Checkout git real de arkhe-chain sem um dos módulos F1–F6 deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            target_dir = root / canonical_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            for mod_file in expected_modules[:-1]:
                (target_dir / mod_file).write_text("# present\n", encoding="utf-8")
            errors = check_architecture_registry.validate_reserved_python_modules(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertTrue(
                any("pretraining_arch_contract.py" in err and "ausente" in err for err in errors),
                msg=errors,
            )

    def test_tcb_graph_validates_all_workspaces_and_provers_across_ecosystem(self) -> None:
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        # 1. Zero exceções mortas de workspace de rafael-arkhe/arkhe e entrada morta removida.
        arkhe_exceptions = registry["workspaces"]["rafael-arkhe/arkhe"].get("exceptions", [])
        self.assertEqual(arkhe_exceptions, [], msg=arkhe_exceptions)
        self.assertNotIn("arkhe-evidence-service", registry.get("deprecated_duplicates", {}))

        # 2. prover/Cargo.toml registrado como workspace isolado LGPL-3.0-only coberto por CI e nó TCB.
        chain_exceptions = {
            exc["path"]: exc
            for exc in registry["workspaces"]["rafael-arkhe/arkhe-chain"]["exceptions"]
        }
        self.assertIn("prover", chain_exceptions)
        self.assertEqual(chain_exceptions["prover"].get("license_boundary"), "LGPL-3.0-only")

        tcb = registry["tcb_graph"]
        prover_ws = tcb["workspaces"]["arkhe-chain-prover"]
        self.assertEqual(prover_ws["manifest_path"], "prover/Cargo.toml")
        self.assertTrue(prover_ws["isolated"])
        self.assertEqual(prover_ws["license_boundary"], "LGPL-3.0-only")
        self.assertTrue(prover_ws["ci_workflows"])

        expected_repos = {
            "rafael-arkhe/arkhe-chain",
            "rafael-arkhe/arkhe",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/rbb-arkhe",
        }
        self.assertEqual(
            {entry["repo"] for entry in tcb["workspaces"].values()},
            expected_repos,
        )
        self.assertEqual(
            {entry["repo"] for entry in tcb["verifiers"].values()},
            expected_repos,
        )
        self.assertIn("arkhe-spdx-prover", tcb["provers"])
        self.assertIn("arkhe-zkvm-prover", tcb["provers"])

        # 3. Validação real do grafo TCB em rafael-arkhe/arkhe-chain passa sem erros.
        real_chain_errors = check_architecture_registry.validate_tcb_graph(
            ROOT, "rafael-arkhe/arkhe-chain", registry
        )
        self.assertEqual(real_chain_errors, [], msg=real_chain_errors)

        # 4. Cenários fail-closed (falham se a validação do grafo TCB for removida).
        with tempfile.TemporaryDirectory() as tmp:
            eco_dir = Path(tmp)
            registry_path = self._write_synthetic_ecosystem(eco_dir)
            chain_dir = eco_dir / "arkhe-chain"

            # 4a. Workspace Cargo extra não registrado no grafo TCB deve falhar fechado.
            extra_ws = chain_dir / "rogue-prover"
            extra_ws.mkdir(parents=True)
            (extra_ws / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = []\n',
                encoding="utf-8",
            )
            synth_reg = check_architecture_registry.load_registry(registry_path)
            rogue_errors = check_architecture_registry.validate_tcb_graph(
                chain_dir, "rafael-arkhe/arkhe-chain", synth_reg
            )
            self.assertTrue(
                any(
                    "rogue-prover/Cargo.toml" in err and "grafo TCB" in err for err in rogue_errors
                ),
                msg=rogue_errors,
            )

            # 4b. Prover isolado vazando para o workspace raiz deve falhar fechado.
            (extra_ws / "Cargo.toml").unlink()
            (chain_dir / "prover").mkdir(parents=True)
            (chain_dir / "prover/Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["../crates/demo-prover"]\n',
                encoding="utf-8",
            )
            (chain_dir / "crates/demo-prover").mkdir(parents=True)
            (chain_dir / "crates/demo-prover/Cargo.toml").write_text(
                '[package]\nname = "demo-prover"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (chain_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-core", "crates/demo-prover"]\n',
                encoding="utf-8",
            )
            (chain_dir / ".github/workflows/ci.yml").write_text(
                "name: CI\nrun: cargo test --manifest-path prover/Cargo.toml -p demo-prover\n",
                encoding="utf-8",
            )
            reg_with_prover_text = (
                registry_path.read_text(encoding="utf-8").replace(
                    '[workspaces."rafael-arkhe/arkhe-chain"]\n'
                    'root = "."\n'
                    'ci_workflows = [".github/workflows/ci.yml"]\n'
                    "exceptions = []\n",
                    '[workspaces."rafael-arkhe/arkhe-chain"]\n'
                    'root = "."\n'
                    'ci_workflows = [".github/workflows/ci.yml"]\n\n'
                    '[[workspaces."rafael-arkhe/arkhe-chain".exceptions]]\n'
                    'path = "prover"\n'
                    'reason = "Prover LGPL-3.0-only isolado"\n'
                    'ci_workflow = ".github/workflows/ci.yml"\n',
                    1,
                )
                + "\n[tcb_graph.workspaces.arkhe-chain-prover]\n"
                + 'repo = "rafael-arkhe/arkhe-chain"\n'
                + 'manifest_path = "prover/Cargo.toml"\n'
                + 'role = "isolated-prover-workspace"\n'
                + 'license_boundary = "LGPL-3.0-only"\n'
                + "isolated = true\n"
                + 'ci_workflows = [".github/workflows/ci.yml"]\n'
                + "\n[tcb_graph.provers.demo-prover]\n"
                + 'repo = "rafael-arkhe/arkhe-chain"\n'
                + 'workspace = "arkhe-chain-prover"\n'
                + 'crate = "demo-prover"\n'
                + 'canonical_path = "crates/demo-prover"\n'
                + 'license_boundary = "LGPL-3.0-only"\n'
                + 'ci_workflow = ".github/workflows/ci.yml"\n'
                + 'verifiers = ["arkhe-core-verifier"]\n'
            )
            prover_reg_path = eco_dir / "prover-registry.toml"
            prover_reg_path.write_text(reg_with_prover_text, encoding="utf-8")
            prover_reg = check_architecture_registry.load_registry(prover_reg_path)
            leak_errors = check_architecture_registry.validate_tcb_graph(
                chain_dir, "rafael-arkhe/arkhe-chain", prover_reg
            )
            self.assertTrue(
                any("não pode pertencer ao workspace raiz" in err for err in leak_errors),
                msg=leak_errors,
            )

            # Ao isolar corretamente o prover em [workspace].exclude, o grafo TCB passa.
            (chain_dir / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-core"]\n'
                'exclude = ["crates/demo-prover"]\n',
                encoding="utf-8",
            )
            clean_errors = check_architecture_registry.validate_tcb_graph(
                chain_dir, "rafael-arkhe/arkhe-chain", prover_reg
            )
            self.assertEqual(clean_errors, [], msg=clean_errors)

            # 4c. Ausência de [tcb_graph] no registro deve falhar fechado em validate_ecosystem.
            no_tcb_path = eco_dir / "no-tcb-registry.toml"
            no_tcb_text = registry_path.read_text(encoding="utf-8").split("[tcb_graph]")[0]
            no_tcb_path.write_text(no_tcb_text, encoding="utf-8")
            eco_no_tcb_errors = check_architecture_registry.validate_ecosystem(
                {
                    "rafael-arkhe/arkhe-chain": chain_dir,
                    "rafael-arkhe/arkhe": eco_dir / "arkhe",
                },
                no_tcb_path,
            )
            self.assertTrue(
                any("Seção [tcb_graph] ausente" in err for err in eco_no_tcb_errors),
                msg=eco_no_tcb_errors,
            )

            # 4d. Aresta para verificador inexistente deve falhar fechado em load_registry.
            bad_edge_path = eco_dir / "bad-edge-registry.toml"
            bad_edge_path.write_text(
                reg_with_prover_text.replace(
                    'verifiers = ["arkhe-core-verifier"]',
                    'verifiers = ["verificador-inexistente"]',
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as edge_ctx:
                check_architecture_registry.load_registry(bad_edge_path)
            self.assertIn("verificador desconhecido", str(edge_ctx.exception))

    def test_fails_closed_on_unregistered_mcp_server_or_duplicate_verifier(self) -> None:
        """Garante falha fechada em CI para crates *-mcp não registrados ou *-verify duplicados."""
        # 1. Confirmar que o workflow reutilizável aciona check_architecture_registry.py.
        reusable_wf = (ROOT / ".github/workflows/reusable-architecture-guard.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("scripts/check_architecture_registry.py", reusable_wf)

        # 2. Confirmar que o schema em architecture-registry.toml declara ambas as listas canônicas.
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        self.assertIn("arkhe-provenance-mcp", registry.get("canonical_mcp_servers", {}))
        self.assertIn("arkhe-verify-core", registry.get("canonical_verifiers", {}))

        def _seed_valid_arkhe_chain(repo_root: Path) -> None:
            self._create_minimal_arkhe_chain(repo_root)
            for section in ("reserved_crates", "domain_crates"):
                for crate_name, spec in registry.get(section, {}).items():
                    if spec.get("owner_repo") != "rafael-arkhe/arkhe-chain":
                        continue
                    crate_dir = repo_root / spec["canonical_path"]
                    crate_dir.mkdir(parents=True, exist_ok=True)
                    (crate_dir / "Cargo.toml").write_text(
                        f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\n',
                        encoding="utf-8",
                    )

        def _run_guard(
            repo_root: Path, repo_name: str = "rafael-arkhe/arkhe-chain"
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--repo-root",
                    str(repo_root),
                    "--repo",
                    repo_name,
                    "--registry",
                    str(REGISTRY_PATH),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        # 3. Baseline válido com servidor MCP e verificador canônicos nos caminhos corretos deve passar.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_valid_arkhe_chain(root)
            mcp_dir = root / "packaging/core/crates/arkhe-provenance-mcp"
            mcp_dir.mkdir(parents=True, exist_ok=True)
            (mcp_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-provenance-mcp"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            proc_ok = _run_guard(root)
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stdout + proc_ok.stderr)

            # 4. Novo crate *-mcp fora da lista canônica deve falhar fechado (exit code 1).
            rogue_mcp = root / "crates/shadow-mcp"
            rogue_mcp.mkdir(parents=True)
            (rogue_mcp / "Cargo.toml").write_text(
                '[package]\nname = "shadow-mcp"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            proc_mcp = _run_guard(root)
            self.assertEqual(proc_mcp.returncode, 1, msg=proc_mcp.stdout + proc_mcp.stderr)
            self.assertIn("Servidor MCP não registrado 'shadow-mcp'", proc_mcp.stderr)

        # 5. Novo crate *-verify fora da lista canônica deve falhar fechado (exit code 1).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_valid_arkhe_chain(root)
            rogue_verify = root / "crates/rogue-verify"
            rogue_verify.mkdir(parents=True)
            (rogue_verify / "Cargo.toml").write_text(
                '[package]\nname = "rogue-verify"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            proc_verify = _run_guard(root)
            self.assertEqual(proc_verify.returncode, 1, msg=proc_verify.stdout + proc_verify.stderr)
            self.assertIn(
                "Verificador não registrado ou duplicado 'rogue-verify'", proc_verify.stderr
            )

        # 6. Verificador canônico duplicado fora do caminho canônico deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_valid_arkhe_chain(root)
            dup_verify = root / "crates/arkhe-verify-cli"
            dup_verify.mkdir(parents=True)
            (dup_verify / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-verify-cli"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            proc_dup = _run_guard(root)
            self.assertEqual(proc_dup.returncode, 1, msg=proc_dup.stdout + proc_dup.stderr)
            self.assertIn(
                "Verificador canônico 'arkhe-verify-cli' fora do caminho canônico",
                proc_dup.stderr,
            )

        # 7. Schema deve falhar fechado se canonical_path contiver traversal em canonical_mcp_servers.
        with tempfile.TemporaryDirectory() as tmp:
            bad_reg = Path(tmp) / "bad-mcp-registry.toml"
            bad_reg.write_text(
                REGISTRY_PATH.read_text(encoding="utf-8").replace(
                    "[canonical_mcp_servers.arkhe-provenance-mcp]\n"
                    'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                    'canonical_path = "packaging/core/crates/arkhe-provenance-mcp"',
                    "[canonical_mcp_servers.arkhe-provenance-mcp]\n"
                    'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                    'canonical_path = "../escape-mcp"',
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                check_architecture_registry.load_registry(bad_reg)
            self.assertIn("canonical_mcp_servers", str(ctx.exception))

    def test_satellite_architecture_guard_workflows_pin_canonical_reusable_sha(self) -> None:
        """Garante que os workflows satélites pinam reusable-architecture-guard.yml >= min_guard_workflow_rev."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        min_rev = registry.get("registry", {}).get("min_guard_workflow_rev", "")
        self.assertRegex(min_rev, r"^[0-9a-f]{40}$")

        # 1. min_guard_workflow_rev deve ser alcançável a partir do HEAD de arkhe-chain.
        ancestry_proc = subprocess.run(
            ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", min_rev, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            ancestry_proc.returncode,
            0,
            msg=f"min_guard_workflow_rev={min_rev} não é ancestral do HEAD de arkhe-chain",
        )

        # 2. Se os clones irmãos dos satélites estiverem presentes no workspace, validar todos eles.
        satellites = ("arkhe", "arkhe-os", "arkhe-solana", "quadratic-agi", "rbb-arkhe")
        for sat_name in satellites:
            sat_root = ROOT.parent / sat_name
            if not sat_root.is_dir():
                continue
            sat_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_root,
                f"rafael-arkhe/{sat_name}",
                registry,
                canonical_repo_root=ROOT,
                require_exists=True,
            )
            self.assertEqual(
                sat_errors,
                [],
                msg=f"Satélite rafael-arkhe/{sat_name} falhou na validação do workflow guardião: {sat_errors}",
            )

        # 3. Fixture válido com reusable-architecture-guard.yml@<min_rev> e registry_ref explícito passa.
        with tempfile.TemporaryDirectory() as tmp:
            sat_dir = Path(tmp)
            wf_dir = sat_dir / ".github/workflows"
            wf_dir.mkdir(parents=True)
            wf_file = wf_dir / "architecture-registry-guard.yml"
            wf_file.write_text(
                "name: Guarda do Registro Arquitetural Canônico\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  canonical-registry-guard:\n"
                f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{min_rev}\n"
                "    with:\n"
                "      repo: rafael-arkhe/arkhe-solana\n"
                f"      registry_ref: {min_rev}\n",
                encoding="utf-8",
            )
            ok_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_dir,
                "rafael-arkhe/arkhe-solana",
                registry,
                canonical_repo_root=ROOT,
                require_exists=True,
            )
            self.assertEqual(ok_errors, [], msg=ok_errors)

            # 4. Reverter o SHA para pinos legados abaixo do mínimo canônico (b1d7d51d... e b3596f943b7d...) deve falhar fechado.
            for stale_sha in (
                "b1d7d51de9bcbfb78c8c147ba1cbb10534ece65b",
                "b3596f943b7dd21c582e5008553dad910736fe95",
            ):
                wf_file.write_text(
                    "name: Guarda do Registro Arquitetural Canônico\n"
                    "on: [push, pull_request]\n"
                    "jobs:\n"
                    "  canonical-registry-guard:\n"
                    f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{stale_sha}\n"
                    "    with:\n"
                    "      repo: rafael-arkhe/arkhe-solana\n"
                    f"      registry_ref: {stale_sha}\n",
                    encoding="utf-8",
                )
                stale_errors = check_architecture_registry.validate_satellite_guard_workflow(
                    sat_dir,
                    "rafael-arkhe/arkhe-solana",
                    registry,
                    canonical_repo_root=ROOT,
                    require_exists=True,
                )
                self.assertTrue(
                    any(
                        f"pina SHA {stale_sha} abaixo do mínimo canônico" in err
                        for err in stale_errors
                    ),
                    msg=(stale_sha, stale_errors),
                )
                self.assertTrue(
                    any(
                        f"registry_ref={stale_sha} abaixo do mínimo canônico" in err
                        for err in stale_errors
                    ),
                    msg=(stale_sha, stale_errors),
                )

            # 5. Caminho divergente architecture-registry-guard.yml deve falhar fechado.
            wf_file.write_text(
                "name: Guarda do Registro Arquitetural Canônico\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  canonical-registry-guard:\n"
                f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/architecture-registry-guard.yml@{min_rev}\n"
                "    with:\n"
                "      repo: rafael-arkhe/arkhe\n"
                f"      registry_ref: {min_rev}\n",
                encoding="utf-8",
            )
            div_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_dir,
                "rafael-arkhe/arkhe",
                registry,
                canonical_repo_root=ROOT,
                require_exists=True,
            )
            self.assertTrue(
                any("caminho divergente" in err for err in div_errors),
                msg=div_errors,
            )

            # 6. Ausência de registry_ref explícito deve falhar fechado.
            wf_file.write_text(
                "name: Guarda do Registro Arquitetural Canônico\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  canonical-registry-guard:\n"
                f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{min_rev}\n"
                "    with:\n"
                "      repo: rafael-arkhe/arkhe-os\n",
                encoding="utf-8",
            )
            missing_ref_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_dir,
                "rafael-arkhe/arkhe-os",
                registry,
                canonical_repo_root=ROOT,
                require_exists=True,
            )
            self.assertTrue(
                any("inputs.registry_ref explícito" in err for err in missing_ref_errors),
                msg=missing_ref_errors,
            )

        # 7. Schema deve rejeitar min_guard_workflow_rev inválido em modo fail-closed.
        with tempfile.TemporaryDirectory() as tmp:
            bad_reg = Path(tmp) / "bad-guard-rev.toml"
            bad_reg.write_text(
                REGISTRY_PATH.read_text(encoding="utf-8").replace(
                    f'min_guard_workflow_rev = "{min_rev}"',
                    'min_guard_workflow_rev = "main"',
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                check_architecture_registry.load_registry(bad_reg)
            self.assertIn("min_guard_workflow_rev", str(ctx.exception))

    def test_satellite_guard_rejects_registry_ref_older_than_cargo_rev(self) -> None:
        """Falha fechado quando registry_ref do satélite é anterior ao rev de arkhe-chain em Cargo.toml."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        older_ref = "ea71dafdfe6619832ef08b2a6137eb4678fdc79c"
        newer_cargo_rev = "27872b0491b1ec4d16f470f6663cc3c4f7054042"
        promoted_ref = "e25af7784dfcd2479c47d7306f4a9f99d8ae2c69"
        expected_sync_cmd = (
            f"sed -i 's/{older_ref}/{newer_cargo_rev}/g' "
            ".github/workflows/architecture-registry-guard.yml"
        )

        with tempfile.TemporaryDirectory() as tmp:
            sat_dir = Path(tmp) / "quadratic-agi"
            wf_dir = sat_dir / ".github/workflows"
            wf_dir.mkdir(parents=True)
            wf_file = wf_dir / "architecture-registry-guard.yml"
            cargo_file = sat_dir / "Cargo.toml"

            def _write_workflow(sha: str) -> None:
                wf_file.write_text(
                    "name: Guarda do Registro Arquitetural Canônico\n"
                    "on: [push, pull_request]\n"
                    "jobs:\n"
                    "  canonical-registry-guard:\n"
                    f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{sha}\n"
                    "    with:\n"
                    "      repo: rafael-arkhe/quadratic-agi\n"
                    f"      registry_ref: {sha}\n",
                    encoding="utf-8",
                )

            cargo_file.write_text(
                "[workspace]\n"
                "members = []\n"
                "[workspace.dependencies]\n"
                f'arkhe-core = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{newer_cargo_rev}" }}\n'
                f'arkhe-kernel = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{newer_cargo_rev}" }}\n',
                encoding="utf-8",
            )

            # 1. Histórico completo em ROOT: registry_ref (ea71dafd) < Cargo.toml rev (27872b04) falha fechado
            #    com diagnóstico acionável e comando exato de sincronização.
            _write_workflow(older_ref)
            drift_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_dir,
                "rafael-arkhe/quadratic-agi",
                registry,
                canonical_repo_root=ROOT,
                require_exists=True,
            )
            self.assertTrue(
                any(
                    f"registry_ref={older_ref}" in err
                    and f"anterior ao rev={newer_cargo_rev}" in err
                    and "Cargo.toml" in err
                    and "arkhe-core" in err
                    and expected_sync_cmd in err
                    for err in drift_errors
                ),
                msg=f"Esperado diagnóstico acionável de drift registry_ref < Cargo.toml rev; obtido: {drift_errors}",
            )

            # 2. Simulação de checkout CI em registry_ref (HEAD == registry_ref, rev mais novo ausente no clone).
            ci_canonical_dir = Path(tmp) / "ci-arkhe-chain"
            ci_canonical_dir.mkdir(parents=True)
            git_env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@arkhe.local",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@arkhe.local",
            }
            subprocess.run(
                ["git", "-C", str(ci_canonical_dir), "init", "-b", "main"],
                check=True,
                capture_output=True,
                text=True,
            )
            (ci_canonical_dir / "README.md").write_text("ci checkout\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(ci_canonical_dir), "add", "README.md"],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["git", "-C", str(ci_canonical_dir), "commit", "-m", "ci checkout base"],
                env=git_env,
                check=True,
                capture_output=True,
                text=True,
            )
            ci_head_sha = subprocess.run(
                ["git", "-C", str(ci_canonical_dir), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            ci_registry = {
                "registry": {
                    "canonical_source": "rafael-arkhe/arkhe-chain",
                    "min_guard_workflow_rev": ci_head_sha,
                }
            }
            _write_workflow(ci_head_sha)
            expected_ci_sync_cmd = (
                f"sed -i 's/{ci_head_sha}/{newer_cargo_rev}/g' "
                ".github/workflows/architecture-registry-guard.yml"
            )
            ci_drift_errors = check_architecture_registry.validate_satellite_guard_workflow(
                sat_dir,
                "rafael-arkhe/quadratic-agi",
                ci_registry,
                canonical_repo_root=ci_canonical_dir,
                require_exists=True,
            )
            self.assertTrue(
                any(
                    f"registry_ref={ci_head_sha}" in err
                    and f"anterior ao rev={newer_cargo_rev}" in err
                    and expected_ci_sync_cmd in err
                    for err in ci_drift_errors
                ),
                msg=f"Esperado diagnóstico acionável em checkout CI; obtido: {ci_drift_errors}",
            )

            # 3. Controle positivo: registry_ref == Cargo.toml rev e registry_ref > Cargo.toml rev passam.
            for valid_ref in (newer_cargo_rev, promoted_ref):
                _write_workflow(valid_ref)
                ok_errors = check_architecture_registry.validate_satellite_guard_workflow(
                    sat_dir,
                    "rafael-arkhe/quadratic-agi",
                    registry,
                    canonical_repo_root=ROOT,
                    require_exists=True,
                )
                self.assertEqual(ok_errors, [], msg=(valid_ref, ok_errors))

    def test_consumer_git_pin_below_reserved_min_rev_fails_closed(self) -> None:
        """Garante falha fail-closed (EXIT=1) quando consumidor fixa crate reservado abaixo de min_rev."""
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@arkhe.local",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@arkhe.local",
        }
        with tempfile.TemporaryDirectory() as tmp:
            eco_dir = Path(tmp)
            registry_path = self._write_synthetic_ecosystem(eco_dir)
            chain_dir = eco_dir / "arkhe-chain"
            arkhe_dir = eco_dir / "arkhe"
            consumer_dir = eco_dir / "arkhe-os"

            # Inicializa histórico Git em arkhe com 3 commits: old_rev < min_rev < new_rev.
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "init", "-b", "main"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "add", "."],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "commit", "-m", "old arkhe-mmr"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            old_rev = subprocess.check_output(
                ["git", "-C", str(arkhe_dir), "rev-parse", "HEAD"], text=True
            ).strip()

            (arkhe_dir / "safe-core-monorepo/crates/arkhe-mmr/v2.txt").write_text(
                "min_rev\n", encoding="utf-8"
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "add", "."],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "commit", "-m", "min_rev arkhe-mmr"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            min_rev = subprocess.check_output(
                ["git", "-C", str(arkhe_dir), "rev-parse", "HEAD"], text=True
            ).strip()

            (arkhe_dir / "safe-core-monorepo/crates/arkhe-mmr/v3.txt").write_text(
                "new_rev\n", encoding="utf-8"
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "add", "."],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_dir), "commit", "-m", "new_rev arkhe-mmr"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            new_rev = subprocess.check_output(
                ["git", "-C", str(arkhe_dir), "rev-parse", "HEAD"], text=True
            ).strip()

            # Cria repositório consumidor rafael-arkhe/arkhe-os fixando arkhe-mmr em old_rev (< min_rev).
            (consumer_dir / "crates/arkhe-os-verify").mkdir(parents=True)
            (consumer_dir / ".github/workflows").mkdir(parents=True)
            (consumer_dir / ".github/workflows/ci.yml").write_text("name: CI\n", encoding="utf-8")
            (consumer_dir / "crates/arkhe-os-verify/Cargo.toml").write_text(
                '[package]\nname = "arkhe-os-verify"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            consumer_manifest = consumer_dir / "Cargo.toml"
            consumer_manifest.write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/arkhe-os-verify"]\n\n'
                "[workspace.dependencies]\n"
                f'arkhe-mmr = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{old_rev}" }}\n',
                encoding="utf-8",
            )

            # Atualiza o registro sintético com min_rev real de arkhe-mmr e o repositório consumidor.
            reg_text = registry_path.read_text(encoding="utf-8")
            reg_text = reg_text.replace(
                'min_rev = "3090d53c4f9c933157dfc74c30857766bb8e7a90"',
                f'min_rev = "{min_rev}"',
                1,
            )
            reg_text += (
                "\n[repositories.arkhe-os]\n"
                'repo = "rafael-arkhe/arkhe-os"\n\n'
                '[workspaces."rafael-arkhe/arkhe-os"]\n'
                'root = "."\n'
                'ci_workflows = [".github/workflows/ci.yml"]\n'
                "exceptions = []\n\n"
                "[tcb_graph.workspaces.arkhe-os-root]\n"
                'repo = "rafael-arkhe/arkhe-os"\n'
                'manifest_path = "Cargo.toml"\n'
                'role = "consumer-workspace"\n'
                'license_boundary = "AGPL-3.0-only"\n'
                "isolated = false\n"
                'ci_workflows = [".github/workflows/ci.yml"]\n\n'
                "[tcb_graph.verifiers.arkhe-os-verify]\n"
                'repo = "rafael-arkhe/arkhe-os"\n'
                'workspace = "arkhe-os-root"\n'
                'crate = "arkhe-os-verify"\n'
                'canonical_path = "crates/arkhe-os-verify"\n'
                'trust_tier = "consumer"\n\n'
                "[canonical_verifiers.arkhe-os-verify]\n"
                'owner_repo = "rafael-arkhe/arkhe-os"\n'
                'canonical_path = "crates/arkhe-os-verify"\n'
            )
            registry_path.write_text(reg_text, encoding="utf-8")

            cmd = [
                sys.executable,
                str(SCRIPT_PATH),
                "--registry",
                str(registry_path),
                "--repo-root",
                str(chain_dir),
                "--repo",
                "rafael-arkhe/arkhe-chain",
                "--compare-repo",
                f"rafael-arkhe/arkhe={arkhe_dir}",
                "--compare-repo",
                f"rafael-arkhe/arkhe-os={consumer_dir}",
            ]

            # 1. Pino abaixo de min_rev deve falhar fechado (EXIT=1).
            proc_fail = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc_fail.returncode, 1, msg=proc_fail.stdout + proc_fail.stderr)
            self.assertIn("pino Git obsoleto de crate reservado 'arkhe-mmr'", proc_fail.stderr)
            self.assertIn(f"rev={old_rev} < min_rev={min_rev}", proc_fail.stderr)

            # 2. Pino em [patch.*] abaixo de min_rev também deve falhar fechado (EXIT=1).
            consumer_manifest.write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/arkhe-os-verify"]\n\n'
                "[workspace.dependencies]\n"
                f'arkhe-mmr = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{new_rev}" }}\n\n'
                '[patch."https://github.com/rafael-arkhe/arkhe-chain.git"]\n'
                f'arkhe-mmr = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{old_rev}" }}\n',
                encoding="utf-8",
            )
            proc_patch_fail = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(
                proc_patch_fail.returncode, 1, msg=proc_patch_fail.stdout + proc_patch_fail.stderr
            )
            self.assertIn(
                "patch.https://github.com/rafael-arkhe/arkhe-chain.git", proc_patch_fail.stderr
            )

            # 3. Pino >= min_rev deve passar (EXIT=0).
            consumer_manifest.write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/arkhe-os-verify"]\n\n'
                "[workspace.dependencies]\n"
                f'arkhe-mmr = {{ git = "https://github.com/rafael-arkhe/arkhe", rev = "{new_rev}" }}\n',
                encoding="utf-8",
            )
            proc_ok = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stdout + proc_ok.stderr)

    def test_architecture_validators_have_no_duplicate_top_level_defs(self) -> None:
        """Falha fechado se validadores arquiteturais definirem símbolos de nível superior duplicados."""
        target_scripts = (
            ROOT / "scripts/check_architecture_registry.py",
            ROOT / "scripts/check_architecture.py",
        )
        duplicates: list[str] = []
        for script_path in target_scripts:
            self.assertTrue(script_path.is_file(), msg=f"Script ausente: {script_path}")
            tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
            occurrences: dict[str, list[int]] = {}
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    occurrences.setdefault(node.name, []).append(node.lineno)
            rel_path = script_path.relative_to(ROOT)
            for name, lines in occurrences.items():
                if len(lines) > 1:
                    joined_lines = "/".join(str(line) for line in lines)
                    duplicates.append(f"{rel_path}: {name} (linhas {joined_lines})")

        self.assertEqual(
            duplicates,
            [],
            msg="Definições de nível superior duplicadas/sombreadas detectadas:\n"
            + "\n".join(f"- {item}" for item in duplicates),
        )

    def test_rejects_bespoke_benchmark_scaffolding_outside_harness(self) -> None:
        """Rejeita fail-closed módulos eval_* e scaffolding ad-hoc fora do harness canônico único."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        rule = check_architecture_registry.SingleHarnessRule.from_registry(registry)
        self.assertEqual(rule.owner_repo, "rafael-arkhe/arkhe-chain")
        self.assertEqual(rule.canonical_harness_root, "cognition/arkhe-runtime/arkhe_runtime")

        # 1. Lista fechada canônica no proprietário deve ser aceita com zero erros.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            for rel_path in sorted(rule.allowed_paths):
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# canonical single harness\n", encoding="utf-8")
            errors = check_architecture_registry.validate_single_harness_rule(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(errors, [], msg=errors)

        # 2. Módulo eval_* ad-hoc fora do harness (scripts/eval_gpqa_custom.py) deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            rogue = root / "scripts/eval_gpqa_custom.py"
            rogue.parent.mkdir(parents=True, exist_ok=True)
            rogue.write_text("# bespoke benchmark eval\n", encoding="utf-8")
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "SINGLE_HARNESS_BESPOKE_MODULE" in err and "scripts/eval_gpqa_custom.py" in err
                    for err in errors
                ),
                msg=errors,
            )

        # 3. Módulo eval_* novo mesmo dentro de arkhe_runtime ou eval_harness fora da lista fechada falha fechado.
        bespoke_inside_runtime = (
            "cognition/arkhe-runtime/arkhe_runtime/eval_swe_bench.py",
            "cognition/arkhe-runtime/arkhe_runtime/eval_harness/swe_bench_adapter.py",
        )
        for rel_path in bespoke_inside_runtime:
            with self.subTest(bespoke_path=rel_path):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._create_minimal_arkhe_chain(root)
                    target = root / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("# bespoke inside runtime\n", encoding="utf-8")
                    errors = check_architecture_registry.validate_repository(
                        root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
                    )
                    self.assertTrue(
                        any(
                            "SINGLE_HARNESS_BESPOKE_MODULE" in err and rel_path in err
                            for err in errors
                        ),
                        msg=errors,
                    )

        # 4. Pacote eval_* fora do harness (python/packages/eval_mmlu/__init__.py) deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_minimal_arkhe_chain(root)
            rogue_pkg = root / "python/packages/eval_mmlu/__init__.py"
            rogue_pkg.parent.mkdir(parents=True, exist_ok=True)
            rogue_pkg.write_text("# bespoke eval package\n", encoding="utf-8")
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "SINGLE_HARNESS_BESPOKE_PACKAGE" in err
                    and "python/packages/eval_mmlu/__init__.py" in err
                    for err in errors
                ),
                msg=errors,
            )

        # 5. Scaffolding ad-hoc específico por benchmark fora do harness deve falhar fechado.
        scaffolding_paths = (
            "scripts/arc_benchmark_scaffolding.py",
            "scripts/gpqa_eval_harness.py",
        )
        for rel_path in scaffolding_paths:
            with self.subTest(scaffolding_path=rel_path):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._create_minimal_arkhe_chain(root)
                    target = root / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("# bespoke benchmark scaffolding\n", encoding="utf-8")
                    errors = check_architecture_registry.validate_repository(
                        root, "rafael-arkhe/arkhe-chain", REGISTRY_PATH
                    )
                    self.assertTrue(
                        any(
                            "SINGLE_HARNESS_BESPOKE_MODULE" in err and rel_path in err
                            for err in errors
                        ),
                        msg=errors,
                    )

        # 6. Módulo eval_* em repositório satélite deve ser rejeitado fail-closed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sat_eval = root / "packages/agi-core/src/agi_core/eval_custom_bench.py"
            sat_eval.parent.mkdir(parents=True, exist_ok=True)
            sat_eval.write_text("# foreign eval module\n", encoding="utf-8")
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/quadratic-agi", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "SINGLE_HARNESS_FOREIGN_REPO" in err
                    and "eval_custom_bench.py" in err
                    and "rafael-arkhe/arkhe-chain" in err
                    for err in errors
                ),
                msg=errors,
            )

        # 7. Regra permissiva com curinga eval_* em [single_harness] deve falhar fechado no load_registry.
        with tempfile.TemporaryDirectory() as tmp:
            bad_reg = Path(tmp) / "bad-single-harness.toml"
            base_text = REGISTRY_PATH.read_text(encoding="utf-8")
            if "[single_harness]" in base_text:
                bad_text = base_text.replace(
                    '"cognition/arkhe-runtime/arkhe_runtime/eval_runner.py"',
                    '"cognition/arkhe-runtime/arkhe_runtime/eval_*.py"',
                    1,
                )
            else:
                bad_text = (
                    base_text
                    + "\n[single_harness]\n"
                    + 'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                    + 'canonical_harness_root = "cognition/arkhe-runtime/arkhe_runtime"\n'
                    + 'allowed_paths = ["cognition/arkhe-runtime/arkhe_runtime/eval_*.py"]\n'
                )
            bad_reg.write_text(bad_text, encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                check_architecture_registry.load_registry(bad_reg)
            self.assertIn("SINGLE_HARNESS_PERMISSIVE_RULE_FORBIDDEN", str(ctx.exception))

    def test_single_harness_canonical_paths_match_registry(self) -> None:
        """Garante paridade exata entre CANONICAL_SINGLE_HARNESS_PATHS e [single_harness].allowed_paths."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        raw_allowed = registry["single_harness"]["allowed_paths"]
        rule = check_architecture_registry.SingleHarnessRule.from_registry(registry)

        self.assertEqual(
            check_architecture_registry.CANONICAL_SINGLE_HARNESS_PATHS,
            rule.allowed_paths,
            msg=(
                "Deriva detectada entre CANONICAL_SINGLE_HARNESS_PATHS e "
                "[single_harness].allowed_paths em architecture-registry.toml"
            ),
        )
        self.assertEqual(
            check_architecture_registry.CANONICAL_SINGLE_HARNESS_PATHS,
            frozenset(raw_allowed),
            msg=(
                "Deriva detectada entre CANONICAL_SINGLE_HARNESS_PATHS e "
                "a lista bruta [single_harness].allowed_paths em architecture-registry.toml"
            ),
        )
        self.assertIn(
            "cognition/arkhe-runtime/arkhe_runtime/eval_harness/agent_suite_50.py",
            rule.allowed_paths,
        )
        self.assertIn(
            "cognition/arkhe-runtime/arkhe_runtime/eval_harness/asm_claim_registry.py",
            rule.allowed_paths,
        )
        self.assertIn(
            "cognition/arkhe-runtime/arkhe_runtime/eval_harness/trajectory_claim_registry.py",
            rule.allowed_paths,
        )

    def test_arkhe_runtime_client_pin_below_min_rev_fails_closed(self) -> None:
        """Garante que pinos Git obsoletos de arkhe-runtime-client (7d6ab1e68 e 0ab953ea3eb6) falham fechados."""
        stale_revs = (
            "7d6ab1e689950efc014b8dee6907ef390e391b4c",
            "0ab953ea3eb65d562481aa754d805a3b1a571de2",
        )
        canonical_rev = "233faf80c5cb27573519b7e07a8a6c13c92377ca"

        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        self.assertIn("arkhe-runtime-client", registry["reserved_crates"])
        spec = registry["reserved_crates"]["arkhe-runtime-client"]
        self.assertEqual(spec["owner_repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(spec["canonical_path"], "orchestration/arkhe-runtime-client")
        self.assertEqual(spec["min_rev"], canonical_rev)

        with tempfile.TemporaryDirectory() as tmp:
            sat_root = Path(tmp) / "arkhe-os"
            crate_dir = sat_root / "crates/arkhe-ai-mcp"
            crate_dir.mkdir(parents=True)
            manifest_path = crate_dir / "Cargo.toml"

            # 1. Pinos abaixo de min_rev (7d6ab1e68 e 0ab953ea3eb6) devem falhar fechados.
            for stale_rev in stale_revs:
                with self.subTest(stale_rev=stale_rev):
                    manifest_path.write_text(
                        '[package]\nname = "arkhe-ai-mcp"\nversion = "0.2.1"\n\n'
                        "[dependencies]\n"
                        'arkhe-runtime-client = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                        f'rev = "{stale_rev}" }}\n',
                        encoding="utf-8",
                    )
                    stale_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                        sat_root,
                        "rafael-arkhe/arkhe-os",
                        registry,
                        known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
                    )
                    self.assertTrue(
                        any(
                            "pino Git obsoleto de crate reservado 'arkhe-runtime-client'" in err
                            and stale_rev in err
                            and canonical_rev in err
                            for err in stale_errors
                        ),
                        msg=stale_errors,
                    )

            # 2. Pino convergido para o SHA canônico (233faf80c5cb) deve passar.
            manifest_path.write_text(
                '[package]\nname = "arkhe-ai-mcp"\nversion = "0.2.1"\n\n'
                "[dependencies]\n"
                'arkhe-runtime-client = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                f'rev = "{canonical_rev}" }}\n',
                encoding="utf-8",
            )
            ok_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/arkhe-os",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
            )
            self.assertEqual(ok_errors, [], msg=ok_errors)

    def test_arkhe_safety_protocol_pin_below_min_rev_fails_closed(self) -> None:
        """Garante que pino Git obsoleto de arkhe-safety-protocol (5834bac68bf8) falha fechado."""
        stale_rev = "5834bac68bf8f543b1c29929b5fa88da4e352cbb"
        canonical_rev = "d7119d81d8ba831ee51a143df80da2b92a36cae0"

        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        self.assertIn("arkhe-safety-protocol", registry["reserved_crates"])
        spec = registry["reserved_crates"]["arkhe-safety-protocol"]
        self.assertEqual(spec["owner_repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(spec["canonical_path"], "kernel/arkhe-safety-protocol")
        self.assertEqual(spec["min_rev"], canonical_rev)
        self.assertEqual(spec["layer"], "kernel")

        with tempfile.TemporaryDirectory() as tmp:
            sat_root = Path(tmp) / "quadratic-agi"
            sat_root.mkdir(parents=True)
            manifest_path = sat_root / "Cargo.toml"

            # 1. Pino abaixo de min_rev (5834bac68bf8) deve falhar fechado.
            manifest_path.write_text(
                "[workspace]\n"
                'resolver = "2"\n'
                "members = []\n\n"
                "[workspace.dependencies]\n"
                'arkhe-safety-protocol = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                f'rev = "{stale_rev}" }}\n',
                encoding="utf-8",
            )
            stale_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/quadratic-agi",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
            )
            self.assertTrue(
                any(
                    "pino Git obsoleto de crate reservado 'arkhe-safety-protocol'" in err
                    and stale_rev in err
                    and canonical_rev in err
                    for err in stale_errors
                ),
                msg=stale_errors,
            )

            # 2. Pino convergido para o SHA canônico (d7119d81d8ba) deve passar.
            manifest_path.write_text(
                "[workspace]\n"
                'resolver = "2"\n'
                "members = []\n\n"
                "[workspace.dependencies]\n"
                'arkhe-safety-protocol = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                f'rev = "{canonical_rev}" }}\n',
                encoding="utf-8",
            )
            ok_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/quadratic-agi",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
            )
            self.assertEqual(ok_errors, [], msg=ok_errors)

    def test_arkhe_federation_proto_pin_below_min_rev_fails_closed(self) -> None:
        """Garante que pino Git obsoleto de arkhe-federation-proto (be578d9f7e) falha fechado."""
        stale_rev = "be578d9f7e035f898bc5f69698a944fa74860cd6"
        canonical_rev = "5b2ea711b9651ae0ff9b65aa7c379234fcc6103f"

        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        self.assertIn("arkhe-federation-proto", registry["reserved_crates"])
        spec = registry["reserved_crates"]["arkhe-federation-proto"]
        self.assertEqual(spec["owner_repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(spec["canonical_path"], "integrations/arkhe-federation-proto")
        self.assertEqual(spec["min_rev"], canonical_rev)
        self.assertEqual(spec["layer"], "integration")

        with tempfile.TemporaryDirectory() as tmp:
            sat_root = Path(tmp) / "arkhe"
            crate_dir = sat_root / "safe-core-monorepo/crates/arkhe-federation-services"
            crate_dir.mkdir(parents=True)
            manifest_path = crate_dir / "Cargo.toml"

            # 1. Pino abaixo de min_rev (be578d9f7e) deve falhar fechado.
            manifest_path.write_text(
                '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-federation-proto = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                f'rev = "{stale_rev}", default-features = false, features = ["ring"] }}\n',
                encoding="utf-8",
            )
            stale_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/arkhe",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
            )
            self.assertTrue(
                any(
                    "pino Git obsoleto de crate reservado 'arkhe-federation-proto'" in err
                    and stale_rev in err
                    and canonical_rev in err
                    for err in stale_errors
                ),
                msg=stale_errors,
            )

            # 2. Pino convergido para o SHA canônico (5b2ea711b965) deve passar.
            manifest_path.write_text(
                '[package]\nname = "arkhe-federation-services"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-federation-proto = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                f'rev = "{canonical_rev}", default-features = false, features = ["ring"] }}\n',
                encoding="utf-8",
            )
            ok_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/arkhe",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": ROOT},
            )
            self.assertEqual(ok_errors, [], msg=ok_errors)

    def test_aaca_canonical_contracts_have_single_definition(self) -> None:
        """Falha fechado quando há definições duplicadas de contratos canônicos AACA."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        # 1. Caso sintético limpo (apenas fonte única em aaca_algorithm_card.py) deve passar.
        with tempfile.TemporaryDirectory() as tmp:
            clean_root = Path(tmp)
            pkg_dir = clean_root / "cognition/arkhe-runtime/arkhe_runtime"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "aaca_algorithm_card.py").write_text(
                "class EpistemicState:\n    pass\n\n"
                "class AlgorithmCardV1:\n    pass\n\n"
                "class AdmissionGateId:\n    pass\n\n"
                "class VanillaGapReport:\n    pass\n",
                encoding="utf-8",
            )
            (pkg_dir / "aaca_gates.py").write_text(
                "from arkhe_runtime.aaca_algorithm_card import (\n"
                "    AdmissionGateId as AacaGateId,\n"
                "    EpistemicState as AacaEpistemicState,\n"
                ")\n",
                encoding="utf-8",
            )
            clean_errors = check_architecture_registry.validate_aaca_canonical_contracts(
                clean_root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(clean_errors, [], msg=clean_errors)

            # 2. Introduzir duplicatas dos 4 contratos em consumidores deve falhar fechado.
            (pkg_dir / "aaca_gates.py").write_text(
                "class AacaEpistemicState:\n    pass\n\nclass AacaGateId:\n    pass\n",
                encoding="utf-8",
            )
            (pkg_dir / "aaca_gates_ag5_ag7.py").write_text(
                "class AlgorithmCard:\n    pass\n",
                encoding="utf-8",
            )
            (pkg_dir / "ag8_neural_rl_gate.py").write_text(
                "class RobustnessVanillaGapReport:\n    pass\n",
                encoding="utf-8",
            )
            dup_errors = check_architecture_registry.validate_aaca_canonical_contracts(
                clean_root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(len(dup_errors), 4, msg=dup_errors)
            self.assertTrue(any("AacaEpistemicState" in err for err in dup_errors), msg=dup_errors)
            self.assertTrue(any("AacaGateId" in err for err in dup_errors), msg=dup_errors)
            self.assertTrue(any("AlgorithmCard" in err for err in dup_errors), msg=dup_errors)
            self.assertTrue(
                any("RobustnessVanillaGapReport" in err for err in dup_errors), msg=dup_errors
            )

        # 3. Repositório real deve manter definição única dos contratos canônicos AACA.
        repo_errors = check_architecture_registry.validate_aaca_canonical_contracts(
            ROOT, "rafael-arkhe/arkhe-chain", registry
        )
        self.assertEqual(repo_errors, [], msg="\n".join(repo_errors))

    def test_arkhe_verify_primitives_and_mmr_stale_pins_fail_closed(self) -> None:
        """Garante que pinos obsoletos de arkhe-verify-primitives e arkhe-mmr falham fechados."""
        stale_vp_rev = "2d1914b171e7f4c35577c5a613db581d6b3117a4"
        canonical_vp_rev = "598d2d0e07026c1dd8366a9ded7a108b904367fb"
        stale_mmr_rev = "f7652ad735218d38e2cc32b5612381c223e03983"
        canonical_mmr_rev = "19278761d4f84f319fc48601d936894675e31edc"

        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        # 1. Contrato em architecture-registry.toml: falha imediatamente se removido ou revertido.
        self.assertIn("arkhe-verify-primitives", registry["reserved_crates"])
        vp_spec = registry["reserved_crates"]["arkhe-verify-primitives"]
        self.assertEqual(vp_spec["owner_repo"], "rafael-arkhe/arkhe")
        self.assertEqual(
            vp_spec["canonical_path"], "safe-core-monorepo/crates/arkhe-verify-primitives"
        )
        self.assertEqual(vp_spec["min_rev"], canonical_vp_rev)

        self.assertIn("arkhe-mmr", registry["reserved_crates"])
        mmr_spec = registry["reserved_crates"]["arkhe-mmr"]
        self.assertEqual(mmr_spec["owner_repo"], "rafael-arkhe/arkhe")
        self.assertEqual(mmr_spec["canonical_path"], "safe-core-monorepo/crates/arkhe-mmr")
        self.assertEqual(mmr_spec["min_rev"], canonical_mmr_rev)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sat_root = tmp_path / "arkhe-solana"
            attest_dir = sat_root / "crates/arkhe-attestation"
            billing_dir = sat_root / "crates/arkhe-solana-billing"
            attest_dir.mkdir(parents=True)
            billing_dir.mkdir(parents=True)

            attest_manifest = attest_dir / "Cargo.toml"
            billing_manifest = billing_dir / "Cargo.toml"
            attest_manifest.write_text(
                '[package]\nname = "arkhe-attestation"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-mmr = { version = "0.3.0", git = "https://github.com/rafael-arkhe/arkhe", '
                f'rev = "{stale_mmr_rev}" }}\n'
                'arkhe-verify-primitives = { git = "https://github.com/rafael-arkhe/arkhe", '
                f'rev = "{stale_vp_rev}", features = ["ml-dsa-65"] }}\n',
                encoding="utf-8",
            )
            billing_manifest.write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-mmr = { version = "0.3.0", git = "https://github.com/rafael-arkhe/arkhe", '
                f'rev = "{stale_mmr_rev}" }}\n',
                encoding="utf-8",
            )

            sibling_arkhe = ROOT.parent / "arkhe"
            has_real_arkhe = (sibling_arkhe / ".git").exists()
            if has_real_arkhe:
                arkhe_root = sibling_arkhe
            else:
                arkhe_root = tmp_path / "arkhe-stub"
                arkhe_root.mkdir()
                subprocess.run(
                    ["git", "-C", str(arkhe_root), "init", "-b", "main"],
                    check=True,
                    capture_output=True,
                )

            # 2. Executa check_architecture_registry.py via CLI contra o satélite sintético.
            proc_stale = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--registry",
                    str(REGISTRY_PATH),
                    "--repo-root",
                    str(sat_root),
                    "--repo",
                    "rafael-arkhe/arkhe-solana",
                    "--compare-repo",
                    f"rafael-arkhe/arkhe={arkhe_root}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_stale.returncode, 1, msg=proc_stale.stdout + proc_stale.stderr)
            self.assertIn(
                "pino Git obsoleto de crate reservado 'arkhe-verify-primitives'",
                proc_stale.stderr,
            )
            self.assertIn(
                f"rev={stale_vp_rev} < min_rev={canonical_vp_rev}",
                proc_stale.stderr,
            )
            self.assertIn(
                "pino Git obsoleto de crate reservado 'arkhe-mmr'",
                proc_stale.stderr,
            )
            self.assertIn(
                f"rev={stale_mmr_rev} < min_rev={canonical_mmr_rev}",
                proc_stale.stderr,
            )

            # 3. Valida todos os 3 pinos obsoletos diretamente via validate_reserved_crate_min_rev_pins.
            stale_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                sat_root,
                "rafael-arkhe/arkhe-solana",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe": arkhe_root},
            )
            self.assertTrue(
                any(
                    "crates/arkhe-attestation/Cargo.toml" in err
                    and "'arkhe-verify-primitives'" in err
                    and stale_vp_rev in err
                    and canonical_vp_rev in err
                    for err in stale_errors
                ),
                msg=stale_errors,
            )
            self.assertTrue(
                any(
                    "crates/arkhe-attestation/Cargo.toml" in err
                    and "'arkhe-mmr'" in err
                    and stale_mmr_rev in err
                    and canonical_mmr_rev in err
                    for err in stale_errors
                ),
                msg=stale_errors,
            )
            self.assertTrue(
                any(
                    "crates/arkhe-solana-billing/Cargo.toml" in err
                    and "'arkhe-mmr'" in err
                    and stale_mmr_rev in err
                    and canonical_mmr_rev in err
                    for err in stale_errors
                ),
                msg=stale_errors,
            )

            # 4. Quando o clone irmão de rafael-arkhe/arkhe está presente, valida que os pinos convergidos passam.
            if has_real_arkhe:
                attest_manifest.write_text(
                    '[package]\nname = "arkhe-attestation"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    'arkhe-mmr = { version = "0.3.0", git = "https://github.com/rafael-arkhe/arkhe", '
                    f'rev = "{canonical_mmr_rev}" }}\n'
                    'arkhe-verify-primitives = { git = "https://github.com/rafael-arkhe/arkhe", '
                    f'rev = "{canonical_vp_rev}", features = ["ml-dsa-65"] }}\n',
                    encoding="utf-8",
                )
                billing_manifest.write_text(
                    '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    'arkhe-mmr = { version = "0.3.0", git = "https://github.com/rafael-arkhe/arkhe", '
                    f'rev = "{canonical_mmr_rev}" }}\n',
                    encoding="utf-8",
                )
                ok_errors = check_architecture_registry.validate_reserved_crate_min_rev_pins(
                    sat_root,
                    "rafael-arkhe/arkhe-solana",
                    registry,
                    known_repo_roots={"rafael-arkhe/arkhe": arkhe_root},
                )
                self.assertEqual(ok_errors, [], msg=ok_errors)

    def test_photonic_h5_verifier_registered_canonically(self) -> None:
        """Confirma registro canônico de photonic-h5-verifier em [canonical_verifiers] e [tcb_graph.verifiers]."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        canonical_verifiers = registry.get("canonical_verifiers", {})
        self.assertIn("photonic-h5-verifier", canonical_verifiers)
        canonical_spec = canonical_verifiers["photonic-h5-verifier"]
        self.assertEqual(canonical_spec["owner_repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(
            canonical_spec["canonical_path"], "verification/crates/photonic-h5-verifier"
        )
        self.assertTrue(canonical_spec.get("description", "").strip())

        tcb_verifiers = registry.get("tcb_graph", {}).get("verifiers", {})
        self.assertIn("photonic-h5-verifier", tcb_verifiers)
        tcb_spec = tcb_verifiers["photonic-h5-verifier"]
        self.assertEqual(tcb_spec["repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(tcb_spec["workspace"], "arkhe-chain-root")
        self.assertEqual(tcb_spec["crate"], "photonic-h5-verifier")
        self.assertEqual(tcb_spec["canonical_path"], "verification/crates/photonic-h5-verifier")
        self.assertEqual(tcb_spec["trust_tier"], "core-tcb")

    def test_constitutional_manifest_accepts_legitimate_arkhe_core_descendant(self) -> None:
        """Aceita rev de arkhe-core descendente legítimo de min_arkhe_core_rev via ancestralidade Git."""
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            canonical_root = tmp_path / "arkhe-chain"
            canonical_root.mkdir()
            subprocess.run(
                ["git", "-C", str(canonical_root), "init", "-b", "main"],
                check=True,
                capture_output=True,
            )
            (canonical_root / "README.md").write_text("base\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(canonical_root), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(canonical_root), "commit", "-m", "base"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            min_core_rev = subprocess.check_output(
                ["git", "-C", str(canonical_root), "rev-parse", "HEAD"], text=True
            ).strip()

            (canonical_root / "README.md").write_text("descendant\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(canonical_root), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(canonical_root), "commit", "-m", "descendant"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            descendant_rev = subprocess.check_output(
                ["git", "-C", str(canonical_root), "rev-parse", "HEAD"], text=True
            ).strip()

            consumer_root = tmp_path / "arkhe-solana"
            consumer_root.mkdir()
            (consumer_root / "Cargo.toml").write_text(
                '[package]\nname = "consumer"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain.git", '
                f'rev = "{descendant_rev}" }}\n',
                encoding="utf-8",
            )

            registry = {
                "constitutional_manifest": {
                    "version": "1.0.0",
                    "canonical_repo": "rafael-arkhe/arkhe-chain",
                    "canonical_path": "formal/constitutional_invariants.json",
                    "sha256": "a" * 64,
                    "min_arkhe_core_rev": min_core_rev,
                }
            }

            # 1. Aceitação via ancestry_checker explícito (is_ancestor(min_core_rev, rev) == True).
            calls: list[tuple[str, str]] = []

            def _fake_is_ancestor(ancestor_rev: str, rev: str) -> bool:
                calls.append((ancestor_rev, rev))
                return ancestor_rev == min_core_rev and rev == descendant_rev

            errors_checker = check_architecture_registry.validate_constitutional_manifest(
                consumer_root,
                "rafael-arkhe/arkhe-solana",
                registry,
                ancestry_checker=_fake_is_ancestor,
            )
            self.assertEqual(errors_checker, [], msg=errors_checker)
            self.assertEqual(calls, [(min_core_rev, descendant_rev)])

            # 2. Aceitação via repositório Git canônico real em known_repo_roots.
            errors_git = check_architecture_registry.validate_constitutional_manifest(
                consumer_root,
                "rafael-arkhe/arkhe-solana",
                registry,
                known_repo_roots={"rafael-arkhe/arkhe-chain": canonical_root},
            )
            self.assertEqual(errors_git, [], msg=errors_git)

    def test_constitutional_manifest_rejects_non_descendant_arkhe_core_rev_fail_closed(
        self,
    ) -> None:
        """Rejeita fail-closed rev que não é descendente de min_arkhe_core_rev ou sem repositório canônico."""
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            canonical_root = tmp_path / "arkhe-chain"
            canonical_root.mkdir()
            subprocess.run(
                ["git", "-C", str(canonical_root), "init", "-b", "main"],
                check=True,
                capture_output=True,
            )
            (canonical_root / "README.md").write_text("older\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(canonical_root), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(canonical_root), "commit", "-m", "older"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            older_rev = subprocess.check_output(
                ["git", "-C", str(canonical_root), "rev-parse", "HEAD"], text=True
            ).strip()

            (canonical_root / "README.md").write_text("min\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(canonical_root), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(canonical_root), "commit", "-m", "min"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            min_core_rev = subprocess.check_output(
                ["git", "-C", str(canonical_root), "rev-parse", "HEAD"], text=True
            ).strip()

            unknown_rev = "deadbeef" * 5
            registry = {
                "constitutional_manifest": {
                    "version": "1.0.0",
                    "canonical_repo": "rafael-arkhe/arkhe-chain",
                    "canonical_path": "formal/constitutional_invariants.json",
                    "sha256": "a" * 64,
                    "min_arkhe_core_rev": min_core_rev,
                }
            }

            for label, bad_rev in (("obsoleto", older_rev), ("inexistente", unknown_rev)):
                with self.subTest(case=label):
                    consumer_root = tmp_path / f"consumer-{label}"
                    consumer_root.mkdir()
                    (consumer_root / "Cargo.toml").write_text(
                        '[package]\nname = "consumer"\nversion = "0.1.0"\n\n'
                        "[dependencies]\n"
                        'arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain.git", '
                        f'rev = "{bad_rev}" }}\n',
                        encoding="utf-8",
                    )

                    # 1. Rejeição fail-closed via git merge-base --is-ancestor real.
                    errors_git = check_architecture_registry.validate_constitutional_manifest(
                        consumer_root,
                        "rafael-arkhe/arkhe-solana",
                        registry,
                        known_repo_roots={"rafael-arkhe/arkhe-chain": canonical_root},
                    )
                    self.assertTrue(
                        any(
                            "pino obsoleto ou divergente de arkhe-core" in err for err in errors_git
                        ),
                        msg=errors_git,
                    )

                    # 2. Rejeição fail-closed via ancestry_checker retornando False.
                    errors_checker = check_architecture_registry.validate_constitutional_manifest(
                        consumer_root,
                        "rafael-arkhe/arkhe-solana",
                        registry,
                        ancestry_checker=lambda _a, _b: False,
                    )
                    self.assertTrue(
                        any(
                            "pino obsoleto ou divergente de arkhe-core" in err
                            for err in errors_checker
                        ),
                        msg=errors_checker,
                    )

                    # 3. Fallback estrito para allowed_revs quando repositório canônico local não é fornecido.
                    errors_fallback = check_architecture_registry.validate_constitutional_manifest(
                        consumer_root,
                        "rafael-arkhe/arkhe-solana",
                        registry,
                    )
                    self.assertTrue(
                        any(
                            "pino obsoleto ou divergente de arkhe-core" in err
                            for err in errors_fallback
                        ),
                        msg=errors_fallback,
                    )

    def test_constitutional_manifest_allows_converged_arkhe_core_rev_and_rejects_invalid_sha(
        self,
    ) -> None:
        """Aceita rev convergido de arkhe-core (483459d8...), preserva legado (ed9f2a49...) e rejeita SHA inválido."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)

        def _manifest_with_rev(rev: str) -> list[tuple[str, str, dict]]:
            return [
                (
                    "workspace-root",
                    ".",
                    {
                        "workspace": {
                            "dependencies": {
                                "arkhe-core": {
                                    "git": "https://github.com/rafael-arkhe/arkhe-chain",
                                    "rev": rev,
                                }
                            }
                        }
                    },
                )
            ]

        converged_errors = check_architecture_registry.validate_constitutional_manifest(
            ROOT,
            "rafael-arkhe/arkhe-os",
            registry,
            parsed_manifests=_manifest_with_rev("483459d8d339cf4cbb31b023bcc44213671b56ab"),
        )
        self.assertEqual(converged_errors, [], msg=converged_errors)

        arkhe_os_errors = check_architecture_registry.validate_constitutional_manifest(
            ROOT,
            "rafael-arkhe/arkhe-os",
            registry,
            parsed_manifests=_manifest_with_rev("ed9f2a4918998b196b3b2b1ad0be9043c8968412"),
        )
        self.assertEqual(arkhe_os_errors, [], msg=arkhe_os_errors)

        divergent_errors = check_architecture_registry.validate_constitutional_manifest(
            ROOT,
            "rafael-arkhe/arkhe-os",
            registry,
            parsed_manifests=_manifest_with_rev("0000000000000000000000000000000000000000"),
        )
        self.assertTrue(
            any("pino obsoleto ou divergente de arkhe-core" in err for err in divergent_errors),
            msg=divergent_errors,
        )

        malformed_errors = check_architecture_registry.validate_constitutional_manifest(
            ROOT,
            "rafael-arkhe/arkhe-os",
            registry,
            parsed_manifests=_manifest_with_rev("not-a-valid-sha"),
        )
        self.assertTrue(
            any("deve fixar 'rev' Git completo de 40 hex" in err for err in malformed_errors),
            msg=malformed_errors,
        )

    def test_rejects_non_ancestor_arkhe_rev_pin_and_validates_cargo_lock_consistency(self) -> None:
        """Rejeita fail-closed pinos rev não ancestrais da main de rafael-arkhe/arkhe e valida Cargo.toml <-> Cargo.lock."""
        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            arkhe_repo = tmp_path / "arkhe"
            arkhe_repo.mkdir()
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "init", "-b", "main"],
                check=True,
                capture_output=True,
            )
            (arkhe_repo / "README.md").write_text("main\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "add", "README.md"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "commit", "-m", "main commit"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            main_rev = subprocess.check_output(
                ["git", "-C", str(arkhe_repo), "rev-parse", "HEAD"], text=True
            ).strip()

            # Simula commit órfão pré-squash-merge em branch temporário não ancestral de main.
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "checkout", "-b", "pre-squash-temp"],
                check=True,
                capture_output=True,
            )
            (arkhe_repo / "orphan.txt").write_text("pre-squash\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "add", "orphan.txt"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "commit", "-m", "orphan pre-squash commit"],
                check=True,
                capture_output=True,
                env=git_env,
            )
            orphan_rev = subprocess.check_output(
                ["git", "-C", str(arkhe_repo), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(
                ["git", "-C", str(arkhe_repo), "checkout", "main"],
                check=True,
                capture_output=True,
            )

            consumer_repo = tmp_path / "arkhe-chain"
            consumer_repo.mkdir()
            manifest_path = consumer_repo / "Cargo.toml"

            # 1. Pino órfão (não ancestral de main) deve ser rejeitado fail-closed.
            manifest_path.write_text(
                "[workspace]\nmembers = []\n\n[workspace.dependencies]\n"
                'arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe", '
                f'rev = "{orphan_rev}" }}\n',
                encoding="utf-8",
            )
            orphan_errors = check_architecture_registry.validate_git_dependency_ancestry(
                consumer_repo,
                "rafael-arkhe/arkhe-chain",
                known_repo_roots={"rafael-arkhe/arkhe": arkhe_repo},
            )
            self.assertTrue(
                any(
                    "arkhe-mmr" in err
                    and orphan_rev in err
                    and "não é ancestral do HEAD de rafael-arkhe/arkhe" in err
                    for err in orphan_errors
                ),
                msg=orphan_errors,
            )

            # 2. Pino real na main deve ser aceito sem erros.
            manifest_path.write_text(
                "[workspace]\nmembers = []\n\n[workspace.dependencies]\n"
                'arkhe-mmr = { git = "https://github.com/rafael-arkhe/arkhe", '
                f'rev = "{main_rev}" }}\n',
                encoding="utf-8",
            )
            main_errors = check_architecture_registry.validate_git_dependency_ancestry(
                consumer_repo,
                "rafael-arkhe/arkhe-chain",
                known_repo_roots={"rafael-arkhe/arkhe": arkhe_repo},
            )
            self.assertEqual(main_errors, [], msg=main_errors)

        # 3. Consistência real entre Cargo.toml e Cargo.lock no repositório para pinos de rafael-arkhe/arkhe.
        manifest_lock_pairs = [
            (ROOT / "Cargo.toml", ROOT / "Cargo.lock"),
            (
                ROOT / "p2p/crates/common/arkhe-zkvm-guest/Cargo.toml",
                ROOT / "p2p/crates/common/arkhe-zkvm-guest/Cargo.lock",
            ),
        ]
        for toml_path, lock_path in manifest_lock_pairs:
            manifest = tomllib.loads(toml_path.read_text(encoding="utf-8"))
            lockdata = tomllib.loads(lock_path.read_text(encoding="utf-8"))

            locked_revs_by_pkg: dict[str, set[str]] = {}
            for pkg in lockdata.get("package", []):
                source = pkg.get("source", "")
                if not isinstance(source, str) or not source.startswith(
                    "git+https://github.com/rafael-arkhe/arkhe"
                ):
                    continue
                if "#" in source:
                    locked_revs_by_pkg.setdefault(str(pkg.get("name", "")), set()).add(
                        source.rsplit("#", 1)[1]
                    )

            dep_tables = [
                manifest.get("workspace", {}).get("dependencies", {}),
                manifest.get("dependencies", {}),
                manifest.get("dev-dependencies", {}),
                manifest.get("build-dependencies", {}),
            ]
            for deps in dep_tables:
                if not isinstance(deps, dict):
                    continue
                for dep_name, dep_spec in deps.items():
                    if not isinstance(dep_spec, dict):
                        continue
                    git_url = dep_spec.get("git", "")
                    if (
                        not isinstance(git_url, str)
                        or "github.com/rafael-arkhe/arkhe" not in git_url
                    ):
                        continue
                    if git_url.rstrip("/").endswith("arkhe-chain"):
                        continue
                    rev = dep_spec.get("rev", "")
                    pkg_name = str(dep_spec.get("package", dep_name))
                    self.assertIn(
                        pkg_name,
                        locked_revs_by_pkg,
                        msg=f"{pkg_name} ausente em {lock_path.relative_to(ROOT)}",
                    )
                    self.assertEqual(
                        locked_revs_by_pkg[pkg_name],
                        {rev},
                        msg=(
                            f"Divergência de rev entre {toml_path.relative_to(ROOT)} ({rev}) e "
                            f"{lock_path.relative_to(ROOT)} ({locked_revs_by_pkg[pkg_name]}) "
                            f"para {pkg_name}"
                        ),
                    )

        # 4. Ancestralidade real dos pinos do repositório contra o clone local de rafael-arkhe/arkhe (quando presente).
        repo_ancestry_errors = check_architecture_registry.validate_git_dependency_ancestry(
            ROOT, "rafael-arkhe/arkhe-chain"
        )
        self.assertEqual(repo_ancestry_errors, [], msg=repo_ancestry_errors)

    def test_domain_crate_arkhe_usf_registered_canonically(self) -> None:
        """Garante o registro canônico de [domain_crates.arkhe-usf] e bloqueio fora de rafael-arkhe/arkhe-os."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        domain_crates = registry.get("domain_crates", {})
        self.assertIn("arkhe-usf", domain_crates)

        entry = domain_crates["arkhe-usf"]
        self.assertEqual(entry.get("owner_repo"), "rafael-arkhe/arkhe-os")
        self.assertEqual(entry.get("canonical_path"), "crates/arkhe-usf")
        self.assertEqual(entry.get("min_rev"), "e7412fb72b04a40bf4a9fdb45e4d8d52f9045995")
        self.assertEqual(entry.get("license"), "AGPL-3.0-only")
        self.assertTrue(str(entry.get("description", "")).strip())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_dir = root / "crates/arkhe-usf"
            crate_dir.mkdir(parents=True, exist_ok=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-usf"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/arkhe-solana", REGISTRY_PATH
            )
            self.assertTrue(
                any(
                    "'arkhe-usf'" in err
                    and "rafael-arkhe/arkhe-solana" in err
                    and "proprietário canônico: rafael-arkhe/arkhe-os" in err
                    for err in errors
                ),
                msg=errors,
            )

    def test_reusable_architecture_guard_checks_out_canonical_registry_with_full_history(
        self,
    ) -> None:
        """Garante fetch-depth: 0 no checkout de .architecture-registry-guard para merge-base --is-ancestor."""
        workflow_path = ROOT / ".github/workflows/reusable-architecture-guard.yml"
        workflow_text = workflow_path.read_text(encoding="utf-8")

        match = re.search(
            r"^\s*-\s+name:\s*Checkout do registro e validador canônicos "
            r"\(rafael-arkhe/arkhe-chain\)\s*\n(?P<body>.*?)(?=^\s*-\s+name:|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            match,
            msg="Step de checkout de .architecture-registry-guard ausente em reusable-architecture-guard.yml",
        )
        assert match is not None
        step_body = match.group("body")
        self.assertRegex(
            step_body, r"(?m)^\s+repository:\s*rafael-arkhe/arkhe-chain\s*$", msg=step_body
        )
        self.assertRegex(
            step_body, r"(?m)^\s+path:\s*\.architecture-registry-guard\s*$", msg=step_body
        )
        self.assertRegex(
            step_body,
            r"(?m)^\s+fetch-depth:\s*0\s*$",
            msg=(
                "Checkout de .architecture-registry-guard deve definir 'fetch-depth: 0' "
                "para que _is_rev_at_least_min (git merge-base --is-ancestor) funcione "
                "quando repositórios satélites pinarem SHA > min_guard_workflow_rev.\n" + step_body
            ),
        )

    def test_rejects_git_suffix_in_cargo_toml_and_duplicate_crates_in_cargo_lock(self) -> None:
        """Rejeita fail-closed sufixo .git em URLs rafael-arkhe/* e crates duplicados em Cargo.lock."""
        rev_a = "1" * 40
        rev_b = "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "arkhe-os"
            (repo_root / "crates" / "arkhe-os-wormgraph").mkdir(parents=True)

            # 1. Cargo.toml com sufixo .git em workspace.dependencies e dependência direta deve falhar.
            (repo_root / "Cargo.toml").write_text(
                "[workspace]\n"
                'members = ["crates/arkhe-os-wormgraph"]\n\n'
                "[workspace.dependencies]\n"
                f'arkhe-core = {{ git = "https://github.com/rafael-arkhe/arkhe-chain.git", rev = "{rev_a}" }}\n'
                f'arkhe-telemetry = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{rev_a}" }}\n',
                encoding="utf-8",
            )
            (repo_root / "crates" / "arkhe-os-wormgraph" / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-os-wormgraph"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                f'arkhe-wormgraph = {{ git = "https://github.com/rafael-arkhe/arkhe-chain.git/", rev = "{rev_a}" }}\n',
                encoding="utf-8",
            )

            url_errors = check_architecture_registry.validate_canonical_cargo_git_urls(
                repo_root, "rafael-arkhe/arkhe-os"
            )
            self.assertTrue(
                any("arkhe-core" in err and ".git" in err for err in url_errors),
                msg=url_errors,
            )
            self.assertTrue(
                any("arkhe-wormgraph" in err and ".git" in err for err in url_errors),
                msg=url_errors,
            )
            self.assertFalse(
                any("arkhe-telemetry" in err for err in url_errors),
                msg=url_errors,
            )

            # 2. Cargo.lock com duplicatas de arkhe-core (.git vs sem .git) e arkhe-telemetry (2 SHAs) deve falhar.
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-core"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-core"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain.git?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-telemetry"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-telemetry"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_b}#{rev_b}"\n',
                encoding="utf-8",
            )
            registry = check_architecture_registry.load_registry(REGISTRY_PATH)
            lock_errors = check_architecture_registry.validate_cargo_lock_duplicate_crates(
                repo_root, "rafael-arkhe/arkhe-os", registry=registry
            )
            self.assertTrue(
                any("arkhe-core" in err and ".git" in err for err in lock_errors),
                msg=lock_errors,
            )
            self.assertTrue(
                any("arkhe-core" in err and "duplicado" in err.lower() for err in lock_errors),
                msg=lock_errors,
            )
            self.assertTrue(
                any("arkhe-telemetry" in err and "duplicado" in err.lower() for err in lock_errors),
                msg=lock_errors,
            )

            # 3. Transição Wave 2 registrada em [deprecated_duplicates] (arkhe-tee: arkhe + arkhe-chain)
            # é permitida com no máximo 1 entrada por repositório, mas 2 SHAs do mesmo repo falham.
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-tee"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-tee"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_b}#{rev_b}"\n',
                encoding="utf-8",
            )
            wave2_ok_errors = check_architecture_registry.validate_cargo_lock_duplicate_crates(
                repo_root, "rafael-arkhe/quadratic-agi", registry=registry
            )
            self.assertEqual(wave2_ok_errors, [], msg=wave2_ok_errors)

            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-tee"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-tee"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe?rev={rev_b}#{rev_b}"\n',
                encoding="utf-8",
            )
            wave2_same_repo_errors = (
                check_architecture_registry.validate_cargo_lock_duplicate_crates(
                    repo_root, "rafael-arkhe/quadratic-agi", registry=registry
                )
            )
            self.assertTrue(
                any(
                    "arkhe-tee" in err and "duplicado" in err.lower()
                    for err in wave2_same_repo_errors
                ),
                msg=wave2_same_repo_errors,
            )

            # 4. Após remover .git e deduplicar Cargo.lock, ambas as validações passam limpas.
            (repo_root / "Cargo.toml").write_text(
                "[workspace]\n"
                'members = ["crates/arkhe-os-wormgraph"]\n\n'
                "[workspace.dependencies]\n"
                f'arkhe-core = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{rev_a}" }}\n'
                f'arkhe-telemetry = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{rev_a}" }}\n',
                encoding="utf-8",
            )
            (repo_root / "crates" / "arkhe-os-wormgraph" / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-os-wormgraph"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                f'arkhe-wormgraph = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{rev_a}" }}\n',
                encoding="utf-8",
            )
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-core"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-telemetry"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                check_architecture_registry.validate_canonical_cargo_git_urls(
                    repo_root, "rafael-arkhe/arkhe-os"
                ),
                [],
            )
            self.assertEqual(
                check_architecture_registry.validate_cargo_lock_duplicate_crates(
                    repo_root, "rafael-arkhe/arkhe-os", registry=registry
                ),
                [],
            )

    def test_cargo_lock_rejects_multiple_shas_per_source_repo(self) -> None:
        """Falha fechado quando Cargo.lock resolve >1 SHA distinto para o mesmo repo rafael-arkhe/*."""
        rev_a = "a" * 40
        rev_b = "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "arkhe"
            repo_root.mkdir(parents=True)
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-federation-proto"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-l10n"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_b}#{rev_b}"\n',
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_cargo_lock_duplicate_crates(
                repo_root, "rafael-arkhe/arkhe"
            )
            self.assertTrue(
                any(
                    "rafael-arkhe/arkhe-chain" in err and rev_a[:12] in err and rev_b[:12] in err
                    for err in errors
                ),
                msg=errors,
            )

            # Após convergir todos os crates de rafael-arkhe/arkhe-chain para o mesmo SHA, passa limpo.
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-federation-proto"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n\n'
                "[[package]]\n"
                'name = "arkhe-l10n"\n'
                'version = "0.1.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe-chain?rev={rev_a}#{rev_a}"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                check_architecture_registry.validate_cargo_lock_duplicate_crates(
                    repo_root, "rafael-arkhe/arkhe"
                ),
                [],
            )

    def test_cargo_lock_rejects_local_and_git_duplicate_crate(self) -> None:
        """Falha fechado quando Cargo.lock mistura entrada local (sem source) e entrada git+ do mesmo crate."""
        rev_a = "c" * 40
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "arkhe"
            repo_root.mkdir(parents=True)
            (repo_root / "Cargo.lock").write_text(
                "version = 4\n\n"
                "[[package]]\n"
                'name = "arkhe-mmr"\n'
                'version = "0.3.0"\n\n'
                "[[package]]\n"
                'name = "arkhe-mmr"\n'
                'version = "0.3.0"\n'
                f'source = "git+https://github.com/rafael-arkhe/arkhe?rev={rev_a}#{rev_a}"\n',
                encoding="utf-8",
            )
            errors = check_architecture_registry.validate_cargo_lock_duplicate_crates(
                repo_root, "rafael-arkhe/arkhe"
            )
            self.assertTrue(
                any(
                    "arkhe-mmr" in err and "local" in err.lower() and "git" in err.lower()
                    for err in errors
                ),
                msg=errors,
            )

            # Após eliminar a cópia Git via [patch], restando apenas o crate local, passa limpo.
            (repo_root / "Cargo.lock").write_text(
                'version = 4\n\n[[package]]\nname = "arkhe-mmr"\nversion = "0.3.0"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                check_architecture_registry.validate_cargo_lock_duplicate_crates(
                    repo_root, "rafael-arkhe/arkhe"
                ),
                [],
            )

    def test_cli_main_resolves_canonical_repo_root_for_satellite_arkhe_core_ancestry(self) -> None:
        """Executa main() para satélite quadratic-agi resolvendo canonical_repo_root via --upstream-repo-dir e .git do registro."""
        import contextlib
        import io
        import json

        git_env = {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            canonical_root = tmp_path / "arkhe-chain-checkout"
            canonical_root.mkdir()
            subprocess.run(
                ["git", "-C", str(canonical_root), "init", "-b", "main"],
                check=True,
                capture_output=True,
            )

            def _commit(content: str, msg: str) -> str:
                (canonical_root / "README.md").write_text(content, encoding="utf-8")
                subprocess.run(
                    ["git", "-C", str(canonical_root), "add", "README.md"],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    ["git", "-C", str(canonical_root), "commit", "-m", msg],
                    check=True,
                    capture_output=True,
                    env=git_env,
                )
                return subprocess.check_output(
                    ["git", "-C", str(canonical_root), "rev-parse", "HEAD"],
                    text=True,
                ).strip()

            older_rev = _commit("older\n", "older")
            min_core_rev = _commit("min\n", "min")
            descendant_rev = _commit("descendant\n", "descendant")
            orphan_rev = "deadbeef" * 5

            # Preparar satélite rafael-arkhe/quadratic-agi com locales e docs/ARCHITECTURE.md válidos.
            sat_root = tmp_path / "quadratic-agi"
            (sat_root / "locales").mkdir(parents=True)
            (sat_root / "docs").mkdir(parents=True)

            pt_catalog: dict[str, str] = {}
            en_catalog: dict[str, str] = {}
            arch_lines = [check_architecture_registry.ARCH_SECTION_START, ""]
            for inv_id in check_architecture_registry.EXPECTED_INVARIANT_IDS:
                pt_catalog[f"invariant.{inv_id}.title"] = f"Título {inv_id}"
                pt_catalog[f"invariant.{inv_id}.description"] = f"Descrição {inv_id}"
                en_catalog[f"invariant.{inv_id}.title"] = f"Title {inv_id}"
                en_catalog[f"invariant.{inv_id}.description"] = f"Description {inv_id}"
                arch_lines.append(f"- **{inv_id} (Nome)**: Descrição canônica.")
            arch_section = "\n".join(arch_lines) + "\n"
            arch_full = (
                arch_section + check_architecture_registry.ARCH_SECTION_END_MARKER + "\nFim.\n"
            )

            (sat_root / "locales/pt-BR.json").write_text(
                json.dumps(pt_catalog, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            (sat_root / "locales/en-US.json").write_text(
                json.dumps(en_catalog, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            (sat_root / "docs/ARCHITECTURE.md").write_text(arch_full, encoding="utf-8")

            pt_sha = check_architecture_registry.canonical_json_sha256(pt_catalog)
            en_sha = check_architecture_registry.canonical_json_sha256(en_catalog)
            arch_sha = hashlib.sha256(arch_section.encode("utf-8")).hexdigest()

            registry_file = canonical_root / "architecture-registry.toml"
            registry_file.write_text(
                "[registry]\n"
                "schema_version = 1\n"
                'canonical_source = "rafael-arkhe/arkhe-chain"\n'
                'canonical_registry_path = "architecture-registry.toml"\n\n'
                "[toolchain.solidity]\n"
                'foundry_version = "v1.0.0"\n'
                f'foundry_sha256 = "{"b" * 64}"\n'
                'solc_version = "0.8.28"\n'
                'evm_version = "cancun"\n\n'
                "[reserved_solidity_subtrees.core]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "contracts"\n\n'
                "[reserved_solidity_contracts.Dummy]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_subtree = "contracts"\n'
                'canonical_path = "contracts/Dummy.sol"\n\n'
                "[reserved_crates.arkhe-core]\n"
                'owner_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "kernel/arkhe-core"\n'
                f'min_rev = "{min_core_rev}"\n\n'
                '[workspaces."rafael-arkhe/quadratic-agi"]\n'
                'root = "."\n'
                "ci_workflows = []\n"
                "exceptions = []\n\n"
                "[constitutional_manifest]\n"
                'version = "1.0.0"\n'
                'canonical_repo = "rafael-arkhe/arkhe-chain"\n'
                'canonical_path = "formal/constitutional_invariants.json"\n'
                f'sha256 = "{"a" * 64}"\n'
                f'pt_br_invariants_sha256 = "{pt_sha}"\n'
                f'en_us_invariants_sha256 = "{en_sha}"\n'
                f'architecture_spec_sha256 = "{arch_sha}"\n'
                f'min_arkhe_core_rev = "{min_core_rev}"\n',
                encoding="utf-8",
            )

            def _write_cargo(rev: str) -> None:
                (sat_root / "Cargo.toml").write_text(
                    '[package]\nname = "quadratic-agi-consumer"\nversion = "0.1.0"\n\n'
                    "[dependencies]\n"
                    'arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain", '
                    f'rev = "{rev}" }}\n',
                    encoding="utf-8",
                )

            def _run_main(extra_args: list[str]) -> tuple[int, str, str]:
                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = check_architecture_registry.main(
                        [
                            "--repo-root",
                            str(sat_root),
                            "--repo",
                            "rafael-arkhe/quadratic-agi",
                            "--registry",
                            str(registry_file),
                            *extra_args,
                        ]
                    )
                return rc, out.getvalue(), err.getvalue()

            # 1. Descendente válido de min_arkhe_core_rev com --upstream-repo-dir deve passar (EXIT=0).
            _write_cargo(descendant_rev)
            rc_ok, _out_ok, err_ok = _run_main(
                ["--upstream-repo-dir", f"rafael-arkhe/arkhe-chain={canonical_root}"]
            )
            self.assertEqual(rc_ok, 0, msg=err_ok)

            # 2. Descendente válido também deve passar apenas com .git em registry_path.parent (sem --upstream-repo-dir).
            rc_fallback, _out_fb, err_fb = _run_main([])
            self.assertEqual(rc_fallback, 0, msg=err_fb)

            # 3. Revisões não-descendente (older_rev) e órfã (orphan_rev) devem falhar fechado (EXIT=1).
            for label, bad_rev in (("nao-descendente", older_rev), ("orfao", orphan_rev)):
                with self.subTest(case=label):
                    _write_cargo(bad_rev)
                    rc_bad, _out_bad, err_bad = _run_main(
                        ["--upstream-repo-dir", f"rafael-arkhe/arkhe-chain={canonical_root}"]
                    )
                    self.assertEqual(rc_bad, 1, msg=f"Esperado EXIT=1 para {label}")
                    self.assertIn("pino obsoleto ou divergente de arkhe-core", err_bad)

    def test_datatables_src_registry_contract_and_fail_closed_guards(self) -> None:
        """Valida contrato canônico de rafael-arkhe/DataTablesSrc e bloqueios fail-closed (sem workspace Rust e sem Solidity)."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        min_guard_rev = registry["registry"]["min_guard_workflow_rev"]

        # 1. Contrato canônico em [repositories.datatables-src] e [workspaces."rafael-arkhe/DataTablesSrc"].
        repo_spec = registry.get("repositories", {}).get("datatables-src")
        self.assertIsNotNone(repo_spec, "Seção [repositories.datatables-src] ausente no registro")
        assert isinstance(repo_spec, dict)
        self.assertEqual(repo_spec["repo"], "rafael-arkhe/DataTablesSrc")
        self.assertEqual(repo_spec["license"], "MIT")
        self.assertEqual(repo_spec["default_branch"], "master")
        self.assertEqual(repo_spec["min_rev"], "a7394b35bf86895c3127e3c2bc7334841cd77f14")
        self.assertIs(repo_spec["solidity_contract_ownership"], False)
        self.assertIs(repo_spec["cosmwasm_contract_ownership"], False)
        self.assertIn("DataTables", repo_spec["role"])

        ws_spec = registry.get("workspaces", {}).get("rafael-arkhe/DataTablesSrc")
        self.assertIsNotNone(
            ws_spec, 'Seção [workspaces."rafael-arkhe/DataTablesSrc"] ausente no registro'
        )
        assert isinstance(ws_spec, dict)
        self.assertIs(ws_spec.get("has_rust_workspace"), False)
        self.assertEqual(ws_spec.get("exceptions", []), [])

        # 2. Repositório JS/TS puro sem Cargo.toml (com .github/workflows/architecture-registry-guard.yml) passa limpo (EXIT=0).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "DataTablesSrc"
            root.mkdir(parents=True)
            (root / "package.json").write_text('{"name": "datatables.net"}\n', encoding="utf-8")
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "architecture-registry-guard.yml").write_text(
                "name: Guarda do Registro Arquitetural Canônico\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  canonical-registry-guard:\n"
                f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{min_guard_rev}\n"
                "    with:\n"
                "      repo: rafael-arkhe/DataTablesSrc\n"
                f"      registry_ref: {min_guard_rev}\n",
                encoding="utf-8",
            )

            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = check_architecture_registry.main(
                    [
                        "--repo-root",
                        str(root),
                        "--repo",
                        "rafael-arkhe/DataTablesSrc",
                        "--registry",
                        str(REGISTRY_PATH),
                    ]
                )
            self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())

            # 3. Caso negativo: remover [repositories.datatables-src] deve falhar fechado em validate_repository.
            reg_raw = REGISTRY_PATH.read_text(encoding="utf-8")
            removed_repo_reg = Path(tmp) / "missing-datatables-registry.toml"
            removed_text = re.sub(
                r"\[repositories\.datatables-src\]\n(?:[^\[]*\n)*",
                "",
                reg_raw,
                count=1,
            )
            self.assertNotIn("[repositories.datatables-src]", removed_text)
            removed_repo_reg.write_text(removed_text, encoding="utf-8")
            missing_repo_errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/DataTablesSrc", removed_repo_reg
            )
            self.assertTrue(
                any(
                    "rafael-arkhe/DataTablesSrc" in e and "ausente da seção [repositories]" in e
                    for e in missing_repo_errors
                ),
                msg=missing_repo_errors,
            )

            # 4a. Caso negativo: violação de solidity_contract_ownership = false via arquivo .sol deve falhar fechado.
            sol_dir = root / "contracts"
            sol_dir.mkdir(parents=True)
            sol_file = sol_dir / "Rogue.sol"
            sol_file.write_text("pragma solidity 0.8.28;\ncontract Rogue {}\n", encoding="utf-8")
            sol_errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/DataTablesSrc", REGISTRY_PATH
            )
            self.assertTrue(
                any("Arquivo Solidity (.sol) proibido" in e for e in sol_errors),
                msg=sol_errors,
            )
            sol_file.unlink()
            sol_dir.rmdir()

            # 4b. Caso negativo: atribuir subárvore Solidity a DataTablesSrc com solidity_contract_ownership = false falha fechado em load_registry.
            bad_sol_owner_reg = Path(tmp) / "bad-sol-owner-registry.toml"
            bad_sol_owner_reg.write_text(
                reg_raw
                + "\n[reserved_solidity_subtrees.rogue-datatables]\n"
                + 'owner_repo = "rafael-arkhe/DataTablesSrc"\n'
                + 'canonical_path = "contracts"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as sol_ctx:
                check_architecture_registry.load_registry(bad_sol_owner_reg)
            self.assertIn("solidity_contract_ownership = false", str(sol_ctx.exception))

            # 5a. Caso negativo: adicionar Cargo.toml (crate ou workspace) em repo com has_rust_workspace = false falha fechado.
            cargo_file = root / "Cargo.toml"
            cargo_file.write_text(
                '[package]\nname = "rogue-datatables-crate"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            crate_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/DataTablesSrc", registry
            )
            self.assertTrue(
                any("has_rust_workspace = false" in e and "Cargo.toml" in e for e in crate_errors),
                msg=crate_errors,
            )
            cargo_file.write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            ws_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/DataTablesSrc", registry
            )
            self.assertTrue(
                any(
                    "has_rust_workspace = false" in e and "Workspace Cargo" in e for e in ws_errors
                ),
                msg=ws_errors,
            )
            cargo_file.unlink()

            # 5b. Sem relaxamento para repos Rust: repo Rust (padrão has_rust_workspace = true) sem Cargo.toml continua falhando fechado.
            rust_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/arkhe-os", registry
            )
            self.assertTrue(
                any("Workspace registrado ./Cargo.toml ausente" in e for e in rust_errors),
                msg=rust_errors,
            )

            # 5c. Caso negativo: declaração inconsistente has_rust_workspace = false + root = "." falha fechado em load_registry.
            inconsistent_ws_reg = Path(tmp) / "inconsistent-ws-registry.toml"
            inconsistent_ws_reg.write_text(
                reg_raw.replace(
                    '[workspaces."rafael-arkhe/DataTablesSrc"]\nhas_rust_workspace = false',
                    '[workspaces."rafael-arkhe/DataTablesSrc"]\nhas_rust_workspace = false\nroot = "."',
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ws_ctx:
                check_architecture_registry.load_registry(inconsistent_ws_reg)
            self.assertIn("has_rust_workspace = false", str(ws_ctx.exception))

    def test_lmcache_registry_contract_and_fail_closed_guards(self) -> None:
        """Valida contrato canônico de rafael-arkhe/LMCache e bloqueios fail-closed (sem workspace Rust, com exceções PyO3 e sem Solidity/CosmWasm)."""
        registry = check_architecture_registry.load_registry(REGISTRY_PATH)
        min_guard_rev = registry["registry"]["min_guard_workflow_rev"]

        # 1. Contrato canônico em [repositories.lmcache] e [workspaces."rafael-arkhe/LMCache"].
        repo_spec = registry.get("repositories", {}).get("lmcache")
        self.assertIsNotNone(repo_spec, "Seção [repositories.lmcache] ausente no registro")
        assert isinstance(repo_spec, dict)
        self.assertEqual(repo_spec["repo"], "rafael-arkhe/LMCache")
        self.assertEqual(repo_spec["license"], "Apache-2.0")
        self.assertEqual(repo_spec["default_branch"], "dev")
        self.assertEqual(repo_spec["min_rev"], "70319cd4585d6e40c43e612d6c860c7339c398ae")
        self.assertIs(repo_spec["solidity_contract_ownership"], False)
        self.assertIs(repo_spec["cosmwasm_contract_ownership"], False)
        self.assertIn("KV-cache", repo_spec["role"])

        ws_spec = registry.get("workspaces", {}).get("rafael-arkhe/LMCache")
        self.assertIsNotNone(
            ws_spec, 'Seção [workspaces."rafael-arkhe/LMCache"] ausente no registro'
        )
        assert isinstance(ws_spec, dict)
        self.assertIs(ws_spec.get("has_rust_workspace"), False)
        self.assertEqual(ws_spec.get("ci_workflows", []), [])
        exceptions = ws_spec.get("exceptions", [])
        self.assertEqual(
            {exc["path"] for exc in exceptions},
            {"rust/core", "rust/raw_block"},
        )
        self.assertTrue(
            all(exc.get("ci_workflow") == ".github/workflows/test.yml" for exc in exceptions),
            msg=exceptions,
        )

        # 2. Repositório LMCache com extensões PyO3 registradas e architecture-registry-guard.yml passa limpo (EXIT=0).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "LMCache"
            root.mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nname = "lmcache"\n', encoding="utf-8")
            for rel_dir, pkg_name in (
                ("rust/core", "lmcache-rust-core"),
                ("rust/raw_block", "lmcache_rust_raw_block_io"),
            ):
                crate_dir = root / rel_dir
                crate_dir.mkdir(parents=True)
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{pkg_name}"\nversion = "0.0.1"\nedition = "2021"\n',
                    encoding="utf-8",
                )
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "test.yml").write_text(
                "name: Tests\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  rust:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: cargo test --manifest-path rust/core/Cargo.toml\n"
                "      - run: cargo test --manifest-path rust/raw_block/Cargo.toml\n",
                encoding="utf-8",
            )
            (wf_dir / "architecture-registry-guard.yml").write_text(
                "name: Guarda do Registro Arquitetural Canônico\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  canonical-registry-guard:\n"
                f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{min_guard_rev}\n"
                "    with:\n"
                "      repo: rafael-arkhe/LMCache\n"
                f"      registry_ref: {min_guard_rev}\n",
                encoding="utf-8",
            )

            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = check_architecture_registry.main(
                    [
                        "--repo-root",
                        str(root),
                        "--repo",
                        "rafael-arkhe/LMCache",
                        "--registry",
                        str(REGISTRY_PATH),
                    ]
                )
            self.assertEqual(rc, 0, msg=out.getvalue() + err.getvalue())

            # 3a. Caso negativo: remover [repositories.lmcache] falha fechado em validate_repository.
            reg_raw = REGISTRY_PATH.read_text(encoding="utf-8")
            removed_repo_reg = Path(tmp) / "missing-lmcache-repo-registry.toml"
            removed_repo_text = re.sub(
                r"\[repositories\.lmcache\]\n(?:[^\[]*\n)*",
                "",
                reg_raw,
                count=1,
            )
            self.assertNotIn("[repositories.lmcache]", removed_repo_text)
            removed_repo_reg.write_text(removed_repo_text, encoding="utf-8")
            missing_repo_errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/LMCache", removed_repo_reg
            )
            self.assertTrue(
                any(
                    "rafael-arkhe/LMCache" in e and "ausente da seção [repositories]" in e
                    for e in missing_repo_errors
                ),
                msg=missing_repo_errors,
            )

            # 3b. Caso negativo: remover [workspaces."rafael-arkhe/LMCache"] falha fechado em validate_workspaces.
            removed_ws_reg = Path(tmp) / "missing-lmcache-ws-registry.toml"
            removed_ws_text = re.sub(
                r'\[workspaces\."rafael-arkhe/LMCache"\][\s\S]*?(?=\n\[workspaces\."(?!rafael-arkhe/LMCache"))',
                "",
                reg_raw,
                count=1,
            )
            self.assertNotIn('[workspaces."rafael-arkhe/LMCache"]', removed_ws_text)
            self.assertNotIn('[[workspaces."rafael-arkhe/LMCache".exceptions]]', removed_ws_text)
            removed_ws_reg.write_text(removed_ws_text, encoding="utf-8")
            missing_ws_registry = check_architecture_registry.load_registry(removed_ws_reg)
            missing_ws_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/LMCache", missing_ws_registry
            )
            self.assertTrue(
                any('[workspaces."rafael-arkhe/LMCache"] ausente' in e for e in missing_ws_errors),
                msg=missing_ws_errors,
            )

            # 4a. Caso negativo: arquivo .sol proibido em LMCache (solidity_contract_ownership = false).
            sol_dir = root / "contracts"
            sol_dir.mkdir(parents=True)
            sol_file = sol_dir / "Rogue.sol"
            sol_file.write_text("pragma solidity 0.8.28;\ncontract Rogue {}\n", encoding="utf-8")
            sol_errors = check_architecture_registry.validate_repository(
                root, "rafael-arkhe/LMCache", REGISTRY_PATH
            )
            self.assertTrue(
                any("Arquivo Solidity (.sol) proibido" in e for e in sol_errors),
                msg=sol_errors,
            )
            sol_file.unlink()
            sol_dir.rmdir()

            # 4b. Caso negativo: atribuir subárvore Solidity ou contrato CosmWasm a LMCache falha fechado em load_registry.
            bad_sol_owner_reg = Path(tmp) / "bad-lmcache-sol-owner.toml"
            bad_sol_owner_reg.write_text(
                reg_raw
                + "\n[reserved_solidity_subtrees.rogue-lmcache]\n"
                + 'owner_repo = "rafael-arkhe/LMCache"\n'
                + 'canonical_path = "contracts"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as sol_ctx:
                check_architecture_registry.load_registry(bad_sol_owner_reg)
            self.assertIn("solidity_contract_ownership = false", str(sol_ctx.exception))

            bad_cw_owner_reg = Path(tmp) / "bad-lmcache-cw-owner.toml"
            bad_cw_owner_reg.write_text(
                reg_raw
                + "\n[reserved_cosmwasm_contracts.rogue-lmcache-cw]\n"
                + 'owner_repo = "rafael-arkhe/LMCache"\n'
                + 'canonical_path = "contracts/cw"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as cw_ctx:
                check_architecture_registry.load_registry(bad_cw_owner_reg)
            self.assertIn("cosmwasm_contract_ownership = false", str(cw_ctx.exception))

            # 5a. Caso negativo: Cargo.toml não registrado ou [workspace] em LMCache falha fechado.
            rogue_dir = root / "rust/rogue"
            rogue_dir.mkdir(parents=True)
            rogue_cargo = rogue_dir / "Cargo.toml"
            rogue_cargo.write_text(
                '[package]\nname = "rogue-lmcache-crate"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            crate_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/LMCache", registry
            )
            self.assertTrue(
                any(
                    "rust/rogue/Cargo.toml" in e and "has_rust_workspace = false" in e
                    for e in crate_errors
                ),
                msg=crate_errors,
            )
            rogue_cargo.unlink()
            rogue_dir.rmdir()

            root_ws_cargo = root / "Cargo.toml"
            root_ws_cargo.write_text('[workspace]\nmembers = ["rust/core"]\n', encoding="utf-8")
            ws_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/LMCache", registry
            )
            self.assertTrue(
                any(
                    "Workspace Cargo" in e and "has_rust_workspace = false" in e for e in ws_errors
                ),
                msg=ws_errors,
            )
            root_ws_cargo.unlink()

            # 5b. Caso negativo: remover crate isolado registrado falha fechado.
            core_cargo = root / "rust/core/Cargo.toml"
            core_cargo_backup = core_cargo.read_text(encoding="utf-8")
            core_cargo.unlink()
            missing_crate_errors = check_architecture_registry.validate_workspaces(
                root, "rafael-arkhe/LMCache", registry
            )
            self.assertTrue(
                any("rust/core/Cargo.toml ausente" in e for e in missing_crate_errors),
                msg=missing_crate_errors,
            )
            core_cargo.write_text(core_cargo_backup, encoding="utf-8")

            # 5c. Caso negativo: has_rust_workspace = false + root = "." ou exceção malformada falha fechado em load_registry.
            inconsistent_ws_reg = Path(tmp) / "inconsistent-lmcache-ws.toml"
            inconsistent_ws_reg.write_text(
                reg_raw.replace(
                    '[workspaces."rafael-arkhe/LMCache"]\nhas_rust_workspace = false',
                    '[workspaces."rafael-arkhe/LMCache"]\nhas_rust_workspace = false\nroot = "."',
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ws_ctx:
                check_architecture_registry.load_registry(inconsistent_ws_reg)
            self.assertIn("has_rust_workspace = false", str(ws_ctx.exception))

            bad_exc_reg = Path(tmp) / "bad-lmcache-exc.toml"
            bad_exc_reg.write_text(
                reg_raw.replace(
                    'path = "rust/core"',
                    'path = "../escape"',
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as exc_ctx:
                check_architecture_registry.load_registry(bad_exc_reg)
            self.assertIn("path inválido", str(exc_ctx.exception))

    def test_strict_anchor_regexes_reject_trailing_newline(self) -> None:
        """Garante que SHA256_RE, GIT_REV_RE, ISO_DATE_RE e SEMVER_TAG_RE rejeitam \\n final."""
        cases = [
            ("SHA256_RE", check_architecture_registry.SHA256_RE, "a" * 64),
            ("GIT_REV_RE", check_architecture_registry.GIT_REV_RE, "b" * 40),
            ("ISO_DATE_RE", check_architecture_registry.ISO_DATE_RE, "2026-12-31"),
            ("SEMVER_TAG_RE", check_architecture_registry.SEMVER_TAG_RE, "v1.2.3-rc.1"),
        ]
        for name, pattern, valid_value in cases:
            with self.subTest(regex=name):
                self.assertIsNotNone(pattern.fullmatch(valid_value))
                self.assertIsNone(
                    pattern.match(valid_value + "\n"),
                    msg=f"{name}.match() deveria rejeitar quebra de linha final",
                )
                self.assertIsNone(
                    pattern.fullmatch(valid_value + "\n"),
                    msg=f"{name}.fullmatch() deveria rejeitar quebra de linha final",
                )

    def test_ast_guard_forbids_dollar_anchor_match_in_check_architecture_registry(self) -> None:
        """Guarda AST: proíbe regexes de digest/SHA/hex/ancoradas com `$` combinadas com `.match()`."""
        vulnerable_digest = (
            "import re\n"
            'SHA256_RE = re.compile(r"^[0-9a-f]{64}$")\n'
            "def ok(v: str) -> bool:\n"
            "    return bool(SHA256_RE.match(v))\n"
        )
        vulnerable_inline = (
            "import re\n"
            "def ok(v: str) -> bool:\n"
            '    return bool(re.compile(r"^[0-9a-f]{40}$").match(v))\n'
        )
        vulnerable_digest_compile_only = (
            "import re\n"
            'PREREG_HEX_RE = re.compile(r"^[0-9a-f]+$")\n'
            "def ok(v: str) -> bool:\n"
            "    return bool(PREREG_HEX_RE.fullmatch(v))\n"
        )
        safe_snippet = (
            "import re\n"
            'SHA256_RE = re.compile(r"\\A[0-9a-f]{64}\\Z", re.ASCII)\n'
            'ML_RE = re.compile(r"^[0-9a-f]{64}$", re.MULTILINE)\n'
            "def ok(v: str) -> bool:\n"
            "    return SHA256_RE.fullmatch(v) is not None and bool(ML_RE.match(v))\n"
        )

        self.assertTrue(
            _find_unsafe_regex_dollar_match_in_source(
                vulnerable_digest, filename="vulnerable_digest.py"
            )
        )
        self.assertTrue(
            _find_unsafe_regex_dollar_match_in_source(
                vulnerable_inline, filename="vulnerable_inline.py"
            )
        )
        self.assertTrue(
            _find_unsafe_regex_dollar_match_in_source(
                vulnerable_digest_compile_only, filename="vulnerable_digest_compile_only.py"
            )
        )
        self.assertEqual(
            _find_unsafe_regex_dollar_match_in_source(safe_snippet, filename="safe_snippet.py"),
            [],
        )

        script_source = SCRIPT_PATH.read_text(encoding="utf-8")
        violations = _find_unsafe_regex_dollar_match_in_source(
            script_source, filename=str(SCRIPT_PATH)
        )
        self.assertEqual(
            violations,
            [],
            msg=(
                "Encontradas regexes vulneráveis com âncora `$` e/ou `.match()` em "
                f"{SCRIPT_PATH.name}: {violations}"
            ),
        )

    def test_prereg_and_registry_reject_trailing_newline_non_strict_hex_and_non_f01_json(
        self,
    ) -> None:
        """Testes negativos comportamentais: rejeita `\\n` final, hex permissivo e JSON não-F0.1."""
        valid_sha256 = "a" * 64
        valid_git_rev = "b" * 40
        valid_pubkey = "c" * 64
        valid_sig = "d" * 128
        valid_utc = "2026-12-20T12:00:00Z"

        # 1. Regexes ancoradas devem rejeitar '\n' final tanto em .match() quanto em .fullmatch().
        for regex_name, good_val in (
            ("SHA256_RE", valid_sha256),
            ("GIT_REV_RE", valid_git_rev),
            ("ISO_DATE_RE", "2026-12-20"),
            ("SEMVER_TAG_RE", "v1.2.3"),
            ("PREREG_HEX_RE", valid_pubkey),
            ("PREREG_ISO_UTC_RE", valid_utc),
        ):
            pattern = getattr(check_architecture_registry, regex_name)
            with self.subTest(regex=regex_name):
                self.assertIsNotNone(pattern.fullmatch(good_val))
                self.assertIsNone(pattern.match(good_val + "\n"))
                self.assertIsNone(pattern.fullmatch(good_val + "\n"))

        # 2. _is_valid_nonzero_sha256 rejeita '\n' final, zeros, maiúsculas e whitespace.
        self.assertTrue(check_architecture_registry._is_valid_nonzero_sha256(valid_sha256))
        for bad_sha in (
            valid_sha256 + "\n",
            "0" * 64,
            "A" * 64,
            " " + valid_sha256,
            valid_sha256 + " ",
            "a" * 63,
        ):
            with self.subTest(bad_sha=bad_sha):
                self.assertFalse(check_architecture_registry._is_valid_nonzero_sha256(bad_sha))

        # 3. _verify_prereg_ed25519_signature rejeita whitespace / '\n' / maiúsculas em hex e digest.
        for bad_pk, bad_sig, bad_digest in (
            (valid_pubkey + "\n", valid_sig, valid_sha256),
            ("cc " * 32, valid_sig, valid_sha256),
            (valid_pubkey.upper(), valid_sig, valid_sha256),
            (valid_pubkey, valid_sig + "\n", valid_sha256),
            (valid_pubkey, "dd " * 64, valid_sha256),
            (valid_pubkey, valid_sig, valid_sha256 + "\n"),
            (valid_pubkey, valid_sig, "0" * 64),
        ):
            with self.subTest(bad_ed25519=(bad_pk[:8], bad_sig[:8], bad_digest[:8])):
                self.assertFalse(
                    check_architecture_registry._verify_prereg_ed25519_signature(
                        bad_pk, bad_sig, bad_digest
                    )
                )

        # 4. parse_prereg_protocol_manifest rejeita JSON fora da disciplina F0.1 (duplicadas, NFC, NaN/Inf).
        def _valid_manifest_dict() -> dict[str, object]:
            payload = {
                "schema_version": check_architecture_registry.PREREG_PROTOCOL_MANIFEST_SCHEMA,
                "protocol_id": "acal-f01-test-v1",
                "status": "locked",
                "locked_files": {"docs/proto.md": valid_sha256},
                "supersedes_manifest_sha256": None,
                "signed_commit_sha": valid_git_rev,
            }
            digest = check_architecture_registry.compute_prereg_manifest_digest(payload)
            return {
                **payload,
                "manifest_sha256": digest,
                "signature": {
                    "signature_scheme": "cosign-oidc-bundle-v0.3",
                    "signer_pubkey_hex": valid_pubkey,
                    "signature_hex": valid_sig,
                    "signed_at_utc": valid_utc,
                },
            }

        base_manifest = _valid_manifest_dict()
        parsed_ok, violations_ok = check_architecture_registry.parse_prereg_protocol_manifest(
            json.dumps(base_manifest), "docs/preregistration/ok.prereg.manifest.json"
        )
        self.assertIsNotNone(parsed_ok, msg=violations_ok)
        self.assertEqual(violations_ok, [])

        # 4a. Chaves JSON duplicadas
        dup_key_raw = (
            '{"schema_version": "arkhe.prereg.protocol.manifest/v1", '
            '"protocol_id": "p1", "protocol_id": "p2", "status": "draft", "locked_files": {}}'
        )
        parsed_dup, viol_dup = check_architecture_registry.parse_prereg_protocol_manifest(
            dup_key_raw, "docs/preregistration/dup.prereg.manifest.json"
        )
        self.assertIsNone(parsed_dup)
        self.assertIn(
            check_architecture_registry.PREREG_MANIFEST_INVALID_JSON,
            {v.code for v in viol_dup},
        )

        # 4b. Colisão de chaves após normalização Unicode NFC ("e\u0301" vs "\u00e9")
        nfc_collision_raw = '{"e\\u0301": 1, "\\u00e9": 2}'
        parsed_nfc, viol_nfc = check_architecture_registry.parse_prereg_protocol_manifest(
            nfc_collision_raw, "docs/preregistration/nfc.prereg.manifest.json"
        )
        self.assertIsNone(parsed_nfc)
        self.assertIn(
            check_architecture_registry.PREREG_MANIFEST_INVALID_JSON,
            {v.code for v in viol_nfc},
        )

        # 4c. Constantes JSON não finitas (NaN / Infinity / overflow IEEE-754)
        for bad_json_literal in ("NaN", "Infinity", "-Infinity", "1e309"):
            with self.subTest(bad_json_literal=bad_json_literal):
                raw_non_finite = f'{{"extra": {bad_json_literal}}}'
                parsed_nf, viol_nf = check_architecture_registry.parse_prereg_protocol_manifest(
                    raw_non_finite, "docs/preregistration/nf.prereg.manifest.json"
                )
                self.assertIsNone(parsed_nf)
                self.assertIn(
                    check_architecture_registry.PREREG_MANIFEST_INVALID_JSON,
                    {v.code for v in viol_nf},
                )

        # 4d. '\n' final e hex inválido nos campos do manifesto
        bad_cases = [
            (
                "locked_files_newline",
                lambda m: m["locked_files"].__setitem__("docs/proto.md", valid_sha256 + "\n"),
                check_architecture_registry.PREREG_MANIFEST_SCHEMA_INVALID,
            ),
            (
                "supersedes_newline",
                lambda m: m.__setitem__("supersedes_manifest_sha256", valid_sha256 + "\n"),
                check_architecture_registry.PREREG_MANIFEST_SCHEMA_INVALID,
            ),
            (
                "signed_commit_sha_newline",
                lambda m: m.__setitem__("signed_commit_sha", valid_git_rev + "\n"),
                check_architecture_registry.PREREG_MANIFEST_SCHEMA_INVALID,
            ),
            (
                "manifest_sha256_newline",
                lambda m: m.__setitem__("manifest_sha256", str(m["manifest_sha256"]) + "\n"),
                check_architecture_registry.PREREG_MANIFEST_DIGEST_MISMATCH,
            ),
            (
                "pubkey_newline",
                lambda m: m["signature"].__setitem__("signer_pubkey_hex", valid_pubkey + "\n"),
                check_architecture_registry.PREREG_SIGNATURE_INVALID,
            ),
            (
                "pubkey_odd_hex",
                lambda m: m["signature"].__setitem__("signer_pubkey_hex", "a" * 63),
                check_architecture_registry.PREREG_SIGNATURE_INVALID,
            ),
            (
                "sig_newline",
                lambda m: m["signature"].__setitem__("signature_hex", valid_sig + "\n"),
                check_architecture_registry.PREREG_SIGNATURE_INVALID,
            ),
            (
                "sig_odd_hex",
                lambda m: m["signature"].__setitem__("signature_hex", "d" * 65),
                check_architecture_registry.PREREG_SIGNATURE_INVALID,
            ),
            (
                "signed_at_utc_newline",
                lambda m: m["signature"].__setitem__("signed_at_utc", valid_utc + "\n"),
                check_architecture_registry.PREREG_SIGNATURE_INVALID,
            ),
        ]
        for case_name, mutator, expected_code in bad_cases:
            with self.subTest(case=case_name):
                mutated = json.loads(json.dumps(base_manifest))
                mutator(mutated)
                parsed_bad, viol_bad = check_architecture_registry.parse_prereg_protocol_manifest(
                    json.dumps(mutated), f"docs/preregistration/{case_name}.prereg.manifest.json"
                )
                self.assertIsNone(parsed_bad)
                self.assertIn(expected_code, {v.code for v in viol_bad}, msg=viol_bad)

        # 5. Delegação SSOT a f01_jcs_core quando disponível e paridade em modo fallback standalone.
        self.assertIsNotNone(
            getattr(check_architecture_registry, "_F01_JCS_CORE", None),
            msg="Quando f01_jcs_core está disponível no repositório, check_architecture_registry deve delegar ao SSOT.",
        )
        for fn_name in (
            "strict_json_loads",
            "is_strict_hex",
            "is_strict_sha256_hex",
            "parse_strict_hex_bytes",
        ):
            fn = getattr(check_architecture_registry, fn_name, None)
            self.assertIsNotNone(fn, msg=f"Helper F0.1 ausente: {fn_name}")
            self.assertTrue(
                fn.__module__.endswith("f01_jcs_core"),
                msg=f"{fn_name} deve delegar a f01_jcs_core, obtido {fn.__module__!r}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            standalone_copy = Path(tmp) / "check_architecture_registry.py"
            standalone_copy.write_bytes(SCRIPT_PATH.read_bytes())
            probe_code = (
                "import importlib.util, sys\n"
                "sys.meta_path.insert(0, type('BlockArkhe', (), {\n"
                "    'find_spec': staticmethod(lambda name, *a, **kw: (_ for _ in ()).throw(ImportError('blocked')) if name.startswith('arkhe_runtime') else None)\n"
                "})())\n"
                f"spec = importlib.util.spec_from_file_location('standalone_reg', {str(standalone_copy)!r})\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "sys.modules['standalone_reg'] = mod\n"
                "spec.loader.exec_module(mod)\n"
                "assert mod._F01_JCS_CORE is None, 'esperado modo fallback standalone'\n"
                "assert not mod._is_valid_nonzero_sha256('a' * 64 + '\\n')\n"
                "assert not mod._is_valid_nonzero_sha256('0' * 64)\n"
                "assert mod._is_valid_nonzero_sha256('a' * 64)\n"
                "assert not mod._verify_prereg_ed25519_signature('c' * 64 + '\\n', 'd' * 128, 'a' * 64)\n"
                "p_dup, v_dup = mod.parse_prereg_protocol_manifest('{\"a\":1,\"a\":2}', 'm.json')\n"
                "assert p_dup is None and any(v.code == mod.PREREG_MANIFEST_INVALID_JSON for v in v_dup)\n"
                "p_nfc, v_nfc = mod.parse_prereg_protocol_manifest('{\"e\\\\u0301\":1,\"\\\\u00e9\":2}', 'm.json')\n"
                "assert p_nfc is None and any(v.code == mod.PREREG_MANIFEST_INVALID_JSON for v in v_nfc)\n"
                "p_nan, v_nan = mod.parse_prereg_protocol_manifest('{\"x\":NaN}', 'm.json')\n"
                "assert p_nan is None and any(v.code == mod.PREREG_MANIFEST_INVALID_JSON for v in v_nan)\n"
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


_DIGEST_REGEX_NAME_TOKENS: tuple[str, ...] = ("SHA", "HEX", "DIGEST", "REV")


def _ast_pattern_has_unescaped_dollar_anchor(pattern: str) -> bool:
    """Retorna True se o padrão regex termina com âncora `$` não escapada."""
    if not pattern.endswith("$"):
        return False
    backslashes = 0
    idx = len(pattern) - 2
    while idx >= 0 and pattern[idx] == "\\":
        backslashes += 1
        idx -= 1
    return (backslashes % 2) == 0


def _ast_extract_str_pattern(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _ast_extract_str_pattern(node.left)
        right = _ast_extract_str_pattern(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _ast_flags_has_multiline(flags_node: ast.AST | None, re_aliases: set[str]) -> bool:
    if flags_node is None:
        return False
    for sub in ast.walk(flags_node):
        if (
            isinstance(sub, ast.Attribute)
            and isinstance(sub.value, ast.Name)
            and sub.value.id in re_aliases
            and sub.attr in {"MULTILINE", "M"}
        ):
            return True
        if isinstance(sub, ast.Name) and sub.id in {"MULTILINE", "M"}:
            return True
    return False


def _ast_extract_dollar_compile_pattern(
    call: ast.Call,
    re_aliases: set[str],
    compile_aliases: set[str],
) -> str | None:
    is_re_compile = (
        isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in re_aliases
        and call.func.attr == "compile"
    ) or (isinstance(call.func, ast.Name) and call.func.id in compile_aliases)
    if not is_re_compile:
        return None
    pattern_arg: ast.AST | None = call.args[0] if call.args else None
    flags_arg: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "pattern" and pattern_arg is None:
            pattern_arg = kw.value
        elif kw.arg == "flags":
            flags_arg = kw.value
    if pattern_arg is None or _ast_flags_has_multiline(flags_arg, re_aliases):
        return None
    pat = _ast_extract_str_pattern(pattern_arg)
    if pat is not None and _ast_pattern_has_unescaped_dollar_anchor(pat):
        return pat
    return None


def _find_unsafe_regex_dollar_match_in_source(
    source: str,
    *,
    filename: str = "<unknown>",
) -> list[tuple[int, str]]:
    """Guarda AST: detecta regexes com âncora `$` combinadas com `.match()` e regexes de digest/SHA com `$` ou `.match()`."""
    tree = ast.parse(source, filename=filename)
    re_aliases: set[str] = {"re"}
    compile_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re":
                    re_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                if alias.name == "compile":
                    compile_aliases.add(alias.asname or alias.name)

    dollar_vars: dict[str, int] = {}
    digest_regex_vars: dict[str, int] = {}
    hits: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        var_name: str | None = None
        call_node: ast.Call | None = None
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            var_name = node.targets[0].id
            call_node = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            var_name = node.target.id
            call_node = node.value
        if var_name is None or call_node is None:
            continue

        is_re_compile = (
            isinstance(call_node.func, ast.Attribute)
            and isinstance(call_node.func.value, ast.Name)
            and call_node.func.value.id in re_aliases
            and call_node.func.attr == "compile"
        ) or (isinstance(call_node.func, ast.Name) and call_node.func.id in compile_aliases)
        if not is_re_compile:
            continue

        pat = _ast_extract_dollar_compile_pattern(call_node, re_aliases, compile_aliases)
        upper_name = var_name.upper()
        is_digest_var = any(tok in upper_name for tok in _DIGEST_REGEX_NAME_TOKENS)
        if is_digest_var:
            digest_regex_vars[var_name] = node.lineno
            if pat is not None:
                hits.append((node.lineno, f"digest-regex-dollar-anchor:{var_name}"))
        if pat is not None:
            dollar_vars[var_name] = node.lineno

    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "match"
        ):
            continue
        target = node.func.value
        if isinstance(target, ast.Name):
            if target.id in dollar_vars:
                hits.append(
                    (node.lineno, f"regex-dollar-match:{target.id}@L{dollar_vars[target.id]}")
                )
            elif target.id in digest_regex_vars:
                hits.append(
                    (node.lineno, f"digest-regex-match:{target.id}@L{digest_regex_vars[target.id]}")
                )
        elif isinstance(target, ast.Call):
            if _ast_extract_dollar_compile_pattern(target, re_aliases, compile_aliases) is not None:
                hits.append((node.lineno, "regex-dollar-match:inline"))

    hits.sort()
    return hits


def test_cli_main_resolves_canonical_repo_root_for_satellite_arkhe_core_ancestry() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_cli_main_resolves_canonical_repo_root_for_satellite_arkhe_core_ancestry"
    ).test_cli_main_resolves_canonical_repo_root_for_satellite_arkhe_core_ancestry()


def test_rejects_git_suffix_in_cargo_toml_and_duplicate_crates_in_cargo_lock() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_rejects_git_suffix_in_cargo_toml_and_duplicate_crates_in_cargo_lock"
    ).test_rejects_git_suffix_in_cargo_toml_and_duplicate_crates_in_cargo_lock()


def test_aaca_canonical_contracts_have_single_definition() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_aaca_canonical_contracts_have_single_definition"
    ).test_aaca_canonical_contracts_have_single_definition()


def test_f1_f6_empirical_eval_modules_registered_canonically() -> None:
    """Ponto de entrada pytest para validação canônica dos módulos F1–F6."""
    CheckArchitectureRegistryTests().test_f1_f6_empirical_eval_modules_registered_canonically()


def test_fails_closed_on_unregistered_mcp_server_or_duplicate_verifier() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_fails_closed_on_unregistered_mcp_server_or_duplicate_verifier"
    ).test_fails_closed_on_unregistered_mcp_server_or_duplicate_verifier()


def test_satellite_architecture_guard_workflows_pin_canonical_reusable_sha() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_satellite_architecture_guard_workflows_pin_canonical_reusable_sha"
    ).test_satellite_architecture_guard_workflows_pin_canonical_reusable_sha()


def test_rejects_bespoke_benchmark_scaffolding_outside_harness() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_rejects_bespoke_benchmark_scaffolding_outside_harness"
    ).test_rejects_bespoke_benchmark_scaffolding_outside_harness()


def test_single_harness_canonical_paths_match_registry() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_single_harness_canonical_paths_match_registry"
    ).test_single_harness_canonical_paths_match_registry()


def test_domain_crate_arkhe_usf_registered_canonically() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_domain_crate_arkhe_usf_registered_canonically"
    ).test_domain_crate_arkhe_usf_registered_canonically()


def test_reusable_architecture_guard_checks_out_canonical_registry_with_full_history() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_reusable_architecture_guard_checks_out_canonical_registry_with_full_history"
    ).test_reusable_architecture_guard_checks_out_canonical_registry_with_full_history()


def test_cargo_lock_rejects_multiple_shas_per_source_repo() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_cargo_lock_rejects_multiple_shas_per_source_repo"
    ).test_cargo_lock_rejects_multiple_shas_per_source_repo()


def test_cargo_lock_rejects_local_and_git_duplicate_crate() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_cargo_lock_rejects_local_and_git_duplicate_crate"
    ).test_cargo_lock_rejects_local_and_git_duplicate_crate()


def test_datatables_src_registry_contract_and_fail_closed_guards() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_datatables_src_registry_contract_and_fail_closed_guards"
    ).test_datatables_src_registry_contract_and_fail_closed_guards()


def test_lmcache_registry_contract_and_fail_closed_guards() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_lmcache_registry_contract_and_fail_closed_guards"
    ).test_lmcache_registry_contract_and_fail_closed_guards()


def test_ast_guard_forbids_dollar_anchor_match_in_check_architecture_registry() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_ast_guard_forbids_dollar_anchor_match_in_check_architecture_registry"
    ).test_ast_guard_forbids_dollar_anchor_match_in_check_architecture_registry()


def test_prereg_and_registry_reject_trailing_newline_non_strict_hex_and_non_f01_json() -> None:
    """Wrapper de nível de módulo para invocação direta via pytest."""
    CheckArchitectureRegistryTests(
        "test_prereg_and_registry_reject_trailing_newline_non_strict_hex_and_non_f01_json"
    ).test_prereg_and_registry_reject_trailing_newline_non_strict_hex_and_non_f01_json()


if __name__ == "__main__":
    unittest.main()
