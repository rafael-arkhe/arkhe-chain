"""Testes automatizados para o validador fail-closed do registro arquitetural canônico."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_architecture_registry as guard  # noqa: E402


def _write_minimal_arkhe_chain(root: Path) -> None:
    """Cria a estrutura mínima canônica de rafael-arkhe/arkhe-chain em um diretório temporário."""
    reserved = [
        ("kernel/arkhe-core", "arkhe-core"),
        ("kernel/arkhe-kernel", "arkhe-kernel"),
        ("governance/arkhe-governance", "arkhe-governance"),
        ("verification/crates/arkhe-verify-core", "arkhe-verify-core"),
        ("evidence/arkhe-wormgraph", "arkhe-wormgraph"),
        ("orchestration/arkhe-runtime", "arkhe-runtime"),
        ("p2p/crates/l4-governance/arkhe-openclaw", "arkhe-openclaw"),
    ]
    for rel, name in reserved:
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


class ArchitectureRegistryFailClosedTests(unittest.TestCase):
    registry_path = ROOT / "architecture-registry.toml"

    def test_repository_passes_main_cli(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = guard.main(
                [
                    "--repo-root",
                    str(ROOT),
                    "--repo",
                    "rafael-arkhe/arkhe-chain",
                    "--registry",
                    str(self.registry_path),
                ]
            )
        self.assertEqual(rc, 0, msg=stdout.getvalue() + stderr.getvalue())

    def test_duplicate_key_cargo_toml_fails_closed_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            broken = root / "crates/broken-dup"
            broken.mkdir(parents=True)
            (broken / "Cargo.toml").write_text(
                '[package]\nname = "broken-dup"\nversion = "0.1.0"\n\n'
                '[dependencies]\nserde = "1"\nserde = "1"\n',
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = guard.main(
                    [
                        "--repo-root",
                        str(root),
                        "--repo",
                        "rafael-arkhe/arkhe-chain",
                        "--registry",
                        str(self.registry_path),
                    ]
                )
            self.assertEqual(rc, 1)
            err_text = stderr.getvalue()
            self.assertIn("crates/broken-dup/Cargo.toml", err_text)
            self.assertIn("erro de parsing TOML", err_text)

    def test_invalid_syntax_cargo_toml_fails_closed_with_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            broken = root / "crates/broken-syntax"
            broken.mkdir(parents=True)
            (broken / "Cargo.toml").write_text(
                '[package\nname = "broken-syntax"\n',
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = guard.main(
                    [
                        "--repo-root",
                        str(root),
                        "--repo",
                        "rafael-arkhe/arkhe-chain",
                        "--registry",
                        str(self.registry_path),
                    ]
                )
            self.assertEqual(rc, 1)
            err_text = stderr.getvalue()
            self.assertIn("crates/broken-syntax/Cargo.toml", err_text)
            self.assertIn("erro de parsing TOML", err_text)

    def test_blocks_reserved_crate_in_foreign_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Minimal valid domain crate for arkhe-solana
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            # Introduce reserved crate arkhe-core
            dup = root / "crates/arkhe-core"
            dup.mkdir(parents=True)
            (dup / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertTrue(
                any("Crate reservado 'arkhe-core' proibido" in e for e in errors),
                errors,
            )

    def test_blocks_domain_crate_in_foreign_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            # Introduce domain crate arkhe-rfc0002-attestation owned by quadratic-agi
            dup = root / "crates/arkhe-rfc0002-attestation"
            dup.mkdir(parents=True)
            (dup / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-rfc0002-attestation"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(root, "rafael-arkhe/arkhe-chain", self.registry_path)
            self.assertTrue(
                any(
                    "arkhe-rfc0002-attestation" in e and "rafael-arkhe/quadratic-agi" in e
                    for e in errors
                ),
                errors,
            )

    def test_blocks_new_duplicate_of_deprecated_crate_outside_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            # arkhe-l10n is in deprecated_duplicates, NOT allowlisted for arkhe-solana
            dup = root / "crates/arkhe-l10n"
            dup.mkdir(parents=True)
            (dup / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-l10n"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertTrue(
                any("arkhe-l10n" in e and "deprecated_duplicates" in e for e in errors),
                errors,
            )

    def test_blocks_intra_repo_duplicate_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            for rel in ("crates/foo-a", "crates/foo-b"):
                d = root / rel
                d.mkdir(parents=True)
                (d / "Cargo.toml").write_text(
                    '[package]\nname = "arkhe-new-dup"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )
            errors = guard.validate_repository(root, "rafael-arkhe/arkhe-chain", self.registry_path)
            self.assertTrue(
                any("Crate duplicado intra-repositório 'arkhe-new-dup'" in e for e in errors),
                errors,
            )

    def test_blocks_global_cross_repo_crate_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            chain_root = base / "arkhe-chain"
            solana_root = base / "arkhe-solana"
            _write_minimal_arkhe_chain(chain_root)
            (chain_root / "crates/shared-new").mkdir(parents=True)
            (chain_root / "crates/shared-new/Cargo.toml").write_text(
                '[package]\nname = "arkhe-brand-new"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            (solana_root / "crates/arkhe-solana-billing").mkdir(parents=True)
            (solana_root / "crates/arkhe-solana-billing/Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (solana_root / "crates/shared-new").mkdir(parents=True)
            (solana_root / "crates/shared-new/Cargo.toml").write_text(
                '[package]\nname = "arkhe-brand-new"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            errors = guard.validate_ecosystem(
                {
                    "rafael-arkhe/arkhe-chain": chain_root,
                    "rafael-arkhe/arkhe-solana": solana_root,
                },
                self.registry_path,
            )
            self.assertTrue(
                any("Colisão global de nome de crate 'arkhe-brand-new'" in e for e in errors),
                errors,
            )

    def test_blocks_local_editable_registry_and_script_outside_canonical_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (root / "architecture-registry.toml").write_text("# local copy\n", encoding="utf-8")
            (root / "scripts").mkdir(parents=True)
            (root / "scripts/check_architecture_registry.py").write_text(
                "# local copy\n", encoding="utf-8"
            )

            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertTrue(any("architecture-registry.toml" in e for e in errors), errors)
            self.assertTrue(
                any("scripts/check_architecture_registry.py" in e for e in errors), errors
            )

    def test_rejects_stale_arkhe_core_pin_in_quadratic_agi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "arkhe/crates/arkhe-rfc0002-attestation").mkdir(parents=True)
            (root / "arkhe/crates/arkhe-rfc0002-attestation/Cargo.toml").write_text(
                '[package]\nname = "arkhe-rfc0002-attestation"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (root / "packages/arkhe-attestation").mkdir(parents=True)
            (root / "packages/arkhe-attestation/Cargo.toml").write_text(
                '[package]\nname = "arkhe-attestation-native"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'arkhe-core = { git = "https://github.com/rafael-arkhe/arkhe-chain.git", '
                'rev = "2e91f4a40e07c8da1ab157f695b07cecd112985b" }\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/quadratic-agi", self.registry_path
            )
            self.assertTrue(
                any("pino obsoleto ou divergente de arkhe-core" in e for e in errors),
                errors,
            )

    def test_rejects_external_manifest_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            fake_manifest = root / "fake_constitutional_invariants.json"
            fake_manifest.write_text(
                json.dumps({"manifest_version": "1.0.0", "invariants": []}),
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root,
                "rafael-arkhe/arkhe-chain",
                self.registry_path,
                manifest_override=fake_manifest,
            )
            self.assertTrue(any("Divergência de hash SHA-256" in e for e in errors), errors)

    def test_is_canonical_git_submodule_parses_gitmodules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitmodules").write_text(
                '[submodule "os"]\n'
                "\tpath = os\n"
                "\turl = https://github.com/rafael-arkhe/arkhe-os.git\n",
                encoding="utf-8",
            )
            self.assertTrue(guard.is_canonical_git_submodule(root, "os", "rafael-arkhe/arkhe-os"))
            self.assertFalse(
                guard.is_canonical_git_submodule(root, "os", "rafael-arkhe/other-repo")
            )

    def test_rejects_unregistered_foundry_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            unregistered = root / "experimental/rogue-evm"
            unregistered.mkdir(parents=True)
            (unregistered / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.28"\nevm_version = "cancun"\n',
                encoding="utf-8",
            )
            errors = guard.validate_foundry_subtrees(
                root, "rafael-arkhe/arkhe-chain", guard.load_registry(self.registry_path)
            )
            self.assertTrue(
                any(
                    "Subárvore Foundry não registrada" in e
                    and "experimental/rogue-evm/foundry.toml" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_stale_solc_and_evm_version_in_foundry_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agievm = root / "contracts/agievm"
            agievm.mkdir(parents=True)
            (agievm / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.24"\nevm_version = "paris"\n',
                encoding="utf-8",
            )
            errors = guard.validate_foundry_subtrees(
                root, "rafael-arkhe/arkhe-chain", guard.load_registry(self.registry_path)
            )
            self.assertTrue(any("Pino solc divergente" in e for e in errors), errors)
            self.assertTrue(any("Pino evm_version divergente" in e for e in errors), errors)

    def test_blocks_reserved_agievm_contracts_in_sibling_repos(self) -> None:
        registry = guard.load_registry(self.registry_path)
        sibling_repos = (
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/arkhe",
        )
        for repo_name in sibling_repos:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sol_dir = root / "adapters/local"
                sol_dir.mkdir(parents=True)
                (sol_dir / "ActionGate.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                    encoding="utf-8",
                )
                (sol_dir / "IChatModel.sol").write_text(
                    "pragma solidity 0.8.28;\ninterface IChatModel {}\n",
                    encoding="utf-8",
                )
                errors = guard.validate_solidity_boundaries(root, repo_name, registry)
                self.assertTrue(
                    any(
                        "ActionGate" in e
                        and "rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )
                self.assertTrue(
                    any(
                        "IChatModel" in e
                        and "rafael-arkhe/arkhe-chain:contracts/agievm/src/IChatModel.sol" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )

    def test_blocks_any_new_sol_file_in_sibling_repos_and_unregistered_arkhe_paths(self) -> None:
        registry = guard.load_registry(self.registry_path)
        for repo_name in (
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/arkhe",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "scratch").mkdir(parents=True)
                (root / "scratch/Helper.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract Helper {}\n",
                    encoding="utf-8",
                )
                errors = guard.validate_solidity_boundaries(root, repo_name, registry)
                self.assertTrue(
                    any(
                        "Arquivo Solidity (.sol) proibido" in e and "scratch/Helper.sol" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )

    def test_allows_legacy_quadratic_agi_p2p_contracts_but_blocks_agievm_there(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy_dir = root / "archive/arkhe-agi-p2p/contracts"
            legacy_dir.mkdir(parents=True)
            (legacy_dir / "Governance.sol").write_text(
                "pragma solidity ^0.8.20;\ncontract Governance {}\n",
                encoding="utf-8",
            )
            ok_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/quadratic-agi", registry
            )
            self.assertEqual(ok_errors, [])

            # Even inside legacy archive, AGIEVM reserved contracts remain blocked.
            (legacy_dir / "ActionGate.sol").write_text(
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                encoding="utf-8",
            )
            blocked_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/quadratic-agi", registry
            )
            self.assertTrue(
                any(
                    "ActionGate" in e
                    and "rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )

    def test_blocks_divergent_foundry_version_in_workflow(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad-foundry.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    env:\n"
                "      FOUNDRY_VERSION: v1.0.0\n"
                "    steps:\n"
                "      - run: curl https://github.com/foundry-rs/foundry/releases/download/v1.0.0/foundry_v1.0.0_linux_amd64.tar.gz\n",
                encoding="utf-8",
            )
            errors = guard.validate_foundry_workflows(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertTrue(any("v1.0.0" in e and "setup-foundry" in e for e in errors), errors)

    def test_allows_identical_synced_registry_and_script_copies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (root / "architecture-registry.toml").write_bytes(self.registry_path.read_bytes())
            (root / "scripts").mkdir(parents=True)
            (root / "scripts/check_architecture_registry.py").write_bytes(
                (ROOT / "scripts/check_architecture_registry.py").read_bytes()
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertEqual(errors, [])

    def test_load_registry_validates_allowed_subtrees_fail_closed(self) -> None:
        base_toml = self.registry_path.read_text(encoding="utf-8")
        invalid_cases = [
            (
                "invalid_type",
                'allowed_subtrees = "contracts/agi-n1"',
                "allowed_subtrees",
            ),
            (
                "empty_entry",
                'allowed_subtrees = [""]',
                "allowed_subtrees[0]",
            ),
            (
                "unregistered_subtree",
                'allowed_subtrees = ["contracts/unregistered-subtree"]',
                "não registrada em [reserved_solidity_subtrees]",
            ),
            (
                "cross_repo_syntax",
                'allowed_subtrees = ["rafael-arkhe/quadratic-agi:contracts/agi-n1"]',
                "apenas caminhos relativos",
            ),
            (
                "parent_traversal",
                'allowed_subtrees = ["../quadratic-agi/contracts/agi-n1"]',
                "apenas caminhos relativos",
            ),
        ]
        for label, replacement, expected_msg in invalid_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                reg_file = Path(tmp) / "architecture-registry.toml"
                mutated = base_toml.replace(
                    'allowed_subtrees = ["contracts/agi-n1"]',
                    replacement,
                    1,
                )
                reg_file.write_text(mutated, encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    guard.load_registry(reg_file)
                self.assertIn(expected_msg, str(ctx.exception))

        # Subárvore pertencente a outro owner_repo não pode ser usada em allowed_subtrees.
        with tempfile.TemporaryDirectory() as tmp:
            reg_file = Path(tmp) / "architecture-registry.toml"
            extra_subtree = (
                "\n[reserved_solidity_subtrees.foreign-subtree]\n"
                'owner_repo = "rafael-arkhe/quadratic-agi"\n'
                'canonical_path = "contracts/foreign"\n'
                'solc_version = "0.8.28"\n'
                'evm_version = "cancun"\n'
            )
            mutated = (
                base_toml.replace(
                    'allowed_subtrees = ["contracts/agi-n1"]',
                    'allowed_subtrees = ["contracts/foreign"]',
                    1,
                )
                + extra_subtree
            )
            reg_file.write_text(mutated, encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                guard.load_registry(reg_file)
            self.assertIn("não registrada em [reserved_solidity_subtrees]", str(ctx.exception))

    def test_allows_action_gate_and_safety_plane_in_agi_n1_subtree(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agi_n1 = root / "contracts/agi-n1"
            agi_n1.mkdir(parents=True)
            (agi_n1 / "ActionGate.sol").write_text(
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                encoding="utf-8",
            )
            (agi_n1 / "SafetyPlane.sol").write_text(
                "pragma solidity 0.8.28;\ncontract SafetyPlane {}\n",
                encoding="utf-8",
            )
            errors = guard.validate_solidity_boundaries(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertEqual(errors, [])

    def test_blocks_action_gate_and_safety_plane_in_unregistered_arkhe_chain_path(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rogue = root / "contracts/unregistered"
            rogue.mkdir(parents=True)
            (rogue / "ActionGate.sol").write_text(
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                encoding="utf-8",
            )
            (rogue / "SafetyPlane.sol").write_text(
                "pragma solidity 0.8.28;\ncontract SafetyPlane {}\n",
                encoding="utf-8",
            )
            errors = guard.validate_solidity_boundaries(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertTrue(
                any(
                    "ActionGate" in e and "contracts/unregistered/ActionGate.sol" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "SafetyPlane" in e and "contracts/unregistered/SafetyPlane.sol" in e
                    for e in errors
                ),
                errors,
            )

    def test_blocks_agi_n1_contracts_in_sibling_repos(self) -> None:
        registry = guard.load_registry(self.registry_path)
        sibling_repos = (
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/arkhe",
        )
        for repo_name in sibling_repos:
            with self.subTest(repo=repo_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                agi_n1 = root / "contracts/agi-n1"
                agi_n1.mkdir(parents=True)
                (agi_n1 / "ActionGate.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                    encoding="utf-8",
                )
                (agi_n1 / "SafetyPlane.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract SafetyPlane {}\n",
                    encoding="utf-8",
                )
                errors = guard.validate_solidity_boundaries(root, repo_name, registry)
                self.assertTrue(
                    any("ActionGate" in e for e in errors),
                    (repo_name, errors),
                )
                self.assertTrue(
                    any("SafetyPlane" in e for e in errors),
                    (repo_name, errors),
                )

    def test_validate_foundry_subtrees_accepts_agi_n1_and_rejects_divergent_pins(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, solc_ver in (
                ("contracts/agievm", "0.8.28"),
                ("contracts/agi-n1", "0.8.28"),
                ("p2p/contracts", "0.8.28"),
                ("integrations/afir-anchor-evm", "0.8.28"),
                ("integrations/quasar-anchor", "0.8.28"),
                ("integration/arkhe-rbb/contracts", "0.8.30"),
            ):
                d = root / rel
                d.mkdir(parents=True, exist_ok=True)
                (d / "foundry.toml").write_text(
                    f'[profile.default]\nsolc = "{solc_ver}"\nevm_version = "cancun"\n',
                    encoding="utf-8",
                )
            ok_errors = guard.validate_foundry_subtrees(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertEqual(ok_errors, [])

            # Divergent solc and evm_version in contracts/agi-n1/foundry.toml must fail.
            (root / "contracts/agi-n1/foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.24"\nevm_version = "paris"\n',
                encoding="utf-8",
            )
            bad_errors = guard.validate_foundry_subtrees(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertTrue(
                any(
                    "Pino solc divergente" in e and "contracts/agi-n1/foundry.toml" in e
                    for e in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "Pino evm_version divergente" in e and "contracts/agi-n1/foundry.toml" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

    def test_validate_foundry_subtrees_supports_shared_foundry_subtree(self) -> None:
        base_toml = self.registry_path.read_text(encoding="utf-8")
        shared_toml = base_toml.replace(
            '[reserved_solidity_subtrees.agi-n1]\nowner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "contracts/agi-n1"\n',
            '[reserved_solidity_subtrees.agi-n1]\nowner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "contracts/agi-n1"\n'
            "has_foundry_toml = false\n"
            'shared_foundry_subtree = "contracts/agievm"\n',
            1,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_file = root / "architecture-registry.toml"
            reg_file.write_text(shared_toml, encoding="utf-8")
            registry = guard.load_registry(reg_file)

            for rel, solc_ver in (
                ("contracts/agievm", "0.8.28"),
                ("p2p/contracts", "0.8.28"),
                ("integrations/afir-anchor-evm", "0.8.28"),
                ("integrations/quasar-anchor", "0.8.28"),
                ("integration/arkhe-rbb/contracts", "0.8.30"),
            ):
                d = root / rel
                d.mkdir(parents=True, exist_ok=True)
                (d / "foundry.toml").write_text(
                    f'[profile.default]\nsolc = "{solc_ver}"\nevm_version = "cancun"\n',
                    encoding="utf-8",
                )
            errors = guard.validate_foundry_subtrees(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertEqual(errors, [])

        # Missing shared_foundry_subtree when has_foundry_toml = false must fail in load_registry.
        bad_toml = base_toml.replace(
            '[reserved_solidity_subtrees.agi-n1]\nowner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "contracts/agi-n1"\n',
            '[reserved_solidity_subtrees.agi-n1]\nowner_repo = "rafael-arkhe/arkhe-chain"\n'
            'canonical_path = "contracts/agi-n1"\n'
            "has_foundry_toml = false\n",
            1,
        )
        with tempfile.TemporaryDirectory() as tmp:
            reg_file = Path(tmp) / "architecture-registry.toml"
            reg_file.write_text(bad_toml, encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                guard.load_registry(reg_file)
            self.assertIn("shared_foundry_subtree", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
