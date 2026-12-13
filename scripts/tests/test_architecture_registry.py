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

    def test_foundry_only_cli_validates_all_canonical_subtrees(self) -> None:
        for subtree in (
            "contracts/agievm",
            "p2p/contracts",
            "integrations/afir-anchor-evm",
            "integrations/quasar-anchor",
            "integration/arkhe-rbb/contracts",
        ):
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
                        "--foundry-only",
                        "--foundry-subtree",
                        subtree,
                    ]
                )
            self.assertEqual(rc, 0, msg=f"{subtree}: {stdout.getvalue()}{stderr.getvalue()}")

    def test_foundry_validation_rejects_drifted_solc_and_evm_version(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agievm = root / "contracts/agievm"
            agievm.mkdir(parents=True)
            (agievm / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.24"\nevm_version = "paris"\n',
                encoding="utf-8",
            )
            errors = guard.validate_foundry_configs(
                root,
                "rafael-arkhe/arkhe-chain",
                registry,
                target_subtree="contracts/agievm",
            )
            self.assertTrue(any("pino solc/solc_version divergente" in e for e in errors), errors)
            self.assertTrue(any("pino evm_version divergente" in e for e in errors), errors)

    def test_foundry_validation_rejects_unregistered_foundry_toml(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rogue = root / "experimental/contracts"
            rogue.mkdir(parents=True)
            (rogue / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.28"\nevm_version = "cancun"\n',
                encoding="utf-8",
            )
            errors = guard.validate_foundry_configs(root, "rafael-arkhe/arkhe", registry)
            self.assertTrue(
                any("Subárvore Foundry não registrada" in e for e in errors),
                errors,
            )

    def test_solidity_ast_blocks_reserved_contracts_in_sibling_repos(self) -> None:
        registry = guard.load_registry(self.registry_path)
        solc_bin = "/tmp/solc-0.8.28" if Path("/tmp/solc-0.8.28").is_file() else None
        for repo_name, rel_path, source, expected_symbol in (
            (
                "rafael-arkhe/quadratic-agi",
                "contracts/IChatModel.sol",
                "pragma solidity 0.8.28;\ninterface IChatModel { struct Answer { bytes32 id; } }\n",
                "IChatModel",
            ),
            (
                "rafael-arkhe/arkhe-os",
                "contracts/ActionGate.sol",
                "pragma solidity 0.8.28;\ncontract ActionGate { struct GateResult { bool ok; } }\n",
                "ActionGate",
            ),
            (
                "rafael-arkhe/arkhe-solana",
                "evm/ActionGate.sol",
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                "ActionGate",
            ),
            (
                "rafael-arkhe/arkhe",
                "unregistered/IChatModel.sol",
                "pragma solidity 0.8.28;\ninterface IChatModel {}\n",
                "IChatModel",
            ),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")
                errors = guard.validate_solidity_boundaries(
                    root,
                    repo_name,
                    registry,
                    solc_bin=solc_bin,
                    require_solc=solc_bin is not None,
                )
                self.assertTrue(
                    any(
                        expected_symbol in e and "Declaração Solidity reservada proibida" in e
                        for e in errors
                    ),
                    f"{repo_name}: {errors}",
                )
                self.assertTrue(
                    any("Arquivo Solidity não registrado proibido" in e for e in errors),
                    f"{repo_name}: {errors}",
                )

    def test_solidity_ast_allows_sunset_legacy_governance_but_blocks_agievm_in_archive(
        self,
    ) -> None:
        registry = guard.load_registry(self.registry_path)
        solc_bin = "/tmp/solc-0.8.28" if Path("/tmp/solc-0.8.28").is_file() else None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_dir = root / "archive/arkhe-agi-p2p/contracts"
            archive_dir.mkdir(parents=True)
            (archive_dir / "Governance.sol").write_text(
                "pragma solidity ^0.8.20;\ncontract Governance { struct Proposal { uint256 id; } }\n",
                encoding="utf-8",
            )
            ok_errors = guard.validate_solidity_boundaries(
                root,
                "rafael-arkhe/quadratic-agi",
                registry,
                solc_bin=solc_bin,
                require_solc=solc_bin is not None,
            )
            self.assertEqual(ok_errors, [])

            # Even inside the legacy archive, declaring AGIEVM ActionGate must fail closed.
            (archive_dir / "ActionGate.sol").write_text(
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                encoding="utf-8",
            )
            bad_errors = guard.validate_solidity_boundaries(
                root,
                "rafael-arkhe/quadratic-agi",
                registry,
                solc_bin=solc_bin,
                require_solc=solc_bin is not None,
            )
            self.assertTrue(
                any(
                    "ActionGate" in e and "Declaração Solidity reservada proibida" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

    def test_arkhe_chain_real_solidity_boundaries_pass(self) -> None:
        registry = guard.load_registry(self.registry_path)
        solc_bin = "/tmp/solc-0.8.28" if Path("/tmp/solc-0.8.28").is_file() else None
        errors = guard.validate_solidity_boundaries(
            ROOT,
            "rafael-arkhe/arkhe-chain",
            registry,
            solc_bin=solc_bin,
            require_solc=solc_bin is not None,
        )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
