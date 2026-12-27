"""Testes automatizados para o validador fail-closed do registro arquitetural canônico."""

from __future__ import annotations

import io
import json
import os
import subprocess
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
        ("kernel/arkhe-l10n", "arkhe-l10n"),
        ("governance/arkhe-governance", "arkhe-governance"),
        ("verification/crates/arkhe-verify-core", "arkhe-verify-core"),
        ("evidence/arkhe-wormgraph", "arkhe-wormgraph"),
        ("orchestration/arkhe-runtime", "arkhe-runtime"),
        ("p2p/crates/l4-governance/arkhe-openclaw", "arkhe-openclaw"),
        ("p2p/crates/l4-governance/arkhe-ann-spec", "arkhe-ann-spec"),
        ("p2p/crates/l4-governance/arkhe-ann-py", "arkhe-ann-py"),
        ("p2p/crates/common/arkhe-p2p-core", "arkhe-p2p-core"),
        ("contracts/cosmwasm/xclock-heartbeat-supervisor", "xclock-heartbeat-supervisor"),
        ("probes/arkhe-observability", "arkhe-observability"),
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
            # arkhe-crypto is in deprecated_duplicates, NOT allowlisted for arkhe-solana
            dup = root / "crates/arkhe-crypto"
            dup.mkdir(parents=True)
            (dup / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-crypto"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertTrue(
                any("arkhe-crypto" in e and "deprecated_duplicates" in e for e in errors),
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

    def test_validate_ecosystem_fails_on_missing_legacy_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            chain_root = base / "arkhe-chain"
            solana_root = base / "arkhe-solana"
            _write_minimal_arkhe_chain(chain_root)
            (chain_root / "packaging/core/crates/arkhe-provenance-mcp").mkdir(parents=True)
            (chain_root / "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml").write_text(
                '[package]\nname = "arkhe-provenance-mcp"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            # arkhe-solana exists in repo_roots, but declared legacy_path
            # crates/arkhe-provenance-mcp/Cargo.toml is missing on disk.
            (solana_root / "crates/arkhe-solana-billing").mkdir(parents=True)
            (solana_root / "crates/arkhe-solana-billing/Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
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
                any(
                    "Caminho legado inexistente em [deprecated_duplicates.arkhe-provenance-mcp]"
                    in e
                    and "rafael-arkhe/arkhe-solana:crates/arkhe-provenance-mcp/Cargo.toml" in e
                    for e in errors
                ),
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

    def test_allows_agi_n1_subtree_and_blocks_action_gate_collision(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agi_n1 = root / "contracts/agi-n1"
            agi_n1.mkdir(parents=True)
            (agi_n1 / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.28"\nevm_version = "cancun"\n',
                encoding="utf-8",
            )
            (agi_n1 / "AgiN1ActionGate.sol").write_text(
                "pragma solidity 0.8.28;\ncontract AgiN1ActionGate {}\n",
                encoding="utf-8",
            )
            (agi_n1 / "AgiN1SafetyPlane.sol").write_text(
                "pragma solidity 0.8.28;\ncontract AgiN1SafetyPlane {}\n",
                encoding="utf-8",
            )

            foundry_errors = guard.validate_foundry_subtrees(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertFalse(
                any("contracts/agi-n1" in e for e in foundry_errors),
                foundry_errors,
            )

            sol_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(sol_errors, [])

            # ActionGate remains exclusively reserved for contracts/agievm.
            (agi_n1 / "Collision.sol").write_text(
                "pragma solidity 0.8.28;\ncontract ActionGate {}\n",
                encoding="utf-8",
            )
            collision_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertTrue(
                any(
                    "ActionGate" in e
                    and "rafael-arkhe/arkhe-chain:contracts/agievm/src/ActionGate.sol" in e
                    for e in collision_errors
                ),
                collision_errors,
            )

    def test_blocks_reserved_agi_n1_contracts_outside_canonical_subtree_and_in_sibling_repos(
        self,
    ) -> None:
        registry = guard.load_registry(self.registry_path)
        # Outside contracts/agievm inside arkhe-chain (consolidated AGI-N1 facade & safety plane).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrong_dir = root / "contracts/agi-n1"
            wrong_dir.mkdir(parents=True)
            (wrong_dir / "AgiN1GateFacade.sol").write_text(
                "pragma solidity 0.8.28;\ncontract AgiN1GateFacade {}\n",
                encoding="utf-8",
            )
            (wrong_dir / "SafetyPlane.sol").write_text(
                "pragma solidity 0.8.28;\ncontract SafetyPlane {}\n",
                encoding="utf-8",
            )
            errors = guard.validate_solidity_boundaries(root, "rafael-arkhe/arkhe-chain", registry)
            self.assertTrue(
                any(
                    "AgiN1GateFacade" in e
                    and "rafael-arkhe/arkhe-chain:contracts/agievm/src/AgiN1GateFacade.sol" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "SafetyPlane" in e
                    and "rafael-arkhe/arkhe-chain:contracts/agievm/src/SafetyPlane.sol" in e
                    for e in errors
                ),
                errors,
            )

        # In all sibling repositories.
        for repo_name in (
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/arkhe",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                sol_dir = root / "adapters/local"
                sol_dir.mkdir(parents=True)
                (sol_dir / "AgiN1GateFacade.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract AgiN1GateFacade {}\n",
                    encoding="utf-8",
                )
                (sol_dir / "SafetyPlane.sol").write_text(
                    "pragma solidity 0.8.28;\ncontract SafetyPlane {}\n",
                    encoding="utf-8",
                )
                errors = guard.validate_solidity_boundaries(root, repo_name, registry)
                self.assertTrue(
                    any(
                        "AgiN1GateFacade" in e
                        and "rafael-arkhe/arkhe-chain:contracts/agievm/src/AgiN1GateFacade.sol" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )
                self.assertTrue(
                    any(
                        "SafetyPlane" in e
                        and "rafael-arkhe/arkhe-chain:contracts/agievm/src/SafetyPlane.sol" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )

    def test_blocks_cw_hooks_in_arkhe_chain_and_quadratic_agi_code_and_cargo(self) -> None:
        registry = guard.load_registry(self.registry_path)
        for repo_name in ("rafael-arkhe/arkhe-chain", "rafael-arkhe/quadratic-agi"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                crate_dir = root / "integration/juno-bad"
                crate_dir.mkdir(parents=True)
                (crate_dir / "Cargo.toml").write_text(
                    '[package]\nname = "juno-bad"\nversion = "0.1.0"\n\n'
                    '[dependencies]\ncw-hooks = "0.1"\n',
                    encoding="utf-8",
                )
                (crate_dir / "lib.rs").write_text(
                    "use cw_hooks::Hooks;\n",
                    encoding="utf-8",
                )
                errors = guard.validate_excluded_integrations(root, repo_name, registry)
                self.assertGreaterEqual(len(errors), 2, (repo_name, errors))
                self.assertTrue(
                    any(
                        "Cargo.toml" in e and "ADR-020" in e and "juno-cw-hooks" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )
                self.assertTrue(
                    any("lib.rs" in e and "ADR-020" in e and "Prop 380" in e for e in errors),
                    (repo_name, errors),
                )

    def test_allows_cw_hooks_references_in_adr_documentation(self) -> None:
        registry = guard.load_registry(self.registry_path)
        for repo_name in ("rafael-arkhe/arkhe-chain", "rafael-arkhe/quadratic-agi"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                adr_dir = root / "docs/adr"
                adr_dir.mkdir(parents=True)
                (adr_dir / "ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md").write_text(
                    "# ADR-020\ncw-hooks excluido apos Juno Prop 380 (gas=1, failure=1, max=1).\n",
                    encoding="utf-8",
                )
                (root / "docs/ARCHITECTURE.md").write_text(
                    "cw-hooks esta excluido conforme ADR-020.\n",
                    encoding="utf-8",
                )
                errors = guard.validate_excluded_integrations(root, repo_name, registry)
                self.assertEqual(errors, [], (repo_name, errors))

    def test_juno_cw_hooks_allows_negative_parity_test_in_quadratic_agi(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "test_anchor_relayer_parity.py").write_text(
                'bad_cw_hooks["cw_hooks_enabled"] = True\n'
                "assert res_hooks.reason_code == REJECTED_INVALID_TRUST_DECLARATION\n",
                encoding="utf-8",
            )

            # O teste negativo de paridade em quadratic-agi deve ser aceito pela allowlist.
            ok_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/quadratic-agi", registry
            )
            self.assertEqual(ok_errors, [], ok_errors)

            # Qualquer referência a cw_hooks em código de produção, manifesto ou outro teste
            # fora da allowlist continua estritamente bloqueada (fail-closed).
            prod_dir = root / "packages/arkhe-juno-relayer/src"
            prod_dir.mkdir(parents=True)
            (prod_dir / "relayer.py").write_text(
                "CW_HOOKS_ENABLED = True\n",
                encoding="utf-8",
            )
            (root / "packages/arkhe-juno-relayer/pyproject.toml").write_text(
                '[project]\nname = "arkhe-juno-relayer"\ndependencies = ["cw-hooks>=0.1"]\n',
                encoding="utf-8",
            )
            (tests_dir / "test_other_relayer.py").write_text(
                "def test_bad():\n    assert cw_hooks_enabled is False\n",
                encoding="utf-8",
            )

            blocked_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/quadratic-agi", registry
            )
            self.assertEqual(len(blocked_errors), 3, blocked_errors)
            self.assertTrue(
                any(
                    "packages/arkhe-juno-relayer/src/relayer.py" in e
                    and "juno-cw-hooks" in e
                    and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertTrue(
                any(
                    "packages/arkhe-juno-relayer/pyproject.toml" in e
                    and "juno-cw-hooks" in e
                    and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertTrue(
                any(
                    "tests/test_other_relayer.py" in e and "juno-cw-hooks" in e and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertFalse(
                any("tests/test_anchor_relayer_parity.py" in e for e in blocked_errors),
                blocked_errors,
            )

    def test_juno_cw_hooks_allows_check_architecture_adr_reference_and_blocks_prod(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "check_architecture.py").write_text(
                "LEGACY_EXEMPT_ADRS = frozenset({\n"
                '    "docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md",\n'
                "})\n",
                encoding="utf-8",
            )

            # A referência documental ao ADR-020 em scripts/check_architecture.py deve passar.
            ok_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(ok_errors, [], ok_errors)

            # Qualquer uso de cwhooks ou cw_hooks em código de produção (ou outro script fora
            # da allowlist) continua estritamente rejeitado fail-closed.
            prod_rust = root / "kernel/arkhe-core/src"
            prod_rust.mkdir(parents=True)
            (prod_rust / "hooks.rs").write_text(
                "pub fn register_cw_hooks() -> bool { true }\n",
                encoding="utf-8",
            )
            (scripts_dir / "prod_helper.py").write_text(
                'HOOK_ENDPOINT = "cwhooks://juno"\n',
                encoding="utf-8",
            )

            blocked_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(len(blocked_errors), 2, blocked_errors)
            self.assertTrue(
                any(
                    "kernel/arkhe-core/src/hooks.rs" in e
                    and "juno-cw-hooks" in e
                    and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertTrue(
                any(
                    "scripts/prod_helper.py" in e and "juno-cw-hooks" in e and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertFalse(
                any("scripts/check_architecture.py" in e for e in blocked_errors),
                blocked_errors,
            )

    def test_juno_cw_hooks_allows_check_adr_epistemic_adr_reference_and_blocks_prod(self) -> None:
        registry = guard.load_registry(self.registry_path)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "check_adr_epistemic.py").write_text(
                "LEGACY_EPISTEMIC_EXEMPT_ADRS = frozenset({\n"
                '    "docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md",\n'
                "})\n",
                encoding="utf-8",
            )

            # A referência documental ao ADR-020 em scripts/check_adr_epistemic.py deve passar.
            ok_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(ok_errors, [], ok_errors)

            # Scripts arbitrários fora da allowlist continuam estritamente rejeitados fail-closed.
            (scripts_dir / "prod_helper.py").write_text(
                'HOOK_ENDPOINT = "cwhooks://juno"\n',
                encoding="utf-8",
            )

            blocked_errors = guard.validate_excluded_integrations(
                root, "rafael-arkhe/arkhe-chain", registry
            )
            self.assertEqual(len(blocked_errors), 1, blocked_errors)
            self.assertTrue(
                any(
                    "scripts/prod_helper.py" in e and "juno-cw-hooks" in e and "ADR-020" in e
                    for e in blocked_errors
                ),
                blocked_errors,
            )
            self.assertFalse(
                any("scripts/check_adr_epistemic.py" in e for e in blocked_errors),
                blocked_errors,
            )

    def test_blocks_cosmwasm_supervisor_duplication_in_sibling_repos(self) -> None:
        registry = guard.load_registry(self.registry_path)
        for repo_name in (
            "rafael-arkhe/quadratic-agi",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dup_dir = root / "contracts/cosmwasm/xclock-heartbeat-supervisor"
                dup_dir.mkdir(parents=True)
                (dup_dir / "Cargo.toml").write_text(
                    '[package]\nname = "xclock-heartbeat-supervisor"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )
                errors = guard.validate_cosmwasm_boundaries(root, repo_name, registry)
                self.assertTrue(
                    any(
                        "xclock-heartbeat-supervisor" in e and "rafael-arkhe/arkhe-chain" in e
                        for e in errors
                    ),
                    (repo_name, errors),
                )

    def _init_temp_git_repo(self, repo_dir: Path) -> tuple[str, str, str]:
        """Cria um repositório git temporário com c1 -> c2 em HEAD e c_orphan em ramo separado."""
        import subprocess

        def run_git(*args: str) -> str:
            proc = subprocess.run(
                ["git", "-C", str(repo_dir), *args],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        repo_dir.mkdir(parents=True, exist_ok=True)
        run_git("init", "-b", "main")
        run_git("config", "user.email", "test@arkhe.local")
        run_git("config", "user.name", "Arkhe Test")
        (repo_dir / "a.txt").write_text("v1\n", encoding="utf-8")
        run_git("add", "a.txt")
        run_git("commit", "-m", "c1")
        c1 = run_git("rev-parse", "HEAD")

        run_git("checkout", "-b", "side")
        (repo_dir / "side.txt").write_text("side\n", encoding="utf-8")
        run_git("add", "side.txt")
        run_git("commit", "-m", "c_side")
        c_side = run_git("rev-parse", "HEAD")

        run_git("checkout", "main")
        (repo_dir / "b.txt").write_text("v2\n", encoding="utf-8")
        run_git("add", "b.txt")
        run_git("commit", "-m", "c2")
        c2 = run_git("rev-parse", "HEAD")
        return c1, c2, c_side

    def test_git_dependency_ancestry_accepts_verified_ancestor_rev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream"
            c1, _c2, _c_side = self._init_temp_git_repo(upstream)

            repo_root = tmp_path / "consumer"
            repo_root.mkdir()
            (repo_root / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n\n"
                "[workspace.dependencies]\n"
                f'dep-ok = {{ git = "https://github.com/rafael-arkhe/quadratic-agi.git", rev = "{c1}" }}\n',
                encoding="utf-8",
            )
            errors = guard.validate_git_dependency_ancestry(
                repo_root,
                "rafael-arkhe/arkhe-chain",
                known_repo_roots={"rafael-arkhe/quadratic-agi": upstream},
            )
            self.assertEqual(errors, [], errors)

    def test_git_dependency_ancestry_rejects_unmerged_non_ancestor_rev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream"
            _c1, _c2, c_side = self._init_temp_git_repo(upstream)

            repo_root = tmp_path / "consumer"
            repo_root.mkdir()
            (repo_root / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n\n"
                "[workspace.dependencies]\n"
                f'dep-unmerged = {{ git = "https://github.com/rafael-arkhe/quadratic-agi.git", rev = "{c_side}" }}\n',
                encoding="utf-8",
            )
            errors = guard.validate_git_dependency_ancestry(
                repo_root,
                "rafael-arkhe/arkhe-chain",
                known_repo_roots={"rafael-arkhe/quadratic-agi": upstream},
            )
            self.assertTrue(
                any("dep-unmerged" in e and c_side in e for e in errors),
                errors,
            )

    def test_git_dependency_ancestry_rejects_short_or_invalid_rev(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp) / "consumer"
            repo_root.mkdir()
            (repo_root / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n\n"
                "[workspace.dependencies]\n"
                'dep-short = { git = "https://github.com/rafael-arkhe/quadratic-agi.git", rev = "4569d70" }\n',
                encoding="utf-8",
            )
            errors = guard.validate_git_dependency_ancestry(repo_root, "rafael-arkhe/arkhe-chain")
            self.assertTrue(
                any("dep-short" in e and "40" in e for e in errors),
                errors,
            )

    def test_cargo_git_pin_ancestry_allows_ancestor_and_blocks_orphan_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream-quadratic-agi"
            upstream.mkdir()
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(
                ["git", "-C", str(upstream), "init", "-b", "main"],
                check=True,
                env=git_env,
                capture_output=True,
            )
            (upstream / "README.md").write_text("root\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(upstream), "add", "README.md"],
                check=True,
                env=git_env,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(upstream), "commit", "-m", "init"],
                check=True,
                env=git_env,
                capture_output=True,
            )
            ancestor_sha = subprocess.check_output(
                ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
            ).strip()

            # Create an unmerged branch commit (not an ancestor of main).
            subprocess.run(
                ["git", "-C", str(upstream), "checkout", "-b", "unmerged-branch"],
                check=True,
                env=git_env,
                capture_output=True,
            )
            (upstream / "README.md").write_text("unmerged\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(upstream), "commit", "-am", "unmerged"],
                check=True,
                env=git_env,
                capture_output=True,
            )
            orphan_sha = subprocess.check_output(
                ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
            ).strip()
            subprocess.run(
                ["git", "-C", str(upstream), "checkout", "main"],
                check=True,
                env=git_env,
                capture_output=True,
            )

            consumer = tmp_path / "consumer"
            consumer.mkdir()
            (consumer / "Cargo.toml").write_text(
                "[workspace]\n[workspace.dependencies]\n"
                f'arkhe-p2p-core = {{ git = "https://github.com/rafael-arkhe/quadratic-agi.git", rev = "{ancestor_sha}" }}\n',
                encoding="utf-8",
            )
            ok_errors = guard.validate_cargo_git_pin_ancestry(
                consumer,
                upstream_repo_dirs={"rafael-arkhe/quadratic-agi": upstream},
            )
            self.assertEqual(ok_errors, [])

            (consumer / "Cargo.toml").write_text(
                "[workspace]\n[workspace.dependencies]\n"
                f'arkhe-p2p-core = {{ git = "https://github.com/rafael-arkhe/quadratic-agi.git", rev = "{orphan_sha}" }}\n',
                encoding="utf-8",
            )
            bad_errors = guard.validate_cargo_git_pin_ancestry(
                consumer,
                upstream_repo_dirs={"rafael-arkhe/quadratic-agi": upstream},
            )
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("arkhe-p2p-core", bad_errors[0])
            self.assertIn(orphan_sha, bad_errors[0])
            self.assertIn("ancestral", bad_errors[0])

    def test_agi_n1_copilot_shim_registered_as_frozen_deprecated_duplicate(self) -> None:
        """Valida que o shim agi_n1_copilot consta como duplicata depreciada congelada."""
        registry = guard.load_registry(ROOT / "architecture-registry.toml")
        entry = registry["deprecated_duplicates"].get("agi-n1-copilot")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["owner_repo"], "rafael-arkhe/quadratic-agi")
        self.assertEqual(entry["canonical_path"], "packages/agi-core/src/agi_core/copilot")
        self.assertTrue(entry["frozen"])
        self.assertEqual(entry["target_removal_version"], "0.3.0-wave2")

        blocked = guard.validate_frozen_legacy_changes(
            "rafael-arkhe/arkhe-chain",
            registry,
            ["cognition/arkhe-runtime/arkhe_runtime/agi_n1_copilot/__init__.py"],
        )
        self.assertEqual(len(blocked), 1, blocked)
        self.assertIn("agi-n1-copilot", blocked[0])

    def test_blocks_agi_n1_copilot_python_module_outside_quadratic_agi(self) -> None:
        # 1. Reintrodução do subpacote agi_n1_copilot em arkhe-chain deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            dup_dir = root / "cognition/arkhe-runtime/arkhe_runtime/agi_n1_copilot"
            dup_dir.mkdir(parents=True)
            (dup_dir / "__init__.py").write_text("", encoding="utf-8")
            (dup_dir / "propose.py").write_text("# duplicata proibida\n", encoding="utf-8")

            errors = guard.validate_repository(root, "rafael-arkhe/arkhe-chain", self.registry_path)
            self.assertTrue(
                any(
                    "agi_n1_copilot" in e
                    and "rafael-arkhe/quadratic-agi" in e
                    and "packages/agi-core/src/agi_core/copilot" in e
                    for e in errors
                ),
                errors,
            )

        # 2. Módulo arquivo agi_n1_copilot.py em repositório irmão também deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            rogue_mod = root / "clients/agi_n1_copilot.py"
            rogue_mod.parent.mkdir(parents=True)
            rogue_mod.write_text("# módulo duplicado proibido\n", encoding="utf-8")

            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertTrue(
                any("agi_n1_copilot" in e and "rafael-arkhe/quadratic-agi" in e for e in errors),
                errors,
            )

        # 3. O proprietário canônico rafael-arkhe/quadratic-agi não é bloqueado pelo guarda.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical_dir = root / "packages/agi-core/src/agi_core/copilot"
            canonical_dir.mkdir(parents=True)
            (canonical_dir / "propose.py").write_text("# cliente canônico\n", encoding="utf-8")

            errors = guard.validate_repository(
                root, "rafael-arkhe/quadratic-agi", self.registry_path
            )
            self.assertFalse(
                any("agi_n1_copilot" in e for e in errors),
                errors,
            )

    def test_blocks_causal_topological_blockchain_outside_arkhe_chain(self) -> None:
        """Valida propriedade canônica de causal-topological-blockchain em rafael-arkhe/arkhe-chain."""
        registry = guard.load_registry(self.registry_path)
        entry = registry.get("reserved_python_packages", {}).get("causal-topological-blockchain")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["owner_repo"], "rafael-arkhe/arkhe-chain")
        self.assertEqual(
            entry["canonical_path"], "python/packages/causal-topological-blockchain"
        )
        self.assertEqual(entry["kind"], "python")

        # 1. O proprietário canônico rafael-arkhe/arkhe-chain aceita o pacote no caminho canônico.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            canonical_pkg = root / "python/packages/causal-topological-blockchain"
            canonical_pkg.mkdir(parents=True)
            (canonical_pkg / "pyproject.toml").write_text(
                '[project]\nname = "causal-topological-blockchain"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-chain", self.registry_path
            )
            self.assertFalse(
                any("causal-topological-blockchain" in e for e in errors),
                errors,
            )

        # 2. Cópia em diretório fora do caminho canônico dentro de arkhe-chain deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            rogue_dir = root / "causal-topological-blockchain"
            rogue_dir.mkdir(parents=True)
            (rogue_dir / "README.md").write_text("# cópia duplicada\n", encoding="utf-8")
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-chain", self.registry_path
            )
            self.assertTrue(
                any(
                    "causal-topological-blockchain" in e
                    and "python/packages/causal-topological-blockchain" in e
                    for e in errors
                ),
                errors,
            )

        # 3. Cópia de diretório causal-topological-blockchain/ em cada repositório satélite deve falhar fechado.
        for foreign_repo in (
            "rafael-arkhe/arkhe",
            "rafael-arkhe/arkhe-os",
            "rafael-arkhe/arkhe-solana",
            "rafael-arkhe/quadratic-agi",
        ):
            with self.subTest(foreign_repo=foreign_repo):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    dup_dir = root / "causal-topological-blockchain"
                    dup_dir.mkdir(parents=True)
                    (dup_dir / "README.md").write_text("# cópia proibida\n", encoding="utf-8")
                    errors = guard.validate_repository(
                        root, foreign_repo, self.registry_path
                    )
                    self.assertTrue(
                        any(
                            "causal-topological-blockchain" in e
                            and "rafael-arkhe/arkhe-chain:python/packages/causal-topological-blockchain"
                            in e
                            for e in errors
                        ),
                        errors,
                    )

        # 4. pyproject.toml não registrado nomeando causal-topological-blockchain em outro diretório deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rogue_pkg = root / "research/ctb_copy"
            rogue_pkg.mkdir(parents=True)
            (rogue_pkg / "pyproject.toml").write_text(
                '[project]\nname = "causal-topological-blockchain"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe", self.registry_path
            )
            self.assertTrue(
                any(
                    "causal-topological-blockchain" in e
                    and "research/ctb_copy/pyproject.toml" in e
                    and "rafael-arkhe/arkhe-chain:python/packages/causal-topological-blockchain"
                    in e
                    for e in errors
                ),
                errors,
            )

    def test_allows_sunset_arkhe_solana_bridge_sol_files_and_blocks_new_ones(self) -> None:
        registry = guard.load_registry(self.registry_path)

        # Propriedade Solidity continua desabilitada e exceção obsoleta removida.
        solana_repo = registry["repositories"]["arkhe-solana"]
        self.assertIs(solana_repo["solidity_contract_ownership"], False)
        self.assertEqual(
            registry["workspaces"]["rafael-arkhe/arkhe-solana"].get("exceptions", []),
            [],
        )

        expected_sunset_paths = (
            "bridge/circle-gateway/contracts/ArkheRoyaltyGateway.sol",
            "bridge/wormhole-ntt/contracts/ArkheRoyaltyGateway.sol",
            "bridge/mocks/BridgeMocks.sol",
        )
        solana_legacy = [
            entry
            for entry in registry["legacy_solidity_subtrees"].values()
            if entry.get("repo") == "rafael-arkhe/arkhe-solana"
        ]
        self.assertEqual(
            {entry["path"] for entry in solana_legacy},
            set(expected_sunset_paths),
        )
        for entry in solana_legacy:
            self.assertIs(entry["deprecated"], True)
            self.assertIs(entry["has_foundry_toml"], False)
            self.assertEqual(
                entry["sunset_milestone"],
                "milestone-migrate-solana-bridge-solidity-to-arkhe-chain",
            )
            self.assertEqual(
                entry["canonical_replacement"],
                "rafael-arkhe/arkhe-chain:contracts/bridges",
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in expected_sunset_paths:
                sol_path = root / rel
                sol_path.parent.mkdir(parents=True, exist_ok=True)
                sol_path.write_text(
                    "pragma solidity ^0.8.24;\ncontract LegacyBridge {}\n",
                    encoding="utf-8",
                )
            ok_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/arkhe-solana", registry
            )
            self.assertEqual(ok_errors, [], ok_errors)

            # Qualquer novo .sol fora dos 3 caminhos exatos (mesmo sob bridge/) falha fechado.
            extra_sol = root / "bridge/circle-gateway/contracts/UnauthorizedNew.sol"
            extra_sol.write_text(
                "pragma solidity ^0.8.24;\ncontract UnauthorizedNew {}\n",
                encoding="utf-8",
            )
            blocked_errors = guard.validate_solidity_boundaries(
                root, "rafael-arkhe/arkhe-solana", registry
            )
            self.assertTrue(
                any(
                    "Arquivo Solidity (.sol) proibido" in err
                    and "bridge/circle-gateway/contracts/UnauthorizedNew.sol" in err
                    for err in blocked_errors
                ),
                blocked_errors,
            )

    def test_blocks_arkhe_agi_p2p_workspace_in_quadratic_agi_fail_closed(self) -> None:
        registry = guard.load_registry(self.registry_path)
        self.assertEqual(
            registry["workspaces"]["rafael-arkhe/quadratic-agi"].get("exceptions", []),
            [],
            "Exceção contraditória de workspace arkhe-agi-p2p deve permanecer removida",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n',
                encoding="utf-8",
            )
            p2p_dir = root / "arkhe-agi-p2p"
            p2p_dir.mkdir(parents=True)
            (p2p_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = []\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(
                root, "rafael-arkhe/quadratic-agi", self.registry_path
            )
            self.assertTrue(
                any("arkhe-agi-p2p" in err for err in errors),
                errors,
            )

    def test_compare_repo_nested_inside_repo_root_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            chain_root = workspace / "arkhe-chain"
            _write_minimal_arkhe_chain(chain_root)

            nested_arkhe = chain_root / ".cross-repo-arkhe"
            nested_arkhe.mkdir(parents=True, exist_ok=True)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = guard.main(
                    [
                        "--repo-root",
                        str(chain_root),
                        "--repo",
                        "rafael-arkhe/arkhe-chain",
                        "--compare-repo",
                        f"rafael-arkhe/arkhe={nested_arkhe}",
                        "--registry",
                        str(self.registry_path),
                        "--constitutional-manifest",
                        str(ROOT / "formal/constitutional_invariants.json"),
                    ]
                )
            self.assertEqual(rc, 1, msg=stdout.getvalue() + stderr.getvalue())
            self.assertIn("sobreposto", stderr.getvalue())

    def test_architecture_registry_guard_workflow_wiring(self) -> None:
        import re

        workflow_path = ROOT / ".github/workflows/architecture-registry-guard.yml"
        lines = workflow_path.read_text(encoding="utf-8").splitlines()

        def extract_job_block(job_name: str) -> list[str]:
            header = f"  {job_name}:"
            start = next(
                (idx for idx, line in enumerate(lines) if line.rstrip() == header),
                None,
            )
            self.assertIsNotNone(start, f"Job {job_name!r} não encontrado em {workflow_path}")
            block: list[str] = []
            for line in lines[start + 1 :]:
                if line and not line.startswith("    ") and not line.startswith("      "):
                    break
                block.append(line)
            return block

        def parse_steps(job_lines: list[str]) -> list[dict[str, object]]:
            steps_idx = next(
                (idx for idx, line in enumerate(job_lines) if line.strip() == "steps:"),
                None,
            )
            self.assertIsNotNone(steps_idx, "Seção steps: ausente no job")
            steps: list[dict[str, object]] = []
            current: dict[str, object] | None = None
            in_with = False
            in_run = False
            run_indent = 0

            for line in job_lines[steps_idx + 1 :]:
                if in_run:
                    if line.strip() == "" or (len(line) - len(line.lstrip(" "))) >= run_indent:
                        current["run"] = f"{current['run']}{line[run_indent:]}\n"  # type: ignore[index]
                        continue
                    in_run = False

                if line.startswith("      - "):
                    if current is not None:
                        steps.append(current)
                    current = {"with": {}, "run": ""}
                    in_with = False
                    rest = line[len("      - ") :]
                    if ":" in rest:
                        k, v = rest.split(":", 1)
                        current[k.strip()] = v.strip()
                    continue

                if current is None or not line.strip() or line.lstrip().startswith("#"):
                    continue

                indent = len(line) - len(line.lstrip(" "))
                stripped = line.strip()
                if indent == 8:
                    in_with = False
                    if stripped == "with:":
                        in_with = True
                    elif stripped.startswith("run:"):
                        val = stripped[len("run:") :].strip()
                        if val in ("|", ">", "|-", ">-"):
                            in_run = True
                            run_indent = 10
                            current["run"] = ""
                        else:
                            current["run"] = val
                    elif ":" in stripped:
                        k, v = stripped.split(":", 1)
                        current[k.strip()] = v.strip()
                elif indent == 10 and in_with and ":" in stripped:
                    k, v = stripped.split(":", 1)
                    current["with"][k.strip()] = v.strip()  # type: ignore[index]

            if current is not None:
                steps.append(current)
            return steps

        # 1. canonical-registry-guard deve expandir extra_args na chamada a check_architecture_registry.py
        canonical_steps = parse_steps(extract_job_block("canonical-registry-guard"))
        guard_run_steps = [
            str(step.get("run", ""))
            for step in canonical_steps
            if re.search(r"python3\s+\S*check_architecture_registry\.py", str(step.get("run", "")))
        ]
        self.assertEqual(len(guard_run_steps), 1, "Esperado 1 passo invocando o validador")
        canonical_run = guard_run_steps[0]
        self.assertIn("--check-frozen-diff", canonical_run)
        self.assertIn("--freeze-waiver", canonical_run)

        joined_canonical = re.sub(r"\\\n\s*", " ", canonical_run)
        python_invocations = [
            cmd.strip()
            for cmd in joined_canonical.splitlines()
            if re.search(r"python3\s+\S*check_architecture_registry\.py", cmd)
        ]
        self.assertEqual(len(python_invocations), 1, python_invocations)
        self.assertTrue(
            '${extra_args[@]+"${extra_args[@]}"}' in python_invocations[0]
            or '"${extra_args[@]}"' in python_invocations[0],
            f"extra_args não é passado ao validador: {python_invocations[0]}",
        )

        # 2. cross-repo-registry-guard deve usar fetch-depth: 0 e diretórios irmãos não aninhados
        cross_steps = parse_steps(extract_job_block("cross-repo-registry-guard"))
        checkout_steps = [
            step
            for step in cross_steps
            if str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        self.assertEqual(len(checkout_steps), 2, f"Esperados 2 checkouts: {checkout_steps}")

        checkout_paths: list[Path] = []
        workspace = Path("/workspace")
        for step in checkout_steps:
            with_cfg = step["with"]
            assert isinstance(with_cfg, dict)
            self.assertEqual(
                with_cfg.get("fetch-depth"),
                "0",
                f"Checkout sem fetch-depth: 0 em cross-repo-registry-guard: {step}",
            )
            self.assertEqual(
                with_cfg.get("persist-credentials"),
                "false",
                f"Checkout sem persist-credentials: false: {step}",
            )
            raw_path = with_cfg.get("path", "")
            self.assertTrue(
                raw_path and raw_path != ".cross-repo-arkhe",
                f"Caminho de checkout inválido/aninhado: {raw_path!r}",
            )
            checkout_paths.append((workspace / raw_path).resolve())

        self.assertFalse(
            checkout_paths[0].is_relative_to(checkout_paths[1])
            or checkout_paths[1].is_relative_to(checkout_paths[0]),
            f"Checkouts aninhados detectados: {checkout_paths}",
        )

        cross_run_steps = [
            str(step.get("run", ""))
            for step in cross_steps
            if "check_architecture_registry.py" in str(step.get("run", ""))
        ]
        self.assertEqual(len(cross_run_steps), 1, cross_run_steps)
        joined_cross = re.sub(r"\\\n\s*", " ", cross_run_steps[0])
        self.assertNotIn(".cross-repo-arkhe", joined_cross)

        repo_root_match = re.search(r'--repo-root\s+"?([^\s"]+)"?', joined_cross)
        compare_match = re.search(
            r'--compare-repo\s+"?rafael-arkhe/arkhe=([^\s"]+)"?', joined_cross
        )
        self.assertIsNotNone(repo_root_match, joined_cross)
        self.assertIsNotNone(compare_match, joined_cross)
        assert repo_root_match is not None and compare_match is not None

        cli_repo_root = (workspace / repo_root_match.group(1)).resolve()
        cli_compare_path = (workspace / compare_match.group(1)).resolve()
        self.assertFalse(
            cli_compare_path.is_relative_to(cli_repo_root)
            or cli_repo_root.is_relative_to(cli_compare_path),
            f"--compare-repo aninhado em --repo-root: {cli_repo_root} vs {cli_compare_path}",
        )
        self.assertEqual({cli_repo_root, cli_compare_path}, set(checkout_paths))
        self.assertIn('--registry "arkhe-chain/architecture-registry.toml"', joined_cross)
        self.assertIn(
            '--constitutional-manifest "arkhe-chain/formal/constitutional_invariants.json"',
            joined_cross,
        )

    def test_ignores_architecture_registry_guard_dir_and_disables_sparse_cone_mode(self) -> None:
        import re

        # 1. Repositório satélite com .architecture-registry-guard/Cargo.toml não deve disparar
        # falso positivo de workspace Cargo não registrado.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/arkhe-solana-billing"]\n',
                encoding="utf-8",
            )
            billing = root / "crates/arkhe-solana-billing"
            billing.mkdir(parents=True)
            (billing / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-solana-billing"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: CI\n", encoding="utf-8")

            # Simula artefato vazado pelo checkout do guarda em .architecture-registry-guard/
            guard_checkout = root / ".architecture-registry-guard"
            guard_checkout.mkdir(parents=True)
            (guard_checkout / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-core"]\n',
                encoding="utf-8",
            )

            self.assertEqual(guard.scan_cargo_workspaces(root), ["."])
            registry = guard.load_registry(self.registry_path)
            ws_errors = guard.validate_workspaces(root, "rafael-arkhe/arkhe-solana", registry)
            self.assertEqual(ws_errors, [], ws_errors)

            repo_errors = guard.validate_repository(
                root, "rafael-arkhe/arkhe-solana", self.registry_path
            )
            self.assertEqual(repo_errors, [], repo_errors)

        # 2. Workflows reutilizáveis devem declarar sparse-checkout-cone-mode: false
        # no step de checkout de .architecture-registry-guard.
        for rel_wf in (
            ".github/workflows/reusable-architecture-guard.yml",
            ".github/workflows/architecture-registry-guard.yml",
        ):
            wf_text = (ROOT / rel_wf).read_text(encoding="utf-8")
            match = re.search(
                r"path:\s*\.architecture-registry-guard\b.*?(?=\n\s*-\s+name:|\Z)",
                wf_text,
                re.DOTALL,
            )
            self.assertIsNotNone(
                match,
                f"Step de checkout em .architecture-registry-guard ausente em {rel_wf}",
            )
            assert match is not None
            step_block = match.group(0)
            self.assertRegex(
                step_block,
                r"(?m)^\s*sparse-checkout-cone-mode:\s*false\s*$",
                f"{rel_wf} deve declarar 'sparse-checkout-cone-mode: false' no checkout de .architecture-registry-guard",
            )

    def test_rbb_arkhe_registry_and_rejects_legacy_p2p_mirror(self) -> None:
        """Valida registro canônico de rafael-arkhe/rbb-arkhe e bloqueio fail-closed de arkhe-agi-p2p/."""
        registry = guard.load_registry(self.registry_path)

        # 1. Contrato no registro arquitetural canônico (repositório, crate de domínio, workspace e grafo TCB).
        repo_spec = registry.get("repositories", {}).get("rbb-arkhe")
        self.assertIsNotNone(repo_spec, "Seção [repositories.rbb-arkhe] ausente no registro")
        assert isinstance(repo_spec, dict)
        self.assertEqual(repo_spec["repo"], "rafael-arkhe/rbb-arkhe")
        self.assertEqual(repo_spec["default_branch"], "master")
        self.assertEqual(repo_spec["rbb_evidence_path"], "arkhe")
        self.assertEqual(repo_spec["rbb_protocol_workspace"], "arkhe/protocol")
        self.assertIn("arkhe-agi-p2p", repo_spec.get("forbidden_paths", []))
        self.assertIs(repo_spec["solidity_contract_ownership"], False)
        self.assertIs(repo_spec["cosmwasm_contract_ownership"], False)

        domain_spec = registry.get("domain_crates", {}).get("arkhe-rbb-core")
        self.assertIsNotNone(
            domain_spec, "Seção [domain_crates.arkhe-rbb-core] ausente no registro"
        )
        assert isinstance(domain_spec, dict)
        self.assertEqual(domain_spec["owner_repo"], "rafael-arkhe/rbb-arkhe")
        self.assertEqual(domain_spec["canonical_path"], "arkhe/protocol")

        ws_spec = registry.get("workspaces", {}).get("rafael-arkhe/rbb-arkhe")
        self.assertIsNotNone(ws_spec, 'Seção [workspaces."rafael-arkhe/rbb-arkhe"] ausente')
        assert isinstance(ws_spec, dict)
        self.assertEqual(ws_spec["root"], "arkhe/protocol")
        self.assertEqual(ws_spec.get("exceptions", []), [])

        tcb_ws = registry.get("tcb_graph", {}).get("workspaces", {}).get("rbb-arkhe-protocol")
        self.assertIsNotNone(tcb_ws, "Nó [tcb_graph.workspaces.rbb-arkhe-protocol] ausente")
        assert isinstance(tcb_ws, dict)
        self.assertEqual(tcb_ws["repo"], "rafael-arkhe/rbb-arkhe")
        self.assertEqual(tcb_ws["manifest_path"], "arkhe/protocol/Cargo.toml")

        tcb_ver = registry.get("tcb_graph", {}).get("verifiers", {}).get("arkhe-rbb-core")
        self.assertIsNotNone(tcb_ver, "Nó [tcb_graph.verifiers.arkhe-rbb-core] ausente")
        assert isinstance(tcb_ver, dict)
        self.assertEqual(tcb_ver["repo"], "rafael-arkhe/rbb-arkhe")
        self.assertEqual(tcb_ver["workspace"], "rbb-arkhe-protocol")
        self.assertEqual(tcb_ver["crate"], "arkhe-rbb-core")
        self.assertEqual(tcb_ver["canonical_path"], "arkhe/protocol")

        # 2. Estrutura limpa de rafael-arkhe/rbb-arkhe com arkhe/protocol (arkhe-rbb-core) passa com EXIT=0.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            protocol_dir = root / "arkhe/protocol"
            protocol_dir.mkdir(parents=True)
            (protocol_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-rbb-core"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\n',
                encoding="utf-8",
            )
            contracts_dir = root / "arkhe/contracts"
            contracts_dir.mkdir(parents=True)
            (contracts_dir / "ArkheCheckpointAnchor.sol").write_text(
                "pragma solidity 0.8.30;\ncontract ArkheCheckpointAnchor {}\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github/workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "arkhe-tests.yml").write_text(
                "name: Arkhe local protocol and EVM\n", encoding="utf-8"
            )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = guard.main(
                    [
                        "--repo-root",
                        str(root),
                        "--repo",
                        "rafael-arkhe/rbb-arkhe",
                        "--registry",
                        str(self.registry_path),
                    ]
                )
            self.assertEqual(rc, 0, msg=stdout.getvalue() + stderr.getvalue())

            # 3. Qualquer presença de arkhe-agi-p2p/ (mesmo sem Cargo.toml) falha fechado.
            legacy_mirror = root / "arkhe-agi-p2p"
            legacy_mirror.mkdir(parents=True)
            (legacy_mirror / "README.md").write_text(
                "# espelho legado proibido\n", encoding="utf-8"
            )

            errors_dir_only = guard.validate_repository(
                root, "rafael-arkhe/rbb-arkhe", self.registry_path
            )
            self.assertTrue(
                any("arkhe-agi-p2p" in err and "forbidden_paths" in err for err in errors_dir_only),
                errors_dir_only,
            )

            # 4. Espelho arkhe-agi-p2p/ com workspace Cargo e crate reservado também falha fechado.
            (legacy_mirror / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/common/arkhe-core"]\n',
                encoding="utf-8",
            )
            legacy_core = legacy_mirror / "crates/common/arkhe-core"
            legacy_core.mkdir(parents=True)
            (legacy_core / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors_with_ws = guard.validate_repository(
                root, "rafael-arkhe/rbb-arkhe", self.registry_path
            )
            self.assertTrue(
                any("arkhe-agi-p2p" in err and "forbidden_paths" in err for err in errors_with_ws),
                errors_with_ws,
            )
            self.assertTrue(
                any("Crate reservado 'arkhe-core' proibido" in err for err in errors_with_ws),
                errors_with_ws,
            )

        # 5. Crate de domínio arkhe-rbb-core é bloqueado fora de rafael-arkhe/rbb-arkhe.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_arkhe_chain(root)
            rogue = root / "crates/arkhe-rbb-core"
            rogue.mkdir(parents=True)
            (rogue / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-rbb-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            errors = guard.validate_repository(root, "rafael-arkhe/arkhe-chain", self.registry_path)
            self.assertTrue(
                any(
                    "arkhe-rbb-core" in err and "rafael-arkhe/rbb-arkhe:arkhe/protocol" in err
                    for err in errors
                ),
                errors,
            )

    def test_satellite_guard_workflows_reject_stale_pin_below_min_rev(self) -> None:
        """Valida que min_guard_workflow_rev >= 8dfeb6b04 e rejeita pinos obsoletos nos satélites."""
        registry = guard.load_registry(self.registry_path)
        min_rev = registry.get("registry", {}).get("min_guard_workflow_rev", "")
        self.assertRegex(min_rev, r"^[0-9a-f]{40}$")

        floor_rev = "8dfeb6b04753b9b454b28bc9365b98977a45ca56"
        floor_proc = subprocess.run(
            ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", floor_rev, min_rev],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            floor_proc.returncode,
            0,
            msg=f"min_guard_workflow_rev={min_rev} deve ser >= {floor_rev}",
        )

        head_proc = subprocess.run(
            ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", min_rev, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            head_proc.returncode,
            0,
            msg=f"min_guard_workflow_rev={min_rev} deve ser ancestral do HEAD de arkhe-chain",
        )

        stale_pins = (
            ("rafael-arkhe/rbb-arkhe", "86ed2c68a74c8514823091987b82b19aa973d46b"),
            ("rafael-arkhe/arkhe", "7626a4b6b106ddcd0fe33baebe37dc982e255d30"),
            ("rafael-arkhe/quadratic-agi", "7626a4b6b106ddcd0fe33baebe37dc982e255d30"),
            ("rafael-arkhe/arkhe-os", "7626a4b6b106ddcd0fe33baebe37dc982e255d30"),
        )
        for repo_name, stale_sha in stale_pins:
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
                    f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{stale_sha}\n"
                    "    with:\n"
                    f"      repo: {repo_name}\n"
                    f"      registry_ref: {stale_sha}\n",
                    encoding="utf-8",
                )
                errors = guard.validate_satellite_guard_workflow(
                    sat_dir,
                    repo_name,
                    registry,
                    canonical_repo_root=ROOT,
                    require_exists=True,
                )
                self.assertTrue(
                    any(f"pina SHA {stale_sha} abaixo do mínimo canônico" in err for err in errors),
                    msg=(repo_name, errors),
                )
                self.assertTrue(
                    any(
                        f"registry_ref={stale_sha} abaixo do mínimo canônico" in err
                        for err in errors
                    ),
                    msg=(repo_name, errors),
                )

                # Atualizar para min_guard_workflow_rev deve passar com 0 erros.
                wf_file.write_text(
                    "name: Guarda do Registro Arquitetural Canônico\n"
                    "on: [push, pull_request]\n"
                    "jobs:\n"
                    "  canonical-registry-guard:\n"
                    f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{min_rev}\n"
                    "    with:\n"
                    f"      repo: {repo_name}\n"
                    f"      registry_ref: {min_rev}\n",
                    encoding="utf-8",
                )
                ok_errors = guard.validate_satellite_guard_workflow(
                    sat_dir,
                    repo_name,
                    registry,
                    canonical_repo_root=ROOT,
                    require_exists=True,
                )
                self.assertEqual(ok_errors, [], msg=(repo_name, ok_errors))

    def test_arkhe_cli_and_arkhe_safe_cli_disambiguation(self) -> None:
        """Valida desambiguação de arkhe-cli (arkhe-os) e arkhe-safe-cli (arkhe) sem colisão global."""
        registry = guard.load_registry(self.registry_path)
        domain_crates = registry.get("domain_crates", {})

        arkhe_cli_spec = domain_crates.get("arkhe-cli")
        self.assertIsNotNone(arkhe_cli_spec, "Seção [domain_crates.arkhe-cli] ausente no registro")
        assert isinstance(arkhe_cli_spec, dict)
        self.assertEqual(arkhe_cli_spec["owner_repo"], "rafael-arkhe/arkhe-os")
        self.assertEqual(arkhe_cli_spec["canonical_path"], "crates/arkhe-cli")

        arkhe_safe_cli_spec = domain_crates.get("arkhe-safe-cli")
        self.assertIsNotNone(
            arkhe_safe_cli_spec, "Seção [domain_crates.arkhe-safe-cli] ausente no registro"
        )
        assert isinstance(arkhe_safe_cli_spec, dict)
        self.assertEqual(arkhe_safe_cli_spec["owner_repo"], "rafael-arkhe/arkhe")
        self.assertEqual(arkhe_safe_cli_spec["canonical_path"], "safe-core-monorepo/crates/arkhe-cli")

        # 1. Comparação cruzada com pacotes desambiguados não produz colisão global para arkhe-cli.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            os_root = base / "arkhe-os"
            arkhe_root = base / "arkhe"

            (os_root / "crates/arkhe-cli").mkdir(parents=True)
            (os_root / "crates/arkhe-cli/Cargo.toml").write_text(
                '[package]\nname = "arkhe-cli"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (os_root / "crates/arkhe-os-wormgraph").mkdir(parents=True)
            (os_root / "crates/arkhe-os-wormgraph/Cargo.toml").write_text(
                '[package]\nname = "arkhe-os-wormgraph"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            (arkhe_root / "safe-core-monorepo/crates/arkhe-cli").mkdir(parents=True)
            (arkhe_root / "safe-core-monorepo/crates/arkhe-cli/Cargo.toml").write_text(
                '[package]\nname = "arkhe-safe-cli"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            cross_errors = guard.validate_ecosystem(
                {
                    "rafael-arkhe/arkhe-os": os_root,
                    "rafael-arkhe/arkhe": arkhe_root,
                },
                self.registry_path,
            )
            self.assertFalse(
                any("Colisão global de nome de crate 'arkhe-cli'" in err for err in cross_errors),
                cross_errors,
            )
            self.assertFalse(
                any("arkhe-safe-cli" in err for err in cross_errors),
                cross_errors,
            )

            # 2. Regressão: manter name = "arkhe-cli" em rafael-arkhe/arkhe falha fechado.
            (arkhe_root / "safe-core-monorepo/crates/arkhe-cli/Cargo.toml").write_text(
                '[package]\nname = "arkhe-cli"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            collision_errors = guard.validate_ecosystem(
                {
                    "rafael-arkhe/arkhe-os": os_root,
                    "rafael-arkhe/arkhe": arkhe_root,
                },
                self.registry_path,
            )
            self.assertTrue(
                any("Colisão global de nome de crate 'arkhe-cli'" in err for err in collision_errors),
                collision_errors,
            )
            self.assertTrue(
                any(
                    "Crate de domínio canônico" in err and "'arkhe-cli'" in err
                    for err in collision_errors
                ),
                collision_errors,
            )


def test_juno_cw_hooks_allows_negative_parity_test_in_quadratic_agi() -> None:
    """Wrapper de nível de módulo para execução direta via pytest nodeid."""
    ArchitectureRegistryFailClosedTests(
        "test_juno_cw_hooks_allows_negative_parity_test_in_quadratic_agi"
    ).test_juno_cw_hooks_allows_negative_parity_test_in_quadratic_agi()


if __name__ == "__main__":
    unittest.main()
