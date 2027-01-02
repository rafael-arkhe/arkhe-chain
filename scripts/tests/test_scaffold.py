"""Testes unitários e de integração da CLI de scaffolding (Copier + cargo-generate)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from scripts import (
    check_architecture,
    check_architecture_registry,
    dev_doctor,
    scaffold,
    scaffold_register,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FAKE_SHA = "a" * 40


def _make_fake_repo(tmp: Path) -> Path:
    """Cria um repositório temporário com cópias reais de Cargo.toml, pyproject.toml, architecture-registry.toml e config/architecture.json."""
    repo = tmp / "arkhe-chain"
    repo.mkdir()
    for name in ("Cargo.toml", "pyproject.toml", "architecture-registry.toml"):
        shutil.copy2(REPO_ROOT / name, repo / name)
    (repo / "config").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "config" / "architecture.json", repo / "config" / "architecture.json")
    return repo


class TestScaffoldRegisterRust(unittest.TestCase):
    def test_register_rust_crate_updates_cargo_and_architecture_registry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            crate_dir = repo / "integration" / "arkhe-sample-bridge"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-sample-bridge"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )

            result = scaffold_register.register_rust_crate(
                repo_root=repo,
                crate_name="arkhe-sample-bridge",
                canonical_path="integrations/arkhe-sample-bridge",
                description="Ponte de exemplo gerada via cargo-generate",
                layer="integration",
                registry_section="domain_crates",
                min_rev=FAKE_SHA,
                add_workspace_dep=True,
            )

            self.assertEqual(result.kind, "rust")
            self.assertEqual(
                result.updated_files,
                ["Cargo.toml", "architecture-registry.toml"],
            )
            self.assertEqual(result.registry_section, "domain_crates")

            cargo_data = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn("integrations/arkhe-sample-bridge", cargo_data["workspace"]["members"])
            self.assertEqual(
                cargo_data["workspace"]["dependencies"]["arkhe-sample-bridge"],
                {"path": "integrations/arkhe-sample-bridge"},
            )
            arch_data = json.loads(
                (repo / "config" / "architecture.json").read_text(encoding="utf-8")
            )
            self.assertNotIn("rust_members", arch_data)

            # O architecture-registry.toml resultante deve passar no validador oficial!
            reg_data = check_architecture_registry.load_registry(
                repo / "architecture-registry.toml"
            )
            entry = reg_data["domain_crates"]["arkhe-sample-bridge"]
            self.assertEqual(entry["owner_repo"], "rafael-arkhe/arkhe-chain")
            self.assertEqual(entry["canonical_path"], "integrations/arkhe-sample-bridge")
            self.assertEqual(entry["min_rev"], FAKE_SHA)

    def test_register_rust_crate_fails_closed_on_duplicate_or_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            crate_dir = repo / "kernel" / "arkhe-core"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-core"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )

            with self.assertRaises(scaffold_register.RegistrationError):
                scaffold_register.register_rust_crate(
                    repo_root=repo,
                    crate_name="arkhe-core",
                    canonical_path="kernel/arkhe-core",
                    description="Duplicata proibida",
                    min_rev=FAKE_SHA,
                )

            with self.assertRaises(scaffold_register.RegistrationError):
                scaffold_register.register_rust_crate(
                    repo_root=repo,
                    crate_name="arkhe-escape",
                    canonical_path="../fora-do-repo",
                    description="Travessia proibida",
                    min_rev=FAKE_SHA,
                    dry_run=True,
                )

            with self.assertRaises(scaffold_register.RegistrationError):
                scaffold_register.register_rust_crate(
                    repo_root=repo,
                    crate_name="InvalidName",
                    canonical_path="integration/invalid",
                    description="Nome inválido",
                    min_rev=FAKE_SHA,
                    dry_run=True,
                )

    def test_register_rust_dry_run_does_not_mutate_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            before_cargo = (repo / "Cargo.toml").read_text(encoding="utf-8")
            before_arch = (repo / "config" / "architecture.json").read_text(encoding="utf-8")
            before_reg = (repo / "architecture-registry.toml").read_text(encoding="utf-8")

            result = scaffold_register.register_rust_crate(
                repo_root=repo,
                crate_name="arkhe-dry-crate",
                canonical_path="integrations/arkhe-dry-crate",
                description="Teste dry-run",
                min_rev=FAKE_SHA,
                dry_run=True,
            )

            self.assertTrue(result.dry_run)
            self.assertEqual(
                result.updated_files,
                ["Cargo.toml", "architecture-registry.toml"],
            )
            self.assertEqual((repo / "Cargo.toml").read_text(encoding="utf-8"), before_cargo)
            self.assertEqual(
                (repo / "config" / "architecture.json").read_text(encoding="utf-8"),
                before_arch,
            )
            self.assertEqual(
                (repo / "architecture-registry.toml").read_text(encoding="utf-8"),
                before_reg,
            )

    def test_register_rust_crate_updates_architecture_json_and_passes_check_architecture(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            before_arch = (repo / "config" / "architecture.json").read_text(encoding="utf-8")
            crate_dir = repo / "integration" / "arkhe-sync-sample"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-sync-sample"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )

            result = scaffold_register.register_rust_crate(
                repo_root=repo,
                crate_name="arkhe-sync-sample",
                canonical_path="integrations/arkhe-sync-sample",
                description="Crate de teste para paridade com architecture-registry.toml",
                layer="integration",
                registry_section="domain_crates",
                min_rev=FAKE_SHA,
            )

            self.assertEqual(
                result.updated_files,
                ["Cargo.toml", "architecture-registry.toml"],
            )

            cargo_data = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
            arch_data = json.loads(
                (repo / "config" / "architecture.json").read_text(encoding="utf-8")
            )
            self.assertNotIn("rust_members", arch_data)
            self.assertEqual(
                (repo / "config" / "architecture.json").read_text(encoding="utf-8"),
                before_arch,
            )
            derived = check_architecture.derive_rust_members(repo)
            self.assertIn("integrations/arkhe-sync-sample", derived)
            self.assertEqual(cargo_data["workspace"]["members"], derived)
            self.assertEqual(check_architecture.check_rust_members_against_registry(repo), [])

            # Fail-closed quando architecture-registry.toml contém TOML inválido (sem mutar Cargo.toml)
            before_cargo = (repo / "Cargo.toml").read_text(encoding="utf-8")
            (repo / "architecture-registry.toml").write_text("[toml invalido", encoding="utf-8")
            bad_crate_dir = repo / "integration" / "arkhe-bad-toml"
            bad_crate_dir.mkdir(parents=True)
            (bad_crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-bad-toml"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            with self.assertRaises((scaffold_register.RegistrationError, tomllib.TOMLDecodeError)):
                scaffold_register.register_rust_crate(
                    repo_root=repo,
                    crate_name="arkhe-bad-toml",
                    canonical_path="integrations/arkhe-bad-toml",
                    description="Deve falhar fechado com TOML corrompido",
                    layer="integration",
                    min_rev=FAKE_SHA,
                )
            self.assertEqual((repo / "Cargo.toml").read_text(encoding="utf-8"), before_cargo)

        # Valida que o repositório real passa em check_architecture.py
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "check_architecture.py")],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS unified architecture", proc.stdout)


class TestScaffoldRegisterPython(unittest.TestCase):
    def test_register_python_package_updates_pyproject_and_architecture_registry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            pkg_dir = repo / "python" / "packages" / "arkhe-sample-py"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "pyproject.toml").write_text(
                '[project]\nname = "arkhe-sample-py"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            result = scaffold_register.register_python_package(
                repo_root=repo,
                package_name="arkhe-sample-py",
                canonical_path="python/packages/arkhe-sample-py",
                description="Pacote Python de exemplo gerado via Copier",
            )

            self.assertEqual(result.kind, "python")
            self.assertEqual(result.updated_files, ["pyproject.toml", "architecture-registry.toml"])
            self.assertEqual(result.registry_section, "reserved_python_packages")

            py_data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
            self.assertIn("arkhe-sample-py", py_data["project"]["dependencies"])
            self.assertIn(
                "python/packages/arkhe-sample-py", py_data["tool"]["uv"]["workspace"]["members"]
            )
            self.assertEqual(
                py_data["tool"]["uv"]["sources"]["arkhe-sample-py"],
                {"workspace": True},
            )

            reg_data = check_architecture_registry.load_registry(
                repo / "architecture-registry.toml"
            )
            entry = reg_data["reserved_python_packages"]["arkhe-sample-py"]
            self.assertEqual(entry["owner_repo"], "rafael-arkhe/arkhe-chain")
            self.assertEqual(entry["canonical_path"], "python/packages/arkhe-sample-py")
            self.assertEqual(entry["kind"], "python")
            self.assertEqual(entry["directory_names"], ["arkhe-sample-py"])

    def test_register_python_fails_closed_on_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _make_fake_repo(Path(td))
            pkg_dir = repo / "python" / "packages" / "causal-topological-blockchain"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "pyproject.toml").write_text(
                '[project]\nname = "causal-topological-blockchain"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            with self.assertRaises(scaffold_register.RegistrationError):
                scaffold_register.register_python_package(
                    repo_root=repo,
                    package_name="causal-topological-blockchain",
                    canonical_path="python/packages/causal-topological-blockchain",
                    description="Duplicata proibida",
                )


class TestScaffoldCliAndTemplates(unittest.TestCase):
    def test_templates_are_well_formed_and_guardrail_safe(self) -> None:
        rust_tpl = REPO_ROOT / "templates" / "rust-crate"
        cargo_gen_cfg = tomllib.loads(
            (rust_tpl / "cargo-generate.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(cargo_gen_cfg["hooks"]["post"], ["hooks/post-gen.rhai"])
        self.assertTrue((rust_tpl / "hooks" / "post-gen.rhai").is_file())
        # Cargo.toml.liquid evita que Cargo 1.96+ falhe ao varrer dependências git com placeholders,
        # mantendo sintaxe TOML válida para validação estrutural.
        self.assertFalse((rust_tpl / "Cargo.toml").exists())
        tpl_cargo = tomllib.loads((rust_tpl / "Cargo.toml.liquid").read_text(encoding="utf-8"))
        self.assertEqual(tpl_cargo["package"]["name"], "{{project-name}}")
        self.assertNotIn("workspace", tpl_cargo)

        py_tpl = REPO_ROOT / "templates" / "python-package"
        copier_yml = (py_tpl / "copier.yml").read_text(encoding="utf-8")
        self.assertIn("scaffold_register.py", copier_yml)
        self.assertIn("_copier_operation == 'copy'", copier_yml)
        self.assertTrue((py_tpl / "template" / ".copier-answers.yml.jinja").is_file())
        self.assertTrue((py_tpl / "template" / "pyproject.toml.jinja").is_file())

    def test_scaffold_cli_fails_closed_when_tools_missing(self) -> None:
        missing_which = lambda _tool: None  # noqa: E731
        rc_rust = scaffold.main(["rust", "--dry-run"], which=missing_which)
        self.assertEqual(rc_rust, 1)

        rc_py = scaffold.main(
            ["python", "python/packages/arkhe-x", "--dry-run"],
            which=missing_which,
        )
        self.assertEqual(rc_py, 1)

        rc_doc = scaffold.main(["doctor"], which=missing_which)
        self.assertEqual(rc_doc, 1)

    def test_scaffold_cli_builds_expected_commands(self) -> None:
        fake_which = lambda tool: f"/usr/local/bin/{tool}"  # noqa: E731
        cmd_rust, _ = scaffold.build_rust_command(
            repo_root=REPO_ROOT,
            name="arkhe-demo",
            destination=REPO_ROOT / "integration",
            defines=["layer=integration"],
            silent=True,
            which=fake_which,
        )
        self.assertIn("generate", cmd_rust)
        self.assertIn("--allow-commands", cmd_rust)
        self.assertIn("arkhe-demo", cmd_rust)

        cmd_py, _ = scaffold.build_python_command(
            repo_root=REPO_ROOT,
            destination=Path("python/packages/arkhe-demo"),
            data=["package_name=arkhe-demo"],
            defaults=True,
            which=fake_which,
        )
        self.assertEqual(cmd_py[0], "/usr/local/bin/copier")
        self.assertIn("copy", cmd_py)
        self.assertIn("--trust", cmd_py)

    def test_dev_doctor_scaffolding_optional_by_default_and_required_with_flag(self) -> None:
        versions = {
            "python3": (0, "Python 3.12.16"),
            "rustc": (0, "rustc 1.100.1"),
            "cargo": (0, "cargo 1.100.1"),
            "uv": (0, "uv 0.13.10"),
            "pnpm": (0, "11.25.0"),
            "go": (0, "go version go1.24.3 linux/amd64"),
            "docker": (0, "Docker version 27.0.0"),
            "forge": (127, ""),
            "copier": (127, ""),
            "cargo-generate": (127, ""),
        }
        probe = lambda cmd: versions.get(cmd[0], (127, ""))  # noqa: E731

        default_report = dev_doctor.run_doctor(
            REPO_ROOT,
            skip_system_checks=True,
            probe=probe,
        )
        self.assertTrue(default_report.ok)

        strict_report = dev_doctor.run_doctor(
            REPO_ROOT,
            require_scaffolding=True,
            skip_system_checks=True,
            probe=probe,
        )
        self.assertFalse(strict_report.ok)
        by_tool = {c.tool: c for c in strict_report.checks}
        self.assertTrue(by_tool["copier"].required)
        self.assertFalse(by_tool["copier"].ok)
        self.assertTrue(by_tool["cargo-generate"].required)
        self.assertFalse(by_tool["cargo-generate"].ok)


if __name__ == "__main__":
    unittest.main()
