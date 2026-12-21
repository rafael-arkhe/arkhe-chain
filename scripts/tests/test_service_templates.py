"""Testes de validação estrutural dos templates de serviço/pacote e workflows reutilizáveis."""

from __future__ import annotations

import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

TEMPLATES_DIR = REPO_ROOT / "templates"
RUST_TEMPLATE_DIR = TEMPLATES_DIR / "rust-service"
PYTHON_TEMPLATE_DIR = TEMPLATES_DIR / "python-package"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
PR_TEMPLATE_PATH = REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"

SHA40_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@#]+)?@[0-9a-f]{40}$")


def _render_tree(src_dir: Path, dst_dir: Path, replacements: dict[str, str]) -> None:
    """Copia um diretório de template e aplica substituições de marcadores em arquivos texto."""
    shutil.copytree(src_dir, dst_dir)
    for path in sorted(dst_dir.rglob("*")):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8")
        for needle, value in replacements.items():
            content = content.replace(needle, value)
        path.write_text(content, encoding="utf-8")


def _load_workflow(path: Path) -> dict:
    """Carrega um arquivo YAML de workflow tratando a chave booleana `on` do YAML 1.1."""
    data = cwp._load_yaml_document(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} deve ser um mapeamento YAML válido")
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


class ServiceTemplatesTests(unittest.TestCase):
    def test_rust_and_python_templates_render_valid_manifests(self) -> None:
        """Instancia os templates Rust e Python em diretório temporário e valida os manifestos."""
        self.assertTrue(RUST_TEMPLATE_DIR.is_dir(), "templates/rust-service deve existir")
        self.assertTrue(PYTHON_TEMPLATE_DIR.is_dir(), "templates/python-package deve existir")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)

            # 1. Instanciar e validar template Rust
            rust_dst = tmp_root / "arkhe-demo-service"
            _render_tree(
                RUST_TEMPLATE_DIR,
                rust_dst,
                {
                    "{{service_name}}": "arkhe-demo-service",
                    "{{service_crate}}": "arkhe_demo_service",
                    "{{service_description}}": "Serviço de demonstração gerado pelo template canônico",
                    "{{canonical_path}}": "orchestration/arkhe-demo-service",
                    "{{min_rev}}": "0123456789abcdef0123456789abcdef01234567",
                    "{{layer}}": "orchestration",
                },
            )

            cargo_toml = rust_dst / "Cargo.toml"
            self.assertTrue(cargo_toml.is_file())
            cargo_data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
            self.assertNotIn(
                "workspace",
                cargo_data,
                "Template Rust não deve declarar [workspace] próprio",
            )
            pkg = cargo_data["package"]
            self.assertEqual(pkg["name"], "arkhe-demo-service")
            self.assertEqual(pkg["version"], {"workspace": True})
            self.assertEqual(pkg["edition"], {"workspace": True})
            self.assertEqual(pkg["license"], {"workspace": True})

            self.assertTrue((rust_dst / "src" / "lib.rs").is_file())
            contract_rs = rust_dst / "tests" / "contract.rs"
            self.assertTrue(contract_rs.is_file())
            contract_text = contract_rs.read_text(encoding="utf-8")
            self.assertIn("use arkhe_demo_service::", contract_text)
            self.assertNotIn("{{", contract_text)

            reg_entry = rust_dst / "architecture-registry.entry.toml"
            self.assertTrue(reg_entry.is_file())
            reg_data = tomllib.loads(reg_entry.read_text(encoding="utf-8"))
            crate_entry = reg_data["reserved_crates"]["arkhe-demo-service"]
            self.assertEqual(crate_entry["owner_repo"], "rafael-arkhe/arkhe-chain")
            self.assertEqual(crate_entry["canonical_path"], "orchestration/arkhe-demo-service")
            self.assertEqual(crate_entry["layer"], "orchestration")

            # 2. Instanciar e validar template Python
            py_dst = tmp_root / "arkhe-demo-pkg"
            _render_tree(
                PYTHON_TEMPLATE_DIR,
                py_dst,
                {
                    "{{package_name}}": "arkhe-demo-pkg",
                    "{{package_description}}": "Pacote Python de demonstração gerado pelo template canônico",
                },
            )

            pyproject = py_dst / "pyproject.toml"
            self.assertTrue(pyproject.is_file())
            py_data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            self.assertEqual(py_data["project"]["name"], "arkhe-demo-pkg")
            self.assertIn("requires-python", py_data["project"])
            self.assertEqual(py_data["tool"]["setuptools"]["packages"]["find"]["where"], ["src"])

            module_file = py_dst / "src" / "arkhe_service_template" / "__init__.py"
            test_file = py_dst / "tests" / "test_contract.py"
            self.assertTrue(module_file.is_file())
            self.assertTrue(test_file.is_file())
            py_compile.compile(str(module_file), doraise=True)
            py_compile.compile(str(test_file), doraise=True)

            # Executa o teste consumidor do pacote Python em subproc isolado
            probe_script = textwrap.dedent(
                """\
                import sys
                sys.path.insert(0, "src")
                from arkhe_service_template import ServiceContractError, validate_request_id

                assert validate_request_id(" ok ") == "ok"
                try:
                    validate_request_id("   ")
                except ServiceContractError:
                    pass
                else:
                    raise AssertionError("deveria falhar fechado")
                """
            )
            run_check = subprocess.run(
                [sys.executable, "-c", probe_script],
                cwd=py_dst,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                run_check.returncode,
                0,
                f"Contrato Python falhou na instanciação: {run_check.stderr}",
            )

    def test_reusable_rust_service_workflow_interface_and_security(self) -> None:
        """Valida inputs, outputs, permissões mínimas, SHA-pinning e comandos do workflow Rust."""
        wf_path = WORKFLOWS_DIR / "reusable-rust-service-ci.yml"
        self.assertTrue(wf_path.is_file(), "reusable-rust-service-ci.yml deve existir")
        wf = _load_workflow(wf_path)

        wf_call = wf["on"]["workflow_call"]
        inputs = wf_call["inputs"]
        for required_input in ("package", "features", "working_directory"):
            self.assertIn(required_input, inputs)
        self.assertTrue(inputs["package"].get("required"))
        self.assertIn("outputs", wf_call)
        self.assertIn("package", wf_call["outputs"])
        self.assertIn("working_directory", wf_call["outputs"])

        self.assertEqual(wf.get("permissions"), {"contents": "read"})
        job = wf["jobs"]["rust-service-ci"]
        self.assertEqual(job.get("permissions"), {"contents": "read"})

        steps = job["steps"]
        uses_refs = [step["uses"] for step in steps if "uses" in step]
        self.assertGreaterEqual(len(uses_refs), 2)
        for ref in uses_refs:
            self.assertRegex(ref, SHA40_USES_RE, f"Action deve estar fixada por SHA-40: {ref}")

        run_script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("cargo fmt", run_script)
        self.assertIn("--check", run_script)
        self.assertIn("cargo clippy --locked", run_script)
        self.assertIn("cargo test --locked -p", run_script)

    def test_reusable_python_package_workflow_interface_and_security(self) -> None:
        """Valida inputs, outputs, permissões mínimas, SHA-pinning e comandos do workflow Python."""
        wf_path = WORKFLOWS_DIR / "reusable-python-package-ci.yml"
        self.assertTrue(wf_path.is_file(), "reusable-python-package-ci.yml deve existir")
        wf = _load_workflow(wf_path)

        wf_call = wf["on"]["workflow_call"]
        inputs = wf_call["inputs"]
        for required_input in ("package_dir", "tests_path", "python_version"):
            self.assertIn(required_input, inputs)
        self.assertTrue(inputs["package_dir"].get("required"))
        self.assertIn("outputs", wf_call)
        self.assertIn("package_dir", wf_call["outputs"])
        self.assertIn("tests_path", wf_call["outputs"])

        self.assertEqual(wf.get("permissions"), {"contents": "read"})
        job = wf["jobs"]["python-package-ci"]
        self.assertEqual(job.get("permissions"), {"contents": "read"})

        steps = job["steps"]
        uses_refs = [step["uses"] for step in steps if "uses" in step]
        self.assertGreaterEqual(len(uses_refs), 3)
        for ref in uses_refs:
            self.assertRegex(ref, SHA40_USES_RE, f"Action deve estar fixada por SHA-40: {ref}")

        run_script = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("uv sync --frozen", run_script)
        self.assertIn("ruff check", run_script)
        self.assertIn("pytest", run_script)

    def test_pr_template_contains_three_delivery_guardrails(self) -> None:
        """Verifica que o PR template inclui o checklist objetivo dos 3 guardrails."""
        content = PR_TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("Teste consumidor que falha", content)
        self.assertIn("Orçamento de arquivos", content)
        self.assertIn("Impacto em contratos ABI/Protobuf e ADRs", content)


if __name__ == "__main__":
    unittest.main()
