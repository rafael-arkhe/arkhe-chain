"""Testes de validação estrutural dos templates de serviço/pacote e workflows reutilizáveis."""

from __future__ import annotations

import os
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
RUST_TEMPLATE_DIR = TEMPLATES_DIR / "rust-crate"
PYTHON_PACKAGE_DIR = TEMPLATES_DIR / "python-package"
PYTHON_TEMPLATE_DIR = PYTHON_PACKAGE_DIR / "template"
LEGACY_RUST_TEMPLATE_DIR = TEMPLATES_DIR / "rust-service"
LEGACY_PYTHON_STATIC_PATHS = (
    PYTHON_PACKAGE_DIR / "pyproject.toml",
    PYTHON_PACKAGE_DIR / "src",
    PYTHON_PACKAGE_DIR / "tests",
)
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
PR_TEMPLATE_PATH = REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
SEVEN_STAGE_LOCAL_TARGETS = ("validate", "compile", "test", "package", "verify", "install")
SEVEN_STAGE_MAKEFILE_TARGETS = (*SEVEN_STAGE_LOCAL_TARGETS, "deploy", "pipeline-local")

SHA40_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@#]+)?@[0-9a-f]{40}$")


def _render_tree(
    src_dir: Path,
    dst_dir: Path,
    replacements: dict[str, str],
    *,
    strip_jinja_suffix: bool = False,
    strip_liquid_suffix: bool = False,
    skip_names: frozenset[str] = frozenset(),
) -> None:
    """Copia um diretório de template aplicando substituições em caminhos e arquivos texto."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src_path in sorted(src_dir.rglob("*")):
        if src_path.name in skip_names:
            continue
        rel_parts = []
        for part in src_path.relative_to(src_dir).parts:
            rendered_part = part
            for needle, value in replacements.items():
                rendered_part = rendered_part.replace(needle, value)
            rel_parts.append(rendered_part)
        if strip_jinja_suffix and src_path.is_file() and rel_parts[-1].endswith(".jinja"):
            rel_parts[-1] = rel_parts[-1].removesuffix(".jinja")
        if strip_liquid_suffix and src_path.is_file() and rel_parts[-1].endswith(".liquid"):
            rel_parts[-1] = rel_parts[-1].removesuffix(".liquid")

        target_path = dst_dir.joinpath(*rel_parts)
        if src_path.is_dir():
            target_path.mkdir(parents=True, exist_ok=True)
            continue

        target_path.parent.mkdir(parents=True, exist_ok=True)
        content = src_path.read_text(encoding="utf-8")
        for needle, value in replacements.items():
            content = content.replace(needle, value)
        target_path.write_text(content, encoding="utf-8")


def _load_workflow(path: Path) -> dict:
    """Carrega um arquivo YAML de workflow tratando a chave booleana `on` do YAML 1.1."""
    data = cwp._load_yaml_document(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} deve ser um mapeamento YAML válido")
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def _parse_makefile(makefile_text: str) -> tuple[set[str], dict[str, tuple[list[str], str]]]:
    """Extrai alvos `.PHONY`, pré-requisitos e receitas do Makefile raiz."""
    phony: set[str] = set()
    targets: dict[str, tuple[list[str], str]] = {}
    current_target: str | None = None
    current_prereqs: list[str] = []
    current_recipe: list[str] = []

    def _flush() -> None:
        if current_target is not None:
            targets[current_target] = (current_prereqs, "\n".join(current_recipe))

    for raw_line in makefile_text.splitlines():
        if raw_line.startswith("\t"):
            if current_target is not None:
                current_recipe.append(raw_line[1:])
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(".PHONY:"):
            phony.update(stripped.split(":", 1)[1].split())
            continue
        if "=" in stripped and (":" not in stripped or stripped.index("=") < stripped.index(":")):
            continue
        if ":" in raw_line and not raw_line.startswith(" "):
            _flush()
            lhs, rhs = raw_line.split(":", 1)
            current_target = lhs.strip()
            current_prereqs = rhs.strip().split()
            current_recipe = []

    _flush()
    return phony, targets


def _normalize_needs(needs_value: object) -> list[str]:
    """Normaliza o campo `needs:` de um job GitHub Actions para lista de strings."""
    if needs_value is None:
        return []
    if isinstance(needs_value, str):
        return [needs_value]
    if isinstance(needs_value, list):
        return [str(item) for item in needs_value]
    raise AssertionError(f"Formato inesperado de needs: {needs_value!r}")


def _collect_workflow_jobs_steps(wf: dict) -> tuple[list[str], str]:
    """Valida permissões mínimas em todos os jobs e agrega `uses:` e `run:`."""
    uses_refs: list[str] = []
    run_chunks: list[str] = []
    for job_name, job in wf["jobs"].items():
        if job.get("permissions") != {"contents": "read"}:
            raise AssertionError(
                f"Job '{job_name}' deve declarar permissions: {{contents: read}}, "
                f"encontrado: {job.get('permissions')!r}"
            )
        for step in job.get("steps", []):
            if "uses" in step:
                uses_refs.append(step["uses"])
            if "run" in step:
                run_chunks.append(step["run"])
    return uses_refs, "\n".join(run_chunks)


class ServiceTemplatesTests(unittest.TestCase):
    def test_rust_and_python_templates_render_valid_manifests(self) -> None:
        """Instancia os templates canônicos Rust e Python e rejeita cópias duplicadas legadas."""
        self.assertTrue(RUST_TEMPLATE_DIR.is_dir(), "templates/rust-crate deve existir")
        self.assertTrue(
            PYTHON_TEMPLATE_DIR.is_dir(),
            "templates/python-package/template deve existir",
        )
        self.assertFalse(
            LEGACY_RUST_TEMPLATE_DIR.exists(),
            "templates/rust-service não deve reaparecer como cópia duplicada; use templates/rust-crate",
        )
        for legacy_path in LEGACY_PYTHON_STATIC_PATHS:
            self.assertFalse(
                legacy_path.exists(),
                f"{legacy_path.relative_to(REPO_ROOT)} não deve reaparecer como cópia estática "
                "duplicada; use templates/python-package/template",
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)

            # 1. Instanciar e validar template canônico Rust (`templates/rust-crate`)
            rust_dst = tmp_root / "arkhe-demo-service"
            _render_tree(
                RUST_TEMPLATE_DIR,
                rust_dst,
                {
                    "{{project-name}}": "arkhe-demo-service",
                    "{{crate_name}}": "arkhe_demo_service",
                    "{{description}}": "Serviço de demonstração gerado pelo template canônico",
                    "{{layer}}": "orchestration",
                    "{{registry_section}}": "domain_crates",
                },
                strip_liquid_suffix=True,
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
            self.assertEqual(
                pkg["description"],
                "Serviço de demonstração gerado pelo template canônico",
            )

            arkhe_meta = pkg.get("metadata", {}).get("arkhe", {})
            self.assertEqual(arkhe_meta.get("owner_repo"), "rafael-arkhe/arkhe-chain")
            self.assertEqual(arkhe_meta.get("layer"), "orchestration")
            self.assertEqual(arkhe_meta.get("registry_section"), "domain_crates")

            self.assertIn("features", cargo_data)
            self.assertEqual(cargo_data["dependencies"].get("serde"), {"workspace": True})
            self.assertEqual(cargo_data["dependencies"].get("thiserror"), {"workspace": True})
            self.assertEqual(cargo_data["dev-dependencies"].get("proptest"), {"workspace": True})
            self.assertEqual(cargo_data["dev-dependencies"].get("serde_json"), {"workspace": True})
            self.assertNotIn(
                "proptest",
                cargo_data.get("dependencies", {}),
                "Template Rust não deve incluir proptest por padrão em [dependencies]",
            )
            self.assertNotIn(
                "libfuzzer-sys",
                cargo_data.get("dependencies", {}),
                "Template Rust não deve incluir libfuzzer-sys por padrão",
            )
            self.assertNotIn(
                "libfuzzer-sys",
                cargo_data.get("dev-dependencies", {}),
                "Template Rust não deve incluir libfuzzer-sys por padrão",
            )

            cargo_gen_toml = rust_dst / "cargo-generate.toml"
            self.assertTrue(cargo_gen_toml.is_file())
            cargo_gen_data = tomllib.loads(cargo_gen_toml.read_text(encoding="utf-8"))
            placeholders = cargo_gen_data.get("placeholders", {})
            for opt_placeholder in ("enable_proptest", "enable_fuzz"):
                self.assertIn(opt_placeholder, placeholders)
                self.assertEqual(placeholders[opt_placeholder].get("type"), "bool")
                self.assertIs(placeholders[opt_placeholder].get("default"), False)

            lib_rs = rust_dst / "src" / "lib.rs"
            self.assertTrue(lib_rs.is_file())
            lib_text = lib_rs.read_text(encoding="utf-8")
            self.assertNotIn("{{", lib_text)
            self.assertIn("#![deny(missing_docs, missing_debug_implementations)]", lib_text)
            self.assertRegex(
                lib_text,
                r"#\[non_exhaustive\]\s+(?:#\[[^\]]+\]\s+)*pub enum ServiceError\b",
                "ServiceError deve declarar #[non_exhaustive] conforme as Rust API Guidelines",
            )

            contract_rs = rust_dst / "tests" / "contract.rs"
            self.assertTrue(contract_rs.is_file())
            contract_text = contract_rs.read_text(encoding="utf-8")
            self.assertIn("use arkhe_demo_service::", contract_text)
            self.assertIn("proptest!", contract_text)
            self.assertNotIn("{{", contract_text)

            readme_md = rust_dst / "README.md"
            self.assertTrue(readme_md.is_file())
            readme_text = readme_md.read_text(encoding="utf-8")
            self.assertNotIn("{{", readme_text)
            self.assertIn('RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked', readme_text)
            self.assertIn("cargo-fuzz", readme_text)
            self.assertIn("fuzz/Cargo.toml", readme_text)

            # 2. Instanciar e validar template canônico Python (`templates/python-package/template`)
            py_dst = tmp_root / "arkhe-demo-pkg"
            _render_tree(
                PYTHON_TEMPLATE_DIR,
                py_dst,
                {
                    "{{ package_name }}": "arkhe-demo-pkg",
                    "{{ module_name }}": "arkhe_demo_pkg",
                    "{{ description }}": "Pacote Python de demonstração gerado pelo template canônico",
                    "{{ min_python }}": ">=3.11,<3.14",
                },
                strip_jinja_suffix=True,
                skip_names=frozenset({".copier-answers.yml.jinja"}),
            )

            pyproject = py_dst / "pyproject.toml"
            self.assertTrue(pyproject.is_file())
            py_data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            self.assertEqual(py_data["project"]["name"], "arkhe-demo-pkg")
            self.assertEqual(py_data["project"]["requires-python"], ">=3.11,<3.14")
            dev_deps = py_data["project"]["optional-dependencies"]["dev"]
            self.assertIn("pytest>=8.0", dev_deps)
            self.assertIn("ruff>=0.4", dev_deps)
            self.assertEqual(py_data["tool"]["setuptools"]["packages"]["find"]["where"], ["src"])

            module_file = py_dst / "src" / "arkhe_demo_pkg" / "__init__.py"
            test_file = py_dst / "tests" / "test_arkhe_demo_pkg.py"
            self.assertTrue(module_file.is_file())
            self.assertTrue(test_file.is_file())
            self.assertNotIn("{{", module_file.read_text(encoding="utf-8"))
            self.assertNotIn("{{", test_file.read_text(encoding="utf-8"))
            py_compile.compile(str(module_file), doraise=True)
            py_compile.compile(str(test_file), doraise=True)

            # Executa o teste consumidor do pacote Python em subproc isolado
            probe_script = textwrap.dedent(
                """\
                import sys
                sys.path.insert(0, "src")
                from arkhe_demo_pkg import PACKAGE_NAME, healthcheck

                assert PACKAGE_NAME == "arkhe-demo-pkg"
                payload = healthcheck()
                assert payload == {"package": "arkhe-demo-pkg", "status": "ok"}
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
        for required_input in ("package", "features", "working_directory", "fuzz_target"):
            self.assertIn(required_input, inputs)
        self.assertTrue(inputs["package"].get("required"))
        self.assertFalse(inputs["fuzz_target"].get("required", False))
        self.assertEqual(inputs["fuzz_target"].get("default"), "")
        self.assertIn("outputs", wf_call)
        self.assertIn("package", wf_call["outputs"])
        self.assertIn("working_directory", wf_call["outputs"])

        self.assertEqual(wf.get("permissions"), {"contents": "read"})
        uses_refs, run_script = _collect_workflow_jobs_steps(wf)
        self.assertGreaterEqual(len(uses_refs), 2)
        for ref in uses_refs:
            self.assertRegex(ref, SHA40_USES_RE, f"Action deve estar fixada por SHA-40: {ref}")

        self.assertIn("cargo fmt", run_script)
        self.assertIn("--check", run_script)
        self.assertIn("cargo clippy --locked", run_script)
        self.assertIn('RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked', run_script)
        self.assertIn("cargo test --locked -p", run_script)
        self.assertIn("arkhe-chain-fuzz", run_script)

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
        uses_refs, run_script = _collect_workflow_jobs_steps(wf)
        self.assertGreaterEqual(len(uses_refs), 3)
        for ref in uses_refs:
            self.assertRegex(ref, SHA40_USES_RE, f"Action deve estar fixada por SHA-40: {ref}")

        self.assertIn("uv sync --frozen", run_script)
        self.assertIn("ruff check", run_script)
        self.assertIn("pytest", run_script)

    def test_reusable_service_workflows_have_real_callers(self) -> None:
        """Exige ao menos 1 chamador real em .github/workflows/ para cada workflow reutilizável."""
        targets = (
            "reusable-rust-service-ci.yml",
            "reusable-python-package-ci.yml",
        )
        workflow_files = sorted(
            path for path in WORKFLOWS_DIR.iterdir() if path.suffix in {".yml", ".yaml"}
        )

        for target_name in targets:
            target_path = WORKFLOWS_DIR / target_name
            self.assertTrue(target_path.is_file(), f"{target_name} deve existir")
            target_wf = _load_workflow(target_path)
            wf_call = target_wf.get("on", {}).get("workflow_call", {})
            schema_inputs = wf_call.get("inputs", {})
            self.assertIsInstance(
                schema_inputs,
                dict,
                f"{target_name} deve declarar on.workflow_call.inputs",
            )
            allowed_inputs = set(schema_inputs.keys())
            required_inputs = {
                name
                for name, meta in schema_inputs.items()
                if isinstance(meta, dict) and meta.get("required") is True
            }

            local_ref = f"./.github/workflows/{target_name}"
            remote_re = re.compile(
                rf"^rafael-arkhe/arkhe-chain/\.github/workflows/{re.escape(target_name)}@[0-9a-f]{{40}}$"
            )
            callers: list[tuple[str, str]] = []

            for wf_path in workflow_files:
                if wf_path.name == target_name:
                    continue
                caller_wf = _load_workflow(wf_path)
                jobs = caller_wf.get("jobs")
                if not isinstance(jobs, dict):
                    continue
                for job_id, job_def in jobs.items():
                    if not isinstance(job_def, dict):
                        continue
                    uses_ref = job_def.get("uses")
                    if not isinstance(uses_ref, str):
                        continue
                    if uses_ref != local_ref and not remote_re.match(uses_ref):
                        continue

                    with_map = job_def.get("with") or {}
                    self.assertIsInstance(
                        with_map,
                        dict,
                        f"{wf_path.name} [job: {job_id}]: `with:` deve ser um mapeamento",
                    )

                    # Todos os inputs obrigatórios devem estar presentes e não vazios
                    for req_key in sorted(required_inputs):
                        self.assertIn(
                            req_key,
                            with_map,
                            f"{wf_path.name} [job: {job_id}]: input obrigatório `{req_key}` ausente para {target_name}",
                        )
                        req_val = with_map[req_key]
                        self.assertNotIn(
                            req_val,
                            (None, ""),
                            f"{wf_path.name} [job: {job_id}]: input obrigatório `{req_key}` vazio para {target_name}",
                        )

                    # Nenhum input desconhecido pode ser passado
                    unknown_keys = set(with_map.keys()) - allowed_inputs
                    self.assertEqual(
                        unknown_keys,
                        set(),
                        f"{wf_path.name} [job: {job_id}]: inputs incompatíveis com {target_name}: {sorted(unknown_keys)}",
                    )

                    # Validação de tipos compatíveis com o contrato workflow_call
                    for key, val in with_map.items():
                        expected_type = schema_inputs[key].get("type")
                        if isinstance(val, str) and "${{" in val:
                            continue
                        if expected_type == "string":
                            self.assertIsInstance(
                                val,
                                str,
                                f"{wf_path.name} [job: {job_id}]: input `{key}` deve ser string",
                            )
                        elif expected_type == "boolean":
                            self.assertIsInstance(
                                val,
                                bool,
                                f"{wf_path.name} [job: {job_id}]: input `{key}` deve ser boolean",
                            )
                        elif expected_type == "number":
                            if isinstance(val, str):
                                try:
                                    float(val)
                                except ValueError as exc:
                                    raise AssertionError(
                                        f"{wf_path.name} [job: {job_id}]: input `{key}` deve ser number"
                                    ) from exc
                            else:
                                self.assertTrue(
                                    isinstance(val, (int, float)) and not isinstance(val, bool),
                                    f"{wf_path.name} [job: {job_id}]: input `{key}` deve ser number",
                                )

                    # Permissões mínimas no chamador (sem escalonamento de escrita)
                    effective_perms = (
                        job_def.get("permissions")
                        if "permissions" in job_def
                        else caller_wf.get("permissions")
                    )
                    self.assertEqual(
                        effective_perms,
                        {"contents": "read"},
                        f"{wf_path.name} [job: {job_id}]: chamador deve manter permissions: {{contents: read}}",
                    )

                    # Validação de existência dos caminhos literais no repositório
                    working_dir = with_map.get("working_directory", ".")
                    if isinstance(working_dir, str) and "${{" not in working_dir:
                        work_root = (REPO_ROOT / working_dir).resolve()
                        self.assertTrue(
                            work_root.is_dir(),
                            f"{wf_path.name} [job: {job_id}]: working_directory inexistente: {working_dir}",
                        )
                        if target_name == "reusable-python-package-ci.yml":
                            pkg_dir = with_map.get("package_dir")
                            if isinstance(pkg_dir, str) and "${{" not in pkg_dir:
                                pkg_path = work_root / pkg_dir
                                self.assertTrue(
                                    (pkg_path / "pyproject.toml").is_file(),
                                    f"{wf_path.name} [job: {job_id}]: pyproject.toml ausente em {pkg_dir}",
                                )
                                tests_rel = with_map.get("tests_path", "tests")
                                if isinstance(tests_rel, str) and "${{" not in tests_rel:
                                    self.assertTrue(
                                        (work_root / tests_rel).exists()
                                        or (pkg_path / tests_rel).exists(),
                                        f"{wf_path.name} [job: {job_id}]: tests_path inexistente: {tests_rel}",
                                    )

                    callers.append((wf_path.name, job_id))

            self.assertGreaterEqual(
                len(callers),
                1,
                f"FAIL_CLOSED: {target_name} não possui nenhum chamador real em .github/workflows/",
            )

    def test_makefile_and_reusable_workflows_enforce_7_stage_pipeline(self) -> None:
        """Falha imediatamente se algum dos 7 estágios ou sua ordem fail-closed for removida."""
        makefile_path = REPO_ROOT / "Makefile"
        self.assertTrue(makefile_path.is_file(), "Makefile deve existir na raiz de arkhe-chain")
        makefile_content = makefile_path.read_text(encoding="utf-8")
        phony, targets = _parse_makefile(makefile_content)

        expected_stages = (
            "validate",
            "compile",
            "test",
            "package",
            "verify",
            "install",
            "deploy",
        )
        for stage in (*expected_stages, "pipeline-local"):
            self.assertIn(stage, phony, f"Makefile deve declarar `{stage}` em `.PHONY`")
            self.assertIn(stage, targets, f"Makefile deve definir o alvo `{stage}:`")

        validate_prereqs, _ = targets["validate"]
        for req in ("verify-static", "check-contracts", "fmt"):
            self.assertIn(req, validate_prereqs, f"`validate` deve incluir `{req}`")

        expected_chain = (
            ("compile", "validate"),
            ("test", "compile"),
            ("package", "test"),
            ("verify", "package"),
            ("install", "verify"),
            ("deploy", "verify"),
        )
        for stage, required_prev in expected_chain:
            prereqs, _ = targets[stage]
            self.assertIn(
                required_prev,
                prereqs,
                f"Estágio `{stage}` deve depender fail-closed de `{required_prev}` "
                f"(atual: {prereqs})",
            )

        self.assertRegex(
            makefile_content,
            r"(?m)^RELEASE_TIER\s*\?=\s*commercial_ga\s*$",
            "Makefile deve declarar `RELEASE_TIER ?= commercial_ga` como padrão fail-closed",
        )

        _, deploy_recipe = targets["deploy"]
        self.assertNotIn(
            "RELEASE_LEDGER_VERIFIED",
            deploy_recipe,
            "`deploy` não pode aceitar bypass booleano auto-declarado `RELEASE_LEDGER_VERIFIED`",
        )
        self.assertIn(
            "scripts/verify_release_evidence.py",
            deploy_recipe,
            "`deploy` deve invocar `scripts/verify_release_evidence.py` para validar o release ledger",
        )
        self.assertIn(
            "--evaluate-release-train",
            deploy_recipe,
            "`deploy` deve executar `verify_release_evidence.py --evaluate-release-train` em modo fail-closed",
        )
        self.assertIn(
            "--tier",
            deploy_recipe,
            "`deploy` deve repassar `--tier` (`commercial_ga` ou `technical_preview`) ao verificador",
        )
        self.assertIn(
            "RELEASE_TIER",
            deploy_recipe,
            "`deploy` deve repassar `--tier` a partir de `RELEASE_TIER`",
        )
        self.assertIn(
            "DEPLOY_CONFIRM",
            deploy_recipe,
            "`deploy` deve preservar o portão `DEPLOY_CONFIRM=1`",
        )
        self.assertIn(
            "git tag -v",
            deploy_recipe,
            "`deploy` deve preservar a verificação de tag assinada `git tag -v`",
        )
        self.assertIn(
            "FAIL_CLOSED",
            deploy_recipe,
            "`deploy` deve abortar com diagnóstico `FAIL_CLOSED` quando bloqueado",
        )

        local_prereqs, _ = targets["pipeline-local"]
        self.assertEqual(
            local_prereqs,
            ["validate", "compile", "test", "package", "verify", "install"],
            "`pipeline-local` deve encadear sequencialmente os estágios 1–6",
        )

        dry_run = subprocess.run(
            ["make", "-n", "pipeline-local"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            dry_run.returncode,
            0,
            f"`make -n pipeline-local` falhou: {dry_run.stderr}",
        )

        expected_wf_needs = (
            ("validate", []),
            ("compile", ["validate"]),
            ("test", ["compile"]),
            ("package", ["test"]),
            ("verify", ["package"]),
        )
        for wf_name in (
            "reusable-rust-service-ci.yml",
            "reusable-python-package-ci.yml",
        ):
            wf = _load_workflow(WORKFLOWS_DIR / wf_name)
            self.assertEqual(wf.get("permissions"), {"contents": "read"})
            self.assertIn("concurrency", wf, f"{wf_name} deve declarar `concurrency:`")
            jobs = wf["jobs"]
            for job_name, required_needs in expected_wf_needs:
                self.assertIn(
                    job_name,
                    jobs,
                    f"{wf_name} deve declarar o job de estágio `{job_name}`",
                )
                actual_needs = _normalize_needs(jobs[job_name].get("needs"))
                for dep in required_needs:
                    self.assertIn(
                        dep,
                        actual_needs,
                        f"{wf_name}: job `{job_name}` deve encadear `needs: {dep}` "
                        f"(atual: {actual_needs})",
                    )
            uses_refs, _ = _collect_workflow_jobs_steps(wf)
            for ref in uses_refs:
                self.assertRegex(ref, SHA40_USES_RE, f"{wf_name}: Action sem SHA-40: {ref}")

    def test_pr_template_contains_three_delivery_guardrails(self) -> None:
        """Verifica que o PR template inclui o checklist objetivo dos 3 guardrails."""
        content = PR_TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("Teste consumidor que falha", content)
        self.assertIn("Orçamento de arquivos", content)
        self.assertIn("Impacto em contratos ABI/Protobuf e ADRs", content)

    def test_makefile_7_stage_targets(self) -> None:
        """Valida o contrato dos 7 estágios e `pipeline-local` no Makefile de arkhe-chain."""
        self.assertTrue(MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório")
        content = MAKEFILE_PATH.read_text(encoding="utf-8")

        phony_targets: set[str] = set()
        for match in re.finditer(r"^\.PHONY\s*:\s*(.+)$", content, re.MULTILINE):
            phony_targets.update(match.group(1).split())

        defined_targets: dict[str, list[str]] = {}
        for match in re.finditer(r"^([A-Za-z0-9_.-]+)\s*:(?!=)(.*)$", content, re.MULTILINE):
            name = match.group(1)
            if name.startswith("."):
                continue
            defined_targets[name] = match.group(2).split()

        for target in SEVEN_STAGE_MAKEFILE_TARGETS:
            self.assertIn(
                target,
                phony_targets,
                f"Alvo `{target}` deve constar em .PHONY no Makefile",
            )
            self.assertIn(
                target,
                defined_targets,
                f"Alvo `{target}` deve ser definido explicitamente no Makefile",
            )

        self.assertEqual(
            tuple(defined_targets["pipeline-local"]),
            SEVEN_STAGE_LOCAL_TARGETS,
            "`pipeline-local` deve encadear exatamente os estágios locais 1–6 em ordem canônica",
        )
        self.assertIn(
            "verify",
            defined_targets["deploy"],
            "`deploy` deve depender explicitamente do portão `verify`",
        )

        make_bin = shutil.which("make")
        if make_bin is not None:
            dry_local = subprocess.run(
                [make_bin, "-n", "-f", str(MAKEFILE_PATH), "pipeline-local"],
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                dry_local.returncode,
                0,
                f"`make -n pipeline-local` falhou: {dry_local.stderr}",
            )
            for expected_cmd in (
                "check_repo_hygiene.py",
                "check_pt_br_locale.py",
                "cargo build --workspace --locked",
                "cargo test --workspace --locked",
                "check_release_gates.py --check",
            ):
                self.assertIn(expected_cmd, dry_local.stdout)

            dry_deploy = subprocess.run(
                [make_bin, "-n", "-f", str(MAKEFILE_PATH), "deploy"],
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                dry_deploy.returncode,
                0,
                f"`make -n deploy` falhou: {dry_deploy.stderr}",
            )
            self.assertIn("check_release_gates.py --check", dry_deploy.stdout)

            fail_closed_deploy = subprocess.run(
                [make_bin, "-f", str(MAKEFILE_PATH), "-o", "verify", "deploy"],
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(
                fail_closed_deploy.returncode,
                0,
                "`make deploy` sem DEPLOY_CONFIRM=1 deve falhar em modo fail-closed",
            )
            self.assertIn("fail-closed", fail_closed_deploy.stderr.lower())

    def test_makefile_deploy_fails_closed_when_release_evidence_ledger_unverified(
        self,
    ) -> None:
        """Falha imediatamente se `deploy` não executar verify_release_evidence.py em modo fail-closed."""
        make_bin = shutil.which("make")
        self.assertIsNotNone(
            make_bin,
            "Binário `make` é obrigatório para validar o portão fail-closed de `deploy`",
        )
        assert make_bin is not None

        env_with_legacy_bypass = {**os.environ, "RELEASE_LEDGER_VERIFIED": "1"}
        cases = (
            (
                "commercial_ga",
                [
                    make_bin,
                    "-f",
                    str(MAKEFILE_PATH),
                    "-o",
                    "verify",
                    "deploy",
                    "DEPLOY_CONFIRM=1",
                    "RELEASE_TIER=commercial_ga",
                    "RELEASE_TAG=v0.0.0",
                ],
                None,
            ),
            (
                "commercial_ga_with_legacy_env_bypass",
                [
                    make_bin,
                    "-f",
                    str(MAKEFILE_PATH),
                    "-o",
                    "verify",
                    "deploy",
                    "DEPLOY_CONFIRM=1",
                    "RELEASE_LEDGER_VERIFIED=1",
                    "RELEASE_TIER=commercial_ga",
                    "RELEASE_TAG=v0.0.0",
                ],
                env_with_legacy_bypass,
            ),
            (
                "technical_preview",
                [
                    make_bin,
                    "-f",
                    str(MAKEFILE_PATH),
                    "-o",
                    "verify",
                    "deploy",
                    "DEPLOY_CONFIRM=1",
                    "RELEASE_TIER=technical_preview",
                    "RELEASE_TAG=v0.0.0",
                ],
                env_with_legacy_bypass,
            ),
        )
        for label, cmd, env in cases:
            with self.subTest(case=label):
                result = subprocess.run(
                    cmd,
                    cwd=REPO_ROOT,
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(
                    result.returncode,
                    0,
                    f"`make deploy` ({label}) deve falhar fechado sem bundles em evidence/release-ledger/",
                )
                combined_output = f"{result.stdout}\n{result.stderr}"
                self.assertIn(
                    "RELEASE_GATE_MISSING_M1",
                    combined_output,
                    f"`make deploy` ({label}) deve emitir RELEASE_GATE_MISSING_M1 via "
                    f"scripts/verify_release_evidence.py; saída obtida:\n{combined_output}",
                )

    def test_python_template_tree_passes_jinja_ssti_guard_and_blocks_dunder_injection(
        self,
    ) -> None:
        """Valida `templates/python-package/template` na guarda anti-SSTI e bloqueia travessia dunder no scaffold."""
        runtime_dir = (REPO_ROOT / "cognition" / "arkhe-runtime").resolve()
        if str(runtime_dir) not in sys.path:
            sys.path.insert(0, str(runtime_dir))
        import scaffold as scaffold_cli
        from arkhe_runtime.jinja_ssti_guard import validate_template_tree

        reports = validate_template_tree(PYTHON_TEMPLATE_DIR)
        self.assertGreaterEqual(len(reports), 5)

        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            dst_tpl = fake_repo / "templates" / "python-package"
            shutil.copytree(PYTHON_PACKAGE_DIR, dst_tpl)
            malicious_jinja = dst_tpl / "template" / "README.md.jinja"
            malicious_jinja.write_text(
                "{{ ''.__class__.__mro__[1].__subclasses__() }}\n",
                encoding="utf-8",
            )
            with self.assertRaises(scaffold_cli.ScaffoldCliError) as ctx:
                scaffold_cli.build_python_command(
                    repo_root=fake_repo,
                    destination=Path("python/packages/demo"),
                    which=lambda _tool: "/usr/bin/copier",
                )
            self.assertIn("FAIL_CLOSED:", str(ctx.exception))
            self.assertIn("jinja_ssti_dunder_traversal", str(ctx.exception))

    def test_makefile_and_ci_integrate_go_evidence_api(self) -> None:
        """Exige `go vet ./...` em `compile`, `go test -race` em `test` e job `go-evidence-api` no CI."""
        makefile_content = MAKEFILE_PATH.read_text(encoding="utf-8")
        _, targets = _parse_makefile(makefile_content)

        self.assertIn("compile", targets)
        _, compile_recipe = targets["compile"]
        self.assertIn(
            "evidence/aaca-evidence-api",
            compile_recipe,
            "`compile` no Makefile deve incluir o módulo Go `evidence/aaca-evidence-api`",
        )
        self.assertIn(
            "go vet ./...",
            compile_recipe,
            "`compile` no Makefile deve executar `go vet ./...` em `evidence/aaca-evidence-api`",
        )

        self.assertIn("test", targets)
        _, test_recipe = targets["test"]
        self.assertIn(
            "evidence/aaca-evidence-api",
            test_recipe,
            "`test` no Makefile deve incluir o módulo Go `evidence/aaca-evidence-api`",
        )
        self.assertIn(
            "go test -race",
            test_recipe,
            "`test` no Makefile deve executar `go test -race` em `evidence/aaca-evidence-api`",
        )

        ci_wf = _load_workflow(WORKFLOWS_DIR / "ci.yml")
        jobs = ci_wf["jobs"]
        self.assertIn(
            "go-evidence-api",
            jobs,
            ".github/workflows/ci.yml deve declarar o job `go-evidence-api`",
        )
        go_job = jobs["go-evidence-api"]
        self.assertEqual(
            go_job.get("permissions"),
            {"contents": "read"},
            "Job `go-evidence-api` deve declarar permissions: {contents: read}",
        )
        go_uses = [step["uses"] for step in go_job.get("steps", []) if "uses" in step]
        self.assertGreaterEqual(len(go_uses), 2)
        for ref in go_uses:
            self.assertRegex(ref, SHA40_USES_RE, f"Action sem SHA-40 em go-evidence-api: {ref}")
        go_runs = "\n".join(step["run"] for step in go_job.get("steps", []) if "run" in step)
        self.assertIn("go vet ./...", go_runs)
        self.assertIn("go test", go_runs)
        self.assertIn("-race", go_runs)

        agg_needs = _normalize_needs(jobs["ci-evidence-gate"].get("needs"))
        self.assertIn(
            "go-evidence-api",
            agg_needs,
            "Job `go-evidence-api` deve estar conectado ao agregador `ci-evidence-gate`",
        )

    def test_external_git_consumer_cargo_metadata_has_no_template_package_name_error(
        self,
    ) -> None:
        """Regressão: `cargo metadata` em consumidor git externo não pode falhar em templates/rust-crate."""
        cargo_bin = shutil.which("cargo")
        self.assertIsNotNone(cargo_bin, "Binário `cargo` é obrigatório para este teste consumidor")
        assert cargo_bin is not None

        git_bin = shutil.which("git")
        self.assertIsNotNone(git_bin, "Binário `git` é obrigatório para este teste consumidor")
        assert git_bin is not None

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            upstream_repo = tmp_root / "arkhe-chain-mirror"
            upstream_repo.mkdir()

            # Espelha a estrutura relevante de arkhe-chain: workspace raiz com templates/rust-crate
            # em `exclude` e um crate mínimo consumível via dependência git.
            shutil.copytree(RUST_TEMPLATE_DIR, upstream_repo / "templates" / "rust-crate")
            probe_crate = upstream_repo / "crates" / "probe-dep"
            (probe_crate / "src").mkdir(parents=True)
            (probe_crate / "src" / "lib.rs").write_text(
                'pub fn ping() -> &\'static str { "ok" }\n',
                encoding="utf-8",
            )
            (probe_crate / "Cargo.toml").write_text(
                textwrap.dedent(
                    """\
                    [package]
                    name = "probe-dep"
                    version = "0.1.0"
                    edition = "2021"
                    """
                ),
                encoding="utf-8",
            )
            (upstream_repo / "Cargo.toml").write_text(
                textwrap.dedent(
                    """\
                    [workspace]
                    resolver = "2"
                    members = ["crates/probe-dep"]
                    exclude = ["templates/rust-crate"]
                    """
                ),
                encoding="utf-8",
            )

            for git_cmd in (
                [git_bin, "init", "-q"],
                [git_bin, "add", "-A"],
                [
                    git_bin,
                    "-c",
                    "user.name=Arkhe CI",
                    "-c",
                    "user.email=ci@arkhe.local",
                    "commit",
                    "-q",
                    "-m",
                    "snapshot",
                ],
            ):
                res = subprocess.run(
                    git_cmd,
                    cwd=upstream_repo,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"Falha ao preparar repo git: {res.stderr}")

            consumer_dir = tmp_root / "external-consumer"
            (consumer_dir / "src").mkdir(parents=True)
            (consumer_dir / "src" / "lib.rs").write_text(
                "pub fn check() -> &'static str { probe_dep::ping() }\n",
                encoding="utf-8",
            )
            (consumer_dir / "Cargo.toml").write_text(
                textwrap.dedent(
                    f"""\
                    [package]
                    name = "external-git-consumer"
                    version = "0.1.0"
                    edition = "2021"

                    [dependencies]
                    probe-dep = {{ git = "{upstream_repo.as_uri()}" }}
                    """
                ),
                encoding="utf-8",
            )

            meta = subprocess.run(
                [cargo_bin, "metadata", "--format-version", "1"],
                cwd=consumer_dir,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                meta.returncode,
                0,
                f"`cargo metadata` em consumidor git externo falhou:\n{meta.stderr}",
            )
            self.assertNotIn(
                "invalid character `{` in package name",
                meta.stderr,
                f"Cargo 1.96+ reportou erro de manifesto template ao varrer repo git:\n{meta.stderr}",
            )
            self.assertNotIn(
                "{{project-name}}",
                meta.stderr,
                f"Placeholder `{{{{project-name}}}}` vazou na varredura git do Cargo:\n{meta.stderr}",
            )

        self.assertFalse(
            (RUST_TEMPLATE_DIR / "Cargo.toml").exists(),
            "templates/rust-crate/Cargo.toml deve ser renomeado para Cargo.toml.liquid",
        )
        self.assertTrue(
            (RUST_TEMPLATE_DIR / "Cargo.toml.liquid").is_file(),
            "templates/rust-crate/Cargo.toml.liquid deve existir para compatibilidade com cargo-generate",
        )


if __name__ == "__main__":
    unittest.main()
