#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/dev_doctor.py`."""

from __future__ import annotations

import ast
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dev_doctor  # noqa: E402

REQUIRED_CHECK_FIELDS = {"tool", "required", "found", "ok", "hint", "category"}


def _make_fake_probe(
    responses: dict[str, tuple[int, str]] | dict[tuple[str, ...], tuple[int, str]],
):
    def _probe(cmd: list[str]) -> tuple[int, str]:
        cmd_key = tuple(cmd)
        if cmd_key in responses:
            return responses[cmd_key]  # type: ignore[index]
        return responses.get(cmd[0], (127, ""))  # type: ignore[arg-type]

    return _probe


def _healthy_responses() -> dict[str, tuple[int, str]]:
    return {
        "python3": (0, "Python 3.12.16"),
        "rustc": (0, "rustc 1.100.1 (20ddd0171 2026-11-25)"),
        "cargo": (0, "cargo 1.100.1 (3acc79c0c 2026-11-05)"),
        "uv": (0, "uv 0.13.10 (x86_64-unknown-linux-gnu)"),
        "pnpm": (0, "11.25.0"),
        "go": (0, "go version go1.24.3 linux/amd64"),
        "docker": (0, "Docker version 29.10.1, build c48360f"),
        "systemctl": (0, "running"),
    }


def _healthy_env_kwargs() -> dict[str, object]:
    return {
        "platform": "linux",
        "rlimit_nofile_probe": lambda: (65536, 65536),
        "inotify_watches_probe": lambda: 524288,
        "systemd_present_probe": lambda: True,
        "localhost_probe": lambda: ["127.0.0.1"],
        "port_bind_probe": lambda _host, _port: (True, ""),
    }


def test_doctor_fails_closed_on_missing_toolchain() -> None:
    """Falha fail-closed quando ferramenta obrigatória está ausente ou abaixo da versão."""
    # 1. Ferramenta obrigatória ausente (`rustc` e `cargo`)
    missing_rust = _healthy_responses()
    missing_rust.pop("rustc")
    missing_rust.pop("cargo")
    report = dev_doctor.run_doctor(REPO_ROOT, probe=_make_fake_probe(missing_rust))
    assert report.ok is False
    by_tool = {c.tool: c for c in report.checks}
    assert by_tool["rustc"].required is True
    assert by_tool["rustc"].found is None
    assert by_tool["rustc"].ok is False
    assert by_tool["rustc"].hint != ""
    assert by_tool["cargo"].ok is False

    # 2. Ferramenta obrigatória fora da faixa de versão (`rustc` antigo e `python3` 3.14)
    out_of_range = _healthy_responses()
    out_of_range["rustc"] = (0, "rustc 1.80.0 (051478957 2024-07-21)")
    out_of_range["python3"] = (0, "Python 3.14.0")
    report_oob = dev_doctor.run_doctor(REPO_ROOT, probe=_make_fake_probe(out_of_range))
    assert report_oob.ok is False
    by_tool_oob = {c.tool: c for c in report_oob.checks}
    assert by_tool_oob["rustc"].ok is False
    assert by_tool_oob["rustc"].found == "1.80.0"
    assert by_tool_oob["python3"].ok is False
    assert by_tool_oob["python3"].found == "3.14.0"

    # 3. Subprocess CLI com PATH vazio deve retornar exit code 1 e JSON DoctorReport válido
    with tempfile.TemporaryDirectory() as empty_dir:
        completed = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "dev_doctor.py"), "--json"],
            env={"PATH": empty_dir},
            capture_output=True,
            text=True,
            check=False,
        )
    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    assert payload["ok"] is False
    assert payload["schema"] == dev_doctor.SCHEMA_VERSION
    assert isinstance(payload["checks"], list) and len(payload["checks"]) >= 5
    for item in payload["checks"]:
        assert REQUIRED_CHECK_FIELDS.issubset(item.keys())


def test_doctor_foundry_optional_by_default_and_required_with_flag() -> None:
    """`forge` é opcional por padrão e fail-closed com `--require-foundry`."""
    responses = _healthy_responses()
    report_default = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=False,
        probe=_make_fake_probe(responses),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_default.ok is True
    by_tool = {c.tool: c for c in report_default.checks}
    assert by_tool["forge"].required is False
    assert by_tool["forge"].ok is False

    report_strict = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=True,
        probe=_make_fake_probe(responses),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_strict.ok is False
    by_tool_strict = {c.tool: c for c in report_strict.checks}
    assert by_tool_strict["forge"].required is True
    assert by_tool_strict["forge"].ok is False


def test_doctor_accepts_podman_as_container_runtime() -> None:
    """Aceita `podman` quando `docker` não está instalado."""
    responses = _healthy_responses()
    responses.pop("docker")
    responses["podman"] = (0, "podman version 5.3.0")
    report = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(responses),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report.ok is True
    by_tool = {c.tool: c for c in report.checks}
    assert by_tool["docker/podman"].ok is True
    assert by_tool["docker/podman"].found == "podman 5.3.0"


def test_doctor_fails_closed_on_linux_systemd_and_network_checks() -> None:
    """Falha fail-closed em daemon de contêiner, limites Linux, systemd degradado e portas locais."""
    # 1. Baseline saudável com todas as categorias (`toolchain`, `system`, `network`) e portas livres
    healthy = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=True,
        probe=_make_fake_probe(_healthy_responses()),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert healthy.ok is True
    by_tool_ok = {c.tool: c for c in healthy.checks}
    assert by_tool_ok["docker/podman"].category == "toolchain"
    assert by_tool_ok["linux:nofile"].category == "system"
    assert by_tool_ok["linux:inotify"].category == "system"
    assert by_tool_ok["linux:systemd"].category == "system"
    assert by_tool_ok["net:localhost"].category == "network"
    assert by_tool_ok["net:port-55432"].ok is True
    assert by_tool_ok["net:port-8788"].ok is True
    assert by_tool_ok["net:port-6379"].ok is True

    # 2. Binário `docker --version` presente, mas `docker info` falha (daemon inacessível)
    daemon_down: dict[object, tuple[int, str]] = dict(_healthy_responses())
    daemon_down[("docker", "--version")] = (0, "Docker version 29.10.1, build c48360f")
    daemon_down[("docker", "info")] = (1, "Cannot connect to the Docker daemon")
    report_daemon = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(daemon_down),  # type: ignore[arg-type]
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_daemon.ok is False
    by_tool_daemon = {c.tool: c for c in report_daemon.checks}
    assert by_tool_daemon["docker/podman"].ok is False
    assert "daemon inacessível" in (by_tool_daemon["docker/podman"].found or "")
    assert "docker info" in by_tool_daemon["docker/podman"].hint

    # 3. `RLIMIT_NOFILE` abaixo do mínimo (4096) falha fail-closed
    low_nofile_kwargs = _healthy_env_kwargs()
    low_nofile_kwargs["rlimit_nofile_probe"] = lambda: (1024, 4096)
    report_nofile = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **low_nofile_kwargs,  # type: ignore[arg-type]
    )
    assert report_nofile.ok is False
    by_tool_nofile = {c.tool: c for c in report_nofile.checks}
    assert by_tool_nofile["linux:nofile"].required is True
    assert by_tool_nofile["linux:nofile"].ok is False

    # 4. `fs.inotify.max_user_watches` abaixo do mínimo (65536) falha fail-closed
    low_inotify_kwargs = _healthy_env_kwargs()
    low_inotify_kwargs["inotify_watches_probe"] = lambda: 8192
    report_inotify = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **low_inotify_kwargs,  # type: ignore[arg-type]
    )
    assert report_inotify.ok is False
    by_tool_inotify = {c.tool: c for c in report_inotify.checks}
    assert by_tool_inotify["linux:inotify"].required is True
    assert by_tool_inotify["linux:inotify"].ok is False

    # 5. `systemd` degradado ou em manutenção falha fail-closed
    for bad_state in ("degraded", "maintenance"):
        sys_bad = _healthy_responses()
        sys_bad["systemctl"] = (1, bad_state)
        report_sys = dev_doctor.run_doctor(
            REPO_ROOT,
            probe=_make_fake_probe(sys_bad),
            **_healthy_env_kwargs(),  # type: ignore[arg-type]
        )
        assert report_sys.ok is False
        by_tool_sys = {c.tool: c for c in report_sys.checks}
        assert by_tool_sys["linux:systemd"].required is True
        assert by_tool_sys["linux:systemd"].ok is False
        assert by_tool_sys["linux:systemd"].found == bad_state

    # 6. Contêiner sem systemd (`/run/systemd/system` ausente) marca OPCIONAL/container sem falhar
    container_kwargs = _healthy_env_kwargs()
    container_kwargs["systemd_present_probe"] = lambda: False
    report_container = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **container_kwargs,  # type: ignore[arg-type]
    )
    assert report_container.ok is True
    by_tool_container = {c.tool: c for c in report_container.checks}
    assert by_tool_container["linux:systemd"].required is False
    assert "OPCIONAL/container" in (by_tool_container["linux:systemd"].found or "")

    # 7. `--skip-system-checks` é explícito no relatório (nunca silencioso)
    report_skip = dev_doctor.run_doctor(
        REPO_ROOT,
        skip_system_checks=True,
        probe=_make_fake_probe(_healthy_responses()),
        **low_nofile_kwargs,  # type: ignore[arg-type]
    )
    assert report_skip.ok is True
    by_tool_skip = {c.tool: c for c in report_skip.checks}
    assert "system-checks" in by_tool_skip
    assert by_tool_skip["system-checks"].category == "system"
    assert by_tool_skip["system-checks"].required is False
    assert "--skip-system-checks" in (by_tool_skip["system-checks"].found or "")

    # 8. `localhost` sem resolução para `127.0.0.1` falha fail-closed
    bad_localhost_kwargs = _healthy_env_kwargs()
    bad_localhost_kwargs["localhost_probe"] = lambda: []
    report_localhost = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **bad_localhost_kwargs,  # type: ignore[arg-type]
    )
    assert report_localhost.ok is False
    by_tool_localhost = {c.tool: c for c in report_localhost.checks}
    assert by_tool_localhost["net:localhost"].required is True
    assert by_tool_localhost["net:localhost"].ok is False

    # 9. Conflito de porta loopback sob `--check-runtime-ports` falha fail-closed
    conflict_kwargs = _healthy_env_kwargs()
    conflict_kwargs["port_bind_probe"] = lambda _host, port: (
        (False, "Address already in use") if port == 55432 else (True, "")
    )
    report_port = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=True,
        probe=_make_fake_probe(_healthy_responses()),
        **conflict_kwargs,  # type: ignore[arg-type]
    )
    assert report_port.ok is False
    by_tool_port = {c.tool: c for c in report_port.checks}
    assert by_tool_port["net:port-55432"].required is True
    assert by_tool_port["net:port-55432"].ok is False
    assert by_tool_port["net:port-8788"].ok is True
    assert by_tool_port["net:port-6379"].ok is True

    # 10. Sonda real `default_port_bind_probe` detecta socket loopback efetivamente ocupado
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]
        available, detail = dev_doctor.default_port_bind_probe("127.0.0.1", busy_port)
        assert available is False
        assert detail != ""


def test_doctor_contract_schema_category_and_cli_flags() -> None:
    """Contrato v1 preserva retrocompatibilidade, expõe `category` e registra novas flags CLI."""
    assert dev_doctor.SCHEMA_VERSION == "arkhe.dev_doctor.v1"
    assert dev_doctor.CHECK_CATEGORIES == ("toolchain", "system", "network")

    default_check = dev_doctor.ToolCheck(
        tool="python3",
        required=True,
        found="3.12.16",
        ok=True,
        hint="",
    )
    assert default_check.category == "toolchain"
    assert default_check.to_dict()["category"] == "toolchain"

    parser = dev_doctor.build_parser()
    parsed_default = parser.parse_args([])
    assert parsed_default.check_runtime_ports is False
    assert parsed_default.skip_system_checks is False

    parsed_enabled = parser.parse_args(["--check-runtime-ports", "--skip-system-checks"])
    assert parsed_enabled.check_runtime_ports is True
    assert parsed_enabled.skip_system_checks is True

    report = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=False,
        skip_system_checks=True,
        probe=_make_fake_probe(_healthy_responses()),
    )
    payload = report.to_dict()
    assert payload["schema"] == "arkhe.dev_doctor.v1"
    for item in payload["checks"]:
        assert REQUIRED_CHECK_FIELDS.issubset(item.keys())
        assert item["category"] in dev_doctor.CHECK_CATEGORIES


_AST_SCAN_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "target",
        "__pycache__",
        "dist",
        "build",
        ".ruff_cache",
        ".mypy_cache",
        ".pytest_cache",
    }
)


def _collect_repo_python_modules(repo_root: Path) -> set[str]:
    """Coleta nomes de módulos e pacotes Python internos do repositório."""
    modules: set[str] = {
        p.name for p in repo_root.iterdir() if p.is_dir() and not p.name.startswith(".")
    }
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in _AST_SCAN_SKIP_DIRS]
        current_dir = Path(dirpath)
        if (current_dir / "__init__.py").is_file():
            modules.add(current_dir.name)
        for filename in filenames:
            if filename.endswith(".py"):
                modules.add(filename[:-3])
    return modules


def _is_testcase_base(base: ast.expr, testcase_names: set[str]) -> bool:
    if isinstance(base, ast.Name):
        return base.id in testcase_names
    if isinstance(base, ast.Attribute):
        return base.attr in testcase_names
    return False


def _is_overload_or_setter(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "overload":
            return True
        if isinstance(dec, ast.Attribute) and dec.attr in {"overload", "setter", "deleter"}:
            return True
    return False


def _audit_scripts_tests_ast(tests_dir: Path, repo_root: Path) -> list[str]:
    """Audita `scripts/tests/test_*.py` via AST contra imports third-party top-level e métodos duplicados."""
    allowed_top_level = (
        set(sys.stdlib_module_names)
        | set(sys.builtin_module_names)
        | {"__future__"}
        | _collect_repo_python_modules(repo_root)
    )
    failures: list[str] = []

    for test_file in sorted(tests_dir.glob("test_*.py")):
        source = test_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(test_file))
        testcase_names = {"TestCase"}

        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".", 1)[0]
                    if root_mod not in allowed_top_level:
                        failures.append(
                            f"{test_file.name}:{node.lineno}: import third-party top-level obrigatório "
                            f"`{alias.name}` (use fallback opcional em try/except ou stdlib pura)"
                        )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    root_mod = node.module.split(".", 1)[0]
                    if root_mod not in allowed_top_level:
                        failures.append(
                            f"{test_file.name}:{node.lineno}: import third-party top-level obrigatório "
                            f"`from {node.module} import ...` (use fallback opcional em try/except ou stdlib pura)"
                        )
            elif isinstance(node, ast.ClassDef) and any(
                _is_testcase_base(base, testcase_names) for base in node.bases
            ):
                testcase_names.add(node.name)
                seen_methods: dict[str, int] = {}
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if _is_overload_or_setter(item):
                            continue
                        if item.name in seen_methods:
                            failures.append(
                                f"{test_file.name}:{item.lineno}: método duplicado "
                                f"`{node.name}.{item.name}` (primeira definição na linha {seen_methods[item.name]})"
                            )
                        else:
                            seen_methods[item.name] = item.lineno

    return failures


def _discover_module_isolated(tests_dir: Path, test_file: Path, env: dict[str, str]) -> str | None:
    """Executa `unittest.TestLoader().discover` em subprocesso isolado sem `scripts/` em `sys.path`."""
    probe = (
        "import sys, unittest\n"
        "from pathlib import Path\n"
        f"tests_dir = Path({str(tests_dir)!r})\n"
        "scripts_dir = tests_dir.parent.resolve()\n"
        "resolved_sys_path = {Path(p).resolve() for p in sys.path if p}\n"
        "assert scripts_dir not in resolved_sys_path, (\n"
        "    f'scripts/ já estava presente em sys.path antes da descoberta: {scripts_dir}'\n"
        ")\n"
        "def walk(suite):\n"
        "    for item in suite:\n"
        "        if isinstance(item, unittest.TestSuite):\n"
        "            yield from walk(item)\n"
        "        else:\n"
        "            yield item\n"
        f"suite = unittest.TestLoader().discover(str(tests_dir), pattern={test_file.name!r})\n"
        "failed = [\n"
        "    f\"{t.id()}: {getattr(t, '_exception', 'erro desconhecido')}\"\n"
        "    for t in walk(suite)\n"
        "    if type(t).__name__ == '_FailedTest'\n"
        "]\n"
        "if failed:\n"
        "    print('\\n'.join(failed))\n"
        "    sys.exit(1)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stdout or completed.stderr).strip()
        return f"{test_file.name}: {detail}"
    return None


def test_scripts_tests_discoverable_with_stdlib_unittest() -> None:
    """Garante descoberta isolada por arquivo em `scripts/tests` sem `scripts/` em `sys.path`."""
    tests_dir = REPO_ROOT / "scripts" / "tests"
    test_files = sorted(tests_dir.glob("test_*.py"))
    assert test_files, f"Nenhum arquivo de teste encontrado em {tests_dir}"

    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    failed: list[str] = _audit_scripts_tests_ast(tests_dir, REPO_ROOT)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        results = executor.map(
            lambda path: _discover_module_isolated(tests_dir, path, clean_env),
            test_files,
        )
        for error in results:
            if error is not None:
                failed.append(error)

    for isolated_test in (
        "scripts/tests/test_check_repo_hygiene.py",
        "scripts/tests/test_ext_llm_asm_contracts.py",
    ):
        isolated_run = subprocess.run(
            [sys.executable, "-m", "unittest", isolated_test],
            cwd=REPO_ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if isolated_run.returncode != 0:
            detail = (isolated_run.stderr or isolated_run.stdout).strip()
            failed.append(f"{Path(isolated_test).name} (execução isolada): {detail}")

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev_group = pyproject.get("dependency-groups", {}).get("dev", [])
    if "jsonschema>=4.23,<5" not in dev_group:
        failed.append("pyproject.toml: [dependency-groups].dev deve declarar 'jsonschema>=4.23,<5'")

    uv_lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    root_pkg = next(
        (pkg for pkg in uv_lock.get("package", []) if pkg.get("name") == "arkhe-ecosystem"),
        None,
    )
    locked_dev_names = {
        dep.get("name")
        for dep in (root_pkg or {}).get("dev-dependencies", {}).get("dev", [])
        if isinstance(dep, dict)
    }
    if "jsonschema" not in locked_dev_names:
        failed.append(
            "uv.lock: pacote 'arkhe-ecosystem' deve travar 'jsonschema' em dev-dependencies.dev"
        )

    uv_bin = shutil.which("uv")
    venv_python = REPO_ROOT / ".venv" / "bin" / "python"
    if uv_bin and venv_python.is_file():
        uv_ext_llm = subprocess.run(
            [
                uv_bin,
                "run",
                "--frozen",
                "--no-sync",
                "python",
                "-m",
                "unittest",
                "scripts/tests/test_ext_llm_asm_contracts.py",
                "-v",
            ],
            cwd=REPO_ROOT,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        uv_output = f"{uv_ext_llm.stdout}\n{uv_ext_llm.stderr}"
        if uv_ext_llm.returncode != 0:
            failed.append(f"test_ext_llm_asm_contracts.py (uv): {uv_output.strip()}")
        elif (
            "skipped" in uv_output.lower()
            or "test_schemas_valid_draft_2020_12" not in uv_output
            or "test_TSM_06_schema_rejects_collapsed_status_fields" not in uv_output
        ):
            failed.append(
                "test_ext_llm_asm_contracts.py (uv): execução sob uv não deve pular "
                f"testes Draft 2020-12:\n{uv_output.strip()}"
            )

    assert not failed, (
        "Módulos em scripts/tests falharam na descoberta/execução isolada via unittest stdlib:\n"
        + "\n".join(failed)
    )


def test_doctor_detects_go_mod_and_fails_closed_when_go_missing_or_outdated() -> None:
    """Detecta `evidence/aaca-evidence-api/go.mod` e falha fail-closed se `go` ausente ou < 1.24."""
    assert dev_doctor.read_go_min_version(REPO_ROOT) == (1, 24, 0)

    # 1. Ambiente saudável com Go >= 1.24 na categoria `toolchain`
    healthy = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert healthy.ok is True
    by_tool_ok = {c.tool: c for c in healthy.checks}
    assert "go" in by_tool_ok
    assert by_tool_ok["go"].required is True
    assert by_tool_ok["go"].ok is True
    assert by_tool_ok["go"].category == "toolchain"
    assert by_tool_ok["go"].expected == ">=1.24.0"
    assert by_tool_ok["go"].found == "1.24.3"

    # 2. `go` ausente falha fail-closed quando `go.mod` existe no repositório
    missing_go = _healthy_responses()
    missing_go.pop("go")
    report_missing = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(missing_go),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_missing.ok is False
    by_tool_missing = {c.tool: c for c in report_missing.checks}
    assert by_tool_missing["go"].required is True
    assert by_tool_missing["go"].ok is False
    assert by_tool_missing["go"].found is None
    assert by_tool_missing["go"].hint != ""

    # 3. `go` abaixo da versão mínima declarada em `go.mod` (< 1.24) falha fail-closed
    outdated_go = _healthy_responses()
    outdated_go["go"] = (0, "go version go1.23.9 linux/amd64")
    report_outdated = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(outdated_go),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_outdated.ok is False
    by_tool_outdated = {c.tool: c for c in report_outdated.checks}
    assert by_tool_outdated["go"].required is True
    assert by_tool_outdated["go"].ok is False
    assert by_tool_outdated["go"].found == "1.23.9"
    assert by_tool_outdated["go"].expected == ">=1.24.0"

    # 4. Repositório sem `go.mod` não exige `go`
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        assert dev_doctor.read_go_min_version(tmp_root) is None
        report_no_go_mod = dev_doctor.run_doctor(
            tmp_root,
            probe=_make_fake_probe(missing_go),
            **_healthy_env_kwargs(),  # type: ignore[arg-type]
        )
        assert report_no_go_mod.ok is True
        assert all(c.tool != "go" for c in report_no_go_mod.checks)


def test_aaca_merge_gate_workflow_covers_merge_protocol_f1_f5() -> None:
    """Exige que `.github/workflows/aaca-merge-gate-tests.yml` execute a suíte canônica consolidada e cubra seus 4 schemas."""
    workflow_path = REPO_ROOT / ".github" / "workflows" / "aaca-merge-gate-tests.yml"
    assert workflow_path.is_file(), f"Workflow obrigatório ausente: {workflow_path}"

    content = workflow_path.read_text(encoding="utf-8")
    required_entries = (
        "scripts.tests.test_merge_protocol_f1_f5",
        "scripts/tests/test_merge_protocol_f1_f5.py",
        "schemas/merge-protocol/merge-readiness-manifest.schema.json",
        "schemas/merge-protocol/invariant-impact-matrix.schema.json",
        "schemas/merge-protocol/authorization-record.schema.json",
        "schemas/merge-protocol/merge-decision-record.schema.json",
    )
    missing = [entry for entry in required_entries if entry not in content]
    assert not missing, (
        "Workflow `.github/workflows/aaca-merge-gate-tests.yml` deve cobrir "
        f"`test_merge_protocol_f1_f5` e os 4 schemas canônicos em `schemas/merge-protocol/`; ausentes: {missing}"
    )
    forbidden_entries = (
        "test_aaca_merge_action_gate",
        "schemas/merge-readiness-manifest-v1.schema.json",
        "schemas/invariant-impact-matrix-v1.schema.json",
        "schemas/merge-decision-record-v1.schema.json",
    )
    stale = [entry for entry in forbidden_entries if entry in content]
    assert not stale, (
        "Workflow `.github/workflows/aaca-merge-gate-tests.yml` não deve referenciar "
        f"artefatos duplicados removidos na consolidação: {stale}"
    )


def test_aaca_merge_gate_workflow_covers_ext_llm_asm_contracts() -> None:
    """Exige que `.github/workflows/aaca-merge-gate-tests.yml` execute `test_ext_llm_asm_contracts` com `jsonschema==4.26.0`."""
    workflow_path = REPO_ROOT / ".github" / "workflows" / "aaca-merge-gate-tests.yml"
    assert workflow_path.is_file(), f"Workflow obrigatório ausente: {workflow_path}"

    content = workflow_path.read_text(encoding="utf-8")
    required_entries = (
        "jsonschema==4.26.0",
        "scripts.tests.test_ext_llm_asm_contracts",
        "scripts/tests/test_ext_llm_asm_contracts.py",
        "docs/evidence/2026-12-26-arkhe-ascend-v2-4/schemas/**",
    )
    missing = [entry for entry in required_entries if entry not in content]
    assert not missing, (
        "Workflow `.github/workflows/aaca-merge-gate-tests.yml` deve cobrir "
        "`test_ext_llm_asm_contracts` com `jsonschema==4.26.0` e os schemas em "
        f"`docs/evidence/2026-12-26-arkhe-ascend-v2-4/schemas/**`; ausentes: {missing}"
    )


def _collect_local_python_module_names(repo_root: Path) -> set[str]:
    """Coleta nomes de módulos/pacotes Python locais do repositório aceitos em `scripts/tests`."""
    names: set[str] = {"scripts", "tests", "packaging", "tools", "cognition", "python"}
    local_dirs = (
        repo_root / "scripts",
        repo_root / "scripts" / "tests",
        repo_root / "tools" / "scripts",
        repo_root / "eval" / "verifiers",
        repo_root / "ops" / "multicloud" / "scripts",
        repo_root / "formal" / "proof" / "detinfer",
        repo_root / "cognition" / "arkhe-runtime",
        repo_root / "packaging" / "core" / "scripts",
        repo_root / "packaging" / "core" / "deploy" / "cloud",
    )
    for directory in local_dirs:
        if not directory.is_dir():
            continue
        for entry in directory.iterdir():
            if entry.is_file() and entry.suffix == ".py":
                names.add(entry.stem)
            elif entry.is_dir() and not entry.name.startswith(".") and entry.name != "__pycache__":
                names.add(entry.name)
    return names


def test_scripts_tests_ast_stdlib_imports_and_no_duplicate_methods() -> None:
    """Guarda AST fail-closed: bloqueia imports third-party top-level e métodos duplicados em `scripts/tests`."""
    tests_dir = REPO_ROOT / "scripts" / "tests"
    test_files = sorted(tests_dir.glob("test_*.py"))
    assert test_files, f"Nenhum arquivo de teste encontrado em {tests_dir}"

    local_modules = _collect_local_python_module_names(REPO_ROOT)
    allowed_roots = set(sys.stdlib_module_names) | local_modules
    violations: list[str] = []

    for path in test_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        seen_top_funcs: dict[str, int] = {}

        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root not in allowed_roots:
                        violations.append(
                            f"{path.name}:{node.lineno}: import third-party top-level proibido ({root!r})"
                        )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    root = node.module.split(".")[0]
                    if root not in allowed_roots:
                        violations.append(
                            f"{path.name}:{node.lineno}: import third-party top-level proibido ({root!r})"
                        )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in seen_top_funcs:
                    violations.append(
                        f"{path.name}:{node.lineno}: função top-level duplicada {node.name!r} "
                        f"(primeira definição na linha {seen_top_funcs[node.name]})"
                    )
                else:
                    seen_top_funcs[node.name] = node.lineno
            elif isinstance(node, ast.ClassDef):
                seen_methods: dict[str, int] = {}
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name in seen_methods:
                            violations.append(
                                f"{path.name}:{item.lineno}: método duplicado "
                                f"{node.name}.{item.name} (primeira definição na linha {seen_methods[item.name]})"
                            )
                        else:
                            seen_methods[item.name] = item.lineno

    assert not violations, "Violações de contrato AST em `scripts/tests/test_*.py`:\n" + "\n".join(
        violations
    )


def test_release_gate_workflows_pin_pyyaml_with_hashes() -> None:
    """Exige `pyyaml` pinado com `--require-hashes` e SHA-256 de `uv.lock` nos workflows de release gates."""
    uv_lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    pyyaml_pkg = next(
        (pkg for pkg in uv_lock.get("package", []) if pkg.get("name") == "pyyaml"),
        None,
    )
    assert pyyaml_pkg is not None, "Pacote `pyyaml` ausente em `uv.lock`"
    expected_version = str(pyyaml_pkg["version"])
    expected_wheel_hash = next(
        (
            str(w["hash"])
            for w in pyyaml_pkg.get("wheels", [])
            if "cp312" in str(w.get("url", ""))
            and "manylinux" in str(w.get("url", ""))
            and "x86_64" in str(w.get("url", ""))
        ),
        "",
    )
    assert expected_wheel_hash.startswith("sha256:"), (
        f"Hash cp312 manylinux x86_64 ausente para pyyaml=={expected_version} em uv.lock"
    )

    required_tokens = (
        "--require-hashes",
        "--no-deps",
        f"pyyaml=={expected_version}",
        f"--hash={expected_wheel_hash}",
    )
    gate0_path = REPO_ROOT / ".github/workflows/gate0-report-verify.yml"
    assert gate0_path.is_file(), f"Workflow obrigatório ausente: {gate0_path}"
    gate0_content = gate0_path.read_text(encoding="utf-8")
    missing = [token for token in required_tokens if token not in gate0_content]
    assert not missing, (
        f".github/workflows/gate0-report-verify.yml deve instalar `pyyaml=={expected_version}` "
        f"pinado com hash de `uv.lock`; tokens ausentes: {missing}"
    )

    monorepo_path = REPO_ROOT / ".github/workflows/monorepo-ci.yml"
    assert monorepo_path.is_file(), f"Workflow obrigatório ausente: {monorepo_path}"
    monorepo_content = monorepo_path.read_text(encoding="utf-8")
    monorepo_required_tokens = (
        "sha256sum -c -",
        'uv" sync --frozen',
        "uv run --frozen --no-sync python -m unittest discover -s scripts/tests",
        "uv run --frozen --no-sync python -c",
    )
    monorepo_missing = [
        token for token in monorepo_required_tokens if token not in monorepo_content
    ]
    assert not monorepo_missing, (
        ".github/workflows/monorepo-ci.yml deve executar o job `python-runtime` sob "
        "`uv sync --frozen` + `uv run --frozen --no-sync` com binário `uv` verificado por SHA-256 "
        f"(resolvendo `pyyaml=={expected_version}` via `uv.lock`); tokens ausentes: {monorepo_missing}"
    )


def test_release_gates_trivy_test_supports_dual_yaml_and_stdlib_paths() -> None:
    """Valida parametrização dual (stdlib sem `yaml` e PyYAML quando disponível) em `test_release_gates.py`."""
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

    # 1. Caminho stdlib puro (bloqueando explicitamente `yaml` em sys.modules)
    stdlib_probe = (
        "import sys, unittest\n"
        "sys.modules['yaml'] = None\n"
        "from scripts.tests.test_release_gates import ReleaseGatesTests\n"
        "case = ReleaseGatesTests('test_verify_release_workflow_enforces_pre_push_trivy_image_gate')\n"
        "assert hasattr(case, '_assert_verify_release_workflow_enforces_pre_push_trivy_image_gate'), (\n"
        "    'ReleaseGatesTests deve expor helper parametrizado por use_pyyaml'\n"
        ")\n"
        "case._assert_verify_release_workflow_enforces_pre_push_trivy_image_gate(use_pyyaml=False)\n"
        "result = unittest.TestResult()\n"
        "case.run(result)\n"
        "assert result.wasSuccessful(), f'failures={result.failures} errors={result.errors}'\n"
    )
    proc_stdlib = subprocess.run(
        [sys.executable, "-c", stdlib_probe],
        cwd=REPO_ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_stdlib.returncode == 0, (
        "Falha ao executar `test_verify_release_workflow_enforces_pre_push_trivy_image_gate` "
        f"no caminho stdlib sem PyYAML:\nstdout={proc_stdlib.stdout}\nstderr={proc_stdlib.stderr}"
    )

    # 2. Caminho PyYAML (quando PyYAML está instalado no interpretador atual, ex.: CI)
    try:
        import yaml  # type: ignore[import-untyped]  # noqa: F401
    except ModuleNotFoundError:
        return

    pyyaml_probe = (
        "import unittest\n"
        "from scripts.tests.test_release_gates import ReleaseGatesTests\n"
        "case = ReleaseGatesTests('test_verify_release_workflow_enforces_pre_push_trivy_image_gate')\n"
        "case._assert_verify_release_workflow_enforces_pre_push_trivy_image_gate(use_pyyaml=True)\n"
        "case._assert_verify_release_workflow_enforces_pre_push_trivy_image_gate(use_pyyaml=False)\n"
        "result = unittest.TestResult()\n"
        "case.run(result)\n"
        "assert result.wasSuccessful(), f'failures={result.failures} errors={result.errors}'\n"
    )
    proc_pyyaml = subprocess.run(
        [sys.executable, "-c", pyyaml_probe],
        cwd=REPO_ROOT,
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pyyaml.returncode == 0, (
        "Falha ao executar `test_verify_release_workflow_enforces_pre_push_trivy_image_gate` "
        f"no modo dual (PyYAML + stdlib):\nstdout={proc_pyyaml.stdout}\nstderr={proc_pyyaml.stderr}"
    )


class TestDevDoctor(unittest.TestCase):
    """Integração com `python3 -m unittest discover -s scripts/tests`."""

    def test_doctor_contract_schema_category_and_cli_flags(self) -> None:
        test_doctor_contract_schema_category_and_cli_flags()

    def test_doctor_fails_closed_on_missing_toolchain(self) -> None:
        test_doctor_fails_closed_on_missing_toolchain()

    def test_doctor_detects_go_mod_and_fails_closed_when_go_missing_or_outdated(self) -> None:
        test_doctor_detects_go_mod_and_fails_closed_when_go_missing_or_outdated()

    def test_doctor_foundry_optional_by_default_and_required_with_flag(self) -> None:
        test_doctor_foundry_optional_by_default_and_required_with_flag()

    def test_doctor_accepts_podman_as_container_runtime(self) -> None:
        test_doctor_accepts_podman_as_container_runtime()

    def test_doctor_fails_closed_on_linux_systemd_and_network_checks(self) -> None:
        test_doctor_fails_closed_on_linux_systemd_and_network_checks()

    def test_scripts_tests_discoverable_with_stdlib_unittest(self) -> None:
        test_scripts_tests_discoverable_with_stdlib_unittest()

    def test_aaca_merge_gate_workflow_covers_merge_protocol_f1_f5(self) -> None:
        test_aaca_merge_gate_workflow_covers_merge_protocol_f1_f5()

    def test_aaca_merge_gate_workflow_covers_ext_llm_asm_contracts(self) -> None:
        test_aaca_merge_gate_workflow_covers_ext_llm_asm_contracts()

    def test_scripts_tests_ast_stdlib_imports_and_no_duplicate_methods(self) -> None:
        test_scripts_tests_ast_stdlib_imports_and_no_duplicate_methods()

    def test_release_gate_workflows_pin_pyyaml_with_hashes(self) -> None:
        test_release_gate_workflows_pin_pyyaml_with_hashes()

    def test_release_gates_trivy_test_supports_dual_yaml_and_stdlib_paths(self) -> None:
        test_release_gates_trivy_test_supports_dual_yaml_and_stdlib_paths()


if __name__ == "__main__":
    unittest.main()
