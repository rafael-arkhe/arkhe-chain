#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/dev_doctor.py`."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dev_doctor  # noqa: E402

REQUIRED_CHECK_FIELDS = {"tool", "required", "found", "ok", "hint", "category"}


def _make_fake_probe(responses: dict[str, tuple[int, str]]):
    def _probe(cmd: list[str]) -> tuple[int, str]:
        return responses.get(cmd[0], (127, ""))

    return _probe


def _healthy_responses() -> dict[str, tuple[int, str]]:
    return {
        "python3": (0, "Python 3.12.16"),
        "rustc": (0, "rustc 1.100.1 (20ddd0171 2026-11-25)"),
        "cargo": (0, "cargo 1.100.1 (3acc79c0c 2026-11-05)"),
        "uv": (0, "uv 0.13.10 (x86_64-unknown-linux-gnu)"),
        "pnpm": (0, "11.25.0"),
        "docker": (0, "Docker version 29.10.1, build c48360f"),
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
    )
    assert report_default.ok is True
    by_tool = {c.tool: c for c in report_default.checks}
    assert by_tool["forge"].required is False
    assert by_tool["forge"].ok is False

    report_strict = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=True,
        probe=_make_fake_probe(responses),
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
    report = dev_doctor.run_doctor(REPO_ROOT, probe=_make_fake_probe(responses))
    assert report.ok is True
    by_tool = {c.tool: c for c in report.checks}
    assert by_tool["docker/podman"].ok is True
    assert by_tool["docker/podman"].found == "podman 5.3.0"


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


class TestDevDoctor(unittest.TestCase):
    """Integração com `python3 -m unittest discover -s scripts/tests`."""

    def test_doctor_contract_schema_category_and_cli_flags(self) -> None:
        test_doctor_contract_schema_category_and_cli_flags()

    def test_doctor_fails_closed_on_missing_toolchain(self) -> None:
        test_doctor_fails_closed_on_missing_toolchain()

    def test_doctor_foundry_optional_by_default_and_required_with_flag(self) -> None:
        test_doctor_foundry_optional_by_default_and_required_with_flag()

    def test_doctor_accepts_podman_as_container_runtime(self) -> None:
        test_doctor_accepts_podman_as_container_runtime()


if __name__ == "__main__":
    unittest.main()
