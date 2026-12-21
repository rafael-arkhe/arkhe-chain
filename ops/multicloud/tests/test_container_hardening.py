"""Testes de contrato para healthchecks de containers, hardening não-root e toolchain Rust."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "docker-compose.yml"

MIN_RUST_VERSION = (1, 99, 1)

NONROOT_DOCKERFILES = (
    "ops/runtime/Dockerfile",
    "ops/mcp/Dockerfile",
    "ops/health-agent/Dockerfile",
    "ops/solana-swap-firewall/Dockerfile.gateway",
    "deploy/federation/Dockerfile.arkhe-runtime",
    "testnet/docker/Dockerfile",
    "packaging/core/deploy/Dockerfile",
)


def _join_dockerfile_continuations(content: str) -> list[str]:
    """Une linhas com continuação por barra invertida e descarta comentários."""
    logical_lines: list[str] = []
    buffer = ""
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            logical_lines.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        logical_lines.append(buffer.strip())
    return logical_lines


def _split_dockerfile_stages(content: str) -> list[list[str]]:
    """Divide um Dockerfile em estágios separados pela instrução FROM."""
    stages: list[list[str]] = []
    for line in _join_dockerfile_continuations(content):
        if re.match(r"^FROM\s+", line, flags=re.IGNORECASE):
            stages.append([line])
        elif stages:
            stages[-1].append(line)
    return stages


def _parse_compose_services(compose_text: str) -> dict[str, dict[str, str]]:
    """Extrai dockerfile de build e healthcheck.test dos serviços de docker-compose.yml."""
    services: dict[str, dict[str, str]] = {}
    in_services = False
    current_service: str | None = None
    in_build = False
    in_healthcheck = False

    for raw_line in compose_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0:
            in_services = stripped == "services:"
            current_service = None
            in_build = False
            in_healthcheck = False
            continue

        if not in_services:
            continue

        if indent == 2 and stripped.endswith(":"):
            current_service = stripped[:-1].strip()
            services[current_service] = {}
            in_build = False
            in_healthcheck = False
            continue

        if current_service is None:
            continue

        if indent == 4:
            in_build = stripped == "build:"
            in_healthcheck = stripped == "healthcheck:"
            inline_df = re.search(r"dockerfile:\s*([^,}\s]+)", stripped)
            if stripped.startswith("build:") and inline_df:
                services[current_service]["dockerfile"] = inline_df.group(1).strip("\"'")
            continue

        if indent >= 6:
            if in_build and stripped.startswith("dockerfile:"):
                val = stripped.split(":", 1)[1].strip().strip("\"'")
                services[current_service]["dockerfile"] = val
            elif in_healthcheck and stripped.startswith("test:"):
                services[current_service]["healthcheck_test"] = stripped.split(":", 1)[1].strip()

    return services


def _stage_installs_curl(stage_lines: list[str]) -> bool:
    """Verifica se o estágio instala o pacote curl (apt-get ou apk)."""
    for line in stage_lines:
        if not re.match(r"^RUN\s+", line, flags=re.IGNORECASE):
            continue
        has_pkg_mgr = bool(re.search(r"\b(apt-get\s+install|apk\s+add)\b", line))
        has_curl_pkg = bool(re.search(r"(?:^|\s)curl(?:\s|$|&&|;)", line))
        if has_pkg_mgr and has_curl_pkg:
            return True
    return False


def _final_stage_user(stage_lines: list[str]) -> str | None:
    """Retorna o último valor da instrução USER no estágio final."""
    user_value: str | None = None
    for line in stage_lines:
        match = re.match(r"^USER\s+([^\s#]+)", line, flags=re.IGNORECASE)
        if match:
            user_value = match.group(1).strip()
    return user_value


def _is_nonroot_user(user_spec: str | None) -> bool:
    """Valida que USER está definido e não aponta para root nem UID 0."""
    if not user_spec:
        return False
    primary = user_spec.split(":", 1)[0].strip().lower()
    return primary not in {"", "root", "0"}


def _parse_rust_version(from_line: str) -> tuple[int, int, int] | None:
    """Extrai tupla semântica (major, minor, patch) de imagens base rust:<versão>."""
    match = re.search(
        r"^FROM\s+(?:docker\.io/library/)?rust:(\d+)\.(\d+)(?:\.(\d+))?",
        from_line,
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


class ContainerHardeningTests(unittest.TestCase):
    def test_compose_healthchecks_and_nonroot_dockerfiles(self) -> None:
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")
        services = _parse_compose_services(compose_text)

        self.assertIn("runtime", services)
        self.assertIn("mcp", services)

        for service_name, meta in services.items():
            dockerfile_rel = meta.get("dockerfile")
            hc_test = meta.get("healthcheck_test")
            if not dockerfile_rel or not hc_test:
                continue

            dockerfile_path = ROOT / dockerfile_rel
            self.assertTrue(
                dockerfile_path.is_file(),
                f"Serviço '{service_name}' referencia Dockerfile inexistente: {dockerfile_rel}",
            )
            stages = _split_dockerfile_stages(dockerfile_path.read_text(encoding="utf-8"))
            self.assertTrue(stages, f"Dockerfile sem instrução FROM: {dockerfile_rel}")
            final_stage = stages[-1]

            uses_curl = bool(re.search(r'["\']?curl["\']?', hc_test))
            if uses_curl:
                self.assertTrue(
                    _stage_installs_curl(final_stage),
                    f"Serviço '{service_name}' usa healthcheck com curl, mas {dockerfile_rel} "
                    "não instala curl no estágio final.",
                )

        mcp_hc = services["mcp"].get("healthcheck_test", "")
        self.assertNotIn(
            "curl",
            mcp_hc,
            "Serviço 'mcp' deve usar probe nativo Node em vez de curl em node:24-alpine.",
        )
        self.assertIn("node", mcp_hc)
        self.assertIn("fetch(", mcp_hc)
        self.assertIn("http://127.0.0.1:8787/readyz", mcp_hc)

        for rel_path in NONROOT_DOCKERFILES:
            df_path = ROOT / rel_path
            self.assertTrue(df_path.is_file(), f"Dockerfile esperado não encontrado: {rel_path}")
            stages = _split_dockerfile_stages(df_path.read_text(encoding="utf-8"))
            self.assertTrue(stages, f"Dockerfile sem instrução FROM: {rel_path}")
            user_spec = _final_stage_user(stages[-1])
            self.assertTrue(
                _is_nonroot_user(user_spec),
                f"{rel_path} deve definir USER não-root no estágio final (encontrado: {user_spec!r}).",
            )

    def test_cargo_build_dockerfiles_use_locked_and_modern_rust(self) -> None:
        for rel_path in NONROOT_DOCKERFILES:
            df_path = ROOT / rel_path
            stages = _split_dockerfile_stages(df_path.read_text(encoding="utf-8"))

            for stage in stages:
                cargo_cmds = [
                    line
                    for line in stage
                    if re.match(r"^RUN\s+", line, flags=re.IGNORECASE) and "cargo build" in line
                ]
                if not cargo_cmds:
                    continue

                rust_ver = _parse_rust_version(stage[0])
                self.assertIsNotNone(
                    rust_ver,
                    f"{rel_path} executa cargo build sem imagem base rust:<versão> explícita: {stage[0]}",
                )
                assert rust_ver is not None
                self.assertGreaterEqual(
                    rust_ver,
                    MIN_RUST_VERSION,
                    f"{rel_path} usa Rust {rust_ver}, abaixo do mínimo exigido {MIN_RUST_VERSION}: {stage[0]}",
                )

                for cmd in cargo_cmds:
                    self.assertRegex(
                        cmd,
                        r"\bcargo\s+build\b[^\n]*--locked\b",
                        f"{rel_path} executa cargo build sem --locked: {cmd}",
                    )

    def test_docker_compose_config_validates_when_docker_available(self) -> None:
        docker = shutil.which("docker")
        if not docker:
            self.skipTest("binário docker não disponível no ambiente local")

        compose_check = subprocess.run(
            [docker, "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_check.returncode != 0:
            self.skipTest("plugin docker compose não disponível no ambiente local")

        env = os.environ.copy()
        env.setdefault("ARKHE_POSTGRES_PASSWORD", "test")
        env.setdefault("ARKHE_RUNTIME_DATABASE_URL", "postgres://test:test@postgres:5432/arkhe")
        env.setdefault("ARKHE_API_TOKEN", "test-token")
        env.setdefault("ARKHE_GRAFANA_PASSWORD", "test")

        res = subprocess.run(
            [docker, "compose", "-f", str(COMPOSE_FILE), "config", "-q"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
