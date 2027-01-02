"""Testes de contrato para healthchecks de containers, hardening não-root e toolchain Rust.

Contrato canônico de healthcheck (`--probe-readyz`, sem `curl` nem `fetch(` inline):
- `mcp` (`ops/mcp/Dockerfile`): `["CMD", "/usr/local/bin/arkhe-provenance-mcp", "--probe-readyz"]`
- `runtime` (`ops/runtime/Dockerfile`): `["CMD", "/usr/local/bin/arkhe-runtime", "--probe-readyz"]`
- `runtime-gpu` (`ops/runtime/Dockerfile`): `["CMD", "/usr/local/bin/arkhe-runtime", "--probe-readyz"]`
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "docker-compose.yml"
MLOPS_COMPOSE_FILE = ROOT / "ops" / "mlops" / "docker-compose.yml"
FEDERATION_COMPOSE_FILE = ROOT / "deploy" / "federation" / "docker-compose.yml"
SOLANA_FIREWALL_COMPOSE_FILE = ROOT / "ops" / "solana-swap-firewall" / "docker-compose.yml"
ONPREM_CORE_COMPOSE_FILE = ROOT / "packaging" / "core" / "deploy" / "compose.yaml"
TESTNET_COMPOSE_FILE = ROOT / "testnet" / "docker-compose.yml"
JOBPLAN_COMPOSE_FILE = ROOT / "ops" / "jobplan" / "docker-compose.yml"
GPU_COMPOSE_FILE = ROOT / "ops" / "gpu" / "docker-compose.gpu.yml"
GPU_DOCKERFILE = ROOT / "ops" / "gpu" / "Dockerfile.gpu"
KERNEL_TESTNET_COMPOSE_FILE = ROOT / "kernel" / "arkhe-chain" / "testnet" / "docker-compose.yml"
RUST_TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"
DEPENDABOT_FILE = ROOT / ".github" / "dependabot.yml"
DEPENDABOT_ECOSYSTEM_ORDER = ("github-actions", "cargo", "pip", "npm", "docker", "gomod")
DEPENDABOT_EXCLUDED_DIR_PARTS = frozenset(
    {".git", "target", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
)
DEPENDABOT_PIP_MANIFESTS = frozenset({"pyproject.toml", "setup.py", "Pipfile"})
MAX_DEPENDABOT_OPEN_PRS = 5

# Contrato canônico de healthcheck `--probe-readyz` entre `docker-compose.yml`
# e os Dockerfiles finais (`ops/mcp/Dockerfile` e `ops/runtime/Dockerfile`),
# sem dependência de `curl` nem `fetch(` inline.
CANONICAL_PROBE_READYZ_HEALTHCHECKS: dict[str, tuple[str, tuple[str, ...]]] = {
    "mcp": (
        "ops/mcp/Dockerfile",
        ("CMD", "/usr/local/bin/arkhe-provenance-mcp", "--probe-readyz"),
    ),
    "runtime": (
        "ops/runtime/Dockerfile",
        ("CMD", "/usr/local/bin/arkhe-runtime", "--probe-readyz"),
    ),
    "runtime-gpu": (
        "ops/runtime/Dockerfile",
        ("CMD", "/usr/local/bin/arkhe-runtime", "--probe-readyz"),
    ),
}


def _load_min_rust_version(toolchain_path: Path = RUST_TOOLCHAIN_FILE) -> tuple[int, int, int]:
    """Lê a versão mínima canônica do Rust a partir de rust-toolchain.toml."""
    data = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
    channel = str(data.get("toolchain", {}).get("channel", "")).strip()
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?", channel)
    if not match:
        raise ValueError(
            f"Canal Rust inválido em {toolchain_path}: esperado semver (encontrado: {channel!r})."
        )
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


MIN_RUST_VERSION = _load_min_rust_version()

EXCLUDED_DOCKERFILE_DIR_PARTS = frozenset({"target", "node_modules", ".git"})
# Snapshots históricos de auditoria com hashes SHA-256 imutáveis em manifestos de evidência.
EXCLUDED_DOCKERFILE_PREFIXES: tuple[tuple[str, ...], ...] = (("docs", "evidence"),)


def _discover_dockerfiles(root: Path = ROOT) -> tuple[str, ...]:
    """Descobre dinamicamente todos os Dockerfiles do repositório, excluindo diretórios ignorados."""
    discovered: list[str] = []
    for path in sorted(root.rglob("Dockerfile*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_DOCKERFILE_DIR_PARTS for part in rel_parts):
            continue
        if any(rel_parts[: len(prefix)] == prefix for prefix in EXCLUDED_DOCKERFILE_PREFIXES):
            continue
        discovered.append(path.relative_to(root).as_posix())
    return tuple(discovered)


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


def _final_stage_healthcheck(stage_lines: list[str]) -> str | None:
    """Retorna a última instrução HEALTHCHECK declarada no estágio final."""
    healthcheck_line: str | None = None
    for line in stage_lines:
        if re.match(r"^HEALTHCHECK\s+", line, flags=re.IGNORECASE):
            healthcheck_line = line.strip()
    return healthcheck_line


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


def _parse_dockerfile_env(stage_lines: list[str]) -> dict[str, str]:
    """Extrai variáveis declaradas em instruções ENV de um estágio de Dockerfile."""
    env_vars: dict[str, str] = {}
    for line in stage_lines:
        match = re.match(r"^ENV\s+(.+)$", line, flags=re.IGNORECASE)
        if not match:
            continue
        payload = match.group(1).strip()
        if not payload:
            continue
        tokens = shlex.split(payload)
        if not tokens:
            continue
        if "=" in tokens[0]:
            for token in tokens:
                if "=" in token:
                    key, val = token.split("=", 1)
                    env_vars[key.strip()] = val.strip()
        else:
            key = tokens[0].strip()
            val = " ".join(tokens[1:]).strip()
            env_vars[key] = val
    return env_vars


def _parse_tmpfs_spec(entry: str) -> tuple[str, tuple[str, ...]]:
    """Separa caminho de montagem e opções normalizadas de uma entrada tmpfs do Compose."""
    parts = str(entry).strip().split(":", 1)
    target = parts[0].strip()
    if len(parts) < 2 or not parts[1].strip():
        return target, ()
    options = tuple(opt.strip().lower() for opt in parts[1].split(",") if opt.strip())
    return target, options


def _has_positive_tmpfs_size(options: tuple[str, ...]) -> bool:
    """Valida presença de opção `size=<positivo>` (ex.: `size=2g`, `size=512m`) no tmpfs."""
    for opt in options:
        match = re.fullmatch(r"size=(\d+)(?:[kmg]i?b?|b)?", opt)
        if match and int(match.group(1)) > 0:
            return True
    return False


def _is_tmp_cache_subdir(path_value: str) -> bool:
    """Verifica que o caminho de cache aponta para um subdiretório seguro sob `/tmp/`."""
    val = path_value.strip()
    if not val.startswith("/tmp/") or val == "/tmp/":
        return False
    if any(token in val for token in ("..", "$HOME", "${HOME}", "~", "/home/")):
        return False
    remainder = val[len("/tmp/") :].strip("/")
    return bool(remainder)


def _is_tmp_root_or_subdir(path_value: str) -> bool:
    """Verifica que TMPDIR aponta para `/tmp` ou subdiretório seguro sob `/tmp/`."""
    val = path_value.strip()
    return val == "/tmp" or _is_tmp_cache_subdir(val)


def _discover_repo_ecosystems(root: Path = ROOT) -> set[str]:
    """Descobre ecossistemas de dependências ativos no repositório a partir de manifestos reais."""
    ecosystems: set[str] = set()
    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for wf in workflows_dir.iterdir():
            if wf.is_file() and wf.suffix in {".yml", ".yaml"}:
                if wf.read_text(encoding="utf-8", errors="ignore").strip():
                    ecosystems.add("github-actions")
                    break

    for dirpath, dirnames, filenames in os.walk(root):
        rel_parts = Path(dirpath).relative_to(root).parts
        dirnames[:] = [
            d
            for d in dirnames
            if d not in DEPENDABOT_EXCLUDED_DIR_PARTS
            and not any(
                (rel_parts + (d,))[: len(prefix)] == prefix
                for prefix in EXCLUDED_DOCKERFILE_PREFIXES
            )
        ]
        if any(rel_parts[: len(prefix)] == prefix for prefix in EXCLUDED_DOCKERFILE_PREFIXES):
            continue

        for name in filenames:
            if name == "Cargo.toml":
                ecosystems.add("cargo")
            elif name in DEPENDABOT_PIP_MANIFESTS or (
                name.startswith("requirements") and name.endswith(".txt")
            ):
                ecosystems.add("pip")
            elif name == "package.json":
                ecosystems.add("npm")
            elif (
                name == "Dockerfile"
                or name.startswith("Dockerfile.")
                or name.endswith(".Dockerfile")
            ):
                ecosystems.add("docker")
            elif name == "go.mod":
                ecosystems.add("gomod")

        if len(ecosystems) == len(DEPENDABOT_ECOSYSTEM_ORDER):
            break

    return ecosystems


def _normalize_dependabot_dir(raw_dir: str) -> str:
    cleaned = raw_dir.strip()
    if not cleaned or cleaned == "/":
        return "/"
    return "/" + cleaned.strip("/")


def _audit_dependabot_multi_ecosystem(
    repo_root: Path = ROOT, dependabot_path: Path | None = None
) -> list[str]:
    """Audita .github/dependabot.yml em modo fail-closed para todos os ecossistemas."""
    cfg_path = dependabot_path or (repo_root / ".github" / "dependabot.yml")
    detected = _discover_repo_ecosystems(repo_root)
    if not detected:
        return []

    violations: list[str] = []
    if not cfg_path.is_file() or not cfg_path.read_text(encoding="utf-8").strip():
        return [
            f"dependabot-missing: `.github/dependabot.yml` ausente ou vazio "
            f"(ecossistemas detectados: {', '.join(sorted(detected))})."
        ]

    parsed = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        return ["dependabot-invalid-yaml: `.github/dependabot.yml` deve ser um mapeamento YAML."]

    if parsed.get("version") != 2:
        violations.append(
            f"dependabot-invalid-version: esperado `version: 2`, encontrado {parsed.get('version')!r}."
        )

    updates = parsed.get("updates")
    if not isinstance(updates, list) or not updates:
        violations.append("dependabot-missing-updates: lista `updates` ausente ou vazia.")
        return violations

    by_ecosystem: dict[str, list[dict[str, object]]] = {}
    for item in updates:
        if not isinstance(item, dict):
            continue
        eco = str(item.get("package-ecosystem", "")).strip().lower()
        if eco:
            by_ecosystem.setdefault(eco, []).append(item)

    docker_configured_dirs: set[str] = set()
    for eco in [e for e in DEPENDABOT_ECOSYSTEM_ORDER if e in detected]:
        entries = by_ecosystem.get(eco, [])
        if not entries:
            violations.append(
                f"dependabot-missing-ecosystem: ecossistema `{eco}` detectado no repositório "
                "não está configurado em `.github/dependabot.yml`."
            )
            continue

        for entry in entries:
            raw_dirs: list[str] = []
            if isinstance(entry.get("directory"), str) and str(entry["directory"]).strip():
                raw_dirs.append(str(entry["directory"]).strip())
            if isinstance(entry.get("directories"), list):
                raw_dirs.extend(str(d).strip() for d in entry["directories"] if str(d).strip())
            if not raw_dirs:
                violations.append(
                    f"dependabot-missing-directory: entrada `{eco}` sem `directory` ou `directories`."
                )
            else:
                for dir_spec in raw_dirs:
                    norm = _normalize_dependabot_dir(dir_spec)
                    if eco == "docker":
                        docker_configured_dirs.add(norm)
                    if any(ch in dir_spec for ch in ("*", "?", "[")):
                        continue
                    rel = norm.lstrip("/")
                    target = repo_root if not rel else (repo_root / rel)
                    if not target.is_dir():
                        violations.append(
                            f"dependabot-missing-directory: entrada `{eco}` referencia diretório "
                            f"inexistente `{dir_spec}`."
                        )

            schedule = entry.get("schedule")
            interval = (
                str(schedule.get("interval", "")).strip().lower()
                if isinstance(schedule, dict)
                else ""
            )
            if interval != "weekly":
                violations.append(
                    f"dependabot-schedule-not-weekly: entrada `{eco}` deve declarar "
                    f'`schedule.interval: "weekly"` (encontrado: {interval!r}).'
                )

            pr_limit = entry.get("open-pull-requests-limit")
            if (
                not isinstance(pr_limit, int)
                or isinstance(pr_limit, bool)
                or not (1 <= pr_limit <= MAX_DEPENDABOT_OPEN_PRS)
            ):
                violations.append(
                    f"dependabot-invalid-pr-limit: entrada `{eco}` deve declarar "
                    f"`open-pull-requests-limit` entre 1 e {MAX_DEPENDABOT_OPEN_PRS} "
                    f"(encontrado: {pr_limit!r})."
                )

            groups = entry.get("groups")
            has_valid_group = False
            if isinstance(groups, dict):
                for grp_cfg in groups.values():
                    if isinstance(grp_cfg, dict):
                        pats = grp_cfg.get("patterns")
                        if isinstance(pats, list) and any(str(p).strip() for p in pats):
                            has_valid_group = True
                            break
            if not has_valid_group:
                violations.append(
                    f"dependabot-missing-groups: entrada `{eco}` deve declarar `groups` "
                    "semanal com `patterns` não vazios."
                )

    if "docker" in detected and by_ecosystem.get("docker"):
        expected_docker_dirs = {
            _normalize_dependabot_dir(str(Path(rel).parent.as_posix()))
            if Path(rel).parent.as_posix() != "."
            else "/"
            for rel in _discover_dockerfiles(repo_root)
        }
        missing_docker_dirs = sorted(expected_docker_dirs - docker_configured_dirs)
        if missing_docker_dirs:
            violations.append(
                "dependabot-uncovered-docker-dirs: diretórios com Dockerfile sem cobertura em "
                f"`.github/dependabot.yml`: {', '.join(missing_docker_dirs)}."
            )

    return violations


class ContainerHardeningTests(unittest.TestCase):
    def test_compose_healthchecks_and_nonroot_dockerfiles(self) -> None:
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")
        services = _parse_compose_services(compose_text)

        self.assertIn("runtime", services)
        self.assertIn("runtime-gpu", services)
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
            "Serviço 'mcp' deve usar probe nativo Rust (--probe-readyz) em vez de curl.",
        )
        self.assertNotIn(
            "fetch(",
            mcp_hc,
            "Serviço 'mcp' não deve usar fetch( inline no healthcheck; use --probe-readyz.",
        )
        self.assertIn("/usr/local/bin/arkhe-provenance-mcp", mcp_hc)
        self.assertIn("--probe-readyz", mcp_hc)

        for runtime_service in ("runtime", "runtime-gpu"):
            runtime_hc = services[runtime_service].get("healthcheck_test", "")
            self.assertNotIn(
                "curl",
                runtime_hc,
                f"Serviço '{runtime_service}' deve usar probe nativo --probe-readyz em vez de curl.",
            )
            self.assertNotIn(
                "fetch(",
                runtime_hc,
                f"Serviço '{runtime_service}' não deve usar fetch( inline no healthcheck.",
            )
            self.assertIn("/usr/local/bin/arkhe-runtime", runtime_hc)
            self.assertIn("--probe-readyz", runtime_hc)

        for service_name, (
            expected_dockerfile,
            expected_compose_cmd,
        ) in CANONICAL_PROBE_READYZ_HEALTHCHECKS.items():
            with self.subTest(service=service_name, dockerfile=expected_dockerfile):
                service_meta = services[service_name]
                self.assertEqual(
                    service_meta.get("dockerfile"),
                    expected_dockerfile,
                    f"Serviço '{service_name}' deve referenciar {expected_dockerfile}.",
                )
                hc_test = service_meta.get("healthcheck_test", "")
                self.assertEqual(
                    json.loads(hc_test),
                    list(expected_compose_cmd),
                    f"Serviço '{service_name}' divergiu do contrato canônico --probe-readyz "
                    f"em docker-compose.yml (encontrado: {hc_test!r}).",
                )

                df_path = ROOT / expected_dockerfile
                self.assertTrue(
                    df_path.is_file(), f"Dockerfile esperado não encontrado: {expected_dockerfile}"
                )
                stages = _split_dockerfile_stages(df_path.read_text(encoding="utf-8"))
                self.assertTrue(stages, f"Dockerfile sem instrução FROM: {expected_dockerfile}")
                df_hc = _final_stage_healthcheck(stages[-1])
                self.assertIsNotNone(
                    df_hc,
                    f"{expected_dockerfile} deve declarar HEALTHCHECK usando --probe-readyz.",
                )
                assert df_hc is not None
                self.assertNotIn(
                    "curl",
                    df_hc,
                    f"{expected_dockerfile} não deve depender de curl no HEALTHCHECK.",
                )
                self.assertNotIn(
                    "fetch(",
                    df_hc,
                    f"{expected_dockerfile} não deve usar fetch( inline no HEALTHCHECK.",
                )
                self.assertIn("--probe-readyz", df_hc)
                cmd_match = re.search(r"\bCMD\s+(\[.*\])\s*$", df_hc)
                self.assertIsNotNone(
                    cmd_match,
                    f"{expected_dockerfile} deve declarar HEALTHCHECK em formato exec JSON CMD [...]: {df_hc!r}",
                )
                assert cmd_match is not None
                self.assertEqual(
                    json.loads(cmd_match.group(1)),
                    list(expected_compose_cmd[1:]),
                    f"HEALTHCHECK em {expected_dockerfile} deve manter paridade exata com "
                    f"docker-compose.yml para o serviço '{service_name}'.",
                )

        dockerfiles = _discover_dockerfiles()
        self.assertTrue(dockerfiles, "Nenhum Dockerfile descoberto no repositório.")

        for rel_path in dockerfiles:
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
        dockerfiles = _discover_dockerfiles()
        self.assertTrue(dockerfiles, "Nenhum Dockerfile descoberto no repositório.")

        for rel_path in dockerfiles:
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

    def test_dockerfiles_use_lf_line_endings(self) -> None:
        dockerfiles = _discover_dockerfiles()
        self.assertTrue(dockerfiles, "Nenhum Dockerfile descoberto no repositório.")

        for rel_path in dockerfiles:
            with self.subTest(dockerfile=rel_path):
                df_path = ROOT / rel_path
                self.assertTrue(
                    df_path.is_file(), f"Dockerfile esperado não encontrado: {rel_path}"
                )
                raw_bytes = df_path.read_bytes()
                self.assertNotIn(
                    b"\r\n",
                    raw_bytes,
                    f"{rel_path} deve usar finais de linha LF (sem CRLF).",
                )

    def test_discover_dockerfiles_excludes_ignored_dirs_and_finds_repo_dockerfiles(self) -> None:
        discovered = _discover_dockerfiles()
        self.assertIn(
            "integration/arkhe-crm-bridge/receipt-receiver/deploy/Dockerfile",
            discovered,
        )
        self.assertIn(
            "kernel/arkhe-chain/testnet/docker/Dockerfile",
            discovered,
        )
        self.assertFalse(
            any(path.startswith("docs/evidence/") for path in discovered),
            "Snapshots históricos em docs/evidence/ não devem ser incluídos na descoberta.",
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            for rel in (
                "services/app/Dockerfile",
                "services/app/Dockerfile.worker",
                "target/debug/Dockerfile",
                "web/node_modules/pkg/Dockerfile",
                ".git/hooks/Dockerfile",
                "docs/evidence/2026-10-24-sample/Dockerfile",
            ):
                file_path = tmp_root / rel
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text("FROM scratch\n", encoding="utf-8")

            self.assertEqual(
                _discover_dockerfiles(tmp_root),
                ("services/app/Dockerfile", "services/app/Dockerfile.worker"),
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
        env.pop("ARKHE_MINIO_ROOT_PASSWORD", None)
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

    def test_mlops_profile_hardening_and_fail_closed_minio_password(self) -> None:
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")
        self.assertNotIn(
            "ARKHE_MINIO_ROOT_PASSWORD",
            compose_text,
            "docker-compose.yml raiz não deve exigir `ARKHE_MINIO_ROOT_PASSWORD`, "
            "mantendo a stack MLOps isolada em ops/mlops/docker-compose.yml.",
        )

        self.assertTrue(
            MLOPS_COMPOSE_FILE.is_file(),
            "Manifesto dedicado ops/mlops/docker-compose.yml deve existir.",
        )
        mlops_text = MLOPS_COMPOSE_FILE.read_text(encoding="utf-8")
        parsed = yaml.safe_load(mlops_text)
        services = parsed.get("services", {})
        expected_env_vars = {
            "minio": "MINIO_ROOT_PASSWORD",
            "mlflow": "AWS_SECRET_ACCESS_KEY",
        }

        for service_name, secret_env_var in expected_env_vars.items():
            with self.subTest(service=service_name):
                svc = services.get(service_name)
                self.assertIsInstance(
                    svc, dict, f"Serviço '{service_name}' ausente em ops/mlops/docker-compose.yml"
                )
                assert isinstance(svc, dict)

                self.assertIn(
                    "mlops",
                    svc.get("profiles", []),
                    f"Serviço '{service_name}' deve pertencer ao perfil `mlops`.",
                )

                security_opt = svc.get("security_opt", [])
                self.assertIn(
                    "no-new-privileges:true",
                    security_opt,
                    f"Serviço '{service_name}' deve declarar `security_opt: [\"no-new-privileges:true\"]`.",
                )

                cap_drop = svc.get("cap_drop", [])
                self.assertIsInstance(
                    cap_drop,
                    list,
                    f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar `cap_drop` como lista.",
                )
                self.assertIn(
                    "ALL",
                    cap_drop,
                    f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar `cap_drop: [\"ALL\"]`.",
                )
                self.assertIs(
                    svc.get("read_only"),
                    True,
                    f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar `read_only: true`.",
                )
                raw_tmpfs = svc.get("tmpfs", [])
                tmpfs_entries = (
                    [raw_tmpfs]
                    if isinstance(raw_tmpfs, str)
                    else [str(item) for item in raw_tmpfs]
                    if isinstance(raw_tmpfs, list)
                    else []
                )
                tmpfs_by_target = dict(_parse_tmpfs_spec(entry) for entry in tmpfs_entries)
                self.assertIn(
                    "/tmp",
                    tmpfs_by_target,
                    f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar "
                    f"`tmpfs` limitado para '/tmp' (encontrado: {raw_tmpfs!r}).",
                )
                tmp_opts = tmpfs_by_target["/tmp"]
                for required_opt in ("nosuid", "nodev"):
                    self.assertIn(
                        required_opt,
                        tmp_opts,
                        f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar "
                        f"`{required_opt}` no `tmpfs` de '/tmp' (encontrado: {raw_tmpfs!r}).",
                    )
                self.assertTrue(
                    _has_positive_tmpfs_size(tmp_opts),
                    f"Serviço '{service_name}' em ops/mlops/docker-compose.yml deve declarar "
                    f"`size=<limite>` explícito no `tmpfs` de '/tmp' (encontrado: {raw_tmpfs!r}).",
                )

                env_map = svc.get("environment", {})
                secret_expr = str(env_map.get(secret_env_var, ""))
                self.assertTrue(
                    secret_expr.startswith("${ARKHE_MINIO_ROOT_PASSWORD:?"),
                    f"Serviço '{service_name}' deve exigir `{secret_env_var}` em modo fail-closed "
                    f"via `${{ARKHE_MINIO_ROOT_PASSWORD:?...}}` (encontrado: {secret_expr!r}).",
                )

        docker = shutil.which("docker")
        if not docker:
            return

        compose_check = subprocess.run(
            [docker, "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_check.returncode != 0:
            return

        env = os.environ.copy()
        env.pop("ARKHE_MINIO_ROOT_PASSWORD", None)
        env.setdefault("ARKHE_POSTGRES_PASSWORD", "test")
        env.setdefault("ARKHE_RUNTIME_DATABASE_URL", "postgres://test:test@postgres:5432/arkhe")
        env.setdefault("ARKHE_API_TOKEN", "test-token")
        env.setdefault("ARKHE_GRAFANA_PASSWORD", "test")

        default_res = subprocess.run(
            [docker, "compose", "-f", str(COMPOSE_FILE), "config", "-q"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            default_res.returncode,
            0,
            f"`docker compose -f docker-compose.yml config -q` deve passar sem ARKHE_MINIO_ROOT_PASSWORD: {default_res.stderr}",
        )

        for empty_value in (None, ""):
            with self.subTest(mlops_password=empty_value):
                missing_env = env.copy()
                if empty_value is None:
                    missing_env.pop("ARKHE_MINIO_ROOT_PASSWORD", None)
                else:
                    missing_env["ARKHE_MINIO_ROOT_PASSWORD"] = empty_value
                fail_res = subprocess.run(
                    [
                        docker,
                        "compose",
                        "--profile",
                        "mlops",
                        "-f",
                        str(MLOPS_COMPOSE_FILE),
                        "config",
                        "-q",
                    ],
                    cwd=str(ROOT),
                    env=missing_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    fail_res.returncode,
                    0,
                    f"ops/mlops/docker-compose.yml deve falhar (fail-closed) quando "
                    f"ARKHE_MINIO_ROOT_PASSWORD={empty_value!r}.",
                )
                self.assertIn(
                    "ARKHE_MINIO_ROOT_PASSWORD",
                    fail_res.stderr,
                    "Mensagem de erro fail-closed de ops/mlops/docker-compose.yml deve orientar "
                    "sobre ARKHE_MINIO_ROOT_PASSWORD.",
                )

        mlops_env = env.copy()
        mlops_env["ARKHE_MINIO_ROOT_PASSWORD"] = "ci-minio-secret"
        mlops_res = subprocess.run(
            [
                docker,
                "compose",
                "--profile",
                "mlops",
                "-f",
                str(MLOPS_COMPOSE_FILE),
                "config",
                "--format",
                "json",
            ],
            cwd=str(ROOT),
            env=mlops_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(mlops_res.returncode, 0, mlops_res.stderr)

        rendered = json.loads(mlops_res.stdout)
        rendered_services = rendered.get("services", {})
        for service_name in expected_env_vars:
            with self.subTest(rendered_service=service_name):
                svc = rendered_services[service_name]
                self.assertIn("no-new-privileges:true", svc.get("security_opt", []))
                self.assertIn("ALL", svc.get("cap_drop", []))
                self.assertIs(svc.get("read_only"), True)
                rendered_tmpfs = dict(_parse_tmpfs_spec(str(item)) for item in svc.get("tmpfs", []))
                self.assertIn("/tmp", rendered_tmpfs)
                self.assertIn("nosuid", rendered_tmpfs["/tmp"])
                self.assertIn("nodev", rendered_tmpfs["/tmp"])
                self.assertTrue(_has_positive_tmpfs_size(rendered_tmpfs["/tmp"]))

    def test_operational_compose_hardening_and_loopback_binds(self) -> None:
        compose_specs = (
            (
                "docker-compose.yml",
                COMPOSE_FILE,
                {},
                (),
                (),
                {
                    "runtime-health-agent": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                    },
                },
                (),
                False,
            ),
            (
                "testnet/docker-compose.yml",
                TESTNET_COMPOSE_FILE,
                {
                    "val1": {"127.0.0.1:30333:30333"},
                    "val2": {"127.0.0.1:30334:30334"},
                    "val3": {"127.0.0.1:30335:30335"},
                    "val4": {"127.0.0.1:30336:30336"},
                },
                (),
                (),
                {
                    f"val{idx}": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                    }
                    for idx in range(1, 5)
                },
                (),
                False,
            ),
            (
                "deploy/federation/docker-compose.yml",
                FEDERATION_COMPOSE_FILE,
                {
                    "arkhe-runtime": {"127.0.0.1:8788:8788", "127.0.0.1:50054:50054"},
                    "arkhe-safety-gateway": {"127.0.0.1:50055:50055"},
                },
                (
                    (
                        "postgres",
                        "POSTGRES_PASSWORD",
                        "ARKHE_FEDERATION_POSTGRES_PASSWORD",
                        True,
                    ),
                    (
                        "arkhe-runtime",
                        "DATABASE_URL",
                        "ARKHE_FEDERATION_POSTGRES_PASSWORD",
                        False,
                    ),
                    (
                        "arkhe-runtime",
                        "ARKHE_API_TOKEN",
                        "ARKHE_API_TOKEN",
                        True,
                    ),
                ),
                (
                    "arkhe-federation-dev-password",
                    "0123456789abcdef0123456789abcdef",
                ),
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in (
                        "cert-init",
                        "arkhe-cognition",
                        "arkhe-lean-verifier",
                        "arkhe-evidence-anchor",
                        "arkhe-runtime",
                        "arkhe-safety-gateway",
                    )
                },
                (),
                False,
            ),
            (
                "ops/solana-swap-firewall/docker-compose.yml",
                SOLANA_FIREWALL_COMPOSE_FILE,
                {},
                (
                    (
                        "grafana",
                        "GF_SECURITY_ADMIN_PASSWORD",
                        "GRAFANA_ADMIN_PASSWORD",
                        True,
                    ),
                ),
                ("change-me-local-only",),
                {
                    "solana-swap-gateway": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "arkhe-intra": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "otel-collector": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "prometheus": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/prometheus"),
                        "bounded_tmpfs": ("/tmp", "/prometheus"),
                    },
                    "grafana": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/var/lib/grafana"),
                        "bounded_tmpfs": ("/tmp", "/var/lib/grafana"),
                    },
                },
                (),
                False,
            ),
            (
                "packaging/core/deploy/compose.yaml",
                ONPREM_CORE_COMPOSE_FILE,
                {},
                (
                    (
                        "postgres",
                        "POSTGRES_PASSWORD",
                        "POSTGRES_PASSWORD",
                        True,
                    ),
                    (
                        "verify",
                        "DATABASE_URL",
                        "POSTGRES_PASSWORD",
                        False,
                    ),
                ),
                (),
                {
                    "verify": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                    },
                },
                ("private",),
                True,
            ),
            (
                "ops/jobplan/docker-compose.yml",
                JOBPLAN_COMPOSE_FILE,
                {},
                (
                    (
                        "postgres",
                        "POSTGRES_PASSWORD",
                        "ARKHE_JOBPLAN_POSTGRES_PASSWORD",
                        True,
                    ),
                    (
                        "pgbouncer",
                        "DB_PASSWORD",
                        "ARKHE_JOBPLAN_POSTGRES_PASSWORD",
                        True,
                    ),
                    (
                        "keycloak",
                        "KC_BOOTSTRAP_ADMIN_PASSWORD",
                        "ARKHE_JOBPLAN_KC_ADMIN_PASSWORD",
                        True,
                    ),
                    (
                        "postgres-exporter",
                        "DATA_SOURCE_NAME",
                        "ARKHE_JOBPLAN_POSTGRES_PASSWORD",
                        False,
                    ),
                    (
                        "grafana",
                        "GF_SECURITY_ADMIN_PASSWORD",
                        "ARKHE_JOBPLAN_GRAFANA_PASSWORD",
                        True,
                    ),
                    (
                        "ask",
                        "DATABASE_URL",
                        "ARKHE_JOBPLAN_POSTGRES_PASSWORD",
                        False,
                    ),
                ),
                ("arkhe-dev", "admin-dev", "local-dev-only"),
                {
                    "postgres": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/var/run/postgresql"),
                        "bounded_tmpfs": ("/tmp", "/var/run/postgresql"),
                    },
                    "pgbouncer": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/etc/pgbouncer", "/var/run/pgbouncer"),
                        "bounded_tmpfs": ("/tmp", "/etc/pgbouncer", "/var/run/pgbouncer"),
                    },
                    "keycloak": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/opt/keycloak/data"),
                        "bounded_tmpfs": ("/tmp", "/opt/keycloak/data"),
                    },
                    "kafka": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "postgres-exporter": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "grafana": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/var/lib/grafana"),
                        "bounded_tmpfs": ("/tmp", "/var/lib/grafana"),
                    },
                    "otel-collector": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                    "prometheus": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp", "/prometheus"),
                        "bounded_tmpfs": ("/tmp", "/prometheus"),
                    },
                    "ask": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                },
                (),
                False,
            ),
            (
                "ops/gpu/docker-compose.gpu.yml",
                GPU_COMPOSE_FILE,
                {},
                (),
                (),
                {
                    "arkhe-gpu": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                },
                (),
                True,
            ),
            (
                "kernel/arkhe-chain/testnet/docker-compose.yml",
                KERNEL_TESTNET_COMPOSE_FILE,
                {
                    "node1": {"127.0.0.1:19001:19001"},
                    "node2": {"127.0.0.1:19002:19002"},
                    "node3": {"127.0.0.1:19003:19003"},
                    "observer": {"127.0.0.1:19004:19004"},
                },
                (),
                ("../../../../:/workspace",),
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in ("node1", "node2", "node3", "observer")
                },
                (),
                False,
            ),
        )

        for (
            rel_path,
            compose_path,
            expected_ports,
            secret_checks,
            forbidden_literals,
            strict_service_hardening,
            required_internal_networks,
            forbid_host_ports,
        ) in compose_specs:
            with self.subTest(compose=rel_path):
                self.assertTrue(
                    compose_path.is_file(),
                    f"Manifesto operacional esperado não encontrado: {rel_path}",
                )
                raw_text = compose_path.read_text(encoding="utf-8")
                for forbidden in forbidden_literals:
                    self.assertNotIn(
                        forbidden,
                        raw_text,
                        f"{rel_path} não deve conter credencial literal ou fallback fraco {forbidden!r}.",
                    )

                parsed = yaml.safe_load(raw_text)
                self.assertIsInstance(
                    parsed, dict, f"{rel_path} deve ser um mapeamento YAML válido."
                )
                services = parsed.get("services", {})
                self.assertIsInstance(services, dict)
                self.assertTrue(services, f"{rel_path} deve declarar serviços.")

                networks = parsed.get("networks", {})
                for net_name in required_internal_networks:
                    with self.subTest(compose=rel_path, network=net_name):
                        self.assertIsInstance(
                            networks,
                            dict,
                            f"{rel_path} deve declarar o bloco `networks`.",
                        )
                        net_cfg = networks.get(net_name)
                        self.assertIsInstance(
                            net_cfg,
                            dict,
                            f"Rede '{net_name}' ausente em {rel_path}.",
                        )
                        assert isinstance(net_cfg, dict)
                        self.assertIs(
                            net_cfg.get("internal"),
                            True,
                            f"Rede '{net_name}' em {rel_path} deve declarar `internal: true`.",
                        )

                for service_name, svc in services.items():
                    with self.subTest(compose=rel_path, service=service_name):
                        self.assertIsInstance(svc, dict)
                        security_opt = svc.get("security_opt", [])
                        self.assertIsInstance(security_opt, list)
                        self.assertIn(
                            "no-new-privileges:true",
                            security_opt,
                            f"Serviço '{service_name}' em {rel_path} deve declarar "
                            '`security_opt: ["no-new-privileges:true"]`.',
                        )

                        ports = svc.get("ports", [])
                        if forbid_host_ports:
                            self.assertFalse(
                                ports,
                                f"Serviço '{service_name}' em {rel_path} não pode publicar "
                                f"portas no host (encontrado: {ports!r}).",
                            )
                        elif ports:
                            self.assertIsInstance(ports, list)
                            for entry in ports:
                                if isinstance(entry, dict):
                                    self.assertEqual(
                                        str(entry.get("host_ip", "")).strip(),
                                        "127.0.0.1",
                                        f"Serviço '{service_name}' em {rel_path} expõe porta "
                                        f"sem bind loopback 127.0.0.1: {entry!r}",
                                    )
                                else:
                                    port_spec = str(entry).strip()
                                    self.assertTrue(
                                        port_spec.startswith("127.0.0.1:"),
                                        f"Serviço '{service_name}' em {rel_path} expõe porta "
                                        f"sem prefixo loopback 127.0.0.1:: {port_spec!r}",
                                    )

                for service_name, hardening_reqs in strict_service_hardening.items():
                    with self.subTest(compose=rel_path, hardened_service=service_name):
                        svc = services.get(service_name)
                        self.assertIsInstance(
                            svc,
                            dict,
                            f"Serviço '{service_name}' ausente em {rel_path}.",
                        )
                        assert isinstance(svc, dict)

                        required_caps = hardening_reqs.get("cap_drop", ())
                        if required_caps:
                            cap_drop = svc.get("cap_drop", [])
                            self.assertIsInstance(
                                cap_drop,
                                list,
                                f"Serviço '{service_name}' em {rel_path} deve declarar `cap_drop` como lista.",
                            )
                            for cap in required_caps:
                                self.assertIn(
                                    cap,
                                    cap_drop,
                                    f"Serviço '{service_name}' em {rel_path} deve declarar "
                                    f"`cap_drop` contendo {cap!r}.",
                                )

                        if hardening_reqs.get("read_only"):
                            self.assertIs(
                                svc.get("read_only"),
                                True,
                                f"Serviço '{service_name}' em {rel_path} deve declarar `read_only: true`.",
                            )

                        required_tmpfs = hardening_reqs.get("tmpfs", ())
                        bounded_tmpfs = hardening_reqs.get("bounded_tmpfs", ())
                        if required_tmpfs or bounded_tmpfs:
                            raw_tmpfs = svc.get("tmpfs", [])
                            if isinstance(raw_tmpfs, str):
                                tmpfs_entries = [raw_tmpfs]
                            elif isinstance(raw_tmpfs, list):
                                tmpfs_entries = [str(item) for item in raw_tmpfs]
                            else:
                                tmpfs_entries = []
                            tmpfs_by_target: dict[str, tuple[str, ...]] = {}
                            for entry in tmpfs_entries:
                                target, opts = _parse_tmpfs_spec(entry)
                                tmpfs_by_target[target] = opts
                            for mount in required_tmpfs:
                                self.assertIn(
                                    mount,
                                    tmpfs_by_target,
                                    f"Serviço '{service_name}' em {rel_path} deve declarar "
                                    f"`tmpfs` contendo {mount!r} (encontrado: {raw_tmpfs!r}).",
                                )
                            for mount in bounded_tmpfs:
                                self.assertIn(
                                    mount,
                                    tmpfs_by_target,
                                    f"Serviço '{service_name}' em {rel_path} deve declarar "
                                    f"`tmpfs` limitado para {mount!r} (encontrado: {raw_tmpfs!r}).",
                                )
                                opts = tmpfs_by_target[mount]
                                for required_opt in ("nosuid", "nodev"):
                                    self.assertIn(
                                        required_opt,
                                        opts,
                                        f"Serviço '{service_name}' em {rel_path} deve declarar "
                                        f"`{required_opt}` no `tmpfs` de {mount!r} "
                                        f"(encontrado: {raw_tmpfs!r}).",
                                    )
                                self.assertTrue(
                                    _has_positive_tmpfs_size(opts),
                                    f"Serviço '{service_name}' em {rel_path} deve declarar "
                                    f"`size=<limite>` explícito no `tmpfs` de {mount!r} "
                                    f"(encontrado: {raw_tmpfs!r}).",
                                )

                for service_name, required_ports in expected_ports.items():
                    svc = services.get(service_name)
                    self.assertIsInstance(
                        svc,
                        dict,
                        f"Serviço '{service_name}' ausente em {rel_path}.",
                    )
                    assert isinstance(svc, dict)
                    actual_ports = {str(p).strip() for p in svc.get("ports", [])}
                    self.assertTrue(
                        required_ports.issubset(actual_ports),
                        f"Serviço '{service_name}' em {rel_path} deve publicar as portas "
                        f"loopback {sorted(required_ports)} (encontrado: {sorted(actual_ports)}).",
                    )

                for service_name, env_key, var_name, must_start_with in secret_checks:
                    with self.subTest(compose=rel_path, service=service_name, env_key=env_key):
                        svc = services.get(service_name)
                        self.assertIsInstance(
                            svc,
                            dict,
                            f"Serviço '{service_name}' ausente em {rel_path}.",
                        )
                        assert isinstance(svc, dict)
                        env_map = svc.get("environment", {})
                        self.assertIsInstance(env_map, dict)
                        expr = str(env_map.get(env_key, ""))
                        fail_closed_prefix = f"${{{var_name}:?"
                        self.assertNotIn(
                            f"${{{var_name}:-",
                            expr,
                            f"{rel_path}:{service_name}.{env_key} não pode usar fallback fraco `:-` "
                            f"para `{var_name}` (encontrado: {expr!r}).",
                        )
                        if must_start_with:
                            self.assertTrue(
                                expr.startswith(fail_closed_prefix),
                                f"{rel_path}:{service_name}.{env_key} deve exigir `{var_name}` "
                                f"em modo fail-closed via `{fail_closed_prefix}...}}` "
                                f"(encontrado: {expr!r}).",
                            )
                        else:
                            self.assertIn(
                                fail_closed_prefix,
                                expr,
                                f"{rel_path}:{service_name}.{env_key} deve expandir `{var_name}` "
                                f"em modo fail-closed via `{fail_closed_prefix}...}}` "
                                f"(encontrado: {expr!r}).",
                            )

        docker = shutil.which("docker")
        if not docker:
            return

        compose_check = subprocess.run(
            [docker, "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_check.returncode != 0:
            return

        dynamic_checks = (
            (
                "deploy/federation/docker-compose.yml",
                FEDERATION_COMPOSE_FILE,
                "ARKHE_FEDERATION_POSTGRES_PASSWORD",
                {"ARKHE_API_TOKEN": "ci-federation-api-token"},
            ),
            (
                "deploy/federation/docker-compose.yml",
                FEDERATION_COMPOSE_FILE,
                "ARKHE_API_TOKEN",
                {"ARKHE_FEDERATION_POSTGRES_PASSWORD": "ci-federation-pg-secret"},
            ),
            (
                "ops/solana-swap-firewall/docker-compose.yml",
                SOLANA_FIREWALL_COMPOSE_FILE,
                "GRAFANA_ADMIN_PASSWORD",
                {"ARKHE_SOLANA_SWAP_TOKEN": "ci-solana-swap-token"},
            ),
            (
                "packaging/core/deploy/compose.yaml",
                ONPREM_CORE_COMPOSE_FILE,
                "POSTGRES_PASSWORD",
                {},
            ),
            (
                "ops/jobplan/docker-compose.yml",
                JOBPLAN_COMPOSE_FILE,
                "ARKHE_JOBPLAN_POSTGRES_PASSWORD",
                {
                    "ARKHE_JOBPLAN_KC_ADMIN_PASSWORD": "ci-jobplan-kc-secret",
                    "ARKHE_JOBPLAN_GRAFANA_PASSWORD": "ci-jobplan-grafana-secret",
                },
            ),
            (
                "ops/jobplan/docker-compose.yml",
                JOBPLAN_COMPOSE_FILE,
                "ARKHE_JOBPLAN_KC_ADMIN_PASSWORD",
                {
                    "ARKHE_JOBPLAN_POSTGRES_PASSWORD": "ci-jobplan-pg-secret",
                    "ARKHE_JOBPLAN_GRAFANA_PASSWORD": "ci-jobplan-grafana-secret",
                },
            ),
            (
                "ops/jobplan/docker-compose.yml",
                JOBPLAN_COMPOSE_FILE,
                "ARKHE_JOBPLAN_GRAFANA_PASSWORD",
                {
                    "ARKHE_JOBPLAN_POSTGRES_PASSWORD": "ci-jobplan-pg-secret",
                    "ARKHE_JOBPLAN_KC_ADMIN_PASSWORD": "ci-jobplan-kc-secret",
                },
            ),
        )

        for rel_path, compose_path, required_var, extra_env in dynamic_checks:
            base_env = os.environ.copy()
            base_env.update(extra_env)

            for empty_value in (None, ""):
                with self.subTest(compose=rel_path, missing_var=required_var, value=empty_value):
                    missing_env = base_env.copy()
                    if empty_value is None:
                        missing_env.pop(required_var, None)
                    else:
                        missing_env[required_var] = empty_value
                    fail_res = subprocess.run(
                        [docker, "compose", "-f", str(compose_path), "config", "-q"],
                        cwd=str(ROOT),
                        env=missing_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(
                        fail_res.returncode,
                        0,
                        f"{rel_path} deve falhar (fail-closed) quando "
                        f"{required_var}={empty_value!r}.",
                    )
                    self.assertIn(
                        required_var,
                        fail_res.stderr,
                        f"Mensagem de erro fail-closed de {rel_path} deve mencionar {required_var}.",
                    )

            valid_env = base_env.copy()
            valid_env[required_var] = "ci-hardened-secret"
            ok_res = subprocess.run(
                [docker, "compose", "-f", str(compose_path), "config", "--format", "json"],
                cwd=str(ROOT),
                env=valid_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)

            rendered = json.loads(ok_res.stdout)
            rendered_services = rendered.get("services", {})
            self.assertTrue(rendered_services, f"{rel_path} renderizou sem serviços.")
            for service_name, svc in rendered_services.items():
                with self.subTest(compose=rel_path, rendered_service=service_name):
                    self.assertIn(
                        "no-new-privileges:true",
                        svc.get("security_opt", []),
                        f"Serviço renderizado '{service_name}' em {rel_path} sem no-new-privileges:true.",
                    )
                    for port_entry in svc.get("ports", []):
                        self.assertEqual(
                            str(port_entry.get("host_ip", "")).strip(),
                            "127.0.0.1",
                            f"Porta renderizada de '{service_name}' em {rel_path} sem host_ip=127.0.0.1: "
                            f"{port_entry!r}",
                        )

        rendered_compose_checks = (
            (
                "docker-compose.yml",
                [
                    docker,
                    "compose",
                    "--profile",
                    "local-observability",
                    "--profile",
                    "gpu",
                    "-f",
                    str(COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {
                    "ARKHE_POSTGRES_PASSWORD": "ci-postgres-secret",
                    "ARKHE_RUNTIME_DATABASE_URL": "postgres://test:test@postgres:5432/arkhe",
                    "ARKHE_API_TOKEN": "ci-api-token",
                    "ARKHE_GRAFANA_PASSWORD": "ci-grafana-secret",
                },
                {},
            ),
            (
                "testnet/docker-compose.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(TESTNET_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {},
                {
                    f"val{idx}": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                    }
                    for idx in range(1, 5)
                },
            ),
            (
                "ops/gpu/docker-compose.gpu.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(GPU_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {},
                {
                    "arkhe-gpu": {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    },
                },
            ),
            (
                "deploy/federation/docker-compose.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(FEDERATION_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {
                    "ARKHE_FEDERATION_POSTGRES_PASSWORD": "ci-federation-pg-secret",
                    "ARKHE_API_TOKEN": "ci-federation-api-token",
                },
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in (
                        "cert-init",
                        "arkhe-cognition",
                        "arkhe-lean-verifier",
                        "arkhe-evidence-anchor",
                        "arkhe-runtime",
                        "arkhe-safety-gateway",
                    )
                },
            ),
            (
                "ops/solana-swap-firewall/docker-compose.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(SOLANA_FIREWALL_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {
                    "ARKHE_SOLANA_SWAP_TOKEN": "ci-solana-swap-token",
                    "GRAFANA_ADMIN_PASSWORD": "ci-solana-grafana-secret",
                },
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in (
                        "solana-swap-gateway",
                        "arkhe-intra",
                        "otel-collector",
                        "prometheus",
                        "grafana",
                    )
                },
            ),
            (
                "ops/jobplan/docker-compose.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(JOBPLAN_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {
                    "ARKHE_JOBPLAN_POSTGRES_PASSWORD": "ci-jobplan-pg-secret",
                    "ARKHE_JOBPLAN_KC_ADMIN_PASSWORD": "ci-jobplan-kc-secret",
                    "ARKHE_JOBPLAN_GRAFANA_PASSWORD": "ci-jobplan-grafana-secret",
                },
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in (
                        "postgres",
                        "pgbouncer",
                        "keycloak",
                        "kafka",
                        "postgres-exporter",
                        "grafana",
                        "otel-collector",
                        "prometheus",
                        "ask",
                    )
                },
            ),
            (
                "kernel/arkhe-chain/testnet/docker-compose.yml",
                [
                    docker,
                    "compose",
                    "-f",
                    str(KERNEL_TESTNET_COMPOSE_FILE),
                    "config",
                    "--format",
                    "json",
                ],
                {},
                {
                    svc_name: {
                        "cap_drop": ("ALL",),
                        "read_only": True,
                        "tmpfs": ("/tmp",),
                        "bounded_tmpfs": ("/tmp",),
                    }
                    for svc_name in ("node1", "node2", "node3", "observer")
                },
            ),
        )

        for rel_path, cmd, extra_env, strict_rendered in rendered_compose_checks:
            render_env = os.environ.copy()
            render_env.update(extra_env)
            ok_res = subprocess.run(
                cmd,
                cwd=str(ROOT),
                env=render_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            rendered = json.loads(ok_res.stdout)
            rendered_services = rendered.get("services", {})
            self.assertTrue(rendered_services, f"{rel_path} renderizou sem serviços.")
            for service_name, svc in rendered_services.items():
                with self.subTest(compose=rel_path, rendered_service=service_name):
                    self.assertIn(
                        "no-new-privileges:true",
                        svc.get("security_opt", []),
                        f"Serviço renderizado '{service_name}' em {rel_path} sem no-new-privileges:true.",
                    )
                    for port_entry in svc.get("ports", []):
                        self.assertEqual(
                            str(port_entry.get("host_ip", "")).strip(),
                            "127.0.0.1",
                            f"Porta renderizada de '{service_name}' em {rel_path} sem host_ip=127.0.0.1: "
                            f"{port_entry!r}",
                        )
                    if service_name in strict_rendered:
                        reqs = strict_rendered[service_name]
                        for cap in reqs.get("cap_drop", ()):
                            self.assertIn(cap, svc.get("cap_drop", []))
                        if reqs.get("read_only"):
                            self.assertIs(svc.get("read_only"), True)
                        tmpfs_list = svc.get("tmpfs", [])
                        tmpfs_by_target = dict(_parse_tmpfs_spec(str(item)) for item in tmpfs_list)
                        for mount in reqs.get("tmpfs", ()):
                            self.assertIn(mount, tmpfs_by_target)
                        for mount in reqs.get("bounded_tmpfs", ()):
                            self.assertIn(mount, tmpfs_by_target)
                            opts = tmpfs_by_target[mount]
                            self.assertIn("nosuid", opts)
                            self.assertIn("nodev", opts)
                            self.assertTrue(
                                _has_positive_tmpfs_size(opts),
                                f"Serviço renderizado '{service_name}' em {rel_path} deve declarar "
                                f"`size=<limite>` no `tmpfs` de {mount!r} (encontrado: {tmpfs_list!r}).",
                            )

    def test_kernel_testnet_compose_restricts_workspace_mounts(self) -> None:
        self.assertTrue(
            KERNEL_TESTNET_COMPOSE_FILE.is_file(),
            "Manifesto esperado não encontrado: kernel/arkhe-chain/testnet/docker-compose.yml",
        )
        raw_text = KERNEL_TESTNET_COMPOSE_FILE.read_text(encoding="utf-8")
        self.assertNotIn(
            "../../../../:/workspace",
            raw_text,
            "kernel/arkhe-chain/testnet/docker-compose.yml não pode montar o monorepo inteiro em `/workspace:rw`.",
        )

        parsed = yaml.safe_load(raw_text)
        self.assertIsInstance(parsed, dict)
        services = parsed.get("services", {})
        expected_ro_targets = {
            "/workspace/target",
            "/workspace/kernel/arkhe-chain/testnet/scripts",
        }
        expected_rw_target = "/workspace/kernel/arkhe-chain/testnet/local"

        for service_name in ("node1", "node2", "node3", "observer"):
            with self.subTest(source="yaml", service=service_name):
                svc = services.get(service_name)
                self.assertIsInstance(svc, dict)
                assert isinstance(svc, dict)
                volumes = svc.get("volumes", [])
                self.assertIsInstance(volumes, list)
                ro_targets: set[str] = set()
                rw_targets: set[str] = set()
                for entry in volumes:
                    spec = str(entry).strip()
                    parts = spec.split(":")
                    self.assertGreaterEqual(
                        len(parts),
                        2,
                        f"Volume malformado em {service_name}: {spec!r}",
                    )
                    target = parts[1].strip()
                    mode = parts[2].strip() if len(parts) >= 3 else "rw"
                    self.assertNotEqual(
                        target,
                        "/workspace",
                        f"Serviço '{service_name}' não pode montar `/workspace` inteiro ({spec!r}).",
                    )
                    if mode == "ro":
                        ro_targets.add(target)
                    else:
                        rw_targets.add(target)
                self.assertEqual(
                    ro_targets,
                    expected_ro_targets,
                    f"Serviço '{service_name}' deve montar binário e scripts em modo `:ro`.",
                )
                self.assertEqual(
                    rw_targets,
                    {expected_rw_target},
                    f"Serviço '{service_name}' deve restringir escrita apenas ao volume isolado `{expected_rw_target}`.",
                )

        docker = shutil.which("docker")
        if not docker:
            return
        compose_check = subprocess.run(
            [docker, "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_check.returncode != 0:
            return

        rendered_res = subprocess.run(
            [
                docker,
                "compose",
                "-f",
                str(KERNEL_TESTNET_COMPOSE_FILE),
                "config",
                "--format",
                "json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rendered_res.returncode, 0, rendered_res.stderr)
        rendered_services = json.loads(rendered_res.stdout).get("services", {})
        for service_name in ("node1", "node2", "node3", "observer"):
            with self.subTest(source="rendered", service=service_name):
                svc = rendered_services[service_name]
                ro_targets = set()
                rw_targets = set()
                for vol in svc.get("volumes", []):
                    target = str(vol.get("target", "")).strip()
                    self.assertNotEqual(target, "/workspace")
                    if vol.get("read_only") is True:
                        ro_targets.add(target)
                    else:
                        rw_targets.add(target)
                self.assertEqual(ro_targets, expected_ro_targets)
                self.assertEqual(rw_targets, {expected_rw_target})

    def test_gpu_readonly_cache_env_and_bounded_tmpfs(self) -> None:
        required_cache_subdir_vars = (
            "TRITON_CACHE_DIR",
            "CUDA_CACHE_PATH",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
        )

        self.assertTrue(
            GPU_DOCKERFILE.is_file(),
            "Dockerfile GPU esperado não encontrado: ops/gpu/Dockerfile.gpu",
        )
        stages = _split_dockerfile_stages(GPU_DOCKERFILE.read_text(encoding="utf-8"))
        self.assertTrue(stages, "ops/gpu/Dockerfile.gpu sem instrução FROM.")
        dockerfile_env = _parse_dockerfile_env(stages[-1])

        for var_name in required_cache_subdir_vars:
            with self.subTest(source="ops/gpu/Dockerfile.gpu", env=var_name):
                val = dockerfile_env.get(var_name, "")
                self.assertTrue(
                    _is_tmp_cache_subdir(val),
                    f"ops/gpu/Dockerfile.gpu deve redirecionar `{var_name}` para um subdiretório "
                    f"sob `/tmp/...` (nunca `$HOME` sob `read_only: true`); encontrado: {val!r}.",
                )

        dockerfile_tmpdir = dockerfile_env.get("TMPDIR", "")
        self.assertTrue(
            _is_tmp_root_or_subdir(dockerfile_tmpdir),
            f"ops/gpu/Dockerfile.gpu deve definir `TMPDIR` sob `/tmp` (encontrado: {dockerfile_tmpdir!r}).",
        )

        self.assertTrue(
            GPU_COMPOSE_FILE.is_file(),
            "Manifesto GPU esperado não encontrado: ops/gpu/docker-compose.gpu.yml",
        )
        parsed = yaml.safe_load(GPU_COMPOSE_FILE.read_text(encoding="utf-8"))
        self.assertIsInstance(parsed, dict)
        svc = parsed.get("services", {}).get("arkhe-gpu")
        self.assertIsInstance(
            svc, dict, "Serviço 'arkhe-gpu' ausente em ops/gpu/docker-compose.gpu.yml."
        )
        assert isinstance(svc, dict)

        self.assertIs(svc.get("read_only"), True)
        self.assertIn("ALL", svc.get("cap_drop", []))
        self.assertIn("no-new-privileges:true", svc.get("security_opt", []))

        raw_tmpfs = svc.get("tmpfs", [])
        self.assertIsInstance(raw_tmpfs, list)
        tmpfs_by_target = dict(_parse_tmpfs_spec(str(item)) for item in raw_tmpfs)
        self.assertIn(
            "/tmp",
            tmpfs_by_target,
            f"ops/gpu/docker-compose.gpu.yml deve montar `/tmp` via `tmpfs` (encontrado: {raw_tmpfs!r}).",
        )
        tmp_opts = tmpfs_by_target["/tmp"]
        for required_opt in ("rw", "nosuid", "nodev"):
            self.assertIn(
                required_opt,
                tmp_opts,
                f"ops/gpu/docker-compose.gpu.yml deve incluir `{required_opt}` no `tmpfs` de `/tmp` "
                f"(encontrado: {raw_tmpfs!r}).",
            )
        self.assertTrue(
            _has_positive_tmpfs_size(tmp_opts),
            f"ops/gpu/docker-compose.gpu.yml deve definir `size=<limite>` explícito no `tmpfs` de `/tmp` "
            f"(encontrado: {raw_tmpfs!r}).",
        )
        self.assertNotIn(
            "noexec",
            tmp_opts,
            "ops/gpu/docker-compose.gpu.yml deve preservar `exec` no `tmpfs` de `/tmp` "
            "para compilação/execução de kernels nvcc/Triton.",
        )

        compose_env = svc.get("environment", {})
        self.assertIsInstance(compose_env, dict)
        for var_name in required_cache_subdir_vars:
            with self.subTest(source="ops/gpu/docker-compose.gpu.yml", env=var_name):
                val = str(compose_env.get(var_name, ""))
                self.assertTrue(
                    _is_tmp_cache_subdir(val),
                    f"ops/gpu/docker-compose.gpu.yml deve redirecionar `{var_name}` para um "
                    f"subdiretório sob `/tmp/...` (encontrado: {val!r}).",
                )

        compose_tmpdir = str(compose_env.get("TMPDIR", ""))
        self.assertTrue(
            _is_tmp_root_or_subdir(compose_tmpdir),
            f"ops/gpu/docker-compose.gpu.yml deve definir `TMPDIR` sob `/tmp` "
            f"(encontrado: {compose_tmpdir!r}).",
        )

        docker = shutil.which("docker")
        if not docker:
            return
        compose_check = subprocess.run(
            [docker, "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if compose_check.returncode != 0:
            return

        rendered_res = subprocess.run(
            [docker, "compose", "-f", str(GPU_COMPOSE_FILE), "config", "--format", "json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rendered_res.returncode, 0, rendered_res.stderr)
        rendered = json.loads(rendered_res.stdout)
        rendered_svc = rendered.get("services", {}).get("arkhe-gpu", {})
        rendered_env = rendered_svc.get("environment", {})
        for var_name in required_cache_subdir_vars:
            self.assertTrue(
                _is_tmp_cache_subdir(str(rendered_env.get(var_name, ""))),
                f"Serviço renderizado 'arkhe-gpu' sem `{var_name}` sob `/tmp/...`.",
            )
        self.assertTrue(
            _is_tmp_root_or_subdir(str(rendered_env.get("TMPDIR", ""))),
            "Serviço renderizado 'arkhe-gpu' sem `TMPDIR` sob `/tmp`.",
        )
        rendered_tmpfs = dict(
            _parse_tmpfs_spec(str(item)) for item in rendered_svc.get("tmpfs", [])
        )
        self.assertIn("/tmp", rendered_tmpfs)
        self.assertIn("nosuid", rendered_tmpfs["/tmp"])
        self.assertIn("nodev", rendered_tmpfs["/tmp"])
        self.assertTrue(_has_positive_tmpfs_size(rendered_tmpfs["/tmp"]))

    def test_dependabot_multi_ecosystem_gate_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            (tmp_root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
            (tmp_root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [push]\n", encoding="utf-8"
            )
            (tmp_root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            (tmp_root / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
            (tmp_root / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
            (tmp_root / "ops" / "app").mkdir(parents=True, exist_ok=True)
            (tmp_root / "ops" / "app" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            (tmp_root / "svc").mkdir(parents=True, exist_ok=True)
            (tmp_root / "svc" / "go.mod").write_text("module example.com/svc\n", encoding="utf-8")

            missing_violations = _audit_dependabot_multi_ecosystem(tmp_root)
            self.assertEqual(len(missing_violations), 1)
            self.assertIn("dependabot-missing:", missing_violations[0])

            cfg_file = tmp_root / ".github" / "dependabot.yml"
            cfg_file.write_text(
                """\
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "monthly"
  - package-ecosystem: "cargo"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 10
    groups:
      cargo-minor:
        patterns: ["*"]
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      docker-minor:
        patterns: ["*"]
""",
                encoding="utf-8",
            )
            bad_violations = _audit_dependabot_multi_ecosystem(tmp_root)
            joined_bad = "\n".join(bad_violations)
            self.assertIn("dependabot-schedule-not-weekly:", joined_bad)
            self.assertIn("dependabot-invalid-pr-limit:", joined_bad)
            self.assertIn("dependabot-missing-groups:", joined_bad)
            self.assertIn("ecossistema `pip`", joined_bad)
            self.assertIn("ecossistema `npm`", joined_bad)
            self.assertIn("ecossistema `gomod`", joined_bad)
            self.assertIn("dependabot-uncovered-docker-dirs:", joined_bad)
            self.assertIn("/ops/app", joined_bad)

            cfg_file.write_text(
                """\
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      github-actions:
        patterns:
          - "*"
  - package-ecosystem: "cargo"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      cargo-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "pip"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      pip-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      npm-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "docker"
    directories:
      - "/ops/app"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      docker-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "gomod"
    directory: "/svc"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      gomod-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
""",
                encoding="utf-8",
            )
            self.assertEqual(_audit_dependabot_multi_ecosystem(tmp_root), [])

    def test_repo_dependabot_covers_all_ecosystems_with_weekly_groups(self) -> None:
        detected = _discover_repo_ecosystems(ROOT)
        self.assertEqual(
            detected,
            {"github-actions", "cargo", "pip", "npm", "docker", "gomod"},
        )
        violations = _audit_dependabot_multi_ecosystem(ROOT, DEPENDABOT_FILE)
        self.assertEqual(
            violations,
            [],
            msg="Violações fail-closed em .github/dependabot.yml:\n"
            + "\n".join(f"  - {v}" for v in violations),
        )


if __name__ == "__main__":
    unittest.main()
