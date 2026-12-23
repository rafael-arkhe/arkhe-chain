#!/usr/bin/env python3
"""Motor de registro pós-geração fail-closed para scaffolding Arkhe.

Invocado automaticamente pelos hooks pós-geração do Copier (`templates/python-package`)
e do `cargo-generate` (`templates/rust-crate`) — ou diretamente via CLI — para registrar
novos componentes no workspace unificado e no registro arquitetural canônico:

- Crates Rust:
  - `Cargo.toml`: adiciona o caminho em `[workspace].members` (e opcionalmente em
    `[workspace.dependencies]`).
  - `config/architecture.json`: adiciona o caminho em `rust_members` mantendo paridade
    exata de ordem com `[workspace].members`.
  - `architecture-registry.toml`: adiciona entrada em `[domain_crates.<crate>]` ou
    `[reserved_crates.<crate>]`.
- Pacotes Python:
  - `pyproject.toml`: adiciona entrada em `[project].dependencies`,
    `[tool.uv.workspace].members` e `[tool.uv.sources]`.
  - `architecture-registry.toml`: adiciona entrada em `[reserved_python_packages.<pacote>]`.

Usa apenas a biblioteca padrão do Python 3.11+ (`tomllib`, `json`) e valida o TOML/JSON resultante
antes de gravar qualquer alteração (modo fail-closed).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

OWNER_REPO_DEFAULT = "rafael-arkhe/arkhe-chain"
LICENSE_DEFAULT = "Apache-2.0 OR MIT"

RUST_CRATE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
PYTHON_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
GIT_REV_RE = re.compile(r"^[0-9a-f]{40}$")

# Mapa de camada arquitetural -> comentário de seção no [workspace].members de Cargo.toml
RUST_LAYER_HEADERS: dict[str, str] = {
    "kernel": "# Kernel & Core Contracts",
    "barrier": "# Barrier, State & Probes",
    "state": "# Barrier, State & Probes",
    "probes": "# Barrier, State & Probes",
    "evidence": "# Evidence & Provenance",
    "governance": "# Governance & Policy",
    "work": "# Work & Channels",
    "cognition": "# Cognition",
    "orchestration": "# Orchestration & Runtime",
    "storage": "# Storage (SQL)",
    "verification": "# Verification",
    "packaging": "# Packaging Core",
    "integration": "# Integrations & Apps",
    "p2p": "# P2P Crates",
    "cosmwasm": "# CosmWasm Contracts",
}


class RegistrationError(ValueError):
    """Erro fail-closed durante validação ou registro de componente."""


@dataclass(frozen=True)
class RegistrationResult:
    """Resultado estruturado do registro pós-geração."""

    kind: str
    name: str
    canonical_path: str
    repo_root: str
    dry_run: bool
    updated_files: list[str]
    registry_section: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _toml_str(value: str) -> str:
    """Serializa uma string Python como string básica TOML segura."""
    return json.dumps(value, ensure_ascii=False)


def _normalize_python_name(name: str) -> str:
    """Normaliza nome de pacote Python conforme PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def discover_repo_root(start: Path | None = None) -> Path:
    """Descobre a raiz do repositório contendo `architecture-registry.toml` e `Cargo.toml`."""
    current = (start or Path.cwd()).resolve()
    for candidate in (current, *current.parents):
        if (candidate / "architecture-registry.toml").is_file() and (
            candidate / "Cargo.toml"
        ).is_file():
            return candidate
    raise RegistrationError(
        "FAIL_CLOSED: não foi possível localizar a raiz do repositório "
        "(esperado `architecture-registry.toml` e `Cargo.toml` em diretório ancestral)."
    )


def resolve_canonical_path(repo_root: Path, raw_path: str | None) -> str:
    """Normaliza e valida o caminho relativo canônico dentro da raiz do repositório."""
    root_resolved = repo_root.resolve()
    if raw_path is None or not raw_path.strip():
        target = Path.cwd().resolve()
    else:
        candidate = Path(raw_path.strip())
        if candidate.is_absolute():
            target = candidate.resolve()
        else:
            if ".." in candidate.parts:
                raise RegistrationError(
                    f"FAIL_CLOSED: caminho canônico inválido com travessia '..': {raw_path!r}"
                )
            target = (root_resolved / candidate).resolve()
    try:
        rel = target.relative_to(root_resolved)
    except ValueError as exc:
        raise RegistrationError(
            f"FAIL_CLOSED: caminho '{target}' está fora da raiz do repositório '{root_resolved}'."
        ) from exc
    rel_posix = rel.as_posix().strip("/")
    if not rel_posix or rel_posix == ".":
        raise RegistrationError(
            "FAIL_CLOSED: caminho canônico não pode apontar para a raiz do repositório."
        )
    return rel_posix


def resolve_min_rev(repo_root: Path, explicit_rev: str | None) -> str:
    """Obtém e valida o SHA Git de 40 caracteres hexadecimais minúsculos."""
    if explicit_rev is not None and explicit_rev.strip():
        rev = explicit_rev.strip().lower()
    else:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RegistrationError(
                "FAIL_CLOSED: não foi possível resolver `git rev-parse HEAD` para `min_rev`; "
                "informe `--min-rev <sha40>` explicitamente."
            )
        rev = proc.stdout.strip().lower()
    if not GIT_REV_RE.match(rev):
        raise RegistrationError(
            f"FAIL_CLOSED: `min_rev` inválido (esperado SHA Git de 40 hex minúsculos): {rev!r}"
        )
    return rev


def _validate_toml(path: Path, new_content: str) -> dict[str, object]:
    """Valida sintaxe/unicidade TOML com `tomllib.loads` (modo fail-closed)."""
    try:
        return tomllib.loads(new_content)
    except tomllib.TOMLDecodeError as exc:
        raise RegistrationError(
            f"FAIL_CLOSED: a atualização gerou TOML inválido para {path}: {exc}"
        ) from exc


def _write_validated_toml(path: Path, new_content: str, *, dry_run: bool) -> None:
    """Valida sintaxe/unicidade TOML com `tomllib.loads` antes de gravar."""
    _validate_toml(path, new_content)
    if not dry_run:
        path.write_text(new_content, encoding="utf-8")


def _prepare_architecture_json_rust_member(
    repo_root: Path,
    rel_path: str,
    updated_workspace_members: list[str],
) -> tuple[Path, str]:
    """Prepara e valida (fail-closed) a inserção de `rel_path` em `config/architecture.json`."""
    arch_path = repo_root / "config" / "architecture.json"
    if not arch_path.is_file():
        raise RegistrationError(
            f"FAIL_CLOSED: arquivo config/architecture.json ausente em {arch_path}."
        )
    try:
        arch_data = json.loads(arch_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RegistrationError(
            f"FAIL_CLOSED: config/architecture.json contém JSON inválido ({arch_path}): {exc}"
        ) from exc

    if not isinstance(arch_data, dict):
        raise RegistrationError(
            f"FAIL_CLOSED: raiz de config/architecture.json deve ser objeto JSON ({arch_path})."
        )
    rust_members = arch_data.get("rust_members")
    if not isinstance(rust_members, list) or not all(
        isinstance(item, str) for item in rust_members
    ):
        raise RegistrationError(
            "FAIL_CLOSED: campo `rust_members` em config/architecture.json deve ser lista de strings."
        )
    if rel_path in rust_members:
        raise RegistrationError(
            f"FAIL_CLOSED: caminho '{rel_path}' já está registrado em `rust_members` "
            "de config/architecture.json."
        )

    insert_idx = updated_workspace_members.index(rel_path)
    if insert_idx > 0 and updated_workspace_members[insert_idx - 1] in rust_members:
        target_idx = rust_members.index(updated_workspace_members[insert_idx - 1]) + 1
    else:
        target_idx = min(insert_idx, len(rust_members))
    rust_members.insert(target_idx, rel_path)

    serialized = json.dumps(arch_data, indent=2, ensure_ascii=False) + "\n"
    try:
        parsed_back = json.loads(serialized)
    except json.JSONDecodeError as exc:
        raise RegistrationError(
            f"FAIL_CLOSED: a atualização gerou JSON inválido para {arch_path}: {exc}"
        ) from exc
    if not isinstance(parsed_back, dict) or rel_path not in parsed_back.get("rust_members", []):
        raise RegistrationError(
            f"FAIL_CLOSED: falha ao validar `rust_members` atualizado em {arch_path}."
        )
    return arch_path, serialized


def _insert_into_toml_array(
    text: str,
    *,
    section_header: str,
    array_key: str,
    entry_literal: str,
    layer_comment_prefix: str | None = None,
) -> str:
    """Insere `entry_literal` em um array multilinha dentro de `section_header`."""
    lines = text.splitlines(keepends=True)
    in_section = False
    array_start: int | None = None
    array_end: int | None = None
    indent = "  "

    header_re = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    key_re = re.compile(rf"^\s*{re.escape(array_key)}\s*=\s*\[")

    for idx, line in enumerate(lines):
        m_header = header_re.match(line)
        if m_header:
            in_section = m_header.group(1).strip() == section_header
            continue
        if not in_section:
            continue
        if array_start is None:
            if key_re.match(line):
                array_start = idx
                # Array fechado na mesma linha?
                after_bracket = line.split("[", 1)[1]
                if "]" in after_bracket:
                    array_end = idx
                    break
        else:
            stripped = line.lstrip()
            if stripped.startswith('"') or stripped.startswith("'"):
                indent = line[: len(line) - len(stripped)]
            if stripped.startswith("]"):
                array_end = idx
                break

    if array_start is None or array_end is None:
        raise RegistrationError(
            f"FAIL_CLOSED: array `{array_key}` não encontrado na seção `[{section_header}]`."
        )

    if array_start == array_end:
        # Array de linha única: expande para multilinha preservando itens existentes
        raw_line = lines[array_start]
        prefix, rest = raw_line.split("[", 1)
        inside, suffix = rest.rsplit("]", 1)
        existing_items = [item.strip() for item in inside.split(",") if item.strip()]
        existing_items.append(entry_literal)
        newline = "\n" if raw_line.endswith("\n") else ""
        rebuilt = (
            f"{prefix}[\n"
            + "".join(f"{indent}{item},\n" for item in existing_items)
            + f"]{suffix.rstrip()}{newline}"
        )
        lines[array_start] = rebuilt
        return "".join(lines)

    insert_at = array_end
    if layer_comment_prefix:
        header_idx: int | None = None
        for idx in range(array_start + 1, array_end):
            if lines[idx].strip().startswith(layer_comment_prefix):
                header_idx = idx
                break
        if header_idx is not None:
            # Insere ao final do bloco de camada (antes da próxima linha em branco,
            # próximo comentário de seção ou fechamento `]`).
            pos = header_idx + 1
            while pos < array_end:
                stripped = lines[pos].strip()
                if not stripped or stripped.startswith("#"):
                    break
                pos += 1
            insert_at = pos

    # Garante vírgula na entrada anterior caso não termine com vírgula
    prev = insert_at - 1
    while prev > array_start and (not lines[prev].strip() or lines[prev].strip().startswith("#")):
        prev -= 1
    if prev > array_start:
        prev_stripped = lines[prev].rstrip("\r\n")
        if not prev_stripped.rstrip().endswith(","):
            line_ending = lines[prev][len(prev_stripped) :]
            lines[prev] = f"{prev_stripped},{line_ending}"

    lines.insert(insert_at, f"{indent}{entry_literal},\n")
    return "".join(lines)


def _insert_into_toml_table(
    text: str,
    *,
    section_header: str,
    assignment_line: str,
) -> str:
    """Insere uma linha `chave = valor` ao final de uma tabela TOML existente."""
    lines = text.splitlines(keepends=True)
    header_re = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    section_start: int | None = None
    section_end = len(lines)

    for idx, line in enumerate(lines):
        m_header = header_re.match(line)
        if m_header:
            name = m_header.group(1).strip()
            if section_start is None and name == section_header:
                section_start = idx
            elif section_start is not None:
                section_end = idx
                break

    if section_start is None:
        raise RegistrationError(
            f"FAIL_CLOSED: seção `[{section_header}]` não encontrada no manifesto TOML."
        )

    # Recua linhas em branco no final da seção para manter espaçamento limpo
    insert_at = section_end
    while insert_at > section_start + 1 and not lines[insert_at - 1].strip():
        insert_at -= 1

    lines.insert(insert_at, f"{assignment_line}\n")
    return "".join(lines)


def register_rust_crate(
    *,
    repo_root: Path,
    crate_name: str,
    canonical_path: str,
    description: str,
    layer: str = "integration",
    registry_section: str = "domain_crates",
    owner_repo: str = OWNER_REPO_DEFAULT,
    license_expr: str = LICENSE_DEFAULT,
    min_rev: str | None = None,
    register_workspace: bool = True,
    add_workspace_dep: bool = False,
    register_registry: bool = True,
    dry_run: bool = False,
) -> RegistrationResult:
    """Registra um novo crate Rust em `Cargo.toml`, `config/architecture.json` e `architecture-registry.toml`."""
    if not RUST_CRATE_RE.match(crate_name):
        raise RegistrationError(
            f"FAIL_CLOSED: nome de crate Rust inválido: {crate_name!r} "
            "(esperado padrão [a-z][a-z0-9_-]*)."
        )
    if registry_section not in ("domain_crates", "reserved_crates"):
        raise RegistrationError(
            f"FAIL_CLOSED: seção de registro inválida para Rust: {registry_section!r} "
            "(esperado 'domain_crates' ou 'reserved_crates')."
        )
    if not description.strip():
        raise RegistrationError("FAIL_CLOSED: descrição do componente não pode ser vazia.")

    rel_path = resolve_canonical_path(repo_root, canonical_path)
    crate_manifest = repo_root / rel_path / "Cargo.toml"
    if not dry_run and not crate_manifest.is_file():
        raise RegistrationError(
            f"FAIL_CLOSED: manifesto Cargo.toml ausente no crate gerado: {crate_manifest}"
        )

    pending_writes: list[tuple[Path, str]] = []
    updated_files: list[str] = []

    if register_workspace:
        root_cargo = repo_root / "Cargo.toml"
        cargo_text = root_cargo.read_text(encoding="utf-8")
        cargo_data = tomllib.loads(cargo_text)
        members = cargo_data.get("workspace", {}).get("members", [])
        if rel_path in members:
            raise RegistrationError(
                f"FAIL_CLOSED: caminho '{rel_path}' já está registrado em [workspace].members "
                "de Cargo.toml."
            )
        layer_prefix = RUST_LAYER_HEADERS.get(layer.strip().lower())
        updated_cargo = _insert_into_toml_array(
            cargo_text,
            section_header="workspace",
            array_key="members",
            entry_literal=_toml_str(rel_path),
            layer_comment_prefix=layer_prefix,
        )
        if add_workspace_dep:
            ws_deps = cargo_data.get("workspace", {}).get("dependencies", {})
            if crate_name in ws_deps:
                raise RegistrationError(
                    f"FAIL_CLOSED: crate '{crate_name}' já existe em [workspace.dependencies] "
                    "de Cargo.toml."
                )
            updated_cargo = _insert_into_toml_table(
                updated_cargo,
                section_header="workspace.dependencies",
                assignment_line=f"{crate_name} = {{ path = {_toml_str(rel_path)} }}",
            )
        validated_cargo = _validate_toml(root_cargo, updated_cargo)
        updated_members = validated_cargo.get("workspace", {}).get("members", [])
        if not isinstance(updated_members, list) or rel_path not in updated_members:
            raise RegistrationError(
                f"FAIL_CLOSED: falha ao validar [workspace].members atualizado em {root_cargo}."
            )
        arch_path, updated_arch = _prepare_architecture_json_rust_member(
            repo_root,
            rel_path,
            [str(m) for m in updated_members],
        )
        pending_writes.append((root_cargo, updated_cargo))
        pending_writes.append((arch_path, updated_arch))
        updated_files.extend(["Cargo.toml", "config/architecture.json"])

    applied_section: str | None = None
    if register_registry:
        rev = resolve_min_rev(repo_root, min_rev)
        registry_path = repo_root / "architecture-registry.toml"
        registry_text = registry_path.read_text(encoding="utf-8")
        registry_data = tomllib.loads(registry_text)

        for section in ("reserved_crates", "transversal_crates", "domain_crates"):
            if crate_name in registry_data.get(section, {}):
                raise RegistrationError(
                    f"FAIL_CLOSED: crate '{crate_name}' já está registrado em "
                    f"[{section}] de architecture-registry.toml."
                )

        block_lines = [
            f"[{registry_section}.{crate_name}]",
            f"owner_repo = {_toml_str(owner_repo)}",
            f"canonical_path = {_toml_str(rel_path)}",
            f"min_rev = {_toml_str(rev)}",
            f"license = {_toml_str(license_expr)}",
        ]
        if registry_section == "reserved_crates":
            block_lines.append(f"layer = {_toml_str(layer)}")
        block_lines.append(f"description = {_toml_str(description.strip())}")
        entry_block = "\n".join(block_lines) + "\n"

        sep = "\n" if registry_text.endswith("\n") else "\n\n"
        updated_registry = f"{registry_text}{sep}{entry_block}"
        _validate_toml(registry_path, updated_registry)
        pending_writes.append((registry_path, updated_registry))
        updated_files.append("architecture-registry.toml")
        applied_section = registry_section

    if not dry_run:
        for target_path, content in pending_writes:
            target_path.write_text(content, encoding="utf-8")

    return RegistrationResult(
        kind="rust",
        name=crate_name,
        canonical_path=rel_path,
        repo_root=str(repo_root.resolve()),
        dry_run=dry_run,
        updated_files=updated_files,
        registry_section=applied_section,
    )


def register_python_package(
    *,
    repo_root: Path,
    package_name: str,
    canonical_path: str,
    description: str,
    owner_repo: str = OWNER_REPO_DEFAULT,
    register_workspace: bool = True,
    register_registry: bool = True,
    dry_run: bool = False,
) -> RegistrationResult:
    """Registra um novo pacote Python em `pyproject.toml` e `architecture-registry.toml`."""
    if not PYTHON_PACKAGE_RE.match(package_name):
        raise RegistrationError(
            f"FAIL_CLOSED: nome de pacote Python inválido: {package_name!r} "
            "(esperado padrão kebab-case [a-z][a-z0-9-]*)."
        )
    if not description.strip():
        raise RegistrationError("FAIL_CLOSED: descrição do pacote não pode ser vazia.")

    rel_path = resolve_canonical_path(repo_root, canonical_path)
    pkg_manifest = repo_root / rel_path / "pyproject.toml"
    if not dry_run and not pkg_manifest.is_file():
        raise RegistrationError(
            f"FAIL_CLOSED: manifesto pyproject.toml ausente no pacote gerado: {pkg_manifest}"
        )

    updated_files: list[str] = []

    if register_workspace:
        root_pyproject = repo_root / "pyproject.toml"
        py_text = root_pyproject.read_text(encoding="utf-8")
        py_data = tomllib.loads(py_text)

        members = py_data.get("tool", {}).get("uv", {}).get("workspace", {}).get("members", [])
        if rel_path in members:
            raise RegistrationError(
                f"FAIL_CLOSED: caminho '{rel_path}' já está registrado em "
                "[tool.uv.workspace].members de pyproject.toml."
            )

        existing_deps = py_data.get("project", {}).get("dependencies", [])
        norm_new = _normalize_python_name(package_name)
        for dep in existing_deps:
            dep_name = re.split(r"[\[<>=!~;\s]", str(dep), maxsplit=1)[0]
            if _normalize_python_name(dep_name) == norm_new:
                raise RegistrationError(
                    f"FAIL_CLOSED: pacote '{package_name}' já está declarado em "
                    "[project].dependencies de pyproject.toml."
                )

        existing_sources = py_data.get("tool", {}).get("uv", {}).get("sources", {})
        if any(_normalize_python_name(k) == norm_new for k in existing_sources):
            raise RegistrationError(
                f"FAIL_CLOSED: pacote '{package_name}' já está declarado em "
                "[tool.uv.sources] de pyproject.toml."
            )

        updated_py = _insert_into_toml_array(
            py_text,
            section_header="project",
            array_key="dependencies",
            entry_literal=_toml_str(package_name),
        )
        updated_py = _insert_into_toml_array(
            updated_py,
            section_header="tool.uv.workspace",
            array_key="members",
            entry_literal=_toml_str(rel_path),
        )
        updated_py = _insert_into_toml_table(
            updated_py,
            section_header="tool.uv.sources",
            assignment_line=f"{package_name} = {{ workspace = true }}",
        )
        _write_validated_toml(root_pyproject, updated_py, dry_run=dry_run)
        updated_files.append("pyproject.toml")

    applied_section: str | None = None
    if register_registry:
        registry_path = repo_root / "architecture-registry.toml"
        registry_text = registry_path.read_text(encoding="utf-8")
        registry_data = tomllib.loads(registry_text)

        reserved_py = registry_data.get("reserved_python_packages", {})
        norm_new = _normalize_python_name(package_name)
        for existing_name in reserved_py:
            if _normalize_python_name(existing_name) == norm_new:
                raise RegistrationError(
                    f"FAIL_CLOSED: pacote Python '{package_name}' já está registrado em "
                    "[reserved_python_packages] de architecture-registry.toml."
                )

        dir_name = Path(rel_path).name
        entry_block = (
            "\n".join(
                [
                    f"[reserved_python_packages.{package_name}]",
                    f"owner_repo = {_toml_str(owner_repo)}",
                    f"canonical_path = {_toml_str(rel_path)}",
                    'kind = "python"',
                    f"directory_names = [{_toml_str(dir_name)}]",
                    f"description = {_toml_str(description.strip())}",
                ]
            )
            + "\n"
        )

        sep = "\n" if registry_text.endswith("\n") else "\n\n"
        updated_registry = f"{registry_text}{sep}{entry_block}"
        _write_validated_toml(registry_path, updated_registry, dry_run=dry_run)
        updated_files.append("architecture-registry.toml")
        applied_section = "reserved_python_packages"

    return RegistrationResult(
        kind="python",
        name=package_name,
        canonical_path=rel_path,
        repo_root=str(repo_root.resolve()),
        dry_run=dry_run,
        updated_files=updated_files,
        registry_section=applied_section,
    )


def _str_to_bool(raw: str) -> bool:
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "sim", "y", "s"):
        return True
    if val in ("0", "false", "no", "nao", "não", "n"):
        return False
    raise argparse.ArgumentTypeError(f"Valor booleano inválido: {raw!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Registra automaticamente novos crates Rust ou pacotes Python em "
            "Cargo.toml / config/architecture.json / pyproject.toml e "
            "architecture-registry.toml (fail-closed)."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    rust_p = sub.add_parser("rust", help="Registra um novo crate Rust.")
    rust_p.add_argument("--name", required=True, help="Nome do crate Rust (kebab-case).")
    rust_p.add_argument(
        "--canonical-path",
        default=None,
        help="Caminho relativo a partir da raiz do repositório (padrão: diretório atual).",
    )
    rust_p.add_argument("--description", required=True, help="Descrição em pt-BR do crate.")
    rust_p.add_argument(
        "--layer",
        default="integration",
        help="Camada arquitetural para posicionar em Cargo.toml (ex.: kernel, cognition, integration).",
    )
    rust_p.add_argument(
        "--registry-section",
        choices=("domain_crates", "reserved_crates"),
        default="domain_crates",
        help="Seção alvo em architecture-registry.toml (padrão: domain_crates).",
    )
    rust_p.add_argument("--owner-repo", default=OWNER_REPO_DEFAULT)
    rust_p.add_argument("--license", dest="license_expr", default=LICENSE_DEFAULT)
    rust_p.add_argument("--min-rev", default=None, help="SHA Git de 40 hex (padrão: HEAD).")
    rust_p.add_argument("--register-workspace", type=_str_to_bool, default=True)
    rust_p.add_argument("--add-workspace-dep", type=_str_to_bool, default=False)
    rust_p.add_argument("--register-registry", type=_str_to_bool, default=True)
    rust_p.add_argument("--repo-root", type=Path, default=None)
    rust_p.add_argument("--dry-run", action="store_true")
    rust_p.add_argument("--json", action="store_true", dest="as_json")

    py_p = sub.add_parser("python", help="Registra um novo pacote Python.")
    py_p.add_argument("--name", required=True, help="Nome do pacote Python (kebab-case).")
    py_p.add_argument(
        "--canonical-path",
        default=None,
        help="Caminho relativo a partir da raiz do repositório (padrão: diretório atual).",
    )
    py_p.add_argument("--description", required=True, help="Descrição em pt-BR do pacote.")
    py_p.add_argument("--owner-repo", default=OWNER_REPO_DEFAULT)
    py_p.add_argument("--register-workspace", type=_str_to_bool, default=True)
    py_p.add_argument("--register-registry", type=_str_to_bool, default=True)
    py_p.add_argument("--repo-root", type=Path, default=None)
    py_p.add_argument("--dry-run", action="store_true")
    py_p.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        repo_root = args.repo_root.resolve() if args.repo_root is not None else discover_repo_root()
        if args.command == "rust":
            result = register_rust_crate(
                repo_root=repo_root,
                crate_name=args.name,
                canonical_path=args.canonical_path or "",
                description=args.description,
                layer=args.layer,
                registry_section=args.registry_section,
                owner_repo=args.owner_repo,
                license_expr=args.license_expr,
                min_rev=args.min_rev,
                register_workspace=args.register_workspace,
                add_workspace_dep=args.add_workspace_dep,
                register_registry=args.register_registry,
                dry_run=args.dry_run,
            )
        else:
            result = register_python_package(
                repo_root=repo_root,
                package_name=args.name,
                canonical_path=args.canonical_path or "",
                description=args.description,
                owner_repo=args.owner_repo,
                register_workspace=args.register_workspace,
                register_registry=args.register_registry,
                dry_run=args.dry_run,
            )
    except RegistrationError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        mode = "SIMULAÇÃO (dry-run)" if result.dry_run else "REGISTRADO"
        files_str = ", ".join(result.updated_files) if result.updated_files else "nenhum"
        print(
            f"[{mode}] Componente {result.kind} '{result.name}' ({result.canonical_path}) "
            f"-> arquivos atualizados: {files_str}."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
