#!/usr/bin/env python3
"""Verificador do registro arquitetural canônico Arkhe.

Falha fechado se qualquer `Cargo.toml` no repositório declarar um crate reservado
fora do par `(owner_repo, canonical_path)` registrado em `architecture-registry.toml`.
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import tomllib

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CANONICAL_ENUM_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+(ArkheInvariant|VerificationOutcome)\b"
)
# Wire-format lowercase serde DTO in p2p/services/governance-sidecar inside arkhe-chain
# (not an external crate; preserved for Python agi_core IPC compatibility).
LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS = {
    ("rafael-arkhe/arkhe-chain", "p2p/services/governance-sidecar"),
}


def detect_repo_name(repo_root: Path) -> str:
    """Detecta o nome `owner/repo` a partir do remoto git ou do diretório raiz."""
    try:
        url = subprocess.check_output(
            ["git", "-C", str(repo_root), "remote", "get-url", "origin"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
        if match:
            return match.group(1)
    except Exception:
        pass
    return f"rafael-arkhe/{repo_root.name}"


def load_registry(registry_path: Path) -> dict:
    """Carrega e valida o arquivo `architecture-registry.toml`."""
    if not registry_path.is_file():
        raise FileNotFoundError(f"Registro arquitetural ausente: {registry_path}")
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    reserved = data.get("reserved_crates")
    if not isinstance(reserved, dict) or not reserved:
        raise ValueError("Seção [reserved_crates] ausente ou vazia em architecture-registry.toml")
    for crate_name, entry in reserved.items():
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate reservado {crate_name!r} sem campo obrigatório {field!r}")
    return data


def is_canonical_git_submodule(repo_root: Path, rel_path: str, expected_repo: str) -> bool:
    """Retorna True se `rel_path` for um submódulo git canônico apontando para `expected_repo`."""
    gitmodules = repo_root / ".gitmodules"
    if not gitmodules.is_file():
        return False
    parser = configparser.ConfigParser()
    try:
        parser.read(gitmodules, encoding="utf-8")
    except Exception:
        return False

    matched = False
    for section in parser.sections():
        if not section.startswith("submodule "):
            continue
        path_val = parser.get(section, "path", fallback="").strip().rstrip("/")
        url_val = parser.get(section, "url", fallback="").strip()
        if path_val != rel_path:
            continue
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url_val)
        if match and match.group(1) == expected_repo:
            matched = True
            break

    if not matched:
        return False

    if (repo_root / ".git").exists():
        try:
            out = subprocess.check_output(
                ["git", "-C", str(repo_root), "ls-files", "--stage", "--", rel_path],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            return False
        lines = [line for line in out.splitlines() if line.strip()]
        if len(lines) != 1 or not lines[0].startswith("160000 "):
            return False

    return True


def scan_cargo_manifests(repo_root: Path, skip_top_dirs: set[str] | None = None) -> list[tuple[str, str]]:
    """Retorna lista de `(crate_name, relative_dir)` para todos os Cargo.toml."""
    found: list[tuple[str, str]] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        raw_text = manifest_path.read_text(encoding="utf-8", errors="replace")
        try:
            manifest = tomllib.loads(raw_text)
        except Exception:
            in_package = False
            for line in raw_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("["):
                    in_package = stripped == "[package]"
                    continue
                if in_package:
                    name_match = re.match(r'^name\s*=\s*"([^"]+)"', stripped)
                    if name_match:
                        found.append((name_match.group(1), rel_dir))
                        break
            continue
        pkg = manifest.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            found.append((pkg["name"], rel_dir))
    return found


def scan_cargo_workspaces(repo_root: Path, skip_top_dirs: set[str] | None = None) -> list[str]:
    """Retorna caminhos relativos ordenados de todos os Cargo.toml que declaram [workspace]."""
    workspaces: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            if re.search(r"^\s*\[workspace\]", manifest_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE):
                workspaces.append(rel_dir)
            continue
        if "workspace" in manifest:
            workspaces.append(rel_dir)
    return sorted(workspaces)


def validate_workspaces(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Bloqueia qualquer manifesto [workspace] ausente de architecture-registry.toml ou dos workflows de CI."""
    errors: list[str] = []
    ws_registry = registry.get("workspaces")
    if not isinstance(ws_registry, dict) or repo_name not in ws_registry:
        return [
            f"Seção [workspaces.\"{repo_name}\"] ausente em architecture-registry.toml"
        ]

    spec = ws_registry[repo_name]
    expected_root = spec.get("root", ".")
    ci_workflows = spec.get("ci_workflows", [])
    exceptions = spec.get("exceptions", [])

    allowed: dict[str, dict] = {expected_root: {"ci_workflows": ci_workflows, "is_root": True}}
    for exc in exceptions:
        exc_path = exc.get("path", "").strip()
        exc_wf = exc.get("ci_workflow", "").strip()
        if not exc_path or not exc_wf:
            errors.append(f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}")
            continue
        allowed[exc_path] = {"ci_workflows": [exc_wf], "is_root": False}

    discovered = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))

    for ws_path in sorted(discovered):
        if ws_path not in allowed:
            errors.append(
                f"Workspace Cargo não registrado encontrado em {ws_path}/Cargo.toml; "
                f"consolide no workspace raiz ou registre exceção coberta em CI em architecture-registry.toml"
            )

    for ws_path, meta in sorted(allowed.items()):
        if ws_path not in discovered:
            errors.append(
                f"Workspace registrado {ws_path}/Cargo.toml ausente ou sem tabela [workspace] em {repo_name}"
            )
            continue
        wfs = meta["ci_workflows"]
        if not wfs:
            errors.append(f"Workspace {ws_path} sem workflow de CI declarado em architecture-registry.toml")
            continue
        for wf_rel in wfs:
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(
                    f"Workflow de CI ausente para workspace {ws_path}: {wf_rel}"
                )
            elif not meta["is_root"]:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if ws_path not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o workspace de exceção {ws_path!r}"
                    )

    return errors


def validate_repository(repo_root: Path, repo_name: str, registry_path: Path) -> list[str]:
    """Executa a validação fail-closed do registro arquitetural."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    reserved: dict[str, dict] = registry["reserved_crates"]
    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")
    os_is_submodule = bool(
        os_repo
        and repo_name != os_repo
        and is_canonical_git_submodule(repo_root, "os", os_repo)
    )
    skip_top_dirs = {"os"} if os_is_submodule else set()
    manifests = scan_cargo_manifests(repo_root, skip_top_dirs=skip_top_dirs)

    seen_canonical: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in reserved:
            continue
        spec = reserved[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        if repo_name != owner_repo:
            errors.append(
                f"Crate reservado {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico: {owner_repo}:{canonical_path}"
            )
        elif rel_dir != canonical_path:
            errors.append(
                f"Crate reservado {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )
        else:
            seen_canonical.add(crate_name)

    for crate_name, spec in reserved.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_canonical:
            errors.append(
                f"Crate canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    domain_crates: dict[str, dict] = registry.get("domain_crates", {})
    for crate_name, rel_dir in manifests:
        if crate_name == "arkhe-solana-billing" and crate_name in domain_crates:
            owner_repo = domain_crates[crate_name]["owner_repo"]
            canonical_path = domain_crates[crate_name]["canonical_path"]
            if repo_name != owner_repo:
                errors.append(
                    f"Crate Solana canônico {crate_name!r} proibido em {repo_name} "
                    f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
                )
        if crate_name in domain_crates and domain_crates[crate_name].get("owner_repo") == os_repo:
            owner_repo = domain_crates[crate_name]["owner_repo"]
            canonical_path = domain_crates[crate_name]["canonical_path"]
            if repo_name != owner_repo:
                errors.append(
                    f"Crate OS canônico (AGPL-3.0-only) {crate_name!r} proibido em {repo_name} "
                    f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
                )

    solana_repo = registry.get("repositories", {}).get("arkhe-solana", {}).get("repo")
    if solana_repo and repo_name != solana_repo and (repo_root / "solana").exists():
        errors.append(
            f"Espelho Solana proibido em {repo_name} (diretório 'solana/' encontrado); "
            f"repositório Solana canônico único: {solana_repo}"
        )

    if os_repo and repo_name != os_repo and not os_is_submodule and (repo_root / "os").exists():
        errors.append(
            f"Espelho OS (AGPL-3.0-only) proibido em {repo_name} (diretório 'os/' encontrado); "
            f"repositório OS canônico único: {os_repo}"
        )

    errors.extend(validate_constitutional_manifest(repo_root, repo_name, registry))
    errors.extend(validate_workspaces(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs))
    errors.extend(
        validate_canonical_invariant_enums(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    return errors


def validate_canonical_invariant_enums(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer crate não canônico declarar `enum ArkheInvariant` ou `enum VerificationOutcome`."""
    errors: list[str] = []
    arkhe_core_spec = registry.get("reserved_crates", {}).get("arkhe-core", {})
    canonical_repo = arkhe_core_spec.get("owner_repo", "rafael-arkhe/arkhe-chain")
    canonical_path = arkhe_core_spec.get("canonical_path", "kernel/arkhe-core")
    skip_top = skip_top_dirs or set()

    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".rs"):
                continue
            file_path = Path(dirpath) / filename
            rel_file = file_path.relative_to(repo_root).as_posix()
            # Resolve enclosing crate directory (nearest parent with Cargo.toml).
            crate_dir = file_path.parent
            while crate_dir != repo_root and not (crate_dir / "Cargo.toml").is_file():
                crate_dir = crate_dir.parent
            rel_crate_dir = crate_dir.relative_to(repo_root).as_posix()

            is_canonical_crate = (
                repo_name == canonical_repo and rel_crate_dir == canonical_path
            )
            if is_canonical_crate:
                continue

            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for lineno, line in enumerate(lines, start=1):
                match = CANONICAL_ENUM_DECL_RE.match(line)
                if not match:
                    continue
                enum_name = match.group(1)
                if (
                    enum_name == "VerificationOutcome"
                    and (repo_name, rel_crate_dir) in LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS
                ):
                    continue
                errors.append(
                    f"Declaração duplicada proibida `enum {enum_name}` em crate não canônico "
                    f"{repo_name}:{rel_file}:{lineno}; fonte canônica única: "
                    f"{canonical_repo}:{canonical_path}"
                )

    return errors


def validate_constitutional_manifest(repo_root: Path, repo_name: str, registry: dict) -> list[str]:
    """Valida a integridade do manifesto constitucional versionado."""
    errors: list[str] = []
    cm = registry.get("constitutional_manifest")
    if not isinstance(cm, dict):
        return ["Seção [constitutional_manifest] ausente em architecture-registry.toml"]

    for field in ("version", "canonical_repo", "canonical_path", "sha256", "min_arkhe_core_rev"):
        val = cm.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Campo obrigatório [constitutional_manifest].{field} ausente ou vazio")

    expected_sha = cm.get("sha256", "")
    if isinstance(expected_sha, str) and not SHA256_RE.match(expected_sha):
        errors.append(f"[constitutional_manifest].sha256 inválido (esperado 64 hex minúsculos): {expected_sha!r}")

    if repo_name == cm.get("canonical_repo"):
        manifest_path = repo_root / cm.get("canonical_path", "")
        if not manifest_path.is_file():
            errors.append(f"Manifesto constitucional canônico ausente: {manifest_path}")
        else:
            raw = manifest_path.read_bytes()
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != expected_sha:
                errors.append(
                    f"Divergência de hash SHA-256 no manifesto constitucional ({cm.get('canonical_path')}): "
                    f"esperado {expected_sha}, obtido {actual_sha}"
                )
            try:
                parsed = json.loads(raw.decode("utf-8"))
                invariants = parsed.get("invariants", [])
                if not isinstance(invariants, list) or len(invariants) != 18:
                    errors.append(
                        f"Manifesto constitucional deve conter exatamente 18 invariantes (obtido: {len(invariants) if isinstance(invariants, list) else 'inválido'})"
                    )
                if parsed.get("manifest_version") != cm.get("version"):
                    errors.append(
                        f"Versão do manifesto constitucional divergente: registro={cm.get('version')!r}, arquivo={parsed.get('manifest_version')!r}"
                    )
            except Exception as exc:
                errors.append(f"Manifesto constitucional JSON inválido: {exc}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que crates reservados existem apenas em seu repositório e caminho canônico."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Identificador owner/repo (ex.: rafael-arkhe/arkhe-chain).",
    )
    parser.add_argument(
        "--registry",
        default=None,
        help="Caminho para architecture-registry.toml (padrão: <repo-root>/architecture-registry.toml).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    repo_name = args.repo or detect_repo_name(repo_root)
    registry_path = Path(args.registry).resolve() if args.registry else repo_root / "architecture-registry.toml"

    try:
        errors = validate_repository(repo_root, repo_name, registry_path)
    except Exception as exc:
        print(f"ERRO ao carregar registro arquitetural: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"FALHA no registro arquitetural canônico ({repo_name}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"OK: registro arquitetural canônico validado para {repo_name} (0 duplicatas reservadas).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
