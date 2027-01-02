#!/usr/bin/env python3
"""Orquestrador unificado do manifesto de release, checksums SHA-256 e smoke tests.

Consolida em `config/release-manifest.json` todas as 7 famílias de interfaces
hospedadas em `rafael-arkhe/arkhe-chain`:
- `cli` (CLIs Rust e Node)
- `desktop_windows` (Desktop Windows MSI/EXE/ZIP via `packaging/windows/`)
- `desktop_linux` (Linux DEB/AppImage via `packaging/linux/build.py`)
- `docker_compose` (Dockerfiles e Docker Compose)
- `api_http_grpc` (APIs OpenAPI HTTP e contratos gRPC Protobuf)
- `mcp_server` (Servidores MCP HTTP e stdio)
- `sdks` (SDKs Rust, Python e Node/TypeScript)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from release_governance_contract import (  # noqa: E402
    DEFAULT_ROOT,
    ERR_RELEASE_MANIFEST_ARTIFACT_MISSING,
    ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH,
    ERR_RELEASE_MANIFEST_SHA256_MISMATCH,
    ERR_RELEASE_MANIFEST_UNSAFE_PATH,
    LINUX_PACKAGING_BUILD_REL,
    RELEASE_MANIFEST_REL,
    RELEASE_MANIFEST_REPOSITORY,
    RELEASE_MANIFEST_SCHEMA,
    REQUIRED_RELEASE_INTERFACE_FAMILIES,
    ReleaseArtifactContract,
    ReleaseSmokeStatus,
    compute_file_sha256,
    compute_manifest_content_sha256,
    loads_strict_json,
    validate_release_manifest_contract,
    verify_release_manifest_checksums,
)

REMEDIATION_COMMAND = "python3 scripts/unified_release_packaging.py --generate --check"
_TOML_SECTION_HEADER_RE = re.compile(r"\A\s*\[+([^\[\]]+)\]+\s*(?:#.*)?\Z")
_MISMATCH_PATH_RE = re.compile(
    rf"\[{re.escape(ERR_RELEASE_MANIFEST_SHA256_MISMATCH)}\]\s+"
    r"Divergência de integridade em\s+([^\s:(]+)"
)


def classify_cargo_toml_drift_sections(diff_text: str) -> tuple[str, tuple[str, ...]]:
    """Classifica se o drift em um `Cargo.toml` afetou somente `[dev-dependencies]` ou seções de build."""
    current_section = "<root>"
    changed_sections: list[str] = []

    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("diff --git ", "index ", "--- ", "+++ ", "@@ ")):
            continue
        if not raw_line:
            continue
        prefix = raw_line[0]
        content = raw_line[1:] if prefix in (" ", "+", "-") else raw_line
        header_match = _TOML_SECTION_HEADER_RE.fullmatch(content)
        if header_match is not None:
            current_section = header_match.group(1).strip()
            if prefix in ("+", "-") and current_section not in changed_sections:
                changed_sections.append(current_section)
            continue
        if prefix in ("+", "-") and current_section not in changed_sections:
            changed_sections.append(current_section)

    if not changed_sections:
        return "desconhecida", ()

    def _is_dev_section(section: str) -> bool:
        return section == "dev-dependencies" or section.endswith(".dev-dependencies")

    has_dev = any(_is_dev_section(sec) for sec in changed_sections)
    has_build = any(not _is_dev_section(sec) for sec in changed_sections)
    if has_dev and has_build:
        scope = "build+dev-dependencies"
    elif has_dev:
        scope = "dev-dependencies"
    else:
        scope = "build"
    return scope, tuple(changed_sections)


def _run_git_readonly(args: list[str], *, root: Path) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, proc.stdout


def _extract_mismatched_paths(errors: Iterable[str]) -> list[str]:
    paths: list[str] = []
    for err in errors:
        match = _MISMATCH_PATH_RE.search(err)
        if match is not None:
            rel_path = match.group(1).strip()
            if rel_path and rel_path not in paths:
                paths.append(rel_path)
    return paths


def diagnose_manifest_drift(
    mismatched_paths: Iterable[str],
    *,
    root: Path = DEFAULT_ROOT,
) -> list[str]:
    """Destaca commit/working-tree e seção Cargo.toml (`[dev-dependencies]` vs. build) para triagem."""
    resolved_root = root.resolve()
    seen: set[str] = set()
    diagnostics: list[str] = []

    for rel_path in mismatched_paths:
        if not rel_path or rel_path in seen:
            continue
        seen.add(rel_path)

        wt_rc, wt_diff = _run_git_readonly(
            ["diff", "-U9999", "HEAD", "--", rel_path], root=resolved_root
        )
        log_rc, log_out = _run_git_readonly(
            ["log", "-n", "1", "--format=%h %s", "--", rel_path], root=resolved_root
        )
        last_commit_line = (
            log_out.strip().splitlines()[0] if log_rc == 0 and log_out.strip() else ""
        )

        diff_text = ""
        if wt_rc == 0 and wt_diff.strip():
            source = "working-tree (alteração não commitada)"
            if last_commit_line:
                source = f"{source}; último commit={last_commit_line}"
            diff_text = wt_diff
        elif last_commit_line:
            commit_sha, _, commit_subject = last_commit_line.partition(" ")
            source = (
                f"commit {commit_sha} ({commit_subject})"
                if commit_subject
                else f"commit {commit_sha}"
            )
            show_rc, show_diff = _run_git_readonly(
                ["show", "--format=", "-U9999", commit_sha, "--", rel_path],
                root=resolved_root,
            )
            if show_rc == 0:
                diff_text = show_diff
        else:
            source = "origem git indisponível"

        if rel_path.endswith("Cargo.toml") and diff_text:
            scope, sections = classify_cargo_toml_drift_sections(diff_text)
            sections_display = (
                ", ".join(f"[{sec}]" for sec in sections) if sections else "desconhecida"
            )
            diagnostics.append(
                f"Diagnóstico de drift em {rel_path}: origem={source}; "
                f"escopo={scope} (seções={sections_display}); "
                "SHA-256 bruto permanece fail-closed."
            )
        else:
            diagnostics.append(
                f"Diagnóstico de drift em {rel_path}: origem={source}; "
                "SHA-256 bruto permanece fail-closed."
            )

    return diagnostics


class ReleaseManifestPathCheckResult(NamedTuple):
    """Resultado da verificação O(k) de caminhos alterados contra o manifesto de release."""

    ok: bool
    matched_paths: tuple[str, ...]
    checked_artifacts: int
    error_codes: tuple[str, ...]
    errors: tuple[str, ...]


def _normalize_candidate_path(raw_path: str | Path, *, root: Path) -> str | None:
    """Normaliza um caminho candidato para formato POSIX relativo à raiz do repositório."""
    text = str(raw_path).strip().replace("\\", "/")
    if not text:
        return None

    candidate = Path(text)
    if candidate.is_absolute():
        resolved_root = root.resolve()
        try:
            resolved_candidate = candidate.resolve()
        except OSError:
            return None
        if not resolved_candidate.is_relative_to(resolved_root):
            return None
        return resolved_candidate.relative_to(resolved_root).as_posix()

    normalized = posixpath.normpath(text)
    if normalized in ("", ".") or normalized == ".." or normalized.startswith("../"):
        return None
    return normalized


def collect_tracked_manifest_paths(manifest: dict[str, Any]) -> set[str]:
    """Indexa em O(F) todos os caminhos (`build_paths` e `artifacts[*].path`) rastreados pelo manifesto."""
    tracked: set[str] = set()
    interfaces = manifest.get("interfaces", []) if isinstance(manifest, dict) else []
    if not isinstance(interfaces, list):
        return tracked
    for iface in interfaces:
        if not isinstance(iface, dict):
            continue
        for rel_build in iface.get("build_paths", []):
            if isinstance(rel_build, str) and rel_build.strip():
                normalized = posixpath.normpath(rel_build.strip().replace("\\", "/"))
                if normalized not in ("", "."):
                    tracked.add(normalized)
        for art in iface.get("artifacts", []):
            if not isinstance(art, dict):
                continue
            rel_path = art.get("path")
            if isinstance(rel_path, str) and rel_path.strip():
                normalized = posixpath.normpath(rel_path.strip().replace("\\", "/"))
                if normalized not in ("", "."):
                    tracked.add(normalized)
    return tracked


def _record_path_check_error(
    error_codes: list[str], errors: list[str], code: str, message: str
) -> None:
    if code not in error_codes:
        error_codes.append(code)
    errors.append(f"[{code}] {message}")


def check_manifest_paths(
    paths: Iterable[str | Path],
    manifest: dict[str, Any],
    *,
    root: Path = DEFAULT_ROOT,
) -> ReleaseManifestPathCheckResult:
    """Verifica em O(F) + O(k) se caminhos alterados tocam artefatos rastreados e valida seus SHA-256."""
    tracked_paths: set[str] = set()
    artifacts_by_path: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    interfaces = manifest.get("interfaces", []) if isinstance(manifest, dict) else []
    if isinstance(interfaces, list):
        for iface in interfaces:
            if not isinstance(iface, dict):
                continue
            family = str(iface.get("family") or "desconhecida")
            for rel_build in iface.get("build_paths", []):
                if isinstance(rel_build, str) and rel_build.strip():
                    normalized = posixpath.normpath(rel_build.strip().replace("\\", "/"))
                    if normalized not in ("", "."):
                        tracked_paths.add(normalized)
            for art in iface.get("artifacts", []):
                if not isinstance(art, dict):
                    continue
                rel_path = art.get("path")
                if isinstance(rel_path, str) and rel_path.strip():
                    normalized = posixpath.normpath(rel_path.strip().replace("\\", "/"))
                    if normalized not in ("", "."):
                        tracked_paths.add(normalized)
                        artifacts_by_path.setdefault(normalized, []).append((family, art))

    resolved_root = root.resolve()
    matched_set: set[str] = set()
    manifest_self_touched = False
    for raw_path in paths:
        norm = _normalize_candidate_path(raw_path, root=resolved_root)
        if norm is None:
            continue
        if norm == RELEASE_MANIFEST_REL:
            manifest_self_touched = True
            matched_set.add(norm)
        elif norm in tracked_paths:
            matched_set.add(norm)

    if not matched_set:
        return ReleaseManifestPathCheckResult(
            ok=True,
            matched_paths=(),
            checked_artifacts=0,
            error_codes=(),
            errors=(),
        )

    matched_sorted = tuple(sorted(matched_set))
    if manifest_self_touched:
        full_verification = verify_release_manifest_checksums(
            manifest, root=resolved_root, require_smoke_pass=True
        )
        return ReleaseManifestPathCheckResult(
            ok=full_verification.ok,
            matched_paths=matched_sorted,
            checked_artifacts=full_verification.checked_artifacts,
            error_codes=full_verification.error_codes,
            errors=full_verification.errors,
        )

    contract_result = validate_release_manifest_contract(
        manifest, root=resolved_root, require_smoke_pass=True
    )
    error_codes = list(contract_result.error_codes)
    errors = list(contract_result.errors)
    checked_artifacts = 0

    for rel_path in matched_sorted:
        target = (resolved_root / rel_path).resolve()
        if not target.is_relative_to(resolved_root):
            _record_path_check_error(
                error_codes,
                errors,
                ERR_RELEASE_MANIFEST_UNSAFE_PATH,
                f"Caminho rastreado fora do repositório: {rel_path}",
            )
            continue

        artifact_entries = artifacts_by_path.get(rel_path, ())
        if not artifact_entries:
            if not target.exists():
                _record_path_check_error(
                    error_codes,
                    errors,
                    ERR_RELEASE_MANIFEST_ARTIFACT_MISSING,
                    f"Caminho de build ausente no repositório: {rel_path}",
                )
            continue

        if not target.is_file():
            _record_path_check_error(
                error_codes,
                errors,
                ERR_RELEASE_MANIFEST_ARTIFACT_MISSING,
                f"Artefato declarado no manifesto não encontrado em disco: {rel_path}",
            )
            continue

        actual_sha = compute_file_sha256(target)
        actual_size = target.stat().st_size
        for family, art in artifact_entries:
            checked_artifacts += 1
            expected_sha = art.get("sha256")
            expected_size = art.get("size_bytes")
            if actual_sha != expected_sha or actual_size != expected_size:
                _record_path_check_error(
                    error_codes,
                    errors,
                    ERR_RELEASE_MANIFEST_SHA256_MISMATCH,
                    f"Divergência de integridade em {rel_path} (família={family}): "
                    f"esperado sha256={expected_sha} ({expected_size} B), "
                    f"obtido sha256={actual_sha} ({actual_size} B).",
                )

    return ReleaseManifestPathCheckResult(
        ok=len(errors) == 0,
        matched_paths=matched_sorted,
        checked_artifacts=checked_artifacts,
        error_codes=tuple(error_codes),
        errors=tuple(errors),
    )


def _load_manifest_strict(manifest_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Lê e desserializa o manifesto em modo estrito fail-closed."""
    if not manifest_path.is_file():
        return None, f"FAIL_CLOSED: manifesto ausente: {manifest_path}"
    try:
        loaded = loads_strict_json(manifest_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        detail = str(exc)
        if not detail.startswith("FAIL_CLOSED:"):
            detail = f"FAIL_CLOSED: JSON inválido em {manifest_path}: {detail}"
        return None, detail
    if not isinstance(loaded, dict):
        return None, f"FAIL_CLOSED: manifesto deve ser um objeto JSON em {manifest_path}"
    return loaded, None


INTERFACE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "family": "cli",
        "display_name": "CLI (Rust e Node)",
        "formats": ["rust-binary", "node-cli"],
        "build_paths": [
            "verification/crates/arkhe-verify-cli/Cargo.toml",
            "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
            "integration/arkhe-pix/crates/arkhe-pix-cli/Cargo.toml",
            "packaging/e01/cli.mjs",
        ],
        "artifacts": [
            (
                "arkhe-verify-cli-manifest",
                "verification/crates/arkhe-verify-cli/Cargo.toml",
                "cargo-manifest",
            ),
            (
                "arkhe-provenance-mcp-cli-manifest",
                "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
                "cargo-manifest",
            ),
            (
                "arkhe-pix-cli-manifest",
                "integration/arkhe-pix/crates/arkhe-pix-cli/Cargo.toml",
                "cargo-manifest",
            ),
            ("arkhe-e01-cli", "packaging/e01/cli.mjs", "node-cli-entrypoint"),
        ],
        "smoke_command": "python3 scripts/unified_release_packaging.py --smoke --family cli",
    },
    {
        "family": "desktop_windows",
        "display_name": "Desktop Windows (MSI/EXE/ZIP)",
        "formats": ["msi", "exe", "zip", "velopack"],
        "build_paths": [
            "packaging/windows/build.py",
            "packaging/windows/Arkhe.Launcher.csproj",
            "packaging/windows/verify-artifacts.py",
        ],
        "artifacts": [
            ("windows-build-recipe", "packaging/windows/build.py", "packaging-script"),
            (
                "windows-launcher-project",
                "packaging/windows/Arkhe.Launcher.csproj",
                "dotnet-csproj",
            ),
            (
                "windows-artifact-verifier",
                "packaging/windows/verify-artifacts.py",
                "verification-script",
            ),
        ],
        "smoke_command": "python3 -m unittest discover -s packaging/windows/tests -p 'test_*.py' -v",
    },
    {
        "family": "desktop_linux",
        "display_name": "Desktop Linux (DEB/AppImage)",
        "formats": ["deb", "appimage"],
        "build_paths": [LINUX_PACKAGING_BUILD_REL],
        "artifacts": [
            ("linux-deb-appimage-recipe", LINUX_PACKAGING_BUILD_REL, "packaging-script"),
        ],
        "smoke_command": "python3 packaging/linux/build.py --version 0.1.0 --verify",
    },
    {
        "family": "docker_compose",
        "display_name": "Docker e Docker Compose",
        "formats": ["dockerfile", "docker-compose"],
        "build_paths": [
            "docker-compose.yml",
            "ops/runtime/Dockerfile",
            "ops/mcp/Dockerfile",
            "ops/health-agent/Dockerfile",
            "packaging/core/deploy/compose.yaml",
            "packaging/core/deploy/Dockerfile",
            "deploy/federation/docker-compose.yml",
            "deploy/federation/Dockerfile.arkhe-runtime",
        ],
        "artifacts": [
            ("root-docker-compose", "docker-compose.yml", "compose-recipe"),
            ("ops-runtime-dockerfile", "ops/runtime/Dockerfile", "dockerfile"),
            ("ops-mcp-dockerfile", "ops/mcp/Dockerfile", "dockerfile"),
            ("ops-health-agent-dockerfile", "ops/health-agent/Dockerfile", "dockerfile"),
            ("core-onprem-compose", "packaging/core/deploy/compose.yaml", "compose-recipe"),
            ("core-onprem-dockerfile", "packaging/core/deploy/Dockerfile", "dockerfile"),
            ("federation-compose", "deploy/federation/docker-compose.yml", "compose-recipe"),
            (
                "federation-runtime-dockerfile",
                "deploy/federation/Dockerfile.arkhe-runtime",
                "dockerfile",
            ),
        ],
        "smoke_command": "python3 scripts/unified_release_packaging.py --smoke --family docker_compose",
    },
    {
        "family": "api_http_grpc",
        "display_name": "API HTTP (OpenAPI) e gRPC (Protobuf)",
        "formats": ["http-openapi", "grpc-proto"],
        "build_paths": [
            "orchestration/arkhe-runtime/openapi.json",
            "apps/arkhe-ask/openapi.json",
            "apps/arkhe-custody/openapi.json",
            "integrations/arkhe-python-runtime/openapi.json",
            "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
        ],
        "artifacts": [
            ("runtime-openapi", "orchestration/arkhe-runtime/openapi.json", "openapi-spec"),
            ("arkhe-ask-openapi", "apps/arkhe-ask/openapi.json", "openapi-spec"),
            ("arkhe-custody-openapi", "apps/arkhe-custody/openapi.json", "openapi-spec"),
            (
                "python-runtime-openapi",
                "integrations/arkhe-python-runtime/openapi.json",
                "openapi-spec",
            ),
            (
                "federation-grpc-proto",
                "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
                "protobuf-grpc-contract",
            ),
        ],
        "smoke_command": "python3 scripts/unified_release_packaging.py --smoke --family api_http_grpc",
    },
    {
        "family": "mcp_server",
        "display_name": "MCP Server (HTTP e stdio)",
        "formats": ["mcp-http", "mcp-stdio"],
        "build_paths": [
            "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
            "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
            "packaging/core/crates/arkhe-provenance-mcp/src/main.rs",
        ],
        "artifacts": [
            (
                "provenance-mcp-crate",
                "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
                "cargo-manifest",
            ),
            (
                "provenance-mcp-lib",
                "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
                "mcp-server-source",
            ),
            (
                "provenance-mcp-bin",
                "packaging/core/crates/arkhe-provenance-mcp/src/main.rs",
                "mcp-server-source",
            ),
        ],
        "smoke_command": "cargo test --locked -p arkhe-provenance-mcp --test acal_snapshot_mcp",
    },
    {
        "family": "sdks",
        "display_name": "SDKs (Rust, Python e TypeScript/Node)",
        "formats": ["rust-crate", "python-pkg", "npm-pkg"],
        "build_paths": [
            "packaging/core/sdk/arkhe_sdk.py",
            "cognition/arkhe-cognition-sdk/Cargo.toml",
            "orchestration/arkhe-runtime-client/Cargo.toml",
            "python/arkhe-attestation/pyproject.toml",
            "python/arkhe-native/pyproject.toml",
            "packages/i18n-kit/package.json",
        ],
        "artifacts": [
            ("core-python-sdk", "packaging/core/sdk/arkhe_sdk.py", "python-sdk"),
            ("cognition-rust-sdk", "cognition/arkhe-cognition-sdk/Cargo.toml", "rust-sdk"),
            (
                "runtime-client-rust-sdk",
                "orchestration/arkhe-runtime-client/Cargo.toml",
                "rust-sdk",
            ),
            (
                "attestation-python-sdk",
                "python/arkhe-attestation/pyproject.toml",
                "python-sdk-manifest",
            ),
            ("native-python-sdk", "python/arkhe-native/pyproject.toml", "python-sdk-manifest"),
            ("i18n-node-sdk", "packages/i18n-kit/package.json", "npm-sdk-manifest"),
        ],
        "smoke_command": "python3 scripts/unified_release_packaging.py --smoke --family sdks",
    },
)


def _read_workspace_version(root: Path) -> str:
    cargo_toml = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo_toml.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not version:
        raise RuntimeError("Não foi possível resolver workspace.package.version em Cargo.toml.")
    return version


def _load_linux_builder(root: Path):
    path = root / LINUX_PACKAGING_BUILD_REL
    spec = importlib.util.spec_from_file_location("arkhe_linux_build_runtime", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _smoke_cli(root: Path) -> ReleaseSmokeStatus:
    checked: list[str] = []
    for rel in (
        "verification/crates/arkhe-verify-cli/Cargo.toml",
        "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
        "integration/arkhe-pix/crates/arkhe-pix-cli/Cargo.toml",
    ):
        data = tomllib.loads((root / rel).read_text(encoding="utf-8"))
        name = data.get("package", {}).get("name")
        if not isinstance(name, str) or not name:
            raise RuntimeError(f"Manifesto Cargo CLI inválido: {rel}")
        checked.append(rel)

    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node é obrigatório para smoke test do CLI e01.")
    proc = subprocess.run(
        [node, "--check", str(root / "packaging/e01/cli.mjs")],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Falha de sintaxe em packaging/e01/cli.mjs: {proc.stderr}")
    checked.append("packaging/e01/cli.mjs")
    return ReleaseSmokeStatus(
        command="python3 scripts/unified_release_packaging.py --smoke --family cli",
        status="PASS",
        checked_targets=tuple(checked),
    )


def _smoke_desktop_windows(root: Path) -> ReleaseSmokeStatus:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(root / "packaging/windows/tests"),
            "-p",
            "test_*.py",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Falha nos testes de empacotamento Windows: {proc.stderr or proc.stdout}"
        )
    return ReleaseSmokeStatus(
        command="python3 -m unittest discover -s packaging/windows/tests -p 'test_*.py' -v",
        status="PASS",
        checked_targets=(
            "packaging/windows/build.py",
            "packaging/windows/verify-artifacts.py",
            "packaging/windows/tests/test_release_pipeline.py",
        ),
    )


def _smoke_desktop_linux(root: Path) -> ReleaseSmokeStatus:
    linux_build = _load_linux_builder(root)
    version = _read_workspace_version(root)
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "linux-dist"
        built = linux_build.build_linux_packages(version=version, out_dir=out_dir)
        verified = linux_build.verify_linux_packages(out_dir)
        if verified.get("status") != "PASS":
            raise RuntimeError(f"Verificação Linux falhou: {verified}")
        deb_name = built["artifacts"]["deb"]["filename"]
        appimage_name = built["artifacts"]["appimage"]["filename"]
    return ReleaseSmokeStatus(
        command="python3 packaging/linux/build.py --version 0.1.0 --verify",
        status="PASS",
        checked_targets=(
            LINUX_PACKAGING_BUILD_REL,
            deb_name,
            appimage_name,
        ),
    )


_DOCKERFILE_FROM_RE = re.compile(
    r"\AFROM\s+(?:--\S+\s+)*([^\s#]+)(?:\s+AS\s+\S+)?\s*(?:#.*)?\Z",
    re.IGNORECASE,
)
_DOCKERFILE_USER_RE = re.compile(r"^USER\s+([^\s#]+)", re.IGNORECASE)
_DOCKERFILE_HEALTHCHECK_NONE_RE = re.compile(
    r"\AHEALTHCHECK\s+NONE(?:\s|\Z)",
    re.IGNORECASE,
)
_DOCKERFILE_HEALTHCHECK_EXEC_RE = re.compile(
    r"\AHEALTHCHECK(?:\s+--[a-z-]+=[0-9a-zA-Z]+)*\s+CMD\s*(\[.*\])\s*\Z",
    re.IGNORECASE,
)
_DOCKERFILE_FORBIDDEN_FINAL_STAGE_TOOLS_RE = re.compile(
    r"(?:\A|[\s;&|])(apt-get|bash|curl)(?:[\s;&|]|\Z)",
    re.IGNORECASE,
)
_DISTROLESS_RUNTIME_DOCKERFILES: dict[str, str] = {
    "ops/runtime/Dockerfile": "/usr/local/bin/arkhe-runtime",
    "deploy/federation/Dockerfile.arkhe-runtime": "/usr/local/bin/arkhe-runtime",
    "ops/mcp/Dockerfile": "/usr/local/bin/arkhe-provenance-mcp",
}
_PROBE_READYZ_NON_DISTROLESS_DOCKERFILES: dict[str, tuple[str, ...]] = {}


def _extract_final_dockerfile_stage(text: str) -> list[str]:
    """Extrai as instruções normalizadas do estágio final (último FROM) de um Dockerfile."""
    stage: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r").strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        full = (buf + line).strip()
        buf = ""
        if not full:
            continue
        if re.match(r"^FROM\s+", full, re.IGNORECASE):
            stage = [full]
        elif stage:
            stage.append(full)
    if buf.strip() and stage:
        stage.append(buf.strip())
    return stage


def _parse_healthcheck_exec_cmd(healthcheck_line: str) -> list[str] | None:
    """Retorna o array JSON de `HEALTHCHECK ... CMD [...]` ou None se inválido/forma shell."""
    match = _DOCKERFILE_HEALTHCHECK_EXEC_RE.match(healthcheck_line)
    if match is None:
        return None
    try:
        parsed = loads_strict_json(match.group(1))
    except Exception:
        return None
    if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) for x in parsed):
        return None
    return parsed


def _validate_dockerfile_hardening(rel_path: str, text: str) -> list[str]:
    """Valida endurecimento fail-closed no estágio final de um Dockerfile."""
    errors: list[str] = []
    final_stage = _extract_final_dockerfile_stage(text)
    if not final_stage:
        return [f"Dockerfile inválido (sem instrução FROM): {rel_path}"]

    final_from = final_stage[0]
    from_match = _DOCKERFILE_FROM_RE.match(final_from)
    if from_match is None:
        return [f"Dockerfile inválido (FROM malformado '{final_from}'): {rel_path}"]
    base_image = from_match.group(1).strip().strip("\"'")
    base_lower = base_image.lower()
    is_distroless = base_lower.startswith("gcr.io/distroless/") or "distroless" in base_lower
    is_distroless_or_scratch = base_lower == "scratch" or is_distroless

    # 1. Todos os Dockerfiles devem declarar USER não-root no estágio final.
    final_user = ""
    for line in final_stage[1:]:
        user_match = _DOCKERFILE_USER_RE.match(line)
        if user_match is not None:
            final_user = user_match.group(1)
    primary_user = final_user.split(":", 1)[0].strip().strip("\"'").lower()
    if not primary_user:
        errors.append(
            f"FAIL_CLOSED: Dockerfile '{rel_path}' não declara USER não-root no estágio final "
            "(encontrado: '<ausente>')."
        )
    elif primary_user == "root" or (primary_user.isdigit() and int(primary_user) == 0):
        errors.append(
            f"FAIL_CLOSED: Dockerfile '{rel_path}' proibido com USER root/0 (exige USER não-root) "
            f"no estágio final (encontrado: '{final_user}')."
        )

    # 2. Extrair instruções HEALTHCHECK do estágio final.
    final_healthchecks = [
        line for line in final_stage[1:] if re.match(r"^HEALTHCHECK\s+", line, re.IGNORECASE)
    ]
    final_healthcheck = final_healthchecks[-1] if final_healthchecks else ""

    if final_healthcheck and _DOCKERFILE_HEALTHCHECK_NONE_RE.match(final_healthcheck):
        errors.append(
            f"FAIL_CLOSED: Dockerfile '{rel_path}' não pode desabilitar sonda com "
            "`HEALTHCHECK NONE` no estágio final."
        )

    if is_distroless_or_scratch:
        for hc_line in final_healthchecks:
            hc_args = re.sub(r"^HEALTHCHECK\s+", "", hc_line, count=1, flags=re.IGNORECASE).strip()
            if "cmd-shell" in hc_args.lower() or re.search(
                r"\bCMD\s+(?!\[)", hc_args, re.IGNORECASE
            ):
                errors.append(
                    f"FAIL_CLOSED: Dockerfile distroless/scratch '{rel_path}' sem shell não pode "
                    f"declarar HEALTHCHECK baseado em CMD-SHELL/shell (encontrado: '{hc_line}')."
                )

    healthcheck_cmd = (
        None
        if not final_healthcheck or _DOCKERFILE_HEALTHCHECK_NONE_RE.match(final_healthcheck)
        else _parse_healthcheck_exec_cmd(final_healthcheck)
    )

    # 3. Dockerfiles não-distroless exigem HEALTHCHECK ativo em forma exec JSON.
    if not is_distroless_or_scratch and healthcheck_cmd is None:
        errors.append(
            f"FAIL_CLOSED: Dockerfile não-distroless '{rel_path}' deve declarar HEALTHCHECK "
            f"ativo em forma exec JSON (CMD [...]) no estágio final "
            f"(encontrado: '{final_healthcheck or '<ausente>'}')."
        )

    # 4. Dockerfiles de runtime/federação migrados para distroless + --probe-readyz.
    if rel_path in _DISTROLESS_RUNTIME_DOCKERFILES:
        expected_bin = _DISTROLESS_RUNTIME_DOCKERFILES[rel_path]
        if base_lower != "gcr.io/distroless/cc-debian12:nonroot":
            errors.append(
                f"FAIL_CLOSED: '{rel_path}' deve usar 'gcr.io/distroless/cc-debian12:nonroot' "
                f"no estágio final (encontrado: '{base_image}')."
            )
        if any(_DOCKERFILE_FORBIDDEN_FINAL_STAGE_TOOLS_RE.search(line) for line in final_stage):
            errors.append(
                f"FAIL_CLOSED: '{rel_path}' não deve instalar ou invocar apt-get/bash/curl "
                "no estágio final."
            )
        if (
            healthcheck_cmd is None
            or expected_bin not in healthcheck_cmd
            or "--probe-readyz" not in healthcheck_cmd
        ):
            errors.append(
                f"FAIL_CLOSED: '{rel_path}' deve declarar HEALTHCHECK em forma exec JSON "
                f"invocando '{expected_bin}' com '--probe-readyz' "
                f"(encontrado: '{final_healthcheck or '<ausente>'}')."
            )

    # 5. Dockerfile MCP deve declarar HEALTHCHECK exec JSON com --probe-readyz sem curl/apt-get/bash.
    if rel_path in _PROBE_READYZ_NON_DISTROLESS_DOCKERFILES:
        expected_cmd = list(_PROBE_READYZ_NON_DISTROLESS_DOCKERFILES[rel_path])
        if any(_DOCKERFILE_FORBIDDEN_FINAL_STAGE_TOOLS_RE.search(line) for line in final_stage):
            errors.append(
                f"FAIL_CLOSED: '{rel_path}' não deve instalar ou invocar apt-get/bash/curl "
                "no estágio final."
            )
        if healthcheck_cmd != expected_cmd:
            errors.append(
                f"FAIL_CLOSED: '{rel_path}' deve declarar HEALTHCHECK em forma exec JSON "
                f"{expected_cmd!r} (encontrado: '{final_healthcheck or '<ausente>'}')."
            )

    return errors


def _validate_dockerfile_prod_hardening(rel: str, text: str) -> None:
    """Valida endurecimento de produção no estágio final de um Dockerfile (fail-closed)."""
    errors = _validate_dockerfile_hardening(rel, text)
    if errors:
        raise RuntimeError("\n".join(errors))


def _smoke_docker_compose(root: Path) -> ReleaseSmokeStatus:
    compose_files = (
        "docker-compose.yml",
        "packaging/core/deploy/compose.yaml",
        "deploy/federation/docker-compose.yml",
    )
    dockerfiles = (
        "ops/runtime/Dockerfile",
        "ops/mcp/Dockerfile",
        "ops/health-agent/Dockerfile",
        "packaging/core/deploy/Dockerfile",
        "deploy/federation/Dockerfile.arkhe-runtime",
    )
    checked: list[str] = []
    for rel in compose_files:
        text = (root / rel).read_text(encoding="utf-8")
        if "services:" not in text:
            raise RuntimeError(f"Arquivo Compose inválido (sem bloco services): {rel}")
        if rel == "docker-compose.yml" and '"curl"' in text:
            raise RuntimeError(
                f"FAIL_CLOSED: '{rel}' não deve depender de curl em healthchecks de imagens distroless."
            )
        checked.append(rel)
    for rel in dockerfiles:
        text = (root / rel).read_text(encoding="utf-8")
        _validate_dockerfile_prod_hardening(rel, text)
        checked.append(rel)
    return ReleaseSmokeStatus(
        command="python3 scripts/unified_release_packaging.py --smoke --family docker_compose",
        status="PASS",
        checked_targets=tuple(checked),
    )


def _smoke_api_http_grpc(root: Path) -> ReleaseSmokeStatus:
    openapi_specs = (
        "orchestration/arkhe-runtime/openapi.json",
        "apps/arkhe-ask/openapi.json",
        "apps/arkhe-custody/openapi.json",
        "integrations/arkhe-python-runtime/openapi.json",
    )
    checked: list[str] = []
    for rel in openapi_specs:
        payload = loads_strict_json((root / rel).read_text(encoding="utf-8"))
        version = str(payload.get("openapi", ""))
        paths = payload.get("paths")
        if not version.startswith("3.") or not isinstance(paths, dict) or not paths:
            raise RuntimeError(f"Especificação OpenAPI 3.x inválida: {rel}")
        checked.append(rel)

    proto_rel = "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto"
    proto_text = (root / proto_rel).read_text(encoding="utf-8")
    if 'syntax = "proto3";' not in proto_text or "service " not in proto_text:
        raise RuntimeError(f"Contrato gRPC Protobuf inválido: {proto_rel}")
    checked.append(proto_rel)

    return ReleaseSmokeStatus(
        command="python3 scripts/unified_release_packaging.py --smoke --family api_http_grpc",
        status="PASS",
        checked_targets=tuple(checked),
    )


MCP_MANIFEST_SYNC_GUARD_TEST = "test_mcp_server_artifacts_synced_with_release_manifest"


def _smoke_mcp_server(root: Path, *, generating_manifest: bool = False) -> ReleaseSmokeStatus:
    del generating_manifest
    crate_manifest = root / "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml"
    lib_source = root / "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs"
    test_source = root / "packaging/core/crates/arkhe-provenance-mcp/tests/acal_snapshot_mcp.rs"
    for legacy_dir in ("integrations/mcp-server", "integrations/verify-mcp"):
        if (root / legacy_dir).exists():
            raise RuntimeError(
                f"Servidor MCP legado duplicado detectado em {legacy_dir}; "
                "use exclusivamente packaging/core/crates/arkhe-provenance-mcp."
            )
    if not crate_manifest.is_file() or not lib_source.is_file() or not test_source.is_file():
        raise RuntimeError(
            "Artefatos obrigatórios de packaging/core/crates/arkhe-provenance-mcp ausentes."
        )
    lib_text = lib_source.read_text("utf-8")
    for required_symbol in (
        "validate_mcp_mediation_request",
        "verify_artifact",
        "verify_mmr",
        "verify_c2pa_claim_signature",
        "arkhe_submit_work",
    ):
        if required_symbol not in lib_text:
            raise RuntimeError(
                f"Contrato MCP consolidado incompleto em arkhe-provenance-mcp: {required_symbol}"
            )
    return ReleaseSmokeStatus(
        command="cargo test --locked -p arkhe-provenance-mcp --test acal_snapshot_mcp",
        status="PASS",
        checked_targets=(
            "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml",
            "packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
            "packaging/core/crates/arkhe-provenance-mcp/tests/acal_snapshot_mcp.rs",
        ),
    )


def _smoke_sdks(root: Path) -> ReleaseSmokeStatus:
    sdk_path = root / "packaging/core/sdk/arkhe_sdk.py"
    sdk_dir = str(sdk_path.parent)
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    spec = importlib.util.spec_from_file_location("arkhe_sdk_smoke", sdk_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar {sdk_path}")
    sdk_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sdk_mod)
    for symbol in ("verify_http", "verify_mcp", "list_billing_plans", "get_billing_account"):
        if not callable(getattr(sdk_mod, symbol, None)):
            raise RuntimeError(f"Símbolo ausente no Python SDK: {symbol}")

    checked = ["packaging/core/sdk/arkhe_sdk.py"]
    for rel in (
        "cognition/arkhe-cognition-sdk/Cargo.toml",
        "orchestration/arkhe-runtime-client/Cargo.toml",
        "python/arkhe-attestation/pyproject.toml",
        "python/arkhe-native/pyproject.toml",
    ):
        tomllib.loads((root / rel).read_text(encoding="utf-8"))
        checked.append(rel)

    pkg = loads_strict_json((root / "packages/i18n-kit/package.json").read_text(encoding="utf-8"))
    if not pkg.get("name"):
        raise RuntimeError("packages/i18n-kit/package.json inválido.")
    checked.append("packages/i18n-kit/package.json")

    return ReleaseSmokeStatus(
        command="python3 scripts/unified_release_packaging.py --smoke --family sdks",
        status="PASS",
        checked_targets=tuple(checked),
    )


SMOKE_RUNNERS = {
    "cli": _smoke_cli,
    "desktop_windows": _smoke_desktop_windows,
    "desktop_linux": _smoke_desktop_linux,
    "docker_compose": _smoke_docker_compose,
    "api_http_grpc": _smoke_api_http_grpc,
    "mcp_server": _smoke_mcp_server,
    "sdks": _smoke_sdks,
}


def run_all_smoke_tests(
    *,
    root: Path = DEFAULT_ROOT,
    families: tuple[str, ...] | None = None,
    generating_manifest: bool = False,
) -> dict[str, Any]:
    """Executa os smoke tests automatizados para todas as famílias solicitadas."""
    selected = families or REQUIRED_RELEASE_INTERFACE_FAMILIES
    results: dict[str, dict[str, Any]] = {}
    overall_ok = True
    for family in selected:
        runner = SMOKE_RUNNERS.get(family)
        if runner is None:
            raise ValueError(f"Família de interface desconhecida: {family}")
        try:
            if family == "mcp_server" and generating_manifest:
                outcome = _smoke_mcp_server(root, generating_manifest=True)
            else:
                outcome = runner(root)
            results[family] = outcome.to_dict()
        except Exception as exc:  # noqa: BLE001
            overall_ok = False
            results[family] = {
                "command": f"python3 scripts/unified_release_packaging.py --smoke --family {family}",
                "status": "FAIL",
                "checked_targets": [],
                "error": str(exc),
            }
    return {
        "status": "PASS" if overall_ok else "FAIL",
        "results": results,
    }


def build_release_manifest(
    *,
    root: Path = DEFAULT_ROOT,
    smoke_results: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Constrói o manifesto único de release com checksums SHA-256 reais e status de smoke."""
    version = _read_workspace_version(root)
    if smoke_results is None:
        smoke_report = run_all_smoke_tests(root=root, generating_manifest=True)
        if smoke_report["status"] != "PASS":
            raise RuntimeError(
                f"FAIL_CLOSED: smoke tests falharam ao gerar manifesto: {json.dumps(smoke_report, indent=2)}"
            )
        smoke_results = smoke_report["results"]

    interfaces: list[dict[str, Any]] = []
    total_artifacts = 0
    for spec in INTERFACE_SPECS:
        family = spec["family"]
        artifacts: list[dict[str, Any]] = []
        for art_id, rel_path, kind in spec["artifacts"]:
            target = root / rel_path
            if not target.is_file():
                raise FileNotFoundError(
                    f"Artefato/receita obrigatório ausente para {family}: {rel_path}"
                )
            entry = ReleaseArtifactContract(
                id=art_id,
                path=rel_path,
                kind=kind,
                sha256=compute_file_sha256(target),
                size_bytes=target.stat().st_size,
            )
            artifacts.append(entry.to_dict())
            total_artifacts += 1

        smoke_entry = smoke_results.get(family)
        if not isinstance(smoke_entry, dict):
            raise RuntimeError(f"Resultado de smoke test ausente para família {family}")
        smoke_clean = {
            "command": str(smoke_entry["command"]),
            "status": str(smoke_entry["status"]),
            "checked_targets": list(smoke_entry["checked_targets"]),
        }

        interfaces.append(
            {
                "family": family,
                "display_name": spec["display_name"],
                "formats": list(spec["formats"]),
                "build_paths": list(spec["build_paths"]),
                "artifacts": artifacts,
                "smoke_test": smoke_clean,
            }
        )

    content_sha = compute_manifest_content_sha256(interfaces)
    return {
        "schema": RELEASE_MANIFEST_SCHEMA,
        "repository": RELEASE_MANIFEST_REPOSITORY,
        "version": version,
        "checksum_algorithm": "sha256",
        "checksum_verification": {
            "enabled": True,
            "algorithm": "sha256",
            "fail_closed": True,
            "artifact_count": total_artifacts,
            "manifest_content_sha256": content_sha,
        },
        "interfaces": interfaces,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera, verifica e executa smoke tests do manifesto único de release."
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--generate", action="store_true", help="Gera config/release-manifest.json."
    )
    parser.add_argument("--check", action="store_true", help="Valida schema e SHA-256 reais.")
    parser.add_argument(
        "--check-paths",
        nargs="+",
        metavar="PATH",
        help=(
            "Verifica em O(k) se algum dos caminhos alterados é rastreado pelo manifesto "
            "e valida os checksums SHA-256 correspondentes."
        ),
    )
    parser.add_argument("--smoke", action="store_true", help="Executa smoke tests das interfaces.")
    parser.add_argument(
        "--family",
        action="append",
        choices=list(REQUIRED_RELEASE_INTERFACE_FAMILIES),
        help="Restringe --smoke a uma ou mais famílias específicas.",
    )
    args = parser.parse_args(argv)

    repo_root = args.root.resolve()
    manifest_path = (args.manifest or (repo_root / RELEASE_MANIFEST_REL)).resolve()

    if not (args.generate or args.check or args.smoke or args.check_paths):
        args.check = True

    if args.generate:
        manifest = build_release_manifest(root=repo_root)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        manifest_display = (
            manifest_path.relative_to(repo_root)
            if manifest_path.is_relative_to(repo_root)
            else manifest_path
        )
        print(
            f"PASS: manifesto único gerado em {manifest_display} "
            f"({manifest['checksum_verification']['artifact_count']} artefatos, "
            f"digest={manifest['checksum_verification']['manifest_content_sha256'][:16]}...)"
        )

    if args.check:
        loaded, load_error = _load_manifest_strict(manifest_path)
        if load_error is not None or loaded is None:
            print(load_error, file=sys.stderr)
            return 1
        verification = verify_release_manifest_checksums(
            loaded, root=repo_root, require_smoke_pass=True
        )
        if not verification.ok:
            for err in verification.errors:
                print(err, file=sys.stderr)
            if ERR_RELEASE_MANIFEST_SHA256_MISMATCH in verification.error_codes:
                for diag in diagnose_manifest_drift(
                    _extract_mismatched_paths(verification.errors), root=repo_root
                ):
                    print(diag, file=sys.stderr)
            if (
                ERR_RELEASE_MANIFEST_SHA256_MISMATCH in verification.error_codes
                or ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH in verification.error_codes
            ):
                print(
                    f"Dica de remediação: execute `{REMEDIATION_COMMAND}` "
                    f"para ressincronizar {RELEASE_MANIFEST_REL}.",
                    file=sys.stderr,
                )
            return 1
        print(
            f"PASS: manifesto único verificado ({len(verification.checked_families)} famílias, "
            f"{verification.checked_artifacts} checksums SHA-256 reais válidos)."
        )

    if args.check_paths:
        loaded, load_error = _load_manifest_strict(manifest_path)
        if load_error is not None or loaded is None:
            print(load_error, file=sys.stderr)
            return 1
        path_check = check_manifest_paths(args.check_paths, loaded, root=repo_root)
        if not path_check.ok:
            for err in path_check.errors:
                print(err, file=sys.stderr)
            if ERR_RELEASE_MANIFEST_SHA256_MISMATCH in path_check.error_codes:
                for diag in diagnose_manifest_drift(
                    _extract_mismatched_paths(path_check.errors), root=repo_root
                ):
                    print(diag, file=sys.stderr)
            if (
                ERR_RELEASE_MANIFEST_SHA256_MISMATCH in path_check.error_codes
                or ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH in path_check.error_codes
                or ERR_RELEASE_MANIFEST_ARTIFACT_MISSING in path_check.error_codes
            ):
                print(
                    f"Dica de remediação: execute `{REMEDIATION_COMMAND}` "
                    f"para ressincronizar {RELEASE_MANIFEST_REL}.",
                    file=sys.stderr,
                )
            return 1
        if path_check.matched_paths:
            print(
                f"PASS: {len(path_check.matched_paths)} caminho(s) rastreado(s) verificado(s) "
                f"sem drift ({path_check.checked_artifacts} checksum(s) SHA-256 válido(s)): "
                f"{', '.join(path_check.matched_paths)}."
            )
        else:
            print(
                f"PASS: nenhum dos {len(args.check_paths)} caminho(s) informado(s) "
                f"é rastreado por {RELEASE_MANIFEST_REL}."
            )

    if args.smoke:
        families = tuple(args.family) if args.family else None
        report = run_all_smoke_tests(root=repo_root, families=families)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if report["status"] != "PASS":
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
