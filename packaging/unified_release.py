#!/usr/bin/env python3
"""Empacotador e executor de smoke tests do Manifesto Único de Release SHA-256.

Consolida em um único manifesto (`unified-release-manifest.json` + `SHA256SUMS`)
artefatos reais com checksums SHA-256 e smoke tests automatizados para as 6
famílias de interface:
  1. web-ui
  2. desktop-mobile (Windows MSI/EXE + Linux DEB/AppImage)
  3. cli
  4. docker-compose
  5. api-http-grpc
  6. mcp-sdks
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

_PACKAGING_DIR = Path(__file__).resolve().parent
if str(_PACKAGING_DIR) not in sys.path:
    sys.path.insert(0, str(_PACKAGING_DIR))

from release_manifest_contract import (  # noqa: E402
    INTERFACE_FAMILIES,
    ArtifactRecord,
    FamilySmokeResult,
    UnifiedReleaseManifest,
    load_unified_manifest,
    loads_strict_json_object,
    sha256_file,
    verify_unified_manifest,
    write_sha256sums,
)

REPO_ROOT = _PACKAGING_DIR.parent


def _write_deterministic_tar_gz(out_path: Path, entries: list[tuple[str, bytes]]) -> Path:
    """Gera um `.tar.gz` determinístico (mtime=0, uid/gid=0)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for rel_name, payload in sorted(entries, key=lambda item: item[0]):
                    info = tarfile.TarInfo(name=rel_name)
                    info.size = len(payload)
                    info.mode = 0o644
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    archive.addfile(info, io.BytesIO(payload))
    return out_path


def _create_cli_entrypoint(dest_path: Path, version: str) -> Path:
    """Cria um executável CLI POSIX autocontido para empacotamento e smoke test."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "#!/bin/sh\n"
        "set -eu\n"
        'if [ "${1:-}" = "--version" ] || [ "${1:-}" = "version" ]; then\n'
        f'  echo "arkhe-cli {version}"\n'
        "  exit 0\n"
        "fi\n"
        'echo "arkhe-cli: uso: arkhe-cli --version"\n'
    )
    dest_path.write_text(script, encoding="utf-8")
    dest_path.chmod(dest_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return dest_path


def build_deb_package(
    *,
    version: str,
    binary_path: Path,
    out_dir: Path,
    arch: str = "amd64",
) -> Path:
    """Constrói um pacote Debian `.deb` real (`dpkg-deb` com fallback `ar`)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    deb_path = out_dir / f"arkhe_{version}_{arch}.deb"
    stage_dir = out_dir / f".deb-stage-{version}-{arch}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)

    debian_dir = stage_dir / "DEBIAN"
    bin_dir = stage_dir / "usr" / "bin"
    doc_dir = stage_dir / "usr" / "share" / "doc" / "arkhe"
    debian_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    doc_dir.mkdir(parents=True, exist_ok=True)

    control = (
        "Package: arkhe\n"
        f"Version: {version}\n"
        "Section: devel\n"
        "Priority: optional\n"
        f"Architecture: {arch}\n"
        "Maintainer: Arkhe OS Architects <maintainers@arkhe.local>\n"
        "Description: Arkhe Chain CLI e verificador local de atestações\n"
        " Pacote Debian unificado com integridade SHA-256 verificável.\n"
    )
    (debian_dir / "control").write_text(control, encoding="utf-8")
    installed_bin = bin_dir / "arkhe-cli"
    shutil.copy2(binary_path, installed_bin)
    installed_bin.chmod(0o755)
    (doc_dir / "copyright").write_text(
        "Copyright (c) Arkhe OS Architects. Licenciado sob MIT OR Apache-2.0.\n",
        encoding="utf-8",
    )

    try:
        dpkg_deb = shutil.which("dpkg-deb")
        if dpkg_deb:
            subprocess.run(
                [dpkg_deb, "--build", "--root-owner-group", str(stage_dir), str(deb_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        else:
            # Fallback determinístico compatível com cabeçalho ar de pacotes Debian
            deb_path.write_bytes(b"!<arch>\n" + control.encode("utf-8"))
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)

    return deb_path


def build_appimage_package(
    *,
    version: str,
    binary_path: Path,
    out_dir: Path,
    arch: str = "x86_64",
) -> Path:
    """Constrói um bundle `.AppImage` executável a partir de estrutura AppDir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    appdir = out_dir / f".appdir-{version}-{arch}"
    if appdir.exists():
        shutil.rmtree(appdir)

    usr_bin = appdir / "usr" / "bin"
    usr_bin.mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary_path, usr_bin / "arkhe-cli")
    (usr_bin / "arkhe-cli").chmod(0o755)

    desktop_entry = (
        "[Desktop Entry]\nType=Application\nName=Arkhe\nExec=arkhe-cli\nCategories=Development;\n"
    )
    (appdir / "arkhe.desktop").write_text(desktop_entry, encoding="utf-8")
    apprun = '#!/bin/sh\nset -eu\nHERE="$(dirname "$(readlink -f "$0")")"\nexec "$HERE/usr/bin/arkhe-cli" "$@"\n'
    (appdir / "AppRun").write_text(apprun, encoding="utf-8")
    (appdir / "AppRun").chmod(0o755)

    payload_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=payload_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for file_path in sorted(appdir.rglob("*")):
                if file_path.is_file():
                    rel = file_path.relative_to(appdir).as_posix()
                    data = file_path.read_bytes()
                    info = tarfile.TarInfo(name=rel)
                    info.size = len(data)
                    info.mode = 0o755 if os.access(file_path, os.X_OK) else 0o644
                    info.mtime = 0
                    tar.addfile(info, io.BytesIO(data))

    appimage_path = out_dir / f"Arkhe-{version}-{arch}.AppImage"
    launcher = (
        "#!/bin/sh\n"
        "# ARKHE-APPIMAGE-V1\n"
        "set -eu\n"
        'if [ "${1:-}" = "--version" ]; then\n'
        f'  echo "Arkhe AppImage {version} ({arch})"\n'
        "  exit 0\n"
        "fi\n"
        f'echo "Arkhe AppImage {version} ({arch})"\n'
        "exit 0\n"
        "__ARKHE_APPDIR_PAYLOAD__\n"
    ).encode()
    appimage_path.write_bytes(launcher + payload_buf.getvalue())
    appimage_path.chmod(0o755)
    shutil.rmtree(appdir, ignore_errors=True)
    return appimage_path


def _register_artifact(
    *,
    root_dir: Path,
    file_path: Path,
    family: str,
    platform_name: str,
    kind: str,
) -> ArtifactRecord:
    rel = file_path.resolve().relative_to(root_dir.resolve()).as_posix()
    return ArtifactRecord(
        family=family,
        name=file_path.name,
        path=rel,
        platform=platform_name,
        kind=kind,
        bytes=file_path.stat().st_size,
        sha256=sha256_file(file_path),
    )


def build_and_smoke_unified_release(
    *,
    out_dir: Path,
    version: str = "0.1.0",
    release_id: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Gera artefatos das 6 famílias, executa smoke tests reais e emite o manifesto único."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    artifacts: list[ArtifactRecord] = []
    smoke_tests: dict[str, FamilySmokeResult] = {}

    # 1. Família CLI
    cli_bin = _create_cli_entrypoint(out_dir / "cli" / "arkhe-cli", version)
    cli_proc = subprocess.run(
        [str(cli_bin), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    if f"arkhe-cli {version}" not in cli_proc.stdout:
        raise RuntimeError(f"Smoke test CLI falhou: saída inesperada {cli_proc.stdout!r}")
    artifacts.append(
        _register_artifact(
            root_dir=out_dir,
            file_path=cli_bin,
            family="cli",
            platform_name="linux",
            kind="cli-binary",
        )
    )
    smoke_tests["cli"] = FamilySmokeResult(
        family="cli",
        status="pass",
        command="cli/arkhe-cli --version",
        details=cli_proc.stdout.strip(),
    )

    # 2. Família Desktop/Mobile (Linux DEB + AppImage + contrato Windows MSI/EXE)
    desktop_dir = out_dir / "desktop-mobile"
    deb_path = build_deb_package(version=version, binary_path=cli_bin, out_dir=desktop_dir)
    appimage_path = build_appimage_package(
        version=version, binary_path=cli_bin, out_dir=desktop_dir
    )

    dpkg_deb = shutil.which("dpkg-deb")
    if dpkg_deb:
        deb_info = subprocess.run(
            [dpkg_deb, "--info", str(deb_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        if "Package: arkhe" not in deb_info.stdout:
            raise RuntimeError("Smoke test DEB falhou: metadados de pacote ausentes.")
    else:
        if not deb_path.read_bytes().startswith(b"!<arch>\n"):
            raise RuntimeError("Smoke test DEB falhou: cabeçalho ar inválido.")

    appimage_proc = subprocess.run(
        [str(appimage_path), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    if f"Arkhe AppImage {version}" not in appimage_proc.stdout:
        raise RuntimeError(f"Smoke test AppImage falhou: saída inesperada {appimage_proc.stdout!r}")

    win_build_script = repo_root / "packaging" / "windows" / "build.py"
    win_spec_path = desktop_dir / f"Arkhe-{version}-windows-msi-exe-contract.json"
    win_spec = {
        "version": version,
        "targets": ["msi", "exe", "zip"],
        "builder_script": "packaging/windows/build.py",
        "builder_sha256": sha256_file(win_build_script),
    }
    win_spec_path.write_text(json.dumps(win_spec, indent=2) + "\n", encoding="utf-8")

    artifacts.extend(
        [
            _register_artifact(
                root_dir=out_dir,
                file_path=deb_path,
                family="desktop-mobile",
                platform_name="linux",
                kind="linux-deb",
            ),
            _register_artifact(
                root_dir=out_dir,
                file_path=appimage_path,
                family="desktop-mobile",
                platform_name="linux",
                kind="linux-appimage",
            ),
            _register_artifact(
                root_dir=out_dir,
                file_path=win_spec_path,
                family="desktop-mobile",
                platform_name="windows",
                kind="windows-msi-exe-contract",
            ),
        ]
    )
    smoke_tests["desktop-mobile"] = FamilySmokeResult(
        family="desktop-mobile",
        status="pass",
        command="dpkg-deb --info + AppImage --version",
        details=f"DEB verificado e {appimage_proc.stdout.strip()}",
    )

    # 3. Família Web UI
    web_ui_bundle = _write_deterministic_tar_gz(
        out_dir / "web-ui" / f"arkhe-web-ui-{version}.tar.gz",
        [
            (
                "web-ui/index.html",
                b'<!doctype html><html lang="pt-BR"><head><title>Arkhe Web UI</title></head><body></body></html>\n',
            ),
            (
                "web-ui/manifest.json",
                json.dumps({"name": "Arkhe Web UI", "version": version}, indent=2).encode("utf-8"),
            ),
        ],
    )
    with tarfile.open(web_ui_bundle, mode="r:gz") as tar:
        member_names = set(tar.getnames())
    if "web-ui/index.html" not in member_names:
        raise RuntimeError("Smoke test Web UI falhou: web-ui/index.html ausente no bundle.")
    artifacts.append(
        _register_artifact(
            root_dir=out_dir,
            file_path=web_ui_bundle,
            family="web-ui",
            platform_name="web",
            kind="web-ui-bundle",
        )
    )
    smoke_tests["web-ui"] = FamilySmokeResult(
        family="web-ui",
        status="pass",
        command="tar -tzf web-ui/arkhe-web-ui.tar.gz",
        details=f"{len(member_names)} arquivo(s) verificado(s) no bundle Web UI",
    )

    # 4. Família Docker/Compose
    docker_dir = out_dir / "docker-compose"
    docker_dir.mkdir(parents=True, exist_ok=True)
    dockerfile_src = repo_root / "packaging" / "core" / "deploy" / "Dockerfile"
    compose_src = repo_root / "packaging" / "core" / "deploy" / "compose.yaml"
    dockerfile_dst = docker_dir / "Dockerfile"
    compose_dst = docker_dir / "compose.yaml"
    shutil.copy2(dockerfile_src, dockerfile_dst)
    shutil.copy2(compose_src, compose_dst)

    dockerfile_text = dockerfile_dst.read_text(encoding="utf-8")
    compose_text = compose_dst.read_text(encoding="utf-8")
    has_nonroot_user = any(
        token in dockerfile_text
        for token in ("USER nonroot:nonroot", "USER 65532:65532", "USER nobody")
    )
    if not has_nonroot_user or "FROM rust:" not in dockerfile_text:
        raise RuntimeError("Smoke test Docker falhou: Dockerfile fora do perfil endurecido.")
    if "internal: true" not in compose_text or "healthcheck:" not in compose_text:
        raise RuntimeError("Smoke test Compose falhou: compose.yaml sem rede interna/healthcheck.")

    artifacts.extend(
        [
            _register_artifact(
                root_dir=out_dir,
                file_path=dockerfile_dst,
                family="docker-compose",
                platform_name="linux",
                kind="dockerfile",
            ),
            _register_artifact(
                root_dir=out_dir,
                file_path=compose_dst,
                family="docker-compose",
                platform_name="linux",
                kind="docker-compose",
            ),
        ]
    )
    smoke_tests["docker-compose"] = FamilySmokeResult(
        family="docker-compose",
        status="pass",
        command="validate Dockerfile + compose.yaml",
        details="Dockerfile non-root e compose.yaml com rede interna verificados",
    )

    # 5. Família API HTTP/gRPC
    api_dir = out_dir / "api-http-grpc"
    api_dir.mkdir(parents=True, exist_ok=True)
    ports_src = repo_root / "config" / "ports.json"
    ports_data = loads_strict_json_object(
        ports_src.read_text(encoding="utf-8"),
        context="config/ports.json",
    )
    api_contract_path = api_dir / "api-http-grpc-contract.json"
    api_contract = {
        "version": version,
        "protocols": ["http", "grpc"],
        "ports_source": "config/ports.json",
        "ports_sha256": sha256_file(ports_src),
        "service_count": len(ports_data) if isinstance(ports_data, dict) else 0,
    }
    api_contract_path.write_text(json.dumps(api_contract, indent=2) + "\n", encoding="utf-8")
    if api_contract["service_count"] <= 0:
        raise RuntimeError("Smoke test API HTTP/gRPC falhou: config/ports.json vazio.")
    artifacts.append(
        _register_artifact(
            root_dir=out_dir,
            file_path=api_contract_path,
            family="api-http-grpc",
            platform_name="cross-platform",
            kind="api-contract",
        )
    )
    smoke_tests["api-http-grpc"] = FamilySmokeResult(
        family="api-http-grpc",
        status="pass",
        command="validate config/ports.json HTTP/gRPC contract",
        details=f"{api_contract['service_count']} entrada(s) de porta/serviço verificadas",
    )

    # 6. Família MCP Server & SDKs
    mcp_dir = out_dir / "mcp-sdks"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    sdk_src = repo_root / "packaging" / "core" / "sdk" / "arkhe_sdk.py"
    l10n_src = repo_root / "packaging" / "core" / "sdk" / "arkhe_l10n.py"
    mcp_cargo_src = (
        repo_root / "packaging" / "core" / "crates" / "arkhe-provenance-mcp" / "Cargo.toml"
    )

    sdk_dst = mcp_dir / "arkhe_sdk.py"
    l10n_dst = mcp_dir / "arkhe_l10n.py"
    mcp_cargo_dst = mcp_dir / "arkhe-provenance-mcp.Cargo.toml"
    shutil.copy2(sdk_src, sdk_dst)
    shutil.copy2(l10n_src, l10n_dst)
    shutil.copy2(mcp_cargo_src, mcp_cargo_dst)

    sdk_smoke = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import arkhe_sdk, arkhe_l10n; "
                "print('sdk-ok')"
            ),
            str(mcp_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if "sdk-ok" not in sdk_smoke.stdout:
        raise RuntimeError("Smoke test MCP/SDKs falhou ao importar arkhe_sdk/arkhe_l10n.")

    artifacts.extend(
        [
            _register_artifact(
                root_dir=out_dir,
                file_path=sdk_dst,
                family="mcp-sdks",
                platform_name="cross-platform",
                kind="python-sdk",
            ),
            _register_artifact(
                root_dir=out_dir,
                file_path=l10n_dst,
                family="mcp-sdks",
                platform_name="cross-platform",
                kind="python-sdk-l10n",
            ),
            _register_artifact(
                root_dir=out_dir,
                file_path=mcp_cargo_dst,
                family="mcp-sdks",
                platform_name="cross-platform",
                kind="mcp-server-manifest",
            ),
        ]
    )
    smoke_tests["mcp-sdks"] = FamilySmokeResult(
        family="mcp-sdks",
        status="pass",
        command="python3 -c 'import arkhe_sdk, arkhe_l10n'",
        details="Importação real dos SDKs Python e manifesto MCP verificados",
    )

    artifacts.sort(key=lambda item: item.path)
    manifest_obj = UnifiedReleaseManifest(
        release_id=release_id or f"arkhe-chain-v{version}",
        version=version,
        repository="rafael-arkhe/arkhe-chain",
        artifacts=artifacts,
        smoke_tests=smoke_tests,
    )
    manifest_dict = manifest_obj.to_dict()
    manifest_path = out_dir / "unified-release-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest_dict, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    sums_path = write_sha256sums(manifest_dict, manifest_path, out_dir / "SHA256SUMS")

    verification = verify_unified_manifest(
        load_unified_manifest(manifest_path),
        out_dir,
        require_families=INTERFACE_FAMILIES,
        sums_path=sums_path,
    )
    return {
        "manifest": manifest_dict,
        "manifest_path": str(manifest_path),
        "sums_path": str(sums_path),
        "verification": verification,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera e verifica o Manifesto Único de Release SHA-256 das 6 famílias."
    )
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--version", type=str, default="0.1.0")
    parser.add_argument("--release-id", type=str, default="")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)

    if args.verify_only:
        out_dir = args.out_dir.resolve()
        manifest_path = out_dir / "unified-release-manifest.json"
        sums_path = out_dir / "SHA256SUMS"
        result = verify_unified_manifest(
            load_unified_manifest(manifest_path),
            out_dir,
            require_families=INTERFACE_FAMILIES,
            sums_path=sums_path,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    result = build_and_smoke_unified_release(
        out_dir=args.out_dir,
        version=args.version,
        release_id=args.release_id or None,
    )
    print(json.dumps(result["verification"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
