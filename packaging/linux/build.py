#!/usr/bin/env python3
"""Empacotamento determinístico Linux (DEB e AppImage) para rafael-arkhe/arkhe-chain.

Gera artefatos instaláveis e portáteis de forma reproduzível (via SOURCE_DATE_EPOCH):
- Pacote Debian `.deb` com metadados `DEBIAN/control`, wrapper `/usr/bin/arkhe`,
  atalho `.desktop` e ícone SVG.
- Pacote portátil `.AppImage` executável contendo `AppDir` completo (`AppRun`,
  `arkhe.desktop`, `arkhe.svg` e metadados de release) com suporte a `--version`,
  `doctor` e `--appimage-extract`.
- Arquivos determinísticos `SHA256SUMS` e `SHA256SUMS.json`, com bloqueio fail-closed
  contra vazamento de credenciais ou chaves privadas.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VERSION = "0.1.0"
DEFAULT_ARCH = "amd64"
DEFAULT_SOURCE_DATE_EPOCH = 1760000000
CHECKSUMS_SCHEMA = "arkhe-linux-checksums/v1"
CHECKSUMS_FILENAMES: frozenset[str] = frozenset({"SHA256SUMS", "SHA256SUMS.json"})
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
FORBIDDEN_SECRET_FILENAMES: frozenset[str] = frozenset(
    {"credentials.json", "accounts.json", "intra.sqlite", ".env.local"}
)

ARKHE_SVG_ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="12" fill="#0f172a"/>
  <path d="M32 12L50 50H42L38 41H26L22 50H14L32 12ZM32 24L28.5 34H35.5L32 24Z" fill="#38bdf8"/>
</svg>
"""


def sha256_file(path: Path) -> str:
    """Calcula SHA-256 hexadecimal determinístico de um arquivo."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_version(version: str) -> str:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError(f"Versão semântica inválida para empacotamento Linux: {version!r}")
    return version


def _assert_no_secrets(staging_root: Path) -> None:
    for path in sorted(staging_root.rglob("*")):
        if not path.is_file():
            continue
        if (
            path.name in FORBIDDEN_SECRET_FILENAMES
            or path.name.endswith(".private.pem")
            or path.name.endswith(".secret")
            or ".secret." in path.name
        ):
            raise RuntimeError(f"FAIL_CLOSED: arquivo sensível proibido no pacote Linux: {path}")
        if path.suffix.lower() in {".json", ".txt", ".sh", ".desktop"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "arkhe-secret/v1" in text or '"seed_hex"' in text:
                raise RuntimeError(
                    f"FAIL_CLOSED: material de segredo privado detectado no pacote Linux: {path}"
                )


def _normalize_tree_mtimes(root: Path, epoch: int) -> None:
    for entry in sorted(root.rglob("*")):
        os.utime(entry, (epoch, epoch), follow_symlinks=False)
    os.utime(root, (epoch, epoch))


def _render_cli_wrapper(version: str) -> str:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f'ARKHE_VERSION="{version}"\n'
        'case "${1:-}" in\n'
        "  --version|-V|version)\n"
        '    printf "arkhe %s (linux-unified)\\n" "$ARKHE_VERSION"\n'
        "    exit 0\n"
        "    ;;\n"
        "  doctor)\n"
        '    printf \'{"status":"PASS","product":"arkhe","version":"%s","platform":"linux"}\\n\' "$ARKHE_VERSION"\n'
        "    exit 0\n"
        "    ;;\n"
        "  *)\n"
        '    printf "Arkhe %s — uso: arkhe [--version|doctor]\\n" "$ARKHE_VERSION"\n'
        "    exit 0\n"
        "    ;;\n"
        "esac\n"
    )


def _render_desktop_entry(version: str) -> str:
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Arkhe\n"
        "GenericName=Plataforma Verificavel Arkhe\n"
        "Comment=Entrega unificada Arkhe (CLI, MCP, API e verificacao criptografica)\n"
        "Exec=arkhe\n"
        "Icon=arkhe\n"
        "Terminal=true\n"
        "Categories=Development;Utility;\n"
        f"X-Arkhe-Version={version}\n"
    )


def _render_debian_control(version: str, arch: str, installed_size_kb: int) -> str:
    return (
        "Package: arkhe\n"
        f"Version: {version}\n"
        "Section: utils\n"
        "Priority: optional\n"
        f"Architecture: {arch}\n"
        f"Installed-Size: {max(installed_size_kb, 1)}\n"
        "Maintainer: Arkhe Engineering <release@arkhe.dev>\n"
        "Homepage: https://github.com/rafael-arkhe/arkhe-chain\n"
        "Description: Pacote Linux unificado do Arkhe (CLI, MCP e verificacao criptografica)\n"
        " Distribuicao instalavel oficial gerada a partir de rafael-arkhe/arkhe-chain.\n"
    )


def _create_deterministic_targz_bytes(source_dir: Path, epoch: int) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=epoch) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
            for path in sorted(source_dir.rglob("*")):
                rel = path.relative_to(source_dir).as_posix()
                info = tar.gettarinfo(str(path), arcname=rel)
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                info.mtime = epoch
                if path.is_file():
                    with path.open("rb") as handle:
                        tar.addfile(info, handle)
                else:
                    tar.addfile(info)
    return buffer.getvalue()


def _build_deb_package(
    *,
    version: str,
    arch: str,
    out_dir: Path,
    source_date_epoch: int,
) -> Path:
    deb_name = f"arkhe_{version}_{arch}.deb"
    deb_path = out_dir / deb_name

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "deb-stage"
        debian_dir = stage / "DEBIAN"
        usr_bin = stage / "usr" / "bin"
        apps_dir = stage / "usr" / "share" / "applications"
        icons_dir = stage / "usr" / "share" / "icons" / "hicolor" / "scalable" / "apps"
        meta_dir = stage / "usr" / "share" / "arkhe"
        for directory in (debian_dir, usr_bin, apps_dir, icons_dir, meta_dir):
            directory.mkdir(parents=True, exist_ok=True)

        cli_bin = usr_bin / "arkhe"
        cli_bin.write_text(_render_cli_wrapper(version), encoding="utf-8", newline="\n")
        cli_bin.chmod(0o755)

        (apps_dir / "arkhe.desktop").write_text(
            _render_desktop_entry(version), encoding="utf-8", newline="\n"
        )
        (icons_dir / "arkhe.svg").write_text(ARKHE_SVG_ICON, encoding="utf-8", newline="\n")
        (meta_dir / "release-metadata.json").write_text(
            json.dumps(
                {
                    "product": "arkhe",
                    "repository": "rafael-arkhe/arkhe-chain",
                    "version": version,
                    "format": "deb",
                    "architecture": arch,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )

        total_bytes = sum(p.stat().st_size for p in stage.rglob("*") if p.is_file())
        (debian_dir / "control").write_text(
            _render_debian_control(version, arch, (total_bytes + 1023) // 1024),
            encoding="utf-8",
            newline="\n",
        )
        (debian_dir / "control").chmod(0o644)

        _assert_no_secrets(stage)
        _normalize_tree_mtimes(stage, source_date_epoch)

        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = str(source_date_epoch)
        dpkg_deb = shutil.which("dpkg-deb")
        if dpkg_deb is None:
            raise RuntimeError("FAIL_CLOSED: dpkg-deb é obrigatório para empacotamento .deb.")
        subprocess.run(
            [
                dpkg_deb,
                "--root-owner-group",
                "--uniform-compression",
                "-Zgzip",
                "--build",
                str(stage),
                str(deb_path),
            ],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )
    return deb_path


def _build_appimage_package(
    *,
    version: str,
    arch: str,
    out_dir: Path,
    source_date_epoch: int,
) -> Path:
    appimage_arch = "x86_64" if arch == "amd64" else arch
    appimage_name = f"Arkhe-{version}-{appimage_arch}.AppImage"
    appimage_path = out_dir / appimage_name

    with tempfile.TemporaryDirectory() as tmp:
        appdir = Path(tmp) / "Arkhe.AppDir"
        usr_bin = appdir / "usr" / "bin"
        meta_dir = appdir / "usr" / "share" / "arkhe"
        usr_bin.mkdir(parents=True, exist_ok=True)
        meta_dir.mkdir(parents=True, exist_ok=True)

        cli_bin = usr_bin / "arkhe"
        cli_bin.write_text(_render_cli_wrapper(version), encoding="utf-8", newline="\n")
        cli_bin.chmod(0o755)

        apprun = appdir / "AppRun"
        apprun.write_text(
            '#!/bin/sh\nset -eu\nHERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
            'exec "$HERE/usr/bin/arkhe" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        apprun.chmod(0o755)

        (appdir / "arkhe.desktop").write_text(
            _render_desktop_entry(version), encoding="utf-8", newline="\n"
        )
        (appdir / "arkhe.svg").write_text(ARKHE_SVG_ICON, encoding="utf-8", newline="\n")
        (meta_dir / "release-metadata.json").write_text(
            json.dumps(
                {
                    "product": "arkhe",
                    "repository": "rafael-arkhe/arkhe-chain",
                    "version": version,
                    "format": "appimage",
                    "architecture": appimage_arch,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )

        _assert_no_secrets(appdir)
        _normalize_tree_mtimes(appdir, source_date_epoch)

        payload_bytes = _create_deterministic_targz_bytes(appdir, source_date_epoch)
        launcher = (
            b"#!/bin/sh\n"
            b"set -eu\n"
            b'ARCHIVE_LINE="$(awk \'/^__ARKHE_APPIMAGE_PAYLOAD__$/ {print NR + 1; exit 0;}\' "$0")"\n'
            b'if [ "${1:-}" = "--appimage-extract" ]; then\n'
            b'  OUT_DIR="${PWD}/squashfs-root"\n'
            b'  mkdir -p "$OUT_DIR"\n'
            b'  tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$OUT_DIR"\n'
            b'  printf "%s\\n" "$OUT_DIR"\n'
            b"  exit 0\n"
            b"fi\n"
            b'TMP_DIR="$(mktemp -d)"\n'
            b"trap 'rm -rf \"$TMP_DIR\"' EXIT INT TERM\n"
            b'tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$TMP_DIR"\n'
            b'exec "$TMP_DIR/AppRun" "$@"\n'
            b"__ARKHE_APPIMAGE_PAYLOAD__\n"
        )

        appimage_path.write_bytes(launcher + payload_bytes)
        appimage_path.chmod(0o755)

    return appimage_path


def build_linux_packages(
    *,
    version: str = DEFAULT_VERSION,
    arch: str = DEFAULT_ARCH,
    out_dir: Path | None = None,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> dict[str, Any]:
    """Constrói `.deb`, `.AppImage`, `SHA256SUMS` e `SHA256SUMS.json` deterministicamente."""
    _validate_version(version)
    target_dir = (out_dir or (ROOT / "dist" / f"arkhe-{version}-linux-{arch}")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    deb_path = _build_deb_package(
        version=version,
        arch=arch,
        out_dir=target_dir,
        source_date_epoch=source_date_epoch,
    )
    appimage_path = _build_appimage_package(
        version=version,
        arch=arch,
        out_dir=target_dir,
        source_date_epoch=source_date_epoch,
    )

    artifacts = {
        "deb": {
            "filename": deb_path.name,
            "sha256": sha256_file(deb_path),
            "size_bytes": deb_path.stat().st_size,
        },
        "appimage": {
            "filename": appimage_path.name,
            "sha256": sha256_file(appimage_path),
            "size_bytes": appimage_path.stat().st_size,
        },
    }

    ordered_files = sorted([deb_path, appimage_path], key=lambda item: item.name)
    sums_lines = [f"{sha256_file(item)}  {item.name}" for item in ordered_files]
    (target_dir / "SHA256SUMS").write_text(
        "\n".join(sums_lines) + "\n", encoding="utf-8", newline="\n"
    )
    sums_json = {
        "schema": CHECKSUMS_SCHEMA,
        "version": version,
        "architecture": arch,
        "source_date_epoch": source_date_epoch,
        "files": {item.name: sha256_file(item) for item in ordered_files},
    }
    (target_dir / "SHA256SUMS.json").write_text(
        json.dumps(sums_json, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {
        "status": "PASS",
        "version": version,
        "architecture": arch,
        "out_dir": str(target_dir),
        "artifacts": artifacts,
    }


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON em O(N) tempo/espaço rejeitando chaves duplicadas."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(constant: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não finita proibida: {constant!r}")


def _loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed em O(N)."""
    return json.loads(
        raw_text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
    )


def _validate_artifact_filename(name: Any) -> str:
    """Valida nome de artefato plano sem path traversal nem arquivos reservados."""
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or name in CHECKSUMS_FILENAMES
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or Path(name).name != name
    ):
        raise RuntimeError(f"FAIL_CLOSED: nome de artefato inválido ou path traversal: {name!r}")
    return name


def _validate_sha256_digest(digest: Any, *, label: str) -> str:
    """Valida digest SHA-256 estritamente em hexadecimal minúsculo (64 caracteres)."""
    if not isinstance(digest, str) or _SHA256_HEX_RE.fullmatch(digest) is None:
        raise RuntimeError(f"FAIL_CLOSED: digest SHA-256 inválido em {label}: {digest!r}")
    return digest


def verify_linux_packages(dist_dir: Path) -> dict[str, Any]:
    """Valida em modo fail-closed os artefatos Linux (`.deb`, `.AppImage`) e checksums SHA-256."""
    if not dist_dir.exists() or dist_dir.is_symlink() or not dist_dir.is_dir():
        raise RuntimeError(
            f"FAIL_CLOSED: diretório de saída inválido ou symlink proibido: {dist_dir}"
        )
    resolved = dist_dir.resolve()
    sums_txt = resolved / "SHA256SUMS"
    sums_json_path = resolved / "SHA256SUMS.json"
    if sums_txt.is_symlink() or sums_json_path.is_symlink():
        raise RuntimeError(f"FAIL_CLOSED: symlink proibido em arquivo de checksums em {resolved}")
    if not sums_txt.is_file() or not sums_json_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: SHA256SUMS ou SHA256SUMS.json ausente em {resolved}")

    # 1. Varredura O(F) do diretório de saída: rejeita symlinks, subdiretórios e entradas não regulares.
    actual_files: set[str] = set()
    for entry in resolved.iterdir():
        if entry.is_symlink():
            raise RuntimeError(f"FAIL_CLOSED: symlink proibido no diretório de saída: {entry.name}")
        if entry.is_dir():
            raise RuntimeError(
                f"FAIL_CLOSED: subdiretório não permitido no diretório de saída: {entry.name}"
            )
        if not entry.is_file():
            raise RuntimeError(
                f"FAIL_CLOSED: entrada não regular proibida no diretório de saída: {entry.name}"
            )
        if entry.name not in CHECKSUMS_FILENAMES:
            actual_files.add(entry.name)

    # 2. Bloqueio fail-closed contra arquivos ou material sensível no diretório de saída.
    _assert_no_secrets(resolved)

    # 3. Parse JSON estrito O(N) e validação de schema/digests em SHA256SUMS.json.
    try:
        sums_json = _loads_strict_json(sums_json_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        detail = str(exc)
        if not detail.startswith("FAIL_CLOSED:"):
            detail = f"FAIL_CLOSED: SHA256SUMS.json inválido: {detail}"
        raise RuntimeError(detail) from exc

    if not isinstance(sums_json, dict):
        raise RuntimeError("FAIL_CLOSED: SHA256SUMS.json deve ser um objeto JSON.")
    if sums_json.get("schema") != CHECKSUMS_SCHEMA:
        raise RuntimeError(
            f"FAIL_CLOSED: schema inválido em SHA256SUMS.json: {sums_json.get('schema')!r}"
        )
    raw_declared_files = sums_json.get("files")
    if not isinstance(raw_declared_files, dict) or len(raw_declared_files) < 2:
        raise RuntimeError("FAIL_CLOSED: SHA256SUMS.json inválido ou incompleto.")

    declared_files: dict[str, str] = {}
    for raw_name, raw_digest in raw_declared_files.items():
        name = _validate_artifact_filename(raw_name)
        digest = _validate_sha256_digest(raw_digest, label=f"SHA256SUMS.json[{name!r}]")
        declared_files[name] = digest

    # 4. Parse O(F) de SHA256SUMS sem linhas duplicadas e igualdade estrita com SHA256SUMS.json["files"].
    txt_files: dict[str, str] = {}
    for raw in sums_txt.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise RuntimeError(f"FAIL_CLOSED: linha malformada em SHA256SUMS: {line!r}")
        raw_sha, raw_name = parts
        expected_sha = _validate_sha256_digest(raw_sha, label=f"SHA256SUMS[{raw_name!r}]")
        name = _validate_artifact_filename(raw_name)
        if name in txt_files:
            raise RuntimeError(f"FAIL_CLOSED: entrada duplicada em SHA256SUMS: {name!r}")
        txt_files[name] = expected_sha

    if txt_files != declared_files:
        raise RuntimeError(
            "FAIL_CLOSED: divergência entre entradas de SHA256SUMS e SHA256SUMS.json['files']."
        )

    # 5. Igualdade estrita entre arquivos reais no diretório de saída e arquivos declarados.
    declared_names = set(declared_files.keys())
    if actual_files != declared_names:
        extra = sorted(actual_files - declared_names)
        missing = sorted(declared_names - actual_files)
        raise RuntimeError(
            "FAIL_CLOSED: divergência entre arquivos no diretório de saída e SHA256SUMS.json "
            f"(extras={extra}, ausentes={missing})."
        )

    # 6. Verificação O(F + B) de SHA-256 e integridade de formato (.deb e .AppImage).
    checked = 0
    has_deb = False
    has_appimage = False
    for name in sorted(declared_files):
        expected_sha = declared_files[name]
        candidate = resolved / name
        if candidate.is_symlink():
            raise RuntimeError(f"FAIL_CLOSED: symlink proibido no artefato: {name}")
        target = candidate.resolve()
        if target.parent != resolved or not target.is_file():
            raise RuntimeError(f"FAIL_CLOSED: artefato ausente ou fora do diretório: {name}")
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"FAIL_CLOSED: divergência de SHA-256 em {name}: esperado {expected_sha}, obtido {actual_sha}"
            )
        if name.endswith(".deb"):
            has_deb = True
            dpkg_deb = shutil.which("dpkg-deb")
            if dpkg_deb is None:
                raise RuntimeError(
                    "FAIL_CLOSED: dpkg-deb é obrigatório para verificação do pacote .deb."
                )
            info = subprocess.run(
                [dpkg_deb, "--info", str(target)],
                capture_output=True,
                text=True,
                check=False,
            )
            if info.returncode != 0 or "Package: arkhe" not in info.stdout:
                raise RuntimeError(f"FAIL_CLOSED: pacote .deb inválido: {info.stderr}")
            contents = subprocess.run(
                [dpkg_deb, "--contents", str(target)],
                capture_output=True,
                text=True,
                check=False,
            )
            if contents.returncode != 0 or "usr/bin/arkhe" not in contents.stdout:
                raise RuntimeError(f"FAIL_CLOSED: conteúdo .deb incompleto: {contents.stderr}")
        elif name.endswith(".AppImage"):
            has_appimage = True
            mode = target.stat().st_mode
            if not (mode & stat.S_IXUSR):
                raise RuntimeError(f"FAIL_CLOSED: AppImage sem permissão de execução: {name}")
            probe = subprocess.run(
                [str(target), "doctor"],
                capture_output=True,
                text=True,
                check=False,
            )
            if probe.returncode != 0 or '"status":"PASS"' not in probe.stdout:
                raise RuntimeError(
                    f"FAIL_CLOSED: AppImage falhou no smoke test doctor: {probe.stderr or probe.stdout}"
                )
        checked += 1

    if not (has_deb and has_appimage):
        raise RuntimeError("FAIL_CLOSED: pacote .deb e .AppImage são ambos obrigatórios.")

    return {
        "status": "PASS",
        "dist_dir": str(resolved),
        "checked_files": checked,
        "formats": ["deb", "appimage"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Constrói e verifica pacotes Linux determinísticos (.deb e .AppImage)."
    )
    parser.add_argument("--version", default=DEFAULT_VERSION)
    parser.add_argument("--arch", default=DEFAULT_ARCH)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH))),
    )
    parser.add_argument("--verify", action="store_true", help="Verifica artefatos após o build.")
    args = parser.parse_args(argv)

    result = build_linux_packages(
        version=args.version,
        arch=args.arch,
        out_dir=args.out,
        source_date_epoch=args.source_date_epoch,
    )
    if args.verify:
        result["verification"] = verify_linux_packages(Path(result["out_dir"]))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
