"""Extract and verify the portable package or MSI administrative image, including PE subsystem and SHA-256 hashes."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path, PurePosixPath

MANIFEST_FILENAME = "manifest.sha256.json"
FORBIDDEN_FILENAMES = frozenset({"credentials.json", "accounts.json", "intra.sqlite", ".env.local"})
FORBIDDEN_SUFFIXES = (".private.pem",)
REQUIRED_PE_SUBSYSTEMS = (("Arkhe.exe", 2), ("arkhe-cli.exe", 3))
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PE_OFFSET_FIELD_END = 0x40
_PE_SUBSYSTEM_OFFSET = 92
_PE_SUBSYSTEM_FIELD_END = 94


def _normalize_manifest_relpath(raw_key: object) -> str:
    """Validate that a manifest key is a normalized relative POSIX path."""
    if not isinstance(raw_key, str) or not raw_key:
        raise SystemExit("Manifest key must be a non-empty relative POSIX path")
    if "\\" in raw_key or raw_key.startswith("/") or ":" in raw_key:
        raise SystemExit(f"Unsafe manifest path: {raw_key}")
    pure = PurePosixPath(raw_key)
    if pure.is_absolute() or pure.as_posix() != raw_key:
        raise SystemExit(f"Non-normalized manifest path: {raw_key}")
    if any(part in ("", ".", "..") for part in pure.parts):
        raise SystemExit(f"Unsafe manifest path segment: {raw_key}")
    if raw_key == MANIFEST_FILENAME:
        raise SystemExit(f"Manifest must not list {MANIFEST_FILENAME}")
    return raw_key


def _load_strict_manifest(manifest_path: Path) -> dict[str, str]:
    """Load and validate manifest.sha256.json fail-closed without duplicate keys or non-finite constants."""
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise SystemExit(f"Missing or unsafe package manifest: {manifest_path}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SystemExit(f"Unable to read package manifest: {exc}") from exc

    def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        parsed: dict[str, object] = {}
        for key, value in pairs:
            if key in parsed:
                raise SystemExit(f"Duplicate key in package manifest: {key}")
            parsed[key] = value
        return parsed

    def _reject_non_finite_constant(constant: str) -> object:
        raise SystemExit(f"Invalid non-finite JSON constant in package manifest: {constant}")

    try:
        raw_manifest = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON in package manifest: {exc}") from exc

    if not isinstance(raw_manifest, dict) or not raw_manifest:
        raise SystemExit("Package manifest must be a non-empty JSON object")

    manifest: dict[str, str] = {}
    for raw_key, raw_digest in raw_manifest.items():
        rel_path = _normalize_manifest_relpath(raw_key)
        if not isinstance(raw_digest, str) or not _SHA256_HEX_RE.fullmatch(raw_digest):
            raise SystemExit(f"Invalid SHA-256 digest in package manifest for {rel_path}")
        manifest[rel_path] = raw_digest
    return manifest


def _verify_pe_subsystem(path: Path, name: str, expected: int) -> None:
    """Validate Windows PE headers and subsystem with explicit bounds checks."""
    content = path.read_bytes()
    if len(content) < _PE_OFFSET_FIELD_END or content[:2] != b"MZ":
        raise SystemExit(f"Invalid MZ header: {name}")
    header = struct.unpack_from("<I", content, 0x3C)[0]
    if header + _PE_SUBSYSTEM_FIELD_END > len(content):
        raise SystemExit(f"Truncated PE header: {name}")
    if content[header : header + 4] != b"PE\0\0":
        raise SystemExit(f"Invalid PE header: {name}")
    if struct.unpack_from("<H", content, header + _PE_SUBSYSTEM_OFFSET)[0] != expected:
        raise SystemExit(f"Unexpected PE subsystem for {name}")


def _verify_extracted_root(root: Path) -> dict[str, Path]:
    """Verify an extracted package or MSI payload root fail-closed."""
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise SystemExit(f"Extracted package root does not exist: {root}")
    manifest = _load_strict_manifest(resolved_root / MANIFEST_FILENAME)

    for name in manifest:
        candidate = (resolved_root / name).resolve()
        if not candidate.is_relative_to(resolved_root):
            raise SystemExit(f"Unsafe manifest path outside package root: {name}")

    files: dict[str, Path] = {}
    for path in resolved_root.rglob("*"):
        if path.is_symlink():
            raise SystemExit(
                f"Symlinks are not allowed in package: {path.relative_to(resolved_root).as_posix()}"
            )
        if not path.is_file():
            continue
        resolved_file = path.resolve()
        if not resolved_file.is_relative_to(resolved_root):
            raise SystemExit(f"Unsafe file path outside package root: {path}")
        rel = path.relative_to(resolved_root).as_posix()
        if rel != MANIFEST_FILENAME:
            files[rel] = path

    if files.keys() != manifest.keys():
        raise SystemExit("Unexpected or missing files")

    for name, path in files.items():
        if path.name in FORBIDDEN_FILENAMES:
            raise SystemExit(f"Forbidden private file in package: {name}")
        if path.name.endswith(FORBIDDEN_SUFFIXES):
            raise SystemExit(f"Forbidden private key in package: {name}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != manifest[name]:
            raise SystemExit(f"SHA-256 mismatch: {name}")

    for name, expected in REQUIRED_PE_SUBSYSTEMS:
        exe_path = files.get(name)
        if exe_path is None:
            raise SystemExit(f"Missing required Windows executable: {name}")
        _verify_pe_subsystem(exe_path, name, expected)

    return files


def verify_msi_image(image_dir: Path, report_out: Path | None = None) -> dict:
    """Verify every installed payload file from an MSI administrative image."""
    image = image_dir.resolve()
    manifests = list(image.rglob(MANIFEST_FILENAME))
    if len(manifests) != 1:
        raise SystemExit("Expected exactly one package manifest")
    root = manifests[0].parent.resolve()
    files = _verify_extracted_root(root)
    report = {
        "status": "PASS",
        "files": len(files),
        "image": str(root),
        "checks": [
            "MSI payload matches portable package SHA256 manifest",
            "No local accounts, credentials or signing keys",
            "Windows PE GUI and CLI subsystems",
        ],
    }
    if report_out is not None:
        report_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def verify_portable_archive(archive_path: Path, destination_path: Path) -> dict:
    """Extract and verify a portable Windows ZIP package."""
    archive = archive_path.resolve()
    destination = destination_path.resolve()
    if destination.exists():
        raise SystemExit("Extraction destination must be new.")
    with zipfile.ZipFile(archive) as bundle:
        for item in bundle.infolist():
            target = (destination / item.filename).resolve()
            if not target.is_relative_to(destination):
                raise SystemExit("Unsafe archive path.")
        bundle.extractall(destination)
    root = (destination / archive.stem).resolve()
    files = _verify_extracted_root(root)
    return {
        "status": "PASS",
        "files": len(files),
        "package": str(root),
        "checks": [
            "SHA256 of every packaged file",
            "No local accounts, credentials or signing keys",
            "Windows PE GUI and CLI subsystems",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "--msi-image":
        if len(args) < 2:
            raise SystemExit("Usage: verify-artifacts.py --msi-image <image_dir> [report.json]")
        report_out = Path(args[2]) if len(args) > 2 else None
        report = verify_msi_image(Path(args[1]), report_out)
    else:
        if len(args) < 2:
            raise SystemExit("Usage: verify-artifacts.py <archive.zip> <destination>")
        report = verify_portable_archive(Path(args[0]), Path(args[1]))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
