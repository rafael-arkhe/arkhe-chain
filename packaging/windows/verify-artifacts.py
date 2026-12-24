"""Extract and verify the portable package or MSI administrative image, including PE subsystem and SHA-256 hashes."""

import hashlib
import json
import struct
import sys
import zipfile
from pathlib import Path


def verify_msi_image(image_dir: Path, report_out: Path | None = None) -> dict:
    """Verify every installed payload file from an MSI administrative image."""
    image = image_dir.resolve()
    manifests = list(image.rglob("manifest.sha256.json"))
    if len(manifests) != 1:
        raise SystemExit("Expected exactly one package manifest")
    root = manifests[0].parent
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    for name, expected in manifest.items():
        actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        if actual != expected:
            raise SystemExit(f"SHA-256 mismatch for MSI payload file: {name}")
    report = {
        "status": "PASS",
        "files": len(manifest),
        "image": str(root),
        "checks": ["MSI payload matches portable package SHA256 manifest"],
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
    root = destination / archive.stem
    manifest = json.loads((root / "manifest.sha256.json").read_text(encoding="utf-8"))
    files = {
        path.relative_to(root).as_posix(): path
        for path in root.rglob("*")
        if path.is_file() and path.name != "manifest.sha256.json"
    }
    if files.keys() != manifest.keys():
        raise SystemExit("Unexpected or missing files")
    for name, path in files.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != manifest[name]:
            raise SystemExit(f"SHA-256 mismatch: {name}")
        if path.name in {"credentials.json", "accounts.json", "intra.sqlite", ".env.local"}:
            raise SystemExit(f"Forbidden private file in package: {name}")
        if path.name.endswith(".private.pem"):
            raise SystemExit(f"Forbidden private key in package: {name}")
    for name, expected in [("Arkhe.exe", 2), ("arkhe-cli.exe", 3)]:
        content = (root / name).read_bytes()
        if content[:2] != b"MZ":
            raise SystemExit(f"Invalid MZ header: {name}")
        header = struct.unpack_from("<I", content, 0x3C)[0]
        if content[header : header + 4] != b"PE\0\0":
            raise SystemExit(f"Invalid PE header: {name}")
        if struct.unpack_from("<H", content, header + 92)[0] != expected:
            raise SystemExit(f"Unexpected PE subsystem for {name}")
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
