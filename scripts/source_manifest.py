"""Refresh/check source identities after a layout change; never hashes local credentials."""

import argparse
import hashlib
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PRUNE = {"target", "node_modules", "__pycache__", "dist", "pkg", ".git", ".angular", ".venv"}

CLASSICAL_ED25519_LABEL = "CLASSICAL_ED25519"
PQC_FIPS_204_ML_DSA_LABEL = "PQC_FIPS_204_ML_DSA"
PQC_FIPS_205_SLH_DSA_LABEL = "PQC_FIPS_205_SLH_DSA"
VALID_SIGNATURE_LABELS = (
    CLASSICAL_ED25519_LABEL,
    PQC_FIPS_204_ML_DSA_LABEL,
    PQC_FIPS_205_SLH_DSA_LABEL,
)
DEFAULT_SIGNATURE_LABEL = CLASSICAL_ED25519_LABEL
DEFAULT_SIGNATURE_ALGORITHM = "ed25519"


def files(root):
    for folder, dirs, names in os.walk(root):
        dirs[:] = [
            d
            for d in dirs
            if d not in PRUNE
            and (Path(folder) / d) != ROOT / "ops/local"
            and (Path(folder) / d) != Path(root) / "ops/local"
        ]
        for name in names:
            path = Path(folder) / name
            if path == root / "MANIFEST.sha256":
                continue
            if name.startswith(".env") and name not in [".env.example", ".env.template"]:
                continue
            if any(
                name.endswith(s)
                for s in [".sqlite", ".sqlite-wal", ".sqlite-shm", ".pyc", ".tsbuildinfo"]
            ):
                continue
            yield path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest_signature_metadata(
    manifest_path: Path,
    *,
    signature_label: str = DEFAULT_SIGNATURE_LABEL,
    algorithm: str = DEFAULT_SIGNATURE_ALGORITHM,
) -> dict[str, Any]:
    """Constrói metadados JSON compatíveis com `ManifestSignatureMetadata` (`SS-I18`)."""
    raise NotImplementedError("build_manifest_signature_metadata ainda não implementado")


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Diretório raiz opcional para gerar/verificar um único MANIFEST.sha256.",
    )
    parser.add_argument(
        "--emit-metadata",
        nargs="?",
        const="-",
        default=None,
        metavar="PATH",
        help=(
            "Emite metadados JSON compatíveis com ManifestSignatureMetadata "
            "(stdout quando sem caminho ou '-', ou grava no arquivo indicado)."
        ),
    )
    parser.add_argument(
        "--signature-label",
        default=DEFAULT_SIGNATURE_LABEL,
        help="Rótulo criptográfico explícito SS-I18 (padrão: CLASSICAL_ED25519).",
    )
    parser.add_argument(
        "--algorithm",
        default=DEFAULT_SIGNATURE_ALGORITHM,
        help="Algoritmo de assinatura associado ao manifesto (padrão: ed25519).",
    )
    args = parser.parse_args(argv)
    roots = (
        [args.root.resolve()]
        if args.root is not None
        else [
            ROOT / "storage/sql",
            ROOT / "verification",
            ROOT,
        ]
    )
    # Refresh component identities first, then the root identity over their manifests.
    for root in roots:
        manifest = root / "MANIFEST.sha256"
        if args.write:
            paths = sorted(files(root))
            manifest.write_text(
                "".join(digest(p) + "  " + p.relative_to(root).as_posix() + "\n" for p in paths),
                encoding="utf-8",
            )
        count = 0
        for line in manifest.read_text(encoding="utf-8").splitlines():
            expected, name = line.split("  ", 1)
            path = (root / name).resolve()
            if not path.is_relative_to(root.resolve()):
                raise SystemExit("FAIL manifest path leaves component")
            if path.is_relative_to(ROOT / "ops/local") or path.is_relative_to(
                root.resolve() / "ops/local"
            ):
                raise SystemExit("FAIL local credentials in source manifest")
            if not path.is_file() or digest(path) != expected:
                raise SystemExit("FAIL source identity: " + name)
            count += 1
        label = (
            str(root.relative_to(ROOT) if root != ROOT else ".") if args.root is None else str(root)
        )
        print("PASS source manifest " + label + ": " + str(count) + " files")

    if args.emit_metadata is not None:
        raise NotImplementedError("--emit-metadata ainda não implementado")


if __name__ == "__main__":
    main()
