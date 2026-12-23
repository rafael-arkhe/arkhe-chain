"""Refresh/check source identities after a layout change; never hashes local credentials."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PRUNE = {
    "target",
    "node_modules",
    "__pycache__",
    "dist",
    "pkg",
    ".git",
    ".angular",
    ".venv",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".hypothesis",
}
PRUNE_SUFFIXES = (".egg-info",)


def is_pruned_dir(dirname: str) -> bool:
    """Retorna True para diretórios efêmeros de build/cache excluídos do manifesto."""
    return dirname in PRUNE or any(dirname.endswith(suffix) for suffix in PRUNE_SUFFIXES)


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

_CLASSICAL_ED25519_ALIASES = frozenset({"ed25519", "ed25519-dalek", "classical-ed25519"})
_PQC_ML_DSA_ALIASES = frozenset(
    {
        "ml-dsa",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "fips-204",
        "fips204",
        "pqc-fips-204-ml-dsa",
    }
)
_PQC_SLH_DSA_ALIASES = frozenset(
    {
        "slh-dsa",
        "slh-dsa-128s",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-128f",
        "slh-dsa-shake-128s",
        "fips-205",
        "fips205",
        "pqc-fips-205-slh-dsa",
    }
)


def files(root, *, exclude: Path | None = None):
    exclude_resolved = exclude.resolve() if exclude is not None else None
    for folder, dirs, names in os.walk(root):
        dirs[:] = [
            d
            for d in dirs
            if not is_pruned_dir(d)
            and (Path(folder) / d) != ROOT / "ops/local"
            and (Path(folder) / d) != Path(root) / "ops/local"
        ]
        for name in names:
            path = Path(folder) / name
            if path == root / "MANIFEST.sha256":
                continue
            if exclude_resolved is not None and path.resolve() == exclude_resolved:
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
    if not isinstance(signature_label, str):
        raise ValueError("missing_or_invalid_signature_label")
    normalized_label = signature_label.strip().upper()
    if normalized_label not in VALID_SIGNATURE_LABELS:
        raise ValueError(f"missing_or_invalid_signature_label: {signature_label!r}")

    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("unknown_signature_algorithm")
    algo_clean = algorithm.strip()
    algo_norm = algo_clean.lower().replace("_", "-").replace(" ", "-")

    if algo_norm.startswith("ml-dsa") and algo_norm.endswith("-eth"):
        raise ValueError(f"forbidden_ml_dsa_eth_variant: {algo_clean!r}")
    if algo_norm in _CLASSICAL_ED25519_ALIASES:
        if normalized_label != CLASSICAL_ED25519_LABEL:
            raise ValueError(
                f"ed25519_mislabeled_as_pqc: algorithm={algo_clean!r} label={normalized_label!r}"
            )
        claimed_pqc = False
    elif algo_norm in _PQC_ML_DSA_ALIASES:
        if normalized_label != PQC_FIPS_204_ML_DSA_LABEL:
            raise ValueError(
                f"algorithm_signature_label_mismatch: algorithm={algo_clean!r} "
                f"label={normalized_label!r}"
            )
        claimed_pqc = True
    elif algo_norm in _PQC_SLH_DSA_ALIASES:
        if normalized_label != PQC_FIPS_205_SLH_DSA_LABEL:
            raise ValueError(
                f"algorithm_signature_label_mismatch: algorithm={algo_clean!r} "
                f"label={normalized_label!r}"
            )
        claimed_pqc = True
    else:
        raise ValueError(f"unknown_signature_algorithm: {algo_clean!r}")

    target_manifest = Path(manifest_path)
    if not target_manifest.is_file():
        raise ValueError(f"manifest_file_not_found: {target_manifest}")

    return {
        "manifest_digest_sha256": digest(target_manifest),
        "signature_label": normalized_label,
        "algorithm": algo_clean,
        "claimed_pqc": claimed_pqc,
    }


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
    emit_to_stdout = args.emit_metadata == "-"
    metadata_out_path = (
        None if args.emit_metadata is None or emit_to_stdout else Path(args.emit_metadata).resolve()
    )
    progress_stream = sys.stderr if emit_to_stdout else sys.stdout

    # Refresh component identities first, then the root identity over their manifests.
    last_manifest: Path | None = None
    for root in roots:
        manifest = root / "MANIFEST.sha256"
        last_manifest = manifest
        if args.write:
            paths = sorted(files(root, exclude=metadata_out_path))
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
        print("PASS source manifest " + label + ": " + str(count) + " files", file=progress_stream)

    if args.emit_metadata is not None:
        if last_manifest is None:
            raise SystemExit("FAIL manifest_file_not_found")
        try:
            metadata = build_manifest_signature_metadata(
                last_manifest,
                signature_label=args.signature_label,
                algorithm=args.algorithm,
            )
        except ValueError as exc:
            raise SystemExit(f"FAIL manifest signature metadata: {exc}") from exc
        rendered = json.dumps(metadata, indent=2, sort_keys=True) + "\n"
        if emit_to_stdout:
            sys.stdout.write(rendered)
        else:
            assert metadata_out_path is not None
            metadata_out_path.parent.mkdir(parents=True, exist_ok=True)
            metadata_out_path.write_text(rendered, encoding="utf-8")


if __name__ == "__main__":
    main()
