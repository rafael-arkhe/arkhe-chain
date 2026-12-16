#!/usr/bin/env python3
"""Verificador de higiene de artefatos gerados em arkhe-rsi-jax/.

Garante que checkpoints binarios (.npz), figuras (.png), metadados sidecar
(*_metadata.json) e relatorios de benchmark legados (stress_results.txt,
order_trend.txt) ou diretorios de saida (results/, results3/) nao sejam
rastreados no Git sem isencao explicita.

Uso:
  python check_rsi_hygiene.py [--repo-root PATH] [--prefix PREFIX] [--exemptions FILE]

Contrato fail-closed: se nenhum arquivo rastreado corresponder ao prefixo alvo,
o verificador deve falhar com codigo de saida 1.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path, PurePosixPath

DEFAULT_EXEMPTIONS_FILENAME = ".rsi-artifact-exemptions.txt"

FORBIDDEN_SUFFIXES = (".npz", ".png")
FORBIDDEN_BASENAMES = frozenset({"stress_results.txt", "order_trend.txt"})
FORBIDDEN_DIRS = frozenset({"results", "results3"})


def resolve_repo_root(start_dir: Path | None = None) -> Path:
    """Resolve a raiz do repositorio Git via ``git rev-parse --show-toplevel``."""
    cwd = (start_dir or Path(__file__).resolve().parent).resolve()
    res = subprocess.run(
        ["git", "-C", str(cwd), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=True,
    )
    return Path(res.stdout.strip()).resolve()


def resolve_target_prefix(repo_root: Path, package_dir: Path | None = None) -> str:
    """Calcula o prefixo POSIX relativo do pacote em relacao a ``repo_root``."""
    pkg = (package_dir or Path(__file__).resolve().parent).resolve()
    rel = pkg.relative_to(repo_root.resolve())
    return PurePosixPath(rel.as_posix()).as_posix()


def _default_target_prefix() -> str:
    pkg_dir = Path(__file__).resolve().parent
    try:
        repo_root = resolve_repo_root(pkg_dir)
        return resolve_target_prefix(repo_root, pkg_dir)
    except (subprocess.CalledProcessError, ValueError):
        return pkg_dir.name


DEFAULT_TARGET_PREFIX = _default_target_prefix()


def load_exemptions(path: Path | None) -> set[str]:
    """Carrega lista opcional de caminhos relativos isentos (um por linha)."""
    if path is None or not path.exists():
        return set()
    exemptions: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        exemptions.add(PurePosixPath(line).as_posix())
    return exemptions


def list_tracked_files(repo_root: Path, prefix: str = DEFAULT_TARGET_PREFIX) -> list[str]:
    """Lista arquivos rastreados no indice Git sob ``prefix``."""
    res = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "--", prefix],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def classify_violation(
    rel_path: str,
    prefix: str = DEFAULT_TARGET_PREFIX,
) -> str | None:
    """Retorna motivo da violacao se ``rel_path`` sob o prefixo multi-segmento ``prefix`` for um artefato proibido, ou None."""
    posix = PurePosixPath(rel_path)
    prefix_parts = PurePosixPath(prefix).parts
    parts = posix.parts
    if not parts or not prefix_parts or len(parts) <= len(prefix_parts):
        return None
    if parts[: len(prefix_parts)] != prefix_parts:
        return None
    sub_parts = parts[len(prefix_parts) :]
    if not sub_parts:
        return None

    name = posix.name
    lower_name = name.lower()

    if any(lower_name.endswith(ext) for ext in FORBIDDEN_SUFFIXES):
        return f"artefato binario/imagem gerado nao permitido no Git ({posix.suffix})"

    if sub_parts[0] in FORBIDDEN_DIRS:
        norm_prefix = PurePosixPath(prefix).as_posix()
        return f"arquivo dentro do diretorio de saida gerado '{norm_prefix}/{sub_parts[0]}/'"

    if name in FORBIDDEN_BASENAMES:
        return f"relatorio de benchmark gerado nao permitido no Git ({name})"

    if lower_name.endswith("_metadata.json"):
        return "metadado sidecar de checkpoint gerado nao permitido no Git (*_metadata.json)"

    return None


def find_violations(
    tracked_files: Iterable[str],
    exemptions: set[str] | None = None,
    prefix: str = DEFAULT_TARGET_PREFIX,
) -> list[tuple[str, str]]:
    """Retorna pares (caminho, motivo) para arquivos rastreados nao isentos."""
    allowed = exemptions or set()
    violations: list[tuple[str, str]] = []
    for raw_path in sorted(set(tracked_files)):
        norm = PurePosixPath(raw_path).as_posix()
        if norm in allowed:
            continue
        reason = classify_violation(norm, prefix=prefix)
        if reason is not None:
            violations.append((norm, reason))
    return violations


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verifica que artefatos gerados de arkhe-rsi-jax/ nao estao rastreados no Git."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Diretorio raiz do repositorio Git (default: resolvido via git rev-parse --show-toplevel).",
    )
    parser.add_argument(
        "--prefix",
        type=str,
        default=None,
        help="Prefixo relativo do pacote dentro do repositorio (default: calculado a partir de __file__).",
    )
    parser.add_argument(
        "--exemptions",
        type=Path,
        default=None,
        help=(
            "Arquivo opcional de isencoes explicitas "
            f"(default: <prefix>/{DEFAULT_EXEMPTIONS_FILENAME})."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo_root = args.repo_root.resolve() if args.repo_root is not None else resolve_repo_root()
    if args.prefix is not None:
        target_prefix = PurePosixPath(args.prefix).as_posix()
    else:
        try:
            target_prefix = resolve_target_prefix(repo_root)
        except ValueError:
            target_prefix = DEFAULT_TARGET_PREFIX

    exemptions_path = (
        args.exemptions.resolve()
        if args.exemptions is not None
        else repo_root / target_prefix / DEFAULT_EXEMPTIONS_FILENAME
    )

    exemptions = load_exemptions(exemptions_path)
    tracked = list_tracked_files(repo_root, prefix=target_prefix)
    if not tracked:
        print(
            "::error::arkhe-rsi-jax hygiene FALHOU (fail-closed): "
            f"0 arquivos rastreados sob '{target_prefix}' em '{repo_root}'. "
            "Verifique o prefixo do pacote ou o indice Git.",
            file=sys.stderr,
        )
        return 1

    violations = find_violations(tracked, exemptions=exemptions, prefix=target_prefix)

    if violations:
        print(
            "::error::arkhe-rsi-jax hygiene FALHOU: artefatos gerados rastreados no Git:",
            file=sys.stderr,
        )
        for path, reason in violations:
            print(f"  - {path}: {reason}", file=sys.stderr)
        print(
            "Remova os arquivos com 'git rm' e publique artefatos verificados via CI "
            "(.github/workflows/python-monorepo-ci.yml).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: arkhe-rsi-jax hygiene limpa ({len(tracked)} arquivos rastreados, "
        f"0 artefatos proibidos)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
