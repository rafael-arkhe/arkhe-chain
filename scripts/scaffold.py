#!/usr/bin/env python3
"""CLI interativa de scaffolding Arkhe baseada em Copier e `cargo-generate`.

Oferece uma interface unificada em `pt-BR` para criar novos componentes já integrados
ao workspace Cargo/uv e ao `architecture-registry.toml` por meio de hooks pós-geração:

- `python3 scripts/scaffold.py rust`   -> invoca `cargo generate` sobre `templates/rust-crate`
- `python3 scripts/scaffold.py python` -> invoca `copier copy --trust` sobre `templates/python-package`
- `python3 scripts/scaffold.py update` -> invoca `copier update --trust` para atualizar pacotes Python
- `python3 scripts/scaffold.py doctor` -> verifica disponibilidade de `copier` e `cargo-generate`
"""

from __future__ import annotations

import argparse
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]
RUST_TEMPLATE_REL = Path("templates/rust-crate")
PYTHON_TEMPLATE_REL = Path("templates/python-package")

COPIER_INSTALL_HINT = (
    "Instale `copier` com `uv tool install copier` ou `pipx install copier` "
    "(https://copier.readthedocs.io/)."
)
CARGO_GENERATE_INSTALL_HINT = (
    "Instale `cargo-generate` com `cargo install cargo-generate --locked` "
    "(https://cargo-generate.github.io/cargo-generate/)."
)

WhichFn = Callable[[str], str | None]
RunFn = Callable[[list[str], Path], int]


class ScaffoldCliError(RuntimeError):
    """Erro fail-closed da CLI de scaffolding."""


def _default_run(cmd: list[str], cwd: Path) -> int:
    completed = subprocess.run(cmd, cwd=str(cwd), check=False)
    return int(completed.returncode)


def build_rust_command(
    *,
    repo_root: Path,
    name: str | None = None,
    destination: Path | None = None,
    defines: list[str] | None = None,
    silent: bool = False,
    which: WhichFn = shutil.which,
) -> tuple[list[str], Path]:
    """Monta o comando `cargo generate` para scaffolding de crate Rust."""
    cargo_gen = which("cargo-generate")
    if cargo_gen is None:
        raise ScaffoldCliError(
            f"FAIL_CLOSED: ferramenta obrigatória `cargo-generate` ausente no PATH. "
            f"{CARGO_GENERATE_INSTALL_HINT}"
        )
    template_dir = (repo_root / RUST_TEMPLATE_REL).resolve()
    if not (template_dir / "cargo-generate.toml").is_file():
        raise ScaffoldCliError(
            f"FAIL_CLOSED: template Rust ausente ou incompleto em {template_dir}."
        )

    dest_dir = (destination or (repo_root / "integrations")).resolve()
    cmd = [
        cargo_gen,
        "generate",
        "--path",
        str(template_dir),
        "--destination",
        str(dest_dir),
        "--allow-commands",
    ]
    if name:
        cmd.extend(["--name", name])
    if silent:
        cmd.append("--silent")
    for item in defines or []:
        cmd.extend(["--define", item])
    return cmd, repo_root.resolve()


def _validate_python_template_anti_ssti(template_dir: Path, repo_root: Path) -> None:
    """Valida a árvore de templates `.jinja`/`.j2` contra SSTI antes de invocar `copier`."""
    runtime_dirs = [
        (repo_root / "cognition" / "arkhe-runtime").resolve(),
        (DEFAULT_REPO_ROOT / "cognition" / "arkhe-runtime").resolve(),
    ]
    for candidate in runtime_dirs:
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))

    from arkhe_runtime.jinja_ssti_guard import JinjaSstiGuardError, validate_template_tree

    template_subdir = template_dir / "template"
    try:
        validate_template_tree(template_subdir)
    except JinjaSstiGuardError as exc:
        raise ScaffoldCliError(
            f"FAIL_CLOSED: guarda anti-SSTI bloqueou template Python ({exc.reason}): {exc}"
        ) from exc


def build_python_command(
    *,
    repo_root: Path,
    destination: Path,
    data: list[str] | None = None,
    defaults: bool = False,
    which: WhichFn = shutil.which,
) -> tuple[list[str], Path]:
    """Monta o comando `copier copy` para scaffolding de pacote Python."""
    copier_bin = which("copier")
    if copier_bin is None:
        raise ScaffoldCliError(
            f"FAIL_CLOSED: ferramenta obrigatória `copier` ausente no PATH. {COPIER_INSTALL_HINT}"
        )
    template_dir = (repo_root / PYTHON_TEMPLATE_REL).resolve()
    if not (template_dir / "copier.yml").is_file():
        raise ScaffoldCliError(
            f"FAIL_CLOSED: template Python (Copier) ausente ou incompleto em {template_dir}."
        )
    _validate_python_template_anti_ssti(template_dir, repo_root)

    dest_dir = destination if destination.is_absolute() else (repo_root / destination)
    cmd = [
        copier_bin,
        "copy",
        "--trust",
    ]
    if defaults:
        cmd.append("--defaults")
    for item in data or []:
        cmd.extend(["--data", item])
    cmd.extend([str(template_dir), str(dest_dir.resolve())])
    return cmd, repo_root.resolve()


def build_update_command(
    *,
    repo_root: Path,
    destination: Path,
    defaults: bool = False,
    which: WhichFn = shutil.which,
) -> tuple[list[str], Path]:
    """Monta o comando `copier update` para atualizar um pacote Python existente."""
    copier_bin = which("copier")
    if copier_bin is None:
        raise ScaffoldCliError(
            f"FAIL_CLOSED: ferramenta obrigatória `copier` ausente no PATH. {COPIER_INSTALL_HINT}"
        )
    dest_dir = destination if destination.is_absolute() else (repo_root / destination)
    answers_file = dest_dir / ".copier-answers.yml"
    if not answers_file.is_file():
        raise ScaffoldCliError(
            f"FAIL_CLOSED: arquivo `.copier-answers.yml` ausente em {dest_dir}; "
            "o destino não foi gerado via Copier."
        )
    cmd = [copier_bin, "update", "--trust"]
    if defaults:
        cmd.append("--defaults")
    cmd.append(str(dest_dir.resolve()))
    return cmd, repo_root.resolve()


def run_scaffolding_doctor(*, which: WhichFn = shutil.which) -> tuple[bool, list[str]]:
    """Verifica disponibilidade de `copier` e `cargo-generate` no ambiente local."""
    lines = ["Diagnóstico de ferramentas de scaffolding Arkhe:"]
    all_ok = True
    for tool, hint in (
        ("copier", COPIER_INSTALL_HINT),
        ("cargo-generate", CARGO_GENERATE_INSTALL_HINT),
    ):
        found = which(tool)
        if found:
            lines.append(f"  [OK      ] {tool:16} encontrado em {found}")
        else:
            all_ok = False
            lines.append(f"  [AUSENTE ] {tool:16} {hint}")
    lines.append(
        "Resultado: APROVADO"
        if all_ok
        else "Resultado: REPROVADO (instale as ferramentas ausentes)"
    )
    return all_ok, lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "CLI de scaffolding interativo Arkhe (Copier para Python + cargo-generate para Rust) "
            "com registro automático em Cargo.toml, pyproject.toml e architecture-registry.toml."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Raiz do repositório alvo (padrão: pai de scripts/).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    rust_p = sub.add_parser("rust", help="Gera um novo crate Rust via `cargo-generate`.")
    rust_p.add_argument("--name", default=None, help="Nome do crate (ex.: arkhe-meu-modulo).")
    rust_p.add_argument(
        "--destination",
        type=Path,
        default=None,
        help="Diretório pai de destino (padrão: integrations/).",
    )
    rust_p.add_argument(
        "-d",
        "--define",
        action="append",
        default=[],
        help="Define placeholder no formato chave=valor (repetível).",
    )
    rust_p.add_argument(
        "--silent",
        action="store_true",
        help="Executa `cargo-generate` em modo não-interativo usando valores padrão.",
    )
    rust_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Apenas exibe o comando montado sem executá-lo.",
    )

    py_p = sub.add_parser("python", help="Gera um novo pacote Python via `copier`.")
    py_p.add_argument(
        "destination",
        type=Path,
        help="Diretório de destino do pacote (ex.: python/packages/arkhe-meu-pacote).",
    )
    py_p.add_argument(
        "-d",
        "--data",
        action="append",
        default=[],
        help="Passa resposta pré-definida no formato chave=valor (repetível).",
    )
    py_p.add_argument(
        "--defaults",
        action="store_true",
        help="Usa respostas padrão do template sem prompts interativos.",
    )
    py_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Apenas exibe o comando montado sem executá-lo.",
    )

    upd_p = sub.add_parser(
        "update",
        help="Atualiza um pacote Python existente a partir do template Copier (`copier update`).",
    )
    upd_p.add_argument(
        "destination",
        type=Path,
        help="Diretório do pacote Python contendo `.copier-answers.yml`.",
    )
    upd_p.add_argument(
        "--defaults",
        action="store_true",
        help="Aceita valores padrão durante `copier update`.",
    )
    upd_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Apenas exibe o comando montado sem executá-lo.",
    )

    sub.add_parser(
        "doctor",
        help="Verifica se `copier` e `cargo-generate` estão disponíveis no PATH.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    which: WhichFn = shutil.which,
    runner: RunFn = _default_run,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.command == "doctor":
        ok, lines = run_scaffolding_doctor(which=which)
        print("\n".join(lines))
        return 0 if ok else 1

    try:
        if args.command == "rust":
            cmd, cwd = build_rust_command(
                repo_root=repo_root,
                name=args.name,
                destination=args.destination,
                defines=args.define,
                silent=args.silent,
                which=which,
            )
        elif args.command == "python":
            cmd, cwd = build_python_command(
                repo_root=repo_root,
                destination=args.destination,
                data=args.data,
                defaults=args.defaults,
                which=which,
            )
        else:
            cmd, cwd = build_update_command(
                repo_root=repo_root,
                destination=args.destination,
                defaults=args.defaults,
                which=which,
            )
    except ScaffoldCliError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"[DRY-RUN] (cwd={cwd}) {shlex.join(cmd)}")
        return 0

    return runner(cmd, cwd)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
