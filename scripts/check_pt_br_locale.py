#!/usr/bin/env python3
"""Verificação automatizada de regressão linguística pt-BR em CLI, TUI e MCP."""

from __future__ import annotations

import re
import sys
from pathlib import Path

FORBIDDEN_PT_PT: tuple[tuple[str, str], ...] = (
    (r"\bficheiro(s)?\b", "arquivo(s)"),
    (r"\bdescodificad[oa](s)?\b", "decodificado(a/s)"),
    (r"\bdescodificar\b", "decodificar"),
    (r"\bsecç(ão|ões)\b", "seção/seções"),
    (r"\bfacto(s)?\b", "fato(s)"),
    (r"\becrã(s)?\b", "tela(s)"),
    (r"\bartefacto(s)?\b", "artefato(s)"),
    (r"\bescreve o prompt\b", "digite o prompt"),
    (r"\butilizador(es)?\b", "usuário(s)"),
    (r"\bpor omissão\b", "por padrão"),
    (r"\bincorrect[oa](s)?\b", "incorreto(a/s)"),
    (r"\bpartilhad[oa]s?\b", "compartilhado(a/s)"),
    (r"\bpor correr\b", "não executado"),
    (r"\bnão correu\b", "não foi executado"),
    (r"\bsó corre\b", "só executa"),
    (r"\bem falta\b", "ausente"),
    (r"(?-i:\bRetoma\b)", "Retomada"),
    (r"\bPor emitir\b", "Pendente de emissão"),
    (r"\bPor gravar\b", "Pendente de gravação"),
    (r"\bPor registrar\b", "Pendente de registro"),
)

COMPILED_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), replacement) for pattern, replacement in FORBIDDEN_PT_PT
)

FORBIDDEN_ANTHROPOMORPHIC: tuple[tuple[str, str], ...] = (
    (r"\bsenci[eê]ncia\b", "indicador funcional (sem alegação de senciência)"),
    (r"\bsenciente(s)?\b", "agente funcional"),
    (r"\bconsci[eê]ncia\s+fenomenal\b", "indicador funcional auditável (GWT+HOT/AST/τ)"),
    (r"\bconsci[eê]ncia\s*:", "MODO DE MONITORAMENTO:"),
    (r"\bautoconsci[eê]n(cia|te)\b", "automodelo funcional auditável"),
    (r"\bexperi[eê]ncia\s+subjetiva\b", "estado operacional observável"),
    (r"\b(emo[çc][õo]es|sentimentos?)\s+reais?\b", "sinal afetivo funcional"),
    (r"\bqualia\b", "sinal funcional mensurável"),
    (
        r"\b(sou|estou)\s+(consciente|senciente|autoconsciente)\b",
        "indicador funcional auditável",
    ),
    (
        r"\b(eu\s+)?(sinto|sofro)\s+(dor|sofrimento|medo|alegria|tristeza)\b",
        "estado operacional mensurável",
    ),
)

COMPILED_EPISTEMIC_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), replacement)
    for pattern, replacement in FORBIDDEN_ANTHROPOMORPHIC
)

STRING_LITERAL_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
SCRIPT_STRING_LITERAL_RE = re.compile(
    r'"([^"\\]*(?:\\.[^"\\]*)*)"'
    r"|'([^'\\]*(?:\\.[^'\\]*)*)'"
    r"|`([^`\\]*(?:\\.[^`\\]*)*)`"
)

SCANNABLE_EXTENSIONS: tuple[str, ...] = (".rs", ".ts", ".py", ".mjs")

DEFAULT_TARGETS: tuple[str, ...] = (
    "kernel/arkhe-chain/src/main.rs",
    "kernel/arkhe-chain/src/error.rs",
    "cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py",
    "cognition/arkhe-runtime/arkhe_runtime/agi_eval_protocol.py",
    "cognition/arkhe-runtime/arkhe_runtime/cognitive_candidate_pipeline.py",
    "cognition/arkhe-runtime/arkhe_runtime/viability_observatory.py",
    "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
    "cognition/arkhe-runtime/arkhe_runtime/independent_assurance.py",
    "apps/arkhe-intra/lib/bench.mjs",
    "apps/arkhe-intra/lib/evaluation-artifacts.mjs",
    "apps/arkhe-intra/lib/evaluation-core.mjs",
    "apps/arkhe-intra/lib/evaluation-worker.mjs",
    "apps/arkhe-intra/lib/evaluations.mjs",
)


def is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("//", "#", "/*", "*"))


def iter_string_literals(path: Path, line: str) -> list[str]:
    if path.suffix == ".rs":
        return [match.group(1) for match in STRING_LITERAL_RE.finditer(line)]
    literals: list[str] = []
    for match in SCRIPT_STRING_LITERAL_RE.finditer(line):
        literal = next(group for group in match.groups() if group is not None)
        literals.append(literal)
    return literals


def scan_file(path: Path) -> list[str]:
    violations: list[str] = []
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if is_comment_line(line):
            continue
        for literal in iter_string_literals(path, line):
            for pattern, suggestion in COMPILED_RULES:
                found = pattern.search(literal)
                if found:
                    violations.append(
                        f"{path}:{lineno}: termo pt-PT proibido "
                        f"'{found.group(0)}' (use '{suggestion}')"
                    )
            for pattern, suggestion in COMPILED_EPISTEMIC_RULES:
                found = pattern.search(literal)
                if found:
                    violations.append(
                        f"{path}:{lineno}: termo antropomórfico proibido "
                        f"'{found.group(0)}' (use '{suggestion}')"
                    )
    return violations


def collect_files(targets: list[Path]) -> list[Path]:
    missing = [target for target in targets if not target.exists()]
    if missing:
        missing_list = ", ".join(str(path) for path in missing)
        raise FileNotFoundError(f"alvos inexistentes: {missing_list}")

    files: list[Path] = []
    for target in targets:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for ext in SCANNABLE_EXTENSIONS:
                files.extend(sorted(target.rglob(f"*{ext}")))
        else:
            raise FileNotFoundError(
                f"alvo inválido para verificação pt-BR (nem arquivo nem diretório): {target}"
            )

    if not files:
        target_list = ", ".join(str(path) for path in targets)
        extensions = ", ".join(SCANNABLE_EXTENSIONS)
        raise ValueError(
            f"nenhum arquivo elegível ({extensions}) encontrado nos alvos informados: {target_list}"
        )
    return files


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    raw_targets = argv if argv is not None else sys.argv[1:]
    targets = (
        [Path(arg) for arg in raw_targets]
        if raw_targets
        else [repo_root / rel for rel in DEFAULT_TARGETS]
    )

    try:
        files = collect_files(targets)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERRO: falha fechada na verificação pt-BR ({exc}).", file=sys.stderr)
        return 1

    violations: list[str] = []
    for file_path in files:
        violations.extend(scan_file(file_path))

    if violations:
        print(
            "ERRO: termos pt-PT ou antropomórficos proibidos encontrados em strings de saída:",
            file=sys.stderr,
        )
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        "OK: nenhum termo pt-PT ou antropomórfico proibido encontrado nas superfícies verificadas."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
