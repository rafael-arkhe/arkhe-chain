"""Validador unificado fail-closed para templates, tokenizers e pesos portáteis.

Define o contrato canônico (`INV-ARKHE-09`) e a implementação fail-closed para
validação estrutural e de segurança de 10 formatos de artefatos portáteis antes
de carregamento, execução ou promoção no `ModelArtifactManifest`:

- Templates: `.jinja`, `.j2`, `.prompt`, `.mdc`
- Tokenizers: `.mtok`, `merges.txt`, `vocab.json`
- Pesos portáteis: `.tflite`, `.keras`, `.mlmodel`
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import struct
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

PORTABLE_ARTIFACT_VALIDATOR_SCHEMA_VERSION = "arkhe.w3.portable-artifact-validator.v1"
PORTABLE_ARTIFACT_INVARIANT = "INV-ARKHE-09"

# Atributos e símbolos bloqueados em análise AST/sandbox de templates Jinja (.jinja / .j2).
FORBIDDEN_JINJA_DUNDERS: frozenset[str] = frozenset(
    {
        "__base__",
        "__bases__",
        "__builtins__",
        "__class__",
        "__closure__",
        "__code__",
        "__delattr__",
        "__dict__",
        "__getattr__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__init__",
        "__loader__",
        "__mro__",
        "__reduce__",
        "__reduce_ex__",
        "__setattr__",
        "__spec__",
        "__subclasses__",
    }
)

FORBIDDEN_JINJA_SYMBOLS: frozenset[str] = frozenset(
    {
        "breakpoint",
        "compile",
        "cycler",
        "delattr",
        "dir",
        "eval",
        "exec",
        "getattr",
        "globals",
        "input",
        "joiner",
        "lipsum",
        "locals",
        "namespace",
        "open",
        "os",
        "popen",
        "setattr",
        "subprocess",
        "system",
        "vars",
    }
)

FORBIDDEN_JINJA_DIRECTIVES: frozenset[str] = frozenset(
    {
        "do",
        "extends",
        "from",
        "import",
        "include",
    }
)

ALLOWED_JINJA_BLOCK_PAIRS: dict[str, str] = {
    "block": "endblock",
    "call": "endcall",
    "filter": "endfilter",
    "for": "endfor",
    "if": "endif",
    "macro": "endmacro",
    "raw": "endraw",
    "with": "endwith",
}

ALLOWED_JINJA_STATEMENT_KEYWORDS: frozenset[str] = frozenset(
    set(ALLOWED_JINJA_BLOCK_PAIRS.keys())
    | set(ALLOWED_JINJA_BLOCK_PAIRS.values())
    | {"elif", "else", "set", "endset"}
)

TFLITE_MAGIC_BYTES: bytes = b"TFL3"
HDF5_MAGIC_BYTES: bytes = b"\x89HDF\r\n\x1a\n"
ZIP_MAGIC_BYTES: bytes = b"PK\x03\x04"
MTOK_MAGIC_BYTES: bytes = b"MTOK"

FORBIDDEN_KERAS_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".dill", ".joblib", ".pickle", ".pkl", ".py", ".pyc", ".pyo"}
)
FORBIDDEN_KERAS_CONFIG_MODULES: frozenset[str] = frozenset(
    {"__builtin__", "builtins", "nt", "os", "posix", "subprocess"}
)

_PICKLE_PROTOCOL_PREFIXES: tuple[bytes, ...] = (
    b"\x80\x02",
    b"\x80\x03",
    b"\x80\x04",
    b"\x80\x05",
)
_PICKLE_DANGEROUS_MARKERS: tuple[bytes, ...] = (
    b"cposix\n",
    b"cos\n",
    b"cnt\n",
    b"csubprocess\n",
    b"cbuiltins\n",
    b"c__builtin__\n",
    b"posix\x94",
    b"subprocess\x94",
    b"builtins\x94",
)
_FRONTMATTER_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\s*:")


class PortableArtifactFormat(str, Enum):
    """Os 10 formatos de artefatos portáteis cobertos pelo validador fail-closed."""

    # Templates (4)
    JINJA = "jinja"
    J2 = "j2"
    PROMPT = "prompt"
    MDC = "mdc"

    # Tokenizers (3)
    MTOK = "mtok"
    MERGES_TXT = "merges.txt"
    VOCAB_JSON = "vocab.json"

    # Pesos portáteis (3)
    TFLITE = "tflite"
    KERAS = "keras"
    MLMODEL = "mlmodel"

    @property
    def category(self) -> str:
        """Retorna a categoria do formato (`template`, `tokenizer` ou `weights`)."""
        if self in {
            PortableArtifactFormat.JINJA,
            PortableArtifactFormat.J2,
            PortableArtifactFormat.PROMPT,
            PortableArtifactFormat.MDC,
        }:
            return "template"
        if self in {
            PortableArtifactFormat.MTOK,
            PortableArtifactFormat.MERGES_TXT,
            PortableArtifactFormat.VOCAB_JSON,
        }:
            return "tokenizer"
        return "weights"

    @classmethod
    def from_path(cls, path_or_name: str | Path) -> PortableArtifactFormat | None:
        """Infere o `PortableArtifactFormat` pelo nome/extensão ou retorna `None` (fail-closed)."""
        name = Path(path_or_name).name.strip().lower()
        if not name:
            return None
        if name == "vocab.json" or name.endswith(".vocab.json"):
            return cls.VOCAB_JSON
        if name == "merges.txt" or name.endswith(".merges.txt"):
            return cls.MERGES_TXT

        suffix_map: dict[str, PortableArtifactFormat] = {
            ".jinja": cls.JINJA,
            ".j2": cls.J2,
            ".prompt": cls.PROMPT,
            ".mdc": cls.MDC,
            ".mtok": cls.MTOK,
            ".tflite": cls.TFLITE,
            ".keras": cls.KERAS,
            ".mlmodel": cls.MLMODEL,
        }
        suffix = Path(name).suffix.lower()
        return suffix_map.get(suffix)


@dataclass(frozen=True)
class PortableArtifactLimits:
    """Limites fail-closed de tamanho e estrutura para validação de artefatos portáteis."""

    max_template_bytes: int = 2 * 1024 * 1024
    max_tokenizer_bytes: int = 64 * 1024 * 1024
    max_vocab_entries: int = 500_000
    max_merges_entries: int = 500_000
    max_mtok_entries: int = 500_000
    max_weights_bytes: int = 2 * 1024 * 1024 * 1024
    max_keras_zip_entries: int = 4096
    max_keras_uncompressed_bytes: int = 2 * 1024 * 1024 * 1024
    max_protobuf_fields: int = 100_000
    max_protobuf_depth: int = 32

    def __post_init__(self) -> None:
        for field_name in (
            "max_template_bytes",
            "max_tokenizer_bytes",
            "max_vocab_entries",
            "max_merges_entries",
            "max_mtok_entries",
            "max_weights_bytes",
            "max_keras_zip_entries",
            "max_keras_uncompressed_bytes",
            "max_protobuf_fields",
            "max_protobuf_depth",
        ):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(
                    f"Limite '{field_name}' deve ser inteiro estritamente positivo; "
                    f"recebido {value!r}."
                )


@dataclass(frozen=True)
class ValidationVerdict:
    """Veredito imutável e auditável emitido por um `PortableArtifactValidator`."""

    artifact_format: PortableArtifactFormat | None
    passed: bool
    reason: str
    sha256: str
    size_bytes: int
    details: tuple[str, ...] = ()
    artifact_name: str = ""
    schema_version: str = PORTABLE_ARTIFACT_VALIDATOR_SCHEMA_VERSION
    invariant: str = PORTABLE_ARTIFACT_INVARIANT

    def __post_init__(self) -> None:
        if not isinstance(self.passed, bool):
            raise ValueError("ValidationVerdict.passed deve ser booleano.")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValueError("ValidationVerdict.reason deve ser string não vazia.")
        if self.passed and self.reason != "ok":
            raise ValueError("ValidationVerdict aprovado deve usar reason='ok'.")
        if self.passed and self.artifact_format is None:
            raise ValueError("ValidationVerdict aprovado exige artifact_format explícito.")
        if (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or self.size_bytes < 0
        ):
            raise ValueError("ValidationVerdict.size_bytes deve ser inteiro não negativo.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o veredito em dicionário canônico determinístico."""
        return {
            "artifact_format": self.artifact_format.value
            if self.artifact_format is not None
            else None,
            "artifact_name": self.artifact_name,
            "details": list(self.details),
            "invariant": self.invariant,
            "passed": self.passed,
            "reason": self.reason,
            "schema_version": self.schema_version,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


class PortableArtifactValidationError(ValueError):
    """Erro fail-closed lançado quando um artefato portátil falha na validação."""

    def __init__(
        self,
        message: str,
        *,
        verdict: ValidationVerdict | None = None,
        reason: str = "portable_artifact_validation_failed",
        invariant: str = PORTABLE_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.reason = verdict.reason if verdict is not None else reason
        self.invariant = invariant


@runtime_checkable
class PortableArtifactValidator(Protocol):
    """Protocolo canônico fail-closed para validação de artefatos portáteis."""

    def validate_bytes(
        self,
        data: bytes,
        *,
        artifact_format: PortableArtifactFormat | None = None,
        artifact_name: str = "",
    ) -> ValidationVerdict:
        """Valida bytes brutos de um artefato portátil em modo fail-closed."""
        ...

    def validate_path(
        self,
        path: str | Path,
        *,
        artifact_format: PortableArtifactFormat | None = None,
    ) -> ValidationVerdict:
        """Lê e valida um arquivo de artefato portátil em modo fail-closed."""
        ...


# ---------------------------------------------------------------------------
# Utilitários internos de validação fail-closed
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fail(
    artifact_format: PortableArtifactFormat | None,
    *,
    reason: str,
    sha256: str,
    size_bytes: int,
    artifact_name: str,
    details: tuple[str, ...] = (),
) -> ValidationVerdict:
    return ValidationVerdict(
        artifact_format=artifact_format,
        passed=False,
        reason=reason,
        sha256=sha256,
        size_bytes=size_bytes,
        details=details,
        artifact_name=artifact_name,
    )


def _ok(
    artifact_format: PortableArtifactFormat,
    *,
    sha256: str,
    size_bytes: int,
    artifact_name: str,
    details: tuple[str, ...] = (),
) -> ValidationVerdict:
    return ValidationVerdict(
        artifact_format=artifact_format,
        passed=True,
        reason="ok",
        sha256=sha256,
        size_bytes=size_bytes,
        details=details,
        artifact_name=artifact_name,
    )


def _decode_strict_utf8(data: bytes) -> tuple[str | None, str | None]:
    if b"\x00" in data:
        return None, "null_byte_forbidden"
    try:
        return data.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError:
        return None, "invalid_utf8_encoding"


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate_json_key:{key}")
        result[key] = value
    return result


# ---------------------------------------------------------------------------
# 1. Templates: .jinja, .j2, .prompt, .mdc
# ---------------------------------------------------------------------------


def _find_closing_jinja_delimiter(text: str, start: int, close_delim: str) -> int:
    """Encontra o fechamento de tag Jinja respeitando literais de string."""
    n = len(text)
    i = start
    quote: str | None = None
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if text.startswith(close_delim, i):
            return i
        i += 1
    return -1


def _scan_jinja_tags(text: str) -> tuple[list[tuple[str, str]], tuple[str, str] | None]:
    """Escaneia delimitadores Jinja (`{{ }}`, `{% %}`, `{# #}`) em modo fail-closed."""
    tags: list[tuple[str, str]] = []
    n = len(text)
    i = 0
    in_raw = False
    open_delims = {"{{": "}}", "{%": "%}", "{#": "#}"}

    while i < n:
        if in_raw:
            next_stmt = text.find("{%", i)
            if next_stmt == -1:
                return [], ("jinja_unclosed_raw_block", "Bloco {% raw %} sem {% endraw %}.")
            end_idx = _find_closing_jinja_delimiter(text, next_stmt + 2, "%}")
            if end_idx == -1:
                return [], ("jinja_unclosed_tag", "Tag de fechamento {% endraw %} não fechada.")
            inner = text[next_stmt + 2 : end_idx].strip().strip("-+").strip()
            if inner == "endraw":
                in_raw = False
                tags.append(("stmt", "endraw"))
            i = end_idx + 2
            continue

        two = text[i : i + 2]
        if two in open_delims:
            close_delim = open_delims[two]
            end_idx = _find_closing_jinja_delimiter(text, i + 2, close_delim)
            if end_idx == -1:
                return [], (
                    "jinja_unclosed_tag",
                    f"Delimitador '{two}' sem fechamento '{close_delim}'.",
                )
            raw_inner = text[i + 2 : end_idx]
            cleaned = raw_inner.strip()
            if cleaned.startswith(("-", "+")):
                cleaned = cleaned[1:].strip()
            if cleaned.endswith(("-", "+")):
                cleaned = cleaned[:-1].strip()
            if two == "{{":
                tags.append(("expr", cleaned))
            elif two == "{%":
                tags.append(("stmt", cleaned))
                parts = cleaned.split(None, 1)
                if parts and parts[0] == "raw":
                    in_raw = True
            else:
                tags.append(("comment", cleaned))
            i = end_idx + 2
            continue

        if two in ("}}", "%}", "#}"):
            return [], (
                "jinja_unmatched_closing_delimiter",
                f"Delimitador de fechamento '{two}' sem abertura correspondente.",
            )
        i += 1

    return tags, None


def _replace_jinja_tilde_outside_strings(expr: str) -> str:
    """Converte o operador de concatenação Jinja `~` fora de strings para `+` para inspeção AST."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(expr[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch == "~":
            out.append("+")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _analyze_jinja_expression_ast(expr: str) -> tuple[str, str] | None:
    """Analisa uma expressão Jinja via AST Python bloqueando SSTI e atributos/símbolos proibidos."""
    if not expr.strip():
        return ("jinja_empty_expression", "Expressão Jinja vazia '{{ }}' não permitida.")

    tree: ast.AST | None = None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        normalized = _replace_jinja_tilde_outside_strings(expr)
        normalized = re.sub(r"\bis\s+not\s+([A-Za-z_][A-Za-z0-9_]*)\b", r"!= \1", normalized)
        normalized = re.sub(r"\bis\s+([A-Za-z_][A-Za-z0-9_]*)\b", r"== \1", normalized)
        try:
            tree = ast.parse(normalized, mode="eval")
        except SyntaxError as exc:
            return (
                "jinja_invalid_expression_syntax",
                f"Sintaxe inválida na expressão Jinja ({exc.msg}).",
            )

    for node in ast.walk(tree):
        if isinstance(node, (ast.Lambda, ast.NamedExpr, ast.Await, ast.Yield, ast.YieldFrom)):
            return (
                "ssti_forbidden_ast_node",
                f"Nó AST proibido em template Jinja: {type(node).__name__}.",
            )
        if isinstance(node, ast.Attribute):
            attr = node.attr
            if attr in FORBIDDEN_JINJA_DUNDERS or _is_dunder(attr) or attr.startswith("_"):
                return (
                    "ssti_forbidden_attribute",
                    f"Acesso a atributo proibido em template Jinja: '{attr}'.",
                )
        elif isinstance(node, ast.Name):
            ident = node.id
            if (
                ident in FORBIDDEN_JINJA_SYMBOLS
                or ident in FORBIDDEN_JINJA_DUNDERS
                or _is_dunder(ident)
            ):
                return (
                    "ssti_forbidden_symbol",
                    f"Símbolo proibido em template Jinja: '{ident}'.",
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            literal = node.value
            if literal in FORBIDDEN_JINJA_DUNDERS or _is_dunder(literal):
                return (
                    "ssti_forbidden_dunder_literal",
                    f"Literal dunder proibido em template Jinja: '{literal}'.",
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in (
                FORBIDDEN_JINJA_SYMBOLS | {"attr"}
            ):
                return (
                    "ssti_forbidden_call",
                    f"Chamada proibida em template Jinja: '{node.func.id}'.",
                )
    return None


def _analyze_jinja_statement(stmt: str, block_stack: list[str]) -> tuple[str, str] | None:
    if not stmt:
        return ("jinja_empty_statement", "Diretiva Jinja vazia '{% %}' não permitida.")

    parts = stmt.split(None, 1)
    keyword = parts[0]
    rest = parts[1].strip() if len(parts) > 1 else ""

    if keyword in FORBIDDEN_JINJA_DIRECTIVES:
        return (
            "ssti_forbidden_directive",
            f"Diretiva Jinja proibida no sandbox: '{keyword}'.",
        )
    if keyword not in ALLOWED_JINJA_STATEMENT_KEYWORDS:
        return (
            "jinja_unknown_directive",
            f"Diretiva Jinja desconhecida ou não permitida: '{keyword}'.",
        )

    if keyword in ALLOWED_JINJA_BLOCK_PAIRS:
        block_stack.append(keyword)
    elif keyword in ALLOWED_JINJA_BLOCK_PAIRS.values():
        if not block_stack or ALLOWED_JINJA_BLOCK_PAIRS[block_stack[-1]] != keyword:
            return (
                "jinja_unbalanced_block",
                f"Fechamento de bloco '{keyword}' sem abertura correspondente.",
            )
        block_stack.pop()
    elif keyword == "endset":
        if not block_stack or block_stack[-1] != "set":
            return (
                "jinja_unbalanced_block",
                "Fechamento 'endset' sem abertura 'set' de bloco correspondente.",
            )
        block_stack.pop()

    if keyword in ("if", "elif"):
        if not rest:
            return ("jinja_invalid_statement", f"Diretiva '{keyword}' exige condição.")
        return _analyze_jinja_expression_ast(rest)

    if keyword == "for":
        if " in " not in rest:
            return ("jinja_invalid_statement", "Diretiva 'for' exige cláusula 'in'.")
        target_part, iter_part = rest.split(" in ", 1)
        if not target_part.strip() or not iter_part.strip():
            return ("jinja_invalid_statement", "Diretiva 'for' malformada.")
        err = _analyze_jinja_expression_ast(target_part.strip())
        if err is not None:
            return err
        return _analyze_jinja_expression_ast(iter_part.strip())

    if keyword == "set":
        if "=" in rest:
            lhs, rhs = rest.split("=", 1)
            err = _analyze_jinja_expression_ast(lhs.strip())
            if err is not None:
                return err
            return _analyze_jinja_expression_ast(rhs.strip())
        if not rest:
            return ("jinja_invalid_statement", "Diretiva 'set' exige identificador.")
        block_stack.append("set")
        return _analyze_jinja_expression_ast(rest)

    if keyword == "with" and rest:
        for assignment in rest.split(","):
            if "=" in assignment:
                lhs, rhs = assignment.split("=", 1)
                err = _analyze_jinja_expression_ast(lhs.strip())
                if err is not None:
                    return err
                err = _analyze_jinja_expression_ast(rhs.strip())
                if err is not None:
                    return err
    return None


def _validate_jinja_text(text: str) -> tuple[str, str] | None:
    tags, scan_err = _scan_jinja_tags(text)
    if scan_err is not None:
        return scan_err

    block_stack: list[str] = []
    for kind, content in tags:
        if kind == "expr":
            err = _analyze_jinja_expression_ast(content)
            if err is not None:
                return err
        elif kind == "stmt":
            err = _analyze_jinja_statement(content, block_stack)
            if err is not None:
                return err

    if block_stack:
        return (
            "jinja_unbalanced_block",
            f"Bloco(s) Jinja abertos sem fechamento: {', '.join(block_stack)}.",
        )
    return None


def _validate_jinja_template(
    data: bytes,
    *,
    artifact_format: PortableArtifactFormat,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            artifact_format,
            reason="empty_template",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if size > limits.max_template_bytes:
        return _fail(
            artifact_format,
            reason="template_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"size_bytes={size} > max_template_bytes={limits.max_template_bytes}",),
        )
    text, utf8_err = _decode_strict_utf8(data)
    if utf8_err is not None or text is None:
        return _fail(
            artifact_format,
            reason=utf8_err or "invalid_utf8_encoding",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    err = _validate_jinja_text(text)
    if err is not None:
        return _fail(
            artifact_format,
            reason=err[0],
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(err[1],),
        )
    return _ok(
        artifact_format,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=("jinja_ast_sandbox_verified",),
    )


def _parse_frontmatter(lines: list[str]) -> tuple[dict[str, str] | None, str | None, str | None]:
    """Valida frontmatter delimitado por `---` e retorna `(metadata, body, error_reason)`."""
    if not lines or lines[0].strip() != "---":
        return None, None, "frontmatter_missing_opening_delimiter"

    closing_idx = -1
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing_idx = idx
            break
    if closing_idx == -1:
        return None, None, "frontmatter_unclosed"

    header_lines = lines[1:closing_idx]
    metadata: dict[str, str] = {}
    for raw_line in header_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith((" ", "\t")) or stripped.startswith("- "):
            if not metadata:
                return None, None, "frontmatter_invalid_yaml_line"
            continue
        if not _FRONTMATTER_KEY_RE.match(stripped):
            return None, None, "frontmatter_invalid_yaml_line"
        key, value = stripped.split(":", 1)
        metadata[key.strip()] = value.strip()

    if not metadata:
        return None, None, "frontmatter_empty"

    body = "\n".join(lines[closing_idx + 1 :])
    return metadata, body, None


def _validate_prompt_template(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.PROMPT
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="empty_prompt", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_template_bytes:
        return _fail(
            fmt,
            reason="template_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    text, utf8_err = _decode_strict_utf8(data)
    if utf8_err is not None or text is None:
        return _fail(
            fmt,
            reason=utf8_err or "invalid_utf8_encoding",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if not text.strip():
        return _fail(
            fmt, reason="empty_prompt", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )

    lines = text.splitlines()
    body = text
    if lines and lines[0].strip() == "---":
        _meta, parsed_body, fm_err = _parse_frontmatter(lines)
        if fm_err is not None or parsed_body is None:
            return _fail(
                fmt,
                reason=f"prompt_{fm_err or 'invalid_frontmatter'}",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        body = parsed_body
        if not body.strip():
            return _fail(
                fmt,
                reason="prompt_empty_body",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )

    if any(tok in body for tok in ("{{", "}}", "{%", "%}", "{#", "#}")):
        jinja_err = _validate_jinja_text(body)
        if jinja_err is not None:
            return _fail(
                fmt,
                reason=jinja_err[0],
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(jinja_err[1],),
            )

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=("prompt_structure_verified",),
    )


def _validate_mdc_template(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.MDC
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="empty_mdc", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_template_bytes:
        return _fail(
            fmt,
            reason="template_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    text, utf8_err = _decode_strict_utf8(data)
    if utf8_err is not None or text is None:
        return _fail(
            fmt,
            reason=utf8_err or "invalid_utf8_encoding",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    lines = text.splitlines()
    metadata, body, fm_err = _parse_frontmatter(lines)
    if fm_err is not None or metadata is None or body is None:
        return _fail(
            fmt,
            reason=f"mdc_{fm_err or 'invalid_frontmatter'}",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if "alwaysApply" in metadata and metadata["alwaysApply"].lower() not in ("true", "false"):
        return _fail(
            fmt,
            reason="mdc_invalid_always_apply_flag",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"alwaysApply={metadata['alwaysApply']!r}",),
        )
    if not body.strip():
        return _fail(
            fmt,
            reason="mdc_empty_body",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    if any(tok in body for tok in ("{{", "}}", "{%", "%}")):
        jinja_err = _validate_jinja_text(body)
        if jinja_err is not None:
            return _fail(
                fmt,
                reason=jinja_err[0],
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(jinja_err[1],),
            )

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=(f"mdc_frontmatter_keys={len(metadata)}",),
    )


# ---------------------------------------------------------------------------
# 2. Tokenizers: .mtok, merges.txt, vocab.json
# ---------------------------------------------------------------------------


def _validate_vocab_json(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.VOCAB_JSON
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="vocab_json_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_tokenizer_bytes:
        return _fail(
            fmt,
            reason="tokenizer_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    text, utf8_err = _decode_strict_utf8(data)
    if utf8_err is not None or text is None:
        return _fail(
            fmt,
            reason=utf8_err or "invalid_utf8_encoding",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except ValueError as exc:
        if str(exc).startswith("duplicate_json_key:"):
            return _fail(
                fmt,
                reason="vocab_json_duplicate_token",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(str(exc),),
            )
        return _fail(
            fmt,
            reason="vocab_json_truncated_or_invalid",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(str(exc),),
        )

    if not isinstance(parsed, dict) or len(parsed) == 0:
        return _fail(
            fmt,
            reason="vocab_json_must_be_non_empty_object",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if len(parsed) > limits.max_vocab_entries:
        return _fail(
            fmt,
            reason="vocab_json_entry_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"entries={len(parsed)} > max_vocab_entries={limits.max_vocab_entries}",),
        )

    seen_ids: set[int] = set()
    n_entries = len(parsed)
    for token, token_id in parsed.items():
        if not isinstance(token, str) or len(token) == 0:
            return _fail(
                fmt,
                reason="vocab_json_empty_token_key",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        if isinstance(token_id, bool) or not isinstance(token_id, int):
            return _fail(
                fmt,
                reason="vocab_json_invalid_token_id_type",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"token={token!r} id={token_id!r}",),
            )
        if token_id < 0 or token_id >= n_entries:
            return _fail(
                fmt,
                reason="vocab_json_token_id_out_of_range",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"token={token!r} id={token_id} expected in [0, {n_entries - 1}]",),
            )
        if token_id in seen_ids:
            return _fail(
                fmt,
                reason="vocab_json_duplicate_token_id",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"duplicate_id={token_id}",),
            )
        seen_ids.add(token_id)

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=(f"vocab_entries={n_entries}",),
    )


def _validate_merges_txt(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.MERGES_TXT
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="merges_txt_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_tokenizer_bytes:
        return _fail(
            fmt,
            reason="tokenizer_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    text, utf8_err = _decode_strict_utf8(data)
    if utf8_err is not None or text is None:
        return _fail(
            fmt,
            reason=utf8_err or "invalid_utf8_encoding",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    lines = text.splitlines()
    if not lines:
        return _fail(
            fmt, reason="merges_txt_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )

    start_idx = 0
    if lines[0].startswith("#"):
        if not lines[0].lower().startswith("#version:"):
            return _fail(
                fmt,
                reason="merges_txt_invalid_header",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"header={lines[0]!r}",),
            )
        start_idx = 1

    merge_lines = lines[start_idx:]
    if not merge_lines:
        return _fail(
            fmt,
            reason="merges_txt_no_rules",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if len(merge_lines) > limits.max_merges_entries:
        return _fail(
            fmt,
            reason="merges_txt_entry_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(
                f"entries={len(merge_lines)} > max_merges_entries={limits.max_merges_entries}",
            ),
        )

    seen_pairs: set[tuple[str, str]] = set()
    for line_no, raw_line in enumerate(merge_lines, start=start_idx + 1):
        parts = raw_line.split(" ")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return _fail(
                fmt,
                reason="merges_txt_invalid_pair_line",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"line={line_no}",),
            )
        pair = (parts[0], parts[1])
        if pair in seen_pairs:
            return _fail(
                fmt,
                reason="merges_txt_duplicate_pair",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"line={line_no} pair={pair!r}",),
            )
        seen_pairs.add(pair)

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=(f"merge_rules={len(seen_pairs)}",),
    )


def _validate_mtok(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.MTOK
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="mtok_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_tokenizer_bytes:
        return _fail(
            fmt,
            reason="tokenizer_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    # Formato binário canônico: b"MTOK" + version(u16) + flags(u16) + vocab_size(u32) + entries
    if data.startswith(MTOK_MAGIC_BYTES):
        if size < 12:
            return _fail(
                fmt,
                reason="mtok_truncated_header",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        version, _flags, vocab_size = struct.unpack_from("<HHI", data, 4)
        if version < 1:
            return _fail(
                fmt,
                reason="mtok_invalid_version",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        if vocab_size == 0 or vocab_size > limits.max_mtok_entries:
            return _fail(
                fmt,
                reason="mtok_vocab_size_out_of_bounds",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"vocab_size={vocab_size}",),
            )
        offset = 12
        seen_tokens: set[str] = set()
        for idx in range(vocab_size):
            if offset + 2 > size:
                return _fail(
                    fmt,
                    reason="mtok_truncated_entry",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                    details=(f"entry_index={idx}",),
                )
            (tok_len,) = struct.unpack_from("<H", data, offset)
            offset += 2
            if tok_len == 0 or offset + tok_len > size:
                return _fail(
                    fmt,
                    reason="mtok_truncated_or_empty_token",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                    details=(f"entry_index={idx} tok_len={tok_len}",),
                )
            try:
                tok = data[offset : offset + tok_len].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return _fail(
                    fmt,
                    reason="mtok_invalid_utf8_token",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                    details=(f"entry_index={idx}",),
                )
            if tok in seen_tokens:
                return _fail(
                    fmt,
                    reason="mtok_duplicate_token",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                    details=(f"entry_index={idx}",),
                )
            seen_tokens.add(tok)
            offset += tok_len

        if offset != size:
            return _fail(
                fmt,
                reason="mtok_trailing_bytes",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"parsed_offset={offset} size={size}",),
            )
        return _ok(
            fmt,
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"mtok_binary_v{version}", f"vocab_size={vocab_size}"),
        )

    # Formato JSON estruturado .mtok
    if data.lstrip().startswith(b"{"):
        text, utf8_err = _decode_strict_utf8(data)
        if utf8_err is not None or text is None:
            return _fail(
                fmt,
                reason=utf8_err or "invalid_utf8_encoding",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        try:
            parsed = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except ValueError:
            return _fail(
                fmt,
                reason="mtok_invalid_json",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        if not isinstance(parsed, dict):
            return _fail(
                fmt,
                reason="mtok_invalid_structure",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        version_val = parsed.get("version")
        if isinstance(version_val, bool) or not isinstance(version_val, int) or version_val < 1:
            return _fail(
                fmt,
                reason="mtok_invalid_version",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        tokens_val = parsed.get("tokens")
        if not isinstance(tokens_val, list) or len(tokens_val) == 0:
            return _fail(
                fmt,
                reason="mtok_missing_or_empty_tokens",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        if len(tokens_val) > limits.max_mtok_entries:
            return _fail(
                fmt,
                reason="mtok_vocab_size_out_of_bounds",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        seen_json_tokens: set[str] = set()
        for item in tokens_val:
            if not isinstance(item, str) or len(item) == 0:
                return _fail(
                    fmt,
                    reason="mtok_invalid_token_entry",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                )
            if item in seen_json_tokens:
                return _fail(
                    fmt,
                    reason="mtok_duplicate_token",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                )
            seen_json_tokens.add(item)
        return _ok(
            fmt,
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"mtok_json_v{version_val}", f"vocab_size={len(seen_json_tokens)}"),
        )

    return _fail(
        fmt,
        reason="mtok_invalid_magic",
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
    )


# ---------------------------------------------------------------------------
# 3. Pesos portáteis: .tflite, .keras, .mlmodel
# ---------------------------------------------------------------------------


def _validate_tflite(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.TFLITE
    sha = _sha256_hex(data)
    size = len(data)
    if size < 8:
        return _fail(
            fmt,
            reason="tflite_truncated_header",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if size > limits.max_weights_bytes:
        return _fail(
            fmt,
            reason="weights_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    if data[4:8] != TFLITE_MAGIC_BYTES:
        return _fail(
            fmt,
            reason="tflite_invalid_magic",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"magic={data[4:8]!r} expected={TFLITE_MAGIC_BYTES!r}",),
        )

    (root_offset,) = struct.unpack_from("<I", data, 0)
    if root_offset < 8 or root_offset + 4 > size:
        return _fail(
            fmt,
            reason="tflite_invalid_root_offset",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"root_offset={root_offset} size={size}",),
        )
    (vtable_rel,) = struct.unpack_from("<i", data, root_offset)
    vtable_offset = root_offset - vtable_rel
    if vtable_offset < 0 or vtable_offset + 4 > size:
        return _fail(
            fmt,
            reason="tflite_invalid_vtable_offset",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"vtable_offset={vtable_offset} size={size}",),
        )
    vtable_size, table_size = struct.unpack_from("<HH", data, vtable_offset)
    if (
        vtable_size < 4
        or vtable_size % 2 != 0
        or vtable_offset + vtable_size > size
        or table_size < 4
        or root_offset + table_size > size
    ):
        return _fail(
            fmt,
            reason="tflite_invalid_flatbuffer_table",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"vtable_size={vtable_size} table_size={table_size}",),
        )

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=("tflite_magic=TFL3", f"root_offset={root_offset}"),
    )


def _contains_embedded_pickle(payload: bytes) -> bool:
    if any(marker in payload for marker in _PICKLE_DANGEROUS_MARKERS):
        return True
    for prefix in _PICKLE_PROTOCOL_PREFIXES:
        if payload.startswith(prefix):
            # Verifica opcode de término STOP ('.') ou invocação GLOBAL/STACK_GLOBAL/REDUCE
            if b"\x93" in payload or b"R" in payload or payload.endswith(b"."):
                return True
    return False


def _keras_config_has_unsafe_lambda(obj: Any) -> bool:
    if isinstance(obj, dict):
        class_name = obj.get("class_name")
        module_name = obj.get("module")
        if isinstance(class_name, str) and class_name.strip().lower() == "lambda":
            return True
        if (
            isinstance(module_name, str)
            and module_name.strip().lower() in FORBIDDEN_KERAS_CONFIG_MODULES
        ):
            return True
        return any(_keras_config_has_unsafe_lambda(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_keras_config_has_unsafe_lambda(item) for item in obj)
    return False


def _validate_keras(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.KERAS
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="keras_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_weights_bytes:
        return _fail(
            fmt,
            reason="weights_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    # Caminho 1: Keras v3 ZIP archive
    if data.startswith(ZIP_MAGIC_BYTES):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                bad_member = zf.testzip()
                if bad_member is not None:
                    return _fail(
                        fmt,
                        reason="keras_corrupted_zip_crc",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                        details=(f"bad_member={bad_member}",),
                    )
                infos = zf.infolist()
                if len(infos) == 0 or len(infos) > limits.max_keras_zip_entries:
                    return _fail(
                        fmt,
                        reason="keras_zip_entry_count_invalid",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                    )
                total_uncompressed = 0
                member_names: set[str] = set()
                for info in infos:
                    name = info.filename
                    if name.startswith("/") or "\\" in name or ".." in Path(name).parts:
                        return _fail(
                            fmt,
                            reason="keras_zip_path_traversal",
                            sha256=sha,
                            size_bytes=size,
                            artifact_name=artifact_name,
                            details=(f"member={name!r}",),
                        )
                    total_uncompressed += info.file_size
                    if total_uncompressed > limits.max_keras_uncompressed_bytes:
                        return _fail(
                            fmt,
                            reason="keras_zip_bomb_limit_exceeded",
                            sha256=sha,
                            size_bytes=size,
                            artifact_name=artifact_name,
                        )
                    suffix = Path(name).suffix.lower()
                    if suffix in FORBIDDEN_KERAS_ARCHIVE_EXTENSIONS:
                        return _fail(
                            fmt,
                            reason="keras_embedded_pickle_forbidden",
                            sha256=sha,
                            size_bytes=size,
                            artifact_name=artifact_name,
                            details=(f"forbidden_member={name!r}",),
                        )
                    member_bytes = zf.read(info)
                    if _contains_embedded_pickle(member_bytes):
                        return _fail(
                            fmt,
                            reason="keras_embedded_pickle_forbidden",
                            sha256=sha,
                            size_bytes=size,
                            artifact_name=artifact_name,
                            details=(f"pickle_payload_in={name!r}",),
                        )
                    if suffix in (".h5", ".hdf5") and not member_bytes.startswith(HDF5_MAGIC_BYTES):
                        return _fail(
                            fmt,
                            reason="keras_invalid_embedded_hdf5",
                            sha256=sha,
                            size_bytes=size,
                            artifact_name=artifact_name,
                            details=(f"member={name!r}",),
                        )
                    member_names.add(name)

                if "config.json" not in member_names:
                    return _fail(
                        fmt,
                        reason="keras_missing_config_json",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                    )
                try:
                    config_obj = json.loads(zf.read("config.json").decode("utf-8", errors="strict"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return _fail(
                        fmt,
                        reason="keras_invalid_config_json",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                    )
                if not isinstance(config_obj, dict):
                    return _fail(
                        fmt,
                        reason="keras_invalid_config_json",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                    )
                if _keras_config_has_unsafe_lambda(config_obj):
                    return _fail(
                        fmt,
                        reason="keras_unsafe_lambda_or_module_forbidden",
                        sha256=sha,
                        size_bytes=size,
                        artifact_name=artifact_name,
                    )
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
            return _fail(
                fmt,
                reason="keras_invalid_zip_archive",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        return _ok(
            fmt,
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=("keras_container=zip",),
        )

    # Caminho 2: Legacy HDF5 Keras model
    if data.startswith(HDF5_MAGIC_BYTES):
        if size < 48:
            return _fail(
                fmt,
                reason="keras_truncated_hdf5_superblock",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        superblock_version = data[8]
        if superblock_version not in (0, 1, 2, 3):
            return _fail(
                fmt,
                reason="keras_invalid_hdf5_superblock_version",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"superblock_version={superblock_version}",),
            )
        if _contains_embedded_pickle(data):
            return _fail(
                fmt,
                reason="keras_embedded_pickle_forbidden",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
            )
        return _ok(
            fmt,
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=("keras_container=hdf5", f"superblock_version={superblock_version}"),
        )

    return _fail(
        fmt,
        reason="keras_invalid_container_magic",
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
    )


def _decode_protobuf_varint(data: bytes, offset: int, end: int) -> tuple[int, int] | None:
    value = 0
    shift = 0
    pos = offset
    for _ in range(10):
        if pos >= end:
            return None
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return value, pos
        shift += 7
    return None


def _validate_protobuf_message(
    data: bytes,
    start: int,
    end: int,
    *,
    limits: PortableArtifactLimits,
    depth: int = 0,
) -> tuple[dict[int, list[tuple[int, Any]]], str | None]:
    if depth > limits.max_protobuf_depth:
        return {}, "mlmodel_protobuf_depth_exceeded"
    fields: dict[int, list[tuple[int, Any]]] = {}
    pos = start
    field_count = 0

    while pos < end:
        field_count += 1
        if field_count > limits.max_protobuf_fields:
            return {}, "mlmodel_protobuf_field_limit_exceeded"
        tag_res = _decode_protobuf_varint(data, pos, end)
        if tag_res is None:
            return {}, "mlmodel_protobuf_truncated_tag"
        tag, pos = tag_res
        field_number = tag >> 3
        wire_type = tag & 0x07
        if field_number == 0:
            return {}, "mlmodel_protobuf_invalid_field_number"

        if wire_type == 0:
            val_res = _decode_protobuf_varint(data, pos, end)
            if val_res is None:
                return {}, "mlmodel_protobuf_truncated_varint"
            val, pos = val_res
            fields.setdefault(field_number, []).append((wire_type, val))
        elif wire_type == 1:
            if pos + 8 > end:
                return {}, "mlmodel_protobuf_truncated_fixed64"
            fields.setdefault(field_number, []).append((wire_type, data[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            len_res = _decode_protobuf_varint(data, pos, end)
            if len_res is None:
                return {}, "mlmodel_protobuf_truncated_length"
            length, pos = len_res
            if pos + length > end:
                return {}, "mlmodel_protobuf_truncated_bytes"
            fields.setdefault(field_number, []).append((wire_type, (pos, pos + length)))
            pos += length
        elif wire_type == 5:
            if pos + 4 > end:
                return {}, "mlmodel_protobuf_truncated_fixed32"
            fields.setdefault(field_number, []).append((wire_type, data[pos : pos + 4]))
            pos += 4
        else:
            return {}, "mlmodel_invalid_protobuf_wire_type"

    return fields, None


def _validate_mlmodel(
    data: bytes,
    *,
    artifact_name: str,
    limits: PortableArtifactLimits,
) -> ValidationVerdict:
    fmt = PortableArtifactFormat.MLMODEL
    sha = _sha256_hex(data)
    size = len(data)
    if size == 0:
        return _fail(
            fmt, reason="mlmodel_empty", sha256=sha, size_bytes=size, artifact_name=artifact_name
        )
    if size > limits.max_weights_bytes:
        return _fail(
            fmt,
            reason="weights_size_limit_exceeded",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    fields, err = _validate_protobuf_message(data, 0, size, limits=limits, depth=0)
    if err is not None:
        return _fail(fmt, reason=err, sha256=sha, size_bytes=size, artifact_name=artifact_name)
    if not fields:
        return _fail(
            fmt,
            reason="mlmodel_empty_protobuf",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    spec_versions = fields.get(1)
    if not spec_versions or spec_versions[0][0] != 0:
        return _fail(
            fmt,
            reason="mlmodel_missing_specification_version",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )
    spec_version = int(spec_versions[0][1])
    if spec_version < 1 or spec_version > 100:
        return _fail(
            fmt,
            reason="mlmodel_invalid_specification_version",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
            details=(f"specificationVersion={spec_version}",),
        )

    # Se campo 2 (`ModelDescription`) estiver presente, validar submensagem protobuf.
    if 2 in fields:
        for wire_type, span in fields[2]:
            if wire_type != 2:
                return _fail(
                    fmt,
                    reason="mlmodel_invalid_description_wire_type",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                )
            sub_start, sub_end = span
            _, sub_err = _validate_protobuf_message(
                data, sub_start, sub_end, limits=limits, depth=1
            )
            if sub_err is not None:
                return _fail(
                    fmt,
                    reason=f"mlmodel_invalid_description:{sub_err}",
                    sha256=sha,
                    size_bytes=size,
                    artifact_name=artifact_name,
                )

    return _ok(
        fmt,
        sha256=sha,
        size_bytes=size,
        artifact_name=artifact_name,
        details=(f"specificationVersion={spec_version}", f"top_level_fields={len(fields)}"),
    )


# ---------------------------------------------------------------------------
# Validador Unificado Fail-Closed
# ---------------------------------------------------------------------------


class UnifiedPortableArtifactValidator:
    """Implementação canônica fail-closed de `PortableArtifactValidator` para os 10 formatos."""

    def __init__(self, *, limits: PortableArtifactLimits | None = None) -> None:
        self.limits = limits if limits is not None else PortableArtifactLimits()

    def validate_bytes(
        self,
        data: bytes,
        *,
        artifact_format: PortableArtifactFormat | None = None,
        artifact_name: str = "",
    ) -> ValidationVerdict:
        """Valida bytes brutos de um artefato portátil em modo fail-closed."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            return _fail(
                artifact_format,
                reason="invalid_bytes_payload",
                sha256="",
                size_bytes=0,
                artifact_name=artifact_name,
            )
        raw = bytes(data)
        sha = _sha256_hex(raw)
        size = len(raw)

        resolved_format = artifact_format
        if resolved_format is None and artifact_name:
            resolved_format = PortableArtifactFormat.from_path(artifact_name)
        if not isinstance(resolved_format, PortableArtifactFormat):
            return _fail(
                None,
                reason="unsupported_or_unknown_artifact_format",
                sha256=sha,
                size_bytes=size,
                artifact_name=artifact_name,
                details=(f"artifact_name={artifact_name!r}",),
            )

        if resolved_format in (PortableArtifactFormat.JINJA, PortableArtifactFormat.J2):
            return _validate_jinja_template(
                raw,
                artifact_format=resolved_format,
                artifact_name=artifact_name,
                limits=self.limits,
            )
        if resolved_format is PortableArtifactFormat.PROMPT:
            return _validate_prompt_template(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.MDC:
            return _validate_mdc_template(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.MTOK:
            return _validate_mtok(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.MERGES_TXT:
            return _validate_merges_txt(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.VOCAB_JSON:
            return _validate_vocab_json(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.TFLITE:
            return _validate_tflite(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.KERAS:
            return _validate_keras(raw, artifact_name=artifact_name, limits=self.limits)
        if resolved_format is PortableArtifactFormat.MLMODEL:
            return _validate_mlmodel(raw, artifact_name=artifact_name, limits=self.limits)

        return _fail(
            None,
            reason="unsupported_or_unknown_artifact_format",
            sha256=sha,
            size_bytes=size,
            artifact_name=artifact_name,
        )

    def validate_path(
        self,
        path: str | Path,
        *,
        artifact_format: PortableArtifactFormat | None = None,
    ) -> ValidationVerdict:
        """Lê e valida um arquivo em disco em modo fail-closed."""
        target = Path(path)
        resolved_format = artifact_format or PortableArtifactFormat.from_path(target)
        if not target.is_file():
            return _fail(
                resolved_format,
                reason="artifact_file_not_found",
                sha256="",
                size_bytes=0,
                artifact_name=target.name,
                details=(f"path={str(target)!r}",),
            )
        data = target.read_bytes()
        return self.validate_bytes(
            data,
            artifact_format=resolved_format,
            artifact_name=target.name,
        )


def validate_portable_artifact(
    data: bytes,
    *,
    artifact_format: PortableArtifactFormat | None = None,
    artifact_name: str = "",
    validator: PortableArtifactValidator | None = None,
    raise_on_failure: bool = True,
) -> ValidationVerdict:
    """Função de conveniência fail-closed para validar um artefato portátil."""
    active_validator: PortableArtifactValidator = (
        validator if validator is not None else UnifiedPortableArtifactValidator()
    )
    verdict = active_validator.validate_bytes(
        data,
        artifact_format=artifact_format,
        artifact_name=artifact_name,
    )
    if raise_on_failure and not verdict.passed:
        raise PortableArtifactValidationError(
            f"Artefato portátil rejeitado ({verdict.artifact_name or verdict.artifact_format}): "
            f"{verdict.reason}",
            verdict=verdict,
        )
    return verdict


def validate_portable_artifact_bundle(
    artifacts: Mapping[str, bytes],
    *,
    validator: PortableArtifactValidator | None = None,
) -> tuple[ValidationVerdict, ...]:
    """Valida um conjunto nomeado de artefatos portáteis em modo fail-closed."""
    if not isinstance(artifacts, Mapping) or len(artifacts) == 0:
        raise PortableArtifactValidationError(
            "Coleção de artefatos portáteis deve ser mapeamento não vazio.",
            reason="empty_portable_artifacts",
        )
    active_validator: PortableArtifactValidator = (
        validator if validator is not None else UnifiedPortableArtifactValidator()
    )
    verdicts: list[ValidationVerdict] = []
    for artifact_name, payload in artifacts.items():
        verdict = active_validator.validate_bytes(payload, artifact_name=artifact_name)
        if not verdict.passed:
            raise PortableArtifactValidationError(
                f"Artefato portátil '{artifact_name}' rejeitado em modo fail-closed: {verdict.reason}",
                verdict=verdict,
            )
        verdicts.append(verdict)
    return tuple(verdicts)


__all__ = [
    "ALLOWED_JINJA_BLOCK_PAIRS",
    "ALLOWED_JINJA_STATEMENT_KEYWORDS",
    "FORBIDDEN_JINJA_DIRECTIVES",
    "FORBIDDEN_JINJA_DUNDERS",
    "FORBIDDEN_JINJA_SYMBOLS",
    "FORBIDDEN_KERAS_ARCHIVE_EXTENSIONS",
    "FORBIDDEN_KERAS_CONFIG_MODULES",
    "HDF5_MAGIC_BYTES",
    "MTOK_MAGIC_BYTES",
    "PORTABLE_ARTIFACT_INVARIANT",
    "PORTABLE_ARTIFACT_VALIDATOR_SCHEMA_VERSION",
    "TFLITE_MAGIC_BYTES",
    "ZIP_MAGIC_BYTES",
    "PortableArtifactFormat",
    "PortableArtifactLimits",
    "PortableArtifactValidationError",
    "PortableArtifactValidator",
    "UnifiedPortableArtifactValidator",
    "ValidationVerdict",
    "validate_portable_artifact",
    "validate_portable_artifact_bundle",
]
