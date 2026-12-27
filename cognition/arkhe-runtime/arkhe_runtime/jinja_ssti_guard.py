"""Guarda fail-closed anti-SSTI para `.jinja`/`.j2` e validação de `.prompt`/`.mdc`.

Escopo exclusivo do PR 1 (`INV-ARKHE-09`):
- Bloqueia vetores de Server-Side Template Injection (SSTI) em templates `.jinja` e `.j2`
  (travessia dunder `__class__`/`__mro__`/`__subclasses__`/`__globals__`/`__builtins__`,
  filtros/callables perigosos como `|attr(...)`, `cycler`, `lipsum`, `namespace`, `eval`,
  `exec`, ofuscação por escapes `\\x5f`/`\\u005f` ou concatenação `~`, tags de inclusão
  `import`/`from`/`include`/`extends`/`call`/`do` e injeção em nomes de arquivos).
- Valida artefatos `.prompt` e `.mdc` (UTF-8 estrito, limite de tamanho, ausência de bytes
  nulos e caracteres BiDi Trojan Source, estrutura de frontmatter YAML em `.mdc` e `.prompt`,
  e aplicação da guarda anti-SSTI sobre blocos Jinja embutidos).
- Não trata tokenizers (`.mtok`, `merges.txt`, `vocab.json`) nem pesos/modelos
  (`.tflite`, `.keras`, `.mlmodel`), que são rejeitados em modo fail-closed (adiados para PR 2).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

try:
    import jinja2 as _jinja2
    from jinja2 import nodes as _jinja2_nodes
except ImportError:  # pragma: no cover - fallback AST Python estrito
    _jinja2 = None  # type: ignore[assignment]
    _jinja2_nodes = None  # type: ignore[assignment]

JINJA_SSTI_GUARD_SCHEMA_VERSION = "arkhe.jinja-ssti-guard.v1"
JINJA_SSTI_GUARD_INVARIANT = "INV-ARKHE-09"

SUPPORTED_JINJA_EXTENSIONS: frozenset[str] = frozenset({".jinja", ".j2"})
SUPPORTED_PROMPT_EXTENSIONS: frozenset[str] = frozenset({".prompt", ".mdc"})
SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS: frozenset[str] = (
    SUPPORTED_JINJA_EXTENSIONS | SUPPORTED_PROMPT_EXTENSIONS
)

DEFAULT_MAX_ARTIFACT_BYTES = 512 * 1024  # 512 KiB
DEFAULT_MAX_JINJA_BLOCKS = 512
DEFAULT_MAX_AST_DEPTH = 24

REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN = "jinja_ssti_dynamic_subscript_forbidden"
REASON_FORBIDDEN_OPERATOR = "jinja_ssti_forbidden_operator"
REASON_FORBIDDEN_CALL = "jinja_ssti_forbidden_call"

DEFAULT_ALLOWED_JINJA_TAGS: frozenset[str] = frozenset(
    {
        "block",
        "elif",
        "else",
        "endblock",
        "endfilter",
        "endfor",
        "endif",
        "endmacro",
        "endraw",
        "endset",
        "endwith",
        "filter",
        "for",
        "if",
        "macro",
        "raw",
        "set",
        "with",
    }
)

DEFAULT_ALLOWED_JINJA_FILTERS: frozenset[str] = frozenset(
    {
        "abs",
        "bool",
        "capitalize",
        "center",
        "d",
        "default",
        "e",
        "escape",
        "first",
        "float",
        "indent",
        "int",
        "last",
        "length",
        "lower",
        "reverse",
        "round",
        "string",
        "striptags",
        "title",
        "to_nice_yaml",
        "tojson",
        "trim",
        "truncate",
        "unique",
        "upper",
        "urlencode",
        "wordcount",
    }
)

DEFAULT_ALLOWED_JINJA_CALLABLES: frozenset[str] = frozenset(
    {
        "abs",
        "bool",
        "float",
        "int",
        "len",
        "max",
        "min",
        "round",
        "str",
        "sum",
    }
)

DEFAULT_ALLOWED_JINJA_METHODS: frozenset[str] = frozenset(
    {
        "capitalize",
        "count",
        "endswith",
        "get",
        "isalnum",
        "isalpha",
        "isdigit",
        "islower",
        "isspace",
        "isupper",
        "items",
        "keys",
        "lower",
        "lstrip",
        "rstrip",
        "startswith",
        "strip",
        "title",
        "upper",
        "values",
    }
)

DEFAULT_FORBIDDEN_JINJA_TAGS: frozenset[str] = frozenset(
    {
        "call",
        "do",
        "extends",
        "from",
        "import",
        "include",
    }
)

DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "breakpoint",
        "builtins",
        "compile",
        "config",
        "cycler",
        "delattr",
        "eval",
        "exec",
        "get_flashed_messages",
        "getattr",
        "globals",
        "importlib",
        "input",
        "joiner",
        "lipsum",
        "locals",
        "namespace",
        "open",
        "os",
        "popen",
        "range",
        "request",
        "self",
        "setattr",
        "subprocess",
        "sys",
        "system",
        "url_for",
        "vars",
    }
)

DEFAULT_FORBIDDEN_JINJA_FILTERS: frozenset[str] = frozenset(
    {
        "attr",
        "format",
    }
)

_BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",  # ARABIC LETTER MARK
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
    }
)

_DUNDER_RE = re.compile(r"__[A-Za-z0-9_]+__")
_ESCAPE_OBFUSCATION_RE = re.compile(
    r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3})"
)
_STRING_LITERAL_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
_STMT_TAG_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)")
_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_JINJA_IS_TEST_RE = re.compile(r"\bis\s+(not\s+)?([A-Za-z_][A-Za-z0-9_]*)\b")

_ALLOWED_JINJA_TESTS: frozenset[str] = frozenset(
    {
        "boolean",
        "defined",
        "divisibleby",
        "eq",
        "even",
        "false",
        "float",
        "ge",
        "gt",
        "in",
        "integer",
        "iterable",
        "le",
        "lower",
        "lt",
        "mapping",
        "ne",
        "none",
        "number",
        "odd",
        "sameas",
        "sequence",
        "string",
        "true",
        "undefined",
        "upper",
    }
)

_FORBIDDEN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "ag_frame",
        "application",
        "cr_frame",
        "f_back",
        "f_builtins",
        "f_globals",
        "f_locals",
        "format",
        "format_map",
        "func_globals",
        "gi_frame",
        "tb_frame",
    }
)

_ALLOWED_BLOCK_PAIRS: dict[str, str] = {
    "block": "endblock",
    "filter": "endfilter",
    "for": "endfor",
    "if": "endif",
    "macro": "endmacro",
    "raw": "endraw",
    "with": "endwith",
}

_ALLOWED_PYTHON_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Expression,
    ast.Constant,
    ast.Name,
    ast.Load,
    ast.Attribute,
    ast.Subscript,
    ast.Slice,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.Call,
    ast.keyword,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.BitOr,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.Is,
    ast.IsNot,
    ast.In,
    ast.NotIn,
)


class TemplatePromptArtifactKind(str, Enum):
    """Tipos de artefato cobertos exclusivamente pela guarda anti-SSTI / prompt (PR 1)."""

    JINJA = "jinja"
    PROMPT = "prompt"
    MDC = "mdc"


class JinjaSstiGuardError(ValueError):
    """Erro fail-closed emitido quando um template `.jinja`/`.j2` ou artefato `.prompt`/`.mdc` é rejeitado."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "jinja_ssti_guard_rejected",
        invariant: str = JINJA_SSTI_GUARD_INVARIANT,
        source_path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant
        self.source_path = source_path


@dataclass(frozen=True)
class JinjaSstiGuardPolicy:
    """Política determinística fechada da guarda anti-SSTI e validação `.prompt`/`.mdc`."""

    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES
    max_jinja_blocks: int = DEFAULT_MAX_JINJA_BLOCKS
    max_ast_depth: int = DEFAULT_MAX_AST_DEPTH
    forbidden_tags: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_TAGS
    allowed_tags: frozenset[str] = DEFAULT_ALLOWED_JINJA_TAGS
    forbidden_identifiers: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS
    forbidden_filters: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_FILTERS
    allowed_filters: frozenset[str] = DEFAULT_ALLOWED_JINJA_FILTERS
    allowed_callables: frozenset[str] = DEFAULT_ALLOWED_JINJA_CALLABLES
    allowed_methods: frozenset[str] = DEFAULT_ALLOWED_JINJA_METHODS
    allow_dynamic_subscript: bool = False
    allow_arbitrary_calls: bool = False
    require_mdc_description: bool = True


@dataclass(frozen=True)
class TemplatePromptValidationReport:
    """Relatório determinístico de validação fail-closed para um artefato `.jinja`/`.j2`/`.prompt`/`.mdc`."""

    source_name: str
    artifact_kind: TemplatePromptArtifactKind
    content_sha256: str
    byte_length: int
    jinja_block_count: int
    frontmatter_keys: tuple[str, ...] = ()
    schema_version: str = JINJA_SSTI_GUARD_SCHEMA_VERSION
    jinja_expression_count: int = 0

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o relatório em dicionário determinístico com chaves ordenadas."""
        return {
            "artifact_kind": self.artifact_kind.value,
            "byte_length": self.byte_length,
            "content_sha256": self.content_sha256,
            "frontmatter_keys": list(self.frontmatter_keys),
            "jinja_block_count": self.jinja_block_count,
            "schema_version": self.schema_version,
            "source_name": self.source_name,
        }


@runtime_checkable
class TemplatePromptGuardProtocol(Protocol):
    """Protocolo canônico para consumidores da guarda anti-SSTI e validação `.prompt`/`.mdc`."""

    policy: JinjaSstiGuardPolicy

    def validate_jinja(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
        policy: JinjaSstiGuardPolicy | None = None,
    ) -> TemplatePromptValidationReport: ...

    def validate_prompt(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
        policy: JinjaSstiGuardPolicy | None = None,
    ) -> TemplatePromptValidationReport: ...

    def validate_mdc(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
        policy: JinjaSstiGuardPolicy | None = None,
    ) -> TemplatePromptValidationReport: ...


def _decode_and_check_hygiene(
    content: str | bytes,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> tuple[str, str, int]:
    """Decodifica UTF-8 estrito, valida tamanho/bytes nulos/BiDi e calcula SHA-256."""
    if isinstance(content, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(content)
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: artefato '{source_name}' contém bytes UTF-8 inválidos: {exc}",
                reason="invalid_utf8_encoding",
                source_path=source_name,
            ) from exc
    elif isinstance(content, str):
        text = content
        raw_bytes = text.encode("utf-8")
    else:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: conteúdo de '{source_name}' deve ser str ou bytes.",
            reason="invalid_artifact_content_type",
            source_path=source_name,
        )

    byte_length = len(raw_bytes)
    if byte_length > policy.max_bytes:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: artefato '{source_name}' excede o limite de {policy.max_bytes} bytes "
            f"({byte_length} bytes).",
            reason="artifact_size_exceeded",
            source_path=source_name,
        )

    if "\x00" in text:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: byte nulo proibido detectado em '{source_name}'.",
            reason="null_byte_forbidden",
            source_path=source_name,
        )

    for ch in text:
        if ch in _BIDI_CONTROL_CHARS:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: caractere de controle BiDi Trojan Source (U+{ord(ch):04X}) "
                f"proibido em '{source_name}'.",
                reason="bidi_control_char_forbidden",
                source_path=source_name,
            )

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return text, digest, byte_length


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _is_numeric_constant_value(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _strip_trim_markers(raw_body: str) -> str:
    body = raw_body.strip()
    if body.startswith(("-", "+")):
        body = body[1:].strip()
    if body.endswith(("-", "+")):
        body = body[:-1].strip()
    return body


def _extract_jinja_blocks(
    text: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> list[tuple[str, str]]:
    """Extrai blocos Jinja (`{{ ... }}`, `{% ... %}`, `{# ... #}`) respeitando strings e `{% raw %}`."""
    blocks: list[tuple[str, str]] = []
    n = len(text)
    i = 0
    in_raw = False

    while i < n:
        if in_raw:
            next_stmt = text.find("{%", i)
            if next_stmt == -1:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: bloco Jinja '{{% raw %}}' sem '{{% endraw %}}' em '{source_name}'.",
                    reason="unclosed_jinja_delimiter",
                    source_path=source_name,
                )
            j = next_stmt + 2
            end_idx = text.find("%}", j)
            if end_idx == -1:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: delimitador Jinja '{{%' não fechado em '{source_name}'.",
                    reason="unclosed_jinja_delimiter",
                    source_path=source_name,
                )
            inner = _strip_trim_markers(text[j:end_idx])
            if inner == "endraw":
                in_raw = False
                blocks.append(("stmt", "endraw"))
            i = end_idx + 2
            continue

        two = text[i : i + 2]
        if two in ("{{", "{%", "{#"):
            if two == "{{":
                kind = "expr"
                closer = "}}"
            elif two == "{%":
                kind = "stmt"
                closer = "%}"
            else:
                kind = "comment"
                closer = "#}"

            j = i + 2
            in_quote: str | None = None
            found_close = False

            while j < n:
                ch = text[j]
                if kind != "comment":
                    if in_quote is not None:
                        if ch == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if ch == in_quote:
                            in_quote = None
                        j += 1
                        continue
                    if ch in ("'", '"'):
                        in_quote = ch
                        j += 1
                        continue

                if text[j : j + 2] == closer:
                    raw_inner = text[i + 2 : j]
                    blocks.append((kind, raw_inner))
                    if kind == "stmt":
                        cleaned = _strip_trim_markers(raw_inner)
                        parts = cleaned.split(None, 1)
                        if parts and parts[0].lower() == "raw":
                            in_raw = True
                    i = j + 2
                    found_close = True
                    break
                j += 1

            if not found_close:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: delimitador Jinja '{two}' não fechado em '{source_name}'.",
                    reason="unclosed_jinja_delimiter",
                    source_path=source_name,
                )

            if len(blocks) > policy.max_jinja_blocks:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: número de blocos Jinja em '{source_name}' excede o limite "
                    f"de {policy.max_jinja_blocks}.",
                    reason="jinja_block_limit_exceeded",
                    source_path=source_name,
                )
            continue

        if two in ("}}", "%}", "#}"):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: delimitador de fechamento Jinja órfão '{two}' em '{source_name}'.",
                reason="unmatched_jinja_delimiter",
                source_path=source_name,
            )
        i += 1

    if in_raw:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: bloco Jinja '{{% raw %}}' sem '{{% endraw %}}' em '{source_name}'.",
            reason="unclosed_jinja_delimiter",
            source_path=source_name,
        )

    return blocks


def _check_block_lexical_hygiene(
    blocks: list[tuple[str, str]],
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    """Valida escapes ofuscados, blocos vazios e tags proibidas antes da análise AST."""
    for kind, raw_body in blocks:
        if kind == "comment":
            continue
        body = _strip_trim_markers(raw_body)
        if not body:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: bloco Jinja vazio em '{source_name}'.",
                reason="jinja_empty_block",
                source_path=source_name,
            )
        if kind == "stmt":
            tag_match = _STMT_TAG_RE.match(body)
            if not tag_match:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: diretiva Jinja malformada em '{source_name}'.",
                    reason="jinja_invalid_syntax",
                    source_path=source_name,
                )
            tag = tag_match.group(1).lower()
            if tag in policy.forbidden_tags or tag not in policy.allowed_tags:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: diretiva Jinja proibida '{tag}' em '{source_name}'.",
                    reason="jinja_ssti_forbidden_tag",
                    source_path=source_name,
                )

        for literal in _STRING_LITERAL_RE.findall(body):
            if _ESCAPE_OBFUSCATION_RE.search(literal):
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: sequência de escape hexadecimal/Unicode/octal proibida em literal "
                    f"Jinja de '{source_name}'.",
                    reason="jinja_ssti_escape_obfuscation",
                    source_path=source_name,
                )


def _try_fold_jinja2_string(node: Any) -> str | None:
    """Dobra concatenações estáticas de literais string na AST real do Jinja2."""
    if _jinja2_nodes is None:
        return None
    if isinstance(node, _jinja2_nodes.Const) and isinstance(node.value, str):
        return node.value
    if isinstance(node, _jinja2_nodes.Concat):
        parts: list[str] = []
        for item in node.nodes:
            folded = _try_fold_jinja2_string(item)
            if folded is None:
                return None
            parts.append(folded)
        return "".join(parts)
    if isinstance(node, _jinja2_nodes.Add):
        left = _try_fold_jinja2_string(node.left)
        right = _try_fold_jinja2_string(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _validate_jinja2_ast_node(
    node: Any,
    *,
    depth: int,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    """Walk determinístico sobre a AST fechada do `jinja2.Environment().parse`."""
    assert _jinja2_nodes is not None
    if depth > policy.max_ast_depth:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: profundidade máxima da AST ({policy.max_ast_depth}) excedida em "
            f"'{source_name}'.",
            reason="jinja_ast_depth_exceeded",
            source_path=source_name,
        )

    forbidden_tag_nodes = (
        _jinja2_nodes.Import,
        _jinja2_nodes.FromImport,
        _jinja2_nodes.Include,
        _jinja2_nodes.Extends,
        _jinja2_nodes.CallBlock,
        _jinja2_nodes.ExprStmt,
    )
    if isinstance(node, forbidden_tag_nodes):
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: diretiva Jinja proibida '{type(node).__name__}' em '{source_name}'.",
            reason="jinja_ssti_forbidden_tag",
            source_path=source_name,
        )

    allowed_nodes = (
        _jinja2_nodes.Template,
        _jinja2_nodes.Output,
        _jinja2_nodes.TemplateData,
        _jinja2_nodes.If,
        _jinja2_nodes.For,
        _jinja2_nodes.Assign,
        _jinja2_nodes.AssignBlock,
        _jinja2_nodes.Block,
        _jinja2_nodes.Macro,
        _jinja2_nodes.With,
        _jinja2_nodes.Scope,
        _jinja2_nodes.FilterBlock,
        _jinja2_nodes.Const,
        _jinja2_nodes.Name,
        _jinja2_nodes.List,
        _jinja2_nodes.Tuple,
        _jinja2_nodes.Dict,
        _jinja2_nodes.Pair,
        _jinja2_nodes.Getattr,
        _jinja2_nodes.Getitem,
        _jinja2_nodes.Slice,
        _jinja2_nodes.Filter,
        _jinja2_nodes.Test,
        _jinja2_nodes.CondExpr,
        _jinja2_nodes.Concat,
        _jinja2_nodes.Add,
        _jinja2_nodes.Sub,
        _jinja2_nodes.Mul,
        _jinja2_nodes.Div,
        _jinja2_nodes.FloorDiv,
        _jinja2_nodes.Mod,
        _jinja2_nodes.Pos,
        _jinja2_nodes.Neg,
        _jinja2_nodes.Not,
        _jinja2_nodes.And,
        _jinja2_nodes.Or,
        _jinja2_nodes.Compare,
        _jinja2_nodes.Operand,
        _jinja2_nodes.Call,
        _jinja2_nodes.Keyword,
    )
    if not isinstance(node, allowed_nodes):
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: nó AST Jinja proibido '{type(node).__name__}' em '{source_name}'.",
            reason="jinja_ssti_forbidden_ast_node",
            source_path=source_name,
        )

    if isinstance(node, _jinja2_nodes.Getattr):
        attr = node.attr
        if _is_dunder(attr):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: travessia dunder proibida ({attr!r}) detectada em '{source_name}'.",
                reason="jinja_ssti_dunder_traversal",
                source_path=source_name,
            )
        _validate_jinja2_ast_node(
            node.node, depth=depth + 1, source_name=source_name, policy=policy
        )
        if attr in policy.forbidden_identifiers:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: identificador/atributo Jinja proibido '.{attr}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_identifier",
                source_path=source_name,
            )
        if attr.startswith("_") or attr in _FORBIDDEN_ATTRIBUTES:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: acesso a atributo proibido '.{attr}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_attribute",
                source_path=source_name,
            )
        return

    if isinstance(node, _jinja2_nodes.Name):
        ident = node.name
        if _is_dunder(ident):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: travessia dunder proibida ({ident!r}) detectada em '{source_name}'.",
                reason="jinja_ssti_dunder_traversal",
                source_path=source_name,
            )
        if ident in policy.forbidden_identifiers:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: identificador/callable Jinja proibido '{ident}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_identifier",
                source_path=source_name,
            )
        return

    if isinstance(node, _jinja2_nodes.Const):
        if isinstance(node.value, str):
            dunder_match = _DUNDER_RE.search(node.value)
            if dunder_match:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) detectada "
                    f"em '{source_name}'.",
                    reason="jinja_ssti_dunder_traversal",
                    source_path=source_name,
                )
        return

    if isinstance(node, _jinja2_nodes.Getitem):
        _validate_jinja2_ast_node(
            node.node, depth=depth + 1, source_name=source_name, policy=policy
        )
        arg = node.arg
        if isinstance(arg, _jinja2_nodes.Const):
            if isinstance(arg.value, str):
                dunder_match = _DUNDER_RE.search(arg.value)
                if dunder_match:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) em "
                        f"subscript de '{source_name}'.",
                        reason="jinja_ssti_dunder_traversal",
                        source_path=source_name,
                    )
                if arg.value.startswith("_") or arg.value in policy.forbidden_identifiers:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: subscript proibido [{arg.value!r}] em '{source_name}'.",
                        reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                        source_path=source_name,
                    )
            elif isinstance(arg.value, int) and not isinstance(arg.value, bool):
                pass
            elif not policy.allow_dynamic_subscript:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: índice de subscript não-constante/inseguro proibido em "
                    f"'{source_name}'.",
                    reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                    source_path=source_name,
                )
        elif not policy.allow_dynamic_subscript:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: subscript dinâmico proibido em '{source_name}'.",
                reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                source_path=source_name,
            )
        else:
            _validate_jinja2_ast_node(arg, depth=depth + 1, source_name=source_name, policy=policy)
        return

    if isinstance(node, (_jinja2_nodes.Mod, _jinja2_nodes.Mul)):
        _validate_jinja2_ast_node(
            node.left, depth=depth + 1, source_name=source_name, policy=policy
        )
        _validate_jinja2_ast_node(
            node.right, depth=depth + 1, source_name=source_name, policy=policy
        )
        both_numeric = (
            isinstance(node.left, _jinja2_nodes.Const)
            and _is_numeric_constant_value(node.left.value)
            and isinstance(node.right, _jinja2_nodes.Const)
            and _is_numeric_constant_value(node.right.value)
        )
        if not both_numeric:
            op_sym = "%" if isinstance(node, _jinja2_nodes.Mod) else "*"
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: operador '{op_sym}' sobre strings/expressões dinâmicas proibido em "
                f"'{source_name}'.",
                reason=REASON_FORBIDDEN_OPERATOR,
                source_path=source_name,
            )
        return

    if isinstance(node, _jinja2_nodes.Filter):
        flt = node.name.lower()
        if (
            flt.startswith("_")
            or flt in policy.forbidden_filters
            or flt not in policy.allowed_filters
        ):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: filtro Jinja proibido '|{node.name}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )
        for child in node.iter_child_nodes():
            _validate_jinja2_ast_node(
                child, depth=depth + 1, source_name=source_name, policy=policy
            )
        return

    if isinstance(node, _jinja2_nodes.Test):
        test_name = node.name.lower()
        if test_name not in _ALLOWED_JINJA_TESTS:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: teste Jinja proibido 'is {node.name}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )
        for child in node.iter_child_nodes():
            _validate_jinja2_ast_node(
                child, depth=depth + 1, source_name=source_name, policy=policy
            )
        return

    if isinstance(node, _jinja2_nodes.Call):
        for child in node.iter_child_nodes():
            _validate_jinja2_ast_node(
                child, depth=depth + 1, source_name=source_name, policy=policy
            )
        if not policy.allow_arbitrary_calls:
            if node.dyn_args is not None or node.dyn_kwargs is not None:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: chamada com argumentos dinâmicos proibida em '{source_name}'.",
                    reason=REASON_FORBIDDEN_CALL,
                    source_path=source_name,
                )
            target = node.node
            if isinstance(target, _jinja2_nodes.Name):
                if target.name not in policy.allowed_callables:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: chamada de função não permitida '{target.name}()' em "
                        f"'{source_name}'.",
                        reason=REASON_FORBIDDEN_CALL,
                        source_path=source_name,
                    )
            elif isinstance(target, _jinja2_nodes.Getattr):
                if target.attr not in policy.allowed_methods:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: chamada de método não permitida '.{target.attr}()' em "
                        f"'{source_name}'.",
                        reason=REASON_FORBIDDEN_CALL,
                        source_path=source_name,
                    )
            else:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: chamada dinâmica sobre alvo não permitido em '{source_name}'.",
                    reason=REASON_FORBIDDEN_CALL,
                    source_path=source_name,
                )
        return

    for child in node.iter_child_nodes():
        _validate_jinja2_ast_node(child, depth=depth + 1, source_name=source_name, policy=policy)

    if isinstance(node, (_jinja2_nodes.Concat, _jinja2_nodes.Add)):
        folded = _try_fold_jinja2_string(node)
        if folded is not None:
            dunder_match = _DUNDER_RE.search(folded)
            if dunder_match:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) detectada "
                    f"em concatenação de '{source_name}'.",
                    reason="jinja_ssti_dunder_traversal",
                    source_path=source_name,
                )


def _normalize_jinja_expr_for_python_ast(expr: str, *, source_name: str) -> str:
    """Normaliza `~` e testes `is [not] <test>` fora de literais string para análise AST Python."""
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
    normalized = "".join(out)

    # Valida e normaliza testes Jinja (`x is defined`, `x is not none`, etc.) fora de strings.
    segments: list[str] = []
    pos = 0
    for match in _STRING_LITERAL_RE.finditer(normalized):
        code_part = normalized[pos : match.start()]
        segments.append(_replace_jinja_is_tests(code_part, source_name=source_name))
        segments.append(match.group(0))
        pos = match.end()
    segments.append(_replace_jinja_is_tests(normalized[pos:], source_name=source_name))
    return "".join(segments)


def _replace_jinja_is_tests(code_segment: str, *, source_name: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        is_not = bool(m.group(1))
        test_name = m.group(2)
        if test_name.lower() not in _ALLOWED_JINJA_TESTS:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: teste Jinja proibido 'is {test_name}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )
        return "!= None" if is_not else "== None"

    return _JINJA_IS_TEST_RE.sub(_sub, code_segment)


def _try_fold_python_ast_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _try_fold_python_ast_string(node.left)
        right = _try_fold_python_ast_string(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _validate_python_ast_node(
    node: ast.AST,
    *,
    depth: int,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    """Fallback estrito baseado em AST Python quando `jinja2` não estiver disponível."""
    if depth > policy.max_ast_depth:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: profundidade máxima da AST ({policy.max_ast_depth}) excedida em "
            f"'{source_name}'.",
            reason="jinja_ast_depth_exceeded",
            source_path=source_name,
        )
    if not isinstance(node, _ALLOWED_PYTHON_AST_NODES):
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: nó AST proibido '{type(node).__name__}' em '{source_name}'.",
            reason="jinja_ssti_forbidden_ast_node",
            source_path=source_name,
        )

    if isinstance(node, ast.Attribute):
        attr = node.attr
        if _is_dunder(attr):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: travessia dunder proibida ({attr!r}) detectada em '{source_name}'.",
                reason="jinja_ssti_dunder_traversal",
                source_path=source_name,
            )
        _validate_python_ast_node(
            node.value, depth=depth + 1, source_name=source_name, policy=policy
        )
        if attr in policy.forbidden_identifiers:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: identificador/atributo Jinja proibido '.{attr}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_identifier",
                source_path=source_name,
            )
        if attr.startswith("_") or attr in _FORBIDDEN_ATTRIBUTES:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: acesso a atributo proibido '.{attr}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_attribute",
                source_path=source_name,
            )
        return

    if isinstance(node, ast.Name):
        ident = node.id
        if _is_dunder(ident):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: travessia dunder proibida ({ident!r}) detectada em '{source_name}'.",
                reason="jinja_ssti_dunder_traversal",
                source_path=source_name,
            )
        if ident in policy.forbidden_identifiers:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: identificador/callable Jinja proibido '{ident}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_identifier",
                source_path=source_name,
            )
        return

    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            dunder_match = _DUNDER_RE.search(node.value)
            if dunder_match:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) detectada "
                    f"em '{source_name}'.",
                    reason="jinja_ssti_dunder_traversal",
                    source_path=source_name,
                )
        return

    if isinstance(node, ast.Subscript):
        _validate_python_ast_node(
            node.value, depth=depth + 1, source_name=source_name, policy=policy
        )
        slc = node.slice
        if isinstance(slc, ast.Constant):
            if isinstance(slc.value, str):
                dunder_match = _DUNDER_RE.search(slc.value)
                if dunder_match:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) em "
                        f"subscript de '{source_name}'.",
                        reason="jinja_ssti_dunder_traversal",
                        source_path=source_name,
                    )
                if slc.value.startswith("_") or slc.value in policy.forbidden_identifiers:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: subscript proibido [{slc.value!r}] em '{source_name}'.",
                        reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                        source_path=source_name,
                    )
            elif isinstance(slc.value, int) and not isinstance(slc.value, bool):
                pass
            elif not policy.allow_dynamic_subscript:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: índice de subscript inseguro proibido em '{source_name}'.",
                    reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                    source_path=source_name,
                )
        elif not policy.allow_dynamic_subscript:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: subscript dinâmico proibido em '{source_name}'.",
                reason=REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN,
                source_path=source_name,
            )
        else:
            _validate_python_ast_node(slc, depth=depth + 1, source_name=source_name, policy=policy)
        return

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        _validate_python_ast_node(
            node.left, depth=depth + 1, source_name=source_name, policy=policy
        )
        right = node.right
        filter_name: str | None = None
        filter_args: list[ast.AST] = []
        if isinstance(right, ast.Name):
            filter_name = right.id
        elif isinstance(right, ast.Call) and isinstance(right.func, ast.Name):
            filter_name = right.func.id
            filter_args = [*right.args, *(kw.value for kw in right.keywords)]
        if filter_name is None:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: filtro Jinja inválido/dinâmico em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )
        flt = filter_name.lower()
        if (
            flt.startswith("_")
            or flt in policy.forbidden_filters
            or flt not in policy.allowed_filters
        ):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: filtro Jinja proibido '|{filter_name}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )
        for arg_node in filter_args:
            _validate_python_ast_node(
                arg_node, depth=depth + 1, source_name=source_name, policy=policy
            )
        return

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Mult)):
        _validate_python_ast_node(
            node.left, depth=depth + 1, source_name=source_name, policy=policy
        )
        _validate_python_ast_node(
            node.right, depth=depth + 1, source_name=source_name, policy=policy
        )
        both_numeric = (
            isinstance(node.left, ast.Constant)
            and _is_numeric_constant_value(node.left.value)
            and isinstance(node.right, ast.Constant)
            and _is_numeric_constant_value(node.right.value)
        )
        if not both_numeric:
            op_sym = "%" if isinstance(node.op, ast.Mod) else "*"
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: operador '{op_sym}' sobre strings/expressões dinâmicas proibido em "
                f"'{source_name}'.",
                reason=REASON_FORBIDDEN_OPERATOR,
                source_path=source_name,
            )
        return

    if isinstance(node, ast.Call):
        for child in ast.iter_child_nodes(node):
            _validate_python_ast_node(
                child, depth=depth + 1, source_name=source_name, policy=policy
            )
        if not policy.allow_arbitrary_calls:
            if isinstance(node.func, ast.Name):
                if node.func.id not in policy.allowed_callables:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: chamada de função não permitida '{node.func.id}()' em "
                        f"'{source_name}'.",
                        reason=REASON_FORBIDDEN_CALL,
                        source_path=source_name,
                    )
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr not in policy.allowed_methods:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: chamada de método não permitida '.{node.func.attr}()' em "
                        f"'{source_name}'.",
                        reason=REASON_FORBIDDEN_CALL,
                        source_path=source_name,
                    )
            else:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: chamada dinâmica sobre alvo não permitido em '{source_name}'.",
                    reason=REASON_FORBIDDEN_CALL,
                    source_path=source_name,
                )
        return

    for child in ast.iter_child_nodes(node):
        _validate_python_ast_node(child, depth=depth + 1, source_name=source_name, policy=policy)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        folded = _try_fold_python_ast_string(node)
        if folded is not None:
            dunder_match = _DUNDER_RE.search(folded)
            if dunder_match:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) detectada "
                    f"em concatenação de '{source_name}'.",
                    reason="jinja_ssti_dunder_traversal",
                    source_path=source_name,
                )


def _validate_python_ast_expression(
    expr: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    normalized = _normalize_jinja_expr_for_python_ast(expr.strip(), source_name=source_name)
    if not normalized:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: expressão Jinja vazia em '{source_name}'.",
            reason="jinja_empty_block",
            source_path=source_name,
        )
    try:
        tree = ast.parse(normalized, mode="eval")
    except SyntaxError as exc:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: sintaxe inválida em expressão Jinja de '{source_name}': {exc.msg}.",
            reason="jinja_invalid_syntax",
            source_path=source_name,
        ) from exc
    _validate_python_ast_node(tree, depth=0, source_name=source_name, policy=policy)


def _validate_blocks_python_ast(
    blocks: list[tuple[str, str]],
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    """Valida blocos Jinja via fallback AST Python estrito com balanceamento de blocos."""
    block_stack: list[str] = []
    for kind, raw_body in blocks:
        if kind == "comment":
            continue
        body = _strip_trim_markers(raw_body)
        if kind == "expr":
            _validate_python_ast_expression(body, source_name=source_name, policy=policy)
            continue

        parts = body.split(None, 1)
        keyword = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if keyword in _ALLOWED_BLOCK_PAIRS:
            block_stack.append(keyword)
        elif keyword in _ALLOWED_BLOCK_PAIRS.values():
            if not block_stack or _ALLOWED_BLOCK_PAIRS[block_stack[-1]] != keyword:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: fechamento de bloco '{keyword}' sem abertura correspondente em "
                    f"'{source_name}'.",
                    reason="jinja_unbalanced_block",
                    source_path=source_name,
                )
            block_stack.pop()
        elif keyword == "endset":
            if not block_stack or block_stack[-1] != "set":
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: fechamento 'endset' sem 'set' correspondente em '{source_name}'.",
                    reason="jinja_unbalanced_block",
                    source_path=source_name,
                )
            block_stack.pop()

        if keyword in ("if", "elif"):
            if not rest:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: diretiva '{keyword}' exige condição em '{source_name}'.",
                    reason="jinja_invalid_syntax",
                    source_path=source_name,
                )
            _validate_python_ast_expression(rest, source_name=source_name, policy=policy)
        elif keyword == "for":
            if " in " not in rest:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: diretiva 'for' exige cláusula 'in' em '{source_name}'.",
                    reason="jinja_invalid_syntax",
                    source_path=source_name,
                )
            target_part, iter_part = rest.split(" in ", 1)
            _validate_python_ast_expression(
                target_part.strip(), source_name=source_name, policy=policy
            )
            _validate_python_ast_expression(
                iter_part.strip(), source_name=source_name, policy=policy
            )
        elif keyword == "set":
            if "=" in rest:
                lhs, rhs = rest.split("=", 1)
                _validate_python_ast_expression(lhs.strip(), source_name=source_name, policy=policy)
                _validate_python_ast_expression(rhs.strip(), source_name=source_name, policy=policy)
            else:
                if not rest:
                    raise JinjaSstiGuardError(
                        f"FAIL_CLOSED: diretiva 'set' exige identificador em '{source_name}'.",
                        reason="jinja_invalid_syntax",
                        source_path=source_name,
                    )
                block_stack.append("set")
                _validate_python_ast_expression(rest, source_name=source_name, policy=policy)
        elif keyword == "filter":
            if not rest:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: diretiva 'filter' vazia em '{source_name}'.",
                    reason="jinja_invalid_syntax",
                    source_path=source_name,
                )
            flt_name = rest.split("(", 1)[0].strip().lower()
            if (
                flt_name.startswith("_")
                or flt_name in policy.forbidden_filters
                or flt_name not in policy.allowed_filters
            ):
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: filtro Jinja proibido '{flt_name}' em '{source_name}'.",
                    reason="jinja_ssti_forbidden_filter",
                    source_path=source_name,
                )
        elif keyword == "with" and rest:
            for assignment in rest.split(","):
                if "=" in assignment:
                    lhs, rhs = assignment.split("=", 1)
                    _validate_python_ast_expression(
                        lhs.strip(), source_name=source_name, policy=policy
                    )
                    _validate_python_ast_expression(
                        rhs.strip(), source_name=source_name, policy=policy
                    )

    if block_stack:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: bloco(s) Jinja abertos sem fechamento ({', '.join(block_stack)}) em "
            f"'{source_name}'.",
            reason="jinja_unbalanced_block",
            source_path=source_name,
        )


def _validate_single_jinja_text(
    text: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
    use_jinja2_parser: bool = True,
) -> tuple[int, int]:
    """Valida um texto Jinja usando AST real do Jinja2 (quando disponível) ou fallback AST Python."""
    blocks = _extract_jinja_blocks(text, source_name=source_name, policy=policy)
    if not blocks:
        return 0, 0

    _check_block_lexical_hygiene(blocks, source_name=source_name, policy=policy)

    if use_jinja2_parser and _jinja2 is not None and _jinja2_nodes is not None:
        env = _jinja2.Environment(autoescape=False)  # noqa: S701 - apenas parse AST estático, sem render
        try:
            ast_tree = env.parse(text)
        except _jinja2.TemplateSyntaxError as exc:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: sintaxe Jinja inválida em '{source_name}': {exc.message}.",
                reason="jinja_invalid_syntax",
                source_path=source_name,
            ) from exc
        _validate_jinja2_ast_node(ast_tree, depth=0, source_name=source_name, policy=policy)
    else:
        _validate_blocks_python_ast(blocks, source_name=source_name, policy=policy)

    expr_count = sum(1 for kind, _ in blocks if kind == "expr")
    return len(blocks), expr_count


def _validate_jinja_content(
    text: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
    use_jinja2_parser: bool = True,
) -> tuple[int, int]:
    """Valida tanto o nome da fonte (se contiver delimitadores Jinja) quanto o conteúdo."""
    if any(tok in source_name for tok in ("{{", "{%", "{#", "}}", "%}", "#}")):
        _validate_single_jinja_text(
            source_name,
            source_name=source_name,
            policy=policy,
            use_jinja2_parser=use_jinja2_parser,
        )

    return _validate_single_jinja_text(
        text,
        source_name=source_name,
        policy=policy,
        use_jinja2_parser=use_jinja2_parser,
    )


def _parse_scalar_yaml_value(raw: str) -> Any:
    cleaned = raw.strip()
    if cleaned == "":
        return ""
    lowered = cleaned.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if (cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2) or (
        cleaned.startswith("'") and cleaned.endswith("'") and len(cleaned) >= 2
    ):
        return cleaned[1:-1]
    if cleaned.startswith("[") and cleaned.endswith("]"):
        inner = cleaned[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar_yaml_value(part) for part in inner.split(",")]
    return cleaned


def _parse_optional_frontmatter(
    text: str,
    *,
    source_name: str,
) -> tuple[dict[str, Any] | None, str]:
    """Extrai frontmatter YAML delimitado por `---` sem dependências externas."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text

    closing_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing_idx = idx
            break

    if closing_idx is None:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: frontmatter YAML iniciado com '---' sem delimitador de fechamento em "
            f"'{source_name}'.",
            reason="unclosed_frontmatter",
            source_path=source_name,
        )

    metadata: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in lines[1:closing_idx]:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key is not None:
            existing = metadata[current_list_key]
            if not isinstance(existing, list):
                existing = []
                metadata[current_list_key] = existing
            existing.append(_parse_scalar_yaml_value(stripped[2:]))
            continue

        match = _FRONTMATTER_KEY_RE.match(stripped)
        if not match:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: sintaxe inválida no frontmatter YAML de '{source_name}': "
                f"{raw_line!r}.",
                reason="invalid_frontmatter_syntax",
                source_path=source_name,
            )
        key, raw_val = match.group(1), match.group(2).strip()
        if raw_val == "":
            metadata[key] = []
            current_list_key = key
        else:
            metadata[key] = _parse_scalar_yaml_value(raw_val)
            current_list_key = None

    body = "\n".join(lines[closing_idx + 1 :])
    return metadata, body


def validate_jinja_template(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed o conteúdo de um template `.jinja` ou `.j2` contra SSTI."""
    effective_policy = policy or JinjaSstiGuardPolicy()
    text, digest, byte_length = _decode_and_check_hygiene(
        content, source_name=source_name, policy=effective_policy
    )
    block_count, expr_count = _validate_jinja_content(
        text, source_name=source_name, policy=effective_policy
    )
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.JINJA,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
        jinja_expression_count=expr_count,
    )


def validate_prompt_artifact(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed um artefato `.prompt` (UTF-8, frontmatter opcional e anti-SSTI)."""
    effective_policy = policy or JinjaSstiGuardPolicy()
    text, digest, byte_length = _decode_and_check_hygiene(
        content, source_name=source_name, policy=effective_policy
    )
    if not text.strip():
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: artefato '.prompt' vazio em '{source_name}'.",
            reason="empty_artifact_content",
            source_path=source_name,
        )

    metadata, body = _parse_optional_frontmatter(text, source_name=source_name)
    if not body.strip():
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: corpo do artefato '.prompt' vazio após frontmatter em '{source_name}'.",
            reason="empty_artifact_content",
            source_path=source_name,
        )

    block_count, expr_count = _validate_jinja_content(
        text, source_name=source_name, policy=effective_policy
    )
    frontmatter_keys = tuple(sorted(metadata.keys())) if metadata is not None else ()
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.PROMPT,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
        frontmatter_keys=frontmatter_keys,
        jinja_expression_count=expr_count,
    )


def validate_mdc_artifact(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed um artefato `.mdc` (frontmatter YAML estrito, corpo e anti-SSTI)."""
    effective_policy = policy or JinjaSstiGuardPolicy()
    text, digest, byte_length = _decode_and_check_hygiene(
        content, source_name=source_name, policy=effective_policy
    )
    metadata, body = _parse_optional_frontmatter(text, source_name=source_name)
    if metadata is None:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: artefato '.mdc' exige frontmatter YAML delimitado por '---' em "
            f"'{source_name}'.",
            reason="missing_mdc_frontmatter",
            source_path=source_name,
        )

    if effective_policy.require_mdc_description:
        desc = metadata.get("description")
        if not isinstance(desc, str) or not desc.strip():
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: artefato '.mdc' exige campo 'description' não vazio no frontmatter "
                f"em '{source_name}'.",
                reason="missing_mdc_description",
                source_path=source_name,
            )

    if "alwaysApply" in metadata and not isinstance(metadata["alwaysApply"], bool):
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: campo 'alwaysApply' em '{source_name}' deve ser booleano (true/false); "
            f"recebido {metadata['alwaysApply']!r}.",
            reason="invalid_mdc_always_apply",
            source_path=source_name,
        )

    if "globs" in metadata:
        globs_val = metadata["globs"]
        valid_str = isinstance(globs_val, str) and bool(globs_val.strip())
        valid_list = (
            isinstance(globs_val, list)
            and len(globs_val) > 0
            and all(isinstance(item, str) and bool(item.strip()) for item in globs_val)
        )
        if not (valid_str or valid_list):
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: campo 'globs' inválido em '{source_name}': {globs_val!r}.",
                reason="invalid_mdc_globs",
                source_path=source_name,
            )

    if not body.strip():
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: corpo Markdown de '.mdc' vazio após frontmatter em '{source_name}'.",
            reason="empty_mdc_body",
            source_path=source_name,
        )

    block_count, expr_count = _validate_jinja_content(
        text, source_name=source_name, policy=effective_policy
    )
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.MDC,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
        frontmatter_keys=tuple(sorted(metadata.keys())),
        jinja_expression_count=expr_count,
    )


def validate_template_or_prompt_file(
    path: Path | str,
    *,
    policy: JinjaSstiGuardPolicy | None = None,
    relative_to: Path | str | None = None,
) -> TemplatePromptValidationReport:
    """Valida um arquivo em disco exclusivamente com extensão `.jinja`, `.j2`, `.prompt` ou `.mdc`."""
    file_path = Path(path)
    if relative_to is not None:
        try:
            source_name = file_path.resolve().relative_to(Path(relative_to).resolve()).as_posix()
        except ValueError:
            source_name = file_path.as_posix()
    else:
        source_name = file_path.as_posix()

    if not file_path.is_file():
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: artefato de template/prompt não encontrado em '{source_name}'.",
            reason="artifact_not_found",
            source_path=source_name,
        )

    suffix = file_path.suffix.lower()
    if suffix not in SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: extensão '{suffix or file_path.name}' fora do escopo da guarda "
            f"anti-SSTI/prompt (aceitas apenas {sorted(SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS)}).",
            reason="unsupported_artifact_extension",
            source_path=source_name,
        )

    raw_bytes = file_path.read_bytes()
    if suffix in SUPPORTED_JINJA_EXTENSIONS:
        return validate_jinja_template(raw_bytes, source_name=source_name, policy=policy)
    if suffix == ".prompt":
        return validate_prompt_artifact(raw_bytes, source_name=source_name, policy=policy)
    return validate_mdc_artifact(raw_bytes, source_name=source_name, policy=policy)


def validate_template_tree(
    root_dir: Path | str,
    *,
    policy: JinjaSstiGuardPolicy | None = None,
    allow_empty: bool = False,
) -> tuple[TemplatePromptValidationReport, ...]:
    """Percorre e valida todos os arquivos `.jinja`, `.j2`, `.prompt` e `.mdc` sob `root_dir`."""
    root = Path(root_dir)
    if not root.is_dir():
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: diretório de templates inexistente: '{root.as_posix()}'.",
            reason="template_tree_not_found",
            source_path=root.as_posix(),
        )

    candidates = sorted(
        (
            p
            for p in root.rglob("*")
            if p.is_file() and p.suffix.lower() in SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS
        ),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    if not candidates and not allow_empty:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: nenhum artefato {sorted(SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS)} "
            f"encontrado em '{root.as_posix()}'.",
            reason="empty_template_tree",
            source_path=root.as_posix(),
        )

    return tuple(
        validate_template_or_prompt_file(item, policy=policy, relative_to=root)
        for item in candidates
    )


def compute_prompt_bundle_sha256(
    reports: Iterable[TemplatePromptValidationReport],
) -> str:
    """Calcula o digest SHA-256 canônico e determinístico de um conjunto de relatórios validados."""
    items = list(reports)
    if not items:
        raise JinjaSstiGuardError(
            "FAIL_CLOSED: conjunto de relatórios de templates/prompts não pode ser vazio.",
            reason="empty_prompt_bundle_reports",
        )
    for item in items:
        if not isinstance(item, TemplatePromptValidationReport):
            raise JinjaSstiGuardError(
                "FAIL_CLOSED: todos os itens devem ser instâncias de TemplatePromptValidationReport.",
                reason="invalid_validation_report",
            )
    ordered = sorted(
        (item.to_canonical_dict() for item in items),
        key=lambda entry: entry["source_name"],
    )
    canonical = json.dumps(
        {
            "artifacts": ordered,
            "schema_version": JINJA_SSTI_GUARD_SCHEMA_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


__all__ = [
    "DEFAULT_ALLOWED_JINJA_CALLABLES",
    "DEFAULT_ALLOWED_JINJA_FILTERS",
    "DEFAULT_ALLOWED_JINJA_METHODS",
    "DEFAULT_ALLOWED_JINJA_TAGS",
    "DEFAULT_FORBIDDEN_JINJA_FILTERS",
    "DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS",
    "DEFAULT_FORBIDDEN_JINJA_TAGS",
    "DEFAULT_MAX_ARTIFACT_BYTES",
    "DEFAULT_MAX_AST_DEPTH",
    "DEFAULT_MAX_JINJA_BLOCKS",
    "JINJA_SSTI_GUARD_INVARIANT",
    "JINJA_SSTI_GUARD_SCHEMA_VERSION",
    "REASON_DYNAMIC_SUBSCRIPT_FORBIDDEN",
    "REASON_FORBIDDEN_CALL",
    "REASON_FORBIDDEN_OPERATOR",
    "SUPPORTED_JINJA_EXTENSIONS",
    "SUPPORTED_PROMPT_EXTENSIONS",
    "SUPPORTED_TEMPLATE_PROMPT_EXTENSIONS",
    "JinjaSstiGuardError",
    "JinjaSstiGuardPolicy",
    "TemplatePromptArtifactKind",
    "TemplatePromptGuardProtocol",
    "TemplatePromptValidationReport",
    "compute_prompt_bundle_sha256",
    "validate_jinja_template",
    "validate_mdc_artifact",
    "validate_prompt_artifact",
    "validate_template_or_prompt_file",
    "validate_template_tree",
]
