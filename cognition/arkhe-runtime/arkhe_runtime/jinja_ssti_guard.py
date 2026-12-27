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

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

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
_STRING_CONCAT_RE = re.compile(
    r"(['\"])((?:\\.|(?!\1)[^\\])*)\1\s*[~+]\s*(['\"])((?:\\.|(?!\3)[^\\])*)\3"
)
_STMT_TAG_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)")
_FILTER_PIPE_RE = re.compile(r"\|\s*([A-Za-z_][A-Za-z0-9_]*)")
_MAP_ATTR_FILTER_RE = re.compile(
    r"\|\s*(?:map|selectattr|rejectattr)\s*\(\s*['\"]attr['\"]",
    re.IGNORECASE,
)
_IDENTIFIER_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")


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


def _extract_jinja_blocks(
    text: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> list[tuple[str, str]]:
    """Extrai blocos Jinja (`{{ ... }}`, `{% ... %}`, `{# ... #}`) respeitando strings literais."""
    blocks: list[tuple[str, str]] = []
    n = len(text)
    i = 0

    while i < n:
        if text[i] == "{" and i + 1 < n and text[i + 1] in ("{", "%", "#"):
            opener = text[i : i + 2]
            if opener == "{{":
                kind = "expr"
                closer = "}}"
            elif opener == "{%":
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
                    blocks.append((kind, text[i + 2 : j]))
                    i = j + 2
                    found_close = True
                    break
                j += 1

            if not found_close:
                raise JinjaSstiGuardError(
                    f"FAIL_CLOSED: delimitador Jinja '{opener}' não fechado em '{source_name}'.",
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
        i += 1

    return blocks


def _collapse_string_concatenations(expr: str) -> str:
    """Colapsa concatenações literais (`'a' ~ 'b'` / `'a' + 'b'`) para detectar dunders ofuscados."""
    collapsed = expr
    for _ in range(8):
        updated = _STRING_CONCAT_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}",
            collapsed,
        )
        if updated == collapsed:
            break
        collapsed = updated
    return collapsed


def _validate_jinja_block(
    kind: str,
    raw_body: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> None:
    """Aplica todas as regras anti-SSTI fail-closed sobre um bloco Jinja extraído."""
    if kind == "comment":
        return

    body = raw_body.strip()
    if body.startswith(("-", "+")):
        body = body[1:].strip()
    if body.endswith(("-", "+")):
        body = body[:-1].strip()

    if kind == "stmt":
        tag_match = _STMT_TAG_RE.match(body)
        if tag_match:
            tag = tag_match.group(1).lower()
            if tag in policy.forbidden_tags:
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

    collapsed = _collapse_string_concatenations(body)
    dunder_match = _DUNDER_RE.search(collapsed)
    if dunder_match:
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: travessia dunder proibida ({dunder_match.group(0)!r}) detectada em "
            f"'{source_name}'.",
            reason="jinja_ssti_dunder_traversal",
            source_path=source_name,
        )

    if _MAP_ATTR_FILTER_RE.search(body):
        raise JinjaSstiGuardError(
            f"FAIL_CLOSED: filtro dinâmico 'attr' via map/selectattr/rejectattr proibido em "
            f"'{source_name}'.",
            reason="jinja_ssti_forbidden_filter",
            source_path=source_name,
        )

    code_without_strings = _STRING_LITERAL_RE.sub(" '' ", body)

    for flt in _FILTER_PIPE_RE.findall(code_without_strings):
        if flt.lower() in policy.forbidden_filters:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: filtro Jinja proibido '|{flt}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_filter",
                source_path=source_name,
            )

    for ident in _IDENTIFIER_RE.findall(code_without_strings):
        if ident in policy.forbidden_identifiers:
            raise JinjaSstiGuardError(
                f"FAIL_CLOSED: identificador/callable Jinja proibido '{ident}' em '{source_name}'.",
                reason="jinja_ssti_forbidden_identifier",
                source_path=source_name,
            )


def _validate_jinja_content(
    text: str,
    *,
    source_name: str,
    policy: JinjaSstiGuardPolicy,
) -> int:
    """Valida tanto o nome da fonte (se contiver delimitadores Jinja) quanto o conteúdo."""
    if any(tok in source_name for tok in ("{{", "{%", "{#")):
        name_blocks = _extract_jinja_blocks(source_name, source_name=source_name, policy=policy)
        for kind, inner in name_blocks:
            _validate_jinja_block(kind, inner, source_name=source_name, policy=policy)

    blocks = _extract_jinja_blocks(text, source_name=source_name, policy=policy)
    for kind, inner in blocks:
        _validate_jinja_block(kind, inner, source_name=source_name, policy=policy)
    return len(blocks)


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
    block_count = _validate_jinja_content(text, source_name=source_name, policy=effective_policy)
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.JINJA,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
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

    block_count = _validate_jinja_content(text, source_name=source_name, policy=effective_policy)
    frontmatter_keys = tuple(sorted(metadata.keys())) if metadata is not None else ()
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.PROMPT,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
        frontmatter_keys=frontmatter_keys,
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

    block_count = _validate_jinja_content(text, source_name=source_name, policy=effective_policy)
    return TemplatePromptValidationReport(
        source_name=source_name,
        artifact_kind=TemplatePromptArtifactKind.MDC,
        content_sha256=digest,
        byte_length=byte_length,
        jinja_block_count=block_count,
        frontmatter_keys=tuple(sorted(metadata.keys())),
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
