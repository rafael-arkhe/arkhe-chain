"""Contrato e implementação fail-closed de validação de artefatos de IA e bloqueio de pickle.

Define tipos, políticas, exceções, protocolos e validadores determinísticos (`INV-ARKHE-09`) para:
1. Templates: `.jinja`/`.j2` (proteção anti-SSTI por sandbox/AST) e `.prompt`/`.mdc` (estrutura).
2. Tokenizers: `.mtok`, `merges.txt` e `vocab.json` (consistência e limites de tamanho).
3. Pesos portáteis: `.tflite`, `.keras` e `.mlmodel` (cabeçalho/magic e integridade).
4. Bloqueio fail-closed contra desserialização insegura de `.pkl`/`.pickle` (por extensão e por
   magic bytes dos protocolos pickle 0–5).
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import pickletools
import re
import struct
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

ARTIFACT_SECURITY_SCHEMA_VERSION = "arkhe.artifact-security-validation.v1"
ARTIFACT_SECURITY_INVARIANT = "INV-ARKHE-09"

DEFAULT_MAX_TEMPLATE_BYTES = 256 * 1024
DEFAULT_MAX_TEMPLATE_EXPRESSIONS = 256
DEFAULT_MAX_TEMPLATE_AST_DEPTH = 24
DEFAULT_MAX_TOKENIZER_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_VOCAB_SIZE = 512_000
DEFAULT_MAX_MERGES_COUNT = 512_000
DEFAULT_MAX_PORTABLE_WEIGHT_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_MEMBERS = 256
DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024

FORBIDDEN_PICKLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pkl",
        ".pickle",
        ".dill",
        ".joblib",
        ".cloudpickle",
    }
)

FORBIDDEN_ARCHIVE_MEMBER_EXTENSIONS: frozenset[str] = FORBIDDEN_PICKLE_EXTENSIONS | frozenset(
    {
        ".py",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".sh",
    }
)

PICKLE_PROTOCOL_2_TO_5_MAGICS: dict[int, bytes] = {
    2: b"\x80\x02",
    3: b"\x80\x03",
    4: b"\x80\x04",
    5: b"\x80\x05",
}

NUMPY_NPY_MAGIC = b"\x93NUMPY"

FORBIDDEN_SSTI_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "__class__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__mro__",
        "__bases__",
        "__base__",
        "__init__",
        "__new__",
        "__dict__",
        "__import__",
        "__getattribute__",
        "__getattr__",
        "__setattr__",
        "__delattr__",
        "__code__",
        "__closure__",
        "__func__",
        "__self__",
        "__module__",
        "__loader__",
        "__spec__",
        "__reduce__",
        "__reduce_ex__",
        "__wrapped__",
        "func_globals",
        "gi_frame",
        "cr_frame",
        "ag_frame",
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_back",
        "tb_frame",
        "os",
        "sys",
        "subprocess",
        "builtins",
        "importlib",
        "shutil",
        "socket",
        "ctypes",
        "pickle",
        "marshal",
        "posix",
        "nt",
        "pty",
        "commands",
        "popen",
        "eval",
        "exec",
        "compile",
        "open",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "dir",
        "type",
        "object",
        "breakpoint",
        "input",
        "cycler",
        "joiner",
        "namespace",
        "lipsum",
        "request",
        "config",
        "self",
        "url_for",
        "get_flashed_messages",
        "session",
        "application",
    }
)

FORBIDDEN_JINJA_TAGS: frozenset[str] = frozenset(
    {
        "import",
        "from",
        "include",
        "extends",
        "do",
        "print",
    }
)

ALLOWED_JINJA_TAGS: frozenset[str] = frozenset(
    {
        "if",
        "elif",
        "else",
        "endif",
        "for",
        "endfor",
        "set",
        "endset",
        "with",
        "endwith",
        "filter",
        "endfilter",
        "raw",
        "endraw",
        "macro",
        "endmacro",
        "call",
        "endcall",
        "block",
        "endblock",
    }
)

FORBIDDEN_JINJA_FILTERS: frozenset[str] = frozenset(
    {
        "attr",
        "format",
        "map",
        "select",
        "reject",
        "selectattr",
        "rejectattr",
        "groupby",
        "sort",
    }
)

ALLOWED_JINJA_CALLABLES: frozenset[str] = frozenset(
    {
        "abs",
        "bool",
        "capitalize",
        "default",
        "e",
        "enumerate",
        "escape",
        "first",
        "float",
        "int",
        "join",
        "last",
        "len",
        "length",
        "list",
        "lower",
        "max",
        "min",
        "range",
        "replace",
        "reverse",
        "round",
        "safe",
        "sorted",
        "str",
        "string",
        "sum",
        "title",
        "tojson",
        "trim",
        "truncate",
        "unique",
        "upper",
        "wordcount",
        "zip",
    }
)

ALLOWED_JINJA_METHODS: frozenset[str] = frozenset(
    {
        "capitalize",
        "count",
        "endswith",
        "get",
        "index",
        "isalnum",
        "isalpha",
        "isdigit",
        "islower",
        "isspace",
        "isupper",
        "items",
        "join",
        "keys",
        "lower",
        "lstrip",
        "replace",
        "rfind",
        "rsplit",
        "rstrip",
        "split",
        "splitlines",
        "startswith",
        "strip",
        "title",
        "upper",
        "values",
    }
)

FORBIDDEN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "format",
        "format_map",
        "mro",
        "subclasses",
        "globals",
        "builtins",
        "popen",
        "system",
    }
)

TFLITE_FLATBUFFER_MAGIC = b"TFL3"
KERAS_ZIP_MAGIC = b"PK\x03\x04"
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
MTOK_BINARY_MAGIC = b"MTOK"

_PICKLE_DANGEROUS_OPCODES: frozenset[str] = frozenset(
    {
        "GLOBAL",
        "REDUCE",
        "BUILD",
        "INST",
        "OBJ",
        "NEWOBJ",
        "NEWOBJ_EX",
        "STACK_GLOBAL",
        "PERSID",
        "BINPERSID",
        "EXT1",
        "EXT2",
        "EXT4",
    }
)

_PICKLE_PROTO1_BINARY_OPCODES: frozenset[str] = frozenset(
    {
        "BININT",
        "BININT1",
        "BININT2",
        "BINFLOAT",
        "BINSTRING",
        "SHORT_BINSTRING",
        "BINUNICODE",
        "BINPUT",
        "LONG_BINPUT",
        "BINGET",
        "LONG_BINGET",
        "EMPTY_DICT",
        "EMPTY_LIST",
        "EMPTY_TUPLE",
        "APPENDS",
        "SETITEMS",
        "BINBYTES",
        "SHORT_BINBYTES",
    }
)

_PICKLE_PROTO0_STRUCTURAL_OPCODES: frozenset[str] = frozenset(
    {
        "MARK",
        "PUT",
        "GET",
        "INT",
        "LONG",
        "FLOAT",
        "STRING",
        "UNICODE",
        "DICT",
        "LIST",
        "TUPLE",
        "NONE",
        "APPEND",
        "SETITEM",
        "POP",
        "DUP",
    }
)

_UNSAFE_YAML_TAG_RE = re.compile(
    r"(?:^|[\s:\[\{,])!{1,2}(?:python|ruby|perl|yaml|binary|object|apply|new)",
    re.IGNORECASE,
)
_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_MDC_REQUIRED_ANY_KEYS: frozenset[str] = frozenset({"description", "globs", "alwaysApply"})
_DUNDER_STR_RE = re.compile(r"__[a-zA-Z0-9_]+__")


class ArtifactFormat(str, Enum):
    """Formatos canônicos cobertos pela política de validação fail-closed."""

    JINJA = "jinja"
    PROMPT = "prompt"
    MDC = "mdc"
    MTOK = "mtok"
    MERGES_TXT = "merges_txt"
    VOCAB_JSON = "vocab_json"
    TFLITE = "tflite"
    KERAS = "keras"
    MLMODEL = "mlmodel"
    PICKLE_FORBIDDEN = "pickle_forbidden"


class ValidationStatus(str, Enum):
    """Veredito determinístico de validação fail-closed."""

    VALID = "VALID"
    REJECTED = "REJECTED"


class ArtifactValidationError(ValueError):
    """Erro base fail-closed para rejeição de artefatos de IA."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "artifact_validation_failed",
        artifact_format: ArtifactFormat | None = None,
        invariant: str = ARTIFACT_SECURITY_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.artifact_format = artifact_format
        self.invariant = invariant


class PickleDeserializationBlockedError(ArtifactValidationError):
    """Erro fail-closed quando um artefato `.pkl`/`.pickle` ou stream pickle é detectado."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pickle_deserialization_forbidden",
        detected_protocol: int | None = None,
        invariant: str = ARTIFACT_SECURITY_INVARIANT,
    ) -> None:
        super().__init__(
            message,
            reason=reason,
            artifact_format=ArtifactFormat.PICKLE_FORBIDDEN,
            invariant=invariant,
        )
        self.detected_protocol = detected_protocol


class TemplateSstiViolationError(ArtifactValidationError):
    """Erro fail-closed para violação anti-SSTI ou estrutural em `.jinja`/`.j2`/`.prompt`/`.mdc`."""


class TokenizerValidationError(ArtifactValidationError):
    """Erro fail-closed para violação estrutural ou de consistência em `.mtok`/`merges.txt`/`vocab.json`."""


class PortableWeightValidationError(ArtifactValidationError):
    """Erro fail-closed para cabeçalho/magic inválido ou integridade violada em `.tflite`/`.keras`/`.mlmodel`."""


@dataclass(frozen=True)
class ArtifactValidationPolicy:
    """Política imutável e fail-closed de limites e regras de validação de artefatos."""

    max_template_bytes: int = DEFAULT_MAX_TEMPLATE_BYTES
    max_template_expressions: int = DEFAULT_MAX_TEMPLATE_EXPRESSIONS
    max_template_ast_depth: int = DEFAULT_MAX_TEMPLATE_AST_DEPTH
    max_tokenizer_bytes: int = DEFAULT_MAX_TOKENIZER_BYTES
    max_vocab_size: int = DEFAULT_MAX_VOCAB_SIZE
    max_merges_count: int = DEFAULT_MAX_MERGES_COUNT
    max_portable_weight_bytes: int = DEFAULT_MAX_PORTABLE_WEIGHT_BYTES
    max_archive_members: int = DEFAULT_MAX_ARCHIVE_MEMBERS
    max_archive_uncompressed_bytes: int = DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES
    require_contiguous_vocab_ids: bool = True
    forbid_keras_lambda_layers: bool = True
    forbid_pickle: bool = True


@dataclass(frozen=True)
class PickleGuardDecision:
    """Resultado determinístico da inspeção anti-pickle (extensão e magic bytes)."""

    blocked: bool
    reason: str
    detected_protocol: int | None = None
    source: str | None = None


@dataclass(frozen=True)
class TemplateValidationResult:
    """Relatório determinístico da validação fail-closed de templates."""

    artifact_format: ArtifactFormat
    status: ValidationStatus
    sha256: str
    byte_length: int
    expression_count: int = 0
    frontmatter_keys: tuple[str, ...] = ()
    source: str | None = None


@dataclass(frozen=True)
class TokenizerValidationResult:
    """Relatório determinístico da validação fail-closed de tokenizers."""

    artifact_format: ArtifactFormat
    status: ValidationStatus
    sha256: str
    byte_length: int
    vocab_size: int = 0
    merges_count: int = 0
    source: str | None = None


@dataclass(frozen=True)
class PortableWeightValidationResult:
    """Relatório determinístico da validação fail-closed de pesos portáteis."""

    artifact_format: ArtifactFormat
    status: ValidationStatus
    sha256: str
    byte_length: int
    format_version: str
    source: str | None = None


@runtime_checkable
class PickleGuardProtocol(Protocol):
    """Contrato de bloqueio fail-closed contra desserialização pickle (extensão e protocolos 0–5)."""

    def inspect_pickle(
        self,
        *,
        path: str | Path | None = None,
        data: bytes | None = None,
    ) -> PickleGuardDecision:
        """Inspeciona caminho e/ou bytes e retorna decisão determinística anti-pickle."""
        ...

    def assert_not_pickle(
        self,
        *,
        path: str | Path | None = None,
        data: bytes | None = None,
    ) -> PickleGuardDecision:
        """Rejeita em modo fail-closed qualquer extensão ou payload pickle (protocolos 0–5)."""
        ...


@runtime_checkable
class TemplateValidatorProtocol(Protocol):
    """Contrato de validação fail-closed para `.jinja`/`.j2`, `.prompt` e `.mdc`."""

    def validate_jinja_template(
        self,
        content: str | bytes,
        *,
        source: str | None = None,
    ) -> TemplateValidationResult:
        """Valida template `.jinja`/`.j2` com proteção anti-SSTI (sandbox/AST)."""
        ...

    def validate_prompt_or_mdc(
        self,
        content: str | bytes,
        *,
        artifact_format: ArtifactFormat,
        source: str | None = None,
    ) -> TemplateValidationResult:
        """Valida estruturalmente `.prompt` ou `.mdc` e bloqueia SSTI embutido."""
        ...


@runtime_checkable
class TokenizerValidatorProtocol(Protocol):
    """Contrato de validação fail-closed para `.mtok`, `merges.txt` e `vocab.json`."""

    def validate_vocab_json(
        self,
        data: str | bytes,
        *,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        """Valida `vocab.json` (schema, limites, IDs únicos/contíguos)."""
        ...

    def validate_merges_txt(
        self,
        data: str | bytes,
        *,
        vocab: Mapping[str, int] | None = None,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        """Valida `merges.txt` (pares, limites e consistência com `vocab.json`)."""
        ...

    def validate_mtok(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        """Valida artefato `.mtok` (cabeçalho/schema, limites e consistência)."""
        ...


@runtime_checkable
class PortableWeightValidatorProtocol(Protocol):
    """Contrato de validação fail-closed para pesos portáteis `.tflite`, `.keras` e `.mlmodel`."""

    def validate_tflite(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        """Valida cabeçalho FlatBuffer `TFL3` e integridade estrutural de `.tflite`."""
        ...

    def validate_keras(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        """Valida arquivo `.keras` (ZIP, CRC, `config.json`, `metadata.json`, anti-Lambda/pickle)."""
        ...

    def validate_mlmodel(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        """Valida wire format Protobuf e `specificationVersion` de `.mlmodel` CoreML."""
        ...


@runtime_checkable
class ArtifactSecurityValidatorProtocol(
    PickleGuardProtocol,
    TemplateValidatorProtocol,
    TokenizerValidatorProtocol,
    PortableWeightValidatorProtocol,
    Protocol,
):
    """Contrato unificado de validação fail-closed para templates, tokenizers, pesos e anti-pickle."""

    policy: ArtifactValidationPolicy

    def validate_file(
        self,
        path: str | Path,
        *,
        vocab_path: str | Path | None = None,
    ) -> TemplateValidationResult | TokenizerValidationResult | PortableWeightValidationResult:
        """Valida um arquivo em disco inferindo o formato de forma estrita (fail-closed)."""
        ...


# ---------------------------------------------------------------------------
# Helpers internos de detecção anti-pickle (extensão + magic bytes protocolos 0-5)
# ---------------------------------------------------------------------------


def _has_forbidden_pickle_extension(path: str | Path) -> str | None:
    """Retorna o sufixo proibido se o caminho indicar artefato pickle/dill/joblib."""
    p = Path(path)
    for suffix in p.suffixes:
        lowered = suffix.lower()
        if lowered in FORBIDDEN_PICKLE_EXTENSIONS:
            return lowered
    return None


def _is_valid_json_bytes(data: bytes) -> bool:
    stripped = data.lstrip()
    if not stripped or stripped[0] not in (ord("{"), ord("[")):
        return False
    try:
        json.loads(stripped.decode("utf-8"))
        return True
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False


def _detect_pickle_protocol_from_bytes(
    data: bytes,
    *,
    inspect_zip: bool = True,
) -> tuple[int | None, str | None]:
    """Detecta stream pickle (protocolos 0–5 e ZIP contendo `.pkl`/pickle) sem executar código."""
    if not data:
        return None, None
    if data.startswith(NUMPY_NPY_MAGIC):
        return None, None

    # Protocolos 2, 3, 4, 5 (e protocolos PROTO futuros até 15).
    # Exige byte[2] != 0x00 quando len >= 3 para evitar falso positivo em cabeçalhos
    # safetensors uint64 little-endian (ex.: 0x0000000000000280).
    if len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 15:
        if len(data) == 2 or data[2] != 0x00:
            return int(data[1]), f"pickle_magic_protocol_{int(data[1])}"

    # Arquivos ZIP (ex.: checkpoints legados PyTorch .pt/.pth) contendo .pkl ou payload pickle.
    if inspect_zip and data[:4] == KERAS_ZIP_MAGIC:
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    bad_ext = _has_forbidden_pickle_extension(info.filename)
                    if bad_ext is not None:
                        return 2, f"pickle_archive_member_extension:{bad_ext}"
                    if info.file_size > 0:
                        with zf.open(info, "r") as member:
                            head = member.read(min(info.file_size, 4096))
                        proto, _ = _detect_pickle_protocol_from_bytes(head, inspect_zip=False)
                        if proto is not None:
                            return proto, f"pickle_archive_member_magic_protocol_{proto}"
        except zipfile.BadZipFile:
            pass
        return None, None

    # Protocolos 0 e 1: inspeção estática via pickletools.genops (não executa código).
    if _is_valid_json_bytes(data):
        return None, None

    sample = data if len(data) <= 65536 else data[:16384]
    op_names: list[str] = []
    reached_stop = False
    try:
        for opcode, _arg, _pos in pickletools.genops(sample):
            op_names.append(opcode.name)
            if opcode.name == "STOP":
                reached_stop = True
                break
            if len(op_names) >= 512:
                break
    except Exception:
        return None, None

    if not op_names:
        return None, None

    op_set = set(op_names)
    has_dangerous = bool(op_set & _PICKLE_DANGEROUS_OPCODES)
    has_proto1 = bool(op_set & _PICKLE_PROTO1_BINARY_OPCODES)
    has_proto0 = bool(op_set & _PICKLE_PROTO0_STRUCTURAL_OPCODES)

    if has_dangerous and (reached_stop or len(op_names) >= 2):
        proto = 1 if has_proto1 else 0
        return proto, f"pickle_magic_protocol_{proto}"

    if reached_stop and (has_proto1 or has_proto0):
        # Evita falso positivo em texto trivial de 1 byte "." (apenas STOP).
        if len(op_names) >= 2:
            proto = 1 if has_proto1 else 0
            return proto, f"pickle_magic_protocol_{proto}"

    return None, None


# ---------------------------------------------------------------------------
# Helpers internos de validação anti-SSTI (.jinja / .j2) e .prompt / .mdc
# ---------------------------------------------------------------------------


def _normalize_jinja_concat_operator(expr: str) -> str:
    """Converte operador binário Jinja `~` fora de strings literais para `+` antes do `ast.parse`."""
    out: list[str] = []
    in_quote: str | None = None
    escaped = False
    for ch in expr:
        if in_quote is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            out.append(ch)
        elif ch == "~":
            out.append("+")
        else:
            out.append(ch)
    return "".join(out)


def _scan_jinja_tokens(
    text: str,
    *,
    source: str | None,
) -> list[tuple[str, str]]:
    """Extrai blocos `{{ ... }}` e `{% ... %}` rejeitando delimitadores desbalanceados."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    length = len(text)
    in_raw = False

    while pos < length:
        next_expr = text.find("{{", pos)
        next_tag = text.find("{%", pos)
        next_comment = text.find("{#", pos)

        # Verifica fechamento órfão fora de bloco quando não estiver em raw.
        candidates = [idx for idx in (next_expr, next_tag, next_comment) if idx != -1]
        next_open = min(candidates) if candidates else length
        if not in_raw:
            plain_segment = text[pos:next_open]
            for stray in ("}}", "%}", "#}"):
                if stray in plain_segment:
                    raise TemplateSstiViolationError(
                        f"FAIL_CLOSED: delimitador Jinja de fechamento órfão '{stray}' em {source or '<template>'}.",
                        reason="jinja_unbalanced_delimiter",
                        artifact_format=ArtifactFormat.JINJA,
                    )

        if not candidates:
            break

        if next_open == next_comment:
            end_idx = text.find("#}", next_open + 2)
            if end_idx == -1:
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: comentário Jinja '{{#' não fechado em {source or '<template>'}.",
                    reason="jinja_unclosed_comment",
                    artifact_format=ArtifactFormat.JINJA,
                )
            pos = end_idx + 2
            continue

        if next_open == next_expr:
            end_idx = text.find("}}", next_open + 2)
            if end_idx == -1:
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: expressão Jinja '{{{{' não fechada em {source or '<template>'}.",
                    reason="jinja_unclosed_expression",
                    artifact_format=ArtifactFormat.JINJA,
                )
            body = text[next_open + 2 : end_idx].strip()
            if not in_raw:
                if body.startswith("-"):
                    body = body[1:].strip()
                if body.endswith("-"):
                    body = body[:-1].strip()
                if not body:
                    raise TemplateSstiViolationError(
                        f"FAIL_CLOSED: expressão Jinja vazia em {source or '<template>'}.",
                        reason="jinja_empty_expression",
                        artifact_format=ArtifactFormat.JINJA,
                    )
                tokens.append(("expr", body))
            pos = end_idx + 2
            continue

        # Tag {% ... %}
        end_idx = text.find("%}", next_open + 2)
        if end_idx == -1:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: bloco Jinja '{{%' não fechado em {source or '<template>'}.",
                reason="jinja_unclosed_tag",
                artifact_format=ArtifactFormat.JINJA,
            )
        body = text[next_open + 2 : end_idx].strip()
        if body.startswith("-"):
            body = body[1:].strip()
        if body.endswith("-"):
            body = body[:-1].strip()
        if not body:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: tag Jinja vazia em {source or '<template>'}.",
                reason="jinja_empty_tag",
                artifact_format=ArtifactFormat.JINJA,
            )
        tag_head = body.split(None, 1)[0].lower()
        if in_raw:
            if tag_head == "endraw":
                in_raw = False
                tokens.append(("tag", body))
        else:
            if tag_head == "raw":
                in_raw = True
            tokens.append(("tag", body))
        pos = end_idx + 2

    if in_raw:
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: bloco Jinja 'raw' não fechado em {source or '<template>'}.",
            reason="jinja_unclosed_raw_block",
            artifact_format=ArtifactFormat.JINJA,
        )

    return tokens


_ALLOWED_AST_NODE_TYPES: tuple[type[ast.AST], ...] = (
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


def _validate_jinja_ast_node(
    node: ast.AST,
    *,
    depth: int,
    max_depth: int,
    source: str | None,
) -> None:
    if depth > max_depth:
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: profundidade máxima da AST ({max_depth}) excedida em {source or '<template>'}.",
            reason="jinja_ast_depth_exceeded",
            artifact_format=ArtifactFormat.JINJA,
        )
    if not isinstance(node, _ALLOWED_AST_NODE_TYPES):
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: nó AST proibido '{type(node).__name__}' em template Jinja ({source or '<template>'}).",
            reason="jinja_forbidden_ast_node",
            artifact_format=ArtifactFormat.JINJA,
        )

    if isinstance(node, ast.Name):
        if node.id.startswith("_") or node.id in FORBIDDEN_SSTI_IDENTIFIERS:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: identificador SSTI proibido '{node.id}' em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_identifier",
                artifact_format=ArtifactFormat.JINJA,
            )
    elif isinstance(node, ast.Attribute):
        if (
            node.attr.startswith("_")
            or node.attr in FORBIDDEN_SSTI_IDENTIFIERS
            or node.attr in FORBIDDEN_ATTRIBUTES
        ):
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: acesso a atributo proibido '.{node.attr}' em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_attribute",
                artifact_format=ArtifactFormat.JINJA,
            )
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        if _DUNDER_STR_RE.search(node.value):
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: literal contendo identificador dunder proibido em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_dunder_literal",
                artifact_format=ArtifactFormat.JINJA,
            )
    elif isinstance(node, ast.Subscript):
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            key = node.slice.value
            if key.startswith("_") or key in FORBIDDEN_SSTI_IDENTIFIERS:
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: indexação SSTI proibida [{key!r}] em {source or '<template>'}.",
                    reason="jinja_ssti_forbidden_subscript",
                    artifact_format=ArtifactFormat.JINJA,
                )
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        filter_name: str | None = None
        if isinstance(node.right, ast.Name):
            filter_name = node.right.id
        elif isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name):
            filter_name = node.right.func.id
        if filter_name is not None and (
            filter_name.startswith("_")
            or filter_name in FORBIDDEN_JINJA_FILTERS
            or filter_name in FORBIDDEN_SSTI_IDENTIFIERS
        ):
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: filtro Jinja proibido '| {filter_name}' em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_filter",
                artifact_format=ArtifactFormat.JINJA,
            )
    elif isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            fname = node.func.id
            if (
                fname.startswith("_")
                or fname in FORBIDDEN_SSTI_IDENTIFIERS
                or fname in FORBIDDEN_JINJA_FILTERS
                or fname not in ALLOWED_JINJA_CALLABLES
            ):
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: chamada de função proibida '{fname}()' em {source or '<template>'}.",
                    reason="jinja_ssti_forbidden_call",
                    artifact_format=ArtifactFormat.JINJA,
                )
        elif isinstance(node.func, ast.Attribute):
            mname = node.func.attr
            if (
                mname.startswith("_")
                or mname in FORBIDDEN_SSTI_IDENTIFIERS
                or mname in FORBIDDEN_ATTRIBUTES
                or mname not in ALLOWED_JINJA_METHODS
            ):
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: chamada de método proibida '.{mname}()' em {source or '<template>'}.",
                    reason="jinja_ssti_forbidden_method_call",
                    artifact_format=ArtifactFormat.JINJA,
                )
        else:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: invocação dinâmica proibida em {source or '<template>'}.",
                reason="jinja_ssti_dynamic_call_forbidden",
                artifact_format=ArtifactFormat.JINJA,
            )

    for child in ast.iter_child_nodes(node):
        _validate_jinja_ast_node(
            child,
            depth=depth + 1,
            max_depth=max_depth,
            source=source,
        )


def _validate_jinja_expression(
    expr: str,
    *,
    max_depth: int,
    source: str | None,
) -> None:
    normalized = _normalize_jinja_concat_operator(expr.strip())
    if not normalized:
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: expressão Jinja vazia em {source or '<template>'}.",
            reason="jinja_empty_expression",
            artifact_format=ArtifactFormat.JINJA,
        )
    try:
        tree = ast.parse(normalized, mode="eval")
    except SyntaxError as exc:
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: sintaxe de expressão Jinja inválida/não-auditável em {source or '<template>'}: {exc.msg}",
            reason="jinja_invalid_expression_syntax",
            artifact_format=ArtifactFormat.JINJA,
        ) from exc
    _validate_jinja_ast_node(tree, depth=0, max_depth=max_depth, source=source)


def _validate_target_names(target_text: str, *, source: str | None) -> None:
    parts = [part.strip() for part in target_text.split(",")]
    if not parts or any(not p for p in parts):
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: variável alvo inválida '{target_text}' em {source or '<template>'}.",
            reason="jinja_invalid_target_name",
            artifact_format=ArtifactFormat.JINJA,
        )
    for name in parts:
        if not name.isidentifier() or name.startswith("_") or name in FORBIDDEN_SSTI_IDENTIFIERS:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: nome de variável proibido '{name}' em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_identifier",
                artifact_format=ArtifactFormat.JINJA,
            )


def _validate_jinja_tag(
    tag_body: str,
    *,
    max_depth: int,
    source: str | None,
) -> None:
    parts = tag_body.split(None, 1)
    tag_name = parts[0].lower()
    rest = parts[1].strip() if len(parts) > 1 else ""

    if tag_name in FORBIDDEN_JINJA_TAGS or tag_name not in ALLOWED_JINJA_TAGS:
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: tag Jinja proibida ou não permitida '{tag_name}' em {source or '<template>'}.",
            reason="jinja_forbidden_tag",
            artifact_format=ArtifactFormat.JINJA,
        )

    if tag_name in ("if", "elif"):
        if not rest:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: tag '{tag_name}' sem condição em {source or '<template>'}.",
                reason="jinja_invalid_tag_syntax",
                artifact_format=ArtifactFormat.JINJA,
            )
        _validate_jinja_expression(rest, max_depth=max_depth, source=source)
    elif tag_name == "for":
        match = re.match(r"^(.+?)\s+in\s+(.+)$", rest)
        if not match:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: sintaxe inválida de loop 'for' em {source or '<template>'}.",
                reason="jinja_invalid_for_syntax",
                artifact_format=ArtifactFormat.JINJA,
            )
        _validate_target_names(match.group(1), source=source)
        _validate_jinja_expression(match.group(2), max_depth=max_depth, source=source)
    elif tag_name == "set":
        if "=" in rest:
            lhs, rhs = rest.split("=", 1)
            _validate_target_names(lhs.strip(), source=source)
            _validate_jinja_expression(rhs.strip(), max_depth=max_depth, source=source)
        else:
            _validate_target_names(rest, source=source)
    elif tag_name == "filter":
        if not rest:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: tag 'filter' vazia em {source or '<template>'}.",
                reason="jinja_invalid_tag_syntax",
                artifact_format=ArtifactFormat.JINJA,
            )
        filter_expr = rest.split("(", 1)[0].strip()
        if (
            filter_expr.startswith("_")
            or filter_expr in FORBIDDEN_JINJA_FILTERS
            or filter_expr in FORBIDDEN_SSTI_IDENTIFIERS
        ):
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: filtro Jinja proibido '{filter_expr}' em {source or '<template>'}.",
                reason="jinja_ssti_forbidden_filter",
                artifact_format=ArtifactFormat.JINJA,
            )
    elif tag_name == "call" and rest:
        _validate_jinja_expression(rest, max_depth=max_depth, source=source)
    elif tag_name == "with" and rest:
        for assignment in rest.split(","):
            if "=" not in assignment:
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: atribuição inválida em 'with' em {source or '<template>'}.",
                    reason="jinja_invalid_tag_syntax",
                    artifact_format=ArtifactFormat.JINJA,
                )
            lhs, rhs = assignment.split("=", 1)
            _validate_target_names(lhs.strip(), source=source)
            _validate_jinja_expression(rhs.strip(), max_depth=max_depth, source=source)


def _parse_frontmatter(
    text: str,
    *,
    require_frontmatter: bool,
    artifact_format: ArtifactFormat,
    source: str | None,
) -> tuple[dict[str, str], str]:
    """Analisa frontmatter YAML simples em modo determinístico e fail-closed (sem yaml.load)."""
    normalized = text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        if require_frontmatter:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: frontmatter YAML '---' obrigatório ausente em {source or '<template>'}.",
                reason="missing_required_frontmatter",
                artifact_format=artifact_format,
            )
        return {}, normalized

    end_marker = normalized.find("\n---\n", 4)
    if end_marker == -1:
        if normalized.endswith("\n---"):
            end_marker = len(normalized) - 4
            body = ""
        else:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: delimitador de fechamento '---' do frontmatter ausente em {source or '<template>'}.",
                reason="unclosed_frontmatter",
                artifact_format=artifact_format,
            )
    else:
        body = normalized[end_marker + 5 :]

    raw_frontmatter = normalized[4:end_marker]
    if _UNSAFE_YAML_TAG_RE.search(raw_frontmatter):
        raise TemplateSstiViolationError(
            f"FAIL_CLOSED: tag YAML insegura detectada no frontmatter de {source or '<template>'}.",
            reason="unsafe_yaml_tag_in_frontmatter",
            artifact_format=artifact_format,
        )

    parsed: dict[str, str] = {}
    current_key: str | None = None
    for lineno, raw_line in enumerate(raw_frontmatter.split("\n"), start=2):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith((" ", "\t", "-")):
            if current_key is None:
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: linha indentada órfã no frontmatter (linha {lineno}) em {source or '<template>'}.",
                    reason="malformed_frontmatter_line",
                    artifact_format=artifact_format,
                )
            parsed[current_key] = (
                f"{parsed[current_key]}\n{stripped}" if parsed[current_key] else stripped
            )
            continue
        match = _FRONTMATTER_KEY_RE.match(raw_line)
        if not match:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: linha inválida no frontmatter (linha {lineno}) em {source or '<template>'}.",
                reason="malformed_frontmatter_line",
                artifact_format=artifact_format,
            )
        key, val = match.group(1), match.group(2).strip()
        if key in parsed:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: chave duplicada '{key}' no frontmatter em {source or '<template>'}.",
                reason="duplicate_frontmatter_key",
                artifact_format=artifact_format,
            )
        parsed[key] = val
        current_key = key

    return parsed, body


# ---------------------------------------------------------------------------
# Helpers internos de validação de JSON sem chaves duplicadas e Protobuf wire
# ---------------------------------------------------------------------------


def _json_loads_no_duplicate_keys(
    text: str, *, error_cls: type[ArtifactValidationError], artifact_format: ArtifactFormat
) -> Any:
    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for k, v in pairs:
            if k in result:
                raise error_cls(
                    f"FAIL_CLOSED: chave JSON duplicada '{k}' rejeitada.",
                    reason="duplicate_json_key",
                    artifact_format=artifact_format,
                )
            result[k] = v
        return result

    try:
        return json.loads(text, object_pairs_hook=_reject_dups)
    except ArtifactValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise error_cls(
            f"FAIL_CLOSED: JSON inválido: {exc}",
            reason="invalid_json",
            artifact_format=artifact_format,
        ) from exc


def _read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    """Lê varint Protobuf unsigned (até 64 bits) em modo fail-closed."""
    value = 0
    shift = 0
    pos = offset
    length = len(buf)
    while pos < length and shift < 70:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, pos
        shift += 7
    raise PortableWeightValidationError(
        "FAIL_CLOSED: varint Protobuf truncado ou excedendo 64 bits em .mlmodel.",
        reason="mlmodel_invalid_varint",
        artifact_format=ArtifactFormat.MLMODEL,
    )


def _parse_protobuf_fields(buf: bytes) -> list[tuple[int, int, int | bytes]]:
    """Valida integralmente o wire format Protobuf de uma mensagem sem dependências externas."""
    fields: list[tuple[int, int, int | bytes]] = []
    pos = 0
    length = len(buf)
    while pos < length:
        tag, pos = _read_varint(buf, pos)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if field_number <= 0:
            raise PortableWeightValidationError(
                "FAIL_CLOSED: field_number Protobuf inválido (<= 0) em .mlmodel.",
                reason="mlmodel_invalid_field_number",
                artifact_format=ArtifactFormat.MLMODEL,
            )
        if wire_type == 0:  # varint
            val, pos = _read_varint(buf, pos)
            fields.append((field_number, wire_type, val))
        elif wire_type == 1:  # 64-bit
            if pos + 8 > length:
                raise PortableWeightValidationError(
                    "FAIL_CLOSED: campo Protobuf fixed64 truncado em .mlmodel.",
                    reason="mlmodel_truncated_fixed64",
                    artifact_format=ArtifactFormat.MLMODEL,
                )
            fields.append((field_number, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:  # length-delimited
            size, pos = _read_varint(buf, pos)
            if pos + size > length:
                raise PortableWeightValidationError(
                    "FAIL_CLOSED: campo Protobuf length-delimited truncado em .mlmodel.",
                    reason="mlmodel_truncated_length_delimited",
                    artifact_format=ArtifactFormat.MLMODEL,
                )
            fields.append((field_number, wire_type, buf[pos : pos + size]))
            pos += size
        elif wire_type == 5:  # 32-bit
            if pos + 4 > length:
                raise PortableWeightValidationError(
                    "FAIL_CLOSED: campo Protobuf fixed32 truncado em .mlmodel.",
                    reason="mlmodel_truncated_fixed32",
                    artifact_format=ArtifactFormat.MLMODEL,
                )
            fields.append((field_number, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: wire_type Protobuf inválido ({wire_type}) em .mlmodel.",
                reason="mlmodel_invalid_wire_type",
                artifact_format=ArtifactFormat.MLMODEL,
            )
    return fields


def _contains_keras_lambda_layer(obj: Any) -> bool:
    """Detecta recursivamente camadas `Lambda` no grafo `config.json` do `.keras`."""
    if isinstance(obj, Mapping):
        if obj.get("class_name") == "Lambda":
            return True
        return any(_contains_keras_lambda_layer(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_keras_lambda_layer(item) for item in obj)
    return False


# ---------------------------------------------------------------------------
# Implementação canônica do validador fail-closed
# ---------------------------------------------------------------------------


class ArtifactSecurityValidator:
    """Validador determinístico e fail-closed para templates, tokenizers, pesos portáteis e pickle."""

    def __init__(self, policy: ArtifactValidationPolicy | None = None) -> None:
        self.policy = policy if policy is not None else ArtifactValidationPolicy()

    # -- 1. Bloqueio fail-closed de .pkl/.pickle (extensão + magic bytes protocolos 0–5) --

    def inspect_pickle(
        self,
        *,
        path: str | Path | None = None,
        data: bytes | None = None,
    ) -> PickleGuardDecision:
        source_str = str(path) if path is not None else None
        if path is not None:
            bad_ext = _has_forbidden_pickle_extension(path)
            if bad_ext is not None:
                return PickleGuardDecision(
                    blocked=True,
                    reason=f"forbidden_pickle_extension:{bad_ext}",
                    detected_protocol=None,
                    source=source_str,
                )

        payload = data
        if payload is None and path is not None:
            p = Path(path)
            if p.is_file():
                try:
                    with p.open("rb") as fh:
                        payload = fh.read(65536)
                except OSError:
                    payload = None

        if payload is not None:
            proto, reason = _detect_pickle_protocol_from_bytes(payload)
            if proto is not None and reason is not None:
                return PickleGuardDecision(
                    blocked=True,
                    reason=reason,
                    detected_protocol=proto,
                    source=source_str,
                )

        return PickleGuardDecision(
            blocked=False,
            reason="ok",
            detected_protocol=None,
            source=source_str,
        )

    def assert_not_pickle(
        self,
        *,
        path: str | Path | None = None,
        data: bytes | None = None,
    ) -> PickleGuardDecision:
        decision = self.inspect_pickle(path=path, data=data)
        if decision.blocked and self.policy.forbid_pickle:
            raise PickleDeserializationBlockedError(
                f"FAIL_CLOSED: desserialização pickle bloqueada ({decision.reason}) em {decision.source or '<bytes>'}.",
                reason=decision.reason,
                detected_protocol=decision.detected_protocol,
            )
        return decision

    # -- 2. Templates: .jinja / .j2 (anti-SSTI) e .prompt / .mdc (estrutural) --

    def validate_jinja_template(
        self,
        content: str | bytes,
        *,
        source: str | None = None,
    ) -> TemplateValidationResult:
        raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) == 0:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: template Jinja vazio em {source or '<template>'}.",
                reason="empty_template",
                artifact_format=ArtifactFormat.JINJA,
            )
        if len(raw_bytes) > self.policy.max_template_bytes:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: template Jinja excede limite de {self.policy.max_template_bytes} bytes.",
                reason="template_size_exceeded",
                artifact_format=ArtifactFormat.JINJA,
            )
        if b"\x00" in raw_bytes:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: byte NUL proibido em template Jinja ({source or '<template>'}).",
                reason="template_nul_byte",
                artifact_format=ArtifactFormat.JINJA,
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: template Jinja não é UTF-8 válido: {exc}",
                reason="template_invalid_utf8",
                artifact_format=ArtifactFormat.JINJA,
            ) from exc

        if not text.strip():
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: template Jinja em branco em {source or '<template>'}.",
                reason="empty_template",
                artifact_format=ArtifactFormat.JINJA,
            )

        tokens = _scan_jinja_tokens(text, source=source)
        if len(tokens) > self.policy.max_template_expressions:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: número de blocos Jinja ({len(tokens)}) excede o limite ({self.policy.max_template_expressions}).",
                reason="jinja_expression_limit_exceeded",
                artifact_format=ArtifactFormat.JINJA,
            )

        expr_count = 0
        for kind, body in tokens:
            if kind == "expr":
                expr_count += 1
                _validate_jinja_expression(
                    body,
                    max_depth=self.policy.max_template_ast_depth,
                    source=source,
                )
            else:
                _validate_jinja_tag(
                    body,
                    max_depth=self.policy.max_template_ast_depth,
                    source=source,
                )

        return TemplateValidationResult(
            artifact_format=ArtifactFormat.JINJA,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            expression_count=expr_count,
            source=source,
        )

    def validate_prompt_or_mdc(
        self,
        content: str | bytes,
        *,
        artifact_format: ArtifactFormat,
        source: str | None = None,
    ) -> TemplateValidationResult:
        if artifact_format not in (ArtifactFormat.PROMPT, ArtifactFormat.MDC):
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: formato inválido para validate_prompt_or_mdc: {artifact_format!r}.",
                reason="invalid_template_format",
                artifact_format=artifact_format,
            )
        raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) == 0:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: arquivo {artifact_format.value} vazio em {source or '<template>'}.",
                reason="empty_template",
                artifact_format=artifact_format,
            )
        if len(raw_bytes) > self.policy.max_template_bytes:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: arquivo {artifact_format.value} excede limite de {self.policy.max_template_bytes} bytes.",
                reason="template_size_exceeded",
                artifact_format=artifact_format,
            )
        if b"\x00" in raw_bytes:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: byte NUL proibido em {artifact_format.value} ({source or '<template>'}).",
                reason="template_nul_byte",
                artifact_format=artifact_format,
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: arquivo {artifact_format.value} não é UTF-8 válido: {exc}",
                reason="template_invalid_utf8",
                artifact_format=artifact_format,
            ) from exc

        frontmatter, body = _parse_frontmatter(
            text,
            require_frontmatter=(artifact_format == ArtifactFormat.MDC),
            artifact_format=artifact_format,
            source=source,
        )

        if not body.strip():
            raise TemplateSstiViolationError(
                f"FAIL_CLOSED: corpo vazio em {artifact_format.value} ({source or '<template>'}).",
                reason="empty_template_body",
                artifact_format=artifact_format,
            )

        if artifact_format == ArtifactFormat.MDC:
            if not (set(frontmatter) & _MDC_REQUIRED_ANY_KEYS):
                raise TemplateSstiViolationError(
                    f"FAIL_CLOSED: frontmatter .mdc deve declarar ao menos uma chave entre {sorted(_MDC_REQUIRED_ANY_KEYS)}.",
                    reason="mdc_missing_required_metadata",
                    artifact_format=ArtifactFormat.MDC,
                )
            if "alwaysApply" in frontmatter:
                if frontmatter["alwaysApply"].lower() not in ("true", "false"):
                    raise TemplateSstiViolationError(
                        f"FAIL_CLOSED: campo 'alwaysApply' em .mdc deve ser booleano (true/false), recebido {frontmatter['alwaysApply']!r}.",
                        reason="mdc_invalid_always_apply",
                        artifact_format=ArtifactFormat.MDC,
                    )
            if "description" in frontmatter and not frontmatter["description"].strip("'\" "):
                raise TemplateSstiViolationError(
                    "FAIL_CLOSED: campo 'description' em .mdc não pode ser vazio.",
                    reason="mdc_empty_description",
                    artifact_format=ArtifactFormat.MDC,
                )
            if "globs" in frontmatter:
                globs_val = frontmatter["globs"]
                if ".." in globs_val or globs_val.startswith("/"):
                    raise TemplateSstiViolationError(
                        f"FAIL_CLOSED: 'globs' em .mdc contém path traversal ou caminho absoluto: {globs_val!r}.",
                        reason="mdc_invalid_globs_path",
                        artifact_format=ArtifactFormat.MDC,
                    )

        # Varre expressões Jinja embutidas no corpo de .prompt/.mdc para evitar bypass anti-SSTI.
        expr_count = 0
        if "{{" in body or "{%" in body or "{#" in body:
            jinja_res = self.validate_jinja_template(body, source=source)
            expr_count = jinja_res.expression_count

        return TemplateValidationResult(
            artifact_format=artifact_format,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            expression_count=expr_count,
            frontmatter_keys=tuple(sorted(frontmatter)),
            source=source,
        )

    # -- 3. Tokenizers: vocab.json, merges.txt e .mtok --

    def _parse_and_validate_vocab_dict(
        self,
        raw_vocab: Any,
        *,
        artifact_format: ArtifactFormat,
    ) -> dict[str, int]:
        if not isinstance(raw_vocab, dict) or len(raw_vocab) == 0:
            raise TokenizerValidationError(
                "FAIL_CLOSED: vocabulário deve ser objeto JSON não vazio.",
                reason="invalid_or_empty_vocab",
                artifact_format=artifact_format,
            )
        if len(raw_vocab) > self.policy.max_vocab_size:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: vocab_size ({len(raw_vocab)}) excede limite máximo ({self.policy.max_vocab_size}).",
                reason="vocab_size_limit_exceeded",
                artifact_format=artifact_format,
            )

        seen_ids: set[int] = set()
        validated: dict[str, int] = {}
        for token, tok_id in raw_vocab.items():
            if not isinstance(token, str) or len(token) == 0:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: token inválido no vocabulário: {token!r}.",
                    reason="invalid_vocab_token",
                    artifact_format=artifact_format,
                )
            if isinstance(tok_id, bool) or not isinstance(tok_id, int) or tok_id < 0:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: ID de token inválido para {token!r}: {tok_id!r}.",
                    reason="invalid_vocab_token_id",
                    artifact_format=artifact_format,
                )
            if tok_id in seen_ids:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: ID de token duplicado ({tok_id}) no vocabulário.",
                    reason="duplicate_vocab_token_id",
                    artifact_format=artifact_format,
                )
            seen_ids.add(tok_id)
            validated[token] = tok_id

        if self.policy.require_contiguous_vocab_ids:
            if min(seen_ids) != 0 or max(seen_ids) != len(seen_ids) - 1:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: IDs do vocabulário devem ser contíguos em [0, {len(seen_ids) - 1}].",
                    reason="non_contiguous_vocab_ids",
                    artifact_format=artifact_format,
                )
        return validated

    def _validate_merge_pairs(
        self,
        pairs: list[tuple[str, str]],
        *,
        vocab: Mapping[str, int] | None,
        artifact_format: ArtifactFormat,
    ) -> None:
        if len(pairs) > self.policy.max_merges_count:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: número de merges ({len(pairs)}) excede limite máximo ({self.policy.max_merges_count}).",
                reason="merges_limit_exceeded",
                artifact_format=artifact_format,
            )
        seen_pairs: set[tuple[str, str]] = set()
        for idx, (left, right) in enumerate(pairs):
            if not left or not right:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: par de merge vazio na entrada {idx}.",
                    reason="invalid_merge_pair",
                    artifact_format=artifact_format,
                )
            pair = (left, right)
            if pair in seen_pairs:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: par de merge duplicado {pair!r} na entrada {idx}.",
                    reason="duplicate_merge_pair",
                    artifact_format=artifact_format,
                )
            seen_pairs.add(pair)
            if vocab is not None:
                if left not in vocab or right not in vocab:
                    raise TokenizerValidationError(
                        f"FAIL_CLOSED: merge {pair!r} referencia token ausente em vocab.json.",
                        reason="merge_token_missing_in_vocab",
                        artifact_format=artifact_format,
                    )
                merged = left + right
                if merged not in vocab:
                    raise TokenizerValidationError(
                        f"FAIL_CLOSED: token fundido {merged!r} de merge {pair!r} ausente em vocab.json.",
                        reason="merged_token_missing_in_vocab",
                        artifact_format=artifact_format,
                    )

    def validate_vocab_json(
        self,
        data: str | bytes,
        *,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) == 0:
            raise TokenizerValidationError(
                "FAIL_CLOSED: vocab.json vazio.",
                reason="empty_vocab_json",
                artifact_format=ArtifactFormat.VOCAB_JSON,
            )
        if len(raw_bytes) > self.policy.max_tokenizer_bytes:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: vocab.json excede limite de {self.policy.max_tokenizer_bytes} bytes.",
                reason="tokenizer_size_exceeded",
                artifact_format=ArtifactFormat.VOCAB_JSON,
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: vocab.json não é UTF-8 válido: {exc}",
                reason="invalid_utf8",
                artifact_format=ArtifactFormat.VOCAB_JSON,
            ) from exc

        parsed = _json_loads_no_duplicate_keys(
            text,
            error_cls=TokenizerValidationError,
            artifact_format=ArtifactFormat.VOCAB_JSON,
        )
        vocab = self._parse_and_validate_vocab_dict(
            parsed, artifact_format=ArtifactFormat.VOCAB_JSON
        )
        return TokenizerValidationResult(
            artifact_format=ArtifactFormat.VOCAB_JSON,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            vocab_size=len(vocab),
            merges_count=0,
            source=source,
        )

    def validate_merges_txt(
        self,
        data: str | bytes,
        *,
        vocab: Mapping[str, int] | None = None,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) == 0:
            raise TokenizerValidationError(
                "FAIL_CLOSED: merges.txt vazio.",
                reason="empty_merges_txt",
                artifact_format=ArtifactFormat.MERGES_TXT,
            )
        if len(raw_bytes) > self.policy.max_tokenizer_bytes:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: merges.txt excede limite de {self.policy.max_tokenizer_bytes} bytes.",
                reason="tokenizer_size_exceeded",
                artifact_format=ArtifactFormat.MERGES_TXT,
            )
        if b"\x00" in raw_bytes:
            raise TokenizerValidationError(
                "FAIL_CLOSED: byte NUL proibido em merges.txt.",
                reason="merges_nul_byte",
                artifact_format=ArtifactFormat.MERGES_TXT,
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: merges.txt não é UTF-8 válido: {exc}",
                reason="invalid_utf8",
                artifact_format=ArtifactFormat.MERGES_TXT,
            ) from exc

        lines = text.splitlines()
        pairs: list[tuple[str, str]] = []
        for idx, raw_line in enumerate(lines):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if idx == 0 and stripped.startswith("#version:"):
                continue
            if stripped.startswith("#"):
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: linha de comentário inesperada em merges.txt (linha {idx + 1}).",
                    reason="invalid_merges_comment",
                    artifact_format=ArtifactFormat.MERGES_TXT,
                )
            parts = stripped.split()
            if len(parts) != 2:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: linha {idx + 1} de merges.txt deve conter exatamente 2 tokens, recebido {len(parts)}.",
                    reason="invalid_merge_line_arity",
                    artifact_format=ArtifactFormat.MERGES_TXT,
                )
            pairs.append((parts[0], parts[1]))

        if not pairs:
            raise TokenizerValidationError(
                "FAIL_CLOSED: merges.txt não contém nenhum par de merge válido.",
                reason="empty_merges_entries",
                artifact_format=ArtifactFormat.MERGES_TXT,
            )

        self._validate_merge_pairs(
            pairs,
            vocab=vocab,
            artifact_format=ArtifactFormat.MERGES_TXT,
        )
        return TokenizerValidationResult(
            artifact_format=ArtifactFormat.MERGES_TXT,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            vocab_size=len(vocab) if vocab is not None else 0,
            merges_count=len(pairs),
            source=source,
        )

    def validate_mtok(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> TokenizerValidationResult:
        raw_bytes = bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) == 0:
            raise TokenizerValidationError(
                "FAIL_CLOSED: artefato .mtok vazio.",
                reason="empty_mtok",
                artifact_format=ArtifactFormat.MTOK,
            )
        if len(raw_bytes) > self.policy.max_tokenizer_bytes:
            raise TokenizerValidationError(
                f"FAIL_CLOSED: .mtok excede limite de {self.policy.max_tokenizer_bytes} bytes.",
                reason="tokenizer_size_exceeded",
                artifact_format=ArtifactFormat.MTOK,
            )

        # Formato binário canônico: b"MTOK" + uint16 version (>=1) + uint32 vocab_size + uint32 merges_count + payload
        if raw_bytes.startswith(MTOK_BINARY_MAGIC):
            if len(raw_bytes) < 14:
                raise TokenizerValidationError(
                    "FAIL_CLOSED: cabeçalho binário .mtok truncado (< 14 bytes).",
                    reason="mtok_truncated_header",
                    artifact_format=ArtifactFormat.MTOK,
                )
            version, vocab_size, merges_count = struct.unpack_from("<HII", raw_bytes, 4)
            if version < 1:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: versão inválida no cabeçalho .mtok: {version}.",
                    reason="mtok_invalid_version",
                    artifact_format=ArtifactFormat.MTOK,
                )
            if vocab_size == 0 or vocab_size > self.policy.max_vocab_size:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: vocab_size ({vocab_size}) fora dos limites em .mtok.",
                    reason="mtok_invalid_vocab_size",
                    artifact_format=ArtifactFormat.MTOK,
                )
            if merges_count > self.policy.max_merges_count:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: merges_count ({merges_count}) excede limite em .mtok.",
                    reason="mtok_invalid_merges_count",
                    artifact_format=ArtifactFormat.MTOK,
                )
            payload = raw_bytes[14:]
            if len(payload) < vocab_size:
                raise TokenizerValidationError(
                    "FAIL_CLOSED: payload binário .mtok truncado para o vocab_size declarado.",
                    reason="mtok_truncated_payload",
                    artifact_format=ArtifactFormat.MTOK,
                )
            return TokenizerValidationResult(
                artifact_format=ArtifactFormat.MTOK,
                status=ValidationStatus.VALID,
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
                byte_length=len(raw_bytes),
                vocab_size=vocab_size,
                merges_count=merges_count,
                source=source,
            )

        # Formato JSON estruturado .mtok
        if raw_bytes.lstrip().startswith(b"{"):
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise TokenizerValidationError(
                    f"FAIL_CLOSED: .mtok JSON não é UTF-8 válido: {exc}",
                    reason="invalid_utf8",
                    artifact_format=ArtifactFormat.MTOK,
                ) from exc
            parsed = _json_loads_no_duplicate_keys(
                text,
                error_cls=TokenizerValidationError,
                artifact_format=ArtifactFormat.MTOK,
            )
            if not isinstance(parsed, dict):
                raise TokenizerValidationError(
                    "FAIL_CLOSED: .mtok JSON deve ser um objeto.",
                    reason="mtok_invalid_structure",
                    artifact_format=ArtifactFormat.MTOK,
                )
            vocab = self._parse_and_validate_vocab_dict(
                parsed.get("vocab"),
                artifact_format=ArtifactFormat.MTOK,
            )
            raw_merges = parsed.get("merges", [])
            if not isinstance(raw_merges, list):
                raise TokenizerValidationError(
                    "FAIL_CLOSED: campo 'merges' em .mtok deve ser lista.",
                    reason="mtok_invalid_merges_field",
                    artifact_format=ArtifactFormat.MTOK,
                )
            pairs: list[tuple[str, str]] = []
            for entry in raw_merges:
                if isinstance(entry, str):
                    parts = entry.split()
                    if len(parts) != 2:
                        raise TokenizerValidationError(
                            f"FAIL_CLOSED: entrada de merge inválida em .mtok: {entry!r}.",
                            reason="invalid_merge_line_arity",
                            artifact_format=ArtifactFormat.MTOK,
                        )
                    pairs.append((parts[0], parts[1]))
                elif (
                    isinstance(entry, list)
                    and len(entry) == 2
                    and all(isinstance(x, str) for x in entry)
                ):
                    pairs.append((entry[0], entry[1]))
                else:
                    raise TokenizerValidationError(
                        f"FAIL_CLOSED: entrada de merge inválida em .mtok: {entry!r}.",
                        reason="invalid_merge_pair",
                        artifact_format=ArtifactFormat.MTOK,
                    )
            if pairs:
                self._validate_merge_pairs(
                    pairs,
                    vocab=vocab,
                    artifact_format=ArtifactFormat.MTOK,
                )
            return TokenizerValidationResult(
                artifact_format=ArtifactFormat.MTOK,
                status=ValidationStatus.VALID,
                sha256=hashlib.sha256(raw_bytes).hexdigest(),
                byte_length=len(raw_bytes),
                vocab_size=len(vocab),
                merges_count=len(pairs),
                source=source,
            )

        raise TokenizerValidationError(
            "FAIL_CLOSED: cabeçalho/magic .mtok inválido (esperado magic binário 'MTOK' ou JSON estruturado).",
            reason="mtok_invalid_magic",
            artifact_format=ArtifactFormat.MTOK,
        )

    # -- 4. Pesos portáteis: .tflite, .keras e .mlmodel --

    def validate_tflite(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        raw_bytes = bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) < 16:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: artefato .tflite truncado ({len(raw_bytes)} bytes; mínimo 16).",
                reason="tflite_truncated",
                artifact_format=ArtifactFormat.TFLITE,
            )
        if len(raw_bytes) > self.policy.max_portable_weight_bytes:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: .tflite excede limite de {self.policy.max_portable_weight_bytes} bytes.",
                reason="portable_weight_size_exceeded",
                artifact_format=ArtifactFormat.TFLITE,
            )
        magic = raw_bytes[4:8]
        if magic != TFLITE_FLATBUFFER_MAGIC:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: identificador FlatBuffer inválido em .tflite: esperado {TFLITE_FLATBUFFER_MAGIC!r}, recebido {magic!r}.",
                reason="tflite_invalid_magic",
                artifact_format=ArtifactFormat.TFLITE,
            )

        root_offset = struct.unpack_from("<I", raw_bytes, 0)[0]
        if root_offset < 8 or root_offset > len(raw_bytes) - 4:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: root_offset FlatBuffer fora dos limites em .tflite: {root_offset}.",
                reason="tflite_invalid_root_offset",
                artifact_format=ArtifactFormat.TFLITE,
            )

        soffset = struct.unpack_from("<i", raw_bytes, root_offset)[0]
        vtable_pos = root_offset - soffset
        if vtable_pos < 0 or vtable_pos > len(raw_bytes) - 4:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: deslocamento de vtable FlatBuffer inválido em .tflite: {vtable_pos}.",
                reason="tflite_invalid_vtable_offset",
                artifact_format=ArtifactFormat.TFLITE,
            )

        vtable_size, table_size = struct.unpack_from("<HH", raw_bytes, vtable_pos)
        if (
            vtable_size < 4
            or (vtable_size % 2) != 0
            or vtable_pos + vtable_size > len(raw_bytes)
            or table_size < 4
            or root_offset + table_size > len(raw_bytes)
        ):
            raise PortableWeightValidationError(
                "FAIL_CLOSED: dimensões de vtable/table FlatBuffer inválidas em .tflite.",
                reason="tflite_corrupted_vtable",
                artifact_format=ArtifactFormat.TFLITE,
            )

        return PortableWeightValidationResult(
            artifact_format=ArtifactFormat.TFLITE,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            format_version="TFL3",
            source=source,
        )

    def validate_keras(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        raw_bytes = bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) < 22:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: artefato .keras truncado ({len(raw_bytes)} bytes).",
                reason="keras_truncated",
                artifact_format=ArtifactFormat.KERAS,
            )
        if len(raw_bytes) > self.policy.max_portable_weight_bytes:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: .keras excede limite de {self.policy.max_portable_weight_bytes} bytes.",
                reason="portable_weight_size_exceeded",
                artifact_format=ArtifactFormat.KERAS,
            )
        if raw_bytes[:4] != KERAS_ZIP_MAGIC:
            raise PortableWeightValidationError(
                "FAIL_CLOSED: magic ZIP inválido em artefato .keras (esperado PK\\x03\\x04).",
                reason="keras_invalid_zip_magic",
                artifact_format=ArtifactFormat.KERAS,
            )

        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                bad_crc = zf.testzip()
                if bad_crc is not None:
                    raise PortableWeightValidationError(
                        f"FAIL_CLOSED: corrupção CRC-32 detectada em membro .keras: {bad_crc!r}.",
                        reason="keras_crc_corruption",
                        artifact_format=ArtifactFormat.KERAS,
                    )

                infos = zf.infolist()
                if len(infos) > self.policy.max_archive_members:
                    raise PortableWeightValidationError(
                        f"FAIL_CLOSED: número de membros em .keras ({len(infos)}) excede limite ({self.policy.max_archive_members}).",
                        reason="keras_archive_member_limit_exceeded",
                        artifact_format=ArtifactFormat.KERAS,
                    )

                total_uncompressed = 0
                member_names: set[str] = set()
                for info in infos:
                    name = info.filename
                    if name.startswith("/") or "\\" in name or ".." in Path(name).parts:
                        raise PortableWeightValidationError(
                            f"FAIL_CLOSED: path traversal (zip-slip) detectado em .keras: {name!r}.",
                            reason="keras_zip_slip_detected",
                            artifact_format=ArtifactFormat.KERAS,
                        )
                    total_uncompressed += info.file_size
                    if total_uncompressed > self.policy.max_archive_uncompressed_bytes:
                        raise PortableWeightValidationError(
                            "FAIL_CLOSED: limite de tamanho descomprimido (anti-zip-bomb) excedido em .keras.",
                            reason="keras_zip_bomb_detected",
                            artifact_format=ArtifactFormat.KERAS,
                        )
                    if not info.is_dir():
                        member_names.add(name)
                        for suffix in Path(name).suffixes:
                            if suffix.lower() in FORBIDDEN_ARCHIVE_MEMBER_EXTENSIONS:
                                raise PortableWeightValidationError(
                                    f"FAIL_CLOSED: membro proibido ({suffix}) em artefato .keras: {name!r}.",
                                    reason="keras_forbidden_member_extension",
                                    artifact_format=ArtifactFormat.KERAS,
                                )

                if "config.json" not in member_names or "metadata.json" not in member_names:
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: artefato .keras deve conter 'config.json' e 'metadata.json'.",
                        reason="keras_missing_required_files",
                        artifact_format=ArtifactFormat.KERAS,
                    )

                config_obj = _json_loads_no_duplicate_keys(
                    zf.read("config.json").decode("utf-8"),
                    error_cls=PortableWeightValidationError,
                    artifact_format=ArtifactFormat.KERAS,
                )
                if not isinstance(config_obj, dict) or "class_name" not in config_obj:
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: config.json inválido em .keras (ausência de 'class_name').",
                        reason="keras_invalid_config_json",
                        artifact_format=ArtifactFormat.KERAS,
                    )
                if self.policy.forbid_keras_lambda_layers and _contains_keras_lambda_layer(
                    config_obj
                ):
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: camada 'Lambda' proibida detectada em config.json do artefato .keras.",
                        reason="keras_forbidden_lambda_layer",
                        artifact_format=ArtifactFormat.KERAS,
                    )

                metadata_obj = _json_loads_no_duplicate_keys(
                    zf.read("metadata.json").decode("utf-8"),
                    error_cls=PortableWeightValidationError,
                    artifact_format=ArtifactFormat.KERAS,
                )
                if not isinstance(metadata_obj, dict) or not isinstance(
                    metadata_obj.get("keras_version"), str
                ):
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: metadata.json inválido em .keras (ausência de 'keras_version').",
                        reason="keras_invalid_metadata_json",
                        artifact_format=ArtifactFormat.KERAS,
                    )
                keras_version = metadata_obj["keras_version"].strip()
                if not keras_version:
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: keras_version vazio em metadata.json.",
                        reason="keras_invalid_metadata_json",
                        artifact_format=ArtifactFormat.KERAS,
                    )

                if "model.weights.h5" in member_names:
                    h5_head = zf.open("model.weights.h5", "r").read(len(HDF5_MAGIC))
                    if h5_head != HDF5_MAGIC:
                        raise PortableWeightValidationError(
                            "FAIL_CLOSED: model.weights.h5 dentro de .keras não possui magic HDF5 válido.",
                            reason="keras_invalid_h5_magic",
                            artifact_format=ArtifactFormat.KERAS,
                        )
        except PortableWeightValidationError:
            raise
        except (zipfile.BadZipFile, UnicodeDecodeError, KeyError) as exc:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: arquivo .keras corrompido ou inválido: {exc}",
                reason="keras_corrupted_archive",
                artifact_format=ArtifactFormat.KERAS,
            ) from exc

        return PortableWeightValidationResult(
            artifact_format=ArtifactFormat.KERAS,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            format_version=keras_version,
            source=source,
        )

    def validate_mlmodel(
        self,
        data: bytes,
        *,
        source: str | None = None,
    ) -> PortableWeightValidationResult:
        raw_bytes = bytes(data)
        self.assert_not_pickle(path=source, data=raw_bytes)
        if len(raw_bytes) < 2:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: artefato .mlmodel truncado ({len(raw_bytes)} bytes).",
                reason="mlmodel_truncated",
                artifact_format=ArtifactFormat.MLMODEL,
            )
        if len(raw_bytes) > self.policy.max_portable_weight_bytes:
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: .mlmodel excede limite de {self.policy.max_portable_weight_bytes} bytes.",
                reason="portable_weight_size_exceeded",
                artifact_format=ArtifactFormat.MLMODEL,
            )

        fields = _parse_protobuf_fields(raw_bytes)
        spec_version: int | None = None
        has_payload_field = False

        for field_number, wire_type, value in fields:
            if field_number == 1:
                if wire_type != 0 or not isinstance(value, int):
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: specificationVersion (campo 1) em .mlmodel deve ser varint.",
                        reason="mlmodel_invalid_spec_version_type",
                        artifact_format=ArtifactFormat.MLMODEL,
                    )
                spec_version = value
            elif field_number == 2:
                if wire_type != 2 or not isinstance(value, bytes):
                    raise PortableWeightValidationError(
                        "FAIL_CLOSED: description (campo 2) em .mlmodel deve ser submensagem Protobuf.",
                        reason="mlmodel_invalid_description_type",
                        artifact_format=ArtifactFormat.MLMODEL,
                    )
                _parse_protobuf_fields(value)
                has_payload_field = True
            elif field_number >= 200 and wire_type == 2 and isinstance(value, bytes):
                _parse_protobuf_fields(value)
                has_payload_field = True

        if spec_version is None or not (1 <= spec_version <= 100):
            raise PortableWeightValidationError(
                f"FAIL_CLOSED: specificationVersion ausente ou fora da faixa [1, 100] em .mlmodel: {spec_version!r}.",
                reason="mlmodel_invalid_spec_version",
                artifact_format=ArtifactFormat.MLMODEL,
            )
        if not has_payload_field:
            raise PortableWeightValidationError(
                "FAIL_CLOSED: .mlmodel não contém descrição (campo 2) nem especificação de modelo (campo >= 200).",
                reason="mlmodel_missing_model_payload",
                artifact_format=ArtifactFormat.MLMODEL,
            )

        return PortableWeightValidationResult(
            artifact_format=ArtifactFormat.MLMODEL,
            status=ValidationStatus.VALID,
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
            byte_length=len(raw_bytes),
            format_version=f"coreml-spec-v{spec_version}",
            source=source,
        )

    # -- 5. Dispatch fail-closed por arquivo --

    def validate_file(
        self,
        path: str | Path,
        *,
        vocab_path: str | Path | None = None,
    ) -> TemplateValidationResult | TokenizerValidationResult | PortableWeightValidationResult:
        file_path = Path(path)
        self.assert_not_pickle(path=file_path)
        if not file_path.is_file():
            raise ArtifactValidationError(
                f"FAIL_CLOSED: arquivo de artefato não encontrado: {file_path}",
                reason="missing_artifact_file",
            )
        raw_bytes = file_path.read_bytes()
        self.assert_not_pickle(path=file_path, data=raw_bytes)

        name_lower = file_path.name.lower()
        suffix_lower = file_path.suffix.lower()

        if suffix_lower in (".jinja", ".j2"):
            return self.validate_jinja_template(raw_bytes, source=str(file_path))
        if suffix_lower == ".prompt":
            return self.validate_prompt_or_mdc(
                raw_bytes, artifact_format=ArtifactFormat.PROMPT, source=str(file_path)
            )
        if suffix_lower == ".mdc":
            return self.validate_prompt_or_mdc(
                raw_bytes, artifact_format=ArtifactFormat.MDC, source=str(file_path)
            )
        if name_lower == "vocab.json" or name_lower.endswith(".vocab.json"):
            return self.validate_vocab_json(raw_bytes, source=str(file_path))
        if name_lower == "merges.txt" or name_lower.endswith(".merges.txt"):
            vocab_map: Mapping[str, int] | None = None
            if vocab_path is not None:
                vp = Path(vocab_path)
                self.validate_vocab_json(vp.read_bytes(), source=str(vp))
                vocab_map = _json_loads_no_duplicate_keys(
                    vp.read_text(encoding="utf-8"),
                    error_cls=TokenizerValidationError,
                    artifact_format=ArtifactFormat.VOCAB_JSON,
                )
            return self.validate_merges_txt(raw_bytes, vocab=vocab_map, source=str(file_path))
        if suffix_lower == ".mtok":
            return self.validate_mtok(raw_bytes, source=str(file_path))
        if suffix_lower == ".tflite":
            return self.validate_tflite(raw_bytes, source=str(file_path))
        if suffix_lower == ".keras":
            return self.validate_keras(raw_bytes, source=str(file_path))
        if suffix_lower == ".mlmodel":
            return self.validate_mlmodel(raw_bytes, source=str(file_path))

        raise ArtifactValidationError(
            f"FAIL_CLOSED: extensão/formato de artefato não suportado pela política: {file_path.name!r}.",
            reason="unsupported_artifact_format",
        )


_DEFAULT_VALIDATOR = ArtifactSecurityValidator()


def inspect_pickle_artifact(
    *,
    path: str | Path | None = None,
    data: bytes | None = None,
) -> PickleGuardDecision:
    """Inspeciona caminho e/ou bytes contra desserialização pickle (protocolos 0–5)."""
    return _DEFAULT_VALIDATOR.inspect_pickle(path=path, data=data)


def assert_not_pickle_artifact(
    *,
    path: str | Path | None = None,
    data: bytes | None = None,
) -> PickleGuardDecision:
    """Bloqueia em modo fail-closed artefatos `.pkl`/`.pickle` por extensão ou magic bytes 0–5."""
    return _DEFAULT_VALIDATOR.assert_not_pickle(path=path, data=data)


def validate_jinja_template(
    content: str | bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TemplateValidationResult:
    """Valida template `.jinja`/`.j2` com proteção anti-SSTI (sandbox/AST)."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_jinja_template(content, source=source)


def validate_prompt_or_mdc(
    content: str | bytes,
    *,
    artifact_format: ArtifactFormat,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TemplateValidationResult:
    """Valida estruturalmente `.prompt` ou `.mdc` em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_prompt_or_mdc(content, artifact_format=artifact_format, source=source)


def validate_vocab_json(
    data: str | bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TokenizerValidationResult:
    """Valida `vocab.json` em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_vocab_json(data, source=source)


def validate_merges_txt(
    data: str | bytes,
    *,
    vocab: Mapping[str, int] | None = None,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TokenizerValidationResult:
    """Valida `merges.txt` (e consistência com `vocab.json`) em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_merges_txt(data, vocab=vocab, source=source)


def validate_mtok(
    data: bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TokenizerValidationResult:
    """Valida artefato `.mtok` em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_mtok(data, source=source)


def validate_tflite(
    data: bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> PortableWeightValidationResult:
    """Valida cabeçalho FlatBuffer `TFL3` e integridade de `.tflite` em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_tflite(data, source=source)


def validate_keras(
    data: bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> PortableWeightValidationResult:
    """Valida artefato `.keras` (ZIP, CRC, `config.json`, `metadata.json`, anti-Lambda/pickle)."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_keras(data, source=source)


def validate_mlmodel(
    data: bytes,
    *,
    source: str | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> PortableWeightValidationResult:
    """Valida artefato `.mlmodel` CoreML Protobuf em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_mlmodel(data, source=source)


def validate_artifact_file(
    path: str | Path,
    *,
    vocab_path: str | Path | None = None,
    policy: ArtifactValidationPolicy | None = None,
) -> TemplateValidationResult | TokenizerValidationResult | PortableWeightValidationResult:
    """Valida arquivo em disco inferindo formato estritamente em modo fail-closed."""
    validator = _DEFAULT_VALIDATOR if policy is None else ArtifactSecurityValidator(policy)
    return validator.validate_file(path, vocab_path=vocab_path)


__all__ = [
    "ALLOWED_JINJA_CALLABLES",
    "ALLOWED_JINJA_METHODS",
    "ALLOWED_JINJA_TAGS",
    "ARTIFACT_SECURITY_INVARIANT",
    "ARTIFACT_SECURITY_SCHEMA_VERSION",
    "DEFAULT_MAX_ARCHIVE_MEMBERS",
    "DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES",
    "DEFAULT_MAX_MERGES_COUNT",
    "DEFAULT_MAX_PORTABLE_WEIGHT_BYTES",
    "DEFAULT_MAX_TEMPLATE_AST_DEPTH",
    "DEFAULT_MAX_TEMPLATE_BYTES",
    "DEFAULT_MAX_TEMPLATE_EXPRESSIONS",
    "DEFAULT_MAX_TOKENIZER_BYTES",
    "DEFAULT_MAX_VOCAB_SIZE",
    "FORBIDDEN_ARCHIVE_MEMBER_EXTENSIONS",
    "FORBIDDEN_JINJA_FILTERS",
    "FORBIDDEN_JINJA_TAGS",
    "FORBIDDEN_PICKLE_EXTENSIONS",
    "FORBIDDEN_SSTI_IDENTIFIERS",
    "HDF5_MAGIC",
    "KERAS_ZIP_MAGIC",
    "MTOK_BINARY_MAGIC",
    "NUMPY_NPY_MAGIC",
    "PICKLE_PROTOCOL_2_TO_5_MAGICS",
    "TFLITE_FLATBUFFER_MAGIC",
    "ArtifactFormat",
    "ArtifactSecurityValidator",
    "ArtifactSecurityValidatorProtocol",
    "ArtifactValidationError",
    "ArtifactValidationPolicy",
    "PickleDeserializationBlockedError",
    "PickleGuardDecision",
    "PickleGuardProtocol",
    "PortableWeightValidationError",
    "PortableWeightValidationResult",
    "PortableWeightValidatorProtocol",
    "TemplateSstiViolationError",
    "TemplateValidationResult",
    "TemplateValidatorProtocol",
    "TokenizerValidationError",
    "TokenizerValidationResult",
    "TokenizerValidatorProtocol",
    "ValidationStatus",
    "assert_not_pickle_artifact",
    "inspect_pickle_artifact",
    "validate_artifact_file",
    "validate_jinja_template",
    "validate_keras",
    "validate_merges_txt",
    "validate_mlmodel",
    "validate_mtok",
    "validate_prompt_or_mdc",
    "validate_tflite",
    "validate_vocab_json",
]
