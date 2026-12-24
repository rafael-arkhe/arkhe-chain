"""Contrato fail-closed de validação de artefatos de IA e bloqueio determinístico de pickle.

Define tipos, políticas, exceções e protocolos (`INV-ARKHE-09`) para validação de:
1. Templates: `.jinja`/`.j2` (proteção anti-SSTI por sandbox/AST) e `.prompt`/`.mdc` (estrutura).
2. Tokenizers: `.mtok`, `merges.txt` e `vocab.json` (consistência e limites de tamanho).
3. Pesos portáteis: `.tflite`, `.keras` e `.mlmodel` (cabeçalho/magic e integridade).
4. Bloqueio fail-closed contra desserialização insegura de `.pkl`/`.pickle` (por extensão e por
   magic bytes dos protocolos pickle 0–5).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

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

PICKLE_PROTOCOL_2_TO_5_MAGICS: dict[int, bytes] = {
    2: b"\x80\x02",
    3: b"\x80\x03",
    4: b"\x80\x04",
    5: b"\x80\x05",
}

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

TFLITE_FLATBUFFER_MAGIC = b"TFL3"
KERAS_ZIP_MAGIC = b"PK\x03\x04"
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
MTOK_BINARY_MAGIC = b"MTOK"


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


__all__ = [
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
    "FORBIDDEN_JINJA_FILTERS",
    "FORBIDDEN_JINJA_TAGS",
    "FORBIDDEN_PICKLE_EXTENSIONS",
    "FORBIDDEN_SSTI_IDENTIFIERS",
    "HDF5_MAGIC",
    "KERAS_ZIP_MAGIC",
    "MTOK_BINARY_MAGIC",
    "PICKLE_PROTOCOL_2_TO_5_MAGICS",
    "TFLITE_FLATBUFFER_MAGIC",
    "ArtifactFormat",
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
]
