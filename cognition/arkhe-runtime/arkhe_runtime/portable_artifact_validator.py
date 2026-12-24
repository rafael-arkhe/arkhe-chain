"""Validador unificado fail-closed para templates, tokenizers e pesos portáteis.

Define o contrato canônico (`INV-ARKHE-09`) para validação estrutural e de segurança
de 10 formatos de artefatos portáteis antes de carregamento, execução ou promoção no
`ModelArtifactManifest`:

- Templates: `.jinja`, `.j2`, `.prompt`, `.mdc`
- Tokenizers: `.mtok`, `merges.txt`, `vocab.json`
- Pesos portáteis: `.tflite`, `.keras`, `.mlmodel`
"""

from __future__ import annotations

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

TFLITE_MAGIC_BYTES: bytes = b"TFL3"
HDF5_MAGIC_BYTES: bytes = b"\x89HDF\r\n\x1a\n"
ZIP_MAGIC_BYTES: bytes = b"PK\x03\x04"
MTOK_MAGIC_BYTES: bytes = b"MTOK"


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
                    f"Limite '{field_name}' deve ser inteiro estritamente positivo; recebido {value!r}."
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


__all__ = [
    "FORBIDDEN_JINJA_DUNDERS",
    "FORBIDDEN_JINJA_SYMBOLS",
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
    "ValidationVerdict",
]
