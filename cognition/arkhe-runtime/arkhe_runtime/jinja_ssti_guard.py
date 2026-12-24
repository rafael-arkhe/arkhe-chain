"""Contrato fail-closed da guarda anti-SSTI para `.jinja`/`.j2` e validação de `.prompt`/`.mdc`.

Escopo exclusivo do PR 1 (`INV-ARKHE-09`):
- Bloqueia vetores de Server-Side Template Injection (SSTI) em templates `.jinja` e `.j2`
  (travessia dunder `__class__`/`__mro__`/`__subclasses__`/`__globals__`/`__builtins__`,
  filtros/callables perigosos como `|attr(...)`, `cycler`, `lipsum`, `namespace`, `eval`,
  `exec`, ofuscação por escapes `\x5f`/`\u005f` ou concatenação `~`, tags de inclusão
  `import`/`from`/`include`/`extends`/`call`/`do` e injeção em nomes de arquivos).
- Valida artefatos `.prompt` e `.mdc` (UTF-8 estrito, limite de tamanho, ausência de bytes
  nulos e caracteres BiDi Trojan Source, estrutura de frontmatter YAML em `.mdc` e `.prompt`,
  e aplicação da guarda anti-SSTI sobre blocos Jinja embutidos).
- Não trata tokenizers (`.mtok`, `merges.txt`, `vocab.json`) nem pesos/modelos
  (`.tflite`, `.keras`, `.mlmodel`), que são rejeitados em modo fail-closed (adiados para PR 2).
"""

from __future__ import annotations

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
    """Política determinística da guarda anti-SSTI e validação `.prompt`/`.mdc`."""

    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES
    max_jinja_blocks: int = DEFAULT_MAX_JINJA_BLOCKS
    forbidden_tags: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_TAGS
    forbidden_identifiers: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS
    forbidden_filters: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_FILTERS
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

    def validate_jinja(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
    ) -> TemplatePromptValidationReport: ...

    def validate_prompt(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
    ) -> TemplatePromptValidationReport: ...

    def validate_mdc(
        self,
        content: str | bytes,
        *,
        source_name: str = "<memory>",
    ) -> TemplatePromptValidationReport: ...


def validate_jinja_template(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed o conteúdo de um template `.jinja` ou `.j2` contra SSTI."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


def validate_prompt_artifact(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed um artefato `.prompt` (UTF-8, frontmatter opcional e anti-SSTI)."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


def validate_mdc_artifact(
    content: str | bytes,
    *,
    source_name: str = "<memory>",
    policy: JinjaSstiGuardPolicy | None = None,
) -> TemplatePromptValidationReport:
    """Valida em modo fail-closed um artefato `.mdc` (frontmatter YAML estrito, corpo e anti-SSTI)."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


def validate_template_or_prompt_file(
    path: Path | str,
    *,
    policy: JinjaSstiGuardPolicy | None = None,
    relative_to: Path | str | None = None,
) -> TemplatePromptValidationReport:
    """Valida um arquivo em disco exclusivamente com extensão `.jinja`, `.j2`, `.prompt` ou `.mdc`."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


def validate_template_tree(
    root_dir: Path | str,
    *,
    policy: JinjaSstiGuardPolicy | None = None,
    allow_empty: bool = False,
) -> tuple[TemplatePromptValidationReport, ...]:
    """Percorre e valida todos os arquivos `.jinja`, `.j2`, `.prompt` e `.mdc` sob `root_dir`."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


def compute_prompt_bundle_sha256(
    reports: Iterable[TemplatePromptValidationReport],
) -> str:
    """Calcula o digest SHA-256 canônico e determinístico de um conjunto de relatórios validados."""
    raise NotImplementedError("Contrato declarado no Commit 1; implementação no Commit 2.")


__all__ = [
    "DEFAULT_FORBIDDEN_JINJA_FILTERS",
    "DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS",
    "DEFAULT_FORBIDDEN_JINJA_TAGS",
    "DEFAULT_MAX_ARTIFACT_BYTES",
    "DEFAULT_MAX_JINJA_BLOCKS",
    "JINJA_SSTI_GUARD_INVARIANT",
    "JINJA_SSTI_GUARD_SCHEMA_VERSION",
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
