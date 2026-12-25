#!/usr/bin/env python3
"""Contrato centralizado de parsing estrito AACA/F0.1 para JSON e YAML (fail-closed).

Garantias de segurança deste módulo:
- Rejeita chaves duplicadas (literais ou equivalentes em normalização Unicode NFC)
  em qualquer nível de objetos JSON e mapeamentos YAML.
- Rejeita constantes numéricas não finitas (``NaN``, ``Infinity``, ``-Infinity`` em JSON;
  ``.nan``, ``.inf``, ``-.inf`` em YAML).
- Exige decodificação UTF-8 estrita (``errors="strict"``), rejeitando bytes inválidos e
  surrogates isolados.
- Expõe hierarquia explícita de exceções (:class:`StrictParseError` e subclasses herdando
  de ``ValueError``) para tratamento determinístico fail-closed pelos auditores e CLIs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


class StrictParseError(ValueError):
    """Erro base fail-closed para falhas de parsing estrito JSON/YAML (contrato AACA/F0.1)."""


class StrictDuplicateKeyError(StrictParseError):
    """Erro fail-closed ao detectar chave duplicada (literal ou NFC) em JSON ou YAML."""


class StrictNonFiniteNumberError(StrictParseError):
    """Erro fail-closed ao detectar constante numérica não finita (NaN/Infinity) em JSON ou YAML."""


class StrictInvalidUtf8Error(StrictParseError):
    """Erro fail-closed ao detectar sequência UTF-8 inválida ou surrogate isolado."""


class StrictInvalidRootError(StrictParseError):
    """Erro fail-closed quando a raiz JSON não é um objeto (``dict``)."""


def strict_json_loads(raw: str | bytes, *, source: str = "<json>") -> Any:
    """Analisa JSON em modo estrito AACA/F0.1.

    Raises:
        StrictInvalidUtf8Error: Se ``raw`` contiver UTF-8 inválido ou surrogate isolado.
        StrictDuplicateKeyError: Se houver chave duplicada (literal ou NFC) em qualquer objeto.
        StrictNonFiniteNumberError: Se houver ``NaN``, ``Infinity`` ou ``-Infinity``.
        StrictParseError: Para qualquer outro erro sintático de JSON.
    """
    raise NotImplementedError("Contrato strict_json_loads ainda não implementado.")


def strict_json_load_object(
    raw_or_path: str | bytes | Path,
    *,
    source: str | None = None,
) -> dict[str, Any]:
    """Lê e analisa um objeto JSON raiz (``dict``) em modo estrito AACA/F0.1.

    Raises:
        OSError: Se ``raw_or_path`` for um ``Path`` ilegível ou ausente.
        StrictInvalidUtf8Error: Se o conteúdo não for UTF-8 válido.
        StrictDuplicateKeyError: Se houver chave duplicada (literal ou NFC).
        StrictNonFiniteNumberError: Se houver ``NaN``, ``Infinity`` ou ``-Infinity``.
        StrictInvalidRootError: Se a raiz JSON não for um objeto (``dict``).
        StrictParseError: Para qualquer outro erro sintático de JSON.
    """
    raise NotImplementedError("Contrato strict_json_load_object ainda não implementado.")


def strict_yaml_safe_load(
    raw_or_path: str | bytes | Path,
    *,
    source: str | None = None,
) -> Any:
    """Lê e analisa um documento YAML em modo estrito fail-closed.

    Raises:
        OSError: Se ``raw_or_path`` for um ``Path`` ilegível ou ausente.
        RuntimeError: Se PyYAML não estiver disponível no ambiente.
        StrictInvalidUtf8Error: Se o conteúdo não for UTF-8 válido.
        StrictDuplicateKeyError: Se houver chave duplicada (literal ou NFC) em mapeamento YAML.
        StrictNonFiniteNumberError: Se houver float não finito (``.nan``, ``.inf``, ``-.inf``).
        StrictParseError: Para qualquer outro erro sintático de YAML.
    """
    raise NotImplementedError("Contrato strict_yaml_safe_load ainda não implementado.")


def strict_yaml_safe_load_all(
    raw_or_path: str | bytes | Path,
    *,
    source: str | None = None,
) -> list[Any]:
    """Lê e analisa um stream multi-documento YAML em modo estrito fail-closed.

    Raises:
        OSError: Se ``raw_or_path`` for um ``Path`` ilegível ou ausente.
        RuntimeError: Se PyYAML não estiver disponível no ambiente.
        StrictInvalidUtf8Error: Se o conteúdo não for UTF-8 válido.
        StrictDuplicateKeyError: Se houver chave duplicada (literal ou NFC) em mapeamento YAML.
        StrictNonFiniteNumberError: Se houver float não finito (``.nan``, ``.inf``, ``-.inf``).
        StrictParseError: Para qualquer outro erro sintático de YAML.
    """
    raise NotImplementedError("Contrato strict_yaml_safe_load_all ainda não implementado.")
