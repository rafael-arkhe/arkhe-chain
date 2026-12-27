#!/usr/bin/env python3
"""Parsing estrito AACA/F0.1 para JSON e YAML (fail-closed).

Garantias de segurança deste módulo:
- Rejeita chaves duplicadas (literais ou equivalentes em normalização Unicode NFC)
  em qualquer nível de objetos JSON e mapeamentos YAML.
- Rejeita constantes numéricas não finitas (``NaN``, ``Infinity``, ``-Infinity`` em JSON;
  ``.nan``, ``.inf``, ``-.inf`` em YAML).
- Exige decodificação UTF-8 estrita (``errors="strict"``), rejeitando bytes inválidos e
  surrogates isolados — inclusive surrogates UTF-16 desemparelhados obtidos após a
  decodificação de escapes JSON (``\\uD800``..``\\uDFFF``) em chaves ou valores.
- Expõe hierarquia explícita de exceções (:class:`StrictParseError` e subclasses herdando
  de ``ValueError``) para tratamento determinístico fail-closed pelos auditores e CLIs.
"""

from __future__ import annotations

import json
import math
import unicodedata
from collections.abc import Hashable
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore[import-untyped]
except ModuleNotFoundError:  # pragma: no cover - fallback quando PyYAML não está instalado
    yaml = None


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


def _resolve_source(raw_or_path: str | bytes | Path, source: str | None, default: str) -> str:
    if source is not None:
        return source
    if isinstance(raw_or_path, Path):
        return str(raw_or_path)
    return default


def _read_strict_utf8(raw_or_path: str | bytes | Path, *, source: str) -> str:
    if isinstance(raw_or_path, Path):
        raw_bytes = raw_or_path.read_bytes()
        try:
            return raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictInvalidUtf8Error(f"UTF-8 inválido em '{source}': {exc}") from exc
    if isinstance(raw_or_path, (bytes, bytearray, memoryview)):
        try:
            return bytes(raw_or_path).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictInvalidUtf8Error(f"UTF-8 inválido em '{source}': {exc}") from exc
    if isinstance(raw_or_path, str):
        try:
            raw_or_path.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise StrictInvalidUtf8Error(
                f"Sequência UTF-8/surrogate inválida em '{source}': {exc}"
            ) from exc
        return raw_or_path
    raise StrictParseError(
        f"Entrada incompatível para parsing estrito em '{source}': {type(raw_or_path).__name__}."
    )


def _reject_json_constant(constant: str) -> Any:
    raise StrictNonFiniteNumberError(
        f"Constante numérica não finita proibida em JSON: {constant!r}."
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        norm_key = unicodedata.normalize("NFC", key)
        if key in result or norm_key in seen_nfc:
            raise StrictDuplicateKeyError(f"Chave JSON duplicada detectada: {key!r}.")
        seen_nfc.add(norm_key)
        result[key] = value
    return result


def _assert_no_surrogates(value: Any, *, source: str) -> None:
    """Rejeita surrogates UTF-16 isolados em qualquer nó decodificado (travessia iterativa O(n))."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise StrictInvalidUtf8Error(
                    f"Surrogate UTF-16 isolado detectado após decodificação JSON em '{source}': {exc}"
                ) from exc
        elif isinstance(current, dict):
            for key, item in current.items():
                stack.append(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def strict_json_loads(raw: str | bytes, *, source: str = "<json>") -> Any:
    """Analisa JSON em modo estrito AACA/F0.1.

    Contrato pós-decodificação: rejeita surrogates UTF-16 desemparelhados
    (inclusive sequências escapadas ``\\uD800``..``\\uDFFF`` em strings, chaves
    ou estruturas aninhadas) lançando :class:`StrictInvalidUtf8Error`.

    Raises:
        StrictInvalidUtf8Error: Se ``raw`` contiver UTF-8 inválido ou surrogate
            UTF-16 isolado (bruto ou escapado após a decodificação JSON).
        StrictDuplicateKeyError: Se houver chave duplicada (literal ou NFC) em qualquer objeto.
        StrictNonFiniteNumberError: Se houver ``NaN``, ``Infinity`` ou ``-Infinity``.
        StrictParseError: Para qualquer outro erro sintático de JSON.
    """
    text = _read_strict_utf8(raw, source=source)
    try:
        decoded = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except StrictParseError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictParseError(f"JSON inválido em '{source}': {exc}") from exc
    _assert_no_surrogates(decoded, source=source)
    return decoded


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
    resolved_source = _resolve_source(raw_or_path, source, "<json>")
    text = _read_strict_utf8(raw_or_path, source=resolved_source)
    loaded = strict_json_loads(text, source=resolved_source)
    if not isinstance(loaded, dict):
        raise StrictInvalidRootError(
            f"Raiz de '{resolved_source}' deve ser um objeto JSON (obtido: {type(loaded).__name__})."
        )
    return loaded


if yaml is not None:

    class _StrictSafeLoader(yaml.SafeLoader):
        """Loader YAML fail-closed rejeitando chaves duplicadas (literal/NFC) e floats não finitos."""

    def _strict_construct_mapping(
        loader: _StrictSafeLoader,
        node: yaml.MappingNode,
        deep: bool = False,
    ) -> dict[Any, Any]:
        seen_keys: set[Any] = set()
        seen_nfc: set[str] = set()
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                raise StrictParseError(
                    f"Chave YAML não hashável rejeitada em modo estrito: {key!r}."
                )
            if isinstance(key, str):
                norm_key = unicodedata.normalize("NFC", key)
                if key in seen_keys or norm_key in seen_nfc:
                    raise StrictDuplicateKeyError(f"Chave YAML duplicada detectada: {key!r}.")
                seen_nfc.add(norm_key)
            elif key in seen_keys:
                raise StrictDuplicateKeyError(f"Chave YAML duplicada detectada: {key!r}.")
            seen_keys.add(key)
        return super(_StrictSafeLoader, loader).construct_mapping(node, deep=deep)

    def _strict_construct_float(
        loader: _StrictSafeLoader,
        node: yaml.ScalarNode,
    ) -> float:
        value = yaml.SafeLoader.construct_yaml_float(loader, node)
        if not math.isfinite(value):
            raise StrictNonFiniteNumberError(
                f"Constante numérica não finita proibida em YAML: {node.value!r}."
            )
        return value

    _StrictSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _strict_construct_mapping,
    )
    _StrictSafeLoader.add_constructor(
        "tag:yaml.org,2002:float",
        _strict_construct_float,
    )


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
    if yaml is None:
        raise RuntimeError("PyYAML é obrigatório para parsing estrito YAML.")
    resolved_source = _resolve_source(raw_or_path, source, "<yaml>")
    text = _read_strict_utf8(raw_or_path, source=resolved_source)
    try:
        return yaml.load(text, Loader=_StrictSafeLoader)
    except StrictParseError:
        raise
    except yaml.YAMLError as exc:
        raise StrictParseError(f"YAML inválido em '{resolved_source}': {exc}") from exc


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
    if yaml is None:
        raise RuntimeError("PyYAML é obrigatório para parsing estrito YAML.")
    resolved_source = _resolve_source(raw_or_path, source, "<yaml-stream>")
    text = _read_strict_utf8(raw_or_path, source=resolved_source)
    try:
        return list(yaml.load_all(text, Loader=_StrictSafeLoader))
    except StrictParseError:
        raise
    except yaml.YAMLError as exc:
        raise StrictParseError(f"YAML inválido em '{resolved_source}': {exc}") from exc
