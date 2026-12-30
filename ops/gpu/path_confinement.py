"""Helper compartilhado (stdlib-only) de confinamento de caminhos para runners em ops/gpu/."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class PathConfinementError(ValueError):
    """Erro fail-closed emitido quando um caminho viola confinamento de diretorio."""


def resolve_confined_path(
    raw_path: Any,
    *,
    base_dir: Path,
    field_name: str,
    base_label: str = "diretorio base",
) -> tuple[str, Path]:
    """Valida e resolve um caminho relativo estritamente confinado sob `base_dir`.

    Rejeita valores nao-string, strings vazias/whitespace, bytes nulos, caracteres de
    controle/nao-imprimiveis, caminhos absolutos, segmentos `..` e symlinks que escapem
    ou apontem para o proprio `base_dir`.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathConfinementError(f"{field_name} deve ser string nao vazia")
    if "\x00" in raw_path:
        raise PathConfinementError(f"{field_name} contem byte nulo invalido: {raw_path!r}")
    if not raw_path.isprintable():
        raise PathConfinementError(
            f"{field_name} deve ser string nao vazia sem caracteres de controle: {raw_path!r}"
        )
    candidate = Path(raw_path)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise PathConfinementError(
            f"{field_name} deve ser caminho relativo confinado ao {base_label}: {raw_path!r}"
        )
    base = base_dir.resolve()
    resolved = (base / candidate).resolve()
    if resolved == base or not resolved.is_relative_to(base):
        raise PathConfinementError(f"{field_name} escapa do {base_label} ({base}): {raw_path!r}")
    return raw_path, resolved
