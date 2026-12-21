"""Esqueleto mínimo de pacote Python gerenciado com uv no ecossistema Arkhe."""

from __future__ import annotations


class ServiceContractError(ValueError):
    """Erro determinístico lançado quando uma entrada viola o contrato fail-closed."""


def validate_request_id(request_id: str) -> str:
    """Valida e normaliza um identificador de requisição em modo fail-closed."""
    normalized = request_id.strip()
    if not normalized:
        raise ServiceContractError("identificador de requisição vazio")
    return normalized


__all__ = ["ServiceContractError", "validate_request_id"]
