"""Contrato de interface para guarda compartilhada de egresso HTTP fail-closed em `verification/`.

Consumida por `verification/preflight/arkhe_preflight.py` e verificadores irmãos para
impor validação anti-SSRF, bloqueio de redirecionamentos, timeouts explícitos de conexão
e leitura, leitura limitada de corpo de resposta e allowlist opcional via variável de
ambiente (`ARKHE_VERIFICATION_EGRESS_ALLOWLIST`).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

EGRESS_ALLOWLIST_ENV = "ARKHE_VERIFICATION_EGRESS_ALLOWLIST"
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_CONNECT_TIMEOUT_SECS = 5.0
DEFAULT_READ_TIMEOUT_SECS = 15.0

FORBIDDEN_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "metadata.aws.internal",
        "instance-data",
    }
)


class EgressBlockedError(ValueError):
    """Erro fail-closed levantado quando um destino ou resposta HTTP viola a política de egresso."""


def parse_allowlist_env(
    env_var: str = EGRESS_ALLOWLIST_ENV,
    environ: Mapping[str, str] | None = None,
) -> frozenset[str] | None:
    """Lê a allowlist opcional de hosts a partir da variável de ambiente configurada."""
    raise NotImplementedError("Contrato de interface — implementação pendente no Commit 2")


def validate_egress_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
) -> str:
    """Valida a URL de egresso HTTP de forma fail-closed contra SSRF, userinfo e allowlist."""
    raise NotImplementedError("Contrato de interface — implementação pendente no Commit 2")


def read_response_bytes_bounded(
    response: Any,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> bytes:
    """Lê o corpo da resposta HTTP respeitando estritamente o limite máximo de bytes."""
    raise NotImplementedError("Contrato de interface — implementação pendente no Commit 2")


def guarded_request(
    method: str,
    url: str,
    *,
    json_body: Any = None,
    headers: Mapping[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
    read_timeout: float = DEFAULT_READ_TIMEOUT_SECS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
    session: Any = None,
) -> tuple[int, bytes]:
    """Executa uma requisição HTTP endurecida (sem redirecionamentos, com timeout e limite de corpo)."""
    raise NotImplementedError("Contrato de interface — implementação pendente no Commit 2")


def guarded_post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECS,
    read_timeout: float = DEFAULT_READ_TIMEOUT_SECS,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allow_loopback_http: bool = False,
    allowlist: Iterable[str] | None = None,
    allowlist_env: str | None = EGRESS_ALLOWLIST_ENV,
    resolve_dns: bool = False,
    session: Any = None,
) -> Any:
    """Envia POST JSON sob a guarda de egresso fail-closed e decodifica o JSON de resposta."""
    raise NotImplementedError("Contrato de interface — implementação pendente no Commit 2")
