"""Superfície HTTP /reality-compiler/v1, CLI e portão de prontidão RC-AC01..RC-AC25.

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft (Onda 2 — PR 4/4).
Núcleo 100% Python 3.12 stdlib com adaptador opcional lazy para FastAPI e
descoberta dinâmica dos subsistemas da Onda 1 via ``importlib``.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from http.server import ThreadingHTTPServer
from typing import Any, Protocol, TextIO, runtime_checkable

CONTRACT_VERSION: str = "v0.1-draft"
API_PREFIX: str = "/reality-compiler/v1"

EXIT_OK: int = 0
EXIT_EPISTEMIC_OR_GATE_REJECTED: int = 2

WAVE1_SUBSYSTEM_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "reality_compiler.ir_contracts",
        ("ObservationGateway", "EpistemicParser"),
    ),
    (
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator", "VerifiedCompiler", "ExecutionEngine"),
    ),
    (
        "reality_compiler.evaluation_revision",
        (
            "SealedHoldoutVault",
            "NegativeEvidenceLedger",
            "TheoryRevisionEngine",
            "run_rc_lab_001",
        ),
    ),
)


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityCompilerServiceError(Exception):
    """Exceção base fail-closed da superfície de serviço e CLI do Reality Compiler."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 500,
        error_code: str = "INTERNAL_ERROR",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details: dict[str, Any] = dict(details) if details is not None else {}


class InvalidPayloadError(RealityCompilerServiceError):
    """Lançada quando o payload de entrada é malformado ou inválido (HTTP 400)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "INVALID_PAYLOAD",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=400, error_code=error_code, details=details)


class EpistemicRejectionError(RealityCompilerServiceError):
    """Lançada em violação epistêmica ou de verificação fail-closed (HTTP 422)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "EPISTEMIC_REJECTION",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=422, error_code=error_code, details=details)


class SubsystemUnavailableError(RealityCompilerServiceError):
    """Lançada quando um subsistema requerido da Onda 1 não está disponível (HTTP 503)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "SUBSYSTEM_UNAVAILABLE",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=503, error_code=error_code, details=details)


# ---------------------------------------------------------------------------
# Enumerações canônicas
# ---------------------------------------------------------------------------


class ReadinessVerdict(str, Enum):
    """Veredito fail-closed do portão de prontidão RC-AC01..RC-AC25."""

    FREEZE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
    READY_FOR_REVIEW = "READY_FOR_REVIEW"


class ComplianceStatus(str, Enum):
    """Estado individual de cada critério de conformidade RC-AC01..RC-AC25."""

    PASS = "PASS"
    FAIL = "FAIL"
    MISSING_SUBSYSTEM = "MISSING_SUBSYSTEM"
    PENDING = "PENDING"


# ---------------------------------------------------------------------------
# Contratos de dados imutáveis (frozen dataclasses)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubsystemBinding:
    """Resultado da descoberta dinâmica de um módulo subsistema da Onda 1."""

    module_name: str
    available: bool
    expected_symbols: tuple[str, ...]
    present_symbols: tuple[str, ...]
    missing_symbols: tuple[str, ...]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o vínculo de subsistema para dicionário JSON-safe."""
        raise NotImplementedError


@dataclass(frozen=True)
class ComplianceCheckResult:
    """Resultado auditável de um critério individual RC-AC01..RC-AC25."""

    criterion_id: str
    title: str
    subsystem: str
    status: ComplianceStatus
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do critério para dicionário JSON-safe."""
        raise NotImplementedError


@dataclass(frozen=True)
class ReadinessReport:
    """Relatório consolidado do portão de prontidão RC-AC01..RC-AC25."""

    contract_version: str
    verdict: ReadinessVerdict
    checks: tuple[ComplianceCheckResult, ...]
    subsystems: tuple[SubsystemBinding, ...]
    missing_subsystems: tuple[str, ...]
    failing_criteria: tuple[str, ...]
    pending_criteria: tuple[str, ...]
    generated_at_utc: str
    report_digest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de prontidão para dicionário JSON-safe."""
        raise NotImplementedError


@dataclass(frozen=True)
class ApiRequest:
    """Requisição HTTP normalizada recebida pela superfície /reality-compiler/v1."""

    method: str
    path: str
    body: Mapping[str, Any] | None = None
    headers: tuple[tuple[str, str], ...] = ()
    query_params: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ApiResponse:
    """Resposta HTTP imutável produzida pela superfície /reality-compiler/v1."""

    status_code: int
    body: Mapping[str, Any]
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json; charset=utf-8"),)


# ---------------------------------------------------------------------------
# Protocolos públicos (Interfaces)
# ---------------------------------------------------------------------------


@runtime_checkable
class RealityCompilerBackend(Protocol):
    """Protocolo injetável de backend conectando Onda 1 e superfície Onda 2."""

    def discover_subsystems(self) -> tuple[SubsystemBinding, ...]: ...

    def ingest_observation(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def validate_hypothesis(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def compile_model(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def evaluate_theory(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def run_rc_lab_001(self, *, seed: int = 42) -> dict[str, Any]: ...


@runtime_checkable
class ComplianceGateProtocol(Protocol):
    """Protocolo do portão fail-closed de prontidão RC-AC01..RC-AC25."""

    def evaluate_readiness(
        self,
        *,
        subsystems: Sequence[SubsystemBinding] | None = None,
    ) -> ReadinessReport: ...


@runtime_checkable
class RealityCompilerServiceProtocol(Protocol):
    """Protocolo público da superfície de serviço /reality-compiler/v1."""

    def handle(self, request: ApiRequest) -> ApiResponse: ...

    def health(self) -> dict[str, Any]: ...

    def readiness(self) -> ReadinessReport: ...


# ---------------------------------------------------------------------------
# Assinaturas públicas (stub da interface — implementação no Commit 2)
# ---------------------------------------------------------------------------


def discover_subsystems() -> tuple[SubsystemBinding, ...]:
    """Descobre dinamicamente via importlib os subsistemas da Onda 1."""
    raise NotImplementedError


def evaluate_readiness(
    *,
    subsystems: Sequence[SubsystemBinding] | None = None,
    backend: RealityCompilerBackend | None = None,
) -> ReadinessReport:
    """Avalia fail-closed os critérios RC-AC01..RC-AC25 e emite o veredito."""
    raise NotImplementedError


class RealityCompilerService:
    """Serviço principal da superfície /reality-compiler/v1."""

    def __init__(self, backend: RealityCompilerBackend | None = None) -> None:
        raise NotImplementedError

    def handle(self, request: ApiRequest) -> ApiResponse:
        """Processa uma requisição ApiRequest e retorna ApiResponse."""
        raise NotImplementedError

    def health(self) -> dict[str, Any]:
        """Retorna estado de saúde, subsistemas descobertos e versão do contrato."""
        raise NotImplementedError

    def readiness(self) -> ReadinessReport:
        """Executa o portão RC-AC01..RC-AC25 e retorna ReadinessReport."""
        raise NotImplementedError


class RealityCompilerHTTPServer(ThreadingHTTPServer):
    """Servidor HTTP stdlib (ThreadingHTTPServer) expondo /reality-compiler/v1."""

    def __init__(
        self,
        server_address: tuple[str, int],
        service: RealityCompilerService | None = None,
        *,
        quiet: bool = True,
    ) -> None:
        raise NotImplementedError


def build_fastapi_app(service: RealityCompilerService) -> Any:
    """Cria adaptador lazy FastAPI para a superfície /reality-compiler/v1."""
    raise NotImplementedError


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para python -m reality_compiler.service_cli."""
    raise NotImplementedError


def main(
    argv: Sequence[str] | None = None,
    *,
    service: RealityCompilerService | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Ponto de entrada determinístico do CLI do Reality Compiler."""
    raise NotImplementedError
