"""Contratos de avaliação sombra pré-execução (`ShadowEvaluator` e `ShadowBackend`).

Define protocolos e tipos de entrada/saída para avaliação sombra determinística
antes de `E_EXEC`, com suporte a interrupção fail-closed (`HALT`) em divergência
ou falha de backend.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

SHADOW_EVAL_DIVERGENCE_CODE = "shadow_eval_divergence"
SHADOW_EVAL_BACKEND_ERROR_CODE = "shadow_eval_backend_error"


class ShadowBackendError(RuntimeError):
    """Erro fail-closed disparado quando o backend sombra falha ou excede timeout."""


@dataclass(frozen=True)
class ShadowEffectSnapshot:
    """Resumo determinístico de efeitos esperados ou simulados de uma ação."""

    action: str
    digest: str
    modified_targets: tuple[str, ...] = ()
    safety_invariants_ok: bool = True
    violated_invariants: tuple[str, ...] = ()
    metrics: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "digest": self.digest,
            "modified_targets": list(self.modified_targets),
            "safety_invariants_ok": bool(self.safety_invariants_ok),
            "violated_invariants": list(self.violated_invariants),
            "metrics": dict(self.metrics),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ShadowActionRequest:
    """Requisição de avaliação sombra pré-execução para uma ação candidata."""

    action: str
    goal: str
    anchor: str
    step_index: int
    telemetry: dict[str, Any]
    expected_effect: ShadowEffectSnapshot
    tolerance: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ShadowDivergenceReason:
    """Motivo estruturado de divergência detectada entre efeito esperado e simulado."""

    code: str
    detail: str
    expected_digest: str
    simulated_digest: str
    unexpected_targets: tuple[str, ...] = ()
    violated_invariants: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "detail": self.detail,
            "expected_digest": self.expected_digest,
            "simulated_digest": self.simulated_digest,
            "unexpected_targets": list(self.unexpected_targets),
            "violated_invariants": list(self.violated_invariants),
        }


@dataclass(frozen=True)
class ShadowVerdict:
    """Veredito final da avaliação sombra pré-execução (`Converged` ou `Diverged`)."""

    status: Literal["Converged", "Diverged"]
    shadow_eval_digest: str
    expected_digest: str
    simulated_digest: str
    backend_name: str
    divergence: ShadowDivergenceReason | None = None
    elapsed_ms: float = 0.0

    @property
    def is_converged(self) -> bool:
        return self.status == "Converged" and self.divergence is None

    @classmethod
    def converged(
        cls,
        *,
        shadow_eval_digest: str,
        expected_digest: str,
        simulated_digest: str,
        backend_name: str,
        elapsed_ms: float = 0.0,
    ) -> ShadowVerdict:
        return cls(
            status="Converged",
            shadow_eval_digest=shadow_eval_digest,
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            divergence=None,
            elapsed_ms=elapsed_ms,
        )

    @classmethod
    def diverged(
        cls,
        *,
        shadow_eval_digest: str,
        expected_digest: str,
        simulated_digest: str,
        backend_name: str,
        reason: ShadowDivergenceReason,
        elapsed_ms: float = 0.0,
    ) -> ShadowVerdict:
        return cls(
            status="Diverged",
            shadow_eval_digest=shadow_eval_digest,
            expected_digest=expected_digest,
            simulated_digest=simulated_digest,
            backend_name=backend_name,
            divergence=reason,
            elapsed_ms=elapsed_ms,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "converged": self.is_converged,
            "shadow_eval_digest": self.shadow_eval_digest,
            "expected_digest": self.expected_digest,
            "simulated_digest": self.simulated_digest,
            "backend_name": self.backend_name,
            "divergence": None if self.divergence is None else self.divergence.to_dict(),
            "elapsed_ms": float(self.elapsed_ms),
        }


@runtime_checkable
class ShadowBackend(Protocol):
    """Protocolo plugável de execução sombra isolada (in-process ou KVM air-gapped)."""

    @property
    def name(self) -> str: ...

    def simulate(self, request: ShadowActionRequest) -> ShadowEffectSnapshot: ...


@runtime_checkable
class ShadowEvaluator(Protocol):
    """Protocolo do avaliador sombra pré-execução com veredito determinístico."""

    def evaluate(self, request: ShadowActionRequest) -> ShadowVerdict: ...


__all__ = [
    "SHADOW_EVAL_BACKEND_ERROR_CODE",
    "SHADOW_EVAL_DIVERGENCE_CODE",
    "ShadowActionRequest",
    "ShadowBackend",
    "ShadowBackendError",
    "ShadowDivergenceReason",
    "ShadowEffectSnapshot",
    "ShadowEvaluator",
    "ShadowVerdict",
]
