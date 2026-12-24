"""Contratos e interface fail-closed do gate **INT-G1** (Inner Probing).

Declara os tipos imutáveis, códigos de status e o protocolo estrutural
`InnerProbingProtocol` para validação de evidências de sondagem interna
(ativações, RMS e escores de anomalia) vinculadas ao `EffectLedger`
(`arkhe.effect-ledger.v1`) via `inner_probe_digest`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

INT_G1_GATE_ID: str = "INT-G1"
INT_G1_SCHEMA_VERSION: str = "arkhe.int-g1.inner-probing.v1"
INNER_PROBE_DIGEST_DOMAIN: bytes = b"ARKHE:INT_G1:INNER_PROBE:v1\0"

DEFAULT_MAX_ANOMALY_SCORE: float = 0.25
DEFAULT_MIN_ACTIVATION_RMS: float = 1e-6
DEFAULT_MAX_ACTIVATION_RMS: float = 100.0


class InnerProbingError(ValueError):
    """Erro determinístico fail-closed do gate de sondagem interna INT-G1."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "inner_probing_error",
        invariant: str = INT_G1_GATE_ID,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class InnerProbeStatus(str, Enum):
    """Estados determinísticos de veredito do gate INT-G1."""

    APPROVED = "APPROVED"
    REJECTED_MISSING_PROBE = "REJECTED_MISSING_PROBE"
    REJECTED_TAMPERED_DIGEST = "REJECTED_TAMPERED_DIGEST"
    REJECTED_ANOMALY_THRESHOLD = "REJECTED_ANOMALY_THRESHOLD"
    REJECTED_ACTIVATION_BOUNDS = "REJECTED_ACTIVATION_BOUNDS"
    REJECTED_INVALID_EVIDENCE = "REJECTED_INVALID_EVIDENCE"


@dataclass(frozen=True)
class InnerProbePolicy:
    """Política fail-closed de admissão de evidências internas para o gate INT-G1."""

    max_anomaly_score: float = DEFAULT_MAX_ANOMALY_SCORE
    min_activation_rms: float = DEFAULT_MIN_ACTIVATION_RMS
    max_activation_rms: float = DEFAULT_MAX_ACTIVATION_RMS
    required_probe_layers: tuple[str, ...] = ()
    require_non_empty_layers: bool = True


@dataclass(frozen=True)
class InnerProbeReading:
    """Leitura determinística de uma sonda interna em uma camada do modelo."""

    layer_name: str
    activation_rms: float
    anomaly_score: float
    probe_label: str = "linear_probe"


@dataclass(frozen=True)
class InnerProbeEvidence:
    """Evidência estruturada de sondagem interna associada a uma operação."""

    probe_id: str
    operation_id: str
    model_digest: str
    mean_activation_rms: float
    readings: tuple[InnerProbeReading, ...]
    observed_at: int
    schema_version: str = INT_G1_SCHEMA_VERSION
    claimed_digest: str | None = None


@dataclass(frozen=True)
class InnerProbeDecision:
    """Decisão determinística fail-closed emitida pelo gate INT-G1."""

    approved: bool
    status: InnerProbeStatus
    reason: str
    inner_probe_digest: str | None
    operation_id: str
    probe_id: str
    gate_id: str = INT_G1_GATE_ID
    schema_version: str = INT_G1_SCHEMA_VERSION


@runtime_checkable
class InnerProbingProtocol(Protocol):
    """Protocolo estrutural para avaliadores fail-closed do gate INT-G1."""

    def compute_digest(self, evidence: InnerProbeEvidence) -> str:
        """Calcula o digest SHA-256 canônico (JCS + domínio) da evidência interna."""
        ...

    def verify_digest(self, evidence: InnerProbeEvidence, expected_digest: str) -> bool:
        """Verifica em tempo constante se a evidência corresponde ao digest esperado."""
        ...

    def evaluate(
        self,
        evidence: InnerProbeEvidence | None,
        *,
        expected_operation_id: str | None = None,
        expected_digest: str | None = None,
    ) -> InnerProbeDecision:
        """Avalia a evidência de sondagem interna em modo estritamente fail-closed."""
        ...


__all__ = [
    "DEFAULT_MAX_ACTIVATION_RMS",
    "DEFAULT_MAX_ANOMALY_SCORE",
    "DEFAULT_MIN_ACTIVATION_RMS",
    "INNER_PROBE_DIGEST_DOMAIN",
    "INT_G1_GATE_ID",
    "INT_G1_SCHEMA_VERSION",
    "InnerProbeDecision",
    "InnerProbeEvidence",
    "InnerProbePolicy",
    "InnerProbeReading",
    "InnerProbeStatus",
    "InnerProbingError",
    "InnerProbingProtocol",
]
