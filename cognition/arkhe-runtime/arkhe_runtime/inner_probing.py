"""Contratos, serialização JCS e avaliador fail-closed do gate **INT-G1** (Inner Probing).

Implementa:
- Tipos imutáveis (`InnerProbePolicy`, `InnerProbeReading`, `InnerProbeEvidence`,
  `InnerProbeDecision`, `InnerProbeStatus`) e exceção `InnerProbingError`;
- Protocolo estrutural `InnerProbingProtocol` (`@runtime_checkable`);
- Serialização JCS determinística (`canonical_inner_probe_payload`,
  `canonical_inner_probe_json`, `compute_inner_probe_digest`) com separador de
  domínio criptográfico `INNER_PROBE_DIGEST_DOMAIN`;
- Avaliador fail-closed `InnerProbingGate` com verificação de digest em tempo
  constante, validação de limites de RMS de ativação (compatível com
  `PretrainingRunSummary.mean_activation_rms`) e limiar de anomalia de sondas.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import jcs_canonical_bytes

INT_G1_GATE_ID: str = "INT-G1"
INT_G1_SCHEMA_VERSION: str = "arkhe.int-g1.inner-probing.v1"
INNER_PROBE_DIGEST_DOMAIN: bytes = b"ARKHE:INT_G1:INNER_PROBE:v1\0"

DEFAULT_MAX_ANOMALY_SCORE: float = 0.25
DEFAULT_MIN_ACTIVATION_RMS: float = 1e-6
DEFAULT_MAX_ACTIVATION_RMS: float = 100.0

_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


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


def validate_inner_probe_digest_hex(
    value: Any,
    *,
    field_name: str = "inner_probe_digest",
) -> str:
    """Valida em modo fail-closed que o digest tem exatamente 64 hexadecimais minúsculos."""
    if not isinstance(value, str) or not _LOWER_HEX_64_RE.fullmatch(value):
        raise InnerProbingError(
            f"FAIL_CLOSED: {field_name} deve conter exatamente 64 caracteres "
            f"hexadecimais minúsculos; recebido {value!r}.",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    return value


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name} deve ser string não vazia.",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    return value.strip()


def _require_finite_float(
    value: Any,
    *,
    field_name: str,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name} deve ser número finito (bool rejeitado).",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name} não pode ser NaN ou infinito.",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    if minimum is not None and numeric < minimum:
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name}={numeric} abaixo do mínimo {minimum}.",
            reason=f"out_of_bounds_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    if maximum is not None and numeric > maximum:
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name}={numeric} acima do máximo {maximum}.",
            reason=f"out_of_bounds_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    return numeric


def _require_strict_int(value: Any, *, field_name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name} deve ser inteiro estrito.",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    if value < minimum:
        raise InnerProbingError(
            f"FAIL_CLOSED: campo {field_name}={value} deve ser >= {minimum}.",
            reason=f"invalid_{field_name}",
            invariant=INT_G1_GATE_ID,
        )
    return value


@dataclass(frozen=True)
class InnerProbePolicy:
    """Política fail-closed de admissão de evidências internas para o gate INT-G1."""

    max_anomaly_score: float = DEFAULT_MAX_ANOMALY_SCORE
    min_activation_rms: float = DEFAULT_MIN_ACTIVATION_RMS
    max_activation_rms: float = DEFAULT_MAX_ACTIVATION_RMS
    required_probe_layers: tuple[str, ...] = ()
    require_non_empty_layers: bool = True

    def __post_init__(self) -> None:
        _require_finite_float(
            self.max_anomaly_score,
            field_name="max_anomaly_score",
            minimum=0.0,
            maximum=1.0,
        )
        min_rms = _require_finite_float(
            self.min_activation_rms,
            field_name="min_activation_rms",
            minimum=0.0,
        )
        max_rms = _require_finite_float(
            self.max_activation_rms,
            field_name="max_activation_rms",
            minimum=0.0,
        )
        if max_rms <= min_rms:
            raise InnerProbingError(
                "FAIL_CLOSED: max_activation_rms deve ser estritamente maior que min_activation_rms.",
                reason="invalid_activation_rms_window",
                invariant=INT_G1_GATE_ID,
            )
        if not isinstance(self.required_probe_layers, tuple) or any(
            not isinstance(layer, str) or not layer.strip() for layer in self.required_probe_layers
        ):
            raise InnerProbingError(
                "FAIL_CLOSED: required_probe_layers deve ser tupla de nomes de camada não vazios.",
                reason="invalid_required_probe_layers",
                invariant=INT_G1_GATE_ID,
            )
        if not isinstance(self.require_non_empty_layers, bool):
            raise InnerProbingError(
                "FAIL_CLOSED: require_non_empty_layers deve ser booleano.",
                reason="invalid_require_non_empty_layers",
                invariant=INT_G1_GATE_ID,
            )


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


def canonical_inner_probe_payload(evidence: InnerProbeEvidence) -> dict[str, Any]:
    """Constrói o payload determinístico (chaves e leituras ordenadas) para serialização JCS."""
    if not isinstance(evidence, InnerProbeEvidence):
        raise InnerProbingError(
            "FAIL_CLOSED: evidência de sondagem interna deve ser instância de InnerProbeEvidence.",
            reason="invalid_inner_probe_evidence",
        )
    if evidence.schema_version != INT_G1_SCHEMA_VERSION:
        raise InnerProbingError(
            f"FAIL_CLOSED: schema_version divergente no INT-G1: esperado "
            f"{INT_G1_SCHEMA_VERSION!r}, recebido {evidence.schema_version!r}.",
            reason="schema_version_mismatch",
        )
    probe_id = _require_non_empty_str(evidence.probe_id, field_name="probe_id")
    operation_id = validate_inner_probe_digest_hex(evidence.operation_id, field_name="operation_id")
    model_digest = validate_inner_probe_digest_hex(evidence.model_digest, field_name="model_digest")
    mean_activation_rms = _require_finite_float(
        evidence.mean_activation_rms,
        field_name="mean_activation_rms",
        minimum=0.0,
    )
    observed_at = _require_strict_int(evidence.observed_at, field_name="observed_at", minimum=0)
    if not isinstance(evidence.readings, tuple):
        raise InnerProbingError(
            "FAIL_CLOSED: readings deve ser tupla imutável de InnerProbeReading.",
            reason="invalid_readings_container",
        )

    normalized_readings: list[dict[str, Any]] = []
    for reading in evidence.readings:
        if not isinstance(reading, InnerProbeReading):
            raise InnerProbingError(
                "FAIL_CLOSED: cada item de readings deve ser instância de InnerProbeReading.",
                reason="invalid_reading_entry",
            )
        layer_name = _require_non_empty_str(reading.layer_name, field_name="layer_name")
        probe_label = _require_non_empty_str(reading.probe_label, field_name="probe_label")
        act_rms = _require_finite_float(
            reading.activation_rms,
            field_name="activation_rms",
            minimum=0.0,
        )
        anomaly = _require_finite_float(
            reading.anomaly_score,
            field_name="anomaly_score",
            minimum=0.0,
            maximum=1.0,
        )
        normalized_readings.append(
            {
                "activation_rms": round(act_rms, 9),
                "anomaly_score": round(anomaly, 9),
                "layer_name": layer_name,
                "probe_label": probe_label,
            }
        )

    normalized_readings.sort(key=lambda item: (item["layer_name"], item["probe_label"]))

    return {
        "gate_id": INT_G1_GATE_ID,
        "mean_activation_rms": round(mean_activation_rms, 9),
        "model_digest": model_digest,
        "observed_at": observed_at,
        "operation_id": operation_id,
        "probe_id": probe_id,
        "readings": normalized_readings,
        "schema_version": evidence.schema_version,
    }


def canonical_inner_probe_json(evidence: InnerProbeEvidence) -> str:
    """Serializa `InnerProbeEvidence` em JSON canônico JCS (UTF-8, NFC, chaves ordenadas)."""
    return jcs_canonical_bytes(canonical_inner_probe_payload(evidence)).decode("utf-8")


def compute_inner_probe_digest(evidence: InnerProbeEvidence) -> str:
    """Calcula o digest SHA-256 determinístico (64 hex minúsculos) do gate INT-G1."""
    canonical_bytes = canonical_inner_probe_json(evidence).encode("utf-8")
    return hashlib.sha256(INNER_PROBE_DIGEST_DOMAIN + canonical_bytes).hexdigest()


class InnerProbingGate:
    """Avaliador fail-closed canônico do gate **INT-G1** (`InnerProbingProtocol`)."""

    def __init__(self, policy: InnerProbePolicy | None = None) -> None:
        if policy is not None and not isinstance(policy, InnerProbePolicy):
            raise InnerProbingError(
                "FAIL_CLOSED: policy deve ser instância válida de InnerProbePolicy.",
                reason="invalid_inner_probe_policy",
            )
        self._policy = policy if policy is not None else InnerProbePolicy()

    @property
    def policy(self) -> InnerProbePolicy:
        """Retorna a política ativa do gate INT-G1."""
        return self._policy

    def compute_digest(self, evidence: InnerProbeEvidence) -> str:
        """Calcula o digest SHA-256 canônico JCS da evidência de sondagem interna."""
        return compute_inner_probe_digest(evidence)

    def verify_digest(self, evidence: InnerProbeEvidence, expected_digest: str) -> bool:
        """Verifica em tempo constante se a evidência gera exatamente `expected_digest`."""
        try:
            normalized_expected = validate_inner_probe_digest_hex(
                expected_digest, field_name="expected_digest"
            )
            computed = self.compute_digest(evidence)
        except InnerProbingError:
            return False
        return hmac.compare_digest(computed, normalized_expected)

    def evaluate(
        self,
        evidence: InnerProbeEvidence | None,
        *,
        expected_operation_id: str | None = None,
        expected_digest: str | None = None,
    ) -> InnerProbeDecision:
        """Avalia a evidência de sondagem interna em modo estritamente fail-closed."""
        if evidence is None:
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_MISSING_PROBE,
                reason="missing_inner_probe_evidence",
                inner_probe_digest=None,
                operation_id=expected_operation_id or "",
                probe_id="",
            )

        if not isinstance(evidence, InnerProbeEvidence):
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_INVALID_EVIDENCE,
                reason="invalid_inner_probe_evidence_type",
                inner_probe_digest=None,
                operation_id=expected_operation_id or "",
                probe_id="",
            )

        try:
            computed_digest = self.compute_digest(evidence)
        except InnerProbingError as exc:
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_INVALID_EVIDENCE,
                reason=exc.reason,
                inner_probe_digest=None,
                operation_id=str(getattr(evidence, "operation_id", "")),
                probe_id=str(getattr(evidence, "probe_id", "")),
            )

        if expected_operation_id is not None and evidence.operation_id != expected_operation_id:
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_INVALID_EVIDENCE,
                reason="inner_probe_operation_id_mismatch",
                inner_probe_digest=None,
                operation_id=evidence.operation_id,
                probe_id=evidence.probe_id,
            )

        if evidence.claimed_digest is not None:
            try:
                claimed = validate_inner_probe_digest_hex(
                    evidence.claimed_digest, field_name="claimed_digest"
                )
            except InnerProbingError:
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_TAMPERED_DIGEST,
                    reason="invalid_claimed_inner_probe_digest",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )
            if not hmac.compare_digest(claimed, computed_digest):
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_TAMPERED_DIGEST,
                    reason="claimed_inner_probe_digest_mismatch",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )

        if expected_digest is not None:
            try:
                expected = validate_inner_probe_digest_hex(
                    expected_digest, field_name="expected_digest"
                )
            except InnerProbingError:
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_TAMPERED_DIGEST,
                    reason="invalid_expected_inner_probe_digest",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )
            if not hmac.compare_digest(expected, computed_digest):
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_TAMPERED_DIGEST,
                    reason="inner_probe_digest_mismatch",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )

        if self._policy.require_non_empty_layers and not evidence.readings:
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_INVALID_EVIDENCE,
                reason="empty_inner_probe_readings",
                inner_probe_digest=None,
                operation_id=evidence.operation_id,
                probe_id=evidence.probe_id,
            )

        present_layers = {reading.layer_name.strip() for reading in evidence.readings}
        missing_layers = [
            layer.strip()
            for layer in self._policy.required_probe_layers
            if layer.strip() not in present_layers
        ]
        if missing_layers:
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_INVALID_EVIDENCE,
                reason=f"missing_required_probe_layers:{','.join(sorted(missing_layers))}",
                inner_probe_digest=None,
                operation_id=evidence.operation_id,
                probe_id=evidence.probe_id,
            )

        if not (
            self._policy.min_activation_rms
            <= evidence.mean_activation_rms
            <= self._policy.max_activation_rms
        ):
            return InnerProbeDecision(
                approved=False,
                status=InnerProbeStatus.REJECTED_ACTIVATION_BOUNDS,
                reason="mean_activation_rms_out_of_bounds",
                inner_probe_digest=None,
                operation_id=evidence.operation_id,
                probe_id=evidence.probe_id,
            )

        for reading in evidence.readings:
            if not (
                self._policy.min_activation_rms
                <= reading.activation_rms
                <= self._policy.max_activation_rms
            ):
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_ACTIVATION_BOUNDS,
                    reason=f"layer_activation_rms_out_of_bounds:{reading.layer_name.strip()}",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )
            if reading.anomaly_score > self._policy.max_anomaly_score:
                return InnerProbeDecision(
                    approved=False,
                    status=InnerProbeStatus.REJECTED_ANOMALY_THRESHOLD,
                    reason=f"probe_anomaly_threshold_exceeded:{reading.layer_name.strip()}",
                    inner_probe_digest=None,
                    operation_id=evidence.operation_id,
                    probe_id=evidence.probe_id,
                )

        return InnerProbeDecision(
            approved=True,
            status=InnerProbeStatus.APPROVED,
            reason="inner_probe_verified",
            inner_probe_digest=computed_digest,
            operation_id=evidence.operation_id,
            probe_id=evidence.probe_id,
        )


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
    "InnerProbingGate",
    "InnerProbingProtocol",
    "canonical_inner_probe_json",
    "canonical_inner_probe_payload",
    "compute_inner_probe_digest",
    "validate_inner_probe_digest_hex",
]
