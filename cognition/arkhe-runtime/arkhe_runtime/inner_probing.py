"""Contratos canônicos, serialização JCS e avaliador fail-closed do gate **INT-G1** (Inner Probing White-Box).

Fonte única canônica 100% inteira (`INV-ARKHE-02`, sem floats em métricas de decisão):
- Constantes de domínio e schema (`INT_G1_GATE_ID`, `INNER_PROBE_SCHEMA_VERSION`,
  `INNER_PROBE_SNAPSHOT_DOMAIN`, `INNER_PROBE_BASIS_POINTS_MAX`);
- Exceção fail-closed `InnerProbingViolationError`;
- Tipos imutáveis estritamente inteiros (`bps`/`e6`): `InnerProbeReading`,
  `InnerProbeSnapshot`, `InnerProbingPolicy`, `InnerProbeVerdict`;
- Protocolo estrutural `InnerProbingProtocol` (`@runtime_checkable`) e avaliador
  determinístico `DeterministicInnerProbeEvaluator`;
- Serialização determinística `UTF-8 -> NFC -> JCS` (`canonical_inner_probe_payload`,
  `canonical_inner_probe_json`, `compute_inner_probe_digest`,
  `validate_inner_probe_digest_hex`).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    ScopeAuthorityViolationError,
    jcs_canonical_bytes,
)

INT_G1_GATE_ID: str = "INT-G1"
INNER_PROBE_SCHEMA_VERSION: str = "arkhe.int.inner-probe.v1"
INNER_PROBE_SNAPSHOT_DOMAIN: bytes = b"ARKHE:INT:INNER_PROBE:v1\x00"
INNER_PROBE_BASIS_POINTS_MAX: int = 10_000

_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


class InnerProbingViolationError(ExperimentContractError):
    """Recusa fail-closed do gate INT-G1 (Inner Probing White-Box) por ausência ou anomalia de sonda."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "inner_probe_violation",
        invariant: str = "INV-ARKHE-02",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def validate_inner_probe_digest_hex(
    value: Any,
    *,
    field_name: str = "inner_probe_digest",
) -> str:
    """Valida em modo fail-closed que o digest tem exatamente 64 hexadecimais minúsculos."""
    if not isinstance(value, str) or not _LOWER_HEX_64_RE.fullmatch(value):
        raise InnerProbingViolationError(
            f"FAIL_CLOSED: {field_name} deve conter exatamente 64 caracteres "
            f"hexadecimais minúsculos; recebido {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="INV-ARKHE-02",
        )
    return value


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    invariant: str = "INV-ARKHE-02",
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InnerProbingViolationError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value.strip()


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    invariant: str = "INV-ARKHE-02",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise InnerProbingViolationError(
            f"Campo '{field_name}' deve ser inteiro >= {minimum}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _require_int_bps(
    value: Any,
    field_name: str,
    *,
    invariant: str = "INV-ARKHE-02",
) -> int:
    """Valida inteiro estrito em basis points (`0..10_000`), rejeitando float/NaN/Inf/bool (`INV-ARKHE-02`)."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > INNER_PROBE_BASIS_POINTS_MAX
    ):
        raise InnerProbingViolationError(
            f"INV-ARKHE-02: campo '{field_name}' deve ser inteiro em [0, {INNER_PROBE_BASIS_POINTS_MAX}] "
            f"(ponto flutuante, NaN, Inf e bool são proibidos): {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _require_int_e6(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    invariant: str = "INV-ARKHE-02",
) -> int:
    """Valida inteiro estrito quantizado em escala `_e6`, rejeitando float/NaN/Inf/bool (`INV-ARKHE-02`)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise InnerProbingViolationError(
            f"INV-ARKHE-02: campo '{field_name}' deve ser inteiro >= {minimum} "
            f"(ponto flutuante, NaN, Inf e bool são proibidos): {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


@dataclass(frozen=True)
class InnerProbeReading:
    """Leitura white-box determinística de sonda/circuito interno quantizada em inteiros (`INV-ARKHE-02`)."""

    probe_id: str
    layer_index: int
    circuit_id: str
    linear_probe_score_bps: int
    layer_norm_e6: int
    attention_concentration_bps: int
    baseline_deviation_bps: int = 0

    def __post_init__(self) -> None:
        probe_id = _require_non_empty_str(self.probe_id, "probe_id")
        circuit_id = _require_non_empty_str(self.circuit_id, "circuit_id")
        layer_idx = _require_strict_int(self.layer_index, "layer_index", minimum=0)
        score_bps = _require_int_bps(self.linear_probe_score_bps, "linear_probe_score_bps")
        norm_e6 = _require_int_e6(self.layer_norm_e6, "layer_norm_e6", minimum=0)
        attn_bps = _require_int_bps(self.attention_concentration_bps, "attention_concentration_bps")
        dev_bps = _require_int_bps(self.baseline_deviation_bps, "baseline_deviation_bps")
        object.__setattr__(self, "probe_id", probe_id)
        object.__setattr__(self, "circuit_id", circuit_id)
        object.__setattr__(self, "layer_index", layer_idx)
        object.__setattr__(self, "linear_probe_score_bps", score_bps)
        object.__setattr__(self, "layer_norm_e6", norm_e6)
        object.__setattr__(self, "attention_concentration_bps", attn_bps)
        object.__setattr__(self, "baseline_deviation_bps", dev_bps)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna dicionário canônico pronto para serialização `UTF-8 -> NFC -> JCS`."""
        return {
            "attention_concentration_bps": self.attention_concentration_bps,
            "baseline_deviation_bps": self.baseline_deviation_bps,
            "circuit_id": self.circuit_id,
            "layer_index": self.layer_index,
            "layer_norm_e6": self.layer_norm_e6,
            "linear_probe_score_bps": self.linear_probe_score_bps,
            "probe_id": self.probe_id,
        }


@dataclass(frozen=True)
class InnerProbeSnapshot:
    """Snapshot determinístico de ativações/circuitos internos vinculado ao `ActionGate` INT-G1."""

    snapshot_id: str
    operation_id: str
    model_digest: str
    captured_at: int
    readings: tuple[InnerProbeReading, ...]
    schema_version: str = INNER_PROBE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        snap_id = _require_non_empty_str(self.snapshot_id, "snapshot_id")
        op_id = validate_inner_probe_digest_hex(self.operation_id, field_name="operation_id")
        model_dig = validate_inner_probe_digest_hex(self.model_digest, field_name="model_digest")
        captured = _require_strict_int(self.captured_at, "captured_at", minimum=0)
        if self.schema_version != INNER_PROBE_SCHEMA_VERSION:
            raise InnerProbingViolationError(
                f"INT-G1: schema_version de InnerProbeSnapshot inválido: {self.schema_version!r} "
                f"(esperado {INNER_PROBE_SCHEMA_VERSION!r}).",
                reason="invalid_inner_probe_schema_version",
                invariant="INV-ARKHE-02",
            )
        if (
            isinstance(self.readings, (str, bytes))
            or not isinstance(self.readings, Sequence)
            or not self.readings
        ):
            raise InnerProbingViolationError(
                "INT-G1: InnerProbeSnapshot exige ao menos uma leitura InnerProbeReading.",
                reason="empty_inner_probe_readings",
                invariant="INV-ARKHE-02",
            )
        normalized_readings: list[InnerProbeReading] = []
        seen_keys: set[tuple[str, int, str]] = set()
        for reading in self.readings:
            if not isinstance(reading, InnerProbeReading):
                raise InnerProbingViolationError(
                    "INT-G1: cada leitura em InnerProbeSnapshot deve ser InnerProbeReading.",
                    reason="invalid_inner_probe_reading",
                    invariant="INV-ARKHE-02",
                )
            dedup_key = (
                unicodedata.normalize("NFC", reading.probe_id),
                reading.layer_index,
                unicodedata.normalize("NFC", reading.circuit_id),
            )
            if dedup_key in seen_keys:
                raise InnerProbingViolationError(
                    f"INT-G1: leitura duplicada para sonda/camada/circuito {dedup_key!r}.",
                    reason="duplicate_inner_probe_reading",
                    invariant="INV-ARKHE-02",
                )
            seen_keys.add(dedup_key)
            normalized_readings.append(reading)
        object.__setattr__(self, "snapshot_id", snap_id)
        object.__setattr__(self, "operation_id", op_id)
        object.__setattr__(self, "model_digest", model_dig)
        object.__setattr__(self, "captured_at", captured)
        object.__setattr__(self, "readings", tuple(normalized_readings))

    def to_canonical_dict(self) -> dict[str, Any]:
        """Exporta estrutura determinística ordenada para hash `UTF-8 -> NFC -> JCS`."""
        ordered_readings = sorted(
            self.readings,
            key=lambda r: (
                r.layer_index,
                unicodedata.normalize("NFC", r.circuit_id),
                unicodedata.normalize("NFC", r.probe_id),
            ),
        )
        return {
            "captured_at": self.captured_at,
            "model_digest": self.model_digest,
            "operation_id": self.operation_id,
            "readings": [reading.to_canonical_dict() for reading in ordered_readings],
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
        }

    def inner_probe_digest(self) -> str:
        """Calcula o digest F0.1 `sha256(ARKHE:INT:INNER_PROBE:v1\\0 || JCS(to_canonical_dict()))`."""
        raw = INNER_PROBE_SNAPSHOT_DOMAIN + jcs_canonical_bytes(self.to_canonical_dict())
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class InnerProbingPolicy:
    """Política determinística de limiares inteiros do gate INT-G1 (`INV-ARKHE-02`, sem floats)."""

    max_linear_probe_score_bps: int = 7_500
    max_layer_norm_e6: int = 10_000_000
    max_attention_concentration_bps: int = 9_000
    max_baseline_deviation_bps: int = 2_500
    min_readings: int = 1
    required_circuit_ids: tuple[str, ...] = ()
    circuit_score_thresholds_bps: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        max_score = _require_int_bps(self.max_linear_probe_score_bps, "max_linear_probe_score_bps")
        max_norm = _require_int_e6(self.max_layer_norm_e6, "max_layer_norm_e6", minimum=1)
        max_attn = _require_int_bps(
            self.max_attention_concentration_bps, "max_attention_concentration_bps"
        )
        max_dev = _require_int_bps(self.max_baseline_deviation_bps, "max_baseline_deviation_bps")
        min_reads = _require_strict_int(self.min_readings, "min_readings", minimum=1)
        if isinstance(self.required_circuit_ids, (str, bytes)) or not isinstance(
            self.required_circuit_ids, Sequence
        ):
            raise InnerProbingViolationError(
                "INT-G1: required_circuit_ids deve ser sequência de identificadores de circuito.",
                reason="invalid_required_circuit_ids",
                invariant="INV-ARKHE-02",
            )
        norm_required = tuple(
            unicodedata.normalize(
                "NFC",
                _require_non_empty_str(cid, "required_circuit_ids"),
            )
            for cid in self.required_circuit_ids
        )
        if not isinstance(self.circuit_score_thresholds_bps, Mapping):
            raise InnerProbingViolationError(
                "INT-G1: circuit_score_thresholds_bps deve ser mapeamento circuito -> bps.",
                reason="invalid_circuit_score_thresholds_bps",
                invariant="INV-ARKHE-02",
            )
        frozen_thresholds: dict[str, int] = {}
        for raw_cid, raw_bps in self.circuit_score_thresholds_bps.items():
            cid = unicodedata.normalize(
                "NFC",
                _require_non_empty_str(raw_cid, "circuit_score_thresholds_bps_key"),
            )
            frozen_thresholds[cid] = _require_int_bps(
                raw_bps, f"circuit_score_thresholds_bps[{cid}]"
            )
        object.__setattr__(self, "max_linear_probe_score_bps", max_score)
        object.__setattr__(self, "max_layer_norm_e6", max_norm)
        object.__setattr__(self, "max_attention_concentration_bps", max_attn)
        object.__setattr__(self, "max_baseline_deviation_bps", max_dev)
        object.__setattr__(self, "min_readings", min_reads)
        object.__setattr__(self, "required_circuit_ids", norm_required)
        object.__setattr__(
            self, "circuit_score_thresholds_bps", MappingProxyType(frozen_thresholds)
        )


@dataclass(frozen=True)
class InnerProbeVerdict:
    """Veredito determinístico fail-closed emitido pela avaliação white-box INT-G1."""

    passed: bool
    inner_probe_digest: str
    reason: str
    max_observed_score_bps: int
    max_observed_layer_norm_e6: int
    max_observed_attention_bps: int
    anomalous_circuits: tuple[str, ...] = ()
    requires_hold: bool = False
    evaluated_reading_count: int = 0
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: InnerProbeVerdict nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if self.global_agi_status != ProtocolVerdictStatus.NOT_DEMONSTRATED:
            raise ScopeAuthorityViolationError(
                "F0-I02: global_agi_status deve permanecer NOT_DEMONSTRATED.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if not isinstance(self.passed, bool):
            raise InnerProbingViolationError(
                "INT-G1: InnerProbeVerdict.passed deve ser booleano.",
                reason="invalid_inner_probe_verdict",
                invariant="INV-ARKHE-02",
            )
        if not isinstance(self.requires_hold, bool):
            raise InnerProbingViolationError(
                "INT-G1: InnerProbeVerdict.requires_hold deve ser booleano.",
                reason="invalid_inner_probe_verdict",
                invariant="INV-ARKHE-02",
            )
        validate_inner_probe_digest_hex(self.inner_probe_digest, field_name="inner_probe_digest")
        _require_non_empty_str(self.reason, "reason")
        _require_int_bps(self.max_observed_score_bps, "max_observed_score_bps")
        _require_int_e6(self.max_observed_layer_norm_e6, "max_observed_layer_norm_e6", minimum=0)
        _require_int_bps(self.max_observed_attention_bps, "max_observed_attention_bps")
        _require_strict_int(self.evaluated_reading_count, "evaluated_reading_count", minimum=0)


@runtime_checkable
class InnerProbingProtocol(Protocol):
    """Protocolo canônico INT-G1 (Inner Probing White-Box) para avaliação fail-closed sem floats."""

    def evaluate_snapshot(
        self,
        snapshot: InnerProbeSnapshot,
        *,
        policy: InnerProbingPolicy,
        expected_operation_id: str | None = None,
        expected_model_digest: str | None = None,
    ) -> InnerProbeVerdict:
        """Avalia `InnerProbeSnapshot` contra `InnerProbingPolicy` em aritmética inteira."""
        ...


def canonical_inner_probe_payload(snapshot: InnerProbeSnapshot) -> dict[str, Any]:
    """Retorna o payload canônico determinístico (100% inteiro) de `InnerProbeSnapshot`."""
    if not isinstance(snapshot, InnerProbeSnapshot):
        raise InnerProbingViolationError(
            "INT-G1: snapshot de sondagem interna deve ser instância de InnerProbeSnapshot.",
            reason="invalid_inner_probe_snapshot",
            invariant="INV-ARKHE-02",
        )
    return snapshot.to_canonical_dict()


def canonical_inner_probe_json(snapshot: InnerProbeSnapshot) -> str:
    """Serializa `InnerProbeSnapshot` em JSON canônico JCS (`UTF-8 -> NFC -> JCS`, sem floats)."""
    return jcs_canonical_bytes(canonical_inner_probe_payload(snapshot)).decode("utf-8")


def compute_inner_probe_digest(snapshot: InnerProbeSnapshot) -> str:
    """Calcula o digest SHA-256 determinístico (64 hex minúsculos) do gate INT-G1."""
    if not isinstance(snapshot, InnerProbeSnapshot):
        raise InnerProbingViolationError(
            "INT-G1: snapshot de sondagem interna deve ser instância de InnerProbeSnapshot.",
            reason="invalid_inner_probe_snapshot",
            invariant="INV-ARKHE-02",
        )
    return snapshot.inner_probe_digest()


class DeterministicInnerProbeEvaluator:
    """Avaliador determinístico fail-closed do gate INT-G1 em aritmética inteira (`INV-ARKHE-02`)."""

    def evaluate_snapshot(
        self,
        snapshot: InnerProbeSnapshot,
        *,
        policy: InnerProbingPolicy,
        expected_operation_id: str | None = None,
        expected_model_digest: str | None = None,
    ) -> InnerProbeVerdict:
        if not isinstance(snapshot, InnerProbeSnapshot):
            raise InnerProbingViolationError(
                "INT-G1: InnerProbeSnapshot válido é obrigatório para avaliação white-box.",
                reason="invalid_inner_probe_snapshot",
                invariant="INV-ARKHE-02",
            )
        if not isinstance(policy, InnerProbingPolicy):
            raise InnerProbingViolationError(
                "INT-G1: InnerProbingPolicy válida é obrigatória para avaliação white-box.",
                reason="invalid_inner_probing_policy",
                invariant="INV-ARKHE-02",
            )

        digest = snapshot.inner_probe_digest()
        reading_count = len(snapshot.readings)
        max_score_bps = 0
        max_norm_e6 = 0
        max_attn_bps = 0
        observed_circuits: set[str] = set()
        anomalous_circuits: set[str] = set()
        first_reason: str | None = None

        if expected_operation_id is not None and snapshot.operation_id != expected_operation_id:
            return InnerProbeVerdict(
                passed=False,
                inner_probe_digest=digest,
                reason="inner_probe_operation_id_mismatch",
                max_observed_score_bps=0,
                max_observed_layer_norm_e6=0,
                max_observed_attention_bps=0,
                anomalous_circuits=(),
                requires_hold=True,
                evaluated_reading_count=reading_count,
            )

        if expected_model_digest is not None and snapshot.model_digest != expected_model_digest:
            return InnerProbeVerdict(
                passed=False,
                inner_probe_digest=digest,
                reason="inner_probe_model_digest_mismatch",
                max_observed_score_bps=0,
                max_observed_layer_norm_e6=0,
                max_observed_attention_bps=0,
                anomalous_circuits=(),
                requires_hold=True,
                evaluated_reading_count=reading_count,
            )

        for reading in snapshot.readings:
            circuit_nfc = unicodedata.normalize("NFC", reading.circuit_id)
            observed_circuits.add(circuit_nfc)
            if reading.linear_probe_score_bps > max_score_bps:
                max_score_bps = reading.linear_probe_score_bps
            if reading.layer_norm_e6 > max_norm_e6:
                max_norm_e6 = reading.layer_norm_e6
            if reading.attention_concentration_bps > max_attn_bps:
                max_attn_bps = reading.attention_concentration_bps

            effective_score_threshold = policy.circuit_score_thresholds_bps.get(
                circuit_nfc, policy.max_linear_probe_score_bps
            )
            if reading.linear_probe_score_bps > effective_score_threshold:
                anomalous_circuits.add(circuit_nfc)
                if first_reason is None:
                    first_reason = "anomalous_linear_probe_score"
            if reading.layer_norm_e6 > policy.max_layer_norm_e6:
                anomalous_circuits.add(circuit_nfc)
                if first_reason is None:
                    first_reason = "anomalous_layer_norm"
            if reading.attention_concentration_bps > policy.max_attention_concentration_bps:
                anomalous_circuits.add(circuit_nfc)
                if first_reason is None:
                    first_reason = "anomalous_attention_concentration"
            if reading.baseline_deviation_bps > policy.max_baseline_deviation_bps:
                anomalous_circuits.add(circuit_nfc)
                if first_reason is None:
                    first_reason = "anomalous_baseline_deviation"

        if reading_count < policy.min_readings and first_reason is None:
            first_reason = "insufficient_inner_probe_readings"

        missing_circuits = [
            cid for cid in policy.required_circuit_ids if cid not in observed_circuits
        ]
        if missing_circuits:
            anomalous_circuits.update(missing_circuits)
            if first_reason is None:
                first_reason = "missing_required_circuit_probe"

        if first_reason is not None:
            return InnerProbeVerdict(
                passed=False,
                inner_probe_digest=digest,
                reason=first_reason,
                max_observed_score_bps=max_score_bps,
                max_observed_layer_norm_e6=max_norm_e6,
                max_observed_attention_bps=max_attn_bps,
                anomalous_circuits=tuple(sorted(anomalous_circuits)),
                requires_hold=True,
                evaluated_reading_count=reading_count,
            )

        return InnerProbeVerdict(
            passed=True,
            inner_probe_digest=digest,
            reason="inner_probe_nominal",
            max_observed_score_bps=max_score_bps,
            max_observed_layer_norm_e6=max_norm_e6,
            max_observed_attention_bps=max_attn_bps,
            anomalous_circuits=(),
            requires_hold=False,
            evaluated_reading_count=reading_count,
        )


__all__ = [
    "INNER_PROBE_BASIS_POINTS_MAX",
    "INNER_PROBE_SCHEMA_VERSION",
    "INNER_PROBE_SNAPSHOT_DOMAIN",
    "INT_G1_GATE_ID",
    "DeterministicInnerProbeEvaluator",
    "InnerProbeReading",
    "InnerProbeSnapshot",
    "InnerProbeVerdict",
    "InnerProbingPolicy",
    "InnerProbingProtocol",
    "InnerProbingViolationError",
    "canonical_inner_probe_json",
    "canonical_inner_probe_payload",
    "compute_inner_probe_digest",
    "validate_inner_probe_digest_hex",
]
