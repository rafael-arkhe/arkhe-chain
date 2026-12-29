"""Implementação stdlib-only do núcleo Reality IR & Epistemic Parser (`RC-M01..RC-M06`).

Implementa integralmente os invariantes *fail-closed* `RC-I01..RC-I06`:
- `RC-M01` (`DefaultObservationGateway`, `RC-I01`): ingestão imutável ancorada
  em SHA-256 JCS da carga bruta; rejeita mutação pós-ingestão e reinterpretação silenciosa.
- `RC-M02` (`DefaultCalibrationEngine`, `RC-I02`): exige unidade SI, dimensão,
  resolução positiva, certificado de calibração e incerteza finita não negativa.
- `RC-M03` (`DefaultEpistemicParser`, `RC-I03`): bloqueia mecanicamente qualquer
  *epistemic laundering* (promoção de `Unknown`, `Hypothesis`, `Inference`,
  `Prediction`, `Assumption`, `Model` ou dado sintético para `Observation`/`Evidence`).
- `RC-M04` (`DefaultOntologyRegistry`, `RC-I04`): registra extensões `RealityIR.*`
  com isolamento estrito de namespace e rejeição de colisão/sobrescrita silenciosa.
- `RC-M05` (`DefaultHypothesisGenerator`, `RC-I05`): gera e versiona hipóteses
  concorrentes auditáveis com `assumptions` e `falsification_criteria` obrigatórios.
- `RC-M06` (`serialize_reality_ir_jcs`, `deserialize_reality_ir_strict`, `RC-I06`):
  AST tipada com serialização canônica RFC 8785 JCS via `f01_jcs_core.py` e
  desserialização estrita sem chaves duplicadas ou campos desconhecidos.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    jcs_canonical_bytes,
    normalize_utf8_nfc,
    sha256_jcs_canonical,
    strict_json_loads,
)
from arkhe_runtime.reality_ir_core_contracts import (
    EMPIRICAL_EPISTEMIC_KINDS,
    NON_EMPIRICAL_DATA_ORIGINS,
    NON_EMPIRICAL_EPISTEMIC_KINDS,
    REALITY_IR_SCHEMA_VERSION,
    CalibratedMeasurement,
    CalibrationCertificate,
    CalibrationError,
    CausalEdge,
    CausalRelationKind,
    CompetingHypothesis,
    DataOrigin,
    DimensionalMismatchError,
    DimensionVector,
    EpistemicClaimNode,
    EpistemicKind,
    EpistemicLaunderingError,
    HypothesisAuditError,
    ObservationGateway,
    ObservationIntegrityError,
    OntologyExtensionSpec,
    OntologyIsolationError,
    OntologyNamespace,
    OntologyRegistry,
    RawObservationRecord,
    RealityIRDocument,
    RealityIRError,
    RealityIRErrorCode,
    RealityIRSerializationError,
)

# =============================================================================
# Constantes de Schema Fechado (`RC-I06`)
# =============================================================================

_DOCUMENT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "document_id",
        "namespaces",
        "nodes",
        "edges",
        "hypotheses",
    }
)

_NODE_KEYS: frozenset[str] = frozenset(
    {
        "node_id",
        "kind",
        "namespace",
        "statement",
        "origin",
        "dimension",
        "measurement",
        "source_observation_ids",
        "assumptions",
        "falsification_criteria",
        "parent_node_ids",
        "ontology_symbols",
    }
)

_EDGE_KEYS: frozenset[str] = frozenset(
    {
        "edge_id",
        "source_node_id",
        "target_node_id",
        "relation",
        "intervention_controlled",
    }
)

_MEASUREMENT_KEYS: frozenset[str] = frozenset(
    {
        "value",
        "si_unit",
        "dimension",
        "resolution",
        "uncertainty",
        "calibration_certificate_id",
        "raw_value",
    }
)

_HYPOTHESIS_KEYS: frozenset[str] = frozenset(
    {
        "hypothesis_id",
        "version",
        "namespace",
        "claim",
        "assumptions",
        "falsification_criteria",
        "supporting_observation_ids",
        "competing_with_ids",
        "epistemic_kind",
        "digest_sha256",
    }
)


# =============================================================================
# Helpers Internos Fail-Closed
# =============================================================================


def _normalize_str_sequence(
    values: Sequence[str],
    field_name: str,
    *,
    require_non_empty: bool = False,
    error_cls: type[RealityIRError] = RealityIRError,
    error_code: RealityIRErrorCode = RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise error_cls(
            f"Campo '{field_name}' deve ser sequência de strings.",
            error_code=error_code,
            details={"field": field_name},
        )
    normalized: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise error_cls(
                f"Elemento inválido em '{field_name}': esperado string não vazia.",
                error_code=error_code,
                details={"field": field_name},
            )
        normalized.append(normalize_utf8_nfc(item))
    if require_non_empty and not normalized:
        raise error_cls(
            f"Campo '{field_name}' exige ao menos um elemento não vazio.",
            error_code=error_code,
            details={"field": field_name},
        )
    return tuple(normalized)


def _require_exact_keys(
    raw: Any,
    expected_keys: frozenset[str],
    entity_name: str,
) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise RealityIRSerializationError(
            f"{entity_name} deve ser objeto JSON (mapping), obtido {type(raw).__name__}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    actual_keys = set(raw.keys())
    if actual_keys != expected_keys:
        missing = sorted(expected_keys - actual_keys)
        extra = sorted(actual_keys - expected_keys)
        raise RealityIRSerializationError(
            f"Schema fechado violado em {entity_name} (ausentes={missing}, extras={extra}).",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            details={"entity": entity_name, "missing": missing, "extra": extra},
        )
    return raw


def _compute_hypothesis_digest(
    *,
    hypothesis_id: str,
    version: int,
    namespace: OntologyNamespace,
    claim: str,
    assumptions: tuple[str, ...],
    falsification_criteria: tuple[str, ...],
    supporting_observation_ids: tuple[str, ...],
    competing_with_ids: tuple[str, ...],
) -> str:
    payload = {
        "hypothesis_id": hypothesis_id,
        "version": version,
        "namespace": namespace.value,
        "claim": claim,
        "assumptions": list(assumptions),
        "falsification_criteria": list(falsification_criteria),
        "supporting_observation_ids": list(supporting_observation_ids),
        "competing_with_ids": list(competing_with_ids),
        "epistemic_kind": EpistemicKind.HYPOTHESIS.value,
    }
    return sha256_jcs_canonical(payload)


# =============================================================================
# RC-M01: Observation Gateway (`RC-I01`)
# =============================================================================


class DefaultObservationGateway:
    """Gateway imutável de ingestão de observações ancoradas em SHA-256 JCS (`RC-M01` / `RC-I01`)."""

    def __init__(self) -> None:
        self._records: dict[str, RawObservationRecord] = {}

    def ingest(
        self,
        *,
        observation_id: str,
        source_id: str,
        captured_at_utc: str,
        raw_payload: Mapping[str, Any],
        origin: DataOrigin = DataOrigin.EMPIRICAL_SENSOR,
        measurement: CalibratedMeasurement | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> RawObservationRecord:
        """Ingere uma observação bruta de forma imutável, rejeitando reinterpretação silenciosa."""
        if not isinstance(observation_id, str) or not observation_id.strip():
            raise ObservationIntegrityError(
                "observation_id deve ser string não vazia.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            )
        norm_obs_id = normalize_utf8_nfc(observation_id)
        if norm_obs_id in self._records:
            raise ObservationIntegrityError(
                f"Reinterpretação silenciosa ou sobrescrita proibida para observation_id={norm_obs_id!r}.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_REINTERPRETATION,
                details={"observation_id": norm_obs_id},
            )
        if not isinstance(raw_payload, Mapping):
            raise ObservationIntegrityError(
                f"raw_payload deve ser Mapping JSON-compatível, obtido {type(raw_payload).__name__}.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            )
        try:
            canonical_bytes = jcs_canonical_bytes(raw_payload)
            digest = sha256_jcs_canonical(raw_payload)
        except F01JcsCanonicalizationError as exc:
            raise ObservationIntegrityError(
                f"Falha ao canonicalizar carga bruta da observação {norm_obs_id!r} em JCS: {exc}",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
                details={"observation_id": norm_obs_id, "jcs_reason": exc.reason},
            ) from exc

        canonical_json = canonical_bytes.decode("utf-8")
        norm_meta: list[tuple[str, str]] = []
        if metadata is not None:
            if not isinstance(metadata, Mapping):
                raise ObservationIntegrityError(
                    "metadata deve ser Mapping[str, str].",
                    error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
                )
            for k, v in sorted(metadata.items()):
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ObservationIntegrityError(
                        "Chaves e valores de metadata devem ser strings.",
                        error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
                    )
                norm_meta.append((normalize_utf8_nfc(k), normalize_utf8_nfc(v)))

        record = RawObservationRecord(
            observation_id=norm_obs_id,
            source_id=source_id,
            captured_at_utc=captured_at_utc,
            origin=origin,
            raw_payload_jcs_sha256=digest,
            raw_payload_canonical_json=canonical_json,
            measurement=measurement,
            metadata=tuple(norm_meta),
        )
        self._records[norm_obs_id] = record
        return record

    def get_observation(self, observation_id: str) -> RawObservationRecord:
        """Retorna o registro imutável de observação previamente ingerida."""
        norm_obs_id = normalize_utf8_nfc(observation_id) if isinstance(observation_id, str) else ""
        if norm_obs_id not in self._records:
            raise ObservationIntegrityError(
                f"Observação não encontrada no gateway: {observation_id!r}.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_NOT_FOUND,
                details={"observation_id": observation_id},
            )
        return self._records[norm_obs_id]

    def has_observation(self, observation_id: str) -> bool:
        """Indica se o `observation_id` está registrado no gateway."""
        if not isinstance(observation_id, str):
            return False
        return normalize_utf8_nfc(observation_id) in self._records

    def verify_integrity(self, observation_id: str) -> bool:
        """Recomputa o hash SHA-256 JCS da carga armazenada e valida integridade *fail-closed*."""
        record = self.get_observation(observation_id)
        try:
            parsed = strict_json_loads(record.raw_payload_canonical_json)
            recomputed = sha256_jcs_canonical(parsed)
        except F01JcsCanonicalizationError as exc:
            raise ObservationIntegrityError(
                f"Snapshot JCS corrompido para observação {record.observation_id!r}: {exc}",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            ) from exc
        if recomputed != record.raw_payload_jcs_sha256:
            raise ObservationIntegrityError(
                f"Divergência de integridade SHA-256 JCS na observação {record.observation_id!r}: "
                f"esperado={record.raw_payload_jcs_sha256}, obtido={recomputed}.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
                details={
                    "observation_id": record.observation_id,
                    "expected": record.raw_payload_jcs_sha256,
                    "actual": recomputed,
                },
            )
        return True

    def raw_payload_copy(self, observation_id: str) -> dict[str, Any]:
        """Retorna cópia defensiva da carga bruta a partir do snapshot canônico imutável."""
        self.verify_integrity(observation_id)
        record = self.get_observation(observation_id)
        parsed = strict_json_loads(record.raw_payload_canonical_json)
        if not isinstance(parsed, dict):
            raise ObservationIntegrityError(
                f"Carga bruta da observação {record.observation_id!r} não é objeto JSON.",
                error_code=RealityIRErrorCode.ERR_OBSERVATION_INTEGRITY_MISMATCH,
            )
        return parsed


# =============================================================================
# RC-M02: Measurement & Calibration Engine (`RC-I02`)
# =============================================================================


class DefaultCalibrationEngine:
    """Motor de medição e calibração SI com incerteza finita obrigatória (`RC-M02` / `RC-I02`)."""

    def __init__(self) -> None:
        self._certificates: dict[str, CalibrationCertificate] = {}

    def register_certificate(self, certificate: CalibrationCertificate) -> CalibrationCertificate:
        """Registra certificado de calibração imutável, rejeitando sobrescrita silenciosa."""
        if not isinstance(certificate, CalibrationCertificate):
            raise CalibrationError(
                "register_certificate exige instância de CalibrationCertificate.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
            )
        cert_id = normalize_utf8_nfc(certificate.certificate_id)
        if cert_id in self._certificates:
            raise CalibrationError(
                f"Certificado de calibração já registrado (sobrescrita proibida): {cert_id!r}.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
                details={"certificate_id": cert_id},
            )
        self._certificates[cert_id] = certificate
        return certificate

    def get_certificate(self, certificate_id: str) -> CalibrationCertificate:
        """Obtém certificado de calibração registrado ou falha de forma *fail-closed*."""
        if not isinstance(certificate_id, str) or not certificate_id.strip():
            raise CalibrationError(
                "certificate_id obrigatório para calibração.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
            )
        cert_id = normalize_utf8_nfc(certificate_id)
        if cert_id not in self._certificates:
            raise CalibrationError(
                f"Certificado de calibração não encontrado: {cert_id!r}.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
                details={"certificate_id": cert_id},
            )
        return self._certificates[cert_id]

    def calibrate(
        self,
        *,
        certificate_id: str,
        raw_value: float,
        extra_uncertainty: float = 0.0,
    ) -> CalibratedMeasurement:
        """Calibra valor bruto aplicando escala/offset e combinando incerteza finita (`RC-I02`)."""
        cert = self.get_certificate(certificate_id)
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise CalibrationError(
                f"raw_value deve ser numérico finito, obtido {type(raw_value).__name__}.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )
        raw_float = float(raw_value)
        if not math.isfinite(raw_float):
            raise CalibrationError(
                f"raw_value não finito (NaN/Inf) proibido na calibração: {raw_value!r}.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )
        if isinstance(extra_uncertainty, bool) or not isinstance(extra_uncertainty, (int, float)):
            raise CalibrationError(
                f"extra_uncertainty deve ser numérico finito, obtido {type(extra_uncertainty).__name__}.",
                error_code=RealityIRErrorCode.ERR_UNCERTAINTY_INVALID,
            )
        extra_u = float(extra_uncertainty)
        if not math.isfinite(extra_u) or extra_u < 0.0:
            raise CalibrationError(
                f"extra_uncertainty deve ser finito e >= 0, obtido {extra_uncertainty!r}.",
                error_code=RealityIRErrorCode.ERR_UNCERTAINTY_INVALID,
            )

        calibrated_value = raw_float * cert.scale_factor + cert.offset
        if not math.isfinite(calibrated_value):
            raise CalibrationError(
                f"Overflow numérico durante calibração do certificado {cert.certificate_id!r}.",
                error_code=RealityIRErrorCode.ERR_CALIBRATION_INVALID_PARAMETER,
            )
        combined_uncertainty = math.hypot(cert.uncertainty, extra_u)
        if not math.isfinite(combined_uncertainty) or combined_uncertainty < 0.0:
            raise CalibrationError(
                f"Incerteza combinada não finita durante calibração: {combined_uncertainty!r}.",
                error_code=RealityIRErrorCode.ERR_UNCERTAINTY_INVALID,
            )

        return CalibratedMeasurement(
            value=calibrated_value,
            si_unit=cert.si_unit,
            dimension=cert.dimension,
            resolution=cert.resolution,
            uncertainty=combined_uncertainty,
            calibration_certificate_id=cert.certificate_id,
            raw_value=raw_float,
        )


def assert_compatible_dimensions(
    left: DimensionVector,
    right: DimensionVector,
    *,
    context: str = "operação",
) -> None:
    """Valida igualdade dimensional exata entre dois `DimensionVector`, *fail-closed*."""
    if not isinstance(left, DimensionVector) or not isinstance(right, DimensionVector):
        raise DimensionalMismatchError(
            f"Verificação dimensional em {context} exige instâncias de DimensionVector.",
            error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
        )
    if left != right:
        raise DimensionalMismatchError(
            f"Incompatibilidade dimensional em {context}: {left.to_dict()} != {right.to_dict()}.",
            error_code=RealityIRErrorCode.ERR_DIMENSIONAL_MISMATCH,
            details={"left": left.to_dict(), "right": right.to_dict(), "context": context},
        )


# =============================================================================
# RC-M03: Epistemic Parser (`RC-I03`)
# =============================================================================


class DefaultEpistemicParser:
    """Parser epistemológico com bloqueio mecânico de *epistemic laundering* (`RC-M03` / `RC-I03`)."""

    def __init__(
        self,
        *,
        observation_gateway: ObservationGateway | None = None,
        ontology_registry: OntologyRegistry | None = None,
        require_calibrated_empirical: bool = True,
    ) -> None:
        self._observation_gateway = observation_gateway
        self._ontology_registry = ontology_registry
        self._require_calibrated_empirical = require_calibrated_empirical

    def parse_claim(
        self,
        *,
        node_id: str,
        declared_kind: EpistemicKind,
        namespace: OntologyNamespace,
        statement: str,
        origin: DataOrigin,
        source_kind: EpistemicKind | None = None,
        dimension: DimensionVector | None = None,
        measurement: CalibratedMeasurement | None = None,
        source_observation_ids: Sequence[str] = (),
        assumptions: Sequence[str] = (),
        falsification_criteria: Sequence[str] = (),
        parent_node_ids: Sequence[str] = (),
        ontology_symbols: Sequence[str] = (),
    ) -> EpistemicClaimNode:
        """Valida e constrói `EpistemicClaimNode`, impedindo lavagem epistêmica (`RC-I03`)."""
        if not isinstance(declared_kind, EpistemicKind):
            raise RealityIRError(
                f"declared_kind inválido: {declared_kind!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if source_kind is not None and not isinstance(source_kind, EpistemicKind):
            raise RealityIRError(
                f"source_kind inválido: {source_kind!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if not isinstance(origin, DataOrigin):
            raise RealityIRError(
                f"origin inválido: {origin!r}.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        if not isinstance(namespace, OntologyNamespace):
            raise OntologyIsolationError(
                f"namespace inválido: {namespace!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
            )

        # RC-I03 Regra 1: proíbe promoção de tipos não empíricos para Observation/Evidence.
        if (
            source_kind is not None
            and source_kind in NON_EMPIRICAL_EPISTEMIC_KINDS
            and declared_kind in EMPIRICAL_EPISTEMIC_KINDS
        ):
            raise EpistemicLaunderingError(
                f"Epistemic laundering bloqueado: proibido promover {source_kind.value!r} "
                f"para {declared_kind.value!r}.",
                error_code=RealityIRErrorCode.ERR_EPISTEMIC_LAUNDERING,
                details={
                    "source_kind": source_kind.value,
                    "declared_kind": declared_kind.value,
                    "node_id": node_id,
                },
            )

        # RC-I03 Regra 2: proíbe dado sintético/simulado/derivado/desconhecido como Observation/Evidence.
        if origin in NON_EMPIRICAL_DATA_ORIGINS and declared_kind in EMPIRICAL_EPISTEMIC_KINDS:
            raise EpistemicLaunderingError(
                f"Epistemic laundering bloqueado: dado com origem {origin.value!r} "
                f"não pode ser classificado como {declared_kind.value!r}.",
                error_code=RealityIRErrorCode.ERR_SYNTHETIC_AS_EMPIRICAL,
                details={
                    "origin": origin.value,
                    "declared_kind": declared_kind.value,
                    "node_id": node_id,
                },
            )

        obs_ids = _normalize_str_sequence(source_observation_ids, "source_observation_ids")
        norm_assumptions = _normalize_str_sequence(assumptions, "assumptions")
        norm_falsification = _normalize_str_sequence(
            falsification_criteria, "falsification_criteria"
        )
        norm_parents = _normalize_str_sequence(parent_node_ids, "parent_node_ids")
        norm_symbols = _normalize_str_sequence(ontology_symbols, "ontology_symbols")

        # RC-I04: valida pertencimento de símbolos de ontologia ao namespace declarado.
        expected_prefix = f"{namespace.value}."
        for sym in norm_symbols:
            if not sym.startswith(expected_prefix):
                raise OntologyIsolationError(
                    f"Símbolo {sym!r} não pertence ao namespace declarado {namespace.value!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                    details={"symbol": sym, "namespace": namespace.value},
                )
            if self._ontology_registry is not None:
                resolved_ns = self._ontology_registry.resolve_symbol(sym)
                if resolved_ns is not namespace:
                    raise OntologyIsolationError(
                        f"Símbolo {sym!r} pertence a {resolved_ns.value!r}, não a {namespace.value!r}.",
                        error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                        details={
                            "symbol": sym,
                            "resolved_namespace": resolved_ns.value,
                            "declared_namespace": namespace.value,
                        },
                    )

        resolved_measurement = measurement

        # RC-I01 / RC-I02 / RC-I03: Observation/Evidence exigem lastro empírico verificado.
        if declared_kind in EMPIRICAL_EPISTEMIC_KINDS:
            if not obs_ids:
                raise EpistemicLaunderingError(
                    f"Nó {declared_kind.value!r} exige ao menos um source_observation_id verificado.",
                    error_code=RealityIRErrorCode.ERR_EPISTEMIC_LAUNDERING,
                    details={"node_id": node_id, "declared_kind": declared_kind.value},
                )
            if self._observation_gateway is not None:
                for obs_id in obs_ids:
                    if not self._observation_gateway.has_observation(obs_id):
                        raise ObservationIntegrityError(
                            f"Observação referenciada não existe no gateway: {obs_id!r}.",
                            error_code=RealityIRErrorCode.ERR_OBSERVATION_NOT_FOUND,
                            details={"observation_id": obs_id},
                        )
                    self._observation_gateway.verify_integrity(obs_id)
                    obs_record = self._observation_gateway.get_observation(obs_id)
                    if obs_record.origin in NON_EMPIRICAL_DATA_ORIGINS:
                        raise EpistemicLaunderingError(
                            f"Observação {obs_id!r} possui origem não empírica ({obs_record.origin.value}) "
                            f"e não pode lastrear {declared_kind.value!r}.",
                            error_code=RealityIRErrorCode.ERR_SYNTHETIC_AS_EMPIRICAL,
                            details={"observation_id": obs_id, "origin": obs_record.origin.value},
                        )
                    if resolved_measurement is None and obs_record.measurement is not None:
                        resolved_measurement = obs_record.measurement
            if self._require_calibrated_empirical and resolved_measurement is None:
                raise CalibrationError(
                    f"Nó empírico {declared_kind.value!r} ({node_id!r}) exige medição calibrada SI.",
                    error_code=RealityIRErrorCode.ERR_CALIBRATION_REQUIRED,
                    details={"node_id": node_id},
                )

        # RC-I05: nós do tipo Hypothesis exigem premissas e critérios de falsificação.
        if declared_kind is EpistemicKind.HYPOTHESIS:
            if not norm_assumptions:
                raise HypothesisAuditError(
                    f"Nó Hypothesis {node_id!r} exige 'assumptions' não vazio.",
                    error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
                )
            if not norm_falsification:
                raise HypothesisAuditError(
                    f"Nó Hypothesis {node_id!r} exige 'falsification_criteria' não vazio.",
                    error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
                )

        resolved_dimension = dimension
        if resolved_dimension is None and resolved_measurement is not None:
            resolved_dimension = resolved_measurement.dimension

        return EpistemicClaimNode(
            node_id=normalize_utf8_nfc(node_id),
            kind=declared_kind,
            namespace=namespace,
            statement=normalize_utf8_nfc(statement),
            origin=origin,
            dimension=resolved_dimension,
            measurement=resolved_measurement,
            source_observation_ids=obs_ids,
            assumptions=norm_assumptions,
            falsification_criteria=norm_falsification,
            parent_node_ids=norm_parents,
            ontology_symbols=norm_symbols,
        )

    def reclassify_node(
        self,
        node: EpistemicClaimNode,
        *,
        target_kind: EpistemicKind,
        new_node_id: str | None = None,
    ) -> EpistemicClaimNode:
        """Reclassifica um nó preservando disciplina *anti-epistemic-laundering* (`RC-I03`)."""
        if not isinstance(node, EpistemicClaimNode):
            raise RealityIRError(
                "reclassify_node exige instância de EpistemicClaimNode.",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
            )
        target_id = new_node_id if new_node_id is not None else node.node_id
        parents = (
            (*node.parent_node_ids, node.node_id)
            if new_node_id is not None and new_node_id != node.node_id
            else node.parent_node_ids
        )
        return self.parse_claim(
            node_id=target_id,
            declared_kind=target_kind,
            namespace=node.namespace,
            statement=node.statement,
            origin=node.origin,
            source_kind=node.kind,
            dimension=node.dimension,
            measurement=node.measurement,
            source_observation_ids=node.source_observation_ids,
            assumptions=node.assumptions,
            falsification_criteria=node.falsification_criteria,
            parent_node_ids=parents,
            ontology_symbols=node.ontology_symbols,
        )


# =============================================================================
# RC-M04: Ontology & Domain Registry (`RC-I04`)
# =============================================================================


class DefaultOntologyRegistry:
    """Registro isolado de extensões `RealityIR.*` sem colisões ou sobrescrita silenciosa (`RC-M04`)."""

    def __init__(self) -> None:
        self._extensions: dict[OntologyNamespace, OntologyExtensionSpec] = {}
        self._symbol_index: dict[str, OntologyNamespace] = {}

    def register_extension(self, extension: OntologyExtensionSpec) -> OntologyExtensionSpec:
        """Registra extensão `RealityIR.*`, bloqueando colisão de símbolos e sobrescrita silenciosa."""
        if not isinstance(extension, OntologyExtensionSpec):
            raise OntologyIsolationError(
                "register_extension exige instância de OntologyExtensionSpec.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
            )
        if extension.namespace in self._extensions:
            raise OntologyIsolationError(
                f"Sobrescrita silenciosa proibida para namespace já registrado: "
                f"{extension.namespace.value!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SILENT_OVERWRITE,
                details={"namespace": extension.namespace.value},
            )
        for symbol in extension.symbols:
            norm_symbol = normalize_utf8_nfc(symbol)
            if norm_symbol in self._symbol_index:
                owner = self._symbol_index[norm_symbol]
                raise OntologyIsolationError(
                    f"Colisão de símbolo de ontologia {norm_symbol!r}: já registrado por {owner.value!r}.",
                    error_code=RealityIRErrorCode.ERR_ONTOLOGY_NAMESPACE_COLLISION,
                    details={"symbol": norm_symbol, "owner": owner.value},
                )

        self._extensions[extension.namespace] = extension
        for symbol in extension.symbols:
            self._symbol_index[normalize_utf8_nfc(symbol)] = extension.namespace
        return extension

    def get_extension(self, namespace: OntologyNamespace) -> OntologyExtensionSpec:
        """Retorna a especificação registrada de uma extensão `RealityIR.*`."""
        if not isinstance(namespace, OntologyNamespace) or namespace not in self._extensions:
            raise OntologyIsolationError(
                f"Extensão de ontologia não registrada: {namespace!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_UNKNOWN_NAMESPACE,
            )
        return self._extensions[namespace]

    def resolve_symbol(self, qualified_symbol: str) -> OntologyNamespace:
        """Resolve símbolo qualificado garantindo pertencimento a um único namespace registrado."""
        if not isinstance(qualified_symbol, str) or not qualified_symbol.strip():
            raise OntologyIsolationError(
                "Símbolo de ontologia deve ser string não vazia.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
            )
        norm_symbol = normalize_utf8_nfc(qualified_symbol)
        if norm_symbol not in self._symbol_index:
            raise OntologyIsolationError(
                f"Símbolo de ontologia não registrado ou fora de escopo: {norm_symbol!r}.",
                error_code=RealityIRErrorCode.ERR_ONTOLOGY_SYMBOL_ISOLATION,
                details={"symbol": norm_symbol},
            )
        return self._symbol_index[norm_symbol]

    def list_namespaces(self) -> tuple[OntologyNamespace, ...]:
        """Retorna os namespaces atualmente registrados em ordem determinística."""
        return tuple(sorted(self._extensions.keys(), key=lambda ns: ns.value))


# =============================================================================
# RC-M05: Hypothesis Generator (`RC-I05`)
# =============================================================================


class DefaultHypothesisGenerator:
    """Gerador e versionador auditável de hipóteses concorrentes explícitas (`RC-M05` / `RC-I05`)."""

    def __init__(self) -> None:
        self._history: dict[str, list[CompetingHypothesis]] = {}

    def generate(
        self,
        *,
        hypothesis_id: str,
        namespace: OntologyNamespace,
        claim: str,
        assumptions: Sequence[str],
        falsification_criteria: Sequence[str],
        supporting_observation_ids: Sequence[str] = (),
        competing_with_ids: Sequence[str] = (),
    ) -> CompetingHypothesis:
        """Gera a versão v1 de uma hipótese com premissas e critérios de falsificação obrigatórios."""
        if not isinstance(hypothesis_id, str) or not hypothesis_id.strip():
            raise HypothesisAuditError(
                "hypothesis_id deve ser string não vazia.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
            )
        norm_id = normalize_utf8_nfc(hypothesis_id)
        if norm_id in self._history:
            raise HypothesisAuditError(
                f"Hipótese {norm_id!r} já existe; utilize revise() para versionamento auditável.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
                details={"hypothesis_id": norm_id},
            )
        norm_assumptions = _normalize_str_sequence(
            assumptions,
            "assumptions",
            require_non_empty=True,
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
        )
        norm_falsification = _normalize_str_sequence(
            falsification_criteria,
            "falsification_criteria",
            require_non_empty=True,
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
        )
        norm_supporting = _normalize_str_sequence(
            supporting_observation_ids,
            "supporting_observation_ids",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
        )
        norm_competing = _normalize_str_sequence(
            competing_with_ids,
            "competing_with_ids",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
        )
        if norm_id in norm_competing:
            raise HypothesisAuditError(
                f"Hipótese {norm_id!r} não pode listar a si mesma em competing_with_ids.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
            )
        norm_claim = normalize_utf8_nfc(claim) if isinstance(claim, str) else ""
        digest = _compute_hypothesis_digest(
            hypothesis_id=norm_id,
            version=1,
            namespace=namespace,
            claim=norm_claim,
            assumptions=norm_assumptions,
            falsification_criteria=norm_falsification,
            supporting_observation_ids=norm_supporting,
            competing_with_ids=norm_competing,
        )
        hypothesis = CompetingHypothesis(
            hypothesis_id=norm_id,
            version=1,
            namespace=namespace,
            claim=norm_claim,
            assumptions=norm_assumptions,
            falsification_criteria=norm_falsification,
            supporting_observation_ids=norm_supporting,
            competing_with_ids=norm_competing,
            epistemic_kind=EpistemicKind.HYPOTHESIS,
            digest_sha256=digest,
        )
        self._history[norm_id] = [hypothesis]
        return hypothesis

    def revise(
        self,
        *,
        hypothesis_id: str,
        claim: str,
        assumptions: Sequence[str],
        falsification_criteria: Sequence[str],
        supporting_observation_ids: Sequence[str] = (),
        competing_with_ids: Sequence[str] = (),
    ) -> CompetingHypothesis:
        """Registra nova versão monotônica preservando o histórico imutável anterior (`RC-I05`)."""
        norm_id = normalize_utf8_nfc(hypothesis_id) if isinstance(hypothesis_id, str) else ""
        if norm_id not in self._history:
            raise HypothesisAuditError(
                f"Não é possível revisar hipótese inexistente: {hypothesis_id!r}.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
                details={"hypothesis_id": hypothesis_id},
            )
        previous = self._history[norm_id][-1]
        next_version = previous.version + 1
        norm_assumptions = _normalize_str_sequence(
            assumptions,
            "assumptions",
            require_non_empty=True,
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
        )
        norm_falsification = _normalize_str_sequence(
            falsification_criteria,
            "falsification_criteria",
            require_non_empty=True,
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
        )
        norm_supporting = _normalize_str_sequence(
            supporting_observation_ids,
            "supporting_observation_ids",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
        )
        norm_competing = _normalize_str_sequence(
            competing_with_ids,
            "competing_with_ids",
            error_cls=HypothesisAuditError,
            error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
        )
        if norm_id in norm_competing:
            raise HypothesisAuditError(
                f"Hipótese {norm_id!r} não pode listar a si mesma em competing_with_ids.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
            )
        norm_claim = normalize_utf8_nfc(claim) if isinstance(claim, str) else ""
        digest = _compute_hypothesis_digest(
            hypothesis_id=norm_id,
            version=next_version,
            namespace=previous.namespace,
            claim=norm_claim,
            assumptions=norm_assumptions,
            falsification_criteria=norm_falsification,
            supporting_observation_ids=norm_supporting,
            competing_with_ids=norm_competing,
        )
        revised = CompetingHypothesis(
            hypothesis_id=norm_id,
            version=next_version,
            namespace=previous.namespace,
            claim=norm_claim,
            assumptions=norm_assumptions,
            falsification_criteria=norm_falsification,
            supporting_observation_ids=norm_supporting,
            competing_with_ids=norm_competing,
            epistemic_kind=EpistemicKind.HYPOTHESIS,
            digest_sha256=digest,
        )
        self._history[norm_id].append(revised)
        return revised

    def register_competing_set(
        self,
        specs: Sequence[Mapping[str, Any]],
    ) -> tuple[CompetingHypothesis, ...]:
        """Registra um conjunto de ao menos duas hipóteses explicitamente concorrentes."""
        if len(specs) < 2:
            raise HypothesisAuditError(
                "Conjunto de hipóteses concorrentes exige ao menos 2 hipóteses distintas.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
            )
        ids: list[str] = []
        for spec in specs:
            raw_id = spec.get("hypothesis_id")
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise HypothesisAuditError(
                    "Cada hipótese concorrente exige hypothesis_id válido.",
                    error_code=RealityIRErrorCode.ERR_HYPOTHESIS_COMPETING_REQUIRED,
                )
            ids.append(normalize_utf8_nfc(raw_id))
        if len(set(ids)) != len(ids):
            raise HypothesisAuditError(
                "Conjunto de hipóteses concorrentes contém hypothesis_id duplicado.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
            )

        created: list[CompetingHypothesis] = []
        for idx, spec in enumerate(specs):
            hid = ids[idx]
            peers = tuple(other for other in ids if other != hid)
            created.append(
                self.generate(
                    hypothesis_id=hid,
                    namespace=spec["namespace"],
                    claim=spec["claim"],
                    assumptions=spec["assumptions"],
                    falsification_criteria=spec["falsification_criteria"],
                    supporting_observation_ids=spec.get("supporting_observation_ids", ()),
                    competing_with_ids=peers,
                )
            )
        return tuple(created)

    def get_history(self, hypothesis_id: str) -> tuple[CompetingHypothesis, ...]:
        """Retorna histórico imutável de todas as versões da hipótese."""
        norm_id = normalize_utf8_nfc(hypothesis_id) if isinstance(hypothesis_id, str) else ""
        if norm_id not in self._history:
            raise HypothesisAuditError(
                f"Hipótese não encontrada: {hypothesis_id!r}.",
                error_code=RealityIRErrorCode.ERR_HYPOTHESIS_VERSION_CONFLICT,
            )
        return tuple(self._history[norm_id])

    def get_latest(self, hypothesis_id: str) -> CompetingHypothesis:
        """Retorna a versão mais recente de uma hipótese."""
        return self.get_history(hypothesis_id)[-1]


# =============================================================================
# RC-M06: Serialização Canônica JCS RFC 8785 & Desserialização Estrita (`RC-I06`)
# =============================================================================


def _measurement_to_dict(m: CalibratedMeasurement) -> dict[str, Any]:
    return {
        "value": m.value,
        "si_unit": m.si_unit,
        "dimension": m.dimension.to_dict(),
        "resolution": m.resolution,
        "uncertainty": m.uncertainty,
        "calibration_certificate_id": m.calibration_certificate_id,
        "raw_value": m.raw_value,
    }


def _node_to_dict(node: EpistemicClaimNode) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "kind": node.kind.value,
        "namespace": node.namespace.value,
        "statement": node.statement,
        "origin": node.origin.value,
        "dimension": node.dimension.to_dict() if node.dimension is not None else None,
        "measurement": (
            _measurement_to_dict(node.measurement) if node.measurement is not None else None
        ),
        "source_observation_ids": list(node.source_observation_ids),
        "assumptions": list(node.assumptions),
        "falsification_criteria": list(node.falsification_criteria),
        "parent_node_ids": list(node.parent_node_ids),
        "ontology_symbols": list(node.ontology_symbols),
    }


def _edge_to_dict(edge: CausalEdge) -> dict[str, Any]:
    return {
        "edge_id": edge.edge_id,
        "source_node_id": edge.source_node_id,
        "target_node_id": edge.target_node_id,
        "relation": edge.relation.value,
        "intervention_controlled": edge.intervention_controlled,
    }


def _hypothesis_to_dict(hyp: CompetingHypothesis) -> dict[str, Any]:
    digest = hyp.digest_sha256 or _compute_hypothesis_digest(
        hypothesis_id=hyp.hypothesis_id,
        version=hyp.version,
        namespace=hyp.namespace,
        claim=hyp.claim,
        assumptions=hyp.assumptions,
        falsification_criteria=hyp.falsification_criteria,
        supporting_observation_ids=hyp.supporting_observation_ids,
        competing_with_ids=hyp.competing_with_ids,
    )
    return {
        "hypothesis_id": hyp.hypothesis_id,
        "version": hyp.version,
        "namespace": hyp.namespace.value,
        "claim": hyp.claim,
        "assumptions": list(hyp.assumptions),
        "falsification_criteria": list(hyp.falsification_criteria),
        "supporting_observation_ids": list(hyp.supporting_observation_ids),
        "competing_with_ids": list(hyp.competing_with_ids),
        "epistemic_kind": hyp.epistemic_kind.value,
        "digest_sha256": digest,
    }


def document_to_canonical_dict(document: RealityIRDocument) -> dict[str, Any]:
    """Converte `RealityIRDocument` em dicionário estruturado pronto para JCS RFC 8785."""
    if not isinstance(document, RealityIRDocument):
        raise RealityIRSerializationError(
            f"Esperado RealityIRDocument, obtido {type(document).__name__}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
        )
    return {
        "schema_version": document.schema_version,
        "document_id": document.document_id,
        "namespaces": [ns.value for ns in document.namespaces],
        "nodes": [_node_to_dict(n) for n in document.nodes],
        "edges": [_edge_to_dict(e) for e in document.edges],
        "hypotheses": [_hypothesis_to_dict(h) for h in document.hypotheses],
    }


def serialize_reality_ir_jcs(document: RealityIRDocument) -> bytes:
    """Serializa `RealityIRDocument` em bytes UTF-8 canônicos RFC 8785 JCS (`RC-I06`)."""
    payload = document_to_canonical_dict(document)
    try:
        return jcs_canonical_bytes(payload)
    except F01JcsCanonicalizationError as exc:
        raise RealityIRSerializationError(
            f"Falha na serialização JCS RFC 8785 do RealityIRDocument: {exc}",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
            details={"jcs_reason": exc.reason},
        ) from exc


def compute_reality_ir_digest(document: RealityIRDocument) -> str:
    """Calcula digest SHA-256 sobre a serialização canônica JCS RFC 8785 de `RealityIRDocument`."""
    payload = document_to_canonical_dict(document)
    try:
        return sha256_jcs_canonical(payload)
    except F01JcsCanonicalizationError as exc:
        raise RealityIRSerializationError(
            f"Falha ao calcular SHA-256 JCS do RealityIRDocument: {exc}",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
            details={"jcs_reason": exc.reason},
        ) from exc


def _parse_enum(enum_cls: type[Any], value: Any, field_name: str) -> Any:
    if not isinstance(value, str):
        raise RealityIRSerializationError(
            f"Campo '{field_name}' deve ser string de {enum_cls.__name__}, obtido {type(value).__name__}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        raise RealityIRSerializationError(
            f"Valor inválido para {enum_cls.__name__} em '{field_name}': {value!r}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        ) from exc


def _measurement_from_dict(raw: Any) -> CalibratedMeasurement:
    obj = _require_exact_keys(raw, _MEASUREMENT_KEYS, "CalibratedMeasurement")
    return CalibratedMeasurement(
        value=obj["value"],
        si_unit=obj["si_unit"],
        dimension=DimensionVector.from_dict(obj["dimension"]),
        resolution=obj["resolution"],
        uncertainty=obj["uncertainty"],
        calibration_certificate_id=obj["calibration_certificate_id"],
        raw_value=obj["raw_value"],
    )


def _node_from_dict(raw: Any, *, require_calibrated_empirical: bool) -> EpistemicClaimNode:
    obj = _require_exact_keys(raw, _NODE_KEYS, "EpistemicClaimNode")
    kind = _parse_enum(EpistemicKind, obj["kind"], "nodes[].kind")
    namespace = _parse_enum(OntologyNamespace, obj["namespace"], "nodes[].namespace")
    origin = _parse_enum(DataOrigin, obj["origin"], "nodes[].origin")
    dimension = (
        DimensionVector.from_dict(obj["dimension"]) if obj["dimension"] is not None else None
    )
    measurement = (
        _measurement_from_dict(obj["measurement"]) if obj["measurement"] is not None else None
    )
    parser = DefaultEpistemicParser(
        require_calibrated_empirical=require_calibrated_empirical,
    )
    return parser.parse_claim(
        node_id=obj["node_id"],
        declared_kind=kind,
        namespace=namespace,
        statement=obj["statement"],
        origin=origin,
        dimension=dimension,
        measurement=measurement,
        source_observation_ids=obj["source_observation_ids"],
        assumptions=obj["assumptions"],
        falsification_criteria=obj["falsification_criteria"],
        parent_node_ids=obj["parent_node_ids"],
        ontology_symbols=obj["ontology_symbols"],
    )


def _edge_from_dict(raw: Any) -> CausalEdge:
    obj = _require_exact_keys(raw, _EDGE_KEYS, "CausalEdge")
    relation = _parse_enum(CausalRelationKind, obj["relation"], "edges[].relation")
    return CausalEdge(
        edge_id=obj["edge_id"],
        source_node_id=obj["source_node_id"],
        target_node_id=obj["target_node_id"],
        relation=relation,
        intervention_controlled=obj["intervention_controlled"],
    )


def _hypothesis_from_dict(raw: Any) -> CompetingHypothesis:
    obj = _require_exact_keys(raw, _HYPOTHESIS_KEYS, "CompetingHypothesis")
    namespace = _parse_enum(OntologyNamespace, obj["namespace"], "hypotheses[].namespace")
    epistemic_kind = _parse_enum(
        EpistemicKind, obj["epistemic_kind"], "hypotheses[].epistemic_kind"
    )
    assumptions = _normalize_str_sequence(
        obj["assumptions"],
        "hypotheses[].assumptions",
        require_non_empty=True,
        error_cls=HypothesisAuditError,
        error_code=RealityIRErrorCode.ERR_HYPOTHESIS_ASSUMPTIONS_REQUIRED,
    )
    falsification = _normalize_str_sequence(
        obj["falsification_criteria"],
        "hypotheses[].falsification_criteria",
        require_non_empty=True,
        error_cls=HypothesisAuditError,
        error_code=RealityIRErrorCode.ERR_HYPOTHESIS_FALSIFICATION_REQUIRED,
    )
    supporting = _normalize_str_sequence(
        obj["supporting_observation_ids"], "hypotheses[].supporting_observation_ids"
    )
    competing = _normalize_str_sequence(
        obj["competing_with_ids"], "hypotheses[].competing_with_ids"
    )
    hyp = CompetingHypothesis(
        hypothesis_id=obj["hypothesis_id"],
        version=obj["version"],
        namespace=namespace,
        claim=obj["claim"],
        assumptions=assumptions,
        falsification_criteria=falsification,
        supporting_observation_ids=supporting,
        competing_with_ids=competing,
        epistemic_kind=epistemic_kind,
        digest_sha256=obj["digest_sha256"],
    )
    expected_digest = _compute_hypothesis_digest(
        hypothesis_id=hyp.hypothesis_id,
        version=hyp.version,
        namespace=hyp.namespace,
        claim=hyp.claim,
        assumptions=hyp.assumptions,
        falsification_criteria=hyp.falsification_criteria,
        supporting_observation_ids=hyp.supporting_observation_ids,
        competing_with_ids=hyp.competing_with_ids,
    )
    if hyp.digest_sha256 != expected_digest:
        raise RealityIRSerializationError(
            f"Digest SHA-256 divergente na hipótese {hyp.hypothesis_id!r} v{hyp.version}: "
            f"esperado={expected_digest}, obtido={hyp.digest_sha256}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
        )
    return hyp


def deserialize_reality_ir_strict(
    raw: str | bytes,
    *,
    require_calibrated_empirical: bool = True,
) -> RealityIRDocument:
    """Desserializa `RealityIRDocument` sob parser JSON estrito sem chaves duplicadas (`RC-I06`)."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise RealityIRSerializationError(
                f"Bytes UTF-8 inválidos na desserialização do Reality IR: {exc}",
                error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
            ) from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise RealityIRSerializationError(
            f"Entrada para desserialização Reality IR deve ser str ou bytes, obtido {type(raw).__name__}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
        )

    try:
        parsed = strict_json_loads(text)
    except F01JcsCanonicalizationError as exc:
        raise RealityIRSerializationError(
            f"JSON estrito rejeitado na desserialização Reality IR: {exc}",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SERIALIZATION,
            details={"jcs_reason": exc.reason},
        ) from exc

    doc_obj = _require_exact_keys(parsed, _DOCUMENT_KEYS, "RealityIRDocument")
    if doc_obj["schema_version"] != REALITY_IR_SCHEMA_VERSION:
        raise RealityIRSerializationError(
            f"schema_version não suportada: {doc_obj['schema_version']!r}.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )

    if not isinstance(doc_obj["namespaces"], list):
        raise RealityIRSerializationError(
            "Campo 'namespaces' deve ser lista JSON.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    namespaces = tuple(
        _parse_enum(OntologyNamespace, ns, "namespaces[]") for ns in doc_obj["namespaces"]
    )

    if not isinstance(doc_obj["nodes"], list):
        raise RealityIRSerializationError(
            "Campo 'nodes' deve ser lista JSON.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    nodes = tuple(
        _node_from_dict(item, require_calibrated_empirical=require_calibrated_empirical)
        for item in doc_obj["nodes"]
    )

    if not isinstance(doc_obj["edges"], list):
        raise RealityIRSerializationError(
            "Campo 'edges' deve ser lista JSON.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    edges = tuple(_edge_from_dict(item) for item in doc_obj["edges"])

    if not isinstance(doc_obj["hypotheses"], list):
        raise RealityIRSerializationError(
            "Campo 'hypotheses' deve ser lista JSON.",
            error_code=RealityIRErrorCode.ERR_REALITY_IR_SCHEMA_VIOLATION,
        )
    hypotheses = tuple(_hypothesis_from_dict(item) for item in doc_obj["hypotheses"])

    return RealityIRDocument(
        schema_version=doc_obj["schema_version"],
        document_id=doc_obj["document_id"],
        namespaces=namespaces,
        nodes=nodes,
        edges=edges,
        hypotheses=hypotheses,
    )


__all__ = [
    "DefaultCalibrationEngine",
    "DefaultEpistemicParser",
    "DefaultHypothesisGenerator",
    "DefaultObservationGateway",
    "DefaultOntologyRegistry",
    "assert_compatible_dimensions",
    "compute_reality_ir_digest",
    "deserialize_reality_ir_strict",
    "document_to_canonical_dict",
    "serialize_reality_ir_jcs",
]
