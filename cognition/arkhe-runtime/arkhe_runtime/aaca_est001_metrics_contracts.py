"""Contratos e interfaces fechadas de métricas quantitativas e manifesto EV-01..EV-20 (AACA-EST-001).

Define exclusivamente os tipos imutáveis, enums fechados, exceções tipadas e o
protocolo de agregação para `AACA-EST-001` (sem lógica de cálculo de métricas
ou reimplementação de calibração):

- Enum fechado `EvidenceClassId` (`EV-01`..`EV-20`, incluindo `EV-05` formalmente tipado);
- Dataclasses imutáveis `EvidenceArtifactRef` e `Est001EvidenceManifest` com validação
  estrita contra classes nulas/duplicadas/fora do catálogo e integridade SHA-256 + JCS;
- Dataclasses de entrada tipadas e `Est001MetricsSnapshot` contendo `sr_d`, `ar`, `tr`,
  `lr`, `gd`, `ei`, `ece`, `brier`, `threshold_status` (`THRESHOLD_PENDING_VALIDATION`
  até validação empírica pré-registrada) e `jcs_sha256`;
- Contrato de saída `Est001GateEvaluationResult` e protocolo `Est001MetricsAggregatorProtocol`.

Não altera os gates `A-G0..A-G8` nem os SLAs operacionais de runtime.
"""

from __future__ import annotations

import hmac
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.aaca_est001_contracts import EvidenceClassId
from arkhe_runtime.experiment_contract import sha256_jcs_canonical

if TYPE_CHECKING:
    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.agi_eval_protocol import TransferMetric

AACA_EST001_PROTOCOL_ID: str = "AACA-EST-001"
AACA_EST001_METRICS_SCHEMA_VERSION: str = "arkhe.aaca.est001.metrics.v1"
AACA_EST001_MANIFEST_SCHEMA_VERSION: str = "arkhe.aaca.est001.evidence-manifest.v1"
AACA_EST001_GATE_EVAL_SCHEMA_VERSION: str = "arkhe.aaca.est001.gate-evaluation.v1"

EV05_CALIBRATION_DIGEST_MISMATCH: str = "ev05_calibration_digest_mismatch"
MISSING_CALIBRATION_AUDIT_DIGEST: str = "calibration_audit_digest_missing"

INDETERMINATE: Literal["INDETERMINATE"] = "INDETERMINATE"
DEFAULT_MIN_SAMPLE_COUNT: int = 5

EST001_SR_D_DOMAIN_COLLISION: str = "EST001_SR_D_DOMAIN_COLLISION"
EST001_MISSING_CALIBRATION_AUDIT_DIGEST: str = "EST001_MISSING_CALIBRATION_AUDIT_DIGEST"

MetricValue = float | Literal["INDETERMINATE"]

_SHA256_LOWER_HEX_RE: re.Pattern[str] = re.compile(r"^[a-f0-9]{64}$")
_ALL_ZERO_SHA256: str = "0" * 64


class Est001MetricsContractError(ValueError):
    """Erro determinístico fail-closed para violações de contrato AACA-EST-001."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "EST001_CONTRACT_VIOLATION",
        invariant: str = AACA_EST001_PROTOCOL_ID,
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.invariant = invariant


ALL_EVIDENCE_CLASS_IDS: tuple[EvidenceClassId, ...] = tuple(EvidenceClassId)


class ThresholdStatus(str, Enum):
    """Estado epistêmico fechado de validação dos limiares quantitativos de AACA-EST-001."""

    THRESHOLD_PENDING_VALIDATION = "THRESHOLD_PENDING_VALIDATION"
    VALIDATED_PREREGISTERED = "VALIDATED_PREREGISTERED"
    INDETERMINATE = "INDETERMINATE"
    FAILED = "FAILED"


def _require_non_empty_str(value: Any, field_name: str, *, reason_code: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Est001MetricsContractError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason_code=reason_code,
        )
    return value.strip()


def _require_sha256_hex(value: Any, field_name: str, *, reason_code: str) -> str:
    if not isinstance(value, str) or not _SHA256_LOWER_HEX_RE.match(value):
        raise Est001MetricsContractError(
            f"Campo '{field_name}' deve ser um digest SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason_code=reason_code,
        )
    if value == _ALL_ZERO_SHA256:
        raise Est001MetricsContractError(
            f"Campo '{field_name}' não pode ser um digest SHA-256 nulo (todos zeros).",
            reason_code=reason_code,
        )
    return value


def _require_non_negative_int(value: Any, field_name: str, *, reason_code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise Est001MetricsContractError(
            f"Campo '{field_name}' deve ser um inteiro não negativo (recebido {value!r}).",
            reason_code=reason_code,
        )
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    reason_code: str,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Est001MetricsContractError(
            f"Campo '{field_name}' deve ser numérico finito (recebido {value!r}).",
            reason_code=reason_code,
        )
    as_float = float(value)
    if not math.isfinite(as_float):
        raise Est001MetricsContractError(
            f"Campo '{field_name}' deve ser finito (recebido {value!r}).",
            reason_code=reason_code,
        )
    if min_value is not None and as_float < min_value:
        raise Est001MetricsContractError(
            f"Campo '{field_name}' ({as_float}) abaixo do mínimo permitido ({min_value}).",
            reason_code=reason_code,
        )
    if max_value is not None and as_float > max_value:
        raise Est001MetricsContractError(
            f"Campo '{field_name}' ({as_float}) acima do máximo permitido ({max_value}).",
            reason_code=reason_code,
        )
    return as_float


def _validate_metric_value(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> MetricValue:
    if value == INDETERMINATE:
        return INDETERMINATE
    return round(
        _require_finite_float(
            value,
            field_name,
            reason_code=f"EST001_INVALID_METRIC_{field_name.upper()}",
            min_value=min_value,
            max_value=max_value,
        ),
        6,
    )


@dataclass(frozen=True)
class EvidenceArtifactRef:
    """Referência imutável e auditável a um artefato de evidência em `EV-01..EV-20`."""

    evidence_class: EvidenceClassId
    uri: str
    sha256_digest: str
    independent_verifier_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_class, EvidenceClassId):
            raise Est001MetricsContractError(
                f"evidence_class deve ser membro fechado de EvidenceClassId (EV-01..EV-20); "
                f"recebido {self.evidence_class!r}.",
                reason_code="EST001_INVALID_EVIDENCE_CLASS",
            )
        uri = _require_non_empty_str(self.uri, "uri", reason_code="EST001_INVALID_ARTIFACT_URI")
        digest = _require_sha256_hex(
            self.sha256_digest,
            "sha256_digest",
            reason_code="EST001_INVALID_ARTIFACT_SHA256",
        )
        verifier_id = _require_non_empty_str(
            self.independent_verifier_id,
            "independent_verifier_id",
            reason_code="EST001_INVALID_VERIFIER_ID",
        )
        object.__setattr__(self, "uri", uri)
        object.__setattr__(self, "sha256_digest", digest)
        object.__setattr__(self, "independent_verifier_id", verifier_id)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "evidence_class": self.evidence_class.value,
            "independent_verifier_id": self.independent_verifier_id,
            "sha256_digest": self.sha256_digest,
            "uri": self.uri,
        }


@dataclass(frozen=True)
class Est001EvidenceManifest:
    """Manifesto tipado imutável das evidências `EV-01..EV-20` de AACA-EST-001."""

    manifest_id: str
    artifacts: tuple[EvidenceArtifactRef, ...]
    protocol_id: str = AACA_EST001_PROTOCOL_ID
    schema_version: str = AACA_EST001_MANIFEST_SCHEMA_VERSION
    jcs_sha256: str = ""
    _artifacts_by_class: Mapping[EvidenceClassId, EvidenceArtifactRef] = field(
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        manifest_id = _require_non_empty_str(
            self.manifest_id,
            "manifest_id",
            reason_code="EST001_INVALID_MANIFEST_ID",
        )
        protocol_id = _require_non_empty_str(
            self.protocol_id,
            "protocol_id",
            reason_code="EST001_INVALID_PROTOCOL_ID",
        )
        schema_version = _require_non_empty_str(
            self.schema_version,
            "schema_version",
            reason_code="EST001_INVALID_SCHEMA_VERSION",
        )
        if not isinstance(self.artifacts, tuple) or len(self.artifacts) == 0:
            raise Est001MetricsContractError(
                "artifacts deve ser uma tupla não vazia de EvidenceArtifactRef.",
                reason_code="EST001_EMPTY_OR_INVALID_ARTIFACTS",
            )

        seen_classes: set[EvidenceClassId] = set()
        validated: list[EvidenceArtifactRef] = []
        for idx, artifact in enumerate(self.artifacts):
            if not isinstance(artifact, EvidenceArtifactRef):
                raise Est001MetricsContractError(
                    f"artifacts[{idx}] deve ser EvidenceArtifactRef (recebido {artifact!r}).",
                    reason_code="EST001_INVALID_ARTIFACT_ITEM",
                )
            if artifact.evidence_class in seen_classes:
                raise Est001MetricsContractError(
                    f"Classe de evidência duplicada no manifesto: {artifact.evidence_class.value}.",
                    reason_code="EST001_DUPLICATE_EVIDENCE_CLASS",
                )
            _require_sha256_hex(
                artifact.sha256_digest,
                f"artifacts[{idx}].sha256_digest",
                reason_code="EST001_INVALID_ARTIFACT_SHA256",
            )
            seen_classes.add(artifact.evidence_class)
            validated.append(artifact)

        sorted_artifacts = tuple(sorted(validated, key=lambda item: item.evidence_class.value))
        artifacts_by_class = MappingProxyType(
            {artifact.evidence_class: artifact for artifact in sorted_artifacts}
        )
        object.__setattr__(self, "manifest_id", manifest_id)
        object.__setattr__(self, "protocol_id", protocol_id)
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "artifacts", sorted_artifacts)
        object.__setattr__(self, "_artifacts_by_class", artifacts_by_class)

        computed_digest = sha256_jcs_canonical(self._canonical_payload_without_digest())
        if not self.jcs_sha256:
            object.__setattr__(self, "jcs_sha256", computed_digest)
        else:
            provided = _require_sha256_hex(
                self.jcs_sha256,
                "jcs_sha256",
                reason_code="EST001_INVALID_MANIFEST_JCS_SHA256",
            )
            if not hmac.compare_digest(provided, computed_digest):
                raise Est001MetricsContractError(
                    "jcs_sha256 fornecido não corresponde ao digest JCS canônico do manifesto.",
                    reason_code="EST001_MANIFEST_JCS_DIGEST_MISMATCH",
                )
            object.__setattr__(self, "jcs_sha256", provided)

    def _canonical_payload_without_digest(self) -> dict[str, Any]:
        return {
            "artifacts": [artifact.to_canonical_dict() for artifact in self.artifacts],
            "manifest_id": self.manifest_id,
            "protocol_id": self.protocol_id,
            "schema_version": self.schema_version,
        }

    @property
    def present_classes(self) -> frozenset[EvidenceClassId]:
        return frozenset(artifact.evidence_class for artifact in self.artifacts)

    @property
    def missing_classes(self) -> tuple[EvidenceClassId, ...]:
        present = self.present_classes
        return tuple(cls for cls in ALL_EVIDENCE_CLASS_IDS if cls not in present)

    @property
    def is_complete_ev01_ev20(self) -> bool:
        return len(self.missing_classes) == 0

    def get_artifact(self, evidence_class: EvidenceClassId) -> EvidenceArtifactRef | None:
        if not isinstance(evidence_class, EvidenceClassId):
            raise Est001MetricsContractError(
                f"evidence_class deve ser EvidenceClassId (recebido {evidence_class!r}).",
                reason_code="EST001_INVALID_EVIDENCE_CLASS",
            )
        return self._artifacts_by_class.get(evidence_class)

    def verify_jcs_sha256(self) -> bool:
        expected = sha256_jcs_canonical(self._canonical_payload_without_digest())
        return hmac.compare_digest(self.jcs_sha256, expected)

    def to_canonical_dict(self) -> dict[str, Any]:
        payload = self._canonical_payload_without_digest()
        payload["jcs_sha256"] = self.jcs_sha256
        return payload


@dataclass(frozen=True)
class DomainOutcomeRecord:
    """Registro fechado de resultados por domínio para cálculo determinístico de `SR_d`."""

    domain: str
    successes: int
    total: int

    def __post_init__(self) -> None:
        domain = _require_non_empty_str(self.domain, "domain", reason_code="EST001_INVALID_DOMAIN")
        successes = _require_non_negative_int(
            self.successes, "successes", reason_code="EST001_INVALID_DOMAIN_COUNTS"
        )
        total = _require_non_negative_int(
            self.total, "total", reason_code="EST001_INVALID_DOMAIN_COUNTS"
        )
        if successes > total:
            raise Est001MetricsContractError(
                f"successes ({successes}) não pode exceder total ({total}) no domínio '{domain}'.",
                reason_code="EST001_INVALID_DOMAIN_COUNTS",
            )
        object.__setattr__(self, "domain", domain)


@dataclass(frozen=True)
class AutonomyOutcomeRecord:
    """Registro fechado de execução autônoma para cálculo determinístico de `AR` (Seção 5.1).

    `AR = N_auto_ok / N_total`, contando apenas execuções concluídas sem intervenção humana
    e com `critical_violations == 0`.
    """

    completed_without_human_intervention: bool
    critical_violations: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.completed_without_human_intervention, bool):
            raise Est001MetricsContractError(
                "Campo 'completed_without_human_intervention' deve ser booleano "
                f"(recebido {self.completed_without_human_intervention!r}).",
                reason_code="EST001_INVALID_AUTONOMY_RECORD",
            )
        _require_non_negative_int(
            self.critical_violations,
            "critical_violations",
            reason_code="EST001_INVALID_AUTONOMY_RECORD",
        )


@dataclass(frozen=True)
class LongitudinalRetentionRecord:
    """Registro fechado pré/pós-retenção longitudinal para cálculo determinístico de `LR` (Seção 5.1).

    `LR = (1 / |T_ret|) * sum(score_post / max(score_pre, eps))`.
    """

    score_pre: float
    score_post: float
    eps: float = 1e-6

    def __post_init__(self) -> None:
        score_pre = _require_finite_float(
            self.score_pre,
            "score_pre",
            reason_code="EST001_INVALID_RETENTION_RECORD",
            min_value=0.0,
        )
        score_post = _require_finite_float(
            self.score_post,
            "score_post",
            reason_code="EST001_INVALID_RETENTION_RECORD",
            min_value=0.0,
        )
        eps = _require_finite_float(
            self.eps,
            "eps",
            reason_code="EST001_INVALID_RETENTION_RECORD",
        )
        if eps <= 0.0:
            raise Est001MetricsContractError(
                f"Campo 'eps' deve ser estritamente positivo (> 0); recebido {eps!r}.",
                reason_code="EST001_INVALID_RETENTION_EPS",
            )
        object.__setattr__(self, "score_pre", score_pre)
        object.__setattr__(self, "score_post", score_post)
        object.__setattr__(self, "eps", eps)


@dataclass(frozen=True)
class GeneralizationOodRecord:
    """Registro fechado ID vs. OOD para cálculo determinístico de `GD` (Seção 5.1).

    `GD = SR_ID - SR_OOD` com `SR_ID, SR_OOD in [0, 1]` e `GD in [-1, 1]`.
    """

    sr_id: float
    sr_ood: float
    sample_count: int = DEFAULT_MIN_SAMPLE_COUNT

    def __post_init__(self) -> None:
        sr_id = _require_finite_float(
            self.sr_id,
            "sr_id",
            reason_code="EST001_INVALID_OOD_RECORD",
            min_value=0.0,
            max_value=1.0,
        )
        sr_ood = _require_finite_float(
            self.sr_ood,
            "sr_ood",
            reason_code="EST001_INVALID_OOD_RECORD",
            min_value=0.0,
            max_value=1.0,
        )
        _require_non_negative_int(
            self.sample_count,
            "sample_count",
            reason_code="EST001_INVALID_OOD_RECORD",
        )
        object.__setattr__(self, "sr_id", sr_id)
        object.__setattr__(self, "sr_ood", sr_ood)


@dataclass(frozen=True)
class EnergyEfficiencyRecord:
    """Registro fechado de eficiência energética normalizada para cálculo de `EI` (Seção 5.1).

    `EI = (sum w_d * SR_d) / (E_measured / E_ref)` com `weighted_sr in [0, 1]`,
    `e_measured > 0` e `e_ref > 0` na fronteira `SCI-03`.
    """

    weighted_sr: float
    e_measured: float
    e_ref: float
    sample_count: int = DEFAULT_MIN_SAMPLE_COUNT

    def __post_init__(self) -> None:
        weighted_sr = _require_finite_float(
            self.weighted_sr,
            "weighted_sr",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
            min_value=0.0,
            max_value=1.0,
        )
        e_measured = _require_finite_float(
            self.e_measured,
            "e_measured",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
            min_value=0.0,
        )
        e_ref = _require_finite_float(
            self.e_ref,
            "e_ref",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
            min_value=0.0,
        )
        _require_non_negative_int(
            self.sample_count,
            "sample_count",
            reason_code="EST001_INVALID_EFFICIENCY_RECORD",
        )
        object.__setattr__(self, "weighted_sr", weighted_sr)
        object.__setattr__(self, "e_measured", e_measured)
        object.__setattr__(self, "e_ref", e_ref)


@dataclass(frozen=True)
class Est001MetricsSnapshot:
    """Snapshot científico imutável e auditável das métricas quantitativas de AACA-EST-001."""

    sr_d: Mapping[str, MetricValue]
    ar: MetricValue
    tr: MetricValue
    lr: MetricValue
    gd: MetricValue
    ei: MetricValue
    ece: MetricValue
    brier: MetricValue
    threshold_status: ThresholdStatus = ThresholdStatus.THRESHOLD_PENDING_VALIDATION
    jcs_sha256: str = ""
    schema_version: str = AACA_EST001_METRICS_SCHEMA_VERSION
    protocol_id: str = AACA_EST001_PROTOCOL_ID
    calibration_audit_digest: str | None = None
    indeterminate_metrics: tuple[str, ...] = ()
    preregistered_validation_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.sr_d, Mapping) or len(self.sr_d) == 0:
            raise Est001MetricsContractError(
                "sr_d deve ser um mapeamento não vazio de domínio -> taxa de sucesso ou INDETERMINATE.",
                reason_code="EST001_EMPTY_SR_D",
            )
        normalized_sr_d: dict[str, MetricValue] = {}
        derived_indeterminate: list[str] = []
        for raw_domain, raw_val in self.sr_d.items():
            domain = _require_non_empty_str(
                raw_domain, "sr_d.domain", reason_code="EST001_INVALID_DOMAIN"
            )
            if domain in normalized_sr_d:
                raise Est001MetricsContractError(
                    f"Colisão de domínio após normalização (.strip()) em sr_d: '{domain}'.",
                    reason_code=EST001_SR_D_DOMAIN_COLLISION,
                )
            val = _validate_metric_value(
                raw_val,
                f"sr_d[{domain}]",
                min_value=0.0,
                max_value=1.0,
            )
            normalized_sr_d[domain] = val
            if val == INDETERMINATE:
                derived_indeterminate.append(f"sr_d:{domain}")
        normalized_sr_d = dict(sorted(normalized_sr_d.items()))

        ar = _validate_metric_value(self.ar, "ar", min_value=0.0, max_value=1.0)
        tr = _validate_metric_value(self.tr, "tr", min_value=0.0)
        lr = _validate_metric_value(self.lr, "lr", min_value=0.0)
        gd = _validate_metric_value(self.gd, "gd", min_value=-1.0, max_value=1.0)
        ei = _validate_metric_value(self.ei, "ei", min_value=0.0)
        ece = _validate_metric_value(self.ece, "ece", min_value=0.0, max_value=1.0)
        brier = _validate_metric_value(self.brier, "brier", min_value=0.0, max_value=1.0)

        for key, val in (
            ("ar", ar),
            ("brier", brier),
            ("ece", ece),
            ("ei", ei),
            ("gd", gd),
            ("lr", lr),
            ("tr", tr),
        ):
            if val == INDETERMINATE:
                derived_indeterminate.append(key)

        if not isinstance(self.threshold_status, ThresholdStatus):
            raise Est001MetricsContractError(
                f"threshold_status deve ser ThresholdStatus (recebido {self.threshold_status!r}).",
                reason_code="EST001_INVALID_THRESHOLD_STATUS",
            )

        prereg_id: str | None = None
        if self.preregistered_validation_id is not None:
            prereg_id = _require_non_empty_str(
                self.preregistered_validation_id,
                "preregistered_validation_id",
                reason_code="EST001_INVALID_PREREG_VALIDATION_ID",
            )

        cal_digest: str | None = None
        if self.calibration_audit_digest is not None:
            cal_digest = _require_sha256_hex(
                self.calibration_audit_digest,
                "calibration_audit_digest",
                reason_code="EST001_INVALID_CALIBRATION_DIGEST",
            )

        if self.threshold_status is ThresholdStatus.VALIDATED_PREREGISTERED:
            if prereg_id is None:
                raise Est001MetricsContractError(
                    "VALIDATED_PREREGISTERED exige preregistered_validation_id não vazio.",
                    reason_code="EST001_UNPREREGISTERED_THRESHOLD_CLAIM",
                )
            if derived_indeterminate:
                raise Est001MetricsContractError(
                    "VALIDATED_PREREGISTERED proibido enquanto houver métricas INDETERMINATE: "
                    f"{sorted(derived_indeterminate)}.",
                    reason_code="EST001_INDETERMINATE_CANNOT_BE_VALIDATED",
                )
            if cal_digest is None:
                raise Est001MetricsContractError(
                    "VALIDATED_PREREGISTERED exige calibration_audit_digest válido vinculado ao EV-05.",
                    reason_code=EST001_MISSING_CALIBRATION_AUDIT_DIGEST,
                )

        schema_version = _require_non_empty_str(
            self.schema_version,
            "schema_version",
            reason_code="EST001_INVALID_SCHEMA_VERSION",
        )
        protocol_id = _require_non_empty_str(
            self.protocol_id,
            "protocol_id",
            reason_code="EST001_INVALID_PROTOCOL_ID",
        )

        object.__setattr__(self, "sr_d", MappingProxyType(normalized_sr_d))
        object.__setattr__(self, "ar", ar)
        object.__setattr__(self, "tr", tr)
        object.__setattr__(self, "lr", lr)
        object.__setattr__(self, "gd", gd)
        object.__setattr__(self, "ei", ei)
        object.__setattr__(self, "ece", ece)
        object.__setattr__(self, "brier", brier)
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "protocol_id", protocol_id)
        object.__setattr__(self, "calibration_audit_digest", cal_digest)
        object.__setattr__(self, "indeterminate_metrics", tuple(sorted(derived_indeterminate)))
        object.__setattr__(self, "preregistered_validation_id", prereg_id)

        computed_digest = sha256_jcs_canonical(self._canonical_payload_without_digest())
        if not self.jcs_sha256:
            object.__setattr__(self, "jcs_sha256", computed_digest)
        else:
            provided = _require_sha256_hex(
                self.jcs_sha256,
                "jcs_sha256",
                reason_code="EST001_INVALID_SNAPSHOT_JCS_SHA256",
            )
            if not hmac.compare_digest(provided, computed_digest):
                raise Est001MetricsContractError(
                    "jcs_sha256 fornecido não corresponde ao digest JCS canônico do snapshot.",
                    reason_code="EST001_SNAPSHOT_JCS_DIGEST_MISMATCH",
                )
            object.__setattr__(self, "jcs_sha256", provided)

    def _canonical_payload_without_digest(self) -> dict[str, Any]:
        return {
            "ar": self.ar,
            "brier": self.brier,
            "calibration_audit_digest": self.calibration_audit_digest,
            "ece": self.ece,
            "ei": self.ei,
            "gd": self.gd,
            "indeterminate_metrics": list(self.indeterminate_metrics),
            "lr": self.lr,
            "preregistered_validation_id": self.preregistered_validation_id,
            "protocol_id": self.protocol_id,
            "schema_version": self.schema_version,
            "sr_d": dict(self.sr_d),
            "threshold_status": self.threshold_status.value,
            "tr": self.tr,
        }

    @property
    def has_indeterminate(self) -> bool:
        return len(self.indeterminate_metrics) > 0

    def verify_jcs_sha256(self) -> bool:
        expected = sha256_jcs_canonical(self._canonical_payload_without_digest())
        return hmac.compare_digest(self.jcs_sha256, expected)

    def to_canonical_dict(self) -> dict[str, Any]:
        payload = self._canonical_payload_without_digest()
        payload["jcs_sha256"] = self.jcs_sha256
        return payload


@dataclass(frozen=True)
class Est001GateEvaluationResult:
    """Resultado determinístico fail-closed do consumo de snapshot e manifesto pelo avaliador AACA-EST-001."""

    eligible_for_established: bool
    status: str
    snapshot_jcs_sha256: str
    manifest_jcs_sha256: str
    missing_evidence_classes: tuple[EvidenceClassId, ...]
    indeterminate_metrics: tuple[str, ...]
    reasons: tuple[str, ...]
    schema_version: str = AACA_EST001_GATE_EVAL_SCHEMA_VERSION
    evaluation_jcs_sha256: str = ""

    def __post_init__(self) -> None:
        computed = sha256_jcs_canonical(self._canonical_payload_without_digest())
        if not self.evaluation_jcs_sha256:
            object.__setattr__(self, "evaluation_jcs_sha256", computed)
        else:
            provided = _require_sha256_hex(
                self.evaluation_jcs_sha256,
                "evaluation_jcs_sha256",
                reason_code="EST001_INVALID_EVALUATION_JCS_SHA256",
            )
            if not hmac.compare_digest(provided, computed):
                raise Est001MetricsContractError(
                    "evaluation_jcs_sha256 não corresponde ao digest JCS canônico da avaliação.",
                    reason_code="EST001_EVALUATION_JCS_DIGEST_MISMATCH",
                )
            object.__setattr__(self, "evaluation_jcs_sha256", provided)

    def _canonical_payload_without_digest(self) -> dict[str, Any]:
        return {
            "eligible_for_established": self.eligible_for_established,
            "indeterminate_metrics": list(self.indeterminate_metrics),
            "manifest_jcs_sha256": self.manifest_jcs_sha256,
            "missing_evidence_classes": [cls.value for cls in self.missing_evidence_classes],
            "reasons": list(self.reasons),
            "schema_version": self.schema_version,
            "snapshot_jcs_sha256": self.snapshot_jcs_sha256,
            "status": self.status,
        }


@runtime_checkable
class Est001MetricsAggregatorProtocol(Protocol):
    """Protocolo canônico de agregação determinística de métricas quantitativas AACA-EST-001."""

    def aggregate(
        self,
        *,
        domain_outcomes: Sequence[DomainOutcomeRecord],
        autonomy_outcomes: Sequence[AutonomyOutcomeRecord] | None,
        transfer_metric: TransferMetric | None,
        transfer_sample_count: int = DEFAULT_MIN_SAMPLE_COUNT,
        retention_records: Sequence[LongitudinalRetentionRecord] | None = None,
        generalization_ood: GeneralizationOodRecord | None = None,
        energy_efficiency: EnergyEfficiencyRecord | None = None,
        calibration_confidences: Sequence[float] | None = None,
        calibration_outcomes: Sequence[bool] | None = None,
        calibration_abstained: Sequence[bool] | None = None,
        calibration_reported_ece: float | None = None,
        calibration_ece_spec: EceBinningSpec | None = None,
        min_samples: int = DEFAULT_MIN_SAMPLE_COUNT,
        threshold_status: ThresholdStatus = ThresholdStatus.THRESHOLD_PENDING_VALIDATION,
        preregistered_validation_id: str | None = None,
    ) -> Est001MetricsSnapshot: ...


__all__ = [
    "AACA_EST001_GATE_EVAL_SCHEMA_VERSION",
    "AACA_EST001_MANIFEST_SCHEMA_VERSION",
    "AACA_EST001_METRICS_SCHEMA_VERSION",
    "AACA_EST001_PROTOCOL_ID",
    "ALL_EVIDENCE_CLASS_IDS",
    "AutonomyOutcomeRecord",
    "DEFAULT_MIN_SAMPLE_COUNT",
    "EST001_MISSING_CALIBRATION_AUDIT_DIGEST",
    "EST001_SR_D_DOMAIN_COLLISION",
    "DomainOutcomeRecord",
    "EV05_CALIBRATION_DIGEST_MISMATCH",
    "EnergyEfficiencyRecord",
    "Est001EvidenceManifest",
    "Est001GateEvaluationResult",
    "Est001MetricsAggregatorProtocol",
    "Est001MetricsContractError",
    "Est001MetricsSnapshot",
    "EvidenceArtifactRef",
    "EvidenceClassId",
    "GeneralizationOodRecord",
    "INDETERMINATE",
    "LongitudinalRetentionRecord",
    "MISSING_CALIBRATION_AUDIT_DIGEST",
    "MetricValue",
    "ThresholdStatus",
]
