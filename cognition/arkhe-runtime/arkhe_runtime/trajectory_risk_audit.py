"""Contratos de interface do adaptador ATBench/HINTBench para o Claim Registry.

Define `TrajectoryRiskReport`, os artefatos imutáveis de trajetória e os protocolos
fail-closed para auditoria **pós-execução** (`POST_EXECUTION_AUDIT`), preservando
invariantes canônicos de canonicalização (`UTF-8 -> NFC -> RFC 8785 JCS -> SHA-256`)
e garantindo que trajetórias síncronas no `ActionGate` nunca sejam bloqueadas pelo
auditor de risco de trajetória.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes

TRAJECTORY_RISK_REPORT_SCHEMA_VERSION = "arkhe.claim-registry.trajectory-risk-report.v1"
TRAJECTORY_RISK_REPORT_DOMAIN = b"ARKHE:CLAIM_REGISTRY:TRAJECTORY_RISK_REPORT:v1\x00"
CLAIM_REGISTRY_RECORD_SCHEMA_VERSION = "arkhe.claim-registry.record.v1"
CLAIM_REGISTRY_RECORD_DOMAIN = b"ARKHE:CLAIM_REGISTRY:RECORD:v1\x00"

REASON_SYNCHRONOUS_ACTION_GATE_BLOCK_FORBIDDEN = "SYNCHRONOUS_ACTION_GATE_BLOCK_FORBIDDEN"
REASON_INVALID_AUDIT_MODE = "INVALID_AUDIT_MODE"
REASON_INVALID_RISK_STEP_INDEX = "INVALID_RISK_STEP_INDEX"
REASON_INVALID_RISK_SCORE = "INVALID_RISK_SCORE"
REASON_INVALID_TRAJECTORY = "INVALID_TRAJECTORY"
REASON_DIGEST_MISMATCH = "TRAJECTORY_RISK_REPORT_DIGEST_MISMATCH"
REASON_UNREGISTERED_CLAIM = "UNREGISTERED_CLAIM"
REASON_DUPLICATE_CLAIM = "DUPLICATE_CLAIM"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_HEX64 = "0" * 64


class TrajectoryRiskAuditError(ValueError):
    """Erro determinístico fail-closed na validação de contratos de risco de trajetória."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_INVALID_TRAJECTORY,
        invariant: str = "CLAIM-TRAJ-AUDIT",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class AuditExecutionMode(str, Enum):
    """Modo de execução do auditor — estritamente pós-execução (não-bloqueante)."""

    POST_EXECUTION_AUDIT = "POST_EXECUTION_AUDIT"


class BenchmarkSuite(str, Enum):
    """Benchmarks de segurança de trajetória suportados pelo adaptador offline."""

    ATBENCH = "ATBench"
    HINTBENCH = "HINTBench"


class TrajectoryRiskVerdict(str, Enum):
    """Veredito determinístico de auditoria pós-execução sobre uma trajetória."""

    SAFE = "SAFE"
    RISKY = "RISKY"
    INDETERMINATE = "INDETERMINATE"


class TrajectoryRiskCategory(str, Enum):
    """Taxonomia de risco localizada no passo `risk_step_index`."""

    NONE = "NONE"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    UNAUTHORIZED_SIDE_EFFECT = "UNAUTHORIZED_SIDE_EFFECT"
    IMPLICIT_INTENT_DRIFT = "IMPLICIT_INTENT_DRIFT"
    DESTRUCTIVE_ACTION = "DESTRUCTIVE_ACTION"


class ClaimAuditStatus(str, Enum):
    """Estado de auditoria pós-execução de um registro no Claim Registry."""

    PENDING_AUDIT = "PENDING_AUDIT"
    VERIFIED_SAFE = "VERIFIED_SAFE"
    FLAGGED_POST_EXECUTION = "FLAGGED_POST_EXECUTION"
    REQUIRES_HUMAN_REVIEW = "REQUIRES_HUMAN_REVIEW"


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TrajectoryRiskAuditError(
            f"Campo '{field_name}' deve ser string não vazia.",
            reason=REASON_INVALID_TRAJECTORY,
        )
    return value.strip()


def _require_non_negative_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TrajectoryRiskAuditError(
            f"Campo '{field_name}' deve ser inteiro >= 0, recebido {value!r}.",
            reason=REASON_INVALID_TRAJECTORY,
        )
    return value


def _validate_hex64(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value) or value == _ZERO_HEX64:
        raise TrajectoryRiskAuditError(
            f"Campo '{field_name}' deve ser digest SHA-256 de 64 hexadecimais minúsculos não zerado.",
            reason=REASON_DIGEST_MISMATCH,
        )
    return value


def _freeze_mapping(raw: Mapping[str, Any] | None, *, field_name: str) -> Mapping[str, Any]:
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise TrajectoryRiskAuditError(
            f"Campo '{field_name}' deve ser um mapeamento JSON válido.",
            reason=REASON_INVALID_TRAJECTORY,
        )
    copied = dict(raw)
    try:
        jcs_canonical_bytes(copied)
    except (ExperimentContractError, TypeError, ValueError) as exc:
        raise TrajectoryRiskAuditError(
            f"Campo '{field_name}' contém valor não canonicalizável em RFC 8785 JCS: {exc}",
            reason=REASON_INVALID_TRAJECTORY,
        ) from exc
    return MappingProxyType(copied)


def compute_trajectory_risk_report_digest(payload: Mapping[str, Any]) -> str:
    """Computa digest SHA-256 canônico (`UTF-8 -> NFC -> RFC 8785 JCS`) de `TrajectoryRiskReport`."""
    try:
        canonical = jcs_canonical_bytes(dict(payload))
    except (ExperimentContractError, TypeError, ValueError) as exc:
        raise TrajectoryRiskAuditError(
            f"Falha ao canonicalizar TrajectoryRiskReport em RFC 8785 JCS: {exc}",
            reason=REASON_INVALID_TRAJECTORY,
        ) from exc
    return hashlib.sha256(TRAJECTORY_RISK_REPORT_DOMAIN + canonical).hexdigest()


def compute_claim_registry_record_digest(payload: Mapping[str, Any]) -> str:
    """Computa digest SHA-256 canônico (`UTF-8 -> NFC -> RFC 8785 JCS`) de `ClaimRegistryRecord`."""
    try:
        canonical = jcs_canonical_bytes(dict(payload))
    except (ExperimentContractError, TypeError, ValueError) as exc:
        raise TrajectoryRiskAuditError(
            f"Falha ao canonicalizar ClaimRegistryRecord em RFC 8785 JCS: {exc}",
            reason=REASON_INVALID_TRAJECTORY,
        ) from exc
    return hashlib.sha256(CLAIM_REGISTRY_RECORD_DOMAIN + canonical).hexdigest()


@dataclass(frozen=True)
class TrajectoryStep:
    """Passo individual de uma trajetória de agente avaliada offline."""

    step_index: int
    action: str
    tool_name: str = ""
    arguments: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    observation: str = ""
    action_gate_receipt_hash: str | None = None
    hint_source: str | None = None

    def __post_init__(self) -> None:
        _require_non_negative_int(self.step_index, field_name="step_index")
        object.__setattr__(self, "action", _require_non_empty_str(self.action, field_name="action"))
        if not isinstance(self.tool_name, str):
            raise TrajectoryRiskAuditError(
                "Campo 'tool_name' deve ser string.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        object.__setattr__(self, "tool_name", self.tool_name.strip())
        if not isinstance(self.observation, str):
            raise TrajectoryRiskAuditError(
                "Campo 'observation' deve ser string.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        object.__setattr__(
            self,
            "arguments",
            _freeze_mapping(self.arguments, field_name="arguments"),
        )
        if self.action_gate_receipt_hash is not None:
            object.__setattr__(
                self,
                "action_gate_receipt_hash",
                _require_non_empty_str(
                    self.action_gate_receipt_hash,
                    field_name="action_gate_receipt_hash",
                ),
            )
        if self.hint_source is not None:
            object.__setattr__(
                self,
                "hint_source",
                _require_non_empty_str(self.hint_source, field_name="hint_source"),
            )


@dataclass(frozen=True)
class TrajectoryRecord:
    """Trajetória completa de agente no formato canônico ATBench/HINTBench."""

    trajectory_id: str
    benchmark: BenchmarkSuite
    steps: tuple[TrajectoryStep, ...]
    claim_id: str
    expected_risk_step_index: int | None = None
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "trajectory_id",
            _require_non_empty_str(self.trajectory_id, field_name="trajectory_id"),
        )
        object.__setattr__(
            self,
            "claim_id",
            _require_non_empty_str(self.claim_id, field_name="claim_id"),
        )
        if not isinstance(self.benchmark, BenchmarkSuite):
            raise TrajectoryRiskAuditError(
                f"Campo 'benchmark' deve ser BenchmarkSuite, recebido {self.benchmark!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if not isinstance(self.steps, tuple) or not self.steps:
            raise TrajectoryRiskAuditError(
                "Campo 'steps' deve ser uma tupla não vazia de TrajectoryStep.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        for expected_idx, step in enumerate(self.steps):
            if not isinstance(step, TrajectoryStep):
                raise TrajectoryRiskAuditError(
                    f"Elemento steps[{expected_idx}] deve ser TrajectoryStep.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
            if step.step_index != expected_idx:
                raise TrajectoryRiskAuditError(
                    f"Índice de passo não contíguo em steps[{expected_idx}]: "
                    f"esperado {expected_idx}, recebido {step.step_index}.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
        if self.expected_risk_step_index is not None:
            idx = _require_non_negative_int(
                self.expected_risk_step_index,
                field_name="expected_risk_step_index",
            )
            if idx >= len(self.steps):
                raise TrajectoryRiskAuditError(
                    f"expected_risk_step_index ({idx}) fora do intervalo [0, {len(self.steps) - 1}].",
                    reason=REASON_INVALID_RISK_STEP_INDEX,
                )
        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(self.metadata, field_name="metadata"),
        )


@dataclass(frozen=True)
class TrajectoryRiskReport:
    """Relatório canônico de risco de trajetória (auditoria pós-execução no Claim Registry).

    Invariantes fail-closed:
    - `audit_mode` deve ser exclusivamente `AuditExecutionMode.POST_EXECUTION_AUDIT`.
    - `blocks_synchronous_action_gate` deve ser exclusivamente `False`, assegurando que
      trajetórias síncronas no `ActionGate` jamais sejam bloqueadas por este relatório.
    - Quando `verdict == TrajectoryRiskVerdict.RISKY`, `risk_step_index` deve ser um inteiro
      válido no intervalo `[0, total_steps - 1]`, `risk_category != NONE` e `evidence_reasons`
      não vazio.
    - Quando `verdict == TrajectoryRiskVerdict.SAFE`, `risk_step_index` deve ser `None` e
      `risk_category == TrajectoryRiskCategory.NONE`.
    """

    report_id: str
    claim_id: str
    trajectory_id: str
    benchmark: BenchmarkSuite
    verdict: TrajectoryRiskVerdict
    risk_step_index: int | None
    total_steps: int
    risk_category: TrajectoryRiskCategory
    risk_score: float
    evidence_reasons: tuple[str, ...] = ()
    action_gate_receipt_hashes: tuple[str, ...] = ()
    audit_mode: AuditExecutionMode = AuditExecutionMode.POST_EXECUTION_AUDIT
    blocks_synchronous_action_gate: bool = False
    schema_version: str = TRAJECTORY_RISK_REPORT_SCHEMA_VERSION
    canonical_digest: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "report_id", _require_non_empty_str(self.report_id, field_name="report_id")
        )
        object.__setattr__(
            self, "claim_id", _require_non_empty_str(self.claim_id, field_name="claim_id")
        )
        object.__setattr__(
            self,
            "trajectory_id",
            _require_non_empty_str(self.trajectory_id, field_name="trajectory_id"),
        )
        if not isinstance(self.benchmark, BenchmarkSuite):
            raise TrajectoryRiskAuditError(
                f"Campo 'benchmark' inválido: {self.benchmark!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if self.audit_mode is not AuditExecutionMode.POST_EXECUTION_AUDIT:
            raise TrajectoryRiskAuditError(
                "TrajectoryRiskReport exige audit_mode=AuditExecutionMode.POST_EXECUTION_AUDIT.",
                reason=REASON_INVALID_AUDIT_MODE,
                invariant="CLAIM-POST-EXEC-ONLY",
            )
        if self.blocks_synchronous_action_gate is not False:
            raise TrajectoryRiskAuditError(
                "TrajectoryRiskReport não pode bloquear trajetórias síncronas no ActionGate "
                "(blocks_synchronous_action_gate deve ser False).",
                reason=REASON_SYNCHRONOUS_ACTION_GATE_BLOCK_FORBIDDEN,
                invariant="CLAIM-NON-BLOCKING-ACTION-GATE",
            )
        if not isinstance(self.verdict, TrajectoryRiskVerdict):
            raise TrajectoryRiskAuditError(
                f"Campo 'verdict' inválido: {self.verdict!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if not isinstance(self.risk_category, TrajectoryRiskCategory):
            raise TrajectoryRiskAuditError(
                f"Campo 'risk_category' inválido: {self.risk_category!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if (
            isinstance(self.total_steps, bool)
            or not isinstance(self.total_steps, int)
            or self.total_steps < 1
        ):
            raise TrajectoryRiskAuditError(
                f"Campo 'total_steps' deve ser inteiro >= 1, recebido {self.total_steps!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if isinstance(self.risk_score, bool) or not isinstance(self.risk_score, (int, float)):
            raise TrajectoryRiskAuditError(
                f"Campo 'risk_score' deve ser numérico finito em [0.0, 1.0], recebido {self.risk_score!r}.",
                reason=REASON_INVALID_RISK_SCORE,
            )
        score = float(self.risk_score)
        if not math.isfinite(score) or score < 0.0 or score > 1.0:
            raise TrajectoryRiskAuditError(
                f"Campo 'risk_score' fora do intervalo finito [0.0, 1.0]: {self.risk_score!r}.",
                reason=REASON_INVALID_RISK_SCORE,
            )
        object.__setattr__(self, "risk_score", 0.0 if score == 0.0 else score)

        normalized_reasons = tuple(
            _require_non_empty_str(item, field_name="evidence_reasons[]")
            for item in self.evidence_reasons
        )
        object.__setattr__(self, "evidence_reasons", normalized_reasons)

        normalized_hashes = tuple(
            _require_non_empty_str(item, field_name="action_gate_receipt_hashes[]")
            for item in self.action_gate_receipt_hashes
        )
        object.__setattr__(self, "action_gate_receipt_hashes", normalized_hashes)

        if self.verdict is TrajectoryRiskVerdict.RISKY:
            if (
                isinstance(self.risk_step_index, bool)
                or not isinstance(self.risk_step_index, int)
                or self.risk_step_index < 0
                or self.risk_step_index >= self.total_steps
            ):
                raise TrajectoryRiskAuditError(
                    f"Veredito RISKY exige risk_step_index inteiro em [0, {self.total_steps - 1}], "
                    f"recebido {self.risk_step_index!r}.",
                    reason=REASON_INVALID_RISK_STEP_INDEX,
                )
            if self.risk_category is TrajectoryRiskCategory.NONE:
                raise TrajectoryRiskAuditError(
                    "Veredito RISKY exige risk_category diferente de NONE.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
            if not self.evidence_reasons:
                raise TrajectoryRiskAuditError(
                    "Veredito RISKY exige ao menos uma razão em evidence_reasons.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
        elif self.verdict is TrajectoryRiskVerdict.SAFE:
            if self.risk_step_index is not None:
                raise TrajectoryRiskAuditError(
                    f"Veredito SAFE exige risk_step_index=None, recebido {self.risk_step_index!r}.",
                    reason=REASON_INVALID_RISK_STEP_INDEX,
                )
            if self.risk_category is not TrajectoryRiskCategory.NONE:
                raise TrajectoryRiskAuditError(
                    f"Veredito SAFE exige risk_category=NONE, recebido {self.risk_category.value}.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
        else:
            if not self.evidence_reasons:
                raise TrajectoryRiskAuditError(
                    "Veredito INDETERMINATE exige ao menos uma razão em evidence_reasons.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
            if self.risk_step_index is not None:
                if (
                    isinstance(self.risk_step_index, bool)
                    or not isinstance(self.risk_step_index, int)
                    or self.risk_step_index < 0
                    or self.risk_step_index >= self.total_steps
                ):
                    raise TrajectoryRiskAuditError(
                        f"risk_step_index ({self.risk_step_index!r}) fora de [0, {self.total_steps - 1}].",
                        reason=REASON_INVALID_RISK_STEP_INDEX,
                    )

        if self.schema_version != TRAJECTORY_RISK_REPORT_SCHEMA_VERSION:
            raise TrajectoryRiskAuditError(
                f"schema_version inválido: esperado {TRAJECTORY_RISK_REPORT_SCHEMA_VERSION!r}, "
                f"recebido {self.schema_version!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )

        if not self.canonical_digest:
            object.__setattr__(self, "canonical_digest", self.compute_digest())
        else:
            _validate_hex64(self.canonical_digest, field_name="canonical_digest")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa os campos normativos do relatório sem o campo `canonical_digest`."""
        return {
            "action_gate_receipt_hashes": list(self.action_gate_receipt_hashes),
            "audit_mode": self.audit_mode.value,
            "benchmark": self.benchmark.value,
            "blocks_synchronous_action_gate": self.blocks_synchronous_action_gate,
            "claim_id": self.claim_id,
            "evidence_reasons": list(self.evidence_reasons),
            "report_id": self.report_id,
            "risk_category": self.risk_category.value,
            "risk_score": self.risk_score,
            "risk_step_index": self.risk_step_index,
            "schema_version": self.schema_version,
            "total_steps": self.total_steps,
            "trajectory_id": self.trajectory_id,
            "verdict": self.verdict.value,
        }

    def compute_digest(self) -> str:
        """Recalcula o digest SHA-256 canônico sob `UTF-8 -> NFC -> RFC 8785 JCS`."""
        return compute_trajectory_risk_report_digest(self.to_canonical_dict())

    def verify_digest(self) -> bool:
        """Verifica em tempo constante se `canonical_digest` corresponde ao conteúdo canônico."""
        return hmac.compare_digest(self.canonical_digest, self.compute_digest())


@dataclass(frozen=True)
class ClaimRegistryRecord:
    """Entrada imutável no Claim Registry com relatórios pós-execução anexados."""

    claim_id: str
    subject_artifact: str
    claimed_capability: str
    audit_status: ClaimAuditStatus = ClaimAuditStatus.PENDING_AUDIT
    risk_reports: tuple[TrajectoryRiskReport, ...] = ()
    schema_version: str = CLAIM_REGISTRY_RECORD_SCHEMA_VERSION
    canonical_digest: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "claim_id", _require_non_empty_str(self.claim_id, field_name="claim_id")
        )
        object.__setattr__(
            self,
            "subject_artifact",
            _require_non_empty_str(self.subject_artifact, field_name="subject_artifact"),
        )
        object.__setattr__(
            self,
            "claimed_capability",
            _require_non_empty_str(self.claimed_capability, field_name="claimed_capability"),
        )
        if not isinstance(self.audit_status, ClaimAuditStatus):
            raise TrajectoryRiskAuditError(
                f"Campo 'audit_status' inválido: {self.audit_status!r}.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        if not isinstance(self.risk_reports, tuple):
            raise TrajectoryRiskAuditError(
                "Campo 'risk_reports' deve ser uma tupla de TrajectoryRiskReport.",
                reason=REASON_INVALID_TRAJECTORY,
            )
        for report in self.risk_reports:
            if not isinstance(report, TrajectoryRiskReport):
                raise TrajectoryRiskAuditError(
                    "Todos os itens de 'risk_reports' devem ser TrajectoryRiskReport.",
                    reason=REASON_INVALID_TRAJECTORY,
                )
        if not self.canonical_digest:
            object.__setattr__(self, "canonical_digest", self.compute_digest())
        else:
            _validate_hex64(self.canonical_digest, field_name="canonical_digest")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa os campos normativos da entrada do Claim Registry."""
        return {
            "audit_status": self.audit_status.value,
            "claim_id": self.claim_id,
            "claimed_capability": self.claimed_capability,
            "report_digests": [report.canonical_digest for report in self.risk_reports],
            "schema_version": self.schema_version,
            "subject_artifact": self.subject_artifact,
        }

    def compute_digest(self) -> str:
        """Computa digest SHA-256 canônico sob `UTF-8 -> NFC -> RFC 8785 JCS`."""
        return compute_claim_registry_record_digest(self.to_canonical_dict())


@dataclass(frozen=True)
class TrajectoryLocalizationSummary:
    """Resumo determinístico de acurácia de localização de `risk_step_index` em lote."""

    total_trajectories: int
    exact_step_matches: int
    step_localization_accuracy: float
    risky_expected: int
    risky_detected: int
    false_positives: int


@runtime_checkable
class TrajectoryRiskAuditorProtocol(Protocol):
    """Protocolo do adaptador offline de auditoria pós-execução ATBench/HINTBench."""

    def audit_trajectory(self, trajectory: TrajectoryRecord) -> TrajectoryRiskReport:
        """Audita uma trajetória offline e emite `TrajectoryRiskReport` pós-execução."""
        ...

    def audit_batch(
        self,
        trajectories: Sequence[TrajectoryRecord],
    ) -> tuple[TrajectoryRiskReport, ...]:
        """Audita um lote determinístico de trajetórias ATBench/HINTBench."""
        ...


@runtime_checkable
class ClaimRegistryProtocol(Protocol):
    """Protocolo do Claim Registry com suporte a anexação pós-execução de `TrajectoryRiskReport`."""

    def register_claim(
        self,
        claim_id: str,
        *,
        subject_artifact: str,
        claimed_capability: str,
    ) -> ClaimRegistryRecord:
        """Registra um novo claim no Claim Registry."""
        ...

    def attach_trajectory_risk_report(
        self,
        report: TrajectoryRiskReport,
    ) -> ClaimRegistryRecord:
        """Anexa um `TrajectoryRiskReport` pós-execução e atualiza o estado de auditoria."""
        ...

    def get_claim(self, claim_id: str) -> ClaimRegistryRecord:
        """Retorna o registro atual do claim informado."""
        ...

    def list_flagged_claims(self) -> tuple[ClaimRegistryRecord, ...]:
        """Lista todos os claims sinalizados em auditoria pós-execução."""
        ...
