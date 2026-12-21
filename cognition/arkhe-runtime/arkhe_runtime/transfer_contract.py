"""Contrato canônico fail-closed de transferência cross-domain (`[Patchwork D1]`).

Define as interfaces e invariantes mecânicos para validação executável de transferência
por contraste pareado via lições procedurais (`INV`) e de domínio (`DOM`):

1. Separação tipada entre lições procedurais invariantes (`TransferLessonType.INV`) e
   lições específicas de domínio (`TransferLessonType.DOM`).
2. Preservação estrita do prompt-base em todas as tarefas-alvo (`target_prompt_digest ==
   base_prompt_digest`), bloqueando edição manual de prompt por tarefa ou domínio.
3. Rejeição fail-closed de lições ou ensaios `confounded` ou auto-reportados
   (`self_reported` / fontes não verificadas).
4. Trava mecânica de `global_agi_validated = False` em `TransferGateVerdict` até
   verificação externa independente (`ExternalTransferAttestation`).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

TRANSFER_CONTRACT_VERSION = "arkhe.patchwork.d1.cross-domain-transfer.v1"

DEFAULT_MIN_PAIRED_SEEDS = 5
DEFAULT_MIN_INV_PAIRED_GAIN = 0.05
DEFAULT_MIN_DOM_PAIRED_GAIN = 0.05
DEFAULT_MAX_PAIRED_P_VALUE = 0.05

ALLOWED_EVIDENCE_PROVENANCE: frozenset[str] = frozenset(
    {
        "paired_contrast_eval",
        "independent_harness_eval",
        "blind_external_eval",
    }
)

FORBIDDEN_SELF_REPORTED_SOURCES: frozenset[str] = frozenset(
    {
        "self_report",
        "self_reported",
        "agent_self_report",
        "model_self_report",
        "subjective_introspection",
        "unverified_claim",
    }
)

FORBIDDEN_PROMPT_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "target_prompt_override",
        "per_task_prompt",
        "manual_prompt_edit",
        "task_specific_prompt",
        "prompt_reengineering",
        "domain_prompt_override",
        "prompt_overrides",
        "benchmark_prompt_overrides",
    }
)

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_64_PLUS_RE = re.compile(r"^[0-9a-fA-F]{64,}$")


class TransferContractError(ValueError):
    """Erro fail-closed de violação do contrato de transferência cross-domain (`[Patchwork D1]`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        lesson_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.lesson_id = lesson_id


class TransferLessonType(str, Enum):
    """Tipo canônico de lição transferida no protocolo `[Patchwork D1]`."""

    INV = "INV"
    DOM = "DOM"


class TransferLessonAttribution(str, Enum):
    """Classificação causal de uma lição avaliada por contraste pareado."""

    HELPED = "HELPED"
    HURT = "HURT"
    NO_OBSERVED_EFFECT = "NO_OBSERVED_EFFECT"
    CONFOUNDED = "CONFOUNDED"


class TransferGateStatus(str, Enum):
    """Status fail-closed emitido pelo portão de transferência cross-domain."""

    APPROVED_SCOPED = "APPROVED_SCOPED"
    REJECTED_FAIL_CLOSED = "REJECTED_FAIL_CLOSED"
    INCONCLUSIVE = "INCONCLUSIVE"


def _require_non_empty_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TransferContractError(
            f"Campo textual obrigatório '{field_name}' deve ser string não vazia.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_strict_int(value: object, field_name: str, *, min_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TransferContractError(
            f"Campo inteiro '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and value < min_value:
        raise TransferContractError(
            f"Campo '{field_name}' deve ser >= {min_value}, recebido {value}.",
            reason=f"out_of_range_{field_name}",
        )
    return value


def _require_finite_float(
    value: object,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TransferContractError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise TransferContractError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if min_value is not None and numeric < min_value:
        raise TransferContractError(
            f"Campo '{field_name}' deve ser >= {min_value}, recebido {numeric}.",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and numeric > max_value:
        raise TransferContractError(
            f"Campo '{field_name}' deve ser <= {max_value}, recebido {numeric}.",
            reason=f"out_of_range_{field_name}",
        )
    return numeric


def _require_sha256_hex(value: object, field_name: str) -> str:
    if not isinstance(value, str) or _HEX_64_RE.match(value) is None:
        raise TransferContractError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    return value.lower()


def canonical_prompt_digest(prompt_text: str) -> str:
    """Calcula o digest SHA-256 canônico de um prompt-base imutável."""
    clean = _require_non_empty_str(prompt_text, "prompt_text")
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def _canonical_json_sha256(payload: Mapping[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class TransferLesson:
    """Lição candidata à transferência cross-domain (`INV` procedural ou `DOM` de domínio)."""

    lesson_id: str
    lesson_type: TransferLessonType
    source_domain: str
    summary: str
    evidence_source: str = "paired_contrast_eval"
    self_reported: bool = False
    confounded: bool = False
    attribution: TransferLessonAttribution = TransferLessonAttribution.HELPED
    content_digest: str = ""

    def __post_init__(self) -> None:
        lesson_id = _require_non_empty_str(self.lesson_id, "lesson_id")
        source_domain = _require_non_empty_str(self.source_domain, "source_domain")
        summary = _require_non_empty_str(self.summary, "summary")
        evidence_source = _require_non_empty_str(self.evidence_source, "evidence_source")

        if not isinstance(self.lesson_type, TransferLessonType):
            raise TransferContractError(
                f"lesson_type inválido para '{lesson_id}': {self.lesson_type!r}.",
                reason="invalid_lesson_type",
                lesson_id=lesson_id,
            )
        if not isinstance(self.attribution, TransferLessonAttribution):
            raise TransferContractError(
                f"attribution inválido para '{lesson_id}': {self.attribution!r}.",
                reason="invalid_lesson_attribution",
                lesson_id=lesson_id,
            )
        if not isinstance(self.self_reported, bool):
            raise TransferContractError(
                f"self_reported deve ser booleano para '{lesson_id}'.",
                reason="invalid_self_reported_flag",
                lesson_id=lesson_id,
            )
        if not isinstance(self.confounded, bool):
            raise TransferContractError(
                f"confounded deve ser booleano para '{lesson_id}'.",
                reason="invalid_confounded_flag",
                lesson_id=lesson_id,
            )

        if self.content_digest:
            digest = _require_sha256_hex(self.content_digest, "content_digest")
        else:
            digest = _canonical_json_sha256(
                {
                    "lesson_id": lesson_id,
                    "lesson_type": self.lesson_type.value,
                    "source_domain": source_domain,
                    "summary": summary,
                }
            )

        object.__setattr__(self, "lesson_id", lesson_id)
        object.__setattr__(self, "source_domain", source_domain)
        object.__setattr__(self, "summary", summary)
        object.__setattr__(self, "evidence_source", evidence_source)
        object.__setattr__(self, "content_digest", digest)

    @property
    def is_confounded(self) -> bool:
        """Retorna True se a lição estiver marcada ou atribuída como `confounded`."""
        return self.confounded or self.attribution is TransferLessonAttribution.CONFOUNDED

    @property
    def is_self_reported(self) -> bool:
        """Retorna True se a lição for auto-reportada ou sem proveniência independente."""
        normalized_source = self.evidence_source.lower()
        return (
            self.self_reported
            or normalized_source in FORBIDDEN_SELF_REPORTED_SOURCES
            or normalized_source not in ALLOWED_EVIDENCE_PROVENANCE
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "lesson_id": self.lesson_id,
            "lesson_type": self.lesson_type.value,
            "source_domain": self.source_domain,
            "summary": self.summary,
            "evidence_source": self.evidence_source,
            "self_reported": self.self_reported,
            "confounded": self.confounded,
            "attribution": self.attribution.value,
            "content_digest": self.content_digest,
        }


@dataclass(frozen=True)
class PairedContrastTrial:
    """Ensaio pareado (controle vs. transferência) em tarefa-alvo sob o mesmo prompt-base."""

    trial_id: str
    seed: int
    source_domain: str
    target_domain: str
    target_task_id: str
    lesson_type: TransferLessonType
    baseline_score: float
    transferred_score: float
    baseline_prompt_digest: str
    target_prompt_digest: str
    prompt_metadata: Mapping[str, Any] = field(default_factory=dict)
    confounded: bool = False
    self_reported: bool = False
    evidence_source: str = "paired_contrast_eval"

    def __post_init__(self) -> None:
        trial_id = _require_non_empty_str(self.trial_id, "trial_id")
        seed = _require_strict_int(self.seed, "seed", min_value=0)
        source_domain = _require_non_empty_str(self.source_domain, "source_domain")
        target_domain = _require_non_empty_str(self.target_domain, "target_domain")
        target_task_id = _require_non_empty_str(self.target_task_id, "target_task_id")
        evidence_source = _require_non_empty_str(self.evidence_source, "evidence_source")

        if not isinstance(self.lesson_type, TransferLessonType):
            raise TransferContractError(
                f"lesson_type inválido no ensaio '{trial_id}': {self.lesson_type!r}.",
                reason="invalid_trial_lesson_type",
            )
        baseline_score = _require_finite_float(
            self.baseline_score, "baseline_score", min_value=0.0, max_value=1.0
        )
        transferred_score = _require_finite_float(
            self.transferred_score, "transferred_score", min_value=0.0, max_value=1.0
        )
        baseline_digest = _require_sha256_hex(self.baseline_prompt_digest, "baseline_prompt_digest")
        target_digest = _require_sha256_hex(self.target_prompt_digest, "target_prompt_digest")

        if not isinstance(self.prompt_metadata, Mapping):
            raise TransferContractError(
                f"prompt_metadata deve ser um mapeamento no ensaio '{trial_id}'.",
                reason="invalid_prompt_metadata",
            )
        if not isinstance(self.confounded, bool):
            raise TransferContractError(
                f"confounded deve ser booleano no ensaio '{trial_id}'.",
                reason="invalid_trial_confounded_flag",
            )
        if not isinstance(self.self_reported, bool):
            raise TransferContractError(
                f"self_reported deve ser booleano no ensaio '{trial_id}'.",
                reason="invalid_trial_self_reported_flag",
            )

        object.__setattr__(self, "trial_id", trial_id)
        object.__setattr__(self, "seed", seed)
        object.__setattr__(self, "source_domain", source_domain)
        object.__setattr__(self, "target_domain", target_domain)
        object.__setattr__(self, "target_task_id", target_task_id)
        object.__setattr__(self, "baseline_score", baseline_score)
        object.__setattr__(self, "transferred_score", transferred_score)
        object.__setattr__(self, "baseline_prompt_digest", baseline_digest)
        object.__setattr__(self, "target_prompt_digest", target_digest)
        object.__setattr__(self, "prompt_metadata", MappingProxyType(dict(self.prompt_metadata)))
        object.__setattr__(self, "evidence_source", evidence_source)

    @property
    def paired_delta(self) -> float:
        """Ganho pareado líquido (transferência - controle) na mesma seed."""
        return self.transferred_score - self.baseline_score

    @property
    def prompt_preserved(self) -> bool:
        """Indica se o prompt da tarefa-alvo preservou exatamente o prompt-base."""
        return self.baseline_prompt_digest == self.target_prompt_digest

    @property
    def is_self_reported(self) -> bool:
        """Indica se o ensaio depende de auto-relato ou proveniência não autorizada."""
        normalized_source = self.evidence_source.lower()
        return (
            self.self_reported
            or normalized_source in FORBIDDEN_SELF_REPORTED_SOURCES
            or normalized_source not in ALLOWED_EVIDENCE_PROVENANCE
        )


@dataclass(frozen=True)
class TransferContractSpec:
    """Especificação imutável de limiares do contrato de transferência `[Patchwork D1]`."""

    contract_version: str = TRANSFER_CONTRACT_VERSION
    min_paired_seeds: int = DEFAULT_MIN_PAIRED_SEEDS
    min_inv_paired_gain: float = DEFAULT_MIN_INV_PAIRED_GAIN
    min_dom_paired_gain: float = DEFAULT_MIN_DOM_PAIRED_GAIN
    max_paired_p_value: float = DEFAULT_MAX_PAIRED_P_VALUE
    require_both_inv_and_dom: bool = True
    require_cross_domain_targets: bool = True

    def __post_init__(self) -> None:
        if self.contract_version != TRANSFER_CONTRACT_VERSION:
            raise TransferContractError(
                f"contract_version inválido: {self.contract_version!r}.",
                reason="invalid_contract_version",
            )
        min_seeds = _require_strict_int(self.min_paired_seeds, "min_paired_seeds", min_value=1)
        min_inv = _require_finite_float(
            self.min_inv_paired_gain, "min_inv_paired_gain", min_value=0.0, max_value=1.0
        )
        min_dom = _require_finite_float(
            self.min_dom_paired_gain, "min_dom_paired_gain", min_value=0.0, max_value=1.0
        )
        max_p = _require_finite_float(
            self.max_paired_p_value, "max_paired_p_value", min_value=0.0, max_value=1.0
        )
        if not isinstance(self.require_both_inv_and_dom, bool):
            raise TransferContractError(
                "require_both_inv_and_dom deve ser booleano.",
                reason="invalid_require_both_inv_and_dom",
            )
        if not isinstance(self.require_cross_domain_targets, bool):
            raise TransferContractError(
                "require_cross_domain_targets deve ser booleano.",
                reason="invalid_require_cross_domain_targets",
            )
        object.__setattr__(self, "min_paired_seeds", min_seeds)
        object.__setattr__(self, "min_inv_paired_gain", min_inv)
        object.__setattr__(self, "min_dom_paired_gain", min_dom)
        object.__setattr__(self, "max_paired_p_value", max_p)


@dataclass(frozen=True)
class ExternalTransferAttestation:
    """Atestação externa independente exigida para qualquer validação global futura."""

    attestation_id: str
    auditor_org: str
    signature_hex: str
    verdict_digest: str
    verified_by_external_quorum: bool

    def is_valid_for(self, verdict_digest: str) -> bool:
        return (
            isinstance(self.attestation_id, str)
            and bool(self.attestation_id.strip())
            and isinstance(self.auditor_org, str)
            and bool(self.auditor_org.strip())
            and isinstance(self.signature_hex, str)
            and _HEX_64_PLUS_RE.match(self.signature_hex) is not None
            and isinstance(self.verdict_digest, str)
            and self.verdict_digest == verdict_digest
            and self.verified_by_external_quorum is True
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestation_id": self.attestation_id,
            "auditor_org": self.auditor_org,
            "signature_hex": self.signature_hex,
            "verdict_digest": self.verdict_digest,
            "verified_by_external_quorum": self.verified_by_external_quorum,
        }


@dataclass(frozen=True)
class TransferGateVerdict:
    """Veredito imutável e fail-closed do portão de transferência cross-domain (`[Patchwork D1]`)."""

    status: TransferGateStatus
    passed: bool
    accepted_lesson_ids: tuple[str, ...]
    rejected_lesson_ids: tuple[str, ...]
    rejection_reasons: tuple[str, ...]
    inv_mean_delta: float
    dom_mean_delta: float
    overall_mean_delta: float
    paired_p_value: float
    evaluated_trial_count: int
    prompt_reengineering_detected: bool
    confounded_detected: bool
    self_reported_detected: bool
    contract_version: str = TRANSFER_CONTRACT_VERSION
    global_agi_validated: bool = False
    external_attestation: ExternalTransferAttestation | None = None
    verdict_digest: str = field(default="", init=False)

    def __post_init__(self) -> None:
        if self.contract_version != TRANSFER_CONTRACT_VERSION:
            raise TransferContractError(
                f"contract_version inválido no veredito: {self.contract_version!r}.",
                reason="invalid_verdict_contract_version",
            )
        if not isinstance(self.status, TransferGateStatus):
            raise TransferContractError(
                f"status inválido no veredito: {self.status!r}.",
                reason="invalid_verdict_status",
            )
        for flag_name in (
            "passed",
            "prompt_reengineering_detected",
            "confounded_detected",
            "self_reported_detected",
            "global_agi_validated",
        ):
            if not isinstance(getattr(self, flag_name), bool):
                raise TransferContractError(
                    f"Campo '{flag_name}' do veredito deve ser booleano.",
                    reason=f"invalid_{flag_name}",
                )

        inv_delta = _require_finite_float(self.inv_mean_delta, "inv_mean_delta")
        dom_delta = _require_finite_float(self.dom_mean_delta, "dom_mean_delta")
        overall_delta = _require_finite_float(self.overall_mean_delta, "overall_mean_delta")
        p_value = _require_finite_float(
            self.paired_p_value, "paired_p_value", min_value=0.0, max_value=1.0
        )
        trial_count = _require_strict_int(
            self.evaluated_trial_count, "evaluated_trial_count", min_value=0
        )

        accepted = tuple(str(x) for x in self.accepted_lesson_ids)
        rejected = tuple(str(x) for x in self.rejected_lesson_ids)
        reasons = tuple(str(x) for x in self.rejection_reasons)

        # Invariante fail-closed: qualquer sinal de confusão, auto-relato, reengenharia de
        # prompt ou motivo de rejeição impede mecanicamente aprovação no portão.
        has_hard_block = (
            self.confounded_detected
            or self.self_reported_detected
            or self.prompt_reengineering_detected
            or bool(reasons)
        )
        if has_hard_block and (self.passed or self.status is TransferGateStatus.APPROVED_SCOPED):
            raise TransferContractError(
                "FAIL_CLOSED: TransferGateVerdict não pode ser aprovado quando há lição/ensaio "
                "confounded, auto-reportado, reengenharia de prompt ou motivos de rejeição.",
                reason="fail_closed_verdict_inconsistency",
            )
        if self.passed and self.status is not TransferGateStatus.APPROVED_SCOPED:
            raise TransferContractError(
                "FAIL_CLOSED: passed=True exige status=APPROVED_SCOPED.",
                reason="invalid_passed_status_combination",
            )
        if not self.passed and self.status is TransferGateStatus.APPROVED_SCOPED:
            raise TransferContractError(
                "FAIL_CLOSED: status=APPROVED_SCOPED exige passed=True.",
                reason="invalid_passed_status_combination",
            )

        object.__setattr__(self, "inv_mean_delta", inv_delta)
        object.__setattr__(self, "dom_mean_delta", dom_delta)
        object.__setattr__(self, "overall_mean_delta", overall_delta)
        object.__setattr__(self, "paired_p_value", p_value)
        object.__setattr__(self, "evaluated_trial_count", trial_count)
        object.__setattr__(self, "accepted_lesson_ids", accepted)
        object.__setattr__(self, "rejected_lesson_ids", rejected)
        object.__setattr__(self, "rejection_reasons", reasons)

        digest = _canonical_json_sha256(
            {
                "contract_version": self.contract_version,
                "status": self.status.value,
                "passed": self.passed,
                "accepted_lesson_ids": list(accepted),
                "rejected_lesson_ids": list(rejected),
                "rejection_reasons": list(reasons),
                "inv_mean_delta": round(inv_delta, 12),
                "dom_mean_delta": round(dom_delta, 12),
                "overall_mean_delta": round(overall_delta, 12),
                "paired_p_value": round(p_value, 12),
                "evaluated_trial_count": trial_count,
                "prompt_reengineering_detected": self.prompt_reengineering_detected,
                "confounded_detected": self.confounded_detected,
                "self_reported_detected": self.self_reported_detected,
            }
        )
        object.__setattr__(self, "verdict_digest", digest)

        # Invariante epistêmico: global_agi_validated permanece False sem verificação externa.
        if self.global_agi_validated is True:
            attestation_ok = (
                self.passed is True
                and isinstance(self.external_attestation, ExternalTransferAttestation)
                and self.external_attestation.is_valid_for(digest)
            )
            if not attestation_ok:
                raise TransferContractError(
                    "FAIL_CLOSED: global_agi_validated=True exige verificação externa "
                    "independente válida sobre um veredito aprovado.",
                    reason="global_agi_validated_requires_external_verification",
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "status": self.status.value,
            "passed": self.passed,
            "accepted_lesson_ids": list(self.accepted_lesson_ids),
            "rejected_lesson_ids": list(self.rejected_lesson_ids),
            "rejection_reasons": list(self.rejection_reasons),
            "inv_mean_delta": self.inv_mean_delta,
            "dom_mean_delta": self.dom_mean_delta,
            "overall_mean_delta": self.overall_mean_delta,
            "paired_p_value": self.paired_p_value,
            "evaluated_trial_count": self.evaluated_trial_count,
            "prompt_reengineering_detected": self.prompt_reengineering_detected,
            "confounded_detected": self.confounded_detected,
            "self_reported_detected": self.self_reported_detected,
            "global_agi_validated": self.global_agi_validated,
            "external_attestation": (
                self.external_attestation.to_dict()
                if self.external_attestation is not None
                else None
            ),
            "verdict_digest": self.verdict_digest,
        }


@runtime_checkable
class CrossDomainTransferContract(Protocol):
    """Interface canônica para avaliadores de transferência cross-domain (`INV` | `DOM`)."""

    @property
    def spec(self) -> TransferContractSpec:
        """Especificação imutável de limiares do contrato."""
        ...

    def evaluate_transfer(
        self,
        *,
        lessons: Sequence[TransferLesson],
        trials: Sequence[PairedContrastTrial],
        base_prompt_digest: str,
    ) -> TransferGateVerdict:
        """Avalia transferência `INV`/`DOM` por contraste pareado em modo fail-closed."""
        ...


__all__ = [
    "ALLOWED_EVIDENCE_PROVENANCE",
    "DEFAULT_MAX_PAIRED_P_VALUE",
    "DEFAULT_MIN_DOM_PAIRED_GAIN",
    "DEFAULT_MIN_INV_PAIRED_GAIN",
    "DEFAULT_MIN_PAIRED_SEEDS",
    "FORBIDDEN_PROMPT_OVERRIDE_KEYS",
    "FORBIDDEN_SELF_REPORTED_SOURCES",
    "TRANSFER_CONTRACT_VERSION",
    "CrossDomainTransferContract",
    "ExternalTransferAttestation",
    "PairedContrastTrial",
    "TransferContractError",
    "TransferContractSpec",
    "TransferGateStatus",
    "TransferGateVerdict",
    "TransferLesson",
    "TransferLessonAttribution",
    "TransferLessonType",
    "canonical_prompt_digest",
]
