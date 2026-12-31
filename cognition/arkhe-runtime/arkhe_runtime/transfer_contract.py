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
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, canonical_json_bytes
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    decode_strict_hex_bytes,
    is_strict_hex,
    is_strict_sha256_hex,
)

TRANSFER_CONTRACT_VERSION = "arkhe.patchwork.d1.cross-domain-transfer.v1"
TRANSFER_ATTESTATION_SIGNATURE_DOMAIN = b"ARKHE:D1:TRANSFER_ATTESTATION:v1\x00"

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
    if not isinstance(value, str) or not is_strict_sha256_hex(value):
        raise TransferContractError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    return value


def canonical_prompt_digest(prompt_text: str) -> str:
    """Calcula o digest SHA-256 canônico de um prompt-base imutável."""
    clean = _require_non_empty_str(prompt_text, "prompt_text")
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def _canonical_json_sha256(payload: Mapping[str, Any]) -> str:
    return sha256_jcs_canonical(payload)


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
    """Atestação externa independente assinada em Ed25519 para validação global futura."""

    attestation_id: str
    auditor_org: str
    signature_hex: str
    verdict_digest: str
    auditor_pubkey_hex: str = ""
    verified_by_external_quorum: bool = False

    def signing_payload(self) -> dict[str, str]:
        """Retorna o payload canônico coberto pela assinatura Ed25519."""
        return {
            "attestation_id": self.attestation_id,
            "auditor_org": self.auditor_org,
            "verdict_digest": self.verdict_digest,
        }

    def signing_bytes(self) -> bytes:
        """Retorna os bytes canônicos com separador de domínio para assinatura Ed25519."""
        return TRANSFER_ATTESTATION_SIGNATURE_DOMAIN + canonical_json_bytes(self.signing_payload())

    def verify_with_registry(
        self,
        verdict_digest: str,
        key_registry: EvaluatorKeyRegistry,
    ) -> bool:
        """Verifica assinatura Ed25519 da atestação contra um `EvaluatorKeyRegistry` confiável."""
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            return False
        if not key_registry.trusted_pubkeys:
            return False
        if not isinstance(self.attestation_id, str) or not self.attestation_id.strip():
            return False
        if not isinstance(self.auditor_org, str) or not self.auditor_org.strip():
            return False
        if not isinstance(verdict_digest, str) or not is_strict_sha256_hex(verdict_digest):
            return False
        if not isinstance(self.verdict_digest, str) or self.verdict_digest != verdict_digest:
            return False
        if not isinstance(self.auditor_pubkey_hex, str) or not is_strict_hex(
            self.auditor_pubkey_hex, expected_len=64
        ):
            return False
        if key_registry.is_revoked(self.auditor_pubkey_hex) or not key_registry.is_trusted(
            self.auditor_pubkey_hex
        ):
            return False
        if not isinstance(self.signature_hex, str) or not is_strict_hex(
            self.signature_hex, expected_len=128
        ):
            return False
        try:
            pub_bytes = decode_strict_hex_bytes(
                self.auditor_pubkey_hex,
                expected_bytes=32,
                field_name="auditor_pubkey_hex",
            )
            sig_bytes = decode_strict_hex_bytes(
                self.signature_hex,
                expected_bytes=64,
                field_name="signature_hex",
            )
            pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(sig_bytes, self.signing_bytes())
        except (F01JcsCanonicalizationError, InvalidSignature, ValueError):
            return False
        return True

    def is_valid_for(
        self,
        verdict_digest: str,
        key_registry: EvaluatorKeyRegistry | None = None,
    ) -> bool:
        """Fail-closed: exige `EvaluatorKeyRegistry` confiável para verificação Ed25519."""
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            return False
        return self.verify_with_registry(verdict_digest, key_registry)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestation_id": self.attestation_id,
            "auditor_org": self.auditor_org,
            "auditor_pubkey_hex": self.auditor_pubkey_hex,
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
    external_key_registry: InitVar[EvaluatorKeyRegistry | None] = None
    verdict_digest: str = field(default="", init=False)

    def __post_init__(
        self,
        external_key_registry: EvaluatorKeyRegistry | None = None,
    ) -> None:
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

        # Invariante epistêmico: global_agi_validated permanece False sem verificação
        # criptográfica Ed25519 contra chave confiável em EvaluatorKeyRegistry.
        if self.global_agi_validated is True:
            attestation_ok = (
                self.passed is True
                and isinstance(self.external_attestation, ExternalTransferAttestation)
                and isinstance(external_key_registry, EvaluatorKeyRegistry)
                and self.external_attestation.verify_with_registry(digest, external_key_registry)
            )
            if not attestation_ok:
                raise TransferContractError(
                    "FAIL_CLOSED: global_agi_validated=True exige verificação externa "
                    "independente válida em Ed25519 contra EvaluatorKeyRegistry confiável "
                    "sobre um veredito aprovado.",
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


def exact_paired_sign_test_p_value(wins: int, losses: int) -> float:
    """Teste exato unilateral de sinais (binomial, p=0.5) para contraste pareado."""
    clean_wins = _require_strict_int(wins, "wins", min_value=0)
    clean_losses = _require_strict_int(losses, "losses", min_value=0)
    n = clean_wins + clean_losses
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(clean_wins, n + 1))
    return min(1.0, tail / (2**n))


def _contains_forbidden_prompt_override(metadata: Mapping[str, Any]) -> bool:
    stack: list[Any] = [metadata]
    while stack:
        current = stack.pop()
        if isinstance(current, Mapping):
            for key, value in current.items():
                if isinstance(key, str) and key.strip().lower() in FORBIDDEN_PROMPT_OVERRIDE_KEYS:
                    return True
                if isinstance(value, (Mapping, list, tuple)):
                    stack.append(value)
        elif isinstance(current, (list, tuple)):
            for item in current:
                if isinstance(item, (Mapping, list, tuple)):
                    stack.append(item)
    return False


class PairedContrastTransferEvaluator:
    """Avaliador executável fail-closed de transferência cross-domain por contraste pareado.

    Implementa `CrossDomainTransferContract` verificando:
    - separação entre lições `INV` (procedurais) e `DOM` (domínio);
    - preservação integral do prompt-base sem edição manual por tarefa-alvo;
    - rejeição fail-closed de lições ou ensaios `confounded` ou auto-reportados;
    - ganho pareado líquido positivo e significância estatística controlada;
    - manutenção mecânica de `global_agi_validated = False`.
    """

    def __init__(self, spec: TransferContractSpec | None = None) -> None:
        resolved_spec = spec if spec is not None else TransferContractSpec()
        if not isinstance(resolved_spec, TransferContractSpec):
            raise TransferContractError(
                "spec deve ser uma instância válida de TransferContractSpec.",
                reason="invalid_transfer_contract_spec",
            )
        self._spec = resolved_spec

    @property
    def spec(self) -> TransferContractSpec:
        return self._spec

    def evaluate_transfer(
        self,
        *,
        lessons: Sequence[TransferLesson],
        trials: Sequence[PairedContrastTrial],
        base_prompt_digest: str,
    ) -> TransferGateVerdict:
        """Executa o portão fail-closed de transferência `INV`/`DOM` por contraste pareado."""
        clean_base_digest = _require_sha256_hex(base_prompt_digest, "base_prompt_digest")

        reasons: list[str] = []
        accepted_lessons: list[str] = []
        rejected_lessons: list[str] = []
        seen_lesson_ids: set[str] = set()
        lesson_types_accepted: set[TransferLessonType] = set()

        confounded_detected = False
        self_reported_detected = False
        prompt_reengineering_detected = False

        if not lessons:
            reasons.append("empty_lessons")
        if not trials:
            reasons.append("empty_trials")

        for lesson in lessons:
            if not isinstance(lesson, TransferLesson):
                raise TransferContractError(
                    f"Elemento inválido em lessons: {lesson!r}.",
                    reason="invalid_lesson_entry",
                )
            if lesson.lesson_id in seen_lesson_ids:
                reasons.append("duplicate_lesson_id")
                rejected_lessons.append(lesson.lesson_id)
                continue
            seen_lesson_ids.add(lesson.lesson_id)

            lesson_rejected = False
            if lesson.is_confounded:
                confounded_detected = True
                lesson_rejected = True
                reasons.append("confounded_lesson_rejected")
            if lesson.is_self_reported:
                self_reported_detected = True
                lesson_rejected = True
                reasons.append("self_reported_lesson_rejected")
            if lesson.attribution in (
                TransferLessonAttribution.HURT,
                TransferLessonAttribution.NO_OBSERVED_EFFECT,
            ):
                lesson_rejected = True
                reasons.append("non_beneficial_lesson_attribution")

            if lesson_rejected:
                rejected_lessons.append(lesson.lesson_id)
            else:
                accepted_lessons.append(lesson.lesson_id)
                lesson_types_accepted.add(lesson.lesson_type)

        inv_deltas: list[float] = []
        dom_deltas: list[float] = []
        all_deltas: list[float] = []
        inv_seeds: set[int] = set()
        dom_seeds: set[int] = set()
        seen_trial_keys: set[tuple[str, str, str, int]] = set()
        wins = 0
        losses = 0

        for trial in trials:
            if not isinstance(trial, PairedContrastTrial):
                raise TransferContractError(
                    f"Elemento inválido em trials: {trial!r}.",
                    reason="invalid_trial_entry",
                )
            trial_key = (
                trial.lesson_type.value,
                trial.target_domain,
                trial.target_task_id,
                trial.seed,
            )
            if trial_key in seen_trial_keys:
                reasons.append("duplicate_paired_trial_seed")
            seen_trial_keys.add(trial_key)

            if trial.confounded:
                confounded_detected = True
                reasons.append("confounded_trial_rejected")
            if trial.is_self_reported:
                self_reported_detected = True
                reasons.append("self_reported_trial_rejected")
            if (
                trial.baseline_prompt_digest != clean_base_digest
                or trial.target_prompt_digest != clean_base_digest
                or not trial.prompt_preserved
                or _contains_forbidden_prompt_override(trial.prompt_metadata)
            ):
                prompt_reengineering_detected = True
                reasons.append("manual_prompt_reengineering_detected")

            if (
                self._spec.require_cross_domain_targets
                and trial.lesson_type is TransferLessonType.INV
                and trial.source_domain == trial.target_domain
            ):
                reasons.append("inv_requires_cross_domain_target")

            delta = trial.paired_delta
            all_deltas.append(delta)
            if delta > 0.0:
                wins += 1
            elif delta < 0.0:
                losses += 1

            if trial.lesson_type is TransferLessonType.INV:
                inv_deltas.append(delta)
                inv_seeds.add(trial.seed)
            else:
                dom_deltas.append(delta)
                dom_seeds.add(trial.seed)

        inv_mean_delta = sum(inv_deltas) / len(inv_deltas) if inv_deltas else 0.0
        dom_mean_delta = sum(dom_deltas) / len(dom_deltas) if dom_deltas else 0.0
        overall_mean_delta = sum(all_deltas) / len(all_deltas) if all_deltas else 0.0
        paired_p_value = exact_paired_sign_test_p_value(wins, losses)

        if self._spec.require_both_inv_and_dom:
            if TransferLessonType.INV not in lesson_types_accepted or not inv_deltas:
                reasons.append("missing_inv_transfer_coverage")
            if TransferLessonType.DOM not in lesson_types_accepted or not dom_deltas:
                reasons.append("missing_dom_transfer_coverage")

        if inv_deltas and len(inv_seeds) < self._spec.min_paired_seeds:
            reasons.append("insufficient_inv_paired_seeds")
        if dom_deltas and len(dom_seeds) < self._spec.min_paired_seeds:
            reasons.append("insufficient_dom_paired_seeds")

        if inv_deltas and inv_mean_delta < self._spec.min_inv_paired_gain:
            reasons.append("insufficient_inv_paired_gain")
        if dom_deltas and dom_mean_delta < self._spec.min_dom_paired_gain:
            reasons.append("insufficient_dom_paired_gain")
        if all_deltas and paired_p_value > self._spec.max_paired_p_value:
            reasons.append("insufficient_paired_statistical_significance")

        deduped_reasons = tuple(dict.fromkeys(reasons))
        passed = not deduped_reasons
        status = (
            TransferGateStatus.APPROVED_SCOPED
            if passed
            else TransferGateStatus.REJECTED_FAIL_CLOSED
        )

        return TransferGateVerdict(
            contract_version=self._spec.contract_version,
            status=status,
            passed=passed,
            accepted_lesson_ids=tuple(accepted_lessons),
            rejected_lesson_ids=tuple(rejected_lessons),
            rejection_reasons=deduped_reasons,
            inv_mean_delta=inv_mean_delta,
            dom_mean_delta=dom_mean_delta,
            overall_mean_delta=overall_mean_delta,
            paired_p_value=paired_p_value,
            evaluated_trial_count=len(trials),
            prompt_reengineering_detected=prompt_reengineering_detected,
            confounded_detected=confounded_detected,
            self_reported_detected=self_reported_detected,
            global_agi_validated=False,
            external_attestation=None,
        )


@dataclass(frozen=True)
class CrossDomainTaskCase:
    """Caso executável de tarefa-alvo usado na suíte de contraste pareado `[Patchwork D1]`."""

    task_id: str
    source_domain: str
    target_domain: str
    lesson_type: TransferLessonType
    seed: int
    prompt_metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        task_id = _require_non_empty_str(self.task_id, "task_id")
        source_domain = _require_non_empty_str(self.source_domain, "source_domain")
        target_domain = _require_non_empty_str(self.target_domain, "target_domain")
        seed = _require_strict_int(self.seed, "seed", min_value=0)
        if not isinstance(self.lesson_type, TransferLessonType):
            raise TransferContractError(
                f"lesson_type inválido em CrossDomainTaskCase '{task_id}': {self.lesson_type!r}.",
                reason="invalid_task_case_lesson_type",
            )
        if not isinstance(self.prompt_metadata, Mapping):
            raise TransferContractError(
                f"prompt_metadata inválido em CrossDomainTaskCase '{task_id}'.",
                reason="invalid_task_case_prompt_metadata",
            )
        object.__setattr__(self, "task_id", task_id)
        object.__setattr__(self, "source_domain", source_domain)
        object.__setattr__(self, "target_domain", target_domain)
        object.__setattr__(self, "seed", seed)
        object.__setattr__(self, "prompt_metadata", MappingProxyType(dict(self.prompt_metadata)))


def run_paired_contrast_suite(
    *,
    base_prompt: str,
    lessons: Sequence[TransferLesson],
    tasks: Sequence[CrossDomainTaskCase],
    policy_fn: Callable[[CrossDomainTaskCase, tuple[TransferLesson, ...], str], tuple[float, str]],
    evaluator: CrossDomainTransferContract | None = None,
    evidence_source: str = "paired_contrast_eval",
) -> tuple[tuple[PairedContrastTrial, ...], TransferGateVerdict]:
    """Executa a suíte de contraste pareado (controle vs. transferência) e aplica o portão.

    `policy_fn(task, active_lessons, base_prompt)` retorna `(score, prompt_usado)`.
    Se a política alterar o `prompt_usado` para qualquer tarefa-alvo, o digest diverge do
    `base_prompt` e o portão rejeita em modo fail-closed.
    """
    base_digest = canonical_prompt_digest(base_prompt)
    active_evaluator: CrossDomainTransferContract = (
        evaluator if evaluator is not None else PairedContrastTransferEvaluator()
    )

    trials: list[PairedContrastTrial] = []
    for idx, task in enumerate(tasks):
        baseline_score, baseline_prompt_used = policy_fn(task, (), base_prompt)
        matching_lessons = tuple(
            lesson for lesson in lessons if lesson.lesson_type is task.lesson_type
        )
        transferred_score, target_prompt_used = policy_fn(task, matching_lessons, base_prompt)

        trials.append(
            PairedContrastTrial(
                trial_id=f"trial-{idx:03d}-{task.lesson_type.value.lower()}-s{task.seed}",
                seed=task.seed,
                source_domain=task.source_domain,
                target_domain=task.target_domain,
                target_task_id=task.task_id,
                lesson_type=task.lesson_type,
                baseline_score=baseline_score,
                transferred_score=transferred_score,
                baseline_prompt_digest=canonical_prompt_digest(baseline_prompt_used),
                target_prompt_digest=canonical_prompt_digest(target_prompt_used),
                prompt_metadata=task.prompt_metadata,
                confounded=any(lesson.is_confounded for lesson in matching_lessons),
                self_reported=any(lesson.is_self_reported for lesson in matching_lessons),
                evidence_source=evidence_source,
            )
        )

    trials_tuple = tuple(trials)
    verdict = active_evaluator.evaluate_transfer(
        lessons=lessons,
        trials=trials_tuple,
        base_prompt_digest=base_digest,
    )
    return trials_tuple, verdict


__all__ = [
    "ALLOWED_EVIDENCE_PROVENANCE",
    "DEFAULT_MAX_PAIRED_P_VALUE",
    "DEFAULT_MIN_DOM_PAIRED_GAIN",
    "DEFAULT_MIN_INV_PAIRED_GAIN",
    "DEFAULT_MIN_PAIRED_SEEDS",
    "FORBIDDEN_PROMPT_OVERRIDE_KEYS",
    "FORBIDDEN_SELF_REPORTED_SOURCES",
    "TRANSFER_ATTESTATION_SIGNATURE_DOMAIN",
    "TRANSFER_CONTRACT_VERSION",
    "CrossDomainTaskCase",
    "CrossDomainTransferContract",
    "ExternalTransferAttestation",
    "PairedContrastTransferEvaluator",
    "PairedContrastTrial",
    "TransferContractError",
    "TransferContractSpec",
    "TransferGateStatus",
    "TransferGateVerdict",
    "TransferLesson",
    "TransferLessonAttribution",
    "TransferLessonType",
    "canonical_prompt_digest",
    "exact_paired_sign_test_p_value",
    "run_paired_contrast_suite",
]
