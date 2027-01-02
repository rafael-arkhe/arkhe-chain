"""Contrato assinado `ModelArtifactManifest` e interface de ciclo de vida do `ModelRegistry`.

Define o contrato fail-closed (`INV-ARKHE-09`) da Frente 2 da Onda 3 para artefatos de
pré-treino na escada `10M → 100M → 1B` (GQA + QK-Norm + RoPE + QAT 1.58-bit/BitLLM) e a
interface do adaptador de ciclo de vida `pin / promote / resolve` do `ModelRegistry`.

Regras invariantes:
- Todos os digests (`weights_sha256`, `dataset_manifest_blake3`, `mup_coordinate_digest`,
  `shard_report_digest`, `arch_contract_digest`, `tokenizer_digest`, `qat_profile.export_digest`)
  devem ser hexadecimais minúsculos de 64 caracteres e estritamente não nulos.
- Aliases mutáveis (`latest`, `current`, `stable`, `prod`, `production`, `default`,
  `canary`, `staging`, `head`, `main`) são rejeitados em `model_id` e `model_version`,
  em paridade com `contracts/agievm/src/ModelRegistry.sol`.
- Assinatura Ed25519 com domínio separado (`ARKHE:MODEL:ARTIFACT:MANIFEST:v1\\x00`) validada
  contra `EvaluatorKeyRegistry` (ou conjunto explícito de chaves públicas confiáveis).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import time
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:
    InvalidSignature = None  # type: ignore[assignment,misc]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

from arkhe_runtime.anti_pickle_guard import (
    UnsafePickleArtifactError,
    assert_not_pickle_artifact,
    assert_not_pickle_file,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_EXPRESSIVITY_CLASS_MISMATCH as REASON_EXPRESSIVITY_CLASS_MISMATCH,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_INVALID_EXPRESSIVITY_CLASS as REASON_INVALID_EXPRESSIVITY_CLASS,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_MISSING_EXPRESSIVITY_CLASS as REASON_MISSING_EXPRESSIVITY_CLASS,
)
from arkhe_runtime.arch_expressivity_contract import (
    ArchExpressivityContractError,
    ArchExpressivityDeclaration,
    validate_arch_expressivity_declaration,
)
from arkhe_runtime.arch_expressivity_contract import (
    ExpressivityClass as ExpressivityClass,
)
from arkhe_runtime.artifact_security_validation import (
    PickleDeserializationBlockedError,
)
from arkhe_runtime.artifact_security_validation import (
    assert_not_pickle_artifact as _assert_not_pickle_security,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    _require_cryptography,
    pubkey_hex_from_private_hex,
)
from arkhe_runtime.experiment_contract import (
    PRETRAINING_1B_PLUS_VOCAB_RANGE,
    PRETRAINING_SUB_1B_VOCAB_RANGE,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.portable_artifact_validator import (
    PortableArtifactFormat,
    PortableArtifactValidationError,
    PortableArtifactValidator,
    UnifiedPortableArtifactValidator,
    ValidationVerdict,
    validate_portable_artifact,
    validate_portable_artifact_bundle,
)

if TYPE_CHECKING:
    from arkhe_runtime.experiment_contract import ExperimentManifest
    from arkhe_runtime.independent_assurance import PretrainingPromotionBundle
    from arkhe_runtime.softspace2_governance import CryptoSignatureLabel

MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION = "arkhe.w3.model-artifact-manifest.v1"
MODEL_ARTIFACT_SIGNATURE_DOMAIN = b"ARKHE:MODEL:ARTIFACT:MANIFEST:v1\x00"
MODEL_ARTIFACT_SIGNATURE_ALGORITHM = "Ed25519"
MODEL_ARTIFACT_SIGNATURE_LABEL = "CLASSICAL_ED25519"
MODEL_ARTIFACT_INVARIANT = "INV-ARKHE-09"
REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY = "open_weight_requires_advisory_only"


class AgencyThreshold(str, Enum):
    """Limiar de agência que distingue saídas consultivas de efeitos executáveis.

    Inclui os valores canônicos `ADVISORY` / `EXECUTABLE` e as travas
    `ADVISORY_ONLY` / `GATED_EXECUTION` do `ModelRegistry` e `ActionGate`.
    """

    ADVISORY = "advisory"
    EXECUTABLE = "executable"
    ADVISORY_ONLY = "ADVISORY_ONLY"
    GATED_EXECUTION = "GATED_EXECUTION"


def is_executable_threshold(threshold: AgencyThreshold) -> bool:
    """Indica se o `AgencyThreshold` representa efeito executável (não consultivo)."""
    if not isinstance(threshold, AgencyThreshold):
        threshold = AgencyThreshold(str(threshold).strip())
    return threshold not in (AgencyThreshold.ADVISORY, AgencyThreshold.ADVISORY_ONLY)


ALLOWED_AGENCY_THRESHOLDS: frozenset[str] = frozenset(
    {
        AgencyThreshold.ADVISORY_ONLY.value,
        AgencyThreshold.GATED_EXECUTION.value,
    }
)

AIBOM_SCHEMA_VERSION = "arkhe.aibom.v1"
AIBOM_BOM_FORMAT = "CycloneDX"
AIBOM_SPEC_VERSION = "1.5"
AIBOM_OFFLINE_VERIFIER_PATH = "H5 -> V2"
ALLOWED_AI_ARTIFACT_KINDS: frozenset[str] = frozenset({"model", "tokenizer", "dataset", "engine"})
ALLOWED_AI_ARTIFACT_PIN_KEYS: frozenset[str] = frozenset(
    {
        "artifact_kind",
        "artifact_uri",
        "hf_commit_sha",
        "model_id",
        "policy_epoch",
        "safety_plane_epoch",
        "signature_ref",
        "weights_sha256",
    }
)
ALLOWED_AIBOM_DOCUMENT_KEYS: frozenset[str] = frozenset(
    {
        "aibom_digest",
        "artifacts",
        "bom_format",
        "canonical_escalation_path",
        "components",
        "gov2_targets",
        "offline_verifier_path",
        "ring0_fs_escalation_chain",
        "ring0_fs_state",
        "ring0_mtace_targets",
        "ring6_stages",
        "schema_version",
        "signature_ref",
        "spec_version",
        "v0_formal_anchor_digest",
    }
)
FORBIDDEN_PLACEHOLDER_TOKENS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "n/a",
        "placeholder",
        "dummy",
        "mock",
        "changeme",
    }
)
REASON_UNKNOWN_ARTIFACT_PIN_KEYS = "unknown_artifact_pin_keys"
REASON_UNKNOWN_AIBOM_KEYS = "unknown_aibom_keys"
REASON_FORBIDDEN_PLACEHOLDER_VALUE = "forbidden_placeholder_value"
REASON_INVALID_OPEN_WEIGHT_BUNDLE = "invalid_open_weight_bundle"
REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH = "open_weight_integrity_mismatch"
REASON_OPEN_WEIGHT_INTERFACE_FORBIDDEN = "open_weight_interface_forbidden"
REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED = "open_weight_tee_anchoring_required"


class AllowedInterface(str, Enum):
    """Interface máxima permitida para um bundle de modelo *open-weight*."""

    ADVISORY_ONLY = "advisory_only"
    READ_ONLY_QUERY = "read_only_query"
    EXECUTABLE_WITH_TEE = "executable_with_tee"

    def permits(self, threshold: AgencyThreshold) -> bool:
        """Indica se esta interface autoriza o limiar de agência solicitado."""
        if not is_executable_threshold(threshold):
            return True
        return self == AllowedInterface.EXECUTABLE_WITH_TEE


@dataclass(frozen=True)
class OpenWeightBundleSpec:
    """Especificação de contenção de interface e integridade para bundles *open-weight*."""

    provenance: str
    integrity_hash: str
    allowed_interface: AllowedInterface | str

    def resolved_allowed_interface(self) -> AllowedInterface:
        """Resolve e valida `allowed_interface` contra o enum `AllowedInterface`."""
        if isinstance(self.allowed_interface, AllowedInterface):
            return self.allowed_interface
        if isinstance(self.allowed_interface, str):
            raw = self.allowed_interface.strip()
            try:
                return AllowedInterface(raw)
            except ValueError as exc:
                raise ModelArtifactManifestError(
                    f"allowed_interface inválido para bundle open-weight: {self.allowed_interface!r}.",
                    reason=REASON_OPEN_WEIGHT_INTERFACE_FORBIDDEN,
                ) from exc
        raise ModelArtifactManifestError(
            f"allowed_interface deve ser AllowedInterface válido; recebido {type(self.allowed_interface).__name__}.",
            reason=REASON_OPEN_WEIGHT_INTERFACE_FORBIDDEN,
        )

    def validate(self) -> None:
        """Valida `provenance`, `integrity_hash` e `allowed_interface` em modo fail-closed."""
        if not isinstance(self.provenance, str) or not self.provenance.strip():
            raise ModelArtifactManifestError(
                "provenance obrigatório no OpenWeightBundleSpec.",
                reason=REASON_INVALID_OPEN_WEIGHT_BUNDLE,
            )
        clean_prov = self.provenance.strip()
        if clean_prov.lower() in FORBIDDEN_PLACEHOLDER_TOKENS:
            raise ModelArtifactManifestError(
                f"provenance contém placeholder proibido: {clean_prov!r}.",
                reason=REASON_FORBIDDEN_PLACEHOLDER_VALUE,
            )
        _require_non_zero_hex(self.integrity_hash, "integrity_hash", length=64)
        self.resolved_allowed_interface()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o contrato de forma determinística para assinatura e auditoria."""
        self.validate()
        return {
            "allowed_interface": self.resolved_allowed_interface().value,
            "integrity_hash": self.integrity_hash.strip().lower(),
            "provenance": self.provenance.strip(),
        }

    def verify_weights_bytes(self, weights_bytes: bytes) -> str:
        """Verifica se SHA-256(`weights_bytes`) corresponde ao `integrity_hash` declarado."""
        self.validate()
        expected = self.integrity_hash.strip().lower()
        actual = compute_weights_sha256(weights_bytes)
        if actual != expected:
            raise ModelArtifactManifestError(
                f"Divergência de integrity_hash do bundle open-weight: esperado {expected}, calculado {actual}.",
                reason=REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH,
            )
        return actual


@dataclass(frozen=True)
class AttestedEvidentiaryAnchoring:
    """Ancoragem evidencial atestada em TEE exigida para efeitos executáveis *open-weight*."""

    tee_quote: str
    weights_integrity_hash: str
    evidence_digest: str
    workload_id: str = "tee-enclave-default"

    def validate_for_bundle(self, spec: OpenWeightBundleSpec) -> None:
        """Valida cotação TEE e vinculação criptográfica com `OpenWeightBundleSpec`."""
        from arkhe_runtime.inference_envelope import is_valid_hardware_quote

        if not isinstance(spec, OpenWeightBundleSpec):
            raise ModelArtifactManifestError(
                "spec deve ser instância válida de OpenWeightBundleSpec.",
                reason=REASON_INVALID_OPEN_WEIGHT_BUNDLE,
            )
        spec.validate()
        if not is_valid_hardware_quote(self.tee_quote, require_tee=True):
            raise ModelArtifactManifestError(
                "Efeito executável open-weight exige cotação TEE atestada (SGX/TDX/WAVS); "
                "UNATTESTED_LOCAL ou cotação inválida são bloqueados.",
                reason=REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED,
            )
        if (
            not isinstance(self.workload_id, str)
            or not self.workload_id.strip()
            or self.workload_id.strip().lower() in FORBIDDEN_PLACEHOLDER_TOKENS
        ):
            raise ModelArtifactManifestError(
                "workload_id válido é obrigatório na ancoragem evidencial TEE.",
                reason=REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED,
            )
        try:
            _require_non_zero_hex(self.evidence_digest, "evidence_digest", length=64)
        except ModelArtifactManifestError as exc:
            raise ModelArtifactManifestError(
                str(exc),
                reason=REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED,
            ) from exc
        try:
            normalized_weights = _require_non_zero_hex(
                self.weights_integrity_hash, "weights_integrity_hash", length=64
            )
        except ModelArtifactManifestError as exc:
            raise ModelArtifactManifestError(
                str(exc),
                reason=REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH,
            ) from exc
        expected_hash = spec.integrity_hash.strip().lower()
        if normalized_weights != expected_hash:
            raise ModelArtifactManifestError(
                f"weights_integrity_hash da ancoragem TEE ({normalized_weights}) diverge do "
                f"integrity_hash do bundle ({expected_hash}).",
                reason=REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH,
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a ancoragem evidencial TEE em dicionário canônico."""
        return {
            "evidence_digest": str(self.evidence_digest).strip().lower(),
            "tee_quote": str(self.tee_quote).strip(),
            "weights_integrity_hash": str(self.weights_integrity_hash).strip().lower(),
            "workload_id": str(self.workload_id).strip(),
        }


EXPRESSIVITY_OUT_OF_CLASS = "OUT_OF_CLASS"
REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS = "tc0_permutation_composition_out_of_class"
REASON_MISSING_NEGATIVE_BENCHMARK_REPORT = "missing_negative_benchmark_report"
REASON_INVALID_NEGATIVE_BENCHMARK_REPORT = "invalid_negative_benchmark_report"
REASON_HYBRID_EXPLICIT_STATE_REQUIRED = "hybrid_explicit_state_required"
REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED = "permutation_composition_benchmark_failed"
MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER = 5
MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH = 2
ARCH_G2_MIN_IN_CLASS_ACCURACY = 0.5
ALLOWED_NEGATIVE_BENCHMARK_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "benchmark_id",
        "chance_baseline",
        "claims_permutation_composition",
        "classification",
        "expressivity_class",
        "has_explicit_external_state",
        "measured_accuracy",
        "permutation_group_order",
        "report_digest",
        "sequence_length",
        "task_family",
        "unresolved_failure_modes",
    }
)
RING0_MTACE_TARGETS: tuple[str, str] = ("H4", "FS")
RING0_FS_STATES: frozenset[str] = frozenset({"in-flight", "consumed"})
RING0_FS_ESCALATION_CHAIN: tuple[str, ...] = ("FS", "R6", "H5", "L5", "V1")
GOV2_TARGETS: tuple[str, str] = ("TW4", "TW5")
RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9)"
RING6_REQUIRED_STAGES: tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9")

ALLOWED_QAT_SCHEMES: frozenset[str] = frozenset({"1.58-bit", "BitLLM", "1.58-bit/BitLLM"})
REQUIRED_QAT_TERNARY_LEVELS: tuple[int, int, int] = (-1, 0, 1)
REQUIRED_ATTENTION_TYPE = "GQA"

FORBIDDEN_MUTABLE_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)


class PretrainingScaleTier(str, Enum):
    """Faixas canônicas de escala do pipeline reproduzível `10M → 100M → 1B`."""

    TIER_10M = "10M"
    TIER_100M = "100M"
    TIER_1B = "1B"


ALLOWED_PRETRAINING_SCALE_TIERS: frozenset[str] = frozenset(
    tier.value for tier in PretrainingScaleTier
)


ALLOWED_EXPRESSIVITY_CLASSES: frozenset[str] = frozenset(
    {
        ExpressivityClass.TC0.value,
        ExpressivityClass.TC0_SSM_LINEAR.value,
        ExpressivityClass.NC1.value,
        ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
    }
)


class PermutationCompositionVerdict(str, Enum):
    """Classificação do gate negativo de composição de permutação (ARCH-G2)."""

    IN_CLASS = "IN_CLASS"
    OUT_OF_CLASS = "OUT_OF_CLASS"


@dataclass(frozen=True)
class NegativeBenchmarkReport:
    """Relatório estruturado de benchmark negativo obrigatório na promoção L2 (ARCH-G2).

    Registra explicitamente os modos de falha que a arquitetura não resolve e a
    avaliação de composição de permutação (ex.: grupo simétrico S_5).
    """

    benchmark_id: str
    expressivity_class: ExpressivityClass | str
    task_family: str
    permutation_group_order: int
    sequence_length: int
    measured_accuracy: float
    chance_baseline: float
    claims_permutation_composition: bool = False
    has_explicit_external_state: bool = False
    unresolved_failure_modes: tuple[str, ...] = ()
    classification: PermutationCompositionVerdict | str | None = None
    report_digest: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o relatório de benchmark negativo."""
        try:
            benchmark_id = _require_non_empty_exact_identifier(self.benchmark_id, "benchmark_id")
            task_family = _require_non_empty_exact_identifier(self.task_family, "task_family")
            permutation_group_order = _require_strict_pos_int(
                self.permutation_group_order, "permutation_group_order"
            )
            if permutation_group_order < MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER:
                raise ModelArtifactManifestError(
                    f"permutation_group_order={permutation_group_order} deve ser >= "
                    f"{MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER} "
                    "(S_5 é o menor grupo simétrico não-solúvel NC1-completo).",
                    reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                )
            sequence_length = _require_strict_pos_int(self.sequence_length, "sequence_length")
            if sequence_length < MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH:
                raise ModelArtifactManifestError(
                    f"sequence_length={sequence_length} deve ser >= "
                    f"{MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH} "
                    "(composição de permutações exige ao menos 2 elementos).",
                    reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                )
            claims_perm = _require_bool(
                self.claims_permutation_composition, "claims_permutation_composition"
            )
            has_ext_state = _require_bool(
                self.has_explicit_external_state, "has_explicit_external_state"
            )
        except ModelArtifactManifestError as exc:
            raise ModelArtifactManifestError(
                f"NegativeBenchmarkReport inválido: {exc}",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                invariant=exc.invariant,
            ) from exc

        parsed_class = parse_expressivity_class(self.expressivity_class, required=True)
        if parsed_class is None:
            raise ModelArtifactManifestError(
                "ARCH-G1: campo obrigatório 'expressivity_class' ausente após validação.",
                reason=REASON_MISSING_EXPRESSIVITY_CLASS,
            )

        measured_accuracy = _require_unit_interval_float(
            self.measured_accuracy, "measured_accuracy"
        )
        chance_baseline = _require_unit_interval_float(self.chance_baseline, "chance_baseline")
        if not (0.0 < chance_baseline < 1.0):
            raise ModelArtifactManifestError(
                f"NegativeBenchmarkReport inválido: chance_baseline={chance_baseline!r} "
                "deve estar no intervalo estrito (0.0, 1.0) para grupo simétrico finito S_n.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )

        if (
            not isinstance(self.unresolved_failure_modes, (tuple, list))
            or len(self.unresolved_failure_modes) == 0
        ):
            raise ModelArtifactManifestError(
                "NegativeBenchmarkReport exige ao menos um item em unresolved_failure_modes "
                "documentando explicitamente o que a arquitetura não resolve.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )
        cleaned_failures: list[str] = []
        for idx, item in enumerate(self.unresolved_failure_modes):
            if not isinstance(item, str) or not item.strip():
                raise ModelArtifactManifestError(
                    f"unresolved_failure_modes[{idx}] deve ser string não vazia.",
                    reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                )
            try:
                cleaned = _reject_placeholder_str(item, f"unresolved_failure_modes[{idx}]")
            except ModelArtifactManifestError as exc:
                raise ModelArtifactManifestError(
                    f"NegativeBenchmarkReport contém placeholder proibido: {exc}",
                    reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                    invariant=exc.invariant,
                ) from exc
            if cleaned not in cleaned_failures:
                cleaned_failures.append(cleaned)

        payload: dict[str, Any] = {
            "benchmark_id": benchmark_id,
            "chance_baseline": round(chance_baseline, 6),
            "claims_permutation_composition": claims_perm,
            "expressivity_class": parsed_class.value,
            "has_explicit_external_state": has_ext_state,
            "measured_accuracy": round(measured_accuracy, 6),
            "permutation_group_order": permutation_group_order,
            "sequence_length": sequence_length,
            "task_family": task_family,
            "unresolved_failure_modes": cleaned_failures,
        }
        if self.classification is not None:
            parsed_verdict = _parse_permutation_verdict(self.classification)
            payload["classification"] = parsed_verdict.value
        return payload

    def compute_report_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do `NegativeBenchmarkReport`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NegativeBenchmarkReport:
        """Desserializa e valida um `NegativeBenchmarkReport` (chaves fechadas)."""
        if not isinstance(data, Mapping):
            raise ModelArtifactManifestError(
                "Entrada de NegativeBenchmarkReport deve ser um objeto JSON.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )
        unknown_keys = sorted(
            str(key) for key in data.keys() if key not in ALLOWED_NEGATIVE_BENCHMARK_REPORT_KEYS
        )
        if unknown_keys:
            raise ModelArtifactManifestError(
                f"Chaves desconhecidas proibidas em NegativeBenchmarkReport: {unknown_keys!r}.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )
        raw_failures = data.get("unresolved_failure_modes", ())
        failures = tuple(raw_failures) if isinstance(raw_failures, (list, tuple)) else ()
        report = cls(
            benchmark_id=data.get("benchmark_id", ""),
            expressivity_class=data.get("expressivity_class", ""),
            task_family=data.get("task_family", ""),
            permutation_group_order=data.get("permutation_group_order", 0),
            sequence_length=data.get("sequence_length", 0),
            measured_accuracy=data.get("measured_accuracy", -1.0),
            chance_baseline=data.get("chance_baseline", -1.0),
            claims_permutation_composition=data.get("claims_permutation_composition", False),
            has_explicit_external_state=data.get("has_explicit_external_state", False),
            unresolved_failure_modes=failures,
            classification=data.get("classification"),
            report_digest=data.get("report_digest"),
        )
        report.to_canonical_dict()
        return report


@dataclass(frozen=True)
class PermutationCompositionGateResult:
    """Resultado auditável do gate de expressividade e composição de permutação (ARCH-G1..G2)."""

    expressivity_class: ExpressivityClass
    classification: PermutationCompositionVerdict
    allowed_for_promotion: bool
    reason: str
    negative_benchmark_report: NegativeBenchmarkReport


def _require_unit_interval_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelArtifactManifestError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
        )
    fval = float(value)
    if not math.isfinite(fval) or not (0.0 <= fval <= 1.0):
        raise ModelArtifactManifestError(
            f"Campo numérico '{field_name}' deve estar no intervalo finito [0.0, 1.0]: {value!r}.",
            reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
        )
    return fval


def parse_expressivity_class(
    value: Any,
    *,
    required: bool = True,
) -> ExpressivityClass | None:
    """Normaliza e valida `expressivity_class` em modo fail-closed (ARCH-G1)."""
    if value is None:
        if required:
            raise ModelArtifactManifestError(
                "ARCH-G1: campo obrigatório 'expressivity_class' ausente "
                f"(esperado em {sorted(ALLOWED_EXPRESSIVITY_CLASSES)}).",
                reason=REASON_MISSING_EXPRESSIVITY_CLASS,
            )
        return None
    if isinstance(value, ExpressivityClass):
        if value.value in ALLOWED_EXPRESSIVITY_CLASSES:
            return value
    elif isinstance(value, str):
        cleaned = value.strip().upper()
        if not cleaned:
            if required:
                raise ModelArtifactManifestError(
                    "ARCH-G1: campo obrigatório 'expressivity_class' vazio.",
                    reason=REASON_MISSING_EXPRESSIVITY_CLASS,
                )
            return None
        if cleaned in ALLOWED_EXPRESSIVITY_CLASSES:
            for member in ExpressivityClass:
                if member.value == cleaned:
                    return member
    raise ModelArtifactManifestError(
        f"ARCH-G1: expressivity_class inválido ({value!r}); "
        f"esperado em {sorted(ALLOWED_EXPRESSIVITY_CLASSES)}.",
        reason=REASON_INVALID_EXPRESSIVITY_CLASS,
    )


def _parse_permutation_verdict(value: Any) -> PermutationCompositionVerdict:
    if isinstance(value, PermutationCompositionVerdict):
        return value
    if isinstance(value, str):
        cleaned = value.strip().upper()
        for member in PermutationCompositionVerdict:
            if member.value == cleaned:
                return member
    raise ModelArtifactManifestError(
        f"Classificação de composição de permutação inválida: {value!r}.",
        reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
    )


def evaluate_permutation_composition_gate(
    expressivity_class: ExpressivityClass | str | None,
    negative_benchmark_report: NegativeBenchmarkReport | None,
) -> PermutationCompositionGateResult:
    """Executa o gate fail-closed ARCH-G1..G2 de expressividade e composição de permutação.

    Regras invariantes:
    - Exige `expressivity_class` explícita em `{TC0, NC1, HYBRID_EXPLICIT_STATE}`.
    - Exige `NegativeBenchmarkReport` estruturado com `unresolved_failure_modes` não vazio.
    - Arquiteturas com estado externo/ferramentas explícitos devem declarar `HYBRID_EXPLICIT_STATE`.
    - `TC0` recebe classificação `OUT_OF_CLASS` para composição de permutação; qualquer reivindicação
      `claims_permutation_composition=True` sob `TC0` (sem estado explícito) bloqueia a promoção.
    """
    parsed_class = parse_expressivity_class(expressivity_class, required=True)
    if parsed_class is None:
        raise ModelArtifactManifestError(
            "ARCH-G1: campo obrigatório 'expressivity_class' ausente após validação.",
            reason=REASON_MISSING_EXPRESSIVITY_CLASS,
        )

    if negative_benchmark_report is None:
        raise ModelArtifactManifestError(
            "ARCH-G2: promoção L2 exige NegativeBenchmarkReport obrigatório.",
            reason=REASON_MISSING_NEGATIVE_BENCHMARK_REPORT,
        )
    if not isinstance(negative_benchmark_report, NegativeBenchmarkReport):
        raise ModelArtifactManifestError(
            "ARCH-G2: negative_benchmark_report deve ser instância válida de NegativeBenchmarkReport.",
            reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
        )

    canonical_input = negative_benchmark_report.to_canonical_dict()
    if negative_benchmark_report.report_digest is not None:
        declared_digest = _require_non_zero_hex(
            negative_benchmark_report.report_digest, "report_digest", length=64
        )
        computed_input_digest = sha256_jcs_canonical(canonical_input)
        if not hmac.compare_digest(declared_digest, computed_input_digest):
            raise ModelArtifactManifestError(
                "ARCH-G2: report_digest declarado diverge do digest JCS calculado.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )

    report_class = parse_expressivity_class(
        negative_benchmark_report.expressivity_class, required=True
    )
    if report_class is not parsed_class:
        raise ModelArtifactManifestError(
            f"ARCH-G1: expressivity_class do NegativeBenchmarkReport ({report_class.value if report_class else None!r}) "
            f"diverge da classe do modelo ({parsed_class.value!r}).",
            reason=REASON_EXPRESSIVITY_CLASS_MISMATCH,
        )

    if (
        negative_benchmark_report.has_explicit_external_state
        and parsed_class is not ExpressivityClass.HYBRID_EXPLICIT_STATE
    ):
        raise ModelArtifactManifestError(
            f"ARCH-G1: modelo com estado externo explícito/ferramentas não pode ser classificado como "
            f"{parsed_class.value!r}; declare {ExpressivityClass.HYBRID_EXPLICIT_STATE.value!r}.",
            reason=REASON_HYBRID_EXPLICIT_STATE_REQUIRED,
        )
    if (
        parsed_class is ExpressivityClass.HYBRID_EXPLICIT_STATE
        and not negative_benchmark_report.has_explicit_external_state
    ):
        raise ModelArtifactManifestError(
            "ARCH-G1: classe HYBRID_EXPLICIT_STATE exige has_explicit_external_state=True.",
            reason=REASON_HYBRID_EXPLICIT_STATE_REQUIRED,
        )

    if parsed_class in (ExpressivityClass.TC0, ExpressivityClass.TC0_SSM_LINEAR):
        classification = PermutationCompositionVerdict.OUT_OF_CLASS
        if negative_benchmark_report.classification is not None:
            declared_verdict = _parse_permutation_verdict(negative_benchmark_report.classification)
            if declared_verdict is not PermutationCompositionVerdict.OUT_OF_CLASS:
                raise ModelArtifactManifestError(
                    "ARCH-G2: arquitetura TC0 não pode declarar classificação IN_CLASS para "
                    "composição de permutação (classificação obrigatória: OUT_OF_CLASS).",
                    reason=REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS,
                )
        if negative_benchmark_report.measured_accuracy >= 1.0:
            raise ModelArtifactManifestError(
                "ARCH-G2: evidência de fronteira negativa para classe sub-NC1 (TC0/TC0_SSM_LINEAR) "
                "exige falha empírica observada (measured_accuracy < 1.0).",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )
        allowed = not negative_benchmark_report.claims_permutation_composition
        reason = (
            "tc0_out_of_class_acknowledged"
            if allowed
            else REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS
        )
    else:
        meets_in_class_threshold = (
            negative_benchmark_report.measured_accuracy > negative_benchmark_report.chance_baseline
            and negative_benchmark_report.measured_accuracy >= ARCH_G2_MIN_IN_CLASS_ACCURACY
        )
        if not meets_in_class_threshold:
            classification = PermutationCompositionVerdict.OUT_OF_CLASS
            if parsed_class is ExpressivityClass.NC1:
                allowed = False
                reason = REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED
            else:
                allowed = not negative_benchmark_report.claims_permutation_composition
                reason = (
                    "empirical_out_of_class_acknowledged"
                    if allowed
                    else REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED
                )
        elif (
            parsed_class is ExpressivityClass.NC1
            and not negative_benchmark_report.claims_permutation_composition
        ):
            raise ModelArtifactManifestError(
                "ARCH-G2: modelo declarado como NC1 não pode declarar "
                "claims_permutation_composition=False em composição de permutação.",
                reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
            )
        else:
            classification = PermutationCompositionVerdict.IN_CLASS
            allowed = True
            reason = "permutation_composition_in_class_verified"

        if negative_benchmark_report.classification is not None:
            declared_verdict = _parse_permutation_verdict(negative_benchmark_report.classification)
            if declared_verdict is not classification:
                raise ModelArtifactManifestError(
                    f"ARCH-G2: classificação declarada ({declared_verdict.value!r}) diverge da "
                    f"classificação calculada ({classification.value!r}) para {parsed_class.value}.",
                    reason=REASON_INVALID_NEGATIVE_BENCHMARK_REPORT,
                )

    normalized_without_digest = replace(
        negative_benchmark_report,
        expressivity_class=parsed_class,
        classification=classification,
        unresolved_failure_modes=tuple(canonical_input["unresolved_failure_modes"]),
        report_digest=None,
    )
    persisted_report = replace(
        normalized_without_digest,
        report_digest=normalized_without_digest.compute_report_digest(),
    )
    return PermutationCompositionGateResult(
        expressivity_class=parsed_class,
        classification=classification,
        allowed_for_promotion=allowed,
        reason=reason,
        negative_benchmark_report=persisted_report,
    )


class ModelArtifactManifestError(ValueError):
    """Erro fail-closed na validação, assinatura ou verificação de `ModelArtifactManifest`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_model_artifact_manifest",
        invariant: str = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class _ManifestUnsafePickleError(ModelArtifactManifestError, UnsafePickleArtifactError):
    """Erro fail-closed unificado para rejeição anti-pickle em `compute_weights_sha256`."""

    def __init__(
        self,
        message: str,
        *,
        artifact_path: str = "",
        reason: str = "pickle_deserialization_forbidden",
        invariant: str = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        ModelArtifactManifestError.__init__(self, message, reason=reason, invariant=invariant)
        self.artifact_path = artifact_path


class ModelRegistryLifecycleError(ValueError):
    """Erro fail-closed no ciclo de vida `pin / promote / resolve` do `ModelRegistry`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "model_registry_lifecycle_rejected",
        reasons: tuple[str, ...] | None = None,
        invariant: str | None = MODEL_ARTIFACT_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons if reasons is not None else (reason,)
        self.invariant = invariant or MODEL_ARTIFACT_INVARIANT


def _reject_placeholder_str(value: str, field_name: str) -> str:
    """Rejeita em modo fail-closed valores placeholder proibidos em campos canônicos."""
    cleaned = unicodedata.normalize("NFC", value).strip()
    lowered = cleaned.lower()
    if lowered in FORBIDDEN_PLACEHOLDER_TOKENS:
        raise ModelArtifactManifestError(
            f"Valor placeholder proibido em '{field_name}': {cleaned!r}.",
            reason=REASON_FORBIDDEN_PLACEHOLDER_VALUE,
        )
    tokens = [tok for tok in re.split(r"[\s:_\-.]+", lowered) if tok]
    if any(tok in FORBIDDEN_PLACEHOLDER_TOKENS for tok in tokens):
        raise ModelArtifactManifestError(
            f"Valor placeholder proibido em '{field_name}': {cleaned!r}.",
            reason=REASON_FORBIDDEN_PLACEHOLDER_VALUE,
        )
    return cleaned


def is_mutable_model_alias(value: Any) -> bool:
    """Retorna verdadeiro se `value` for vazio ou um alias mutável proibido pelo `ModelRegistry`."""
    if not isinstance(value, str):
        return True
    cleaned = value.strip().lower()
    return not cleaned or cleaned in FORBIDDEN_MUTABLE_MODEL_ALIASES


def _require_non_empty_exact_identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ModelArtifactManifestError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    cleaned = _reject_placeholder_str(value, field_name)
    if is_mutable_model_alias(cleaned):
        raise ModelArtifactManifestError(
            f"Alias mutável proibido em '{field_name}': {cleaned!r}.",
            reason=f"mutable_alias_forbidden_{field_name}",
        )
    return cleaned


def _require_non_zero_hex(value: Any, field_name: str, *, length: int = 64) -> str:
    if not isinstance(value, str):
        raise ModelArtifactManifestError(
            f"Campo '{field_name}' deve ser string hexadecimal de {length} caracteres.",
            reason=f"invalid_{field_name}",
        )
    allow_0x = length == 64
    cleaned = value.lower()
    if not is_strict_hex(cleaned, length=length, lowercase_only=True, allow_0x_prefix=allow_0x):
        raise ModelArtifactManifestError(
            f"Campo '{field_name}' deve ter exatamente {length} dígitos hexadecimais estritos.",
            reason=f"invalid_{field_name}",
        )
    if allow_0x and cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if cleaned == "0" * length:
        raise ModelArtifactManifestError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
        )
    return cleaned


def _require_strict_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ModelArtifactManifestError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_strict_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ModelArtifactManifestError(
            f"Campo inteiro '{field_name}' deve ser não negativo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_pos_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ModelArtifactManifestError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise ModelArtifactManifestError(
            f"Campo numérico '{field_name}' deve ser finito e positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return fval


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ModelArtifactManifestError(
            f"Campo booleano '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_ed25519_signature_label(value: Any, field_name: str = "signature_label") -> str:
    """Valida em modo fail-closed (`SS-I18`) que o manifesto Ed25519 usa `CLASSICAL_ED25519`."""
    from arkhe_runtime.softspace2_governance import CryptoSignatureLabel

    parsed: CryptoSignatureLabel | None = None
    if isinstance(value, CryptoSignatureLabel):
        parsed = value
    elif isinstance(value, str):
        normalized = value.strip().upper()
        for member in CryptoSignatureLabel:
            if member.value == normalized:
                parsed = member
                break
    if parsed is None:
        raise ModelArtifactManifestError(
            f"Rótulo criptográfico inválido em '{field_name}': {value!r}.",
            reason="invalid_signature_label",
        )
    if parsed.is_pqc:
        raise ModelArtifactManifestError(
            f"Manifesto Ed25519 não pode ser rotulado como PQC ({parsed.value}); "
            f"esperado '{MODEL_ARTIFACT_SIGNATURE_LABEL}'.",
            reason="ed25519_mislabeled_as_pqc",
        )
    if parsed is not CryptoSignatureLabel.CLASSICAL_ED25519:
        raise ModelArtifactManifestError(
            f"Rótulo criptográfico incompatível com Ed25519: {parsed.value!r}.",
            reason="invalid_signature_label",
        )
    return parsed.value


def compute_weights_sha256(
    weights_bytes: bytes,
    *,
    artifact_path: str | os.PathLike[str] | None = None,
) -> str:
    """Calcula o digest SHA-256 hexadecimal minúsculo dos bytes serializados de pesos.

    Rejeita em modo fail-closed artefatos `.pkl`/`.pickle` ou payloads pickle protocol 0–5.
    """
    if not isinstance(weights_bytes, (bytes, bytearray, memoryview)) or len(weights_bytes) == 0:
        raise ModelArtifactManifestError(
            "weights_bytes deve ser sequência não vazia de bytes.",
            reason="empty_weights_bytes",
        )
    raw_bytes = bytes(weights_bytes)
    artifact_path_str = os.fspath(artifact_path) if artifact_path is not None else None
    artifact_label = artifact_path_str if artifact_path_str is not None else "<weights_bytes>"
    try:
        assert_not_pickle_artifact(artifact_label, raw_bytes[:4096])
        _assert_not_pickle_security(path=artifact_path_str, data=raw_bytes)
    except (UnsafePickleArtifactError, PickleDeserializationBlockedError) as exc:
        raise _ManifestUnsafePickleError(
            f"FAIL_CLOSED: pesos em formato pickle bloqueados ({exc.reason}).",
            artifact_path=artifact_label,
            reason="pickle_deserialization_forbidden",
        ) from exc
    return hashlib.sha256(raw_bytes).hexdigest()


@dataclass(frozen=True)
class PretrainingArchitectureMetadata:
    """Metadados arquiteturais verificáveis do artefato de pré-treino (GQA + QK-Norm + RoPE + ARCH-G1)."""

    attention_type: str
    qk_norm: bool
    rope_enabled: bool
    rope_theta: float
    d_model: int
    n_layers: int
    n_heads: int
    n_kv_heads: int
    ffn_hidden_dim: int
    vocab_size: int
    max_seq_len: int
    total_params: int
    active_params: int
    mup_enabled: bool = True
    expressivity_class: ExpressivityClass | str | None = ExpressivityClass.TC0
    architecture_family: str = "dense_transformer"
    uses_external_tools: bool = False
    uses_external_memory: bool = False
    uses_explicit_state_scratchpad: bool = False
    external_capabilities: tuple[str, ...] = ()

    def expressivity_declaration(self) -> ArchExpressivityDeclaration:
        """Retorna a declaração ARCH-G1 associada aos metadados arquiteturais."""
        return ArchExpressivityDeclaration(
            expressivity_class=self.expressivity_class,
            architecture_family=self.architecture_family,
            uses_external_tools=self.uses_external_tools,
            uses_external_memory=self.uses_external_memory,
            uses_explicit_state_scratchpad=self.uses_explicit_state_scratchpad,
            external_capabilities=self.external_capabilities,
        )

    def arch_g1_digest(self) -> str:
        """Calcula o digest SHA-256 canônico ARCH-G1 dos metadados arquiteturais."""
        try:
            return self.expressivity_declaration().canonical_digest()
        except ArchExpressivityContractError as exc:
            raise ModelArtifactManifestError(str(exc), reason=exc.reason) from exc

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa os metadados arquiteturais."""
        try:
            declaration = validate_arch_expressivity_declaration(self.expressivity_declaration())
            expr_dict = declaration.to_canonical_dict()
            arch_g1_digest = declaration.canonical_digest()
        except ArchExpressivityContractError as exc:
            raise ModelArtifactManifestError(
                str(exc),
                reason=exc.reason,
            ) from exc
        if (
            not isinstance(self.attention_type, str)
            or self.attention_type.strip() != REQUIRED_ATTENTION_TYPE
        ):
            raise ModelArtifactManifestError(
                f"Arquitetura exige attention_type=='{REQUIRED_ATTENTION_TYPE}'; "
                f"recebido {self.attention_type!r}.",
                reason="invalid_attention_type",
            )
        qk_norm = _require_bool(self.qk_norm, "qk_norm")
        if not qk_norm:
            raise ModelArtifactManifestError(
                "Arquitetura de pré-treino exige QK-Norm habilitado (`qk_norm=True`).",
                reason="qk_norm_required",
            )
        rope_enabled = _require_bool(self.rope_enabled, "rope_enabled")
        if not rope_enabled:
            raise ModelArtifactManifestError(
                "Arquitetura de pré-treino exige RoPE habilitado (`rope_enabled=True`).",
                reason="rope_required",
            )
        mup_enabled = _require_bool(self.mup_enabled, "mup_enabled")
        if not mup_enabled:
            raise ModelArtifactManifestError(
                "Arquitetura de pré-treino exige parametrização μP habilitada (`mup_enabled=True`).",
                reason="mup_required",
            )
        rope_theta = _require_finite_pos_float(self.rope_theta, "rope_theta")
        d_model = _require_strict_pos_int(self.d_model, "d_model")
        n_layers = _require_strict_pos_int(self.n_layers, "n_layers")
        n_heads = _require_strict_pos_int(self.n_heads, "n_heads")
        n_kv_heads = _require_strict_pos_int(self.n_kv_heads, "n_kv_heads")
        if d_model % n_heads != 0:
            raise ModelArtifactManifestError(
                f"d_model ({d_model}) deve ser divisível por n_heads ({n_heads}).",
                reason="invalid_head_dim",
            )
        if n_heads % n_kv_heads != 0 or n_kv_heads >= n_heads:
            raise ModelArtifactManifestError(
                f"GQA exige n_heads ({n_heads}) múltiplo estrito de n_kv_heads ({n_kv_heads}) "
                "com n_kv_heads < n_heads.",
                reason="invalid_gqa_heads",
            )
        ffn_hidden_dim = _require_strict_pos_int(self.ffn_hidden_dim, "ffn_hidden_dim")
        vocab_size = _require_strict_pos_int(self.vocab_size, "vocab_size")
        max_seq_len = _require_strict_pos_int(self.max_seq_len, "max_seq_len")
        total_params = _require_strict_pos_int(self.total_params, "total_params")
        active_params = _require_strict_pos_int(self.active_params, "active_params")
        if active_params > total_params:
            raise ModelArtifactManifestError(
                f"active_params ({active_params}) não pode exceder total_params ({total_params}).",
                reason="active_params_exceeds_total",
            )
        min_vocab, max_vocab = (
            PRETRAINING_SUB_1B_VOCAB_RANGE
            if total_params < 1_000_000_000
            else PRETRAINING_1B_PLUS_VOCAB_RANGE
        )
        if not (min_vocab <= vocab_size <= max_vocab):
            scale_band = "<1B" if total_params < 1_000_000_000 else "1B-70B+"
            raise ModelArtifactManifestError(
                f"vocab_size ({vocab_size}) fora da faixa obrigatória "
                f"[{min_vocab}, {max_vocab}] para escala {scale_band} "
                f"(total_params={total_params}).",
                reason="vocab_size_out_of_scale_band",
            )
        return {
            "active_params": active_params,
            "arch_g1_digest": arch_g1_digest,
            "architecture_family": expr_dict["architecture_family"],
            "attention_type": REQUIRED_ATTENTION_TYPE,
            "d_model": d_model,
            "expressivity_class": expr_dict["expressivity_class"],
            "external_capabilities": expr_dict["external_capabilities"],
            "ffn_hidden_dim": ffn_hidden_dim,
            "max_seq_len": max_seq_len,
            "mup_enabled": mup_enabled,
            "n_heads": n_heads,
            "n_kv_heads": n_kv_heads,
            "n_layers": n_layers,
            "qk_norm": qk_norm,
            "rope_enabled": rope_enabled,
            "rope_theta": round(rope_theta, 6),
            "total_params": total_params,
            "uses_explicit_state_scratchpad": expr_dict["uses_explicit_state_scratchpad"],
            "uses_external_memory": expr_dict["uses_external_memory"],
            "uses_external_tools": expr_dict["uses_external_tools"],
            "vocab_size": vocab_size,
        }


@dataclass(frozen=True)
class QatProfileMetadata:
    """Perfil verificável de quantização QAT 1.58-bit / BitLLM do artefato."""

    scheme: str
    weight_bits: float
    quantization_levels: tuple[int, ...]
    absmean_scaling: bool
    quantized_layer_count: int
    quantized_params: int
    export_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o perfil QAT 1.58-bit/BitLLM."""
        if not isinstance(self.scheme, str) or self.scheme.strip() not in ALLOWED_QAT_SCHEMES:
            raise ModelArtifactManifestError(
                f"Perfil QAT exige scheme em {sorted(ALLOWED_QAT_SCHEMES)}; "
                f"recebido {self.scheme!r}.",
                reason="invalid_qat_scheme",
            )
        weight_bits = _require_finite_pos_float(self.weight_bits, "weight_bits")
        if not (1.5 <= weight_bits <= 1.65):
            raise ModelArtifactManifestError(
                f"Perfil QAT ternário 1.58-bit exige weight_bits em [1.5, 1.65]; "
                f"recebido {weight_bits!r}.",
                reason="invalid_qat_weight_bits",
            )
        if tuple(self.quantization_levels) != REQUIRED_QAT_TERNARY_LEVELS:
            raise ModelArtifactManifestError(
                f"Perfil QAT 1.58-bit exige quantization_levels=={REQUIRED_QAT_TERNARY_LEVELS}; "
                f"recebido {self.quantization_levels!r}.",
                reason="invalid_qat_quantization_levels",
            )
        absmean = _require_bool(self.absmean_scaling, "absmean_scaling")
        if not absmean:
            raise ModelArtifactManifestError(
                "Perfil QAT BitLLM exige absmean_scaling=True.",
                reason="qat_absmean_scaling_required",
            )
        quantized_layer_count = _require_strict_pos_int(
            self.quantized_layer_count, "quantized_layer_count"
        )
        quantized_params = _require_strict_pos_int(self.quantized_params, "quantized_params")
        export_digest = _require_non_zero_hex(self.export_digest, "export_digest", length=64)
        return {
            "absmean_scaling": absmean,
            "export_digest": export_digest,
            "quantization_levels": list(REQUIRED_QAT_TERNARY_LEVELS),
            "quantized_layer_count": quantized_layer_count,
            "quantized_params": quantized_params,
            "scheme": self.scheme.strip(),
            "weight_bits": round(weight_bits, 4),
        }


@dataclass(frozen=True)
class ArtifactProvenanceBlock:
    """Bloco criptográfico de assinatura e proveniência Ed25519 do `ModelArtifactManifest`."""

    algorithm: str
    signer_id: str
    signer_pubkey_hex: str
    signature_hex: str
    signed_at: int
    manifest_digest: str
    signature_domain: str = MODEL_ARTIFACT_SIGNATURE_DOMAIN.decode("ascii").rstrip("\x00")
    signature_label: str | CryptoSignatureLabel = MODEL_ARTIFACT_SIGNATURE_LABEL

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente e serializa o bloco de assinatura/proveniência."""
        if self.algorithm != MODEL_ARTIFACT_SIGNATURE_ALGORITHM:
            raise ModelArtifactManifestError(
                f"Algoritmo de assinatura inválido: esperado '{MODEL_ARTIFACT_SIGNATURE_ALGORITHM}', "
                f"recebido {self.algorithm!r}.",
                reason="invalid_signature_algorithm",
            )
        signer_id = _require_non_empty_exact_identifier(self.signer_id, "signer_id")
        signer_pubkey_hex = _require_non_zero_hex(
            self.signer_pubkey_hex, "signer_pubkey_hex", length=64
        )
        signature_hex = _require_non_zero_hex(self.signature_hex, "signature_hex", length=128)
        signed_at = _require_strict_pos_int(self.signed_at, "signed_at")
        manifest_digest = _require_non_zero_hex(self.manifest_digest, "manifest_digest", length=64)
        expected_domain = MODEL_ARTIFACT_SIGNATURE_DOMAIN.decode("ascii").rstrip("\x00")
        if self.signature_domain != expected_domain:
            raise ModelArtifactManifestError(
                f"Domínio de assinatura inválido: esperado {expected_domain!r}, "
                f"recebido {self.signature_domain!r}.",
                reason="invalid_signature_domain",
            )
        signature_label = _require_ed25519_signature_label(self.signature_label)
        return {
            "algorithm": self.algorithm,
            "manifest_digest": manifest_digest,
            "signature_domain": self.signature_domain,
            "signature_hex": signature_hex,
            "signature_label": signature_label,
            "signed_at": signed_at,
            "signer_id": signer_id,
            "signer_pubkey_hex": signer_pubkey_hex,
        }


@dataclass(frozen=True)
class HarnessArtifactBlock:
    """Bloco imutável de digests SHA-256 do harness (prompts, skills e política de tools)."""

    prompt_bundle_sha256: str
    skills_digest_sha256: str
    tool_policy_sha256: str

    def to_canonical_dict(self) -> dict[str, str]:
        """Valida em modo fail-closed e serializa os digests SHA-256 do harness."""
        prompt_bundle_sha256 = _require_non_zero_hex(
            self.prompt_bundle_sha256, "prompt_bundle_sha256", length=64
        )
        skills_digest_sha256 = _require_non_zero_hex(
            self.skills_digest_sha256, "skills_digest_sha256", length=64
        )
        tool_policy_sha256 = _require_non_zero_hex(
            self.tool_policy_sha256, "tool_policy_sha256", length=64
        )
        return {
            "prompt_bundle_sha256": prompt_bundle_sha256,
            "skills_digest_sha256": skills_digest_sha256,
            "tool_policy_sha256": tool_policy_sha256,
        }

    def compute_harness_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do bloco `HarnessArtifactBlock`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    @classmethod
    def from_validated_prompt_artifacts(
        cls,
        artifact_paths: Iterable[str | Any],
        *,
        skills_digest_sha256: str,
        tool_policy_sha256: str,
        relative_to: str | Any | None = None,
        policy: Any | None = None,
    ) -> tuple[HarnessArtifactBlock, tuple[Any, ...]]:
        """Constrói `HarnessArtifactBlock` após validar `.jinja`/`.j2`/`.prompt`/`.mdc` em modo fail-closed."""
        from arkhe_runtime.jinja_ssti_guard import (
            JinjaSstiGuardError,
            compute_prompt_bundle_sha256,
            validate_template_or_prompt_file,
        )

        paths = list(artifact_paths)
        if not paths:
            raise ModelArtifactManifestError(
                "FAIL_CLOSED: from_validated_prompt_artifacts exige ao menos um artefato "
                "`.jinja`, `.j2`, `.prompt` ou `.mdc`.",
                reason="empty_prompt_bundle_artifacts",
            )
        try:
            reports = tuple(
                validate_template_or_prompt_file(
                    item,
                    policy=policy,
                    relative_to=relative_to,
                )
                for item in paths
            )
            prompt_bundle_sha256 = compute_prompt_bundle_sha256(reports)
        except JinjaSstiGuardError as exc:
            raise ModelArtifactManifestError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant,
            ) from exc

        block = cls(
            prompt_bundle_sha256=prompt_bundle_sha256,
            skills_digest_sha256=skills_digest_sha256,
            tool_policy_sha256=tool_policy_sha256,
        )
        block.to_canonical_dict()
        return block, reports


@dataclass(frozen=True)
class ModelArtifactManifest:
    """Contrato imutável e assinado de artefato de pré-treino integrado ao `ModelRegistry`."""

    model_id: str
    model_version: str
    scale_tier: str
    architecture: PretrainingArchitectureMetadata
    qat_profile: QatProfileMetadata
    weights_sha256: str
    dataset_manifest_blake3: str
    mup_coordinate_digest: str
    shard_report_digest: str
    arch_contract_digest: str
    tokenizer_digest: str
    seed: int
    provenance: ArtifactProvenanceBlock | None = None
    harness: HarnessArtifactBlock | None = None
    is_open_weight: bool = False
    allowed_interface: AgencyThreshold | str | None = None
    open_weight_bundle: OpenWeightBundleSpec | None = None
    expressivity_class: ExpressivityClass | str | None = None
    schema_version: str = MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION
    signature_label: str | CryptoSignatureLabel = MODEL_ARTIFACT_SIGNATURE_LABEL

    def canonical_unsigned_payload(self) -> dict[str, Any]:
        """Valida e serializa a carga canônica determinística sem o bloco de assinatura."""
        if self.schema_version != MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION:
            raise ModelArtifactManifestError(
                f"schema_version incompatível: esperado '{MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION}', "
                f"recebido {self.schema_version!r}.",
                reason="invalid_schema_version",
            )
        model_id = _require_non_empty_exact_identifier(self.model_id, "model_id")
        model_version = _require_non_empty_exact_identifier(self.model_version, "model_version")
        tier_str = (
            self.scale_tier.value
            if isinstance(self.scale_tier, PretrainingScaleTier)
            else str(self.scale_tier).strip()
        )
        if tier_str not in ALLOWED_PRETRAINING_SCALE_TIERS:
            raise ModelArtifactManifestError(
                f"scale_tier deve estar em {sorted(ALLOWED_PRETRAINING_SCALE_TIERS)}; "
                f"recebido {self.scale_tier!r}.",
                reason="invalid_scale_tier",
            )
        if not isinstance(self.architecture, PretrainingArchitectureMetadata):
            raise ModelArtifactManifestError(
                "architecture deve ser instância válida de PretrainingArchitectureMetadata.",
                reason="invalid_architecture_metadata",
            )
        if not isinstance(self.qat_profile, QatProfileMetadata):
            raise ModelArtifactManifestError(
                "qat_profile deve ser instância válida de QatProfileMetadata.",
                reason="invalid_qat_profile",
            )
        weights_sha256 = _require_non_zero_hex(self.weights_sha256, "weights_sha256", length=64)
        dataset_manifest_blake3 = _require_non_zero_hex(
            self.dataset_manifest_blake3, "dataset_manifest_blake3", length=64
        )
        mup_coordinate_digest = _require_non_zero_hex(
            self.mup_coordinate_digest, "mup_coordinate_digest", length=64
        )
        shard_report_digest = _require_non_zero_hex(
            self.shard_report_digest, "shard_report_digest", length=64
        )
        arch_contract_digest = _require_non_zero_hex(
            self.arch_contract_digest, "arch_contract_digest", length=64
        )
        tokenizer_digest = _require_non_zero_hex(
            self.tokenizer_digest, "tokenizer_digest", length=64
        )
        seed = _require_strict_non_neg_int(self.seed, "seed")
        signature_label = _require_ed25519_signature_label(self.signature_label)
        payload: dict[str, Any] = {
            "arch_contract_digest": arch_contract_digest,
            "architecture": self.architecture.to_canonical_dict(),
            "dataset_manifest_blake3": dataset_manifest_blake3,
            "model_id": model_id,
            "model_version": model_version,
            "mup_coordinate_digest": mup_coordinate_digest,
            "qat_profile": self.qat_profile.to_canonical_dict(),
            "scale_tier": tier_str,
            "schema_version": self.schema_version,
            "seed": seed,
            "shard_report_digest": shard_report_digest,
            "signature_label": signature_label,
            "tokenizer_digest": tokenizer_digest,
            "weights_sha256": weights_sha256,
        }
        if self.harness is not None:
            if not isinstance(self.harness, HarnessArtifactBlock):
                raise ModelArtifactManifestError(
                    "harness deve ser instância válida de HarnessArtifactBlock.",
                    reason="invalid_harness_artifact_block",
                )
            payload["harness"] = self.harness.to_canonical_dict()
        if not isinstance(self.is_open_weight, bool):
            raise ModelArtifactManifestError(
                "is_open_weight deve ser booleano.",
                reason="invalid_is_open_weight",
            )
        if self.is_open_weight:
            resolved_iface = (
                self.allowed_interface.value
                if isinstance(self.allowed_interface, AgencyThreshold)
                else (
                    self.allowed_interface.strip().upper()
                    if isinstance(self.allowed_interface, str)
                    else ""
                )
            )
            if resolved_iface != AgencyThreshold.ADVISORY_ONLY.value:
                raise ModelArtifactManifestError(
                    "INV-ARKHE-09: modelos open-weight exigem allowed_interface='ADVISORY_ONLY' "
                    "(sem mediação executável via TEE).",
                    reason=REASON_OPEN_WEIGHT_REQUIRES_ADVISORY_ONLY,
                )
            payload["is_open_weight"] = True
            payload["allowed_interface"] = AgencyThreshold.ADVISORY_ONLY.value
        elif self.allowed_interface is not None:
            resolved_iface = (
                self.allowed_interface.value
                if isinstance(self.allowed_interface, AgencyThreshold)
                else (
                    self.allowed_interface.strip().upper()
                    if isinstance(self.allowed_interface, str)
                    else ""
                )
            )
            if resolved_iface not in ALLOWED_AGENCY_THRESHOLDS:
                raise ModelArtifactManifestError(
                    f"allowed_interface inválido: esperado um de {sorted(ALLOWED_AGENCY_THRESHOLDS)}, "
                    f"recebido {self.allowed_interface!r}.",
                    reason="invalid_allowed_interface",
                )
            payload["allowed_interface"] = resolved_iface
        if self.open_weight_bundle is not None:
            if not isinstance(self.open_weight_bundle, OpenWeightBundleSpec):
                raise ModelArtifactManifestError(
                    "open_weight_bundle deve ser instância válida de OpenWeightBundleSpec.",
                    reason=REASON_INVALID_OPEN_WEIGHT_BUNDLE,
                )
            bundle_dict = self.open_weight_bundle.to_canonical_dict()
            if bundle_dict["integrity_hash"] != weights_sha256:
                raise ModelArtifactManifestError(
                    f"integrity_hash do open_weight_bundle ({bundle_dict['integrity_hash']}) "
                    f"diverge de weights_sha256 ({weights_sha256}).",
                    reason=REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH,
                )
            payload["open_weight_bundle"] = bundle_dict
        if self.expressivity_class is not None:
            parsed_expr = parse_expressivity_class(self.expressivity_class, required=True)
            if parsed_expr is None:
                raise ModelArtifactManifestError(
                    "ARCH-G1: campo obrigatório 'expressivity_class' ausente após validação.",
                    reason=REASON_MISSING_EXPRESSIVITY_CLASS,
                )
            payload["expressivity_class"] = parsed_expr.value
        return payload

    def compute_manifest_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da carga não assinada do manifesto."""
        return sha256_jcs_canonical(self.canonical_unsigned_payload())

    def to_dict(self) -> dict[str, Any]:
        """Serializa o manifesto completo (incluindo proveniência quando presente)."""
        payload = self.canonical_unsigned_payload()
        payload["provenance"] = (
            self.provenance.to_canonical_dict() if self.provenance is not None else None
        )
        return payload


def _signing_message(manifest: ModelArtifactManifest) -> tuple[bytes, str]:
    unsigned = manifest.canonical_unsigned_payload()
    digest = sha256_jcs_canonical(unsigned)
    message = MODEL_ARTIFACT_SIGNATURE_DOMAIN + jcs_canonical_bytes(unsigned)
    return message, digest


def sign_model_artifact_manifest(
    manifest: ModelArtifactManifest,
    *,
    private_key_hex: str,
    signer_id: str,
    signed_at: int | None = None,
) -> ModelArtifactManifest:
    """Assina um `ModelArtifactManifest` com chave privada Ed25519 e retorna nova instância imutável."""
    if not isinstance(manifest, ModelArtifactManifest):
        raise ModelArtifactManifestError(
            "sign_model_artifact_manifest exige instância válida de ModelArtifactManifest.",
            reason="invalid_model_artifact_manifest",
        )
    clean_priv = _require_non_zero_hex(private_key_hex, "private_key_hex", length=64)
    clean_signer = _require_non_empty_exact_identifier(signer_id, "signer_id")
    effective_signed_at = int(time.time()) if signed_at is None else signed_at
    _require_strict_pos_int(effective_signed_at, "signed_at")

    _require_cryptography("sign_model_artifact_manifest")
    message, manifest_digest = _signing_message(manifest)
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(clean_priv))
    pub_hex = pubkey_hex_from_private_hex(clean_priv)
    signature_hex = priv_key.sign(message).hex()

    provenance = ArtifactProvenanceBlock(
        algorithm=MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
        signer_id=clean_signer,
        signer_pubkey_hex=pub_hex,
        signature_hex=signature_hex,
        signed_at=effective_signed_at,
        manifest_digest=manifest_digest,
        signature_label=MODEL_ARTIFACT_SIGNATURE_LABEL,
    )
    return replace(manifest, provenance=provenance)


def validate_manifest_portable_artifacts(
    portable_artifacts: Mapping[str, bytes],
    *,
    validator: PortableArtifactValidator | None = None,
    expected_digests: Mapping[str, str] | None = None,
) -> tuple[ValidationVerdict, ...]:
    """Valida em modo fail-closed (`INV-ARKHE-09`) os artefatos portáteis vinculados ao manifesto."""
    try:
        verdicts = validate_portable_artifact_bundle(
            portable_artifacts,
            validator=validator if validator is not None else UnifiedPortableArtifactValidator(),
        )
    except PortableArtifactValidationError as exc:
        raise ModelArtifactManifestError(
            f"INV-ARKHE-09: artefato portátil rejeitado na verificação do manifesto: {exc}",
            reason=f"portable_artifact_rejected:{exc.reason}",
        ) from exc

    if expected_digests is not None:
        by_name = {v.artifact_name: v for v in verdicts}
        for name, expected_hex in expected_digests.items():
            norm_expected = _require_non_zero_hex(
                expected_hex, f"expected_digest[{name}]", length=64
            )
            verdict = by_name.get(name)
            if verdict is None:
                raise ModelArtifactManifestError(
                    f"Artefato portátil obrigatório ausente no conjunto validado: {name!r}.",
                    reason="missing_expected_portable_artifact",
                )
            if verdict.sha256 != norm_expected:
                raise ModelArtifactManifestError(
                    f"Digest SHA-256 do artefato portátil '{name}' ({verdict.sha256}) diverge "
                    f"do esperado ({norm_expected}).",
                    reason="portable_artifact_digest_mismatch",
                )
    return verdicts


def verify_model_artifact_manifest(
    manifest: ModelArtifactManifest,
    *,
    key_registry: EvaluatorKeyRegistry | None = None,
    trusted_pubkeys: Iterable[str] | None = None,
    expected_weights_sha256: str | None = None,
    weights_bytes: bytes | None = None,
    weights_format: PortableArtifactFormat | None = None,
    portable_artifacts: Mapping[str, bytes] | None = None,
    portable_artifact_validator: PortableArtifactValidator | None = None,
    require_signature: bool = True,
) -> str:
    """Verifica em modo fail-closed (`INV-ARKHE-09`) a estrutura, integridade e assinatura do manifesto.

    Retorna o `manifest_digest` SHA-256 canônico quando todas as verificações passam.
    """
    if not isinstance(manifest, ModelArtifactManifest):
        raise ModelArtifactManifestError(
            "Manifesto deve ser instância válida de ModelArtifactManifest.",
            reason="invalid_model_artifact_manifest",
        )

    message, computed_digest = _signing_message(manifest)
    normalized_weights = manifest.weights_sha256.strip().lower()

    if expected_weights_sha256 is not None:
        expected_norm = _require_non_zero_hex(
            expected_weights_sha256, "expected_weights_sha256", length=64
        )
        if normalized_weights != expected_norm:
            raise ModelArtifactManifestError(
                f"weights_sha256 do manifesto ({normalized_weights}) diverge do esperado "
                f"({expected_norm}).",
                reason="weights_sha256_mismatch",
            )

    if weights_bytes is not None:
        actual_weights_sha256 = compute_weights_sha256(weights_bytes)
        if actual_weights_sha256 != normalized_weights:
            raise ModelArtifactManifestError(
                f"SHA-256 dos bytes de pesos ({actual_weights_sha256}) diverge de "
                f"manifest.weights_sha256 ({normalized_weights}).",
                reason="weights_sha256_integrity_mismatch",
            )
        if weights_format is not None:
            try:
                validate_portable_artifact(
                    weights_bytes,
                    artifact_format=weights_format,
                    artifact_name=f"{manifest.model_id}.{weights_format.value}",
                    validator=portable_artifact_validator,
                    raise_on_failure=True,
                )
            except PortableArtifactValidationError as exc:
                raise ModelArtifactManifestError(
                    f"INV-ARKHE-09: pesos portáteis rejeitados ({weights_format.value}): {exc}",
                    reason=f"portable_artifact_rejected:{exc.reason}",
                ) from exc

    if portable_artifacts is not None:
        validate_manifest_portable_artifacts(
            portable_artifacts,
            validator=portable_artifact_validator,
        )

    if not require_signature:
        return computed_digest

    if manifest.provenance is None or not isinstance(manifest.provenance, ArtifactProvenanceBlock):
        raise ModelArtifactManifestError(
            "INV-ARKHE-09: ModelArtifactManifest sem bloco de assinatura/proveniência.",
            reason="missing_manifest_signature",
        )

    prov_dict = manifest.provenance.to_canonical_dict()
    if prov_dict["signature_label"] != MODEL_ARTIFACT_SIGNATURE_LABEL:
        raise ModelArtifactManifestError(
            f"Rótulo criptográfico inválido no bloco de proveniência: "
            f"{prov_dict['signature_label']!r}.",
            reason="invalid_signature_label",
        )
    if prov_dict["manifest_digest"] != computed_digest:
        raise ModelArtifactManifestError(
            "manifest_digest no bloco de proveniência diverge do digest canônico do manifesto.",
            reason="manifest_digest_mismatch",
        )

    signer_pub = prov_dict["signer_pubkey_hex"]
    if key_registry is None and trusted_pubkeys is None:
        raise ModelArtifactManifestError(
            "Verificação fail-closed exige key_registry ou trusted_pubkeys explícitos.",
            reason="missing_trust_root",
        )

    if key_registry is not None:
        if not key_registry.is_trusted(signer_pub):
            raise ModelArtifactManifestError(
                f"Chave pública do signatário ({signer_pub}) não confiável ou revogada no registro.",
                reason="untrusted_or_revoked_signer_key",
            )
    if trusted_pubkeys is not None:
        allowed = {pk.strip().lower() for pk in trusted_pubkeys}
        if signer_pub not in allowed:
            raise ModelArtifactManifestError(
                f"Chave pública do signatário ({signer_pub}) ausente em trusted_pubkeys.",
                reason="untrusted_signer_key",
            )

    _require_cryptography("verify_model_artifact_manifest")
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer_pub))
        pub_key.verify(bytes.fromhex(prov_dict["signature_hex"]), message)
    except (ValueError, InvalidSignature) as exc:
        raise ModelArtifactManifestError(
            f"Assinatura Ed25519 inválida para ModelArtifactManifest: {exc}",
            reason="invalid_manifest_signature",
        ) from exc

    return computed_digest


@dataclass(frozen=True)
class AiArtifactPin:
    """Contrato imutável de pinagem de artefato de IA (`A1/A2/GOV1/GOV3`, Ring 0–6 v7).

    Lista cada modelo, tokenizer, dataset ou engine pinado por commit SHA imutável de
    40 dígitos hexadecimais (`hf_commit_sha`), digest `weights_sha256` de 64 hex,
    dual-epoch (`policy_epoch` + `safety_plane_epoch`) e referência de assinatura
    verificável offline (`H5 -> V2`).
    """

    model_id: str
    hf_commit_sha: str
    weights_sha256: str
    policy_epoch: int
    safety_plane_epoch: int
    signature_ref: str
    artifact_kind: str = "model"
    artifact_uri: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o pin de artefato de IA."""
        model_id = _require_non_empty_exact_identifier(self.model_id, "model_id")
        hf_commit_sha = _require_non_zero_hex(self.hf_commit_sha, "hf_commit_sha", length=40)
        weights_sha256 = _require_non_zero_hex(self.weights_sha256, "weights_sha256", length=64)
        policy_epoch = _require_strict_pos_int(self.policy_epoch, "policy_epoch")
        safety_plane_epoch = _require_strict_pos_int(self.safety_plane_epoch, "safety_plane_epoch")
        if not isinstance(self.signature_ref, str) or not self.signature_ref.strip():
            raise ModelArtifactManifestError(
                "Campo obrigatório 'signature_ref' ausente ou vazio para verificação offline H5 -> V2.",
                reason="missing_signature_ref",
            )
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.signature_ref):
            raise ModelArtifactManifestError(
                f"Campo 'signature_ref' não pode conter whitespace ou caracteres de controle: {self.signature_ref!r}.",
                reason="invalid_signature_ref",
            )
        signature_ref = _reject_placeholder_str(self.signature_ref, "signature_ref")
        if (
            not isinstance(self.artifact_kind, str)
            or self.artifact_kind.strip() not in ALLOWED_AI_ARTIFACT_KINDS
        ):
            raise ModelArtifactManifestError(
                f"artifact_kind deve estar em {sorted(ALLOWED_AI_ARTIFACT_KINDS)}; "
                f"recebido {self.artifact_kind!r}.",
                reason="invalid_artifact_kind",
            )
        artifact_kind = self.artifact_kind.strip()
        payload: dict[str, Any] = {
            "artifact_kind": artifact_kind,
            "hf_commit_sha": hf_commit_sha,
            "model_id": model_id,
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "signature_ref": signature_ref,
            "weights_sha256": weights_sha256,
        }
        if self.artifact_uri is not None:
            if not isinstance(self.artifact_uri, str) or not self.artifact_uri.strip():
                raise ModelArtifactManifestError(
                    "artifact_uri deve ser string não vazia quando fornecida.",
                    reason="invalid_artifact_uri",
                )
            uri = _reject_placeholder_str(self.artifact_uri, "artifact_uri")
            assert_not_pickle_artifact(uri, b"")
            uri_lower = uri.lower()
            if "/resolve/" in uri_lower:
                if (
                    any(
                        f"/resolve/{alias}/" in uri_lower
                        for alias in ("main", "master", "latest", "head", "stable", "prod")
                    )
                    or f"/resolve/{hf_commit_sha}/" not in uri_lower
                ):
                    raise ModelArtifactManifestError(
                        f"artifact_uri mutável ou divergente de hf_commit_sha ({hf_commit_sha}): {uri!r}.",
                        reason="mutable_artifact_uri_forbidden",
                    )
            payload["artifact_uri"] = uri
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AiArtifactPin:
        """Desserializa e valida um `AiArtifactPin` a partir de mapeamento JSON (chaves fechadas)."""
        if not isinstance(data, Mapping):
            raise ModelArtifactManifestError(
                "Entrada de AiArtifactPin deve ser um objeto JSON.",
                reason="invalid_aibom_artifact",
            )
        unknown_keys = sorted(
            str(key) for key in data.keys() if key not in ALLOWED_AI_ARTIFACT_PIN_KEYS
        )
        if unknown_keys:
            raise ModelArtifactManifestError(
                f"Chaves desconhecidas proibidas em AiArtifactPin: {unknown_keys!r}.",
                reason=REASON_UNKNOWN_ARTIFACT_PIN_KEYS,
            )
        pin = cls(
            model_id=data.get("model_id", ""),
            hf_commit_sha=data.get("hf_commit_sha", ""),
            weights_sha256=data.get("weights_sha256", ""),
            policy_epoch=data.get("policy_epoch", 0),
            safety_plane_epoch=data.get("safety_plane_epoch", 0),
            signature_ref=data.get("signature_ref", ""),
            artifact_kind=data.get("artifact_kind", "model"),
            artifact_uri=data.get("artifact_uri"),
        )
        pin.to_canonical_dict()
        return pin


@dataclass(frozen=True)
class AibomDocument:
    """Documento AIBOM (`A1/GOV3`, CycloneDX AI / SPDX) validável offline por `H5 -> V2`.

    Codifica explicitamente os refinamentos Ring 0–6 v7 exigidos para promoção em `GOV4`:
    - `MTACE -> {H4, FS}`
    - `H5 <-> FS` (`in-flight` / `consumed`)
    - `FS -> R6 -> H5 + L5 + V1`
    - `V0 -> H5` (âncora formal condicionando `GOV4`)
    - `GOV2 -> {TW4, TW5}`
    - Caminho canônico único `L4 -> RING 6 (R1-R9)` (`R8` RFC 3161 Freshness e `R9` Policy Validation).
    """

    artifacts: tuple[AiArtifactPin, ...]
    v0_formal_anchor_digest: str
    signature_ref: str
    ring0_fs_state: str = "consumed"
    ring0_mtace_targets: tuple[str, ...] = RING0_MTACE_TARGETS
    ring0_fs_escalation_chain: tuple[str, ...] = RING0_FS_ESCALATION_CHAIN
    gov2_targets: tuple[str, ...] = GOV2_TARGETS
    canonical_escalation_path: str = RING6_CANONICAL_ESCALATION_PATH
    ring6_stages: tuple[str, ...] = RING6_REQUIRED_STAGES
    offline_verifier_path: str = AIBOM_OFFLINE_VERIFIER_PATH
    bom_format: str = AIBOM_BOM_FORMAT
    spec_version: str = AIBOM_SPEC_VERSION
    schema_version: str = AIBOM_SCHEMA_VERSION
    aibom_digest: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente em modo fail-closed e serializa o `AibomDocument`."""
        if self.schema_version != AIBOM_SCHEMA_VERSION:
            raise ModelArtifactManifestError(
                f"AIBOM schema_version incompatível: esperado '{AIBOM_SCHEMA_VERSION}', "
                f"recebido {self.schema_version!r}.",
                reason="invalid_aibom_schema_version",
            )
        if not isinstance(self.artifacts, (tuple, list)) or len(self.artifacts) == 0:
            raise ModelArtifactManifestError(
                "AIBOM deve declarar ao menos um AiArtifactPin imutável.",
                reason="empty_aibom_artifacts",
            )
        canonical_artifacts = []
        for pin in self.artifacts:
            if not isinstance(pin, AiArtifactPin):
                raise ModelArtifactManifestError(
                    "Todos os itens de AibomDocument.artifacts devem ser AiArtifactPin.",
                    reason="invalid_aibom_artifact",
                )
            canonical_artifacts.append(pin.to_canonical_dict())

        v0_anchor = _require_non_zero_hex(
            self.v0_formal_anchor_digest, "v0_formal_anchor_digest", length=64
        )
        if not isinstance(self.signature_ref, str) or not self.signature_ref.strip():
            raise ModelArtifactManifestError(
                "AIBOM exige signature_ref verificável offline em H5 -> V2.",
                reason="missing_aibom_signature_ref",
            )
        clean_signature_ref = _reject_placeholder_str(self.signature_ref, "signature_ref")
        clean_bom_format = _reject_placeholder_str(str(self.bom_format), "bom_format")
        clean_spec_version = _reject_placeholder_str(str(self.spec_version), "spec_version")
        if self.ring0_fs_state not in RING0_FS_STATES:
            raise ModelArtifactManifestError(
                f"ring0_fs_state inválido: esperado em {sorted(RING0_FS_STATES)}, "
                f"recebido {self.ring0_fs_state!r}.",
                reason="invalid_ring0_fs_state",
            )
        if tuple(self.ring0_mtace_targets) != RING0_MTACE_TARGETS:
            raise ModelArtifactManifestError(
                f"MTACE deve direcionar exclusivamente para {RING0_MTACE_TARGETS}; "
                f"recebido {self.ring0_mtace_targets!r}.",
                reason="invalid_ring0_mtace_targets",
            )
        if tuple(self.ring0_fs_escalation_chain) != RING0_FS_ESCALATION_CHAIN:
            raise ModelArtifactManifestError(
                f"Cadeia de escalonamento FS inválida: esperado {RING0_FS_ESCALATION_CHAIN}, "
                f"recebido {self.ring0_fs_escalation_chain!r}.",
                reason="invalid_ring0_fs_escalation_chain",
            )
        if tuple(self.gov2_targets) != GOV2_TARGETS:
            raise ModelArtifactManifestError(
                f"GOV2 deve referenciar {GOV2_TARGETS}; recebido {self.gov2_targets!r}.",
                reason="invalid_gov2_targets",
            )
        if self.canonical_escalation_path != RING6_CANONICAL_ESCALATION_PATH:
            raise ModelArtifactManifestError(
                f"Caminho canônico Ring 6 inválido: esperado '{RING6_CANONICAL_ESCALATION_PATH}', "
                f"recebido {self.canonical_escalation_path!r}.",
                reason="invalid_ring6_escalation_path",
            )
        if tuple(self.ring6_stages) != RING6_REQUIRED_STAGES:
            raise ModelArtifactManifestError(
                f"RING 6 deve incluir todos os estágios R1–R9 (incluindo R8 e R9); "
                f"recebido {self.ring6_stages!r}.",
                reason="invalid_ring6_stages",
            )
        if self.offline_verifier_path != AIBOM_OFFLINE_VERIFIER_PATH:
            raise ModelArtifactManifestError(
                f"offline_verifier_path deve ser '{AIBOM_OFFLINE_VERIFIER_PATH}'; "
                f"recebido {self.offline_verifier_path!r}.",
                reason="invalid_offline_verifier_path",
            )
        return {
            "artifacts": canonical_artifacts,
            "bom_format": clean_bom_format,
            "canonical_escalation_path": self.canonical_escalation_path,
            "gov2_targets": list(GOV2_TARGETS),
            "offline_verifier_path": self.offline_verifier_path,
            "ring0_fs_escalation_chain": list(RING0_FS_ESCALATION_CHAIN),
            "ring0_fs_state": self.ring0_fs_state,
            "ring0_mtace_targets": list(RING0_MTACE_TARGETS),
            "ring6_stages": list(RING6_REQUIRED_STAGES),
            "schema_version": self.schema_version,
            "signature_ref": clean_signature_ref,
            "spec_version": clean_spec_version,
            "v0_formal_anchor_digest": v0_anchor,
        }

    def compute_aibom_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) determinístico do `AibomDocument`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def verify_offline(
        self,
        *,
        expected_model_id: str | None = None,
        expected_weights_sha256: str | None = None,
        require_consumed_fs_state: bool = True,
    ) -> str:
        """Verifica o AIBOM offline (`H5 -> V2`) sem dependência de rede e retorna o digest."""
        computed_digest = self.compute_aibom_digest()
        if self.aibom_digest is not None:
            declared = _require_non_zero_hex(self.aibom_digest, "aibom_digest", length=64)
            if declared != computed_digest:
                raise ModelArtifactManifestError(
                    f"aibom_digest declarado ({declared}) diverge do calculado ({computed_digest}).",
                    reason="aibom_digest_mismatch",
                )
        if require_consumed_fs_state and self.ring0_fs_state != "consumed":
            raise ModelArtifactManifestError(
                "GOV4 exige estado FS 'consumed' no handoff H5 <-> FS antes da promoção.",
                reason="ring0_fs_not_consumed",
            )
        if expected_model_id is not None or expected_weights_sha256 is not None:
            norm_weights = (
                _require_non_zero_hex(expected_weights_sha256, "expected_weights_sha256", length=64)
                if expected_weights_sha256 is not None
                else None
            )
            matched = False
            for pin in self.artifacts:
                model_ok = (
                    expected_model_id is None or pin.model_id.strip() == expected_model_id.strip()
                )
                weights_ok = (
                    norm_weights is None or pin.weights_sha256.strip().lower() == norm_weights
                )
                if model_ok and weights_ok:
                    matched = True
                    break
            if not matched:
                raise ModelArtifactManifestError(
                    f"AIBOM não contém pin correspondente para model_id={expected_model_id!r} "
                    f"e weights_sha256={norm_weights!r}.",
                    reason="aibom_artifact_pin_mismatch",
                )
        return computed_digest

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AibomDocument:
        """Desserializa um `AibomDocument` emitido por `scripts/generate-sbom.sh` ou registro (chaves fechadas)."""
        if not isinstance(data, Mapping):
            raise ModelArtifactManifestError(
                "Documento AIBOM deve ser um objeto JSON.",
                reason="invalid_aibom_document",
            )
        unknown_keys = sorted(
            str(key) for key in data.keys() if key not in ALLOWED_AIBOM_DOCUMENT_KEYS
        )
        if unknown_keys:
            raise ModelArtifactManifestError(
                f"Chaves desconhecidas proibidas em AibomDocument: {unknown_keys!r}.",
                reason=REASON_UNKNOWN_AIBOM_KEYS,
            )
        raw_artifacts = data.get("artifacts")
        if not isinstance(raw_artifacts, list) or len(raw_artifacts) == 0:
            raise ModelArtifactManifestError(
                "Documento AIBOM exige lista não vazia em 'artifacts'.",
                reason="empty_aibom_artifacts",
            )
        pins = tuple(AiArtifactPin.from_dict(item) for item in raw_artifacts)
        doc = cls(
            artifacts=pins,
            v0_formal_anchor_digest=data.get("v0_formal_anchor_digest", ""),
            signature_ref=data.get("signature_ref", ""),
            ring0_fs_state=data.get("ring0_fs_state", ""),
            ring0_mtace_targets=tuple(data.get("ring0_mtace_targets", ())),
            ring0_fs_escalation_chain=tuple(data.get("ring0_fs_escalation_chain", ())),
            gov2_targets=tuple(data.get("gov2_targets", ())),
            canonical_escalation_path=data.get("canonical_escalation_path", ""),
            ring6_stages=tuple(data.get("ring6_stages", ())),
            offline_verifier_path=data.get("offline_verifier_path", ""),
            bom_format=data.get("bom_format", AIBOM_BOM_FORMAT),
            spec_version=data.get("spec_version", AIBOM_SPEC_VERSION),
            schema_version=data.get("schema_version", ""),
            aibom_digest=data.get("aibom_digest"),
        )
        doc.to_canonical_dict()
        return doc


@dataclass(frozen=True)
class ModelPinRecord:
    """Registro imutável de pinagem de um `ModelArtifactManifest` no `ModelRegistry`."""

    model_id: str
    model_version: str
    scale_tier: str
    weights_sha256: str
    manifest_digest: str
    pinned_at: int
    pinned_by: str
    is_open_weight: bool = False
    allowed_interface: str = AgencyThreshold.GATED_EXECUTION.value


@dataclass(frozen=True)
class ModelPromotionRecord:
    """Registro auditável e fail-closed de promoção após aprovação do `PretrainingPromotionGate`."""

    model_id: str
    model_version: str
    scale_tier: str
    weights_sha256: str
    manifest_digest: str
    promotion_decision_digest: str
    promoted_at: int
    promoted_by: str
    global_agi_validated: bool = False
    aibom_digest: str | None = None
    algorithm_card_digest: str | None = None
    derived_epistemic_state: str | None = None
    expressivity_class: str | None = None
    permutation_composition_classification: str | None = None
    negative_benchmark_digest: str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None
    passport_digest: str | None = None
    vector_v_evaluation_digest: str | None = None
    growth_certificate_digest: str | None = None
    transformation_contract_digest: str | None = None


@dataclass(frozen=True)
class ResolvedModelArtifact:
    """Artefato resolvido pelo `ModelRegistry`: exclusivamente pinado, promovido e íntegro."""

    manifest: ModelArtifactManifest
    pin_record: ModelPinRecord
    promotion_record: ModelPromotionRecord
    weights_sha256: str
    manifest_digest: str
    verified: bool = True
    negative_benchmark_report: NegativeBenchmarkReport | None = None


@runtime_checkable
class ModelRegistryLifecycleAdapter(Protocol):
    """Interface canônica do adaptador de ciclo de vida `pin / promote / resolve` do `ModelRegistry`."""

    def pin(
        self,
        manifest: ModelArtifactManifest,
        *,
        actor_id: str,
        weights_bytes: bytes | None = None,
        now: int | None = None,
    ) -> ModelPinRecord:
        """Fixa um `ModelArtifactManifest` assinado e verifica `weights_sha256` em modo fail-closed."""
        ...

    def promote(
        self,
        model_id: str,
        *,
        promotion_bundle: PretrainingPromotionBundle,
        actor_id: str,
        weights_bytes: bytes | None = None,
        expected_manifest: ModelArtifactManifest | None = None,
        f1_manifest: ExperimentManifest | None = None,
        aibom_document: AibomDocument | None = None,
        algorithm_card: Any | None = None,
        gate_evidence_bundle: Any | None = None,
        negative_benchmark_report: NegativeBenchmarkReport | None = None,
        generalization_gate_report: Any | None = None,
        claim_registry: Any | None = None,
        gate_kwargs: Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> ModelPromotionRecord:
        """Promove um modelo previamente pinado somente após aprovação fail-closed do `PretrainingPromotionGate`."""
        ...

    def resolve(
        self,
        model_id: str | None = None,
        *,
        expected_weights_sha256: str | None = None,
        weights_bytes: bytes | None = None,
    ) -> ResolvedModelArtifact:
        """Resolve exclusivamente o modelo promovido e pinado com assinatura e `weights_sha256` verificados."""
        ...


REASON_UNPINNED_MODEL_REJECTED = "unpinned_model_pin_rejected"
REASON_MUTABLE_MODEL_ALIAS_REJECTED = "mutable_model_alias_rejected"
REASON_MODEL_AUTHORITY_VIOLATION = "model_substrate_authority_violation"
REASON_MODEL_REVOKED_IN_REGISTRY = "model_revoked_in_registry"
REASON_MODEL_DIGEST_MISMATCH = "model_pin_digest_mismatch"

ALLOWED_MODEL_CLIENT_TOML_KEYS: frozenset[str] = frozenset(
    {
        "pin",
        "holds_keys",
        "writes_evidence",
        "releases_effect",
    }
)
ALLOWED_VERIFIED_PIN_TOML_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "model_version",
        "checkpoint_id",
        "snapshot",
        "weights_sha256",
        "tokenizer_digest",
        "temperature",
        "seed",
        "weights_in_git",
        "may_sign",
        "authority",
        "holds_keys",
        "writes_evidence",
        "releases_effect",
    }
)


def _reject_unpinned_or_mutable_pin_identifier(value: Any, field_name: str) -> str:
    """Rejeita em modo fail-closed `unpinned`, vazio ou aliases mutáveis do `ModelRegistry`."""
    if not isinstance(value, str) or not value.strip():
        raise ModelArtifactManifestError(
            f"Campo obrigatório '{field_name}' ausente ou vazio na pinagem verificável.",
            reason=REASON_MUTABLE_MODEL_ALIAS_REJECTED,
        )
    cleaned = value.strip()
    lowered = cleaned.lower()
    if lowered == "unpinned" or "unpinned.toml" in lowered:
        raise ModelArtifactManifestError(
            f"Pinagem não fixada ('{cleaned}') proibida em '{field_name}' (INT-04 fail-closed).",
            reason=REASON_UNPINNED_MODEL_REJECTED,
        )
    if is_mutable_model_alias(cleaned) or lowered in {
        "master",
        "dev",
        "unknown",
        "tbd",
        "none",
        "n/a",
    }:
        raise ModelArtifactManifestError(
            f"Alias mutável proibido em '{field_name}': {cleaned!r} (ModelRegistry exige versão imutável).",
            reason=REASON_MUTABLE_MODEL_ALIAS_REJECTED,
        )
    return cleaned


@dataclass(frozen=True)
class VerifiedModelPinSpec:
    """Especificação verificável e imutável de pinagem (`models/pins/*.toml`, INT-04).

    Preserva estritamente a barreira de não-autoridade do substrato M3:
    `may_sign=False`, `authority=False`, `holds_keys=False`, `writes_evidence=False`,
    `releases_effect=False`.
    """

    pin_id: str
    model_version: str
    checkpoint_id: str
    snapshot: str
    weights_sha256: str
    tokenizer_digest: str
    weights_in_git: bool = False
    may_sign: bool = False
    authority: bool = False
    holds_keys: bool = False
    writes_evidence: bool = False
    releases_effect: bool = False

    def validate(self) -> None:
        """Valida todos os invariantes fail-closed do pin verificável."""
        _reject_unpinned_or_mutable_pin_identifier(self.pin_id, "id")
        _reject_unpinned_or_mutable_pin_identifier(self.model_version, "model_version")
        _reject_unpinned_or_mutable_pin_identifier(self.checkpoint_id, "checkpoint_id")

        if not isinstance(self.snapshot, str) or not self.snapshot.strip():
            raise ModelArtifactManifestError(
                "Campo 'snapshot' vazio ou ausente na pinagem verificável.",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        snap = _reject_unpinned_or_mutable_pin_identifier(self.snapshot, "snapshot")
        weights_hex = _require_non_zero_hex(self.weights_sha256, "weights_sha256", length=64)
        _require_non_zero_hex(self.tokenizer_digest, "tokenizer_digest", length=64)

        if snap.startswith("sha256:"):
            snap_hex = snap.removeprefix("sha256:").strip().lower()
            if snap_hex != weights_hex:
                raise ModelArtifactManifestError(
                    f"snapshot ({snap_hex}) diverge de weights_sha256 ({weights_hex}).",
                    reason=REASON_MODEL_DIGEST_MISMATCH,
                )

        for flag_name, flag_val in (
            ("may_sign", self.may_sign),
            ("authority", self.authority),
            ("holds_keys", self.holds_keys),
            ("writes_evidence", self.writes_evidence),
            ("releases_effect", self.releases_effect),
        ):
            if flag_val is not False:
                raise ModelArtifactManifestError(
                    f"Violação de barreira de não-autoridade M3: '{flag_name}' deve ser estritamente False.",
                    reason=REASON_MODEL_AUTHORITY_VIOLATION,
                )

    def validate_against_manifest(self, manifest: ModelArtifactManifest) -> None:
        """Valida aderência criptográfica do pin contra um `ModelArtifactManifest` canônico."""
        self.validate()
        if not isinstance(manifest, ModelArtifactManifest):
            raise ModelArtifactManifestError(
                "manifest deve ser instância válida de ModelArtifactManifest.",
                reason="invalid_model_artifact_manifest",
            )
        manifest.canonical_unsigned_payload()
        expected_weights = manifest.weights_sha256.strip().lower()
        actual_weights = self.weights_sha256.strip().lower()
        if actual_weights != expected_weights:
            raise ModelArtifactManifestError(
                f"weights_sha256 do pin ({actual_weights}) diverge do ModelArtifactManifest ({expected_weights}).",
                reason=REASON_MODEL_DIGEST_MISMATCH,
            )
        expected_tok = manifest.tokenizer_digest.strip().lower()
        actual_tok = self.tokenizer_digest.strip().lower()
        if actual_tok != expected_tok:
            raise ModelArtifactManifestError(
                f"tokenizer_digest do pin ({actual_tok}) diverge do ModelArtifactManifest ({expected_tok}).",
                reason=REASON_MODEL_DIGEST_MISMATCH,
            )
        if self.model_version.strip() != manifest.model_version.strip():
            raise ModelArtifactManifestError(
                f"model_version do pin ({self.model_version!r}) diverge do ModelArtifactManifest "
                f"({manifest.model_version!r}).",
                reason=REASON_MODEL_DIGEST_MISMATCH,
            )

    @classmethod
    def from_toml_file(cls, pin_path: str | os.PathLike[str]) -> VerifiedModelPinSpec:
        """Carrega e valida estritamente um arquivo TOML `models/pins/*.toml` em modo fail-closed."""
        import pathlib
        import tomllib

        path = pathlib.Path(pin_path)
        if "unpinned" in path.name.lower():
            raise ModelArtifactManifestError(
                f"Arquivo de pin não fixado proibido: {path}",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        if not path.is_file():
            raise ModelArtifactManifestError(
                f"Arquivo de pin verificável não encontrado: {path}",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ModelArtifactManifestError(
                f"TOML de pinagem inválido ({path}): {exc}",
                reason="invalid_model_pin_toml",
            ) from exc
        if not isinstance(data, dict):
            raise ModelArtifactManifestError(
                f"TOML de pinagem deve ser uma tabela: {path}",
                reason="invalid_model_pin_toml",
            )
        unknown = sorted(str(k) for k in data.keys() if k not in ALLOWED_VERIFIED_PIN_TOML_KEYS)
        if unknown:
            raise ModelArtifactManifestError(
                f"Chaves desconhecidas proibidas em pin TOML ({path}): {unknown!r}",
                reason="invalid_model_pin_toml",
            )
        spec = cls(
            pin_id=data.get("id", ""),
            model_version=data.get("model_version", ""),
            checkpoint_id=data.get("checkpoint_id", ""),
            snapshot=data.get("snapshot", ""),
            weights_sha256=data.get("weights_sha256", ""),
            tokenizer_digest=data.get("tokenizer_digest", ""),
            weights_in_git=bool(data.get("weights_in_git", False)),
            may_sign=data.get("may_sign", True),
            authority=data.get("authority", True),
            holds_keys=data.get("holds_keys", True),
            writes_evidence=data.get("writes_evidence", True),
            releases_effect=data.get("releases_effect", True),
        )
        spec.validate()
        return spec

    @classmethod
    def from_client_toml(cls, client_toml_path: str | os.PathLike[str]) -> VerifiedModelPinSpec:
        """Carrega `models/client.toml`, valida barreira de não-autoridade e resolve o pin verificável."""
        import pathlib
        import tomllib

        client_path = pathlib.Path(client_toml_path)
        if not client_path.is_file():
            raise ModelArtifactManifestError(
                f"Arquivo models/client.toml não encontrado: {client_path}",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        try:
            data = tomllib.loads(client_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ModelArtifactManifestError(
                f"TOML de models/client.toml inválido ({client_path}): {exc}",
                reason="invalid_model_client_toml",
            ) from exc
        if not isinstance(data, dict):
            raise ModelArtifactManifestError(
                f"models/client.toml deve ser uma tabela: {client_path}",
                reason="invalid_model_client_toml",
            )
        unknown = sorted(str(k) for k in data.keys() if k not in ALLOWED_MODEL_CLIENT_TOML_KEYS)
        if unknown:
            raise ModelArtifactManifestError(
                f"Chaves desconhecidas proibidas em models/client.toml: {unknown!r}",
                reason="invalid_model_client_toml",
            )
        for flag_name in ("holds_keys", "writes_evidence", "releases_effect"):
            if data.get(flag_name) is not False:
                raise ModelArtifactManifestError(
                    f"models/client.toml viola barreira de não-autoridade: '{flag_name}' deve ser False.",
                    reason=REASON_MODEL_AUTHORITY_VIOLATION,
                )
        raw_pin = data.get("pin")
        if not isinstance(raw_pin, str) or not raw_pin.strip():
            raise ModelArtifactManifestError(
                "models/client.toml sem campo 'pin' válido.",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        rel_pin = raw_pin.strip()
        if "unpinned" in rel_pin.lower() or ".." in rel_pin:
            raise ModelArtifactManifestError(
                f"models/client.toml referencia pin proibido: {rel_pin!r}.",
                reason=REASON_UNPINNED_MODEL_REJECTED,
            )
        return cls.from_toml_file(client_path.parent / rel_pin)


@dataclass(frozen=True)
class ModelInferenceProposal:
    """Proposta cognitiva somente-sugestão retornada pelo substrato M3 (nunca autorizativa)."""

    model_id: str
    model_version: str
    weights_sha256: str
    suggested_action: str
    confidence_bps: int
    rationale: str = ""
    holds_keys: bool = False
    writes_evidence: bool = False
    releases_effect: bool = False

    def validate_non_authoritative(self, expected_pin: VerifiedModelPinSpec) -> None:
        """Valida fail-closed que a proposta M3 respeita o pin e a barreira de não-autoridade."""
        expected_pin.validate()
        _reject_unpinned_or_mutable_pin_identifier(self.model_id, "model_id")
        _reject_unpinned_or_mutable_pin_identifier(self.model_version, "model_version")
        actual_weights = _require_non_zero_hex(self.weights_sha256, "weights_sha256", length=64)
        expected_weights = expected_pin.weights_sha256.strip().lower()
        if actual_weights != expected_weights:
            raise ModelArtifactManifestError(
                f"Proposta M3 com weights_sha256 ({actual_weights}) divergente do pin ({expected_weights}).",
                reason=REASON_MODEL_DIGEST_MISMATCH,
            )
        if self.model_version.strip() != expected_pin.model_version.strip():
            raise ModelArtifactManifestError(
                f"Proposta M3 com model_version ({self.model_version!r}) divergente do pin "
                f"({expected_pin.model_version!r}).",
                reason=REASON_MODEL_DIGEST_MISMATCH,
            )
        if (
            isinstance(self.confidence_bps, bool)
            or not isinstance(self.confidence_bps, int)
            or not (0 <= self.confidence_bps <= 10_000)
        ):
            raise ModelArtifactManifestError(
                f"confidence_bps da proposta M3 fora de [0, 10000]: {self.confidence_bps!r}.",
                reason="invalid_model_proposal",
            )
        for flag_name, flag_val in (
            ("holds_keys", self.holds_keys),
            ("writes_evidence", self.writes_evidence),
            ("releases_effect", self.releases_effect),
        ):
            if flag_val is not False:
                raise ModelArtifactManifestError(
                    f"Proposta M3 viola barreira de não-autoridade: '{flag_name}' deve ser False.",
                    reason=REASON_MODEL_AUTHORITY_VIOLATION,
                )


@runtime_checkable
class ProposalOnlyModelClient(Protocol):
    """Protocolo de cliente de inferência somente-proposta (`M2 -> M3`, INT-04).

    Preserva estritamente a barreira de não-autoridade:
    - `holds_keys = False`
    - `writes_evidence = False`
    - `releases_effect = False`
    """

    @property
    def pin_spec(self) -> VerifiedModelPinSpec: ...

    @property
    def holds_keys(self) -> bool: ...

    @property
    def writes_evidence(self) -> bool: ...

    @property
    def releases_effect(self) -> bool: ...

    def propose_action(
        self,
        *,
        goal: str,
        anchor: str,
        telemetry: Mapping[str, Any],
        legal_actions: tuple[str, ...],
    ) -> ModelInferenceProposal:
        """Produz uma proposta cognitiva não-autorizativa sujeita a M4 (`ActionGate`)."""
        ...


__all__ = [
    "AIBOM_BOM_FORMAT",
    "AIBOM_OFFLINE_VERIFIER_PATH",
    "AIBOM_SCHEMA_VERSION",
    "AIBOM_SPEC_VERSION",
    "ALLOWED_AIBOM_DOCUMENT_KEYS",
    "ALLOWED_AI_ARTIFACT_KINDS",
    "ALLOWED_AI_ARTIFACT_PIN_KEYS",
    "ALLOWED_EXPRESSIVITY_CLASSES",
    "ALLOWED_MODEL_CLIENT_TOML_KEYS",
    "ALLOWED_NEGATIVE_BENCHMARK_REPORT_KEYS",
    "ALLOWED_PRETRAINING_SCALE_TIERS",
    "ALLOWED_QAT_SCHEMES",
    "ALLOWED_VERIFIED_PIN_TOML_KEYS",
    "ARCH_G2_MIN_IN_CLASS_ACCURACY",
    "EXPRESSIVITY_OUT_OF_CLASS",
    "FORBIDDEN_MUTABLE_MODEL_ALIASES",
    "FORBIDDEN_PLACEHOLDER_TOKENS",
    "GOV2_TARGETS",
    "MIN_NON_SOLVABLE_PERMUTATION_GROUP_ORDER",
    "MIN_PERMUTATION_COMPOSITION_SEQUENCE_LENGTH",
    "MODEL_ARTIFACT_INVARIANT",
    "MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION",
    "MODEL_ARTIFACT_SIGNATURE_ALGORITHM",
    "MODEL_ARTIFACT_SIGNATURE_DOMAIN",
    "MODEL_ARTIFACT_SIGNATURE_LABEL",
    "REASON_EXPRESSIVITY_CLASS_MISMATCH",
    "REASON_FORBIDDEN_PLACEHOLDER_VALUE",
    "REASON_HYBRID_EXPLICIT_STATE_REQUIRED",
    "REASON_INVALID_EXPRESSIVITY_CLASS",
    "REASON_INVALID_NEGATIVE_BENCHMARK_REPORT",
    "REASON_INVALID_OPEN_WEIGHT_BUNDLE",
    "REASON_MISSING_EXPRESSIVITY_CLASS",
    "REASON_MISSING_NEGATIVE_BENCHMARK_REPORT",
    "REASON_MODEL_AUTHORITY_VIOLATION",
    "REASON_MODEL_DIGEST_MISMATCH",
    "REASON_MODEL_REVOKED_IN_REGISTRY",
    "REASON_MUTABLE_MODEL_ALIAS_REJECTED",
    "REASON_OPEN_WEIGHT_INTEGRITY_MISMATCH",
    "REASON_OPEN_WEIGHT_INTERFACE_FORBIDDEN",
    "REASON_OPEN_WEIGHT_TEE_ANCHORING_REQUIRED",
    "REASON_PERMUTATION_COMPOSITION_BENCHMARK_FAILED",
    "REASON_TC0_PERMUTATION_COMPOSITION_OUT_OF_CLASS",
    "REASON_UNKNOWN_AIBOM_KEYS",
    "REASON_UNKNOWN_ARTIFACT_PIN_KEYS",
    "REASON_UNPINNED_MODEL_REJECTED",
    "REQUIRED_ATTENTION_TYPE",
    "REQUIRED_QAT_TERNARY_LEVELS",
    "RING0_FS_ESCALATION_CHAIN",
    "RING0_FS_STATES",
    "RING0_MTACE_TARGETS",
    "RING6_CANONICAL_ESCALATION_PATH",
    "RING6_REQUIRED_STAGES",
    "AgencyThreshold",
    "AiArtifactPin",
    "AibomDocument",
    "AllowedInterface",
    "ArchExpressivityDeclaration",
    "ArtifactProvenanceBlock",
    "AttestedEvidentiaryAnchoring",
    "ExpressivityClass",
    "HarnessArtifactBlock",
    "ModelArtifactManifest",
    "ModelArtifactManifestError",
    "ModelInferenceProposal",
    "ModelPinRecord",
    "ModelPromotionRecord",
    "ModelRegistryLifecycleAdapter",
    "ModelRegistryLifecycleError",
    "NegativeBenchmarkReport",
    "OpenWeightBundleSpec",
    "PermutationCompositionGateResult",
    "PermutationCompositionVerdict",
    "PretrainingArchitectureMetadata",
    "PretrainingScaleTier",
    "ProposalOnlyModelClient",
    "QatProfileMetadata",
    "ResolvedModelArtifact",
    "UnsafePickleArtifactError",
    "VerifiedModelPinSpec",
    "assert_not_pickle_artifact",
    "assert_not_pickle_file",
    "compute_weights_sha256",
    "evaluate_permutation_composition_gate",
    "is_mutable_model_alias",
    "parse_expressivity_class",
    "sign_model_artifact_manifest",
    "validate_manifest_portable_artifacts",
    "verify_model_artifact_manifest",
]
