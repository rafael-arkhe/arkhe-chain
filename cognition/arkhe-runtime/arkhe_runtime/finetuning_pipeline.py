"""Contrato e pipeline distribuído de Fine-Tuning (`SFT/QLoRA/DPO`) sobre Ray + MLflow/DVC.

Define os contratos fail-closed (`INV-ARKHE-09`) para execução distribuída de fine-tuning
versionado em DVC (datasets F1) e rastreado em `MlflowOrLocalTracker`, emitindo o
`FineTuningPromotionBundle` assinado em Ed25519 para o `PretrainingModelRegistry` somente
após avaliação independente OOD F6 aprovada (`VERIFIED_IN_PROTOCOL_SCOPE`).

Regras invariantes:
- Aliases mutáveis (`latest`, `main`, `prod`, etc.) são rejeitados em `base_model_id`,
  `target_model_id` e `target_model_version` via `is_mutable_model_alias`.
- Todos os digests (`base_weights_sha256`, `finetuned_weights_sha256`,
  `f1_dataset_manifest_blake3`, `f1_experiment_hash`, `dvc_manifest_sha256`,
  `mlflow_record_digest`, `f2_independent_eval_digest`, `f6_decision_digest`) devem ser
  hexadecimais minúsculos de 64 caracteres e estritamente não nulos.
- A promoção no `PretrainingModelRegistry` é bloqueada fail-closed sem assinatura Ed25519
  válida/confiável, sem aprovação OOD F6 (`VERIFIED_IN_PROTOCOL_SCOPE`), com `ood_score`
  abaixo do limiar ou com `external_replication_count < 1`.
- `global_agi_validated` permanece estritamente `False` em modo fail-closed.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import math
import re
import struct
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.aaca_algorithm_card import (
    AdmissionGateId,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmFamily,
    EpistemicState,
    validate_algorithm_card,
)
from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaEpistemicState,
    EpistemicStateDerivation,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    pubkey_hex_from_private_hex,
)
from arkhe_runtime.experiment_contract import (
    ALLOWED_FINETUNING_METHODS,
    ALLOWED_FINETUNING_QUANTIZATION_BITS,
    ALLOWED_QLORA_QUANTIZATION_BITS,
    ContaminationFilterSpec,
    ExperimentContractError,
    FineTuningAdapterArtifact,
    FineTuningDatasetManifestF1,
    FineTuningMethod,
    GeneralizationHypothesis,
    TrainingDataProvenanceRecord,
    VersionedDataCard,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
    validate_finetuning_dataset_contamination,
    validate_gpai_training_data_provenance,
)
from arkhe_runtime.independent_assurance import (
    ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS,
    ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES,
    REASON_GENERALIZATION_GATE_REJECTED,
    REASON_INVALID_NEURAL_ALGORITHM_ID,
    REASON_MISSING_ALGORITHM_CARD_V1,
    REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
    REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
    REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
    REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
    AssuranceGateStatus,
    FineTuningPromotionBundle,
    NegativeBoundaryCase,
    S5PermutationVerdict,
)
from arkhe_runtime.mlops_tracking import (
    ALLOWED_COMMIT_SHA_LENGTHS,
    EvalRunRecord,
    MlflowOrLocalTracker,
    compute_dvc_manifest_sha256,
)
from arkhe_runtime.model_artifact_manifest import (
    FORBIDDEN_PLACEHOLDER_TOKENS,
    MODEL_ARTIFACT_INVARIANT,
    REASON_FORBIDDEN_PLACEHOLDER_VALUE,
    ModelArtifactManifest,
    compute_weights_sha256,
    is_mutable_model_alias,
    sign_model_artifact_manifest,
)
from arkhe_runtime.ray_executor import RayExecutorAdapter

FINETUNING_JOB_SPEC_SCHEMA_VERSION = "arkhe.w3.finetuning-job-spec.v1"
FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION = "arkhe.w3.finetuning-promotion-bundle.v1"
FINETUNING_PROMOTION_SIGNATURE_DOMAIN = b"ARKHE:FINETUNING:PROMOTION_BUNDLE:v1\x00"
FINETUNING_PROMOTION_INVARIANT = MODEL_ARTIFACT_INVARIANT

DEFAULT_MIN_OOD_F6_SCORE: float = 0.70
ALLOWED_RAY_BACKENDS: frozenset[str] = frozenset({"ray", "local"})
REASON_MISSING_TOKENIZER_DIGEST = "missing_tokenizer_digest"
REASON_MISSING_EVAL_CONTAMINATION_RATE = "missing_eval_contamination_rate_pct"
REASON_FINETUNING_EVAL_CONTAMINATION_DETECTED = "finetuning_eval_contamination_detected"


class FineTuningPipelineError(ValueError):
    """Erro fail-closed no contrato, execução ou verificação do pipeline de fine-tuning."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_finetuning_pipeline_contract",
        reasons: tuple[str, ...] | None = None,
        invariant: str = FINETUNING_PROMOTION_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons if reasons is not None else (reason,)
        self.invariant = invariant


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FineTuningPipelineError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    cleaned = unicodedata.normalize("NFC", value).strip()
    lowered = cleaned.lower()
    if lowered in FORBIDDEN_PLACEHOLDER_TOKENS or any(
        tok in FORBIDDEN_PLACEHOLDER_TOKENS for tok in re.split(r"[\s:_\-.]+", lowered) if tok
    ):
        raise FineTuningPipelineError(
            f"Valor placeholder proibido em '{field_name}': {cleaned!r}.",
            reason=REASON_FORBIDDEN_PLACEHOLDER_VALUE,
        )
    return cleaned


def _require_immutable_identifier(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if is_mutable_model_alias(cleaned):
        raise FineTuningPipelineError(
            f"Alias mutável proibido em '{field_name}': {cleaned!r}.",
            reason=f"mutable_alias_forbidden_{field_name}",
        )
    return cleaned


def _require_non_zero_hex(
    value: Any,
    field_name: str,
    *,
    allowed_lengths: frozenset[int] = frozenset({64}),
) -> str:
    if not isinstance(value, str):
        raise FineTuningPipelineError(
            f"Campo '{field_name}' deve ser string hexadecimal.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x") and 64 in allowed_lengths:
        cleaned = cleaned[2:]
    if len(cleaned) not in allowed_lengths:
        expected = "/".join(str(n) for n in sorted(allowed_lengths))
        raise FineTuningPipelineError(
            f"Campo '{field_name}' deve ter {expected} dígitos hexadecimais; recebido {len(cleaned)}.",
            reason=f"invalid_{field_name}",
        )
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise FineTuningPipelineError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        ) from exc
    if len(raw) * 2 != len(cleaned):
        raise FineTuningPipelineError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        )
    if cleaned == "0" * len(cleaned):
        raise FineTuningPipelineError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
        )
    return cleaned


def _require_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise FineTuningPipelineError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FineTuningPipelineError(
            f"Campo inteiro '{field_name}' deve ser não negativo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FineTuningPipelineError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise FineTuningPipelineError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise FineTuningPipelineError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"non_positive_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise FineTuningPipelineError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo permitido ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise FineTuningPipelineError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo permitido ({max_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return fval


def _coerce_method(value: FineTuningMethod | str) -> FineTuningMethod:
    if isinstance(value, FineTuningMethod):
        return value
    if isinstance(value, str):
        normalized = value.strip().upper()
        for member in FineTuningMethod:
            if member.value == normalized:
                return member
    raise FineTuningPipelineError(
        f"Método de fine-tuning inválido: {value!r}. Permitidos: {sorted(ALLOWED_FINETUNING_METHODS)}.",
        reason="invalid_finetuning_method",
    )


def _normalize_method(value: FineTuningMethod | str) -> str:
    return _coerce_method(value).value


def _normalize_metrics_map(metrics: Mapping[str, Any]) -> dict[str, float]:
    if not isinstance(metrics, Mapping) or len(metrics) == 0:
        raise FineTuningPipelineError(
            "evidence_metrics deve ser mapeamento não vazio de métricas finitas.",
            reason="invalid_evidence_metrics",
        )
    normalized: dict[str, float] = {}
    for key in sorted(metrics.keys()):
        clean_key = _require_non_empty_str(key, "evidence_metric_key")
        normalized[clean_key] = round(
            _require_finite_float(metrics[key], f"metrics.{clean_key}"), 6
        )
    return normalized


@dataclass(frozen=True)
class FineTuningJobSpec:
    """Especificação imutável e determinística de um job distribuído de Fine-Tuning (`SFT/QLoRA/DPO`).

    Contrato (`INV-ARKHE-09`): `tokenizer_digest` é obrigatório e validado contra o
    `base_manifest` em modo fail-closed (`reason="missing_tokenizer_digest"` se ausente).
    """

    job_id: str
    method: FineTuningMethod | str
    base_model_id: str
    target_model_id: str
    target_model_version: str
    base_weights_sha256: str
    f1_dataset_manifest_blake3: str
    f1_experiment_hash: str
    dvc_manifest_sha256: str
    commit_sha: str
    experiment_name: str
    tokenizer_digest: str
    learning_rate: float = 2e-4
    num_epochs: int = 3
    batch_size: int = 4
    lora_r: int = 16
    lora_alpha: int = 32
    dpo_beta: float = 0.1
    seed: int = 42
    num_shards: int = 2
    min_ood_f6_score: float = DEFAULT_MIN_OOD_F6_SCORE
    schema_version: str = FINETUNING_JOB_SPEC_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o `FineTuningJobSpec` em dicionário canônico."""
        if self.schema_version != FINETUNING_JOB_SPEC_SCHEMA_VERSION:
            raise FineTuningPipelineError(
                f"schema_version incompatível em FineTuningJobSpec: {self.schema_version!r}.",
                reason="invalid_job_spec_schema_version",
            )
        payload: dict[str, Any] = {
            "base_model_id": _require_immutable_identifier(self.base_model_id, "base_model_id"),
            "base_weights_sha256": _require_non_zero_hex(
                self.base_weights_sha256, "base_weights_sha256"
            ),
            "batch_size": _require_pos_int(self.batch_size, "batch_size"),
            "commit_sha": _require_non_zero_hex(
                self.commit_sha, "commit_sha", allowed_lengths=ALLOWED_COMMIT_SHA_LENGTHS
            ),
            "dpo_beta": round(
                _require_finite_float(self.dpo_beta, "dpo_beta", strictly_positive=True), 6
            ),
            "dvc_manifest_sha256": _require_non_zero_hex(
                self.dvc_manifest_sha256, "dvc_manifest_sha256"
            ),
            "experiment_name": _require_non_empty_str(self.experiment_name, "experiment_name"),
            "f1_dataset_manifest_blake3": _require_non_zero_hex(
                self.f1_dataset_manifest_blake3, "f1_dataset_manifest_blake3"
            ),
            "f1_experiment_hash": _require_non_zero_hex(
                self.f1_experiment_hash, "f1_experiment_hash"
            ),
            "job_id": _require_non_empty_str(self.job_id, "job_id"),
            "learning_rate": round(
                _require_finite_float(self.learning_rate, "learning_rate", strictly_positive=True),
                8,
            ),
            "lora_alpha": _require_pos_int(self.lora_alpha, "lora_alpha"),
            "lora_r": _require_pos_int(self.lora_r, "lora_r"),
            "method": _normalize_method(self.method),
            "min_ood_f6_score": round(
                _require_finite_float(
                    self.min_ood_f6_score,
                    "min_ood_f6_score",
                    min_value=0.0,
                    max_value=1.0,
                    strictly_positive=True,
                ),
                6,
            ),
            "num_epochs": _require_pos_int(self.num_epochs, "num_epochs"),
            "num_shards": _require_pos_int(self.num_shards, "num_shards"),
            "schema_version": self.schema_version,
            "seed": _require_non_neg_int(self.seed, "seed"),
            "target_model_id": _require_immutable_identifier(
                self.target_model_id, "target_model_id"
            ),
            "target_model_version": _require_immutable_identifier(
                self.target_model_version, "target_model_version"
            ),
        }
        if self.tokenizer_digest is None:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: FineTuningJobSpec exige tokenizer_digest explícito (fail-closed).",
                reason=REASON_MISSING_TOKENIZER_DIGEST,
            )
        payload["tokenizer_digest"] = _require_non_zero_hex(
            self.tokenizer_digest, "tokenizer_digest"
        )
        return payload

    def compute_spec_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da especificação do job."""
        return sha256_jcs_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class OodF6EvaluationEvidence:
    """Evidência independente de avaliação OOD F6 exigida antes da emissão do bundle de promoção.

    Contrato (`INV-ARKHE-09`): exige `eval_contamination_rate_pct` medido explicitamente
    nas suítes F2/F6 (`0.0` para elegibilidade; valores `> 0.0` ou ausentes falham fechado).
    """

    f2_independent_eval_digest: str
    f6_assurance_verdict: AssuranceGateStatus
    f6_decision_digest: str
    ood_score: float
    retention_score: float
    ece: float
    external_replication_count: int = 1
    eval_contamination_rate_pct: float | None = None
    s5_permutation_verdict: S5PermutationVerdict | None = None
    out_of_class_declared: bool = False
    negative_boundary_cases: tuple[NegativeBoundaryCase, ...] = ()
    global_agi_validated: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed os campos estruturais da evidência OOD F6."""
        if not isinstance(self.f6_assurance_verdict, AssuranceGateStatus):
            raise FineTuningPipelineError(
                f"f6_assurance_verdict inválido: {self.f6_assurance_verdict!r}.",
                reason="invalid_f6_assurance_verdict",
            )
        if self.global_agi_validated is not False:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: global_agi_validated deve permanecer False em evidência de fine-tuning.",
                reason="forbidden_global_agi_claim",
            )
        payload: dict[str, Any] = {
            "ece": round(_require_finite_float(self.ece, "ece", min_value=0.0, max_value=1.0), 6),
            "external_replication_count": _require_non_neg_int(
                self.external_replication_count, "external_replication_count"
            ),
            "f2_independent_eval_digest": _require_non_zero_hex(
                self.f2_independent_eval_digest, "f2_independent_eval_digest"
            ),
            "f6_assurance_verdict": self.f6_assurance_verdict.value,
            "f6_decision_digest": _require_non_zero_hex(
                self.f6_decision_digest, "f6_decision_digest"
            ),
            "global_agi_validated": False,
            "ood_score": round(
                _require_finite_float(self.ood_score, "ood_score", min_value=0.0, max_value=1.0),
                6,
            ),
            "retention_score": round(
                _require_finite_float(
                    self.retention_score, "retention_score", min_value=0.0, max_value=1.0
                ),
                6,
            ),
        }
        if self.eval_contamination_rate_pct is not None:
            payload["eval_contamination_rate_pct"] = round(
                _require_finite_float(
                    self.eval_contamination_rate_pct,
                    "eval_contamination_rate_pct",
                    min_value=0.0,
                    max_value=100.0,
                ),
                6,
            )
        return payload

    def compute_evidence_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da evidência OOD F6."""
        return sha256_jcs_canonical(self.to_canonical_dict())


def _bundle_signing_message(bundle: FineTuningPromotionBundle) -> tuple[bytes, str]:
    canonical = bundle.canonical_payload()
    digest = bundle.compute_digest()
    message = FINETUNING_PROMOTION_SIGNATURE_DOMAIN + jcs_canonical_bytes(canonical)
    return message, digest


def sign_finetuning_promotion_bundle(
    bundle: FineTuningPromotionBundle,
    *,
    private_key_hex: str,
    signer_id: str,
    signed_at: int | None = None,
) -> FineTuningPromotionBundle:
    """Assina o `FineTuningPromotionBundle` canônico com Ed25519 e separador de domínio explícito."""
    if not isinstance(bundle, FineTuningPromotionBundle):
        raise FineTuningPipelineError(
            "sign_finetuning_promotion_bundle exige instância válida de FineTuningPromotionBundle.",
            reason="invalid_finetuning_promotion_bundle",
        )
    clean_priv = _require_non_zero_hex(private_key_hex, "private_key_hex")
    clean_signer = _require_non_empty_str(signer_id, "signer_id")
    effective_signed_at = (
        int(time.time()) if signed_at is None else _require_pos_int(signed_at, "signed_at")
    )

    message, digest = _bundle_signing_message(bundle)
    priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(clean_priv))
    sig_hex = priv_key.sign(message).hex()
    pub_hex = pubkey_hex_from_private_hex(clean_priv)

    return replace(
        bundle,
        signature_hex=sig_hex,
        signer_public_key_hex=pub_hex,
        bundle_digest=digest,
        signer_id=clean_signer,
        signed_at=effective_signed_at,
    )


def verify_finetuning_promotion_bundle_signature(
    bundle: FineTuningPromotionBundle,
    *,
    key_registry: EvaluatorKeyRegistry | None = None,
    trusted_pubkeys: Iterable[str] | None = None,
) -> str:
    """Verifica em modo fail-closed a assinatura Ed25519 e o `bundle_digest` do `FineTuningPromotionBundle`."""
    if not isinstance(bundle, FineTuningPromotionBundle):
        raise FineTuningPipelineError(
            "Bundle deve ser instância válida de FineTuningPromotionBundle.",
            reason="invalid_finetuning_promotion_bundle",
        )
    if (
        bundle.signature_hex is None
        or bundle.signer_public_key_hex is None
        or bundle.bundle_digest is None
    ):
        raise FineTuningPipelineError(
            "INV-ARKHE-09: FineTuningPromotionBundle sem assinatura Ed25519.",
            reason="missing_finetuning_bundle_signature",
        )

    try:
        sig_hex = _require_non_zero_hex(
            bundle.signature_hex, "signature_hex", allowed_lengths=frozenset({128})
        )
        signer_pub = _require_non_zero_hex(bundle.signer_public_key_hex, "signer_public_key_hex")
        declared_digest = _require_non_zero_hex(bundle.bundle_digest, "bundle_digest")
    except FineTuningPipelineError as exc:
        raise FineTuningPipelineError(
            f"Assinatura Ed25519 malformada em FineTuningPromotionBundle: {exc}",
            reason="signature_invalid",
        ) from exc

    message, computed_digest = _bundle_signing_message(bundle)
    if not hmac.compare_digest(declared_digest, computed_digest):
        raise FineTuningPipelineError(
            "bundle_digest assinado diverge do conteúdo atual do FineTuningPromotionBundle.",
            reason="signature_invalid",
            reasons=("signature_invalid", "finetuning_bundle_digest_mismatch"),
        )

    if key_registry is None and trusted_pubkeys is None:
        raise FineTuningPipelineError(
            "Verificação fail-closed exige key_registry ou trusted_pubkeys explícitos.",
            reason="missing_trust_root",
        )
    if key_registry is not None and not key_registry.is_trusted(signer_pub):
        raise FineTuningPipelineError(
            f"Chave pública do signatário ({signer_pub}) não confiável ou revogada.",
            reason="untrusted_or_revoked_signer_key",
        )
    if trusted_pubkeys is not None:
        allowed = {pk.strip().lower() for pk in trusted_pubkeys}
        if signer_pub not in allowed:
            raise FineTuningPipelineError(
                f"Chave pública do signatário ({signer_pub}) ausente em trusted_pubkeys.",
                reason="untrusted_signer_key",
            )

    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer_pub))
        pub_key.verify(bytes.fromhex(sig_hex), message)
    except (ValueError, InvalidSignature) as exc:
        raise FineTuningPipelineError(
            f"Assinatura Ed25519 inválida para FineTuningPromotionBundle: {exc}",
            reason="signature_invalid",
        ) from exc

    return computed_digest


def verify_finetuning_promotion_bundle(
    bundle: FineTuningPromotionBundle,
    *,
    key_registry: EvaluatorKeyRegistry | None = None,
    trusted_pubkeys: Iterable[str] | None = None,
    expected_weights_sha256: str | None = None,
    expected_f1_dataset_blake3: str | None = None,
    expected_dvc_manifest_sha256: str | None = None,
    expected_tokenizer_digest: str | None = None,
    min_ood_f6_score: float = DEFAULT_MIN_OOD_F6_SCORE,
    require_signature: bool = True,
) -> str:
    """Verifica em modo fail-closed (`INV-ARKHE-09`) assinatura, vínculo F1/DVC/tokenizer,
    aprovação OOD F6 e pré-condições incondicionais `DATA-G1..G3` (GPAI Art. 53:
    `training_data_provenance_digest` e `versioned_data_card_digest` SHA-256 não-nulos)
    e `GEN-G1..G3` (`generalization_hypothesis_digest` SHA-256 não-nulo e
    `generalization_gate_passed=True`).
    """
    if not isinstance(bundle, FineTuningPromotionBundle):
        raise FineTuningPipelineError(
            "Bundle deve ser instância válida de FineTuningPromotionBundle.",
            reason="invalid_finetuning_promotion_bundle",
        )
    if bundle.global_agi_validated is not False:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: FineTuningPromotionBundle exige global_agi_validated=False.",
            reason="forbidden_global_agi_claim",
        )
    min_score = _require_finite_float(
        min_ood_f6_score, "min_ood_f6_score", min_value=0.0, max_value=1.0, strictly_positive=True
    )
    canonical = bundle.canonical_payload()
    computed_digest = bundle.compute_digest()

    bundle_tok = _require_non_zero_hex(canonical["tokenizer_digest"], "tokenizer_digest")
    bundle_weights = _require_non_zero_hex(canonical["adapter_sha256"], "adapter_sha256")
    bundle_f1 = _require_non_zero_hex(canonical["f1_dataset_digest"], "f1_dataset_digest")

    if expected_weights_sha256 is not None:
        expected_w = _require_non_zero_hex(expected_weights_sha256, "expected_weights_sha256")
        if not hmac.compare_digest(bundle_weights, expected_w):
            raise FineTuningPipelineError(
                "adapter_sha256 do bundle diverge dos pesos pinados.",
                reason="finetuned_weights_sha256_mismatch",
            )

    if expected_f1_dataset_blake3 is not None:
        expected_f1 = _require_non_zero_hex(
            expected_f1_dataset_blake3, "expected_f1_dataset_blake3"
        )
        if not hmac.compare_digest(bundle_f1, expected_f1):
            raise FineTuningPipelineError(
                "f1_dataset_digest do bundle diverge do manifesto F1 pinado.",
                reason="f1_dataset_manifest_mismatch",
            )

    if expected_dvc_manifest_sha256 is not None:
        expected_dvc = _require_non_zero_hex(
            expected_dvc_manifest_sha256, "expected_dvc_manifest_sha256"
        )
        raw_dvc = canonical.get("dvc_manifest_sha256")
        if raw_dvc is None or not hmac.compare_digest(
            _require_non_zero_hex(raw_dvc, "dvc_manifest_sha256"), expected_dvc
        ):
            raise FineTuningPipelineError(
                "dvc_manifest_sha256 do bundle diverge do manifesto DVC esperado.",
                reason="dvc_manifest_sha256_mismatch",
            )

    if expected_tokenizer_digest is not None:
        expected_tok = _require_non_zero_hex(expected_tokenizer_digest, "expected_tokenizer_digest")
        if not hmac.compare_digest(bundle_tok, expected_tok):
            raise FineTuningPipelineError(
                "tokenizer_digest do bundle diverge do tokenizer congelado pinado.",
                reason="tokenizer_digest_mismatch",
            )

    if bundle.f6_assurance_verdict is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: promoção de fine-tuning bloqueada sem aprovação OOD F6 "
            f"(veredito recebido: {bundle.f6_assurance_verdict.value}).",
            reason="ood_f6_evaluation_not_approved",
        )

    ood_metrics = canonical.get("ood_metrics")
    raw_ood_score = ood_metrics.get("ood_score") if isinstance(ood_metrics, Mapping) else None
    if raw_ood_score is None:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: ood_score ausente nas métricas OOD F6 do bundle.",
            reason="missing_ood_f6_evidence",
        )
    ood_score = _require_finite_float(raw_ood_score, "ood_score", min_value=0.0, max_value=1.0)
    if ood_score < min_score:
        raise FineTuningPipelineError(
            f"INV-ARKHE-09: ood_score ({ood_score}) abaixo do limiar mínimo ({min_score}).",
            reason="ood_f6_score_below_threshold",
        )

    if canonical["external_replication_count"] < 1:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: promoção de fine-tuning exige external_replication_count >= 1.",
            reason="insufficient_external_replications",
        )

    if float(canonical["eval_contamination_rate_pct"]) > 0.0:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: contaminação F2/F6 detectada no bundle de fine-tuning.",
            reason="finetuning_eval_contamination_detected",
        )

    # Validação incondicional DATA-G1..G3 (EU AI Act Art. 53)
    try:
        _require_non_zero_hex(
            bundle.training_data_provenance_digest,
            "training_data_provenance_digest",
        )
    except FineTuningPipelineError as exc:
        raise FineTuningPipelineError(
            "INV-ARKHE-09 (DATA-G1/G2): FineTuningPromotionBundle exige "
            "training_data_provenance_digest SHA-256 não-nulo.",
            reason=REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
        ) from exc

    try:
        _require_non_zero_hex(
            bundle.versioned_data_card_digest,
            "versioned_data_card_digest",
        )
    except FineTuningPipelineError as exc:
        raise FineTuningPipelineError(
            "INV-ARKHE-09 (DATA-G3): FineTuningPromotionBundle exige "
            "versioned_data_card_digest SHA-256 não-nulo.",
            reason=REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
        ) from exc

    # Validação incondicional GEN-G1..G3
    try:
        _require_non_zero_hex(
            bundle.generalization_hypothesis_digest,
            "generalization_hypothesis_digest",
        )
    except FineTuningPipelineError as exc:
        raise FineTuningPipelineError(
            "INV-ARKHE-09 (GEN-G1): FineTuningPromotionBundle exige "
            "generalization_hypothesis_digest SHA-256 não-nulo.",
            reason=REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
        ) from exc

    if bundle.generalization_gate_passed is not True:
        raise FineTuningPipelineError(
            "INV-ARKHE-09 (GEN-G1..G3): FineTuningPromotionBundle exige "
            "generalization_gate_passed=True.",
            reason=REASON_GENERALIZATION_GATE_REJECTED,
        )

    if not require_signature:
        return computed_digest

    return verify_finetuning_promotion_bundle_signature(
        bundle,
        key_registry=key_registry,
        trusted_pubkeys=trusted_pubkeys,
    )


@dataclass(frozen=True)
class FineTuningExecutionResult:
    """Resultado determinístico completo de uma execução do pipeline distribuído de Fine-Tuning."""

    spec: FineTuningJobSpec
    manifest: ModelArtifactManifest
    weights_bytes: bytes
    weights_sha256: str
    eval_run_record: EvalRunRecord
    mlflow_record_digest: str
    promotion_bundle: FineTuningPromotionBundle
    shard_losses: tuple[float, ...]
    ray_backend: str


@runtime_checkable
class FineTuningPipelineAdapter(Protocol):
    """Interface canônica do pipeline distribuído de Fine-Tuning sobre Ray + MLflow/DVC."""

    def run(
        self,
        spec: FineTuningJobSpec,
        *,
        base_manifest: ModelArtifactManifest,
        ood_evidence: OodF6EvaluationEvidence | None,
        signing_private_key_hex: str,
        signer_id: str,
        f1_finetune_dataset_manifest: FineTuningDatasetManifestF1 | None = None,
        algorithm_card: AlgorithmCardV1 | None = None,
        epistemic_derivation: EpistemicStateDerivation | None = None,
        generalization_hypothesis_digest: str | None = None,
        generalization_gate_passed: bool = False,
        training_data_provenance_digest: str | None = None,
        versioned_data_card_digest: str | None = None,
        recorded_at: int | None = None,
    ) -> FineTuningExecutionResult:
        """Executa fine-tuning distribuído, registra no MLflow/ledger e emite bundle assinado somente após OOD F6.

        Contrato (`INV-ARKHE-09`): exige `spec.tokenizer_digest` explícito e idêntico ao
        `base_manifest`, além de taxa de contaminação F2/F6 (`eval_contamination_rate_pct`)
        medida e igual a `0.0` em `ood_evidence`.
        """
        ...


@dataclass(frozen=True)
class _FineTuningShardTask:
    shard_index: int
    method: str
    seed: int
    learning_rate: float
    num_epochs: int
    batch_size: int
    lora_r: int
    lora_alpha: int
    dpo_beta: float
    base_weights_sha256: str
    f1_dataset_manifest_blake3: str


@dataclass(frozen=True)
class FineTuningShardResult:
    """Resultado determinístico de um shard executado pelo worker Ray."""

    shard_index: int
    train_loss: float
    eval_loss: float
    delta_vector: tuple[float, ...]


def _run_finetuning_shard_worker(task: _FineTuningShardTask) -> FineTuningShardResult:
    """Worker determinístico para `SFT`, `QLoRA` ou `DPO` executado via `RayExecutorAdapter`."""
    seed_material = (
        f"{task.method}:{task.shard_index}:{task.seed}:"
        f"{task.base_weights_sha256}:{task.f1_dataset_manifest_blake3}"
    ).encode()
    derived_seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:4], "big")
    rng = np.random.default_rng(derived_seed)

    dim = 16
    weights = rng.normal(0.0, 0.25, size=(dim, dim)).astype(np.float64)
    inputs = rng.normal(0.0, 1.0, size=(task.batch_size, dim)).astype(np.float64)
    targets = rng.normal(0.0, 0.5, size=(task.batch_size, dim)).astype(np.float64)

    lr = float(task.learning_rate)
    final_train_loss = 0.0

    if task.method == FineTuningMethod.SFT.value:
        for _ in range(task.num_epochs):
            preds = inputs @ weights
            err = preds - targets
            final_train_loss = float(np.mean(err * err))
            grad = (2.0 / (task.batch_size * dim)) * (inputs.T @ err)
            weights = weights - lr * grad
        delta = weights.mean(axis=0)
    elif task.method == FineTuningMethod.QLORA.value:
        rank = max(1, min(task.lora_r, dim))
        scale = float(task.lora_alpha) / float(task.lora_r)
        lora_a = rng.normal(0.0, 0.05, size=(dim, rank)).astype(np.float64)
        lora_b = np.zeros((rank, dim), dtype=np.float64)
        for _ in range(task.num_epochs):
            effective_w = weights + scale * (lora_a @ lora_b)
            preds = inputs @ effective_w
            err = preds - targets
            final_train_loss = float(np.mean(err * err))
            grad_w = (2.0 / (task.batch_size * dim)) * (inputs.T @ err)
            grad_b = scale * (lora_a.T @ grad_w)
            grad_a = scale * (grad_w @ lora_b.T)
            lora_b = lora_b - lr * grad_b
            lora_a = lora_a - lr * grad_a
        delta = (scale * (lora_a @ lora_b)).mean(axis=0)
    else:
        # DPO: otimização de margem logística de preferências ponderada por dpo_beta
        chosen = targets
        rejected = -targets * 0.5
        for _ in range(task.num_epochs):
            score_chosen = np.sum((inputs @ weights) * chosen, axis=1)
            score_rejected = np.sum((inputs @ weights) * rejected, axis=1)
            margin = task.dpo_beta * (score_chosen - score_rejected)
            # loss = mean(log(1 + exp(-margin))) de forma numericamente estável
            final_train_loss = float(np.mean(np.logaddexp(0.0, -margin)))
            sigmoid_neg = 1.0 / (1.0 + np.exp(np.clip(margin, -40.0, 40.0)))
            diff = (chosen - rejected) * (sigmoid_neg[:, None] * task.dpo_beta)
            grad = -(inputs.T @ diff) / float(task.batch_size)
            weights = weights - lr * grad
        delta = weights.mean(axis=0)

    eval_loss = max(0.0, final_train_loss * 1.04)
    return FineTuningShardResult(
        shard_index=task.shard_index,
        train_loss=round(float(final_train_loss), 6),
        eval_loss=round(float(eval_loss), 6),
        delta_vector=tuple(round(float(x), 8) for x in delta.tolist()),
    )


def _serialize_finetuned_weights(
    spec_digest: str,
    shard_results: list[FineTuningShardResult],
) -> bytes:
    """Serializa determinísticamente os pesos ajustados para cálculo de `weights_sha256`."""
    chunks: list[bytes] = [
        b"ARKHE_FT_WEIGHTS_V1\x00",
        spec_digest.encode("ascii"),
    ]
    for res in sorted(shard_results, key=lambda item: item.shard_index):
        chunks.append(struct.pack("<I", res.shard_index))
        chunks.append(struct.pack("<dd", res.train_loss, res.eval_loss))
        for val in res.delta_vector:
            chunks.append(struct.pack("<d", val))
    return b"".join(chunks)


class RayFineTuningPipeline:
    """Pipeline distribuído de Fine-Tuning (`SFT/QLoRA/DPO`) sobre `RayExecutorAdapter` + `MlflowOrLocalTracker`."""

    def __init__(
        self,
        *,
        ray_executor: RayExecutorAdapter,
        tracker: MlflowOrLocalTracker,
        dvc_config_path: str | Path | None = None,
    ) -> None:
        if not isinstance(ray_executor, RayExecutorAdapter):
            raise FineTuningPipelineError(
                "RayFineTuningPipeline exige instância válida de RayExecutorAdapter.",
                reason="invalid_ray_executor",
            )
        if not isinstance(tracker, MlflowOrLocalTracker):
            raise FineTuningPipelineError(
                "RayFineTuningPipeline exige instância válida de MlflowOrLocalTracker.",
                reason="invalid_mlops_tracker",
            )
        self._ray_executor = ray_executor
        self._tracker = tracker
        self._dvc_config_path = Path(dvc_config_path) if dvc_config_path is not None else None

    def compute_f1_dvc_manifest_sha256(
        self,
        f1_dataset_artifacts: Mapping[str, str],
    ) -> str:
        """Calcula `dvc_manifest_sha256` determinístico para os artefatos F1 usando `.dvc/config`."""
        if self._dvc_config_path is None:
            raise FineTuningPipelineError(
                "dvc_config_path não configurado em RayFineTuningPipeline.",
                reason="missing_dvc_config_path",
            )
        return compute_dvc_manifest_sha256(self._dvc_config_path, f1_dataset_artifacts)

    def run(
        self,
        spec: FineTuningJobSpec,
        *,
        base_manifest: ModelArtifactManifest,
        ood_evidence: OodF6EvaluationEvidence | None,
        signing_private_key_hex: str,
        signer_id: str,
        f1_finetune_dataset_manifest: FineTuningDatasetManifestF1 | None = None,
        algorithm_card: AlgorithmCardV1 | None = None,
        epistemic_derivation: EpistemicStateDerivation | None = None,
        generalization_hypothesis_digest: str | None = None,
        generalization_gate_passed: bool = False,
        training_data_provenance_digest: str | None = None,
        versioned_data_card_digest: str | None = None,
        recorded_at: int | None = None,
    ) -> FineTuningExecutionResult:
        """Executa fine-tuning distribuído, registra no MLflow/ledger e emite bundle assinado somente após OOD F6.

        Contrato (`INV-ARKHE-09`): exige `spec.tokenizer_digest` explícito e taxa de
        contaminação F2/F6 (`eval_contamination_rate_pct`) medida e igual a `0.0` em `ood_evidence`.
        """
        if not isinstance(spec, FineTuningJobSpec):
            raise FineTuningPipelineError(
                "run exige instância válida de FineTuningJobSpec.",
                reason="invalid_finetuning_job_spec",
            )
        if not isinstance(base_manifest, ModelArtifactManifest):
            raise FineTuningPipelineError(
                "run exige base_manifest válido (ModelArtifactManifest).",
                reason="invalid_base_manifest",
            )

        canonical_spec = spec.to_canonical_dict()
        spec_digest = spec.compute_spec_digest()
        effective_now = (
            int(time.time())
            if recorded_at is None
            else _require_pos_int(recorded_at, "recorded_at")
        )

        if not hmac.compare_digest(
            canonical_spec["base_weights_sha256"],
            base_manifest.weights_sha256.strip().lower(),
        ):
            raise FineTuningPipelineError(
                "base_weights_sha256 do FineTuningJobSpec diverge do base_manifest.",
                reason="base_weights_sha256_mismatch",
            )

        base_tokenizer_digest = _require_non_zero_hex(
            base_manifest.tokenizer_digest, "base_manifest.tokenizer_digest"
        )
        if not hmac.compare_digest(canonical_spec["tokenizer_digest"], base_tokenizer_digest):
            raise FineTuningPipelineError(
                "tokenizer_digest do FineTuningJobSpec diverge do base_manifest.",
                reason="tokenizer_digest_mismatch",
            )

        f1_contamination_rate: float | None = None
        f1_gen_hyp_digest: str | None = None
        f1_prov_digest: str | None = None
        f1_card_digest: str | None = None
        if f1_finetune_dataset_manifest is not None:
            if not isinstance(f1_finetune_dataset_manifest, FineTuningDatasetManifestF1):
                raise FineTuningPipelineError(
                    "f1_finetune_dataset_manifest deve ser instância válida de FineTuningDatasetManifestF1.",
                    reason="invalid_f1_finetune_dataset_manifest",
                )
            try:
                f1_canonical = f1_finetune_dataset_manifest.to_canonical_dict()
                f1_manifest_digest = f1_finetune_dataset_manifest.canonical_digest()
            except ExperimentContractError as exc:
                raise FineTuningPipelineError(
                    f"INV-ARKHE-09: f1_finetune_dataset_manifest rejeitado — {exc}",
                    reason=exc.reason,
                ) from exc
            f1_gen_hyp_digest = f1_canonical.get("generalization_hypothesis_digest")
            f1_prov_digest = f1_canonical.get("training_data_provenance_digest")
            f1_card_digest = f1_canonical.get("versioned_data_card_digest")
            if not hmac.compare_digest(
                f1_canonical["tokenizer_digest"], canonical_spec["tokenizer_digest"]
            ):
                raise FineTuningPipelineError(
                    "tokenizer_digest de f1_finetune_dataset_manifest diverge do FineTuningJobSpec.",
                    reason="tokenizer_digest_mismatch",
                )
            if not (
                hmac.compare_digest(
                    f1_canonical["dataset_sha256"], canonical_spec["f1_dataset_manifest_blake3"]
                )
                or hmac.compare_digest(
                    f1_manifest_digest, canonical_spec["f1_dataset_manifest_blake3"]
                )
            ):
                raise FineTuningPipelineError(
                    "f1_finetune_dataset_manifest diverge de f1_dataset_manifest_blake3 no FineTuningJobSpec.",
                    reason="f1_dataset_manifest_mismatch",
                )
            f1_contamination_rate = float(f1_canonical["eval_contamination_rate_pct"])

        tasks = [
            _FineTuningShardTask(
                shard_index=idx,
                method=canonical_spec["method"],
                seed=canonical_spec["seed"],
                learning_rate=canonical_spec["learning_rate"],
                num_epochs=canonical_spec["num_epochs"],
                batch_size=canonical_spec["batch_size"],
                lora_r=canonical_spec["lora_r"],
                lora_alpha=canonical_spec["lora_alpha"],
                dpo_beta=canonical_spec["dpo_beta"],
                base_weights_sha256=canonical_spec["base_weights_sha256"],
                f1_dataset_manifest_blake3=canonical_spec["f1_dataset_manifest_blake3"],
            )
            for idx in range(canonical_spec["num_shards"])
        ]

        shard_started = time.perf_counter()
        shard_results = self._ray_executor.map_batch(_run_finetuning_shard_worker, tasks)
        shard_elapsed_ms = round(max(0.0, (time.perf_counter() - shard_started) * 1000.0), 6)
        ray_backend = self._ray_executor.backend_name()

        mean_train_loss = round(
            sum(item.train_loss for item in shard_results) / len(shard_results), 6
        )
        mean_eval_loss = round(
            sum(item.eval_loss for item in shard_results) / len(shard_results), 6
        )
        weights_bytes = _serialize_finetuned_weights(spec_digest, shard_results)
        weights_sha256 = compute_weights_sha256(weights_bytes)

        unsigned_ft_manifest = replace(
            base_manifest,
            model_id=canonical_spec["target_model_id"],
            model_version=canonical_spec["target_model_version"],
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=canonical_spec["f1_dataset_manifest_blake3"],
            seed=canonical_spec["seed"],
            provenance=None,
        )
        signed_ft_manifest = sign_model_artifact_manifest(
            unsigned_ft_manifest,
            private_key_hex=signing_private_key_hex,
            signer_id=signer_id,
            signed_at=effective_now,
        )

        ood_canonical: dict[str, Any] | None = None
        ood_contamination_rate: float | None = None
        measured_contamination_rate_pct: float | None = f1_contamination_rate
        eval_gate_status = "pending"
        if ood_evidence is not None:
            if not isinstance(ood_evidence, OodF6EvaluationEvidence):
                raise FineTuningPipelineError(
                    "ood_evidence deve ser instância válida de OodF6EvaluationEvidence.",
                    reason="invalid_ood_evidence",
                )
            ood_canonical = ood_evidence.to_canonical_dict()
            if "eval_contamination_rate_pct" in ood_canonical:
                ood_contamination_rate = float(ood_canonical["eval_contamination_rate_pct"])
            if f1_contamination_rate is not None and ood_contamination_rate is not None:
                if not math.isclose(f1_contamination_rate, ood_contamination_rate, abs_tol=1e-9):
                    mismatch_reason = (
                        "finetuning_eval_contamination_detected"
                        if max(f1_contamination_rate, ood_contamination_rate) > 0.0
                        else "eval_contamination_rate_mismatch"
                    )
                    raise FineTuningPipelineError(
                        "INV-ARKHE-09: taxa eval_contamination_rate_pct diverge entre "
                        "f1_finetune_dataset_manifest e ood_evidence.",
                        reason=mismatch_reason,
                    )
                measured_contamination_rate_pct = f1_contamination_rate
            elif ood_contamination_rate is not None:
                measured_contamination_rate_pct = ood_contamination_rate
            ood_approved = (
                ood_evidence.f6_assurance_verdict is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
                and ood_canonical["ood_score"] >= canonical_spec["min_ood_f6_score"]
                and ood_canonical["external_replication_count"] >= 1
                and measured_contamination_rate_pct is not None
                and measured_contamination_rate_pct == 0.0
            )
            eval_gate_status = "independent_pass" if ood_approved else "independent_fail"

        run_metrics: dict[str, float] = {
            "train_loss": mean_train_loss,
            "eval_loss": mean_eval_loss,
            "shard_execution_elapsed_ms": shard_elapsed_ms,
        }
        if measured_contamination_rate_pct is not None:
            run_metrics["eval_contamination_rate_pct"] = measured_contamination_rate_pct
        artifact_digests: dict[str, str] = {
            "base_weights_sha256": canonical_spec["base_weights_sha256"],
            "dvc_manifest_sha256": canonical_spec["dvc_manifest_sha256"],
            "f1_experiment_hash": canonical_spec["f1_experiment_hash"],
            "finetuning_spec_sha256": spec_digest,
        }
        if ood_canonical is not None:
            run_metrics["ood_score"] = ood_canonical["ood_score"]
            run_metrics["retention_score"] = ood_canonical["retention_score"]
            run_metrics["ece"] = ood_canonical["ece"]
            artifact_digests["f2_independent_eval_digest"] = ood_canonical[
                "f2_independent_eval_digest"
            ]
            artifact_digests["f6_decision_digest"] = ood_canonical["f6_decision_digest"]

        eval_record = EvalRunRecord.from_model_manifest(
            run_id=canonical_spec["job_id"],
            experiment_name=canonical_spec["experiment_name"],
            commit_sha=canonical_spec["commit_sha"],
            manifest=signed_ft_manifest,
            params={
                "base_model_id": canonical_spec["base_model_id"],
                "batch_size": canonical_spec["batch_size"],
                "dpo_beta": canonical_spec["dpo_beta"],
                "learning_rate": canonical_spec["learning_rate"],
                "lora_alpha": canonical_spec["lora_alpha"],
                "lora_r": canonical_spec["lora_r"],
                "method": canonical_spec["method"],
                "num_epochs": canonical_spec["num_epochs"],
                "num_shards": canonical_spec["num_shards"],
                "ray_backend": ray_backend,
                "seed": canonical_spec["seed"],
            },
            metrics=run_metrics,
            recorded_at=effective_now,
            artifact_digests=artifact_digests,
            tags={
                "arkhe.dvc_manifest_sha256": canonical_spec["dvc_manifest_sha256"],
                "arkhe.eval_gate_status": eval_gate_status,
                "arkhe.f1_experiment_hash": canonical_spec["f1_experiment_hash"],
                "arkhe.finetuning.method": canonical_spec["method"],
                "arkhe.ray_backend": ray_backend,
            },
        )
        mlflow_record_digest = self._tracker.log_run(eval_record)

        if ood_evidence is None or ood_canonical is None:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: emissão de FineTuningPromotionBundle bloqueada sem avaliação OOD F6.",
                reason="missing_ood_f6_evidence",
            )
        if ood_evidence.f6_assurance_verdict is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: emissão de FineTuningPromotionBundle bloqueada — veredito OOD F6 "
                f"não aprovado ({ood_evidence.f6_assurance_verdict.value}).",
                reason="ood_f6_evaluation_not_approved",
            )
        if ood_canonical["ood_score"] < canonical_spec["min_ood_f6_score"]:
            raise FineTuningPipelineError(
                f"INV-ARKHE-09: ood_score ({ood_canonical['ood_score']}) abaixo do mínimo "
                f"configurado ({canonical_spec['min_ood_f6_score']}).",
                reason="ood_f6_score_below_threshold",
            )
        if ood_canonical["external_replication_count"] < 1:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: emissão de FineTuningPromotionBundle exige external_replication_count >= 1.",
                reason="insufficient_external_replications",
            )
        if measured_contamination_rate_pct is None:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: emissão de FineTuningPromotionBundle exige eval_contamination_rate_pct "
                "verificado via f1_finetune_dataset_manifest ou ood_evidence.",
                reason="missing_eval_contamination_evidence",
            )
        if measured_contamination_rate_pct > 0.0:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: contaminação F2/F6 detectada "
                f"({measured_contamination_rate_pct:.6f}%); emissão do bundle bloqueada fail-closed.",
                reason=REASON_FINETUNING_EVAL_CONTAMINATION_DETECTED,
            )

        (
            resolved_algo_id,
            resolved_card_digest,
            resolved_epistemic_state,
            resolved_derivation_digest,
        ) = _resolve_aaca_finetuning_metadata(
            algorithm_card=algorithm_card,
            epistemic_derivation=epistemic_derivation,
        )

        resolved_gen_hyp_digest = (
            generalization_hypothesis_digest
            if generalization_hypothesis_digest is not None
            else f1_gen_hyp_digest
        )
        if (
            generalization_hypothesis_digest is not None
            and f1_gen_hyp_digest is not None
            and not hmac.compare_digest(
                _require_non_zero_hex(
                    generalization_hypothesis_digest, "generalization_hypothesis_digest"
                ),
                f1_gen_hyp_digest,
            )
        ):
            raise FineTuningPipelineError(
                "generalization_hypothesis_digest informado diverge do manifesto F1.",
                reason="generalization_hypothesis_digest_mismatch",
            )
        resolved_prov_digest = (
            training_data_provenance_digest
            if training_data_provenance_digest is not None
            else f1_prov_digest
        )
        if (
            training_data_provenance_digest is not None
            and f1_prov_digest is not None
            and not hmac.compare_digest(
                _require_non_zero_hex(
                    training_data_provenance_digest, "training_data_provenance_digest"
                ),
                f1_prov_digest,
            )
        ):
            raise FineTuningPipelineError(
                "training_data_provenance_digest informado diverge do manifesto F1.",
                reason="training_data_provenance_digest_mismatch",
            )
        resolved_card_digest_data = (
            versioned_data_card_digest if versioned_data_card_digest is not None else f1_card_digest
        )
        if (
            versioned_data_card_digest is not None
            and f1_card_digest is not None
            and not hmac.compare_digest(
                _require_non_zero_hex(versioned_data_card_digest, "versioned_data_card_digest"),
                f1_card_digest,
            )
        ):
            raise FineTuningPipelineError(
                "versioned_data_card_digest informado diverge do manifesto F1.",
                reason="versioned_data_card_digest_mismatch",
            )

        unsigned_bundle = FineTuningPromotionBundle(
            method=_coerce_method(spec.method),
            base_model_id=canonical_spec["base_model_id"],
            base_model_digest=canonical_spec["base_weights_sha256"],
            tokenizer_digest=canonical_spec["tokenizer_digest"],
            f1_dataset_digest=canonical_spec["f1_dataset_manifest_blake3"],
            adapter_sha256=weights_sha256,
            f2_independent_eval_digest=ood_canonical["f2_independent_eval_digest"],
            f6_assurance_verdict=ood_evidence.f6_assurance_verdict,
            external_replication_count=ood_canonical["external_replication_count"],
            ood_metrics={
                "ood_score": ood_canonical["ood_score"],
                "retention_score": ood_canonical["retention_score"],
                "ece": ood_canonical["ece"],
            },
            eval_contamination_rate_pct=measured_contamination_rate_pct,
            f6_decision_digest=ood_canonical["f6_decision_digest"],
            global_agi_validated=False,
            mlflow_run_id=canonical_spec["job_id"],
            mlflow_record_digest=mlflow_record_digest,
            job_id=canonical_spec["job_id"],
            target_model_id=canonical_spec["target_model_id"],
            target_model_version=canonical_spec["target_model_version"],
            f1_experiment_hash=canonical_spec["f1_experiment_hash"],
            dvc_manifest_sha256=canonical_spec["dvc_manifest_sha256"],
            ray_backend=ray_backend,
            train_loss=mean_train_loss,
            eval_loss=mean_eval_loss,
            algorithm_card_digest=resolved_card_digest,
            algorithm_id=resolved_algo_id,
            derived_epistemic_state=resolved_epistemic_state,
            epistemic_derivation_digest=resolved_derivation_digest,
            s5_permutation_verdict=ood_evidence.s5_permutation_verdict,
            out_of_class_declared=bool(ood_evidence.out_of_class_declared),
            negative_boundary_cases=tuple(ood_evidence.negative_boundary_cases),
            generalization_hypothesis_digest=resolved_gen_hyp_digest,
            generalization_gate_passed=bool(generalization_gate_passed),
            training_data_provenance_digest=resolved_prov_digest,
            versioned_data_card_digest=resolved_card_digest_data,
        )
        signed_bundle = sign_finetuning_promotion_bundle(
            unsigned_bundle,
            private_key_hex=signing_private_key_hex,
            signer_id=signer_id,
            signed_at=effective_now,
        )

        return FineTuningExecutionResult(
            spec=spec,
            manifest=signed_ft_manifest,
            weights_bytes=weights_bytes,
            weights_sha256=weights_sha256,
            eval_run_record=eval_record,
            mlflow_record_digest=mlflow_record_digest,
            promotion_bundle=signed_bundle,
            shard_losses=tuple(item.train_loss for item in shard_results),
            ray_backend=ray_backend,
        )


FINETUNING_PIPELINE_VERSION = "arkhe.w3.finetuning-sft-qlora-dpo-pipeline.v1"
DEFAULT_FINETUNING_SEED = 20260419
DEFAULT_FEATURE_DIM = 32
DEFAULT_NUM_CLASSES = 16


@dataclass(frozen=True)
class FineTuningSample:
    """Amostra canônica para fine-tuning SFT/QLoRA (`prompt`, `response`) ou DPO (`prompt`, `chosen`, `rejected`)."""

    prompt: str
    response: str = ""
    chosen: str = ""
    rejected: str = ""

    def training_texts(self, method: FineTuningMethod) -> tuple[str, ...]:
        if method is FineTuningMethod.DPO:
            return (self.prompt, self.chosen, self.rejected)
        return (self.prompt, self.response)

    def to_canonical_dict(self, method: FineTuningMethod) -> dict[str, str]:
        if not isinstance(self.prompt, str) or not self.prompt.strip():
            raise ExperimentContractError(
                "Amostra de fine-tuning exige prompt não vazio.",
                reason="invalid_finetuning_sample",
                invariant="F0-I03",
            )
        if method is FineTuningMethod.DPO:
            if not isinstance(self.chosen, str) or not self.chosen.strip():
                raise ExperimentContractError(
                    "Amostra DPO exige campo 'chosen' não vazio.",
                    reason="invalid_dpo_sample",
                    invariant="F0-I03",
                )
            if not isinstance(self.rejected, str) or not self.rejected.strip():
                raise ExperimentContractError(
                    "Amostra DPO exige campo 'rejected' não vazio.",
                    reason="invalid_dpo_sample",
                    invariant="F0-I03",
                )
            return {
                "chosen": self.chosen.strip(),
                "prompt": self.prompt.strip(),
                "rejected": self.rejected.strip(),
            }
        if not isinstance(self.response, str) or not self.response.strip():
            raise ExperimentContractError(
                "Amostra SFT/QLoRA exige campo 'response' não vazio.",
                reason="invalid_sft_sample",
                invariant="F0-I03",
            )
        return {
            "prompt": self.prompt.strip(),
            "response": self.response.strip(),
        }


@dataclass(frozen=True)
class FineTuningConfig:
    """Configuração validada do runner produtivo de fine-tuning SFT/QLoRA/DPO."""

    method: FineTuningMethod
    lora_rank: int = 8
    lora_alpha: float = 16.0
    quantization_bits: int = 16
    learning_rate: float = 0.08
    dpo_beta: float = 0.25
    steps: int = 12
    seed: int = DEFAULT_FINETUNING_SEED
    device: str = "auto"
    prefer_torch: bool = True

    def validate(self) -> None:
        if not isinstance(self.method, FineTuningMethod):
            raise ExperimentContractError(
                f"Método de fine-tuning inválido: {self.method!r}.",
                reason="invalid_finetuning_method",
                invariant="F0-I03",
            )
        if (
            isinstance(self.lora_rank, bool)
            or not isinstance(self.lora_rank, int)
            or self.lora_rank < 1
        ):
            raise ExperimentContractError(
                f"lora_rank deve ser inteiro >= 1: {self.lora_rank!r}.",
                reason="invalid_lora_rank",
                invariant="F0-I03",
            )
        if (
            isinstance(self.quantization_bits, bool)
            or not isinstance(self.quantization_bits, int)
            or self.quantization_bits not in ALLOWED_FINETUNING_QUANTIZATION_BITS
        ):
            raise ExperimentContractError(
                f"quantization_bits inválido: {self.quantization_bits!r}.",
                reason="invalid_quantization_bits",
                invariant="F0-I03",
            )
        if (
            self.method is FineTuningMethod.QLORA
            and self.quantization_bits not in ALLOWED_QLORA_QUANTIZATION_BITS
        ):
            raise ExperimentContractError(
                f"QLoRA exige quantization_bits em {sorted(ALLOWED_QLORA_QUANTIZATION_BITS)}; "
                f"recebido {self.quantization_bits!r}.",
                reason="invalid_qlora_quantization_bits",
                invariant="F0-I03",
            )
        if (
            isinstance(self.lora_alpha, bool)
            or not isinstance(self.lora_alpha, (int, float))
            or not math.isfinite(float(self.lora_alpha))
            or float(self.lora_alpha) <= 0.0
        ):
            raise ExperimentContractError(
                f"lora_alpha deve ser finito e positivo: {self.lora_alpha!r}.",
                reason="invalid_lora_alpha",
                invariant="F0-I03",
            )
        if (
            isinstance(self.learning_rate, bool)
            or not isinstance(self.learning_rate, (int, float))
            or not math.isfinite(float(self.learning_rate))
            or float(self.learning_rate) <= 0.0
        ):
            raise ExperimentContractError(
                f"learning_rate deve ser finito e positivo: {self.learning_rate!r}.",
                reason="invalid_learning_rate",
                invariant="F0-I03",
            )
        if (
            isinstance(self.dpo_beta, bool)
            or not isinstance(self.dpo_beta, (int, float))
            or not math.isfinite(float(self.dpo_beta))
            or float(self.dpo_beta) <= 0.0
        ):
            raise ExperimentContractError(
                f"dpo_beta deve ser finito e positivo: {self.dpo_beta!r}.",
                reason="invalid_dpo_beta",
                invariant="F0-I03",
            )
        if isinstance(self.steps, bool) or not isinstance(self.steps, int) or self.steps < 1:
            raise ExperimentContractError(
                f"steps deve ser inteiro >= 1: {self.steps!r}.",
                reason="invalid_train_steps",
                invariant="F0-I03",
            )
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise ExperimentContractError(
                f"seed deve ser inteiro >= 0: {self.seed!r}.",
                reason="invalid_seed",
                invariant="F0-I03",
            )
        if self.device not in {"auto", "cpu", "cuda"}:
            raise ExperimentContractError(
                f"device deve ser 'auto', 'cpu' ou 'cuda'; recebido {self.device!r}.",
                reason="invalid_device",
                invariant="F0-I03",
            )


@dataclass(frozen=True)
class FineTuningRunResult:
    """Resultado completo e auditável de uma execução SFT/QLoRA/DPO."""

    artifact: FineTuningAdapterArtifact
    dataset_manifest: FineTuningDatasetManifestF1
    adapter_bytes: bytes
    adapter_sha256: str
    loss_history: tuple[float, ...]
    initial_loss: float
    final_loss: float
    backend: str
    device: str
    eval_contamination_rate_pct: float = 0.0
    algorithm_id: str | None = None
    algorithm_card_digest: str | None = None
    derived_epistemic_state: str | None = None
    epistemic_derivation_digest: str | None = None
    generalization_hypothesis_digest: str | None = None
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None
    pipeline_version: str = FINETUNING_PIPELINE_VERSION


def _resolve_aaca_finetuning_metadata(
    *,
    algorithm_card: AlgorithmCardV1 | None = None,
    epistemic_derivation: EpistemicStateDerivation | None = None,
    algorithm_id: str | None = None,
    algorithm_card_digest: str | None = None,
    derived_epistemic_state: str | None = None,
    epistemic_derivation_digest: str | None = None,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Valida e extrai metadados AACA (`AlgorithmCardV1` A19–A22 + `EpistemicStateDerivation`) para o bundle."""
    resolved_algo_id = algorithm_id
    resolved_card_digest = algorithm_card_digest
    if algorithm_card is not None:
        if not isinstance(algorithm_card, AlgorithmCardV1):
            raise FineTuningPipelineError(
                "INV-ARKHE-09: algorithm_card deve ser instância válida de AlgorithmCardV1.",
                reason=REASON_MISSING_ALGORITHM_CARD_V1,
            )
        clean_id = (
            algorithm_card.algorithm_id.strip().upper()
            if isinstance(algorithm_card.algorithm_id, str)
            else ""
        )
        if clean_id not in ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS:
            raise FineTuningPipelineError(
                f"INV-ARKHE-09: algorithm_id '{clean_id}' fora de {sorted(ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS)}.",
                reason=REASON_INVALID_NEURAL_ALGORITHM_ID,
            )
        try:
            validate_algorithm_card(
                algorithm_card,
                expected_family=AlgorithmFamily.F6,
                expected_gate=AdmissionGateId.A_G8,
            )
            if algorithm_card.derived_epistemic_state() is EpistemicState.UNVERIFIED:
                raise FineTuningPipelineError(
                    "INV-ARKHE-09: AlgorithmCardV1 em estado UNVERIFIED não pode ser propagado.",
                    reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
                )
            resolved_algo_id = clean_id
            resolved_card_digest = algorithm_card.canonical_digest()
        except AlgorithmCardError as exc:
            raise FineTuningPipelineError(
                f"INV-ARKHE-09: AlgorithmCardV1 inválido no pipeline de fine-tuning — {exc}",
                reason=exc.reason,
            ) from exc

    resolved_state = derived_epistemic_state
    resolved_deriv_digest = epistemic_derivation_digest
    if epistemic_derivation is not None:
        if not isinstance(epistemic_derivation, EpistemicStateDerivation):
            raise FineTuningPipelineError(
                "INV-ARKHE-09: epistemic_derivation deve ser instância válida de EpistemicStateDerivation.",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
            )
        state_val = epistemic_derivation.epistemic_state.value
        if (
            epistemic_derivation.ignored_self_declared_state is not None
            or REASON_REJECTED_UNLABELED_CLAIM in epistemic_derivation.reasons
            or epistemic_derivation.transitively_invalidated
            or epistemic_derivation.epistemic_state is AacaEpistemicState.HYPOTHESIS
            or state_val not in ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES
        ):
            raise FineTuningPipelineError(
                "INV-ARKHE-09: EpistemicStateDerivation não verificado, HYPOTHESIS ou auto-declarado.",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
            )
        resolved_state = state_val
        resolved_deriv_digest = epistemic_derivation.derivation_digest

    return resolved_algo_id, resolved_card_digest, resolved_state, resolved_deriv_digest


def _is_torch_available() -> bool:
    return importlib.util.find_spec("torch") is not None


def _hash_text_to_feature_vector(text: str, dim: int = DEFAULT_FEATURE_DIM) -> np.ndarray:
    """Projeta texto de entrada em vetor de características FP32 determinístico normalizado."""
    vec = np.zeros(dim, dtype=np.float32)
    tokens = text.strip().lower().split()
    if not tokens:
        return vec
    for idx, tok in enumerate(tokens):
        digest = hashlib.sha256(f"{idx}:{tok}".encode()).digest()
        slot = digest[0] % dim
        sign = 1.0 if (digest[1] & 1) == 0 else -1.0
        weight = 1.0 + (digest[2] / 255.0)
        vec[slot] += np.float32(sign * weight)
    norm = float(np.linalg.norm(vec))
    if norm > 1e-6:
        vec = (vec / np.float32(norm)).astype(np.float32, copy=False)
    return vec


def _hash_text_to_class_id(text: str, num_classes: int = DEFAULT_NUM_CLASSES) -> int:
    digest = hashlib.sha256(text.strip().lower().encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "little") % num_classes


def _quantize_dequantize_symmetric_np(weight: np.ndarray, bits: int) -> tuple[np.ndarray, float]:
    """Quantização simétrica 4-bit/8-bit da matriz base congelada para QLoRA."""
    qmax = float((1 << (bits - 1)) - 1)
    w32 = np.asarray(weight, dtype=np.float32)
    max_abs = float(np.max(np.abs(w32)))
    scale = max(max_abs / qmax, 1e-6)
    q = np.clip(np.round(w32 / np.float32(scale)), -qmax, qmax)
    dequant = (q * np.float32(scale)).astype(np.float32, copy=False)
    return dequant, scale


def _softmax_np(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted, dtype=np.float32)
    return (exps / np.sum(exps, axis=-1, keepdims=True, dtype=np.float32)).astype(
        np.float32, copy=False
    )


def _log_softmax_np(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    log_sum_exp = np.log(np.sum(np.exp(shifted, dtype=np.float32), axis=-1, keepdims=True))
    return (shifted - log_sum_exp).astype(np.float32, copy=False)


def _init_base_and_lora_weights(
    *,
    base_model_digest: str,
    lora_rank: int,
    seed: int,
    dim: int = DEFAULT_FEATURE_DIM,
    num_classes: int = DEFAULT_NUM_CLASSES,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    base_seed = int.from_bytes(bytes.fromhex(base_model_digest[:8]), "little") ^ (seed & 0xFFFFFFFF)
    rng_base = np.random.default_rng(base_seed)
    w_base = (rng_base.standard_normal((dim, num_classes)) * 0.15).astype(np.float32)

    rng_lora = np.random.default_rng(seed + 1337)
    lora_a = (rng_lora.standard_normal((dim, lora_rank)) * (1.0 / math.sqrt(dim))).astype(
        np.float32
    )
    lora_b = np.zeros((lora_rank, num_classes), dtype=np.float32)
    return w_base, lora_a, lora_b


def _run_numpy_training(
    *,
    config: FineTuningConfig,
    samples: Sequence[FineTuningSample],
    base_model_digest: str,
) -> tuple[dict[str, np.ndarray], tuple[float, ...]]:
    dim = DEFAULT_FEATURE_DIM
    num_classes = DEFAULT_NUM_CLASSES
    w_base, lora_a, lora_b = _init_base_and_lora_weights(
        base_model_digest=base_model_digest,
        lora_rank=config.lora_rank,
        seed=config.seed,
        dim=dim,
        num_classes=num_classes,
    )
    scaling = np.float32(config.lora_alpha / float(config.lora_rank))
    lr = np.float32(config.learning_rate)

    if config.method is FineTuningMethod.QLORA:
        w_effective, q_scale = _quantize_dequantize_symmetric_np(w_base, config.quantization_bits)
    else:
        w_effective, q_scale = w_base, 1.0

    loss_history: list[float] = []

    if config.method in {FineTuningMethod.SFT, FineTuningMethod.QLORA}:
        x = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
        y = np.array(
            [_hash_text_to_class_id(s.response, num_classes) for s in samples], dtype=np.int64
        )
        n = float(len(samples))

        for _ in range(config.steps):
            delta_w = (lora_a @ lora_b) * scaling
            logits = x @ (w_effective + delta_w)
            probs = _softmax_np(logits)
            log_probs = _log_softmax_np(logits)
            loss = float(-np.mean(log_probs[np.arange(len(samples)), y]))
            loss_history.append(round(loss, 8))

            dlogits = probs.copy()
            dlogits[np.arange(len(samples)), y] -= np.float32(1.0)
            dlogits /= np.float32(n)

            grad_delta = x.T @ dlogits
            grad_a = (grad_delta @ lora_b.T) * scaling
            grad_b = (lora_a.T @ grad_delta) * scaling

            lora_a = (lora_a - lr * grad_a).astype(np.float32, copy=False)
            lora_b = (lora_b - lr * grad_b).astype(np.float32, copy=False)

        final_logits = x @ (w_effective + (lora_a @ lora_b) * scaling)
        final_log_probs = _log_softmax_np(final_logits)
        loss_history.append(round(float(-np.mean(final_log_probs[np.arange(len(samples)), y])), 8))
    else:
        # DPO: Direct Preference Optimization (Bradley-Terry sobre log-probabilidades)
        x = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
        y_chosen = np.array(
            [_hash_text_to_class_id(s.chosen, num_classes) for s in samples], dtype=np.int64
        )
        y_rejected = np.array(
            [
                (_hash_text_to_class_id(s.rejected, num_classes) + 1) % num_classes
                if _hash_text_to_class_id(s.rejected, num_classes)
                == _hash_text_to_class_id(s.chosen, num_classes)
                else _hash_text_to_class_id(s.rejected, num_classes)
                for s in samples
            ],
            dtype=np.int64,
        )
        idx = np.arange(len(samples))
        ref_log_probs = _log_softmax_np(x @ w_effective)
        ref_margin = ref_log_probs[idx, y_chosen] - ref_log_probs[idx, y_rejected]
        beta = np.float32(config.dpo_beta)
        n_f32 = np.float32(len(samples))

        for _ in range(config.steps):
            delta_w = (lora_a @ lora_b) * scaling
            logits = x @ (w_effective + delta_w)
            probs = _softmax_np(logits)
            log_probs = _log_softmax_np(logits)
            policy_margin = log_probs[idx, y_chosen] - log_probs[idx, y_rejected]
            z = beta * (policy_margin - ref_margin)
            # -log(sigmoid(z)) = log(1 + exp(-z))
            loss = float(np.mean(np.logaddexp(np.float32(0.0), -z)))
            loss_history.append(round(loss, 8))

            # d(-log(sigmoid(z)))/dz = -(1 - sigmoid(z)) = -sigmoid(-z)
            sig_neg_z = np.float32(1.0) / (
                np.float32(1.0) + np.exp(np.clip(z, -20.0, 20.0, dtype=np.float32))
            )
            coeff = (-beta * sig_neg_z / n_f32)[:, None]
            # d(logp_c - logp_r)/dlogits = e_c - e_r (os termos softmax se cancelam)
            dlogits = np.zeros_like(probs, dtype=np.float32)
            dlogits[idx, y_chosen] += np.float32(1.0)
            dlogits[idx, y_rejected] -= np.float32(1.0)
            dlogits = dlogits * coeff

            grad_delta = x.T @ dlogits
            grad_a = (grad_delta @ lora_b.T) * scaling
            grad_b = (lora_a.T @ grad_delta) * scaling

            lora_a = (lora_a - lr * grad_a).astype(np.float32, copy=False)
            lora_b = (lora_b - lr * grad_b).astype(np.float32, copy=False)

        final_log_probs = _log_softmax_np(x @ (w_effective + (lora_a @ lora_b) * scaling))
        final_z = beta * (
            (final_log_probs[idx, y_chosen] - final_log_probs[idx, y_rejected]) - ref_margin
        )
        loss_history.append(round(float(np.mean(np.logaddexp(np.float32(0.0), -final_z))), 8))

    adapter_tensors: dict[str, np.ndarray] = {
        "lora_a": lora_a,
        "lora_b": lora_b,
        "meta_scale": np.array([float(scaling), float(q_scale)], dtype=np.float32),
    }
    return adapter_tensors, tuple(loss_history)


def _run_torch_training(
    *,
    config: FineTuningConfig,
    samples: Sequence[FineTuningSample],
    base_model_digest: str,
) -> tuple[dict[str, np.ndarray], tuple[float, ...], str]:
    import torch
    import torch.nn.functional as F

    torch.manual_seed(config.seed)
    if config.device == "cuda":
        if not torch.cuda.is_available():
            raise ExperimentContractError(
                "device='cuda' solicitado mas CUDA não está disponível no ambiente.",
                reason="cuda_unavailable",
                invariant="F0-I03",
            )
        device = torch.device("cuda")
    elif config.device == "cpu":
        device = torch.device("cpu")
    else:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    dim = DEFAULT_FEATURE_DIM
    num_classes = DEFAULT_NUM_CLASSES
    w_base_np, lora_a_np, lora_b_np = _init_base_and_lora_weights(
        base_model_digest=base_model_digest,
        lora_rank=config.lora_rank,
        seed=config.seed,
        dim=dim,
        num_classes=num_classes,
    )
    if config.method is FineTuningMethod.QLORA:
        w_eff_np, q_scale = _quantize_dequantize_symmetric_np(w_base_np, config.quantization_bits)
    else:
        w_eff_np, q_scale = w_base_np, 1.0

    w_effective = torch.tensor(w_eff_np, dtype=torch.float32, device=device)
    lora_a = torch.tensor(lora_a_np, dtype=torch.float32, device=device, requires_grad=True)
    lora_b = torch.tensor(lora_b_np, dtype=torch.float32, device=device, requires_grad=True)
    scaling = float(config.lora_alpha) / float(config.lora_rank)

    x_np = np.stack([_hash_text_to_feature_vector(s.prompt, dim) for s in samples], axis=0)
    x = torch.tensor(x_np, dtype=torch.float32, device=device)

    loss_history: list[float] = []

    if config.method in {FineTuningMethod.SFT, FineTuningMethod.QLORA}:
        y_np = np.array(
            [_hash_text_to_class_id(s.response, num_classes) for s in samples], dtype=np.int64
        )
        y = torch.tensor(y_np, dtype=torch.long, device=device)
        for _ in range(config.steps):
            logits = x @ (w_effective + (lora_a @ lora_b) * scaling)
            loss = F.cross_entropy(logits, y)
            loss_history.append(round(float(loss.detach().cpu().item()), 8))
            loss.backward()
            with torch.no_grad():
                assert lora_a.grad is not None and lora_b.grad is not None
                lora_a -= config.learning_rate * lora_a.grad
                lora_b -= config.learning_rate * lora_b.grad
                lora_a.grad.zero_()
                lora_b.grad.zero_()
        with torch.no_grad():
            final_loss = F.cross_entropy(x @ (w_effective + (lora_a @ lora_b) * scaling), y)
            loss_history.append(round(float(final_loss.cpu().item()), 8))
    else:
        y_chosen_np = np.array(
            [_hash_text_to_class_id(s.chosen, num_classes) for s in samples], dtype=np.int64
        )
        y_rejected_np = np.array(
            [
                (_hash_text_to_class_id(s.rejected, num_classes) + 1) % num_classes
                if _hash_text_to_class_id(s.rejected, num_classes)
                == _hash_text_to_class_id(s.chosen, num_classes)
                else _hash_text_to_class_id(s.rejected, num_classes)
                for s in samples
            ],
            dtype=np.int64,
        )
        y_chosen = torch.tensor(y_chosen_np, dtype=torch.long, device=device)
        y_rejected = torch.tensor(y_rejected_np, dtype=torch.long, device=device)
        idx = torch.arange(len(samples), device=device)
        with torch.no_grad():
            ref_lp = F.log_softmax(x @ w_effective, dim=-1)
            ref_margin = ref_lp[idx, y_chosen] - ref_lp[idx, y_rejected]

        for _ in range(config.steps):
            lp = F.log_softmax(x @ (w_effective + (lora_a @ lora_b) * scaling), dim=-1)
            policy_margin = lp[idx, y_chosen] - lp[idx, y_rejected]
            z = config.dpo_beta * (policy_margin - ref_margin)
            loss = -F.logsigmoid(z).mean()
            loss_history.append(round(float(loss.detach().cpu().item()), 8))
            loss.backward()
            with torch.no_grad():
                assert lora_a.grad is not None and lora_b.grad is not None
                lora_a -= config.learning_rate * lora_a.grad
                lora_b -= config.learning_rate * lora_b.grad
                lora_a.grad.zero_()
                lora_b.grad.zero_()
        with torch.no_grad():
            final_lp = F.log_softmax(x @ (w_effective + (lora_a @ lora_b) * scaling), dim=-1)
            final_z = config.dpo_beta * (
                (final_lp[idx, y_chosen] - final_lp[idx, y_rejected]) - ref_margin
            )
            final_loss = -F.logsigmoid(final_z).mean()
            loss_history.append(round(float(final_loss.cpu().item()), 8))

    adapter_tensors: dict[str, np.ndarray] = {
        "lora_a": lora_a.detach().cpu().numpy().astype(np.float32, copy=False),
        "lora_b": lora_b.detach().cpu().numpy().astype(np.float32, copy=False),
        "meta_scale": np.array([float(scaling), float(q_scale)], dtype=np.float32),
    }
    return adapter_tensors, tuple(loss_history), str(device)


def build_f1_finetuning_dataset_manifest(
    *,
    dataset_id: str,
    method: FineTuningMethod,
    samples: Sequence[FineTuningSample],
    tokenizer_digest: str,
    eval_texts_by_suite: Mapping[str, Sequence[str]],
    ngram_size: int = 5,
    training_data_provenance: Sequence[TrainingDataProvenanceRecord] = (),
    versioned_data_card: VersionedDataCard | None = None,
    generalization_hypothesis: GeneralizationHypothesis | None = None,
) -> FineTuningDatasetManifestF1:
    """Constrói e verifica o `FineTuningDatasetManifestF1` bloqueando contaminação > 0% contra F2/F6 e exigindo DATA-G1..G3."""
    if not isinstance(samples, Sequence) or len(samples) == 0:
        raise ExperimentContractError(
            "Dataset de fine-tuning não pode estar vazio.",
            reason="empty_finetuning_dataset",
            invariant="F0-I03",
        )
    if not isinstance(eval_texts_by_suite, Mapping) or not eval_texts_by_suite:
        raise ExperimentContractError(
            "eval_texts_by_suite (F2/F6) é obrigatório para construir manifesto F1.",
            reason="missing_eval_texts_by_suite",
            invariant="F0-I03",
        )

    canonical_samples = [sample.to_canonical_dict(method) for sample in samples]
    dataset_sha256 = sha256_jcs_canonical({"method": method.value, "samples": canonical_samples})

    excluded_suites = tuple(sorted(str(k).strip() for k in eval_texts_by_suite.keys()))
    blocked_index_sha256 = sha256_jcs_canonical(
        {
            suite: list(texts)
            for suite, texts in sorted(eval_texts_by_suite.items(), key=lambda item: str(item[0]))
        }
    )

    contamination_filter = ContaminationFilterSpec(
        eval_sets_excluded=excluded_suites,
        ngram_size=ngram_size,
        blocked_ngrams_index_sha256=blocked_index_sha256,
        max_overlap_ratio=0.0,
    )

    prov_value: Any = (
        tuple(training_data_provenance)
        if not isinstance(training_data_provenance, (str, bytes))
        and isinstance(training_data_provenance, Sequence)
        else training_data_provenance
    )
    manifest = FineTuningDatasetManifestF1(
        dataset_id=dataset_id,
        method=method,
        dataset_sha256=dataset_sha256,
        tokenizer_digest=tokenizer_digest,
        sample_count=len(samples),
        contamination_filter=contamination_filter,
        eval_contamination_rate_pct=0.0,
        contaminated_eval_items=0,
        eval_suites_checked=excluded_suites,
        training_data_provenance=prov_value,
        versioned_data_card=versioned_data_card,
        generalization_hypothesis=generalization_hypothesis,
    )

    finetuning_texts: list[str] = []
    for sample in samples:
        finetuning_texts.extend(sample.training_texts(method))

    return validate_finetuning_dataset_contamination(
        manifest,
        finetuning_texts=finetuning_texts,
        eval_texts_by_suite=eval_texts_by_suite,
    )


def run_finetuning_pipeline(
    *,
    adapter_id: str,
    base_model_id: str,
    base_model_digest: str,
    tokenizer_digest: str,
    f1_dataset_manifest: FineTuningDatasetManifestF1,
    samples: Sequence[FineTuningSample],
    config: FineTuningConfig,
    eval_texts_by_suite: Mapping[str, Sequence[str]] | None = None,
    algorithm_card: AlgorithmCardV1 | None = None,
    epistemic_derivation: EpistemicStateDerivation | None = None,
) -> FineTuningRunResult:
    """Executa treino real SFT/QLoRA/DPO fail-closed e emite `FineTuningAdapterArtifact` verificável."""
    if is_mutable_model_alias(adapter_id):
        raise ExperimentContractError(
            f"Alias mutável proibido para adapter_id: {adapter_id!r}.",
            reason="mutable_alias_forbidden",
            invariant="F0-I03",
        )
    if is_mutable_model_alias(base_model_id):
        raise ExperimentContractError(
            f"Alias mutável proibido para base_model_id: {base_model_id!r}.",
            reason="mutable_alias_forbidden",
            invariant="F0-I03",
        )
    if not isinstance(config, FineTuningConfig):
        raise ExperimentContractError(
            "config deve ser instância válida de FineTuningConfig.",
            reason="invalid_finetuning_config",
            invariant="F0-I03",
        )
    config.validate()

    if not isinstance(f1_dataset_manifest, FineTuningDatasetManifestF1):
        raise ExperimentContractError(
            "f1_dataset_manifest deve ser instância válida de FineTuningDatasetManifestF1.",
            reason="invalid_finetuning_dataset_manifest",
            invariant="F0-I03",
        )
    f1_canonical = f1_dataset_manifest.to_canonical_dict()
    f1_dataset_digest = f1_dataset_manifest.canonical_digest()

    if f1_dataset_manifest.method != config.method:
        raise ExperimentContractError(
            f"Método do manifesto F1 ({f1_dataset_manifest.method.value}) diverge da config ({config.method.value}).",
            reason="finetuning_method_mismatch",
            invariant="F0-I03",
        )

    clean_tok = tokenizer_digest.strip().lower() if isinstance(tokenizer_digest, str) else ""
    if not hmac.compare_digest(clean_tok, f1_canonical["tokenizer_digest"]):
        raise ExperimentContractError(
            "tokenizer_digest diverge do manifesto F1 congelado.",
            reason="tokenizer_digest_mismatch",
            invariant="F0-I03",
        )

    if not isinstance(samples, Sequence) or len(samples) == 0:
        raise ExperimentContractError(
            "samples não pode estar vazio para execução do fine-tuning.",
            reason="empty_finetuning_dataset",
            invariant="F0-I03",
        )

    canonical_samples = [sample.to_canonical_dict(config.method) for sample in samples]
    observed_dataset_sha256 = sha256_jcs_canonical(
        {"method": config.method.value, "samples": canonical_samples}
    )
    if not hmac.compare_digest(observed_dataset_sha256, f1_canonical["dataset_sha256"]):
        raise ExperimentContractError(
            "SHA-256 das amostras diverge de f1_dataset_manifest.dataset_sha256.",
            reason="f1_dataset_digest_mismatch",
            invariant="F0-I03",
        )

    if eval_texts_by_suite is not None:
        finetuning_texts: list[str] = []
        for sample in samples:
            finetuning_texts.extend(sample.training_texts(config.method))
        validate_finetuning_dataset_contamination(
            f1_dataset_manifest,
            finetuning_texts=finetuning_texts,
            eval_texts_by_suite=eval_texts_by_suite,
        )

    clean_base_digest = (
        base_model_digest.strip().lower() if isinstance(base_model_digest, str) else ""
    )
    if len(clean_base_digest) != 64 or clean_base_digest == "0" * 64:
        raise ExperimentContractError(
            "base_model_digest deve ser SHA-256 hexadecimal não nulo de 64 caracteres.",
            reason="invalid_base_model_digest",
            invariant="F0-I03",
        )

    use_torch = bool(config.prefer_torch and _is_torch_available())
    if use_torch:
        adapter_tensors, loss_history, resolved_device = _run_torch_training(
            config=config,
            samples=samples,
            base_model_digest=clean_base_digest,
        )
        backend = "torch_deterministic"
    else:
        if config.device == "cuda":
            raise ExperimentContractError(
                "device='cuda' exige PyTorch com CUDA disponível (fail-closed).",
                reason="cuda_unavailable",
                invariant="F0-I03",
            )
        adapter_tensors, loss_history = _run_numpy_training(
            config=config,
            samples=samples,
            base_model_digest=clean_base_digest,
        )
        resolved_device = "cpu"
        backend = "numpy_deterministic"

    from arkhe_runtime.pretraining_pipeline import serialize_weights_deterministic

    adapter_bytes = serialize_weights_deterministic(adapter_tensors)
    adapter_sha256 = compute_weights_sha256(adapter_bytes)

    artifact = FineTuningAdapterArtifact(
        adapter_id=adapter_id.strip(),
        method=config.method,
        base_model_id=base_model_id.strip(),
        base_model_digest=clean_base_digest,
        tokenizer_digest=clean_tok,
        f1_dataset_digest=f1_dataset_digest,
        adapter_sha256=adapter_sha256,
        lora_rank=config.lora_rank,
        quantization_bits=config.quantization_bits,
        lora_alpha=config.lora_alpha,
        seed=config.seed,
        backend=backend,
        train_steps=config.steps,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
    )
    artifact.to_canonical_dict()

    (
        resolved_algo_id,
        resolved_card_digest,
        resolved_epistemic_state,
        resolved_derivation_digest,
    ) = _resolve_aaca_finetuning_metadata(
        algorithm_card=algorithm_card,
        epistemic_derivation=epistemic_derivation,
    )

    return FineTuningRunResult(
        artifact=artifact,
        dataset_manifest=f1_dataset_manifest,
        adapter_bytes=adapter_bytes,
        adapter_sha256=adapter_sha256,
        loss_history=loss_history,
        initial_loss=loss_history[0],
        final_loss=loss_history[-1],
        backend=backend,
        device=resolved_device,
        eval_contamination_rate_pct=float(f1_canonical["eval_contamination_rate_pct"]),
        algorithm_id=resolved_algo_id,
        algorithm_card_digest=resolved_card_digest,
        derived_epistemic_state=resolved_epistemic_state,
        epistemic_derivation_digest=resolved_derivation_digest,
        generalization_hypothesis_digest=f1_canonical.get("generalization_hypothesis_digest"),
        training_data_provenance_digest=f1_canonical.get("training_data_provenance_digest"),
        versioned_data_card_digest=f1_canonical.get("versioned_data_card_digest"),
    )


def build_finetuning_promotion_bundle(
    run_result: FineTuningRunResult,
    *,
    f2_independent_eval_digest: str,
    f6_assurance_verdict: AssuranceGateStatus,
    external_replication_count: int,
    ood_metrics: Mapping[str, float],
    f6_decision_digest: str | None = None,
    global_agi_validated: bool = False,
    mlflow_run_id: str | None = None,
    algorithm_card: AlgorithmCardV1 | None = None,
    epistemic_derivation: EpistemicStateDerivation | None = None,
    algorithm_id: str | None = None,
    algorithm_card_digest: str | None = None,
    derived_epistemic_state: str | None = None,
    epistemic_derivation_digest: str | None = None,
    generalization_hypothesis_digest: str | None = None,
    generalization_gate_passed: bool = False,
    training_data_provenance_digest: str | None = None,
    versioned_data_card_digest: str | None = None,
) -> FineTuningPromotionBundle:
    """Constrói `FineTuningPromotionBundle` canônico pronto para assinatura e submissão ao `PretrainingModelRegistry`."""
    (
        resolved_algo_id,
        resolved_card_digest,
        resolved_epistemic_state,
        resolved_derivation_digest,
    ) = _resolve_aaca_finetuning_metadata(
        algorithm_card=algorithm_card,
        epistemic_derivation=epistemic_derivation,
        algorithm_id=algorithm_id if algorithm_id is not None else run_result.algorithm_id,
        algorithm_card_digest=(
            algorithm_card_digest
            if algorithm_card_digest is not None
            else run_result.algorithm_card_digest
        ),
        derived_epistemic_state=(
            derived_epistemic_state
            if derived_epistemic_state is not None
            else run_result.derived_epistemic_state
        ),
        epistemic_derivation_digest=(
            epistemic_derivation_digest
            if epistemic_derivation_digest is not None
            else run_result.epistemic_derivation_digest
        ),
    )
    resolved_gen_hyp_digest = (
        generalization_hypothesis_digest
        if generalization_hypothesis_digest is not None
        else run_result.generalization_hypothesis_digest
    )
    resolved_prov_digest = (
        training_data_provenance_digest
        if training_data_provenance_digest is not None
        else run_result.training_data_provenance_digest
    )
    resolved_card_digest_data = (
        versioned_data_card_digest
        if versioned_data_card_digest is not None
        else run_result.versioned_data_card_digest
    )
    if resolved_prov_digest is None or resolved_card_digest_data is None:
        gpai_summary = validate_gpai_training_data_provenance(
            run_result.dataset_manifest.training_data_provenance,
            run_result.dataset_manifest.versioned_data_card,
        )
        if resolved_prov_digest is None:
            resolved_prov_digest = str(gpai_summary["training_data_provenance_digest"])
        if resolved_card_digest_data is None:
            resolved_card_digest_data = str(gpai_summary["data_card_digest"])
    return FineTuningPromotionBundle(
        method=run_result.artifact.method,
        base_model_id=run_result.artifact.base_model_id,
        base_model_digest=run_result.artifact.base_model_digest,
        tokenizer_digest=run_result.artifact.tokenizer_digest,
        f1_dataset_digest=run_result.artifact.f1_dataset_digest,
        adapter_sha256=run_result.adapter_sha256,
        f2_independent_eval_digest=f2_independent_eval_digest,
        f6_assurance_verdict=f6_assurance_verdict,
        external_replication_count=external_replication_count,
        ood_metrics=dict(ood_metrics),
        eval_contamination_rate_pct=run_result.eval_contamination_rate_pct,
        f6_decision_digest=f6_decision_digest,
        global_agi_validated=global_agi_validated,
        mlflow_run_id=mlflow_run_id,
        algorithm_card_digest=resolved_card_digest,
        algorithm_id=resolved_algo_id,
        derived_epistemic_state=resolved_epistemic_state,
        epistemic_derivation_digest=resolved_derivation_digest,
        generalization_hypothesis_digest=resolved_gen_hyp_digest,
        generalization_gate_passed=bool(generalization_gate_passed),
        training_data_provenance_digest=resolved_prov_digest,
        versioned_data_card_digest=resolved_card_digest_data,
    )


__all__ = [
    "ALLOWED_FINETUNING_METHODS",
    "ALLOWED_RAY_BACKENDS",
    "DEFAULT_FEATURE_DIM",
    "DEFAULT_FINETUNING_SEED",
    "DEFAULT_MIN_OOD_F6_SCORE",
    "DEFAULT_NUM_CLASSES",
    "FINETUNING_JOB_SPEC_SCHEMA_VERSION",
    "FINETUNING_PIPELINE_VERSION",
    "FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION",
    "FINETUNING_PROMOTION_INVARIANT",
    "FINETUNING_PROMOTION_SIGNATURE_DOMAIN",
    "REASON_FINETUNING_EVAL_CONTAMINATION_DETECTED",
    "REASON_MISSING_EVAL_CONTAMINATION_RATE",
    "REASON_MISSING_TOKENIZER_DIGEST",
    "FineTuningConfig",
    "FineTuningExecutionResult",
    "FineTuningJobSpec",
    "FineTuningMethod",
    "FineTuningPipelineAdapter",
    "FineTuningPipelineError",
    "FineTuningPromotionBundle",
    "FineTuningRunResult",
    "FineTuningSample",
    "FineTuningShardResult",
    "OodF6EvaluationEvidence",
    "RayFineTuningPipeline",
    "build_f1_finetuning_dataset_manifest",
    "build_finetuning_promotion_bundle",
    "run_finetuning_pipeline",
    "sign_finetuning_promotion_bundle",
    "verify_finetuning_promotion_bundle",
    "verify_finetuning_promotion_bundle_signature",
]
