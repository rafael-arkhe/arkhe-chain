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

import hmac
import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    pubkey_hex_from_private_hex,
    sha256_canonical,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    PretrainingPromotionBundle,
)
from arkhe_runtime.mlops_tracking import ALLOWED_COMMIT_SHA_LENGTHS, EvalRunRecord
from arkhe_runtime.model_artifact_manifest import (
    MODEL_ARTIFACT_INVARIANT,
    MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    ModelArtifactManifest,
    is_mutable_model_alias,
)

FINETUNING_JOB_SPEC_SCHEMA_VERSION = "arkhe.w3.finetuning-job-spec.v1"
FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION = "arkhe.w3.finetuning-promotion-bundle.v1"
FINETUNING_PROMOTION_SIGNATURE_DOMAIN = b"ARKHE:FINETUNING:PROMOTION_BUNDLE:v1\x00"
FINETUNING_PROMOTION_INVARIANT = MODEL_ARTIFACT_INVARIANT

DEFAULT_MIN_OOD_F6_SCORE: float = 0.70
ALLOWED_RAY_BACKENDS: frozenset[str] = frozenset({"ray", "local"})


class FineTuningMethod(str, Enum):
    """Métodos suportados pelo pipeline distribuído de fine-tuning."""

    SFT = "sft"
    QLORA = "qlora"
    DPO = "dpo"


ALLOWED_FINETUNING_METHODS: frozenset[str] = frozenset(m.value for m in FineTuningMethod)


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
    return value.strip()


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
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise FineTuningPipelineError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        ) from exc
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


def _normalize_method(value: FineTuningMethod | str) -> str:
    raw = value.value if isinstance(value, FineTuningMethod) else str(value).strip().lower()
    if raw not in ALLOWED_FINETUNING_METHODS:
        raise FineTuningPipelineError(
            f"Método de fine-tuning inválido: {value!r}. Permitidos: {sorted(ALLOWED_FINETUNING_METHODS)}.",
            reason="invalid_finetuning_method",
        )
    return raw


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
    """Especificação imutável e determinística de um job distribuído de Fine-Tuning (`SFT/QLoRA/DPO`)."""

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
        return {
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

    def compute_spec_digest(self) -> str:
        """Calcula o digest SHA-256 canônico da especificação do job."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class OodF6EvaluationEvidence:
    """Evidência independente de avaliação OOD F6 exigida antes da emissão do bundle de promoção."""

    f2_independent_eval_digest: str
    f6_assurance_verdict: AssuranceGateStatus
    f6_decision_digest: str
    ood_score: float
    retention_score: float
    ece: float
    external_replication_count: int = 1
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
        return {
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

    def compute_evidence_digest(self) -> str:
        """Calcula o digest SHA-256 canônico da evidência OOD F6."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class FineTuningPromotionSignature:
    """Bloco de assinatura Ed25519 do `FineTuningPromotionBundle`."""

    signer_id: str
    signer_pubkey_hex: str
    signature_hex: str
    signed_at: int
    bundle_digest: str
    algorithm: str = MODEL_ARTIFACT_SIGNATURE_ALGORITHM

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.algorithm != MODEL_ARTIFACT_SIGNATURE_ALGORITHM:
            raise FineTuningPipelineError(
                f"Algoritmo de assinatura inválido: {self.algorithm!r}.",
                reason="invalid_signature_algorithm",
            )
        return {
            "algorithm": self.algorithm,
            "bundle_digest": _require_non_zero_hex(self.bundle_digest, "bundle_digest"),
            "signature_hex": _require_non_zero_hex(
                self.signature_hex, "signature_hex", allowed_lengths=frozenset({128})
            ),
            "signed_at": _require_pos_int(self.signed_at, "signed_at"),
            "signer_id": _require_non_empty_str(self.signer_id, "signer_id"),
            "signer_pubkey_hex": _require_non_zero_hex(self.signer_pubkey_hex, "signer_pubkey_hex"),
        }


@dataclass(frozen=True)
class FineTuningPromotionBundle:
    """Bundle assinado em Ed25519 para promoção fail-closed no `PretrainingModelRegistry`."""

    job_id: str
    method: FineTuningMethod | str
    base_model_id: str
    target_model_id: str
    target_model_version: str
    base_weights_sha256: str
    finetuned_weights_sha256: str
    f1_dataset_manifest_blake3: str
    f1_experiment_hash: str
    dvc_manifest_sha256: str
    mlflow_run_id: str
    mlflow_record_digest: str
    ray_backend: str
    f2_independent_eval_digest: str
    f6_assurance_verdict: AssuranceGateStatus
    f6_decision_digest: str
    ood_score: float
    retention_score: float
    ece: float
    external_replication_count: int
    train_loss: float
    eval_loss: float
    evidence_metrics: Mapping[str, float]
    global_agi_validated: bool = False
    schema_version: str = FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION
    signature: FineTuningPromotionSignature | None = None

    def to_unsigned_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente em modo fail-closed e serializa o payload sem assinatura."""
        if self.schema_version != FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION:
            raise FineTuningPipelineError(
                f"schema_version incompatível em FineTuningPromotionBundle: {self.schema_version!r}.",
                reason="invalid_bundle_schema_version",
            )
        if not isinstance(self.f6_assurance_verdict, AssuranceGateStatus):
            raise FineTuningPipelineError(
                f"f6_assurance_verdict inválido: {self.f6_assurance_verdict!r}.",
                reason="invalid_f6_assurance_verdict",
            )
        if self.global_agi_validated is not False:
            raise FineTuningPipelineError(
                "INV-ARKHE-09: FineTuningPromotionBundle exige global_agi_validated=False.",
                reason="forbidden_global_agi_claim",
            )
        ray_backend = _require_non_empty_str(self.ray_backend, "ray_backend").lower()
        if ray_backend not in ALLOWED_RAY_BACKENDS:
            raise FineTuningPipelineError(
                f"ray_backend inválido: {self.ray_backend!r}. Permitidos: {sorted(ALLOWED_RAY_BACKENDS)}.",
                reason="invalid_ray_backend",
            )
        return {
            "base_model_id": _require_immutable_identifier(self.base_model_id, "base_model_id"),
            "base_weights_sha256": _require_non_zero_hex(
                self.base_weights_sha256, "base_weights_sha256"
            ),
            "dvc_manifest_sha256": _require_non_zero_hex(
                self.dvc_manifest_sha256, "dvc_manifest_sha256"
            ),
            "ece": round(_require_finite_float(self.ece, "ece", min_value=0.0, max_value=1.0), 6),
            "eval_loss": round(
                _require_finite_float(self.eval_loss, "eval_loss", min_value=0.0), 6
            ),
            "evidence_metrics": _normalize_metrics_map(self.evidence_metrics),
            "external_replication_count": _require_non_neg_int(
                self.external_replication_count, "external_replication_count"
            ),
            "f1_dataset_manifest_blake3": _require_non_zero_hex(
                self.f1_dataset_manifest_blake3, "f1_dataset_manifest_blake3"
            ),
            "f1_experiment_hash": _require_non_zero_hex(
                self.f1_experiment_hash, "f1_experiment_hash"
            ),
            "f2_independent_eval_digest": _require_non_zero_hex(
                self.f2_independent_eval_digest, "f2_independent_eval_digest"
            ),
            "f6_assurance_verdict": self.f6_assurance_verdict.value,
            "f6_decision_digest": _require_non_zero_hex(
                self.f6_decision_digest, "f6_decision_digest"
            ),
            "finetuned_weights_sha256": _require_non_zero_hex(
                self.finetuned_weights_sha256, "finetuned_weights_sha256"
            ),
            "global_agi_validated": False,
            "job_id": _require_non_empty_str(self.job_id, "job_id"),
            "method": _normalize_method(self.method),
            "mlflow_record_digest": _require_non_zero_hex(
                self.mlflow_record_digest, "mlflow_record_digest"
            ),
            "mlflow_run_id": _require_non_empty_str(self.mlflow_run_id, "mlflow_run_id"),
            "ood_score": round(
                _require_finite_float(self.ood_score, "ood_score", min_value=0.0, max_value=1.0),
                6,
            ),
            "ray_backend": ray_backend,
            "retention_score": round(
                _require_finite_float(
                    self.retention_score, "retention_score", min_value=0.0, max_value=1.0
                ),
                6,
            ),
            "schema_version": self.schema_version,
            "target_model_id": _require_immutable_identifier(
                self.target_model_id, "target_model_id"
            ),
            "target_model_version": _require_immutable_identifier(
                self.target_model_version, "target_model_version"
            ),
            "train_loss": round(
                _require_finite_float(self.train_loss, "train_loss", min_value=0.0), 6
            ),
        }

    def compute_bundle_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do payload não assinado do bundle."""
        return sha256_canonical(self.to_unsigned_canonical_dict())

    def to_pretraining_promotion_bundle(
        self,
        *,
        shard_report_digest: str,
        mup_evidence_digest: str,
        tokenizer_digest: str,
        isoflop_forecast_id: str | None = None,
    ) -> PretrainingPromotionBundle:
        """Converte o bundle de fine-tuning para `PretrainingPromotionBundle` preservando a ponte F1/F2/F6."""
        canonical = self.to_unsigned_canonical_dict()
        merged_metrics = dict(canonical["evidence_metrics"])
        merged_metrics.setdefault("ood_score", canonical["ood_score"])
        merged_metrics.setdefault("retention_score", canonical["retention_score"])
        merged_metrics.setdefault("ece", canonical["ece"])
        return PretrainingPromotionBundle(
            f1_experiment_hash=canonical["f1_experiment_hash"],
            isoflop_forecast_id=isoflop_forecast_id or f"finetune-{canonical['job_id']}",
            f2_independent_eval_digest=canonical["f2_independent_eval_digest"],
            f6_assurance_verdict=self.f6_assurance_verdict,
            weights_sha256=canonical["finetuned_weights_sha256"],
            external_replication_count=canonical["external_replication_count"],
            evidence_metrics=merged_metrics,
            f6_decision_digest=canonical["f6_decision_digest"],
            shard_report_digest=shard_report_digest,
            mup_evidence_digest=mup_evidence_digest,
            tokenizer_digest=tokenizer_digest,
            global_agi_validated=False,
        )


def _bundle_signing_message(bundle: FineTuningPromotionBundle) -> tuple[bytes, str]:
    canonical = bundle.to_unsigned_canonical_dict()
    digest = sha256_canonical(canonical)
    message = FINETUNING_PROMOTION_SIGNATURE_DOMAIN + canonical_json_bytes(canonical)
    return message, digest


def sign_finetuning_promotion_bundle(
    bundle: FineTuningPromotionBundle,
    *,
    private_key_hex: str,
    signer_id: str,
    signed_at: int | None = None,
) -> FineTuningPromotionBundle:
    """Assina o `FineTuningPromotionBundle` com Ed25519 e separador de domínio canônico."""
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

    signature = FineTuningPromotionSignature(
        signer_id=clean_signer,
        signer_pubkey_hex=pub_hex,
        signature_hex=sig_hex,
        signed_at=effective_signed_at,
        bundle_digest=digest,
    )
    return replace(bundle, signature=signature)


def verify_finetuning_promotion_bundle(
    bundle: FineTuningPromotionBundle,
    *,
    key_registry: EvaluatorKeyRegistry | None = None,
    trusted_pubkeys: Iterable[str] | None = None,
    expected_weights_sha256: str | None = None,
    expected_f1_dataset_blake3: str | None = None,
    expected_dvc_manifest_sha256: str | None = None,
    min_ood_f6_score: float = DEFAULT_MIN_OOD_F6_SCORE,
    require_signature: bool = True,
) -> str:
    """Verifica em modo fail-closed (`INV-ARKHE-09`) assinatura, vínculo F1/DVC e aprovação OOD F6."""
    if not isinstance(bundle, FineTuningPromotionBundle):
        raise FineTuningPipelineError(
            "Bundle deve ser instância válida de FineTuningPromotionBundle.",
            reason="invalid_finetuning_promotion_bundle",
        )
    min_score = _require_finite_float(
        min_ood_f6_score, "min_ood_f6_score", min_value=0.0, max_value=1.0, strictly_positive=True
    )
    message, computed_digest = _bundle_signing_message(bundle)
    canonical = bundle.to_unsigned_canonical_dict()

    if expected_weights_sha256 is not None:
        expected_w = _require_non_zero_hex(expected_weights_sha256, "expected_weights_sha256")
        if not hmac.compare_digest(canonical["finetuned_weights_sha256"], expected_w):
            raise FineTuningPipelineError(
                "finetuned_weights_sha256 do bundle diverge dos pesos pinados.",
                reason="finetuned_weights_sha256_mismatch",
            )

    if expected_f1_dataset_blake3 is not None:
        expected_f1 = _require_non_zero_hex(
            expected_f1_dataset_blake3, "expected_f1_dataset_blake3"
        )
        if not hmac.compare_digest(canonical["f1_dataset_manifest_blake3"], expected_f1):
            raise FineTuningPipelineError(
                "f1_dataset_manifest_blake3 do bundle diverge do manifesto F1 pinado.",
                reason="f1_dataset_manifest_mismatch",
            )

    if expected_dvc_manifest_sha256 is not None:
        expected_dvc = _require_non_zero_hex(
            expected_dvc_manifest_sha256, "expected_dvc_manifest_sha256"
        )
        if not hmac.compare_digest(canonical["dvc_manifest_sha256"], expected_dvc):
            raise FineTuningPipelineError(
                "dvc_manifest_sha256 do bundle diverge do manifesto DVC esperado.",
                reason="dvc_manifest_sha256_mismatch",
            )

    if bundle.f6_assurance_verdict is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: promoção de fine-tuning bloqueada sem aprovação OOD F6 "
            f"(veredito recebido: {bundle.f6_assurance_verdict.value}).",
            reason="ood_f6_evaluation_not_approved",
        )

    if canonical["ood_score"] < min_score:
        raise FineTuningPipelineError(
            f"INV-ARKHE-09: ood_score ({canonical['ood_score']}) abaixo do limiar mínimo ({min_score}).",
            reason="ood_f6_score_below_threshold",
        )

    if canonical["external_replication_count"] < 1:
        raise FineTuningPipelineError(
            "INV-ARKHE-09: promoção de fine-tuning exige external_replication_count >= 1.",
            reason="insufficient_external_replications",
        )

    if not require_signature:
        return computed_digest

    if bundle.signature is None or not isinstance(bundle.signature, FineTuningPromotionSignature):
        raise FineTuningPipelineError(
            "INV-ARKHE-09: FineTuningPromotionBundle sem assinatura Ed25519.",
            reason="missing_finetuning_bundle_signature",
        )

    sig_dict = bundle.signature.to_canonical_dict()
    if not hmac.compare_digest(sig_dict["bundle_digest"], computed_digest):
        raise FineTuningPipelineError(
            "bundle_digest assinado diverge do conteúdo atual do FineTuningPromotionBundle.",
            reason="finetuning_bundle_digest_mismatch",
        )

    signer_pub = sig_dict["signer_pubkey_hex"]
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
        pub_key.verify(bytes.fromhex(sig_dict["signature_hex"]), message)
    except (ValueError, InvalidSignature) as exc:
        raise FineTuningPipelineError(
            f"Assinatura Ed25519 inválida para FineTuningPromotionBundle: {exc}",
            reason="invalid_finetuning_bundle_signature",
        ) from exc

    return computed_digest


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
        recorded_at: int | None = None,
    ) -> FineTuningExecutionResult:
        """Executa fine-tuning distribuído, registra no MLflow/ledger e emite bundle assinado somente após OOD F6."""
        ...


__all__ = [
    "ALLOWED_FINETUNING_METHODS",
    "ALLOWED_RAY_BACKENDS",
    "DEFAULT_MIN_OOD_F6_SCORE",
    "FINETUNING_JOB_SPEC_SCHEMA_VERSION",
    "FINETUNING_PROMOTION_BUNDLE_SCHEMA_VERSION",
    "FINETUNING_PROMOTION_INVARIANT",
    "FINETUNING_PROMOTION_SIGNATURE_DOMAIN",
    "FineTuningExecutionResult",
    "FineTuningJobSpec",
    "FineTuningMethod",
    "FineTuningPipelineAdapter",
    "FineTuningPipelineError",
    "FineTuningPromotionBundle",
    "FineTuningPromotionSignature",
    "OodF6EvaluationEvidence",
    "sign_finetuning_promotion_bundle",
    "verify_finetuning_promotion_bundle",
]
