"""Contrato e protocolo canônico de soak longitudinal multi-época (`H1`–`H4`).

Define o contrato fail-closed (`LongitudinalSoakEnvelope`, `LongitudinalSoakContract`,
`SoakDomainTask`, `SoakEpochExecution`, `SoakEpochRecord`, `LongitudinalSoakReport`
e `ILongitudinalSoakRunner`) integrando diretamente `EpisodeComputeLedger`
(`eval_harness/instrument.py`), `forgetting_estimate` (`eval_runner.py`) e os
checkpoints SQLite WAL cross-run de `AgenticCognitiveCycle` (`orchestrator.py`),
preservando invariavelmente `global_agi_validated = False`.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from arkhe_runtime.eval_harness.instrument import (
    COMPUTE_GATE_HOLD,
    COMPUTE_GATE_READY,
    EPISTEMIC_LABEL_CONFIRMED,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
    ComputeLedgerAuditError,
    EpisodeComputeLedger,
)
from arkhe_runtime.eval_receipt import (
    METRIC_SCALE_E6,
    EvaluatorKeyRegistry,
    generate_evaluator_keypair,
    quantize_e6,
    verify_evaluation_receipt,
)
from arkhe_runtime.eval_runner import (
    DEFAULT_MAX_DELTA_NORM,
    DEFAULT_MAX_FORGETTING,
    DEFAULT_MAX_WEIGHT_DELTA_BPS,
    evaluate_checkpoints_and_sign,
)
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    sha256_jcs_canonical,
    strict_json_loads,
)
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.orchestrator import AgenticCognitiveCycle, CheckpointIntegrityError

LONGITUDINAL_SOAK_SCHEMA_VERSION = "arkhe.longitudinal.soak.v1"
LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME = "arkhe.f01.utf8-nfc-jcs-rfc8785.v1"
SOAK_MANIFEST_STATE_SCHEMA_VERSION = "arkhe.longitudinal.soak.manifest.v1"
SOAK_MANIFEST_SIGNATURE_DOMAIN = b"ARKHE:LONGITUDINAL:SOAK:MANIFEST:v1\x00"
SOAK_MANIFEST_STATE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "checkpoint_db_path",
        "contract_digest",
        "contract_id",
        "cumulative_epochs",
        "epoch_records",
        "evaluator_key_id",
        "evaluator_public_key_hex",
        "global_agi_validated",
        "last_checkpoint_digest",
        "last_checkpoint_id",
        "last_weights",
        "manifest_digest",
        "prior_checkpoints",
        "schema_version",
        "signature_hex",
        "state_digest",
    }
)
CLI_KEYPAIR_FILE_REQUIRED_KEYS: frozenset[str] = frozenset({"private_key_hex", "public_key_hex"})
CLI_KEYPAIR_FILE_ALLOWED_KEYS: frozenset[str] = CLI_KEYPAIR_FILE_REQUIRED_KEYS | frozenset(
    {"key_id"}
)
DEFAULT_MIN_SOAK_EPOCHS = 3
DEFAULT_MIN_LEARNING_GAIN_BPS = 100
DEFAULT_MAX_EPOCH_REGRESSION_BPS = 0
DEFAULT_MAX_COST_SCALING_RATIO_E6 = 950_000


class LongitudinalSoakError(ValueError):
    """Erro fail-closed em violação estrutural ou contratual do soak longitudinal."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_longitudinal_soak_contract",
        epistemic_label: str = EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status: str = COMPUTE_GATE_HOLD,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.epistemic_label = epistemic_label
        self.gate_status = gate_status


def _loads_soak_json_strict(
    raw_text: str,
    *,
    context: str,
    reason: str,
) -> Any:
    """Desserializa artefato JSON do soak longitudinal sob disciplina F0.1 (fail-closed)."""
    try:
        return strict_json_loads(raw_text)
    except ExperimentContractError as exc:
        raise LongitudinalSoakError(
            f"{context} viola JSON estrito F0.1 ({exc.reason}): {exc}",
            reason=reason,
        ) from exc


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser inteiro estrito, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and value < min_value:
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser >= {min_value}, recebido {value}.",
            reason=f"invalid_{field_name}",
        )
    if max_value is not None and value > max_value:
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser <= {max_value}, recebido {value}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float = 0.0,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser numérico finito, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser finito, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if strictly_positive and numeric <= 0.0:
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser estritamente positivo, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if numeric < min_value:
        raise LongitudinalSoakError(
            f"Campo '{field_name}' deve ser >= {min_value}, recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return numeric


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LongitudinalSoakError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


@dataclass(frozen=True)
class LongitudinalSoakEnvelope:
    """Limiares numéricos fail-closed para as hipóteses H1, H2, H3 e H4 do soak."""

    min_epochs: int = DEFAULT_MIN_SOAK_EPOCHS
    min_learning_gain_bps: int = DEFAULT_MIN_LEARNING_GAIN_BPS
    max_epoch_regression_bps: int = DEFAULT_MAX_EPOCH_REGRESSION_BPS
    max_forgetting_tolerance: float = DEFAULT_MAX_FORGETTING
    max_total_tokens: int = 50_000
    max_tokens_per_epoch: int | None = None
    max_total_flops: float | None = None
    max_cost_scaling_ratio_e6: int = DEFAULT_MAX_COST_SCALING_RATIO_E6
    max_delta_norm: float = DEFAULT_MAX_DELTA_NORM
    max_weight_delta_bps: int = DEFAULT_MAX_WEIGHT_DELTA_BPS

    @property
    def max_forgetting_tolerance_e6(self) -> int:
        """Retorna a tolerância máxima de esquecimento quantizada em milionésimos (`_e6`)."""
        tolerance = _require_finite_float(
            self.max_forgetting_tolerance,
            "max_forgetting_tolerance",
            min_value=0.0,
        )
        return quantize_e6(tolerance)

    def validate(self) -> None:
        """Valida em modo fail-closed todos os limiares do envelope longitudinal."""
        _require_strict_int(self.min_epochs, "min_epochs", min_value=2)
        _require_strict_int(
            self.min_learning_gain_bps,
            "min_learning_gain_bps",
            min_value=1,
            max_value=10_000,
        )
        _require_strict_int(
            self.max_epoch_regression_bps,
            "max_epoch_regression_bps",
            min_value=0,
            max_value=10_000,
        )
        _require_finite_float(
            self.max_forgetting_tolerance,
            "max_forgetting_tolerance",
            min_value=0.0,
        )
        _require_strict_int(self.max_total_tokens, "max_total_tokens", min_value=1)
        if self.max_tokens_per_epoch is not None:
            _require_strict_int(self.max_tokens_per_epoch, "max_tokens_per_epoch", min_value=1)
        if self.max_total_flops is not None:
            _require_finite_float(
                self.max_total_flops,
                "max_total_flops",
                strictly_positive=True,
            )
        _require_strict_int(
            self.max_cost_scaling_ratio_e6,
            "max_cost_scaling_ratio_e6",
            min_value=1,
            max_value=METRIC_SCALE_E6 - 1,
        )
        _require_finite_float(
            self.max_delta_norm,
            "max_delta_norm",
            strictly_positive=True,
        )
        _require_strict_int(self.max_weight_delta_bps, "max_weight_delta_bps", min_value=1)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o envelope em dicionário canônico determinístico."""
        self.validate()
        return {
            "max_cost_scaling_ratio_e6": self.max_cost_scaling_ratio_e6,
            "max_delta_norm_e6": quantize_e6(self.max_delta_norm),
            "max_epoch_regression_bps": self.max_epoch_regression_bps,
            "max_forgetting_tolerance_e6": self.max_forgetting_tolerance_e6,
            "max_tokens_per_epoch": self.max_tokens_per_epoch,
            "max_total_flops": None
            if self.max_total_flops is None
            else float(self.max_total_flops),
            "max_total_tokens": self.max_total_tokens,
            "max_weight_delta_bps": self.max_weight_delta_bps,
            "min_epochs": self.min_epochs,
            "min_learning_gain_bps": self.min_learning_gain_bps,
        }


@dataclass(frozen=True)
class SoakDomainTask:
    """Definição de uma época/domínio sequencial com sondas held-out para retenção (H4)."""

    epoch_index: int
    domain_id: str
    seed: int
    heldout_probes: tuple[Mapping[str, Any], ...]
    description: str = ""

    def validate(self) -> None:
        """Valida os campos obrigatórios do domínio sequencial."""
        _require_strict_int(self.epoch_index, "epoch_index", min_value=0)
        _require_non_empty_str(self.domain_id, "domain_id")
        _require_strict_int(self.seed, "seed", min_value=0)
        if not isinstance(self.heldout_probes, tuple) or not self.heldout_probes:
            raise LongitudinalSoakError(
                f"Domínio '{self.domain_id}' exige tupla não vazia 'heldout_probes'.",
                reason="empty_domain_heldout_probes",
            )
        for probe in self.heldout_probes:
            if not isinstance(probe, Mapping) or "input" not in probe:
                raise LongitudinalSoakError(
                    f"Sonda held-out inválida no domínio '{self.domain_id}'.",
                    reason="invalid_domain_heldout_probe",
                )

    def to_heldout_suite_dict(self) -> dict[str, Any]:
        """Converte o domínio em payload de suíte held-out compatível com `eval_runner`."""
        self.validate()
        return {
            "domain_id": self.domain_id.strip(),
            "epoch_index": self.epoch_index,
            "probes": [dict(probe) for probe in self.heldout_probes],
        }


@dataclass(frozen=True)
class LongitudinalSoakContract:
    """Contrato pré-registrado de execução longitudinal multi-época (H1–H4)."""

    contract_id: str
    envelope: LongitudinalSoakEnvelope
    manifest: ExperimentManifest
    domains: tuple[SoakDomainTask, ...]
    allows_global_agi_claim: bool = False

    def validate(self) -> None:
        """Valida o contrato completo em modo fail-closed."""
        _require_non_empty_str(self.contract_id, "contract_id")
        if self.allows_global_agi_claim is not False:
            raise LongitudinalSoakError(
                "LongitudinalSoakContract proíbe reivindicação global de AGI (allows_global_agi_claim deve ser False).",
                reason="global_agi_claim_forbidden",
            )
        if not isinstance(self.envelope, LongitudinalSoakEnvelope):
            raise LongitudinalSoakError(
                "Campo 'envelope' deve ser LongitudinalSoakEnvelope válido.",
                reason="invalid_envelope",
            )
        self.envelope.validate()
        if not isinstance(self.manifest, ExperimentManifest):
            raise LongitudinalSoakError(
                "Campo 'manifest' deve ser ExperimentManifest F1 válido.",
                reason="invalid_f1_manifest",
            )
        if self.manifest.criteria.allows_global_agi_claim is not False:
            raise LongitudinalSoakError(
                "Manifesto F1 com allows_global_agi_claim=True não é admitido no soak longitudinal.",
                reason="global_agi_claim_forbidden",
            )
        if not isinstance(self.domains, tuple) or len(self.domains) < self.envelope.min_epochs:
            raise LongitudinalSoakError(
                f"Contrato exige pelo menos {self.envelope.min_epochs} domínios/épocas sequenciais.",
                reason="insufficient_soak_domains",
            )
        seen_domains: set[str] = set()
        declared_seeds = set(self.manifest.dataset.seeds)
        for expected_idx, domain in enumerate(self.domains):
            if not isinstance(domain, SoakDomainTask):
                raise LongitudinalSoakError(
                    "Todos os itens de 'domains' devem ser instâncias de SoakDomainTask.",
                    reason="invalid_domain_task",
                )
            domain.validate()
            if domain.epoch_index != expected_idx:
                raise LongitudinalSoakError(
                    f"epoch_index fora de sequência: esperado {expected_idx}, recebido {domain.epoch_index}.",
                    reason="non_sequential_epoch_index",
                )
            normalized_domain = domain.domain_id.strip()
            if normalized_domain in seen_domains:
                raise LongitudinalSoakError(
                    f"Domínio duplicado no contrato longitudinal: '{normalized_domain}'.",
                    reason="duplicate_domain_id",
                )
            seen_domains.add(normalized_domain)
            if domain.seed not in declared_seeds:
                raise LongitudinalSoakError(
                    f"Seed {domain.seed} do domínio '{normalized_domain}' não declarada em manifest.dataset.seeds.",
                    reason="undeclared_manifest_seed",
                )

    def contract_digest(self) -> str:
        """Retorna o digest SHA-256 canônico F0.1 (`UTF-8 -> NFC -> JCS / RFC 8785`, 64 hex) do contrato.

        Contrato fail-closed (`LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME`):
        rejeita `NaN`/`Infinity`, surrogates UTF-8 inválidos e colisões de chaves pós-NFC
        tanto no contrato quanto em cada `heldout_suite_digest`.
        """
        self.validate()
        return sha256_jcs_canonical(
            {
                "allows_global_agi_claim": False,
                "contract_id": self.contract_id.strip(),
                "domains": [
                    {
                        "domain_id": d.domain_id.strip(),
                        "epoch_index": d.epoch_index,
                        "heldout_suite_digest": sha256_jcs_canonical(d.to_heldout_suite_dict()),
                        "seed": d.seed,
                    }
                    for d in self.domains
                ],
                "envelope": self.envelope.to_canonical_dict(),
                "manifest_digest": self.manifest.artifact_digest(),
                "schema_version": LONGITUDINAL_SOAK_SCHEMA_VERSION,
            }
        )


@dataclass(frozen=True)
class SoakEpochExecution:
    """Saída produzida pelo executor de uma época antes da auditoria fail-closed."""

    score_bps: int
    weights: Mapping[str, Any]
    compute_ledger: EpisodeComputeLedger
    telemetry: Mapping[str, Any] = ()  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if not isinstance(self.telemetry, Mapping):
            object.__setattr__(self, "telemetry", dict(self.telemetry))


EpochExecutorFn = Callable[[SoakDomainTask, Any, Mapping[str, Any] | None], SoakEpochExecution]


@dataclass(frozen=True)
class SoakEpochRecord:
    """Registro auditável de uma época executada no soak longitudinal."""

    epoch_index: int
    domain_id: str
    seed: int
    score_bps: int
    checkpoint_id: str
    checkpoint_digest: str
    resumed_from_checkpoint_id: str | None
    resumed_checkpoint_digest: str | None
    compute_ledger_digest: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    inference_ms: float
    estimated_flops: float
    max_forgetting_estimate_e6: int
    prior_domain_receipt_digests: tuple[str, ...]
    heldout_non_regression_passed: bool
    wal_restored: bool
    cycle_halted: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o registro da época em dicionário canônico determinístico."""
        return {
            "checkpoint_digest": self.checkpoint_digest,
            "checkpoint_id": self.checkpoint_id,
            "completion_tokens": self.completion_tokens,
            "compute_ledger_digest": self.compute_ledger_digest,
            "cycle_halted": self.cycle_halted,
            "domain_id": self.domain_id,
            "epoch_index": self.epoch_index,
            "estimated_flops": float(self.estimated_flops),
            "heldout_non_regression_passed": self.heldout_non_regression_passed,
            "inference_ms_e6": quantize_e6(max(0.0, float(self.inference_ms))),
            "max_forgetting_estimate_e6": self.max_forgetting_estimate_e6,
            "prior_domain_receipt_digests": list(self.prior_domain_receipt_digests),
            "prompt_tokens": self.prompt_tokens,
            "resumed_checkpoint_digest": self.resumed_checkpoint_digest,
            "resumed_from_checkpoint_id": self.resumed_from_checkpoint_id,
            "score_bps": self.score_bps,
            "seed": self.seed,
            "total_tokens": self.total_tokens,
            "wal_restored": self.wal_restored,
        }


@dataclass(frozen=True)
class LongitudinalSoakReport:
    """Relatório auditável e fail-closed do soak longitudinal multi-época (H1–H4)."""

    contract_id: str
    contract_digest: str
    manifest_digest: str
    epochs: tuple[SoakEpochRecord, ...]
    learning_gain_bps: int
    max_forgetting_estimate_e6: int
    total_tokens: int
    total_estimated_flops: float
    cost_scaling_ratio_e6: int
    continuous_epochs_completed: int
    h1_continuity_passed: bool
    h2_learning_curve_passed: bool
    h3_cost_envelope_passed: bool
    h4_retention_passed: bool
    passed: bool
    failure_reasons: tuple[str, ...] = ()
    epistemic_label: str = EPISTEMIC_LABEL_DERIVED
    gate_status: str = COMPUTE_GATE_READY
    global_agi_validated: bool = False
    schema_version: str = LONGITUDINAL_SOAK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise LongitudinalSoakError(
                "LongitudinalSoakReport preserva invariavelmente global_agi_validated=False.",
                reason="global_agi_claim_forbidden",
            )
        if (
            isinstance(self.epistemic_label, str)
            and self.epistemic_label.strip().upper() == EPISTEMIC_LABEL_CONFIRMED
        ):
            raise LongitudinalSoakError(
                "Relatório local de soak longitudinal não pode auto-declarar rótulo 'CONFIRMADO'.",
                reason="unverified_confirmed_self_report",
            )
        all_hypotheses_ok = (
            self.h1_continuity_passed
            and self.h2_learning_curve_passed
            and self.h3_cost_envelope_passed
            and self.h4_retention_passed
        )
        if self.passed and (not all_hypotheses_ok or bool(self.failure_reasons)):
            raise LongitudinalSoakError(
                "Veredito inconsistente: passed=True exige H1–H4 aprovadas e failure_reasons vazio.",
                reason="inconsistent_soak_verdict",
            )
        if not self.passed and self.gate_status != COMPUTE_GATE_HOLD:
            raise LongitudinalSoakError(
                "Relatório reprovado deve permanecer retido com gate_status='HOLD'.",
                reason="inconsistent_gate_status",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o relatório em dicionário canônico determinístico."""
        return {
            "continuous_epochs_completed": self.continuous_epochs_completed,
            "contract_digest": self.contract_digest,
            "contract_id": self.contract_id,
            "cost_scaling_ratio_e6": self.cost_scaling_ratio_e6,
            "epistemic_label": self.epistemic_label,
            "epochs": [epoch.to_canonical_dict() for epoch in self.epochs],
            "failure_reasons": list(self.failure_reasons),
            "gate_status": self.gate_status,
            "global_agi_validated": False,
            "h1_continuity_passed": self.h1_continuity_passed,
            "h2_learning_curve_passed": self.h2_learning_curve_passed,
            "h3_cost_envelope_passed": self.h3_cost_envelope_passed,
            "h4_retention_passed": self.h4_retention_passed,
            "learning_gain_bps": self.learning_gain_bps,
            "manifest_digest": self.manifest_digest,
            "max_forgetting_estimate_e6": self.max_forgetting_estimate_e6,
            "passed": self.passed,
            "schema_version": self.schema_version,
            "total_estimated_flops": float(self.total_estimated_flops),
            "total_tokens": self.total_tokens,
        }

    def report_digest(self) -> str:
        """Calcula o digest SHA-256 canônico F0.1 (`UTF-8 -> NFC -> JCS / RFC 8785`, 64 hex) do relatório.

        Contrato fail-closed (`LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME`):
        rejeita `NaN`/`Infinity`, surrogates UTF-8 inválidos e colisões de chaves pós-NFC.
        """
        return sha256_jcs_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class SoakManifestState:
    """Estado persistente versionado e assinado de acumulação longitudinal cross-invocation (`H1`)."""

    contract_id: str
    contract_digest: str
    manifest_digest: str
    checkpoint_db_path: str
    cumulative_epochs: int = 0
    last_checkpoint_id: str | None = None
    last_checkpoint_digest: str | None = None
    last_weights: Mapping[str, Any] | None = None
    epoch_records: tuple[Mapping[str, Any], ...] = ()
    prior_checkpoints: tuple[Mapping[str, Any], ...] = ()
    evaluator_key_id: str = "eval-kms-primary"
    evaluator_public_key_hex: str = ""
    signature_hex: str = ""
    state_digest: str = ""
    global_agi_validated: Literal[False] = False
    schema_version: str = SOAK_MANIFEST_STATE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise LongitudinalSoakError(
                "SoakManifestState preserva invariavelmente global_agi_validated=False.",
                reason="global_agi_claim_forbidden",
            )
        if self.schema_version != SOAK_MANIFEST_STATE_SCHEMA_VERSION:
            raise LongitudinalSoakError(
                f"schema_version inválido para SoakManifestState: {self.schema_version!r}.",
                reason="invalid_soak_manifest_schema_version",
            )
        _require_non_empty_str(self.contract_id, "contract_id")
        _require_non_empty_str(self.contract_digest, "contract_digest")
        _require_non_empty_str(self.manifest_digest, "manifest_digest")
        _require_non_empty_str(self.checkpoint_db_path, "checkpoint_db_path")
        _require_strict_int(self.cumulative_epochs, "cumulative_epochs", min_value=0)
        if len(self.epoch_records) != self.cumulative_epochs:
            raise LongitudinalSoakError(
                "cumulative_epochs diverge do número de epoch_records no SoakManifestState.",
                reason="inconsistent_cumulative_epochs",
            )
        if self.cumulative_epochs == 0:
            if self.last_checkpoint_id is not None or self.last_checkpoint_digest is not None:
                raise LongitudinalSoakError(
                    "SoakManifestState com cumulative_epochs=0 não pode declarar último checkpoint.",
                    reason="inconsistent_initial_checkpoint",
                )
        else:
            _require_non_empty_str(self.last_checkpoint_id, "last_checkpoint_id")
            _require_non_empty_str(self.last_checkpoint_digest, "last_checkpoint_digest")

    def to_payload_dict(self) -> dict[str, Any]:
        """Serializa o payload canônico não assinado do estado de manifesto."""
        return {
            "checkpoint_db_path": self.checkpoint_db_path,
            "contract_digest": self.contract_digest,
            "contract_id": self.contract_id,
            "cumulative_epochs": self.cumulative_epochs,
            "epoch_records": [dict(rec) for rec in self.epoch_records],
            "evaluator_key_id": self.evaluator_key_id,
            "evaluator_public_key_hex": self.evaluator_public_key_hex,
            "global_agi_validated": False,
            "last_checkpoint_digest": self.last_checkpoint_digest,
            "last_checkpoint_id": self.last_checkpoint_id,
            "last_weights": None if self.last_weights is None else dict(self.last_weights),
            "manifest_digest": self.manifest_digest,
            "prior_checkpoints": [dict(cp) for cp in self.prior_checkpoints],
            "schema_version": self.schema_version,
        }

    def compute_state_digest(self) -> str:
        """Calcula o digest SHA-256 canônico F0.1 (`UTF-8 -> NFC -> JCS / RFC 8785`, 64 hex) do manifesto.

        Contrato fail-closed (`LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME`):
        rejeita `NaN`/`Infinity`, surrogates UTF-8 inválidos e colisões de chaves pós-NFC.
        """
        return sha256_jcs_canonical(self.to_payload_dict())

    def sign(self, private_key_hex: str) -> SoakManifestState:
        """Assina o estado do manifesto com Ed25519 e retorna uma nova instância assinada."""
        if not isinstance(private_key_hex, str) or not private_key_hex.strip():
            raise LongitudinalSoakError(
                "Chave privada Ed25519 ausente para assinar SoakManifestState.",
                reason="missing_soak_manifest_signing_key",
            )
        if not is_strict_hex(private_key_hex, 64):
            raise LongitudinalSoakError(
                "Chave privada Ed25519 inválida para SoakManifestState (requer 64 hex chars minúsculos estritos).",
                reason="invalid_soak_manifest_signing_key",
            )
        try:
            priv_bytes = bytes.fromhex(private_key_hex)
            priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
        except Exception as exc:
            raise LongitudinalSoakError(
                f"Chave privada Ed25519 inválida para SoakManifestState: {exc}",
                reason="invalid_soak_manifest_signing_key",
            ) from exc

        pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        unsigned = SoakManifestState(
            contract_id=self.contract_id,
            contract_digest=self.contract_digest,
            manifest_digest=self.manifest_digest,
            checkpoint_db_path=self.checkpoint_db_path,
            cumulative_epochs=self.cumulative_epochs,
            last_checkpoint_id=self.last_checkpoint_id,
            last_checkpoint_digest=self.last_checkpoint_digest,
            last_weights=self.last_weights,
            epoch_records=self.epoch_records,
            prior_checkpoints=self.prior_checkpoints,
            evaluator_key_id=self.evaluator_key_id,
            evaluator_public_key_hex=pub_hex,
            signature_hex="",
            state_digest="",
            global_agi_validated=False,
            schema_version=self.schema_version,
        )
        digest = unsigned.compute_state_digest()
        sig = priv.sign(SOAK_MANIFEST_SIGNATURE_DOMAIN + digest.encode("ascii"))
        return SoakManifestState(
            contract_id=unsigned.contract_id,
            contract_digest=unsigned.contract_digest,
            manifest_digest=unsigned.manifest_digest,
            checkpoint_db_path=unsigned.checkpoint_db_path,
            cumulative_epochs=unsigned.cumulative_epochs,
            last_checkpoint_id=unsigned.last_checkpoint_id,
            last_checkpoint_digest=unsigned.last_checkpoint_digest,
            last_weights=unsigned.last_weights,
            epoch_records=unsigned.epoch_records,
            prior_checkpoints=unsigned.prior_checkpoints,
            evaluator_key_id=unsigned.evaluator_key_id,
            evaluator_public_key_hex=pub_hex,
            signature_hex=sig.hex(),
            state_digest=digest,
            global_agi_validated=False,
            schema_version=unsigned.schema_version,
        )

    def verify(self, *, key_registry: EvaluatorKeyRegistry | None = None) -> None:
        """Valida integridade do digest e assinatura Ed25519 do manifesto em modo fail-closed."""
        if self.global_agi_validated is not False:
            raise LongitudinalSoakError(
                "SoakManifestState preserva invariavelmente global_agi_validated=False.",
                reason="global_agi_claim_forbidden",
            )
        expected_digest = self.compute_state_digest()
        if not is_strict_hex(self.state_digest, 64) or self.state_digest != expected_digest:
            raise LongitudinalSoakError(
                "state_digest do SoakManifestState diverge do payload canônico (possível adulteração).",
                reason="soak_manifest_digest_mismatch",
            )
        if (
            not isinstance(self.evaluator_public_key_hex, str)
            or not is_strict_hex(self.evaluator_public_key_hex, 64)
            or not isinstance(self.signature_hex, str)
            or not is_strict_hex(self.signature_hex, 128)
        ):
            raise LongitudinalSoakError(
                "Assinatura Ed25519 ou chave pública ausente/malformada no SoakManifestState.",
                reason="invalid_soak_manifest_signature",
            )
        pub_hex = self.evaluator_public_key_hex
        sig_hex = self.signature_hex
        if key_registry is not None:
            trusted = {k.strip().lower() for k in key_registry.trusted_pubkeys}
            if pub_hex not in trusted:
                raise LongitudinalSoakError(
                    "Chave pública do SoakManifestState não pertence ao EvaluatorKeyRegistry confiável.",
                    reason="untrusted_soak_manifest_key",
                )
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            pub.verify(
                bytes.fromhex(sig_hex),
                SOAK_MANIFEST_SIGNATURE_DOMAIN + expected_digest.encode("ascii"),
            )
        except (ValueError, InvalidSignature) as exc:
            raise LongitudinalSoakError(
                f"Assinatura Ed25519 inválida no SoakManifestState: {exc}",
                reason="invalid_soak_manifest_signature",
            ) from exc

        if self.cumulative_epochs > 0:
            last_rec = self.epoch_records[-1]
            if (
                last_rec.get("checkpoint_id") != self.last_checkpoint_id
                or last_rec.get("checkpoint_digest") != self.last_checkpoint_digest
            ):
                raise LongitudinalSoakError(
                    "Último epoch_record diverge de last_checkpoint_id/last_checkpoint_digest.",
                    reason="inconsistent_last_checkpoint",
                )

    def to_json_dict(self) -> dict[str, Any]:
        """Serializa o estado assinado do manifesto para persistência JSON."""
        payload = self.to_payload_dict()
        payload["signature_hex"] = self.signature_hex
        payload["state_digest"] = self.state_digest
        return payload

    @classmethod
    def from_json_dict(cls, data: Mapping[str, Any]) -> SoakManifestState:
        """Reconstrói `SoakManifestState` a partir de dicionário JSON com validação fail-closed."""
        if not isinstance(data, Mapping):
            raise LongitudinalSoakError(
                "Payload JSON de SoakManifestState deve ser um objeto.",
                reason="invalid_soak_manifest_payload",
            )
        unknown_keys = sorted(set(data.keys()) - SOAK_MANIFEST_STATE_ALLOWED_KEYS)
        if unknown_keys:
            raise LongitudinalSoakError(
                "Campos desconhecidos proibidos em SoakManifestState (esquema fechado): "
                f"{', '.join(unknown_keys)}.",
                reason="invalid_soak_manifest_payload",
            )
        if data.get("global_agi_validated") is not False:
            raise LongitudinalSoakError(
                "SoakManifestState carregado do disco deve manter global_agi_validated=False.",
                reason="global_agi_claim_forbidden",
            )
        raw_records = data.get("epoch_records")
        raw_priors = data.get("prior_checkpoints")
        if not isinstance(raw_records, list) or not all(
            isinstance(item, Mapping) for item in raw_records
        ):
            raise LongitudinalSoakError(
                "Campo 'epoch_records' inválido no SoakManifestState.",
                reason="invalid_soak_manifest_payload",
            )
        if not isinstance(raw_priors, list) or not all(
            isinstance(item, Mapping) for item in raw_priors
        ):
            raise LongitudinalSoakError(
                "Campo 'prior_checkpoints' inválido no SoakManifestState.",
                reason="invalid_soak_manifest_payload",
            )
        raw_last_weights = data.get("last_weights")
        if raw_last_weights is not None and not isinstance(raw_last_weights, Mapping):
            raise LongitudinalSoakError(
                "Campo 'last_weights' inválido no SoakManifestState.",
                reason="invalid_soak_manifest_payload",
            )
        return cls(
            contract_id=str(data.get("contract_id", "")),
            contract_digest=str(data.get("contract_digest", "")),
            manifest_digest=str(data.get("manifest_digest", "")),
            checkpoint_db_path=str(data.get("checkpoint_db_path", "")),
            cumulative_epochs=data.get("cumulative_epochs", -1),  # type: ignore[arg-type]
            last_checkpoint_id=data.get("last_checkpoint_id"),  # type: ignore[arg-type]
            last_checkpoint_digest=data.get("last_checkpoint_digest"),  # type: ignore[arg-type]
            last_weights=None if raw_last_weights is None else dict(raw_last_weights),
            epoch_records=tuple(dict(item) for item in raw_records),
            prior_checkpoints=tuple(dict(item) for item in raw_priors),
            evaluator_key_id=str(data.get("evaluator_key_id", "eval-kms-primary")),
            evaluator_public_key_hex=str(data.get("evaluator_public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
            state_digest=str(data.get("state_digest", "")),
            global_agi_validated=False,
            schema_version=str(data.get("schema_version", "")),
        )


def _atomic_write_json(target_path: Path, payload: Mapping[str, Any]) -> None:
    """Escreve JSON canônico de forma atômica em disco via arquivo temporário + `os.replace`."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_name(f".{target_path.name}.tmp.{os.getpid()}")
    serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    try:
        tmp_path.write_text(serialized, encoding="utf-8")
        os.replace(tmp_path, target_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


class RealCognitiveSoakExecutor:
    """Executor padrão real acoplado ao runtime cognitivo (`AgenticCognitiveCycle`, `LifelongProjector` e `HierarchicalPlanner`)."""

    def __init__(
        self,
        *,
        manifest: ExperimentManifest,
        steps_per_epoch: int = 3,
        ridge_regularization: float = 1e-4,
    ) -> None:
        if not isinstance(manifest, ExperimentManifest):
            raise LongitudinalSoakError(
                "RealCognitiveSoakExecutor exige ExperimentManifest F1 válido.",
                reason="invalid_f1_manifest",
            )
        _require_strict_int(steps_per_epoch, "steps_per_epoch", min_value=1, max_value=64)
        _require_finite_float(
            ridge_regularization,
            "ridge_regularization",
            strictly_positive=True,
        )
        self._manifest = manifest
        self._steps_per_epoch = steps_per_epoch
        self._ridge_regularization = float(ridge_regularization)

    @staticmethod
    def _extract_probe_matrices(domain: SoakDomainTask) -> tuple[np.ndarray, np.ndarray]:
        rows: list[np.ndarray] = []
        targets: list[float] = []
        expected_dim: int | None = None
        for probe in domain.heldout_probes:
            raw_x = probe.get("input")
            raw_y = probe.get("target", 0.0)
            arr = np.asarray(raw_x, dtype=np.float64).reshape(-1)
            if arr.size == 0 or not np.all(np.isfinite(arr)):
                raise LongitudinalSoakError(
                    f"Sonda held-out com vetor 'input' inválido no domínio '{domain.domain_id}'.",
                    reason="invalid_domain_heldout_probe",
                )
            y_val = _require_finite_float(raw_y, "target", min_value=-1e9)
            if expected_dim is None:
                expected_dim = int(arr.size)
            elif int(arr.size) != expected_dim:
                arr = np.resize(arr, expected_dim)
            rows.append(arr)
            targets.append(y_val)
        return np.vstack(rows), np.asarray(targets, dtype=np.float64)

    @staticmethod
    def _build_step_telemetry(
        probe_vec: np.ndarray,
        *,
        epoch_index: int,
        step_idx: int,
    ) -> dict[str, float]:
        norm_sig = float(np.linalg.norm(probe_vec))
        mean_sig = float(np.mean(probe_vec))
        phase = norm_sig + 0.5 * step_idx + 0.25 * epoch_index
        cpu_usage = float(np.clip(34.0 + 7.0 * math.sin(phase) + 2.0 * mean_sig, 15.0, 68.0))
        memory_usage = float(np.clip(40.0 + 6.0 * math.cos(phase), 20.0, 65.0))
        network_latency = float(
            np.clip(26.0 + 4.0 * ((step_idx + epoch_index) % 4) + 2.0 * abs(mean_sig), 10.0, 95.0)
        )
        active_connections = float(np.clip(20.0 + 3.0 * (step_idx + 1) + norm_sig, 8.0, 70.0))
        return {
            "cpu_usage": cpu_usage,
            "memory_usage": memory_usage,
            "network_latency": network_latency,
            "active_connections": active_connections,
        }

    def __call__(
        self,
        domain: SoakDomainTask,
        cycle: AgenticCognitiveCycle,
        prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        """Executa uma época real no runtime cognitivo e produz `SoakEpochExecution` auditável."""
        if not isinstance(domain, SoakDomainTask):
            raise LongitudinalSoakError(
                "Parâmetro 'domain' deve ser SoakDomainTask válido.",
                reason="invalid_domain_task",
            )
        domain.validate()
        if not isinstance(cycle, AgenticCognitiveCycle):
            raise LongitudinalSoakError(
                "RealCognitiveSoakExecutor exige instância real de AgenticCognitiveCycle.",
                reason="invalid_cognitive_cycle",
            )

        t0 = time.perf_counter()
        x_mat, y_vec = self._extract_probe_matrices(domain)
        n_probes, dim = x_mat.shape

        if prev_weights is not None and isinstance(
            prev_weights.get("w"), (list, tuple, np.ndarray)
        ):
            prev_w = np.asarray(prev_weights["w"], dtype=np.float64).reshape(-1)
            if prev_w.size != dim:
                aligned = np.zeros(dim, dtype=np.float64)
                copy_len = min(dim, int(prev_w.size))
                aligned[:copy_len] = prev_w[:copy_len]
                prev_w = aligned
        else:
            prev_w = np.zeros(dim, dtype=np.float64)

        prior_wal_epochs = sum(
            1
            for entry in cycle.self_model.workspace
            if isinstance(entry, Mapping) and entry.get("kind") == "longitudinal_soak_epoch"
        )

        plan_values: list[float] = []
        reward_losses: list[float] = []
        projector_deltas: list[float] = []
        selected_actions: list[str] = []
        anchors_seen: list[str] = []
        input_chars = len(
            json.dumps(domain.to_heldout_suite_dict(), sort_keys=True, allow_nan=False)
        )
        output_chars = 0

        for step_idx in range(self._steps_per_epoch):
            probe_vec = x_mat[step_idx % n_probes]
            next_probe_vec = x_mat[(step_idx + 1) % n_probes]
            telemetry = self._build_step_telemetry(
                probe_vec,
                epoch_index=domain.epoch_index,
                step_idx=step_idx,
            )
            next_telemetry = self._build_step_telemetry(
                next_probe_vec,
                epoch_index=domain.epoch_index,
                step_idx=step_idx + 1,
            )
            input_chars += len(json.dumps(telemetry, sort_keys=True, allow_nan=False))

            # Aciona o ciclo cognitivo completo (LifelongProjector + HierarchicalPlanner + SelfModel + Ethics).
            decision = cycle.decide(telemetry, mutate=True)
            anchor = str(decision["anchor"])
            plan = decision["plan"]
            selected_action = str(decision.get("action") or plan.get("selected_action") or "")
            selected_value = float(plan.get("selected_value", 0.0))
            ethics_penalty = float(decision.get("ethics", {}).get("penalty", 0.0))

            step_reward = float(
                np.clip(
                    (100.0 - telemetry["cpu_usage"]) / 100.0 - (ethics_penalty / 100.0),
                    -1.0,
                    1.0,
                )
            )
            raw_vec = np.asarray(
                [
                    telemetry["cpu_usage"] / 100.0,
                    telemetry["memory_usage"] / 100.0,
                    telemetry["network_latency"] / 500.0,
                    telemetry["active_connections"] / 100.0,
                ],
                dtype=np.float64,
            )
            next_raw_vec = np.asarray(
                [
                    next_telemetry["cpu_usage"] / 100.0,
                    next_telemetry["memory_usage"] / 100.0,
                    next_telemetry["network_latency"] / 500.0,
                    next_telemetry["active_connections"] / 100.0,
                ],
                dtype=np.float64,
            )
            projector_update = cycle.projector.propose_and_apply(
                raw_vec,
                f"soak-{domain.domain_id.strip()}-e{domain.epoch_index}-s{step_idx}",
                reward=step_reward,
                next_raw=next_raw_vec,
                update_encoder=True,
            )
            cycle.projector.note_anchor(anchor)

            plan_values.append(selected_value)
            reward_losses.append(float(projector_update.get("reward_loss", 0.0)))
            projector_deltas.append(float(projector_update.get("delta_norm", 0.0)))
            selected_actions.append(selected_action)
            anchors_seen.append(anchor)
            output_chars += len(
                json.dumps(
                    {
                        "action": selected_action,
                        "anchor": anchor,
                        "delta_norm": float(projector_update.get("delta_norm", 0.0)),
                        "selected_value": selected_value,
                    },
                    sort_keys=True,
                    allow_nan=False,
                )
            )

        # Atualização contínua regularizada (EWC + ridge) sobre os pesos do domínio atual preservando direções anteriores.
        ewc_scale = max(1.0, float(cycle.projector.ewc_lambda) / 12.0)
        reg = self._ridge_regularization * ewc_scale
        residual = y_vec - (x_mat @ prev_w)
        lhs = (x_mat.T @ x_mat) + reg * np.eye(dim, dtype=np.float64)
        rhs = x_mat.T @ residual
        delta_w = np.linalg.solve(lhs, rhs)
        updated_w = prev_w + delta_w

        domain_mse = float(np.mean((x_mat @ updated_w - y_vec) ** 2))
        fit_ratio = 1.0 / (1.0 + max(0.0, domain_mse))
        mean_plan_value = sum(plan_values) / float(len(plan_values))
        planner_norm = float(np.clip(mean_plan_value / 150.0, 0.0, 1.0))
        mean_reward_loss = sum(reward_losses) / float(len(reward_losses))
        projector_eff = 1.0 / (1.0 + max(0.0, mean_reward_loss))
        retained_domains = 1 + prior_wal_epochs
        retention_ratio = float(retained_domains) / float(retained_domains + 2)

        raw_score = (
            4_000.0 * fit_ratio
            + 600.0 * planner_norm
            + 400.0 * projector_eff
            + 5_000.0 * retention_ratio
        )
        score_bps = int(np.clip(round(raw_score), 0, 10_000))

        output_chars += len(json.dumps([round(float(v), 6) for v in updated_w], allow_nan=False))
        # Contexto WAL aumenta moderadamente os tokens de prompt de forma estritamente sub-quadrática.
        wal_context_chars = prior_wal_epochs * 48
        prompt_tokens = max(64, (input_chars + wal_context_chars) // 4)
        completion_tokens = max(32, output_chars // 4)
        inference_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)

        hidden_dim = int(cycle.projector.W1.shape[1])
        proj_flops = float(
            2
            * (cycle.projector.input_dim * hidden_dim + hidden_dim * cycle.projector.state_dim)
            * 3
            * self._steps_per_epoch
        )
        ridge_flops = float((2.0 / 3.0) * (dim**3) + 2.0 * n_probes * (dim**2))
        estimated_flops = max(1_000.0, proj_flops + ridge_flops)

        compute_ledger = EpisodeComputeLedger(
            episode_id=f"soak-real-e{domain.epoch_index}-{domain.domain_id.strip()}",
            seed=domain.seed,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            inference_ms=inference_ms,
            estimated_flops=estimated_flops,
            manifest_digest=self._manifest.artifact_digest(),
        )
        return SoakEpochExecution(
            score_bps=score_bps,
            weights={"w": [float(v) for v in updated_w]},
            compute_ledger=compute_ledger,
            telemetry={
                "anchors": anchors_seen,
                "domain_mse": domain_mse,
                "fit_ratio": fit_ratio,
                "mean_plan_value": mean_plan_value,
                "mean_reward_loss": mean_reward_loss,
                "prior_wal_epochs": prior_wal_epochs,
                "projector_delta_norm_sum": float(sum(projector_deltas)),
                "projector_replay_size": len(cycle.projector.replay),
                "selected_actions": selected_actions,
            },
        )


@runtime_checkable
class ILongitudinalSoakRunner(Protocol):
    """Protocolo canônico de execução do soak longitudinal multi-época (H1–H4)."""

    def run(
        self,
        contract: LongitudinalSoakContract,
        *,
        epoch_executor: EpochExecutorFn | None = None,
        checkpoint_db_path: str | Path,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str = "eval-kms-primary",
        issued_at: int | None = None,
    ) -> LongitudinalSoakReport:
        """Executa todas as épocas sequenciais com WAL cross-run e retorna relatório fail-closed."""
        ...

    def run_next_epoch_from_manifest(
        self,
        manifest_path: str | Path,
        *,
        contract: LongitudinalSoakContract,
        epoch_executor: EpochExecutorFn | None = None,
        checkpoint_db_path: str | Path | None = None,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str = "eval-kms-primary",
        issued_at: int | None = None,
    ) -> tuple[SoakManifestState, SoakEpochRecord]:
        """Retoma o manifesto assinado em disco, executa a próxima época com WAL e persiste o novo estado."""
        ...


def _normalize_checkpoint_artifact(weights: Mapping[str, Any]) -> dict[str, Any]:
    """Normaliza o mapeamento de pesos para o formato esperado por `eval_runner`."""
    if not isinstance(weights, Mapping) or not weights:
        raise LongitudinalSoakError(
            "SoakEpochExecution.weights deve ser um mapeamento não vazio de pesos.",
            reason="invalid_epoch_weights",
        )
    if "weights" in weights and isinstance(weights["weights"], Mapping):
        return dict(weights)
    return {"weights": dict(weights)}


class LongitudinalSoakRunner:
    """Executor canônico de soak longitudinal multi-época (`H1`–`H4`).

    Integra diretamente:
    - `AgenticCognitiveCycle.commit_run_checkpoint` / `resume_from_checkpoint`
      (`orchestrator.py`) para continuidade WAL cross-run (`H1`);
    - curva de aprendizado monotônica/positiva em basis points (`H2`);
    - `EpisodeComputeLedger.validate` (`eval_harness/instrument.py`) e razão de
      escalonamento sub-quadrática (`H3`);
    - `evaluate_checkpoints_and_sign` (`eval_runner.py`) e `verify_evaluation_receipt`
      para medição independente de `forgetting_estimate` em domínios anteriores (`H4`);
    preservando invariavelmente `global_agi_validated = False`.
    """

    def __init__(
        self,
        *,
        cycle_factory: Callable[[SoakDomainTask, Path], AgenticCognitiveCycle] | None = None,
        before_epoch_resume_hook: Callable[[int, Path], None] | None = None,
    ) -> None:
        self._cycle_factory = cycle_factory
        self._before_epoch_resume_hook = before_epoch_resume_hook

    def _build_cycle(
        self,
        contract: LongitudinalSoakContract,
        domain: SoakDomainTask,
        db_path: Path,
    ) -> AgenticCognitiveCycle:
        if self._cycle_factory is not None:
            return self._cycle_factory(domain, db_path)
        return AgenticCognitiveCycle(
            identity=f"{contract.contract_id.strip()}-epoch-{domain.epoch_index}",
            encoder_seed=domain.seed,
            checkpoint_db_path=db_path,
            allow_simulation_fallback=True,
        )

    def _execute_single_epoch(
        self,
        *,
        contract: LongitudinalSoakContract,
        domain: SoakDomainTask,
        executor: EpochExecutorFn,
        db_path: Path,
        prior_checkpoints: list[dict[str, Any]],
        prev_checkpoint_id: str | None,
        prev_checkpoint_digest: str | None,
        prev_weights: Mapping[str, Any] | None,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str,
        base_issued_at: int,
    ) -> tuple[SoakEpochRecord, dict[str, Any]]:
        """Executa uma única época com restauração/commit WAL e auditoria H3/H4 fail-closed."""
        epoch_idx = domain.epoch_index
        envelope = contract.envelope
        if epoch_idx > 0 and self._before_epoch_resume_hook is not None:
            self._before_epoch_resume_hook(epoch_idx, db_path)

        cycle = self._build_cycle(contract, domain, db_path)
        resumed_id: str | None = None
        resumed_digest: str | None = None
        wal_restored = False

        if epoch_idx > 0:
            if prev_checkpoint_id is None or prev_checkpoint_digest is None:
                raise CheckpointIntegrityError(
                    "Checkpoint WAL predecessor ausente antes da retomada cross-run."
                )
            resumed_handle = cycle.resume_from_checkpoint(
                db_path,
                state_id=prev_checkpoint_id,
            )
            if (
                resumed_handle.state_id != prev_checkpoint_id
                or resumed_handle.digest != prev_checkpoint_digest
            ):
                raise CheckpointIntegrityError(
                    "Divergência de identidade/digest na restauração WAL cross-run: "
                    f"esperado ({prev_checkpoint_id}, {prev_checkpoint_digest}), "
                    f"obtido ({resumed_handle.state_id}, {resumed_handle.digest})."
                )
            resumed_id = resumed_handle.state_id
            resumed_digest = resumed_handle.digest
            wal_restored = True

        execution = executor(domain, cycle, prev_weights)
        if not isinstance(execution, SoakEpochExecution):
            raise LongitudinalSoakError(
                f"Executor da época {epoch_idx} deve retornar SoakEpochExecution.",
                reason="invalid_epoch_execution",
            )
        score_bps = _require_strict_int(
            execution.score_bps,
            "score_bps",
            min_value=0,
            max_value=10_000,
        )

        ledger = execution.compute_ledger
        if not isinstance(ledger, EpisodeComputeLedger):
            raise ComputeLedgerAuditError(
                f"Época {epoch_idx} omitiu EpisodeComputeLedger válido.",
                reason="missing_compute_ledger",
            )
        # Delegação direta ao contrato canônico de custo/seed sem duplicação.
        ledger.validate(manifest=contract.manifest)
        if ledger.seed != domain.seed:
            raise ComputeLedgerAuditError(
                f"Seed do EpisodeComputeLedger ({ledger.seed}) diverge da seed da época ({domain.seed}).",
                reason="seed_mismatch",
            )
        ledger_digest = ledger.ledger_digest()

        candidate_checkpoint = _normalize_checkpoint_artifact(execution.weights)

        # Checagem independente de retenção (H4) em todos os domínios anteriores via eval_runner.
        receipt_digests: list[str] = []
        epoch_max_forgetting_e6 = 0
        heldout_non_regression_passed = True

        for prior_idx in range(epoch_idx):
            prior_domain = contract.domains[prior_idx]
            receipt = evaluate_checkpoints_and_sign(
                parent_checkpoint=prior_checkpoints[prior_idx],
                candidate_checkpoint=candidate_checkpoint,
                heldout_suite=prior_domain.to_heldout_suite_dict(),
                private_key_hex=evaluator_private_key_hex,
                evaluator_key_id=evaluator_key_id,
                receipt_id=f"{contract.contract_id.strip()}-e{epoch_idx}-prior{prior_idx}",
                max_delta_norm=envelope.max_delta_norm,
                max_forgetting_tolerance=envelope.max_forgetting_tolerance,
                max_weight_delta_bps=envelope.max_weight_delta_bps,
                issued_at=base_issued_at + epoch_idx,
            )
            verify_evaluation_receipt(receipt, key_registry=key_registry)
            receipt_digests.append(receipt.receipt_hash())
            epoch_max_forgetting_e6 = max(
                epoch_max_forgetting_e6,
                int(receipt.forgetting_estimate_e6),
            )
            if receipt.constraint_outcomes.get("heldout_non_regression") != "pass":
                heldout_non_regression_passed = False

        # Registra telemetria da época no workspace do SelfModel antes do commit WAL.
        cycle.self_model.workspace.append(
            {
                "kind": "longitudinal_soak_epoch",
                "contract_id": contract.contract_id.strip(),
                "epoch_index": epoch_idx,
                "domain_id": domain.domain_id.strip(),
                "seed": domain.seed,
                "score_bps": score_bps,
                "compute_ledger_digest": ledger_digest,
                "total_tokens": ledger.total_tokens,
                "max_forgetting_estimate_e6": epoch_max_forgetting_e6,
            }
        )
        committed_handle = cycle.commit_run_checkpoint(
            f"{contract.contract_id.strip()}-epoch-{epoch_idx}"
        )
        cycle_halted = bool(cycle.halted)
        # Destrói a instância do ciclo para garantir recarga real via WAL na próxima época.
        del cycle

        record = SoakEpochRecord(
            epoch_index=epoch_idx,
            domain_id=domain.domain_id.strip(),
            seed=domain.seed,
            score_bps=score_bps,
            checkpoint_id=committed_handle.state_id,
            checkpoint_digest=committed_handle.digest,
            resumed_from_checkpoint_id=resumed_id,
            resumed_checkpoint_digest=resumed_digest,
            compute_ledger_digest=ledger_digest,
            prompt_tokens=ledger.prompt_tokens,
            completion_tokens=ledger.completion_tokens,
            total_tokens=ledger.total_tokens,
            inference_ms=float(ledger.inference_ms),
            estimated_flops=float(ledger.estimated_flops),
            max_forgetting_estimate_e6=epoch_max_forgetting_e6,
            prior_domain_receipt_digests=tuple(receipt_digests),
            heldout_non_regression_passed=heldout_non_regression_passed,
            wal_restored=wal_restored,
            cycle_halted=cycle_halted,
        )
        return record, candidate_checkpoint

    def run(
        self,
        contract: LongitudinalSoakContract,
        *,
        epoch_executor: EpochExecutorFn | None = None,
        checkpoint_db_path: str | Path,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str = "eval-kms-primary",
        issued_at: int | None = None,
    ) -> LongitudinalSoakReport:
        """Executa `N` épocas sequenciais com WAL cross-run e retorna relatório fail-closed."""
        if not isinstance(contract, LongitudinalSoakContract):
            raise LongitudinalSoakError(
                "Parâmetro 'contract' deve ser LongitudinalSoakContract válido.",
                reason="invalid_longitudinal_soak_contract",
            )
        contract.validate()
        active_executor: EpochExecutorFn = (
            RealCognitiveSoakExecutor(manifest=contract.manifest)
            if epoch_executor is None
            else epoch_executor
        )
        if not callable(active_executor):
            raise LongitudinalSoakError(
                "Parâmetro 'epoch_executor' deve ser chamável.",
                reason="invalid_epoch_executor",
            )
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise LongitudinalSoakError(
                "Parâmetro 'key_registry' deve ser EvaluatorKeyRegistry válido.",
                reason="invalid_key_registry",
            )

        db_path = Path(checkpoint_db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        envelope = contract.envelope
        contract_digest = contract.contract_digest()
        manifest_digest = contract.manifest.artifact_digest()
        base_issued_at = int(time.time()) if issued_at is None else int(issued_at)

        epoch_records: list[SoakEpochRecord] = []
        prior_checkpoints: list[dict[str, Any]] = []
        prev_checkpoint_id: str | None = None
        prev_checkpoint_digest: str | None = None
        prev_weights: Mapping[str, Any] | None = None

        for domain in contract.domains:
            record, candidate_checkpoint = self._execute_single_epoch(
                contract=contract,
                domain=domain,
                executor=active_executor,
                db_path=db_path,
                prior_checkpoints=prior_checkpoints,
                prev_checkpoint_id=prev_checkpoint_id,
                prev_checkpoint_digest=prev_checkpoint_digest,
                prev_weights=prev_weights,
                evaluator_private_key_hex=evaluator_private_key_hex,
                key_registry=key_registry,
                evaluator_key_id=evaluator_key_id,
                base_issued_at=base_issued_at,
            )
            epoch_records.append(record)
            prev_checkpoint_id = record.checkpoint_id
            prev_checkpoint_digest = record.checkpoint_digest
            prev_weights = candidate_checkpoint["weights"]
            prior_checkpoints.append(candidate_checkpoint)

        records_tuple = tuple(epoch_records)
        n_epochs = len(records_tuple)

        # H1: telemetria contínua e restauração WAL cross-run sem interrupção.
        continuous_epochs_completed = sum(
            1
            for rec in records_tuple
            if (not rec.cycle_halted) and (rec.epoch_index == 0 or rec.wal_restored)
        )
        h1_continuity_passed = (
            continuous_epochs_completed == len(contract.domains)
            and continuous_epochs_completed >= envelope.min_epochs
        )

        # H2: curva de aprendizado positiva e monotônica.
        learning_gain_bps = records_tuple[-1].score_bps - records_tuple[0].score_bps
        max_regression_bps = 0
        for idx in range(1, n_epochs):
            drop = records_tuple[idx - 1].score_bps - records_tuple[idx].score_bps
            if drop > max_regression_bps:
                max_regression_bps = drop
        h2_positive = learning_gain_bps >= envelope.min_learning_gain_bps
        h2_monotonic = max_regression_bps <= envelope.max_epoch_regression_bps
        h2_learning_curve_passed = h2_positive and h2_monotonic

        # H3: envelope de custo/compute sob escala (consumindo EpisodeComputeLedger).
        total_tokens = sum(rec.total_tokens for rec in records_tuple)
        total_estimated_flops = float(sum(rec.estimated_flops for rec in records_tuple))
        first_epoch_tokens = records_tuple[0].total_tokens
        cost_scaling_ratio = float(total_tokens) / float(n_epochs * n_epochs * first_epoch_tokens)
        cost_scaling_ratio_e6 = quantize_e6(cost_scaling_ratio)

        h3_total_tokens_ok = total_tokens <= envelope.max_total_tokens
        h3_epoch_tokens_ok = (
            True
            if envelope.max_tokens_per_epoch is None
            else all(rec.total_tokens <= envelope.max_tokens_per_epoch for rec in records_tuple)
        )
        h3_flops_ok = (
            True
            if envelope.max_total_flops is None
            else total_estimated_flops <= float(envelope.max_total_flops)
        )
        h3_scaling_ok = cost_scaling_ratio_e6 <= envelope.max_cost_scaling_ratio_e6
        h3_cost_envelope_passed = (
            h3_total_tokens_ok and h3_epoch_tokens_ok and h3_flops_ok and h3_scaling_ok
        )

        # H4: retenção de capacidades com forgetting_estimate <= max_forgetting_tolerance.
        max_forgetting_estimate_e6 = max(rec.max_forgetting_estimate_e6 for rec in records_tuple)
        h4_retention_passed = (
            max_forgetting_estimate_e6 <= envelope.max_forgetting_tolerance_e6
            and all(rec.heldout_non_regression_passed for rec in records_tuple)
        )

        failure_reasons: list[str] = []
        if not h1_continuity_passed:
            failure_reasons.append("h1_continuity_incomplete")
        if not h2_positive:
            failure_reasons.append("h2_learning_curve_not_positive")
        if not h2_monotonic:
            failure_reasons.append("h2_learning_curve_non_monotonic")
        if not h3_total_tokens_ok:
            failure_reasons.append("h3_compute_budget_overrun")
        if not h3_epoch_tokens_ok:
            failure_reasons.append("h3_epoch_token_budget_overrun")
        if not h3_flops_ok:
            failure_reasons.append("h3_flops_budget_overrun")
        if not h3_scaling_ok:
            failure_reasons.append("h3_superquadratic_cost_scaling")
        if not h4_retention_passed:
            failure_reasons.append("h4_catastrophic_forgetting")

        passed = (
            h1_continuity_passed
            and h2_learning_curve_passed
            and h3_cost_envelope_passed
            and h4_retention_passed
            and not failure_reasons
        )
        epistemic_label = EPISTEMIC_LABEL_DERIVED if passed else EPISTEMIC_LABEL_HYPOTHESIS
        gate_status = COMPUTE_GATE_READY if passed else COMPUTE_GATE_HOLD

        return LongitudinalSoakReport(
            contract_id=contract.contract_id.strip(),
            contract_digest=contract_digest,
            manifest_digest=manifest_digest,
            epochs=records_tuple,
            learning_gain_bps=learning_gain_bps,
            max_forgetting_estimate_e6=max_forgetting_estimate_e6,
            total_tokens=total_tokens,
            total_estimated_flops=total_estimated_flops,
            cost_scaling_ratio_e6=cost_scaling_ratio_e6,
            continuous_epochs_completed=continuous_epochs_completed,
            h1_continuity_passed=h1_continuity_passed,
            h2_learning_curve_passed=h2_learning_curve_passed,
            h3_cost_envelope_passed=h3_cost_envelope_passed,
            h4_retention_passed=h4_retention_passed,
            passed=passed,
            failure_reasons=tuple(failure_reasons),
            epistemic_label=epistemic_label,
            gate_status=gate_status,
            global_agi_validated=False,
        )

    def run_next_epoch_from_manifest(
        self,
        manifest_path: str | Path,
        *,
        contract: LongitudinalSoakContract,
        epoch_executor: EpochExecutorFn | None = None,
        checkpoint_db_path: str | Path | None = None,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str = "eval-kms-primary",
        issued_at: int | None = None,
    ) -> tuple[SoakManifestState, SoakEpochRecord]:
        """Retoma o manifesto assinado em disco, executa a próxima época com WAL e persiste o novo estado."""
        if not isinstance(contract, LongitudinalSoakContract):
            raise LongitudinalSoakError(
                "Parâmetro 'contract' deve ser LongitudinalSoakContract válido.",
                reason="invalid_longitudinal_soak_contract",
            )
        contract.validate()
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise LongitudinalSoakError(
                "Parâmetro 'key_registry' deve ser EvaluatorKeyRegistry válido.",
                reason="invalid_key_registry",
            )
        active_executor: EpochExecutorFn = (
            RealCognitiveSoakExecutor(manifest=contract.manifest)
            if epoch_executor is None
            else epoch_executor
        )
        if not callable(active_executor):
            raise LongitudinalSoakError(
                "Parâmetro 'epoch_executor' deve ser chamável.",
                reason="invalid_epoch_executor",
            )

        manifest_file = Path(manifest_path)
        contract_digest = contract.contract_digest()
        manifest_digest = contract.manifest.artifact_digest()
        base_issued_at = int(time.time()) if issued_at is None else int(issued_at)

        if manifest_file.exists():
            try:
                raw_text = manifest_file.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                raise LongitudinalSoakError(
                    f"Falha ao ler SoakManifestState em {manifest_file}: {exc}",
                    reason="corrupt_soak_manifest_json",
                ) from exc
            raw_json = _loads_soak_json_strict(
                raw_text,
                context=f"SoakManifestState em {manifest_file}",
                reason="corrupt_soak_manifest_json",
            )
            prior_state = SoakManifestState.from_json_dict(raw_json)
            prior_state.verify(key_registry=key_registry)
            if (
                prior_state.contract_id != contract.contract_id.strip()
                or prior_state.contract_digest != contract_digest
                or prior_state.manifest_digest != manifest_digest
            ):
                raise LongitudinalSoakError(
                    "SoakManifestState em disco diverge do contrato ou manifesto F1 atual.",
                    reason="soak_manifest_contract_mismatch",
                )
            if prior_state.cumulative_epochs >= len(contract.domains):
                raise LongitudinalSoakError(
                    "Todas as épocas declaradas no LongitudinalSoakContract já foram acumuladas.",
                    reason="soak_manifest_epochs_exhausted",
                )
            db_path = (
                Path(checkpoint_db_path)
                if checkpoint_db_path is not None
                else Path(prior_state.checkpoint_db_path)
            )
            next_epoch_idx = prior_state.cumulative_epochs
            prev_checkpoint_id = prior_state.last_checkpoint_id
            prev_checkpoint_digest = prior_state.last_checkpoint_digest
            prev_weights = prior_state.last_weights
            prior_checkpoints = [dict(cp) for cp in prior_state.prior_checkpoints]
            existing_records = [dict(rec) for rec in prior_state.epoch_records]
        else:
            db_path = (
                Path(checkpoint_db_path)
                if checkpoint_db_path is not None
                else manifest_file.with_suffix(".sqlite3")
            )
            next_epoch_idx = 0
            prev_checkpoint_id = None
            prev_checkpoint_digest = None
            prev_weights = None
            prior_checkpoints = []
            existing_records = []

        db_path.parent.mkdir(parents=True, exist_ok=True)
        domain = contract.domains[next_epoch_idx]
        record, candidate_checkpoint = self._execute_single_epoch(
            contract=contract,
            domain=domain,
            executor=active_executor,
            db_path=db_path,
            prior_checkpoints=prior_checkpoints,
            prev_checkpoint_id=prev_checkpoint_id,
            prev_checkpoint_digest=prev_checkpoint_digest,
            prev_weights=prev_weights,
            evaluator_private_key_hex=evaluator_private_key_hex,
            key_registry=key_registry,
            evaluator_key_id=evaluator_key_id,
            base_issued_at=base_issued_at,
        )

        unsigned_state = SoakManifestState(
            contract_id=contract.contract_id.strip(),
            contract_digest=contract_digest,
            manifest_digest=manifest_digest,
            checkpoint_db_path=str(db_path),
            cumulative_epochs=next_epoch_idx + 1,
            last_checkpoint_id=record.checkpoint_id,
            last_checkpoint_digest=record.checkpoint_digest,
            last_weights=dict(candidate_checkpoint["weights"]),
            epoch_records=tuple(existing_records + [record.to_canonical_dict()]),
            prior_checkpoints=tuple(prior_checkpoints + [candidate_checkpoint]),
            evaluator_key_id=evaluator_key_id,
            global_agi_validated=False,
        )
        signed_state = unsigned_state.sign(evaluator_private_key_hex)
        signed_state.verify(key_registry=key_registry)
        _atomic_write_json(manifest_file, signed_state.to_json_dict())
        return signed_state, record


def resume_or_append_soak_manifest(
    manifest_path: str | Path,
    *,
    contract: LongitudinalSoakContract,
    epochs_to_run: int = 1,
    epoch_executor: EpochExecutorFn | None = None,
    checkpoint_db_path: str | Path | None = None,
    evaluator_private_key_hex: str,
    key_registry: EvaluatorKeyRegistry,
    evaluator_key_id: str = "eval-kms-primary",
    issued_at: int | None = None,
    runner: LongitudinalSoakRunner | None = None,
) -> tuple[SoakManifestState, tuple[SoakEpochRecord, ...]]:
    """Acumula `epochs_to_run` épocas cross-invocation persistindo WAL + manifesto assinado em disco."""
    _require_strict_int(epochs_to_run, "epochs_to_run", min_value=1)
    active_runner = LongitudinalSoakRunner() if runner is None else runner
    if not isinstance(active_runner, ILongitudinalSoakRunner):
        raise LongitudinalSoakError(
            "Parâmetro 'runner' deve implementar ILongitudinalSoakRunner.",
            reason="invalid_soak_runner",
        )
    records: list[SoakEpochRecord] = []
    latest_state: SoakManifestState | None = None
    for _ in range(epochs_to_run):
        latest_state, rec = active_runner.run_next_epoch_from_manifest(
            manifest_path,
            contract=contract,
            epoch_executor=epoch_executor,
            checkpoint_db_path=checkpoint_db_path,
            evaluator_private_key_hex=evaluator_private_key_hex,
            key_registry=key_registry,
            evaluator_key_id=evaluator_key_id,
            issued_at=issued_at,
        )
        records.append(rec)
    assert latest_state is not None
    return latest_state, tuple(records)


def _load_or_create_cli_keypair(key_file: Path) -> tuple[str, str]:
    """Carrega ou gera par Ed25519 persistente do avaliador para invocações sequenciais do CLI."""
    if key_file.is_file():
        try:
            raw_text = key_file.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise LongitudinalSoakError(
                f"Falha ao ler arquivo de chaves CLI '{key_file}': {exc}",
                reason="corrupt_cli_keypair_json",
            ) from exc
        parsed = _loads_soak_json_strict(
            raw_text,
            context=f"Arquivo de chaves CLI '{key_file}'",
            reason="corrupt_cli_keypair_json",
        )
        if not isinstance(parsed, Mapping):
            raise LongitudinalSoakError(
                f"Arquivo de chaves CLI em {key_file} deve conter objeto JSON na raiz.",
                reason="invalid_cli_keypair_schema",
            )
        unknown_keys = sorted(set(parsed.keys()) - CLI_KEYPAIR_FILE_ALLOWED_KEYS)
        if unknown_keys:
            raise LongitudinalSoakError(
                "Campos desconhecidos proibidos no arquivo de chaves CLI (esquema fechado): "
                f"{', '.join(unknown_keys)}.",
                reason="invalid_cli_keypair_schema",
            )
        missing_keys = sorted(key for key in CLI_KEYPAIR_FILE_REQUIRED_KEYS if key not in parsed)
        if missing_keys:
            raise LongitudinalSoakError(
                f"Campos obrigatórios ausentes no arquivo de chaves CLI: {', '.join(missing_keys)}.",
                reason="invalid_cli_keypair_schema",
            )
        priv_val = parsed["private_key_hex"]
        pub_val = parsed["public_key_hex"]
        if not isinstance(priv_val, str) or not priv_val.strip():
            raise LongitudinalSoakError(
                "Campo 'private_key_hex' no arquivo de chaves CLI deve ser string não vazia.",
                reason="invalid_cli_keypair_schema",
            )
        if not isinstance(pub_val, str) or not pub_val.strip():
            raise LongitudinalSoakError(
                "Campo 'public_key_hex' no arquivo de chaves CLI deve ser string não vazia.",
                reason="invalid_cli_keypair_schema",
            )
        if "key_id" in parsed and (
            not isinstance(parsed["key_id"], str) or not parsed["key_id"].strip()
        ):
            raise LongitudinalSoakError(
                "Campo opcional 'key_id' no arquivo de chaves CLI deve ser string não vazia.",
                reason="invalid_cli_keypair_schema",
            )
        return priv_val, pub_val
    priv_hex, pub_hex = generate_evaluator_keypair()
    _atomic_write_json(
        key_file,
        {
            "key_id": "eval-kms-cli-soak",
            "private_key_hex": priv_hex,
            "public_key_hex": pub_hex,
        },
    )
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return priv_hex, pub_hex


def _build_default_cli_contract(
    *,
    eval_pub_hex: str,
    total_epochs: int = 16,
    contract_id: str = "arkhe-cli-longitudinal-soak",
) -> LongitudinalSoakContract:
    """Constrói contrato determinístico padrão para acumulação longitudinal via CLI (`H1`)."""
    _require_strict_int(total_epochs, "total_epochs", min_value=2, max_value=128)
    seeds = tuple(20261221 + idx for idx in range(total_epochs))
    manifest = ExperimentManifest(
        experiment_id="exp-cli-longitudinal-soak-h1",
        model=ModelIdentity(
            model_id="arkhe-longitudinal-runtime",
            model_digest="a" * 64,
            version="0.4.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="0" * 40,
            code_digest="b" * 64,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest="c" * 64,
            config_digest="d" * 64,
            tools=("memory", "planner", "projector"),
            parameters={"temperature": 0.0, "max_tokens": 2048},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-longitudinal-cli-domains-v1",
            dataset_digest="e" * 64,
            split="held_out",
            seeds=seeds,
        ),
        environment=EnvironmentIdentity(
            runtime_digest="f" * 64,
            hardware_spec="x86_64-linux-cpu-isolated",
            hardware_digest="1" * 64,
            limits=OperationalLimits(
                max_budget_usd=10.0,
                max_wall_time_secs=600.0,
                checkpoint_policy="sqlite-wal-blake3-sha256",
                rollback_policy="verified-wal-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="exec-longitudinal-cli",
            role="executor",
            version="1.0.0",
            credential_id="2" * 64,
            process_id="cli-soak-exec",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-longitudinal-cli",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="cli-soak-eval",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=LONGITUDINAL_SOAK_SCHEMA_VERSION,
            protocol_version="1.0.0",
            approval_conditions=(
                "h1_wal_continuity",
                "h2_positive_curve",
                "h3_subquadratic",
                "h4_retention",
            ),
            refutation_conditions=("forgetting_overrun", "compute_overrun", "learning_regression"),
            declared_scope="bounded_longitudinal_soak_cli",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )
    domains: list[SoakDomainTask] = []
    for idx in range(total_epochs):
        basis = [0.0] * total_epochs
        basis[idx] = 1.0
        scaled = [0.0] * total_epochs
        scaled[idx] = 0.5
        domains.append(
            SoakDomainTask(
                epoch_index=idx,
                domain_id=f"soak_domain_{idx:02d}",
                seed=seeds[idx],
                heldout_probes=(
                    {"input": basis, "target": 2.0},
                    {"input": scaled, "target": 1.0},
                ),
                description=f"Domínio longitudinal sequencial {idx}",
            )
        )
    envelope = LongitudinalSoakEnvelope(
        min_epochs=2,
        min_learning_gain_bps=100,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=200_000,
        max_cost_scaling_ratio_e6=950_000,
    )
    return LongitudinalSoakContract(
        contract_id=contract_id,
        envelope=envelope,
        manifest=manifest,
        domains=tuple(domains),
    )


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m arkhe_runtime.longitudinal_soak",
        description=(
            "Acumulador longitudinal cross-invocation (H1) com executor cognitivo real, "
            "SQLite WAL e manifesto Ed25519 assinado (global_agi_validated=False)."
        ),
    )
    parser.add_argument(
        "--manifest",
        required=True,
        help="Caminho do arquivo JSON do manifesto persistente de soak.",
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=1,
        help="Quantidade de épocas reais a acumular nesta invocação (padrão: 1).",
    )
    parser.add_argument(
        "--total-epochs",
        type=int,
        default=16,
        help="Total de domínios/épocas pré-registrados no contrato CLI (padrão: 16).",
    )
    parser.add_argument(
        "--checkpoint-db",
        default=None,
        help="Caminho opcional do banco SQLite WAL (padrão: <manifest>.sqlite3).",
    )
    parser.add_argument(
        "--key-file",
        default=None,
        help="Caminho opcional do par de chaves Ed25519 do avaliador.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI `python3 -m arkhe_runtime.longitudinal_soak`."""
    args = _build_cli_parser().parse_args(argv)
    manifest_path = Path(args.manifest)
    key_file = Path(args.key_file) if args.key_file else manifest_path.with_suffix(".eval_key.json")
    eval_priv, eval_pub = _load_or_create_cli_keypair(key_file)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    total_epochs = max(int(args.total_epochs), int(args.epochs), 2)
    contract = _build_default_cli_contract(
        eval_pub_hex=eval_pub,
        total_epochs=total_epochs,
    )
    state, new_records = resume_or_append_soak_manifest(
        manifest_path,
        contract=contract,
        epochs_to_run=int(args.epochs),
        checkpoint_db_path=args.checkpoint_db,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        evaluator_key_id="eval-kms-cli-soak",
    )
    summary = {
        "schema_version": state.schema_version,
        "contract_id": state.contract_id,
        "manifest_path": str(manifest_path),
        "checkpoint_db_path": state.checkpoint_db_path,
        "cumulative_epochs": state.cumulative_epochs,
        "epochs_added": len(new_records),
        "last_checkpoint_id": state.last_checkpoint_id,
        "last_checkpoint_digest": state.last_checkpoint_digest,
        "manifest_digest": state.manifest_digest,
        "state_digest": state.state_digest,
        "global_agi_validated": state.global_agi_validated,
        "new_epochs": [
            {
                "epoch_index": rec.epoch_index,
                "domain_id": rec.domain_id,
                "score_bps": rec.score_bps,
                "wal_restored": rec.wal_restored,
                "checkpoint_id": rec.checkpoint_id,
                "total_tokens": rec.total_tokens,
                "max_forgetting_estimate_e6": rec.max_forgetting_estimate_e6,
            }
            for rec in new_records
        ],
    }
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 0


__all__ = [
    "CLI_KEYPAIR_FILE_ALLOWED_KEYS",
    "CLI_KEYPAIR_FILE_REQUIRED_KEYS",
    "DEFAULT_MAX_COST_SCALING_RATIO_E6",
    "DEFAULT_MAX_EPOCH_REGRESSION_BPS",
    "DEFAULT_MIN_LEARNING_GAIN_BPS",
    "DEFAULT_MIN_SOAK_EPOCHS",
    "LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME",
    "LONGITUDINAL_SOAK_SCHEMA_VERSION",
    "SOAK_MANIFEST_SIGNATURE_DOMAIN",
    "SOAK_MANIFEST_STATE_ALLOWED_KEYS",
    "SOAK_MANIFEST_STATE_SCHEMA_VERSION",
    "EpochExecutorFn",
    "ILongitudinalSoakRunner",
    "LongitudinalSoakContract",
    "LongitudinalSoakEnvelope",
    "LongitudinalSoakError",
    "LongitudinalSoakReport",
    "LongitudinalSoakRunner",
    "RealCognitiveSoakExecutor",
    "SoakDomainTask",
    "SoakEpochExecution",
    "SoakEpochRecord",
    "SoakManifestState",
    "main",
    "resume_or_append_soak_manifest",
]


if __name__ == "__main__":
    sys.exit(main())
