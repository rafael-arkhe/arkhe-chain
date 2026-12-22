"""Contrato e protocolo canônico de soak longitudinal multi-época (`H1`–`H4`).

Define o contrato fail-closed (`LongitudinalSoakEnvelope`, `LongitudinalSoakContract`,
`SoakDomainTask`, `SoakEpochExecution`, `SoakEpochRecord`, `LongitudinalSoakReport`
e `ILongitudinalSoakRunner`) integrando diretamente `EpisodeComputeLedger`
(`eval_harness/instrument.py`), `forgetting_estimate` (`eval_runner.py`) e os
checkpoints SQLite WAL cross-run de `AgenticCognitiveCycle` (`orchestrator.py`),
preservando invariavelmente `global_agi_validated = False`.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.eval_harness.instrument import (
    COMPUTE_GATE_HOLD,
    COMPUTE_GATE_READY,
    EPISTEMIC_LABEL_CONFIRMED,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
    EpisodeComputeLedger,
)
from arkhe_runtime.eval_receipt import (
    METRIC_SCALE_E6,
    EvaluatorKeyRegistry,
    quantize_e6,
    sha256_canonical,
)
from arkhe_runtime.eval_runner import (
    DEFAULT_MAX_DELTA_NORM,
    DEFAULT_MAX_FORGETTING,
    DEFAULT_MAX_WEIGHT_DELTA_BPS,
)
from arkhe_runtime.experiment_contract import ExperimentManifest

LONGITUDINAL_SOAK_SCHEMA_VERSION = "arkhe.longitudinal.soak.v1"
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
        """Retorna o digest SHA-256 canônico (64 hex) do contrato."""
        self.validate()
        return sha256_canonical(
            {
                "allows_global_agi_claim": False,
                "contract_id": self.contract_id.strip(),
                "domains": [
                    {
                        "domain_id": d.domain_id.strip(),
                        "epoch_index": d.epoch_index,
                        "heldout_suite_digest": sha256_canonical(d.to_heldout_suite_dict()),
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
        """Calcula o digest SHA-256 canônico (64 hex) do relatório longitudinal."""
        return sha256_canonical(self.to_canonical_dict())


@runtime_checkable
class ILongitudinalSoakRunner(Protocol):
    """Protocolo canônico de execução do soak longitudinal multi-época (H1–H4)."""

    def run(
        self,
        contract: LongitudinalSoakContract,
        *,
        epoch_executor: EpochExecutorFn,
        checkpoint_db_path: str | Path,
        evaluator_private_key_hex: str,
        key_registry: EvaluatorKeyRegistry,
        evaluator_key_id: str = "eval-kms-primary",
        issued_at: int | None = None,
    ) -> LongitudinalSoakReport:
        """Executa todas as épocas sequenciais com WAL cross-run e retorna relatório fail-closed."""
        ...


__all__ = [
    "DEFAULT_MAX_COST_SCALING_RATIO_E6",
    "DEFAULT_MAX_EPOCH_REGRESSION_BPS",
    "DEFAULT_MIN_LEARNING_GAIN_BPS",
    "DEFAULT_MIN_SOAK_EPOCHS",
    "LONGITUDINAL_SOAK_SCHEMA_VERSION",
    "EpochExecutorFn",
    "ILongitudinalSoakRunner",
    "LongitudinalSoakContract",
    "LongitudinalSoakEnvelope",
    "LongitudinalSoakError",
    "LongitudinalSoakReport",
    "SoakDomainTask",
    "SoakEpochExecution",
    "SoakEpochRecord",
]
