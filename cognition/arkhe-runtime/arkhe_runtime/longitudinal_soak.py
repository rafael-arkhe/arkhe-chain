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
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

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
    quantize_e6,
    sha256_canonical,
    verify_evaluation_receipt,
)
from arkhe_runtime.eval_runner import (
    DEFAULT_MAX_DELTA_NORM,
    DEFAULT_MAX_FORGETTING,
    DEFAULT_MAX_WEIGHT_DELTA_BPS,
    evaluate_checkpoints_and_sign,
)
from arkhe_runtime.experiment_contract import ExperimentManifest
from arkhe_runtime.orchestrator import AgenticCognitiveCycle, CheckpointIntegrityError

LONGITUDINAL_SOAK_SCHEMA_VERSION = "arkhe.longitudinal.soak.v1"
SOAK_MANIFEST_STATE_SCHEMA_VERSION = "arkhe.longitudinal.soak.manifest.v1"
SOAK_MANIFEST_SIGNATURE_DOMAIN = b"ARKHE:LONGITUDINAL:SOAK:MANIFEST:v1\x00"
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
        """Calcula o digest SHA-256 canônico (64 hex) do payload do manifesto."""
        return sha256_canonical(self.to_payload_dict())

    def sign(self, private_key_hex: str) -> SoakManifestState:
        """Assina o estado do manifesto com Ed25519 e retorna uma nova instância assinada."""
        raise NotImplementedError("SoakManifestState.sign será implementado no commit 2.")

    def verify(self, *, key_registry: EvaluatorKeyRegistry | None = None) -> None:
        """Valida integridade do digest e assinatura Ed25519 do manifesto em modo fail-closed."""
        raise NotImplementedError("SoakManifestState.verify será implementado no commit 2.")

    def to_json_dict(self) -> dict[str, Any]:
        """Serializa o estado assinado do manifesto para persistência JSON."""
        payload = self.to_payload_dict()
        payload["signature_hex"] = self.signature_hex
        payload["state_digest"] = self.state_digest
        return payload

    @classmethod
    def from_json_dict(cls, data: Mapping[str, Any]) -> SoakManifestState:
        """Reconstrói `SoakManifestState` a partir de dicionário JSON com validação fail-closed."""
        raise NotImplementedError("SoakManifestState.from_json_dict será implementado no commit 2.")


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

    def __call__(
        self,
        domain: SoakDomainTask,
        cycle: AgenticCognitiveCycle,
        prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        """Executa uma época real no runtime cognitivo e produz `SoakEpochExecution` auditável."""
        raise NotImplementedError(
            "RealCognitiveSoakExecutor.__call__ será implementado no commit 2."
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
        """Executa `N` épocas sequenciais com WAL cross-run e retorna relatório fail-closed."""
        if not isinstance(contract, LongitudinalSoakContract):
            raise LongitudinalSoakError(
                "Parâmetro 'contract' deve ser LongitudinalSoakContract válido.",
                reason="invalid_longitudinal_soak_contract",
            )
        contract.validate()
        if not callable(epoch_executor):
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
            epoch_idx = domain.epoch_index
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

            execution = epoch_executor(domain, cycle, prev_weights)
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

            epoch_records.append(
                SoakEpochRecord(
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
            )

            prev_checkpoint_id = committed_handle.state_id
            prev_checkpoint_digest = committed_handle.digest
            prev_weights = candidate_checkpoint["weights"]
            prior_checkpoints.append(candidate_checkpoint)
            # Destrói a instância do ciclo para garantir recarga real via WAL na próxima época.
            del cycle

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
        raise NotImplementedError(
            "LongitudinalSoakRunner.run_next_epoch_from_manifest será implementado no commit 2."
        )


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
    raise NotImplementedError("resume_or_append_soak_manifest será implementado no commit 2.")


__all__ = [
    "DEFAULT_MAX_COST_SCALING_RATIO_E6",
    "DEFAULT_MAX_EPOCH_REGRESSION_BPS",
    "DEFAULT_MIN_LEARNING_GAIN_BPS",
    "DEFAULT_MIN_SOAK_EPOCHS",
    "LONGITUDINAL_SOAK_SCHEMA_VERSION",
    "SOAK_MANIFEST_SIGNATURE_DOMAIN",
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
    "resume_or_append_soak_manifest",
]
