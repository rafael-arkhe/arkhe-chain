"""Contratos e motor de avaliação independente, revisão de teorias e RC-LAB-001.

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft
Escopo: Onda 1 — PR 3/3 (`RC-M11`, `RC-M12`, `RC-I12..RC-I16`, `RC-AC21`, `RC-LAB-001`).
Módulo autocontido usando exclusivamente a biblioteca padrão do Python 3.11+.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import NoReturn, Protocol, runtime_checkable

GENESIS_HASH: str = "0" * 64


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityCompilerEvaluationError(Exception):
    """Erro base fail-closed para avaliação empírica e revisão de teorias."""


class HoldoutLeakageError(RealityCompilerEvaluationError):
    """Violação de isolamento ou exaustão/reuso indevido do conjunto de holdout (RC-I12)."""


class NegativeEvidenceTamperError(RealityCompilerEvaluationError):
    """Violação de imutabilidade ou adulteração da cadeia hash no ledger negativo (RC-I13)."""


class EmpiricalConflationError(RealityCompilerEvaluationError):
    """Tentativa inválida de promover validade empírica via prova formal de software (RC-I15/RC-AC21)."""


class UnfalsifiableConsciousnessClaimError(RealityCompilerEvaluationError):
    """Alegação sobre consciência rejeitada por violar a disciplina epistêmica tau (RC-I16)."""


# ---------------------------------------------------------------------------
# Enumerações canônicas
# ---------------------------------------------------------------------------


class EvaluationPhase(str, Enum):
    """Fases do ciclo de vida de isolamento do conjunto de holdout selado."""

    TRAINING_OR_DISCOVERY = "TRAINING_OR_DISCOVERY"
    INDEPENDENT_EVALUATION = "INDEPENDENT_EVALUATION"
    ARCHIVED = "ARCHIVED"


class RevisionCycleStage(str, Enum):
    """Estágios recursivos explícitos de revisão científica de teorias (RD-01..RD-04)."""

    RD_01_INGEST_AND_MODEL = "RD_01_INGEST_AND_MODEL"
    RD_02_PREDICT_AND_INTERVENE = "RD_02_PREDICT_AND_INTERVENE"
    RD_03_INDEPENDENT_EVALUATION = "RD_03_INDEPENDENT_EVALUATION"
    RD_04_THEORY_REVISION = "RD_04_THEORY_REVISION"


class EmpiricalValidityStatus(str, Enum):
    """Veredito empírico independente produzido pela avaliação em holdout selado."""

    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FALSIFIED = "FALSIFIED"
    UNDERDETERMINED = "UNDERDETERMINED"


class SoftwareFormalProofStatus(str, Enum):
    """Estado de verificação formal de código (Lean/WASM), estritamente separado da validade empírica."""

    UNVERIFIED = "UNVERIFIED"
    LEAN_OR_WASM_PROVED = "LEAN_OR_WASM_PROVED"
    FAILED = "FAILED"


class ConsciousnessClaimCategory(str, Enum):
    """Categoria epistêmica de uma alegação na extensão de pesquisa em consciência."""

    FUNCTIONAL_BEHAVIORAL = "FUNCTIONAL_BEHAVIORAL"
    PHENOMENAL_QUALIA = "PHENOMENAL_QUALIA"
    UNANCHORED_PHI = "UNANCHORED_PHI"


# ---------------------------------------------------------------------------
# Contratos de dados imutáveis (frozen dataclasses)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ObservationRecord:
    """Observação empírica imutável usada em partições de treino e holdout."""

    record_id: str
    x: float
    y: float
    metadata: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class HoldoutCommitment:
    """Compromisso criptográfico SHA-256 do conjunto de holdout selado."""

    vault_id: str
    commitment_sha256: str
    record_count: int
    initial_audit_token_hash: str


@dataclass(frozen=True)
class HoldoutAccessReceipt:
    """Recibo auditável de uma abertura autorizada do holdout selado."""

    vault_id: str
    audit_token_hash: str
    evaluation_round: int
    commitment_sha256: str
    record_count: int


@dataclass(frozen=True)
class NegativeEvidenceEntry:
    """Registro append-only encadeado por SHA-256 de uma evidência negativa ou falsificação."""

    sequence: int
    hypothesis_id: str
    theory_version: int
    reason: str
    residual_rmse: float
    holdout_commitment_sha256: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class TheoryHypothesis:
    """Versão imutável de uma hipótese científica candidata sob revisão."""

    hypothesis_id: str
    model_family: str
    version: int
    parameters: tuple[tuple[str, float], ...]
    scope_domain: str
    software_formal_proof: SoftwareFormalProofStatus = SoftwareFormalProofStatus.UNVERIFIED


@dataclass(frozen=True)
class EmpiricalEvaluationMetrics:
    """Métricas empíricas independentes obtidas sobre o holdout selado."""

    hypothesis_id: str
    theory_version: int
    rmse: float
    max_abs_error: float
    sample_count: int
    holdout_commitment_sha256: str
    audit_token_hash: str


@dataclass(frozen=True)
class RevisionCycleTrace:
    """Rastro auditável de execução de um estágio RD-01..RD-04."""

    stage: RevisionCycleStage
    hypothesis_id: str
    summary: str
    artifact_sha256: str


@dataclass(frozen=True)
class TheoryRevisionRecord:
    """Resultado imutável de uma rodada completa de avaliação e revisão de teoria."""

    hypothesis: TheoryHypothesis
    status: EmpiricalValidityStatus
    software_formal_proof: SoftwareFormalProofStatus
    metrics: EmpiricalEvaluationMetrics | None
    negative_evidence_hash: str | None
    cycle_trace: tuple[RevisionCycleTrace, ...]


@dataclass(frozen=True)
class AblationProtocol:
    """Protocolo de ablação pré-registrado exigido pela disciplina epistêmica tau."""

    protocol_id: str
    preregistration_sha256: str
    null_hypothesis: str
    operational_metric: str
    perturbation_target: str
    min_effect_size: float


@dataclass(frozen=True)
class ConsciousnessClaim:
    """Alegação submetida à extensão de pesquisa em consciência (RC-I16)."""

    claim_id: str
    statement: str
    category: ConsciousnessClaimCategory
    functional_prediction: str
    ablation_protocol: AblationProtocol | None = None
    tau_observable: bool = True


@dataclass(frozen=True)
class ConsciousnessAdmissibilityVerdict:
    """Veredito de admissibilidade sob disciplina epistêmica tau."""

    claim_id: str
    admitted: bool
    tau_disciplined: bool
    preregistration_sha256: str
    reason: str


@dataclass(frozen=True)
class RcLab001Report:
    """Relatório auditável e reproduzível do laboratório inicial RC-LAB-001."""

    lab_id: str
    seed: int
    true_law_equation: str
    train_count: int
    holdout_count: int
    holdout_commitment_sha256: str
    linear_revision: TheoryRevisionRecord
    quadratic_revision: TheoryRevisionRecord
    ledger_head_hash: str
    ledger_length: int
    cycle_stages_completed: tuple[RevisionCycleStage, ...]
    report_sha256: str


# ---------------------------------------------------------------------------
# Protocolos públicos (`RC-M11`, `RC-M12`, `RC-I16`)
# ---------------------------------------------------------------------------


@runtime_checkable
class HoldoutVaultProtocol(Protocol):
    """Interface pública de cofre de holdout selado (RC-M11 / RC-I12)."""

    @property
    def phase(self) -> EvaluationPhase: ...

    @property
    def commitment(self) -> HoldoutCommitment: ...

    @property
    def evaluation_round(self) -> int: ...

    def enter_independent_evaluation(self) -> None: ...

    def rotate_audit_token(self, new_audit_token: str) -> str: ...

    def open_for_evaluation(
        self, audit_token: str
    ) -> tuple[tuple[ObservationRecord, ...], HoldoutAccessReceipt]: ...

    def archive(self) -> None: ...


@runtime_checkable
class NegativeEvidenceLedgerProtocol(Protocol):
    """Interface pública de ledger append-only de evidências negativas (RC-M11 / RC-I13)."""

    @property
    def entries(self) -> tuple[NegativeEvidenceEntry, ...]: ...

    @property
    def head_hash(self) -> str: ...

    def append_falsification(
        self,
        *,
        hypothesis_id: str,
        theory_version: int,
        reason: str,
        residual_rmse: float,
        holdout_commitment_sha256: str,
    ) -> NegativeEvidenceEntry: ...

    def verify_integrity(self) -> str: ...


@runtime_checkable
class TheoryRevisionEngineProtocol(Protocol):
    """Interface pública do motor de revisão de teorias RD-01..RD-04 (RC-M12)."""

    @property
    def history(self) -> tuple[TheoryRevisionRecord, ...]: ...

    def promote_from_software_proof_only(self, hypothesis: TheoryHypothesis) -> NoReturn: ...

    def evaluate_and_revise(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
    ) -> TheoryRevisionRecord: ...

    def run_revision_cycle(
        self,
        *,
        hypothesis: TheoryHypothesis,
        predictor: Callable[[float], float],
        vault: HoldoutVaultProtocol,
        audit_token: str,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        ingest_summary: str = "",
        intervention_summary: str = "",
    ) -> TheoryRevisionRecord: ...


@runtime_checkable
class ConsciousnessExtensionProtocol(Protocol):
    """Interface pública da extensão de pesquisa em consciência sob disciplina tau (RC-I16)."""

    def evaluate_claim(self, claim: ConsciousnessClaim) -> ConsciousnessAdmissibilityVerdict: ...


# ---------------------------------------------------------------------------
# Assinaturas públicas das classes concretas e do laboratório RC-LAB-001
# ---------------------------------------------------------------------------


class SealedHoldoutVault:
    """Cofre de holdout selado por SHA-256 com bloqueio fail-closed contra vazamento e reuso."""

    def __init__(
        self,
        records: Sequence[ObservationRecord],
        *,
        audit_token: str,
        vault_id: str = "rc-holdout-vault",
    ) -> None:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def phase(self) -> EvaluationPhase:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def commitment(self) -> HoldoutCommitment:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def evaluation_round(self) -> int:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def enter_independent_evaluation(self) -> None:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def rotate_audit_token(self, new_audit_token: str) -> str:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def open_for_evaluation(
        self, audit_token: str
    ) -> tuple[tuple[ObservationRecord, ...], HoldoutAccessReceipt]:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def archive(self) -> None:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")


class NegativeEvidenceLedger:
    """Ledger append-only encadeado por SHA-256 para preservação obrigatória de falsificações."""

    def __init__(self) -> None:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def entries(self) -> tuple[NegativeEvidenceEntry, ...]:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def head_hash(self) -> str:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def append_falsification(
        self,
        *,
        hypothesis_id: str,
        theory_version: int,
        reason: str,
        residual_rmse: float,
        holdout_commitment_sha256: str,
    ) -> NegativeEvidenceEntry:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def verify_integrity(self) -> str:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def delete(self, sequence: int) -> NoReturn:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def overwrite(self, sequence: int, entry: NegativeEvidenceEntry) -> NoReturn:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def clear(self) -> NoReturn:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")


class TheoryRevisionEngine:
    """Motor de revisão recursiva de teorias RD-01..RD-04 com separação estrita formal vs empírica."""

    def __init__(self, ledger: NegativeEvidenceLedgerProtocol) -> None:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    @property
    def history(self) -> tuple[TheoryRevisionRecord, ...]:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def promote_from_software_proof_only(self, hypothesis: TheoryHypothesis) -> NoReturn:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def evaluate_and_revise(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
    ) -> TheoryRevisionRecord:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")

    def run_revision_cycle(
        self,
        *,
        hypothesis: TheoryHypothesis,
        predictor: Callable[[float], float],
        vault: HoldoutVaultProtocol,
        audit_token: str,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        ingest_summary: str = "",
        intervention_summary: str = "",
    ) -> TheoryRevisionRecord:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")


class ConsciousnessResearchExtension:
    """Extensão de pesquisa em consciência que impõe disciplina epistêmica tau fail-closed."""

    def evaluate_claim(self, claim: ConsciousnessClaim) -> ConsciousnessAdmissibilityVerdict:
        raise NotImplementedError("Implementação completa será adicionada no Commit 2.")


def run_rc_lab_001(seed: int = 42) -> RcLab001Report:
    """Executa ponta-a-ponta o laboratório inicial RC-LAB-001 (Symbolic Law Discovery)."""
    raise NotImplementedError("Implementação completa será adicionada no Commit 2.")
