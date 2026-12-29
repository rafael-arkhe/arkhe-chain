"""Contratos mínimos de avaliação independente e evidência negativa do Reality Compiler.

Escopo (Rank 2 — sem exportação PROV-DM/RO-Crate 1.3 e sem laboratório RC-LAB-001):

- ``HoldoutVault`` (``RC-M11``): isolamento *fail-closed* de conjuntos de holdout
  contra vazamento para geração, treinamento e ajuste de hiperparâmetros
  (invariantes ``RC-I08``, ``RC-I09``, ``RC-AC15``, erro ``RIR-E-SEM-004``).
- ``NegativeEvidenceLedger`` (``RC-M12``): ledger *append-only* encadeado por
  SHA-256 sobre JSON canônico RFC 8785 (``f01_jcs_core``) para preservação
  obrigatória de resultados negativos, contradições, refutações e linhagem de
  revisões (invariantes ``RC-I10``, ``RC-I12``, ``RC-AC16``, ``RC-AC25``).

Módulo estritamente stdlib-only (reutilizando ``arkhe_runtime.f01_jcs_core``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

REALITY_EVAL_MINIMAL_SCHEMA_VERSION = "arkhe.reality_eval.minimal.v1"
HOLDOUT_VAULT_DIGEST_DOMAIN = "ARKHE:RC-M11:HOLDOUT_VAULT:v1"
NEGATIVE_EVIDENCE_DIGEST_DOMAIN = "ARKHE:RC-M12:NEGATIVE_EVIDENCE_LEDGER:v1"
GENESIS_HASH = "0" * 64

ERROR_HOLDOUT_LEAKAGE = "RIR-E-SEM-004"
ERROR_HOLDOUT_CIRCULAR_VERIFICATION = "RC-E-HOLDOUT-CIRCULAR"
ERROR_HOLDOUT_INVALID = "RC-E-HOLDOUT-INVALID"
ERROR_HOLDOUT_NOT_FOUND = "RC-E-HOLDOUT-NOT-FOUND"
ERROR_HOLDOUT_INTEGRITY = "RC-E-HOLDOUT-INTEGRITY"

ERROR_NEGATIVE_EVIDENCE_DROPPED = "RC-E-NEG-DROPPED"
ERROR_NEGATIVE_EVIDENCE_IMMUTABLE = "RC-E-NEG-IMMUTABLE"
ERROR_NEGATIVE_EVIDENCE_TAMPERED = "RC-E-NEG-TAMPERED"
ERROR_NEGATIVE_EVIDENCE_INVALID = "RC-E-NEG-INVALID"

ScalarValue = str | int | float | bool


class RealityEvalError(ValueError):
    """Erro base fail-closed dos contratos mínimos do Reality Compiler."""

    def __init__(
        self,
        message: str,
        *,
        code: str = ERROR_HOLDOUT_INVALID,
        invariant: str = "RC-I08",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.invariant = invariant


class HoldoutLeakageError(RealityEvalError):
    """Erro fail-closed emitido ao detectar tentativa de acesso ou vazamento de holdout."""

    def __init__(
        self,
        message: str,
        *,
        code: str = ERROR_HOLDOUT_LEAKAGE,
        invariant: str = "RC-I08",
    ) -> None:
        super().__init__(message, code=code, invariant=invariant)


class NegativeEvidenceTamperError(RealityEvalError):
    """Erro fail-closed emitido ao detectar descarte, deleção ou adulteração de evidência negativa."""

    def __init__(
        self,
        message: str,
        *,
        code: str = ERROR_NEGATIVE_EVIDENCE_DROPPED,
        invariant: str = "RC-I10",
    ) -> None:
        super().__init__(message, code=code, invariant=invariant)


class DatasetUsage(str, Enum):
    """Classificação operacional de uso de um conjunto de dados."""

    TRAIN = "TRAIN"
    VALIDATION = "VALIDATION"
    HOLDOUT = "HOLDOUT"


class ActorRole(str, Enum):
    """Papel do ator que solicita operação sobre um conjunto de dados."""

    GENERATOR = "GENERATOR"
    TRAINER = "TRAINER"
    HYPERPARAM_TUNER = "HYPERPARAM_TUNER"
    INDEPENDENT_EVALUATOR = "INDEPENDENT_EVALUATOR"
    AUDITOR = "AUDITOR"


class EvaluationPhase(str, Enum):
    """Fase do ciclo científico em que a operação ocorre."""

    GENERATION = "GENERATION"
    TRAINING = "TRAINING"
    HYPERPARAM_TUNING = "HYPERPARAM_TUNING"
    INDEPENDENT_EVALUATION = "INDEPENDENT_EVALUATION"
    AUDIT = "AUDIT"


class DatasetOperation(str, Enum):
    """Operação solicitada sobre um conjunto de dados."""

    TRAIN = "TRAIN"
    GENERATE = "GENERATE"
    TUNE = "TUNE"
    EVALUATE = "EVALUATE"
    INSPECT_METADATA = "INSPECT_METADATA"


class NegativeEvidenceKind(str, Enum):
    """Categoria epistemológica de evidência negativa preservada em RC-M12."""

    CONTRADICTION = "CONTRADICTION"
    REFUTATION = "REFUTATION"
    NULL_RESULT = "NULL_RESULT"
    GENERALIZATION_FAILURE = "GENERALIZATION_FAILURE"
    REPLICATION_FAILURE = "REPLICATION_FAILURE"


class RevisionStatus(str, Enum):
    """Estado de revisão de uma hipótese no histórico científico."""

    PROPOSED = "PROPOSED"
    CONTESTED = "CONTESTED"
    REFUTED = "REFUTED"
    REVISED = "REVISED"


@dataclass(frozen=True)
class HoldoutRecord:
    """Registro individual selado dentro de um split de holdout."""

    record_id: str
    payload: Mapping[str, Any]
    record_digest: str


@dataclass(frozen=True)
class HoldoutSplit:
    """Split de holdout selado e imutável gerenciado pelo ``HoldoutVault``."""

    split_id: str
    usage: DatasetUsage
    source_provenance: str
    records: tuple[HoldoutRecord, ...]
    split_digest: str
    generator_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class HoldoutAccessReceipt:
    """Recibo auditável e encadeado por digest de qualquer tentativa de acesso ao holdout."""

    receipt_id: str
    split_id: str
    actor_id: str
    actor_role: ActorRole
    phase: EvaluationPhase
    operation: DatasetOperation
    granted: bool
    reason_code: str
    split_digest: str
    receipt_digest: str


@dataclass(frozen=True)
class HoldoutEvaluationReport:
    """Relatório canônico produzido por avaliação independente cega sobre um holdout."""

    split_id: str
    evaluator_id: str
    generator_id: str
    record_count: int
    metrics: tuple[tuple[str, ScalarValue], ...]
    split_digest: str
    report_digest: str


@dataclass(frozen=True)
class NegativeEvidenceEntry:
    """Entrada imutável e encadeada no ``NegativeEvidenceLedger`` (``RC-M12``)."""

    sequence: int
    entry_id: str
    hypothesis_id: str
    revision_id: str
    kind: NegativeEvidenceKind
    summary: str
    evidence_digest: str
    source_provenance: str
    metadata: tuple[tuple[str, ScalarValue], ...]
    prev_entry_hash: str
    entry_hash: str


@dataclass(frozen=True)
class RevisionLineageRecord:
    """Registro imutável de revisão de hipótese com carregamento obrigatório de evidências negativas."""

    hypothesis_id: str
    revision_id: str
    parent_revision_id: str | None
    status: RevisionStatus
    revision_reason: str
    carried_negative_entry_ids: tuple[str, ...]
    lineage_hash: str


class HoldoutVault:
    """Cofre fail-closed de isolamento de holdout (``RC-M11`` / ``RC-I08``)."""

    def __init__(self) -> None:
        raise NotImplementedError("HoldoutVault ainda não implementado.")

    def seal_holdout(
        self,
        split_id: str,
        records: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        source_provenance: str,
        generator_ids: Sequence[str] = (),
    ) -> HoldoutSplit:
        """Sela um split de holdout com digests canônicos JCS e proteção contra mutação."""
        raise NotImplementedError("HoldoutVault.seal_holdout ainda não implementado.")

    def assert_no_leakage(
        self,
        *,
        actor_id: str,
        actor_role: ActorRole,
        phase: EvaluationPhase,
        operation: DatasetOperation,
        dataset_ids: Sequence[str] = (),
        candidate_records: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Bloqueia acesso indevido ou vazamento por conteúdo de holdout (``RIR-E-SEM-004``)."""
        raise NotImplementedError("HoldoutVault.assert_no_leakage ainda não implementado.")

    def read_for_independent_evaluation(
        self,
        split_id: str,
        *,
        evaluator_id: str,
        actor_role: ActorRole,
        phase: EvaluationPhase,
        operation: DatasetOperation = DatasetOperation.EVALUATE,
        generator_id: str | None = None,
    ) -> tuple[HoldoutRecord, ...]:
        """Concede cópia defensiva imutável apenas para avaliador independente em fase de avaliação."""
        raise NotImplementedError(
            "HoldoutVault.read_for_independent_evaluation ainda não implementado."
        )

    def evaluate_blind(
        self,
        split_id: str,
        *,
        evaluator_id: str,
        generator_id: str,
        evaluator_fn: Callable[[tuple[HoldoutRecord, ...]], Mapping[str, ScalarValue]],
    ) -> HoldoutEvaluationReport:
        """Executa avaliação cega independente sem permitir mutação dos dados originais."""
        raise NotImplementedError("HoldoutVault.evaluate_blind ainda não implementado.")

    def audit_log(self) -> tuple[HoldoutAccessReceipt, ...]:
        """Retorna a trilha imutável de recibos de acesso (concedidos e bloqueados)."""
        raise NotImplementedError("HoldoutVault.audit_log ainda não implementado.")

    def verify_integrity(self) -> bool:
        """Reverifica digests canônicos de todos os splits selados e recibos de auditoria."""
        raise NotImplementedError("HoldoutVault.verify_integrity ainda não implementado.")


class NegativeEvidenceLedger:
    """Ledger append-only de evidências negativas e linhagem de revisões (``RC-M12`` / ``RC-I10``)."""

    def __init__(self) -> None:
        raise NotImplementedError("NegativeEvidenceLedger ainda não implementado.")

    @property
    def head_hash(self) -> str:
        """Hash canônico da última entrada registrada (ou ``GENESIS_HASH`` se vazio)."""
        raise NotImplementedError("NegativeEvidenceLedger.head_hash ainda não implementado.")

    def append_negative_evidence(
        self,
        *,
        entry_id: str,
        hypothesis_id: str,
        revision_id: str,
        kind: NegativeEvidenceKind,
        summary: str,
        evidence_digest: str,
        source_provenance: str,
        metadata: Mapping[str, ScalarValue] | None = None,
    ) -> NegativeEvidenceEntry:
        """Acrescenta evidência negativa imutável encadeada por SHA-256 sobre JCS."""
        raise NotImplementedError(
            "NegativeEvidenceLedger.append_negative_evidence ainda não implementado."
        )

    def record_revision(
        self,
        *,
        hypothesis_id: str,
        revision_id: str,
        parent_revision_id: str | None,
        status: RevisionStatus,
        revision_reason: str,
        acknowledged_negative_entry_ids: Sequence[str],
    ) -> RevisionLineageRecord:
        """Registra revisão exigindo preservação explícita de todas as evidências negativas prévias."""
        raise NotImplementedError("NegativeEvidenceLedger.record_revision ainda não implementado.")

    def entries(self, *, hypothesis_id: str | None = None) -> tuple[NegativeEvidenceEntry, ...]:
        """Retorna tupla imutável das evidências negativas registradas."""
        raise NotImplementedError("NegativeEvidenceLedger.entries ainda não implementado.")

    def revisions(self, *, hypothesis_id: str | None = None) -> tuple[RevisionLineageRecord, ...]:
        """Retorna tupla imutável da linhagem histórica de revisões."""
        raise NotImplementedError("NegativeEvidenceLedger.revisions ainda não implementado.")

    def export_snapshot(self) -> dict[str, Any]:
        """Exporta snapshot canônico auditável do ledger e de sua linhagem."""
        raise NotImplementedError("NegativeEvidenceLedger.export_snapshot ainda não implementado.")

    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, Any]) -> NegativeEvidenceLedger:
        """Reconstrói e valida o ledger a partir de snapshot em modo fail-closed."""
        raise NotImplementedError("NegativeEvidenceLedger.from_snapshot ainda não implementado.")

    def assert_no_evidence_dropped(self, candidate_snapshot: Mapping[str, Any]) -> None:
        """Garante que nenhuma evidência negativa registrada foi omitida ou alterada no snapshot."""
        raise NotImplementedError(
            "NegativeEvidenceLedger.assert_no_evidence_dropped ainda não implementado."
        )

    def delete_entry(self, entry_id: str) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NotImplementedError("NegativeEvidenceLedger.delete_entry ainda não implementado.")

    def drop_entry(self, entry_id: str) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NotImplementedError("NegativeEvidenceLedger.drop_entry ainda não implementado.")

    def clear(self) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NotImplementedError("NegativeEvidenceLedger.clear ainda não implementado.")

    def truncate(self, keep_count: int) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NotImplementedError("NegativeEvidenceLedger.truncate ainda não implementado.")

    def verify_chain(self) -> bool:
        """Verifica integralmente a cadeia de hashes do gênese até ``head_hash`` e a linhagem."""
        raise NotImplementedError("NegativeEvidenceLedger.verify_chain ainda não implementado.")


__all__ = [
    "ERROR_HOLDOUT_CIRCULAR_VERIFICATION",
    "ERROR_HOLDOUT_INTEGRITY",
    "ERROR_HOLDOUT_INVALID",
    "ERROR_HOLDOUT_LEAKAGE",
    "ERROR_HOLDOUT_NOT_FOUND",
    "ERROR_NEGATIVE_EVIDENCE_DROPPED",
    "ERROR_NEGATIVE_EVIDENCE_IMMUTABLE",
    "ERROR_NEGATIVE_EVIDENCE_INVALID",
    "ERROR_NEGATIVE_EVIDENCE_TAMPERED",
    "GENESIS_HASH",
    "HOLDOUT_VAULT_DIGEST_DOMAIN",
    "NEGATIVE_EVIDENCE_DIGEST_DOMAIN",
    "REALITY_EVAL_MINIMAL_SCHEMA_VERSION",
    "ActorRole",
    "DatasetOperation",
    "DatasetUsage",
    "EvaluationPhase",
    "HoldoutAccessReceipt",
    "HoldoutEvaluationReport",
    "HoldoutLeakageError",
    "HoldoutRecord",
    "HoldoutSplit",
    "HoldoutVault",
    "NegativeEvidenceEntry",
    "NegativeEvidenceKind",
    "NegativeEvidenceLedger",
    "NegativeEvidenceTamperError",
    "RealityEvalError",
    "RevisionLineageRecord",
    "RevisionStatus",
]
