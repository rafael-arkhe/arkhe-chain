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

import hashlib
import hmac
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    is_strict_sha256_hex,
    jcs_canonical_bytes,
    normalize_utf8_nfc,
)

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


def _normalize_text(
    value: Any,
    *,
    field_name: str,
    code: str,
    invariant: str,
    allow_whitespace_controls: bool = False,
) -> str:
    """Valida string não vazia em UTF-8 estrito + NFC, rejeitando bytes NUL/controles."""
    if not isinstance(value, str):
        raise RealityEvalError(
            f"Campo '{field_name}' deve ser string, recebido {type(value).__name__}.",
            code=code,
            invariant=invariant,
        )
    try:
        normalized = normalize_utf8_nfc(value)
    except F01JcsCanonicalizationError as exc:
        raise RealityEvalError(
            f"Campo '{field_name}' contém UTF-8 inválido: {exc}.",
            code=code,
            invariant=invariant,
        ) from exc
    if not normalized.strip():
        raise RealityEvalError(
            f"Campo '{field_name}' não pode ser vazio.",
            code=code,
            invariant=invariant,
        )
    for ch in normalized:
        char_code = ord(ch)
        if char_code == 0 or char_code == 0x7F:
            raise RealityEvalError(
                f"Campo '{field_name}' contém caractere de controle proibido (0x{char_code:02x}).",
                code=code,
                invariant=invariant,
            )
        if char_code < 0x20:
            if allow_whitespace_controls and ch in ("\n", "\r", "\t"):
                continue
            raise RealityEvalError(
                f"Campo '{field_name}' contém caractere de controle proibido (0x{char_code:02x}).",
                code=code,
                invariant=invariant,
            )
    return normalized


def _normalize_scalar(
    value: Any,
    *,
    field_name: str,
    code: str,
    invariant: str,
) -> ScalarValue:
    """Normaliza valor escalar determinístico (`-0.0 -> 0.0`, rejeita `NaN`/`Inf`)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RealityEvalError(
                f"Campo '{field_name}' contém número ponto flutuante não finito: {value!r}.",
                code=code,
                invariant=invariant,
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        try:
            normalized = normalize_utf8_nfc(value)
        except F01JcsCanonicalizationError as exc:
            raise RealityEvalError(
                f"Campo '{field_name}' contém UTF-8 inválido: {exc}.",
                code=code,
                invariant=invariant,
            ) from exc
        if "\x00" in normalized:
            raise RealityEvalError(
                f"Campo '{field_name}' contém byte NUL proibido.",
                code=code,
                invariant=invariant,
            )
        return normalized
    raise RealityEvalError(
        f"Campo '{field_name}' deve ser escalar (str|int|float|bool), recebido {type(value).__name__}.",
        code=code,
        invariant=invariant,
    )


def _normalize_scalar_mapping(
    raw: Mapping[str, ScalarValue] | None,
    *,
    field_name: str,
    code: str,
    invariant: str,
) -> tuple[tuple[str, ScalarValue], ...]:
    """Normaliza mapeamento escalar em tupla ordenada imutável, rejeitando colisões NFC."""
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise RealityEvalError(
            f"Campo '{field_name}' deve ser mapeamento, recebido {type(raw).__name__}.",
            code=code,
            invariant=invariant,
        )
    seen: dict[str, ScalarValue] = {}
    for raw_key, raw_val in raw.items():
        key = _normalize_text(
            raw_key,
            field_name=f"{field_name}.key",
            code=code,
            invariant=invariant,
        )
        if key in seen:
            raise RealityEvalError(
                f"Chave duplicada após normalização NFC em '{field_name}': {key!r}.",
                code=code,
                invariant=invariant,
            )
        seen[key] = _normalize_scalar(
            raw_val,
            field_name=f"{field_name}[{key!r}]",
            code=code,
            invariant=invariant,
        )
    return tuple(sorted(seen.items(), key=lambda item: item[0]))


def _freeze_json_value(
    value: Any,
    *,
    field_name: str,
    code: str,
    invariant: str,
) -> Any:
    """Clona e congela recursivamente um valor JSON compatível com JCS (NFC + imutável)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RealityEvalError(
                f"Campo '{field_name}' contém número ponto flutuante não finito: {value!r}.",
                code=code,
                invariant=invariant,
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        try:
            normalized = normalize_utf8_nfc(value)
        except F01JcsCanonicalizationError as exc:
            raise RealityEvalError(
                f"Campo '{field_name}' contém UTF-8 inválido: {exc}.",
                code=code,
                invariant=invariant,
            ) from exc
        if "\x00" in normalized:
            raise RealityEvalError(
                f"Campo '{field_name}' contém byte NUL proibido.",
                code=code,
                invariant=invariant,
            )
        return normalized
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_json_value(
                item,
                field_name=f"{field_name}[{idx}]",
                code=code,
                invariant=invariant,
            )
            for idx, item in enumerate(value)
        )
    if isinstance(value, Mapping):
        frozen_dict: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                raise RealityEvalError(
                    f"Chave de objeto em '{field_name}' deve ser string, recebido {type(raw_key).__name__}.",
                    code=code,
                    invariant=invariant,
                )
            try:
                norm_key = normalize_utf8_nfc(raw_key)
            except F01JcsCanonicalizationError as exc:
                raise RealityEvalError(
                    f"Chave em '{field_name}' contém UTF-8 inválido: {exc}.",
                    code=code,
                    invariant=invariant,
                ) from exc
            if norm_key in frozen_dict:
                raise RealityEvalError(
                    f"Colisão de chaves após normalização NFC em '{field_name}': {norm_key!r}.",
                    code=code,
                    invariant=invariant,
                )
            frozen_dict[norm_key] = _freeze_json_value(
                raw_val,
                field_name=f"{field_name}[{norm_key!r}]",
                code=code,
                invariant=invariant,
            )
        return MappingProxyType(frozen_dict)
    raise RealityEvalError(
        f"Tipo não suportado em '{field_name}': {type(value).__name__}.",
        code=code,
        invariant=invariant,
    )


def _unfreeze_json_value(value: Any) -> Any:
    """Converte estruturas congeladas (``MappingProxyType``/``tuple``) para tipos JSON puros."""
    if isinstance(value, Mapping):
        return {k: _unfreeze_json_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_unfreeze_json_value(item) for item in value]
    return value


def _domain_sha256(
    domain: str,
    payload: Any,
    *,
    code: str,
    invariant: str,
) -> str:
    """Calcula SHA-256 separado por domínio sobre ``UTF-8 -> NFC -> JCS`` (RFC 8785)."""
    try:
        canonical = jcs_canonical_bytes(_unfreeze_json_value(payload))
    except F01JcsCanonicalizationError as exc:
        raise RealityEvalError(
            f"Falha na canonicalização JCS sob domínio '{domain}': {exc}.",
            code=code,
            invariant=invariant,
        ) from exc
    prefix = f"{domain}\x00".encode()
    return hashlib.sha256(prefix + canonical).hexdigest()


def _compute_record_digest(payload: Mapping[str, Any]) -> str:
    return _domain_sha256(
        f"{HOLDOUT_VAULT_DIGEST_DOMAIN}:RECORD",
        payload,
        code=ERROR_HOLDOUT_INVALID,
        invariant="RC-I08",
    )


def _compute_split_digest(
    *,
    split_id: str,
    usage: DatasetUsage,
    source_provenance: str,
    records: Sequence[HoldoutRecord],
) -> str:
    canonical_payload = {
        "records": [
            {"record_digest": rec.record_digest, "record_id": rec.record_id} for rec in records
        ],
        "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
        "source_provenance": source_provenance,
        "split_id": split_id,
        "usage": usage.value,
    }
    return _domain_sha256(
        f"{HOLDOUT_VAULT_DIGEST_DOMAIN}:SPLIT",
        canonical_payload,
        code=ERROR_HOLDOUT_INVALID,
        invariant="RC-I08",
    )


def _compute_receipt_digest(
    *,
    receipt_id: str,
    split_id: str,
    actor_id: str,
    actor_role: ActorRole,
    phase: EvaluationPhase,
    operation: DatasetOperation,
    granted: bool,
    reason_code: str,
    split_digest: str,
) -> str:
    canonical_payload = {
        "actor_id": actor_id,
        "actor_role": actor_role.value,
        "granted": granted,
        "operation": operation.value,
        "phase": phase.value,
        "reason_code": reason_code,
        "receipt_id": receipt_id,
        "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
        "split_digest": split_digest,
        "split_id": split_id,
    }
    return _domain_sha256(
        f"{HOLDOUT_VAULT_DIGEST_DOMAIN}:RECEIPT",
        canonical_payload,
        code=ERROR_HOLDOUT_INTEGRITY,
        invariant="RC-I08",
    )


def _compute_negative_entry_hash(
    *,
    sequence: int,
    entry_id: str,
    hypothesis_id: str,
    revision_id: str,
    kind: NegativeEvidenceKind,
    summary: str,
    evidence_digest: str,
    source_provenance: str,
    metadata: tuple[tuple[str, ScalarValue], ...],
    prev_entry_hash: str,
) -> str:
    canonical_payload = {
        "entry_id": entry_id,
        "evidence_digest": evidence_digest,
        "hypothesis_id": hypothesis_id,
        "kind": kind.value,
        "metadata": dict(metadata),
        "prev_entry_hash": prev_entry_hash,
        "revision_id": revision_id,
        "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
        "sequence": sequence,
        "source_provenance": source_provenance,
        "summary": summary,
    }
    return _domain_sha256(
        f"{NEGATIVE_EVIDENCE_DIGEST_DOMAIN}:ENTRY",
        canonical_payload,
        code=ERROR_NEGATIVE_EVIDENCE_INVALID,
        invariant="RC-I10",
    )


def _compute_revision_lineage_hash(
    *,
    hypothesis_id: str,
    revision_id: str,
    parent_revision_id: str | None,
    status: RevisionStatus,
    revision_reason: str,
    carried_negative_entry_ids: tuple[str, ...],
) -> str:
    canonical_payload = {
        "carried_negative_entry_ids": list(carried_negative_entry_ids),
        "hypothesis_id": hypothesis_id,
        "parent_revision_id": parent_revision_id,
        "revision_id": revision_id,
        "revision_reason": revision_reason,
        "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
        "status": status.value,
    }
    return _domain_sha256(
        f"{NEGATIVE_EVIDENCE_DIGEST_DOMAIN}:REVISION",
        canonical_payload,
        code=ERROR_NEGATIVE_EVIDENCE_INVALID,
        invariant="RC-I12",
    )


class HoldoutVault:
    """Cofre fail-closed de isolamento de holdout (``RC-M11`` / ``RC-I08``)."""

    def __init__(self) -> None:
        self._splits: dict[str, HoldoutSplit] = {}
        self._record_digest_index: dict[str, str] = {}
        self._audit_receipts: list[HoldoutAccessReceipt] = []

    def _append_receipt(
        self,
        *,
        split_id: str,
        actor_id: str,
        actor_role: ActorRole,
        phase: EvaluationPhase,
        operation: DatasetOperation,
        granted: bool,
        reason_code: str,
        split_digest: str,
    ) -> HoldoutAccessReceipt:
        receipt_id = f"rc-m11-receipt-{len(self._audit_receipts) + 1:06d}"
        receipt_digest = _compute_receipt_digest(
            receipt_id=receipt_id,
            split_id=split_id,
            actor_id=actor_id,
            actor_role=actor_role,
            phase=phase,
            operation=operation,
            granted=granted,
            reason_code=reason_code,
            split_digest=split_digest,
        )
        receipt = HoldoutAccessReceipt(
            receipt_id=receipt_id,
            split_id=split_id,
            actor_id=actor_id,
            actor_role=actor_role,
            phase=phase,
            operation=operation,
            granted=granted,
            reason_code=reason_code,
            split_digest=split_digest,
            receipt_digest=receipt_digest,
        )
        self._audit_receipts.append(receipt)
        return receipt

    @staticmethod
    def _validate_access_enums(
        actor_role: ActorRole,
        phase: EvaluationPhase,
        operation: DatasetOperation,
    ) -> None:
        if not isinstance(actor_role, ActorRole):
            raise RealityEvalError(
                f"Papel de ator inválido: {actor_role!r}.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
        if not isinstance(phase, EvaluationPhase):
            raise RealityEvalError(
                f"Fase de avaliação inválida: {phase!r}.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
        if not isinstance(operation, DatasetOperation):
            raise RealityEvalError(
                f"Operação sobre conjunto de dados inválida: {operation!r}.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )

    @staticmethod
    def _is_independent_eval_context(
        actor_role: ActorRole,
        phase: EvaluationPhase,
        operation: DatasetOperation,
    ) -> bool:
        return (
            actor_role is ActorRole.INDEPENDENT_EVALUATOR
            and phase is EvaluationPhase.INDEPENDENT_EVALUATION
            and operation is DatasetOperation.EVALUATE
        )

    def seal_holdout(
        self,
        split_id: str,
        records: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        source_provenance: str,
        generator_ids: Sequence[str] = (),
    ) -> HoldoutSplit:
        """Sela um split de holdout com digests canônicos JCS e proteção contra mutação."""
        norm_split_id = _normalize_text(
            split_id,
            field_name="split_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        if norm_split_id in self._splits:
            raise RealityEvalError(
                f"Split de holdout já selado e imutável: '{norm_split_id}'.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
        norm_provenance = _normalize_text(
            source_provenance,
            field_name="source_provenance",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        if not records:
            raise RealityEvalError(
                f"Split de holdout '{norm_split_id}' exige ao menos um registro.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )

        norm_generators = tuple(
            sorted(
                {
                    _normalize_text(
                        gen_id,
                        field_name="generator_ids",
                        code=ERROR_HOLDOUT_INVALID,
                        invariant="RC-I09",
                    )
                    for gen_id in generator_ids
                }
            )
        )

        seen_record_ids: set[str] = set()
        sealed_records: list[HoldoutRecord] = []
        new_digests: list[str] = []
        for idx, entry in enumerate(records):
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise RealityEvalError(
                    f"Registro na posição {idx} deve ser tupla (record_id, payload).",
                    code=ERROR_HOLDOUT_INVALID,
                    invariant="RC-I08",
                )
            raw_rec_id, raw_payload = entry
            rec_id = _normalize_text(
                raw_rec_id,
                field_name=f"records[{idx}].record_id",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
            if rec_id in seen_record_ids:
                raise RealityEvalError(
                    f"Identificador de registro duplicado '{rec_id}' no split '{norm_split_id}'.",
                    code=ERROR_HOLDOUT_INVALID,
                    invariant="RC-I08",
                )
            if not isinstance(raw_payload, Mapping):
                raise RealityEvalError(
                    f"Payload do registro '{rec_id}' deve ser mapeamento.",
                    code=ERROR_HOLDOUT_INVALID,
                    invariant="RC-I08",
                )
            frozen_payload = _freeze_json_value(
                raw_payload,
                field_name=f"records[{rec_id}].payload",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
            rec_digest = _compute_record_digest(frozen_payload)
            seen_record_ids.add(rec_id)
            new_digests.append(rec_digest)
            sealed_records.append(
                HoldoutRecord(
                    record_id=rec_id,
                    payload=frozen_payload,
                    record_digest=rec_digest,
                )
            )

        sealed_records.sort(key=lambda rec: rec.record_id)
        records_tuple = tuple(sealed_records)
        split_digest = _compute_split_digest(
            split_id=norm_split_id,
            usage=DatasetUsage.HOLDOUT,
            source_provenance=norm_provenance,
            records=records_tuple,
        )
        split = HoldoutSplit(
            split_id=norm_split_id,
            usage=DatasetUsage.HOLDOUT,
            source_provenance=norm_provenance,
            records=records_tuple,
            split_digest=split_digest,
            generator_ids=norm_generators,
        )
        self._splits[norm_split_id] = split
        for rec_digest in new_digests:
            self._record_digest_index.setdefault(rec_digest, norm_split_id)
        return split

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
        norm_actor = _normalize_text(
            actor_id,
            field_name="actor_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        self._validate_access_enums(actor_role, phase, operation)
        eval_allowed = self._is_independent_eval_context(actor_role, phase, operation)

        # 1. Bloqueio por referência direta a split HOLDOUT em contexto não autorizado.
        for raw_dataset_id in dataset_ids:
            dataset_id = _normalize_text(
                raw_dataset_id,
                field_name="dataset_ids",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
            split = self._splits.get(dataset_id)
            if split is not None and not eval_allowed:
                self._append_receipt(
                    split_id=split.split_id,
                    actor_id=norm_actor,
                    actor_role=actor_role,
                    phase=phase,
                    operation=operation,
                    granted=False,
                    reason_code=ERROR_HOLDOUT_LEAKAGE,
                    split_digest=split.split_digest,
                )
                raise HoldoutLeakageError(
                    f"Vazamento de holdout bloqueado ({ERROR_HOLDOUT_LEAKAGE}): ator "
                    f"'{norm_actor}' ({actor_role.value}) tentou '{operation.value}' na fase "
                    f"'{phase.value}' sobre o split protegido '{split.split_id}'.",
                    code=ERROR_HOLDOUT_LEAKAGE,
                    invariant="RC-I08",
                )

        # 2. Bloqueio por fingerprint canônico JCS de conteúdo vazado (mesmo com chaves reordenadas ou NFD).
        if not eval_allowed:
            for idx, candidate in enumerate(candidate_records):
                if not isinstance(candidate, Mapping):
                    raise RealityEvalError(
                        f"Registro candidato na posição {idx} deve ser mapeamento.",
                        code=ERROR_HOLDOUT_INVALID,
                        invariant="RC-I08",
                    )
                frozen = _freeze_json_value(
                    candidate,
                    field_name=f"candidate_records[{idx}]",
                    code=ERROR_HOLDOUT_INVALID,
                    invariant="RC-I08",
                )
                cand_digest = _compute_record_digest(frozen)
                leaked_split_id = self._record_digest_index.get(cand_digest)
                if leaked_split_id is not None:
                    leaked_split = self._splits[leaked_split_id]
                    self._append_receipt(
                        split_id=leaked_split.split_id,
                        actor_id=norm_actor,
                        actor_role=actor_role,
                        phase=phase,
                        operation=operation,
                        granted=False,
                        reason_code=ERROR_HOLDOUT_LEAKAGE,
                        split_digest=leaked_split.split_digest,
                    )
                    raise HoldoutLeakageError(
                        f"Vazamento de conteúdo do holdout '{leaked_split.split_id}' detectado "
                        f"por digest canônico JCS ({cand_digest[:12]}...) durante "
                        f"'{operation.value}' na fase '{phase.value}'.",
                        code=ERROR_HOLDOUT_LEAKAGE,
                        invariant="RC-I08",
                    )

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
        norm_split_id = _normalize_text(
            split_id,
            field_name="split_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        norm_evaluator = _normalize_text(
            evaluator_id,
            field_name="evaluator_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        self._validate_access_enums(actor_role, phase, operation)
        split = self._splits.get(norm_split_id)
        if split is None:
            raise RealityEvalError(
                f"Split de holdout não encontrado: '{norm_split_id}'.",
                code=ERROR_HOLDOUT_NOT_FOUND,
                invariant="RC-I08",
            )

        if not self._is_independent_eval_context(actor_role, phase, operation):
            self._append_receipt(
                split_id=split.split_id,
                actor_id=norm_evaluator,
                actor_role=actor_role,
                phase=phase,
                operation=operation,
                granted=False,
                reason_code=ERROR_HOLDOUT_LEAKAGE,
                split_digest=split.split_digest,
            )
            raise HoldoutLeakageError(
                f"Acesso ao holdout '{split.split_id}' bloqueado ({ERROR_HOLDOUT_LEAKAGE}): "
                f"exige INDEPENDENT_EVALUATOR / INDEPENDENT_EVALUATION / EVALUATE.",
                code=ERROR_HOLDOUT_LEAKAGE,
                invariant="RC-I08",
            )

        norm_generator = (
            _normalize_text(
                generator_id,
                field_name="generator_id",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I09",
            )
            if generator_id is not None
            else None
        )
        if (norm_generator is not None and norm_evaluator == norm_generator) or (
            norm_evaluator in split.generator_ids
        ):
            self._append_receipt(
                split_id=split.split_id,
                actor_id=norm_evaluator,
                actor_role=actor_role,
                phase=phase,
                operation=operation,
                granted=False,
                reason_code=ERROR_HOLDOUT_CIRCULAR_VERIFICATION,
                split_digest=split.split_digest,
            )
            raise HoldoutLeakageError(
                f"Verificação circular bloqueada ({ERROR_HOLDOUT_CIRCULAR_VERIFICATION}): "
                f"avaliador '{norm_evaluator}' coincide com gerador registrado.",
                code=ERROR_HOLDOUT_CIRCULAR_VERIFICATION,
                invariant="RC-I09",
            )

        self._append_receipt(
            split_id=split.split_id,
            actor_id=norm_evaluator,
            actor_role=actor_role,
            phase=phase,
            operation=operation,
            granted=True,
            reason_code="GRANTED",
            split_digest=split.split_digest,
        )
        return split.records

    def evaluate_blind(
        self,
        split_id: str,
        *,
        evaluator_id: str,
        generator_id: str,
        evaluator_fn: Callable[[tuple[HoldoutRecord, ...]], Mapping[str, ScalarValue]],
    ) -> HoldoutEvaluationReport:
        """Executa avaliação cega independente sem permitir mutação dos dados originais."""
        if not callable(evaluator_fn):
            raise RealityEvalError(
                "Parâmetro 'evaluator_fn' deve ser invocável.",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
        norm_evaluator = _normalize_text(
            evaluator_id,
            field_name="evaluator_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I09",
        )
        norm_generator = _normalize_text(
            generator_id,
            field_name="generator_id",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I09",
        )
        records = self.read_for_independent_evaluation(
            split_id,
            evaluator_id=norm_evaluator,
            actor_role=ActorRole.INDEPENDENT_EVALUATOR,
            phase=EvaluationPhase.INDEPENDENT_EVALUATION,
            operation=DatasetOperation.EVALUATE,
            generator_id=norm_generator,
        )
        split = self._splits[
            _normalize_text(
                split_id,
                field_name="split_id",
                code=ERROR_HOLDOUT_INVALID,
                invariant="RC-I08",
            )
        ]
        raw_metrics = evaluator_fn(records)
        normalized_metrics = _normalize_scalar_mapping(
            raw_metrics,
            field_name="metrics",
            code=ERROR_HOLDOUT_INVALID,
            invariant="RC-I08",
        )
        self.verify_integrity()
        report_digest = _domain_sha256(
            f"{HOLDOUT_VAULT_DIGEST_DOMAIN}:REPORT",
            {
                "evaluator_id": norm_evaluator,
                "generator_id": norm_generator,
                "metrics": dict(normalized_metrics),
                "record_count": len(records),
                "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
                "split_digest": split.split_digest,
                "split_id": split.split_id,
            },
            code=ERROR_HOLDOUT_INTEGRITY,
            invariant="RC-I08",
        )
        return HoldoutEvaluationReport(
            split_id=split.split_id,
            evaluator_id=norm_evaluator,
            generator_id=norm_generator,
            record_count=len(records),
            metrics=normalized_metrics,
            split_digest=split.split_digest,
            report_digest=report_digest,
        )

    def audit_log(self) -> tuple[HoldoutAccessReceipt, ...]:
        """Retorna a trilha imutável de recibos de acesso (concedidos e bloqueados)."""
        return tuple(self._audit_receipts)

    def verify_integrity(self) -> bool:
        """Reverifica digests canônicos de todos os splits selados e recibos de auditoria."""
        for split in self._splits.values():
            for rec in split.records:
                expected_rec_digest = _compute_record_digest(rec.payload)
                if not hmac.compare_digest(rec.record_digest, expected_rec_digest):
                    raise RealityEvalError(
                        f"Digest corrompido no registro '{rec.record_id}' do split '{split.split_id}'.",
                        code=ERROR_HOLDOUT_INTEGRITY,
                        invariant="RC-I08",
                    )
            expected_split_digest = _compute_split_digest(
                split_id=split.split_id,
                usage=split.usage,
                source_provenance=split.source_provenance,
                records=split.records,
            )
            if not hmac.compare_digest(split.split_digest, expected_split_digest):
                raise RealityEvalError(
                    f"Digest corrompido no split de holdout '{split.split_id}'.",
                    code=ERROR_HOLDOUT_INTEGRITY,
                    invariant="RC-I08",
                )

        for receipt in self._audit_receipts:
            expected_receipt_digest = _compute_receipt_digest(
                receipt_id=receipt.receipt_id,
                split_id=receipt.split_id,
                actor_id=receipt.actor_id,
                actor_role=receipt.actor_role,
                phase=receipt.phase,
                operation=receipt.operation,
                granted=receipt.granted,
                reason_code=receipt.reason_code,
                split_digest=receipt.split_digest,
            )
            if not hmac.compare_digest(receipt.receipt_digest, expected_receipt_digest):
                raise RealityEvalError(
                    f"Digest corrompido no recibo de auditoria '{receipt.receipt_id}'.",
                    code=ERROR_HOLDOUT_INTEGRITY,
                    invariant="RC-I08",
                )
        return True


class NegativeEvidenceLedger:
    """Ledger append-only de evidências negativas e linhagem de revisões (``RC-M12`` / ``RC-I10``)."""

    def __init__(self) -> None:
        self._entries: list[NegativeEvidenceEntry] = []
        self._entry_ids: set[str] = set()
        self._hypothesis_entry_ids: dict[str, list[str]] = {}
        self._revisions: list[RevisionLineageRecord] = []
        self._revision_keys: set[tuple[str, str]] = set()
        self._head_hash: str = GENESIS_HASH

    @property
    def head_hash(self) -> str:
        """Hash canônico da última entrada registrada (ou ``GENESIS_HASH`` se vazio)."""
        return self._head_hash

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
        norm_entry_id = _normalize_text(
            entry_id,
            field_name="entry_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )
        if norm_entry_id in self._entry_ids:
            raise RealityEvalError(
                f"Identificador de evidência negativa duplicado: '{norm_entry_id}'.",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I10",
            )
        norm_hypothesis = _normalize_text(
            hypothesis_id,
            field_name="hypothesis_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )
        norm_revision = _normalize_text(
            revision_id,
            field_name="revision_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )
        if not isinstance(kind, NegativeEvidenceKind):
            raise RealityEvalError(
                f"Categoria de evidência negativa inválida: {kind!r}.",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I10",
            )
        norm_summary = _normalize_text(
            summary,
            field_name="summary",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
            allow_whitespace_controls=True,
        )
        if not is_strict_sha256_hex(evidence_digest, allow_zero=False):
            raise RealityEvalError(
                f"Campo 'evidence_digest' deve ser SHA-256 hexadecimal estrito não nulo: {evidence_digest!r}.",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I10",
            )
        norm_provenance = _normalize_text(
            source_provenance,
            field_name="source_provenance",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )
        norm_metadata = _normalize_scalar_mapping(
            metadata,
            field_name="metadata",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )

        sequence = len(self._entries) + 1
        prev_hash = self._head_hash
        entry_hash = _compute_negative_entry_hash(
            sequence=sequence,
            entry_id=norm_entry_id,
            hypothesis_id=norm_hypothesis,
            revision_id=norm_revision,
            kind=kind,
            summary=norm_summary,
            evidence_digest=evidence_digest,
            source_provenance=norm_provenance,
            metadata=norm_metadata,
            prev_entry_hash=prev_hash,
        )
        entry = NegativeEvidenceEntry(
            sequence=sequence,
            entry_id=norm_entry_id,
            hypothesis_id=norm_hypothesis,
            revision_id=norm_revision,
            kind=kind,
            summary=norm_summary,
            evidence_digest=evidence_digest,
            source_provenance=norm_provenance,
            metadata=norm_metadata,
            prev_entry_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        self._entry_ids.add(norm_entry_id)
        self._hypothesis_entry_ids.setdefault(norm_hypothesis, []).append(norm_entry_id)
        self._head_hash = entry_hash
        return entry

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
        norm_hypothesis = _normalize_text(
            hypothesis_id,
            field_name="hypothesis_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I12",
        )
        norm_revision = _normalize_text(
            revision_id,
            field_name="revision_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I12",
        )
        if (norm_hypothesis, norm_revision) in self._revision_keys:
            raise RealityEvalError(
                f"Revisão já registrada (sobrescrita proibida): ({norm_hypothesis!r}, {norm_revision!r}).",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I12",
            )
        norm_parent: str | None = None
        if parent_revision_id is not None:
            norm_parent = _normalize_text(
                parent_revision_id,
                field_name="parent_revision_id",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I12",
            )
            if (norm_hypothesis, norm_parent) not in self._revision_keys:
                raise RealityEvalError(
                    f"Revisão pai '{norm_parent}' não encontrada para hipótese '{norm_hypothesis}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                    invariant="RC-I12",
                )
        if not isinstance(status, RevisionStatus):
            raise RealityEvalError(
                f"Estado de revisão inválido: {status!r}.",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I12",
            )
        norm_reason = _normalize_text(
            revision_reason,
            field_name="revision_reason",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I12",
            allow_whitespace_controls=True,
        )

        acknowledged_set = {
            _normalize_text(
                item,
                field_name="acknowledged_negative_entry_ids",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I10",
            )
            for item in acknowledged_negative_entry_ids
        }
        required_set = set(self._hypothesis_entry_ids.get(norm_hypothesis, ()))

        unknown_ids = sorted(acknowledged_set - required_set)
        if unknown_ids:
            raise RealityEvalError(
                f"Evidências negativas desconhecidas para hipótese '{norm_hypothesis}': {unknown_ids}.",
                code=ERROR_NEGATIVE_EVIDENCE_INVALID,
                invariant="RC-I10",
            )

        missing_ids = sorted(required_set - acknowledged_set)
        if missing_ids:
            raise NegativeEvidenceTamperError(
                f"Descarte de evidência negativa bloqueado ({ERROR_NEGATIVE_EVIDENCE_DROPPED}): "
                f"revisão '{norm_revision}' de '{norm_hypothesis}' omitiu {missing_ids}.",
                code=ERROR_NEGATIVE_EVIDENCE_DROPPED,
                invariant="RC-I10",
            )

        carried_ids = tuple(sorted(acknowledged_set))
        lineage_hash = _compute_revision_lineage_hash(
            hypothesis_id=norm_hypothesis,
            revision_id=norm_revision,
            parent_revision_id=norm_parent,
            status=status,
            revision_reason=norm_reason,
            carried_negative_entry_ids=carried_ids,
        )
        record = RevisionLineageRecord(
            hypothesis_id=norm_hypothesis,
            revision_id=norm_revision,
            parent_revision_id=norm_parent,
            status=status,
            revision_reason=norm_reason,
            carried_negative_entry_ids=carried_ids,
            lineage_hash=lineage_hash,
        )
        self._revisions.append(record)
        self._revision_keys.add((norm_hypothesis, norm_revision))
        return record

    def entries(self, *, hypothesis_id: str | None = None) -> tuple[NegativeEvidenceEntry, ...]:
        """Retorna tupla imutável das evidências negativas registradas."""
        if hypothesis_id is None:
            return tuple(self._entries)
        norm_hypothesis = _normalize_text(
            hypothesis_id,
            field_name="hypothesis_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I10",
        )
        return tuple(entry for entry in self._entries if entry.hypothesis_id == norm_hypothesis)

    def revisions(self, *, hypothesis_id: str | None = None) -> tuple[RevisionLineageRecord, ...]:
        """Retorna tupla imutável da linhagem histórica de revisões."""
        if hypothesis_id is None:
            return tuple(self._revisions)
        norm_hypothesis = _normalize_text(
            hypothesis_id,
            field_name="hypothesis_id",
            code=ERROR_NEGATIVE_EVIDENCE_INVALID,
            invariant="RC-I12",
        )
        return tuple(rev for rev in self._revisions if rev.hypothesis_id == norm_hypothesis)

    def export_snapshot(self) -> dict[str, Any]:
        """Exporta snapshot canônico auditável do ledger e de sua linhagem."""
        self.verify_chain()
        return {
            "entries": [
                {
                    "entry_hash": entry.entry_hash,
                    "entry_id": entry.entry_id,
                    "evidence_digest": entry.evidence_digest,
                    "hypothesis_id": entry.hypothesis_id,
                    "kind": entry.kind.value,
                    "metadata": dict(entry.metadata),
                    "prev_entry_hash": entry.prev_entry_hash,
                    "revision_id": entry.revision_id,
                    "sequence": entry.sequence,
                    "source_provenance": entry.source_provenance,
                    "summary": entry.summary,
                }
                for entry in self._entries
            ],
            "entry_count": len(self._entries),
            "head_hash": self._head_hash,
            "revisions": [
                {
                    "carried_negative_entry_ids": list(rev.carried_negative_entry_ids),
                    "hypothesis_id": rev.hypothesis_id,
                    "lineage_hash": rev.lineage_hash,
                    "parent_revision_id": rev.parent_revision_id,
                    "revision_id": rev.revision_id,
                    "revision_reason": rev.revision_reason,
                    "status": rev.status.value,
                }
                for rev in self._revisions
            ],
            "schema_version": REALITY_EVAL_MINIMAL_SCHEMA_VERSION,
        }

    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, Any]) -> NegativeEvidenceLedger:
        """Reconstrói e valida o ledger a partir de snapshot em modo fail-closed."""
        if not isinstance(snapshot, Mapping):
            raise NegativeEvidenceTamperError(
                "Snapshot do ledger deve ser um mapeamento.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )
        expected_keys = {"entries", "entry_count", "head_hash", "revisions", "schema_version"}
        if set(snapshot.keys()) != expected_keys:
            raise NegativeEvidenceTamperError(
                "Snapshot do ledger possui chaves ausentes ou desconhecidas.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )
        if snapshot["schema_version"] != REALITY_EVAL_MINIMAL_SCHEMA_VERSION:
            raise NegativeEvidenceTamperError(
                f"Versão de schema inválida no snapshot: {snapshot['schema_version']!r}.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )
        raw_entries = snapshot["entries"]
        raw_revisions = snapshot["revisions"]
        if not isinstance(raw_entries, list) or not isinstance(raw_revisions, list):
            raise NegativeEvidenceTamperError(
                "Campos 'entries' e 'revisions' do snapshot devem ser listas.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )
        if snapshot["entry_count"] != len(raw_entries):
            raise NegativeEvidenceTamperError(
                "Contagem 'entry_count' diverge do número de entradas no snapshot.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )

        rebuilt = cls()
        entry_keys = {
            "entry_hash",
            "entry_id",
            "evidence_digest",
            "hypothesis_id",
            "kind",
            "metadata",
            "prev_entry_hash",
            "revision_id",
            "sequence",
            "source_provenance",
            "summary",
        }
        for idx, item in enumerate(raw_entries):
            if not isinstance(item, Mapping) or set(item.keys()) != entry_keys:
                raise NegativeEvidenceTamperError(
                    f"Entrada na posição {idx} do snapshot está malformada.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )
            try:
                kind = NegativeEvidenceKind(item["kind"])
            except ValueError as exc:
                raise NegativeEvidenceTamperError(
                    f"Categoria de evidência negativa inválida no snapshot: {item['kind']!r}.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                ) from exc
            try:
                appended = rebuilt.append_negative_evidence(
                    entry_id=item["entry_id"],
                    hypothesis_id=item["hypothesis_id"],
                    revision_id=item["revision_id"],
                    kind=kind,
                    summary=item["summary"],
                    evidence_digest=item["evidence_digest"],
                    source_provenance=item["source_provenance"],
                    metadata=item["metadata"],
                )
            except RealityEvalError as exc:
                raise NegativeEvidenceTamperError(
                    f"Entrada adulterada na posição {idx} do snapshot: {exc}",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                ) from exc
            if (
                item["sequence"] != appended.sequence
                or not isinstance(item["prev_entry_hash"], str)
                or not isinstance(item["entry_hash"], str)
                or not hmac.compare_digest(item["prev_entry_hash"], appended.prev_entry_hash)
                or not hmac.compare_digest(item["entry_hash"], appended.entry_hash)
            ):
                raise NegativeEvidenceTamperError(
                    f"Quebra de integridade na cadeia de hashes para entrada '{appended.entry_id}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )

        if not isinstance(snapshot["head_hash"], str) or not hmac.compare_digest(
            snapshot["head_hash"], rebuilt.head_hash
        ):
            raise NegativeEvidenceTamperError(
                "Divergência de 'head_hash' na reconstrução do snapshot.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )

        rev_keys = {
            "carried_negative_entry_ids",
            "hypothesis_id",
            "lineage_hash",
            "parent_revision_id",
            "revision_id",
            "revision_reason",
            "status",
        }
        for idx, item in enumerate(raw_revisions):
            if not isinstance(item, Mapping) or set(item.keys()) != rev_keys:
                raise NegativeEvidenceTamperError(
                    f"Revisão na posição {idx} do snapshot está malformada.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                )
            try:
                status = RevisionStatus(item["status"])
            except ValueError as exc:
                raise NegativeEvidenceTamperError(
                    f"Estado de revisão inválido no snapshot: {item['status']!r}.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                ) from exc
            if not isinstance(item["carried_negative_entry_ids"], list):
                raise NegativeEvidenceTamperError(
                    f"Campo 'carried_negative_entry_ids' inválido na revisão {idx}.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                )
            try:
                recorded = rebuilt.record_revision(
                    hypothesis_id=item["hypothesis_id"],
                    revision_id=item["revision_id"],
                    parent_revision_id=item["parent_revision_id"],
                    status=status,
                    revision_reason=item["revision_reason"],
                    acknowledged_negative_entry_ids=item["carried_negative_entry_ids"],
                )
            except RealityEvalError as exc:
                raise NegativeEvidenceTamperError(
                    f"Revisão adulterada na posição {idx} do snapshot: {exc}",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                ) from exc
            if not isinstance(item["lineage_hash"], str) or not hmac.compare_digest(
                item["lineage_hash"], recorded.lineage_hash
            ):
                raise NegativeEvidenceTamperError(
                    f"Divergência de 'lineage_hash' na revisão '{recorded.revision_id}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                )

        rebuilt.verify_chain()
        return rebuilt

    def assert_no_evidence_dropped(self, candidate_snapshot: Mapping[str, Any]) -> None:
        """Garante que nenhuma evidência negativa registrada foi omitida ou alterada no snapshot."""
        if not isinstance(candidate_snapshot, Mapping) or not isinstance(
            candidate_snapshot.get("entries"), list
        ):
            raise NegativeEvidenceTamperError(
                "Snapshot candidato inválido ou sem lista 'entries'.",
                code=ERROR_NEGATIVE_EVIDENCE_DROPPED,
                invariant="RC-I10",
            )
        candidate_entries = candidate_snapshot["entries"]
        candidate_by_id: dict[str, Mapping[str, Any]] = {}
        for item in candidate_entries:
            if isinstance(item, Mapping) and isinstance(item.get("entry_id"), str):
                candidate_by_id[item["entry_id"]] = item

        missing = [
            entry.entry_id for entry in self._entries if entry.entry_id not in candidate_by_id
        ]
        if missing:
            raise NegativeEvidenceTamperError(
                f"Evidências negativas descartadas no snapshot candidato ({ERROR_NEGATIVE_EVIDENCE_DROPPED}): {missing}.",
                code=ERROR_NEGATIVE_EVIDENCE_DROPPED,
                invariant="RC-I10",
            )

        for entry in self._entries:
            cand = candidate_by_id[entry.entry_id]
            if (
                cand.get("sequence") != entry.sequence
                or not isinstance(cand.get("entry_hash"), str)
                or not hmac.compare_digest(cand["entry_hash"], entry.entry_hash)
            ):
                raise NegativeEvidenceTamperError(
                    f"Evidência negativa '{entry.entry_id}' foi alterada ou reordenada no snapshot candidato.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )

        # Valida também a integridade criptográfica completa do snapshot candidato.
        self.from_snapshot(candidate_snapshot)

    def delete_entry(self, entry_id: str) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NegativeEvidenceTamperError(
            f"Deleção da evidência negativa '{entry_id}' é proibida sob invariante RC-I10.",
            code=ERROR_NEGATIVE_EVIDENCE_IMMUTABLE,
            invariant="RC-I10",
        )

    def drop_entry(self, entry_id: str) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NegativeEvidenceTamperError(
            f"Descarte da evidência negativa '{entry_id}' é proibido sob invariante RC-I10.",
            code=ERROR_NEGATIVE_EVIDENCE_IMMUTABLE,
            invariant="RC-I10",
        )

    def clear(self) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NegativeEvidenceTamperError(
            "Limpeza total do NegativeEvidenceLedger é proibida sob invariante RC-I10.",
            code=ERROR_NEGATIVE_EVIDENCE_IMMUTABLE,
            invariant="RC-I10",
        )

    def truncate(self, keep_count: int) -> None:
        """Proibido por invariante ``RC-I10``: falha fechada com ``NegativeEvidenceTamperError``."""
        raise NegativeEvidenceTamperError(
            f"Truncamento do NegativeEvidenceLedger (keep_count={keep_count}) é proibido sob invariante RC-I10.",
            code=ERROR_NEGATIVE_EVIDENCE_IMMUTABLE,
            invariant="RC-I10",
        )

    def verify_chain(self) -> bool:
        """Verifica integralmente a cadeia de hashes do gênese até ``head_hash`` e a linhagem."""
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(self._entries, start=1):
            if entry.sequence != idx:
                raise NegativeEvidenceTamperError(
                    f"Sequência fora de ordem na entrada '{entry.entry_id}': esperado {idx}, obtido {entry.sequence}.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )
            if not hmac.compare_digest(entry.prev_entry_hash, expected_prev):
                raise NegativeEvidenceTamperError(
                    f"Encadeamento 'prev_entry_hash' quebrado na entrada '{entry.entry_id}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )
            recomputed = _compute_negative_entry_hash(
                sequence=entry.sequence,
                entry_id=entry.entry_id,
                hypothesis_id=entry.hypothesis_id,
                revision_id=entry.revision_id,
                kind=entry.kind,
                summary=entry.summary,
                evidence_digest=entry.evidence_digest,
                source_provenance=entry.source_provenance,
                metadata=entry.metadata,
                prev_entry_hash=entry.prev_entry_hash,
            )
            if not hmac.compare_digest(entry.entry_hash, recomputed):
                raise NegativeEvidenceTamperError(
                    f"Hash corrompido na entrada '{entry.entry_id}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I10",
                )
            expected_prev = entry.entry_hash

        if not hmac.compare_digest(self._head_hash, expected_prev):
            raise NegativeEvidenceTamperError(
                "Divergência entre 'head_hash' e a última entrada da cadeia.",
                code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                invariant="RC-I10",
            )

        for rev in self._revisions:
            recomputed_rev = _compute_revision_lineage_hash(
                hypothesis_id=rev.hypothesis_id,
                revision_id=rev.revision_id,
                parent_revision_id=rev.parent_revision_id,
                status=rev.status,
                revision_reason=rev.revision_reason,
                carried_negative_entry_ids=rev.carried_negative_entry_ids,
            )
            if not hmac.compare_digest(rev.lineage_hash, recomputed_rev):
                raise NegativeEvidenceTamperError(
                    f"Hash de linhagem corrompido na revisão '{rev.revision_id}'.",
                    code=ERROR_NEGATIVE_EVIDENCE_TAMPERED,
                    invariant="RC-I12",
                )
        return True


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
