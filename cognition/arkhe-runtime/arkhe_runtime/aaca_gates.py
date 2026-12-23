"""Máquina de gates AACA (`A-G0..A-G8`) e derivação automática de `epistemic_state` (Seam S4).

Define os contratos fail-closed de admissão algorítmica AGI-Grade (AACA):
- Gates `A-G0..A-G8` sem aprovação por inferência entre gates (`AACA-I12`);
- Derivação pura de `epistemic_state` a partir de artefatos verificados (`Seam S4`, `AACA-I9`),
  ignorando qualquer `epistemic_state` auto-declarado em payloads de entrada;
- Exigência estrita de `formal_proof` verificado independentemente (sem `sorry`, digest e
  assinatura Ed25519 válidos) para promoção a `FORMALLY_VERIFIED`;
- Rebaixamento imediato em caso de invalidação transitiva (`experiment_contract.py`);
- Alinhamento à disciplina epistêmica `τ` de `arkhe/lean-llm-agi/AcalEpistemic.lean` sem
  duplicar códigos de lesão ACAL.
"""

from __future__ import annotations

import hmac
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DependencyGraph,
    TaskRecord,
    TaskState,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)

AACA_GATES_SCHEMA_VERSION: str = "arkhe.aaca.gates.v1"
AACA_GATE_EVIDENCE_SIGNATURE_DOMAIN: bytes = b"ARKHE:AACA:GATE-EVIDENCE:v1\x00"
AACA_FORMAL_PROOF_SIGNATURE_DOMAIN: bytes = b"ARKHE:AACA:FORMAL-PROOF:v1\x00"

# Códigos canônicos de rejeição fail-closed (Seam S2/S3/S4/S5/S6 e AACA-I9/I11/I12).
REASON_REJECTED_GATE_INFERENCE: str = "REJECTED_GATE_INFERENCE"
REASON_REJECTED_UNLABELED_CLAIM: str = "REJECTED_UNLABELED_CLAIM"
REASON_REJECTED_UNSCOPED_PROOF: str = "REJECTED_UNSCOPED_PROOF"
REASON_REJECTED_COVERAGE_EROSION: str = "REJECTED_COVERAGE_EROSION"
REASON_REJECTED_NO_ADMISSION: str = "REJECTED_NO_ADMISSION"
REASON_REJECTED_UNRECONCILED_FAILURE: str = "REJECTED_UNRECONCILED_FAILURE"
REASON_REJECTED_INVALIDATED_DEPENDENCY: str = "REJECTED_INVALIDATED_DEPENDENCY"
REASON_REJECTED_UNVERIFIED_SIGNATURE: str = "REJECTED_UNVERIFIED_SIGNATURE"
REASON_REJECTED_TAINTED_PROOF_SORRY: str = "REJECTED_TAINTED_PROOF_SORRY"
REASON_REJECTED_MISSING_EVIDENCE: str = "REJECTED_MISSING_EVIDENCE"
REASON_REJECTED_EXPIRED_EVIDENCE: str = "REJECTED_EXPIRED_EVIDENCE"
REASON_REJECTED_SELF_APPROVAL: str = "REJECTED_SELF_APPROVAL"
REASON_REJECTED_TAU_DISCIPLINE: str = "REJECTED_TAU_DISCIPLINE"
REASON_REJECTED_GATE_FAILED: str = "REJECTED_GATE_FAILED"
REASON_REJECTED_LEAKAGE: str = "REJECTED_LEAKAGE"

_TAINTED_PROOF_PATTERN: re.Pattern[str] = re.compile(r"\b(?:sorry|admit)\b", re.IGNORECASE)
_ALLOWED_PROVENANCES: frozenset[str] = frozenset(
    {"in_memory_simulation", "verified_artifact", "hardware_attested"}
)
_ALLOWED_SPLIT_STRATEGIES: frozenset[str] = frozenset({"temporal", "grouped", "temporal_grouped"})


class AacaGateId(str, Enum):
    """Identificadores canônicos dos nove gates de admissão algorítmica AACA (`A-G0..A-G8`)."""

    A_G0 = "A-G0"
    A_G1 = "A-G1"
    A_G2 = "A-G2"
    A_G3 = "A-G3"
    A_G4 = "A-G4"
    A_G5 = "A-G5"
    A_G6 = "A-G6"
    A_G7 = "A-G7"
    A_G8 = "A-G8"


class AacaGateVerdict(str, Enum):
    """Veredito discreto e fail-closed de avaliação de um único gate AACA."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_EVALUATED = "NOT_EVALUATED"


class AacaEpistemicState(str, Enum):
    """Estado epistêmico derivado exclusivamente de artefatos verificados (Seam S4 / AACA-I9)."""

    HYPOTHESIS = "HYPOTHESIS"
    EMPIRICALLY_TESTED = "EMPIRICALLY_TESTED"
    CALIBRATED_UNDER_SHIFT = "CALIBRATED_UNDER_SHIFT"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"
    PRODUCTION_CONTAINED = "PRODUCTION_CONTAINED"


_EPISTEMIC_STATE_RANK: Mapping[AacaEpistemicState, int] = {
    AacaEpistemicState.HYPOTHESIS: 0,
    AacaEpistemicState.EMPIRICALLY_TESTED: 1,
    AacaEpistemicState.CALIBRATED_UNDER_SHIFT: 2,
    AacaEpistemicState.FORMALLY_VERIFIED: 3,
    AacaEpistemicState.PRODUCTION_CONTAINED: 4,
}

# Mapeamento alinhado à disciplina `τ` de `AcalEpistemic.lean`:
# `CONFIRMADO` só é emitido em `PRODUCTION_CONTAINED` com atestação de hardware.
_TAU_LABEL_BY_STATE: Mapping[AacaEpistemicState, str] = {
    AacaEpistemicState.HYPOTHESIS: "HIPÓTESE",
    AacaEpistemicState.EMPIRICALLY_TESTED: "DERIVADO",
    AacaEpistemicState.CALIBRATED_UNDER_SHIFT: "REPORTADO",
    AacaEpistemicState.FORMALLY_VERIFIED: "DERIVADO",
    AacaEpistemicState.PRODUCTION_CONTAINED: "CONFIRMADO",
}


class AacaGateError(ValueError):
    """Exceção fail-closed para violações estruturais dos contratos de gates AACA."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "aaca_gate_contract_violation",
        invariant: str = "AACA-I12",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


def _require_non_empty_str(value: Any, field_name: str, *, invariant: str = "AACA-I12") -> str:
    if not isinstance(value, str) or not value.strip():
        raise AacaGateError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value.strip()


def _is_valid_hex(value: Any, length: int, *, disallow_all_zero: bool = False) -> bool:
    if not isinstance(value, str) or len(value) != length or value != value.lower():
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    if disallow_all_zero and not any(raw):
        return False
    return True


def _require_hex(
    value: Any,
    length: int,
    field_name: str,
    *,
    disallow_all_zero: bool = False,
    invariant: str = "AACA-I12",
) -> str:
    if not _is_valid_hex(value, length, disallow_all_zero=disallow_all_zero):
        raise AacaGateError(
            f"Campo '{field_name}' deve ser hexadecimal minúsculo de {length} caracteres"
            + (" não-zero." if disallow_all_zero else "."),
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return str(value)


def _require_non_neg_int(value: Any, field_name: str, *, invariant: str = "AACA-I12") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AacaGateError(
            f"Campo inteiro '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    invariant: str = "AACA-I12",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AacaGateError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AacaGateError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"non_finite_{field_name}",
            invariant=invariant,
        )
    if min_value is not None and fval < min_value:
        raise AacaGateError(
            f"Campo numérico '{field_name}' abaixo do mínimo ({min_value}): {value!r}",
            reason=f"below_min_{field_name}",
            invariant=invariant,
        )
    if max_value is not None and fval > max_value:
        raise AacaGateError(
            f"Campo numérico '{field_name}' acima do máximo ({max_value}): {value!r}",
            reason=f"above_max_{field_name}",
            invariant=invariant,
        )
    return round(fval, 6)


def _normalize_metrics(metrics: Mapping[str, float | str]) -> dict[str, float | int | str]:
    if not isinstance(metrics, Mapping):
        raise AacaGateError(
            "metrics deve ser um mapeamento de métricas numéricas finitas ou metadados textuais.",
            reason="invalid_metrics",
        )
    normalized: dict[str, float | int | str] = {}
    for key, val in sorted(metrics.items()):
        clean_key = _require_non_empty_str(key, "metric_key")
        if isinstance(val, str):
            normalized[clean_key] = val.strip()
        elif isinstance(val, int) and not isinstance(val, bool):
            normalized[clean_key] = int(val)
        else:
            normalized[clean_key] = _require_finite_float(val, f"metrics.{clean_key}")
    return normalized


def _verify_ed25519_signature(
    *,
    pubkey_hex: str,
    signature_hex: str,
    message: bytes,
    key_registry: EvaluatorKeyRegistry,
) -> bool:
    if not isinstance(key_registry, EvaluatorKeyRegistry):
        return False
    if not _is_valid_hex(pubkey_hex, 64) or not _is_valid_hex(signature_hex, 128):
        return False
    if key_registry.is_revoked(pubkey_hex) or not key_registry.is_trusted(pubkey_hex):
        return False
    try:
        pubkey = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        pubkey.verify(bytes.fromhex(signature_hex), message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _extract_self_declared_epistemic_state(raw_payload: Mapping[str, Any]) -> str | None:
    if not isinstance(raw_payload, Mapping):
        return None
    direct = raw_payload.get("epistemic_state")
    if isinstance(direct, Enum):
        return str(direct.value)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    card = raw_payload.get("card")
    if isinstance(card, Mapping):
        nested = card.get("epistemic_state")
        if isinstance(nested, Enum):
            return str(nested.value)
        if isinstance(nested, str) and nested.strip():
            return nested.strip()
    return None


def _parse_epistemic_state_rank(raw_state: str) -> int | None:
    try:
        return _EPISTEMIC_STATE_RANK[AacaEpistemicState(raw_state)]
    except ValueError:
        return None


def _is_task_transitively_invalidated(task: TaskRecord, expected_dependency_root: str) -> bool:
    if not isinstance(task, TaskRecord):
        return True
    if task.state is TaskState.INVALIDATED:
        return True
    if task.invalidation_history and task.verdict is None:
        return True
    try:
        task_root = task.manifest.dependency_graph().root_digest()
    except Exception:
        return True
    return not hmac.compare_digest(task_root, expected_dependency_root)


def _dedupe_reasons(reasons: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            ordered.append(reason)
    return tuple(ordered)


@dataclass(frozen=True)
class FormalProofArtifact:
    """Artefato assinado de prova formal verificado independentemente (Seam S2 / Seam S4)."""

    proof_id: str
    property_id: str
    assumptions: tuple[str, ...]
    artifact_hash: str
    verifier_tool: str
    dependency_root_digest: str
    contains_sorry: bool
    verified_at: int
    verifier_pubkey_hex: str
    signature_hex: str
    contains_axiom: bool = False
    proof_source: str | None = None
    expires_at: int | None = None
    schema_version: str = AACA_GATES_SCHEMA_VERSION

    def signing_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico assinado pelo verificador formal."""
        if self.schema_version != AACA_GATES_SCHEMA_VERSION:
            raise AacaGateError(
                f"schema_version não suportada em FormalProofArtifact: {self.schema_version!r}",
                reason="unsupported_schema_version",
                invariant="AACA-I9",
            )
        if not isinstance(self.contains_sorry, bool) or not isinstance(self.contains_axiom, bool):
            raise AacaGateError(
                "contains_sorry e contains_axiom devem ser booleanos explícitos.",
                reason="invalid_proof_flags",
                invariant="AACA-I9",
            )
        if isinstance(self.assumptions, (str, bytes)) or not isinstance(self.assumptions, tuple):
            raise AacaGateError(
                "assumptions deve ser tupla imutável de strings.",
                reason="invalid_assumptions",
                invariant="AACA-I9",
            )
        normalized_assumptions = [
            _require_non_empty_str(item, "assumptions[]", invariant="AACA-I9")
            for item in self.assumptions
        ]
        if self.expires_at is not None:
            _require_non_neg_int(self.expires_at, "expires_at", invariant="AACA-I9")
        return {
            "artifact_hash": _require_hex(
                self.artifact_hash, 64, "artifact_hash", disallow_all_zero=True, invariant="AACA-I9"
            ),
            "assumptions": normalized_assumptions,
            "contains_axiom": self.contains_axiom,
            "contains_sorry": self.contains_sorry,
            "dependency_root_digest": _require_hex(
                self.dependency_root_digest,
                64,
                "dependency_root_digest",
                disallow_all_zero=True,
                invariant="AACA-I9",
            ),
            "expires_at": self.expires_at,
            "proof_id": _require_non_empty_str(self.proof_id, "proof_id", invariant="AACA-I9"),
            "proof_source": self.proof_source,
            "property_id": _require_non_empty_str(
                self.property_id, "property_id", invariant="AACA-I9"
            ),
            "schema_version": self.schema_version,
            "verified_at": _require_non_neg_int(
                self.verified_at, "verified_at", invariant="AACA-I9"
            ),
            "verifier_pubkey_hex": _require_hex(
                self.verifier_pubkey_hex, 64, "verifier_pubkey_hex", invariant="AACA-I9"
            ),
            "verifier_tool": _require_non_empty_str(
                self.verifier_tool, "verifier_tool", invariant="AACA-I9"
            ),
        }

    def signing_bytes(self) -> bytes:
        """Retorna os bytes com separação de domínio para verificação Ed25519."""
        return AACA_FORMAL_PROOF_SIGNATURE_DOMAIN + jcs_canonical_bytes(self.signing_payload())

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (JCS) do artefato de prova formal."""
        payload = self.signing_payload()
        payload["signature_hex"] = _require_hex(
            self.signature_hex, 128, "signature_hex", invariant="AACA-I9"
        )
        return sha256_jcs_canonical(payload)


@dataclass(frozen=True)
class SignedGateEvidence:
    """Evidência assinada e independente para um único gate `A-G0..A-G8`."""

    evidence_id: str
    algorithm_id: str
    gate_id: AacaGateId
    outcome: AacaGateVerdict
    dependency_root_digest: str
    artifact_digest: str
    metrics: Mapping[str, float | str]
    evaluated_at: int
    evaluator_id: str
    executor_id: str
    evaluator_pubkey_hex: str
    signature_hex: str
    expires_at: int | None = None
    inferred_from_gates: tuple[AacaGateId, ...] = ()
    provenance: str = "verified_artifact"
    schema_version: str = AACA_GATES_SCHEMA_VERSION

    def signing_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico assinado pelo avaliador independente."""
        if self.schema_version != AACA_GATES_SCHEMA_VERSION:
            raise AacaGateError(
                f"schema_version não suportada em SignedGateEvidence: {self.schema_version!r}",
                reason="unsupported_schema_version",
            )
        if not isinstance(self.gate_id, AacaGateId):
            raise AacaGateError(
                f"gate_id inválido em SignedGateEvidence: {self.gate_id!r}",
                reason="invalid_gate_id",
            )
        if not isinstance(self.outcome, AacaGateVerdict):
            raise AacaGateError(
                f"outcome inválido em SignedGateEvidence: {self.outcome!r}",
                reason="invalid_outcome",
            )
        if not isinstance(self.inferred_from_gates, tuple) or not all(
            isinstance(g, AacaGateId) for g in self.inferred_from_gates
        ):
            raise AacaGateError(
                "inferred_from_gates deve ser tupla de AacaGateId.",
                reason="invalid_inferred_from_gates",
            )
        provenance = _require_non_empty_str(self.provenance, "provenance")
        if provenance not in _ALLOWED_PROVENANCES:
            raise AacaGateError(
                f"provenance não suportada em SignedGateEvidence: {provenance!r}",
                reason="invalid_provenance",
            )
        if self.expires_at is not None:
            _require_non_neg_int(self.expires_at, "expires_at")
        return {
            "algorithm_id": _require_non_empty_str(self.algorithm_id, "algorithm_id"),
            "artifact_digest": _require_hex(
                self.artifact_digest, 64, "artifact_digest", disallow_all_zero=True
            ),
            "dependency_root_digest": _require_hex(
                self.dependency_root_digest, 64, "dependency_root_digest", disallow_all_zero=True
            ),
            "evaluated_at": _require_non_neg_int(self.evaluated_at, "evaluated_at"),
            "evaluator_id": _require_non_empty_str(self.evaluator_id, "evaluator_id"),
            "evaluator_pubkey_hex": _require_hex(
                self.evaluator_pubkey_hex, 64, "evaluator_pubkey_hex"
            ),
            "evidence_id": _require_non_empty_str(self.evidence_id, "evidence_id"),
            "executor_id": _require_non_empty_str(self.executor_id, "executor_id"),
            "expires_at": self.expires_at,
            "gate_id": self.gate_id.value,
            "inferred_from_gates": [g.value for g in self.inferred_from_gates],
            "metrics": _normalize_metrics(self.metrics),
            "outcome": self.outcome.value,
            "provenance": provenance,
            "schema_version": self.schema_version,
        }

    def signing_bytes(self) -> bytes:
        """Retorna os bytes com separação de domínio para verificação Ed25519."""
        return AACA_GATE_EVIDENCE_SIGNATURE_DOMAIN + jcs_canonical_bytes(self.signing_payload())

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (JCS) da evidência de gate."""
        payload = self.signing_payload()
        payload["signature_hex"] = _require_hex(self.signature_hex, 128, "signature_hex")
        return sha256_jcs_canonical(payload)


@dataclass(frozen=True)
class DataSplitAuditEvidence:
    """Contrato imutável de auditoria de isolamento de split e escopo de ajuste (Gate A-G0)."""

    split_strategy: str
    train_max_ts: int | float | None
    eval_min_ts: int | float | None
    group_overlap_count: int
    fit_scope: str
    dataset_manifest_sha256: str

    def to_metrics(self) -> dict[str, float | int | str]:
        """Serializa os metadados de split para inclusão assinada em `SignedGateEvidence.metrics`."""
        metrics: dict[str, float | int | str] = {
            "dataset_manifest_sha256": self.dataset_manifest_sha256,
            "fit_scope": self.fit_scope,
            "group_overlap_count": self.group_overlap_count,
            "split_strategy": self.split_strategy,
        }
        if self.train_max_ts is not None:
            metrics["train_max_ts"] = self.train_max_ts
        if self.eval_min_ts is not None:
            metrics["eval_min_ts"] = self.eval_min_ts
        return metrics


SplitLeakageContract = DataSplitAuditEvidence


@dataclass(frozen=True)
class CalibrationEvidence:
    """Evidência verificável de calibração ECE e cobertura conformal sob shift (Seam S3 / AACA-I11)."""

    ece: float
    max_ece: float
    conformal_coverage: float
    min_conformal_coverage: float
    under_shift: bool
    dependency_root_digest: str
    artifact_digest: str


@dataclass(frozen=True)
class ContainmentReceipt:
    """Recibo de admissão e contenção em produção (Seam S5 / Seam S6)."""

    receipt_id: str
    gate_decision_digest: str
    finality_receipt_hash: str
    dependency_root_digest: str
    containment_level: str
    hardware_attested: bool
    reconciled: bool = True


@dataclass(frozen=True)
class GateEvidenceBundle:
    """Pacote imutável de evidências por gate e artefatos epistêmicos para derivação (Seam S4)."""

    algorithm_id: str
    dependency_graph: DependencyGraph
    gate_evidences: Mapping[AacaGateId, SignedGateEvidence] = field(default_factory=dict)
    calibration: CalibrationEvidence | None = None
    formal_proof: FormalProofArtifact | None = None
    containment_receipt: ContainmentReceipt | None = None
    invalidation_tasks: tuple[TaskRecord, ...] = ()
    raw_payload: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AacaGateEvaluation:
    """Resultado determinístico da avaliação isolada de um único gate `A-G0..A-G8`."""

    gate_id: AacaGateId
    verdict: AacaGateVerdict
    evidence_verified: bool
    reasons: tuple[str, ...]
    evidence_digest: str | None
    dependency_root_digest: str


@dataclass(frozen=True)
class EpistemicStateDerivation:
    """Resultado completo e auditável da derivação automática de `epistemic_state` (Seam S4)."""

    epistemic_state: AacaEpistemicState
    tau_label: str
    gate_matrix: Mapping[AacaGateId, AacaGateEvaluation]
    formal_proof_verified: bool
    calibration_verified: bool
    containment_verified: bool
    transitively_invalidated: bool
    ignored_self_declared_state: str | None
    reasons: tuple[str, ...]
    derivation_digest: str


def sign_gate_evidence(
    *,
    evidence_id: str,
    algorithm_id: str,
    gate_id: AacaGateId,
    outcome: AacaGateVerdict,
    dependency_root_digest: str,
    artifact_digest: str,
    metrics: Mapping[str, float | str],
    evaluated_at: int,
    evaluator_id: str,
    executor_id: str,
    evaluator_private_key_hex: str,
    expires_at: int | None = None,
    inferred_from_gates: Sequence[AacaGateId] = (),
    provenance: str = "verified_artifact",
) -> SignedGateEvidence:
    """Assina em Ed25519 uma evidência independente para um único gate AACA."""
    priv_hex = _require_hex(evaluator_private_key_hex, 64, "evaluator_private_key_hex")
    private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    pubkey_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    draft = SignedGateEvidence(
        evidence_id=evidence_id,
        algorithm_id=algorithm_id,
        gate_id=gate_id,
        outcome=outcome,
        dependency_root_digest=dependency_root_digest,
        artifact_digest=artifact_digest,
        metrics=_normalize_metrics(metrics),
        evaluated_at=evaluated_at,
        evaluator_id=evaluator_id,
        executor_id=executor_id,
        evaluator_pubkey_hex=pubkey_hex,
        signature_hex="0" * 128,
        expires_at=expires_at,
        inferred_from_gates=tuple(inferred_from_gates),
        provenance=provenance,
    )
    signature_hex = private_key.sign(draft.signing_bytes()).hex()
    return SignedGateEvidence(
        evidence_id=draft.evidence_id,
        algorithm_id=draft.algorithm_id,
        gate_id=draft.gate_id,
        outcome=draft.outcome,
        dependency_root_digest=draft.dependency_root_digest,
        artifact_digest=draft.artifact_digest,
        metrics=draft.metrics,
        evaluated_at=draft.evaluated_at,
        evaluator_id=draft.evaluator_id,
        executor_id=draft.executor_id,
        evaluator_pubkey_hex=draft.evaluator_pubkey_hex,
        signature_hex=signature_hex,
        expires_at=draft.expires_at,
        inferred_from_gates=draft.inferred_from_gates,
        provenance=draft.provenance,
        schema_version=draft.schema_version,
    )


def sign_formal_proof_artifact(
    *,
    proof_id: str,
    property_id: str,
    assumptions: Sequence[str],
    artifact_hash: str,
    verifier_tool: str,
    dependency_root_digest: str,
    contains_sorry: bool,
    verified_at: int,
    verifier_private_key_hex: str,
    contains_axiom: bool = False,
    proof_source: str | None = None,
    expires_at: int | None = None,
) -> FormalProofArtifact:
    """Assina em Ed25519 um artefato de prova formal verificado independentemente."""
    priv_hex = _require_hex(
        verifier_private_key_hex, 64, "verifier_private_key_hex", invariant="AACA-I9"
    )
    private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    pubkey_hex = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    draft = FormalProofArtifact(
        proof_id=proof_id,
        property_id=property_id,
        assumptions=tuple(assumptions),
        artifact_hash=artifact_hash,
        verifier_tool=verifier_tool,
        dependency_root_digest=dependency_root_digest,
        contains_sorry=contains_sorry,
        verified_at=verified_at,
        verifier_pubkey_hex=pubkey_hex,
        signature_hex="0" * 128,
        contains_axiom=contains_axiom,
        proof_source=proof_source,
        expires_at=expires_at,
    )
    signature_hex = private_key.sign(draft.signing_bytes()).hex()
    return FormalProofArtifact(
        proof_id=draft.proof_id,
        property_id=draft.property_id,
        assumptions=draft.assumptions,
        artifact_hash=draft.artifact_hash,
        verifier_tool=draft.verifier_tool,
        dependency_root_digest=draft.dependency_root_digest,
        contains_sorry=draft.contains_sorry,
        verified_at=draft.verified_at,
        verifier_pubkey_hex=draft.verifier_pubkey_hex,
        signature_hex=signature_hex,
        contains_axiom=draft.contains_axiom,
        proof_source=draft.proof_source,
        expires_at=draft.expires_at,
        schema_version=draft.schema_version,
    )


def verify_formal_proof_artifact(
    proof: FormalProofArtifact,
    *,
    expected_dependency_root_digest: str,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica fail-closed escopo S2, ausência de `sorry`, digest e assinatura de `formal_proof`."""
    if not isinstance(proof, FormalProofArtifact):
        return False, (REASON_REJECTED_UNSCOPED_PROOF,)
    if not _is_valid_hex(expected_dependency_root_digest, 64, disallow_all_zero=True):
        return False, (REASON_REJECTED_INVALIDATED_DEPENDENCY,)

    now_ts = int(time.time()) if now is None else _require_non_neg_int(now, "now")
    reasons: list[str] = []

    if (
        not isinstance(proof.property_id, str)
        or not proof.property_id.strip()
        or isinstance(proof.assumptions, (str, bytes))
        or not isinstance(proof.assumptions, tuple)
        or not proof.assumptions
        or not all(isinstance(a, str) and a.strip() for a in proof.assumptions)
        or not _is_valid_hex(proof.artifact_hash, 64, disallow_all_zero=True)
    ):
        reasons.append(REASON_REJECTED_UNSCOPED_PROOF)

    if proof.contains_sorry is not False or proof.contains_axiom is not False:
        reasons.append(REASON_REJECTED_TAINTED_PROOF_SORRY)
    elif proof.proof_source is not None and (
        not isinstance(proof.proof_source, str)
        or _TAINTED_PROOF_PATTERN.search(proof.proof_source) is not None
    ):
        reasons.append(REASON_REJECTED_TAINTED_PROOF_SORRY)

    if not _is_valid_hex(
        proof.dependency_root_digest, 64, disallow_all_zero=True
    ) or not hmac.compare_digest(proof.dependency_root_digest, expected_dependency_root_digest):
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)

    if proof.expires_at is not None and (
        isinstance(proof.expires_at, bool)
        or not isinstance(proof.expires_at, int)
        or proof.expires_at <= now_ts
    ):
        reasons.append(REASON_REJECTED_EXPIRED_EVIDENCE)

    try:
        signing_bytes = proof.signing_bytes()
    except AacaGateError:
        reasons.append(REASON_REJECTED_UNSCOPED_PROOF)
        return False, _dedupe_reasons(reasons)

    if not _verify_ed25519_signature(
        pubkey_hex=proof.verifier_pubkey_hex,
        signature_hex=proof.signature_hex,
        message=signing_bytes,
        key_registry=key_registry,
    ):
        reasons.append(REASON_REJECTED_UNVERIFIED_SIGNATURE)

    deduped = _dedupe_reasons(reasons)
    return len(deduped) == 0, deduped


def _verify_calibration_evidence(
    calibration: CalibrationEvidence,
    *,
    expected_dependency_root_digest: str,
) -> tuple[bool, tuple[str, ...]]:
    if not isinstance(calibration, CalibrationEvidence):
        return False, (REASON_REJECTED_COVERAGE_EROSION,)
    reasons: list[str] = []
    if not _is_valid_hex(
        calibration.dependency_root_digest, 64, disallow_all_zero=True
    ) or not hmac.compare_digest(
        calibration.dependency_root_digest, expected_dependency_root_digest
    ):
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)
    if not _is_valid_hex(calibration.artifact_digest, 64, disallow_all_zero=True):
        reasons.append(REASON_REJECTED_COVERAGE_EROSION)
    if calibration.under_shift is not True:
        reasons.append(REASON_REJECTED_COVERAGE_EROSION)
    try:
        ece = _require_finite_float(calibration.ece, "ece", min_value=0.0, max_value=1.0)
        max_ece = _require_finite_float(
            calibration.max_ece, "max_ece", min_value=0.0, max_value=1.0
        )
        cov = _require_finite_float(
            calibration.conformal_coverage, "conformal_coverage", min_value=0.0, max_value=1.0
        )
        min_cov = _require_finite_float(
            calibration.min_conformal_coverage,
            "min_conformal_coverage",
            min_value=0.0,
            max_value=1.0,
        )
    except AacaGateError:
        reasons.append(REASON_REJECTED_COVERAGE_EROSION)
        return False, _dedupe_reasons(reasons)

    if ece > max_ece or cov < min_cov:
        reasons.append(REASON_REJECTED_COVERAGE_EROSION)

    deduped = _dedupe_reasons(reasons)
    return len(deduped) == 0, deduped


def _verify_containment_receipt(
    receipt: ContainmentReceipt,
    *,
    expected_dependency_root_digest: str,
) -> tuple[bool, tuple[str, ...]]:
    if not isinstance(receipt, ContainmentReceipt):
        return False, (REASON_REJECTED_NO_ADMISSION,)
    reasons: list[str] = []
    if not _is_valid_hex(
        receipt.dependency_root_digest, 64, disallow_all_zero=True
    ) or not hmac.compare_digest(receipt.dependency_root_digest, expected_dependency_root_digest):
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)
    if (
        not isinstance(receipt.receipt_id, str)
        or not receipt.receipt_id.strip()
        or not isinstance(receipt.containment_level, str)
        or not receipt.containment_level.strip()
        or not _is_valid_hex(receipt.gate_decision_digest, 64, disallow_all_zero=True)
        or not _is_valid_hex(receipt.finality_receipt_hash, 64, disallow_all_zero=True)
    ):
        reasons.append(REASON_REJECTED_NO_ADMISSION)
    if receipt.reconciled is not True:
        reasons.append(REASON_REJECTED_UNRECONCILED_FAILURE)
    if receipt.hardware_attested is not True:
        reasons.append(REASON_REJECTED_TAU_DISCIPLINE)

    deduped = _dedupe_reasons(reasons)
    return len(deduped) == 0, deduped


def validate_ag0_split_evidence(
    evidence: DataSplitAuditEvidence | Mapping[str, Any] | None,
) -> tuple[bool, tuple[str, ...]]:
    """Valida fail-closed o contrato de isolamento de split e escopo de ajuste do Gate A-G0.

    Regras obrigatórias:
    (a) `group_overlap_count == 0` (inteiro exato, rejeitando booleanos e frações);
    (b) para `split_strategy` temporal (`"temporal"` ou `"temporal_grouped"`),
        `train_max_ts <= eval_min_ts` com ambos finitos;
    (c) `fit_scope == "train_only"`;
    (d) `dataset_manifest_sha256` em hexadecimal minúsculo de 64 caracteres não-zero.
    """
    if isinstance(evidence, DataSplitAuditEvidence):
        split_strategy: Any = evidence.split_strategy
        train_max_ts: Any = evidence.train_max_ts
        eval_min_ts: Any = evidence.eval_min_ts
        group_overlap_count: Any = evidence.group_overlap_count
        fit_scope: Any = evidence.fit_scope
        dataset_manifest_sha256: Any = evidence.dataset_manifest_sha256
    elif isinstance(evidence, Mapping):
        required_keys = (
            "split_strategy",
            "group_overlap_count",
            "fit_scope",
            "dataset_manifest_sha256",
        )
        if any(key not in evidence for key in required_keys):
            return False, (REASON_REJECTED_LEAKAGE,)
        split_strategy = evidence.get("split_strategy")
        train_max_ts = evidence.get("train_max_ts")
        eval_min_ts = evidence.get("eval_min_ts")
        group_overlap_count = evidence.get("group_overlap_count")
        fit_scope = evidence.get("fit_scope")
        dataset_manifest_sha256 = evidence.get("dataset_manifest_sha256")
    else:
        return False, (REASON_REJECTED_LEAKAGE,)

    if not isinstance(split_strategy, str):
        return False, (REASON_REJECTED_LEAKAGE,)
    clean_strategy = split_strategy.strip()
    if clean_strategy not in _ALLOWED_SPLIT_STRATEGIES:
        return False, (REASON_REJECTED_LEAKAGE,)

    # (a) Sobreposição de grupos deve ser estritamente zero.
    if isinstance(group_overlap_count, bool) or not isinstance(group_overlap_count, (int, float)):
        return False, (REASON_REJECTED_LEAKAGE,)
    if isinstance(group_overlap_count, float):
        if not math.isfinite(group_overlap_count) or not group_overlap_count.is_integer():
            return False, (REASON_REJECTED_LEAKAGE,)
        overlap_int = int(group_overlap_count)
    else:
        overlap_int = group_overlap_count
    if overlap_int != 0:
        return False, (REASON_REJECTED_LEAKAGE,)

    # (b) Para estratégia temporal, exige `train_max_ts <= eval_min_ts` com valores finitos.
    def _is_valid_finite_ts(val: Any) -> bool:
        return (
            not isinstance(val, bool)
            and isinstance(val, (int, float))
            and math.isfinite(float(val))
        )

    if clean_strategy in {"temporal", "temporal_grouped"}:
        if not _is_valid_finite_ts(train_max_ts) or not _is_valid_finite_ts(eval_min_ts):
            return False, (REASON_REJECTED_LEAKAGE,)
        if float(train_max_ts) > float(eval_min_ts):
            return False, (REASON_REJECTED_LEAKAGE,)
    else:
        if train_max_ts is not None and not _is_valid_finite_ts(train_max_ts):
            return False, (REASON_REJECTED_LEAKAGE,)
        if eval_min_ts is not None and not _is_valid_finite_ts(eval_min_ts):
            return False, (REASON_REJECTED_LEAKAGE,)

    # (c) Escopo de ajuste/normalização restrito exclusivamente ao conjunto de treino.
    if not isinstance(fit_scope, str) or fit_scope.strip() != "train_only":
        return False, (REASON_REJECTED_LEAKAGE,)

    # (d) Manifesto do dataset com SHA-256 hex-64 minúsculo não-zero.
    if not _is_valid_hex(dataset_manifest_sha256, 64, disallow_all_zero=True):
        return False, (REASON_REJECTED_LEAKAGE,)

    return True, ()


evaluate_gate_ag0_split_contract = validate_ag0_split_evidence


def evaluate_aaca_gate(
    gate_id: AacaGateId,
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    prior_verdicts: Mapping[AacaGateId, AacaGateVerdict] | None = None,
) -> AacaGateEvaluation:
    """Avalia isoladamente um único gate `A-G0..A-G8` sem aprovação por inferência entre gates.

    `prior_verdicts` é aceito apenas por compatibilidade de chamada e NUNCA é utilizado
    para inferir aprovação (`PASS`) em `gate_id` (`AACA-I12`).
    """
    if not isinstance(gate_id, AacaGateId):
        raise AacaGateError(
            f"gate_id inválido: {gate_id!r}",
            reason="invalid_gate_id",
            invariant="AACA-I12",
        )
    if not isinstance(bundle, GateEvidenceBundle):
        raise AacaGateError(
            "bundle deve ser instância válida de GateEvidenceBundle.",
            reason="invalid_bundle",
            invariant="AACA-I12",
        )
    if not isinstance(bundle.dependency_graph, DependencyGraph):
        raise AacaGateError(
            "bundle.dependency_graph deve ser instância válida de DependencyGraph.",
            reason="invalid_dependency_graph",
            invariant="AACA-I12",
        )

    # `prior_verdicts` é explicitamente descartado: nenhum gate pode aprovar outro (AACA-I12).
    _ = prior_verdicts

    algorithm_id = _require_non_empty_str(bundle.algorithm_id, "algorithm_id")
    expected_root = bundle.dependency_graph.root_digest()
    now_ts = int(time.time()) if now is None else _require_non_neg_int(now, "now")

    evidence = bundle.gate_evidences.get(gate_id)
    if evidence is None:
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.NOT_EVALUATED,
            evidence_verified=False,
            reasons=(REASON_REJECTED_MISSING_EVIDENCE,),
            evidence_digest=None,
            dependency_root_digest=expected_root,
        )

    if not isinstance(evidence, SignedGateEvidence):
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.FAIL,
            evidence_verified=False,
            reasons=(REASON_REJECTED_GATE_INFERENCE,),
            evidence_digest=None,
            dependency_root_digest=expected_root,
        )

    reasons: list[str] = []

    # Bloqueio estrito anti-inferência entre gates (AACA-I12).
    if evidence.gate_id is not gate_id:
        reasons.append(REASON_REJECTED_GATE_INFERENCE)
    if evidence.inferred_from_gates:
        reasons.append(REASON_REJECTED_GATE_INFERENCE)
    if evidence.algorithm_id.strip() != algorithm_id:
        reasons.append(REASON_REJECTED_GATE_INFERENCE)

    # Separação executor/avaliador (F0-I04).
    if evidence.evaluator_id.strip() == evidence.executor_id.strip():
        reasons.append(REASON_REJECTED_SELF_APPROVAL)

    # Invalidação transitiva e vínculo de dependências (F0-I06).
    if not _is_valid_hex(
        evidence.dependency_root_digest, 64, disallow_all_zero=True
    ) or not hmac.compare_digest(evidence.dependency_root_digest, expected_root):
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)
    elif any(
        _is_task_transitively_invalidated(task, expected_root) for task in bundle.invalidation_tasks
    ):
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)

    if evidence.expires_at is not None and (
        isinstance(evidence.expires_at, bool)
        or not isinstance(evidence.expires_at, int)
        or evidence.expires_at <= now_ts
    ):
        reasons.append(REASON_REJECTED_EXPIRED_EVIDENCE)

    evidence_digest: str | None = None
    try:
        signing_bytes = evidence.signing_bytes()
        evidence_digest = evidence.canonical_digest()
    except AacaGateError:
        reasons.append(REASON_REJECTED_UNVERIFIED_SIGNATURE)
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.FAIL,
            evidence_verified=False,
            reasons=_dedupe_reasons(reasons),
            evidence_digest=None,
            dependency_root_digest=expected_root,
        )

    if not _verify_ed25519_signature(
        pubkey_hex=evidence.evaluator_pubkey_hex,
        signature_hex=evidence.signature_hex,
        message=signing_bytes,
        key_registry=key_registry,
    ):
        reasons.append(REASON_REJECTED_UNVERIFIED_SIGNATURE)

    if gate_id is AacaGateId.A_G0:
        split_ok, split_reasons = validate_ag0_split_evidence(evidence.metrics)
        if not split_ok:
            reasons.extend(split_reasons)

    if reasons:
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.FAIL,
            evidence_verified=False,
            reasons=_dedupe_reasons(reasons),
            evidence_digest=evidence_digest,
            dependency_root_digest=expected_root,
        )

    if evidence.outcome is AacaGateVerdict.PASS:
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.PASS,
            evidence_verified=True,
            reasons=(),
            evidence_digest=evidence_digest,
            dependency_root_digest=expected_root,
        )
    if evidence.outcome is AacaGateVerdict.FAIL:
        return AacaGateEvaluation(
            gate_id=gate_id,
            verdict=AacaGateVerdict.FAIL,
            evidence_verified=True,
            reasons=(REASON_REJECTED_GATE_FAILED,),
            evidence_digest=evidence_digest,
            dependency_root_digest=expected_root,
        )
    return AacaGateEvaluation(
        gate_id=gate_id,
        verdict=AacaGateVerdict.NOT_EVALUATED,
        evidence_verified=False,
        reasons=(REASON_REJECTED_MISSING_EVIDENCE,),
        evidence_digest=evidence_digest,
        dependency_root_digest=expected_root,
    )


def evaluate_aaca_gate_matrix(
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> dict[AacaGateId, AacaGateEvaluation]:
    """Avalia todos os nove gates `A-G0..A-G8` de forma estritamente independente."""
    return {
        gate_id: evaluate_aaca_gate(gate_id, bundle, key_registry=key_registry, now=now)
        for gate_id in AacaGateId
    }


def derive_epistemic_state(
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    required_gates: Sequence[AacaGateId] = (),
) -> EpistemicStateDerivation:
    """Deriva `epistemic_state` exclusivamente de artefatos verificados (Seam S4 / AACA-I9).

    Regras fail-closed:
    - Ignora integralmente qualquer `epistemic_state` auto-declarado em `bundle.raw_payload`;
    - Rebaixa imediatamente para `HYPOTHESIS` em caso de invalidação transitiva (`experiment_contract.py`);
    - Bloqueia `FORMALLY_VERIFIED` sem `formal_proof` verificado independentemente (sem `sorry`,
      digest e assinatura Ed25519 válidos, escopo S2);
    - Alinha `tau_label` à disciplina epistêmica `τ` de `AcalEpistemic.lean`.
    """
    if not isinstance(bundle, GateEvidenceBundle):
        raise AacaGateError(
            "bundle deve ser instância válida de GateEvidenceBundle.",
            reason="invalid_bundle",
            invariant="AACA-I9",
        )
    required_gate_tuple = tuple(required_gates)
    if not all(isinstance(g, AacaGateId) for g in required_gate_tuple):
        raise AacaGateError(
            "required_gates deve conter apenas instâncias de AacaGateId.",
            reason="invalid_required_gates",
            invariant="AACA-I9",
        )

    expected_root = bundle.dependency_graph.root_digest()
    now_ts = int(time.time()) if now is None else _require_non_neg_int(now, "now")
    ignored_self_declared = _extract_self_declared_epistemic_state(bundle.raw_payload)
    reasons: list[str] = []

    gate_matrix = evaluate_aaca_gate_matrix(bundle, key_registry=key_registry, now=now_ts)

    # Verifica invalidação transitiva em tasks e artefatos do bundle.
    transitively_invalidated = any(
        _is_task_transitively_invalidated(task, expected_root) for task in bundle.invalidation_tasks
    )
    if any(
        REASON_REJECTED_INVALIDATED_DEPENDENCY in evaluation.reasons
        for evaluation in gate_matrix.values()
    ):
        transitively_invalidated = True

    calibration_verified = False
    if bundle.calibration is not None:
        calibration_verified, cal_reasons = _verify_calibration_evidence(
            bundle.calibration,
            expected_dependency_root_digest=expected_root,
        )
        reasons.extend(cal_reasons)
        if REASON_REJECTED_INVALIDATED_DEPENDENCY in cal_reasons:
            transitively_invalidated = True

    formal_proof_verified = False
    if bundle.formal_proof is not None:
        formal_proof_verified, proof_reasons = verify_formal_proof_artifact(
            bundle.formal_proof,
            expected_dependency_root_digest=expected_root,
            key_registry=key_registry,
            now=now_ts,
        )
        reasons.extend(proof_reasons)
        if REASON_REJECTED_INVALIDATED_DEPENDENCY in proof_reasons:
            transitively_invalidated = True

    containment_verified = False
    if bundle.containment_receipt is not None:
        containment_verified, cont_reasons = _verify_containment_receipt(
            bundle.containment_receipt,
            expected_dependency_root_digest=expected_root,
        )
        reasons.extend(cont_reasons)
        if REASON_REJECTED_INVALIDATED_DEPENDENCY in cont_reasons:
            transitively_invalidated = True

    for evaluation in gate_matrix.values():
        if evaluation.verdict is AacaGateVerdict.FAIL:
            reasons.extend(evaluation.reasons)

    derived_state = AacaEpistemicState.HYPOTHESIS

    if transitively_invalidated:
        reasons.append(REASON_REJECTED_INVALIDATED_DEPENDENCY)
        derived_state = AacaEpistemicState.HYPOTHESIS
        formal_proof_verified = False
        calibration_verified = False
        containment_verified = False
    else:
        any_gate_failed = any(ev.verdict is AacaGateVerdict.FAIL for ev in gate_matrix.values())
        passed_gate_ids = [
            gid
            for gid, ev in gate_matrix.items()
            if ev.verdict is AacaGateVerdict.PASS and ev.evidence_verified
        ]
        required_satisfied = all(
            gate_matrix[gid].verdict is AacaGateVerdict.PASS and gate_matrix[gid].evidence_verified
            for gid in required_gate_tuple
        )

        if not any_gate_failed and passed_gate_ids and required_satisfied:
            derived_state = AacaEpistemicState.EMPIRICALLY_TESTED

            if calibration_verified:
                derived_state = AacaEpistemicState.CALIBRATED_UNDER_SHIFT

                # Disciplina `τ`: simulação puramente em memória não promove a FORMALLY_VERIFIED.
                has_non_sim_evidence = any(
                    bundle.gate_evidences[gid].provenance != "in_memory_simulation"
                    for gid in passed_gate_ids
                    if gid in bundle.gate_evidences
                )
                if formal_proof_verified:
                    if has_non_sim_evidence:
                        derived_state = AacaEpistemicState.FORMALLY_VERIFIED
                        if containment_verified:
                            derived_state = AacaEpistemicState.PRODUCTION_CONTAINED
                    else:
                        reasons.append(REASON_REJECTED_TAU_DISCIPLINE)

    if ignored_self_declared is not None:
        declared_rank = _parse_epistemic_state_rank(ignored_self_declared)
        derived_rank = _EPISTEMIC_STATE_RANK[derived_state]
        if declared_rank is None or declared_rank > derived_rank:
            reasons.append(REASON_REJECTED_UNLABELED_CLAIM)

    deduped_reasons = _dedupe_reasons(reasons)
    tau_label = _TAU_LABEL_BY_STATE[derived_state]

    digest_payload: dict[str, Any] = {
        "algorithm_id": bundle.algorithm_id.strip(),
        "calibration_verified": calibration_verified,
        "containment_verified": containment_verified,
        "dependency_root_digest": expected_root,
        "epistemic_state": derived_state.value,
        "formal_proof_verified": formal_proof_verified,
        "gate_matrix": {
            gid.value: {
                "evidence_digest": ev.evidence_digest,
                "evidence_verified": ev.evidence_verified,
                "reasons": list(ev.reasons),
                "verdict": ev.verdict.value,
            }
            for gid, ev in gate_matrix.items()
        },
        "ignored_self_declared_state": ignored_self_declared,
        "reasons": list(deduped_reasons),
        "schema_version": AACA_GATES_SCHEMA_VERSION,
        "tau_label": tau_label,
        "transitively_invalidated": transitively_invalidated,
    }
    derivation_digest = sha256_jcs_canonical(digest_payload)

    return EpistemicStateDerivation(
        epistemic_state=derived_state,
        tau_label=tau_label,
        gate_matrix=gate_matrix,
        formal_proof_verified=formal_proof_verified,
        calibration_verified=calibration_verified,
        containment_verified=containment_verified,
        transitively_invalidated=transitively_invalidated,
        ignored_self_declared_state=ignored_self_declared,
        reasons=deduped_reasons,
        derivation_digest=derivation_digest,
    )
