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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import DependencyGraph, TaskRecord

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
        raise NotImplementedError("Implementação fail-closed no Commit 2.")

    def signing_bytes(self) -> bytes:
        """Retorna os bytes com separação de domínio para verificação Ed25519."""
        raise NotImplementedError("Implementação fail-closed no Commit 2.")

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (JCS) do artefato de prova formal."""
        raise NotImplementedError("Implementação fail-closed no Commit 2.")


@dataclass(frozen=True)
class SignedGateEvidence:
    """Evidência assinada e independente para um único gate `A-G0..A-G8`."""

    evidence_id: str
    algorithm_id: str
    gate_id: AacaGateId
    outcome: AacaGateVerdict
    dependency_root_digest: str
    artifact_digest: str
    metrics: Mapping[str, float]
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
        raise NotImplementedError("Implementação fail-closed no Commit 2.")

    def signing_bytes(self) -> bytes:
        """Retorna os bytes com separação de domínio para verificação Ed25519."""
        raise NotImplementedError("Implementação fail-closed no Commit 2.")

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (JCS) da evidência de gate."""
        raise NotImplementedError("Implementação fail-closed no Commit 2.")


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
    metrics: Mapping[str, float],
    evaluated_at: int,
    evaluator_id: str,
    executor_id: str,
    evaluator_private_key_hex: str,
    expires_at: int | None = None,
    inferred_from_gates: Sequence[AacaGateId] = (),
    provenance: str = "verified_artifact",
) -> SignedGateEvidence:
    """Assina em Ed25519 uma evidência independente para um único gate AACA."""
    raise NotImplementedError("Implementação fail-closed no Commit 2.")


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
    raise NotImplementedError("Implementação fail-closed no Commit 2.")


def verify_formal_proof_artifact(
    proof: FormalProofArtifact,
    *,
    expected_dependency_root_digest: str,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica fail-closed escopo S2, ausência de `sorry`, digest e assinatura de `formal_proof`."""
    raise NotImplementedError("Implementação fail-closed no Commit 2.")


def evaluate_aaca_gate(
    gate_id: AacaGateId,
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    prior_verdicts: Mapping[AacaGateId, AacaGateVerdict] | None = None,
) -> AacaGateEvaluation:
    """Avalia isoladamente um único gate `A-G0..A-G8` sem aprovação por inferência entre gates."""
    raise NotImplementedError("Implementação fail-closed no Commit 2.")


def evaluate_aaca_gate_matrix(
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> dict[AacaGateId, AacaGateEvaluation]:
    """Avalia todos os nove gates `A-G0..A-G8` de forma estritamente independente."""
    raise NotImplementedError("Implementação fail-closed no Commit 2.")


def derive_epistemic_state(
    bundle: GateEvidenceBundle,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    required_gates: Sequence[AacaGateId] = (),
) -> EpistemicStateDerivation:
    """Deriva `epistemic_state` exclusivamente de artefatos verificados (Seam S4 / AACA-I9)."""
    raise NotImplementedError("Implementação fail-closed no Commit 2.")
