"""Contratos da Arquitetura de Competência Algorítmica AGI-Grade (AACA — Fases F0 e F1).

Define os contratos canônicos `arkhe.aaca.v1` para os cinco planos da AACA:
- Plano A: `AlgorithmCardV1`, `InvariantSpec`, `AdversarialTestSpec`, `ImpossibilityBound`;
- Plano B: `EceReport`, `ConformalCoverageReport`, `A3SeparationDiagnostic`;
- Plano C: `FormalProofArtifact` (vinculado à prova de convexidade em Lean 4);
- Plano D: `EpistemicState` (derivado de artefato, S4/AACA-I9), `GateDecision` e
  anti-inferência entre gates (`REJECTED_GATE_INFERENCE`, AACA-I12);
- Plano E: `SignedFinalityReceipt` e `ReconciliationRecord` acoplados diretamente ao
  `ActionGate` e ao `Effect Ledger` (`OperationalGovernanceController`).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

AACA_SCHEMA_VERSION = "arkhe.aaca.v1"
AACA_CARD_DIGEST_DOMAIN = b"ARKHE:AACA:ALGORITHM_CARD:v1\x00"
AACA_GATE_DECISION_DOMAIN = b"ARKHE:AACA:GATE_DECISION:v1\x00"
AACA_FINALITY_RECEIPT_DOMAIN = b"ARKHE:AACA:FINALITY_RECEIPT:v1\x00"
AACA_RECONCILIATION_DOMAIN = b"ARKHE:AACA:RECONCILIATION:v1\x00"


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


class AlgorithmFamily(str, Enum):
    """Famílias algorítmicas F1–F7 da AACA."""

    F1_LINEAR = "F1"
    F2_INSTANCE_PROBABILISTIC = "F2"
    F3_TREES_ENSEMBLES = "F3"
    F4_MARGIN = "F4"
    F5_UNSUPERVISED_LATENT = "F5"
    F6_NEURAL = "F6"
    F7_DEEP_RL = "F7"


class AlgorithmId(str, Enum):
    """Identificadores canônicos dos algoritmos A1–A23 da AACA."""

    A1 = "A1"
    A2 = "A2"
    A3 = "A3"
    A4 = "A4"
    A5 = "A5"
    A6 = "A6"
    A7 = "A7"
    A8 = "A8"
    A9 = "A9"
    A10 = "A10"
    A11 = "A11"
    A12 = "A12"
    A13 = "A13"
    A14 = "A14"
    A15 = "A15"
    A16 = "A16"
    A17 = "A17"
    A18 = "A18"
    A19 = "A19"
    A20 = "A20"
    A21 = "A21"
    A22 = "A22"
    A23 = "A23"


class GateId(str, Enum):
    """Gates de admissão algorítmica A-G0..A-G8 da AACA."""

    A_G0 = "A-G0"
    A_G1 = "A-G1"
    A_G2 = "A-G2"
    A_G3 = "A-G3"
    A_G4 = "A-G4"
    A_G5 = "A-G5"
    A_G6 = "A-G6"
    A_G7 = "A-G7"
    A_G8 = "A-G8"


class InvariantType(str, Enum):
    """Classificação estrutural do invariante declarado no `AlgorithmCardV1`."""

    ALGEBRAIC = "algebraic"
    STATISTICAL = "statistical"
    OPTIMIZATION = "optimization"
    STRUCTURAL = "structural"
    PROBABILISTIC = "probabilistic"
    CAUSAL = "causal"
    FORMAL = "formal"


class ImpossibilityBoundKind(str, Enum):
    """Família do limite teórico de impossibilidade (AACA-I3 / AACA-I8)."""

    VC = "VC"
    PAC = "PAC"
    IDENTIFICATION = "identification"
    NFL = "NFL"


class EpistemicState(str, Enum):
    """Estado epistêmico derivado exclusivamente de artefatos verificados (S4 / AACA-I9)."""

    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"
    EMPIRICALLY_CALIBRATED = "EMPIRICALLY_CALIBRATED"
    EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
    UNVERIFIED = "UNVERIFIED"


class RejectionCode(str, Enum):
    """Códigos fail-closed de rejeição dos seams S1–S6 e invariantes AACA-I1..I12."""

    REJECTED_UNTESTED_MECHANISM = "REJECTED_UNTESTED_MECHANISM"
    REJECTED_UNSCOPED_PROOF = "REJECTED_UNSCOPED_PROOF"
    REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
    REJECTED_NO_ADMISSION = "REJECTED_NO_ADMISSION"
    REJECTED_UNRECONCILED_FAILURE = "REJECTED_UNRECONCILED_FAILURE"
    REJECTED_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"
    REJECTED_BUILD = "REJECTED_BUILD"
    REJECTED_LEAKAGE = "REJECTED_LEAKAGE"
    REJECTED_INVALID_CARD = "REJECTED_INVALID_CARD"
    REJECTED_IMPOSSIBILITY_BOUND = "REJECTED_IMPOSSIBILITY_BOUND"
    REJECTED_SEPARATION_UNHANDLED = "REJECTED_SEPARATION_UNHANDLED"


class AacaContractError(ValueError):
    """Erro fail-closed de violação de contrato, seam ou invariante AACA."""

    def __init__(
        self,
        message: str,
        *,
        rejection_code: RejectionCode,
        invariant: str | None = None,
    ) -> None:
        super().__init__(message)
        self.rejection_code = rejection_code
        self.invariant = invariant


@dataclass(frozen=True)
class InvariantSpec:
    """Invariante matemático/estatístico declarado e derivado (AACA-I1)."""

    statement: str
    derivation: str
    invariant_type: InvariantType

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "derivation": self.derivation,
            "statement": self.statement,
            "type": self.invariant_type.value,
        }


@dataclass(frozen=True)
class AdversarialTestSpec:
    """Teste adversarial obrigatório com `mechanism_removed` explícito (S1 / AACA-I2)."""

    name: str
    mechanism_removed: str
    expected_failure: str

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "expected_failure": self.expected_failure,
            "mechanism_removed": self.mechanism_removed,
            "name": self.name,
        }


@dataclass(frozen=True)
class ImpossibilityBound:
    """Limite de impossibilidade teórico comparado ao tamanho amostral real (AACA-I3)."""

    kind: ImpossibilityBoundKind
    expression: str
    vc_dimension: int | None = None
    min_samples_required: int | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "expression": self.expression,
            "kind": self.kind.value,
            "min_samples_required": self.min_samples_required,
            "vc_dimension": self.vc_dimension,
        }


@dataclass(frozen=True)
class FormalProofArtifact:
    """Artefato de prova formal escopado com hash criptográfico (S2 / Plano C)."""

    property_id: str
    assumptions: tuple[str, ...]
    artifact_hash: str
    lean_module: str
    theorem_names: tuple[str, ...]
    proof_path: str | None = None
    verified_no_sorry: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "artifact_hash": self.artifact_hash,
            "assumptions": list(self.assumptions),
            "lean_module": self.lean_module,
            "proof_path": self.proof_path,
            "property_id": self.property_id,
            "theorem_names": list(self.theorem_names),
            "verified_no_sorry": self.verified_no_sorry,
        }


@dataclass(frozen=True)
class EceReport:
    """Relatório de calibração Expected Calibration Error (Plano B / AACA-I4)."""

    ece: float
    max_ece_threshold: float
    num_bins: int
    sample_size: int
    passed: bool
    shifted_ece: float | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "ece": round(self.ece, 8),
            "max_ece_threshold": round(self.max_ece_threshold, 8),
            "num_bins": self.num_bins,
            "passed": self.passed,
            "sample_size": self.sample_size,
            "shifted_ece": round(self.shifted_ece, 8) if self.shifted_ece is not None else None,
        }


@dataclass(frozen=True)
class ConformalCoverageReport:
    """Relatório de cobertura split-conformal `1 - alpha` em ID e sob shift (S3 / AACA-I11)."""

    alpha: float
    target_coverage: float
    empirical_coverage_id: float
    empirical_coverage_shift: float
    max_coverage_erosion: float
    quantile_threshold: float
    passed: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "alpha": round(self.alpha, 8),
            "empirical_coverage_id": round(self.empirical_coverage_id, 8),
            "empirical_coverage_shift": round(self.empirical_coverage_shift, 8),
            "max_coverage_erosion": round(self.max_coverage_erosion, 8),
            "passed": self.passed,
            "quantile_threshold": round(self.quantile_threshold, 8),
            "target_coverage": round(self.target_coverage, 8),
        }


@dataclass(frozen=True)
class A3SeparationDiagnostic:
    """Diagnóstico de separação perfeita/quase-perfeita para `A3` Logistic Regression (`A-G2`)."""

    separable_detected: bool
    l2_regularization_applied: bool
    l2_lambda: float
    weight_norm_l2: float
    min_signed_margin: float
    converged: bool
    max_predicted_prob: float
    min_predicted_prob: float

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "converged": self.converged,
            "l2_lambda": round(self.l2_lambda, 8),
            "l2_regularization_applied": self.l2_regularization_applied,
            "max_predicted_prob": round(self.max_predicted_prob, 8),
            "min_predicted_prob": round(self.min_predicted_prob, 8),
            "min_signed_margin": round(self.min_signed_margin, 8),
            "separable_detected": self.separable_detected,
            "weight_norm_l2": round(self.weight_norm_l2, 8),
        }


@dataclass(frozen=True)
class A3LogisticRegressionResult:
    """Resultado determinístico do ajuste de Regressão Logística `A3`."""

    weights: tuple[float, ...]
    intercept: float
    score_residual_inf: float
    separation_diagnostic: A3SeparationDiagnostic
    iterations: int
    converged: bool


@dataclass(frozen=True)
class EvidenceBundle:
    """Conjunto de evidências empíricas e formais vinculado a um `AlgorithmCardV1`."""

    ece_report: EceReport | None = None
    conformal_report: ConformalCoverageReport | None = None
    formal_proof: FormalProofArtifact | None = None
    adversarial_test_passed: bool = False
    separation_diagnostic: A3SeparationDiagnostic | None = None
    score_equation_residual: float | None = None
    observed_sample_size: int | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "adversarial_test_passed": self.adversarial_test_passed,
            "conformal_report": (
                self.conformal_report.to_canonical_dict()
                if self.conformal_report is not None
                else None
            ),
            "ece_report": (
                self.ece_report.to_canonical_dict() if self.ece_report is not None else None
            ),
            "formal_proof": (
                self.formal_proof.to_canonical_dict() if self.formal_proof is not None else None
            ),
            "observed_sample_size": self.observed_sample_size,
            "score_equation_residual": (
                round(self.score_equation_residual, 8)
                if self.score_equation_residual is not None
                else None
            ),
            "separation_diagnostic": (
                self.separation_diagnostic.to_canonical_dict()
                if self.separation_diagnostic is not None
                else None
            ),
        }


@dataclass(frozen=True)
class AlgorithmCardV1:
    """Contrato canônico `AlgorithmCard` v1 (Plano A / AACA-I1, I2, I3, I8, I9)."""

    algorithm_id: AlgorithmId
    family: AlgorithmFamily
    gate: GateId
    invariant: InvariantSpec
    failure_modes: tuple[str, ...]
    adversarial_test: AdversarialTestSpec
    impossibility_bound: ImpossibilityBound
    problem_class: str
    inductive_bias: str
    evidence: EvidenceBundle | None = None
    epistemic_state: EpistemicState = EpistemicState.UNVERIFIED
    schema_version: str = AACA_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "adversarial_test": self.adversarial_test.to_canonical_dict(),
            "algorithm_id": self.algorithm_id.value,
            "epistemic_state": self.epistemic_state.value,
            "evidence": self.evidence.to_canonical_dict() if self.evidence is not None else None,
            "failure_modes": list(self.failure_modes),
            "family": self.family.value,
            "gate": self.gate.value,
            "impossibility_bound": self.impossibility_bound.to_canonical_dict(),
            "inductive_bias": self.inductive_bias,
            "invariant": self.invariant.to_canonical_dict(),
            "problem_class": self.problem_class,
            "schema_version": self.schema_version,
        }

    def card_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do `AlgorithmCardV1`."""
        raw = AACA_CARD_DIGEST_DOMAIN + _canonical_json_bytes(self.to_canonical_dict())
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class GateDecision:
    """Decisão determinística fail-closed de um gate AACA (`A-G0..A-G8`, Plano D)."""

    approved: bool
    gate: GateId
    algorithm_id: AlgorithmId
    epistemic_state: EpistemicState
    card_digest: str
    reason: str
    rejection_code: RejectionCode | None = None
    decided_at: int = 0
    inferred_from_gate: GateId | None = None
    violated_invariants: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id.value,
            "approved": self.approved,
            "card_digest": self.card_digest,
            "decided_at": self.decided_at,
            "epistemic_state": self.epistemic_state.value,
            "gate": self.gate.value,
            "inferred_from_gate": (
                self.inferred_from_gate.value if self.inferred_from_gate is not None else None
            ),
            "reason": self.reason,
            "rejection_code": (
                self.rejection_code.value if self.rejection_code is not None else None
            ),
            "violated_invariants": list(self.violated_invariants),
        }

    def decision_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) da `GateDecision`."""
        raw = AACA_GATE_DECISION_DOMAIN + _canonical_json_bytes(self.to_canonical_dict())
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class SignedFinalityReceipt:
    """Recibo assinado de finalidade ligando `GateDecision` ao `ActionGate`/`Effect Ledger` (S5)."""

    receipt_id: str
    algorithm_id: AlgorithmId
    gate: GateId
    card_digest: str
    gate_decision_digest: str
    epistemic_state: EpistemicState
    operation_id: str
    prepare_id: str
    idempotency_key: str
    envelope_digest: str
    effect_ledger_state: str
    effect_ledger_receipt_digest: str
    verifier_id: str
    signed_at: int
    signature_hex: str

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id.value,
            "card_digest": self.card_digest,
            "effect_ledger_receipt_digest": self.effect_ledger_receipt_digest,
            "effect_ledger_state": self.effect_ledger_state,
            "envelope_digest": self.envelope_digest,
            "epistemic_state": self.epistemic_state.value,
            "gate": self.gate.value,
            "gate_decision_digest": self.gate_decision_digest,
            "idempotency_key": self.idempotency_key,
            "operation_id": self.operation_id,
            "prepare_id": self.prepare_id,
            "receipt_id": self.receipt_id,
            "signed_at": self.signed_at,
            "verifier_id": self.verifier_id,
        }

    def receipt_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do recibo de finalidade."""
        payload = dict(self.canonical_signing_payload())
        payload["signature_hex"] = self.signature_hex
        raw = AACA_FINALITY_RECEIPT_DOMAIN + _canonical_json_bytes(payload)
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ReconciliationRecord:
    """Registro de reconciliação e re-auditoria obrigatória para falha em runtime (S6)."""

    reconciliation_id: str
    algorithm_id: AlgorithmId
    gate: GateId
    operation_id: str
    effect_ledger_state: str
    finality_receipt_digest: str
    failure_reason: str
    recorded_at: int
    reaudit_required: bool = True
    reconciled: bool = False
    rejection_code: RejectionCode = RejectionCode.REJECTED_UNRECONCILED_FAILURE

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id.value,
            "effect_ledger_state": self.effect_ledger_state,
            "failure_reason": self.failure_reason,
            "finality_receipt_digest": self.finality_receipt_digest,
            "gate": self.gate.value,
            "operation_id": self.operation_id,
            "reaudit_required": self.reaudit_required,
            "reconciled": self.reconciled,
            "reconciliation_id": self.reconciliation_id,
            "recorded_at": self.recorded_at,
            "rejection_code": self.rejection_code.value,
        }

    def record_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do `ReconciliationRecord`."""
        raw = AACA_RECONCILIATION_DOMAIN + _canonical_json_bytes(self.to_canonical_dict())
        return hashlib.sha256(raw).hexdigest()


@runtime_checkable
class AacaGateEvaluatorProtocol(Protocol):
    """Protocolo de avaliação fail-closed de `AlgorithmCardV1` em gates AACA (`A-G0..A-G8`)."""

    def evaluate_gate(
        self,
        card: AlgorithmCardV1,
        *,
        target_gate: GateId,
        claimed_epistemic_state: EpistemicState | None = None,
        inferred_from_gate: GateId | None = None,
        now: int | None = None,
    ) -> GateDecision: ...


@runtime_checkable
class A3LogisticRegressionProtocol(Protocol):
    """Protocolo do Walking Skeleton `A3` Logistic Regression com detecção de separação perfeita."""

    def fit(
        self,
        features: Sequence[Sequence[float]],
        labels: Sequence[int],
        *,
        detect_separation: bool = True,
        l2_lambda: float = 0.0,
    ) -> A3LogisticRegressionResult: ...


__all__ = [
    "A3LogisticRegressionProtocol",
    "A3LogisticRegressionResult",
    "A3SeparationDiagnostic",
    "AACA_CARD_DIGEST_DOMAIN",
    "AACA_FINALITY_RECEIPT_DOMAIN",
    "AACA_GATE_DECISION_DOMAIN",
    "AACA_RECONCILIATION_DOMAIN",
    "AACA_SCHEMA_VERSION",
    "AacaContractError",
    "AacaGateEvaluatorProtocol",
    "AdversarialTestSpec",
    "AlgorithmCardV1",
    "AlgorithmFamily",
    "AlgorithmId",
    "ConformalCoverageReport",
    "EceReport",
    "EpistemicState",
    "EvidenceBundle",
    "FormalProofArtifact",
    "GateDecision",
    "GateId",
    "ImpossibilityBound",
    "ImpossibilityBoundKind",
    "InvariantSpec",
    "InvariantType",
    "ReconciliationRecord",
    "RejectionCode",
    "SignedFinalityReceipt",
]
