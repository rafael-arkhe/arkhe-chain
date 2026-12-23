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
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
    from arkhe_runtime.operational_governance import (
        ActionGateDecision,
        EffectLedgerTransitionRecord,
        OperationalActionRequest,
        OperationalGovernanceController,
    )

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


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_A3_LEAN_RELPATH = Path("formal/lean-llm-agi/AacaA3LogisticConvexity.lean")
_A3_REQUIRED_THEOREMS: tuple[str, ...] = (
    "sigmoid_pos",
    "sigmoid_lt_one",
    "hasDerivAt_logisticLoss",
    "logisticLoss_strictConvexOn",
    "hessianQuadraticForm_nonneg",
    "hessianQuadraticForm_pos_of_l2_pos",
)
_EPISTEMIC_RANK: dict[EpistemicState, int] = {
    EpistemicState.UNVERIFIED: 0,
    EpistemicState.EMPIRICALLY_VALIDATED: 1,
    EpistemicState.EMPIRICALLY_CALIBRATED: 2,
    EpistemicState.FORMALLY_VERIFIED: 3,
}


def _require_non_empty_text(
    value: Any,
    field_name: str,
    *,
    rejection_code: RejectionCode,
    invariant: str | None = None,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AacaContractError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            rejection_code=rejection_code,
            invariant=invariant,
        )
    return value.strip()


def _strip_lean_comments(source: str) -> str:
    """Remove comentários de bloco `/- ... -/` e comentários de linha `-- ...` em Lean 4."""
    no_blocks = re.sub(r"/-.*?-/", "", source, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_blocks)


def validate_formal_proof_artifact(proof: FormalProofArtifact) -> None:
    """Valida escopo, hash e ausência de `sorry` de um `FormalProofArtifact` (Seam S2)."""
    if not isinstance(proof, FormalProofArtifact):
        raise AacaContractError(
            "FormalProofArtifact inválido.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    _require_non_empty_text(
        proof.property_id,
        "formal_proof.property_id",
        rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
        invariant="S2",
    )
    if (
        not isinstance(proof.assumptions, tuple)
        or not proof.assumptions
        or any(not isinstance(item, str) or not item.strip() for item in proof.assumptions)
    ):
        raise AacaContractError(
            "Seam S2: formal_proof.assumptions deve listar suposições não vazias.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    if not isinstance(proof.artifact_hash, str) or not _HEX64_RE.match(proof.artifact_hash):
        raise AacaContractError(
            "Seam S2: formal_proof.artifact_hash deve ser SHA-256 em 64 hex minúsculos.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    _require_non_empty_text(
        proof.lean_module,
        "formal_proof.lean_module",
        rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
        invariant="S2",
    )
    if (
        not isinstance(proof.theorem_names, tuple)
        or not proof.theorem_names
        or any(not isinstance(name, str) or not name.strip() for name in proof.theorem_names)
    ):
        raise AacaContractError(
            "Seam S2: formal_proof.theorem_names deve listar os teoremas provados.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    if not proof.verified_no_sorry:
        raise AacaContractError(
            "Seam S2: prova formal não verificada contra ausência de `sorry`/axiomas customizados.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )


def load_a3_lean_convexity_proof(repo_root: Path | None = None) -> FormalProofArtifact:
    """Carrega e valida a prova de convexidade em Lean 4 do Walking Skeleton `A3`."""
    root = repo_root.resolve() if repo_root is not None else Path(__file__).resolve().parents[3]
    lean_path = root / _A3_LEAN_RELPATH
    if not lean_path.is_file():
        raise AacaContractError(
            f"Artefato Lean 4 da prova de convexidade A3 não encontrado em '{lean_path}'.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    raw_bytes = lean_path.read_bytes()
    source = raw_bytes.decode("utf-8")
    code_only = _strip_lean_comments(source)

    if re.search(r"\bsorry\b|\bsorryAx\b", code_only):
        raise AacaContractError(
            "Prova Lean 4 A3 contém `sorry` ou `sorryAx` fora de comentários.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    if re.search(r"^\s*axiom\s+", code_only, flags=re.MULTILINE):
        raise AacaContractError(
            "Prova Lean 4 A3 declara axioma customizado proibido.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )
    missing = [
        thm
        for thm in _A3_REQUIRED_THEOREMS
        if not re.search(rf"\btheorem\s+{re.escape(thm)}\b", code_only)
    ]
    if missing:
        raise AacaContractError(
            f"Prova Lean 4 A3 sem teorema(s) obrigatório(s): {', '.join(missing)}.",
            rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
            invariant="S2",
        )

    artifact_hash = hashlib.sha256(raw_bytes).hexdigest()
    artifact = FormalProofArtifact(
        property_id="AACA-A3-LOGISTIC-CONVEXITY-V1",
        assumptions=(
            "real_valued_design_matrix_over_R",
            "bernoulli_probabilities_in_open_unit_interval",
            "l2_regularization_lambda_nonnegative_or_positive_under_separation",
        ),
        artifact_hash=artifact_hash,
        lean_module="AacaA3LogisticConvexity",
        theorem_names=_A3_REQUIRED_THEOREMS,
        proof_path=_A3_LEAN_RELPATH.as_posix(),
        verified_no_sorry=True,
    )
    validate_formal_proof_artifact(artifact)
    return artifact


def validate_algorithm_card(card: AlgorithmCardV1) -> None:
    """Valida todos os invariantes obrigatórios do Plano A (AACA-I1, I2, I3, I8)."""
    if not isinstance(card, AlgorithmCardV1):
        raise AacaContractError(
            "AlgorithmCardV1 válido é obrigatório.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
            invariant="AACA-I1",
        )
    if card.schema_version != AACA_SCHEMA_VERSION:
        raise AacaContractError(
            f"schema_version inválido: esperado '{AACA_SCHEMA_VERSION}', recebido '{card.schema_version}'.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        )
    if not isinstance(card.algorithm_id, AlgorithmId):
        raise AacaContractError(
            "algorithm_id inválido no AlgorithmCardV1.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        )
    if not isinstance(card.family, AlgorithmFamily):
        raise AacaContractError(
            "family inválido no AlgorithmCardV1.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        )
    if not isinstance(card.gate, GateId):
        raise AacaContractError(
            "gate inválido no AlgorithmCardV1.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        )

    # AACA-I1: invariante declarado e derivado (nunca apenas afirmado).
    if not isinstance(card.invariant, InvariantSpec):
        raise AacaContractError(
            "AACA-I1: invariant é obrigatório no AlgorithmCardV1.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
            invariant="AACA-I1",
        )
    _require_non_empty_text(
        card.invariant.statement,
        "invariant.statement",
        rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        invariant="AACA-I1",
    )
    _require_non_empty_text(
        card.invariant.derivation,
        "invariant.derivation",
        rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        invariant="AACA-I1",
    )
    if not isinstance(card.invariant.invariant_type, InvariantType):
        raise AacaContractError(
            "AACA-I1: invariant.invariant_type inválido.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
            invariant="AACA-I1",
        )

    # Modos de falha nomeados obrigatórios.
    if (
        not isinstance(card.failure_modes, tuple)
        or not card.failure_modes
        or any(not isinstance(m, str) or not m.strip() for m in card.failure_modes)
    ):
        raise AacaContractError(
            "failure_modes deve listar ao menos um modo de falha nomeado.",
            rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        )

    # Seam S1 / AACA-I2: teste adversarial com mechanism_removed obrigatório.
    if not isinstance(card.adversarial_test, AdversarialTestSpec):
        raise AacaContractError(
            "S1/AACA-I2: adversarial_test com mechanism_removed é obrigatório.",
            rejection_code=RejectionCode.REJECTED_UNTESTED_MECHANISM,
            invariant="AACA-I2",
        )
    _require_non_empty_text(
        card.adversarial_test.name,
        "adversarial_test.name",
        rejection_code=RejectionCode.REJECTED_UNTESTED_MECHANISM,
        invariant="AACA-I2",
    )
    _require_non_empty_text(
        card.adversarial_test.mechanism_removed,
        "adversarial_test.mechanism_removed",
        rejection_code=RejectionCode.REJECTED_UNTESTED_MECHANISM,
        invariant="AACA-I2",
    )
    _require_non_empty_text(
        card.adversarial_test.expected_failure,
        "adversarial_test.expected_failure",
        rejection_code=RejectionCode.REJECTED_UNTESTED_MECHANISM,
        invariant="AACA-I2",
    )

    # AACA-I3: limite de impossibilidade declarado e comparado com n real.
    if not isinstance(card.impossibility_bound, ImpossibilityBound):
        raise AacaContractError(
            "AACA-I3: impossibility_bound é obrigatório.",
            rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
            invariant="AACA-I3",
        )
    if not isinstance(card.impossibility_bound.kind, ImpossibilityBoundKind):
        raise AacaContractError(
            "AACA-I3: impossibility_bound.kind inválido.",
            rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
            invariant="AACA-I3",
        )
    _require_non_empty_text(
        card.impossibility_bound.expression,
        "impossibility_bound.expression",
        rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
        invariant="AACA-I3",
    )
    if card.impossibility_bound.vc_dimension is not None and (
        isinstance(card.impossibility_bound.vc_dimension, bool)
        or not isinstance(card.impossibility_bound.vc_dimension, int)
        or card.impossibility_bound.vc_dimension <= 0
    ):
        raise AacaContractError(
            "AACA-I3: vc_dimension deve ser inteiro estritamente positivo.",
            rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
            invariant="AACA-I3",
        )
    if card.impossibility_bound.min_samples_required is not None and (
        isinstance(card.impossibility_bound.min_samples_required, bool)
        or not isinstance(card.impossibility_bound.min_samples_required, int)
        or card.impossibility_bound.min_samples_required <= 0
    ):
        raise AacaContractError(
            "AACA-I3: min_samples_required deve ser inteiro estritamente positivo.",
            rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
            invariant="AACA-I3",
        )
    if card.evidence is not None and card.evidence.observed_sample_size is not None:
        observed_n = card.evidence.observed_sample_size
        min_n = card.impossibility_bound.min_samples_required or (
            card.impossibility_bound.vc_dimension or 1
        )
        if observed_n < min_n:
            raise AacaContractError(
                f"AACA-I3: tamanho amostral observado ({observed_n}) abaixo do mínimo exigido "
                f"pelo limite de impossibilidade ({min_n}).",
                rejection_code=RejectionCode.REJECTED_IMPOSSIBILITY_BOUND,
                invariant="AACA-I3",
            )

    # AACA-I8: NFL explícito (`problem_class` + `inductive_bias`).
    _require_non_empty_text(
        card.problem_class,
        "problem_class",
        rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        invariant="AACA-I8",
    )
    _require_non_empty_text(
        card.inductive_bias,
        "inductive_bias",
        rejection_code=RejectionCode.REJECTED_INVALID_CARD,
        invariant="AACA-I8",
    )


def derive_epistemic_state(
    evidence: EvidenceBundle | None,
    *,
    claimed_state: EpistemicState | None = None,
) -> EpistemicState:
    """Deriva `EpistemicState` exclusivamente dos artefatos verificados (Seam S4 / AACA-I9).

    Rejeita fail-closed com `REJECTED_UNLABELED_CLAIM` qualquer declaração de
    `FORMALLY_VERIFIED` sem `formal_proof` ou estado epistêmico superior ao suportado
    pelos artefatos verificados em `evidence`.
    """
    if claimed_state is EpistemicState.FORMALLY_VERIFIED and (
        evidence is None or evidence.formal_proof is None
    ):
        raise AacaContractError(
            "S4/AACA-I9: reivindicação de FORMALLY_VERIFIED sem artefato formal_proof.",
            rejection_code=RejectionCode.REJECTED_UNLABELED_CLAIM,
            invariant="AACA-I9",
        )

    if evidence is None:
        derived = EpistemicState.UNVERIFIED
    elif evidence.formal_proof is not None:
        validate_formal_proof_artifact(evidence.formal_proof)
        derived = EpistemicState.FORMALLY_VERIFIED
    elif (
        evidence.ece_report is not None
        and evidence.ece_report.passed
        and evidence.conformal_report is not None
        and evidence.conformal_report.passed
    ):
        derived = EpistemicState.EMPIRICALLY_CALIBRATED
    elif evidence.adversarial_test_passed:
        derived = EpistemicState.EMPIRICALLY_VALIDATED
    else:
        derived = EpistemicState.UNVERIFIED

    if claimed_state is not None and _EPISTEMIC_RANK[claimed_state] > _EPISTEMIC_RANK[derived]:
        raise AacaContractError(
            f"S4/AACA-I9: estado epistêmico reivindicado '{claimed_state.value}' excede "
            f"o estado derivado de artefato '{derived.value}'.",
            rejection_code=RejectionCode.REJECTED_UNLABELED_CLAIM,
            invariant="AACA-I9",
        )
    return derived


class AacaGateEvaluator:
    """Avaliador canônico fail-closed dos gates AACA (`A-G0..A-G8`, Plano D)."""

    def evaluate_gate(
        self,
        card: AlgorithmCardV1,
        *,
        target_gate: GateId,
        claimed_epistemic_state: EpistemicState | None = None,
        inferred_from_gate: GateId | None = None,
        now: int | None = None,
    ) -> GateDecision:
        decided_at = int(time.time()) if now is None else int(now)
        card_digest = card.card_digest_sha256()

        # AACA-I12: proibição absoluta de aprovação por inferência entre gates.
        if inferred_from_gate is not None or card.gate != target_gate:
            source_gate = inferred_from_gate if inferred_from_gate is not None else card.gate
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=EpistemicState.UNVERIFIED,
                card_digest=card_digest,
                reason=(
                    f"AACA-I12: aprovação de {target_gate.value} por inferência a partir de "
                    f"{source_gate.value} é estritamente proibida."
                ),
                rejection_code=RejectionCode.REJECTED_GATE_INFERENCE,
                decided_at=decided_at,
                inferred_from_gate=source_gate,
                violated_invariants=("AACA-I12",),
            )

        try:
            validate_algorithm_card(card)
        except AacaContractError as exc:
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=EpistemicState.UNVERIFIED,
                card_digest=card_digest,
                reason=str(exc),
                rejection_code=exc.rejection_code,
                decided_at=decided_at,
                violated_invariants=(exc.invariant,) if exc.invariant else (),
            )

        effective_claim = (
            claimed_epistemic_state
            if claimed_epistemic_state is not None
            else (
                card.epistemic_state if card.epistemic_state != EpistemicState.UNVERIFIED else None
            )
        )
        try:
            derived_state = derive_epistemic_state(card.evidence, claimed_state=effective_claim)
        except AacaContractError as exc:
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=EpistemicState.UNVERIFIED,
                card_digest=card_digest,
                reason=str(exc),
                rejection_code=exc.rejection_code,
                decided_at=decided_at,
                violated_invariants=(exc.invariant,) if exc.invariant else ("AACA-I9",),
            )

        evidence = card.evidence
        if evidence is None or not evidence.adversarial_test_passed:
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=derived_state,
                card_digest=card_digest,
                reason="S1/AACA-I2: teste adversarial com mechanism_removed não aprovado.",
                rejection_code=RejectionCode.REJECTED_UNTESTED_MECHANISM,
                decided_at=decided_at,
                violated_invariants=("AACA-I2",),
            )

        # Seam S3 / AACA-I4 / AACA-I11: ECE + conformal sob shift obrigatórios.
        if evidence.ece_report is None or not evidence.ece_report.passed:
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=derived_state,
                card_digest=card_digest,
                reason="S3/AACA-I4: ece_report ausente ou acima do teto de calibração.",
                rejection_code=RejectionCode.REJECTED_COVERAGE_EROSION,
                decided_at=decided_at,
                violated_invariants=("AACA-I4",),
            )
        if evidence.conformal_report is None or not evidence.conformal_report.passed:
            return GateDecision(
                approved=False,
                gate=target_gate,
                algorithm_id=card.algorithm_id,
                epistemic_state=derived_state,
                card_digest=card_digest,
                reason="S3/AACA-I11: erosão de cobertura conformal sob shift acima do permitido.",
                rejection_code=RejectionCode.REJECTED_COVERAGE_EROSION,
                decided_at=decided_at,
                violated_invariants=("AACA-I11",),
            )

        # Gate específico A-G2 (`A3` Logistic Regression — Walking Skeleton).
        if target_gate is GateId.A_G2:
            diag = evidence.separation_diagnostic
            if diag is None or not diag.converged:
                return GateDecision(
                    approved=False,
                    gate=target_gate,
                    algorithm_id=card.algorithm_id,
                    epistemic_state=derived_state,
                    card_digest=card_digest,
                    reason=(
                        "A-G2: diagnóstico de separação perfeita ausente ou ajuste não convergiu."
                    ),
                    rejection_code=RejectionCode.REJECTED_SEPARATION_UNHANDLED,
                    decided_at=decided_at,
                    violated_invariants=("A-G2",),
                )
            if diag.separable_detected and (
                not diag.l2_regularization_applied or diag.l2_lambda <= 0.0
            ):
                return GateDecision(
                    approved=False,
                    gate=target_gate,
                    algorithm_id=card.algorithm_id,
                    epistemic_state=derived_state,
                    card_digest=card_digest,
                    reason="A-G2: separação perfeita detectada sem regularização L2 ativa.",
                    rejection_code=RejectionCode.REJECTED_SEPARATION_UNHANDLED,
                    decided_at=decided_at,
                    violated_invariants=("A-G2",),
                )
            if (
                evidence.score_equation_residual is None
                or not math.isfinite(evidence.score_equation_residual)
                or evidence.score_equation_residual > 1e-4
            ):
                return GateDecision(
                    approved=False,
                    gate=target_gate,
                    algorithm_id=card.algorithm_id,
                    epistemic_state=derived_state,
                    card_digest=card_digest,
                    reason="A-G2: equações de escore Xᵀ(y - p) - λw = 0 fora da tolerância.",
                    rejection_code=RejectionCode.REJECTED_SEPARATION_UNHANDLED,
                    decided_at=decided_at,
                    violated_invariants=("A-G2",),
                )
            if derived_state is not EpistemicState.FORMALLY_VERIFIED:
                return GateDecision(
                    approved=False,
                    gate=target_gate,
                    algorithm_id=card.algorithm_id,
                    epistemic_state=derived_state,
                    card_digest=card_digest,
                    reason="A-G2: prova formal de convexidade em Lean 4 obrigatória para A3.",
                    rejection_code=RejectionCode.REJECTED_UNSCOPED_PROOF,
                    decided_at=decided_at,
                    violated_invariants=("S2",),
                )

        return GateDecision(
            approved=True,
            gate=target_gate,
            algorithm_id=card.algorithm_id,
            epistemic_state=derived_state,
            card_digest=card_digest,
            reason="gate_approved",
            rejection_code=None,
            decided_at=decided_at,
        )


def _sigmoid_array(logits: Any) -> Any:
    import numpy as np

    clipped = np.clip(logits, -500.0, 500.0)
    return 1.0 / (1.0 + np.exp(-clipped))


class A3LogisticRegression:
    """Walking Skeleton `A3`: Regressão Logística determinística com detecção de separação perfeita."""

    def __init__(
        self,
        *,
        auto_l2_lambda: float = 1.0,
        max_iter: int = 60,
        tol: float = 1e-8,
        max_unregularized_weight_norm: float = 20.0,
    ) -> None:
        self._auto_l2_lambda = float(auto_l2_lambda)
        self._max_iter = int(max_iter)
        self._tol = float(tol)
        self._max_unregularized_weight_norm = float(max_unregularized_weight_norm)

    def _run_irls(
        self,
        x_mat: Any,
        y_vec: Any,
        *,
        l2_lambda: float,
    ) -> tuple[Any, float, float, int, bool, Any, float]:
        import numpy as np

        n_samples, n_features = x_mat.shape
        x_aug = np.hstack([x_mat, np.ones((n_samples, 1), dtype=np.float64)])
        theta = np.zeros(n_features + 1, dtype=np.float64)
        reg_diag = np.zeros(n_features + 1, dtype=np.float64)
        reg_diag[:n_features] = float(l2_lambda)

        converged = False
        iterations = 0
        for it in range(1, self._max_iter + 1):
            iterations = it
            logits = x_aug @ theta
            probs = _sigmoid_array(logits)
            # Gradiente da NLL + 0.5 * lambda * ||w||^2: Xᵀ(p - y) + lambda * w
            grad = x_aug.T @ (probs - y_vec) + reg_diag * theta
            weights_diag = probs * (1.0 - probs)
            # Se l2_lambda == 0 e todas as probabilidades saturam, a Hessiana colapsa.
            if l2_lambda <= 0.0 and float(np.max(weights_diag)) < 1e-12:
                break
            hess = (x_aug.T * weights_diag) @ x_aug + np.diag(reg_diag)
            if l2_lambda <= 0.0:
                hess = hess + np.eye(n_features + 1, dtype=np.float64) * 1e-12
            try:
                step = np.linalg.solve(hess, grad)
            except np.linalg.LinAlgError:
                break
            theta = theta - step
            w_norm = float(np.linalg.norm(theta[:n_features]))
            if not math.isfinite(w_norm) or (
                l2_lambda <= 0.0 and w_norm > self._max_unregularized_weight_norm
            ):
                converged = False
                break
            if float(np.max(np.abs(step))) < self._tol:
                converged = True
                break

        logits = x_aug @ theta
        probs = _sigmoid_array(logits)
        score_vec = x_aug.T @ (y_vec - probs) - reg_diag * theta
        score_residual = float(np.max(np.abs(score_vec)))
        signed_margins = (2.0 * y_vec - 1.0) * logits
        min_margin = float(np.min(signed_margins))
        return (
            theta[:n_features],
            float(theta[n_features]),
            score_residual,
            iterations,
            converged,
            probs,
            min_margin,
        )

    def fit(
        self,
        features: Sequence[Sequence[float]],
        labels: Sequence[int],
        *,
        detect_separation: bool = True,
        l2_lambda: float = 0.0,
    ) -> A3LogisticRegressionResult:
        import numpy as np

        x_mat = np.asarray(features, dtype=np.float64)
        y_vec = np.asarray(labels, dtype=np.float64)
        if x_mat.ndim != 2 or x_mat.shape[0] == 0 or x_mat.shape[1] == 0:
            raise AacaContractError(
                "A3 exige matriz de atributos 2D não vazia.",
                rejection_code=RejectionCode.REJECTED_INVALID_CARD,
            )
        if y_vec.ndim != 1 or y_vec.shape[0] != x_mat.shape[0]:
            raise AacaContractError(
                "A3 exige vetor de rótulos compatível com o número de amostras.",
                rejection_code=RejectionCode.REJECTED_INVALID_CARD,
            )

        # Sonda inicial sem regularização (ou com l2_lambda solicitado) para detectar separação.
        weights, intercept, score_res, iters, conv, probs, min_margin = self._run_irls(
            x_mat,
            y_vec,
            l2_lambda=l2_lambda,
        )
        weight_norm = float(np.linalg.norm(weights))
        max_prob = float(np.max(probs))
        min_prob = float(np.min(probs))

        separable_condition = bool(
            min_margin > 0.0
            and (
                not conv
                or weight_norm > self._max_unregularized_weight_norm
                or max_prob > 1.0 - 1e-4
                or min_prob < 1e-4
            )
        )

        if detect_separation and separable_condition:
            effective_lambda = l2_lambda if l2_lambda > 0.0 else self._auto_l2_lambda
            weights, intercept, score_res, iters, conv, probs, min_margin = self._run_irls(
                x_mat,
                y_vec,
                l2_lambda=effective_lambda,
            )
            weight_norm = float(np.linalg.norm(weights))
            max_prob = float(np.max(probs))
            min_prob = float(np.min(probs))
            diag = A3SeparationDiagnostic(
                separable_detected=True,
                l2_regularization_applied=True,
                l2_lambda=effective_lambda,
                weight_norm_l2=weight_norm,
                min_signed_margin=min_margin,
                converged=conv,
                max_predicted_prob=max_prob,
                min_predicted_prob=min_prob,
            )
            return A3LogisticRegressionResult(
                weights=tuple(float(v) for v in weights.tolist()),
                intercept=intercept,
                score_residual_inf=score_res,
                separation_diagnostic=diag,
                iterations=iters,
                converged=conv,
            )

        # Sem mecanismo de detecção ativo: em conjunto separável, falha explicitamente.
        effective_converged = conv and not (
            (not detect_separation) and l2_lambda <= 0.0 and separable_condition
        )
        diag = A3SeparationDiagnostic(
            separable_detected=separable_condition if detect_separation else False,
            l2_regularization_applied=l2_lambda > 0.0,
            l2_lambda=float(l2_lambda),
            weight_norm_l2=weight_norm,
            min_signed_margin=min_margin,
            converged=effective_converged,
            max_predicted_prob=max_prob,
            min_predicted_prob=min_prob,
        )
        return A3LogisticRegressionResult(
            weights=tuple(float(v) for v in weights.tolist()),
            intercept=intercept,
            score_residual_inf=score_res,
            separation_diagnostic=diag,
            iterations=iters,
            converged=effective_converged,
        )

    @staticmethod
    def predict_proba(
        features: Sequence[Sequence[float]],
        result: A3LogisticRegressionResult,
    ) -> tuple[float, ...]:
        import numpy as np

        x_mat = np.asarray(features, dtype=np.float64)
        w_vec = np.asarray(result.weights, dtype=np.float64)
        probs = _sigmoid_array(x_mat @ w_vec + result.intercept)
        return tuple(float(p) for p in probs.tolist())


def _compute_ece_scalar(
    probabilities: Sequence[float],
    labels: Sequence[int],
    *,
    num_bins: int,
) -> float:
    import numpy as np

    probs = np.asarray(probabilities, dtype=np.float64)
    ys = np.asarray(labels, dtype=np.float64)
    if probs.size == 0 or probs.size != ys.size:
        raise AacaContractError(
            "Probabilidades e rótulos devem ser não vazios e de mesmo tamanho para ECE.",
            rejection_code=RejectionCode.REJECTED_COVERAGE_EROSION,
            invariant="AACA-I4",
        )
    edges = np.linspace(0.0, 1.0, num_bins + 1)
    ece = 0.0
    n = float(probs.size)
    for b in range(num_bins):
        lo, hi = edges[b], edges[b + 1]
        if b == num_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        count = int(np.sum(mask))
        if count == 0:
            continue
        bin_acc = float(np.mean(ys[mask]))
        bin_conf = float(np.mean(probs[mask]))
        ece += (count / n) * abs(bin_acc - bin_conf)
    return float(ece)


def compute_ece_report(
    probabilities: Sequence[float],
    labels: Sequence[int],
    *,
    max_ece_threshold: float = 0.15,
    num_bins: int = 10,
    shifted_probabilities: Sequence[float] | None = None,
    shifted_labels: Sequence[int] | None = None,
) -> EceReport:
    """Calcula `EceReport` em holdout e opcionalmente sob shift (Plano B / AACA-I4)."""
    ece_id = _compute_ece_scalar(probabilities, labels, num_bins=num_bins)
    shifted_ece: float | None = None
    if shifted_probabilities is not None and shifted_labels is not None:
        shifted_ece = _compute_ece_scalar(
            shifted_probabilities,
            shifted_labels,
            num_bins=num_bins,
        )
    passed = ece_id <= max_ece_threshold and (
        shifted_ece is None or shifted_ece <= max_ece_threshold * 1.5
    )
    return EceReport(
        ece=ece_id,
        max_ece_threshold=float(max_ece_threshold),
        num_bins=int(num_bins),
        sample_size=len(probabilities),
        passed=passed,
        shifted_ece=shifted_ece,
    )


def compute_conformal_coverage_report(
    cal_probs: Sequence[float],
    cal_labels: Sequence[int],
    test_id_probs: Sequence[float],
    test_id_labels: Sequence[int],
    test_shift_probs: Sequence[float],
    test_shift_labels: Sequence[int],
    *,
    alpha: float = 0.10,
    max_coverage_erosion: float = 0.10,
) -> ConformalCoverageReport:
    """Avalia cobertura split-conformal `1 - alpha` em ID e sob shift (Seam S3 / AACA-I11)."""
    import numpy as np

    if not (0.0 < alpha < 1.0):
        raise AacaContractError(
            f"alpha conformal deve estar em (0, 1); recebido {alpha}.",
            rejection_code=RejectionCode.REJECTED_COVERAGE_EROSION,
            invariant="AACA-I11",
        )
    p_cal = np.asarray(cal_probs, dtype=np.float64)
    y_cal = np.asarray(cal_labels, dtype=np.int64)
    if p_cal.size == 0 or p_cal.size != y_cal.size:
        raise AacaContractError(
            "Conjunto de calibração conformal vazio ou desalinhado.",
            rejection_code=RejectionCode.REJECTED_COVERAGE_EROSION,
            invariant="AACA-I11",
        )

    # Escore de não conformidade s(x, y) = 1 - p_y(x).
    cal_true_prob = np.where(y_cal == 1, p_cal, 1.0 - p_cal)
    cal_scores = 1.0 - cal_true_prob
    n_cal = cal_scores.size
    q_level = min(1.0, math.ceil((n_cal + 1) * (1.0 - alpha)) / n_cal)
    q_hat = float(np.quantile(cal_scores, q_level, method="higher"))

    def _empirical_coverage(probs_seq: Sequence[float], labels_seq: Sequence[int]) -> float:
        ps = np.asarray(probs_seq, dtype=np.float64)
        ys = np.asarray(labels_seq, dtype=np.int64)
        true_p = np.where(ys == 1, ps, 1.0 - ps)
        scores = 1.0 - true_p
        return float(np.mean(scores <= q_hat + 1e-12))

    cov_id = _empirical_coverage(test_id_probs, test_id_labels)
    cov_shift = _empirical_coverage(test_shift_probs, test_shift_labels)
    target = 1.0 - alpha
    erosion = max(0.0, target - cov_shift)
    passed = cov_id >= (target - 0.05) and erosion <= max_coverage_erosion
    return ConformalCoverageReport(
        alpha=float(alpha),
        target_coverage=float(target),
        empirical_coverage_id=cov_id,
        empirical_coverage_shift=cov_shift,
        max_coverage_erosion=float(max_coverage_erosion),
        quantile_threshold=q_hat,
        passed=passed,
    )


def build_a3_algorithm_card(
    evidence: EvidenceBundle,
    *,
    feature_dim: int,
    claimed_state: EpistemicState | None = None,
) -> AlgorithmCardV1:
    """Constrói o `AlgorithmCardV1` canônico do Walking Skeleton `A3` (Gate `A-G2`)."""
    derived_state = derive_epistemic_state(evidence, claimed_state=claimed_state)
    vc_dim = int(feature_dim) + 1
    return AlgorithmCardV1(
        algorithm_id=AlgorithmId.A3,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G2,
        invariant=InvariantSpec(
            statement="Equações de escore Xᵀ(y - p) - λw = 0 e convexidade estrita da NLL regularizada L2.",
            derivation=(
                "Derivando ℓ(z, y) = log(1 + exp(z)) - y z obtém-se ℓ'(z, y) = σ(z) - y e "
                "ℓ''(z, y) = σ(z)(1 - σ(z)) > 0; a Hessiana empírica H = Xᵀ W X + λI satisfaz "
                "vᵀHv ≥ 0 (e > 0 para λ > 0, v ≠ 0), formalizada em AacaA3LogisticConvexity.lean."
            ),
            invariant_type=InvariantType.OPTIMIZATION,
        ),
        failure_modes=(
            "perfect_linear_separation_mle_divergence",
            "covariate_shift_calibration_erosion",
            "collinearity_ill_conditioned_fisher_information",
        ),
        adversarial_test=AdversarialTestSpec(
            name="test_a3_separable_dataset_fails_without_detection",
            mechanism_removed="perfect_separation_detection_and_l2_regularization",
            expected_failure=(
                "Sem detecção de separação perfeita e regularização L2, a MLE diverge em "
                "dados linearmente separáveis e o gate A-G2 rejeita com REJECTED_SEPARATION_UNHANDLED."
            ),
        ),
        impossibility_bound=ImpossibilityBound(
            kind=ImpossibilityBoundKind.VC,
            expression=f"d_VC = d + 1 = {vc_dim}; n >= 5 * d_VC para generalização estável",
            vc_dimension=vc_dim,
            min_samples_required=vc_dim * 5,
        ),
        problem_class="classificacao_binaria_linearmente_separavel_ou_sobreposta_em_R_d",
        inductive_bias=(
            "log_odds_linear_em_x_com_penalidade_l2_isotropica_para_identificabilidade_sob_separacao"
        ),
        evidence=evidence,
        epistemic_state=derived_state,
    )


def verify_signed_finality_receipt(
    receipt: SignedFinalityReceipt,
    *,
    key_registry: EvaluatorKeyRegistry,
) -> str:
    """Verifica a assinatura Ed25519 de um `SignedFinalityReceipt` de forma fail-closed."""
    from arkhe_runtime.operational_governance import (
        UnverifiedEffectConfirmationError,
        _verify_payload_ed25519,
    )

    if not isinstance(receipt, SignedFinalityReceipt):
        raise AacaContractError(
            "SignedFinalityReceipt inválido.",
            rejection_code=RejectionCode.REJECTED_NO_ADMISSION,
            invariant="S5",
        )
    try:
        _verify_payload_ed25519(
            key_registry,
            AACA_FINALITY_RECEIPT_DOMAIN,
            receipt.canonical_signing_payload(),
            receipt.signature_hex,
            error_cls=UnverifiedEffectConfirmationError,
            reason="invalid_aaca_finality_receipt_signature",
            invariant="S5",
        )
    except Exception as exc:
        raise AacaContractError(
            f"S5: assinatura do SignedFinalityReceipt inválida: {exc}",
            rejection_code=RejectionCode.REJECTED_NO_ADMISSION,
            invariant="S5",
        ) from exc
    return receipt.receipt_digest_sha256()


def admit_algorithm_to_runtime(
    *,
    card: AlgorithmCardV1,
    gate_decision: GateDecision,
    controller: OperationalGovernanceController,
    action_request: OperationalActionRequest,
    verifier_id: str,
    verifier_private_key_hex: str,
    pending_reconciliations: Sequence[ReconciliationRecord] = (),
    now: int | None = None,
) -> tuple[ActionGateDecision, EffectLedgerTransitionRecord, SignedFinalityReceipt]:
    """Admite algoritmo aprovado ao runtime reutilizando `ActionGate` e `Effect Ledger` (Seam S5)."""
    from arkhe_runtime.operational_governance import (
        EffectLedgerState,
        ExternalReceiptOutcome,
        _sign_payload_ed25519,
        sign_external_effect_receipt,
    )

    admitted_at = int(time.time()) if now is None else int(now)

    # Seam S6: bloqueia re-admissão se houver falha em runtime não reconciliada.
    for rec in pending_reconciliations:
        if rec.algorithm_id == card.algorithm_id and (rec.reaudit_required and not rec.reconciled):
            raise AacaContractError(
                f"S6: algoritmo {card.algorithm_id.value} possui ReconciliationRecord pendente "
                f"('{rec.reconciliation_id}') exigindo re-auditoria antes de re-admissão.",
                rejection_code=RejectionCode.REJECTED_UNRECONCILED_FAILURE,
                invariant="S6",
            )

    # Seam S5: nenhum algoritmo entra em runtime sem GateDecision aprovado e vinculado ao card.
    if (
        not isinstance(gate_decision, GateDecision)
        or not gate_decision.approved
        or gate_decision.gate != card.gate
        or gate_decision.algorithm_id != card.algorithm_id
        or gate_decision.card_digest != card.card_digest_sha256()
    ):
        raise AacaContractError(
            "S5: admissão ao runtime bloqueada — GateDecision ausente, reprovado ou divergente.",
            rejection_code=RejectionCode.REJECTED_NO_ADMISSION,
            invariant="S5",
        )

    action_decision = controller.prepare_action(action_request, now=admitted_at)
    controller.begin_execute(action_decision.operation_id, now=admitted_at)

    gate_decision_digest = gate_decision.decision_digest_sha256()
    result_digest = hashlib.sha256(
        (card.card_digest_sha256() + ":" + gate_decision_digest).encode("ascii")
    ).hexdigest()

    external_receipt = sign_external_effect_receipt(
        receipt_id=f"aaca-ext-{action_decision.operation_id}",
        operation_id=action_decision.operation_id,
        prepare_id=action_decision.prepare_id,
        idempotency_key=action_decision.idempotency_key,
        envelope_digest=action_decision.envelope_digest,
        result_digest=result_digest,
        verifier_id=verifier_id,
        verified_at=admitted_at,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_private_key_hex,
    )
    commit_transition = controller.confirm_external_effect(
        action_decision.operation_id,
        external_receipt,
        expected_result_digest=result_digest,
        now=admitted_at,
    )
    if (
        commit_transition.to_state is not EffectLedgerState.COMMIT
        or not commit_transition.receipt_digest
    ):
        raise AacaContractError(
            "S5: Effect Ledger não atingiu COMMIT com recibo verificado.",
            rejection_code=RejectionCode.REJECTED_NO_ADMISSION,
            invariant="S5",
        )

    unsigned_receipt = SignedFinalityReceipt(
        receipt_id=f"aaca-finality-{action_decision.operation_id}",
        algorithm_id=card.algorithm_id,
        gate=card.gate,
        card_digest=card.card_digest_sha256(),
        gate_decision_digest=gate_decision_digest,
        epistemic_state=gate_decision.epistemic_state,
        operation_id=action_decision.operation_id,
        prepare_id=action_decision.prepare_id,
        idempotency_key=action_decision.idempotency_key,
        envelope_digest=action_decision.envelope_digest,
        effect_ledger_state=commit_transition.to_state.value,
        effect_ledger_receipt_digest=commit_transition.receipt_digest,
        verifier_id=verifier_id,
        signed_at=admitted_at,
        signature_hex="",
    )
    signature_hex = _sign_payload_ed25519(
        verifier_private_key_hex,
        AACA_FINALITY_RECEIPT_DOMAIN,
        unsigned_receipt.canonical_signing_payload(),
    )
    signed_receipt = replace(unsigned_receipt, signature_hex=signature_hex)
    return action_decision, commit_transition, signed_receipt


def reconcile_runtime_failure(
    *,
    finality_receipt: SignedFinalityReceipt,
    controller: OperationalGovernanceController,
    failure_reason: str,
    now: int | None = None,
) -> ReconciliationRecord:
    """Registra falha em runtime gerando `ReconciliationRecord` e exigindo re-auditoria (Seam S6)."""
    from arkhe_runtime.operational_governance import (
        EffectLedgerState,
        UnverifiedEffectConfirmationError,
    )

    recorded_at = int(time.time()) if now is None else int(now)
    reason_clean = _require_non_empty_text(
        failure_reason,
        "failure_reason",
        rejection_code=RejectionCode.REJECTED_UNRECONCILED_FAILURE,
        invariant="S6",
    )
    current_state = controller.operation_state(finality_receipt.operation_id)
    if current_state is EffectLedgerState.EXECUTE:
        try:
            controller.confirm_external_effect(
                finality_receipt.operation_id,
                None,
                compensate_on_failure=False,
                now=recorded_at,
            )
        except UnverifiedEffectConfirmationError:
            pass
        current_state = controller.operation_state(finality_receipt.operation_id)

    return ReconciliationRecord(
        reconciliation_id=f"aaca-recon-{finality_receipt.operation_id}-{recorded_at}",
        algorithm_id=finality_receipt.algorithm_id,
        gate=finality_receipt.gate,
        operation_id=finality_receipt.operation_id,
        effect_ledger_state=current_state.value,
        finality_receipt_digest=finality_receipt.receipt_digest_sha256(),
        failure_reason=reason_clean,
        recorded_at=recorded_at,
        reaudit_required=True,
        reconciled=False,
        rejection_code=RejectionCode.REJECTED_UNRECONCILED_FAILURE,
    )


__all__ = [
    "A3LogisticRegression",
    "A3LogisticRegressionProtocol",
    "A3LogisticRegressionResult",
    "A3SeparationDiagnostic",
    "AACA_CARD_DIGEST_DOMAIN",
    "AACA_FINALITY_RECEIPT_DOMAIN",
    "AACA_GATE_DECISION_DOMAIN",
    "AACA_RECONCILIATION_DOMAIN",
    "AACA_SCHEMA_VERSION",
    "AacaContractError",
    "AacaGateEvaluator",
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
    "admit_algorithm_to_runtime",
    "build_a3_algorithm_card",
    "compute_conformal_coverage_report",
    "compute_ece_report",
    "derive_epistemic_state",
    "load_a3_lean_convexity_proof",
    "reconcile_runtime_failure",
    "validate_algorithm_card",
    "validate_formal_proof_artifact",
    "verify_signed_finality_receipt",
]
