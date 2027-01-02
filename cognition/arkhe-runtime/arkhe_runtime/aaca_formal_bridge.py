"""Contrato de interface pura e fail-closed da ponte formal AACA (`VanillaGapReport` + Lean 4).

Define os tipos imutáveis, códigos de veredito determinísticos sincronizados com
`rafael-arkhe/arkhe/lean-llm-agi/AacaFormalVerification.lean` e o protocolo de
admissão para modelos robustos no plano C/D da Arquitetura de Competência
Algorítmica (AACA — invariantes AACA-I5, AACA-I6, AACA-I7, AACA-I9 e Seams S2/S4).

Regras fail-closed inegociáveis:
- Todo modelo robusto deve reportar `VanillaGapReport(clean_metric, robust_metric,
  vanilla_gap, verified_formal_cert_digest)` com consistência aritmética estrita
  (`vanilla_gap == robust_metric - clean_metric`).
- Nenhuma promoção de modelo robusto é aprovada se `vanilla_gap` for omitido ou se o
  certificado formal Lean 4 (`VjpPreservationSpec`, `AttentionAbstractEnvelope`,
  `RlPolicySafetyBound`) falhar na validação ou apresentar digest divergente.
- Contratos anti-vacuidade (Seam S2 + paridade Lean): `value_max_abs >= max(|value_lower|,
  |value_upper|)`, `horizon_steps >= 1`, `discounted_safety_bound >= 0.0`,
  `len(assumptions) > 0` (entradas não vazias) e `artifact_hash != "0" * 64`.
- `epistemic_state` é derivado exclusivamente do artefato validado (Seam S4 / AACA-I9).
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import (
    AlgorithmCardV1,
    EpistemicState,
    VanillaGapReport,
)
from arkhe_runtime.experiment_contract import jcs_canonical_bytes

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

AACA_FORMAL_BRIDGE_SCHEMA_VERSION: str = "arkhe.aaca-formal-bridge.v1"
AACA_FORMAL_CERT_DOMAIN: bytes = b"ARKHE:AACA:FORMAL-CERT:v1\x00"
AACA_LEAN_MODULE_CANONICAL: str = "AacaFormalVerification"
INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL: str = "InternalAttentionInvariants"
INTERNAL_ATTENTION_INVARIANT_ID: str = "INV-ARKHE-02"
INTERNAL_ATTENTION_REQUIRED_THEOREMS: tuple[str, ...] = (
    "softmax_weights_simplex",
    "softmax_shift_invariant",
    "causal_mask_zero_future",
    "causal_attention_in_convex_envelope",
    "rmsnorm_scale_invariance",
)

AACA_FIXED_POINT_SCALE: int = 1_000_000
AACA_MAX_SAFE_FIXED_U64: int = 1_000_000_000_000
AACA_VANILLA_GAP_TOLERANCE: float = 1e-6
AACA_ZERO_ARTIFACT_HASH: str = "0" * 64
AACA_MIN_RL_HORIZON_STEPS: int = 1
AACA_MIN_RL_DISCOUNTED_SAFETY_BOUND: float = 0.0
AACA_MIN_FORMAL_ASSUMPTIONS: int = 1

CAUSAL_ATTENTION_BPS_SCALE: int = 10_000
CAUSAL_ATTENTION_DEFAULT_SIMPLEX_TOL_BPS: int = 1
CAUSAL_ATTENTION_DEFAULT_SHIFT_TOL_BPS: int = 1
CAUSAL_ATTENTION_INVARIANT_ID: str = "INV-ARKHE-02"
CAUSAL_ATTENTION_PRIMARY_THEOREM_ID: str = "LLM.causal_attention_in_convex_envelope"
CAUSAL_ATTENTION_LEAN_THEOREM_IDS: tuple[str, ...] = (
    "LLM.softmax_weights_simplex",
    "LLM.softmax_shift_invariant",
    "LLM.causal_mask_zero_future",
    "LLM.causal_attention_in_convex_envelope",
)

# Tabela canônica sincronizada com `rafael-arkhe/arkhe/lean-llm-agi/AacaFormalVerification.lean`.
AACA_LEAN_VERDICT_CODES: dict[int, str] = {
    0: "OK",
    32: "ERR_AACA_OVERFLOW",
    33: "ERR_AACA_VJP_LIP",
    34: "ERR_AACA_ATTN_SIMPLEX",
    35: "ERR_AACA_ATTN_ENVELOPE",
    36: "ERR_AACA_RL_KERNEL",
    37: "ERR_AACA_RL_SAFETY_FLOOR",
    38: "ERR_AACA_VANILLA_GAP_MISSING",
    39: "ERR_AACA_UNSCOPED_PROOF",
}


class AacaLeanVerdictCode(IntEnum):
    """Códigos determinísticos espelhados de `AacaFormalVerification.lean` (`uint8_t`)."""

    OK = 0
    ERR_AACA_OVERFLOW = 32
    ERR_AACA_VJP_LIP = 33
    ERR_AACA_ATTN_SIMPLEX = 34
    ERR_AACA_ATTN_ENVELOPE = 35
    ERR_AACA_RL_KERNEL = 36
    ERR_AACA_RL_SAFETY_FLOOR = 37
    ERR_AACA_VANILLA_GAP_MISSING = 38
    ERR_AACA_UNSCOPED_PROOF = 39


AacaEpistemicState = EpistemicState


class AacaFormalBridgeRejectionStatus(str, Enum):
    """Códigos de rejeição da ponte formal AACA (separados do enum `EpistemicState`)."""

    NONE = "NONE"
    REJECTED_MISSING_VANILLA_GAP = "REJECTED_MISSING_VANILLA_GAP"
    REJECTED_INVALID_FORMAL_CERT = "REJECTED_INVALID_FORMAL_CERT"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"


class AacaPromotionStatus(str, Enum):
    """Decisão discreta fail-closed de admissão/promoção de modelo robusto."""

    APPROVED = "APPROVED"
    REJECTED_MISSING_VANILLA_GAP = "REJECTED_MISSING_VANILLA_GAP"
    REJECTED_INVALID_VANILLA_GAP = "REJECTED_INVALID_VANILLA_GAP"
    REJECTED_INVALID_FORMAL_CERT = "REJECTED_INVALID_FORMAL_CERT"
    REJECTED_CERT_DIGEST_MISMATCH = "REJECTED_CERT_DIGEST_MISMATCH"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
    REJECTED_UNSCOPED_PROOF = "REJECTED_UNSCOPED_PROOF"


class AacaFormalBridgeError(ValueError):
    """Exceção fail-closed disparada em violações do contrato formal AACA / `vanilla_gap`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "aaca_formal_bridge_violation",
        verdict_code: AacaLeanVerdictCode = AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.verdict_code = verdict_code


@dataclass(frozen=True)
class VjpCertSpec:
    """Certificado quantizado/contínuo correspondente a `VjpPreservationSpec` em Lean 4."""

    cotangent_norm: float
    affine_spectral_norm: float
    activation_lipschitz: float
    vjp_norm_bound: float


@dataclass(frozen=True)
class AttentionEnvelopeCertSpec:
    """Certificado correspondente a `AttentionAbstractEnvelope` em Lean 4.

    Contrato anti-vacuidade: `value_max_abs >= max(abs(value_lower), abs(value_upper))`.
    """

    value_lower: float
    value_upper: float
    value_max_abs: float
    simplex_sum: float
    simplex_l1_perturbation: float
    output_lower: float
    output_upper: float
    output_lipschitz_radius: float


@dataclass(frozen=True)
class RlPolicySafetyCertSpec:
    """Certificado correspondente a `RlPolicySafetyBound` em Lean 4.

    Contrato anti-vacuidade: `horizon_steps >= 1` e `discounted_safety_bound >= 0.0`.
    """

    kernel_sum: float
    safety_floor: float
    discount_factor: float
    expected_step_safety: float
    horizon_steps: int
    discounted_safety_bound: float


@dataclass(frozen=True)
class AacaFormalCertificate:
    """Artefato formal completo do Plano C (Seam S2: `property_id`, `assumptions`, `artifact_hash`).

    Contrato fail-closed (Seam S2): `len(assumptions) >= 1` (todas não vazias) e
    `artifact_hash` hexadecimal de 64 caracteres diferente de `AACA_ZERO_ARTIFACT_HASH`.
    """

    property_id: str
    artifact_hash: str
    lean_module: str
    vjp_spec: VjpCertSpec
    attention_envelope: AttentionEnvelopeCertSpec
    rl_policy_bound: RlPolicySafetyCertSpec
    assumptions: tuple[str, ...] = ()


@dataclass(frozen=True)
class CausalAttentionInvariantCheck:
    """Entrada determinística em pontos-base (`bps`) para verificar `INV-ARKHE-02`.

    Espelha os teoremas internos de `LLM.lean` (`softmax_weights_simplex`,
    `softmax_shift_invariant`, `causal_mask_zero_future` e
    `causal_attention_in_convex_envelope`) em aritmética inteira/ponto-fixo.
    """

    query_index: int
    weights_bps: tuple[int, ...]
    shifted_weights_bps: tuple[int, ...] | None = None
    simplex_tol_bps: int = CAUSAL_ATTENTION_DEFAULT_SIMPLEX_TOL_BPS
    shift_tol_bps: int = CAUSAL_ATTENTION_DEFAULT_SHIFT_TOL_BPS
    theorem_id: str = CAUSAL_ATTENTION_PRIMARY_THEOREM_ID
    invariant_id: str = CAUSAL_ATTENTION_INVARIANT_ID


@dataclass(frozen=True)
class CausalAttentionInvariantReceipt:
    """Recibo determinístico da ponte formal vinculando `INV-ARKHE-02` ao `theorem_id` Lean."""

    passed: bool
    verdict_code: AacaLeanVerdictCode
    invariant_id: str
    theorem_id: str
    linked_theorems: tuple[str, ...]
    simplex_sum_bps: int
    future_leak_indices: tuple[int, ...]
    max_shift_drift_bps: int
    failure_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class RobustModelPromotionRequest:
    """Solicitação de promoção de modelo no gate formal AACA."""

    model_id: str
    is_robust_model: bool
    vanilla_gap_report: VanillaGapReport | None
    formal_certificate: AacaFormalCertificate | None
    claimed_epistemic_state: EpistemicState | None = None
    algorithm_card: AlgorithmCardV1 | None = None
    causal_attention_check: CausalAttentionInvariantCheck | None = None


@dataclass(frozen=True)
class RobustModelPromotionVerdict:
    """Veredito imutável e fail-closed de admissão/promoção de modelo robusto."""

    model_id: str
    approved: bool
    status: AacaPromotionStatus
    lean_verdict_code: AacaLeanVerdictCode
    epistemic_state: EpistemicState
    verified_formal_cert_digest: str | None
    vanilla_gap: float | None
    failure_reasons: tuple[str, ...] = ()
    rejection_status: AacaFormalBridgeRejectionStatus = AacaFormalBridgeRejectionStatus.NONE
    causal_attention_receipt: CausalAttentionInvariantReceipt | None = None


@dataclass(frozen=True)
class InternalAttentionFixedVector:
    """Vetor golden determinístico em ponto fixo (`1_000_000`) para `INV-ARKHE-02`."""

    name: str
    weights_sum_e6: int
    future_mass_e6: int
    val_lo_e6: int
    val_hi_e6: int
    out_e6: int
    expected_code: AacaLeanVerdictCode


@dataclass(frozen=True)
class InternalAttentionTheoremManifest:
    """Manifesto canônico dos teoremas internos de atenção e vetores determinísticos."""

    invariant_id: str
    lean_module: str
    theorems: tuple[str, ...]
    golden_vectors: tuple[InternalAttentionFixedVector, ...]


@dataclass(frozen=True)
class InternalAttentionManifestVerdict:
    """Resultado determinístico fail-closed da validação do manifesto de atenção interna."""

    valid: bool
    invariant_id: str
    lean_module: str
    verdict_code: AacaLeanVerdictCode
    checked_theorems: int
    checked_vectors: int
    failure_reasons: tuple[str, ...] = ()


@runtime_checkable
class AacaFormalBridgeProtocol(Protocol):
    """Protocolo de validação formal AACA e enforçamento fail-closed de `vanilla_gap`."""

    def compute_formal_cert_digest(self, cert: AacaFormalCertificate) -> str:
        """Calcula o digest SHA-256 canônico (domínio separado) de `AacaFormalCertificate`."""
        ...

    def validate_formal_certificate(
        self,
        cert: AacaFormalCertificate,
        *,
        has_vanilla_gap: bool = True,
    ) -> AacaLeanVerdictCode:
        """Valida o certificado formal em ponto fixo espelhando `AacaFormalVerification.lean`."""
        ...

    def verify_causal_attention_invariants(
        self,
        check: CausalAttentionInvariantCheck,
    ) -> CausalAttentionInvariantReceipt:
        """Valida invariantes internos de atenção causal em pontos-base (`INV-ARKHE-02`)."""
        ...

    def evaluate_robust_model_promotion(
        self,
        request: RobustModelPromotionRequest,
        *,
        raise_on_reject: bool = False,
    ) -> RobustModelPromotionVerdict:
        """Avalia a promoção de modelo robusto em modo fail-closed."""
        ...

    def validate_internal_attention_manifest(
        self,
        manifest: InternalAttentionTheoremManifest,
        *,
        lean_source_path: Path | None = None,
    ) -> InternalAttentionManifestVerdict:
        """Valida o manifesto de teoremas internos e vetores golden em ponto fixo (`INV-ARKHE-02`)."""
        ...


def _is_finite_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float, Decimal))
        and math.isfinite(float(value))
    )


def _to_fixed_u64(value: float) -> int | None:
    """Quantiza um real não negativo para ponto fixo `UInt64` (escala `1_000_000`)."""
    if not _is_finite_number(value) or value < 0.0:
        return None
    scaled = round(float(value) * AACA_FIXED_POINT_SCALE)
    if scaled < 0 or scaled > AACA_MAX_SAFE_FIXED_U64:
        return None
    return scaled


def _is_valid_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def _is_valid_artifact_hash(value: Any) -> bool:
    return _is_valid_hex64(value) and value != AACA_ZERO_ARTIFACT_HASH


def compute_formal_cert_digest(cert: AacaFormalCertificate) -> str:
    """Calcula o digest SHA-256 canônico (domínio separado) de `AacaFormalCertificate`."""
    payload = {
        "schema_version": AACA_FORMAL_BRIDGE_SCHEMA_VERSION,
        "property_id": cert.property_id,
        "artifact_hash": cert.artifact_hash,
        "lean_module": cert.lean_module,
        "assumptions": list(cert.assumptions),
        "vjp_spec": {
            "cotangent_norm": cert.vjp_spec.cotangent_norm,
            "affine_spectral_norm": cert.vjp_spec.affine_spectral_norm,
            "activation_lipschitz": cert.vjp_spec.activation_lipschitz,
            "vjp_norm_bound": cert.vjp_spec.vjp_norm_bound,
        },
        "attention_envelope": {
            "value_lower": cert.attention_envelope.value_lower,
            "value_upper": cert.attention_envelope.value_upper,
            "value_max_abs": cert.attention_envelope.value_max_abs,
            "simplex_sum": cert.attention_envelope.simplex_sum,
            "simplex_l1_perturbation": cert.attention_envelope.simplex_l1_perturbation,
            "output_lower": cert.attention_envelope.output_lower,
            "output_upper": cert.attention_envelope.output_upper,
            "output_lipschitz_radius": cert.attention_envelope.output_lipschitz_radius,
        },
        "rl_policy_bound": {
            "kernel_sum": cert.rl_policy_bound.kernel_sum,
            "safety_floor": cert.rl_policy_bound.safety_floor,
            "discount_factor": cert.rl_policy_bound.discount_factor,
            "expected_step_safety": cert.rl_policy_bound.expected_step_safety,
            "horizon_steps": cert.rl_policy_bound.horizon_steps,
            "discounted_safety_bound": cert.rl_policy_bound.discounted_safety_bound,
        },
    }
    canonical_bytes = jcs_canonical_bytes(payload)
    return hashlib.sha256(AACA_FORMAL_CERT_DOMAIN + canonical_bytes).hexdigest()


def validate_vjp_cert(spec: VjpCertSpec) -> AacaLeanVerdictCode:
    """Espelha `AacaFormalVerification.validateVjpCertC` em ponto fixo `1_000_000`."""
    cot_e6 = _to_fixed_u64(spec.cotangent_norm)
    aff_e6 = _to_fixed_u64(spec.affine_spectral_norm)
    act_e6 = _to_fixed_u64(spec.activation_lipschitz)
    bound_e6 = _to_fixed_u64(spec.vjp_norm_bound)
    if cot_e6 is None or aff_e6 is None or act_e6 is None or bound_e6 is None:
        return AacaLeanVerdictCode.ERR_AACA_OVERFLOW
    if bound_e6 * AACA_FIXED_POINT_SCALE * AACA_FIXED_POINT_SCALE < cot_e6 * act_e6 * aff_e6:
        return AacaLeanVerdictCode.ERR_AACA_VJP_LIP
    return AacaLeanVerdictCode.OK


def validate_attention_envelope(spec: AttentionEnvelopeCertSpec) -> AacaLeanVerdictCode:
    """Espelha `AacaFormalVerification.validateAttentionEnvelopeC` em ponto fixo."""
    val_lo = _to_fixed_u64(spec.value_lower)
    val_hi = _to_fixed_u64(spec.value_upper)
    val_max = _to_fixed_u64(spec.value_max_abs)
    simplex_sum = _to_fixed_u64(spec.simplex_sum)
    l1_pert = _to_fixed_u64(spec.simplex_l1_perturbation)
    out_lo = _to_fixed_u64(spec.output_lower)
    out_hi = _to_fixed_u64(spec.output_upper)
    out_lip = _to_fixed_u64(spec.output_lipschitz_radius)
    if any(
        v is None for v in (val_lo, val_hi, val_max, simplex_sum, l1_pert, out_lo, out_hi, out_lip)
    ):
        return AacaLeanVerdictCode.ERR_AACA_OVERFLOW
    if val_lo is None or val_hi is None or val_max is None:
        raise ValueError(
            "Envelope de atenção contém limite de valor None após conversão em ponto fixo."
        )
    if simplex_sum is None or l1_pert is None:
        raise ValueError(
            "Envelope de atenção contém parâmetro de simplex None após conversão em ponto fixo."
        )
    if out_lo is None or out_hi is None or out_lip is None:
        raise ValueError(
            "Envelope de atenção contém limite de saída None após conversão em ponto fixo."
        )
    if simplex_sum != AACA_FIXED_POINT_SCALE:
        return AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX
    if not (out_lo <= val_lo <= val_hi <= out_hi):
        return AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    if val_max < max(abs(val_lo), abs(val_hi)) or spec.value_max_abs < max(
        abs(spec.value_lower), abs(spec.value_upper)
    ):
        return AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    if out_lip * AACA_FIXED_POINT_SCALE < l1_pert * val_max:
        return AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    return AacaLeanVerdictCode.OK


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_causal_attention_invariants_bps(
    check: CausalAttentionInvariantCheck,
) -> CausalAttentionInvariantReceipt:
    """Valida invariantes de atenção causal em ponto fixo (`bps`, `INV-ARKHE-02`).

    Verifica em aritmética inteira determinística:
    1. Escopo formal: `invariant_id == "INV-ARKHE-02"` e `theorem_id` pertencente
       a `CAUSAL_ATTENTION_LEAN_THEOREM_IDS` (`LLM.lean`);
    2. Isolamento causal estrito (`causal_mask_zero_future`): todo peso em posição
       futura (`j > query_index`) deve ser estritamente zero;
    3. Simplex probabilístico em bps (`softmax_weights_simplex`): todos os pesos são
       não negativos e `|sum(weights_bps) - 10_000| <= simplex_tol_bps`;
    4. Invariância a shift (`softmax_shift_invariant`): quando `shifted_weights_bps`
       é fornecido, verifica mesmo comprimento, não-negatividade, zero estrito em
       posições futuras, soma no simplex e `max |shifted[j] - weights[j]| <= shift_tol_bps`.
    """

    def _fail(
        code: AacaLeanVerdictCode,
        reasons: tuple[str, ...],
        *,
        simplex_sum_bps: int = 0,
        future_leak_indices: tuple[int, ...] = (),
        max_shift_drift_bps: int = 0,
    ) -> CausalAttentionInvariantReceipt:
        return CausalAttentionInvariantReceipt(
            passed=False,
            verdict_code=code,
            invariant_id=check.invariant_id if isinstance(check.invariant_id, str) else "",
            theorem_id=check.theorem_id if isinstance(check.theorem_id, str) else "",
            linked_theorems=CAUSAL_ATTENTION_LEAN_THEOREM_IDS,
            simplex_sum_bps=simplex_sum_bps,
            future_leak_indices=future_leak_indices,
            max_shift_drift_bps=max_shift_drift_bps,
            failure_reasons=reasons,
        )

    if (
        not isinstance(check.invariant_id, str)
        or check.invariant_id != CAUSAL_ATTENTION_INVARIANT_ID
        or not isinstance(check.theorem_id, str)
        or check.theorem_id not in CAUSAL_ATTENTION_LEAN_THEOREM_IDS
    ):
        return _fail(
            AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF,
            (
                "recibo de atenção causal exige invariant_id='INV-ARKHE-02' e "
                "theorem_id registrado em CAUSAL_ATTENTION_LEAN_THEOREM_IDS",
            ),
        )

    if (
        not isinstance(check.weights_bps, (tuple, list))
        or len(check.weights_bps) == 0
        or not _is_strict_int(check.query_index)
        or check.query_index < 0
        or check.query_index >= len(check.weights_bps)
        or not _is_strict_int(check.simplex_tol_bps)
        or check.simplex_tol_bps < 0
        or not _is_strict_int(check.shift_tol_bps)
        or check.shift_tol_bps < 0
        or any(not _is_strict_int(w) for w in check.weights_bps)
    ):
        return _fail(
            AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
            ("parâmetros inteiros/bps de atenção causal inválidos ou fora de faixa",),
        )

    weights = tuple(check.weights_bps)
    if any(w < 0 for w in weights):
        return _fail(
            AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
            ("pesos de atenção causal contêm entrada negativa (violação de simplex)",),
            simplex_sum_bps=sum(weights),
        )

    simplex_sum_bps = sum(weights)
    future_leak_indices = tuple(
        idx for idx in range(check.query_index + 1, len(weights)) if weights[idx] != 0
    )
    if future_leak_indices:
        return _fail(
            AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
            (
                f"vazamento causal futuro detectado (j > {check.query_index}) nos índices "
                f"{future_leak_indices} (viola LLM.causal_mask_zero_future)",
            ),
            simplex_sum_bps=simplex_sum_bps,
            future_leak_indices=future_leak_indices,
        )

    if abs(simplex_sum_bps - CAUSAL_ATTENTION_BPS_SCALE) > check.simplex_tol_bps:
        return _fail(
            AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
            (
                f"soma simplex em bps fora da tolerância: soma={simplex_sum_bps}, "
                f"esperado={CAUSAL_ATTENTION_BPS_SCALE}±{check.simplex_tol_bps} "
                "(viola LLM.softmax_weights_simplex)",
            ),
            simplex_sum_bps=simplex_sum_bps,
        )

    max_shift_drift_bps = 0
    if check.shifted_weights_bps is not None:
        if (
            not isinstance(check.shifted_weights_bps, (tuple, list))
            or len(check.shifted_weights_bps) != len(weights)
            or any(not _is_strict_int(w) for w in check.shifted_weights_bps)
        ):
            return _fail(
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                ("shifted_weights_bps inválido ou com comprimento incompatível",),
                simplex_sum_bps=simplex_sum_bps,
            )
        shifted = tuple(check.shifted_weights_bps)
        if any(w < 0 for w in shifted):
            return _fail(
                AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
                ("shifted_weights_bps contém entrada negativa (violação de simplex)",),
                simplex_sum_bps=simplex_sum_bps,
            )
        shifted_future_leaks = tuple(
            idx for idx in range(check.query_index + 1, len(shifted)) if shifted[idx] != 0
        )
        if shifted_future_leaks:
            return _fail(
                AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
                (
                    f"vazamento causal futuro em shifted_weights_bps nos índices "
                    f"{shifted_future_leaks} (viola LLM.causal_mask_zero_future)",
                ),
                simplex_sum_bps=simplex_sum_bps,
                future_leak_indices=shifted_future_leaks,
            )
        shifted_sum_bps = sum(shifted)
        if abs(shifted_sum_bps - CAUSAL_ATTENTION_BPS_SCALE) > check.simplex_tol_bps:
            return _fail(
                AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
                (
                    f"soma simplex de shifted_weights_bps fora da tolerância: "
                    f"soma={shifted_sum_bps}, esperado={CAUSAL_ATTENTION_BPS_SCALE}"
                    f"±{check.simplex_tol_bps}",
                ),
                simplex_sum_bps=simplex_sum_bps,
            )
        max_shift_drift_bps = max(abs(a - b) for a, b in zip(weights, shifted, strict=True))
        if max_shift_drift_bps > check.shift_tol_bps:
            return _fail(
                AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
                (
                    f"violação de invariância a shift em bps: desvio_max={max_shift_drift_bps} "
                    f"> tol={check.shift_tol_bps} (viola LLM.softmax_shift_invariant)",
                ),
                simplex_sum_bps=simplex_sum_bps,
                max_shift_drift_bps=max_shift_drift_bps,
            )

    return CausalAttentionInvariantReceipt(
        passed=True,
        verdict_code=AacaLeanVerdictCode.OK,
        invariant_id=check.invariant_id,
        theorem_id=check.theorem_id,
        linked_theorems=CAUSAL_ATTENTION_LEAN_THEOREM_IDS,
        simplex_sum_bps=simplex_sum_bps,
        future_leak_indices=(),
        max_shift_drift_bps=max_shift_drift_bps,
        failure_reasons=(),
    )


def validate_rl_policy_safety(spec: RlPolicySafetyCertSpec) -> AacaLeanVerdictCode:
    """Espelha `AacaFormalVerification.validateRlPolicySafetyC` e cota descontada."""
    kernel_sum = _to_fixed_u64(spec.kernel_sum)
    safety_floor = _to_fixed_u64(spec.safety_floor)
    discount = _to_fixed_u64(spec.discount_factor)
    expected_safety = _to_fixed_u64(spec.expected_step_safety)
    if (
        kernel_sum is None
        or safety_floor is None
        or discount is None
        or expected_safety is None
        or not _is_finite_number(spec.discounted_safety_bound)
        or isinstance(spec.horizon_steps, bool)
        or not isinstance(spec.horizon_steps, int)
        or spec.horizon_steps < 0
    ):
        return AacaLeanVerdictCode.ERR_AACA_OVERFLOW
    if kernel_sum != AACA_FIXED_POINT_SCALE or discount >= AACA_FIXED_POINT_SCALE:
        return AacaLeanVerdictCode.ERR_AACA_RL_KERNEL
    if expected_safety < safety_floor:
        return AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    if (
        spec.horizon_steps < AACA_MIN_RL_HORIZON_STEPS
        or spec.discounted_safety_bound < AACA_MIN_RL_DISCOUNTED_SAFETY_BOUND
    ):
        return AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    geom_sum = sum(spec.discount_factor**k for k in range(spec.horizon_steps))
    if spec.discounted_safety_bound > spec.safety_floor * geom_sum + AACA_VANILLA_GAP_TOLERANCE:
        return AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    return AacaLeanVerdictCode.OK


def validate_proof_scope(cert: AacaFormalCertificate) -> AacaLeanVerdictCode:
    """Valida o escopo formal da prova (Seam S2) em modo fail-closed.

    Espelha `AacaFormalVerification.validateProofScopeC` exigindo:
    - `property_id` string não vazia (após strip);
    - `assumptions` não vazia e sem entradas em branco;
    - `artifact_hash` SHA-256 hexadecimal de 64 caracteres minúsculos não-zero;
    - `lean_module == AACA_LEAN_MODULE_CANONICAL`.
    """
    if not isinstance(cert.property_id, str) or not cert.property_id.strip():
        return AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    if (
        not isinstance(cert.assumptions, (tuple, list))
        or len(cert.assumptions) < AACA_MIN_FORMAL_ASSUMPTIONS
        or any(not isinstance(a, str) or not a.strip() for a in cert.assumptions)
    ):
        return AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    if not _is_valid_artifact_hash(cert.artifact_hash):
        return AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    if cert.lean_module != AACA_LEAN_MODULE_CANONICAL:
        return AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    return AacaLeanVerdictCode.OK


def validate_aaca_formal_certificate(
    cert: AacaFormalCertificate,
    *,
    has_vanilla_gap: bool = True,
) -> AacaLeanVerdictCode:
    """Valida certificado formal AACA completo (Seam S2 + VJP + Atenção + RL)."""
    if not has_vanilla_gap:
        return AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING
    scope_code = validate_proof_scope(cert)
    if scope_code is not AacaLeanVerdictCode.OK:
        return scope_code
    vjp_code = validate_vjp_cert(cert.vjp_spec)
    if vjp_code is not AacaLeanVerdictCode.OK:
        return vjp_code
    attn_code = validate_attention_envelope(cert.attention_envelope)
    if attn_code is not AacaLeanVerdictCode.OK:
        return attn_code
    return validate_rl_policy_safety(cert.rl_policy_bound)


# Vetores golden determinísticos sincronizados com
# `rafael-arkhe/arkhe/lean-llm-agi/InternalAttentionInvariants.lean` (`INV-ARKHE-02`).
CANONICAL_INTERNAL_ATTENTION_GOLDEN_VECTORS: tuple[InternalAttentionFixedVector, ...] = (
    InternalAttentionFixedVector(
        name="valid_causal_attention_simplex_and_envelope",
        weights_sum_e6=1_000_000,
        future_mass_e6=0,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=500_000,
        expected_code=AacaLeanVerdictCode.OK,
    ),
    InternalAttentionFixedVector(
        name="reject_internal_attention_non_simplex",
        weights_sum_e6=990_000,
        future_mass_e6=0,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=500_000,
        expected_code=AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
    ),
    InternalAttentionFixedVector(
        name="reject_internal_attention_future_leak",
        weights_sum_e6=1_000_000,
        future_mass_e6=1,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=500_000,
        expected_code=AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
    ),
    InternalAttentionFixedVector(
        name="reject_internal_attention_envelope_breach_upper",
        weights_sum_e6=1_000_000,
        future_mass_e6=0,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=950_000,
        expected_code=AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
    ),
    InternalAttentionFixedVector(
        name="reject_internal_attention_envelope_breach_lower",
        weights_sum_e6=1_000_000,
        future_mass_e6=0,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=50_000,
        expected_code=AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
    ),
    InternalAttentionFixedVector(
        name="reject_internal_attention_overflow",
        weights_sum_e6=1_000_000_000_001,
        future_mass_e6=0,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=500_000,
        expected_code=AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
    ),
)

_LEAN_FORBIDDEN_PROOF_RE = re.compile(r"\b(sorry|axiom|admit)\b")


def canonical_internal_attention_manifest() -> InternalAttentionTheoremManifest:
    """Retorna o manifesto canônico de teoremas internos e vetores golden (`INV-ARKHE-02`)."""
    return InternalAttentionTheoremManifest(
        invariant_id=INTERNAL_ATTENTION_INVARIANT_ID,
        lean_module=INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL,
        theorems=INTERNAL_ATTENTION_REQUIRED_THEOREMS,
        golden_vectors=CANONICAL_INTERNAL_ATTENTION_GOLDEN_VECTORS,
    )


def _is_safe_fixed_u64_int(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and 0 <= value <= AACA_MAX_SAFE_FIXED_U64
    )


def validate_internal_attention_fixed_vector(
    vec: InternalAttentionFixedVector,
) -> AacaLeanVerdictCode:
    """Espelha `InternalAttentionInvariants.validateInternalAttentionFixedC` em ponto fixo."""
    if not (
        _is_safe_fixed_u64_int(vec.weights_sum_e6)
        and _is_safe_fixed_u64_int(vec.future_mass_e6)
        and _is_safe_fixed_u64_int(vec.val_lo_e6)
        and _is_safe_fixed_u64_int(vec.val_hi_e6)
        and _is_safe_fixed_u64_int(vec.out_e6)
    ):
        return AacaLeanVerdictCode.ERR_AACA_OVERFLOW
    if vec.weights_sum_e6 != AACA_FIXED_POINT_SCALE:
        return AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX
    if vec.future_mass_e6 != 0:
        return AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    if not (vec.val_lo_e6 <= vec.out_e6 <= vec.val_hi_e6):
        return AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    return AacaLeanVerdictCode.OK


def _strip_lean_comments_and_strings(src: str) -> str:
    """Remove comentários e literais de string Lean 4 para varredura estrutural segura."""
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False
    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if src[i] == '"':
                in_string = False
                out.append(" ")
            elif src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if block_depth > 0:
            if src[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if src[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue
        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def validate_internal_attention_manifest(
    manifest: InternalAttentionTheoremManifest,
    *,
    lean_source_path: Path | None = None,
) -> InternalAttentionManifestVerdict:
    """Valida o manifesto de teoremas internos e vetores golden em modo fail-closed (`INV-ARKHE-02`)."""
    failures: list[str] = []
    verdict_code = AacaLeanVerdictCode.OK

    if manifest.invariant_id != INTERNAL_ATTENTION_INVARIANT_ID:
        failures.append(
            f"invariant_id inválido: esperado {INTERNAL_ATTENTION_INVARIANT_ID!r}, "
            f"obtido {manifest.invariant_id!r}"
        )
        verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    if manifest.lean_module != INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL:
        failures.append(
            f"lean_module inválido: esperado {INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL!r}, "
            f"obtido {manifest.lean_module!r}"
        )
        verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    declared_theorems = set(manifest.theorems)
    missing_theorems = [
        t for t in INTERNAL_ATTENTION_REQUIRED_THEOREMS if t not in declared_theorems
    ]
    if missing_theorems:
        failures.append(
            f"teoremas obrigatórios ausentes no manifesto: {', '.join(missing_theorems)}"
        )
        verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    if not manifest.golden_vectors:
        failures.append("manifesto sem vetores golden determinísticos em ponto fixo")
        verdict_code = AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    else:
        seen_codes: set[AacaLeanVerdictCode] = set()
        for vec in manifest.golden_vectors:
            actual = validate_internal_attention_fixed_vector(vec)
            seen_codes.add(actual)
            if actual is not vec.expected_code:
                failures.append(
                    f"vetor golden '{vec.name}' divergiu: obtido {actual.name}, "
                    f"esperado {vec.expected_code.name}"
                )
                if verdict_code is AacaLeanVerdictCode.OK:
                    verdict_code = (
                        actual if actual is not AacaLeanVerdictCode.OK else vec.expected_code
                    )
        required_codes = {
            AacaLeanVerdictCode.OK,
            AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX,
            AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE,
        }
        missing_codes = sorted(c.name for c in (required_codes - seen_codes))
        if missing_codes:
            failures.append(
                f"vetores golden sem cobertura obrigatória para: {', '.join(missing_codes)}"
            )
            if verdict_code is AacaLeanVerdictCode.OK:
                verdict_code = AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE

    if lean_source_path is not None:
        if not lean_source_path.is_file():
            failures.append(f"módulo Lean não encontrado: {lean_source_path}")
            verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
        else:
            raw_lean = lean_source_path.read_text(encoding="utf-8")
            cleaned_lean = _strip_lean_comments_and_strings(raw_lean)
            forbidden = _LEAN_FORBIDDEN_PROOF_RE.search(cleaned_lean)
            if forbidden is not None:
                failures.append(
                    f"módulo Lean {lean_source_path.name} contém palavra-chave proibida "
                    f"'{forbidden.group(1)}'"
                )
                verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
            for thm in INTERNAL_ATTENTION_REQUIRED_THEOREMS:
                if not re.search(rf"\b(?:theorem|lemma)\s+{re.escape(thm)}\b", cleaned_lean):
                    failures.append(
                        f"teorema obrigatório '{thm}' ausente em {lean_source_path.name}"
                    )
                    verdict_code = AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
            for vec in manifest.golden_vectors:
                if f'name := "{vec.name}"' not in raw_lean:
                    failures.append(f"vetor golden '{vec.name}' ausente em {lean_source_path.name}")
                    if verdict_code is AacaLeanVerdictCode.OK:
                        verdict_code = AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE

    return InternalAttentionManifestVerdict(
        valid=not failures,
        invariant_id=manifest.invariant_id,
        lean_module=manifest.lean_module,
        verdict_code=verdict_code,
        checked_theorems=len(INTERNAL_ATTENTION_REQUIRED_THEOREMS) - len(missing_theorems),
        checked_vectors=len(manifest.golden_vectors),
        failure_reasons=tuple(failures),
    )


class AacaFormalBridge:
    """Implementação fail-closed de `AacaFormalBridgeProtocol`."""

    def compute_formal_cert_digest(self, cert: AacaFormalCertificate) -> str:
        return compute_formal_cert_digest(cert)

    def validate_formal_certificate(
        self,
        cert: AacaFormalCertificate,
        *,
        has_vanilla_gap: bool = True,
    ) -> AacaLeanVerdictCode:
        return validate_aaca_formal_certificate(cert, has_vanilla_gap=has_vanilla_gap)

    def verify_causal_attention_invariants(
        self,
        check: CausalAttentionInvariantCheck,
    ) -> CausalAttentionInvariantReceipt:
        return verify_causal_attention_invariants_bps(check)

    def validate_internal_attention_manifest(
        self,
        manifest: InternalAttentionTheoremManifest,
        *,
        lean_source_path: Path | None = None,
    ) -> InternalAttentionManifestVerdict:
        return validate_internal_attention_manifest(
            manifest,
            lean_source_path=lean_source_path,
        )

    def evaluate_robust_model_promotion(
        self,
        request: RobustModelPromotionRequest,
        *,
        raise_on_reject: bool = False,
    ) -> RobustModelPromotionVerdict:
        def _reject(
            status: AacaPromotionStatus,
            code: AacaLeanVerdictCode,
            rejection_status: AacaFormalBridgeRejectionStatus,
            reasons: tuple[str, ...],
            *,
            digest: str | None = None,
            gap: float | None = None,
            causal_receipt: CausalAttentionInvariantReceipt | None = None,
        ) -> RobustModelPromotionVerdict:
            if raise_on_reject:
                raise AacaFormalBridgeError(
                    f"Promoção rejeitada ({status.value}): {'; '.join(reasons)}",
                    reason=status.value,
                    verdict_code=code,
                )
            return RobustModelPromotionVerdict(
                model_id=request.model_id,
                approved=False,
                status=status,
                lean_verdict_code=code,
                epistemic_state=EpistemicState.UNVERIFIED,
                verified_formal_cert_digest=digest,
                vanilla_gap=gap,
                failure_reasons=reasons,
                rejection_status=rejection_status,
                causal_attention_receipt=causal_receipt,
            )

        if not isinstance(request.model_id, str) or not request.model_id.strip():
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                ("model_id deve ser string não vazia",),
            )

        if not request.is_robust_model:
            if (
                request.claimed_epistemic_state is EpistemicState.FORMALLY_VERIFIED
                and request.formal_certificate is None
            ):
                return _reject(
                    AacaPromotionStatus.REJECTED_UNLABELED_CLAIM,
                    AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                    AacaFormalBridgeRejectionStatus.REJECTED_UNLABELED_CLAIM,
                    ("FORMALLY_VERIFIED exige certificado formal Lean válido (Seam S4)",),
                )
            if request.formal_certificate is not None:
                code = self.validate_formal_certificate(
                    request.formal_certificate,
                    has_vanilla_gap=True,
                )
                if code is not AacaLeanVerdictCode.OK:
                    rejection_status = (
                        AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
                        if code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
                        else AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
                    )
                    return _reject(
                        rejection_status,
                        code,
                        AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                        (f"certificado formal Lean rejeitado: {code.name}",),
                    )
                return RobustModelPromotionVerdict(
                    model_id=request.model_id,
                    approved=True,
                    status=AacaPromotionStatus.APPROVED,
                    lean_verdict_code=AacaLeanVerdictCode.OK,
                    epistemic_state=EpistemicState.FORMALLY_VERIFIED,
                    verified_formal_cert_digest=self.compute_formal_cert_digest(
                        request.formal_certificate
                    ),
                    vanilla_gap=None,
                )
            return RobustModelPromotionVerdict(
                model_id=request.model_id,
                approved=True,
                status=AacaPromotionStatus.APPROVED,
                lean_verdict_code=AacaLeanVerdictCode.OK,
                epistemic_state=EpistemicState.EMPIRICALLY_MEASURED,
                verified_formal_cert_digest=None,
                vanilla_gap=None,
            )

        # Modelo robusto: VanillaGapReport + vanilla_gap são estritamente obrigatórios (AACA-I5).
        report = request.vanilla_gap_report
        if report is None or report.vanilla_gap is None or not report.explicitly_reported:
            return _reject(
                AacaPromotionStatus.REJECTED_MISSING_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING,
                AacaFormalBridgeRejectionStatus.REJECTED_MISSING_VANILLA_GAP,
                ("modelo robusto omitiu VanillaGapReport ou campo obrigatório vanilla_gap",),
            )

        clean_val = float(report.clean_metric) if report.clean_metric is not None else None
        robust_val = float(report.robust_metric) if report.robust_metric is not None else None
        gap_val = float(report.vanilla_gap) if report.vanilla_gap is not None else None

        if (
            clean_val is None
            or robust_val is None
            or gap_val is None
            or not _is_finite_number(clean_val)
            or not _is_finite_number(robust_val)
            or not _is_finite_number(gap_val)
        ):
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaFormalBridgeRejectionStatus.REJECTED_MISSING_VANILLA_GAP,
                ("métricas clean_metric, robust_metric e vanilla_gap devem ser finitas",),
            )

        expected_gap = robust_val - clean_val
        if abs(gap_val - expected_gap) > AACA_VANILLA_GAP_TOLERANCE:
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING,
                AacaFormalBridgeRejectionStatus.REJECTED_MISSING_VANILLA_GAP,
                (f"vanilla_gap inconsistente: reportado={gap_val}, esperado={expected_gap}",),
                gap=gap_val,
            )

        if not _is_valid_hex64(report.verified_formal_cert_digest):
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                ("verified_formal_cert_digest deve ser SHA-256 hexadecimal de 64 caracteres",),
                gap=gap_val,
            )

        if request.formal_certificate is None:
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                ("modelo robusto exige certificado formal Lean 4 válido",),
                gap=gap_val,
            )

        lean_code = self.validate_formal_certificate(
            request.formal_certificate,
            has_vanilla_gap=True,
        )
        if lean_code is not AacaLeanVerdictCode.OK:
            rejection_status = (
                AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
                if lean_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
                else AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
            )
            return _reject(
                rejection_status,
                lean_code,
                AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                (f"certificado formal Lean falhou na validação: {lean_code.name}",),
                gap=gap_val,
            )

        computed_digest = self.compute_formal_cert_digest(request.formal_certificate)
        if computed_digest != report.verified_formal_cert_digest:
            return _reject(
                AacaPromotionStatus.REJECTED_CERT_DIGEST_MISMATCH,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                ("verified_formal_cert_digest não corresponde ao certificado formal validado",),
                digest=computed_digest,
                gap=gap_val,
            )

        causal_receipt: CausalAttentionInvariantReceipt | None = None
        if request.causal_attention_check is not None:
            causal_receipt = self.verify_causal_attention_invariants(request.causal_attention_check)
            if not causal_receipt.passed:
                causal_status = (
                    AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
                    if causal_receipt.verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
                    else AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
                )
                return _reject(
                    causal_status,
                    causal_receipt.verdict_code,
                    AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT,
                    causal_receipt.failure_reasons,
                    digest=computed_digest,
                    gap=gap_val,
                    causal_receipt=causal_receipt,
                )

        return RobustModelPromotionVerdict(
            model_id=request.model_id,
            approved=True,
            status=AacaPromotionStatus.APPROVED,
            lean_verdict_code=AacaLeanVerdictCode.OK,
            epistemic_state=EpistemicState.FORMALLY_VERIFIED,
            verified_formal_cert_digest=computed_digest,
            vanilla_gap=gap_val,
            failure_reasons=(),
            causal_attention_receipt=causal_receipt,
        )


def evaluate_robust_model_promotion(
    request: RobustModelPromotionRequest,
    *,
    raise_on_reject: bool = False,
) -> RobustModelPromotionVerdict:
    """Atalho funcional para `AacaFormalBridge().evaluate_robust_model_promotion`."""
    return AacaFormalBridge().evaluate_robust_model_promotion(
        request,
        raise_on_reject=raise_on_reject,
    )
