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
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import AacaEpistemicState
from arkhe_runtime.experiment_contract import jcs_canonical_bytes

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

AACA_FORMAL_BRIDGE_SCHEMA_VERSION: str = "arkhe.aaca-formal-bridge.v1"
AACA_FORMAL_CERT_DOMAIN: bytes = b"ARKHE:AACA:FORMAL-CERT:v1\x00"
AACA_LEAN_MODULE_CANONICAL: str = "AacaFormalVerification"

AACA_FIXED_POINT_SCALE: int = 1_000_000
AACA_MAX_SAFE_FIXED_U64: int = 1_000_000_000_000
AACA_VANILLA_GAP_TOLERANCE: float = 1e-6
AACA_ZERO_ARTIFACT_HASH: str = "0" * 64
AACA_MIN_RL_HORIZON_STEPS: int = 1
AACA_MIN_RL_DISCOUNTED_SAFETY_BOUND: float = 0.0
AACA_MIN_FORMAL_ASSUMPTIONS: int = 1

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
class VanillaGapReport:
    """Relato obrigatório de `vanilla_gap` para todo modelo robusto (AACA-I5).

    Campos obrigatórios:
    - `clean_metric`: métrica de desempenho em distribuição limpa (vanilla);
    - `robust_metric`: métrica de desempenho sob perturbação/avaliação robusta;
    - `vanilla_gap`: diferença explícita `robust_metric - clean_metric`;
    - `verified_formal_cert_digest`: digest SHA-256 hexadecimal (64 chars) do
      certificado formal Lean 4 verificado (obrigatório no bridge formal).

    Campos opcionais para auditoria estendida de robustez no gate `A-G8` (`A20`):
    `robust_adversarial_accuracy`, `perturbation_norm`, `perturbation_epsilon`,
    `benchmark_name`, `evaluated_samples` e `explicitly_reported`.
    """

    clean_metric: float | Decimal
    robust_metric: float | Decimal
    vanilla_gap: float | Decimal | None
    verified_formal_cert_digest: str = ""
    robust_adversarial_accuracy: float | Decimal | None = None
    perturbation_norm: str | None = None
    perturbation_epsilon: float | Decimal | None = None
    benchmark_name: str | None = None
    evaluated_samples: int | None = None
    explicitly_reported: bool = True


@dataclass(frozen=True)
class RobustModelPromotionRequest:
    """Solicitação de promoção de modelo no gate formal AACA."""

    model_id: str
    is_robust_model: bool
    vanilla_gap_report: VanillaGapReport | None
    formal_certificate: AacaFormalCertificate | None
    claimed_epistemic_state: AacaEpistemicState | None = None


@dataclass(frozen=True)
class RobustModelPromotionVerdict:
    """Veredito imutável e fail-closed de admissão/promoção de modelo robusto."""

    model_id: str
    approved: bool
    status: AacaPromotionStatus
    lean_verdict_code: AacaLeanVerdictCode
    epistemic_state: AacaEpistemicState
    verified_formal_cert_digest: str | None
    vanilla_gap: float | None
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

    def evaluate_robust_model_promotion(
        self,
        request: RobustModelPromotionRequest,
        *,
        raise_on_reject: bool = False,
    ) -> RobustModelPromotionVerdict:
        """Avalia a promoção de modelo robusto em modo fail-closed."""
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
    assert val_lo is not None and val_hi is not None and val_max is not None
    assert simplex_sum is not None and l1_pert is not None
    assert out_lo is not None and out_hi is not None and out_lip is not None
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

    def evaluate_robust_model_promotion(
        self,
        request: RobustModelPromotionRequest,
        *,
        raise_on_reject: bool = False,
    ) -> RobustModelPromotionVerdict:
        def _reject(
            status: AacaPromotionStatus,
            code: AacaLeanVerdictCode,
            epistemic: AacaEpistemicState,
            reasons: tuple[str, ...],
            *,
            digest: str | None = None,
            gap: float | None = None,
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
                epistemic_state=epistemic,
                verified_formal_cert_digest=digest,
                vanilla_gap=gap,
                failure_reasons=reasons,
            )

        if not isinstance(request.model_id, str) or not request.model_id.strip():
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                ("model_id deve ser string não vazia",),
            )

        if not request.is_robust_model:
            if (
                request.claimed_epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED
                and request.formal_certificate is None
            ):
                return _reject(
                    AacaPromotionStatus.REJECTED_UNLABELED_CLAIM,
                    AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                    AacaEpistemicState.REJECTED_UNLABELED_CLAIM,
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
                        AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                        (f"certificado formal Lean rejeitado: {code.name}",),
                    )
                return RobustModelPromotionVerdict(
                    model_id=request.model_id,
                    approved=True,
                    status=AacaPromotionStatus.APPROVED,
                    lean_verdict_code=AacaLeanVerdictCode.OK,
                    epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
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
                epistemic_state=AacaEpistemicState.EMPIRICALLY_MEASURED,
                verified_formal_cert_digest=None,
                vanilla_gap=None,
            )

        # Modelo robusto: VanillaGapReport + vanilla_gap são estritamente obrigatórios (AACA-I5).
        report = request.vanilla_gap_report
        if report is None or report.vanilla_gap is None or not report.explicitly_reported:
            return _reject(
                AacaPromotionStatus.REJECTED_MISSING_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING,
                AacaEpistemicState.REJECTED_MISSING_VANILLA_GAP,
                ("modelo robusto omitiu VanillaGapReport ou campo obrigatório vanilla_gap",),
            )

        if (
            not _is_finite_number(report.clean_metric)
            or not _is_finite_number(report.robust_metric)
            or not _is_finite_number(report.vanilla_gap)
        ):
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaEpistemicState.REJECTED_MISSING_VANILLA_GAP,
                ("métricas clean_metric, robust_metric e vanilla_gap devem ser finitas",),
            )

        reported_gap = float(report.vanilla_gap)
        expected_gap = float(report.robust_metric) - float(report.clean_metric)
        if abs(reported_gap - expected_gap) > AACA_VANILLA_GAP_TOLERANCE:
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_VANILLA_GAP,
                AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING,
                AacaEpistemicState.REJECTED_MISSING_VANILLA_GAP,
                (f"vanilla_gap inconsistente: reportado={reported_gap}, esperado={expected_gap}",),
                gap=reported_gap,
            )

        if not _is_valid_hex64(report.verified_formal_cert_digest):
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                ("verified_formal_cert_digest deve ser SHA-256 hexadecimal de 64 caracteres",),
                gap=reported_gap,
            )

        if request.formal_certificate is None:
            return _reject(
                AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                ("modelo robusto exige certificado formal Lean 4 válido",),
                gap=reported_gap,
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
                AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                (f"certificado formal Lean falhou na validação: {lean_code.name}",),
                gap=reported_gap,
            )

        computed_digest = self.compute_formal_cert_digest(request.formal_certificate)
        if computed_digest != report.verified_formal_cert_digest:
            return _reject(
                AacaPromotionStatus.REJECTED_CERT_DIGEST_MISMATCH,
                AacaLeanVerdictCode.ERR_AACA_OVERFLOW,
                AacaEpistemicState.REJECTED_INVALID_FORMAL_CERT,
                ("verified_formal_cert_digest não corresponde ao certificado formal validado",),
                digest=computed_digest,
                gap=reported_gap,
            )

        return RobustModelPromotionVerdict(
            model_id=request.model_id,
            approved=True,
            status=AacaPromotionStatus.APPROVED,
            lean_verdict_code=AacaLeanVerdictCode.OK,
            epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            verified_formal_cert_digest=computed_digest,
            vanilla_gap=reported_gap,
            failure_reasons=(),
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
