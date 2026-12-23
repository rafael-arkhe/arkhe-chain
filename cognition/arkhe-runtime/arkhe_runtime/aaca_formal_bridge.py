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
- `epistemic_state` é derivado exclusivamente do artefato validado (Seam S4 / AACA-I9).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Protocol, runtime_checkable

AACA_FORMAL_BRIDGE_SCHEMA_VERSION: str = "arkhe.aaca-formal-bridge.v1"
AACA_FORMAL_CERT_DOMAIN: bytes = b"ARKHE:AACA:FORMAL-CERT:v1\x00"
AACA_LEAN_MODULE_CANONICAL: str = "AacaFormalVerification"

AACA_FIXED_POINT_SCALE: int = 1_000_000
AACA_MAX_SAFE_FIXED_U64: int = 1_000_000_000_000
AACA_VANILLA_GAP_TOLERANCE: float = 1e-6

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


class AacaEpistemicState(str, Enum):
    """Estado epistêmico derivado de artefato (AACA-I9 / Seam S4)."""

    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"
    EMPIRICALLY_MEASURED = "EMPIRICALLY_MEASURED"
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
    """Certificado correspondente a `AttentionAbstractEnvelope` em Lean 4."""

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
    """Certificado correspondente a `RlPolicySafetyBound` em Lean 4."""

    kernel_sum: float
    safety_floor: float
    discount_factor: float
    expected_step_safety: float
    horizon_steps: int
    discounted_safety_bound: float


@dataclass(frozen=True)
class AacaFormalCertificate:
    """Artefato formal completo do Plano C (Seam S2: `property_id`, `assumptions`, `artifact_hash`)."""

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
      certificado formal Lean 4 verificado.
    """

    clean_metric: float
    robust_metric: float
    vanilla_gap: float | None
    verified_formal_cert_digest: str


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
