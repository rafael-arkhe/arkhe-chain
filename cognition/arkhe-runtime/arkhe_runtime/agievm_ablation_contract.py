"""Contrato de interface ACAL pré-registrado para o portão de ablação off-chain do AGIEVM.

Define os tipos imutáveis (`AblationVerdict`, `SignedAblationVerdict`, `PairedAblationSample`,
`WormGraphCheckpointPayload`) e os protocolos (`AblationContract`, `AblationTarget`,
`WormGraphCheckpointAnchorer`) que governam a falsificação pareada (`coupled` vs `lesioned`)
antes da emissão de qualquer assinatura Ed25519 para `MetacognitiveGate` / `StylusMetacognitiveGate`.

Disciplina epistêmica (`τ`):
- `DERIVADO`: separação estatística verificada em simulação determinística em memória.
- `CONFIRMADO`: separação verificada com atestação de hardware/runtime on-chain.
- `REPORTADO`, `HIPÓTESE` e `NÃO ENCONTRADO` são bloqueados em modo fail-closed na emissão
  de assinaturas de promoção.
"""

from __future__ import annotations

import hashlib
import math
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MIN_PAIRED_SEEDS: int = 20
MAX_WELCH_P_VALUE: float = 0.05
VERDICT_FIXED_SCALE: int = 1_000_000

ALLOWED_TAU_STATUSES: tuple[str, ...] = (
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
)
PASSING_TAU_STATUSES: tuple[str, ...] = ("CONFIRMADO", "DERIVADO")

ZERO_BYTES32: bytes = b"\x00" * 32

ABLATION_VERDICT_DOMAIN: bytes = b"arkhe:agievm:acal-verdict:v1"
ABLATION_PROFILE_DIGEST_DOMAIN: bytes = b"arkhe:agievm:acal-profile-digest:v1"
ABLATION_MMR_LEAF_DOMAIN: bytes = b"arkhe:agievm:acal-mmr-leaf:v1"


class AblationGateRejectedError(ValueError):
    """Erro fail-closed disparado quando o portão ACAL bloqueia a emissão da assinatura Ed25519."""


def _is_valid_bytes32(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == 32 and value != ZERO_BYTES32


def _quantize_signed_fp(value: float, scale: int = VERDICT_FIXED_SCALE) -> int:
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"Métrica estatística não finita não pode ser serializada: {value!r}")
    return int(round(val * scale))


def _quantize_unsigned_fp(value: float, scale: int = VERDICT_FIXED_SCALE) -> int:
    q = _quantize_signed_fp(value, scale=scale)
    if q < 0:
        raise ValueError(f"Métrica não negativa inválida para ponto fixo: {value!r}")
    return q


@dataclass(frozen=True)
class PairedAblationSample:
    """Par determinístico de execução (`coupled` vs `lesioned`) para uma única semente."""

    seed: int
    coupled_score: float
    lesioned_score: float
    coupled_receipt_hash: bytes
    lesioned_receipt_hash: bytes


@dataclass(frozen=True)
class AblationVerdict:
    """Veredito pré-registrado de ablação ACAL com estatística de Welch, raízes MMR e status `τ`."""

    protocol_id: str
    lesion_target: str
    seed_count: int
    welch_t_statistic: float
    welch_df: float
    welch_p_value: float
    coupled_mean: float
    lesioned_mean: float
    coupled_mmr_root: bytes
    lesioned_mmr_root: bytes
    tau_status: str
    passed: bool
    reason: str
    profile_digest: bytes

    def is_valid_for_signing(
        self,
        *,
        min_seeds: int = MIN_PAIRED_SEEDS,
        max_p_value: float = MAX_WELCH_P_VALUE,
    ) -> bool:
        """Valida em modo fail-closed se o veredito autoriza assinatura Ed25519 para promoção."""
        if not isinstance(self.passed, bool) or not self.passed:
            return False
        if isinstance(self.seed_count, bool) or not isinstance(self.seed_count, int):
            return False
        if self.seed_count < max(MIN_PAIRED_SEEDS, int(min_seeds)):
            return False
        if not (
            isinstance(self.welch_p_value, (int, float))
            and not isinstance(self.welch_p_value, bool)
            and math.isfinite(float(self.welch_p_value))
            and 0.0 <= float(self.welch_p_value) < min(MAX_WELCH_P_VALUE, float(max_p_value))
        ):
            return False
        if not (
            math.isfinite(float(self.welch_t_statistic))
            and math.isfinite(float(self.welch_df))
            and float(self.welch_df) > 0.0
            and math.isfinite(float(self.coupled_mean))
            and math.isfinite(float(self.lesioned_mean))
        ):
            return False
        if self.tau_status not in PASSING_TAU_STATUSES:
            return False
        if not _is_valid_bytes32(self.coupled_mmr_root):
            return False
        if not _is_valid_bytes32(self.lesioned_mmr_root):
            return False
        if self.coupled_mmr_root == self.lesioned_mmr_root:
            return False
        if not _is_valid_bytes32(self.profile_digest):
            return False
        return bool(self.protocol_id.strip() and self.lesion_target.strip())

    def signing_digest(self) -> bytes:
        """Calcula o digest determinístico de 32 bytes (SHA-512 truncado a 256 bits) do veredito."""
        if self.tau_status not in ALLOWED_TAU_STATUSES:
            raise ValueError(f"Status epistêmico τ inválido: {self.tau_status!r}")
        if not isinstance(self.coupled_mmr_root, bytes) or len(self.coupled_mmr_root) != 32:
            raise ValueError("coupled_mmr_root deve ter exatamente 32 bytes")
        if not isinstance(self.lesioned_mmr_root, bytes) or len(self.lesioned_mmr_root) != 32:
            raise ValueError("lesioned_mmr_root deve ter exatamente 32 bytes")
        if not isinstance(self.profile_digest, bytes) or len(self.profile_digest) != 32:
            raise ValueError("profile_digest deve ter exatamente 32 bytes")
        if isinstance(self.seed_count, bool) or self.seed_count < 0:
            raise ValueError(f"seed_count inválido: {self.seed_count!r}")

        hasher = hashlib.sha512()
        hasher.update(ABLATION_VERDICT_DOMAIN)
        hasher.update(self.protocol_id.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(self.lesion_target.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(self.tau_status.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(
            struct.pack(
                ">QqQQqq?",
                self.seed_count,
                _quantize_signed_fp(self.welch_t_statistic),
                _quantize_unsigned_fp(self.welch_df),
                _quantize_unsigned_fp(self.welch_p_value),
                _quantize_signed_fp(self.coupled_mean),
                _quantize_signed_fp(self.lesioned_mean),
                bool(self.passed),
            )
        )
        hasher.update(self.coupled_mmr_root)
        hasher.update(self.lesioned_mmr_root)
        hasher.update(self.profile_digest)
        return hasher.digest()[:32]


@dataclass(frozen=True)
class SignedAblationVerdict:
    """Relatório ACAL assinado via Ed25519 exigido antes da emissão de propostas ao AGIEVM."""

    verdict: AblationVerdict
    signer_pubkey: bytes
    signature: bytes


@dataclass(frozen=True)
class WormGraphCheckpointPayload:
    """Payload de 8 campos compatível com `WormGraphReceiptAnchor.anchorCheckpoint`."""

    tenant_id_hash: bytes
    stream_id_hash: bytes
    leaf_count: int
    mmr_size: int
    checkpoint_mmr_root: bytes
    profile_digest: bytes
    covered_up_to: bytes
    action_gate_receipt_hash: bytes


@runtime_checkable
class AblationTarget(Protocol):
    """Alvo ablatável que expõe execução determinística por semente e gancho explícito de lesão."""

    def run_trial(self, seed: int) -> tuple[float, bytes]:
        """Executa uma tentativa determinística para `seed` e retorna `(score, receipt_hash_32b)`."""
        ...

    def lesion(self) -> bool:
        """Aplica a lesão funcional no alvo; retorna `False` se a lesão for no-op."""
        ...


@runtime_checkable
class AblationContract(Protocol):
    """Contrato pré-registrado de ablação ACAL com `n >= 20` seeds e limiar Welch `p < 0.05`."""

    min_seeds: int
    max_p_value: float

    def evaluate_paired_ablation(
        self,
        *,
        seeds: Sequence[int] | None = None,
    ) -> AblationVerdict:
        """Executa a avaliação pareada `coupled` vs `lesioned` e emite `AblationVerdict`."""
        ...

    def sign_verdict(
        self,
        verdict: AblationVerdict,
        signing_key: bytes | Ed25519PrivateKey,
    ) -> SignedAblationVerdict:
        """Assina o `AblationVerdict` via Ed25519 para consumo pelo portão off-chain."""
        ...


@runtime_checkable
class WormGraphCheckpointAnchorer(Protocol):
    """Contrato de ancoragem de `profileDigest` e raiz MMR no `WormGraphReceiptAnchor`."""

    def anchor_checkpoint(self, checkpoint: WormGraphCheckpointPayload) -> str | None:
        """Ancora o checkpoint de ablação e retorna o hash da transação/recibo (ou `None`)."""
        ...
