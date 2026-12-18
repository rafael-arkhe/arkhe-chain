"""Cliente Python e codificador ABI para o contrato Arbitrum Stylus `StylusMetacognitiveGate`.

Garante paridade determinística bit-a-bit em aritmética inteira de ponto fixo (`FIXED_SCALE = 1_000_000`)
com o crate Rust `contracts/agievm/stylus-metacognitive-gate`, incluindo:
- Quantização de pesos (`i64` big-endian empacotado) e recomputação L2 exata via `math.isqrt`;
- Cálculo canônico de hashes de 32 bytes (SHA-512 truncado a 256 bits) com os mesmos domínios do contrato;
- Assinatura Ed25519 (RFC 8032) sobre o digest canônico da proposta;
- Codificação Solidity ABI stateless de `verifyTransitionInvariants(bytes32[3],address,bytes,uint64[4],uint64[5],uint64,bytes,bytes,bytes32,bytes)` (`0x246506f5`);
- Exportação de JSON compatível com os testes unitários Rust do contrato Stylus.

Guardrail de fronteira de hash:
- `stylus-metacognitive-gate` (`fixed_point.rs`) usa `CompactHash32` (`compute_weights_hash_fp`,
  SHA-512 truncado a 256 bits com domínio `arkhe:fp-weights:v1`).
- `SolidityL2NormVerifier.sol` no hub EVM usa `keccak256(weights_packed)` (`compute_evm_weights_keccak256`
  em `lifelong.py`). Nunca misture compromissos `CompactHash32` com `keccak256`.
"""

from __future__ import annotations

import hashlib
import json
import math
import struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib import request as urllib_request

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FIXED_SCALE: int = 1_000_000
ACAL_MIN_SEEDS: int = 20
ACAL_MAX_P_VALUE_FP: int = 50_000
ACAL_ABLATION_DOMAIN_TAG = b"ARKHE_ACAL_ABLATION_EVIDENCE_V1"
ACAL_SUPPORTED_LESION_TARGETS: frozenset[str] = frozenset(
    {"lesion_metacognition", "lesion_broadcast"}
)
_ZERO_BYTES32 = b"\x00" * 32

_KECCAK_RC: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1

WEIGHTS_HASH_DOMAIN = b"arkhe:fp-weights:v1"
SCOPE_HASH_DOMAIN = b"arkhe:stylus-gate:scope:v1"
PROPOSAL_SIGNING_DOMAIN = b"arkhe:stylus-gate:proposal:v1"
PROOF_HASH_DOMAIN = b"arkhe:stylus-gate:proof:v1"
TRANSITION_KEY_DOMAIN = b"arkhe:stylus-gate:transition:v1"

# Seletores Solidity ABI stateless de `IStylusMetacognitiveGate`:
# - verify(bytes32,bytes,bytes,bytes32) -> 0xc5f81822
# - verifyTransitionInvariants(bytes32[3],address,bytes,uint64[4],uint64[5],uint64,bytes,bytes,bytes32,bytes) -> 0x246506f5
# - verifyL2Delta(bytes32,bytes32,bytes,bytes) -> 0x0b6751ce
VERIFY_SELECTOR = bytes.fromhex("c5f81822")
VERIFY_TRANSITION_INVARIANTS_SELECTOR = bytes.fromhex("246506f5")
VERIFY_L2_DELTA_SELECTOR = bytes.fromhex("0b6751ce")
VERIFY_TRANSITION_INVARIANTS_SIGNATURE = (
    "verifyTransitionInvariants("
    "bytes32[3],address,bytes,uint64[4],uint64[5],uint64,bytes,bytes,bytes32,bytes)"
)

# Política padrão em ponto fixo (escala 1e6):
# (max_delta_norm_fp, max_budget_ratio_fp, max_forgetting_tolerance_fp, max_cumulative_delta_norm_fp, delta_tolerance_fp)
DEFAULT_STYLUS_POLICY_FP: tuple[int, int, int, int, int] = (
    5_000_000,
    800_000,
    150_000,
    10_000_000,
    1,
)
DEFAULT_POLICY_FP: tuple[int, int, int, int, int] = DEFAULT_STYLUS_POLICY_FP

STATUS_CODE_NAMES: dict[int, str] = {
    0: "AUTHORIZED_FOR_INTEGRATION",
    1: "REJECTED_INVALID_SIGNATURE",
    2: "REJECTED_UNAUTHORIZED_SIGNER",
    3: "REJECTED_INVALID_METRICS",
    4: "REJECTED_AUTHORITY_VIOLATION",
    5: "REJECTED_APPROVAL_REPLAY",
    6: "REJECTED_FALSIFIED_METRICS",
    7: "REJECTED_STALE_PREDECESSOR",
    8: "REJECTED_DELTA_NORM_VIOLATION",
    9: "REJECTED_BUDGET_EXHAUSTED",
    10: "REJECTED_CATASTROPHIC_FORGETTING_RISK",
    11: "REJECTED_CUMULATIVE_BUDGET_EXCEEDED",
    12: "REJECTED_MISSING_ABLATION_EVIDENCE",
    13: "REJECTED_ABLATION_NOT_SIGNIFICANT",
}


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) & _MASK64) | (val >> (64 - shift))


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )
        state[0] ^= rc


def _keccak256(data: bytes) -> bytes:
    """Calcula Keccak-256 padrão Ethereum/Solidity em Python puro (sem dependências externas)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def _abi_encode_int256(value: int) -> bytes:
    if value < -(1 << 255) or value >= (1 << 255):
        raise ValueError(f"Valor int256 fora da faixa: {value}")
    return int(value).to_bytes(32, "big", signed=True)


def _compact_hash32(*chunks: bytes) -> bytes:
    """Hash determinístico de 32 bytes (SHA-512 truncado a 256 bits), idêntico a `CompactHash32` em Rust."""
    hasher = hashlib.sha512()
    for chunk in chunks:
        hasher.update(chunk)
    return hasher.digest()[:32]


def quantize_scalar_fp(value: float, scale: int = FIXED_SCALE) -> int:
    """Converte um escalar real finito para inteiro em ponto fixo (`FIXED_SCALE`)."""
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"Escalar não finito não pode ser quantizado: {value!r}")
    return int(round(val * scale))


def quantize_non_negative_fp(value: float, scale: int = FIXED_SCALE) -> int:
    """Converte uma métrica não negativa para inteiro sem sinal `u64` em ponto fixo."""
    q = quantize_scalar_fp(value, scale=scale)
    if q < 0:
        raise ValueError(f"Métrica negativa inválida para ponto fixo u64: {value!r}")
    return q


def flatten_quantized_weights(
    weights: Mapping[str, Any] | Sequence[float] | np.ndarray,
    scale: int = FIXED_SCALE,
) -> list[int]:
    """Achata pesos (dicionário ordenado por chave ou sequência/array) para inteiros `i64` em ponto fixo."""
    values: list[int] = []
    if isinstance(weights, Mapping):
        for key in sorted(weights.keys()):
            arr = np.asarray(weights[key], dtype=float).ravel()
            for item in arr:
                values.append(quantize_scalar_fp(float(item), scale=scale))
    else:
        arr = np.asarray(weights, dtype=float).ravel()
        for item in arr:
            values.append(quantize_scalar_fp(float(item), scale=scale))
    if not values:
        raise ValueError("Vetor de pesos quantizados não pode ser vazio")
    return values


def pack_i64_be(values: Sequence[int]) -> bytes:
    """Empacota uma sequência de inteiros `i64` em bytes big-endian (8 bytes por elemento)."""
    if not values:
        raise ValueError("Sequência de pesos não pode ser vazia")
    return struct.pack(f">{len(values)}q", *values)


def recompute_l2_delta_fp(weights_before: Sequence[int], weights_after: Sequence[int]) -> int:
    """Recomputa a norma L2 inteira em ponto fixo (`floor(sqrt(sum((a - b)^2)))`), idêntica ao Rust."""
    if not weights_before or len(weights_before) != len(weights_after):
        raise ValueError("Vetores de pesos devem ser não vazios e ter o mesmo comprimento")
    sum_sq = sum((int(a) - int(b)) ** 2 for b, a in zip(weights_before, weights_after, strict=True))
    return math.isqrt(sum_sq)


def compute_scope_hash(scope: str) -> bytes:
    """Calcula o hash canônico de 32 bytes de um escopo (MG-6)."""
    return _compact_hash32(SCOPE_HASH_DOMAIN, scope.strip().encode("utf-8"))


def compute_weights_hash_fp(weights: Sequence[int]) -> bytes:
    """Calcula o hash canônico de 32 bytes de pesos quantizados em ponto fixo (MG-4)."""
    packed = pack_i64_be(weights)
    return _compact_hash32(WEIGHTS_HASH_DOMAIN, struct.pack(">Q", len(weights)), packed)


def derive_bytes32_id(label: str) -> bytes:
    """Deriva um identificador determinístico de 32 bytes a partir de uma string."""
    return _compact_hash32(b"arkhe:stylus-gate:id:v1", label.encode("utf-8"))


def normalize_address(address: str | bytes) -> bytes:
    """Normaliza um endereço EVM para exatamente 20 bytes."""
    if isinstance(address, bytes):
        raw = address
    else:
        cleaned = address[2:] if address.startswith(("0x", "0X")) else address
        raw = bytes.fromhex(cleaned)
    if len(raw) != 20:
        raise ValueError(f"Endereço EVM deve ter exatamente 20 bytes, recebido {len(raw)}")
    return raw


def compute_proposal_signing_digest(
    proposal_id: bytes,
    model_id_after: bytes,
    target_model_address: bytes,
    model_hash_before: bytes,
    model_hash_after: bytes,
    scope_hash: bytes,
    declared_delta_norm_fp: int,
    budget_ratio_fp: int,
    forgetting_estimate_fp: int,
    nonce: int,
) -> bytes:
    """Calcula o digest de 32 bytes assinado via Ed25519 pelo operador autorizado."""
    return _compact_hash32(
        PROPOSAL_SIGNING_DOMAIN,
        proposal_id,
        model_id_after,
        target_model_address,
        model_hash_before,
        model_hash_after,
        scope_hash,
        struct.pack(
            ">QQQQ",
            declared_delta_norm_fp,
            budget_ratio_fp,
            forgetting_estimate_fp,
            nonce,
        ),
    )


def _abi_pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + b"\x00" * (32 - rem)


def _abi_encode_uint256(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"Valor uint256 não pode ser negativo: {value}")
    return value.to_bytes(32, "big")


def _abi_encode_bytes(data: bytes) -> bytes:
    return _abi_encode_uint256(len(data)) + _abi_pad32(data)


def encode_verify_transition_invariants_calldata(
    *,
    proposal_id: bytes,
    model_id_after: bytes,
    model_hash_before: bytes,
    target_model_address: bytes,
    target_scope: bytes,
    declared_delta_norm_fp: int,
    budget_ratio_fp: int,
    forgetting_estimate_fp: int,
    nonce: int,
    policy_fp: Sequence[int] = DEFAULT_STYLUS_POLICY_FP,
    current_cumulative_delta_fp: int = 0,
    weights_before_packed: bytes,
    weights_after_packed: bytes,
    signer_pubkey: bytes,
    signature: bytes,
) -> bytes:
    """Codifica calldata Solidity ABI exata para `IStylusMetacognitiveGate.verifyTransitionInvariants(...)`."""
    for name, val, expected in (
        ("proposal_id", proposal_id, 32),
        ("model_id_after", model_id_after, 32),
        ("model_hash_before", model_hash_before, 32),
        ("target_model_address", target_model_address, 20),
        ("signer_pubkey", signer_pubkey, 32),
        ("signature", signature, 64),
    ):
        if len(val) != expected:
            raise ValueError(f"{name} deve ter {expected} bytes, recebido {len(val)}")
    if len(policy_fp) != 5:
        raise ValueError(
            f"policy_fp deve conter exatamente 5 elementos uint64, recebido {len(policy_fp)}"
        )

    # Head layout (19 words = 608 bytes):
    # [0..2]   bytes32[3] ids_and_predecessor     (3 words)
    # [3]      address target_model_address       (1 word)
    # [4]      offset target_scope                (1 word)
    # [5..8]   uint64[4] metrics_fp               (4 words)
    # [9..13]  uint64[5] policy_fp                (5 words)
    # [14]     uint64 current_cumulative_delta_fp (1 word)
    # [15]     offset weights_before_packed       (1 word)
    # [16]     offset weights_after_packed        (1 word)
    # [17]     bytes32 signer_pubkey              (1 word)
    # [18]     offset signature                   (1 word)
    head_size = 19 * 32

    enc_scope = _abi_encode_bytes(target_scope)
    enc_before = _abi_encode_bytes(weights_before_packed)
    enc_after = _abi_encode_bytes(weights_after_packed)
    enc_sig = _abi_encode_bytes(signature)

    off_scope = head_size
    off_before = off_scope + len(enc_scope)
    off_after = off_before + len(enc_before)
    off_sig = off_after + len(enc_after)

    head = b"".join(
        [
            proposal_id,
            model_id_after,
            model_hash_before,
            b"\x00" * 12 + target_model_address,
            _abi_encode_uint256(off_scope),
            _abi_encode_uint256(declared_delta_norm_fp),
            _abi_encode_uint256(budget_ratio_fp),
            _abi_encode_uint256(forgetting_estimate_fp),
            _abi_encode_uint256(nonce),
            *(_abi_encode_uint256(int(v)) for v in policy_fp),
            _abi_encode_uint256(int(current_cumulative_delta_fp)),
            _abi_encode_uint256(off_before),
            _abi_encode_uint256(off_after),
            signer_pubkey,
            _abi_encode_uint256(off_sig),
        ]
    )
    return (
        VERIFY_TRANSITION_INVARIANTS_SELECTOR + head + enc_scope + enc_before + enc_after + enc_sig
    )


def _load_ed25519_private_key(key: bytes | Ed25519PrivateKey) -> Ed25519PrivateKey:
    if isinstance(key, Ed25519PrivateKey):
        return key
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        return Ed25519PrivateKey.from_private_bytes(bytes(key))
    raise ValueError("Chave privada Ed25519 deve ser `Ed25519PrivateKey` ou semente de 32 bytes")


@dataclass(frozen=True)
class StylusTransitionPayload:
    """Proposta assinada em ponto fixo pronta para submissão ao contrato Stylus."""

    proposal_id: bytes
    model_id_after: bytes
    target_model_address: bytes
    target_scope: str
    model_hash_before: bytes
    model_hash_after: bytes
    declared_delta_norm_fp: int
    budget_ratio_fp: int
    forgetting_estimate_fp: int
    nonce: int
    weights_before: tuple[int, ...]
    weights_after: tuple[int, ...]
    signer_pubkey: bytes
    signature: bytes
    signing_digest: bytes

    def encode_calldata(
        self,
        *,
        policy_fp: Sequence[int] = DEFAULT_STYLUS_POLICY_FP,
        current_cumulative_delta_fp: int = 0,
    ) -> bytes:
        return encode_verify_transition_invariants_calldata(
            proposal_id=self.proposal_id,
            model_id_after=self.model_id_after,
            model_hash_before=self.model_hash_before,
            target_model_address=self.target_model_address,
            target_scope=self.target_scope.encode("utf-8"),
            declared_delta_norm_fp=self.declared_delta_norm_fp,
            budget_ratio_fp=self.budget_ratio_fp,
            forgetting_estimate_fp=self.forgetting_estimate_fp,
            nonce=self.nonce,
            policy_fp=policy_fp,
            current_cumulative_delta_fp=current_cumulative_delta_fp,
            weights_before_packed=pack_i64_be(self.weights_before),
            weights_after_packed=pack_i64_be(self.weights_after),
            signer_pubkey=self.signer_pubkey,
            signature=self.signature,
        )

    def to_rust_test_dict(self) -> dict[str, Any]:
        """Serializa no formato JSON consumido por `tests/gate_invariants.rs` no crate Stylus."""
        return {
            "proposal_id_hex": self.proposal_id.hex(),
            "model_id_after_hex": self.model_id_after.hex(),
            "target_model_address_hex": self.target_model_address.hex(),
            "target_scope": self.target_scope,
            "model_hash_before_hex": self.model_hash_before.hex(),
            "declared_delta_norm_fp": self.declared_delta_norm_fp,
            "budget_ratio_fp": self.budget_ratio_fp,
            "forgetting_estimate_fp": self.forgetting_estimate_fp,
            "nonce": self.nonce,
            "weights_before_fp": list(self.weights_before),
            "weights_after_fp": list(self.weights_after),
            "signer_pubkey_hex": self.signer_pubkey.hex(),
            "signature_hex": self.signature.hex(),
        }

    def to_rust_test_json(self) -> str:
        return json.dumps(self.to_rust_test_dict(), sort_keys=True)


@dataclass(frozen=True)
class StylusSubmissionResult:
    """Resultado retornado após submissão ao contrato `StylusMetacognitiveGate`."""

    approved: bool
    status_code: int
    status: str
    recomputed_delta_norm_fp: int
    model_hash_after_hex: str
    proof_hash_hex: str
    calldata_hex: str
    tx_hash: str | None = None


class StylusResponseIntegrityError(ValueError):
    """Erro fail-closed quando a resposta do coprocessador Stylus viola invariantes de integridade."""


class AcalAblationRejectedError(ValueError):
    """Erro fail-closed quando o recibo de ablação ACAL está ausente ou não separa estatisticamente."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code


@dataclass(frozen=True)
class AcalAblationEvidence:
    """Espelho canônico em ponto fixo (escala 1e6) de `IAcalAblationAttestor.AblationEvidence`.

    Disciplina epistêmica (tau): registra exclusivamente degradação funcional observada
    entre execução acoplada (`baseline`) e lesionada (`lesion_metacognition` ou `lesion_broadcast`).
    """

    benchmark_id: bytes
    baseline_anchor: bytes
    lesioned_anchor: bytes
    seed_count: int
    p_value_fp: int
    effect_size_fp: int
    lesion_degraded: bool


@dataclass(frozen=True)
class SignedAcalAblationReceipt:
    """Recibo assinado em Ed25519 de evidência pareada de ablação ACAL para promoção de modelo."""

    evidence: AcalAblationEvidence
    ablation_digest: bytes
    signature: bytes
    signer_pubkey: bytes
    lesion_target: str


def compute_ablation_digest(evidence: AcalAblationEvidence) -> bytes:
    """Reproduz exatamente `MetacognitiveGate.computeAblationDigest(AblationEvidence)` em Solidity."""
    for name, raw in (
        ("benchmark_id", evidence.benchmark_id),
        ("baseline_anchor", evidence.baseline_anchor),
        ("lesioned_anchor", evidence.lesioned_anchor),
    ):
        if len(raw) != 32:
            raise ValueError(f"{name} deve ter exatamente 32 bytes, recebido {len(raw)}")
    if not (0 <= evidence.seed_count <= 0xFFFF):
        raise ValueError(f"seed_count fora da faixa uint16: {evidence.seed_count}")
    if not (0 <= evidence.p_value_fp <= 0xFFFF_FFFF):
        raise ValueError(f"p_value_fp fora da faixa uint32: {evidence.p_value_fp}")
    if not (-(1 << 31) <= evidence.effect_size_fp < (1 << 31)):
        raise ValueError(f"effect_size_fp fora da faixa int32: {evidence.effect_size_fp}")

    domain_hash = _keccak256(ACAL_ABLATION_DOMAIN_TAG)
    encoded = b"".join(
        [
            domain_hash,
            evidence.benchmark_id,
            evidence.baseline_anchor,
            evidence.lesioned_anchor,
            _abi_encode_uint256(int(evidence.seed_count)),
            _abi_encode_uint256(int(evidence.p_value_fp)),
            _abi_encode_int256(int(evidence.effect_size_fp)),
            _abi_encode_uint256(1 if evidence.lesion_degraded else 0),
        ]
    )
    return _keccak256(encoded)


def build_signed_ablation_receipt_from_eval_report(
    report: Mapping[str, Any],
    signing_key: bytes | Ed25519PrivateKey,
    *,
    baseline_anchor: bytes | None = None,
    lesioned_anchor: bytes | None = None,
) -> SignedAcalAblationReceipt:
    """Constrói e assina um `SignedAcalAblationReceipt` a partir de `AcalCaseReport` (`arkhe-eval-worker.rs`)."""
    priv = _load_ed25519_private_key(signing_key)
    pubkey = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    case_id = str(report.get("case_id", "")).strip()
    if not case_id:
        raise AcalAblationRejectedError(
            "REJECTED_MISSING_ABLATION_EVIDENCE",
            "Relatório ACAL sem `case_id` válido",
        )
    lesion_target = str(report.get("lesion_target", "")).strip()
    seed_count = int(report.get("seed_count", 0))

    raw_p = report.get("p_value_upper_bound")
    if raw_p is None or not math.isfinite(float(raw_p)):
        p_value_fp = FIXED_SCALE
    else:
        p_value_fp = min(FIXED_SCALE, max(0, quantize_scalar_fp(float(raw_p))))

    coupled_mean = report.get("coupled_mean")
    lesioned_mean = report.get("lesioned_mean")
    if (
        coupled_mean is None
        or lesioned_mean is None
        or not math.isfinite(float(coupled_mean))
        or not math.isfinite(float(lesioned_mean))
    ):
        effect_size_fp = 0
        functional_degradation = False
    else:
        c_val = float(coupled_mean)
        l_val = float(lesioned_mean)
        if lesion_target == "lesion_metacognition":
            # Sob `lesion_metacognition`, o ruído efetivo aumenta (`lesioned_mean > coupled_mean`).
            diff = l_val - c_val
            effect_size_fp = quantize_scalar_fp(diff)
            functional_degradation = diff > 0.0
        elif lesion_target == "lesion_broadcast":
            # Sob `lesion_broadcast`, a confiança calibrada cai (`coupled_mean > lesioned_mean`).
            diff = c_val - l_val
            effect_size_fp = quantize_scalar_fp(diff)
            functional_degradation = diff > 0.0
        else:
            effect_size_fp = quantize_scalar_fp(c_val - l_val)
            functional_degradation = False

    fail_closed_triggered = bool(report.get("fail_closed_triggered", True))
    passed = bool(report.get("passed", False))
    lesion_degraded = (
        lesion_target in ACAL_SUPPORTED_LESION_TARGETS
        and functional_degradation
        and not fail_closed_triggered
        and passed
    )

    benchmark_id = _keccak256(case_id.encode("utf-8"))
    b_anchor = (
        baseline_anchor
        if baseline_anchor is not None
        else _keccak256(f"acal:baseline:{case_id}:{coupled_mean!r}:{seed_count}".encode())
    )
    l_anchor = (
        lesioned_anchor
        if lesioned_anchor is not None
        else _keccak256(
            f"acal:lesioned:{case_id}:{lesion_target}:{lesioned_mean!r}:{seed_count}".encode()
        )
    )

    evidence = AcalAblationEvidence(
        benchmark_id=benchmark_id,
        baseline_anchor=b_anchor,
        lesioned_anchor=l_anchor,
        seed_count=seed_count,
        p_value_fp=p_value_fp,
        effect_size_fp=effect_size_fp,
        lesion_degraded=lesion_degraded,
    )
    digest = compute_ablation_digest(evidence)
    signature = priv.sign(digest)
    return SignedAcalAblationReceipt(
        evidence=evidence,
        ablation_digest=digest,
        signature=signature,
        signer_pubkey=pubkey,
        lesion_target=lesion_target,
    )


def verify_ablation_receipt(
    receipt: SignedAcalAblationReceipt | None,
    *,
    authorized_pubkeys: Sequence[bytes] | None = None,
) -> tuple[bool, str]:
    """Valida em modo fail-closed um `SignedAcalAblationReceipt` em paridade com `MetacognitiveGate.sol`."""
    if receipt is None:
        return False, "REJECTED_MISSING_ABLATION_EVIDENCE"

    ev = receipt.evidence
    if (
        len(ev.benchmark_id) != 32
        or ev.benchmark_id == _ZERO_BYTES32
        or len(ev.baseline_anchor) != 32
        or ev.baseline_anchor == _ZERO_BYTES32
        or len(ev.lesioned_anchor) != 32
        or ev.lesioned_anchor == _ZERO_BYTES32
        or len(receipt.ablation_digest) != 32
        or receipt.ablation_digest == _ZERO_BYTES32
        or len(receipt.signature) == 0
        or len(receipt.signer_pubkey) == 0
    ):
        return False, "REJECTED_MISSING_ABLATION_EVIDENCE"

    expected_digest = compute_ablation_digest(ev)
    if receipt.ablation_digest != expected_digest:
        return False, "REJECTED_MISSING_ABLATION_EVIDENCE"

    if len(receipt.signer_pubkey) != 32:
        return False, "REJECTED_UNAUTHORIZED_SIGNER"
    if authorized_pubkeys is not None and receipt.signer_pubkey not in authorized_pubkeys:
        return False, "REJECTED_UNAUTHORIZED_SIGNER"
    if len(receipt.signature) != 64:
        return False, "REJECTED_INVALID_SIGNATURE"

    try:
        Ed25519PublicKey.from_public_bytes(receipt.signer_pubkey).verify(
            receipt.signature, receipt.ablation_digest
        )
    except (InvalidSignature, ValueError):
        return False, "REJECTED_INVALID_SIGNATURE"

    if (
        ev.seed_count < ACAL_MIN_SEEDS
        or ev.p_value_fp >= ACAL_MAX_P_VALUE_FP
        or not ev.lesion_degraded
        or ev.baseline_anchor == ev.lesioned_anchor
        or ev.effect_size_fp == 0
    ):
        return False, "REJECTED_ABLATION_NOT_SIGNIFICANT"

    return True, "AUTHORIZED_FOR_INTEGRATION"


def validate_stylus_submission_result(
    payload: StylusTransitionPayload,
    result: StylusSubmissionResult,
    policy_fp: Sequence[int] = DEFAULT_STYLUS_POLICY_FP,
) -> StylusSubmissionResult:
    """Valida a resposta do coprocessador Stylus contra o payload assinado e a política em ponto fixo."""
    if not isinstance(result, StylusSubmissionResult):
        raise StylusResponseIntegrityError(
            f"Resposta Stylus inválida: esperado StylusSubmissionResult, recebido {type(result).__name__}"
        )
    if len(policy_fp) != 5:
        raise ValueError(
            f"policy_fp deve conter exatamente 5 elementos uint64, recebido {len(policy_fp)}"
        )
    if not isinstance(result.approved, bool):
        raise StylusResponseIntegrityError(
            f"Campo `approved` não booleano na resposta Stylus: {result.approved!r}"
        )
    if (
        not isinstance(result.status_code, int)
        or isinstance(result.status_code, bool)
        or not (0 <= result.status_code <= 0xFF)
    ):
        raise StylusResponseIntegrityError(
            f"Campo `status_code` fora da faixa uint8 na resposta Stylus: {result.status_code!r}"
        )
    if (
        not isinstance(result.recomputed_delta_norm_fp, int)
        or isinstance(result.recomputed_delta_norm_fp, bool)
        or not (0 <= result.recomputed_delta_norm_fp <= 0xFFFF_FFFF_FFFF_FFFF)
    ):
        raise StylusResponseIntegrityError(
            "Campo `recomputed_delta_norm_fp` fora da faixa uint64 na resposta Stylus: "
            f"{result.recomputed_delta_norm_fp!r}"
        )

    if not result.approved:
        if result.status_code == 0 or result.status == STATUS_CODE_NAMES[0]:
            raise StylusResponseIntegrityError(
                "Resposta Stylus contraditória: `approved=False` com "
                f"status_code={result.status_code} e status={result.status!r}"
            )
        return result

    if result.status_code != 0:
        raise StylusResponseIntegrityError(
            "Resposta Stylus contraditória: `approved=True` exige `status_code == 0`, "
            f"recebido {result.status_code} ({result.status!r})"
        )
    if result.status != STATUS_CODE_NAMES[0]:
        raise StylusResponseIntegrityError(
            "Resposta Stylus contraditória: `approved=True` exige "
            f"`status == {STATUS_CODE_NAMES[0]!r}`, recebido {result.status!r}"
        )

    expected_model_hash_after = payload.model_hash_after.hex()
    if (
        not isinstance(result.model_hash_after_hex, str)
        or result.model_hash_after_hex.lower() != expected_model_hash_after
    ):
        raise StylusResponseIntegrityError(
            "Divergência em `model_hash_after` retornado pelo Stylus: "
            f"esperado {expected_model_hash_after}, recebido {result.model_hash_after_hex!r}"
        )

    expected_signing_digest = payload.signing_digest.hex()
    if (
        not isinstance(result.proof_hash_hex, str)
        or result.proof_hash_hex.lower() != expected_signing_digest
    ):
        raise StylusResponseIntegrityError(
            "Divergência em `signing_digest` (`proof_hash_hex`) retornado pelo Stylus: "
            f"esperado {expected_signing_digest}, recebido {result.proof_hash_hex!r}"
        )

    max_delta_norm_fp = int(policy_fp[0])
    delta_tolerance_fp = int(policy_fp[4])
    delta_diff = abs(result.recomputed_delta_norm_fp - payload.declared_delta_norm_fp)
    if delta_diff > delta_tolerance_fp:
        raise StylusResponseIntegrityError(
            "Norma L2 recomputada pelo Stylus fora da tolerância declarada: "
            f"recomputed={result.recomputed_delta_norm_fp}, "
            f"declared={payload.declared_delta_norm_fp}, tolerance={delta_tolerance_fp}"
        )
    if result.recomputed_delta_norm_fp > max_delta_norm_fp:
        raise StylusResponseIntegrityError(
            "Norma L2 recomputada pelo Stylus excede o teto da política: "
            f"recomputed={result.recomputed_delta_norm_fp}, max_delta_norm_fp={max_delta_norm_fp}"
        )

    return result


def build_signed_stylus_transition(
    *,
    proposal_id: str | bytes,
    model_id_after: str | bytes,
    target_model_address: str | bytes,
    target_scope: str,
    weights_before: Mapping[str, Any] | Sequence[float] | np.ndarray,
    weights_after: Mapping[str, Any] | Sequence[float] | np.ndarray,
    budget_ratio: float,
    forgetting_estimate: float,
    nonce: int,
    signing_key: bytes | Ed25519PrivateKey,
) -> StylusTransitionPayload:
    """Constrói e assina via Ed25519 uma proposta determinística em ponto fixo para o Stylus gate."""
    priv = _load_ed25519_private_key(signing_key)
    pubkey = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    pid = proposal_id if isinstance(proposal_id, bytes) else derive_bytes32_id(proposal_id)
    mid = model_id_after if isinstance(model_id_after, bytes) else derive_bytes32_id(model_id_after)
    addr = normalize_address(target_model_address)

    q_before = flatten_quantized_weights(weights_before)
    q_after = flatten_quantized_weights(weights_after)
    delta_fp = recompute_l2_delta_fp(q_before, q_after)
    budget_fp = quantize_non_negative_fp(budget_ratio)
    forgetting_fp = quantize_non_negative_fp(forgetting_estimate)

    hash_before = compute_weights_hash_fp(q_before)
    hash_after = compute_weights_hash_fp(q_after)
    scope_hash = compute_scope_hash(target_scope)

    digest = compute_proposal_signing_digest(
        proposal_id=pid,
        model_id_after=mid,
        target_model_address=addr,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        scope_hash=scope_hash,
        declared_delta_norm_fp=delta_fp,
        budget_ratio_fp=budget_fp,
        forgetting_estimate_fp=forgetting_fp,
        nonce=int(nonce),
    )
    signature = priv.sign(digest)

    return StylusTransitionPayload(
        proposal_id=pid,
        model_id_after=mid,
        target_model_address=addr,
        target_scope=target_scope,
        model_hash_before=hash_before,
        model_hash_after=hash_after,
        declared_delta_norm_fp=delta_fp,
        budget_ratio_fp=budget_fp,
        forgetting_estimate_fp=forgetting_fp,
        nonce=int(nonce),
        weights_before=tuple(q_before),
        weights_after=tuple(q_after),
        signer_pubkey=pubkey,
        signature=signature,
        signing_digest=digest,
    )


def decode_verify_transition_invariants_return(
    raw_return: bytes,
) -> tuple[bool, int, int, bytes, bytes]:
    """Decodifica o retorno ABI `(bool, uint8, uint64, bytes32, bytes32)` de `verifyTransitionInvariants`."""
    expected_len = 5 * 32
    if len(raw_return) != expected_len:
        raise StylusResponseIntegrityError(
            "Retorno ABI de verifyTransitionInvariants com comprimento inválido: "
            f"esperado {expected_len} bytes, recebido {len(raw_return)} bytes"
        )
    approved_word = int.from_bytes(raw_return[0:32], "big")
    if approved_word not in (0, 1):
        raise StylusResponseIntegrityError(
            f"Palavra `bool` não canônica no retorno ABI de verifyTransitionInvariants: {approved_word}"
        )
    approved = approved_word == 1
    status_code = int.from_bytes(raw_return[32:64], "big")
    if status_code > 0xFF:
        raise StylusResponseIntegrityError(
            f"Palavra `uint8` fora da faixa no retorno ABI de verifyTransitionInvariants: {status_code}"
        )
    recomputed_delta_fp = int.from_bytes(raw_return[64:96], "big")
    if recomputed_delta_fp > 0xFFFF_FFFF_FFFF_FFFF:
        raise StylusResponseIntegrityError(
            "Palavra `uint64` fora da faixa no retorno ABI de verifyTransitionInvariants: "
            f"{recomputed_delta_fp}"
        )
    model_hash_after = raw_return[96:128]
    signing_digest = raw_return[128:160]
    return approved, status_code, recomputed_delta_fp, model_hash_after, signing_digest


StylusTransport = Callable[[str, bytes, StylusTransitionPayload], StylusSubmissionResult]


class StylusGateClient:
    """Cliente stateless de verificação pré-flight para `StylusMetacognitiveGate` via `eth_call`."""

    def __init__(
        self,
        contract_address: str,
        transport: StylusTransport | None = None,
        rpc_url: str | None = None,
        timeout_secs: float = 10.0,
        policy_fp: Sequence[int] = DEFAULT_STYLUS_POLICY_FP,
    ):
        normalize_address(contract_address)
        if len(policy_fp) != 5:
            raise ValueError("policy_fp deve conter exatamente 5 limiares uint64")
        self.contract_address = contract_address
        self.transport = transport
        self.rpc_url = rpc_url
        self.timeout_secs = timeout_secs
        self.policy_fp = tuple(int(v) for v in policy_fp)
        if self.transport is None and self.rpc_url is None:
            raise ValueError("Informe `transport` ou `rpc_url` para instanciar StylusGateClient")

    def verify_transition_invariants(
        self,
        payload: StylusTransitionPayload,
        *,
        policy_fp: Sequence[int] | None = None,
        current_cumulative_delta_fp: int = 0,
    ) -> StylusSubmissionResult:
        """Codifica calldata stateless `verifyTransitionInvariants` (`0x246506f5`) e invoca o coprocessador Stylus."""
        effective_policy = self.policy_fp if policy_fp is None else policy_fp
        calldata = payload.encode_calldata(
            policy_fp=effective_policy,
            current_cumulative_delta_fp=current_cumulative_delta_fp,
        )
        if self.transport is not None:
            result = self.transport(self.contract_address, calldata, payload)
        else:
            result = self._eth_call_verify_invariants(calldata)
        return validate_stylus_submission_result(payload, result, effective_policy)

    def submit_transition(
        self,
        payload: StylusTransitionPayload,
        *,
        policy_fp: Sequence[int] | None = None,
        current_cumulative_delta_fp: int = 0,
    ) -> StylusSubmissionResult:
        """Alias compatível para `verify_transition_invariants` no coprocessador stateless."""
        return self.verify_transition_invariants(
            payload,
            policy_fp=policy_fp,
            current_cumulative_delta_fp=current_cumulative_delta_fp,
        )

    def verify_promotion_with_ablation(
        self,
        payload: StylusTransitionPayload,
        ablation_receipt: SignedAcalAblationReceipt | None,
        *,
        authorized_pubkeys: Sequence[bytes] | None = None,
        policy_fp: Sequence[int] | None = None,
        current_cumulative_delta_fp: int = 0,
    ) -> StylusSubmissionResult:
        """Valida em modo fail-closed o recibo assinado de ablação ACAL antes de autorizar promoção."""
        valid, reason = verify_ablation_receipt(
            ablation_receipt, authorized_pubkeys=authorized_pubkeys
        )
        if not valid:
            raise AcalAblationRejectedError(
                reason,
                "Promoção bloqueada fail-closed: recibo de ablação pareada ACAL inválido ou não significativo",
            )
        return self.verify_transition_invariants(
            payload,
            policy_fp=policy_fp,
            current_cumulative_delta_fp=current_cumulative_delta_fp,
        )

    def _eth_call_verify_invariants(self, calldata: bytes) -> StylusSubmissionResult:
        assert self.rpc_url is not None
        rpc_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [{"to": self.contract_address, "data": "0x" + calldata.hex()}, "latest"],
            }
        ).encode("utf-8")
        req = urllib_request.Request(
            self.rpc_url,
            data=rpc_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib_request.urlopen(req, timeout=self.timeout_secs) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        if "error" in parsed:
            raise RuntimeError(f"Erro RPC ao invocar StylusMetacognitiveGate: {parsed['error']}")
        if "result" not in parsed or not isinstance(parsed["result"], str):
            raise StylusResponseIntegrityError(
                "Resposta JSON-RPC de eth_call sem campo `result` hexadecimal válido"
            )
        result_hex = parsed["result"]
        try:
            raw = bytes.fromhex(result_hex[2:] if result_hex.startswith("0x") else result_hex)
        except ValueError as exc:
            raise StylusResponseIntegrityError(
                f"Resposta JSON-RPC de eth_call com payload hexadecimal inválido: {result_hex!r}"
            ) from exc
        approved, status_code, delta_fp, model_hash_after, signing_digest = (
            decode_verify_transition_invariants_return(raw)
        )
        return StylusSubmissionResult(
            approved=approved,
            status_code=status_code,
            status=STATUS_CODE_NAMES.get(status_code, "REJECTED_UNKNOWN"),
            recomputed_delta_norm_fp=delta_fp,
            model_hash_after_hex=model_hash_after.hex(),
            proof_hash_hex=signing_digest.hex(),
            calldata_hex="0x" + calldata.hex(),
        )
