"""Encoder trained by the cycle, with elastic consolidation.

The latent is a two-dimensional code of four telemetry channels. One step does
three things, in this order:

1. Refit the reward head by ridge least squares, 1e-4, from current features
   to the scalar cycle reward. That reward is saturation relief on CPU and
   latency, minus the ethics penalty divided by 100. Connections and memory
   are not in the scalar.
2. Refit the next-state head the same way onto the body's next four-vector.
3. Propose an encoder step on W1, b1, W2, b2. The gradient is
   reward_weight * 1/2 (prediction - reward)^2
   plus (next_weight / 4) * 1/2 ||next prediction - next vector||^2,
   with reward_weight 1 and next_weight 0.25, plus the elastic term
   (ewc_lambda / 2) * fisher * (weight - reference)^2, ewc_lambda 12.
   The heads are outside that step. The gate may reject it. There is no
   invariance penalty on connections or memory.
"""

from __future__ import annotations

import hmac
import json
import math
import struct
import unicodedata
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable
from urllib import request as urllib_request

import numpy as np
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from arkhe_runtime.agievm_ablation_contract import (
    AblationContract,
    AblationGateRejectedError,
    SignedAblationVerdict,
    WormGraphCheckpointAnchorer,
)
from arkhe_runtime.attestation_bridge import (
    DEFAULT_MODEL_ADDRESS,
    GateTransitionAttestation,
    SidecarEd25519Attester,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.gate import (
    AuthorityProvider,
    GateProfile,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
)
from arkhe_runtime.http_egress import fetch_bounded_json
from arkhe_runtime.perception import l2_normalize
from arkhe_runtime.stylus_gate import (
    PreregisteredAblationGate,
    SelfModelAblationTarget,
    StylusGateClient,
    StylusResponseIntegrityError,
    StylusSubmissionResult,
    StylusTransitionPayload,
    build_signed_stylus_transition,
)

_ENCODER = ("W1", "b1", "W2", "b2")
FIXED_POINT_SCALE = 1_000_000
METACOGNITIVE_GATE_DOMAIN_TAG = b"ARKHE_METACOGNITIVE_GATE_V1"
EVALUATE_AND_REGISTER_SIGNATURE = (
    "evaluateAndRegister("
    "(bytes32,bytes32,address,bytes32,bytes32,uint256,uint256,uint256,uint256,string,bytes,bytes),"
    "bytes,bytes)"
)
EVALUATE_AND_REGISTER_SELECTOR = bytes.fromhex("79d454c4")


def _keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 digest (32 bytes) with pure-Python fallback."""
    try:
        from eth_hash.auto import keccak  # type: ignore[import-not-found]

        return bytes(keccak(data))
    except Exception:
        pass
    try:
        from Crypto.Hash import keccak as pycrypto_keccak  # type: ignore[import-not-found]

        return pycrypto_keccak.new(digest_bits=256, data=data).digest()
    except Exception:
        pass
    return _keccak256_pure(data)


_KECCAK_RC = (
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
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y] & _MASK64) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def _keccak256_pure(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def quantize_fixed_point(value: float, scale: int = FIXED_POINT_SCALE) -> int:
    """Quantize a finite non-negative float into MetacognitiveGate.sol fixed-point uint256."""
    if isinstance(value, bool) or not math.isfinite(float(value)):
        raise ValueError(f"metric must be a finite real number, got {value!r}")
    fval = float(value)
    if fval < 0.0:
        raise ValueError(f"metric must be non-negative, got {value!r}")
    return int(round(fval * scale))


def pack_evm_weights_i64_be(
    weights: Mapping[str, Any] | Sequence[float] | np.ndarray,
    scale: int = FIXED_POINT_SCALE,
) -> bytes:
    """Empacota pesos quantizados em `int64` big-endian (8 bytes/elemento) para `SolidityL2NormVerifier.sol`.

    Guardrail de fronteira de hash:
    - Para o hub EVM (`MetacognitiveGate.sol` + `SolidityL2NormVerifier.sol`), use
      `compute_evm_weights_keccak256(pack_evm_weights_i64_be(weights))`.
    - Para o coprocessador Stylus (`stylus-metacognitive-gate`), use `compute_weights_hash_fp`
      em `stylus_gate.py` (`CompactHash32`). Nunca misture os dois compromissos.
    """
    values: list[int] = []
    if isinstance(weights, Mapping):
        for key in sorted(weights.keys()):
            arr = np.asarray(weights[key], dtype=float).ravel()
            for item in arr:
                val = float(item)
                if not math.isfinite(val):
                    raise ValueError(f"peso não finito não pode ser quantizado: {item!r}")
                values.append(int(round(val * scale)))
    else:
        arr = np.asarray(weights, dtype=float).ravel()
        for item in arr:
            val = float(item)
            if not math.isfinite(val):
                raise ValueError(f"peso não finito não pode ser quantizado: {item!r}")
            values.append(int(round(val * scale)))
    if not values:
        raise ValueError("vetor de pesos quantizados não pode ser vazio")
    return struct.pack(f">{len(values)}q", *values)


def compute_evm_weights_keccak256(weights_packed: bytes) -> bytes:
    """Calcula o compromisso `keccak256(weights_packed)` exigido por `SolidityL2NormVerifier.sol`."""
    if not weights_packed or (len(weights_packed) % 8) != 0:
        raise ValueError(
            "weights_packed deve ser não vazio e múltiplo de 8 bytes (int64 big-endian)"
        )
    return _keccak256(weights_packed)


def recompute_evm_l2_delta_fp(weights_before_packed: bytes, weights_after_packed: bytes) -> int:
    """Recomputa a norma L2 inteira em ponto fixo idêntica a `SolidityL2NormVerifier.verifyL2Delta`."""
    if (
        not weights_before_packed
        or len(weights_before_packed) != len(weights_after_packed)
        or (len(weights_before_packed) % 8) != 0
    ):
        raise ValueError("buffers de pesos devem ser não vazios, iguais e múltiplos de 8 bytes")
    count = len(weights_before_packed) // 8
    before_vals = struct.unpack(f">{count}q", weights_before_packed)
    after_vals = struct.unpack(f">{count}q", weights_after_packed)
    sum_sq = sum((a - b) ** 2 for b, a in zip(before_vals, after_vals, strict=True))
    return math.isqrt(sum_sq)


def _require_finite_float(value: Any, *, field_name: str) -> float:
    """Valida escalar numérico finito em modo fail-closed, rejeitando `bool` e `NaN`/`±Inf`."""
    if isinstance(value, (bool, np.bool_)):
        raise ValueError(f"{field_name} não pode ser bool (recebido: {value!r})")
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})") from exc
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})")
    return numeric


def _require_positive_int(value: Any, *, field_name: str) -> int:
    """Valida inteiro estritamente positivo em modo fail-closed, rejeitando `bool`."""
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, int) or value <= 0:
        raise ValueError(
            f"{field_name} deve ser inteiro estritamente positivo (recebido: {value!r})"
        )
    return value


def _normalize_address(addr: str) -> bytes:
    if not isinstance(addr, str):
        raise ValueError("address must be a hex string")
    raw = addr[2:] if addr.startswith(("0x", "0X")) else addr
    if not is_strict_hex(raw, expected_len=40, lowercase_only=False):
        raise ValueError(f"EVM address must be 20 bytes (40 strict hex chars), got {addr!r}")
    addr_bytes = bytes.fromhex(raw)
    if len(addr_bytes) != 20:
        raise ValueError(f"EVM address must be 20 bytes, got {len(addr_bytes)}")
    return addr_bytes


def _bytes32_from_str_or_hex(value: str | bytes) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 32:
            raise ValueError(f"expected 32 bytes, got {len(value)}")
        return bytes(value)
    if not isinstance(value, str) or not value:
        raise ValueError("bytes32 identifier must be a non-empty string or 32 bytes")
    stripped = value[2:] if value.startswith(("0x", "0X")) else value
    if is_strict_hex(stripped, expected_len=64, lowercase_only=False):
        return bytes.fromhex(stripped)
    return _keccak256(value.encode("utf-8"))


def _abi_word_uint(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value}")
    return value.to_bytes(32, "big")


def _abi_word_address(addr_bytes: bytes) -> bytes:
    if len(addr_bytes) != 20:
        raise ValueError("address must be 20 bytes")
    return b"\x00" * 12 + addr_bytes


def _abi_word_bytes32(val: bytes) -> bytes:
    if len(val) != 32:
        raise ValueError("bytes32 must be 32 bytes")
    return val


def _abi_encode_dynamic_bytes(payload: bytes) -> bytes:
    pad_len = (32 - (len(payload) % 32)) % 32
    return _abi_word_uint(len(payload)) + payload + (b"\x00" * pad_len)


@dataclass(frozen=True)
class OnChainGateProposal:
    """Fixed-point proposal payload matching the 12-field `MetacognitiveGate.Proposal` in Solidity."""

    proposal_id: bytes
    new_model_id: bytes
    new_model_address: str
    model_hash_before: bytes
    model_hash_after: bytes
    delta_norm: int
    recomputed_delta_norm: int
    budget_ratio: int
    forgetting_estimate: int
    target_scope: str
    weights_before_packed: bytes = b""
    weights_after_packed: bytes = b""
    ewc_lambda: float = 0.0
    replay_count: int = 0

    def compute_digest(self, chain_id: int, gate_address: str) -> bytes:
        """Compute exact 15-word `MetacognitiveGate.computeProposalDigest(Proposal)` keccak256 digest."""
        domain_tag = _keccak256(METACOGNITIVE_GATE_DOMAIN_TAG)
        scope_hash = _keccak256(self.target_scope.encode("utf-8"))
        weights_before_hash = _keccak256(self.weights_before_packed)
        weights_after_hash = _keccak256(self.weights_after_packed)
        encoded = b"".join(
            [
                _abi_word_bytes32(domain_tag),
                _abi_word_uint(chain_id),
                _abi_word_address(_normalize_address(gate_address)),
                _abi_word_bytes32(self.proposal_id),
                _abi_word_bytes32(self.new_model_id),
                _abi_word_address(_normalize_address(self.new_model_address)),
                _abi_word_bytes32(self.model_hash_before),
                _abi_word_bytes32(self.model_hash_after),
                _abi_word_uint(self.delta_norm),
                _abi_word_uint(self.recomputed_delta_norm),
                _abi_word_uint(self.budget_ratio),
                _abi_word_uint(self.forgetting_estimate),
                _abi_word_bytes32(scope_hash),
                _abi_word_bytes32(weights_before_hash),
                _abi_word_bytes32(weights_after_hash),
            ]
        )
        return _keccak256(encoded)

    def abi_encode_tuple(self) -> bytes:
        """ABI-encode the 12-field Solidity `Proposal` struct tuple."""
        enc_scope = _abi_encode_dynamic_bytes(self.target_scope.encode("utf-8"))
        enc_before = _abi_encode_dynamic_bytes(self.weights_before_packed)
        enc_after = _abi_encode_dynamic_bytes(self.weights_after_packed)

        # 12 fields: 9 static words + 3 dynamic offsets (12 * 32 = 384)
        head_size = 12 * 32
        off_scope = head_size
        off_before = off_scope + len(enc_scope)
        off_after = off_before + len(enc_before)

        head = b"".join(
            [
                _abi_word_bytes32(self.proposal_id),
                _abi_word_bytes32(self.new_model_id),
                _abi_word_address(_normalize_address(self.new_model_address)),
                _abi_word_bytes32(self.model_hash_before),
                _abi_word_bytes32(self.model_hash_after),
                _abi_word_uint(self.delta_norm),
                _abi_word_uint(self.recomputed_delta_norm),
                _abi_word_uint(self.budget_ratio),
                _abi_word_uint(self.forgetting_estimate),
                _abi_word_uint(off_scope),
                _abi_word_uint(off_before),
                _abi_word_uint(off_after),
            ]
        )
        return head + enc_scope + enc_before + enc_after

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": "0x" + self.proposal_id.hex(),
            "new_model_id": "0x" + self.new_model_id.hex(),
            "new_model_address": self.new_model_address,
            "model_hash_before": "0x" + self.model_hash_before.hex(),
            "model_hash_after": "0x" + self.model_hash_after.hex(),
            "delta_norm": self.delta_norm,
            "recomputed_delta_norm": self.recomputed_delta_norm,
            "budget_ratio": self.budget_ratio,
            "forgetting_estimate": self.forgetting_estimate,
            "target_scope": self.target_scope,
            "weights_before_packed_hex": "0x" + self.weights_before_packed.hex(),
            "weights_after_packed_hex": "0x" + self.weights_after_packed.hex(),
            "fixed_point_scale": FIXED_POINT_SCALE,
            "ewc_lambda": self.ewc_lambda,
            "replay_count": self.replay_count,
        }


@dataclass(frozen=True)
class SignedGateSubmission:
    """Ed25519-signed submission ready for `MetacognitiveGate.evaluateAndRegister`."""

    proposal: OnChainGateProposal
    chain_id: int
    gate_address: str
    digest: bytes
    signature: bytes
    pubkey: bytes
    calldata: bytes


def encode_evaluate_and_register_calldata(
    proposal: OnChainGateProposal,
    signature: bytes,
    pubkey: bytes,
) -> bytes:
    """Encode complete calldata for `MetacognitiveGate.evaluateAndRegister(Proposal,bytes,bytes)`."""
    if len(signature) != 64:
        raise ValueError(f"Ed25519 signature must be 64 bytes, got {len(signature)}")
    if len(pubkey) != 32:
        raise ValueError(f"Ed25519 pubkey must be 32 bytes, got {len(pubkey)}")

    selector = _keccak256(EVALUATE_AND_REGISTER_SIGNATURE.encode("utf-8"))[:4]
    proposal_encoded = proposal.abi_encode_tuple()
    sig_encoded = _abi_encode_dynamic_bytes(signature)
    pk_encoded = _abi_encode_dynamic_bytes(pubkey)

    # Top-level has 3 dynamic params: (Proposal, bytes signature, bytes pubkey) -> 3 * 32 = 96
    offset_proposal = 96
    offset_sig = offset_proposal + len(proposal_encoded)
    offset_pk = offset_sig + len(sig_encoded)

    return (
        selector
        + _abi_word_uint(offset_proposal)
        + _abi_word_uint(offset_sig)
        + _abi_word_uint(offset_pk)
        + proposal_encoded
        + sig_encoded
        + pk_encoded
    )


class MetacognitiveGateSubmissionAdapter:
    """Serializes EWC/replay transitions to fixed-point ABI, signs with Ed25519, and invokes MetacognitiveGate.sol."""

    def __init__(
        self,
        *,
        gate_address: str,
        chain_id: int,
        ed25519_private_key: bytes | Ed25519PrivateKey | None = None,
        signer: SidecarEd25519Attester | None = None,
        transport: Callable[[str, bytes], Any] | None = None,
        rpc_url: str | None = None,
    ):
        _normalize_address(gate_address)
        if isinstance(chain_id, (bool, np.bool_)) or not isinstance(chain_id, int) or chain_id <= 0:
            raise ValueError("chain_id must be positive")
        self.gate_address = gate_address
        self.chain_id = int(chain_id)
        self._signer = signer
        if signer is not None:
            self._private_key: Ed25519PrivateKey | None = None
            raw_pubkey_hex = signer.pubkey_hex
            if not isinstance(raw_pubkey_hex, str) or not raw_pubkey_hex:
                raise ValueError(
                    "FAIL_CLOSED: signer deve expor pubkey_hex Ed25519 pinada de 32 bytes na inicialização"
                )
            normalized_pubkey_hex = (
                raw_pubkey_hex[2:] if raw_pubkey_hex.startswith(("0x", "0X")) else raw_pubkey_hex
            )
            if not is_strict_hex(normalized_pubkey_hex, expected_len=64, lowercase_only=False):
                raise ValueError(
                    "FAIL_CLOSED: signer.pubkey_hex deve ter exatamente 32 bytes (64 chars hex estritos)"
                )
            try:
                pinned_pubkey = bytes.fromhex(normalized_pubkey_hex)
                Ed25519PublicKey.from_public_bytes(pinned_pubkey)
            except ValueError as exc:
                raise ValueError(
                    "FAIL_CLOSED: signer.pubkey_hex contém chave pública Ed25519 inválida"
                ) from exc
            self.pubkey = pinned_pubkey
        elif isinstance(ed25519_private_key, Ed25519PrivateKey):
            self._private_key = ed25519_private_key
            self.pubkey = self._private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        elif isinstance(ed25519_private_key, (bytes, bytearray)) and len(ed25519_private_key) == 32:
            self._private_key = Ed25519PrivateKey.from_private_bytes(bytes(ed25519_private_key))
            self.pubkey = self._private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        else:
            raise ValueError(
                "informe signer (SidecarEd25519Attester) ou ed25519_private_key (Ed25519PrivateKey ou 32 bytes)"
            )
        self._transport = transport
        self.rpc_url = rpc_url

    def build_proposal(
        self,
        *,
        proposal_id: str | bytes,
        new_model_id: str | bytes,
        new_model_address: str,
        model_hash_before: str | bytes | None = None,
        model_hash_after: str | bytes | None = None,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        recomputed_delta_norm: float | None = None,
        target_scope: str = "lifelong_projector.encoder",
        weights_before_packed: bytes = b"",
        weights_after_packed: bytes = b"",
        ewc_lambda: float = 0.0,
        replay_count: int = 0,
    ) -> OnChainGateProposal:
        resolved_before = (
            compute_evm_weights_keccak256(weights_before_packed)
            if model_hash_before is None
            else _bytes32_from_str_or_hex(model_hash_before)
        )
        resolved_after = (
            compute_evm_weights_keccak256(weights_after_packed)
            if model_hash_after is None
            else _bytes32_from_str_or_hex(model_hash_after)
        )
        recomputed = delta_norm if recomputed_delta_norm is None else recomputed_delta_norm
        return OnChainGateProposal(
            proposal_id=_bytes32_from_str_or_hex(proposal_id),
            new_model_id=_bytes32_from_str_or_hex(new_model_id),
            new_model_address=new_model_address,
            model_hash_before=resolved_before,
            model_hash_after=resolved_after,
            delta_norm=quantize_fixed_point(delta_norm),
            recomputed_delta_norm=quantize_fixed_point(recomputed),
            budget_ratio=quantize_fixed_point(budget_ratio),
            forgetting_estimate=quantize_fixed_point(forgetting_estimate),
            target_scope=target_scope,
            weights_before_packed=bytes(weights_before_packed),
            weights_after_packed=bytes(weights_after_packed),
            ewc_lambda=float(ewc_lambda),
            replay_count=int(replay_count),
        )

    def sign_proposal(self, proposal: OnChainGateProposal) -> SignedGateSubmission:
        digest = proposal.compute_digest(self.chain_id, self.gate_address)
        if self._signer is not None:
            signature, pubkey = self._signer.sign_proposal_digest(
                digest, proposal_payload=proposal.to_dict()
            )
            if not hmac.compare_digest(pubkey, self.pubkey):
                raise ValueError(
                    "FAIL_CLOSED: chave pública retornada pelo signer diverge da chave pinada na inicialização"
                )
        else:
            assert self._private_key is not None
            signature = self._private_key.sign(digest)
            pubkey = self.pubkey
        calldata = encode_evaluate_and_register_calldata(proposal, signature, pubkey)
        return SignedGateSubmission(
            proposal=proposal,
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            digest=digest,
            signature=signature,
            pubkey=pubkey,
            calldata=calldata,
        )

    @staticmethod
    def verify_submission_signature(submission: SignedGateSubmission) -> bool:
        expected_digest = submission.proposal.compute_digest(
            submission.chain_id, submission.gate_address
        )
        if expected_digest != submission.digest:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(submission.pubkey)
            pub.verify(submission.signature, submission.digest)
            return True
        except Exception:
            return False

    def invoke(self, submission: SignedGateSubmission) -> Any:
        """Invoke `MetacognitiveGate.sol` via injected transport or JSON-RPC `eth_call`."""
        if self._transport is not None:
            return self._transport(self.gate_address, submission.calldata)
        if not self.rpc_url:
            raise RuntimeError(
                "No transport or rpc_url configured for MetacognitiveGate submission"
            )
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_call",
                "params": [
                    {"to": self.gate_address, "data": "0x" + submission.calldata.hex()},
                    "latest",
                ],
            },
            allow_nan=False,
        ).encode("utf-8")
        req = urllib_request.Request(
            self.rpc_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return fetch_bounded_json(req, timeout_secs=15.0)

    def submit_transition(
        self,
        *,
        proposal_id: str | bytes,
        new_model_id: str | bytes,
        new_model_address: str,
        model_hash_before: str | bytes | None = None,
        model_hash_after: str | bytes | None = None,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        recomputed_delta_norm: float | None = None,
        target_scope: str = "lifelong_projector.encoder",
        weights_before_packed: bytes = b"",
        weights_after_packed: bytes = b"",
        ewc_lambda: float = 0.0,
        replay_count: int = 0,
    ) -> dict[str, Any]:
        proposal = self.build_proposal(
            proposal_id=proposal_id,
            new_model_id=new_model_id,
            new_model_address=new_model_address,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            delta_norm=delta_norm,
            budget_ratio=budget_ratio,
            forgetting_estimate=forgetting_estimate,
            recomputed_delta_norm=recomputed_delta_norm,
            target_scope=target_scope,
            weights_before_packed=weights_before_packed,
            weights_after_packed=weights_after_packed,
            ewc_lambda=ewc_lambda,
            replay_count=replay_count,
        )
        submission = self.sign_proposal(proposal)
        transport_result = self.invoke(submission)
        return {
            "submission": submission,
            "digest_hex": "0x" + submission.digest.hex(),
            "signature_hex": "0x" + submission.signature.hex(),
            "pubkey_hex": "0x" + submission.pubkey.hex(),
            "calldata_hex": "0x" + submission.calldata.hex(),
            "transport_result": transport_result,
        }


def compute_task_schema_digest(
    domain_id: str,
    feature_names: Sequence[str],
    *,
    input_dim: int | None = None,
    version: str = "v1",
) -> str:
    """Calcula o digest SHA-256 canônico (UTF-8 -> NFC -> JCS, RFC 8785) do esquema de uma tarefa."""
    cleaned_domain = (
        unicodedata.normalize("NFC", domain_id).strip() if isinstance(domain_id, str) else ""
    )
    if not cleaned_domain:
        raise ValueError("`domain_id` deve ser uma string não vazia")
    cleaned_features = tuple(
        normalized
        for name in feature_names
        if (normalized := unicodedata.normalize("NFC", str(name)).strip())
    )
    if not cleaned_features:
        raise ValueError("`feature_names` deve conter ao menos um identificador de canal")
    resolved_dim = len(cleaned_features) if input_dim is None else int(input_dim)
    if resolved_dim <= 0:
        raise ValueError("`input_dim` deve ser estritamente positivo")
    cleaned_version = (
        unicodedata.normalize("NFC", version).strip() if isinstance(version, str) else ""
    )
    if not cleaned_version:
        raise ValueError("`version` deve ser uma string não vazia")
    digest_hex = sha256_jcs_canonical(
        {
            "domain_id": cleaned_domain,
            "feature_names": list(cleaned_features),
            "input_dim": resolved_dim,
            "version": cleaned_version,
        }
    )
    return f"sha256:{digest_hex}"


@dataclass(frozen=True)
class CanonicalTaskEmbedding:
    """Representação canônica unificada cross-tarefa compartilhada entre módulos cognitivos."""

    domain_id: str
    vector: tuple[float, ...]
    schema_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.domain_id, str) or not self.domain_id.strip():
            raise ValueError("`domain_id` do CanonicalTaskEmbedding deve ser não vazio")
        if not isinstance(self.schema_digest, str) or not self.schema_digest.strip():
            raise ValueError("`schema_digest` do CanonicalTaskEmbedding deve ser não vazio")
        arr = np.asarray(self.vector, dtype=float)
        if arr.ndim != 1 or arr.size == 0:
            raise ValueError("`vector` do CanonicalTaskEmbedding deve ser um vetor 1D não vazio")
        if not bool(np.all(np.isfinite(arr))):
            raise ValueError(
                "`vector` do CanonicalTaskEmbedding deve conter apenas valores finitos"
            )
        object.__setattr__(self, "domain_id", self.domain_id.strip())
        object.__setattr__(self, "schema_digest", self.schema_digest.strip())
        object.__setattr__(self, "vector", tuple(float(v) for v in arr.tolist()))

    @property
    def input_dim(self) -> int:
        return len(self.vector)

    def as_array(self) -> np.ndarray:
        return np.asarray(self.vector, dtype=float)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_id": self.domain_id,
            "vector": list(self.vector),
            "schema_digest": self.schema_digest,
        }


@runtime_checkable
class TaskStateEncoder(Protocol):
    """Protocolo injetável que codifica observações de qualquer domínio em `CanonicalTaskEmbedding`."""

    @property
    def domain_id(self) -> str: ...

    @property
    def input_dim(self) -> int: ...

    @property
    def schema_digest(self) -> str: ...

    def encode(
        self, observation: Mapping[str, Any] | Sequence[float] | np.ndarray
    ) -> CanonicalTaskEmbedding: ...


class InfraTelemetryTaskEncoder:
    """Codificador padrão retrocompatível para os 4 sensores de infraestrutura."""

    _DOMAIN_ID = "infra.telemetry"
    _FEATURE_NAMES = (
        "cpu_usage",
        "network_latency",
        "active_connections",
        "memory_usage",
    )
    _INPUT_DIM = 4
    _SCHEMA_DIGEST = compute_task_schema_digest(
        _DOMAIN_ID,
        _FEATURE_NAMES,
        input_dim=_INPUT_DIM,
        version="v1",
    )

    @property
    def domain_id(self) -> str:
        return self._DOMAIN_ID

    @property
    def input_dim(self) -> int:
        return self._INPUT_DIM

    @property
    def schema_digest(self) -> str:
        return self._SCHEMA_DIGEST

    def encode(
        self, observation: Mapping[str, Any] | Sequence[float] | np.ndarray
    ) -> CanonicalTaskEmbedding:
        if isinstance(observation, CanonicalTaskEmbedding):
            if observation.input_dim != self._INPUT_DIM:
                raise ValueError(
                    f"dimensão incompatível no embedding: esperado {self._INPUT_DIM}, "
                    f"recebido {observation.input_dim}"
                )
            return observation
        if isinstance(observation, Mapping):
            vector = (
                float(observation.get("cpu_usage", 0.0)) / 100.0,
                float(observation.get("network_latency", 0.0)) / 500.0,
                float(observation.get("active_connections", 0.0)) / 1000.0,
                float(observation.get("memory_usage", 0.0)) / 100.0,
            )
        else:
            arr = np.asarray(observation, dtype=float)
            if arr.ndim != 1 or arr.size != self._INPUT_DIM:
                raise ValueError(
                    f"observação numérica deve ter dimensão {self._INPUT_DIM}, "
                    f"recebido shape={arr.shape}"
                )
            vector = tuple(float(v) for v in arr.tolist())
        return CanonicalTaskEmbedding(
            domain_id=self._DOMAIN_ID,
            vector=vector,
            schema_digest=self._SCHEMA_DIGEST,
        )


class LifelongProjector:
    def __init__(
        self,
        state_dim: int = 2,
        hidden_dim: int = 8,
        lr: float = 0.08,
        ewc_lambda: float = 12.0,
        replay_capacity: int = 32,
        reward_weight: float = 1.0,
        next_weight: float = 0.25,
        gate: MetacognitiveGate | None = None,
        authority_client: AuthorityProvider | None = None,
        receipt_issuer: Any | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        enforce_gate: bool = True,
        seed: int = 42,
        onchain_adapter: MetacognitiveGateSubmissionAdapter | None = None,
        attestation_client: object | None = None,
        registry_client: object | None = None,
        model_address: str = DEFAULT_MODEL_ADDRESS,
        *,
        task_encoder: TaskStateEncoder | None = None,
        gate_profile: GateProfile | None = None,
        stylus_client: StylusGateClient | None = None,
        stylus_signing_key: Ed25519PrivateKey | None = None,
        target_model_address: str = DEFAULT_MODEL_ADDRESS,
        ablation_contract: AblationContract | None = None,
        ablation_verdict: SignedAblationVerdict | None = None,
        wormgraph_anchorer: WormGraphCheckpointAnchorer | None = None,
        phi_c: float | None = None,
        declared_effect: str | None = None,
    ):
        if onchain_adapter is not None and attestation_client is not None:
            raise ValueError(
                "Configure apenas `onchain_adapter` ou `attestation_client`, "
                "não ambos simultaneamente"
            )
        resolved_encoder: TaskStateEncoder = (
            task_encoder if task_encoder is not None else InfraTelemetryTaskEncoder()
        )
        if not isinstance(resolved_encoder, TaskStateEncoder):
            raise TypeError("`task_encoder` deve satisfazer o protocolo TaskStateEncoder")
        input_dim = int(resolved_encoder.input_dim)
        if input_dim <= 0:
            raise ValueError("`task_encoder.input_dim` deve ser estritamente positivo")
        state_dim_val = _require_positive_int(state_dim, field_name="state_dim")
        hidden_dim_val = _require_positive_int(hidden_dim, field_name="hidden_dim")
        replay_capacity_val = _require_positive_int(replay_capacity, field_name="replay_capacity")
        if isinstance(seed, (bool, np.bool_)) or not isinstance(seed, int):
            raise ValueError(f"seed deve ser inteiro (recebido: {seed!r})")
        lr_val = _require_finite_float(lr, field_name="lr")
        if lr_val <= 0.0:
            raise ValueError(f"lr deve ser estritamente positivo (recebido: {lr!r})")
        ewc_lambda_val = _require_finite_float(ewc_lambda, field_name="ewc_lambda")
        if ewc_lambda_val < 0.0:
            raise ValueError(f"ewc_lambda deve ser não negativo (recebido: {ewc_lambda!r})")
        reward_weight_val = _require_finite_float(reward_weight, field_name="reward_weight")
        if reward_weight_val < 0.0:
            raise ValueError(f"reward_weight deve ser não negativo (recebido: {reward_weight!r})")
        next_weight_val = _require_finite_float(next_weight, field_name="next_weight")
        if next_weight_val < 0.0:
            raise ValueError(f"next_weight deve ser não negativo (recebido: {next_weight!r})")
        validated_phi_c = (
            None if phi_c is None else _require_finite_float(phi_c, field_name="phi_c")
        )
        self.task_encoder: TaskStateEncoder = resolved_encoder
        self.input_dim = input_dim
        self.state_dim = state_dim_val
        self.hidden_dim = hidden_dim_val
        self.lr = lr_val
        self.ewc_lambda = ewc_lambda_val
        self.replay_capacity = replay_capacity_val
        self.reward_weight = reward_weight_val
        self.next_weight = next_weight_val
        self.enforce_gate = enforce_gate
        self.receipt_issuer = receipt_issuer
        self.onchain_adapter = onchain_adapter
        self.attestation_client = attestation_client
        self.registry_client = registry_client
        self.model_address = model_address
        self.onchain_adapter = onchain_adapter
        self.stylus_client = stylus_client
        self.stylus_signing_key = stylus_signing_key
        self.target_model_address = target_model_address
        self._phi_c = validated_phi_c
        self._declared_effect = declared_effect
        self.ablation_contract = ablation_contract
        self.ablation_verdict = ablation_verdict
        self.wormgraph_anchorer = wormgraph_anchorer
        self._stylus_nonce = 0
        self.last_stylus_payload: StylusTransitionPayload | None = None
        self.last_stylus_result: StylusSubmissionResult | None = None
        self.last_embedding: CanonicalTaskEmbedding | None = None
        self.seen_schema_digests: dict[str, str] = {}
        rng = np.random.RandomState(seed)
        self.W1 = rng.normal(0.0, 0.4, (self.input_dim, hidden_dim))
        self.b1 = np.zeros(hidden_dim)
        self.W2 = rng.normal(0.0, 0.4, (hidden_dim, state_dim))
        self.b2 = np.zeros(state_dim)
        self.w_r = rng.normal(0.0, 0.1, state_dim)
        self.b_r = 0.0
        self.W_x = rng.normal(0.0, 0.1, (state_dim, self.input_dim))
        self.b_x = np.zeros(self.input_dim)
        effective_profile = gate_profile if gate_profile is not None else GateProfile.PRODUCTION
        resolved_trusted_pubkeys = trusted_evaluator_pubkeys
        if (
            evaluator_key_registry is None
            and resolved_trusted_pubkeys is None
            and receipt_issuer is not None
            and hasattr(receipt_issuer, "pubkey_hex")
        ):
            resolved_trusted_pubkeys = (receipt_issuer.pubkey_hex,)
        if gate is not None or not enforce_gate:
            self.gate = gate
        else:
            self.gate = MetacognitiveGate(
                initial_weights=self._encoder_weights(),
                profile=effective_profile,
                forgetting_probe=lambda _before, after: self.forgetting_of(after),
                authority_client=authority_client,
                evaluator_key_registry=evaluator_key_registry,
                trusted_evaluator_pubkeys=resolved_trusted_pubkeys,
            )
        self.star = {name: getattr(self, name).copy() for name in _ENCODER}
        self.fisher = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_acc = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_count = 0
        self.replay: deque[np.ndarray] = deque(maxlen=replay_capacity)
        self.reward_replay: deque[tuple[np.ndarray, float]] = deque(maxlen=replay_capacity)
        self._stable = 0
        self._last_anchor: str | None = None
        self._consolidated_anchor: str | None = None
        self.last_status = "UNTRAINED"

    def _encoder_weights(self) -> dict[str, np.ndarray]:
        return {name: getattr(self, name).copy() for name in _ENCODER}

    def encode_state(
        self,
        state: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        *,
        encoder: TaskStateEncoder | None = None,
    ) -> CanonicalTaskEmbedding:
        """Codifica qualquer observação em `CanonicalTaskEmbedding` compatível com o projetor."""
        if isinstance(state, CanonicalTaskEmbedding):
            embedding = state
        else:
            active_encoder = encoder if encoder is not None else self.task_encoder
            if not isinstance(active_encoder, TaskStateEncoder):
                raise TypeError("`encoder` deve satisfazer o protocolo TaskStateEncoder")
            embedding = active_encoder.encode(state)
            if not isinstance(embedding, CanonicalTaskEmbedding):
                raise TypeError("`encoder.encode()` deve retornar CanonicalTaskEmbedding")
        if embedding.input_dim != self.input_dim:
            raise ValueError(
                f"dimensão incompatível no CanonicalTaskEmbedding: esperado {self.input_dim}, "
                f"recebido {embedding.input_dim} (domain_id={embedding.domain_id!r})"
            )
        return embedding

    def project_embedding(
        self,
        state: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        *,
        encoder: TaskStateEncoder | None = None,
    ) -> tuple[np.ndarray, CanonicalTaskEmbedding]:
        """Codifica a observação, registra o `schema_digest` e retorna `(latente, embedding)`."""
        embedding = self.encode_state(state, encoder=encoder)
        self.last_embedding = embedding
        self.seen_schema_digests[embedding.domain_id] = embedding.schema_digest
        return self._forward(embedding)["z"], embedding

    def project(
        self,
        raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        *,
        encoder: TaskStateEncoder | None = None,
    ) -> np.ndarray:
        latent, _embedding = self.project_embedding(raw, encoder=encoder)
        return latent

    def predict_reward(
        self,
        raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        *,
        encoder: TaskStateEncoder | None = None,
    ) -> float:
        embedding = self.encode_state(raw, encoder=encoder)
        return self._forward(embedding)["reward"]

    def reward_loss(
        self,
        raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        reward: float,
        *,
        encoder: TaskStateEncoder | None = None,
    ) -> float:
        error = self.predict_reward(raw, encoder=encoder) - float(reward)
        return 0.5 * error * error

    def _forward(
        self, raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray
    ) -> dict:
        x = (
            raw.as_array()
            if isinstance(raw, CanonicalTaskEmbedding)
            else self.encode_state(raw).as_array()
        )
        pre = x @ self.W1 + self.b1
        hidden = np.tanh(pre)
        features = hidden @ self.W2 + self.b2
        return {
            "x": x,
            "pre": pre,
            "hidden": hidden,
            "features": features,
            "z": l2_normalize(features),
            "reward": float(features @ self.w_r + self.b_r),
            "next": features @ self.W_x + self.b_x,
        }

    def _latent(self, raw: np.ndarray, W1, b1, W2, b2) -> np.ndarray:
        hidden = np.tanh(np.asarray(raw, dtype=float) @ W1 + b1)
        return l2_normalize(hidden @ W2 + b2)

    def forgetting_of(self, proposed: dict) -> float:
        if len(self.replay) < 2:
            return 0.0
        distances = []
        for sample in self.replay:
            old = self._latent(
                sample, self.star["W1"], self.star["b1"], self.star["W2"], self.star["b2"]
            )
            new = self._latent(
                sample, proposed["W1"], proposed["b1"], proposed["W2"], proposed["b2"]
            )
            distances.append(1.0 - float(np.dot(old, new)))
        return float(np.mean(distances))

    def _gradients(
        self,
        raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        reward: float,
        next_raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
    ) -> dict:
        fwd = self._forward(raw)
        next_vec = (
            next_raw.as_array()
            if isinstance(next_raw, CanonicalTaskEmbedding)
            else self.encode_state(next_raw).as_array()
        )
        norm_dim = float(self.input_dim)
        reward_error = fwd["reward"] - float(reward)
        next_error = fwd["next"] - next_vec
        d_features = self.reward_weight * reward_error * self.w_r
        d_features = d_features + self.next_weight * (next_error @ self.W_x.T) / norm_dim
        d_hidden = d_features @ self.W2.T
        d_pre = d_hidden * (1.0 - fwd["hidden"] ** 2)
        grads = {
            "W1": np.outer(fwd["x"], d_pre),
            "b1": d_pre,
            "W2": np.outer(fwd["hidden"], d_features),
            "b2": d_features,
            "w_r": self.reward_weight * reward_error * fwd["features"],
            "b_r": self.reward_weight * reward_error,
            "W_x": self.next_weight * np.outer(fwd["features"], next_error) / norm_dim,
            "b_x": self.next_weight * next_error / norm_dim,
        }
        return grads, fwd, float(0.5 * reward_error**2), float(np.mean(next_error**2))

    def build_stylus_transition(
        self,
        *,
        proposal_id: str,
        weights_before: dict[str, np.ndarray],
        weights_after: dict[str, np.ndarray],
        budget_ratio: float,
        forgetting_estimate: float,
        model_id_after: str | None = None,
        target_model_address: str | None = None,
        target_scope: str = "lifelong_projector.encoder",
        nonce: int | None = None,
        ablation_verdict: SignedAblationVerdict | None = None,
    ) -> StylusTransitionPayload:
        """Constrói e assina via Ed25519 uma transição em ponto fixo para `StylusMetacognitiveGate`."""
        if self.stylus_signing_key is None:
            raise ValueError(
                "`stylus_signing_key` precisa estar configurada para assinar transições Stylus"
            )
        resolved_verdict = ablation_verdict or self.ablation_verdict
        if resolved_verdict is None:
            contract = self.ablation_contract or PreregisteredAblationGate(SelfModelAblationTarget)
            verdict = contract.evaluate_paired_ablation()
            resolved_verdict = contract.sign_verdict(verdict, self.stylus_signing_key)
        effective_nonce = self._stylus_nonce + 1 if nonce is None else int(nonce)
        self._stylus_nonce = effective_nonce
        payload = build_signed_stylus_transition(
            proposal_id=proposal_id,
            model_id_after=model_id_after or f"lifelong-model-{proposal_id}-{effective_nonce}",
            target_model_address=target_model_address or self.target_model_address,
            target_scope=target_scope,
            weights_before=weights_before,
            weights_after=weights_after,
            budget_ratio=budget_ratio,
            forgetting_estimate=forgetting_estimate,
            nonce=effective_nonce,
            signing_key=self.stylus_signing_key,
            ablation_verdict=resolved_verdict,
            wormgraph_anchorer=self.wormgraph_anchorer,
        )
        self.last_stylus_payload = payload
        return payload

    def submit_to_stylus_gate(
        self,
        *,
        proposal_id: str,
        weights_before: dict[str, np.ndarray],
        weights_after: dict[str, np.ndarray],
        budget_ratio: float,
        forgetting_estimate: float,
        model_id_after: str | None = None,
        target_model_address: str | None = None,
        target_scope: str = "lifelong_projector.encoder",
        nonce: int | None = None,
    ) -> tuple[StylusTransitionPayload, StylusSubmissionResult]:
        """Assina e submete a transição em ponto fixo diretamente à ABI do contrato Stylus."""
        if self.stylus_client is None:
            raise ValueError(
                "`stylus_client` precisa estar configurado para submeter transições Stylus"
            )
        payload = self.build_stylus_transition(
            proposal_id=proposal_id,
            weights_before=weights_before,
            weights_after=weights_after,
            budget_ratio=budget_ratio,
            forgetting_estimate=forgetting_estimate,
            model_id_after=model_id_after,
            target_model_address=target_model_address,
            target_scope=target_scope,
            nonce=nonce,
        )
        result = self.stylus_client.submit_transition(payload)
        self.last_stylus_result = result
        return payload, result

    def propose_and_apply(
        self,
        raw: CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray,
        proposal_id: str,
        reward: float = 0.0,
        next_raw: (
            CanonicalTaskEmbedding | Mapping[str, Any] | Sequence[float] | np.ndarray | None
        ) = None,
        update_encoder: bool = True,
        model_id_after: str | None = None,
        target_model_address: str | None = None,
        *,
        encoder: TaskStateEncoder | None = None,
        phi_c: float | None = None,
        declared_effect: str | None = None,
    ) -> dict:
        embedding = self.encode_state(raw, encoder=encoder)
        next_embedding = (
            embedding if next_raw is None else self.encode_state(next_raw, encoder=encoder)
        )
        self.last_embedding = embedding
        self.seen_schema_digests[embedding.domain_id] = embedding.schema_digest
        raw_arr = embedding.as_array()
        next_arr = next_embedding.as_array()
        self.reward_replay.append((raw_arr.copy(), float(reward), next_arr.copy()))
        self._fit_reward_head()
        self._fit_next_head()
        grads, _fwd, reward_loss, next_loss = self._gradients(embedding, reward, next_embedding)
        weights_before = self._encoder_weights()
        proposed = {}
        encoder_delta = 0.0
        for name in _ENCODER:
            ewc = self.ewc_lambda * self.fisher[name] * (getattr(self, name) - self.star[name])
            step = grads[name] + ewc
            updated = getattr(self, name) - self.lr * step
            if name.startswith("W"):
                updated = np.clip(updated, -3.0, 3.0)
            proposed[name] = updated
            encoder_delta += float(np.sum((updated - getattr(self, name)) ** 2))
        delta_norm = float(np.sqrt(encoder_delta))
        forgetting = self.forgetting_of(proposed)
        budget_ratio = float(min(0.5, self.lr))
        model_hash_before = compute_weights_hash(weights_before)
        target_scope = "lifelong_projector.encoder"
        evaluation_receipt = (
            self.receipt_issuer.issue_receipt(
                proposal_id=proposal_id,
                weights_before=weights_before,
                weights_after=proposed,
                delta_norm=delta_norm,
                budget_ratio=budget_ratio,
                forgetting_estimate=forgetting,
                target_scope=target_scope,
            )
            if (self.receipt_issuer is not None and update_encoder and self.enforce_gate)
            else None
        )
        proposal = SelfImprovementProposal(
            proposal_id=proposal_id,
            delta_norm=delta_norm,
            budget_ratio=budget_ratio,
            forgetting_estimate=forgetting,
            weights_before=weights_before,
            weights_after=proposed,
            model_hash_before=model_hash_before,
            target_scope=target_scope,
            evaluation_receipt=evaluation_receipt,
            phi_c=(
                min(0.999900, max(0.0, 1.0 - float(forgetting)))
                if (phi_c is None and self._phi_c is None)
                else (self._phi_c if phi_c is None else phi_c)
            ),
            declared_effect=(
                "simulate"
                if (declared_effect is None and self._declared_effect is None)
                else (self._declared_effect if declared_effect is None else declared_effect)
            ),
        )
        proof_hash: str | None = None
        model_hash_after: str | None = None
        attestation: GateTransitionAttestation | None = None
        onchain_submission: dict | None = None
        stylus_result: StylusSubmissionResult | None = None
        decision_approved = False
        if not update_encoder:
            allowed, status = False, "HEAD_ONLY"
        else:
            stylus_configured = (
                self.stylus_client is not None and self.stylus_signing_key is not None
            )
            stylus_approved = True
            allowed = False
            status = "REJECTED_AUTHORITY_VIOLATION"
            if stylus_configured:
                try:
                    _payload, stylus_result = self.submit_to_stylus_gate(
                        proposal_id=proposal_id,
                        weights_before=weights_before,
                        weights_after=proposed,
                        budget_ratio=budget_ratio,
                        forgetting_estimate=forgetting,
                        model_id_after=model_id_after,
                        target_model_address=target_model_address,
                    )
                except AblationGateRejectedError:
                    stylus_approved = False
                    allowed = False
                    status = "REJECTED_ACAL_ABLATION_GATE"
                except StylusResponseIntegrityError:
                    stylus_approved = False
                    allowed = False
                    status = "REJECTED_UNVERIFIED_STYLUS_RESPONSE"
                else:
                    stylus_approved = bool(stylus_result.approved)
                    allowed = stylus_approved
                    status = stylus_result.status
                    proof_hash = stylus_result.proof_hash_hex
                    model_hash_after = stylus_result.model_hash_after_hex

            if self.enforce_gate and stylus_approved:
                if self.gate is None:
                    allowed = False
                    status = "REJECTED_AUTHORITY_VIOLATION"
                else:
                    decision = self.gate.evaluate_proposal(proposal)
                    decision_approved = bool(decision.approved)
                    if not decision_approved:
                        allowed = False
                        status = decision.status
                        proof_hash = decision.proof_hash
                        model_hash_after = decision.model_hash_after
                    elif not stylus_configured:
                        allowed = True
                        status = decision.status
                        proof_hash = decision.proof_hash
                        model_hash_after = decision.model_hash_after
            elif not stylus_configured and not self.enforce_gate:
                allowed, status = True, "GATE_DISABLED"
                model_hash_after = compute_weights_hash(proposed)
        if allowed:
            for name in _ENCODER:
                setattr(self, name, proposed[name])
                self._fisher_acc[name] = self._fisher_acc[name] + grads[name] ** 2
            self._fisher_count += 1
            if (
                decision_approved
                and self.attestation_client is not None
                and proof_hash is not None
                and model_hash_after is not None
            ):
                attestation = self.attestation_client.attest_transition(
                    proposal_id=proposal_id,
                    new_model_id=model_id_after or model_hash_after,
                    model_hash_before=model_hash_before,
                    model_hash_after=model_hash_after,
                    model_address=target_model_address or self.model_address,
                    delta_norm=delta_norm,
                    recomputed_delta_norm=delta_norm,
                    budget_ratio=budget_ratio,
                    forgetting_estimate=forgetting,
                    target_scope="lifelong_projector.encoder",
                    proof_hash=proof_hash,
                )
                if self.registry_client is not None:
                    onchain_submission = self.registry_client.submit_transition(attestation)
        elif update_encoder:
            self.lr = max(1e-4, self.lr * 0.5)
        self.replay.append(raw_arr.copy())
        self.last_status = status
        result = {
            "applied": allowed,
            "status": status,
            "domain_id": embedding.domain_id,
            "schema_digest": embedding.schema_digest,
            "delta_norm": delta_norm,
            "forgetting_estimate": forgetting,
            "budget_ratio": budget_ratio,
            "lr": self.lr,
            "reward_loss": reward_loss,
            "next_loss": next_loss,
            "proof_hash": proof_hash,
            "model_hash_before": model_hash_before,
            "model_hash_after": model_hash_after,
            "attestation": attestation,
            "onchain_submission": onchain_submission,
        }
        if stylus_result is not None:
            result["stylus_status_code"] = stylus_result.status_code
            result["stylus_calldata"] = stylus_result.calldata_hex
            result["stylus_tx_hash"] = stylus_result.tx_hash
        return result

    def propose_apply_and_submit(
        self,
        raw: np.ndarray,
        proposal_id: str,
        *,
        new_model_id: str | bytes,
        new_model_address: str,
        reward: float = 0.0,
        next_raw: np.ndarray | None = None,
        update_encoder: bool = True,
        adapter: MetacognitiveGateSubmissionAdapter | None = None,
    ) -> dict[str, Any]:
        """Run EWC/replay step locally and submit approved transition to `MetacognitiveGate.sol`."""
        weights_before = self._encoder_weights()
        local_result = self.propose_and_apply(
            raw,
            proposal_id,
            reward=reward,
            next_raw=next_raw,
            update_encoder=update_encoder,
        )
        active_adapter = adapter or self.onchain_adapter
        if not local_result["applied"] or active_adapter is None:
            local_result["onchain"] = None
            return local_result
        weights_after = self._encoder_weights()
        weights_before_packed = pack_evm_weights_i64_be(weights_before)
        weights_after_packed = pack_evm_weights_i64_be(weights_after)
        evm_hash_before = compute_evm_weights_keccak256(weights_before_packed)
        evm_hash_after = compute_evm_weights_keccak256(weights_after_packed)
        recomputed_delta_fp = recompute_evm_l2_delta_fp(weights_before_packed, weights_after_packed)
        local_result["onchain"] = active_adapter.submit_transition(
            proposal_id=proposal_id,
            new_model_id=new_model_id,
            new_model_address=new_model_address,
            model_hash_before=evm_hash_before,
            model_hash_after=evm_hash_after,
            delta_norm=recomputed_delta_fp / FIXED_POINT_SCALE,
            recomputed_delta_norm=recomputed_delta_fp / FIXED_POINT_SCALE,
            budget_ratio=local_result["budget_ratio"],
            forgetting_estimate=local_result["forgetting_estimate"],
            target_scope="lifelong_projector.encoder",
            weights_before_packed=weights_before_packed,
            weights_after_packed=weights_after_packed,
            ewc_lambda=self.ewc_lambda,
            replay_count=len(self.replay),
        )
        return local_result

    def consolidate(self) -> bool:
        """Freeze the current encoder as the elastic reference for the task just learned."""
        if not self._fisher_count:
            return False
        self.star = {name: getattr(self, name).copy() for name in _ENCODER}
        self.fisher = {
            name: self._fisher_acc[name] / float(self._fisher_count) for name in _ENCODER
        }
        self._fisher_acc = {name: np.zeros_like(self.star[name]) for name in _ENCODER}
        self._fisher_count = 0
        return True

    def note_anchor(self, anchor: str) -> bool:
        """Consolidate once the same anchor has held for eight observations."""
        if anchor == self._last_anchor:
            self._stable += 1
        else:
            self._last_anchor = anchor
            self._stable = 1
        if self._stable >= 8 and self._consolidated_anchor != anchor:
            did = self.consolidate()
            if did:
                self._consolidated_anchor = anchor
            return did
        return False

    def _fit_reward_head(self) -> None:
        """Least-squares readout of the current code.

        One-sample steps left reward signal in the code unread. The head is the
        linear map that extracts whatever the two-dimensional features span.
        """
        width = self.state_dim + 1
        if len(self.reward_replay) < width:
            return
        raws = [item[0] for item in self.reward_replay]
        rewards = np.asarray([item[1] for item in self.reward_replay], dtype=float)
        features = np.stack([self._forward(sample)["features"] for sample in raws])
        design = np.concatenate([features, np.ones((len(rewards), 1))], axis=1)
        gram = design.T @ design + 1e-4 * np.eye(width)
        coef = np.linalg.solve(gram, design.T @ rewards)
        self.w_r = coef[:-1]
        self.b_r = float(coef[-1])

    def _fit_next_head(self) -> None:
        """Least-squares map from the code to the next telemetry.

        The next-state head is linear. One-sample steps left about four times
        the residual that this closed form reaches on the same features.
        """
        width = self.state_dim + 1
        if len(self.reward_replay) < width:
            return
        raws = [item[0] for item in self.reward_replay]
        target = np.stack([item[2] for item in self.reward_replay])
        features = np.stack([self._forward(sample)["features"] for sample in raws])
        design = np.concatenate([features, np.ones((len(target), 1))], axis=1)
        gram = design.T @ design + 1e-4 * np.eye(width)
        coef = np.linalg.solve(gram, design.T @ target)
        self.W_x = coef[:-1]
        self.b_x = coef[-1]

    def copy_from(self, other: LifelongProjector, reset_reward_head: bool = False) -> None:
        for name in ("W1", "b1", "W2", "b2", "w_r", "W_x", "b_x"):
            setattr(self, name, getattr(other, name).copy())
        if reset_reward_head:
            self.w_r = np.zeros_like(self.w_r)
            self.b_r = 0.0
        else:
            self.b_r = float(other.b_r)


def _heldout_reward_error(
    model: LifelongProjector, inputs: np.ndarray, rewards: np.ndarray
) -> float:
    predicted = np.array([model.predict_reward(sample) for sample in inputs])
    return float(np.mean((predicted - rewards) ** 2))


def _rbf(left: np.ndarray, right: np.ndarray, gamma: float) -> np.ndarray:
    delta = left[:, None, :] - right[None, :, :]
    return np.exp(-gamma * np.sum(delta * delta, axis=-1))


def _score_r2(predicted: np.ndarray, target: np.ndarray) -> float:
    total = float(np.sum((target - target.mean()) ** 2))
    if total <= 0.0:
        return 0.0
    residual = float(np.sum((target - predicted) ** 2))
    return 1.0 - residual / total


def code_channel_r2_nonlinear(model: LifelongProjector, inputs: np.ndarray, channel: int) -> float:
    """Held-out R² of a kernel ridge probe from the same 2D code.

    Bandwidth and ridge are chosen on an inner split of the training half.
    The test half is scored once. This is the nonlinear ceiling of the code,
    not another online fit.
    """
    features = np.stack([model._forward(sample)["features"] for sample in inputs])
    target = inputs[:, channel]
    split = len(features) // 2
    train_x, train_y = features[:split], target[:split]
    test_x, test_y = features[split:], target[split:]
    inner = max(len(train_x) * 2 // 3, 8)
    fit_x, fit_y = train_x[:inner], train_y[:inner]
    val_x, val_y = train_x[inner:], train_y[inner:]
    pairwise = np.sum((fit_x[:, None, :] - fit_x[None, :, :]) ** 2, axis=-1)
    upper = pairwise[np.triu_indices(len(fit_x), k=1)]
    median = float(np.median(upper)) if upper.size else 1.0
    median = median if median > 1e-8 else 1.0
    best: tuple[float, float] | None = None
    best_score = -np.inf
    for gamma in (0.5 / median, 1.0 / median, 2.0 / median):
        train_kernel = _rbf(fit_x, fit_x, gamma)
        val_kernel = _rbf(val_x, fit_x, gamma)
        for ridge in (1e-3, 1e-2, 1e-1):
            coef = np.linalg.solve(train_kernel + ridge * np.eye(len(fit_x)), fit_y)
            score = _score_r2(val_kernel @ coef, val_y)
            if score > best_score:
                best_score = score
                best = (gamma, ridge)
    gamma, ridge = best
    coef = np.linalg.solve(_rbf(train_x, train_x, gamma) + ridge * np.eye(len(train_x)), train_y)
    return _score_r2(_rbf(test_x, train_x, gamma) @ coef, test_y)


def code_channel_r2(model: LifelongProjector, inputs: np.ndarray, channel: int) -> float:
    """Held-out R² of a linear probe from the code to one raw channel.

    Fit on the first half, score on the second. Near 0 means the channel is
    absent from the code. Clearly above 0 means a linear head can read it.
    """
    features = np.stack([model._forward(sample)["features"] for sample in inputs])
    target = inputs[:, channel]
    split = len(inputs) // 2
    train = np.concatenate([features[:split], np.ones((split, 1))], axis=1)
    coef, *_ = np.linalg.lstsq(train, target[:split], rcond=None)
    test = np.concatenate([features[split:], np.ones((len(inputs) - split, 1))], axis=1)
    predicted = test @ coef
    held = target[split:]
    total = float(np.sum((held - held.mean()) ** 2))
    if total <= 0.0:
        return 0.0
    residual = float(np.sum((held - predicted) ** 2))
    return 1.0 - residual / total


def measure_trunk_transfer(steps_a: int = 160, steps_b: int = 30, lr: float = 0.3) -> dict:
    """Task 2 error with the task-1 code frozen, against a fresh encoder.

    Task 1 reward is channel 0. `code_r2_*` is the linear content of that code
    before task 2 trains. The errors are what the least-squares head then
    extracts, not a short run of one-sample updates.
    """
    stream = np.random.RandomState(0)
    task_a = stream.uniform(0.0, 1.0, (steps_a, 4))
    task_b = stream.uniform(0.0, 1.0, (steps_b, 4))
    heldout = stream.uniform(0.0, 1.0, (120, 4))
    trunk = LifelongProjector(
        state_dim=2,
        hidden_dim=8,
        lr=lr,
        ewc_lambda=0.0,
        enforce_gate=False,
        next_weight=0.0,
        seed=3,
    )
    for index, sample in enumerate(task_a):
        trunk.propose_and_apply(sample, f"a-{index}", reward=float(sample[0]))

    def fresh() -> LifelongProjector:
        return LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=lr,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=11,
        )

    def run(channel: int, preserve: bool) -> float:
        model = fresh()
        if preserve:
            model.copy_from(trunk, reset_reward_head=True)
        else:
            model.w_r = np.zeros_like(model.w_r)
            model.b_r = 0.0
        for index, sample in enumerate(task_b):
            model.propose_and_apply(
                sample,
                f"b-{index}",
                reward=float(sample[channel]),
                update_encoder=not preserve,
            )
        return _heldout_reward_error(model, heldout, heldout[:, channel])

    return {
        "code_r2_cpu": code_channel_r2(trunk, heldout, 0),
        "code_r2_connections": code_channel_r2(trunk, heldout, 2),
        "code_r2_cpu_nonlinear": code_channel_r2_nonlinear(trunk, heldout, 0),
        "code_r2_connections_nonlinear": code_channel_r2_nonlinear(trunk, heldout, 2),
        "kept_channel_preserved": run(0, True),
        "kept_channel_scratch": run(0, False),
        "orthogonal_preserved": run(2, True),
        "orthogonal_scratch": run(2, False),
    }
