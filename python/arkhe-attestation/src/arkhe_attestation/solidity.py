"""Ponte de assinatura Ed25519 do sidecar de governança para `MetacognitiveGate.sol`.

Calcula o digest canônico separado por domínio idêntico a
`MetacognitiveGate.computeProposalDigest` (Solidity `keccak256(abi.encode(...))`),
gera/solicita a assinatura Ed25519 via socket IPC do sidecar ou chave local e constrói
o calldata ABI de `MetacognitiveGate.evaluateAndRegister(Proposal,bytes,bytes)`.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import re
import socket
import unicodedata
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FIXED_POINT_SCALE = 1_000_000
METACOGNITIVE_GATE_DOMAIN_TAG = b"ARKHE_METACOGNITIVE_GATE_V1"
EVALUATE_AND_REGISTER_SIGNATURE = (
    "evaluateAndRegister("
    "(bytes32,bytes32,address,bytes32,bytes32,uint256,uint256,uint256,uint256,string,bytes,bytes),"
    "bytes,bytes)"
)
DEFAULT_MODEL_ADDRESS = "0x0000000000000000000000000000000000000001"
DEFAULT_GATE_ADDRESS = "0x0000000000000000000000000000000000000002"
DEFAULT_TARGET_SCOPE = "lifelong_projector.encoder"
DEFAULT_CHAIN_ID = 421614  # Arbitrum Sepolia
MAX_IPC_RESPONSE_BYTES = 65536
MAX_IPC_FRAME_BYTES = 262_144  # 256 KiB
_IPC_ALLOWED_RESPONSE_KEYS = frozenset(
    {"status", "signature_hex", "signer_pubkey_hex", "proposal_digest_hex"}
)

# Constantes de rodada do Keccak-f[1600] (Ethereum Keccak-256, padding 0x01).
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


def keccak256(data: bytes) -> bytes:
    """Calcula Keccak-256 (padrão Ethereum/Solidity) em Python puro."""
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


def _quantize_fixed_point(value: float, scale: int = FIXED_POINT_SCALE) -> int:
    if isinstance(value, bool) or not math.isfinite(float(value)):
        raise ValueError(f"métrica deve ser número real finito, recebido {value!r}")
    fval = float(value)
    if fval < 0.0:
        raise ValueError(f"métrica deve ser não negativa, recebido {value!r}")
    return int(round(fval * scale))


def _to_bytes32(value: str | bytes) -> bytes:
    """Normaliza digest hexadecimal (64 hex chars, com ou sem 0x) ou texto em bytes32."""
    if isinstance(value, (bytes, bytearray)):
        if len(value) == 32:
            return bytes(value)
        return keccak256(bytes(value))
    text = value.strip()
    hex_body = text[2:] if text.startswith(("0x", "0X")) else text
    if len(hex_body) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in hex_body):
        return bytes.fromhex(hex_body)
    return keccak256(text.encode("utf-8"))


def _abi_encode_address(addr: str) -> bytes:
    cleaned = addr.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) != 40 or not all(ch in "0123456789abcdefABCDEF" for ch in cleaned):
        raise ValueError(f"endereço EVM inválido: {addr!r}")
    return b"\x00" * 12 + bytes.fromhex(cleaned)


def _abi_encode_uint256(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 fora do intervalo: {value!r}")
    return value.to_bytes(32, "big")


def _abi_encode_dynamic_bytes(payload: bytes) -> bytes:
    pad_len = (32 - (len(payload) % 32)) % 32
    return _abi_encode_uint256(len(payload)) + payload + (b"\x00" * pad_len)


def compute_proposal_digest(
    *,
    chain_id: int,
    gate_address: str,
    proposal_id: str | bytes,
    new_model_id: str | bytes,
    new_model_address: str,
    model_hash_before: str | bytes,
    model_hash_after: str | bytes,
    delta_norm: int,
    recomputed_delta_norm: int,
    budget_ratio: int,
    forgetting_estimate: int,
    target_scope: str,
    weights_before_packed: bytes = b"",
    weights_after_packed: bytes = b"",
) -> bytes:
    """Reproduz exatamente `MetacognitiveGate.computeProposalDigest(Proposal)` (15 words) em Solidity."""
    domain_hash = keccak256(METACOGNITIVE_GATE_DOMAIN_TAG)
    scope_hash = keccak256(target_scope.encode("utf-8"))
    weights_before_hash = keccak256(weights_before_packed)
    weights_after_hash = keccak256(weights_after_packed)
    encoded = b"".join(
        [
            domain_hash,
            _abi_encode_uint256(int(chain_id)),
            _abi_encode_address(gate_address),
            _to_bytes32(proposal_id),
            _to_bytes32(new_model_id),
            _abi_encode_address(new_model_address),
            _to_bytes32(model_hash_before),
            _to_bytes32(model_hash_after),
            _abi_encode_uint256(int(delta_norm)),
            _abi_encode_uint256(int(recomputed_delta_norm)),
            _abi_encode_uint256(int(budget_ratio)),
            _abi_encode_uint256(int(forgetting_estimate)),
            scope_hash,
            weights_before_hash,
            weights_after_hash,
        ]
    )
    return keccak256(encoded)


def encode_proposal_evaluate_calldata(
    *,
    proposal_id: str | bytes,
    new_model_id: str | bytes,
    new_model_address: str,
    model_hash_before: str | bytes,
    model_hash_after: str | bytes,
    delta_norm: int,
    recomputed_delta_norm: int,
    budget_ratio: int,
    forgetting_estimate: int,
    target_scope: str,
    signature: bytes,
    pubkey: bytes,
    weights_before_packed: bytes = b"",
    weights_after_packed: bytes = b"",
) -> bytes:
    """Codifica calldata ABI completo de `MetacognitiveGate.evaluateAndRegister(Proposal,bytes,bytes)`."""
    if len(signature) != 64:
        raise ValueError(f"assinatura Ed25519 deve ter 64 bytes, recebido {len(signature)}")
    if len(pubkey) != 32:
        raise ValueError(f"chave pública Ed25519 deve ter 32 bytes, recebido {len(pubkey)}")

    selector = keccak256(EVALUATE_AND_REGISTER_SIGNATURE.encode("utf-8"))[:4]
    enc_scope = _abi_encode_dynamic_bytes(target_scope.encode("utf-8"))
    enc_before = _abi_encode_dynamic_bytes(weights_before_packed)
    enc_after = _abi_encode_dynamic_bytes(weights_after_packed)

    head_size = 12 * 32
    off_scope = head_size
    off_before = off_scope + len(enc_scope)
    off_after = off_before + len(enc_before)

    proposal_encoded = (
        b"".join(
            [
                _to_bytes32(proposal_id),
                _to_bytes32(new_model_id),
                _abi_encode_address(new_model_address),
                _to_bytes32(model_hash_before),
                _to_bytes32(model_hash_after),
                _abi_encode_uint256(int(delta_norm)),
                _abi_encode_uint256(int(recomputed_delta_norm)),
                _abi_encode_uint256(int(budget_ratio)),
                _abi_encode_uint256(int(forgetting_estimate)),
                _abi_encode_uint256(off_scope),
                _abi_encode_uint256(off_before),
                _abi_encode_uint256(off_after),
            ]
        )
        + enc_scope
        + enc_before
        + enc_after
    )
    sig_encoded = _abi_encode_dynamic_bytes(signature)
    pk_encoded = _abi_encode_dynamic_bytes(pubkey)

    offset_proposal = 96
    offset_sig = offset_proposal + len(proposal_encoded)
    offset_pk = offset_sig + len(sig_encoded)
    return (
        selector
        + _abi_encode_uint256(offset_proposal)
        + _abi_encode_uint256(offset_sig)
        + _abi_encode_uint256(offset_pk)
        + proposal_encoded
        + sig_encoded
        + pk_encoded
    )


@dataclass(frozen=True)
class GateTransitionAttestation:
    """Proposta `MetacognitiveGate.Proposal` assinada em Ed25519 pelo sidecar autorizado."""

    proposal_id: str
    proposal_id_bytes32: str
    new_model_id_bytes32: str
    new_model_address: str
    model_hash_before: str
    model_hash_after: str
    delta_norm: int
    recomputed_delta_norm: int
    budget_ratio: int
    forgetting_estimate: int
    target_scope: str
    chain_id: int
    gate_address: str
    proposal_digest_hex: str
    signature_hex: str
    signer_pubkey_hex: str
    calldata_hex: str
    proof_hash: str = ""

    @property
    def model_address(self) -> str:
        """Alias compatível para o endereço do contrato de modelo."""
        return self.new_model_address

    @property
    def attestation_digest_hex(self) -> str:
        """Alias compatível apontando para o digest canônico `MetacognitiveGate.Proposal`."""
        return self.proposal_digest_hex

    def to_contract_tuple(
        self,
    ) -> tuple[tuple[str, str, str, str, str, int, int, int, int, str], str, str]:
        """Retorna `(Proposal, signature, pubkey)` prontos para `MetacognitiveGate.evaluateAndRegister`."""
        proposal_tuple = (
            self.proposal_id_bytes32,
            self.new_model_id_bytes32,
            self.new_model_address,
            "0x" + _to_bytes32(self.model_hash_before).hex(),
            "0x" + _to_bytes32(self.model_hash_after).hex(),
            self.delta_norm,
            self.recomputed_delta_norm,
            self.budget_ratio,
            self.forgetting_estimate,
            self.target_scope,
        )
        return proposal_tuple, "0x" + self.signature_hex, "0x" + self.signer_pubkey_hex


class AttestationClient(Protocol):
    """Interface do sidecar para assinar propostas canônicas `MetacognitiveGate.Proposal`."""

    def attest_transition(
        self,
        *,
        proposal_id: str,
        model_hash_before: str,
        model_hash_after: str,
        model_address: str,
        new_model_id: str | bytes | None = None,
        delta_norm: float = 0.0,
        recomputed_delta_norm: float | None = None,
        budget_ratio: float = 0.0,
        forgetting_estimate: float = 0.0,
        target_scope: str = DEFAULT_TARGET_SCOPE,
        proof_hash: str = "",
    ) -> GateTransitionAttestation: ...


class ModelRegistryClient(Protocol):
    """Interface de submissão on-chain para `MetacognitiveGate.evaluateAndRegister`."""

    def submit_transition(self, attestation: GateTransitionAttestation) -> dict[str, Any]: ...


def verify_attestation_signature(
    attestation: GateTransitionAttestation,
    expected_pubkey_hex: str | None = None,
) -> bool:
    """Verifica a assinatura Ed25519 e o digest canônico `MetacognitiveGate.Proposal`."""
    expected_digest = compute_proposal_digest(
        chain_id=attestation.chain_id,
        gate_address=attestation.gate_address,
        proposal_id=attestation.proposal_id,
        new_model_id=attestation.new_model_id_bytes32,
        new_model_address=attestation.new_model_address,
        model_hash_before=attestation.model_hash_before,
        model_hash_after=attestation.model_hash_after,
        delta_norm=attestation.delta_norm,
        recomputed_delta_norm=attestation.recomputed_delta_norm,
        budget_ratio=attestation.budget_ratio,
        forgetting_estimate=attestation.forgetting_estimate,
        target_scope=attestation.target_scope,
    )
    if attestation.proposal_digest_hex.lower() != "0x" + expected_digest.hex():
        return False

    try:
        pubkey_bytes = _parse_ed25519_pubkey_hex(
            attestation.signer_pubkey_hex,
            field_name="signer_pubkey_hex",
        )
        if expected_pubkey_hex is not None:
            expected_pubkey_bytes = _parse_ed25519_pubkey_hex(
                expected_pubkey_hex,
                field_name="expected_pubkey_hex",
            )
            if not hmac.compare_digest(pubkey_bytes, expected_pubkey_bytes):
                return False
        signature_bytes = _parse_ed25519_signature_hex(
            attestation.signature_hex,
            field_name="signature_hex",
        )
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        pub.verify(signature_bytes, expected_digest)
        return True
    except (ValueError, InvalidSignature):
        return False


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        norm_key = unicodedata.normalize("NFC", key)
        if norm_key in obj:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada ou colisão pós-NFC proibida sob F0.1: {norm_key!r}"
            )
        obj[norm_key] = value
    return obj


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise ValueError(f"FAIL_CLOSED: constante JSON não finita proibida sob F0.1: {constant!r}")


def _strict_json_loads(raw_text: str) -> Any:
    """Decodificação JSON estrita (F0.1): rejeita chaves duplicadas/colisões NFC e NaN/Infinity."""
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: payload JSON IPC inválido sob F0.1: {exc}") from exc


_STRICT_ASCII_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z", re.ASCII)


def _decode_strict_ed25519_hex(
    raw_hex: str,
    *,
    expected_bytes: int,
    field_name: str,
) -> bytes:
    """Valida e decodifica hex ASCII estrito (sem whitespace) com comprimento exato em bytes."""
    if not isinstance(raw_hex, str) or not raw_hex or raw_hex != raw_hex.strip():
        raise ValueError(
            f"FAIL_CLOSED: {field_name} deve ser uma string hexadecimal Ed25519 de {expected_bytes} bytes"
        )
    normalized = raw_hex[2:] if raw_hex.lower().startswith("0x") else raw_hex
    if _STRICT_ASCII_HEX_RE.fullmatch(normalized) is None:
        raise ValueError(f"FAIL_CLOSED: {field_name} contém hexadecimal inválido")
    expected_chars = expected_bytes * 2
    if len(normalized) != expected_chars:
        raise ValueError(
            f"FAIL_CLOSED: {field_name} deve ter exatamente {expected_bytes} bytes "
            f"({expected_chars} chars hex), recebido {len(normalized)}"
        )
    decoded = bytes.fromhex(normalized)
    if len(decoded) != expected_bytes:
        raise ValueError(
            f"FAIL_CLOSED: {field_name} deve ter exatamente {expected_bytes} bytes, "
            f"recebido {len(decoded)}"
        )
    return decoded


def _parse_ed25519_signature_hex(
    signature_hex: str,
    *,
    field_name: str = "signature_hex",
) -> bytes:
    """Valida e decodifica uma assinatura Ed25519 hexadecimal de 64 bytes (fail-closed)."""
    return _decode_strict_ed25519_hex(signature_hex, expected_bytes=64, field_name=field_name)


def _parse_ed25519_pubkey_hex(
    pubkey_hex: str,
    *,
    field_name: str = "expected_pubkey_hex",
) -> bytes:
    """Valida e decodifica uma chave pública Ed25519 hexadecimal de 32 bytes (fail-closed)."""
    raw = _decode_strict_ed25519_hex(pubkey_hex, expected_bytes=32, field_name=field_name)
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ValueError(
            f"FAIL_CLOSED: {field_name} contém chave pública Ed25519 inválida"
        ) from exc
    return raw


class SidecarEd25519Attester:
    """Signatário Ed25519 (socket IPC do governance-sidecar ou chave local) para `MetacognitiveGate.Proposal`."""

    def __init__(
        self,
        *,
        chain_id: int = DEFAULT_CHAIN_ID,
        gate_address: str = DEFAULT_GATE_ADDRESS,
        private_key: Ed25519PrivateKey | None = None,
        socket_path: str | os.PathLike[str] | None = None,
        expected_pubkey_hex: str | None = None,
        timeout_secs: float = 5.0,
        max_response_bytes: int = MAX_IPC_RESPONSE_BYTES,
    ):
        if private_key is None and socket_path is None:
            raise ValueError("informe private_key ou socket_path para SidecarEd25519Attester")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
            or max_response_bytes > MAX_IPC_FRAME_BYTES
        ):
            raise ValueError(
                "FAIL_CLOSED: max_response_bytes deve ser inteiro positivo até "
                f"{MAX_IPC_FRAME_BYTES}, recebido {max_response_bytes!r}"
            )

        if socket_path is not None:
            if expected_pubkey_hex is None:
                raise ValueError(
                    "FAIL_CLOSED: expected_pubkey_hex é obrigatório quando socket_path é fornecido (TOFU proibido)"
                )
            expected_pubkey_bytes = _parse_ed25519_pubkey_hex(expected_pubkey_hex)
            if private_key is not None:
                derived_pub = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                if not hmac.compare_digest(derived_pub, expected_pubkey_bytes):
                    raise ValueError(
                        "FAIL_CLOSED: expected_pubkey_hex diverge da chave pública derivada de private_key"
                    )
        else:
            assert private_key is not None
            expected_pubkey_bytes = private_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
            if expected_pubkey_hex is not None:
                pinned = _parse_ed25519_pubkey_hex(expected_pubkey_hex)
                if not hmac.compare_digest(expected_pubkey_bytes, pinned):
                    raise ValueError(
                        "FAIL_CLOSED: expected_pubkey_hex diverge da chave pública derivada de private_key"
                    )

        self.chain_id = int(chain_id)
        self.gate_address = gate_address
        self._private_key = private_key
        self._socket_path = os.fspath(socket_path) if socket_path is not None else None
        self._expected_pubkey_bytes = expected_pubkey_bytes
        self._timeout_secs = max(0.05, float(timeout_secs))
        self._max_response_bytes = max_response_bytes

    @property
    def pubkey_hex(self) -> str:
        return self._expected_pubkey_bytes.hex()

    def sign_proposal_digest(
        self,
        digest: bytes,
        *,
        proposal_payload: dict[str, Any],
    ) -> tuple[bytes, bytes]:
        """Assina um digest canônico de `MetacognitiveGate.Proposal` via IPC ou chave local."""
        if len(digest) != 32:
            raise ValueError(f"digest deve ter 32 bytes, recebido {len(digest)}")

        if self._socket_path is not None:
            signature_hex, signer_pubkey_hex = self._request_ipc_signature(
                proposal_payload=proposal_payload,
                proposal_digest_hex=digest.hex(),
            )
            sig_bytes = _parse_ed25519_signature_hex(signature_hex, field_name="signature_hex")
            pub_bytes = _parse_ed25519_pubkey_hex(signer_pubkey_hex, field_name="signer_pubkey_hex")
            if not hmac.compare_digest(pub_bytes, self._expected_pubkey_bytes):
                raise ValueError(
                    "FAIL_CLOSED: signer_pubkey_hex retornado pelo sidecar IPC diverge da chave pública pinada"
                )
            try:
                Ed25519PublicKey.from_public_bytes(self._expected_pubkey_bytes).verify(
                    sig_bytes, digest
                )
            except InvalidSignature as exc:
                raise RuntimeError(
                    "FAIL_CLOSED: assinatura Ed25519 retornada pelo sidecar IPC falhou na verificação criptográfica"
                ) from exc
            return sig_bytes, self._expected_pubkey_bytes

        assert self._private_key is not None
        sig = self._private_key.sign(digest)
        pub = self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return sig, pub

    def attest_transition(
        self,
        *,
        proposal_id: str,
        model_hash_before: str,
        model_hash_after: str,
        model_address: str,
        new_model_id: str | bytes | None = None,
        delta_norm: float = 0.0,
        recomputed_delta_norm: float | None = None,
        budget_ratio: float = 0.0,
        forgetting_estimate: float = 0.0,
        target_scope: str = DEFAULT_TARGET_SCOPE,
        proof_hash: str = "",
    ) -> GateTransitionAttestation:
        effective_model_id = model_hash_after if new_model_id is None else new_model_id
        delta_fp = _quantize_fixed_point(delta_norm)
        recomputed_fp = (
            delta_fp
            if recomputed_delta_norm is None
            else _quantize_fixed_point(recomputed_delta_norm)
        )
        budget_fp = _quantize_fixed_point(budget_ratio)
        forgetting_fp = _quantize_fixed_point(forgetting_estimate)

        proposal_id_b32 = "0x" + _to_bytes32(proposal_id).hex()
        new_model_id_b32 = "0x" + _to_bytes32(effective_model_id).hex()

        digest = compute_proposal_digest(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            proposal_id=proposal_id,
            new_model_id=effective_model_id,
            new_model_address=model_address,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            delta_norm=delta_fp,
            recomputed_delta_norm=recomputed_fp,
            budget_ratio=budget_fp,
            forgetting_estimate=forgetting_fp,
            target_scope=target_scope,
        )

        proposal_payload = {
            "proposal_id": proposal_id_b32,
            "new_model_id": new_model_id_b32,
            "new_model_address": model_address,
            "model_hash_before": "0x" + _to_bytes32(model_hash_before).hex(),
            "model_hash_after": "0x" + _to_bytes32(model_hash_after).hex(),
            "delta_norm": delta_fp,
            "recomputed_delta_norm": recomputed_fp,
            "budget_ratio": budget_fp,
            "forgetting_estimate": forgetting_fp,
            "target_scope": target_scope,
            "proof_hash": proof_hash,
        }

        sig_bytes, pub_bytes = self.sign_proposal_digest(digest, proposal_payload=proposal_payload)
        calldata = encode_proposal_evaluate_calldata(
            proposal_id=proposal_id,
            new_model_id=effective_model_id,
            new_model_address=model_address,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            delta_norm=delta_fp,
            recomputed_delta_norm=recomputed_fp,
            budget_ratio=budget_fp,
            forgetting_estimate=forgetting_fp,
            target_scope=target_scope,
            signature=sig_bytes,
            pubkey=pub_bytes,
        )

        return GateTransitionAttestation(
            proposal_id=proposal_id,
            proposal_id_bytes32=proposal_id_b32,
            new_model_id_bytes32=new_model_id_b32,
            new_model_address=model_address,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            delta_norm=delta_fp,
            recomputed_delta_norm=recomputed_fp,
            budget_ratio=budget_fp,
            forgetting_estimate=forgetting_fp,
            target_scope=target_scope,
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            proposal_digest_hex="0x" + digest.hex(),
            signature_hex=sig_bytes.hex(),
            signer_pubkey_hex=pub_bytes.hex(),
            calldata_hex="0x" + calldata.hex(),
            proof_hash=proof_hash,
        )

    def _request_ipc_signature(
        self,
        *,
        proposal_payload: dict[str, Any],
        proposal_digest_hex: str,
    ) -> tuple[str, str]:
        assert self._socket_path is not None
        frame = (
            json.dumps(
                {
                    "type": "sign_metacognitive_proposal",
                    "chain_id": self.chain_id,
                    "gate_address": self.gate_address,
                    "proposal": proposal_payload,
                    "proposal_digest_hex": proposal_digest_hex,
                },
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
            + b"\n"
        )
        chunks = bytearray()
        found_newline = False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self._timeout_secs)
            sock.connect(self._socket_path)
            sock.sendall(frame)
            while True:
                remaining = self._max_response_bytes - len(chunks) + 1
                chunk = sock.recv(min(65536, remaining))
                if not chunk:
                    break
                nl = chunk.find(b"\n")
                if nl != -1:
                    if len(chunks) + nl > self._max_response_bytes:
                        raise RuntimeError(
                            f"FAIL_CLOSED: resposta IPC do sidecar excedeu o limite máximo de {self._max_response_bytes} bytes"
                        )
                    chunks.extend(chunk[:nl])
                    found_newline = True
                    break
                if len(chunks) + len(chunk) > self._max_response_bytes:
                    raise RuntimeError(
                        f"FAIL_CLOSED: resposta IPC do sidecar excedeu o limite máximo de {self._max_response_bytes} bytes"
                    )
                chunks.extend(chunk)
        if not found_newline or not chunks:
            raise RuntimeError(
                "FAIL_CLOSED: resposta IPC do sidecar vazia ou sem terminador de linha"
            )
        try:
            raw_text = chunks.decode("utf-8")
            resp = _strict_json_loads(raw_text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise RuntimeError(f"FAIL_CLOSED: resposta IPC inválida do sidecar: {exc}") from exc
        if not isinstance(resp, dict):
            raise RuntimeError(
                f"FAIL_CLOSED: resposta IPC do sidecar deve ser objeto JSON, recebido {type(resp).__name__}"
            )
        status = resp.get("status")
        if not isinstance(status, str) or status not in ("attested", "signed"):
            raise RuntimeError(f"sidecar recusou assinatura da proposta: {resp!r}")
        extra_keys = set(resp.keys()) - _IPC_ALLOWED_RESPONSE_KEYS
        if extra_keys:
            raise RuntimeError(
                f"FAIL_CLOSED: chaves inesperadas na resposta IPC: {sorted(extra_keys)!r}"
            )
        if "proposal_digest_hex" in resp:
            echoed_digest = resp["proposal_digest_hex"]
            if not isinstance(echoed_digest, str) or echoed_digest.lower().removeprefix(
                "0x"
            ) != proposal_digest_hex.lower().removeprefix("0x"):
                raise RuntimeError(
                    "FAIL_CLOSED: proposal_digest_hex ecoado pelo sidecar IPC diverge do digest solicitado"
                )
        signature_hex = resp.get("signature_hex")
        signer_pubkey_hex = resp.get("signer_pubkey_hex")
        if not isinstance(signature_hex, str) or not isinstance(signer_pubkey_hex, str):
            raise RuntimeError(
                "FAIL_CLOSED: resposta IPC do sidecar deve conter signature_hex e signer_pubkey_hex como strings"
            )
        return signature_hex, signer_pubkey_hex
