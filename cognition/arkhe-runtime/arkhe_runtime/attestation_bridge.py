"""Ponte de atestação Ed25519 do sidecar de governança para o ModelRegistry on-chain.

Calcula o digest canônico separado por domínio idêntico a
`MetacognitiveGateAdapter.computeAttestationDigest` (Solidity `keccak256(abi.encode(...))`),
solicita/gera a assinatura Ed25519 do sidecar autorizado e submete transições aprovadas
ao adaptador on-chain.
"""

from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ATTESTATION_DOMAIN_TAG = b"ARKHE:METACOGNITIVE_GATE:ATTESTATION:v1\x00"
DEFAULT_MODEL_ADDRESS = "0x0000000000000000000000000000000000000001"
DEFAULT_ADAPTER_ADDRESS = "0x0000000000000000000000000000000000000002"
DEFAULT_REGISTRY_ADDRESS = "0x0000000000000000000000000000000000000003"
DEFAULT_CHAIN_ID = 421614  # Arbitrum Sepolia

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


def _to_bytes32(value: str | bytes) -> bytes:
    """Normaliza digest hexadecimal (64 hex chars, com ou sem 0x) ou texto em bytes32."""
    if isinstance(value, bytes):
        if len(value) == 32:
            return value
        return keccak256(value)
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


def compute_attestation_digest(
    *,
    chain_id: int,
    adapter_address: str,
    registry_address: str,
    proposal_id: str | bytes,
    model_hash_before: str | bytes,
    model_hash_after: str | bytes,
    model_address: str,
    proof_hash: str | bytes,
) -> bytes:
    """Reproduz exatamente `MetacognitiveGateAdapter.computeAttestationDigest(att)` em Solidity."""
    domain_hash = keccak256(ATTESTATION_DOMAIN_TAG)
    encoded = b"".join(
        [
            domain_hash,
            _abi_encode_uint256(int(chain_id)),
            _abi_encode_address(adapter_address),
            _abi_encode_address(registry_address),
            _to_bytes32(proposal_id),
            _to_bytes32(model_hash_before),
            _to_bytes32(model_hash_after),
            _abi_encode_address(model_address),
            _to_bytes32(proof_hash),
        ]
    )
    return keccak256(encoded)


@dataclass(frozen=True)
class GateTransitionAttestation:
    """Atestação Ed25519 assinada pelo sidecar de governança para `MetacognitiveGateAdapter`."""

    proposal_id: str
    proposal_id_bytes32: str
    model_hash_before: str
    model_hash_after: str
    model_address: str
    proof_hash: str
    chain_id: int
    adapter_address: str
    registry_address: str
    attestation_digest_hex: str
    signature_hex: str
    signer_pubkey_hex: str

    def to_contract_tuple(self) -> tuple[tuple[str, str, str, str, str], str]:
        """Retorna os argumentos `(GateAttestation, signature)` prontos para `commitTransition`."""
        att_tuple = (
            self.proposal_id_bytes32,
            "0x" + _to_bytes32(self.model_hash_before).hex(),
            "0x" + _to_bytes32(self.model_hash_after).hex(),
            self.model_address,
            "0x" + _to_bytes32(self.proof_hash).hex(),
        )
        return att_tuple, "0x" + self.signature_hex


class AttestationClient(Protocol):
    """Interface de cliente do sidecar para solicitar atestações Ed25519 de transições aprovadas."""

    def attest_transition(
        self,
        *,
        proposal_id: str,
        model_hash_before: str,
        model_hash_after: str,
        model_address: str,
        proof_hash: str,
    ) -> GateTransitionAttestation: ...


class ModelRegistryClient(Protocol):
    """Interface de submissão on-chain para `MetacognitiveGateAdapter` -> `ModelRegistry`."""

    def submit_transition(self, attestation: GateTransitionAttestation) -> dict[str, Any]: ...


def verify_attestation_signature(
    attestation: GateTransitionAttestation,
    expected_pubkey_hex: str | None = None,
) -> bool:
    """Verifica a assinatura Ed25519 e o digest canônico de uma `GateTransitionAttestation`."""
    expected_digest = compute_attestation_digest(
        chain_id=attestation.chain_id,
        adapter_address=attestation.adapter_address,
        registry_address=attestation.registry_address,
        proposal_id=attestation.proposal_id,
        model_hash_before=attestation.model_hash_before,
        model_hash_after=attestation.model_hash_after,
        model_address=attestation.model_address,
        proof_hash=attestation.proof_hash,
    )
    if attestation.attestation_digest_hex.lower() != "0x" + expected_digest.hex():
        return False

    pubkey_hex = attestation.signer_pubkey_hex.lower()
    if expected_pubkey_hex is not None and pubkey_hex != expected_pubkey_hex.lower().removeprefix(
        "0x"
    ):
        return False

    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        pub.verify(bytes.fromhex(attestation.signature_hex), expected_digest)
        return True
    except (ValueError, InvalidSignature):
        return False


class SidecarEd25519Attester:
    """Cliente de atestação Ed25519 (via socket IPC do governance-sidecar ou chave local para testes)."""

    def __init__(
        self,
        *,
        chain_id: int = DEFAULT_CHAIN_ID,
        adapter_address: str = DEFAULT_ADAPTER_ADDRESS,
        registry_address: str = DEFAULT_REGISTRY_ADDRESS,
        private_key: Ed25519PrivateKey | None = None,
        socket_path: str | os.PathLike[str] | None = None,
        timeout_secs: float = 5.0,
    ):
        if private_key is None and socket_path is None:
            raise ValueError("informe private_key ou socket_path para SidecarEd25519Attester")
        self.chain_id = int(chain_id)
        self.adapter_address = adapter_address
        self.registry_address = registry_address
        self._private_key = private_key
        self._socket_path = os.fspath(socket_path) if socket_path is not None else None
        self._timeout_secs = max(0.05, float(timeout_secs))

    @property
    def pubkey_hex(self) -> str | None:
        if self._private_key is None:
            return None
        return self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def attest_transition(
        self,
        *,
        proposal_id: str,
        model_hash_before: str,
        model_hash_after: str,
        model_address: str,
        proof_hash: str,
    ) -> GateTransitionAttestation:
        digest = compute_attestation_digest(
            chain_id=self.chain_id,
            adapter_address=self.adapter_address,
            registry_address=self.registry_address,
            proposal_id=proposal_id,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            model_address=model_address,
            proof_hash=proof_hash,
        )
        proposal_id_b32 = "0x" + _to_bytes32(proposal_id).hex()

        if self._socket_path is not None:
            signature_hex, signer_pubkey_hex = self._request_ipc_signature(
                proposal_id=proposal_id,
                model_hash_before=model_hash_before,
                model_hash_after=model_hash_after,
                model_address=model_address,
                proof_hash=proof_hash,
                digest_hex=digest.hex(),
            )
        else:
            assert self._private_key is not None
            signature_hex = self._private_key.sign(digest).hex()
            signer_pubkey_hex = self.pubkey_hex or ""

        return GateTransitionAttestation(
            proposal_id=proposal_id,
            proposal_id_bytes32=proposal_id_b32,
            model_hash_before=model_hash_before,
            model_hash_after=model_hash_after,
            model_address=model_address,
            proof_hash=proof_hash,
            chain_id=self.chain_id,
            adapter_address=self.adapter_address,
            registry_address=self.registry_address,
            attestation_digest_hex="0x" + digest.hex(),
            signature_hex=signature_hex,
            signer_pubkey_hex=signer_pubkey_hex,
        )

    def _request_ipc_signature(
        self,
        *,
        proposal_id: str,
        model_hash_before: str,
        model_hash_after: str,
        model_address: str,
        proof_hash: str,
        digest_hex: str,
    ) -> tuple[str, str]:
        assert self._socket_path is not None
        frame = (
            json.dumps(
                {
                    "type": "attest_model_transition",
                    "proposal_id": proposal_id,
                    "model_hash_before": model_hash_before,
                    "model_hash_after": model_hash_after,
                    "model_address": model_address,
                    "proof_hash": proof_hash,
                    "attestation_digest_hex": digest_hex,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self._timeout_secs)
            sock.connect(self._socket_path)
            sock.sendall(frame)
            chunks = bytearray()
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                nl = chunk.find(b"\n")
                if nl != -1:
                    chunks.extend(chunk[:nl])
                    break
                chunks.extend(chunk)
        resp = json.loads(chunks.decode("utf-8"))
        if resp.get("status") != "attested":
            raise RuntimeError(f"sidecar recusou atestação: {resp!r}")
        return str(resp["signature_hex"]), str(resp["signer_pubkey_hex"])
