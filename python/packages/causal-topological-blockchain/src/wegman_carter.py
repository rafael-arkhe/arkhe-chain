"""
Módulo Wegman-Carter MAC: Autenticação informação-teórica
com hash universal sobre GF(2^128) e estratificação de chaves.

Referências:
- Wegman & Carter (1981). New hash functions and their use in
  authentication and set equality. JCSS.
- ArXiv:2603.14826. TF-QKD Architecture for Blockchain.
"""

import hashlib
import hmac

MAC_TAG_BYTES = 16


def derive_keys(qkd_key: bytes, key_length: int = 32) -> tuple[bytes, bytes]:
    """
    HKDF-SHA256: deriva (k_hash, k_otp) da chave QKD.

    O Wegman-Carter requer duas chaves independentes:
    - k_hash: para a família universal de hash
    - k_otp: para o one-time pad (XOR)
    """
    salt = b"\x00" * 32
    prk = hmac.new(salt, qkd_key, hashlib.sha256).digest()
    k_hash = hmac.new(prk, b"hash" + b"\x01", hashlib.sha256).digest()
    k_otp = hmac.new(prk, b"otp" + b"\x02", hashlib.sha256).digest()
    return k_hash[:key_length], k_otp[:key_length]


class GF2_128:
    """
    Aritmética em GF(2^128) com polinômio irredutível
    p(x) = x^128 + x^7 + x^2 + x + 1 (usado em GCM/GMAC).

    Referência: Chou & Bernstein (2014).
    """

    MOD = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1

    @staticmethod
    def _clmul(a: int, b: int) -> int:
        """Multiplicação carry-less (sem carry) em GF(2)."""
        result = 0
        while b:
            if b & 1:
                result ^= a
            a <<= 1
            b >>= 1
        return result

    @staticmethod
    def mul(a: int, b: int) -> int:
        """Multiplicação em GF(2^128) com redução modular."""
        p = GF2_128._clmul(a, b)
        for i in range(255, 127, -1):
            if (p >> i) & 1:
                p ^= GF2_128.MOD << (i - 128)
        return p & ((1 << 128) - 1)

    @staticmethod
    def eval_poly(coeffs: list[int], x: int) -> int:
        """Avalia polinômio P(X) = sum_i coeffs[i] * X^i
        em GF(2^128) usando o método de Horner."""
        result = 0
        for c in reversed(coeffs):
            result = GF2_128.mul(result, x) ^ c
        return result


def universal_hash_gf128(k_hash: bytes, message: bytes) -> bytes:
    """
    Família universal de hash estilo GHASH/Polyval em GF(2^128).

    Processa blocos de 16 bytes (último bloco com padding ``\\x00``)
    seguidos por um bloco final obrigatório contendo ``len(message) * 8``
    codificado em 128 bits big-endian (NIST SP 800-38D GHASH), avaliando
    ``h = GF2_128.mul(h ^ block_int, r)`` para cada bloco.

    A inclusão obrigatória do bloco de comprimento garante que mensagens
    de tamanhos distintos nunca produzam o mesmo polinômio.
    """
    if len(k_hash) < MAC_TAG_BYTES:
        raise ValueError("k_hash deve ter pelo menos 16 bytes")
    r = int.from_bytes(k_hash[:MAC_TAG_BYTES], "big")
    h = 0
    for i in range(0, len(message), MAC_TAG_BYTES):
        block = message[i : i + MAC_TAG_BYTES].ljust(MAC_TAG_BYTES, b"\x00")
        block_int = int.from_bytes(block, "big")
        h = GF2_128.mul(h ^ block_int, r)
    length_block = int.from_bytes((len(message) * 8).to_bytes(MAC_TAG_BYTES, "big"), "big")
    h = GF2_128.mul(h ^ length_block, r)
    return h.to_bytes(MAC_TAG_BYTES, "big")


class WegmanCarterMAC:
    """
    Wegman-Carter MAC com estratos indexados por (signer, peer).

    Estrutura: MAC = H_k_hash(m) XOR k_otp
    - H: família universal de hash (GF(2^128))
    - k_otp: one-time pad

    Segurança informação-teórica: resistente a adversários com
    poder computacional ilimitado.
    """

    def __init__(self):
        # (signer, peer) -> list of (k_hash, k_otp)
        self.strata: dict[tuple[bytes, bytes], list[tuple[bytes, bytes]]] = {}
        self._sign_counter: dict[tuple[bytes, bytes], int] = {}

    def import_qkd_key(self, signer_id: bytes, peer_id: bytes, qkd_key: bytes) -> None:
        """Importa chave QKD e a associa ao par (signer, peer)."""
        k_hash, k_otp = derive_keys(qkd_key)
        key = (signer_id, peer_id)
        self.strata.setdefault(key, []).append((k_hash, k_otp))
        self._sign_counter.setdefault(key, 0)

    def get_key_material(
        self, signer_id: bytes, peer_id: bytes, idx: int
    ) -> tuple[bytes, bytes] | None:
        """Método público para acessar material de chave."""
        keys = self.strata.get((signer_id, peer_id))
        if not keys or idx >= len(keys):
            return None
        return keys[idx]

    def sign(self, signer_id: bytes, peer_id: bytes, message: bytes) -> tuple[bytes, int] | None:
        """
        Assina com a chave compartilhada entre (signer, peer).
        Retorna (mac, key_idx), com tag MAC de 16 bytes (128 bits) usando k_otp[:16].
        """
        key = (signer_id, peer_id)
        idx = self._sign_counter.get(key, 0)
        material = self.get_key_material(signer_id, peer_id, idx)
        if material is None:
            return None
        k_hash, k_otp = material
        h = universal_hash_gf128(k_hash, message)
        mac = bytes(a ^ b for a, b in zip(h, k_otp[:MAC_TAG_BYTES], strict=True))
        self._sign_counter[key] = idx + 1
        return mac, idx

    def verify(
        self, signer_id: bytes, peer_id: bytes, message: bytes, mac: bytes, key_idx: int
    ) -> bool:
        """
        Verifica a tag MAC de 16 bytes usando a chave compartilhada entre (signer, peer).
        Rejeita explicitamente qualquer tag cujo tamanho seja diferente de 16 bytes.
        """
        if len(mac) != MAC_TAG_BYTES:
            return False
        material = self.get_key_material(signer_id, peer_id, key_idx)
        if material is None:
            return False
        k_hash, k_otp = material
        h = universal_hash_gf128(k_hash, message)
        expected = bytes(a ^ b for a, b in zip(h, k_otp[:MAC_TAG_BYTES], strict=True))
        return hmac.compare_digest(expected, mac)
