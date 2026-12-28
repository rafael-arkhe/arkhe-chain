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

GF128_BLOCK_BYTES = 16
MAC_KEY_BYTES = 16
MAC_TAG_BYTES = 16


class OTPReuseError(ValueError):
    """Erro levantado ao tentar reutilizar um índice OTP já consumido."""


def derive_keys(qkd_key: bytes, key_length: int = MAC_KEY_BYTES) -> tuple[bytes, bytes]:
    """
    HKDF-SHA256: deriva (k_hash, k_otp) da chave QKD.

    O Wegman-Carter requer duas chaves independentes de 16 bytes por padrão:
    - k_hash: para a família universal de hash em GF(2^128)
    - k_otp: para o one-time pad (XOR)
    """
    if not qkd_key:
        raise ValueError("qkd_key não pode ser vazia")
    if not (1 <= key_length <= 32):
        raise ValueError("key_length deve estar entre 1 e 32 bytes")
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


def _pad_message_gf128(message: bytes) -> bytes:
    """
    Padding injetivo: message || 0x80 || 0x00* até múltiplo de 16 bytes
    seguido do bloco de comprimento de 128 bits (em bits, big-endian).
    """
    padded = message + b"\x80"
    pad_len = (-len(padded)) % GF128_BLOCK_BYTES
    padded += b"\x00" * pad_len
    length_block = (len(message) * 8).to_bytes(GF128_BLOCK_BYTES, "big")
    return padded + length_block


def _xor_otp(digest: bytes, k_otp: bytes) -> bytes:
    """Aplica XOR exato de 16 bytes entre o digest universal e o one-time pad."""
    if len(digest) != MAC_TAG_BYTES:
        raise ValueError(f"digest deve ter exatamente {MAC_TAG_BYTES} bytes, recebeu {len(digest)}")
    if len(k_otp) != MAC_KEY_BYTES:
        raise ValueError(f"k_otp deve ter exatamente {MAC_KEY_BYTES} bytes, recebeu {len(k_otp)}")
    return bytes(a ^ b for a, b in zip(digest, k_otp, strict=True))


def universal_hash_gf128(k_hash: bytes, message: bytes) -> bytes:
    """
    Família universal de hash por avaliação polinomial em GF(2^128)
    com padding injetivo 0x80 || 0x00* e bloco de comprimento de 128 bits.

    H_k(m) = P_pad(m)(k) onde P_pad(m) é o polinômio cujos coeficientes
    são os blocos de 16 bytes da mensagem com padding injetivo.

    A probabilidade de colisão é limitada por (l-1)/2^128,
    onde l é o número de blocos após o padding.
    """
    if len(k_hash) != MAC_KEY_BYTES:
        raise ValueError(f"k_hash deve ter exatamente {MAC_KEY_BYTES} bytes, recebeu {len(k_hash)}")
    r = int.from_bytes(k_hash, "big")
    padded = _pad_message_gf128(message)
    coeffs = [
        int.from_bytes(padded[i : i + GF128_BLOCK_BYTES], "big")
        for i in range(0, len(padded), GF128_BLOCK_BYTES)
    ]
    h = GF2_128.eval_poly(coeffs, r)
    return h.to_bytes(MAC_TAG_BYTES, "big")


class WegmanCarterMAC:
    """
    Wegman-Carter MAC com estratos indexados por (signer, peer).

    Estrutura: MAC = H_k_hash(m) XOR k_otp
    - H: família universal de hash (GF(2^128)) com padding injetivo
    - k_otp: one-time pad de 16 bytes com uso único estrito

    Segurança informação-teórica: resistente a adversários com
    poder computacional ilimitado.
    """

    def __init__(self):
        # (signer, peer) -> list of (k_hash, k_otp)
        self.strata: dict[tuple[bytes, bytes], list[tuple[bytes, bytes]]] = {}
        self._sign_counter: dict[tuple[bytes, bytes], int] = {}
        self._used_indices: dict[tuple[bytes, bytes], set[int]] = {}

    def import_qkd_key(self, signer_id: bytes, peer_id: bytes, qkd_key: bytes) -> None:
        """Importa chave QKD e a associa ao par (signer, peer) com chaves de 16 bytes."""
        k_hash, k_otp = derive_keys(qkd_key, key_length=MAC_KEY_BYTES)
        key = (signer_id, peer_id)
        self.strata.setdefault(key, []).append((k_hash, k_otp))
        self._sign_counter.setdefault(key, 0)
        self._used_indices.setdefault(key, set())

    def get_key_material(
        self, signer_id: bytes, peer_id: bytes, idx: int
    ) -> tuple[bytes, bytes] | None:
        """Método público para acessar material de chave."""
        keys = self.strata.get((signer_id, peer_id))
        if not keys or idx < 0 or idx >= len(keys):
            return None
        return keys[idx]

    def is_key_used(self, signer_id: bytes, peer_id: bytes, idx: int) -> bool:
        """Indica se o índice OTP já foi consumido para o par (signer, peer)."""
        return idx in self._used_indices.get((signer_id, peer_id), set())

    def sign(
        self,
        signer_id: bytes,
        peer_id: bytes,
        message: bytes,
        key_idx: int | None = None,
    ) -> tuple[bytes, int] | None:
        """
        Assina com a chave compartilhada entre (signer, peer).
        Retorna (mac, key_idx), com tag MAC de 16 bytes (128 bits).
        Rejeita reuso de índice OTP com OTPReuseError.
        """
        key = (signer_id, peer_id)
        idx = self._sign_counter.get(key, 0) if key_idx is None else key_idx
        used = self._used_indices.setdefault(key, set())
        if idx in used:
            raise OTPReuseError(f"Índice OTP {idx} já foi consumido para o par informado")
        material = self.get_key_material(signer_id, peer_id, idx)
        if material is None:
            return None
        k_hash, k_otp = material
        h = universal_hash_gf128(k_hash, message)
        mac = _xor_otp(h, k_otp)
        used.add(idx)
        if idx == self._sign_counter.get(key, 0):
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
        expected = _xor_otp(h, k_otp)
        return hmac.compare_digest(expected, mac)
