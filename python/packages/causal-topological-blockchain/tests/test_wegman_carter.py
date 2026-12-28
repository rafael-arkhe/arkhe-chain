import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

import pytest
from delayed_disclosure import DelayedKeyDisclosure
from wegman_carter import (
    GF2_128,
    MAC_KEY_BYTES,
    MAC_TAG_BYTES,
    OTPReuseError,
    WegmanCarterMAC,
    derive_keys,
    universal_hash_gf128,
)


def test_derive_keys():
    qkd_key = b"secret_qkd_key_1234567890"
    k_hash, k_otp = derive_keys(qkd_key, key_length=32)
    assert len(k_hash) == 32
    assert len(k_otp) == 32
    assert k_hash != k_otp


def test_gf2_128_mul():
    # Simple test for GF2_128 multiplication
    a = 2
    b = 3
    result = GF2_128.mul(a, b)
    assert result == 6  # Since 2 * 3 = 6 (in polynomial basis: x * (x + 1) = x^2 + x)


def test_wegman_carter_mac_sign_verify():
    mac = WegmanCarterMAC()
    signer_id = b"Alice"
    peer_id = b"Bob"
    qkd_key = b"shared_secret_key"

    # Import key material
    mac.import_qkd_key(signer_id, peer_id, qkd_key)

    message = b"Hello, this is a secure message."

    # Sign message
    result = mac.sign(signer_id, peer_id, message)
    assert result is not None
    mac_val, key_idx = result

    # Verify message
    is_valid = mac.verify(signer_id, peer_id, message, mac_val, key_idx)
    assert is_valid


def test_wegman_carter_mac_invalid_verification():
    mac = WegmanCarterMAC()
    signer_id = b"Alice"
    peer_id = b"Bob"
    qkd_key = b"shared_secret_key"

    mac.import_qkd_key(signer_id, peer_id, qkd_key)
    message = b"Hello, this is a secure message."

    result = mac.sign(signer_id, peer_id, message)
    assert result is not None
    mac_val, key_idx = result

    # Verify with different message
    wrong_message = b"Hello, this is a tampered message."
    is_valid = mac.verify(signer_id, peer_id, wrong_message, mac_val, key_idx)
    assert not is_valid


def test_no_trailing_zero_collision_or_forgery():
    """Teste consumidor/negativo: zeros à direita não podem colidir nem forjar MAC."""
    mac = WegmanCarterMAC()
    signer_id = b"Alice"
    peer_id = b"Bob"
    qkd_key = b"shared_secret_key_for_padding_test"
    mac.import_qkd_key(signer_id, peer_id, qkd_key)

    original = b"transfer:100"
    result = mac.sign(signer_id, peer_id, original)
    assert result is not None
    tag, key_idx = result
    assert len(tag) == MAC_TAG_BYTES
    assert mac.verify(signer_id, peer_id, original, tag, key_idx)

    # Tentativas de forja anexando bytes 0x00 (incluindo bloco inteiro de zeros)
    forged_variants = [
        original + b"\x00",
        original + b"\x00" * 4,
        original + b"\x00" * 16,
        original + b"\x00" * 26,
        original + b"\x00" * 32,
    ]
    for forged in forged_variants:
        assert not mac.verify(signer_id, peer_id, forged, tag, key_idx)

    # Mesmo controle via consumidor DelayedKeyDisclosure (auditoria pública)
    material = mac.get_key_material(signer_id, peer_id, key_idx)
    assert material is not None
    k_hash, k_otp = material
    disclosure = DelayedKeyDisclosure()
    disclosure.register(b"blk-forged", k_hash, k_otp, original + b"\x00", tag)
    disclosure.disclose(b"blk-forged")
    audit_result = disclosure.audit(b"blk-forged")
    assert audit_result["status"] == "audited"
    assert audit_result["mac_valid"] is False


def test_universal_hash_padding_injectivity_property():
    """Propriedade: padding 0x80 || 0x00* || len_128 distingue mensagens com zeros/0x80."""
    k_hash, _ = derive_keys(b"property_test_qkd_key", key_length=MAC_KEY_BYTES)
    distinct_messages = [
        b"",
        b"\x00",
        b"\x00" * 15,
        b"\x00" * 16,
        b"\x00" * 17,
        b"\x00" * 32,
        b"\x80",
        b"\x80" + b"\x00" * 15,
        b"a",
        b"a\x00",
        b"a\x80",
        b"a" * 15,
        b"a" * 15 + b"\x00",
        b"a" * 15 + b"\x80",
        b"a" * 16,
        b"a" * 16 + b"\x00",
        b"a" * 16 + b"\x00" * 16,
    ]
    digests = [universal_hash_gf128(k_hash, msg) for msg in distinct_messages]
    assert all(len(d) == MAC_TAG_BYTES for d in digests)
    assert len(set(digests)) == len(distinct_messages)


def test_key_length_validation_exact_16_bytes():
    """Garante chaves padrão de 16 bytes e rejeição de tamanhos inválidos."""
    k_hash, k_otp = derive_keys(b"qkd_key_default_16")
    assert len(k_hash) == MAC_KEY_BYTES
    assert len(k_otp) == MAC_KEY_BYTES
    assert k_hash != k_otp

    with pytest.raises(ValueError):
        universal_hash_gf128(b"\x01" * 15, b"msg")
    with pytest.raises(ValueError):
        universal_hash_gf128(b"\x01" * 32, b"msg")
    with pytest.raises(ValueError):
        derive_keys(b"", key_length=MAC_KEY_BYTES)
    with pytest.raises(ValueError):
        derive_keys(b"valid", key_length=0)
    with pytest.raises(ValueError):
        derive_keys(b"valid", key_length=33)

    mac = WegmanCarterMAC()
    mac.import_qkd_key(b"A", b"B", b"qkd_material")
    material = mac.get_key_material(b"A", b"B", 0)
    assert material is not None
    assert len(material[0]) == MAC_KEY_BYTES
    assert len(material[1]) == MAC_KEY_BYTES


def test_truncated_and_extended_tags_rejected():
    """Tags truncadas, estendidas ou com índice negativo devem ser rejeitadas."""
    mac = WegmanCarterMAC()
    signer_id, peer_id = b"Alice", b"Bob"
    mac.import_qkd_key(signer_id, peer_id, b"qkd_key_for_tag_lengths")
    message = b"authentic payload"

    result = mac.sign(signer_id, peer_id, message)
    assert result is not None
    tag, key_idx = result
    assert len(tag) == MAC_TAG_BYTES

    for cut in range(MAC_TAG_BYTES):
        assert not mac.verify(signer_id, peer_id, message, tag[:cut], key_idx)
    assert not mac.verify(signer_id, peer_id, message, tag + b"\x00", key_idx)
    assert not mac.verify(signer_id, peer_id, message, tag, -1)
    assert mac.get_key_material(signer_id, peer_id, -1) is None

    # Consumidor DelayedKeyDisclosure também rejeita tag truncada
    material = mac.get_key_material(signer_id, peer_id, key_idx)
    assert material is not None
    disclosure = DelayedKeyDisclosure()
    disclosure.register(b"blk-trunc", material[0], material[1], message, tag[:8])
    disclosure.disclose(b"blk-trunc")
    assert disclosure.audit(b"blk-trunc")["mac_valid"] is False


def test_otp_single_use_rejects_key_idx_reuse():
    """Cada índice OTP só pode ser usado uma única vez em sign()."""
    mac = WegmanCarterMAC()
    signer_id, peer_id = b"Alice", b"Bob"
    mac.import_qkd_key(signer_id, peer_id, b"qkd_key_0")
    mac.import_qkd_key(signer_id, peer_id, b"qkd_key_1")

    res0 = mac.sign(signer_id, peer_id, b"msg-0")
    res1 = mac.sign(signer_id, peer_id, b"msg-1")
    assert res0 is not None and res1 is not None
    assert res0[1] == 0
    assert res1[1] == 1
    assert mac.is_key_used(signer_id, peer_id, 0)
    assert mac.is_key_used(signer_id, peer_id, 1)

    # Esgotamento retorna None sem reutilizar índice
    assert mac.sign(signer_id, peer_id, b"msg-2") is None

    # Reuso explícito de key_idx já consumido deve falhar com OTPReuseError
    with pytest.raises(OTPReuseError):
        mac.sign(signer_id, peer_id, b"msg-reuse-explicit", key_idx=0)

    # Tentativa de reuso por manipulação do contador interno também deve falhar
    mac._sign_counter[(signer_id, peer_id)] = 0
    with pytest.raises(OTPReuseError):
        mac.sign(signer_id, peer_id, b"msg-reuse-counter")
