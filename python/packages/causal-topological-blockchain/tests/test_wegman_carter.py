import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from wegman_carter import GF2_128, WegmanCarterMAC, derive_keys, universal_hash_gf128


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
    """
    Garante que extensões com bytes nulos e mensagens vazias/zeradas de tamanhos
    distintos produzam hashes distintos e sejam rejeitadas na verificação do MAC,
    além de rejeitar tags com comprimento diferente de 16 bytes.
    """
    k_hash, _ = derive_keys(b"shared_secret_key_for_ghash_length_block")

    messages = [
        b"pay 10",
        b"pay 10\x00",
        b"pay 10" + b"\x00" * 26,
        b"",
        b"\x00" * 16,
    ]
    hashes = [universal_hash_gf128(k_hash, msg) for msg in messages]
    assert len(set(hashes)) == len(messages)
    assert all(len(h) == 16 for h in hashes)

    mac = WegmanCarterMAC()
    signer_id = b"Alice"
    peer_id = b"Bob"
    mac.import_qkd_key(signer_id, peer_id, b"shared_secret_key_for_ghash_length_block")

    result = mac.sign(signer_id, peer_id, b"pay 10")
    assert result is not None
    mac_val, key_idx = result
    assert len(mac_val) == 16

    assert mac.verify(signer_id, peer_id, b"pay 10", mac_val, key_idx)
    assert not mac.verify(signer_id, peer_id, b"pay 10\x00", mac_val, key_idx)
    assert not mac.verify(signer_id, peer_id, b"pay 10" + b"\x00" * 26, mac_val, key_idx)

    # Rejeição explícita de tags com tamanho inválido (!= 16 bytes)
    assert not mac.verify(signer_id, peer_id, b"pay 10", mac_val[:15], key_idx)
    assert not mac.verify(signer_id, peer_id, b"pay 10", mac_val + b"\x00", key_idx)
    assert not mac.verify(signer_id, peer_id, b"pay 10", b"", key_idx)
