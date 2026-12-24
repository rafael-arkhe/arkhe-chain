#!/usr/bin/env python3
"""Verificador externo independente de recibos fotônicos V1/H5 (Perfis IETF 204/205/OpticalLane).

Utiliza exclusivamente a biblioteca padrão do Python (``argparse``, ``hashlib``, ``hmac``,
``json``, ``pathlib``, ``re``, ``struct``, ``sys``, ``unicodedata``, ``unittest``), sem importar
nenhum módulo de ``PhotonicFinalitySink``, ``arkhe-kernel`` ou ``arkhe-core``.

Opera em modo estritamente *fail-closed*: lê apenas o artefato hash-chained ``H5`` e a chave
pública Ed25519, re-deriva os digests BLAKE3/SHA-256 canônicos, reconcilia o fingerprint de I/O,
valida o encadeamento ``Ring 6`` + ``h5_root`` e verifica a assinatura Ed25519. Qualquer
divergência, campo desconhecido, chave duplicada, string não-NFC ou digest zero (``00..00``)
resulta em veredito ``FAIL_CLOSED`` e código de saída ``1``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import struct
import sys
import unicodedata
import unittest
from pathlib import Path
from typing import Any

PHOTONIC_H5_BUNDLE_SCHEMA = "arkhe-photonic-receipt-v1-h5/v1"
EXTERNAL_VERDICT_SCHEMA = "arkhe-photonic-receipt-verification-verdict/v1"

DOMAIN_OPTICAL_ACT = b"ARKHE:PHOTONIC:OPTICAL_ACT:v1\0"
DOMAIN_GNMI_EVIDENCE = b"ARKHE:PHOTONIC:GNMI_EVIDENCE:v1\0"
DOMAIN_IO_FINGERPRINT = b"ARKHE:PHOTONIC:IO_FINGERPRINT:v1\0"
DOMAIN_RING6_GENESIS = b"ARKHE:PHOTONIC:RING6_GENESIS:v1\0"
DOMAIN_RING6_LINK = b"ARKHE:PHOTONIC:RING6_LINK:v1\0"
DOMAIN_FINALITY_RECEIPT = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0"
DOMAIN_FINALITY_SIG = b"ARKHE:PHOTONIC:FINALITY_SIG:v1\0"
DOMAIN_H5_ROOT = b"ARKHE:PHOTONIC:H5_ROOT:v1\0"

VALID_PROFILES = frozenset({"ietf_204", "ietf_205", "optical_lane"})
MIN_WAVELENGTH_NM = 1260
MAX_WAVELENGTH_NM = 1675
MAX_ABS_BIAS_DRIFT_PM = 500
MIN_OSNR_MDBM = 10_000

HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")

BUNDLE_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "profile",
        "descriptor",
        "finality_receipt",
        "gnmi_evidence",
        "io_fingerprint",
        "ring6_chain",
        "h5_root",
        "public_key_hex",
    }
)
DESCRIPTOR_ALLOWED_KEYS = frozenset(
    {
        "act_id",
        "channel_id",
        "wavelength_nm",
        "modulation_format",
        "tx_power_mdbm",
        "policy_epoch",
        "nonce",
        "candidate_act_digest_blake3",
    }
)
RECEIPT_ALLOWED_KEYS = frozenset(
    {
        "receipt_id",
        "candidate_act_digest_blake3",
        "nonce",
        "policy_epoch",
        "fs_state",
        "decision",
        "issued_at_unix",
        "receipt_digest_sha256",
        "signature_hex",
    }
)
GNMI_ALLOWED_KEYS = frozenset(
    {
        "target_node",
        "path",
        "observed_wavelength_nm",
        "osnr_mdbm",
        "bias_drift_pm",
        "observed_at_unix",
        "telemetry_digest_blake3",
    }
)
IO_FINGERPRINT_ALLOWED_KEYS = frozenset(
    {
        "input_digest_blake3",
        "output_digest_blake3",
        "reconciled_digest_blake3",
        "reconciliation_status",
    }
)
RING6_LINK_ALLOWED_KEYS = frozenset(
    {
        "seq",
        "stage",
        "prev_hash_blake3",
        "policy_epoch",
        "safety_plane_epoch",
        "bias_drift_pm",
        "payload_digest_blake3",
        "verdict",
        "link_hash_blake3",
    }
)

# ---------------------------------------------------------------------------
# Implementação pura em stdlib de BLAKE3 (especificação oficial BLAKE3)
# ---------------------------------------------------------------------------

_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_BLAKE3_CHUNK_LEN = 1024
_BLAKE3_BLOCK_LEN = 64
_BLAKE3_CHUNK_START = 1 << 0
_BLAKE3_CHUNK_END = 1 << 1
_BLAKE3_PARENT = 1 << 2
_BLAKE3_ROOT = 1 << 3
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _blake3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _blake3_compress(
    cv: list[int], block_words: list[int], counter: int, block_len: int, flags: int
) -> list[int]:
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for round_idx in range(7):
        _blake3_g(state, 0, 4, 8, 12, m[0], m[1])
        _blake3_g(state, 1, 5, 9, 13, m[2], m[3])
        _blake3_g(state, 2, 6, 10, 14, m[4], m[5])
        _blake3_g(state, 3, 7, 11, 15, m[6], m[7])
        _blake3_g(state, 0, 5, 10, 15, m[8], m[9])
        _blake3_g(state, 1, 6, 11, 12, m[10], m[11])
        _blake3_g(state, 2, 7, 8, 13, m[12], m[13])
        _blake3_g(state, 3, 4, 9, 14, m[14], m[15])
        if round_idx < 6:
            m = [m[i] for i in _BLAKE3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _words_from_le_bytes(data: bytes) -> list[int]:
    padded = data + b"\x00" * (_BLAKE3_BLOCK_LEN - len(data))
    return list(struct.unpack("<16I", padded))


def _blake3_chunk_output(
    chunk: bytes, chunk_counter: int
) -> tuple[list[int], list[int], int, int, int]:
    cv = list(_BLAKE3_IV)
    pos = 0
    blocks_compressed = 0
    while len(chunk) - pos > _BLAKE3_BLOCK_LEN:
        block = chunk[pos : pos + _BLAKE3_BLOCK_LEN]
        flags = _BLAKE3_CHUNK_START if blocks_compressed == 0 else 0
        cv = _blake3_compress(
            cv, _words_from_le_bytes(block), chunk_counter, _BLAKE3_BLOCK_LEN, flags
        )[:8]
        pos += _BLAKE3_BLOCK_LEN
        blocks_compressed += 1
    tail = chunk[pos:]
    flags = _BLAKE3_CHUNK_END | (_BLAKE3_CHUNK_START if blocks_compressed == 0 else 0)
    return cv, _words_from_le_bytes(tail), chunk_counter, len(tail), flags


def blake3_digest(data: bytes) -> bytes:
    """Calcula o digest BLAKE3 de 32 bytes em Python puro (stdlib)."""
    cv_stack: list[list[int]] = []
    chunk_counter = 0
    pos = 0

    while len(data) - pos > _BLAKE3_CHUNK_LEN:
        chunk = data[pos : pos + _BLAKE3_CHUNK_LEN]
        cv, bw, ctr, blen, flags = _blake3_chunk_output(chunk, chunk_counter)
        chunk_cv = _blake3_compress(cv, bw, ctr, blen, flags)[:8]
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            left_cv = cv_stack.pop()
            parent_words = left_cv + chunk_cv
            chunk_cv = _blake3_compress(
                list(_BLAKE3_IV), parent_words, 0, _BLAKE3_BLOCK_LEN, _BLAKE3_PARENT
            )[:8]
            total_chunks >>= 1
        cv_stack.append(chunk_cv)
        pos += _BLAKE3_CHUNK_LEN

    last_chunk = data[pos:]
    cv, bw, ctr, blen, flags = _blake3_chunk_output(last_chunk, chunk_counter)
    if not cv_stack:
        out_words = _blake3_compress(cv, bw, ctr, blen, flags | _BLAKE3_ROOT)[:8]
        return struct.pack("<8I", *out_words)

    cur_cv = _blake3_compress(cv, bw, ctr, blen, flags)[:8]
    while len(cv_stack) > 1:
        left_cv = cv_stack.pop()
        cur_cv = _blake3_compress(
            list(_BLAKE3_IV), left_cv + cur_cv, 0, _BLAKE3_BLOCK_LEN, _BLAKE3_PARENT
        )[:8]
    left_cv = cv_stack.pop()
    out_words = _blake3_compress(
        list(_BLAKE3_IV),
        left_cv + cur_cv,
        0,
        _BLAKE3_BLOCK_LEN,
        _BLAKE3_PARENT | _BLAKE3_ROOT,
    )[:8]
    return struct.pack("<8I", *out_words)


# ---------------------------------------------------------------------------
# Implementação pura em stdlib de Ed25519 (RFC 8032 estrito)
# ---------------------------------------------------------------------------

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_IDENTITY = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (u * pow(v, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed_recover_x(_ED25519_BY, 0)
assert _ED25519_BX is not None
_ED25519_BASE = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)


def _ed_point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * _ED25519_D * t1 * t2) % _ED25519_P
    d = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (d - c) % _ED25519_P
    g = (d + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed_point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _ED25519_IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return acc


def _ed_point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    if (x1 * z2 - x2 * z1) % _ED25519_P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _ED25519_P != 0:
        return False
    return True


def _ed_point_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    y_int = int.from_bytes(encoded, "little")
    sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed_point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _ED25519_P - 2, _ED25519_P)
    x_aff = (x * z_inv) % _ED25519_P
    y_aff = (y * z_inv) % _ED25519_P
    encoded = y_aff | ((x_aff & 1) << 255)
    return encoded.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verifica uma assinatura Ed25519 (RFC 8032 estrito: s < L, chave não-trivial)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    if public_key == b"\x00" * 32 or signature == b"\x00" * 64:
        return False
    a_point = _ed_point_decode(public_key)
    if a_point is None:
        return False
    # Rejeita chaves públicas de ordem pequena (torsion points).
    if _ed_point_equal(_ed_point_mul(8, a_point), _ED25519_IDENTITY):
        return False
    r_bytes = signature[:32]
    r_point = _ed_point_decode(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    h = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(h, "little") % _ED25519_L
    lhs = _ed_point_mul(s, _ED25519_BASE)
    rhs = _ed_point_add(r_point, _ed_point_mul(k, a_point))
    return _ed_point_equal(lhs, rhs)


def _ed25519_sign_for_self_test(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Assina em Ed25519 exclusivamente para a suíte `--self-test` em stdlib."""
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    prefix = h[32:]
    pub = _ed_point_encode(_ed_point_mul(a, _ED25519_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_bytes = _ed_point_encode(_ed_point_mul(r, _ED25519_BASE))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return pub, r_bytes + s.to_bytes(32, "little")


# ---------------------------------------------------------------------------
# Utilitários canônicos (JSON estrito, NFC, digests e regras fail-closed)
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_zero_hex(value: Any, expected_len: int) -> bool:
    if not isinstance(value, str) or len(value) != expected_len:
        return False
    if not HEX_LOWER_RE.match(value):
        return False
    return value != ("0" * expected_len)


def _is_valid_ascii_token(value: Any, max_len: int) -> bool:
    if not isinstance(value, str) or not (1 <= len(value) <= max_len):
        return False
    return all(33 <= ord(ch) <= 126 for ch in value)


def _validate_nfc_recursive(value: Any, path: str, errors: list[str]) -> None:
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            errors.append(f"FAIL_CLOSED: string não normalizada em NFC em '{path}'")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _validate_nfc_recursive(item, f"{path}[{idx}]", errors)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or unicodedata.normalize("NFC", key) != key:
                errors.append(f"FAIL_CLOSED: chave JSON não normalizada em NFC em '{path}'")
            _validate_nfc_recursive(item, f"{path}.{key}", errors)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa JSON canônico UTF-8 compacto com chaves ordenadas lexicograficamente."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def blake3_domain_hex(domain: bytes, payload: Any) -> str:
    return blake3_digest(domain + canonical_json_bytes(payload)).hex()


def sha256_domain_hex(domain: bytes, payload: Any) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def ring6_genesis_prev_hash_blake3() -> str:
    return blake3_digest(DOMAIN_RING6_GENESIS + b"genesis").hex()


def compute_candidate_act_digest_blake3(descriptor: dict[str, Any]) -> str:
    payload = {
        "act_id": descriptor["act_id"],
        "channel_id": descriptor["channel_id"],
        "modulation_format": descriptor["modulation_format"],
        "nonce": descriptor["nonce"],
        "policy_epoch": descriptor["policy_epoch"],
        "tx_power_mdbm": descriptor["tx_power_mdbm"],
        "wavelength_nm": descriptor["wavelength_nm"],
    }
    return blake3_domain_hex(DOMAIN_OPTICAL_ACT, payload)


def compute_gnmi_telemetry_digest_blake3(gnmi: dict[str, Any]) -> str:
    payload = {
        "bias_drift_pm": gnmi["bias_drift_pm"],
        "observed_at_unix": gnmi["observed_at_unix"],
        "observed_wavelength_nm": gnmi["observed_wavelength_nm"],
        "osnr_mdbm": gnmi["osnr_mdbm"],
        "path": gnmi["path"],
        "target_node": gnmi["target_node"],
    }
    return blake3_domain_hex(DOMAIN_GNMI_EVIDENCE, payload)


def compute_io_reconciled_digest_blake3(
    profile: str,
    policy_epoch: int,
    nonce: str,
    input_digest_blake3: str,
    output_digest_blake3: str,
) -> str:
    payload = {
        "input_digest_blake3": input_digest_blake3,
        "nonce": nonce,
        "output_digest_blake3": output_digest_blake3,
        "policy_epoch": policy_epoch,
        "profile": profile,
    }
    return blake3_domain_hex(DOMAIN_IO_FINGERPRINT, payload)


def compute_ring6_link_hash_blake3(link: dict[str, Any]) -> str:
    payload = {
        "bias_drift_pm": link["bias_drift_pm"],
        "payload_digest_blake3": link["payload_digest_blake3"],
        "policy_epoch": link["policy_epoch"],
        "prev_hash_blake3": link["prev_hash_blake3"],
        "safety_plane_epoch": link["safety_plane_epoch"],
        "seq": link["seq"],
        "stage": link["stage"],
        "verdict": link["verdict"],
    }
    return blake3_domain_hex(DOMAIN_RING6_LINK, payload)


def compute_receipt_digest_sha256(profile: str, receipt: dict[str, Any]) -> str:
    payload = {
        "candidate_act_digest_blake3": receipt["candidate_act_digest_blake3"],
        "decision": receipt["decision"],
        "fs_state": receipt["fs_state"],
        "issued_at_unix": receipt["issued_at_unix"],
        "nonce": receipt["nonce"],
        "policy_epoch": receipt["policy_epoch"],
        "profile": profile,
    }
    return sha256_domain_hex(DOMAIN_FINALITY_RECEIPT, payload)


def compute_h5_root_sha256(bundle: dict[str, Any]) -> str:
    ring6_tip = bundle["ring6_chain"][-1]["link_hash_blake3"]
    payload = {
        "candidate_act_digest_blake3": bundle["descriptor"]["candidate_act_digest_blake3"],
        "io_fingerprint_digest_blake3": bundle["io_fingerprint"]["reconciled_digest_blake3"],
        "nonce": bundle["descriptor"]["nonce"],
        "policy_epoch": bundle["descriptor"]["policy_epoch"],
        "profile": bundle["profile"],
        "public_key_hex": bundle["public_key_hex"],
        "receipt_digest_sha256": bundle["finality_receipt"]["receipt_digest_sha256"],
        "ring6_tip_hash_blake3": ring6_tip,
    }
    return sha256_domain_hex(DOMAIN_H5_ROOT, payload)


def compute_signing_payload_bytes(bundle: dict[str, Any]) -> bytes:
    payload = {
        "candidate_act_digest_blake3": bundle["descriptor"]["candidate_act_digest_blake3"],
        "h5_root": bundle["h5_root"],
        "io_fingerprint_digest_blake3": bundle["io_fingerprint"]["reconciled_digest_blake3"],
        "nonce": bundle["descriptor"]["nonce"],
        "policy_epoch": bundle["descriptor"]["policy_epoch"],
        "profile": bundle["profile"],
        "receipt_digest_sha256": bundle["finality_receipt"]["receipt_digest_sha256"],
        "schema": bundle["schema"],
    }
    return DOMAIN_FINALITY_SIG + canonical_json_bytes(payload)


def _fail_verdict(
    errors: list[str],
    checks_passed: list[str],
    bundle_schema: str | None = None,
    h5_root: str | None = None,
) -> dict[str, Any]:
    verdict: dict[str, Any] = {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "FAIL_CLOSED",
        "checks_passed": checks_passed,
        "errors": errors,
    }
    if bundle_schema is not None:
        verdict["bundle_schema"] = bundle_schema
    if h5_root is not None:
        verdict["h5_root"] = h5_root
    return verdict


def _check_closed_keys(obj: Any, allowed: frozenset[str], label: str, errors: list[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"FAIL_CLOSED: {label} deve ser um objeto JSON")
        return False
    missing = sorted(allowed - set(obj.keys()))
    extra = sorted(set(obj.keys()) - allowed)
    if missing:
        errors.append(f"FAIL_CLOSED: campos obrigatórios ausentes em {label}: {', '.join(missing)}")
    if extra:
        errors.append(f"FAIL_CLOSED: campos desconhecidos proibidos em {label}: {', '.join(extra)}")
    return not missing and not extra


def verify_bundle_dict(bundle: Any, expected_public_key_hex: str | None = None) -> dict[str, Any]:
    """Verifica de forma independente e fail-closed um bundle `PhotonicH5BundleV1`."""
    checks_passed: list[str] = []
    errors: list[str] = []

    if not isinstance(bundle, dict):
        return _fail_verdict(["FAIL_CLOSED: raiz do bundle deve ser um objeto JSON"], [])

    bundle_schema = bundle.get("schema") if isinstance(bundle.get("schema"), str) else None
    h5_root = bundle.get("h5_root") if isinstance(bundle.get("h5_root"), str) else None

    _validate_nfc_recursive(bundle, "$", errors)
    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, h5_root)
    checks_passed.append("unicode_nfc")

    if not _check_closed_keys(bundle, BUNDLE_ALLOWED_KEYS, "bundle", errors):
        return _fail_verdict(errors, checks_passed, bundle_schema, h5_root)

    if bundle["schema"] != PHOTONIC_H5_BUNDLE_SCHEMA:
        errors.append(
            f"FAIL_CLOSED: schema inválido '{bundle['schema']}' "
            f"(esperado '{PHOTONIC_H5_BUNDLE_SCHEMA}')"
        )
    else:
        checks_passed.append("schema_v1_h5")

    if bundle["profile"] not in VALID_PROFILES:
        errors.append(f"FAIL_CLOSED: profile fotônico inválido '{bundle['profile']}'")
    else:
        checks_passed.append("photonic_profile")

    if not _is_non_zero_hex(bundle["h5_root"], 64):
        errors.append("FAIL_CLOSED: h5_root deve ser 64 hex minúsculos não-zero")
    if not _is_non_zero_hex(bundle["public_key_hex"], 64):
        errors.append("FAIL_CLOSED: public_key_hex deve ser 64 hex minúsculos não-zero")

    if expected_public_key_hex is not None:
        if not _is_non_zero_hex(expected_public_key_hex, 64):
            errors.append("FAIL_CLOSED: --public-key-hex fornecido é inválido ou zero")
        elif not isinstance(bundle["public_key_hex"], str) or not hmac.compare_digest(
            bundle["public_key_hex"], expected_public_key_hex
        ):
            errors.append("FAIL_CLOSED: public_key_hex do bundle diverge da chave pública fixada")
        else:
            checks_passed.append("pinned_public_key")

    descriptor = bundle["descriptor"]
    receipt = bundle["finality_receipt"]
    gnmi = bundle["gnmi_evidence"]
    io_fp = bundle["io_fingerprint"]
    ring6_chain = bundle["ring6_chain"]

    desc_ok = _check_closed_keys(descriptor, DESCRIPTOR_ALLOWED_KEYS, "descriptor", errors)
    rcpt_ok = _check_closed_keys(receipt, RECEIPT_ALLOWED_KEYS, "finality_receipt", errors)
    gnmi_ok = _check_closed_keys(gnmi, GNMI_ALLOWED_KEYS, "gnmi_evidence", errors)
    io_ok = _check_closed_keys(io_fp, IO_FINGERPRINT_ALLOWED_KEYS, "io_fingerprint", errors)

    if not isinstance(ring6_chain, list) or len(ring6_chain) == 0:
        errors.append("FAIL_CLOSED: ring6_chain deve ser uma lista não vazia")
        ring6_struct_ok = False
    else:
        ring6_struct_ok = all(
            _check_closed_keys(link, RING6_LINK_ALLOWED_KEYS, f"ring6_chain[{i}]", errors)
            for i, link in enumerate(ring6_chain)
        )

    if errors or not (desc_ok and rcpt_ok and gnmi_ok and io_ok and ring6_struct_ok):
        return _fail_verdict(errors, checks_passed, bundle_schema, h5_root)

    # 1. Validação estrutural de `descriptor` e re-derivação BLAKE3
    if not _is_valid_ascii_token(descriptor["act_id"], 128):
        errors.append("FAIL_CLOSED: descriptor.act_id inválido")
    if not _is_valid_ascii_token(descriptor["channel_id"], 64):
        errors.append("FAIL_CLOSED: descriptor.channel_id inválido")
    if not _is_valid_ascii_token(descriptor["modulation_format"], 64):
        errors.append("FAIL_CLOSED: descriptor.modulation_format inválido")
    if not _is_strict_int(descriptor["wavelength_nm"]) or not (
        MIN_WAVELENGTH_NM <= descriptor["wavelength_nm"] <= MAX_WAVELENGTH_NM
    ):
        errors.append("FAIL_CLOSED: descriptor.wavelength_nm fora da faixa óptica permitida")
    if not _is_strict_int(descriptor["tx_power_mdbm"]):
        errors.append("FAIL_CLOSED: descriptor.tx_power_mdbm deve ser inteiro")
    if not _is_strict_int(descriptor["policy_epoch"]) or descriptor["policy_epoch"] < 1:
        errors.append("FAIL_CLOSED: descriptor.policy_epoch deve ser inteiro >= 1")
    if not _is_non_zero_hex(descriptor["nonce"], 32):
        errors.append("FAIL_CLOSED: descriptor.nonce deve ser 32 hex minúsculos não-zero")
    if not _is_non_zero_hex(descriptor["candidate_act_digest_blake3"], 64):
        errors.append(
            "FAIL_CLOSED: descriptor.candidate_act_digest_blake3 deve ser 64 hex não-zero"
        )

    # 2. Validação estrutural de `gnmi_evidence`
    if not _is_valid_ascii_token(gnmi["target_node"], 128):
        errors.append("FAIL_CLOSED: gnmi_evidence.target_node inválido")
    if not _is_valid_ascii_token(gnmi["path"], 256) or not gnmi["path"].startswith("/"):
        errors.append("FAIL_CLOSED: gnmi_evidence.path inválido")
    if (
        not _is_strict_int(gnmi["observed_wavelength_nm"])
        or gnmi["observed_wavelength_nm"] != descriptor["wavelength_nm"]
    ):
        errors.append(
            "FAIL_CLOSED: gnmi_evidence.observed_wavelength_nm diverge de descriptor.wavelength_nm"
        )
    if not _is_strict_int(gnmi["osnr_mdbm"]) or gnmi["osnr_mdbm"] < MIN_OSNR_MDBM:
        errors.append("FAIL_CLOSED: gnmi_evidence.osnr_mdbm abaixo do piso mínimo")
    if (
        not _is_strict_int(gnmi["bias_drift_pm"])
        or abs(gnmi["bias_drift_pm"]) > MAX_ABS_BIAS_DRIFT_PM
    ):
        errors.append("FAIL_CLOSED: gnmi_evidence.bias_drift_pm fora do envelope seguro")
    if not _is_strict_int(gnmi["observed_at_unix"]) or gnmi["observed_at_unix"] < 1:
        errors.append("FAIL_CLOSED: gnmi_evidence.observed_at_unix inválido")
    if not _is_non_zero_hex(gnmi["telemetry_digest_blake3"], 64):
        errors.append("FAIL_CLOSED: gnmi_evidence.telemetry_digest_blake3 deve ser 64 hex não-zero")

    # 3. Validação estrutural de `finality_receipt`
    if not _is_non_zero_hex(receipt["receipt_id"], 64):
        errors.append("FAIL_CLOSED: finality_receipt.receipt_id deve ser 64 hex não-zero")
    if not _is_non_zero_hex(receipt["candidate_act_digest_blake3"], 64):
        errors.append(
            "FAIL_CLOSED: finality_receipt.candidate_act_digest_blake3 deve ser 64 hex não-zero"
        )
    if not _is_non_zero_hex(receipt["nonce"], 32):
        errors.append("FAIL_CLOSED: finality_receipt.nonce deve ser 32 hex não-zero")
    if not _is_strict_int(receipt["policy_epoch"]) or receipt["policy_epoch"] < 1:
        errors.append("FAIL_CLOSED: finality_receipt.policy_epoch deve ser >= 1")
    if receipt["fs_state"] != "consumed":
        errors.append(
            f"FAIL_CLOSED: finality_receipt.fs_state deve ser 'consumed' (recebido '{receipt['fs_state']}')"
        )
    if receipt["decision"] != "allow":
        errors.append(
            f"FAIL_CLOSED: finality_receipt.decision deve ser 'allow' (recebido '{receipt['decision']}')"
        )
    if not _is_strict_int(receipt["issued_at_unix"]) or receipt["issued_at_unix"] < 1:
        errors.append("FAIL_CLOSED: finality_receipt.issued_at_unix inválido")
    if not _is_non_zero_hex(receipt["receipt_digest_sha256"], 64):
        errors.append(
            "FAIL_CLOSED: finality_receipt.receipt_digest_sha256 deve ser 64 hex não-zero"
        )
    if not _is_non_zero_hex(receipt["signature_hex"], 128):
        errors.append("FAIL_CLOSED: finality_receipt.signature_hex deve ser 128 hex não-zero")

    if receipt["candidate_act_digest_blake3"] != descriptor["candidate_act_digest_blake3"]:
        errors.append(
            "FAIL_CLOSED: finality_receipt.candidate_act_digest_blake3 diverge de descriptor"
        )
    if receipt["nonce"] != descriptor["nonce"]:
        errors.append("FAIL_CLOSED: finality_receipt.nonce diverge de descriptor.nonce")
    if receipt["policy_epoch"] != descriptor["policy_epoch"]:
        errors.append(
            "FAIL_CLOSED: finality_receipt.policy_epoch diverge de descriptor.policy_epoch"
        )

    # 4. Validação estrutural de `io_fingerprint`
    if io_fp["reconciliation_status"] != "matched":
        errors.append("FAIL_CLOSED: io_fingerprint.reconciliation_status deve ser 'matched'")
    if not _is_non_zero_hex(io_fp["input_digest_blake3"], 64):
        errors.append("FAIL_CLOSED: io_fingerprint.input_digest_blake3 inválido ou zero")
    if not _is_non_zero_hex(io_fp["output_digest_blake3"], 64):
        errors.append("FAIL_CLOSED: io_fingerprint.output_digest_blake3 inválido ou zero")
    if not _is_non_zero_hex(io_fp["reconciled_digest_blake3"], 64):
        errors.append("FAIL_CLOSED: io_fingerprint.reconciled_digest_blake3 inválido ou zero")

    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, h5_root)

    # 5. Re-derivação independente dos digests BLAKE3 e SHA-256
    expected_act_digest = compute_candidate_act_digest_blake3(descriptor)
    if not hmac.compare_digest(descriptor["candidate_act_digest_blake3"], expected_act_digest):
        errors.append(
            "FAIL_CLOSED: descriptor.candidate_act_digest_blake3 diverge do cálculo canônico BLAKE3"
        )
    else:
        checks_passed.append("descriptor_digest_blake3")

    expected_gnmi_digest = compute_gnmi_telemetry_digest_blake3(gnmi)
    if not hmac.compare_digest(gnmi["telemetry_digest_blake3"], expected_gnmi_digest):
        errors.append(
            "FAIL_CLOSED: gnmi_evidence.telemetry_digest_blake3 diverge do cálculo canônico BLAKE3"
        )
    else:
        checks_passed.append("gnmi_telemetry_digest_blake3")

    if not hmac.compare_digest(io_fp["input_digest_blake3"], expected_act_digest):
        errors.append(
            "FAIL_CLOSED: io_fingerprint.input_digest_blake3 diverge de candidate_act_digest_blake3"
        )
    if not hmac.compare_digest(io_fp["output_digest_blake3"], expected_gnmi_digest):
        errors.append(
            "FAIL_CLOSED: io_fingerprint.output_digest_blake3 diverge de telemetry_digest_blake3"
        )
    expected_io_digest = compute_io_reconciled_digest_blake3(
        bundle["profile"],
        descriptor["policy_epoch"],
        descriptor["nonce"],
        io_fp["input_digest_blake3"],
        io_fp["output_digest_blake3"],
    )
    if not hmac.compare_digest(io_fp["reconciled_digest_blake3"], expected_io_digest):
        errors.append(
            "FAIL_CLOSED: io_fingerprint.reconciled_digest_blake3 diverge do cálculo canônico BLAKE3"
        )
    else:
        checks_passed.append("io_fingerprint_reconciled")

    # 6. Verificação explícita da cadeia hash-chained `Ring 6`
    expected_prev = ring6_genesis_prev_hash_blake3()
    ring6_ok = True
    for idx, link in enumerate(ring6_chain):
        if not _is_strict_int(link["seq"]) or link["seq"] != idx:
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].seq deve ser {idx}")
            ring6_ok = False
        if not _is_valid_ascii_token(link["stage"], 64):
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].stage inválido")
            ring6_ok = False
        if not _is_non_zero_hex(link["prev_hash_blake3"], 64) or not hmac.compare_digest(
            link["prev_hash_blake3"], expected_prev
        ):
            errors.append(
                f"FAIL_CLOSED: ring6_chain[{idx}].prev_hash_blake3 quebra o encadeamento Ring 6"
            )
            ring6_ok = False
        if (
            not _is_strict_int(link["policy_epoch"])
            or link["policy_epoch"] != descriptor["policy_epoch"]
        ):
            errors.append(
                f"FAIL_CLOSED: ring6_chain[{idx}].policy_epoch diverge de descriptor.policy_epoch"
            )
            ring6_ok = False
        if not _is_strict_int(link["safety_plane_epoch"]) or link["safety_plane_epoch"] < 1:
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].safety_plane_epoch deve ser >= 1")
            ring6_ok = False
        if (
            not _is_strict_int(link["bias_drift_pm"])
            or abs(link["bias_drift_pm"]) > MAX_ABS_BIAS_DRIFT_PM
        ):
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].bias_drift_pm fora do envelope seguro")
            ring6_ok = False
        if not _is_non_zero_hex(link["payload_digest_blake3"], 64):
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].payload_digest_blake3 inválido ou zero")
            ring6_ok = False
        if link["verdict"] != "admitted":
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].verdict deve ser 'admitted'")
            ring6_ok = False
        if not _is_non_zero_hex(link["link_hash_blake3"], 64):
            errors.append(f"FAIL_CLOSED: ring6_chain[{idx}].link_hash_blake3 inválido ou zero")
            ring6_ok = False
            continue
        expected_link_hash = compute_ring6_link_hash_blake3(link)
        if not hmac.compare_digest(link["link_hash_blake3"], expected_link_hash):
            errors.append(
                f"FAIL_CLOSED: ring6_chain[{idx}].link_hash_blake3 diverge do cálculo canônico BLAKE3"
            )
            ring6_ok = False
        expected_prev = link["link_hash_blake3"]

    if ring6_ok:
        if not hmac.compare_digest(ring6_chain[0]["payload_digest_blake3"], expected_act_digest):
            errors.append(
                "FAIL_CLOSED: ring6_chain[0].payload_digest_blake3 não vincula candidate_act_digest_blake3"
            )
            ring6_ok = False
        if not hmac.compare_digest(ring6_chain[-1]["payload_digest_blake3"], expected_io_digest):
            errors.append(
                "FAIL_CLOSED: ring6_chain[-1].payload_digest_blake3 não vincula io_fingerprint"
            )
            ring6_ok = False
        if ring6_chain[-1]["bias_drift_pm"] != gnmi["bias_drift_pm"]:
            errors.append(
                "FAIL_CLOSED: ring6_chain[-1].bias_drift_pm diverge de gnmi_evidence.bias_drift_pm"
            )
            ring6_ok = False
    if ring6_ok:
        checks_passed.append("ring6_hash_chain")

    # 7. Re-derivação do digest SHA-256 do recibo e da raiz H5
    expected_receipt_digest = compute_receipt_digest_sha256(bundle["profile"], receipt)
    if not hmac.compare_digest(
        receipt["receipt_digest_sha256"], expected_receipt_digest
    ) or not hmac.compare_digest(receipt["receipt_id"], expected_receipt_digest):
        errors.append(
            "FAIL_CLOSED: finality_receipt.receipt_digest_sha256 ou receipt_id diverge do cálculo canônico SHA-256"
        )
    else:
        checks_passed.append("receipt_digest_sha256")

    expected_h5_root = compute_h5_root_sha256(bundle)
    if not hmac.compare_digest(bundle["h5_root"], expected_h5_root):
        errors.append("FAIL_CLOSED: h5_root diverge do cálculo canônico SHA-256")
    else:
        checks_passed.append("h5_root_sha256")

    # 8. Verificação da assinatura Ed25519 sobre o payload canônico
    signing_payload = compute_signing_payload_bytes(bundle)
    pub_bytes = bytes.fromhex(bundle["public_key_hex"])
    sig_bytes = bytes.fromhex(receipt["signature_hex"])
    if not ed25519_verify(pub_bytes, signing_payload, sig_bytes):
        errors.append("FAIL_CLOSED: assinatura Ed25519 inválida para o bundle fotônico H5")
    else:
        checks_passed.append("ed25519_signature")

    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, h5_root)

    return {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "PASS",
        "bundle_schema": bundle_schema,
        "profile": bundle["profile"],
        "h5_root": expected_h5_root,
        "receipt_digest_sha256": expected_receipt_digest,
        "checks_passed": checks_passed,
        "errors": [],
    }


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada '{key}'")
        obj[key] = value
    return obj


def verify_bundle_json_text(
    raw_json: str, expected_public_key_hex: str | None = None
) -> dict[str, Any]:
    """Analisa JSON estrito (rejeitando chaves duplicadas) e verifica o bundle em modo fail-closed."""
    try:
        parsed = json.loads(raw_json, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return _fail_verdict(
            [f"FAIL_CLOSED: JSON inválido na entrada do bundle fotônico: {detail}"],
            [],
        )
    return verify_bundle_dict(parsed, expected_public_key_hex=expected_public_key_hex)


# ---------------------------------------------------------------------------
# Auto-teste isolado (--self-test)
# ---------------------------------------------------------------------------


def _build_self_test_bundle(profile: str = "ietf_204", seed_byte: int = 0x11) -> dict[str, Any]:
    seed = bytes([seed_byte]) * 32
    issued_at_unix = 1_766_500_200
    nonce = f"{seed_byte:02x}" * 16
    policy_epoch = 14
    wavelength_nm = 1550 if profile != "optical_lane" else 1310

    descriptor: dict[str, Any] = {
        "act_id": f"act-self-test-{profile}",
        "channel_id": "ch-cband-001",
        "wavelength_nm": wavelength_nm,
        "modulation_format": "dp_16qam" if profile == "ietf_204" else "pam4",
        "tx_power_mdbm": 200,
        "policy_epoch": policy_epoch,
        "nonce": nonce,
        "candidate_act_digest_blake3": "",
    }
    descriptor["candidate_act_digest_blake3"] = compute_candidate_act_digest_blake3(descriptor)

    gnmi: dict[str, Any] = {
        "target_node": "roadm-sp-01.arkhe.net",
        "path": "/openconfig-optical-amplifier:optical-amplifier/state/actual-gain",
        "observed_wavelength_nm": wavelength_nm,
        "osnr_mdbm": 24_500,
        "bias_drift_pm": 10,
        "observed_at_unix": issued_at_unix - 1,
        "telemetry_digest_blake3": "",
    }
    gnmi["telemetry_digest_blake3"] = compute_gnmi_telemetry_digest_blake3(gnmi)

    reconciled = compute_io_reconciled_digest_blake3(
        profile,
        policy_epoch,
        nonce,
        descriptor["candidate_act_digest_blake3"],
        gnmi["telemetry_digest_blake3"],
    )
    io_fp = {
        "input_digest_blake3": descriptor["candidate_act_digest_blake3"],
        "output_digest_blake3": gnmi["telemetry_digest_blake3"],
        "reconciled_digest_blake3": reconciled,
        "reconciliation_status": "matched",
    }

    link0: dict[str, Any] = {
        "seq": 0,
        "stage": "R5_POLICY_ADMIT",
        "prev_hash_blake3": ring6_genesis_prev_hash_blake3(),
        "policy_epoch": policy_epoch,
        "safety_plane_epoch": 5,
        "bias_drift_pm": 6,
        "payload_digest_blake3": descriptor["candidate_act_digest_blake3"],
        "verdict": "admitted",
        "link_hash_blake3": "",
    }
    link0["link_hash_blake3"] = compute_ring6_link_hash_blake3(link0)

    link1: dict[str, Any] = {
        "seq": 1,
        "stage": "R8_H5_RECONCILE",
        "prev_hash_blake3": link0["link_hash_blake3"],
        "policy_epoch": policy_epoch,
        "safety_plane_epoch": 5,
        "bias_drift_pm": gnmi["bias_drift_pm"],
        "payload_digest_blake3": reconciled,
        "verdict": "admitted",
        "link_hash_blake3": "",
    }
    link1["link_hash_blake3"] = compute_ring6_link_hash_blake3(link1)

    receipt: dict[str, Any] = {
        "receipt_id": "",
        "candidate_act_digest_blake3": descriptor["candidate_act_digest_blake3"],
        "nonce": nonce,
        "policy_epoch": policy_epoch,
        "fs_state": "consumed",
        "decision": "allow",
        "issued_at_unix": issued_at_unix,
        "receipt_digest_sha256": "",
        "signature_hex": "",
    }
    receipt_digest = compute_receipt_digest_sha256(profile, receipt)
    receipt["receipt_id"] = receipt_digest
    receipt["receipt_digest_sha256"] = receipt_digest

    pub_bytes, _ = _ed25519_sign_for_self_test(seed, b"")
    bundle: dict[str, Any] = {
        "schema": PHOTONIC_H5_BUNDLE_SCHEMA,
        "profile": profile,
        "descriptor": descriptor,
        "finality_receipt": receipt,
        "gnmi_evidence": gnmi,
        "io_fingerprint": io_fp,
        "ring6_chain": [link0, link1],
        "h5_root": "",
        "public_key_hex": pub_bytes.hex(),
    }
    bundle["h5_root"] = compute_h5_root_sha256(bundle)
    _, sig_bytes = _ed25519_sign_for_self_test(seed, compute_signing_payload_bytes(bundle))
    bundle["finality_receipt"]["signature_hex"] = sig_bytes.hex()
    return bundle


class TestVerifyPhotonicReceiptV1H5(unittest.TestCase):
    """Testes independentes (positivos e negativos fail-closed) do verificador fotônico H5."""

    def test_blake3_matches_official_test_vectors(self) -> None:
        self.assertEqual(
            blake3_digest(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            blake3_digest(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Vetor BLAKE3 para 2049 bytes (3 chunks / árvore Merkle, validado contra crate `blake3`).
        multi_chunk = bytes([i % 251 for i in range(2049)])
        self.assertEqual(
            blake3_digest(multi_chunk).hex(),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        )

    def test_accepts_valid_bundles_for_all_profiles(self) -> None:
        for idx, profile in enumerate(("ietf_204", "ietf_205", "optical_lane"), start=1):
            bundle = _build_self_test_bundle(profile, seed_byte=0x10 + idx)
            verdict = verify_bundle_dict(bundle, expected_public_key_hex=bundle["public_key_hex"])
            self.assertEqual(verdict["status"], "PASS", f"profile={profile}: {verdict}")
            self.assertEqual(verdict["errors"], [])

    def test_rejects_tampering_zero_digest_duplicate_keys_and_non_nfc(self) -> None:
        base = _build_self_test_bundle("ietf_204", seed_byte=0x2A)

        tampered_wl = json.loads(json.dumps(base))
        tampered_wl["descriptor"]["wavelength_nm"] = 1551
        self.assertEqual(verify_bundle_dict(tampered_wl)["status"], "FAIL_CLOSED")

        tampered_epoch = json.loads(json.dumps(base))
        tampered_epoch["descriptor"]["policy_epoch"] = 99
        self.assertEqual(verify_bundle_dict(tampered_epoch)["status"], "FAIL_CLOSED")

        tampered_nonce = json.loads(json.dumps(base))
        tampered_nonce["descriptor"]["nonce"] = "f" * 32
        self.assertEqual(verify_bundle_dict(tampered_nonce)["status"], "FAIL_CLOSED")

        tampered_io = json.loads(json.dumps(base))
        tampered_io["io_fingerprint"]["reconciled_digest_blake3"] = "a" * 64
        self.assertEqual(verify_bundle_dict(tampered_io)["status"], "FAIL_CLOSED")

        tampered_sig = json.loads(json.dumps(base))
        sig_bytes = bytearray.fromhex(tampered_sig["finality_receipt"]["signature_hex"])
        sig_bytes[-1] ^= 0x01
        tampered_sig["finality_receipt"]["signature_hex"] = sig_bytes.hex()
        self.assertEqual(verify_bundle_dict(tampered_sig)["status"], "FAIL_CLOSED")

        zero_digest = json.loads(json.dumps(base))
        zero_digest["h5_root"] = "0" * 64
        self.assertEqual(verify_bundle_dict(zero_digest)["status"], "FAIL_CLOSED")

        non_nfc = json.loads(json.dumps(base))
        non_nfc["descriptor"]["act_id"] = "act-e\u0301"
        verdict_nfc = verify_bundle_dict(non_nfc)
        self.assertEqual(verdict_nfc["status"], "FAIL_CLOSED")
        self.assertTrue(any("NFC" in err for err in verdict_nfc["errors"]), verdict_nfc)

        raw_valid = json.dumps(base)
        dup_json = '{"h5_root":"' + ("b" * 64) + '",' + raw_valid[1:]
        verdict_dup = verify_bundle_json_text(dup_json)
        self.assertEqual(verdict_dup["status"], "FAIL_CLOSED")
        self.assertTrue(any("duplicada" in err for err in verdict_dup["errors"]), verdict_dup)


def _run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador externo independente de recibos fotônicos V1/H5 "
            "(Perfis IETF 204, IETF 205 e OpticalLane)."
        )
    )
    parser.add_argument(
        "bundle_path",
        nargs="?",
        default="-",
        help="Caminho para o JSON do bundle PhotonicH5BundleV1 ou '-' para stdin.",
    )
    parser.add_argument(
        "--public-key-hex",
        default=None,
        help="Chave pública Ed25519 (64 hex minúsculos) fixada para verificação estrita.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa a suíte interna de auto-teste do verificador e encerra.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    try:
        if args.bundle_path == "-":
            raw = sys.stdin.read()
        else:
            path = Path(args.bundle_path)
            if not path.is_file():
                verdict = _fail_verdict(
                    [f"FAIL_CLOSED: arquivo de bundle não encontrado: {path}"],
                    [],
                )
                print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
                return 1
            raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        verdict = _fail_verdict(
            [f"FAIL_CLOSED: falha ao ler entrada '{args.bundle_path}': {exc}"],
            [],
        )
        print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
        return 1

    verdict = verify_bundle_json_text(raw, expected_public_key_hex=args.public_key_hex)
    print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
