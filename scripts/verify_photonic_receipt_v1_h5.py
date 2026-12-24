#!/usr/bin/env python3
"""Verificador externo independente de recibos fotônicos V1/H5 (Perfis IETF 204/205/Optical-Lane).

Utiliza exclusivamente a biblioteca padrão do Python (``argparse``, ``hashlib``, ``hmac``,
``json``, ``pathlib``, ``re``, ``struct``, ``sys``, ``unicodedata``, ``unittest``), sem importar
nenhum módulo de ``PhotonicFinalitySink``, ``arkhe-kernel`` ou ``arkhe-core``. Opera em modo
estritamente *fail-closed*: qualquer divergência de esquema, chaves duplicadas, campos
desconhecidos, normalização NFC, digests zerados (``00..00``), reconciliação de fingerprint de I/O,
encadeamento ``H5``/``Ring 6`` ou assinatura ``Ed25519`` resulta em veredito ``FAIL_CLOSED`` e
código de saída ``1``.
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

RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]"
V1_H5_RECONCILIATION_ROUTE = "FS -> R6 -> H5 + L5 + V1"

DOMAIN_PHOTONIC_DESCRIPTOR = b"ARKHE:PHOTONIC:DESCRIPTOR:v1\0"
DOMAIN_PHOTONIC_GNMI_EVIDENCE = b"ARKHE:PHOTONIC:GNMI_EVIDENCE:v1\0"
DOMAIN_PHOTONIC_IO_FINGERPRINT = b"ARKHE:PHOTONIC:IO_FINGERPRINT:v1\0"
DOMAIN_PHOTONIC_RING6_CHAIN = b"ARKHE:PHOTONIC:RING6_CHAIN:v1\0"
DOMAIN_PHOTONIC_V1_LOG = b"ARKHE:PHOTONIC:V1_LOG:v1\0"
DOMAIN_PHOTONIC_H5_ANCHOR = b"ARKHE:PHOTONIC:H5_ANCHOR:v1\0"
DOMAIN_PHOTONIC_FINALITY_RECEIPT = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0"
DOMAIN_PHOTONIC_H5_ROOT = b"ARKHE:PHOTONIC:H5_ROOT:v1\0"
DOMAIN_PHOTONIC_ED25519_SIGN = b"ARKHE:PHOTONIC:ED25519_H5_ROOT:v1\0"

VALID_PHOTONIC_PROFILES = frozenset({"ietf_204", "ietf_205", "optical_lane"})
MIN_WAVELENGTH_NM = 1260
MAX_WAVELENGTH_NM = 1675
MIN_OPTICAL_POWER_DBM_X100 = -4000
MAX_OPTICAL_POWER_DBM_X100 = 2000
MAX_BIAS_DRIFT_PPM = 500

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")

BUNDLE_REQUIRED_KEYS = frozenset(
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
DESCRIPTOR_REQUIRED_KEYS = frozenset(
    {
        "candidate_act_digest",
        "device_id",
        "lane_id",
        "wavelength_nm",
        "grid_spacing_ghz",
        "optical_power_dbm_x100",
        "policy_epoch",
        "safety_plane_epoch",
        "nonce",
    }
)
GNMI_REQUIRED_KEYS = frozenset(
    {
        "subscription_path",
        "observed_wavelength_nm",
        "bias_current_ma_x100",
        "bias_drift_ppm",
        "osnr_db_x100",
        "collected_at_unix",
        "telemetry_digest_blake3",
    }
)
IO_FINGERPRINT_REQUIRED_KEYS = frozenset(
    {
        "input_frame_digest_blake3",
        "output_frame_digest_blake3",
        "lane_calibration_digest_blake3",
        "reconciliation_digest_sha256",
    }
)
RING6_REQUIRED_KEYS = frozenset(
    {
        "escalation_path",
        "reconciliation_route",
        "verdict",
        "policy_epoch",
        "safety_plane_epoch",
        "prev_link_digest_sha256",
        "bias_drift_link_digest_sha256",
    }
)
FINALITY_RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "receipt_id",
        "fs_state",
        "g0_decision",
        "issued_at_unix",
        "descriptor_digest_blake3",
        "v1_log_digest_sha256",
        "h5_anchor_digest_sha256",
        "receipt_digest_blake3",
        "signature_ed25519_hex",
    }
)

# ---------------------------------------------------------------------------
# BLAKE3 puro em biblioteca padrão Python (sem dependências externas)
# ---------------------------------------------------------------------------

_B3_IV = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8
_B3_MASK32 = 0xFFFFFFFF


def _b3_rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _B3_MASK32


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _B3_MASK32
    state[d] = _b3_rotr(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _B3_MASK32
    state[b] = _b3_rotr(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _B3_MASK32
    state[d] = _b3_rotr(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _B3_MASK32
    state[b] = _b3_rotr(state[b] ^ state[c], 7)


def _b3_round(state: list[int], msg: list[int]) -> None:
    _b3_g(state, 0, 4, 8, 12, msg[0], msg[1])
    _b3_g(state, 1, 5, 9, 13, msg[2], msg[3])
    _b3_g(state, 2, 6, 10, 14, msg[4], msg[5])
    _b3_g(state, 3, 7, 11, 15, msg[6], msg[7])
    _b3_g(state, 0, 5, 10, 15, msg[8], msg[9])
    _b3_g(state, 1, 6, 11, 12, msg[10], msg[11])
    _b3_g(state, 2, 7, 8, 13, msg[12], msg[13])
    _b3_g(state, 3, 4, 9, 14, msg[14], msg[15])


def _b3_words(block: bytes) -> list[int]:
    return list(struct.unpack("<16I", block + b"\0" * (64 - len(block))))


def _b3_compress(
    cv: list[int], msg: list[int], counter: int, block_len: int, flags: int
) -> list[int]:
    state = (
        list(cv)
        + _B3_IV[:4]
        + [counter & _B3_MASK32, (counter >> 32) & _B3_MASK32, block_len, flags]
    )
    m = list(msg)
    for round_idx in range(7):
        _b3_round(state, m)
        if round_idx != 6:
            m = [m[j] for j in _B3_PERM]
    return [
        ((state[i] ^ state[i + 8]) if i < 8 else (state[i] ^ cv[i - 8])) & _B3_MASK32
        for i in range(16)
    ]


class _Blake3Output:
    __slots__ = ("cv", "msg", "counter", "block_len", "flags")

    def __init__(
        self, cv: list[int], msg: list[int], counter: int, block_len: int, flags: int
    ) -> None:
        self.cv = cv
        self.msg = msg
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> list[int]:
        return _b3_compress(self.cv, self.msg, self.counter, self.block_len, self.flags)[:8]

    def root_bytes(self) -> bytes:
        words = _b3_compress(self.cv, self.msg, 0, self.block_len, self.flags | _B3_ROOT)
        return b"".join(struct.pack("<I", w) for w in words)[:32]


def _b3_chunk_output(chunk: bytes, counter: int) -> _Blake3Output:
    cv = _B3_IV.copy()
    num_blocks = max(1, (len(chunk) + 63) // 64)
    for i in range(num_blocks):
        block = chunk[i * 64 : (i + 1) * 64]
        flags = _B3_CHUNK_START if i == 0 else 0
        if i == num_blocks - 1:
            return _Blake3Output(cv, _b3_words(block), counter, len(block), flags | _B3_CHUNK_END)
        cv = _b3_compress(cv, _b3_words(block), counter, 64, flags)[:8]
    raise RuntimeError("unreachable")


def _b3_parent_output(left: list[int], right: list[int]) -> _Blake3Output:
    return _Blake3Output(_B3_IV.copy(), list(left) + list(right), 0, 64, _B3_PARENT)


def blake3_digest(data: bytes) -> bytes:
    """Calcula BLAKE3-256 em Python puro (RFC/especificação oficial BLAKE3)."""
    chunks = [data[i : i + 1024] for i in range(0, len(data), 1024)] or [b""]
    cv_stack: list[list[int]] = []
    for idx, chunk in enumerate(chunks[:-1]):
        cv = _b3_chunk_output(chunk, idx).chaining_value()
        total = idx + 1
        while (total & 1) == 0:
            cv = _b3_parent_output(cv_stack.pop(), cv).chaining_value()
            total >>= 1
        cv_stack.append(cv)
    output = _b3_chunk_output(chunks[-1], len(chunks) - 1)
    while cv_stack:
        output = _b3_parent_output(cv_stack.pop(), output.chaining_value())
    return output.root_bytes()


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032) puro em biblioteca padrão Python
# ---------------------------------------------------------------------------

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    x2 = ((y * y - 1) * pow((_ED25519_D * y * y + 1) % _ED25519_P, -1, _ED25519_P)) % _ED25519_P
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


def _ed25519_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * t1 * t2 * _ED25519_D) % _ED25519_P
    dd = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (dd - c) % _ED25519_P
    g = (dd + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalar_mult(s: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    while s > 0:
        if s & 1:
            result = _ed25519_point_add(result, addend)
        addend = _ed25519_point_add(addend, addend)
        s >>= 1
    return result


def _ed25519_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _ED25519_P == 0 and (
        p1[1] * p2[2] - p2[1] * p1[2]
    ) % _ED25519_P == 0


def _ed25519_point_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, -1, _ED25519_P)
    x_aff = (x * z_inv) % _ED25519_P
    y_aff = (y * z_inv) % _ED25519_P
    encoded = y_aff | ((x_aff & 1) << 255)
    return encoded.to_bytes(32, "little")


def _ed25519_point_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


_ED25519_BY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
if _ED25519_BX is None:
    raise RuntimeError("falha interna ao inicializar ponto base Ed25519")
_ED25519_B: tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)


def _ed25519_verify_raw(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    if pubkey == b"\x00" * 32 or signature == b"\x00" * 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    point_a = _ed25519_point_decompress(pubkey)
    point_r = _ed25519_point_decompress(r_bytes)
    if point_a is None or point_r is None:
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s, _ED25519_B)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(h, point_a))
    return _ed25519_point_equal(lhs, rhs)


def _ed25519_sign_raw(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Assina uma mensagem segundo RFC 8032 (usado exclusivamente pelo ``--self-test``)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pubkey = _ed25519_point_compress(_ed25519_scalar_mult(a, _ED25519_B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_bytes = _ed25519_point_compress(_ed25519_scalar_mult(r, _ED25519_B))
    k = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return pubkey, r_bytes + s.to_bytes(32, "little")


# ---------------------------------------------------------------------------
# Helpers de validação estrita e derivação canônica de digests
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_ascii_token(value: Any, max_len: int) -> bool:
    if not isinstance(value, str) or not (1 <= len(value) <= max_len):
        return False
    return all(33 <= ord(ch) <= 126 for ch in value)


def _is_nonzero_hex(value: Any, pattern: re.Pattern[str], length: int) -> bool:
    if not isinstance(value, str) or not pattern.match(value):
        return False
    return value != ("0" * length)


def _check_nfc_recursive(value: Any, path: str, errors: list[str]) -> None:
    """Rejeita em modo fail-closed qualquer string ou chave que não esteja normalizada em NFC."""
    if isinstance(value, str):
        if value != unicodedata.normalize("NFC", value):
            errors.append(f"FAIL_CLOSED: campo '{path}' não está em forma normalizada Unicode NFC")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or key != unicodedata.normalize("NFC", key):
                errors.append(
                    f"FAIL_CLOSED: chave JSON '{path}.{key}' não está em forma normalizada NFC"
                )
            _check_nfc_recursive(item, f"{path}.{key}", errors)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_nfc_recursive(item, f"{path}[{idx}]", errors)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa JSON canônico UTF-8 compacto com chaves ordenadas lexicograficamente."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def blake3_domain_hex(domain: bytes, payload: Any) -> str:
    """Calcula BLAKE3-256 separado por domínio sobre o JSON canônico."""
    return blake3_digest(domain + canonical_json_bytes(payload)).hex()


def sha256_domain_hex(domain: bytes, payload: Any) -> str:
    """Calcula SHA-256 separado por domínio sobre o JSON canônico."""
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(canonical_json_bytes(payload))
    return hasher.hexdigest()


def compute_descriptor_digest(profile: str, descriptor: dict[str, Any]) -> str:
    return blake3_domain_hex(
        DOMAIN_PHOTONIC_DESCRIPTOR,
        {"descriptor": descriptor, "profile": profile},
    )


def compute_gnmi_telemetry_digest(gnmi_evidence: dict[str, Any]) -> str:
    payload = {
        "bias_current_ma_x100": gnmi_evidence["bias_current_ma_x100"],
        "bias_drift_ppm": gnmi_evidence["bias_drift_ppm"],
        "collected_at_unix": gnmi_evidence["collected_at_unix"],
        "observed_wavelength_nm": gnmi_evidence["observed_wavelength_nm"],
        "osnr_db_x100": gnmi_evidence["osnr_db_x100"],
        "subscription_path": gnmi_evidence["subscription_path"],
    }
    return blake3_domain_hex(DOMAIN_PHOTONIC_GNMI_EVIDENCE, payload)


def compute_io_reconciliation_digest(
    descriptor_digest_blake3: str,
    telemetry_digest_blake3: str,
    io_fingerprint: dict[str, Any],
) -> str:
    payload = {
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "input_frame_digest_blake3": io_fingerprint["input_frame_digest_blake3"],
        "lane_calibration_digest_blake3": io_fingerprint["lane_calibration_digest_blake3"],
        "output_frame_digest_blake3": io_fingerprint["output_frame_digest_blake3"],
        "telemetry_digest_blake3": telemetry_digest_blake3,
    }
    return sha256_domain_hex(DOMAIN_PHOTONIC_IO_FINGERPRINT, payload)


def compute_ring6_bias_drift_link_digest(
    ring6_chain: dict[str, Any],
    bias_drift_ppm: int,
    telemetry_digest_blake3: str,
) -> str:
    payload = {
        "bias_drift_ppm": bias_drift_ppm,
        "escalation_path": ring6_chain["escalation_path"],
        "policy_epoch": ring6_chain["policy_epoch"],
        "prev_link_digest_sha256": ring6_chain["prev_link_digest_sha256"],
        "reconciliation_route": ring6_chain["reconciliation_route"],
        "safety_plane_epoch": ring6_chain["safety_plane_epoch"],
        "telemetry_digest_blake3": telemetry_digest_blake3,
        "verdict": ring6_chain["verdict"],
    }
    return sha256_domain_hex(DOMAIN_PHOTONIC_RING6_CHAIN, payload)


def compute_v1_log_digest(
    descriptor_digest_blake3: str,
    nonce: str,
    telemetry_digest_blake3: str,
    reconciliation_digest_sha256: str,
    issued_at_unix: int,
) -> str:
    payload = {
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "issued_at_unix": issued_at_unix,
        "nonce": nonce,
        "reconciliation_digest_sha256": reconciliation_digest_sha256,
        "telemetry_digest_blake3": telemetry_digest_blake3,
    }
    return sha256_domain_hex(DOMAIN_PHOTONIC_V1_LOG, payload)


def compute_h5_anchor_digest(
    v1_log_digest_sha256: str,
    bias_drift_link_digest_sha256: str,
    fs_state: str,
    reconciliation_route: str,
    policy_epoch: int,
    safety_plane_epoch: int,
) -> str:
    payload = {
        "bias_drift_link_digest_sha256": bias_drift_link_digest_sha256,
        "fs_state": fs_state,
        "policy_epoch": policy_epoch,
        "reconciliation_route": reconciliation_route,
        "safety_plane_epoch": safety_plane_epoch,
        "v1_log_digest_sha256": v1_log_digest_sha256,
    }
    return sha256_domain_hex(DOMAIN_PHOTONIC_H5_ANCHOR, payload)


def compute_finality_receipt_digest(
    profile: str,
    descriptor_digest_blake3: str,
    fs_state: str,
    g0_decision: str,
    v1_log_digest_sha256: str,
    h5_anchor_digest_sha256: str,
    issued_at_unix: int,
) -> str:
    payload = {
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "fs_state": fs_state,
        "g0_decision": g0_decision,
        "h5_anchor_digest_sha256": h5_anchor_digest_sha256,
        "issued_at_unix": issued_at_unix,
        "profile": profile,
        "v1_log_digest_sha256": v1_log_digest_sha256,
    }
    return blake3_domain_hex(DOMAIN_PHOTONIC_FINALITY_RECEIPT, payload)


def compute_h5_root(
    schema: str,
    descriptor_digest_blake3: str,
    reconciliation_digest_sha256: str,
    bias_drift_link_digest_sha256: str,
    h5_anchor_digest_sha256: str,
    receipt_digest_blake3: str,
    public_key_hex: str,
) -> str:
    payload = {
        "bias_drift_link_digest_sha256": bias_drift_link_digest_sha256,
        "descriptor_digest_blake3": descriptor_digest_blake3,
        "h5_anchor_digest_sha256": h5_anchor_digest_sha256,
        "public_key_hex": public_key_hex,
        "receipt_digest_blake3": receipt_digest_blake3,
        "reconciliation_digest_sha256": reconciliation_digest_sha256,
        "schema": schema,
    }
    return blake3_domain_hex(DOMAIN_PHOTONIC_H5_ROOT, payload)


def ed25519_signing_message(h5_root_hex: str) -> bytes:
    return DOMAIN_PHOTONIC_ED25519_SIGN + h5_root_hex.encode("ascii")


def _fail_verdict(
    errors: list[str],
    checks_passed: list[str],
    bundle_schema: str | None = None,
    profile: str | None = None,
    h5_root: str | None = None,
    receipt_digest_blake3: str | None = None,
) -> dict[str, Any]:
    verdict: dict[str, Any] = {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "FAIL_CLOSED",
        "checks_passed": checks_passed,
        "errors": errors,
    }
    if bundle_schema is not None:
        verdict["bundle_schema"] = bundle_schema
    if profile is not None:
        verdict["profile"] = profile
    if h5_root is not None:
        verdict["h5_root"] = h5_root
    if receipt_digest_blake3 is not None:
        verdict["receipt_digest_blake3"] = receipt_digest_blake3
    return verdict


def _validate_exact_keys(
    obj: Any,
    section_name: str,
    required_keys: frozenset[str],
    errors: list[str],
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"FAIL_CLOSED: {section_name} deve ser um objeto JSON")
        return False
    missing = sorted(required_keys - set(obj.keys()))
    extra = sorted(set(obj.keys()) - required_keys)
    if missing:
        errors.append(f"FAIL_CLOSED: campos ausentes em {section_name}: {', '.join(missing)}")
    if extra:
        errors.append(
            f"FAIL_CLOSED: campos desconhecidos proibidos em {section_name}: {', '.join(extra)}"
        )
    return not missing and not extra


def verify_photonic_bundle_dict(
    bundle: Any,
    expected_public_key_hex: str | None = None,
) -> dict[str, Any]:
    """Verifica de forma independente e fail-closed um bundle fotônico ``PhotonicH5BundleV1``."""
    checks_passed: list[str] = []
    errors: list[str] = []

    if not isinstance(bundle, dict):
        return _fail_verdict(["FAIL_CLOSED: raiz do bundle H5 deve ser um objeto JSON"], [])

    bundle_schema = bundle.get("schema") if isinstance(bundle.get("schema"), str) else None
    profile = bundle.get("profile") if isinstance(bundle.get("profile"), str) else None
    h5_root = bundle.get("h5_root") if isinstance(bundle.get("h5_root"), str) else None
    receipt_digest = (
        bundle["finality_receipt"].get("receipt_digest_blake3")
        if isinstance(bundle.get("finality_receipt"), dict)
        and isinstance(bundle["finality_receipt"].get("receipt_digest_blake3"), str)
        else None
    )

    if not _validate_exact_keys(bundle, "bundle", BUNDLE_REQUIRED_KEYS, errors):
        return _fail_verdict(errors, checks_passed, bundle_schema, profile, h5_root, receipt_digest)

    _check_nfc_recursive(bundle, "bundle", errors)
    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, profile, h5_root, receipt_digest)
    checks_passed.append("unicode_nfc_canonical")

    if bundle["schema"] != PHOTONIC_H5_BUNDLE_SCHEMA:
        errors.append(
            f"FAIL_CLOSED: schema inválido '{bundle['schema']}' "
            f"(esperado '{PHOTONIC_H5_BUNDLE_SCHEMA}')"
        )
    else:
        checks_passed.append("schema_photonic_v1_h5")

    if bundle["profile"] not in VALID_PHOTONIC_PROFILES:
        errors.append(f"FAIL_CLOSED: profile fotônico inválido '{bundle['profile']}'")
    else:
        checks_passed.append("photonic_profile_valid")

    if not _is_nonzero_hex(bundle["public_key_hex"], HEX64_RE, 64):
        errors.append(
            "FAIL_CLOSED: public_key_hex deve ter 64 hex minúsculos e não pode ser zerado (00..00)"
        )
    if not _is_nonzero_hex(bundle["h5_root"], HEX64_RE, 64):
        errors.append(
            "FAIL_CLOSED: h5_root deve ter 64 hex minúsculos e não pode ser zerado (00..00)"
        )

    if expected_public_key_hex is not None:
        if not _is_nonzero_hex(expected_public_key_hex, HEX64_RE, 64):
            errors.append(
                "FAIL_CLOSED: chave pública externa (--public-key-hex) inválida ou zerada"
            )
        elif isinstance(bundle["public_key_hex"], str) and not hmac.compare_digest(
            bundle["public_key_hex"], expected_public_key_hex
        ):
            errors.append(
                "FAIL_CLOSED: public_key_hex do bundle diverge da chave pública confiável fornecida"
            )
        else:
            checks_passed.append("trusted_public_key_match")

    descriptor = bundle["descriptor"]
    gnmi = bundle["gnmi_evidence"]
    io_fp = bundle["io_fingerprint"]
    ring6 = bundle["ring6_chain"]
    receipt = bundle["finality_receipt"]

    desc_ok = _validate_exact_keys(descriptor, "descriptor", DESCRIPTOR_REQUIRED_KEYS, errors)
    gnmi_ok = _validate_exact_keys(gnmi, "gnmi_evidence", GNMI_REQUIRED_KEYS, errors)
    io_ok = _validate_exact_keys(io_fp, "io_fingerprint", IO_FINGERPRINT_REQUIRED_KEYS, errors)
    ring6_ok = _validate_exact_keys(ring6, "ring6_chain", RING6_REQUIRED_KEYS, errors)
    rcpt_ok = _validate_exact_keys(
        receipt, "finality_receipt", FINALITY_RECEIPT_REQUIRED_KEYS, errors
    )

    if errors or not (desc_ok and gnmi_ok and io_ok and ring6_ok and rcpt_ok):
        return _fail_verdict(errors, checks_passed, bundle_schema, profile, h5_root, receipt_digest)

    # Validação semântica do descritor óptico
    if not _is_nonzero_hex(descriptor["candidate_act_digest"], HEX64_RE, 64):
        errors.append("FAIL_CLOSED: descriptor.candidate_act_digest inválido ou zerado")
    if not _is_valid_ascii_token(descriptor["device_id"], 128):
        errors.append("FAIL_CLOSED: descriptor.device_id inválido")
    if not _is_valid_ascii_token(descriptor["lane_id"], 64):
        errors.append("FAIL_CLOSED: descriptor.lane_id inválido")
    if not _is_strict_int(descriptor["wavelength_nm"]) or not (
        MIN_WAVELENGTH_NM <= descriptor["wavelength_nm"] <= MAX_WAVELENGTH_NM
    ):
        errors.append(
            f"FAIL_CLOSED: descriptor.wavelength_nm fora da faixa ITU-T ({MIN_WAVELENGTH_NM}..{MAX_WAVELENGTH_NM} nm)"
        )
    if not _is_strict_int(descriptor["grid_spacing_ghz"]) or descriptor["grid_spacing_ghz"] <= 0:
        errors.append("FAIL_CLOSED: descriptor.grid_spacing_ghz deve ser inteiro positivo")
    if not _is_strict_int(descriptor["optical_power_dbm_x100"]) or not (
        MIN_OPTICAL_POWER_DBM_X100
        <= descriptor["optical_power_dbm_x100"]
        <= MAX_OPTICAL_POWER_DBM_X100
    ):
        errors.append("FAIL_CLOSED: descriptor.optical_power_dbm_x100 fora da faixa segura")
    if not _is_strict_int(descriptor["policy_epoch"]) or descriptor["policy_epoch"] < 1:
        errors.append("FAIL_CLOSED: descriptor.policy_epoch deve ser >= 1")
    if not _is_strict_int(descriptor["safety_plane_epoch"]) or descriptor["safety_plane_epoch"] < 1:
        errors.append("FAIL_CLOSED: descriptor.safety_plane_epoch deve ser >= 1")
    if not _is_nonzero_hex(descriptor["nonce"], HEX32_RE, 32):
        errors.append("FAIL_CLOSED: descriptor.nonce deve ter 32 hex minúsculos não-nulos")
    if not errors:
        checks_passed.append("descriptor_valid")

    # Validação da evidência gNMI
    if not isinstance(gnmi["subscription_path"], str) or not gnmi["subscription_path"].strip():
        errors.append("FAIL_CLOSED: gnmi_evidence.subscription_path ausente")
    if (
        not _is_strict_int(gnmi["observed_wavelength_nm"])
        or gnmi["observed_wavelength_nm"] != descriptor["wavelength_nm"]
    ):
        errors.append(
            "FAIL_CLOSED: gnmi_evidence.observed_wavelength_nm diverge de descriptor.wavelength_nm"
        )
    if not _is_strict_int(gnmi["bias_current_ma_x100"]) or gnmi["bias_current_ma_x100"] < 0:
        errors.append("FAIL_CLOSED: gnmi_evidence.bias_current_ma_x100 inválido")
    if (
        not _is_strict_int(gnmi["bias_drift_ppm"])
        or abs(gnmi["bias_drift_ppm"]) > MAX_BIAS_DRIFT_PPM
    ):
        errors.append(
            f"FAIL_CLOSED: gnmi_evidence.bias_drift_ppm excede limite seguro (+/-{MAX_BIAS_DRIFT_PPM} ppm)"
        )
    if not _is_strict_int(gnmi["osnr_db_x100"]) or gnmi["osnr_db_x100"] < 0:
        errors.append("FAIL_CLOSED: gnmi_evidence.osnr_db_x100 inválido")
    if not _is_strict_int(gnmi["collected_at_unix"]) or gnmi["collected_at_unix"] < 0:
        errors.append("FAIL_CLOSED: gnmi_evidence.collected_at_unix inválido")
    if not _is_nonzero_hex(gnmi["telemetry_digest_blake3"], HEX64_RE, 64):
        errors.append("FAIL_CLOSED: gnmi_evidence.telemetry_digest_blake3 inválido ou zerado")

    # Validação do fingerprint de I/O óptico
    for key in (
        "input_frame_digest_blake3",
        "output_frame_digest_blake3",
        "lane_calibration_digest_blake3",
        "reconciliation_digest_sha256",
    ):
        if not _is_nonzero_hex(io_fp[key], HEX64_RE, 64):
            errors.append(f"FAIL_CLOSED: io_fingerprint.{key} inválido ou zerado")

    # Validação da cadeia Ring 6
    if ring6["escalation_path"] != RING6_CANONICAL_ESCALATION_PATH:
        errors.append("FAIL_CLOSED: ring6_chain.escalation_path não canônico")
    if ring6["reconciliation_route"] != V1_H5_RECONCILIATION_ROUTE:
        errors.append("FAIL_CLOSED: ring6_chain.reconciliation_route não canônica")
    if ring6["verdict"] != "admitted":
        errors.append(
            f"FAIL_CLOSED: ring6_chain.verdict deve ser 'admitted' (recebido '{ring6['verdict']}')"
        )
    if (
        not _is_strict_int(ring6["policy_epoch"])
        or ring6["policy_epoch"] != descriptor["policy_epoch"]
    ):
        errors.append("FAIL_CLOSED: ring6_chain.policy_epoch diverge de descriptor.policy_epoch")
    if (
        not _is_strict_int(ring6["safety_plane_epoch"])
        or ring6["safety_plane_epoch"] != descriptor["safety_plane_epoch"]
    ):
        errors.append(
            "FAIL_CLOSED: ring6_chain.safety_plane_epoch diverge de descriptor.safety_plane_epoch"
        )
    if not _is_nonzero_hex(ring6["prev_link_digest_sha256"], HEX64_RE, 64):
        errors.append("FAIL_CLOSED: ring6_chain.prev_link_digest_sha256 inválido ou zerado")
    if not _is_nonzero_hex(ring6["bias_drift_link_digest_sha256"], HEX64_RE, 64):
        errors.append("FAIL_CLOSED: ring6_chain.bias_drift_link_digest_sha256 inválido ou zerado")

    # Validação estrutural do recibo de finalidade
    if receipt["fs_state"] != "consumed":
        errors.append(
            f"FAIL_CLOSED: finality_receipt.fs_state deve ser 'consumed' (recebido '{receipt['fs_state']}')"
        )
    if receipt["g0_decision"] != "allow":
        errors.append(
            f"FAIL_CLOSED: finality_receipt.g0_decision deve ser 'allow' (recebido '{receipt['g0_decision']}')"
        )
    if (
        not _is_strict_int(receipt["issued_at_unix"])
        or receipt["issued_at_unix"] < gnmi["collected_at_unix"]
    ):
        errors.append(
            "FAIL_CLOSED: finality_receipt.issued_at_unix inválido ou anterior à coleta gNMI"
        )
    for key in (
        "receipt_id",
        "descriptor_digest_blake3",
        "v1_log_digest_sha256",
        "h5_anchor_digest_sha256",
        "receipt_digest_blake3",
    ):
        if not _is_nonzero_hex(receipt[key], HEX64_RE, 64):
            errors.append(f"FAIL_CLOSED: finality_receipt.{key} inválido ou zerado")
    if not _is_nonzero_hex(receipt["signature_ed25519_hex"], HEX128_RE, 128):
        errors.append(
            "FAIL_CLOSED: finality_receipt.signature_ed25519_hex deve ter 128 hex minúsculos não-nulos"
        )

    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, profile, h5_root, receipt_digest)

    checks_passed.append("finality_sink_consumed")
    checks_passed.append("g0_decision_allow")

    # Re-derivação criptográfica independente de toda a cadeia BLAKE3/SHA-256
    expected_descriptor_digest = compute_descriptor_digest(bundle["profile"], descriptor)
    if not hmac.compare_digest(receipt["descriptor_digest_blake3"], expected_descriptor_digest):
        errors.append(
            "FAIL_CLOSED: descriptor_digest_blake3 divergente da re-derivação canônica BLAKE3"
        )
    else:
        checks_passed.append("descriptor_digest_blake3")

    expected_telemetry_digest = compute_gnmi_telemetry_digest(gnmi)
    if not hmac.compare_digest(gnmi["telemetry_digest_blake3"], expected_telemetry_digest):
        errors.append(
            "FAIL_CLOSED: gnmi_evidence.telemetry_digest_blake3 divergente do cálculo canônico BLAKE3"
        )
    else:
        checks_passed.append("gnmi_telemetry_digest_blake3")

    expected_io_reconciliation = compute_io_reconciliation_digest(
        expected_descriptor_digest,
        expected_telemetry_digest,
        io_fp,
    )
    if not hmac.compare_digest(io_fp["reconciliation_digest_sha256"], expected_io_reconciliation):
        errors.append(
            "FAIL_CLOSED: io_fingerprint.reconciliation_digest_sha256 divergente da reconciliação SHA-256"
        )
    else:
        checks_passed.append("io_fingerprint_reconciliation_sha256")

    expected_ring6_link = compute_ring6_bias_drift_link_digest(
        ring6,
        gnmi["bias_drift_ppm"],
        expected_telemetry_digest,
    )
    if not hmac.compare_digest(ring6["bias_drift_link_digest_sha256"], expected_ring6_link):
        errors.append(
            "FAIL_CLOSED: ring6_chain.bias_drift_link_digest_sha256 divergente do encadeamento Ring 6"
        )
    else:
        checks_passed.append("ring6_bias_drift_chain_sha256")

    expected_v1_log = compute_v1_log_digest(
        expected_descriptor_digest,
        descriptor["nonce"],
        expected_telemetry_digest,
        expected_io_reconciliation,
        receipt["issued_at_unix"],
    )
    if not hmac.compare_digest(receipt["v1_log_digest_sha256"], expected_v1_log):
        errors.append("FAIL_CLOSED: finality_receipt.v1_log_digest_sha256 divergente")
    else:
        checks_passed.append("v1_log_digest_sha256")

    expected_h5_anchor = compute_h5_anchor_digest(
        expected_v1_log,
        expected_ring6_link,
        receipt["fs_state"],
        ring6["reconciliation_route"],
        descriptor["policy_epoch"],
        descriptor["safety_plane_epoch"],
    )
    if not hmac.compare_digest(receipt["h5_anchor_digest_sha256"], expected_h5_anchor):
        errors.append("FAIL_CLOSED: finality_receipt.h5_anchor_digest_sha256 divergente")
    else:
        checks_passed.append("h5_anchor_digest_sha256")

    expected_receipt_digest = compute_finality_receipt_digest(
        bundle["profile"],
        expected_descriptor_digest,
        receipt["fs_state"],
        receipt["g0_decision"],
        expected_v1_log,
        expected_h5_anchor,
        receipt["issued_at_unix"],
    )
    if not hmac.compare_digest(
        receipt["receipt_digest_blake3"], expected_receipt_digest
    ) or not hmac.compare_digest(receipt["receipt_id"], expected_receipt_digest):
        errors.append(
            "FAIL_CLOSED: finality_receipt.receipt_digest_blake3 ou receipt_id divergente"
        )
    else:
        checks_passed.append("finality_receipt_digest_blake3")

    expected_h5_root = compute_h5_root(
        bundle["schema"],
        expected_descriptor_digest,
        expected_io_reconciliation,
        expected_ring6_link,
        expected_h5_anchor,
        expected_receipt_digest,
        bundle["public_key_hex"],
    )
    if not hmac.compare_digest(bundle["h5_root"], expected_h5_root):
        errors.append("FAIL_CLOSED: h5_root divergente da raiz canônica BLAKE3")
    else:
        checks_passed.append("h5_root_blake3")

    # Verificação criptográfica da assinatura Ed25519 sobre DOMAIN_PHOTONIC_ED25519_SIGN || h5_root
    pubkey_bytes = bytes.fromhex(bundle["public_key_hex"])
    sig_bytes = bytes.fromhex(receipt["signature_ed25519_hex"])
    signing_msg = ed25519_signing_message(expected_h5_root)
    if not _ed25519_verify_raw(pubkey_bytes, signing_msg, sig_bytes):
        errors.append("FAIL_CLOSED: assinatura Ed25519 inválida para h5_root")
    else:
        checks_passed.append("ed25519_signature_verified")

    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, profile, h5_root, receipt_digest)

    return {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "PASS",
        "bundle_schema": bundle_schema,
        "profile": profile,
        "h5_root": expected_h5_root,
        "receipt_digest_blake3": expected_receipt_digest,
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


def verify_photonic_bundle_json_text(
    raw_json: str,
    expected_public_key_hex: str | None = None,
) -> dict[str, Any]:
    """Analisa JSON bruto (rejeitando chaves duplicadas) e verifica o bundle H5 em modo fail-closed."""
    try:
        parsed = json.loads(raw_json, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return _fail_verdict(
            [f"FAIL_CLOSED: JSON inválido na entrada do bundle H5: {detail}"],
            [],
        )
    return verify_photonic_bundle_dict(parsed, expected_public_key_hex=expected_public_key_hex)


# ---------------------------------------------------------------------------
# Auto-teste integrado (--self-test)
# ---------------------------------------------------------------------------


def _build_valid_test_bundle(
    profile: str = "ietf_204",
    seed: bytes = b"\x37" * 32,
    wavelength_nm: int = 1550,
) -> dict[str, Any]:
    now = 1_766_500_000
    pubkey_bytes, _ = _ed25519_sign_raw(seed, b"probe")
    public_key_hex = pubkey_bytes.hex()

    descriptor: dict[str, Any] = {
        "candidate_act_digest": blake3_digest(f"act:{profile}:{wavelength_nm}".encode()).hex(),
        "device_id": "transceiver-br-sp-01",
        "lane_id": f"lane-{profile}",
        "wavelength_nm": wavelength_nm,
        "grid_spacing_ghz": 50,
        "optical_power_dbm_x100": -245,
        "policy_epoch": 11,
        "safety_plane_epoch": 5,
        "nonce": "1" * 32,
    }
    descriptor_digest = compute_descriptor_digest(profile, descriptor)

    gnmi: dict[str, Any] = {
        "subscription_path": "/components/component[name=OPT-1-1]/optical-channel/state",
        "observed_wavelength_nm": wavelength_nm,
        "bias_current_ma_x100": 4520,
        "bias_drift_ppm": 24,
        "osnr_db_x100": 2510,
        "collected_at_unix": now,
        "telemetry_digest_blake3": "",
    }
    telemetry_digest = compute_gnmi_telemetry_digest(gnmi)
    gnmi["telemetry_digest_blake3"] = telemetry_digest

    io_fp: dict[str, Any] = {
        "input_frame_digest_blake3": blake3_digest(b"optical-input-frame-v1").hex(),
        "output_frame_digest_blake3": blake3_digest(b"optical-output-frame-v1").hex(),
        "lane_calibration_digest_blake3": blake3_digest(b"optical-lane-calibration-v1").hex(),
        "reconciliation_digest_sha256": "",
    }
    reconciliation_digest = compute_io_reconciliation_digest(
        descriptor_digest, telemetry_digest, io_fp
    )
    io_fp["reconciliation_digest_sha256"] = reconciliation_digest

    ring6: dict[str, Any] = {
        "escalation_path": RING6_CANONICAL_ESCALATION_PATH,
        "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
        "verdict": "admitted",
        "policy_epoch": descriptor["policy_epoch"],
        "safety_plane_epoch": descriptor["safety_plane_epoch"],
        "prev_link_digest_sha256": blake3_digest(b"ring6-genesis-link-v1").hex(),
        "bias_drift_link_digest_sha256": "",
    }
    ring6_link = compute_ring6_bias_drift_link_digest(
        ring6, gnmi["bias_drift_ppm"], telemetry_digest
    )
    ring6["bias_drift_link_digest_sha256"] = ring6_link

    issued_at = now + 5
    v1_log = compute_v1_log_digest(
        descriptor_digest,
        descriptor["nonce"],
        telemetry_digest,
        reconciliation_digest,
        issued_at,
    )
    h5_anchor = compute_h5_anchor_digest(
        v1_log,
        ring6_link,
        "consumed",
        V1_H5_RECONCILIATION_ROUTE,
        descriptor["policy_epoch"],
        descriptor["safety_plane_epoch"],
    )
    receipt_digest = compute_finality_receipt_digest(
        profile,
        descriptor_digest,
        "consumed",
        "allow",
        v1_log,
        h5_anchor,
        issued_at,
    )
    h5_root = compute_h5_root(
        PHOTONIC_H5_BUNDLE_SCHEMA,
        descriptor_digest,
        reconciliation_digest,
        ring6_link,
        h5_anchor,
        receipt_digest,
        public_key_hex,
    )
    _, sig_bytes = _ed25519_sign_raw(seed, ed25519_signing_message(h5_root))

    return {
        "schema": PHOTONIC_H5_BUNDLE_SCHEMA,
        "profile": profile,
        "descriptor": descriptor,
        "finality_receipt": {
            "receipt_id": receipt_digest,
            "fs_state": "consumed",
            "g0_decision": "allow",
            "issued_at_unix": issued_at,
            "descriptor_digest_blake3": descriptor_digest,
            "v1_log_digest_sha256": v1_log,
            "h5_anchor_digest_sha256": h5_anchor,
            "receipt_digest_blake3": receipt_digest,
            "signature_ed25519_hex": sig_bytes.hex(),
        },
        "gnmi_evidence": gnmi,
        "io_fingerprint": io_fp,
        "ring6_chain": ring6,
        "h5_root": h5_root,
        "public_key_hex": public_key_hex,
    }


class TestVerifyPhotonicReceiptV1H5(unittest.TestCase):
    """Testes independentes (positivos e negativos fail-closed) do verificador fotônico V1/H5."""

    def test_blake3_official_vectors(self) -> None:
        self.assertEqual(
            blake3_digest(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            blake3_digest(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )

    def test_accepts_all_three_canonical_profiles(self) -> None:
        for profile, wavelength in (
            ("ietf_204", 1550),
            ("ietf_205", 1530),
            ("optical_lane", 1310),
        ):
            bundle = _build_valid_test_bundle(profile=profile, wavelength_nm=wavelength)
            verdict = verify_photonic_bundle_dict(
                bundle, expected_public_key_hex=bundle["public_key_hex"]
            )
            self.assertEqual(verdict["status"], "PASS", f"profile={profile}: {verdict}")
            self.assertEqual(verdict["errors"], [])
            self.assertEqual(verdict["h5_root"], bundle["h5_root"])

    def test_rejects_tampering_across_all_critical_fields(self) -> None:
        # Adulteração de wavelength_nm
        b_wl = _build_valid_test_bundle()
        b_wl["descriptor"]["wavelength_nm"] = 1552
        self.assertEqual(verify_photonic_bundle_dict(b_wl)["status"], "FAIL_CLOSED")

        # Adulteração de policy_epoch
        b_ep = _build_valid_test_bundle()
        b_ep["descriptor"]["policy_epoch"] = 12
        b_ep["ring6_chain"]["policy_epoch"] = 12
        self.assertEqual(verify_photonic_bundle_dict(b_ep)["status"], "FAIL_CLOSED")

        # Adulteração de nonce
        b_nonce = _build_valid_test_bundle()
        b_nonce["descriptor"]["nonce"] = "9" * 32
        self.assertEqual(verify_photonic_bundle_dict(b_nonce)["status"], "FAIL_CLOSED")

        # Adulteração de io_fingerprint
        b_io = _build_valid_test_bundle()
        b_io["io_fingerprint"]["output_frame_digest_blake3"] = "a" * 64
        self.assertEqual(verify_photonic_bundle_dict(b_io)["status"], "FAIL_CLOSED")

        # Adulteração de assinatura Ed25519
        b_sig = _build_valid_test_bundle()
        raw_sig = bytearray.fromhex(b_sig["finality_receipt"]["signature_ed25519_hex"])
        raw_sig[0] ^= 0x01
        b_sig["finality_receipt"]["signature_ed25519_hex"] = raw_sig.hex()
        verdict_sig = verify_photonic_bundle_dict(b_sig)
        self.assertEqual(verdict_sig["status"], "FAIL_CLOSED")
        self.assertTrue(any("Ed25519" in err for err in verdict_sig["errors"]), verdict_sig)

    def test_rejects_zero_digests_duplicate_keys_unknown_fields_and_non_nfc(self) -> None:
        # Digest zerado 00..00
        b_zero = _build_valid_test_bundle()
        b_zero["ring6_chain"]["prev_link_digest_sha256"] = "0" * 64
        self.assertEqual(verify_photonic_bundle_dict(b_zero)["status"], "FAIL_CLOSED")

        # Campo desconhecido proibido
        b_extra = _build_valid_test_bundle()
        b_extra["unexpected_field"] = True
        verdict_extra = verify_photonic_bundle_dict(b_extra)
        self.assertEqual(verdict_extra["status"], "FAIL_CLOSED")
        self.assertTrue(any("desconhecidos" in err for err in verdict_extra["errors"]))

        # Chave JSON duplicada
        valid_json = json.dumps(_build_valid_test_bundle())
        dup_json = '{"profile": "ietf_205",' + valid_json[1:]
        verdict_dup = verify_photonic_bundle_json_text(dup_json)
        self.assertEqual(verdict_dup["status"], "FAIL_CLOSED")
        self.assertTrue(any("duplicada" in err for err in verdict_dup["errors"]))

        # String fora da forma normalizada NFC (NFD rejeitada)
        b_nfd = _build_valid_test_bundle()
        b_nfd["gnmi_evidence"]["subscription_path"] = unicodedata.normalize(
            "NFD", "/componentes/ação-óptica"
        )
        verdict_nfd = verify_photonic_bundle_dict(b_nfd)
        self.assertEqual(verdict_nfd["status"], "FAIL_CLOSED")
        self.assertTrue(any("NFC" in err for err in verdict_nfd["errors"]))


def _run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verificador externo independente de recibos fotônicos V1/H5."
    )
    parser.add_argument(
        "bundle_path",
        nargs="?",
        default="-",
        help="Caminho para o JSON do bundle H5 fotônico ou '-' para leitura via stdin.",
    )
    parser.add_argument(
        "--public-key-hex",
        default=None,
        help="Chave pública Ed25519 confiável esperada (64 hex minúsculos).",
    )
    parser.add_argument(
        "--public-key-file",
        default=None,
        help="Arquivo contendo a chave pública Ed25519 confiável esperada (64 hex).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa a suíte embutida de auto-testes positivos e negativos fail-closed.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    expected_pubkey: str | None = args.public_key_hex
    if args.public_key_file is not None:
        try:
            file_pk = Path(args.public_key_file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            verdict = _fail_verdict(
                [f"FAIL_CLOSED: falha ao ler chave pública em '{args.public_key_file}': {exc}"],
                [],
            )
            print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
            return 1
        if expected_pubkey is not None and not hmac.compare_digest(expected_pubkey, file_pk):
            verdict = _fail_verdict(
                ["FAIL_CLOSED: --public-key-hex diverge de --public-key-file"],
                [],
            )
            print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
            return 1
        expected_pubkey = file_pk

    try:
        if args.bundle_path == "-":
            raw = sys.stdin.read()
        else:
            path = Path(args.bundle_path)
            if not path.is_file():
                verdict = _fail_verdict(
                    [f"FAIL_CLOSED: arquivo de bundle H5 não encontrado: {path}"],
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

    verdict = verify_photonic_bundle_json_text(raw, expected_public_key_hex=expected_pubkey)
    print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
