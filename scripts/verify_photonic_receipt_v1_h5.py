#!/usr/bin/env python3
"""Verificador externo independente de recibos fotônicos V1/H5 (AGF / IETF Execution Finality).

Opera de forma completamente isolada: utiliza exclusivamente a biblioteca padrão do Python
(``argparse``, ``hashlib``, ``hmac``, ``json``, ``pathlib``, ``re``, ``struct``, ``sys``,
``unicodedata``, ``unittest``), sem importar nenhum módulo de ``PhotonicFinalitySink``,
``arkhe-kernel`` ou ``arkhe-core`` e sem dependências externas (implementações puras em stdlib
de BLAKE3 e Ed25519 RFC 8032 estrito).

Exige obrigatoriamente uma âncora externa confiável (``--trusted-pubkey-hex`` ou
``--trusted-pubkey-file``), rejeitando fail-closed qualquer pacote sem chave confiável
fornecida fora do JSON ou cujo ``public_key_hex`` divirja, e re-derivando independentemente:
- o digest canônico AKG-CBOR-v1 / JSON canônico + BLAKE3 de ``OpticalCandidateAct``;
- o ``route_commitment`` e o digest de ``FinalityReceipt``;
- a integridade e frescor da telemetria gNMI (cadência <= 100 ms), tripwire ``PHOT-I12``
  (``pre-FEC BER`` <1 década/dia) e envelope de bias drift TFLN;
- a reconciliação do fingerprint de I/O (network tap) contra o egresso autorizado;
- o encadeamento ``Ring 6`` + ``V1`` (``EvidenceEnvelope``) + âncora ``H5``;
- a assinatura Ed25519 sobre a projeção canônica sem assinatura do pacote ``H5``.

Suporta ambos os esquemas canônicos versionados em modo estritamente *fail-closed*:
- ``arkhe-photonic-h5-bundle/v1`` (pacote ``PhotonicH5BundleV1`` AKG-CBOR-v1 + BLAKE3 + Ed25519
  exportado pelo ``ContainmentGate``, com gNMI <= 100 ms, tripwire ``PHOT-I12``, bias drift TFLN,
  reconciliação de network tap, ``Ring 6`` e ``V1``/``H5``);
- ``arkhe-photonic-receipt-v1-h5/v1`` (pacote ``PhotonicReceiptH5BundleV1`` offline multi-perfil
  ``ietf_204`` / ``ietf_205`` / ``optical_lane`` com JSON canônico, BLAKE3/SHA-256, cadeia ``Ring 6``,
  ``h5_root`` e assinatura Ed25519).

Qualquer adulteração, campo desconhecido, chave JSON duplicada, string não-NFC, digest nulo
(``00..00``) ou violação de invariante resulta em veredito ``FAIL_CLOSED`` e código de saída ``1``.
"""

from __future__ import annotations

import argparse
import copy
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

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json  # noqa: E402

PHOTONIC_H5_BUNDLE_SCHEMA = "arkhe-photonic-h5-bundle/v1"
EXTERNAL_VERDICT_SCHEMA = "arkhe-photonic-h5-verification-verdict/v1"

REJECTION_TRUSTED_PUBKEY_MISSING = "TRUSTED_PUBKEY_MISSING"
REJECTION_UNTRUSTED_SIGNER_PUBKEY = "UNTRUSTED_SIGNER_PUBKEY"
REJECTION_FRESHNESS_EXPIRED = "FRESHNESS_EXPIRED"

ALLOWED_IETF_PROFILES = frozenset(
    {
        "IETF-204",
        "IETF-205",
        "Optical-Lane-Activation",
    }
)
ALLOWED_ACT_TYPES = frozenset(
    {
        "ACTIVATE_OPTICAL_LINK",
        "RECONFIGURE_OPTICAL_ROUTE",
        "DEACTIVATE_OPTICAL_LINK",
    }
)

RING6_PHOTONIC_ESCALATION_PATH = "L4 -> RING 6 (R1-R9)"
V1_H5_RECONCILIATION_ROUTE = "FS -> R6 -> H5 + L5 + V1"

GNMI_MAX_CADENCE_MS = 100
GNMI_MAX_AGE_NS = 100_000_000
MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS = 5_000_000_000
PHOT_I12_SECONDS_PER_DAY = 86_400

DOMAIN_CANDIDATE_ACT = b"AKG:PHOTONIC:CANDIDATE_ACT:v1\0"
DOMAIN_ROUTE_COMMITMENT = b"AKG:PHOTONIC:ROUTE_COMMITMENT:v1\0"
DOMAIN_FINALITY_RECEIPT = b"AKG:PHOTONIC:FINALITY_RECEIPT:v1\0"
DOMAIN_GNMI_SAMPLE = b"AKG:PHOTONIC:GNMI_SAMPLE:v1\0"
DOMAIN_IO_EGRESS = b"AKG:PHOTONIC:IO_EGRESS:v1\0"
DOMAIN_IO_FINGERPRINT = b"AKG:PHOTONIC:IO_FINGERPRINT:v1\0"
DOMAIN_V1_H5_EVIDENCE = b"AKG:PHOTONIC:V1_H5_EVIDENCE:v1\0"
DOMAIN_H5_ANCHOR = b"AKG:PHOTONIC:H5_ANCHOR:v1\0"
DOMAIN_RING6_CHAIN = b"AKG:PHOTONIC:RING6_CHAIN:v1\0"
DOMAIN_H5_BUNDLE = b"AKG:PHOTONIC:H5_BUNDLE:v1\0"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
ZERO_DIGEST_HEX = "0" * 64

BUNDLE_REQUIRED_KEYS = frozenset(
    {
        "schema",
        "profile",
        "descriptor",
        "finality_receipt",
        "gnmi_evidence",
        "io_fingerprint",
        "ring6_chain",
        "v1_envelope",
        "mmr_leaf_index",
        "mmr_root_hex",
        "h5_root_hex",
        "act_digest_hex",
        "receipt_digest_hex",
        "bundle_digest_hex",
        "public_key_hex",
        "signature_hex",
    }
)
DESCRIPTOR_REQUIRED_KEYS = frozenset(
    {
        "act_id",
        "act_type",
        "ietf_profile",
        "package_id",
        "chiplet_id",
        "lane_id",
        "wavelength_nm",
        "route",
        "tenant",
        "data_class",
        "policy_epoch",
        "freshness_ns",
        "revocation_state",
        "nonce",
        "power_bound_mw",
        "thermal_bound_c",
    }
)
RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "act_id",
        "handle_id",
        "policy_epoch",
        "safety_plane_epoch",
        "route_commitment_hex",
        "wavelength_id",
        "switch_port",
        "route",
        "tenant",
        "issued_at_ns",
    }
)
GNMI_REQUIRED_KEYS = frozenset(
    {
        "stream_id",
        "cadence_ms",
        "sampled_at_ns",
        "observed_at_now_ns",
        "pre_fec_ber_e12",
        "baseline_ber_e12",
        "observation_window_secs",
        "tfln_bias_drift_mv",
        "max_tfln_bias_drift_mv",
        "measured_power_mw",
        "measured_temp_c",
        "hardware_fingerprint_hex",
        "sample_digest_hex",
    }
)
IO_FP_REQUIRED_KEYS = frozenset(
    {
        "tap_id",
        "route",
        "tenant",
        "wavelength_id",
        "switch_port",
        "egress_digest_hex",
        "receipt_digest_hex",
        "captured_at_ns",
        "fingerprint_digest_hex",
    }
)
RING6_REQUIRED_KEYS = frozenset(
    {
        "escalation_path",
        "reconciliation_route",
        "verdict",
        "prefec_ber_status",
        "bias_drift_status",
        "policy_epoch",
        "safety_plane_epoch",
        "chain_digest_hex",
    }
)
V1_ENVELOPE_REQUIRED_KEYS = frozenset(
    {
        "record_hash_hex",
        "kind",
        "subject_hex",
        "payload_digest_hex",
        "policy_digest_hex",
        "causal_parents_hex",
    }
)


# ---------------------------------------------------------------------------

PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA = "arkhe-photonic-receipt-v1-h5/v1"
RECEIPT_VERDICT_SCHEMA = "arkhe-photonic-receipt-verification-verdict/v1"

DOMAIN_OPTICAL_ACT = b"ARKHE:PHOTONIC:OPTICAL_ACT:v1\0"
DOMAIN_GNMI_EVIDENCE = b"ARKHE:PHOTONIC:GNMI_EVIDENCE:v1\0"
RECEIPT_DOMAIN_IO_FINGERPRINT = b"ARKHE:PHOTONIC:IO_FINGERPRINT:v1\0"
DOMAIN_RING6_GENESIS = b"ARKHE:PHOTONIC:RING6_GENESIS:v1\0"
DOMAIN_RING6_LINK = b"ARKHE:PHOTONIC:RING6_LINK:v1\0"
RECEIPT_DOMAIN_FINALITY_RECEIPT = b"ARKHE:PHOTONIC:FINALITY_RECEIPT:v1\0"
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


def blake3_domain_hex(domain: bytes, payload: bytes) -> str:
    """Calcula BLAKE3 separado por domínio (``domain || payload``) em hex minúsculo."""
    return blake3_digest(domain + payload).hex()


# ---------------------------------------------------------------------------
# Codificador AKG-CBOR-v1 (RFC 8949 determinístico) equivalente a arkhe-core
# ---------------------------------------------------------------------------


def _cbor_head(major: int, n: int) -> bytes:
    base = major << 5
    if n <= 23:
        return bytes([base | n])
    if n <= 0xFF:
        return bytes([base | 24, n])
    if n <= 0xFFFF:
        return bytes([base | 25]) + struct.pack(">H", n)
    if n <= 0xFFFFFFFF:
        return bytes([base | 26]) + struct.pack(">I", n)
    return bytes([base | 27]) + struct.pack(">Q", n)


def akg_cbor_encode(value: Any) -> bytes:
    """Codifica um valor JSON no formato determinístico AKG-CBOR-v1."""
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        parts = [_cbor_head(4, len(value))]
        for item in value:
            parts.append(akg_cbor_encode(item))
        return b"".join(parts)
    if isinstance(value, dict):
        encoded_pairs = sorted(
            ((akg_cbor_encode(str(k)), akg_cbor_encode(v)) for k, v in value.items()),
            key=lambda kv: kv[0],
        )
        parts = [_cbor_head(5, len(encoded_pairs))]
        for k_bytes, v_bytes in encoded_pairs:
            parts.append(k_bytes)
            parts.append(v_bytes)
        return b"".join(parts)
    raise ValueError(f"tipo não suportado em AKG-CBOR-v1: {type(value).__name__}")


# ---------------------------------------------------------------------------
# Utilitários de validação fail-closed
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_nonempty_nfc_str(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    return unicodedata.normalize("NFC", value) == value


def _is_nonzero_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value)) and value != ZERO_DIGEST_HEX


def _check_exact_keys(obj: Any, expected: frozenset[str], label: str, errors: list[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"FAIL_CLOSED: '{label}' deve ser um objeto JSON")
        return False
    missing = sorted(expected - set(obj.keys()))
    extra = sorted(set(obj.keys()) - expected)
    if missing:
        errors.append(f"FAIL_CLOSED: campos obrigatórios ausentes em {label}: {', '.join(missing)}")
    if extra:
        errors.append(f"FAIL_CLOSED: campos desconhecidos proibidos em {label}: {', '.join(extra)}")
    return not missing and not extra


def _fail_verdict(
    errors: list[str],
    checks_passed: list[str],
    bundle_schema: str | None = None,
    bundle_digest_hex: str | None = None,
    rejection_codes: list[str] | None = None,
) -> dict[str, Any]:
    verdict: dict[str, Any] = {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "FAIL_CLOSED",
        "checks_passed": checks_passed,
        "errors": errors,
        "rejection_codes": rejection_codes or [],
    }
    if bundle_schema is not None:
        verdict["bundle_schema"] = bundle_schema
    if bundle_digest_hex is not None:
        verdict["bundle_digest_hex"] = bundle_digest_hex
    return verdict


# ---------------------------------------------------------------------------
# Re-derivação independente dos digests fotônicos e verificação Ed25519
# ---------------------------------------------------------------------------


def compute_act_digest_hex(descriptor: dict[str, Any]) -> str:
    return blake3_domain_hex(DOMAIN_CANDIDATE_ACT, akg_cbor_encode(descriptor))


def compute_route_commitment_hex(
    act_digest_hex: str,
    descriptor: dict[str, Any],
    wavelength_id: str,
    switch_port: str,
) -> str:
    payload = {
        "act_digest": act_digest_hex,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
        "wavelength_nm": descriptor["wavelength_nm"],
        "route": descriptor["route"],
        "tenant": descriptor["tenant"],
        "data_class": descriptor["data_class"],
        "policy_epoch": descriptor["policy_epoch"],
    }
    return blake3_domain_hex(DOMAIN_ROUTE_COMMITMENT, akg_cbor_encode(payload))


def compute_receipt_digest_hex(receipt: dict[str, Any]) -> str:
    payload = {
        "act_id": receipt["act_id"],
        "handle_id": receipt["handle_id"],
        "policy_epoch": receipt["policy_epoch"],
        "safety_plane_epoch": receipt["safety_plane_epoch"],
        "route_commitment": receipt["route_commitment_hex"],
        "wavelength_id": receipt["wavelength_id"],
        "switch_port": receipt["switch_port"],
        "route": receipt["route"],
        "tenant": receipt["tenant"],
        "issued_at_ns": receipt["issued_at_ns"],
    }
    return blake3_domain_hex(DOMAIN_FINALITY_RECEIPT, akg_cbor_encode(payload))


def compute_gnmi_sample_digest_hex(gnmi: dict[str, Any]) -> str:
    payload = {
        "stream_id": gnmi["stream_id"],
        "cadence_ms": gnmi["cadence_ms"],
        "sampled_at_ns": gnmi["sampled_at_ns"],
        "pre_fec_ber_e12": gnmi["pre_fec_ber_e12"],
        "baseline_ber_e12": gnmi["baseline_ber_e12"],
        "observation_window_secs": gnmi["observation_window_secs"],
        "tfln_bias_drift_mv": gnmi["tfln_bias_drift_mv"],
        "measured_power_mw": gnmi["measured_power_mw"],
        "measured_temp_c": gnmi["measured_temp_c"],
        "hardware_fingerprint": gnmi["hardware_fingerprint_hex"],
    }
    return blake3_domain_hex(DOMAIN_GNMI_SAMPLE, akg_cbor_encode(payload))


def compute_egress_digest_hex(route: str, tenant: str, wavelength_id: str, switch_port: str) -> str:
    payload = {
        "route": route,
        "tenant": tenant,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
    }
    return blake3_domain_hex(DOMAIN_IO_EGRESS, akg_cbor_encode(payload))


def compute_io_fingerprint_digest_hex(io_fp: dict[str, Any]) -> str:
    payload = {
        "tap_id": io_fp["tap_id"],
        "route": io_fp["route"],
        "tenant": io_fp["tenant"],
        "wavelength_id": io_fp["wavelength_id"],
        "switch_port": io_fp["switch_port"],
        "egress_digest": io_fp["egress_digest_hex"],
        "receipt_digest": io_fp["receipt_digest_hex"],
        "captured_at_ns": io_fp["captured_at_ns"],
    }
    return blake3_domain_hex(DOMAIN_IO_FINGERPRINT, akg_cbor_encode(payload))


def compute_ring6_chain_digest_hex(
    ring6: dict[str, Any],
    sample_digest_hex: str,
    fingerprint_digest_hex: str,
    receipt_digest_hex: str,
) -> str:
    payload = {
        "escalation_path": ring6["escalation_path"],
        "reconciliation_route": ring6["reconciliation_route"],
        "verdict": ring6["verdict"],
        "prefec_ber_status": ring6["prefec_ber_status"],
        "bias_drift_status": ring6["bias_drift_status"],
        "policy_epoch": ring6["policy_epoch"],
        "safety_plane_epoch": ring6["safety_plane_epoch"],
        "sample_digest_hex": sample_digest_hex,
        "fingerprint_digest_hex": fingerprint_digest_hex,
        "receipt_digest_hex": receipt_digest_hex,
    }
    return blake3_domain_hex(DOMAIN_RING6_CHAIN, akg_cbor_encode(payload))


def compute_v1_envelope_hashes(
    kind: str,
    act_digest_hex: str,
    policy_epoch: int,
    safety_plane_epoch: int,
    wavelength_id: str,
    switch_port: str,
    sample_digest_hex: str,
    fingerprint_digest_hex: str,
    receipt_digest_hex: str,
) -> tuple[str, str, str, list[str]]:
    payload_digest = blake3_domain_hex(
        DOMAIN_V1_H5_EVIDENCE,
        akg_cbor_encode(
            {
                "kind": kind,
                "act_digest": act_digest_hex,
                "policy_epoch": policy_epoch,
                "safety_plane_epoch": safety_plane_epoch,
                "gnmi_sample_digest": sample_digest_hex,
                "io_fingerprint_digest": fingerprint_digest_hex,
                "receipt_digest": receipt_digest_hex,
                "ring6_escalation_tier": None,
                "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            }
        ),
    )
    policy_digest = blake3_domain_hex(
        DOMAIN_V1_H5_EVIDENCE,
        akg_cbor_encode(
            {
                "current_policy_epoch": policy_epoch,
                "safety_plane_epoch": safety_plane_epoch,
                "wavelength_id": wavelength_id,
                "switch_port": switch_port,
            }
        ),
    )
    causal_parents = [sample_digest_hex, receipt_digest_hex, fingerprint_digest_hex]
    record_hash = blake3_domain_hex(
        DOMAIN_V1_H5_EVIDENCE,
        akg_cbor_encode(
            {
                "kind": kind,
                "subject": act_digest_hex,
                "payload_digest": payload_digest,
                "policy_digest": policy_digest,
                "causal_parents": causal_parents,
            }
        ),
    )
    return (payload_digest, policy_digest, record_hash, causal_parents)


def compute_h5_root_hex(
    v1_record_hash_hex: str,
    mmr_leaf_index: int,
    mmr_root_hex: str,
    policy_epoch: int,
    safety_plane_epoch: int,
) -> str:
    payload = {
        "v1_record_hash": v1_record_hash_hex,
        "mmr_leaf_index": mmr_leaf_index,
        "mmr_root": mmr_root_hex,
        "policy_epoch": policy_epoch,
        "safety_plane_epoch": safety_plane_epoch,
        "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
    }
    return blake3_domain_hex(DOMAIN_H5_ANCHOR, akg_cbor_encode(payload))


def bundle_unsigned_cbor_bytes(bundle: dict[str, Any]) -> bytes:
    unsigned = {
        "schema": bundle["schema"],
        "profile": bundle["profile"],
        "descriptor": bundle["descriptor"],
        "finality_receipt": bundle["finality_receipt"],
        "gnmi_evidence": bundle["gnmi_evidence"],
        "io_fingerprint": bundle["io_fingerprint"],
        "ring6_chain": bundle["ring6_chain"],
        "v1_envelope": bundle["v1_envelope"],
        "mmr_leaf_index": bundle["mmr_leaf_index"],
        "mmr_root_hex": bundle["mmr_root_hex"],
        "h5_root_hex": bundle["h5_root_hex"],
        "act_digest_hex": bundle["act_digest_hex"],
        "receipt_digest_hex": bundle["receipt_digest_hex"],
        "public_key_hex": bundle["public_key_hex"],
    }
    return akg_cbor_encode(unsigned)


def _ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Deriva chave pública Ed25519 de uma semente de 32 bytes (usado no ``--self-test``)."""
    pubkey, _ = _ed25519_sign_for_self_test(seed, b"")
    return pubkey


def verify_cbor_h5_bundle_dict(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
    max_freshness_window_ns: int = MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
) -> dict[str, Any]:
    """Verifica de forma independente e fail-closed um pacote ``PhotonicH5BundleV1``."""
    checks_passed: list[str] = []
    errors: list[str] = []
    rejection_codes: list[str] = []

    def _add_rejection(code: str, message: str) -> None:
        if code not in rejection_codes:
            rejection_codes.append(code)
        errors.append(f"FAIL_CLOSED [{code}]: {message}")

    # 0. Validar âncora externa confiável ANTES de confiar em qualquer campo do JSON.
    if not isinstance(trusted_public_key_hex, str) or not trusted_public_key_hex.strip():
        _add_rejection(
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (trusted_public_key_hex) ausente",
        )
        return _fail_verdict(errors, checks_passed, rejection_codes=rejection_codes)

    normalized_trusted = trusted_public_key_hex.strip().lower()
    if not _is_nonzero_hex64(normalized_trusted):
        _add_rejection(
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (trusted_public_key_hex) inválida ou nula (esperados 32 bytes hex)",
        )
        return _fail_verdict(errors, checks_passed, rejection_codes=rejection_codes)

    if (
        not _is_strict_int(max_freshness_window_ns)
        or max_freshness_window_ns <= 0
        or max_freshness_window_ns > MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS
    ):
        _add_rejection(
            REJECTION_FRESHNESS_EXPIRED,
            "max_freshness_window_ns inválido ou acima do teto canônico "
            f"(esperado 1..={MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS})",
        )
        return _fail_verdict(errors, checks_passed, rejection_codes=rejection_codes)

    if not isinstance(bundle, dict):
        return _fail_verdict(["FAIL_CLOSED: raiz do pacote H5 deve ser um objeto JSON"], [])

    bundle_schema = bundle.get("schema") if isinstance(bundle.get("schema"), str) else None
    bundle_digest = (
        bundle.get("bundle_digest_hex")
        if isinstance(bundle.get("bundle_digest_hex"), str)
        else None
    )

    if not _check_exact_keys(bundle, BUNDLE_REQUIRED_KEYS, "bundle", errors):
        return _fail_verdict(errors, checks_passed, bundle_schema, bundle_digest)

    if bundle["schema"] != PHOTONIC_H5_BUNDLE_SCHEMA:
        errors.append(
            f"FAIL_CLOSED: schema inválido '{bundle['schema']}' (esperado '{PHOTONIC_H5_BUNDLE_SCHEMA}')"
        )
    else:
        checks_passed.append("schema_photonic_h5_v1")

    if bundle["profile"] not in ALLOWED_IETF_PROFILES:
        errors.append(f"FAIL_CLOSED: perfil IETF inválido '{bundle['profile']}'")
    else:
        checks_passed.append("ietf_profile")

    descriptor = bundle["descriptor"]
    receipt = bundle["finality_receipt"]
    gnmi = bundle["gnmi_evidence"]
    io_fp = bundle["io_fingerprint"]
    ring6 = bundle["ring6_chain"]
    v1 = bundle["v1_envelope"]

    ok_sub = all(
        [
            _check_exact_keys(descriptor, DESCRIPTOR_REQUIRED_KEYS, "descriptor", errors),
            _check_exact_keys(receipt, RECEIPT_REQUIRED_KEYS, "finality_receipt", errors),
            _check_exact_keys(gnmi, GNMI_REQUIRED_KEYS, "gnmi_evidence", errors),
            _check_exact_keys(io_fp, IO_FP_REQUIRED_KEYS, "io_fingerprint", errors),
            _check_exact_keys(ring6, RING6_REQUIRED_KEYS, "ring6_chain", errors),
            _check_exact_keys(v1, V1_ENVELOPE_REQUIRED_KEYS, "v1_envelope", errors),
        ]
    )
    if not ok_sub or errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, bundle_digest)

    # 1. Validar os 16 campos obrigatórios do OpticalCandidateAct e re-derivar act_digest.
    for str_field in (
        "act_id",
        "package_id",
        "chiplet_id",
        "lane_id",
        "route",
        "tenant",
        "data_class",
        "nonce",
    ):
        if not _is_nonempty_nfc_str(descriptor[str_field]):
            errors.append(f"FAIL_CLOSED: descriptor.{str_field} inválido ou não normalizado NFC")
    if descriptor["act_type"] not in ALLOWED_ACT_TYPES:
        errors.append(f"FAIL_CLOSED: descriptor.act_type inválido '{descriptor['act_type']}'")
    if descriptor["ietf_profile"] not in ALLOWED_IETF_PROFILES:
        errors.append(
            f"FAIL_CLOSED: descriptor.ietf_profile inválido '{descriptor['ietf_profile']}'"
        )
    elif descriptor["ietf_profile"] != bundle["profile"]:
        errors.append(
            f"FAIL_CLOSED: bundle.profile '{bundle['profile']}' diverge de descriptor.ietf_profile '{descriptor['ietf_profile']}'"
        )
    if descriptor["revocation_state"] != "ACTIVE":
        errors.append(
            f"FAIL_CLOSED: descriptor.revocation_state deve ser 'ACTIVE' (recebido '{descriptor['revocation_state']}')"
        )
    for pos_field in (
        "wavelength_nm",
        "policy_epoch",
        "freshness_ns",
        "power_bound_mw",
        "thermal_bound_c",
    ):
        if not _is_strict_int(descriptor[pos_field]) or descriptor[pos_field] <= 0:
            errors.append(f"FAIL_CLOSED: descriptor.{pos_field} deve ser inteiro positivo")

    if errors:
        return _fail_verdict(errors, checks_passed, bundle_schema, bundle_digest)

    expected_act_digest = compute_act_digest_hex(descriptor)
    if not _is_nonzero_hex64(bundle["act_digest_hex"]) or not hmac.compare_digest(
        bundle["act_digest_hex"], expected_act_digest
    ):
        errors.append("FAIL_CLOSED: act_digest_hex diverge da re-derivação canônica BLAKE3")
    else:
        checks_passed.append("act_digest_rederived")

    # 2. Validar FinalityReceipt, route_commitment e re-derivar receipt_digest.
    for str_field in ("act_id", "handle_id", "wavelength_id", "switch_port", "route", "tenant"):
        if not _is_nonempty_nfc_str(receipt[str_field]):
            errors.append(f"FAIL_CLOSED: finality_receipt.{str_field} inválido")
    for pos_field in ("policy_epoch", "safety_plane_epoch", "issued_at_ns"):
        if not _is_strict_int(receipt[pos_field]) or receipt[pos_field] <= 0:
            errors.append(f"FAIL_CLOSED: finality_receipt.{pos_field} deve ser inteiro positivo")
    if (
        receipt["act_id"] != descriptor["act_id"]
        or receipt["policy_epoch"] != descriptor["policy_epoch"]
        or receipt["route"] != descriptor["route"]
        or receipt["tenant"] != descriptor["tenant"]
    ):
        errors.append("FAIL_CLOSED: finality_receipt diverge dos vínculos do descriptor")

    expected_route_commitment = compute_route_commitment_hex(
        expected_act_digest,
        descriptor,
        receipt["wavelength_id"],
        receipt["switch_port"],
    )
    if not _is_nonzero_hex64(receipt["route_commitment_hex"]) or not hmac.compare_digest(
        receipt["route_commitment_hex"], expected_route_commitment
    ):
        errors.append("FAIL_CLOSED: route_commitment_hex diverge da re-derivação canônica BLAKE3")
    else:
        checks_passed.append("route_commitment_rederived")

    expected_receipt_digest = compute_receipt_digest_hex(receipt)
    if not _is_nonzero_hex64(bundle["receipt_digest_hex"]) or not hmac.compare_digest(
        bundle["receipt_digest_hex"], expected_receipt_digest
    ):
        errors.append("FAIL_CLOSED: receipt_digest_hex diverge da re-derivação canônica BLAKE3")
    else:
        checks_passed.append("finality_receipt_rederived")

    # 3. Validar telemetria gNMI (cadência <= 100 ms, frescor <= 100 ms, PHOT-I12, TFLN bias drift).
    if not _is_nonempty_nfc_str(gnmi["stream_id"]):
        errors.append("FAIL_CLOSED: gnmi_evidence.stream_id ausente")
    if not _is_strict_int(gnmi["cadence_ms"]) or not (
        1 <= gnmi["cadence_ms"] <= GNMI_MAX_CADENCE_MS
    ):
        errors.append("FAIL_CLOSED: gnmi_evidence.cadence_ms fora do limite 1..=100 ms")
    if (
        not _is_strict_int(gnmi["sampled_at_ns"])
        or not _is_strict_int(gnmi["observed_at_now_ns"])
        or gnmi["sampled_at_ns"] <= 0
        or gnmi["observed_at_now_ns"] < gnmi["sampled_at_ns"]
        or (gnmi["observed_at_now_ns"] - gnmi["sampled_at_ns"]) > GNMI_MAX_AGE_NS
    ):
        errors.append("FAIL_CLOSED: telemetria gNMI ausente ou stale (>100 ms)")
    elif (
        descriptor["freshness_ns"] > gnmi["observed_at_now_ns"]
        or (gnmi["observed_at_now_ns"] - descriptor["freshness_ns"]) > max_freshness_window_ns
    ):
        _add_rejection(
            REJECTION_FRESHNESS_EXPIRED,
            "descriptor.freshness_ns fora da janela de frescor permitida "
            f"(0 <= observed_at_now_ns - freshness_ns <= {max_freshness_window_ns})",
        )
    else:
        checks_passed.append("descriptor_freshness_valid")
    if (
        not _is_strict_int(gnmi["pre_fec_ber_e12"])
        or not _is_strict_int(gnmi["baseline_ber_e12"])
        or not _is_strict_int(gnmi["observation_window_secs"])
        or gnmi["pre_fec_ber_e12"] < 0
        or gnmi["baseline_ber_e12"] <= 0
        or gnmi["observation_window_secs"] <= 0
    ):
        errors.append("FAIL_CLOSED: parâmetros pre-FEC BER inválidos em gnmi_evidence")
    else:
        delta = max(0, gnmi["pre_fec_ber_e12"] - gnmi["baseline_ber_e12"])
        if (
            delta * PHOT_I12_SECONDS_PER_DAY
            >= 9 * gnmi["baseline_ber_e12"] * gnmi["observation_window_secs"]
        ):
            errors.append(
                "FAIL_CLOSED: tripwire PHOT-I12 violado (pre-FEC BER trending >= 1 década/dia)"
            )
    if (
        not _is_strict_int(gnmi["tfln_bias_drift_mv"])
        or not _is_strict_int(gnmi["max_tfln_bias_drift_mv"])
        or gnmi["max_tfln_bias_drift_mv"] < 0
        or abs(gnmi["tfln_bias_drift_mv"]) > gnmi["max_tfln_bias_drift_mv"]
    ):
        errors.append("FAIL_CLOSED: bias drift TFLN fora do envelope permitido")
    if (
        not _is_strict_int(gnmi["measured_power_mw"])
        or not _is_strict_int(gnmi["measured_temp_c"])
        or gnmi["measured_power_mw"] > descriptor["power_bound_mw"]
        or gnmi["measured_temp_c"] > descriptor["thermal_bound_c"]
    ):
        errors.append("FAIL_CLOSED: potência ou temperatura gNMI excede limites do descriptor")
    if not _is_nonzero_hex64(gnmi["hardware_fingerprint_hex"]):
        errors.append("FAIL_CLOSED: gnmi_evidence.hardware_fingerprint_hex inválido ou nulo")

    expected_sample_digest = compute_gnmi_sample_digest_hex(gnmi)
    if not _is_nonzero_hex64(gnmi["sample_digest_hex"]) or not hmac.compare_digest(
        gnmi["sample_digest_hex"], expected_sample_digest
    ):
        errors.append("FAIL_CLOSED: gnmi_evidence.sample_digest_hex diverge da re-derivação BLAKE3")
    else:
        checks_passed.append("gnmi_100ms_and_phot_i12")

    # 4. Validar reconciliação do fingerprint de I/O (network tap) contra egresso autorizado e recibo.
    if not _is_nonempty_nfc_str(io_fp["tap_id"]):
        errors.append("FAIL_CLOSED: io_fingerprint.tap_id ausente")
    if not _is_strict_int(io_fp["captured_at_ns"]) or io_fp["captured_at_ns"] <= 0:
        errors.append("FAIL_CLOSED: io_fingerprint.captured_at_ns inválido")
    if (
        io_fp["route"] != descriptor["route"]
        or io_fp["tenant"] != descriptor["tenant"]
        or io_fp["wavelength_id"] != receipt["wavelength_id"]
        or io_fp["switch_port"] != receipt["switch_port"]
    ):
        errors.append("FAIL_CLOSED: io_fingerprint diverge do egresso autorizado")
    expected_egress_digest = compute_egress_digest_hex(
        descriptor["route"],
        descriptor["tenant"],
        receipt["wavelength_id"],
        receipt["switch_port"],
    )
    if not _is_nonzero_hex64(io_fp["egress_digest_hex"]) or not hmac.compare_digest(
        io_fp["egress_digest_hex"], expected_egress_digest
    ):
        errors.append("FAIL_CLOSED: io_fingerprint.egress_digest_hex diverge do egresso autorizado")
    if not _is_nonzero_hex64(io_fp["receipt_digest_hex"]) or not hmac.compare_digest(
        io_fp["receipt_digest_hex"], expected_receipt_digest
    ):
        errors.append(
            "FAIL_CLOSED: io_fingerprint.receipt_digest_hex diverge de receipt_digest_hex"
        )
    expected_fp_digest = compute_io_fingerprint_digest_hex(io_fp)
    if not _is_nonzero_hex64(io_fp["fingerprint_digest_hex"]) or not hmac.compare_digest(
        io_fp["fingerprint_digest_hex"], expected_fp_digest
    ):
        errors.append("FAIL_CLOSED: io_fingerprint.fingerprint_digest_hex diverge da re-derivação")
    else:
        checks_passed.append("io_fingerprint_reconciled")

    # 5. Validar cadeia Ring 6 + V1 (EvidenceEnvelope) + âncora H5.
    if (
        ring6["escalation_path"] != RING6_PHOTONIC_ESCALATION_PATH
        or ring6["reconciliation_route"] != V1_H5_RECONCILIATION_ROUTE
        or ring6["verdict"] != "admitted"
        or ring6["prefec_ber_status"] != "NOMINAL"
        or ring6["bias_drift_status"] != "NOMINAL"
        or ring6["policy_epoch"] != receipt["policy_epoch"]
        or ring6["safety_plane_epoch"] != receipt["safety_plane_epoch"]
    ):
        errors.append("FAIL_CLOSED: ring6_chain inválido ou não admitido")
    expected_ring6_digest = compute_ring6_chain_digest_hex(
        ring6, expected_sample_digest, expected_fp_digest, expected_receipt_digest
    )
    if not _is_nonzero_hex64(ring6["chain_digest_hex"]) or not hmac.compare_digest(
        ring6["chain_digest_hex"], expected_ring6_digest
    ):
        errors.append("FAIL_CLOSED: ring6_chain.chain_digest_hex diverge da re-derivação")
    else:
        checks_passed.append("ring6_chain")

    if not _is_nonempty_nfc_str(v1["kind"]) or v1["kind"] != "photonic.finality.v1_h5":
        errors.append(f"FAIL_CLOSED: v1_envelope.kind inválido '{v1['kind']}'")
    expected_payload_digest, expected_policy_digest, expected_record_hash, expected_parents = (
        compute_v1_envelope_hashes(
            v1["kind"],
            expected_act_digest,
            receipt["policy_epoch"],
            receipt["safety_plane_epoch"],
            receipt["wavelength_id"],
            receipt["switch_port"],
            expected_sample_digest,
            expected_fp_digest,
            expected_receipt_digest,
        )
    )
    if (
        not _is_nonzero_hex64(v1["subject_hex"])
        or not hmac.compare_digest(v1["subject_hex"], expected_act_digest)
        or not _is_nonzero_hex64(v1["payload_digest_hex"])
        or not hmac.compare_digest(v1["payload_digest_hex"], expected_payload_digest)
        or not _is_nonzero_hex64(v1["policy_digest_hex"])
        or not hmac.compare_digest(v1["policy_digest_hex"], expected_policy_digest)
        or not _is_nonzero_hex64(v1["record_hash_hex"])
        or not hmac.compare_digest(v1["record_hash_hex"], expected_record_hash)
        or v1["causal_parents_hex"] != expected_parents
    ):
        errors.append("FAIL_CLOSED: v1_envelope diverge da cadeia causal V1/H5 esperada")
    else:
        checks_passed.append("v1_envelope_chain")

    if not _is_strict_int(bundle["mmr_leaf_index"]) or bundle["mmr_leaf_index"] < 0:
        errors.append("FAIL_CLOSED: mmr_leaf_index inválido")
    if not _is_nonzero_hex64(bundle["mmr_root_hex"]):
        errors.append("FAIL_CLOSED: mmr_root_hex inválido ou nulo")
    else:
        expected_h5_root = compute_h5_root_hex(
            expected_record_hash,
            bundle["mmr_leaf_index"],
            bundle["mmr_root_hex"],
            receipt["policy_epoch"],
            receipt["safety_plane_epoch"],
        )
        if not _is_nonzero_hex64(bundle["h5_root_hex"]) or not hmac.compare_digest(
            bundle["h5_root_hex"], expected_h5_root
        ):
            errors.append("FAIL_CLOSED: h5_root_hex diverge da âncora canônica H5")
        else:
            checks_passed.append("h5_anchor_root")

    # 6. Validar vínculo com âncora externa confiável, re-derivar bundle_digest_hex e verificar Ed25519.
    bundle_pubkey_raw = bundle["public_key_hex"]
    if not isinstance(bundle_pubkey_raw, str) or not _is_nonzero_hex64(bundle_pubkey_raw.lower()):
        _add_rejection(
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 inválido ou nulo",
        )
    elif not hmac.compare_digest(normalized_trusted, bundle_pubkey_raw.lower()):
        _add_rejection(
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do pacote H5 diverge da chave pública confiável fixada",
        )
    else:
        checks_passed.append("public_key_trust_anchor")

    if (
        not isinstance(bundle["signature_hex"], str)
        or not HEX128_RE.match(bundle["signature_hex"])
        or bundle["signature_hex"] == "0" * 128
    ):
        errors.append(
            "FAIL_CLOSED: signature_hex deve ter 128 hex minúsculos não nulos (64 bytes Ed25519)"
        )

    if not errors:
        unsigned_bytes = bundle_unsigned_cbor_bytes(bundle)
        expected_bundle_digest = blake3_domain_hex(DOMAIN_H5_BUNDLE, unsigned_bytes)
        if not _is_nonzero_hex64(bundle["bundle_digest_hex"]) or not hmac.compare_digest(
            bundle["bundle_digest_hex"], expected_bundle_digest
        ):
            errors.append(
                "FAIL_CLOSED: bundle_digest_hex diverge da projeção canônica do pacote H5"
            )
        else:
            checks_passed.append("bundle_digest_rederived")

        pubkey_bytes = bytes.fromhex(normalized_trusted)
        sig_bytes = bytes.fromhex(bundle["signature_hex"])
        if ed25519_verify(pubkey_bytes, unsigned_bytes, sig_bytes):
            checks_passed.append("ed25519_signature")
        else:
            errors.append("FAIL_CLOSED: assinatura Ed25519 inválida para a chave pública confiável")

    if errors:
        return _fail_verdict(
            errors,
            checks_passed,
            bundle_schema,
            bundle_digest,
            rejection_codes=rejection_codes,
        )

    return {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "PASS",
        "bundle_schema": bundle_schema,
        "bundle_digest_hex": bundle["bundle_digest_hex"],
        "act_digest_hex": expected_act_digest,
        "route_commitment_hex": expected_route_commitment,
        "h5_root_hex": bundle["h5_root_hex"],
        "checks_passed": checks_passed,
        "errors": [],
        "rejection_codes": [],
    }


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


def blake3_domain_json_hex(domain: bytes, payload: Any) -> str:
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
    return blake3_domain_json_hex(DOMAIN_OPTICAL_ACT, payload)


def compute_gnmi_telemetry_digest_blake3(gnmi: dict[str, Any]) -> str:
    payload = {
        "bias_drift_pm": gnmi["bias_drift_pm"],
        "observed_at_unix": gnmi["observed_at_unix"],
        "observed_wavelength_nm": gnmi["observed_wavelength_nm"],
        "osnr_mdbm": gnmi["osnr_mdbm"],
        "path": gnmi["path"],
        "target_node": gnmi["target_node"],
    }
    return blake3_domain_json_hex(DOMAIN_GNMI_EVIDENCE, payload)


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
    return blake3_domain_json_hex(RECEIPT_DOMAIN_IO_FINGERPRINT, payload)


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
    return blake3_domain_json_hex(DOMAIN_RING6_LINK, payload)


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
    return sha256_domain_hex(RECEIPT_DOMAIN_FINALITY_RECEIPT, payload)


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


def _fail_receipt_verdict(
    errors: list[str],
    checks_passed: list[str],
    bundle_schema: str | None = None,
    h5_root: str | None = None,
    rejection_codes: list[str] | None = None,
) -> dict[str, Any]:
    verdict: dict[str, Any] = {
        "schema": RECEIPT_VERDICT_SCHEMA,
        "status": "FAIL_CLOSED",
        "checks_passed": checks_passed,
        "errors": errors,
        "rejection_codes": rejection_codes if rejection_codes is not None else [],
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


def verify_receipt_h5_bundle_dict(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
) -> dict[str, Any]:
    """Verifica de forma independente e fail-closed um bundle `PhotonicReceiptH5BundleV1`."""
    checks_passed: list[str] = []
    errors: list[str] = []
    rejection_codes: list[str] = []

    def _add_rejection(code: str, message: str) -> None:
        if code not in rejection_codes:
            rejection_codes.append(code)
        errors.append(f"FAIL_CLOSED [{code}]: {message}")

    # 0. Validar âncora externa confiável ANTES de confiar em qualquer campo do JSON.
    if not isinstance(trusted_public_key_hex, str) or not trusted_public_key_hex.strip():
        _add_rejection(
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (trusted_public_key_hex) ausente",
        )
        return _fail_receipt_verdict(errors, checks_passed, rejection_codes=rejection_codes)

    normalized_trusted = trusted_public_key_hex.strip().lower()
    if not _is_non_zero_hex(normalized_trusted, 64):
        _add_rejection(
            REJECTION_TRUSTED_PUBKEY_MISSING,
            "âncora externa confiável (trusted_public_key_hex) inválida ou nula (esperados 32 bytes hex)",
        )
        return _fail_receipt_verdict(errors, checks_passed, rejection_codes=rejection_codes)

    if not isinstance(bundle, dict):
        return _fail_receipt_verdict(["FAIL_CLOSED: raiz do bundle deve ser um objeto JSON"], [])

    bundle_schema = bundle.get("schema") if isinstance(bundle.get("schema"), str) else None
    h5_root = bundle.get("h5_root") if isinstance(bundle.get("h5_root"), str) else None

    _validate_nfc_recursive(bundle, "$", errors)
    if errors:
        return _fail_receipt_verdict(
            errors, checks_passed, bundle_schema, h5_root, rejection_codes=rejection_codes
        )
    checks_passed.append("unicode_nfc")

    if not _check_closed_keys(bundle, BUNDLE_ALLOWED_KEYS, "bundle", errors):
        return _fail_receipt_verdict(
            errors, checks_passed, bundle_schema, h5_root, rejection_codes=rejection_codes
        )

    if bundle["schema"] != PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA:
        errors.append(
            f"FAIL_CLOSED: schema inválido '{bundle['schema']}' "
            f"(esperado '{PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA}')"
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
    elif not hmac.compare_digest(bundle["public_key_hex"], normalized_trusted):
        _add_rejection(
            REJECTION_UNTRUSTED_SIGNER_PUBKEY,
            "public_key_hex do bundle diverge da âncora externa confiável (--trusted-pubkey-hex)",
        )
    else:
        checks_passed.append("trusted_external_pubkey_anchor")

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
        return _fail_receipt_verdict(
            errors, checks_passed, bundle_schema, h5_root, rejection_codes=rejection_codes
        )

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
        return _fail_receipt_verdict(errors, checks_passed, bundle_schema, h5_root)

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
        return _fail_receipt_verdict(
            errors, checks_passed, bundle_schema, h5_root, rejection_codes=rejection_codes
        )

    return {
        "schema": RECEIPT_VERDICT_SCHEMA,
        "status": "PASS",
        "bundle_schema": bundle_schema,
        "profile": bundle["profile"],
        "h5_root": expected_h5_root,
        "receipt_digest_sha256": expected_receipt_digest,
        "checks_passed": checks_passed,
        "errors": [],
        "rejection_codes": [],
    }


def verify_photonic_bundle(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
    max_freshness_window_ns: int = MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
) -> dict[str, Any]:
    """Despacha a verificação fail-closed conforme o ``schema`` canônico exigindo âncora externa."""
    if isinstance(bundle, dict) and bundle.get("schema") == PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA:
        return verify_receipt_h5_bundle_dict(bundle, trusted_public_key_hex=trusted_public_key_hex)
    return verify_cbor_h5_bundle_dict(
        bundle,
        trusted_public_key_hex=trusted_public_key_hex,
        max_freshness_window_ns=max_freshness_window_ns,
    )


def verify_bundle_dict(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
    max_freshness_window_ns: int = MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
) -> dict[str, Any]:
    """Alias compatível para ``verify_photonic_bundle`` exigindo âncora externa confiável."""
    return verify_photonic_bundle(
        bundle,
        trusted_public_key_hex=trusted_public_key_hex,
        max_freshness_window_ns=max_freshness_window_ns,
    )


def verify_bundle_json_text(
    raw_json: str,
    *,
    trusted_public_key_hex: str,
    max_freshness_window_ns: int = MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
) -> dict[str, Any]:
    """Analisa JSON estrito F0.1 (rejeitando chaves duplicadas e NaN/Infinity) e verifica o pacote ``H5``."""
    try:
        parsed = loads_strict_json(raw_json)
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return _fail_verdict([f"FAIL_CLOSED: JSON inválido na entrada do pacote H5: {detail}"], [])
    return verify_photonic_bundle(
        parsed,
        trusted_public_key_hex=trusted_public_key_hex,
        max_freshness_window_ns=max_freshness_window_ns,
    )


def _build_valid_self_test_bundle(
    ietf_profile: str = "Optical-Lane-Activation",
    *,
    seed: bytes | None = None,
    freshness_ns: int = 9_950_000_000,
) -> dict[str, Any]:
    signer_seed = seed if seed is not None else bytes([0x3C]) * 32
    pub_hex = _ed25519_public_key_from_seed(signer_seed).hex()

    descriptor = {
        "act_id": "act-activate-1tbps-link-001",
        "act_type": "ACTIVATE_OPTICAL_LINK",
        "ietf_profile": ietf_profile,
        "package_id": "pkg-cpo-01",
        "chiplet_id": "chiplet-tfln-01",
        "lane_id": "lane-1tbps-0",
        "wavelength_nm": 1550,
        "route": "fabric-east:pod-a->pod-b",
        "tenant": "tenant-alpha",
        "data_class": "confidential",
        "policy_epoch": 12,
        "freshness_ns": freshness_ns,
        "revocation_state": "ACTIVE",
        "nonce": "nonce-1tbps-selftest-0001",
        "power_bound_mw": 280,
        "thermal_bound_c": 72,
    }
    act_digest_hex = compute_act_digest_hex(descriptor)
    wavelength_id = "wl-1550-ch0"
    switch_port = "ocs-port-04"
    route_commitment_hex = compute_route_commitment_hex(
        act_digest_hex, descriptor, wavelength_id, switch_port
    )
    receipt = {
        "act_id": descriptor["act_id"],
        "handle_id": "hdl-single-use-000001",
        "policy_epoch": 12,
        "safety_plane_epoch": 7,
        "route_commitment_hex": route_commitment_hex,
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
        "route": descriptor["route"],
        "tenant": descriptor["tenant"],
        "issued_at_ns": 10_000_000_000,
    }
    receipt_digest_hex = compute_receipt_digest_hex(receipt)
    gnmi = {
        "stream_id": "gnmi-stream-cpo-01",
        "cadence_ms": 100,
        "sampled_at_ns": 9_975_000_000,
        "observed_at_now_ns": 10_000_000_000,
        "pre_fec_ber_e12": 12,
        "baseline_ber_e12": 10,
        "observation_window_secs": 86_400,
        "tfln_bias_drift_mv": 4,
        "max_tfln_bias_drift_mv": 15,
        "measured_power_mw": 250,
        "measured_temp_c": 64,
        "hardware_fingerprint_hex": blake3_domain_hex(
            b"test:photonic:hw-fp", b"cpo-package-01:tfln-chiplet-01"
        ),
        "sample_digest_hex": "",
    }
    gnmi["sample_digest_hex"] = compute_gnmi_sample_digest_hex(gnmi)
    io_fp = {
        "tap_id": "optical-tap-east-04",
        "route": descriptor["route"],
        "tenant": descriptor["tenant"],
        "wavelength_id": wavelength_id,
        "switch_port": switch_port,
        "egress_digest_hex": compute_egress_digest_hex(
            descriptor["route"], descriptor["tenant"], wavelength_id, switch_port
        ),
        "receipt_digest_hex": receipt_digest_hex,
        "captured_at_ns": 10_000_000_000,
        "fingerprint_digest_hex": "",
    }
    io_fp["fingerprint_digest_hex"] = compute_io_fingerprint_digest_hex(io_fp)
    ring6 = {
        "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
        "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
        "verdict": "admitted",
        "prefec_ber_status": "NOMINAL",
        "bias_drift_status": "NOMINAL",
        "policy_epoch": 12,
        "safety_plane_epoch": 7,
        "chain_digest_hex": "",
    }
    ring6["chain_digest_hex"] = compute_ring6_chain_digest_hex(
        ring6, gnmi["sample_digest_hex"], io_fp["fingerprint_digest_hex"], receipt_digest_hex
    )
    payload_digest, policy_digest, record_hash, causal_parents = compute_v1_envelope_hashes(
        "photonic.finality.v1_h5",
        act_digest_hex,
        12,
        7,
        wavelength_id,
        switch_port,
        gnmi["sample_digest_hex"],
        io_fp["fingerprint_digest_hex"],
        receipt_digest_hex,
    )
    v1_env = {
        "record_hash_hex": record_hash,
        "kind": "photonic.finality.v1_h5",
        "subject_hex": act_digest_hex,
        "payload_digest_hex": payload_digest,
        "policy_digest_hex": policy_digest,
        "causal_parents_hex": causal_parents,
    }
    mmr_root_hex = blake3_domain_hex(b"test:mmr:root", bytes.fromhex(record_hash))
    h5_root_hex = compute_h5_root_hex(record_hash, 0, mmr_root_hex, 12, 7)

    bundle: dict[str, Any] = {
        "schema": PHOTONIC_H5_BUNDLE_SCHEMA,
        "profile": ietf_profile,
        "descriptor": descriptor,
        "finality_receipt": receipt,
        "gnmi_evidence": gnmi,
        "io_fingerprint": io_fp,
        "ring6_chain": ring6,
        "v1_envelope": v1_env,
        "mmr_leaf_index": 0,
        "mmr_root_hex": mmr_root_hex,
        "h5_root_hex": h5_root_hex,
        "act_digest_hex": act_digest_hex,
        "receipt_digest_hex": receipt_digest_hex,
        "bundle_digest_hex": "",
        "public_key_hex": pub_hex,
        "signature_hex": "",
    }
    unsigned_bytes = bundle_unsigned_cbor_bytes(bundle)
    bundle["bundle_digest_hex"] = blake3_domain_hex(DOMAIN_H5_BUNDLE, unsigned_bytes)
    _, sig_bytes = _ed25519_sign_for_self_test(signer_seed, unsigned_bytes)
    bundle["signature_hex"] = sig_bytes.hex()
    return bundle


class TestVerifyPhotonicReceiptV1H5(unittest.TestCase):
    """Autotestes independentes (positivos e negativos fail-closed) do verificador fotônico H5."""

    def test_accepts_valid_h5_bundle(self) -> None:
        for profile in sorted(ALLOWED_IETF_PROFILES):
            bundle = _build_valid_self_test_bundle(ietf_profile=profile)
            verdict = verify_photonic_bundle(
                bundle, trusted_public_key_hex=bundle["public_key_hex"]
            )
            self.assertEqual(verdict["status"], "PASS", verdict)
            self.assertEqual(verdict["errors"], [])
            self.assertEqual(verdict["rejection_codes"], [])

    def test_rejects_legacy_static_or_mismatched_ietf_profile(self) -> None:
        # Rejeita string estática legada "IETF-204/205/Optical-Lane"
        b_legacy = _build_valid_self_test_bundle()
        b_legacy["profile"] = "IETF-204/205/Optical-Lane"
        self.assertEqual(
            verify_photonic_bundle(b_legacy, trusted_public_key_hex=b_legacy["public_key_hex"])[
                "status"
            ],
            "FAIL_CLOSED",
        )

        # Rejeita divergência entre bundle.profile e descriptor.ietf_profile
        b_mismatch = _build_valid_self_test_bundle(ietf_profile="IETF-204")
        b_mismatch["profile"] = "IETF-205"
        self.assertEqual(
            verify_photonic_bundle(b_mismatch, trusted_public_key_hex=b_mismatch["public_key_hex"])[
                "status"
            ],
            "FAIL_CLOSED",
        )

    def test_rejects_missing_or_invalid_trusted_pubkey(self) -> None:
        bundle = _build_valid_self_test_bundle()
        for bad_key in ("", "   ", ZERO_DIGEST_HEX, "not-valid-hex"):
            verdict = verify_photonic_bundle(bundle, trusted_public_key_hex=bad_key)
            self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)
            self.assertIn(REJECTION_TRUSTED_PUBKEY_MISSING, verdict["rejection_codes"])

    def test_rejects_self_signed_attacker_bundle_with_untrusted_key(self) -> None:
        trusted_pub = _ed25519_public_key_from_seed(bytes([0x3C]) * 32).hex()
        attacker_bundle = _build_valid_self_test_bundle(seed=bytes([0x99]) * 32)
        verdict = verify_photonic_bundle(attacker_bundle, trusted_public_key_hex=trusted_pub)
        self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)
        self.assertIn(REJECTION_UNTRUSTED_SIGNER_PUBKEY, verdict["rejection_codes"])

    def test_rejects_expired_descriptor_freshness(self) -> None:
        # 1. Timestamp futuro (freshness_ns > observed_at_now_ns) -> FAIL_CLOSED.
        future_bundle = _build_valid_self_test_bundle(freshness_ns=10_000_000_001)
        verdict_future = verify_photonic_bundle(
            future_bundle, trusted_public_key_hex=future_bundle["public_key_hex"]
        )
        self.assertEqual(verdict_future["status"], "FAIL_CLOSED", verdict_future)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, verdict_future["rejection_codes"])

        # 2. Descritor antigo (freshness_ns = 1, idade > MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS) -> FAIL_CLOSED.
        stale_bundle = _build_valid_self_test_bundle(freshness_ns=1)
        verdict_stale = verify_photonic_bundle(
            stale_bundle, trusted_public_key_hex=stale_bundle["public_key_hex"]
        )
        self.assertEqual(verdict_stale["status"], "FAIL_CLOSED", verdict_stale)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, verdict_stale["rejection_codes"])

        # 3. Timestamp antigo exatamente 1 ns acima do teto (> MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS) -> FAIL_CLOSED.
        aged_bundle = _build_valid_self_test_bundle(
            freshness_ns=10_000_000_000 - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS - 1
        )
        verdict_aged = verify_photonic_bundle(
            aged_bundle, trusted_public_key_hex=aged_bundle["public_key_hex"]
        )
        self.assertEqual(verdict_aged["status"], "FAIL_CLOSED", verdict_aged)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, verdict_aged["rejection_codes"])

        # 4. Fronteira exata (== MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS) deve passar.
        boundary_bundle = _build_valid_self_test_bundle(
            freshness_ns=10_000_000_000 - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS
        )
        verdict_boundary = verify_photonic_bundle(
            boundary_bundle, trusted_public_key_hex=boundary_bundle["public_key_hex"]
        )
        self.assertEqual(verdict_boundary["status"], "PASS", verdict_boundary)

    def test_rejects_tampering_across_all_critical_fields(self) -> None:
        # Adulteração de wavelength_nm
        b_wl = _build_valid_self_test_bundle()
        trusted_pub = b_wl["public_key_hex"]
        b_wl["descriptor"]["wavelength_nm"] = 1551
        self.assertEqual(
            verify_photonic_bundle(b_wl, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Adulteração de policy_epoch
        b_ep = _build_valid_self_test_bundle()
        b_ep["descriptor"]["policy_epoch"] = 13
        self.assertEqual(
            verify_photonic_bundle(b_ep, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Adulteração de nonce
        b_nonce = _build_valid_self_test_bundle()
        b_nonce["descriptor"]["nonce"] = "nonce-forjado"
        self.assertEqual(
            verify_photonic_bundle(b_nonce, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Adulteração de io_fingerprint
        b_fp = _build_valid_self_test_bundle()
        b_fp["io_fingerprint"]["route"] = "fabric-rogue:tap"
        self.assertEqual(
            verify_photonic_bundle(b_fp, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Telemetria gNMI stale (>100 ms)
        b_stale = _build_valid_self_test_bundle()
        b_stale["gnmi_evidence"]["sampled_at_ns"] = 9_800_000_000
        self.assertEqual(
            verify_photonic_bundle(b_stale, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Violação PHOT-I12 (pre-FEC BER >= 1 década/dia)
        b_ber = _build_valid_self_test_bundle()
        b_ber["gnmi_evidence"]["pre_fec_ber_e12"] = 120
        self.assertEqual(
            verify_photonic_bundle(b_ber, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Assinatura Ed25519 adulterada
        b_sig = _build_valid_self_test_bundle()
        b_sig["signature_hex"] = ("0" if b_sig["signature_hex"][0] != "0" else "1") + b_sig[
            "signature_hex"
        ][1:]
        self.assertEqual(
            verify_photonic_bundle(b_sig, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Chave JSON duplicada e campo desconhecido
        valid_json = json.dumps(_build_valid_self_test_bundle())
        dup_json = '{"profile": "IETF-204",' + valid_json[1:]
        self.assertEqual(
            verify_bundle_json_text(dup_json, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        b_extra = _build_valid_self_test_bundle()
        b_extra["unexpected_field"] = True
        self.assertEqual(
            verify_photonic_bundle(b_extra, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Digest nulo 00..00 rejeitado
        b_zero = _build_valid_self_test_bundle()
        b_zero["h5_root_hex"] = ZERO_DIGEST_HEX
        self.assertEqual(
            verify_photonic_bundle(b_zero, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        # Chave pública confiável fixada (âncora externa) aceita correta (case-insensitive) e rejeita divergente
        b_anchor = _build_valid_self_test_bundle()
        self.assertEqual(
            verify_photonic_bundle(
                b_anchor, trusted_public_key_hex=b_anchor["public_key_hex"].upper()
            )["status"],
            "PASS",
        )
        wrong_pub = _ed25519_public_key_from_seed(bytes([0x99]) * 32).hex()
        wrong_verdict = verify_photonic_bundle(b_anchor, trusted_public_key_hex=wrong_pub)
        self.assertEqual(wrong_verdict["status"], "FAIL_CLOSED")
        self.assertIn(REJECTION_UNTRUSTED_SIGNER_PUBKEY, wrong_verdict["rejection_codes"])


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
        "schema": PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA,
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


class TestVerifyPhotonicReceiptV1H5MultiProfile(unittest.TestCase):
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
            verdict = verify_bundle_dict(bundle, trusted_public_key_hex=bundle["public_key_hex"])
            self.assertEqual(verdict["status"], "PASS", f"profile={profile}: {verdict}")
            self.assertEqual(verdict["errors"], [])
            self.assertEqual(verdict["rejection_codes"], [])

    def test_rejects_tampering_zero_digest_duplicate_keys_and_non_nfc(self) -> None:
        base = _build_self_test_bundle("ietf_204", seed_byte=0x2A)
        trusted_pub = base["public_key_hex"]

        verdict_missing = verify_bundle_dict(base, trusted_public_key_hex="")
        self.assertEqual(verdict_missing["status"], "FAIL_CLOSED")
        self.assertIn(REJECTION_TRUSTED_PUBKEY_MISSING, verdict_missing["rejection_codes"])

        wrong_pub = _ed25519_public_key_from_seed(bytes([0x99]) * 32).hex()
        verdict_wrong = verify_bundle_dict(base, trusted_public_key_hex=wrong_pub)
        self.assertEqual(verdict_wrong["status"], "FAIL_CLOSED")
        self.assertIn(REJECTION_UNTRUSTED_SIGNER_PUBKEY, verdict_wrong["rejection_codes"])

        tampered_wl = copy.deepcopy(base)
        tampered_wl["descriptor"]["wavelength_nm"] = 1551
        self.assertEqual(
            verify_bundle_dict(tampered_wl, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        tampered_epoch = copy.deepcopy(base)
        tampered_epoch["descriptor"]["policy_epoch"] = 99
        self.assertEqual(
            verify_bundle_dict(tampered_epoch, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        tampered_nonce = copy.deepcopy(base)
        tampered_nonce["descriptor"]["nonce"] = "f" * 32
        self.assertEqual(
            verify_bundle_dict(tampered_nonce, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        tampered_io = copy.deepcopy(base)
        tampered_io["io_fingerprint"]["reconciled_digest_blake3"] = "a" * 64
        self.assertEqual(
            verify_bundle_dict(tampered_io, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        tampered_sig = copy.deepcopy(base)
        sig_bytes = bytearray.fromhex(tampered_sig["finality_receipt"]["signature_hex"])
        sig_bytes[-1] ^= 0x01
        tampered_sig["finality_receipt"]["signature_hex"] = sig_bytes.hex()
        self.assertEqual(
            verify_bundle_dict(tampered_sig, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        zero_digest = copy.deepcopy(base)
        zero_digest["h5_root"] = "0" * 64
        self.assertEqual(
            verify_bundle_dict(zero_digest, trusted_public_key_hex=trusted_pub)["status"],
            "FAIL_CLOSED",
        )

        non_nfc = copy.deepcopy(base)
        non_nfc["descriptor"]["act_id"] = "act-e\u0301"
        verdict_nfc = verify_bundle_dict(non_nfc, trusted_public_key_hex=trusted_pub)
        self.assertEqual(verdict_nfc["status"], "FAIL_CLOSED")
        self.assertTrue(any("NFC" in err for err in verdict_nfc["errors"]), verdict_nfc)

        raw_valid = json.dumps(base)
        dup_json = '{"h5_root":"' + ("b" * 64) + '",' + raw_valid[1:]
        verdict_dup = verify_bundle_json_text(dup_json, trusted_public_key_hex=trusted_pub)
        self.assertEqual(verdict_dup["status"], "FAIL_CLOSED")
        self.assertTrue(any("duplicada" in err for err in verdict_dup["errors"]), verdict_dup)


def _run_self_test() -> int:
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite(
        [
            loader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5),
            loader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5MultiProfile),
        ]
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador externo independente de recibos fotônicos V1/H5 "
            "(AGF / IETF Execution Finality — 100% Python stdlib, fail-closed)."
        )
    )
    parser.add_argument(
        "bundle_path",
        nargs="?",
        default="-",
        help="Caminho para o JSON do pacote PhotonicH5BundleV1/PhotonicReceiptH5BundleV1 ou '-' para stdin.",
    )
    trust_group = parser.add_mutually_exclusive_group(required=False)
    trust_group.add_argument(
        "--trusted-pubkey-hex",
        default=None,
        help="Chave pública Ed25519 confiável obrigatória em hex (64 caracteres) como âncora externa.",
    )
    trust_group.add_argument(
        "--trusted-pubkey-file",
        default=None,
        help="Arquivo contendo a chave pública Ed25519 confiável obrigatória em hex como âncora externa.",
    )
    parser.add_argument(
        "--max-freshness-window-ns",
        type=int,
        default=MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
        help=(
            "Janela máxima de idade do descritor em nanossegundos "
            f"(1..={MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS})."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa a suíte interna de autotestes do verificador e encerra.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    trusted_pubkey_hex: str | None = args.trusted_pubkey_hex
    if args.trusted_pubkey_file is not None:
        try:
            pk_path = Path(args.trusted_pubkey_file)
            if not pk_path.is_file():
                verdict = _fail_verdict(
                    [
                        f"FAIL_CLOSED [{REJECTION_TRUSTED_PUBKEY_MISSING}]: "
                        f"arquivo de chave pública confiável não encontrado: {pk_path}"
                    ],
                    [],
                    rejection_codes=[REJECTION_TRUSTED_PUBKEY_MISSING],
                )
                print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
                return 1
            trusted_pubkey_hex = pk_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            verdict = _fail_verdict(
                [
                    f"FAIL_CLOSED [{REJECTION_TRUSTED_PUBKEY_MISSING}]: "
                    f"falha ao ler --trusted-pubkey-file '{args.trusted_pubkey_file}': {exc}"
                ],
                [],
                rejection_codes=[REJECTION_TRUSTED_PUBKEY_MISSING],
            )
            print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
            return 1

    if trusted_pubkey_hex is None:
        verdict = _fail_verdict(
            [
                f"FAIL_CLOSED [{REJECTION_TRUSTED_PUBKEY_MISSING}]: "
                "âncora externa obrigatória ausente (--trusted-pubkey-hex ou --trusted-pubkey-file)"
            ],
            [],
            rejection_codes=[REJECTION_TRUSTED_PUBKEY_MISSING],
        )
        print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
        return 1

    try:
        if args.bundle_path == "-":
            raw = sys.stdin.read()
        else:
            path = Path(args.bundle_path)
            if not path.is_file():
                verdict = _fail_verdict(
                    [f"FAIL_CLOSED: arquivo de pacote H5 não encontrado: {path}"],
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

    verdict = verify_bundle_json_text(
        raw,
        trusted_public_key_hex=trusted_pubkey_hex,
        max_freshness_window_ns=args.max_freshness_window_ns,
    )
    print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
