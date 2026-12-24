#!/usr/bin/env python3
"""Verificador externo independente de recibos fotônicos V1/H5 (AGF / IETF Execution Finality).

Opera de forma completamente isolada: zero imports de ``PhotonicFinalitySink``,
``arkhe-kernel`` ou ``arkhe-core``. Lê o pacote JSON ``PhotonicH5BundleV1`` e exige
obrigatoriamente uma âncora externa confiável (``--trusted-pubkey-hex`` ou
``--trusted-pubkey-file``), rejeitando fail-closed qualquer pacote sem chave confiável
fornecida fora do JSON ou cujo ``public_key_hex`` divirja, e re-derivando independentemente:
- o digest canônico AKG-CBOR-v1 + BLAKE3 de ``OpticalCandidateAct``;
- o ``route_commitment`` e o digest de ``FinalityReceipt``;
- a integridade e frescor da telemetria gNMI (cadência <= 100 ms), tripwire ``PHOT-I12``
  (``pre-FEC BER`` <1 década/dia) e envelope de bias drift TFLN;
- a reconciliação do fingerprint de I/O (network tap) contra o egresso autorizado;
- o encadeamento ``Ring 6`` + ``V1`` (``EvidenceEnvelope``) + âncora ``H5``;
- a assinatura Ed25519 sobre a projeção canônica sem assinatura do pacote ``H5``.

Qualquer adulteração, campo desconhecido, chave JSON duplicada, digest nulo (``00..00``)
ou violação de invariante resulta em veredito ``FAIL_CLOSED`` e código de saída ``1``.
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
# Implementação pura em Python do BLAKE3 (especificação oficial sem chave)
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_BLOCK_LEN = 64
_B3_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list[int], m: list[int]) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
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
        _B3_IV[0],
        _B3_IV[1],
        _B3_IV[2],
        _B3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_round(state, m)
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _b3_words_from_bytes(data: bytes) -> list[int]:
    padded = data + b"\x00" * (_B3_BLOCK_LEN - len(data))
    return list(struct.unpack("<16I", padded))


def _b3_parent_output(left_cv: list[int], right_cv: list[int]) -> tuple[list[int], list[int], int]:
    return (list(_B3_IV), left_cv + right_cv, _B3_PARENT)


def blake3_digest(data: bytes) -> bytes:
    """Calcula BLAKE3 padrão de 32 bytes sem dependências externas."""
    cv_stack: list[list[int]] = []
    chunk_counter = 0
    pos = 0
    total = len(data)

    def _chunk_output(chunk_bytes: bytes, counter: int) -> tuple[list[int], list[int], int, int]:
        cv = list(_B3_IV)
        if not chunk_bytes:
            return (cv, [0] * 16, 0, _B3_CHUNK_START | _B3_CHUNK_END)
        offset = 0
        blocks_compressed = 0
        while offset + _B3_BLOCK_LEN < len(chunk_bytes):
            block = chunk_bytes[offset : offset + _B3_BLOCK_LEN]
            flags = _B3_CHUNK_START if blocks_compressed == 0 else 0
            cv = _b3_compress(cv, _b3_words_from_bytes(block), counter, _B3_BLOCK_LEN, flags)[:8]
            offset += _B3_BLOCK_LEN
            blocks_compressed += 1
        last_block = chunk_bytes[offset:]
        flags = _B3_CHUNK_END | (_B3_CHUNK_START if blocks_compressed == 0 else 0)
        return (cv, _b3_words_from_bytes(last_block), len(last_block), flags)

    if total <= _B3_CHUNK_LEN:
        cv, words, block_len, flags = _chunk_output(data, 0)
        out = _b3_compress(cv, words, 0, block_len, flags | _B3_ROOT)
        return struct.pack("<8I", *out[:8])

    while pos + _B3_CHUNK_LEN < total:
        chunk = data[pos : pos + _B3_CHUNK_LEN]
        cv, words, block_len, flags = _chunk_output(chunk, chunk_counter)
        new_cv = _b3_compress(cv, words, chunk_counter, block_len, flags)[:8]
        chunk_counter += 1
        total_chunks = chunk_counter
        while total_chunks & 1 == 0:
            left_cv = cv_stack.pop()
            p_iv, p_words, p_flags = _b3_parent_output(left_cv, new_cv)
            new_cv = _b3_compress(p_iv, p_words, 0, _B3_BLOCK_LEN, p_flags)[:8]
            total_chunks >>= 1
        cv_stack.append(new_cv)
        pos += _B3_CHUNK_LEN

    last_chunk = data[pos:]
    cv, words, block_len, flags = _chunk_output(last_chunk, chunk_counter)
    right_cv = _b3_compress(cv, words, chunk_counter, block_len, flags)[:8]

    while len(cv_stack) > 1:
        left_cv = cv_stack.pop()
        p_iv, p_words, p_flags = _b3_parent_output(left_cv, right_cv)
        right_cv = _b3_compress(p_iv, p_words, 0, _B3_BLOCK_LEN, p_flags)[:8]

    left_cv = cv_stack.pop()
    p_iv, p_words, p_flags = _b3_parent_output(left_cv, right_cv)
    out = _b3_compress(p_iv, p_words, 0, _B3_BLOCK_LEN, p_flags | _B3_ROOT)
    return struct.pack("<8I", *out[:8])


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


# ---------------------------------------------------------------------------
# Ed25519 puro em Python (RFC 8032) — zero dependências externas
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


def _ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Deriva chave pública Ed25519 de uma semente de 32 bytes (usado no ``--self-test``)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed25519_point_compress(_ed25519_scalar_mult(a, _ED25519_B))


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


def verify_photonic_bundle(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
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
    elif descriptor["freshness_ns"] > gnmi["observed_at_now_ns"]:
        _add_rejection(
            REJECTION_FRESHNESS_EXPIRED,
            "descriptor.freshness_ns excede gnmi_evidence.observed_at_now_ns (descritor expirado/futuro)",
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
        if _ed25519_verify_raw(pubkey_bytes, unsigned_bytes, sig_bytes):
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


def verify_bundle_dict(
    bundle: Any,
    *,
    trusted_public_key_hex: str,
) -> dict[str, Any]:
    """Alias compatível para ``verify_photonic_bundle`` exigindo âncora externa confiável."""
    return verify_photonic_bundle(bundle, trusted_public_key_hex=trusted_public_key_hex)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada '{key}'")
        obj[key] = value
    return obj


def verify_bundle_json_text(
    raw_json: str,
    *,
    trusted_public_key_hex: str,
) -> dict[str, Any]:
    """Analisa JSON estrito (rejeitando chaves duplicadas) e verifica o pacote ``H5``."""
    try:
        parsed = json.loads(raw_json, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return _fail_verdict([f"FAIL_CLOSED: JSON inválido na entrada do pacote H5: {detail}"], [])
    return verify_photonic_bundle(parsed, trusted_public_key_hex=trusted_public_key_hex)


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
    _, signature_bytes = _ed25519_sign_raw(signer_seed, unsigned_bytes)
    bundle["signature_hex"] = signature_bytes.hex()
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
        expired_bundle = _build_valid_self_test_bundle(freshness_ns=10_000_000_001)
        verdict = verify_photonic_bundle(
            expired_bundle, trusted_public_key_hex=expired_bundle["public_key_hex"]
        )
        self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, verdict["rejection_codes"])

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador externo independente de recibos fotônicos V1/H5 "
            '(AGF / IETF Execution Finality — "Ativar link óptico de 1 Tbps").'
        )
    )
    parser.add_argument(
        "bundle_path",
        nargs="?",
        default="-",
        help="Caminho para o JSON do pacote PhotonicH5BundleV1 ou '-' para stdin.",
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
        "--self-test",
        action="store_true",
        help="Executa a suíte interna de autotestes do verificador e encerra.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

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

    verdict = verify_bundle_json_text(raw, trusted_public_key_hex=trusted_pubkey_hex)
    print(json.dumps(verdict, ensure_ascii=False, sort_keys=True))
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
