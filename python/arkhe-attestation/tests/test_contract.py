import hashlib
import json
from dataclasses import FrozenInstanceError, replace

import pytest
from arkhe_attestation import (
    Attestation,
    GateDecision,
    evaluate,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


def _generate_hybrid_keys():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    return ed_pk, ed_sk, pq_pk, pq_sk


def _valid_attestation(**overrides):
    ed_pk, ed_sk, pq_pk, pq_sk = _generate_hybrid_keys()
    base_fields = {
        "name": "test",
        "item_count": 1,
        "falsifier_count": 1,
        "status": "verified",
        "artifact_hash": "123",
        "tree_commit": "abc",
        "counterexamples_executed": 10,
        "counterexamples_survived": 0,
        "counterexamples_equivalent": 0,
    }
    record_hash_override = overrides.pop("record_hash", "__AUTO__")
    sign = overrides.pop("sign", True)
    base_fields.update(overrides)
    att = Attestation(**base_fields)
    if sign:
        try:
            att = att.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
        except (TypeError, ValueError, OverflowError):
            pass

    if record_hash_override != "__AUTO__":
        att = replace(att, record_hash=record_hash_override)

    return att, [ed_pk], [pq_pk]


def test_evaluate_success():
    att, trusted_ed, trusted_pq = _valid_attestation()
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec == GateDecision(allowed=True, reason="ok")


def test_evaluate_success_single_signatures():
    ed_pk, ed_sk = generate_ed25519_keypair()
    base, _, _ = _valid_attestation(sign=False)
    ed_att = base.with_ed25519_signature(ed_sk, public_key=ed_pk)
    assert evaluate(ed_att, trusted_keys=[ed_pk]) == GateDecision(allowed=True, reason="ok")

    pq_pk, pq_sk = generate_mldsa65_keypair()
    pq_att = base.with_mldsa65_signature(pq_pk, pq_sk)
    dec = evaluate(pq_att, trusted_keys=[pq_pk])
    assert dec == GateDecision(allowed=True, reason="ok")


def test_attestation_and_decision_are_frozen():
    att, trusted_ed, trusted_pq = _valid_attestation()
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    with pytest.raises(FrozenInstanceError):
        att.status = "falsified"
    with pytest.raises(FrozenInstanceError):
        dec.allowed = False


def test_evaluate_rejects_zero_items():
    att, trusted_ed, trusted_pq = _valid_attestation(item_count=0, falsifier_count=0)
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "item_count" in dec.reason


@pytest.mark.parametrize(
    "field_name",
    [
        "item_count",
        "falsifier_count",
        "counterexamples_executed",
        "counterexamples_survived",
        "counterexamples_equivalent",
    ],
)
def test_evaluate_rejects_negative_counts(field_name):
    att, trusted_ed, trusted_pq = _valid_attestation(sign=False, **{field_name: -1})
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert field_name in dec.reason


@pytest.mark.parametrize(
    "field_name,value",
    [
        ("item_count", True),
        ("falsifier_count", True),
        ("counterexamples_executed", True),
        ("counterexamples_survived", False),
        ("counterexamples_equivalent", False),
    ],
)
def test_evaluate_rejects_boolean_counts(field_name, value):
    att, trusted_ed, trusted_pq = _valid_attestation(sign=False, **{field_name: value})
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert field_name in dec.reason


def test_evaluate_rejects_unexecuted_counterexamples():
    att, trusted_ed, trusted_pq = _valid_attestation(counterexamples_executed=0)
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "contraexemplo" in dec.reason


def test_evaluate_rejects_survived_exceeding_executed():
    att, trusted_ed, trusted_pq = _valid_attestation(
        counterexamples_executed=2,
        counterexamples_survived=3,
        counterexamples_equivalent=3,
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "survived" in dec.reason


@pytest.mark.parametrize("field_name", ["name", "artifact_hash", "tree_commit"])
def test_evaluate_rejects_whitespace_strings(field_name):
    att, trusted_ed, trusted_pq = _valid_attestation(**{field_name: "   \t\n  "})
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False


@pytest.mark.parametrize("record_hash", [None, "", "   "])
def test_evaluate_rejects_missing_record_hash(record_hash):
    att, trusted_ed, trusted_pq = _valid_attestation(record_hash=record_hash)
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_tampered_record_hash_and_fields():
    att, trusted_ed, trusted_pq = _valid_attestation()
    tampered_hash = replace(att, record_hash="0" * 64)
    dec = evaluate(
        tampered_hash,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason

    tampered_field = replace(att, counterexamples_executed=att.counterexamples_executed + 1)
    dec2 = evaluate(
        tampered_field,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec2.allowed is False
    assert "record_hash" in dec2.reason


def test_evaluate_rejects_missing_signatures_or_trusted_keys():
    att, trusted_ed, trusted_pq = _valid_attestation()

    # Empty trusted keys -> fail closed
    assert evaluate(att).allowed is False
    assert evaluate(att, trusted_ed25519_keys=trusted_ed).allowed is False
    assert evaluate(att, trusted_mldsa65_keys=trusted_pq).allowed is False

    # Missing Ed25519 signature
    no_ed = replace(att, ed25519_signature=None)
    dec_ed = evaluate(
        no_ed,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    # Missing ML-DSA-65 signature
    no_pq = replace(att, mldsa65_signature=None)
    dec_pq = evaluate(
        no_pq,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_rejects_forged_ed25519_or_mldsa65_signature():
    att, trusted_ed, trusted_pq = _valid_attestation()

    # Flip a byte in Ed25519 signature -> rejected even though ML-DSA-65 is valid
    bad_ed_sig = bytes([att.ed25519_signature[0] ^ 0xFF]) + att.ed25519_signature[1:]
    dec_ed = evaluate(
        replace(att, ed25519_signature=bad_ed_sig),
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    # Flip a byte in ML-DSA-65 signature -> rejected even though Ed25519 is valid
    bad_pq_sig = bytes([att.mldsa65_signature[0] ^ 0xFF]) + att.mldsa65_signature[1:]
    dec_pq = evaluate(
        replace(att, mldsa65_signature=bad_pq_sig),
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_rejects_untrusted_keys_and_swapped_key_lists():
    att, trusted_ed, trusted_pq = _valid_attestation()
    other_ed_pk, _ = generate_ed25519_keypair()
    other_pq_pk, _ = generate_mldsa65_keypair()

    # Untrusted Ed25519 key
    dec1 = evaluate(
        att,
        trusted_ed25519_keys=[other_ed_pk],
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec1.allowed is False
    assert "Ed25519" in dec1.reason

    # Untrusted ML-DSA-65 key
    dec2 = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=[other_pq_pk],
    )
    assert dec2.allowed is False
    assert "ML-DSA-65" in dec2.reason

    # Swapped classical and post-quantum trust lists
    dec3 = evaluate(
        att,
        trusted_ed25519_keys=trusted_pq,
        trusted_mldsa65_keys=trusted_ed,
    )
    assert dec3.allowed is False


def test_no_unkeyed_sha256_compute_record_hash():
    att, trusted_ed, trusted_pq = _valid_attestation()
    cbor_bytes, rfc0002_digest, sig_msg = att.canonicalize_rfc0002()
    assert len(cbor_bytes) > 0
    assert len(rfc0002_digest) == 64
    assert len(sig_msg) > 32
    assert att.record_hash == att.compute_digest()
    assert att.compute_record_hash() == att.compute_digest()

    forged_payload = {
        "name": att.name,
        "item_count": att.item_count,
        "falsifier_count": att.falsifier_count,
        "status": att.status,
        "artifact_hash": att.artifact_hash,
        "tree_commit": att.tree_commit,
        "counterexamples_executed": att.counterexamples_executed,
        "counterexamples_survived": att.counterexamples_survived,
        "counterexamples_equivalent": att.counterexamples_equivalent,
    }
    sha256_hash = hashlib.sha256(
        json.dumps(forged_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    forged = replace(att, record_hash=sha256_hash)
    dec = evaluate(
        forged,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_unsigned_empty_trusted_keys_and_untrusted_key():
    ed_pk, ed_sk = generate_ed25519_keypair()
    base, _, _ = _valid_attestation(sign=False)
    unsigned = replace(base, record_hash=base.compute_digest())
    assert evaluate(unsigned, trusted_keys=[ed_pk]).allowed is False

    signed = base.with_ed25519_signature(ed_sk, public_key=ed_pk)
    assert evaluate(signed).allowed is False
    assert evaluate(signed, trusted_keys=[]).allowed is False

    other_pk, _ = generate_ed25519_keypair()
    assert evaluate(signed, trusted_keys=[other_pk]).allowed is False

    tampered_sig = replace(
        signed,
        signature=bytes([signed.signature[0] ^ 0xFF]) + signed.signature[1:],
    )
    assert evaluate(tampered_sig, trusted_keys=[ed_pk]).allowed is False


@pytest.mark.parametrize(
    "bad_keys",
    [
        None,
        [],
        b"raw-bytes-not-sequence",
        "not-a-key-list",
        [b""],
        ["hex-string-instead-of-bytes"],
        [123],
        42,
    ],
)
def test_evaluate_hybrid_rejects_malformed_trusted_keys(bad_keys):
    att, trusted_ed, trusted_pq = _valid_attestation()

    dec_ed = evaluate(
        att,
        trusted_ed25519_keys=bad_keys,  # type: ignore[arg-type]
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    dec_pq = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=bad_keys,  # type: ignore[arg-type]
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


@pytest.mark.parametrize("exc_cls", [RuntimeError, ValueError, TypeError, OverflowError])
def test_evaluate_hybrid_catches_native_exceptions(monkeypatch, exc_cls):
    att, trusted_ed, trusted_pq = _valid_attestation()

    def _boom(*_args, **_kwargs):
        raise exc_cls("falha nativa simulada")

    monkeypatch.setattr(Attestation, "verify_ed25519", _boom)
    dec_ed = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    monkeypatch.undo()
    monkeypatch.setattr(Attestation, "verify_mldsa65", _boom)
    dec_pq = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def _run_unix_ipc_once(raw_response: bytes):
    """Inicia servidor Unix temporário que devolve `raw_response` para uma única requisição."""
    import os
    import socket
    import tempfile
    import threading
    from contextlib import contextmanager

    @contextmanager
    def _ctx():
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "sidecar.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(sock_path)
            server.listen(1)

            def _serve() -> None:
                try:
                    conn, _ = server.accept()
                    with conn:
                        conn.recv(65536)
                        try:
                            conn.sendall(raw_response)
                        except OSError:
                            pass
                finally:
                    server.close()

            thread = threading.Thread(target=_serve, daemon=True)
            thread.start()
            try:
                yield sock_path
            finally:
                thread.join(timeout=5.0)

    return _ctx()


def _import_sidecar_solidity():
    pytest.importorskip("cryptography")
    from arkhe_attestation.solidity import MAX_IPC_FRAME_BYTES, SidecarEd25519Attester
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return MAX_IPC_FRAME_BYTES, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat


def test_sidecar_attester_ipc_rejects_forged_ed25519_signature():
    _, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_sidecar_solidity()
    )
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x61] * 32))
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = bytes([0xAA] * 32)
    valid_sig = sk.sign(digest)
    forged_sig = bytes([valid_sig[0] ^ 0xFF]) + valid_sig[1:]

    raw = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": forged_sig.hex(),
                "signer_pubkey_hex": pk_hex,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with _run_unix_ipc_once(raw) as sock_path:
        attester = SidecarEd25519Attester(socket_path=sock_path, expected_pubkey_hex=pk_hex)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "forged"})


def test_sidecar_attester_ipc_rejects_divergent_expected_pubkey():
    _, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_sidecar_solidity()
    )
    expected_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x62] * 32))
    other_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x63] * 32))
    expected_pk_hex = expected_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    other_pk_hex = other_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = bytes([0xBB] * 32)

    raw = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": other_sk.sign(digest).hex(),
                "signer_pubkey_hex": other_pk_hex,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with _run_unix_ipc_once(raw) as sock_path:
        attester = SidecarEd25519Attester(
            socket_path=sock_path,
            expected_pubkey_hex=expected_pk_hex,
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "wrong-pk"})


def test_sidecar_attester_ipc_rejects_duplicate_json_key_and_nan():
    _, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_sidecar_solidity()
    )
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x64] * 32))
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = bytes([0xCC] * 32)
    sig_hex = sk.sign(digest).hex()

    dup_payload = (
        f'{{"status":"rejected","status":"signed","signature_hex":"{sig_hex}",'
        f'"signer_pubkey_hex":"{pk_hex}"}}\n'
    ).encode()
    with _run_unix_ipc_once(dup_payload) as sock_path:
        attester = SidecarEd25519Attester(socket_path=sock_path, expected_pubkey_hex=pk_hex)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "dup-key"})

    nan_payload = (
        f'{{"status":"signed","signature_hex":"{sig_hex}",'
        f'"signer_pubkey_hex":"{pk_hex}","score":NaN}}\n'
    ).encode()
    with _run_unix_ipc_once(nan_payload) as sock_path:
        attester = SidecarEd25519Attester(socket_path=sock_path, expected_pubkey_hex=pk_hex)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "nan-val"})


def test_sidecar_attester_ipc_rejects_non_object_and_extra_keys():
    _, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_sidecar_solidity()
    )
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x65] * 32))
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = bytes([0xDD] * 32)
    sig_hex = sk.sign(digest).hex()

    with _run_unix_ipc_once(b'["signed"]\n') as sock_path:
        attester = SidecarEd25519Attester(socket_path=sock_path, expected_pubkey_hex=pk_hex)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "non-obj"})

    extra_payload = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": sig_hex,
                "signer_pubkey_hex": pk_hex,
                "unexpected": True,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with _run_unix_ipc_once(extra_payload) as sock_path:
        attester = SidecarEd25519Attester(socket_path=sock_path, expected_pubkey_hex=pk_hex)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "extra-key"})


def test_sidecar_attester_ipc_rejects_oversized_response():
    max_frame_bytes, SidecarEd25519Attester, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_sidecar_solidity()
    )
    assert max_frame_bytes == 262_144
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x66] * 32))
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = bytes([0xEE] * 32)
    oversized = b"A" * 256  # sem '\n' e acima de max_response_bytes=128

    with _run_unix_ipc_once(oversized) as sock_path:
        attester = SidecarEd25519Attester(
            socket_path=sock_path,
            expected_pubkey_hex=pk_hex,
            max_response_bytes=128,
        )
        with pytest.raises(
            RuntimeError, match="FAIL_CLOSED: resposta IPC do sidecar excedeu o limite máximo"
        ):
            attester.sign_proposal_digest(digest, proposal_payload={"proposal_id": "oversized"})


def _import_solidity_hex_validators():
    pytest.importorskip("cryptography")
    from arkhe_attestation.solidity import (
        SidecarEd25519Attester,
        _parse_ed25519_pubkey_hex,
        _parse_ed25519_signature_hex,
        verify_attestation_signature,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return (
        SidecarEd25519Attester,
        _parse_ed25519_pubkey_hex,
        _parse_ed25519_signature_hex,
        verify_attestation_signature,
        Ed25519PrivateKey,
        Encoding,
        PublicFormat,
    )


@pytest.mark.parametrize(
    "bad_sig",
    [
        # 128 chars no total, mas 8 espaços internos -> decodificaria 60B em vez de 64B
        ("aa" * 30) + (" " * 8) + ("bb" * 30),
        ("aa" * 31) + "\t\t\t\t" + ("bb" * 31),
        ("aa" * 31) + "\n\r\x0b\x0c" + ("bb" * 31),
        # Espaço logo após prefixo 0x (escapa de .strip() externo)
        "0x " + ("aa" * 63) + "a",
        # Whitespace externo
        " " + ("aa" * 64),
        ("aa" * 64) + "\n",
        "\t0x" + ("aa" * 64),
        # Comprimentos inválidos
        "",
        "0x",
        "aa" * 60,
        "aa" * 63,
        "aa" * 65,
        # Caracteres não-hexadecimais / não-ASCII
        "zz" + ("aa" * 63),
        "aa" * 63 + "çç",
    ],
)
def test_parse_ed25519_signature_hex_rejects_whitespace_and_invalid_lengths(bad_sig):
    _, _, _parse_ed25519_signature_hex, _, _, _, _ = _import_solidity_hex_validators()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        _parse_ed25519_signature_hex(bad_sig)


def test_parse_ed25519_signature_hex_accepts_uppercase_and_mixed_case():
    _, _, _parse_ed25519_signature_hex, _, _, _, _ = _import_solidity_hex_validators()
    raw = bytes(range(64))
    mixed = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(raw.hex()))
    assert _parse_ed25519_signature_hex(raw.hex().upper()) == raw
    assert _parse_ed25519_signature_hex("0x" + mixed) == raw
    assert _parse_ed25519_signature_hex("0X" + raw.hex().upper()) == raw


@pytest.mark.parametrize(
    "bad_pk",
    [
        # 64 chars no total, mas espaços internos -> decodificaria 28B/30B em vez de 32B
        ("11" * 14) + (" " * 8) + ("22" * 14),
        ("11" * 15) + "\t\n\r\x0c" + ("22" * 15),
        # Espaço logo após prefixo 0x
        "0x " + ("11" * 31) + "1",
        # Whitespace externo
        " " + ("11" * 32),
        ("11" * 32) + "\r\n",
        # Comprimentos inválidos
        "",
        "0x",
        "11" * 30,
        "11" * 31,
        "11" * 33,
        # Caracteres não-hexadecimais
        "gg" + ("11" * 31),
    ],
)
def test_parse_ed25519_pubkey_hex_rejects_whitespace_and_invalid_lengths(bad_pk):
    _, _parse_ed25519_pubkey_hex, _, _, _, _, _ = _import_solidity_hex_validators()
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        _parse_ed25519_pubkey_hex(bad_pk)


def test_parse_ed25519_pubkey_hex_accepts_uppercase_and_mixed_case():
    _, _parse_ed25519_pubkey_hex, _, _, Ed25519PrivateKey, Encoding, PublicFormat = (
        _import_solidity_hex_validators()
    )
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x71] * 32))
    raw_pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    mixed = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(raw_pk.hex()))
    assert _parse_ed25519_pubkey_hex(raw_pk.hex().upper()) == raw_pk
    assert _parse_ed25519_pubkey_hex("0x" + mixed) == raw_pk
    assert _parse_ed25519_pubkey_hex("0X" + raw_pk.hex().upper()) == raw_pk


def test_verify_attestation_signature_rejects_whitespace_and_invalid_lengths():
    (
        SidecarEd25519Attester,
        _,
        _,
        verify_attestation_signature,
        Ed25519PrivateKey,
        _,
        _,
    ) = _import_solidity_hex_validators()
    sk = Ed25519PrivateKey.from_private_bytes(bytes([0x72] * 32))
    attester = SidecarEd25519Attester(private_key=sk)
    att = attester.attest_transition(
        proposal_id="strict-hex-proposal",
        model_hash_before="0x" + ("11" * 32),
        model_hash_after="0x" + ("22" * 32),
        model_address="0x3333333333333333333333333333333333333333",
    )

    # Linha de base válida (inclui hex maiúsculo/misto para consumidores EVM legados)
    assert verify_attestation_signature(att, expected_pubkey_hex=attester.pubkey_hex) is True
    upper_att = replace(
        att,
        signature_hex="0X" + att.signature_hex.upper(),
        signer_pubkey_hex="0x" + att.signer_pubkey_hex.upper(),
    )
    assert (
        verify_attestation_signature(
            upper_att, expected_pubkey_hex="0X" + attester.pubkey_hex.upper()
        )
        is True
    )

    # Whitespace interno/externo em signature_hex deve ser rejeitado (fail-closed)
    sig = att.signature_hex
    for bad_sig in (
        sig[:64] + " " + sig[64:],
        sig[:64] + "\t" + sig[64:],
        sig[:64] + "\n" + sig[64:],
        " " + sig,
        sig + " ",
        "0x " + sig,
        sig[:120] + (" " * 8),
        sig[:120],
        sig + "00",
    ):
        tampered = replace(att, signature_hex=bad_sig)
        assert (
            verify_attestation_signature(tampered, expected_pubkey_hex=attester.pubkey_hex) is False
        )
        assert verify_attestation_signature(tampered) is False

    # Whitespace interno/externo e comprimentos inválidos em signer_pubkey_hex
    pk = att.signer_pubkey_hex
    for bad_pk in (
        pk[:32] + " " + pk[32:],
        pk[:32] + "\n" + pk[32:],
        " " + pk,
        pk + "\t",
        "0x " + pk,
        pk[:56] + (" " * 8),
        pk[:60],
        pk + "00",
    ):
        tampered = replace(att, signer_pubkey_hex=bad_pk)
        assert verify_attestation_signature(tampered) is False
        assert verify_attestation_signature(tampered, expected_pubkey_hex=bad_pk) is False

    # Whitespace interno/externo em expected_pubkey_hex também deve falhar
    for bad_expected in (
        pk[:32] + " " + pk[32:],
        " " + pk,
        pk + "\n",
        "0x " + pk,
        pk[:60],
    ):
        assert verify_attestation_signature(att, expected_pubkey_hex=bad_expected) is False
