"""Suíte adversarial e de conformidade USF-CANON-1 RC4 (à prova de `python -O`, zero `ast.Assert`).

Verifica todos os bloqueadores P0/P1 e achados `RC4-FIND-01..08`:
- Imutabilidade SHA-256 de `usf_canon_v1_rc4_reconstructed.proto` (`3e0464ea...`);
- Compilação `protoc` e paridade de `FileDescriptorSet` (19 enums, 40 mensagens, 519 campos);
- Oráculo duplo raw-wire (`StrictProtoWireCodec` <-> `google.protobuf` dinâmico via `protoc`);
- Rejeição raw-wire de varints overlong, tags desconhecidas, duplicação de tags singulares e
  colisão de múltiplos membros de `oneof domain_state` (`tags 5..11, 17`);
- Precisão numérica `uint64` em JCS (`0`, `2^53-1`, `2^53`, `2^53+1`, `2^64-1`) como string decimal;
- Rejeição Unicode NFD, `*_UNSPECIFIED = 0` e números abertos de enum em proto3;
- Taxonomia de cardinalidade dos 67 campos `repeated` (`REQ_NON_EMPTY`, `REQ_QUORUM_BOUND`,
  `REQ_EMPTY_ALLOWED_SET`, `COND_PREDICATE_BOUND`);
- Dupla projeção de `EvidenceEnvelope` (`USF-CANON-1-EVIDENCE-V1` vs `USF-CANON-1-SIG-V1`);
- Amarração de `RevocationRecord.crl_der` por `crl_der_sha256` fora do preimage JCS;
- Amarração cruzada `ExecutionManifest.runtime_image_digest` (string OCI) <->
  `ExecutionObservation.runtime_image_digest` (bytes 32B) (`RC4-FIND-01`);
- Autenticação indireta de `KeyEpochCheckpoint` via `EpochViewFreshnessReceipt`;
- Isolamento estrito de autoridade contra promoções declaradas pelo produtor (`I-01 / GAP-08`),
  chaves `is_test_corpus_key=True`, chaves revogadas, déficit de quórum e predicado global `ALLOW`.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from usf_mvp.rc4_canon_validator import (
        EXPECTED_RECONSTRUCTED_PROTO_SHA256,
        JSON_SAFE_UINT_MAX,
        UINT64_MAX,
        NonceLedgerGuard,
        Rc4ValidationError,
        StrictProtoWireCodec,
        UsfCanon1Rc4Projector,
        UsfRc4SemanticGateVerifier,
        default_rc4_schema_dir,
        load_rc4_normative_profile,
        reconcile_against_authoritative_proto,
        require_rc4,
        serialize_rfc8785_jcs,
        sha256_bytes,
        sha256_hex,
        verify_schema_and_protoc_parity,
    )
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from usf_mvp.rc4_canon_validator import (
        EXPECTED_RECONSTRUCTED_PROTO_SHA256,
        JSON_SAFE_UINT_MAX,
        UINT64_MAX,
        NonceLedgerGuard,
        Rc4ValidationError,
        StrictProtoWireCodec,
        UsfCanon1Rc4Projector,
        UsfRc4SemanticGateVerifier,
        default_rc4_schema_dir,
        load_rc4_normative_profile,
        reconcile_against_authoritative_proto,
        require_rc4,
        serialize_rfc8785_jcs,
        sha256_bytes,
        sha256_hex,
        verify_schema_and_protoc_parity,
    )


def _expect_rc4_error(expected_code: str, fn: Any, *args: Any, **kwargs: Any) -> Rc4ValidationError:
    try:
        fn(*args, **kwargs)
    except Rc4ValidationError as exc:
        require_rc4(
            exc.code == expected_code,
            "UNEXPECTED_ERROR_CODE",
            f"esperado código {expected_code!r}, recebido {exc.code!r} ({exc})",
        )
        return exc
    raise Rc4ValidationError(
        "EXPECTED_FAILURE_NOT_RAISED",
        f"esperada falha {expected_code!r}, mas a chamada teve sucesso",
    )


def _det_ed25519(seed_label: str) -> tuple[Ed25519PrivateKey, bytes]:
    seed = sha256_bytes(f"usf-rc4-test-key:{seed_label}".encode())
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub


def _sample_evidence_ref(idx: int = 1) -> dict[str, Any]:
    return {
        "evidence_id": f"evref-{idx:03d}",
        "media_type": "application/octet-stream",
        "locator": f"usf://store/evidence/{idx:03d}",
        "sha256_digest": sha256_bytes(f"evidence-payload-{idx}".encode()),
        "size_bytes": 1024 + idx,
        "retention_class": "IMMUTABLE_365D",
    }


def _sample_scope() -> dict[str, Any]:
    return {
        "scope_id": "scope-prod-01",
        "resource_ids": ["res-kernel-01"],
        "control_ids": ["CTRL-ROOT-PIN", "CTRL-EXEC"],
        "device_id": "dev-node-01",
        "boot_id": "boot-uuid-0001",
        "execution_id": "exec-0001",
        "valid_from_ms": 1_700_000_000_000,
        "valid_until_ms": 1_700_000_600_000,
    }


def _sign_envelope(
    projector: UsfCanon1Rc4Projector,
    message_name: str,
    msg: dict[str, Any],
    signers: list[tuple[str, str, Ed25519PrivateKey, str | None]],
    *,
    field_name: str = "signatures",
) -> dict[str, Any]:
    out = copy.deepcopy(msg)
    out[field_name] = []
    preimage = projector.signature_preimage_bytes(message_name, out)
    sigs: list[dict[str, Any]] = []
    for authority_id, key_id, priv, declared_role in signers:
        entry: dict[str, Any] = {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "authority_id": authority_id,
            "signature": priv.sign(preimage),
        }
        if declared_role is not None:
            entry["declared_role"] = declared_role
        sigs.append(entry)
    out[field_name] = sigs
    return out


def _build_fixture_trust_store(
    projector: UsfCanon1Rc4Projector,
) -> tuple[dict[str, Any], dict[str, tuple[Ed25519PrivateKey, bytes]]]:
    keys = {
        "root": _det_ed25519("root-pin-approver"),
        "bundle": _det_ed25519("trust-bundle-issuer"),
        "policy": _det_ed25519("policy-authority"),
        "verifier": _det_ed25519("gate-verifier"),
        "producer": _det_ed25519("untrusted-producer"),
        "witness1": _det_ed25519("witness-1"),
        "witness2": _det_ed25519("witness-2"),
        "revoked": _det_ed25519("revoked-verifier"),
        "testkey": _det_ed25519("test-corpus-verifier"),
    }

    root_pin = _sign_envelope(
        projector,
        "RootPinRecord",
        {
            "schema_version": "1.0.0-rc4",
            "pin_id": "pin-001",
            "root_key_id": "key-root-01",
            "algorithm": "Ed25519",
            "public_key": keys["root"][1],
            "pin_origin": "ROOT_PIN_ORIGIN_IMMUTABLE_READONLY_MOUNT",
            "approving_authority_id": "auth-root",
            "provisioning_artifact": _sample_evidence_ref(1),
            "channel_id": "chan-immutable",
            "device_id": "dev-node-01",
            "sequence": 1,
            "effective_from_ms": 1_700_000_000_000,
            "expires_at_ms": 1_800_000_000_000,
            "policy_digest": sha256_bytes(b"policy-v1"),
            "device_binding_digest": sha256_bytes(b"dev-binding-01"),
            "mount_id": "mnt-root-ro",
            "mount_ns_id": "mntns-4026531840",
            "mount_flags": ["ro", "nosuid", "nodev"],
            "persistence_proof_digest": sha256_bytes(b"persistence-proof"),
            "recovery_policy_digest": sha256_bytes(b"recovery-policy"),
        },
        [("auth-root", "key-root-01", keys["root"][0], None)],
    )

    def _mk_auth(
        auth_id: str,
        principal: str,
        key_id: str,
        pub: bytes,
        roles: list[str],
        *,
        is_test: bool = False,
    ) -> dict[str, Any]:
        return {
            "authority_id": auth_id,
            "principal_id": principal,
            "allowed_roles": roles,
            "trust_domain": "arkhe.usf",
            "admin_domain": "admin.core",
            "key_issuer_domain": "pki.core",
            "key_id": key_id,
            "public_key": pub,
            "fingerprint_sha256": sha256_bytes(pub),
            "algorithm": "Ed25519",
            "key_epoch": 1,
            "is_test_corpus_key": is_test,
            "valid_from_ms": 1_700_000_000_000,
            "valid_until_ms": 1_800_000_000_000,
            "provenance": [_sample_evidence_ref(2)],
        }

    crl_der = b"\x30\x1d\x02\x01\x01\x30\x05\x06\x03\x2b\x65\x70\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06usfcrl"
    rev_record = {
        "issuer_id": "auth-bundle",
        "crl_der": crl_der,
        "crl_der_sha256": sha256_bytes(crl_der),
        "authority_key_identifier": sha256_bytes(b"aki-bundle"),
        "issuer_cert_sha256": sha256_bytes(b"issuer-cert"),
        "this_update_ms": 1_700_000_000_000,
        "next_update_ms": 1_750_000_000_000,
        "crl_number_der_bytes": b"\x02\x01\x07",
        "crl_number_decimal": "7",
        "revoked_key_ids": ["key-revoked-01"],
        "scope_id": "scope-prod-01",
    }

    bundle = _sign_envelope(
        projector,
        "TrustStoreBundle",
        {
            "schema_version": "1.0.0-rc4",
            "bundle_id": "tsb-001",
            "issued_at_ms": 1_700_000_000_000,
            "expires_at_ms": 1_750_000_000_000,
            "root_pins": [root_pin],
            "authorities": [
                _mk_auth(
                    "auth-root",
                    "usf://arkhe/ROOT/root-01",
                    "key-root-01",
                    keys["root"][1],
                    ["ROOT_PIN_APPROVER"],
                ),
                _mk_auth(
                    "auth-bundle",
                    "usf://arkhe/TRUST/bundle-01",
                    "key-bundle-01",
                    keys["bundle"][1],
                    ["TRUST_BUNDLE_ISSUER"],
                ),
                _mk_auth(
                    "auth-policy",
                    "usf://arkhe/POLICY_ENGINE/pdp-01",
                    "key-policy-01",
                    keys["policy"][1],
                    ["POLICY_AUTHORITY"],
                ),
                _mk_auth(
                    "auth-verifier",
                    "usf://arkhe/VERIFIER/gate-verifier-01",
                    "key-verifier-01",
                    keys["verifier"][1],
                    ["GATE_VERIFIER", "SUBCONTROL_VERIFIER"],
                ),
                _mk_auth(
                    "auth-producer",
                    "usf://arkhe/WORKER/producer-01",
                    "key-producer-01",
                    keys["producer"][1],
                    ["EVIDENCE_PRODUCER"],
                ),
                _mk_auth(
                    "auth-w1",
                    "usf://arkhe/WITNESS/w-01",
                    "key-w1-01",
                    keys["witness1"][1],
                    ["EPOCH_WITNESS"],
                ),
                _mk_auth(
                    "auth-w2",
                    "usf://arkhe/WITNESS/w-02",
                    "key-w2-01",
                    keys["witness2"][1],
                    ["EPOCH_WITNESS"],
                ),
                _mk_auth(
                    "auth-revoked",
                    "usf://arkhe/VERIFIER/revoked-01",
                    "key-revoked-01",
                    keys["revoked"][1],
                    ["GATE_VERIFIER"],
                ),
                _mk_auth(
                    "auth-test",
                    "usf://arkhe/VERIFIER/test-01",
                    "key-test-01",
                    keys["testkey"][1],
                    ["GATE_VERIFIER"],
                    is_test=True,
                ),
            ],
            "revocation_records": [rev_record],
            "policy_digest": sha256_bytes(b"policy-v1"),
        },
        [("auth-bundle", "key-bundle-01", keys["bundle"][0], None)],
    )
    return bundle, keys


# ---------------------------------------------------------------------------
# Test Cases (20 Focused Conformance & Adversarial Tests, 0 `ast.Assert`)
# ---------------------------------------------------------------------------


def test_01_zero_ast_assert_nodes_optimization_proof() -> None:
    """Garante que os 3 módulos do validador e esta suíte não usam `assert` (ativos sob `python -O`)."""
    here = Path(__file__).resolve()
    usf_mvp_dir = here.parents[1]
    targets = (
        here,
        usf_mvp_dir / "rc4_canon_validator.py",
        usf_mvp_dir / "rc4_wire_codec.py",
        usf_mvp_dir / "rc4_semantic_gate.py",
    )
    for target in targets:
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        require_rc4(
            len(assert_nodes) == 0,
            "AST_ASSERT_FORBIDDEN",
            f"encontrados {len(assert_nodes)} nós ast.Assert em {target.name}",
        )


def test_02_baseline_sha256_and_protoc_descriptor_parity() -> None:
    """Verifica SHA-256 exato do `.proto` reconstruído (`3e0464ea...`) e paridade `protoc`."""
    rep = verify_schema_and_protoc_parity()
    require_rc4(
        rep["reconstructed_sha256"] == EXPECTED_RECONSTRUCTED_PROTO_SHA256,
        "SHA256_MISMATCH",
        "hash do baseline reconstruído divergente",
    )
    require_rc4(
        rep["enums"] == 19 and rep["messages"] == 40 and rep["fields"] == 519,
        "COUNTS_MISMATCH",
        f"contagens inesperadas: {rep}",
    )
    if shutil.which("protoc") is not None:
        require_rc4(
            rep["descriptor_wire_parity_verified"] is True,
            "DESCRIPTOR_PARITY_NOT_VERIFIED",
            "protoc disponível mas paridade de FileDescriptorSet não confirmada",
        )


def test_03_normative_profile_counts_and_taxonomy_completeness() -> None:
    """Confirma que todos os 67 campos `repeated`, 12 `COND` e 6 `declared_*` estão classificados."""
    profile = load_rc4_normative_profile()
    counts = profile.raw["counts"]
    require_rc4(counts["repeated_fields_total"] == 67, "COUNT_ERR", "esperado 67 repeated")
    require_rc4(counts["repeated_req"] == 60, "COUNT_ERR", "esperado 60 repeated REQ")
    require_rc4(counts["repeated_cond"] == 7, "COUNT_ERR", "esperado 7 repeated COND")
    require_rc4(counts["cond_fields_total"] == 12, "COUNT_ERR", "esperado 12 COND")
    require_rc4(
        counts["producer_declared_non_authoritative_fields"] == 6,
        "COUNT_ERR",
        "esperado 6 campos declared_* não autoritativos",
    )


def test_04_dual_oracle_wire_roundtrip_with_protoc_dynamic_messages() -> None:
    """Compara `StrictProtoWireCodec` contra classes dinâmicas `google.protobuf` geradas por `protoc`."""
    profile = load_rc4_normative_profile()
    codec = StrictProtoWireCodec(profile)
    projector = UsfCanon1Rc4Projector(profile)
    bundle, _ = _build_fixture_trust_store(projector)

    wire_bytes = codec.encode_message("TrustStoreBundle", bundle)
    decoded_back = codec.decode_strict_wire("TrustStoreBundle", wire_bytes)
    require_rc4(
        codec.encode_message("TrustStoreBundle", decoded_back) == wire_bytes,
        "WIRE_ROUNDTRIP_MISMATCH",
        "round-trip determinístico falhou em TrustStoreBundle",
    )

    protoc_bin = shutil.which("protoc")
    if protoc_bin is not None:
        from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

        schema_dir = default_rc4_schema_dir()
        cand_proto = schema_dir / "usf_canon_v1_rc4_candidate_v02.proto"
        with tempfile.TemporaryDirectory() as tmp:
            desc_p = Path(tmp) / "cand.desc.pb"
            subprocess.run(
                [
                    protoc_bin,
                    f"--proto_path={schema_dir}",
                    f"--descriptor_set_out={desc_p}",
                    str(cand_proto),
                ],
                check=True,
                capture_output=True,
            )
            fds = descriptor_pb2.FileDescriptorSet()
            fds.ParseFromString(desc_p.read_bytes())
            pool = descriptor_pool.DescriptorPool()
            file_desc = pool.Add(fds.file[0])
            msg_cls = message_factory.GetMessageClass(
                file_desc.message_types_by_name["TrustStoreBundle"]
            )
            dyn_msg = msg_cls()
            dyn_msg.ParseFromString(wire_bytes)
            require_rc4(
                dyn_msg.bundle_id == "tsb-001" and len(dyn_msg.authorities) == 9,
                "ORACLE_PARSE_MISMATCH",
                "google.protobuf leu campos divergentes do wire produzido por StrictProtoWireCodec",
            )
            reencoded = dyn_msg.SerializeToString(deterministic=True)
            reparsed = codec.decode_strict_wire("TrustStoreBundle", reencoded)
            require_rc4(
                codec.encode_message("TrustStoreBundle", reparsed) == wire_bytes,
                "ORACLE_SERIALIZE_MISMATCH",
                "divergência após round-trip pelo oráculo google.protobuf",
            )


def test_05_raw_wire_rejects_multiple_oneof_members_on_wire() -> None:
    """Fecha P0 de ambiguidade `oneof`: rejeita múltiplos membros de `domain_state` no mesmo wire."""
    profile = load_rc4_normative_profile()
    codec = StrictProtoWireCodec(profile)
    base_msg = {
        "control_id": "CTRL-01",
        "evaluation_verdict": "EVALUATION_VERDICT_PASS",
        "implementation_status": "IMPLEMENTATION_STATUS_VERIFIED",
        "subcontrol_effect": "SUBCONTROL_EFFECT_SATISFIED",
        "root_pin_state": "ROOT_PIN_STATE_VERIFIED",
        "evidence_set_digest": sha256_bytes(b"evset"),
        "required_scope_digest": sha256_bytes(b"scope"),
        "verifier_id": "ver-01",
        "evaluated_at_ms": 1_700_000_000_100,
        "signatures": [],
    }
    valid_wire = codec.encode_message("SubcontrolResultVerifierAttestation", base_msg)
    # Concatena tag 17 (`luks_subcontrol_state = LUKS_SUBCONTROL_STATE_VERIFIED (2)`): (17 << 3) | 0 = 136 -> 0x88 0x01, val 0x02.
    poisoned_wire = valid_wire + b"\x88\x01\x02"
    _expect_rc4_error(
        "WIRE_MULTIPLE_ONEOF_MEMBERS",
        codec.decode_strict_wire,
        "SubcontrolResultVerifierAttestation",
        poisoned_wire,
    )


def test_06_raw_wire_rejects_duplicate_singular_tag_overlong_varint_and_unknown_field() -> None:
    """Fecha ataques diferenciais last-one-wins, varints overlong (`0x81 0x00`) e tags desconhecidas."""
    profile = load_rc4_normative_profile()
    codec = StrictProtoWireCodec(profile)

    # 1. Duplicate singular tag on `TPMQuoteEnvelope.version` (tag 1, wire_type 0 -> 0x08)
    dup_wire = b"\x08\x01\x08\x02"
    _expect_rc4_error(
        "WIRE_DUPLICATE_SINGULAR_TAG", codec.decode_strict_wire, "TPMQuoteEnvelope", dup_wire
    )

    # 2. Overlong non-minimal varint for value 1 (`0x81 0x00` instead of `0x01`)
    overlong_wire = b"\x08\x81\x00"
    _expect_rc4_error(
        "WIRE_NON_MINIMAL_VARINT", codec.decode_strict_wire, "TPMQuoteEnvelope", overlong_wire
    )

    # 3. Unknown field tag 99 (`(99 << 3) | 0 = 792 -> 0x98 0x06`, val `0x01`)
    unknown_tag_wire = b"\x08\x01\x98\x06\x01"
    _expect_rc4_error(
        "WIRE_UNKNOWN_FIELD", codec.decode_strict_wire, "TPMQuoteEnvelope", unknown_tag_wire
    )

    # 4. Deprecated wire group type 3 (`(1 << 3) | 3 = 0x0b`)
    group_wire = b"\x0b"
    _expect_rc4_error(
        "WIRE_FORBIDDEN_GROUP", codec.decode_strict_wire, "TPMQuoteEnvelope", group_wire
    )


def test_07_uint64_decimal_string_precision_across_ieee754_and_u64_max() -> None:
    """Fecha P1 de precisão numérica: `uint64` serializado em string decimal exata até `2^64-1`."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)

    boundary_values = [
        0,
        1,
        JSON_SAFE_UINT_MAX - 1,
        JSON_SAFE_UINT_MAX,
        JSON_SAFE_UINT_MAX + 1,  # 9007199254740992 (colapsaria em float64 com +1!)
        JSON_SAFE_UINT_MAX + 2,  # 9007199254740993
        UINT64_MAX - 1,
        UINT64_MAX,  # 18446744073709551615
    ]
    seen_digests: set[str] = set()
    for v in boundary_values:
        ref = _sample_evidence_ref(1)
        ref["size_bytes"] = v
        proj = projector.project_message_to_json_obj("EvidenceReference", ref)
        require_rc4(
            proj["size_bytes"] == str(v) and isinstance(proj["size_bytes"], str),
            "UINT64_NOT_DECIMAL_STRING",
            f"size_bytes deveria ser string decimal exata para {v}, recebido {proj['size_bytes']!r}",
        )
        jcs = serialize_rfc8785_jcs(proj)
        d = sha256_hex(jcs)
        require_rc4(
            d not in seen_digests,
            "UINT64_PREIMAGE_COLLISION",
            f"colisão de preimage JCS detectada em uint64={v}",
        )
        seen_digests.add(d)

    # Inteiro cru > 2^53-1 passado diretamente ao serializador JCS deve falhar fail-closed
    _expect_rc4_error(
        "JCS_UNSAFE_INTEGER", serialize_rfc8785_jcs, {"bad_raw_int": JSON_SAFE_UINT_MAX + 1}
    )


def test_08_unicode_nfd_and_utf16_jcs_key_ordering() -> None:
    """Verifica rejeição estrita de Unicode NFD e ordenação RFC 8785 por UTF-16 code units."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    nfd_str = unicodedata.normalize("NFD", "execução-canônica")
    bad_ref = _sample_evidence_ref(1)
    bad_ref["locator"] = nfd_str
    _expect_rc4_error("NFC_VIOLATION", verifier.validate_message, "EvidenceReference", bad_ref)

    # RFC 8785 §3.2.3: U+E000 (0xE000 em UTF-16) ordena APÓS U+10000 (surrogate 0xD800 0xDC00),
    # ao contrário da ordenação por code point UTF-8/UCS-4!
    jcs_bytes = serialize_rfc8785_jcs({"\ue000": 1, "\U00010000": 2})
    parsed_order = list(json.loads(jcs_bytes.decode("utf-8")).keys())
    require_rc4(
        parsed_order == ["\U00010000", "\ue000"],
        "JCS_UTF16_SORT_VIOLATION",
        f"ordenação UTF-16 RFC 8785 incorreta: {parsed_order!r}",
    )


def test_09_rejects_unspecified_zero_and_open_unknown_enum_numbers() -> None:
    """Rejeita tanto `*_UNSPECIFIED = 0` quanto inteiros abertos fora da tabela de enum."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)
    codec = StrictProtoWireCodec(profile)

    checkpoint_ok = {
        "schema_version": "1.0.0-rc4",
        "authority_id": "auth-01",
        "latest_finalized_epoch": 2,
        "latest_epoch_sequence": 5,
        "finalization_cert_digest": sha256_bytes(b"cert"),
    }
    verifier.validate_message("KeyEpochCheckpoint", checkpoint_ok)

    # Enum 0 (*_UNSPECIFIED) em campo REQ
    _expect_rc4_error(
        "ENUM_UNSPECIFIED_FORBIDDEN",
        codec.resolve_enum_to_name,
        "PolicyVerdict",
        0,
        "$.verdict",
        allow_unspecified=False,
    )
    # Enum número aberto desconhecido (ex.: 99 no wire)
    _expect_rc4_error(
        "ENUM_UNKNOWN_NUMBER",
        codec.resolve_enum_to_name,
        "PolicyVerdict",
        99,
        "$.verdict",
        allow_unspecified=True,
    )


def test_10_repeated_field_cardinality_3_class_taxonomy() -> None:
    """Verifica `REQ_NON_EMPTY`, `REQ_EMPTY_ALLOWED_SET`, `REQ_QUORUM_BOUND` e `COND_PREDICATE_BOUND`."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    # 1. `Scope.resource_ids` é REQ_NON_EMPTY -> lista vazia deve falhar
    bad_scope = _sample_scope()
    bad_scope["resource_ids"] = []
    _expect_rc4_error("REPEATED_MIN_ITEMS_VIOLATION", verifier.validate_message, "Scope", bad_scope)

    # 2. `RevocationRecord.revoked_key_ids` é REQ_EMPTY_ALLOWED_SET -> CRL fresca sem revogações passa!
    fresh_crl = b"\x30\x03\x02\x01\x01"
    rev_empty_ok = {
        "issuer_id": "auth-bundle",
        "crl_der": fresh_crl,
        "crl_der_sha256": sha256_bytes(fresh_crl),
        "authority_key_identifier": sha256_bytes(b"aki"),
        "issuer_cert_sha256": sha256_bytes(b"icert"),
        "this_update_ms": 1_700_000_000_000,
        "next_update_ms": 1_700_100_000_000,
        "crl_number_der_bytes": b"\x02\x01\x01",
        "crl_number_decimal": "1",
        "revoked_key_ids": [],
        "scope_id": "scope-prod-01",
    }
    verifier.validate_message("RevocationRecord", rev_empty_ok)

    # 3. `ResourceMeasurement.missing_metrics` é COND_PREDICATE_BOUND (`measurement_complete == false`)
    rm_bad_false = {
        "resource": "memory",
        "unit": "RESOURCE_UNIT_BYTES",
        "enforcement_kind": "ENFORCEMENT_KIND_CGROUP_V2_HARD_LIMIT",
        "authorized_limit": 1024,
        "enforced_limit": 1024,
        "observed_usage": 512,
        "measurement_complete": False,
        "missing_metrics": [],
        "window_start_ms": 100,
        "window_end_ms": 200,
        "measurement_source_id": "cgroup-v2",
        "evidence": _sample_evidence_ref(1),
    }
    _expect_rc4_error(
        "REPEATED_MIN_ITEMS_VIOLATION",
        verifier.validate_message,
        "ResourceMeasurement",
        rm_bad_false,
    )

    rm_bad_true_with_metrics = copy.deepcopy(rm_bad_false)
    rm_bad_true_with_metrics["measurement_complete"] = True
    rm_bad_true_with_metrics["missing_metrics"] = ["swap_peak"]
    _expect_rc4_error(
        "CONDITIONAL_FIELD_FORBIDDEN",
        verifier.validate_message,
        "ResourceMeasurement",
        rm_bad_true_with_metrics,
    )


def test_11_evidence_envelope_dual_projection_and_tamper_detection() -> None:
    """Verifica dupla projeção de `EvidenceEnvelope` (`NEVER (ID)` vs `ALWAYS (Sig)`)."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    payload = b"deterministic-evidence-payload-bytes"
    draft_env: dict[str, Any] = {
        "schema_version": "1.0.0-rc4",
        "evidence_id": "placeholder",
        "evidence_type": "EXECUTION_TRACE",
        "subject_id": "comp-01",
        "producer_id": "usf://arkhe/WORKER/producer-01",
        "collector_id": "collector-01",
        "provenance_tier": "PROVENANCE_TIER_HARDWARE_ATTESTED",
        "scope": _sample_scope(),
        "issued_at_ms": 1_700_000_000_100,
        "expires_at_ms": 1_700_000_500_000,
        "payload_digest": sha256_bytes(payload),
        "payload": payload,
        "references": [],  # REQ_EMPTY_ALLOWED_SET (envelope raiz)
        "policy_digest": sha256_bytes(b"policy-v1"),
    }
    draft_env["evidence_id"] = projector.derive_evidence_id(draft_env)
    signed_env = _sign_envelope(
        projector,
        "EvidenceEnvelope",
        draft_env,
        [("auth-producer", "key-producer-01", keys["producer"][0], "ROOT_ADMIN_SPOOF")],
    )

    principals = verifier.verify_envelope_signatures(
        "EvidenceEnvelope",
        signed_env,
        bundle,
        required_role="EVIDENCE_PRODUCER",
        trusted_time_ms=1_700_000_001_000,
    )
    require_rc4(
        principals == ["usf://arkhe/WORKER/producer-01"],
        "UNEXPECTED_PRINCIPAL",
        f"principals={principals}",
    )

    # Adulterar `evidence_id` quebra a derivação determinística antes mesmo da assinatura
    tampered = copy.deepcopy(signed_env)
    tampered["evidence_id"] = "ev-" + "f" * 64
    _expect_rc4_error(
        "EVIDENCE_ID_DERIVATION_MISMATCH",
        verifier.validate_message,
        "EvidenceEnvelope",
        tampered,
    )


def test_12_revocation_record_crl_der_substitution_blocked() -> None:
    """Fecha vulnerabilidade de troca de `crl_der` (excluído do preimage JCS via `REQ; NEVER`)."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, _ = _build_fixture_trust_store(projector)

    rev = copy.deepcopy(bundle["revocation_records"][0])
    verifier.validate_message("RevocationRecord", rev)

    # Atacante substitui `crl_der` mantendo `crl_der_sha256` intacto
    rev["crl_der"] = b"\x30\x03\x02\x01\x99"
    _expect_rc4_error("CRL_DER_DIGEST_MISMATCH", verifier.validate_message, "RevocationRecord", rev)


def test_13_rc4_find_01_runtime_image_digest_string_vs_bytes_cross_binding() -> None:
    """Verifica `RC4-FIND-01`: `ExecutionManifest.runtime_image_digest` (string) <-> `ExecutionObservation` (bytes)."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    img_sha = sha256_bytes(b"oci-rootfs-layer-v1")
    art_sha = sha256_bytes(b"compiled-binary-v1")
    req_sha = sha256_bytes(b"exec-request-01")
    nonce = sha256_bytes(b"challenge-nonce-01")

    manifest = {
        "schema_version": "1.0.0-rc4",
        "execution_id": "exec-0001",
        "device_id": "dev-node-01",
        "boot_id": "boot-uuid-0001",
        "executor_id": "exec-daemon-01",
        "runner_id": "runner-p1-01",
        "artifact_id": "art-001",
        "artifact_digest": art_sha,
        "artifact_immutability_mode": "FS_VERITY_RO",
        "runtime_image_digest": f"sha256:{img_sha.hex()}",
        "configuration_digest": sha256_bytes(b"cfg"),
        "plan_digest": sha256_bytes(b"plan"),
        "test_selection_digest": sha256_bytes(b"tsel"),
        "test_ids": ["test-01"],
        "raw_results_digest": sha256_bytes(b"rawres"),
        "logs_digest": sha256_bytes(b"logs"),
        "challenge_nonce": nonce,
        "request_digest": req_sha,
        "started_at_ms": 1_700_000_000_100,
        "completed_at_ms": 1_700_000_000_900,
        "scope": _sample_scope(),
        "evidence": [_sample_evidence_ref(1)],
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "key-producer-01",
                "authority_id": "auth-producer",
                "signature": b"\x11" * 64,
            }
        ],
    }
    observation = {
        "schema_version": "1.0.0-rc4",
        "observation_id": "obs-0001",
        "execution_id": "exec-0001",
        "executor_id": "exec-daemon-01",
        "boot_id": "boot-uuid-0001",
        "pid": 4242,
        "pid_namespace_id": "pidns-4026531836",
        "process_start_time": 987654,
        "cgroup_inode": JSON_SAFE_UINT_MAX + 99,
        "cgroup_identity": "/usf.slice/exec-0001.scope",
        "mount_id": "mnt-42",
        "open_file_device_id": 65025,
        "open_file_inode": JSON_SAFE_UINT_MAX + 777,
        "open_file_sha256_digest": art_sha,
        "observed_at_ms": 1_700_000_000_500,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "key-verifier-01",
                "authority_id": "auth-verifier",
                "signature": b"\x22" * 64,
            }
        ],
        "observation_method": "EBPF_LSM_EXECVE_INODE",
        "challenge_nonce": nonce,
        "request_digest": req_sha,
        "artifact_digest": art_sha,
        "runtime_image_digest": img_sha,
    }

    verifier.verify_execution_manifest_and_observation_binding(manifest, observation)

    bad_obs = copy.deepcopy(observation)
    bad_obs["runtime_image_digest"] = sha256_bytes(b"different-container-image")
    _expect_rc4_error(
        "RUNTIME_IMAGE_DIGEST_MISMATCH",
        verifier.verify_execution_manifest_and_observation_binding,
        manifest,
        bad_obs,
    )


def test_14_checkpoint_indirect_authentication_and_quorum_enforcement() -> None:
    """Verifica `KeyEpochCheckpoint` (sem `signatures`) amarrado a `EpochViewFreshnessReceipt` e quórum BFT."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    cert = _sign_envelope(
        projector,
        "KeyEpochFinalizationCertificate",
        {
            "schema_version": "1.0.0-rc4",
            "transition_id": "tr-epoch-2",
            "transition_digest": sha256_bytes(b"transition-2"),
            "finalized_epoch": 2,
            "membership_epoch": 1,
            "quorum_policy_digest": sha256_bytes(b"quorum-pol"),
            "finalized_at_ms": 1_700_000_000_200,
        },
        [
            ("auth-w1", "key-w1-01", keys["witness1"][0], None),
            ("auth-w2", "key-w2-01", keys["witness2"][0], None),
        ],
        field_name="witness_signatures",
    )

    # Quórum k=2 passa com 2 witnesses distintos
    verifier.verify_envelope_signatures(
        "KeyEpochFinalizationCertificate",
        cert,
        bundle,
        required_role="EPOCH_WITNESS",
        trusted_time_ms=1_700_000_001_000,
        quorum_k=2,
        signature_field="witness_signatures",
    )
    # Exigir quórum k=3 falha fail-closed
    _expect_rc4_error(
        "QUORUM_SIGNATURE_DEFICIT",
        verifier.verify_envelope_signatures,
        "KeyEpochFinalizationCertificate",
        cert,
        bundle,
        required_role="EPOCH_WITNESS",
        trusted_time_ms=1_700_000_001_000,
        quorum_k=3,
        signature_field="witness_signatures",
    )

    checkpoint = {
        "schema_version": "1.0.0-rc4",
        "authority_id": "auth-policy",
        "latest_finalized_epoch": 2,
        "latest_epoch_sequence": 10,
        "finalization_cert_digest": projector.signature_preimage_sha256(
            "KeyEpochFinalizationCertificate", cert
        ),
    }
    receipt = _sign_envelope(
        projector,
        "EpochViewFreshnessReceipt",
        {
            "schema_version": "1.0.0-rc4",
            "requester_id": "gate-verifier-01",
            "challenge_nonce": sha256_bytes(b"fresh-nonce"),
            "authority_id": "auth-policy",
            "epoch": 2,
            "latest_sequence": 10,
            "checkpoint_digest": projector.compute_checkpoint_digest(checkpoint),
            "witness_set_digest": sha256_bytes(b"wset-1-2"),
            "issued_at_ms": 1_700_000_000_300,
            "expires_at_ms": 1_700_000_060_000,
        },
        [("auth-w1", "key-w1-01", keys["witness1"][0], None)],
    )
    verifier.verify_checkpoint_freshness_binding(checkpoint, receipt)

    tampered_cp = copy.deepcopy(checkpoint)
    tampered_cp["finalization_cert_digest"] = sha256_bytes(b"forged-cert")
    _expect_rc4_error(
        "CHECKPOINT_DIGEST_MISMATCH",
        verifier.verify_checkpoint_freshness_binding,
        tampered_cp,
        receipt,
    )


def test_15_producer_declared_fields_cannot_escalate_authority_or_promote_allow() -> None:
    """Prova `I-01 / GAP-08`: campos `declared_*` são assinados no preimage mas têm autoridade ZERO."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    sub_ev = _sign_envelope(
        projector,
        "SubcontrolEvidence",
        {
            "schema_version": "1.0.0-rc4",
            "control_id": "CTRL-ROOT-PIN",
            "subject_id": "comp-01",
            "request_id": "req-01",
            "session_id": "sess-01",
            "scope_digest": sha256_bytes(b"scope"),
            "evidence_references": [_sample_evidence_ref(1)],
            # Produtor malicioso declara PASS!
            "declared_evaluation_verdict": "EVALUATION_VERDICT_PASS",
            "observed_at_ms": 1_700_000_000_200,
        },
        # Produtor malicioso também declara papel GATE_VERIFIER na assinatura!
        [("auth-producer", "key-producer-01", keys["producer"][0], "GATE_VERIFIER")],
    )

    # 1. Tentar usar assinatura do produtor como GATE_VERIFIER é bloqueado pelo TrustStoreBundle
    _expect_rc4_error(
        "UNAUTHORIZED_AUTHORITY_ROLE",
        verifier.verify_envelope_signatures,
        "SubcontrolEvidence",
        sub_ev,
        bundle,
        required_role="GATE_VERIFIER",
        trusted_time_ms=1_700_000_001_000,
    )

    # 2. Adulterar `declared_evaluation_verdict` pós-assinatura quebra a assinatura do produtor (WHEN_PRESENT)
    tampered_decl = copy.deepcopy(sub_ev)
    tampered_decl["declared_evaluation_verdict"] = "EVALUATION_VERDICT_FAIL"
    _expect_rc4_error(
        "SIGNATURE_VERIFICATION_FAILED",
        verifier.verify_envelope_signatures,
        "SubcontrolEvidence",
        tampered_decl,
        bundle,
        required_role="EVIDENCE_PRODUCER",
        trusted_time_ms=1_700_000_001_000,
    )

    # 3. `GateDecisionInput` com `declared_gate_decision = ALLOW` NÃO promove subcontrole MISMATCH!
    gate_input = _sign_envelope(
        projector,
        "GateDecisionInput",
        {
            "schema_version": "1.0.0-rc4",
            "input_id": "gin-01",
            "subject_id": "comp-01",
            "request_id": "req-01",
            "session_id": "sess-01",
            "policy_decision_digest": sha256_bytes(b"poldec"),
            "trust_store_bundle_digest": sha256_bytes(b"tsb"),
            "trusted_time_attestation_digest": sha256_bytes(b"tta"),
            "subcontrol_evidences": [sub_ev],
            "declared_gate_decision": "AGGREGATE_GATE_DECISION_ALLOW",
            "submitted_at_ms": 1_700_000_000_300,
        },
        [("auth-producer", "key-producer-01", keys["producer"][0], "GATE_VERIFIER")],
    )
    policy_allow = _sign_envelope(
        projector,
        "PolicyDecision",
        {
            "schema_version": "1.0.0-rc4",
            "decision_id": "pdec-01",
            "policy_id": "pol-01",
            "subject_id": "comp-01",
            "resource_uri": "usf://res/kernel-01",
            "verdict": "POLICY_VERDICT_ALLOW",
            "scope_digest": sha256_bytes(b"scope"),
            "policy_digest": sha256_bytes(b"policy-v1"),
            "issued_at_ms": 1_700_000_000_000,
            "expires_at_ms": 1_700_000_600_000,
            "policy_version": "1.0.0",
            "request_id": "req-01",
            "session_id": "sess-01",
            "trust_store_bundle_digest": sha256_bytes(b"tsb"),
            "challenge_digest": sha256_bytes(b"chal"),
            "mandatory_control_ids": ["CTRL-ROOT-PIN"],
            "policy_authority_id": "auth-policy",
        },
        [("auth-policy", "key-policy-01", keys["policy"][0], None)],
    )
    failed_subcontrol_att = _sign_envelope(
        projector,
        "SubcontrolResultVerifierAttestation",
        {
            "control_id": "CTRL-ROOT-PIN",
            "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
            "implementation_status": "IMPLEMENTATION_STATUS_MISMATCH",
            "subcontrol_effect": "SUBCONTROL_EFFECT_DENY_GATE",
            "root_pin_state": "ROOT_PIN_STATE_MISMATCH",
            "evidence_set_digest": sha256_bytes(b"evset"),
            "required_scope_digest": sha256_bytes(b"scope"),
            "verifier_id": "auth-verifier",
            "evaluated_at_ms": 1_700_000_000_400,
        },
        [("auth-verifier", "key-verifier-01", keys["verifier"][0], None)],
    )

    decision = verifier.evaluate_authoritative_gate(
        gate_input,
        policy_allow,
        [failed_subcontrol_att],
        trust_valid=True,
        evidence_valid=True,
        trusted_time_ms=1_700_000_000_500,
    )
    require_rc4(
        decision["aggregate_gate_decision"] == "AGGREGATE_GATE_DECISION_DENY"
        and decision["effectful_execution_allowed"] is False,
        "PRODUCER_ESCALATION_SUCCEEDED",
        f"declaração do produtor promoveu decisão indevidamente: {decision}",
    )


def test_16_revoked_key_and_test_corpus_key_rejected_fail_closed() -> None:
    """Chaves listadas em `RevocationRecord` ou com `is_test_corpus_key=True` são rejeitadas."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    base_att = {
        "control_id": "CTRL-ROOT-PIN",
        "evaluation_verdict": "EVALUATION_VERDICT_PASS",
        "implementation_status": "IMPLEMENTATION_STATUS_VERIFIED",
        "subcontrol_effect": "SUBCONTROL_EFFECT_SATISFIED",
        "root_pin_state": "ROOT_PIN_STATE_VERIFIED",
        "evidence_set_digest": sha256_bytes(b"evset"),
        "required_scope_digest": sha256_bytes(b"scope"),
        "verifier_id": "auth-revoked",
        "evaluated_at_ms": 1_700_000_000_400,
    }
    revoked_signed = _sign_envelope(
        projector,
        "SubcontrolResultVerifierAttestation",
        base_att,
        [("auth-revoked", "key-revoked-01", keys["revoked"][0], None)],
    )
    _expect_rc4_error(
        "REVOKED_OR_TEST_CORPUS_KEY",
        verifier.verify_envelope_signatures,
        "SubcontrolResultVerifierAttestation",
        revoked_signed,
        bundle,
        required_role="GATE_VERIFIER",
        trusted_time_ms=1_700_000_001_000,
    )

    test_signed = _sign_envelope(
        projector,
        "SubcontrolResultVerifierAttestation",
        base_att,
        [("auth-test", "key-test-01", keys["testkey"][0], None)],
    )
    _expect_rc4_error(
        "REVOKED_OR_TEST_CORPUS_KEY",
        verifier.verify_envelope_signatures,
        "SubcontrolResultVerifierAttestation",
        test_signed,
        bundle,
        required_role="GATE_VERIFIER",
        trusted_time_ms=1_700_000_001_000,
    )


def test_17_global_gate_attestation_allow_and_fail_closed_matrix() -> None:
    """Verifica `GateDecisionVerifierAttestation` positivo e rejeição de qualquer subcontrole não terminal."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    sc_pin = _sign_envelope(
        projector,
        "SubcontrolResultVerifierAttestation",
        {
            "control_id": "CTRL-ROOT-PIN",
            "evaluation_verdict": "EVALUATION_VERDICT_PASS",
            "implementation_status": "IMPLEMENTATION_STATUS_VERIFIED",
            "subcontrol_effect": "SUBCONTROL_EFFECT_SATISFIED",
            "root_pin_state": "ROOT_PIN_STATE_VERIFIED",
            "evidence_set_digest": sha256_bytes(b"ev1"),
            "required_scope_digest": sha256_bytes(b"scope"),
            "verifier_id": "auth-verifier",
            "evaluated_at_ms": 1_700_000_000_400,
        },
        [("auth-verifier", "key-verifier-01", keys["verifier"][0], None)],
    )
    sc_luks = _sign_envelope(
        projector,
        "SubcontrolResultVerifierAttestation",
        {
            "control_id": "CTRL-LUKS",
            "evaluation_verdict": "EVALUATION_VERDICT_PASS",
            "implementation_status": "IMPLEMENTATION_STATUS_VERIFIED",
            "subcontrol_effect": "SUBCONTROL_EFFECT_SATISFIED",
            "luks_subcontrol_state": "LUKS_SUBCONTROL_STATE_VERIFIED",  # tag 17 no oneof!
            "evidence_set_digest": sha256_bytes(b"ev2"),
            "required_scope_digest": sha256_bytes(b"scope"),
            "verifier_id": "auth-verifier",
            "evaluated_at_ms": 1_700_000_000_410,
        },
        [("auth-verifier", "key-verifier-01", keys["verifier"][0], None)],
    )

    gate_att = _sign_envelope(
        projector,
        "GateDecisionVerifierAttestation",
        {
            "schema_version": "1.0.0-rc4",
            "decision_id": "gdec-001",
            "subject_id": "comp-01",
            "request_id": "req-01",
            "session_id": "sess-01",
            "policy_id": "pol-01",
            "policy_digest": sha256_bytes(b"policy-v1"),
            "scope_digest": sha256_bytes(b"scope"),
            "trust_store_digest": sha256_bytes(b"tsb"),
            "required_control_set_digest": sha256_bytes(b"req-ctrls"),
            "evaluated_control_set_digest": sha256_bytes(b"eval-ctrls"),
            "subcontrols": [sc_pin, sc_luks],
            "evaluation_verdict": "EVALUATION_VERDICT_PASS",
            "implementation_status": "IMPLEMENTATION_STATUS_VERIFIED",
            "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_ALLOW",
            "trust_valid": True,
            "evidence_valid": True,
            "effectful_execution_allowed": True,
            "decision_reason_code": "ALL_MANDATORY_SUBCONTROLS_VERIFIED",
            "issued_at_ms": 1_700_000_000_450,
            "expires_at_ms": 1_700_000_060_000,
            "trusted_time_ms": 1_700_000_000_500,
        },
        [("auth-verifier", "key-verifier-01", keys["verifier"][0], None)],
    )

    verifier.verify_envelope_signatures(
        "GateDecisionVerifierAttestation",
        gate_att,
        bundle,
        required_role="GATE_VERIFIER",
        trusted_time_ms=1_700_000_000_500,
    )

    # Se `luks_subcontrol_state` estiver em `INCONCLUSIVE`, `ALLOW` deve falhar fail-closed!
    bad_gate = copy.deepcopy(gate_att)
    bad_gate["subcontrols"][1]["luks_subcontrol_state"] = "LUKS_SUBCONTROL_STATE_INCONCLUSIVE"
    _expect_rc4_error(
        "GATE_PREDICATE_VIOLATION",
        verifier.validate_message,
        "GateDecisionVerifierAttestation",
        bad_gate,
    )


def test_18_domain_specific_conditional_and_completeness_rules() -> None:
    """Verifica `TrustedTimeAttestation`, `TPMQuoteEvidence` e `GraphCompletenessProof`."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    # 1. TrustedTimeAttestation: previous_floor_version == 0 proíbe previous_anchor_digest
    tta_bad = {
        "schema_version": "1.0.0-rc4",
        "attestation_id": "tta-01",
        "requester_id": "req-01",
        "verifier_identity": "ver-01",
        "device_or_domain_identity": "dev-01",
        "session_id": "sess-01",
        "time_source_id": "nts-01",
        "time_authority_key_id": "key-time-01",
        "challenge_nonce": sha256_bytes(b"nonce"),
        "verified_time_ms": 1_700_000_000_100,
        "issued_at_ms": 1_700_000_000_100,
        "expires_at_ms": 1_700_000_060_000,
        "max_skew_ms": 500,
        "previous_floor_version": 0,
        "new_floor_version": 1,
        "source_sequence": 1,
        "previous_anchor_digest": sha256_bytes(b"forbidden-when-zero"),
        "new_anchor_receipt_digest": sha256_bytes(b"new-anchor"),
        "policy_digest": sha256_bytes(b"pol"),
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x33" * 64,
            }
        ],
    }
    _expect_rc4_error(
        "CONDITIONAL_FIELD_FORBIDDEN",
        verifier.validate_message,
        "TrustedTimeAttestation",
        tta_bad,
    )

    # 2. GraphCompletenessProof: entidade esperada ausente sem ProvenAbsenceRecord nem gap_id falha!
    gcp_bad = {
        "schema_version": "1.0.0-rc4",
        "proof_id": "gcp-01",
        "domain_id": "dom-01",
        "universe_authority_id": "auth-u",
        "snapshot_id": "snap-01",
        "expected_inventory_digest": sha256_bytes(b"exp"),
        "observed_inventory_digest": sha256_bytes(b"obs"),
        "automaton_digest": sha256_bytes(b"aut"),
        "nodes": [
            {
                "node_id": "node-1",
                "node_type": "PROC",
                "authority_id": "auth-u",
                "provenance": _sample_evidence_ref(1),
                "observed_at_ms": 100,
                "valid_from_ms": 100,
                "valid_until_ms": 200,
            }
        ],
        "edges": [],
        "proven_absences": [],
        "unobservable_gap_ids": [],
        "source_evidence": [_sample_evidence_ref(1)],
        "coverage_start_ms": 100,
        "coverage_end_ms": 200,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x44" * 64,
            }
        ],
        "enumeration_method": "PROCFS_EBPF_SNAPSHOT",
        "query_digest": sha256_bytes(b"q"),
        "result_digest": sha256_bytes(b"r"),
        "expected_entity_ids": ["node-1", "node-2"],
        "observed_entity_ids": ["node-1"],
    }
    _expect_rc4_error(
        "GRAPH_MISSING_ENTITIES_UNACCOUNTED",
        verifier.validate_message,
        "GraphCompletenessProof",
        gcp_bad,
    )


def test_19_graph_dag_acyclicity_and_dangling_edge_rejection() -> None:
    """Verifica integridade referencial de arestas e detecção de ciclos DAG em `GraphCompletenessProof`."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    def _mk_node(nid: str) -> dict[str, Any]:
        return {
            "node_id": nid,
            "node_type": "COMPONENT",
            "authority_id": "auth-u",
            "provenance": _sample_evidence_ref(1),
            "observed_at_ms": 100,
            "valid_from_ms": 100,
            "valid_until_ms": 200,
        }

    def _mk_edge(eid: str, src: str, dst: str) -> dict[str, Any]:
        return {
            "edge_id": eid,
            "relation": "DEPENDS_ON",
            "source_node_id": src,
            "target_node_id": dst,
            "authority_id": "auth-u",
            "provenance": _sample_evidence_ref(1),
            "observed_at_ms": 100,
            "valid_from_ms": 100,
            "valid_until_ms": 200,
        }

    dag_proof = {
        "schema_version": "1.0.0-rc4",
        "proof_id": "gcp-dag-01",
        "domain_id": "dom-01",
        "universe_authority_id": "auth-u",
        "snapshot_id": "snap-01",
        "expected_inventory_digest": sha256_bytes(b"exp"),
        "observed_inventory_digest": sha256_bytes(b"obs"),
        "automaton_digest": sha256_bytes(b"aut"),
        "nodes": [_mk_node("n1"), _mk_node("n2"), _mk_node("n3")],
        "edges": [_mk_edge("e1", "n1", "n2"), _mk_edge("e2", "n2", "n3")],
        "source_evidence": [_sample_evidence_ref(1)],
        "coverage_start_ms": 100,
        "coverage_end_ms": 200,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x44" * 64,
            }
        ],
        "enumeration_method": "STATIC_DAG_AUDIT",
        "query_digest": sha256_bytes(b"q"),
        "result_digest": sha256_bytes(b"r"),
        "expected_entity_ids": ["n1", "n2", "n3"],
        "observed_entity_ids": ["n1", "n2", "n3"],
    }
    order = verifier.verify_graph_dag_acyclicity(dag_proof)
    require_rc4(order == ["n1", "n2", "n3"], "DAG_ORDER_MISMATCH", f"ordem={order}")

    cyclic_proof = copy.deepcopy(dag_proof)
    cyclic_proof["edges"].append(_mk_edge("e3", "n3", "n1"))
    _expect_rc4_error("GRAPH_CYCLE_DETECTED", verifier.verify_graph_dag_acyclicity, cyclic_proof)

    dangling_proof = copy.deepcopy(dag_proof)
    dangling_proof["edges"].append(_mk_edge("e4", "n3", "n999"))
    _expect_rc4_error(
        "GRAPH_DANGLING_EDGE_ENDPOINT",
        verifier.validate_message,
        "GraphCompletenessProof",
        dangling_proof,
    )


def test_20_nonce_one_time_use_quarantine_and_recovery_state_machine() -> None:
    """Verifica `NonceLedgerGuard`: bloqueio de replay, quarentena de efeito incerto e recuperação."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)
    guard = NonceLedgerGuard(verifier)

    sig = [
        {
            "algorithm": "Ed25519",
            "key_id": "k1",
            "authority_id": "a1",
            "signature": b"\x55" * 64,
        }
    ]
    tx1 = {
        "schema_version": "1.0.0-rc4",
        "domain_id": "dom-exec",
        "nonce": sha256_bytes(b"nonce-0001"),
        "operation_id": "op-001",
        "idempotency_key": "idem-001",
        "nonce_state": "NONCE_TRANSACTION_STATE_EFFECT_UNKNOWN_QUARANTINED",
        "effect_state": "EFFECT_STATE_UNKNOWN_QUARANTINED",
        "expected_version": 1,
        "confirmed_version": 1,
        "previous_digest": sha256_bytes(b"prev"),
        "new_digest": sha256_bytes(b"new"),
        "external_anchor_receipt_digest": sha256_bytes(b"anchor-rec"),
        "signatures": sig,
    }
    guard.record_transaction(tx1)

    # 1. Replay do mesmo nonce com outra operation_id falha com NONCE_REPLAY_CONFLICT
    replay_tx = copy.deepcopy(tx1)
    replay_tx["operation_id"] = "op-002-hijack"
    _expect_rc4_error("NONCE_REPLAY_CONFLICT", guard.record_transaction, replay_tx)

    # 2. Mesmo retry idempotente permanece bloqueado enquanto estiver em quarentena sem recuperação
    _expect_rc4_error("NONCE_QUARANTINED_REQUIRES_RECOVERY", guard.record_transaction, tx1)

    # 3. Aplicar NonceRecoveryRecord válido libera o estado reconciliado
    rec = {
        "schema_version": "1.0.0-rc4",
        "domain_id": "dom-exec",
        "nonce": sha256_bytes(b"nonce-0001"),
        "operation_id": "op-001",
        "recovered_nonce_state": "NONCE_TRANSACTION_STATE_COMMIT_CONFIRMED",
        "reconciled_effect_state": "EFFECT_STATE_CONFIRMED",
        "anchor_receipt_digest": sha256_bytes(b"anchor-rec"),
        "executor_id": "exec-01",
        "recovered_at_ms": 1_700_000_000_999,
        "signatures": sig,
    }
    resolved = guard.apply_recovery(rec)
    require_rc4(
        resolved == "NONCE_TRANSACTION_STATE_COMMIT_CONFIRMED",
        "UNEXPECTED_NONCE_RECOVERY_STATE",
        resolved,
    )


def test_21_luks_subcontrol_aggregator_ignores_producer_declarations() -> None:
    """Verifica `evaluate_luks_attestation`: rejeita unlock path não autorizado e ignora `declared_*`."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    ev_ok = _sample_evidence_ref(10)
    luks = {
        "schema_version": "1.0.0-rc4",
        "device_id": "dev-node-01",
        "luks_uuid": "c0ffee00-1111-2222-3333-444455556666",
        "luks_version": "LUKS2",
        "header_digest": sha256_bytes(b"luks2-header"),
        "block_device_id": "nvme0n1p3",
        "dm_crypt_mapping_id": "cryptroot",
        "mount_id": "mnt-root",
        "collector_id": "col-01",
        "observed_at_ms": 1_700_000_000_100,
        "subcontrol_claims": [
            {
                "control_id": "LUKS-PBKDF-ARGON2ID",
                "declared_evaluation_verdict": "EVALUATION_VERDICT_PASS",
                "declared_detail_code": "PRODUCER_CLAIMS_OK",
                "evidence": [ev_ok],
            }
        ],
        "alternative_unlock_paths": [],
        "inventory_digest": sha256_bytes(b"inv"),
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x66" * 64,
            }
        ],
    }

    # Evidência verificada -> VERIFIED
    st_ok = verifier.evaluate_luks_attestation(
        luks,
        required_subcontrols={"LUKS-PBKDF-ARGON2ID"},
        verified_evidence_ids={ev_ok["evidence_id"]},
    )
    require_rc4(st_ok == "LUKS_SUBCONTROL_STATE_VERIFIED", "LUKS_EXPECTED_VERIFIED", st_ok)

    # Evidência não verificada -> FAILED apesar de `declared_evaluation_verdict = PASS`!
    st_fail = verifier.evaluate_luks_attestation(
        luks,
        required_subcontrols={"LUKS-PBKDF-ARGON2ID"},
        verified_evidence_ids=set(),
    )
    require_rc4(st_fail == "LUKS_SUBCONTROL_STATE_FAILED", "LUKS_EXPECTED_FAILED", st_fail)

    # Unlock path alternativo não autorizado -> FAILED
    luks_backdoor = copy.deepcopy(luks)
    luks_backdoor["alternative_unlock_paths"] = ["recovery-passphrase-slot-7"]
    st_bd = verifier.evaluate_luks_attestation(
        luks_backdoor,
        required_subcontrols={"LUKS-PBKDF-ARGON2ID"},
        verified_evidence_ids={ev_ok["evidence_id"]},
    )
    require_rc4(st_bd == "LUKS_SUBCONTROL_STATE_FAILED", "LUKS_BACKDOOR_NOT_BLOCKED", st_bd)


def test_22_strict_provisional_enum_lock_and_authoritative_reconciler() -> None:
    """Verifica bloqueio fail-closed de enums provisórios em modo estrito e reconciliador `protoc`."""
    profile = load_rc4_normative_profile()
    strict_verifier = UsfRc4SemanticGateVerifier(profile, allow_provisional_enums=False)

    # `PolicyVerdict.POLICY_VERDICT_DENY (1)` existe no baseline -> permitido em modo estrito;
    # `PolicyVerdict.POLICY_VERDICT_ALLOW (3)` é provisório -> bloqueado em modo estrito!
    _expect_rc4_error(
        "PROVISIONAL_ENUM_UNRECONCILED",
        strict_verifier.codec.resolve_enum_to_name,
        "PolicyVerdict",
        "POLICY_VERDICT_ALLOW",
        "$.verdict",
        allow_provisional_enums=False,
    )
    resolved_deny = strict_verifier.codec.resolve_enum_to_name(
        "PolicyVerdict",
        "POLICY_VERDICT_DENY",
        "$.verdict",
        allow_provisional_enums=False,
    )
    require_rc4(
        resolved_deny == "POLICY_VERDICT_DENY", "STRICT_BASELINE_ENUM_BROKEN", resolved_deny
    )

    if shutil.which("protoc") is not None:
        cand_path = default_rc4_schema_dir() / "usf_canon_v1_rc4_candidate_v02.proto"
        diff_rep = reconcile_against_authoritative_proto(cand_path)
        require_rc4(
            diff_rep["exact_original_sha256_match"] is False
            and diff_rep["wire_compatible_with_reconstructed"] is True
            and len(diff_rep["enum_diffs"]) == 7
            and len(diff_rep["message_diffs"]) == 0,
            "RECONCILER_UNEXPECTED_REPORT",
            f"relatório de reconciliação inesperado: {diff_rep}",
        )


def test_23_graph_dag_large_fanout_lexicographic_parity_and_profile_cache() -> None:
    """Verifica paridade lexicográfica em DAG fan-out grande (V=2000/E=3997) e contrato de cache."""
    # 1. Contrato de cache em `load_rc4_normative_profile` (reuso por chave resolvida + invalidação)
    profile_default = load_rc4_normative_profile()
    profile_repeat = load_rc4_normative_profile()
    profile_explicit = load_rc4_normative_profile(default_rc4_schema_dir())
    require_rc4(
        profile_default is profile_repeat,
        "PROFILE_CACHE_NOT_REUSED",
        "chamadas repetidas a load_rc4_normative_profile() devem reutilizar a instância em cache",
    )
    require_rc4(
        profile_default is profile_explicit,
        "PROFILE_CACHE_RESOLVED_PATH_MISMATCH",
        "schema_dir=None e default_rc4_schema_dir() devem compartilhar a mesma entrada de cache",
    )

    src_profile = default_rc4_schema_dir() / "usf_canon_v1_rc4_normative_profile.json"
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_dir_path = Path(tmpdir)
        tmp_profile = tmp_dir_path / "usf_canon_v1_rc4_normative_profile.json"
        raw_text = src_profile.read_text(encoding="utf-8")
        tmp_profile.write_text(raw_text, encoding="utf-8")

        p_tmp_1 = load_rc4_normative_profile(tmp_dir_path)
        p_tmp_2 = load_rc4_normative_profile(tmp_dir_path)
        require_rc4(
            p_tmp_1 is p_tmp_2,
            "PROFILE_CACHE_TMP_NOT_REUSED",
            "leitura repetida no mesmo caminho temporário deve reutilizar o cache",
        )

        # Invalidação por `st_mtime_ns` (mesmo conteúdo e tamanho)
        st_before = tmp_profile.stat()
        os.utime(tmp_profile, ns=(st_before.st_atime_ns, st_before.st_mtime_ns + 1_000_000))
        p_tmp_mtime = load_rc4_normative_profile(tmp_dir_path)
        require_rc4(
            p_tmp_mtime is not p_tmp_1,
            "PROFILE_CACHE_MTIME_NOT_INVALIDATED",
            "alteração em st_mtime_ns deve invalidar a entrada do cache",
        )

        # Invalidação por `st_size` preservando exatamente o mesmo `st_mtime_ns`
        st_mtime_ref = tmp_profile.stat()
        tmp_profile.write_text(raw_text + "\n", encoding="utf-8")
        os.utime(tmp_profile, ns=(st_mtime_ref.st_atime_ns, st_mtime_ref.st_mtime_ns))
        p_tmp_size = load_rc4_normative_profile(tmp_dir_path)
        require_rc4(
            p_tmp_size is not p_tmp_mtime,
            "PROFILE_CACHE_SIZE_NOT_INVALIDATED",
            "alteração em st_size deve invalidar a entrada do cache mesmo com st_mtime_ns igual",
        )

    # 2. Paridade lexicográfica de Kahn em grafo fan-out grande (V=2000, E=3997)
    verifier = UsfRc4SemanticGateVerifier(profile_default)
    ev_ref = _sample_evidence_ref(1)
    node_count = 2000
    expected_order = [f"n{i:04d}" for i in range(node_count)]
    nodes = [
        {
            "node_id": nid,
            "node_type": "COMPONENT",
            "authority_id": "auth-u",
            "provenance": ev_ref,
            "observed_at_ms": 100,
            "valid_from_ms": 100,
            "valid_until_ms": 200,
        }
        for nid in reversed(expected_order)
    ]

    # n0000 -> n0001..n1999 (1999 arestas) e n0001 -> n0002..n1999 (1998 arestas) = 3997 arestas
    edges: list[dict[str, Any]] = []
    edge_idx = 0
    for dst_idx in range(node_count - 1, 0, -1):
        edge_idx += 1
        edges.append(
            {
                "edge_id": f"e{edge_idx:04d}",
                "relation": "DEPENDS_ON",
                "source_node_id": "n0000",
                "target_node_id": f"n{dst_idx:04d}",
                "authority_id": "auth-u",
                "provenance": ev_ref,
                "observed_at_ms": 100,
                "valid_from_ms": 100,
                "valid_until_ms": 200,
            }
        )
    for dst_idx in range(node_count - 1, 1, -1):
        edge_idx += 1
        edges.append(
            {
                "edge_id": f"e{edge_idx:04d}",
                "relation": "DEPENDS_ON",
                "source_node_id": "n0001",
                "target_node_id": f"n{dst_idx:04d}",
                "authority_id": "auth-u",
                "provenance": ev_ref,
                "observed_at_ms": 100,
                "valid_from_ms": 100,
                "valid_until_ms": 200,
            }
        )
    require_rc4(
        len(nodes) == 2000 and len(edges) == 3997,
        "DAG_BENCH_FIXTURE_SIZE_MISMATCH",
        f"esperado V=2000/E=3997, obtido V={len(nodes)}/E={len(edges)}",
    )

    large_dag_proof = {
        "schema_version": "1.0.0-rc4",
        "proof_id": "gcp-dag-fanout-2000",
        "domain_id": "dom-01",
        "universe_authority_id": "auth-u",
        "snapshot_id": "snap-fanout-01",
        "expected_inventory_digest": sha256_bytes(b"exp-2000"),
        "observed_inventory_digest": sha256_bytes(b"obs-2000"),
        "automaton_digest": sha256_bytes(b"aut-2000"),
        "nodes": nodes,
        "edges": edges,
        "source_evidence": [ev_ref],
        "coverage_start_ms": 100,
        "coverage_end_ms": 200,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x44" * 64,
            }
        ],
        "enumeration_method": "STATIC_DAG_AUDIT",
        "query_digest": sha256_bytes(b"q-2000"),
        "result_digest": sha256_bytes(b"r-2000"),
        "expected_entity_ids": expected_order,
        "observed_entity_ids": expected_order,
    }
    topo_order = verifier.verify_graph_dag_acyclicity(large_dag_proof)
    require_rc4(
        topo_order == expected_order,
        "DAG_LARGE_FANOUT_ORDER_MISMATCH",
        f"ordem topológica divergente em V=2000/E=3997 (primeiros 5: {topo_order[:5]})",
    )


def test_24_kahn_heap_parity_messagespec_contract_and_profile_cache() -> None:
    """Valida contrato de `MessageSpec`, paridade lexicográfica de Kahn em escala e cache de perfil."""
    profile = load_rc4_normative_profile()
    verifier = UsfRc4SemanticGateVerifier(profile)

    # 1. Contrato imutável pré-computado em MessageSpec
    gcp_spec = profile.messages["GraphCompletenessProof"]
    require_rc4(
        tuple(f.number for f in gcp_spec.ordered_fields)
        == tuple(sorted(gcp_spec.fields_by_number)),
        "MESSAGESPEC_ORDERED_FIELDS_MISMATCH",
        "ordered_fields deve preservar ordem crescente por número de campo",
    )
    require_rc4(
        gcp_spec.field_names == frozenset(gcp_spec.fields_by_name),
        "MESSAGESPEC_FIELD_NAMES_MISMATCH",
        "field_names deve corresponder exatamente às chaves de fields_by_name",
    )
    sc_spec = profile.messages["SubcontrolResultVerifierAttestation"]
    require_rc4(
        len(sc_spec.oneof_members) == len(sc_spec.oneofs) and len(sc_spec.oneof_members) >= 1,
        "MESSAGESPEC_ONEOF_MEMBERS_MISMATCH",
        "oneof_members deve pré-computar todos os grupos oneof",
    )
    for oneof_name, members in sc_spec.oneof_members:
        expected_members = tuple(f.name for f in sc_spec.ordered_fields if f.oneof == oneof_name)
        require_rc4(
            members == expected_members and len(members) > 0,
            "MESSAGESPEC_ONEOF_MEMBERS_MISMATCH",
            f"membros oneof divergentes para {oneof_name}: {members}",
        )

    # 2. Paridade lexicográfica de Kahn em grafo fan-out grande (V=2000, E=3997)
    num_nodes = 2000
    ev = _sample_evidence_ref(1)
    node_ids = [f"n-{idx:04d}" for idx in range(num_nodes)]
    nodes = [
        {
            "node_id": nid,
            "node_type": "COMPONENT",
            "authority_id": "auth-u",
            "provenance": ev,
            "observed_at_ms": 100,
            "valid_from_ms": 100,
            "valid_until_ms": 200,
        }
        for nid in node_ids
    ]
    # Arestas em ordem reversa de destino para exercitar desempate lexicográfico sob fan-out
    edges: list[dict[str, Any]] = []
    eid = 0
    for dst_idx in range(num_nodes - 1, 0, -1):
        eid += 1
        edges.append(
            {
                "edge_id": f"e-{eid:04d}",
                "relation": "DEPENDS_ON",
                "source_node_id": "n-0000",
                "target_node_id": node_ids[dst_idx],
                "authority_id": "auth-u",
                "provenance": ev,
                "observed_at_ms": 100,
                "valid_from_ms": 100,
                "valid_until_ms": 200,
            }
        )
    for dst_idx in range(num_nodes - 1, 1, -1):
        eid += 1
        edges.append(
            {
                "edge_id": f"e-{eid:04d}",
                "relation": "DEPENDS_ON",
                "source_node_id": "n-0001",
                "target_node_id": node_ids[dst_idx],
                "authority_id": "auth-u",
                "provenance": ev,
                "observed_at_ms": 100,
                "valid_from_ms": 100,
                "valid_until_ms": 200,
            }
        )
    require_rc4(len(edges) == 3997, "TEST_GRAPH_EDGE_COUNT", f"esperado 3997, obtido {len(edges)}")

    large_proof = {
        "schema_version": "1.0.0-rc4",
        "proof_id": "gcp-dag-scale-2000",
        "domain_id": "dom-01",
        "universe_authority_id": "auth-u",
        "snapshot_id": "snap-scale-01",
        "expected_inventory_digest": sha256_bytes(b"exp-scale"),
        "observed_inventory_digest": sha256_bytes(b"obs-scale"),
        "automaton_digest": sha256_bytes(b"aut-scale"),
        "nodes": nodes,
        "edges": edges,
        "source_evidence": [ev],
        "coverage_start_ms": 100,
        "coverage_end_ms": 200,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "k1",
                "authority_id": "a1",
                "signature": b"\x44" * 64,
            }
        ],
        "enumeration_method": "STATIC_DAG_AUDIT",
        "query_digest": sha256_bytes(b"q-scale"),
        "result_digest": sha256_bytes(b"r-scale"),
        "expected_entity_ids": node_ids,
        "observed_entity_ids": node_ids,
    }
    t0 = time.perf_counter()
    order = verifier.verify_graph_dag_acyclicity(large_proof)
    elapsed_s = time.perf_counter() - t0
    require_rc4(
        order == node_ids,
        "KAHN_LEXICOGRAPHICAL_PARITY_MISMATCH",
        "ordem topológica canônica divergente em grafo fan-out V=2000/E=3997",
    )
    require_rc4(
        elapsed_s < 1.5,
        "KAHN_SCALE_BUDGET_EXCEEDED",
        f"verify_graph_dag_acyclicity (V=2000, E=3997) excedeu orçamento: {elapsed_s:.3f}s",
    )

    # 3. Cache de load_rc4_normative_profile: reuso no mesmo (mtime_ns, size) e invalidação ao alterar arquivo
    src_json = default_rc4_schema_dir() / "usf_canon_v1_rc4_normative_profile.json"
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        dst_json = tmp_path / "usf_canon_v1_rc4_normative_profile.json"
        raw_bytes = src_json.read_bytes()
        dst_json.write_bytes(raw_bytes)

        p1 = load_rc4_normative_profile(tmp_path)
        p2 = load_rc4_normative_profile(tmp_path)
        require_rc4(
            p1 is p2,
            "PROFILE_CACHE_MISS_ON_UNCHANGED_FILE",
            "load_rc4_normative_profile deve reutilizar instância em cache para mesmo (path, mtime_ns, size)",
        )

        # Alteração de tamanho e mtime_ns invalida o cache
        dst_json.write_bytes(raw_bytes + b"\n")
        st_after_size = dst_json.stat()
        os.utime(dst_json, ns=(st_after_size.st_atime_ns, st_after_size.st_mtime_ns + 1_000_000))
        p3 = load_rc4_normative_profile(tmp_path)
        require_rc4(
            p3 is not p1,
            "PROFILE_CACHE_NOT_INVALIDATED_ON_SIZE_CHANGE",
            "load_rc4_normative_profile deve invalidar cache quando o arquivo muda em disco",
        )

        # Alteração apenas de mtime_ns (mesmo tamanho) também invalida o cache
        st_before_mtime = dst_json.stat()
        os.utime(
            dst_json,
            ns=(st_before_mtime.st_atime_ns, st_before_mtime.st_mtime_ns + 2_000_000),
        )
        p4 = load_rc4_normative_profile(tmp_path)
        require_rc4(
            p4 is not p3,
            "PROFILE_CACHE_NOT_INVALIDATED_ON_MTIME_CHANGE",
            "load_rc4_normative_profile deve invalidar cache quando st_mtime_ns muda",
        )


def test_21_rc4_normative_profile_rejects_non_strict_json_f01() -> None:
    """F0.1: `load_rc4_normative_profile` falha fechado para chaves duplicadas, NFC, NaN/Inf e surrogate."""
    src_json = default_rc4_schema_dir() / "usf_canon_v1_rc4_normative_profile.json"
    valid_text = src_json.read_text(encoding="utf-8").strip()

    adulterated_fragments = (
        ("duplicate_key", '"f01_dup": 1, "f01_dup": 2'),
        ("nfc_key_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
        ("nan_constant", '"f01_metric": NaN'),
        ("infinity_constant", '"f01_metric": Infinity'),
        ("lone_surrogate", '"f01_label": "\\ud800"'),
    )
    with tempfile.TemporaryDirectory() as tmp_dir:
        base_tmp = Path(tmp_dir)
        for case_id, fragment in adulterated_fragments:
            case_dir = base_tmp / case_id
            case_dir.mkdir(parents=True)
            dst_json = case_dir / "usf_canon_v1_rc4_normative_profile.json"
            dst_json.write_text("{" + fragment + ", " + valid_text[1:], encoding="utf-8")
            _expect_rc4_error("STRICT_JSON_ERROR", load_rc4_normative_profile, case_dir)


def test_27_normative_profile_rejects_duplicate_profile_id_and_non_finite_json() -> None:
    """Perfil normativo RC4 com chave duplicada (`profile_id`) ou `NaN`/`Infinity` falha fechado."""
    src_json = default_rc4_schema_dir() / "usf_canon_v1_rc4_normative_profile.json"
    base_text = src_json.read_text(encoding="utf-8")
    target_key = '"profile_id":'
    idx = base_text.rfind(target_key)
    require_rc4(
        idx != -1,
        "PROFILE_ID_KEY_MISSING",
        "campo profile_id esperado no perfil normativo RC4",
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # 1. Chave duplicada sombreando `profile_id`
        dup_dir = tmp_path / "dup_profile"
        dup_dir.mkdir()
        dup_text = base_text[:idx] + '"profile_id": "shadowed-profile", ' + base_text[idx:]
        (dup_dir / "usf_canon_v1_rc4_normative_profile.json").write_text(dup_text, encoding="utf-8")
        _expect_rc4_error("STRICT_JSON_ERROR", load_rc4_normative_profile, dup_dir)

        # 2. Literais não finitos NaN e Infinity
        for bad_num in ("NaN", "Infinity"):
            nan_dir = tmp_path / f"nan_profile_{bad_num}"
            nan_dir.mkdir()
            nan_text = base_text[:idx] + f'"bad_metric": {bad_num}, ' + base_text[idx:]
            (nan_dir / "usf_canon_v1_rc4_normative_profile.json").write_text(
                nan_text, encoding="utf-8"
            )
            _expect_rc4_error("STRICT_JSON_ERROR", load_rc4_normative_profile, nan_dir)


def test_28_strict_digest_and_hex_reject_trailing_newline_and_uniform_placeholders() -> None:
    """Rejeita fail-closed newline final e placeholders uniformes em runtime_image_digest e nv_index_hex."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)

    img_sha = sha256_bytes(b"oci-rootfs-layer-strict-v1")
    art_sha = sha256_bytes(b"compiled-binary-strict-v1")
    req_sha = sha256_bytes(b"exec-request-strict-01")
    nonce = sha256_bytes(b"challenge-nonce-strict-01")

    base_manifest = {
        "schema_version": "1.0.0-rc4",
        "execution_id": "exec-strict-0001",
        "device_id": "dev-node-01",
        "boot_id": "boot-uuid-0001",
        "executor_id": "exec-daemon-01",
        "runner_id": "runner-p1-01",
        "artifact_id": "art-001",
        "artifact_digest": art_sha,
        "artifact_immutability_mode": "FS_VERITY_RO",
        "runtime_image_digest": f"sha256:{img_sha.hex()}",
        "configuration_digest": sha256_bytes(b"cfg"),
        "plan_digest": sha256_bytes(b"plan"),
        "test_selection_digest": sha256_bytes(b"tsel"),
        "test_ids": ["test-01"],
        "raw_results_digest": sha256_bytes(b"rawres"),
        "logs_digest": sha256_bytes(b"logs"),
        "challenge_nonce": nonce,
        "request_digest": req_sha,
        "started_at_ms": 1_700_000_000_100,
        "completed_at_ms": 1_700_000_000_900,
        "scope": _sample_scope(),
        "evidence": [_sample_evidence_ref(1)],
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "key-producer-01",
                "authority_id": "auth-producer",
                "signature": b"\x11" * 64,
            }
        ],
    }
    verifier.validate_message("ExecutionManifest", base_manifest)

    for bad_digest in (
        f"sha256:{img_sha.hex()}\n",
        f"sha256:{'0' * 64}",
        f"sha256:{'a' * 64}",
        f"sha256:{'f' * 64}",
    ):
        bad_manifest = copy.deepcopy(base_manifest)
        bad_manifest["runtime_image_digest"] = bad_digest
        _expect_rc4_error(
            "INVALID_DIGEST_FORMAT",
            verifier.validate_message,
            "ExecutionManifest",
            bad_manifest,
        )

    bundle, _keys = _build_fixture_trust_store(projector)
    tpm_root_pin = copy.deepcopy(bundle["root_pins"][0])
    tpm_root_pin["pin_origin"] = "ROOT_PIN_ORIGIN_TPM_NV_INDEX"
    tpm_root_pin.pop("mount_id", None)
    tpm_root_pin.pop("mount_ns_id", None)
    tpm_root_pin.pop("mount_flags", None)
    tpm_root_pin["nv_index_hex"] = "0x01400001"
    verifier.validate_message("RootPinRecord", tpm_root_pin)

    for bad_nv in ("0x01400001\n", "0x0140ABCD"):
        bad_pin = copy.deepcopy(tpm_root_pin)
        bad_pin["nv_index_hex"] = bad_nv
        _expect_rc4_error(
            "INVALID_TPM_NV_INDEX",
            verifier.validate_message,
            "RootPinRecord",
            bad_pin,
        )


def test_29_semantic_gate_rejects_trailing_newline_in_runtime_image_digest_and_nv_index_hex() -> (
    None
):
    """UsfRc4SemanticGateVerifier rejeita '\\n' final em runtime_image_digest e nv_index_hex."""
    profile = load_rc4_normative_profile()
    projector = UsfCanon1Rc4Projector(profile)
    verifier = UsfRc4SemanticGateVerifier(profile)
    bundle, keys = _build_fixture_trust_store(projector)

    img_sha = sha256_bytes(b"oci-rootfs-trailing-newline-test")
    art_sha = sha256_bytes(b"compiled-binary-trailing-newline-test")
    req_sha = sha256_bytes(b"exec-request-trailing-newline-test")
    nonce = sha256_bytes(b"challenge-nonce-trailing-newline-test")

    manifest = {
        "schema_version": "1.0.0-rc4",
        "execution_id": "exec-nl-0001",
        "device_id": "dev-node-01",
        "boot_id": "boot-uuid-0001",
        "executor_id": "exec-daemon-01",
        "runner_id": "runner-p1-01",
        "artifact_id": "art-001",
        "artifact_digest": art_sha,
        "artifact_immutability_mode": "FS_VERITY_RO",
        "runtime_image_digest": f"sha256:{img_sha.hex()}\n",
        "configuration_digest": sha256_bytes(b"cfg"),
        "plan_digest": sha256_bytes(b"plan"),
        "test_selection_digest": sha256_bytes(b"tsel"),
        "test_ids": ["test-01"],
        "raw_results_digest": sha256_bytes(b"rawres"),
        "logs_digest": sha256_bytes(b"logs"),
        "challenge_nonce": nonce,
        "request_digest": req_sha,
        "started_at_ms": 1_700_000_000_100,
        "completed_at_ms": 1_700_000_000_900,
        "scope": _sample_scope(),
        "evidence": [_sample_evidence_ref(1)],
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "key-producer-01",
                "authority_id": "auth-producer",
                "signature": b"\x11" * 64,
            }
        ],
    }
    observation = {
        "schema_version": "1.0.0-rc4",
        "observation_id": "obs-nl-0001",
        "execution_id": "exec-nl-0001",
        "executor_id": "exec-daemon-01",
        "boot_id": "boot-uuid-0001",
        "pid": 4242,
        "pid_namespace_id": "pidns-4026531836",
        "process_start_time": 987654,
        "cgroup_inode": JSON_SAFE_UINT_MAX + 99,
        "cgroup_identity": "/usf.slice/exec-nl-0001.scope",
        "mount_id": "mnt-42",
        "open_file_device_id": 65025,
        "open_file_inode": JSON_SAFE_UINT_MAX + 777,
        "open_file_sha256_digest": art_sha,
        "observed_at_ms": 1_700_000_000_500,
        "signatures": [
            {
                "algorithm": "Ed25519",
                "key_id": "key-verifier-01",
                "authority_id": "auth-verifier",
                "signature": b"\x22" * 64,
            }
        ],
        "observation_method": "EBPF_LSM_EXECVE_INODE",
        "challenge_nonce": nonce,
        "request_digest": req_sha,
        "artifact_digest": art_sha,
        "runtime_image_digest": img_sha,
    }

    _expect_rc4_error(
        "INVALID_DIGEST_FORMAT",
        verifier.validate_message,
        "ExecutionManifest",
        manifest,
    )
    _expect_rc4_error(
        "INVALID_DIGEST_FORMAT",
        verifier.verify_execution_manifest_and_observation_binding,
        manifest,
        observation,
    )

    tpm_root_pin = copy.deepcopy(bundle["root_pins"][0])
    tpm_root_pin["pin_origin"] = "ROOT_PIN_ORIGIN_TPM_NV_INDEX"
    for mount_key in ("mount_id", "mount_ns_id", "mount_flags"):
        tpm_root_pin.pop(mount_key, None)
    tpm_root_pin["nv_index_hex"] = "0x01400001"
    tpm_root_pin = _sign_envelope(
        projector,
        "RootPinRecord",
        tpm_root_pin,
        [("auth-root", "key-root-01", keys["root"][0], None)],
    )
    verifier.validate_message("RootPinRecord", tpm_root_pin)

    bad_nv_pin = copy.deepcopy(tpm_root_pin)
    bad_nv_pin["nv_index_hex"] = "0x01400001\n"
    _expect_rc4_error(
        "INVALID_TPM_NV_INDEX",
        verifier.validate_message,
        "RootPinRecord",
        bad_nv_pin,
    )


def run_all_rc4_checks() -> dict[str, Any]:
    """Executa toda a bateria sob `python` ou `python -O` e retorna relatório determinístico JSON."""
    test_fns = [
        fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)
    ]
    results: list[dict[str, str]] = []
    for fn in test_fns:
        fn()
        results.append({"id": fn.__name__, "status": "PASSED"})

    parity = verify_schema_and_protoc_parity()
    return {
        "schema": "usf-canon-v1-rc4-verification-report-v0.2",
        "python_version": sys.version.split()[0],
        "python_optimized_mode_active": not __debug__,
        "zero_ast_assert_nodes_verified": True,
        "passed": len(results),
        "total": len(results),
        "all_passed": True,
        "protoc_parity": parity,
        "checks": results,
        "epistemic_status": (
            "CANDIDATE_ENHANCED_DRAFT_VERIFIED | BASELINE_RECONSTRUCTED_PRESERVED_3E0464EA | "
            "NOT_SOURCE_IDENTICAL_TO_127ED848 | FREEZE_NOT_AUTHORIZED"
        ),
    }


if __name__ == "__main__":
    report = run_all_rc4_checks()
    print(json.dumps(report, indent=2, sort_keys=True))
