"""Testes consumidores e E2E dos contratos e primitivas AEMA-001/P30.

Cobre obrigatoriamente:
- G4 (10/10 PASS): meta-validação Draft 2020-12, `additionalProperties: false`
  recursivo e vetores positivos/negativos para todos os 10 JSON Schemas;
- T31.10.1: `StrictJSON -> JCS (RFC 8785) -> O0-I15` (`P_r`, `F(r)`,
  equivalência NFD/NFC, rejeição determinística e `TransformationCorrectness`);
- T31.10.2: Handshake `HKDF-SHA256` + `confirm_init_hex`/`confirm_resp_hex`
  (`hmac.compare_digest`) + validação estrutural ML-KEM-768 FIPS 203;
- T31.10.3: Tabela verdade total `O0-I17` (`classify_audit_state`, 10/10 PASS);
- `ClassifyVerdict`, `ValidateClassifyInputs` e `VerifyIrrelevanceProof` (`V45-01`–`V45-05`).
"""

from __future__ import annotations

import copy
import hashlib
import hmac
from collections.abc import Mapping
from typing import Any

import pytest
from arkhe_runtime.aema_p30_contracts import (
    AEMA_P30_SCHEMA_FILENAMES,
    AEMA_P30_SCHEMAS,
    IDEMPOTENCY_FINGERPRINT_DOMAIN,
    IDEMPOTENCY_FINGERPRINT_VERSION,
    IRRELEVANCE_PROOF_DOMAIN,
    JSON_SCHEMA_DRAFT_2020_12,
    MLKEM_768_CIPHERTEXT_BYTES,
    MLKEM_768_PUBLIC_KEY_BYTES,
    AemaP30Error,
    AemaStrictJsonError,
    AuditState,
    AuditStateSignals,
    AuthorizedTransformation,
    CheckInput,
    ErrorClass,
    EvidenceStatus,
    EvidenceValidationResult,
    HistoricalEvidence,
    KeyPermission,
    KeyRegistryEntry,
    KeyRegistrySnapshotModel,
    KeyStatus,
    ProofResolutionResult,
    ProofResolutionStatus,
    TransformationDecision,
    TransformationRequest,
    TransformationStatus,
    TriBool,
    Verdict,
    get_aema_schema,
    list_aema_schema_names,
)
from arkhe_runtime.aema_p30_primitives import (
    build_idempotency_payload_pr,
    classify_audit_state,
    classify_verdict,
    compute_handshake_confirm_tags,
    compute_idempotency_fingerprint,
    derive_handshake_keys,
    jcs_canonicalize_aema,
    semver_satisfies,
    strict_json_loads_aema,
    validate_aema_schema,
    validate_classify_inputs,
    validate_mlkem_fips203_lengths,
    verify_handshake_confirm_tag,
    verify_irrelevance_proof,
    verify_transformation_correctness,
)
from jsonschema import Draft202012Validator, ValidationError

HEX64_A = "a" * 64
HEX64_B = "b" * 64
HEX64_C = "c" * 64
HEX64_D = "d" * 64
HEX128_SIG = "f" * 128
UTC_T0 = "2026-12-25T10:00:00Z"
UTC_NOW = "2026-12-25T12:00:00Z"
UTC_T1 = "2026-12-25T14:00:00Z"


def _all_true_evidence() -> EvidenceValidationResult:
    return EvidenceValidationResult(
        resolved=TriBool.TRUE,
        content_hash_matched=TriBool.TRUE,
        bound_to_check_id=TriBool.TRUE,
        issuer_authorized=TriBool.TRUE,
        signature_valid=TriBool.TRUE,
        not_expired=TriBool.TRUE,
    )


def _sample_key_snapshot(
    *,
    status: KeyStatus = KeyStatus.ACTIVE,
    permissions: tuple[KeyPermission, ...] = (KeyPermission.IRRELEVANCE_ATTESTER,),
) -> KeyRegistrySnapshotModel:
    return KeyRegistrySnapshotModel(
        snapshot_version=7,
        generated_at_utc=UTC_T0,
        entries=(
            KeyRegistryEntry(
                key_id="key-irrel-01",
                key_version=1,
                signer_id="attester-alpha",
                key_epoch=3,
                algorithm="Ed25519",
                public_key_hex="1" * 64,
                status=status,
                permissions=permissions,
            ),
        ),
    )


def _sample_irrelevance_proof(
    *,
    check_id: str = "chk-opt-1",
    issued_at_utc: str = UTC_T0,
    expires_at_utc: str = UTC_T1,
    issuer_id: str = "attester-alpha",
    key_id: str = "key-irrel-01",
) -> dict[str, Any]:
    return {
        "domain": IRRELEVANCE_PROOF_DOMAIN,
        "proof_id": "proof-001",
        "check_id": check_id,
        "reason_code": "OPTIONAL_TELEMETRY_UNAVAILABLE",
        "rationale": "Sensor auxiliar fora de escopo para esta transição.",
        "issuer_id": issuer_id,
        "key_id": key_id,
        "issued_at_utc": issued_at_utc,
        "expires_at_utc": expires_at_utc,
        "signature_hex": HEX128_SIG,
    }


def _build_positive_instances_for_all_10_schemas() -> dict[str, dict[str, Any]]:
    return {
        "ClassifyVerdictInput": {
            "checks": [
                {
                    "check_id": "chk-1",
                    "result": "TRUE",
                    "evidence_required": True,
                    "evidence_status": "VALID",
                    "evidence_ref": "ev-001",
                    "irrelevance_proof_ref": None,
                }
            ],
            "historical_status": "PROVEN",
            "validation_results": {
                "chk-1": {
                    "resolved": "TRUE",
                    "content_hash_matched": "TRUE",
                    "bound_to_check_id": "TRUE",
                    "issuer_authorized": "TRUE",
                    "signature_valid": "TRUE",
                    "not_expired": "TRUE",
                }
            },
            "now_utc": UTC_NOW,
        },
        "OptionalIrrelevanceProof": _sample_irrelevance_proof(),
        "TrustBundleManifest": {
            "bundle_version": 42,
            "valid_from_utc": UTC_T0,
            "valid_until_utc": UTC_T1,
            "root_keys": [
                {
                    "key_id": "root-k1",
                    "algorithm": "ML-DSA-65",
                    "public_key_hex": "2" * 64,
                    "key_epoch": 1,
                }
            ],
            "quorum_threshold": 1,
        },
        "KeyRegistrySnapshot": {
            "snapshot_version": 12,
            "generated_at_utc": UTC_NOW,
            "entries": [
                {
                    "key_id": "key-active-1",
                    "key_version": 1,
                    "signer_id": "signer-1",
                    "key_epoch": 2,
                    "algorithm": "Ed25519",
                    "public_key_hex": "3" * 64,
                    "status": "ACTIVE",
                    "permissions": ["IRRELEVANCE_ATTESTER", "AUDIT_SIGNER"],
                },
                {
                    "key_id": "key-revoked-1",
                    "key_version": 1,
                    "signer_id": "signer-2",
                    "key_epoch": 1,
                    "algorithm": "Ed25519",
                    "public_key_hex": "4" * 64,
                    "status": "REVOKED",
                    "permissions": ["POLICY_SIGNER"],
                    "revocation_reason": "COMPROMISED",
                    "revoked_at_utc": UTC_T0,
                },
            ],
        },
        "HandshakeMessageM1M4": {
            "message_type": "M2",
            "handshake_state": "M2_RECEIVED",
            "session_id": "sess-001",
            "session_nonce_hex": HEX64_A,
            "protocol_version": "1.0.0",
            "mlkem_pk_hex": "a" * (MLKEM_768_PUBLIC_KEY_BYTES * 2),
            "mlkem_ct_hex": "b" * (MLKEM_768_CIPHERTEXT_BYTES * 2),
            "confirm_init_hex": HEX64_B,
            "confirm_resp_hex": HEX64_C,
            "transcript_digest_sha256": HEX64_D,
        },
        "IdempotencyCanonicalPayloadPr": {
            "domain": IDEMPOTENCY_FINGERPRINT_DOMAIN,
            "version": IDEMPOTENCY_FINGERPRINT_VERSION,
            "canonical_payload": {
                "authenticated_tenant_id": "tenant-br-01",
                "subject_id": "subj-01",
                "action_type": "transfer.execute",
                "target_ref": "acct:001",
                "authorized_arguments": {"amount": 100, "currency": "BRL"},
                "execution_arguments": {"amount_cents": 10000, "currency": "BRL"},
                "transformation_ref": "txf://brl-cents/v1",
                "adapter_id": "adapter-pix",
                "adapter_version": "1.2.0",
            },
        },
        "O0I20EvidenceChainEnvelope": {
            "chain_id": "chain-001",
            "envelope_version": "1.0.0",
            "transform_execution_attestation": {
                "step_type": "TransformExecutionAttestation",
                "prev_evidence_digest_sha256": None,
                "evidence_digest_sha256": HEX64_A,
                "transformation_ref": "txf://brl-cents/v1",
                "transformation_sha256": HEX64_B,
                "executed_at_utc": UTC_T0,
                "signer_key_id": "key-txf-1",
                "signature_hex": HEX128_SIG,
            },
            "delivery_evidence": {
                "step_type": "DeliveryEvidence",
                "prev_evidence_digest_sha256": HEX64_A,
                "evidence_digest_sha256": HEX64_B,
                "target_ref": "acct:001",
                "delivered_at_utc": UTC_NOW,
                "transport_status": "DELIVERED_200",
            },
            "provider_receipt_payload": {
                "step_type": "ProviderReceiptPayload",
                "prev_evidence_digest_sha256": HEX64_B,
                "evidence_digest_sha256": HEX64_C,
                "provider_id": "provider-spi",
                "provider_receipt_id": "rcpt-999",
                "received_at_utc": UTC_NOW,
                "receipt_digest_sha256": HEX64_D,
            },
            "effect_verification": {
                "step_type": "EffectVerification",
                "prev_evidence_digest_sha256": HEX64_C,
                "evidence_digest_sha256": HEX64_D,
                "verified_at_utc": UTC_T1,
                "verification_status": "VERIFIED",
                "verifier_id": "verifier-o0",
            },
        },
        "DispatchAuthorizationAndConsumption": {
            "authorization": {
                "authz_id": "authz-001",
                "action_request_digest": HEX64_A,
                "policy_decision_digest": HEX64_B,
                "idempotency_fingerprint_sha256": HEX64_C,
                "issued_at_utc": UTC_T0,
                "expires_at_utc": UTC_T1,
                "issuer_key_id": "key-policy-1",
                "signature_hex": HEX128_SIG,
                "immutable": True,
            },
            "consumption_event": {
                "event_id": "evt-001",
                "authz_id": "authz-001",
                "consumed_at_utc": UTC_NOW,
                "consumer_id": "dispatcher-01",
                "dispatch_attempt_seq": 1,
                "outcome": "DISPATCHED",
            },
        },
        "LPCommitRecord": {
            "lp_tx_id": "lp-tx-001",
            "control_commit_seq": 1024,
            "policy_decision_digest": HEX64_A,
            "action_request_digest": HEX64_B,
            "dispatch_authz_digest": HEX64_C,
        },
        "AuditStateClassification": {
            "state": "TOMBSTONE",
            "precedence_rank": 6,
            "reason_code": "AUDIT_TOMBSTONE_DOMINATES_SNAPSHOT",
            "classified_at_utc": UTC_NOW,
            "snapshot_seq": 10,
            "tombstone_seq": 12,
        },
    }


# =============================================================================
# G4 (10/10 PASS): Meta-validação Draft 2020-12 + adicionalProperties + Pos/Neg
# =============================================================================


def _assert_all_object_nodes_closed(node: Any, path: str = "$") -> None:
    if isinstance(node, Mapping):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, (
                f"Objeto em {path} deve declarar additionalProperties=False."
            )
        for key, value in node.items():
            if key in ("if", "then", "else"):
                continue
            _assert_all_object_nodes_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_all_object_nodes_closed(item, f"{path}[{idx}]")


def test_g4_catalog_contains_exact_10_closed_draft_2020_12_schemas() -> None:
    names = list_aema_schema_names()
    assert len(names) == 10
    assert set(names) == set(AEMA_P30_SCHEMA_FILENAMES.keys())
    for name in names:
        schema = get_aema_schema(name)
        assert schema["$schema"] == JSON_SCHEMA_DRAFT_2020_12
        assert schema["$id"].endswith(f"/{AEMA_P30_SCHEMA_FILENAMES[name]}")
        Draft202012Validator.check_schema(schema)
        _assert_all_object_nodes_closed(schema, path=name)


@pytest.mark.parametrize("schema_name", list(AEMA_P30_SCHEMAS.keys()))
def test_g4_all_10_schemas_positive_and_negative_vectors(schema_name: str) -> None:
    positives = _build_positive_instances_for_all_10_schemas()
    valid_instance = positives[schema_name]

    # Positivo: deve validar sem erro
    validate_aema_schema(schema_name, valid_instance)

    # Negativo 1: campo extra rejeitado por additionalProperties: false
    with_extra = copy.deepcopy(valid_instance)
    with_extra["unexpected_extra_field"] = "forbidden"
    with pytest.raises(ValidationError):
        validate_aema_schema(schema_name, with_extra)

    # Negativo 2: remoção de campo obrigatório
    missing_required = copy.deepcopy(valid_instance)
    first_required = AEMA_P30_SCHEMAS[schema_name]["required"][0]
    del missing_required[first_required]
    with pytest.raises(ValidationError):
        validate_aema_schema(schema_name, missing_required)


def test_g4_key_registry_snapshot_revoked_requires_reason_and_timestamp() -> None:
    payload = _build_positive_instances_for_all_10_schemas()["KeyRegistrySnapshot"]
    del payload["entries"][1]["revocation_reason"]
    with pytest.raises(ValidationError):
        validate_aema_schema("KeyRegistrySnapshot", payload)


# =============================================================================
# T31.10.1: StrictJSON -> JCS (RFC 8785) -> O0-I15 (P_r, F(r), TransformationCorrectness)
# =============================================================================


def test_t31_10_1_nfd_vs_nfc_produces_identical_idempotency_fingerprint() -> None:
    raw_nfd = (
        '{"authenticated_tenant_id":"tenant-01","subject_id":"usu\\u0061rio-cafe\\u0301",'
        '"action_type":"pay","target_ref":"dest-1",'
        '"authorized_arguments":{"nota":"cafe\\u0301","z":1,"a":-0.0},'
        '"execution_arguments":{"nota":"cafe\\u0301","a":0,"z":1},'
        '"transformation_ref":"txf://norm/v1","adapter_id":"adp-1","adapter_version":"1.0.0"}'
    )
    raw_nfc = (
        '{"authenticated_tenant_id":"tenant-01","subject_id":"usu\\u0061rio-caf\\u00e9",'
        '"action_type":"pay","target_ref":"dest-1",'
        '"authorized_arguments":{"a":0,"nota":"caf\\u00e9","z":1},'
        '"execution_arguments":{"z":1,"nota":"caf\\u00e9","a":0},'
        '"transformation_ref":"txf://norm/v1","adapter_id":"adp-1","adapter_version":"1.0.0"}'
    )

    parsed_nfd = strict_json_loads_aema(raw_nfd)
    parsed_nfc = strict_json_loads_aema(raw_nfc)

    pr_nfd = build_idempotency_payload_pr(**parsed_nfd)
    pr_nfc = build_idempotency_payload_pr(**parsed_nfc)

    fp_nfd = compute_idempotency_fingerprint(pr_nfd)
    fp_nfc = compute_idempotency_fingerprint(pr_nfc)

    assert len(fp_nfd) == 64
    assert fp_nfd == fp_nfc
    assert jcs_canonicalize_aema({"b": -0.0, "a": 1}) == b'{"a":1,"b":0}'


@pytest.mark.parametrize(
    "bad_json",
    [
        '{"a":1,"a":2}',
        '{"cafe\\u0301":1,"caf\\u00e9":2}',
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
        '{"a":"x\\u0000y"}',
        '{"a":"x\x00y"}',
        '{"a":"\ud800"}',
    ],
)
def test_t31_10_1_strict_json_deterministic_rejections(bad_json: str) -> None:
    with pytest.raises(AemaStrictJsonError):
        strict_json_loads_aema(bad_json)


def test_t31_10_1_strict_json_enforces_max_depth_and_max_bytes() -> None:
    deep = "[" * 33 + "0" + "]" * 33
    with pytest.raises(AemaStrictJsonError) as exc_depth:
        strict_json_loads_aema(deep)
    assert exc_depth.value.reason_code == "MAX_DEPTH_EXCEEDED"

    # Profundidade exatamente 32 deve passar
    exact_32 = "[" * 32 + "0" + "]" * 32
    assert isinstance(strict_json_loads_aema(exact_32), list)

    oversized = '{"k":"' + ("x" * 1_048_576) + '"}'
    with pytest.raises(AemaStrictJsonError) as exc_bytes:
        strict_json_loads_aema(oversized)
    assert exc_bytes.value.reason_code == "MAX_BYTES_EXCEEDED"


def test_t31_10_1_transformation_correctness_positive_and_negative() -> None:
    artifact = b"def transform(args): return {'cents': args['brl'] * 100}"
    artifact_sha256 = hashlib.sha256(artifact).hexdigest()

    allowlist = [
        AuthorizedTransformation(
            transformation_ref="txf://brl-cents",
            transformation_version="1.4.2",
            transformation_sha256=artifact_sha256,
            status=TransformationStatus.ACTIVE,
            allowlist_version="allowlist-2026.12",
        )
    ]
    decision = TransformationDecision(
        allowlist_version="allowlist-2026.12",
        required_transformation_range=">=1.2.0 <2.0.0",
    )
    request = TransformationRequest(
        transformation_ref="txf://brl-cents",
        authorized_arguments={"brl": 25},
        execution_arguments={"cents": 2500},
    )

    def _resolver(transformation_ref: str) -> bytes | None:
        return artifact if transformation_ref == "txf://brl-cents" else None

    def _applier(
        transformation_ref: str,
        authorized_arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        del transformation_ref
        return {"cents": int(authorized_arguments["brl"]) * 100}

    ok = verify_transformation_correctness(request, decision, allowlist, _resolver, _applier)
    assert ok.verdict == Verdict.ACCEPT
    assert ok.error_class == ErrorClass.NONE
    assert ok.internal_fault is False

    # Negativo 1: SHA-256 divergente
    tampered_res = verify_transformation_correctness(
        request,
        decision,
        allowlist,
        lambda _ref: b"tampered",
        _applier,
    )
    assert tampered_res.verdict == Verdict.REJECT
    assert tampered_res.reason_code == "TRANSFORMATION_SHA256_MISMATCH"
    assert tampered_res.error_class == ErrorClass.DETERMINISTIC_INPUT_VIOLATION

    # Negativo 2: SemVer incompatível
    bad_semver = verify_transformation_correctness(
        request,
        TransformationDecision("allowlist-2026.12", ">=2.0.0"),
        allowlist,
        _resolver,
        _applier,
    )
    assert bad_semver.verdict == Verdict.REJECT
    assert bad_semver.reason_code == "TRANSFORMATION_SEMVER_INCOMPATIBLE"

    # Negativo 3: allowlist_version divergente
    bad_ver = verify_transformation_correctness(
        request,
        TransformationDecision("allowlist-2026.11", "^1.0.0"),
        allowlist,
        _resolver,
        _applier,
    )
    assert bad_ver.verdict == Verdict.REJECT
    assert bad_ver.reason_code == "ALLOWLIST_VERSION_MISMATCH"

    # Negativo 4: ApplyTransform != execution_arguments
    bad_exec = verify_transformation_correctness(
        request,
        decision,
        allowlist,
        _resolver,
        lambda _ref, _args: {"cents": 9999},
    )
    assert bad_exec.verdict == Verdict.REJECT
    assert bad_exec.reason_code == "EXECUTION_ARGUMENTS_MISMATCH"

    assert semver_satisfies("1.4.2", "^1.2.0") is True
    assert semver_satisfies("1.4.2", "~1.4.0") is True
    assert semver_satisfies("1.5.0", "~1.4.0") is False


# =============================================================================
# T31.10.2: HKDF-SHA256 + HMAC Handshake + ML-KEM-768 FIPS 203
# =============================================================================


def test_t31_10_2_hkdf_sha256_and_handshake_confirm_tags() -> None:
    """Valida derivação RFC 5869 HKDF-SHA256 e tags HMAC em tempo constante.

    Nota criptográfica: para `IKM = b"\\x11" * 32`, `salt = b"\\x22" * 32` e
    `info = b"aema/hs-c2s/v1"`, o valor normativo RFC 5869 de `K_c2s` (verificado
    independentemente por `HMAC-SHA256(salt, IKM)` seguido de `HMAC-SHA256(PRK, info || 0x01)`)
    é `71576ef8dafed9fb911a6484302958876c81c3b2bddaa4d2d0cfbc274d1824b8`.
    """
    ikm = b"\x11" * 32
    salt = b"\x22" * 32
    keys = derive_handshake_keys(ikm, salt)

    # Referência independente RFC 5869 (Extract + Expand)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    expected_k_c2s = hmac.new(prk, b"aema/hs-c2s/v1\x01", hashlib.sha256).digest()
    expected_k_s2c = hmac.new(prk, b"aema/hs-s2c/v1\x01", hashlib.sha256).digest()

    assert len(keys.k_c2s) == 32
    assert len(keys.k_s2c) == 32
    assert keys.k_c2s == expected_k_c2s
    assert keys.k_c2s.hex() == "71576ef8dafed9fb911a6484302958876c81c3b2bddaa4d2d0cfbc274d1824b8"
    assert keys.k_s2c == expected_k_s2c
    assert keys.k_s2c != keys.k_c2s

    session_nonce_hex = "33" * 32
    t_unsigned = {
        "session_id": "sess-t31-10-2",
        "protocol_version": "1.0.0",
        "m1_digest": HEX64_A,
    }
    tags = compute_handshake_confirm_tags(keys, session_nonce_hex, t_unsigned)

    assert len(tags.confirm_init_hex) == 64
    assert len(tags.confirm_resp_hex) == 64
    assert tags.confirm_init_hex != tags.confirm_resp_hex

    # Verificação positiva via hmac.compare_digest
    assert verify_handshake_confirm_tag(tags.confirm_init_hex, tags.confirm_init_hex) is True
    assert verify_handshake_confirm_tag(tags.confirm_resp_hex, tags.confirm_resp_hex) is True

    # Adulteração de 1 bit no primeiro byte deve falhar fechado
    raw_init = bytearray(bytes.fromhex(tags.confirm_init_hex))
    raw_init[0] ^= 0x01
    tampered_hex = raw_init.hex()
    assert verify_handshake_confirm_tag(tags.confirm_init_hex, tampered_hex) is False


def test_t31_10_2_mlkem_fips203_structural_lengths() -> None:
    validate_mlkem_fips203_lengths(
        b"\x01" * MLKEM_768_PUBLIC_KEY_BYTES,
        b"\x02" * MLKEM_768_CIPHERTEXT_BYTES,
    )
    with pytest.raises(AemaP30Error) as exc_pk:
        validate_mlkem_fips203_lengths(b"\x01" * 1183, b"\x02" * 1088)
    assert exc_pk.value.reason_code == "INVALID_MLKEM_PK_LENGTH"

    with pytest.raises(AemaP30Error) as exc_ct:
        validate_mlkem_fips203_lengths(b"\x01" * 1184, b"\x02" * 1089)
    assert exc_ct.value.reason_code == "INVALID_MLKEM_CT_LENGTH"


# =============================================================================
# T31.10.3: Tabela Verdade Total O0-I17 (10/10 PASS + Precedência Estrita)
# =============================================================================


@pytest.mark.parametrize(
    ("case_name", "signals", "expected_state", "expected_rank"),
    [
        (
            "row01_corrupt_overrides_all",
            AuditStateSignals(
                integrity_corrupt=True,
                storage_unavailable=True,
                history_incomplete=True,
                restore_pending=True,
                state_inconsistent=True,
                has_tombstone=True,
                has_snapshot=True,
                tombstone_seq=10,
                snapshot_seq=5,
            ),
            AuditState.CORRUPT,
            1,
        ),
        (
            "row02_unavailable_overrides_lower",
            AuditStateSignals(
                storage_unavailable=True,
                history_incomplete=True,
                restore_pending=True,
                state_inconsistent=True,
                has_snapshot=True,
                snapshot_seq=5,
            ),
            AuditState.UNAVAILABLE,
            2,
        ),
        (
            "row03_history_incomplete",
            AuditStateSignals(
                history_incomplete=True,
                restore_pending=True,
                state_inconsistent=True,
                has_snapshot=True,
                snapshot_seq=5,
            ),
            AuditState.HISTORY_INCOMPLETE,
            3,
        ),
        (
            "row04_restore_pending",
            AuditStateSignals(
                restore_pending=True,
                state_inconsistent=True,
                has_snapshot=True,
                snapshot_seq=5,
            ),
            AuditState.RESTORE_PENDING,
            4,
        ),
        (
            "row05_inconsistent",
            AuditStateSignals(
                state_inconsistent=True,
                has_tombstone=True,
                has_snapshot=True,
                tombstone_seq=10,
                snapshot_seq=10,
            ),
            AuditState.INCONSISTENT,
            5,
        ),
        (
            "row06_tombstone_only",
            AuditStateSignals(has_tombstone=True, tombstone_seq=7),
            AuditState.TOMBSTONE,
            6,
        ),
        (
            "row07_tombstone_eq_snapshot_seq",
            AuditStateSignals(
                has_tombstone=True,
                has_snapshot=True,
                tombstone_seq=15,
                snapshot_seq=15,
            ),
            AuditState.TOMBSTONE,
            6,
        ),
        (
            "row08_tombstone_gt_snapshot_seq",
            AuditStateSignals(
                has_tombstone=True,
                has_snapshot=True,
                tombstone_seq=20,
                snapshot_seq=15,
            ),
            AuditState.TOMBSTONE,
            6,
        ),
        (
            "row09_snapshot_supersedes_tombstone_or_full_only",
            AuditStateSignals(
                has_tombstone=True,
                has_snapshot=True,
                tombstone_seq=10,
                snapshot_seq=15,
            ),
            AuditState.FULL,
            6,
        ),
        (
            "row10_absent",
            AuditStateSignals(),
            AuditState.ABSENT,
            6,
        ),
    ],
)
def test_t31_10_3_o0_i17_total_truth_table_10_of_10(
    case_name: str,
    signals: AuditStateSignals,
    expected_state: AuditState,
    expected_rank: int,
) -> None:
    res = classify_audit_state(signals)
    assert res.state == expected_state, f"Falha no caso {case_name}: {res}"
    assert res.precedence_rank == expected_rank


def test_t31_10_3_o0_i17_snapshot_only_is_full_and_missing_seq_fails_closed() -> None:
    full_only = classify_audit_state(AuditStateSignals(has_snapshot=True, snapshot_seq=42))
    assert full_only.state == AuditState.FULL
    assert full_only.precedence_rank == 6

    missing_seq = classify_audit_state(AuditStateSignals(has_tombstone=True, has_snapshot=True))
    assert missing_seq.state == AuditState.INCONSISTENT
    assert missing_seq.precedence_rank == 5


# =============================================================================
# ClassifyVerdict, ValidateClassifyInputs e VerifyIrrelevanceProof (V45-01–V45-05)
# =============================================================================


def test_validate_classify_inputs_rejects_malformed_inputs() -> None:
    valid_check = CheckInput(
        check_id="c1",
        result=TriBool.TRUE,
        evidence_required=True,
        evidence_status=EvidenceStatus.VALID,
        evidence_ref="ev-1",
    )

    # checks nulo ou vazio
    bad_checks_cases: tuple[list[CheckInput] | None, ...] = (None, [])
    for bad_checks in bad_checks_cases:
        res = validate_classify_inputs(bad_checks, HistoricalEvidence.PROVEN, {})
        assert res is not None
        assert res.verdict == Verdict.REJECT
        assert res.reason_code == "MALFORMED_INPUT"
        assert res.error_class == ErrorClass.DETERMINISTIC_INPUT_VIOLATION
        assert res.internal_fault is False

    # checks duplicados
    dup = validate_classify_inputs([valid_check, valid_check], HistoricalEvidence.PROVEN, {})
    assert dup is not None and dup.verdict == Verdict.REJECT

    # evidence_required não booleano estrito (int 1 em vez de bool True)
    non_bool_check = CheckInput(
        check_id="c1",
        result=TriBool.TRUE,
        evidence_required=1,  # type: ignore[arg-type]
        evidence_status=EvidenceStatus.VALID,
        evidence_ref="ev-1",
    )
    nb = validate_classify_inputs([non_bool_check], HistoricalEvidence.PROVEN, {})
    assert nb is not None and nb.verdict == Verdict.REJECT

    # historical_status inválido
    bad_hist = validate_classify_inputs([valid_check], "INVALID_HIST", {})
    assert bad_hist is not None and bad_hist.verdict == Verdict.REJECT

    # validation_results nulo ou com chave extra
    null_vr = validate_classify_inputs([valid_check], HistoricalEvidence.PROVEN, None)
    assert null_vr is not None and null_vr.verdict == Verdict.REJECT

    extra_vr = validate_classify_inputs(
        [valid_check],
        HistoricalEvidence.PROVEN,
        {"c1": _all_true_evidence(), "extra-key": _all_true_evidence()},
    )
    assert extra_vr is not None and extra_vr.verdict == Verdict.REJECT


@pytest.mark.parametrize("evidence_required", [True, False])
@pytest.mark.parametrize(
    "field_name",
    [
        "resolved",
        "content_hash_matched",
        "bound_to_check_id",
        "issuer_authorized",
        "signature_valid",
        "not_expired",
    ],
)
def test_classify_verdict_evidence_symmetry_all_6_fields(
    evidence_required: bool,
    field_name: str,
) -> None:
    check = CheckInput(
        check_id="chk-sym",
        result=TriBool.TRUE,
        evidence_required=evidence_required,
        evidence_status=EvidenceStatus.VALID,
        evidence_ref="ev-sym-1",
    )

    # Campo FALSE -> failed_checks -> REJECT
    kwargs_false: dict[str, TriBool] = {
        "resolved": TriBool.TRUE,
        "content_hash_matched": TriBool.TRUE,
        "bound_to_check_id": TriBool.TRUE,
        "issuer_authorized": TriBool.TRUE,
        "signature_valid": TriBool.TRUE,
        "not_expired": TriBool.TRUE,
        field_name: TriBool.FALSE,
    }
    res_false = classify_verdict(
        [check],
        HistoricalEvidence.PROVEN,
        {"chk-sym": EvidenceValidationResult(**kwargs_false)},
    )
    assert res_false.verdict == Verdict.REJECT
    assert res_false.failed_checks == ("chk-sym",)
    assert res_false.unavailable_checks == ()
    assert res_false.error_class == ErrorClass.DETERMINISTIC_INPUT_VIOLATION
    assert res_false.internal_fault is False

    # Campo UNAVAILABLE -> unavailable_checks -> BLOCKED
    kwargs_unavail = dict(kwargs_false)
    kwargs_unavail[field_name] = TriBool.UNAVAILABLE
    res_unavail = classify_verdict(
        [check],
        HistoricalEvidence.PROVEN,
        {"chk-sym": EvidenceValidationResult(**kwargs_unavail)},
    )
    assert res_unavail.verdict == Verdict.BLOCKED
    assert res_unavail.failed_checks == ()
    assert res_unavail.unavailable_checks == ("chk-sym",)
    assert res_unavail.error_class == ErrorClass.DEPENDENCY_UNAVAILABLE_NON_INFRA
    assert res_unavail.internal_fault is False


def test_classify_verdict_optional_invalid_or_missing_is_rejected() -> None:
    for bad_status in (EvidenceStatus.INVALID, EvidenceStatus.MISSING):
        check = CheckInput(
            check_id="chk-opt",
            result=TriBool.TRUE,
            evidence_required=False,
            evidence_status=bad_status,
        )
        res = classify_verdict([check], HistoricalEvidence.NOT_REQUIRED, {})
        assert res.verdict == Verdict.REJECT
        assert res.reason_code == "INVALID_OPTIONAL_STATE"
        assert res.error_class == ErrorClass.DETERMINISTIC_INPUT_VIOLATION
        assert res.internal_fault is False
        assert res.failed_checks == ("chk-opt",)


def test_verify_irrelevance_proof_exempts_optional_evidence_but_never_unavailable_result() -> None:
    proof = _sample_irrelevance_proof(check_id="chk-opt-1")
    snapshot = _sample_key_snapshot()

    def _resolver(proof_ref: str) -> ProofResolutionResult:
        if proof_ref == HEX64_A:
            return ProofResolutionResult(status=ProofResolutionStatus.FOUND, proof=proof)
        return ProofResolutionResult(status=ProofResolutionStatus.MISSING)

    def _verifier(proof: Mapping[str, Any], key_entry: KeyRegistryEntry) -> Verdict:
        del proof, key_entry
        return Verdict.ACCEPT

    # Caso 1: result=TRUE, evidence_required=False, evidence_status=UNAVAILABLE + prova válida -> ACCEPT
    chk_ok = CheckInput(
        check_id="chk-opt-1",
        result=TriBool.TRUE,
        evidence_required=False,
        evidence_status=EvidenceStatus.UNAVAILABLE,
        irrelevance_proof_ref=HEX64_A,
    )
    res_ok = classify_verdict(
        [chk_ok],
        HistoricalEvidence.PROVEN,
        {},
        now_utc=UTC_NOW,
        snapshot=snapshot,
        proof_resolver=_resolver,
        sig_verifier=_verifier,
    )
    assert res_ok.verdict == Verdict.ACCEPT
    assert res_ok.error_class == ErrorClass.NONE
    assert res_ok.internal_fault is False

    # Caso 2: result=UNAVAILABLE NUNCA é isentado mesmo com prova válida -> BLOCKED
    chk_result_unavail = CheckInput(
        check_id="chk-opt-1",
        result=TriBool.UNAVAILABLE,
        evidence_required=False,
        evidence_status=EvidenceStatus.UNAVAILABLE,
        irrelevance_proof_ref=HEX64_A,
    )
    res_blocked = classify_verdict(
        [chk_result_unavail],
        HistoricalEvidence.PROVEN,
        {},
        now_utc=UTC_NOW,
        snapshot=snapshot,
        proof_resolver=_resolver,
        sig_verifier=_verifier,
    )
    assert res_blocked.verdict == Verdict.BLOCKED
    assert res_blocked.unavailable_checks == ("chk-opt-1",)
    assert res_blocked.failed_checks == ()

    # Caso 3: prova sem permissão IRRELEVANCE_ATTESTER -> REJECT
    no_perm_snapshot = _sample_key_snapshot(permissions=(KeyPermission.AUDIT_SIGNER,))
    proof_denied = verify_irrelevance_proof(
        HEX64_A,
        chk_ok,
        UTC_NOW,
        no_perm_snapshot,
        _resolver,
        _verifier,
    )
    assert proof_denied.verdict == Verdict.REJECT
    assert proof_denied.reason_code == "ISSUER_MISSING_IRRELEVANCE_ATTESTER_PERMISSION"

    # Caso 4: erro interno no resolver -> BLOCKED com UNKNOWN_OR_INTERNAL_ERROR e internal_fault=True
    def _boom_resolver(proof_ref: str) -> ProofResolutionResult:
        del proof_ref
        raise RuntimeError("falha inesperada no storage de provas")

    res_internal = classify_verdict(
        [chk_ok],
        HistoricalEvidence.PROVEN,
        {},
        now_utc=UTC_NOW,
        snapshot=snapshot,
        proof_resolver=_boom_resolver,
        sig_verifier=_verifier,
    )
    assert res_internal.verdict == Verdict.BLOCKED
    assert res_internal.error_class == ErrorClass.UNKNOWN_OR_INTERNAL_ERROR
    assert res_internal.internal_fault is True


def test_classify_verdict_mutual_exclusivity_and_inconclusive_semantics() -> None:
    # Mesmo check com result=UNAVAILABLE e evidence_status=MISSING -> aparece APENAS em failed_checks
    chk_both = CheckInput(
        check_id="chk-b",
        result=TriBool.UNAVAILABLE,
        evidence_required=True,
        evidence_status=EvidenceStatus.MISSING,
    )
    chk_unavail = CheckInput(
        check_id="chk-a",
        result=TriBool.UNAVAILABLE,
        evidence_required=False,
        evidence_status=EvidenceStatus.NOT_REQUIRED,
    )
    res_excl = classify_verdict([chk_both, chk_unavail], HistoricalEvidence.PROVEN, {})
    assert res_excl.verdict == Verdict.REJECT
    assert res_excl.failed_checks == ("chk-b",)
    assert res_excl.unavailable_checks == ("chk-a",)
    assert set(res_excl.failed_checks).isdisjoint(set(res_excl.unavailable_checks))

    # INCONCLUSIVE <=> error_class == NONE and internal_fault == False and historical_status == INSUFFICIENT
    chk_pass = CheckInput(
        check_id="chk-ok",
        result=TriBool.TRUE,
        evidence_required=True,
        evidence_status=EvidenceStatus.VALID,
        evidence_ref="ev-ok",
    )
    res_inc = classify_verdict(
        [chk_pass],
        HistoricalEvidence.INSUFFICIENT,
        {"chk-ok": _all_true_evidence()},
    )
    assert res_inc.verdict == Verdict.INCONCLUSIVE
    assert res_inc.error_class == ErrorClass.NONE
    assert res_inc.internal_fault is False


def test_classify_verdict_fail_closed_under_python_optimize_f01(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão F0.1 / python3 -O: classify_verdict falha explicitamente em None ou tipo inválido."""
    import arkhe_runtime.aema_p30_primitives as primitives_mod

    chk_opt = CheckInput(
        check_id="chk-opt-f01",
        result=TriBool.TRUE,
        evidence_required=False,
        evidence_status=EvidenceStatus.NOT_REQUIRED,
    )

    # Caminho normal: validate_classify_inputs rejeita entradas None ou tipo inválido.
    for bad_checks, bad_hist, bad_results in (
        (None, HistoricalEvidence.PROVEN, {}),
        ([chk_opt], HistoricalEvidence.PROVEN, None),
        ([chk_opt], "PROVEN", {}),
    ):
        res = classify_verdict(bad_checks, bad_hist, bad_results)
        assert res.verdict == Verdict.REJECT
        assert res.reason_code == "MALFORMED_INPUT"
        assert res.error_class == ErrorClass.DETERMINISTIC_INPUT_VIOLATION

    # Defesa em profundidade sob python3 -O: mesmo se validate_classify_inputs retornar None,
    # as guardas explícitas (sem ast.Assert) devem falhar de forma fail-closed.
    monkeypatch.setattr(primitives_mod, "validate_classify_inputs", lambda *args, **kwargs: None)

    with pytest.raises(ValueError, match="checks"):
        classify_verdict(None, HistoricalEvidence.PROVEN, {})

    with pytest.raises(ValueError, match="validation_results"):
        classify_verdict([chk_opt], HistoricalEvidence.PROVEN, None)

    with pytest.raises(TypeError, match="historical_status"):
        classify_verdict([chk_opt], "PROVEN", {})
