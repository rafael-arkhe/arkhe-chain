from dataclasses import replace

import pytest
from arkhe_attestation import (
    AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
    ACAL_PROVENANCE_HARDWARE_ATTESTED,
    ACAL_PROVENANCE_IN_MEMORY_SIMULATION,
    RFC0002_VERIFICATION_RECORD_V2_SCHEMA,
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    Attestation,
    SignedAttestation,
    VerificationRecordV2,
    evaluate,
    evaluate_signed,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from arkhe_attestation.contract import AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED

VALID_ACAL_DIGEST = "blake3:" + ("ab" * 32)
TAMPERED_ACAL_DIGEST = "blake3:" + ("cd" * 32)


def _make_base_attestation(**overrides) -> Attestation:
    artifact_hash = overrides.pop("artifact_hash", "a" * 64)
    base = Attestation(
        name="acal-e2e-gate",
        item_count=4,
        falsifier_count=4,
        status="verified",
        artifact_hash=artifact_hash,
        tree_commit="b" * 40,
        counterexamples_executed=16,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
        record_hash="",
        **overrides,
    )
    return replace(base, record_hash=base.compute_digest())


def test_v1_attestation_retrocompatibility() -> None:
    """
    Atestações v1 sem campos ACAL preservam o layout canônico de 9 chaves
    e continuam passando em `evaluate` e `evaluate_signed`.
    """
    att_v1 = _make_base_attestation()
    rfc_dict = att_v1.to_rfc0002_record()
    assert set(rfc_dict.keys()) == {
        "name",
        "item_count",
        "falsifier_count",
        "status",
        "artifact_hash",
        "tree_commit",
        "counterexamples_executed",
        "counterexamples_survived",
        "counterexamples_equivalent",
    }
    assert "schema_version" not in rfc_dict
    assert "acal_digest" not in rfc_dict

    v2_without_acal = VerificationRecordV2(
        name=att_v1.name,
        item_count=att_v1.item_count,
        falsifier_count=att_v1.falsifier_count,
        status=att_v1.status,
        artifact_hash=att_v1.artifact_hash,
        tree_commit=att_v1.tree_commit,
        counterexamples_executed=att_v1.counterexamples_executed,
        counterexamples_survived=att_v1.counterexamples_survived,
        counterexamples_equivalent=att_v1.counterexamples_equivalent,
    )
    assert v2_without_acal.to_rfc0002_dict() == rfc_dict

    ed_pk, ed_sk = generate_ed25519_keypair()
    signed_v1 = SignedAttestation.sign(att_v1, SIG_ALG_ED25519, ed_pk, ed_sk)
    assert evaluate_signed(signed_v1, trusted_keys=[ed_pk]).allowed is True
    assert evaluate(signed_v1, trusted_keys=[ed_pk]).allowed is True

    att_v1_roundtrip = Attestation.from_canonical_cbor(att_v1.to_canonical_cbor())
    assert att_v1_roundtrip.acal_digest is None
    assert att_v1_roundtrip.acal_tau_status is None
    assert att_v1_roundtrip.acal_provenance is None
    assert att_v1_roundtrip.compute_digest() == att_v1.record_hash


@pytest.mark.parametrize(
    ("acal_provenance", "acal_digest"),
    [
        (None, None),
        (ACAL_PROVENANCE_IN_MEMORY_SIMULATION, None),
        (ACAL_PROVENANCE_IN_MEMORY_SIMULATION, VALID_ACAL_DIGEST),
        (ACAL_PROVENANCE_HARDWARE_ATTESTED, None),
        (ACAL_PROVENANCE_HARDWARE_ATTESTED, ""),
        (ACAL_PROVENANCE_HARDWARE_ATTESTED, "blake3:1234"),
        (ACAL_PROVENANCE_HARDWARE_ATTESTED, "blake3:" + ("00" * 32)),
        (ACAL_PROVENANCE_HARDWARE_ATTESTED, "blake3:" + ("zz" * 32)),
        ("unknown_provenance", VALID_ACAL_DIGEST),
    ],
)
def test_rejects_acal_confirmado_without_hardware_attestation_digest(
    acal_provenance: str | None,
    acal_digest: str | None,
) -> None:
    """
    Qualquer atestação com `acal_tau_status="CONFIRMADO"` sem
    `acal_provenance="hardware_attested"` e `acal_digest` válido de 32 bytes
    não nulos deve ser rejeitada em modo fail-closed.
    """
    pq_pk, pq_sk = generate_mldsa65_keypair()
    invalid_att = _make_base_attestation(
        acal_tau_status="CONFIRMADO",
        acal_provenance=acal_provenance,
        acal_digest=acal_digest,
    )
    signed_invalid = SignedAttestation.sign(invalid_att, SIG_ALG_MLDSA65, pq_pk, pq_sk)

    decision_signed = evaluate_signed(signed_invalid, trusted_keys=[pq_pk])
    assert decision_signed.allowed is False
    assert "FAIL_CLOSED" in decision_signed.reason

    decision_eval = evaluate(signed_invalid, trusted_keys=[pq_pk])
    assert decision_eval.allowed is False
    assert "FAIL_CLOSED" in decision_eval.reason

    # Caminho positivo: CONFIRMADO + hardware_attested + acal_digest válido deve passar.
    valid_att = _make_base_attestation(
        acal_tau_status="CONFIRMADO",
        acal_provenance=ACAL_PROVENANCE_HARDWARE_ATTESTED,
        acal_digest=VALID_ACAL_DIGEST,
    )
    v2_dict = valid_att.to_rfc0002_record()
    assert RFC0002_VERIFICATION_RECORD_V2_SCHEMA == "arkhe.verification_record.v2"
    assert v2_dict["schema_version"] == 2
    assert v2_dict["acal_digest"] == VALID_ACAL_DIGEST

    signed_valid = SignedAttestation.sign(valid_att, SIG_ALG_MLDSA65, pq_pk, pq_sk)
    assert evaluate_signed(signed_valid, trusted_keys=[pq_pk]).allowed is True
    assert evaluate(signed_valid, trusted_keys=[pq_pk]).allowed is True

    # Round-trip JSON do envelope assinado preserva os campos ACAL.
    restored = SignedAttestation.from_dict(signed_valid.to_dict())
    assert restored.attestation.acal_digest == VALID_ACAL_DIGEST
    assert restored.attestation.acal_tau_status == "CONFIRMADO"
    assert restored.attestation.acal_provenance == ACAL_PROVENANCE_HARDWARE_ATTESTED
    assert evaluate_signed(restored, trusted_keys=[pq_pk]).allowed is True


@pytest.mark.parametrize("algorithm", [SIG_ALG_MLDSA65, SIG_ALG_ED25519])
def test_rejects_tampered_acal_digest_in_signed_attestation(algorithm: str) -> None:
    """
    Adulterar `acal_digest` após a assinatura ML-DSA-65 ou Ed25519 invalida
    tanto o digest canônico quanto a verificação criptográfica da assinatura.
    """
    if algorithm == SIG_ALG_MLDSA65:
        pk, sk = generate_mldsa65_keypair()
    else:
        pk, sk = generate_ed25519_keypair()

    valid_att = _make_base_attestation(
        acal_tau_status="CONFIRMADO",
        acal_provenance=ACAL_PROVENANCE_HARDWARE_ATTESTED,
        acal_digest=VALID_ACAL_DIGEST,
    )
    signed = SignedAttestation.sign(valid_att, algorithm, pk, sk)
    assert evaluate_signed(signed, trusted_keys=[pk]).allowed is True

    # 1) Adulteração direta de acal_digest mantendo o record_hash original.
    tampered_att_same_hash = replace(valid_att, acal_digest=TAMPERED_ACAL_DIGEST)
    tampered_envelope_same_hash = replace(signed, attestation=tampered_att_same_hash)
    decision_same_hash = evaluate_signed(tampered_envelope_same_hash, trusted_keys=[pk])
    assert decision_same_hash.allowed is False

    # 2) Atacante recalcula record_hash e digest do envelope, mas não possui a chave privada.
    tampered_att_rehashed = replace(
        tampered_att_same_hash,
        record_hash=tampered_att_same_hash.compute_digest(),
    )
    assert tampered_att_rehashed.record_hash != valid_att.record_hash
    tampered_envelope_rehashed = replace(
        signed,
        attestation=tampered_att_rehashed,
        digest=tampered_att_rehashed.record_hash,
    )
    decision_rehashed = evaluate_signed(tampered_envelope_rehashed, trusted_keys=[pk])
    assert decision_rehashed.allowed is False
    assert "assinatura" in decision_rehashed.reason

    # 3) Mesmo cenário usando `Attestation` com assinatura embutida em `evaluate()`.
    sig = valid_att.sign_mldsa65(sk) if algorithm == SIG_ALG_MLDSA65 else valid_att.sign_ed25519(sk)
    embedded_att = replace(
        valid_att,
        signature_algorithm=algorithm,
        signer_public_key=pk,
        signature=sig,
    )
    assert evaluate(embedded_att, trusted_keys=[pk]).allowed is True

    tampered_embedded = replace(embedded_att, acal_digest=TAMPERED_ACAL_DIGEST)
    tampered_embedded = replace(
        tampered_embedded,
        record_hash=tampered_embedded.compute_digest(),
    )
    decision_embedded = evaluate(tampered_embedded, trusted_keys=[pk])
    assert decision_embedded.allowed is False
    assert "assinatura" in decision_embedded.reason


@pytest.mark.parametrize(
    (
        "aaca_epistemic_state",
        "aaca_formal_proof_digest",
        "aaca_formal_proof_property_id",
        "aaca_formal_proof_artifact_hash",
        "artifact_hash",
    ),
    [
        # FORMALLY_VERIFIED sem prova formal
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, None, "AACA-A3-CONVEXITY", "a" * 64, "a" * 64),
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "", "AACA-A3-CONVEXITY", "a" * 64, "a" * 64),
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "1234", "AACA-A3-CONVEXITY", "a" * 64, "a" * 64),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "00" * 32,
            "AACA-A3-CONVEXITY",
            "a" * 64,
            "a" * 64,
        ),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "blake3:" + ("00" * 32),
            "AACA-A3-CONVEXITY",
            "a" * 64,
            "a" * 64,
        ),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "zz" * 32,
            "AACA-A3-CONVEXITY",
            "a" * 64,
            "a" * 64,
        ),
        # FORMALLY_VERIFIED sem property_id ou com property_id não-NFC (NFD)
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "ef" * 32, None, "a" * 64, "a" * 64),
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "ef" * 32, "", "a" * 64, "a" * 64),
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "ef" * 32, "   ", "a" * 64, "a" * 64),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "ef" * 32,
            "AACA-I9-e\u0301",
            "a" * 64,
            "a" * 64,
        ),
        # FORMALLY_VERIFIED sem artifact_hash, zerado ou vinculado a outro artefato
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "ef" * 32, "AACA-A3-CONVEXITY", None, "a" * 64),
        (AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED, "ef" * 32, "AACA-A3-CONVEXITY", "", "a" * 64),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "ef" * 32,
            "AACA-A3-CONVEXITY",
            "c" * 64,
            "a" * 64,
        ),
        (
            AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
            "ef" * 32,
            "AACA-A3-CONVEXITY",
            "0" * 64,
            "0" * 64,
        ),
        # PRODUCTION_CONTAINED sem prova formal, sem property_id, NFD ou artifact_hash zerado
        (AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED, None, None, None, "a" * 64),
        (
            AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED,
            None,
            "AACA-A3-CONVEXITY",
            "a" * 64,
            "a" * 64,
        ),
        (AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED, "ef" * 32, None, "a" * 64, "a" * 64),
        (
            AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED,
            "ef" * 32,
            "AACA-A3-CONVEXITY",
            None,
            "a" * 64,
        ),
        (
            AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED,
            "ef" * 32,
            "AACA-I9-e\u0301",
            "a" * 64,
            "a" * 64,
        ),
        (
            AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED,
            "ef" * 32,
            "AACA-A3-CONVEXITY",
            "0" * 64,
            "0" * 64,
        ),
        # Estado epistêmico desconhecido
        ("UNLISTED_STATE", "ef" * 32, "AACA-A3-CONVEXITY", "a" * 64, "a" * 64),
        # artifact_hash divergente mesmo em estado não-formal
        ("EMPIRICALLY_TESTED", "ef" * 32, "AACA-A3-CONVEXITY", "c" * 64, "a" * 64),
    ],
)
def test_aaca_formally_verified_requires_matching_formal_proof_and_artifact_hash(
    aaca_epistemic_state: str,
    aaca_formal_proof_digest: str | None,
    aaca_formal_proof_property_id: str | None,
    aaca_formal_proof_artifact_hash: str | None,
    artifact_hash: str,
) -> None:
    """
    Atestação AACA com `aaca_epistemic_state` em `AACA_FORMAL_PROOF_REQUIRED_STATES`
    (`FORMALLY_VERIFIED` ou `PRODUCTION_CONTAINED`) sem `aaca_formal_proof_digest`
    64-hex não-zero, sem `aaca_formal_proof_property_id` normalizado em Unicode NFC
    ou sem `aaca_formal_proof_artifact_hash` 64-hex não-zero igual a `att.artifact_hash`
    deve falhar em modo fail-closed tanto em `evaluate_signed` quanto em `evaluate`.
    """
    pq_pk, pq_sk = generate_mldsa65_keypair()
    invalid_att = _make_base_attestation(
        artifact_hash=artifact_hash,
        aaca_epistemic_state=aaca_epistemic_state,
        aaca_formal_proof_digest=aaca_formal_proof_digest,
        aaca_formal_proof_property_id=aaca_formal_proof_property_id,
        aaca_formal_proof_artifact_hash=aaca_formal_proof_artifact_hash,
    )
    signed_invalid = SignedAttestation.sign(invalid_att, SIG_ALG_MLDSA65, pq_pk, pq_sk)

    decision_signed = evaluate_signed(signed_invalid, trusted_keys=[pq_pk])
    assert decision_signed.allowed is False
    assert "FAIL_CLOSED" in decision_signed.reason

    decision_eval = evaluate(signed_invalid, trusted_keys=[pq_pk])
    assert decision_eval.allowed is False
    assert "FAIL_CLOSED" in decision_eval.reason

    # Caminho positivo: FORMALLY_VERIFIED e PRODUCTION_CONTAINED com prova formal 64-hex não-zero
    # vinculada ao mesmo artifact_hash e property_id em Unicode NFC.
    valid_proof_digest = "ef" * 32
    valid_att = _make_base_attestation(
        aaca_epistemic_state=AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED,
        aaca_formal_proof_digest=valid_proof_digest,
        aaca_formal_proof_property_id="AACA-A3-CONVEXITY",
        aaca_formal_proof_artifact_hash="a" * 64,
    )
    v2_dict = valid_att.to_rfc0002_record()
    assert v2_dict["schema_version"] == 2
    assert v2_dict["aaca_epistemic_state"] == AACA_EPISTEMIC_STATE_FORMALLY_VERIFIED
    assert v2_dict["aaca_formal_proof_digest"] == valid_proof_digest
    assert v2_dict["aaca_formal_proof_property_id"] == "AACA-A3-CONVEXITY"
    assert v2_dict["aaca_formal_proof_artifact_hash"] == valid_att.artifact_hash

    signed_valid = SignedAttestation.sign(valid_att, SIG_ALG_MLDSA65, pq_pk, pq_sk)
    assert evaluate_signed(signed_valid, trusted_keys=[pq_pk]).allowed is True
    assert evaluate(signed_valid, trusted_keys=[pq_pk]).allowed is True

    valid_prod_att = _make_base_attestation(
        aaca_epistemic_state=AACA_EPISTEMIC_STATE_PRODUCTION_CONTAINED,
        aaca_formal_proof_digest=valid_proof_digest,
        aaca_formal_proof_property_id="AACA-I9-\u00e9",
        aaca_formal_proof_artifact_hash="a" * 64,
    )
    signed_valid_prod = SignedAttestation.sign(valid_prod_att, SIG_ALG_MLDSA65, pq_pk, pq_sk)
    assert evaluate_signed(signed_valid_prod, trusted_keys=[pq_pk]).allowed is True
    assert evaluate(signed_valid_prod, trusted_keys=[pq_pk]).allowed is True

    # Round-trip CBOR canônico e JSON preservam os campos AACA e o digest.
    cbor_roundtrip = Attestation.from_canonical_cbor(valid_att.to_canonical_cbor())
    assert cbor_roundtrip == valid_att

    restored = SignedAttestation.from_dict(signed_valid.to_dict())
    assert restored.attestation == valid_att
    assert evaluate_signed(restored, trusted_keys=[pq_pk]).allowed is True

    # Adulterar aaca_formal_proof_artifact_hash após assinatura invalida digest e assinatura.
    tampered = replace(valid_att, aaca_formal_proof_artifact_hash="d" * 64)
    assert tampered.compute_digest() != valid_att.record_hash
    tampered_signed = replace(signed_valid, attestation=tampered)
    assert evaluate_signed(tampered_signed, trusted_keys=[pq_pk]).allowed is False
