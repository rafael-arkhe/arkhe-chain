"""Testes ponta a ponta da migração escalonada BN254 -> BLS12-381 -> PQ STARK com co-atestação TEE WAVS/SGX."""

from __future__ import annotations

import json
from pathlib import Path

import arkhe_native
import pytest
from arkhe_attestation.co_attestation import (
    APPROVED,
    CO_ATTESTATION_DOMAIN,
    CO_ATTESTATION_DOMAIN_V2,
    REJECTED_DEPRECATED_PROOF_SCHEME,
    REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST,
    REJECTED_INVALID_PROOF,
    REJECTED_INVALID_TEE_ATTESTATION,
    REJECTED_MISSING_TEE_ATTESTATION,
    ZERO_ACTION_DIGEST,
    ZERO_WORKLOAD_ID,
    CoAttestedProofBundle,
    MultiSchemeProverRelayer,
    ProofSchemeId,
    ProofSchemePolicy,
    ProofSchemeStatus,
    SchemeProofEnvelope,
    TrustedBaseManifest,
    WavsSgxTeeAttestation,
    _sign_tee_attestation,
    derive_co_attestation_report_data_v1,
    derive_co_attestation_report_data_with_domain,
    derive_co_attestation_report_data_with_workload,
)

VECTORS_PATH = Path(__file__).resolve().parent / "fixtures" / "proof_scheme_migration_v1.json"
CROSS_VM_VECTORS_PATH = (
    Path(__file__).resolve().parents[3] / "contracts" / "golden-vectors" / "cross-vm-vectors.json"
)
ENCLAVE_MEASUREMENT = "aa" * 48
ATTESTOR_ID = "wavs-sgx-attestor-1"
ATTESTOR_SECRET = b"arkhe-wavs-sgx-test-secret-key-32b"
WORKLOAD_ID = bytes.fromhex("33" * 32)
VALID_TRUSTED_BASE_MANIFEST = TrustedBaseManifest(
    source_hash="11" * 32,
    binary_hash="22" * 32,
    compiler_version="rustc 1.85.0",
    axioms_manifest_hash="44" * 32,
    enclave_measurement_hex=ENCLAVE_MEASUREMENT,
)


def _decode_prefixed_hex(raw: str) -> bytes:
    return bytes.fromhex(raw.removeprefix("0x"))


def test_deterministic_test_vectors_match_report_data_derivation() -> None:
    """Fase 0: valida vetores determinísticos compartilhados com arkhe-chain e arkhe-tee."""
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert data["domain"] == "ARKHE-TEE-COATTEST-V1"
    assert len(data["vectors"]) == 3

    for vec in data["vectors"]:
        scheme = ProofSchemeId(vec["proof_scheme_id"])
        assert vec["image_id_hex"] and not set(vec["image_id_hex"]) <= {"0"}
        action_digest = bytes.fromhex(vec["action_digest_hex"])
        proof_digest = bytes.fromhex(vec["proof_digest_blake3_hex"])
        rd = derive_co_attestation_report_data_v1(scheme, action_digest, proof_digest)
        assert rd.hex() == vec["expected_tee_report_data_hex"]
        assert rd[32:] == b"\x00" * 32


def test_cross_vm_v2_workload_binding_golden_vectors() -> None:
    """Valida paridade byte-a-byte V2 (SHA-256 + workload_id) com cross-vm-vectors.json."""
    data = json.loads(CROSS_VM_VECTORS_PATH.read_text(encoding="utf-8"))
    vectors = data["proof_scheme_router"]["tee_co_attestation_v2_vectors"]
    assert len(vectors) == 3

    for vec in vectors:
        assert vec["domain"].encode("ascii") == CO_ATTESTATION_DOMAIN_V2
        scheme = ProofSchemeId(vec["scheme_name"])
        action_digest = _decode_prefixed_hex(vec["action_digest_hex"])
        proof_digest = _decode_prefixed_hex(vec["proof_digest_hex"])
        workload_id = _decode_prefixed_hex(vec["workload_id_hex"])
        expected_digest = _decode_prefixed_hex(vec["expected_report_data_digest_sha256"])
        expected_full = _decode_prefixed_hex(vec["expected_report_data_hex"])

        rd = derive_co_attestation_report_data_with_workload(
            scheme, action_digest, proof_digest, workload_id
        )
        assert rd[:32] == expected_digest
        assert rd[32:] == b"\x00" * 32
        assert rd == expected_full

        # Substituição de workload_id deve produzir report_data distinto.
        swapped = derive_co_attestation_report_data_with_workload(
            scheme, action_digest, workload_id, proof_digest
        )
        assert swapped != expected_full


def test_derive_with_domain_rejects_v2_fail_closed() -> None:
    """Impede geração silenciosa de digest BLAKE3 sob rótulo ARKHE-TEE-COATTEST-V2."""
    with pytest.raises(ValueError, match="CO_ATTESTATION_DOMAIN_V2"):
        derive_co_attestation_report_data_with_domain(
            CO_ATTESTATION_DOMAIN_V2,
            ProofSchemeId.BN254_GROTH16,
            b"\x11" * 32,
            b"\x22" * 32,
        )


def test_bn254_immutably_requires_tee_co_attestation() -> None:
    """Restrição: BN254 nunca pode desabilitar requires_tee_co_attestation."""
    with pytest.raises(ValueError, match="requires_tee_co_attestation=True"):
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.BN254_GROTH16,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=1_800_086_400,
            requires_tee_co_attestation=False,
        )


def test_staged_bls12_381_cutover_sunset_and_dual_factor_tee_drill() -> None:
    """Fases 2-4: co-atestação obrigatória, sunset/depreciação e cutover escalonado para BLS12-381 e PQ STARK."""
    now = 1_800_000_000
    sunset = now + 86_400

    relayer = MultiSchemeProverRelayer(
        policies={
            ProofSchemeId.BN254_GROTH16: ProofSchemePolicy(
                scheme_id=ProofSchemeId.BN254_GROTH16,
                status=ProofSchemeStatus.ACTIVE,
                sunset_timestamp=sunset,
                requires_tee_co_attestation=True,
            ),
        },
        pinned_measurements=[ENCLAVE_MEASUREMENT],
        attestor_secrets={ATTESTOR_ID: ATTESTOR_SECRET},
    )
    relayer.bind_model("model-v1-bn254", ProofSchemeId.BN254_GROTH16, now)

    action_digest = bytes.fromhex("55" * 32)
    bn_bundle = relayer.emit_bundle(
        model_id="model-v1-bn254",
        scheme_id=ProofSchemeId.BN254_GROTH16,
        image_id_hex="7b9e4f1a2c8d3e6f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f",
        action_digest=action_digest,
        proof_bytes=b"\x11" * 128,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
        workload_id=WORKLOAD_ID,
        trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
    )

    # 1. Prova BN254 + TEE válida é aprovada antes do sunset.
    assert relayer.verify_bundle(bn_bundle, now) == (True, APPROVED)

    # 2. Submeter apenas ZK (sem TEE) falha fechado com REJECTED_MISSING_TEE_ATTESTATION.
    no_tee = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        workload_id=bn_bundle.workload_id,
        trusted_base_manifest=bn_bundle.trusted_base_manifest,
        envelope=bn_bundle.envelope,
        tee_attestation=None,
    )
    assert relayer.verify_bundle(no_tee, now) == (False, REJECTED_MISSING_TEE_ATTESTATION)

    # 3. Submeter apenas TEE com prova adulterada falha fechado com REJECTED_INVALID_TEE_ATTESTATION.
    tampered_proof = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        workload_id=bn_bundle.workload_id,
        trusted_base_manifest=bn_bundle.trusted_base_manifest,
        envelope=type(bn_bundle.envelope)(
            proof_scheme_id=bn_bundle.envelope.proof_scheme_id,
            image_id_hex=bn_bundle.envelope.image_id_hex,
            proof_bytes=b"\x99" * 128,
            public_inputs_hex=bn_bundle.envelope.public_inputs_hex,
        ),
        tee_attestation=bn_bundle.tee_attestation,
    )
    assert relayer.verify_bundle(tampered_proof, now) == (False, REJECTED_INVALID_TEE_ATTESTATION)

    # 4. Prova vazia falha fechado com REJECTED_INVALID_PROOF.
    empty_proof = CoAttestedProofBundle(
        model_id=bn_bundle.model_id,
        action_digest=bn_bundle.action_digest,
        workload_id=bn_bundle.workload_id,
        trusted_base_manifest=bn_bundle.trusted_base_manifest,
        envelope=type(bn_bundle.envelope)(
            proof_scheme_id=bn_bundle.envelope.proof_scheme_id,
            image_id_hex=bn_bundle.envelope.image_id_hex,
            proof_bytes=b"",
            public_inputs_hex=bn_bundle.envelope.public_inputs_hex,
        ),
        tee_attestation=bn_bundle.tee_attestation,
    )
    assert relayer.verify_bundle(empty_proof, now) == (False, REJECTED_INVALID_PROOF)

    # 5. Atingir sunset_timestamp faz BN254 falhar fechado com REJECTED_DEPRECATED_PROOF_SCHEME.
    assert relayer.verify_bundle(bn_bundle, sunset) == (False, REJECTED_DEPRECATED_PROOF_SCHEME)

    # 6. Fase 4: registra BLS12-381 e PQ STARK ao lado de BN254, migra modelo e deprecia BN254.
    relayer.register_policy(
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=0,
            requires_tee_co_attestation=True,
        )
    )
    relayer.register_policy(
        ProofSchemePolicy(
            scheme_id=ProofSchemeId.PQ_STARK_HASH,
            status=ProofSchemeStatus.ACTIVE,
            sunset_timestamp=0,
            requires_tee_co_attestation=True,
        )
    )
    relayer.bind_model("model-v2-bls12", ProofSchemeId.BLS12_381_GROTH16, now)
    relayer.bind_model("model-v3-pq", ProofSchemeId.PQ_STARK_HASH, now)
    relayer.deprecate_scheme(ProofSchemeId.BN254_GROTH16)

    bls_bundle = relayer.emit_bundle(
        model_id="model-v2-bls12",
        scheme_id=ProofSchemeId.BLS12_381_GROTH16,
        image_id_hex="4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
        action_digest=action_digest,
        proof_bytes=b"\x22" * 192,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
        workload_id=WORKLOAD_ID,
        trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
    )
    pq_bundle = relayer.emit_bundle(
        model_id="model-v3-pq",
        scheme_id=ProofSchemeId.PQ_STARK_HASH,
        image_id_hex="1111111111111111111111111111111111111111111111111111111111111111",
        action_digest=action_digest,
        proof_bytes=b"\x33" * 128,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
        workload_id=WORKLOAD_ID,
        trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
    )

    assert relayer.verify_bundle(bls_bundle, now) == (True, APPROVED)
    assert relayer.verify_bundle(pq_bundle, now) == (True, APPROVED)
    assert relayer.verify_bundle(bn_bundle, now) == (False, REJECTED_DEPRECATED_PROOF_SCHEME)


def test_relayer_v2_rejects_workload_substitution_and_incomplete_trusted_base_manifest() -> None:
    """Relayer V2 vincula workload_id e TrustedBaseManifest e rejeita adulterações fail-closed."""
    assert CO_ATTESTATION_DOMAIN == CO_ATTESTATION_DOMAIN_V2
    assert arkhe_native.CO_ATTESTATION_DOMAIN == CO_ATTESTATION_DOMAIN_V2
    assert VALID_TRUSTED_BASE_MANIFEST.is_complete() is True
    assert len(VALID_TRUSTED_BASE_MANIFEST.digest()) == 32

    now = 1_800_000_000
    relayer = MultiSchemeProverRelayer(
        policies={
            ProofSchemeId.BLS12_381_GROTH16: ProofSchemePolicy(
                scheme_id=ProofSchemeId.BLS12_381_GROTH16,
                status=ProofSchemeStatus.ACTIVE,
                sunset_timestamp=0,
                requires_tee_co_attestation=True,
            ),
        },
        pinned_measurements=[ENCLAVE_MEASUREMENT],
        attestor_secrets={ATTESTOR_ID: ATTESTOR_SECRET},
    )
    relayer.bind_model("model-v2-bls12", ProofSchemeId.BLS12_381_GROTH16, now)

    action_digest = bytes.fromhex("55" * 32)
    bundle = relayer.emit_bundle(
        model_id="model-v2-bls12",
        scheme_id=ProofSchemeId.BLS12_381_GROTH16,
        image_id_hex="4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
        action_digest=action_digest,
        proof_bytes=b"\x22" * 192,
        public_inputs_hex=("01" * 32, "02" * 32),
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
        attestor_id=ATTESTOR_ID,
        issued_at_secs=now,
        workload_id=WORKLOAD_ID,
        trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
    )
    assert bundle.tee_attestation is not None
    expected_v2_rd = derive_co_attestation_report_data_with_workload(
        ProofSchemeId.BLS12_381_GROTH16,
        action_digest,
        bundle.envelope.proof_digest(),
        WORKLOAD_ID,
    )
    assert bundle.tee_attestation.report_data == expected_v2_rd
    assert relayer.verify_bundle(bundle, now) == (True, APPROVED)

    # 1. Substituição de workload_id falha fechado.
    substituted_workload = CoAttestedProofBundle(
        model_id=bundle.model_id,
        action_digest=bundle.action_digest,
        workload_id=bytes.fromhex("99" * 32),
        trusted_base_manifest=bundle.trusted_base_manifest,
        envelope=bundle.envelope,
        tee_attestation=bundle.tee_attestation,
    )
    assert relayer.verify_bundle(substituted_workload, now) == (
        False,
        REJECTED_INVALID_TEE_ATTESTATION,
    )

    # 2. workload_id com tamanho inválido falha fechado em emit_bundle e verify_bundle.
    with pytest.raises(ValueError, match="workload_id"):
        relayer.emit_bundle(
            model_id="model-v2-bls12",
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            image_id_hex="4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
            action_digest=action_digest,
            proof_bytes=b"\x22" * 192,
            public_inputs_hex=("01" * 32,),
            enclave_measurement_hex=ENCLAVE_MEASUREMENT,
            attestor_id=ATTESTOR_ID,
            issued_at_secs=now,
            workload_id=b"\x33" * 16,
            trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
        )
    short_workload = CoAttestedProofBundle(
        model_id=bundle.model_id,
        action_digest=bundle.action_digest,
        workload_id=b"\x33" * 16,
        trusted_base_manifest=bundle.trusted_base_manifest,
        envelope=bundle.envelope,
        tee_attestation=bundle.tee_attestation,
    )
    assert relayer.verify_bundle(short_workload, now) == (
        False,
        REJECTED_INVALID_TEE_ATTESTATION,
    )

    # 3. TrustedBaseManifest incompleto falha fechado com REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST.
    incomplete_manifest = TrustedBaseManifest(
        source_hash="",
        binary_hash="22" * 32,
        compiler_version="rustc 1.85.0",
        axioms_manifest_hash="44" * 32,
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
    )
    assert incomplete_manifest.is_complete() is False
    with pytest.raises(ValueError, match=REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST):
        relayer.emit_bundle(
            model_id="model-v2-bls12",
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            image_id_hex="4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d",
            action_digest=action_digest,
            proof_bytes=b"\x22" * 192,
            public_inputs_hex=("01" * 32,),
            enclave_measurement_hex=ENCLAVE_MEASUREMENT,
            attestor_id=ATTESTOR_ID,
            issued_at_secs=now,
            workload_id=WORKLOAD_ID,
            trusted_base_manifest=incomplete_manifest,
        )
    incomplete_bundle = CoAttestedProofBundle(
        model_id=bundle.model_id,
        action_digest=bundle.action_digest,
        workload_id=bundle.workload_id,
        trusted_base_manifest=incomplete_manifest,
        envelope=bundle.envelope,
        tee_attestation=bundle.tee_attestation,
    )
    assert relayer.verify_bundle(incomplete_bundle, now) == (
        False,
        REJECTED_INCOMPLETE_TRUSTED_BASE_MANIFEST,
    )

    # 4. Divergência de enclave_measurement_hex entre manifesto e atestação TEE falha fechado.
    mismatched_measurement_manifest = TrustedBaseManifest(
        source_hash=VALID_TRUSTED_BASE_MANIFEST.source_hash,
        binary_hash=VALID_TRUSTED_BASE_MANIFEST.binary_hash,
        compiler_version=VALID_TRUSTED_BASE_MANIFEST.compiler_version,
        axioms_manifest_hash=VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
        enclave_measurement_hex="bb" * 48,
    )
    mismatched_bundle = CoAttestedProofBundle(
        model_id=bundle.model_id,
        action_digest=bundle.action_digest,
        workload_id=bundle.workload_id,
        trusted_base_manifest=mismatched_measurement_manifest,
        envelope=bundle.envelope,
        tee_attestation=bundle.tee_attestation,
    )
    assert relayer.verify_bundle(mismatched_bundle, now) == (
        False,
        REJECTED_INVALID_TEE_ATTESTATION,
    )

    # 5. Adulteração de campo do TrustedBaseManifest invalida a assinatura do attestor.
    tampered_manifest = TrustedBaseManifest(
        source_hash="ff" * 32,
        binary_hash=VALID_TRUSTED_BASE_MANIFEST.binary_hash,
        compiler_version=VALID_TRUSTED_BASE_MANIFEST.compiler_version,
        axioms_manifest_hash=VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
        enclave_measurement_hex=ENCLAVE_MEASUREMENT,
    )
    tampered_manifest_bundle = CoAttestedProofBundle(
        model_id=bundle.model_id,
        action_digest=bundle.action_digest,
        workload_id=bundle.workload_id,
        trusted_base_manifest=tampered_manifest,
        envelope=bundle.envelope,
        tee_attestation=bundle.tee_attestation,
    )
    assert relayer.verify_bundle(tampered_manifest_bundle, now) == (
        False,
        REJECTED_INVALID_TEE_ATTESTATION,
    )


def test_verify_co_attestation_binding_parity_and_rejects_zero_digests() -> None:
    """Valida paridade direta com arkhe-tee::verify_co_attestation_binding e rejeição de digests zerados."""
    now = 1_800_000_000
    action_digest = bytes.fromhex("55" * 32)
    proof_bytes = b"\xab" * 192
    image_id_hex = "11" * 32
    proof_digest = arkhe_native.blake3_bytes(proof_bytes)
    manifest_digest = VALID_TRUSTED_BASE_MANIFEST.digest()

    report_data = arkhe_native.derive_co_attestation_report_data_with_manifest(
        ProofSchemeId.BLS12_381_GROTH16.value,
        action_digest,
        proof_digest,
        WORKLOAD_ID,
        manifest_digest,
    )
    assert (
        arkhe_native.verify_co_attestation_binding(
            ProofSchemeId.BLS12_381_GROTH16.value,
            image_id_hex,
            proof_bytes,
            action_digest,
            WORKLOAD_ID,
            report_data,
            VALID_TRUSTED_BASE_MANIFEST.source_hash,
            VALID_TRUSTED_BASE_MANIFEST.binary_hash,
            VALID_TRUSTED_BASE_MANIFEST.compiler_version,
            VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
            VALID_TRUSTED_BASE_MANIFEST.enclave_measurement_hex,
            now,
            ["01" * 32, "02" * 32],
        )
        is True
    )

    # report_data derivado apenas sob ARKHE-TEE-COATTEST-V2 (sem manifesto) deve falhar fechado.
    workload_only_rd = derive_co_attestation_report_data_with_workload(
        ProofSchemeId.BLS12_381_GROTH16,
        action_digest,
        proof_digest,
        WORKLOAD_ID,
    )
    assert (
        arkhe_native.verify_co_attestation_binding(
            ProofSchemeId.BLS12_381_GROTH16.value,
            image_id_hex,
            proof_bytes,
            action_digest,
            WORKLOAD_ID,
            workload_only_rd,
            VALID_TRUSTED_BASE_MANIFEST.source_hash,
            VALID_TRUSTED_BASE_MANIFEST.binary_hash,
            VALID_TRUSTED_BASE_MANIFEST.compiler_version,
            VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
            VALID_TRUSTED_BASE_MANIFEST.enclave_measurement_hex,
            now,
        )
        is False
    )

    # Digests zerados devem falhar com ValueError explícito em verify_co_attestation_binding.
    with pytest.raises(ValueError, match="action_digest"):
        arkhe_native.verify_co_attestation_binding(
            ProofSchemeId.BLS12_381_GROTH16.value,
            image_id_hex,
            proof_bytes,
            b"\x00" * 32,
            WORKLOAD_ID,
            report_data,
            VALID_TRUSTED_BASE_MANIFEST.source_hash,
            VALID_TRUSTED_BASE_MANIFEST.binary_hash,
            VALID_TRUSTED_BASE_MANIFEST.compiler_version,
            VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
            VALID_TRUSTED_BASE_MANIFEST.enclave_measurement_hex,
            now,
        )

    with pytest.raises(ValueError, match="workload_id"):
        arkhe_native.verify_co_attestation_binding(
            ProofSchemeId.BLS12_381_GROTH16.value,
            image_id_hex,
            proof_bytes,
            action_digest,
            b"\x00" * 32,
            report_data,
            VALID_TRUSTED_BASE_MANIFEST.source_hash,
            VALID_TRUSTED_BASE_MANIFEST.binary_hash,
            VALID_TRUSTED_BASE_MANIFEST.compiler_version,
            VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
            VALID_TRUSTED_BASE_MANIFEST.enclave_measurement_hex,
            now,
        )

    with pytest.raises(ValueError, match="image_id"):
        arkhe_native.verify_co_attestation_binding(
            ProofSchemeId.BLS12_381_GROTH16.value,
            "00" * 32,
            proof_bytes,
            action_digest,
            WORKLOAD_ID,
            report_data,
            VALID_TRUSTED_BASE_MANIFEST.source_hash,
            VALID_TRUSTED_BASE_MANIFEST.binary_hash,
            VALID_TRUSTED_BASE_MANIFEST.compiler_version,
            VALID_TRUSTED_BASE_MANIFEST.axioms_manifest_hash,
            VALID_TRUSTED_BASE_MANIFEST.enclave_measurement_hex,
            now,
        )


def test_reject_zero_action_digest_and_workload_id() -> None:
    """Alinhado a arkhe-tee/src/co_attestation.rs:521-525: digests zerados falham fechado."""
    now = 1_800_000_000
    zero_digest = b"\x00" * 32
    valid_action_digest = bytes.fromhex("55" * 32)
    image_id_hex = "4a2c8e1f9b3d5a7c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d"

    relayer = MultiSchemeProverRelayer(
        policies={
            ProofSchemeId.BLS12_381_GROTH16: ProofSchemePolicy(
                scheme_id=ProofSchemeId.BLS12_381_GROTH16,
                status=ProofSchemeStatus.ACTIVE,
                sunset_timestamp=0,
                requires_tee_co_attestation=True,
            ),
        },
        pinned_measurements=[ENCLAVE_MEASUREMENT],
        attestor_secrets={ATTESTOR_ID: ATTESTOR_SECRET},
    )
    relayer.bind_model("model-v2-bls12", ProofSchemeId.BLS12_381_GROTH16, now)

    # 1. emit_bundle() rejeita action_digest zerado com ValueError(ZERO_ACTION_DIGEST).
    with pytest.raises(ValueError, match=ZERO_ACTION_DIGEST):
        relayer.emit_bundle(
            model_id="model-v2-bls12",
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            image_id_hex=image_id_hex,
            action_digest=zero_digest,
            proof_bytes=b"\x22" * 192,
            public_inputs_hex=("01" * 32,),
            enclave_measurement_hex=ENCLAVE_MEASUREMENT,
            attestor_id=ATTESTOR_ID,
            issued_at_secs=now,
            workload_id=WORKLOAD_ID,
            trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
        )

    # 2. emit_bundle() rejeita workload_id zerado com ValueError(ZERO_WORKLOAD_ID).
    with pytest.raises(ValueError, match=ZERO_WORKLOAD_ID):
        relayer.emit_bundle(
            model_id="model-v2-bls12",
            scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            image_id_hex=image_id_hex,
            action_digest=valid_action_digest,
            proof_bytes=b"\x22" * 192,
            public_inputs_hex=("01" * 32,),
            enclave_measurement_hex=ENCLAVE_MEASUREMENT,
            attestor_id=ATTESTOR_ID,
            issued_at_secs=now,
            workload_id=zero_digest,
            trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
        )

    def _forged_signed_bundle(action_digest: bytes, workload_id: bytes) -> CoAttestedProofBundle:
        envelope = SchemeProofEnvelope(
            proof_scheme_id=ProofSchemeId.BLS12_381_GROTH16,
            image_id_hex=image_id_hex,
            proof_bytes=b"\x22" * 192,
            public_inputs_hex=("01" * 32,),
        )
        rd = derive_co_attestation_report_data_with_workload(
            ProofSchemeId.BLS12_381_GROTH16,
            action_digest,
            envelope.proof_digest(),
            workload_id,
        )
        sig = _sign_tee_attestation(
            ATTESTOR_SECRET,
            ENCLAVE_MEASUREMENT,
            rd,
            now,
            workload_id,
            VALID_TRUSTED_BASE_MANIFEST.digest(),
        )
        tee = WavsSgxTeeAttestation(
            enclave_measurement_hex=ENCLAVE_MEASUREMENT,
            report_data=rd,
            issued_at_secs=now,
            attestor_id=ATTESTOR_ID,
            signature_hex=sig,
        )
        return CoAttestedProofBundle(
            model_id="model-v2-bls12",
            action_digest=action_digest,
            workload_id=workload_id,
            trusted_base_manifest=VALID_TRUSTED_BASE_MANIFEST,
            envelope=envelope,
            tee_attestation=tee,
        )

    # 3. verify_bundle() rejeita action_digest zerado mesmo com assinatura HMAC coerente.
    zero_action_bundle = _forged_signed_bundle(zero_digest, WORKLOAD_ID)
    assert relayer.verify_bundle(zero_action_bundle, now) == (False, ZERO_ACTION_DIGEST)

    # 4. verify_bundle() rejeita workload_id zerado mesmo com assinatura HMAC coerente.
    zero_workload_bundle = _forged_signed_bundle(valid_action_digest, zero_digest)
    assert relayer.verify_bundle(zero_workload_bundle, now) == (False, ZERO_WORKLOAD_ID)
