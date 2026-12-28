//! Testes de integração e consumidores *fail-closed* para os formatos portáteis
//! `.rvf` (RuVector Format) e `.rvqs` (RuVector Quantized Seed).
//!
//! Se qualquer validação *fail-closed* de `.rvf` (manifesto F1, recibos AFiR/MMR,
//! verificador offline `.wasm`, digest SHA-256 do corpo) ou do cabeçalho fixo de
//! 64 bytes `.rvqs` (magic bytes, versão, flags, truncamento, SHA-256 do payload)
//! for removida ou enfraquecida, esta suíte falha imediatamente.

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_verify_core::afir::{AfirV2Receipt, AFIR_RECEIPT_VERSION, AFIR_V2_FIPS204_CONTEXT};
use arkhe_verify_core::hash::sha256;
use arkhe_verify_core::mmr::build_append_root_and_proof_from_peaks;
use arkhe_verify_core::rvf::{
    pack_rvf, parse_rvf_header, verify_rvf, DeterministicRvfCodec, EvidenceSection,
    F1ManifestSection, MmrReceiptEntry, RvfCodec, RvfContainer, RvfError, RvfValidationOptions,
    RvfValidator, WasmVerifierDescriptor, WasmVerifierMode, F1_MANIFEST_SCHEMA_VERSION,
    RVF_FLAG_EMBEDDED_WASM, RVF_HEADER_LEN, RVF_MAGIC, WASM_MAGIC,
};
use arkhe_verify_core::rvqs::{
    pack_rvqs, parse_rvqs_header, verify_rvqs, DeterministicRvqsCodec, QuantizationScheme,
    RvqsCodec, RvqsError, RvqsValidator, RVQS_FLAG_BOUND_TO_F1, RVQS_FLAG_DETERMINISTIC,
    RVQS_FLAG_NORMALIZED, RVQS_HEADER_LEN, RVQS_MAGIC,
};

fn build_signed_afir_receipt(seed: u8) -> (AfirV2Receipt, Vec<u8>) {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[seed; 32]);
    let pk_bytes = pk.to_bytes().to_vec();
    let mut receipt = AfirV2Receipt {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-rvf-consumer-01".to_string(),
        sequence_number: 1,
        timestamp: 1_760_000_000,
        nonce: [0x5A; 16],
        model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
            .to_string(),
        input_digest: sha256(b"rvf-consumer-input"),
        output_digest: sha256(b"rvf-consumer-output"),
        inference_root: sha256(b"rvf-consumer-inference-root"),
        signer_public_key: pk_bytes.clone(),
        signature: Vec::new(),
    };
    let payload = receipt.compute_signing_payload().unwrap();
    let sig = sk
        .sign_deterministic(&payload, AFIR_V2_FIPS204_CONTEXT)
        .unwrap();
    receipt.signature = sig.to_vec();
    (receipt, pk_bytes)
}

fn minimal_valid_wasm_module() -> Vec<u8> {
    // Módulo WASM mínimo válido: magic "\0asm" + versão 1 LE.
    let mut bytes = WASM_MAGIC.to_vec();
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes
}

fn build_valid_rvf_fixture() -> (RvfContainer, Vec<u8>, Vec<u8>) {
    let (afir_receipt, afir_pk) = build_signed_afir_receipt(0x42);

    let leaf_payload = b"arkhe-f1-evidence-leaf-v1";
    let (mmr_root, mmr_proof) =
        build_append_root_and_proof_from_peaks(0, &[], leaf_payload).unwrap();
    let mmr_root_hex = hex::encode(mmr_root);

    let wasm_bytes = minimal_valid_wasm_module();
    let wasm_sha256 = hex::encode(sha256(&wasm_bytes));

    let rvqs_seed_bytes = pack_rvqs(
        QuantizationScheme::Ternary158Bit,
        RVQS_FLAG_DETERMINISTIC | RVQS_FLAG_BOUND_TO_F1,
        512,
        7,
        b"ternary-quantized-seed-payload-bytes",
    )
    .unwrap();
    let rvqs_seed_sha256 = hex::encode(sha256(&rvqs_seed_bytes));

    let container = RvfContainer {
        manifest: F1ManifestSection {
            schema_version: F1_MANIFEST_SCHEMA_VERSION.to_string(),
            experiment_id: "exp-f1-ruvector-001".to_string(),
            model_id: "arkhe-bitllm-100m-rev1".to_string(),
            artifact_digest_sha256: hex::encode(sha256(b"model-weights-artifact")),
            dataset_digest_sha256: hex::encode(sha256(b"f1-dataset-manifest")),
            seeds: vec![11, 29, 97],
            wasm_verifier_sha256: wasm_sha256.clone(),
            mmr_root_sha256: Some(mmr_root_hex.clone()),
            rvqs_seed_sha256: Some(rvqs_seed_sha256),
        },
        evidence: EvidenceSection {
            afir_receipts: vec![afir_receipt],
            mmr_receipts: vec![MmrReceiptEntry {
                leaf_payload_hex: hex::encode(leaf_payload),
                root_hex: mmr_root_hex,
                proof: mmr_proof,
            }],
        },
        wasm_verifier: WasmVerifierDescriptor {
            module_id: "arkhe-verify-wasm".to_string(),
            abi_version: arkhe_verify_core::agi_invariants::abi_version(),
            wasm_sha256,
            mode: WasmVerifierMode::Embedded,
        },
        wasm_bytes,
        rvqs_seed_bytes: Some(rvqs_seed_bytes),
    };
    let encoded = pack_rvf(&container).unwrap();
    (container, encoded, afir_pk)
}

/// Constrói um container `.rvf` arbitrário com cabeçalho e SHA-256 recalculados
/// para testar que `verify_rvf` rejeita seções inválidas mesmo quando o hash do
/// envelope externo foi recalculado por um atacante.
fn repack_raw_rvf_sections(
    flags: u16,
    manifest_json: &[u8],
    evidence_json: &[u8],
    wasm_desc_json: &[u8],
    wasm_bytes: &[u8],
    rvqs_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for section in [
        manifest_json,
        evidence_json,
        wasm_desc_json,
        wasm_bytes,
        rvqs_bytes,
    ] {
        body.extend_from_slice(&(section.len() as u32).to_le_bytes());
        body.extend_from_slice(section);
    }
    let body_sha256 = sha256(&body);
    let mut out = Vec::with_capacity(RVF_HEADER_LEN + body.len());
    out.extend_from_slice(&RVF_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&body_sha256);
    out.extend_from_slice(&body);
    out
}

#[test]
fn rvqs_roundtrip_exact_64_byte_header_and_determinism() {
    let payload = b"bitllm-1.58bit-seed-vector-0001";
    let encoded_a = pack_rvqs(
        QuantizationScheme::Ternary158Bit,
        RVQS_FLAG_DETERMINISTIC | RVQS_FLAG_NORMALIZED,
        1024,
        99,
        payload,
    )
    .unwrap();
    let encoded_b = pack_rvqs(
        QuantizationScheme::Ternary158Bit,
        RVQS_FLAG_DETERMINISTIC | RVQS_FLAG_NORMALIZED,
        1024,
        99,
        payload,
    )
    .unwrap();

    assert_eq!(encoded_a, encoded_b);
    assert_eq!(encoded_a.len(), RVQS_HEADER_LEN + payload.len());
    assert_eq!(RVQS_HEADER_LEN, 64);
    assert_eq!(&encoded_a[0..4], &RVQS_MAGIC);

    let codec = DeterministicRvqsCodec;
    let header = codec.parse_header(&encoded_a).unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(
        header.quantization_scheme,
        QuantizationScheme::Ternary158Bit
    );
    assert_eq!(header.dimension, 1024);
    assert_eq!(header.payload_len, payload.len() as u64);
    assert_eq!(header.seed_epoch, 99);
    assert_eq!(header.payload_sha256, sha256(payload));

    let verified = codec.verify(&encoded_a).unwrap();
    assert_eq!(verified.header, header);
    assert_eq!(verified.payload, payload);
    assert_eq!(codec.encode(&verified).unwrap(), encoded_a);
}

#[test]
fn rvqs_fail_closed_rejects_invalid_magic_truncation_version_flags_and_tampered_sha256() {
    let payload = b"quantized-seed-negative-test-payload";
    let valid = pack_rvqs(
        QuantizationScheme::Int8Symmetric,
        RVQS_FLAG_DETERMINISTIC,
        128,
        1,
        payload,
    )
    .unwrap();

    // 1. Truncamento de cabeçalho para qualquer comprimento 0..64 bytes.
    for len in 0..RVQS_HEADER_LEN {
        assert!(
            matches!(
                parse_rvqs_header(&valid[..len]),
                Err(RvqsError::TruncatedHeader {
                    expected: 64,
                    actual
                }) if actual == len
            ),
            "comprimento {len} deveria falhar com TruncatedHeader"
        );
    }

    // 2. Magic bytes inválidos.
    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        verify_rvqs(&bad_magic),
        Err(RvqsError::InvalidMagic { .. })
    ));

    // 3. Versão não suportada.
    let mut bad_version = valid.clone();
    bad_version[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        verify_rvqs(&bad_version),
        Err(RvqsError::UnsupportedVersion {
            expected: 1,
            actual: 2
        })
    ));

    // 4. Esquema de quantização desconhecido.
    let mut bad_scheme = valid.clone();
    bad_scheme[6..8].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        verify_rvqs(&bad_scheme),
        Err(RvqsError::UnsupportedQuantizationScheme { scheme: 99 })
    ));

    // 5. Flags desconhecidas rejeitadas em modo fail-closed.
    let mut bad_flags = valid.clone();
    bad_flags[8..12].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert!(matches!(
        verify_rvqs(&bad_flags),
        Err(RvqsError::UnknownFlags { .. })
    ));

    // 6. Dimensão zero rejeitada.
    let mut zero_dim = valid.clone();
    zero_dim[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        verify_rvqs(&zero_dim),
        Err(RvqsError::ZeroDimension)
    ));

    // 7. Payload truncado.
    let truncated_payload = &valid[..valid.len() - 1];
    assert!(matches!(
        verify_rvqs(truncated_payload),
        Err(RvqsError::TruncatedPayload { .. })
    ));

    // 8. Bytes excedentes após o payload.
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert!(matches!(
        verify_rvqs(&trailing),
        Err(RvqsError::TrailingBytes { .. })
    ));

    // 9. Payload adulterado (SHA-256 divergente).
    let mut tampered_payload = valid.clone();
    tampered_payload[RVQS_HEADER_LEN] ^= 0x01;
    assert!(matches!(
        verify_rvqs(&tampered_payload),
        Err(RvqsError::PayloadDigestMismatch { .. })
    ));

    // 10. Digest SHA-256 zerado no cabeçalho.
    let mut zero_digest = valid.clone();
    zero_digest[32..64].fill(0);
    assert!(matches!(
        verify_rvqs(&zero_digest),
        Err(RvqsError::ZeroPayloadDigest)
    ));
}

#[test]
fn rvf_roundtrip_verifies_f1_manifest_afir_mmr_embedded_wasm_and_rvqs() {
    let (container, encoded, afir_pk) = build_valid_rvf_fixture();
    let codec = DeterministicRvfCodec;
    assert_eq!(codec.pack(&container).unwrap(), encoded);

    let header = codec.parse_header(&encoded).unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(header.body_len, (encoded.len() - RVF_HEADER_LEN) as u64);

    let options = RvfValidationOptions {
        trusted_afir_public_keys: vec![afir_pk],
        require_afir: true,
        require_mmr: true,
        require_embedded_wasm: true,
    };
    let report = codec.verify(&encoded, &options).unwrap();
    assert_eq!(report.format_version, 1);
    assert_eq!(report.experiment_id, "exp-f1-ruvector-001");
    assert_eq!(report.model_id, "arkhe-bitllm-100m-rev1");
    assert_eq!(report.afir_receipts_verified, 1);
    assert_eq!(report.mmr_receipts_verified, 1);
    assert!(report.wasm_embedded);
    assert_eq!(report.rvqs_header.unwrap().dimension, 512);
}

#[test]
fn rvf_fail_closed_rejects_invalid_magic_tampered_sha256_missing_f1_and_missing_receipts() {
    let (container, encoded, afir_pk) = build_valid_rvf_fixture();
    let options = RvfValidationOptions {
        trusted_afir_public_keys: vec![afir_pk.clone()],
        require_afir: true,
        require_mmr: true,
        require_embedded_wasm: true,
    };

    // 1. Magic bytes inválidos.
    let mut bad_magic = encoded.clone();
    bad_magic[0..4].copy_from_slice(b"BAD!");
    assert!(matches!(
        parse_rvf_header(&bad_magic),
        Err(RvfError::InvalidMagic { .. })
    ));

    // 2. Versão não suportada.
    let mut bad_version = encoded.clone();
    bad_version[4..6].copy_from_slice(&9u16.to_le_bytes());
    assert!(matches!(
        verify_rvf(&bad_version, &options),
        Err(RvfError::UnsupportedVersion {
            expected: 1,
            actual: 9
        })
    ));

    // 3. SHA-256 do corpo adulterado (bit flip no corpo).
    let mut tampered_body = encoded.clone();
    let last = tampered_body.len() - 1;
    tampered_body[last] ^= 0x80;
    assert!(matches!(
        verify_rvf(&tampered_body, &options),
        Err(RvfError::BodyDigestMismatch { .. })
    ));

    // 4. Truncamento do corpo e bytes excedentes.
    assert!(matches!(
        verify_rvf(&encoded[..encoded.len() - 1], &options),
        Err(RvfError::TruncatedBody { .. })
    ));
    let mut trailing = encoded.clone();
    trailing.push(0xFF);
    assert!(matches!(
        verify_rvf(&trailing, &options),
        Err(RvfError::TrailingBytes { .. })
    ));

    // 5. Ausência de recibos AFiR e MMR (rejeitado tanto no pack quanto no verify mesmo com SHA-256 recalculado).
    let empty_evidence = EvidenceSection {
        afir_receipts: Vec::new(),
        mmr_receipts: Vec::new(),
    };
    let mut no_receipts_container = container.clone();
    no_receipts_container.evidence = empty_evidence.clone();
    assert!(matches!(
        pack_rvf(&no_receipts_container),
        Err(RvfError::MissingEvidenceReceipts)
    ));
    let forged_no_receipts = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &serde_json::to_vec(&container.manifest).unwrap(),
        &serde_json::to_vec(&empty_evidence).unwrap(),
        &serde_json::to_vec(&container.wasm_verifier).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    assert!(matches!(
        verify_rvf(&forged_no_receipts, &RvfValidationOptions::default()),
        Err(RvfError::MissingEvidenceReceipts)
    ));

    // 6. Ausência / invalidade de manifesto F1 (seção vazia ou schema inválido).
    let forged_missing_f1 = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        b"{}",
        &serde_json::to_vec(&container.evidence).unwrap(),
        &serde_json::to_vec(&container.wasm_verifier).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    assert!(matches!(
        verify_rvf(&forged_missing_f1, &options),
        Err(RvfError::InvalidSectionJson {
            section: "manifest_f1",
            ..
        })
    ));

    let mut bad_manifest = container.manifest.clone();
    bad_manifest.model_id = "latest".to_string();
    let forged_bad_f1 = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &serde_json::to_vec(&bad_manifest).unwrap(),
        &serde_json::to_vec(&container.evidence).unwrap(),
        &serde_json::to_vec(&container.wasm_verifier).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    assert!(matches!(
        verify_rvf(&forged_bad_f1, &options),
        Err(RvfError::InvalidF1Manifest { .. })
    ));

    // 7. Recibo AFiR com raiz de confiança vazia ou assinatura adulterada.
    assert!(matches!(
        verify_rvf(&encoded, &RvfValidationOptions::default()),
        Err(RvfError::InvalidAfirReceipt { index: 0, .. })
    ));

    // 8. Verificador .wasm adulterado (SHA-256 divergente com cabeçalho recalculado).
    let mut bad_wasm = container.wasm_bytes.clone();
    bad_wasm.push(0x00);
    let forged_bad_wasm = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &serde_json::to_vec(&container.manifest).unwrap(),
        &serde_json::to_vec(&container.evidence).unwrap(),
        &serde_json::to_vec(&container.wasm_verifier).unwrap(),
        &bad_wasm,
        &[],
    );
    assert!(matches!(
        verify_rvf(&forged_bad_wasm, &options),
        Err(RvfError::InvalidWasmVerifier { .. })
    ));

    // 9. Prova MMR adulterada com cabeçalho recalculado.
    let mut tampered_evidence = container.evidence.clone();
    tampered_evidence.mmr_receipts[0].leaf_payload_hex = hex::encode(b"tampered-leaf");
    let forged_bad_mmr = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &serde_json::to_vec(&container.manifest).unwrap(),
        &serde_json::to_vec(&tampered_evidence).unwrap(),
        &serde_json::to_vec(&container.wasm_verifier).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    assert!(matches!(
        verify_rvf(&forged_bad_mmr, &options),
        Err(RvfError::InvalidMmrReceipt { index: 0, .. })
    ));
}

#[test]
fn rvf_fail_closed_rejects_unknown_fields_in_all_json_sections() {
    let (container, _encoded, afir_pk) = build_valid_rvf_fixture();
    let options = RvfValidationOptions {
        trusted_afir_public_keys: vec![afir_pk],
        require_afir: true,
        require_mmr: true,
        require_embedded_wasm: false,
    };

    let valid_manifest = serde_json::to_vec(&container.manifest).unwrap();
    let valid_evidence = serde_json::to_vec(&container.evidence).unwrap();
    let valid_wasm_desc = serde_json::to_vec(&container.wasm_verifier).unwrap();

    // 1. Campo extra em F1ManifestSection.
    let mut manifest_val = serde_json::to_value(&container.manifest).unwrap();
    manifest_val.as_object_mut().unwrap().insert(
        "unexpected_extra_field".to_string(),
        serde_json::json!(true),
    );
    let forged_manifest = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &serde_json::to_vec(&manifest_val).unwrap(),
        &valid_evidence,
        &valid_wasm_desc,
        &container.wasm_bytes,
        &[],
    );
    match verify_rvf(&forged_manifest, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "manifest_f1",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em F1ManifestSection, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(manifest_f1), obtido: {other:?}"),
    }

    // 2. Campo extra em EvidenceSection.
    let mut evidence_val = serde_json::to_value(&container.evidence).unwrap();
    evidence_val.as_object_mut().unwrap().insert(
        "unexpected_extra_field".to_string(),
        serde_json::json!(true),
    );
    let forged_evidence = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &valid_manifest,
        &serde_json::to_vec(&evidence_val).unwrap(),
        &valid_wasm_desc,
        &container.wasm_bytes,
        &[],
    );
    match verify_rvf(&forged_evidence, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "evidence",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em EvidenceSection, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(evidence), obtido: {other:?}"),
    }

    // 3. Campo extra em MmrReceiptEntry.
    let mut mmr_entry_evidence = serde_json::to_value(&container.evidence).unwrap();
    mmr_entry_evidence["mmr_receipts"][0]
        .as_object_mut()
        .unwrap()
        .insert(
            "unexpected_extra_field".to_string(),
            serde_json::json!(true),
        );
    let forged_mmr_entry = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &valid_manifest,
        &serde_json::to_vec(&mmr_entry_evidence).unwrap(),
        &valid_wasm_desc,
        &container.wasm_bytes,
        &[],
    );
    match verify_rvf(&forged_mmr_entry, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "evidence",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em MmrReceiptEntry, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(evidence), obtido: {other:?}"),
    }

    // 4. Campo extra em WasmVerifierDescriptor.
    let mut wasm_desc_val = serde_json::to_value(&container.wasm_verifier).unwrap();
    wasm_desc_val.as_object_mut().unwrap().insert(
        "unexpected_extra_field".to_string(),
        serde_json::json!(true),
    );
    let forged_wasm_desc = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &valid_manifest,
        &valid_evidence,
        &serde_json::to_vec(&wasm_desc_val).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    match verify_rvf(&forged_wasm_desc, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "wasm_verifier",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em WasmVerifierDescriptor, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(wasm_verifier), obtido: {other:?}"),
    }

    // 5. Campo extra em WasmVerifierMode::Embedded.
    let mut embedded_mode_val = serde_json::to_value(&container.wasm_verifier).unwrap();
    embedded_mode_val["mode"].as_object_mut().unwrap().insert(
        "unexpected_extra_field".to_string(),
        serde_json::json!(true),
    );
    let forged_embedded_mode = repack_raw_rvf_sections(
        RVF_FLAG_EMBEDDED_WASM,
        &valid_manifest,
        &valid_evidence,
        &serde_json::to_vec(&embedded_mode_val).unwrap(),
        &container.wasm_bytes,
        &[],
    );
    match verify_rvf(&forged_embedded_mode, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "wasm_verifier",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em WasmVerifierMode::Embedded, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(wasm_verifier), obtido: {other:?}"),
    }

    // 6. Campo extra em WasmVerifierMode::Reference.
    let mut ref_desc = container.wasm_verifier.clone();
    ref_desc.mode = WasmVerifierMode::Reference {
        uri: "https://example.invalid/arkhe-verify.wasm".to_string(),
    };
    let mut ref_mode_val = serde_json::to_value(&ref_desc).unwrap();
    ref_mode_val["mode"].as_object_mut().unwrap().insert(
        "unexpected_extra_field".to_string(),
        serde_json::json!(true),
    );
    let forged_ref_mode = repack_raw_rvf_sections(
        0,
        &valid_manifest,
        &valid_evidence,
        &serde_json::to_vec(&ref_mode_val).unwrap(),
        &[],
        &[],
    );
    match verify_rvf(&forged_ref_mode, &options) {
        Err(RvfError::InvalidSectionJson {
            section: "wasm_verifier",
            detail,
        }) => assert!(
            detail.contains("unknown field"),
            "esperava rejeição por unknown field em WasmVerifierMode::Reference, obtido: {detail}"
        ),
        other => panic!("esperava InvalidSectionJson(wasm_verifier), obtido: {other:?}"),
    }
}
