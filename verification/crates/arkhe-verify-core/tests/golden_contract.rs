use arkhe_verify_core::{
    c2pa::claim::canonicalize_claim_v2,
    gguf::canonical::canonicalize_metadata,
    hash::blake3_256,
    mmr::{verify_inclusion_proof_bytes_checked, Mmr},
};
use serde_json::Value;
#[test]
fn committed_ready_vectors_match_active_verifier() {
    let data: Value =
        serde_json::from_str(include_str!("../../../tests/golden_vectors.json")).unwrap();
    let mut checked = 0;
    for v in data["vectors"].as_array().unwrap() {
        // A documentary candidate is not promoted to a ready protocol by restructuring.
        if v["status"] != "READY" {
            continue;
        }
        checked += 1;
        let input = &v["input"];
        let expected = &v["expected_output"];
        match v["component"].as_str().unwrap() {
            "BLAKE3" => assert_eq!(
                hex::encode(blake3_256(
                    &hex::decode(input["data_hex"].as_str().unwrap()).unwrap()
                )),
                expected["hash_hex"],
                "{}",
                v["id"]
            ),
            "GGUF Canonicalization" => assert_eq!(
                hex::encode(canonicalize_metadata(&input["metadata"]).unwrap()),
                expected["canonical_cbor_hex"]
            ),
            "WormGraph MMR" => {
                let leaves: Vec<Vec<u8>> = input["leaves"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
                    .collect();
                let mmr = Mmr::from_raw_leaves(&leaves);
                let root = mmr.root();
                for p in expected["proofs"].as_array().unwrap() {
                    let index = p["target_index"].as_u64().unwrap() as usize;
                    let proof = mmr.generate_proof(index).unwrap();
                    assert_eq!(hex::encode(root), expected["root_hash_hex"]);
                    assert!(
                        verify_inclusion_proof_bytes_checked(&leaves[index], &proof, &root).is_ok()
                    );
                    assert_eq!(
                        serde_json::json!(proof.hashes_hex()),
                        p["inclusion_proof_hashes"]
                    );
                    assert_eq!(
                        serde_json::json!(proof.directions),
                        p["inclusion_proof_directions"]
                    );
                }
            }
            "C2PA Manifest Parsing" => {
                if let Some(claim_json) = input.get("claim_json") {
                    assert!(canonicalize_claim_v2(claim_json).is_err());
                } else if let Some(claim_v2) = input.get("claim_v2") {
                    assert!(canonicalize_claim_v2(claim_v2).is_ok());
                    if let Some(cose) = v.get("standard_cose_sign1") {
                        let pos_env = serde_json::to_string(&cose["positive"]["envelope"]).unwrap();
                        let pos_roots =
                            serde_json::to_string(&cose["positive"]["trust_roots"]).unwrap();
                        let pos_res = arkhe_verify_core::c2pa::signature::verify_standard(
                            &pos_env, &pos_roots,
                        )
                        .unwrap();
                        assert_eq!(pos_res.status, cose["positive"]["expected_status"]);
                        assert!(pos_res.signature_verified);
                        assert_eq!(
                            pos_res.c2pa_standard_validation,
                            cose["positive"]["expected_c2pa_standard_validation"]
                        );
                        assert!(!pos_res.authority);

                        let mut neg_env = cose["positive"]["envelope"].clone();
                        neg_env["cose_sign1_hex"] =
                            cose["negative"]["tampered_cose_sign1_hex"].clone();
                        let neg_res = arkhe_verify_core::c2pa::signature::verify_standard(
                            &neg_env.to_string(),
                            &pos_roots,
                        )
                        .unwrap();
                        assert_eq!(neg_res.status, cose["negative"]["expected_status"]);
                        assert!(!neg_res.signature_verified);
                        assert_eq!(
                            neg_res.c2pa_standard_validation,
                            cose["negative"]["expected_c2pa_standard_validation"]
                        );
                        assert!(!neg_res.authority);
                    }
                } else {
                    panic!("unrecognized C2PA vector {}", v["id"]);
                }
            }
            _ => panic!("unhandled READY vector {}", v["id"]),
        }
    }
    assert!(checked > 0);
}

#[test]
fn rvf_rvqs_golden_vectors_fail_closed() {
    use arkhe_verify_core::rvf_codec::{
        pack_rvf, pack_rvqs, NativeRvfVerifier, RvfVerifier, RvqsHeader64, RvqsMetricKind,
        RvqsQuantizationCodec, RVF_DIGEST_DOMAIN, RVF_HEADER_LEN, RVQS_DIGEST_DOMAIN,
        RVQS_HEADER_LEN,
    };

    let doc: Value =
        serde_json::from_str(include_str!("../../../../tests/vectors/rvf_rvqs_v1.json"))
            .expect("json de vetores dourados rvf/rvqs válido");

    assert_eq!(
        doc["schema_version"],
        "arkhe.verify.rvf-rvqs-golden-vectors.v1"
    );
    assert_eq!(
        doc["rvqs_header_len"].as_u64(),
        Some(RVQS_HEADER_LEN as u64)
    );
    assert_eq!(doc["rvf_header_len"].as_u64(), Some(RVF_HEADER_LEN as u64));
    assert_eq!(
        doc["rvqs_digest_domain_hex"].as_str(),
        Some(hex::encode(RVQS_DIGEST_DOMAIN).as_str())
    );
    assert_eq!(
        doc["rvf_digest_domain_hex"].as_str(),
        Some(hex::encode(RVF_DIGEST_DOMAIN).as_str())
    );

    let verifier = NativeRvfVerifier;
    let valid_segments = doc["valid_rvqs_segments"]
        .as_array()
        .expect("lista valid_rvqs_segments");
    assert!(!valid_segments.is_empty());

    let mut parsed_pairs: Vec<(RvqsHeader64, Vec<u8>)> = Vec::with_capacity(valid_segments.len());

    for seg_entry in valid_segments {
        let id = seg_entry["id"].as_str().unwrap();
        let header_bytes = hex::decode(seg_entry["header_hex"].as_str().unwrap()).unwrap();
        let payload_bytes = hex::decode(seg_entry["payload_hex"].as_str().unwrap()).unwrap();
        let segment_bytes = hex::decode(seg_entry["segment_hex"].as_str().unwrap()).unwrap();
        assert_eq!(header_bytes.len(), RVQS_HEADER_LEN, "{id}");

        let header = verifier
            .verify_rvqs_header(&header_bytes)
            .unwrap_or_else(|e| panic!("cabeçalho válido {id} falhou: {e}"));
        assert_eq!(
            header.version as u64,
            seg_entry["version"].as_u64().unwrap()
        );
        assert_eq!(header.flags as u64, seg_entry["flags"].as_u64().unwrap());
        assert_eq!(
            header.dimension as u64,
            seg_entry["dimension"].as_u64().unwrap()
        );
        assert_eq!(
            header.vector_count as u64,
            seg_entry["vector_count"].as_u64().unwrap()
        );
        assert_eq!(
            header.quantization_codec.as_u8() as u64,
            seg_entry["quantization_codec"].as_u64().unwrap()
        );
        assert_eq!(
            header.metric_kind.as_u8() as u64,
            seg_entry["metric_kind"].as_u64().unwrap()
        );
        assert_eq!(
            header.payload_len as u64,
            seg_entry["payload_len"].as_u64().unwrap()
        );
        assert_eq!(header.segment_id, seg_entry["segment_id"].as_u64().unwrap());
        assert_eq!(
            hex::encode(header.payload_digest),
            seg_entry["payload_digest_hex"].as_str().unwrap()
        );

        let verified = verifier
            .verify_rvqs_segment(&segment_bytes)
            .unwrap_or_else(|e| panic!("segmento válido {id} falhou: {e}"));
        assert_eq!(verified.header, header);
        assert_eq!(verified.payload, payload_bytes.as_slice());

        let rebuilt_header = RvqsHeader64::for_payload(
            header.flags,
            header.dimension,
            header.vector_count,
            RvqsQuantizationCodec::from_u8(header.quantization_codec.as_u8()).unwrap(),
            RvqsMetricKind::from_u8(header.metric_kind.as_u8()).unwrap(),
            header.segment_id,
            &payload_bytes,
        )
        .unwrap_or_else(|e| panic!("reconstrução {id} falhou: {e}"));
        assert_eq!(rebuilt_header, header);
        assert_eq!(
            rebuilt_header.encode_to_bytes().unwrap().as_slice(),
            header_bytes.as_slice()
        );
        assert_eq!(
            pack_rvqs(&rebuilt_header, &payload_bytes).unwrap(),
            segment_bytes
        );

        parsed_pairs.push((rebuilt_header, payload_bytes));
    }

    // Validação e re-empacotamento canônico do contêiner .rvf multi-segmento
    let rvf_entry = &doc["valid_rvf_container"];
    let rvf_bytes = hex::decode(rvf_entry["container_hex"].as_str().unwrap()).unwrap();
    let verified_rvf = verifier
        .verify_rvf_container(&rvf_bytes)
        .expect("contêiner .rvf válido deve passar");
    assert_eq!(
        verified_rvf.version as u64,
        rvf_entry["version"].as_u64().unwrap()
    );
    assert_eq!(
        verified_rvf.flags as u64,
        rvf_entry["flags"].as_u64().unwrap()
    );
    assert_eq!(
        verified_rvf.segment_count as u64,
        rvf_entry["segment_count"].as_u64().unwrap()
    );
    assert_eq!(
        hex::encode(verified_rvf.container_digest),
        rvf_entry["container_digest_hex"].as_str().unwrap()
    );

    let iterated: Vec<_> = verified_rvf
        .segments()
        .collect::<Result<Vec<_>, _>>()
        .expect("todos os segmentos internos devem verificar");
    assert_eq!(iterated.len(), parsed_pairs.len());
    for (seg, (expected_hdr, expected_payload)) in iterated.iter().zip(parsed_pairs.iter()) {
        assert_eq!(&seg.header, expected_hdr);
        assert_eq!(seg.payload, expected_payload.as_slice());
    }

    let refs: Vec<(&RvqsHeader64, &[u8])> = parsed_pairs
        .iter()
        .map(|(h, p)| (h, p.as_slice()))
        .collect();
    let repacked = pack_rvf(&refs, verified_rvf.flags).expect("re-empacotamento .rvf");
    assert_eq!(repacked, rvf_bytes);

    // Vetores negativos .rvqs devem falhar fechado com o código exato
    let neg_rvqs = doc["negative_rvqs_vectors"].as_array().unwrap();
    assert!(!neg_rvqs.is_empty());
    for neg in neg_rvqs {
        let id = neg["id"].as_str().unwrap();
        let expected_err = neg["expected_error"].as_str().unwrap();
        let bytes = hex::decode(neg["bytes_hex"].as_str().unwrap()).unwrap();
        let err = verifier
            .verify_rvqs_segment(&bytes)
            .expect_err(&format!("vetor negativo .rvqs {id} deveria falhar fechado"));
        assert_eq!(err.code(), expected_err, "código divergente em {id}");
    }

    // Vetores negativos .rvf devem falhar fechado com o código exato
    let neg_rvf = doc["negative_rvf_vectors"].as_array().unwrap();
    assert!(!neg_rvf.is_empty());
    for neg in neg_rvf {
        let id = neg["id"].as_str().unwrap();
        let expected_err = neg["expected_error"].as_str().unwrap();
        let bytes = hex::decode(neg["bytes_hex"].as_str().unwrap()).unwrap();
        let err = verifier
            .verify_rvf_container(&bytes)
            .expect_err(&format!("vetor negativo .rvf {id} deveria falhar fechado"));
        assert_eq!(err.code(), expected_err, "código divergente em {id}");
    }
}
