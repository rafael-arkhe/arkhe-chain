use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_perception::observe;

#[test]
fn perception_separates_input_and_representation_domains_and_binds_attestation() {
    let att = Digest32([0x42; 32]);
    let (obs, wer) = observe(b"sensor-frame-1", Some(att));
    assert_ne!(obs.input_digest, Digest32::ZERO);
    assert_ne!(obs.representation_digest, Digest32::ZERO);
    assert_ne!(obs.input_digest, obs.representation_digest);
    assert_eq!(obs.encoder_attestation, Some(att));

    assert_eq!(wer.module_id, "arkhe-perception");
    assert_eq!(wer.input_digest, obs.input_digest);
    assert_eq!(wer.output_digest, obs.representation_digest);
    assert_eq!(wer.evidence_refs, vec![att]);
    assert_eq!(wer.confidence_bps, None);
    assert_eq!(wer.digest(), wer.object_digest());

    let (unattested, unattested_wer) = observe(b"sensor-frame-1", None);
    assert_eq!(unattested.input_digest, obs.input_digest);
    assert_eq!(unattested.representation_digest, obs.representation_digest);
    assert!(unattested_wer.evidence_refs.is_empty());
    // Presence of evidence_refs changes canonical WER digest.
    assert_ne!(unattested_wer.digest(), wer.digest());
    assert!(!obs.rejected);
    assert!(obs.feature_count >= 6);
}

#[test]
fn perception_extracts_canonical_json_features_and_rejects_malformed() {
    use arkhe_perception::parse_and_extract;

    let a = br#"{"modality":"telemetry","temp_c":24.5,"pressure":101,"ok":true,"tags":["z","a"]}"#;
    let b = br#"  { "tags": ["a", "z"], "ok": true, "pressure": 101, "temp_c": 24.5, "modality": "telemetry" }  "#;

    let sa = parse_and_extract(a).unwrap();
    let sb = parse_and_extract(b).unwrap();
    assert_eq!(sa.feature_digest, sb.feature_digest);
    assert_eq!(sa.features["temp_c"], 24_500);
    assert_eq!(sa.features["pressure"], 101);
    assert_eq!(sa.features["ok"], 1);
    assert_eq!(sa.tags, vec!["a", "z"]);

    let (oa, _) = observe(a, None);
    let (ob, _) = observe(b, None);
    // Raw input digests differ due to whitespace/key order, but canonical representation matches!
    assert_ne!(oa.input_digest, ob.input_digest);
    assert_eq!(oa.representation_digest, ob.representation_digest);
    assert!(!oa.rejected);

    // Malformed payloads fail closed.
    assert!(parse_and_extract(b"").is_err());
    assert!(parse_and_extract(b"{broken-json").is_err());
    assert!(parse_and_extract(b"\xff\xfe").is_err());
    assert!(parse_and_extract(br#"{"schema_version":99,"x":1}"#).is_err());

    let (bad_obs, bad_wer) = observe(b"", None);
    assert!(bad_obs.rejected);
    assert_eq!(bad_obs.feature_count, 0);
    assert!(bad_wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("rejected malformed observation"));
}

#[test]
fn statistical_feature_encoder_extracts_deterministic_features_and_enforces_bounds() {
    use arkhe_perception::{EncodingError, FeatureEncoder, StatisticalFeatureEncoder};

    let encoder = StatisticalFeatureEncoder::new(64);
    assert_eq!(
        encoder.encode(b"", None).unwrap_err(),
        EncodingError::EmptyInput
    );
    assert_eq!(
        encoder.encode(&[0u8; 65], None).unwrap_err(),
        EncodingError::InputTooLarge {
            max: 64,
            actual: 65
        }
    );

    let payload = b"alpha beta gamma";
    let (f1, w1) = encoder.encode(payload, None).unwrap();
    let (f2, w2) = encoder.encode(payload, None).unwrap();
    assert_eq!(f1, f2);
    assert_eq!(w1.digest(), w2.digest());
    assert_eq!(f1.token_count, 3);
    assert_eq!(f1.ascii_printable_bps, 10_000);
    assert!(f1.entropy_bps > 0);
    assert_ne!(f1.input_digest, f1.representation_digest);
    assert_eq!(w1.confidence_bps, None);
    assert!(w1
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("not demonstrated"));

    // Constant byte stream has zero entropy.
    let (zero_ent, _) = encoder.encode(&[0x41u8; 16], None).unwrap();
    assert_eq!(zero_ent.entropy_bps, 0);
    assert_ne!(zero_ent.representation_digest, f1.representation_digest);
}

#[test]
fn perception_rejects_duplicate_json_keys_fail_closed() {
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};
    use arkhe_perception::parse_and_extract;
    use arkhe_perception::structured::{
        observe_verified_candidate, perception_schema_digest, PERCEPTION_CANDIDATE_KIND,
    };

    // 1. `parse_and_extract` e `observe` devem falhar fechados para chaves JSON duplicadas
    // na raiz ou em objetos aninhados (`features`).
    let duplicate_root = br#"{"modality":"telemetry","temp_c":24.5,"temp_c":99.0}"#;
    let err = parse_and_extract(duplicate_root)
        .expect_err("parse_and_extract deve rejeitar chave JSON duplicada na raiz");
    assert!(
        err.contains("duplicate JSON key"),
        "erro deve sinalizar chave JSON duplicada, obtido: {err}"
    );

    let duplicate_nested =
        br#"{"modality":"telemetry","features":{"pressure":100,"pressure":200}}"#;
    let nested_err = parse_and_extract(duplicate_nested)
        .expect_err("parse_and_extract deve rejeitar chave JSON duplicada aninhada");
    assert!(
        nested_err.contains("duplicate JSON key"),
        "erro aninhado deve sinalizar chave JSON duplicada, obtido: {nested_err}"
    );

    let (obs, wer) = observe(duplicate_root, None);
    assert!(
        obs.rejected,
        "observe() deve marcar rejected=true para JSON com chave duplicada"
    );
    assert_eq!(obs.feature_count, 0);
    assert!(
        wer.uncertainty_note
            .as_deref()
            .unwrap_or("")
            .contains("duplicate JSON key"),
        "nota de incerteza deve registrar rejeição por chave duplicada"
    );

    // 2. `observe_verified_candidate` deve rejeitar fail-closed payload autenticado pelo host
    // que contenha chave JSON duplicada (na raiz ou em itens de `facts`).
    let mut host = HostAdmission::default();
    let dup_candidate_payloads: &[&[u8]] = &[
        br#"{"domain":"ops","summary":"ok","facts":[{"key":"k","value":"v"}],"confidence_bps":1000,"confidence_bps":9999}"#,
        br#"{"domain":"ops","summary":"ok","facts":[{"key":"k","value":"v1","value":"v2"}],"confidence_bps":8000}"#,
    ];
    for raw in dup_candidate_payloads {
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2026".into(),
            kind: PERCEPTION_CANDIDATE_KIND.into(),
            grammar_schema_digest: perception_schema_digest(),
            payload_bytes: raw.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (record_hash, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        assert!(
            observe_verified_candidate(record_hash, raw, &reader).is_err(),
            "observe_verified_candidate deve rejeitar payload com chave JSON duplicada"
        );
    }
}
