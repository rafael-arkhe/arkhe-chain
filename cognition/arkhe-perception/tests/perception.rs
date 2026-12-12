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
