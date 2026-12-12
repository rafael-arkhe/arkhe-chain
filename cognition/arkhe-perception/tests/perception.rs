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
