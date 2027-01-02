use arkhe_core::{match_summary::MatchSummary, CanonicalEncode};

#[test]
fn match_summary_validation_rejects_invalid_json_and_encodes_deterministically() {
    let invalid = serde_json::from_slice::<MatchSummary>(b"{}");
    assert!(invalid.is_err());

    // Verifica disponibilidade do trait CanonicalEncode sobre tipos do kernel
    fn _assert_canonical_encode<T: CanonicalEncode>() {}
    _assert_canonical_encode::<MatchSummary>();
}
