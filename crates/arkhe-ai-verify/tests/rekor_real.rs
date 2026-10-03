// Teste com entrada Rekor real
use arkhe_ai_verify::gates::inclusion::verify_inclusion;

#[test]
fn test_rekor_real_inclusion() {
    let result = verify_inclusion("tests/fixtures/test.sigstore.json");
    assert!(result.is_ok());
}
