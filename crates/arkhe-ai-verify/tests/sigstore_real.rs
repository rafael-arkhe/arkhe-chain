use std::process::Command;

// tests signature and inclusion via cosign
#[test]
fn test_sigstore_real_bundle() {
    let output = Command::new("cosign")
        .arg("verify-blob")
        .arg("--key")
        .arg("tests/fixtures/cosign.pub")
        .arg("--bundle")
        .arg("tests/fixtures/test.sigstore.json")
        .arg("tests/fixtures/test.txt")
        .output()
        .expect("Failed to execute cosign verify-blob");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
