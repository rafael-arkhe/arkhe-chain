use arkhe_core::Digest32;
use arkhe_spdx_eval::{sign_sbom_digest, verify_sbom_issuer_signature};
use ed25519_dalek::SigningKey;

#[test]
fn signs_and_verifies_sbom_issuer_digest_and_rejects_tampering() {
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = key.verifying_key().to_bytes();
    let digest = Digest32([0xab; 32]);

    let sig_hex = sign_sbom_digest(digest, &key);
    verify_sbom_issuer_signature(digest, &pubkey, &sig_hex)
        .expect("assinatura legítima do emissor SBOM deve verificar");

    let tampered_digest = Digest32([0xac; 32]);
    assert!(verify_sbom_issuer_signature(tampered_digest, &pubkey, &sig_hex).is_err());
    assert!(verify_sbom_issuer_signature(digest, &[0u8; 32], &sig_hex).is_err());
}
