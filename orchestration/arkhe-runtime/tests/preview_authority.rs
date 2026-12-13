use arkhe_core::Digest32;
#[path = "support/preview_fixture.rs"]
mod fixture;

#[tokio::test]
async fn only_authenticated_external_verdicts_reach_the_gate() {
    let root = SigningKey::from_bytes(&[31; 32]);
    let key = SigningKey::from_bytes(&[32; 32]);
    let identity = ExternalIdentity {
        source: "HSM_KMS".into(),
        issuer: "test-external-bridge".into(),
        subject: "fixture-key-version-1".into(),
        measurement: None,
    };
    let file = std::env::temp_dir().join(format!(
        "arkhe-authority-test-{}.json",
        uuid::Uuid::new_v4()
    ));
    let policy = AuthorityPolicy {
        root_key: root.verifying_key().to_bytes(),
        expected: identity.clone(),
        admission_file: file.clone(),
    };
    let (request, _, _) = fixture::fixture(1000);
    let mut a = AuthorityAdmission {
        version: 1,
        identity,
        qualification_key: key.verifying_key().to_bytes(),
        evidence_digest: Digest32([1; 32]),
        issued_at: 900,
        expires_at: 1100,
        signature: String::new(),
        telemetry_attestation: None,
    };
    a.signature = hex::encode(root.sign(&a.signing_bytes()).to_bytes());
    // Missing telemetry_attestation must fail closed.
    std::fs::write(&file, serde_json::to_vec(&a).unwrap()).unwrap();
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        key.verifying_key().to_bytes(),
        &request.spec,
        1000
    )
    .await
    .is_err());

    // Attach host-signed telemetry attestation bound to the authority WorkIntent digest.
    let (authority_intent, _, _, _) = arkhe_runtime::preview::authority::build_authority_intent(
        &a,
        key.verifying_key().to_bytes(),
        &request.spec,
        1000,
    );
    let attestation = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: authority_intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: 1000,
        },
        &root,
    )
    .unwrap();
    a.telemetry_attestation = Some(attestation);
    std::fs::write(&file, serde_json::to_vec(&a).unwrap()).unwrap();
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        key.verifying_key().to_bytes(),
        &request.spec,
        1000,
        &agi_metrics,
    )
    .await
    .is_ok());
    assert!(arkhe_runtime::preview::authority::admit(
        &policy,
        key.verifying_key().to_bytes(),
        &request.spec,
        1100,
        &agi_metrics,
    )
    .await
    .is_err());
    std::fs::remove_file(file).unwrap();
}
use arkhe_runtime::preview::authority::{AuthorityAdmission, AuthorityPolicy, ExternalIdentity};
use ed25519_dalek::{Signer, SigningKey};
#[test]
fn an_origin_label_or_self_signed_qualification_key_never_admits_an_authority() {
    let root = SigningKey::from_bytes(&[31; 32]);
    let key = SigningKey::from_bytes(&[32; 32]);
    let identity = ExternalIdentity {
        source: "COSIGN_SIGSTORE".into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        subject: "repo:example/release:ref:refs/tags/v1".into(),
        measurement: None,
    };
    let policy = AuthorityPolicy {
        root_key: root.verifying_key().to_bytes(),
        expected: identity.clone(),
        admission_file: "unused".into(),
    };
    let mut a = AuthorityAdmission {
        version: 1,
        identity,
        qualification_key: key.verifying_key().to_bytes(),
        evidence_digest: Digest32([1; 32]),
        issued_at: 900,
        expires_at: 1100,
        signature: String::new(),
        telemetry_attestation: None,
    };
    a.signature = hex::encode(root.sign(&a.signing_bytes()).to_bytes());
    assert!(a
        .verify(&policy, key.verifying_key().to_bytes(), 1000)
        .is_ok());
    for mode in 0..5 {
        let mut changed = a.clone();
        match mode {
            0 => changed.identity.subject = "repo:attacker/release".into(),
            1 => changed.expires_at = 1000,
            2 => changed.qualification_key = [99; 32],
            3 => changed.signature = hex::encode(key.sign(&changed.signing_bytes()).to_bytes()),
            _ => changed.signature.clear(),
        }
        assert!(changed
            .verify(&policy, key.verifying_key().to_bytes(), 1000)
            .is_err());
    }
}
