use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    enforce_host_isolation, parse_sealed_digest_hex, verify_sealed_qualification_digest,
    BarrierQualification, HoldReason, HostIsolationPolicy, LandlockPolicy, QUALIFICATION_VECTORS,
};
use ed25519_dalek::SigningKey;
use std::{collections::BTreeMap, path::PathBuf};

fn sample_qualification(signer: &SigningKey) -> BarrierQualification {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut qual = BarrierQualification {
        version: 1,
        image: format!("sha256:{}", "a".repeat(64)),
        runtime_profile: spec.profile_digest(),
        engine_identity: [2u8; 32],
        executor_digest: [3u8; 32],
        issued_at: 1_000,
        expires_at: 2_000,
        evidence_digest: [7u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(signer);
    qual
}

#[test]
fn sealed_qualification_digest_accepts_exact_match_and_rejects_tamper() {
    let signer = SigningKey::from_bytes(&[0x42u8; 32]);
    let qual = sample_qualification(&signer);
    let expected = qual.digest();

    let hex_digest = hex::encode(expected);
    assert_eq!(parse_sealed_digest_hex(&hex_digest).unwrap(), expected);
    assert_eq!(
        verify_sealed_qualification_digest(Some(&qual), &expected).unwrap(),
        expected
    );

    // Tampered qualification fails closed.
    let mut tampered = qual.clone();
    tampered.expires_at += 1;
    assert_eq!(
        verify_sealed_qualification_digest(Some(&tampered), &expected),
        Err(HoldReason::QualificationInvalid)
    );

    // Missing qualification or all-zero digest fails closed.
    assert_eq!(
        verify_sealed_qualification_digest(None, &expected),
        Err(HoldReason::QualificationInvalid)
    );
    assert_eq!(
        verify_sealed_qualification_digest(Some(&qual), &[0u8; 32]),
        Err(HoldReason::QualificationInvalid)
    );
    assert!(parse_sealed_digest_hex(&"00".repeat(32)).is_err());
}

#[test]
fn landlock_policy_rejects_relative_paths_and_handles_kernel_support_fail_closed() {
    let invalid = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("relative/path")],
        allowed_rw_paths: vec![],
        restrict_network: true,
    });
    assert!(invalid.validate().is_err());

    let valid = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![PathBuf::from("/tmp")],
        restrict_network: true,
    });
    assert!(valid.validate().is_ok());

    // If the host kernel does not expose Landlock LSM, enforcement MUST fail closed.
    if arkhe_barrier::host_isolation::probe_landlock_abi().is_none() {
        let err = enforce_host_isolation(&valid).unwrap_err();
        assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
    }
}
