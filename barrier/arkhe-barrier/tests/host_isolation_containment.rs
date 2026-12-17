use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    enforce_host_isolation, parse_sealed_digest_hex, verify_sealed_qualification_digest,
    BarrierQualification, FirecrackerPolicy, HoldReason, HostIsolationPolicy, LandlockPolicy,
    QUALIFICATION_VECTORS,
};
use ed25519_dalek::SigningKey;
use std::{collections::BTreeMap, fs, path::PathBuf};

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
fn firecracker_policy_validates_digests_and_enforces_binary_presence() {
    let tmp = std::env::temp_dir().join(format!("arkhe-fc-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let jailer = tmp.join("jailer");
    let vmm = tmp.join("firecracker");
    fs::write(&jailer, b"#!/bin/sh\n").unwrap();
    fs::write(&vmm, b"#!/bin/sh\n").unwrap();

    let kernel_img = tmp.join("vmlinux.bin");
    let rootfs_img = tmp.join("rootfs.ext4");
    fs::write(&kernel_img, b"mock-kernel").unwrap();
    fs::write(&rootfs_img, b"mock-rootfs").unwrap();

    let valid = HostIsolationPolicy::FirecrackerMicroVm(FirecrackerPolicy {
        jailer_binary: jailer.clone(),
        firecracker_binary: vmm.clone(),
        kernel_image_path: kernel_img,
        kernel_image_sha256: format!("sha256:{}", "1".repeat(64)),
        rootfs_path: rootfs_img,
        rootfs_sha256: format!("sha256:{}", "2".repeat(64)),
        uid: 10001,
        gid: 10001,
        vcpu_count: 2,
        mem_size_mib: 256,
        seccomp_strict: true,
    });
    let attestation = enforce_host_isolation(&valid).expect("valid firecracker policy");
    assert_eq!(attestation.backend, "firecracker-microvm");
    assert!(attestation.enforced);

    // Root UID fails closed.
    let mut root_uid = valid.clone();
    if let HostIsolationPolicy::FirecrackerMicroVm(ref mut fc) = root_uid {
        fc.uid = 0;
    }
    assert!(enforce_host_isolation(&root_uid).is_err());

    // Missing jailer binary fails closed.
    let mut missing_bin = valid.clone();
    if let HostIsolationPolicy::FirecrackerMicroVm(ref mut fc) = missing_bin {
        fc.jailer_binary = tmp.join("does-not-exist");
    }
    assert!(enforce_host_isolation(&missing_bin).is_err());

    let _ = fs::remove_dir_all(&tmp);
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

#[test]
fn sealed_sandbox_config_contracts_reflect_kernel_enforced_profile() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let cap_status_raw =
        fs::read_to_string(repo_root.join("config/capability-status.json")).unwrap();
    let cap_status: serde_json::Value = serde_json::from_str(&cap_status_raw).unwrap();
    assert_eq!(
        cap_status["global_architecture_state"].as_str(),
        Some("SEALED_HOST_ISOLATION")
    );
    let runtime_cap = cap_status["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_str() == Some("candidate-runtime"))
        .expect("candidate-runtime entry");
    assert_eq!(
        runtime_cap["status"].as_str(),
        Some("SEALED_LANDLOCK_OR_FIRECRACKER_VERIFIED")
    );

    let contract_raw =
        fs::read_to_string(repo_root.join("config/runtime-unified-contract.json")).unwrap();
    let contract: serde_json::Value = serde_json::from_str(&contract_raw).unwrap();
    assert_eq!(contract["state"].as_str(), Some("SEALED_KERNEL_ENFORCED"));
    assert_eq!(contract["execution_enabled"].as_bool(), Some(true));
    assert_eq!(contract["runtime_verified"].as_bool(), Some(true));
    assert_eq!(
        contract["runtime"]["sealed_qualification_digest_required"].as_bool(),
        Some(true)
    );
}
