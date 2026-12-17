use arkhe_barrier::{
    container::{ContainerIsolationSpec, NetworkMediation},
    enforce_host_isolation, parse_sealed_digest_hex, validate_landlock_abi,
    verify_sealed_qualification_digest, BarrierQualification, FirecrackerPolicy, HoldReason,
    HostIsolationPolicy, LandlockPolicy, MIN_LANDLOCK_NET_ABI_VERSION, QUALIFICATION_VECTORS,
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
fn firecracker_microvm_fails_closed_even_when_dummy_binaries_exist() {
    let tmp = std::env::temp_dir().join(format!("arkhe-fc-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let jailer = tmp.join("jailer");
    let vmm = tmp.join("firecracker");
    fs::write(&jailer, b"#!/bin/sh\n").unwrap();
    fs::write(&vmm, b"#!/bin/sh\n").unwrap();

    let valid = HostIsolationPolicy::FirecrackerMicroVm(FirecrackerPolicy {
        jailer_binary: jailer.clone(),
        firecracker_binary: vmm.clone(),
        kernel_image_sha256: format!("sha256:{}", "1".repeat(64)),
        rootfs_sha256: format!("sha256:{}", "2".repeat(64)),
        uid: 10001,
        gid: 10001,
        vcpu_count: 2,
        mem_size_mib: 256,
        seccomp_strict: true,
    });
    assert!(valid.validate().is_ok());

    let err = enforce_host_isolation(&valid)
        .expect_err("FirecrackerMicroVm MUST fail closed until real jailer launcher exists");
    assert!(
        err.contains("FAIL_CLOSED"),
        "expected FAIL_CLOSED error for FirecrackerMicroVm, got: {err}"
    );

    // Root UID fails closed in structural validation.
    let mut root_uid = valid.clone();
    if let HostIsolationPolicy::FirecrackerMicroVm(ref mut fc) = root_uid {
        fc.uid = 0;
    }
    assert!(enforce_host_isolation(&root_uid).is_err());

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

    let ll_net = LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![PathBuf::from("/tmp")],
        restrict_network: true,
    };
    let valid = HostIsolationPolicy::LandlockLsm(ll_net.clone());
    assert!(valid.validate().is_ok());

    // ABI below 4 MUST fail closed when restrict_network is true (no fail-open fallback).
    for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
        let err = validate_landlock_abi(&ll_net, abi).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED"),
            "expected FAIL_CLOSED for ABI {abi} with restrict_network=true, got: {err}"
        );
    }
    assert!(validate_landlock_abi(&ll_net, MIN_LANDLOCK_NET_ABI_VERSION).is_ok());

    // Explicit restrict_network=false remains compatible with ABI 1..=3.
    let mut ll_fs_only = ll_net.clone();
    ll_fs_only.restrict_network = false;
    for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
        assert!(validate_landlock_abi(&ll_fs_only, abi).is_ok());
    }

    // If the host kernel lacks Landlock or ABI v4, enforcement MUST fail closed.
    if arkhe_barrier::host_isolation::probe_landlock_abi()
        .is_none_or(|abi| abi < MIN_LANDLOCK_NET_ABI_VERSION)
    {
        let err = enforce_host_isolation(&valid).unwrap_err();
        assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn landlock_v4_child_process_denies_tcp_bind_and_connect_with_eacces() {
    use std::net::{TcpListener, TcpStream};
    use std::process::Command;

    const CHILD_ENV: &str = "ARKHE_TEST_LANDLOCK_NET_CHILD";
    const PORT_ENV: &str = "ARKHE_TEST_LANDLOCK_TARGET_PORT";

    if std::env::var_os(CHILD_ENV).is_some() {
        let target_port: u16 = std::env::var(PORT_ENV)
            .expect("target port env")
            .parse()
            .expect("valid u16 port");
        let policy = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
            min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![PathBuf::from("/tmp")],
            restrict_network: true,
        });
        let attestation =
            enforce_host_isolation(&policy).expect("Landlock ABI >= 4 enforcement in child");
        assert!(attestation.enforced);
        assert!(attestation.network_restricted);
        assert!(attestation.landlock_abi_version >= Some(MIN_LANDLOCK_NET_ABI_VERSION));

        let bind_err = TcpListener::bind("127.0.0.1:0")
            .expect_err("TCP bind MUST fail with EACCES under Landlock v4 restrict_network");
        assert_eq!(
            bind_err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "expected PermissionDenied (EACCES) on bind, got: {bind_err:?}"
        );
        assert_eq!(bind_err.raw_os_error(), Some(libc::EACCES));

        let connect_err = TcpStream::connect(("127.0.0.1", target_port))
            .expect_err("TCP connect MUST fail with EACCES under Landlock v4 restrict_network");
        assert_eq!(
            connect_err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "expected PermissionDenied (EACCES) on connect, got: {connect_err:?}"
        );
        assert_eq!(connect_err.raw_os_error(), Some(libc::EACCES));
        return;
    }

    let Some(abi) = arkhe_barrier::host_isolation::probe_landlock_abi() else {
        // Host kernel lacks Landlock LSM: verify enforce_host_isolation fails closed.
        let policy = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
            min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![PathBuf::from("/tmp")],
            restrict_network: true,
        });
        let err = enforce_host_isolation(&policy).unwrap_err();
        assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
        return;
    };

    if abi < MIN_LANDLOCK_NET_ABI_VERSION {
        let policy = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![PathBuf::from("/tmp")],
            restrict_network: true,
        });
        let err = enforce_host_isolation(&policy).unwrap_err();
        assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
        return;
    }

    // Host supports Landlock ABI >= 4: run confinement in an isolated child process.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind parent loopback listener");
    let target_port = listener.local_addr().unwrap().port();
    let exe = std::env::current_exe().expect("current test binary");
    let output = Command::new(exe)
        .args([
            "--exact",
            "landlock_v4_child_process_denies_tcp_bind_and_connect_with_eacces",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env(PORT_ENV, target_port.to_string())
        .output()
        .expect("spawn child test process");
    drop(listener);
    assert!(
        output.status.success(),
        "Landlock v4 child process test failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn unsealed_sandbox_config_contracts_match_backlog_a01() {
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
        Some("CANDIDATE_NOT_FROZEN")
    );
    let runtime_cap = cap_status["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_str() == Some("candidate-runtime"))
        .expect("candidate-runtime entry");
    assert_eq!(
        runtime_cap["status"].as_str(),
        Some("OBSERVATIONS_COMPLETE")
    );

    let contract_raw =
        fs::read_to_string(repo_root.join("config/runtime-unified-contract.json")).unwrap();
    let contract: serde_json::Value = serde_json::from_str(&contract_raw).unwrap();
    assert_eq!(
        contract["state"].as_str(),
        Some("DRAFT_NOT_SEALED_NOT_EXECUTED")
    );
    assert_eq!(contract["execution_enabled"].as_bool(), Some(false));
    assert_eq!(contract["runtime_verified"].as_bool(), Some(false));
    assert_eq!(
        contract["runtime"]["sealed_qualification_digest_required"].as_bool(),
        Some(true)
    );

    let backlog_raw =
        fs::read_to_string(repo_root.join("config/implementation-backlog.json")).unwrap();
    let backlog: serde_json::Value = serde_json::from_str(&backlog_raw).unwrap();
    assert_eq!(backlog["runtime_verified"].as_bool(), Some(false));
    let a01 = backlog["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"].as_str() == Some("A01"))
        .expect("backlog item A01");
    assert_eq!(a01["state"].as_str(), Some("OBSERVATIONS_COMPLETE"));
    assert_eq!(a01["execution_authority"].as_bool(), Some(false));
}
