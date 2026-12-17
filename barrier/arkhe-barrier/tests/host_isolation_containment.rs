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

fn sha256_prefixed(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

#[cfg(unix)]
fn make_executable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn firecracker_verifies_image_digests_probes_kvm_and_launches_jailer() {
    let tmp = std::env::temp_dir().join(format!("arkhe-fc-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let args_log = tmp.join("jailer-args.log");
    let jailer = tmp.join("jailer");
    let vmm = tmp.join("firecracker");
    let failing_jailer = tmp.join("failing-jailer");
    fs::write(
        &jailer,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
            args_log.display()
        ),
    )
    .unwrap();
    fs::write(&vmm, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(&failing_jailer, b"#!/bin/sh\nexit 17\n").unwrap();
    #[cfg(unix)]
    {
        make_executable(&jailer);
        make_executable(&vmm);
        make_executable(&failing_jailer);
    }

    let kernel_bytes = b"arkhe-pinned-guest-vmlinux-v1";
    let rootfs_bytes = b"arkhe-pinned-readonly-rootfs-v1";
    let kernel_img = tmp.join("vmlinux.bin");
    let rootfs_img = tmp.join("rootfs.ext4");
    fs::write(&kernel_img, kernel_bytes).unwrap();
    fs::write(&rootfs_img, rootfs_bytes).unwrap();

    let mock_kvm = tmp.join("mock-kvm");
    fs::write(&mock_kvm, b"kvm-ready").unwrap();

    let fc = FirecrackerPolicy {
        jailer_binary: jailer.clone(),
        firecracker_binary: vmm.clone(),
        kernel_image_path: kernel_img.clone(),
        kernel_image_sha256: sha256_prefixed(kernel_bytes),
        rootfs_path: rootfs_img.clone(),
        rootfs_sha256: sha256_prefixed(rootfs_bytes),
        uid: 10001,
        gid: 10001,
        vcpu_count: 1,
        mem_size_mib: 128,
        seccomp_strict: true,
    };
    let policy = HostIsolationPolicy::FirecrackerMicroVm(fc.clone());
    let policy_digest = policy.digest();

    // 1. Tampered kernel image MUST fail closed before launch.
    let mut tampered_kernel = fc.clone();
    tampered_kernel.kernel_image_sha256 = format!("sha256:{}", "0".repeat(64));
    let err = arkhe_barrier::enforce_firecracker_with_kvm_path(
        &tampered_kernel,
        &mock_kvm,
        vec![],
        policy_digest,
    )
    .unwrap_err();
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("SHA-256 digest mismatch"),
        "expected kernel digest mismatch error, got: {err}"
    );

    // 2. Tampered rootfs image MUST fail closed before launch.
    let mut tampered_rootfs = fc.clone();
    tampered_rootfs.rootfs_sha256 = format!("sha256:{}", "f".repeat(64));
    let err = arkhe_barrier::enforce_firecracker_with_kvm_path(
        &tampered_rootfs,
        &mock_kvm,
        vec![],
        policy_digest,
    )
    .unwrap_err();
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("SHA-256 digest mismatch"),
        "expected rootfs digest mismatch error, got: {err}"
    );

    // 3. Missing /dev/kvm MUST fail closed before launch.
    let missing_kvm = tmp.join("no-such-kvm");
    let err =
        arkhe_barrier::enforce_firecracker_with_kvm_path(&fc, &missing_kvm, vec![], policy_digest)
            .unwrap_err();
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("KVM device"),
        "expected KVM probe failure, got: {err}"
    );

    // 4. On hosts without /dev/kvm, enforce_host_isolation MUST fail closed (no .is_file() stub).
    if !std::path::Path::new(arkhe_barrier::DEFAULT_KVM_DEVICE_PATH).exists() {
        let err = enforce_host_isolation(&policy).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("/dev/kvm"),
            "expected /dev/kvm fail-closed on non-KVM host, got: {err}"
        );
    }

    // 5. Root UID fails closed.
    let mut root_uid = fc.clone();
    root_uid.uid = 0;
    assert!(arkhe_barrier::enforce_firecracker_with_kvm_path(
        &root_uid,
        &mock_kvm,
        vec![],
        policy_digest,
    )
    .is_err());

    // 6. Non-zero jailer exit fails closed.
    let mut bad_jailer = fc.clone();
    bad_jailer.jailer_binary = failing_jailer;
    let err = arkhe_barrier::enforce_firecracker_with_kvm_path(
        &bad_jailer,
        &mock_kvm,
        vec![],
        policy_digest,
    )
    .unwrap_err();
    assert!(
        err.contains("FAIL_CLOSED") && err.contains("exited immediately"),
        "expected jailer exit failure, got: {err}"
    );

    // 7. Verified kernel + rootfs + KVM launches jailer with strict seccomp level 2 & cgroup v2 limits.
    let attestation = arkhe_barrier::enforce_firecracker_with_kvm_path(
        &fc,
        &mock_kvm,
        vec!["lockdown".into()],
        policy_digest,
    )
    .expect("verified firecracker policy should launch jailer");
    assert_eq!(attestation.backend, "firecracker-microvm");
    assert!(attestation.enforced);
    assert!(attestation.kvm_verified);
    assert!(attestation.network_restricted);
    assert!(attestation.jailer_pid.is_some());
    assert_eq!(
        attestation.verified_kernel_sha256.as_deref(),
        Some(fc.kernel_image_sha256.as_str())
    );
    assert_eq!(
        attestation.verified_rootfs_sha256.as_deref(),
        Some(fc.rootfs_sha256.as_str())
    );

    let recorded = fs::read_to_string(&args_log).expect("jailer args log");
    let args: Vec<&str> = recorded.lines().collect();
    assert!(
        args.windows(2).any(|w| w == ["--uid", "10001"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2).any(|w| w == ["--gid", "10001"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2).any(|w| w == ["--cgroup-version", "2"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--cgroup", "memory.max=134217728"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--cgroup", "memory.swap.max=0"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--cgroup", "cpu.max=50000 100000"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2).any(|w| w == ["--cgroup", "pids.max=16"]),
        "args: {args:?}"
    );
    assert!(
        args.windows(2).any(|w| w == ["--seccomp-level", "2"]),
        "args: {args:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn landlock_policy_enforces_abi_v4_tcp_restriction_and_fails_closed_below_v4() {
    let invalid = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("relative/path")],
        allowed_rw_paths: vec![],
        restrict_network: true,
    });
    assert!(invalid.validate().is_err());

    let net_restricted = LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![PathBuf::from("/tmp")],
        restrict_network: true,
    };
    let valid = HostIsolationPolicy::LandlockLsm(net_restricted.clone());
    assert!(valid.validate().is_ok());

    // Landlock ABI below 4 MUST fail closed when restrict_network is true.
    for abi in 1..=3 {
        let err =
            arkhe_barrier::validate_landlock_abi_for_policy(&net_restricted, abi).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("ABI 4"),
            "ABI {abi} should fail closed for restrict_network, got: {err}"
        );
        #[cfg(target_os = "linux")]
        assert!(
            arkhe_barrier::host_isolation::build_landlock_ruleset_attr(&net_restricted, abi)
                .is_err()
        );
    }

    // Landlock ABI >= 4 sets handled_access_net = BIND_TCP | CONNECT_TCP.
    arkhe_barrier::validate_landlock_abi_for_policy(&net_restricted, 4).unwrap();
    #[cfg(target_os = "linux")]
    {
        let (attr, size) =
            arkhe_barrier::host_isolation::build_landlock_ruleset_attr(&net_restricted, 4).unwrap();
        assert_eq!(
            attr.handled_access_net,
            arkhe_barrier::LANDLOCK_ACCESS_NET_TCP_ALL
        );
        assert_eq!(
            size,
            std::mem::size_of::<arkhe_barrier::host_isolation::LandlockRulesetAttr>()
        );
    }

    // When the host kernel does not expose Landlock LSM (or ABI < 4), enforcement MUST fail closed.
    match arkhe_barrier::host_isolation::probe_landlock_abi() {
        None => {
            let err = enforce_host_isolation(&valid).unwrap_err();
            assert!(err.contains("FAIL_CLOSED"), "unexpected error: {err}");
        }
        Some(abi) if abi < 4 => {
            let err = enforce_host_isolation(&valid).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED") && err.contains("ABI 4"),
                "unexpected error on ABI {abi}: {err}"
            );
        }
        Some(_) => {
            // Live kernel Landlock ABI >= 4 test in an isolated forked child process so
            // TCP restrictions do not affect other tests in this process.
            #[cfg(target_os = "linux")]
            {
                use std::net::{TcpListener, TcpStream};
                let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let target_addr = host_listener.local_addr().unwrap();

                // SAFETY: Single-action fork in test verifying kernel Landlock TCP denial.
                let pid = unsafe { libc::fork() };
                assert!(pid >= 0, "fork failed");
                if pid == 0 {
                    let ok = enforce_host_isolation(&valid).is_ok()
                        && TcpListener::bind("127.0.0.1:0").is_err()
                        && TcpStream::connect(target_addr).is_err();
                    unsafe { libc::_exit(if ok { 0 } else { 1 }) };
                }
                let mut status: libc::c_int = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                assert!(
                    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                    "Landlock ABI v4 child process failed to deny TCP bind and connect"
                );
            }
        }
    }
}

#[test]
fn runtime_contract_preserves_unsealed_pre_review_state_and_no_auto_seal() {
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
        Some("READY_FOR_SEAL_PENDING_REVIEW")
    );

    let contract_raw =
        fs::read_to_string(repo_root.join("config/runtime-unified-contract.json")).unwrap();
    let contract: serde_json::Value = serde_json::from_str(&contract_raw).unwrap();
    assert_eq!(contract["state"].as_str(), Some("READY_FOR_SEAL"));
    assert_eq!(contract["execution_enabled"].as_bool(), Some(false));
    assert_eq!(contract["runtime_verified"].as_bool(), Some(false));
    assert_eq!(
        contract["decision"]["automatic_runtime_verified_transition"].as_bool(),
        Some(false)
    );
    assert_eq!(contract["remaining_work"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        contract["runtime"]["sealed_qualification_digest_required"].as_bool(),
        Some(true)
    );
}
