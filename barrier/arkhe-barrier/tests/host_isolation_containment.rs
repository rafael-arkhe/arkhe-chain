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

    // Landlock ABI below 4 MUST fail closed when restrict_network is true (no fail-open fallback).
    for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
        let err = validate_landlock_abi(&net_restricted, abi).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("ABI 4"),
            "ABI {abi} should fail closed for restrict_network, got: {err}"
        );
        assert!(arkhe_barrier::validate_landlock_abi_for_policy(&net_restricted, abi).is_err());
        #[cfg(target_os = "linux")]
        assert!(
            arkhe_barrier::host_isolation::build_landlock_ruleset_attr(&net_restricted, abi)
                .is_err()
        );
    }

    // Landlock ABI >= 4 sets handled_access_net = BIND_TCP | CONNECT_TCP.
    validate_landlock_abi(&net_restricted, MIN_LANDLOCK_NET_ABI_VERSION).unwrap();
    #[cfg(target_os = "linux")]
    {
        let (attr, size) = arkhe_barrier::host_isolation::build_landlock_ruleset_attr(
            &net_restricted,
            MIN_LANDLOCK_NET_ABI_VERSION,
        )
        .unwrap();
        assert_eq!(
            attr.handled_access_net,
            arkhe_barrier::LANDLOCK_ACCESS_NET_TCP_ALL
        );
        assert_eq!(
            size,
            std::mem::size_of::<arkhe_barrier::host_isolation::LandlockRulesetAttr>()
        );
    }

    // Explicit restrict_network=false remains compatible with ABI 1..=3.
    let mut ll_fs_only = net_restricted.clone();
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

#[test]
fn test_production_sandbox_rejects_firecracker_and_landlock_without_permissive_fallback() {
    use arkhe_barrier::{
        enforce_host_isolation_for_mode, reject_permissive_fallback_env_with,
        validate_host_isolation_for_mode, SandboxRuntimeMode,
        FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS,
    };

    // 1. Modo de runtime faz fallback fail-closed para Production quando ausente ou desconhecido.
    assert_eq!(
        SandboxRuntimeMode::from_env_value(None),
        SandboxRuntimeMode::Production
    );
    assert_eq!(
        SandboxRuntimeMode::from_env_value(Some("")),
        SandboxRuntimeMode::Production
    );
    assert_eq!(
        SandboxRuntimeMode::from_env_value(Some("production")),
        SandboxRuntimeMode::Production
    );
    assert_eq!(
        SandboxRuntimeMode::from_env_value(Some("staging")),
        SandboxRuntimeMode::Production
    );
    assert_eq!(
        SandboxRuntimeMode::from_env_value(Some("development")),
        SandboxRuntimeMode::Development
    );

    // 2. Ausência de política de sandbox (`None`) falha fechado em produção (sem fallback sem isolamento).
    let missing_err =
        validate_host_isolation_for_mode(None, SandboxRuntimeMode::Production).unwrap_err();
    assert!(
        missing_err.contains("FAIL_CLOSED") && missing_err.contains("permissive"),
        "esperado erro FAIL_CLOSED para host_isolation ausente, obtido: {missing_err}"
    );
    let enforce_missing_err =
        enforce_host_isolation_for_mode(None, SandboxRuntimeMode::Production).unwrap_err();
    assert!(enforce_missing_err.contains("FAIL_CLOSED"));

    // 3. Qualquer variável de ambiente de fallback permissivo falha fechado em produção.
    for var in FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS {
        for permissive_val in ["1", "true", "permissive", "unconfined"] {
            let err = reject_permissive_fallback_env_with(SandboxRuntimeMode::Production, |k| {
                (k == *var).then(|| permissive_val.to_owned())
            })
            .unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED") && err.contains(var),
                "esperado bloqueio FAIL_CLOSED para {var}={permissive_val}, obtido: {err}"
            );
        }
        // Valores explicitamente desabilitados permanecem aceitos.
        assert!(
            reject_permissive_fallback_env_with(SandboxRuntimeMode::Production, |k| {
                (k == *var).then(|| "false".to_owned())
            })
            .is_ok()
        );
    }

    // 4. Em produção, Landlock sem `restrict_network: true` ou com `min_abi_version < 4` falha fechado
    //    (proibido degradar silenciosamente para filesystem-only ou ABI < 4).
    let ll_no_net = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![PathBuf::from("/tmp")],
        restrict_network: false,
    });
    let no_net_err =
        validate_host_isolation_for_mode(Some(&ll_no_net), SandboxRuntimeMode::Production)
            .unwrap_err();
    assert!(
        no_net_err.contains("FAIL_CLOSED") && no_net_err.contains("restrict_network=true"),
        "Landlock sem restrict_network deve falhar fechado em produção, obtido: {no_net_err}"
    );
    assert!(
        enforce_host_isolation_for_mode(Some(&ll_no_net), SandboxRuntimeMode::Production).is_err()
    );

    let ll_low_abi = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![PathBuf::from("/etc")],
        allowed_rw_paths: vec![PathBuf::from("/tmp")],
        restrict_network: true,
    });
    let low_abi_err =
        validate_host_isolation_for_mode(Some(&ll_low_abi), SandboxRuntimeMode::Production)
            .unwrap_err();
    assert!(
        low_abi_err.contains("FAIL_CLOSED") && low_abi_err.contains("min_abi_version"),
        "Landlock com ABI < 4 deve falhar fechado em produção, obtido: {low_abi_err}"
    );

    // 5. Em produção, Firecracker inválido (`seccomp_strict: false` ou binário/KVM ausente) falha fechado
    //    sem degradar silenciosamente para Landlock ou execução sem isolamento.
    let fc_no_seccomp = HostIsolationPolicy::FirecrackerMicroVm(FirecrackerPolicy {
        jailer_binary: PathBuf::from("/usr/bin/jailer"),
        firecracker_binary: PathBuf::from("/usr/bin/firecracker"),
        kernel_image_path: PathBuf::from("/var/lib/arkhe/vmlinux"),
        kernel_image_sha256: format!("sha256:{}", "a".repeat(64)),
        rootfs_path: PathBuf::from("/var/lib/arkhe/rootfs.ext4"),
        rootfs_sha256: format!("sha256:{}", "b".repeat(64)),
        uid: 10001,
        gid: 10001,
        vcpu_count: 1,
        mem_size_mib: 128,
        seccomp_strict: false,
    });
    let fc_seccomp_err =
        enforce_host_isolation_for_mode(Some(&fc_no_seccomp), SandboxRuntimeMode::Production)
            .unwrap_err();
    assert!(
        fc_seccomp_err.contains("FAIL_CLOSED") && fc_seccomp_err.contains("seccomp_strict"),
        "Firecracker sem seccomp_strict deve falhar fechado em produção, obtido: {fc_seccomp_err}"
    );

    let fc_missing_bins = HostIsolationPolicy::FirecrackerMicroVm(FirecrackerPolicy {
        jailer_binary: PathBuf::from("/nonexistent/arkhe-jailer"),
        firecracker_binary: PathBuf::from("/nonexistent/arkhe-firecracker"),
        kernel_image_path: PathBuf::from("/nonexistent/vmlinux"),
        kernel_image_sha256: format!("sha256:{}", "a".repeat(64)),
        rootfs_path: PathBuf::from("/nonexistent/rootfs.ext4"),
        rootfs_sha256: format!("sha256:{}", "b".repeat(64)),
        uid: 10001,
        gid: 10001,
        vcpu_count: 1,
        mem_size_mib: 128,
        seccomp_strict: true,
    });
    let fc_missing_err =
        enforce_host_isolation_for_mode(Some(&fc_missing_bins), SandboxRuntimeMode::Production)
            .unwrap_err();
    assert!(
        fc_missing_err.contains("FAIL_CLOSED") && fc_missing_err.contains("jailer binary not found"),
        "Firecracker ausente deve falhar fechado em produção sem fallback, obtido: {fc_missing_err}"
    );
}

#[test]
fn podman_container_spec_enforces_hardening_flags_and_fails_closed_when_weakened() {
    use arkhe_barrier::container::MountSpec;

    let image = format!("sha256:{}", "d".repeat(64));
    let spec = ContainerIsolationSpec::hardened_default();
    let args = spec.podman_args(&image, "arkhe-sandbox-test").unwrap();

    // Presença obrigatória de flags de endurecimento no comando Podman.
    for required in [
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--network=none",
        "--ipc=none",
        "10001:10001",
    ] {
        assert!(
            args.iter().any(|a| a == required),
            "flag obrigatória ausente em podman_args: {required}"
        );
    }
    assert!(
        args.iter()
            .any(|a| a.starts_with("/tmp:rw,noexec,nosuid,size=")),
        "/tmp deve montar com noexec,nosuid"
    );

    // Enfraquecer qualquer invariante de contenção deve falhar fechado.
    type SpecMutator = fn(&mut ContainerIsolationSpec);
    let weakened_cases: &[(&str, SpecMutator)] = &[
        ("no_new_privileges=false", |s| s.no_new_privileges = false),
        ("drop_all_caps=false", |s| s.drop_all_caps = false),
        ("read_only_rootfs=false", |s| s.read_only_rootfs = false),
        ("rootless=false", |s| s.rootless = false),
        ("uid=0", |s| s.uid = 0),
        ("gid=0", |s| s.gid = 0),
        ("tmp_noexec=false", |s| s.tmp_noexec = false),
        ("writable_host_mount", |s| {
            s.filesystem_mounts.push(MountSpec {
                host_path: PathBuf::from("/tmp/arkhe-ro"),
                container_path: PathBuf::from("/input"),
                read_only: false,
            });
        }),
    ];

    for &(label, mutate) in weakened_cases {
        let mut weakened = spec.clone();
        mutate(&mut weakened);
        assert_eq!(
            weakened.podman_args(&image, "arkhe-weakened"),
            Err(HoldReason::ContainerIsolationNotVerified),
            "enfraquecimento '{label}' deveria falhar fechado em podman_args"
        );
    }

    // Imagem mutável (não pinada por sha256) também falha fechado.
    assert_eq!(
        spec.podman_args("docker.io/library/alpine:latest", "arkhe-mutable"),
        Err(HoldReason::ContainerIsolationNotVerified)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn landlock_child_process_enforces_no_new_privileges_and_blocks_outside_dir_access() {
    let abi = arkhe_barrier::host_isolation::probe_landlock_abi();
    if abi.unwrap_or(0) < 1 {
        let probe_policy = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![],
            restrict_network: false,
        });
        let err = enforce_host_isolation(&probe_policy).unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED"),
            "sem Landlock no kernel, enforce_host_isolation deve falhar fechado: {err}"
        );
        eprintln!(
            "SKIP_KERNEL_UNSUPPORTED: host Linux kernel sem Landlock ABI >= 1 (detectado: {abi:?}); \
             enforce_host_isolation confirmado fail-closed"
        );
        return;
    }

    let base = std::env::temp_dir().join(format!("arkhe-landlock-fs-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let allowed_dir = base.join("allowed");
    let forbidden_dir = base.join("forbidden");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&forbidden_dir).unwrap();
    let allowed_file = allowed_dir.join("ok.txt");
    let forbidden_file = forbidden_dir.join("secret.txt");
    fs::write(&allowed_file, b"allowed-data").unwrap();
    fs::write(&forbidden_file, b"forbidden-canary").unwrap();

    let policy = HostIsolationPolicy::LandlockLsm(LandlockPolicy {
        min_abi_version: 1,
        allowed_read_paths: vec![allowed_dir.clone(), PathBuf::from("/proc/self")],
        allowed_rw_paths: vec![],
        restrict_network: false,
    });

    // Executa confinamento real em processo filho via fork() para não restringir o processo de teste.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork() falhou");
    if pid == 0 {
        let res = enforce_host_isolation(&policy);
        if res.is_err() {
            unsafe { libc::_exit(20) };
        }
        // 1. Verificar NoNewPrivs:\t1 em /proc/self/status
        let status = match fs::read_to_string("/proc/self/status") {
            Ok(s) => s,
            Err(_) => unsafe { libc::_exit(21) },
        };
        if !status.contains("NoNewPrivs:\t1") {
            unsafe { libc::_exit(22) };
        }
        // 2. Controle positivo: leitura dentro do diretório permitido funciona
        if fs::read(&allowed_file).is_err() {
            unsafe { libc::_exit(23) };
        }
        // 3. Acesso fora do diretório permitido DEVE falhar com EACCES
        match fs::File::open(&forbidden_file) {
            Ok(_) => unsafe { libc::_exit(24) },
            Err(err) if err.raw_os_error() == Some(libc::EACCES) => unsafe { libc::_exit(0) },
            Err(_) => unsafe { libc::_exit(25) },
        }
    }

    let mut status: libc::c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    let _ = fs::remove_dir_all(&base);
    assert_eq!(waited, pid, "waitpid falhou");
    assert!(
        libc::WIFEXITED(status),
        "processo filho Landlock encerrou anormalmente: status={status}"
    );
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "processo filho Landlock falhou na verificação de contenção (exit={})",
        libc::WEXITSTATUS(status)
    );
}
