//! End-to-end and adversarial tests for `SafetyEpochLease` verification and immediate
//! host-local E-stop invalidation in `arkhe-safety-daemon`.

mod common;

use arkhe_kernel::{
    kill_switch_model::EStopState,
    safety_lease::{
        derive_evm_proof_hash, SafetyEpochLease, SafetyEpochLeaseVerifier, SafetyLeaseError,
        SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
    },
};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    clamp::{ActuatorCommand, JointLimits},
    ipc::{SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{MockMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_signed_lease(
    height: u64,
    epoch_id: u64,
    issued_at: u64,
    ttl_secs: u64,
    safety_veto_active: bool,
    signing_key: &SigningKey,
) -> SafetyEpochLease {
    let proof = derive_evm_proof_hash(height, issued_at, "juno_hash_nominal");
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id,
        juno_block_height: height,
        juno_block_time_secs: issued_at,
        juno_block_hash: "juno_hash_nominal".into(),
        evm_proof_hash: hex::encode(proof),
        global_estop: false,
        safety_veto_active,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: issued_at,
        ttl_secs,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with("dist-v1", signing_key);
    lease
}

fn make_engine(
    cmd_key: &SigningKey,
    lease_key: &SigningKey,
    bus: SharedMemoryLeaseBus,
) -> (SafetyPlaneEngine, Arc<MockMonotonicClock>) {
    let mut limits = HashMap::new();
    limits.insert(
        "hip_left".into(),
        JointLimits {
            joint_id: "hip_left".into(),
            max_torque_nm: 60.0,
            max_velocity_rad_s: 8.0,
            min_position_rad: -2.0,
            max_position_rad: 2.0,
        },
    );
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("dist-v1", lease_key.verifying_key())
            .with_bus(bus),
    );
    let audit_log_path = std::env::temp_dir().join(format!(
        "arkhe-safety-daemon-lease-audit-{}-{}.jsonl",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let receipt_key = SigningKey::from_bytes(&[0x56u8; 32]);
    let (audit_journal, _audit_thread) = AuditJournalHandle::spawn(
        audit_log_path,
        receipt_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let engine = common::build_test_engine(
        SafetyPlaneConfig {
            arkhe_uids: vec![1000],
            operator_uids: vec![2000],
            limits,
            initial_joints: Vec::new(),
            verifying_key: Some(cmd_key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: Vec::new(),
        },
        clock.clone(),
        receipt_key,
        audit_journal,
    )
    .expect("construct safety plane engine")
    .with_lease_verifier(verifier);
    (engine, clock)
}

fn signed_actuator_cmd(cmd_key: &SigningKey, nonce: u64) -> ActuatorCommand {
    let mut cmd = ActuatorCommand {
        joint_id: "hip_left".into(),
        torque_nm: 10.0,
        velocity_rad_s: 1.0,
        position_rad: 0.1,
        payload_nonce: nonce,
        auth_token_hex: None,
    };
    let sig = cmd_key.sign(&cmd.signing_digest());
    cmd.auth_token_hex = Some(hex::encode(sig.to_bytes()));
    cmd
}

#[test]
fn daemon_enforces_safety_epoch_lease_and_invalidates_shared_bus_on_local_estop() {
    let cmd_key = SigningKey::from_bytes(&[0x12u8; 32]);
    let lease_key = SigningKey::from_bytes(&[0x34u8; 32]);
    let lease_path = std::env::temp_dir().join(format!(
        "arkhe-safety-daemon-lease-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&lease_path);
    let bus = SharedMemoryLeaseBus::new(&lease_path);
    let (engine, clock) = make_engine(&cmd_key, &lease_key, bus.clone());

    // 1. Missing lease -> fail-closed (no release, no signed receipt)
    let resp_missing = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: signed_actuator_cmd(&cmd_key, 1),
        },
    );
    assert!(!resp_missing.ok);
    assert_eq!(resp_missing.code, "REJECTED_SAFETY_LEASE");
    assert!(resp_missing.receipt.is_none());

    // 2. Nominal v2 lease -> actuation released with signed receipt
    assert_eq!(SAFETY_EPOCH_LEASE_VERSION, 2);
    let t0 = now_unix();
    let nominal = make_signed_lease(200, 1, t0, 30, false, &lease_key);
    assert!(nominal
        .canonical_signing_bytes()
        .starts_with(b"ARKHE:SAFETY:EPOCH_LEASE:v2\0"));
    // Legacy v1 lease on shared-memory bus must be rejected fail-closed
    let mut legacy_v1 = nominal.clone();
    legacy_v1.version = 1;
    bus.write_lease(&legacy_v1).unwrap();
    let resp_v1 = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: signed_actuator_cmd(&cmd_key, 99),
        },
    );
    assert!(!resp_v1.ok);
    assert_eq!(resp_v1.code, "REJECTED_SAFETY_LEASE");
    assert!(resp_v1.receipt.is_none());

    // Golden v2 vector must match canonical bytes
    let golden: serde_json::Value =
        serde_json::from_str(arkhe_kernel::safety_lease::GOLDEN_VECTORS_V2_JSON)
            .expect("parse golden v2 vectors");
    let golden_nominal: SafetyEpochLease =
        serde_json::from_value(golden["nominal_none"]["lease"].clone()).unwrap();
    assert_eq!(
        hex::encode(golden_nominal.canonical_signing_bytes()),
        golden["nominal_none"]["canonical_signing_bytes_hex"]
            .as_str()
            .unwrap()
    );

    bus.write_lease(&nominal).unwrap();
    let resp_ok = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: signed_actuator_cmd(&cmd_key, 2),
        },
    );
    assert!(resp_ok.ok, "expected nominal lease to allow actuation");
    assert!(resp_ok.receipt.is_some());

    // 3. On-chain SAFETY_VETO -> immediately blocked
    let vetoed = make_signed_lease(201, 2, t0, 30, true, &lease_key);
    bus.write_lease(&vetoed).unwrap();
    let resp_veto = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: signed_actuator_cmd(&cmd_key, 3),
        },
    );
    assert!(!resp_veto.ok);
    assert_eq!(resp_veto.code, "REJECTED_SAFETY_LEASE");
    assert!(resp_veto.receipt.is_none());

    // 4. Restore nominal at height 202, then verify 10 ms tick supervision and 500 ms active-stop watchdog stay sovereign
    let nominal2 = make_signed_lease(202, 3, t0, 30, false, &lease_key);
    bus.write_lease(&nominal2).unwrap();
    clock.advance_ms(15);
    let (_state_warn, level_warn) = engine.tick_watchdog();
    assert_eq!(
        level_warn,
        arkhe_safety_daemon::watchdog::WatchdogLevel::TickWarning
    );
    clock.advance_ms(500);
    let (state, level) = engine.tick_watchdog();
    assert_eq!(state, EStopState::ActiveStop);
    assert_eq!(
        level,
        arkhe_safety_daemon::watchdog::WatchdogLevel::ActiveStopEscalated
    );
    let resp_wd = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: signed_actuator_cmd(&cmd_key, 4),
        },
    );
    assert!(
        !resp_wd.ok,
        "monotonic watchdog must remain sovereign over valid lease"
    );

    // 5. Local TriggerEStop immediately invalidates shared-memory lease for co-located runtimes.
    // Because `bus.invalidate_local` mutates the SHM JSON without the Ed25519 lease signing key,
    // peers fail closed with `InvalidSignature`.
    let _ = engine.handle_command(
        1000,
        None,
        SafetyIpcCommand::TriggerEStop {
            reason: "operator_emergency".into(),
        },
    );
    let peer_verifier =
        SafetyEpochLeaseVerifier::with_single_key("dist-v1", lease_key.verifying_key())
            .with_bus(bus.clone());
    assert!(matches!(
        peer_verifier.verify_from_bus(),
        Err(SafetyLeaseError::InvalidSignature { .. })
    ));

    // 6. A revocation lease signed by the trusted key surfaces `LocalEStopRevoked` explicitly.
    let mut signed_revoked = nominal2.clone();
    signed_revoked.local_estop_revoked = true;
    signed_revoked.global_estop = true;
    signed_revoked.revocation_reason = Some("operator_emergency".into());
    signed_revoked.signatures.clear();
    signed_revoked.sign_with("dist-v1", &lease_key);
    bus.write_lease(&signed_revoked).unwrap();
    assert!(matches!(
        peer_verifier.verify_from_bus(),
        Err(SafetyLeaseError::LocalEStopRevoked(msg)) if msg == "operator_emergency"
    ));

    let _ = std::fs::remove_file(&lease_path);
}
