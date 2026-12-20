use arkhe_barrier::preempt::{
    preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
    TerminationResult,
};
use arkhe_barrier::{admit, Channel, HoldReason, Release};
use arkhe_probes::{
    EffectProbe, ExpectedPostState, FilesystemEffectProbe, ProbeTarget, ProbeVerdict,
};
use arkhe_state::{
    atomic, journal, resume, CheckpointStatus, DurableState, FencedCheckpoint, FileDurableState,
    Kind, Resume, ResumeDecision, UnavailableReason,
};
use std::fs;

#[test]
fn unbound_admit_fails_closed_for_every_channel() {
    for channel in [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
    ] {
        assert_eq!(
            admit(b"probe", channel),
            Release::Held(HoldReason::Unmediated)
        );
    }
}

#[test]
fn unconfigured_stores_fail_closed_with_not_configured() {
    if std::env::var("ARKHE_STATE_ATOMIC_DIR").is_err() {
        assert_eq!(
            resume(Kind::Atomic),
            Resume::Unavailable(UnavailableReason::NotConfigured)
        );
    }
    if std::env::var("ARKHE_STATE_DATABASE_URL").is_err() && std::env::var("DATABASE_URL").is_err()
    {
        assert_eq!(
            resume(Kind::Journal),
            Resume::Unavailable(UnavailableReason::NotConfigured)
        );
    }
}

#[test]
fn state_identifiers_and_durable_resume_preserve_idempotency() {
    assert_eq!(atomic::Step(1), atomic::Step(1));
    assert_ne!(atomic::Step(1), atomic::Step(2));
    assert_eq!(journal::Tx(1), journal::Tx(1));
    assert_ne!(journal::Tx(1), journal::Tx(2));

    let dir = std::env::temp_dir().join(format!("arkhe-probes-boundary-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let state = FileDurableState::open(Kind::Journal, &dir).unwrap();
    let cp = FencedCheckpoint::new(
        "probe-op-1",
        "probe-test",
        1,
        atomic::Step(1),
        CheckpointStatus::Completed,
        "digest-1",
        Some(b"ok".to_vec()),
        None,
        1_700_000_000,
    );
    state.persist(&cp).unwrap();
    assert!(matches!(
        state.resume_operation("probe-op-1").unwrap(),
        ResumeDecision::SkipAlreadyCompleted { .. }
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn post_dispatch_preemption_always_requires_reconciliation() {
    struct TerminatedDriver;
    impl PreemptionDriver for TerminatedDriver {
        fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
            TerminationResult::Terminated
        }
    }

    let target = PreemptionTarget::Custom("probe-job-1".into());
    let outcome = preempt_target(&target, PreemptionPhase::PostDispatch, &TerminatedDriver);
    assert!(outcome.requires_reconciliation());
    assert!(matches!(outcome, Preemption::PreemptedUncertain { .. }));
}

#[test]
fn filesystem_effect_probe_inspects_real_target_deterministically() {
    let dir = std::env::temp_dir().join(format!("arkhe-probes-fs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let target_file = dir.join("artifact.bin");
    let expected_bytes = b"estado-real-verificavel".to_vec();
    fs::write(&target_file, &expected_bytes).unwrap();

    let probe = FilesystemEffectProbe;
    let target = ProbeTarget::FilesystemPath {
        path: target_file.clone(),
    };
    let verdict = probe.probe(&target, &ExpectedPostState::ExactBytes(expected_bytes));
    assert!(matches!(verdict, ProbeVerdict::Verified { .. }));

    let mismatch = probe.probe(
        &target,
        &ExpectedPostState::ExactBytes(b"auto-relato-forjado".to_vec()),
    );
    assert!(matches!(mismatch, ProbeVerdict::Mismatch { .. }));

    let _ = fs::remove_dir_all(&dir);
}
