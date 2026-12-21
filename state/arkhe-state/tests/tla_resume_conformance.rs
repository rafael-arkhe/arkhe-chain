//! Rust trace conformance test against `formal/spec/resume.tla`.
//!
//! Verifies `AtomicResumeNotImplemented`, `JournalResumeFailClosedWithoutValidDb`,
//! `ResumeFromDeterministic`, and `DeterministicResume` across `resume()` and
//! `resume_from()` for both `Kind::Atomic` and `Kind::Journal`.

use arkhe_state::{
    atomic::Step, persist_checkpoint, resume, resume_from, CheckpointStatus, FencedCheckpoint,
    Kind, Resume, ResumeOutcome, UnavailableReason,
};
use std::{fs, path::PathBuf};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-tla-resume-conformance-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn rust_resume_trace_conforms_to_resume_tla() {
    // 1. AtomicResumeFailClosedWithoutDir & DeterministicResume
    if std::env::var("ARKHE_STATE_ATOMIC_DIR").is_err() {
        let first_atomic = resume(Kind::Atomic);
        for _ in 0..8 {
            let observed = resume(Kind::Atomic);
            assert_eq!(
                observed,
                Resume::Unavailable(UnavailableReason::NotConfigured)
            );
            assert_eq!(observed, first_atomic);
        }
    }

    // 2. JournalResumeFailClosedWithoutValidDb: without DB env, Journal returns NotConfigured.
    if std::env::var("ARKHE_STATE_DATABASE_URL").is_err() && std::env::var("DATABASE_URL").is_err()
    {
        let first_journal = resume(Kind::Journal);
        for _ in 0..8 {
            let observed = resume(Kind::Journal);
            assert_eq!(
                observed,
                Resume::Unavailable(UnavailableReason::NotConfigured)
            );
            assert_eq!(observed, first_journal);
        }
    }

    // 3. ResumeFromDeterministic: Empty and Recovered states for both Atomic and Journal.
    for kind in [Kind::Atomic, Kind::Journal] {
        let label = match kind {
            Kind::Atomic => "atomic",
            Kind::Journal => "journal",
        };
        let dir = temp_dir(label);
        assert_eq!(resume_from(kind, &dir).unwrap(), ResumeOutcome::Empty);

        let cp = FencedCheckpoint::new(
            format!("op-{label}"),
            "conformance-runner",
            1,
            Step(1),
            CheckpointStatus::Prepared,
            "digest-conformance",
            None,
            None,
            1_700_000_100,
        );
        persist_checkpoint(kind, &dir, &cp).unwrap();

        let first_recovery = resume_from(kind, &dir).unwrap();
        assert_eq!(first_recovery, ResumeOutcome::Recovered(vec![cp]));
        for _ in 0..4 {
            assert_eq!(resume_from(kind, &dir).unwrap(), first_recovery);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
