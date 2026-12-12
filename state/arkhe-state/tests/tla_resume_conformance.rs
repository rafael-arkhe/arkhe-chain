//! Rust trace conformance test against `formal/spec/resume.tla`.
//!
//! Verifies deterministic fail-closed `Unavailable` outcomes and that no `Resumed`
//! state is reachable for `Kind::Atomic` or unconfigured `Kind::Journal`.

use arkhe_state::{resume, Kind, Resume, UnavailableReason};

#[test]
fn rust_resume_trace_conforms_to_resume_tla() {
    // Atomic always returns Unavailable(NotImplemented) deterministically across repeated steps.
    let first_atomic = resume(Kind::Atomic);
    for _ in 0..8 {
        let observed = resume(Kind::Atomic);
        assert_eq!(
            observed,
            Resume::Unavailable(UnavailableReason::NotImplemented)
        );
        assert_eq!(observed, first_atomic);
    }

    // Without database configuration, Kind::Journal also fails closed as Unavailable.
    if std::env::var("ARKHE_STATE_DATABASE_URL").is_err() && std::env::var("DATABASE_URL").is_err()
    {
        let first_journal = resume(Kind::Journal);
        for _ in 0..8 {
            let observed = resume(Kind::Journal);
            assert!(matches!(observed, Resume::Unavailable(_)));
            assert_eq!(observed, first_journal);
        }
    }
}
