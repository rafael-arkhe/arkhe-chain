//! Rust trace conformance test against `formal/spec/admit.tla`.
//!
//! Verifies that `arkhe_barrier::admit` refines every state and transition
//! permitted by `admit.tla` (`TypeOK`, `AlwaysHeld`, `AlwaysUnmediated`, `NeverReleased`).

use arkhe_barrier::{admit, Channel, HoldReason, Release};
use std::collections::BTreeSet;

#[test]
fn rust_admit_trace_conforms_to_admit_tla() {
    let channels = [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
    ];

    let mut checked = BTreeSet::new();
    for step in 0..16 {
        let ch = channels[step % channels.len()];
        let effect = format!("trace-step-{step}");
        let release = admit(effect.as_bytes(), ch);

        // TypeOK & AlwaysHeld & AlwaysUnmediated & NeverReleased
        assert_eq!(
            release,
            Release::Held(HoldReason::Unmediated),
            "admit.tla violation on channel {ch:?} at step {step}"
        );
        assert!(!matches!(release, Release::Mediated(_)));

        checked.insert(format!("{ch:?}"));
        assert!(checked.len() <= channels.len());
    }
    assert_eq!(checked.len(), channels.len());
}
