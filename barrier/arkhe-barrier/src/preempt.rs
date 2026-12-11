//! Process and container preemption boundary.
//!
//! Preemption NEVER claims that an already-transmitted external request was
//! undone. Any preempted post-dispatch operation MUST transition to `UNCERTAIN`
//! for reconciliation.

use std::path::PathBuf;

/// Execution phase at the moment preemption is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreemptionPhase {
    /// External effect has not yet been transmitted; safe to retry or fail.
    PreDispatch,
    /// External effect may already have been transmitted; MUST transition to UNCERTAIN.
    PostDispatch,
}

/// Target of a preemption request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreemptionTarget {
    Container {
        engine_binary: PathBuf,
        container_id: String,
    },
    ChildProcess {
        pid: u32,
    },
    Custom(String),
}

impl PreemptionTarget {
    pub fn id(&self) -> String {
        match self {
            Self::Container { container_id, .. } => container_id.clone(),
            Self::ChildProcess { pid } => format!("pid:{pid}"),
            Self::Custom(id) => id.clone(),
        }
    }
}

/// Low-level termination outcome reported by a [`PreemptionDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminationResult {
    Terminated,
    AlreadyExited,
    Failed(String),
}

/// Driver abstraction for terminating in-flight sandboxed workloads.
pub trait PreemptionDriver: Send + Sync {
    fn terminate(&self, target: &PreemptionTarget) -> TerminationResult;
}

/// Result of invoking barrier preemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preemption {
    /// Legacy no-target fallback.
    NotImplemented,
    /// Preempted before any external request was transmitted.
    PreemptedBeforeDispatch { target_id: String },
    /// Preempted after dispatch began; external side-effect state is UNCERTAIN
    /// and must be reconciled (never assumed undone).
    PreemptedUncertain { target_id: String, reason: String },
    /// Target had already exited before preemption arrived (pre-dispatch only).
    AlreadyTerminated { target_id: String },
    /// Preemption driver failed (pre-dispatch only; post-dispatch still yields UNCERTAIN).
    Failed { target_id: String, reason: String },
}

impl Preemption {
    /// Returns true if the preemption outcome requires reconciliation of an
    /// uncertain external effect.
    pub fn requires_reconciliation(&self) -> bool {
        matches!(self, Self::PreemptedUncertain { .. })
    }
}

/// Legacy parameterless entry point retained for fail-closed compatibility.
pub fn preempt() -> Preemption {
    Preemption::NotImplemented
}

/// Preempt a concrete in-flight target using the provided driver.
///
/// Guardrail: if `phase == PreemptionPhase::PostDispatch`, this function ALWAYS
/// returns [`Preemption::PreemptedUncertain`] regardless of whether termination
/// succeeded, already exited, or failed — it never claims an already-transmitted
/// external request was undone.
pub fn preempt_target(
    target: &PreemptionTarget,
    phase: PreemptionPhase,
    driver: &dyn PreemptionDriver,
) -> Preemption {
    let target_id = target.id();
    let result = driver.terminate(target);
    match phase {
        PreemptionPhase::PostDispatch => {
            let reason = match result {
                TerminationResult::Terminated => {
                    "post-dispatch execution terminated; external effect uncertain".into()
                }
                TerminationResult::AlreadyExited => {
                    "post-dispatch execution already exited; external effect uncertain".into()
                }
                TerminationResult::Failed(err) => {
                    format!("post-dispatch termination error ({err}); external effect uncertain")
                }
            };
            Preemption::PreemptedUncertain { target_id, reason }
        }
        PreemptionPhase::PreDispatch => match result {
            TerminationResult::Terminated => Preemption::PreemptedBeforeDispatch { target_id },
            TerminationResult::AlreadyExited => Preemption::AlreadyTerminated { target_id },
            TerminationResult::Failed(reason) => Preemption::Failed { target_id, reason },
        },
    }
}

/// Preempt an in-flight target using the default OS preemption driver.
pub fn preempt_in_flight(target: &PreemptionTarget, phase: PreemptionPhase) -> Preemption {
    let driver = crate::container::OsPreemptionDriver;
    preempt_target(target, phase, &driver)
}
