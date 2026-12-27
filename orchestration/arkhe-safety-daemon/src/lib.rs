//! Dedicated out-of-process Rust safety plane daemon (`arkhe-safety-daemon`).
//!
//! Enforces containment invariants CG-1 through CG-7:
//! - CG-1: Dedicated process & CPU core isolation (`sched_setaffinity` / `isolcpus`).
//! - CG-2: Deterministic pre-token torque, velocity, and joint-limit clamping.
//! - CG-3: OS-boundary `SO_PEERCRED` authentication rejecting `disable_safety` from Arkhe
//!   with `REJECTED_AUTHORITY_VIOLATION`.
//! - CG-4: Hierarchical monotonic-clock watchdog (`10 ms / 500 ms / 2 s`) with zero SQLite I/O.
//! - CG-5: 4-state qualitative E-stop (`Nominal -> ActiveStop -> StablePosture -> DeEnergized`).
//! - CG-6: Active-stop controller reaching `StablePosture` in `<= 500 ms` with auditable telemetry.
//! - CG-7: Out-of-process survival when Arkhe terminates abruptly (`SIGKILL`).

pub mod active_stop;
pub mod affinity;
pub mod audit;
pub mod clamp;
pub mod hardware;
pub mod ipc;
pub mod sim_bridge;
pub mod watchdog;
