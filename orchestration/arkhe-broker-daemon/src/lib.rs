//! Isolated broker daemon crate.
//!
//! Runs under a dedicated OS UID separate from `arkhe-runtime`, holds external
//! provider credentials and receipt signing keys, enforces `arkhe-gate` and
//! `arkhe-barrier`, persists fenced checkpoints in `arkhe-state`, reconciles
//! `UNCERTAIN` dispatches asynchronously, and enforces a global kill switch
//! over a restricted Unix socket authenticated by Linux `SO_PEERCRED`.

pub mod config;
pub mod daemon;
pub mod kill_switch;
pub mod queue;
pub mod reconciler;
pub mod telemetry;
