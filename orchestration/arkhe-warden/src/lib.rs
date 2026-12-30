#![forbid(unsafe_code)]
//! `arkhe-warden`: daemon Warden isolado sob UID próprio para enforcement fail-closed de `W1–W4`.
//!
//! - Serve `W1–W4` via Unix domain socket `0o600` autenticado por `SO_PEERCRED`.
//! - Persiste revogações em SQLite WAL estritamente append-only (`revoked_grants` protegido por triggers).
//! - Garante que `W4` (`reset`) limpa o latch de parada global preservando integralmente `revoked_grants`.

pub mod client;
pub mod protocol;
pub mod server;
pub mod store;

pub use client::UnixSocketWardenClient;
pub use protocol::{
    canonical_grant_id, decode_warden_line, encode_warden_line, AuthorityRole, CheckGrantRequest,
    GrantCheckDecision, GrantDenyReason, KillHookOutcome, OutcomeOrigin, OutcomeReportRecord,
    ResetLatchOrder, RevokedGrantRecord, WardenClient, WardenCommand, WardenError, WardenHaltState,
    WardenPeerCredentials, WardenPeerPolicy, WardenPeerRole, WardenResponse, WardenService,
    ZombieBoundConfig, ZombieBoundMonitor, CODE_GRANT_REVOKED, CODE_INVALID_REQUEST,
    CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OK, CODE_OPERATOR_REQUIRED,
    CODE_PEER_CRED_UNAVAILABLE, CODE_STORE_UNAVAILABLE, CODE_UNAUTHORIZED_PEER_PID,
    CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_WARDEN_HALTED,
    CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED, DEFAULT_WARDEN_IPC_TIMEOUT,
    DEFAULT_ZOMBIE_BOUND_CONFIG, MAX_WARDEN_IPC_LINE_BYTES,
};
pub use server::{
    current_effective_uid, serve_unix_socket, verify_process_isolation, WardenEngine,
};
pub use store::{InitialWardenMode, SqliteWardenStore};
