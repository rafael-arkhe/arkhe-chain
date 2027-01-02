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
    CogSubversionAttempt, CogSubversionKind, CogSubversionTransition, Ed25519WardenOrderValidator,
    GrantCheckDecision, GrantDenyReason, HybridWardenOrderValidator, KillHookOutcome,
    OutcomeOrigin, OutcomeReportRecord, QuarantinedPrincipalRecord, ResetLatchOrder,
    RevokedGrantRecord, SignedWardenOrder, TrustedWardenAuthorityKey, ValidatedWardenOrder,
    WardenClient, WardenCommand, WardenError, WardenHaltState, WardenOrderKind, WardenOrderPayload,
    WardenOrderValidator, WardenPeerCredentials, WardenPeerPolicy, WardenPeerRole, WardenPqcPolicy,
    WardenResponse, WardenService, WardenSignatureAlgorithm, ZombieBoundConfig, ZombieBoundMonitor,
    CODE_COG_SUBVERSION_QUARANTINED, CODE_FREEZE_GATE_ACTIVE, CODE_FUTURE_ORDER_TIMESTAMP,
    CODE_GRANT_REVOKED, CODE_INVALID_ORDER_PAYLOAD, CODE_INVALID_ORDER_SIGNATURE,
    CODE_INVALID_REQUEST, CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OK, CODE_OPERATOR_REQUIRED,
    CODE_PEER_CRED_UNAVAILABLE, CODE_PRINCIPAL_QUARANTINED, CODE_REPLAYED_ORDER, CODE_STALE_ORDER,
    CODE_STORE_UNAVAILABLE, CODE_UNAUTHORIZED_ISSUER, CODE_UNAUTHORIZED_PEER_PID,
    CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_WARDEN_HALTED,
    CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_MAX_SEEN_ORDER_IDS, DEFAULT_ORDER_MAX_AGE_SECS, DEFAULT_WARDEN_IPC_TIMEOUT,
    DEFAULT_WARDEN_IPC_WRITE_TIMEOUT, DEFAULT_ZOMBIE_BOUND_CONFIG, MAX_IN_MEMORY_SEEN_ORDER_IDS,
    MAX_WARDEN_IPC_LINE_BYTES, WARDEN_GLOBAL_ADDRESS, WARDEN_ORDER_DOMAIN,
    WARDEN_ORDER_FIPS204_CONTEXT,
};
pub use server::{
    current_effective_uid, serve_unix_socket, verify_process_isolation,
    write_warden_response_with_timeout, WardenEngine,
};
pub use store::{InitialWardenMode, SqliteWardenStore};
