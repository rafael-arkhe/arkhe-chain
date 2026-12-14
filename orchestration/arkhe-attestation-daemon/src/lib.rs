//! Biblioteca do serviço verificador constitucional e AGI isolado fora do processo.
#![deny(unsafe_code)]

pub mod ipc;
pub mod ledger;
pub mod verifier;

pub use ipc::{
    build_health_registry, send_ipc_command, serve_unix_socket, serve_unix_socket_with_shutdown,
    serve_unix_socket_with_shutdown_token, AttestationIpcCommand, AttestationIpcResponse,
    DEFAULT_DRAIN_TIMEOUT, DEFAULT_SHUTDOWN_TIMEOUT,
};
pub use ledger::{AttestationLedger, LedgerError, PersistedFormalState};
pub use verifier::{
    AttestationRequest, IsolatedAttestationService, VerifiedHostTelemetry, VerifierError,
    DEFAULT_PERTURBATION_RADIUS_E6, DEFAULT_WINDOW_SECS,
};
