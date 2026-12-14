//! Biblioteca do serviço verificador constitucional e AGI isolado fora do processo.
#![deny(unsafe_code)]

pub mod ipc;
pub mod ledger;
pub mod verifier;

pub use ipc::{send_ipc_command, serve_unix_socket, AttestationIpcCommand, AttestationIpcResponse};
pub use ledger::{AttestationLedger, LedgerError, PersistedFormalState};
pub use verifier::{
    AttestationRequest, DomainEvidence, EconomicIsolationEvidence, ExpansionBoundaryEvidence,
    GovernanceVerificationEvidence, IsolatedAttestationService, VerifiedHostTelemetry,
    VerifierError, DEFAULT_PERTURBATION_RADIUS_E6, DEFAULT_WINDOW_SECS,
};
