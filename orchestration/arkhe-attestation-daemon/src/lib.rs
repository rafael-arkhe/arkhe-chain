//! Biblioteca do serviço verificador constitucional e AGI isolado fora do processo.
#![deny(unsafe_code)]

pub mod evidential;
pub mod ipc;
pub mod ledger;
pub mod verifier;

pub use evidential::{
    send_evidential_ipc_command_pinned, serve_evidential_unix_socket_with_shutdown,
    AnchorPersistence, EvidentialError, EvidentialIpcCommand, EvidentialIpcResponse,
    EvidentialPersistenceEnvelope, EvidentialService, EvidentialSigningKey, FileAnchorStore,
    PeerAuthPolicy, SignedEvidentialReceipt, WorkloadIdentity, DEFAULT_EVIDENTIAL_MAX_IN_FLIGHT,
    EVIDENTIAL_MLDSA65_CONTEXT, EVIDENTIAL_MLDSA65_PK_LEN, EVIDENTIAL_MLDSA65_SIG_LEN,
    EVIDENTIAL_MLDSA65_SK_LEN,
};

pub use ipc::{
    build_health_registry, build_health_registry_with_timeout, send_ipc_command, serve_unix_socket,
    serve_unix_socket_with_persistence_and_shutdown,
    serve_unix_socket_with_persistence_policy_and_shutdown,
    serve_unix_socket_with_policy_and_shutdown, serve_unix_socket_with_shutdown,
    ActivePolicyVersionError, ActivePolicyVersionProvider, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationIpcResponse, AttestationPersistence,
    AttestationPersistenceError, AuthorIdentity, DurablePersistenceProof,
    IndependentReplicatorIdentity, LedgerMmrPersistence, RealtimePolicyVersionProvider,
    RequestPolicyBindingProvider, SignedCoiDeclaration, ThirdPartyAttestationHeader,
    COI_DECLARATION_DOMAIN, DEFAULT_LEDGER_HEALTH_CHECK_TIMEOUT, DEFAULT_SHUTDOWN_TIMEOUT,
};
pub use ledger::{
    AttestationLedger, LedgerError, PersistedFormalState, SqliteDurabilityPolicy,
    SqliteDurabilitySnapshot,
};
pub use verifier::{
    AttestationIdentity, AttestationRequest, CoiDeclaration, IsolatedAttestationService,
    OcspFreshnessEnvelope, OcspRevocationStatus, VerifiedHostTelemetry, VerifierError,
    DEFAULT_PERTURBATION_RADIUS_E6, DEFAULT_WINDOW_SECS,
};
