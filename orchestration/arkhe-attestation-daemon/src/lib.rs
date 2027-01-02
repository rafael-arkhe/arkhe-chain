//! Biblioteca do serviço verificador constitucional e AGI isolado fora do processo.
#![deny(unsafe_code)]

pub mod evidential;
mod evidential_ipc;
mod evidential_persistence;
pub mod ipc;
pub mod ledger;
pub mod verifier;

pub use arkhe_tee::{
    evaluate_window_closing_alert, parse_expected_model_digest, verify_model_promotion_receipt,
    AacaEpistemicState, AacaFormalProofRef, AacaModelBinding, AdversarialVulnerabilityLevel,
    ComputeAttestationError, ComputeAttestationPolicy, ComputeMeteringReceipt,
    Digest32 as TeeDigest32, Ed25519PublicKey32, Ed25519Signature64, FabConcentrationSnapshot,
    ModelAttestation, ModelAttestationError, ModelAttestationPolicy, ProofOfTrainingRecord,
    SignedModelAdapter, TrlMaturityEntry, WindowClosingAlert, EVENT_WINDOW_CLOSING,
    MODEL_ADAPTER_SIG_DOMAIN, MODEL_ATTESTATION_DOMAIN, MODEL_ATTESTATION_DOMAIN_V1,
    MODEL_ATTESTATION_DOMAIN_V2, MTACE_COMPUTE_RECEIPT_DOMAIN, MTACE_REQUIRED_TARGETS,
    PROOF_OF_TRAINING_DOMAIN,
};
pub use evidential::{
    default_evidential_ipc_server_limits, preview_incremental_mmr_root,
    send_evidential_ipc_command_pinned, serve_evidential_unix_socket_with_limits_and_shutdown,
    serve_evidential_unix_socket_with_shutdown, AnchorPersistence, EvidentialError,
    EvidentialIoEnvelope, EvidentialIpcCommand, EvidentialIpcResponse,
    EvidentialPersistenceEnvelope, EvidentialService, EvidentialSigningKey, FileAnchorStore,
    MmrRootPreview, PeerAuthPolicy, SignedEvidentialReceipt, WorkloadIdentity,
    DEFAULT_EVIDENTIAL_MAX_IN_FLIGHT, DEFAULT_HEALTH_TIMEOUT, DEFAULT_MAX_BLOCKING_OPS,
    EVIDENTIAL_MLDSA65_CONTEXT, EVIDENTIAL_MLDSA65_PK_LEN, EVIDENTIAL_MLDSA65_SIG_LEN,
    EVIDENTIAL_MLDSA65_SK_LEN, MAX_EVIDENTIAL_IPC_LINE_BYTES,
};

pub use evidential_persistence::{
    read_secret_file_strict_0600, write_secret_file_atomic_0600, MAX_ED25519_KEY_FILE_BYTES,
    MAX_MLDSA65_KEY_FILE_BYTES,
};

pub use ipc::{
    build_health_registry, build_health_registry_with_envelope, build_health_registry_with_timeout,
    default_ipc_peer_policy, default_ipc_server_limits, read_bounded_ipc_line, send_ipc_command,
    serve_unix_socket, serve_unix_socket_with_hardening_and_shutdown,
    serve_unix_socket_with_persistence_and_shutdown,
    serve_unix_socket_with_persistence_policy_and_shutdown,
    serve_unix_socket_with_policy_and_shutdown, serve_unix_socket_with_shutdown,
    write_bounded_ipc_line, write_ipc_payload_with_timeout, ActivePolicyVersionError,
    ActivePolicyVersionProvider, AttestationIpcCommand, AttestationIpcErrorCode,
    AttestationIpcResponse, AttestationPersistence, AttestationPersistenceError, AuthorIdentity,
    BoundedIpcReadError, DurablePersistenceProof, IndependentReplicatorIdentity,
    LedgerMmrPersistence, RealtimePolicyVersionProvider, RequestPolicyBindingProvider,
    SignedCoiDeclaration, ThirdPartyAttestationHeader, UdsServerLimits, COI_DECLARATION_DOMAIN,
    DEFAULT_IPC_READ_TIMEOUT, DEFAULT_IPC_WRITE_TIMEOUT, DEFAULT_LEDGER_HEALTH_CHECK_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS, DEFAULT_SHUTDOWN_TIMEOUT, MAX_IPC_LINE_BYTES,
};
pub use ledger::{
    detect_wait_for_deadlock_cycle, verify_serializable_write_skew, AttestationLedger,
    ExpectedColumnSpec, LedgerError, ObservedColumnInfo, PersistedFormalState, ReplayJournalEntry,
    SqliteDurabilityPolicy, SqliteDurabilitySnapshot,
};
pub use verifier::{
    AttestationEmission, AttestationIdentity, AttestationRequest, CoiDeclaration,
    IsolatedAttestationService, OcspFreshnessEnvelope, OcspRevocationStatus, VerifiedHostTelemetry,
    VerifierError, DEFAULT_PERTURBATION_RADIUS_E6, DEFAULT_WINDOW_SECS,
};
