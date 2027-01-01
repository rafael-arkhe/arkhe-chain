pub mod constitutional;
pub mod ep_quorum;
pub mod gate;
pub mod ipc;
pub mod job_protocol;
pub mod lease;
pub mod ledger;
pub mod ledger_store;
pub mod policy;
pub mod promotion;
pub mod quorum;
pub mod receipt;
#[cfg(feature = "risc0-prover")]
pub mod zk_prover;

pub use constitutional::{
    ConstitutionalEnvelope, ConstitutionalUpdatePackage, ConstitutionalValidationEvidence,
    ConstitutionalVerifier, GuardrailPolicyDelta, MAX_EPOCH_WINDOW, MIN_CONSTITUTIONAL_QUORUM,
};
pub use ep_quorum::{
    canonical_approval_signing_message, canonical_payload_bytes, sign_ep_quorum_approval,
    verify_canonical_jcs_wire_bytes, ApprovalWindow, CanonicalEpQuorumVerifier, DeviceBoundSigner,
    EpQuorumApproval, EpQuorumError, EpQuorumGrant, EpQuorumPayload, EpQuorumVerifier,
    FullChainLeashHop, FullChainLeashProof, LeashFullChainProof, OffensiveTier,
    OrderedApprovalPolicy, RiskTier, VerifiedEpQuorumGrant, WardenW1CapabilityBrokerGate,
    ZombieBoundMetadata, ZombieBoundParams, DEFAULT_MAX_APPROVAL_WINDOW_SECS, EP_QUORUM_DOMAIN,
    LEASH_FULL_CHAIN_HOP_DOMAIN, LEASH_GENESIS_PREV_DIGEST_HEX, MAX_GRANT_DURATION_SECS,
    MAX_ZOMBIE_BOUND_TTL_SECS, MAX_ZOMBIE_PROCESSES_CAP, MIN_GRANT_DURATION_SECS,
};
pub use gate::{
    evaluate_teleological_constraints, GateAction, GateDecision, InterruptAuthority,
    InterruptSignal, L4GovernanceGate, MetacognitiveProfile, TeleologicalVerdict,
    VerificationOutcome,
};
pub use ipc::{
    dispatch_request, dispatch_request_with_job_protocol, IpcRequest, IpcResponse,
    JobStopConfirmationInput, SidecarIpcClient, SidecarServer, DEFAULT_IPC_CLIENT_TIMEOUT,
    MAX_IPC_FRAME_BYTES, MAX_WEIGHT_PAYLOAD_BYTES,
};
#[cfg(unix)]
pub use job_protocol::WardenIpcJobGate;
pub use job_protocol::{
    build_sidecar_job_engine, AllowlistAddressChecker, BitstringStatusWardenGate,
    BoxedSidecarJobProtocolEngine, BoxedWardenGate, Ed25519JobProtocolCrypto,
    SidecarJobProtocolEngine, SqliteWardenJobGate,
};
pub use lease::{
    verify_ed25519_hex, verifying_key_from_hex, GateDecisionLease, HumanQuorumCertificate,
    HumanQuorumSignature, LeaseError, SidecarVerifier, GATE_LEASE_DOMAIN, HUMAN_QUORUM_CERT_DOMAIN,
    HUMAN_QUORUM_SIG_DOMAIN,
};
pub use ledger::{
    canonical_payload_hash_nfc, AuditEventType, AuditLedger, AuditLedgerEntry, AuditLedgerStore,
    CheckpointDigest, LedgerError, LedgerHeadSnapshot, LedgerHealthSnapshot,
    DEFAULT_CHECKPOINT_INTERVAL,
};
pub use ledger_store::SqliteWalAuditLedgerStore;
pub use policy::AuthorityPolicyManifest;
pub use promotion::{
    compute_weights_hash, resolve_weight_payload, PromotionRequest, ReferenceProbePayload,
    TensorData, WeightChunkStore, WeightPayload, MAX_ACTIVE_WEIGHT_UPLOADS, MAX_CHUNKS_PER_UPLOAD,
    MAX_TOTAL_CHUNK_STORE_BYTES, MAX_WEIGHT_UPLOAD_BYTES, REJECTED_NON_PREDATORY_VIOLATION,
    REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND, WEIGHT_UPLOAD_TTL_SECS,
};
pub use quorum::{
    current_unix_timestamp, GovernanceConfig, GovernanceEngine, GovernanceError, P2CanonicalError,
    P2CanonicalErrorCode, ProposalEvaluationResult, ProposalRecord, WeightGateEvaluationResult,
    WeightGateStateSnapshot, DEFAULT_WEIGHT_GATE_ID, P2_CANONICAL_ERROR_CODES,
    P2_CODE_BYPASS_ATTEMPT_DENIED, P2_CODE_ECON_ISOLATION_VIOLATION,
    P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE, P2_CODE_TARGET_AUTH_REJECTED,
};
pub use receipt::{
    ConstitutionalEnvelopeSummary, EvaluationReceipt, EvaluatorKeyRegistry,
    GuardrailPolicyDeltaSummary, ReceiptError, StepMetricsSummary, RECEIPT_SCHEMA_VERSION,
};
#[cfg(feature = "risc0-prover")]
pub use zk_prover::{BftQuorumProofDispatcher, ProverDispatchError, ProverDispatchMetricsSnapshot};
