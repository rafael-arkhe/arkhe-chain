pub mod constitutional;
pub mod gate;
pub mod ipc;
pub mod lease;
pub mod ledger;
pub mod policy;
pub mod promotion;
pub mod quorum;

pub use constitutional::{
    ConstitutionalEnvelope, ConstitutionalUpdatePackage, ConstitutionalValidationEvidence,
    ConstitutionalVerifier, GuardrailPolicyDelta, MAX_EPOCH_WINDOW, MIN_CONSTITUTIONAL_QUORUM,
};
pub use gate::{
    evaluate_teleological_constraints, GateAction, GateDecision, InterruptAuthority,
    InterruptSignal, MetacognitiveGate, MetacognitiveProfile, TeleologicalVerdict,
    VerificationOutcome,
};
pub use ipc::{dispatch_request, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer};
pub use lease::{
    verify_ed25519_hex, verifying_key_from_hex, GateDecisionLease, HumanQuorumCertificate,
    HumanQuorumSignature, LeaseError, SidecarVerifier, GATE_LEASE_DOMAIN, HUMAN_QUORUM_CERT_DOMAIN,
    HUMAN_QUORUM_SIG_DOMAIN,
};
pub use ledger::{AuditEventType, AuditLedger, AuditLedgerEntry, LedgerError};
pub use policy::{
    is_forbidden_scope, AuthorityPolicyManifest, PolicyStepDeltaBounds, DEFAULT_ALLOWED_SCOPES,
    FORBIDDEN_SCOPE_TOKENS,
};
pub use promotion::{
    compute_delta_norm, compute_forgetting_from_probes, compute_weights_hash, PromotionMetrics,
    PromotionRequest, PromotionTracker, ReferenceProbePayload, TensorData, WeightChunkStore,
    WeightPayload,
};
pub use quorum::{
    current_unix_timestamp, GovernanceConfig, GovernanceEngine, GovernanceError,
    ProposalEvaluationResult, ProposalRecord,
};
