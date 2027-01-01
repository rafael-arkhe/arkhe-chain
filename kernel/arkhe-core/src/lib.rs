pub mod agi_params_digest;
pub mod belief_state;
pub mod custody;
pub mod decision;
pub mod digest;
pub mod egress;
pub mod error;
pub mod evidence;
pub mod expectation;
pub(crate) mod fields;
pub mod formal_proof;
pub mod match_summary;
pub mod measurement;
pub mod output_proof;
pub mod photonic;
pub mod release;
pub mod release_index;
pub mod review;
pub mod work;
pub mod worker;
pub mod workload_identity;

pub use belief_state::{
    verify_belief_state_snapshot_json, BeliefConflictRecord, BeliefKind, BeliefRecord,
    BeliefStateError, BeliefStateSnapshot, BELIEF_STATE_SCHEMA_VERSION, BELIEF_UNCERTAINTY_MAX_BPS,
};
pub use digest::Digest32;
#[cfg(feature = "egress")]
pub use egress::{
    build_hardened_http_client, build_hardened_http_client_with_root_ca, connect_validated_tcp,
    hardened_http_client_builder, validate_rpc_or_http_endpoint,
};
pub use egress::{
    is_loopback_ip, is_metadata_hostname, validate_outbound_ip, EgressError, EgressUrlPolicy,
    SafeEgressResolver,
};
pub use error::CoreCompatError;
pub use photonic::{
    ExecutionHandle, FinalityReceipt, GnmiTelemetrySample, HandleSemantics, OpticalActType,
    OpticalCandidateAct, OpticalIoFingerprint, OpticalTelemetry, PhotonicDegradationTier,
    PhotonicEvidenceProvider, PhotonicEvidenceRecord, PhotonicExecutionOutcome,
    PhotonicFinalityError, PhotonicFinalitySink, PhotonicGovernedOutcome, PhotonicH5BundleV1,
    PhotonicH5GnmiView, PhotonicH5IoFingerprintView, PhotonicH5ReceiptView,
    PhotonicH5Ring6ChainView, PhotonicH5V1EnvelopeView, PhotonicIetfProfile,
    PhotonicPolicyEnvelope, PhotonicPolicyRules, PhotonicRejectionCode, RevocationState,
};
pub use workload_identity::{
    SessionIdentityBinding, WorkloadAttestationKind, WorkloadIdentity, WorkloadIdentityError,
};

#[cfg(feature = "compat-l4")]
pub mod compat_l4;
#[cfg(feature = "compat-l4")]
pub use compat_l4::{from_canonical_cbor, hash_blake3, hash_domain, to_canonical_cbor};

pub mod canonical;
pub use canonical::CanonicalEncode;

pub mod invariants;
pub use invariants::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
    CONSTITUTIONAL_MANIFEST_SHA256, CONSTITUTIONAL_MANIFEST_VERSION,
};

pub mod enforcement;
pub use enforcement::{
    applicable_invariants, AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer,
    ConstitutionalSignals, ConstitutionalVerdict, ConstitutionalVerifier, EpistemicClass,
    OperationClass, CONSTITUTIONAL_SIGNAL_PREFIX,
};

#[cfg(feature = "rfc0002-attestation")]
pub mod rfc0002;

#[cfg(feature = "pqc-auth")]
pub mod pqc_auth;
