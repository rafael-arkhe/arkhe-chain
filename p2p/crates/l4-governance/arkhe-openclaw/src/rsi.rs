//! Reexportações canônicas de verificação de evidências RSI a partir do crate neutro
//! `arkhe-rsi-verifier` (que delega a validação v2 integralmente para `arkhe-ann-spec`).

pub use arkhe_rsi_verifier::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    CanonicalRsiVerifier, ConvergenceBounds, EnvelopeAttestation, RsiEvidenceBundle,
    RsiEvidenceError, RsiEvidenceVerifier, RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload,
    RsiStepDeltaRecord, RsiVerificationPolicy, RsiVerifierError, SignedRsiEvidenceEnvelope,
    StepMetrics, WindingAccumulatorState, DEFAULT_MAX_GRAD_NORM_FP, FIXED_POINT_SCALE,
    NOSTR_KIND_RSI_EVIDENCE, RSI_ENVELOPE_ATTESTATION_SCHEME_ED25519, RSI_EVIDENCE_ENVELOPE_DOMAIN,
    RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION, RSI_STEP_DELTA_SCHEMA_VERSION,
};
