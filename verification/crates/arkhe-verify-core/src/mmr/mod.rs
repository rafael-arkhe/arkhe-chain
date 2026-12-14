#[cfg(feature = "legacy-mmr-v1")]
pub mod inclusion;
#[cfg(feature = "legacy-mmr-v1")]
pub mod profile;

pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX as AKG_MMR_V2_PROFILE_DIGEST_HEX,
    PROFILE_ID as AKG_MMR_V2_PROFILE_ID, PROFILE_VERSION as AKG_MMR_V2_PROFILE_VERSION,
};
#[cfg(feature = "legacy-mmr-v1")]
#[allow(deprecated)]
pub use inclusion::{
    advance_peaks_and_build_append_proof, advance_v1_peaks, bag_peaks_v1,
    build_append_root_and_proof_from_peaks, build_rightmost_proof_from_mountain_leaves,
    build_root_and_proof, verify_proof, verify_proof_at, ProofStep,
};
