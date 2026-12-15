pub mod profile;

pub use arkhe_mmr::{
    bag_peaks, empty_root, leaf_hash, mountain_layout, node_hash, verify_consistency_proof,
    verify_consistency_proof_checked, verify_inclusion_proof, verify_inclusion_proof_bytes_checked,
    verify_inclusion_proof_checked, ConsistencyProof, InclusionProof, Mmr, MmrError,
    MAX_CONSISTENCY_PROOF_VECTOR_LEN, MAX_INCLUSION_PROOF_HASHES,
    PROFILE_DIGEST_HEX as AKG_MMR_V2_PROFILE_DIGEST_HEX, PROFILE_ID as AKG_MMR_V2_PROFILE_ID,
    PROFILE_VERSION as AKG_MMR_V2_PROFILE_VERSION,
};

/// Constrói a nova raiz e a prova de inclusão `AKG-MMR-v2` em O(log N) ao anexar
/// `new_leaf` a uma MMR existente com `prev_leaf_count` folhas e picos `prev_peaks`
/// ordenados da esquerda para a direita.
pub fn build_append_root_and_proof_from_peaks(
    prev_leaf_count: usize,
    prev_peaks: &[[u8; 32]],
    new_leaf: &[u8],
) -> Result<([u8; 32], InclusionProof), MmrError> {
    let prev_u64 = prev_leaf_count as u64;
    let expected_peaks = prev_u64.count_ones() as usize;
    if prev_peaks.len() != expected_peaks {
        return Err(MmrError::MismatchedProofShape {
            expected: expected_peaks,
            actual: prev_peaks.len(),
        });
    }

    let total_leaves = prev_u64.checked_add(1).ok_or(MmrError::IntegerOverflow)?;
    let merges = prev_u64.trailing_ones() as usize;
    let remaining_count = prev_peaks.len().saturating_sub(merges);

    let mut hashes = Vec::with_capacity(merges + remaining_count);
    let mut directions = Vec::with_capacity(merges + remaining_count);

    let mut current = leaf_hash(new_leaf);
    for k in 0..merges {
        let left_sibling = prev_peaks[prev_peaks.len() - 1 - k];
        hashes.push(left_sibling);
        directions.push("left".to_string());
        current = node_hash(&left_sibling, &current);
    }

    let mut new_peaks = Vec::with_capacity(remaining_count + 1);
    for (peak_idx, &peak) in prev_peaks[..remaining_count].iter().enumerate() {
        new_peaks.push(peak);
        hashes.push(peak);
        directions.push(format!("bag_peak_{peak_idx}"));
    }
    new_peaks.push(current);

    let root = bag_peaks(total_leaves, &new_peaks);
    let proof = InclusionProof {
        profile: AKG_MMR_V2_PROFILE_ID.to_string(),
        leaf_index: prev_u64,
        total_leaves,
        hashes,
        directions,
    };

    Ok((root, proof))
}
